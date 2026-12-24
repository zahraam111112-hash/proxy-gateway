"""One refresh cycle: sources -> links -> tested -> configs both cores accept.

The ordering here is the leak protection. A new config is written to a
temporary path, validated by the core itself, and only then moved into place.
If any step fails the previous config keeps running untouched — the gateway
never goes from "working pool" to "empty file" because a refresh went badly.

Two cores, two configs, two swap points. They are independent on purpose: a
bad Xray config must not cost the sing-box pool, and vice versa. The sing-box
config reaches Xray's pool over loopback, so as long as Xray's file is valid
the chained outbound is too.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import math
import os
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

from . import cloudflare
from . import config as config_builder
from . import geo
from . import subscription
from . import xray as xray_builder
from .links import LinkError, parse_link, parse_many
from .tester import (PRECHECK_CONCURRENCY, PRECHECK_TIMEOUT_S, TestResult,
                     precheck_reachability, test_many, working)

logger = logging.getLogger(__name__)


@dataclass
class CycleResult:
    sources_ok: int = 0
    sources_failed: int = 0
    links: int = 0
    tested: int = 0
    working: int = 0
    blacklisted: int = 0
    skipped_dead: int = 0
    precheck_dead: int = 0
    cached_ok: int = 0
    new_dead: int = 0
    rescue_tested: int = 0
    rescued: int = 0
    cf_ips: list[dict] = field(default_factory=list)
    written: bool = False
    xray_written: bool = False
    problems: list[str] = field(default_factory=list)
    source_reports: list[dict] = field(default_factory=list)
    singbox_meta: list[dict] = field(default_factory=list)
    xray_meta: list[dict] = field(default_factory=list)
    harvest: list[dict] = field(default_factory=list)
    pool_raw: dict[str, str] = field(default_factory=dict)
    server_updates: list[dict] = field(default_factory=list)

    @property
    def summary(self) -> str:
        return ("sources %d/%d, links %d, tested %d, working %d, "
                "written=%s, xray=%s"
                % (self.sources_ok, self.sources_ok + self.sources_failed,
                   self.links, self.tested, self.working, self.written,
                   self.xray_written))


def _pool_meta(result) -> dict:
    """Public-safe description of one tested config for the management panel.

    Credentials (uuid/password/keys) are deliberately left out: the panel only
    needs enough to recognise and blacklist a config by its tag.
    """
    link = result.link
    return {
        "tag": link.tag,
        "scheme": link.scheme,
        "server": link.server,
        "port": link.port,
        "transport": link.transport,
        "tls": bool(link.tls),
        "latency_ms": round(float(result.latency_ms), 1)
        if result.latency_ms is not None else None,
        "rescued": "-cf-" in link.tag,
        "country": getattr(result, "country", "") or "",
        "colo": getattr(result, "colo", "") or "",
        "region": getattr(result, "region", "") or geo.region_for(
            getattr(result, "country", "")),
    }


async def run_cycle(
    *,
    sources: list[dict],
    binary: str,
    config_path: str,
    test_url: str,
    max_proxies: int = 20,
    max_test: int = 400,
    concurrency: int = 24,
    timeout_s: float = 8.0,
    socks_port: int = 1080,
    http_port: int = 8080,
    xray_binary: str | None = None,
    xray_config_path: str | None = None,
    xray_socks_port: int | None = None,
    blacklist: set[str] | None = None,
    cf_rescue: bool = False,
    cf_probe_count: int = 48,
    cf_keep: int = 6,
    max_rescue: int = 40,
    cf_clean_ips: list | None = None,
    test_memory: dict | None = None,
    retest_ok_minutes: int = 180,
    yield_stats: dict | None = None,
) -> CycleResult:
    result = CycleResult()
    blacklist = set(blacklist or ())

    fetch = await subscription.fetch_all(sources)
    result.sources_ok = len(fetch.ok_sources)
    result.sources_failed = len(fetch.sources) - result.sources_ok
    result.source_reports = [
        {"name": s.name, "url": s.url, "ok": not s.error,
         "links": s.links, "error": s.error[:200]}
        for s in fetch.sources
    ]

    links, problems = parse_many(fetch.text)
    result.problems = problems[:20]
    result.links = len(links)
    result.blacklisted = sum(1 for link in links if link.tag in blacklist)
    # Carried to the local-agent candidate store (not exposed in status).
    result.harvest = [
        {"tag": link.tag, "raw": link.raw}
        for link in links if link.raw
    ][:10000]
    logger.info("fetched %d unique links (%d parse problems, %d blacklisted)",
                len(links), len(problems), result.blacklisted)

    if not links:
        logger.error("no usable links this cycle; keeping the previous config")
        return result

    # Persistent server-side test memory: dead tags are never retested, good
    # ones are reused from cache until their TTL expires, and only unseen or
    # expired links consume the per-cycle test budget.
    links_by_tag = {link.tag: link for link in links}
    tag_source: dict[str, str] = {}
    fetch_sources = getattr(fetch, "sources", None) or []
    for idx, text in enumerate(getattr(fetch, "texts", []) or []):
        if idx >= len(fetch_sources):
            break
        name = str(getattr(fetch_sources[idx], "name", "") or "")
        if not name or not text:
            continue
        src_links, _ = parse_many(text)
        for src_link in src_links:
            tag_source.setdefault(src_link.tag, name)
    source_weights, scheme_weights = _yield_weights(yield_stats)
    memory = test_memory if isinstance(test_memory, dict) else {}
    now_epoch = time.time()
    iso_now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    memory_dead = {
        tag for tag, rec in memory.items()
        if isinstance(rec, dict) and rec.get("status") == "dead"
    }
    # Server-side stage 1: TCP reachability for harvested candidates before
    # the local agent ever sees them. Failed tags become permanently dead in
    # server memory, so they are skipped by full tests and removed from local
    # candidate lists too. Blacklisted tags are never dialed; memory-dead
    # tags are already final.
    precheck_targets = [
        link for link in links
        if link.tag not in memory_dead and link.tag not in blacklist
    ]
    precheck_errors: dict = {}
    if precheck_targets:
        try:
            precheck_errors = await precheck_reachability(
                precheck_targets,
                timeout_s=min(PRECHECK_TIMEOUT_S, max(0.5, float(timeout_s))),
                concurrency=PRECHECK_CONCURRENCY,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:               # noqa: BLE001 — keep the cycle alive
            logger.warning("server reachability precheck failed: %s", exc)
            precheck_errors = {}
    if not isinstance(precheck_errors, dict):
        precheck_errors = {}
    precheck_dead = {
        tag: str(why or "tcp precheck failed")[:160]
        for tag, why in precheck_errors.items()
        if tag in links_by_tag and tag not in memory_dead and tag not in blacklist
    }
    result.precheck_dead = len(precheck_dead)
    if precheck_dead:
        logger.info("server TCP precheck rejected %d/%d link(s) before full test",
                    len(precheck_dead), len(precheck_targets))
    precheck_updates = []
    for tag, why in precheck_dead.items():
        plink = links_by_tag.get(tag)
        precheck_updates.append({
            "tag": tag,
            "status": "dead",
            "latency_ms": None,
            "epoch": now_epoch,
            "tested_at": iso_now,
            "error": why[:160],
            "source": tag_source.get(tag, ""),
            "scheme": plink.scheme if plink is not None else "",
            "transport": plink.transport if plink is not None else "",
        })
    dead_tags = memory_dead | set(precheck_dead)
    ok_records = {
        tag: rec for tag, rec in memory.items()
        if isinstance(rec, dict) and rec.get("status") == "ok"
        and tag not in dead_tags
    }
    result.skipped_dead = sum(1 for link in links if link.tag in dead_tags)
    cached_results: list[TestResult] = []
    due_links = []
    cached_tags: set[str] = set()
    due_tags: set[str] = set()
    for tag, rec in ok_records.items():
        if tag in blacklist:
            continue
        link = links_by_tag.get(tag)
        if link is None:
            raw = rec.get("raw") or ""
            if not raw:
                continue
            try:
                parsed = parse_link(raw)
            except Exception:                  # noqa: BLE001 — stale/corrupt memory entry
                continue
            link = replace(parsed, tag=tag, raw=raw) if parsed.tag != tag else parsed
        tested_epoch = float(rec.get("epoch") or rec.get("tested_epoch") or 0)
        if now_epoch - tested_epoch >= max(1, int(retest_ok_minutes)) * 60:
            due_tags.add(tag)
            due_links.append(link)
        else:
            cached_tags.add(tag)
            cached_results.append(TestResult(
                link, True, rec.get("latency_ms"),
                country=str(rec.get("country") or ""),
                colo=str(rec.get("colo") or ""),
                region=str(rec.get("region") or geo.region_for(rec.get("country"))),
            ))
    result.cached_ok = len(cached_results)
    if dead_tags or cached_results or due_tags:
        logger.info(
            "test memory: %d dead skipped, %d cached-ok kept, %d due for revalidation",
            result.skipped_dead, len(cached_results), len(due_links))

    # Cheap first cut so a huge harvest does not mean a huge process count.
    # New/unseen links get first claim on the budget (up to 75% of it): once
    # server memory fills with cached ok tags, an all-due-first budget would
    # revalidate old configs forever and never try freshly harvested links.
    budget = max(0, int(max_test))
    exclude = set(blacklist) | dead_tags | cached_tags | due_tags
    fresh_cap = max(1, int(budget * 0.75)) if budget else 0
    fresh = sample_fairly(
        fetch, fresh_cap, exclude=exclude,
        source_weights=source_weights, scheme_weights=scheme_weights,
    ) if fresh_cap else []
    # Prefer due configs that are still in the current harvest, then older
    # remembered winners, for whatever budget remains.
    due_links.sort(key=lambda l: 0 if l.tag in links_by_tag else 1)
    remaining = max(0, budget - len(fresh))
    due_selected = due_links[:remaining]
    candidates = fresh + due_selected
    if fresh or due_selected:
        logger.info("testing %d new candidate(s) + %d due cached config(s) (%d due available)",
                    len(fresh), len(due_selected), len(due_links))
    if not candidates and not cached_results:
        logger.error("no candidates left after memory filtering; keeping the previous config")
        result.server_updates = precheck_updates
        result.new_dead = len(precheck_updates)
        return result
    results = await test_many(
        candidates, binary=binary, test_url=test_url,
        concurrency=concurrency, timeout_s=timeout_s,
        xray_binary=xray_binary,
    ) if candidates else []

    if cf_rescue:
        failed_cf = [
            r for r in results
            if not r.ok and not r.error.startswith("blocked target")
            and cloudflare.is_cf_fronted(r.link)
        ]
        if failed_cf:
            discovered: list[dict] = []
            try:
                discovered = await cloudflare.discover_clean_ips(
                    probe_count=cf_probe_count, keep=cf_keep,
                    concurrency=max(1, min(16, int(concurrency))),
                )
            except Exception:                  # noqa: BLE001 — rescue is best-effort
                logger.exception("cloudflare clean-IP discovery failed")
            clean = discovered or [
                entry if isinstance(entry, dict) else {"ip": str(entry)}
                for entry in (cf_clean_ips or [])
            ]
            result.cf_ips = clean
            ips = [entry.get("ip") for entry in clean if entry.get("ip")]
            if ips:
                variants = []
                for index, failed in enumerate(failed_cf[:max(0, int(max_rescue))]):
                    variant = cloudflare.make_cf_link(failed.link, ips[index % len(ips)])
                    if variant.tag not in blacklist:
                        variants.append(variant)
                if variants:
                    rescue_results = await test_many(
                        variants, binary=binary, test_url=test_url,
                        concurrency=concurrency, timeout_s=timeout_s,
                        xray_binary=xray_binary,
                    )
                    result.rescue_tested = len(rescue_results)
                    result.rescued = sum(1 for r in rescue_results if r.ok)
                    results.extend(rescue_results)
                    results.sort(key=lambda r: (
                        not r.ok,
                        r.latency_ms if r.latency_ms is not None else 1e9,
                    ))
                    logger.info(
                        "cloudflare rescue: %d/%d failed CF configs recovered via %s",
                        result.rescued, len(rescue_results),
                        ", ".join(ips[:3]),
                    )
    result.tested = len(results)

    # Record every real test outcome for the persistent memory. A failed tag
    # is final for the server (it will not be retried or listed again).
    updates: list[dict] = list(precheck_updates)
    for r in results:
        rec: dict = {
            "tag": r.tag,
            "status": "ok" if r.ok else "dead",
            "latency_ms": round(float(r.latency_ms), 1)
            if (r.ok and r.latency_ms is not None) else None,
            "epoch": now_epoch,
            "tested_at": iso_now,
            "error": "" if r.ok else (r.error or "")[:160],
            "source": tag_source.get(r.tag, ""),
            "scheme": r.link.scheme,
            "transport": r.link.transport,
        }
        if r.ok:
            rec["raw"] = r.link.raw
            rec["country"] = r.country or ""
            rec["colo"] = r.colo or ""
            rec["region"] = r.region or geo.region_for(r.country)
        updates.append(rec)
    result.server_updates = updates
    result.new_dead = sum(1 for u in updates if u["status"] == "dead")

    if not results and cached_results:
        result.working = min(len(cached_results), max_proxies)
        logger.info("nothing new needed testing; %d cached config(s) stay active",
                    result.working)
        return result

    combined_by_tag: dict[str, TestResult] = {}
    for r in (*results, *cached_results):
        combined_by_tag[r.tag] = r
    combined = list(combined_by_tag.values())
    combined.sort(key=lambda r: (
        not r.ok,
        r.latency_ms if r.latency_ms is not None else 1e9,
    ))
    healthy = working(combined, max_proxies)
    result.working = len(healthy)
    logger.info("%d working (%d active tests: %d new failure(s), %d cached-ok out of %d results)",
                len(healthy), len(results), result.new_dead,
                len(cached_results), len(combined))

    if not healthy:
        logger.error("nothing passed this cycle; keeping the previous config")
        return result

    # Each core takes only the configs it can actually carry. Filtering through
    # the real renderer (not just `can_render`) means one unsupported transport
    # cannot fail the whole Xray config and cost every other Xray config too.
    singbox_results = [r for r in healthy if _renderable_singbox(r.link)]
    xray_results = [r for r in healthy if _renderable_xray(r.link)]
    singbox_links = [r.link for r in singbox_results]
    xray_links = [r.link for r in xray_results]
    result.singbox_meta = [_pool_meta(r) for r in singbox_results]
    result.xray_meta = [_pool_meta(r) for r in xray_results]
    result.pool_raw = {
        r.link.tag: r.link.raw
        for r in (*singbox_results, *xray_results)
        if r.link.raw
    }

    if xray_binary and xray_config_path:
        result.xray_written = _publish_xray(
            xray_links, xray_binary, xray_config_path, xray_socks_port,
            test_url=test_url,
        )
        if not result.xray_written:
            result.xray_meta = []

    if not singbox_links and not result.xray_written:
        logger.error("no config any core could carry; keeping the previous config")
        return result

    new_config = config_builder.build(
        singbox_links,
        socks_port=socks_port, http_port=http_port, test_url=test_url,
        xray_socks_port=xray_socks_port if result.xray_written else None,
    )

    # Write to a sibling path, let sing-box judge it, and only then swap.
    staged = staged_name(config_path)
    config_builder.write_atomic(new_config, staged)
    ok, why = config_builder.validate(binary, staged)
    if not ok:
        logger.error("sing-box rejected the built config: %s", why)
        _unlink(staged)
        return result

    os.replace(staged, config_path)
    result.written = True
    logger.info("published a sing-box config with %d configs", len(singbox_links))
    return result


def _rate_of(row: dict) -> tuple[int, int]:
    ok = int(row.get("ok") or 0)
    tested = row.get("tested")
    if tested is not None:
        try:
            tested = int(tested)
        except (TypeError, ValueError):
            tested = 0
        return ok, max(0, tested - ok)
    return ok, int(row.get("dead") or 0)


def _yield_weights(stats: dict | None) -> tuple[dict[str, float], dict[str, float]]:
    """Smoothed yield-derived multipliers per source and base scheme.

    Sources/schemes with no history stay neutral (1.0) until tested. Known
    ones are compared with the global success rate, smoothed so a tiny sample
    cannot dominate, and clamped to [0.3, 2.5] so a productive source still
    contributes while a dead one stops eating the budget.
    """
    if not isinstance(stats, dict):
        return {}, {}
    sources_raw = stats.get("sources") if isinstance(stats.get("sources"), dict) else {}
    schemes_raw = stats.get("schemes") if isinstance(stats.get("schemes"), dict) else {}

    def totals(rows: dict) -> tuple[int, int]:
        ok_total = dead_total = 0
        for row in rows.values():
            if isinstance(row, dict):
                ok, dead = _rate_of(row)
                ok_total += ok
                dead_total += dead
        return ok_total, dead_total

    ok_all, dead_all = totals(sources_raw)
    global_rate = (ok_all + 0.25 * 20.0) / (ok_all + dead_all + 20.0)
    global_rate = max(0.05, min(0.95, global_rate))
    prior_n = 10.0
    prior_ok = global_rate * prior_n

    def weight_for(row: dict | None) -> float:
        if not isinstance(row, dict):
            return 1.0
        ok, dead = _rate_of(row)
        total = ok + dead
        if total <= 0:
            return 1.0
        rate = (ok + prior_ok) / (total + prior_n)
        return max(0.3, min(2.5, rate / global_rate))

    src_w = {name: weight_for(row) for name, row in sources_raw.items()}
    # Aggregate transport-specific scheme keys ("vless/ws") into base scheme.
    base: dict[str, dict] = {}
    for key, row in schemes_raw.items():
        if not isinstance(row, dict):
            continue
        base_scheme = str(key).split("/", 1)[0].lower()
        ok, dead = _rate_of(row)
        bucket = base.setdefault(base_scheme, {"ok": 0, "dead": 0})
        bucket["ok"] += ok
        bucket["dead"] += dead
    sch_w = {name: weight_for(row) for name, row in base.items()}
    return src_w, sch_w


def _weighted_spread(group: list, count: int, scheme_weights: dict[str, float]) -> list:
    """Deterministic Efraimidis-Spirakis weighted sample preserving order."""
    if count <= 0:
        return []
    if count >= len(group):
        return list(group)
    scored = []
    for idx, link in enumerate(group):
        weight = float(scheme_weights.get(link.scheme, 1.0) or 1.0)
        if not math.isfinite(weight) or weight <= 0:
            weight = 1.0
        digest = hashlib.sha256(link.tag.encode("utf-8")).digest()
        u = (int.from_bytes(digest[:8], "big") + 0.5) / float(1 << 64)
        key = -math.log(u) / weight
        scored.append((key, idx, link))
    scored.sort(key=lambda item: (item[0], item[1]))
    picked = scored[:count]
    picked.sort(key=lambda item: item[1])
    return [item[2] for item in picked]


def sample_fairly(fetch, max_test: int, exclude: set[str] | None = None,
                  *, source_weights: dict[str, float] | None = None,
                  scheme_weights: dict[str, float] | None = None) -> list:
    """`max_test` candidates, shared out between sources by size × yield.

    Proportional by source (size and smoothed yield score), with a guaranteed
    floor so small sources are not starved. Within each source, a productive
    scheme weight biases the deterministic selection toward protocols that
    have historically passed real tests instead of fillers.
    """
    exclude = set(exclude or ())
    source_weights = source_weights or {}
    scheme_weights = scheme_weights or {}
    # Deduplicate across sources: the same link offered by two subscriptions is
    # one test, not two, and spending a slot on a repeat is a slot the harvest
    # never gets. `parse_many` only dedupes within a single body.
    raw_sources = getattr(fetch, "sources", None) or []
    by_source: list[tuple[str, list]] = []
    seen: set[str] = set()
    for idx, text in enumerate(fetch.texts):
        links, _ = parse_many(text)
        unique = [link for link in links
                  if link.tag not in seen and link.tag not in exclude]
        seen.update(link.tag for link in unique)
        if unique:
            name = ""
            if idx < len(raw_sources):
                name = str(getattr(raw_sources[idx], "name", "") or "")
            if not name:
                name = "source-%d" % idx
            by_source.append((name, unique))

    if not by_source:
        return []

    total = sum(len(group) for _name, group in by_source)
    if total <= max_test:
        return [link for _name, group in by_source for link in group]

    weights = [max(0.1, float(source_weights.get(name, 1.0) or 1.0))
               for name, _group in by_source]
    weighted_sizes = [len(group) * weight
                      for (_name, group), weight in zip(by_source, weights)]
    total_weighted = sum(weighted_sizes) or 1.0
    floor = max(1, min(10, max_test // (len(by_source) * 4)))
    quota = {i: max(floor, int(max_test * weighted_sizes[i] / total_weighted))
             for i in range(len(by_source))}

    # Fix overshoot once floored, then top up from whichever groups still have
    # untaken links.
    while sum(quota.values()) > max_test:
        i = max(quota, key=lambda k: quota[k])
        if quota[i] <= floor:
            break
        quota[i] -= 1
    for i in range(len(by_source)):
        if sum(quota.values()) >= max_test:
            break
        if quota[i] < len(by_source[i][1]):
            quota[i] += 1

    use_scheme_weights = any(abs(float(w) - 1.0) > 0.01
                             for w in scheme_weights.values())
    picked: list = []
    for i, (_name, group) in enumerate(by_source):
        if use_scheme_weights:
            picked.extend(_weighted_spread(group, quota[i], scheme_weights))
        else:
            picked.extend(_spread(group, quota[i]))

    logger.info("testing %d links shared across %d sources (%s)",
                len(picked), len(by_source),
                ", ".join("%d/%d" % (quota[i], len(g))
                          for i, (_n, g) in enumerate(by_source)))
    return picked[:max_test]

def _spread(group: list, count: int) -> list:
    """`count` links taken evenly through the source, not from its front.

    Feeds are usually grouped by protocol or by provider, so a prefix is a
    biased sample: the tail of a source can be a whole transport the front has
    none of.
    """
    if count <= 0:
        return []
    if count >= len(group):
        return list(group)
    step = len(group) / count
    return [group[min(len(group) - 1, int(i * step))] for i in range(count)]


def _renderable_singbox(link) -> bool:
    try:
        link.to_singbox()
    except Exception:                       # noqa: BLE001 — any refusal disqualifies
        return False
    return True


def _renderable_xray(link) -> bool:
    if not xray_builder.can_render(link):
        return False
    try:
        xray_builder.to_xray(link)
    except Exception:                       # noqa: BLE001 — one bad link must not poison the pool
        return False
    return True


def _publish_xray(links, binary: str, path: str, socks_port: int | None, *,
                  test_url: str) -> bool:
    """Stage, validate, swap — the same order, for the other core."""
    if socks_port is None or not links:
        return False

    try:
        config = xray_builder.build(links, socks_port=socks_port, test_url=test_url)
    except LinkError as exc:
        logger.error("xray could not render this pool: %s", exc)
        return False
    staged = staged_name(path)
    xray_builder.write_atomic(config, staged)
    ok, why = config_builder.validate_xray(binary, staged)
    if not ok:
        logger.error("xray rejected the built config: %s", why)
        _unlink(staged)
        return False

    os.replace(staged, path)
    logger.info("published an xray config with %d configs", len(links))
    return True


def staged_name(path: str) -> str:
    """A sibling path that still ends in `.json`.

    Xray picks the config format from the file extension and refuses anything
    it does not recognise, so a staged file called `xray.json.staged` is
    rejected as "failed to get format" even when its contents are perfect.
    """
    stem = path[:-len(".json")] if path.endswith(".json") else path
    return stem + ".staged.json"


def _unlink(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass
