"""Management panel: authenticated HTTP API + embedded single-page UI.

Runs in a daemon thread inside the gateway process. The gateway loop and the
panel thread share state through ``Store`` (locked JSON) and through a few
callbacks scheduled onto the asyncio loop, so neither ever blocks the other.
"""
from __future__ import annotations

import asyncio
import base64
import collections
import copy
import hashlib
import hmac
import json
import logging
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from html import escape as html_escape

from .binaries import ensure_sing_box
from . import accounts
from . import cloudflare
from . import geo
from . import networks
from . import telegram_proxy
from .links import blocked_target_reason, parse_link
from .local_probe import proxy_fetch
from . import xray as xray_builder
from .panel_ui import ACCOUNT_PAGE, LOCAL_CLIENT_PAGE, PAGE
from .store import (Store, local_result_connected, local_result_good,
                    local_result_stable, pool_from_config_file)
from .tester import response_ok

logger = logging.getLogger("proxgate.panel")

_AUTH_FAIL_LIMIT = 30
_AUTH_FAIL_WINDOW_S = 300.0
_AUTH_BLOCK_S = 300.0
_ACCOUNT_FAIL_LIMIT = 10
_ACCOUNT_FAIL_WINDOW_S = 600.0
_ACCOUNT_BLOCK_S = 600.0
_ACCOUNT_IP_LIMIT = 60
_GUEST_CREATE_LIMIT = 60
_GUEST_CREATE_WINDOW_S = 3600.0
_GUEST_CREATE_BLOCK_S = 3600.0
_PREFIX_RE = re.compile(r"^/[A-Za-z0-9._~/-]*$")


def _enrich_location(entry: dict) -> dict:
    out = dict(entry)
    country = geo.normalize_country(out.get("country"))
    out["country"] = country
    region = out.get("region")
    out["region"] = geo.normalize_region(region) if region else geo.region_for(country)
    return out


def _region_counts(entries: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        region = _enrich_location(entry).get("region") or "unknown"
        counts[region] = counts.get(region, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def _local_base_connected(entry: dict) -> bool:
    return local_result_connected(entry)


def _local_category_counts(stored: dict) -> dict:
    entries = [v for v in stored.values() if isinstance(v, dict)]
    return {
        "ok": sum(1 for e in entries if e.get("ok")),
        "total": len(entries),
        "connected": sum(1 for e in entries if _local_base_connected(e)),
        "fast": sum(1 for e in entries if e.get("fast")),
        "stable": sum(1 for e in entries if local_result_stable(e)),
        "good": sum(1 for e in entries if local_result_good(e)),
        "google": sum(1 for e in entries if _local_base_connected(e) and e.get("google_ok")),
        "gemini": sum(1 for e in entries if _local_base_connected(e) and e.get("gemini_ok")),
        "success": sum(1 for e in entries if e.get("ok")),
        "clean_ip": sum(
            1 for e in entries
            if _local_base_connected(e) and (e.get("cf_variant") or e.get("clean_ip"))
        ),
        "sni_blocked": sum(1 for e in entries if e.get("sni_blocked")),
        "sni_ok": sum(1 for e in entries if e.get("sni_ok") is True),
        "cf_variant": sum(1 for e in entries if e.get("cf_variant")),
    }


class RingLogHandler(logging.Handler):
    """Keep the last N formatted log lines for the panel's logs view."""

    def __init__(self, capacity: int = 500):
        super().__init__()
        self._lines: collections.deque[str] = collections.deque(maxlen=capacity)
        self._lock = threading.Lock()
        self.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)-7s %(name)s: %(message)s",
            datefmt="%H:%M:%S",
        ))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record)
        except Exception:                          # noqa: BLE001
            return
        with self._lock:
            self._lines.append(line)

    def tail(self, lines: int = 200) -> list[str]:
        with self._lock:
            items = list(self._lines)
        return items[-lines:]


class PanelController:
    """Everything the HTTP layer needs, independent of sockets (unit-testable)."""

    def __init__(self, *, config_path: str, store: Store, singbox, xray,
                 loop: asyncio.AbstractEventLoop, started_at: float,
                 refresh_cb, restart_cb, read_config, write_config,
                 validate_config, health_hint_cb, initial_settings: dict,
                 ring: RingLogHandler | None = None,
                 probe_token: str = "", public_url: str = "",
                 proxy_refresh_cb=None, proxy_speed_cb=None):
        self.config_path = config_path
        self.store = store
        self.singbox = singbox
        self.xray = xray
        self.loop = loop
        self.started_at = started_at
        self.probe_token = probe_token or ""
        self.public_url = public_url or ""
        self._proxy_refresh_cb = proxy_refresh_cb
        self._proxy_speed_cb = proxy_speed_cb
        self._refresh_cb = refresh_cb
        self._restart_cb = restart_cb
        self._read_config = read_config
        self._write_config = write_config
        self._validate_config = validate_config
        self._health_hint_cb = health_hint_cb
        self._fallback_settings = initial_settings
        self.ring = ring
        self._link_cache: collections.OrderedDict[str, object] = collections.OrderedDict()
        self._asset_lock = threading.Lock()
        self._sha_cache: dict = {}
        self._parse_cache: dict[str, dict] = {}
        self._parse_lock = threading.Lock()

    # -- helpers -------------------------------------------------------

    def _settings(self) -> dict:
        try:
            return self._read_config(self.config_path)
        except Exception:                          # noqa: BLE001
            return self._fallback_settings

    def _core_info(self, core) -> dict:
        if core is None:
            return {"configured": False, "running": False, "binary": "", "config_path": ""}
        running = bool(core.running())
        return {
            "configured": True,
            "running": running,
            "binary": core.binary,
            "config_path": core.config_path,
            "pid": getattr(core.proc, "pid", None) if running else None,
        }

    # -- API surface ---------------------------------------------------

    def status(self) -> dict:
        settings = self._settings()
        snap = self.store.panel_core()
        pool = snap.get("pool") or {"singbox": [], "xray": []}
        singbox_pool = [_enrich_location(e) for e in (pool.get("singbox") or [])]
        xray_pool = [_enrich_location(e) for e in (pool.get("xray") or [])]
        if not singbox_pool and self.singbox is not None:
            singbox_pool = [_enrich_location(e) for e in pool_from_config_file(
                self.singbox.config_path, "singbox")]
        if not xray_pool and self.xray is not None:
            xray_pool = [_enrich_location(e) for e in pool_from_config_file(
                self.xray.config_path, "xray")]

        reports = snap.get("sources") or []
        yield_stats = self.store.yield_stats()
        source_yield = yield_stats.get("sources") or {}
        sources: list[dict] = []
        matched: set[str] = set()
        for src in settings.get("sources", []):
            report = next(
                (r for r in reports if r.get("url") == src.get("url") or r.get("name") == src.get("name")),
                None,
            )
            if report:
                matched.add(str(report.get("url") or report.get("name")))
            src_name = src.get("name") or src.get("url")
            yrow = source_yield.get(src_name) or {}
            sources.append({
                "name": src_name,
                "url": src.get("url"),
                "ok": report.get("ok") if report else None,
                "links": report.get("links") if report else None,
                "error": report.get("error") if report else "",
                "tested": yrow.get("tested", 0),
                "yield_ok": yrow.get("ok", 0),
                "yield_dead": yrow.get("dead", 0),
                "yield_rate": yrow.get("rate"),
            })
        for report in reports:
            key = str(report.get("url") or report.get("name"))
            if key not in matched:
                yrow = source_yield.get(str(report.get("name") or "")) or {}
                sources.append({**report, "configured": False,
                                "tested": yrow.get("tested", 0),
                                "yield_ok": yrow.get("ok", 0),
                                "yield_dead": yrow.get("dead", 0),
                                "yield_rate": yrow.get("rate")})

        last = snap.get("last_cycle")
        next_in = None
        if last and last.get("epoch") is not None:
            interval = max(60, int(settings["refresh_minutes"]) * 60)
            next_in = max(0, int(interval - (time.time() - float(last["epoch"]))))

        blacklist = list(snap.get("blacklist") or [])
        local_results = self.store.current_local_results() or {}
        local_summary = _local_category_counts(local_results)
        local_regions = _region_counts([
            _enrich_location(e) for e in local_results.values()
            if isinstance(e, dict) and _local_base_connected(e)
        ])
        local_clients = self.store.local_clients()
        server_memory = self.store.server_test_summary()
        return {
            "ok": True,
            "service": {
                "version": _version(),
                "build": os.environ.get("PROXGATE_BUILD", "dev"),
                "uptime_s": int(time.time() - self.started_at),
                "now": time.time(),
            },
            "listeners": {
                "socks_port": settings.get("socks_port"),
                "http_port": settings.get("http_port"),
                "xray_socks_port": settings.get("xray_socks_port"),
            },
            "settings": settings,
            "cores": {
                "singbox": self._core_info(self.singbox),
                "xray": self._core_info(self.xray),
            },
            "pool": {
                "singbox": singbox_pool,
                "xray": xray_pool,
            },
            "blacklist": blacklist,
            "blacklist_tags": sorted(
                i.get("tag") for i in blacklist if isinstance(i, dict) and i.get("tag")
            ),
            "sources": sources,
            "last_cycle": last,
            "history": list(snap.get("history") or []),
            "last_error": snap.get("last_error"),
            "cf_ips": list(snap.get("cf_ips") or []),
            "cf_scanned_at": snap.get("cf_scanned_at"),
            "local_summary": local_summary,
            "local_regions": local_regions,
            "local_last_run": snap.get("local_last_run") or self.store.last_local_run(),
            "local_clients": local_clients,
            "proxy_state": self.store.meta_get("proxy_state", {}) or {},
            "server_memory": server_memory,
            "yield": yield_stats,
            "region_summary": _region_counts(singbox_pool),
            "probe_token": self.probe_token,
            "public_url": self.public_url,
            "next_refresh_in_s": next_in,
            "refresh_minutes": settings.get("refresh_minutes"),
        }

    def logs(self, lines: int = 200) -> list[str]:
        lines = max(1, min(1000, int(lines)))
        if self.ring is None:
            return []
        return self.ring.tail(lines)

    def trigger_refresh(self) -> dict:
        self._refresh_cb()
        logger.info("panel requested an immediate refresh")
        return {"ok": True, "message": "درخواست رفرش فوری ثبت شد"}

    def restart_cores(self) -> dict:
        future = asyncio.run_coroutine_threadsafe(self._restart_cb(), self.loop)
        try:
            result = future.result(timeout=45)
        except Exception as exc:                   # noqa: BLE001
            logger.error("panel restart failed: %s", exc)
            return {"ok": False, "error": str(exc)}
        logger.info("panel restarted cores: %s", result)
        return {"ok": True, "cores": result}

    def test_egress(self) -> dict:
        settings = self._settings()
        port = int(settings["http_port"])
        url = str(settings["test_url"])
        proxy = "http://127.0.0.1:%d" % port
        started = time.monotonic()
        res = proxy_fetch("127.0.0.1", port, url, 15.0, max_bytes=0)
        latency = round((time.monotonic() - started) * 1000.0, 1)
        code = res["status"]
        if res["error"] and not code:
            return {
                "ok": False,
                "status_code": None,
                "latency_ms": latency,
                "url": url,
                "proxy": proxy,
                "error": res["error"],
            }
        ok, why = response_ok(code)
        return {
            "ok": ok,
            "status_code": code,
            "latency_ms": latency,
            "url": url,
            "proxy": proxy,
            "error": why,
        }

    def get_config(self) -> dict:
        settings = self._settings()
        return {"ok": True, "config": settings}

    def save_config(self, payload) -> dict:
        clean = self._validate_config(payload)
        saved = self._write_config(self.config_path, clean)
        self._fallback_settings = saved
        try:
            self._health_hint_cb(saved)
        except Exception:                          # noqa: BLE001
            pass
        logger.info("panel updated configuration (%d source(s))", len(saved.get("sources", [])))
        return {"ok": True, "config": saved,
                "message": "ذخیره شد؛ در سیکل بعدی اعمال می‌شود"}

    def blacklist_add(self, tag: str, label: str = "") -> dict:
        items = self.store.add_blacklist(tag, label)
        logger.info("panel blacklisted config %s", tag)
        return {"ok": True, "blacklist": items}

    def blacklist_remove(self, tag: str) -> dict:
        items = self.store.remove_blacklist(tag)
        logger.info("panel removed config %s from blacklist", tag)
        return {"ok": True, "blacklist": items}

    # -- local (Iran / laptop) probe -----------------------------------

    def _cached_link_info(self, raw: str) -> dict:
        """Lightweight parse metadata (no outbound/profile payloads).

        Profiles are built only for the batch actually returned to a local
        agent; caching 4000+ full profiles here cost ~100MB RSS.
        """
        with self._parse_lock:
            cached = self._parse_cache.get(raw)
        if cached is not None:
            return cached
        info: dict
        try:
            link = parse_link(raw)
        except Exception:                          # noqa: BLE001 — bad raw line in harvest
            info = {"skip": "parse"}
        else:
            if blocked_target_reason(link.server):
                info = {"skip": "blocked"}
            else:
                try:
                    link.to_singbox()              # validation only; discard profile
                except Exception:                  # noqa: BLE001 — xray-only (xhttp etc.)
                    info = {"skip": "xray"}
                else:
                    info = {
                        "scheme": link.scheme,
                        "server": link.server,
                        "port": link.port,
                        "transport": link.transport,
                        "tls": bool(link.tls),
                        "raw": link.raw,
                        "sni": link.sni or "",
                        "host": link.host or "",
                        "cf_fronted": cloudflare.is_cf_fronted(link),
                    }
        with self._parse_lock:
            if len(self._parse_cache) > 6000:
                self._parse_cache.clear()
            self._parse_cache[raw] = info
        return info

    def _link_for_render(self, raw: str):
        """Small LRU of parsed Link objects used to render returned batches."""
        with self._parse_lock:
            link = self._link_cache.get(raw)
            if link is not None:
                self._link_cache.move_to_end(raw)
                return link
        try:
            link = parse_link(raw)
        except Exception:                          # noqa: BLE001
            return None
        with self._parse_lock:
            if len(self._link_cache) >= 512:
                self._link_cache.popitem(last=False)
            self._link_cache[raw] = link
        return link

    def _render_profiles(self, raw: str) -> tuple[dict | None, dict | None]:
        link = self._link_for_render(raw)
        if link is None:
            return None, None
        try:
            profile = link.to_singbox()
        except Exception:                          # noqa: BLE001
            return None, None
        xray_profile = None
        if xray_builder.can_render(link):
            try:
                xray_profile = xray_builder.to_xray(link)
            except Exception:                      # noqa: BLE001
                xray_profile = None
        return profile, xray_profile

    def _render_variant_meta(self, item: dict, info: dict,
                             clean_values: list[str]) -> list[dict]:
        """Metadata for clean-IP variants of one Cloudflare-fronted item."""
        if not info.get("cf_fronted") or not clean_values:
            return []
        link = self._link_for_render(item["raw"])
        if link is None:
            return []
        out = []
        for ip in clean_values:
            variant = cloudflare.make_cf_link(link, ip)
            try:
                variant.to_singbox()               # validate, discard heavy dict
            except Exception:                      # noqa: BLE001
                continue
            out.append({
                "tag": variant.tag,
                "scheme": variant.scheme,
                "server": variant.server,
                "port": variant.port,
                "transport": variant.transport,
                "tls": bool(variant.tls),
                "in_server_pool": False,
                "server_latency_ms": None,
                "raw": variant.raw,
                "sni": variant.sni or "",
                "host": variant.host or "",
                "cf_fronted": True,
                "cf_variant": True,
                "variant_of": item["tag"],
                "clean_ip": ip,
            })
        return out

    def _candidate_entries(self) -> tuple[list[dict], dict]:
        pool = self.store.pool()
        pool_meta: dict[str, dict] = {}
        for core in ("singbox", "xray"):
            for entry in pool.get(core) or []:
                tag = entry.get("tag")
                if tag and tag not in pool_meta:
                    pool_meta[tag] = entry
        pool_raw = self.store.pool_raw()
        ordered: list[dict] = []
        seen: set[str] = set()
        for tag, raw in pool_raw.items():
            if tag and raw and tag not in seen:
                seen.add(tag)
                ordered.append({"tag": tag, "raw": raw, "in_pool": True})
        # Current harvest first. Historical server-test winners that are no
        # longer in any subscription used to be listed here too (2380+ stale
        # rows vs ~1200 current links); that crowded fresh links out of every
        # local probe run. Keep them only as a fallback when no harvest exists.
        harvest = self.store.candidates()
        for item in harvest:
            tag, raw = item.get("tag"), item.get("raw")
            if tag and raw and tag not in seen:
                seen.add(tag)
                ordered.append({"tag": tag, "raw": raw, "in_pool": tag in pool_meta})
        if not harvest:
            for tag, raw in self.store.server_ok_raw():
                if tag and raw and tag not in seen:
                    seen.add(tag)
                    ordered.append({"tag": tag, "raw": raw, "in_pool": tag in pool_meta})
        return ordered, pool_meta

    def _local_effective_client(self, client: str | None,
                                account_user: dict | None = None,
                                admin: bool = False) -> str:
        requested = str(client or "").strip()[:64]
        if "::" in requested:
            # profile keys are not valid client identifiers; accepting them
            # here would bypass the per-username ownership checks.
            raise accounts.AuthError("شناسهٔ پروفایل نامعتبر است")
        if account_user:
            uname = str(account_user.get("username") or "")
            if requested and accounts.username_key(requested) != accounts.username_key(uname):
                raise accounts.AuthError("دسترسی به پروفایل کاربر دیگر مجاز نیست")
            return uname
        if admin:
            return requested
        if requested:
            try:
                owner = self.store.find_user(requested)
            except accounts.AccountError:
                owner = None
            if owner and owner.get("is_registered"):
                raise accounts.AuthError(
                    "این پروفایل به یک حساب ثبت‌شده تعلق دارد؛ ابتدا وارد شوید")
        return requested

    @staticmethod
    def _profile_owner(profile_key: str) -> str:
        return str(profile_key or "").split("::", 1)[0]

    def _profile_access_allowed(self, profile_key: str,
                                account_user: dict | None = None,
                                admin: bool = False) -> bool:
        """Whether this caller may read/write a local or proxy profile.

        The public probe token is not an identity: it must never expose a
        profile that belongs to a registered account (only that account's
        session, or an admin, may touch those profiles).
        """
        key = str(profile_key or "")
        if not key or admin:
            return True
        owner = self._profile_owner(key)
        if not owner:
            return True
        if account_user:
            return accounts.username_key(owner) == accounts.username_key(
                str(account_user.get("username") or ""))
        try:
            user = self.store.find_user(owner)
        except accounts.AccountError:
            user = None
        return not bool(user and user.get("is_registered"))

    def _require_profile_access(self, profile_key: str,
                                account_user: dict | None = None,
                                admin: bool = False) -> None:
        if self._profile_access_allowed(profile_key, account_user, admin):
            return
        if account_user:
            raise accounts.AuthError("دسترسی به پروفایل کاربر دیگر مجاز نیست")
        raise accounts.AuthError(
            "این پروفایل به یک حساب ثبت‌شده تعلق دارد؛ ابتدا وارد شوید")

    def local_candidates(self, limit: int = 50, offset: int = 0,
                         client: str | None = None, force: bool = False,
                         network: str | None = None,
                         account_user: dict | None = None,
                         admin: bool = False,
                         include_server_dead: bool = False) -> dict:
        settings = self._settings()
        test_url = str(settings.get("test_url") or "https://www.gstatic.com/generate_204")
        retest_minutes = max(1, int(settings.get("retest_ok_minutes", 180)))
        client_key = self._local_effective_client(client, account_user, admin)
        net = networks.normalize_network(network)
        profile_key = networks.profile_key(client_key, net) if client_key else ""
        local_map = (
            self.store.local_results(client_key, net, strict=True)
            if (client_key and not force) else {}
        )
        now = time.time()
        client_dead: set[str] = set()
        client_cached: set[str] = set()
        client_due: set[str] = set()
        for tag, entry in local_map.items():
            if not isinstance(entry, dict):
                continue
            try:
                tested_epoch = float(entry.get("tested_epoch") or 0)
            except (TypeError, ValueError):
                tested_epoch = 0.0
            recent = now - tested_epoch < retest_minutes * 60
            if _local_base_connected(entry):
                if recent:
                    client_cached.add(tag)
                else:
                    client_due.add(tag)
            elif entry.get("ok"):
                # Legacy ping-only / incomplete speed records are not dead:
                # keep them eligible for a real payload retest instead of
                # permanently hiding them. Old ones (tested_epoch=0 or older
                # than the normal TTL) are due immediately.
                if recent and tested_epoch > 0:
                    client_cached.add(tag)
                else:
                    client_due.add(tag)
            else:
                client_dead.add(tag)
        entries, pool_meta = self._candidate_entries()
        server_dead = self.store.server_dead_tags()
        cf_ips = self.store.cf_ips()
        clean_values = cloudflare.clean_ip_values(cf_ips, limit=2)
        # Metadata-only pass (cheap, no profiles); profiles are rendered only
        # for the returned batch below.
        valid: list[dict] = []
        variant_count = 0
        skipped_xray = 0
        skipped_blocked = 0
        skipped_client_dead = 0
        skipped_client_cached = 0
        skipped_server_dead = 0
        included_server_dead = 0
        for item in entries:
            tag = item["tag"]
            if client_key and tag in client_dead:
                skipped_client_dead += 1
                continue
            if client_key and tag in client_cached:
                skipped_client_cached += 1
                continue
            info = self._cached_link_info(item["raw"])
            skip = info.get("skip")
            if skip == "parse":
                continue
            if skip == "blocked":
                skipped_blocked += 1
                continue
            if skip == "xray":
                skipped_xray += 1
                continue
            if tag in server_dead and not include_server_dead:
                skipped_server_dead += 1
            else:
                if tag in server_dead:
                    included_server_dead += 1
                meta = pool_meta.get(tag) or {}
                valid.append({
                    "tag": tag,
                    "scheme": info["scheme"],
                    "server": info["server"],
                    "port": info["port"],
                    "transport": info["transport"],
                    "tls": info["tls"],
                    "in_server_pool": bool(item.get("in_pool")),
                    "server_latency_ms": meta.get("latency_ms"),
                    "raw": info["raw"],
                    "sni": info.get("sni") or "",
                    "host": info.get("host") or "",
                    "cf_fronted": bool(info.get("cf_fronted")),
                    "cf_variant": False,
                    "variant_of": "",
                    "clean_ip": "",
                    "server_dead": bool(tag in server_dead),
                })
            for vmeta in self._render_variant_meta(item, info, clean_values):
                if vmeta["tag"] in server_dead and not include_server_dead:
                    skipped_server_dead += 1
                    continue
                if vmeta["tag"] in server_dead:
                    included_server_dead += 1
                    vmeta = dict(vmeta)
                    vmeta["server_dead"] = True
                if client_key and vmeta["tag"] in client_dead:
                    skipped_client_dead += 1
                    continue
                if client_key and vmeta["tag"] in client_cached:
                    skipped_client_cached += 1
                    continue
                valid.append(vmeta)
                variant_count += 1
        if client_key and client_due:
            due = [v for v in valid if v["tag"] in client_due]
            valid = due + [v for v in valid if v["tag"] not in client_due]
        offset = max(0, int(offset))
        limit = max(1, min(500, int(limit)))
        batch: list[dict] = []
        for meta_item in valid[offset:offset + limit]:
            profile, xray_profile = self._render_profiles(meta_item["raw"])
            if profile is None:
                continue
            entry = dict(meta_item)
            entry["profile"] = profile
            entry["xray_profile"] = xray_profile
            batch.append(entry)
        return {
            "ok": True,
            "test_url": test_url,
            "client": client_key,
            "network": net,
            "network_label": networks.network_label(net),
            "profile": profile_key,
            "retest_ok_minutes": retest_minutes,
            "total": len(valid),
            "retest_due": len([v for v in valid if v["tag"] in client_due]),
            "offset": offset,
            "limit": len(batch),
            "xray_only_skipped": skipped_xray,
            "blocked_targets_skipped": skipped_blocked,
            "skipped_client_dead": skipped_client_dead,
            "skipped_client_cached": skipped_client_cached,
            "skipped_server_dead": skipped_server_dead,
            "include_server_dead": bool(include_server_dead),
            "included_server_dead": included_server_dead,
            "cf_ips": cf_ips[:6],
            "clean_ip_variants": variant_count,
            "candidates": batch,
        }

    def local_retest_candidates(self, client: str | None = None,
                                network: str | None = None,
                                profile: str | None = None,
                                before: str | float | None = None,
                                limit: int = 50, offset: int = 0,
                                account_user: dict | None = None,
                                admin: bool = False,
                                include_server_dead: bool = False) -> dict:
        """Return previously successful local configs for a re-test run.

        Only entries with ``tested_epoch`` older than ``before`` are returned,
        oldest first. Recording results updates ``tested_epoch``, so fetching
        again with the same ``before`` naturally returns the next batch until
        every previous success has been re-tested (healthy ones stay, failed
        ones drop out of the success list/exports).
        """
        settings = self._settings()
        test_url = str(settings.get("test_url") or "https://www.gstatic.com/generate_204")
        before_val: float | None = None
        if before is not None and str(before).strip() != "":
            try:
                before_val = float(before)
            except (TypeError, ValueError):
                raise ValueError("before must be a number") from None
        client = self._local_effective_client(client, account_user, admin)
        if account_user:
            profile = None
        chosen, chosen_row = self._resolve_local_profile(
            profile, client, network, account_user=account_user, admin=admin)
        stored = self.store.local_results(profile=chosen) if chosen else {}
        entries, _ = self._candidate_entries()
        raw_by_tag = self._local_raw_by_tag(entries)
        server_dead = self.store.server_dead_tags()
        for tag, stored_entry in stored.items():
            if isinstance(stored_entry, dict) and stored_entry.get("raw"):
                raw_by_tag.setdefault(tag, str(stored_entry["raw"]))
        success_entries = [
            (tag, entry) for tag, entry in stored.items()
            if isinstance(entry, dict) and entry.get("ok")
        ]
        total_success = len(success_entries)
        eligible: list[tuple[str, dict, str, dict]] = []
        skipped_no_raw = 0
        skipped_xray = 0
        skipped_server_dead = 0
        for tag, entry in success_entries:
            try:
                tested_epoch = float(entry.get("tested_epoch") or 0)
            except (TypeError, ValueError):
                tested_epoch = 0.0
            if before_val is not None and tested_epoch >= before_val:
                continue
            if tag in server_dead and not include_server_dead:
                skipped_server_dead += 1
                continue
            raw = raw_by_tag.get(tag)
            if not raw:
                skipped_no_raw += 1
                continue
            info = self._cached_link_info(raw)
            skip = info.get("skip")
            if skip == "xray":
                skipped_xray += 1
                continue
            if skip:
                continue
            eligible.append((tag, entry, raw, info))
        eligible.sort(key=lambda item: (
            float(item[1].get("tested_epoch") or 0), item[0]))
        offset = max(0, int(offset))
        limit = max(1, min(500, int(limit)))
        batch = eligible[offset:offset + limit]
        candidates: list[dict] = []
        for tag, entry, raw, info in batch:
            candidates.append({
                "tag": tag,
                "scheme": info["scheme"],
                "server": info["server"],
                "port": info["port"],
                "transport": info["transport"],
                "tls": bool(info["tls"]),
                "in_server_pool": False,
                "server_latency_ms": None,
                "profile": (self._render_profiles(info.get("raw") or raw)[0] or {}),
                "raw": info.get("raw") or raw,
                "sni": info.get("sni") or "",
                "host": info.get("host") or "",
                "cf_fronted": bool(info.get("cf_fronted")),
                "cf_variant": bool(entry.get("cf_variant")),
                "variant_of": str(entry.get("variant_of") or ""),
                "clean_ip": str(entry.get("clean_ip") or ""),
            })
        device = chosen_row.get("client") if chosen_row else (client or "")
        net = chosen_row.get("network") if chosen_row else networks.normalize_network(network)
        return {
            "ok": True,
            "test_url": test_url,
            "client": device or chosen,
            "network": net or "unknown",
            "network_label": networks.network_label(net),
            "profile": chosen,
            "total_success": total_success,
            "total": len(eligible),
            "offset": offset,
            "limit": len(candidates),
            "before": before_val,
            "skipped_no_raw": skipped_no_raw,
            "skipped_xray": skipped_xray,
            "skipped_server_dead": skipped_server_dead,
            "cf_ips": self.store.cf_ips()[:6],
            "clean_ip_variants": 0,
            "candidates": candidates,
        }

    def local_record_results(self, payload, *, account_user: dict | None = None,
                             admin: bool = False, guest_token: str = "") -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        network = payload.get("network")
        if account_user:
            client = str(account_user.get("username") or "").strip()[:64]
            if not client:
                raise accounts.AuthError("نشست کاربر معتبر نیست")
        else:
            client = str(payload.get("username") or payload.get("client") or "local").strip()[:64] or "local"
            client = self._local_effective_client(client, None, admin)
        device_id = str(payload.get("device_id") or "").strip()[:64]
        if not device_id and account_user:
            device_id = str(account_user.get("session_device_id") or "").strip()[:64]
        device_name = str(payload.get("device_name") or "").strip()[:64]
        if not device_id:
            device_id = accounts.normalize_device_id(
                "", fallback_seed=device_name or client)
        if not device_name:
            device_name = accounts.normalize_device_name(
                payload.get("client") or device_name, fallback=client)
        if account_user:
            self.store.add_device(account_user["id"], device_id, device_name, network)
        else:
            try:
                token = str(guest_token or payload.get("guest_token") or "").strip()
                self.store.ensure_guest(client, device_id, device_name, network,
                                        guest_token=token, require_token=False,
                                        issue_token=False)
            except accounts.UsernameTaken as exc:
                raise accounts.AuthError(str(exc)) from None
            except accounts.AuthError:
                raise
            except accounts.AccountError:
                # Legacy free-form client labels stay accepted for guest mode.
                pass
        items = payload.get("results")
        if not isinstance(items, list):
            raise ValueError("results must be a list")
        if len(items) > 1000:
            raise ValueError("too many results in one request (max 1000)")
        # Resolve raw share links so successful local configs keep their raw
        # link for later copy/QR/retest even after subscriptions move on.
        try:
            entries, _meta = self._candidate_entries()
            raw_by_tag = self._local_raw_by_tag(entries)
        except Exception:                          # noqa: BLE001
            raw_by_tag = {}
        try:
            existing_stored = self.store.local_results(
                client=client, network=network, strict=True)
        except Exception:                          # noqa: BLE001
            existing_stored = {}
        for tag, existing in (existing_stored or {}).items():
            if isinstance(existing, dict) and existing.get("raw"):
                raw_by_tag.setdefault(tag, str(existing["raw"]))
        clean: list[dict] = []
        for item in items:
            if not isinstance(item, dict) or not str(item.get("tag") or "").strip():
                continue
            tag = str(item["tag"]).strip()
            if item.get("ok") and not item.get("raw"):
                raw = raw_by_tag.get(tag)
                if raw:
                    item = dict(item)
                    item["raw"] = raw
            entry = {
                "tag": str(item["tag"]).strip()[:80],
                "ok": bool(item.get("ok")),
                "latency_ms": item.get("latency_ms"),
                "speed_mbps": item.get("speed_mbps"),
                "speed_bytes": item.get("speed_bytes"),
                "speed_ok": item.get("speed_ok"),
                "speed_error": item.get("speed_error"),
                "google_ok": item.get("google_ok"),
                "gemini_ok": item.get("gemini_ok"),
                "gemini_api_ok": item.get("gemini_api_ok"),
                "gemini_web_ok": item.get("gemini_web_ok"),
                "gemini_method": item.get("gemini_method"),
                "gemini_error": item.get("gemini_error"),
                "connected": item.get("connected"),
                "fast": item.get("fast"),
                "stable": item.get("stable"),
                "good": item.get("good"),
                "good_speed_mbps": item.get("good_speed_mbps"),
                "good_sample_bytes": item.get("good_sample_bytes"),
                "good_cycle2_ok": item.get("good_cycle2_ok"),
                "good_jitter_ms": item.get("good_jitter_ms"),
                "stability_attempts": item.get("stability_attempts"),
                "stability_success": item.get("stability_success"),
                "stability_ratio": item.get("stability_ratio"),
                "stability_jitter_ms": item.get("stability_jitter_ms"),
                "stability_latencies_ms": item.get("stability_latencies_ms"),
                "stability_errors": item.get("stability_errors"),
                "country": item.get("country"),
                "error": str(item.get("error") or "")[:160],
                "scheme": item.get("scheme"),
                "server": item.get("server"),
                "port": item.get("port"),
                "sni": item.get("sni"),
                "host": item.get("host"),
                "cf_fronted": item.get("cf_fronted"),
                "cf_variant": item.get("cf_variant"),
                "variant_of": item.get("variant_of"),
                "clean_ip": item.get("clean_ip"),
                "sni_ok": item.get("sni_ok"),
                "sni_blocked": item.get("sni_blocked"),
                "sni_status": item.get("sni_status"),
                "sni_error": str(item.get("sni_error") or "")[:160],
                "sni_ip": item.get("sni_ip"),
            }
            raw_link = str(item.get("raw") or "").strip()
            if entry.get("ok") and raw_link:
                entry["raw"] = raw_link[:8192]
            clean.append(entry)
        summary = self.store.record_local_results(
            client, clean, network,
            user_id=account_user["id"] if account_user else None,
            device_id=device_id, device_name=device_name, username=client)
        logger.info("panel stored %d local-probe results from %s/%s (%d working)",
                    summary["stored"], summary["client"], summary["network"], summary["ok"])
        return {"ok": True, "stored": summary["stored"],
                "working": summary["ok"], "last_run": summary["last_run"],
                "client": summary["client"], "network": summary["network"],
                "network_label": networks.network_label(summary["network"]),
                "profile": summary["profile"],
                "username": client, "device_id": device_id,
                "device_name": device_name,
                "account": bool(account_user),
                "registered": bool(account_user)}

    def _resolve_local_profile(self, profile: str | None = None,
                               client: str | None = None,
                               network: str | None = None, *,
                               account_user: dict | None = None,
                               admin: bool = False) -> tuple[str, dict | None]:
        clients = self.store.local_clients()
        all_by_key = {row["key"]: row for row in clients}
        allowed = [row for row in clients
                   if self._profile_access_allowed(row.get("key") or "",
                                                   account_user, admin)]
        by_key = {row["key"]: row for row in allowed}
        if profile:
            if profile in by_key:
                return profile, by_key[profile]
            if profile in all_by_key:
                self._require_profile_access(profile, account_user, admin)
        if client:
            key = networks.profile_key(client, network)
            if key in by_key:
                return key, by_key[key]
            if key in all_by_key:
                self._require_profile_access(key, account_user, admin)
            if network in (None, "") and key not in all_by_key:
                def _matches(row: dict) -> bool:
                    row_key = str(row.get("key") or "")
                    return (row.get("client") == client
                            or row.get("username") == client
                            or row_key == client
                            or row_key.startswith(client + "::"))

                matches = [row for row in allowed if _matches(row)]
                if matches:
                    matches.sort(
                        key=lambda row: float(
                            ((row.get("last_run") or {}).get("epoch")) or 0),
                        reverse=True,
                    )
                    return matches[0]["key"], matches[0]
            return key, None
        if allowed:
            return allowed[0]["key"], allowed[0]
        return "", None

    def local_results_view(self, client: str | None = None,
                           network: str | None = None,
                           profile: str | None = None,
                           only: str | None = None,
                           account_user: dict | None = None,
                           admin: bool = False) -> dict:
        only_key = str(only or "").strip().lower()
        if only_key not in ("", "success", "ok", "connected", "failed"):
            raise ValueError("only must be success, connected or failed")
        last_local_run = self.store.last_local_run()
        clients = self.store.local_clients()
        client = self._local_effective_client(client, account_user, admin)
        if account_user:
            profile = None
        clients = [c for c in clients
                   if self._profile_access_allowed(c.get("key") or "",
                                                   account_user, admin)]
        chosen, chosen_row = self._resolve_local_profile(
            profile, client, network, account_user=account_user, admin=admin)
        stored = self.store.local_results(profile=chosen) if chosen else {}
        items = []
        for entry in stored.values():
            if isinstance(entry, dict):
                public = _enrich_location(entry)
                public.pop("raw", None)          # never expose raw links here
                items.append(public)
        items.sort(key=lambda r: (
            not _local_base_connected(r),
            -(float(r["speed_mbps"]) if r.get("speed_mbps") is not None else -1.0),
            r.get("latency_ms") if r.get("latency_ms") is not None else 1e9,
            r.get("tag", ""),
        ))
        counts = _local_category_counts(stored)
        connected_items = [e for e in items if _local_base_connected(e)]
        region_counts: dict[str, int] = {}
        country_counts: dict[str, int] = {}
        for entry in connected_items:
            region = entry.get("region") or "unknown"
            region_counts[region] = region_counts.get(region, 0) + 1
            country = entry.get("country") or "unknown"
            country_counts[country] = country_counts.get(country, 0) + 1
        summary = {
            "tested": counts["total"],
            "ok": counts["ok"],
            "failed": counts["total"] - counts["ok"],
            "connected": counts["connected"],
            "fast": counts["fast"],
            "stable": counts.get("stable", 0),
            "good": counts.get("good", 0),
            "google": counts["google"],
            "gemini": counts["gemini"],
            "success": counts["ok"],
            "clean_ip": counts.get("clean_ip", 0),
            "sni_blocked": counts.get("sni_blocked", 0),
            "sni_ok": counts.get("sni_ok", 0),
            "cf_variant": counts.get("cf_variant", 0),
            "regions": dict(sorted(region_counts.items(), key=lambda kv: -kv[1])),
            "countries": dict(sorted(country_counts.items(), key=lambda kv: -kv[1])),
        }
        if only_key in ("success", "ok"):
            items = [r for r in items if r.get("ok")]
        elif only_key == "connected":
            items = [r for r in items if _local_base_connected(r)]
        elif only_key == "failed":
            items = [r for r in items if not r.get("ok")]
        last_run = last_local_run
        if chosen_row:
            last_run = chosen_row.get("last_run") or last_run
        device = chosen_row.get("client") if chosen_row else (client or "")
        net = chosen_row.get("network") if chosen_row else networks.normalize_network(network)
        return {
            "ok": True,
            "profile": chosen,
            "client": device or chosen,
            "network": net or "unknown",
            "network_label": networks.network_label(net),
            "clients": clients,
            "last_run": last_run,
            "summary": summary,
            "only": only_key,
            "filtered": len(items),
            "results": items,
        }

    def _local_raw_by_tag(self, entries: list[dict] | None = None) -> dict[str, str]:
        if entries is None:
            entries, _ = self._candidate_entries()
        raw_by_tag = {item["tag"]: item["raw"] for item in entries}
        raw_by_tag.update(self.store.pool_raw())
        # Clean-IP alternatives are generated deterministically from the
        # current top edge IPs, so variant results can be exported/copied too.
        clean_values = cloudflare.clean_ip_values(self.store.cf_ips(), limit=2)
        if clean_values:
            for item in entries:
                info = self._cached_link_info(item["raw"])
                if not info.get("cf_fronted"):
                    continue
                link = self._link_for_render(item["raw"])
                if link is None:
                    continue
                for ip in clean_values:
                    variant = cloudflare.make_cf_link(link, ip)
                    if variant.raw:
                        raw_by_tag[variant.tag] = variant.raw
        return raw_by_tag

    def local_link(self, tag: str, *, account_user: dict | None = None,
                   admin: bool = False) -> dict:
        """Return the raw share link for one candidate/result tag.

        Used by the local GUI for per-config copy and QR generation; the tag
        is looked up in the same raw map that backs local exports (including
        clean-IP variants). Stored results are only read from profiles the
        caller may access.
        """
        tag = str(tag or "").strip()
        if not tag:
            raise ValueError("tag is required")
        entries, _ = self._candidate_entries()
        raw_by_tag = self._local_raw_by_tag(entries)
        raw = raw_by_tag.get(tag)
        if not raw:
            raw = self.store.local_result_raw(
                tag, allow_profile=lambda key: self._profile_access_allowed(
                    key, account_user, admin))
        if not raw:
            raise LookupError("config not found")
        info = self._cached_link_info(raw)
        return {"ok": True, "tag": tag, "raw": raw,
                "scheme": info.get("scheme", ""),
                "server": info.get("server", ""),
                "port": info.get("port", 0)}

    def _local_export_selection(self, category: str = "connected",
                                client: str | None = None,
                                region: str | None = None,
                                country: str | None = None,
                                network: str | None = None,
                                profile: str | None = None, *,
                                account_user: dict | None = None,
                                admin: bool = False) -> dict:
        raw_category = (category or "connected").lower()
        if raw_category in ("previous", "successful"):
            raw_category = "success"
        if raw_category not in ("all", "success", "connected", "fast",
                                "stable", "good", "google", "gemini", "clean_ip"):
            raise ValueError(
                "category must be all, success, connected, fast, stable, good, google, gemini or clean_ip")
        region_filter = None
        if region:
            region_filter = geo.normalize_region(region)
            if region_filter == "unknown":
                raise ValueError("unknown region")
        country_filter = geo.normalize_country(country) if country else ""
        if country and not country_filter:
            raise ValueError("country must be an ISO alpha-2 code")
        chosen, chosen_row = self._resolve_local_profile(
            profile, client, network, account_user=account_user, admin=admin)
        stored = self.store.local_results(profile=chosen) if chosen else {}
        entries, _ = self._candidate_entries()
        raw_by_tag = self._local_raw_by_tag(entries)
        for tag, stored_entry in stored.items():
            if isinstance(stored_entry, dict):
                stored_raw = stored_entry.get("raw")
                if stored_raw and tag not in raw_by_tag:
                    raw_by_tag[tag] = str(stored_raw)

        def matches(entry: dict) -> bool:
            if not isinstance(entry, dict):
                return False
            if raw_category in ("all", "success"):
                base_ok = bool(entry.get("ok"))
            elif raw_category == "stable":
                # Strict: repeatable tiny probes without a completed payload
                # sample are NOT stable. Old entries that only have probe
                # counts must be re-tested before they can be exported again.
                base_ok = local_result_stable(entry)
            elif raw_category == "good":
                base_ok = local_result_good(entry)
            else:
                base = _local_base_connected(entry)
                if raw_category == "connected":
                    base_ok = base
                elif raw_category == "fast":
                    base_ok = base and bool(entry.get("fast"))
                elif raw_category == "google":
                    base_ok = bool(base and entry.get("google_ok"))
                elif raw_category == "gemini":
                    base_ok = bool(base and entry.get("gemini_ok"))
                elif raw_category == "clean_ip":
                    base_ok = bool(base and (entry.get("cf_variant") or entry.get("clean_ip")))
                else:
                    base_ok = False
            if not base_ok:
                return False
            located = _enrich_location(entry)
            if region_filter and located.get("region") != region_filter:
                return False
            if country_filter and located.get("country") != country_filter:
                return False
            return True

        selected = [(tag, entry, _enrich_location(entry))
                    for tag, entry in stored.items() if matches(entry)]
        if raw_category == "stable":
            selected.sort(key=lambda pair: (
                -float(pair[1].get("stability_ratio") or 0.0),
                float(pair[1].get("stability_jitter_ms"))
                if pair[1].get("stability_jitter_ms") is not None else 1e9,
                float(pair[1].get("latency_ms"))
                if pair[1].get("latency_ms") is not None else 1e9,
                -(float(pair[1].get("speed_mbps"))
                  if pair[1].get("speed_mbps") is not None else -1.0),
                str(pair[0]),
            ))
        else:
            selected.sort(key=lambda pair: (
                -(float(pair[1].get("speed_mbps"))
                  if pair[1].get("speed_mbps") is not None else -1.0),
                float(pair[1].get("latency_ms"))
                if pair[1].get("latency_ms") is not None else 1e9,
                str(pair[0]),
            ))
        items: list[dict] = []
        seen_raw: set[str] = set()
        skipped_no_raw = 0
        for tag, entry, located in selected:
            raw = raw_by_tag.get(tag)
            if not raw:
                skipped_no_raw += 1
                continue
            if raw in seen_raw:
                continue
            seen_raw.add(raw)
            info = self._cached_link_info(raw)
            items.append({
                "tag": tag,
                "scheme": str(entry.get("scheme") or info.get("scheme") or ""),
                "server": str(entry.get("server") or info.get("server") or ""),
                "port": entry.get("port") or info.get("port") or 0,
                "raw": raw,
                "ok": bool(entry.get("ok")),
                "connected": bool(entry.get("connected")),
                "fast": bool(entry.get("fast")),
                "stable": bool(entry.get("stable")),
                "good": bool(entry.get("good")),
                "good_speed_mbps": entry.get("good_speed_mbps"),
                "good_sample_bytes": entry.get("good_sample_bytes"),
                "good_cycle2_ok": entry.get("good_cycle2_ok"),
                "good_jitter_ms": entry.get("good_jitter_ms"),
                "speed_ok": bool(entry.get("speed_ok")),
                "speed_bytes": entry.get("speed_bytes"),
                "speed_error": entry.get("speed_error") or "",
                "stability_attempts": entry.get("stability_attempts"),
                "stability_success": entry.get("stability_success"),
                "stability_ratio": entry.get("stability_ratio"),
                "stability_jitter_ms": entry.get("stability_jitter_ms"),
                "google_ok": entry.get("google_ok"),
                "gemini_ok": entry.get("gemini_ok"),
                "latency_ms": entry.get("latency_ms"),
                "speed_mbps": entry.get("speed_mbps"),
                "country": located.get("country") or "",
                "region": located.get("region") or "",
                "tested_epoch": entry.get("tested_epoch"),
                "at": entry.get("at"),
                "client": entry.get("client") or (chosen_row.get("client") if chosen_row else ""),
                "network": entry.get("network") or (chosen_row.get("network") if chosen_row else ""),
            })
        device = chosen_row.get("client") if chosen_row else (client or "")
        net = chosen_row.get("network") if chosen_row else networks.normalize_network(network)
        return {
            "category": raw_category,
            "region": region_filter or "",
            "country": country_filter,
            "profile": chosen,
            "client": device,
            "network": net or "unknown",
            "network_label": networks.network_label(net),
            "items": items,
            "skipped_no_raw": skipped_no_raw,
        }

    def local_export_items(self, category: str = "connected",
                           client: str | None = None,
                           region: str | None = None,
                           country: str | None = None,
                           network: str | None = None,
                           profile: str | None = None,
                           account_user: dict | None = None,
                           admin: bool = False) -> dict:
        client = self._local_effective_client(client, account_user, admin)
        if account_user:
            profile = None
        sel = self._local_export_selection(
            category, client, region, country, network, profile,
            account_user=account_user, admin=admin)
        return {
            "ok": True,
            "format": "items",
            "category": sel["category"],
            "region": sel["region"],
            "country": sel["country"],
            "profile": sel["profile"],
            "client": sel["client"],
            "network": sel["network"],
            "network_label": sel["network_label"],
            "count": len(sel["items"]),
            "skipped_no_raw": sel["skipped_no_raw"],
            "items": sel["items"],
        }

    def local_export(self, fmt: str = "base64", category: str = "connected",
                     client: str | None = None, region: str | None = None,
                     country: str | None = None, network: str | None = None,
                     profile: str | None = None,
                     account_user: dict | None = None,
                     admin: bool = False) -> dict:
        fmt = (fmt or "base64").lower()
        if fmt not in ("plain", "base64"):
            raise ValueError("format must be plain or base64")
        client = self._local_effective_client(client, account_user, admin)
        if account_user:
            profile = None
        sel = self._local_export_selection(
            category, client, region, country, network, profile,
            account_user=account_user, admin=admin)
        lines = [item["raw"] for item in sel["items"]]
        plain = "\n".join(lines) + ("\n" if lines else "")
        content = plain
        if fmt == "base64":
            content = base64.b64encode(plain.encode("utf-8")).decode("ascii")
        return {"ok": True, "format": fmt, "category": sel["category"],
                "region": sel["region"], "country": sel["country"],
                "profile": sel["profile"], "client": sel["client"],
                "network": sel["network"], "network_label": sel["network_label"],
                "count": len(lines), "content": content}

    # -- user accounts / devices / sync --------------------------------

    @staticmethod
    def _public_account(user: dict) -> dict:
        return {
            "id": user.get("id"),
            "username": str(user.get("username") or ""),
            "is_registered": bool(user.get("is_registered")),
            "created_at": user.get("created_at"),
            "updated_at": user.get("updated_at"),
        }

    @staticmethod
    def _account_device(payload: dict, fallback: str = "") -> tuple[str, str, str]:
        did_raw = str(payload.get("device_id") or "").strip()
        name_raw = str(payload.get("device_name") or payload.get("client") or "").strip()
        did = accounts.normalize_device_id(
            did_raw, fallback_seed=name_raw or fallback or "device")
        name = accounts.normalize_device_name(name_raw, fallback=fallback or did)
        net = networks.normalize_network(payload.get("network"))
        return did, name, net

    def account_username_available(self, username: str,
                                   exclude_user_id: int | None = None) -> dict:
        try:
            clean = accounts.validate_username(username)
            available = self.store.username_available(clean, exclude_user_id)
        except accounts.AccountError as exc:
            return {"ok": True, "username": str(username or "").strip(),
                    "available": False, "error": str(exc)}
        return {"ok": True, "username": clean, "available": bool(available)}

    def account_guest(self, payload: dict, *, guest_token: str = "") -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        username = str(payload.get("username") or payload.get("client") or "").strip()
        token = str(guest_token or payload.get("guest_token") or "").strip()
        device_id, device_name, network = self._account_device(payload)
        user = self.store.ensure_guest(
            username, device_id, device_name, network,
            guest_token=token, require_token=True, issue_token=True)
        issued = str(user.get("guest_token") or "")
        logger.info("guest identity ensured: %s (device %s)", user["username"], device_id)
        out = {
            "ok": True,
            "user": self._public_account(user),
            "registered": False,
            "device": user.get("device"),
            "profile": networks.profile_key(user["username"], network),
        }
        if issued:
            out["guest_token"] = issued
        return out

    def guest_rename(self, payload: dict, *, guest_token: str = "") -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        old_username = str(payload.get("old_username") or payload.get("client") or "").strip()
        new_username = str(payload.get("new_username") or payload.get("username") or "").strip()
        if not old_username:
            raise accounts.AccountError("نام کاربری فعلی لازم است")
        if not new_username:
            raise accounts.AccountError("نام کاربری جدید را وارد کنید")
        token = str(guest_token or payload.get("guest_token") or "").strip()
        device_id, device_name, network = self._account_device(payload, fallback=new_username)
        user = self.store.rename_guest(
            old_username, new_username, device_id, device_name, network,
            guest_token=token)
        issued = str(user.get("guest_token") or "")
        logger.info("guest username changed: %s -> %s", old_username, user["username"])
        out = {
            "ok": True,
            "user": self._public_account(user),
            "registered": False,
            "device": user.get("device"),
            "profile": networks.profile_key(user["username"], network),
        }
        if issued:
            out["guest_token"] = issued
        return out

    def account_register(self, payload: dict, *, guest_token: str = "") -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        username = str(payload.get("username") or payload.get("client") or "").strip()
        password = str(payload.get("password") or "")
        if not username:
            raise accounts.AccountError("نام کاربری را وارد کنید")
        if not password:
            raise accounts.AccountError("برای فعال‌سازی همگام‌سازی رمز عبور بگذارید")
        device_id, device_name, network = self._account_device(payload, fallback=username)
        token = str(guest_token or payload.get("guest_token") or "").strip()
        user = self.store.register_user(
            username, password, device_id, device_name, network,
            guest_token=token)
        session = self.store.create_session(user["id"], device_id)
        logger.info("account registered: %s (device %s)", user["username"], device_id)
        return {
            "ok": True,
            "user": self._public_account(user),
            "registered": True,
            "token": session["token"],
            "expires_at": session["expires_at"],
            "device": user.get("device"),
            "devices": self.store.list_devices(user["id"]),
            "profile": networks.profile_key(user["username"], network),
        }

    def account_login(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        username = str(payload.get("username") or payload.get("client") or "").strip()
        password = str(payload.get("password") or "")
        if not username or not password:
            raise accounts.AuthError("نام کاربری و رمز عبور را وارد کنید")
        user = self.store.verify_user_password(username, password)
        device_id, device_name, network = self._account_device(payload, fallback=user["username"])
        device = self.store.add_device(user["id"], device_id, device_name, network)
        session = self.store.create_session(user["id"], device_id)
        logger.info("account login: %s (device %s)", user["username"], device_id)
        return {
            "ok": True,
            "user": self._public_account(user),
            "registered": True,
            "token": session["token"],
            "expires_at": session["expires_at"],
            "device": device,
            "devices": self.store.list_devices(user["id"]),
            "profile": networks.profile_key(user["username"], network),
        }

    def account_logout(self, token: str) -> dict:
        removed = self.store.logout_token(token)
        return {"ok": True, "revoked": bool(removed)}

    def account_me(self, user: dict) -> dict:
        return {
            "ok": True,
            "user": self._public_account(user),
            "devices": self.store.list_devices(user["id"]),
        }

    def account_rename(self, user: dict, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        new_username = str(payload.get("username") or payload.get("new_username") or "").strip()
        updated = self.store.rename_user(user["id"], new_username)
        logger.info("account renamed: %s -> %s", user.get("username"), updated["username"])
        return {
            "ok": True,
            "user": self._public_account(updated),
            "devices": self.store.list_devices(user["id"]),
        }

    def account_change_password(self, user: dict, payload: dict, *,
                                keep_token: str = "") -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        old_password = str(payload.get("old_password") or payload.get("current_password") or "")
        new_password = str(payload.get("new_password") or payload.get("password") or "")
        if not old_password or not new_password:
            raise accounts.AccountError("رمز فعلی و رمز جدید لازم است")
        self.store.change_password(user["id"], old_password, new_password,
                                   keep_token=keep_token)
        logger.info("account password changed: %s", user.get("username"))
        return {"ok": True}

    def account_devices(self, user: dict) -> dict:
        return {"ok": True, "user": self._public_account(user),
                "devices": self.store.list_devices(user["id"])}

    def account_device_add(self, user: dict, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        device_id = str(payload.get("device_id") or "").strip()
        if not device_id:
            raise accounts.AccountError("شناسهٔ دستگاه (device_id) لازم است")
        device_id, device_name, network = self._account_device(payload, fallback=user["username"])
        device = self.store.add_device(user["id"], device_id, device_name, network)
        return {"ok": True, "device": device,
                "devices": self.store.list_devices(user["id"])}

    def account_device_rename(self, user: dict, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        device_id = str(payload.get("device_id") or "").strip()
        new_name = str(payload.get("device_name") or payload.get("name") or "").strip()
        if not device_id or not new_name:
            raise accounts.AccountError("شناسهٔ دستگاه و نام جدید لازم است")
        device = self.store.rename_device(user["id"], device_id, new_name)
        if device is None:
            raise accounts.AccountError("دستگاه پیدا نشد")
        return {"ok": True, "device": device,
                "devices": self.store.list_devices(user["id"])}

    def account_device_remove(self, user: dict, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        device_id = str(payload.get("device_id") or "").strip()
        if not device_id:
            raise accounts.AccountError("شناسهٔ دستگاه لازم است")
        removed = self.store.remove_device(user["id"], device_id)
        return {"ok": True, "removed": bool(removed),
                "devices": self.store.list_devices(user["id"])}

    def _account_profile_rows(self, user: dict) -> list[dict]:
        uname = str(user.get("username") or "")
        rows = self.store.local_clients()
        return [r for r in rows if r.get("key") == uname
                or str(r.get("key") or "").startswith(uname + "::")]

    def account_results_view(self, user: dict, network: str | None = None,
                             only: str | None = None) -> dict:
        uname = str(user.get("username") or "")
        if network:
            out = self.local_results_view(
                client=uname, network=network, only=only,
                account_user=user)
            out["account"] = True
            out["user"] = self._public_account(user)
            out["devices"] = self.store.list_devices(user["id"])
            return out
        only_key = str(only or "").strip().lower()
        if only_key not in ("", "success", "ok", "connected", "failed"):
            raise ValueError("only must be success, connected or failed")
        rows = self._account_profile_rows(user)
        merged: dict[str, dict] = {}
        for row in rows:
            stored = self.store.local_results(profile=row.get("key") or "")
            for tag, entry in stored.items():
                if not isinstance(entry, dict):
                    continue
                prev = merged.get(tag)
                try:
                    newer = prev is None or float(entry.get("tested_epoch") or 0) >= float(
                        (prev or {}).get("tested_epoch") or 0)
                except (TypeError, ValueError):
                    newer = prev is None
                if newer:
                    merged[tag] = entry
        items = []
        for entry in merged.values():
            if isinstance(entry, dict):
                public = _enrich_location(entry)
                public.pop("raw", None)
                items.append(public)
        items.sort(key=lambda r: (
            not _local_base_connected(r),
            -(float(r["speed_mbps"]) if r.get("speed_mbps") is not None else -1.0),
            r.get("latency_ms") if r.get("latency_ms") is not None else 1e9,
            r.get("tag", ""),
        ))
        counts = _local_category_counts(merged)
        connected_items = [e for e in items if _local_base_connected(e)]
        region_counts: dict[str, int] = {}
        country_counts: dict[str, int] = {}
        for entry in connected_items:
            region = entry.get("region") or "unknown"
            region_counts[region] = region_counts.get(region, 0) + 1
            country = entry.get("country") or "unknown"
            country_counts[country] = country_counts.get(country, 0) + 1
        summary = {
            "tested": counts["total"], "ok": counts["ok"],
            "failed": counts["total"] - counts["ok"],
            "connected": counts["connected"], "fast": counts["fast"],
            "stable": counts.get("stable", 0),
            "google": counts["google"], "gemini": counts["gemini"],
            "success": counts["ok"], "clean_ip": counts.get("clean_ip", 0),
            "sni_blocked": counts.get("sni_blocked", 0),
            "sni_ok": counts.get("sni_ok", 0),
            "cf_variant": counts.get("cf_variant", 0),
            "regions": dict(sorted(region_counts.items(), key=lambda kv: -kv[1])),
            "countries": dict(sorted(country_counts.items(), key=lambda kv: -kv[1])),
        }
        if only_key in ("success", "ok"):
            items = [r for r in items if r.get("ok")]
        elif only_key == "connected":
            items = [r for r in items if _local_base_connected(r)]
        elif only_key == "failed":
            items = [r for r in items if not r.get("ok")]
        last_run = None
        for row in rows:
            lr = row.get("last_run") or {}
            try:
                if isinstance(lr, dict) and (
                        last_run is None or float(lr.get("epoch") or 0)
                        > float(last_run.get("epoch") or 0)):
                    last_run = lr
            except (TypeError, ValueError):
                pass
        return {
            "ok": True,
            "profile": uname if rows else "",
            "client": uname,
            "network": "all",
            "network_label": "همه شبکه‌ها",
            "clients": rows,
            "last_run": last_run,
            "summary": summary,
            "only": only_key,
            "filtered": len(items),
            "results": items,
            "account": True,
            "user": self._public_account(user),
            "devices": self.store.list_devices(user["id"]),
        }

    def account_export(self, user: dict, fmt: str = "base64",
                       category: str = "connected",
                       network: str | None = None,
                       region: str | None = None,
                       country: str | None = None) -> dict:
        uname = str(user.get("username") or "")
        if network:
            out = self.local_export(
                fmt=fmt, category=category, client=uname,
                region=region, country=country, network=network,
                account_user=user)
            out["account"] = True
            out["user"] = self._public_account(user)
            out["devices"] = self.store.list_devices(user["id"])
            return out
        fmt = (fmt or "base64").lower()
        if fmt not in ("plain", "base64"):
            raise ValueError("format must be plain or base64")
        rows = self._account_profile_rows(user)
        if not rows:
            out = self.local_export(
                fmt, category, client=uname, region=region,
                country=country, network="unknown", account_user=user)
            out.update({"profile": "", "client": uname, "network": "all",
                        "network_label": "همه شبکه‌ها",
                        "account": True, "user": self._public_account(user),
                        "devices": self.store.list_devices(user["id"])})
            return out
        seen: set[str] = set()
        lines: list[str] = []
        norm: dict = {}
        for row in rows:
            part = self.local_export(
                "plain", category, client=uname, region=region,
                country=country, network=row.get("network") or "unknown",
                account_user=user)
            norm = part
            for line in str(part.get("content") or "").splitlines():
                line = line.strip()
                if line and line not in seen:
                    seen.add(line)
                    lines.append(line)
        plain = "\n".join(lines) + ("\n" if lines else "")
        content = plain
        if fmt == "base64":
            content = base64.b64encode(plain.encode("utf-8")).decode("ascii")
        return {
            "ok": True, "format": fmt, "category": norm.get("category", category),
            "region": norm.get("region", region or ""),
            "country": norm.get("country", country or ""),
            "profile": uname, "client": uname, "network": "all",
            "network_label": "همه شبکه‌ها", "count": len(lines),
            "content": content, "account": True,
            "user": self._public_account(user),
            "devices": self.store.list_devices(user["id"]),
        }

    def account_export_items(self, user: dict, category: str = "connected",
                             network: str | None = None,
                             region: str | None = None,
                             country: str | None = None) -> dict:
        uname = str(user.get("username") or "")
        if network:
            out = self.local_export_items(
                category=category, client=uname, region=region,
                country=country, network=network, account_user=user)
            out["account"] = True
            out["user"] = self._public_account(user)
            out["devices"] = self.store.list_devices(user["id"])
            return out
        rows = self._account_profile_rows(user)
        items: list[dict] = []
        seen: set[str] = set()
        skipped = 0
        norm: dict = {}
        for row in rows:
            part = self.local_export_items(
                category=category, client=uname, region=region,
                country=country, network=row.get("network") or "unknown",
                account_user=user)
            norm = part
            skipped += int(part.get("skipped_no_raw") or 0)
            for item in part.get("items") or []:
                raw = str(item.get("raw") or "")
                if raw and raw in seen:
                    continue
                if raw:
                    seen.add(raw)
                items.append(item)
        if not norm:
            norm = self.local_export_items(
                category=category, client=uname, region=region,
                country=country, network="unknown", account_user=user)
        norm.update({
            "format": "items", "profile": uname if rows else "",
            "client": uname, "network": "all", "network_label": "همه شبکه‌ها",
            "count": len(items), "skipped_no_raw": skipped, "items": items,
            "account": True, "user": self._public_account(user),
            "devices": self.store.list_devices(user["id"]),
        })
        return norm

    def users_view(self) -> dict:
        users = self.store.list_users()
        return {
            "ok": True,
            "users": users,
            "counts": {
                "total": len(users),
                "registered": sum(1 for u in users if u.get("is_registered")),
                "guest": sum(1 for u in users if not u.get("is_registered")),
                "devices": sum(len(u.get("devices") or []) for u in users),
            },
        }

    def local_agent_script(self) -> str:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "local_probe.py")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    # -- Telegram MTProto proxies --------------------------------------

    def _resolve_proxy_profile(self, profile: str | None = None,
                               client: str | None = None,
                               network: str | None = None, *,
                               account_user: dict | None = None,
                               admin: bool = False):
        clients = self.store.proxy_local_clients()
        all_by_key = {row["key"]: row for row in clients}
        allowed = [row for row in clients
                   if self._profile_access_allowed(row.get("key") or "",
                                                   account_user, admin)]
        by_key = {row["key"]: row for row in allowed}
        if profile:
            if profile in by_key:
                return profile, by_key[profile]
            if profile in all_by_key:
                self._require_profile_access(profile, account_user, admin)
        if client:
            key = networks.profile_key(client, network)
            if key in by_key:
                return key, by_key[key]
            if key in all_by_key:
                self._require_profile_access(key, account_user, admin)
            if network in (None, "") and key not in all_by_key:
                matches = [row for row in allowed
                           if row.get("client") == client or row.get("key") == client]
                if matches:
                    return matches[0]["key"], matches[0]
            return key, None
        if allowed:
            return allowed[0]["key"], allowed[0]
        return "", None

    def _proxy_catalog_items(self, client: str | None = None,
                             network: str | None = None,
                             profile: str | None = None, *,
                             account_user: dict | None = None,
                             admin: bool = False):
        chosen, chosen_row = self._resolve_proxy_profile(
            profile, client, network, account_user=account_user, admin=admin)
        local_map = self.store.proxy_local_results(profile=chosen) if chosen else {}
        items = []
        for rec in self.store.proxies():
            item = copy.deepcopy(rec)
            item["region"] = geo.region_for(item.get("country") or "")
            item["local"] = local_map.get(item.get("id"))
            items.append(item)
        return items, chosen, chosen_row, local_map

    @staticmethod
    def _proxy_sort_key(sort: str):
        def _num(value) -> float:
            try:
                return float(value) if value is not None else 1e9
            except (TypeError, ValueError):
                return 1e9

        def latency(it: dict) -> float:
            return _num((it.get("server_test") or {}).get("latency_ms"))

        def speed(it: dict) -> float:
            st = it.get("server_test") or {}
            value = st.get("speed_ms")
            if value is None:
                value = st.get("rtt_ms")
            return _num(value)

        def local_latency(it: dict) -> float:
            return _num((it.get("local") or {}).get("latency_ms"))

        def local_speed(it: dict) -> float:
            local = it.get("local") or {}
            value = local.get("speed_ms")
            if value is None:
                value = local.get("rtt_ms")
            if value is None:
                value = local.get("latency_ms")
            return _num(value)

        if sort == "local_latency":
            return lambda it: (
                not telegram_proxy.test_working(it.get("local") or {}),
                local_latency(it), latency(it), str(it.get("server") or ""))
        if sort == "local_speed":
            return lambda it: (
                not telegram_proxy.test_working(it.get("local") or {}),
                local_speed(it), latency(it), str(it.get("server") or ""))
        if sort in ("speed", "telegram", "rtt"):
            return lambda it: (
                not telegram_proxy.test_working(it.get("server_test") or {}),
                speed(it), not bool(it.get("source_verified")),
                latency(it), str(it.get("server") or ""))
        if sort == "server":
            return lambda it: (str(it.get("server") or ""), int(it.get("port") or 0))
        if sort == "port":
            return lambda it: (int(it.get("port") or 0), str(it.get("server") or ""))
        if sort == "country":
            return lambda it: (str(it.get("country") or "ZZ"), latency(it),
                               str(it.get("server") or ""))
        if sort == "recent":
            return lambda it: -float(it.get("last_seen") or 0)
        if sort == "verified":
            return lambda it: (not bool(it.get("source_verified")),
                               not telegram_proxy.test_working(it.get("server_test") or {}),
                               latency(it), str(it.get("server") or ""))
        return lambda it: (
            not bool((it.get("server_test") or {}).get("ok")), latency(it),
            not bool(it.get("source_verified")),
            str(it.get("server") or ""), int(it.get("port") or 0))

    def proxies_view(self, search: str = "", kind: str = "", status: str = "",
                     source: str = "", verified: bool | None = None,
                     client: str | None = None, network: str | None = None,
                     profile: str | None = None, sort: str = "latency",
                     secret_type: str = "", limit: int | None = None,
                     offset: int = 0, *, account_user: dict | None = None,
                     admin: bool = False) -> dict:
        client = self._local_effective_client(client, account_user, admin)
        profile = None if account_user else profile
        items, chosen, chosen_row, local_map = self._proxy_catalog_items(
            client, network, profile, account_user=account_user, admin=admin)
        by_kind: dict[str, int] = {}
        by_source: dict[str, int] = {}
        server_speeds: list[float] = []
        local_speeds: list[float] = []
        summary = {
            "total": len(items), "reachable": 0, "tls_ok": 0, "tls_fail": 0,
            "unreachable": 0, "untested": 0, "source_verified": 0,
            "telegram_ok": 0, "telegram_fail": 0, "telegram_untested": 0,
            "working": 0, "speed_tested": 0, "avg_speed_ms": None,
            "fastest_ms": None, "local_ok": 0, "local_tested": 0,
            "local_tcp_ok": 0, "local_telegram_ok": 0, "local_tls_ok": 0,
            "local_speed_tested": 0, "local_avg_speed_ms": None,
            "local_fastest_ms": None,
        }
        for it in items:
            k = str(it.get("kind") or "mtproto")
            by_kind[k] = by_kind.get(k, 0) + 1
            for name in it.get("source_names") or []:
                by_source[name] = by_source.get(name, 0) + 1
            st = it.get("server_test") or {}
            if not st:
                summary["untested"] += 1
            else:
                if st.get("ok"):
                    summary["reachable"] += 1
                    if st.get("tls_ok") is True:
                        summary["tls_ok"] += 1
                    elif st.get("tls_ok") is False:
                        summary["tls_fail"] += 1
                else:
                    summary["unreachable"] += 1
                if telegram_proxy.test_working(st):
                    summary["working"] += 1
                tg = st.get("telegram_ok")
                if tg is True:
                    summary["telegram_ok"] += 1
                    value = st.get("speed_ms")
                    if value is None:
                        value = st.get("rtt_ms")
                    try:
                        if value is not None:
                            server_speeds.append(float(value))
                            summary["speed_tested"] += 1
                    except (TypeError, ValueError):
                        pass
                elif tg is False:
                    summary["telegram_fail"] += 1
                else:
                    summary["telegram_untested"] += 1
            if it.get("source_verified"):
                summary["source_verified"] += 1
            local = it.get("local") or {}
            if local:
                summary["local_tested"] += 1
                if local.get("ok"):
                    summary["local_tcp_ok"] += 1
                if telegram_proxy.test_working(local):
                    summary["local_ok"] += 1
                if local.get("telegram_ok") is True:
                    summary["local_telegram_ok"] += 1
                if local.get("tls_ok") is True:
                    summary["local_tls_ok"] += 1
                lvalue = local.get("speed_ms")
                if lvalue is None:
                    lvalue = local.get("rtt_ms")
                try:
                    if lvalue is not None:
                        local_speeds.append(float(lvalue))
                        summary["local_speed_tested"] += 1
                except (TypeError, ValueError):
                    pass
        if server_speeds:
            summary["avg_speed_ms"] = round(sum(server_speeds) / len(server_speeds), 1)
            summary["fastest_ms"] = round(min(server_speeds), 1)
        if local_speeds:
            summary["local_avg_speed_ms"] = round(sum(local_speeds) / len(local_speeds), 1)
            summary["local_fastest_ms"] = round(min(local_speeds), 1)

        q = str(search or "").strip().lower()
        kind_f = str(kind or "").strip().lower()
        status_f = str(status or "all").strip().lower()
        source_f = str(source or "").strip()
        type_f = str(secret_type or "").strip().lower()
        selected = []
        for it in items:
            st = it.get("server_test") or {}
            local = it.get("local") or {}
            if kind_f and str(it.get("kind") or "mtproto").lower() != kind_f:
                continue
            if type_f and str(it.get("secret_type") or "").lower() != type_f:
                continue
            if status_f in ("telegram", "telegram_ok", "dc") and st.get("telegram_ok") is not True:
                continue
            if status_f == "telegram_fail" and st.get("telegram_ok") is not False:
                continue
            if status_f in ("healthy", "working") and not telegram_proxy.test_working(st):
                continue
            if status_f == "reachable" and not st.get("ok"):
                continue
            if status_f == "tls" and st.get("tls_ok") is not True:
                continue
            if status_f == "tls_fail" and st.get("tls_ok") is not False:
                continue
            if status_f == "unreachable" and st.get("ok"):
                continue
            if status_f == "verified" and not it.get("source_verified"):
                continue
            if status_f in ("local_ok", "local_working") and not telegram_proxy.test_working(local):
                continue
            if status_f == "local_telegram" and local.get("telegram_ok") is not True:
                continue
            if status_f == "local_failed" and (not local or telegram_proxy.test_working(local)):
                continue
            if status_f == "local_tested" and not it.get("local"):
                continue
            if status_f == "local_untested" and it.get("local"):
                continue
            if verified is not None and bool(it.get("source_verified")) != bool(verified):
                continue
            if source_f and source_f not in (it.get("source_names") or []) \
                    and source_f not in (it.get("origin_sources") or []):
                continue
            if q:
                hay = " ".join([
                    str(it.get("server") or ""), str(it.get("port") or ""),
                    str(it.get("country") or ""), str(it.get("secret_type") or ""),
                    str(it.get("sni") or ""), str(it.get("tier") or ""),
                    str(it.get("ip") or ""), str(it.get("asn_org") or ""),
                    " ".join(it.get("source_names") or []),
                    " ".join(it.get("origin_sources") or []),
                    str(it.get("link") or ""),
                    str((st) and st.get("level") or ""),
                ]).lower()
                if q not in hay:
                    continue
            selected.append(it)
        selected.sort(key=self._proxy_sort_key(str(sort or "latency").lower()))
        filtered_count = len(selected)
        try:
            off = max(0, int(offset or 0))
        except (TypeError, ValueError):
            off = 0
        if limit is not None and int(limit) > 0:
            selected = selected[off:off + int(limit)]
        else:
            selected = selected[off:]

        state = self.store.meta_get("proxy_state", {}) or {}
        clients = [row for row in self.store.proxy_local_clients()
                   if self._profile_access_allowed(row.get("key") or "",
                                                   account_user, admin)]
        device = chosen_row.get("client") if chosen_row else (client or "")
        net = chosen_row.get("network") if chosen_row else networks.normalize_network(network)
        return {
            "ok": True,
            "items": selected,
            "filtered": filtered_count,
            "total": len(items),
            "summary": summary,
            "by_kind": by_kind,
            "by_source": dict(sorted(by_source.items(), key=lambda kv: -kv[1])),
            "kinds": sorted(by_kind),
            "profile": chosen,
            "client": device or chosen,
            "network": net or "unknown",
            "profile_clients": clients,
            "state": state,
            "last_refresh": state.get("last_refresh"),
            "sources": state.get("sources") or [],
            "refreshing": bool(state.get("refreshing")),
            "speedtesting": bool(state.get("speedtesting")),
        }

    def proxy_local_results_view(self, client: str | None = None,
                                 network: str | None = None,
                                 profile: str | None = None, *,
                                 account_user: dict | None = None,
                                 admin: bool = False) -> dict:
        client = self._local_effective_client(client, account_user, admin)
        profile = None if account_user else profile
        items, chosen, chosen_row, _local_map = self._proxy_catalog_items(
            client, network, profile, account_user=account_user, admin=admin)
        tested = [it for it in items if it.get("local")]
        speeds: list[float] = []
        for it in tested:
            local = it.get("local") or {}
            lvalue = local.get("speed_ms")
            if lvalue is None:
                lvalue = local.get("rtt_ms")
            try:
                if lvalue is not None:
                    speeds.append(float(lvalue))
            except (TypeError, ValueError):
                pass

        def sort_key(it: dict):
            local = it.get("local") or {}
            value = local.get("speed_ms")
            if value is None:
                value = local.get("rtt_ms")
            if value is None:
                value = local.get("latency_ms")
            try:
                value_v = float(value) if value is not None else 1e9
            except (TypeError, ValueError):
                value_v = 1e9
            return (not telegram_proxy.test_working(local), value_v,
                    str(it.get("server") or ""))

        tested.sort(key=sort_key)
        summary = {
            "tested": len(tested),
            "ok": sum(1 for it in tested if telegram_proxy.test_working(it.get("local") or {})),
            "tcp_ok": sum(1 for it in tested if (it.get("local") or {}).get("ok")),
            "tls_ok": sum(1 for it in tested if (it.get("local") or {}).get("tls_ok") is True),
            "telegram_ok": sum(1 for it in tested if (it.get("local") or {}).get("telegram_ok") is True),
            "speed_tested": len(speeds),
            "avg_speed_ms": round(sum(speeds) / len(speeds), 1) if speeds else None,
            "fastest_ms": round(min(speeds), 1) if speeds else None,
        }
        device = chosen_row.get("client") if chosen_row else (client or "")
        net = chosen_row.get("network") if chosen_row else networks.normalize_network(network)
        return {
            "ok": True,
            "profile": chosen,
            "client": device or chosen,
            "network": net or "unknown",
            "profile_clients": [
                row for row in self.store.proxy_local_clients()
                if self._profile_access_allowed(row.get("key") or "",
                                                account_user, admin)
            ],
            "last_run": chosen_row.get("last_run") if chosen_row else None,
            "summary": summary,
            "results": tested,
        }

    def trigger_proxy_refresh(self) -> dict:
        if not self._proxy_refresh_cb:
            return {"ok": False, "error": "به‌روزرسانی خودکار پراکسی‌ها روی این نمونه فعال نیست"}
        self._proxy_refresh_cb()
        logger.info("panel requested an immediate telegram-proxy refresh")
        return {"ok": True, "message": "درخواست به‌روزرسانی لیست پراکسی‌ها ثبت شد"}

    def trigger_proxy_speedtest(self) -> dict:
        if not self._proxy_speed_cb:
            return {"ok": False, "error": "تست سرعت/تأیید تلگرام پراکسی‌ها روی این نمونه فعال نیست"}
        self._proxy_speed_cb()
        logger.info("panel requested a telegram-proxy SPEED TEST")
        return {"ok": True, "message": "درخواست تست سرعت و تأیید تلگرام پراکسی‌ها ثبت شد"}

    def proxy_export(self, fmt: str = "tg", scope: str = "healthy",
                     kind: str = "", source: str = "", verified: bool | None = None,
                     client: str | None = None, network: str | None = None,
                     profile: str | None = None, *, account_user: dict | None = None,
                     admin: bool = False) -> dict:
        fmt = (fmt or "tg").lower()
        scope = (scope or "healthy").lower()
        if fmt not in ("tg", "tme"):
            raise ValueError("format must be tg or tme")
        valid_scopes = (
            "healthy", "all", "verified", "tls", "telegram", "reachable",
            "local_ok", "local_telegram", "local_tested",
        )
        if scope not in valid_scopes:
            raise ValueError("scope must be one of %s" % ", ".join(valid_scopes))
        client = self._local_effective_client(client, account_user, admin)
        profile = None if account_user else profile
        items, chosen, chosen_row, _local_map = self._proxy_catalog_items(
            client, network, profile, account_user=account_user, admin=admin)
        items.sort(key=self._proxy_sort_key(
            "local_speed" if scope.startswith("local_") else "speed"))
        lines: list[str] = []
        seen: set[str] = set()
        for it in items:
            st = it.get("server_test") or {}
            local = it.get("local") or {}
            if scope == "healthy" and not telegram_proxy.test_working(st):
                continue
            if scope == "telegram" and st.get("telegram_ok") is not True:
                continue
            if scope == "reachable" and not st.get("ok"):
                continue
            if scope == "tls" and st.get("tls_ok") is not True:
                continue
            if scope == "verified" and not it.get("source_verified"):
                continue
            if scope == "local_ok" and not telegram_proxy.test_working(local):
                continue
            if scope == "local_telegram" and local.get("telegram_ok") is not True:
                continue
            if scope == "local_tested" and not it.get("local"):
                continue
            if kind and str(it.get("kind") or "mtproto").lower() != kind.lower():
                continue
            if source and source not in (it.get("source_names") or []) \
                    and source not in (it.get("origin_sources") or []):
                continue
            if verified is not None and bool(it.get("source_verified")) != bool(verified):
                continue
            link = it.get("tme_link") if fmt == "tme" else it.get("link")
            if link and link not in seen:
                seen.add(link)
                lines.append(str(link))
        content = "\n".join(lines) + ("\n" if lines else "")
        device = chosen_row.get("client") if chosen_row else (client or "")
        net = chosen_row.get("network") if chosen_row else networks.normalize_network(network)
        return {
            "ok": True, "format": fmt, "scope": scope, "count": len(lines),
            "content": content, "profile": chosen, "client": device,
            "network": net or "unknown",
        }

    def proxy_local_candidates(self, limit: int = 100, offset: int = 0,
                               client: str | None = None,
                               network: str | None = None,
                               force: bool = False, *,
                               account_user: dict | None = None,
                               admin: bool = False) -> dict:
        settings = self._settings()
        retest_minutes = max(1, int(settings.get("retest_ok_minutes", 180)))
        client_key = self._local_effective_client(client, account_user, admin)
        net = networks.normalize_network(network)
        profile_key = networks.profile_key(client_key, net) if client_key else ""
        local_map = (self.store.proxy_local_results(client_key, net, strict=True)
                     if (client_key and not force) else {})
        now = time.time()
        dead: set[str] = set()
        cached: set[str] = set()
        due: set[str] = set()
        for pid, entry in local_map.items():
            if not isinstance(entry, dict):
                continue
            if not telegram_proxy.test_working(entry):
                dead.add(pid)
            elif now - float(entry.get("tested_epoch") or 0) < retest_minutes * 60:
                cached.add(pid)
            else:
                due.add(pid)
        items = self.store.proxies()
        valid = []
        skipped_dead = skipped_cached = 0
        for it in items:
            pid = str(it.get("id") or "")
            if pid in dead:
                skipped_dead += 1
                continue
            if pid in cached:
                skipped_cached += 1
                continue
            if blocked_target_reason(str(it.get("server") or "")):
                continue
            st = it.get("server_test") or {}
            valid.append({
                "id": pid,
                "kind": it.get("kind") or "mtproto",
                "server": it.get("server") or "",
                "port": it.get("port") or 0,
                "secret": it.get("secret") or "",
                "secret_type": it.get("secret_type") or "",
                "sni": it.get("sni") or "",
                "link": it.get("link") or "",
                "tme_link": it.get("tme_link") or "",
                "country": it.get("country") or "",
                "source_verified": bool(it.get("source_verified")),
                "origin_sources": it.get("origin_sources") or [],
                "server_test": st,
                "local_due": pid in due,
            })

        def key(it: dict) -> tuple:
            st = it.get("server_test") or {}
            value = st.get("speed_ms")
            if value is None:
                value = st.get("rtt_ms")
            if value is None:
                value = st.get("latency_ms")
            try:
                speed_v = float(value) if value is not None else 1e9
            except (TypeError, ValueError):
                speed_v = 1e9
            return (
                not telegram_proxy.test_working(st),
                str(it.get("country") or "").upper() == "IR",
                not bool(it.get("source_verified")),
                not (st.get("tls_ok") is True),
                speed_v,
                str(it.get("server") or ""),
                int(it.get("port") or 0),
            )

        valid.sort(key=lambda it: key(it))
        if client_key and due:
            valid = [v for v in valid if v["id"] in due] + [v for v in valid if v["id"] not in due]
        try:
            off = max(0, int(offset))
        except (TypeError, ValueError):
            off = 0
        lim = max(1, min(500, int(limit)))
        batch = valid[off:off + lim]
        return {
            "ok": True, "client": client_key, "network": net,
            "network_label": networks.network_label(net),
            "profile": profile_key, "retest_ok_minutes": retest_minutes,
            "total": len(valid), "retest_due": len(due),
            "offset": off, "limit": len(batch),
            "skipped_local_dead": skipped_dead,
            "skipped_local_cached": skipped_cached,
            "candidates": batch,
        }

    def proxy_local_record_results(self, payload, *,
                                   account_user: dict | None = None,
                                   admin: bool = False) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("body must be an object")
        raw_client = str(payload.get("client") or "local")[:64]
        client = self._local_effective_client(raw_client, account_user, admin)
        network = payload.get("network")
        items = payload.get("results")
        if not isinstance(items, list):
            raise ValueError("results must be a list")
        if len(items) > 1000:
            raise ValueError("too many results in one request (max 1000)")
        clean: list[dict] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            pid = str(item.get("id") or item.get("proxy_id") or "").strip()
            if not pid:
                continue
            tg_value = item.get("telegram_ok")
            clean.append({
                "id": pid[:80],
                "ok": bool(item.get("ok")),
                "latency_ms": item.get("latency_ms"),
                "tls_ok": item.get("tls_ok"),
                "tls_latency_ms": item.get("tls_latency_ms"),
                "telegram_ok": tg_value if isinstance(tg_value, bool) else None,
                "rtt_ms": item.get("rtt_ms"),
                "speed_ms": item.get("speed_ms"),
                "level": str(item.get("level") or "")[:12],
                "error": str(item.get("error") or "")[:160],
                "tls_error": str(item.get("tls_error") or "")[:160],
                "telegram_error": str(item.get("telegram_error") or "")[:160],
                "server": item.get("server"),
                "kind": item.get("kind"),
                "secret_type": item.get("secret_type"),
                "source_verified": item.get("source_verified"),
            })
        summary = self.store.record_proxy_local_results(client, clean, network)
        logger.info("panel stored %d proxy local results from %s/%s (%d working, %d tls)",
                    summary["stored"], summary["client"], summary["network"],
                    summary["ok"], summary.get("tls_ok", 0))
        return {"ok": True, "stored": summary["stored"], "working": summary["ok"],
                "telegram_ok": summary.get("telegram_ok", 0),
                "tls_ok": summary.get("tls_ok", 0),
                "last_run": summary["last_run"], "client": summary["client"],
                "network": summary["network"],
                "network_label": networks.network_label(summary["network"]),
                "profile": summary["profile"]}

    _LOCAL_GUI_ASSETS = ("ProxGateLocal.exe", "ProxGateLocal-Setup.exe",
                         "ProxGateLocal-Portable.zip")
    _ANDROID_ASSET = "ProxGateAndroid.apk"

    def local_gui_asset(self, name: str) -> str | None:
        if name not in self._LOCAL_GUI_ASSETS:
            return None
        path = os.path.join(self._state_dir(), "bin", name)
        if os.path.isfile(path) and os.path.getsize(path) > 256 * 1024:
            return path
        return None

    def local_gui_exe(self) -> str | None:
        return self.local_gui_asset("ProxGateLocal.exe")

    def local_gui_availability(self) -> dict:
        return {name: bool(self.local_gui_asset(name)) for name in self._LOCAL_GUI_ASSETS}

    def local_android_asset(self) -> str | None:
        path = os.path.join(self._state_dir(), "bin", self._ANDROID_ASSET)
        if os.path.isfile(path) and os.path.getsize(path) > 256 * 1024:
            return path
        return None

    def local_update_manifest(self) -> dict | None:
        """Public manifest for ProxGateLocal auto-update."""
        exe = self.local_gui_asset("ProxGateLocal.exe")
        if not exe:
            return None
        st = os.stat(exe)
        key = (st.st_mtime_ns, st.st_size)
        with self._asset_lock:
            sha = self._sha_cache.get(key)
            if not sha:
                digest = hashlib.sha256()
                with open(exe, "rb") as handle:
                    for chunk in iter(lambda: handle.read(1 << 20), b""):
                        digest.update(chunk)
                sha = digest.hexdigest()
                self._sha_cache = {key: sha}
        meta: dict = {}
        latest_path = os.path.join(self._state_dir(), "bin", "latest.json")
        try:
            with open(latest_path, encoding="utf-8") as handle:
                loaded = json.load(handle)
            if isinstance(loaded, dict):
                meta = loaded
        except (OSError, ValueError):
            meta = {}
        return {
            "ok": True,
            "version": str(meta.get("version") or _version()),
            "sha256": sha,
            "size": st.st_size,
            "notes": str(meta.get("notes") or ""),
            "published_at": str(meta.get("published_at") or ""),
        }

    def _state_dir(self) -> str:
        return os.path.dirname(os.path.abspath(self.store.path))

    def ensure_binary(self, core: str, os_name: str, arch: str) -> str:
        if (core or "").lower() != "sing-box":
            raise ValueError("only core=sing-box is supported")
        return ensure_sing_box(self._state_dir(), os_name, arch)


def _version() -> str:
    try:
        from . import __version__

        return __version__
    except Exception:                              # noqa: BLE001
        try:
            from importlib.metadata import version

            return version("proxgate")
        except Exception:                          # noqa: BLE001
            return "0.6.1"


_FA_DIGITS = str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")
# Public branding assets served on /local-client/ and as the panel favicon.
_PUBLIC_ASSETS = {
    "logo.png": ("proxgate.png", "image/png", "public, max-age=3600"),
    "favicon.ico": ("proxgate.ico", "image/x-icon", "public, max-age=3600"),
    "fonts/Vazirmatn-Variable.woff2": (
        "fonts/Vazirmatn-Variable.woff2", "font/woff2",
        "public, max-age=31536000, immutable"),
    "fonts/Vazirmatn-Regular.ttf": (
        "fonts/Vazirmatn-Regular.ttf", "font/ttf",
        "public, max-age=31536000, immutable"),
    "fonts/Vazirmatn-Bold.ttf": (
        "fonts/Vazirmatn-Bold.ttf", "font/ttf",
        "public, max-age=31536000, immutable"),
}


def public_asset_path(name: str) -> str | None:
    """Locate a bundled branding asset in the repo or the image (/app/assets)."""
    entry = _PUBLIC_ASSETS.get(name)
    if not entry:
        return None
    rel = entry[0]
    roots = [os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets"),
             "/app/assets"]
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        roots.append(os.path.join(meipass, "assets"))
    for root in roots:
        candidate = os.path.join(root, *rel.split("/"))
        if os.path.isfile(candidate):
            return candidate
    return None


def _fmt_size(n) -> str:
    try:
        size = int(n)
    except (TypeError, ValueError):
        return "—"
    if size <= 0:
        return "—"
    if size >= 1024 * 1024:
        text = ("%.1f" % (size / (1024 * 1024))).rstrip("0").rstrip(".")
        return text.replace(".", "٫").translate(_FA_DIGITS) + " مگابایت"
    if size >= 1024:
        return ("%.0f" % (size / 1024)).translate(_FA_DIGITS) + " کیلوبایت"
    return str(size).translate(_FA_DIGITS) + " بایت"


class PanelHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, controller: PanelController,
                 username: str, password: str, probe_token: str = ""):
        super().__init__(address, handler)
        self.controller = controller
        self.username = username
        self.password = password
        self.probe_token = probe_token or ""
        self.auth_lock = threading.Lock()
        self.auth_guard: dict[str, dict] = {}


class PanelHandler(BaseHTTPRequestHandler):
    server_version = "proxgate-panel"
    sys_version = ""

    def log_message(self, fmt, *args):             # noqa: A003 — quieter logs
        logger.debug("http %s - " + fmt, self.address_string(), *args)

    # -- auth / responses ---------------------------------------------

    def _client_key(self) -> str:
        remote = self.address_string() or "?"
        # The nearest proxy appends the real peer at the END of the header;
        # the first entry is client-controlled and must not choose the bucket.
        parts = (self.headers.get("X-Forwarded-For") or "").split(",")
        xff = parts[-1].strip() if parts else ""
        if xff and len(xff) <= 64:
            try:
                import ipaddress

                if ipaddress.ip_address(remote).is_private:
                    ipaddress.ip_address(xff.split("%", 1)[0])
                    return xff
            except ValueError:
                pass
        return remote

    def _guest_token(self, body=None) -> str:
        raw = str(self.headers.get("X-Guest-Token") or "").strip()
        if not raw and isinstance(body, dict):
            raw = str(body.get("guest_token") or "").strip()
        return raw[:256]

    def _account_rate_keys(self, kind: str, username: str) -> list[str]:
        remote = self._client_key()
        try:
            uname = accounts.username_key(str(username or ""))[:64]
        except Exception:                          # noqa: BLE001
            uname = str(username or "").strip().lower()[:64]
        if kind in ("guest", "guest_rename"):
            return ["acct:guest:%s" % remote]
        keys = ["acct:ip:%s:%s" % (kind, remote)]
        if uname:
            keys.append("acct:user:%s:%s" % (kind, uname))
        return keys

    def _account_rate_gate(self, kind: str, username: str) -> int:
        guard = getattr(self.server, "auth_guard", None)
        if guard is None:
            return 0
        keys = self._account_rate_keys(kind, username)
        if kind in ("guest", "guest_rename"):
            window = _GUEST_CREATE_WINDOW_S
            limit = _GUEST_CREATE_LIMIT
            block_s = _GUEST_CREATE_BLOCK_S
        else:
            window = _ACCOUNT_FAIL_WINDOW_S
            limit = _ACCOUNT_IP_LIMIT if keys and keys[0].startswith("acct:ip:") else _ACCOUNT_FAIL_LIMIT
            block_s = _ACCOUNT_BLOCK_S
        now = time.time()
        with self.server.auth_lock:
            for key in keys:
                entry = guard.get(key)
                if entry and float(entry.get("until") or 0) > now:
                    return max(1, int(float(entry["until"]) - now))
            for key in keys:
                entry = guard.setdefault(key, {"fails": [], "until": 0.0})
                fails = [t for t in entry.get("fails", []) if now - t < window]
                fails.append(now)
                per_key_limit = limit
                if key.startswith("acct:user:"):
                    per_key_limit = _ACCOUNT_FAIL_LIMIT
                if key.startswith("acct:guest:"):
                    per_key_limit = _GUEST_CREATE_LIMIT
                if len(fails) >= per_key_limit:
                    entry["until"] = now + block_s
                    fails = []
                entry["fails"] = fails
            if len(guard) > 8192:
                for old in [k for k, v in guard.items()
                            if not v.get("fails") and float(v.get("until") or 0) <= now]:
                    guard.pop(old, None)
        return 0

    def _auth_blocked(self) -> bool:
        guard = getattr(self.server, "auth_guard", None)
        if not guard:
            return False
        now = time.time()
        with self.server.auth_lock:
            entry = guard.get(self._client_key())
            return bool(entry and float(entry.get("until") or 0) > now)

    def _record_auth_failure(self) -> None:
        guard = getattr(self.server, "auth_guard", None)
        if guard is None:
            return
        now = time.time()
        key = self._client_key()
        with self.server.auth_lock:
            entry = guard.setdefault(key, {"fails": [], "until": 0.0})
            fails = [t for t in entry.get("fails", []) if now - t < _AUTH_FAIL_WINDOW_S]
            fails.append(now)
            if len(fails) >= _AUTH_FAIL_LIMIT:
                entry["until"] = now + _AUTH_BLOCK_S
                fails = []
            entry["fails"] = fails
            if len(guard) > 4096:
                for old in [k for k, v in guard.items()
                            if not v.get("fails") and float(v.get("until") or 0) <= now]:
                    guard.pop(old, None)

    def _record_auth_success(self) -> None:
        guard = getattr(self.server, "auth_guard", None)
        if not guard:
            return
        with self.server.auth_lock:
            guard.pop(self._client_key(), None)

    def _auth_limited(self) -> bool:
        if not self._auth_blocked():
            return False
        self._drain_body()
        self._send_json(429, {"ok": False, "error": "too many failed attempts; try again later"},
                        extra_headers={"Retry-After": str(int(_AUTH_BLOCK_S))})
        return True

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        if not header.lower().startswith("basic "):
            return False
        try:
            decoded = base64.b64decode(header.split(None, 1)[1].strip()).decode("utf-8")
        except Exception:                          # noqa: BLE001
            return False
        username, _, password = decoded.partition(":")
        ok_user = hmac.compare_digest(username, self.server.username)
        ok_pass = hmac.compare_digest(password, self.server.password)
        if ok_user and ok_pass:
            self._record_auth_success()
            return True
        return False

    def _authorized_token(self) -> bool:
        expected = getattr(self.server, "probe_token", "")
        provided = self.headers.get("X-Probe-Token", "")
        ok = bool(expected and provided and hmac.compare_digest(expected, provided))
        if ok:
            self._record_auth_success()
        return ok

    def _authorized_local(self) -> bool:
        return self._authorized() or self._authorized_token()

    def _user_token(self) -> str:
        raw = str(self.headers.get("X-User-Token") or "").strip()
        if raw:
            return raw
        auth = str(self.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            return auth.split(None, 1)[1].strip()
        return ""

    def _account_user(self) -> dict | None:
        token = self._user_token()
        if not token:
            return None
        return self.server.controller.store.authenticate_token(token)

    def _public_base(self) -> str:
        raw = (self.headers.get("X-Forwarded-Prefix") or "").strip().rstrip("/")
        if not raw or ".." in raw or "//" in raw or not _PREFIX_RE.match(raw):
            return ""
        return raw

    def _handle_public_local_client(self, parsed) -> None:
        controller: PanelController = self.server.controller
        prefix = self._public_base()
        panel_url = str(getattr(controller, "public_url", "") or "").strip().rstrip("/")
        if not panel_url.startswith(("http://", "https://")):
            host = (self.headers.get("Host") or "").strip()
            proto = (self.headers.get("X-Forwarded-Proto") or "http").strip().lower()
            if proto not in ("http", "https"):
                proto = "http"
            if re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{1,255}", host or ""):
                panel_url = "%s://%s%s" % (proto, host, prefix)
            else:
                panel_url = ""
        probe_token = str(getattr(controller, "probe_token", "") or "").strip()
        if parsed.path in ("/local-client", "/local-client/"):
            avail = controller.local_gui_availability()
            sizes = {}
            for name in controller._LOCAL_GUI_ASSETS:
                path = controller.local_gui_asset(name)
                try:
                    sizes[name] = os.path.getsize(path) if path else 0
                except OSError:
                    sizes[name] = 0
            notes = []
            if not avail.get("ProxGateLocal-Setup.exe"):
                notes.append("نصب‌کننده هنوز روی سرور بارگذاری نشده است")
            if not avail.get("ProxGateLocal-Portable.zip"):
                notes.append("نسخهٔ پرتابل هنوز روی سرور بارگذاری نشده است")
            if not avail.get("ProxGateLocal.exe"):
                notes.append("تک‌فایل اجرایی هنوز روی سرور بارگذاری نشده است")
            note_html = ('<div class="error-box">%s.</div>' % "؛ ".join(notes)) if notes else ""
            android_path = controller.local_android_asset()
            android_size = _fmt_size(os.path.getsize(android_path)) if android_path else ""
            html = (LOCAL_CLIENT_PAGE
                    .replace("__PREFIX__", html_escape(prefix, quote=True))
                    .replace("__PANEL_URL__", html_escape(panel_url) if panel_url else "آدرس همین صفحه")
                    .replace("__PROBE_TOKEN__", html_escape(probe_token) if probe_token else "—")
                    .replace("__VERSION__", html_escape(_version()))
                    .replace("__SETUP_SIZE__", _fmt_size(sizes.get("ProxGateLocal-Setup.exe")))
                    .replace("__PORTABLE_SIZE__", _fmt_size(sizes.get("ProxGateLocal-Portable.zip")))
                    .replace("__EXE_SIZE__", _fmt_size(sizes.get("ProxGateLocal.exe")))
                    .replace("__ANDROID_SIZE__", android_size)
                    .replace("__SETUP_CLASS__", "" if avail.get("ProxGateLocal-Setup.exe") else "hidden")
                    .replace("__PORTABLE_CLASS__", "" if avail.get("ProxGateLocal-Portable.zip") else "hidden")
                    .replace("__EXE_CLASS__", "" if avail.get("ProxGateLocal.exe") else "hidden")
                    .replace("__ANDROID_CLASS__", "" if android_path else "hidden")
                    .replace("__ASSET_NOTE__", note_html))
            return self._send_html(html)
        if parsed.path in ("/local-client/account", "/local-client/account/"):
            html = (ACCOUNT_PAGE
                    .replace("__PREFIX__", html_escape(prefix, quote=True))
                    .replace("__PANEL_URL__", html_escape(panel_url))
                    .replace("__VERSION__", html_escape(_version())))
            return self._send_html(html)
        if parsed.path.startswith("/local-client/"):
            rel = parsed.path[len("/local-client/"):]
            if rel == "config.json":
                return self._send_json(200, {
                    "ok": True,
                    "panel_url": panel_url,
                    "probe_token": probe_token,
                    "version": _version(),
                })
            if rel in _PUBLIC_ASSETS:
                path = public_asset_path(rel)
                if not path:
                    return self._send_json(404, {"ok": False, "error": "asset not found"})
                _, ctype, cache = _PUBLIC_ASSETS[rel]
                return self._send_asset(path, ctype, cache)
            name = parsed.path.rsplit("/", 1)[-1]
            if name in ("update.json", "latest.json"):
                manifest = controller.local_update_manifest()
                if not manifest:
                    return self._send_json(503, {"ok": False, "error": "no ProxGateLocal.exe build uploaded yet"})
                return self._send_json(200, manifest)
            if name == "local_probe.py":
                return self._send_download_text(
                    controller.local_agent_script(), "local_probe.py",
                    "text/x-python; charset=utf-8")
            if name == controller._ANDROID_ASSET:
                asset = controller.local_android_asset()
                if not asset:
                    return self._send_json(404, {"ok": False, "error": "%s not uploaded yet" % name})
                return self._send_file(asset, name, "application/vnd.android.package-archive")
            if name in controller._LOCAL_GUI_ASSETS:
                asset = controller.local_gui_asset(name)
                if not asset:
                    return self._send_json(404, {"ok": False, "error": "%s not uploaded yet" % name})
                ctype = "application/zip" if name.endswith(".zip") else "application/octet-stream"
                return self._send_file(asset, name, ctype)
        return self._send_json(404, {"ok": False, "error": "not found"})

    def _is_head(self) -> bool:
        return self.command == "HEAD"

    def _headers(self, content_type: str, length: int, extra: dict | None = None):
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        for key, value in (extra or {}).items():
            self.send_header(key, value)

    def _send_json(self, status: int, payload: dict,
                   extra_headers: dict | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._headers("application/json; charset=utf-8", len(body), extra_headers)
        self.end_headers()
        if not self._is_head():
            self.wfile.write(body)

    def _send_html(self, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(200)
        self._headers(
            "text/html; charset=utf-8", len(body),
            {"Content-Security-Policy":
             "default-src 'none'; style-src 'unsafe-inline'; "
             "script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
             "font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"},
        )
        self.end_headers()
        if not self._is_head():
            self.wfile.write(body)

    def _send_asset(self, path: str, content_type: str, cache: str) -> None:
        size = os.path.getsize(path)
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.end_headers()
        if self._is_head():
            return
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def _send_file(self, path: str, filename: str, content_type: str) -> None:
        size = os.path.getsize(path)
        self.send_response(200)
        self._headers(content_type, size,
                      {"Content-Disposition": 'attachment; filename="%s"' % filename})
        self.end_headers()
        if self._is_head():
            return
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def _send_download_text(self, text: str, filename: str, content_type: str) -> None:
        body = text.encode("utf-8")
        self.send_response(200)
        self._headers(content_type, len(body),
                      {"Content-Disposition": 'attachment; filename="%s"' % filename})
        self.end_headers()
        if not self._is_head():
            self.wfile.write(body)

    def _deny(self) -> None:
        self._drain_body()
        self._record_auth_failure()
        body = json.dumps({"ok": False, "error": "authentication required"}).encode()
        self.send_response(401)
        self._headers("application/json; charset=utf-8", len(body),
                      {"WWW-Authenticate": 'Basic realm="Proxy Gateway", charset="UTF-8"'})
        self.end_headers()
        if not self._is_head():
            self.wfile.write(body)

    def _drain_body(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return
        if 0 < length <= 256 * 1024:
            try:
                self.rfile.read(length)
            except OSError:
                pass

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            raise ValueError("bad Content-Length") from None
        if length < 0 or length > 256 * 1024:
            raise ValueError("request body too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("invalid JSON: %s" % exc) from None
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    # -- routes --------------------------------------------------------

    def do_HEAD(self):                             # noqa: N802
        return self.do_GET()

    def do_GET(self):                              # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path.startswith("/assets/"):
            rel = parsed.path[len("/assets/"):]
            if rel in _PUBLIC_ASSETS:
                path = public_asset_path(rel)
                if path:
                    _, ctype, cache = _PUBLIC_ASSETS[rel]
                    return self._send_asset(path, ctype, cache)
            return self._send_json(404, {"ok": False, "error": "asset not found"})
        if parsed.path.startswith("/local-client"):
            return self._handle_public_local_client(parsed)
        local_path = parsed.path.startswith("/api/local/")
        is_admin = False
        is_probe = False
        account_user = None
        if self._auth_limited():
            return
        if local_path:
            is_admin = self._authorized()
            is_probe = False if is_admin else self._authorized_token()
            account_user = self._account_user()
            if not (is_admin or is_probe or account_user):
                return self._deny()
        else:
            if not self._authorized():
                return self._deny()
            is_admin = True
        controller: PanelController = self.server.controller
        try:
            if parsed.path in ("/", "/index.html"):
                return self._send_html(PAGE)
            if parsed.path == "/favicon.ico":
                icon = public_asset_path("favicon.ico")
                if icon:
                    _, ctype, cache = _PUBLIC_ASSETS["favicon.ico"]
                    return self._send_asset(icon, ctype, cache)
                self.send_response(204)
                self.end_headers()
                return
            if parsed.path == "/api/status":
                return self._send_json(200, controller.status())
            if parsed.path == "/api/logs":
                qs = parse_qs(parsed.query)
                try:
                    lines = int((qs.get("lines") or ["200"])[0])
                except ValueError:
                    lines = 200
                return self._send_json(200, {"ok": True, "lines": controller.logs(lines)})
            if parsed.path == "/api/config":
                return self._send_json(200, controller.get_config())
            if parsed.path == "/api/users":
                return self._send_json(200, controller.users_view())
            if parsed.path == "/api/proxies":
                qs = parse_qs(parsed.query)
                verified_raw = (qs.get("verified") or [""])[0].lower()
                verified_val = (True if verified_raw in ("1", "true", "yes") else
                                (False if verified_raw in ("0", "false", "no") else None))
                try:
                    limit_raw = (qs.get("limit") or [None])[0]
                    offset_val = int((qs.get("offset") or ["0"])[0])
                    limit_val = int(limit_raw) if limit_raw not in (None, "") else None
                except ValueError:
                    raise ValueError("limit and offset must be integers") from None
                return self._send_json(200, controller.proxies_view(
                    search=(qs.get("q") or [""])[0],
                    kind=(qs.get("kind") or [""])[0],
                    status=(qs.get("status") or ["all"])[0],
                    source=(qs.get("source") or [""])[0],
                    verified=verified_val,
                    client=(qs.get("client") or [None])[0],
                    network=(qs.get("network") or [None])[0],
                    profile=(qs.get("profile") or [None])[0],
                    sort=(qs.get("sort") or ["latency"])[0],
                    secret_type=(qs.get("type") or [""])[0],
                    limit=limit_val, offset=offset_val,
                    account_user=account_user, admin=is_admin,
                ))
            if parsed.path == "/api/proxies/export":
                qs = parse_qs(parsed.query)
                verified_raw = (qs.get("verified") or [""])[0].lower()
                verified_val = (True if verified_raw in ("1", "true", "yes") else
                                (False if verified_raw in ("0", "false", "no") else None))
                return self._send_json(200, controller.proxy_export(
                    fmt=(qs.get("format") or ["tg"])[0],
                    scope=(qs.get("scope") or ["healthy"])[0],
                    kind=(qs.get("kind") or [""])[0],
                    source=(qs.get("source") or [""])[0],
                    verified=verified_val,
                    client=(qs.get("client") or [None])[0],
                    network=(qs.get("network") or [None])[0],
                    profile=(qs.get("profile") or [None])[0],
                    account_user=account_user, admin=is_admin,
                ))
            if parsed.path == "/api/local/proxies/candidates":
                qs = parse_qs(parsed.query)
                try:
                    limit = int((qs.get("limit") or ["100"])[0])
                    offset = int((qs.get("offset") or ["0"])[0])
                except ValueError:
                    raise ValueError("limit and offset must be integers") from None
                force = (qs.get("force") or ["0"])[0] in ("1", "true", "yes")
                return self._send_json(200, controller.proxy_local_candidates(
                    limit, offset, (qs.get("client") or [None])[0],
                    (qs.get("network") or [None])[0], force,
                    account_user=account_user, admin=is_admin))
            if parsed.path == "/api/local/proxies/results":
                qs = parse_qs(parsed.query)
                return self._send_json(200, controller.proxy_local_results_view(
                    (qs.get("client") or [None])[0],
                    (qs.get("network") or [None])[0],
                    (qs.get("profile") or [None])[0],
                    account_user=account_user, admin=is_admin))
            if parsed.path == "/api/local/proxies/catalog":
                qs = parse_qs(parsed.query)
                verified_raw = (qs.get("verified") or [""])[0].lower()
                verified_val = (True if verified_raw in ("1", "true", "yes") else
                                (False if verified_raw in ("0", "false", "no") else None))
                try:
                    limit_raw = (qs.get("limit") or [None])[0]
                    offset_val = int((qs.get("offset") or ["0"])[0])
                    limit_val = int(limit_raw) if limit_raw not in (None, "") else None
                except ValueError:
                    raise ValueError("limit and offset must be integers") from None
                return self._send_json(200, controller.proxies_view(
                    search=(qs.get("q") or [""])[0],
                    kind=(qs.get("kind") or [""])[0],
                    status=(qs.get("status") or ["all"])[0],
                    source=(qs.get("source") or [""])[0],
                    verified=verified_val,
                    client=(qs.get("client") or [None])[0],
                    network=(qs.get("network") or [None])[0],
                    profile=(qs.get("profile") or [None])[0],
                    sort=(qs.get("sort") or ["latency"])[0],
                    secret_type=(qs.get("type") or [""])[0],
                    limit=limit_val, offset=offset_val,
                    account_user=account_user, admin=is_admin,
                ))
            if parsed.path == "/api/local/proxies/export":
                qs = parse_qs(parsed.query)
                verified_raw = (qs.get("verified") or [""])[0].lower()
                verified_val = (True if verified_raw in ("1", "true", "yes") else
                                (False if verified_raw in ("0", "false", "no") else None))
                return self._send_json(200, controller.proxy_export(
                    fmt=(qs.get("format") or ["tg"])[0],
                    scope=(qs.get("scope") or ["local_ok"])[0],
                    kind=(qs.get("kind") or [""])[0],
                    source=(qs.get("source") or [""])[0],
                    verified=verified_val,
                    client=(qs.get("client") or [None])[0],
                    network=(qs.get("network") or [None])[0],
                    profile=(qs.get("profile") or [None])[0],
                    account_user=account_user, admin=is_admin,
                ))
            if parsed.path == "/api/local/account/available":
                if not (is_admin or is_probe):
                    return self._send_json(403, {"ok": False, "error": "probe token required"})
                qs = parse_qs(parsed.query)
                exclude = account_user.get("id") if account_user else None
                return self._send_json(200, controller.account_username_available(
                    (qs.get("username") or [""])[0], exclude))
            if parsed.path in ("/api/local/account/me", "/api/local/account/devices"):
                if not account_user:
                    return self._send_json(401, {"ok": False, "error": "account login required"})
                if parsed.path.endswith("/me"):
                    return self._send_json(200, controller.account_me(account_user))
                return self._send_json(200, controller.account_devices(account_user))
            if parsed.path == "/api/local/account/results":
                if not account_user:
                    return self._send_json(401, {"ok": False, "error": "account login required"})
                qs = parse_qs(parsed.query)
                return self._send_json(200, controller.account_results_view(
                    account_user, (qs.get("network") or [None])[0],
                    (qs.get("only") or [None])[0]))
            if parsed.path == "/api/local/account/export-items":
                if not account_user:
                    return self._send_json(401, {"ok": False, "error": "account login required"})
                qs = parse_qs(parsed.query)
                return self._send_json(200, controller.account_export_items(
                    account_user,
                    (qs.get("category") or ["connected"])[0],
                    (qs.get("network") or [None])[0],
                    (qs.get("region") or [None])[0],
                    (qs.get("country") or [None])[0]))
            if parsed.path == "/api/local/account/export":
                if not account_user:
                    return self._send_json(401, {"ok": False, "error": "account login required"})
                qs = parse_qs(parsed.query)
                return self._send_json(200, controller.account_export(
                    account_user,
                    (qs.get("format") or ["base64"])[0],
                    (qs.get("category") or ["connected"])[0],
                    (qs.get("network") or [None])[0],
                    (qs.get("region") or [None])[0],
                    (qs.get("country") or [None])[0]))
            if parsed.path == "/api/local/candidates":
                qs = parse_qs(parsed.query)
                try:
                    limit = int((qs.get("limit") or ["50"])[0])
                    offset = int((qs.get("offset") or ["0"])[0])
                except ValueError:
                    raise ValueError("limit and offset must be integers") from None
                client = (qs.get("client") or [None])[0]
                network = (qs.get("network") or [None])[0]
                force = (qs.get("force") or ["0"])[0] in ("1", "true", "yes")
                include_server_dead = (
                    (qs.get("include_server_dead") or ["0"])[0] in ("1", "true", "yes"))
                return self._send_json(200, controller.local_candidates(
                    limit, offset, client, force, network,
                    account_user=account_user, admin=is_admin,
                    include_server_dead=include_server_dead))
            if parsed.path == "/api/local/results":
                qs = parse_qs(parsed.query)
                client = (qs.get("client") or [None])[0]
                network = (qs.get("network") or [None])[0]
                profile = (qs.get("profile") or [None])[0]
                only = (qs.get("only") or [None])[0]
                return self._send_json(200, controller.local_results_view(
                    client, network, profile, only,
                    account_user=account_user, admin=is_admin))
            if parsed.path == "/api/local/retest_candidates":
                qs = parse_qs(parsed.query)
                client = (qs.get("client") or [None])[0]
                network = (qs.get("network") or [None])[0]
                profile = (qs.get("profile") or [None])[0]
                before = (qs.get("before") or [None])[0]
                try:
                    limit = int((qs.get("limit") or ["50"])[0])
                    offset = int((qs.get("offset") or ["0"])[0])
                except ValueError:
                    raise ValueError("limit and offset must be integers") from None
                include_server_dead = (
                    (qs.get("include_server_dead") or ["0"])[0] in ("1", "true", "yes"))
                return self._send_json(200, controller.local_retest_candidates(
                    client, network, profile, before, limit, offset,
                    account_user=account_user, admin=is_admin,
                    include_server_dead=include_server_dead))
            if parsed.path == "/api/local/export-items":
                qs = parse_qs(parsed.query)
                category = (qs.get("category") or ["connected"])[0]
                client = (qs.get("client") or [None])[0]
                network = (qs.get("network") or [None])[0]
                profile = (qs.get("profile") or [None])[0]
                region = (qs.get("region") or [None])[0]
                country = (qs.get("country") or [None])[0]
                return self._send_json(200, controller.local_export_items(
                    category, client, region, country, network, profile,
                    account_user=account_user, admin=is_admin))
            if parsed.path == "/api/local/export":
                qs = parse_qs(parsed.query)
                fmt = (qs.get("format") or ["base64"])[0]
                category = (qs.get("category") or ["connected"])[0]
                client = (qs.get("client") or [None])[0]
                network = (qs.get("network") or [None])[0]
                profile = (qs.get("profile") or [None])[0]
                region = (qs.get("region") or [None])[0]
                country = (qs.get("country") or [None])[0]
                return self._send_json(200, controller.local_export(
                    fmt, category, client, region, country, network, profile,
                    account_user=account_user, admin=is_admin))
            if parsed.path == "/api/local/link":
                qs = parse_qs(parsed.query)
                tag = (qs.get("tag") or [""])[0]
                try:
                    return self._send_json(200, controller.local_link(
                        tag, account_user=account_user, admin=is_admin))
                except LookupError as exc:
                    return self._send_json(404, {"ok": False, "error": str(exc)})
            if parsed.path == "/api/local/agent":
                return self._send_download_text(
                    controller.local_agent_script(), "local_probe.py",
                    "text/x-python; charset=utf-8")
            if parsed.path == "/api/local/gui":
                exe = controller.local_gui_exe()
                if not exe:
                    return self._send_json(404, {"ok": False,
                                                 "error": "ProxGateLocal.exe is not uploaded on the server yet"})
                return self._send_file(exe, "ProxGateLocal.exe", "application/octet-stream")
            if parsed.path == "/api/local/setup":
                asset = controller.local_gui_asset("ProxGateLocal-Setup.exe")
                if not asset:
                    return self._send_json(404, {"ok": False,
                                                 "error": "ProxGateLocal-Setup.exe is not uploaded on the server yet"})
                return self._send_file(asset, "ProxGateLocal-Setup.exe", "application/octet-stream")
            if parsed.path == "/api/local/portable":
                asset = controller.local_gui_asset("ProxGateLocal-Portable.zip")
                if not asset:
                    return self._send_json(404, {"ok": False,
                                                 "error": "ProxGateLocal-Portable.zip is not uploaded on the server yet"})
                return self._send_file(asset, "ProxGateLocal-Portable.zip", "application/zip")
            if parsed.path == "/api/local/binary":
                qs = parse_qs(parsed.query)
                core = (qs.get("core") or ["sing-box"])[0]
                os_name = (qs.get("os") or [""])[0]
                arch = (qs.get("arch") or [""])[0]
                path = controller.ensure_binary(core, os_name, arch)
                return self._send_file(path, os.path.basename(path), "application/octet-stream")
            return self._send_json(404, {"ok": False, "error": "not found"})
        except accounts.UsernameTaken as exc:
            return self._send_json(409, {"ok": False, "error": str(exc)})
        except accounts.AuthError as exc:
            return self._send_json(401, {"ok": False, "error": str(exc)})
        except accounts.AccountError as exc:
            return self._send_json(400, {"ok": False, "error": str(exc)})
        except ValueError as exc:
            return self._send_json(400, {"ok": False, "error": str(exc)})
        except Exception as exc:                   # noqa: BLE001
            logger.exception("panel GET %s failed", parsed.path)
            return self._send_json(500, {"ok": False, "error": str(exc)})

    def do_POST(self):                             # noqa: N802
        parsed0 = urlsplit(self.path)
        local_path = parsed0.path.startswith("/api/local/")
        is_admin = False
        is_probe = False
        account_user = None
        if self._auth_limited():
            return
        if local_path:
            is_admin = self._authorized()
            is_probe = False if is_admin else self._authorized_token()
            account_user = self._account_user()
            if not (is_admin or is_probe or account_user):
                return self._deny()
        else:
            if not self._authorized():
                return self._deny()
            is_admin = True
        if (self.headers.get("X-Requested-With") or "").lower() != "proxgate-panel":
            self._drain_body()
            return self._send_json(403, {"ok": False, "error": "missing X-Requested-With header"})
        controller: PanelController = self.server.controller
        parsed = urlsplit(self.path)
        try:
            body = self._read_json() if parsed.path in (
                "/api/config", "/api/blacklist", "/api/unblacklist",
                "/api/local/results", "/api/local/proxies/results",
                "/api/local/account/register", "/api/local/account/login",
                "/api/local/account/logout", "/api/local/account/rename",
                "/api/local/account/password", "/api/local/account/device",
                "/api/local/account/device/rename", "/api/local/account/device/remove",
                "/api/local/account/guest", "/api/local/account/guest/rename") else {}
            if parsed.path in ("/api/local/account/register", "/api/local/account/login",
                               "/api/local/account/guest", "/api/local/account/guest/rename"):
                if not (is_admin or is_probe):
                    return self._send_json(403, {"ok": False, "error": "probe token required"})
                kind_map = {
                    "/api/local/account/register": "register",
                    "/api/local/account/login": "login",
                    "/api/local/account/guest": "guest",
                    "/api/local/account/guest/rename": "guest_rename",
                }
                kind = kind_map[parsed.path]
                gate_user = str(body.get("username") or body.get("client")
                                or body.get("old_username") or "").strip()
                retry = self._account_rate_gate(kind, gate_user)
                if retry:
                    return self._send_json(
                        429, {"ok": False, "error": "too many account attempts; try again later"},
                        extra_headers={"Retry-After": str(retry)})
                token = self._guest_token(body)
                if parsed.path == "/api/local/account/register":
                    return self._send_json(200, controller.account_register(
                        body, guest_token=token))
                if parsed.path == "/api/local/account/login":
                    return self._send_json(200, controller.account_login(body))
                if parsed.path == "/api/local/account/guest":
                    return self._send_json(200, controller.account_guest(
                        body, guest_token=token))
                return self._send_json(200, controller.guest_rename(
                    body, guest_token=token))
            if parsed.path.startswith("/api/local/account/"):
                if not account_user:
                    return self._send_json(401, {"ok": False, "error": "account login required"})
                if parsed.path == "/api/local/account/logout":
                    return self._send_json(200, controller.account_logout(self._user_token()))
                if parsed.path == "/api/local/account/rename":
                    return self._send_json(200, controller.account_rename(account_user, body))
                if parsed.path == "/api/local/account/password":
                    return self._send_json(200, controller.account_change_password(
                        account_user, body, keep_token=self._user_token()))
                if parsed.path == "/api/local/account/device":
                    return self._send_json(200, controller.account_device_add(account_user, body))
                if parsed.path == "/api/local/account/device/rename":
                    return self._send_json(200, controller.account_device_rename(account_user, body))
                if parsed.path == "/api/local/account/device/remove":
                    return self._send_json(200, controller.account_device_remove(account_user, body))
                return self._send_json(404, {"ok": False, "error": "not found"})
            if parsed.path == "/api/refresh":
                return self._send_json(200, controller.trigger_refresh())
            if parsed.path == "/api/restart":
                return self._send_json(200, controller.restart_cores())
            if parsed.path == "/api/test-egress":
                return self._send_json(200, controller.test_egress())
            if parsed.path == "/api/config":
                return self._send_json(200, controller.save_config(body))
            if parsed.path == "/api/blacklist":
                tag = str(body.get("tag") or "").strip()
                label = str(body.get("label") or "")
                if not tag:
                    raise ValueError("tag is required")
                return self._send_json(200, controller.blacklist_add(tag, label))
            if parsed.path == "/api/unblacklist":
                tag = str(body.get("tag") or "").strip()
                if not tag:
                    raise ValueError("tag is required")
                return self._send_json(200, controller.blacklist_remove(tag))
            if parsed.path == "/api/local/results":
                return self._send_json(200, controller.local_record_results(
                    body, account_user=account_user, admin=is_admin,
                    guest_token=self._guest_token(body)))
            if parsed.path == "/api/local/proxies/results":
                return self._send_json(200, controller.proxy_local_record_results(
                    body, account_user=account_user, admin=is_admin))
            if parsed.path == "/api/proxies/refresh":
                return self._send_json(200, controller.trigger_proxy_refresh())
            if parsed.path == "/api/proxies/speedtest":
                return self._send_json(200, controller.trigger_proxy_speedtest())
            return self._send_json(404, {"ok": False, "error": "not found"})
        except accounts.UsernameTaken as exc:
            return self._send_json(409, {"ok": False, "error": str(exc)})
        except accounts.AuthError as exc:
            return self._send_json(401, {"ok": False, "error": str(exc)})
        except accounts.AccountError as exc:
            return self._send_json(400, {"ok": False, "error": str(exc)})
        except ValueError as exc:
            return self._send_json(400, {"ok": False, "error": str(exc)})
        except Exception as exc:                   # noqa: BLE001
            logger.exception("panel POST %s failed", parsed.path)
            return self._send_json(500, {"ok": False, "error": str(exc)})


def start_panel(controller: PanelController, *, host: str, port: int,
                username: str, password: str, probe_token: str = "") -> PanelHTTPServer:
    """Start the panel in a daemon thread; returns the server for shutdown()."""
    if not password:
        raise ValueError("panel password must not be empty")
    if controller.ring is None:
        controller.ring = RingLogHandler()
    root = logging.getLogger()
    if controller.ring not in root.handlers:
        root.addHandler(controller.ring)
    server = PanelHTTPServer(
        (host, port), PanelHandler, controller=controller,
        username=username or "admin", password=password,
        probe_token=probe_token,
    )
    thread = threading.Thread(target=server.serve_forever, name="proxgate-panel", daemon=True)
    thread.start()
    return server
