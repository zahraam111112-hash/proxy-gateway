"""Telegram MTProto proxy collection, parsing and reachability probing.

Sources (all free/auto-updated public lists; verified live 2026-12-17):

* ``0xRadikal/Free-Telegram-Proxy`` — verified tier JSON with real MTProto
  relay checks every ~15 min, plus country/ASN/RTT/uptime metadata.
* ``SoliSpirit/mtproto`` — ``verified.txt`` (TDLib connection test, 12 h).
* ``tgmtproxy/telegram-mtproto-proxy-list`` — hourly alive list (~900).
* ``Argh94/Proxy-List`` — hourly ``MTProto.txt``.
* ``dubblebyte/free-mtproto-proxies`` — tested every few hours.

A Telegram proxy link is ``tg://proxy?server=HOST&port=PORT&secret=HEX``
(also shared as ``https://t.me/proxy?...``). Every source is parsed into one
canonical record keyed by a short hash of ``(server, port, secret)``.

Testing from a server/laptop is deliberately honest about what can be proven
without a TDLib session:

* ``ok`` / ``latency_ms`` — TCP connection established and round-trip time.
* ``tls_ok`` — for FakeTLS (``ee``) secrets with an embedded domain, a TLS
  handshake succeeds with that SNI. ``None`` means "not applicable" (plain or
  secure secrets), not a failure.

Source-level verification (``source_verified``) is kept separately so the UI
can rank links that an upstream runner confirmed with a real Telegram handshake.
"""
from __future__ import annotations

import asyncio
import collections
import copy
import gzip
import hashlib
import json
import logging
import os
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .links import blocked_target_reason, is_ip_literal

logger = logging.getLogger("proxgate.telegram_proxy")

MAX_SOURCE_BYTES = 16 << 20
_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) proxgate-proxy-collector/1"

#: Curated free MTProto feeds. ``format`` is "text" or "0xradikal-json".
DEFAULT_PROXY_SOURCES = [
    {
        "name": "0xradikal-verified",
        "url": "https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/main/verified/proxies.json",
        "format": "0xradikal-json",
        "verified": True,
    },
    {
        "name": "solispirit-verified",
        "url": "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt",
        "format": "text",
        "verified": True,
    },
    {
        "name": "tgmtproxy",
        "url": "https://raw.githubusercontent.com/tgmtproxy/telegram-mtproto-proxy-list/main/proxies.txt",
        "format": "text",
        "verified": False,
    },
    {
        "name": "argh94-mtproto",
        "url": "https://raw.githubusercontent.com/Argh94/Proxy-List/main/MTProto.txt",
        "format": "text",
        "verified": False,
    },
    {
        "name": "dubblebyte",
        "url": "https://raw.githubusercontent.com/dubblebyte/free-mtproto-proxies/main/all_proxies.txt",
        "format": "text",
        "verified": False,
    },
]

_SECRET_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_HOST_RE = re.compile(r"^(?=.{3,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
_TLS_CTX: ssl.SSLContext | None = None


def _tls_context() -> ssl.SSLContext:
    global _TLS_CTX
    if _TLS_CTX is None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        _TLS_CTX = ctx
    return _TLS_CTX


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def secret_info(secret: str) -> dict:
    """Client-visible type of an MTProto secret and FakeTLS SNI domain.

    ``ee…`` secrets are FakeTLS (domain appended after 17 bytes), ``dd…`` are
    marked secure by the verified feeds, and any other 16-byte hex is plain.
    """
    value = (secret or "").strip().lower()
    if not _SECRET_RE.match(value) or len(value) % 2:
        return {"secret_type": "invalid", "sni": ""}
    if value.startswith("ee"):
        sni = ""
        try:
            raw = bytes.fromhex(value)
            tail = raw[17:].decode("ascii", "ignore").strip("\x00")
        except ValueError:
            tail = ""
        candidate = tail.lower().strip(".")
        if (candidate and "." in candidate and ".." not in candidate
                and not any(ch in candidate for ch in " /:\\@")):
            try:
                candidate.encode("idna")
            except UnicodeError:
                candidate = ""
        if candidate and _HOST_RE.match(candidate):
            sni = candidate
        return {"secret_type": "fake_tls", "sni": sni}
    if value.startswith("dd"):
        return {"secret_type": "secure", "sni": ""}
    return {"secret_type": "plain", "sni": ""}


def proxy_id(server: str, port: int, secret: str, kind: str = "mtproto") -> str:
    key = "%s|%s|%d|%s" % (kind, server.lower(), int(port), secret.lower())
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]


def _make_record(server: str, port, secret: str, *, source_name: str = "",
                 source_verified: bool = False, official: dict | None = None) -> dict:
    host = str(server or "").strip().strip("[]").lower()
    if not host or any(ch in host for ch in " /\t\r\n"):
        raise ValueError("bad server")
    try:
        port_i = int(str(port).strip())
    except (TypeError, ValueError):
        raise ValueError("bad port") from None
    if not 1 <= port_i <= 65535:
        raise ValueError("port out of range")
    sec = str(secret or "").strip().lower()
    if not _SECRET_RE.match(sec) or len(sec) % 2:
        raise ValueError("bad secret")
    info = secret_info(sec)
    if info["secret_type"] == "invalid":
        raise ValueError("bad secret")
    query = urllib.parse.urlencode(
        [("server", host), ("port", str(port_i)), ("secret", sec)])
    origin = []
    country = ""
    sni = info["sni"]
    rec = {
        "id": proxy_id(host, port_i, sec),
        "kind": "mtproto",
        "server": host,
        "port": port_i,
        "secret": sec,
        "secret_type": info["secret_type"],
        "sni": sni,
        "link": "tg://proxy?" + query,
        "tme_link": "https://t.me/proxy?" + query,
        "source_names": [source_name] if source_name else [],
        "source_verified": bool(source_verified),
        "origin_sources": origin,
        "country": country,
        "ip": "",
        "asn": "",
        "asn_org": "",
        "site_rtt_ms": None,
        "uptime": None,
        "checks": None,
        "tier": "",
        "first_seen": time.time(),
        "last_seen": time.time(),
        "server_test": None,
        "server_test_at": None,
    }
    if isinstance(official, dict):
        for src_key, dst_key in (
            ("country", "country"), ("ip", "ip"), ("asn", "asn"),
            ("asn_org", "asn_org"), ("rtt_ms", "site_rtt_ms"),
            ("uptime", "uptime"), ("checks", "checks"), ("type", "tier"),
        ):
            value = official.get(src_key)
            if value is not None and value != "":
                if dst_key in ("site_rtt_ms", "uptime"):
                    try:
                        value = float(value)
                    except (TypeError, ValueError):
                        continue
                elif dst_key in ("asn", "asn_org", "ip", "country", "tier"):
                    value = str(value)[:64]
                rec[dst_key] = value
        rec["country"] = str(rec.get("country") or "").upper()[:8]
        if isinstance(official.get("sources"), list):
            rec["origin_sources"] = sorted({str(x)[:40] for x in official["sources"]
                                            if str(x).strip()})[:30]
    return rec


def parse_proxy_line(line: str, *, source_name: str = "",
                     source_verified: bool = False) -> dict | None:
    """Parse one ``tg://proxy`` or ``https://t.me/proxy`` line.

    Returns a record, or None for blank/comment/header lines. Raises
    ``ValueError`` for a malformed proxy link.
    """
    text = (line or "").strip()
    if not text or text.startswith("#") or text.startswith("//"):
        return None
    lowered = text.lower()
    if not (lowered.startswith("tg://proxy?") or "//t.me/proxy?" in lowered
            or "//telegram.me/proxy?" in lowered
            or "//www.t.me/proxy?" in lowered):
        return None
    if "tg://" in lowered:
        parts = urllib.parse.urlsplit(text)
        if parts.scheme.lower() != "tg" or parts.netloc.lower() != "proxy":
            raise ValueError("not a tg://proxy link")
        query = parts.query
    else:
        parts = urllib.parse.urlsplit(text)
        if parts.path.strip("/").lower() != "proxy":
            raise ValueError("not a t.me/proxy link")
        query = parts.query
    params = urllib.parse.parse_qs(query, keep_blank_values=False)
    server = (params.get("server") or [""])[0]
    port = (params.get("port") or [""])[0]
    secret = (params.get("secret") or [""])[0]
    return _make_record(server, port, secret, source_name=source_name,
                        source_verified=source_verified)


def parse_text_source(text: str, *, source_name: str = "",
                      source_verified: bool = False) -> tuple[list[dict], list[str]]:
    records: dict[str, dict] = {}
    errors: list[str] = []
    for lineno, raw in enumerate((text or "").splitlines(), start=1):
        try:
            rec = parse_proxy_line(raw, source_name=source_name,
                                   source_verified=source_verified)
        except ValueError as exc:
            if raw.strip() and not raw.strip().startswith("#"):
                errors.append("line %d: %s" % (lineno, exc))
            continue
        if rec is not None:
            records[rec["id"]] = rec
    return list(records.values()), errors


def parse_0xradikal_json(text: str, *, source_name: str = "",
                         source_verified: bool = True) -> tuple[list[dict], list[str]]:
    """Parse the rich 0xRadikal ``verified/proxies.json`` list metadata."""
    try:
        data = json.loads(text or "[]")
    except ValueError as exc:
        return [], ["json: %s" % exc]
    if isinstance(data, dict):
        data = data.get("proxies") or data.get("items") or data.get("data") or []
    if not isinstance(data, list):
        return [], ["json: expected a list"]
    records: dict[str, dict] = {}
    errors: list[str] = []
    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            continue
        try:
            rec = _make_record(
                item.get("server"), item.get("port"), item.get("secret"),
                source_name=source_name, source_verified=source_verified,
                official=item,
            )
        except ValueError as exc:
            errors.append("item %d: %s" % (idx, exc))
            continue
        # 0xRadikal type names: classic / faketls / secure.
        tier = str(item.get("type") or "").strip().lower()
        if tier == "faketls":
            rec["secret_type"] = "fake_tls"
        elif tier == "secure":
            rec["secret_type"] = "secure"
        elif tier == "classic":
            rec["secret_type"] = "plain"
        else:
            tier = ""
        rec["tier"] = tier
        records[rec["id"]] = rec
    return list(records.values()), errors


def parse_source_content(text: str, *, fmt: str, source_name: str,
                         source_verified: bool = False) -> tuple[list[dict], list[str]]:
    if fmt == "0xradikal-json":
        return parse_0xradikal_json(text, source_name=source_name,
                                    source_verified=source_verified)
    return parse_text_source(text, source_name=source_name,
                             source_verified=source_verified)


def _fetch_sync(url: str, timeout_s: float) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": _UA, "Accept": "*/*"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout_s, context=ctx) as response:
        content = response.read(MAX_SOURCE_BYTES + 1)
        if len(content) > MAX_SOURCE_BYTES:
            raise ValueError("source body too large")
        if content[:2] == b"\x1f\x8b":
            content = gzip.decompress(content)
        charset = response.headers.get_content_charset() or "utf-8"
        try:
            return content.decode(charset, errors="replace")
        except LookupError:
            return content.decode("utf-8", errors="replace")


async def collect_sources(sources: list[dict], *, timeout_s: float = 25.0,
                          fetch_fn=None) -> tuple[list[dict], list[dict]]:
    """Fetch all proxy feeds concurrently; returns (records, source_reports)."""
    fetch = fetch_fn or _fetch_sync

    async def one(item: dict) -> tuple[list[dict], dict]:
        name = str(item.get("name") or item.get("url") or "source")
        url = str(item.get("url") or "")
        fmt = str(item.get("format") or "text")
        verified = bool(item.get("verified"))
        report = {"name": name, "url": url, "ok": False, "records": 0,
                  "error": "", "errors": 0}
        if not url:
            report["error"] = "missing url"
            return [], report
        try:
            text = await asyncio.to_thread(fetch, url, timeout_s)
            records, errors = parse_source_content(
                text, fmt=fmt, source_name=name, source_verified=verified)
            report["ok"] = True
            report["records"] = len(records)
            report["errors"] = len(errors)
            return records, report
        except Exception as exc:               # noqa: BLE001 — one dead feed is fine
            report["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:180])
            logger.warning("proxy source %s failed: %s", name, report["error"])
            return [], report

    results = await asyncio.gather(*(one(item) for item in sources if item))
    merged: dict[str, dict] = {}
    reports: list[dict] = []
    for records, report in results:
        reports.append(report)
        for rec in records:
            rid = rec["id"]
            if rid in merged:
                old = merged[rid]
                old["source_names"] = sorted(set(old["source_names"]) | set(rec["source_names"]))
                old["source_verified"] = bool(old["source_verified"] or rec["source_verified"])
                if rec.get("origin_sources"):
                    old["origin_sources"] = sorted(set(old.get("origin_sources") or [])
                                                   | set(rec["origin_sources"]))[:30]
                for key in ("country", "ip", "asn", "asn_org", "site_rtt_ms",
                            "uptime", "checks", "tier"):
                    if old.get(key) in (None, "", 0) and rec.get(key) not in (None, "", 0):
                        old[key] = rec[key]
            else:
                merged[rid] = rec
    return list(merged.values()), reports


async def target_block_reason(host: str, port: int = 0,
                              timeout_s: float = 4.0) -> str:
    """Why a proxy endpoint is unsafe to dial from the server/laptop, or ''.

    Public feeds can be edited by anyone. Literal private/loopback/metadata
    addresses are refused outright, and a hostname is resolved first so a
    public-looking name pointing at 127.0.0.1 or 169.254.169.254 is refused too.
    """
    reason = blocked_target_reason(host)
    if reason:
        return reason
    if is_ip_literal(host):
        return ""
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout=timeout_s)
    except Exception:                          # noqa: BLE001 — connect will fail honestly
        return ""
    for info in infos or []:
        address = info[4][0]
        bad = blocked_target_reason(address)
        if bad:
            return "resolves to %s (%s)" % (address, bad)
    return ""

async def probe_proxy(proxy: dict, *, timeout_s: float = 2.5,
                      tls_probe: bool = True, allow_private: bool = False) -> dict:
    """TCP reachability + optional FakeTLS handshake probe for one proxy."""
    host = str(proxy.get("server") or "")
    try:
        port = int(proxy.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    result = {
        "ok": False,
        "latency_ms": None,
        "tls_ok": None,
        "tls_latency_ms": None,
        "error": "",
        "tls_error": "",
        "at": time.time(),
    }
    if not host or not 0 < port < 65536:
        result["error"] = "bad endpoint"
        return result
    if not allow_private:
        try:
            reason = await target_block_reason(host, port,
                                               timeout_s=min(4.0, max(1.0, timeout_s)))
        except Exception:                      # noqa: BLE001
            reason = ""
        if reason:
            result["error"] = "blocked target: %s" % reason[:120]
            return result

    started = time.perf_counter()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout_s)
        result["latency_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
        result["ok"] = True
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
        except Exception:                      # noqa: BLE001
            pass
    except asyncio.TimeoutError:
        result["error"] = "timeout"
        return result
    except Exception as exc:                   # noqa: BLE001
        result["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
        return result
    finally:
        if writer is not None and not writer.is_closing():
            try:
                writer.close()
            except Exception:                  # noqa: BLE001
                pass

    sni = str(proxy.get("sni") or "")
    if tls_probe and proxy.get("secret_type") == "fake_tls" and sni:
        tls_started = time.perf_counter()
        tls_writer = None
        try:
            _r, tls_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=_tls_context(),
                                        server_hostname=sni),
                timeout=timeout_s)
            result["tls_ok"] = True
            result["tls_latency_ms"] = round(
                (time.perf_counter() - tls_started) * 1000.0, 1)
            try:
                tls_writer.close()
                await asyncio.wait_for(tls_writer.wait_closed(), timeout=0.5)
            except Exception:                  # noqa: BLE001
                pass
        except asyncio.TimeoutError:
            result["tls_ok"] = False
            result["tls_error"] = "timeout"
        except Exception as exc:               # noqa: BLE001
            result["tls_ok"] = False
            result["tls_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
        finally:
            if tls_writer is not None and not tls_writer.is_closing():
                try:
                    tls_writer.close()
                except Exception:              # noqa: BLE001
                    pass
    return result


async def probe_proxies(proxies: list[dict], *, timeout_s: float = 2.5,
                        concurrency: int = 128, tls_probe: bool = True,
                        progress_cb=None, probe_fn=None) -> dict[str, dict]:
    """Probe proxies concurrently; returns {id: probe_result}."""
    sem = asyncio.Semaphore(max(1, int(concurrency)))
    probe = probe_fn or probe_proxy
    results: dict[str, dict] = {}
    lock = asyncio.Lock()
    total = len(proxies)

    async def one(proxy: dict) -> None:
        async with sem:
            res = await probe(proxy, timeout_s=timeout_s, tls_probe=tls_probe)
        async with lock:
            results[str(proxy.get("id") or "")] = res
            done = len(results)
        if progress_cb is not None:
            try:
                progress_cb(done, total)
            except Exception:                  # noqa: BLE001
                pass

    if total:
        await asyncio.gather(*(one(p) for p in proxies))
    return results


def _merge_old_record(new: dict, old: dict) -> dict:
    rec = copy.deepcopy(new)
    if old:
        rec["first_seen"] = old.get("first_seen", rec.get("first_seen"))
        rec["last_seen"] = rec.get("last_seen") or time.time()
        if old.get("source_names"):
            rec["source_names"] = sorted(set(old.get("source_names") or [])
                                         | set(rec.get("source_names") or []))
        rec["source_verified"] = bool(rec.get("source_verified")
                                      or old.get("source_verified"))
        for key in ("country", "ip", "asn", "asn_org", "site_rtt_ms",
                    "uptime", "checks", "tier"):
            if rec.get(key) in (None, "", 0) and old.get(key) not in (None, "", 0):
                rec[key] = old[key]
        if rec.get("server_test") is None and old.get("server_test") is not None:
            rec["server_test"] = old.get("server_test")
            rec["server_test_at"] = old.get("server_test_at")
    return rec


def _priority(rec: dict, old: dict | None) -> tuple:
    old_ok = bool(((old or {}).get("server_test") or {}).get("ok"))
    rtt = rec.get("site_rtt_ms")
    try:
        rtt_value = float(rtt) if rtt is not None else 1e9
    except (TypeError, ValueError):
        rtt_value = 1e9
    return (not bool(rec.get("source_verified")), not old_ok, rtt_value,
            str(rec.get("server") or ""), int(rec.get("port") or 0))


async def refresh_proxies(
    store,
    sources: list[dict] | None = None,
    *,
    timeout_s: float = 2.5,
    concurrency: int = 128,
    tls_probe: bool = True,
    max_candidates: int = 3000,
    retain_healthy_hours: int = 24,
    fetch_fn=None,
    probe_fn=None,
    progress_cb=None,
) -> dict:
    """Fetch feeds, probe endpoints and publish a fresh catalog into the store.

    Existing catalog records keep ``first_seen`` and source metadata; healthy
    records that disappeared from all feeds are retained for
    ``retain_healthy_hours`` (and re-probed) so a transient feed failure never
    empties the proxy list. Stale records are dropped.
    """
    sources = list(DEFAULT_PROXY_SOURCES if sources is None else sources)
    started = time.time()
    store.meta_set("proxy_state", {
        "refreshing": True, "started_at": _now_iso(), "progress": 0, "total": 0,
        "last_error": "",
    })
    try:
        incoming, reports = await collect_sources(
            sources, timeout_s=max(timeout_s * 4, 15.0), fetch_fn=fetch_fn)
        now = time.time()
        existing = {str(p.get("id")): p for p in store.proxies() if p.get("id")}
        active: dict[str, dict] = {}
        for rec in incoming:
            active[rec["id"]] = _merge_old_record(rec, existing.get(rec["id"]))
        retain_s = max(1, int(retain_healthy_hours)) * 3600
        for rid, old in existing.items():
            if rid in active:
                continue
            last_seen = float(old.get("last_seen") or 0)
            server_test = old.get("server_test") or {}
            if server_test.get("ok") and now - last_seen <= retain_s:
                kept = copy.deepcopy(old)
                kept["last_seen"] = now
                kept["retained"] = True
                active[rid] = kept
        candidates = list(active.values())
        candidates.sort(key=lambda rec: _priority(rec, existing.get(rec.get("id"))))
        cap_skipped = 0
        if max_candidates and len(candidates) > max_candidates:
            cap_skipped = len(candidates) - max_candidates
            candidates = candidates[:max_candidates]
            active = {rec["id"]: rec for rec in candidates}
            # Keep previously healthy records beyond the cap if not overwritten.
            for rid, old in existing.items():
                if rid not in active and (old.get("server_test") or {}).get("ok") \
                        and now - float(old.get("last_seen") or 0) <= retain_s:
                    active[rid] = old

        store.meta_set("proxy_state", {
            "refreshing": True, "started_at": _now_iso(),
            "progress": 0, "total": len(candidates), "last_error": "",
        })

        results = await probe_proxies(
            candidates, timeout_s=timeout_s, concurrency=concurrency,
            tls_probe=tls_probe, progress_cb=progress_cb, probe_fn=probe_fn)

        counts = collections.Counter()
        for rec in active.values():
            rid = rec["id"]
            res = results.get(rid)
            if res is None:
                continue
            rec["server_test"] = res
            rec["server_test_at"] = res.get("at") or time.time()
            rec.pop("retained", None)
            if res.get("ok"):
                counts["reachable"] += 1
                if res.get("tls_ok") is True:
                    counts["tls_ok"] += 1
                if res.get("tls_ok") is False:
                    counts["tls_fail"] += 1
            else:
                counts["unreachable"] += 1
            if rec.get("source_verified"):
                counts["source_verified"] += 1
        store.replace_proxy_catalog(active)
        state = {
            "refreshing": False,
            "last_refresh": _now_iso(),
            "last_refresh_epoch": time.time(),
            "duration_s": round(time.time() - started, 2),
            "sources": [
                {k: r.get(k) for k in ("name", "url", "ok", "records", "errors", "error")}
                for r in reports
            ],
            "total": len(active),
            "tested": len(results),
            "reachable": counts["reachable"],
            "unreachable": counts["unreachable"],
            "tls_ok": counts["tls_ok"],
            "tls_fail": counts["tls_fail"],
            "source_verified": counts["source_verified"],
            "cap_skipped": cap_skipped,
            "last_error": "",
        }
        store.meta_set("proxy_state", state)
        logger.info(
            "proxy catalog: %d links from %d/%d sources, %d reachable (%d tls ok) in %.1fs",
            len(active), sum(1 for r in reports if r.get("ok")), len(reports),
            counts["reachable"], counts["tls_ok"], time.time() - started,
        )
        return state
    except asyncio.CancelledError:
        store.meta_set("proxy_state", {"refreshing": False,
                                       "last_error": "cancelled"})
        raise
    except Exception as exc:                   # noqa: BLE001
        logger.exception("proxy catalog refresh failed")
        store.meta_set("proxy_state", {
            "refreshing": False,
            "last_refresh": _now_iso(),
            "last_refresh_epoch": time.time(),
            "last_error": "%s: %s" % (type(exc).__name__, str(exc)[:200]),
        })
        raise
