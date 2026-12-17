"""Cloudflare clean-IP discovery and endpoint rewriting.

Inspired by SenPaiScanner: many feed entries are Cloudflare Workers configs
whose server address is a Cloudflare edge IP that is dead or filtered from
here, while the SNI/Host still names a working worker. Any Cloudflare edge IP
routes by SNI/Host, so replacing the dead address with a nearby edge that
actually answers TLS + HTTP /cdn-cgi/trace turns a dead config into a working
one (the original port is kept when it is a Cloudflare HTTPS port, otherwise
443 is used).

Everything here is stdlib-only and deliberately gentle: a small random sample
of Cloudflare's published ranges is probed per cycle, bounded concurrency, and
the latency-ranked survivors are cached on the state volume by the caller.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import random
import socket
import ssl
import threading
import time
from dataclasses import replace

from .links import Link, rewrite_endpoint

logger = logging.getLogger(__name__)

# Published at https://www.cloudflare.com/ips-v4/ (verified 2026-12-17).
CF_V4_RANGES = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)

# Published at https://www.cloudflare.com/ips-v6/ (used for detection only;
# clean IPs are discovered on IPv4).
CF_V6_RANGES = (
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)

_CF_NETS_V4 = tuple(ipaddress.ip_network(r) for r in CF_V4_RANGES)
_CF_NETS_ALL = _CF_NETS_V4 + tuple(ipaddress.ip_network(r) for r in CF_V6_RANGES)
_CF_SAMPLE_RANGES = tuple(
    (int(n.network_address), n.num_addresses) for n in _CF_NETS_V4
)
_CF_SAMPLE_CUM = []
_total = 0
for _base, _size in _CF_SAMPLE_RANGES:
    _total += _size
    _CF_SAMPLE_CUM.append(_total)

TRACE_HOST = "speed.cloudflare.com"
TRACE_PATH = "/cdn-cgi/trace"
CF_HTTPS_PORTS = frozenset({443, 2053, 2083, 2087, 2096, 8443})
CF_NAME_SUFFIXES = (".workers.dev", ".pages.dev", ".trycloudflare.com", ".cdn.cloudflare.net")
_CF_SCHEMES = frozenset({"vless", "vmess", "trojan"})
_CF_TRANSPORTS = frozenset({"tcp", "ws", "grpc", "http", "h2", "httpupgrade", "xhttp", "splithttp", ""})
_SSL_CTX: ssl.SSLContext | None = None
_SSL_LOCK = threading.Lock()


def _ssl_context() -> ssl.SSLContext:
    """One shared client context: loading the CA bundle 48x per scan is waste."""
    global _SSL_CTX
    if _SSL_CTX is None:
        with _SSL_LOCK:
            if _SSL_CTX is None:
                _SSL_CTX = ssl.create_default_context()
    return _SSL_CTX


def is_cloudflare_ip(host: str) -> bool:
    try:
        address = ipaddress.ip_address((host or "").strip().strip("[]"))
    except ValueError:
        return False
    return any(address in net for net in _CF_NETS_ALL)


def _cf_name(host: str) -> bool:
    value = (host or "").strip().strip("[]").lower().rstrip(".")
    return any(value.endswith(suffix) for suffix in CF_NAME_SUFFIXES)


def is_cf_fronted(link: Link) -> bool:
    """True for configs that can be re-pointed at another Cloudflare edge IP.

    Only TLS, TCP-based proxy links qualify: the worker is selected by SNI/Host,
    so those fields must exist and are preserved untouched. UDP transports and
    plaintext links are never Cloudflare-fronted this way.
    """
    if link.scheme not in _CF_SCHEMES or not link.tls:
        return False
    if link.transport not in _CF_TRANSPORTS:
        return False
    if not (link.sni or link.host):
        return False
    if is_cloudflare_ip(link.server):
        return True
    return any(_cf_name(value) for value in (link.server, link.sni, link.host))


def cf_tag(link: Link, ip: str) -> str:
    digest = hashlib.sha256(("%s|%s" % (link.tag, ip)).encode()).hexdigest()[:8]
    return "%s-cf-%s" % (link.scheme, digest)


def make_cf_link(link: Link, ip: str) -> Link:
    """Same worker config, pointed at a discovered clean Cloudflare edge IP."""
    port = link.port if link.port in CF_HTTPS_PORTS else 443
    raw = rewrite_endpoint(link.raw, ip, port) if link.raw else ""
    return replace(link, server=ip, port=port, tag=cf_tag(link, ip), raw=raw)


def sample_ips(count: int, rng: random.Random | None = None) -> list[str]:
    """A weighted random sample of Cloudflare IPv4 addresses (no duplicates)."""
    rng = rng or random.Random()
    if count <= 0:
        return []
    out: list[str] = []
    seen: set[str] = set()
    attempts = 0
    while len(out) < count and attempts < count * 20:
        attempts += 1
        pick = rng.randrange(_total)
        for (base, size), cum in zip(_CF_SAMPLE_RANGES, _CF_SAMPLE_CUM):
            if pick < cum:
                # Skip network/broadcast-style edge values; size is always > 2.
                offset = pick - (cum - size)
                value = base + 1 + (offset % (size - 2))
                ip = str(ipaddress.IPv4Address(value))
                if ip not in seen:
                    seen.add(ip)
                    out.append(ip)
                break
    return out


def parse_trace(data: bytes) -> tuple[int, dict]:
    """(http_status, key=value map) from a raw /cdn-cgi/trace response."""
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = 0
    if lines:
        parts = lines[0].split(b" ")
        if len(parts) > 1 and parts[1].isdigit():
            status = int(parts[1])
    info: dict = {}
    for line in body.decode("utf-8", "ignore").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            info[key.strip()] = value.strip()
    return status, info


def probe_cf_ip(ip: str, port: int = 443, timeout_s: float = 2.5) -> dict | None:
    """One TLS + HTTP /cdn-cgi/trace probe against a Cloudflare edge IP."""
    started = time.monotonic()
    try:
        raw = socket.create_connection((ip, port), timeout=timeout_s)
        ctx = _ssl_context()
        conn = ctx.wrap_socket(raw, server_hostname=TRACE_HOST)
        try:
            conn.settimeout(timeout_s)
            request = (
                "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: proxgate-cf/1\r\n"
                "Connection: close\r\n\r\n" % (TRACE_PATH, TRACE_HOST)
            )
            conn.sendall(request.encode())
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 16384:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
        finally:
            conn.close()
    except (OSError, ssl.SSLError, TimeoutError):
        return None

    status, info = parse_trace(data)
    if status != 200 or not info.get("colo"):
        return None
    return {
        "ip": ip,
        "port": port,
        "colo": info.get("colo", ""),
        "latency_ms": round((time.monotonic() - started) * 1000.0, 1),
    }


async def discover_clean_ips(
    *,
    probe_count: int = 48,
    keep: int = 6,
    concurrency: int = 16,
    timeout_s: float = 2.5,
) -> list[dict]:
    """Probe a random sample of Cloudflare edges; return the fastest live ones."""
    probe_count = max(1, min(200, int(probe_count)))
    keep = max(1, min(20, int(keep)))
    concurrency = max(1, min(32, int(concurrency)))
    ips = sample_ips(probe_count)
    gate = asyncio.Semaphore(concurrency)
    started = time.monotonic()

    async def one(ip: str):
        async with gate:
            return await asyncio.to_thread(probe_cf_ip, ip, 443, timeout_s)

    results = await asyncio.gather(*(one(ip) for ip in ips))
    alive = [r for r in results if r]
    alive.sort(key=lambda r: r["latency_ms"])
    picked = alive[:keep]
    logger.info(
        "cloudflare probe: %d/%d edges alive in %.1fs; keeping %s",
        len(alive), len(ips), time.monotonic() - started,
        ", ".join("%s(%s,%.0fms)" % (r["ip"], r["colo"], r["latency_ms"]) for r in picked)
        or "none",
    )
    return picked


def probe_sni(ip: str, sni: str, host: str = "", port: int = 443,
              path: str = "/", timeout_s: float = 2.5) -> dict:
    """TLS + HTTP probe of one Cloudflare edge IP with the *real* SNI.

    Canary probes use speed.cloudflare.com; this one uses the worker/Pages
    SNI and Host from an actual config so we can tell an IP/edge problem from
    a blocked or unconfigured SNI/hostname.
    """
    sni = (sni or "").strip().strip("[]")
    host = (host or sni).strip()
    out = {
        "ip": ip, "sni": sni, "host": host, "port": int(port),
        "ok": False, "status": 0, "error": "", "error_type": "",
        "latency_ms": None,
    }
    if not sni:
        out["error"] = "empty SNI"
        out["error_type"] = "input"
        return out
    started = time.monotonic()
    conn = None
    raw = None
    try:
        raw = socket.create_connection((ip, int(port)), timeout=timeout_s)
        conn = _ssl_context().wrap_socket(raw, server_hostname=sni)
        try:
            conn.settimeout(timeout_s)
            request = (
                "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: proxgate-sni/1\r\n"
                "Accept: */*\r\nConnection: close\r\n\r\n" % (path or "/", host)
            )
            conn.sendall(request.encode("ascii", "ignore"))
            data = b""
            while b"\r\n" not in data and len(data) < 16384:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
        finally:
            try:
                conn.close()
            except OSError:
                pass
    except ssl.SSLCertVerificationError as exc:
        out["error"] = "cert: %s" % str(exc)[:120]
        out["error_type"] = "cert"
    except ssl.SSLError as exc:
        out["error"] = "tls: %s" % str(exc)[:120]
        out["error_type"] = "tls"
    except (socket.timeout, TimeoutError):
        out["error"] = "timeout"
        out["error_type"] = "timeout"
    except ConnectionResetError:
        out["error"] = "connection reset"
        out["error_type"] = "reset"
    except ConnectionRefusedError:
        out["error"] = "connection refused"
        out["error_type"] = "refused"
    except OSError as exc:
        out["error"] = "os: %s" % str(exc)[:120]
        out["error_type"] = "os"
    finally:
        if conn is None and raw is not None:
            try:
                raw.close()
            except OSError:
                pass
        out["latency_ms"] = round((time.monotonic() - started) * 1000.0, 1)

    if out["error_type"]:
        return out
    if not data:
        out["error"] = "no response"
        out["error_type"] = "no_response"
        return out
    first_line = data.split(b"\r\n", 1)[0].split(b" ")
    if len(first_line) >= 2 and first_line[1].isdigit():
        out["status"] = int(first_line[1])
    if 100 <= out["status"] < 600:
        out["ok"] = True
        return out
    out["error"] = "bad response: %s" % data[:60].decode("latin1", "replace")
    out["error_type"] = "http"
    return out


def classify_sni_attempts(attempts: list[dict]) -> dict:
    """Turn per-edge canary/SNI results into a blocked-vs-OK diagnosis."""
    if not attempts:
        return {"status": "skipped", "sni_ok": None, "sni_blocked": False,
                "error": "no clean edge IP available"}
    for attempt in attempts:
        if attempt.get("sni_ok"):
            return {
                "status": "ok", "sni_ok": True, "sni_blocked": False,
                "ip": attempt.get("ip", ""), "status_code": attempt.get("sni_status", 0),
                "error": "", "error_type": "",
            }
    canary_ok = [a for a in attempts if a.get("canary_ok")]
    if canary_ok:
        bad = attempts[0]
        return {
            "status": "blocked", "sni_ok": False, "sni_blocked": True,
            "ip": bad.get("ip", ""), "status_code": bad.get("sni_status", 0),
            "error": bad.get("sni_error", "") or "SNI failed while canary edge worked",
            "error_type": bad.get("sni_error_type", ""),
        }
    bad = attempts[0]
    return {
        "status": "edge_unreachable", "sni_ok": None, "sni_blocked": False,
        "ip": bad.get("ip", ""), "status_code": bad.get("sni_status", 0),
        "error": bad.get("sni_error", "") or "no clean Cloudflare edge reachable",
        "error_type": bad.get("sni_error_type", ""),
    }


def clean_ip_values(ips: list | None, limit: int | None = None) -> list[str]:
    out: list[str] = []
    for entry in ips or []:
        if isinstance(entry, dict):
            value = str(entry.get("ip") or "").strip()
        else:
            value = str(entry or "").strip()
        if value and value not in out:
            out.append(value)
            if limit is not None and len(out) >= limit:
                break
    return out


def diagnose_sni(link: Link, ips: list | None, *, max_ips: int = 2,
                 timeout_s: float = 2.0) -> dict:
    """Diagnose one config's real SNI against clean Cloudflare edge IPs."""
    if not is_cf_fronted(link):
        return {"applicable": False, "status": "skipped", "sni_ok": None,
                "sni_blocked": False, "sni": link.sni or "", "host": link.host or "",
                "error": "", "attempts": []}
    sni = (link.sni or link.host or "").strip()
    host = (link.host or link.sni or "").strip()
    port = link.port if link.port in CF_HTTPS_PORTS else 443
    values = clean_ip_values(ips, limit=max(1, int(max_ips)))
    attempts: list[dict] = []
    for ip in values:
        canary = probe_cf_ip(ip, port, timeout_s)
        canary_ok = bool(canary)
        real = probe_sni(ip, sni, host, port, "/", timeout_s)
        attempts.append({
            "ip": ip,
            "canary_ok": canary_ok,
            "canary_colo": (canary or {}).get("colo", ""),
            "canary_latency_ms": (canary or {}).get("latency_ms"),
            "sni_ok": bool(real.get("ok")),
            "sni_status": int(real.get("status") or 0),
            "sni_error": real.get("error", ""),
            "sni_error_type": real.get("error_type", ""),
            "latency_ms": real.get("latency_ms"),
        })
        if real.get("ok"):
            break
    verdict = classify_sni_attempts(attempts)
    return {
        "applicable": True,
        "sni": sni,
        "host": host,
        "port": port,
        "attempts": attempts,
        **verdict,
    }
