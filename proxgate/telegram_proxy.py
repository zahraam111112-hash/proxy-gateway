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
import hmac
import json
import logging
import os
import re
import socket
import ssl
import struct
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
        # 0xRadikal type names: classic / faketls / secure. The actual hex
        # secret is authoritative for how it must be probed; the feed's type
        # label is metadata only and is ignored when it contradicts the bytes.
        tier = str(item.get("type") or "").strip().lower()
        if tier not in ("classic", "faketls", "secure"):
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


# ---------------------------------------------------------------------------
# Pure-Python AES-256-CTR + the minimal MTProto wire protocol needed for a
# real end-to-end proxy probe (obfuscated2 / FakeTLS / req_pq_multi).
#
# Reference behaviour (protocol specs / TDLib / open-source server code):
#   * core.telegram.org/mtproto/mtproto-transports (obfuscated2)
#   * TDLib td/mtproto/TlsInit.cpp (FakeTLS ClientHello padding + HMAC)
#   * TDLib td/mtproto/TcpTransport.cpp (init header, transport framing)
# Kept dependency-free so the same logic can live in local_probe.py, which is
# served as a standalone stdlib-only script.
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)

def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else a << 1

def _build_aes_tables():
    te0 = [0] * 256
    te1 = [0] * 256
    te2 = [0] * 256
    te3 = [0] * 256
    for i in range(256):
        sv = _AES_SBOX[i]
        s2 = _xtime(sv)
        s3 = s2 ^ sv
        te0[i] = (s2 << 24) | (sv << 16) | (sv << 8) | s3
        te1[i] = (s3 << 24) | (s2 << 16) | (sv << 8) | sv
        te2[i] = (sv << 24) | (s3 << 16) | (s2 << 8) | sv
        te3[i] = (sv << 24) | (sv << 16) | (s3 << 8) | s2
    return te0, te1, te2, te3

_AES_TE0, _AES_TE1, _AES_TE2, _AES_TE3 = _build_aes_tables()
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)

def _aes_expand_key(key: bytes):
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    nk = len(key) // 4
    nr = nk + 6
    w = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(nk)]
    sbox = _AES_SBOX
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = ((sbox[(t >> 16) & 255] << 24) | (sbox[(t >> 8) & 255] << 16)
                 | (sbox[t & 255] << 8) | sbox[(t >> 24) & 255]) ^ (_AES_RCON[i // nk] << 24)
        elif nk > 6 and i % nk == 4:
            t = ((sbox[(t >> 24) & 255] << 24) | (sbox[(t >> 16) & 255] << 16)
                 | (sbox[(t >> 8) & 255] << 8) | sbox[t & 255])
        w.append(w[i - nk] ^ t)
    return w, nr

def _aes_encrypt_block(block: bytes, w, nr: int) -> bytes:
    te0, te1, te2, te3 = _AES_TE0, _AES_TE1, _AES_TE2, _AES_TE3
    sbox = _AES_SBOX
    s0 = int.from_bytes(block[0:4], "big") ^ w[0]
    s1 = int.from_bytes(block[4:8], "big") ^ w[1]
    s2 = int.from_bytes(block[8:12], "big") ^ w[2]
    s3 = int.from_bytes(block[12:16], "big") ^ w[3]
    for r in range(1, nr):
        o = 4 * r
        t0 = te0[(s0 >> 24) & 255] ^ te1[(s1 >> 16) & 255] ^ te2[(s2 >> 8) & 255] ^ te3[s3 & 255] ^ w[o]
        t1 = te0[(s1 >> 24) & 255] ^ te1[(s2 >> 16) & 255] ^ te2[(s3 >> 8) & 255] ^ te3[s0 & 255] ^ w[o + 1]
        t2 = te0[(s2 >> 24) & 255] ^ te1[(s3 >> 16) & 255] ^ te2[(s0 >> 8) & 255] ^ te3[s1 & 255] ^ w[o + 2]
        t3 = te0[(s3 >> 24) & 255] ^ te1[(s0 >> 16) & 255] ^ te2[(s1 >> 8) & 255] ^ te3[s2 & 255] ^ w[o + 3]
        s0, s1, s2, s3 = t0, t1, t2, t3
    o = 4 * nr
    r0 = (sbox[(s0 >> 24) & 255] << 24) | (sbox[(s1 >> 16) & 255] << 16) | (sbox[(s2 >> 8) & 255] << 8) | sbox[s3 & 255]
    r1 = (sbox[(s1 >> 24) & 255] << 24) | (sbox[(s2 >> 16) & 255] << 16) | (sbox[(s3 >> 8) & 255] << 8) | sbox[s0 & 255]
    r2 = (sbox[(s2 >> 24) & 255] << 24) | (sbox[(s3 >> 16) & 255] << 16) | (sbox[(s0 >> 8) & 255] << 8) | sbox[s1 & 255]
    r3 = (sbox[(s3 >> 24) & 255] << 24) | (sbox[(s0 >> 16) & 255] << 16) | (sbox[(s1 >> 8) & 255] << 8) | sbox[s2 & 255]
    return ((r0 ^ w[o]).to_bytes(4, "big") + (r1 ^ w[o + 1]).to_bytes(4, "big")
            + (r2 ^ w[o + 2]).to_bytes(4, "big") + (r3 ^ w[o + 3]).to_bytes(4, "big"))

class _AesCtr:
    """AES-CTR stream cipher (128-bit big-endian increment), pure stdlib."""

    def __init__(self, key: bytes, iv: bytes):
        if len(iv) != 16:
            raise ValueError("CTR IV must be 16 bytes")
        self._w, self._nr = _aes_expand_key(key)
        self._ctr = int.from_bytes(iv, "big")
        self._mask = (1 << 128) - 1
        self._buf = b""

    def process(self, data: bytes) -> bytes:
        out = bytearray()
        n = len(data)
        i = 0
        if self._buf:
            take = min(n, len(self._buf))
            out.extend(bytes(a ^ b for a, b in zip(data[:take], self._buf[:take])))
            self._buf = self._buf[take:]
            i = take
        while i < n:
            ks = _aes_encrypt_block(self._ctr.to_bytes(16, "big"), self._w, self._nr)
            self._ctr = (self._ctr + 1) & self._mask
            take = min(n - i, 16)
            chunk = data[i:i + take]
            out.extend(bytes(a ^ b for a, b in zip(chunk, ks[:take])))
            if take < 16:
                self._buf = ks[take:]
            i += take
        return bytes(out)

_REQ_PQ_MULTI = 0xBE7E8EF1
_RES_PQ = 0x05162463
_BAD_FIRST_INT = {
    0x44414548, 0x54534F50, 0x20544547, 0x4954504F,
    0xDDDDDDDD, 0xEEEEEEEE, 0x02010316,
}
_PROTO_TAG_PADDED = b"\xdd" * 4
_PROTO_TAG_CLASSIC = b"\xee" * 4

class _ProbeFail(Exception):
    """Protocol-level probe failure with a short, user-safe reason."""

def _secret_protocol_parts(secret: str) -> dict | None:
    """Decode a canonical hex secret into the values the wire protocol needs."""
    raw_hex = str(secret or "").strip()
    if not raw_hex or len(raw_hex) % 2 or not _SECRET_RE.match(raw_hex):
        return None
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        return None
    if len(raw) == 16:
        return {"key": raw, "padded": False, "tls": False, "domain": b""}
    if len(raw) == 17 and raw[0] == 0xDD:
        return {"key": raw[1:17], "padded": True, "tls": False, "domain": b""}
    if len(raw) >= 18 and raw[0] == 0xEE:
        domain = raw[17:]
        if len(domain) > 182:                  # TDLib MAX_DOMAIN_LENGTH
            return None
        return {"key": raw[1:17], "padded": True, "tls": True, "domain": domain}
    return None

def build_faketls_client_hello(key16: bytes, domain: bytes, *,
                               now: int | None = None, rnd=os.urandom) -> tuple[bytes, bytes]:
    """Build the padded FakeTLS ClientHello and return (record, digest).

    The 32-byte random field carries HMAC-SHA256(secret_key, hello) with the
    last 4 bytes XORed by the unix time; a real MTProxy answers with a response
    HMAC derived from this digest, proving it knows our secret.
    """
    def ext(etype: int, data: bytes) -> bytes:
        return struct.pack(">HH", etype, len(data)) + data

    exts = b"".join([
        ext(0x0000, struct.pack(">HBH", len(domain) + 3, 0, len(domain)) + domain),
        ext(0x0017, b""),
        ext(0xFF01, b"\x00"),
        ext(0x000A, bytes.fromhex("0006001d00170018")),
        ext(0x000B, b"\x01\x00"),
        ext(0x0010, bytes.fromhex("000c02683208687474702f312e31")),
        ext(0x000D, bytes.fromhex("000804030804040108070805")),
        ext(0x0033, struct.pack(">HHH", 36, 0x001D, 32) + rnd(32)),
        ext(0x002D, b"\x01\x01"),
        ext(0x002B, bytes.fromhex("0403040303")),
    ])
    ciphers = bytes.fromhex("130113021303c02bc02fc02cc030cca9cca8")
    head = (b"\x03\x03" + b"\x00" * 32 + b"\x20" + rnd(32)
            + struct.pack(">H", len(ciphers)) + ciphers + b"\x01\x00")
    pad = 513 - (5 + 4 + len(head) + 2 + len(exts))
    if pad > 0:
        exts += ext(0x0015, b"\x00" * pad)
    body = head + struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
    digest = bytearray(hmac.new(key16, rec, hashlib.sha256).digest())
    ts = struct.pack("<I", (int(time.time()) if now is None else int(now)) & 0xFFFFFFFF)
    for i in range(4):
        digest[28 + i] ^= ts[i]
    return rec[:11] + bytes(digest) + rec[43:], bytes(digest)

def build_obfuscated_header(key16: bytes, padded: bool, dc: int = 2, *,
                            rnd=os.urandom):
    """Return (64-byte header, encrypt_stream, decrypt_stream) for obfuscated2."""
    while True:
        h = bytearray(rnd(64))
        if len(h) != 64:
            raise ValueError("rnd must return 64 bytes")
        if h[0] == 0xEF:
            continue
        if struct.unpack("<I", h[0:4])[0] in _BAD_FIRST_INT:
            continue
        if h[4:8] == b"\x00\x00\x00\x00":
            continue
        break
    h[56:60] = _PROTO_TAG_PADDED if padded else _PROTO_TAG_CLASSIC
    h[60:62] = struct.pack("<h", int(dc))
    rev = bytes(h[::-1])
    enc = _AesCtr(hashlib.sha256(bytes(h[8:40]) + key16).digest(), bytes(h[40:56]))
    dec = _AesCtr(hashlib.sha256(rev[8:40] + key16).digest(), rev[40:56])
    header = bytes(h[:56]) + enc.process(bytes(h))[56:64]
    return header, enc, dec

def build_req_pq_multi(nonce: bytes) -> bytes:
    body = struct.pack("<I", _REQ_PQ_MULTI) + nonce
    msg_id = (int(time.time() * 2**32) // 4) * 4
    return struct.pack("<qqi", 0, msg_id, len(body)) + body

async def _read_tls_record(reader):
    hdr = await reader.readexactly(5)
    length = struct.unpack(">H", hdr[3:5])[0]
    return hdr, await reader.readexactly(length)

async def _faketls_handshake(reader, writer, key16: bytes, domain: bytes) -> float:
    # Pure-Python padding/crypto work is kept off the gateway's event loop.
    hello, client_digest = await asyncio.to_thread(
        build_faketls_client_hello, key16, domain)
    started = time.perf_counter()
    writer.write(hello)
    await writer.drain()
    h1, p1 = await _read_tls_record(reader)
    if h1[:3] != b"\x16\x03\x03":
        raise _ProbeFail("tls:bad-hello")
    h2, p2 = await _read_tls_record(reader)
    h3, p3 = await _read_tls_record(reader)
    if h2 + p2 != b"\x14\x03\x03\x00\x01\x01" or h3[:3] != b"\x17\x03\x03":
        raise _ProbeFail("tls:bad-hello")
    resp = h1 + p1 + h2 + p2 + h3 + p3
    if len(resp) < 43:
        raise _ProbeFail("tls:bad-hello")
    zeroed = resp[:11] + b"\x00" * 32 + resp[43:]
    expected = hmac.new(key16, client_digest + zeroed, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, resp[11:43]):
        raise _ProbeFail("tls:hmac-mismatch")
    return round((time.perf_counter() - started) * 1000.0, 1)

async def _mtproto_dc_exchange(reader, writer, parts: dict, *, dc: int = 2) -> tuple[float, float]:
    """Send req_pq_multi through the proxy and verify Telegram's resPQ nonce."""
    key16 = parts["key"]
    padded = parts["padded"]
    tls = parts["tls"]
    header, enc, dec = await asyncio.to_thread(
        build_obfuscated_header, key16, padded, dc)
    nonce = os.urandom(16)
    msg = build_req_pq_multi(nonce)
    pad = os.urandom(os.urandom(1)[0] % 16) if padded else b""
    frame = struct.pack("<I", len(msg) + len(pad)) + msg + pad
    payload = header + await asyncio.to_thread(enc.process, frame)
    if tls:
        writer.write(b"\x14\x03\x03\x00\x01\x01\x17\x03\x03"
                     + struct.pack(">H", len(payload)) + payload)
    else:
        writer.write(payload)
    await writer.drain()
    sent_at = time.perf_counter()
    buf = bytearray()

    async def need(n: int) -> bytes:
        while len(buf) < n:
            if tls:
                rec_hdr, rec_payload = await _read_tls_record(reader)
                if rec_hdr[0] == 0x14:          # ChangeCipherSpec: ignore
                    continue
                if rec_hdr[0] != 0x17:
                    raise _ProbeFail("tls:unexpected-record")
                buf.extend(await asyncio.to_thread(dec.process, rec_payload))
            else:
                chunk = await reader.read(4096)
                if not chunk:
                    raise asyncio.IncompleteReadError(b"", n)
                buf.extend(await asyncio.to_thread(dec.process, chunk))
        out = bytes(buf[:n])
        del buf[:n]
        return out

    ln = struct.unpack("<I", await need(4))[0]
    if ln & 0x80000000 or ln < 4 or ln > 4096:
        raise _ProbeFail("dc:bad-frame")
    data = await need(ln)
    if len(data) == 4:
        code = struct.unpack("<i", data)[0]
        raise _ProbeFail("dc:transport-error-%d" % (-code if code < 0 else code))
    if len(data) < 40 or struct.unpack("<I", data[20:24])[0] != _RES_PQ:
        raise _ProbeFail("dc:unexpected-reply")
    if data[24:40] != nonce:
        raise _ProbeFail("dc:nonce-mismatch")
    rtt_ms = round((time.perf_counter() - sent_at) * 1000.0, 1)
    return rtt_ms, round((time.perf_counter() - sent_at) * 1000.0, 1)

async def _full_probe_session(reader, writer, proxy: dict, result: dict, *,
                              tls_probe: bool, dc: int, started: float,
                              timeout_s: float, alarm: list) -> None:
    """Run FakeTLS (if applicable) + real req_pq_multi against one connection."""
    deadline = started + max(0.2, float(timeout_s))
    parts = _secret_protocol_parts(str(proxy.get("secret") or ""))
    if parts is None:
        result["telegram_error"] = "bad secret"
        return
    tls = bool(parts["tls"])
    tls_attempted = False
    if tls and tls_probe:
        tls_attempted = True
        try:
            async with asyncio.timeout_at(deadline):
                result["tls_latency_ms"] = await _faketls_handshake(
                    reader, writer, parts["key"], parts["domain"])
            result["tls_ok"] = True
            result["level"] = "tls"
        except TimeoutError:
            result["tls_ok"] = False
            result["tls_error"] = "timeout"
            return
        except _ProbeFail as exc:
            result["tls_ok"] = False
            result["tls_error"] = str(exc)[:120]
            return
        except asyncio.IncompleteReadError:
            result["tls_ok"] = False
            result["tls_error"] = "eof"
            return
        except OSError as exc:
            result["tls_ok"] = False
            result["tls_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:80])
            return
    elif tls and not tls_probe:
        result["telegram_error"] = "tls probe disabled"
        return

    # Not FakeTLS, or FakeTLS verified above: speak obfuscated2+MTProto.
    try:
        async with asyncio.timeout_at(deadline):
            rtt_ms, _ = await _mtproto_dc_exchange(reader, writer, parts, dc=dc)
        result["telegram_ok"] = True
        result["rtt_ms"] = rtt_ms
        result["speed_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
        result["level"] = "dc"
    except TimeoutError:
        result["telegram_ok"] = False
        result["telegram_error"] = "timeout@%s" % result.get("level", "tcp")
    except asyncio.IncompleteReadError:
        result["telegram_ok"] = False
        result["telegram_error"] = "eof@%s" % result.get("level", "tcp")
    except _ProbeFail as exc:
        result["telegram_ok"] = False
        result["telegram_error"] = "%s@%s" % (str(exc)[:100], result.get("level", "tcp"))
    except OSError as exc:
        result["telegram_ok"] = False
        result["telegram_error"] = "%s@%s" % (type(exc).__name__, result.get("level", "tcp"))
    finally:
        if tls_attempted:
            alarm.append(True)

async def _resolve_proxy_addrinfo(host: str, port: int, timeout_s: float = 4.0,
                                  *, allow_private: bool = False):
    """Resolve a proxy hostname once and validate every returned address.

    Returns ``([(family, socktype, proto, sockaddr), ...], reason)``. Callers
    connect to these already-validated sockaddrs so DNS cannot answer with a
    public IP for the guard and a private/loopback one for the real dial.
    """
    if not allow_private:
        reason = blocked_target_reason(host)
        if reason:
            return [], reason
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout=timeout_s)
    except Exception:                          # noqa: BLE001 — resolved failure handled by caller
        return [], ""
    out = []
    for info in infos or []:
        try:
            family, socktype, proto, _canon, sockaddr = info[:5]
        except (TypeError, ValueError):
            continue
        if not allow_private:
            bad = blocked_target_reason(str(sockaddr[0]))
            if bad:
                return [], "resolves to %s (%s)" % (sockaddr[0], bad)
        out.append((family, socktype, proto, sockaddr))
    return out, ""

async def target_block_reason(host: str, port: int = 0,
                              timeout_s: float = 4.0) -> str:
    """Why a proxy endpoint is unsafe to dial from the server/laptop, or ''.

    Public feeds can be edited by anyone. Literal private/loopback/metadata
    addresses are refused outright, and a hostname is resolved first so a
    public-looking name pointing at 127.0.0.1 or 169.254.169.254 is refused too.
    """
    _infos, reason = await _resolve_proxy_addrinfo(host, port, timeout_s)
    return reason

async def _connect_pinned(addrinfos: list, timeout_s: float, *,
                          ssl_ctx=None, server_hostname: str | None = None):
    """Open a stream to one of the validated sockaddrs (never re-resolve)."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.1, float(timeout_s))
    last_exc: BaseException | None = None
    for family, socktype, proto, sockaddr in addrinfos:
        remaining = deadline - loop.time()
        if remaining <= 0:
            last_exc = asyncio.TimeoutError()
            break
        sock = socket.socket(family, socktype, proto)
        sock.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_connect(sock, sockaddr), remaining)
            kwargs = {"sock": sock}
            if ssl_ctx is not None:
                kwargs["ssl"] = ssl_ctx
                if server_hostname:
                    kwargs["server_hostname"] = server_hostname
            return await asyncio.open_connection(**kwargs)
        except Exception as exc:               # noqa: BLE001 — try the next validated family
            last_exc = exc
            try:
                sock.close()
            except OSError:
                pass
    if last_exc is not None:
        raise last_exc
    raise OSError("no validated address")

async def probe_proxy(proxy: dict, *, timeout_s: float = 4.0,
                      tls_probe: bool = True, full_probe: bool = True,
                      allow_private: bool = False) -> dict:
    """Probe one Telegram MTProto proxy.

    In full mode (the default) the probe speaks the real protocol on one TCP
    connection: for FakeTLS secrets it sends a secret-HMAC ClientHello and
    verifies the server's HMAC reply, then sends an obfuscated2-wrapped
    ``req_pq_multi`` and verifies Telegram's ``resPQ`` echoes our nonce. With
    plain/secure secrets the obfuscated2 step runs straight over TCP.

    Result fields:
      * ``ok`` / ``latency_ms`` — TCP connect succeeded + connect latency.
      * ``tls_ok`` / ``tls_latency_ms`` — FakeTLS secret handshake verified
        (``None`` for non-FakeTLS secrets; ``False`` + ``tls_error`` on failure).
      * ``telegram_ok`` / ``rtt_ms`` / ``speed_ms`` — end-to-end Telegram relay
        verified and timing; ``telegram_ok`` is ``None`` in quick mode (not
        attempted) or when a FakeTLS secret is malformed.
      * ``level`` — strongest proof reached: none → tcp → tls → dc.
      * ``speed_ms`` — total time from connection start to verified Telegram
        reply; the primary "SPEED TEST" number (lower is faster).
    """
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
        "telegram_ok": None,
        "rtt_ms": None,
        "speed_ms": None,
        "level": "none",
        "error": "",
        "tls_error": "",
        "telegram_error": "",
        "at": time.time(),
    }
    if not host or not 0 < port < 65536:
        result["error"] = "bad endpoint"
        return result
    addrinfos, reason = await _resolve_proxy_addrinfo(
        host, port, min(4.0, max(1.0, timeout_s)), allow_private=allow_private)
    if reason:
        result["error"] = "blocked target: %s" % reason[:120]
        return result
    if not addrinfos:
        result["error"] = "resolve failed"
        return result

    started = time.perf_counter()
    writer = None
    reader = None
    try:
        reader, writer = await asyncio.wait_for(
            _connect_pinned(addrinfos, timeout_s), timeout=timeout_s)
        result["latency_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
        result["ok"] = True
        result["level"] = "tcp"
    except asyncio.TimeoutError:
        result["error"] = "timeout"
        return result
    except Exception as exc:                   # noqa: BLE001
        result["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
        return result

    try:
        if full_probe:
            await _full_probe_session(
                reader, writer, proxy, result, tls_probe=tls_probe, dc=2,
                started=started, timeout_s=timeout_s, alarm=[])
            return result

        # Legacy quick mode: TCP + optional generic TLS handshake with SNI.
        sni = str(proxy.get("sni") or "")
        if tls_probe and proxy.get("secret_type") == "fake_tls" and sni:
            tls_started = time.perf_counter()
            tls_writer = None
            try:
                _r, tls_writer = await asyncio.wait_for(
                    _connect_pinned(addrinfos, timeout_s, ssl_ctx=_tls_context(),
                                    server_hostname=sni),
                    timeout=timeout_s)
                result["tls_ok"] = True
                result["tls_latency_ms"] = round(
                    (time.perf_counter() - tls_started) * 1000.0, 1)
                try:
                    tls_writer.close()
                    await asyncio.wait_for(tls_writer.wait_closed(), timeout=0.5)
                except Exception:              # noqa: BLE001
                    pass
            except asyncio.TimeoutError:
                result["tls_ok"] = False
                result["tls_error"] = "timeout"
            except Exception as exc:           # noqa: BLE001
                result["tls_ok"] = False
                result["tls_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
            finally:
                if tls_writer is not None and not tls_writer.is_closing():
                    try:
                        tls_writer.close()
                    except Exception:          # noqa: BLE001
                        pass
        return result
    finally:
        if writer is not None:
            try:
                writer.close()
                if full_probe:
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
            except Exception:                  # noqa: BLE001
                pass

async def probe_proxies(proxies: list[dict], *, timeout_s: float = 4.0,
                        concurrency: int = 128, tls_probe: bool = True,
                        full_probe: bool = True,
                        progress_cb=None, probe_fn=None) -> dict[str, dict]:
    """Probe proxies concurrently; returns {id: probe_result}."""
    sem = asyncio.Semaphore(max(1, int(concurrency)))
    probe = probe_fn or probe_proxy
    results: dict[str, dict] = {}
    lock = asyncio.Lock()
    total = len(proxies)

    async def one(proxy: dict) -> None:
        async with sem:
            if probe_fn is None:
                res = await probe(proxy, timeout_s=timeout_s, tls_probe=tls_probe,
                                  full_probe=full_probe)
            else:
                try:
                    res = await probe(proxy, timeout_s=timeout_s, tls_probe=tls_probe,
                                      full_probe=full_probe)
                except TypeError:
                    # Back-compat with older injected probe fns in tests/callers.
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

def test_working(server_test: dict | None) -> bool:
    """Whether a server/local test result counts as working.

    Full probes record ``telegram_ok``; when it is a real boolean it is the
    authoritative answer. A failed FakeTLS handshake, a disabled TLS probe, a
    malformed secret, or any recorded probe error is never "working" even
    though the raw TCP connect (``ok``) succeeded. Only quick/legacy results
    that genuinely skipped the Telegram proof (no telegram_ok boolean and no
    failure marker) fall back to TCP ``ok``.
    """
    st = server_test or {}
    tg = st.get("telegram_ok")
    if isinstance(tg, bool):
        return tg
    if st.get("tls_ok") is False:
        return False
    if str(st.get("telegram_error") or "").strip():
        return False
    if str(st.get("level") or "").strip().lower() in ("failed", "error"):
        return False
    return bool(st.get("ok"))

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
    old_test = (old or {}).get("server_test") or {}
    old_ok = test_working(old_test)
    rtt = rec.get("site_rtt_ms")
    try:
        rtt_value = float(rtt) if rtt is not None else 1e9
    except (TypeError, ValueError):
        rtt_value = 1e9
    return (not bool(rec.get("source_verified")), not old_ok, rtt_value,
            str(rec.get("server") or ""), int(rec.get("port") or 0))

def _summarize_records(records) -> dict:
    """Aggregate catalog/server-test metrics shared by refresh and speedtest."""
    records = list(records)
    counts = collections.Counter()
    speeds: list[float] = []
    for rec in records:
        st = rec.get("server_test") or {}
        if not st:
            counts["telegram_untested"] += 1
        else:
            if st.get("ok"):
                counts["reachable"] += 1
                if st.get("tls_ok") is True:
                    counts["tls_ok"] += 1
                elif st.get("tls_ok") is False:
                    counts["tls_fail"] += 1
            else:
                counts["unreachable"] += 1
            tg = st.get("telegram_ok")
            if tg is True:
                counts["telegram_ok"] += 1
                value = st.get("speed_ms")
                if value is None:
                    value = st.get("rtt_ms")
                try:
                    if value is not None:
                        speeds.append(float(value))
                        counts["speed_tested"] += 1
                except (TypeError, ValueError):
                    pass
            elif tg is False:
                counts["telegram_fail"] += 1
            else:
                counts["telegram_untested"] += 1
        if rec.get("source_verified"):
            counts["source_verified"] += 1
    return {
        "total": len(records),
        "reachable": counts["reachable"],
        "unreachable": counts["unreachable"],
        "tls_ok": counts["tls_ok"],
        "tls_fail": counts["tls_fail"],
        "telegram_ok": counts["telegram_ok"],
        "telegram_fail": counts["telegram_fail"],
        "telegram_untested": counts["telegram_untested"],
        "speed_tested": counts["speed_tested"],
        "avg_speed_ms": round(sum(speeds) / len(speeds), 1) if speeds else None,
        "fastest_ms": round(min(speeds), 1) if speeds else None,
        "source_verified": counts["source_verified"],
    }

async def refresh_proxies(
    store,
    sources: list[dict] | None = None,
    *,
    timeout_s: float = 4.0,
    concurrency: int = 128,
    tls_probe: bool = True,
    full_probe: bool = True,
    max_candidates: int = 3000,
    retain_healthy_hours: int = 24,
    fetch_fn=None,
    probe_fn=None,
    progress_cb=None,
) -> dict:
    """Fetch feeds, probe endpoints and publish a fresh catalog into the store.

    Existing catalog records keep ``first_seen`` and source metadata; working
    records that disappeared from all feeds are retained for
    ``retain_healthy_hours`` (and re-probed) so a transient feed failure never
    empties the proxy list. Stale records are dropped.

    In full-probe mode (default), each proxy also runs the real MTProto
    handshake and Telegram ``req_pq_multi`` round-trip, producing per-proxy
    ``speed_ms``/``rtt_ms`` SPEED TEST timings.
    """
    sources = list(DEFAULT_PROXY_SOURCES if sources is None else sources)
    started = time.time()
    prev_state = store.meta_get("proxy_state", {}) or {}
    base_state = {
        **prev_state,
        "refreshing": True, "speedtesting": False, "started_at": _now_iso(),
        "progress": 0, "total": 0, "phase": "fetching", "last_error": "",
    }
    store.meta_set("proxy_state", base_state)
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
            if test_working(server_test) and now - last_seen <= retain_s:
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
            # Keep previously working records beyond the cap if not overwritten.
            for rid, old in existing.items():
                if rid not in active and test_working(old.get("server_test") or {}) \
                        and now - float(old.get("last_seen") or 0) <= retain_s:
                    active[rid] = old

        probe_state = {**base_state, "phase": "probing", "total": len(candidates)}
        store.meta_set("proxy_state", probe_state)
        last_progress = [0.0]

        def on_progress(done: int, total: int) -> None:
            if progress_cb is not None:
                try:
                    progress_cb(done, total)
                except Exception:              # noqa: BLE001
                    pass
            now_ts = time.time()
            if done == total or now_ts - last_progress[0] >= 2.0:
                last_progress[0] = now_ts
                store.meta_set("proxy_state", {
                    **probe_state, "progress": done, "total": total,
                })

        results = await probe_proxies(
            candidates, timeout_s=timeout_s, concurrency=concurrency,
            tls_probe=tls_probe, full_probe=full_probe,
            progress_cb=on_progress, probe_fn=probe_fn)

        for rec in active.values():
            rid = rec["id"]
            res = results.get(rid)
            if res is None:
                continue
            rec["server_test"] = res
            rec["server_test_at"] = res.get("at") or time.time()
            rec.pop("retained", None)
        store.replace_proxy_catalog(active)
        summary = _summarize_records(active.values())
        finished = _now_iso()
        state = {
            "refreshing": False,
            "speedtesting": False,
            "last_refresh": finished,
            "last_refresh_epoch": time.time(),
            "duration_s": round(time.time() - started, 2),
            "full_probe": bool(full_probe),
            "last_speedtest": finished if full_probe else prev_state.get("last_speedtest"),
            "last_speedtest_epoch": time.time() if full_probe else prev_state.get("last_speedtest_epoch"),
            "speedtest_duration_s": round(time.time() - started, 2) if full_probe else prev_state.get("speedtest_duration_s"),
            "sources": [
                {k: r.get(k) for k in ("name", "url", "ok", "records", "errors", "error")}
                for r in reports
            ],
            "total": summary["total"],
            "tested": len(results),
            "reachable": summary["reachable"],
            "unreachable": summary["unreachable"],
            "tls_ok": summary["tls_ok"],
            "tls_fail": summary["tls_fail"],
            "telegram_ok": summary["telegram_ok"],
            "telegram_fail": summary["telegram_fail"],
            "telegram_untested": summary["telegram_untested"],
            "speed_tested": summary["speed_tested"],
            "avg_speed_ms": summary["avg_speed_ms"],
            "fastest_ms": summary["fastest_ms"],
            "source_verified": summary["source_verified"],
            "cap_skipped": cap_skipped,
            "last_error": "",
        }
        store.meta_set("proxy_state", state)
        logger.info(
            "proxy catalog: %d links from %d/%d sources, %d TCP ok, %d telegram ok "
            "(%d tls ok, fastest %sms) in %.1fs",
            len(active), sum(1 for r in reports if r.get("ok")), len(reports),
            summary["reachable"], summary["telegram_ok"], summary["tls_ok"],
            summary["fastest_ms"] if summary["fastest_ms"] is not None else "—",
            time.time() - started,
        )
        return state
    except asyncio.CancelledError:
        store.meta_set("proxy_state", {**prev_state, "refreshing": False,
                                       "speedtesting": False, "last_error": "cancelled"})
        raise
    except Exception as exc:                   # noqa: BLE001
        logger.exception("proxy catalog refresh failed")
        store.meta_set("proxy_state", {
            **prev_state,
            "refreshing": False, "speedtesting": False,
            "last_refresh": _now_iso(),
            "last_refresh_epoch": time.time(),
            "last_error": "%s: %s" % (type(exc).__name__, str(exc)[:200]),
        })
        raise

async def speedtest_proxies(
    store,
    *,
    timeout_s: float = 4.0,
    concurrency: int = 128,
    tls_probe: bool = True,
    full_probe: bool = True,
    max_candidates: int = 0,
    probe_fn=None,
    progress_cb=None,
) -> dict:
    """Re-run the real MTProto + SPEED TEST probe over the existing catalog.

    Unlike ``refresh_proxies`` this does not fetch feeds; it refreshes only the
    per-proxy server test/speed fields and updates ``proxy_state`` with
    ``last_speedtest`` + timing aggregates.
    """
    started = time.time()
    prev_state = store.meta_get("proxy_state", {}) or {}
    existing = {str(p.get("id")): p for p in store.proxies() if p.get("id")}
    candidates = list(existing.values())
    candidates.sort(key=lambda rec: _priority(rec, existing.get(rec.get("id"))))
    if max_candidates and len(candidates) > max_candidates:
        candidates = candidates[:max_candidates]
    base_state = {
        **prev_state,
        "refreshing": False, "speedtesting": True,
        "speedtest_started_at": _now_iso(),
        "progress": 0, "total": len(candidates), "phase": "speedtest",
        "last_error": "",
    }
    store.meta_set("proxy_state", base_state)
    try:
        last_progress = [0.0]

        def on_progress(done: int, total: int) -> None:
            if progress_cb is not None:
                try:
                    progress_cb(done, total)
                except Exception:              # noqa: BLE001
                    pass
            now_ts = time.time()
            if done == total or now_ts - last_progress[0] >= 2.0:
                last_progress[0] = now_ts
                store.meta_set("proxy_state", {
                    **base_state, "progress": done, "total": total,
                })

        results = await probe_proxies(
            candidates, timeout_s=timeout_s, concurrency=concurrency,
            tls_probe=tls_probe, full_probe=full_probe,
            progress_cb=on_progress, probe_fn=probe_fn)
        active = {rid: copy.deepcopy(rec) for rid, rec in existing.items()}
        for rid, rec in active.items():
            res = results.get(rid)
            if res is None:
                continue
            rec["server_test"] = res
            rec["server_test_at"] = res.get("at") or time.time()
        store.replace_proxy_catalog(active)
        summary = _summarize_records(active.values())
        state = {
            **prev_state,
            "refreshing": False,
            "speedtesting": False,
            "full_probe": bool(full_probe),
            "last_speedtest": _now_iso(),
            "last_speedtest_epoch": time.time(),
            "speedtest_duration_s": round(time.time() - started, 2),
            "last_error": "",
            "total": summary["total"],
            "tested": len(results),
            "reachable": summary["reachable"],
            "unreachable": summary["unreachable"],
            "tls_ok": summary["tls_ok"],
            "tls_fail": summary["tls_fail"],
            "telegram_ok": summary["telegram_ok"],
            "telegram_fail": summary["telegram_fail"],
            "telegram_untested": summary["telegram_untested"],
            "speed_tested": summary["speed_tested"],
            "avg_speed_ms": summary["avg_speed_ms"],
            "fastest_ms": summary["fastest_ms"],
            "source_verified": summary["source_verified"],
        }
        state.pop("phase", None)
        state.pop("progress", None)
        store.meta_set("proxy_state", state)
        logger.info(
            "proxy speedtest: %d tested, %d TCP ok, %d telegram ok "
            "(avg %sms, fastest %sms) in %.1fs",
            len(results), summary["reachable"], summary["telegram_ok"],
            summary["avg_speed_ms"] if summary["avg_speed_ms"] is not None else "—",
            summary["fastest_ms"] if summary["fastest_ms"] is not None else "—",
            time.time() - started,
        )
        return state
    except asyncio.CancelledError:
        store.meta_set("proxy_state", {**prev_state, "refreshing": False,
                                       "speedtesting": False, "last_error": "cancelled"})
        raise
    except Exception as exc:                   # noqa: BLE001
        logger.exception("proxy speedtest failed")
        store.meta_set("proxy_state", {
            **prev_state,
            "refreshing": False, "speedtesting": False,
            "last_speedtest": _now_iso(),
            "last_speedtest_epoch": time.time(),
            "last_error": "%s: %s" % (type(exc).__name__, str(exc)[:200]),
        })
        raise
