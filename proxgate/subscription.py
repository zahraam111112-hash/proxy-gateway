"""Subscription URLs, turned into links.

Bodies come in three shapes in the wild: base64 of a newline-separated list
(by far the most common), that same list in the clear, and JSON. All three are
handled here, and a failure on one source never takes the others down — one
dead repository should cost you that repository, not the whole pool.

Standard library only: urllib in worker threads instead of httpx keeps the
container and startup lighter.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import gzip
import json
import logging
import ssl
import urllib.request
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
_MAX_BODY = 32 << 20

#: schemes a subscription line may start with
_PREFIXES = ("vless://", "vmess://", "trojan://", "ss://",
             "hysteria2://", "hy2://", "tuic://")

@dataclass
class SourceReport:
    name: str
    url: str
    links: int = 0
    error: str = ""

@dataclass
class FetchReport:
    text: str = ""
    sources: list[SourceReport] = field(default_factory=list)
    #: One entry per source, in `sources` order — empty string for a failure.
    #: Kept apart from `text` because the caller has to know which source a
    #: link came from: concatenating first makes one large source crowd out
    #: every smaller one when only part of the harvest can be tested.
    texts: list[str] = field(default_factory=list)

    @property
    def ok_sources(self) -> list[SourceReport]:
        return [s for s in self.sources if not s.error]

def decode_subscription(body: str) -> list[str]:
    """Whatever shape the body is in, the share links it holds."""
    raw = (body or "").strip()
    if not raw:
        return []

    # JSON first: a body that starts with [ or { is never base64 of a link list
    if raw[0] in "[{":
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        links = _links_from_json(data)
        if links:
            return links

    # Plain text list
    if any(prefix in raw for prefix in _PREFIXES):
        return _lines(raw)

    # Base64 of a plain text list
    decoded = _try_base64(raw)
    if decoded is not None:
        if any(prefix in decoded for prefix in _PREFIXES):
            return _lines(decoded)
        links = _links_from_json(_try_json(decoded))
        if links:
            return links

    return _lines(raw)

def _lines(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if line.lower().startswith(_PREFIXES):
            out.append(line)
    return out

def _try_json(text: str):
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None

def _try_base64(raw: str) -> str | None:
    compact = "".join(raw.split())
    compact += "=" * (-len(compact) % 4)
    try:
        data = base64.b64decode(compact, validate=False)
    except (binascii.Error, ValueError):
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None

def _links_from_json(data) -> list[str]:
    """Subscription JSON hides its links under a few different keys."""
    if not isinstance(data, (dict, list)):
        return []
    found: list[str] = []

    def walk(node) -> None:
        if isinstance(node, str):
            if node.lower().startswith(_PREFIXES):
                found.append(node)
        elif isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, dict):
            for key in ("link", "url", "uri", "config"):
                if isinstance(node.get(key), str):
                    walk(node[key])
            for key in ("proxies", "outbounds", "configs", "servers", "data"):
                if key in node:
                    walk(node[key])

    walk(data)
    return list(dict.fromkeys(found))

def _fetch_sync(url: str, timeout_s: float) -> str:
    """Blocking GET with urllib (redirects are followed); returns text."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": _UA,
            "Accept": "*/*",
        },
    )
    context = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout_s, context=context) as response:
        content = response.read(_MAX_BODY + 1)
        if len(content) > _MAX_BODY:
            raise ValueError("subscription body too large")
        if content[:2] == b"\x1f\x8b":
            content = gzip.decompress(content)
        charset = response.headers.get_content_charset() or "utf-8"
        try:
            return content.decode(charset, errors="replace")
        except LookupError:
            return content.decode("utf-8", errors="replace")

async def fetch_source(name: str, url: str, *, timeout_s: float = 25.0) -> tuple[str, SourceReport]:
    """One subscription. Never raises: a dead source is a line in the report."""
    report = SourceReport(name=name, url=url)
    try:
        body = await asyncio.to_thread(_fetch_sync, url, timeout_s)
        links = decode_subscription(body)
        report.links = len(links)
        return "\n".join(links), report
    except Exception as exc:                     # noqa: BLE001 — see docstring
        report.error = "%s: %s" % (type(exc).__name__, exc)
        logger.warning("source %s failed: %s", name, report.error)
        return "", report

async def fetch_all(sources: list[dict], *, timeout_s: float = 25.0) -> FetchReport:
    """Fetch every source concurrently and concatenate what they yielded."""
    report = FetchReport()
    chunks: list[str] = []
    tasks = [
        fetch_source(item.get("name") or item["url"], item["url"], timeout_s=timeout_s)
        for item in sources
        if item.get("url")
    ]
    results = await asyncio.gather(*tasks) if tasks else []
    for text, source_report in results:
        report.sources.append(source_report)
        report.texts.append(text)
        if text:
            chunks.append(text)
    report.text = "\n".join(chunks)
    return report
