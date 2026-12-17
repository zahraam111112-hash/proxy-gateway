"""Client for the optional Go test engine (`proxgate-go`).

The Go binary embeds xray-core as a library and tests batches of Xray
outbounds in one process (one loopback HTTP inbound per candidate). Python
still builds the outbounds (the same ``proxgate.xray.to_xray`` renderer) and
turns the JSON results into ``TestResult`` rows in ``tester.py``.
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import shutil

from . import xray as xray_builder

logger = logging.getLogger("proxgate.go_tester")

DEFAULT_BINARY = "/usr/local/bin/proxgate-go"


def binary_path() -> str | None:
    explicit = (os.environ.get("PROXGATE_GO_TESTER") or "").strip()
    if explicit:
        return explicit if os.path.isfile(explicit) and os.access(explicit, os.X_OK) else None
    found = shutil.which("proxgate-go")
    if found:
        return found
    if os.path.isfile(DEFAULT_BINARY) and os.access(DEFAULT_BINARY, os.X_OK):
        return DEFAULT_BINARY
    return None


def available() -> bool:
    return binary_path() is not None


def build_job(links, *, test_url: str, geo_url: str = "", timeout_s: float = 8.0,
              concurrency: int = 32, batch_size: int = 32) -> dict:
    items = []
    for link in links:
        outbound = xray_builder.to_xray(link)
        items.append({"tag": link.tag, "outbound": outbound})
    return {
        "test_url": test_url,
        "geo_url": geo_url,
        "timeout_s": float(timeout_s),
        "concurrency": int(concurrency),
        "batch_size": int(batch_size),
        "items": items,
    }


def parse_response(stdout: bytes, links) -> list[dict]:
    """Validate the engine's JSON and return one row per requested link."""
    try:
        data = json.loads(stdout.decode("utf-8", "replace"))
    except ValueError as exc:
        raise RuntimeError("proxgate-go returned invalid JSON: %s" % exc) from None
    if not isinstance(data, dict):
        raise RuntimeError("proxgate-go returned a non-object response")
    if data.get("error"):
        raise RuntimeError("proxgate-go: %s" % str(data["error"])[:200])
    results = data.get("results")
    if not isinstance(results, list):
        raise RuntimeError("proxgate-go response has no results list")
    expected = {link.tag for link in links}
    by_tag: dict[str, dict] = {}
    for row in results:
        if not isinstance(row, dict):
            continue
        tag = str(row.get("tag") or "")
        if tag in expected:
            by_tag[tag] = row
    if len(by_tag) != len(expected):
        raise RuntimeError("proxgate-go returned %d/%d results" % (len(by_tag), len(expected)))
    return [by_tag[link.tag] for link in links]


async def test_links(links, *, test_url: str, geo_url: str = "", timeout_s: float,
                     concurrency: int = 32, batch_size: int = 32,
                     binary: str | None = None) -> list[dict]:
    binary = binary or binary_path()
    if not binary:
        raise RuntimeError("proxgate-go binary not available")
    job = build_job(
        links, test_url=test_url, geo_url=geo_url, timeout_s=timeout_s,
        concurrency=concurrency, batch_size=batch_size,
    )
    payload = json.dumps(job, ensure_ascii=False).encode("utf-8")
    proc = await asyncio.create_subprocess_exec(
        binary,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    batches = max(1, int(math.ceil(len(links) / max(1, int(batch_size)))))
    process_timeout = max(60.0, float(timeout_s) * batches * 1.5 + 30.0)
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(payload), timeout=process_timeout)
    except asyncio.CancelledError:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
        raise
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        await proc.wait()
        raise RuntimeError("proxgate-go timed out after %.0fs" % process_timeout) from None
    if proc.returncode != 0:
        detail = (stderr or b"").decode("utf-8", "replace").strip()[:200]
        raise RuntimeError("proxgate-go exited %s: %s" % (proc.returncode, detail))
    return parse_response(stdout, links)
