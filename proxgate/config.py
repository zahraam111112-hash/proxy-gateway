"""The sing-box config the gateway runs, and the one rule that matters.

The gateway exists so that traffic from other containers never leaves this
host's own address. That is a property of this file, not of the pool being
healthy: `route.final` is `block`, no `direct` outbound is ever emitted, and
the only way out is through a config that passed a real test.

So when every config dies, requests fail. They do not fall back to the host's
uplink. That is the whole point, and it is asserted by a test rather than
trusted to a comment.
"""
from __future__ import annotations

import json
import os

from .links import Link

BLOCK = "block-all"


#: Xray's own pool, reached over loopback. sing-box treats it as one more
#: outbound, so callers still use a single endpoint and urltest still decides
#: which core is faster — the split is invisible from outside.
XRAY_POOL = "xray-pool"


def build(links: list[Link], *, socks_port: int = 1080, http_port: int = 8080,
          test_url: str, interval: str = "3m", tolerance_ms: int = 800,
          xray_socks_port: int | None = None) -> dict:
    """A full sing-box config whose only exit is the tested pool.

    `urltest` picks the fastest reachable config and re-tests on `interval`.
    Every candidate is also a named outbound, so the group can be inspected and
    a single config can be pinned by hand when one site needs a specific exit.

    `xray_socks_port` adds the other core's pool as one extra outbound. Its
    configs are never rendered here — they run in Xray and arrive over
    loopback — so a bad Xray config cannot corrupt this one.
    """
    outbounds: list[dict] = []
    tags: list[str] = []
    for link in links:
        outbound = link.to_singbox()
        outbounds.append(outbound)
        tags.append(outbound["tag"])

    if xray_socks_port is not None:
        outbounds.append({
            "type": "socks", "tag": XRAY_POOL, "server": "127.0.0.1",
            "server_port": xray_socks_port, "version": "5",
        })
        tags.append(XRAY_POOL)

    if not tags:
        # No pool at all. The listener still exists so callers get a clean
        # refusal, but nothing can leave.
        return _empty(socks_port, http_port)

    return {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0",
             "listen_port": socks_port},
            {"type": "mixed", "tag": "mixed-in-http", "listen": "0.0.0.0",
             "listen_port": http_port},
        ],
        "outbounds": [
            {
                "type": "urltest",
                "tag": "auto",
                "outbounds": tags,
                "url": test_url,
                "interval": interval,
                "tolerance": tolerance_ms,
                "idle_timeout": "30m",
            },
            *outbounds,
            {"type": "block", "tag": BLOCK},
        ],
        "route": {
            "rules": [{
                "inbound": ["mixed-in", "mixed-in-http"],
                "outbound": "auto",
            }],
            "final": BLOCK,
        },
    }


def _empty(socks_port: int, http_port: int) -> dict:
    """Listeners up, no exit. Requests fail fast instead of taking a direct route."""
    return {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0",
             "listen_port": socks_port},
            {"type": "mixed", "tag": "mixed-in-http", "listen": "0.0.0.0",
             "listen_port": http_port},
        ],
        "outbounds": [{"type": "block", "tag": BLOCK}],
        "route": {"final": BLOCK},
    }


def write_atomic(config: dict, path: str) -> None:
    """Replace the running config only once the new one is complete on disk.

    A half-written config is the one failure mode that turns a proxy gateway
    into a very confusing debugging session, so the rename is the commit point.
    """
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def validate(binary: str, path: str) -> tuple[bool, str]:
    """Ask sing-box itself whether it will accept this file."""
    import subprocess

    try:
        proc = subprocess.run(
            [binary, "check", "-c", path],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if proc.returncode == 0:
        return True, ""
    return False, (proc.stderr or proc.stdout or "").strip()[:500]


def validate_xray(binary: str, path: str) -> tuple[bool, str]:
    """Ask Xray the same question. Its flag is `-test`, not `check`."""
    import subprocess

    try:
        proc = subprocess.run(
            [binary, "run", "-test", "-c", path],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    output = (proc.stderr or proc.stdout or "").strip()
    if proc.returncode == 0 and "Configuration OK" in output:
        return True, ""
    # Xray prints its version banner and a wall of deprecation warnings before
    # the actual complaint, so the head of the output says nothing. Report the
    # lines that name a failure, else the tail. Warnings are excluded: the
    # module name is "common/errors", so they all contain the word "error" and
    # were being reported as if they were the reason the config was refused.
    lines = [line for line in output.splitlines()
             if ("fail" in line.lower() or "error" in line.lower())
             and "[warning]" not in line.lower()]
    return False, "\n".join(lines or output.splitlines()[-5:])[:1000]
