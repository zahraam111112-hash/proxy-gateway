"""Container healthcheck - is traffic actually getting out?

A listening SOCKS port proves nothing - the config keeps both listeners open
even with an empty pool, precisely so callers get a clean refusal. So the check
routes a real request through our own inbound and requires a real answer.

Standard library only, on purpose. This runs every interval for the life of the
container, and httpx alone costs tens of seconds of wall time to import on a
starved host - which is exactly when the check matters. Measured on this box
under the host's CPU cap:

    httpx version      import 24-50s + request 9s = ~59s, against a 20s timeout
                       -> reported "unhealthy" while printing "egress ok (204)",
                          burning CPU on every single run
    this version       12-21s total (mostly waiting on the tunnel)

The Dockerfile allows 60s for that reason. Do not add heavy imports here.

The target (port and URL) comes from the small JSON hint the gateway writes
next to its config whenever settings load, falling back to env/defaults. That
way changing ``socks_port`` or ``test_url`` in the panel cannot leave the
healthcheck pointed at the old values.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import struct
import sys
from urllib.parse import urlsplit

DEFAULT_TEST_URL = "https://www.gstatic.com/generate_204"
HEALTH_FILE = os.environ.get("PROXGATE_HEALTH_FILE", "/var/lib/proxgate/health.json")
TIMEOUT = 10.0


def load_target() -> tuple[int, str]:
    """(socks_port, test_url), preferring the hint written by the gateway."""
    port = os.environ.get("PROXGATE_SOCKS_PORT", "1080")
    url = os.environ.get("PROXGATE_TEST_URL", DEFAULT_TEST_URL)
    try:
        with open(HEALTH_FILE, encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            if data.get("socks_port") is not None:
                port = str(data["socks_port"])
            if data.get("test_url"):
                url = str(data["test_url"])
    except (OSError, ValueError, TypeError):
        pass
    try:
        return int(port), url
    except (TypeError, ValueError):
        return 1080, DEFAULT_TEST_URL


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("connection closed")
        buf += chunk
    return buf


def _socks5_connect(proxy_host: str, proxy_port: int, host: str, port: int) -> socket.socket:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)
    sock.sendall(b"\x05\x01\x00")
    if _recv_exact(sock, 2)[:2] != b"\x05\x00":
        sock.close()
        raise OSError("no-auth greeting refused")
    name = host.encode()
    if len(name) > 255:
        sock.close()
        raise OSError("host name too long")
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", port))
    head = _recv_exact(sock, 4)
    if head[1] != 0:
        sock.close()
        raise OSError("socks connect refused (code %d)" % head[1])
    if head[3] == 1:
        _recv_exact(sock, 4)
    elif head[3] == 4:
        _recv_exact(sock, 16)
    elif head[3] == 3:
        _recv_exact(sock, _recv_exact(sock, 1)[0])
    _recv_exact(sock, 2)  # bound port
    return sock


def check(proxy_host: str, proxy_port: int, test_url: str) -> tuple[bool, str]:
    parsed = urlsplit(test_url)
    host = parsed.hostname
    if not host:
        return False, "bad test_url %r" % test_url
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    conn = None
    try:
        sock = _socks5_connect(proxy_host, proxy_port, host, port)
        if port == 443 or parsed.scheme == "https":
            ctx = ssl.create_default_context()
            conn = ctx.wrap_socket(sock, server_hostname=host)
        else:
            conn = sock
        req = (
            "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: proxgate-health\r\n"
            "Connection: close\r\n\r\n" % (path, parsed.netloc)
        )
        conn.sendall(req.encode())
        data = b""
        while b"\r\n" not in data and len(data) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    except Exception as exc:  # noqa: BLE001 - any failure means unhealthy
        return False, "egress failed: %s" % exc
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    if not data:
        return False, "egress returned nothing"
    status = data.split(b"\r\n", 1)[0].split(b" ")
    code = int(status[1]) if len(status) > 1 and status[1].isdigit() else 0
    if not 200 <= code < 300:
        return False, "egress returned %s" % (code or data[:60])
    return True, "egress ok (%s)" % code


def main() -> int:
    port, test_url = load_target()
    ok, message = check(os.environ.get("PROXGATE_PROXY_HOST", "127.0.0.1"), port, test_url)
    print(message, file=sys.stdout if ok else sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
