"""Proving a config works, by actually sending traffic through it.

A config that parses is not a config that tunnels — most harvested links are
dead, expired, or were never valid. The only honest test is a real request that
leaves through that config's own local inbound and comes back, so that is what
happens here.

Resource choices that matter (the gateway lives on a small shared host):

* **Batched core processes.** One sing-box/Xray process can hold several
  outbounds at once; each candidate gets its own loopback inbound and a route
  rule mapping that inbound to its outbound. Testing candidates in batches of
  up to eight cuts process startups (and their Go runtime/GC/thread overhead)
  by ~8x compared with one process per config. If a batch config is rejected
  at startup, only that batch falls back to one-process-per-config tests.
* **Lean Go runtime settings.** Test processes run with GOMAXPROCS=1 and a
  small GOMEMLIMIT/GOGC so a handful can run together without a memory spike.
* **Stdlib asyncio HTTP CONNECT probe.** No httpx client/SSL-context per
  candidate; one shared SSL context and raw CONNECT + TLS + GET.
* **Failures are data, not exceptions.** A dead config is the normal case.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import ssl
import tempfile
import time
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from . import geo
from . import go_tester
from . import xray as xray_builder
from .links import Link, LinkError, blocked_target_reason, is_ip_literal

logger = logging.getLogger(__name__)

#: Cloudflare's trace returns the exit country/colo without any API key.
GEO_URL = "https://speed.cloudflare.com/cdn-cgi/trace"

#: Maximum candidates packed into one core process.
GROUP_SIZE = 16
#: Cheap TCP reachability stage before starting any core process.
PRECHECK_TIMEOUT_S = 2.5
PRECHECK_CONCURRENCY = 128
_UDP_TRANSPORTS = frozenset({"kcp", "mkcp", "quic"})

_SSL_CONTEXT: ssl.SSLContext | None = None


def _ssl_context() -> ssl.SSLContext:
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


def _core_env(threads: int = 1) -> dict:
    """Environment for short-lived test cores: tiny Go scheduler/heap."""
    env = os.environ.copy()
    env["GOMAXPROCS"] = str(threads)
    env["GOMEMLIMIT"] = "32MiB"
    env["GOGC"] = "50"
    return env


def response_ok(status_code: int) -> tuple[bool, str]:
    """Only a 2xx response counts. Redirects are refused, not followed:
    a captive portal/page redirect answering 200 is not a working tunnel."""
    if 200 <= status_code < 300:
        return True, ""
    if 300 <= status_code < 400:
        return False, "redirect %d" % status_code
    return False, "HTTP %d" % status_code


async def resolve_public_target(host: str, port: int, timeout_s: float = 4.0
                                ) -> tuple[list[str], str]:
    """Resolve ``host`` once, validating every address; return (addresses, reason).

    The tester pins the rendered outbound ``server`` to one of these already
    validated addresses instead of letting sing-box/Xray resolve the hostname
    again, which closed the DNS-rebinding TOCTOU between the guard and the
    actual connection.
    """
    reason = blocked_target_reason(host)
    if reason:
        return [], reason
    if is_ip_literal(host):
        return [str(host).strip().strip("[]")], ""
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout=timeout_s)
    except Exception:                            # noqa: BLE001 — core will fail it honestly
        return [], ""
    addresses: list[str] = []
    for info in infos or []:
        address = str(info[4][0])
        reason = blocked_target_reason(address)
        if reason:
            return [], "resolves to %s (%s)" % (address, reason)
        if address not in addresses:
            addresses.append(address)
    return addresses, ""

async def target_block_reason(host: str, port: int, timeout_s: float = 4.0) -> str:
    """Why a config's own server address is unsafe to dial, or "" if public.

    Literal private/loopback/metadata addresses are refused outright. A
    hostname is resolved first so a public-looking name pointing at 127.0.0.1
    or 169.254.169.254 does not slip through either.
    """
    _addresses, reason = await resolve_public_target(host, port, timeout_s)
    return reason

def pin_link_address(link: Link, addresses: list[str]) -> Link:
    """Render ``link`` against an already-validated IP, preserving TLS/Host."""
    if not addresses or is_ip_literal(link.server):
        return link
    # Prefer IPv4 when both families are offered; pinning the first AAAA can
    # fail on IPv4-only hosts even though the service is reachable.
    chosen = next((a for a in addresses if ":" not in a), addresses[0])
    updates: dict = {"server": chosen}
    if link.tls and not link.sni:
        updates["sni"] = link.server
    if link.transport in ("ws", "http", "h2", "httpupgrade") and not link.host:
        updates["host"] = link.server
    try:
        return replace(link, **updates)
    except Exception:                          # noqa: BLE001
        return link

def _restore_original_link(result: TestResult, by_tag: dict[str, Link]) -> TestResult:
    original = by_tag.get(result.link.tag)
    if original is None or original is result.link:
        return result
    return TestResult(
        original, result.ok, result.latency_ms, error=result.error,
        country=result.country, colo=result.colo, region=result.region)


@dataclass(frozen=True)
class TestResult:
    link: Link
    ok: bool
    latency_ms: float | None = None
    error: str = ""
    country: str = ""
    colo: str = ""
    region: str = ""

    @property
    def tag(self) -> str:
        return self.link.tag


def parse_trace(body: bytes) -> tuple[str, str]:
    """(country, colo) from a Cloudflare /cdn-cgi/trace response body."""
    info: dict[str, str] = {}
    for line in (body or b"").decode("utf-8", "ignore").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            info[key.strip()] = value.strip()
    country = geo.normalize_country(info.get("loc", ""))
    colo = info.get("colo", "").strip().upper()[:8]
    return country, colo


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _free_ports(count: int) -> list[int]:
    ports: list[int] = []
    seen: set[int] = set()
    while len(ports) < count:
        port = _free_port()
        if port not in seen:
            seen.add(port)
            ports.append(port)
    return ports


def _config_for(link: Link, port: int) -> dict:
    """One config, one inbound, nothing else. No direct outbound exists here,
    so a config that cannot connect cannot silently become a direct connection."""
    return {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
        }],
        "outbounds": [link.to_singbox()],
    }


def _xray_config_for(link: Link, port: int) -> dict:
    """The same idea in Xray's dialect, with no `freedom` outbound either."""
    outbound = xray_builder.to_xray(link)
    outbound["tag"] = "p"
    return {
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "in", "protocol": "socks", "listen": "127.0.0.1",
            "port": port, "settings": {"udp": True, "auth": "noauth"},
        }],
        "outbounds": [outbound],
        "routing": {"rules": [{"type": "field", "inboundTag": ["in"],
                               "outboundTag": "p"}]},
    }


def _group_singbox_config(links: list[Link], ports: list[int]) -> dict:
    """Several sing-box outbounds in one process, one inbound+route each."""
    inbounds = []
    outbounds = []
    rules = []
    for index, (link, port) in enumerate(zip(links, ports)):
        outbound = link.to_singbox()
        outbound["tag"] = "p-%d" % index
        outbounds.append(outbound)
        inbounds.append({
            "type": "mixed", "tag": "in-%d" % index,
            "listen": "127.0.0.1", "listen_port": port,
        })
        rules.append({"inbound": ["in-%d" % index], "outbound": "p-%d" % index})
    return {
        "log": {"level": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "p-0"},
    }


def _group_xray_config(links: list[Link], ports: list[int]) -> dict:
    """The same batch idea in Xray's dialect; no freedom outbound anywhere."""
    inbounds = []
    outbounds = []
    rules = []
    for index, (link, port) in enumerate(zip(links, ports)):
        outbound = xray_builder.to_xray(link)
        outbound["tag"] = "p-%d" % index
        outbounds.append(outbound)
        inbounds.append({
            "tag": "in-%d" % index, "protocol": "socks", "listen": "127.0.0.1",
            "port": port, "settings": {"udp": True, "auth": "noauth"},
        })
        rules.append({"type": "field", "inboundTag": ["in-%d" % index],
                      "outboundTag": "p-%d" % index})
    return {
        "log": {"loglevel": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }


def needs_tcp_precheck(link: Link) -> bool:
    """UDP-only transports cannot be filtered by a TCP connect."""
    if link.is_udp_protocol:
        return False
    return link.transport not in _UDP_TRANSPORTS


def _renderable_singbox(link: Link) -> bool:
    try:
        link.to_singbox()
    except Exception:                          # noqa: BLE001
        return False
    return True


async def _precheck_tcp(link: Link, timeout_s: float = PRECHECK_TIMEOUT_S) -> str:
    """Return "" if the config's server accepts a TCP connection, else why not.

    This is the cheap first stage of testing: a dead or filtered endpoint is
    rejected with one SYN before paying for a sing-box/Xray process and a full
    TLS/HTTP timeout.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(link.server, link.port), timeout=timeout_s)
    except asyncio.TimeoutError:
        return "tcp precheck: timeout"
    except Exception as exc:                   # noqa: BLE001 — dead endpoints are normal
        return "tcp precheck: %s: %s" % (type(exc).__name__, str(exc)[:80])
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
    except Exception:                          # noqa: BLE001
        pass
    return ""


async def precheck_reachability(
    links: list[Link], *,
    timeout_s: float = PRECHECK_TIMEOUT_S,
    concurrency: int = PRECHECK_CONCURRENCY,
) -> dict[str, str]:
    """Stage-1 reachability check usable before a full server/local test.

    Returns ``{tag: reason}`` for every link whose target is blocked/private or
    whose TCP endpoint refuses/times out. UDP-only transports are skipped
    because a TCP connect cannot judge them. Hostnames are resolved and
    validated once and the dial is pinned to that public address (same SSRF
    guard as :func:`test_many`); when resolution fails the link is left for
    the full test instead of being marked dead.
    """
    candidates = [link for link in links if needs_tcp_precheck(link)]
    if not candidates:
        return {}
    gate = asyncio.Semaphore(max(1, min(256, int(concurrency))))
    timeout = max(0.2, min(10.0, float(timeout_s)))

    async def check(link: Link) -> tuple[str, str]:
        async with gate:
            addresses, reason = await resolve_public_target(link.server, link.port)
            if reason:
                return link.tag, "blocked target: %s" % reason
            if not addresses:
                return link.tag, ""
            pinned = pin_link_address(link, addresses)
            return link.tag, await _precheck_tcp(pinned, timeout)

    checked = await asyncio.gather(*(check(link) for link in candidates))
    return {tag: why for tag, why in checked if why}

async def _wait_for_port(port: int, deadline_s: float, proc=None) -> bool:
    loop = asyncio.get_running_loop()
    end = loop.time() + deadline_s
    while loop.time() < end:
        if proc is not None and proc.returncode is not None:
            return False
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            await writer.wait_closed()
            return True
        except OSError:
            await asyncio.sleep(0.05)
    return False


async def _wait_for_ports(ports: list[int], deadline_s: float, proc) -> bool:
    loop = asyncio.get_running_loop()
    end = loop.time() + deadline_s
    pending = set(ports)
    while pending and loop.time() < end:
        if proc.returncode is not None:
            return False
        for port in list(pending):
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                await writer.wait_closed()
                pending.discard(port)
            except OSError:
                pass
        if pending:
            await asyncio.sleep(0.05)
    return not pending


async def _probe_http(proxy_port: int, url: str, timeout_s: float,
                      *, max_body: int = 0) -> tuple[int, str, bytes]:
    """One HTTP(S) GET through the local mixed inbound.

    Returns (status, error, body). Body is only read when max_body > 0.
    Uses stdlib asyncio + one shared SSL context; redirects are not followed.
    """
    parts = urlsplit(url)
    host = parts.hostname
    if not host:
        return 0, "bad test_url", b""
    scheme = (parts.scheme or "https").lower()
    target_port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    authority = parts.netloc or host

    async def exchange() -> tuple[int, str, bytes]:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        try:
            connect = (
                "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n"
                "User-Agent: proxgate-tester\r\n\r\n"
                % (host, target_port, host, target_port)
            )
            writer.write(connect.encode())
            await writer.drain()
            head = await reader.readuntil(b"\r\n\r\n")
            status_line = head.split(b"\r\n", 1)[0].split(b" ")
            if len(status_line) < 2 or status_line[1] != b"200":
                return 0, "CONNECT refused", b""
            if scheme == "https":
                await writer.start_tls(_ssl_context(), server_hostname=host)
            request = (
                "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: proxgate-tester\r\n"
                "Accept: */*\r\nConnection: close\r\n\r\n" % (path, authority)
            )
            writer.write(request.encode())
            await writer.drain()
            line = await reader.readline()
            if not line:
                return 0, "empty response", b""
            parts_line = line.split(b" ")
            if len(parts_line) < 2 or not parts_line[1].isdigit():
                return 0, "bad status line", b""
            code = int(parts_line[1])
            body = b""
            if max_body > 0:
                try:
                    while True:
                        header_line = await asyncio.wait_for(
                            reader.readline(), timeout=timeout_s)
                        if header_line in (b"\r\n", b"\n", b""):
                            break
                    body = await asyncio.wait_for(
                        reader.read(max_body), timeout=timeout_s)
                except (asyncio.TimeoutError, Exception):  # noqa: BLE001
                    body = b""
            return code, "", body
        finally:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:                  # noqa: BLE001
                pass

    try:
        return await asyncio.wait_for(exchange(), timeout=timeout_s)
    except asyncio.TimeoutError:
        return 0, "timeout", b""
    except Exception as exc:                   # noqa: BLE001 — dead configs are normal
        return 0, "%s: %s" % (type(exc).__name__, exc), b""


async def _probe_geo(proxy_port: int, timeout_s: float) -> tuple[str, str]:
    """Best-effort exit country/colo through an already-running test inbound."""
    try:
        code, error, body = await _probe_http(
            proxy_port, GEO_URL, min(float(timeout_s), 6.0), max_body=4096)
    except Exception:                          # noqa: BLE001
        return "", ""
    if error or code != 200:
        return "", ""
    return parse_trace(body)


async def _kill_proc(proc) -> None:
    if proc.returncode is None:
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
    try:
        await asyncio.wait_for(proc.wait(), timeout=2.0)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0)
        except (asyncio.TimeoutError, ProcessLookupError):
            pass


async def _test_group(
    links: list[Link],
    *,
    core: str,
    build_config,
    test_url: str,
    timeout_s: float,
    startup_s: float,
) -> list[TestResult] | None:
    """Run one core for a batch of links; None means the batch config failed."""
    ports = _free_ports(len(links))
    try:
        config = build_config(links, ports)
    except Exception:                          # noqa: BLE001 — fall back to single tests
        return None
    with tempfile.TemporaryDirectory(prefix="pg-g-") as tmp:
        path = os.path.join(tmp, "config.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        proc = await asyncio.create_subprocess_exec(
            core, "run", "-c", path,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            env=_core_env(1),
        )
        try:
            if not await _wait_for_ports(ports, startup_s, proc):
                return None
            async def one(index: int, link: Link) -> TestResult:
                started = time.perf_counter()
                code, error, _ = await _probe_http(
                    ports[index], test_url, timeout_s)
                latency = (time.perf_counter() - started) * 1000.0
                if error and not code:
                    return TestResult(link, False, error=error)
                ok, why = response_ok(code)
                if not ok:
                    return TestResult(link, False, latency, why)
                country, colo = await _probe_geo(ports[index], timeout_s)
                return TestResult(
                    link, True, latency, country=country, colo=colo,
                    region=geo.region_for(country))

            results = await asyncio.gather(
                *(one(index, link) for index, link in enumerate(links)))
            if proc.returncode is not None and not any(r.ok for r in results):
                return None
            return list(results)
        finally:
            await _kill_proc(proc)


async def test_one(
    link: Link,
    *,
    binary: str,
    test_url: str,
    timeout_s: float = 8.0,
    startup_s: float = 4.0,
    xray_binary: str | None = None,
) -> TestResult:
    """Run one config and make one real request through it (fallback path)."""
    addresses, blocked = await resolve_public_target(link.server, link.port)
    if blocked:
        return TestResult(link, False, error="blocked target: %s" % blocked)
    target = pin_link_address(link, addresses)
    port = _free_port()

    try:
        config = _config_for(target, port)
        core = binary
    except LinkError as singbox_error:
        if not (xray_binary and xray_builder.can_render(target)):
            return TestResult(link, False, error=str(singbox_error))
        try:
            config = _xray_config_for(target, port)
        except LinkError as exc:
            return TestResult(link, False, error=str(exc))
        core = xray_binary

    with tempfile.TemporaryDirectory(prefix="pg-") as tmp:
        path = os.path.join(tmp, "config.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(config, handle)

        proc = await asyncio.create_subprocess_exec(
            core, "run", "-c", path,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            env=_core_env(1),
        )
        try:
            if not await _wait_for_port(port, startup_s, proc):
                return TestResult(link, False, error="core did not start")
            started = time.perf_counter()
            code, error, _ = await _probe_http(port, test_url, timeout_s)
            latency = (time.perf_counter() - started) * 1000.0
            if error and not code:
                return TestResult(link, False, error=error)
            ok, why = response_ok(code)
            if not ok:
                return TestResult(link, False, latency, why)
            country, colo = await _probe_geo(port, timeout_s)
            return TestResult(
                link, True, latency, country=country, colo=colo,
                region=geo.region_for(country))
        finally:
            await _kill_proc(proc)


async def test_many(
    links: list[Link],
    *,
    binary: str,
    test_url: str,
    concurrency: int = 24,
    timeout_s: float = 8.0,
    xray_binary: str | None = None,
) -> list[TestResult]:
    """Every config tested, bounded concurrency.

    When `proxgate-go` (embedded xray-core) is available, every Xray-renderable
    link is tested by that in-process Go engine; only sing-box-only links
    (hysteria2/tuic/plaintext vless/etc.) spawn outer sing-box batches. If the
    Go engine is missing or fails, those links fall back to the batch cores.
    """
    concurrency = max(1, int(concurrency))
    results: list[TestResult] = []

    # SSRF guard first (DNS resolution for hostnames happens concurrently).
    # Every link is resolved ONCE here, validated, and then tested against the
    # pinned IP (never the hostname again) so DNS rebinding cannot swap in a
    # private address between the guard and the core process.
    check_gate = asyncio.Semaphore(min(32, concurrency * 2))

    async def blocked_check(link: Link) -> tuple[Link, Link, str]:
        async with check_gate:
            addresses, reason = await resolve_public_target(link.server, link.port)
            pinned = pin_link_address(link, addresses) if not reason else link
            return link, pinned, reason

    checks = await asyncio.gather(*(blocked_check(link) for link in links))
    original_by_tag = {link.tag: link for link in links}
    singbox_links: list[Link] = []
    xray_links: list[Link] = []
    go_links: list[Link] = []
    go_bin = go_tester.binary_path()
    for link, pinned, reason in checks:
        if reason:
            results.append(TestResult(link, False, error="blocked target: %s" % reason))
            continue
        sb_reason = ""
        try:
            pinned.to_singbox()
            sb_ok = True
        except LinkError as exc:
            sb_ok = False
            sb_reason = str(exc)
        xr_ok = False
        if xray_builder.can_render(pinned):
            try:
                xray_builder.to_xray(pinned)
                xr_ok = True
            except LinkError:
                xr_ok = False
        if go_bin and xr_ok:
            go_links.append(pinned)
        elif sb_ok:
            singbox_links.append(pinned)
        elif xray_binary and xr_ok:
            xray_links.append(pinned)
        else:
            results.append(TestResult(link, False,
                                      error=sb_reason or "unsupported config"))

    concurrency_eff = concurrency

    # Stage 1: cheap TCP reachability precheck (one SYN, bounded concurrency).
    # Dead/filtered endpoints rarely recover within a later TLS timeout, so
    # rejecting them here avoids starting a core process for them at all.
    precheck_links = [
        l for l in (*go_links, *singbox_links, *xray_links) if needs_tcp_precheck(l)
    ]
    unreachable: set[int] = set()
    if precheck_links:
        pre_gate = asyncio.Semaphore(PRECHECK_CONCURRENCY)
        pre_timeout = min(PRECHECK_TIMEOUT_S, max(0.5, float(timeout_s)))

        async def precheck(index: int, link: Link) -> tuple[int, str]:
            async with pre_gate:
                return index, await _precheck_tcp(link, pre_timeout)

        checked = await asyncio.gather(
            *(precheck(i, l) for i, l in enumerate(precheck_links)))
        reasons = {link.tag: why for link, (_, why) in zip(precheck_links, checked) if why}
        for link in precheck_links:
            why = reasons.get(link.tag)
            if why:
                unreachable.add(id(link))
                results.append(TestResult(link, False, error=why))
        if unreachable:
            go_links = [l for l in go_links if id(l) not in unreachable]
            singbox_links = [l for l in singbox_links if id(l) not in unreachable]
            xray_links = [l for l in xray_links if id(l) not in unreachable]
            logger.debug("tcp precheck rejected %d/%d endpoints",
                         len(unreachable), len(precheck_links))

    max_groups = max(1, (concurrency_eff + GROUP_SIZE - 1) // GROUP_SIZE)
    batch_size = max(1, min(GROUP_SIZE, (concurrency_eff + max_groups - 1) // max_groups))

    async def run_core_testing(sb_list: list[Link], xr_list: list[Link]) -> None:
        gate = asyncio.Semaphore(max_groups)

        async def run_batch(batch: list[Link], core: str, build_config) -> None:
            async with gate:
                group = await _test_group(
                    batch, core=core, build_config=build_config,
                    test_url=test_url, timeout_s=timeout_s, startup_s=4.0)
                if group is not None:
                    results.extend(group)
                    return
                # A batch config was rejected at startup: keep isolation by
                # retesting this small batch one-by-one.
                for link in batch:
                    results.append(await test_one(
                        link, binary=binary, test_url=test_url,
                        timeout_s=timeout_s, startup_s=4.0,
                        xray_binary=xray_binary))

        tasks = []
        if sb_list:
            batches = [sb_list[i:i + batch_size]
                       for i in range(0, len(sb_list), batch_size)]
            tasks.extend(run_batch(b, binary, _group_singbox_config) for b in batches)
        if xr_list and xray_binary:
            batches = [xr_list[i:i + batch_size]
                       for i in range(0, len(xr_list), batch_size)]
            tasks.extend(run_batch(b, xray_binary, _group_xray_config) for b in batches)
        if tasks:
            await asyncio.gather(*tasks)

    async def run_go() -> list[TestResult] | None:
        try:
            rows = await go_tester.test_links(
                go_links, test_url=test_url, geo_url=GEO_URL,
                timeout_s=timeout_s,
                concurrency=max(4, min(64, concurrency_eff)),
                batch_size=32, binary=go_bin,
            )
        except Exception as exc:               # noqa: BLE001 — fall back to cores
            logger.warning("go tester failed (%s); falling back to batch cores", exc)
            return None
        by_tag = {link.tag: link for link in go_links}
        mapped: list[TestResult] = []
        for row in rows:
            link = by_tag.get(str(row.get("tag") or ""))
            if link is None:
                continue
            ok = bool(row.get("ok"))
            lat = row.get("latency_ms")
            try:
                latency = float(lat) if lat is not None else None
            except (TypeError, ValueError):
                latency = None
            country = str(row.get("country") or "").upper()[:8]
            colo = str(row.get("colo") or "").upper()[:8]
            mapped.append(TestResult(
                link, ok, latency,
                error=str(row.get("error") or ""),
                country=country, colo=colo, region=geo.region_for(country)))
        return mapped

    go_task = asyncio.create_task(run_go()) if go_links else None
    try:
        await run_core_testing(singbox_links, xray_links)
        go_results = await go_task if go_task is not None else None
    except asyncio.CancelledError:
        if go_task is not None and not go_task.done():
            go_task.cancel()
            try:
                await go_task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
        raise

    if go_links:
        if go_results is not None:
            results.extend(go_results)
        else:
            # Go engine unavailable/failed: put its links back through the
            # existing batch paths so a tooling failure never marks a config dead.
            fb_sb: list[Link] = []
            fb_xr: list[Link] = []
            for link in go_links:
                if _renderable_singbox(link):
                    fb_sb.append(link)
                elif xray_binary and _renderable_xray(link):
                    fb_xr.append(link)
                else:
                    try:
                        link.to_singbox()
                        msg = "go tester failed and no fallback core"
                    except LinkError as exc:
                        msg = str(exc)
                    results.append(TestResult(link, False, error=msg))
            if fb_sb or fb_xr:
                await run_core_testing(fb_sb, fb_xr)

    results = [_restore_original_link(r, original_by_tag) for r in results]
    results.sort(key=lambda r: (not r.ok, r.latency_ms if r.latency_ms is not None else 1e9))
    return results

def working(results: list[TestResult], limit: int) -> list[TestResult]:
    """The fastest ones that actually passed."""
    return [r for r in results if r.ok][:limit]
