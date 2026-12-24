"""Tester success criteria and SSRF guard tests."""
import pytest

from proxgate.links import blocked_target_reason, parse_link
from proxgate.tester import (
    _core_env, _group_singbox_config, _group_xray_config, _precheck_tcp,
    needs_tcp_precheck, pin_link_address, precheck_reachability,
    resolve_public_target, response_ok, target_block_reason,
)
from proxgate.tester import TestResult as Result
from proxgate.tester import test_many as run_test_many
from proxgate.tester import test_one as run_test_one


@pytest.mark.parametrize("code,ok", [
    (200, True), (204, True), (299, True),
    (302, False), (400, False), (404, False), (500, False),
])
def test_only_2xx_counts(code, ok):
    good, why = response_ok(code)
    assert good is ok
    if not ok:
        assert why


@pytest.mark.parametrize("host", [
    "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
    "169.254.169.254", "::1", "fe80::1", "localhost", "foo.local", "bar.internal",
])
def test_non_public_targets_are_blocked(host):
    assert blocked_target_reason(host)


@pytest.mark.parametrize("host", ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "example.com"])
def test_public_targets_are_allowed(host):
    assert blocked_target_reason(host) == ""


async def test_target_block_reason_checks_literal_and_localhost():
    assert await target_block_reason("127.0.0.1", 443)
    assert await target_block_reason("localhost", 443)
    assert await target_block_reason("8.8.8.8", 443) == ""


async def test_test_one_refuses_private_target_without_spawning_anything():
    link = parse_link("vless://u@127.0.0.1:443?security=tls#x")
    result = await run_test_one(
        link, binary="/definitely/not/sing-box",
        test_url="https://www.gstatic.com/generate_204")
    assert result.ok is False
    assert "blocked target" in result.error


def test_group_singbox_config_maps_each_inbound_to_its_outbound():
    links = [
        parse_link("vless://u@1.2.3.4:443?security=tls&sni=a.com#a"),
        parse_link("trojan://p@h.com:443#b"),
    ]
    cfg = _group_singbox_config(links, [21001, 21002])
    assert [i["listen_port"] for i in cfg["inbounds"]] == [21001, 21002]
    assert [o["tag"] for o in cfg["outbounds"]] == ["p-0", "p-1"]
    assert cfg["route"]["rules"] == [
        {"inbound": ["in-0"], "outbound": "p-0"},
        {"inbound": ["in-1"], "outbound": "p-1"},
    ]
    assert "direct" not in {o["type"] for o in cfg["outbounds"]}
    assert cfg["outbounds"][0]["server"] == "1.2.3.4"
    assert cfg["outbounds"][1]["server"] == "h.com"


def test_group_xray_config_maps_inbounds_and_has_no_freedom():
    links = [
        parse_link("vless://u@1.2.3.4:443?security=tls&sni=a.com#a"),
        parse_link("trojan://p@h.com:443#b"),
    ]
    cfg = _group_xray_config(links, [21011, 21012])
    assert [i["port"] for i in cfg["inbounds"]] == [21011, 21012]
    assert [o["tag"] for o in cfg["outbounds"]] == ["p-0", "p-1"]
    assert cfg["routing"]["rules"] == [
        {"type": "field", "inboundTag": ["in-0"], "outboundTag": "p-0"},
        {"type": "field", "inboundTag": ["in-1"], "outboundTag": "p-1"},
    ]
    assert "freedom" not in {o["protocol"] for o in cfg["outbounds"]}


def test_test_core_env_is_lean(monkeypatch):
    env = _core_env(1)
    assert env["GOMAXPROCS"] == "1"
    assert env["GOMEMLIMIT"] == "32MiB"
    assert env["GOGC"] == "50"
    # inherit other variables such as PATH
    assert "PATH" in env or "Path" in env


def test_tcp_precheck_is_skipped_for_udp_only_links():
    assert needs_tcp_precheck(parse_link("vless://u@1.2.3.4:443?security=tls#a")) is True
    assert needs_tcp_precheck(parse_link("vless://u@1.2.3.4:443?security=tls&type=kcp#k")) is False
    assert needs_tcp_precheck(parse_link("hysteria2://p@1.2.3.4:443?sni=a.com#h")) is False
    assert needs_tcp_precheck(parse_link("tuic://u:p@1.2.3.4:443?sni=a.com#t")) is False


async def test_tcp_precheck_reports_open_and_closed_ports():
    import socket
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    open_port = server.getsockname()[1]

    def accept():
        conn, _ = server.accept()
        conn.close()

    import threading
    t = threading.Thread(target=accept, daemon=True)
    t.start()
    try:
        link = parse_link("vless://u@127.0.0.1:%d?security=tls#a" % open_port)
        assert await _precheck_tcp(link, 1.0) == ""
    finally:
        t.join(timeout=2)
        server.close()

    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    closed_port = probe.getsockname()[1]
    probe.close()
    link = parse_link("vless://u@127.0.0.1:%d?security=tls#b" % closed_port)
    why = await _precheck_tcp(link, 0.5)
    assert why.startswith("tcp precheck:")


async def test_precheck_reachability_blocks_private_and_skips_udp_only():
    blocked = parse_link("vless://u@127.0.0.1:443?security=tls#local")
    udp = parse_link("hysteria2://p@1.2.3.4:443?sni=a.com#h")
    reasons = await precheck_reachability([blocked, udp])
    assert list(reasons) == [blocked.tag]
    assert reasons[blocked.tag].startswith("blocked target:")

async def test_precheck_reachability_reports_tcp_failures_and_skips_dns_misses(monkeypatch):
    from proxgate import tester

    dead = parse_link("vless://u@1.2.3.4:443?security=tls&sni=a.com#dead")
    alive = parse_link("vless://u@5.6.7.8:443?security=tls&sni=b.com#alive")
    missing_dns = parse_link("vless://u@unresolved.example:443?security=tls#nodns")

    async def fake_resolve(host, port, *args, **kwargs):
        if host == "unresolved.example":
            return [], ""
        return [host], ""

    async def fake_precheck(link, timeout_s=2.5):
        return "tcp precheck: timeout" if link.server == "1.2.3.4" else ""

    monkeypatch.setattr(tester, "resolve_public_target", fake_resolve)
    monkeypatch.setattr(tester, "_precheck_tcp", fake_precheck)
    reasons = await precheck_reachability([dead, alive, missing_dns])
    assert reasons == {dead.tag: "tcp precheck: timeout"}

async def test_test_many_rejects_unreachable_before_starting_a_core(monkeypatch):
    from proxgate import tester

    dead = parse_link("vless://u@1.2.3.4:443?security=tls&sni=a.com#dead")
    alive = parse_link("vless://u@5.6.7.8:443?security=tls&sni=b.com#alive")

    async def fake_precheck(link, timeout_s=2.5):
        return "tcp precheck: timeout" if link.tag == dead.tag else ""

    async def fake_group(links, **kwargs):
        return [Result(link, True, 12.0) for link in links]

    monkeypatch.setattr(tester, "_precheck_tcp", fake_precheck)
    monkeypatch.setattr(tester, "_test_group", fake_group)

    results = await run_test_many([dead, alive], binary="sing-box",
                              test_url="https://x/204", concurrency=4)
    by_tag = {r.tag: r for r in results}
    assert by_tag[dead.tag].ok is False
    assert "tcp precheck" in by_tag[dead.tag].error
    assert by_tag[alive.tag].ok is True


def test_pin_link_address_rewrites_server_and_preserves_origin_fields():
    link = parse_link("vless://u@edge.example.com:443?security=tls&type=ws&host=cdn.example.com#x")
    pinned = pin_link_address(link, ["2606:4700::1", "104.16.0.1"])
    assert pinned.server == "104.16.0.1"
    assert pinned.sni == link.sni and pinned.sni
    assert pinned.host == link.host
    assert pinned.tag == link.tag and pinned.raw == link.raw
    # literal IP links are not rewritten
    literal = parse_link("vless://u@1.2.3.4:443?security=tls#y")
    assert pin_link_address(literal, ["104.16.0.1"]).server == "1.2.3.4"


async def test_resolve_public_target_rejects_rebound_mixed_dns(monkeypatch):
    import socket

    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", int(port))),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", int(port))),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    addrs, reason = await resolve_public_target("mixed.example", 443)
    assert addrs == [] and "169.254.169.254" in reason
    result = await run_test_one(
        parse_link("vless://u@mixed.example:443?security=tls#x"),
        binary="/definitely/not/sing-box",
        test_url="https://www.gstatic.com/generate_204")
    assert result.ok is False and "blocked target" in result.error
