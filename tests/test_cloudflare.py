"""Cloudflare clean-IP discovery and endpoint rewriting tests."""
import ipaddress
import random

import pytest

from proxgate import cloudflare
from proxgate.links import parse_link

WORKER = parse_link(
    "vless://u@104.16.0.5:443?security=tls&sni=w.demo.workers.dev"
    "&type=ws&host=w.demo.workers.dev&path=%2Fws#w")
CUSTOM = parse_link(
    "vless://u@8.8.8.8:443?security=tls&sni=example.com"
    "&type=ws&host=example.com&path=%2F#c")
PLAIN = parse_link("vless://u@104.16.0.5:443?security=none&type=ws#p")
HY2 = parse_link("hysteria2://pw@104.16.0.5:443?sni=w.demo.workers.dev#h")


def test_cloudflare_ip_detection():
    assert cloudflare.is_cloudflare_ip("104.16.1.1") is True
    assert cloudflare.is_cloudflare_ip("172.64.0.1") is True
    assert cloudflare.is_cloudflare_ip("2606:4700::1111") is True
    assert cloudflare.is_cloudflare_ip("8.8.8.8") is False
    assert cloudflare.is_cloudflare_ip("not-an-ip") is False


def test_worker_configs_are_rescuable():
    assert cloudflare.is_cf_fronted(WORKER) is True
    assert cloudflare.is_cf_fronted(CUSTOM) is False
    assert cloudflare.is_cf_fronted(PLAIN) is False
    assert cloudflare.is_cf_fronted(HY2) is False


def test_workers_dev_domain_is_detected_even_with_public_ip():
    link = parse_link(
        "vless://u@8.8.8.8:443?security=tls&sni=w.demo.workers.dev"
        "&type=ws&host=w.demo.workers.dev#w")
    assert cloudflare.is_cf_fronted(link) is True


def test_make_cf_link_replaces_only_the_address_and_keeps_worker_fields():
    link = parse_link(
        "vless://u@104.16.0.5:2087?security=tls&sni=w.demo.workers.dev"
        "&type=ws&host=w.demo.workers.dev&path=%2Fws#w")
    res = cloudflare.make_cf_link(link, "104.19.192.190")
    assert res.server == "104.19.192.190"
    assert res.port == 2087
    assert res.sni == "w.demo.workers.dev"
    assert res.host == "w.demo.workers.dev"
    assert res.path == "/ws"
    assert res.tls is True
    assert res.tag == cloudflare.cf_tag(link, "104.19.192.190")
    assert res.tag.startswith("vless-cf-")
    assert res.tag != link.tag
    # deterministic
    assert cloudflare.make_cf_link(link, "104.19.192.190").tag == res.tag


def test_make_cf_link_uses_443_for_non_cf_port():
    link = parse_link(
        "vless://u@104.16.0.5:9999?security=tls&sni=w.demo.workers.dev"
        "&type=ws&host=w.demo.workers.dev#w")
    assert cloudflare.make_cf_link(link, "104.19.192.190").port == 443


def test_trace_parser():
    raw = (
        b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n\r\n"
        b"fl=123f\r\nh=speed.cloudflare.com\r\ncolo=ORD\r\nloc=US\r\n"
    )
    status, info = cloudflare.parse_trace(raw)
    assert status == 200
    assert info["colo"] == "ORD"
    assert info["loc"] == "US"
    assert cloudflare.parse_trace(b"garbage") == (0, {})


def test_sample_ips_are_unique_and_inside_published_ranges():
    nets = [ipaddress.ip_network(r) for r in cloudflare.CF_V4_RANGES]
    ips = cloudflare.sample_ips(40, random.Random(7))
    assert len(ips) == 40
    assert len(set(ips)) == 40
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        assert any(addr in net for net in nets), ip


async def test_discover_clean_ips_sorts_and_keeps_fastest(monkeypatch):
    calls = []
    fixed = ["104.16.0.10", "104.16.0.20", "104.16.0.30", "104.16.0.40", "104.16.0.50"]
    monkeypatch.setattr(cloudflare, "sample_ips", lambda count: fixed[:count])

    def fake_probe(ip, port=443, timeout_s=2.5):
        calls.append(ip)
        last = int(ip.rsplit(".", 1)[-1])
        return {"ip": ip, "port": port, "colo": "TST", "latency_ms": float(100 - last)}

    monkeypatch.setattr(cloudflare, "probe_cf_ip", fake_probe)
    out = await cloudflare.discover_clean_ips(
        probe_count=5, keep=2, concurrency=2, timeout_s=1.0)
    assert len(calls) == 5
    assert [entry["ip"] for entry in out] == ["104.16.0.50", "104.16.0.40"]
    assert out[0]["latency_ms"] <= out[1]["latency_ms"]


async def test_discover_clean_ips_drops_dead_edges(monkeypatch):
    fixed = ["104.16.0.1", "104.16.0.2", "104.16.0.3", "104.16.0.4", "104.16.0.5", "104.16.0.6"]
    monkeypatch.setattr(cloudflare, "sample_ips", lambda count: fixed[:count])

    def fake_probe(ip, port=443, timeout_s=2.5):
        return None if int(ip.rsplit(".", 1)[-1]) % 2 else {
            "ip": ip, "port": 443, "colo": "X", "latency_ms": 50.0}

    monkeypatch.setattr(cloudflare, "probe_cf_ip", fake_probe)
    out = await cloudflare.discover_clean_ips(probe_count=6, keep=5, concurrency=2)
    assert [entry["ip"] for entry in out] == ["104.16.0.2", "104.16.0.4", "104.16.0.6"]


def test_classify_sni_attempts_distinguishes_blocked_from_edge_down():
    assert cloudflare.classify_sni_attempts([])["status"] == "skipped"
    ok = cloudflare.classify_sni_attempts([
        {"ip": "104.16.0.1", "canary_ok": True, "sni_ok": False, "sni_error": "timeout"},
        {"ip": "104.16.0.2", "canary_ok": True, "sni_ok": True, "sni_status": 200},
    ])
    assert ok["status"] == "ok" and ok["sni_ok"] is True and ok["sni_blocked"] is False
    assert ok["ip"] == "104.16.0.2"
    blocked = cloudflare.classify_sni_attempts([
        {"ip": "104.16.0.1", "canary_ok": True, "sni_ok": False,
         "sni_error": "connection reset", "sni_error_type": "reset"},
    ])
    assert blocked["status"] == "blocked" and blocked["sni_blocked"] is True
    assert blocked["sni_ok"] is False
    down = cloudflare.classify_sni_attempts([
        {"ip": "104.16.0.1", "canary_ok": False, "sni_ok": False, "sni_error": "timeout"},
    ])
    assert down["status"] == "edge_unreachable"
    assert down["sni_ok"] is None and down["sni_blocked"] is False


def test_diagnose_sni_uses_canary_and_real_sni(monkeypatch):
    calls = []

    def fake_canary(ip, port=443, timeout_s=2.5):
        calls.append(("canary", ip))
        return {"ip": ip, "port": port, "colo": "ORD", "latency_ms": 80.0}

    def fake_sni(ip, sni, host="", port=443, path="/", timeout_s=2.5):
        calls.append(("sni", ip, sni, host, port))
        return {"ip": ip, "sni": sni, "host": host, "port": port,
                "ok": ip == "104.16.0.2", "status": 200 if ip == "104.16.0.2" else 0,
                "error": "" if ip == "104.16.0.2" else "connection reset",
                "error_type": "" if ip == "104.16.0.2" else "reset",
                "latency_ms": 120.0}

    monkeypatch.setattr(cloudflare, "probe_cf_ip", fake_canary)
    monkeypatch.setattr(cloudflare, "probe_sni", fake_sni)
    verdict = cloudflare.diagnose_sni(WORKER, ["104.16.0.1", "104.16.0.2"], max_ips=3)
    assert verdict["applicable"] is True
    assert verdict["status"] == "ok" and verdict["sni_ok"] is True
    assert verdict["sni"] == "w.demo.workers.dev"
    assert verdict["host"] == "w.demo.workers.dev"
    assert ("sni", "104.16.0.2", "w.demo.workers.dev", "w.demo.workers.dev", 443) in calls

    # Non-CF link is skipped without probing.
    calls.clear()
    assert cloudflare.diagnose_sni(CUSTOM, ["104.16.0.1"])["status"] == "skipped"
    assert calls == []


def test_clean_ip_values_normalizes_entries():
    assert cloudflare.clean_ip_values(
        [{"ip": "1.2.3.4"}, "1.2.3.4", "5.6.7.8", {"ip": ""}], limit=2
    ) == ["1.2.3.4", "5.6.7.8"]
