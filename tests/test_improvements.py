"""Tests for freshness/yield weighting, ping-only migration, good tier and local CF scan."""
import asyncio
import json
import time

import pytest

from proxgate import collector, local_gui, local_probe
from proxgate import panel as panel_module
from proxgate.links import parse_link
from proxgate.store import Store, local_result_good, local_result_stable
from proxgate.tester import TestResult as Result


def test_good_helper_requires_connected_speed_second_sample_and_low_jitter():
    good_entry = {
        "ok": True, "connected": True, "speed_ok": True, "speed_mbps": 2.5,
        "good": True, "good_cycle2_ok": True, "good_speed_mbps": 1.8,
        "good_sample_bytes": 262144, "stability_jitter_ms": 20.0,
    }
    assert local_result_good(good_entry) is True
    for bad in ("speed_ok", "good", "good_cycle2_ok"):
        broken = dict(good_entry)
        broken[bad] = False
        assert local_result_good(broken) is False
    assert local_result_good(dict(good_entry, good_speed_mbps=0.8)) is False
    assert local_result_good(dict(good_entry, speed_mbps=0.9)) is False
    assert local_result_good(dict(good_entry, good_sample_bytes=65536)) is False
    assert local_result_good(dict(good_entry, stability_jitter_ms=900.0)) is False
    assert local_result_good(dict(good_entry, stability_jitter_ms=None)) is False
    assert local_result_good(dict(good_entry, connected=False)) is False


def test_store_persists_good_fields_and_yield_stats(tmp_path):
    path = str(tmp_path / "status.json")
    store = Store(path)
    store.record_local_results("u", [{
        "tag": "g1", "ok": True, "connected": True, "fast": True, "stable": True,
        "speed_ok": True, "speed_mbps": 2.2, "good": True, "good_cycle2_ok": True,
        "good_speed_mbps": 1.7, "good_sample_bytes": 262144, "stability_jitter_ms": 30.0,
    }], network="wifi")
    saved = Store(path).local_results("u", "wifi", strict=True)["g1"]
    assert saved["good"] is True and saved["good_cycle2_ok"] is True
    assert saved["good_sample_bytes"] == 262144
    assert local_result_good(saved) is True

    result = collector.CycleResult(
        server_updates=[
            {"tag": "a", "status": "ok", "source": "src-good", "scheme": "vless", "transport": "ws"},
            {"tag": "b", "status": "ok", "source": "src-good", "scheme": "vless", "transport": "tcp"},
            {"tag": "c", "status": "dead", "source": "src-bad", "scheme": "ss", "transport": "tcp"},
            {"tag": "d", "status": "dead", "source": "src-bad", "scheme": "ss", "transport": "tcp"},
        ])
    store.record_cycle(result, started_at="t0", duration_s=1.0, swap_ok=True, xray_swap_ok=True)
    stats = Store(path).yield_stats()
    assert stats["sources"]["src-good"] == {"ok": 2, "dead": 0, "tested": 2, "rate": 1.0}
    assert stats["sources"]["src-bad"]["rate"] == 0.0
    vless_ok = sum(v["ok"] for k, v in stats["schemes"].items() if k.split("/")[0] == "vless")
    ss_dead = sum(v["dead"] for k, v in stats["schemes"].items() if k.split("/")[0] == "ss")
    assert vless_ok == 2
    assert ss_dead == 2


def test_yield_weights_and_fair_sampling_favor_productive_sources_and_schemes():
    stats = {
        "sources": {
            "good-src": {"ok": 27, "dead": 3},
            "bad-src": {"ok": 0, "dead": 30},
        },
        "schemes": {
            "vless/ws": {"ok": 25, "dead": 5},
            "ss/tcp": {"ok": 1, "dead": 40},
        },
    }
    src_w, scheme_w = collector._yield_weights(stats)
    assert src_w["good-src"] > 1.4
    assert src_w["bad-src"] <= 0.35
    assert scheme_w["vless"] > 1.4
    assert scheme_w["ss"] <= 0.35

    class Src:
        def __init__(self, name):
            self.name = name

    def make_links(n, scheme, host):
        out = []
        for i in range(n):
            if scheme == "vless":
                out.append("vless://u@%s%d.example:443?security=tls&type=ws&host=%s%d.example#x%d"
                           % (host, i, host, i, i))
            else:
                out.append("ss://YWVzLTI1Ni1nY206cGFzcw==@%s%d.example:8388#x%d" % (host, i, i))
        return "\n".join(out)

    class Fetch:
        def __init__(self):
            self.texts = [make_links(120, "vless", "v"), make_links(120, "ss", "s")]
            self.sources = [Src("good-src"), Src("bad-src")]

    picked = collector.sample_fairly(
        Fetch(), 80, source_weights=src_w, scheme_weights=scheme_w)
    from collections import Counter
    origins = Counter("vless" if l.scheme == "vless" else "ss" for l in picked)
    assert len(picked) == 80
    assert origins["vless"] > origins["ss"]
    assert sum(1 for l in picked if "v" in l.server) > sum(1 for l in picked if "s" in l.server)


def test_collector_updates_include_source_and_scheme(tmp_path, monkeypatch):
    monkeypatch.setattr(collector, "precheck_reachability",
                        lambda links, **kw: asyncio.sleep(0, result={}))
    raw = "vless://u@1.2.3.4:443?security=tls&sni=a.com#src"
    link = parse_link(raw)

    class Src:
        name = "feed-one"
        url = "https://example.com/a.txt"
        links = 1
        error = ""

    class Fetch:
        def __init__(self):
            self.text = raw
            self.texts = [raw]
            self.sources = [Src()]
            self.ok_sources = [Src()]

    async def fake_fetch(sources, **kw):
        return Fetch()

    async def fake_test_many(links, **kw):
        return [Result(link, True, 12.0, country="DE", colo="FRA", region="europe")]

    monkeypatch.setattr(collector.subscription, "fetch_all", fake_fetch)
    monkeypatch.setattr(collector, "test_many", fake_test_many)
    monkeypatch.setattr(collector, "_publish_xray", lambda *a, **k: True)
    monkeypatch.setattr(collector.config_builder, "build", lambda *a, **k: {"outbounds": []})
    monkeypatch.setattr(collector.config_builder, "validate", lambda *a, **k: (True, ""))
    monkeypatch.setattr(collector.config_builder, "write_atomic", lambda *a, **k: None)
    monkeypatch.setattr(collector.os, "replace", lambda *a, **k: None)
    result = asyncio.run(collector.run_cycle(
        sources=[{"name": "feed-one", "url": "https://example.com/a.txt"}],
        binary="sing-box", config_path=str(tmp_path / "sb.json"),
        test_url="https://x/204", xray_binary="xray",
        xray_config_path=str(tmp_path / "xr.json"), xray_socks_port=1081,
        max_test=10))
    updates = {u["tag"]: u for u in result.server_updates}
    assert updates[link.tag]["source"] == "feed-one"
    assert updates[link.tag]["scheme"] == "vless"
    assert updates[link.tag]["transport"] == "tcp"


def test_local_probe_good_tier_confirmation(monkeypatch):
    calls = {"speed": 0}

    def fake_fetch(proxy_host, proxy_port, url, timeout_s, max_bytes=0, max_time_s=None):
        if url.endswith("generate_204"):
            return {"status": 204, "error": "", "body": b"", "bytes": 0,
                    "elapsed_s": 0.01, "partial": False, "capped": False}
        if "trace" in url:
            return {"status": 200, "error": "", "body": b"loc=DE\ncolo=FRA\n", "bytes": 20,
                    "elapsed_s": 0.01, "partial": False, "capped": False}
        if "google.com" in url:
            return {"status": 204, "error": "", "body": b"", "bytes": 0,
                    "elapsed_s": 0.01, "partial": False, "capped": False}
        if "generativelanguage" in url:
            return {"status": 400, "error": "", "body": b"", "bytes": 0,
                    "elapsed_s": 0.01, "partial": False, "capped": False}
        if "gemini.google.com" in url:
            return {"status": 200, "error": "", "body": b"", "bytes": 0,
                    "elapsed_s": 0.01, "partial": False, "capped": False}
        # speed URL: first call is the normal adaptive sample, second is the
        # 256 KiB good-tier confirmation.
        calls["speed"] += 1
        if calls["speed"] == 1:
            return {"status": 200, "error": "", "body": b"", "bytes": 400000,
                    "elapsed_s": 0.5, "partial": False, "capped": True}
        return {"status": 200, "error": "", "body": b"", "bytes": 262144,
                "elapsed_s": 0.25, "partial": False, "capped": True}

    monkeypatch.setattr(local_probe, "proxy_fetch", fake_fetch)
    cand = {
        "tag": "t-good", "server": "1.2.3.4", "port": 443, "scheme": "vless",
        "profile": {"type": "vless"},
    }
    res = local_probe._run_checks_on_port(
        cand, 8080, test_url="https://www.gstatic.com/generate_204",
        timeout_s=2.0, speed_url="https://speed.test/__down",
        speed_bytes=1_000_000, speed_timeout_s=5.0,
        speed_sample_s=2.0, min_speed_mbps=0.2, fast_mbps=2.0,
        stability_attempts=3, stability_interval_s=0.0,
        google_url="https://google.com/generate_204",
        gemini_api_url="https://generativelanguage.test/x",
        gemini_web_url="https://gemini.google.com/app",
        trace_url="https://speed.test/cdn-cgi/trace",
        gemini_check="off",
    )
    assert res["connected"] is True
    assert res["stable"] is True
    assert res["good"] is True
    assert res["good_cycle2_ok"] is True
    assert res["good_sample_bytes"] == 262144
    assert res["good_speed_mbps"] > 1.0
    assert calls["speed"] == 2

    # A short confirmation sample cannot produce the good tier.
    calls["speed"] = 1

    def short_confirm(proxy_host, proxy_port, url, timeout_s, max_bytes=0, max_time_s=None):
        r = fake_fetch(proxy_host, proxy_port, url, timeout_s, max_bytes, max_time_s)
        if "speed.test" in url and "trace" not in url:
            # first call returns bytes; make the second (confirmation) short
            if calls["speed"] >= 2:
                r = dict(r, bytes=65536, elapsed_s=0.5)
        return r

    # reset speed counter for a clean run and use a dedicated counter
    calls["speed"] = 0

    def short_confirm2(proxy_host, proxy_port, url, timeout_s, max_bytes=0, max_time_s=None):
        if url.endswith("generate_204"):
            return {"status": 204, "error": "", "body": b"", "bytes": 0,
                    "elapsed_s": 0.01, "partial": False, "capped": False}
        if "trace" in url:
            return {"status": 200, "error": "", "body": b"loc=DE\n", "bytes": 10,
                    "elapsed_s": 0.01, "partial": False, "capped": False}
        if "google.com" in url:
            return {"status": 204, "error": "", "body": b"", "bytes": 0,
                    "elapsed_s": 0.01, "partial": False, "capped": False}
        if "generativelanguage" in url:
            return {"status": 400, "error": "", "body": b"", "bytes": 0,
                    "elapsed_s": 0.01, "partial": False, "capped": False}
        calls["speed"] += 1
        if calls["speed"] == 1:
            return {"status": 200, "error": "", "body": b"", "bytes": 400000,
                    "elapsed_s": 0.5, "partial": False, "capped": True}
        return {"status": 200, "error": "", "body": b"", "bytes": 65536,
                "elapsed_s": 0.5, "partial": False, "capped": False}

    monkeypatch.setattr(local_probe, "proxy_fetch", short_confirm2)
    res2 = local_probe._run_checks_on_port(
        cand, 8080, test_url="https://www.gstatic.com/generate_204",
        timeout_s=2.0, speed_url="https://speed.test/__down",
        speed_bytes=1_000_000, speed_timeout_s=5.0,
        speed_sample_s=2.0, min_speed_mbps=0.2, fast_mbps=2.0,
        stability_attempts=3, stability_interval_s=0.0,
        google_url="https://google.com/generate_204",
        gemini_api_url="https://generativelanguage.test/x",
        gemini_web_url="https://gemini.google.com/app",
        trace_url="https://speed.test/cdn-cgi/trace",
        gemini_check="off",
    )
    assert res2["connected"] is True
    assert res2["good"] is False and res2["good_cycle2_ok"] is False


def test_local_cf_scan_and_expand_variants(monkeypatch):
    monkeypatch.setattr(local_probe, "sample_cf_ips", lambda count: ["104.16.0.1", "104.16.0.2"])

    def fake_probe(ip, timeout_s=2.0):
        if ip == "104.16.0.2":
            return None
        return {"ip": ip, "colo": "FRA", "latency_ms": 80.0}

    monkeypatch.setattr(local_probe, "_local_cf_probe", fake_probe)
    alive = local_probe.scan_local_clean_ips(count=2, concurrency=2, timeout_s=1.0)
    assert [x["ip"] for x in alive] == ["104.16.0.1"]

    raw = ("vless://u@104.16.0.5:443?security=tls&sni=w.demo.workers.dev"
           "&type=ws&host=w.demo.workers.dev&path=%2Fws#w")
    cand = {
        "tag": parse_link(raw).tag, "scheme": "vless", "server": "104.16.0.5",
        "port": 443, "raw": raw, "cf_fronted": True, "cf_variant": False,
        "profile": {"type": "vless", "tag": "p", "server": "104.16.0.5",
                    "server_port": 443, "uuid": "u"},
    }
    expanded = local_probe.expand_local_clean_variants([cand], alive, max_variants=1)
    assert len(expanded) == 2
    variant = expanded[1]
    assert variant["cf_variant"] is True and variant["clean_ip"] == "104.16.0.1"
    assert variant["server"] == "104.16.0.1"
    assert variant["profile"]["server"] == "104.16.0.1"
    assert variant["tag"] == local_probe.cf_variant_tag(cand["tag"], "104.16.0.1", "vless")
    assert "104.16.0.1:443" in variant["raw"]
    # existing variant is never re-expanded
    again = local_probe.expand_local_clean_variants([variant], alive, max_variants=2)
    assert len(again) == 1


def test_local_probe_good_goal_and_summary():
    assert local_gui.result_matches_goal(
        {"connected": True, "speed_ok": True, "good": True, "good_cycle2_ok": True},
        "good") is True
    assert local_gui.result_matches_goal(
        {"connected": True, "speed_ok": True, "good": True, "good_cycle2_ok": False},
        "good") is False
    summary = local_probe.summarize([
        {"ok": True, "connected": True, "good": True, "stable": True},
        {"ok": True, "connected": True},
    ])
    assert summary["good"] == 1 and summary["stable"] == 1


def test_legacy_ping_only_local_record_is_retested_not_dead(tmp_path):
    # Direct controller test using a minimal environment (PanelController is
    # exercised throughout test_panel; here we only check classification).
    path = tmp_path / "status.json"
    store = Store(str(path))
    store.record_local_results("Legion", [
        {"tag": "ping-only", "ok": True, "connected": False, "speed_ok": False},
        {"tag": "really-dead", "ok": False},
    ], network="wifi")
    # Age the ping-only entry so it becomes due for revalidation.
    profile = "Legion::wifi"
    store._state["local_clients"][profile]["results"]["ping-only"]["tested_epoch"] = 0
    store._state["local_clients"][profile]["results"]["really-dead"]["tested_epoch"] = 0
    entry = store._state["local_clients"][profile]["results"]["ping-only"]

    # Replicate panel classification rules.
    now = time.time()
    dead, due, cached = set(), set(), set()
    for tag, e in store._state["local_clients"][profile]["results"].items():
        recent = now - float(e.get("tested_epoch") or 0) < 180 * 60
        if e.get("connected"):
            (cached if recent else due).add(tag)
        elif e.get("ok"):
            (cached if recent and float(e.get("tested_epoch") or 0) > 0 else due).add(tag)
        else:
            dead.add(tag)
    assert due == {"ping-only"} and dead == {"really-dead"}
    assert entry["ok"] is True


def test_sample_cf_ips_uses_random_module_and_returns_distinct_ipv4():
    import ipaddress
    ips = local_probe.sample_cf_ips(12)
    assert len(ips) == 12 and len(set(ips)) == 12
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        assert addr.version == 4
