"""Management panel: auth, API, config editing, blacklist and HTML."""
import base64
import json

import httpx
import pytest

from proxgate import __main__ as main
from proxgate import panel
from proxgate.collector import CycleResult
from proxgate.store import Store


class FakeCore:
    def __init__(self, path):
        self.binary = "fake-core"
        self.config_path = str(path)
        self.proc = None

    def running(self):
        return True


@pytest.fixture
def panel_env(tmp_path):
    config_path = tmp_path / "sources.yaml"
    main.write_config(config_path, {
        "sources": [{"name": "s1", "url": "https://example.com/sub.txt"}],
        "config_path": str(tmp_path / "singbox.json"),
        "xray_config_path": str(tmp_path / "xray.json"),
        "max_test": 50,
        "max_proxies": 5,
        "concurrency": 4,
        "timeout_s": 3.0,
        "refresh_minutes": 10,
    })
    store = Store(str(tmp_path / "status.json"))
    result = CycleResult(
        sources_ok=1, sources_failed=0, links=10, tested=5, working=2,
        written=True, xray_written=True,
        source_reports=[{"name": "s1", "url": "https://example.com/sub.txt",
                         "ok": True, "links": 10, "error": ""}],
        singbox_meta=[{"tag": "ss-1", "scheme": "ss", "server": "1.1.1.1",
                       "port": 8388, "transport": "tcp", "tls": False, "latency_ms": 120,
                       "country": "DE", "region": "europe"}],
        xray_meta=[{"tag": "vless-2", "scheme": "vless", "server": "2.2.2.2",
                    "port": 443, "transport": "xhttp", "tls": True, "latency_ms": 80}],
        cf_ips=[{"ip": "104.19.192.190", "port": 443, "colo": "ORD", "latency_ms": 150.0}],
        harvest=[
            {"tag": "ss-1", "raw": "ss://YWVzLTI1Ni1nY206cGFzcw==@5.6.7.8:8388#local"},
            {"tag": "vless-2", "raw": "vless://u@1.2.3.4:443?security=tls&sni=a.com&type=ws#extra"},
        ],
        pool_raw={"ss-1": "ss://YWVzLTI1Ni1nY206cGFzcw==@5.6.7.8:8388#local"},
    )
    store.record_cycle(result, started_at="2026-12-17T00:00:00+00:00",
                       duration_s=2.5, swap_ok=True, xray_swap_ok=True)
    refreshed = []
    controller = panel.PanelController(
        config_path=str(config_path),
        store=store,
        singbox=FakeCore(tmp_path / "singbox.json"),
        xray=FakeCore(tmp_path / "xray.json"),
        loop=None,
        started_at=__import__("time").time() - 10,
        refresh_cb=lambda: refreshed.append(True),
        restart_cb=None,
        read_config=main.read_config,
        write_config=main.write_config,
        validate_config=main.validate_config,
        health_hint_cb=lambda _s: None,
        initial_settings=main.read_config(str(config_path)),
        probe_token="tok-test-123",
        public_url="https://example.test/proxgate",
    )
    controller.refreshed = refreshed
    server = panel.start_panel(controller, host="127.0.0.1", port=0,
                               username="admin", password="s3cret",
                               probe_token="tok-test-123")
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        yield controller, base, config_path, store, refreshed
    finally:
        server.shutdown()
        server.server_close()


def _auth(user="admin", password="s3cret"):
    token = base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
    return {"Authorization": "Basic " + token}


def test_panel_requires_auth(panel_env):
    _, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        assert client.get("/api/status").status_code == 401
        assert client.get("/api/status", headers=_auth(password="wrong")).status_code == 401
        assert client.get("/api/status", headers=_auth(user="bob")).status_code == 401
        assert client.get("/", headers=_auth()).status_code == 200
        res = client.get("/api/status", headers=_auth())
        assert res.status_code == 200


def test_panel_html_is_served_with_security_headers(panel_env):
    _, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        res = client.get("/", headers=_auth())
    assert res.status_code == 200
    assert "پنل مدیریت Proxy Gateway" in res.text
    assert "X-Frame-Options" in res.headers
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    for needle in ("textOverlay", "openTextModal", "btnTextCopyAll",
                   "local/export-items", "همهٔ کانفیگ‌های موفق تست‌شده"):
        assert needle in res.text, needle


def test_status_exposes_pool_sources_and_cores(panel_env):
    _, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        data = client.get("/api/status", headers=_auth()).json()
    assert data["ok"] is True
    assert data["pool"]["singbox"][0]["tag"] == "ss-1"
    assert data["pool"]["xray"][0]["tag"] == "vless-2"
    assert data["cores"]["singbox"]["running"] is True
    assert data["sources"][0]["name"] == "s1"
    assert data["sources"][0]["ok"] is True
    assert data["last_cycle"]["working"] == 2
    assert data["blacklist"] == []
    assert data["cf_ips"][0]["ip"] == "104.19.192.190"
    assert data["pool"]["singbox"][0]["country"] == "DE"
    assert data["pool"]["singbox"][0]["region"] == "europe"
    assert data["region_summary"]["europe"] == 1
    assert "server_memory" in data and "dead" in data["server_memory"]


def test_post_requires_custom_header(panel_env):
    _, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        res = client.post("/api/refresh", headers=_auth())
    assert res.status_code == 403


def test_refresh_calls_callback(panel_env):
    _, base, _, _, refreshed = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        res = client.post("/api/refresh", headers=headers)
    assert res.status_code == 200
    assert res.json()["ok"] is True
    assert refreshed == [True]


def test_config_get_and_save_validates_and_writes(panel_env):
    _, base, config_path, _, _ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        conf = client.get("/api/config", headers=_auth()).json()["config"]
        assert conf["max_test"] == 50
        conf["max_test"] = 77
        conf["sources"].append({"name": "s2", "url": "https://example.com/b.txt"})
        res = client.post("/api/config", headers=headers, content=json.dumps(conf))
        assert res.status_code == 200
        saved = res.json()["config"]
        assert saved["max_test"] == 77
        assert len(saved["sources"]) == 2
        assert main.read_config(str(config_path))["max_test"] == 77

        bad = dict(conf, sources=[])
        res_bad = client.post("/api/config", headers=headers, content=json.dumps(bad))
        assert res_bad.status_code == 400
        assert "error" in res_bad.json()


def test_blacklist_and_unblacklist_roundtrip(panel_env):
    _, base, _, store, _ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        res = client.post("/api/blacklist", headers=headers,
                          content=json.dumps({"tag": "ss-1", "label": "ss 1.1.1.1"}))
        assert res.status_code == 200
        assert store.blacklist_tags() == {"ss-1"}
        st = client.get("/api/status", headers=_auth()).json()
        assert "ss-1" in st["blacklist_tags"]
        res = client.post("/api/unblacklist", headers=headers,
                          content=json.dumps({"tag": "ss-1"}))
        assert res.status_code == 200
        assert store.blacklist_tags() == set()
        res_missing = client.post("/api/blacklist", headers=headers, content="{}")
        assert res_missing.status_code == 400


def test_logs_endpoint_returns_ring_lines(panel_env):
    _, base, *_ = panel_env
    import logging
    logging.getLogger("proxgate.test").info("hello-panel-log")
    with httpx.Client(base_url=base) as client:
        res = client.get("/api/logs?lines=50", headers=_auth())
    assert res.status_code == 200
    assert res.json()["ok"] is True


def test_local_candidates_results_and_export(panel_env):
    _, base, *_ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        res = client.get("/api/local/candidates?limit=10", headers=_auth())
        assert res.status_code == 200
        data = res.json()
        assert data["ok"] is True
        tags = [c["tag"] for c in data["candidates"]]
        assert tags[0] == "ss-1"                     # server pool first
        assert "vless-2" in tags
        ss_cand = next(c for c in data["candidates"] if c["tag"] == "ss-1")
        assert ss_cand["in_server_pool"] is True
        assert isinstance(ss_cand["profile"], dict)
        assert ss_cand["profile"]["type"] == "shadowsocks"
        assert isinstance(ss_cand.get("xray_profile"), dict)
        assert ss_cand["xray_profile"]["protocol"] == "shadowsocks"

        report = {
            "client": "test-laptop",
            "results": [
                {"tag": "ss-1", "ok": True, "latency_ms": 55.0, "speed_mbps": 2.5,
                 "speed_bytes": 1000000, "speed_ok": True, "connected": True, "fast": True,
                 "stable": True, "stability_attempts": 3, "stability_success": 3,
                 "stability_ratio": 1.0, "stability_jitter_ms": 12.5,
                 "stability_latencies_ms": [50.0, 55.0, 62.5], "stability_errors": [],
                 "google_ok": True, "gemini_ok": False, "country": "US",
                 "server": "5.6.7.8", "port": 8388, "scheme": "ss"},
                {"tag": "vless-2", "ok": False, "latency_ms": None, "error": "timeout",
                 "connected": False, "fast": False, "google_ok": None, "gemini_ok": None,
                 "server": "1.2.3.4", "port": 443, "scheme": "vless"},
            ],
        }
        res = client.post("/api/local/results", headers=headers, content=json.dumps(report))
        assert res.status_code == 200
        assert res.json()["ok"] is True and res.json()["last_run"]["ok"] == 1

        view = client.get("/api/local/results", headers=_auth()).json()
        assert view["summary"] == {"tested": 2, "ok": 1, "failed": 1,
                                   "connected": 1, "fast": 1, "stable": 1,
                                   "good": 0,
                                   "google": 1, "gemini": 0,
                                   "success": 1,
                                   "clean_ip": 0, "sni_blocked": 0, "sni_ok": 0,
                                   "cf_variant": 0,
                                   "regions": {"north-america": 1},
                                   "countries": {"US": 1}}
        assert view["results"][0]["tag"] == "ss-1"   # working first
        assert view["results"][0]["ok"] is True
        assert view["results"][0]["speed_mbps"] == 2.5
        assert view["results"][0]["connected"] is True
        assert view["results"][0]["stable"] is True
        assert view["results"][0]["stability_ratio"] == 1.0
        assert view["results"][0]["gemini_ok"] is False

        plain = client.get("/api/local/export?format=plain", headers=_auth()).json()
        assert plain["count"] == 1
        assert "YWVzLTI1Ni1nY206cGFzcw==" in plain["content"]
        b64 = client.get("/api/local/export?format=base64", headers=_auth()).json()
        import base64 as _b64
        assert _b64.b64decode(b64["content"]).decode() == plain["content"]

        google = client.get("/api/local/export?format=plain&category=google", headers=_auth()).json()
        assert google["count"] == 1
        gemini = client.get("/api/local/export?format=plain&category=gemini", headers=_auth()).json()
        assert gemini["count"] == 0
        fast = client.get("/api/local/export?format=plain&category=fast", headers=_auth()).json()
        assert fast["count"] == 1
        stable = client.get("/api/local/export?format=plain&category=stable", headers=_auth()).json()
        assert stable["count"] == 1
        stable_items = client.get("/api/local/export-items?category=stable", headers=_auth()).json()
        assert stable_items["count"] == 1 and stable_items["items"][0]["stable"] is True

        bad = client.get("/api/local/export?format=xml", headers=_auth())
        assert bad.status_code == 400
        bad_cat = client.get("/api/local/export?format=plain&category=nope", headers=_auth())
        assert bad_cat.status_code == 400

        items = client.get("/api/local/export-items?category=success", headers=_auth())
        assert items.status_code == 200
        data_items = items.json()
        assert data_items["ok"] is True and data_items["count"] == 1
        assert data_items["category"] == "success"
        item = data_items["items"][0]
        assert item["tag"] == "ss-1"
        assert "YWVzLTI1Ni1nY206cGFzcw==" in item["raw"]
        assert item["scheme"] == "ss" and item["server"] == "5.6.7.8"
        assert item["speed_mbps"] == 2.5 and item["connected"] is True
        prev_alias = client.get("/api/local/export-items?category=previous", headers=_auth()).json()
        assert prev_alias["count"] == 1 and prev_alias["category"] == "success"
        bad_items = client.get("/api/local/export-items?category=nope", headers=_auth())
        assert bad_items.status_code == 400

        agent = client.get("/api/local/agent", headers=_auth())
        assert agent.status_code == 200
        assert "def main" in agent.text
        assert "attachment" in agent.headers["Content-Disposition"]

        bad_bin = client.get("/api/local/binary?core=sing-box&os=plan9&arch=amd64", headers=_auth())
        assert bad_bin.status_code == 400
        bad_core = client.get("/api/local/binary?core=curl&os=linux&arch=amd64", headers=_auth())
        assert bad_core.status_code == 400


def test_local_candidates_generate_clean_ip_variants_and_sni_outputs(panel_env):
    controller, base, _config_path, store, _ = panel_env
    cf_raw = ("vless://uuid-1@104.16.0.5:443?security=tls&sni=w.demo.workers.dev"
              "&type=ws&host=w.demo.workers.dev&path=%2Fws#worker")
    cf_tag = "vless-worker-base"
    store.save_candidates([{"tag": cf_tag, "raw": cf_raw}])
    store.set_cf_ips([
        {"ip": "104.19.192.190", "colo": "ORD", "latency_ms": 120.0},
        {"ip": "104.20.1.2", "colo": "PIT", "latency_ms": 140.0},
    ])
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        data = client.get("/api/local/candidates?limit=50&force=1", headers=_auth()).json()
        assert data["cf_ips"][0]["ip"] == "104.19.192.190"
        assert data["clean_ip_variants"] >= 2
        variants = [c for c in data["candidates"] if c.get("cf_variant")]
        base_cand = next(c for c in data["candidates"] if c["tag"] == cf_tag)
        assert base_cand["cf_fronted"] is True
        assert base_cand["sni"] == "w.demo.workers.dev"
        assert variants and variants[0]["server"] == "104.19.192.190"
        assert variants[0]["clean_ip"] == "104.19.192.190"
        assert variants[0]["variant_of"] == cf_tag
        assert "w.demo.workers.dev" in variants[0]["raw"]
        assert "104.19.192.190" in variants[0]["raw"]
        variant_tag = variants[0]["tag"]

        report = {
            "client": "sni-laptop", "network": "wifi",
            "results": [
                {"tag": cf_tag, "ok": False, "connected": False, "server": "104.16.0.5",
                 "port": 443, "scheme": "vless", "cf_fronted": True, "cf_variant": False,
                 "sni": "w.demo.workers.dev", "host": "w.demo.workers.dev",
                 "sni_ok": False, "sni_blocked": True, "sni_status": "blocked",
                 "sni_error": "connection reset"},
                {"tag": variant_tag, "ok": True, "connected": True, "fast": True,
                 "speed_mbps": 5.0, "server": "104.19.192.190", "port": 443,
                 "scheme": "vless", "cf_fronted": True, "cf_variant": True,
                 "variant_of": cf_tag, "clean_ip": "104.19.192.190",
                 "sni": "w.demo.workers.dev", "sni_ok": True, "sni_blocked": False,
                 "sni_status": "ok"},
            ],
        }
        res = client.post("/api/local/results", headers=headers, content=json.dumps(report))
        assert res.status_code == 200
        view = client.get("/api/local/results?client=sni-laptop&network=wifi",
                          headers=_auth()).json()
        assert view["summary"]["clean_ip"] == 1
        assert view["summary"]["sni_blocked"] == 1
        assert view["summary"]["cf_variant"] == 1
        by_tag = {r["tag"]: r for r in view["results"]}
        assert by_tag[cf_tag]["sni_blocked"] is True
        assert by_tag[variant_tag]["clean_ip"] == "104.19.192.190"

        clean = client.get("/api/local/export?format=plain&category=clean_ip",
                           headers=_auth()).json()
        assert clean["count"] == 1
        assert "104.19.192.190" in clean["content"]
        assert "w.demo.workers.dev" in clean["content"]


def test_local_results_post_requires_auth_and_header(panel_env):
    _, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        assert client.post("/api/local/results", content="{}").status_code == 401
        res = client.post("/api/local/results", headers=_auth(), content="{}")
        assert res.status_code == 403


def test_local_candidates_prefer_current_harvest_over_stale_server_memory(panel_env):
    controller, base, _config_path, store, _ = panel_env
    stale_raw = "vless://u@9.9.9.9:443?security=tls&sni=old.example#old"
    result = CycleResult(
        sources_ok=1, tested=1, working=1, written=False, xray_written=False,
        server_updates=[{
            "tag": "stale-old", "status": "ok", "latency_ms": 12.0,
            "epoch": 1.0, "tested_at": "t0", "raw": stale_raw,
            "country": "US", "colo": "IAD", "region": "north-america",
        }],
    )
    store.record_cycle(result, started_at="t0", duration_s=1.0,
                       swap_ok=None, xray_swap_ok=None)
    data = controller.local_candidates(limit=50, force=True)
    tags = [c["tag"] for c in data["candidates"]]
    assert "stale-old" not in tags
    assert "vless-2" in tags                    # current harvest candidate
    assert data["total"] >= 2


def test_local_candidates_and_retest_skip_server_dead(panel_env):
    controller, base, _, store, _ = panel_env
    raw_ss = "ss://YWVzLTI1Ni1nY206cGFzcw==@5.6.7.8:8388#local"
    raw_vless = "vless://u@1.2.3.4:443?security=tls&sni=a.com&type=ws#extra"
    store.record_cycle(CycleResult(
        sources_ok=1, written=False, xray_written=False,
        server_updates=[{"tag": "ss-1", "status": "dead", "epoch": 1.0,
                         "error": "tcp precheck: timeout"}],
    ), started_at="t0", duration_s=1, swap_ok=None)
    data = controller.local_candidates(limit=50, force=True)
    tags = [c["tag"] for c in data["candidates"]]
    assert "ss-1" not in tags and "vless-2" in tags
    assert data["skipped_server_dead"] == 1 and data["total"] == 1

    controller.local_record_results({
        "client": "dead-local", "network": "wifi",
        "results": [
            {"tag": "ss-1", "ok": True, "connected": True, "raw": raw_ss},
            {"tag": "vless-2", "ok": True, "connected": True, "raw": raw_vless},
        ],
    })
    retest = controller.local_retest_candidates(
        client="dead-local", network="wifi", before=9999999999, limit=10)
    assert [c["tag"] for c in retest["candidates"]] == ["vless-2"]
    assert retest["skipped_server_dead"] == 1
    assert retest["total_success"] == 2 and retest["total"] == 1

def test_server_dead_cf_base_is_hidden_but_clean_ip_variants_survive(panel_env):
    controller, base, _, store, _ = panel_env
    cf_raw = ("vless://uuid-1@104.16.0.5:443?security=tls&sni=w.demo.workers.dev"
              "&type=ws&host=w.demo.workers.dev&path=%2Fws#worker")
    cf_tag = "vless-worker-base"
    store.save_candidates([{"tag": cf_tag, "raw": cf_raw}])
    store.set_cf_ips([{"ip": "104.19.192.190", "colo": "ORD", "latency_ms": 120.0}])
    store.record_cycle(CycleResult(
        sources_ok=1, written=False, xray_written=False,
        server_updates=[{"tag": cf_tag, "status": "dead", "epoch": 1.0,
                         "error": "tcp precheck: timeout"}],
    ), started_at="t0", duration_s=1, swap_ok=None)
    data = controller.local_candidates(limit=50, force=True)
    tags = [c["tag"] for c in data["candidates"]]
    assert cf_tag not in tags
    assert data["skipped_server_dead"] == 1
    assert data["clean_ip_variants"] >= 1
    assert any(c.get("cf_variant") for c in data["candidates"])

def test_local_candidates_parse_cache_avoids_reparsing(panel_env, monkeypatch):
    controller, base, *_ = panel_env
    from proxgate import panel as panel_module
    original = panel_module.parse_link
    calls = []

    def counted(raw):
        calls.append(raw)
        return original(raw)

    monkeypatch.setattr(panel_module, "parse_link", counted)
    first = controller.local_candidates(limit=10)
    count_after_first = len(calls)
    second = controller.local_candidates(limit=10)
    assert count_after_first > 0
    assert len(calls) == count_after_first
    assert [c["tag"] for c in first["candidates"]] == [c["tag"] for c in second["candidates"]]


def test_local_candidates_use_per_client_memory_and_region_export(panel_env):
    _, base, *_ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        report = {
            "client": "mem-user",
            "results": [
                {"tag": "ss-1", "ok": True, "latency_ms": 40.0, "speed_mbps": 3.0,
                 "speed_ok": True, "connected": True, "fast": True,
                 "google_ok": True, "gemini_ok": False, "country": "de",
                 "server": "5.6.7.8", "port": 8388, "scheme": "ss"},
                {"tag": "vless-2", "ok": False, "connected": False,
                 "error": "timeout", "server": "1.2.3.4", "port": 443,
                 "scheme": "vless"},
            ],
        }
        assert client.post("/api/local/results", headers=headers, content=json.dumps(report)).status_code == 200
        # This client already tested both candidates: one cached-good, one dead.
        filtered = client.get("/api/local/candidates?limit=10&client=mem-user", headers=_auth()).json()
        assert filtered["total"] == 0
        assert filtered["skipped_client_dead"] == 1
        assert filtered["skipped_client_cached"] == 1
        # Another user still gets them.
        other = client.get("/api/local/candidates?limit=10&client=other-user", headers=_auth()).json()
        assert other["total"] == 2
        # Explicit force retests the selection.
        forced = client.get("/api/local/candidates?limit=10&client=mem-user&force=1", headers=_auth()).json()
        assert forced["total"] == 2

        view = client.get("/api/local/results?client=mem-user", headers=_auth()).json()
        assert view["summary"]["regions"] == {"europe": 1}
        assert view["summary"]["countries"] == {"DE": 1}
        result_entry = next(r for r in view["results"] if r["tag"] == "ss-1")
        assert result_entry["region"] == "europe" and result_entry["country"] == "DE"

        euro = client.get("/api/local/export?format=plain&category=connected&region=europe&client=mem-user",
                          headers=_auth()).json()
        assert euro["count"] == 1
        asia = client.get("/api/local/export?format=plain&category=connected&region=asia&client=mem-user",
                          headers=_auth()).json()
        assert asia["count"] == 0
        by_country = client.get("/api/local/export?format=base64&category=connected&country=DE&client=mem-user",
                                headers=_auth()).json()
        assert by_country["count"] == 1
        bad_region = client.get("/api/local/export?category=connected&region=mars", headers=_auth())
        assert bad_region.status_code == 400


def test_probe_token_allows_only_local_endpoints(panel_env):
    _, base, *_ = panel_env
    token_headers = {"X-Probe-Token": "tok-test-123"}
    with httpx.Client(base_url=base) as client:
        # admin-only endpoints stay closed to the probe token
        assert client.get("/api/status", headers=token_headers).status_code == 401
        assert client.get("/api/config", headers=token_headers).status_code == 401
        assert client.get("/api/local/candidates?limit=5", headers=token_headers).status_code == 200
        assert client.get("/api/local/results", headers=token_headers).status_code == 200
        assert client.get("/api/local/export?format=plain&category=connected",
                          headers=token_headers).status_code == 200
        assert client.get("/api/local/candidates?limit=5",
                          headers={"X-Probe-Token": "wrong"}).status_code == 401
        assert client.post("/api/local/results", headers=token_headers, content="{}").status_code == 403
        res = client.post(
            "/api/local/results",
            headers={**token_headers, "X-Requested-With": "proxgate-panel"},
            content=json.dumps({"client": "tok-client", "results": [
                {"tag": "ss-1", "ok": True, "connected": True, "speed_mbps": 1.5}]}),
        )
        assert res.status_code == 200
        assert res.json()["client"] == "tok-client"
        # admin Basic auth still works on local endpoints too
        assert client.get("/api/local/results", headers=_auth()).status_code == 200


def test_public_local_client_page_and_gui_download(panel_env):
    import os
    controller, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        page = client.get("/local-client/")
        assert page.status_code == 200
        assert "ProxGateLocal.exe" in page.text
        assert "ProxGateLocal-Setup.exe" in page.text
        assert "ProxGateLocal-Portable.zip" in page.text
        assert "/local-client/local_probe.py" in page.text
        agent = client.get("/local-client/local_probe.py")
        assert agent.status_code == 200 and "def main" in agent.text
        assert client.get("/local-client/ProxGateLocal.exe").status_code == 404
        assert client.get("/local-client/ProxGateLocal-Setup.exe").status_code == 404
        assert client.get("/local-client/ProxGateLocal-Portable.zip").status_code == 404
        assert client.get("/api/local/gui", headers=_auth()).status_code == 404
        bin_dir = os.path.join(os.path.dirname(controller.store.path), "bin")
        os.makedirs(bin_dir, exist_ok=True)
        fake = os.path.join(bin_dir, "ProxGateLocal.exe")
        with open(fake, "wb") as handle:
            handle.write(b"MZ" + b"\0" * (1024 * 1024 + 10))
        setup = os.path.join(bin_dir, "ProxGateLocal-Setup.exe")
        with open(setup, "wb") as handle:
            handle.write(b"MZ" + b"\0" * (1024 * 1024 + 20))
        portable = os.path.join(bin_dir, "ProxGateLocal-Portable.zip")
        with open(portable, "wb") as handle:
            handle.write(b"PK" + b"\0" * (512 * 1024 + 10))
        res = client.get("/local-client/ProxGateLocal.exe")
        assert res.status_code == 200
        assert "ProxGateLocal.exe" in res.headers.get("Content-Disposition", "")
        res_setup = client.get("/local-client/ProxGateLocal-Setup.exe")
        assert res_setup.status_code == 200
        assert "ProxGateLocal-Setup.exe" in res_setup.headers.get("Content-Disposition", "")
        res_zip = client.get("/local-client/ProxGateLocal-Portable.zip")
        assert res_zip.status_code == 200
        assert res_zip.headers["Content-Type"] == "application/zip"
        assert client.get("/local-client/not-allowed.exe").status_code == 404
        assert client.get("/api/local/setup", headers=_auth()).status_code == 200
        assert client.get("/api/local/portable", headers=_auth()).status_code == 200
        assert client.get("/api/local/setup", headers={"X-Probe-Token": "tok-test-123"}).status_code == 200
        gui = client.get("/api/local/gui", headers=_auth())
        assert gui.status_code == 200 and len(gui.content) > 1024 * 1024
        gui_token = client.get("/api/local/gui", headers={"X-Probe-Token": "tok-test-123"})
        assert gui_token.status_code == 200
        assert "X-Forwarded-Prefix" not in res.headers



def test_public_local_client_page_lists_android_apk_and_serves_it(panel_env):
    import os
    controller, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        page = client.get("/local-client/")
        assert page.status_code == 200
        assert "ProxGateAndroid.apk" in page.text
        assert "/local-client/ProxGateAndroid.apk" in page.text
        assert client.get("/local-client/ProxGateAndroid.apk").status_code == 404
        bin_dir = os.path.join(os.path.dirname(controller.store.path), "bin")
        os.makedirs(bin_dir, exist_ok=True)
        apk = os.path.join(bin_dir, "ProxGateAndroid.apk")
        with open(apk, "wb") as handle:
            handle.write(b"PK" + b"\0" * (512 * 1024 + 1))
        res = client.get("/local-client/ProxGateAndroid.apk")
        assert res.status_code == 200
        assert res.headers["Content-Type"] == "application/vnd.android.package-archive"
        assert "ProxGateAndroid.apk" in res.headers.get("Content-Disposition", "")
        assert len(res.content) > 512 * 1024
        # the card becomes visible once the asset exists
        page2 = client.get("/local-client/")
        assert "ProxGateAndroid.apk" in page2.text
        assert "__ANDROID_CLASS__" not in page2.text


def test_local_link_endpoint_returns_single_raw_config(panel_env):
    _, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        link = client.get("/api/local/link?tag=ss-1", headers=_auth())
        assert link.status_code == 200
        data = link.json()
        assert data["ok"] is True and data["tag"] == "ss-1"
        assert data["raw"] == "ss://YWVzLTI1Ni1nY206cGFzcw==@5.6.7.8:8388#local"
        assert data["scheme"] == "ss"
        token_link = client.get("/api/local/link?tag=vless-2",
                                headers={"X-Probe-Token": "tok-test-123"})
        assert token_link.status_code == 200
        assert token_link.json()["raw"].startswith("vless://u@1.2.3.4:443")
        assert client.get("/api/local/link?tag=ss-1").status_code == 401
        assert client.get("/api/local/link", headers=_auth()).status_code == 400
        assert client.get("/api/local/link?tag=does-not-exist", headers=_auth()).status_code == 404

def test_local_results_are_separated_per_client(panel_env):
    _, base, *_ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "client-A", "results": [
                {"tag": "ss-1", "ok": True, "connected": True, "fast": False,
                 "speed_mbps": 1.2, "google_ok": True, "gemini_ok": False}]}))
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "client-B", "results": [
                {"tag": "vless-2", "ok": True, "connected": True, "fast": True,
                 "speed_mbps": 5.0, "google_ok": True, "gemini_ok": True}]}))
        view_a = client.get("/api/local/results?client=client-A", headers=_auth()).json()
        assert view_a["client"] == "client-A"
        assert [r["tag"] for r in view_a["results"]] == ["ss-1"]
        assert {c["client"] for c in view_a["clients"]} == {"client-A", "client-B"}
        view_latest = client.get("/api/local/results", headers=_auth()).json()
        assert view_latest["client"] == "client-B"
        assert view_latest["summary"]["gemini"] == 1
        exp_a = client.get("/api/local/export?format=plain&category=connected&client=client-A",
                           headers=_auth()).json()
        assert exp_a["count"] == 1 and "YWVzLTI1Ni1nY206cGFzcw==" in exp_a["content"]
        exp_gem = client.get("/api/local/export?format=plain&category=gemini&client=client-A",
                             headers=_auth()).json()
        assert exp_gem["count"] == 0
        exp_b_gem = client.get("/api/local/export?format=plain&category=gemini&client=client-B",
                               headers=_auth()).json()
        assert exp_b_gem["count"] == 1


def test_local_profiles_are_separated_by_network_and_server_dead_removed(panel_env, monkeypatch):
    controller, base, _, store, _ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        report_wifi = {
            "client": "laptop-a", "network": "wifi",
            "results": [{"tag": "ss-1", "ok": False, "connected": False,
                         "error": "wifi reset", "server": "5.6.7.8", "port": 8388,
                         "scheme": "ss"}],
        }
        res = client.post("/api/local/results", headers=headers,
                          content=json.dumps(report_wifi))
        assert res.status_code == 200
        assert res.json()["network"] == "wifi"
        assert res.json()["profile"] == "laptop-a::wifi"

        # Same device on Irancell is a fresh profile: ss-1 is testable again.
        wifi_cands = client.get(
            "/api/local/candidates?limit=10&client=laptop-a&network=wifi",
            headers=_auth()).json()
        assert wifi_cands["skipped_client_dead"] == 1
        assert "ss-1" not in [c["tag"] for c in wifi_cands["candidates"]]
        mci_cands = client.get(
            "/api/local/candidates?limit=10&client=laptop-a&network=mci",
            headers=_auth()).json()
        assert mci_cands["skipped_client_dead"] == 0
        assert mci_cands["profile"] == "laptop-a::mci"
        assert mci_cands["network_label"] == "همراه اول"
        assert "ss-1" in [c["tag"] for c in mci_cands["candidates"]]

        # Server-dead configs are removed from every local candidate list.
        store.record_cycle(CycleResult(
            sources_ok=1, written=False, xray_written=False,
            server_updates=[{"tag": "vless-2", "status": "dead", "epoch": 1.0,
                             "error": "server blocked"}],
        ), started_at="t", duration_s=1, swap_ok=None)
        cands = client.get(
            "/api/local/candidates?limit=10&client=laptop-a&network=irancell",
            headers=_auth()).json()
        assert "vless-2" not in [c["tag"] for c in cands["candidates"]]
        assert cands["skipped_server_dead"] == 1
        assert cands["total"] == 1

        # Report on Irancell and confirm each network profile has its own result set.
        report_mci = {
            "client": "laptop-a", "network": "mci",
            "results": [{"tag": "ss-1", "ok": True, "connected": True,
                         "fast": True, "speed_mbps": 4.0, "country": "DE",
                         "server": "5.6.7.8", "port": 8388, "scheme": "ss"}],
        }
        client.post("/api/local/results", headers=headers, content=json.dumps(report_mci))
        wifi_view = client.get("/api/local/results?profile=laptop-a%3A%3Awifi",
                               headers=_auth()).json()
        mci_view = client.get("/api/local/results?profile=laptop-a%3A%3Amci",
                              headers=_auth()).json()
        assert wifi_view["summary"]["connected"] == 0
        assert mci_view["summary"]["connected"] == 1
        assert mci_view["client"] == "laptop-a" and mci_view["network"] == "mci"
        # Exports follow the selected profile/network, not another network.
        wifi_exp = client.get(
            "/api/local/export?format=plain&category=connected&client=laptop-a&network=wifi",
            headers=_auth()).json()
        mci_exp = client.get(
            "/api/local/export?format=plain&category=connected&client=laptop-a&network=mci",
            headers=_auth()).json()
        assert wifi_exp["count"] == 0 and mci_exp["count"] == 1


def test_public_update_manifest(panel_env):
    import hashlib
    import os
    controller, base, *_ = panel_env
    bin_dir = os.path.join(os.path.dirname(controller.store.path), "bin")
    os.makedirs(bin_dir, exist_ok=True)
    exe = os.path.join(bin_dir, "ProxGateLocal.exe")
    payload = b"MZ" + b"\x01" * (300 * 1024)
    with open(exe, "wb") as handle:
        handle.write(payload)
    with open(os.path.join(bin_dir, "latest.json"), "w", encoding="utf-8") as handle:
        handle.write(json.dumps({"version": "0.9.0", "notes": "نسخه آزمایشی"}))
    with httpx.Client(base_url=base) as client:
        res = client.get("/local-client/update.json")
    assert res.status_code == 200
    data = res.json()
    assert data["ok"] is True
    assert data["version"] == "0.9.0"
    assert data["size"] == len(payload)
    assert data["sha256"] == hashlib.sha256(payload).hexdigest()
    assert data["notes"] == "نسخه آزمایشی"


def test_public_update_manifest_missing_build(panel_env):
    _, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        res = client.get("/local-client/update.json")
    assert res.status_code == 503


def test_public_local_client_page_branding_assets_and_head(panel_env):
    import os
    controller, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        page = client.get("/local-client/", headers={"X-Forwarded-Prefix": "/proxgate"})
        assert page.status_code == 200
        for token in ("__PREFIX__", "__VERSION__", "__SETUP_SIZE__", "__PORTABLE_SIZE__",
                      "__EXE_SIZE__", "__SETUP_CLASS__", "__PORTABLE_CLASS__",
                      "__EXE_CLASS__", "__ASSET_NOTE__", "__PANEL_URL__", "__PROBE_TOKEN__"):
            assert token not in page.text
        assert "https://example.test/proxgate" in page.text
        assert "tok-test-123" in page.text
        assert "کد دسترسی تست" in page.text
        assert "خودکار" in page.text
        cfg = client.get("/local-client/config.json")
        assert cfg.status_code == 200
        assert cfg.json() == {
            "ok": True, "panel_url": "https://example.test/proxgate",
            "probe_token": "tok-test-123", "version": panel._version(),
        }
        cfg_head = client.head("/local-client/config.json")
        assert cfg_head.status_code == 200
        assert "Vazirmatn" in page.text
        assert "/proxgate/local-client/logo.png" in page.text
        assert "/proxgate/local-client/favicon.ico" in page.text
        assert "به‌روزرسانی خودکار" in page.text
        assert ("v" + panel._version()) in page.text

        # HEAD returns headers (including Content-Length) without a body.
        head = client.head("/local-client/", headers={"X-Forwarded-Prefix": "/proxgate"})
        assert head.status_code == 200
        assert int(head.headers["Content-Length"]) == len(page.content)
        assert head.content == b""

        logo = client.get("/local-client/logo.png")
        assert logo.status_code == 200
        assert logo.headers["Content-Type"] == "image/png"
        assert logo.content.startswith(b"\x89PNG")
        logo_head = client.head("/local-client/logo.png")
        assert logo_head.status_code == 200
        assert int(logo_head.headers["Content-Length"]) == len(logo.content)
        assert logo_head.content == b""

        favicon = client.get("/local-client/favicon.ico")
        assert favicon.status_code == 200
        assert favicon.headers["Content-Type"] == "image/x-icon"
        assert len(favicon.content) > 1000

        font = client.get("/local-client/fonts/Vazirmatn-Variable.woff2")
        assert font.status_code == 200
        assert font.headers["Content-Type"] == "font/woff2"
        assert "immutable" in font.headers.get("Cache-Control", "")
        assert font.content[:4] == b"wOF2" and len(font.content) > 50000
        font_head = client.head("/local-client/fonts/Vazirmatn-Variable.woff2")
        assert font_head.status_code == 200
        assert int(font_head.headers["Content-Length"]) == len(font.content)
        assert font_head.content == b""

        missing = client.head("/local-client/ProxGateLocal.exe")
        assert missing.status_code == 404 and missing.content == b""

        bin_dir = os.path.join(os.path.dirname(controller.store.path), "bin")
        os.makedirs(bin_dir, exist_ok=True)
        exe = os.path.join(bin_dir, "ProxGateLocal.exe")
        with open(exe, "wb") as handle:
            handle.write(b"MZ" + b"\0" * (1024 * 1024 + 10))
        exe_head = client.head("/local-client/ProxGateLocal.exe")
        assert exe_head.status_code == 200
        assert int(exe_head.headers["Content-Length"]) == os.path.getsize(exe)
        assert exe_head.content == b""
        assert "مگابایت" in client.get("/local-client/").text

        manifest_get = client.get("/local-client/update.json")
        assert manifest_get.status_code == 200
        manifest_head = client.head("/local-client/update.json")
        assert manifest_head.status_code == 200
        assert manifest_head.content == b""
        assert int(manifest_head.headers["Content-Length"]) == len(manifest_get.content)

        icon = client.get("/favicon.ico", headers=_auth())
        assert icon.status_code == 200
        assert icon.headers["Content-Type"] == "image/x-icon"
        status_head = client.head("/api/status", headers=_auth())
        assert status_head.status_code == 200 and status_head.content == b""


def test_public_page_sanitizes_forwarded_prefix_and_security_headers(panel_env):
    _, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        res = client.get(
            "/local-client/",
            headers={"X-Forwarded-Prefix": '/x"><script>alert(1)</script>'})
        assert res.status_code == 200
        assert '"><script>' not in res.text
        assert 'href="/local-client/ProxGateLocal-Setup.exe"' in res.text
        csp = res.headers["Content-Security-Policy"]
        assert "default-src 'none'" in csp and "font-src 'self'" in csp
        assert res.headers["X-Frame-Options"] == "DENY"
        assert res.headers["Referrer-Policy"] == "no-referrer"
        assert res.headers["Permissions-Policy"].startswith("geolocation=()")
        assert res.headers["Cross-Origin-Resource-Policy"] == "same-origin"


def test_panel_auth_failure_throttle(panel_env):
    import base64 as _b64
    _, base, *_ = panel_env
    wrong = "Basic " + _b64.b64encode(b"admin:wrong").decode()
    with httpx.Client(base_url=base) as client:
        for _ in range(panel._AUTH_FAIL_LIMIT):
            assert client.get("/api/status", headers={"Authorization": wrong}).status_code == 401
        blocked = client.get("/api/status", headers={"Authorization": wrong})
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers
        assert client.get("/api/status", headers=_auth()).status_code == 429


def test_local_saved_success_list_only_filter_and_raw_not_exposed(panel_env):
    _, base, *_ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "prev-user", "network": "wifi", "results": [
                {"tag": "vless-2", "ok": True, "connected": True, "fast": True,
                 "speed_mbps": 4.5, "google_ok": True, "gemini_ok": True},
                {"tag": "ss-1", "ok": True, "connected": False, "fast": False,
                 "speed_mbps": 0.1, "google_ok": False, "gemini_ok": False},
                {"tag": "ghost-fail", "ok": False, "connected": False, "error": "timeout"},
            ]}))
        view = client.get("/api/local/results?client=prev-user&network=wifi&only=success",
                          headers=_auth()).json()
        assert view["ok"] is True and view["only"] == "success"
        assert view["filtered"] == 2
        assert sorted(r["tag"] for r in view["results"]) == ["ss-1", "vless-2"]
        assert view["summary"]["tested"] == 3 and view["summary"]["ok"] == 2
        assert all("raw" not in r for r in view["results"])
        failed = client.get("/api/local/results?client=prev-user&network=wifi&only=failed",
                            headers=_auth()).json()
        assert [r["tag"] for r in failed["results"]] == ["ghost-fail"]
        conn = client.get("/api/local/results?client=prev-user&network=wifi&only=connected",
                          headers=_auth()).json()
        assert [r["tag"] for r in conn["results"]] == ["vless-2"]
        bad = client.get("/api/local/results?client=prev-user&network=wifi&only=nope",
                         headers=_auth())
        assert bad.status_code == 400


def test_reachability_only_results_are_not_exported_as_connected_or_stable(panel_env):
    _, base, *_ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "gate-check", "network": "wifi", "results": [
                # Throttled node from the old classifier: all 204 probes passed but
                # the payload sample stalled -> stale stable flag must not export.
                {"tag": "ss-1", "ok": True, "latency_ms": 350, "speed_mbps": None,
                 "speed_bytes": 36999, "speed_ok": False, "connected": False,
                 "fast": False, "stable": True, "stability_attempts": 3,
                 "stability_success": 3, "speed_error": "incomplete sample"},
                # Even a stale/buggy client claiming connected cannot bypass a
                # failed payload sample.
                {"tag": "vless-2", "ok": True, "latency_ms": 200, "speed_mbps": 4.0,
                 "speed_bytes": 50000, "speed_ok": False, "connected": True,
                 "fast": True, "stable": True, "stability_attempts": 3,
                 "stability_success": 3},
            ]}))
        view = client.get("/api/local/results?client=gate-check&network=wifi",
                          headers=_auth()).json()
        assert view["summary"]["ok"] == 2
        assert view["summary"]["connected"] == 0 and view["summary"]["stable"] == 0
        assert view["summary"]["google"] == 0 and view["summary"]["gemini"] == 0

        # The normal healthy fixture result is still exported.
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "gate-check", "network": "wifi", "results": [
                {"tag": "ss-1", "ok": True, "latency_ms": 120, "speed_mbps": 3.5,
                 "speed_bytes": 1000000, "speed_ok": True, "connected": True,
                 "fast": True, "stable": True, "stability_attempts": 3,
                 "stability_success": 3, "speed_error": ""},
            ]}))
        connected = client.get(
            "/api/local/export-items?category=connected&client=gate-check&network=wifi",
            headers=_auth()).json()
        stable = client.get(
            "/api/local/export-items?category=stable&client=gate-check&network=wifi",
            headers=_auth()).json()
        assert [i["tag"] for i in connected["items"]] == ["ss-1"]
        assert [i["tag"] for i in stable["items"]] == ["ss-1"]
        assert connected["items"][0]["speed_ok"] is True
        assert connected["items"][0]["speed_bytes"] == 1000000

        # Legacy/old-profile rows without any connected/speed proof must not be
        # counted as connected just because their basic probe returned 2xx.
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "gate-check", "network": "wifi", "results": [
                {"tag": "ss-1", "ok": True, "latency_ms": 120, "speed_mbps": 3.5},
            ]}))
        legacy = client.get(
            "/api/local/export-items?category=connected&client=gate-check&network=wifi",
            headers=_auth()).json()
        assert legacy["count"] == 0
        legacy_view = client.get(
            "/api/local/results?client=gate-check&network=wifi",
            headers=_auth()).json()
        assert legacy_view["summary"]["ok"] >= 1
        assert legacy_view["summary"]["connected"] == 0
        assert legacy_view["summary"]["stable"] == 0


def test_local_success_raw_survives_source_change_and_retest_prunes_dead(panel_env):
    controller, base, _, store, _ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    vless_raw = "vless://u@1.2.3.4:443?security=tls&sni=a.com&type=ws#extra"
    with httpx.Client(base_url=base) as client:
        first = client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "retest-user", "network": "wifi", "results": [
                {"tag": "vless-2", "ok": True, "connected": True, "fast": True,
                 "speed_mbps": 5.0, "google_ok": True, "gemini_ok": True},
                {"tag": "ss-1", "ok": True, "connected": False, "fast": False,
                 "speed_mbps": 0.1, "google_ok": False, "gemini_ok": False},
            ]})).json()
        profile = first["profile"]
        stored = store.local_results(profile=profile)
        assert stored["vless-2"]["raw"] == vless_raw
        assert stored["ss-1"]["raw"].startswith("ss://")

        # Subscription update drops vless-2 from the gathered candidates.
        store.save_candidates([])

        # Stored raw link keeps exports/copy working after the source dropped it,
        # and preserves raw when a successful retest is recorded.
        exp = client.get("/api/local/export?format=plain&category=connected"
                         "&client=retest-user&network=wifi", headers=_auth()).json()
        assert exp["count"] == 1 and vless_raw in exp["content"]
        link = client.get("/api/local/link?tag=vless-2", headers=_auth())
        assert link.status_code == 200 and link.json()["raw"] == vless_raw
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "retest-user", "network": "wifi",
            "results": [{"tag": "vless-2", "ok": True, "connected": True,
                         "fast": True, "speed_mbps": 6.0, "google_ok": True,
                         "gemini_ok": True}]}))
        assert store.local_results(profile=profile)["vless-2"]["raw"] == vless_raw

        success = client.get("/api/local/results?client=retest-user&network=wifi&only=success",
                             headers=_auth()).json()["results"]
        before = max(float(r["tested_epoch"]) for r in success) + 0.001
        batch = client.get(
            "/api/local/retest_candidates?client=retest-user&network=wifi"
            "&before=%.3f&limit=1" % before, headers=_auth()).json()
        assert batch["ok"] is True
        assert batch["total_success"] == 2 and batch["total"] == 2
        assert len(batch["candidates"]) == 1
        cand = batch["candidates"][0]
        assert isinstance(cand["profile"], dict) and cand["raw"]
        first_tag = cand["tag"]

        # Re-test batch 1: mark it dead. It must drop out of the success list.
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "retest-user", "network": "wifi",
            "results": [{"tag": first_tag, "ok": False, "connected": False,
                         "error": "timeout"}]}))
        # Same cutoff returns the remaining old success only.
        batch2 = client.get(
            "/api/local/retest_candidates?client=retest-user&network=wifi"
            "&before=%.3f&limit=10" % before, headers=_auth()).json()
        assert [c["tag"] for c in batch2["candidates"]] and len(batch2["candidates"]) == 1
        second_tag = batch2["candidates"][0]["tag"]
        assert second_tag != first_tag
        # Re-test remaining one: stays healthy.
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "retest-user", "network": "wifi",
            "results": [{"tag": second_tag, "ok": True, "connected": True,
                         "fast": True, "speed_mbps": 7.0, "google_ok": True,
                         "gemini_ok": True}]}))
        batch3 = client.get(
            "/api/local/retest_candidates?client=retest-user&network=wifi"
            "&before=%.3f&limit=10" % before, headers=_auth()).json()
        assert batch3["candidates"] == []
        remaining = client.get("/api/local/results?client=retest-user&network=wifi&only=success",
                               headers=_auth()).json()
        assert [r["tag"] for r in remaining["results"]] == [second_tag]
        assert remaining["summary"]["connected"] == 1
        exp2 = client.get("/api/local/export?format=plain&category=connected"
                          "&client=retest-user&network=wifi", headers=_auth()).json()
        assert exp2["count"] == 1
        bad_before = client.get("/api/local/retest_candidates?client=retest-user"
                                "&network=wifi&before=abc", headers=_auth())
        assert bad_before.status_code == 400


def test_management_panel_uses_bundled_font_logo_and_public_panel_assets(panel_env):
    """The admin panel itself should use Vazirmatn and the shared branding."""
    _, base, *_ = panel_env
    with httpx.Client(base_url=base) as client:
        page = client.get("/", headers=_auth())
        assert page.status_code == 200
        text = page.text
        assert '@font-face' in text and 'Vazirmatn-Variable.woff2' in text
        assert 'assets/fonts/Vazirmatn-Variable.woff2' in text
        assert 'src="assets/logo.png"' in text
        assert 'href="assets/favicon.ico"' in text
        assert 'scroll-hint' in text
        assert 'aria-live="polite"' in text
        # Fonts/logo/favicon are public whitelisted assets (needed for
        # preload/favicon even before/without credentials and for caching).
        for path, ctype in (
            ("/assets/fonts/Vazirmatn-Variable.woff2", "font/woff2"),
            ("/assets/logo.png", "image/png"),
            ("/assets/favicon.ico", "image/x-icon"),
        ):
            res = client.get(path)
            assert res.status_code == 200, path
            assert res.headers["Content-Type"] == ctype
            head = client.head(path)
            assert head.status_code == 200
            assert head.content == b""
            assert int(head.headers["Content-Length"]) == len(res.content)
        font = client.get("/assets/fonts/Vazirmatn-Variable.woff2")
        assert font.content[:4] == b"wOF2" and len(font.content) > 50000
        assert "immutable" in font.headers.get("Cache-Control", "")
        assert client.get("/assets/not-allowed.txt").status_code == 404
        assert client.get("/assets/%2e%2e/panel.py").status_code == 404


def test_panel_ui_preserves_selected_profile_and_guards_stale_polls():
    """Regression: local device/user select must not jump back after polling."""
    from proxgate.panel_ui import PAGE

    assert "state.localClient = data.client" not in PAGE
    assert "const responseProfile = (data && data.profile) || '';" in PAGE
    assert "if (responseProfile) state.localClient = responseProfile;" in PAGE
    assert "let localResultsSeq = 0;" in PAGE
    assert "if (seq !== localResultsSeq) return;" in PAGE
    assert "let proxySeq = 0;" in PAGE
    assert "if (seq !== proxySeq) return;" in PAGE
    assert "let proxyLocalSeq = 0;" in PAGE
    assert "if (seq !== proxyLocalSeq) return;" in PAGE
    assert "await loadLocalResults(false, state.localClient);" in PAGE
    assert "const wanted = state.localClient || responseProfile || '';" in PAGE


def test_local_results_profile_key_selects_exact_device_network_profile(panel_env):
    rollout = panel_env[0]
    _, base, *_ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "phone-X", "network": "wifi",
            "results": [{"tag": "ss-1", "ok": True, "connected": True}]}))
        client.post("/api/local/results", headers=headers, content=json.dumps({
            "client": "phone-X", "network": "irancell",
            "results": [{"tag": "vless-2", "ok": False, "connected": False}]}))
        # Querying by the profile key (device::network) must keep that exact
        # profile and return its profile key back to the UI.
        res = client.get("/api/local/results?profile=phone-X::wifi", headers=_auth()).json()
        assert res["profile"] == "phone-X::wifi"
        assert res["client"] == "phone-X"
        assert res["network"] == "wifi"
        assert [r["tag"] for r in res["results"]] == ["ss-1"]
        # A bare device name is resolved deterministically to one profile; the
        # UI must therefore store/query the returned profile key, not client.
        res2 = client.get("/api/local/results?profile=phone-X::irancell", headers=_auth()).json()
        assert res2["profile"] == "phone-X::irancell"
        assert res2["network"] == "irancell"
        assert [r["tag"] for r in res2["results"]] == ["vless-2"]


def test_auth_throttle_uses_rightmost_forwarded_for(panel_env, monkeypatch):
    import base64 as _b64
    _, base, *_ = panel_env
    monkeypatch.setattr(panel, "_AUTH_FAIL_LIMIT", 2)
    wrong = "Basic " + _b64.b64encode(b"admin:wrong").decode()
    with httpx.Client(base_url=base) as client:
        for first in ("198.51.100.1", "198.51.100.2"):
            r = client.get("/api/status", headers={
                "Authorization": wrong,
                "X-Forwarded-For": "%s, 10.9.9.9" % first})
            assert r.status_code == 401
        blocked = client.get("/api/status", headers={
            "Authorization": wrong, "X-Forwarded-For": "198.51.100.3, 10.9.9.9"})
        assert blocked.status_code == 429
        # a different real client appended by the proxy is a separate bucket
        other = client.get("/api/status", headers={
            "Authorization": wrong, "X-Forwarded-For": "1.2.3.4, 10.9.9.10"})
        assert other.status_code == 401


def test_local_candidates_include_server_dead_when_requested(panel_env):
    controller, base, _, store, _ = panel_env
    store.record_cycle(CycleResult(
        sources_ok=1, written=False, xray_written=False,
        server_updates=[{"tag": "ss-1", "status": "dead", "epoch": 1.0,
                         "error": "tcp precheck: timeout"}],
    ), started_at="t0", duration_s=1, swap_ok=None)
    default = controller.local_candidates(limit=50, force=True)
    assert "ss-1" not in [c["tag"] for c in default["candidates"]]
    assert default["skipped_server_dead"] == 1

    with httpx.Client(base_url=base) as client:
        data = client.get(
            "/api/local/candidates?limit=50&force=1&include_server_dead=1",
            headers=_auth()).json()
    tags = [c["tag"] for c in data["candidates"]]
    assert "ss-1" in tags
    assert data["include_server_dead"] is True
    assert data["included_server_dead"] == 1
    assert data["skipped_server_dead"] == 0
    dead_entry = next(c for c in data["candidates"] if c["tag"] == "ss-1")
    assert dead_entry["server_dead"] is True


def test_legacy_ping_only_local_record_is_due_not_permanently_dead(panel_env):
    controller, base, _, store, _ = panel_env
    controller.local_record_results({
        "client": "legacy-user", "network": "wifi",
        "results": [
            {"tag": "ss-1", "ok": True, "connected": False,
             "speed_ok": False, "speed_mbps": None, "speed_bytes": 8192,
             "error": "", "speed_error": "incomplete sample"},
        ],
    })
    profile = store._state["local_clients"]["legacy-user::wifi"]["results"]
    profile["ss-1"]["tested_epoch"] = 0
    with httpx.Client(base_url=base) as client:
        data = client.get(
            "/api/local/candidates?client=legacy-user&network=wifi&limit=50",
            headers=_auth()).json()
    tags = [c["tag"] for c in data["candidates"]]
    assert "ss-1" in tags
    assert data["skipped_client_dead"] == 0
    assert data["retest_due"] >= 1


def test_good_tier_summary_and_export(panel_env):
    controller, base, _, store, _ = panel_env
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    report = {
        "client": "good-user", "network": "wifi",
        "results": [{
            "tag": "ss-1", "ok": True, "latency_ms": 40.0, "speed_mbps": 3.2,
            "speed_bytes": 400000, "speed_ok": True, "connected": True, "fast": True,
            "stable": True, "good": True, "good_cycle2_ok": True,
            "good_speed_mbps": 2.8, "good_sample_bytes": 262144,
            "stability_attempts": 3, "stability_success": 3,
            "stability_ratio": 1.0, "stability_jitter_ms": 15.0,
            "google_ok": True, "gemini_ok": True, "country": "DE",
            "server": "5.6.7.8", "port": 8388, "scheme": "ss",
        }],
    }
    with httpx.Client(base_url=base) as client:
        res = client.post("/api/local/results", headers=headers, content=json.dumps(report))
        assert res.status_code == 200
        view = client.get("/api/local/results?client=good-user&network=wifi",
                          headers=_auth()).json()
        assert view["summary"]["good"] == 1
        good = client.get(
            "/api/local/export?format=plain&category=good&client=good-user&network=wifi",
            headers=_auth()).json()
        assert good["count"] == 1
        assert "YWVzLTI1Ni1nY206cGFzcw==" in good["content"]


def test_status_exposes_source_yield_metrics(panel_env):
    controller, _, _, store, _ = panel_env
    store.record_cycle(CycleResult(
        sources_ok=1, written=False, xray_written=False,
        server_updates=[
            {"tag": "x1", "status": "ok", "source": "s1", "scheme": "vless"},
            {"tag": "x2", "status": "dead", "source": "s1", "scheme": "ss"},
        ],
    ), started_at="t0", duration_s=1, swap_ok=None)
    st = controller.status()
    assert st["yield"]["sources"]["s1"]["ok"] == 1
    assert st["yield"]["sources"]["s1"]["dead"] == 1
    assert st["yield"]["sources"]["s1"]["rate"] == 0.5
    src = next(s for s in st["sources"] if s["name"] == "s1")
    assert src["tested"] == 2 and src["yield_ok"] == 1 and src["yield_rate"] == 0.5
