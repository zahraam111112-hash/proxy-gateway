"""Panel HTTP API tests for the Telegram MTProto proxy section."""
import base64
import json
import time

import httpx
import pytest

from proxgate import __main__ as main
from proxgate import panel
from proxgate.store import Store


class FakeCore:
    def __init__(self, path):
        self.binary = "fake-core"
        self.config_path = str(path)
        self.proc = None

    def running(self):
        return True


def _auth(user="admin", password="pw"):
    token = base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
    return {"Authorization": "Basic " + token}


@pytest.fixture
def proxy_panel(tmp_path):
    config_path = tmp_path / "sources.yaml"
    main.write_config(config_path, {
        "sources": [{"name": "s", "url": "https://example.com/sub.txt"}],
        "config_path": str(tmp_path / "singbox.json"),
        "xray_config_path": str(tmp_path / "xray.json"),
    })
    store = Store(str(tmp_path / "status.json"))
    catalog = {
        "p1": {"id": "p1", "kind": "mtproto", "server": "a.example", "port": 443,
               "secret_type": "fake_tls", "sni": "www.example.com", "tier": "faketls",
               "link": "tg://proxy?server=a.example&port=443&secret=eeaa",
               "tme_link": "https://t.me/proxy?server=a.example&port=443&secret=eeaa",
               "source_names": ["0xradikal-verified"], "origin_sources": ["soli"],
               "source_verified": True, "country": "DE", "last_seen": 10.0,
               "server_test": {"ok": True, "latency_ms": 40.0, "tls_ok": True,
                               "error": "", "tls_error": "", "at": 100.0}},
        "p2": {"id": "p2", "kind": "mtproto", "server": "b.example", "port": 8443,
               "secret_type": "plain", "sni": "", "tier": "classic",
               "link": "tg://proxy?server=b.example&port=8443&secret=1044",
               "tme_link": "https://t.me/proxy?server=b.example&port=8443&secret=1044",
               "source_names": ["tgmtproxy"], "origin_sources": [],
               "source_verified": False, "country": "IR", "last_seen": 20.0,
               "server_test": {"ok": True, "latency_ms": 12.0, "tls_ok": None,
                               "error": "", "tls_error": "", "at": 100.0}},
        "p3": {"id": "p3", "kind": "mtproto", "server": "c.example", "port": 2053,
               "secret_type": "secure", "sni": "", "tier": "secure",
               "link": "tg://proxy?server=c.example&port=2053&secret=ddbb",
               "tme_link": "https://t.me/proxy?server=c.example&port=2053&secret=ddbb",
               "source_names": ["argh94-mtproto"], "origin_sources": [],
               "source_verified": False, "country": "NL", "last_seen": 30.0,
               "server_test": {"ok": False, "latency_ms": None, "tls_ok": None,
                               "error": "timeout", "tls_error": "", "at": 100.0}},
    }
    store.replace_proxy_catalog(catalog)
    store.meta_set("proxy_state", {
        "refreshing": False, "last_refresh": "2026-12-17T20:00:00Z",
        "last_refresh_epoch": time.time() - 5, "duration_s": 9.5,
        "total": 3, "reachable": 2, "tls_ok": 1, "source_verified": 1,
        "sources": [{"name": "0xradikal-verified", "ok": True, "records": 1, "error": ""}],
    })
    store.record_proxy_local_results("Legion", [
        {"id": "p2", "ok": True, "latency_ms": 33.0, "tls_ok": None},
        {"id": "p3", "ok": False, "error": "timeout"},
    ], network="wifi")
    refreshed = []
    controller = panel.PanelController(
        config_path=str(config_path),
        store=store,
        singbox=FakeCore(tmp_path / "singbox.json"),
        xray=FakeCore(tmp_path / "xray.json"),
        loop=None,
        started_at=time.time() - 5,
        refresh_cb=lambda: None,
        restart_cb=None,
        read_config=main.read_config,
        write_config=main.write_config,
        validate_config=main.validate_config,
        health_hint_cb=lambda _s: None,
        initial_settings=main.read_config(str(config_path)),
        proxy_refresh_cb=lambda: refreshed.append(True),
    )
    server = panel.start_panel(controller, host="127.0.0.1", port=0,
                               username="admin", password="pw", probe_token="tok123")
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        yield controller, base, store, refreshed
    finally:
        server.shutdown()
        server.server_close()


def test_proxy_panel_requires_admin_auth(proxy_panel):
    _, base, *_ = proxy_panel
    with httpx.Client(base_url=base) as client:
        assert client.get("/api/proxies").status_code == 401
        assert client.post("/api/proxies/refresh").status_code == 401
        assert client.get("/api/proxies", headers=_auth()).status_code == 200


def test_proxy_panel_page_has_mode_switch_and_proxy_tab(proxy_panel):
    _, base, *_ = proxy_panel
    with httpx.Client(base_url=base) as client:
        html = client.get("/", headers=_auth()).text
    assert "modeSwitch" in html and "tab-proxy" in html
    assert "جستجوی VPN" in html and "جستجوی پراکسی تلگرام" in html


def test_proxies_list_filters_and_summary(proxy_panel):
    _, base, *_ = proxy_panel
    with httpx.Client(base_url=base) as client:
        data = client.get("/api/proxies", headers=_auth()).json()
        assert data["ok"] is True and data["total"] == 3
        assert data["summary"]["reachable"] == 2
        assert data["summary"]["tls_ok"] == 1
        assert data["summary"]["source_verified"] == 1
        assert data["summary"]["local_ok"] == 1
        assert data["summary"]["local_tested"] == 2
        # default sort: reachable by latency -> p2 (12ms) before p1 (40ms), p3 last
        assert [it["id"] for it in data["items"]] == ["p2", "p1", "p3"]
        assert data["items"][0]["link"].startswith("tg://proxy?")
        assert data["items"][0]["local"]["ok"] is True
        assert data["profile"] == "Legion::wifi"

        reach = client.get("/api/proxies?status=reachable", headers=_auth()).json()
        assert {it["id"] for it in reach["items"]} == {"p1", "p2"}
        tls = client.get("/api/proxies?status=tls", headers=_auth()).json()
        assert [it["id"] for it in tls["items"]] == ["p1"]
        verified = client.get("/api/proxies?verified=1", headers=_auth()).json()
        assert [it["id"] for it in verified["items"]] == ["p1"]
        only_type = client.get("/api/proxies?type=secure", headers=_auth()).json()
        assert [it["id"] for it in only_type["items"]] == ["p3"]
        source = client.get("/api/proxies?source=tgmtproxy", headers=_auth()).json()
        assert [it["id"] for it in source["items"]] == ["p2"]
        search = client.get("/api/proxies?q=ir", headers=_auth()).json()
        assert "p2" in {it["id"] for it in search["items"]}
        local = client.get("/api/proxies?status=local_ok", headers=_auth()).json()
        assert [it["id"] for it in local["items"]] == ["p2"]
        sorted_local = client.get("/api/proxies?sort=local_latency", headers=_auth()).json()
        assert sorted_local["items"][0]["id"] == "p2"
        limited = client.get("/api/proxies?limit=1&offset=1", headers=_auth()).json()
        assert len(limited["items"]) == 1 and limited["filtered"] == 3


def test_proxy_refresh_endpoint_invokes_callback(proxy_panel):
    _, base, _, refreshed = proxy_panel
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        res = client.post("/api/proxies/refresh", headers=headers)
    assert res.status_code == 200 and res.json()["ok"] is True
    assert refreshed == [True]


def test_proxy_export_scopes_and_formats(proxy_panel):
    _, base, *_ = proxy_panel
    with httpx.Client(base_url=base) as client:
        healthy = client.get("/api/proxies/export?format=tg&scope=healthy", headers=_auth()).json()
        assert healthy["count"] == 2
        assert "server=a.example" in healthy["content"] and "server=b.example" in healthy["content"]
        tme = client.get("/api/proxies/export?format=tme&scope=verified", headers=_auth()).json()
        assert tme["count"] == 1 and tme["content"].startswith("https://t.me/proxy?")
        local = client.get("/api/proxies/export?format=tg&scope=local_ok", headers=_auth()).json()
        assert local["count"] == 1 and "server=b.example" in local["content"]
        bad = client.get("/api/proxies/export?format=xml", headers=_auth())
        assert bad.status_code == 400


def test_local_proxy_candidates_results_and_token_auth(proxy_panel):
    _, base, store, _ = proxy_panel
    token_headers = {"X-Probe-Token": "tok123"}
    with httpx.Client(base_url=base) as client:
        # Probe token works for /api/local/proxies/* and not for admin routes.
        assert client.get("/api/proxies", headers=token_headers).status_code == 401
        cand = client.get("/api/local/proxies/candidates?client=Legion&network=wifi&limit=10",
                          headers=token_headers)
        assert cand.status_code == 200
        data = cand.json()
        # local dead (p3) and cached-ok (p2) are skipped; p1 remains
        assert [c["id"] for c in data["candidates"]] == ["p1"]
        assert data["skipped_local_dead"] == 1
        assert data["skipped_local_cached"] == 1
        forced = client.get("/api/local/proxies/candidates?client=Legion&network=wifi&force=1&limit=10",
                            headers=token_headers).json()
        assert {c["id"] for c in forced["candidates"]} == {"p1", "p2", "p3"}

        post_headers = {**token_headers, "X-Requested-With": "proxgate-panel"}
        res = client.post("/api/local/proxies/results", headers=post_headers, content=json.dumps({
            "client": "Legion", "network": "wifi",
            "results": [{"id": "p1", "ok": True, "latency_ms": 21.0,
                         "tls_ok": True, "tls_latency_ms": 25.0}],
        }))
        assert res.status_code == 200 and res.json()["working"] == 1
        assert store.proxy_local_results("Legion", "wifi", strict=True)["p1"]["ok"] is True

        view = client.get("/api/local/proxies/results?client=Legion&network=wifi",
                          headers=token_headers).json()
        assert view["ok"] is True
        assert view["summary"]["tested"] == 3 and view["summary"]["ok"] == 2
        assert view["results"][0]["local"]["ok"] is True

        export = client.get(
            "/api/local/proxies/export?format=tg&scope=local_ok&client=Legion&network=wifi",
            headers=token_headers).json()
        assert export["count"] == 2
        missing_header = client.post("/api/local/proxies/results", headers=token_headers,
                                     content="{}")
        assert missing_header.status_code == 403


def test_proxy_panel_speed_metrics_filters_exports_speedtest_and_page(proxy_panel):
    controller, base, store, _refreshed = proxy_panel
    catalog = store.proxies()
    by_id = {p["id"]: p for p in catalog}
    by_id["p1"]["server_test"].update({
        "telegram_ok": True, "rtt_ms": 50.0, "speed_ms": 200.0, "level": "dc",
        "telegram_error": ""})
    by_id["p2"]["server_test"].update({
        "telegram_ok": True, "rtt_ms": 20.0, "speed_ms": 80.0, "level": "dc",
        "telegram_error": ""})
    by_id["p3"]["server_test"].update({
        "telegram_ok": False, "level": "tcp", "telegram_error": "timeout@tcp"})
    for rec in by_id.values():
        rec["secret"] = "10" * 16
    store.replace_proxy_catalog(by_id)
    called = []
    controller._proxy_speed_cb = lambda: called.append(True)
    headers = {**_auth(), "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        page = client.get("/", headers=_auth()).text
        for needle in ("proxySubtabs", "proxySourceTable", "btnProxySpeedTest",
                       "proxyLocalTable", "proxyExportCards", "cfgProxyFullProbe",
                       "cfgProxyTlsProbe", "proxySourcesEditor", "proxyExportScope",
                       "SPEED TEST"):
            assert needle in page, needle

        data = client.get("/api/proxies?sort=speed", headers=_auth()).json()
        s = data["summary"]
        assert s["telegram_ok"] == 2 and s["telegram_fail"] == 1
        assert s["speed_tested"] == 2 and s["fastest_ms"] == 80.0 and s["avg_speed_ms"] == 140.0
        assert [it["id"] for it in data["items"]][:2] == ["p2", "p1"]
        assert data["items"][0]["server_test"]["telegram_ok"] is True
        assert data["items"][2]["id"] == "p3"

        tg = client.get("/api/proxies?status=telegram", headers=_auth()).json()
        assert {it["id"] for it in tg["items"]} == {"p1", "p2"}
        fail = client.get("/api/proxies?status=telegram_fail", headers=_auth()).json()
        assert [it["id"] for it in fail["items"]] == ["p3"]
        healthy = client.get("/api/proxies?status=healthy", headers=_auth()).json()
        assert {it["id"] for it in healthy["items"]} == {"p1", "p2"}

        tg_export = client.get("/api/proxies/export?format=tg&scope=telegram",
                               headers=_auth()).json()
        assert tg_export["count"] == 2
        local_tg_empty = client.get("/api/proxies/export?format=tg&scope=local_telegram",
                                    headers=_auth()).json()
        assert local_tg_empty["count"] == 0
        reachable = client.get("/api/proxies/export?format=tg&scope=reachable",
                               headers=_auth()).json()
        assert reachable["count"] == 2

        res = client.post("/api/proxies/speedtest", headers=headers)
        assert res.status_code == 200 and res.json()["ok"] is True
        assert called == [True]

        # The local endpoint now exposes speed/telegram proof fields and secrets
        # needed by the standalone agent for full probes.
        cand = client.get(
            "/api/local/proxies/candidates?client=NewPC&network=wifi&limit=10",
            headers={"X-Probe-Token": "tok123"}).json()
        assert cand["candidates"] and all(c.get("secret") == "10" * 16 for c in cand["candidates"])

        post_headers = {"X-Probe-Token": "tok123", "X-Requested-With": "proxgate-panel"}
        res = client.post("/api/local/proxies/results", headers=post_headers, content=json.dumps({
            "client": "Legion", "network": "wifi",
            "results": [
                {"id": "p1", "ok": True, "latency_ms": 21.0, "tls_ok": True,
                 "telegram_ok": True, "rtt_ms": 60.0, "speed_ms": 90.0, "level": "dc"},
                {"id": "p2", "ok": True, "latency_ms": 25.0, "tls_ok": None,
                 "telegram_ok": True, "rtt_ms": 30.0, "speed_ms": 50.0, "level": "dc"},
            ],
        }))
        assert res.status_code == 200 and res.json()["telegram_ok"] == 2
        view = client.get("/api/local/proxies/results?client=Legion&network=wifi",
                          headers=_auth()).json()
        assert view["summary"]["telegram_ok"] == 2
        assert view["summary"]["speed_tested"] == 2
        assert view["summary"]["fastest_ms"] == 50.0
        assert view["results"][0]["local"]["telegram_ok"] is True
        local_tg = client.get(
            "/api/local/proxies/export?format=tg&scope=local_telegram&client=Legion&network=wifi",
            headers=_auth()).json()
        assert local_tg["count"] == 2

        # Proxy settings and custom sources save through the same validated config.
        cfg = client.get("/api/config", headers=_auth()).json()["config"]
        cfg.update({"proxy_full_probe": False, "proxy_concurrency": 64,
                    "proxy_timeout_s": 3.0, "proxy_sources": [
                        {"name": "custom", "url": "https://example.test/p.txt",
                         "format": "text", "verified": False}]})
        saved = client.post("/api/config", headers=headers, content=json.dumps(cfg))
        assert saved.status_code == 200
        out = saved.json()["config"]
        assert out["proxy_full_probe"] is False and out["proxy_concurrency"] == 64
        assert out["proxy_timeout_s"] == 3.0
        assert out["proxy_sources"] == [{"name": "custom", "url": "https://example.test/p.txt",
                                         "format": "text", "verified": False}]


def test_local_proxy_endpoints_enforce_registered_profile_ownership(proxy_panel):
    controller, base, store, _ = proxy_panel
    user = store.register_user("victim-proxy", "pass-1234", "pc", "PC", "wifi")
    store.record_proxy_local_results(
        "victim-proxy",
        [{"id": "p1", "ok": True, "telegram_ok": True,
          "latency_ms": 15.0, "speed_ms": 45.0}],
        "wifi")
    sess = store.create_session(user["id"], "pc")
    token_headers = {"X-Probe-Token": "tok123"}
    post_headers = {**token_headers, "X-Requested-With": "proxgate-panel"}
    with httpx.Client(base_url=base) as client:
        for path in (
            "/api/local/proxies/results?client=victim-proxy&network=wifi",
            "/api/local/proxies/results?profile=victim-proxy::wifi",
            "/api/local/proxies/results?client=victim-proxy::wifi",
            "/api/local/proxies/catalog?client=victim-proxy::wifi",
            "/api/local/proxies/candidates?client=victim-proxy&network=wifi",
            "/api/local/proxies/catalog?client=victim-proxy&network=wifi",
            "/api/local/proxies/catalog?profile=victim-proxy::wifi",
            "/api/local/proxies/export?format=tg&scope=all&profile=victim-proxy::wifi",
        ):
            assert client.get(base + path, headers=token_headers).status_code == 401, path
        r = client.post(base + "/api/local/proxies/results", headers=post_headers,
                        json={"client": "victim-proxy", "network": "wifi",
                              "results": [{"id": "p2", "ok": True}]})
        assert r.status_code == 401
        view = client.get(base + "/api/local/proxies/results", headers=token_headers).json()
        assert view["profile"] != "victim-proxy::wifi"
        assert all(c["key"] != "victim-proxy::wifi" for c in view["profile_clients"])
        # the logged-in owner still sees their own profile (client forced)
        own = client.get(
            base + "/api/local/proxies/results?network=wifi",
            headers={**token_headers, "X-User-Token": sess["token"]}).json()
        assert own["client"] == "victim-proxy"
        assert own["profile"] == "victim-proxy::wifi"
        assert own["summary"]["tested"] == 1
        # and cannot overwrite someone else's profile with their session token
        r = client.post(
            base + "/api/local/proxies/results",
            headers={**post_headers, "X-User-Token": sess["token"]},
            json={"client": "Legion", "network": "wifi",
                  "results": [{"id": "p2", "ok": True}]})
        assert r.status_code == 401
