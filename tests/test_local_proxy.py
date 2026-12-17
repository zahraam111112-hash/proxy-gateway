"""Local GUI / probe tests for the Telegram MTProto proxy search mode."""
import socket
import threading
import time

import httpx
import pytest

from proxgate import local_gui, local_probe


def test_parse_proxy_start_request_defaults_and_validation():
    params, auth = local_gui.parse_proxy_start_request({
        "server": "https://panel.test/proxgate/", "client": "laptop1",
        "network": "ایرانسل", "limit": "40", "concurrency": "4", "timeout": "1.5",
        "force": True,
    })
    assert params["server"] == "https://panel.test/proxgate"
    assert params["client"] == "laptop1"
    assert params["network"] == "irancell"
    assert params["limit"] == 40 and params["concurrency"] == 4
    assert params["timeout_s"] == 1.5 and params["tls_probe"] is True
    assert params["force"] is True
    assert auth["server"] == params["server"]

    defaults, _ = local_gui.parse_proxy_start_request({
        "server": "https://panel.test/proxgate", "network": "wifi"})
    assert defaults["client"] == "local" and defaults["limit"] == 100
    assert defaults["concurrency"] == 8 and defaults["timeout_s"] == 2.5
    assert defaults["force"] is False

    for bad in (
        {"server": "ftp://x", "network": "wifi"},
        {"server": "http://panel.test/proxgate", "network": "wifi"},
        {"server": "https://panel.test/proxgate", "network": "  "},
        {"server": "https://panel.test/proxgate", "network": "wifi", "limit": 0},
        {"server": "https://panel.test/proxgate", "network": "wifi", "concurrency": 99},
        {"server": "https://panel.test/proxgate", "network": "wifi", "timeout": 0.1},
    ):
        with pytest.raises(ValueError):
            local_gui.parse_proxy_start_request(bad)


def test_local_probe_proxy_blocks_private_and_local_targets():
    for host in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "localhost", "x.local", "::1"):
        res = local_probe.probe_proxy_endpoint(
            {"server": host, "port": 443, "secret_type": "plain"}, timeout_s=0.5)
        assert res["ok"] is False and res["latency_ms"] is None
        assert "blocked target" in res["error"], (host, res)
    results = local_probe.probe_proxy_candidates(
        [{"id": "bad", "server": "127.0.0.1", "port": 80, "kind": "mtproto"}],
        concurrency=1, timeout_s=0.5)
    assert len(results) == 1
    assert results[0]["id"] == "bad" and results[0]["ok"] is False
    assert "blocked target" in results[0]["error"]
    assert local_probe.proxy_target_block_reason("1.1.1.1") == ""


def test_local_probe_proxy_endpoint_tcp_and_faketls(monkeypatch):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]

    def accept_loop():
        while True:
            try:
                conn, _addr = srv.accept()
            except OSError:
                return
            try:
                conn.settimeout(0.2)
                conn.recv(64)
            except Exception:              # noqa: BLE001
                pass
            finally:
                try:
                    conn.close()
                except Exception:          # noqa: BLE001
                    pass

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    # Only for this test: bypass the loopback guard so a local socket can stand in
    # for an internet proxy endpoint.
    monkeypatch.setattr(local_probe, "proxy_target_block_reason", lambda host: "")
    try:
        plain = local_probe.probe_proxy_endpoint(
            {"server": "127.0.0.1", "port": port, "secret_type": "plain"},
            timeout_s=1.0)
        assert plain["ok"] is True and plain["latency_ms"] is not None
        assert plain["tls_ok"] is None and plain["error"] == ""

        tls = local_probe.probe_proxy_endpoint(
            {"server": "127.0.0.1", "port": port, "secret_type": "fake_tls",
             "sni": "example.com"}, timeout_s=0.4)
        assert tls["ok"] is True
        assert tls["tls_ok"] is False and tls["tls_error"]
    finally:
        srv.close()


def test_proxy_gui_page_has_vpn_proxy_switch_and_controls():
    page = local_gui.build_page("https://panel.test/proxgate", "tester")
    for needle in ("modeSwitch", 'data-mode="vpn"', 'data-mode="proxy"',
                   "id=\"vpnMode\"", "id=\"proxyMode\"", "btnPxTest", "btnPxStop",
                   "pxStatusFilter", "btnPxCopyLocal", "btnPxDownloadLocal",
                   "switchMode", "loadProxyCatalog", "proxyRow",
                   "جستجوی پراکسی تلگرام", "جستجوی VPN"):
        assert needle in page, needle
    assert "__DEFAULT_SERVER__" not in page and "__DEFAULT_CLIENT__" not in page


def test_proxy_gui_endpoints_and_local_test_flow(monkeypatch):
    calls = []

    def fake_api(server_url, path, **kwargs):
        calls.append((server_url, path, kwargs))
        if path.startswith("/api/local/proxies/candidates"):
            return {"ok": True, "candidates": [{
                "id": "p1", "server": "proxy.example", "port": 443,
                "secret_type": "plain", "source_verified": True, "kind": "mtproto",
            }]}
        if path.startswith("/api/local/proxies/results"):
            assert kwargs.get("method") == "POST"
            return {"ok": True, "stored": 1, "working": 1,
                    "last_run": "2026-12-17T00:00:00Z"}
        if path.startswith("/api/local/proxies/catalog"):
            return {"ok": True, "items": [{
                "id": "p1", "server": "proxy.example", "port": 443,
                "secret_type": "plain", "link": "tg://proxy?server=proxy.example&port=443&secret=abc",
                "local": {"ok": True, "latency_ms": 42.0},
            }], "total": 1, "filtered": 1,
                "summary": {"total": 1, "local_ok": 1}, "refreshing": False}
        if path.startswith("/api/local/proxies/export"):
            return {"ok": True, "format": "tg", "scope": "local_ok", "count": 1,
                    "content": "tg://proxy?server=proxy.example&port=443&secret=abc"}
        raise AssertionError(path)

    def fake_probe(candidates, **kwargs):
        assert len(candidates) == 1 and kwargs["stop_event"] is local_gui.PROXY_STOP_EVENT
        kwargs["progress_cb"]({"ok": True, "tls_ok": None}, 1, 1)
        return [{"id": "p1", "server": "proxy.example", "kind": "mtproto",
                 "secret_type": "plain", "source_verified": True,
                 "ok": True, "latency_ms": 42.0, "tls_ok": None,
                 "tls_latency_ms": None, "error": "", "tls_error": "", "at": 1.0}]

    monkeypatch.setattr(local_probe, "api_request", fake_api)
    monkeypatch.setattr(local_probe, "probe_proxy_candidates", fake_probe)
    monkeypatch.setattr(local_gui, "fetch_public_probe_token", lambda server: "tok-auto")
    old_state = {k: local_gui.PROXY_STATE.get(k) for k in
                 ("running", "phase", "message", "error", "total", "done", "ok",
                  "tls_ok", "results", "params", "last_run")}
    old_creds = dict(local_gui.STATE.creds)
    local_gui.STATE.update(creds={})
    local_gui.PROXY_STOP_EVENT.clear()
    with local_gui.PROXY_LOCK:
        local_gui.PROXY_STATE.update({
            "running": False, "phase": "idle", "message": "آماده", "error": "",
            "total": 0, "done": 0, "ok": 0, "tls_ok": 0, "results": [],
            "params": {}, "last_run": None})
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="tester")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % port
    try:
        with httpx.Client(base_url=base) as client:
            page = client.get("/").text
            assert "pxTable" in page and "modeSwitch" in page
            st = client.get("/api/proxy/state").json()
            assert st["ok"] is True and st["running"] is False

            bad = client.get("/api/proxy/catalog?server=http://bad.example/x&network=wifi")
            assert bad.status_code == 400
            cat = client.get(
                "/api/proxy/catalog?server=https://panel.test/proxgate&client=laptop&network=wifi&q=proxy&status=local_ok&type=plain&sort=local_latency&limit=200")
            assert cat.status_code == 200
            assert cat.json()["items"][0]["id"] == "p1"
            cat_call = next(c for c in calls if "/api/local/proxies/catalog" in c[1])
            assert cat_call[0] == "https://panel.test/proxgate"
            assert "client=laptop" in cat_call[1] and "network=wifi" in cat_call[1]
            assert "status=local_ok" in cat_call[1] and "type=plain" in cat_call[1]
            assert cat_call[2]["token"] == "tok-auto"

            exp = client.get(
                "/api/proxy/export?server=https://panel.test/proxgate&scope=local_ok&client=laptop&network=wifi")
            assert exp.status_code == 200
            assert exp.json()["content"].startswith("tg://proxy?")
            exp_call = next(c for c in calls if "/api/local/proxies/export" in c[1])
            assert "scope=local_ok" in exp_call[1] and "format=tg" in exp_call[1]

            invalid = client.post("/api/proxy/start", json={
                "server": "https://panel.test/proxgate", "client": "laptop",
                "network": ""})
            assert invalid.status_code == 400

            started = client.post("/api/proxy/start", json={
                "server": "https://panel.test/proxgate", "client": "laptop",
                "network": "wifi", "limit": 25, "concurrency": 3, "timeout": 1.0})
            assert started.status_code == 200 and started.json()["ok"] is True

            deadline = time.time() + 3.0
            snap = {}
            while time.time() < deadline:
                snap = client.get("/api/proxy/state").json()
                if not snap["running"] and snap["phase"] == "done":
                    break
                time.sleep(0.03)
            assert snap["running"] is False and snap["phase"] == "done", snap
            assert snap["ok"] == 1 and snap["done"] == 1 and snap["total"] == 1
            assert snap["last_run"] == "2026-12-17T00:00:00Z"
            assert snap["results"][0]["id"] == "p1"
            cand_call = next(c for c in calls if "/api/local/proxies/candidates" in c[1])
            assert "client=laptop" in cand_call[1] and "network=wifi" in cand_call[1]
            assert "limit=25" in cand_call[1]
            res_call = next(c for c in calls if c[1].startswith("/api/local/proxies/results"))
            assert res_call[2]["body"]["client"] == "laptop"
            assert res_call[2]["body"]["network"] == "wifi"
            assert res_call[2]["body"]["results"][0]["ok"] is True

            stopped = client.post("/api/proxy/stop", json={})
            assert stopped.status_code == 200 and stopped.json()["ok"] is True
    finally:
        with local_gui.PROXY_LOCK:
            local_gui.PROXY_STATE.update(old_state)
        local_gui.STATE.update(creds=old_creds)
        local_gui.PROXY_STOP_EVENT.clear()
        server.shutdown()
        server.server_close()
