"""Local GUI launcher tests (local HTTP server + request validation)."""
import threading

import httpx
import pytest

from proxgate import local_gui


def test_parse_start_request_defaults_and_token():
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "abc", "network": "wifi"})
    assert params["server"] == "https://panel.test/proxgate"
    assert params["client"] == "local"
    assert params["limit"] == 50 and params["concurrency"] == 3
    assert params["min_speed_mbps"] == 0.5 and params["fast_mbps"] == 2.0
    assert params["network"] == "wifi"
    assert creds["token"] == "abc"
    assert params["goal"] == "connected"
    assert params["goal_count"] == 10
    assert params["max_total"] == 500
    assert local_gui.DEFAULT_SERVER == local_gui.PUBLIC_PANEL_URL
    assert local_gui.DEFAULT_SERVER.startswith("https://")


def test_parse_start_request_goal_controls_and_validation():
    params, _ = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "a", "network": "wifi",
        "goal": "fast_gemini", "goal_count": "5", "max_total": "80"})
    assert params["goal"] == "fast_gemini"
    assert params["goal_count"] == 5 and params["max_total"] == 80
    with pytest.raises(ValueError):
        local_gui.parse_start_request({
            "server": "https://panel.test/proxgate", "token": "a",
            "network": "wifi", "goal": "nonsense"})
    with pytest.raises(ValueError):
        local_gui.parse_start_request({
            "server": "https://panel.test/proxgate", "token": "a",
            "network": "wifi", "goal_count": 20, "max_total": 10})


def test_result_matches_goal_categories():
    ok_gem_fast = {"ok": True, "connected": True, "fast": True,
                   "google_ok": True, "gemini_ok": True, "cf_variant": False}
    plain = {"ok": True, "connected": True, "fast": False,
             "google_ok": True, "gemini_ok": False}
    assert local_gui.result_matches_goal(ok_gem_fast, "connected") is True
    assert local_gui.result_matches_goal(ok_gem_fast, "fast") is True
    assert local_gui.result_matches_goal(ok_gem_fast, "google") is True
    assert local_gui.result_matches_goal(ok_gem_fast, "gemini") is True
    assert local_gui.result_matches_goal(ok_gem_fast, "fast_gemini") is True
    assert local_gui.result_matches_goal(plain, "fast_gemini") is False
    assert local_gui.result_matches_goal({"ok": True, "connected": True, "clean_ip": "1.2.3.4"}, "clean_ip") is True


def test_parse_start_request_accepts_admin_password_and_clamps():
    params, creds = local_gui.parse_start_request({
        "server": "https://example.test/proxgate/",
        "user": "admin", "password": "pw", "limit": "12", "offset": "3",
        "concurrency": "2", "min_speed": "0.2", "fast_mbps": "1.5",
        "network": "ایرانسل",
    })
    assert params["server"] == "https://example.test/proxgate"
    assert params["limit"] == 12 and params["offset"] == 3
    assert params["min_speed_mbps"] == 0.2 and params["fast_mbps"] == 1.5
    assert params["network"] == "irancell"
    assert creds["password"] == "pw"


@pytest.mark.parametrize("body", [
    {"server": "ftp://x", "token": "a", "network": "wifi"},
    {"server": "https://x", "token": "", "password": "", "network": "wifi"},
    {"server": "https://x", "token": "a", "network": "wifi", "goal": "unknown"},
    {"server": "https://x", "token": "a", "network": "wifi", "goal_count": 20, "max_total": 5},
    {"server": "https://x", "token": "a", "limit": 0, "network": "wifi"},
    {"server": "https://x", "token": "a", "concurrency": 99, "network": "wifi"},
    {"server": "https://x", "token": "a", "min_speed": -1, "network": "wifi"},
    {"server": "https://x", "token": "a"},
    {"server": "https://x", "token": "a", "network": "  "},
])
def test_parse_start_request_rejects_bad_input(body):
    with pytest.raises(ValueError):
        local_gui.parse_start_request(body)


def test_parse_start_request_uses_public_default_server_when_missing():
    params, creds = local_gui.parse_start_request({"token": "a", "network": "wifi"})
    assert params["server"] == local_gui.DEFAULT_SERVER
    assert creds["token"] == "a"


def test_build_page_escapes_placeholders():
    page = local_gui.build_page("https://x.test/a", "<script>")
    assert "https://x.test/a" in page
    assert "&lt;script&gt;" in page
    assert "__DEFAULT_SERVER__" not in page
    assert 'id="network"' in page
    assert "autoFetchToken" in page
    assert "خودکار از سرور" in page


def test_fetch_public_client_config_and_auto_token(monkeypatch):
    requested = []

    class Resp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, limit=-1):
            return local_gui.json.dumps({
                "ok": True, "panel_url": "https://panel.test/proxgate",
                "probe_token": "tok-auto", "version": "0.4.3",
            }).encode()

    def fake_urlopen(req, timeout=8.0):
        requested.append((req.full_url, timeout))
        return Resp()

    monkeypatch.setattr(local_gui.urllib.request, "urlopen", fake_urlopen)
    info = local_gui.fetch_public_client_config("https://panel.test/proxgate/")
    assert info["token"] == "tok-auto"
    assert info["panel_url"] == "https://panel.test/proxgate"
    assert info["version"] == "0.4.3"
    assert requested == [("https://panel.test/proxgate/local-client/config.json", 8.0)]

    monkeypatch.setattr(local_gui, "fetch_public_probe_token", lambda server: "tok-auto")
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "auto_token": True, "network": "wifi"})
    assert creds["token"] == "tok-auto"
    assert params["server"] == "https://panel.test/proxgate"


def test_fetch_public_client_config_rejects_bad_server_and_empty_token(monkeypatch):
    with pytest.raises(ValueError):
        local_gui.fetch_public_client_config("http://evil.test/proxgate")

    class Resp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, limit=-1):
            return b'{"ok": true, "panel_url": "https://x", "probe_token": ""}'

    monkeypatch.setattr(local_gui.urllib.request, "urlopen", lambda *a, **k: Resp())
    with pytest.raises(RuntimeError):
        local_gui.fetch_public_client_config("https://panel.test/proxgate")


def test_parse_start_request_auto_token_failure_is_clear(monkeypatch):
    def boom(server):
        raise RuntimeError("offline")

    monkeypatch.setattr(local_gui, "fetch_public_probe_token", boom)
    with pytest.raises(ValueError, match="دریافت خودکار"):
        local_gui.parse_start_request({
            "server": "https://panel.test/proxgate", "auto_token": True, "network": "wifi"})


def test_local_panel_config_endpoint(monkeypatch):
    calls = []

    def fake_config(server, timeout=8.0):
        calls.append(server)
        return {"token": "tok-1", "probe_token": "tok-1",
                "panel_url": server, "version": "0.4.3"}

    monkeypatch.setattr(local_gui, "fetch_public_client_config", fake_config)
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="tester")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(base_url="http://127.0.0.1:%d" % port) as client:
            res = client.get("/api/panel-config?server=https://example.test/proxgate")
            assert res.status_code == 200
            assert res.json() == {
                "ok": True, "panel_url": "https://example.test/proxgate",
                "probe_token": "tok-1", "version": "0.4.3",
            }
            res2 = client.get("/api/panel-config")
            assert res2.json()["ok"] is True
            assert calls == ["https://example.test/proxgate", "https://example.test/proxgate"]

        def boom(server, timeout=8.0):
            raise RuntimeError("offline")

        monkeypatch.setattr(local_gui, "fetch_public_client_config", boom)
        with httpx.Client(base_url="http://127.0.0.1:%d" % port) as client:
            res = client.get("/api/panel-config")
            assert res.status_code == 200
            assert res.json()["ok"] is False and "offline" in res.json()["error"]
    finally:
        server.shutdown()
        server.server_close()


def test_local_gui_server_serves_page_state_and_validates_start():
    state_before = local_gui.STATE.snapshot()
    assert state_before["phase"] in ("idle", "done", "failed", "stopped")
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="tester")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % port
    try:
        with httpx.Client(base_url=base) as client:
            page = client.get("/")
            assert page.status_code == 200
            assert "ProxGate Local Tester" in page.text
            assert "https://example.test/proxgate" in page.text
            assert "Content-Security-Policy" in page.headers
            assert "default-src 'self'" in page.headers["Content-Security-Policy"]
            assert page.headers["X-Frame-Options"] == "DENY"
            assert page.headers["Referrer-Policy"] == "no-referrer"
            fav = client.get("/favicon.ico")
            assert fav.status_code == 200
            assert fav.headers["Content-Type"] == "image/x-icon"
            assert len(fav.content) > 1000
            logo = client.get("/logo.png")
            assert logo.status_code == 200
            assert logo.headers["Content-Type"] == "image/png"
            assert logo.content.startswith(b"\x89PNG")
            assert "Vazirmatn" in page.text and "/fonts/Vazirmatn-Variable.woff2" in page.text
            font = client.get("/fonts/Vazirmatn-Variable.woff2")
            assert font.status_code == 200
            assert font.headers["Content-Type"] == "font/woff2"
            assert font.content[:4] == b"wOF2" and len(font.content) > 50000
            assert "immutable" in font.headers.get("Cache-Control", "")
            assert client.get("/fonts/../../proxgate/__init__.py").status_code == 404
            # DNS-rebinding / cross-site requests against the loopback API are refused.
            assert client.get("/api/state", headers={"Host": "evil.example"}).status_code == 403
            assert client.get("/api/state", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
            assert client.post("/api/stop", content="{}",
                               headers={"Content-Type": "text/plain"}).status_code == 415
            st = client.get("/api/state").json()
            assert "running" in st and "results" in st
            bad = client.post("/api/start", json={"server": "https://x", "token": ""})
            assert bad.status_code == 400
            # export before any run is refused cleanly
            exp = client.get("/api/export?category=connected&format=plain")
            assert exp.status_code == 400
            stop = client.post("/api/stop", json={})
            assert stop.status_code == 200
    finally:
        server.shutdown()
        server.server_close()


def test_version_comparison_helpers():
    assert local_gui.parse_version("v0.3.0") == (0, 3, 0)
    assert local_gui.is_newer_version("0.3.0", "0.2.9") is True
    assert local_gui.is_newer_version("0.3.0", "0.3.0") is False
    assert local_gui.is_newer_version("0.2.9", "0.3.0") is False
    assert local_gui.is_newer_version("1.0", "0.9.9") is True


def test_check_for_update_available_and_uptodate(monkeypatch):
    local_gui.reset_update_state()
    try:
        monkeypatch.setattr(local_gui, "fetch_update_manifest", lambda server: {
            "version": "0.4.0", "sha256": "a" * 64, "size": 12345, "notes": "جدید"})
        snap = local_gui.check_for_update("https://panel.test/proxgate", current_version="0.3.0")
        assert snap["status"] == "available"
        assert snap["latest_version"] == "0.4.0"
        assert snap["size"] == 12345
        assert snap["notes"] == "جدید"
        assert snap["manifest"]["sha256"] == "a" * 64
        local_gui.reset_update_state()
        snap = local_gui.check_for_update("https://panel.test/proxgate", current_version="0.4.0")
        assert snap["status"] == "up_to_date"
        assert snap["latest_version"] == "0.4.0"
    finally:
        local_gui.reset_update_state()


def test_check_for_update_failure_is_non_fatal(monkeypatch):
    local_gui.reset_update_state()
    try:
        def boom(server):
            raise RuntimeError("offline")
        monkeypatch.setattr(local_gui, "fetch_update_manifest", boom)
        snap = local_gui.check_for_update("https://panel.test/proxgate", current_version="0.3.0")
        assert snap["status"] == "idle"
        assert "offline" in snap["check_error"]
    finally:
        local_gui.reset_update_state()


def test_apply_update_replaces_target_and_relaunches(tmp_path, monkeypatch):
    import base64 as _b64
    import json as _json
    import os as _os
    new_exe = tmp_path / "new.exe"
    new_exe.write_bytes(b"NEW-BINARY")
    target = tmp_path / "ProxGateLocal.exe"
    target.write_bytes(b"OLD-BINARY")
    calls = []
    monkeypatch.setattr(local_gui.subprocess, "Popen",
                        lambda cmd, **kw: calls.append((cmd, kw)))
    relaunch = _b64.b64encode(_json.dumps(["--no-browser"]).encode()).decode()
    rc = local_gui.apply_update(str(target), relaunch, new_self=str(new_exe), timeout_s=5)
    assert rc == 0
    assert target.read_bytes() == b"NEW-BINARY"
    assert calls and calls[0][0] == [str(target), "--no-browser"]


def test_update_endpoints_visible_in_local_gui_state(tmp_path):
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="tester",
        runtime_info={"mode": "portable", "data_dir": str(tmp_path), "version": "0.3.0"})
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(base_url="http://127.0.0.1:%d" % port) as client:
            page = client.get("/")
            assert "updateBanner" in page.text and "btnUpdateInstall" in page.text
            st = client.get("/api/state").json()
            assert "update" in st and st["update"]["current_version"] == local_gui.app_version()
            upd = client.get("/api/update").json()
            assert upd["ok"] is True
    finally:
        server.shutdown()
        server.server_close()


def test_relaunch_args_preserves_bound_port_and_no_browser():
    args = local_gui._relaunch_args(
        ["--port", "0", "--server", "https://p.test/x", "--no-browser",
         "--data-dir", "D:/pg", "--host=127.0.0.1"], "127.0.0.1", 51234)
    assert args == [
        "--server", "https://p.test/x", "--data-dir", "D:/pg",
        "--no-browser", "--host", "127.0.0.1", "--port", "51234",
    ]
    again = local_gui._relaunch_args(args, "127.0.0.1", 51234)
    assert again == args


def test_single_instance_lock_and_instance_info(tmp_path):
    data_dir = str(tmp_path)
    lock1 = local_gui.acquire_instance_lock(data_dir)
    assert lock1 is not None
    try:
        assert local_gui.acquire_instance_lock(data_dir) is None
    finally:
        local_gui.release_instance_lock(lock1)
    lock2 = local_gui.acquire_instance_lock(data_dir)
    assert lock2 is not None
    local_gui.release_instance_lock(lock2)

    assert local_gui.existing_instance_url(data_dir, wait_s=0) == ""
    local_gui.write_instance_info(data_dir, {"pid": 1, "host": "127.0.0.1", "port": 54321})
    assert local_gui.read_instance_info(data_dir)["port"] == 54321
    assert local_gui.existing_instance_url(data_dir, wait_s=0) == "http://127.0.0.1:54321/"
    local_gui.clear_instance_info(data_dir, pid=999)
    assert local_gui.read_instance_info(data_dir)["pid"] == 1
    local_gui.clear_instance_info(data_dir, pid=1)
    assert local_gui.read_instance_info(data_dir) == {}


def test_quit_endpoint_and_ui_controls():
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="tester")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % port
    try:
        with httpx.Client(base_url=base) as client:
            page = client.get("/")
            assert "btnQuitApp" in page.text and "quitOverlay" in page.text
            assert 'id="icoQuit"' in page.text
            assert "همین صفحه به‌صورت خودکار دوباره وصل می‌شود" in page.text
            blocked = client.post("/api/quit", json={}, headers={"Origin": "https://evil.test"})
            assert blocked.status_code == 403
            assert client.get("/api/state").status_code == 200
            res = client.post("/api/quit", json={}, headers={"Origin": base})
            assert res.status_code == 200 and res.json()["ok"] is True
        thread.join(5)
        assert not thread.is_alive()
    finally:
        if thread.is_alive():
            server.shutdown()
        server.server_close()


def test_runtime_info_hides_internal_fields():
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="local",
        runtime_info={"mode": "portable", "data_dir": "/tmp/pg", "version": "0.4.1",
                      "launch_args": ["--secret-internal"], "exe_dir": "/tmp/exe",
                      "frozen": True})
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(base_url="http://127.0.0.1:%d" % port) as client:
            rt = client.get("/api/state").json()["runtime"]
            assert rt == {"mode": "portable", "mode_label": None,
                          "data_dir": "/tmp/pg", "version": "0.4.1"}
    finally:
        server.shutdown()
        server.server_close()


def test_update_requires_https_and_strict_manifest(monkeypatch):
    import json as _json
    assert local_gui._is_secure_update_url("https://panel.test/proxgate") is True
    assert local_gui._is_secure_update_url("http://panel.test/proxgate") is False
    assert local_gui._is_secure_update_url("http://127.0.0.1:8790") is True
    assert local_gui._is_secure_update_url("https://user:pw@panel.test/x") is False

    class _Resp:
        status = 200

        def __init__(self, payload):
            self.payload = payload

        def read(self, n=-1):
            return self.payload

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(local_gui.urllib.request, "urlopen",
                        lambda *a, **k: _Resp(_json.dumps({"version": "9.9.9", "sha256": "zz"}).encode()))
    with pytest.raises(ValueError):
        local_gui.fetch_update_manifest("https://panel.test/proxgate")
    monkeypatch.setattr(local_gui.urllib.request, "urlopen",
                        lambda *a, **k: _Resp(_json.dumps({"version": "9.9.9", "sha256": "a" * 64,
                                                           "size": 10}).encode()))
    assert local_gui.fetch_update_manifest("https://panel.test/proxgate")["sha256"] == "a" * 64

    with pytest.raises(ValueError):
        local_gui.parse_start_request({"server": "http://panel.test/x", "token": "a", "network": "wifi"})
    params, _ = local_gui.parse_start_request(
        {"server": "http://127.0.0.1:8790", "token": "a", "network": "wifi"})
    assert params["server"] == "http://127.0.0.1:8790"

    local_gui.reset_update_state()
    try:
        snap = local_gui.check_for_update("http://panel.test/proxgate", current_version="0.4.1")
        assert snap["status"] == "idle" and snap["check_error"]
    finally:
        local_gui.reset_update_state()

    assert local_gui.main(["--host", "0.0.0.0"]) == 2


def _ok_internet(**kwargs):
    return {
        "checked": True, "checking": False, "reachable": True,
        "latency_ms": 15.0, "speed_mbps": 50.0, "speed_bytes": 1_000_000,
        "speed_error": "", "speed_skipped": not kwargs.get("measure_speed", True),
        "required_mbps": kwargs.get("required_mbps", 0), "sufficient": True,
        "warning": "", "error": "", "tested_url": "https://www.gstatic.com/generate_204",
        "checked_at": 1.0,
    }


def test_run_job_continues_across_rounds_until_goal_reached(monkeypatch):
    from proxgate import local_probe
    local_gui.STOP_EVENT.clear()
    monkeypatch.setattr(local_probe, "check_local_internet", lambda **kw: _ok_internet(**kw))
    batches = [
        [{"tag": "a1", "profile": {}}, {"tag": "a2", "profile": {}}],
        [{"tag": "b1", "profile": {}}],
    ]
    round_results = [
        [{"tag": "a1", "ok": True, "connected": True, "fast": False,
          "google_ok": True, "gemini_ok": False},
         {"tag": "a2", "ok": False, "connected": False}],
        [{"tag": "b1", "ok": True, "connected": True, "fast": True,
          "google_ok": True, "gemini_ok": True}],
    ]
    candidate_calls = []
    reports = []
    probe_calls = []

    def fake_api(server, path, **kwargs):
        if path.startswith("/api/local/candidates"):
            candidate_calls.append(path)
            idx = min(len(candidate_calls) - 1, len(batches) - 1)
            return {"candidates": batches[idx], "test_url": "https://x/204",
                    "cf_ips": [], "total": len(batches[idx])}
        if path == "/api/local/results":
            reports.append(kwargs.get("body"))
            return {"last_run": {"tested": len(kwargs["body"]["results"]), "ok": 1}}
        raise AssertionError(path)

    def fake_probe(candidates, **kwargs):
        idx = len(probe_calls)
        probe_calls.append([c["tag"] for c in candidates])
        res = round_results[idx]
        cb = kwargs["progress_cb"]
        for i, item in enumerate(res):
            cb(item, i + 1, len(res))
        return res

    monkeypatch.setattr(local_probe, "api_request", fake_api)
    monkeypatch.setattr(local_probe, "download_binary",
                        lambda *a, **k: "fake-sing-box")
    monkeypatch.setattr(local_probe, "probe_candidates", fake_probe)
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi",
        "goal": "gemini", "goal_count": 1, "max_total": 10, "limit": 2})
    try:
        local_gui.run_job(params, creds)
        snap = local_gui.STATE.snapshot()
    finally:
        local_gui.STATE.update(running=False)
    assert snap["phase"] == "done"
    assert snap["goal"] == "gemini" and snap["goal_label"] == local_gui.GOAL_LABELS["gemini"]
    assert snap["goal_reached"] is True
    assert snap["goal_hit"] == 1 and snap["goal_count"] == 1
    assert snap["rounds"] == 2 and snap["tested_total"] == 3
    assert probe_calls == [["a1", "a2"], ["b1"]]
    assert len(reports) == 2 and len(reports[0]["results"]) == 2
    assert "هدف محقق شد" in snap["message"]


def test_run_job_stops_when_candidates_exhausted_without_goal(monkeypatch):
    from proxgate import local_probe
    local_gui.STOP_EVENT.clear()
    monkeypatch.setattr(local_probe, "check_local_internet", lambda **kw: _ok_internet(**kw))
    candidates_seq = [[{"tag": "x1", "profile": {}}], []]

    def fake_api(server, path, **kwargs):
        if path.startswith("/api/local/candidates"):
            return {"candidates": candidates_seq.pop(0), "test_url": "https://x/204",
                    "cf_ips": [], "total": 0}
        if path == "/api/local/results":
            return {"last_run": {"tested": 1, "ok": 0}}
        raise AssertionError(path)

    def fake_probe(candidates, **kwargs):
        res = [{"tag": "x1", "ok": False, "connected": False}]
        kwargs["progress_cb"](res[0], 1, 1)
        return res

    monkeypatch.setattr(local_probe, "api_request", fake_api)
    monkeypatch.setattr(local_probe, "download_binary", lambda *a, **k: "fake")
    monkeypatch.setattr(local_probe, "probe_candidates", fake_probe)
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi",
        "goal": "fast_gemini", "goal_count": 3, "max_total": 50, "limit": 2})
    try:
        local_gui.run_job(params, creds)
        snap = local_gui.STATE.snapshot()
    finally:
        local_gui.STATE.update(running=False)
    assert snap["phase"] == "done" and snap["goal_reached"] is False
    assert snap["goal_hit"] == 0 and snap["tested_total"] == 1
    assert "همهٔ کاندیداهای موجود" in snap["message"]


def test_run_job_aborts_before_fetching_when_local_internet_is_down(monkeypatch):
    from proxgate import local_probe
    local_gui.STOP_EVENT.clear()
    calls = []
    monkeypatch.setattr(local_probe, "check_local_internet", lambda **kw: {
        "checked": True, "checking": False, "reachable": False,
        "latency_ms": None, "speed_mbps": None, "required_mbps": 0.5,
        "sufficient": False, "warning": "",
        "error": "اتصال اینترنت سیستم شما برقرار نیست (offline)",
    })
    monkeypatch.setattr(local_probe, "api_request",
                        lambda *a, **k: calls.append((a, k)) or {})
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi"})
    try:
        local_gui.run_job(params, creds)
        snap = local_gui.STATE.snapshot()
    finally:
        local_gui.STATE.update(running=False)
    assert snap["phase"] == "failed" and snap["running"] is False
    assert snap["results"] == []
    assert snap["internet"]["reachable"] is False
    assert "برقرار نیست" in snap["error"]
    assert calls == []                       # candidates never fetched, nothing marked dead


def test_run_job_discards_failed_batch_when_local_internet_slows_mid_run(monkeypatch):
    from proxgate import local_probe
    local_gui.STOP_EVENT.clear()
    checks = []
    reports = []

    def fake_check(**kwargs):
        checks.append(kwargs)
        if len(checks) == 1:
            return _ok_internet(**kwargs)
        if not kwargs.get("measure_speed", True):
            return _ok_internet(**kwargs)
        return {
            "checked": True, "checking": False, "reachable": True,
            "latency_ms": 200.0, "speed_mbps": 0.05, "required_mbps": kwargs.get("required_mbps", 0),
            "sufficient": False, "warning": "",
            "error": "سرعت اینترنت سیستم شما 0.05 Mbps ... کمتر است",
        }

    def fake_api(server, path, **kwargs):
        if path.startswith("/api/local/candidates"):
            return {"candidates": [{"tag": "x1", "profile": {}}],
                    "test_url": "https://x/204", "cf_ips": [], "total": 1}
        if path == "/api/local/results":
            reports.append(kwargs.get("body"))
            return {"last_run": {"tested": 1, "ok": 0}}
        raise AssertionError(path)

    def fake_probe(candidates, **kwargs):
        res = [{"tag": "x1", "ok": False, "connected": False}]
        kwargs["progress_cb"](res[0], 1, 1)
        return res

    monkeypatch.setattr(local_probe, "check_local_internet", fake_check)
    monkeypatch.setattr(local_probe, "api_request", fake_api)
    monkeypatch.setattr(local_probe, "download_binary", lambda *a, **k: "fake")
    monkeypatch.setattr(local_probe, "probe_candidates", fake_probe)
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi",
        "goal": "connected", "goal_count": 1, "max_total": 10, "limit": 2})
    try:
        local_gui.run_job(params, creds)
        snap = local_gui.STATE.snapshot()
    finally:
        local_gui.STATE.update(running=False)
    assert len(checks) == 2
    assert snap["phase"] == "failed" and snap["running"] is False
    assert reports == []                     # bad batch was not posted as dead configs
    assert snap["results"] == []             # discarded from live results
    assert snap["tested_total"] == 0 and snap["done"] == 0
    assert snap["internet"]["sufficient"] is False


def test_make_qr_svg_render_structure():
    svg = local_gui.make_qr_svg("vless://uuid@1.2.3.4:443?security=tls#test")
    assert svg.startswith(b"<svg")
    assert b'fill="#ffffff"' in svg and b'<path d="M' in svg
    assert b"</svg>" in svg
    with pytest.raises(ValueError):
        local_gui.make_qr_svg("")


def test_local_link_and_qr_endpoints_and_copy_qr_page_controls(monkeypatch):
    from proxgate import local_probe
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="tester")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % port
    old_creds = dict(local_gui.STATE.creds)
    old_params = dict(local_gui.STATE.params)
    seen = []

    def fake_api(server_url, path, **kwargs):
        seen.append((server_url, path))
        if "tag=missing" in path:
            raise RuntimeError("HTTP 404: config not found")
        return {"ok": True, "tag": "tag-ok", "raw": "vless://uuid@1.2.3.4:443?security=tls#ok"}

    monkeypatch.setattr(local_probe, "api_request", fake_api)
    try:
        with httpx.Client(base_url=base) as client:
            page = client.get("/").text
            for needle in ("btnCopyAll", "qrOverlay", "copySingleConfig",
                           "openQrModal", "copyAllConfigs", "api/qr", "btnQrCopy"):
                assert needle in page
            local_gui.STATE.update(creds={}, params={})
            assert client.get("/api/link?tag=tag-ok").status_code == 400  # no run yet
            local_gui.STATE.update(
                creds={"server": "https://example.test/proxgate", "token": "t",
                       "user": "admin", "password": ""},
                params={"server": "https://example.test/proxgate", "client": "tester",
                        "network": "wifi"})
            link = client.get("/api/link?tag=tag-ok")
            assert link.status_code == 200
            assert link.json()["raw"] == "vless://uuid@1.2.3.4:443?security=tls#ok"
            qr = client.get("/api/qr?tag=tag-ok")
            assert qr.status_code == 200
            assert qr.headers["Content-Type"].startswith("image/svg+xml")
            assert qr.content.startswith(b"<svg") and b"<path" in qr.content
            missing = client.get("/api/link?tag=missing")
            assert missing.status_code == 404
            assert "کانفیگ در سرور پیدا نشد" in missing.json()["error"]
            assert client.get("/api/link").status_code == 400
            assert client.get("/api/qr").status_code == 400
            blocked = client.get("/api/link?tag=tag-ok", headers={"Host": "evil.example"})
            assert blocked.status_code == 403
    finally:
        local_gui.STATE.update(creds=old_creds, params=old_params)
        server.shutdown()
        server.server_close()


def test_parse_start_request_retest_previous_flag():
    params, _ = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi",
        "retest_previous": True})
    assert params["retest_previous"] is True
    params2, _ = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi"})
    assert params2["retest_previous"] is False


def test_run_job_retests_previous_successful_configs_and_reports_removed(monkeypatch):
    from proxgate import local_probe
    local_gui.STOP_EVENT.clear()
    calls = {"candidates": [], "reports": []}

    def fake_api(server, path, **kwargs):
        if path.startswith("/api/local/results?only=success"):
            return {"ok": True, "results": [
                {"tag": "old-a", "ok": True, "tested_epoch": 100.0},
                {"tag": "old-b", "ok": True, "tested_epoch": 90.0},
            ], "summary": {"tested": 2, "ok": 2}}
        if path.startswith("/api/local/retest_candidates"):
            calls["candidates"].append(path)
            if len(calls["candidates"]) == 1:
                return {"ok": True, "total_success": 2, "total": 2,
                        "test_url": "https://x/204", "cf_ips": [],
                        "candidates": [{"tag": "old-a", "profile": {}},
                                       {"tag": "old-b", "profile": {}}]}
            return {"ok": True, "total_success": 2, "total": 0, "cf_ips": [],
                    "candidates": []}
        if path == "/api/local/results":
            calls["reports"].append(kwargs.get("body"))
            return {"last_run": {"tested": 2, "ok": 1}}
        raise AssertionError(path)

    def fake_probe(candidates, **kwargs):
        res = [
            {"tag": "old-a", "ok": True, "connected": True, "fast": True},
            {"tag": "old-b", "ok": False, "connected": False},
        ]
        cb = kwargs["progress_cb"]
        for i, item in enumerate(res):
            cb(item, i + 1, len(res))
        return res

    monkeypatch.setattr(local_probe, "check_local_internet", lambda **kw: _ok_internet(**kw))
    monkeypatch.setattr(local_probe, "api_request", fake_api)
    monkeypatch.setattr(local_probe, "download_binary", lambda *a, **k: "fake")
    monkeypatch.setattr(local_probe, "probe_candidates", fake_probe)
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi",
        "retest_previous": True, "limit": 2, "max_total": 10})
    try:
        local_gui.run_job(params, creds)
        snap = local_gui.STATE.snapshot()
    finally:
        local_gui.STATE.update(running=False)
    assert snap["phase"] == "done" and snap["mode"] == "retest"
    assert snap["retest_total"] == 2 and snap["retest_done"] == 2
    assert snap["retest_ok"] == 1
    assert snap["tested_total"] == 2
    assert "2 کانفیگ تست شد" in snap["message"]
    assert "1 سالم ماند" in snap["message"]
    assert "1 ناموفق" in snap["message"]
    assert len(calls["candidates"]) == 2
    assert "before=100.001" in calls["candidates"][0]
    assert len(calls["reports"]) == 1
    assert len(calls["reports"][0]["results"]) == 2


def test_run_job_retest_without_previous_success_is_clean_noop(monkeypatch):
    from proxgate import local_probe
    local_gui.STOP_EVENT.clear()
    fetched = []

    def fake_api(server, path, **kwargs):
        if path.startswith("/api/local/results?only=success"):
            return {"ok": True, "results": [], "summary": {}}
        fetched.append(path)
        raise AssertionError(path)

    monkeypatch.setattr(local_probe, "check_local_internet", lambda **kw: _ok_internet(**kw))
    monkeypatch.setattr(local_probe, "api_request", fake_api)
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi",
        "retest_previous": True})
    try:
        local_gui.run_job(params, creds)
        snap = local_gui.STATE.snapshot()
    finally:
        local_gui.STATE.update(running=False)
    assert snap["phase"] == "done" and snap["mode"] == "retest"
    assert "کانفیگ موفق قبلی" in snap["message"]
    assert fetched == []


def test_local_previous_endpoint_loads_saved_success_and_enables_copy(monkeypatch):
    from proxgate import local_probe
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="tester")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % port
    old_creds = dict(local_gui.STATE.creds)
    old_params = dict(local_gui.STATE.params)
    seen = []

    def fake_api(server_url, path, **kwargs):
        seen.append((server_url, path, kwargs.get("token")))
        if path.startswith("/api/local/results?only=success"):
            return {"ok": True, "profile": "tester::wifi",
                    "summary": {"tested": 2, "ok": 1, "connected": 1},
                    "results": [{"tag": "old-a", "ok": True, "connected": True,
                                 "speed_mbps": 5.0, "tested_epoch": 100.0}]}
        if path.startswith("/api/local/link"):
            return {"ok": True, "tag": "old-a", "raw": "vless://old-a@1.2.3.4:443#a"}
        raise AssertionError(path)

    monkeypatch.setattr(local_probe, "api_request", fake_api)
    try:
        local_gui.STATE.update(creds={}, params={})
        with httpx.Client(base_url=base) as client:
            page = client.get("/").text
            for needle in ("previousCard", "btnRetestPrev", "btnLoadPrev",
                           "renderPrevious", "loadPrevious", "retest_previous"):
                assert needle in page
            need_profile = client.get(
                "/api/previous?server=https://example.test/proxgate&token=tok&network=wifi")
            assert need_profile.status_code == 200 and need_profile.json()["needs_profile"] is True
            bad_server = client.get("/api/previous?server=http://example.test/x&token=t&client=c&network=wifi")
            assert bad_server.status_code == 400
            res = client.get("/api/previous?server=https://example.test/proxgate&token=tok&client=tester&network=wifi")
            assert res.status_code == 200
            data = res.json()
            assert data["ok"] is True and len(data["results"]) == 1
            assert data["results"][0]["tag"] == "old-a"
            assert seen[0][1].endswith("only=success&client=tester&network=wifi")
            # loading previous results also sets local creds so copy/QR work before a new run
            link = client.get("/api/link?tag=old-a")
            assert link.status_code == 200 and link.json()["raw"].startswith("vless://old-a@")
            blocked = client.get("/api/previous?server=https://example.test/proxgate",
                                 headers={"Host": "evil.example"})
            assert blocked.status_code == 403
    finally:
        local_gui.STATE.update(creds=old_creds, params=old_params)
        server.shutdown()
        server.server_close()


def test_resources_endpoint_and_page_controls(monkeypatch):
    started = []

    class FakeMonitor:
        def ensure_started(self):
            started.append(True)
            return True

        def snapshot(self):
            return {
                "available": True, "pid": 4242, "samples": 3, "checked_at": 1.0,
                "process": {"rss_mb": 42.5, "peak_rss_mb": 55.0, "cpu_percent": 12.5,
                            "peak_cpu_percent": 30.0, "children": 1,
                            "rss_percent": 0.5},
                "system": {"cpu_total_percent": 20.0, "memory_used_percent": 40.0,
                           "memory_total_mb": 8192.0, "memory_used_mb": 3277.0,
                           "memory_available_mb": 4915.0, "logical_cpus": 4},
                "breakdown": [
                    {"key": "main", "label": "برنامهٔ اصلی", "count": 1,
                     "pids": [4242], "rss_mb": 30.0, "cpu_percent": 10.0},
                    {"key": "singbox", "label": "sing-box", "count": 1,
                     "pids": [4243], "rss_mb": 12.5, "cpu_percent": 2.5},
                ],
            }

    monkeypatch.setattr(local_gui, "RESOURCE_MONITOR", FakeMonitor())
    monkeypatch.setitem(local_gui.GEMINI_INFO, "browser", True)
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="tester")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(base_url="http://127.0.0.1:%d" % port) as client:
            page = client.get("/").text
            for needle in ("resourceCard", "resRamText", "resCpuText", "resEstimateText",
                           "resEstimateReasons", "resGuide", "pollResources", "renderResources",
                           "resDetails", '<details class="res-details" id="resDetails">'):
                assert needle in page
            assert '<details class="res-details" id="resDetails" open' not in page
            # Explanations live inside the collapsed dropdown, not above it.
            detail_pos = page.index('id="resDetails"')
            assert page.index('id="resEstimateBadge"') > detail_pos
            assert page.index('id="resBreakdown"') > detail_pos
            assert page.index('id="resGuide"') > detail_pos
            assert page.index('id="resNote"') > detail_pos
            res = client.get("/api/resources?limit=200&concurrency=8&timeout=60"
                             "&goal=fast_gemini&max_total=2000&speed_bytes=5000000")
            assert res.status_code == 200
            data = res.json()
            assert data["ok"] is True and data["available"] is True
            assert data["process"]["rss_mb"] == 42.5
            assert data["estimate"]["level"] == "high"
            assert data["estimate"]["label"] == "زیاد"
            assert any("limit" in r or "۲۰۰" in r or "200" in r
                       for r in data["estimate"]["reasons"])
            assert len(data["guide"]) >= 6
            lightweight = client.get("/api/resources?limit=20&concurrency=1&timeout=5"
                                     "&goal=connected&max_total=100&speed_bytes=500000")
            assert lightweight.json()["estimate"]["level"] == "low"
            proxy = client.get("/api/resources?mode=proxy&pxLimit=100&pxConcurrency=8")
            assert proxy.json()["estimate"]["mode"] == "proxy"
            assert proxy.json()["estimate"]["level"] == "low"
            assert started
            blocked = client.get("/api/resources", headers={"Host": "evil.example"})
            assert blocked.status_code == 403
    finally:
        server.shutdown()
        server.server_close()


def test_export_items_and_previous_success_export_endpoints_and_page_controls(monkeypatch):
    from proxgate import local_probe
    import io as _io
    import zipfile as _zipfile

    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="tester")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % port
    old_creds = dict(local_gui.STATE.creds)
    old_params = dict(local_gui.STATE.params)
    seen = []

    def fake_api(server_url, path, **kwargs):
        seen.append(path)
        if path.startswith("/api/local/export-items"):
            return {"ok": True, "count": 1, "category": "success",
                    "items": [{"tag": "old-1", "scheme": "vless",
                               "server": "1.2.3.4", "port": 443,
                               "raw": "vless://u@1.2.3.4:443?security=tls#old-1",
                               "speed_mbps": 4.5, "latency_ms": 80.0,
                               "connected": True, "fast": True, "country": "DE"}]}
        if "/api/local/export?" in path and "category=success" in path:
            if "format=base64" in path:
                return {"ok": True, "count": 1, "content": "dmxlc3M6Ly91QDEuMi4zLjQ6NDQzP3NlY3VyaXR5PXRscw=="}
            return {"ok": True, "count": 1,
                    "content": "vless://u@1.2.3.4:443?security=tls#old-1\n"}
        raise AssertionError(path)

    monkeypatch.setattr(local_probe, "api_request", fake_api)
    try:
        with httpx.Client(base_url=base) as client:
            page = client.get("/").text
            for needle in ("textOverlay", "openTextModal", "btnTextCopyAll",
                           "btnPrevText", "btnPrevCopyAll", "btnPrevPlain",
                           "btnPrevSub", "btnPrevZip", "textList", "api/export-items"):
                assert needle in page, needle
            local_gui.STATE.update(creds={}, params={})
            assert client.get("/api/export-items?category=success").status_code == 400
            assert client.get("/api/export-previous-all").status_code == 400
            local_gui.STATE.update(
                creds={"server": "https://example.test/proxgate", "token": "t",
                       "user": "admin", "password": ""},
                params={"server": "https://example.test/proxgate", "client": "tester",
                        "network": "wifi"})
            res = client.get("/api/export-items?category=success")
            assert res.status_code == 200
            data = res.json()
            assert data["ok"] is True and data["count"] == 1
            assert data["items"][0]["tag"] == "old-1"
            assert any("category=success" in p and "client=tester" in p for p in seen)
            zres = client.get("/api/export-previous-all")
            assert zres.status_code == 200
            assert zres.headers["Content-Type"] == "application/zip"
            with _zipfile.ZipFile(_io.BytesIO(zres.content)) as zf:
                names = sorted(zf.namelist())
                assert names == ["previous-successful-sub.txt", "previous-successful.txt"]
                assert "security=tls#old-1" in zf.read("previous-successful.txt").decode()
    finally:
        local_gui.STATE.update(creds=old_creds, params=old_params)
        server.shutdown()
        server.server_close()
