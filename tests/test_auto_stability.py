"""Auto-speed adaptation and connection-stability feature tests."""
from proxgate import local_gui, local_probe


def test_adaptive_speed_targets_follow_current_internet_speed():
    slow = local_probe.adaptive_speed_targets(0.2)
    assert slow["known"] is True
    assert 0.01 <= slow["min_speed_mbps"] <= 0.2
    assert slow["min_speed_mbps"] < slow["fast_mbps"] <= 0.2
    assert slow["speed_sample_s"] == 4.0
    assert slow["speed_min_bytes"] == 4096 or slow["speed_min_bytes"] <= 65536

    fast = local_probe.adaptive_speed_targets(50.0)
    assert fast["known"] is True
    assert fast["min_speed_mbps"] == 0.5
    assert fast["fast_mbps"] == 10.0
    assert fast["speed_sample_s"] == 2.0

    unknown = local_probe.adaptive_speed_targets(None)
    assert unknown["known"] is False
    assert unknown["min_speed_mbps"] == 0.05
    assert unknown["fast_mbps"] == 0.25
    assert unknown["speed_sample_s"] == 4.0
    assert unknown["speed_min_bytes"] == 4096

    # Targets never exceed the measured line speed even on very slow links.
    for speed in (0.02, 0.05, 0.1, 0.3, 0.8, 2.0, 10.0, 100.0):
        t = local_probe.adaptive_speed_targets(speed)
        assert t["min_speed_mbps"] <= speed
        assert t["fast_mbps"] <= speed
        assert t["min_speed_mbps"] < t["fast_mbps"] or speed <= 0.02


def test_stability_verdict_requires_consistent_success():
    assert local_probe.stability_verdict(3, 3) == (True, 3)
    assert local_probe.stability_verdict(2, 3)[0] is False
    assert local_probe.stability_verdict(4, 4) == (True, 4)
    assert local_probe.stability_verdict(3, 4)[0] is False
    assert local_probe.stability_verdict(4, 5) == (True, 4)
    assert local_probe.stability_verdict(5, 5) == (True, 4)
    assert local_probe.stability_verdict(0, 1)[0] is False


def _fake_proxy(responses):
    calls = {"count": {}}

    def fake(proxy_host, proxy_port, url, timeout_s, max_bytes=0, max_time_s=None):
        idx = calls["count"].get(url, 0)
        calls["count"][url] = idx + 1
        seq = responses[url]
        if callable(seq):
            return seq(idx, proxy_host, proxy_port, timeout_s, max_bytes, max_time_s)
        return seq[idx] if isinstance(seq, list) and idx < len(seq) else seq

    return fake, calls


def test_run_checks_stability_flags_intermittent_and_allows_low_speed(monkeypatch):
    test_url = "https://test.local/generate_204"
    speed_url = "https://speed.local/down"
    base_ok = {"status": 204, "error": "", "body": b"", "bytes": 0,
               "elapsed_s": 0.05, "partial": False, "capped": False}
    base_timeout = {"status": 0, "error": "timeout", "body": b"", "bytes": 0,
                    "elapsed_s": 0.1, "partial": False, "capped": False}
    speed_reply = {"status": 200, "error": "", "body": b"x" * 100,
                   "bytes": 50000, "elapsed_s": 1.0, "partial": False, "capped": True}

    flaky, _ = _fake_proxy({
        test_url: [base_ok, base_ok, base_timeout],
        speed_url: speed_reply,
        local_probe.TRACE_URL: {"status": 200, "error": "", "body": b"loc=DE\ncolo=FRA\n",
                                "bytes": 16, "elapsed_s": 0.1, "partial": False, "capped": False},
        local_probe.GOOGLE_URL: base_ok,
        local_probe.GEMINI_API_URL: {"status": 400, "error": "", "body": b"", "bytes": 0,
                                     "elapsed_s": 0.05, "partial": False, "capped": False},
    })
    monkeypatch.setattr(local_probe, "proxy_fetch", flaky)
    res = local_probe._run_checks_on_port(
        {"tag": "t1", "server": "1.2.3.4", "port": 443, "scheme": "vless"},
        12345, test_url=test_url, timeout_s=1.0, speed_url=speed_url,
        speed_min_bytes=4096, min_speed_mbps=0.5, fast_mbps=1.5,
        stability_attempts=3, stability_interval_s=0, gemini_check="off")
    assert res["ok"] is True
    assert res["connected"] is False             # 0.4 Mbps is below min_speed
    assert res["stable"] is False                # 2/3 probes succeeded
    assert res["stability_attempts"] == 3
    assert res["stability_success"] == 2
    assert res["stability_ratio"] == 0.667
    assert res["stability_errors"] == ["timeout"]
    assert res["speed_mbps"] == 0.4

    # Same slow config, but all three probes succeed -> stable even below min_speed.
    steady, _ = _fake_proxy({
        test_url: base_ok,
        speed_url: speed_reply,
        local_probe.TRACE_URL: {"status": 200, "error": "", "body": b"loc=DE\ncolo=FRA\n",
                                "bytes": 16, "elapsed_s": 0.1, "partial": False, "capped": False},
        local_probe.GOOGLE_URL: base_ok,
        local_probe.GEMINI_API_URL: {"status": 400, "error": "", "body": b"", "bytes": 0,
                                     "elapsed_s": 0.05, "partial": False, "capped": False},
    })
    monkeypatch.setattr(local_probe, "proxy_fetch", steady)
    res2 = local_probe._run_checks_on_port(
        {"tag": "t2", "server": "1.2.3.4", "port": 443, "scheme": "vless"},
        12345, test_url=test_url, timeout_s=1.0, speed_url=speed_url,
        speed_min_bytes=4096, min_speed_mbps=0.5, fast_mbps=1.5,
        stability_attempts=3, stability_interval_s=0, gemini_check="off")
    assert res2["connected"] is False and res2["stable"] is True
    assert res2["stability_success"] == 3 and res2["stability_ratio"] == 1.0
    assert res2["stability_jitter_ms"] == 0.0


def test_parse_start_request_auto_speed_and_stability_controls():
    params, _ = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "a", "network": "wifi"})
    assert params["auto_speed"] is False
    assert params["stability_attempts"] == local_probe.STABILITY_ATTEMPTS
    assert params["stability_interval_s"] == local_probe.STABILITY_INTERVAL_S
    assert params["speed_min_bytes"] == 65536

    params2, _ = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "a", "network": "wifi",
        "auto_speed": True, "stability_attempts": "5", "stability_interval": "0.2",
        "speed_min_bytes": "4096", "goal": "stable"})
    assert params2["auto_speed"] is True
    assert params2["stability_attempts"] == 5
    assert params2["stability_interval_s"] == 0.2
    assert params2["speed_min_bytes"] == 4096
    assert params2["goal"] == "stable"
    assert local_gui.result_matches_goal({"ok": True, "stable": True}, "stable") is True
    assert local_gui.result_matches_goal({"ok": True, "connected": True, "stable": False}, "stable") is False


def test_saved_settings_roundtrip_auto_speed_bool(tmp_path):
    local_gui.save_saved_settings(str(tmp_path), {
        "server": "https://panel.test/proxgate", "auto_speed": True,
        "stability_attempts": 4, "stability_interval": 0.4, "speed_min_bytes": 8192,
    })
    loaded = local_gui.load_saved_settings(str(tmp_path))
    assert loaded["auto_speed"] is True
    assert loaded["stability_attempts"] == 4
    assert loaded["stability_interval"] == 0.4
    assert loaded["speed_min_bytes"] == 8192


def test_run_job_auto_speed_derives_effective_targets(monkeypatch):
    local_gui.STOP_EVENT.clear()
    from proxgate import local_probe as lp

    internet = {
        "checked": True, "checking": False, "reachable": True, "latency_ms": 30.0,
        "speed_mbps": 0.4, "speed_bytes": 200_000, "speed_error": "",
        "speed_skipped": False, "required_mbps": 0, "sufficient": True,
        "warning": "", "error": "", "tested_url": "", "checked_at": 1.0,
    }
    monkeypatch.setattr(lp, "check_local_internet", lambda **kw: dict(internet))
    monkeypatch.setattr(lp, "download_binary", lambda *a, **k: "fake-sing-box")
    probe_kwargs = []

    def fake_api(server, path, **kwargs):
        if path.startswith("/api/local/candidates"):
            return {"candidates": [{"tag": "a1", "profile": {}}], "test_url": "https://x/204",
                    "cf_ips": [], "total": 1}
        if path == "/api/local/results":
            return {"last_run": {"tested": 1, "ok": 1}}
        raise AssertionError(path)

    def fake_probe(candidates, **kwargs):
        probe_kwargs.append(kwargs)
        res = [{"tag": "a1", "ok": True, "connected": True, "fast": False,
                "stable": True, "google_ok": True, "gemini_ok": False}]
        kwargs["progress_cb"](res[0], 1, 1)
        return res

    monkeypatch.setattr(lp, "api_request", fake_api)
    monkeypatch.setattr(lp, "probe_candidates", fake_probe)
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi",
        "goal": "connected", "goal_count": 1, "max_total": 10, "limit": 1,
        "auto_speed": True})
    try:
        local_gui.run_job(params, creds)
        snap = local_gui.STATE.snapshot()
    finally:
        local_gui.STATE.update(running=False, creds={}, params={}, phase="idle",
                               results=[], summary={}, internet={"checked": False,
                               "checking": False, "reachable": None})
    expected = lp.adaptive_speed_targets(0.4)
    assert probe_kwargs and probe_kwargs[0]["min_speed_mbps"] == expected["min_speed_mbps"]
    assert probe_kwargs[0]["fast_mbps"] == expected["fast_mbps"]
    assert probe_kwargs[0]["speed_sample_s"] == expected["speed_sample_s"]
    assert probe_kwargs[0]["speed_min_bytes"] == expected["speed_min_bytes"]
    assert probe_kwargs[0]["stability_attempts"] == local_probe.STABILITY_ATTEMPTS
    assert snap["phase"] == "done" and snap["goal_reached"] is True
    assert snap["internet"]["adaptive"]["min_speed_mbps"] == expected["min_speed_mbps"]
