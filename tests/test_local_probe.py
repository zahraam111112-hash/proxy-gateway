"""Local probe support: raw link rewrite, binaries cache and agent helpers."""
import base64
import json
import socket
import threading

import pytest

from proxgate import binaries, local_probe
from proxgate.cloudflare import make_cf_link
from proxgate.links import parse_link, parse_many, rewrite_endpoint


def test_parse_many_keeps_the_original_raw_line():
    line = "vless://u@1.2.3.4:443?security=tls&sni=a.com#a"
    link = parse_link(line)
    assert link.raw == line
    links, _ = parse_many("# c\n" + line + "\n")
    assert links[0].raw == line


def test_rewrite_endpoint_vless_keeps_query_and_fragment():
    raw = "vless://uuid-1@104.16.0.5:443?security=tls&sni=w.demo.workers.dev&type=ws#name"
    new = rewrite_endpoint(raw, "104.19.192.190", 8443)
    assert new.startswith("vless://uuid-1@104.19.192.190:8443?")
    assert "security=tls" in new and "sni=w.demo.workers.dev" in new
    assert new.endswith("#name")
    assert parse_link(new).server == "104.19.192.190"
    assert parse_link(new).port == 8443


def test_rewrite_endpoint_trojan():
    raw = "trojan://pass@1.2.3.4:443?sni=x.com#t"
    new = rewrite_endpoint(raw, "5.6.7.8", 443)
    assert new == "trojan://pass@5.6.7.8:443?sni=x.com#t"


def test_rewrite_endpoint_vmess():
    payload = {"v": "2", "ps": "n", "add": "1.2.3.4", "port": "443",
               "id": "abc", "net": "ws", "path": "/p", "tls": "tls"}
    raw = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    new = rewrite_endpoint(raw, "9.9.9.9", 2053)
    assert new.startswith("vmess://")
    decoded = json.loads(base64.b64decode(new[len("vmess://"):]))
    assert decoded["add"] == "9.9.9.9"
    assert decoded["port"] == 2053
    assert decoded["path"] == "/p"


def test_cf_rescue_rewrites_raw_link_too():
    raw = ("vless://u@104.16.0.5:443?security=tls&sni=w.demo.workers.dev"
           "&type=ws&host=w.demo.workers.dev&path=%2Fws#w")
    link = parse_link(raw)
    rescued = make_cf_link(link, "104.19.192.190")
    assert rescued.raw.startswith("vless://u@104.19.192.190:443?")
    assert "w.demo.workers.dev" in rescued.raw


def test_binaries_reject_unsupported_platform(tmp_path):
    with pytest.raises(ValueError):
        binaries.ensure_sing_box(str(tmp_path), "plan9", "amd64")
    assert binaries.binary_path(str(tmp_path), "windows", "amd64").endswith("sing-box-windows-amd64.exe")


def test_binaries_use_cached_file(tmp_path):
    path = binaries.binary_path(str(tmp_path), "linux", "amd64")
    import os
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(b"\0" * (1024 * 1024 + 1))
    assert binaries.ensure_sing_box(str(tmp_path), "linux", "amd64") == path


def test_agent_candidate_without_profile_fails_cleanly(tmp_path):
    res = local_probe.test_candidate(
        {"tag": "t", "server": "1.2.3.4", "port": 443},
        binary=str(tmp_path / "missing"), test_url="https://x/204",
        timeout_s=0.2, startup_s=0.2)
    assert res["ok"] is False
    assert "profile" in res["error"]


def test_http_via_proxy_connect_accepts_2xx():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        ok, why = local_probe.http_via_proxy_connect(
            "127.0.0.1", port, "http://example.com/generate_204", 2.0)
        assert ok is True, why
    finally:
        thread.join(timeout=2)
        server.close()


def test_http_via_proxy_connect_rejects_redirect():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: /x\r\n\r\n")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        ok, why = local_probe.http_via_proxy_connect(
            "127.0.0.1", port, "http://example.com/generate_204", 2.0)
        assert ok is False
        assert "redirect" in why
    finally:
        thread.join(timeout=2)
        server.close()


def test_proxy_fetch_reads_body_bytes_for_speed():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")
            conn.sendall(b"0123456789")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        res = local_probe.proxy_fetch(
            "127.0.0.1", port, "http://example.com/__down", 2.0, max_bytes=100)
        assert res["status"] == 200
        assert res["bytes"] == 10
        assert res["body"] == b"0123456789"
        assert res["elapsed_s"] > 0
    finally:
        thread.join(timeout=2)
        server.close()


def test_summarize_counts_categories():
    results = [
        {"ok": True, "connected": True, "fast": True, "google_ok": True, "gemini_ok": True},
        {"ok": True, "connected": False, "fast": False, "google_ok": None, "gemini_ok": None},
        {"ok": False},
    ]
    assert local_probe.summarize(results) == {
        "tested": 3, "ok": 2, "connected": 1, "fast": 1, "stable": 0,
        "good": 0, "google": 1, "gemini": 1,
        "sni_blocked": 0, "sni_ok": 0, "cf_variant": 0, "cf_variant_ok": 0,
    }


def test_trace_country_parsing():
    body = b"fl=1\nh=speed.cloudflare.com\nip=1.2.3.4\nloc=de\n"
    assert local_probe._trace_country(body) == "DE"
    assert local_probe._trace_country(b"nothing") == ""


def test_classify_local_sni_distinguishes_blocked_and_edge_down():
    assert local_probe.classify_local_sni([])["status"] == "skipped"
    ok = local_probe.classify_local_sni([
        {"ip": "104.16.0.1", "canary_ok": True, "sni_ok": False, "sni_error": "timeout"},
        {"ip": "104.16.0.2", "canary_ok": True, "sni_ok": True},
    ])
    assert ok["status"] == "ok" and ok["sni_ok"] is True and ok["sni_blocked"] is False
    assert ok["ip"] == "104.16.0.2"
    blocked = local_probe.classify_local_sni([
        {"ip": "104.16.0.1", "canary_ok": True, "sni_ok": False,
         "sni_error": "connection reset"},
    ])
    assert blocked["status"] == "blocked" and blocked["sni_blocked"] is True
    down = local_probe.classify_local_sni([
        {"ip": "104.16.0.1", "canary_ok": False, "sni_ok": False, "sni_error": "timeout"},
    ])
    assert down["status"] == "edge_unreachable" and down["sni_ok"] is None
    assert down["sni_blocked"] is False


def test_diagnose_sni_from_laptop_uses_canary_and_real_sni(monkeypatch):
    calls = []

    def fake_canary(ip, port, timeout_s):
        calls.append(("canary", ip))
        return True

    def fake_edge(ip, port, sni, host, path="/", timeout_s=2.0):
        calls.append(("real", ip, sni, host, port))
        if ip == "104.16.0.2":
            return {"ok": True, "status": 200, "error": "", "error_type": "", "latency_ms": 90.0}
        return {"ok": False, "status": 0, "error": "connection reset",
                "error_type": "reset", "latency_ms": 120.0}

    monkeypatch.setattr(local_probe, "_cached_canary", fake_canary)
    monkeypatch.setattr(local_probe, "edge_probe", fake_edge)
    blocked = local_probe.diagnose_sni_from_laptop(
        "w.demo.workers.dev", "w.demo.workers.dev", 443, ["104.16.0.1"], max_ips=1)
    assert blocked["status"] == "blocked" and blocked["sni_blocked"] is True
    assert calls[0] == ("canary", "104.16.0.1")
    assert calls[1][0] == "real" and calls[1][2] == "w.demo.workers.dev"

    calls.clear()
    ok = local_probe.diagnose_sni_from_laptop(
        "w.demo.workers.dev", "w.demo.workers.dev", 9999, ["104.16.0.1", "104.16.0.2"], max_ips=2)
    assert ok["status"] == "ok" and ok["sni_ok"] is True and len(ok["attempts"]) == 2
    # non-CF port normalises to 443
    real_calls = [c for c in calls if c[0] == "real"]
    assert real_calls[0][4] == 443


def test_apply_sni_diagnosis_marks_connected_cf_ok_and_failed_skipped(monkeypatch):
    result = {"ok": True, "cf_fronted": True, "sni_status": ""}
    cand = {"cf_fronted": True, "sni": "w.demo.workers.dev", "port": 443}
    out = local_probe._apply_sni_diagnosis(result, cand, [], 1.0)
    assert out["sni_ok"] is True and out["sni_status"] == "ok" and out["sni_blocked"] is False

    result2 = {"ok": False, "cf_fronted": False, "sni_status": ""}
    out2 = local_probe._apply_sni_diagnosis(result2, {}, [], 1.0)
    assert out2["sni_status"] == "skipped"


def test_agent_candidate_exposes_sni_and_clean_ip_fields(tmp_path):
    res = local_probe.test_candidate(
        {"tag": "vless-cf-1", "server": "104.19.192.190", "port": 443,
         "scheme": "vless", "cf_fronted": True, "cf_variant": True,
         "variant_of": "vless-base", "clean_ip": "104.19.192.190",
         "sni": "w.demo.workers.dev", "host": "w.demo.workers.dev"},
        binary=str(tmp_path / "missing"), test_url="https://x/204",
        timeout_s=0.2, startup_s=0.2)
    assert res["sni"] == "w.demo.workers.dev"
    assert res["cf_variant"] is True and res["clean_ip"] == "104.19.192.190"
    assert res["variant_of"] == "vless-base"


def test_auth_headers_supports_probe_token():
    headers = local_probe.auth_headers("admin", "pw", token="tok")
    assert headers["X-Probe-Token"] == "tok"
    assert "Authorization" not in headers
    basic = local_probe.auth_headers("admin", "pw")
    assert basic["Authorization"].startswith("Basic ")
    assert "X-Probe-Token" not in basic


def _make_cookie_db(profile_dir, names):
    import os
    import sqlite3
    db_dir = os.path.join(str(profile_dir), "Default", "Network")
    os.makedirs(db_dir, exist_ok=True)
    path = os.path.join(db_dir, "Cookies")
    conn = sqlite3.connect(path)
    conn.execute("create table cookies (host_key text, name text)")
    for name in names:
        conn.execute("insert into cookies values (?, ?)", (".google.com", name))
    conn.commit()
    conn.close()


def test_cookies_logged_in_requires_google_auth_cookie_pair(tmp_path):
    _make_cookie_db(tmp_path / "p1", ["SID", "SAPISID"])
    assert local_probe.cookies_logged_in(str(tmp_path / "p1")) is True
    _make_cookie_db(tmp_path / "p2", ["SID", "NID"])
    assert local_probe.cookies_logged_in(str(tmp_path / "p2")) is False
    assert local_probe.cookies_logged_in(str(tmp_path / "missing")) is False


def test_classify_gemini_dom_detects_region_block_phrase():
    dom = ("<html><body><div class='error'>Gemini isn’t currently supported in your country. "
           "Stay tuned!</div></body></html>")
    verdict, reason = local_probe.classify_gemini_dom(dom, True)
    assert verdict is False
    assert "region blocked" in reason or "location unavailable" in reason


def test_classify_gemini_dom_detects_location_unavailable():
    dom = ("<html><title>Google Gemini</title><body>"
           "<h1>This location is not available</h1></body></html>")
    verdict, reason = local_probe.classify_gemini_dom(dom, False)
    assert verdict is False
    assert "location" in reason


def test_classify_gemini_dom_detects_forbidden_403_page():
    dom = ("<html><title>Error 403 (Forbidden)!!1</title><body>"
           "403. That’s an error. Your client does not have permission to get URL "
           "/app/ from this server. That’s all we know.</body></html>")
    verdict, reason = local_probe.classify_gemini_dom(dom, False)
    assert verdict is False
    assert "forbidden" in reason


def test_classify_gemini_dom_guest_chat_page_is_ok_without_login():
    dom = ("<html><title>Google Gemini</title><body>"
           "<a href='https://gemini.google.com/signin'>Sign in</a>"
           " New chat <h1>Hi, I'm Gemini. Where should we start?</h1>"
           "<assistant-messages>" + ("content " * 400) + "</assistant-messages>"
           " Before you continue to Google </body></html>")
    verdict, reason = local_probe.classify_gemini_dom(dom, False)
    assert verdict is True
    assert reason == ""
    assert local_probe.classify_gemini_dom(dom, True)[0] is True


def test_classify_gemini_dom_generic_shell_without_chat_ui_is_unknown():
    dom = "<html><title>Google Gemini</title><body>" + ("Gemini app shell " * 300) + "</body></html>"
    verdict, reason = local_probe.classify_gemini_dom(dom, False)
    assert verdict is None
    assert "chat" in reason or "did not render" in reason


def test_classify_gemini_dom_challenge_is_unknown_not_ok():
    dom = "<html><title>Sign in - Google Accounts</title><body>unusual traffic " + ("x " * 2000) + "</body></html>"
    verdict, reason = local_probe.classify_gemini_dom(dom, True)
    assert verdict is None
    assert "challenge" in reason or "sign-in" in reason


def test_run_gemini_browser_uses_clean_guest_profile_and_cleans_up(monkeypatch):
    captured = {}

    class FakeProc:
        stdout = "<html><title>Google Gemini</title><body>ok</body></html>"
        returncode = 0

    def fake_run(args, **kwargs):
        captured["args"] = list(args)
        return FakeProc()

    monkeypatch.setattr(local_probe.subprocess, "run", fake_run)
    dom, err = local_probe.run_gemini_browser("chrome", None, 12345, timeout_s=5)
    assert err == "" and "Google Gemini" in dom
    user_dir = next(a for a in captured["args"] if a.startswith("--user-data-dir="))
    profile = user_dir.split("=", 1)[1]
    assert "pg-gemini-guest-" in profile
    import os
    assert not os.path.exists(profile)
    assert any(a == "--dump-dom" for a in captured["args"])


def test_cdp_session_detection_parses_cookie_names():
    class FakeWS:
        def __init__(self, cookies):
            self.cookies = cookies
            self.sent = []

        def send_text(self, text):
            self.sent.append(text)

        def recv_message(self):
            import json
            return json.dumps({"id": json.loads(self.sent[-1])["id"],
                               "result": {"cookies": self.cookies}})

    ws = FakeWS([
        {"domain": ".google.com", "name": "SID"},
        {"domain": ".google.com", "name": "SAPISID"},
        {"domain": ".example.com", "name": "other"},
    ])
    assert local_probe._cdp_has_google_session(ws, 1) is True
    ws2 = FakeWS([{"domain": ".google.com", "name": "SID"}])
    assert local_probe._cdp_has_google_session(ws2, 1) is False


def test_hidden_process_kwargs_prevents_console_window():
    import os as _os
    import subprocess as _sp
    kw = local_probe._hidden_process_kwargs()
    if _os.name == "nt":
        assert kw.get("creationflags", 0) & getattr(_sp, "CREATE_NO_WINDOW", 0)
        assert kw.get("startupinfo") is not None
    else:
        assert kw == {}


def test_check_local_internet_offline(monkeypatch):
    monkeypatch.setattr(local_probe, "_direct_http_get",
                        lambda *a, **k: {"status": 0, "bytes": 0,
                                         "elapsed_s": 0.1, "error": "dns failed"})
    res = local_probe.check_local_internet(required_mbps=0.5)
    assert res["reachable"] is False and res["sufficient"] is False
    assert "برقرار نیست" in res["error"]


def test_check_local_internet_slow_and_fast(monkeypatch):
    calls = []

    def fake_get(url, timeout_s=6.0, max_bytes=0, max_time_s=None):
        calls.append((url, max_bytes))
        if max_bytes == 0:
            return {"status": 204, "bytes": 0, "elapsed_s": 0.05, "error": ""}
        return {"status": 200, "bytes": 100_000, "elapsed_s": 5.0, "error": ""}

    monkeypatch.setattr(local_probe, "_direct_http_get", fake_get)
    slow = local_probe.check_local_internet(required_mbps=2.0)
    assert slow["reachable"] is True and slow["speed_mbps"] == 0.16
    assert slow["sufficient"] is False
    assert "کمتر" in slow["error"]

    monkeypatch.setattr(local_probe, "_direct_http_get", lambda url, timeout_s=6.0,
                        max_bytes=0, max_time_s=None: (
                            {"status": 204, "bytes": 0, "elapsed_s": 0.05, "error": ""}
                            if max_bytes == 0 else
                            {"status": 200, "bytes": 1_000_000, "elapsed_s": 0.5, "error": ""}))
    fast = local_probe.check_local_internet(required_mbps=2.0)
    assert fast["reachable"] is True and fast["speed_mbps"] == 16.0
    assert fast["sufficient"] is True and fast["error"] == ""


def test_check_local_internet_quick_mode_skips_speed(monkeypatch):
    seen = []

    def fake_get(url, timeout_s=6.0, max_bytes=0, max_time_s=None):
        seen.append(max_bytes)
        return {"status": 204, "bytes": 0, "elapsed_s": 0.02, "error": ""}

    monkeypatch.setattr(local_probe, "_direct_http_get", fake_get)
    res = local_probe.check_local_internet(required_mbps=5.0, measure_speed=False)
    assert res["reachable"] is True and res["sufficient"] is True
    assert res["speed_skipped"] is True and res["speed_mbps"] is None
    assert seen == [0]
