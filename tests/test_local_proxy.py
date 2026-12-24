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
        "force": True, "full_probe": False,
    })
    assert params["server"] == "https://panel.test/proxgate"
    assert params["client"] == "laptop1"
    assert params["network"] == "irancell"
    assert params["limit"] == 40 and params["concurrency"] == 4
    assert params["timeout_s"] == 1.5 and params["tls_probe"] is True
    assert params["force"] is True and params["full_probe"] is False
    assert auth["server"] == params["server"]

    defaults, _ = local_gui.parse_proxy_start_request({
        "server": "https://panel.test/proxgate", "network": "wifi"})
    assert defaults["client"] == "local" and defaults["limit"] == 100
    assert defaults["concurrency"] == 8 and defaults["timeout_s"] == 4.0
    assert defaults["full_probe"] is True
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
             "secret": "ee" + "aa" * 16 + b"example.com".hex(),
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
                   "pxSubtabs", "pxPaneTest", "pxPaneCatalog", "pxPaneExports",
                   "pxFullProbe", "btnPxExportCopy", "btnPxExportDownload",
                   "pxExportScope", "pxExportFormat", "SPEED TEST",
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
        assert kwargs["full_probe"] is True
        kwargs["progress_cb"]({"ok": True, "telegram_ok": True, "tls_ok": None}, 1, 1)
        return [{"id": "p1", "server": "proxy.example", "kind": "mtproto",
                 "secret_type": "plain", "source_verified": True,
                 "ok": True, "latency_ms": 42.0, "tls_ok": None,
                 "tls_latency_ms": None, "telegram_ok": True, "rtt_ms": 30.0,
                 "speed_ms": 72.0, "level": "dc", "telegram_error": "",
                 "error": "", "tls_error": "", "at": 1.0}]

    monkeypatch.setattr(local_probe, "api_request", fake_api)
    monkeypatch.setattr(local_probe, "probe_proxy_candidates", fake_probe)
    monkeypatch.setattr(local_gui, "fetch_public_probe_token", lambda server: "tok-auto")
    old_state = {k: local_gui.PROXY_STATE.get(k) for k in
                 ("running", "phase", "message", "error", "total", "done", "ok",
                  "tls_ok", "telegram_ok", "results", "params", "last_run")}
    old_creds = dict(local_gui.STATE.creds)
    local_gui.STATE.update(creds={})
    local_gui.PROXY_STOP_EVENT.clear()
    with local_gui.PROXY_LOCK:
        local_gui.PROXY_STATE.update({
            "running": False, "phase": "idle", "message": "آماده", "error": "",
            "total": 0, "done": 0, "ok": 0, "tls_ok": 0, "telegram_ok": 0,
            "results": [], "params": {}, "last_run": None})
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
            assert snap["telegram_ok"] == 1
            assert snap["fastest_ms"] == 72.0 and snap["avg_speed_ms"] == 72.0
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


def test_local_probe_protocol_matches_telegram_proxy_and_wire_vectors():
    from proxgate import telegram_proxy as tp
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d7781"
                        "1f352c073b6108d72d9810a30914dff4")
    iv = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    plain = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    assert local_probe._AesCtr(key, iv).process(plain).hex() == "601ec313775789a5b7a7f504bbf3d228"
    rnd_hello = lambda n: bytes((i * 7 + 3) % 256 for i in range(n))
    h1, d1 = local_probe.build_faketls_client_hello(
        key[:16], b"example.com", now=1700000000, rnd=rnd_hello)
    h2, d2 = tp.build_faketls_client_hello(
        key[:16], b"example.com", now=1700000000, rnd=rnd_hello)
    assert h1 == h2 and d1 == d2 and len(h1) == 517
    rnd_head = lambda n: bytes((i * 11 + 1) % 256 for i in range(n))
    a = local_probe.build_obfuscated_header(key[:16], True, 2, rnd=rnd_head)
    b = tp.build_obfuscated_header(key[:16], True, 2, rnd=rnd_head)
    assert a[0] == b[0] and a[1].process(b"hello") == b[1].process(b"hello")
    assert local_probe.build_req_pq_multi(b"\x01" * 16) == tp.build_req_pq_multi(b"\x01" * 16)


def _start_fake_sync_proxy(secret_hex):
    import hashlib
    import hmac
    import struct
    from proxgate import telegram_proxy as tp
    parts = tp._secret_protocol_parts(secret_hex)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def recv_exact(conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    def read_rec(conn):
        hdr = recv_exact(conn, 5)
        ln = struct.unpack(">H", hdr[3:5])[0]
        return hdr, recv_exact(conn, ln)

    def serve_conn(conn):
        conn.settimeout(2.0)
        try:
            if parts["tls"]:
                _h, hello = read_rec(conn)
                cdigest = hello[6:38]
                h2 = b"\x14\x03\x03\x00\x01\x01"
                p1_zero = bytes(64)
                h1_hdr = b"\x16\x03\x03" + struct.pack(">H", 64)
                h3_hdr = b"\x17\x03\x03" + struct.pack(">H", 16)
                resp_zero = h1_hdr + p1_zero + h2 + h3_hdr + bytes(16)
                zeroed = resp_zero[:11] + b"\x00" * 32 + resp_zero[43:]
                digest = hmac.new(parts["key"], cdigest + zeroed, hashlib.sha256).digest()
                p1 = bytearray(p1_zero)
                p1[6:38] = digest
                conn.sendall(h1_hdr + bytes(p1) + h2 + h3_hdr + bytes(16))
                rec = read_rec(conn)
                if rec[0][0] == 0x14:
                    rec = read_rec(conn)
                payload = rec[1]
                h56 = payload[:56]
                dec = tp._AesCtr(hashlib.sha256(h56[8:40] + parts["key"]).digest(), h56[40:56])
                dec.process(b"\x00" * 64)
                frame = dec.process(payload[64:])
            else:
                payload = recv_exact(conn, 64)
                h56 = payload[:56]
                dec = tp._AesCtr(hashlib.sha256(h56[8:40] + parts["key"]).digest(), h56[40:56])
                dec.process(b"\x00" * 64)
                buf = bytearray()
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf.extend(dec.process(chunk))
                    if len(buf) >= 4:
                        ln_g = struct.unpack("<I", buf[:4])[0]
                        if len(buf) >= 4 + ln_g:
                            break
                frame = struct.pack("<I", ln_g) + bytes(buf[4:4 + ln_g])
            ln = struct.unpack("<I", frame[:4])[0]
            body = frame[4:4 + ln]
            nonce = body[24:40]
            dec_key = hashlib.sha256(h56[24:56][::-1] + parts["key"]).digest()
            dec_iv = h56[8:24][::-1]
            data = (b"\x00" * 8 + b"\x00" * 8 + struct.pack("<i", 36)
                    + struct.pack("<I", tp._RES_PQ) + nonce + bytes(60))
            out = struct.pack("<I", len(data)) + data
            enc = tp._AesCtr(dec_key, dec_iv).process(out)
            if parts["tls"]:
                conn.sendall(b"\x17\x03\x03" + struct.pack(">H", len(enc)) + enc)
            else:
                conn.sendall(enc)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            serve_conn(conn)

    threading.Thread(target=loop, daemon=True).start()

    def close():
        stop.set()
        try:
            srv.close()
        except Exception:
            pass

    return port, close


def test_local_probe_full_mtproto_success_plain_secure_and_faketls(monkeypatch):
    plain = "104462821249bd7ac519130220c25d09"
    secure = "dd" + plain
    fake = "ee" + "aa" * 16 + b"www.example.com".hex()
    monkeypatch.setattr(local_probe, "proxy_target_block_reason", lambda host: "")
    for secret, stype in ((plain, "plain"), (secure, "secure"), (fake, "fake_tls")):
        port, close = _start_fake_sync_proxy(secret)
        try:
            cand = {"id": "x", "server": "127.0.0.1", "port": port, "secret": secret,
                    "secret_type": stype, "sni": "www.example.com" if stype == "fake_tls" else ""}
            res = local_probe.probe_proxy_endpoint(cand, timeout_s=2.0, full_probe=True)
            assert res["ok"] is True and res["telegram_ok"] is True and res["level"] == "dc"
            assert res["speed_ms"] is not None and res["rtt_ms"] is not None
            if stype == "fake_tls":
                assert res["tls_ok"] is True and res["tls_latency_ms"] is not None
            else:
                assert res["tls_ok"] is None
        finally:
            close()


def test_proxy_api_forwards_account_session_token(monkeypatch):
    seen = {}

    def fake_api(server, path, **kwargs):
        seen.update(kwargs)
        seen["path"] = path
        return {"ok": True}

    monkeypatch.setattr(local_probe, "api_request", fake_api)
    local_gui._proxy_api(
        {"server": "https://panel.test/proxgate", "token": "tok",
         "account_token": "acct-session"},
        "/api/local/proxies/catalog?client=me")
    assert seen["user_token"] == "acct-session"
    assert seen["path"].startswith("/api/local/proxies/catalog")
