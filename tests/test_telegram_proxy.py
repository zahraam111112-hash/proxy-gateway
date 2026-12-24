"""Telegram MTProto proxy parsing, probing, collection and storage tests."""
import asyncio
import json

import pytest

from proxgate import telegram_proxy as tp
from proxgate.store import Store

PLAIN_SECRET = "104462821249bd7ac519130220c25d09"
FAKE_SECRET = "ee" + "aefff5eff19784d7ccdc3da4e3f746f5" + b"www.example.com".hex()
SECURE_SECRET = "dd" + "104462821249bd7ac519130220c25d09"


def test_secret_info_classifies_plain_secure_and_faketls_sni():
    assert tp.secret_info(PLAIN_SECRET) == {"secret_type": "plain", "sni": ""}
    assert tp.secret_info(SECURE_SECRET)["secret_type"] == "secure"
    info = tp.secret_info(FAKE_SECRET)
    assert info == {"secret_type": "fake_tls", "sni": "www.example.com"}
    assert tp.secret_info("xyz")["secret_type"] == "invalid"


def test_parse_proxy_line_accepts_tg_and_tme_forms():
    tg = "tg://proxy?server=Example.COM&port=8443&secret=%s" % PLAIN_SECRET.upper()
    a = tp.parse_proxy_line(tg, source_name="feed", source_verified=True)
    assert a["server"] == "example.com"
    assert a["port"] == 8443
    assert a["secret"] == PLAIN_SECRET
    assert a["secret_type"] == "plain"
    assert a["link"].startswith("tg://proxy?")
    assert a["tme_link"].startswith("https://t.me/proxy?")
    assert a["source_names"] == ["feed"] and a["source_verified"] is True
    assert a["id"] == tp.proxy_id("example.com", 8443, PLAIN_SECRET)

    b = tp.parse_proxy_line(
        "https://t.me/proxy?secret=%s&port=443&server=1.2.3.4#frag" % FAKE_SECRET)
    assert b["server"] == "1.2.3.4" and b["port"] == 443
    assert b["secret_type"] == "fake_tls" and b["sni"] == "www.example.com"
    assert tp.parse_proxy_line("# comment") is None
    assert tp.parse_proxy_line("not a proxy line") is None


@pytest.mark.parametrize("line", [
    "tg://proxy?server=x.com&port=99999&secret=%s" % PLAIN_SECRET,
    "tg://proxy?server=x.com&port=443&secret=zzzz",
    "tg://proxy?server=&port=443&secret=%s" % PLAIN_SECRET,
    "tg://proxy?server=x.com&port=443&secret=%s" % ("ab" * 15),
])
def test_parse_proxy_line_rejects_malformed(line):
    with pytest.raises(ValueError):
        tp.parse_proxy_line(line)


def test_parse_proxy_line_ignores_non_proxy_url():
    assert tp.parse_proxy_line("https://t.me/socks?server=x.com&port=443") is None


def test_parse_text_source_dedupes_and_reports_errors():
    good = "tg://proxy?server=a.example&port=443&secret=%s" % PLAIN_SECRET
    text = "\n".join([
        "# header",
        "https://t.me/proxy?server=b.example&port=8443&secret=%s" % FAKE_SECRET,
        good,
        good,
        "tg://proxy?server=bad.example&port=0&secret=%s" % PLAIN_SECRET,
        "random text",
    ])
    records, errors = tp.parse_text_source(text, source_name="t", source_verified=True)
    assert {r["server"] for r in records} == {"a.example", "b.example"}
    assert len(errors) == 1 and "port" in errors[0]
    assert all(r["source_verified"] for r in records)


def test_parse_0xradikal_json_keeps_metadata_and_overrides_type():
    payload = json.dumps([
        {"server": "85.133.196.60", "port": 8443, "secret": PLAIN_SECRET,
         "type": "classic", "ip": "85.133.196.60", "country": "ir",
         "asn": None, "asn_org": None, "rtt_ms": 87, "uptime": 1.0,
         "checks": 92, "sources": ["argh94", "solispirit"]},
        {"server": "f.example", "port": 443, "secret": FAKE_SECRET,
         "type": "faketls", "country": "NL", "rtt_ms": 88.4},
        {"server": "s.example", "port": 443, "secret": SECURE_SECRET,
         "type": "secure"},
        {"server": "broken.example", "port": "x", "secret": PLAIN_SECRET},
    ])
    records, errors = tp.parse_0xradikal_json(payload, source_name="0x")
    assert len(records) == 3 and len(errors) == 1
    by_server = {r["server"]: r for r in records}
    first = by_server["85.133.196.60"]
    assert first["secret_type"] == "plain"
    assert first["tier"] == "classic"
    assert first["country"] == "IR"
    assert first["site_rtt_ms"] == 87.0
    assert first["checks"] == 92
    assert first["origin_sources"] == ["argh94", "solispirit"]
    assert by_server["f.example"]["secret_type"] == "fake_tls"
    assert by_server["f.example"]["tier"] == "faketls"
    assert by_server["s.example"]["secret_type"] == "secure"
    bad = tp.parse_0xradikal_json("{not json")
    assert bad == ([], [bad[1][0]])


async def test_collect_sources_merges_duplicates_and_survives_errors():
    link = "tg://proxy?server=a.example&port=443&secret=%s" % PLAIN_SECRET
    payload = {
        "https://verified.example/list.json": json.dumps([
            {"server": "a.example", "port": 443, "secret": PLAIN_SECRET,
             "type": "faketls", "country": "DE", "rtt_ms": 50}
        ]),
        "https://text.example/list.txt": "# head\n%s\n" % link,
        "https://dead.example/list.txt": RuntimeError("boom"),
    }

    def fake_fetch(url, timeout_s):
        value = payload[url]
        if isinstance(value, Exception):
            raise value
        return value

    sources = [
        {"name": "j", "url": "https://verified.example/list.json",
         "format": "0xradikal-json", "verified": True},
        {"name": "t", "url": "https://text.example/list.txt",
         "format": "text", "verified": False},
        {"name": "d", "url": "https://dead.example/list.txt",
         "format": "text", "verified": False},
    ]
    records, reports = await tp.collect_sources(sources, fetch_fn=fake_fetch)
    assert len(records) == 1
    rec = records[0]
    assert rec["source_names"] == ["j", "t"]
    assert rec["source_verified"] is True
    # the hex secret (plain) is authoritative over a contradicting feed type
    assert rec["country"] == "DE" and rec["secret_type"] == "plain"
    by_name = {r["name"]: r for r in reports}
    assert by_name["j"]["ok"] and by_name["j"]["records"] == 1
    assert not by_name["d"]["ok"] and "boom" in by_name["d"]["error"]


async def test_probe_proxy_tcp_ok_and_closed_port():
    async def handle(reader, writer):
        try:
            await reader.read(10)
        except Exception:
            pass
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        ok = await tp.probe_proxy(
            {"server": "127.0.0.1", "port": port, "secret_type": "plain"},
            timeout_s=1.0, tls_probe=True, allow_private=True)
        assert ok["ok"] is True and ok["latency_ms"] is not None
        assert ok["tls_ok"] is None
    finally:
        server.close()
        await server.wait_closed()

    closed = await tp.probe_proxy(
        {"server": "127.0.0.1", "port": 1, "secret_type": "plain"},
        timeout_s=0.3, allow_private=True)
    assert closed["ok"] is False and closed["latency_ms"] is None
    assert closed["error"]


async def test_probe_proxy_faketls_marks_tls_failure_without_killing_tcp():
    async def handle(reader, writer):
        try:
            await reader.read(4096)
        except Exception:
            pass
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        res = await tp.probe_proxy(
            {"server": "127.0.0.1", "port": port, "secret_type": "fake_tls",
             "secret": FAKE_SECRET, "sni": "example.com"},
            timeout_s=0.3, tls_probe=True, allow_private=True)
        assert res["ok"] is True
        assert res["tls_ok"] is False and res["tls_error"]
    finally:
        server.close()
        await server.wait_closed()


async def test_probe_proxy_blocks_private_and_local_targets():
    for host in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "localhost", "[::1]"):
        res = await tp.probe_proxy(
            {"server": host, "port": 443, "secret_type": "plain"},
            timeout_s=0.5, tls_probe=True)
        assert res["ok"] is False and res["latency_ms"] is None
        assert res["error"].startswith("blocked target:"), (host, res)
    assert tp.blocked_target_reason("127.0.0.1")
    assert tp.blocked_target_reason("localhost")
    assert tp.blocked_target_reason("1.1.1.1") == ""


async def test_probe_proxies_runs_concurrently_and_reports_progress():
    calls = []
    progress = []

    async def fake_probe(proxy, *, timeout_s, tls_probe, full_probe=True):
        calls.append(proxy["id"])
        return {"ok": True, "latency_ms": 10.0, "tls_ok": None, "at": 1.0}

    items = [{"id": "p%d" % i, "server": "x", "port": 443} for i in range(5)]
    results = await tp.probe_proxies(
        items, concurrency=3, probe_fn=fake_probe,
        progress_cb=lambda done, total: progress.append((done, total)))
    assert set(results) == {"p0", "p1", "p2", "p3", "p4"}
    assert sorted(calls) == ["p0", "p1", "p2", "p3", "p4"]
    assert len(progress) == 5 and progress[-1] == (5, 5)


async def test_refresh_proxies_publishes_catalog_and_retains_healthy(tmp_path):
    store = Store(str(tmp_path / "status.json"))
    links = [
        "tg://proxy?server=a.example&port=443&secret=%s" % PLAIN_SECRET,
        "tg://proxy?server=b.example&port=8443&secret=%s" % FAKE_SECRET,
    ]
    state = {"text": "# list\n" + "\n".join(links)}
    probed = []

    def fake_fetch(url, timeout_s):
        return state["text"]

    async def fake_probe(proxy, *, timeout_s, tls_probe, full_probe=True):
        probed.append(proxy["server"])
        return {"ok": True, "latency_ms": 25.0, "tls_ok": True if proxy["sni"] else None,
                "tls_latency_ms": 30.0, "error": "", "tls_error": "", "at": 100.0}

    sources = [{"name": "t", "url": "https://feed.example/a.txt",
                "format": "text", "verified": True}]
    summary = await tp.refresh_proxies(
        store, sources, timeout_s=1.0, concurrency=4, max_candidates=10,
        fetch_fn=fake_fetch, probe_fn=fake_probe)
    assert summary["total"] == 2 and summary["reachable"] == 2
    assert summary["tls_ok"] == 1 and summary["source_verified"] == 2
    catalog = store.proxies()
    assert {p["server"] for p in catalog} == {"a.example", "b.example"}
    a = next(p for p in catalog if p["server"] == "a.example")
    assert a["source_verified"] is True and a["server_test"]["ok"] is True
    assert store.meta_get("proxy_state")["refreshing"] is False

    # Feed empties: healthy records within retention are kept and re-probed.
    state["text"] = "# empty\n"
    probed.clear()
    summary2 = await tp.refresh_proxies(
        store, sources, timeout_s=1.0, concurrency=4,
        fetch_fn=fake_fetch, probe_fn=fake_probe)
    assert summary2["total"] == 2
    assert sorted(probed) == ["a.example", "b.example"]
    a2 = next(p for p in store.proxies() if p["server"] == "a.example")
    assert a2["first_seen"] == a["first_seen"]

    # Dead retained records are dropped on the following empty refresh.
    dead_probe_calls = {"n": 0}

    async def dead_probe(proxy, *, timeout_s, tls_probe, full_probe=True):
        dead_probe_calls["n"] += 1
        return {"ok": False, "latency_ms": None, "tls_ok": None, "error": "timeout",
                "tls_error": "", "at": 200.0}

    # Mark catalog dead by simulating an empty feed after previous records are stale.
    stale = store.proxies()
    for rec in stale:
        rec["last_seen"] = 0
    store.replace_proxy_catalog(stale)
    await tp.refresh_proxies(
        store, sources, timeout_s=1.0, concurrency=4, retain_healthy_hours=1,
        fetch_fn=fake_fetch, probe_fn=dead_probe)
    assert store.proxies() == []


def test_store_proxy_local_results_are_per_profile_and_persisted(tmp_path):
    path = str(tmp_path / "status.json")
    store = Store(path)
    store.replace_proxy_catalog({
        "p1": {"id": "p1", "server": "a.example", "port": 443, "server_test": {"ok": True}},
        "p2": {"id": "p2", "server": "b.example", "port": 8443, "server_test": {"ok": False}},
    })
    assert len(Store(path).proxies()) == 2
    store.meta_set("proxy_state", {"last_refresh_epoch": 123.0, "total": 2})
    assert Store(path).meta_get("proxy_state")["last_refresh_epoch"] == 123.0

    store.record_proxy_local_results("Legion", [
        {"id": "p1", "ok": True, "latency_ms": 44.0, "tls_ok": True},
        {"id": "p2", "ok": False, "error": "timeout"},
    ], network="wifi")
    store.record_proxy_local_results("Legion", [
        {"id": "p1", "ok": False, "error": "reset"},
    ], network="irancell")
    wifi = Store(path).proxy_local_results("Legion", "wifi", strict=True)
    assert set(wifi) == {"p1", "p2"}
    assert wifi["p1"]["ok"] is True and wifi["p1"]["latency_ms"] == 44.0
    assert "p2" not in Store(path).proxy_local_results("Legion", "irancell", strict=True)
    clients = Store(path).proxy_local_clients()
    assert {c["key"] for c in clients} == {"Legion::wifi", "Legion::irancell"}
    assert clients[0]["client"] == "Legion"
    assert {c["key"]: c["counts"]["ok"] for c in clients} == {
        "Legion::wifi": 1, "Legion::irancell": 0}
    assert Store(path).proxy_local_results("Legion", "wifi")["p1"]["ok"] is True


def test_pure_python_aes_ctr_matches_nist_vectors():
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d7781"
                        "1f352c073b6108d72d9810a30914dff4")
    iv = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    plain = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    cipher = tp._AesCtr(key, iv).process(plain)
    assert cipher.hex() == "601ec313775789a5b7a7f504bbf3d228"
    # Decrypting (same CTR keystream) restores the plaintext, including partial blocks.
    assert tp._AesCtr(key, iv).process(cipher + b"xyz")[:16] == plain
    # Secret classification used by the wire protocol.
    assert tp._secret_protocol_parts(PLAIN_SECRET) == {
        "key": bytes.fromhex(PLAIN_SECRET), "padded": False, "tls": False, "domain": b""}
    secure = tp._secret_protocol_parts(SECURE_SECRET)
    assert secure["padded"] is True and secure["tls"] is False
    fake = tp._secret_protocol_parts(FAKE_SECRET)
    assert fake["padded"] is True and fake["tls"] is True
    assert fake["key"] == bytes.fromhex(FAKE_SECRET)[1:17]
    assert fake["domain"] == b"www.example.com"
    assert tp._secret_protocol_parts("00" * 10) is None


def _fake_mtproto_handler(secret_hex, mode="ok"):
    import hashlib as _hashlib
    import hmac as _hmac
    import struct as _struct
    from proxgate import telegram_proxy as _tp

    parts = _tp._secret_protocol_parts(secret_hex)

    async def _read_rec(reader):
        hdr = await reader.readexactly(5)
        return hdr, await reader.readexactly(_struct.unpack(">H", hdr[3:5])[0])

    async def handle(reader, writer):
        try:
            if parts["tls"]:
                _hdr, hello = await _read_rec(reader)
                cdigest = hello[6:38]
                h2 = b"\x14\x03\x03\x00\x01\x01"
                p1_zero = bytes(64)
                p3 = bytes(16)
                h1_hdr = b"\x16\x03\x03" + _struct.pack(">H", 64)
                h3_hdr = b"\x17\x03\x03" + _struct.pack(">H", len(p3))
                resp_zero = h1_hdr + p1_zero + h2 + h3_hdr + p3
                zeroed = resp_zero[:11] + b"\x00" * 32 + resp_zero[43:]
                digest = _hmac.new(parts["key"], cdigest + zeroed, _hashlib.sha256).digest()
                if mode == "tls_bad_hmac":
                    digest = bytes(b ^ 0xFF for b in digest)
                p1 = bytearray(p1_zero)
                p1[6:38] = digest
                writer.write(h1_hdr + bytes(p1) + h2 + h3_hdr + p3)
                await writer.drain()
                if mode == "tls_bad_hmac":
                    await asyncio.sleep(0.2)
                    return
                rec = await _read_rec(reader)
                if rec[0][0] == 0x14:
                    rec = await _read_rec(reader)
                payload = rec[1]
                h56 = payload[:56]
                dec = _tp._AesCtr(
                    _hashlib.sha256(h56[8:40] + parts["key"]).digest(), h56[40:56])
                dec.process(b"\x00" * 64)
                frame = dec.process(payload[64:])
            else:
                payload = await reader.readexactly(64)
                h56 = payload[:56]
                dec = _tp._AesCtr(
                    _hashlib.sha256(h56[8:40] + parts["key"]).digest(), h56[40:56])
                dec.process(b"\x00" * 64)
                buf = bytearray()
                while True:
                    chunk = await reader.read(4096)
                    if not chunk:
                        return
                    buf.extend(dec.process(chunk))
                    if len(buf) >= 4:
                        ln_guess = _struct.unpack("<I", buf[:4])[0]
                        if len(buf) >= 4 + ln_guess:
                            break
                frame = _struct.pack("<I", ln_guess) + bytes(buf[4:4 + ln_guess])
            ln = _struct.unpack("<I", frame[:4])[0]
            body = frame[4:4 + ln]
            nonce = body[24:40]
            if mode == "bad_nonce":
                nonce = bytes(b ^ 0x5A for b in nonce)
            # Server response stream is derived from the reversed client header.
            dec_key = _hashlib.sha256(h56[24:56][::-1] + parts["key"]).digest()
            dec_iv = h56[8:24][::-1]
            data = (b"\x00" * 8 + b"\x00" * 8 + _struct.pack("<i", 36)
                    + _struct.pack("<I", _tp._RES_PQ) + nonce + bytes(60))
            out = _struct.pack("<I", len(data)) + data
            enc = _tp._AesCtr(dec_key, dec_iv).process(out)
            if parts["tls"]:
                writer.write(b"\x17\x03\x03" + _struct.pack(">H", len(enc)) + enc)
            else:
                writer.write(enc)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    return handle


async def _with_fake_proxy(secret_hex, mode, fn):
    server = await asyncio.start_server(_fake_mtproto_handler(secret_hex, mode), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        return await fn(port)
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize("secret_hex,secret_type", [
    (PLAIN_SECRET, "plain"),
    (SECURE_SECRET, "secure"),
    (FAKE_SECRET, "fake_tls"),
])
async def test_probe_proxy_full_mtproto_handshake_verifies_telegram(secret_hex, secret_type):
    async def run(port):
        proxy = {"server": "127.0.0.1", "port": port, "secret": secret_hex,
                 "secret_type": secret_type,
                 "sni": "www.example.com" if secret_type == "fake_tls" else ""}
        return await tp.probe_proxy(proxy, timeout_s=2.0, full_probe=True,
                                    tls_probe=True, allow_private=True)

    res = await _with_fake_proxy(secret_hex, "ok", run)
    assert res["ok"] is True and res["latency_ms"] is not None
    assert res["telegram_ok"] is True and res["level"] == "dc"
    assert res["rtt_ms"] is not None and res["speed_ms"] is not None
    assert res["speed_ms"] >= res["rtt_ms"] >= 0
    assert res["telegram_error"] == "" and res["error"] == ""
    if secret_type == "fake_tls":
        assert res["tls_ok"] is True and res["tls_latency_ms"] is not None
    else:
        assert res["tls_ok"] is None


async def test_probe_proxy_full_rejects_bad_faketls_hmac_and_bad_nonce():
    async def run_tls(port):
        return await tp.probe_proxy(
            {"server": "127.0.0.1", "port": port, "secret": FAKE_SECRET,
             "secret_type": "fake_tls", "sni": "www.example.com"},
            timeout_s=1.0, full_probe=True, tls_probe=True, allow_private=True)

    bad_tls = await _with_fake_proxy(FAKE_SECRET, "tls_bad_hmac", run_tls)
    assert bad_tls["ok"] is True and bad_tls["telegram_ok"] is None
    assert bad_tls["tls_ok"] is False and "hmac" in bad_tls["tls_error"]
    assert bad_tls["level"] == "tcp"

    async def run_plain(port):
        return await tp.probe_proxy(
            {"server": "127.0.0.1", "port": port, "secret": PLAIN_SECRET,
             "secret_type": "plain"},
            timeout_s=1.0, full_probe=True, allow_private=True)

    bad_nonce = await _with_fake_proxy(PLAIN_SECRET, "bad_nonce", run_plain)
    assert bad_nonce["ok"] is True and bad_nonce["telegram_ok"] is False
    assert "nonce" in bad_nonce["telegram_error"]
    assert bad_nonce["level"] == "tcp"


async def test_speedtest_proxies_reprobes_catalog_and_updates_state(tmp_path):
    store = Store(str(tmp_path / "status.json"))
    store.replace_proxy_catalog({
        "p1": {"id": "p1", "server": "a.example", "port": 443, "secret": PLAIN_SECRET,
               "source_verified": True,
               "server_test": {"ok": True, "latency_ms": 10.0, "telegram_ok": None}},
        "p2": {"id": "p2", "server": "b.example", "port": 8443, "secret": FAKE_SECRET,
               "server_test": {"ok": True, "latency_ms": 20.0, "telegram_ok": None}},
    })
    store.meta_set("proxy_state", {
        "last_refresh": "2026-12-17T20:00:00Z", "last_refresh_epoch": 100.0,
        "sources": [{"name": "feed", "ok": True, "records": 2}], "total": 2,
    })
    seen = []

    async def fake_probe(proxy, *, timeout_s, tls_probe, full_probe=True):
        seen.append((proxy["server"], full_probe))
        ms = 300.0 if proxy["server"] == "a.example" else 900.0
        return {"ok": True, "latency_ms": 15.0, "tls_ok": None, "tls_latency_ms": None,
                "telegram_ok": True, "rtt_ms": ms - 15.0, "speed_ms": ms,
                "level": "dc", "error": "", "tls_error": "", "telegram_error": "",
                "at": 500.0}

    summary = await tp.speedtest_proxies(
        store, timeout_s=1.0, concurrency=2, probe_fn=fake_probe)
    assert sorted(seen) == [("a.example", True), ("b.example", True)]
    assert summary["telegram_ok"] == 2 and summary["speed_tested"] == 2
    assert summary["fastest_ms"] == 300.0 and summary["avg_speed_ms"] == 600.0
    assert summary["last_speedtest"] and summary["speedtesting"] is False
    assert summary["last_refresh"] == "2026-12-17T20:00:00Z"
    assert summary["sources"][0]["name"] == "feed"
    catalog = {p["id"]: p for p in store.proxies()}
    assert catalog["p1"]["server_test"]["telegram_ok"] is True
    assert catalog["p1"]["server_test"]["speed_ms"] == 300.0
    state = store.meta_get("proxy_state")
    assert state["last_speedtest"] == summary["last_speedtest"]
    assert state["speedtesting"] is False and state["telegram_ok"] == 2


def test_test_working_rejects_failed_faketls_and_probe_errors():
    assert tp.test_working({"ok": True, "telegram_ok": True}) is True
    assert tp.test_working({"ok": True, "telegram_ok": False}) is False
    assert tp.test_working({"ok": True, "tls_ok": False, "telegram_ok": None}) is False
    assert tp.test_working({"ok": True, "tls_ok": True, "telegram_ok": None}) is True
    assert tp.test_working({"ok": True, "telegram_error": "tls probe disabled"}) is False
    assert tp.test_working({"ok": True, "telegram_error": "bad secret"}) is False
    assert tp.test_working({"ok": False}) is False
    assert Store._proxy_working({"ok": True, "tls_ok": False, "telegram_ok": None}) is False


async def test_probe_proxy_blocks_rebinding_and_mixed_dns(monkeypatch):
    import socket

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "rebind.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", int(port)))]
        if host == "mixed.example":
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", int(port))),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", int(port))),
            ]
        raise socket.gaierror("nope")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert "10.0.0.5" in await tp.target_block_reason("mixed.example", 443)
    res = await tp.probe_proxy(
        {"server": "rebind.example", "port": 443, "secret_type": "plain"},
        timeout_s=0.5)
    assert res["ok"] is False and res["error"].startswith("blocked target:")
    mixed = await tp.probe_proxy(
        {"server": "mixed.example", "port": 443, "secret_type": "plain"},
        timeout_s=0.5)
    assert mixed["ok"] is False and "10.0.0.5" in mixed["error"]
