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
    assert rec["country"] == "DE" and rec["secret_type"] == "fake_tls"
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
             "sni": "example.com"}, timeout_s=0.3, tls_probe=True, allow_private=True)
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

    async def fake_probe(proxy, *, timeout_s, tls_probe):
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

    async def fake_probe(proxy, *, timeout_s, tls_probe):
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

    async def dead_probe(proxy, *, timeout_s, tls_probe):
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
