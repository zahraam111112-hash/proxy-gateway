"""Persistent panel state tests."""
import json
import sqlite3

from proxgate.collector import CycleResult
from proxgate.store import Store, pool_from_config_file


def _result(**over):
    result = CycleResult(
        sources_ok=1, sources_failed=1, links=10, tested=5, working=2,
        written=True, xray_written=True,
        source_reports=[
            {"name": "a", "url": "https://a", "ok": True, "links": 6, "error": ""},
            {"name": "b", "url": "https://b", "ok": False, "links": 0, "error": "404"},
        ],
        singbox_meta=[{"tag": "ss-1", "scheme": "ss", "server": "1.1.1.1", "port": 8388}],
        xray_meta=[{"tag": "vless-2", "scheme": "vless", "server": "2.2.2.2", "port": 443}],
        cf_ips=[{"ip": "104.19.192.190", "port": 443, "colo": "ORD", "latency_ms": 150.0}],
        rescue_tested=3, rescued=1,
        harvest=[{"tag": "ss-1", "raw": "ss://abc@1.1.1.1:8388#a"},
                 {"tag": "vless-2", "raw": "vless://u@2.2.2.2:443?security=tls#b"}],
        pool_raw={"ss-1": "ss://abc@1.1.1.1:8388#a"},
    )
    for key, value in over.items():
        setattr(result, key, value)
    return result


def test_record_cycle_persists_history_pool_and_sources(tmp_path):
    path = tmp_path / "status.json"
    store = Store(str(path))
    store.record_cycle(_result(), started_at="t0", duration_s=12.34,
                       swap_ok=True, xray_swap_ok=True)
    snap = store.snapshot()
    assert snap["last_cycle"]["working"] == 2
    assert snap["last_cycle"]["duration_s"] == 12.3
    assert snap["pool"]["singbox"][0]["tag"] == "ss-1"
    assert snap["pool"]["xray"][0]["tag"] == "vless-2"
    assert snap["sources"][1]["error"] == "404"
    assert snap["cf_ips"][0]["ip"] == "104.19.192.190"
    assert snap["last_cycle"]["rescued"] == 1
    assert snap["cf_scanned_at"]

    store2 = Store(str(path))
    assert [c["tag"] for c in store2.candidates()] == ["ss-1", "vless-2"]
    assert store2.pool_raw()["ss-1"].startswith("ss://")
    reloaded = Store(str(path)).snapshot()
    assert reloaded["last_cycle"]["links"] == 10
    assert reloaded["pool"]["singbox"][0]["tag"] == "ss-1"


def test_local_results_are_persisted_and_pruned(tmp_path):
    store = Store(str(tmp_path / "status.json"))
    store.record_local_results("laptop", [
        {"tag": "t1", "ok": True, "latency_ms": 40, "speed_mbps": 3.2, "speed_bytes": 1000000,
         "speed_ok": True, "connected": True, "fast": True, "google_ok": True,
         "gemini_ok": False, "country": "US", "server": "1.1.1.1", "port": 443, "scheme": "vless",
         "sni": "w.demo.workers.dev", "host": "w.demo.workers.dev", "cf_fronted": True,
         "cf_variant": True, "variant_of": "vless-base", "clean_ip": "104.19.192.190",
         "sni_ok": True, "sni_blocked": False, "sni_status": "ok", "sni_ip": "104.19.192.190"},
        {"tag": "t2", "ok": False, "error": "timeout"},
    ])
    reloaded = Store(str(tmp_path / "status.json")).local_results()
    assert reloaded["t1"]["ok"] is True and reloaded["t1"]["latency_ms"] == 40.0
    assert reloaded["t1"]["server"] == "1.1.1.1"
    assert reloaded["t1"]["speed_mbps"] == 3.2
    assert reloaded["t1"]["connected"] is True and reloaded["t1"]["fast"] is True
    assert reloaded["t1"]["google_ok"] is True and reloaded["t1"]["gemini_ok"] is False
    assert reloaded["t1"]["country"] == "US"
    assert reloaded["t1"]["sni_ok"] is True and reloaded["t1"]["cf_variant"] is True
    assert reloaded["t1"]["clean_ip"] == "104.19.192.190"
    assert reloaded["t1"]["variant_of"] == "vless-base"
    assert reloaded["t1"]["sni"] == "w.demo.workers.dev"
    assert reloaded["t2"]["ok"] is False and reloaded["t2"]["error"] == "timeout"
    snap = Store(str(tmp_path / "status.json")).snapshot()
    assert snap["local_last_run"]["client"] == "laptop"
    assert snap["local_last_run"]["ok"] == 1


def test_local_last_run_is_recomputed_from_clients_on_reload(tmp_path):
    path = str(tmp_path / "status.json")
    store = Store(path)
    store.record_local_results("laptop-a", [{"tag": "a1", "ok": True, "connected": True}], "wifi")
    store.record_local_results("laptop-b", [{"tag": "b1", "ok": True, "connected": True}], "wifi")
    store.close()
    # Simulate a stale pointer left in meta core by an older version/cleanup.
    db = sqlite3.connect(str(tmp_path / "status.db"))
    row = db.execute("SELECT value FROM meta WHERE key='core'").fetchone()
    core = json.loads(row[0])
    core["local_last_run"] = {"client": "ghost-profile", "epoch": 9e9}
    with db:
        db.execute("UPDATE meta SET value=? WHERE key='core'", (json.dumps(core),))
    db.close()
    reloaded = Store(path)
    assert reloaded.last_local_run()["client"] == "laptop-b"
    assert list(reloaded.local_results()) == ["b1"]
    # Removing the newest profile row must fall back to the next latest row.
    db = sqlite3.connect(str(tmp_path / "status.db"))
    with db:
        db.execute("DELETE FROM local_clients WHERE profile_key='laptop-b::wifi'")
        db.execute("DELETE FROM local_results WHERE profile_key='laptop-b::wifi'")
    db.close()
    reloaded2 = Store(path)
    assert reloaded2.last_local_run()["client"] == "laptop-a"
    assert list(reloaded2.local_results()) == ["a1"]

def test_local_results_are_kept_per_client(tmp_path):
    path = str(tmp_path / "status.json")
    store = Store(path)
    store.record_local_results("laptop-a", [{"tag": "a1", "ok": True, "connected": True}])
    store.record_local_results("laptop-b", [{"tag": "b1", "ok": True, "connected": True, "fast": True}])
    assert list(store.local_results("laptop-a")) == ["a1"]
    assert list(store.local_results("laptop-b")) == ["b1"]
    assert list(store.local_results()) == ["b1"]          # latest client default
    clients = Store(path).local_clients()
    assert [c["client"] for c in clients] == ["laptop-b", "laptop-a"]
    assert clients[0]["counts"]["fast"] == 1
    assert clients[1]["counts"]["connected"] == 1


def test_failed_swap_does_not_replace_the_published_pool(tmp_path):
    store = Store(str(tmp_path / "status.json"))
    store.record_cycle(_result(), started_at="t0", duration_s=1,
                       swap_ok=True, xray_swap_ok=True)
    new_result = _result(singbox_meta=[{"tag": "new-1"}], xray_meta=[{"tag": "new-2"}])
    store.record_cycle(new_result, started_at="t1", duration_s=1,
                       swap_ok=False, xray_swap_ok=False)
    snap = store.snapshot()
    assert snap["pool"]["singbox"][0]["tag"] == "ss-1"
    assert snap["pool"]["xray"][0]["tag"] == "vless-2"
    assert snap["last_cycle"]["swap_ok"] is False


def test_blacklist_add_remove_and_dedupe(tmp_path):
    store = Store(str(tmp_path / "status.json"))
    store.add_blacklist("tag-1", "ss x")
    store.add_blacklist("tag-1", "ss x")
    store.add_blacklist("tag-2", "vless y")
    assert store.blacklist_tags() == {"tag-1", "tag-2"}
    items = store.remove_blacklist("tag-1")
    assert [i["tag"] for i in items] == ["tag-2"]
    assert store.blacklist_tags() == {"tag-2"}


def test_record_error_and_corrupt_state_are_safe(tmp_path):
    path = tmp_path / "status.json"
    path.write_text("{not json")
    assert Store(str(path)).snapshot()["last_cycle"] is None
    store = Store(str(path))
    store.record_error("boom")
    assert store.snapshot()["last_error"]["message"] == "boom"


def test_state_is_stored_in_sqlite_and_migrates_legacy_json(tmp_path):
    path = tmp_path / "status.json"
    path.write_text(json.dumps({
        "last_cycle": {"working": 7},
        "pool": {"singbox": [{"tag": "ss-old"}], "xray": []},
        "server_tests": {"ss-old": {"status": "ok", "raw": "ss://abc@1.1.1.1:8388#x", "epoch": 5}},
    }))
    (tmp_path / "candidates.json").write_text(json.dumps({"items": [{"tag": "ss-old", "raw": "ss://abc@1.1.1.1:8388#x"}]}))

    store = Store(str(path))
    assert store.snapshot()["last_cycle"]["working"] == 7
    assert store.candidates()[0]["tag"] == "ss-old"
    assert (tmp_path / "status.db").exists()

    store.add_blacklist("t1", "x")
    legacy = json.loads(path.read_text())
    assert legacy.get("blacklist", []) == []          # legacy JSON is not rewritten
    reopened = Store(str(path))
    assert reopened.blacklist_tags() == {"t1"}
    assert reopened.candidates()[0]["tag"] == "ss-old"
    assert reopened.snapshot()["pool"]["singbox"][0]["tag"] == "ss-old"


def test_pool_from_config_file_backfills_without_credentials(tmp_path):
    path = tmp_path / "singbox.json"
    path.write_text(json.dumps({
        "outbounds": [
            {"type": "urltest", "tag": "auto", "outbounds": ["ss-1"]},
            {"type": "shadowsocks", "tag": "ss-1", "server": "1.1.1.1",
             "server_port": 8388, "method": "aes-256-gcm", "password": "secret"},
            {"type": "block", "tag": "block-all"},
        ]
    }))
    pool = pool_from_config_file(str(path), "singbox")
    assert len(pool) == 1
    assert pool[0]["tag"] == "ss-1"
    assert pool[0]["server"] == "1.1.1.1"
    assert "secret" not in json.dumps(pool)


def test_server_test_memory_persists_and_preserves_geo(tmp_path):
    store = Store(str(tmp_path / "status.json"))
    result = _result(server_updates=[
        {"tag": "ok-1", "status": "ok", "latency_ms": 44.5, "epoch": 100.0,
         "tested_at": "t0", "raw": "vless://u@1.2.3.4:443?security=tls#a",
         "country": "DE", "colo": "FRA", "region": "europe"},
        {"tag": "dead-1", "status": "dead", "latency_ms": None, "epoch": 100.0,
         "tested_at": "t0", "error": "timeout", "raw": "should-be-dropped",
         "country": "US", "region": "north-america"},
    ])
    store.record_cycle(result, started_at="t0", duration_s=2.0,
                       swap_ok=True, xray_swap_ok=True)
    reloaded = Store(str(tmp_path / "status.json"))
    tests = reloaded.server_tests()
    assert tests["ok-1"]["status"] == "ok" and tests["ok-1"]["country"] == "DE"
    assert tests["dead-1"]["status"] == "dead"
    assert "raw" not in tests["dead-1"]
    assert tests["dead-1"]["country"] == "" and tests["dead-1"]["region"] == "unknown"
    assert reloaded.server_test_summary() == {"total": 2, "ok": 1, "dead": 1}
    assert reloaded.server_dead_tags() == {"dead-1"}

    # A later update without country keeps the previously discovered location.
    result2 = _result(server_updates=[
        {"tag": "ok-1", "status": "ok", "latency_ms": 50.0, "epoch": 200.0,
         "tested_at": "t1", "raw": tests["ok-1"]["raw"], "country": "", "colo": ""},
    ])
    reloaded.record_cycle(result2, started_at="t1", duration_s=1.0,
                          swap_ok=True, xray_swap_ok=True)
    tests2 = Store(str(tmp_path / "status.json")).server_tests()
    assert tests2["ok-1"]["country"] == "DE"
    assert tests2["ok-1"]["region"] == "europe"
    assert tests2["ok-1"]["latency_ms"] == 50.0


def test_local_profiles_are_separate_per_device_and_network(tmp_path):
    store = Store(str(tmp_path / "status.json"))
    store.record_local_results("laptop-a", [
        {"tag": "t1", "ok": True, "connected": True, "fast": True, "country": "DE",
         "speed_mbps": 3.0, "latency_ms": 50},
    ], network="wifi")
    store.record_local_results("laptop-a", [
        {"tag": "t1", "ok": False, "connected": False, "error": "ConnectionResetError"},
        {"tag": "t2", "ok": True, "connected": True, "fast": False, "country": "NL",
         "speed_mbps": 1.2, "latency_ms": 90},
    ], network="irancell")
    store.record_local_results("laptop-a", [
        {"tag": "t3", "ok": True, "connected": True, "country": "US", "latency_ms": 70},
    ], network="mci")
    rows = {r["key"]: r for r in store.local_clients()}
    assert set(rows) == {"laptop-a::wifi", "laptop-a::irancell", "laptop-a::mci"}
    assert rows["laptop-a::wifi"]["network"] == "wifi"
    assert rows["laptop-a::wifi"]["network_label"] == "وای‌فای"
    assert rows["laptop-a::irancell"]["client"] == "laptop-a"
    # strict profile lookup never borrows another network's memory
    assert set(store.local_results("laptop-a", "wifi", strict=True)) == {"t1"}
    assert set(store.local_results("laptop-a", "irancell", strict=True)) == {"t1", "t2"}
    assert store.local_results("laptop-a", "wifi", strict=True)["t1"]["ok"] is True
    assert store.local_results("laptop-a", "irancell", strict=True)["t1"]["ok"] is False
    assert store.local_results("laptop-a", "unknown", strict=True) == {}


def test_record_cycle_candidates_diff_picks_up_new_subscription_links(tmp_path):
    path = tmp_path / "status.json"
    store = Store(str(path))
    old_raw = "ss://old@1.1.1.1:8388#old"
    store.record_cycle(_result(harvest=[{"tag": "old-a", "raw": old_raw}],
                               pool_raw={}), started_at="t0", duration_s=1.0,
                       swap_ok=True, xray_swap_ok=True)
    assert [c["tag"] for c in store.candidates()] == ["old-a"]

    new_raw = "vless://new@2.2.2.2:443?security=tls#new"
    store.record_cycle(_result(harvest=[{"tag": "new-b", "raw": new_raw}],
                               pool_raw={}), started_at="t1", duration_s=1.0,
                       swap_ok=True, xray_swap_ok=True)
    assert store.candidates() == [{"tag": "new-b", "raw": new_raw}]
    # Diff persisted to SQLite: reopening the store sees the subscription update.
    reopened = Store(str(path))
    assert reopened.candidates() == [{"tag": "new-b", "raw": new_raw}]
