"""A refresh that goes badly must never cost you a working pool."""
import json
import time

import pytest

from proxgate import collector
from proxgate.links import parse_link
from proxgate.tester import TestResult as _TestResult

LINK = parse_link("vless://u@1.2.3.4:443?security=tls&sni=a.com#a")
LINK2 = parse_link("trojan://p@h.com:443#b")


class _Fetch:
    def __init__(self, text, sources=None):
        self.text = text
        # One blob per source, as the real FetchReport carries it.
        self.texts = [text]
        self.sources = sources or []
        self.ok_sources = [s for s in self.sources if not getattr(s, "error", "")]


@pytest.fixture
def wired(monkeypatch):
    """Stub the network and the core so the cycle logic itself is what is tested."""
    state = {"fetch": "", "results": [], "valid": True, "xray_valid": True,
             "precheck": {}, "prechecked": [], "tested": []}

    async def fake_fetch(sources, **kw):
        return _Fetch(state["fetch"])

    async def fake_test_many(links, **kw):
        state["tested"].extend(link.tag for link in links)
        return state["results"]

    async def fake_precheck(links, **kw):
        state["prechecked"].extend(link.tag for link in links)
        return dict(state["precheck"])

    monkeypatch.setattr(collector.subscription, "fetch_all", fake_fetch)
    monkeypatch.setattr(collector, "precheck_reachability", fake_precheck)
    monkeypatch.setattr(collector, "test_many", fake_test_many)
    monkeypatch.setattr(collector.config_builder, "validate",
                        lambda binary, path: (state["valid"], "bad" if not state["valid"] else ""))
    monkeypatch.setattr(collector.config_builder, "validate_xray",
                        lambda binary, path: (state["xray_valid"],
                                              "" if state["xray_valid"] else "bad"))
    return state


async def _cycle(tmp_path, **over):
    kwargs = dict(sources=[{"name": "s", "url": "http://x"}], binary="sing-box",
                  config_path=str(tmp_path / "singbox.json"),
                  test_url="https://x/204")
    kwargs.update(over)
    return await collector.run_cycle(**kwargs)


async def test_empty_fetch_leaves_existing_config_untouched(tmp_path, wired):
    path = tmp_path / "singbox.json"
    path.write_text('{"previous": true}')

    wired["fetch"] = ""
    result = await _cycle(tmp_path)

    assert result.written is False
    assert json.loads(path.read_text()) == {"previous": True}


async def test_no_working_configs_leaves_existing_config_untouched(tmp_path, wired):
    path = tmp_path / "singbox.json"
    path.write_text('{"previous": true}')

    wired["fetch"] = "vless://u@1.2.3.4:443?security=tls#a"
    wired["results"] = [_TestResult(LINK, False, error="dead")]
    result = await _cycle(tmp_path)

    assert result.working == 0
    assert result.written is False
    assert json.loads(path.read_text()) == {"previous": True}


async def test_config_rejected_by_the_core_is_not_published(tmp_path, wired):
    path = tmp_path / "singbox.json"
    path.write_text('{"previous": true}')

    wired["fetch"] = "vless://u@1.2.3.4:443?security=tls#a"
    wired["results"] = [_TestResult(LINK, True, 100.0)]
    wired["valid"] = False
    result = await _cycle(tmp_path)

    assert result.written is False
    assert json.loads(path.read_text()) == {"previous": True}


async def test_a_good_cycle_publishes(tmp_path, wired):
    path = tmp_path / "singbox.json"
    wired["fetch"] = "vless://u@1.2.3.4:443?security=tls#a"
    wired["results"] = [_TestResult(LINK, True, 100.0), _TestResult(LINK2, True, 50.0)]

    result = await _cycle(tmp_path)

    assert result.written is True
    published = json.loads(path.read_text())
    assert published["route"]["final"] == "block-all"
    assert len(published["outbounds"]) == 4  # urltest + 2 proxies + block


async def test_published_config_never_contains_a_direct_outbound(tmp_path, wired):
    wired["fetch"] = "vless://u@1.2.3.4:443?security=tls#a"
    wired["results"] = [_TestResult(LINK, True, 100.0)]
    await _cycle(tmp_path)

    published = json.loads((tmp_path / "singbox.json").read_text())
    assert "direct" not in {o["type"] for o in published["outbounds"]}


async def test_xray_gets_the_configs_singbox_cannot_carry(tmp_path, wired):
    """A xhttp link is xray-only; it must reach Xray's file, not be dropped."""
    xhttp = parse_link("vless://u@1.2.3.4:443?security=tls&type=xhttp&path=/x#x")
    wired["fetch"] = "vless://u@1.2.3.4:443?security=tls#a"
    wired["results"] = [_TestResult(LINK, True, 100.0), _TestResult(xhttp, True, 90.0)]

    result = await _cycle(tmp_path, xray_binary="xray",
                          xray_config_path=str(tmp_path / "xray.json"),
                          xray_socks_port=1081)

    assert result.written is True and result.xray_written is True
    xray_config = json.loads((tmp_path / "xray.json").read_text())
    networks = {o.get("streamSettings", {}).get("network") for o in xray_config["outbounds"]}
    assert "xhttp" in networks


async def test_singbox_config_chains_to_the_xray_pool(tmp_path, wired):
    wired["fetch"] = "vless://u@1.2.3.4:443?security=tls#a"
    wired["results"] = [_TestResult(LINK, True, 100.0)]

    await _cycle(tmp_path, xray_binary="xray",
                 xray_config_path=str(tmp_path / "xray.json"),
                 xray_socks_port=1081)

    published = json.loads((tmp_path / "singbox.json").read_text())
    chained = [o for o in published["outbounds"] if o.get("tag") == "xray-pool"]
    assert chained and chained[0]["server_port"] == 1081


async def test_a_rejected_xray_config_leaves_singbox_alone(tmp_path, wired):
    """The two swaps are independent: one bad Xray file must not cost the other pool."""
    singbox = tmp_path / "singbox.json"
    xray = tmp_path / "xray.json"
    xray.write_text('{"previous": true}')
    wired["fetch"] = "vless://u@1.2.3.4:443?security=tls#a"
    wired["results"] = [_TestResult(LINK, True, 100.0)]
    wired["xray_valid"] = False

    result = await _cycle(tmp_path, xray_binary="xray",
                          xray_config_path=str(xray), xray_socks_port=1081)

    assert result.xray_written is False
    assert json.loads(xray.read_text()) == {"previous": True}
    assert result.written is True
    published = json.loads(singbox.read_text())
    assert not [o for o in published["outbounds"] if o.get("tag") == "xray-pool"]


async def test_parse_problems_do_not_stop_the_cycle(tmp_path, wired):
    wired["fetch"] = "\n".join([
        "vless://u@1.2.3.4:443?security=tls#a",
        "garbage-line", "shadowsocks://nope",
    ])
    wired["results"] = [_TestResult(LINK, True, 100.0)]
    result = await _cycle(tmp_path)

    assert result.written is True
    assert result.problems


async def test_blacklisted_config_is_not_sent_to_the_tester(tmp_path, wired, monkeypatch):
    seen = []
    sample = "vless://u@1.2.3.4:443?security=tls&sni=a.com#a"
    wired["fetch"] = sample
    wired["results"] = []

    async def spy_test_many(links, **kw):
        seen.extend(links)
        return []

    monkeypatch.setattr(collector, "test_many", spy_test_many)
    result = await _cycle(tmp_path, blacklist={parse_link(sample).tag})

    assert seen == []
    assert result.blacklisted == 1
    assert result.written is False


async def test_rejected_xray_config_clears_xray_meta(tmp_path, wired):
    wired["fetch"] = "vless://u@1.2.3.4:443?security=tls#a"
    wired["results"] = [_TestResult(LINK, True, 100.0)]
    wired["xray_valid"] = False
    result = await _cycle(tmp_path, xray_binary="xray",
                          xray_config_path=str(tmp_path / "xray.json"),
                          xray_socks_port=1081)
    assert result.xray_written is False
    assert result.xray_meta == []


CF_SAMPLE = ("vless://u@104.16.0.5:443?security=tls&sni=w.demo.workers.dev"
             "&type=ws&host=w.demo.workers.dev&path=%2Fws#w")
CF_LINK = parse_link(CF_SAMPLE)


async def test_failed_cloudflare_worker_is_retried_with_a_clean_edge_ip(tmp_path, wired, monkeypatch):
    wired["fetch"] = CF_SAMPLE
    calls = []
    discovered = []

    async def fake_test_many(links, **kw):
        calls.append([l.server for l in links])
        if links and links[0].server == "104.16.0.5":
            return [_TestResult(CF_LINK, False, error="timeout")]
        variant = links[0]
        return [_TestResult(variant, True, 42.0)]

    async def fake_discover(**kw):
        discovered.append(kw)
        return [{"ip": "104.19.192.190", "port": 443, "colo": "ORD", "latency_ms": 150.0}]

    monkeypatch.setattr(collector, "test_many", fake_test_many)
    monkeypatch.setattr(collector.cloudflare, "discover_clean_ips", fake_discover)

    result = await _cycle(tmp_path, cf_rescue=True, cf_probe_count=12, cf_keep=3)

    assert len(calls) == 2
    assert calls[1] == ["104.19.192.190"]
    assert discovered and discovered[0]["probe_count"] == 12
    assert result.cf_ips[0]["ip"] == "104.19.192.190"
    assert result.rescue_tested == 1 and result.rescued == 1
    assert result.working == 1
    assert result.singbox_meta[0]["server"] == "104.19.192.190"
    assert result.singbox_meta[0]["tag"].startswith("vless-cf-")
    assert result.singbox_meta[0]["rescued"] is True
    assert result.written is True
    assert result.harvest and result.harvest[0]["tag"] == CF_LINK.tag
    rescued_tag = result.singbox_meta[0]["tag"]
    assert "104.19.192.190" in result.pool_raw[rescued_tag]


async def test_cf_rescue_uses_cached_ips_when_discovery_finds_nothing(tmp_path, wired, monkeypatch):
    wired["fetch"] = CF_SAMPLE

    async def fake_test_many(links, **kw):
        if links[0].server == "104.16.0.5":
            return [_TestResult(CF_LINK, False, error="timeout")]
        return [_TestResult(links[0], True, 30.0)]

    async def fake_discover(**kw):
        return []

    monkeypatch.setattr(collector, "test_many", fake_test_many)
    monkeypatch.setattr(collector.cloudflare, "discover_clean_ips", fake_discover)
    result = await _cycle(tmp_path, cf_rescue=True,
                          cf_clean_ips=[{"ip": "104.19.192.190"}])
    assert result.rescued == 1
    assert result.cf_ips[0]["ip"] == "104.19.192.190"


async def test_cf_rescue_is_off_by_default(tmp_path, wired, monkeypatch):
    wired["fetch"] = CF_SAMPLE
    wired["results"] = [_TestResult(CF_LINK, False, error="timeout")]

    async def boom(**kw):
        raise AssertionError("discovery must not run when cf_rescue is off")

    monkeypatch.setattr(collector.cloudflare, "discover_clean_ips", boom)
    result = await _cycle(tmp_path)
    assert result.rescued == 0
    assert result.written is False


async def test_memory_skips_dead_and_reuses_cached_ok(tmp_path, wired, monkeypatch):
    new_raw = "vless://u@5.6.7.8:443?security=tls&sni=b.com#c"
    new_link = parse_link(new_raw)
    wired["fetch"] = "\n".join([LINK.raw, LINK2.raw, new_raw])
    tested = []

    async def fake_test_many(links, **kw):
        tested.extend(links)
        return [_TestResult(new_link, True, 50.0, country="US", colo="IAD",
                            region="north-america")]

    monkeypatch.setattr(collector, "test_many", fake_test_many)
    memory = {
        LINK2.tag: {"status": "dead", "epoch": time.time()},
        LINK.tag: {"status": "ok", "epoch": time.time(), "latency_ms": 123.4,
                   "raw": LINK.raw, "country": "DE", "colo": "FRA",
                   "region": "europe"},
    }
    result = await _cycle(tmp_path, test_memory=memory, retest_ok_minutes=180,
                          cf_rescue=False)
    assert [link.tag for link in tested] == [new_link.tag]
    assert LINK2.tag not in wired["prechecked"]   # memory-dead is never dialed again
    assert result.skipped_dead == 1
    assert result.cached_ok == 1
    assert result.tested == 1
    assert result.working == 2
    assert result.written is True
    metas = {m["tag"]: m for m in result.singbox_meta}
    assert metas[LINK.tag]["country"] == "DE"
    assert metas[LINK.tag]["region"] == "europe"
    assert metas[new_link.tag]["country"] == "US"
    assert metas[new_link.tag]["region"] == "north-america"
    updates = {u["tag"]: u for u in result.server_updates}
    assert set(updates) == {new_link.tag}
    assert updates[new_link.tag]["status"] == "ok"
    assert updates[new_link.tag]["country"] == "US"
    assert LINK.tag in result.pool_raw and LINK2.tag not in result.pool_raw


async def test_server_precheck_rejects_unreachable_before_full_test(tmp_path, wired):
    wired["fetch"] = "\n".join([LINK.raw, LINK2.raw])
    wired["precheck"] = {LINK2.tag: "tcp precheck: timeout"}
    wired["results"] = [
        _TestResult(LINK, True, 50.0, country="US", colo="IAD",
                    region="north-america"),
    ]
    result = await _cycle(tmp_path, cf_rescue=False)
    assert wired["prechecked"] == [LINK.tag, LINK2.tag]
    assert wired["tested"] == [LINK.tag]
    assert result.precheck_dead == 1
    assert result.skipped_dead == 1
    assert result.tested == 1 and result.working == 1 and result.written is True
    updates = {u["tag"]: u for u in result.server_updates}
    assert updates[LINK2.tag]["status"] == "dead"
    assert updates[LINK2.tag]["error"] == "tcp precheck: timeout"
    assert updates[LINK.tag]["status"] == "ok"
    assert LINK.tag in result.pool_raw and LINK2.tag not in result.pool_raw

async def test_server_precheck_demotes_cached_ok_and_persists_without_tests(tmp_path, wired, monkeypatch):
    wired["fetch"] = LINK.raw
    wired["precheck"] = {LINK.tag: "tcp precheck: ConnectionRefusedError: refused"}

    async def boom(links, **kw):
        raise AssertionError("precheck-dead cached tag must not run full tests")

    monkeypatch.setattr(collector, "test_many", boom)
    memory = {LINK.tag: {"status": "ok", "epoch": time.time(),
                         "latency_ms": 40.0, "raw": LINK.raw,
                         "country": "DE", "colo": "FRA", "region": "europe"}}
    result = await _cycle(tmp_path, test_memory=memory, retest_ok_minutes=180,
                          cf_rescue=False)
    assert result.precheck_dead == 1
    assert result.skipped_dead == 1
    assert result.cached_ok == 0
    assert result.tested == 0
    assert result.written is False and result.working == 0
    updates = {u["tag"]: u for u in result.server_updates}
    assert updates[LINK.tag]["status"] == "dead"
    assert "tcp precheck" in updates[LINK.tag]["error"]

async def test_due_cached_ok_is_retested_and_dies_on_failure(tmp_path, wired, monkeypatch):
    wired["fetch"] = LINK.raw
    tested = []

    async def fake_test_many(links, **kw):
        tested.extend(links)
        return [_TestResult(LINK, False, error="timeout")]

    monkeypatch.setattr(collector, "test_many", fake_test_many)
    memory = {LINK.tag: {"status": "ok", "epoch": time.time() - 200 * 60,
                         "latency_ms": 100.0, "raw": LINK.raw,
                         "country": "DE", "region": "europe"}}
    result = await _cycle(tmp_path, test_memory=memory, retest_ok_minutes=180,
                          cf_rescue=False)
    assert [link.tag for link in tested] == [LINK.tag]
    assert result.cached_ok == 0
    assert result.tested == 1
    assert result.working == 0
    assert result.written is False
    updates = {u["tag"]: u for u in result.server_updates}
    assert updates[LINK.tag]["status"] == "dead"
    assert updates[LINK.tag]["error"] == "timeout"


async def test_cached_only_cycle_does_not_retest_or_restart(tmp_path, wired, monkeypatch):
    wired["fetch"] = LINK.raw

    async def boom(links, **kw):
        raise AssertionError("cached-only cycle must not run tests")

    monkeypatch.setattr(collector, "test_many", boom)
    memory = {LINK.tag: {"status": "ok", "epoch": time.time(), "latency_ms": 90.0,
                         "raw": LINK.raw, "country": "DE", "region": "europe"}}
    result = await _cycle(tmp_path, test_memory=memory, retest_ok_minutes=180,
                          cf_rescue=False)
    assert result.cached_ok == 1
    assert result.tested == 0
    assert result.working == 1
    assert result.written is False


async def test_fresh_links_are_not_starved_by_due_cached_memory(tmp_path, wired, monkeypatch):
    wired["fetch"] = "\n".join([LINK.raw, LINK2.raw])
    tested = []

    async def fake_test_many(links, **kw):
        tested.extend(link.tag for link in links)
        return []

    monkeypatch.setattr(collector, "test_many", fake_test_many)
    old = time.time() - 500 * 60
    memory = {}
    for i in range(12):
        raw = "vless://u@9.9.9.%d:443?security=tls&sni=old%d.com#o%d" % (i + 1, i, i)
        link = parse_link(raw)
        memory[link.tag] = {
            "status": "ok", "epoch": old, "latency_ms": 10.0,
            "raw": raw, "country": "US", "region": "north-america",
        }
    result = await _cycle(tmp_path, test_memory=memory, retest_ok_minutes=1,
                          max_test=4, cf_rescue=False)
    assert LINK.tag in tested and LINK2.tag in tested
    assert len(tested) <= 4
    # 75% of the budget may go to fresh links; the rest to due revalidation.
    assert len(tested) <= 4 and any(t not in (LINK.tag, LINK2.tag) for t in tested)
