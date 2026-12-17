"""Tests for the Go engine client and its integration in tester.test_many."""
import json

import pytest

from proxgate import go_tester
from proxgate import tester as tester_module
from proxgate.links import parse_link
from proxgate.tester import TestResult as Result
from proxgate.tester import test_many as run_test_many

VLESS = parse_link("vless://uuid-1@1.2.3.4:443?security=tls&sni=a.com#a")
TROJAN = parse_link("trojan://pass@5.6.7.8:443?security=tls#t")


def test_build_job_renders_each_xray_outbound():
    job = go_tester.build_job(
        [VLESS, TROJAN], test_url="https://x/204", geo_url="https://g/trace",
        timeout_s=5.0, concurrency=8, batch_size=16)
    assert job["test_url"] == "https://x/204"
    assert job["geo_url"] == "https://g/trace"
    assert job["timeout_s"] == 5.0 and job["concurrency"] == 8 and job["batch_size"] == 16
    assert [i["tag"] for i in job["items"]] == [VLESS.tag, TROJAN.tag]
    assert job["items"][0]["outbound"]["protocol"] == "vless"
    assert job["items"][0]["outbound"]["settings"]["vnext"][0]["address"] == "1.2.3.4"
    assert job["items"][1]["outbound"]["protocol"] == "trojan"


def test_parse_response_maps_tags_and_detects_missing_results():
    stdout = json.dumps({
        "results": [
            {"tag": TROJAN.tag, "ok": False, "error": "timeout"},
            {"tag": VLESS.tag, "ok": True, "latency_ms": 42.5,
             "country": "DE", "colo": "FRA"},
        ]
    }).encode()
    rows = go_tester.parse_response(stdout, [VLESS, TROJAN])
    assert rows[0]["tag"] == VLESS.tag and rows[0]["ok"] is True
    assert rows[1]["tag"] == TROJAN.tag

    with pytest.raises(RuntimeError):
        go_tester.parse_response(json.dumps({"results": []}).encode(), [VLESS])
    with pytest.raises(RuntimeError):
        go_tester.parse_response(b"not json", [VLESS])
    with pytest.raises(RuntimeError):
        go_tester.parse_response(json.dumps({"error": "boom"}).encode(), [VLESS])


async def test_test_many_uses_go_engine_for_xray_renderable_links(monkeypatch):
    calls = []

    def fake_binary():
        return "/fake/proxgate-go"

    async def fake_go(links, **kwargs):
        calls.append([l.tag for l in links])
        return [
            {"tag": link.tag, "ok": True, "latency_ms": 30.0,
             "country": "DE", "colo": "FRA", "error": ""}
            for link in links
        ]

    async def fake_precheck(link, timeout_s=2.5):
        return ""

    async def fail_group(*args, **kwargs):
        raise AssertionError("batch core should not run when Go engine succeeds")

    monkeypatch.setattr(tester_module.go_tester, "binary_path", fake_binary)
    monkeypatch.setattr(tester_module.go_tester, "test_links", fake_go)
    monkeypatch.setattr(tester_module, "_precheck_tcp", fake_precheck)
    monkeypatch.setattr(tester_module, "_test_group", fail_group)

    results = await run_test_many([VLESS, TROJAN], binary="sing-box",
                                  test_url="https://x/204", concurrency=4)
    assert calls == [[VLESS.tag, TROJAN.tag]]
    assert len(results) == 2
    assert all(r.ok and r.country == "DE" and r.colo == "FRA" for r in results)
    assert all(r.region == "europe" for r in results)


async def test_test_many_falls_back_to_batch_cores_when_go_engine_fails(monkeypatch):
    used_cores = []

    async def fake_go(links, **kwargs):
        raise RuntimeError("proxgate-go exited 1")

    async def fake_precheck(link, timeout_s=2.5):
        return ""

    async def fake_group(links, **kwargs):
        used_cores.append([l.tag for l in links])
        return [Result(l, True, 11.0, country="US", colo="IAD") for l in links]

    monkeypatch.setattr(tester_module.go_tester, "binary_path", lambda: "/fake/go")
    monkeypatch.setattr(tester_module.go_tester, "test_links", fake_go)
    monkeypatch.setattr(tester_module, "_precheck_tcp", fake_precheck)
    monkeypatch.setattr(tester_module, "_test_group", fake_group)

    results = await run_test_many([VLESS, TROJAN], binary="sing-box",
                                  test_url="https://x/204", concurrency=4)
    assert used_cores == [[VLESS.tag, TROJAN.tag]]
    assert [r.ok for r in results] == [True, True]
