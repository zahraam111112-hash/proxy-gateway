import base64
import json

import pytest

from proxgate.subscription import _links_from_json, decode_subscription

LINKS = ["vless://u@1.1.1.1:443#a", "trojan://p@2.2.2.2:443#b"]


def test_plain_text_list():
    assert decode_subscription("\n".join(LINKS)) == LINKS


def test_base64_of_a_list():
    body = base64.b64encode("\n".join(LINKS).encode()).decode()
    assert decode_subscription(body) == LINKS


def test_unpadded_base64():
    body = base64.b64encode("\n".join(LINKS).encode()).decode().rstrip("=")
    assert decode_subscription(body) == LINKS


def test_json_with_proxies_key():
    body = json.dumps({"proxies": LINKS})
    assert decode_subscription(body) == LINKS


def test_json_with_nested_outbounds():
    body = json.dumps({"outbounds": [{"link": LINKS[0]}, {"url": LINKS[1]}]})
    assert decode_subscription(body) == LINKS


def test_empty_body_yields_nothing():
    assert decode_subscription("") == []
    assert decode_subscription("   ") == []


def test_junk_body_does_not_raise():
    assert decode_subscription("<<<not anything>>>") == []


def test_comments_and_blank_lines_are_ignored():
    body = "# a comment\n\n" + LINKS[0] + "\n   \n" + LINKS[1]
    assert decode_subscription(body) == LINKS


def test_duplicate_links_appear_once():
    body = json.dumps({"proxies": LINKS + LINKS})
    assert _links_from_json({"proxies": LINKS + LINKS}) == LINKS


def test_json_walker_ignores_non_link_strings():
    assert _links_from_json({"proxies": [{"name": "hello", "port": 443}]}) == []


async def test_fetch_all_uses_stdlib_and_survives_a_dead_source(monkeypatch):
    from proxgate import subscription

    def fake_fetch(url, timeout_s):
        if "bad" in url:
            raise OSError("boom")
        return "\n".join(LINKS)

    monkeypatch.setattr(subscription, "_fetch_sync", fake_fetch)
    report = await subscription.fetch_all([
        {"name": "good", "url": "http://good.example/sub"},
        {"name": "dead", "url": "http://bad.example/sub"},
    ])
    assert [s.links for s in report.sources] == [2, 0]
    assert report.sources[0].error == ""
    assert "boom" in report.sources[1].error
    assert report.texts == ["\n".join(LINKS), ""]
    assert report.text == "\n".join(LINKS)
