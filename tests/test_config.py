"""The property this whole project exists for: no direct egress, ever."""
import json
import os

import pytest

from proxgate import config as builder
from proxgate.links import parse_link

VLESS = parse_link("vless://u@1.2.3.4:443?security=tls&sni=a.com#a")
TROJAN = parse_link("trojan://p@h.com:443#b")


def _outbound_types(config: dict) -> set[str]:
    return {o["type"] for o in config["outbounds"]}


def test_no_direct_outbound_can_ever_be_emitted():
    for config in (builder.build([VLESS, TROJAN], test_url="https://x/204"),
                   builder.build([], test_url="https://x/204")):
        assert "direct" not in _outbound_types(config)


def test_final_route_is_block_not_direct():
    config = builder.build([VLESS], test_url="https://x/204")
    assert config["route"]["final"] == builder.BLOCK


def test_empty_pool_still_blocks():
    """No configs is the dangerous case: the listeners stay up so callers get a
    clean refusal, and the final route is block so nothing can use the host uplink."""
    config = builder.build([], test_url="https://x/204")
    assert config["route"]["final"] == builder.BLOCK
    assert _outbound_types(config) == {"block"}
    assert config["inbounds"], "listeners must exist even with an empty pool"


def test_both_listeners_are_present():
    config = builder.build([VLESS], test_url="https://x/204",
                           socks_port=1080, http_port=8080)
    ports = {i["listen_port"] for i in config["inbounds"]}
    assert ports == {1080, 8080}


def test_urltest_groups_only_real_outbounds():
    config = builder.build([VLESS, TROJAN], test_url="https://x/204")
    group = next(o for o in config["outbounds"] if o["type"] == "urltest")
    real = [o["tag"] for o in config["outbounds"]
            if o["type"] not in ("urltest", "block")]
    assert group["outbounds"] == real


def test_route_sends_both_inbounds_to_the_pool():
    config = builder.build([VLESS], test_url="https://x/204")
    rule = config["route"]["rules"][0]
    assert set(rule["inbound"]) == {"mixed-in", "mixed-in-http"}
    assert rule["outbound"] == "auto"


def test_write_atomic_leaves_no_partial_file(tmp_path):
    path = tmp_path / "singbox.json"
    builder.write_atomic({"a": 1}, str(path))
    assert json.loads(path.read_text()) == {"a": 1}
    assert not os.path.exists(str(path) + ".tmp")


def test_write_atomic_replaces_existing(tmp_path):
    path = tmp_path / "singbox.json"
    builder.write_atomic({"old": True}, str(path))
    builder.write_atomic({"new": True}, str(path))
    assert json.loads(path.read_text()) == {"new": True}


def test_bad_config_is_reported_not_raised(tmp_path):
    ok, why = builder.validate("/nonexistent/sing-box", str(tmp_path / "x.json"))
    assert ok is False and why
