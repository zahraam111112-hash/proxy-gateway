"""Xray's dialect, and the one thing it must never do either: direct egress."""
import json
import os

import pytest

from proxgate import xray as builder
from proxgate.links import LinkError, parse_link

VLESS = parse_link("vless://u@1.2.3.4:443?security=tls&sni=a.com#a")
WS = parse_link("vless://u@1.2.3.4:443?security=tls&type=ws&path=/p&host=h.com#w")
REALITY = parse_link(
    "vless://u@1.2.3.4:443?security=reality&pbk=KEY&sid=ab&fp=chrome&type=tcp#r")
XHTTP = parse_link("vless://u@1.2.3.4:443?security=tls&type=xhttp&path=/x#x")
#: Private, because Xray only allows plaintext vless on private/loopback
#: addresses — its error text says "or domain" but refuses domains too.
#: tcp+http obfuscation is what this fixture exists to exercise.
TCPHTTP = parse_link("vless://u@10.0.0.5:80?security=none&type=tcp&headerType=http#t")
TROJAN = parse_link("trojan://p@h.com:443#b")
HY2 = parse_link("hysteria2://p@h.com:443#h")


def _protocols(config: dict) -> set[str]:
    return {o["protocol"] for o in config["outbounds"]}


def test_no_freedom_outbound_can_ever_be_emitted():
    for config in (builder.build([VLESS, TROJAN], socks_port=1081, test_url="https://x/204"),
                   builder.build([], socks_port=1081, test_url="https://x/204")):
        assert "freedom" not in _protocols(config)


def test_empty_pool_blackholes_everything():
    config = builder.build([], socks_port=1081, test_url="https://x/204")
    rule = config["routing"]["rules"][0]
    assert rule["outboundTag"] == builder.BLOCK
    assert "balancers" not in config["routing"]


def test_pooled_config_has_an_explicit_block_fallback():
    config = builder.build([VLESS], socks_port=1081, test_url="https://x/204")
    rules = config["routing"]["rules"]
    assert rules[0]["balancerTag"] == builder.POOL
    assert rules[-1]["outboundTag"] == builder.BLOCK


@pytest.mark.parametrize("kind", ["quic", "domainsocket", "mystery"])
def test_unsupported_transport_is_refused_not_poisoning_the_pool(kind):
    link = parse_link(
        "vless://u@1.2.3.4:443?security=tls&type=%s#x" % kind)
    assert builder.can_render(link) is False
    with pytest.raises(LinkError):
        builder.to_xray(link)


def test_h2c_normalises_to_h2():
    link = parse_link("vless://u@1.2.3.4:443?security=tls&type=h2c#x")
    assert link.transport == "h2"
    assert builder.to_xray(link)["streamSettings"]["network"] == "h2"


def test_tls_never_emits_removed_allowinsecure_field():
    """Xray 26.11.9 rejects the entire config when allowInsecure is present."""
    link = parse_link(
        "trojan://p@1.2.3.4:443?security=tls&sni=x.com&allowInsecure=1&host=x.com#t")
    tls = builder.to_xray(link)["streamSettings"]["tlsSettings"]
    assert "allowInsecure" not in tls
    assert tls["verifyPeerCertByName"] == "x.com"


def test_listener_is_loopback_only():
    """Reachable by sing-box, never by another container."""
    config = builder.build([VLESS], socks_port=1081, test_url="https://x/204")
    assert config["inbounds"][0]["listen"] == "127.0.0.1"


def test_pool_balancer_has_an_observatory():
    """leastPing ranks by latency; without an observatory it has no data.
    It is a top-level key — nested under routing, Xray refuses the config with
    "not all dependencies are resolved"."""
    config = builder.build([VLESS], socks_port=1081, test_url="https://x/204")
    assert config["observatory"]["probeUrl"] == "https://x/204"
    assert "observatory" not in config["routing"]
    assert config["routing"]["balancers"][0]["strategy"]["type"] == "leastPing"


def test_hysteria2_is_refused():
    assert builder.can_render(HY2) is False


def test_plaintext_vless_goes_to_singbox():
    """Current Xray refuses vless with neither TLS nor encryption:
    "vless without TLS or other encryption is prohibited". sing-box runs it,
    so it must be routed there instead of failing Xray's whole config."""
    plain = parse_link("vless://u@8.8.8.8:49313?security=none#plain")
    assert builder.can_render(plain) is False
    with pytest.raises(LinkError):
        builder.to_xray(plain)


def test_vless_with_encryption_is_still_xray_renderable():
    enc = parse_link(
        "vless://u@8.8.8.8:443?security=none"
        "&encryption=mlkem768x25519plus.native.0rtt.abc#e")
    assert builder.can_render(enc) is True


def test_plaintext_vless_on_a_private_ip_is_xray_renderable():
    """Xray's real exemption is private/loopback only. Refusing those too would
    strand tcp+http configs, which sing-box cannot run at all, between the two
    cores — nothing would carry them."""
    for url in ("vless://u@10.0.0.5:80?security=none#p",
                "vless://u@127.0.0.1:80?security=none#l",
                "vless://u@localhost:80?security=none#h"):
        assert builder.can_render(parse_link(url)) is True, url


def test_plaintext_vless_on_a_domain_is_still_refused():
    """The error text says "private IP or domain", but measured against
    26.11.9 a domain is refused exactly like a public IP. Believing the
    message put a domain link in the pool and lost the whole Xray config."""
    public = parse_link("vless://u@uspanel.unixzone.us:443?security=none#d")
    assert builder.can_render(public) is False


def test_xhttp_is_carried():
    """The transport sing-box has never implemented — this is why Xray is here."""
    stream = builder.to_xray(XHTTP)["streamSettings"]
    assert stream["network"] == "xhttp"
    assert stream["xhttpSettings"]["path"] == "/x"


def test_tcp_http_obfuscation_is_carried():
    stream = builder.to_xray(TCPHTTP)["streamSettings"]
    assert stream["network"] == "tcp"
    assert stream["tcpSettings"]["header"]["type"] == "http"


def test_reality_always_carries_a_fingerprint():
    reality = builder.to_xray(REALITY)["streamSettings"]["realitySettings"]
    assert reality["fingerprint"] == "chrome"
    assert reality["publicKey"] == "KEY"


def test_ws_headers_are_preserved():
    ws = builder.to_xray(WS)["streamSettings"]["wsSettings"]
    assert ws["path"] == "/p"
    assert ws["headers"]["Host"] == "h.com"


def test_vless_flow_is_passed_verbatim():
    """Xray understands the -udp443 suffix sing-box rejects."""
    link = parse_link("vless://u@1.2.3.4:443?security=tls&flow=xtls-rprx-vision-udp443#v")
    user = builder.to_xray(link)["settings"]["vnext"][0]["users"][0]
    assert user["flow"] == "xtls-rprx-vision-udp443"


def test_shadowsocks_uses_xray_protocol_name():
    ss = parse_link("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#s")
    out = builder.to_xray(ss)
    assert out["protocol"] == "shadowsocks"
    assert out["settings"]["servers"][0]["method"] == "aes-256-gcm"


def test_legacy_shadowsocks_cipher_is_left_to_singbox():
    legacy = parse_link("ss://YWVzLTEyOC1jZmI6cGFzcw==@1.2.3.4:8388#legacy")
    assert builder.can_render(legacy) is False
    with pytest.raises(LinkError):
        builder.to_xray(legacy)


def test_write_atomic_leaves_no_partial_file(tmp_path):
    path = tmp_path / "xray.json"
    builder.write_atomic({"a": 1}, str(path))
    assert json.loads(path.read_text()) == {"a": 1}
    assert not os.path.exists(str(path) + ".tmp")
