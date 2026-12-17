import base64
import json

import pytest

from proxgate.links import LinkError, parse_link, parse_many, tag_for

VLESS = ("vless://uuid-1234@1.2.3.4:443?encryption=none&security=reality"
         "&sni=a.com&pbk=XYZ&sid=ab&fp=chrome&type=tcp&flow=xtls-rprx-vision#n1")
TROJAN = "trojan://pass@h.com:443?sni=x.com&type=ws&path=/ws#t1"
HY2 = "hysteria2://pw@9.9.9.9:443?sni=h.com&obfs=salamander&obfs-password=z#h1"
TUIC = "tuic://uuid-x:pw-y@3.3.3.3:443?sni=t.com#u1"


def _vmess(**fields) -> str:
    base = {"v": "2", "add": "8.8.4.4", "port": "443", "id": "abc-def",
            "aid": "0", "net": "ws", "path": "/p", "host": "hh.com",
            "tls": "tls", "sni": "hh.com"}
    base.update(fields)
    return "vmess://" + base64.b64encode(json.dumps(base).encode()).decode()


def test_vless_keeps_encryption_and_reality():
    link = parse_link(VLESS)
    out = link.to_singbox()
    assert out["uuid"] == "uuid-1234"
    assert out["flow"] == "xtls-rprx-vision"
    assert out["tls"]["reality"]["public_key"] == "XYZ"
    assert out["tls"]["reality"]["short_id"] == "ab"


def test_vless_encryption_is_never_silently_dropped():
    """A non-'none' encryption is xray-only. It must raise, not vanish —
    silently dropping it produces a config that parses and never connects."""
    link = parse_link(
        "vless://u@1.1.1.1:443?encryption=aes-128-gcm&security=tls#x")
    with pytest.raises(LinkError, match="xray-only"):
        link.to_singbox()


def test_tcp_header_http_is_refused_not_stripped():
    link = parse_link("vless://u@1.1.1.1:443?type=tcp&headerType=http&host=a.com#x")
    with pytest.raises(LinkError, match="headerType=http"):
        link.to_singbox()


def test_trojan_is_tls_by_definition():
    out = parse_link("trojan://p@h.com:443#x").to_singbox()
    assert out["type"] == "trojan"
    assert out["tls"]["enabled"] is True


def test_trojan_ws_transport():
    out = parse_link(TROJAN).to_singbox()
    assert out["transport"] == {"type": "ws", "path": "/ws"}


def test_hysteria2_with_obfs():
    out = parse_link(HY2).to_singbox()
    assert out["type"] == "hysteria2"
    assert out["obfs"] == {"type": "salamander", "password": "z"}


def test_hysteria2_is_always_tls_even_when_it_verifies_certs():
    # `insecure=0` means "verify the certificate", not "no TLS". Hysteria2 is
    # QUIC and has no plaintext variant; reading the flag as "is TLS on"
    # emitted a TLS-less config that sing-box refused outright.
    for query in ("insecure=0", "insecure=1", "sni=h.com"):
        out = parse_link("hysteria2://pw@h.com:443?%s#h" % query).to_singbox()
        assert out["tls"]["enabled"] is True, query


def test_vless_vision_udp443_suffix_is_dropped():
    # xray knows `xtls-rprx-vision-udp443`; sing-box rejects the whole config
    # over the suffix, so the transport part is what must survive.
    out = parse_link(
        "vless://u@h.com:443?security=reality&pbk=k&sid=ab&flow=xtls-rprx-vision-udp443#a"
    ).to_singbox()
    assert out["flow"] == "xtls-rprx-vision"
    assert out["tls"]["reality"]["public_key"] == "k"


def test_unsupported_utls_fingerprint_is_dropped_not_forwarded():
    # `fp=unsafe` is an xray-only sentinel meaning "use the plain TLS client".
    # Forwarding it made sing-box reject the config; outside REALITY the plain
    # client is exactly what the link asked for, so utls is simply omitted.
    out = parse_link("vless://u@h.com:443?security=tls&fp=unsafe&sni=a.com#a").to_singbox()
    assert "utls" not in out["tls"]
    assert out["tls"]["enabled"] is True


def test_reality_always_gets_utls():
    # A REALITY handshake borrows a real browser's ClientHello; with no
    # fingerprint on the link, sing-box refuses rather than guessing.
    for query in ("security=reality&pbk=k", "security=reality&pbk=k&fp=unsafe"):
        out = parse_link("vless://u@h.com:443?%s#a" % query).to_singbox()
        assert out["tls"]["utls"]["enabled"] is True, query


def test_a_real_browser_fingerprint_is_kept_as_is():
    out = parse_link("vless://u@h.com:443?security=tls&fp=firefox#a").to_singbox()
    assert out["tls"]["utls"]["fingerprint"] == "firefox"


def test_tuic_carries_uuid_and_password():
    out = parse_link(TUIC).to_singbox()
    assert (out["uuid"], out["password"]) == ("uuid-x", "pw-y")


def test_vmess_ws_with_host_header():
    out = parse_link(_vmess()).to_singbox()
    assert out["transport"]["headers"]["Host"] == "hh.com"


@pytest.mark.parametrize("body,expected", [
    ("YWVzLTI1Ni1nY206cGFzcw==@5.6.7.8:8388", ("aes-256-gcm", "pass", "5.6.7.8")),
    (base64.b64encode(b"aes-256-gcm:secret@1.1.1.1:9000").decode(),
     ("aes-256-gcm", "secret", "1.1.1.1")),
])
def test_shadowsocks_both_encodings(body, expected):
    link = parse_link("ss://" + body + "#s")
    assert (link.method, link.password, link.server) == expected


def test_shadowsocks_plain_credentials():
    link = parse_link("ss://aes-256-gcm:plain@2.2.2.2:1234#s")
    assert (link.method, link.password) == ("aes-256-gcm", "plain")


def test_tag_is_stable_and_distinct():
    assert tag_for(VLESS) == tag_for(VLESS)
    assert tag_for(VLESS) != tag_for(TROJAN)
    assert tag_for(VLESS).startswith("vless-")


def test_parse_many_drops_bad_lines_without_losing_good_ones():
    text = "\n".join([VLESS, "not a link", "shadowsocks://weird",
                      "vless://broken-no-port", TROJAN])
    links, problems = parse_many(text)
    assert {link.scheme for link in links} == {"vless", "trojan"}
    assert len(problems) == 2


def test_parse_many_deduplicates_identical_lines():
    links, _ = parse_many("\n".join([VLESS, VLESS, TROJAN]))
    assert len(links) == 2


def test_missing_port_is_an_error_not_a_default():
    with pytest.raises(LinkError):
        parse_link("vless://uuid@1.2.3.4?security=tls#x")
