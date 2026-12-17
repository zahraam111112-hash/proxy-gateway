"""Xray's dialect: the same Link, rendered for the other core.

The two cores cover different halves of the ecosystem, and neither covers all
of it. Xray speaks `xhttp`, `splithttp` and `kcp`, which sing-box has never
implemented; sing-box speaks `hysteria2` and `tuic`, which Xray does not have
at all. A gateway that runs only one of them throws away exits that work.

Xray is fail-closed the same way sing-box is: no `freedom` outbound is ever
emitted, and when the pool is empty a `blackhole` catches everything. A
`freedom` outbound here would be the exact leak the project exists to prevent,
so it is never constructed — not even as a fallback.
"""
from __future__ import annotations

import ipaddress
import json
import os

from .links import Link, LinkError

BLOCK = "blocked"
POOL = "auto"

#: Protocols sing-box has and Xray does not. Asking Xray to render one of
#: these would produce a config it rejects, so say so up front.
_XRAY_SCHEMES = {"vless", "vmess", "trojan", "ss", "shadowsocks"}

#: Xray's transport names differ from sing-box's for the same wire format.
_TRANSPORT_ALIASES = {"h2": "h2", "h2c": "h2", "http": "h2", "tcp": "tcp", "": "tcp"}

#: Transports this module actually renders for Xray. Anything else (quic
#: without its key settings, domainsocket, unknown future names) would fail
#: Xray's whole-file validation and take every other config down with it.
_XRAY_TRANSPORTS = frozenset({
    "tcp", "ws", "grpc", "http", "h2", "h2c", "httpupgrade",
    "xhttp", "splithttp", "kcp", "mkcp",
})

#: Shadowsocks ciphers current Xray-core accepts. Legacy feed ciphers such as
#: aes-128-cfb make `xray run -test` reject the *whole* config, so those links
#: stay on sing-box instead of poisoning the Xray pool.
_XRAY_SS_METHODS = frozenset({
    "aes-128-gcm", "aes-256-gcm",
    "chacha20-poly1305", "chacha20-ietf-poly1305",
    "xchacha20-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305", "none",
})


def can_render(link: Link) -> bool:
    """True when Xray is the core that can carry this config."""
    if link.scheme not in _XRAY_SCHEMES:
        return False
    if link.transport not in _XRAY_TRANSPORTS:
        return False
    if link.scheme == "ss" and (link.method or "").lower() not in _XRAY_SS_METHODS:
        return False
    return not _refused_by_xray(link)


def _refused_by_xray(link: Link) -> str:
    """Reasons Xray rejects a config that sing-box happily runs.

    Current Xray refuses `vless` with `security: none` and `encryption: none`
    — "vless without TLS or other encryption is prohibited unless the server
    address is a private IP or domain". These links are common in harvested
    feeds and sing-box accepts them, so they must go to sing-box rather than
    fail the whole Xray config.

    Only private and loopback addresses are exempt, which is narrower than the
    message implies: Xray says "private IP or domain" but refuses a domain
    just the same. Measured against 26.11.9 — `uspanel.unixzone.us` and
    `ip.sb` were both rejected, `10.0.0.5`, `127.0.0.1` and `localhost` were
    accepted. So the domain half of that sentence does not exist, and treating
    it as if it did rejected the whole pool for one link.
    """
    if link.scheme != "vless" or link.tls:
        return ""
    if (link.encryption or "none") != "none":
        return ""
    if _is_private(link.server):
        return ""
    return "vless without TLS or encryption on a public address"


def _is_private(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host == "localhost"
    return address.is_private or address.is_loopback


def to_xray(link: Link) -> dict:
    """One Xray outbound for this link."""
    if link.scheme not in _XRAY_SCHEMES:
        raise LinkError("%s has no Xray equivalent" % link.scheme)
    if link.transport not in _XRAY_TRANSPORTS:
        raise LinkError("xray cannot carry transport %r" % link.transport)
    if link.scheme == "ss" and (link.method or "").lower() not in _XRAY_SS_METHODS:
        raise LinkError("xray cannot carry shadowsocks method %r" % link.method)
    refused = _refused_by_xray(link)
    if refused:
        raise LinkError("xray cannot carry this: %s" % refused)

    out: dict = {"tag": link.tag, "protocol": link.scheme}

    if link.scheme == "ss":
        out["protocol"] = "shadowsocks"
        out["settings"] = {"servers": [{
            "address": link.server, "port": link.port,
            "method": link.method, "password": link.password,
        }]}
    else:
        if link.scheme == "vless":
            user = {"id": link.uuid, "encryption": link.encryption or "none"}
            if link.flow:
                # Xray understands the "-udp443" suffix; sing-box does not.
                user["flow"] = link.flow
        elif link.scheme == "vmess":
            user = {"id": link.uuid, "security": link.security or "auto",
                    "alterId": link.alter_id}
        else:  # trojan
            user = {"password": link.password}

        if link.scheme in ("vless", "vmess"):
            out["settings"] = {"vnext": [{
                "address": link.server, "port": link.port, "users": [user],
            }]}
        else:
            out["settings"] = {"servers": [{
                "address": link.server, "port": link.port, **user,
            }]}

    stream = _stream_settings(link)
    if stream:
        out["streamSettings"] = stream
    return out


def _stream_settings(link: Link) -> dict:
    """TLS + transport, in Xray's nested-dict shape."""
    stream: dict = {}

    transport = _TRANSPORT_ALIASES.get(link.transport, link.transport)
    stream["network"] = transport
    transport_block = _transport_block(link, transport)
    if transport_block:
        stream[transport + "Settings"] = transport_block

    if link.reality_public_key:
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": link.sni,
            "publicKey": link.reality_public_key,
            "shortId": link.reality_short_id,
            # REALITY needs a real ClientHello to borrow; "chrome" is the
            # profile every subscription assumes when it omits one.
            "fingerprint": link.fingerprint or "chrome",
        }
    elif link.tls:
        stream["security"] = "tls"
        tls: dict = {"serverName": link.sni}
        if link.alpn:
            tls["alpn"] = list(link.alpn)
        if link.fingerprint:
            tls["fingerprint"] = link.fingerprint
        if link.insecure:
            # Xray 26.11.9 removed allowInsecure and rejects the *whole*
            # config when it sees it. Use the replacement field instead:
            # verify the certificate against the SNI/Host names while still
            # allowing the connection to dial an IP endpoint.
            names = []
            for value in (link.sni, link.host):
                if value and value not in names:
                    names.append(value)
            if names:
                tls["verifyPeerCertByName"] = ",".join(names)
        stream["tlsSettings"] = tls
    else:
        stream["security"] = "none"

    return stream


def _transport_block(link: Link, transport: str) -> dict:
    if transport == "ws":
        block: dict = {"path": link.path or "/"}
        if link.host:
            block["headers"] = {"Host": link.host}
        return block
    if transport == "grpc":
        return {"serviceName": link.service_name or link.path}
    if transport in ("xhttp", "splithttp"):
        block = {"path": link.path or "/"}
        if link.host:
            block["host"] = link.host
        return block
    if transport == "h2":
        block = {"path": link.path or "/"}
        if link.host:
            block["host"] = [link.host]
        return block
    if transport == "httpupgrade":
        block = {"path": link.path or "/"}
        if link.host:
            block["host"] = link.host
        return block
    if transport in ("kcp", "mkcp"):
        return {}
    if transport == "tcp" and link.header_type == "http":
        # The obfuscation sing-box cannot do at all. Here it is supported, so
        # it is carried rather than refused.
        block = {"header": {"type": "http", "request": {"path": [link.path or "/"]}}}
        if link.host:
            block["header"]["request"]["headers"] = {"Host": [link.host]}
        return block
    return {}


def build(links: list[Link], *, socks_port: int, test_url: str,
          probe_interval: str = "3m") -> dict:
    """A full Xray config whose only exit is the tested pool.

    There is deliberately no `freedom` outbound anywhere in this file. When
    `links` is empty the balancer has no members and the blackhole catches
    every connection, so a caller gets a refusal instead of this host's IP.
    """
    outbounds: list[dict] = []
    for link in links:
        outbound = to_xray(link)
        outbound["tag"] = "p-" + outbound["tag"]
        outbounds.append(outbound)

    tags = [o["tag"] for o in outbounds]

    config: dict = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "xray-in",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "settings": {"udp": True, "auth": "noauth"},
        }],
        "outbounds": [*outbounds, {"tag": BLOCK, "protocol": "blackhole"}],
    }

    if tags:
        # leastPing reads its data from the observatory, and `observatory` is a
        # top-level key — nesting it under routing fails with "not all
        # dependencies are resolved". Without it the balancer has no latency
        # data and picks arbitrarily, so it is not an optional extra.
        config["observatory"] = {
            "subjectSelector": ["p-"],
            "probeUrl": test_url,
            "probeInterval": probe_interval,
        }
        config["routing"] = {
            "balancers": [{
                "tag": POOL,
                "selector": ["p-"],
                "strategy": {"type": "leastPing"},
            }],
            "rules": [{
                "type": "field",
                "inboundTag": ["xray-in"],
                "balancerTag": POOL,
            }, {
                # Xray's default for unmatched traffic is the first outbound,
                # not a hole. Spell the fail-closed fallback out explicitly.
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": BLOCK,
            }],
        }
    else:
        # No pool: everything in is everything out — straight into the hole.
        config["routing"] = {
            "rules": [{"type": "field", "inboundTag": ["xray-in"],
                       "outboundTag": BLOCK}],
        }

    return config


def write_atomic(config: dict, path: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
