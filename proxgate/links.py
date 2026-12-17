"""A share link, read into a core-neutral description.

A subscription line is a URI. Three cores could run it and each wants its own
JSON dialect, so this module picks none of them: it turns the URI into a
`Link` — what the link *says* — and `to_singbox` renders that. Everything here
is pure: no network, no files, no processes, so the only thing it can get wrong
is a malformed line, which is exactly what a person pastes and what a scraper
harvests.

Two fields are the classic casualties of a hand-rolled parser and are carried
explicitly: vless `encryption` (dropping it makes every real server reject the
handshake) and tcp `headerType=http` (an HTTP-obfuscated TCP transport, not a
transport of its own).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
from dataclasses import dataclass, replace
from urllib.parse import parse_qs, unquote, urlsplit, urlunsplit

SCHEMES = ("vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic")


class LinkError(ValueError):
    """A line that cannot become an outbound: unknown scheme, missing field."""


@dataclass(frozen=True)
class Link:
    scheme: str
    server: str
    port: int
    tag: str
    #: vless / vmess / tuic
    uuid: str = ""
    #: ss / trojan / hysteria2 / tuic
    password: str = ""
    method: str = ""            # ss cipher
    alter_id: int = 0           # vmess
    security: str = "auto"      # vmess encryption
    flow: str = ""              # vless flow
    encryption: str = ""        # vless encryption — never drop this
    tls: bool = False
    sni: str = ""
    alpn: tuple[str, ...] = ()
    fingerprint: str = ""
    reality_public_key: str = ""
    reality_short_id: str = ""
    insecure: bool = False
    transport: str = "tcp"      # tcp / ws / grpc / http / h2 / quic
    path: str = ""
    host: str = ""
    service_name: str = ""
    header_type: str = ""       # tcp obfuscation: http
    #: hysteria2
    obfs: str = ""
    obfs_password: str = ""
    #: Original share link line (kept so the panel/local agent can export it).
    raw: str = ""

    def to_singbox(self) -> dict:
        """The outbound sing-box wants for this link."""
        out: dict = {"type": "", "tag": self.tag, "server": self.server,
                     "server_port": self.port}
        tls = _singbox_tls(self)
        if tls:
            out["tls"] = tls

        if self.scheme == "vless":
            out["type"] = "vless"
            out["uuid"] = self.uuid
            if self.flow:
                # xray accepts the "-udp443" variant; sing-box rejects the
                # whole config over the suffix, so it is dropped here.
                out["flow"] = self.flow.replace("-udp443", "")
            if self.encryption and self.encryption != "none":
                # sing-box only understands "none"; anything else is xray-only.
                raise LinkError("vless encryption=%r is xray-only" % self.encryption)
            out["packet_encoding"] = "xudp"

        elif self.scheme == "vmess":
            out["type"] = "vmess"
            out["uuid"] = self.uuid
            out["security"] = self.security or "auto"
            out["alter_id"] = self.alter_id

        elif self.scheme == "trojan":
            out["type"] = "trojan"
            out["password"] = self.password

        elif self.scheme == "ss":
            out["type"] = "shadowsocks"
            out["method"] = self.method
            out["password"] = self.password

        elif self.scheme in ("hysteria2", "hy2"):
            out["type"] = "hysteria2"
            out["password"] = self.password
            if self.obfs:
                out["obfs"] = {"type": self.obfs, "password": self.obfs_password}

        elif self.scheme == "tuic":
            out["type"] = "tuic"
            out["uuid"] = self.uuid
            out["password"] = self.password

        else:  # pragma: no cover — parse_link rejects these first
            raise LinkError("unsupported scheme %r" % self.scheme)

        transport = _singbox_transport(self)
        if transport:
            out["transport"] = transport
        return out

    @property
    def is_udp_protocol(self) -> bool:
        """QUIC-based protocols never tunnel over a TCP-only path."""
        return self.scheme in ("hysteria2", "hy2", "tuic")


#: sing-box's uTLS only knows real Chrome/Firefox/Safari/Edge/random profiles.
#: Subscriptions often carry `fp=unsafe`, which is an xray-only sentinel
#: meaning "no uTLS at all" — passing it through makes sing-box refuse the
#: whole config, so it is dropped and the ordinary TLS client is used.
_KNOWN_FINGERPRINTS = {
    "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
    "random", "randomized",
}


def _singbox_tls(link: Link) -> dict:
    if not link.tls:
        return {}
    tls: dict = {"enabled": True}
    if link.sni:
        tls["server_name"] = link.sni
    if link.insecure:
        tls["insecure"] = True
    if link.alpn:
        tls["alpn"] = list(link.alpn)
    if link.reality_public_key:
        tls["reality"] = {"enabled": True, "public_key": link.reality_public_key}
        if link.reality_short_id:
            tls["reality"]["short_id"] = link.reality_short_id
    fingerprint = link.fingerprint.lower()
    if fingerprint in _KNOWN_FINGERPRINTS:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    elif link.reality_public_key:
        # REALITY handshakes steal a real browser's, so "no uTLS" is not an
        # option there — fall back to Chrome rather than dropping the config.
        tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    return tls


#: Transports sing-box implements. Anything else in a link is xray's, and
#: silently rendering it as plain TCP would connect with the obfuscation
#: stripped — a config that looks alive and is not.
_SINGBOX_TRANSPORTS = {"tcp", "", "ws", "grpc", "http", "h2", "quic", "httpupgrade"}


def _singbox_transport(link: Link) -> dict:
    if link.transport == "ws":
        t: dict = {"type": "ws", "path": link.path or "/"}
        if link.host:
            t["headers"] = {"Host": link.host}
        return t
    if link.transport == "grpc":
        return {"type": "grpc", "service_name": link.service_name or link.path}
    if link.transport in ("http", "h2"):
        t = {"type": "http", "path": link.path or "/"}
        if link.host:
            t["host"] = [link.host]
        return t
    if link.transport == "httpupgrade":
        t = {"type": "httpupgrade", "path": link.path or "/"}
        if link.host:
            t["host"] = link.host
        return t
    if link.transport == "quic":
        return {"type": "quic"}
    if link.header_type == "http":
        # TCP carrying an HTTP-shaped header. sing-box has no tcpSettings, so
        # this config simply cannot run here — say so instead of silently
        # connecting with the obfuscation stripped.
        raise LinkError("tcp+http obfuscation (headerType=http) is xray-only")
    if link.transport not in _SINGBOX_TRANSPORTS:
        raise LinkError("transport %r is xray-only" % link.transport)
    return {}


def _b64(data: str) -> bytes:
    clean = "".join(data.split())
    clean += "=" * (-len(clean) % 4)
    try:
        return base64.b64decode(clean, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise LinkError("bad base64: %s" % exc) from exc


def _b64text(data: str) -> str:
    return _b64(data).decode("utf-8", errors="ignore")


def _one(params: dict, key: str, default: str = "") -> str:
    values = params.get(key) or []
    return values[0] if values else default


def _port(value) -> int:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        raise LinkError("bad port %r" % (value,)) from None
    if not 0 < port < 65536:
        raise LinkError("port out of range: %s" % port)
    return port


def _hostname(value) -> str:
    host = unquote(str(value or "")).strip().strip("[]")
    if not host:
        raise LinkError("no server address")
    return host


def _first_list(params: dict, key: str) -> tuple[str, ...]:
    raw = _one(params, key)
    return tuple(part for part in raw.replace("|", ",").split(",") if part) if raw else ()


_LOCAL_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip().strip("[]"))
    except ValueError:
        return False
    return True


def blocked_target_reason(host: str) -> str:
    """Why a config targeting ``host`` must not be tested, or "" if it is public.

    Feeds are public and anyone can inject a link. A link whose server is
    ``127.0.0.1``, ``169.254.169.254`` or another container's address would
    otherwise turn the tester into an internal port scanner / SSRF primitive.
    """
    value = (host or "").strip().strip("[]").lower().rstrip(".")
    if not value:
        return "empty server address"
    if value == "localhost" or value == "localhost.localdomain" or value.endswith(_LOCAL_HOST_SUFFIXES):
        return "local hostname"
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return ""
    if not address.is_global or address.is_multicast or address.is_unspecified:
        return "non-public address"
    return ""


def _uri_host(host: str) -> str:
    value = (host or "").strip()
    if ":" in value and not value.startswith("["):
        return "[%s]" % value
    return value


def rewrite_endpoint(raw: str, host: str, port: int) -> str:
    """A share link with only the endpoint replaced; everything else preserved."""
    line = (raw or "").strip()
    if not line or "://" not in line:
        return line
    scheme = line.split("://", 1)[0].lower()
    if scheme == "vmess":
        body = line[len("vmess://"):]
        cut = len(body)
        for marker in ("#", "?"):
            idx = body.find(marker)
            if idx != -1:
                cut = min(cut, idx)
        tail = body[cut:]
        try:
            data = json.loads(_b64text(body[:cut]))
        except (LinkError, ValueError):
            return line
        if not isinstance(data, dict):
            return line
        data["add"] = host
        data["port"] = int(port)
        encoded = base64.b64encode(
            json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        return "vmess://" + encoded + tail
    if scheme in ("vless", "trojan"):
        parts = urlsplit(line)
        userinfo = parts.netloc.rsplit("@", 1)[0] if "@" in parts.netloc else ""
        netloc = (_uri_host(host) + ":%d" % int(port))
        if userinfo:
            netloc = userinfo + "@" + netloc
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return line


def fingerprint(link: str) -> str:
    """Identity of a config, stable across the same line seen twice."""
    return hashlib.sha256(link.strip().encode()).hexdigest()


def tag_for(link: str) -> str:
    """A short, stable, filesystem- and JSON-safe name for this config."""
    scheme = link.split("://", 1)[0].lower()
    return "%s-%s" % (scheme, fingerprint(link)[:8])


def _tls_of(params: dict, server: str) -> dict:
    security = _one(params, "security", "").lower()
    sni = _one(params, "sni") or _one(params, "peer") or server
    return {
        "tls": security in ("tls", "reality", "xtls"),
        "sni": sni,
        "alpn": _first_list(params, "alpn"),
        "fingerprint": _one(params, "fp"),
        "reality_public_key": _one(params, "pbk"),
        "reality_short_id": _one(params, "sid"),
        "insecure": _one(params, "allowInsecure") in ("1", "true"),
    }


def _transport_of(params: dict) -> dict:
    kind = (_one(params, "type", "tcp") or "tcp").lower()
    if kind in ("", "tcp", "none", "raw"):
        header = _one(params, "headerType").lower()
        if header in ("http", "http1", "http2"):
            return {"header_type": "http", "host": _one(params, "host"),
                    "path": _one(params, "path", "/") or "/"}
        return {}
    if kind == "ws":
        return {"transport": "ws", "path": _one(params, "path", "/") or "/",
                "host": _one(params, "host")}
    if kind == "grpc":
        return {"transport": "grpc", "service_name": _one(params, "serviceName")}
    if kind in ("http", "h2", "h2c"):
        # h2c is cleartext HTTP/2, the same transport both cores call `h2`.
        return {"transport": "h2" if kind == "h2c" else kind,
                "path": _one(params, "path", "/") or "/",
                "host": _one(params, "host")}
    if kind == "quic":
        return {"transport": "quic"}
    # xhttp, splithttp, httpupgrade, kcp: xray-only, but they all still carry a
    # path and often a host. Dropping those here would render a transport that
    # connects to the right server on the wrong route.
    return {"transport": kind, "path": _one(params, "path", "/") or "/",
            "host": _one(params, "host")}


def _parse_vless(link: str) -> Link:
    parts = urlsplit(link)
    params = parse_qs(parts.query)
    server = _hostname(parts.hostname)
    return Link(
        scheme="vless", server=server, port=_port(parts.port), tag=tag_for(link),
        uuid=unquote(parts.username or ""),
        # Kept verbatim: xray understands the "-udp443" variant, so the
        # normalization belongs in the sing-box renderer, not here.
        flow=_one(params, "flow"),
        encryption=_one(params, "encryption"),
        **_tls_of(params, server), **_transport_of(params),
    )


def _parse_vmess(link: str) -> Link:
    body = link[len("vmess://"):]
    data = json.loads(_b64text(body))
    if not isinstance(data, dict):
        raise LinkError("vmess payload is not an object")
    server = _hostname(data.get("add"))
    tls = str(data.get("tls") or "").lower() == "tls"
    return Link(
        scheme="vmess", server=server, port=_port(data.get("port")), tag=tag_for(link),
        uuid=str(data.get("id") or ""),
        alter_id=int(data.get("aid") or 0),
        security=str(data.get("scy") or "auto"),
        tls=tls,
        sni=str(data.get("sni") or data.get("host") or server),
        alpn=tuple(str(data.get("alpn") or "").split(",")) if data.get("alpn") else (),
        fingerprint=str(data.get("fp") or ""),
        transport=str(data.get("net") or "tcp").lower(),
        path=str(data.get("path") or "/"),
        host=str(data.get("host") or ""),
        header_type=str(data.get("type") or "").lower()
        if str(data.get("net") or "").lower() == "tcp" else "",
    )


def _parse_shadowsocks(link: str) -> Link:
    body = link[len("ss://"):].split("#", 1)[0].split("?", 1)[0]
    head, at, addr = body.rpartition("@")

    # Two forms in the wild, and the second one hides the '@' inside base64:
    #   ss://base64(method:password)@host:port
    #   ss://base64(method:password@host:port)
    if not at:
        # Everything is base64: ss://base64(method:password@host:port)
        body = _b64text(body)
        head, _, addr = body.rpartition("@")
    elif ":" not in unquote(head):
        # Credentials alone are base64: ss://base64(method:password)@host:port
        try:
            head = _b64text(head)
        except LinkError:
            raise LinkError("ss: credentials are neither method:password nor base64") from None

    head = unquote(head)
    if ":" not in head:
        raise LinkError("ss: missing method:password")
    method, _, password = head.partition(":")
    host, _, port = addr.rpartition(":")
    if not host:
        raise LinkError("ss: missing host")
    return Link(scheme="ss", server=_hostname(host), port=_port(port),
                tag=tag_for(link), method=method, password=password)


def _parse_trojan(link: str) -> Link:
    parts = urlsplit(link)
    params = parse_qs(parts.query)
    server = _hostname(parts.hostname)
    tls_fields = _tls_of(params, server)
    tls_fields["tls"] = True  # trojan is TLS by definition
    return Link(
        scheme="trojan", server=server, port=_port(parts.port), tag=tag_for(link),
        password=unquote(parts.username or ""),
        **tls_fields, **_transport_of(params),
    )


def _parse_hysteria2(link: str) -> Link:
    parts = urlsplit(link)
    params = parse_qs(parts.query)
    server = _hostname(parts.hostname)
    return Link(
        scheme="hysteria2", server=server, port=_port(parts.port), tag=tag_for(link),
        password=unquote(parts.username or ""),
        # Hysteria2 is QUIC, so it is TLS by definition — there is no plain
        # variant. Reading `insecure` as "is TLS on" inverted it: `insecure=0`
        # means *verify* the certificate, and used to emit a config with no TLS
        # at all, which sing-box rejects outright.
        tls=True,
        sni=_one(params, "sni") or server,
        insecure=_one(params, "insecure") in ("1", "true"),
        obfs=_one(params, "obfs"),
        obfs_password=_one(params, "obfs-password"),
    )


def _parse_tuic(link: str) -> Link:
    parts = urlsplit(link)
    params = parse_qs(parts.query)
    server = _hostname(parts.hostname)
    return Link(
        scheme="tuic", server=server, port=_port(parts.port), tag=tag_for(link),
        uuid=unquote(parts.username or ""),
        password=unquote(parts.password or ""),
        tls=True,
        sni=_one(params, "sni") or server,
        alpn=_first_list(params, "alpn"),
        insecure=_one(params, "allow_insecure") in ("1", "true"),
    )


_PARSERS = {
    "vless": _parse_vless,
    "vmess": _parse_vmess,
    "trojan": _parse_trojan,
    "ss": _parse_shadowsocks,
    "hysteria2": _parse_hysteria2,
    "hy2": _parse_hysteria2,
    "tuic": _parse_tuic,
}


def parse_link(link: str) -> Link:
    line = (link or "").strip()
    scheme = line.split("://", 1)[0].lower() if "://" in line else ""
    parser = _PARSERS.get(scheme)
    if parser is None:
        raise LinkError("unsupported scheme %r" % (scheme or line[:20]))
    parsed = parser(line)
    if not parsed.raw:
        parsed = replace(parsed, raw=line)
    return parsed


def link_label(link: str) -> str:
    """A human handle for a line that may not parse — for problem messages."""
    tail = (link or "").split("#", 1)[0]
    host = tail.rsplit("@", 1)[-1] if "@" in tail else ""
    if host and host.count(":") <= 1:
        return host
    return (tail.split("://", 1)[0] or "?") + "://…"


def parse_many(text: str) -> tuple[list[Link], list[str]]:
    """Every line that parses, and a note for every line that does not."""
    links: list[Link] = []
    problems: list[str] = []
    seen: set[str] = set()
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "://" not in line:
            continue
        scheme = line.split("://", 1)[0].lower()
        if scheme not in _PARSERS:
            problems.append("unknown scheme: %s" % scheme)
            continue
        try:
            parsed = parse_link(line)
        except (LinkError, ValueError, TypeError) as exc:
            problems.append("%s: %s" % (link_label(line), exc))
            continue
        if parsed.tag in seen:
            continue
        seen.add(parsed.tag)
        links.append(parsed)
    return links, problems
