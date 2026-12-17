"""Operator/network labels for per-connection local probe profiles.

A laptop user switches between Wi-Fi, Irancell, MCI and other networks; the
same proxy config can work on one operator and fail on another (dead on the
server, alive on a laptop, or vice versa). Local test memory is therefore
keyed by (device, network). The server itself stays a single profile on its
own main IP.
"""
from __future__ import annotations

import re

KNOWN_NETWORKS = ("wifi", "irancell", "mci", "other", "unknown")
DEFAULT_NETWORK = "unknown"

_ALIASES = {
    "wifi": "wifi",
    "wi-fi": "wifi",
    "wi fi": "wifi",
    "wlan": "wifi",
    "wi-fi": "wifi",
    "wireless": "wifi",
    "wifi/home": "wifi",
    "home": "wifi",
    "وای فای": "wifi",
    "وایفای": "wifi",
    "وای-فای": "wifi",
    "وای‌فای": "wifi",
    "irancell": "irancell",
    "iran cell": "irancell",
    "mtn": "irancell",
    "mtn irancell": "irancell",
    "ایرانسل": "irancell",
    "ایران‌سل": "irancell",
    "mci": "mci",
    "hamrah": "mci",
    "hamrah aval": "mci",
    "hamrahe aval": "mci",
    "همراه اول": "mci",
    "همراه‌اول": "mci",
    "همراه": "mci",
    "other": "other",
    "other-network": "other",
    "سایر": "other",
    "سایر شبکه": "other",
}

_LABELS_FA = {
    "wifi": "وای‌فای",
    "irancell": "ایرانسل",
    "mci": "همراه اول",
    "other": "سایر",
    "unknown": "نامشخص",
}

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}$")


def normalize_network(value) -> str:
    raw = str(value or "").strip().lower().replace("ي", "ی").replace("ك", "ک")
    if not raw:
        return DEFAULT_NETWORK
    compact = " ".join(raw.split())
    if compact in _ALIASES:
        return _ALIASES[compact]
    if compact in _LABELS_FA:
        return compact
    # Allow a custom ASCII carrier/network key (e.g. "shatel", "rightel").
    if _SLUG_RE.match(compact):
        return compact
    return "other"


def network_label(value) -> str:
    key = normalize_network(value)
    return _LABELS_FA.get(key, key)


def profile_key(client: str, network=None) -> str:
    """Canonical key for a (device, network) local-test profile.

    No network (or 'unknown') keeps the legacy device-only key so older
    results stay addressable.
    """
    device = str(client or "local").strip()[:64] or "local"
    net = normalize_network(network)
    if net in ("", "unknown"):
        return device
    return "%s::%s" % (device, net)
