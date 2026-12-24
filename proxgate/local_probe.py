#!/usr/bin/env python3
"""Local (Iran/laptop) probe agent for proxy-gateway — standalone, stdlib only.

Run this on the laptop/network where the configs are meant to work:

    ssh -N -L 8790:127.0.0.1:8790 <your-server>    # keep open in another terminal
    python local_probe.py --server http://127.0.0.1:8790 --limit 60

It downloads a matching sing-box binary through the authenticated panel (the
server reaches GitHub even when this network cannot), fetches the gateway's
harvested candidate configs, and for each one tests from *this* network:

  1. reachability (the gateway test_url must answer 2xx),
  2. real download speed (Cloudflare speed sample through the config),
  3. exit country (Cloudflare trace),
  4. Google reachability (google.com/generate_204),
  5. Gemini reachability without sign-in: the rendered page must show the
     Gemini chat UI; Google's 403 Forbidden or location-unavailable page marks
     it blocked.

Per-tag results are posted back to the panel, and separate v2rayN-ready files
are written for the categories: connected (reachable + speed), fast, google,
gemini — each as plain share links and as a base64 subscription.

This file is also served by the panel at GET /api/local/agent. It imports only
the Python standard library.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import copy
import getpass
import hashlib
import hmac
import ipaddress
import json
import math
import os
import platform
import random
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "proxgate-local-probe/1"

GOOGLE_URL = "https://www.google.com/generate_204"
GEMINI_API_URL = "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1&key=x"
GEMINI_WEB_URL = "https://gemini.google.com/app"
TRACE_URL = "https://speed.cloudflare.com/cdn-cgi/trace"
DEFAULT_SPEED_URL = "https://speed.cloudflare.com/__down?bytes=1000000"
# Published Cloudflare edge ranges (same source as the server-side scanner).
CF_V4_RANGES = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
)
CF_HTTPS_PORTS = frozenset({443, 2053, 2083, 2087, 2096, 8443})
LOCAL_CF_PROBE_COUNT = 24
LOCAL_CF_PROBE_CONCURRENCY = 8
LOCAL_CF_PROBE_TIMEOUT_S = 2.0
LOCAL_CF_VARIANTS = 2
GOOD_MIN_SPEED_MBPS = 1.0
GOOD_SAMPLE_BYTES = 262144
GOOD_MAX_JITTER_MS = 500.0

NETWORK_LABELS_FA = {
    "wifi": "وای‌فای",
    "irancell": "ایرانسل",
    "mci": "همراه اول",
    "other": "سایر",
    "unknown": "نامشخص",
}
_NETWORK_ALIASES = {
    "wifi": "wifi", "wi-fi": "wifi", "wlan": "wifi", "wireless": "wifi", "home": "wifi",
    "وای فای": "wifi", "وایفای": "wifi", "وای-فای": "wifi", "وای‌فای": "wifi",
    "irancell": "irancell", "iran cell": "irancell", "mtn": "irancell", "mtn irancell": "irancell",
    "ایرانسل": "irancell", "ایران‌سل": "irancell",
    "mci": "mci", "hamrah": "mci", "hamrah aval": "mci", "hamrahe aval": "mci",
    "همراه اول": "mci", "همراه‌اول": "mci", "همراه": "mci",
    "other": "other", "سایر": "other",
}


def normalize_network(value) -> str:
    raw = str(value or "").strip().lower().replace("ي", "ی").replace("ك", "ک")
    if not raw:
        return "unknown"
    compact = " ".join(raw.split())
    if compact in _NETWORK_ALIASES:
        return _NETWORK_ALIASES[compact]
    if compact in NETWORK_LABELS_FA:
        return compact
    return "other"
CATEGORIES = ("connected", "fast", "google", "gemini", "clean_ip", "stable", "good")
LOCAL_BATCH_SIZE = 8
LOCAL_SPEED_SAMPLE_S = 2.0
STABILITY_ATTEMPTS = 3
STABILITY_INTERVAL_S = 0.8
#: Absolute usability floor. A throttled tunnel can answer tiny 204 probes
#: ("it pings") and still stall after a few kilobytes, so it must never be
#: called connected/stable. Auto-speed may adapt to a slow line, but not below
#: these values: a usable sample has to move at least 64 KiB and sustain
#: 0.2 Mbps (~25 KiB/s); otherwise it only belongs in the reachable/raw list.
MIN_USABLE_SPEED_MBPS = 0.2
MIN_SPEED_SAMPLE_BYTES = 65536


def _direct_http_get(url: str, timeout_s: float = 6.0, max_bytes: int = 0,
                     max_time_s: float | None = None) -> dict:
    """Direct (no tunnel) HTTP GET used to check the laptop's own internet."""
    out = {"status": 0, "bytes": 0, "elapsed_s": 0.0, "error": ""}
    started = time.perf_counter()
    try:
        req = urllib.request.Request(
            str(url), headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache"})
        with urllib.request.urlopen(req, timeout=max(1.0, float(timeout_s))) as resp:
            out["status"] = int(getattr(resp, "status", 200) or 0)
            if max_bytes > 0:
                total = 0
                while total < max_bytes:
                    if max_time_s and (time.perf_counter() - started) >= max_time_s:
                        break
                    try:
                        chunk = resp.read(min(65536, max_bytes - total))
                    except Exception as exc:           # noqa: BLE001
                        out["error"] = str(exc)[:140]
                        break
                    if not chunk:
                        break
                    total += len(chunk)
                out["bytes"] = total
    except Exception as exc:                           # noqa: BLE001
        out["error"] = str(exc)[:160]
    out["elapsed_s"] = max(0.0, time.perf_counter() - started)
    return out


def adaptive_speed_targets(local_speed_mbps, *, goal: str = "connected") -> dict:
    """Targets for the auto-speed mode, derived from the laptop's real speed.

    The minimum stays a small fraction of the current line capacity (so a slow
    but working internet does not fail every config), the fast threshold is a
    realistic share of the same line (capped at 10 Mbps), and the speed sample
    window/minimum bytes shrink on slow links so the download probe itself can
    finish. The usability floor is never lowered, though: a config that cannot
    transfer a meaningful sample is reachable, not connected. If speed could
    not be measured, use very conservative defaults.
    """
    try:
        speed = float(local_speed_mbps) if local_speed_mbps is not None else None
    except (TypeError, ValueError):
        speed = None
    if speed is None or not math.isfinite(speed) or speed <= 0:
        return {
            "known": False, "local_speed_mbps": None, "goal": goal or "connected",
            "min_speed_mbps": MIN_USABLE_SPEED_MBPS, "fast_mbps": 0.5,
            "speed_sample_s": 4.0, "speed_min_bytes": MIN_SPEED_SAMPLE_BYTES,
        }
    speed = max(0.02, speed)
    # Never ask for more than the measured line can carry (very slow links),
    # but never fall below the absolute usability floor either.
    usable_floor = min(speed, MIN_USABLE_SPEED_MBPS)
    min_speed = max(usable_floor, min(0.5, speed * 0.15))
    fast = max(min_speed * 1.5, min(10.0, speed * 0.45))
    fast = min(fast, max(min_speed, speed * 0.9))
    sample_s = 4.0 if speed < 0.5 else (3.0 if speed < 1.0 else 2.0)
    return {
        "known": True, "local_speed_mbps": round(speed, 2),
        "goal": goal or "connected",
        "min_speed_mbps": round(min_speed, 3),
        "fast_mbps": round(fast, 3),
        "speed_sample_s": sample_s,
        "speed_min_bytes": MIN_SPEED_SAMPLE_BYTES,
    }


def stability_verdict(success_count: int, attempts: int) -> tuple[bool, int]:
    """Whether the repeated probes are stable enough (all 3/4, then 80%)."""
    attempts = max(1, int(attempts or 1))
    success = max(0, min(attempts, int(success_count or 0)))
    if attempts <= 4:
        required = attempts
    else:
        required = int(math.ceil(attempts * 0.8))
    return success >= max(1, required), required


def check_local_internet(*, test_url: str = "https://www.gstatic.com/generate_204",
                         speed_url: str = DEFAULT_SPEED_URL,
                         speed_bytes: int = 1_000_000,
                         timeout_s: float = 5.0,
                         speed_timeout_s: float = 10.0,
                         max_speed_s: float = 6.0,
                         required_mbps: float = 0.0,
                         measure_speed: bool = True) -> dict:
    """Verify the user's own internet is up and fast enough before testing.

    If the local connection is offline or slower than the threshold required
    by the test goal, configs will all appear dead even though they are fine.
    The caller can then abort without posting false "dead" results to the
    panel's per-device/network profile memory.
    """
    required = max(0.0, float(required_mbps or 0.0))
    result = {
        "checked": True,
        "checking": False,
        "reachable": False,
        "latency_ms": None,
        "speed_mbps": None,
        "speed_bytes": 0,
        "speed_error": "",
        "speed_skipped": not measure_speed,
        "required_mbps": round(required, 3),
        "sufficient": False,
        "warning": "",
        "error": "",
        "tested_url": "",
        "checked_at": time.time(),
    }
    candidates = [test_url, GOOGLE_URL, "https://cp.cloudflare.com/generate_204"]
    seen: set[str] = set()
    last_error = ""
    for url in candidates:
        url = str(url or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        probe = _direct_http_get(url, timeout_s=timeout_s)
        status = int(probe.get("status") or 0)
        if 200 <= status < 400 and not (probe.get("error") and not status):
            result["reachable"] = True
            result["latency_ms"] = round(float(probe.get("elapsed_s") or 0.0) * 1000.0, 1)
            result["tested_url"] = url
            break
        if not last_error:
            last_error = probe.get("error") or ("HTTP %d" % status if status else "connection failed")
    if not result["reachable"]:
        result["error"] = "اتصال اینترنت سیستم شما برقرار نیست (%s)" % (last_error or "no connection")
        return result

    if not measure_speed:
        result["sufficient"] = True
        return result

    sample_bytes = int(max(65536, min(int(speed_bytes or 1_000_000), 10_000_000)))
    speed = _direct_http_get(speed_url, timeout_s=speed_timeout_s,
                             max_bytes=sample_bytes, max_time_s=max_speed_s)
    s_status = int(speed.get("status") or 0)
    s_bytes = int(speed.get("bytes") or 0)
    elapsed = float(speed.get("elapsed_s") or 0.0)
    result["speed_bytes"] = s_bytes
    if s_status in (200, 206) and s_bytes >= 16384 and elapsed > 0:
        mbps = s_bytes * 8.0 / elapsed / 1_000_000.0
        result["speed_mbps"] = round(mbps, 2)
        if speed.get("error"):
            result["speed_error"] = str(speed.get("error"))[:120]
    else:
        result["speed_error"] = str(speed.get("error") or (
            "HTTP %d" % s_status if s_status else "no speed data"))[:120]

    if result["speed_mbps"] is None:
        result["sufficient"] = True
        result["warning"] = "سرعت اینترنت سیستم قابل اندازه‌گیری نشد؛ اتصال برقرار است و تست ادامه پیدا می‌کند."
        return result
    if required > 0 and result["speed_mbps"] < required:
        result["sufficient"] = False
        result["error"] = (
            "سرعت اینترنت سیستم شما %.2f Mbps است که از حداقل سرعت لازم برای این هدف "
            "(%.2f Mbps) کمتر است؛ تست کانفیگ‌ها به‌احتمال زیاد ناموفق می‌شود. "
            "اتصال اینترنت خود را بررسی کنید یا آستانهٔ سرعت/هدف را کاهش دهید."
            % (result["speed_mbps"], required))
        return result
    result["sufficient"] = True
    return result


def _hidden_process_kwargs() -> dict:
    """Prevent console windows from flashing when spawning helper processes.

    The Windows GUI is a windowed PyInstaller app; launching console-subsystem
    binaries such as sing-box without CREATE_NO_WINDOW makes Windows open a
    new black CMD window for every batch/process. This keeps everything in the
    background.
    """
    if os.name != "nt":
        return {}
    kwargs: dict = {}
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if flags:
        kwargs["creationflags"] = flags
    try:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = subprocess.SW_HIDE
        kwargs["startupinfo"] = si
    except Exception:                          # noqa: BLE001
        pass
    return kwargs
SNI_TIMEOUT_S = 2.0
EDGE_TRACE_HOST = "speed.cloudflare.com"
EDGE_TRACE_PATH = "/cdn-cgi/trace"
CF_HTTPS_PORTS = frozenset({443, 2053, 2083, 2087, 2096, 8443})
_EDGE_SSL_CTX = None
_EDGE_SSL_LOCK = threading.Lock()
_CANARY_CACHE: dict = {}
_CANARY_LOCK = threading.Lock()
_REGION_BLOCK_PHRASES = (
    b"currently supported in your country",
    b"isn't currently supported",
    b"is not currently supported",
    b"not currently supported",
    b"not supported in your country",
    b"not available in your country",
    b"isn't available in your country",
    b"is not available in your country",
    b"unavailable in your country",
    b"this location is not available",
    b"location is not available",
    b"not available in your location",
    b"isn't available in your location",
    b"is not available in your location",
    b"unavailable in your location",
    b"not available in your region",
    b"isn't available in your region",
    b"is not available in your region",
    b"not supported in your region",
    b"not available in your area",
)
_GEMINI_BROWSER_LOCK = threading.Lock()
_GEMINI_CHALLENGE_PHRASES = (
    "unusual traffic",
    "recaptcha",
    "google.com/sorry",
    "sign in - google accounts",
)
_GEMINI_FORBIDDEN_PHRASES = (
    "403. that’s an error",
    "403. that's an error",
    "your client does not have permission",
    "error 403 (forbidden)",
    "error 403",
    "error 451",
    "unavailable for legal reasons",
    "access denied",
    "you don't have permission to access",
    "you don't have permission to access this resource",
    "sorry, you have been blocked",
)
#: Rendered chat-page landmarks (logged-out page opens the chat shell directly).
_GEMINI_CHAT_MARKERS = (
    "hi, i'm gemini",
    "hi, i’m gemini",
    "where should we start",
    "where should we begin",
    "assistant-messages",
    "gemini - new chat",
    "ask gemini",
    "enter a prompt for gemini",
)


# ---------------------------------------------------------------------------
# HTTP / panel helpers
# ---------------------------------------------------------------------------

def auth_header(user: str, password: str) -> str:
    token = base64.b64encode(("%s:%s" % (user, password)).encode("utf-8")).decode("ascii")
    return "Basic " + token


def auth_headers(user: str, password: str, token: str = "",
                 user_token: str = "", guest_token: str = "") -> dict:
    if token:
        headers = {"X-Probe-Token": token, "User-Agent": USER_AGENT}
    else:
        headers = {"Authorization": auth_header(user, password), "User-Agent": USER_AGENT}
    if user_token:
        headers["X-User-Token"] = str(user_token)
    if guest_token:
        headers["X-Guest-Token"] = str(guest_token)
    return headers


def api_request(server: str, path: str, *, user: str, password: str,
                timeout: float = 30.0, method: str = "GET", body: dict | None = None,
                token: str = "", user_token: str = "",
                guest_token: str = ""):
    url = server.rstrip("/") + path
    headers = auth_headers(user, password, token, user_token, guest_token)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["X-Requested-With"] = "proxgate-panel"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read()
            ctype = response.headers.get("Content-Type", "")
            if "application/json" in ctype:
                return json.loads(raw.decode("utf-8"))
            return raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        if exc.code == 401:
            raise RuntimeError("authentication failed (HTTP 401) — check token/user/password") from None
        raise RuntimeError("HTTP %d from %s: %s" % (exc.code, path, detail)) from None


def download_binary(server: str, user: str, password: str, cache_dir: str,
                    binary_arg: str | None = None, token: str = "",
                    user_token: str = "") -> str:
    if binary_arg:
        if not os.path.isfile(binary_arg):
            raise RuntimeError("binary not found: %s" % binary_arg)
        return binary_arg
    env_bin = os.environ.get("SING_BOX_BIN")
    if env_bin and os.path.isfile(env_bin):
        return env_bin
    os_name = platform.system().lower()
    if os_name not in ("windows", "linux", "darwin"):
        os_name = "linux"
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64", "x64"):
        arch = "amd64"
    elif machine in ("arm64", "aarch64"):
        arch = "arm64"
    else:
        raise RuntimeError("unsupported CPU architecture: %s" % machine)
    exe = ".exe" if os_name == "windows" else ""
    os.makedirs(cache_dir, exist_ok=True)
    dest = os.path.join(cache_dir, "sing-box-%s-%s%s" % (os_name, arch, exe))
    if os.path.isfile(dest) and os.path.getsize(dest) > 1024 * 1024:
        return dest
    path = "/api/local/binary?core=sing-box&os=%s&arch=%s" % (os_name, arch)
    url = server.rstrip("/") + path
    print("downloading sing-box (%s/%s) through the server…" % (os_name, arch), flush=True)
    headers = auth_headers(user, password, token, user_token)
    req = urllib.request.Request(url, headers=headers)
    tmp = dest + ".part"
    try:
        with urllib.request.urlopen(req, timeout=180) as response, open(tmp, "wb") as out:
            while True:
                chunk = response.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
        if os.path.getsize(tmp) < 1024 * 1024:
            raise RuntimeError("downloaded binary looks truncated")
        os.replace(tmp, dest)
        if os_name != "windows":
            os.chmod(dest, 0o755)
    except Exception:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise
    return dest


# ---------------------------------------------------------------------------
# Gemini logged-out browser checks (no Google sign-in required)
# ---------------------------------------------------------------------------

def default_data_dir() -> str:
    """Directory for cache/sing-box/Gemini profile (portable-aware).

    PROXGATE_DATA_DIR is set by ProxGateLocal.exe (next to the exe when
    portable, or the install directory when installed); the standalone CLI
    keeps the historical ~/.proxgate-local default.
    """
    explicit = (os.environ.get("PROXGATE_DATA_DIR") or "").strip()
    if explicit:
        return os.path.abspath(os.path.expanduser(explicit))
    return os.path.join(os.path.expanduser("~"), ".proxgate-local")

def default_gemini_profile() -> str:
    return os.path.join(default_data_dir(), "gemini-profile")


def local_identity(data_dir: str) -> dict:
    """Per-installation default username / device (stdlib-only, agent file)."""
    path = os.path.join(str(data_dir), "identity.json")
    ident = {
        "guest_username": "user-" + secrets.token_hex(3),
        "device_id": "dev-" + secrets.token_hex(6),
        "device_name": (platform.node() or "device")[:64],
        "account_username": "",
        "account_token": "",
        "account_server": "",
        "guest_token": "",
    }
    try:
        with open(path, encoding="utf-8") as handle:
            saved = json.load(handle)
        if isinstance(saved, dict):
            for key in ident:
                if isinstance(saved.get(key), str) and saved[key]:
                    ident[key] = saved[key]
    except (OSError, ValueError):
        saved = None
    if saved != ident:
        try:
            os.makedirs(str(data_dir), exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(ident, handle, ensure_ascii=False, indent=2)
            os.replace(tmp, path)
        except OSError:
            pass
    return ident


def save_local_identity(data_dir: str, ident: dict) -> dict:
    """Persist the installation identity (including guest ownership token)."""
    path = os.path.join(str(data_dir), "identity.json")
    clean = {key: str(ident.get(key) or "") for key in (
        "guest_username", "device_id", "device_name",
        "account_username", "account_token", "account_server", "guest_token")}
    try:
        os.makedirs(str(data_dir), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(clean, handle, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except OSError:
        pass
    return clean

def find_browser(explicit: str | None = None) -> str | None:
    """Locate a Chromium-based browser (Chrome/Edge/Brave/Chromium)."""
    candidates: list[str] = []
    if explicit:
        candidates.append(explicit)
    for key in ("PROXGATE_BROWSER", "GCC_BROWSER", "CHROME_BIN", "CHROME_PATH"):
        value = os.environ.get(key)
        if value:
            candidates.append(value)
    system = platform.system().lower()
    if system == "windows":
        roots = [os.environ.get(k) for k in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA")]
        rels = [
            ("Google", "Chrome", "Application", "chrome.exe"),
            ("Microsoft", "Edge", "Application", "msedge.exe"),
            ("BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
            ("Chromium", "Application", "chrome.exe"),
            ("Vivaldi", "Application", "vivaldi.exe"),
            ("Google", "Chrome Beta", "Application", "chrome.exe"),
            ("Google", "Chrome SxS", "Application", "chrome.exe"),
        ]
        for root in roots:
            if not root:
                continue
            for rel in rels:
                candidates.append(os.path.join(root, *rel))
    elif system == "darwin":
        for app, exe in (
            ("Google Chrome", "Google Chrome"),
            ("Microsoft Edge", "Microsoft Edge"),
            ("Brave Browser", "Brave Browser"),
            ("Chromium", "Chromium"),
            ("Google Chrome Beta", "Google Chrome Beta"),
        ):
            candidates.append("/Applications/%s.app/Contents/MacOS/%s" % (app, exe))
    else:
        for name in (
            "google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
            "microsoft-edge", "microsoft-edge-stable", "brave-browser", "brave",
        ):
            found = shutil.which(name)
            if found:
                candidates.append(found)
        candidates.extend([
            "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
            "/usr/bin/microsoft-edge", "/opt/google/chrome/chrome",
        ])
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def cookies_logged_in(profile_dir: str) -> bool:
    """True when the probe Chrome profile holds Google auth cookies (names only).

    Cookie values are encrypted by Chromium; only the cookie names are queried
    from a temporary copy of the SQLite DB, so no secret ever leaves the
    profile. Presence of SAPISID/__Secure-3PAPISID and SID/__Secure-3PSID is
    the same criterion Gemini-Config-Checker uses to consider a session live.
    """
    for rel in ("Default/Network/Cookies", "Default/Cookies"):
        db_path = os.path.join(profile_dir, rel)
        if not os.path.isfile(db_path):
            continue
        tmpdir = tempfile.mkdtemp(prefix="pg-cookies-")
        try:
            copy_path = os.path.join(tmpdir, "Cookies")
            shutil.copy2(db_path, copy_path)
            for suffix in ("-wal", "-shm"):
                side = db_path + suffix
                if os.path.isfile(side):
                    shutil.copy2(side, copy_path + suffix)
            conn = sqlite3.connect(copy_path)
            try:
                rows = conn.execute(
                    "select name from cookies where host_key like '%google.com%'"
                ).fetchall()
            finally:
                conn.close()
            names = {str(row[0]).lower() for row in rows if row}
            has_sapisid = bool(names & {
                "sapisid", "__secure-3papisid", "__secure-1papisid"})
            has_sid = bool(names & {
                "sid", "__secure-3psid", "__secure-1psid"})
            return has_sapisid and has_sid
        except Exception:                          # noqa: BLE001 — locked/corrupt DB means not verified
            return False
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    return False


def classify_gemini_dom(dom: str, logged_in: bool = True) -> tuple[bool | None, str]:
    """Verdict from a rendered Gemini page DOM — no Google sign-in required.

    Opening https://gemini.google.com/app without signing in either renders
    the Gemini chat page (the route works) or Google's 403 Forbidden page /
    a location-unavailable page (the route is rejected). The `logged_in`
    argument is kept only for API compatibility and is ignored.
    """
    low = (dom or "").lower()
    if not low.strip():
        return None, "Gemini page did not render"
    title_match = re.search(r"<title[^>]*>(.*?)</title>", low, re.S)
    title = title_match.group(1) if title_match else ""
    if "error 403" in title or "forbidden" in title or "error 451" in title:
        return False, "forbidden: Google returned a 403/Forbidden page"
    for phrase in _GEMINI_FORBIDDEN_PHRASES:
        if phrase in low:
            return False, "forbidden: Google returned a 403/Forbidden page (%s)" % phrase
    for phrase in _REGION_BLOCK_PHRASES:
        if phrase.decode("ascii", "ignore") in low:
            return False, ("location unavailable (region blocked): Gemini says this location "
                           "isn't available")
    for marker in _GEMINI_CHAT_MARKERS:
        if marker in low:
            return True, ""
    for phrase in _GEMINI_CHALLENGE_PHRASES:
        if phrase in low:
            return None, "Google showed a sign-in/challenge page (%s)" % phrase
    if len(low) < 2000:
        return None, "Gemini page did not render"
    if "gemini" not in low:
        return None, "Gemini page did not render"
    return None, "Gemini chat page did not appear (chat UI markers missing)"


def run_gemini_browser(browser: str, profile_dir: str | None, proxy_port: int,
                       timeout_s: float = 45.0, virtual_time_ms: int = 15000) -> tuple[str, str]:
    """Render gemini.google.com/app headlessly through the local proxy.

    Uses a fresh empty temporary profile when `profile_dir` is not given, so
    the check never depends on a Google sign-in or on cookies from an earlier
    run. Serialised because concurrent full Chromium runs are heavy.
    Note: `--virtual-time-budget` is deliberately NOT passed: with Gemini's
    streaming/background requests headless Chrome never finishes and hits the
    timeout with no DOM; without it the page dumps after ~10-25s.
    `virtual_time_ms` is kept for API compatibility.
    """
    user_agent = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
    guest_dir = None
    if not profile_dir:
        guest_dir = tempfile.mkdtemp(prefix="pg-gemini-guest-")
        profile_dir = guest_dir
    args = [
        browser, "--headless=new", "--disable-gpu", "--no-first-run",
        "--no-default-browser-check", "--mute-audio", "--disable-extensions",
        "--window-size=1280,900", "--user-agent=" + user_agent,
        "--disable-blink-features=AutomationControlled",
        "--user-data-dir=" + profile_dir,
        "--proxy-server=http://127.0.0.1:%d" % proxy_port,
        "--dump-dom", GEMINI_WEB_URL,
    ]
    try:
        with _GEMINI_BROWSER_LOCK:
            try:
                proc = subprocess.run(
                    args, capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=max(5.0, float(timeout_s)),
                    **_hidden_process_kwargs(),
                )
            except subprocess.TimeoutExpired:
                return "", "browser timed out after %.0fs" % timeout_s
            except Exception as exc:                   # noqa: BLE001
                return "", "browser failed: %s" % str(exc)[:120]
    finally:
        if guest_dir:
            shutil.rmtree(guest_dir, ignore_errors=True)
    dom = proc.stdout or ""
    if not dom.strip():
        return "", "browser returned no DOM (rc=%s)" % proc.returncode
    return dom, ""


def gemini_login(args) -> int:
    """Open an isolated browser for Google sign-in and detect success automatically.

    Mirrors Gemini-Config-Checker's flow: a dedicated profile, no project proxy
    by default (the browser uses your normal network/system proxy), live
    detection of the Google session over the DevTools protocol, and closing the
    browser automatically once signed in.
    """
    browser = find_browser(args.gemini_browser)
    if not browser:
        print("error: Chrome/Edge/Brave not found (pass --gemini-browser)", file=sys.stderr)
        return 1
    profile = args.gemini_profile or default_gemini_profile()
    os.makedirs(profile, exist_ok=True)
    try:
        os.unlink(os.path.join(profile, "DevToolsActivePort"))
    except OSError:
        pass
    cmd = [
        browser, "--user-data-dir=" + profile, "--no-first-run",
        "--no-default-browser-check", "--new-window",
        "--remote-debugging-port=0", "--remote-allow-origins=*",
    ]
    if args.login_proxy:
        cmd.append("--proxy-server=" + args.login_proxy)
    cmd.append("https://accounts.google.com/ServiceLogin?continue="
               "https%3A%2F%2Fgemini.google.com%2Fapp")
    print("opening Google sign-in in an isolated browser profile:", profile, flush=True)
    print("1) sign in with the Google account you use for Gemini", flush=True)
    print("2) when sign-in succeeds I detect it and close the window automatically", flush=True)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as exc:                       # noqa: BLE001
        print("error opening browser: %s" % exc, file=sys.stderr)
        return 1

    ws = None
    logged_in = False
    try:
        try:
            ws = _cdp_connect(profile, timeout_s=20.0)
        except Exception as exc:                   # noqa: BLE001
            ws = None
            print("warning: live sign-in detection unavailable (%s); "
                  "close the browser window after signing in." % exc, file=sys.stderr, flush=True)
        if ws is not None:
            print("waiting for Google sign-in…", flush=True)
            msg_id = 0
            while proc.poll() is None:
                try:
                    msg_id += 1
                    if _cdp_has_google_session(ws, msg_id):
                        logged_in = True
                        print("Google account connected — closing the browser window…", flush=True)
                        try:
                            _cdp_call(ws, msg_id + 1, "Browser.close")
                        except Exception:          # noqa: BLE001
                            pass
                        break
                except Exception:                  # noqa: BLE001 — DevTools connection closed/restarted
                    time.sleep(0.4)
                time.sleep(0.8)
        else:
            proc.wait()
    except KeyboardInterrupt:
        print("\ninterrupted; closing the probe browser…", file=sys.stderr)
        if ws is not None:
            try:
                _cdp_call(ws, 99999, "Browser.close")
            except Exception:                      # noqa: BLE001
                pass
        proc.terminate()
        return 130
    finally:
        if ws is not None:
            ws.close()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    if cookies_logged_in(profile):
        print("signed in: Google session cookies are saved in the probe profile.", flush=True)
        return 0
    if logged_in:
        print("sign-in looked complete but session cookies were not found; try --gemini-login again.",
              file=sys.stderr)
    else:
        print("no Google session cookies found; sign-in did not complete. Try --gemini-login again.",
              file=sys.stderr)
    return 1


# ---------------------------------------------------------------------------
# Local test
# ---------------------------------------------------------------------------

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port: int, deadline_s: float, proc=None) -> bool:
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False

def wait_for_ports(ports: list[int], deadline_s: float, proc=None) -> bool:
    end = time.monotonic() + deadline_s
    pending = set(ports)
    while pending and time.monotonic() < end:
        if proc is not None and proc.poll() is not None:
            return False
        for port in list(pending):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    pending.discard(port)
            except OSError:
                pass
        if pending:
            time.sleep(0.05)
    return not pending

def _kill_proc(proc) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass


def _recv_until(sock: socket.socket, marker: bytes, limit: int = 65536) -> bytes:
    data = b""
    while marker not in data and len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


class _MiniWS:
    """Tiny RFC6455 client, enough for Chrome DevTools protocol over localhost."""

    def __init__(self, host: str, port: int, path: str, timeout_s: float = 10.0):
        self.sock = socket.create_connection((host, port), timeout=timeout_s)
        self.sock.settimeout(timeout_s)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n" % (path, host, port, key)
        )
        self.sock.sendall(request.encode("ascii"))
        head = _recv_until(self.sock, b"\r\n\r\n", 16384)
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise OSError("websocket upgrade failed: %s" % head.split(b"\r\n", 1)[0][:80])
        self.buf = b""

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise EOFError("websocket closed")
            self.buf += chunk
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        header = bytearray([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_message(self) -> str:
        fragments = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(length)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x9:                    # ping -> pong
                self._send_frame(0xA, payload)
                continue
            if opcode == 0x8:                    # close
                raise EOFError("websocket closed by peer")
            if opcode in (0x0, 0x1, 0x2):
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8", "replace")

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except Exception:                          # noqa: BLE001
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def _cdp_connect(profile_dir: str, timeout_s: float = 15.0) -> _MiniWS:
    port_file = os.path.join(profile_dir, "DevToolsActivePort")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if os.path.isfile(port_file):
            try:
                lines = open(port_file, encoding="utf-8").read().splitlines()
                if len(lines) >= 2 and lines[0].strip().isdigit():
                    return _MiniWS("127.0.0.1", int(lines[0].strip()), lines[1].strip())
            except Exception:                      # noqa: BLE001 — file may be mid-write
                pass
        time.sleep(0.15)
    raise TimeoutError("DevToolsActivePort was not created")


def _cdp_call(ws: _MiniWS, msg_id: int, method: str, params: dict | None = None) -> dict:
    ws.send_text(json.dumps({"id": msg_id, "method": method, "params": params or {}}))
    while True:
        text = ws.recv_message()
        try:
            data = json.loads(text)
        except ValueError:
            continue
        if data.get("id") == msg_id:
            if "error" in data:
                raise RuntimeError(str(data["error"]))
            return data.get("result") or {}


def _cdp_has_google_session(ws: _MiniWS, msg_id: int) -> bool:
    result = _cdp_call(ws, msg_id, "Storage.getCookies")
    names = set()
    for cookie in result.get("cookies") or []:
        domain = str(cookie.get("domain") or "").lower()
        if "google.com" in domain:
            names.add(str(cookie.get("name") or "").lower())
    has_sapisid = bool(names & {"sapisid", "__secure-3papisid", "__secure-1papisid"})
    has_sid = bool(names & {"sid", "__secure-3psid", "__secure-1psid"})
    return has_sapisid and has_sid


def proxy_fetch(proxy_host: str, proxy_port: int, url: str, timeout_s: float,
                max_bytes: int = 0, max_time_s: float | None = None) -> dict:
    """Fetch *url* through an HTTP CONNECT proxy (the local sing-box inbound).

    Returns status/error/body/bytes/elapsed_s/partial/capped. With max_bytes > 0
    the response body is read up to that many bytes (used for speed and page
    checks); max_time_s stops the sample early once that time has elapsed
    (adaptive speed sampling), while socket timeouts after partial data are
    kept as partial results.
    """
    out = {"status": 0, "error": "", "body": b"", "bytes": 0,
           "elapsed_s": 0.0, "partial": False, "capped": False}
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname
    if not host:
        out["error"] = "bad URL"
        return out
    scheme = parts.scheme or "https"
    target_port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    target = "%s:%d" % (host, target_port)
    sock = None
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout_s)
        sock.settimeout(timeout_s)
        sock.sendall((
            "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n"
            % (target, target, USER_AGENT)).encode())
        head = _recv_until(sock, b"\r\n\r\n")
        if b"\r\n\r\n" not in head:
            out["error"] = "proxy closed during CONNECT"
            return out
        status_line = head.split(b"\r\n", 1)[0].split(b" ")
        if len(status_line) < 2 or status_line[1] != b"200":
            out["error"] = "CONNECT refused (%s)" % head.split(b"\r\n", 1)[0].decode("latin1", "replace")[:80]
            return out
        if scheme == "https":
            ctx = _edge_ssl_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.settimeout(timeout_s)
        started = time.perf_counter()
        sock.sendall((
            "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
            % (path, parts.netloc or host, USER_AGENT)).encode())
        raw = _recv_until(sock, b"\r\n\r\n", limit=65536)
        if not raw:
            out["error"] = "empty response"
            return out
        if b"\r\n\r\n" not in raw:
            out["error"] = "incomplete response headers"
            return out
        header, _, rest = raw.partition(b"\r\n\r\n")
        status_line = header.split(b"\r\n", 1)[0].split(b" ")
        code = int(status_line[1]) if len(status_line) > 1 and status_line[1].isdigit() else 0
        out["status"] = code
        if max_bytes <= 0:
            out["elapsed_s"] = time.perf_counter() - started
            return out
        chunks = [rest[:max_bytes]]
        total = len(chunks[0])
        deadline = started + max(timeout_s, 1.0)
        cap_deadline = started + float(max_time_s) if max_time_s else None
        while total < max_bytes:
            now = time.perf_counter()
            if cap_deadline is not None and now >= cap_deadline:
                out["capped"] = True
                break
            remaining = deadline - now
            if remaining <= 0:
                out["partial"] = True
                break
            if cap_deadline is not None:
                remaining = min(remaining, max(0.05, cap_deadline - now))
            sock.settimeout(min(timeout_s, max(remaining, 0.05)))
            try:
                chunk = sock.recv(min(65536, max_bytes - total))
            except (socket.timeout, TimeoutError):
                out["partial"] = True
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        out["body"] = b"".join(chunks)
        out["bytes"] = total
        out["elapsed_s"] = time.perf_counter() - started
        return out
    except Exception as exc:  # noqa: BLE001 - every network error means failed config
        out["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
        return out
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def http_via_proxy_connect(proxy_host: str, proxy_port: int, url: str,
                           timeout_s: float) -> tuple[bool, str]:
    """One HTTPS GET through an HTTP CONNECT proxy; True only for 2xx."""
    res = proxy_fetch(proxy_host, proxy_port, url, timeout_s, max_bytes=0)
    if res["error"] and not res["status"]:
        return False, res["error"]
    code = res["status"]
    if 200 <= code < 300:
        return True, ""
    if 300 <= code < 400:
        return False, "redirect %d" % code
    return False, "HTTP %d" % code


def _trace_country(body: bytes) -> str:
    for line in body.decode("utf-8", "ignore").splitlines():
        if line.startswith("loc="):
            return line.split("=", 1)[1].strip().upper()[:8]
    return ""


def _edge_ssl_context() -> ssl.SSLContext:
    global _EDGE_SSL_CTX
    if _EDGE_SSL_CTX is None:
        with _EDGE_SSL_LOCK:
            if _EDGE_SSL_CTX is None:
                _EDGE_SSL_CTX = ssl.create_default_context()
    return _EDGE_SSL_CTX


def edge_probe(ip: str, port: int, sni: str, host: str, path: str = "/",
               timeout_s: float = SNI_TIMEOUT_S) -> dict:
    """Direct TLS + HTTP probe from this machine to a Cloudflare edge IP.

    Used for SNI diagnosis: canary calls use speed.cloudflare.com; target
    calls use the real worker/Pages SNI and Host from a candidate.
    """
    out = {"ok": False, "status": 0, "error": "", "error_type": "",
           "latency_ms": None}
    if not sni:
        out.update(error="empty SNI", error_type="input")
        return out
    started = time.perf_counter()
    conn = None
    raw = None
    try:
        raw = socket.create_connection((ip, int(port)), timeout=timeout_s)
        conn = _edge_ssl_context().wrap_socket(raw, server_hostname=sni)
        try:
            conn.settimeout(timeout_s)
            conn.sendall((
                "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
                "Accept: */*\r\nConnection: close\r\n\r\n"
                % (path or "/", host or sni, USER_AGENT)).encode("ascii", "ignore"))
            data = b""
            while b"\r\n" not in data and len(data) < 16384:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
        finally:
            try:
                conn.close()
            except OSError:
                pass
    except ssl.SSLCertVerificationError as exc:
        out.update(error="cert: %s" % str(exc)[:120], error_type="cert")
    except ssl.SSLError as exc:
        out.update(error="tls: %s" % str(exc)[:120], error_type="tls")
    except (socket.timeout, TimeoutError):
        out.update(error="timeout", error_type="timeout")
    except ConnectionResetError:
        out.update(error="connection reset", error_type="reset")
    except ConnectionRefusedError:
        out.update(error="connection refused", error_type="refused")
    except OSError as exc:
        out.update(error="os: %s" % str(exc)[:120], error_type="os")
    finally:
        if conn is None and raw is not None:
            try:
                raw.close()
            except OSError:
                pass
        out["latency_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
    if out["error_type"]:
        return out
    if not data:
        out.update(error="no response", error_type="no_response")
        return out
    status_line = data.split(b"\r\n", 1)[0].split(b" ")
    code = int(status_line[1]) if len(status_line) > 1 and status_line[1].isdigit() else 0
    out["status"] = code
    if 100 <= code < 600:
        out["ok"] = True
    else:
        out.update(error="bad response", error_type="http")
    return out


def _cached_canary(ip: str, port: int, timeout_s: float) -> bool:
    key = (ip, int(port))
    with _CANARY_LOCK:
        if key in _CANARY_CACHE:
            return bool(_CANARY_CACHE[key])
    probe = edge_probe(ip, port, EDGE_TRACE_HOST, EDGE_TRACE_HOST,
                       EDGE_TRACE_PATH, timeout_s)
    ok = bool(probe.get("ok") and int(probe.get("status") or 0) == 200)
    with _CANARY_LOCK:
        _CANARY_CACHE[key] = ok
    return ok


def classify_local_sni(attempts: list[dict]) -> dict:
    if not attempts:
        return {"status": "skipped", "sni_ok": None, "sni_blocked": False,
                "error": "no clean Cloudflare edge IP", "ip": ""}
    for attempt in attempts:
        if attempt.get("sni_ok"):
            return {"status": "ok", "sni_ok": True, "sni_blocked": False,
                    "error": "", "ip": attempt.get("ip", "")}
    if any(a.get("canary_ok") for a in attempts):
        bad = attempts[0]
        return {"status": "blocked", "sni_ok": False, "sni_blocked": True,
                "error": bad.get("sni_error", "") or "SNI failed while canary edge worked",
                "ip": bad.get("ip", "")}
    bad = attempts[0]
    return {"status": "edge_unreachable", "sni_ok": None, "sni_blocked": False,
            "error": bad.get("sni_error", "") or "no clean Cloudflare edge reachable",
            "ip": bad.get("ip", "")}


def diagnose_sni_from_laptop(sni: str, host: str, port: int,
                             cf_ips: list | None, *, max_ips: int = 2,
                             timeout_s: float = SNI_TIMEOUT_S) -> dict:
    if port not in CF_HTTPS_PORTS:
        port = 443
    values: list[str] = []
    for entry in cf_ips or []:
        value = str(entry.get("ip") if isinstance(entry, dict) else entry or "").strip()
        if value and value not in values:
            values.append(value)
        if len(values) >= max(1, int(max_ips)):
            break
    attempts: list[dict] = []
    for ip in values:
        canary_ok = _cached_canary(ip, port, timeout_s)
        real = edge_probe(ip, port, sni, host or sni, "/", timeout_s)
        attempts.append({
            "ip": ip, "canary_ok": canary_ok,
            "sni_ok": bool(real.get("ok")),
            "sni_status": int(real.get("status") or 0),
            "sni_error": real.get("error", ""),
            "sni_error_type": real.get("error_type", ""),
            "latency_ms": real.get("latency_ms"),
        })
        if real.get("ok"):
            break
    return {"attempts": attempts, **classify_local_sni(attempts)}


def _apply_sni_diagnosis(result: dict, candidate: dict,
                         cf_ips: list | None, timeout_s: float) -> dict:
    if result.get("sni_status"):
        return result
    if not result.get("cf_fronted"):
        result["sni_status"] = "skipped"
        return result
    if result.get("ok"):
        result["sni_ok"] = True
        result["sni_status"] = "ok"
        result["sni_blocked"] = False
        return result
    sni = str(candidate.get("sni") or candidate.get("host") or "").strip()
    host = str(candidate.get("host") or sni).strip()
    if not sni:
        result["sni_status"] = "error"
        result["sni_error"] = "candidate has no SNI"
        return result
    verdict = diagnose_sni_from_laptop(
        sni, host, int(candidate.get("port") or 443), cf_ips,
        timeout_s=timeout_s)
    result["sni_ok"] = verdict.get("sni_ok")
    result["sni_blocked"] = bool(verdict.get("sni_blocked"))
    result["sni_status"] = verdict.get("status", "")
    result["sni_error"] = verdict.get("error", "")
    result["sni_ip"] = verdict.get("ip", "")
    return result


_CF_SAMPLE_RANGES = tuple((int(ipaddress.ip_network(r).network_address),
                            ipaddress.ip_network(r).num_addresses)
                           for r in CF_V4_RANGES)


def sample_cf_ips(count: int, rng: random.Random | None = None) -> list[str]:
    """Weighted random sample of Cloudflare IPv4 edges for local probing."""
    rng = rng or random.Random()
    count = max(0, int(count))
    if not count:
        return []
    total = sum(size for _base, size in _CF_SAMPLE_RANGES)
    out: list[str] = []
    seen: set[str] = set()
    attempts = 0
    while len(out) < count and attempts < count * 20:
        attempts += 1
        pick = rng.randrange(total)
        cursor = 0
        for base, size in _CF_SAMPLE_RANGES:
            if pick < cursor + size:
                offset = pick - cursor
                ip = str(ipaddress.IPv4Address(base + 1 + offset % max(1, size - 2)))
                if ip not in seen:
                    seen.add(ip)
                    out.append(ip)
                break
            cursor += size
    return out


def _local_cf_probe(ip: str, timeout_s: float = LOCAL_CF_PROBE_TIMEOUT_S) -> dict | None:
    """One direct TLS + /cdn-cgi/trace probe from this laptop/network."""
    started = time.perf_counter()
    conn = None
    raw = None
    try:
        raw = socket.create_connection((ip, 443), timeout=timeout_s)
        conn = _edge_ssl_context().wrap_socket(raw, server_hostname=EDGE_TRACE_HOST)
        conn.settimeout(timeout_s)
        conn.sendall((
            "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
            % (EDGE_TRACE_PATH, EDGE_TRACE_HOST, USER_AGENT)).encode("ascii", "ignore"))
        data = b""
        while len(data) < 8192:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        first = head.split(b"\r\n", 1)[0].split(b" ")
        if len(first) < 2 or first[1] != b"200":
            return None
        colo = ""
        for line in body.decode("utf-8", "ignore").splitlines():
            if line.startswith("colo="):
                colo = line.split("=", 1)[1].strip().upper()[:8]
        if not colo:
            return None
        return {"ip": ip, "colo": colo,
                "latency_ms": round((time.perf_counter() - started) * 1000.0, 1)}
    except Exception:                              # noqa: BLE001 — dead edge is normal
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
        elif raw is not None:
            try:
                raw.close()
            except OSError:
                pass


def scan_local_clean_ips(count: int = LOCAL_CF_PROBE_COUNT,
                         concurrency: int = LOCAL_CF_PROBE_CONCURRENCY,
                         timeout_s: float = LOCAL_CF_PROBE_TIMEOUT_S) -> list[dict]:
    """Find live Cloudflare edges from THIS network (Iran/laptop), fastest first."""
    count = max(0, int(count))
    if count <= 0:
        return []
    ips = sample_cf_ips(count)
    workers = max(1, min(int(concurrency or 1), len(ips) or 1))
    alive: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_local_cf_probe, ip, float(timeout_s or LOCAL_CF_PROBE_TIMEOUT_S))
                   for ip in ips]
        for fut in concurrent.futures.as_completed(futures):
            try:
                res = fut.result()
            except Exception:                      # noqa: BLE001
                res = None
            if res:
                alive.append(res)
    alive.sort(key=lambda r: float(r.get("latency_ms") or 1e9))
    return alive


def _uri_host_value(host: str) -> str:
    value = str(host or "").strip()
    if ":" in value and not value.startswith("["):
        return "[%s]" % value
    return value


def rewrite_local_endpoint_raw(raw: str, host: str, port: int) -> str:
    """Return the share link with only the endpoint replaced (vless/trojan/vmess)."""
    line = str(raw or "").strip()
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
            data = json.loads(base64.b64decode(body[:cut]).decode("utf-8"))
        except Exception:                          # noqa: BLE001
            return line
        if not isinstance(data, dict):
            return line
        data["add"] = host
        data["port"] = int(port)
        enc = base64.b64encode(json.dumps(data, ensure_ascii=False,
                                          separators=(",", ":")).encode("utf-8")).decode("ascii")
        return "vmess://" + enc + tail
    if scheme in ("vless", "trojan"):
        parts = urllib.parse.urlsplit(line)
        userinfo = parts.netloc.rsplit("@", 1)[0] if "@" in parts.netloc else ""
        netloc = _uri_host_value(host) + ":%d" % int(port)
        if userinfo:
            netloc = userinfo + "@" + netloc
        return urllib.parse.urlunsplit(
            (parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return line


def cf_variant_tag(original_tag: str, ip: str, scheme: str) -> str:
    digest = hashlib.sha256(("%s|%s" % (original_tag, ip)).encode("utf-8")).hexdigest()[:8]
    return "%s-cf-%s" % (scheme or "cf", digest)


def expand_local_clean_variants(candidates: list[dict], clean_ips: list,
                                max_variants: int = LOCAL_CF_VARIANTS) -> list[dict]:
    """Add CF-fronted Worker/Pages candidates re-pointed at locally-found clean edges."""
    ips: list[str] = []
    for entry in clean_ips or []:
        value = str(entry.get("ip") if isinstance(entry, dict) else entry or "").strip()
        if value and value not in ips:
            ips.append(value)
    if not ips or max_variants <= 0:
        return list(candidates)
    out: list[dict] = []
    seen_tags = {str(c.get("tag") or "") for c in candidates if isinstance(c, dict)}
    for cand in candidates:
        out.append(cand)
        if not isinstance(cand, dict):
            continue
        if not cand.get("cf_fronted") or cand.get("cf_variant"):
            continue
        profile = cand.get("profile")
        raw = str(cand.get("raw") or "")
        tag = str(cand.get("tag") or "")
        scheme = str(cand.get("scheme") or "")
        if not isinstance(profile, dict) or not raw or not tag or not scheme:
            continue
        try:
            orig_port = int(cand.get("port") or 443)
        except (TypeError, ValueError):
            orig_port = 443
        port = orig_port if orig_port in CF_HTTPS_PORTS else 443
        added = 0
        for ip in ips:
            if added >= int(max_variants):
                break
            vtag = cf_variant_tag(tag, ip, scheme)
            if vtag in seen_tags:
                continue
            raw2 = rewrite_local_endpoint_raw(raw, ip, port)
            if not raw2:
                continue
            prof = copy.deepcopy(profile)
            prof["server"] = ip
            prof["server_port"] = port
            if isinstance(prof.get("tag"), str):
                prof["tag"] = vtag
            variant = dict(cand)
            variant.update({
                "tag": vtag,
                "raw": raw2,
                "profile": prof,
                "server": ip,
                "port": port,
                "cf_variant": True,
                "cf_fronted": True,
                "variant_of": tag,
                "clean_ip": ip,
                "in_server_pool": False,
                "server_latency_ms": None,
                "server_dead": False,
            })
            seen_tags.add(vtag)
            out.append(variant)
            added += 1
    return out


def _empty_candidate_result(candidate: dict) -> dict:
    return {
        "tag": str(candidate.get("tag") or ""),
        "ok": False,
        "latency_ms": None,
        "error": "",
        "speed_error": "",
        "speed_mbps": None,
        "speed_bytes": 0,
        "speed_ok": False,
        "google_ok": None,
        "gemini_ok": None,
        "gemini_api_ok": None,
        "gemini_web_ok": None,
        "gemini_method": "none",
        "gemini_error": "",
        "connected": False,
        "fast": False,
        "stable": False,
        "good": False,
        "good_speed_mbps": None,
        "good_sample_bytes": 0,
        "good_cycle2_ok": False,
        "good_jitter_ms": None,
        "stability_attempts": 0,
        "stability_success": 0,
        "stability_ratio": 0.0,
        "stability_jitter_ms": None,
        "stability_latencies_ms": [],
        "stability_errors": [],
        "country": "",
        "scheme": candidate.get("scheme"),
        "server": candidate.get("server"),
        "port": candidate.get("port"),
        "sni": str(candidate.get("sni") or ""),
        "host": str(candidate.get("host") or ""),
        "cf_fronted": bool(candidate.get("cf_fronted")),
        "cf_variant": bool(candidate.get("cf_variant")),
        "variant_of": str(candidate.get("variant_of") or ""),
        "clean_ip": str(candidate.get("clean_ip") or ""),
        "sni_ok": None,
        "sni_blocked": False,
        "sni_status": "",
        "sni_error": "",
        "sni_ip": "",
    }


def _group_singbox_config(candidates: list[dict], ports: list[int]) -> dict:
    inbounds = []
    outbounds = []
    rules = []
    for index, (candidate, port) in enumerate(zip(candidates, ports)):
        profile = copy.deepcopy(candidate.get("profile") or {})
        profile["tag"] = "p-%d" % index
        outbounds.append(profile)
        inbounds.append({
            "type": "mixed", "tag": "in-%d" % index,
            "listen": "127.0.0.1", "listen_port": port,
        })
        rules.append({"inbound": ["in-%d" % index], "outbound": "p-%d" % index})
    return {
        "log": {"level": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "p-0"},
    }


def _run_checks_on_port(candidate: dict, port: int, *,
                        test_url: str, timeout_s: float,
                        speed_url: str = DEFAULT_SPEED_URL,
                        speed_bytes: int = 1_000_000,
                        speed_timeout_s: float = 12.0,
                        speed_sample_s: float = LOCAL_SPEED_SAMPLE_S,
                        speed_min_bytes: int = 65536,
                        min_speed_mbps: float = 0.5,
                        fast_mbps: float = 2.0,
                        stability_attempts: int = STABILITY_ATTEMPTS,
                        stability_interval_s: float = STABILITY_INTERVAL_S,
                        google_url: str = GOOGLE_URL,
                        gemini_api_url: str = GEMINI_API_URL,
                        gemini_web_url: str = GEMINI_WEB_URL,
                        trace_url: str = TRACE_URL,
                        gemini_check: str = "off",
                        gemini_browser: str | None = None,
                        gemini_profile: str | None = None,
                        gemini_logged_in: bool = False,
                        gemini_timeout_s: float = 45.0,
                        gemini_vt_ms: int = 18000,
                        cf_ips: list | None = None,
                        sni_timeout_s: float = SNI_TIMEOUT_S) -> dict:
    result = _empty_candidate_result(candidate)
    try:
        # 1) basic reachability / latency
        started = time.perf_counter()
        base = proxy_fetch("127.0.0.1", port, test_url, timeout_s, max_bytes=0)
        elapsed = (time.perf_counter() - started) * 1000.0
        code = base["status"]
        if base["error"] and not code:
            result["error"] = base["error"]
            return _apply_sni_diagnosis(result, candidate, cf_ips, sni_timeout_s)
        if not 200 <= code < 300:
            result["error"] = ("redirect %d" % code) if 300 <= code < 400 else "HTTP %d" % code
            return _apply_sni_diagnosis(result, candidate, cf_ips, sni_timeout_s)
        result["ok"] = True
        result["latency_ms"] = round(elapsed, 1)
        _apply_sni_diagnosis(result, candidate, cf_ips, sni_timeout_s)

        # 2) real download speed through the same tunnel (adaptive time cap)
        sample_cap = float(speed_sample_s) if speed_sample_s and speed_sample_s > 0 else None
        speed = proxy_fetch(
            "127.0.0.1", port, speed_url, speed_timeout_s,
            max_bytes=max(1, int(speed_bytes)),
            max_time_s=min(sample_cap, speed_timeout_s) if sample_cap else None,
        )
        s_code = speed["status"]
        s_bytes = int(speed["bytes"])
        result["speed_bytes"] = s_bytes
        s_elapsed = float(speed["elapsed_s"] or 0.0)
        required_bytes = max(1, min(int(speed_min_bytes), int(speed_bytes)))
        if s_code in (200, 206) and s_bytes >= required_bytes and s_elapsed > 0:
            mbps = s_bytes * 8.0 / s_elapsed / 1_000_000.0
            result["speed_mbps"] = round(mbps, 3)
            result["speed_ok"] = True
            if speed["partial"] and not speed["capped"]:
                result["speed_error"] = "partial sample"
        else:
            if s_code in (200, 206) and s_bytes > 0:
                # The classic false positive: headers + a few kilobytes arrive,
                # then the tunnel stalls. This is not a successful speed test.
                got_mbps = s_bytes * 8.0 / s_elapsed / 1_000_000.0 if s_elapsed > 0 else 0.0
                detail = ("incomplete sample: %d/%d bytes in %.1fs (%.3f Mbps)"
                          % (s_bytes, required_bytes, s_elapsed, got_mbps))
                if speed["error"]:
                    detail += " - " + str(speed["error"])
                result["speed_error"] = detail
            else:
                result["speed_error"] = speed["error"] or (
                    "HTTP %d (%d bytes)" % (s_code, s_bytes) if s_code else "no speed data")
        # 2b) connection stability: repeated tiny 2xx requests through the
        # same tunnel, spaced over time. A genuinely slow config (below the
        # connected threshold but above the usability floor) can still be
        # stable; one that stalls mid-transfer or pings but moves no real
        # payload cannot.
        attempts_n = max(1, min(8, int(stability_attempts or 1)))
        extra_ok = 0
        stability_lats = [round(float(result["latency_ms"]), 1)] if result["latency_ms"] is not None else []
        stability_errors: list[str] = []
        interval_s = max(0.0, float(stability_interval_s or 0.0))
        for _ in range(1, attempts_n):
            if interval_s > 0:
                time.sleep(interval_s)
            p_started = time.perf_counter()
            extra = proxy_fetch("127.0.0.1", port, test_url, timeout_s, max_bytes=0)
            extra_lat = (time.perf_counter() - p_started) * 1000.0
            extra_code = extra["status"]
            if 200 <= extra_code < 300 and not (extra["error"] and not extra_code):
                extra_ok += 1
                stability_lats.append(round(extra_lat, 1))
            else:
                msg = extra["error"] or ("HTTP %d" % extra_code if extra_code else "failed")
                if 300 <= extra_code < 400:
                    msg = "redirect %d" % extra_code
                stability_errors.append(str(msg)[:100])
        stability_success = 1 + extra_ok
        stable_enough, _required = stability_verdict(stability_success, attempts_n)
        measured_mbps = result["speed_mbps"] if result["speed_ok"] else None
        # A healthy payload sample is mandatory. Tiny 204s say nothing about
        # whether the tunnel can actually carry web traffic.
        data_ok = bool(result["speed_ok"] and measured_mbps is not None
                       and measured_mbps >= MIN_USABLE_SPEED_MBPS)
        result["stability_attempts"] = attempts_n
        result["stability_success"] = stability_success
        result["stability_ratio"] = round(stability_success / attempts_n, 3)
        result["stability_jitter_ms"] = (
            round(max(stability_lats) - min(stability_lats), 1)
            if len(stability_lats) >= 2 else None)
        result["stability_latencies_ms"] = stability_lats
        result["stability_errors"] = stability_errors
        result["stable"] = bool(result["ok"] and stable_enough and data_ok)

        # Auto-speed may lower the target for a slow line, but never below the
        # absolute usability floor.
        connected_floor = max(float(min_speed_mbps or 0.0), MIN_USABLE_SPEED_MBPS)
        connected = bool(data_ok and measured_mbps >= connected_floor)
        result["connected"] = connected
        result["fast"] = bool(connected and measured_mbps >= max(float(fast_mbps or 0.0),
                                                                  connected_floor))
        # 2c) quality tier "good": a second independent full payload sample
        # (>=256 KiB) must complete at >=1 Mbps, stability probes must pass
        # and jitter must stay low. Only candidates already connected at
        # >=1 Mbps pay for this extra confirmation download.
        result["good"] = False
        result["good_cycle2_ok"] = False
        result["good_sample_bytes"] = 0
        result["good_speed_mbps"] = None
        result["good_jitter_ms"] = None
        if (connected and measured_mbps is not None
                and measured_mbps >= GOOD_MIN_SPEED_MBPS
                and stable_enough and result.get("stability_jitter_ms") is not None
                and float(result.get("stability_jitter_ms") or 0.0) <= GOOD_MAX_JITTER_MS):
            confirm_timeout = max(2.0, min(float(speed_timeout_s or 12.0), 6.0))
            confirm = proxy_fetch(
                "127.0.0.1", port, speed_url, confirm_timeout,
                max_bytes=GOOD_SAMPLE_BYTES, max_time_s=min(confirm_timeout, 4.0),
            )
            c_code = confirm["status"]
            c_bytes = int(confirm["bytes"])
            c_elapsed = float(confirm["elapsed_s"] or 0.0)
            c_mbps = (c_bytes * 8.0 / c_elapsed / 1_000_000.0
                      if c_elapsed > 0 else 0.0)
            result["good_sample_bytes"] = c_bytes
            if c_code in (200, 206) and c_bytes >= GOOD_SAMPLE_BYTES and c_elapsed > 0:
                result["good_speed_mbps"] = round(c_mbps, 3)
                result["good_cycle2_ok"] = bool(c_mbps >= GOOD_MIN_SPEED_MBPS)
                result["good_jitter_ms"] = result.get("stability_jitter_ms")
                result["good"] = bool(result["good_cycle2_ok"])
        if not connected:
            return result

        # 3) exit country (best effort)
        trace = proxy_fetch("127.0.0.1", port, trace_url, min(timeout_s, 6.0),
                            max_bytes=4096)
        if trace["status"] == 200:
            result["country"] = _trace_country(trace["body"])

        # 4) Google
        google = proxy_fetch("127.0.0.1", port, google_url, timeout_s, max_bytes=0)
        result["google_ok"] = bool(200 <= google["status"] < 300)

        # 5) Gemini: API endpoint (400 "API key not valid" = reachable, 403 = refused)
        api = proxy_fetch("127.0.0.1", port, gemini_api_url, timeout_s, max_bytes=0)
        api_code = api["status"]
        api_ok = bool(api_code in (400, 429) or 200 <= api_code < 300)
        result["gemini_api_ok"] = api_ok

        mode = (gemini_check or "auto").lower()
        if mode == "off":
            result["gemini_method"] = "none"
            result["gemini_error"] = "Gemini check disabled"
        elif mode == "http":
            web = proxy_fetch("127.0.0.1", port, gemini_web_url, timeout_s,
                              max_bytes=65536)
            web_code = web["status"]
            body_lower = web["body"].lower()
            region_blocked = any(p in body_lower for p in _REGION_BLOCK_PHRASES)
            web_ok = bool(200 <= web_code < 400 and not region_blocked)
            result["gemini_web_ok"] = web_ok
            result["gemini_ok"] = bool(api_ok and web_ok)
            result["gemini_method"] = "http"
            if not result["gemini_ok"]:
                result["gemini_error"] = "HTTP probe: api_ok=%s web_ok=%s" % (api_ok, web_ok)
        else:
            result["gemini_method"] = "browser"
            browser = gemini_browser or find_browser()
            if not browser:
                result["gemini_ok"] = None
                result["gemini_error"] = "no Chromium browser found (pass --gemini-browser)"
            else:
                # Always render logged-out (fresh temporary profile): a working
                # route opens the chat page itself; a blocked route shows 403
                # Forbidden or a location-unavailable page. No sign-in needed.
                dom, berr = run_gemini_browser(
                    browser, None, port,
                    timeout_s=gemini_timeout_s, virtual_time_ms=gemini_vt_ms)
                if berr:
                    result["gemini_ok"] = None
                    result["gemini_error"] = "Gemini browser: " + berr
                else:
                    verdict, reason = classify_gemini_dom(dom, False)
                    result["gemini_ok"] = verdict
                    result["gemini_error"] = reason
                    result["gemini_web_ok"] = verdict
        return _apply_sni_diagnosis(result, candidate, cf_ips, sni_timeout_s)
    except Exception as exc:  # noqa: BLE001
        result["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
        return result


def test_candidate(candidate: dict, *, binary: str, test_url: str,
                   timeout_s: float, startup_s: float,
                   speed_url: str = DEFAULT_SPEED_URL,
                   speed_bytes: int = 1_000_000,
                   speed_timeout_s: float = 12.0,
                   speed_sample_s: float = LOCAL_SPEED_SAMPLE_S,
                   speed_min_bytes: int = 65536,
                   min_speed_mbps: float = 0.5,
                   fast_mbps: float = 2.0,
                   stability_attempts: int = STABILITY_ATTEMPTS,
                   stability_interval_s: float = STABILITY_INTERVAL_S,
                   google_url: str = GOOGLE_URL,
                   gemini_api_url: str = GEMINI_API_URL,
                   gemini_web_url: str = GEMINI_WEB_URL,
                   trace_url: str = TRACE_URL,
                   gemini_check: str = "off",
                   gemini_browser: str | None = None,
                   gemini_profile: str | None = None,
                   gemini_logged_in: bool = False,
                   gemini_timeout_s: float = 45.0,
                   gemini_vt_ms: int = 18000,
                   cf_ips: list | None = None,
                   sni_timeout_s: float = SNI_TIMEOUT_S) -> dict:
    """Run one candidate in its own sing-box process (fallback path)."""
    result = _empty_candidate_result(candidate)
    profile = candidate.get("profile")
    if not isinstance(profile, dict):
        result["error"] = "server sent no profile"
        return _apply_sni_diagnosis(result, candidate, cf_ips, sni_timeout_s)
    port = free_port()
    config = {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
        }],
        "outbounds": [profile],
    }
    tmpdir = tempfile.mkdtemp(prefix="pg-local-")
    cfg_path = os.path.join(tmpdir, "config.json")
    proc = None
    try:
        with open(cfg_path, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        proc = subprocess.Popen(
            [binary, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            **_hidden_process_kwargs(),
        )
        if not wait_for_port(port, startup_s, proc):
            result["error"] = "core did not start"
            return _apply_sni_diagnosis(result, candidate, cf_ips, sni_timeout_s)
        return _run_checks_on_port(
            candidate, port, test_url=test_url, timeout_s=timeout_s,
            speed_url=speed_url, speed_bytes=speed_bytes,
            speed_timeout_s=speed_timeout_s, speed_sample_s=speed_sample_s,
            speed_min_bytes=speed_min_bytes,
            min_speed_mbps=min_speed_mbps, fast_mbps=fast_mbps,
            stability_attempts=stability_attempts,
            stability_interval_s=stability_interval_s,
            google_url=google_url, gemini_api_url=gemini_api_url,
            gemini_web_url=gemini_web_url, trace_url=trace_url,
            gemini_check=gemini_check, gemini_browser=gemini_browser,
            gemini_profile=gemini_profile, gemini_logged_in=gemini_logged_in,
            gemini_timeout_s=gemini_timeout_s, gemini_vt_ms=gemini_vt_ms,
            cf_ips=cf_ips, sni_timeout_s=sni_timeout_s,
        )
    except Exception as exc:  # noqa: BLE001
        result["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
        return _apply_sni_diagnosis(result, candidate, cf_ips, sni_timeout_s)
    finally:
        _kill_proc(proc)
        shutil.rmtree(tmpdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Telegram MTProto proxy probing (stdlib only; no sing-box/TDLib needed)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Pure-Python AES-256-CTR + the minimal MTProto wire protocol needed for a
# real end-to-end proxy probe (obfuscated2 / FakeTLS / req_pq_multi).
#
# Reference behaviour (protocol specs / TDLib / open-source server code):
#   * core.telegram.org/mtproto/mtproto-transports (obfuscated2)
#   * TDLib td/mtproto/TlsInit.cpp (FakeTLS ClientHello padding + HMAC)
#   * TDLib td/mtproto/TcpTransport.cpp (init header, transport framing)
# Kept dependency-free so the same logic can live in local_probe.py, which is
# served as a standalone stdlib-only script.
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)

def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else a << 1

def _build_aes_tables():
    te0 = [0] * 256
    te1 = [0] * 256
    te2 = [0] * 256
    te3 = [0] * 256
    for i in range(256):
        sv = _AES_SBOX[i]
        s2 = _xtime(sv)
        s3 = s2 ^ sv
        te0[i] = (s2 << 24) | (sv << 16) | (sv << 8) | s3
        te1[i] = (s3 << 24) | (s2 << 16) | (sv << 8) | sv
        te2[i] = (sv << 24) | (s3 << 16) | (s2 << 8) | sv
        te3[i] = (sv << 24) | (sv << 16) | (s3 << 8) | s2
    return te0, te1, te2, te3

_AES_TE0, _AES_TE1, _AES_TE2, _AES_TE3 = _build_aes_tables()
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)

def _aes_expand_key(key: bytes):
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes")
    nk = len(key) // 4
    nr = nk + 6
    w = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(nk)]
    sbox = _AES_SBOX
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = ((sbox[(t >> 16) & 255] << 24) | (sbox[(t >> 8) & 255] << 16)
                 | (sbox[t & 255] << 8) | sbox[(t >> 24) & 255]) ^ (_AES_RCON[i // nk] << 24)
        elif nk > 6 and i % nk == 4:
            t = ((sbox[(t >> 24) & 255] << 24) | (sbox[(t >> 16) & 255] << 16)
                 | (sbox[(t >> 8) & 255] << 8) | sbox[t & 255])
        w.append(w[i - nk] ^ t)
    return w, nr

def _aes_encrypt_block(block: bytes, w, nr: int) -> bytes:
    te0, te1, te2, te3 = _AES_TE0, _AES_TE1, _AES_TE2, _AES_TE3
    sbox = _AES_SBOX
    s0 = int.from_bytes(block[0:4], "big") ^ w[0]
    s1 = int.from_bytes(block[4:8], "big") ^ w[1]
    s2 = int.from_bytes(block[8:12], "big") ^ w[2]
    s3 = int.from_bytes(block[12:16], "big") ^ w[3]
    for r in range(1, nr):
        o = 4 * r
        t0 = te0[(s0 >> 24) & 255] ^ te1[(s1 >> 16) & 255] ^ te2[(s2 >> 8) & 255] ^ te3[s3 & 255] ^ w[o]
        t1 = te0[(s1 >> 24) & 255] ^ te1[(s2 >> 16) & 255] ^ te2[(s3 >> 8) & 255] ^ te3[s0 & 255] ^ w[o + 1]
        t2 = te0[(s2 >> 24) & 255] ^ te1[(s3 >> 16) & 255] ^ te2[(s0 >> 8) & 255] ^ te3[s1 & 255] ^ w[o + 2]
        t3 = te0[(s3 >> 24) & 255] ^ te1[(s0 >> 16) & 255] ^ te2[(s1 >> 8) & 255] ^ te3[s2 & 255] ^ w[o + 3]
        s0, s1, s2, s3 = t0, t1, t2, t3
    o = 4 * nr
    r0 = (sbox[(s0 >> 24) & 255] << 24) | (sbox[(s1 >> 16) & 255] << 16) | (sbox[(s2 >> 8) & 255] << 8) | sbox[s3 & 255]
    r1 = (sbox[(s1 >> 24) & 255] << 24) | (sbox[(s2 >> 16) & 255] << 16) | (sbox[(s3 >> 8) & 255] << 8) | sbox[s0 & 255]
    r2 = (sbox[(s2 >> 24) & 255] << 24) | (sbox[(s3 >> 16) & 255] << 16) | (sbox[(s0 >> 8) & 255] << 8) | sbox[s1 & 255]
    r3 = (sbox[(s3 >> 24) & 255] << 24) | (sbox[(s0 >> 16) & 255] << 16) | (sbox[(s1 >> 8) & 255] << 8) | sbox[s2 & 255]
    return ((r0 ^ w[o]).to_bytes(4, "big") + (r1 ^ w[o + 1]).to_bytes(4, "big")
            + (r2 ^ w[o + 2]).to_bytes(4, "big") + (r3 ^ w[o + 3]).to_bytes(4, "big"))

class _AesCtr:
    """AES-CTR stream cipher (128-bit big-endian increment), pure stdlib."""

    def __init__(self, key: bytes, iv: bytes):
        if len(iv) != 16:
            raise ValueError("CTR IV must be 16 bytes")
        self._w, self._nr = _aes_expand_key(key)
        self._ctr = int.from_bytes(iv, "big")
        self._mask = (1 << 128) - 1
        self._buf = b""

    def process(self, data: bytes) -> bytes:
        out = bytearray()
        n = len(data)
        i = 0
        if self._buf:
            take = min(n, len(self._buf))
            out.extend(bytes(a ^ b for a, b in zip(data[:take], self._buf[:take])))
            self._buf = self._buf[take:]
            i = take
        while i < n:
            ks = _aes_encrypt_block(self._ctr.to_bytes(16, "big"), self._w, self._nr)
            self._ctr = (self._ctr + 1) & self._mask
            take = min(n - i, 16)
            chunk = data[i:i + take]
            out.extend(bytes(a ^ b for a, b in zip(chunk, ks[:take])))
            if take < 16:
                self._buf = ks[take:]
            i += take
        return bytes(out)

_REQ_PQ_MULTI = 0xBE7E8EF1
_RES_PQ = 0x05162463
_BAD_FIRST_INT = {
    0x44414548, 0x54534F50, 0x20544547, 0x4954504F,
    0xDDDDDDDD, 0xEEEEEEEE, 0x02010316,
}
_PROTO_TAG_PADDED = b"\xdd" * 4
_PROTO_TAG_CLASSIC = b"\xee" * 4

class _ProbeFail(Exception):
    """Protocol-level probe failure with a short, user-safe reason."""

def _secret_protocol_parts(secret: str) -> dict | None:
    """Decode a canonical hex secret into the values the wire protocol needs."""
    raw_hex = str(secret or "").strip()
    if not raw_hex or len(raw_hex) % 2 or not _PROXY_SECRET_RE.match(raw_hex):
        return None
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        return None
    if len(raw) == 16:
        return {"key": raw, "padded": False, "tls": False, "domain": b""}
    if len(raw) == 17 and raw[0] == 0xDD:
        return {"key": raw[1:17], "padded": True, "tls": False, "domain": b""}
    if len(raw) >= 18 and raw[0] == 0xEE:
        domain = raw[17:]
        if len(domain) > 182:                  # TDLib MAX_DOMAIN_LENGTH
            return None
        return {"key": raw[1:17], "padded": True, "tls": True, "domain": domain}
    return None

def build_faketls_client_hello(key16: bytes, domain: bytes, *,
                               now: int | None = None, rnd=os.urandom) -> tuple[bytes, bytes]:
    """Build the padded FakeTLS ClientHello and return (record, digest).

    The 32-byte random field carries HMAC-SHA256(secret_key, hello) with the
    last 4 bytes XORed by the unix time; a real MTProxy answers with a response
    HMAC derived from this digest, proving it knows our secret.
    """
    def ext(etype: int, data: bytes) -> bytes:
        return struct.pack(">HH", etype, len(data)) + data

    exts = b"".join([
        ext(0x0000, struct.pack(">HBH", len(domain) + 3, 0, len(domain)) + domain),
        ext(0x0017, b""),
        ext(0xFF01, b"\x00"),
        ext(0x000A, bytes.fromhex("0006001d00170018")),
        ext(0x000B, b"\x01\x00"),
        ext(0x0010, bytes.fromhex("000c02683208687474702f312e31")),
        ext(0x000D, bytes.fromhex("000804030804040108070805")),
        ext(0x0033, struct.pack(">HHH", 36, 0x001D, 32) + rnd(32)),
        ext(0x002D, b"\x01\x01"),
        ext(0x002B, bytes.fromhex("0403040303")),
    ])
    ciphers = bytes.fromhex("130113021303c02bc02fc02cc030cca9cca8")
    head = (b"\x03\x03" + b"\x00" * 32 + b"\x20" + rnd(32)
            + struct.pack(">H", len(ciphers)) + ciphers + b"\x01\x00")
    pad = 513 - (5 + 4 + len(head) + 2 + len(exts))
    if pad > 0:
        exts += ext(0x0015, b"\x00" * pad)
    body = head + struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
    digest = bytearray(hmac.new(key16, rec, hashlib.sha256).digest())
    ts = struct.pack("<I", (int(time.time()) if now is None else int(now)) & 0xFFFFFFFF)
    for i in range(4):
        digest[28 + i] ^= ts[i]
    return rec[:11] + bytes(digest) + rec[43:], bytes(digest)

def build_obfuscated_header(key16: bytes, padded: bool, dc: int = 2, *,
                            rnd=os.urandom):
    """Return (64-byte header, encrypt_stream, decrypt_stream) for obfuscated2."""
    while True:
        h = bytearray(rnd(64))
        if len(h) != 64:
            raise ValueError("rnd must return 64 bytes")
        if h[0] == 0xEF:
            continue
        if struct.unpack("<I", h[0:4])[0] in _BAD_FIRST_INT:
            continue
        if h[4:8] == b"\x00\x00\x00\x00":
            continue
        break
    h[56:60] = _PROTO_TAG_PADDED if padded else _PROTO_TAG_CLASSIC
    h[60:62] = struct.pack("<h", int(dc))
    rev = bytes(h[::-1])
    enc = _AesCtr(hashlib.sha256(bytes(h[8:40]) + key16).digest(), bytes(h[40:56]))
    dec = _AesCtr(hashlib.sha256(rev[8:40] + key16).digest(), rev[40:56])
    header = bytes(h[:56]) + enc.process(bytes(h))[56:64]
    return header, enc, dec

def build_req_pq_multi(nonce: bytes) -> bytes:
    body = struct.pack("<I", _REQ_PQ_MULTI) + nonce
    msg_id = (int(time.time() * 2**32) // 4) * 4
    return struct.pack("<qqi", 0, msg_id, len(body)) + body


_PROXY_SECRET_RE = re.compile(r"^[0-9a-fA-F]{32,}$")

def _proxy_sock_remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise socket.timeout("deadline")
    return remaining

def _proxy_sock_recv_exact(sock, n: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        sock.settimeout(max(0.05, _proxy_sock_remaining(deadline)))
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("eof")
        buf.extend(chunk)
    return bytes(buf)

def _proxy_sock_sendall(sock, data: bytes, deadline: float) -> None:
    sock.settimeout(max(0.05, _proxy_sock_remaining(deadline)))
    sock.sendall(data)

def _proxy_sock_read_tls_record(sock, deadline: float):
    hdr = _proxy_sock_recv_exact(sock, 5, deadline)
    length = struct.unpack(">H", hdr[3:5])[0]
    return hdr, _proxy_sock_recv_exact(sock, length, deadline)

def _sync_faketls_handshake(sock, key16: bytes, domain: bytes, deadline: float) -> float:
    hello, client_digest = build_faketls_client_hello(key16, domain)
    started = time.perf_counter()
    _proxy_sock_sendall(sock, hello, deadline)
    h1, p1 = _proxy_sock_read_tls_record(sock, deadline)
    if h1[:3] != b"\x16\x03\x03":
        raise _ProbeFail("tls:bad-hello")
    h2, p2 = _proxy_sock_read_tls_record(sock, deadline)
    h3, p3 = _proxy_sock_read_tls_record(sock, deadline)
    if h2 + p2 != b"\x14\x03\x03\x00\x01\x01" or h3[:3] != b"\x17\x03\x03":
        raise _ProbeFail("tls:bad-hello")
    resp = h1 + p1 + h2 + p2 + h3 + p3
    if len(resp) < 43:
        raise _ProbeFail("tls:bad-hello")
    zeroed = resp[:11] + b"\x00" * 32 + resp[43:]
    expected = hmac.new(key16, client_digest + zeroed, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, resp[11:43]):
        raise _ProbeFail("tls:hmac-mismatch")
    return round((time.perf_counter() - started) * 1000.0, 1)

def _sync_mtproto_dc_exchange(sock, parts: dict, deadline: float, *, dc: int = 2) -> float:
    key16 = parts["key"]
    padded = parts["padded"]
    tls = parts["tls"]
    header, enc, dec = build_obfuscated_header(key16, padded, dc)
    nonce = os.urandom(16)
    msg = build_req_pq_multi(nonce)
    pad = os.urandom(os.urandom(1)[0] % 16) if padded else b""
    frame = struct.pack("<I", len(msg) + len(pad)) + msg + pad
    payload = header + enc.process(frame)
    if tls:
        payload = (b"\x14\x03\x03\x00\x01\x01\x17\x03\x03"
                   + struct.pack(">H", len(payload)) + payload)
    _proxy_sock_sendall(sock, payload, deadline)
    sent_at = time.perf_counter()
    buf = bytearray()

    def need(n: int) -> bytes:
        while len(buf) < n:
            if tls:
                rec_hdr, rec_payload = _proxy_sock_read_tls_record(sock, deadline)
                if rec_hdr[0] == 0x14:
                    continue
                if rec_hdr[0] != 0x17:
                    raise _ProbeFail("tls:unexpected-record")
                buf.extend(dec.process(rec_payload))
            else:
                sock.settimeout(max(0.05, _proxy_sock_remaining(deadline)))
                chunk = sock.recv(4096)
                if not chunk:
                    raise EOFError("eof")
                buf.extend(dec.process(chunk))
        out = bytes(buf[:n])
        del buf[:n]
        return out

    ln = struct.unpack("<I", need(4))[0]
    if ln & 0x80000000 or ln < 4 or ln > 4096:
        raise _ProbeFail("dc:bad-frame")
    data = need(ln)
    if len(data) == 4:
        code = struct.unpack("<i", data)[0]
        raise _ProbeFail("dc:transport-error-%d" % (-code if code < 0 else code))
    if len(data) < 40 or struct.unpack("<I", data[20:24])[0] != _RES_PQ:
        raise _ProbeFail("dc:unexpected-reply")
    if data[24:40] != nonce:
        raise _ProbeFail("dc:nonce-mismatch")
    return round((time.perf_counter() - sent_at) * 1000.0, 1)

def _proxy_candidate_secret(candidate: dict) -> str:
    secret = str(candidate.get("secret") or "").strip()
    if secret:
        return secret
    for key in ("tme_link", "link"):
        raw = str(candidate.get(key) or "")
        if "secret=" not in raw:
            continue
        try:
            parsed = urllib.parse.urlsplit(raw.replace("tg://proxy", "https://x/proxy"))
            query = urllib.parse.parse_qs(parsed.query)
            value = (query.get("secret") or [""])[0]
            if value:
                return value
        except Exception:                    # noqa: BLE001
            continue
    return ""

_PROXY_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")

def proxy_target_block_reason(host: str) -> str:
    """Why a proxy endpoint host is unsafe to dial, or "" when public."""
    value = (host or "").strip().strip("[]").lower().rstrip(".")
    if not value:
        return "empty server address"
    if value == "localhost" or value == "localhost.localdomain" or value.endswith(_PROXY_LOCAL_SUFFIXES):
        return "local hostname"
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return ""
    if not address.is_global or address.is_multicast or address.is_unspecified:
        return "non-public address"
    return ""

def _resolve_proxy_target(host: str, port: int) -> tuple[tuple | None, str]:
    """Resolve host once, rejecting any private/loopback/metadata answer."""
    reason = proxy_target_block_reason(host)
    if reason:
        return None, "blocked target: %s" % reason
    try:
        infos = socket.getaddrinfo(host, int(port), 0, socket.SOCK_STREAM)
    except Exception as exc:                 # noqa: BLE001
        return None, "resolve %s: %s" % (host, str(exc)[:100])
    chosen = None
    for info in infos or ():
        address = info[4][0]
        bad = proxy_target_block_reason(address)
        if bad:
            return None, "blocked target: %s resolves to %s (%s)" % (host, address, bad)
        if chosen is None:
            chosen = info
    if chosen is None:
        return None, "resolve %s: no address" % host
    return chosen, ""

def _open_proxy_socket(info: tuple, timeout_s: float) -> socket.socket:
    family, socktype, proto, _canonname, sockaddr = info
    sock = socket.socket(family, socktype, proto)
    try:
        sock.settimeout(timeout_s)
        sock.connect(sockaddr)
    except Exception:
        try:
            sock.close()
        except Exception:                    # noqa: BLE001
            pass
        raise
    return sock

def _proxy_tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

def probe_proxy_endpoint(candidate: dict, *, timeout_s: float = 4.0,
                         tls_probe: bool = True, full_probe: bool = True) -> dict:
    """Probe one Telegram MTProto proxy from this network.

    Full mode (default) speaks the real protocol on one TCP connection:
    FakeTLS secret-HMAC handshake (for ``ee`` secrets) followed by an
    obfuscated2-wrapped ``req_pq_multi`` whose ``resPQ`` reply from Telegram
    must echo our nonce. Plain/secure secrets skip the TLS layer. ``speed_ms``
    measures the complete time-to-Telegram-reply (the SPEED TEST metric),
    ``rtt_ms`` isolates the Telegram round-trip and ``latency_ms`` is TCP
    connect. Quick mode (``full_probe=False``) only tests TCP + generic TLS.
    """
    host = str(candidate.get("server") or "").strip()
    try:
        port = int(candidate.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    result = {
        "ok": False,
        "latency_ms": None,
        "tls_ok": None,
        "tls_latency_ms": None,
        "telegram_ok": None,
        "rtt_ms": None,
        "speed_ms": None,
        "level": "none",
        "error": "",
        "tls_error": "",
        "telegram_error": "",
        "at": time.time(),
    }
    if not host or not 0 < port < 65536:
        result["error"] = "bad endpoint"
        return result
    info, reason = _resolve_proxy_target(host, port)
    if reason:
        result["error"] = reason
        return result

    started_perf = time.perf_counter()
    started_mono = time.monotonic()
    sock = None
    try:
        try:
            sock = _open_proxy_socket(info, timeout_s)
            result["latency_ms"] = round((time.perf_counter() - started_perf) * 1000.0, 1)
            result["ok"] = True
            result["level"] = "tcp"
        except socket.timeout:
            result["error"] = "timeout"
            return result
        except Exception as exc:             # noqa: BLE001
            result["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
            return result

        if full_probe:
            secret = _proxy_candidate_secret(candidate)
            parts = _secret_protocol_parts(secret)
            if parts is None:
                result["telegram_error"] = "bad secret"
                return result
            deadline = started_mono + max(0.2, float(timeout_s))
            tls = bool(parts["tls"])
            if tls and tls_probe:
                try:
                    result["tls_latency_ms"] = _sync_faketls_handshake(
                        sock, parts["key"], parts["domain"], deadline)
                    result["tls_ok"] = True
                    result["level"] = "tls"
                except socket.timeout:
                    result["tls_ok"] = False
                    result["tls_error"] = "timeout"
                    return result
                except EOFError:
                    result["tls_ok"] = False
                    result["tls_error"] = "eof"
                    return result
                except _ProbeFail as exc:
                    result["tls_ok"] = False
                    result["tls_error"] = str(exc)[:120]
                    return result
                except OSError as exc:       # noqa: BLE001
                    result["tls_ok"] = False
                    result["tls_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:80])
                    return result
            elif tls and not tls_probe:
                result["telegram_error"] = "tls probe disabled"
                return result
            try:
                result["rtt_ms"] = _sync_mtproto_dc_exchange(sock, parts, deadline)
                result["telegram_ok"] = True
                result["speed_ms"] = round((time.perf_counter() - started_perf) * 1000.0, 1)
                result["level"] = "dc"
            except socket.timeout:
                result["telegram_ok"] = False
                result["telegram_error"] = "timeout@%s" % result["level"]
            except EOFError:
                result["telegram_ok"] = False
                result["telegram_error"] = "eof@%s" % result["level"]
            except _ProbeFail as exc:
                result["telegram_ok"] = False
                result["telegram_error"] = "%s@%s" % (str(exc)[:100], result["level"])
            except OSError as exc:           # noqa: BLE001
                result["telegram_ok"] = False
                result["telegram_error"] = "%s@%s" % (type(exc).__name__, result["level"])
            return result

        # Quick mode: TCP + optional generic TLS handshake with the SNI domain.
        try:
            sock.close()
        except Exception:                    # noqa: BLE001
            pass
        sock = None
        sni = str(candidate.get("sni") or "").strip()
        secret_type = str(candidate.get("secret_type") or "").strip()
        if tls_probe and secret_type == "fake_tls" and sni:
            tls_started = time.perf_counter()
            raw = None
            tls_sock = None
            try:
                raw = _open_proxy_socket(info, timeout_s)
                tls_sock = _proxy_tls_context().wrap_socket(raw, server_hostname=sni)
                result["tls_ok"] = True
                result["tls_latency_ms"] = round(
                    (time.perf_counter() - tls_started) * 1000.0, 1)
            except socket.timeout:
                result["tls_ok"] = False
                result["tls_error"] = "timeout"
            except Exception as exc:         # noqa: BLE001
                result["tls_ok"] = False
                result["tls_error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
            finally:
                for obj in (tls_sock, raw):
                    if obj is not None:
                        try:
                            obj.close()
                        except Exception:    # noqa: BLE001
                            pass
        return result
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:                # noqa: BLE001
                pass

def probe_proxy_candidates(candidates: list[dict], *, concurrency: int = 8,
                           timeout_s: float = 4.0, tls_probe: bool = True,
                           full_probe: bool = True,
                           progress_cb=None, stop_event=None) -> list[dict]:
    """Probe proxy candidates concurrently from this network.

    Returns result records with the candidate metadata (id/server/kind/...)
    needed by POST /api/local/proxies/results. A stop event returns the
    results completed so far.
    """
    items = [c for c in (candidates or []) if isinstance(c, dict)]
    if not items:
        return []
    results: list[dict] = []
    lock = threading.Lock()
    total = len(items)
    workers = max(1, min(int(concurrency or 1), total))

    def one(candidate: dict) -> dict:
        res = probe_proxy_endpoint(candidate, timeout_s=timeout_s,
                                   tls_probe=tls_probe, full_probe=full_probe)
        out = {
            "id": str(candidate.get("id") or ""),
            "server": candidate.get("server") or "",
            "port": candidate.get("port") or 0,
            "kind": candidate.get("kind") or "mtproto",
            "secret_type": candidate.get("secret_type") or "",
            "source_verified": bool(candidate.get("source_verified")),
        }
        out.update(res)
        return out

    def wrapped(candidate: dict) -> None:
        if stop_event is not None and stop_event.is_set():
            return
        res = one(candidate)
        with lock:
            results.append(res)
            done = len(results)
        if progress_cb is not None:
            try:
                progress_cb(res, done, total)
            except Exception:                # noqa: BLE001
                pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        pending = []
        for candidate in items:
            if stop_event is not None and stop_event.is_set():
                break
            pending.append(pool.submit(wrapped, candidate))
        for future in pending:
            try:
                future.result()
            except Exception:                # noqa: BLE001
                pass
    return results

def probe_candidates(candidates: list[dict], *, binary: str, test_url: str,
                     timeout_s: float, startup_s: float,
                     speed_url: str = DEFAULT_SPEED_URL,
                     speed_bytes: int = 1_000_000,
                     speed_timeout_s: float = 12.0,
                     speed_sample_s: float = LOCAL_SPEED_SAMPLE_S,
                     min_speed_mbps: float = 0.5,
                     fast_mbps: float = 2.0,
                     speed_min_bytes: int = 65536,
                     stability_attempts: int = STABILITY_ATTEMPTS,
                     stability_interval_s: float = STABILITY_INTERVAL_S,
                     concurrency: int = 3,
                     progress_cb=None, stop_event=None,
                     gemini_check: str = "auto",
                     gemini_browser: str | None = None,
                     gemini_profile: str | None = None,
                     gemini_logged_in: bool | None = None,
                     gemini_timeout_s: float = 45.0,
                     gemini_vt_ms: int = 18000,
                     cf_ips: list | None = None,
                     sni_timeout_s: float = SNI_TIMEOUT_S,
                     local_batch_size: int = LOCAL_BATCH_SIZE) -> list[dict]:
    """Test candidates in batches sharing one sing-box process each.

    Candidates are packed into one core process with a dedicated inbound and
    route per candidate; checks (base, adaptive speed, traces, Gemini) run
    concurrently inside the batch, bounded by ``concurrency``. If a batch
    config fails to start, that batch falls back to one process per candidate.
    """
    results: list[dict] = []
    lock = threading.Lock()
    total = len(candidates)
    if gemini_check in ("auto", "browser"):
        if gemini_browser is None:
            gemini_browser = find_browser()
        # No sign-in is required: the browser check renders the logged-out
        # Gemini page in a fresh temporary profile.
        if gemini_logged_in is None:
            gemini_logged_in = False

    def record(res: dict | None) -> None:
        if res is None:
            return
        with lock:
            results.append(res)
            done = len(results)
        if progress_cb is not None:
            try:
                progress_cb(res, done, total)
            except Exception:                  # noqa: BLE001
                pass

    check_kwargs = dict(
        test_url=test_url, timeout_s=timeout_s,
        speed_url=speed_url, speed_bytes=speed_bytes,
        speed_timeout_s=speed_timeout_s, speed_sample_s=speed_sample_s,
        speed_min_bytes=speed_min_bytes,
        min_speed_mbps=min_speed_mbps, fast_mbps=fast_mbps,
        stability_attempts=stability_attempts,
        stability_interval_s=stability_interval_s,
        gemini_check=gemini_check, gemini_browser=gemini_browser,
        gemini_profile=gemini_profile, gemini_logged_in=bool(gemini_logged_in),
        gemini_timeout_s=gemini_timeout_s, gemini_vt_ms=gemini_vt_ms,
        cf_ips=cf_ips, sni_timeout_s=sni_timeout_s,
    )
    single_kwargs = dict(
        binary=binary, startup_s=startup_s, **check_kwargs,
    )

    valid: list[dict] = []
    for candidate in candidates:
        if isinstance(candidate.get("profile"), dict):
            valid.append(candidate)
        else:
            res = _empty_candidate_result(candidate)
            res["error"] = "server sent no profile"
            record(_apply_sni_diagnosis(res, candidate, cf_ips, sni_timeout_s))

    size = max(1, int(local_batch_size))
    workers = max(1, int(concurrency))
    for offset in range(0, len(valid), size):
        if stop_event is not None and stop_event.is_set():
            break
        batch = valid[offset:offset + size]
        ports: list[int] = []
        while len(ports) < len(batch):
            port = free_port()
            if port not in ports:
                ports.append(port)
        tmpdir = tempfile.mkdtemp(prefix="pg-local-group-")
        cfg_path = os.path.join(tmpdir, "config.json")
        proc = None
        started_ok = False
        try:
            try:
                config = _group_singbox_config(batch, ports)
                with open(cfg_path, "w", encoding="utf-8") as handle:
                    json.dump(config, handle)
                proc = subprocess.Popen(
                    [binary, "run", "-c", cfg_path],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    **_hidden_process_kwargs(),
                )
                started_ok = wait_for_ports(ports, startup_s, proc)
            except Exception:                  # noqa: BLE001 — fallback below
                started_ok = False
            if started_ok:
                with concurrent.futures.ThreadPoolExecutor(
                        max_workers=min(workers, len(batch))) as pool:
                    futures = [
                        pool.submit(_run_checks_on_port, cand, port, **check_kwargs)
                        for cand, port in zip(batch, ports)
                    ]
                    for future in concurrent.futures.as_completed(futures):
                        try:
                            record(future.result())
                        except Exception as exc:  # noqa: BLE001
                            record({"tag": "", "ok": False, "error": str(exc)})
            else:
                _kill_proc(proc)
                proc = None
                with concurrent.futures.ThreadPoolExecutor(
                        max_workers=min(workers, len(batch))) as pool:
                    futures = [
                        pool.submit(test_candidate, cand, **single_kwargs)
                        for cand in batch
                    ]
                    for future in concurrent.futures.as_completed(futures):
                        try:
                            record(future.result())
                        except Exception as exc:  # noqa: BLE001
                            record({"tag": "", "ok": False, "error": str(exc)})
        finally:
            _kill_proc(proc)
            proc = None
            shutil.rmtree(tmpdir, ignore_errors=True)

    results.sort(key=lambda r: (
        not bool(r.get("connected")),
        -(float(r["speed_mbps"]) if r.get("speed_mbps") is not None else -1.0),
        float(r["latency_ms"]) if r.get("latency_ms") is not None else 1e9,
    ))
    return results


def summarize(results: list[dict]) -> dict:
    return {
        "tested": len(results),
        "ok": sum(1 for r in results if r.get("ok")),
        "connected": sum(1 for r in results if r.get("connected")),
        "fast": sum(1 for r in results if r.get("fast")),
        "stable": sum(1 for r in results if r.get("stable")),
        "good": sum(1 for r in results if r.get("good")),
        "google": sum(1 for r in results if r.get("google_ok")),
        "gemini": sum(1 for r in results if r.get("gemini_ok")),
        "sni_blocked": sum(1 for r in results if r.get("sni_blocked")),
        "sni_ok": sum(1 for r in results if r.get("sni_ok") is True),
        "cf_variant": sum(1 for r in results if r.get("cf_variant")),
        "cf_variant_ok": sum(1 for r in results if r.get("cf_variant") and r.get("connected")),
    }


def run_probe(args, password: str) -> int:
    server = args.server
    token = getattr(args, "token", "")
    client_name = args.client or "local"
    network = normalize_network(getattr(args, "network", None))
    client_q = urllib.parse.quote(client_name)
    network_q = urllib.parse.quote(network)
    include_server_dead_q = "&include_server_dead=1" if getattr(args, "include_server_dead", False) else ""
    effective_min_speed = float(getattr(args, "min_speed", 0.5))
    effective_fast_speed = float(getattr(args, "fast_mbps", 2.0))
    effective_sample_s = float(getattr(args, "speed_sample_s", LOCAL_SPEED_SAMPLE_S))
    effective_min_bytes = max(1024, int(getattr(args, "speed_min_bytes", 65536) or 65536))
    stability_attempts = max(1, min(8, int(getattr(args, "stability_attempts", STABILITY_ATTEMPTS) or STABILITY_ATTEMPTS)))
    stability_interval_s = max(0.0, float(getattr(args, "stability_interval_s", STABILITY_INTERVAL_S) or 0.0))
    if getattr(args, "auto_speed", False):
        internet = check_local_internet(
            speed_url=args.speed_url, speed_bytes=args.speed_bytes,
            timeout_s=min(6.0, max(2.0, float(args.timeout))),
            speed_timeout_s=float(args.speed_timeout),
            max_speed_s=6.0, required_mbps=0.0, measure_speed=True)
        if not internet.get("reachable"):
            print("error: اتصال اینترنت سیستم برقرار نیست (%s)" % (
                internet.get("error") or "no connection"), file=sys.stderr)
            return 1
        targets = adaptive_speed_targets(internet.get("speed_mbps"))
        effective_min_speed = targets["min_speed_mbps"]
        effective_fast_speed = targets["fast_mbps"]
        effective_sample_s = targets["speed_sample_s"]
        effective_min_bytes = targets["speed_min_bytes"]
        print("auto-speed: اینترنت سیستم %s Mbps → حداقل %.3f / سریع %.3f Mbps، "
              "نمونه %.1fs و حداقل %d بایت" % (
                  internet.get("speed_mbps") if internet.get("speed_mbps") is not None else "نامعلوم",
                  effective_min_speed, effective_fast_speed, effective_sample_s, effective_min_bytes),
              flush=True)
    device_id = str(getattr(args, "device_id", "") or "").strip()[:64]
    device_name = str(getattr(args, "device_name", "") or "").strip()[:64] or client_name
    account_token = str(getattr(args, "account_token", "") or "").strip()
    account_password = str(getattr(args, "account_password", "") or "")
    data_dir = args.cache_dir or default_data_dir()
    local_ident = local_identity(data_dir)
    guest_token = str(getattr(args, "guest_token", "") or local_ident.get("guest_token") or "").strip()

    def _store_guest_token(value: str) -> None:
        nonlocal guest_token
        value = str(value or "").strip()
        if value:
            guest_token = value
            local_ident["guest_token"] = value
            save_local_identity(data_dir, local_ident)

    def _acquire_guest() -> None:
        resp = api_request(
            server, "/api/local/account/guest", user=args.user, password=password,
            token=token, timeout=60, method="POST",
            body={"username": client_name, "guest_token": guest_token,
                  "device_id": device_id, "device_name": device_name,
                  "network": network})
        _store_guest_token(str((resp or {}).get("guest_token") or "") if isinstance(resp, dict) else "")

    if account_password and not account_token:
        if getattr(args, "register", False) and not guest_token:
            try:
                _acquire_guest()
            except Exception:                  # noqa: BLE001 — register reports the real error
                pass
        endpoint = ("/api/local/account/register" if getattr(args, "register", False)
                    else "/api/local/account/login")
        try:
            acct = api_request(
                server, endpoint, user=args.user, password=password, token=token,
                timeout=60, method="POST",
                body={"username": client_name, "password": account_password,
                      "guest_token": guest_token,
                      "device_id": device_id, "device_name": device_name,
                      "network": network})
            account_token = str(acct.get("token") or "")
            print("account %s: %s (token active)" % (
                "registered" if endpoint.endswith("register") else "logged in",
                acct.get("user", {}).get("username", client_name)), flush=True)
        except Exception as exc:                   # noqa: BLE001
            print("account login/register failed: %s" % exc, file=sys.stderr)
            return 2
    elif not account_token:
        try:
            _acquire_guest()
        except Exception as exc:                   # noqa: BLE001
            print("guest identity failed for %r: %s\n"
                  "pick another username with --username or log in with "
                  "--account-password" % (client_name, exc), file=sys.stderr)
            return 2
    print("fetching candidates from %s (network=%s) …" % (
        server, NETWORK_LABELS_FA.get(network, network)), flush=True)
    if args.tag:
        wanted = {str(t).strip() for t in args.tag if str(t).strip()}
        candidates = []
        cf_ips = []
        offset = 0
        while wanted:
            page = api_request(
                server,
                "/api/local/candidates?limit=500&offset=%d&client=%s&network=%s&force=1%s" % (
                    offset, client_q, network_q, include_server_dead_q),
                user=args.user, password=password, timeout=60, token=token, user_token=account_token)
            batch = page.get("candidates") or []
            if page.get("cf_ips") and not cf_ips:
                cf_ips = page.get("cf_ips") or []
            candidates.extend(c for c in batch if c.get("tag") in wanted)
            offset += len(batch)
            if not batch or offset >= int(page.get("total") or 0):
                break
            if len(candidates) >= len(wanted):
                break
        test_url = getattr(args, "_test_url", None) or "https://www.gstatic.com/generate_204"
        total = len(candidates)
        if candidates:
            d = api_request(server, "/api/local/candidates?limit=1&offset=0",
                            user=args.user, password=password, timeout=60, token=token, user_token=account_token)
            test_url = d.get("test_url") or test_url
            cf_ips = d.get("cf_ips") or cf_ips
    else:
        query = "/api/local/candidates?limit=%d&offset=%d&client=%s&network=%s%s%s" % (
            args.limit, args.offset, client_q, network_q,
            "&force=1" if getattr(args, "force", False) else "",
            include_server_dead_q)
        data = api_request(server, query, user=args.user, password=password, timeout=60, token=token, user_token=account_token)
        candidates = data.get("candidates") or []
        cf_ips = data.get("cf_ips") or []
        test_url = data.get("test_url") or "https://www.gstatic.com/generate_204"
        total = data.get("total", len(candidates))
        if data.get("skipped_client_dead") or data.get("skipped_client_cached"):
            print("profile memory (%s/%s): %d dead skipped, %d cached-ok skipped, %d due for re-test" % (
                client_name, network, data.get("skipped_client_dead", 0),
                data.get("skipped_client_cached", 0), data.get("retest_due", 0)), flush=True)
    if not candidates:
        print("no candidates returned (total=%s)" % total)
        return 0
    print("got %d candidate(s) from %s available; test_url=%s" % (
        len(candidates), total, test_url), flush=True)

    local_clean_ips: list[dict] = []
    cf_probe_n = int(getattr(args, "local_cf_probe_count", LOCAL_CF_PROBE_COUNT) or 0)
    if cf_probe_n > 0 and any(c.get("cf_fronted") and not c.get("cf_variant") for c in candidates):
        print("scanning Cloudflare edges from this network (%d probes)…" % cf_probe_n, flush=True)
        local_clean_ips = scan_local_clean_ips(
            count=cf_probe_n,
            concurrency=int(getattr(args, "local_cf_concurrency", LOCAL_CF_PROBE_CONCURRENCY) or LOCAL_CF_PROBE_CONCURRENCY),
            timeout_s=float(getattr(args, "local_cf_timeout", LOCAL_CF_PROBE_TIMEOUT_S) or LOCAL_CF_PROBE_TIMEOUT_S),
        )
        if local_clean_ips:
            print("local clean edges: " + ", ".join(
                "%s(%s,%.0fms)" % (x["ip"], x.get("colo", "?"), float(x.get("latency_ms") or 0))
                for x in local_clean_ips[:6]), flush=True)
            before_n = len(candidates)
            candidates = expand_local_clean_variants(
                candidates, local_clean_ips,
                max_variants=int(getattr(args, "local_cf_variants", LOCAL_CF_VARIANTS) or 0))
            print("added %d local clean-IP variant(s) from %d live edge(s)" % (
                len(candidates) - before_n, len(local_clean_ips)), flush=True)
        else:
            print("no reachable Cloudflare edge from this network; keeping server edges", flush=True)

    cache_dir = args.cache_dir or default_data_dir()
    binary = download_binary(server, args.user, password, cache_dir, args.binary, token=token, user_token=account_token)
    print("sing-box: %s" % binary, flush=True)

    gemini_check = getattr(args, "gemini_check", "auto")
    gemini_browser = None
    gemini_profile = getattr(args, "gemini_profile", None) or default_gemini_profile()
    gemini_logged_in = False
    if gemini_check in ("auto", "browser"):
        gemini_browser = find_browser(getattr(args, "gemini_browser", None))
        if not gemini_browser:
            print("Gemini check: no Chrome/Edge/Brave found — Gemini results will be 'unknown'.", flush=True)
        else:
            print("Gemini check: headless browser will open gemini.google.com/app "
                  "without sign-in (chat page vs Forbidden/location error).", flush=True)

    started = time.monotonic()
    total_candidates = len(candidates)

    def progress(res, done, total):
        if res.get("connected"):
            state = "CONN"
        elif res.get("ok"):
            state = "SLOW"
        else:
            state = "FAIL"
        ms = (" %6.0fms" % res["latency_ms"]) if res["latency_ms"] is not None else "        "
        sp = (" %6.2fMbps" % res["speed_mbps"]) if res["speed_mbps"] is not None else "          "
        tags = []
        if res.get("good"):
            tags.append("GOOD")
        if res.get("stable"):
            tags.append("STABLE")
        if res.get("fast"):
            tags.append("FAST")
        if res.get("google_ok"):
            tags.append("G")
        if res.get("gemini_ok") is True:
            tags.append("GEM")
        elif res.get("gemini_ok") is False:
            tags.append("NOGEM")
        if res.get("cf_variant"):
            tags.append("CF-ADDR")
        if res.get("sni_blocked"):
            tags.append("SNIBLK")
        elif res.get("sni_ok") is True and not res.get("ok"):
            tags.append("SNIOK")
        if res.get("country"):
            tags.append(str(res["country"]))
        detail = res["error"] or res.get("speed_error") or ""
        if res.get("sni_blocked") and res.get("sni_error"):
            detail = (detail + " | " if detail else "") + "SNI: " + str(res.get("sni_error"))
        if res.get("connected") and res.get("gemini_ok") is None and res.get("gemini_error"):
            detail = (detail + " | " if detail else "") + "gemini: " + str(res.get("gemini_error"))[:80]
        print("[%s] %2d/%d %s %s:%s%s%s %s %s" % (
            state, done, total_candidates, res.get("tag", ""),
            res.get("server", ""), res.get("port", ""),
            ms, sp, " ".join(tags), detail), flush=True)

    results = probe_candidates(
        candidates, binary=binary, test_url=test_url,
        timeout_s=args.timeout, startup_s=args.startup,
        speed_url=args.speed_url, speed_bytes=args.speed_bytes,
        speed_timeout_s=args.speed_timeout,
        speed_sample_s=effective_sample_s,
        speed_min_bytes=effective_min_bytes,
        min_speed_mbps=effective_min_speed, fast_mbps=effective_fast_speed,
        stability_attempts=stability_attempts,
        stability_interval_s=stability_interval_s,
        concurrency=args.concurrency, progress_cb=progress,
        gemini_check=gemini_check, gemini_browser=gemini_browser,
        gemini_profile=gemini_profile, gemini_logged_in=gemini_logged_in,
        gemini_timeout_s=getattr(args, "gemini_timeout", 45.0),
        gemini_vt_ms=getattr(args, "gemini_vt", 18000),
        cf_ips=cf_ips, sni_timeout_s=min(SNI_TIMEOUT_S, args.timeout),
    )
    results.sort(key=lambda r: (
        not bool(r.get("connected")),
        -(float(r["speed_mbps"]) if r.get("speed_mbps") is not None else -1.0),
        float(r["latency_ms"]) if r.get("latency_ms") is not None else 1e9,
    ))
    summary = summarize(results)
    elapsed = time.monotonic() - started
    print("\nlocal probe done in %.1fs: %s" % (elapsed, json.dumps(summary, ensure_ascii=False)), flush=True)
    if (gemini_check in ("auto", "browser")
            and any(r.get("connected") and r.get("gemini_ok") is None for r in results)):
        print("Gemini was not verified for some connected configs (browser could not render "
              "gemini.google.com/app).", flush=True)

    payload = {"client": client_name, "username": client_name, "network": network,
               "device_id": device_id, "device_name": device_name, "results": results}
    reply = api_request(server, "/api/local/results", user=args.user, password=password,
                        timeout=60, method="POST", body=payload, token=token,
                        user_token=account_token, guest_token=guest_token)
    print("reported to panel: %s" % json.dumps(reply.get("last_run", {}), ensure_ascii=False), flush=True)

    if not args.no_export:
        out_dir = args.export_dir or "local-output"
        os.makedirs(out_dir, exist_ok=True)
        exported_any = False
        profile_q = "client=%s&network=%s" % (client_q, network_q)
        for category in CATEGORIES:
            counts = {}
            for fmt, suffix in (("plain", ".txt"), ("base64", "-sub.txt")):
                try:
                    res = api_request(
                        server,
                        "/api/local/export?format=%s&category=%s&%s" % (fmt, category, profile_q),
                        user=args.user, password=password, timeout=60, token=token, user_token=account_token)
                    content = res.get("content", "") if isinstance(res, dict) else str(res)
                    count = res.get("count", 0) if isinstance(res, dict) else 0
                    path = os.path.join(out_dir, category + suffix)
                    with open(path, "w", encoding="utf-8") as handle:
                        handle.write(content)
                    counts[fmt] = count
                    exported_any = exported_any or bool(count)
                except Exception as exc:  # noqa: BLE001
                    print("warning: export %s/%s failed: %s" % (category, fmt, exc), file=sys.stderr)
            print("  %-9s %d link(s) -> %s.txt / %s-sub.txt" % (
                category, counts.get("plain", 0), category, category), flush=True)
        # Location-based slices of the connected set (Asia/Europe/America/...)
        try:
            info = api_request(
                server, "/api/local/results?%s" % profile_q,
                user=args.user, password=password, timeout=60, token=token, user_token=account_token)
            regions = ((info.get("summary") or {}).get("regions") or {}) if isinstance(info, dict) else {}
            for region, count in sorted(regions.items()):
                if not count:
                    continue
                for fmt, suffix in (("plain", ".txt"), ("base64", "-sub.txt")):
                    res = api_request(
                        server,
                        "/api/local/export?format=%s&category=connected&region=%s&%s" % (
                            fmt, urllib.parse.quote(region), profile_q),
                        user=args.user, password=password, timeout=60, token=token, user_token=account_token)
                    content = res.get("content", "") if isinstance(res, dict) else str(res)
                    path = os.path.join(out_dir, "connected-%s%s" % (region, suffix))
                    with open(path, "w", encoding="utf-8") as handle:
                        handle.write(content)
                print("  region %-12s %d link(s) -> connected-%s.txt / connected-%s-sub.txt" % (
                    region, count, region, region), flush=True)
                exported_any = True
        except Exception as exc:  # noqa: BLE001
            print("warning: regional exports failed: %s" % exc, file=sys.stderr)
        if exported_any:
            print("import the .txt (or the -sub.txt subscription) into v2rayN from %s/" % out_dir, flush=True)
    return 0


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    parser = argparse.ArgumentParser(
        prog="local_probe",
        description="Test proxy-gateway candidates from this network (Iran/laptop) with speed, Google and Gemini checks.",
    )
    parser.add_argument("--server", default="http://127.0.0.1:8790",
                        help="panel URL (or an SSH tunnel: ssh -N -L 8790:127.0.0.1:8790 <your-server>)")
    parser.add_argument("--user", default=os.environ.get("PROXGATE_PANEL_USER", "admin"))
    parser.add_argument("--password", default=os.environ.get("PROXGATE_PANEL_PASSWORD", ""))
    parser.add_argument("--token", default=os.environ.get("PROXGATE_PROBE_TOKEN", ""),
                        help="probe access token (X-Probe-Token; used instead of admin password)")
    parser.add_argument("--limit", type=int, default=50, help="how many candidates to test")
    parser.add_argument("--offset", type=int, default=0, help="skip the first N candidates")
    parser.add_argument("--force", action="store_true",
                        help="ignore this client's cached/dead results and retest the selection")
    parser.add_argument("--include-server-dead", action="store_true",
                        help="also test candidates the server marked dead (may still work on this network)")
    parser.add_argument("--local-cf-probe-count", type=int, default=LOCAL_CF_PROBE_COUNT,
                        help="Cloudflare edges to probe from this network for Worker variants (0 disables; default 24)")
    parser.add_argument("--local-cf-variants", type=int, default=LOCAL_CF_VARIANTS,
                        help="local clean-IP variants per Worker candidate (default 2)")
    parser.add_argument("--local-cf-timeout", type=float, default=LOCAL_CF_PROBE_TIMEOUT_S,
                        help="per-edge probe timeout in seconds (default 2.0)")
    parser.add_argument("--local-cf-concurrency", type=int, default=LOCAL_CF_PROBE_CONCURRENCY,
                        help="parallel local edge probes (default 8)")
    parser.add_argument("--concurrency", type=int, default=3,
                        help="parallel sing-box processes (keep low on a laptop)")
    parser.add_argument("--timeout", type=float, default=8.0, help="per-request timeout (s)")
    parser.add_argument("--startup", type=float, default=4.0, help="core startup timeout (s)")
    parser.add_argument("--binary", default=None, help="use this local sing-box binary instead of downloading")
    parser.add_argument("--cache-dir", default=None, help="where the downloaded binary is cached")
    parser.add_argument("--client", default=None,
                        help="username stored with results (legacy alias for --username; default: installation username)")
    parser.add_argument("--username", default="",
                        help="username (default: this installation's generated username in identity.json)")
    parser.add_argument("--account-password", default=os.environ.get("PROXGATE_ACCOUNT_PASSWORD", ""),
                        help="account password: enables cross-device sync (omit to run as guest)")
    parser.add_argument("--register", action="store_true",
                        help="with --account-password: turn this username into a registered account "
                             "(default is login to an existing account)")
    parser.add_argument("--device-id", default="",
                        help="stable device id stored with this device (default from identity.json)")
    parser.add_argument("--device-name", default="",
                        help="display name for this device (default from identity.json)")
    parser.add_argument("--network", default=os.environ.get("PROXGATE_NETWORK", ""),
                        help="current operator/network: wifi, irancell, mci, other (or Persian names); "
                             "asked interactively if omitted")

    parser.add_argument("--speed-url", default=DEFAULT_SPEED_URL, help="download sample URL")
    parser.add_argument("--speed-bytes", type=int, default=1_000_000,
                        help="download sample size in bytes (default 1MB)")
    parser.add_argument("--speed-timeout", type=float, default=12.0,
                        help="download speed test timeout (s)")
    parser.add_argument("--speed-sample-s", type=float, default=LOCAL_SPEED_SAMPLE_S,
                        help="adaptive speed sample window in seconds (default 2.0; 0 disables)")
    parser.add_argument("--speed-min-bytes", type=int, default=65536,
                        help="minimum downloaded bytes for a speed sample to count")
    parser.add_argument("--auto-speed", action="store_true",
                        help="measure this system's internet speed and derive min/fast/sample targets dynamically")
    parser.add_argument("--min-speed", type=float, default=0.5,
                        help="minimum Mbps to count as connected (default 0.5; ignored with --auto-speed)")
    parser.add_argument("--fast-mbps", type=float, default=2.0,
                        help="minimum Mbps to appear in the fast output (default 2.0; ignored with --auto-speed)")
    parser.add_argument("--stability-attempts", type=int, default=STABILITY_ATTEMPTS,
                        help="total reachability probes per candidate to prove connection stability (default 3, 1 disables)")
    parser.add_argument("--stability-interval", type=float, default=STABILITY_INTERVAL_S,
                        help="pause between stability probes in seconds (default 0.8)")
    parser.add_argument("--export-dir", default="local-output",
                        help="directory for the category outputs (default local-output)")
    parser.add_argument("--no-export", action="store_true")
    parser.add_argument("--tag", action="append", default=None,
                        help="only test this tag (repeatable)")
    parser.add_argument("--gemini-login", action="store_true",
                        help="legacy: open a browser to sign in (no longer needed — Gemini is checked logged-out)")
    parser.add_argument("--gemini-check", choices=("auto", "browser", "http", "off"),
                        default="auto",
                        help="Gemini check mode: browser (logged-out headless render, default), "
                             "http (legacy approximate, can false-positive), off")
    parser.add_argument("--gemini-browser", default=None,
                        help="path to Chrome/Edge/Brave for the Gemini browser check")
    parser.add_argument("--gemini-profile", default=None,
                        help="legacy probe browser profile (ignored by the logged-out check)")
    parser.add_argument("--data-dir", default=None,
                        help="data directory for cached sing-box and Gemini profile (or PROXGATE_DATA_DIR)")
    parser.add_argument("--gemini-timeout", type=float, default=45.0,
                        help="headless browser render timeout (s)")
    parser.add_argument("--gemini-vt", type=int, default=18000,
                        help="virtual-time budget for Gemini page render (ms)")
    parser.add_argument("--login-proxy", default=None,
                        help="optional proxy for the --gemini-login browser window (e.g. http://127.0.0.1:10809)")
    args = parser.parse_args(argv)

    if args.data_dir:
        os.environ["PROXGATE_DATA_DIR"] = os.path.abspath(os.path.expanduser(args.data_dir))
    identity = local_identity(args.cache_dir or default_data_dir())
    args.device_id = args.device_id or identity["device_id"]
    args.device_name = args.device_name or identity["device_name"]
    if not identity.get("device_name"):
        identity["device_name"] = args.device_name
    if args.username:
        args.client = args.username.strip()
    elif not args.client:
        args.client = identity["guest_username"]

    if args.gemini_login:
        return gemini_login(args)

    network = (args.network or "").strip()
    if not network and sys.stdin.isatty():
        print("شبکه/اپراتور فعلی را مشخص کنید: wifi (وای‌فای) / irancell (ایرانسل) / mci (همراه اول) / other")
        try:
            network = input("network> ").strip()
        except EOFError:
            network = ""
    if not network:
        print("error: مشخص کنید الان به چه شبکه/اپراتوری وصل هستید "
              "(--network wifi|irancell|mci|other یا PROXGATE_NETWORK)", file=sys.stderr)
        return 2
    args.network = normalize_network(network)

    password = args.password
    if not password and not args.token:
        if sys.stdin.isatty():
            password = getpass.getpass("panel password: ")
        else:
            password = os.environ.get("PROXGATE_PANEL_PASSWORD", "")
    if not password and not args.token:
        print("error: provide --token, --password or PROXGATE_PANEL_PASSWORD", file=sys.stderr)
        return 2
    try:
        return run_probe(args, password)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001
        print("error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
