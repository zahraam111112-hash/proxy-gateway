"""Local GUI launcher for the proxy-gateway local probe (Windows-friendly).

Double-click `ProxGateLocal.exe` (built from this module): a small local HTTP
server starts on 127.0.0.1, opens the default browser on a Persian graphical
page, and runs the same tests as local_probe.py through the public panel API.
No terminal, no SSH tunnel, no Python install is required on the user's PC.

The local server binds loopback only. Credentials/token typed in the browser
are kept in this process's memory and forwarded only to the configured panel
URL.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import io
import ipaddress
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.parse
import urllib.request
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import accounts, local_probe, resources, telegram_proxy

try:
    import qrcode
except Exception:                              # noqa: BLE001
    qrcode = None

# Public hosted panel baked in as the default for the distributed Windows
# builds; other deployments can override it with PROXGATE_DEFAULT_SERVER or
# --server. The probe token is fetched automatically from the same server.
PUBLIC_PANEL_URL = "https://dev.starsub1.xyz/proxgate"
DEFAULT_SERVER = (os.environ.get("PROXGATE_DEFAULT_SERVER") or PUBLIC_PANEL_URL).strip().rstrip("/")
_PLACEHOLDER_SERVER = "https://your-panel.example/proxgate"
DEFAULT_SPEED_URL = local_probe.DEFAULT_SPEED_URL
CATEGORIES = local_probe.CATEGORIES
USER_AGENT = "proxgate-local-gui/1"
SETTINGS_FILENAME = "settings.json"
SAVED_SETTING_KEYS = (
    "server", "client", "device_name", "network", "limit", "offset", "concurrency",
    "min_speed", "fast_mbps", "timeout", "speed_bytes", "speed_timeout",
    "auto_speed", "speed_min_bytes", "stability_attempts", "stability_interval",
    "goal", "goal_count", "max_total",
)
MODE_LABELS = {
    "portable": "پرتابل",
    "installed": "نصب‌شده",
    "custom": "پوشهٔ سفارشی",
    "appdata": "AppData",
    "dev": "توسعه",
}
GOAL_LABELS = {
    "connected": "کانفیگ متصل (با اسپید)",
    "fast": "کانفیگ سریع",
    "google": "کانفیگ متصل با گوگل",
    "gemini": "کانفیگ متصل با جمینای",
    "fast_gemini": "کانفیگ جمینای سریع (سرعت بالا)",
    "clean_ip": "کانفیگ متصل با IP تمیز Cloudflare",
    "stable": "کانفیگ پایدار (انتقال واقعی داده، حتی با سرعت کم)",
    "good": "کانفیگ خوب (≥۱Mbps + نمونهٔ ۲۵۶KiB تأییدشده + پایدار)",
}
DEFAULT_GOAL = "connected"
DEFAULT_GOAL_COUNT = 10
DEFAULT_MAX_TOTAL = 500


def result_matches_goal(result: dict, goal: str) -> bool:
    """Whether one tested config satisfies the run's goal."""
    if not isinstance(result, dict):
        return False
    # A 2xx on a tiny probe (``ok``) is reachability only, never connectivity.
    # ``speed_ok: false`` is an explicit failed payload sample even if another
    # field claims otherwise.
    connected = bool(result.get("connected")) and result.get("speed_ok") is not False
    goal = (goal or DEFAULT_GOAL).lower()
    if goal == "connected":
        return connected
    if goal == "fast":
        return bool(connected and result.get("fast"))
    if goal == "google":
        return bool(connected and result.get("google_ok"))
    if goal == "gemini":
        return bool(connected and result.get("gemini_ok"))
    if goal == "fast_gemini":
        return bool(connected and result.get("fast") and result.get("gemini_ok"))
    if goal == "clean_ip":
        return bool(connected and (result.get("cf_variant") or result.get("clean_ip")))
    if goal == "stable":
        return bool(result.get("stable")) and result.get("speed_ok") is True
    if goal == "good":
        return (bool(result.get("good")) and connected
                and result.get("good_cycle2_ok") is True
                and result.get("speed_ok") is True)
    return connected


def app_version() -> str:
    try:
        from . import __version__

        return __version__
    except Exception:                              # noqa: BLE001
        try:
            from importlib.metadata import version

            return version("proxgate")
        except Exception:                          # noqa: BLE001
            return "0.6.1"


def _dir_writable(path: str) -> bool:
    try:
        os.makedirs(path, exist_ok=True)
        fd, probe = tempfile.mkstemp(prefix=".write-test-", dir=path)
        os.close(fd)
        os.unlink(probe)
        return True
    except OSError:
        return False


def resolve_runtime(data_dir_arg: str | None = None) -> dict:
    """Decide where this run keeps its portable data.

    Priority: explicit --data-dir / PROXGATE_DATA_DIR, then an install.json
    marker next to the exe (installed build), then a writable
    ``ProxGateLocal-data`` folder next to the exe (portable build), then
    %LOCALAPPDATA% as a last resort. CLI development keeps ~/.proxgate-local.
    """
    explicit = (data_dir_arg or os.environ.get("PROXGATE_DATA_DIR") or "").strip()
    frozen = bool(getattr(sys, "frozen", False))
    exe_path = os.path.abspath(sys.executable) if frozen else ""
    exe_dir = os.path.dirname(exe_path) if frozen else os.getcwd()
    mode = "dev"
    if explicit:
        data_dir = os.path.abspath(os.path.expanduser(explicit))
        mode = "custom"
    elif frozen:
        marker = os.path.join(exe_dir, "install.json")
        marker_data_dir = ""
        if os.path.isfile(marker):
            try:
                with open(marker, encoding="utf-8") as handle:
                    info = json.load(handle)
                if isinstance(info, dict) and isinstance(info.get("data_dir"), str):
                    marker_data_dir = info["data_dir"]
            except (OSError, ValueError):
                marker_data_dir = ""
        if marker_data_dir:
            data_dir = os.path.abspath(marker_data_dir)
            mode = "installed"
        else:
            candidate = os.path.join(exe_dir, "ProxGateLocal-data")
            if _dir_writable(candidate):
                data_dir = candidate
                mode = "portable"
            else:
                data_dir = os.path.join(
                    os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
                    "ProxGateLocal", "data")
                mode = "appdata"
    else:
        data_dir = local_probe.default_data_dir()
    try:
        os.makedirs(data_dir, exist_ok=True)
    except OSError:
        pass
    os.environ["PROXGATE_DATA_DIR"] = data_dir
    return {
        "mode": mode,
        "mode_label": MODE_LABELS.get(mode, mode),
        "data_dir": data_dir,
        "exe_dir": exe_dir,
        "frozen": frozen,
        "version": app_version(),
    }


def _settings_path(data_dir: str) -> str:
    return os.path.join(data_dir, SETTINGS_FILENAME)


def load_saved_settings(data_dir: str) -> dict:
    """Non-secret UI settings saved from the last start (token/password are never stored)."""
    try:
        with open(_settings_path(data_dir), encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    out = {}
    for key in SAVED_SETTING_KEYS:
        value = data.get(key)
        if key == "auto_speed":
            if isinstance(value, bool):
                out[key] = value
        elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
            out[key] = value
    return out


def save_saved_settings(data_dir: str, body: dict) -> None:
    if not isinstance(body, dict):
        return
    values = {}
    for key in SAVED_SETTING_KEYS:
        value = body.get(key)
        if key == "auto_speed":
            if isinstance(value, bool):
                values[key] = value
        elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
            values[key] = value if not isinstance(value, str) else value[:500]
    try:
        os.makedirs(data_dir, exist_ok=True)
        tmp = "%s.tmp.%d" % (_settings_path(data_dir), os.getpid())
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(values, handle, ensure_ascii=False, indent=2)
        os.replace(tmp, _settings_path(data_dir))
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Auto-update (ProxGateLocal)
# ---------------------------------------------------------------------------

UPDATE_LOCK = threading.Lock()
UPDATE_DEFAULT = {
    "status": "idle",            # idle | checking | up_to_date | available | downloading | verifying | installing | error
    "current_version": "",
    "latest_version": "",
    "notes": "",
    "size": 0,
    "downloaded": 0,
    "progress": 0,
    "error": "",
    "check_error": "",
    "manifest": None,
    "server": "",
    "last_checked": 0,
}
UPDATE_STATE = dict(UPDATE_DEFAULT)


def _is_loopback_host(host: str) -> bool:
    value = str(host or "").strip().strip("[]").rstrip(".").lower()
    if value == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _is_secure_update_url(url: str) -> bool:
    """Auto-update downloads require HTTPS (plain HTTP is allowed only for loopback)."""
    try:
        parsed = urllib.parse.urlsplit(str(url or ""))
    except (ValueError, TypeError):
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.username or parsed.password:
        return False
    if parsed.scheme == "https":
        return True
    return _is_loopback_host(parsed.hostname)


def fetch_public_client_config(server: str, timeout: float = 8.0) -> dict:
    """Fetch the public panel connection config (panel URL + shared probe token).

    The server exposes this at ``/local-client/config.json`` (the same token is
    shown on the public download page; it only grants the /api/local/* probe
    endpoints). Apps get it automatically so normal users never have to copy
    the panel URL or X-Probe-Token by hand.
    """
    server = (server or "").strip().rstrip("/")
    if not server or not _is_secure_update_url(server):
        raise ValueError("آدرس پنل معتبر نیست")
    url = server + "/local-client/config.json"
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json",
                      "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                raise RuntimeError("HTTP %s" % getattr(resp, "status", "?"))
            raw = resp.read(64 * 1024)
    except Exception as exc:                   # noqa: BLE001
        raise RuntimeError("دریافت تنظیمات پنل از سرور ناموفق بود: %s" % str(exc)[:120]) from None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise RuntimeError("پاسخ تنظیمات پنل معتبر نیست") from None
    if not isinstance(data, dict) or not data.get("ok"):
        detail = str(data.get("error") or "")[:120] if isinstance(data, dict) else ""
        raise RuntimeError(detail or "پاسخ تنظیمات پنل معتبر نیست")
    token = str(data.get("probe_token") or "").strip()
    if not token:
        raise RuntimeError("سرور کد دسترسی تست را برنگرداند")
    panel_url = str(data.get("panel_url") or server).strip().rstrip("/") or server
    return {
        "token": token,
        "probe_token": token,
        "panel_url": panel_url,
        "version": str(data.get("version") or ""),
    }


def fetch_public_probe_token(server: str) -> str:
    return fetch_public_client_config(server)["token"]

def parse_version(value) -> tuple:
    parts = []
    for token in str(value or "").strip().lstrip("vV").split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts) or (0,)


def is_newer_version(remote, local) -> bool:
    a, b = parse_version(remote), parse_version(local)
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return a > b


def update_snapshot() -> dict:
    with UPDATE_LOCK:
        out = dict(UPDATE_STATE)
        if isinstance(out.get("manifest"), dict):
            out["manifest"] = dict(out["manifest"])
        if not out.get("current_version"):
            out["current_version"] = app_version()
        return out


def reset_update_state() -> None:
    with UPDATE_LOCK:
        UPDATE_STATE.clear()
        UPDATE_STATE.update(UPDATE_DEFAULT)


def fetch_update_manifest(server: str, timeout: float = 10.0) -> dict:
    if not _is_secure_update_url(server):
        raise ValueError("آدرس پنل برای به‌روزرسانی باید HTTPS باشد")
    url = server.rstrip("/") + "/local-client/update.json"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if getattr(resp, "status", 200) != 200:
            raise RuntimeError("HTTP %s" % getattr(resp, "status", 0))
        raw = resp.read(65536)
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise ValueError("پاسخ سرور برای به‌روزرسانی معتبر نیست") from exc
    if not isinstance(data, dict) or not data.get("version") or not data.get("sha256"):
        raise ValueError("اطلاعات به‌روزرسانی ناقص است")
    sha = str(data.get("sha256") or "").strip().lower()
    if len(sha) != 64 or any(ch not in "0123456789abcdef" for ch in sha):
        raise ValueError("اطلاعات به‌روزرسانی معتبر نیست")
    data["sha256"] = sha
    try:
        size = int(data.get("size") or 0)
    except (TypeError, ValueError):
        size = 0
    if size < 0 or size > 300 * 1024 * 1024:
        raise ValueError("حجم فایل به‌روزرسانی معتبر نیست")
    return data


def check_for_update(server: str, current_version: str | None = None) -> dict:
    server = (server or "").strip().rstrip("/")
    current = current_version or app_version()
    with UPDATE_LOCK:
        UPDATE_STATE.update(status="checking", current_version=current,
                            check_error="", error="", server=server)
    try:
        if not server or not _is_secure_update_url(server):
            raise ValueError("آدرس پنل برای بررسی به‌روزرسانی باید HTTPS باشد")
        manifest = fetch_update_manifest(server)
    except Exception as exc:                       # noqa: BLE001
        with UPDATE_LOCK:
            UPDATE_STATE.update(status="idle", check_error=str(exc), last_checked=time.time())
        return update_snapshot()
    latest = str(manifest.get("version") or "")
    notes = str(manifest.get("notes") or "")
    try:
        size = int(manifest.get("size") or 0)
    except (TypeError, ValueError):
        size = 0
    clean = {"version": latest, "sha256": str(manifest.get("sha256") or "").strip().lower(),
             "size": size, "notes": notes}
    with UPDATE_LOCK:
        if is_newer_version(latest, current):
            UPDATE_STATE.update(status="available", latest_version=latest, notes=notes,
                                size=size, downloaded=0, progress=0, manifest=clean,
                                error="", check_error="", last_checked=time.time())
        else:
            UPDATE_STATE.update(status="up_to_date", latest_version=latest, notes=notes,
                                size=size, downloaded=0, progress=0, manifest=clean,
                                error="", check_error="", last_checked=time.time())
    return update_snapshot()


def start_update_check(server: str) -> bool:
    with UPDATE_LOCK:
        if UPDATE_STATE.get("status") in ("checking", "downloading", "verifying", "installing"):
            return False
        UPDATE_STATE.update(status="checking", check_error="", error="",
                            server=(server or "").strip())
    threading.Thread(target=check_for_update, args=(server,), daemon=True).start()
    return True


def _auto_update_loop(server: str, data_dir: str | None) -> None:
    current_server = server
    while True:
        try:
            if data_dir:
                saved = load_saved_settings(data_dir).get("server")
                if saved:
                    current_server = str(saved)
            if current_server and _is_secure_update_url(current_server):
                start_update_check(current_server)
        except Exception:                          # noqa: BLE001
            pass
        time.sleep(6 * 3600)


def cleanup_update_files(data_dir: str) -> None:
    update_dir = os.path.join(data_dir, "update")
    if not os.path.isdir(update_dir):
        return
    try:
        names = os.listdir(update_dir)
    except OSError:
        return
    for name in names:
        path = os.path.join(update_dir, name)
        try:
            if os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.remove(path)
        except OSError:
            pass
    try:
        os.rmdir(update_dir)
    except OSError:
        pass


def start_update_install(server: str, runtime: dict, launch_args: list) -> tuple[bool, str]:
    server = (server or "").strip().rstrip("/")
    with UPDATE_LOCK:
        snap = dict(UPDATE_STATE)
        status = snap.get("status")
        if status in ("downloading", "verifying", "installing"):
            return False, "به‌روزرسانی از قبل در حال انجام است"
        if status not in ("available", "error") or not isinstance(snap.get("manifest"), dict):
            if status == "up_to_date":
                return False, "برنامه به‌روز است"
            return False, "ابتدا به‌روزرسانی را بررسی کنید"
        manifest = dict(snap["manifest"])
        if not is_newer_version(manifest.get("version"), app_version()):
            return False, "نسخهٔ جدیدی موجود نیست"
        if not server:
            server = str(snap.get("server") or "")
        if not _is_secure_update_url(server):
            return False, "آدرس به‌روزرسانی باید HTTPS باشد"
        UPDATE_STATE.update(status="downloading", downloaded=0, progress=0,
                            error="", size=int(manifest.get("size") or 0))
    threading.Thread(target=_update_worker,
                     args=(server, manifest, runtime or {}, list(launch_args or [])),
                     daemon=True).start()
    return True, ""


def _update_worker(server: str, manifest: dict, runtime: dict, launch_args: list) -> None:
    part = ""
    try:
        if not getattr(sys, "frozen", False):
            raise RuntimeError("به‌روزرسانی خودکار فقط در نسخهٔ ویندوزی برنامه پشتیبانی می‌شود")
        if not _is_secure_update_url(server):
            raise RuntimeError("آدرس به‌روزرسانی باید HTTPS باشد")
        expected = str(manifest.get("sha256") or "").strip().lower()
        if len(expected) != 64 or any(ch not in "0123456789abcdef" for ch in expected):
            raise RuntimeError("اطلاعات به‌روزرسانی معتبر نیست")
        data_dir = runtime.get("data_dir") or local_probe.default_data_dir()
        update_dir = os.path.join(data_dir, "update")
        os.makedirs(update_dir, exist_ok=True)
        latest = str(manifest.get("version") or "new")
        safe = "".join(ch for ch in latest if ch.isalnum() or ch in "._-") or "new"
        final = os.path.join(update_dir, "ProxGateLocal-%s.exe" % safe)
        part = final + ".part"
        url = server.rstrip("/") + "/local-client/ProxGateLocal.exe"
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        total = int(manifest.get("size") or 0)
        with UPDATE_LOCK:
            UPDATE_STATE.update(status="downloading", downloaded=0, progress=0, size=total, error="")
        digest = hashlib.sha256()
        got = 0
        last_pct = -1
        with urllib.request.urlopen(req, timeout=90) as resp, open(part, "wb") as out:
            if getattr(resp, "status", 200) != 200:
                raise RuntimeError("دریافت فایل به‌روزرسانی ناموفق بود")
            if not total:
                try:
                    total = int(resp.headers.get("Content-Length") or 0)
                except Exception:                  # noqa: BLE001
                    total = 0
                with UPDATE_LOCK:
                    UPDATE_STATE["size"] = total
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                out.write(chunk)
                digest.update(chunk)
                got += len(chunk)
                pct = min(100, int(got * 100 / total)) if total else 0
                if pct != last_pct:
                    last_pct = pct
                    with UPDATE_LOCK:
                        UPDATE_STATE.update(downloaded=got, progress=pct)
        if got < 1024 * 1024:
            raise RuntimeError("فایل به‌روزرسانی نامعتبر است")
        with open(part, "rb") as check_handle:
            if check_handle.read(2) != b"MZ":
                raise RuntimeError("فایل به‌روزرسانی معتبر نیست")
        with UPDATE_LOCK:
            UPDATE_STATE.update(status="verifying", downloaded=got, progress=100)
        actual = digest.hexdigest().lower()
        if actual != expected:
            raise RuntimeError("بررسی سالم بودن فایل به‌روزرسانی ناموفق بود")
        os.replace(part, final)
        part = ""
        with UPDATE_LOCK:
            UPDATE_STATE.update(status="installing", progress=100)
        relaunch_b64 = base64.b64encode(
            json.dumps(launch_args, ensure_ascii=False).encode("utf-8")).decode("ascii")
        target_exe = os.path.abspath(sys.executable)
        creationflags = 0
        if platform.system() == "Windows":
            creationflags = (getattr(subprocess, "DETACHED_PROCESS", 0)
                             | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        subprocess.Popen(
            [final, "--apply-update", "--target", target_exe, "--relaunch", relaunch_b64],
            cwd=update_dir, close_fds=True, creationflags=creationflags)

        def _exit_soon():
            time.sleep(0.9)
            os._exit(0)

        threading.Thread(target=_exit_soon, daemon=True).start()
    except Exception as exc:                       # noqa: BLE001
        if part:
            try:
                os.remove(part)
            except OSError:
                pass
        with UPDATE_LOCK:
            UPDATE_STATE.update(status="error", error=str(exc))


def apply_update(target_exe: str, relaunch_b64: str = "", *, new_self: str | None = None,
                 timeout_s: float = 45.0) -> int:
    """Replace the old executable with this one once it has exited, then relaunch."""
    new_exe = os.path.abspath(new_self or sys.executable)
    target = os.path.abspath(target_exe)
    try:
        args = json.loads(base64.b64decode(relaunch_b64.encode("ascii")).decode("utf-8")) if relaunch_b64 else []
        if not isinstance(args, list):
            args = []
    except Exception:                              # noqa: BLE001
        args = []
    deadline = time.time() + max(1.0, float(timeout_s))
    tmp = target + ".update.tmp"
    while time.time() < deadline:
        try:
            shutil.copyfile(new_exe, tmp)
            os.replace(tmp, target)
            break
        except (PermissionError, OSError):
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            time.sleep(0.25)
    else:
        return 1
    if platform.system() != "Windows":
        try:
            os.chmod(target, 0o755)
        except OSError:
            pass
    creationflags = 0
    if platform.system() == "Windows":
        creationflags = (getattr(subprocess, "DETACHED_PROCESS", 0)
                         | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    try:
        subprocess.Popen([target] + [str(a) for a in args],
                         cwd=os.path.dirname(target), close_fds=True,
                         creationflags=creationflags)
    except Exception:                              # noqa: BLE001
        return 1
    return 0


def _apply_update_cli(argv: list) -> int:
    target = ""
    relaunch = ""
    i = 0
    while i < len(argv):
        if argv[i] == "--target" and i + 1 < len(argv):
            target = argv[i + 1]
            i += 2
            continue
        if argv[i] == "--relaunch" and i + 1 < len(argv):
            relaunch = argv[i + 1]
            i += 2
            continue
        i += 1
    if not target:
        return 1
    return apply_update(target, relaunch)


class State:
    def __init__(self):
        self.lock = threading.RLock()
        self.running = False
        self.phase = "idle"
        self.message = "آماده"
        self.error = ""
        self.total = 0
        self.done = 0
        self.results: list[dict] = []
        self.summary: dict = {}
        self.last_run = None
        self.test_url = ""
        self.params: dict = {}
        self.creds: dict = {}
        self.goal = DEFAULT_GOAL
        self.goal_label = GOAL_LABELS[DEFAULT_GOAL]
        self.goal_count = DEFAULT_GOAL_COUNT
        self.goal_hit = 0
        self.goal_reached = False
        self.max_total = DEFAULT_MAX_TOTAL
        self.tested_total = 0
        self.rounds = 0
        self.mode = "goal"
        self.retest_total = 0
        self.retest_done = 0
        self.retest_ok = 0
        self.internet: dict = {"checked": False, "checking": False, "reachable": None}

    def snapshot(self) -> dict:
        with self.lock:
            results = sorted(self.results, key=lambda r: (
                not bool(r.get("connected")),
                -(float(r["speed_mbps"]) if r.get("speed_mbps") is not None else -1.0),
                float(r["latency_ms"]) if r.get("latency_ms") is not None else 1e9,
            ))
            return {
                "running": self.running,
                "phase": self.phase,
                "message": self.message,
                "error": self.error,
                "total": self.total,
                "done": self.done,
                "results": results,
                "summary": dict(self.summary),
                "last_run": self.last_run,
                "test_url": self.test_url,
                "goal": self.goal,
                "goal_label": self.goal_label,
                "goal_count": self.goal_count,
                "goal_hit": self.goal_hit,
                "goal_reached": self.goal_reached,
                "max_total": self.max_total,
                "tested_total": self.tested_total,
                "rounds": self.rounds,
                "mode": self.mode,
                "retest_total": self.retest_total,
                "retest_done": self.retest_done,
                "retest_ok": self.retest_ok,
                "internet": dict(self.internet),
                "client": self.params.get("client", ""),
                "network": self.params.get("network", ""),
                "network_label": local_probe.NETWORK_LABELS_FA.get(self.params.get("network", ""), ""),
                "server": self.params.get("server", ""),
            }

    def update(self, **kwargs):
        with self.lock:
            for key, value in kwargs.items():
                setattr(self, key, value)


STATE = State()
STOP_EVENT = threading.Event()
GEMINI_LOCK = threading.Lock()
RESOURCE_MONITOR = resources.ResourceMonitor()

# Telegram MTProto proxy mode (independent of the VPN/sing-box test runner).
PROXY_LOCK = threading.RLock()
PROXY_STOP_EVENT = threading.Event()
PROXY_STATE = {
    "running": False,
    "phase": "idle",
    "message": "آماده",
    "error": "",
    "total": 0,
    "done": 0,
    "ok": 0,
    "tls_ok": 0,
    "telegram_ok": 0,
    "results": [],
    "params": {},
    "last_run": None,
}
_PROXY_TOKEN_LOCK = threading.Lock()
_PROXY_TOKEN_CACHE: dict[str, tuple[float, str]] = {}
_PROXY_TOKEN_TTL_S = 300.0

def _proxy_working(entry: dict) -> bool:
    return telegram_proxy.test_working(entry)

def proxy_snapshot() -> dict:
    with PROXY_LOCK:
        results = list(PROXY_STATE.get("results") or [])
        def sort_key(r: dict):
            value = r.get("speed_ms")
            if value is None:
                value = r.get("rtt_ms")
            if value is None:
                value = r.get("latency_ms")
            try:
                speed_v = float(value) if value is not None else 1e9
            except (TypeError, ValueError):
                speed_v = 1e9
            return (not _proxy_working(r), speed_v, str(r.get("server") or ""))
        results.sort(key=sort_key)
        speeds = []
        for r in results:
            if not _proxy_working(r):
                continue
            value = r.get("speed_ms")
            if value is None:
                value = r.get("rtt_ms")
            try:
                if value is not None:
                    speeds.append(float(value))
            except (TypeError, ValueError):
                pass
        return {
            "running": bool(PROXY_STATE.get("running")),
            "phase": PROXY_STATE.get("phase") or "idle",
            "message": PROXY_STATE.get("message") or "آماده",
            "error": PROXY_STATE.get("error") or "",
            "total": int(PROXY_STATE.get("total") or 0),
            "done": int(PROXY_STATE.get("done") or 0),
            "ok": int(PROXY_STATE.get("ok") or 0),
            "tls_ok": int(PROXY_STATE.get("tls_ok") or 0),
            "telegram_ok": int(PROXY_STATE.get("telegram_ok") or 0),
            "avg_speed_ms": round(sum(speeds) / len(speeds), 1) if speeds else None,
            "fastest_ms": round(min(speeds), 1) if speeds else None,
            "results": results[:500],
            "params": dict(PROXY_STATE.get("params") or {}),
            "last_run": PROXY_STATE.get("last_run"),
        }
GEMINI_INFO = {"browser": False, "logged_in": False, "checking": False, "message": ""}


def refresh_gemini_info() -> dict:
    info = {"browser": False, "logged_in": False, "checking": False, "message": ""}
    try:
        browser = local_probe.find_browser()
        info["browser"] = bool(browser)
    except Exception as exc:                   # noqa: BLE001
        info["message"] = str(exc)
    with GEMINI_LOCK:
        GEMINI_INFO.update(info)
        return dict(GEMINI_INFO)


def gemini_login_worker() -> None:
    with GEMINI_LOCK:
        GEMINI_INFO.update(checking=True, message="در حال باز کردن پنجرهٔ ورود گوگل…")
    try:
        args = types.SimpleNamespace(gemini_browser=None, gemini_profile=None, login_proxy=None)
        rc = local_probe.gemini_login(args)
        msg = "ورود انجام شد." if rc == 0 else "ورود کامل نشد؛ دوباره تلاش کنید."
    except Exception as exc:                   # noqa: BLE001
        msg = "خطا: %s" % exc
    with GEMINI_LOCK:
        GEMINI_INFO.update(checking=False, message=msg)
    refresh_gemini_info()


def _clamp_int(value, name: str, lo: int, hi: int, default: int) -> int:
    try:
        number = int(float(str(value).strip()))
    except (TypeError, ValueError):
        raise ValueError("%s must be a number" % name) from None
    if not lo <= number <= hi:
        raise ValueError("%s must be between %d and %d" % (name, lo, hi))
    return number


def _clamp_float(value, name: str, lo: float, hi: float, default: float) -> float:
    if value is None or str(value).strip() == "":
        return default
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError("%s must be a number" % name) from None
    if not lo <= number <= hi:
        raise ValueError("%s must be between %s and %s" % (name, lo, hi))
    return number


def parse_start_request(body: dict) -> tuple[dict, dict]:
    if not isinstance(body, dict):
        raise ValueError("body must be an object")
    server = str(body.get("server") or DEFAULT_SERVER).strip().rstrip("/")
    if not server:
        raise ValueError("آدرس پنل را وارد کنید")
    if not server.startswith(("http://", "https://")):
        raise ValueError("آدرس پنل باید با http:// یا https:// شروع شود")
    if not _is_secure_update_url(server):
        raise ValueError("آدرس پنل باید با https:// شروع شود (http فقط برای 127.0.0.1 و localhost مجاز است)")
    token = str(body.get("token") or "").strip()
    user = str(body.get("user") or "admin").strip()[:64]
    password = str(body.get("password") or "")
    if not token and not password and body.get("auto_token"):
        try:
            token = fetch_public_probe_token(server)
        except Exception as exc:               # noqa: BLE001
            raise ValueError("دریافت خودکار کد دسترسی تست ناموفق بود: %s" % str(exc)[:140]) from None
    if not token and not password:
        raise ValueError("کد دسترسی تست (توکن) یا نام کاربری/رمز پنل را وارد کنید")
    raw_username = str(body.get("username") or body.get("client") or "local").strip()[:64] or "local"
    try:
        client = accounts.validate_username(raw_username)
    except accounts.AccountError as exc:
        raise ValueError(str(exc)) from None
    device_name = accounts.normalize_device_name(
        body.get("device_name") or ((body.get("client") or "") if body.get("username") else ""),
        fallback="دستگاه")
    device_id = accounts.normalize_device_id(
        body.get("device_id"), fallback_seed=device_name or client)
    account_token = str(body.get("account_token") or "").strip()
    network_raw = str(body.get("network") or "").strip()
    if not network_raw:
        raise ValueError("شبکه/اپراتور فعلی را مشخص کنید (وای‌فای / ایرانسل / همراه اول / سایر)")
    network = local_probe.normalize_network(network_raw)
    retest_previous = bool(body.get("retest_previous"))
    goal = str(body.get("goal") or DEFAULT_GOAL).strip().lower()
    if goal not in GOAL_LABELS:
        raise ValueError("هدف تست معتبر نیست")
    goal_count = _clamp_int(body.get("goal_count", DEFAULT_GOAL_COUNT),
                            "goal_count", 1, 100, DEFAULT_GOAL_COUNT)
    max_total = _clamp_int(body.get("max_total", DEFAULT_MAX_TOTAL),
                           "max_total", 1, 5000, DEFAULT_MAX_TOTAL)
    if max_total < goal_count and not retest_previous:
        raise ValueError("سقف کل تست باید حداقل به اندازهٔ تعداد هدف باشد")
    params = {
        "server": server,
        "client": client,
        "username": client,
        "device_id": device_id,
        "device_name": device_name,
        "network": network,
        "goal": goal,
        "goal_count": goal_count,
        "max_total": max_total,
        "retest_previous": retest_previous,
        "limit": _clamp_int(body.get("limit", 50), "limit", 1, 500, 50),
        "offset": _clamp_int(body.get("offset", 0), "offset", 0, 100000, 0),
        "concurrency": _clamp_int(body.get("concurrency", 3), "concurrency", 1, 8, 3),
        "timeout_s": _clamp_float(body.get("timeout", 6.0), "timeout", 1.0, 90.0, 6.0),
        "startup_s": _clamp_float(body.get("startup", 4.0), "startup", 1.0, 30.0, 4.0),
        "speed_url": str(body.get("speed_url") or DEFAULT_SPEED_URL).strip(),
        "speed_bytes": _clamp_int(body.get("speed_bytes", 1_000_000), "speed_bytes", 65536, 10_000_000, 1_000_000),
        "speed_timeout_s": _clamp_float(body.get("speed_timeout", 12.0), "speed_timeout", 2.0, 90.0, 12.0),
        "min_speed_mbps": _clamp_float(body.get("min_speed", 0.5), "min_speed", 0.0, 100.0, 0.5),
        "fast_mbps": _clamp_float(body.get("fast_mbps", 2.0), "fast_mbps", 0.0, 200.0, 2.0),
        "auto_speed": bool(body.get("auto_speed")),
        "speed_min_bytes": _clamp_int(body.get("speed_min_bytes", 65536), "speed_min_bytes", 1024, 10_000_000, 65536),
        "speed_sample_s": _clamp_float(body.get("speed_sample_s", local_probe.LOCAL_SPEED_SAMPLE_S),
                                       "speed_sample_s", 0.0, 30.0, local_probe.LOCAL_SPEED_SAMPLE_S),
        "stability_attempts": _clamp_int(body.get("stability_attempts", local_probe.STABILITY_ATTEMPTS),
                                         "stability_attempts", 1, 8, local_probe.STABILITY_ATTEMPTS),
        "stability_interval_s": _clamp_float(body.get("stability_interval", local_probe.STABILITY_INTERVAL_S),
                                             "stability_interval", 0.0, 10.0, local_probe.STABILITY_INTERVAL_S),
    }
    creds = {"server": server, "token": token, "user": user, "password": password,
             "account_token": account_token,
             "guest_token": str(body.get("guest_token") or "").strip()}
    return params, creds


def run_job(params: dict, creds: dict) -> None:
    server = creds["server"]
    token = creds["token"]
    user = creds["user"]
    password = creds["password"]
    account_token = str(creds.get("account_token") or "")
    device_id = str(params.get("device_id") or "")
    device_name = str(params.get("device_name") or "")
    client = params["client"]
    network = params.get("network") or "unknown"
    goal = params.get("goal") or DEFAULT_GOAL
    goal_label = GOAL_LABELS.get(goal, goal)
    goal_count = int(params.get("goal_count") or DEFAULT_GOAL_COUNT)
    max_total = int(params.get("max_total") or DEFAULT_MAX_TOTAL)
    batch_limit = int(params.get("limit") or 50)
    retest = bool(params.get("retest_previous"))
    prev_total = 0
    retest_ok = 0
    before_val = 0.0
    try:
        STATE.update(
            running=True, phase="netcheck", message="بررسی اتصال و سرعت اینترنت سیستم…",
            error="", results=[], done=0, total=0, summary={}, last_run=None,
            params=dict(params), creds=dict(creds),
            goal=goal, goal_label=goal_label, goal_count=goal_count, goal_hit=0,
            goal_reached=False, max_total=max_total, tested_total=0, rounds=0,
            mode=("retest" if retest else "goal"), retest_total=0,
            retest_done=0, retest_ok=0,
            internet={"checked": False, "checking": True, "reachable": None,
                      "speed_mbps": None, "required_mbps": None},
        )
        auto_speed = bool(params.get("auto_speed"))
        effective_min_speed = max(0.0, float(params.get("min_speed_mbps") or 0.0))
        effective_fast_mbps = max(0.0, float(params.get("fast_mbps") or 0.0))
        effective_sample_s = float(params.get("speed_sample_s") or local_probe.LOCAL_SPEED_SAMPLE_S)
        effective_min_bytes = int(params.get("speed_min_bytes") or 65536)
        effective_stability_attempts = int(
            params.get("stability_attempts") or local_probe.STABILITY_ATTEMPTS)
        effective_stability_interval = float(
            params.get("stability_interval_s")
            if params.get("stability_interval_s") is not None
            else local_probe.STABILITY_INTERVAL_S)
        requires_fast = goal in ("fast", "fast_gemini")

        def _required_from_targets() -> float:
            if requires_fast:
                return max(effective_min_speed, effective_fast_mbps)
            return effective_min_speed

        # In auto mode the preflight must measure the local line first and
        # must not abort before the thresholds have been derived from it.
        required_mbps = 0.0 if auto_speed else _required_from_targets()

        def _apply_adaptive(internet_result: dict) -> dict:
            nonlocal effective_min_speed, effective_fast_mbps, effective_sample_s
            nonlocal effective_min_bytes, required_mbps
            if not auto_speed or not isinstance(internet_result, dict):
                return internet_result
            if not internet_result.get("reachable"):
                return internet_result
            targets = local_probe.adaptive_speed_targets(
                internet_result.get("speed_mbps"), goal=goal)
            effective_min_speed = float(targets["min_speed_mbps"])
            effective_fast_mbps = float(targets["fast_mbps"])
            effective_sample_s = float(targets["speed_sample_s"])
            effective_min_bytes = int(targets["speed_min_bytes"])
            required_mbps = _required_from_targets()
            internet_result["adaptive"] = dict(targets)
            if internet_result.get("required_mbps") in (None, 0, 0.0):
                internet_result["required_mbps"] = round(required_mbps, 3)
            return internet_result

        def internet_check(*, measure_speed: bool = True,
                           required: float | None = None) -> dict:
            res = local_probe.check_local_internet(
                test_url="https://www.gstatic.com/generate_204",
                speed_url=params.get("speed_url") or local_probe.DEFAULT_SPEED_URL,
                speed_bytes=int(params.get("speed_bytes") or 1_000_000),
                timeout_s=min(6.0, max(2.0, float(params.get("timeout_s") or 6.0))),
                speed_timeout_s=float(params.get("speed_timeout_s") or 12.0),
                max_speed_s=6.0,
                required_mbps=(required_mbps if required is None else required),
                measure_speed=measure_speed,
            )
            if auto_speed and measure_speed:
                _apply_adaptive(res)
            return res

        internet = internet_check(measure_speed=True)
        STATE.update(internet=internet)
        if STOP_EVENT.is_set():
            STATE.update(running=False, phase="stopped", message="تست متوقف شد")
            return
        if auto_speed and internet.get("reachable"):
            ad = internet.get("adaptive") or {}
            STATE.update(message=(
                "حالت خودکار: سرعت اینترنت %s Mbps → حداقل %.2f / سریع %.2f Mbps" % (
                    ad.get("local_speed_mbps") if ad.get("local_speed_mbps") is not None else "نامعلوم",
                    effective_min_speed, effective_fast_mbps)))
        if not internet.get("reachable") or not internet.get("sufficient", True):
            STATE.update(
                running=False, phase="failed",
                message="تست انجام نشد — مشکل اینترنت سیستم",
                error=internet.get("error") or "اتصال اینترنت سیستم برقرار نیست",
            )
            return
        if retest:
            STATE.update(phase="fetching", message="دریافت لیست کانفیگ‌های موفق قبلی از سرور…")
            try:
                prev = local_probe.api_request(
                    server,
                    "/api/local/results?only=success&client=%s&network=%s" % (
                        urllib.parse.quote(client), urllib.parse.quote(network)),
                    user=user, password=password, token=token, timeout=60,
                    user_token=account_token)
            except Exception as exc:               # noqa: BLE001
                STATE.update(running=False, phase="failed",
                             message="دریافت لیست موفق‌های قبلی ناموفق بود",
                             error=str(exc)[:240])
                return
            prev_items = prev.get("results") or []
            if not prev_items:
                STATE.update(
                    running=False, phase="done", goal_reached=False,
                    message="کانفیگ موفق قبلی در این پروفایل برای تست مجدد پیدا نشد")
                return
            epochs: list[float] = []
            for item in prev_items:
                if isinstance(item, dict):
                    try:
                        epochs.append(float(item.get("tested_epoch") or 0))
                    except (TypeError, ValueError):
                        pass
            before_val = (max(epochs) if epochs else 0.0) + 0.001
            prev_total = len(prev_items)
            goal_label = "کانفیگ‌های موفق قبلی"
            goal_count = prev_total
            STATE.update(goal_label=goal_label, goal_count=goal_count,
                         retest_total=prev_total, retest_done=0, retest_ok=0,
                         message="%d کانفیگ موفق قبلی پیدا شد؛ شروع تست مجدد…" % prev_total)
            STATE.update(phase="fetching",
                         message="اینترنت سیستم سالم است؛ در حال دریافت موفق‌های قبلی…")
        else:
            STATE.update(phase="fetching", message="اینترنت سیستم سالم است؛ در حال دریافت کاندیداها از سرور…")
        cache_dir = local_probe.default_data_dir()
        binary = None
        seen_tags: set[str] = set()
        test_url = "https://www.gstatic.com/generate_204"
        cf_ips: list = []
        local_clean_ips: list = []
        local_clean_scanned = False
        total_tested = 0
        rounds = 0
        offset = int(params.get("offset") or 0)

        while True:
            if STOP_EVENT.is_set():
                STATE.update(running=False, phase="stopped", message="تست متوقف شد")
                return
            rounds += 1
            if rounds > 1:
                quick = internet_check(measure_speed=False, required=0)
                if not quick.get("reachable"):
                    STATE.update(
                        internet=quick, running=False, phase="failed",
                        message="اتصال اینترنت سیستم حین تست قطع شد",
                        error=quick.get("error") or "اتصال اینترنت سیستم قطع شد",
                    )
                    return
                merged = dict(internet)
                merged.update({
                    "checked": True, "reachable": True,
                    "latency_ms": quick.get("latency_ms"),
                    "checked_at": quick.get("checked_at"),
                })
                internet = merged
                STATE.update(internet=internet)
            if retest:
                STATE.update(phase="fetching", rounds=rounds,
                             message="دور %d — دریافت موفق‌های قبلی برای تست مجدد…" % rounds)
                query = "/api/local/retest_candidates?client=%s&network=%s&before=%.3f&limit=%d&offset=0" % (
                    urllib.parse.quote(client), urllib.parse.quote(network),
                    before_val, batch_limit)
            else:
                STATE.update(phase="fetching", rounds=rounds,
                             message="دور %d — دریافت کاندیداهای جدید از سرور…" % rounds)
                query = "/api/local/candidates?limit=%d&offset=%d&client=%s&network=%s" % (
                    batch_limit, offset if rounds == 1 else 0, urllib.parse.quote(client),
                    urllib.parse.quote(network))
            data = local_probe.api_request(server, query, user=user, password=password,
                                           token=token, timeout=60, user_token=account_token)
            raw_candidates = data.get("candidates") or []
            if data.get("cf_ips"):
                cf_ips = data.get("cf_ips") or cf_ips
            if data.get("test_url"):
                test_url = data.get("test_url")
            total_available = data.get("total", len(raw_candidates))
            candidates = [c for c in raw_candidates
                          if c.get("tag") and c.get("tag") not in seen_tags]
            if (not local_clean_scanned
                    and any(c.get("cf_fronted") and not c.get("cf_variant") for c in candidates)):
                local_clean_scanned = True
                try:
                    local_clean_ips = local_probe.scan_local_clean_ips(
                        count=local_probe.LOCAL_CF_PROBE_COUNT,
                        concurrency=local_probe.LOCAL_CF_PROBE_CONCURRENCY,
                        timeout_s=local_probe.LOCAL_CF_PROBE_TIMEOUT_S,
                    )
                except Exception:              # noqa: BLE001
                    local_clean_ips = []
                if local_clean_ips:
                    STATE.update(message="%d لبهٔ تمیز Cloudflare از شبکهٔ فعلی پیدا شد" % len(local_clean_ips))
            if local_clean_ips and candidates:
                candidates = local_probe.expand_local_clean_variants(
                    candidates, local_clean_ips,
                    max_variants=local_probe.LOCAL_CF_VARIANTS)
                candidates = [c for c in candidates
                              if c.get("tag") and c.get("tag") not in seen_tags]
            remaining_budget = max_total - total_tested
            if remaining_budget <= 0:
                STATE.update(
                    running=False, phase="done", goal_reached=False,
                    tested_total=total_tested, done=total_tested, total=total_tested,
                    retest_total=prev_total or total_tested,
                    retest_done=total_tested, retest_ok=retest_ok,
                    goal_hit=(retest_ok if retest else STATE.goal_hit),
                    message=("سقف کل تست (%d) پر شد — تست مجدد %d از %d موفق قبلی انجام شد" % (
                        max_total, total_tested, prev_total))
                    if retest else
                    "سقف کل تست (%d) پر شد — هدف «%s» %d از %d محقق شد" % (
                        max_total, goal_label, STATE.goal_hit, goal_count))
                return
            candidates = candidates[:remaining_budget]
            if not candidates:
                if retest:
                    not_testable = max(0, prev_total - total_tested)
                    extra = (" • %d مورد قابل تست نبود" % not_testable) if not_testable else ""
                    STATE.update(
                        running=False, phase="done", goal_reached=False,
                        tested_total=total_tested, done=total_tested,
                        total=max(total_tested, 1),
                        retest_total=prev_total or total_tested,
                        retest_done=total_tested, retest_ok=retest_ok,
                        goal_hit=retest_ok,
                        message=("✅ تست مجدد موفق‌های قبلی تمام شد — %d کانفیگ تست شد، %d سالم ماند و %d ناموفق از لیست حذف شد%s" % (
                            total_tested, retest_ok, max(0, total_tested - retest_ok), extra))
                        if total_tested else
                        "کانفیگ قابل تست مجددی از موفق‌های قبلی پیدا نشد")
                    return
                STATE.update(
                    running=False, phase="done", goal_reached=False,
                    tested_total=total_tested, done=total_tested, total=total_tested,
                    message=("همهٔ کاندیداهای موجود بررسی شدند — هدف «%s» %d از %d محقق شد (تست‌شده: %d)" % (
                        goal_label, STATE.goal_hit, goal_count, total_tested))
                    if total_tested else
                    "کاندیدایی برای تست پیدا نشد (موجودی: %s)" % total_available)
                return
            if binary is None:
                STATE.update(phase="binary",
                             message="دریافت sing-box (%d کاندیدا)…" % len(candidates))
                binary = local_probe.download_binary(
                    server, user, password, cache_dir, None, token=token,
                    user_token=account_token)
                if STOP_EVENT.is_set():
                    STATE.update(running=False, phase="stopped", message="تست متوقف شد")
                    return
            seen_tags.update(c.get("tag") for c in candidates if c.get("tag"))
            total_for_round = total_tested + len(candidates)
            if retest:
                STATE.update(
                    phase="testing", total=total_for_round,
                    message="دور %d — تست مجدد %d کانفیگ از موفق‌های قبلی" % (
                        rounds, len(candidates)))
            else:
                STATE.update(
                    phase="testing", total=total_for_round,
                    message="دور %d — تست %d کاندیدا (هدف: %s %d/%d)" % (
                        rounds, len(candidates), goal_label, STATE.goal_hit, goal_count))
            batch_results: list[dict] = []
            round_start_len = len(STATE.results)
            round_start_tested = total_tested

            def progress(res, done, total, _batch=batch_results):
                if not isinstance(res, dict):
                    return
                _batch.append(res)
                with STATE.lock:
                    STATE.results.append(res)
                    STATE.done = total_tested + len(_batch)
                    STATE.tested_total = STATE.done
                    STATE.summary = local_probe.summarize(STATE.results)
                    if retest:
                        STATE.retest_done = total_tested + len(_batch)
                    else:
                        STATE.goal_hit = sum(
                            1 for r in STATE.results if result_matches_goal(r, goal))

            batch_results = local_probe.probe_candidates(
                candidates, binary=binary, test_url=test_url,
                timeout_s=params["timeout_s"], startup_s=params["startup_s"],
                speed_url=params["speed_url"], speed_bytes=params["speed_bytes"],
                speed_timeout_s=params["speed_timeout_s"],
                speed_sample_s=effective_sample_s,
                speed_min_bytes=effective_min_bytes,
                min_speed_mbps=effective_min_speed, fast_mbps=effective_fast_mbps,
                stability_attempts=effective_stability_attempts,
                stability_interval_s=effective_stability_interval,
                concurrency=params["concurrency"], progress_cb=progress,
                stop_event=STOP_EVENT, gemini_check="auto",
                cf_ips=cf_ips,
            )
            # Some probe implementations may not invoke progress_cb for every
            # result; reconcile from the returned batch without duplicates.
            with STATE.lock:
                known = {id(r) for r in STATE.results}
                for res in batch_results:
                    if id(res) not in known:
                        STATE.results.append(res)
                STATE.summary = local_probe.summarize(STATE.results)
                if not retest:
                    STATE.goal_hit = sum(
                        1 for r in STATE.results if result_matches_goal(r, goal))
                goal_hit = STATE.goal_hit if not retest else retest_ok
            if batch_results:
                any_connected = any(bool(r.get("connected")) for r in batch_results)
                # If the whole batch failed, re-check the local internet; a
                # sudden drop/slowdown must not mark good configs dead on the
                # server profile. When something connected, a cheap
                # reachability check is enough.
                post = internet_check(
                    measure_speed=not any_connected,
                    required=(required_mbps if not any_connected else 0),
                )
                if not post.get("reachable") or (
                        not any_connected and not post.get("sufficient", True)):
                    with STATE.lock:
                        del STATE.results[round_start_len:]
                        STATE.summary = local_probe.summarize(STATE.results)
                        if not retest:
                            STATE.goal_hit = sum(
                                1 for r in STATE.results if result_matches_goal(r, goal))
                        STATE.done = round_start_tested
                        STATE.tested_total = round_start_tested
                        if retest:
                            STATE.retest_done = round_start_tested
                    STATE.update(
                        internet=post, running=False, phase="failed",
                        message="تست به دلیل مشکل اینترنت سیستم متوقف شد؛ نتایج این دور ثبت نشد",
                        error=post.get("error") or "اتصال اینترنت سیستم برقرار نیست",
                        total=max(round_start_tested, 1), done=round_start_tested,
                        tested_total=round_start_tested,
                        goal_hit=(retest_ok if retest else STATE.goal_hit),
                        retest_done=round_start_tested,
                    )
                    return
                if any_connected:
                    merged = dict(internet)
                    merged.update({
                        "checked": True, "reachable": True,
                        "latency_ms": post.get("latency_ms"),
                        "checked_at": post.get("checked_at"),
                    })
                    internet = merged
                else:
                    internet = post
                STATE.update(internet=internet)
            total_tested += len(batch_results)
            STATE.update(tested_total=total_tested, done=total_tested,
                         total=max(total_for_round, total_tested), rounds=rounds)
            if batch_results:
                STATE.update(phase="reporting",
                             message="ثبت نتایج دور %d در پنل…" % rounds)
                reply = local_probe.api_request(
                    server, "/api/local/results", user=user, password=password, token=token, user_token=account_token,
                    timeout=60, method="POST",
                    body={"client": client, "username": client,
                          "device_id": device_id, "device_name": device_name,
                          "network": network, "results": batch_results},
                )
                STATE.update(last_run=reply.get("last_run"))
            if retest:
                retest_ok += sum(1 for r in batch_results if r.get("ok"))
                STATE.update(retest_done=total_tested, retest_ok=retest_ok,
                             goal_hit=retest_ok)
            if not retest and goal_hit >= goal_count:
                with STATE.lock:
                    final_total = len(STATE.results)
                STATE.update(
                    running=False, phase="done", goal_reached=True,
                    done=final_total, total=max(final_total, 1),
                    message="✅ هدف محقق شد: %d کانفیگ «%s» در %d تست و %d دور پیدا شد" % (
                        goal_hit, goal_label, total_tested, rounds))
                return
            if STOP_EVENT.is_set():
                STATE.update(running=False, phase="stopped", message="تست متوقف شد")
                return
            # Next loop iteration requests the next untested candidates.
            if not batch_results:
                # Defensive: avoid a tight loop if the tester returned nothing.
                STATE.update(
                    running=False, phase="done", goal_reached=False,
                    tested_total=total_tested, done=total_tested, total=max(total_tested, 1),
                    message=("تست مجدد متوقف شد — نتیجه‌ای برگشت داده نشد" if retest else
                             "تست متوقف شد — نتیجه‌ای برگشت داده نشد (هدف: %s %d/%d)" % (
                                 goal_label, goal_hit, goal_count)))
                return
    except Exception as exc:  # noqa: BLE001
        STATE.update(running=False, phase="failed", message="خطا", error=str(exc))


def _fetch_local_link(creds: dict, params: dict, tag: str) -> str:
    tag = str(tag or "").strip()
    if not tag:
        raise ValueError("تگ کانفیگ مشخص نیست")
    path = "/api/local/link?tag=" + urllib.parse.quote(tag)
    res = local_probe.api_request(
        creds["server"], path, user=creds.get("user", ""),
        password=creds.get("password", ""), token=creds.get("token", ""), timeout=60,
        user_token=creds.get("account_token", ""))
    raw = str(res.get("raw") or "").strip()
    if not raw:
        raise RuntimeError("کانفیگ پیدا نشد")
    return raw


def make_qr_svg(data: str, box_size: int = 8, border: int = 4) -> bytes:
    """Render a compact black/white SVG QR code for a share link."""
    if qrcode is None:
        raise RuntimeError("کتابخانهٔ QR (qrcode) در دسترس نیست")
    text = str(data or "")
    if not text:
        raise ValueError("داده‌ای برای ساخت QR وجود ندارد")
    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        border=border, box_size=box_size,
    )
    qr.add_data(text)
    qr.make(fit=True)
    matrix = qr.get_matrix()                 # includes the quiet-zone border
    size = len(matrix)
    dim = size * box_size
    parts: list[str] = []
    for y, row in enumerate(matrix):
        x = 0
        while x < size:
            if not row[x]:
                x += 1
                continue
            start = x
            while x < size and row[x]:
                x += 1
            width = (x - start) * box_size
            parts.append("M%d,%d h%d v%d h-%d z" % (
                start * box_size, y * box_size, width, box_size, width))
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" '
        'width="%d" height="%d" shape-rendering="crispEdges">'
        '<rect width="100%%" height="100%%" fill="#ffffff"/>'
        '<path d="%s" fill="#000000"/></svg>'
    ) % (dim, dim, dim, dim, "".join(parts))
    return svg.encode("utf-8")


def parse_proxy_start_request(body: dict) -> tuple[dict, dict]:
    """Validate a local proxy-test request (server/client/network/limits)."""
    if not isinstance(body, dict):
        raise ValueError("body must be an object")
    server = str(body.get("server") or DEFAULT_SERVER).strip().rstrip("/")
    if not server:
        raise ValueError("آدرس پنل را وارد کنید")
    if not _is_secure_update_url(server):
        raise ValueError("آدرس پنل باید معتبر و https باشد (http فقط برای لوکال‌هاست مجاز است)")
    network_raw = str(body.get("network") or "").strip()
    if not network_raw:
        raise ValueError("شبکه/اپراتور فعلی را وارد کنید (وای‌فای / ایرانسل / همراه اول / سایر)")
    params = {
        "server": server,
        "client": str(body.get("client") or "local").strip()[:64] or "local",
        "network": local_probe.normalize_network(network_raw),
        "limit": _clamp_int(body.get("limit", 100), "limit", 1, 500, 100),
        "offset": _clamp_int(body.get("offset", 0), "offset", 0, 100000, 0),
        "concurrency": _clamp_int(body.get("concurrency", 8), "concurrency", 1, 32, 8),
        "timeout_s": _clamp_float(body.get("timeout", 4.0), "timeout", 0.5, 30.0, 4.0),
        "tls_probe": bool(body.get("tls_probe", True)),
        "full_probe": bool(body.get("full_probe", True)),
        "force": bool(body.get("force")),
    }
    auth = {"server": server, "token": str(body.get("token") or "").strip(),
            "user": str(body.get("user") or "admin").strip()[:64],
            "password": str(body.get("password") or ""),
            "account_token": str(body.get("account_token") or "").strip()}
    return params, auth

def _public_proxy_token(server: str) -> str:
    now = time.time()
    with _PROXY_TOKEN_LOCK:
        cached = _PROXY_TOKEN_CACHE.get(server)
        if cached and now - cached[0] < _PROXY_TOKEN_TTL_S:
            return cached[1]
    token = fetch_public_probe_token(server)
    with _PROXY_TOKEN_LOCK:
        _PROXY_TOKEN_CACHE[server] = (time.time(), token)
    return token

def _resolve_proxy_auth(server: str, auth: dict | None = None) -> dict:
    """Token/basic-auth for the panel's /api/local/proxies/* endpoints."""
    server = str(server or "").strip().rstrip("/")
    if not server or not _is_secure_update_url(server):
        raise ValueError("آدرس پنل معتبر نیست")
    out = dict(auth or {})
    out["server"] = server
    out["user"] = str(out.get("user") or "admin").strip()[:64] or "admin"
    out["password"] = str(out.get("password") or "")
    out["token"] = str(out.get("token") or "").strip()
    if not out["token"] and not out["password"]:
        with STATE.lock:
            creds = dict(STATE.creds)
        if creds.get("server") == server and creds.get("token"):
            out["token"] = str(creds.get("token") or "")
            out["user"] = str(creds.get("user") or "admin")
            out["password"] = str(creds.get("password") or "")
        elif creds.get("server") == server and creds.get("password"):
            out["password"] = str(creds.get("password") or "")
            out["user"] = str(creds.get("user") or "admin")
        else:
            out["token"] = _public_proxy_token(server)
        if creds.get("server") == server and not out.get("account_token"):
            out["account_token"] = str(creds.get("account_token") or "")
    return out

def _proxy_api(auth: dict, path: str, *, method: str = "GET",
               body: dict | None = None, timeout: float = 60.0) -> dict:
    return local_probe.api_request(
        auth["server"], path, user=auth.get("user") or "admin",
        password=auth.get("password") or "", token=auth.get("token") or "",
        method=method, body=body, timeout=timeout,
        user_token=auth.get("account_token") or "")

def run_proxy_job(params: dict, auth: dict) -> None:
    """Fetch local proxy candidates, run full MTProto/SPEED TEST, post results."""
    client = params["client"]
    network = params["network"]
    full_probe = bool(params.get("full_probe", True))
    results: list[dict] = []
    try:
        with PROXY_LOCK:
            PROXY_STATE.update({
                "running": True, "phase": "fetching",
                "message": "دریافت کاندیداهای پراکسی از سرور…", "error": "",
                "total": 0, "done": 0, "ok": 0, "tls_ok": 0, "telegram_ok": 0,
                "results": [], "last_run": None, "params": dict(params),
            })
        qs = urllib.parse.urlencode({
            "limit": params["limit"], "offset": params["offset"],
            "client": client, "network": network,
            "force": "1" if params.get("force") else "0",
        })
        fetched = _proxy_api(auth, "/api/local/proxies/candidates?" + qs, timeout=60)
        candidates = fetched.get("candidates") if isinstance(fetched, dict) else []
        if not isinstance(candidates, list):
            candidates = []
        test_label = ("تست کامل MTProto + SPEED TEST" if full_probe else "تست سریع TCP/FakeTLS")
        with PROXY_LOCK:
            PROXY_STATE.update({
                "phase": "testing", "total": len(candidates), "done": 0,
                "message": ("%s %d پراکسی از این شبکه…" % (test_label, len(candidates)))
                if candidates else "پراکسی جدیدی برای تست نبود؛ همه تازه تست شده‌اند یا منقضی نیستند.",
            })

        def on_progress(item: dict, done: int, total: int) -> None:
            with PROXY_LOCK:
                if _proxy_working(item):
                    PROXY_STATE["ok"] = int(PROXY_STATE.get("ok") or 0) + 1
                if item.get("telegram_ok") is True:
                    PROXY_STATE["telegram_ok"] = int(PROXY_STATE.get("telegram_ok") or 0) + 1
                if item.get("tls_ok") is True:
                    PROXY_STATE["tls_ok"] = int(PROXY_STATE.get("tls_ok") or 0) + 1
                PROXY_STATE["done"] = done
                PROXY_STATE["total"] = total

        if candidates:
            results = local_probe.probe_proxy_candidates(
                candidates, concurrency=params["concurrency"],
                timeout_s=params["timeout_s"], tls_probe=params["tls_probe"],
                full_probe=full_probe,
                progress_cb=on_progress, stop_event=PROXY_STOP_EVENT)
        stopped = PROXY_STOP_EVENT.is_set()
        ok_count = sum(1 for r in results if _proxy_working(r))
        telegram_count = sum(1 for r in results if r.get("telegram_ok") is True)
        tcp_count = sum(1 for r in results if r.get("ok"))
        tls_count = sum(1 for r in results if r.get("tls_ok") is True)
        posted: dict = {}
        if results:
            with PROXY_LOCK:
                PROXY_STATE.update({
                    "phase": "reporting",
                    "message": "ثبت %d نتیجه در پنل…" % len(results),
                })
            posted = _proxy_api(auth, "/api/local/proxies/results", method="POST",
                                body={"client": client, "network": network,
                                      "results": results}, timeout=60)
        if stopped:
            message = "تست متوقف شد؛ %d نتیجهٔ انجام‌شده ثبت شد." % len(results)
        elif not candidates:
            message = "پراکسی جدیدی برای تست نبود؛ همه تازه تست شده‌اند یا منقضی نیستند."
        elif full_probe:
            message = "%d پراکسی تست شد: %d تأیید تلگرام، %d TCP سالم، %d FakeTLS سالم." % (
                len(results), telegram_count, tcp_count, tls_count)
        else:
            message = "%d پراکسی تست شد: %d TCP سالم، %d FakeTLS سالم." % (
                len(results), tcp_count, tls_count)
        with PROXY_LOCK:
            PROXY_STATE.update({
                "running": False, "phase": "done", "message": message,
                "error": "", "total": len(candidates), "done": len(results),
                "ok": ok_count, "tls_ok": tls_count, "telegram_ok": telegram_count,
                "results": results,
                "last_run": (posted.get("last_run") if isinstance(posted, dict) else None)
                or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            })
    except Exception as exc:                 # noqa: BLE001
        with PROXY_LOCK:
            PROXY_STATE.update({
                "running": False, "phase": "error",
                "message": "تست پراکسی ناموفق بود",
                "error": str(exc)[:240], "results": results,
            })

def _local_export(creds: dict, params: dict, category: str, fmt: str,
                  region: str | None = None) -> dict:
    client = urllib.parse.quote(str(params.get("client") or ""))
    network = urllib.parse.quote(str(params.get("network") or "unknown"))
    region_q = ("&region=" + urllib.parse.quote(str(region))) if region else ""
    path = "/api/local/export?format=%s&category=%s&client=%s&network=%s%s" % (
        urllib.parse.quote(fmt), urllib.parse.quote(category), client, network, region_q)
    return local_probe.api_request(
        creds["server"], path, user=creds.get("user", ""),
        password=creds.get("password", ""), token=creds.get("token", ""), timeout=60,
        user_token=creds.get("account_token", ""))

def _local_export_items(creds: dict, params: dict, category: str,
                        region: str | None = None) -> dict:
    client = urllib.parse.quote(str(params.get("client") or ""))
    network = urllib.parse.quote(str(params.get("network") or "unknown"))
    region_q = ("&region=" + urllib.parse.quote(str(region))) if region else ""
    path = "/api/local/export-items?category=%s&client=%s&network=%s%s" % (
        urllib.parse.quote(category), client, network, region_q)
    return local_probe.api_request(
        creds["server"], path, user=creds.get("user", ""),
        password=creds.get("password", ""), token=creds.get("token", ""), timeout=60,
        user_token=creds.get("account_token", ""))


PAGE_TEMPLATE = r"""<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProxGate Local — تست هوشمند کانفیگ</title>
<link rel="icon" href="/favicon.ico">
<link rel="preload" href="/fonts/Vazirmatn-Variable.woff2" as="font" type="font/woff2" crossorigin>
<style>
@font-face{font-family:"Vazirmatn";src:url("/fonts/Vazirmatn-Variable.woff2") format("woff2");font-weight:100 900;font-style:normal;font-display:swap}
:root{
  --bg:#070c12; --bg2:#0c141e; --panel:#101a26; --panel2:#142131; --panel3:#18283b;
  --line:rgba(125,168,200,.16); --line2:rgba(125,168,200,.28);
  --text:#e9f1fa; --muted:#8ba0b8; --dim:#63788f;
  --accent:#2dd4bf; --accent2:#38bdf8; --violet:#a78bfa;
  --ok:#34d399; --warn:#fbbf24; --bad:#f87171;
  --radius:18px; --radius-sm:12px;
  --mono:ui-monospace,"Cascadia Code",Consolas,monospace;
  --shadow:0 18px 50px rgba(0,0,0,.35);
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0; min-height:100vh; overflow-x:hidden; color:var(--text); font-size:14px; line-height:1.55;
  font-family:"Vazirmatn","Segoe UI",Tahoma,Arial,sans-serif;
  background:
    radial-gradient(1100px 560px at 88% -12%,rgba(45,212,191,.16) 0%,transparent 55%),
    radial-gradient(900px 520px at 8% 0%,rgba(56,189,248,.13) 0%,transparent 52%),
    radial-gradient(700px 400px at 50% 110%,rgba(167,139,250,.08) 0%,transparent 60%),
    var(--bg);
  background-attachment:fixed;
}
body::before{
  content:""; position:fixed; inset:0; pointer-events:none; opacity:.35;
  background-image:linear-gradient(rgba(125,168,200,.045) 1px,transparent 1px),
                   linear-gradient(90deg,rgba(125,168,200,.045) 1px,transparent 1px);
  background-size:42px 42px; mask-image:radial-gradient(ellipse at top,#000 20%,transparent 75%);
}
.wrap{position:relative; max-width:1260px; margin:0 auto; padding:22px 20px 56px}
::selection{background:rgba(45,212,191,.35)}

/* header */
.topbar{
  display:flex; align-items:center; gap:14px; flex-wrap:wrap;
  padding:14px 18px; margin-bottom:16px; border-radius:20px;
  background:linear-gradient(135deg,rgba(20,33,49,.92),rgba(12,20,30,.92));
  border:1px solid var(--line); box-shadow:var(--shadow);
  backdrop-filter:blur(14px);
}
.brand{display:flex; align-items:center; gap:13px; min-width:0}
.brand-logo{
  width:52px; height:52px; border-radius:15px; flex:none;
  box-shadow:0 10px 26px rgba(45,212,191,.28), inset 0 0 0 1px rgba(255,255,255,.06);
  background:var(--panel2); object-fit:cover;
}
.brand h1{margin:0; font-size:18px; letter-spacing:-.2px; display:flex; align-items:center; gap:8px; flex-wrap:wrap}
.brand h1 .ver{font-size:11px; color:var(--accent); background:rgba(45,212,191,.10); border:1px solid rgba(45,212,191,.25); padding:1px 7px; border-radius:999px; font-weight:600; direction:ltr}
.brand p{margin:2px 0 0; font-size:12px; color:var(--muted)}
.top-right{margin-inline-start:auto; display:flex; align-items:center; gap:8px; flex-wrap:wrap}
.chip{
  display:inline-flex; align-items:center; gap:6px; padding:5px 11px; border-radius:999px;
  border:1px solid var(--line); background:rgba(12,20,30,.7); color:var(--muted);
  font-size:11.5px; white-space:nowrap;
}
.chip .dot{width:7px; height:7px; border-radius:50%; background:var(--dim)}
.chip.ok{color:#a7f3d0; border-color:rgba(52,211,153,.3); background:rgba(52,211,153,.08)}
.chip.ok .dot{background:var(--ok); box-shadow:0 0 8px var(--ok)}
.chip.bad{color:#fecaca; border-color:rgba(248,113,113,.32); background:rgba(248,113,113,.08)}
.chip.bad .dot{background:var(--bad); box-shadow:0 0 8px var(--bad)}
.chip.info{color:#bae6fd; border-color:rgba(56,189,248,.3); background:rgba(56,189,248,.08)}
.chip.info .dot{background:var(--accent2); box-shadow:0 0 8px var(--accent2); animation:pulse 1.4s infinite}
.chip.warn{color:#fde68a; border-color:rgba(251,191,36,.3); background:rgba(251,191,36,.08)}
.chip.warn .dot{background:var(--warn); box-shadow:0 0 8px var(--warn)}
@keyframes pulse{0%,100%{opacity:1; transform:scale(1)} 50%{opacity:.45; transform:scale(.8)}}

/* layout */
.layout{display:grid; grid-template-columns:minmax(0,1.55fr) minmax(320px,.85fr); gap:16px; align-items:start}
.stack{display:flex; flex-direction:column; gap:16px; min-width:0}
@media(max-width:1040px){ .layout{grid-template-columns:1fr} }

.card{
  position:relative; border-radius:var(--radius); border:1px solid var(--line);
  background:linear-gradient(180deg,rgba(18,30,44,.94),rgba(12,20,30,.94));
  box-shadow:0 14px 36px rgba(0,0,0,.24); padding:18px; min-width:0;
  overflow:hidden;
}
.card::before{
  content:""; position:absolute; inset:0 0 auto 0; height:1px;
  background:linear-gradient(90deg,transparent,rgba(45,212,191,.55),rgba(56,189,248,.55),transparent);
  opacity:.65;
}
.card-head{display:flex; align-items:center; gap:10px; margin-bottom:14px; flex-wrap:wrap}
.card-head .ico{
  width:34px; height:34px; border-radius:10px; display:grid; place-items:center; flex:none;
  background:rgba(45,212,191,.10); color:var(--accent); border:1px solid rgba(45,212,191,.2);
}
.card-head h2{margin:0; font-size:14.5px; font-weight:700}
.card-head .hint{margin-inline-start:auto; font-size:11.5px; color:var(--dim)}

/* forms */
.section-label{font-size:11.5px; font-weight:700; color:var(--muted); margin:2px 0 10px; display:flex; align-items:center; gap:7px}
.section-label::after{content:""; flex:1; height:1px; background:var(--line)}
.form-grid{display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px}
.field{display:flex; flex-direction:column; gap:6px; font-size:12px; color:var(--muted); min-width:0}
.field.span2{grid-column:span 2}
.field>span{display:flex; align-items:center; gap:5px}
.field .opt{color:var(--dim); font-size:10.5px; font-weight:400}
.input-wrap{position:relative; display:flex; align-items:center}
input[type=text],input[type=password],input[type=number],select{
  width:100%; font-family:inherit; font-size:13px; color:var(--text);
  background:rgba(8,14,22,.85); border:1px solid var(--line); border-radius:11px;
  padding:9px 11px; outline:none; transition:border-color .15s, box-shadow .15s, background .15s;
  min-height:39px;
}
input:hover,select:hover{border-color:var(--line2)}
input:focus,select:focus{border-color:rgba(45,212,191,.65); box-shadow:0 0 0 3px rgba(45,212,191,.13); background:rgba(8,14,22,1)}
input.invalid,select.invalid{border-color:rgba(248,113,113,.75); box-shadow:0 0 0 3px rgba(248,113,113,.12)}
input[dir=ltr]{direction:ltr; text-align:left; font-family:var(--mono); font-size:12px; padding-inline-end:36px}
select{appearance:none; -webkit-appearance:none; padding-inline-start:32px; background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%238ba0b8' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3C/svg%3E"); background-repeat:no-repeat; background-position:left 11px center}
select option{background:#101a26; color:var(--text)}
.input-action{
  position:absolute; left:6px; top:50%; transform:translateY(-50%);
  border:0; background:transparent; color:var(--dim); padding:5px; border-radius:7px; cursor:pointer;
  display:grid; place-items:center; min-width:28px; min-height:28px;
}
.input-action:hover{color:var(--accent); background:rgba(45,212,191,.1)}
.field-help{font-size:11px; color:var(--dim); margin-top:2px}

.row{display:flex; align-items:center; gap:8px; flex-wrap:wrap}
.spacer{flex:1}
.presets{display:flex; align-items:center; gap:6px; flex-wrap:wrap; margin-bottom:11px}
.presets .lbl{font-size:11.5px; color:var(--dim); margin-inline-end:4px}
.preset{
  border:1px solid var(--line); background:rgba(8,14,22,.55); color:var(--muted);
  border-radius:999px; padding:5px 12px; font-size:11.5px; cursor:pointer; font-family:inherit;
  transition:.15s;
}
.preset:hover{border-color:var(--line2); color:var(--text)}
.preset.active{border-color:rgba(45,212,191,.55); color:#99f6e4; background:rgba(45,212,191,.12)}

details.advanced{margin-top:14px; border:1px dashed var(--line); border-radius:12px; padding:10px 12px; background:rgba(8,14,22,.35)}
details.advanced summary{cursor:pointer; color:var(--muted); font-size:12px; user-select:none; list-style:none; display:flex; align-items:center; gap:7px}
details.advanced summary::-webkit-details-marker{display:none}
details.advanced summary .arrow{transition:transform .2s; display:inline-block; color:var(--dim)}
details.advanced[open] summary .arrow{transform:rotate(180deg)}
details.advanced .form-grid{margin-top:12px}

/* buttons */
button,.btn{
  font-family:inherit; font-size:13px; font-weight:600; color:var(--text);
  border-radius:11px; border:1px solid var(--line); background:rgba(20,33,49,.85);
  padding:9px 15px; cursor:pointer; display:inline-flex; align-items:center; justify-content:center; gap:7px;
  transition:transform .12s, border-color .15s, background .15s, box-shadow .15s, opacity .15s;
  min-height:39px; text-decoration:none;
}
button:hover:not(:disabled),.btn:hover{border-color:var(--line2); background:rgba(26,43,64,.95); transform:translateY(-1px)}
button:active:not(:disabled),.btn:active{transform:translateY(0)}
button:focus-visible,.btn:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid var(--accent); outline-offset:2px}
button:disabled{opacity:.42; cursor:not-allowed}
button.primary,.btn.primary{
  background:linear-gradient(135deg,var(--accent),var(--accent2)); color:#03222b; border:none;
  box-shadow:0 8px 22px rgba(45,212,191,.22);
}
button.primary:hover:not(:disabled),.btn.primary:hover{box-shadow:0 10px 26px rgba(45,212,191,.32)}
button.danger,.btn.danger{color:#fecaca; border-color:rgba(248,113,113,.35); background:rgba(248,113,113,.08)}
button.danger:hover:not(:disabled),.btn.danger:hover{background:rgba(248,113,113,.14); border-color:rgba(248,113,113,.55)}
button.ghost{background:transparent}
button.small,.btn.small{padding:6px 10px; font-size:12px; min-height:32px; border-radius:9px}
button.big{min-height:46px; padding:11px 20px; font-size:14px; flex:1}
.btn-ico{display:inline-flex; flex:none}

/* run card */
.run-card .phase-line{display:flex; align-items:center; gap:10px; margin-bottom:4px}
.phase-title{font-size:15px; font-weight:800}
.phase-msg{font-size:12px; color:var(--muted); min-height:18px}
.progress-track{height:9px; background:rgba(8,14,22,.9); border:1px solid var(--line); border-radius:999px; overflow:hidden; margin-top:10px}
.progress-bar{height:100%; width:0; border-radius:999px; background:linear-gradient(90deg,var(--accent),var(--accent2)); transition:width .35s ease; position:relative}
.progress-bar.active::after{content:""; position:absolute; inset:0; background:linear-gradient(90deg,transparent,rgba(255,255,255,.35),transparent); animation:shimmer 1.4s infinite}
@keyframes shimmer{from{transform:translateX(100%)} to{transform:translateX(-100%)}}
.progress-meta{display:flex; justify-content:space-between; font-size:11px; color:var(--dim); margin-top:6px}
.steps{display:grid; grid-template-columns:repeat(5,1fr); gap:6px; margin-top:12px}
.step{
  display:flex; flex-direction:column; align-items:center; gap:4px; text-align:center;
  padding:7px 4px; border-radius:10px; border:1px solid var(--line); background:rgba(8,14,22,.35);
  font-size:10.5px; color:var(--dim); transition:.2s;
}
.step .sdot{width:18px; height:18px; border-radius:50%; display:grid; place-items:center; border:1px solid var(--line2); font-size:10px; background:rgba(12,20,30,.9)}
.step.active{border-color:rgba(56,189,248,.45); color:#bae6fd; background:rgba(56,189,248,.08)}
.step.active .sdot{border-color:var(--accent2); color:var(--accent2)}
.step.done{border-color:rgba(52,211,153,.35); color:#a7f3d0; background:rgba(52,211,153,.07)}
.step.done .sdot{border-color:var(--ok); color:var(--ok); background:rgba(52,211,153,.15)}
.run-actions{display:flex; gap:8px; margin-top:14px}
.gemini-box{
  margin-top:12px; padding:10px 11px; border-radius:12px; border:1px solid var(--line);
  background:rgba(8,14,22,.45); display:flex; gap:10px; align-items:flex-start;
}
.gemini-box .g-ico{flex:none; width:28px; height:28px; border-radius:8px; display:grid; place-items:center; background:rgba(167,139,250,.12); color:#c4b5fd; border:1px solid rgba(167,139,250,.25)}
.gemini-box .g-body{flex:1; min-width:0}
.gemini-box .g-title{font-size:12px; font-weight:700; display:flex; align-items:center; gap:6px}
.gemini-box .g-text{font-size:11.5px; color:var(--muted); margin-top:2px; line-height:1.7}
.gemini-box button{margin-top:7px}
.gemini-box.logged{border-color:rgba(52,211,153,.28); background:rgba(52,211,153,.05)}
.gemini-box.logged .g-ico{background:rgba(52,211,153,.12); color:var(--ok); border-color:rgba(52,211,153,.25)}
.gemini-box.warn{border-color:rgba(251,191,36,.25)}
.gemini-box.warn .g-ico{background:rgba(251,191,36,.12); color:var(--warn); border-color:rgba(251,191,36,.25)}

/* alerts */
.alert{display:flex; gap:9px; align-items:flex-start; border-radius:12px; padding:10px 12px; font-size:12px; margin-top:12px; border:1px solid}
.alert.bad{background:rgba(248,113,113,.08); border-color:rgba(248,113,113,.30); color:#fecaca}
.alert.ok{background:rgba(52,211,153,.08); border-color:rgba(52,211,153,.30); color:#bbf7d0}
.alert.warn{background:rgba(251,191,36,.07); border-color:rgba(251,191,36,.26); color:#fde68a}
.hidden{display:none!important}

/* summary */
.summary-grid{display:grid; grid-template-columns:repeat(5,minmax(0,1fr)); gap:10px}
@media(max-width:900px){ .summary-grid{grid-template-columns:repeat(auto-fit,minmax(140px,1fr))} }
.stat{
  position:relative; border-radius:14px; border:1px solid var(--line); padding:12px 12px 11px;
  background:linear-gradient(180deg,rgba(20,33,49,.75),rgba(11,19,29,.75)); overflow:hidden;
  transition:border-color .15s, transform .15s;
}
.stat:hover{border-color:var(--line2); transform:translateY(-1px)}
.stat .s-top{display:flex; align-items:center; gap:7px; color:var(--muted); font-size:11.5px; font-weight:600}
.stat .s-ico{width:24px; height:24px; border-radius:7px; display:grid; place-items:center; flex:none}
.stat .s-val{font-size:26px; font-weight:800; line-height:1.2; margin-top:8px; letter-spacing:-.5px}
.stat .s-sub{font-size:10.5px; color:var(--dim); margin-top:2px}
.stat::after{content:""; position:absolute; inset:auto 0 0 0; height:2px; background:var(--sc,var(--accent)); opacity:.55}
.stat.total{--sc:var(--accent2)} .stat.total .s-ico{background:rgba(56,189,248,.12); color:var(--accent2)}
.stat.conn{--sc:var(--accent)} .stat.conn .s-ico{background:rgba(45,212,191,.12); color:var(--accent)}
.stat.fast{--sc:var(--warn)} .stat.fast .s-ico{background:rgba(251,191,36,.12); color:var(--warn)}
.stat.google{--sc:#60a5fa} .stat.google .s-ico{background:rgba(96,165,250,.12); color:#93c5fd}
.stat.gemini{--sc:var(--violet)} .stat.gemini .s-ico{background:rgba(167,139,250,.12); color:#c4b5fd}

/* exports */
.exports-grid{display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:11px}
.export-card{
  border-radius:14px; border:1px solid var(--line); padding:13px; background:rgba(10,18,28,.62);
  display:flex; flex-direction:column; gap:8px; transition:.15s;
}
.export-card:hover{border-color:var(--line2); background:rgba(14,24,36,.78)}
.export-card .e-head{display:flex; align-items:center; gap:8px}
.export-card .e-ico{width:30px; height:30px; border-radius:9px; display:grid; place-items:center; flex:none}
.export-card .e-title{font-size:12.5px; font-weight:700}
.export-card .e-count{margin-inline-start:auto; font-size:18px; font-weight:800; color:var(--accent)}
.export-card .e-desc{font-size:11px; color:var(--dim); line-height:1.65; flex:1}
.export-card .e-actions{display:flex; gap:6px; flex-wrap:wrap}
.export-card.connected .e-ico{background:rgba(45,212,191,.12); color:var(--accent)}
.export-card.fast .e-ico{background:rgba(251,191,36,.12); color:var(--warn)}
.export-card.google .e-ico{background:rgba(96,165,250,.12); color:#93c5fd}
.export-card.gemini .e-ico{background:rgba(167,139,250,.12); color:#c4b5fd}
.export-card.clean_ip .e-ico{background:rgba(56,189,248,.12); color:#7dd3fc}
.export-card.success .e-ico{background:rgba(52,211,153,.12); color:var(--ok)}
/* text list popup */
.text-card{max-width:880px; width:100%; max-height:88vh; display:flex; flex-direction:column; text-align:right}
.text-card .qr-head{margin-bottom:6px}
.text-list{overflow:auto; display:flex; flex-direction:column; gap:8px; margin:8px 0; padding-inline-end:3px; min-height:40px}
.text-item{display:flex; gap:10px; align-items:flex-start; padding:9px 10px; border:1px solid var(--line); border-radius:11px; background:rgba(8,14,22,.55)}
.text-item .ti-index{flex:none; width:26px; height:26px; border-radius:8px; display:grid; place-items:center; background:rgba(45,212,191,.10); color:var(--accent); font-size:11px; font-weight:700; margin-top:2px}
.text-item .ti-body{flex:1; min-width:0}
.text-item .ti-meta{display:flex; gap:6px; align-items:center; flex-wrap:wrap; font-size:11px; margin-bottom:5px}
.text-item .ti-raw{direction:ltr; text-align:left; font-family:var(--mono); font-size:10.5px; line-height:1.6; word-break:break-all; background:rgba(7,12,18,.75); border:1px solid rgba(125,168,200,.14); border-radius:8px; padding:6px 8px; white-space:pre-wrap; user-select:all}
.text-item .ti-copy{flex:none; margin-top:1px}
.text-empty{padding:22px; text-align:center; color:var(--dim); font-size:12px}
@media(max-width:680px){.text-card{max-height:92vh}.text-item{padding:8px}}

/* results */
.results-tools{display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:10px}
.net-box{margin:10px 0 4px; padding:9px 11px; border:1px solid var(--line); border-radius:11px; background:rgba(12,20,30,.55); font-size:11.5px; line-height:1.8}
.net-box .n-row{display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap; align-items:baseline}
.net-box.bad{border-color:rgba(248,113,113,.4); background:rgba(248,113,113,.07)}
.net-box.warn{border-color:rgba(251,191,36,.4); background:rgba(251,191,36,.07)}
.row-actions{display:flex; align-items:center; gap:5px}
.row-btn{
  display:inline-flex; align-items:center; gap:4px; cursor:pointer; font-family:inherit;
  padding:4px 8px; min-height:28px; border-radius:8px; font-size:11px; font-weight:600;
  color:var(--muted); border:1px solid var(--line); background:rgba(20,33,49,.7); transition:.15s;
}
.row-btn:hover:not(:disabled){color:#99f6e4; border-color:rgba(45,212,191,.45); background:rgba(45,212,191,.08)}
.row-btn:disabled{opacity:.45; cursor:not-allowed}
.qr-card{max-width:420px; text-align:right}
.qr-head{display:flex; align-items:center; gap:10px; margin-bottom:10px}
.qr-head .quit-ico{margin:0; background:rgba(45,212,191,.12); color:var(--accent); border-color:rgba(45,212,191,.3)}
.qr-head h3{margin:0 0 2px; font-size:14px; text-align:right}
.qr-tag{color:var(--muted); font-size:10.5px; max-width:100%; overflow:hidden; text-overflow:ellipsis}
.qr-box{background:#fff; padding:10px; border-radius:16px; display:inline-block; margin:4px auto 10px}
.qr-box img{width:240px; height:240px; display:block}
.qr-raw{
  display:block; direction:ltr; text-align:left; font-family:var(--mono); font-size:10.5px;
  line-height:1.6; word-break:break-all; max-height:78px; overflow:auto;
  background:rgba(7,12,18,.7); border:1px solid var(--line); border-radius:10px;
  padding:8px; margin:8px 0 12px; width:100%; white-space:pre-wrap;
}
.filter-chip{
  border:1px solid var(--line); background:rgba(8,14,22,.5); color:var(--muted);
  border-radius:999px; padding:5px 11px; font-size:11.5px; cursor:pointer; font-family:inherit;
  display:inline-flex; align-items:center; gap:5px;
}
.filter-chip b{font-weight:700; color:var(--dim); font-size:10.5px}
.filter-chip:hover{color:var(--text); border-color:var(--line2)}
.filter-chip.active{border-color:rgba(45,212,191,.5); color:#99f6e4; background:rgba(45,212,191,.10)}
.filter-chip.active b{color:#99f6e4}
.search-wrap{position:relative; min-width:190px; flex:1; max-width:280px}
.search-wrap input{padding-inline-start:32px; font-family:inherit; font-size:12px; text-align:right; direction:rtl}
.search-wrap .s-ico{position:absolute; inset-inline-start:9px; top:50%; transform:translateY(-50%); color:var(--dim); pointer-events:none}
select.sort-select{width:auto; min-width:140px; font-size:12px; padding:8px 10px; padding-inline-start:28px; min-height:36px}
.tablewrap{overflow:auto; max-height:560px; border:1px solid var(--line); border-radius:13px; background:rgba(7,12,18,.55)}
table{width:100%; border-collapse:collapse; font-size:12.5px; min-width:880px}
th,td{text-align:right; padding:9px 10px; border-bottom:1px solid rgba(125,168,200,.09); vertical-align:middle; white-space:nowrap}
th{color:var(--muted); font-size:11px; font-weight:700; position:sticky; top:0; z-index:2; background:#0e1824; border-bottom:1px solid var(--line)}
tbody tr{transition:background .12s}
tbody tr:hover{background:rgba(45,212,191,.045)}
tbody tr:last-child td{border-bottom:none}
td.wrap{white-space:normal; min-width:150px; max-width:290px}
.mono{font-family:var(--mono); font-size:11px; direction:ltr; display:inline-block; text-align:left}
.muted{color:var(--muted)}
.dim{color:var(--dim)}
.badge{display:inline-flex; align-items:center; gap:4px; padding:2px 8px; border-radius:999px; font-size:10.5px; font-weight:600; border:1px solid transparent; white-space:nowrap}
.badge .b-dot{width:5px; height:5px; border-radius:50%; background:currentColor}
.badge.ok{color:#6ee7b7; background:rgba(52,211,153,.10); border-color:rgba(52,211,153,.25)}
.badge.bad{color:#fca5a5; background:rgba(248,113,113,.10); border-color:rgba(248,113,113,.25)}
.badge.warn{color:#fcd34d; background:rgba(251,191,36,.10); border-color:rgba(251,191,36,.25)}
.badge.muted{color:var(--muted); background:rgba(142,163,186,.08); border-color:var(--line)}
.badge.info{color:#7dd3fc; background:rgba(56,189,248,.10); border-color:rgba(56,189,248,.25)}
.badge.violet{color:#c4b5fd; background:rgba(167,139,250,.10); border-color:rgba(167,139,250,.25)}
.speed-cell{display:flex; flex-direction:column; gap:3px; min-width:82px}
.speed-val{font-weight:700; font-size:11.5px}
.spark{height:3px; border-radius:999px; background:rgba(125,168,200,.14); overflow:hidden}
.spark i{display:block; height:100%; border-radius:999px; background:linear-gradient(90deg,var(--accent),var(--accent2))}
.empty{text-align:center; padding:34px 16px; color:var(--muted)}
.empty .e-ico{width:44px; height:44px; margin:0 auto 10px; border-radius:14px; display:grid; place-items:center; background:rgba(56,189,248,.08); color:var(--accent2); border:1px solid rgba(56,189,248,.18)}
.empty .e-title{font-weight:700; color:var(--text); margin-bottom:4px}
.empty .e-desc{font-size:12px; color:var(--dim)}

/* auto-update */
.chip-btn{cursor:pointer; font-family:inherit; min-height:30px; padding:5px 11px; transition:.15s}
.chip-btn:hover:not(:disabled){color:var(--text); border-color:var(--line2); background:rgba(20,33,49,.9)}
.chip-btn:disabled{opacity:.5; cursor:not-allowed}
.update-banner{
  display:flex; gap:13px; align-items:flex-start; flex-wrap:wrap; margin-bottom:16px;
  padding:14px 16px; border-radius:16px; border:1px solid rgba(56,189,248,.38);
  background:linear-gradient(135deg,rgba(56,189,248,.14),rgba(45,212,191,.08));
  box-shadow:0 12px 32px rgba(0,0,0,.25); animation:toastIn .25s ease;
}
.u-ico{
  width:42px; height:42px; border-radius:12px; display:grid; place-items:center; flex:none;
  background:rgba(56,189,248,.16); color:var(--accent2); border:1px solid rgba(56,189,248,.3);
}
.u-body{flex:1; min-width:220px}
.u-head{display:flex; align-items:center; gap:8px; flex-wrap:wrap}
.u-title{font-weight:800; font-size:14px}
.u-text{font-size:12.5px; color:var(--muted); margin-top:4px; line-height:1.8; white-space:pre-line}
.u-actions{display:flex; gap:8px; align-items:center; flex-wrap:wrap}
.u-progress{margin-top:10px}
.u-track{height:9px; border-radius:999px; background:rgba(8,14,22,.9); border:1px solid var(--line); overflow:hidden}
.u-fill{height:100%; width:0; border-radius:999px; background:linear-gradient(90deg,var(--accent),var(--accent2)); transition:width .25s ease}
.u-fill.indeterminate{width:35%!important; animation:updSlide 1.2s ease-in-out infinite}
@keyframes updSlide{0%{transform:translateX(180%)}100%{transform:translateX(-120%)}}
.update-banner.error{border-color:rgba(248,113,113,.42); background:linear-gradient(135deg,rgba(248,113,113,.13),rgba(248,113,113,.04))}
.update-banner.error .u-ico{background:rgba(248,113,113,.14); color:var(--bad); border-color:rgba(248,113,113,.3)}
.update-banner.installing{border-color:rgba(52,211,153,.42); background:linear-gradient(135deg,rgba(52,211,153,.13),rgba(56,189,248,.06))}
.update-banner.installing .u-ico{background:rgba(52,211,153,.14); color:var(--ok); border-color:rgba(52,211,153,.3)}

/* footer */
.footer{margin-top:18px; display:flex; gap:10px; align-items:center; justify-content:space-between; flex-wrap:wrap; color:var(--dim); font-size:11.5px; padding:0 4px}
.footer .path{font-family:var(--mono); font-size:10.5px; direction:ltr; color:var(--muted); word-break:break-all}
.footer-actions{display:flex; align-items:center; gap:10px; flex-wrap:wrap}
.footer-btn{
  display:inline-flex; align-items:center; gap:6px; cursor:pointer; font-family:inherit;
  font-size:11.5px; font-weight:700; color:var(--muted); background:rgba(20,33,49,.7);
  border:1px solid var(--line); border-radius:9px; padding:5px 10px; transition:.15s;
}
.footer-btn:hover:not(:disabled){color:#fecaca; border-color:rgba(248,113,113,.45); background:rgba(248,113,113,.08)}
.footer-btn:disabled{opacity:.5; cursor:not-allowed}
.quit-overlay{position:fixed; inset:0; z-index:120; display:grid; place-items:center; padding:18px; background:rgba(4,8,13,.72); backdrop-filter:blur(3px)}
.quit-card{width:100%; max-width:390px; border-radius:18px; border:1px solid var(--line2); background:linear-gradient(180deg,#141f2e,#0c141e); box-shadow:0 24px 60px rgba(0,0,0,.5); padding:20px; text-align:center; animation:toastIn .2s ease}
.quit-ico{width:48px; height:48px; margin:0 auto 10px; border-radius:14px; display:grid; place-items:center; background:rgba(248,113,113,.12); color:#fca5a5; border:1px solid rgba(248,113,113,.3)}
.quit-card h3{margin:0 0 6px; font-size:15px}
.quit-card p{margin:0 0 14px; color:var(--muted); font-size:12.5px; line-height:1.85}
.quit-actions{display:flex; gap:8px; justify-content:center; flex-wrap:wrap}
.quit-actions:empty{display:none}

/* toast */
#toast{position:fixed; left:18px; bottom:18px; display:flex; flex-direction:column; gap:8px; z-index:100; max-width:380px}
#toast .item{
  display:flex; align-items:flex-start; gap:8px; background:#142131; border:1px solid var(--line2);
  border-radius:12px; padding:11px 13px; box-shadow:0 14px 34px rgba(0,0,0,.45); font-size:12.5px;
  animation:toastIn .22s ease; line-height:1.7;
}
#toast .item.ok{border-color:rgba(52,211,153,.45)}
#toast .item.bad{border-color:rgba(248,113,113,.5)}
#toast .item.warn{border-color:rgba(251,191,36,.45)}
@keyframes toastIn{from{opacity:0; transform:translateY(10px)} to{opacity:1; transform:none}}
@media(max-width:760px){
  .wrap{padding:12px 10px 40px}
  .topbar{padding:11px 12px; border-radius:16px}
  .brand-logo{width:44px; height:44px; border-radius:13px}
  .brand h1{font-size:15.5px}
  .steps{grid-template-columns:repeat(2,1fr)}
  .card{padding:14px}
  .tablewrap{max-height:440px}
  .field.span2{grid-column:auto}
  .brand p{font-size:11px}
  .card-head .hint{width:100%; margin-inline-start:0}
}
/* live resource monitor */
.resource-card{margin:0 0 16px}
.res-grid{display:grid; grid-template-columns:repeat(auto-fit,minmax(165px,1fr)); gap:8px; margin-bottom:9px}
.res-stat{padding:8px 10px; border:1px solid var(--line); border-radius:11px; background:rgba(8,14,22,.45)}
.res-stat .rs-top{display:flex; justify-content:space-between; align-items:baseline; gap:8px; font-size:11.5px; color:var(--muted)}
.res-stat .rs-top b{font-size:15px; color:var(--text); letter-spacing:-.2px; direction:ltr; font-variant-numeric:tabular-nums}
.res-bar{height:6px; border-radius:999px; background:rgba(125,168,200,.14); overflow:hidden; margin:5px 0 4px}
.res-bar i{display:block; height:100%; width:0; border-radius:999px; background:linear-gradient(90deg,var(--accent),var(--accent2)); transition:width .35s ease}
.res-bar.cpu i{background:linear-gradient(90deg,var(--warn),#fb923c)}
.res-bar.violet i{background:linear-gradient(90deg,var(--violet),var(--accent2))}
.res-stat .rs-sub{font-size:10.5px; color:var(--dim); line-height:1.6; min-height:15px}
.res-breakdown{display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:8px; margin-bottom:12px}
.res-part{display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; padding:7px 10px; border:1px solid var(--line); border-radius:10px; background:rgba(8,14,22,.3); font-size:11px; color:var(--muted)}
.res-part b{color:var(--text); font-size:11.5px}
.res-part.off{opacity:.48}
.res-part .rp-vals{display:flex; align-items:center; gap:8px; color:var(--dim); font-family:var(--mono); direction:ltr; font-size:10.5px}
.res-estimate{padding:11px 12px; border:1px solid rgba(45,212,191,.22); border-radius:12px; background:rgba(45,212,191,.055); margin-bottom:11px}
.res-estimate.warn{border-color:rgba(251,191,36,.32); background:rgba(251,191,36,.055)}
.res-estimate.bad{border-color:rgba(248,113,113,.35); background:rgba(248,113,113,.06)}
.re-head{display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; font-size:12px}
.re-summary{font-size:11.5px; color:var(--muted); line-height:1.8; margin-top:5px}
.re-reasons{margin:6px 0 0; padding-inline-start:18px; font-size:11px; color:var(--dim); line-height:1.85}
.res-guide-title{font-size:11.5px; font-weight:700; color:var(--muted); margin:0 0 6px}
.res-guide{display:grid; grid-template-columns:repeat(auto-fit,minmax(235px,1fr)); gap:8px; margin-bottom:8px}
.res-tip{padding:8px 10px; border:1px solid var(--line); border-radius:10px; background:rgba(8,14,22,.35); font-size:11px; line-height:1.75; color:var(--dim)}
.res-tip b{display:block; color:var(--muted); font-size:11px; margin-bottom:2px}
.res-note{font-size:10.5px; color:var(--dim); line-height:1.7}
.res-details{border:1px solid var(--line); border-radius:12px; background:rgba(8,14,22,.35); overflow:hidden}
.res-details summary{cursor:pointer; list-style:none; display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; padding:9px 11px; font-size:11.5px; color:var(--muted); user-select:none}
.res-details summary::-webkit-details-marker{display:none}
.res-details summary .res-arrow{color:var(--dim); font-size:11px; transition:transform .2s ease}
.res-details[open] summary{border-bottom:1px solid var(--line); color:var(--text)}
.res-details[open] summary .res-arrow{transform:rotate(180deg)}
.res-details.warn{border-color:rgba(251,191,36,.32)}
.res-details.bad{border-color:rgba(248,113,113,.35)}
.res-details-body{padding:10px 11px 11px}
.res-details-body .res-breakdown{margin-bottom:10px}
.res-details-body .res-estimate{margin-bottom:10px}

/* mode switch + telegram MTProto proxy search */
.mode-bar{display:flex; align-items:center; gap:12px; flex-wrap:wrap; margin:0 0 16px; padding:10px 14px; border-radius:16px; border:1px solid var(--line); background:rgba(12,20,30,.78); box-shadow:var(--shadow)}
.mode-switch{display:flex; gap:4px; padding:4px; border-radius:999px; background:rgba(8,14,22,.78); border:1px solid var(--line)}
.mode-switch button{border:0; background:transparent; color:var(--muted); border-radius:999px; min-height:34px; padding:6px 13px; font-size:12px; box-shadow:none}
.mode-switch button:hover:not(:disabled){background:rgba(45,212,191,.08); color:var(--text); transform:none; border:0}
.mode-switch button.active{background:linear-gradient(135deg,var(--accent),var(--accent2)); color:#03222b; box-shadow:0 6px 16px rgba(45,212,191,.25)}
.mode-hint{font-size:11.5px; color:var(--dim)}
.px-stats{display:grid; grid-template-columns:repeat(auto-fit,minmax(128px,1fr)); gap:10px; margin-bottom:12px}
.px-stat{padding:10px 12px; border:1px solid var(--line); border-radius:12px; background:rgba(8,14,22,.45)}
.px-stat span{display:block; font-size:11px; color:var(--muted)}
.px-stat b{display:block; font-size:20px; margin-top:3px; letter-spacing:-.3px}
.px-table{min-width:1020px}
.px-table td{vertical-align:top; padding:9px 8px; white-space:normal}
.px-table th{white-space:nowrap}
.px-endpoint{font-family:var(--mono); direction:ltr; text-align:left; font-size:11.5px; word-break:break-all}
.px-sub{display:block; color:var(--dim); font-size:10.5px; margin-top:2px; line-height:1.6; font-weight:400}
.px-actions{display:flex; gap:5px; flex-wrap:wrap}
.px-actions button{min-height:29px; padding:4px 8px; font-size:11px; border-radius:8px}
.px-badges{display:flex; gap:4px; flex-wrap:wrap; margin-top:3px}
.px-chk{display:inline-flex; align-items:center; gap:6px; font-size:12px; color:var(--muted); min-height:34px; cursor:pointer}
.px-chk input{accent-color:var(--accent); width:15px; height:15px}
@media(max-width:760px){
  .mode-bar{padding:9px 10px}
  .mode-switch{width:100%}
  .mode-switch button{flex:1; padding:7px 8px; font-size:11.5px}
}

@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation:none!important; transition:none!important; scroll-behavior:auto!important}
}
</style>
</head>
<body>
<div class="wrap">
  <header class="topbar">
    <div class="brand">
      <img class="brand-logo" src="/logo.png" alt="ProxGate" onerror="this.style.display='none'">
      <div>
        <h1>ProxGate Local Tester <span class="ver" id="verTag"></span></h1>
        <p>تست کانفیگ‌ها از اینترنت واقعی این سیستم • اتصال، سرعت دانلود، گوگل و جمینای</p>
      </div>
    </div>
    <div class="top-right">
      <button type="button" id="btnCheckUpdate" class="chip chip-btn" title="بررسی وجود نسخهٔ جدید" aria-label="بررسی به‌روزرسانی"><span class="dot"></span><span id="checkUpdateText">بررسی آپدیت</span></button>
      <span id="phasePill" class="chip"><span class="dot"></span><span id="phasePillText">آماده</span></span>
      <span id="runtimeChip" class="chip"><span class="dot"></span><span id="runtimeChipText">حالت پرتابل</span></span>
    </div>
  </header>

  <section id="updateBanner" class="update-banner hidden" role="status" aria-live="polite">
    <div class="u-ico" id="icoUpdate"></div>
    <div class="u-body">
      <div class="u-head">
        <span class="u-title" id="updateTitle">نسخهٔ جدید موجود است</span>
        <span class="badge info" id="updateVersions"></span>
      </div>
      <div class="u-text" id="updateText"></div>
      <div class="u-progress hidden" id="updateProgressWrap">
        <div class="u-track"><div class="u-fill" id="updateBar"></div></div>
        <div class="progress-meta"><span id="updateProgressText"></span><span id="updateProgressPct"></span></div>
      </div>
    </div>
    <div class="u-actions" id="updateActions">
      <button type="button" id="btnUpdateInstall" class="primary"></button>
      <button type="button" id="btnUpdateDismiss" class="ghost small">فعلاً نه</button>
    </div>
  </section>

  <div class="mode-bar">
    <div class="mode-switch" id="modeSwitch" role="tablist" aria-label="انتخاب نوع جستجو">
      <button type="button" data-mode="vpn" class="active" role="tab" aria-selected="true">🔐 جستجوی VPN / کانفیگ‌ها</button>
      <button type="button" data-mode="proxy" role="tab" aria-selected="false">✈️ جستجوی پراکسی تلگرام</button>
    </div>
    <span class="mode-hint" id="modeHint">کانفیگ‌های Xray/V2Ray • تست واقعی از این شبکه</span>
  </div>

  <section class="card resource-card" id="resourceCard" aria-live="polite">
    <div class="card-head">
      <div class="ico" id="icoRes"></div>
      <h2>مصرف لحظه‌ای منابع سیستم <span class="badge muted" id="resLiveBadge">RAM / CPU</span></h2>
      <span class="hint" id="resUpdated">در حال اندازه‌گیری…</span>
    </div>
    <div class="res-grid">
      <div class="res-stat">
        <div class="rs-top"><span>رم برنامه</span><b id="resRamText">—</b></div>
        <div class="res-bar"><i id="resRamBar"></i></div>
        <div class="rs-sub" id="resRamSub">مجموع برنامه و پروسه‌های فرزند</div>
      </div>
      <div class="res-stat">
        <div class="rs-top"><span>CPU برنامه</span><b id="resCpuText">—</b></div>
        <div class="res-bar cpu"><i id="resCpuBar"></i></div>
        <div class="rs-sub" id="resCpuSub">سهم از کل ظرفیت CPU سیستم</div>
      </div>
      <div class="res-stat">
        <div class="rs-top"><span>CPU کل سیستم</span><b id="resSysCpuText">—</b></div>
        <div class="res-bar"><i id="resSysCpuBar"></i></div>
        <div class="rs-sub" id="resSysCpuSub">—</div>
      </div>
      <div class="res-stat">
        <div class="rs-top"><span>رم کل سیستم</span><b id="resSysRamText">—</b></div>
        <div class="res-bar violet"><i id="resSysRamBar"></i></div>
        <div class="rs-sub" id="resSysRamSub">—</div>
      </div>
    </div>
    <details class="res-details" id="resDetails">
      <summary>
        <span>برآورد بار با تنظیمات فعلی: <span class="badge" id="resEstimateBadge">—</span> <span class="dim" style="font-weight:400">— جزئیات، ریز مصرف و راهنمای تنظیمات</span></span>
        <span class="res-arrow">▾</span>
      </summary>
      <div class="res-details-body">
        <div class="res-breakdown" id="resBreakdown"></div>
        <div class="res-estimate" id="resEstimateBox">
          <div class="re-summary" id="resEstimateText">—</div>
          <ul class="re-reasons" id="resEstimateReasons"></ul>
        </div>
        <div class="res-guide-title">چه تنظیماتی مصرف را کم یا زیاد می‌کند؟</div>
        <div class="res-guide" id="resGuide"></div>
        <div class="res-note" id="resNote">گزارش هر ۱٫۵ ثانیه از خود سیستم خوانده می‌شود؛ «رم برنامه» مجموع حافظهٔ فیزیکی (RSS) برنامه و پروسه‌های فرزندش مثل sing-box و مرورگر بررسی جمینای است.</div>
      </div>
    </details>
  </section>

  <div id="vpnMode">
  <div class="layout">
    <div class="stack">
      <section class="card" id="setupCard">
        <div class="card-head">
          <div class="ico" id="icoServer"></div>
          <h2>اتصال به پنل و تنظیمات تست</h2>
          <span class="hint">تنظیمات غیرحساس به‌صورت خودکار ذخیره می‌شود</span>
        </div>

        <div class="section-label">اتصال به سرور</div>
        <div style="font-size:11.5px;color:var(--dim);line-height:1.8;margin:-2px 0 10px">
          آدرس پنل عمومی از قبل تنظیم شده و کد دسترسی تست به‌صورت خودکار از سرور دریافت می‌شود؛ نیازی به وارد کردن دستی نیست.
        </div>
        <div class="form-grid">
          <label class="field span2">
            <span>آدرس سرور <small class="opt">Panel URL — به‌صورت پیش‌فرض تنظیم شده</small></span>
            <input type="text" id="server" dir="ltr" value="__DEFAULT_SERVER__" placeholder="https://your-panel.example/proxgate" autocomplete="off" spellcheck="false">
          </label>
          <label class="field">
            <span>کد دسترسی تست <small class="opt">خودکار از سرور — اختیاری</small></span>
            <span class="input-wrap">
              <input type="password" id="token" dir="ltr" placeholder="خودکار از سرور" autocomplete="off" spellcheck="false">
              <button type="button" class="input-action" id="toggleToken" title="نمایش / پنهان کردن توکن" aria-label="نمایش توکن"></button>
            </span>
            <div id="tokenHint" style="font-size:10.5px;color:var(--dim);line-height:1.6;font-weight:500"></div>
          </label>
          <label class="field">
            <span>نام کاربری <small class="opt">پیش‌فرض این نصب — در دیتابیس یکتاست</small></span>
            <input type="text" id="client" dir="ltr" value="__DEFAULT_CLIENT__" autocomplete="off" spellcheck="false" aria-describedby="usernameHint">
            <div id="usernameHint" style="font-size:10.5px;color:var(--dim);line-height:1.6;font-weight:500"></div>
          </label>
          <label class="field">
            <span>نام دستگاه <small class="opt">برای نمایش در فهرست دستگاه‌های حساب</small></span>
            <input type="text" id="device_name" value="__DEFAULT_DEVICE_NAME__" autocomplete="off" spellcheck="false">
          </label>
          <label class="field" id="networkField">
            <span>شبکه / اپراتور فعلی <small class="opt">الزامی</small></span>
            <select id="network" required>
              <option value="">— انتخاب کنید —</option>
              <option value="wifi">وای‌فای (WiFi)</option>
              <option value="irancell">ایرانسل</option>
              <option value="mci">همراه اول (MCI)</option>
              <option value="other">سایر</option>
            </select>
          </label>
        </div>

        <div class="section-label" style="margin-top:16px">حساب کاربری و همگام‌سازی بین دستگاه‌ها <small class="opt">اختیاری — استفادهٔ عادی مهمان است</small></div>
        <div id="accountCard" style="border:1px solid var(--line);border-radius:14px;padding:12px;background:rgba(45,212,191,.04);margin-bottom:12px">
          <div id="accountStatus" style="font-size:12px;line-height:1.9;color:var(--muted)">در حال خواندن وضعیت حساب…</div>
          <div class="form-grid" style="margin-top:10px">
            <label class="field">
              <span>رمز حساب کاربری <small class="opt">برای ثبت‌نام/ورود — هرگز ذخیره نمی‌شود</small></span>
              <span class="input-wrap">
                <input type="password" id="accountPassword" dir="ltr" autocomplete="new-password" placeholder="حداقل ۶ نویسه">
                <button type="button" class="input-action" id="toggleAccountPassword" title="نمایش / پنهان کردن رمز" aria-label="نمایش رمز حساب"></button>
              </span>
            </label>
            <div class="field">
              <span>عملیات حساب <small class="opt">برای همگام‌سازی روی گوشی و سیستم‌های دیگر</small></span>
              <div class="row" style="gap:6px;flex-wrap:wrap">
                <button type="button" id="btnAccountRegister" class="small primary">ثبت‌نام و فعال‌سازی رمز</button>
                <button type="button" id="btnAccountLogin" class="small">ورود به حساب</button>
                <button type="button" id="btnChangeUsername" class="small">تغییر نام کاربری</button>
                <button type="button" id="btnAccountLogout" class="small" disabled>خروج از حساب</button>
              </div>
            </div>
          </div>
          <div id="accountDevices" style="font-size:11.5px;color:var(--dim);line-height:1.8;margin-top:8px"></div>
          <div id="accountMessage" style="font-size:11.5px;color:var(--muted);line-height:1.8;margin-top:6px"></div>
        </div>

        <div class="section-label" style="margin-top:16px">هدف تست — ادامهٔ خودکار تا رسیدن به هدف</div>
        <div class="form-grid">
          <label class="field">
            <span>دنبال چه کانفیگی هستید؟ <small class="opt">goal</small></span>
            <select id="goal">
              <option value="connected">کانفیگ متصل (با اسپید کافی)</option>
              <option value="fast">کانفیگ سریع</option>
              <option value="google">کانفیگ متصل با گوگل</option>
              <option value="gemini">کانفیگ متصل با جمینای</option>
              <option value="fast_gemini">کانفیگ جمینای سریع (سرعت بالا)</option>
              <option value="clean_ip">کانفیگ متصل با IP تمیز Cloudflare</option>
              <option value="stable">کانفیگ پایدار (انتقال واقعی داده، حتی با سرعت کم)</option>
              <option value="good">کانفیگ خوب (≥۱Mbps + نمونهٔ ۲۵۶KiB تأییدشده + پایدار)</option>
            </select>
          </label>
          <label class="field">
            <span>تعداد هدف <small class="opt">تا رسیدن به این تعداد ادامه می‌دهد</small></span>
            <input type="number" id="goal_count" min="1" max="100" value="10" inputmode="numeric">
          </label>
          <label class="field">
            <span>سقف کل تست <small class="opt">ایمنی</small></span>
            <input type="number" id="max_total" min="1" max="5000" value="500" inputmode="numeric">
          </label>
          <div class="field" style="font-size:11.5px;color:var(--dim);line-height:1.85;justify-content:flex-end">
            برنامه خودکار دورهای بعدی را از سرور می‌گیرد و تست می‌کند تا هدف کامل شود، کاندیداها تمام شوند یا دکمهٔ توقف را بزنید.
          </div>
        </div>

        <div class="section-label" style="margin-top:12px">پارامترهای تست</div>
        <div class="presets" id="presets">
          <span class="lbl">پیش‌تنظیم سریع:</span>
          <button type="button" class="preset" data-preset="quick" data-limit="20" data-concurrency="4" data-timeout="5">سریع</button>
          <button type="button" class="preset active" data-preset="balanced" data-limit="50" data-concurrency="3" data-timeout="6">متعادل</button>
          <button type="button" class="preset" data-preset="full" data-limit="150" data-concurrency="3" data-timeout="8">کامل</button>
        </div>
        <div class="form-grid">
          <label class="field">
            <span>تعداد کانفیگ در هر دور <small class="opt">limit</small></span>
            <input type="number" id="limit" min="1" max="500" value="50" inputmode="numeric">
          </label>
          <label class="field">
            <span>شروع از ردیف <small class="opt">offset</small></span>
            <input type="number" id="offset" min="0" value="0" inputmode="numeric">
          </label>
          <label class="field">
            <span>تست هم‌زمان <small class="opt">concurrency</small></span>
            <input type="number" id="concurrency" min="1" max="8" value="3" inputmode="numeric">
          </label>
          <label class="field">
            <span>حداقل سرعت متصل <small class="opt">Mbps</small></span>
            <input type="number" id="min_speed" min="0" max="100" step="0.1" value="0.5" inputmode="decimal">
          </label>
          <label class="field">
            <span>آستانهٔ سریع <small class="opt">Mbps</small></span>
            <input type="number" id="fast_mbps" min="0" max="200" step="0.1" value="2" inputmode="decimal">
          </label>
          <label class="field">
            <span>تایم‌اوت اتصال <small class="opt">ثانیه</small></span>
            <input type="number" id="timeout" min="1" max="90" step="1" value="6" inputmode="numeric">
          </label>
          <label class="field span2" style="flex-direction:row;align-items:center;gap:8px;color:var(--text)">
            <input type="checkbox" id="auto_speed" style="width:17px;height:17px;accent-color:var(--accent);flex:none">
            <span>حالت خودکار سرعت <small class="opt">حداقل سرعت، آستانهٔ سریع و نمونه‌گیری به‌صورت پویا از سرعت فعلی اینترنت سیستم تنظیم می‌شود</small></span>
          </label>
        </div>

        <details class="advanced">
          <summary><span class="arrow">▾</span> تنظیمات پیشرفته — ورود مدیر به‌جای توکن، حجم نمونهٔ سرعت و تایم‌اوت‌ها</summary>
          <div class="form-grid">
            <label class="field">
              <span>نام کاربری پنل <small class="opt">در صورت نداشتن توکن</small></span>
              <input type="text" id="user" dir="ltr" value="admin" autocomplete="off">
            </label>
            <label class="field">
              <span>رمز پنل <small class="opt">در صورت نداشتن توکن</small></span>
              <span class="input-wrap">
                <input type="password" id="password" dir="ltr" autocomplete="off">
                <button type="button" class="input-action" id="togglePassword" title="نمایش / پنهان کردن رمز" aria-label="نمایش رمز"></button>
              </span>
            </label>
            <label class="field">
              <span>حجم نمونهٔ دانلود <small class="opt">بایت</small></span>
              <input type="number" id="speed_bytes" min="65536" max="10000000" step="65536" value="1000000" inputmode="numeric">
            </label>
            <label class="field">
              <span>تایم‌اوت تست سرعت <small class="opt">ثانیه</small></span>
              <input type="number" id="speed_timeout" min="2" max="90" step="1" value="12" inputmode="numeric">
            </label>
            <label class="field">
              <span>حداقل بایت نمونهٔ سرعت <small class="opt">برای اتصال‌های کم‌سرعت</small></span>
              <input type="number" id="speed_min_bytes" min="1024" max="10000000" step="1024" value="65536" inputmode="numeric">
            </label>
            <label class="field">
              <span>تعداد بررسی پایداری <small class="opt">تکرار درخواست ۲xx</small></span>
              <input type="number" id="stability_attempts" min="1" max="8" step="1" value="3" inputmode="numeric">
            </label>
            <label class="field">
              <span>فاصلهٔ بررسی پایداری <small class="opt">ثانیه</small></span>
              <input type="number" id="stability_interval" min="0" max="10" step="0.1" value="0.8" inputmode="decimal">
            </label>
          </div>
        </details>
      </section>
    </div>

    <div class="stack">
      <section class="card run-card">
        <div class="card-head">
          <div class="ico" id="icoRun"></div>
          <h2>وضعیت اجرای تست</h2>
          <span class="hint" id="elapsedText"></span>
        </div>
        <div class="phase-line">
          <div class="phase-title" id="phaseTitle">آماده برای شروع</div>
        </div>
        <div class="phase-msg" id="statusText">پس از تنظیمات، «شروع تست» را بزنید.</div>
        <div class="progress-track"><div class="progress-bar" id="progressBar"></div></div>
        <div class="progress-meta"><span id="progressCount">۰ از ۰</span><span id="progressPct">۰٪</span></div>
        <div id="netBox" class="net-box">
          <div class="n-row"><span>اینترنت سیستم: <b id="netStatus">هنوز بررسی نشده</b></span><span id="netDetail" class="dim">هنگام شروع تست بررسی می‌شود</span></div>
        </div>
        <div id="goalPanel" style="margin:12px 0 6px;padding:11px 12px;border:1px solid rgba(45,212,191,.25);border-radius:12px;background:rgba(45,212,191,.06)">
          <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;font-size:12px">
            <span>هدف تست: <b id="goalLabelText">—</b></span>
            <span id="goalCounterText">۰ از ۰</span>
          </div>
          <div class="progress-track" style="margin-top:8px"><div class="progress-bar" id="goalBar"></div></div>
          <div class="progress-meta"><span id="goalMetaText">—</span><span id="goalPctText">۰٪</span></div>
        </div>

        <div class="steps" id="steps">
          <div class="step" data-step="netcheck"><span class="sdot">۱</span><span>بررسی اینترنت سیستم</span></div>
          <div class="step" data-step="fetching"><span class="sdot">۲</span><span>دریافت کاندیداها</span></div>
          <div class="step" data-step="binary"><span class="sdot">۳</span><span>دریافت sing-box</span></div>
          <div class="step" data-step="testing"><span class="sdot">۴</span><span>تست کانفیگ‌ها</span></div>
          <div class="step" data-step="reporting"><span class="sdot">۵</span><span>ثبت نتایج</span></div>
        </div>

        <div class="run-actions">
          <button id="btnStart" class="primary big"></button>
          <button id="btnStop" class="danger" disabled></button>
        </div>
        <div class="alert bad hidden" id="errorBox"></div>

        <div class="gemini-box" id="geminiBox">
          <div class="g-ico" id="icoGemini"></div>
          <div class="g-body">
            <div class="g-title" id="geminiTitle">بررسی جمینای (بدون نیاز به ورود)</div>
            <div class="g-text" id="geminiInfo">در حال بررسی وضعیت مرورگر…</div>
            <button type="button" id="btnGeminiLogin" class="small"></button>
          </div>
        </div>
      </section>
    </div>
  </div>

  <section class="card" style="margin-top:16px">
    <div class="card-head">
      <div class="ico" id="icoSummary"></div>
      <h2>خلاصهٔ نتایج</h2>
      <span class="hint" id="summaryHint">—</span>
    </div>
    <div class="summary-grid" id="summaryCards"></div>
  </section>

  <section class="card" id="previousCard" style="margin-top:16px">
    <div class="card-head">
      <div class="ico" id="icoPrev"></div>
      <h2>کانفیگ‌های موفق قبلی <span class="badge muted" id="prevCount" style="margin-inline-start:4px">۰</span></h2>
      <span class="hint" id="prevHint">در حال بارگذاری از سرور…</span>
    </div>
    <div class="row" style="margin-bottom:10px">
      <button type="button" class="small" id="btnLoadPrev"></button>
      <button type="button" class="danger" id="btnRetestPrev" disabled></button>
      <button type="button" class="small primary" id="btnPrevText" disabled></button>
      <button type="button" class="small" id="btnPrevCopyAll" disabled></button>
      <button type="button" class="small" id="btnPrevPlain" disabled></button>
      <button type="button" class="small" id="btnPrevSub" disabled></button>
      <button type="button" class="small" id="btnPrevZip" disabled></button>
      <span class="dim" style="font-size:11.5px;line-height:1.8">با «تست مجدد»، کانفیگ‌هایی که دیگر وصل نمی‌شوند از لیست حذف و سالم‌ها باقی می‌مانند.</span>
    </div>
    <div class="tablewrap" id="prevTableWrap" style="max-height:360px">
      <table id="prevTable"></table>
    </div>
  </section>

  <section class="card" style="margin-top:16px">
    <div class="card-head">
      <div class="ico" id="icoExport"></div>
      <h2>خروجی‌های آماده برای v2rayN</h2>
      <span class="hint">فایل‌های .txt و -sub.txt</span>
    </div>
    <div class="row" style="margin-bottom:12px">
      <button class="primary" id="btnZip" disabled></button>
      <button class="small" id="btnCopyAll" disabled></button>
      <span class="dim" style="font-size:11.5px">با یک کلیک همهٔ کانفیگ‌های متصل را کپی کنید، یا هر دسته را جداگانه کپی/دانلود کنید.</span>
    </div>
    <div class="exports-grid" id="exportCards"></div>
  </section>

  <section class="card" style="margin-top:16px">
    <div class="card-head">
      <div class="ico" id="icoResults"></div>
      <h2>نتایج لحظه‌ای <span class="badge muted" id="resultCount" style="margin-inline-start:4px">۰</span></h2>
      <span class="hint" id="resultHint">به‌روزرسانی خودکار هر ۰٫۷ ثانیه</span>
    </div>
    <div class="results-tools">
      <div class="row" id="filterChips"></div>
      <span class="spacer"></span>
      <div class="search-wrap">
        <span class="s-ico" id="icoSearch"></span>
        <input type="text" id="searchInput" placeholder="جستجو در تگ یا سرور…" autocomplete="off">
      </div>
      <select id="sortSelect" class="sort-select" aria-label="مرتب‌سازی">
        <option value="default">مرتب‌سازی: پیش‌فرض</option>
        <option value="speed">بیشترین سرعت</option>
        <option value="ping">کمترین پینگ</option>
        <option value="tag">نام (تگ)</option>
      </select>
    </div>
    <div class="tablewrap" id="tableWrap">
      <table id="resultsTable"></table>
    </div>
  </section>

  </div>

  <div id="proxyMode" class="hidden">
    <div class="mode-switch px-subtabs" id="pxSubtabs" role="tablist" aria-label="بخش‌های پراکسی تلگرام" style="margin-bottom:14px">
      <button type="button" data-px="test" class="active" role="tab">تست و تنظیمات</button>
      <button type="button" data-px="catalog" role="tab">لیست پراکسی‌ها</button>
      <button type="button" data-px="exports" role="tab">خروجی‌ها</button>
    </div>

    <div id="pxPaneTest" class="px-pane">
      <section class="card">
        <div class="card-head">
          <div class="ico">✈️</div>
          <h2>جستجوی پراکسی تلگرام (MTProto) <span class="badge info" style="margin-inline-start:4px">تأیید تلگرام + SPEED TEST</span></h2>
          <span class="hint">تست کامل MTProto، هندشیک FakeTLS و زمان اتصال تا پاسخ تلگرام از این شبکه</span>
        </div>
        <div class="section-label">مشخصات این تست</div>
        <div class="form-grid">
          <label class="field span2">
            <span>آدرس سرور <small class="opt">Panel URL</small></span>
            <input type="text" id="pxServer" dir="ltr" value="__DEFAULT_SERVER__" placeholder="https://your-panel.example/proxgate" autocomplete="off" spellcheck="false">
          </label>
          <label class="field">
            <span>نام این سیستم <small class="opt">client</small></span>
            <input type="text" id="pxClient" dir="ltr" value="__DEFAULT_CLIENT__" autocomplete="off" spellcheck="false">
          </label>
          <label class="field">
            <span>شبکه / اپراتور فعلی <small class="opt">برای ثبت نتیجهٔ محلی</small></span>
            <select id="pxNetwork">
              <option value="">— انتخاب کنید —</option>
              <option value="wifi">وای‌فای (WiFi)</option>
              <option value="irancell">ایرانسل</option>
              <option value="mci">همراه اول (MCI)</option>
              <option value="other">سایر</option>
            </select>
          </label>
          <label class="field">
            <span>تعداد در هر دور <small class="opt">limit</small></span>
            <input type="number" id="pxLimit" min="1" max="500" value="100" inputmode="numeric">
          </label>
          <label class="field">
            <span>تست هم‌زمان <small class="opt">concurrency</small></span>
            <input type="number" id="pxConcurrency" min="1" max="32" value="8" inputmode="numeric">
          </label>
          <label class="field">
            <span>تایم‌اوت <small class="opt">ثانیه</small></span>
            <input type="number" id="pxTimeout" min="0.5" max="30" step="0.5" value="4" inputmode="decimal">
          </label>
        </div>
        <div class="row" style="margin-top:12px">
          <button type="button" id="btnPxTest" class="primary">شروع تست و SPEED TEST</button>
          <button type="button" id="btnPxStop" class="danger" disabled>توقف</button>
          <label class="px-chk" title="تست کامل MTProto + تأیید پاسخ واقعی تلگرام + اندازه‌گیری زمان اتصال (SPEED TEST)"><input type="checkbox" id="pxFullProbe" checked> تست کامل MTProto + SPEED TEST</label>
          <label class="px-chk" title="حتی پراکسی‌هایی که به‌تازگی سالم تست شده‌اند دوباره تست شوند"><input type="checkbox" id="pxForce"> تست مجدد سالم‌های اخیر</label>
        </div>
        <div id="pxStatus" class="phase-msg" style="margin-top:8px">برای شروع، «شروع تست و SPEED TEST» را بزنید.</div>
        <div class="progress-track"><div class="progress-bar" id="pxProgressBar"></div></div>
        <div class="progress-meta"><span id="pxProgressCount">۰ از ۰</span><span id="pxProgressPct">۰٪</span></div>
      </section>

      <section class="card" style="margin-top:16px">
        <div class="card-head">
          <div class="ico">📊</div>
          <h2>خلاصهٔ کاتالوگ پراکسی‌ها</h2>
          <span class="hint" id="pxRefreshHint">—</span>
        </div>
        <div class="px-stats" id="pxStats"></div>
        <p class="hint" style="margin-top:10px">
          پراکسی MTProto فقط ترافیک تلگرام را عبور می‌دهد؛ بنابراین «SPEED TEST» زمان کامل اتصال تا دریافت پاسخ واقعی تلگرام (resPQ) را می‌سنجد؛
          عدد کمتر یعنی اتصال سریع‌تر. تست کامل ثابت می‌کند پراکسی واقعاً با secret فعلی به تلگرام وصل می‌شود.
        </p>
      </section>
    </div>

    <div id="pxPaneCatalog" class="px-pane hidden">
      <section class="card">
        <div class="card-head">
          <div class="ico">📡</div>
          <h2>لیست پراکسی‌ها <span class="badge muted" id="pxTotalBadge" style="margin-inline-start:4px">۰</span></h2>
          <span class="hint" id="pxCatalogHint">تأیید تلگرام • FakeTLS • SPEED TEST • نتیجهٔ لوکال</span>
        </div>
        <div class="row" style="margin-bottom:10px">
          <div class="search-wrap" style="flex:1; max-width:320px">
            <span class="s-ico">⌕</span>
            <input type="text" id="pxSearch" placeholder="جستجو در آدرس، کشور، منبع یا شناسه…" autocomplete="off">
          </div>
          <select id="pxStatusFilter" aria-label="فیلتر وضعیت" style="width:auto; max-width:200px">
            <option value="all">همه</option>
            <option value="telegram">تأیید تلگرام (سرور)</option>
            <option value="telegram_fail">ناموفق در تأیید تلگرام</option>
            <option value="healthy">سالم (تأیید تلگرام/سریع)</option>
            <option value="local_telegram">تأیید تلگرام لوکال</option>
            <option value="local_ok">سالم در تست لوکال</option>
            <option value="local_tested">تست‌شده لوکال</option>
            <option value="local_untested">تست‌نشده لوکال</option>
            <option value="reachable">TCP سالم (سرور)</option>
            <option value="tls">FakeTLS سالم</option>
            <option value="verified">تأییدشدهٔ منبع</option>
          </select>
          <select id="pxTypeFilter" aria-label="نوع Secret" style="width:auto; max-width:170px">
            <option value="">همهٔ انواع</option>
            <option value="fake_tls">FakeTLS</option>
            <option value="secure">Secure</option>
            <option value="plain">Plain</option>
          </select>
          <select id="pxSort" aria-label="مرتب‌سازی" style="width:auto; max-width:210px">
            <option value="speed">⚡ سریع‌ترین اتصال (SPEED TEST)</option>
            <option value="local_speed">⚡ سریع‌ترین اتصال لوکال</option>
            <option value="local_latency">کمترین پینگ TCP لوکال</option>
            <option value="latency">کمترین پینگ TCP سرور</option>
            <option value="verified">منبع تأییدشده</option>
            <option value="country">کشور</option>
          </select>
          <button type="button" class="small" id="btnPxReload">بارگذاری مجدد لیست</button>
        </div>
        <div class="tablewrap" id="pxTableWrap" style="max-height:620px">
          <table id="pxTable" class="px-table"></table>
        </div>
        <div class="row" style="margin-top:8px">
          <span class="dim" id="pxPageInfo" style="font-size:11px"></span>
          <span class="spacer"></span>
          <button type="button" class="small hidden" id="btnPxMore">نمایش بیشتر</button>
        </div>
      </section>
    </div>

    <div id="pxPaneExports" class="px-pane hidden">
      <section class="card">
        <div class="card-head">
          <div class="ico">⬇</div>
          <h2>خروجی‌های پراکسی</h2>
          <span class="hint">لینک‌های خطی tg://proxy یا t.me/proxy برای اشتراک‌گذاری در تلگرام</span>
        </div>
        <div class="form-grid">
          <label class="field span2">
            <span>محدودهٔ خروجی <small class="opt">scope</small></span>
            <select id="pxExportScope">
              <option value="local_telegram">تأیید تلگرام لوکال (پیشنهادی)</option>
              <option value="local_ok">سالم لوکال</option>
              <option value="telegram">تأیید تلگرام سرور</option>
              <option value="healthy">سالم سرور</option>
              <option value="tls">FakeTLS تأییدشده</option>
              <option value="verified">تأییدشدهٔ منبع</option>
              <option value="all">همهٔ پراکسی‌ها</option>
            </select>
          </label>
          <label class="field">
            <span>فرمت لینک <small class="opt">format</small></span>
            <select id="pxExportFormat">
              <option value="tg">tg://proxy</option>
              <option value="tme">https://t.me/proxy</option>
            </select>
          </label>
        </div>
        <div class="row" style="margin-top:12px">
          <button type="button" class="primary" id="btnPxExportCopy">کپی خروجی انتخاب‌شده</button>
          <button type="button" id="btnPxExportDownload">⬇ دانلود خروجی (.txt)</button>
        </div>
        <div class="section-label" style="margin-top:16px">میان‌برهای سریع</div>
        <div class="row" style="margin-bottom:10px">
          <button type="button" class="small" id="btnPxCopyLocal">کپی سالم‌های لوکال</button>
          <button type="button" class="small" id="btnPxDownloadLocal">دانلود سالم‌های لوکال</button>
          <button type="button" class="small" id="btnPxCopyHealthy">کپی سالم‌های سرور</button>
        </div>
        <div id="pxExportInfo" class="hint"></div>
      </section>
    </div>
  </div>

  <footer class="footer">
    <span>ProxGate Local — ساخته‌شده برای تست واقعی از شبکهٔ ایران</span>
    <span class="footer-actions">
      <span class="path" id="runtimeInfo"></span>
      <button type="button" id="btnQuitApp" class="footer-btn" title="بستن کامل برنامهٔ محلی"></button>
    </span>
  </footer>
</div>
<div id="quitOverlay" class="quit-overlay hidden" role="dialog" aria-modal="true" aria-labelledby="quitTitle">
  <div class="quit-card">
    <div class="quit-ico" id="icoQuit"></div>
    <h3 id="quitTitle">بستن برنامهٔ ProxGate Local</h3>
    <p id="quitText">با بستن برنامه، سرور محلی متوقف می‌شود و این صفحه دیگر به‌روزرسانی نمی‌گیرد. هر تست در حال اجرا نیز متوقف خواهد شد.</p>
    <div class="quit-actions" id="quitActions">
      <button type="button" id="btnQuitConfirm" class="danger">بستن برنامه</button>
      <button type="button" id="btnQuitCancel" class="ghost">انصراف</button>
    </div>
  </div>
</div>
<div id="qrOverlay" class="quit-overlay hidden" role="dialog" aria-modal="true" aria-labelledby="qrTitle">
  <div class="quit-card qr-card">
    <div class="qr-head">
      <div class="quit-ico" id="icoQr"></div>
      <div style="flex:1;min-width:0">
        <h3 id="qrTitle">QR کانفیگ برای اتصال موبایل / v2rayN</h3>
        <div id="qrTag" class="mono qr-tag"></div>
      </div>
      <button type="button" class="footer-btn" id="btnQrClose" aria-label="بستن" style="padding:5px 9px">✕</button>
    </div>
    <div id="qrLoading" class="dim" style="font-size:12px;padding:16px">در حال ساخت QR…</div>
    <div id="qrBox" class="qr-box hidden"><img id="qrImg" alt="QR کانفیگ"></div>
    <div id="qrError" class="alert bad hidden" style="text-align:right;margin:8px 0"></div>
    <div id="qrRaw" class="qr-raw"></div>
    <div class="quit-actions" id="qrActions">
      <button type="button" class="primary" id="btnQrCopy">کپی کانفیگ</button>
      <button type="button" class="ghost" id="btnQrDownload">دانلود QR</button>
      <button type="button" class="ghost" id="btnQrClose2">بستن</button>
    </div>
  </div>
</div>
<div id="textOverlay" class="quit-overlay hidden" role="dialog" aria-modal="true" aria-labelledby="textTitle">
  <div class="quit-card text-card">
    <div class="qr-head">
      <div class="quit-ico" id="icoText"></div>
      <div style="flex:1;min-width:0">
        <h3 id="textTitle">لیست کانفیگ‌ها</h3>
        <div id="textSubtitle" class="dim" style="font-size:11.5px"></div>
      </div>
      <button type="button" class="footer-btn" id="btnTextClose" aria-label="بستن" style="padding:5px 9px">✕</button>
    </div>
    <div id="textLoading" class="dim" style="font-size:12px;padding:16px;text-align:center">در حال دریافت لیست کانفیگ‌ها…</div>
    <div id="textError" class="alert bad hidden" style="text-align:right;margin:8px 0"></div>
    <div id="textList" class="text-list"></div>
    <div class="quit-actions" id="textActions">
      <button type="button" class="primary" id="btnTextCopyAll">کپی همه</button>
      <button type="button" class="ghost" id="btnTextDownloadPlain">دانلود .txt</button>
      <button type="button" class="ghost" id="btnTextDownloadSub">دانلود -sub.txt</button>
      <button type="button" class="ghost hidden" id="btnTextZip">دانلود ZIP</button>
      <button type="button" class="ghost" id="btnTextClose2">بستن</button>
    </div>
  </div>
</div>
<div id="toast"></div>
<script>
(function(){
  'use strict';
  const $ = (id) => document.getElementById(id);
  const state = {data:{running:false, phase:'idle', results:[], summary:{}}, filter:'all', search:'', sort:'default', startedAt:0, updateDismissedVersion:'', pendingCheck:false, previous:[], previousSummary:{}, previousLoaded:false, previousLoading:false, previousError:'', _prevSig:'', mode:'vpn', px:null, pxLoading:false, pxError:'', pxReq:0, pxLastPoll:0, pxRunning:false, pxLimit:200, pxTimer:null, pxSearchTimer:null, pxPane:'test'};
  const esc = (v) => String(v === null || v === undefined ? '' : v);
  const faNum = (n) => { try { return Number(n || 0).toLocaleString('fa-IR'); } catch(e) { return String(n || 0); } };

  const ICONS = {
    server: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/></svg>',
    run: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2 4 14h7l-1 8 10-13h-7l1-7Z"/></svg>',
    summary: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M7 15l4-4 3 3 5-6"/></svg>',
    export: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M4 19h16"/></svg>',
    results: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M8 6h13M8 12h13M8 18h13"/><path d="M3 6h.01M3 12h.01M3 18h.01"/></svg>',
    eye: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg>',
    eyeOff: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l18 18"/><path d="M10.6 10.6a2 2 0 0 0 2.8 2.8"/><path d="M9.9 4.2A10.8 10.8 0 0 1 12 4c6.5 0 10 8 10 8a18 18 0 0 1-2.2 3.2M6.6 6.6A18 18 0 0 0 2 12s3.5 7 10 7a10.8 10.8 0 0 0 4.1-.8"/></svg>',
    play: '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>',
    stop: '<svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>',
    gem: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l2.2 6.8L21 12l-6.8 2.2L12 21l-2.2-6.8L3 12l6.8-2.2L12 3Z"/></svg>',
    google: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></svg>',
    speed: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4.9 19a9 9 0 1 1 14.2 0"/><path d="m12 13 4-4"/></svg>',
    check: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>',
    link: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.1.1l2-2A5 5 0 0 0 12 4.1l-1.1 1.1"/><path d="M14 11a5 5 0 0 0-7.1-.1l-2 2A5 5 0 0 0 12 19.9l1.1-1.1"/></svg>',
    download: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M4 19h16"/></svg>',
    search: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg>',
    shield: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v6c0 4.6 3.2 7.6 7.5 9 4.3-1.4 7.5-4.4 7.5-9V6L12 3Z"/></svg>',
    inbox: '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 5h16v14H4z"/><path d="M4 13h4l2 3h4l2-3h4"/></svg>',
    update: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V4"/><path d="m7 9 5-5 5 5"/><path d="M5 20h14"/></svg>',
    power: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v9"/><path d="M6.3 6.3a8 8 0 1 0 11.4 0"/></svg>',
    copy: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>',
    qr: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14v3M14 20h7"/></svg>',
    res: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 17a9 9 0 1 1 16 0"/><path d="m12 14 4-5"/><path d="M6 17h12"/><circle cx="12" cy="14" r="1.4" fill="currentColor"/></svg>'
  };

  function setIcons(){
    $('icoServer').innerHTML = ICONS.server;
    $('icoRun').innerHTML = ICONS.run;
    $('icoSummary').innerHTML = ICONS.summary;
    $('icoExport').innerHTML = ICONS.export;
    $('icoResults').innerHTML = ICONS.results;
    $('icoGemini').innerHTML = ICONS.gem;
    $('icoSearch').innerHTML = ICONS.search;
    $('icoUpdate').innerHTML = ICONS.update;
    $('icoQuit').innerHTML = ICONS.power;
    $('icoQr').innerHTML = ICONS.qr;
    $('icoRes').innerHTML = ICONS.res;
    $('icoPrev').innerHTML = ICONS.results;
    $('btnLoadPrev').innerHTML = ICONS.update + ' بارگذاری مجدد لیست';
    $('btnRetestPrev').innerHTML = ICONS.run + ' تست مجدد موفق‌های قبلی';
    $('btnQuitApp').innerHTML = ICONS.power + ' خروج از برنامه';
    $('btnUpdateInstall').innerHTML = ICONS.update + ' به‌روزرسانی و راه‌اندازی مجدد';
    $('toggleToken').innerHTML = ICONS.eye;
    $('togglePassword').innerHTML = ICONS.eye;
    $('btnStart').innerHTML = ICONS.play + ' شروع تست';
    $('btnStop').innerHTML = ICONS.stop + ' توقف';
    $('btnGeminiLogin').innerHTML = ICONS.gem + ' بررسی جمینای (بدون نیاز به ورود)';
    $('btnZip').innerHTML = ICONS.download + ' دانلود همهٔ خروجی‌ها (ZIP)';
    $('btnCopyAll').innerHTML = ICONS.copy + ' کپی همهٔ کانفیگ‌های متصل';
    $('btnQrCopy').innerHTML = ICONS.copy + ' کپی کانفیگ';
    $('btnQrDownload').innerHTML = ICONS.download + ' دانلود QR';
    $('icoText').innerHTML = ICONS.results;
    $('btnPrevText').innerHTML = ICONS.results + ' نمایش متن';
    $('btnPrevCopyAll').innerHTML = ICONS.copy + ' کپی همه';
    $('btnPrevPlain').innerHTML = ICONS.link + ' .txt';
    $('btnPrevSub').innerHTML = ICONS.download + ' -sub.txt';
    $('btnPrevZip').innerHTML = ICONS.download + ' ZIP';
    $('btnTextCopyAll').innerHTML = ICONS.copy + ' کپی همه';
    $('btnTextDownloadPlain').innerHTML = ICONS.link + ' دانلود .txt';
    $('btnTextDownloadSub').innerHTML = ICONS.download + ' دانلود -sub.txt';
    $('btnTextZip').innerHTML = ICONS.download + ' دانلود ZIP';
  }

  function el(tag, attrs, children){
    const n = document.createElement(tag);
    if (attrs) for (const [k,v] of Object.entries(attrs)) {
      if (v === null || v === undefined) continue;
      if (k === 'text') n.textContent = v;
      else if (k === 'cls') n.className = v;
      else if (k === 'html') n.innerHTML = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v);
    }
    if (children) for (const c of children) {
      if (c === null || c === undefined) continue;
      n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return n;
  }
  function toast(msg, kind){
    const icon = kind === 'bad' ? '✕' : (kind === 'warn' ? '!' : '✓');
    const item = el('div', {cls:'item ' + (kind || 'ok')}, [el('span', {text:icon}), el('span', {text:msg})]);
    $('toast').appendChild(item);
    setTimeout(() => item.remove(), 4200);
  }
  function badge(text, kind, dot){
    return el('span', {cls:'badge ' + (kind || 'muted')}, [dot ? el('span', {cls:'b-dot'}) : null, el('span', {text:text})]);
  }
  function fmtMs(v){ return (v === null || v === undefined) ? '—' : (faNum(Math.round(v)) + ' ms'); }
  function yesNo(v){ return v === true ? badge('سالم','ok',true) : (v === false ? badge('ناموفق','bad',true) : badge('—','muted',false)); }
  function flag(raw){ return raw ? '1' : '0'; }

  function setupToggles(){
    const bind = (btnId, inputId) => {
      const btn = $(btnId), inp = $(inputId);
      if (!btn || !inp) return;
      btn.addEventListener('click', () => {
        const show = inp.type === 'password';
        inp.type = show ? 'text' : 'password';
        btn.innerHTML = show ? ICONS.eyeOff : ICONS.eye;
        btn.setAttribute('aria-label', show ? 'پنهان کردن' : 'نمایش');
      });
    };
    bind('toggleToken', 'token');
    bind('togglePassword', 'password');
  }

  function setupPresets(){
    document.querySelectorAll('#presets .preset').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('#presets .preset').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        $('limit').value = btn.dataset.limit;
        $('concurrency').value = btn.dataset.concurrency;
        $('timeout').value = btn.dataset.timeout;
      });
    });
    ['limit','concurrency','timeout'].forEach(id => {
      $(id).addEventListener('input', () => {
        document.querySelectorAll('#presets .preset').forEach(b => {
          const match = b.dataset.limit === $('limit').value && b.dataset.concurrency === $('concurrency').value && b.dataset.timeout === $('timeout').value;
          b.classList.toggle('active', match);
        });
      });
    });
  }

  function updateRuntime(rt){
    rt = rt || {};
    const labels = {portable:'پرتابل', installed:'نصب‌شده', custom:'پوشهٔ سفارشی', appdata:'AppData', dev:'توسعه'};
    const label = labels[rt.mode] || rt.mode || '—';
    const chip = $('runtimeChip');
    chip.className = 'chip ' + (rt.mode === 'portable' ? 'ok' : (rt.mode === 'installed' ? 'info' : ''));
    $('runtimeChipText').textContent = 'حالت: ' + label;
    $('verTag').textContent = rt.version ? ('v' + rt.version) : '';
    $('runtimeInfo').textContent = (rt.mode ? ('داده‌ها: ' + (rt.data_dir || '')) : '');
    chip.title = rt.data_dir || '';
  }

  function renderRun(st){
    const running = !!st.running;
    const phase = st.phase || 'idle';
    $('btnStart').disabled = running;
    $('btnStop').disabled = !running;
    const pill = $('phasePill');
    const pillText = $('phasePillText');
    const pillKind = phase === 'done' ? 'ok' : (phase === 'failed' ? 'bad' : (running ? 'info' : (phase === 'stopped' ? 'warn' : '')));
    pill.className = 'chip ' + pillKind;
    const pillLabels = {idle:'آماده', starting:'در حال شروع', running:'در حال اجرا', netcheck:'بررسی اینترنت', fetching:'دریافت کاندیداها', binary:'دریافت هسته', testing:'در حال تست', reporting:'ثبت نتایج', done:'پایان یافته', stopped:'متوقف شده', failed:'خطا'};
    pillText.textContent = pillLabels[phase] || st.message || phase;
    const titleLabels = {idle:'آماده برای شروع', starting:'آماده‌سازی…', netcheck:'بررسی اتصال و سرعت اینترنت سیستم', fetching:'دریافت کاندیداها از سرور', binary:'دریافت sing-box', testing:'تست کانفیگ‌ها از اینترنت شما', reporting:'ثبت نتایج در پنل', done:'تست با موفقیت تمام شد', stopped:'تست متوقف شد', failed:'اجرا با خطا مواجه شد'};
    const retestMode = st.mode === 'retest';
    $('phaseTitle').textContent = (phase === 'done' && st.goal_reached && !retestMode) ? 'هدف تست محقق شد ✅' : (titleLabels[phase] || (running ? 'در حال اجرا…' : 'آماده برای شروع'));
    $('statusText').textContent = st.error ? '' : (st.message || (phase === 'idle' ? 'پس از تنظیمات، «شروع تست» را بزنید.' : ''));
    const errBox = $('errorBox');
    if (st.error) { errBox.classList.remove('hidden'); errBox.textContent = 'خطا: ' + st.error; }
    else errBox.classList.add('hidden');

    const total = Number(st.total || 0), done = Number(st.done || 0);
    const pct = total ? Math.min(100, Math.round(done * 100 / total)) : (phase === 'done' ? 100 : 0);
    const bar = $('progressBar');
    bar.style.width = pct + '%';
    bar.classList.toggle('active', running);
    $('progressCount').textContent = faNum(done) + ' از ' + faNum(total);
    $('progressPct').textContent = faNum(pct) + '٪';

    const goalCount = Number(retestMode ? (st.retest_total || st.goal_count || 0) : (st.goal_count || 0));
    const goalHit = Number(retestMode ? (st.retest_done || 0) : (st.goal_hit || 0));
    const goalPct = goalCount ? Math.min(100, Math.round(goalHit * 100 / goalCount)) : 0;
    $('goalLabelText').textContent = retestMode ? 'تست مجدد موفق‌های قبلی' : (st.goal_label || '—');
    $('goalCounterText').textContent = faNum(goalHit) + ' از ' + faNum(goalCount);
    $('goalBar').style.width = goalPct + '%';
    $('goalBar').classList.toggle('active', running);
    $('goalPctText').textContent = faNum(goalPct) + '٪';
    $('goalMetaText').textContent = 'تست‌شده در این اجرا: ' + faNum(st.tested_total || st.done || 0)
      + ' • دور: ' + faNum(st.rounds || 0)
      + (retestMode && st.retest_ok ? (' • سالم: ' + faNum(st.retest_ok)) : '')
      + (st.max_total ? (' • سقف: ' + faNum(st.max_total)) : '');

    const net = st.internet || {};
    const netBox = $('netBox');
    netBox.classList.remove('bad', 'warn');
    if (net.checking || phase === 'netcheck') {
      $('netStatus').textContent = 'در حال بررسی…';
      $('netDetail').textContent = 'اتصال و سرعت پایه سنجیده می‌شود';
    } else if (!net.checked) {
      $('netStatus').textContent = 'هنوز بررسی نشده';
      $('netDetail').textContent = 'هنگام شروع تست بررسی می‌شود';
    } else if (net.reachable === false) {
      netBox.classList.add('bad');
      $('netStatus').textContent = 'قطع / در دسترس نیست';
      $('netDetail').textContent = (net.error || '').slice(0, 140);
    } else if (net.sufficient === false) {
      netBox.classList.add('bad');
      $('netStatus').textContent = 'متصل — سرعت ناکافی';
      $('netDetail').textContent = (net.error || '').slice(0, 180);
    } else {
      const parts = [];
      if (net.speed_mbps !== null && net.speed_mbps !== undefined) parts.push('سرعت پایه: ' + faNum(Number(net.speed_mbps).toFixed(2)) + ' Mbps');
      if (net.latency_ms !== null && net.latency_ms !== undefined) parts.push('تأخیر: ' + faNum(Math.round(net.latency_ms)) + ' ms');
      if (net.required_mbps) parts.push('حداقل لازم: ' + faNum(Number(net.required_mbps).toFixed(2)) + ' Mbps');
      if (net.adaptive) parts.push('حالت خودکار → حداقل ' + faNum(Number(net.adaptive.min_speed_mbps || 0).toFixed(2)) +
        ' / سریع ' + faNum(Number(net.adaptive.fast_mbps || 0).toFixed(2)) + ' Mbps');
      $('netStatus').textContent = 'متصل';
      if (net.warning) { netBox.classList.add('warn'); $('netDetail').textContent = net.warning; }
      else $('netDetail').textContent = parts.join(' • ');
    }

    const order = {netcheck:0, fetching:1, binary:2, testing:3, reporting:4};
    const idx = order[phase];
    document.querySelectorAll('#steps .step').forEach((s, i) => {
      s.classList.remove('active','done');
      if (phase === 'done') s.classList.add('done');
      else if (idx !== undefined) {
        if (i < idx) s.classList.add('done');
        else if (i === idx) s.classList.add('active');
      }
    });

    if (running && state.startedAt) {
      const sec = Math.max(0, Math.round((Date.now() - state.startedAt) / 1000));
      $('elapsedText').textContent = 'زمان سپری‌شده: ' + faNum(sec) + ' ثانیه';
    } else if (!running) {
      $('elapsedText').textContent = phase === 'done' ? 'تمام شد' : '';
    }

    const gm = (st.gemini) || {};
    const box = $('geminiBox');
    const btn = $('btnGeminiLogin');
    box.classList.remove('logged','warn');
    btn.style.display = 'none';
    btn.disabled = true;
    if (gm.checking) {
      box.classList.add('warn');
      $('geminiInfo').textContent = gm.message || 'در حال آماده‌سازی مرورگر…';
    } else if (!gm.browser) {
      box.classList.add('warn');
      $('geminiInfo').textContent = 'مرورگر Chrome / Edge / Brave پیدا نشد؛ بررسی جمینای غیرفعال است و خروجی gemini خالی می‌ماند.';
    } else {
      box.classList.add('logged');
      $('geminiInfo').textContent = 'بررسی جمینای بدون نیاز به ورود انجام می‌شود: صفحهٔ چت gemini.google.com/app در مرورگر باز می‌شود؛ اگر صفحهٔ چت باز شود سالم و اگر Forbidden یا «لوکیشن در دسترس نیست» باشد ناموفق ثبت می‌شود.';
    }
  }

  function renderSummary(st){
    const s = st.summary || {};
    const tested = Number(s.tested || 0);
    $('summaryHint').textContent = tested ? ('از ' + faNum(tested) + ' کانفیگ تست‌شده') : 'هنوز تستی شروع نشده';
    const defs = [
      ['total', ICONS.results, 'تست‌شده', tested, 'کل کاندیداهای بررسی‌شده'],
      ['conn', ICONS.shield, 'متصل با اسپید', s.connected || 0, 'اتصال ۲xx + دانلود موفق'],
      ['stable', ICONS.shield, 'پایدار', s.stable || 0, 'تکرار موفق اتصال + نمونهٔ دادهٔ واقعی (حداقل ۶۴KiB و ۰٫۲Mbps)'],
      ['good', ICONS.shield, 'خوب', s.good || 0, '≥۱Mbps + نمونهٔ دوم ۲۵۶KiB + جیتر کم'],
      ['fast', ICONS.speed, 'سریع', s.fast || 0, 'بالای آستانهٔ سرعت سریع'],
      ['google', ICONS.google, 'گوگل', s.google || 0, 'دسترسی google.com'],
      ['gemini', ICONS.gem, 'جمینای', s.gemini || 0, 'باز شدن صفحهٔ چت جمینای']
    ];
    const box = $('summaryCards');
    box.innerHTML = '';
    for (const [cls, ico, title, val, sub] of defs) {
      box.appendChild(el('div', {cls:'stat ' + cls}, [
        el('div', {cls:'s-top'}, [el('span', {cls:'s-ico', html:ico}), el('span', {text:title})]),
        el('div', {cls:'s-val', text:faNum(val)}),
        el('div', {cls:'s-sub', text:sub})
      ]));
    }
  }

  function renderExports(st){
    const s = st.summary || {};
    const exportSig = JSON.stringify(s) + '|' + (st.phase || '');
    if (state._exportsSig === exportSig) return;
    state._exportsSig = exportSig;
    const defs = [
      ['success', ICONS.results, 'همهٔ کانفیگ‌های موفق تست‌شده', 'همهٔ کانفیگ‌هایی که تست اتصال آن‌ها موفق بوده (شامل ذخیره‌شده‌های تست‌های قبلی)'],
      ['connected', ICONS.shield, 'کانفیگ‌های متصل', 'اتصال ۲xx + دانلود موفق با سرعت بالای حد مجاز'],
      ['fast', ICONS.speed, 'کانفیگ‌های سریع', 'متصل با سرعت بالای آستانهٔ سریع'],
      ['google', ICONS.google, 'کانفیگ‌های گوگل', 'متصل + دسترسی سالم به google.com'],
      ['gemini', ICONS.gem, 'کانفیگ‌های جمینای', 'متصل + باز شدن صفحهٔ چت جمینای (بدون نیاز به ورود)'],
      ['stable', ICONS.shield, 'کانفیگ‌های پایدار', 'اتصال تکرارشوندهٔ موفق + انتقال واقعی حداقل ۶۴KiB با سرعت ۰٫۲Mbps؛ مناسب سرعت کم'],
      ['good', ICONS.shield, 'کانفیگ‌های خوب (تأیید دو مرحله‌ای)', '≥۱Mbps + نمونهٔ دوم ۲۵۶KiB تأییدشده + جیتر کمتر از ۵۰۰ms'],
      ['clean_ip', ICONS.shield, 'نسخه‌های IP تمیز', 'کانفیگ‌های متصل با IP جایگزین Cloudflare (همان SNI/Host)']
    ];
    const box = $('exportCards');
    box.innerHTML = '';
    for (const [key, ico, title, desc] of defs) {
      const count = key === 'success' ? Number(s.success !== undefined ? s.success : (s.ok || 0)) : Number(s[key] || 0);
      const disabled = count === 0;
      const btnCopy = el('button', {cls:'small', title:'کپی همهٔ لینک‌های این دسته'}, [el('span', {cls:'btn-ico', html:ICONS.copy}), el('span', {text:'کپی'})]);
      const btnPlain = el('button', {cls:'small primary', title:'نمایش لیست متنی کانفیگ‌ها در پنجرهٔ پاپ‌آپ'}, [el('span', {cls:'btn-ico', html:ICONS.link}), el('span', {text:'متن'})]);
      const btnSub = el('button', {cls:'small', title:'دانلود سابسکریپشن base64'}, [el('span', {cls:'btn-ico', html:ICONS.download}), el('span', {text:'-sub.txt'})]);
      btnCopy.disabled = disabled; btnPlain.disabled = disabled; btnSub.disabled = disabled;
      btnCopy.addEventListener('click', () => copyAllConfigs(key, btnCopy));
      btnPlain.addEventListener('click', () => openTextModal(key, {title: title, subtitle: desc, zipUrl: key === 'success' ? '/api/export-previous-all' : ''}));
      btnSub.addEventListener('click', () => { window.location.href = '/api/export?category=' + key + '&format=base64'; });
      box.appendChild(el('div', {cls:'export-card ' + key}, [
        el('div', {cls:'e-head'}, [
          el('div', {cls:'e-ico', html:ico}),
          el('div', {cls:'e-title', text:title}),
          el('div', {cls:'e-count', text:faNum(count)})
        ]),
        el('div', {cls:'e-desc', text:desc}),
        el('div', {cls:'e-actions'}, [btnCopy, btnPlain, btnSub])
      ]));
    }
    $('btnZip').disabled = !(st.phase === 'done' && s.connected !== undefined);
    $('btnCopyAll').disabled = !(Number(s.connected || 0) > 0);
  }

  function setupResultsTools(){
    const defs = [
      ['all','همه'], ['connected','متصل'], ['stable','پایدار'], ['good','خوب'], ['fast','سریع'], ['google','گوگل'], ['gemini','جمینای'], ['failed','ناموفق']
    ];
    const box = $('filterChips');
    box.innerHTML = '';
    for (const [key, label] of defs) {
      const b = el('button', {cls:'filter-chip' + (key === 'all' ? ' active' : ''), 'data-filter':key}, [el('span', {text:label}), el('b', {id:'count-' + key, text:'۰'})]);
      b.addEventListener('click', () => {
        state.filter = key;
        document.querySelectorAll('#filterChips .filter-chip').forEach(x => x.classList.toggle('active', x.dataset.filter === key));
        renderResults(state.data || {});
      });
      box.appendChild(b);
    }
    $('searchInput').addEventListener('input', () => { state.search = $('searchInput').value.trim().toLowerCase(); renderResults(state.data || {}); });
    $('sortSelect').addEventListener('change', () => { state.sort = $('sortSelect').value; renderResults(state.data || {}); });
  }

  function filteredResults(st){
    let results = Array.isArray(st.results) ? st.results.slice() : [];
    const counts = {all: results.length, connected:0, stable:0, good:0, fast:0, google:0, gemini:0, failed:0};
    for (const r of results) {
      if (r.connected) counts.connected++;
      if (r.stable) counts.stable++;
      if (r.good) counts.good++;
      if (r.fast) counts.fast++;
      if (r.google_ok) counts.google++;
      if (r.gemini_ok) counts.gemini++;
      if (!r.ok) counts.failed++;
    }
    const prev = state._counts || {};
    for (const k of Object.keys(counts)) {
      if (prev[k] !== counts[k]) {
        const node = $('count-' + k);
        if (node) node.textContent = faNum(counts[k]);
      }
    }
    state._counts = counts;
    if (state.filter === 'connected') results = results.filter(r => r.connected);
    else if (state.filter === 'stable') results = results.filter(r => r.stable);
    else if (state.filter === 'good') results = results.filter(r => r.good);
    else if (state.filter === 'fast') results = results.filter(r => r.fast);
    else if (state.filter === 'google') results = results.filter(r => r.google_ok);
    else if (state.filter === 'gemini') results = results.filter(r => r.gemini_ok);
    else if (state.filter === 'failed') results = results.filter(r => !r.ok);
    if (state.search) {
      results = results.filter(r => ((r.tag || '') + ' ' + (r.server || '') + ' ' + (r.scheme || '')).toLowerCase().includes(state.search));
    }
    if (state.sort === 'speed') results.sort((a,b) => (Number(b.speed_mbps || -1)) - (Number(a.speed_mbps || -1)));
    else if (state.sort === 'ping') results.sort((a,b) => (Number(a.latency_ms || 1e12)) - (Number(b.latency_ms || 1e12)));
    else if (state.sort === 'tag') results.sort((a,b) => String(a.tag || '').localeCompare(String(b.tag || '')));
    return {results, counts};
  }

  function renderResults(st){
    const all = Array.isArray(st.results) ? st.results : [];
    const resultSig = state.filter + '|' + state.search + '|' + state.sort + '|' + JSON.stringify(all);
    if (state._resultsSig === resultSig) return;
    state._resultsSig = resultSig;
    const {results} = filteredResults(st);
    $('resultCount').textContent = faNum(all.length);
    const maxSpeed = Math.max(1, ...all.map(r => Number(r.speed_mbps || 0)));
    const table = $('resultsTable');
    table.innerHTML = '';
    const cols = ['وضعیت','عملیات','تگ','پروتکل','سرور','تاخیر','دانلود اسپید','SNI / Cloudflare','جمینای','گوگل','کشور','خطا'];
    table.appendChild(el('thead', {}, [el('tr', {}, cols.map(t => el('th', {text:t})))]));
    const body = el('tbody');
    if (!results.length) {
      const empty = el('div', {cls:'empty'}, [
        el('div', {cls:'e-ico', html:ICONS.inbox}),
        el('div', {cls:'e-title', text: all.length ? 'نتیجه‌ای با این فیلتر پیدا نشد' : 'هنوز نتیجه‌ای نیست'}),
        el('div', {cls:'e-desc', text: all.length ? 'فیلتر یا جستجو را تغییر دهید.' : 'پس از شروع تست، نتایج به‌صورت زنده اینجا نمایش داده می‌شوند.'})
      ]);
      body.appendChild(el('tr', {}, [el('td', {colspan:'12', style:'border:none;padding:0'}, [empty])]));
    }
    for (const r of results) {
      let stBadge;
      if (r.connected) stBadge = badge('متصل با اسپید', 'ok', true);
      else if (r.ok) stBadge = badge('اسپید ناکافی', 'warn', true);
      else stBadge = badge('ناموفق', 'bad', true);
      if (r.good) stBadge = badge('خوب (دو مرحله‌ای)', 'ok', true);
      else if (r.stable) stBadge = badge('پایدار', 'ok', true);
      const speedVal = (r.speed_mbps !== null && r.speed_mbps !== undefined) ? Number(r.speed_mbps) : null;
      const speedCell = el('td', {}, [el('div', {cls:'speed-cell'}, [
        el('span', {cls:'speed-val', text: speedVal !== null ? (speedVal.toFixed(2) + ' Mbps') : '—'}),
        speedVal !== null ? el('span', {cls:'spark'}, [el('i', {style:'width:' + Math.min(100, Math.max(4, Math.round(speedVal / maxSpeed * 100))) + '%'})]) : null
      ])]);
      const err = r.error || r.speed_error || '';
      let sniCell;
      if (r.sni_blocked) sniCell = badge('SNI مسدود', 'bad', false);
      else if (r.sni_ok === true) sniCell = badge('SNI سالم', 'ok', false);
      else if (r.sni_status === 'edge_unreachable') sniCell = badge('لبهٔ CF نیست', 'warn', false);
      else sniCell = el('span', {cls:'dim', text:'—'});
      const isVariant = r.cf_variant || /-cf-/.test(r.tag || '');
      const btnCopy = el('button', {type:'button', cls:'row-btn', title:'کپی این کانفیگ'}, [el('span', {cls:'btn-ico', html:ICONS.copy}), el('span', {text:'کپی'})]);
      const btnQr = el('button', {type:'button', cls:'row-btn', title:'نمایش QR برای اتصال موبایل / v2rayN'}, [el('span', {cls:'btn-ico', html:ICONS.qr}), el('span', {text:'QR'})]);
      if (!r.tag) { btnCopy.disabled = true; btnQr.disabled = true; }
      btnCopy.addEventListener('click', (ev) => { ev.stopPropagation(); copySingleConfig(r.tag, btnCopy); });
      btnQr.addEventListener('click', (ev) => { ev.stopPropagation(); openQrModal(r.tag); });
      const row = el('tr', {}, [
        el('td', {}, [stBadge, r.fast ? badge('FAST', 'warn', false) : null,
          isVariant ? badge('IP تمیز', 'info', false) : null]),
        el('td', {}, [el('div', {cls:'row-actions'}, [btnCopy, btnQr])]),
        el('td', {}, [el('span', {cls:'mono', text:esc(r.tag || '')})]),
        el('td', {}, [badge(esc(r.scheme || '?'), 'info', false)]),
        el('td', {}, [el('span', {cls:'mono', text:esc((r.server || '') + (r.port ? ':' + r.port : ''))})]),
        el('td', {text: fmtMs(r.latency_ms)}),
        speedCell,
        el('td', {}, [sniCell]),
        el('td', {}, [yesNo(r.gemini_ok)]),
        el('td', {}, [yesNo(r.google_ok)]),
        el('td', {}, [r.country ? badge(esc(r.country), 'violet', false) : el('span', {cls:'dim', text:'—'})]),
        el('td', {cls:'wrap'}, [el('span', {cls:'dim', title:err, text:esc((r.sni_blocked ? (r.sni_error || err) : err).slice(0, 110)) || '—'})])
      ]);
      body.appendChild(row);
    }
    table.appendChild(body);
  }

  function fmtBytes(n){
    n = Number(n || 0);
    if (n < 1024) return faNum(Math.round(n)) + ' بایت';
    if (n < 1024 * 1024) return faNum(Math.round(n / 1024)) + ' کیلوبایت';
    return faNum((n / (1024 * 1024)).toFixed(1)) + ' مگابایت';
  }

  function renderUpdate(st){
    const up = st.update || {};
    const status = up.status || 'idle';
    const cur = up.current_version || (st.runtime && st.runtime.version) || '';
    const latest = up.latest_version || '';
    const checkBtn = $('btnCheckUpdate');
    const checking = status === 'checking';
    if (checkBtn) {
      checkBtn.disabled = checking;
      $('checkUpdateText').textContent = checking ? 'در حال بررسی…' : 'بررسی آپدیت';
    }
    if (state.pendingCheck && status !== 'checking') {
      state.pendingCheck = false;
      if (status === 'available') toast('نسخهٔ جدید ' + (latest ? 'v' + latest : '') + ' موجود است.', 'ok');
      else if (status === 'up_to_date') toast('برنامه به‌روز است (v' + cur + ').', 'ok');
      else toast('بررسی به‌روزرسانی ناموفق بود: ' + (up.check_error || 'خطای نامشخص'), 'bad');
    }
    const banner = $('updateBanner');
    let show = false;
    if (status === 'available') {
      if (state.updateDismissedVersion !== latest) show = true;
    } else if (['downloading', 'verifying', 'installing', 'error'].includes(status)) {
      show = true;
    }
    if (!show) { banner.classList.add('hidden'); return; }
    banner.classList.remove('hidden');
    banner.classList.toggle('error', status === 'error');
    banner.classList.toggle('installing', status === 'installing');
    const actions = $('updateActions');
    const progWrap = $('updateProgressWrap');
    const bar = $('updateBar');
    if (status !== 'installing') bar.classList.remove('indeterminate');
    if (status === 'available') {
      $('updateTitle').textContent = 'نسخهٔ جدید ' + (latest ? 'v' + latest : '') + ' موجود است';
      $('updateVersions').textContent = 'نسخهٔ فعلی: v' + cur;
      $('updateText').textContent = up.notes ? up.notes : 'برای دریافت نسخهٔ جدید و راه‌اندازی مجدد، دکمهٔ به‌روزرسانی را بزنید.';
      actions.classList.remove('hidden');
      progWrap.classList.add('hidden');
      $('btnUpdateInstall').disabled = false;
      $('btnUpdateInstall').innerHTML = ICONS.update + ' به‌روزرسانی و راه‌اندازی مجدد';
    } else if (status === 'downloading' || status === 'verifying') {
      const pct = Math.max(0, Math.min(100, Number(up.progress || 0)));
      $('updateTitle').textContent = status === 'verifying' ? 'در حال بررسی فایل به‌روزرسانی…' : 'در حال دانلود به‌روزرسانی ' + (latest ? 'v' + latest : '') + '…';
      $('updateVersions').textContent = '';
      $('updateText').textContent = 'لطفاً صبر کنید؛ پس از دانلود، برنامه به‌صورت خودکار به‌روزرسانی می‌شود و همین صفحه دوباره وصل خواهد شد.';
      actions.classList.add('hidden');
      progWrap.classList.remove('hidden');
      bar.style.width = pct + '%';
      $('updateProgressPct').textContent = faNum(pct) + '٪';
      $('updateProgressText').textContent = status === 'downloading'
        ? (fmtBytes(up.downloaded || 0) + ' از ' + fmtBytes(up.size || 0))
        : 'کنترل صحت فایل…';
    } else if (status === 'installing') {
      $('updateTitle').textContent = 'در حال نصب و راه‌اندازی مجدد…';
      $('updateVersions').textContent = '';
      $('updateText').textContent = 'برنامه در حال جایگزینی فایل اجرایی است و دوباره روی همان نشانی و پورت فعلی راه‌اندازی می‌شود؛ همین صفحه به‌صورت خودکار دوباره وصل می‌شود.';
      actions.classList.add('hidden');
      progWrap.classList.remove('hidden');
      bar.classList.add('indeterminate');
      $('updateProgressText').textContent = 'در حال نصب…';
      $('updateProgressPct').textContent = '';
    } else if (status === 'error') {
      $('updateTitle').textContent = 'به‌روزرسانی ناموفق بود';
      $('updateVersions').textContent = '';
      $('updateText').textContent = up.error || 'خطای ناشناخته در به‌روزرسانی';
      actions.classList.remove('hidden');
      progWrap.classList.add('hidden');
      $('btnUpdateInstall').disabled = false;
      $('btnUpdateInstall').innerHTML = ICONS.update + ' تلاش مجدد برای به‌روزرسانی';
    }
  }

  function renderPrevious(st){
    st = st || {};
    const running = !!st.running;
    const items = Array.isArray(state.previous) ? state.previous : [];
    const sig = JSON.stringify(items) + '|' + JSON.stringify(state.previousSummary || {}) + '|'
      + (state.previousLoading ? '1' : '0') + '|' + (state.previousLoaded ? '1' : '0') + '|'
      + (state.previousError || '') + '|' + (running ? '1' : '0') + '|'
      + $('client').value + '|' + $('network').value;
    if (state._prevSig === sig) return;
    state._prevSig = sig;
    $('prevCount').textContent = faNum(items.length);
    const netSel = $('network');
    const netLabel = netSel && netSel.options[netSel.selectedIndex] ? netSel.options[netSel.selectedIndex].textContent : '';
    if (state.previousLoading) $('prevHint').textContent = 'در حال بارگذاری از سرور…';
    else if (state.previousError) $('prevHint').textContent = 'خطا: ' + state.previousError;
    else if (!state.previousLoaded) $('prevHint').textContent = 'در حال آماده‌سازی…';
    else if (!items.length) $('prevHint').textContent = 'هنوز کانفیگ موفقی در این پروفایل ذخیره نشده است.';
    else $('prevHint').textContent = 'ذخیره‌شده برای ' + ($('client').value.trim() || 'local') + ' • ' + (netLabel || '—');
    $('btnRetestPrev').disabled = running || !items.length;
    $('btnLoadPrev').disabled = state.previousLoading;
    const prevExportDisabled = !items.length || state.previousLoading || !state.previousLoaded;
    for (const id of ['btnPrevText','btnPrevCopyAll','btnPrevPlain','btnPrevSub','btnPrevZip']) {
      const elBtn = $(id); if (elBtn) elBtn.disabled = prevExportDisabled;
    }
    const table = $('prevTable');
    table.innerHTML = '';
    const cols = ['وضعیت','عملیات','تگ','پروتکل','سرور','دانلود اسپید','جمینای','گوگل','کشور'];
    table.appendChild(el('thead', {}, [el('tr', {}, cols.map(t => el('th', {text:t})))]));
    const body = el('tbody');
    if (!items.length) {
      const empty = el('div', {cls:'empty'}, [
        el('div', {cls:'e-ico', html:ICONS.inbox}),
        el('div', {cls:'e-title', text: state.previousLoading ? 'در حال بارگذاری…' : 'لیست موفق‌های قبلی خالی است'}),
        el('div', {cls:'e-desc', text:'پس از تست موفق، کانفیگ‌های سالم اینجا ذخیره می‌شوند و پس از رفرش یا اجرای مجدد هم باقی می‌مانند.'})
      ]);
      body.appendChild(el('tr', {}, [el('td', {colspan:'9', style:'border:none;padding:0'}, [empty])]));
    }
    for (const r of items) {
      let stBadge;
      if (r.connected) stBadge = badge('متصل با اسپید', 'ok', true);
      else if (r.ok) stBadge = badge('اسپید ناکافی', 'warn', true);
      else stBadge = badge('ناموفق', 'bad', true);
      const speedVal = (r.speed_mbps !== null && r.speed_mbps !== undefined) ? Number(r.speed_mbps) : null;
      const isVariant = r.cf_variant || /-cf-/.test(r.tag || '');
      const btnCopy = el('button', {type:'button', cls:'row-btn', title:'کپی این کانفیگ'}, [el('span', {cls:'btn-ico', html:ICONS.copy}), el('span', {text:'کپی'})]);
      const btnQr = el('button', {type:'button', cls:'row-btn', title:'نمایش QR برای اتصال موبایل / v2rayN'}, [el('span', {cls:'btn-ico', html:ICONS.qr}), el('span', {text:'QR'})]);
      if (!r.tag) { btnCopy.disabled = true; btnQr.disabled = true; }
      btnCopy.addEventListener('click', (ev) => { ev.stopPropagation(); copySingleConfig(r.tag, btnCopy); });
      btnQr.addEventListener('click', (ev) => { ev.stopPropagation(); openQrModal(r.tag); });
      body.appendChild(el('tr', {}, [
        el('td', {}, [stBadge, r.fast ? badge('FAST', 'warn', false) : null,
          isVariant ? badge('IP تمیز', 'info', false) : null]),
        el('td', {}, [el('div', {cls:'row-actions'}, [btnCopy, btnQr])]),
        el('td', {}, [el('span', {cls:'mono', text:esc(r.tag || '')})]),
        el('td', {}, [badge(esc(r.scheme || '?'), 'info', false)]),
        el('td', {}, [el('span', {cls:'mono', text:esc((r.server || '') + (r.port ? ':' + r.port : ''))})]),
        el('td', {text: speedVal !== null ? (speedVal.toFixed(2) + ' Mbps') : '—'}),
        el('td', {}, [yesNo(r.gemini_ok)]),
        el('td', {}, [yesNo(r.google_ok)]),
        el('td', {}, [r.country ? badge(esc(r.country), 'violet', false) : el('span', {cls:'dim', text:'—'})])
      ]));
    }
    table.appendChild(body);
  }

  function fmtResMB(v){ if (v === null || v === undefined) return '—'; return faNum(Number(v).toFixed(1)) + ' MB'; }
  function fmtResPct(v){ if (v === null || v === undefined) return '—'; return faNum(Number(v).toFixed(1)) + '٪'; }

  function renderResources(d){
    d = d || {};
    const proc = d.process || {};
    const sys = d.system || {};
    const est = d.estimate || {};
    const avail = !!d.available;
    const liveBadge = $('resLiveBadge');
    if (liveBadge) {
      liveBadge.textContent = avail ? 'RAM / CPU' : 'در انتظار نمونه';
      liveBadge.className = 'badge ' + (avail ? 'info' : 'warn');
    }
    if (avail) {
      const rss = Number(proc.rss_mb || 0);
      const cpu = Number(proc.cpu_percent || 0);
      $('resRamText').textContent = fmtResMB(rss);
      $('resRamBar').style.width = Math.min(100, Math.max(1, rss / 512 * 100)) + '%';
      $('resRamSub').textContent = ((proc.rss_percent !== null && proc.rss_percent !== undefined)
        ? (faNum(Number(proc.rss_percent).toFixed(2)) + '٪ از رم کل سیستم • ') : '') + 'پیک ' + fmtResMB(proc.peak_rss_mb);
      $('resCpuText').textContent = fmtResPct(cpu);
      $('resCpuBar').style.width = Math.min(100, Math.max(0, cpu)) + '%';
      $('resCpuSub').textContent = 'از ' + faNum(sys.logical_cpus || 1) + ' هستهٔ منطقی • پیک ' + fmtResPct(proc.peak_cpu_percent) + ' • فرزند: ' + faNum(proc.children || 0);
      $('resSysCpuText').textContent = fmtResPct(sys.cpu_total_percent);
      $('resSysCpuBar').style.width = Math.min(100, Math.max(0, Number(sys.cpu_total_percent || 0))) + '%';
      $('resSysCpuSub').textContent = sys.logical_cpus ? (faNum(sys.logical_cpus) + ' هستهٔ منطقی') : '—';
      $('resSysRamText').textContent = fmtResPct(sys.memory_used_percent);
      $('resSysRamBar').style.width = Math.min(100, Math.max(0, Number(sys.memory_used_percent || 0))) + '%';
      $('resSysRamSub').textContent = (sys.memory_used_mb !== null && sys.memory_used_mb !== undefined &&
        sys.memory_total_mb !== null && sys.memory_total_mb !== undefined)
        ? (faNum(Math.round(Number(sys.memory_used_mb))) + ' MB از ' + faNum(Math.round(Number(sys.memory_total_mb))) + ' MB') : '—';
      $('resUpdated').textContent = 'لحظه‌ای • PID ' + faNum(d.pid || 0) + ' • نمونه ' + faNum(d.samples || 0);
    } else {
      for (const id of ['resRamText','resCpuText','resSysCpuText','resSysRamText']) $(id).textContent = '—';
      for (const id of ['resRamBar','resCpuBar','resSysCpuBar','resSysRamBar']) $(id).style.width = '0%';
      $('resRamSub').textContent = 'در دسترس نیست'; $('resCpuSub').textContent = 'در دسترس نیست';
      $('resSysCpuSub').textContent = '—'; $('resSysRamSub').textContent = '—';
      $('resUpdated').textContent = d.reason || 'در حال جمع‌آوری نمونه…';
    }
    const parts = Array.isArray(d.breakdown) ? d.breakdown : [];
    const partsSig = parts.map(p => [p.key, p.count, p.rss_mb, p.cpu_percent].join(':')).join('|');
    if (state._resPartsSig !== partsSig) {
      state._resPartsSig = partsSig;
      const box = $('resBreakdown');
      box.innerHTML = '';
      for (const part of parts) {
        const off = !part.count;
        const vals = off ? 'غیرفعال' : (fmtResMB(part.rss_mb) + ' • ' + fmtResPct(part.cpu_percent));
        box.appendChild(el('div', {cls:'res-part' + (off ? ' off' : '')}, [
          el('span', {}, [el('b', {text: part.label || part.key}), el('span', {text: ' ×' + faNum(part.count || 0)})]),
          el('span', {cls:'rp-vals'}, [el('span', {text: vals})])
        ]));
      }
    }
    const level = est.level || 'low';
    const estBox = $('resEstimateBox');
    const estDetails = $('resDetails');
    estBox.classList.remove('warn', 'bad');
    if (estDetails) estDetails.classList.remove('warn', 'bad');
    if (level === 'medium') {
      estBox.classList.add('warn');
      if (estDetails) estDetails.classList.add('warn');
    } else if (level === 'high') {
      estBox.classList.add('bad');
      if (estDetails) estDetails.classList.add('bad');
    }
    const eb = $('resEstimateBadge');
    eb.textContent = est.label || '—';
    eb.className = 'badge ' + (level === 'low' ? 'ok' : (level === 'medium' ? 'warn' : 'bad'));
    $('resEstimateText').textContent = ((est.summary || '—') + (est.cpu_hint ? (' ' + est.cpu_hint) : '')).trim();
    const reasons = Array.isArray(est.reasons) ? est.reasons : [];
    const reasonSig = reasons.join('|');
    if (state._resReasonSig !== reasonSig) {
      state._resReasonSig = reasonSig;
      const reasonsBox = $('resEstimateReasons');
      reasonsBox.innerHTML = '';
      for (const r of reasons) reasonsBox.appendChild(el('li', {text: r}));
    }
    const guide = Array.isArray(d.guide) ? d.guide : [];
    const guideSig = guide.map(g => g.key || g.title).join('|');
    if (state._resGuideSig !== guideSig) {
      state._resGuideSig = guideSig;
      const gbox = $('resGuide');
      gbox.innerHTML = '';
      for (const g of guide) {
        gbox.appendChild(el('div', {cls:'res-tip'}, [
          el('b', {text: g.title || ''}), el('span', {text: g.text || ''})
        ]));
      }
    }
  }

  let _resBusy = false;
  async function pollResources(){
    if (_resBusy) return;
    _resBusy = true;
    try {
      const val = (id, fallback) => { const n = $(id); return (n && n.value !== undefined && n.value !== '') ? n.value : fallback; };
      const qs = new URLSearchParams({
        mode: state.mode || 'vpn',
        limit: val('limit', '50'), concurrency: val('concurrency', '3'),
        timeout: val('timeout', '6'), goal: val('goal', 'connected'),
        goal_count: val('goal_count', '10'), max_total: val('max_total', '500'),
        speed_bytes: val('speed_bytes', '1000000'), speed_timeout: val('speed_timeout', '12'),
        offset: val('offset', '0'),
        pxLimit: val('pxLimit', '100'), pxConcurrency: val('pxConcurrency', '8'),
        pxTimeout: val('pxTimeout', '2.5')
      });
      const res = await fetch('/api/resources?' + qs.toString(), {cache:'no-store'});
      if (!res.ok) return;
      const data = await res.json();
      if (data && data.ok) renderResources(data);
    } catch (e) { /* local server down */ }
    finally { _resBusy = false; }
  }

  function render(){
    const st = state.data || {};
    updateRuntime(st.runtime || {});
    renderUpdate(st);
    renderRun(st);
    renderSummary(st);
    renderPrevious(st);
    renderExports(st);
    renderResults(st);
  }

  async function loadPrevious(manual){
    if (state.previousLoading) return;
    state.previousLoading = true;
    state._prevSig = '';
    renderPrevious(state.data || {});
    try {
      const server = $('server').value.trim();
      let token = $('token').value.trim();
      const password = $('password').value;
      const client = $('client').value.trim();
      const network = $('network').value;
      if (!/^https?:\/\//i.test(server) || !client || !network) {
        state.previous = []; state.previousSummary = {}; state.previousLoaded = true;
        state.previousError = '';
        return;
      }
      if (!token && !password) {
        await autoFetchToken(false);
        token = $('token').value.trim();
      }
      if (!token && !password) {
        state.previous = []; state.previousSummary = {}; state.previousLoaded = true;
        state.previousError = '';
        return;
      }
      const qs = new URLSearchParams({server: server, token: token, client: client, network: network});
      const res = await fetch('/api/previous?' + qs.toString(), {cache:'no-store'});
      let data = {};
      try { data = await res.json(); } catch (e) { /* non-json */ }
      if (!res.ok || !data.ok) throw new Error((data && data.error) || ('HTTP ' + res.status));
      state.previous = Array.isArray(data.results) ? data.results : [];
      state.previousSummary = data.summary || {};
      state.previousLoaded = true;
      state.previousError = '';
      if (manual) toast('لیست موفق‌های قبلی بارگذاری شد (' + faNum(state.previous.length) + ' کانفیگ).', 'ok');
    } catch (e) {
      state.previousLoaded = true;
      state.previousError = (e && e.message) || 'خطا در بارگذاری';
      if (manual) toast('بارگذاری موفق‌های قبلی ناموفق بود: ' + state.previousError, 'bad');
    } finally {
      state.previousLoading = false;
      state._prevSig = '';
      renderPrevious(state.data || {});
    }
  }

  async function poll(){
    try {
      const res = await fetch('/api/state', {cache:'no-store'});
      if (res.ok) {
        const st = await res.json();
        const wasRunning = !!(state.data && state.data.running);
        if (st.running && !wasRunning) state.startedAt = Date.now();
        state.data = st;
        render();
        if (wasRunning && !st.running) loadPrevious(false);
        if (state.mode === 'proxy') pollProxyState();
      }
    } catch (e) { /* local server down */ }
  }

  function markInvalid(el, on){ if (el) el.classList.toggle('invalid', !!on); }

  let autoTokenServer = '';

  async function autoFetchToken(force){
    const server = $('server').value.trim();
    const tokenEl = $('token');
    const hint = $('tokenHint');
    if (!hint) return false;
    if (!/^https?:\/\//i.test(server)) { hint.textContent = ''; return false; }
    if (!force && tokenEl.value.trim() && autoTokenServer !== server) return true;
    hint.textContent = 'در حال دریافت خودکار کد دسترسی تست از سرور…';
    try {
      const res = await fetch('/api/panel-config?server=' + encodeURIComponent(server), {cache:'no-store'});
      const data = await res.json();
      if (res.ok && data.ok && data.probe_token) {
        tokenEl.value = data.probe_token;
        autoTokenServer = server;
        markInvalid(tokenEl, false);
        hint.textContent = '✅ کد دسترسی تست به‌صورت خودکار از سرور دریافت شد؛ نیازی به وارد کردن دستی نیست.';
        return true;
      }
      hint.textContent = 'دریافت خودکار کد دسترسی ممکن نشد' + (data && data.error ? ' (' + data.error + ')' : '') + '؛ در صورت نیاز آن را دستی وارد کنید.';
    } catch (e) {
      hint.textContent = 'دریافت خودکار کد دسترسی ممکن نشد؛ در صورت نیاز آن را دستی وارد کنید.';
    }
    return false;
  }

  let qrState = {tag:'', raw:''};

  async function copyText(text){
    const value = String(text === null || text === undefined ? '' : text);
    if (!value) return false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(value);
        return true;
      }
    } catch (e) { /* fall through to execCommand */ }
    try {
      const ta = document.createElement('textarea');
      ta.value = value;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-1000px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch (e) { return false; }
  }

  async function fetchConfigRaw(tag){
    const res = await fetch('/api/link?tag=' + encodeURIComponent(tag), {cache:'no-store'});
    let data = {};
    try { data = await res.json(); } catch (e) { /* non-json */ }
    if (!res.ok || !data.ok || !data.raw) {
      throw new Error((data && data.error) || ('خطا در دریافت کانفیگ (' + res.status + ')'));
    }
    return data;
  }

  async function copySingleConfig(tag, btn){
    if (!tag) return;
    const old = btn ? btn.innerHTML : '';
    try {
      if (btn) btn.disabled = true;
      const data = await fetchConfigRaw(tag);
      const ok = await copyText(data.raw + '\n');
      if (!ok) {
        openQrModal(tag);
        toast('کپی مستقیم ممکن نشد؛ کانفیگ را از پنجرهٔ باز شده کپی کنید.', 'warn');
        return;
      }
      toast('✅ کانفیگ «' + tag + '» کپی شد.', 'ok');
      if (btn) {
        btn.innerHTML = ICONS.check + ' کپی شد';
        setTimeout(() => { if (btn.isConnected) btn.innerHTML = old; }, 1400);
      }
    } catch (e) {
      toast((e && e.message) || 'خطا در کپی کانفیگ', 'bad');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function copyAllConfigs(category, btn){
    const cat = category || 'connected';
    const wasDisabled = !!(btn && btn.disabled);
    try {
      if (btn) btn.disabled = true;
      const res = await fetch('/api/export?category=' + encodeURIComponent(cat) + '&format=plain', {cache:'no-store'});
      if (!res.ok) {
        let msg = 'خطا در دریافت کانفیگ‌ها (' + res.status + ')';
        try { const j = await res.json(); if (j && j.error) msg = j.error; } catch (e) {}
        toast(msg, 'bad');
        return;
      }
      const text = (await res.text()).trim();
      if (!text) { toast('کانفیگی برای کپی در این دسته پیدا نشد.', 'warn'); return; }
      const ok = await copyText(text + '\n');
      if (!ok) { toast('کپی در کلیپ‌بورد ممکن نشد؛ دسترسی Clipboard مرورگر را بررسی کنید.', 'bad'); return; }
      const count = text.split(/\r?\n/).filter(x => x.trim()).length;
      toast('✅ ' + faNum(count) + ' کانفیگ کپی شد.', 'ok');
    } catch (e) {
      toast('خطا در کپی کانفیگ‌ها: ' + ((e && e.message) || e), 'bad');
    } finally {
      if (btn) btn.disabled = wasDisabled;
    }
  }

  let textState = {items:[], rawLines:'', category:'connected', region:'', title:'', zipUrl:''};

  function closeTextModal(){
    $('textOverlay').classList.add('hidden');
    textState = {items:[], rawLines:'', category:'connected', region:'', title:'', zipUrl:''};
    $('textList').innerHTML = '';
  }

  function renderTextList(data, opts){
    const items = Array.isArray(data.items) ? data.items : [];
    textState.items = items;
    textState.rawLines = items.map(function(it){ return String(it.raw || '').trim(); }).filter(Boolean).join('\n');
    const list = $('textList');
    list.innerHTML = '';
    const count = items.length;
    const subParts = [];
    if (opts.subtitle) subParts.push(opts.subtitle);
    subParts.push(faNum(count) + ' کانفیگ');
    subParts.push('مرتب‌شده بر اساس سرعت');
    $('textSubtitle').textContent = subParts.join(' • ');
    if (!count) {
      list.appendChild(el('div', {cls:'text-empty', text:'هیچ کانفیگی در این بخش پیدا نشد.'}));
      $('btnTextCopyAll').disabled = true;
      $('btnTextDownloadPlain').disabled = true;
      $('btnTextDownloadSub').disabled = true;
      $('btnTextZip').classList.add('hidden');
      return;
    }
    items.forEach(function(it, idx){
      const speedVal = (it.speed_mbps !== null && it.speed_mbps !== undefined) ? Number(it.speed_mbps) : null;
      const meta = [
        badge(String(it.scheme || '?'), 'info', false),
        el('span', {cls:'mono', text:(it.server || '') + (it.port ? ':' + it.port : '')}),
        speedVal !== null ? badge(speedVal.toFixed(2) + ' Mbps', 'ok', false) : null,
        it.latency_ms !== null && it.latency_ms !== undefined ? el('span', {cls:'dim', text:faNum(Math.round(it.latency_ms)) + ' ms'}) : null,
        it.country ? badge(String(it.country), 'violet', false) : null,
        it.fast ? badge('FAST', 'warn', false) : null,
        it.connected ? badge('متصل', 'ok', false) : badge('اسپید ناکافی', 'warn', false)
      ].filter(Boolean);
      const copyBtn = el('button', {type:'button', cls:'row-btn ti-copy', title:'کپی این کانفیگ'}, [el('span', {cls:'btn-ico', html:ICONS.copy}), el('span', {text:'کپی'})]);
      copyBtn.addEventListener('click', async function(){
        const ok = await copyText(String(it.raw || '') + '\n');
        if (ok) toast('✅ کانفیگ «' + (it.tag || '') + '» کپی شد.', 'ok');
        else toast('کپی ممکن نشد؛ متن را دستی انتخاب کنید.', 'bad');
      });
      list.appendChild(el('div', {cls:'text-item'}, [
        el('div', {cls:'ti-index', text:faNum(idx + 1)}),
        el('div', {cls:'ti-body'}, [
          el('div', {cls:'ti-meta'}, meta),
          el('div', {cls:'ti-raw mono', dir:'ltr', text:String(it.raw || '')})
        ]),
        copyBtn
      ]));
    });
    $('btnTextCopyAll').disabled = false;
    $('btnTextDownloadPlain').disabled = false;
    $('btnTextDownloadSub').disabled = false;
    $('btnTextZip').classList.toggle('hidden', !opts.zipUrl);
  }

  async function openTextModal(category, opts){
    opts = opts || {};
    textState = {items:[], rawLines:'', category:category || 'connected', region:opts.region || '', title:opts.title || 'لیست کانفیگ‌ها', zipUrl:opts.zipUrl || ''};
    $('textTitle').textContent = textState.title;
    $('textSubtitle').textContent = '';
    $('textList').innerHTML = '';
    $('textError').classList.add('hidden');
    $('textLoading').classList.remove('hidden');
    $('btnTextCopyAll').disabled = true;
    $('btnTextDownloadPlain').disabled = true;
    $('btnTextDownloadSub').disabled = true;
    $('btnTextZip').classList.add('hidden');
    $('textOverlay').classList.remove('hidden');
    const regionQ = textState.region ? ('&region=' + encodeURIComponent(textState.region)) : '';
    try {
      const res = await fetch('/api/export-items?category=' + encodeURIComponent(textState.category) + regionQ, {cache:'no-store'});
      let data = {};
      try { data = await res.json(); } catch (e) { /* non-json */ }
      if (!res.ok || !data.ok) throw new Error((data && data.error) || ('HTTP ' + res.status));
      $('textLoading').classList.add('hidden');
      renderTextList(data, opts);
    } catch (e) {
      $('textLoading').classList.add('hidden');
      $('textError').classList.remove('hidden');
      $('textError').textContent = (e && e.message) || 'دریافت لیست کانفیگ‌ها ناموفق بود';
    }
  }

  function openQrModal(tag){
    if (!tag) return;
    qrState = {tag: tag, raw: ''};
    $('qrTag').textContent = tag;
    $('qrRaw').textContent = '';
    $('qrError').classList.add('hidden');
    $('qrError').textContent = '';
    $('qrBox').classList.add('hidden');
    $('qrLoading').classList.remove('hidden');
    $('qrImg').removeAttribute('src');
    $('btnQrCopy').disabled = true;
    $('btnQrDownload').disabled = true;
    $('qrOverlay').classList.remove('hidden');
    fetchConfigRaw(tag).then(data => {
      if (qrState.tag !== tag) return;
      qrState.raw = data.raw;
      $('qrRaw').textContent = data.raw;
      $('btnQrCopy').disabled = false;
      $('btnQrDownload').disabled = false;
      $('qrLoading').classList.add('hidden');
      const img = $('qrImg');
      img.onload = () => {
        if (qrState.tag !== tag) return;
        $('qrBox').classList.remove('hidden');
      };
      img.onerror = () => {
        if (qrState.tag !== tag) return;
        $('qrLoading').classList.add('hidden');
        $('qrError').classList.remove('hidden');
        $('qrError').textContent = 'ساخت QR ناموفق بود.';
      };
      img.src = '/api/qr?tag=' + encodeURIComponent(tag) + '&t=' + Date.now();
    }).catch(e => {
      if (qrState.tag !== tag) return;
      $('qrLoading').classList.add('hidden');
      $('qrError').classList.remove('hidden');
      $('qrError').textContent = (e && e.message) || 'خطا در دریافت کانفیگ';
    });
  }

  function closeQrModal(){
    $('qrOverlay').classList.add('hidden');
    qrState = {tag:'', raw:''};
    $('qrImg').removeAttribute('src');
    $('qrRaw').textContent = '';
  }

  async function copyQrConfig(){
    if (!qrState.raw) { toast('کانفیگ هنوز آماده نیست.', 'warn'); return; }
    const ok = await copyText(qrState.raw);
    if (ok) toast('✅ کانفیگ کپی شد.', 'ok');
    else toast('کپی ناموفق بود؛ متن کانفیگ را دستی انتخاب و کپی کنید.', 'bad');
  }

  async function downloadQrSvg(){
    if (!qrState.tag) return;
    try {
      const res = await fetch('/api/qr?tag=' + encodeURIComponent(qrState.tag) + '&t=' + Date.now(), {cache:'no-store'});
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      const safe = String(qrState.tag).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 40) || 'config';
      a.href = url;
      a.download = 'proxgate-' + safe + '.svg';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      toast('فایل QR دانلود شد.', 'ok');
    } catch (e) {
      toast('دانلود QR ناموفق بود: ' + ((e && e.message) || e), 'bad');
    }
  }

  async function startTest(options){
    options = options || {};
    const retest = !!options.retest;
    const errBox = $('errorBox');
    errBox.classList.add('hidden');
    const server = $('server').value.trim();
    let token = $('token').value.trim();
    const password = $('password').value;
    const network = $('network').value;
    const serverOk = /^https?:\/\//i.test(server);
    const goalCount = Number($('goal_count').value);
    const maxTotal = Number($('max_total').value);
    markInvalid($('server'), !serverOk);
    markInvalid($('network'), !network);
    if (!serverOk || !network) {
      const bad = !serverOk ? $('server') : $('network');
      bad.focus();
      bad.scrollIntoView({behavior:'smooth', block:'center'});
      toast(!network ? 'لطفاً شبکه / اپراتور فعلی را انتخاب کنید.' : 'آدرس پنل باید با http:// یا https:// شروع شود.', 'bad');
      return;
    }
    if (!retest && (!Number.isFinite(goalCount) || goalCount < 1 || !Number.isFinite(maxTotal) || maxTotal < goalCount)) {
      $('goal_count').focus();
      $('goal_count').scrollIntoView({behavior:'smooth', block:'center'});
      toast('تعداد هدف و سقف کل تست را درست وارد کنید (سقف باید حداقل به اندازهٔ تعداد هدف باشد).', 'bad');
      return;
    }
    if (!token && !password) {
      await autoFetchToken(true);
      token = $('token').value.trim();
    }
    if (!token && !password) {
      $('token').focus();
      $('token').scrollIntoView({behavior:'smooth', block:'center'});
      markInvalid($('token'), true);
      toast('کد دسترسی تست به‌صورت خودکار از سرور دریافت نشد؛ اتصال اینترنت را بررسی کنید یا آن را دستی وارد کنید.', 'bad');
      return;
    }
    const payload = {
      server: server, token: token, user: $('user').value.trim(), password: password,
      auto_token: true,
      client: $('client').value.trim(), username: $('client').value.trim(),
      device_name: ($('device_name') ? $('device_name').value.trim() : ''),
      network: network,
      goal: $('goal').value, goal_count: $('goal_count').value, max_total: $('max_total').value,
      retest_previous: retest,
      limit: $('limit').value, offset: $('offset').value, concurrency: $('concurrency').value,
      min_speed: $('min_speed').value, fast_mbps: $('fast_mbps').value, timeout: $('timeout').value,
      speed_bytes: $('speed_bytes').value, speed_timeout: $('speed_timeout').value,
      auto_speed: !!($('auto_speed') && $('auto_speed').checked),
      speed_min_bytes: $('speed_min_bytes') ? $('speed_min_bytes').value : 65536,
      stability_attempts: $('stability_attempts') ? $('stability_attempts').value : 3,
      stability_interval: $('stability_interval') ? $('stability_interval').value : 0.8
    };
    const btn = $('btnStart');
    btn.disabled = true;
    try {
      const res = await fetch('/api/start', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)});
      const data = await res.json();
      if (!data.ok) { toast(data.error || 'خطا در شروع تست', 'bad'); return; }
      state.startedAt = Date.now();
      state.filter = 'all'; state.search = ''; state.sort = 'default';
      $('searchInput').value = ''; $('sortSelect').value = 'default';
      document.querySelectorAll('#filterChips .filter-chip').forEach(x => x.classList.toggle('active', x.dataset.filter === 'all'));
      toast(retest ? 'تست مجدد موفق‌های قبلی شروع شد؛ نتایج به‌صورت زنده نمایش داده می‌شوند.' : 'تست شروع شد؛ نتایج به‌صورت زنده نمایش داده می‌شوند.', 'ok');
      poll();
    } catch (e) {
      toast('خطا در ارتباط با سرور محلی: ' + e.message, 'bad');
    } finally {
      btn.disabled = !!(state.data && state.data.running);
    }
  }

  // ---- Telegram MTProto proxy search mode ----
  function pxIsWorking(st){
    st = st || {};
    if (typeof st.telegram_ok === 'boolean') return st.telegram_ok;
    return !!st.ok;
  }
  function pxSpeedValue(st){
    st = st || {};
    if (st.speed_ms !== null && st.speed_ms !== undefined) return Number(st.speed_ms);
    if (st.rtt_ms !== null && st.rtt_ms !== undefined) return Number(st.rtt_ms);
    return null;
  }
  function pxSpeedBadge(st){
    const v = pxSpeedValue(st);
    if (v === null || !isFinite(v)) return null;
    const kind = v <= 800 ? 'ok' : (v <= 1800 ? 'info' : 'warn');
    const b = badge('⚡ ' + faNum(Math.round(v)) + ' ms', kind, false);
    b.title = 'SPEED TEST: زمان کامل اتصال تا پاسخ تلگرام' +
      (st.rtt_ms !== null && st.rtt_ms !== undefined ? (' • پینگ تلگرام: ' + Math.round(st.rtt_ms) + 'ms') : '') +
      (st.latency_ms !== null && st.latency_ms !== undefined ? (' • TCP: ' + Math.round(st.latency_ms) + 'ms') : '');
    return b;
  }
  function pxBaseParams(){
    return {
      server: $('pxServer').value.trim(),
      client: $('pxClient').value.trim() || 'local',
      network: $('pxNetwork').value
    };
  }

  function syncProxyInputsFromMain(){
    if ($('pxServer')) $('pxServer').value = $('server').value;
    if ($('pxClient')) $('pxClient').value = $('client').value;
    if ($('pxNetwork')) $('pxNetwork').value = $('network').value;
  }

  function showPxPane(name){
    state.pxPane = name;
    document.querySelectorAll('#pxSubtabs button').forEach((b) => {
      b.classList.toggle('active', b.dataset.px === name);
    });
    for (const id of ['test', 'catalog', 'exports']) {
      const node = document.getElementById('pxPane' + id.charAt(0).toUpperCase() + id.slice(1));
      if (node) node.classList.toggle('hidden', id !== name);
    }
    if (name === 'exports') renderPxExportInfo(state.px || {});
  }

  function switchMode(mode, silent){
    const target = mode === 'proxy' ? 'proxy' : 'vpn';
    state.mode = target;
    const isProxy = target === 'proxy';
    document.body.classList.toggle('proxy-mode', isProxy);
    $('vpnMode').classList.toggle('hidden', isProxy);
    $('proxyMode').classList.toggle('hidden', !isProxy);
    document.querySelectorAll('#modeSwitch button').forEach((b) => {
      const active = b.dataset.mode === target;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    $('modeHint').textContent = isProxy
      ? 'پراکسی‌های MTProto تلگرام • تأیید واقعی تلگرام + SPEED TEST از این شبکه'
      : 'کانفیگ‌های Xray/V2Ray • تست واقعی از این شبکه';
    if (isProxy) {
      showPxPane(state.pxPane || 'test');
      if (!silent) {
        state.pxLastPoll = 0;
        loadProxyCatalog(false);
        pollProxyState(true);
      }
    } else if (!silent) {
      loadPrevious(false);
    }
  }

  function proxyRow(it){
    const server = String(it.server || '');
    const port = Number(it.port || 0);
    const secretType = String(it.secret_type || 'plain');
    const typeLabel = secretType === 'fake_tls' ? 'FakeTLS'
      : (secretType === 'secure' ? 'Secure' : (secretType === 'plain' ? 'Plain' : secretType));
    const typeClass = secretType === 'fake_tls' ? 'info'
      : (secretType === 'secure' ? 'violet' : 'muted');
    const endpoint = el('td', {}, [
      el('div', {cls:'px-endpoint', text: server + ':' + port}),
      it.sni ? el('span', {cls:'px-sub px-endpoint', text:'SNI: ' + it.sni}) : null,
      it.tier ? el('span', {cls:'px-sub', text:'Tier: ' + it.tier}) : null
    ]);
    const typeCell = el('td', {}, [
      badge(typeLabel, typeClass, false),
      it.source_verified ? el('div', {cls:'px-badges'}, [badge('تأیید منبع', 'ok', true)]) : null
    ]);
    const place = el('td', {}, [
      el('div', {text: (it.country || '—') + (it.region ? ' • ' + it.region : '')}),
      it.asn_org ? el('span', {cls:'px-sub', text:String(it.asn_org)}) : (it.asn ? el('span', {cls:'px-sub', text:'AS' + it.asn}) : null),
      (Array.isArray(it.source_names) && it.source_names.length)
        ? el('span', {cls:'px-sub', text: it.source_names.join('، ')}) : null
    ]);
    const st = it.server_test || null;
    const serverBits = [];
    if (st && Object.keys(st).length) {
      serverBits.push(st.ok ? badge('TCP: ' + fmtMs(st.latency_ms), 'ok', true) : badge('TCP ناموفق', 'bad', true));
      if (st.tls_ok === true) serverBits.push(el('div', {cls:'px-badges'}, [badge('FakeTLS ✓', 'ok', false)]));
      else if (st.tls_ok === false) serverBits.push(el('div', {cls:'px-badges'}, [badge('FakeTLS ✗', 'warn', false)]));
      if (st.telegram_ok === true) serverBits.push(el('div', {cls:'px-badges'}, [badge('تلگرام ✓', 'ok', false)]));
      else if (st.telegram_ok === false) serverBits.push(el('div', {cls:'px-badges'}, [badge('تلگرام ✗', 'bad', false)]));
      const sp = pxSpeedBadge(st);
      if (sp) serverBits.push(el('div', {cls:'px-badges'}, [sp]));
    } else {
      serverBits.push(badge('تست نشده', 'muted', false));
    }
    const serverCell = el('td', {}, serverBits);
    const loc = it.local || null;
    const localBits = [];
    if (loc && Object.keys(loc).length) {
      localBits.push(loc.ok ? badge('TCP: ' + fmtMs(loc.latency_ms), (loc.telegram_ok === false) ? 'warn' : 'ok', true) : badge('ناموفق', 'bad', true));
      if (loc.tls_ok === true) localBits.push(el('div', {cls:'px-badges'}, [badge('FakeTLS ✓', 'ok', false)]));
      else if (loc.tls_ok === false) localBits.push(el('div', {cls:'px-badges'}, [badge('FakeTLS ✗', 'warn', false)]));
      if (loc.telegram_ok === true) localBits.push(el('div', {cls:'px-badges'}, [badge('تلگرام ✓', 'ok', false)]));
      else if (loc.telegram_ok === false) localBits.push(el('div', {cls:'px-badges'}, [badge('تلگرام ✗', 'bad', false)]));
      const lsp = pxSpeedBadge(loc);
      if (lsp) localBits.push(el('div', {cls:'px-badges'}, [lsp]));
      if (loc.error && !loc.ok) localBits.push(el('span', {cls:'px-sub', text:String(loc.error).slice(0, 90)}));
    } else {
      localBits.push(badge('تست نشده', 'muted', false));
    }
    const localCell = el('td', {}, localBits);
    const link = String(it.link || '');
    const tme = String(it.tme_link || '');
    const actions = el('div', {cls:'px-actions'}, [
      el('button', {type:'button', cls:'small', text:'کپی tg', onclick: async () => {
        if (!link) return;
        const ok = await copyText(link);
        toast(ok ? ('لینک کپی شد: ' + server + ':' + port) : 'کپی ناموفق بود', ok ? 'ok' : 'bad');
      }}),
      el('button', {type:'button', cls:'small', text:'باز کردن', onclick: () => {
        if (!/^https:\/\/t\.me\/proxy\?/i.test(tme)) { toast('لینک معتبر تلگرام موجود نیست', 'bad'); return; }
        window.open(tme, '_blank', 'noopener');
      }})
    ]);
    return el('tr', {}, [endpoint, typeCell, place, serverCell, localCell, el('td', {}, [actions])]);
  }

  function renderPxExportInfo(data){
    const box = $('pxExportInfo');
    if (!box) return;
    const s = (data && data.summary) || {};
    const map = {
      local_telegram: ['تأیید تلگرام لوکال', s.local_telegram_ok || 0],
      local_ok: ['سالم لوکال', s.local_ok || 0],
      telegram: ['تأیید تلگرام سرور', s.telegram_ok || 0],
      healthy: ['سالم سرور', (s.working !== undefined ? s.working : (s.reachable || 0))],
      tls: ['FakeTLS تأییدشده', s.tls_ok || 0],
      verified: ['تأییدشدهٔ منبع', s.source_verified || 0],
      all: ['همهٔ پراکسی‌ها', s.total || 0]
    };
    const scope = ($('pxExportScope') && $('pxExportScope').value) || 'local_telegram';
    const cur = map[scope] || [scope, 0];
    box.textContent = 'خروجی انتخاب‌شده: ' + cur[0] + ' • ' + faNum(cur[1]) + ' پراکسی آماده • ' +
      'خروجی‌های لوکال برای پروفایل ' + ((data && data.profile) || 'انتخاب‌نشده') + ' مرتب می‌شوند.';
  }

  function renderProxyCatalog(){
    const data = state.px || {summary:{}, items:[], total:0, filtered:0, profile_clients:[], refreshing:false};
    const sum = data.summary || {};
    const stats = $('pxStats');
    stats.innerHTML = '';
    const statDefs = [
      ['کل پراکسی‌ها', faNum(sum.total || data.total || 0)],
      ['تأیید تلگرام (سرور)', faNum(sum.telegram_ok || 0)],
      ['TCP سالم (سرور)', faNum(sum.reachable || 0)],
      ['FakeTLS سالم', faNum(sum.tls_ok || 0)],
      ['⚡ سریع‌ترین اتصال', sum.fastest_ms !== null && sum.fastest_ms !== undefined ? (faNum(Math.round(sum.fastest_ms)) + ' ms') : '—'],
      ['⚡ میانگین اتصال', sum.avg_speed_ms !== null && sum.avg_speed_ms !== undefined ? (faNum(Math.round(sum.avg_speed_ms)) + ' ms') : '—'],
      ['تأیید تلگرام لوکال', faNum(sum.local_telegram_ok || 0)],
      ['سالم لوکال', faNum(sum.local_ok || 0)],
      ['تأییدشدهٔ منبع', faNum(sum.source_verified || 0)]
    ];
    statDefs.forEach(([label, value]) => {
      stats.appendChild(el('div', {cls:'px-stat'}, [
        el('span', {text:label}), el('b', {text:value})
      ]));
    });
    $('pxTotalBadge').textContent = faNum(data.total || 0);
    if (data.refreshing || data.speedtesting) {
      $('pxRefreshHint').textContent = 'در حال به‌روزرسانی لیست/تست سرور…';
    } else if (data.last_refresh) {
      const stateObj = data.state || {};
      $('pxRefreshHint').textContent = 'آخرین به‌روزرسانی سرور: ' + data.last_refresh
        + (stateObj.last_speedtest ? (' • SPEED TEST: ' + stateObj.last_speedtest) : '')
        + (data.profile ? (' • پروفایل: ' + data.profile) : '');
    } else {
      const st = data.state || {};
      $('pxRefreshHint').textContent = st.last_error
        ? ('خطا در رفرش سرور: ' + st.last_error) : 'لیست سرور هنوز رفرش نشده';
    }
    const table = $('pxTable');
    table.innerHTML = '';
    const thead = document.createElement('thead');
    const hr = document.createElement('tr');
    ['پراکسی', 'نوع', 'کشور / منبع', 'تست سرور (تأیید + SPEED TEST)', 'تست لوکال', 'عملیات']
      .forEach((t) => hr.appendChild(el('th', {text:t})));
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = document.createElement('tbody');
    const items = Array.isArray(data.items) ? data.items : [];
    $('pxPageInfo').textContent = items.length
      ? ('نمایش ' + faNum(items.length) + ' از ' + faNum(data.filtered || items.length) + ' نتیجه')
      : '';
    if (state.pxLoading && !items.length) {
      tbody.appendChild(el('tr', {}, [el('td', {cls:'dim', colspan:'6', text:'در حال بارگذاری لیست پراکسی‌ها…'})]));
    } else if (state.pxError && !items.length) {
      tbody.appendChild(el('tr', {}, [el('td', {cls:'dim', colspan:'6', text:'خطا: ' + state.pxError})]));
    } else if (!items.length) {
      tbody.appendChild(el('tr', {}, [el('td', {cls:'dim', colspan:'6', text:'پراکسی‌ای با این فیلترها پیدا نشد.'})]));
    } else {
      items.forEach((it) => tbody.appendChild(proxyRow(it)));
    }
    table.appendChild(tbody);
    $('btnPxMore').classList.toggle('hidden', items.length >= (data.filtered || items.length));
    renderPxExportInfo(data);
  }

  async function loadProxyCatalog(manual){
    const base = pxBaseParams();
    if (!/^https?:\/\//i.test(base.server)) {
      if (manual) toast('آدرس پنل معتبر نیست.', 'bad');
      return;
    }
    if (!base.network) {
      state.pxLoading = false;
      if (!state.px || manual) {
        state.pxError = 'برای بارگذاری لیست، شبکه / اپراتور فعلی را انتخاب کنید.';
        renderProxyCatalog();
      }
      if (manual) toast('شبکه / اپراتور فعلی را انتخاب کنید.', 'warn');
      return;
    }
    const reqId = ++state.pxReq;
    const qs = new URLSearchParams({
      server: base.server, client: base.client, network: base.network,
      q: $('pxSearch').value.trim(), status: $('pxStatusFilter').value,
      type: $('pxTypeFilter').value, sort: $('pxSort').value,
      limit: String(state.pxLimit), offset: '0'
    });
    state.pxLoading = true;
    state.pxError = '';
    if (!state.px) renderProxyCatalog();
    try {
      const res = await fetch('/api/proxy/catalog?' + qs.toString(), {cache:'no-store'});
      let data = {};
      try { data = await res.json(); } catch (e) { /* non-json */ }
      if (reqId !== state.pxReq) return;
      if (!res.ok || !data.ok) throw new Error((data && data.error) || ('HTTP ' + res.status));
      state.px = data;
      state.pxLoading = false;
      state.pxError = '';
      renderProxyCatalog();
      if (manual) toast('لیست پراکسی‌ها بارگذاری شد (' + faNum(data.total || 0) + ' پراکسی).', 'ok');
      clearTimeout(state.pxTimer);
      if (data.refreshing || data.speedtesting) {
        state.pxTimer = setTimeout(() => loadProxyCatalog(false), 4000);
      }
    } catch (e) {
      if (reqId !== state.pxReq) return;
      state.pxLoading = false;
      state.pxError = (e && e.message) || 'خطا در دریافت لیست';
      renderProxyCatalog();
      if (manual) toast('بارگذاری لیست پراکسی‌ها ناموفق بود: ' + state.pxError, 'bad');
    }
  }

  async function pollProxyState(force){
    if (state.mode !== 'proxy') return;
    const now = Date.now();
    if (!force && now - state.pxLastPoll < 650) return;
    state.pxLastPoll = now;
    try {
      const res = await fetch('/api/proxy/state', {cache:'no-store'});
      if (!res.ok) return;
      const st = await res.json();
      if (!st.ok) return;
      const wasRunning = !!state.pxRunning;
      state.pxRunning = !!st.running;
      $('btnPxTest').disabled = !!st.running;
      $('btnPxStop').disabled = !st.running;
      const total = Number(st.total || 0), done = Number(st.done || 0);
      const pct = total > 0 ? Math.min(100, Math.round(done * 100 / total)) : (st.running ? 4 : 0);
      $('pxProgressBar').style.width = pct + '%';
      $('pxProgressBar').classList.toggle('active', !!st.running);
      $('pxProgressCount').textContent = faNum(done) + ' از ' + faNum(total);
      $('pxProgressPct').textContent = faNum(pct) + '٪';
      const baseMsg = st.message || 'آماده';
      let statusText = st.error ? (baseMsg + ' — ' + st.error) : baseMsg;
      if (st.running && total) {
        statusText += ' • تأیید تلگرام: ' + faNum(st.telegram_ok || 0) + ' • TCP سالم: ' + faNum(st.ok || 0);
      }
      $('pxStatus').textContent = statusText;
      if (wasRunning && !st.running) {
        if (st.phase === 'done' && !st.error) {
          toast(baseMsg, (st.ok || 0) > 0 ? 'ok' : 'warn');
          await loadProxyCatalog(false);
          state.pxLastPoll = Date.now();
        } else if (st.error) {
          toast('تست پراکسی‌ها ناموفق بود: ' + st.error, 'bad');
        }
      }
    } catch (e) { /* local server busy */ }
  }

  async function startProxyTest(){
    const base = pxBaseParams();
    if (!/^https?:\/\//i.test(base.server)) {
      toast('آدرس پنل معتبر نیست.', 'bad');
      $('pxServer').focus();
      return;
    }
    if (!base.network) {
      toast('شبکه / اپراتور فعلی را انتخاب کنید.', 'bad');
      $('pxNetwork').focus();
      return;
    }
    const fullProbe = !$('pxFullProbe') || $('pxFullProbe').checked;
    const payload = Object.assign({}, base, {
      limit: $('pxLimit').value, offset: 0, concurrency: $('pxConcurrency').value,
      timeout: $('pxTimeout').value, tls_probe: true, full_probe: fullProbe,
      force: $('pxForce').checked
    });
    $('btnPxTest').disabled = true;
    try {
      const res = await fetch('/api/proxy/start', {
        method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)
      });
      let data = {};
      try { data = await res.json(); } catch (e) { /* non-json */ }
      if (!res.ok || !data.ok) throw new Error((data && data.error) || ('HTTP ' + res.status));
      state.pxRunning = true;
      $('btnPxStop').disabled = false;
      $('pxStatus').textContent = fullProbe ? 'در حال شروع تست کامل MTProto + SPEED TEST…' : 'در حال شروع تست سریع…';
      toast(fullProbe
        ? 'تست کامل MTProto + SPEED TEST شروع شد؛ پس از پایان، نتایج ثبت و لیست به‌روز می‌شود.'
        : 'تست سریع TCP/FakeTLS شروع شد؛ پس از پایان، نتایج ثبت و لیست به‌روز می‌شود.', 'ok');
      state.pxLastPoll = 0;
      pollProxyState(true);
    } catch (e) {
      $('btnPxTest').disabled = false;
      toast('خطا در شروع تست پراکسی: ' + ((e && e.message) || 'نامشخص'), 'bad');
    }
  }

  async function stopProxyTest(){
    $('btnPxStop').disabled = true;
    try {
      const res = await fetch('/api/proxy/stop', {
        method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'
      });
      let data = {};
      try { data = await res.json(); } catch (e) { /* non-json */ }
      if (res.ok && data.ok) toast('درخواست توقف تست پراکسی ارسال شد.', 'warn');
    } catch (e) {
      toast('خطا در توقف: ' + e.message, 'bad');
    }
  }

  async function proxyExport(scope, download){
    const base = pxBaseParams();
    if (!/^https?:\/\//i.test(base.server)) { toast('آدرس پنل معتبر نیست.', 'bad'); return; }
    if (!scope) scope = ($('pxExportScope') && $('pxExportScope').value) || 'local_telegram';
    const fmt = ($('pxExportFormat') && $('pxExportFormat').value) || 'tg';
    const qs = new URLSearchParams({server: base.server, format: fmt, scope: scope});
    if (base.client) qs.set('client', base.client);
    if (base.network) qs.set('network', base.network);
    try {
      const res = await fetch('/api/proxy/export?' + qs.toString(), {cache:'no-store'});
      let data = {};
      try { data = await res.json(); } catch (e) { /* non-json */ }
      if (!res.ok || !data.ok) throw new Error((data && data.error) || ('HTTP ' + res.status));
      const content = String(data.content || '');
      if (!content.trim()) {
        const labels = {local_telegram:'هنوز تأیید تلگرام لوکالی ثبت نشده است.', local_ok:'هنوز پراکسی سالمی در تست لوکال این پروفایل ثبت نشده است.', local_tested:'هنوز نتیجهٔ لوکالی ثبت نشده است.'};
        toast(labels[scope] || 'پراکسی سالمی در این محدوده پیدا نشد.', 'warn');
        return;
      }
      if (download) {
        const blob = new Blob([content + '\n'], {type: 'text/plain;charset=utf-8'});
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'proxgate-' + scope + '-' + fmt + '-proxies.txt';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
        toast('فایل خروجی پراکسی‌ها دانلود شد (' + faNum(data.count || 0) + ' لینک).', 'ok');
      } else {
        const ok = await copyText(content);
        toast(ok ? ('کپی شد (' + faNum(data.count || 0) + ' لینک).') : 'کپی ناموفق بود', ok ? 'ok' : 'bad');
      }
    } catch (e) {
      toast('خروجی پراکسی‌ها ناموفق بود: ' + ((e && e.message) || 'نامشخص'), 'bad');
    }
  }

  function setupProxyEvents(){
    document.querySelectorAll('#modeSwitch button').forEach((b) => {
      b.addEventListener('click', () => switchMode(b.dataset.mode));
    });
    document.querySelectorAll('#pxSubtabs button').forEach((b) => {
      b.addEventListener('click', () => showPxPane(b.dataset.px));
    });
    $('btnPxReload').addEventListener('click', () => {
      state.pxLimit = 200;
      loadProxyCatalog(true);
    });
    $('btnPxTest').addEventListener('click', startProxyTest);
    $('btnPxStop').addEventListener('click', stopProxyTest);
    $('btnPxExportCopy').addEventListener('click', () => proxyExport(null, false));
    $('btnPxExportDownload').addEventListener('click', () => proxyExport(null, true));
    $('pxExportScope').addEventListener('change', () => renderPxExportInfo(state.px || {}));
    $('btnPxCopyLocal').addEventListener('click', () => proxyExport('local_ok', false));
    $('btnPxDownloadLocal').addEventListener('click', () => proxyExport('local_ok', true));
    $('btnPxCopyHealthy').addEventListener('click', () => proxyExport('healthy', false));
    $('btnPxMore').addEventListener('click', () => {
      state.pxLimit = Math.min(1000, state.pxLimit + 200);
      loadProxyCatalog(false);
    });
    $('pxSearch').addEventListener('input', () => {
      clearTimeout(state.pxSearchTimer);
      state.pxSearchTimer = setTimeout(() => {
        state.pxLimit = 200;
        loadProxyCatalog(false);
      }, 350);
    });
    ['pxStatusFilter', 'pxTypeFilter', 'pxSort'].forEach((id) => {
      $(id).addEventListener('change', () => {
        state.pxLimit = 200;
        loadProxyCatalog(false);
      });
    });
    $('pxNetwork').addEventListener('change', () => {
      state.pxLastPoll = 0;
      pollProxyState(true);
      if (state.mode === 'proxy') loadProxyCatalog(false);
    });
    [['server', 'pxServer'], ['client', 'pxClient'], ['network', 'pxNetwork']].forEach(([a, b]) => {
      const fromMain = () => {
        if ($(a).value !== $(b).value) $(b).value = $(a).value;
      };
      const fromProxy = () => {
        if ($(b).value !== $(a).value) $(a).value = $(b).value;
      };
      $(a).addEventListener('input', fromMain);
      $(a).addEventListener('change', fromMain);
      $(b).addEventListener('input', fromProxy);
      $(b).addEventListener('change', fromProxy);
    });
  }

  function setupEvents(){
    $('btnStart').addEventListener('click', () => startTest());
    $('btnLoadPrev').addEventListener('click', () => loadPrevious(true));
    $('btnRetestPrev').addEventListener('click', () => startTest({retest:true}));
    $('btnStop').addEventListener('click', async () => {
      $('btnStop').disabled = true;
      try {
        await fetch('/api/stop', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
        toast('درخواست توقف ارسال شد.', 'warn');
      } catch (e) { toast('خطا در توقف: ' + e.message, 'bad'); }
    });
    $('btnGeminiLogin').addEventListener('click', async () => {
      const btn = $('btnGeminiLogin');
      btn.disabled = true;
      try {
        const res = await fetch('/api/gemini-login', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
        const data = await res.json();
        if (data.ok) toast('پنجرهٔ ورود گوگل باز شد؛ وارد شوید تا به‌صورت خودکار تشخیص داده شود.', 'ok');
        else toast(data.error || 'خطا', 'bad');
        poll();
      } catch (e) { toast('خطا: ' + e.message, 'bad'); }
      finally { btn.disabled = false; }
    });
    $('btnZip').addEventListener('click', () => { window.location.href = '/api/export-all'; });
    $('btnCopyAll').addEventListener('click', (ev) => copyAllConfigs('connected', ev.currentTarget));
    $('btnPrevText').addEventListener('click', () => openTextModal('success', {
      title: 'کانفیگ‌های موفق قبلی',
      subtitle: 'ذخیره‌شده برای ' + ($('client').value.trim() || 'local') + ' • ' + (($('network').options[$('network').selectedIndex] || {}).textContent || '—'),
      zipUrl: '/api/export-previous-all'
    }));
    $('btnPrevCopyAll').addEventListener('click', (ev) => copyAllConfigs('success', ev.currentTarget));
    $('btnPrevPlain').addEventListener('click', () => { window.location.href = '/api/export?category=success&format=plain'; });
    $('btnPrevSub').addEventListener('click', () => { window.location.href = '/api/export?category=success&format=base64'; });
    $('btnPrevZip').addEventListener('click', () => { window.location.href = '/api/export-previous-all'; });
    $('btnTextClose').addEventListener('click', closeTextModal);
    $('btnTextClose2').addEventListener('click', closeTextModal);
    $('textOverlay').addEventListener('click', (ev) => { if (ev.target === $('textOverlay')) closeTextModal(); });
    $('btnTextCopyAll').addEventListener('click', async () => {
      if (!textState.rawLines) { toast('لیستی برای کپی نیست.', 'warn'); return; }
      const ok = await copyText(textState.rawLines + '\n');
      if (ok) toast('✅ ' + faNum(textState.items.length) + ' کانفیگ کپی شد.', 'ok');
      else toast('کپی ناموفق بود؛ لینک‌ها را از همین پنجره انتخاب و کپی کنید.', 'bad');
    });
    $('btnTextDownloadPlain').addEventListener('click', () => {
      const regionQ = textState.region ? ('&region=' + encodeURIComponent(textState.region)) : '';
      window.location.href = '/api/export?category=' + encodeURIComponent(textState.category) + '&format=plain' + regionQ;
    });
    $('btnTextDownloadSub').addEventListener('click', () => {
      const regionQ = textState.region ? ('&region=' + encodeURIComponent(textState.region)) : '';
      window.location.href = '/api/export?category=' + encodeURIComponent(textState.category) + '&format=base64' + regionQ;
    });
    $('btnTextZip').addEventListener('click', () => { if (textState.zipUrl) window.location.href = textState.zipUrl; });
    $('btnQrClose').addEventListener('click', closeQrModal);
    $('btnQrClose2').addEventListener('click', closeQrModal);
    $('btnQrCopy').addEventListener('click', copyQrConfig);
    $('btnQrDownload').addEventListener('click', downloadQrSvg);
    $('qrOverlay').addEventListener('click', (ev) => { if (ev.target === $('qrOverlay')) closeQrModal(); });
    $('btnCheckUpdate').addEventListener('click', async () => {
      state.pendingCheck = true;
      const btn = $('btnCheckUpdate');
      btn.disabled = true;
      $('checkUpdateText').textContent = 'در حال بررسی…';
      try {
        const res = await fetch('/api/update/check', {
          method:'POST', headers:{'Content-Type':'application/json'},
          body: JSON.stringify({server: $('server').value.trim()})
        });
        const data = await res.json();
        if (state.data) state.data.update = data.update || state.data.update;
        if (!data.ok) { state.pendingCheck = false; toast(data.error || 'خطا در بررسی آپدیت', 'bad'); }
        renderUpdate(state.data || {});
        poll();
      } catch (e) { state.pendingCheck = false; toast('خطا در بررسی آپدیت: ' + e.message, 'bad'); }
      finally { btn.disabled = false; $('checkUpdateText').textContent = 'بررسی آپدیت'; }
    });
    $('btnUpdateInstall').addEventListener('click', async () => {
      const btn = $('btnUpdateInstall');
      btn.disabled = true;
      try {
        const res = await fetch('/api/update/install', {
          method:'POST', headers:{'Content-Type':'application/json'},
          body: JSON.stringify({server: $('server').value.trim()})
        });
        const data = await res.json();
        if (state.data) state.data.update = data.update || state.data.update;
        if (!data.ok) {
          toast(data.error || 'شروع به‌روزرسانی ناموفق بود', 'bad');
          if (state.data) { state.data.update = Object.assign({}, state.data.update || {}, {status:'error', error:data.error || 'خطا'}); }
        }
        state.updateDismissedVersion = '';
        renderUpdate(state.data || {});
        poll();
      } catch (e) { toast('خطا در به‌روزرسانی: ' + e.message, 'bad'); }
    });
    $('btnUpdateDismiss').addEventListener('click', () => {
      const up = (state.data && state.data.update) || {};
      state.updateDismissedVersion = up.latest_version || '';
      renderUpdate(state.data || {});
    });
    $('btnQuitApp').addEventListener('click', () => {
      $('quitOverlay').classList.remove('hidden');
      $('btnQuitConfirm').disabled = false;
      $('quitText').textContent = 'با بستن برنامه، سرور محلی متوقف می‌شود و این صفحه دیگر به‌روزرسانی نمی‌گیرد. هر تست در حال اجرا نیز متوقف خواهد شد.';
    });
    $('btnQuitCancel').addEventListener('click', () => $('quitOverlay').classList.add('hidden'));
    $('btnQuitConfirm').addEventListener('click', async () => {
      const btn = $('btnQuitConfirm');
      btn.disabled = true;
      try {
        await fetch('/api/quit', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
      } catch (e) { /* local server may exit before the response is read */ }
      $('quitTitle').textContent = 'برنامه بسته شد';
      $('quitText').textContent = 'سرور محلی متوقف شد. می‌توانید این تب مرورگر را ببندید و برای اجرای دوباره، فایل اجرایی را باز کنید.';
      $('quitActions').innerHTML = '';
    });
    $('network').addEventListener('change', () => {
      markInvalid($('network'), !$('network').value);
      if (!(state.data && state.data.running)) loadPrevious(false);
    });
    $('client').addEventListener('change', () => {
      if (!(state.data && state.data.running)) loadPrevious(false);
    });
    $('token').addEventListener('input', () => { autoTokenServer = ''; markInvalid($('token'), false); });
    $('password').addEventListener('input', () => markInvalid($('token'), false));
    if ($('auto_speed')) $('auto_speed').addEventListener('change', () => {
      const on = !!$('auto_speed').checked;
      for (const id of ['min_speed', 'fast_mbps']) {
        const inp = $(id);
        if (inp) { inp.disabled = on; inp.style.opacity = on ? '.55' : '1'; }
      }
    });
    $('server').addEventListener('change', () => {
      const server = $('server').value.trim();
      if (autoTokenServer && autoTokenServer !== server) {
        $('token').value = '';
        autoTokenServer = '';
      }
      autoFetchToken(false);
    });
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') {
        $('quitOverlay').classList.add('hidden');
        closeQrModal();
        closeTextModal();
      }
      if ((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter' && !(state.data && state.data.running)) { ev.preventDefault(); startTest(); }
    });
  }

  const escapeHtml = (v) => String(v === null || v === undefined ? '' : v)
    .replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));

  function renderAccountStatus(data){
    data = data || {};
    const status = $('accountStatus');
    const devicesBox = $('accountDevices');
    const logged = !!data.logged_in;
    if (status) {
      status.innerHTML = logged
        ? 'وضعیت: <b style="color:var(--ok)">حساب ثبت‌شده — وارد شده</b> • نام کاربری: <span class="mono">' + escapeHtml(data.account_username || data.username || '') + '</span><br>همگام‌سازی بین دستگاه‌ها فعال است؛ کانفیگ‌های موفق این دستگاه در همان حساب ذخیره و با گوشی/سیستم‌های دیگر به اشتراک گذاشته می‌شود.'
        : 'وضعیت: <b style="color:var(--warn)">حالت مهمان</b> • نام کاربری پیش‌فرض: <span class="mono">' + escapeHtml(data.username || '') + '</span><br>استفادهٔ عادی بدون ثبت‌نام ممکن است. اگر می‌خواهید روی گوشی یا سیستم دیگری با همین حساب وارد شوید و لیست موفق‌ها همگام شود، یک رمز بگذارید و «ثبت‌نام» را بزنید.';
    }
    const logoutBtn = $('btnAccountLogout');
    if (logoutBtn) logoutBtn.disabled = !logged;
    const loginBtn = $('btnAccountLogin');
    if (loginBtn) loginBtn.disabled = false;
    if (devicesBox) {
      const devices = data.devices || [];
      if (!logged) devicesBox.textContent = '';
      else if (data.devices_error) devicesBox.textContent = 'فهرست دستگاه‌ها دریافت نشد: ' + data.devices_error;
      else if (!devices.length) devicesBox.textContent = 'هنوز دستگاهی ثبت نشده است.';
      else devicesBox.innerHTML = 'دستگاه‌های این حساب (' + faNum(devices.length) + '): ' +
        devices.map(d => '<span class="mono">' + escapeHtml(d.device_name || d.device_id || '') + '</span>' +
          (d.device_id ? ' <small>' + escapeHtml(d.device_id) + '</small>' : '')).join(' • ');
    }
  }

  async function loadAccountStatus(){
    try {
      const res = await fetch('/api/account/status', {cache:'no-store'});
      const data = await res.json();
      if ($('client') && data.username && !(state.data && state.data.running)) {
        $('client').value = data.username;
      }
      renderAccountStatus(data);
      return data;
    } catch (e) {
      renderAccountStatus({});
      return {};
    }
  }

  async function accountAction(path, payload, okMessage){
    const msg = $('accountMessage');
    if (msg) { msg.style.color = 'var(--muted)'; msg.textContent = 'در حال ارتباط با سرور…'; }
    try {
      const res = await fetch(path, {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload || {})
      });
      const data = await res.json();
      if (!data.ok) {
        if (msg) { msg.style.color = 'var(--bad)'; msg.textContent = data.error || ('HTTP ' + res.status); }
        toast(data.error || 'عملیات حساب ناموفق بود', 'bad');
        return null;
      }
      if (msg) { msg.style.color = 'var(--ok)'; msg.textContent = okMessage || 'انجام شد'; }
      if (data.identity) renderAccountStatus(Object.assign({devices: data.devices || []}, data.identity));
      if (data.identity && data.identity.username && $('client')) $('client').value = data.identity.username;
      toast(okMessage || 'انجام شد', 'ok');
      return data;
    } catch (e) {
      if (msg) { msg.style.color = 'var(--bad)'; msg.textContent = (e && e.message) || String(e); }
      toast('خطا در ارتباط با سرور محلی: ' + ((e && e.message) || e), 'bad');
      return null;
    }
  }

  async function loadSavedSettings(){
    try {
      const res = await fetch('/api/settings', {cache:'no-store'});
      if (!res.ok) return;
      const data = await res.json();
      const s = data.settings || {};
      for (const k of ['server','client','network','limit','offset','concurrency','min_speed','fast_mbps','timeout','speed_bytes','speed_timeout','speed_min_bytes','stability_attempts','stability_interval','goal','goal_count','max_total']) {
        if (k === 'server' && !String(s[k] || '').trim()) continue;
        if ($(k) && s[k] !== undefined && s[k] !== null) $(k).value = s[k];
      }
      if ($('auto_speed') && s.auto_speed !== undefined) {
        $('auto_speed').checked = !!s.auto_speed;
        $('auto_speed').dispatchEvent(new Event('change'));
      }
      if (s.limit || s.concurrency || s.timeout) {
        document.querySelectorAll('#presets .preset').forEach(b => {
          b.classList.toggle('active', b.dataset.limit === String($('limit').value) && b.dataset.concurrency === String($('concurrency').value) && b.dataset.timeout === String($('timeout').value));
        });
      }
      syncProxyInputsFromMain();
    } catch (e) { /* ignore */ }
  }

  if ($('btnAccountRegister')) $('btnAccountRegister').addEventListener('click', () => accountAction(
    '/api/account/register',
    {username: $('client').value.trim(), password: $('accountPassword').value,
     network: $('network').value, server: $('server').value.trim()},
    'حساب ثبت شد؛ همگام‌سازی بین دستگاه‌ها فعال است و رمز ذخیره نشد.'));
  if ($('btnAccountLogin')) $('btnAccountLogin').addEventListener('click', () => accountAction(
    '/api/account/login',
    {username: $('client').value.trim(), password: $('accountPassword').value,
     network: $('network').value, server: $('server').value.trim()},
    'با موفقیت وارد حساب شدید؛ کانفیگ‌های موفق این حساب همگام شد.'));
  if ($('btnAccountLogout')) $('btnAccountLogout').addEventListener('click', async () => {
    const res = await accountAction('/api/account/logout', {},
      'از حساب خارج شدید؛ اکنون در حالت مهمان هستید.');
    if (res && res.identity) $('accountPassword').value = '';
    loadAccountStatus();
  });
  if ($('btnChangeUsername')) $('btnChangeUsername').addEventListener('click', async () => {
    const newName = ($('client').value || '').trim();
    if (!newName) { toast('نام کاربری جدید را وارد کنید', 'bad'); return; }
    const res = await accountAction('/api/identity/username',
      {username: newName, network: $('network').value, server: $('server').value.trim()},
      'نام کاربری در دیتابیس ذخیره و بررسی یکتایی شد.');
    if (res) loadPrevious(false);
  });
  if ($('device_name')) $('device_name').addEventListener('change', () => accountAction(
    '/api/identity/device-name',
    {device_name: $('device_name').value.trim(), server: $('server').value.trim()},
    'نام دستگاه ذخیره شد.'));
  if ($('toggleAccountPassword')) $('toggleAccountPassword').addEventListener('click', () => {
    const inp = $('accountPassword');
    if (inp) inp.type = inp.type === 'password' ? 'text' : 'password';
  });
  setIcons();
  setupToggles();
  setupPresets();
  setupResultsTools();
  setupEvents();
  setupProxyEvents();
  loadSavedSettings().then(async () => {
    await loadAccountStatus();
    await autoFetchToken(false);
    await loadPrevious(false);
  });
  render();
  poll();
  pollResources();
  setInterval(poll, 700);
  setInterval(pollResources, 1500);
  document.addEventListener('change', (ev) => {
    const t = ev.target;
    if (t && t.closest && (t.closest('#vpnMode') || t.closest('#proxyMode'))) pollResources();
  });
})();
</script>
</body>
</html>
"""

def asset_path(name: str) -> str | None:
    """Find a bundled asset (icon/logo) both in dev and in the frozen exe."""
    candidates = []
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        candidates.append(os.path.join(meipass, "assets", name))
    candidates.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                   "assets", name))
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def build_page(default_server: str, default_client: str,
               default_device_name: str = "") -> str:
    return (PAGE_TEMPLATE
            .replace("__DEFAULT_SERVER__", html.escape(default_server, quote=True))
            .replace("__DEFAULT_CLIENT__", html.escape(default_client, quote=True))
            .replace("__DEFAULT_DEVICE_NAME__",
                     html.escape(default_device_name or "دستگاه", quote=True)))


def public_identity(ident: dict) -> dict:
    active = accounts.active_username(ident)
    logged_in = bool(ident.get("account_token") and ident.get("account_username"))
    return {
        "ok": True,
        "username": active,
        "guest_username": str(ident.get("guest_username") or active),
        "account_username": str(ident.get("account_username") or ""),
        "logged_in": logged_in,
        "device_id": str(ident.get("device_id") or ""),
        "device_name": str(ident.get("device_name") or ""),
    }


def _account_http_status(exc: Exception) -> int:
    text = str(exc)
    for code in (409, 401, 403, 404, 400):
        if "HTTP %d" % code in text:
            return code
    return 502


def _panel_account_call(server: str, path: str, *, body: dict | None = None,
                        user_token: str = "", method: str = "GET",
                        timeout: float = 30.0) -> dict:
    token = _public_proxy_token(server)
    return local_probe.api_request(
        server, path, user="admin", password="", token=token,
        method=method, body=body, timeout=timeout, user_token=user_token)


class LocalHandler(BaseHTTPRequestHandler):
    server_version = "ProxGateLocal"
    sys_version = ""

    def log_message(self, fmt, *args):             # noqa: A003
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, text: str) -> None:
        body = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _send_download(self, data: bytes, filename: str, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % filename)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_svg(self, data: bytes, filename: str = "proxgate-qr.svg") -> None:
        self.send_response(200)
        self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Disposition", 'inline; filename="%s"' % filename)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _allowed_host(self) -> bool:
        host = (self.headers.get("Host") or "").strip()
        if not host:
            return False
        if host.startswith("["):
            name = host[1:].split("]", 1)[0]
        elif host.count(":") == 1:
            name = host.rsplit(":", 1)[0]
        else:
            name = host
        return _is_loopback_host(name)

    def _allowed_origin(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return True
        try:
            parts = urllib.parse.urlsplit(origin)
        except ValueError:
            return False
        return parts.scheme in ("http", "https") and _is_loopback_host(parts.hostname or "")

    def _allowed_fetch_site(self) -> bool:
        site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        return site in ("", "none", "same-origin")

    def _guard_request(self) -> bool:
        # Reject DNS-rebinding/cross-site requests against the loopback API.
        if (self._allowed_host() and self._allowed_origin()
                and self._allowed_fetch_site()):
            return True
        self._send_json(403, {"ok": False, "error": "forbidden"})
        return False

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 256 * 1024))
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def _identity(self) -> dict:
        ident = getattr(self.server, "identity", None)
        if isinstance(ident, dict):
            return ident
        ident_dir = getattr(self.server, "identity_dir", "") or ""
        if ident_dir:
            ident = accounts.load_identity(ident_dir)
        else:
            ident = accounts.empty_identity()
        self.server.identity = ident
        return ident

    def _identity_dir(self) -> str:
        ident_dir = getattr(self.server, "identity_dir", "") or ""
        if ident_dir:
            return ident_dir
        runtime = getattr(self.server, "runtime_info", {}) or {}
        return str(runtime.get("data_dir") or "")

    def _save_identity(self, ident: dict, server: str | None = None) -> None:
        self.server.identity = ident
        ident_dir = self._identity_dir()
        if ident_dir:
            try:
                accounts.save_identity(ident_dir, ident)
                saved = load_saved_settings(ident_dir)
                saved["client"] = accounts.active_username(ident)
                if server and _is_secure_update_url(str(server)):
                    saved["server"] = str(server).strip().rstrip("/")
                save_saved_settings(ident_dir, saved)
            except OSError:
                pass

    def _account_server(self, body: dict | None = None) -> str:
        raw = str((body or {}).get("server") or "").strip().rstrip("/")
        if not raw:
            ident_dir = self._identity_dir()
            if ident_dir:
                raw = str(load_saved_settings(ident_dir).get("server") or "")
        if not raw:
            raw = str(getattr(self.server, "default_server", DEFAULT_SERVER))
        raw = raw.strip().rstrip("/")
        if not raw or not _is_secure_update_url(raw):
            raise ValueError("آدرس پنل معتبر نیست")
        return raw

    def _account_token_for(self, server: str, client: str) -> str:
        """Session token for a logged-in account, only for its own profile/server.

        The panel protects registered profiles; every local GUI endpoint that
        reads/exports them must forward this token instead of falling back to
        the public probe token (which intentionally gets HTTP 401).
        """
        ident = self._identity()
        token = str(ident.get("account_token") or "").strip()
        account = str(ident.get("account_username") or "").strip()
        if not token or not account or not client:
            return ""
        try:
            if accounts.username_key(client) != accounts.username_key(account):
                return ""
        except accounts.AccountError:
            return ""
        requested_server = str(server or "").strip().rstrip("/")
        account_server = str(ident.get("account_server") or "").strip().rstrip("/")
        if not account_server:
            try:
                account_server = self._account_server()
            except ValueError:
                account_server = ""
        if not account_server:
            return ""
        if requested_server and requested_server != account_server:
            return ""
        return token

    def _with_account_token(self, creds: dict, params: dict) -> dict:
        """Return a copy of creds with the account session token restored."""
        out = dict(creds or {})
        server = str(out.get("server") or (params or {}).get("server") or "").strip().rstrip("/")
        client = str((params or {}).get("client") or out.get("client") or "").strip()
        token = str(out.get("account_token") or "").strip()
        if not token and server and client:
            token = self._account_token_for(server, client)
        if token:
            out["account_token"] = token
        if server and not out.get("server"):
            out["server"] = server
        return out

    def do_GET(self):                              # noqa: N802
        if not self._guard_request():
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path in ("/", "/index.html"):
            client_name = getattr(self.server, "default_client", "local")
            default_server = getattr(self.server, "default_server", DEFAULT_SERVER)
            ident = getattr(self.server, "identity", None)
            if isinstance(ident, dict):
                client_name = accounts.active_username(ident) or client_name
                device_name = str(ident.get("device_name") or "")
            else:
                device_name = ""
            return self._send_html(build_page(default_server, client_name, device_name))
        if parsed.path in ("/favicon.ico", "/logo.png"):
            name = "proxgate.ico" if parsed.path == "/favicon.ico" else "proxgate.png"
            path = asset_path(name)
            if not path:
                return self._send_json(404, {"ok": False, "error": "not found"})
            with open(path, "rb") as handle:
                data = handle.read()
            ctype = "image/x-icon" if parsed.path == "/favicon.ico" else "image/png"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)
            return
        if parsed.path.startswith("/fonts/"):
            name = urllib.parse.unquote(parsed.path[len("/fonts/"):])
            if ("/" in name or "\\" in name or ".." in name
                    or not name.lower().endswith((".woff2", ".ttf"))):
                return self._send_json(404, {"ok": False, "error": "not found"})
            path = asset_path(os.path.join("fonts", name))
            if not path:
                return self._send_json(404, {"ok": False, "error": "not found"})
            with open(path, "rb") as handle:
                data = handle.read()
            ctype = "font/woff2" if name.lower().endswith(".woff2") else "font/ttf"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "public, max-age=31536000, immutable")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)
            return
        if parsed.path == "/api/panel-config":
            qs = urllib.parse.parse_qs(parsed.query)
            server = str((qs.get("server") or [""])[0] or "").strip().rstrip("/")
            if not server:
                server = str(getattr(self.server, "default_server", "") or DEFAULT_SERVER).strip().rstrip("/")
            try:
                info = fetch_public_client_config(server, timeout=8.0)
                return self._send_json(200, {
                    "ok": True,
                    "panel_url": info["panel_url"],
                    "probe_token": info["token"],
                    "version": info["version"],
                })
            except Exception as exc:               # noqa: BLE001
                return self._send_json(200, {
                    "ok": False, "error": str(exc)[:200], "panel_url": server})
        if parsed.path == "/api/resources":
            qs = urllib.parse.parse_qs(parsed.query)
            settings = {
                str(k): str(v[0] if isinstance(v, list) and v else "")
                for k, v in qs.items()
            }
            with GEMINI_LOCK:
                browser_available = bool(GEMINI_INFO.get("browser"))
            try:
                RESOURCE_MONITOR.ensure_started()
                snap = RESOURCE_MONITOR.snapshot()
                report = resources.build_report(
                    snap, settings, browser_available=browser_available)
            except Exception as exc:               # noqa: BLE001
                return self._send_json(500, {"ok": False, "error": str(exc)[:200]})
            return self._send_json(200, report)
        if parsed.path in ("/api/identity", "/api/account/status"):
            ident = self._identity()
            data = public_identity(ident)
            data["devices"] = []
            if parsed.path.endswith("/status") and data["logged_in"]:
                try:
                    server = self._account_server()
                    res = _panel_account_call(
                        server, "/api/local/account/devices",
                        user_token=str(ident.get("account_token") or ""))
                    data["devices"] = res.get("devices") or []
                except Exception as exc:           # noqa: BLE001
                    data["devices_error"] = str(exc)[:180]
            return self._send_json(200, data)
        if parsed.path == "/api/state":
            with GEMINI_LOCK:
                gem = dict(GEMINI_INFO)
            snap = STATE.snapshot()
            snap["gemini"] = gem
            try:
                snap["identity"] = public_identity(self._identity())
            except Exception:                  # noqa: BLE001
                pass
            serv = dict(getattr(self.server, "runtime_info", {}) or {})
            snap["runtime"] = {
                "mode": serv.get("mode"),
                "mode_label": serv.get("mode_label"),
                "data_dir": serv.get("data_dir"),
                "version": serv.get("version"),
            }
            snap["update"] = update_snapshot()
            return self._send_json(200, snap)
        if parsed.path == "/api/update":
            return self._send_json(200, {"ok": True, "update": update_snapshot()})
        if parsed.path == "/api/settings":
            runtime = getattr(self.server, "runtime_info", {}) or {}
            data_dir = runtime.get("data_dir") or local_probe.default_data_dir()
            return self._send_json(200, {"ok": True, "settings": load_saved_settings(data_dir)})
        if parsed.path == "/api/previous":
            qs = urllib.parse.parse_qs(parsed.query)
            server = str((qs.get("server") or [""])[0] or "").strip().rstrip("/")
            token = str((qs.get("token") or [""])[0] or "").strip()
            client = str((qs.get("client") or [""])[0] or "").strip()[:64]
            network = str((qs.get("network") or [""])[0] or "").strip()
            with STATE.lock:
                creds = dict(STATE.creds)
                params = dict(STATE.params)
            if not server:
                server = str(creds.get("server") or params.get("server") or "").strip().rstrip("/")
            if not token:
                token = str(creds.get("token") or "")
            if not client:
                client = str(params.get("client") or "")
            if not network:
                network = str(params.get("network") or "")
            if not server or not _is_secure_update_url(server):
                return self._send_json(400, {"ok": False, "error": "آدرس پنل معتبر نیست"})
            if not client or not network:
                return self._send_json(200, {
                    "ok": True, "results": [], "summary": {}, "needs_profile": True,
                    "client": client, "network": network})
            same_server = creds.get("server") == server
            user = str(creds.get("user") or "admin") if same_server else "admin"
            password = str(creds.get("password") or "") if same_server else ""
            if not token and not password:
                return self._send_json(400, {"ok": False,
                                             "error": "کد دسترسی تست در دسترس نیست؛ اتصال را بررسی کنید"})
            account_token = self._account_token_for(server, client)
            if not account_token and same_server:
                account_token = str(creds.get("account_token") or "")
            query = "/api/local/results?only=success&client=%s&network=%s" % (
                urllib.parse.quote(client), urllib.parse.quote(network))
            try:
                res = local_probe.api_request(
                    server, query, user=user, password=password, token=token, timeout=60,
                    user_token=account_token)
            except Exception as exc:               # noqa: BLE001
                return self._send_json(502, {"ok": False,
                                             "error": "دریافت موفق‌های قبلی ناموفق بود: %s" % str(exc)[:180]})
            if not STATE.running:
                with STATE.lock:
                    STATE.creds = {"server": server, "token": token,
                                   "user": user, "password": password,
                                   "account_token": account_token}
                    merged = dict(STATE.params)
                    merged.update({"server": server, "client": client, "network": network})
                    if not merged.get("device_id"):
                        merged["device_id"] = str(creds.get("device_id") or "")
                    STATE.params = merged
            return self._send_json(200, {
                "ok": True,
                "results": res.get("results") or [],
                "summary": res.get("summary") or {},
                "profile": res.get("profile", ""),
                "client": client,
                "network": network,
            })
        if parsed.path in ("/api/link", "/api/qr"):
            qs = urllib.parse.parse_qs(parsed.query)
            tag = str((qs.get("tag") or [""])[0] or "").strip()
            with STATE.lock:
                creds = dict(STATE.creds)
                params = dict(STATE.params)
            creds = self._with_account_token(creds, params)
            if not creds.get("server"):
                return self._send_json(400, {"ok": False, "error": "ابتدا تست را شروع کنید یا موفق‌های قبلی را بارگذاری کنید"})
            if not tag:
                return self._send_json(400, {"ok": False, "error": "تگ کانفیگ مشخص نیست"})
            try:
                raw = _fetch_local_link(creds, params, tag)
            except Exception as exc:               # noqa: BLE001
                msg = str(exc)[:200]
                if "not found" in msg.lower():
                    msg = "کانفیگ در سرور پیدا نشد"
                return self._send_json(404, {"ok": False, "error": msg})
            if parsed.path == "/api/link":
                return self._send_json(200, {"ok": True, "tag": tag, "raw": raw})
            try:
                svg = make_qr_svg(raw)
            except Exception as exc:               # noqa: BLE001
                return self._send_json(500, {"ok": False, "error": str(exc)[:200]})
            safe = "".join(ch for ch in tag if ch.isalnum() or ch in "-_.")[:48] or "config"
            return self._send_svg(svg, "proxgate-%s.svg" % safe)
        if parsed.path == "/api/export-items":
            qs = urllib.parse.parse_qs(parsed.query)
            category = (qs.get("category") or ["connected"])[0]
            region = (qs.get("region") or [None])[0]
            with STATE.lock:
                creds = dict(STATE.creds)
                params = dict(STATE.params)
            creds = self._with_account_token(creds, params)
            if not creds.get("server"):
                return self._send_json(400, {"ok": False,
                                             "error": "ابتدا تست را شروع کنید یا موفق‌های قبلی را بارگذاری کنید"})
            try:
                res = _local_export_items(creds, params, category, region)
            except Exception as exc:               # noqa: BLE001
                return self._send_json(502, {"ok": False, "error": str(exc)[:240]})
            return self._send_json(200, res if isinstance(res, dict) else {"ok": False})
        if parsed.path == "/api/export-previous-all":
            with STATE.lock:
                creds = dict(STATE.creds)
                params = dict(STATE.params)
            creds = self._with_account_token(creds, params)
            if not creds.get("server"):
                return self._send_json(400, {"ok": False,
                                             "error": "ابتدا تست را شروع کنید یا موفق‌های قبلی را بارگذاری کنید"})
            buffer = io.BytesIO()
            try:
                with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
                    for fmt, suffix in (("plain", ".txt"), ("base64", "-sub.txt")):
                        res = _local_export(creds, params, "success", fmt)
                        zf.writestr("previous-successful" + suffix,
                                    res.get("content") or "")
            except Exception as exc:               # noqa: BLE001
                return self._send_json(502, {"ok": False, "error": str(exc)[:240]})
            return self._send_download(
                buffer.getvalue(), "proxgate-previous-successful.zip", "application/zip")
        if parsed.path == "/api/export":
            qs = urllib.parse.parse_qs(parsed.query)
            category = (qs.get("category") or ["connected"])[0]
            fmt = (qs.get("format") or ["base64"])[0]
            region = (qs.get("region") or [None])[0]
            with STATE.lock:
                creds = dict(STATE.creds)
                params = dict(STATE.params)
            creds = self._with_account_token(creds, params)
            if not creds.get("server"):
                return self._send_json(400, {"ok": False, "error": "ابتدا تست را شروع کنید"})
            try:
                res = _local_export(creds, params, category, fmt, region)
            except Exception as exc:               # noqa: BLE001
                return self._send_json(500, {"ok": False, "error": str(exc)})
            content = (res.get("content") or "").encode("utf-8")
            name = "proxgate-%s%s%s.txt" % (
                category, ("-" + str(region)) if region else "",
                "-sub" if fmt == "base64" else "")
            return self._send_download(content, name, "text/plain; charset=utf-8")
        if parsed.path == "/api/export-all":
            with STATE.lock:
                creds = dict(STATE.creds)
                params = dict(STATE.params)
            creds = self._with_account_token(creds, params)
            if not creds.get("server"):
                return self._send_json(400, {"ok": False, "error": "ابتدا تست را شروع کنید"})
            buffer = io.BytesIO()
            try:
                with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
                    for category in (*CATEGORIES, "success"):
                        for fmt, suffix in (("plain", ".txt"), ("base64", "-sub.txt")):
                            res = _local_export(creds, params, category, fmt)
                            zf.writestr(category + suffix, res.get("content") or "")
                    try:
                        info = local_probe.api_request(
                            creds["server"],
                            "/api/local/results?client=" + urllib.parse.quote(str(params.get("client") or ""))
                            + "&network=" + urllib.parse.quote(str(params.get("network") or "unknown")),
                            user=creds.get("user", ""), password=creds.get("password", ""),
                            token=creds.get("token", ""), timeout=60,
                            user_token=creds.get("account_token", ""))
                        regions = ((info.get("summary") or {}).get("regions") or {})
                    except Exception:              # noqa: BLE001
                        regions = {}
                    for region, count in sorted(regions.items()):
                        if not count:
                            continue
                        for fmt, suffix in (("plain", ".txt"), ("base64", "-sub.txt")):
                            res = _local_export(creds, params, "connected", fmt, region)
                            zf.writestr("connected-%s%s" % (region, suffix),
                                        res.get("content") or "")
            except Exception as exc:               # noqa: BLE001
                return self._send_json(500, {"ok": False, "error": str(exc)})
            return self._send_download(buffer.getvalue(), "proxgate-local-output.zip", "application/zip")
        if parsed.path in ("/api/proxy/catalog", "/api/proxy/export"):
            qs = urllib.parse.parse_qs(parsed.query)
            def q(name, default=""):
                return str((qs.get(name) or [default])[0] or default)
            try:
                server = q("server") or str(getattr(self.server, "default_server", DEFAULT_SERVER))
                auth = _resolve_proxy_auth(server, {
                    "token": q("token"), "user": q("user"), "password": q("password")})
                if not auth.get("account_token"):
                    token_client = q("client") or accounts.active_username(self._identity())
                    account_token = self._account_token_for(server, token_client)
                    if account_token:
                        auth["account_token"] = account_token
                if parsed.path == "/api/proxy/catalog":
                    forwarded = {}
                    for key in ("q", "kind", "status", "type", "source", "verified",
                                "sort", "profile", "limit", "offset", "client", "network"):
                        value = q(key)
                        if value:
                            forwarded[key] = value
                    upstream = "/api/local/proxies/catalog"
                    if forwarded:
                        upstream += "?" + urllib.parse.urlencode(forwarded)
                else:
                    forwarded = {}
                    for key in ("format", "scope", "kind", "source", "verified",
                                "client", "network", "profile"):
                        value = q(key)
                        if value:
                            forwarded[key] = value
                    forwarded["format"] = forwarded.get("format") or "tg"
                    forwarded["scope"] = forwarded.get("scope") or "local_ok"
                    upstream = "/api/local/proxies/export?" + urllib.parse.urlencode(forwarded)
                data = _proxy_api(auth, upstream, timeout=60)
                return self._send_json(200, data if isinstance(data, dict) else {"ok": True, "data": data})
            except ValueError as exc:
                return self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:           # noqa: BLE001
                return self._send_json(502, {"ok": False,
                                             "error": "درخواست پراکسی ناموفق بود: %s" % str(exc)[:200]})
        if parsed.path == "/api/proxy/state":
            snap = proxy_snapshot()
            snap["ok"] = True
            return self._send_json(200, snap)
        return self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self):                             # noqa: N802
        if not self._guard_request():
            return
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return self._send_json(415, {"ok": False, "error": "Content-Type must be application/json"})
        parsed = urllib.parse.urlsplit(self.path)
        body = self._read_json()
        if parsed.path in ("/api/account/register", "/api/account/login",
                           "/api/account/logout", "/api/identity/username",
                           "/api/identity/device-name"):
            try:
                server = self._account_server(body)
                ident = self._identity()
                if parsed.path in ("/api/account/register", "/api/account/login"):
                    username = str(body.get("username") or accounts.active_username(ident)).strip()
                    password = str(body.get("password") or "")
                    endpoint = ("/api/local/account/register"
                                if parsed.path.endswith("register") else "/api/local/account/login")
                    network = str(body.get("network") or "unknown")
                    guest_token = str(ident.get("guest_token") or "")
                    payload = {"username": username, "password": password,
                               "device_id": ident.get("device_id") or "",
                               "device_name": ident.get("device_name") or "",
                               "network": network}
                    if parsed.path.endswith("register"):
                        if not guest_token:
                            # Upgrade of an existing guest row requires proof of
                            # ownership; bind/retrieve it for this installation.
                            try:
                                g = _panel_account_call(
                                    server, "/api/local/account/guest", method="POST",
                                    body={"username": username,
                                          "device_id": ident.get("device_id") or "",
                                          "device_name": ident.get("device_name") or "",
                                          "network": network})
                                guest_token = str(g.get("guest_token") or "")
                                if guest_token:
                                    ident["guest_token"] = guest_token
                                    self._save_identity(ident, server=server)
                            except Exception:      # noqa: BLE001 — may already be registered
                                pass
                        if guest_token:
                            payload["guest_token"] = guest_token
                    resp = _panel_account_call(
                        server, endpoint, method="POST", body=payload)
                    ident["account_username"] = str(
                        (resp.get("user") or {}).get("username") or username)
                    ident["account_token"] = str(resp.get("token") or "")
                    ident["account_server"] = server
                    if parsed.path.endswith("register"):
                        ident["guest_token"] = ""
                    self._save_identity(ident, server=server)
                    return self._send_json(200, {
                        "ok": True, "identity": public_identity(ident),
                        "user": resp.get("user") or {},
                        "devices": resp.get("devices") or [],
                    })
                if parsed.path == "/api/account/logout":
                    if ident.get("account_token"):
                        try:
                            _panel_account_call(
                                server, "/api/local/account/logout", method="POST",
                                body={}, user_token=str(ident.get("account_token") or ""))
                        except Exception:          # noqa: BLE001
                            pass
                    old_account = str(ident.get("account_username") or "")
                    ident["account_username"] = ""
                    ident["account_token"] = ""
                    ident["account_server"] = ""
                    if (not ident.get("guest_username") or accounts.username_key(
                            str(ident.get("guest_username") or "")) == accounts.username_key(old_account)):
                        ident["guest_username"] = accounts.default_username()
                        ident["guest_token"] = ""
                    self._save_identity(ident, server=server)
                    return self._send_json(200, {"ok": True,
                                                 "identity": public_identity(ident)})
                if parsed.path == "/api/identity/username":
                    new_name = str(body.get("username") or body.get("new_username") or "").strip()
                    if ident.get("account_token") and ident.get("account_username"):
                        resp = _panel_account_call(
                            server, "/api/local/account/rename", method="POST",
                            body={"username": new_name},
                            user_token=str(ident.get("account_token") or ""))
                        ident["account_username"] = str(
                            (resp.get("user") or {}).get("username") or new_name)
                        ident["account_server"] = server
                    else:
                        network = str(body.get("network") or "unknown")
                        guest_token = str(ident.get("guest_token") or "")
                        if not guest_token and ident.get("guest_username"):
                            # Legacy identity without a guest token: bind one
                            # through the guest endpoint before renaming.
                            try:
                                g = _panel_account_call(
                                    server, "/api/local/account/guest", method="POST",
                                    body={"username": ident.get("guest_username") or "",
                                          "device_id": ident.get("device_id") or "",
                                          "device_name": ident.get("device_name") or "",
                                          "network": network})
                                guest_token = str(g.get("guest_token") or "")
                                if guest_token:
                                    ident["guest_token"] = guest_token
                            except Exception:      # noqa: BLE001
                                pass
                        resp = _panel_account_call(
                            server, "/api/local/account/guest/rename", method="POST",
                            body={"old_username": ident.get("guest_username") or "",
                                  "new_username": new_name,
                                  "guest_token": guest_token,
                                  "device_id": ident.get("device_id") or "",
                                  "device_name": ident.get("device_name") or "",
                                  "network": network})
                        ident["guest_username"] = str(
                            (resp.get("user") or {}).get("username") or new_name)
                        new_gt = str(resp.get("guest_token") or "")
                        if new_gt:
                            ident["guest_token"] = new_gt
                    self._save_identity(ident, server=server)
                    return self._send_json(200, {"ok": True,
                                                 "identity": public_identity(ident)})
                if parsed.path == "/api/identity/device-name":
                    new_device_name = accounts.normalize_device_name(
                        body.get("device_name") or "", fallback=ident.get("device_name") or "")
                    ident["device_name"] = new_device_name
                    if ident.get("account_token") and ident.get("account_username"):
                        try:
                            _panel_account_call(
                                server, "/api/local/account/device/rename", method="POST",
                                body={"device_id": ident.get("device_id") or "",
                                      "device_name": new_device_name},
                                user_token=str(ident.get("account_token") or ""))
                        except Exception:          # noqa: BLE001
                            pass
                    self._save_identity(ident, server=server)
                    return self._send_json(200, {"ok": True,
                                                 "identity": public_identity(ident)})
            except accounts.AccountError as exc:
                return self._send_json(400, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                return self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:               # noqa: BLE001
                return self._send_json(_account_http_status(exc),
                                       {"ok": False, "error": str(exc)[:240]})
        if parsed.path == "/api/start":
            with STATE.lock:
                if STATE.running:
                    return self._send_json(409, {"ok": False, "error": "یک تست در حال اجراست"})
            ident = self._identity()
            request_body = dict(body)
            if not request_body.get("username") and not request_body.get("client"):
                request_body["username"] = accounts.active_username(ident)
            if not request_body.get("device_id"):
                request_body["device_id"] = ident.get("device_id") or ""
            if not request_body.get("device_name"):
                request_body["device_name"] = ident.get("device_name") or ""
            requested = str(request_body.get("username") or request_body.get("client") or "").strip()
            if not str(request_body.get("account_token") or "").strip():
                account_token = self._account_token_for(
                    str(request_body.get("server") or "").strip().rstrip("/"), requested)
                if account_token:
                    request_body["account_token"] = account_token
            if not str(request_body.get("guest_token") or "").strip():
                request_body["guest_token"] = str(ident.get("guest_token") or "")
            try:
                params, creds = parse_start_request(request_body)
            except ValueError as exc:
                return self._send_json(400, {"ok": False, "error": str(exc)})
            if not creds.get("account_token"):
                try:
                    guest_resp = local_probe.api_request(
                        params["server"], "/api/local/account/guest",
                        user=creds["user"], password=creds["password"],
                        token=creds["token"], timeout=20, method="POST",
                        body={"username": params["username"],
                              "guest_token": str(creds.get("guest_token") or ""),
                              "device_id": params["device_id"],
                              "device_name": params["device_name"],
                              "network": params["network"]})
                    new_guest_token = str((guest_resp or {}).get("guest_token") or "")
                    if new_guest_token:
                        ident["guest_token"] = new_guest_token
                        self._save_identity(ident)
                        creds["guest_token"] = new_guest_token
                except Exception as exc:           # noqa: BLE001
                    status = _account_http_status(exc)
                    return self._send_json(status, {
                        "ok": False,
                        "error": "ثبت نام کاربری این دستگاه ناموفق بود: %s" % str(exc)[:220]})
            runtime = getattr(self.server, "runtime_info", {}) or {}
            request_body.setdefault("client", params["client"])
            save_saved_settings(runtime.get("data_dir") or local_probe.default_data_dir(),
                                request_body)
            STOP_EVENT.clear()
            STATE.update(running=True, phase="starting", message="در حال شروع…", error="",
                         results=[], done=0, total=0, summary={}, last_run=None,
                         params=params, creds=creds)
            thread = threading.Thread(target=run_job, args=(params, creds), daemon=True)
            thread.start()
            return self._send_json(200, {"ok": True})
        if parsed.path == "/api/stop":
            STOP_EVENT.set()
            return self._send_json(200, {"ok": True})
        if parsed.path == "/api/quit":
            def _shutdown_soon():
                time.sleep(0.25)
                STOP_EVENT.set()
                try:
                    self.server.shutdown()
                except Exception:                  # noqa: BLE001
                    pass

            threading.Thread(target=_shutdown_soon, daemon=True).start()
            return self._send_json(200, {"ok": True})
        if parsed.path == "/api/gemini-login":
            with GEMINI_LOCK:
                if GEMINI_INFO.get("checking"):
                    return self._send_json(409, {"ok": False, "error": "پنجرهٔ ورود از قبل باز است"})
            threading.Thread(target=gemini_login_worker, daemon=True).start()
            return self._send_json(200, {"ok": True})
        if parsed.path == "/api/update/check":
            runtime = getattr(self.server, "runtime_info", {}) or {}
            server = str(body.get("server") or "").strip()
            if not server:
                server = str(load_saved_settings(runtime.get("data_dir") or local_probe.default_data_dir()).get("server") or "")
            if not server:
                server = str(getattr(self.server, "default_server", DEFAULT_SERVER))
            if not _is_secure_update_url(server):
                return self._send_json(400, {"ok": False, "error": "آدرس پنل معتبر نیست"})
            started = start_update_check(server)
            if not started:
                return self._send_json(409, {"ok": False,
                                             "error": "بررسی یا به‌روزرسانی از قبل در حال انجام است",
                                             "update": update_snapshot()})
            return self._send_json(200, {"ok": True, "started": started, "update": update_snapshot()})
        if parsed.path == "/api/update/install":
            runtime = getattr(self.server, "runtime_info", {}) or {}
            snap = update_snapshot()
            server = str(body.get("server") or "").strip() or str(snap.get("server") or "")
            if not server:
                server = str(load_saved_settings(runtime.get("data_dir") or local_probe.default_data_dir()).get("server") or "")
            if not server:
                server = str(getattr(self.server, "default_server", DEFAULT_SERVER))
            ok, error = start_update_install(server, runtime, runtime.get("launch_args") or [])
            if not ok:
                return self._send_json(409, {"ok": False, "error": error, "update": update_snapshot()})
            return self._send_json(200, {"ok": True, "update": update_snapshot()})
        if parsed.path == "/api/proxy/start":
            with PROXY_LOCK:
                if PROXY_STATE.get("running"):
                    return self._send_json(409, {"ok": False, "error": "یک تست پراکسی در حال اجراست"})
            try:
                params, auth = parse_proxy_start_request(body)
                auth = _resolve_proxy_auth(auth["server"], auth)
                if not auth.get("account_token"):
                    account_token = self._account_token_for(auth["server"], params["client"])
                    if account_token:
                        auth["account_token"] = account_token
            except ValueError as exc:
                return self._send_json(400, {"ok": False, "error": str(exc)})
            except Exception as exc:           # noqa: BLE001
                return self._send_json(502, {"ok": False,
                                             "error": "دریافت دسترسی تست ناموفق بود: %s" % str(exc)[:200]})
            PROXY_STOP_EVENT.clear()
            with PROXY_LOCK:
                PROXY_STATE.update({
                    "running": True, "phase": "starting",
                    "message": "در حال شروع تست پراکسی‌ها…", "error": "",
                    "total": 0, "done": 0, "ok": 0, "tls_ok": 0,
                    "results": [], "params": params, "last_run": None,
                })
            threading.Thread(target=run_proxy_job, args=(params, auth), daemon=True).start()
            return self._send_json(200, {"ok": True})
        if parsed.path == "/api/proxy/stop":
            PROXY_STOP_EVENT.set()
            return self._send_json(200, {"ok": True})
        return self._send_json(404, {"ok": False, "error": "not found"})


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, default_server: str, default_client: str,
                 runtime_info: dict | None = None, identity: dict | None = None):
        super().__init__(address, handler)
        self.default_server = default_server
        self.default_client = default_client
        self.runtime_info = runtime_info or {}
        self.identity = dict(identity) if isinstance(identity, dict) else None
        self.identity_dir = str((self.runtime_info or {}).get("data_dir") or "")


def _relaunch_args(raw_args: list, host: str, port: int) -> list:
    """Command line for the relaunched process after an auto-update.

    The bound port (and host) is preserved and ``--no-browser`` is added so
    the existing browser tab reconnects to the same local URL by itself.
    """
    out: list = []
    skip_next = False
    for arg in raw_args:
        text = str(arg)
        if skip_next:
            skip_next = False
            continue
        if text in ("--host", "--port", "--apply-update", "--target", "--relaunch"):
            skip_next = True
            continue
        if (text in ("--no-browser", "--no-instance-lock")
                or text.startswith("--host=") or text.startswith("--port=")):
            continue
        out.append(text)
    out += ["--no-browser", "--host", str(host or "127.0.0.1"), "--port", str(int(port))]
    return out


def instance_key(data_dir: str) -> str:
    norm = os.path.normcase(os.path.abspath(data_dir or "."))
    return hashlib.sha1(norm.encode("utf-8")).hexdigest()[:16]


def acquire_instance_lock(data_dir: str):
    """Take a per-data-dir single-instance lock; None if already running."""
    if platform.system() == "Windows":
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
            kernel32.CreateMutexW.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            name = "Local\\ProxGateLocal-" + instance_key(data_dir)
            handle = kernel32.CreateMutexW(None, False, name)
            err = ctypes.get_last_error()
            if not handle:
                return None
            if err == 183:  # ERROR_ALREADY_EXISTS
                kernel32.CloseHandle(handle)
                return None
            return ("win", kernel32, handle)
        except Exception:                          # noqa: BLE001
            return ("noop", None, None)
    try:
        import fcntl
    except ImportError:
        return ("noop", None, None)
    handle = None
    try:
        os.makedirs(data_dir, exist_ok=True)
        handle = open(os.path.join(data_dir, ".instance.lock"), "a+")
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return ("posix", handle, handle)
    except OSError:
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass
        return None


def release_instance_lock(lock) -> None:
    if not lock:
        return
    kind = lock[0]
    try:
        if kind == "win":
            lock[1].CloseHandle(lock[2])
        elif kind == "posix":
            import fcntl

            fcntl.flock(lock[2].fileno(), fcntl.LOCK_UN)
            lock[2].close()
    except Exception:                              # noqa: BLE001
        pass


def _instance_info_path(data_dir: str) -> str:
    return os.path.join(data_dir, "instance.json")


def read_instance_info(data_dir: str) -> dict:
    try:
        with open(_instance_info_path(data_dir), encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_instance_info(data_dir: str, info: dict) -> None:
    try:
        os.makedirs(data_dir, exist_ok=True)
        path = _instance_info_path(data_dir)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(info, handle, ensure_ascii=False)
        os.replace(tmp, path)
    except OSError:
        pass


def clear_instance_info(data_dir: str, pid: int | None = None) -> None:
    info = read_instance_info(data_dir)
    if pid is not None and info.get("pid") not in (None, pid):
        return
    try:
        os.remove(_instance_info_path(data_dir))
    except OSError:
        pass


def existing_instance_url(data_dir: str, wait_s: float = 2.0) -> str:
    deadline = time.time() + max(0.0, wait_s)
    while True:
        info = read_instance_info(data_dir)
        host = str(info.get("host") or "127.0.0.1")
        try:
            port = int(info.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if port > 0:
            return "http://%s:%d/" % (host, port)
        if time.time() >= deadline:
            return ""
        time.sleep(0.1)


def main(argv=None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if "--apply-update" in raw_args:
        return _apply_update_cli(raw_args)
    # Windowed PyInstaller builds have no console: sys.stdout/stderr are None,
    # which makes print() raise. Redirect them to devnull so helpers using
    # print (e.g. local_probe.gemini_login) keep working.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    parser = argparse.ArgumentParser(prog="ProxGateLocal")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--server", default=DEFAULT_SERVER)
    parser.add_argument("--client", default=None)
    parser.add_argument("--data-dir", default=None,
                        help="override the portable/installed data directory")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("--no-update-check", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--no-instance-lock", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(raw_args)
    if args.version:
        print("ProxGateLocal %s" % app_version())
        return 0
    if not _is_loopback_host(args.host):
        try:
            print("ProxGateLocal refuses to bind a non-loopback host: %s" % args.host,
                  file=sys.stderr)
        except Exception:                          # noqa: BLE001
            pass
        return 2
    runtime = resolve_runtime(args.data_dir)
    runtime["launch_args"] = list(raw_args)
    data_dir = runtime.get("data_dir") or local_probe.default_data_dir()
    cleanup_update_files(data_dir)
    lock = None
    if not args.no_instance_lock:
        lock = acquire_instance_lock(data_dir)
        if lock is None:
            url = existing_instance_url(data_dir)
            if url:
                try:
                    print("ProxGate Local is already running -> %s" % url, flush=True)
                except Exception:              # noqa: BLE001
                    pass
                if not args.no_browser:
                    webbrowser.open(url)
            return 0
    try:
        if not args.no_update_check:
            saved_server = load_saved_settings(data_dir).get("server") or args.server
            threading.Thread(target=_auto_update_loop,
                             args=(str(saved_server), data_dir), daemon=True).start()
        identity = accounts.load_identity(data_dir)
        client_name = args.client or accounts.active_username(identity)
        try:
            server = LocalServer((args.host, args.port), LocalHandler,
                                 default_server=args.server, default_client=client_name,
                                 runtime_info=runtime, identity=identity)
        except OSError:
            server = LocalServer((args.host, 0), LocalHandler,
                                 default_server=args.server, default_client=client_name,
                                 runtime_info=runtime, identity=identity)
        port = server.server_address[1]
        runtime["launch_args"] = _relaunch_args(raw_args, args.host, port)
        write_instance_info(data_dir, {"pid": os.getpid(), "host": args.host,
                                       "port": port, "url": "http://%s:%d/" % (args.host, port)})
        refresh_gemini_info()
        try:
            RESOURCE_MONITOR.ensure_started()
        except Exception:                      # noqa: BLE001
            pass
        url = "http://%s:%d/" % (args.host, port)
        try:
            print("ProxGate Local Tester %s (%s: %s) -> %s" % (
                runtime.get("version"), runtime.get("mode"), runtime.get("data_dir"), url), flush=True)
        except Exception:                      # noqa: BLE001
            pass
        if not args.no_browser:
            threading.Timer(0.4, lambda: webbrowser.open(url)).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            STOP_EVENT.set()
            server.server_close()
    finally:
        clear_instance_info(data_dir, os.getpid())
        release_instance_lock(lock)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
