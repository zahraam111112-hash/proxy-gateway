"""User accounts for optional cross-device sync (stdlib only).

Normal use stays in guest mode: each installation gets a default username
and results are stored under that username + network. Setting a password
(register) turns the username into an account: the same username/password can
then be used on a phone or another PC, all devices log into the same profile
and see the shared successful-config list.

Passwords are never stored: PBKDF2-HMAC-SHA256 with a random salt. Sessions
are random bearer tokens whose SHA-256 hash is kept in SQLite until expiry.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import unicodedata

MIN_USERNAME = 3
MAX_USERNAME = 32
MIN_PASSWORD = 6
MAX_PASSWORD = 128
PBKDF2_ITERATIONS = 120_000
SESSION_TTL_DAYS = 30

_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class AccountError(ValueError):
    """Invalid account input or operation."""


class UsernameTaken(AccountError):
    """The requested username already belongs to another account."""


class AuthError(AccountError):
    """A session token or supplied credentials are not valid."""


def _clean_username(value) -> str:
    raw = unicodedata.normalize("NFKC", str(value or "")).strip()
    return raw


def username_key(value) -> str:
    return _clean_username(value).casefold()


def validate_username(value) -> str:
    raw = _clean_username(value)
    if not (MIN_USERNAME <= len(raw) <= MAX_USERNAME):
        raise AccountError(
            "نام کاربری باید بین %d تا %d نویسه باشد" % (MIN_USERNAME, MAX_USERNAME))
    if not raw[0].isalnum():
        raise AccountError("نام کاربری باید با حرف یا عدد شروع شود")
    for ch in raw:
        if not (ch.isalnum() or ch in "_.-"):
            raise AccountError(
                "در نام کاربری فقط حروف، ارقام و _ . - مجاز است")
    return raw


def validate_password(value) -> str:
    raw = str(value or "")
    if len(raw) < MIN_PASSWORD:
        raise AccountError("رمز عبور باید حداقل %d نویسه باشد" % MIN_PASSWORD)
    if len(raw) > MAX_PASSWORD:
        raise AccountError("رمز عبور بیش از حد طولانی است")
    if not raw.strip():
        raise AccountError("رمز عبور نمی‌تواند فقط فاصله باشد")
    return raw


def normalize_device_id(value, fallback_seed: str = "") -> str:
    raw = str(value or "").strip()
    if raw:
        if _DEVICE_ID_RE.match(raw):
            return raw
        # Accept arbitrary device names/labels by hashing to a stable id.
        seed = fallback_seed or raw
        return "dev-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    seed = fallback_seed or "device"
    return "dev-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]


def normalize_device_name(value, fallback: str = "") -> str:
    raw = unicodedata.normalize("NFKC", str(value or "")).strip()
    raw = " ".join(raw.split())
    if not raw:
        raw = str(fallback or "دستگاه").strip() or "دستگاه"
    return raw[:64]


def default_username() -> str:
    """A fresh default username for a new installation (always unique-ish)."""
    return "user-" + secrets.token_hex(3)


def new_device_id() -> str:
    return "dev-" + secrets.token_hex(6)


_IDENTITY_FILE = "identity.json"


def empty_identity() -> dict:
    host = ""
    try:
        host = platform.node() or ""
    except Exception:                              # noqa: BLE001
        host = ""
    return {
        "guest_username": default_username(),
        "device_id": new_device_id(),
        "device_name": normalize_device_name(host, fallback="دستگاه"),
        "account_username": "",
        "account_token": "",
        "account_server": "",
        "guest_token": "",
    }


def identity_path(data_dir: str) -> str:
    return os.path.join(str(data_dir), _IDENTITY_FILE)


def load_identity(data_dir: str) -> dict:
    """Load (or create) the per-installation default username/device identity."""
    path = identity_path(data_dir)
    ident = empty_identity()
    try:
        with open(path, encoding="utf-8") as handle:
            saved = json.load(handle)
        if isinstance(saved, dict):
            for key in ("guest_username", "device_id", "device_name",
                        "account_username", "account_token", "account_server",
                        "guest_token"):
                if isinstance(saved.get(key), str):
                    ident[key] = saved[key]
    except (OSError, ValueError):
        saved = None
    if not ident["guest_username"]:
        ident["guest_username"] = default_username()
    if not ident["device_id"]:
        ident["device_id"] = new_device_id()
    if not ident["device_name"]:
        ident["device_name"] = normalize_device_name("", fallback="دستگاه")
    if saved is None or saved != ident:
        save_identity(data_dir, ident)
    return ident


def save_identity(data_dir: str, ident: dict) -> dict:
    path = identity_path(data_dir)
    clean = empty_identity()
    for key in clean:
        if isinstance(ident.get(key), str):
            clean[key] = ident[key]
    os.makedirs(str(data_dir), exist_ok=True)
    tmp = path + ".tmp"
    flags = 0o600
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, flags)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(clean, handle, ensure_ascii=False, indent=2)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return clean


def active_username(ident: dict) -> str:
    if ident.get("account_token") and ident.get("account_username"):
        return str(ident["account_username"])
    return str(ident.get("guest_username") or "")


def hash_password(password: str, *, salt: bytes | None = None,
                  iterations: int = PBKDF2_ITERATIONS) -> tuple[str, str, int]:
    raw = validate_password(password)
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", raw.encode("utf-8"), salt, int(iterations))
    return digest.hex(), salt.hex(), int(iterations)


def verify_password(password: str, password_hash: str, salt_hex: str,
                    iterations: int) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(password_hash)
        iterations = max(1, int(iterations))
    except (TypeError, ValueError):
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", str(password or "").encode("utf-8"), salt, iterations)
    return hmac.compare_digest(digest, expected)


def new_session_token() -> str:
    return secrets.token_urlsafe(32)

def new_guest_token() -> str:
    """Opaque proof-of-ownership token for an unregistered guest profile."""
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()
