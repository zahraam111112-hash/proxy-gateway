"""Persistent state for the management panel, backed by SQLite.

The state used to live in two large JSON files (status.json + candidates.json)
that were rewritten in full on every change. They are now normalised into a
small SQLite database (``state.db`` next to the legacy files):

* ``meta``            — small JSON sections (pool, history, blacklist, sources,
                        cf_ips, pool_raw, last_error, ...)
* ``candidates``       — harvested raw links, diff-updated per cycle
* ``server_tests``     — per-tag server test memory (up to 10k entries)
* ``local_clients``    — one row per device+network profile
* ``local_results``    — one row per (profile, tag) result

Only changed rows are written in each transaction, with WAL + NORMAL sync, so
a cycle updates tens of rows instead of rewriting a ~500KB JSON document.
On first start the legacy JSON files are migrated once and left untouched.
"""
from __future__ import annotations

import copy
import hmac
import json
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone

from . import accounts
from . import geo
from .telegram_proxy import test_working as proxy_test_working
from . import networks

logger = logging.getLogger("proxgate.store")

DEFAULT_STATE: dict = {
    "version": 1,
    "updated_at": None,
    "history": [],
    "last_cycle": None,
    "pool": {"singbox": [], "xray": []},
    "blacklist": [],
    "sources": [],
    "last_error": None,
    "cf_ips": [],
    "cf_scanned_at": None,
    "pool_raw": {},
    "local_results": {},
    "local_clients": {},
    "local_last_run": None,
    "server_tests": {},
    "source_yield": {"sources": {}, "schemes": {}, "updated_at": None},
}

HISTORY_LIMIT = 50
_BIG_KEYS = ("server_tests", "local_clients", "local_results")

_INIT_LOCK = threading.Lock()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def local_result_connected(entry: dict) -> bool:
    """Whether stored local evidence proves a usable tunnel.

    ``ok`` alone only means a tiny probe (often generate_204) got a 2xx; that
    is reachability, not working internet. ``connected`` requires a completed
    speed sample. Older agents did not send ``speed_ok``; for those only fall
    back to their explicit ``connected`` flag. A result that explicitly says
    ``speed_ok: false`` is never connected, even if a stale client marked it so.
    """
    if not isinstance(entry, dict) or entry.get("connected") is not True:
        return False
    return entry.get("speed_ok") is not False


def local_result_stable(entry: dict) -> bool:
    """Whether stored local evidence proves repeatable, real data transfer.

    The old classifier labelled any config with a few downloaded bytes as
    stable even when the speed sample never completed (e.g. 8-40 KiB then a
    stall). Requiring both flags excludes those ping-only results from exports
    and counters, including entries already persisted by older versions.
    """
    if not isinstance(entry, dict):
        return False
    return bool(entry.get("stable")) and entry.get("speed_ok") is True


GOOD_MIN_SPEED_MBPS = 1.0
GOOD_MIN_SAMPLE_BYTES = 262144


def local_result_good(entry: dict) -> bool:
    """Strict quality tier: connected + fast payload + a second full sample.

    ``good`` is recorded by the local agent only after the first speed sample
    proved >= 1.0 Mbps, a second independent >= 256 KiB payload sample also
    completed at >= 1.0 Mbps, all stability probes succeeded and latency
    jitter stayed low. Old/stale entries cannot qualify by accident.
    """
    if not isinstance(entry, dict):
        return False
    if not local_result_connected(entry):
        return False
    if entry.get("good") is not True or entry.get("good_cycle2_ok") is not True:
        return False
    speed = entry.get("speed_mbps")
    good_speed = entry.get("good_speed_mbps", speed)
    try:
        speed_val = float(speed if speed is not None else 0)
        good_val = float(good_speed if good_speed is not None else 0)
    except (TypeError, ValueError):
        return False
    try:
        good_bytes = int(entry.get("good_sample_bytes") or 0)
    except (TypeError, ValueError):
        good_bytes = 0
    jitter = entry.get("stability_jitter_ms")
    try:
        jitter_val = float(jitter) if jitter is not None else None
    except (TypeError, ValueError):
        jitter_val = None
    return bool(speed_val >= GOOD_MIN_SPEED_MBPS
                and good_val >= GOOD_MIN_SPEED_MBPS
                and good_bytes >= GOOD_MIN_SAMPLE_BYTES
                and jitter_val is not None and jitter_val <= 500.0)


def atomic_write_json(path: str, data: dict, *, compact: bool = False) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as handle:
        if compact:
            json.dump(data, handle, ensure_ascii=False, separators=(",", ":"))
        else:
            json.dump(data, handle, indent=2, ensure_ascii=False)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def _dumps(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _loads(text, default=None):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


class Store:
    def __init__(self, path: str):
        self.path = path
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        self._legacy_state_path = path
        self._candidates_path = os.path.join(directory, "candidates.json")
        stem = os.path.splitext(os.path.abspath(path))[0]
        self._db_path = stem + ".db"
        self._lock = threading.RLock()
        self._db: sqlite3.Connection | None = None
        self._candidates: list[dict] = []
        self._meta_cache: dict = {}
        self._proxies: dict[str, dict] = {}
        self._proxy_local: dict[str, dict] = {}
        self._open_db()
        self._state = self._load_state()
        self._load_big_state()

    # -- sqlite plumbing ----------------------------------------------

    def _open_db(self) -> None:
        if self._db is not None:
            return
        try:
            db = sqlite3.connect(self._db_path, check_same_thread=False, timeout=30.0)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA busy_timeout=30000")
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS candidates ("
                    "tag TEXT PRIMARY KEY, raw TEXT NOT NULL, ord INTEGER NOT NULL)")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS server_tests ("
                    "tag TEXT PRIMARY KEY, data TEXT NOT NULL, epoch REAL, status TEXT)")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS local_clients ("
                    "profile_key TEXT PRIMARY KEY, data TEXT NOT NULL, epoch REAL)")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS local_results ("
                    "profile_key TEXT NOT NULL, tag TEXT NOT NULL, data TEXT NOT NULL, "
                    "epoch REAL, PRIMARY KEY (profile_key, tag))")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS proxies ("
                    "id TEXT PRIMARY KEY, data TEXT NOT NULL, epoch REAL)")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS proxy_local_results ("
                    "profile_key TEXT NOT NULL, proxy_id TEXT NOT NULL, data TEXT NOT NULL, "
                    "epoch REAL, PRIMARY KEY (profile_key, proxy_id))")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS users ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "username TEXT NOT NULL, "
                    "username_key TEXT NOT NULL UNIQUE, "
                    "password_hash TEXT NOT NULL DEFAULT '', "
                    "salt TEXT NOT NULL DEFAULT '', "
                    "iterations INTEGER NOT NULL DEFAULT 0, "
                    "is_registered INTEGER NOT NULL DEFAULT 0, "
                    "guest_token_hash TEXT NOT NULL DEFAULT '', "
                    "created_at TEXT NOT NULL, "
                    "updated_at TEXT NOT NULL)")
                cols = {row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()}
                if "guest_token_hash" not in cols:
                    db.execute("ALTER TABLE users ADD COLUMN guest_token_hash TEXT NOT NULL DEFAULT ''")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS user_devices ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "user_id INTEGER NOT NULL, "
                    "device_id TEXT NOT NULL, "
                    "device_name TEXT NOT NULL, "
                    "created_at TEXT NOT NULL, "
                    "last_seen_at TEXT NOT NULL, "
                    "last_network TEXT NOT NULL DEFAULT '', "
                    "UNIQUE(user_id, device_id))")
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_user_devices_user "
                    "ON user_devices(user_id)")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS user_sessions ("
                    "token_hash TEXT PRIMARY KEY, "
                    "user_id INTEGER NOT NULL, "
                    "device_id TEXT NOT NULL DEFAULT '', "
                    "created_at TEXT NOT NULL, "
                    "expires_at REAL NOT NULL, "
                    "last_used_at REAL NOT NULL)")
                db.execute(
                    "CREATE INDEX IF NOT EXISTS idx_user_sessions_user "
                    "ON user_sessions(user_id)")
            self._db = db
        except sqlite3.Error as exc:
            logger.warning("sqlite open failed (%s); using in-memory state", exc)
            self._db = None

    def close(self) -> None:
        with self._lock:
            if self._db is not None:
                try:
                    self._db.close()
                except sqlite3.Error:
                    pass
                self._db = None

    def __del__(self):  # pragma: no cover - best effort cleanup
        try:
            self.close()
        except Exception:
            pass

    # -- legacy migration / load --------------------------------------

    def _read_legacy_state(self) -> dict | None:
        try:
            with open(self._legacy_state_path, encoding="utf-8") as handle:
                loaded = json.load(handle)
        except (OSError, ValueError):
            return None
        return loaded if isinstance(loaded, dict) else None

    def _read_legacy_candidates(self) -> list[dict]:
        try:
            with open(self._candidates_path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return []
        items = data.get("items") if isinstance(data, dict) else data
        if not isinstance(items, list):
            return []
        out = []
        for item in items:
            if isinstance(item, dict) and isinstance(item.get("tag"), str) and isinstance(item.get("raw"), str):
                out.append({"tag": item["tag"], "raw": item["raw"]})
        return out

    def _load_state(self) -> dict:
        state = copy.deepcopy(DEFAULT_STATE)
        if self._db is not None:
            try:
                row = self._db.execute("SELECT value FROM meta WHERE key='core'").fetchone()
            except sqlite3.Error:
                row = None
            if row is not None:
                loaded = _loads(row[0], None)
                if isinstance(loaded, dict):
                    for key, default in DEFAULT_STATE.items():
                        if key in _BIG_KEYS:
                            continue
                        value = loaded.get(key)
                        if isinstance(default, dict):
                            if isinstance(value, dict):
                                state[key] = value
                        elif isinstance(default, list):
                            if isinstance(value, list):
                                state[key] = value
                        elif key in loaded:
                            state[key] = value
                    return state
        # First start on this database: migrate legacy status.json if present.
        legacy = self._read_legacy_state()
        legacy_candidates: list[dict] = []
        if legacy is not None:
            for key, default in DEFAULT_STATE.items():
                value = legacy.get(key)
                if isinstance(default, dict):
                    if isinstance(value, dict):
                        state[key] = {**default, **value}
                elif isinstance(default, list):
                    if isinstance(value, list):
                        state[key] = value
                else:
                    state[key] = value
            legacy_candidates = self._read_legacy_candidates()
        if self._db is not None:
            with self._lock:
                self._state = state
                self._candidates = legacy_candidates
                try:
                    self._persist_core_locked()
                    self._persist_candidates_replace_locked(legacy_candidates)
                    self._persist_big_all_locked()
                except sqlite3.Error as exc:
                    logger.warning("legacy migration write failed: %s", exc)
        else:
            self._candidates = legacy_candidates
        return state

    def _load_big_state(self) -> None:
        state = self._state
        if self._db is None:
            return
        try:
            tests = {}
            for tag, data in self._db.execute("SELECT tag, data FROM server_tests"):
                obj = _loads(data, None)
                if isinstance(obj, dict):
                    tests[tag] = obj
            state["server_tests"] = tests

            clients: dict = {}
            for key, data in self._db.execute("SELECT profile_key, data FROM local_clients"):
                obj = _loads(data, None)
                if isinstance(obj, dict):
                    obj.setdefault("profile", key)
                    obj.setdefault("results", {})
                    clients[key] = obj
            for key, tag, data in self._db.execute("SELECT profile_key, tag, data FROM local_results"):
                obj = _loads(data, None)
                if not isinstance(obj, dict):
                    continue
                client = clients.get(key)
                if client is None:
                    client = {"client": key, "network": "unknown", "profile": key,
                              "updated_at": None, "last_run": None, "results": {}}
                    clients[key] = client
                client.setdefault("results", {})[tag] = obj
            state["local_clients"] = clients
            if clients:
                latest = max(
                    clients.values(),
                    key=lambda c: float(((c.get("last_run") or {}).get("epoch")) or 0),
                )
                state["local_results"] = copy.deepcopy(latest.get("results") or {})
                state["local_last_run"] = copy.deepcopy(latest.get("last_run"))
            else:
                state["local_results"] = {}
                state["local_last_run"] = None

            rows = self._db.execute("SELECT tag, raw FROM candidates ORDER BY ord ASC").fetchall()
            self._candidates = [{"tag": tag, "raw": raw} for tag, raw in rows]

            for key, value in self._db.execute("SELECT key, value FROM meta WHERE key != 'core'"):
                self._meta_cache[key] = _loads(value, None)
            proxies: dict[str, dict] = {}
            for pid, data in self._db.execute("SELECT id, data FROM proxies"):
                obj = _loads(data, None)
                if isinstance(obj, dict):
                    proxies[pid] = obj
            self._proxies = proxies
            proxy_local: dict[str, dict] = {}
            for profile_key, pid, data in self._db.execute(
                    "SELECT profile_key, proxy_id, data FROM proxy_local_results"):
                obj = _loads(data, None)
                if isinstance(obj, dict):
                    proxy_local.setdefault(profile_key, {})[pid] = obj
            self._proxy_local = proxy_local
        except sqlite3.Error as exc:
            logger.warning("sqlite load failed: %s", exc)

    # -- persistence helpers ------------------------------------------

    def _persist_core_locked(self) -> None:
        now = _now_iso()
        self._state["updated_at"] = now
        if self._db is None:
            return
        core = {k: v for k, v in self._state.items() if k not in _BIG_KEYS}
        try:
            with self._db:
                self._db.execute(
                    "INSERT OR REPLACE INTO meta(key, value) VALUES('core', ?)",
                    (_dumps(core),),
                )
        except sqlite3.Error as exc:
            # A full/read-only disk must not crash the gateway cycle.
            logger.warning("state core save failed: %s", exc)

    def _persist_server_tests_locked(self, updates: dict | None, *, replace_all: bool) -> None:
        if self._db is None:
            return
        tests = self._state.get("server_tests") or {}
        try:
            with self._db:
                if replace_all:
                    self._db.execute("DELETE FROM server_tests")
                    self._db.executemany(
                        "INSERT INTO server_tests(tag, data, epoch, status) VALUES(?, ?, ?, ?)",
                        [
                            (tag, _dumps(rec), float(rec.get("epoch") or 0), str(rec.get("status") or ""))
                            for tag, rec in tests.items() if isinstance(rec, dict)
                        ],
                    )
                else:
                    rows = []
                    for tag in (updates or {}):
                        rec = tests.get(tag)
                        if isinstance(rec, dict):
                            rows.append((tag, _dumps(rec), float(rec.get("epoch") or 0),
                                         str(rec.get("status") or "")))
                    if rows:
                        self._db.executemany(
                            "INSERT OR REPLACE INTO server_tests(tag, data, epoch, status) "
                            "VALUES(?, ?, ?, ?)", rows)
        except sqlite3.Error as exc:
            logger.warning("server_tests save failed: %s", exc)

    def _persist_candidates_replace_locked(self, items: list[dict]) -> None:
        if self._db is None:
            return
        try:
            with self._db:
                self._db.execute("DELETE FROM candidates")
                self._db.executemany(
                    "INSERT INTO candidates(tag, raw, ord) VALUES(?, ?, ?)",
                    [(item["tag"], item["raw"], idx) for idx, item in enumerate(items)],
                )
        except sqlite3.Error as exc:
            logger.warning("candidates save failed: %s", exc)

    def _persist_candidates_diff_locked(self, items: list[dict]) -> None:
        if self._db is None:
            return
        old = {item["tag"]: item.get("raw") for item in self._candidates}
        old_order = [item["tag"] for item in self._candidates]
        new = {item["tag"]: item["raw"] for item in items}
        removed = [tag for tag in old if tag not in new]
        changed = [
            (tag, raw, idx)
            for idx, (tag, raw) in enumerate(new.items())
            if old.get(tag) != raw
        ]
        reordered = old_order != [tag for tag in new if tag in old]
        try:
            with self._db:
                if removed:
                    self._db.executemany("DELETE FROM candidates WHERE tag = ?",
                                         [(tag,) for tag in removed])
                if changed:
                    self._db.executemany(
                        "INSERT OR REPLACE INTO candidates(tag, raw, ord) VALUES(?, ?, ?)",
                        changed,
                    )
                if changed or removed or reordered:
                    self._db.executemany(
                        "UPDATE candidates SET ord = ? WHERE tag = ?",
                        [(idx, tag) for idx, tag in enumerate(new)],
                    )
        except sqlite3.Error as exc:
            logger.warning("candidates save failed: %s", exc)

    def _persist_local_client_locked(self, profile_key: str) -> None:
        if self._db is None:
            return
        client = (self._state.get("local_clients") or {}).get(profile_key)
        if not isinstance(client, dict):
            return
        meta = {k: v for k, v in client.items() if k != "results"}
        epoch = float((meta.get("last_run") or {}).get("epoch") or 0)
        try:
            with self._db:
                self._db.execute(
                    "INSERT OR REPLACE INTO local_clients(profile_key, data, epoch) VALUES(?, ?, ?)",
                    (profile_key, _dumps(meta), epoch),
                )
        except sqlite3.Error as exc:
            logger.warning("local_clients save failed: %s", exc)

    def _persist_local_results_locked(self, profile_key: str, changed: dict | None = None,
                                      *, replace_all: bool = False) -> None:
        if self._db is None:
            return
        client = (self._state.get("local_clients") or {}).get(profile_key) or {}
        results = client.get("results") or {}
        try:
            with self._db:
                if replace_all:
                    self._db.execute("DELETE FROM local_results WHERE profile_key = ?", (profile_key,))
                    self._db.executemany(
                        "INSERT INTO local_results(profile_key, tag, data, epoch) VALUES(?, ?, ?, ?)",
                        [
                            (profile_key, tag, _dumps(entry),
                             float(entry.get("tested_epoch") or 0))
                            for tag, entry in results.items() if isinstance(entry, dict)
                        ],
                    )
                else:
                    rows = []
                    for tag in (changed or {}):
                        entry = results.get(tag)
                        if isinstance(entry, dict):
                            rows.append((profile_key, tag, _dumps(entry),
                                         float(entry.get("tested_epoch") or 0)))
                    if rows:
                        self._db.executemany(
                            "INSERT OR REPLACE INTO local_results(profile_key, tag, data, epoch) "
                            "VALUES(?, ?, ?, ?)", rows)
        except sqlite3.Error as exc:
            logger.warning("local_results save failed: %s", exc)

    def _persist_big_all_locked(self) -> None:
        if self._db is None:
            return
        self._persist_server_tests_locked(None, replace_all=True)
        for key in list((self._state.get("local_clients") or {})):
            self._persist_local_client_locked(key)
            self._persist_local_results_locked(key, replace_all=True)

    def _save_locked(self) -> None:
        self._persist_core_locked()

    def snapshot(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._state)

    # -- cycles --------------------------------------------------------

    def record_cycle(self, result, *, started_at: str, duration_s: float,
                     swap_ok: bool | None, xray_swap_ok: bool | None = None) -> dict:
        entry = {
            "at": _now_iso(),
            "epoch": round(time.time(), 3),
            "started_at": started_at,
            "duration_s": round(float(duration_s), 1),
            "sources_ok": result.sources_ok,
            "sources_failed": result.sources_failed,
            "links": result.links,
            "tested": result.tested,
            "working": result.working,
            "blacklisted": getattr(result, "blacklisted", 0),
            "skipped_dead": getattr(result, "skipped_dead", 0),
            "precheck_dead": getattr(result, "precheck_dead", 0),
            "cached_ok": getattr(result, "cached_ok", 0),
            "new_dead": getattr(result, "new_dead", 0),
            "rescue_tested": getattr(result, "rescue_tested", 0),
            "rescued": getattr(result, "rescued", 0),
            "written": bool(result.written),
            "xray_written": bool(result.xray_written),
            "swap_ok": swap_ok,
            "xray_swap_ok": xray_swap_ok,
            "problems": list(getattr(result, "problems", [])[:5]),
        }
        with self._lock:
            self._state["last_cycle"] = entry
            self._state["last_error"] = None
            self._state["history"] = [entry, *self._state.get("history", [])][:HISTORY_LIMIT]
            self._state["sources"] = list(getattr(result, "source_reports", []))
            pool = self._state.setdefault("pool", {"singbox": [], "xray": []})
            if result.written and swap_ok is not False:
                pool["singbox"] = list(getattr(result, "singbox_meta", []))
            if result.xray_written and xray_swap_ok is not False:
                pool["xray"] = list(getattr(result, "xray_meta", []))
            cf_ips = list(getattr(result, "cf_ips", []) or [])
            if cf_ips:
                self._state["cf_ips"] = cf_ips
                self._state["cf_scanned_at"] = _now_iso()
            harvest = list(getattr(result, "harvest", []) or [])
            if harvest:
                clean_harvest = [
                    {"tag": str(i.get("tag")), "raw": str(i.get("raw"))}
                    for i in harvest
                    if isinstance(i, dict) and i.get("tag") and i.get("raw")
                ][:10000]
                self._persist_candidates_diff_locked(clean_harvest)
                self._candidates = clean_harvest
            pool_raw = dict(getattr(result, "pool_raw", {}) or {})
            if pool_raw and result.written and swap_ok is not False:
                self._state["pool_raw"] = pool_raw
            harvest_tags = {item["tag"] for item in clean_harvest} if harvest and clean_harvest else set()
            updates = list(getattr(result, "server_updates", []) or [])
            pruned_all = False
            changed_tags: dict = {}
            if updates:
                tests = self._state.setdefault("server_tests", {})
                for update in updates:
                    if not isinstance(update, dict):
                        continue
                    tag = str(update.get("tag") or "").strip()
                    if not tag:
                        continue
                    record = copy.deepcopy(update)
                    record.pop("tag", None)
                    old = tests.get(tag) if isinstance(tests.get(tag), dict) else {}
                    if not record.get("country") and old.get("country"):
                        record["country"] = old.get("country", "")
                        record["colo"] = old.get("colo", "")
                        record["region"] = old.get("region") or geo.region_for(record["country"])
                    if record.get("status") == "ok":
                        record["region"] = record.get("region") or geo.region_for(record.get("country"))
                    else:
                        record.pop("raw", None)
                        record["region"] = "unknown"
                        record["country"] = ""
                        record["colo"] = ""
                    tests[tag] = record
                    changed_tags[tag] = record
                # Bound memory: once the memory is large, drop records that
                # are neither in the current harvest nor in the published pool.
                if harvest_tags and len(tests) > 5000:
                    keep_tags = harvest_tags | set(self._state.get("pool_raw") or {})
                    stale = [tag for tag in tests if tag not in keep_tags]
                    if stale:
                        for tag in stale:
                            tests.pop(tag, None)
                        pruned_all = True
                if len(tests) > 10000:
                    keep = sorted(
                        tests.items(),
                        key=lambda kv: float((kv[1] or {}).get("epoch") or 0),
                        reverse=True,
                    )[:10000]
                    self._state["server_tests"] = dict(keep)
                    pruned_all = True
            if updates:
                yld = self._state.setdefault("source_yield", {"sources": {}, "schemes": {}})
                src_bucket = yld.setdefault("sources", {})
                sch_bucket = yld.setdefault("schemes", {})
                for upd in updates:
                    if not isinstance(upd, dict):
                        continue
                    st = str(upd.get("status") or "")
                    if st not in ("ok", "dead"):
                        continue
                    src = str(upd.get("source") or "").strip()
                    if src:
                        row = src_bucket.setdefault(src, {"ok": 0, "dead": 0})
                        row[st] = int(row.get(st, 0)) + 1
                    scheme = str(upd.get("scheme") or "").strip()
                    transport = str(upd.get("transport") or "").strip()
                    if scheme:
                        key = scheme if not transport or transport in ("tcp", "") else "%s/%s" % (scheme, transport)
                        row = sch_bucket.setdefault(key, {"ok": 0, "dead": 0})
                        row[st] = int(row.get(st, 0)) + 1
                yld["updated_at"] = _now_iso()
            self._persist_core_locked()
            if updates:
                self._persist_server_tests_locked(changed_tags, replace_all=pruned_all)
        return entry

    def server_tests(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._state.get("server_tests") or {})

    def server_test_summary(self) -> dict:
        with self._lock:
            tests = self._state.get("server_tests") or {}
            ok = sum(1 for v in tests.values() if isinstance(v, dict) and v.get("status") == "ok")
            dead = sum(1 for v in tests.values() if isinstance(v, dict) and v.get("status") == "dead")
            return {"total": len(tests), "ok": ok, "dead": dead}

    def yield_stats(self) -> dict:
        """Aggregated per-source and per-scheme test yields (persistent)."""
        with self._lock:
            raw = copy.deepcopy(self._state.get("source_yield") or {})
            out = {"sources": {}, "schemes": {},
                   "updated_at": raw.get("updated_at")}
            for field in ("sources", "schemes"):
                for name, row in (raw.get(field) or {}).items():
                    if not isinstance(row, dict):
                        continue
                    ok = int(row.get("ok") or 0)
                    dead = int(row.get("dead") or 0)
                    total = ok + dead
                    out[field][name] = {
                        "ok": ok, "dead": dead, "tested": total,
                        "rate": round(ok / total, 3) if total else None,
                    }
            return out

    def server_dead_tags(self) -> set[str]:
        """Tags permanently rejected by the server (failed full test/precheck)."""
        with self._lock:
            tests = self._state.get("server_tests") or {}
            return {
                str(tag) for tag, rec in tests.items()
                if isinstance(rec, dict) and rec.get("status") == "dead"
            }

    def server_ok_raw(self) -> list[tuple[str, str]]:
        """(tag, raw) for server-tested OK configs, without copying the whole map."""
        with self._lock:
            tests = self._state.get("server_tests") or {}
            return [
                (tag, rec.get("raw") or "")
                for tag, rec in tests.items()
                if isinstance(rec, dict) and rec.get("status") == "ok" and rec.get("raw")
            ]

    def pool(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._state.get("pool") or {"singbox": [], "xray": []})

    def panel_core(self) -> dict:
        """Small panel-facing subset of state (no large server/local maps)."""
        with self._lock:
            keys = ("pool", "history", "last_cycle", "blacklist", "sources",
                    "last_error", "cf_ips", "cf_scanned_at", "local_last_run")
            return {key: copy.deepcopy(self._state.get(key)) for key in keys}

    def save_candidates(self, items: list[dict]) -> None:
        clean = [
            {"tag": str(i.get("tag")), "raw": str(i.get("raw"))}
            for i in items
            if isinstance(i, dict) and i.get("tag") and i.get("raw")
        ][:10000]
        with self._lock:
            self._persist_candidates_diff_locked(clean)
            self._candidates = clean

    def candidates(self) -> list[dict]:
        with self._lock:
            return copy.deepcopy(self._candidates)

    def pool_raw(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._state.get("pool_raw") or {})

    @staticmethod
    def _local_counts(results: dict) -> dict:
        entries = [v for v in results.values() if isinstance(v, dict)]
        return {
            "tested": len(entries),
            "ok": sum(1 for e in entries if e.get("ok")),
            "connected": sum(1 for e in entries if local_result_connected(e)),
            "fast": sum(1 for e in entries if e.get("fast")),
            "stable": sum(1 for e in entries if local_result_stable(e)),
            "good": sum(1 for e in entries if local_result_good(e)),
            "google": sum(1 for e in entries if local_result_connected(e) and e.get("google_ok")),
            "gemini": sum(1 for e in entries if local_result_connected(e) and e.get("gemini_ok")),
        }

    def _latest_client_locked(self) -> tuple[str, dict] | tuple[None, None]:
        clients = self._state.get("local_clients") or {}
        if not clients:
            return None, None
        key = max(
            clients,
            key=lambda k: float(((clients.get(k) or {}).get("last_run") or {}).get("epoch") or 0),
        )
        return key, clients.get(key) or {}

    def current_local_results(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._state.get("local_results") or {})

    def last_local_run(self) -> dict | None:
        with self._lock:
            value = self._state.get("local_last_run")
            return copy.deepcopy(value) if isinstance(value, dict) else None

    def local_results(self, client: str | None = None, network: str | None = None,
                      profile: str | None = None, *, strict: bool = False) -> dict:
        with self._lock:
            clients = self._state.get("local_clients") or {}
            if profile:
                entry = clients.get(profile)
                if not isinstance(entry, dict):
                    return {}
                return copy.deepcopy(entry.get("results") or {})
            if client:
                device = str(client)[:64].strip() or "local"
                key = networks.profile_key(device, network)
                entry = clients.get(key)
                if isinstance(entry, dict):
                    return copy.deepcopy(entry.get("results") or {})
                if not strict and network in (None, "") and not profile:
                    matches = [
                        (k, v) for k, v in clients.items()
                        if isinstance(v, dict)
                        and (v.get("client") == device or v.get("username") == device
                             or k == device or k.startswith(device + "::"))
                    ]
                    if matches:
                        matches.sort(
                            key=lambda kv: float(((kv[1].get("last_run") or {}).get("epoch")) or 0),
                            reverse=True,
                        )
                        return copy.deepcopy(matches[0][1].get("results") or {})
                return {}
            if clients:
                _key, latest = self._latest_client_locked()
                if isinstance(latest, dict):
                    return copy.deepcopy(latest.get("results") or {})
            return copy.deepcopy(self._state.get("local_results") or {})

    def local_result_raw(self, tag: str, *, allow_profile=None) -> str:
        """Raw share link stored with a previously successful local result.

        ``allow_profile(key)`` lets the panel skip profiles an anonymous
        caller is not allowed to read (e.g. registered accounts).
        """
        tag = str(tag or "").strip()
        if not tag:
            return ""
        with self._lock:
            clients = self._state.get("local_clients") or {}
            for key, client in clients.items():
                if not isinstance(client, dict):
                    continue
                if allow_profile is not None and not allow_profile(key):
                    continue
                entry = (client.get("results") or {}).get(tag)
                if isinstance(entry, dict) and entry.get("raw"):
                    return str(entry.get("raw"))
        return ""

    def local_clients(self) -> list[dict]:
        with self._lock:
            clients = self._state.get("local_clients") or {}
            rows = []
            for key, client in clients.items():
                if not isinstance(client, dict):
                    continue
                results = client.get("results") or {}
                counts = self._local_counts(results)
                device = str(client.get("client") or key)
                net = networks.normalize_network(client.get("network"))
                rows.append({
                    "key": key,
                    "client": device,
                    "username": str(client.get("username") or ""),
                    "device_id": str(client.get("device_id") or ""),
                    "device_name": str(client.get("device_name") or ""),
                    "network": net,
                    "network_label": networks.network_label(net),
                    "updated_at": client.get("updated_at"),
                    "last_run": client.get("last_run"),
                    "counts": counts,
                })
            rows.sort(
                key=lambda r: float((r.get("last_run") or {}).get("epoch") or 0),
                reverse=True,
            )
            return rows

    def record_local_results(self, client: str, results: list[dict],
                             network: str | None = None, *,
                             user_id: int | None = None,
                             device_id: str | None = None,
                             device_name: str | None = None,
                             username: str | None = None) -> dict:
        now = _now_iso()
        now_epoch = time.time()
        ok_count = 0
        client_key = str(client or "local")[:64].strip() or "local"
        net = networks.normalize_network(network)
        profile_key = networks.profile_key(client_key, None if net == "unknown" else net)
        device_id = str(device_id or "").strip()[:64] or None
        device_name = str(device_name or "").strip()[:64] or None
        username = str(username or "").strip()[:64] or None
        with self._lock:
            clients = self._state.setdefault("local_clients", {})
            # Windows clocks can return the same tick for two consecutive
            # updates; keep profile ordering strictly monotonic.
            max_epoch = max(
                (float(((c or {}).get("last_run") or {}).get("epoch") or 0)
                 for c in clients.values()),
                default=0.0,
            )
            now_epoch = max(time.time(), max_epoch + 0.001)
            previous = clients.get(profile_key)
            stored = dict((previous or {}).get("results") or {})
            changed: dict = {}
            for item in results:
                tag = str(item.get("tag") or "")[:80].strip()
                if not tag:
                    continue
                latency = item.get("latency_ms")
                try:
                    latency = round(float(latency), 1) if latency is not None else None
                except (TypeError, ValueError):
                    latency = None
                entry = {
                    "tag": tag,
                    "ok": bool(item.get("ok")),
                    "latency_ms": latency,
                    "error": str(item.get("error") or "")[:160],
                    "speed_error": str(item.get("speed_error") or "")[:120],
                    "at": now,
                    "client": client_key,
                    "network": net,
                    "profile": profile_key,
                    "tested_epoch": now_epoch,
                }
                speed = item.get("speed_mbps")
                try:
                    entry["speed_mbps"] = round(float(speed), 3) if speed is not None else None
                except (TypeError, ValueError):
                    entry["speed_mbps"] = None
                try:
                    entry["speed_bytes"] = int(item.get("speed_bytes") or 0)
                except (TypeError, ValueError):
                    entry["speed_bytes"] = 0
                for key in ("connected", "fast", "stable", "good", "good_cycle2_ok"):
                    entry[key] = bool(item.get(key))
                if item.get("speed_ok") is not None:
                    # Explicit evidence always wins (False means the payload
                    # sample really failed, even if a stale flag says connected).
                    entry["speed_ok"] = bool(item.get("speed_ok"))
                else:
                    # Older agents only sent ``connected`` after their speed
                    # check; infer it for compatibility, but never override an
                    # explicit speed_ok:false.
                    entry["speed_ok"] = bool(item.get("connected"))
                for key in ("stability_attempts", "stability_success"):
                    try:
                        entry[key] = max(0, int(item.get(key) or 0))
                    except (TypeError, ValueError):
                        entry[key] = 0
                try:
                    entry["stability_ratio"] = round(float(item.get("stability_ratio") or 0.0), 3)
                except (TypeError, ValueError):
                    entry["stability_ratio"] = 0.0
                jitter = item.get("stability_jitter_ms")
                try:
                    entry["stability_jitter_ms"] = round(float(jitter), 1) if jitter is not None else None
                except (TypeError, ValueError):
                    entry["stability_jitter_ms"] = None
                lats = item.get("stability_latencies_ms")
                entry["stability_latencies_ms"] = []
                if isinstance(lats, list):
                    for value in lats[:8]:
                        try:
                            entry["stability_latencies_ms"].append(round(float(value), 1))
                        except (TypeError, ValueError):
                            pass
                errs = item.get("stability_errors")
                entry["stability_errors"] = (
                    [str(x)[:100] for x in errs[:5]] if isinstance(errs, list) else [])
                for key in ("good_speed_mbps", "good_jitter_ms"):
                    value = item.get(key)
                    try:
                        entry[key] = round(float(value), 3) if value is not None else None
                    except (TypeError, ValueError):
                        entry[key] = None
                try:
                    entry["good_sample_bytes"] = int(item.get("good_sample_bytes") or 0)
                except (TypeError, ValueError):
                    entry["good_sample_bytes"] = 0
                for key in ("google_ok", "gemini_ok", "gemini_api_ok", "gemini_web_ok"):
                    value = item.get(key)
                    entry[key] = value if isinstance(value, bool) else None
                country = geo.normalize_country(item.get("country"))
                entry["country"] = country
                entry["region"] = geo.normalize_region(item.get("region")) if item.get("region") else geo.region_for(country)
                for key in ("gemini_method",):
                    if item.get(key) is not None:
                        entry[key] = str(item.get(key))[:24]
                entry["gemini_error"] = str(item.get("gemini_error") or "")[:200]
                for key in ("scheme", "server", "port"):
                    if item.get(key) is not None:
                        entry[key] = item[key]
                if user_id is not None:
                    entry["user_id"] = int(user_id)
                if username:
                    entry["username"] = username
                if device_id:
                    entry["device_id"] = device_id
                if device_name:
                    entry["device_name"] = device_name
                # Keep the raw share link for successful local configs so a
                # previously-working config stays copyable/retestable even
                # after its source subscription stops listing it.
                raw_link = str(item.get("raw") or "").strip()
                if entry["ok"] and raw_link:
                    entry["raw"] = raw_link[:8192]
                for key in ("sni", "host", "variant_of", "clean_ip", "sni_error",
                            "sni_ip", "sni_status"):
                    value = item.get(key)
                    if value is not None:
                        entry[key] = str(value)[:160]
                for key in ("cf_fronted", "cf_variant", "sni_blocked"):
                    entry[key] = bool(item.get(key))
                value = item.get("sni_ok")
                entry["sni_ok"] = value if isinstance(value, bool) else None
                stored[tag] = entry
                changed[tag] = entry
                if entry["ok"]:
                    ok_count += 1
            pruned_profile = False
            if len(stored) > 10000:
                keep = sorted(
                    stored.items(),
                    key=lambda kv: float(kv[1].get("tested_epoch", 0) or 0),
                    reverse=True,
                )[:10000]
                stored = dict(keep)
                changed = stored
                pruned_profile = True
            last = {
                "at": now,
                "client": client_key,
                "network": net,
                "profile": profile_key,
                "tested": len(results),
                "ok": ok_count,
                "epoch": now_epoch,
            }
            if user_id is not None:
                last["user_id"] = int(user_id)
            if username:
                last["username"] = username
            if device_id:
                last["device_id"] = device_id
            if device_name:
                last["device_name"] = device_name
            profile_record = {
                "client": client_key,
                "network": net,
                "profile": profile_key,
                "updated_at": now,
                "last_run": last,
                "results": stored,
            }
            if user_id is not None:
                profile_record["user_id"] = int(user_id)
            if username:
                profile_record["username"] = username
            if device_id:
                profile_record["device_id"] = device_id
            if device_name:
                profile_record["device_name"] = device_name
            clients[profile_key] = profile_record
            pruned_clients: list[str] = []
            if len(clients) > 200:
                newest = sorted(
                    clients.items(),
                    key=lambda kv: float(((kv[1] or {}).get("last_run") or {}).get("epoch") or 0),
                    reverse=True,
                )[:200]
                pruned_clients = [k for k in clients if k not in dict(newest)]
                self._state["local_clients"] = dict(newest)
            # legacy flat mirror = most recent profile's results
            self._state["local_results"] = copy.deepcopy(stored)
            self._state["local_last_run"] = last
            self._persist_core_locked()
            self._persist_local_client_locked(profile_key)
            self._persist_local_results_locked(
                profile_key, changed, replace_all=pruned_profile)
            if pruned_clients and self._db is not None:
                try:
                    with self._db:
                        self._db.executemany(
                            "DELETE FROM local_clients WHERE profile_key = ?",
                            [(k,) for k in pruned_clients])
                        self._db.executemany(
                            "DELETE FROM local_results WHERE profile_key = ?",
                            [(k,) for k in pruned_clients])
                except sqlite3.Error:
                    pass
        return {"stored": len(results), "ok": ok_count, "last_run": last,
                "client": client_key, "network": net, "profile": profile_key}

    # -- user accounts / devices / sessions ----------------------------

    _USER_COLS = "id, username, username_key, is_registered, created_at, updated_at"

    @staticmethod
    def _user_public(row) -> dict:
        return {
            "id": int(row["id"]),
            "username": str(row["username"]),
            "is_registered": bool(row["is_registered"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _require_account_db(self):
        if self._db is None:
            raise accounts.AccountError("state database unavailable")
        return self._db

    def username_available(self, username: str, exclude_user_id: int | None = None) -> bool:
        clean = accounts.validate_username(username)
        key = accounts.username_key(clean)
        with self._lock:
            db = self._require_account_db()
            if exclude_user_id is not None:
                row = db.execute(
                    "SELECT id FROM users WHERE username_key = ? AND id <> ?",
                    (key, int(exclude_user_id))).fetchone()
            else:
                row = db.execute(
                    "SELECT id FROM users WHERE username_key = ?", (key,)).fetchone()
            return row is None

    def find_user(self, username: str) -> dict | None:
        key = accounts.username_key(username)
        if not key:
            return None
        with self._lock:
            db = self._require_account_db()
            row = db.execute(
                "SELECT %s FROM users WHERE username_key = ?" % self._USER_COLS,
                (key,)).fetchone()
            return self._user_public(row) if row else None

    def get_user(self, user_id: int) -> dict | None:
        with self._lock:
            db = self._require_account_db()
            row = db.execute(
                "SELECT %s FROM users WHERE id = ?" % self._USER_COLS,
                (int(user_id),)).fetchone()
            return self._user_public(row) if row else None

    def _add_device_locked(self, user_id: int, device_id: str,
                           device_name: str = "", network: str = "") -> dict:
        db = self._require_account_db()
        did = accounts.normalize_device_id(device_id, fallback_seed=device_name)
        name = accounts.normalize_device_name(device_name, fallback=did)
        net = networks.normalize_network(network)
        now = _now_iso()
        with db:
            existing = db.execute(
                "SELECT device_name, last_network FROM user_devices "
                "WHERE user_id = ? AND device_id = ?",
                (int(user_id), did)).fetchone()
            if existing:
                keep_net = net if net != "unknown" else str(existing["last_network"] or "")
                db.execute(
                    "UPDATE user_devices SET device_name = ?, last_seen_at = ?, "
                    "last_network = ? WHERE user_id = ? AND device_id = ?",
                    (name, now, keep_net, int(user_id), did))
            else:
                db.execute(
                    "INSERT INTO user_devices(user_id, device_id, device_name, "
                    "created_at, last_seen_at, last_network) VALUES(?, ?, ?, ?, ?, ?)",
                    (int(user_id), did, name, now, now, net if net != "unknown" else ""))
        return {"device_id": did, "device_name": name,
                "network": net, "last_seen_at": now}

    def _rename_profiles_locked(self, old_client: str, new_client: str, *,
                                user_id: int | None = None,
                                device_id: str | None = None,
                                device_name: str | None = None) -> int:
        """Move local profiles ``old_client::network`` to ``new_client::network``."""
        old = str(old_client or "").strip()
        new = str(new_client or "").strip()
        if not old or not new or old == new:
            return 0
        clients = self._state.setdefault("local_clients", {})
        old_keys: list[str] = []
        affected: list[str] = []
        for key in list(clients.keys()):
            if key == old:
                suffix = ""
            elif key.startswith(old + "::"):
                suffix = key[len(old):]
            else:
                continue
            entry = clients.pop(key)
            if not isinstance(entry, dict):
                continue
            new_key = new + suffix
            results = entry.get("results") or {}
            for res in results.values():
                if not isinstance(res, dict):
                    continue
                res["client"] = new
                res["username"] = new
                if user_id is not None:
                    res["user_id"] = int(user_id)
                if device_id:
                    res["device_id"] = device_id
                if device_name:
                    res["device_name"] = device_name
            entry["client"] = new
            entry["username"] = new
            entry["profile"] = new_key
            if user_id is not None:
                entry["user_id"] = int(user_id)
            if device_id:
                entry["device_id"] = device_id
            if device_name:
                entry["device_name"] = device_name
            lr = entry.get("last_run")
            if isinstance(lr, dict):
                lr["client"] = new
                lr["profile"] = new_key
                lr["username"] = new
                if user_id is not None:
                    lr["user_id"] = int(user_id)
                if device_id:
                    lr["device_id"] = device_id
                if device_name:
                    lr["device_name"] = device_name
            existing = clients.get(new_key)
            if isinstance(existing, dict):
                merged = dict(existing.get("results") or {})
                for tag, res in results.items():
                    prev = merged.get(tag)
                    try:
                        newer = float((res or {}).get("tested_epoch") or 0) >= float(
                            (prev or {}).get("tested_epoch") or 0)
                    except (TypeError, ValueError):
                        newer = True
                    if not isinstance(prev, dict) or newer:
                        merged[tag] = res
                existing["results"] = merged
                try:
                    if (float(((lr or {}).get("epoch")) or 0)
                            > float((((existing.get("last_run") or {})).get("epoch")) or 0)):
                        existing["last_run"] = lr
                        existing["updated_at"] = entry.get("updated_at")
                except (TypeError, ValueError):
                    pass
            else:
                clients[new_key] = entry
            old_keys.append(key)
            affected.append(new_key)
        if affected:
            latest_key, latest_entry = self._latest_client_locked()
            if isinstance(latest_entry, dict):
                self._state["local_results"] = copy.deepcopy(latest_entry.get("results") or {})
                self._state["local_last_run"] = copy.deepcopy(latest_entry.get("last_run"))
            self._persist_core_locked()
            if self._db is not None:
                try:
                    with self._db:
                        self._db.executemany(
                            "DELETE FROM local_clients WHERE profile_key = ?",
                            [(k,) for k in old_keys])
                        self._db.executemany(
                            "DELETE FROM local_results WHERE profile_key = ?",
                            [(k,) for k in old_keys])
                except sqlite3.Error as exc:
                    logger.warning("profile rename delete failed: %s", exc)
                for key in set(affected):
                    self._persist_local_client_locked(key)
                    self._persist_local_results_locked(key, replace_all=True)
        return len(set(affected))

    def _rename_proxy_profiles_locked(self, old_client: str, new_client: str) -> int:
        """Move Telegram-proxy local profiles along with an account rename."""
        old = str(old_client or "").strip()
        new = str(new_client or "").strip()
        if not old or not new or old == new:
            return 0
        clients = self._meta_cache.get("proxy_clients") or {}
        if not isinstance(clients, dict) or not clients:
            return 0
        old_keys: list[str] = []
        affected: list[str] = []
        for key in list(clients.keys()):
            if key == old:
                suffix = ""
            elif key.startswith(old + "::"):
                suffix = key[len(old):]
            else:
                continue
            entry = clients.pop(key)
            old_results = self._proxy_local.pop(key, None) or {}
            if not isinstance(entry, dict):
                continue
            new_key = new + suffix
            entry = dict(entry)
            entry["client"] = new
            entry["profile"] = new_key
            lr = entry.get("last_run")
            if isinstance(lr, dict):
                lr = dict(lr)
                lr["client"] = new
                lr["profile"] = new_key
                entry["last_run"] = lr
            moved_results = {}
            for pid, res in old_results.items():
                if isinstance(res, dict):
                    res = dict(res)
                    res["client"] = new
                    res["profile"] = new_key
                moved_results[pid] = res
            existing = clients.get(new_key)
            if isinstance(existing, dict):
                existing_results = dict(self._proxy_local.get(new_key) or {})
                for pid, res in moved_results.items():
                    prev = existing_results.get(pid)
                    try:
                        newer = float((res or {}).get("tested_epoch") or 0) >= float(
                            (prev or {}).get("tested_epoch") or 0)
                    except (TypeError, ValueError):
                        newer = True
                    if not isinstance(prev, dict) or newer:
                        existing_results[pid] = res
                self._proxy_local[new_key] = existing_results
                try:
                    if (float(((lr or {}).get("epoch")) or 0)
                            > float((((existing.get("last_run") or {})).get("epoch")) or 0)):
                        existing["last_run"] = lr
                        existing["updated_at"] = entry.get("updated_at")
                except (TypeError, ValueError):
                    pass
            else:
                clients[new_key] = entry
                self._proxy_local[new_key] = moved_results
            old_keys.append(key)
            affected.append(new_key)
        if affected:
            self._meta_cache["proxy_clients"] = clients
            latest_key, latest = self._latest_proxy_client_locked()
            if latest_key and isinstance(latest, dict):
                self._meta_cache["proxy_last_run"] = copy.deepcopy(latest.get("last_run"))
                self._persist_meta_key_locked("proxy_last_run", self._meta_cache["proxy_last_run"])
            self._persist_meta_key_locked("proxy_clients", clients)
            if self._db is not None:
                try:
                    with self._db:
                        self._db.executemany(
                            "DELETE FROM proxy_local_results WHERE profile_key = ?",
                            [(k,) for k in old_keys])
                        for key in set(affected):
                            rows = [
                                (key, pid, _dumps(entry),
                                 float((entry or {}).get("tested_epoch") or 0))
                                for pid, entry in (self._proxy_local.get(key) or {}).items()
                            ]
                            if rows:
                                self._db.executemany(
                                    "INSERT OR REPLACE INTO proxy_local_results"
                                    "(profile_key, proxy_id, data, epoch) VALUES(?, ?, ?, ?)",
                                    rows)
                except sqlite3.Error as exc:
                    logger.warning("proxy profile rename failed: %s", exc)
        return len(set(affected))

    def _backfill_profiles_owner_locked(self, username: str, user_id: int, *,
                                        device_id: str | None = None,
                                        device_name: str | None = None) -> int:
        """Attach existing guest profiles to the account that just upgraded in place."""
        name = str(username or "").strip()
        if not name:
            return 0
        clients = self._state.get("local_clients") or {}
        affected: list[str] = []
        for key, entry in clients.items():
            if not isinstance(entry, dict):
                continue
            if not (key == name or str(key).startswith(name + "::")):
                continue
            entry["user_id"] = int(user_id)
            if device_id:
                entry["device_id"] = device_id
            if device_name:
                entry["device_name"] = device_name
            for res in (entry.get("results") or {}).values():
                if isinstance(res, dict):
                    res["user_id"] = int(user_id)
                    if device_id:
                        res["device_id"] = device_id
                    if device_name:
                        res["device_name"] = device_name
            lr = entry.get("last_run")
            if isinstance(lr, dict):
                lr["user_id"] = int(user_id)
                if device_id:
                    lr["device_id"] = device_id
                if device_name:
                    lr["device_name"] = device_name
            affected.append(key)
        if affected:
            self._persist_core_locked()
            for key in affected:
                self._persist_local_client_locked(key)
                self._persist_local_results_locked(key, replace_all=True)
        return len(affected)

    def ensure_guest(self, username: str, device_id: str = "",
                     device_name: str = "", network: str = "", *,
                     guest_token: str = "", require_token: bool = False,
                     issue_token: bool = False) -> dict:
        clean = accounts.validate_username(username)
        key = accounts.username_key(clean)
        provided = str(guest_token or "").strip()
        now = _now_iso()
        issued = ""
        with self._lock:
            db = self._require_account_db()
            row = db.execute(
                "SELECT %s, guest_token_hash FROM users WHERE username_key = ?" % self._USER_COLS,
                (key,)).fetchone()
            if row is not None:
                if row["is_registered"]:
                    raise accounts.UsernameTaken(
                        "این نام کاربری ثبت‌شده است؛ برای استفاده وارد شوید")
                stored = str(row["guest_token_hash"] or "")
                if stored:
                    if provided:
                        if not hmac.compare_digest(stored, accounts.token_hash(provided)):
                            raise accounts.AuthError("شناسهٔ مهمان این نام کاربری معتبر نیست")
                    elif require_token:
                        raise accounts.AuthError(
                            "این نام کاربری مهمان قبلاً ثبت شده است؛ شناسهٔ مهمان لازم است")
                elif issue_token:
                    issued = accounts.new_guest_token()
                    with db:
                        db.execute(
                            "UPDATE users SET guest_token_hash = ?, updated_at = ? "
                            "WHERE id = ?",
                            (accounts.token_hash(issued), now, int(row["id"])))
                user = self._user_public(row)
            else:
                if issue_token:
                    issued = accounts.new_guest_token()
                with db:
                    cur = db.execute(
                        "INSERT INTO users(username, username_key, is_registered, "
                        "guest_token_hash, created_at, updated_at) VALUES(?, ?, 0, ?, ?, ?)",
                        (clean, key, accounts.token_hash(issued) if issued else "", now, now))
                    user_id = int(cur.lastrowid)
                user = self.get_user(user_id)
            device = None
            if device_id or device_name:
                device = self._add_device_locked(
                    user["id"], device_id, device_name, network)
            user["device"] = device
            if issued:
                user["guest_token"] = issued
            return user

    @staticmethod
    def _verify_guest_upgrade(guest_token_hash: str, guest_token: str) -> None:
        stored = str(guest_token_hash or "")
        provided = str(guest_token or "").strip()
        if not stored:
            raise accounts.AuthError(
                "برای ثبت‌نام این نام کاربری ابتدا هویت مهمان را از سرور دریافت کنید")
        if not provided or not hmac.compare_digest(stored, accounts.token_hash(provided)):
            raise accounts.AuthError("شناسهٔ مهمان برای ثبت‌نام این نام کاربری معتبر نیست")

    def register_user(self, username: str, password: str, device_id: str = "",
                      device_name: str = "", network: str = "",
                      guest_token: str = "") -> dict:
        clean = accounts.validate_username(username)
        accounts.validate_password(password)
        key = accounts.username_key(clean)
        now = _now_iso()
        # Validate the guest claim and whether the row exists before paying
        # for PBKDF2; never hold the store lock while hashing.
        with self._lock:
            db = self._require_account_db()
            pre = db.execute(
                "SELECT is_registered, guest_token_hash FROM users WHERE username_key = ?",
                (key,)).fetchone()
            if pre is not None:
                if pre["is_registered"]:
                    raise accounts.UsernameTaken("این نام کاربری قبلاً ثبت شده است")
                self._verify_guest_upgrade(pre["guest_token_hash"], guest_token)
        pw_hash, salt, iterations = accounts.hash_password(password)
        with self._lock:
            db = self._require_account_db()
            row = db.execute(
                "SELECT %s, guest_token_hash FROM users WHERE username_key = ?" % self._USER_COLS,
                (key,)).fetchone()
            upgraded = row is not None
            old_display = ""
            try:
                with db:
                    if row is not None:
                        if row["is_registered"]:
                            raise accounts.UsernameTaken("این نام کاربری قبلاً ثبت شده است")
                        self._verify_guest_upgrade(row["guest_token_hash"], guest_token)
                        old_display = str(row["username"])
                        db.execute(
                            "UPDATE users SET username = ?, username_key = ?, "
                            "password_hash = ?, salt = ?, iterations = ?, "
                            "is_registered = 1, guest_token_hash = '', updated_at = ? "
                            "WHERE id = ?",
                            (clean, key, pw_hash, salt, iterations, now, int(row["id"])))
                        user_id = int(row["id"])
                    else:
                        cur = db.execute(
                            "INSERT INTO users(username, username_key, password_hash, "
                            "salt, iterations, is_registered, created_at, updated_at) "
                            "VALUES(?, ?, ?, ?, ?, 1, ?, ?)",
                            (clean, key, pw_hash, salt, iterations, now, now))
                        user_id = int(cur.lastrowid)
            except sqlite3.IntegrityError:
                raise accounts.UsernameTaken("این نام کاربری قبلاً ثبت شده است") from None
            user = self.get_user(user_id)
            device = None
            if device_id or device_name:
                did = accounts.normalize_device_id(device_id, fallback_seed=device_name)
                device = self._add_device_locked(user_id, did, device_name, network)
            moved = 0
            if upgraded:
                self._backfill_profiles_owner_locked(
                    clean, user_id,
                    device_id=device["device_id"] if device else None,
                    device_name=device["device_name"] if device else None)
            if old_display and old_display != clean:
                moved = self._rename_profiles_locked(
                    old_display, clean, user_id=user_id,
                    device_id=device["device_id"] if device else None,
                    device_name=device["device_name"] if device else None)
                self._rename_proxy_profiles_locked(old_display, clean)
            user["device"] = device
            user["migrated_profiles"] = moved
            return user

    def verify_user_password(self, username: str, password: str) -> dict:
        key = accounts.username_key(username)
        with self._lock:
            db = self._require_account_db()
            row = db.execute(
                "SELECT %s, password_hash, salt, iterations FROM users "
                "WHERE username_key = ?" % self._USER_COLS, (key,)).fetchone()
        if row is None or not row["is_registered"]:
            raise accounts.AuthError("نام کاربری یا رمز عبور اشتباه است")
        if not accounts.verify_password(
                password, row["password_hash"], row["salt"], row["iterations"]):
            raise accounts.AuthError("نام کاربری یا رمز عبور اشتباه است")
        return self._user_public(row)

    def create_session(self, user_id: int, device_id: str = "",
                       ttl_days: int = accounts.SESSION_TTL_DAYS) -> dict:
        token = accounts.new_session_token()
        now = time.time()
        expires = now + max(1, int(ttl_days)) * 86400.0
        with self._lock:
            db = self._require_account_db()
            with db:
                db.execute("DELETE FROM user_sessions WHERE expires_at <= ?", (now,))
                db.execute(
                    "INSERT INTO user_sessions(token_hash, user_id, device_id, "
                    "created_at, expires_at, last_used_at) VALUES(?, ?, ?, ?, ?, ?)",
                    (accounts.token_hash(token), int(user_id), str(device_id or "")[:64],
                     _now_iso(), expires, now))
        return {"token": token, "expires_at": expires}

    def authenticate_token(self, token: str) -> dict | None:
        raw = str(token or "").strip()
        if not raw:
            return None
        digest = accounts.token_hash(raw)
        now = time.time()
        with self._lock:
            if self._db is None:
                return None
            try:
                row = self._db.execute(
                    "SELECT u.id, u.username, u.is_registered, u.created_at, "
                    "u.updated_at, s.device_id AS session_device_id, s.expires_at "
                    "FROM user_sessions s JOIN users u ON u.id = s.user_id "
                    "WHERE s.token_hash = ?", (digest,)).fetchone()
                if row is None:
                    return None
                if float(row["expires_at"] or 0) <= now or not row["is_registered"]:
                    with self._db:
                        self._db.execute(
                            "DELETE FROM user_sessions WHERE token_hash = ?", (digest,))
                    return None
                with self._db:
                    self._db.execute(
                        "UPDATE user_sessions SET last_used_at = ? "
                        "WHERE token_hash = ? AND last_used_at < ?",
                        (now, digest, now - 60.0))
            except sqlite3.Error:
                return None
            user = self._user_public(row)
            user["session_device_id"] = str(row["session_device_id"] or "")
            return user

    def logout_token(self, token: str) -> bool:
        raw = str(token or "").strip()
        if not raw:
            return False
        with self._lock:
            if self._db is None:
                return False
            with self._db:
                cur = self._db.execute(
                    "DELETE FROM user_sessions WHERE token_hash = ?",
                    (accounts.token_hash(raw),))
                return cur.rowcount > 0

    def change_password(self, user_id: int, old_password: str, new_password: str, *,
                        keep_token: str = "") -> bool:
        accounts.validate_password(new_password)
        with self._lock:
            db = self._require_account_db()
            row = db.execute(
                "SELECT password_hash, salt, iterations, is_registered "
                "FROM users WHERE id = ?", (int(user_id),)).fetchone()
        if row is None or not row["is_registered"]:
            raise accounts.AuthError("حساب ثبت‌نام‌شده پیدا نشد")
        if not accounts.verify_password(
                old_password, row["password_hash"], row["salt"], row["iterations"]):
            raise accounts.AuthError("رمز عبور فعلی اشتباه است")
        pw_hash, salt, iterations = accounts.hash_password(new_password)
        now = _now_iso()
        with self._lock:
            db = self._require_account_db()
            current = db.execute(
                "SELECT password_hash FROM users WHERE id = ?", (int(user_id),)).fetchone()
            if current is None or str(current["password_hash"]) != str(row["password_hash"]):
                raise accounts.AuthError("رمز عبور هم‌زمان تغییر کرد؛ دوباره تلاش کنید")
            with db:
                db.execute(
                    "UPDATE users SET password_hash = ?, salt = ?, iterations = ?, "
                    "updated_at = ? WHERE id = ?",
                    (pw_hash, salt, iterations, now, int(user_id)))
                keep_hash = accounts.token_hash(keep_token) if keep_token else ""
                if keep_hash:
                    db.execute(
                        "DELETE FROM user_sessions WHERE user_id = ? AND token_hash <> ?",
                        (int(user_id), keep_hash))
                else:
                    db.execute(
                        "DELETE FROM user_sessions WHERE user_id = ?", (int(user_id),))
            return True

    def rename_user(self, user_id: int, new_username: str) -> dict:
        clean = accounts.validate_username(new_username)
        new_key = accounts.username_key(clean)
        now = _now_iso()
        with self._lock:
            db = self._require_account_db()
            row = db.execute(
                "SELECT %s FROM users WHERE id = ?" % self._USER_COLS,
                (int(user_id),)).fetchone()
            if row is None:
                raise accounts.AccountError("کاربر پیدا نشد")
            old_display = str(row["username"])
            conflict = db.execute(
                "SELECT id FROM users WHERE username_key = ? AND id <> ?",
                (new_key, int(user_id))).fetchone()
            if conflict is not None:
                raise accounts.UsernameTaken("این نام کاربری قبلاً انتخاب شده است")
            with db:
                db.execute(
                    "UPDATE users SET username = ?, username_key = ?, updated_at = ? "
                    "WHERE id = ?", (clean, new_key, now, int(user_id)))
            if clean != old_display:
                self._rename_profiles_locked(old_display, clean, user_id=int(user_id))
                self._rename_proxy_profiles_locked(old_display, clean)
            return self.get_user(int(user_id))

    def rename_guest(self, old_username: str, new_username: str,
                     device_id: str = "", device_name: str = "",
                     network: str = "", *, guest_token: str = "") -> dict:
        old = str(old_username or "").strip()
        clean = accounts.validate_username(new_username)
        new_key = accounts.username_key(clean)
        provided = str(guest_token or "").strip()
        now = _now_iso()
        issued = ""
        with self._lock:
            db = self._require_account_db()
            new_row = db.execute(
                "SELECT %s FROM users WHERE username_key = ?" % self._USER_COLS,
                (new_key,)).fetchone()
            old_row = db.execute(
                "SELECT %s, guest_token_hash FROM users WHERE username_key = ?" % self._USER_COLS,
                (accounts.username_key(old),)).fetchone() if old else None
            if old_row is not None and old_row["is_registered"]:
                raise accounts.AccountError(
                    "این نام کاربری حساب ثبت‌شده دارد؛ ابتدا وارد شوید")
            if old_row is not None:
                stored = str(old_row["guest_token_hash"] or "")
                if not stored:
                    raise accounts.AuthError(
                        "برای تغییر نام کاربری مهمان ابتدا هویت مهمان را از سرور دریافت کنید")
                if not provided or not hmac.compare_digest(
                        stored, accounts.token_hash(provided)):
                    raise accounts.AuthError("شناسهٔ مهمان برای تغییر نام کاربری معتبر نیست")
            if new_row is not None:
                if old_row is not None and int(new_row["id"]) == int(old_row["id"]):
                    user_id = int(new_row["id"])
                    old_display = str(old_row["username"])
                else:
                    raise accounts.UsernameTaken("این نام کاربری قبلاً انتخاب شده است")
            else:
                if old_row is not None:
                    user_id = int(old_row["id"])
                    old_display = str(old_row["username"])
                    with db:
                        db.execute(
                            "UPDATE users SET username = ?, username_key = ?, updated_at = ? "
                            "WHERE id = ?", (clean, new_key, now, user_id))
                else:
                    old_display = old
                    issued = accounts.new_guest_token()
                    with db:
                        cur = db.execute(
                            "INSERT INTO users(username, username_key, is_registered, "
                            "guest_token_hash, created_at, updated_at) VALUES(?, ?, 0, ?, ?, ?)",
                            (clean, new_key, accounts.token_hash(issued), now, now))
                        user_id = int(cur.lastrowid)
            if new_row is not None and old_row is not None and int(new_row["id"]) == int(old_row["id"]):
                old_display = str(old_row["username"])
                with db:
                    db.execute(
                        "UPDATE users SET username = ?, username_key = ?, updated_at = ? "
                        "WHERE id = ?", (clean, new_key, now, user_id))
            device = None
            if device_id or device_name:
                did = accounts.normalize_device_id(device_id, fallback_seed=device_name)
                device = self._add_device_locked(user_id, did, device_name, network)
            if old_display and old_display != clean:
                self._rename_profiles_locked(
                    old_display, clean, user_id=user_id,
                    device_id=device["device_id"] if device else None,
                    device_name=device["device_name"] if device else None)
                self._rename_proxy_profiles_locked(old_display, clean)
            user = self.get_user(user_id)
            user["device"] = device
            if issued:
                user["guest_token"] = issued
            return user

    def add_device(self, user_id: int, device_id: str, device_name: str = "",
                   network: str = "") -> dict:
        with self._lock:
            if self.get_user(int(user_id)) is None:
                raise accounts.AccountError("کاربر پیدا نشد")
            return self._add_device_locked(int(user_id), device_id, device_name, network)

    def list_devices(self, user_id: int) -> list[dict]:
        with self._lock:
            db = self._require_account_db()
            rows = db.execute(
                "SELECT device_id, device_name, created_at, last_seen_at, last_network "
                "FROM user_devices WHERE user_id = ? ORDER BY last_seen_at DESC, id DESC",
                (int(user_id),)).fetchall()
            by_device: dict[str, dict] = {}
            for entry in (self._state.get("local_clients") or {}).values():
                if not isinstance(entry, dict):
                    continue
                if entry.get("user_id") != int(user_id):
                    continue
                did = str(entry.get("device_id") or "")
                if not did:
                    continue
                bucket = by_device.setdefault(did, {"networks": set(), "counts": {}, "last_run": None})
                net = networks.normalize_network(entry.get("network"))
                bucket["networks"].add(net)
                counts = self._local_counts(entry.get("results") or {})
                for key, value in counts.items():
                    bucket["counts"][key] = bucket["counts"].get(key, 0) + value
                lr = entry.get("last_run")
                try:
                    if isinstance(lr, dict) and (
                            bucket["last_run"] is None or
                            float(lr.get("epoch") or 0) > float(bucket["last_run"].get("epoch") or 0)):
                        bucket["last_run"] = lr
                except (TypeError, ValueError):
                    pass
            out = []
            for row in rows:
                did = str(row["device_id"])
                bucket = by_device.get(did) or {"networks": set(), "counts": {}, "last_run": None}
                out.append({
                    "device_id": did,
                    "device_name": str(row["device_name"]),
                    "created_at": row["created_at"],
                    "last_seen_at": row["last_seen_at"],
                    "last_network": str(row["last_network"] or ""),
                    "networks": sorted(bucket["networks"]),
                    "counts": dict(bucket["counts"]),
                    "last_run": bucket["last_run"],
                })
            return out

    def rename_device(self, user_id: int, device_id: str, new_name: str) -> dict | None:
        did = accounts.normalize_device_id(device_id)
        clean = accounts.normalize_device_name(new_name, fallback=did)
        with self._lock:
            db = self._require_account_db()
            with db:
                row = db.execute(
                    "SELECT device_id FROM user_devices WHERE user_id = ? AND device_id = ?",
                    (int(user_id), did)).fetchone()
                if row is None:
                    return None
                db.execute(
                    "UPDATE user_devices SET device_name = ? "
                    "WHERE user_id = ? AND device_id = ?",
                    (clean, int(user_id), did))
            for device in self.list_devices(int(user_id)):
                if device["device_id"] == did:
                    return device
            return None

    def remove_device(self, user_id: int, device_id: str) -> bool:
        did = accounts.normalize_device_id(device_id)
        with self._lock:
            db = self._require_account_db()
            with db:
                cur = db.execute(
                    "DELETE FROM user_devices WHERE user_id = ? AND device_id = ?",
                    (int(user_id), did))
                return cur.rowcount > 0

    def list_users(self) -> list[dict]:
        with self._lock:
            db = self._require_account_db()
            rows = db.execute(
                "SELECT %s FROM users ORDER BY is_registered DESC, updated_at DESC, id DESC "
                "LIMIT 1000" % self._USER_COLS).fetchall()
            devices_by_user: dict[int, list[dict]] = {}
            for row in db.execute(
                    "SELECT user_id, device_id, device_name, created_at, last_seen_at, "
                    "last_network FROM user_devices ORDER BY last_seen_at DESC"):
                devices_by_user.setdefault(int(row["user_id"]), []).append({
                    "device_id": str(row["device_id"]),
                    "device_name": str(row["device_name"]),
                    "created_at": row["created_at"],
                    "last_seen_at": row["last_seen_at"],
                    "last_network": str(row["last_network"] or ""),
                })
            out = []
            for row in rows:
                user = self._user_public(row)
                username = user["username"]
                profiles = 0
                totals = {"tested": 0, "ok": 0, "connected": 0, "fast": 0,
                          "google": 0, "gemini": 0}
                last_activity = None
                for key, entry in (self._state.get("local_clients") or {}).items():
                    if not isinstance(entry, dict):
                        continue
                    if not (key == username or key.startswith(username + "::")
                            or entry.get("client") == username):
                        continue
                    profiles += 1
                    counts = self._local_counts(entry.get("results") or {})
                    for k in totals:
                        totals[k] += counts.get(k, 0)
                    lr = entry.get("last_run")
                    try:
                        if isinstance(lr, dict) and (
                                last_activity is None or lr.get("at") > last_activity):
                            last_activity = lr.get("at")
                    except TypeError:
                        pass
                user["devices"] = devices_by_user.get(user["id"], [])
                user["profiles"] = profiles
                user["counts"] = totals
                user["last_activity"] = last_activity
                out.append(user)
            return out

    def cf_ips(self) -> list[dict]:
        with self._lock:
            return copy.deepcopy(self._state.get("cf_ips") or [])

    def set_cf_ips(self, ips: list[dict]) -> None:
        with self._lock:
            self._state["cf_ips"] = copy.deepcopy(ips)
            self._state["cf_scanned_at"] = _now_iso()
            self._save_locked()

    def record_error(self, message: str) -> None:
        with self._lock:
            self._state["last_error"] = {
                "at": _now_iso(),
                "message": str(message)[:500],
            }
            self._save_locked()

    # -- blacklist -----------------------------------------------------

    def blacklist_tags(self) -> set[str]:
        with self._lock:
            return {
                item.get("tag")
                for item in self._state.get("blacklist", [])
                if isinstance(item, dict) and item.get("tag")
            }

    def add_blacklist(self, tag: str, label: str = "") -> list[dict]:
        tag = (tag or "").strip()
        if not tag:
            raise ValueError("empty tag")
        with self._lock:
            items = self._state.setdefault("blacklist", [])
            if not any(i.get("tag") == tag for i in items):
                items.append({
                    "tag": tag,
                    "label": (label or "")[:200],
                    "added_at": _now_iso(),
                })
            self._save_locked()
            return copy.deepcopy(items)

    def remove_blacklist(self, tag: str) -> list[dict]:
        with self._lock:
            items = self._state.get("blacklist", [])
            self._state["blacklist"] = [i for i in items if i.get("tag") != tag]
            self._save_locked()
            return copy.deepcopy(self._state["blacklist"])

    # -- helpers -------------------------------------------------------

    def touch(self) -> None:
        with self._lock:
            self._save_locked()


    # -- meta / telegram proxy catalog ---------------------------------

    def _persist_meta_key_locked(self, key: str, value) -> None:
        if self._db is None:
            return
        try:
            with self._db:
                self._db.execute(
                    "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)",
                    (str(key), _dumps(value)),
                )
        except sqlite3.Error as exc:
            logger.warning("meta save (%s) failed: %s", key, exc)

    def meta_get(self, key: str, default=None):
        with self._lock:
            if key in self._meta_cache:
                return copy.deepcopy(self._meta_cache[key])
            return copy.deepcopy(default)

    def meta_set(self, key: str, value) -> None:
        with self._lock:
            self._meta_cache[str(key)] = copy.deepcopy(value)
            self._persist_meta_key_locked(key, value)

    def proxies(self) -> list[dict]:
        with self._lock:
            return [copy.deepcopy(rec) for rec in self._proxies.values()]

    def replace_proxy_catalog(self, records) -> int:
        if isinstance(records, dict):
            catalog = {str(rid): copy.deepcopy(rec) for rid, rec in records.items()
                       if isinstance(rec, dict)}
        else:
            catalog = {}
            for rec in records or []:
                if isinstance(rec, dict) and rec.get("id"):
                    catalog[str(rec["id"])] = copy.deepcopy(rec)
        with self._lock:
            self._proxies = catalog
            if self._db is not None:
                try:
                    with self._db:
                        self._db.execute("DELETE FROM proxies")
                        self._db.executemany(
                            "INSERT INTO proxies(id, data, epoch) VALUES(?, ?, ?)",
                            [
                                (rid, _dumps(rec),
                                 float((rec.get("server_test") or {}).get("at")
                                       or rec.get("last_seen") or 0))
                                for rid, rec in catalog.items()
                            ],
                        )
                except sqlite3.Error as exc:
                    logger.warning("proxy catalog save failed: %s", exc)
        return len(catalog)

    @staticmethod
    def _proxy_working(entry: dict) -> bool:
        """Working = real Telegram confirmation when present, else TCP ok.

        Delegates to the single classifier so a failed FakeTLS probe / probe
        error is never counted as healthy.
        """
        return proxy_test_working(entry)

    @staticmethod
    def _proxy_counts(results: dict) -> dict:
        entries = [v for v in results.values() if isinstance(v, dict)]
        speeds = []
        for e in entries:
            if Store._proxy_working(e):
                for key in ("speed_ms", "rtt_ms"):
                    value = e.get(key)
                    try:
                        if value is not None:
                            speeds.append(float(value))
                            break
                    except (TypeError, ValueError):
                        continue
        return {
            "tested": len(entries),
            "ok": sum(1 for e in entries if Store._proxy_working(e)),
            "tcp_ok": sum(1 for e in entries if e.get("ok")),
            "tls_ok": sum(1 for e in entries if e.get("tls_ok") is True),
            "telegram_ok": sum(1 for e in entries if e.get("telegram_ok") is True),
            "speed_tested": len(speeds),
            "avg_speed_ms": round(sum(speeds) / len(speeds), 1) if speeds else None,
            "fastest_ms": round(min(speeds), 1) if speeds else None,
        }

    def _latest_proxy_client_locked(self):
        clients = self._meta_cache.get("proxy_clients") or {}
        if not isinstance(clients, dict) or not clients:
            return None, None
        key = max(
            clients,
            key=lambda k: float(((clients.get(k) or {}).get("last_run") or {}).get("epoch") or 0),
        )
        return key, clients.get(key) or {}

    def proxy_local_results(self, client: str | None = None,
                            network: str | None = None,
                            profile: str | None = None, *,
                            strict: bool = False) -> dict:
        with self._lock:
            if profile:
                return copy.deepcopy(self._proxy_local.get(profile) or {})
            clients = self._meta_cache.get("proxy_clients") or {}
            if client:
                device = str(client)[:64].strip() or "local"
                key = networks.profile_key(device, network)
                if key in clients:
                    return copy.deepcopy(self._proxy_local.get(key) or {})
                if not strict and network in (None, ""):
                    matches = [
                        (k, v) for k, v in clients.items()
                        if isinstance(v, dict)
                        and (v.get("client") == device or k == device)
                    ]
                    if matches:
                        matches.sort(
                            key=lambda kv: float(((kv[1].get("last_run") or {}).get("epoch")) or 0),
                            reverse=True,
                        )
                        return copy.deepcopy(self._proxy_local.get(matches[0][0]) or {})
                return {}
            key, _latest = self._latest_proxy_client_locked()
            return copy.deepcopy(self._proxy_local.get(key) or {}) if key else {}

    def proxy_local_clients(self) -> list[dict]:
        with self._lock:
            clients = self._meta_cache.get("proxy_clients") or {}
            rows = []
            for key, client in clients.items():
                if not isinstance(client, dict):
                    continue
                results = self._proxy_local.get(key) or {}
                device = str(client.get("client") or key)
                net = networks.normalize_network(client.get("network"))
                rows.append({
                    "key": key,
                    "client": device,
                    "network": net,
                    "network_label": networks.network_label(net),
                    "updated_at": client.get("updated_at"),
                    "last_run": client.get("last_run"),
                    "counts": self._proxy_counts(results),
                })
            rows.sort(
                key=lambda r: float((r.get("last_run") or {}).get("epoch") or 0),
                reverse=True,
            )
            return rows

    def record_proxy_local_results(self, client: str, results: list[dict],
                                   network: str | None = None) -> dict:
        now = _now_iso()
        client_key = str(client or "local")[:64].strip() or "local"
        net = networks.normalize_network(network)
        profile_key = networks.profile_key(client_key, None if net == "unknown" else net)
        ok_count = 0
        with self._lock:
            clients = self._meta_cache.setdefault("proxy_clients", {})
            if not isinstance(clients, dict):
                clients = {}
                self._meta_cache["proxy_clients"] = clients
            existing = dict(clients.get(profile_key) or {})
            max_epoch = max(
                (float(((c or {}).get("last_run") or {}).get("epoch") or 0)
                 for c in clients.values()),
                default=0.0,
            )
            now_epoch = max(time.time(), max_epoch + 0.001)
            stored = dict(self._proxy_local.get(profile_key) or {})
            changed: dict[str, dict] = {}
            for item in results:
                pid = str(item.get("id") or item.get("proxy_id") or "")[:80].strip()
                if not pid:
                    continue
                latency = item.get("latency_ms")
                try:
                    latency = round(float(latency), 1) if latency is not None else None
                except (TypeError, ValueError):
                    latency = None
                tls_value = item.get("tls_ok")
                tg_value = item.get("telegram_ok")
                level = str(item.get("level") or "").strip().lower()
                if level not in ("none", "tcp", "tls", "dc"):
                    level = ""

                def _num(key):
                    value = item.get(key)
                    try:
                        return round(float(value), 1) if value is not None else None
                    except (TypeError, ValueError):
                        return None

                entry = {
                    "id": pid,
                    "ok": bool(item.get("ok")),
                    "latency_ms": latency,
                    "tls_ok": tls_value if isinstance(tls_value, bool) else None,
                    "tls_latency_ms": _num("tls_latency_ms"),
                    "telegram_ok": tg_value if isinstance(tg_value, bool) else None,
                    "rtt_ms": _num("rtt_ms"),
                    "speed_ms": _num("speed_ms"),
                    "level": level,
                    "error": str(item.get("error") or "")[:160],
                    "tls_error": str(item.get("tls_error") or "")[:160],
                    "telegram_error": str(item.get("telegram_error") or "")[:160],
                    "at": now,
                    "client": client_key,
                    "network": net,
                    "profile": profile_key,
                    "tested_epoch": now_epoch,
                }
                for key in ("server", "kind", "secret_type", "source_verified"):
                    if item.get(key) is not None:
                        entry[key] = item.get(key)
                stored[pid] = entry
                changed[pid] = entry
                if Store._proxy_working(entry):
                    ok_count += 1
            replace_all = False
            if len(stored) > 10000:
                stored = dict(sorted(
                    stored.items(),
                    key=lambda kv: float(kv[1].get("tested_epoch", 0) or 0),
                    reverse=True,
                )[:10000])
                changed = stored
                replace_all = True
            last = {
                "at": now,
                "client": client_key,
                "network": net,
                "profile": profile_key,
                "tested": len(results),
                "ok": ok_count,
                "tls_ok": sum(1 for e in changed.values() if e.get("tls_ok") is True),
                "telegram_ok": sum(1 for e in changed.values() if e.get("telegram_ok") is True),
                "epoch": now_epoch,
            }
            clients[profile_key] = {
                "client": client_key,
                "network": net,
                "profile": profile_key,
                "updated_at": now,
                "last_run": last,
            }
            pruned: list[str] = []
            if len(clients) > 200:
                newest = sorted(
                    clients.items(),
                    key=lambda kv: float(((kv[1] or {}).get("last_run") or {}).get("epoch") or 0),
                    reverse=True,
                )[:200]
                kept_keys = {k for k, _ in newest}
                pruned = [k for k in list(clients) if k not in kept_keys]
                for key in pruned:
                    self._proxy_local.pop(key, None)
                self._meta_cache["proxy_clients"] = dict(newest)
            self._proxy_local[profile_key] = stored
            self._meta_cache["proxy_last_run"] = last
            self._persist_meta_key_locked("proxy_clients", self._meta_cache["proxy_clients"])
            self._persist_meta_key_locked("proxy_last_run", last)
            if self._db is not None:
                try:
                    with self._db:
                        if replace_all:
                            self._db.execute(
                                "DELETE FROM proxy_local_results WHERE profile_key = ?",
                                (profile_key,))
                            self._db.executemany(
                                "INSERT INTO proxy_local_results(profile_key, proxy_id, data, epoch) "
                                "VALUES(?, ?, ?, ?)",
                                [
                                    (profile_key, pid, _dumps(e),
                                     float(e.get("tested_epoch") or 0))
                                    for pid, e in stored.items()
                                ],
                            )
                        else:
                            rows = [
                                (profile_key, pid, _dumps(e),
                                 float(e.get("tested_epoch") or 0))
                                for pid, e in changed.items()
                            ]
                            if rows:
                                self._db.executemany(
                                    "INSERT OR REPLACE INTO proxy_local_results"
                                    "(profile_key, proxy_id, data, epoch) VALUES(?, ?, ?, ?)",
                                    rows,
                                )
                        for key in pruned:
                            self._db.execute(
                                "DELETE FROM proxy_local_results WHERE profile_key = ?",
                                (key,))
                except sqlite3.Error as exc:
                    logger.warning("proxy local results save failed: %s", exc)
        return {"stored": len(results), "ok": ok_count,
                "tls_ok": last["tls_ok"], "telegram_ok": last["telegram_ok"],
                "last_run": last,
                "client": client_key, "network": net, "profile": profile_key}

def pool_from_config_file(path: str, kind: str) -> list[dict]:
    """Backfill pool metadata from an existing core config (no status.json yet).

    Credentials never appear here: only tags/endpoints/transports that the
    configs already expose for inspection.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    out: list[dict] = []
    if kind == "singbox":
        for item in data.get("outbounds", []) or []:
            if item.get("type") in ("urltest", "block", "socks", "selector", "direct"):
                continue
            tag = item.get("tag") or ""
            out.append({
                "tag": tag,
                "scheme": item.get("type") or "?",
                "server": item.get("server") or "",
                "port": item.get("server_port"),
                "transport": (item.get("transport") or {}).get("type", "tcp"),
                "tls": bool((item.get("tls") or {}).get("enabled")),
                "latency_ms": None,
            })
    else:
        for item in data.get("outbounds", []) or []:
            proto = item.get("protocol")
            if proto in (None, "blackhole", "freedom"):
                continue
            base = dict(item.get("settings", {}) or {})
            target = {}
            if isinstance(base.get("vnext"), list) and base["vnext"]:
                target = base["vnext"][0]
            elif isinstance(base.get("servers"), list) and base["servers"]:
                target = base["servers"][0]
            tag = str(item.get("tag") or "")
            if tag.startswith("p-"):
                tag = tag[2:]
            stream = item.get("streamSettings", {}) or {}
            out.append({
                "tag": tag,
                "scheme": proto or "?",
                "server": target.get("address") or "",
                "port": target.get("port"),
                "transport": stream.get("network") or "tcp",
                "tls": stream.get("security") in ("tls", "reality"),
                "latency_ms": None,
            })
    return out


def now_epoch() -> float:
    return time.time()
