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
import json
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone

from . import geo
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
}

HISTORY_LIMIT = 50
_BIG_KEYS = ("server_tests", "local_clients", "local_results")

_INIT_LOCK = threading.Lock()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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
            if not state.get("local_results") and clients:
                latest = max(
                    clients.values(),
                    key=lambda c: float(((c.get("last_run") or {}).get("epoch")) or 0),
                )
                state["local_results"] = copy.deepcopy(latest.get("results") or {})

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
                ][:4000]
                self._persist_candidates_diff_locked(clean_harvest)
                self._candidates = clean_harvest
            pool_raw = dict(getattr(result, "pool_raw", {}) or {})
            if pool_raw and result.written and swap_ok is not False:
                self._state["pool_raw"] = pool_raw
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
                if len(tests) > 10000:
                    keep = sorted(
                        tests.items(),
                        key=lambda kv: float((kv[1] or {}).get("epoch") or 0),
                        reverse=True,
                    )[:10000]
                    self._state["server_tests"] = dict(keep)
                    pruned_all = True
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
        ][:4000]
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
        connected = lambda e: bool(e.get("connected")) if "connected" in e else bool(e.get("ok"))
        return {
            "tested": len(entries),
            "ok": sum(1 for e in entries if e.get("ok")),
            "connected": sum(1 for e in entries if connected(e)),
            "fast": sum(1 for e in entries if e.get("fast")),
            "google": sum(1 for e in entries if connected(e) and e.get("google_ok")),
            "gemini": sum(1 for e in entries if connected(e) and e.get("gemini_ok")),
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
                        and (v.get("client") == device or k == device)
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

    def local_result_raw(self, tag: str) -> str:
        """Raw share link stored with a previously successful local result."""
        tag = str(tag or "").strip()
        if not tag:
            return ""
        with self._lock:
            clients = self._state.get("local_clients") or {}
            for client in clients.values():
                if not isinstance(client, dict):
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
                             network: str | None = None) -> dict:
        now = _now_iso()
        now_epoch = time.time()
        ok_count = 0
        client_key = str(client or "local")[:64].strip() or "local"
        net = networks.normalize_network(network)
        profile_key = networks.profile_key(client_key, None if net == "unknown" else net)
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
                for key in ("speed_ok", "connected", "fast"):
                    entry[key] = bool(item.get(key))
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
            if len(stored) > 2000:
                keep = sorted(
                    stored.items(),
                    key=lambda kv: float(kv[1].get("tested_epoch", 0) or 0),
                    reverse=True,
                )[:2000]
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
            clients[profile_key] = {
                "client": client_key,
                "network": net,
                "profile": profile_key,
                "updated_at": now,
                "last_run": last,
                "results": stored,
            }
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
        """Working = real Telegram confirmation when present, else TCP ok."""
        tg = (entry or {}).get("telegram_ok")
        if isinstance(tg, bool):
            return tg
        return bool((entry or {}).get("ok"))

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
            if len(stored) > 2000:
                stored = dict(sorted(
                    stored.items(),
                    key=lambda kv: float(kv[1].get("tested_epoch", 0) or 0),
                    reverse=True,
                )[:2000])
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
