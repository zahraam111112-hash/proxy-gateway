"""Runs the gateway: refresh the pool, run sing-box, refresh again forever.

sing-box and Xray are child processes supervised by this loop. When a cycle
publishes a new config, the core is restarted onto it — but only after the new
file has been validated, and only after the core is confirmed to still be
running on it. If the restart fails, the previous config (snapshotted before
the cycle replaced the file on disk) is restored.

    python -m proxgate serve --config /var/lib/proxgate/sources.yaml
    python -m proxgate once  --config /var/lib/proxgate/sources.yaml
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import gc
import logging
import math
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone

import yaml

from . import config as config_builder
from .collector import run_cycle
from .telegram_proxy import (DEFAULT_PROXY_SOURCES, refresh_proxies as refresh_proxy_catalog,
                              speedtest_proxies)
from .store import Store, atomic_write_json, atomic_write_text

logger = logging.getLogger("proxgate")
_STARTED = time.time()

DEFAULTS = {
    "socks_port": 1080,
    "http_port": 8080,
    "config_path": "/var/lib/proxgate/singbox.json",
    "xray_config_path": "/var/lib/proxgate/xray.json",
    "xray_socks_port": 1081,
    "test_url": "https://www.gstatic.com/generate_204",
    "max_proxies": 20,
    "max_test": 400,
    "concurrency": 24,
    "timeout_s": 8.0,
    "refresh_minutes": 30,
    "retest_ok_minutes": 180,
    "cf_rescue": True,
    "cf_probe_count": 48,
    "cf_keep": 6,
    "max_rescue": 40,
    "proxy_enabled": True,
    "proxy_refresh_minutes": 60,
    "proxy_timeout_s": 4.0,
    "proxy_concurrency": 128,
    "proxy_tls_probe": True,
    "proxy_full_probe": True,
    "proxy_max_candidates": 3000,
    "proxy_retain_healthy_hours": 24,
}


def _as_bool(value, name: str) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    raise ValueError("%s must be true or false" % name)


def _as_int(value, name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool):
        raise ValueError("%s must be an integer" % name)
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError("%s must be an integer" % name) from None
    if not lo <= number <= hi:
        raise ValueError("%s must be between %d and %d" % (name, lo, hi))
    return number


def _as_float(value, name: str, lo: float, hi: float) -> float:
    if isinstance(value, bool):
        raise ValueError("%s must be a number" % name)
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError("%s must be a number" % name) from None
    if not math.isfinite(number) or not lo < number <= hi:
        raise ValueError("%s must be between %s and %s" % (name, lo, hi))
    return number


def validate_config(data) -> dict:
    """Validate and normalise a sources.yaml mapping. Raises ValueError."""
    if not isinstance(data, dict):
        raise ValueError("config must be a mapping")

    raw_sources = data.get("sources")
    if not isinstance(raw_sources, list) or not raw_sources:
        raise ValueError("at least one source is required")
    sources: list[dict] = []
    for index, item in enumerate(raw_sources, start=1):
        if not isinstance(item, dict):
            raise ValueError("source #%d must be a mapping" % index)
        url = str(item.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError("source #%d needs an http(s) url" % index)
        name = str(item.get("name") or "").strip() or url
        sources.append({"name": name, "url": url})

    merged = {**DEFAULTS, **{k: v for k, v in data.items() if k != "sources"}}
    clean: dict = {"sources": sources}

    clean["socks_port"] = _as_int(merged["socks_port"], "socks_port", 1, 65535)
    clean["http_port"] = _as_int(merged["http_port"], "http_port", 1, 65535)
    clean["xray_socks_port"] = _as_int(merged["xray_socks_port"], "xray_socks_port", 1, 65535)
    if len({clean["socks_port"], clean["http_port"], clean["xray_socks_port"]}) != 3:
        raise ValueError("socks_port, http_port and xray_socks_port must be distinct")
    clean["config_path"] = str(merged["config_path"]).strip() or DEFAULTS["config_path"]
    clean["xray_config_path"] = str(merged["xray_config_path"]).strip() or DEFAULTS["xray_config_path"]
    test_url = str(merged["test_url"]).strip()
    if not test_url.startswith(("http://", "https://")):
        raise ValueError("test_url must be an http(s) URL")
    clean["test_url"] = test_url
    clean["max_proxies"] = _as_int(merged["max_proxies"], "max_proxies", 1, 200)
    clean["max_test"] = _as_int(merged["max_test"], "max_test", 1, 2000)
    clean["concurrency"] = _as_int(merged["concurrency"], "concurrency", 1, 64)
    clean["timeout_s"] = _as_float(merged["timeout_s"], "timeout_s", 0.5, 120.0)
    clean["refresh_minutes"] = _as_int(merged["refresh_minutes"], "refresh_minutes", 1, 1440)
    clean["retest_ok_minutes"] = _as_int(
        merged["retest_ok_minutes"], "retest_ok_minutes", 1, 10080)
    clean["cf_rescue"] = _as_bool(merged["cf_rescue"], "cf_rescue")
    clean["cf_probe_count"] = _as_int(merged["cf_probe_count"], "cf_probe_count", 1, 200)
    clean["cf_keep"] = _as_int(merged["cf_keep"], "cf_keep", 1, 20)
    clean["max_rescue"] = _as_int(merged["max_rescue"], "max_rescue", 1, 200)
    clean["proxy_enabled"] = _as_bool(merged["proxy_enabled"], "proxy_enabled")
    clean["proxy_refresh_minutes"] = _as_int(
        merged["proxy_refresh_minutes"], "proxy_refresh_minutes", 1, 1440)
    clean["proxy_timeout_s"] = _as_float(
        merged["proxy_timeout_s"], "proxy_timeout_s", 0.5, 30.0)
    clean["proxy_concurrency"] = _as_int(
        merged["proxy_concurrency"], "proxy_concurrency", 1, 512)
    clean["proxy_tls_probe"] = _as_bool(merged["proxy_tls_probe"], "proxy_tls_probe")
    clean["proxy_full_probe"] = _as_bool(merged["proxy_full_probe"], "proxy_full_probe")
    clean["proxy_max_candidates"] = _as_int(
        merged["proxy_max_candidates"], "proxy_max_candidates", 1, 10000)
    clean["proxy_retain_healthy_hours"] = _as_int(
        merged["proxy_retain_healthy_hours"], "proxy_retain_healthy_hours", 1, 168)

    # Proxy source list: defaults live in telegram_proxy.DEFAULT_PROXY_SOURCES,
    # but a sources.yaml may override them without a code change.
    raw_proxy_sources = data.get("proxy_sources", merged.get("proxy_sources"))
    if raw_proxy_sources is None:
        raw_proxy_sources = copy.deepcopy(DEFAULT_PROXY_SOURCES)
    if not isinstance(raw_proxy_sources, list):
        raise ValueError("proxy_sources must be a list")
    proxy_sources = []
    for index, item in enumerate(raw_proxy_sources, start=1):
        if not isinstance(item, dict):
            raise ValueError("proxy source #%d must be a mapping" % index)
        url = str(item.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError("proxy source #%d needs an http(s) url" % index)
        name = str(item.get("name") or "").strip() or url
        fmt = str(item.get("format") or "text").strip().lower()
        if fmt not in ("text", "0xradikal-json"):
            raise ValueError("proxy source #%d has unknown format %r" % (index, fmt))
        proxy_sources.append({
            "name": name,
            "url": url,
            "format": fmt,
            "verified": bool(item.get("verified")),
        })
    clean["proxy_sources"] = proxy_sources

    for key in DEFAULTS:
        if key not in clean:
            clean[key] = merged[key]
    for key, value in data.items():
        if key not in clean and key != "sources":
            clean[key] = value
    return clean


def read_config(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return validate_config(data)


def load_settings(path: str) -> dict:
    try:
        return read_config(path)
    except (OSError, ValueError) as exc:
        raise SystemExit("invalid config %s: %s" % (path, exc)) from exc


def write_config(path: str, data) -> dict:
    clean = validate_config(data)
    text = yaml.safe_dump(clean, sort_keys=False, allow_unicode=True)
    atomic_write_text(path, text)
    return clean


def write_health_hint(settings: dict, state_dir: str) -> None:
    """Tell the stdlib healthcheck which port/URL the live config uses."""
    path = os.environ.get("PROXGATE_HEALTH_FILE") or os.path.join(state_dir, "health.json")
    try:
        atomic_write_json(path, {
            "socks_port": int(settings["socks_port"]),
            "test_url": str(settings["test_url"]),
        })
    except OSError as exc:
        logger.warning("could not write health hint %s: %s", path, exc)


class Core:
    """One proxy core, kept alive across config swaps.

    Each core has its own config file, its own process, and its own validator,
    because the two cores disagree about how to be asked whether a file is
    good: sing-box takes `check -c`, Xray takes `run -test -c`.
    """

    def __init__(self, binary: str, config_path: str, validate) -> None:
        self.binary = binary
        self.config_path = config_path
        self.validate = validate
        self.proc: subprocess.Popen | None = None

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self) -> bool:
        if not os.path.exists(self.config_path):
            logger.error("%s: no config at %s; core not started",
                         self.binary, self.config_path)
            return False
        ok, why = self.validate(self.binary, self.config_path)
        if not ok:
            logger.error("%s: refusing to start on an invalid config: %s",
                         self.binary, why)
            return False
        logger.info("starting %s on %s", self.binary, self.config_path)
        # Serving cores do not need one Go scheduler P per host CPU; the host is
        # shared and the container is capped, so 2 keeps threads/GC lean.
        env = os.environ.copy()
        env["GOMAXPROCS"] = "2"
        self.proc = subprocess.Popen(
            [self.binary, "run", "-c", self.config_path],
            stdout=sys.stderr, stderr=sys.stderr, env=env,
        )
        return True

    def restart(self) -> bool:
        """Replace the process, then confirm it stayed up."""
        self.stop()
        if not self.start():
            return False
        time.sleep(1.5)
        if not self.running():
            logger.error("%s exited immediately after restart (rc=%s)",
                         self.binary, self.proc.returncode)
            return False
        return True

    def stop(self) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None


def _read_bytes(path: str) -> bytes | None:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        return None


def _restore_file(path: str, data: bytes | None) -> None:
    if data is None:
        _unlink(path)
        return
    tmp = path + ".rollback.tmp"
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def _swap_onto(core: Core, previous: bytes | None) -> bool:
    """Restart `core` onto the config now on disk, rolling back if it will not run.

    `previous` is the config bytes snapshotted by the caller BEFORE the cycle
    replaced the file. Copying the file at this point would only copy the new
    config and make the rollback a no-op.
    """
    if not core.running():
        if core.start():
            time.sleep(1.5)
            if core.running():
                return True
            logger.error("%s exited immediately after start (rc=%s)",
                         core.binary, core.proc.returncode if core.proc else "?")
        if previous is not None:
            logger.error("%s: new config did not come up; restoring previous on disk",
                         core.binary)
            try:
                _restore_file(core.config_path, previous)
            except OSError as exc:
                logger.error("rollback write failed: %s", exc)
        return False

    if core.restart():
        return True

    logger.error("%s: new config did not come up; rolling back", core.binary)
    if previous is not None:
        try:
            _restore_file(core.config_path, previous)
        except OSError as exc:
            logger.error("rollback write failed: %s", exc)
            return False
        if core.restart():
            logger.info("%s: rolled back to the previous config", core.binary)
        else:
            logger.error("%s: rollback config also failed to start", core.binary)
    else:
        _unlink(core.config_path)
    return False


async def cycle(settings: dict, singbox: Core, xray: Core | None, *,
                store: Store | None = None, core_lock: asyncio.Lock | None = None) -> bool:
    xray_socks_port = int(settings["xray_socks_port"]) if xray else None

    # Snapshot BEFORE run_cycle replaces the files on disk.
    previous_singbox = _read_bytes(singbox.config_path)
    previous_xray = _read_bytes(xray.config_path) if xray else None
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    started = time.monotonic()

    result = await run_cycle(
        sources=settings["sources"],
        binary=singbox.binary,
        config_path=singbox.config_path,
        test_url=settings["test_url"],
        max_proxies=int(settings["max_proxies"]),
        max_test=int(settings["max_test"]),
        concurrency=int(settings["concurrency"]),
        timeout_s=float(settings["timeout_s"]),
        socks_port=int(settings["socks_port"]),
        http_port=int(settings["http_port"]),
        xray_binary=xray.binary if xray else None,
        xray_config_path=xray.config_path if xray else None,
        xray_socks_port=xray_socks_port,
        blacklist=store.blacklist_tags() if store else None,
        cf_rescue=bool(settings.get("cf_rescue", True)),
        cf_probe_count=int(settings.get("cf_probe_count", 48)),
        cf_keep=int(settings.get("cf_keep", 6)),
        max_rescue=int(settings.get("max_rescue", 40)),
        cf_clean_ips=store.cf_ips() if store else None,
        test_memory=store.server_tests() if store else None,
        retest_ok_minutes=int(settings.get("retest_ok_minutes", 180)),
        yield_stats=store.yield_stats() if store else None,
    )
    logger.info("cycle: %s", result.summary)

    xray_swap_ok: bool | None = None

    async def _locked_swap(core: Core, previous: bytes | None) -> bool:
        if core_lock is not None:
            async with core_lock:
                return await asyncio.to_thread(_swap_onto, core, previous)
        return await asyncio.to_thread(_swap_onto, core, previous)

    # Xray first: the sing-box config chains to it over loopback, so a sing-box
    # restart built on a pool Xray never accepted would carry a dead outbound.
    if xray and result.xray_written:
        xray_swap_ok = await _locked_swap(xray, previous_xray)
        if not xray_swap_ok:
            logger.error("xray is not running; the next cycle will drop its pool")

    swap_ok: bool | None = None
    if result.written:
        swap_ok = await _locked_swap(singbox, previous_singbox)
    # If nothing was published, the old config is still on disk and still
    # running. Nothing to do — and emphatically not "restart onto an empty pool".

    if store is not None:
        store.record_cycle(
            result, started_at=started_at, duration_s=time.monotonic() - started,
            swap_ok=swap_ok, xray_swap_ok=xray_swap_ok,
        )
    return bool(swap_ok) if result.written else False


async def _guarded_cycle(settings: dict, singbox: Core, xray: Core | None,
                         store: Store | None, core_lock: asyncio.Lock) -> bool:
    try:
        return await cycle(settings, singbox, xray, store=store, core_lock=core_lock)
    except asyncio.CancelledError:
        raise
    except Exception as exc:                       # noqa: BLE001 — the loop must survive
        logger.exception("cycle failed; will retry next interval")
        if store is not None:
            store.record_error("%s: %s" % (type(exc).__name__, exc))
        return False
    finally:
        # Release cyclic test objects promptly; Python keeps arenas otherwise.
        gc.collect()


async def serve(settings: dict, singbox: Core, xray: Core | None, *,
                config_path: str | None = None, store: Store | None = None,
                proxy_refresh: bool = False) -> None:
    loop = asyncio.get_running_loop()
    stopping = asyncio.Event()
    wake = asyncio.Event()
    proxy_wake = asyncio.Event()
    proxy_speed_wake = asyncio.Event()
    proxy_lock = asyncio.Lock()
    core_lock = asyncio.Lock()

    def on_signal(*_):
        logger.info("shutdown requested")
        loop.call_soon_threadsafe(stopping.set)

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, on_signal)
        except (NotImplementedError, RuntimeError):
            signal.signal(sig, on_signal)

    state_dir = (
        os.environ.get("PROXGATE_STATE_DIR")
        or (os.path.dirname(os.path.abspath(config_path)) if config_path else os.getcwd())
    )
    write_health_hint(settings, state_dir)

    # The volume usually still holds a good pool from before the restart. Run
    # on it immediately rather than staying deaf until a whole cycle finishes.
    if xray:
        await asyncio.to_thread(xray.start)
    await asyncio.to_thread(singbox.start)

    async def _restart_cores() -> dict:
        async with core_lock:
            results: dict[str, bool] = {}
            for name, core in (("xray", xray), ("singbox", singbox)):
                if core is None:
                    continue
                if core.running():
                    results[name] = await asyncio.to_thread(core.restart)
                else:
                    results[name] = await asyncio.to_thread(core.start)
            return results

    panel_server = None
    panel_password = os.environ.get("PROXGATE_PANEL_PASSWORD", "")
    if panel_password:
        if not config_path:
            logger.warning("panel not started: no --config path")
        else:
            try:
                from . import panel

                controller = panel.PanelController(
                    config_path=config_path,
                    store=store or Store(os.path.join(state_dir, "status.json")),
                    singbox=singbox,
                    xray=xray,
                    loop=loop,
                    started_at=_STARTED,
                    refresh_cb=lambda: loop.call_soon_threadsafe(wake.set),
                    restart_cb=_restart_cores,
                    read_config=read_config,
                    write_config=write_config,
                    validate_config=validate_config,
                    health_hint_cb=lambda s: write_health_hint(s, state_dir),
                    initial_settings=settings,
                    probe_token=os.environ.get("PROXGATE_PROBE_TOKEN", ""),
                    public_url=os.environ.get("PROXGATE_PUBLIC_URL", ""),
                    proxy_refresh_cb=(lambda: loop.call_soon_threadsafe(proxy_wake.set))
                    if proxy_refresh else None,
                    proxy_speed_cb=(lambda: loop.call_soon_threadsafe(proxy_speed_wake.set))
                    if proxy_refresh else None,
                )
                panel_host = os.environ.get("PROXGATE_PANEL_HOST", "0.0.0.0")
                panel_port = int(os.environ.get("PROXGATE_PANEL_PORT", "8787"))
                panel_server = panel.start_panel(
                    controller,
                    host=panel_host,
                    port=panel_port,
                    username=os.environ.get("PROXGATE_PANEL_USER", "admin"),
                    password=panel_password,
                    probe_token=os.environ.get("PROXGATE_PROBE_TOKEN", ""),
                )
                logger.info("panel listening on %s:%d", panel_host, panel_port)
            except Exception:                  # noqa: BLE001 — panel failure must not kill gateway
                logger.exception("panel failed to start; gateway continues without it")
    else:
        logger.warning("panel disabled: set PROXGATE_PANEL_PASSWORD to enable it")

    async def _proxy_loop() -> None:
        """Periodic Telegram MTProto proxy catalog refresh (independent of the
        fail-closed VPN pool; never touches sing-box/Xray cores)."""
        while not stopping.is_set():
            cfg = settings
            if cfg.get("proxy_enabled", True):
                state = store.meta_get("proxy_state", {}) or {}
                last = float(state.get("last_refresh_epoch") or 0)
                interval = max(60, int(cfg.get("proxy_refresh_minutes", 60)) * 60)
                due = proxy_wake.is_set() or not state.get("last_refresh_epoch") or (time.time() - last >= interval)
                if due:
                    proxy_wake.clear()
                    async with proxy_lock:
                        cfg_now = settings
                        try:
                            await refresh_proxy_catalog(
                                store,
                                cfg_now.get("proxy_sources") or DEFAULT_PROXY_SOURCES,
                                timeout_s=float(cfg_now.get("proxy_timeout_s", 4.0)),
                                concurrency=int(cfg_now.get("proxy_concurrency", 128)),
                                tls_probe=bool(cfg_now.get("proxy_tls_probe", True)),
                                full_probe=bool(cfg_now.get("proxy_full_probe", True)),
                                max_candidates=int(cfg_now.get("proxy_max_candidates", 3000)),
                                retain_healthy_hours=int(cfg_now.get("proxy_retain_healthy_hours", 24)),
                            )
                        except asyncio.CancelledError:
                            raise
                        except Exception:      # noqa: BLE001 — keep gateway alive
                            logger.exception("proxy catalog refresh failed; will retry")
                state = store.meta_get("proxy_state", {}) or {}
                fresh = float(state.get("last_refresh_epoch") or 0)
                if fresh:
                    wait_s = max(30.0, interval - (time.time() - fresh))
                else:
                    wait_s = 300.0
            else:
                wait_s = 300.0

            stop_wait = asyncio.create_task(stopping.wait())
            wake_wait = asyncio.create_task(proxy_wake.wait())
            try:
                await asyncio.wait(
                    {stop_wait, wake_wait}, timeout=wait_s,
                    return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in (stop_wait, wake_wait):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(stop_wait, wake_wait, return_exceptions=True)

    async def _proxy_speed_loop() -> None:
        """On-demand SPEED TEST over the existing proxy catalog (no feed fetch)."""
        while not stopping.is_set():
            stop_wait = asyncio.create_task(stopping.wait())
            speed_wait = asyncio.create_task(proxy_speed_wake.wait())
            try:
                await asyncio.wait(
                    {stop_wait, speed_wait},
                    return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in (stop_wait, speed_wait):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(stop_wait, speed_wait, return_exceptions=True)
            if stopping.is_set():
                break
            if not proxy_speed_wake.is_set():
                continue
            proxy_speed_wake.clear()
            async with proxy_lock:
                cfg_now = settings
                try:
                    await speedtest_proxies(
                        store,
                        timeout_s=float(cfg_now.get("proxy_timeout_s", 4.0)),
                        concurrency=int(cfg_now.get("proxy_concurrency", 128)),
                        tls_probe=bool(cfg_now.get("proxy_tls_probe", True)),
                        full_probe=bool(cfg_now.get("proxy_full_probe", True)),
                        max_candidates=int(cfg_now.get("proxy_max_candidates", 3000)),
                    )
                except asyncio.CancelledError:
                    raise
                except Exception:              # noqa: BLE001 — keep gateway alive
                    logger.exception("proxy speedtest failed; will retry on demand")

    proxy_task = None
    proxy_speed_task = None
    if proxy_refresh and store is not None:
        proxy_task = asyncio.create_task(_proxy_loop())
        proxy_speed_task = asyncio.create_task(_proxy_speed_loop())

    try:
        while not stopping.is_set():
            if config_path:
                try:
                    reloaded = read_config(config_path)
                    if reloaded != settings:
                        logger.info("configuration reloaded from %s", config_path)
                    settings = reloaded
                    write_health_hint(settings, state_dir)
                except (OSError, ValueError) as exc:
                    logger.warning("configuration reload failed; keeping the last good one: %s", exc)

            interval = max(60, int(settings["refresh_minutes"]) * 60)
            cycle_task = asyncio.create_task(
                _guarded_cycle(settings, singbox, xray, store, core_lock))
            stop_task = asyncio.create_task(stopping.wait())
            done, pending = await asyncio.wait(
                {cycle_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                if task is not cycle_task:
                    task.cancel()

            if stopping.is_set():
                if not cycle_task.done():
                    cycle_task.cancel()
                    try:
                        await cycle_task
                    except (asyncio.CancelledError, Exception):  # noqa: BLE001
                        pass
                break

            if wake.is_set():
                wake.clear()
                continue

            wake_task = asyncio.create_task(wake.wait())
            stop_task = asyncio.create_task(stopping.wait())
            try:
                done, pending = await asyncio.wait(
                    {wake_task, stop_task}, timeout=interval,
                    return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in (wake_task, stop_task):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(wake_task, stop_task, return_exceptions=True)
            if stopping.is_set():
                break
            if wake.is_set():
                wake.clear()
    finally:
        for task in (proxy_task, proxy_speed_task):
            if task is not None and not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):  # noqa: BLE001
                    pass
        if panel_server is not None:
            try:
                panel_server.shutdown()
                panel_server.server_close()
            except Exception:              # noqa: BLE001
                pass
        await asyncio.to_thread(singbox.stop)
        if xray:
            await asyncio.to_thread(xray.stop)
        logger.info("gateway stopped")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proxgate")
    parser.add_argument("command", choices=("serve", "once"))
    parser.add_argument("--config", required=True, help="path to sources.yaml")
    parser.add_argument("--binary", default=None, help="sing-box binary (default: from PATH)")
    parser.add_argument("--xray-binary", default=None,
                        help="xray binary (default: from PATH); omit to run sing-box only")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
    )
    # httpx logs a line per test request — hundreds per cycle. Keep the log
    # tail readable; real failures still surface from tester/collector logs.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)

    config_path = args.config
    if not os.path.exists(config_path):
        default = os.environ.get("PROXGATE_DEFAULT_CONFIG")
        if default and os.path.exists(default):
            os.makedirs(os.path.dirname(os.path.abspath(config_path)), exist_ok=True)
            shutil.copyfile(default, config_path)
            logger.info("seeded %s from %s", config_path, default)

    settings = load_settings(config_path)
    state_dir = os.environ.get("PROXGATE_STATE_DIR") or os.path.dirname(os.path.abspath(config_path))
    store = Store(os.path.join(state_dir, "status.json"))

    binary = args.binary or os.environ.get("SING_BOX_BIN") or "sing-box"
    singbox = Core(binary, settings["config_path"], config_builder.validate)

    xray_binary = args.xray_binary or os.environ.get("XRAY_BIN") or ""
    xray = (Core(xray_binary, settings["xray_config_path"], config_builder.validate_xray)
            if xray_binary else None)
    if xray is None:
        logger.info("no xray binary given; running sing-box alone")

    if args.command == "once":
        asyncio.run(cycle(settings, singbox, xray, store=store))
        return 0

    asyncio.run(serve(settings, singbox, xray, config_path=config_path, store=store,
                      proxy_refresh=bool(settings.get("proxy_enabled", True))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
