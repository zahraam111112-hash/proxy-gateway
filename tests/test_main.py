"""Supervisor, config validation, rollback and health-hint tests."""
import asyncio
import json

import pytest
import yaml

from proxgate import __main__ as main
from proxgate.collector import CycleResult
from proxgate.store import Store


def _cfg(tmp_path, **over):
    data = {
        "sources": [{"name": "s", "url": "https://example.com/sub.txt"}],
        "config_path": str(tmp_path / "singbox.json"),
        "xray_config_path": str(tmp_path / "xray.json"),
        "max_test": 20,
        "max_proxies": 5,
        "concurrency": 4,
        "timeout_s": 3.0,
        "refresh_minutes": 10,
    }
    data.update(over)
    return data


def test_validate_config_normalises_strings_and_applies_defaults(tmp_path):
    clean = main.validate_config({
        "sources": [{"url": "https://example.com/a.txt"}],
        "max_test": "123",
        "timeout_s": "4.5",
    })
    assert clean["sources"][0]["name"] == "https://example.com/a.txt"
    assert clean["max_test"] == 123
    assert clean["timeout_s"] == 4.5
    assert clean["socks_port"] == 1080
    assert clean["refresh_minutes"] == 30
    assert clean["cf_rescue"] is True
    assert clean["cf_probe_count"] == 48
    assert clean["retest_ok_minutes"] == 180


def test_validate_config_accepts_retest_ttl():
    clean = main.validate_config({
        "sources": [{"url": "https://example.com/a.txt"}],
        "retest_ok_minutes": "240",
    })
    assert clean["retest_ok_minutes"] == 240
    with pytest.raises(ValueError):
        main.validate_config({"sources": [{"url": "https://x"}], "retest_ok_minutes": 0})


def test_validate_config_accepts_cf_rescue_controls(tmp_path):
    clean = main.validate_config({
        "sources": [{"url": "https://example.com/a.txt"}],
        "cf_rescue": "false",
        "cf_probe_count": "20",
        "cf_keep": "4",
        "max_rescue": "10",
    })
    assert clean["cf_rescue"] is False
    assert (clean["cf_probe_count"], clean["cf_keep"], clean["max_rescue"]) == (20, 4, 10)
    with pytest.raises(ValueError):
        main.validate_config({"sources": [{"url": "https://x"}], "cf_rescue": "maybe"})
    with pytest.raises(ValueError):
        main.validate_config({"sources": [{"url": "https://x"}], "cf_keep": 99})


@pytest.mark.parametrize("bad", [
    {"sources": []},
    {"sources": [{"url": "ftp://x"}]},
    {"sources": [{"url": "https://x"}], "socks_port": 8080},          # clash with default http_port
    {"sources": [{"url": "https://x"}], "max_test": 0},
    {"sources": [{"url": "https://x"}], "concurrency": 999},
    {"sources": [{"url": "https://x"}], "timeout_s": "nan"},
    {"sources": [{"url": "https://x"}], "refresh_minutes": "x"},
    {"sources": [{"url": "https://x"}], "test_url": "not-a-url"},
])
def test_validate_config_rejects_bad_values(bad):
    with pytest.raises(ValueError):
        main.validate_config(bad)


def test_config_roundtrip_preserves_sources_and_settings(tmp_path):
    path = tmp_path / "sources.yaml"
    clean = main.write_config(path, _cfg(tmp_path, max_test=42))
    loaded = main.read_config(str(path))
    assert loaded == clean
    raw = yaml.safe_load(path.read_text())
    assert raw["max_test"] == 42
    assert raw["sources"][0]["url"] == "https://example.com/sub.txt"


def test_write_health_hint_uses_env_path(tmp_path, monkeypatch):
    hint = tmp_path / "health.json"
    monkeypatch.setenv("PROXGATE_HEALTH_FILE", str(hint))
    main.write_health_hint({"socks_port": 1234, "test_url": "https://x/204"}, str(tmp_path))
    assert json.loads(hint.read_text()) == {"socks_port": 1234, "test_url": "https://x/204"}


class FakeCore:
    def __init__(self, path, *, running=True, start_ok=True, restart_sequence=None):
        self.binary = "sing-box"
        self.config_path = str(path)
        self._running = running
        self.start_ok = start_ok
        self.restart_sequence = list(restart_sequence or [])
        self.seen = []
        self.proc = None

    def running(self):
        return self._running

    def start(self):
        self.seen.append(("start", open(self.config_path).read() if self._running or True else ""))
        self._running = self.start_ok
        return self.start_ok

    def restart(self):
        self.seen.append(("restart", open(self.config_path).read()))
        result = self.restart_sequence.pop(0) if self.restart_sequence else True
        self._running = bool(result)
        return bool(result)


def test_swap_onto_restores_previous_bytes_after_failed_restart(tmp_path):
    path = tmp_path / "singbox.json"
    path.write_text('{"new": true}')
    old = b'{"old": true}'
    core = FakeCore(path, restart_sequence=[False, True])

    ok = main._swap_onto(core, old)

    assert ok is False
    assert [text for _, text in core.seen] == ['{"new": true}', '{"old": true}']
    assert json.loads(path.read_text()) == {"old": True}


def test_swap_onto_keeps_new_config_when_restart_succeeds(tmp_path):
    path = tmp_path / "singbox.json"
    path.write_text('{"new": true}')
    core = FakeCore(path)
    assert main._swap_onto(core, b'{"old": true}') is True
    assert json.loads(path.read_text()) == {"new": True}


def test_swap_onto_not_running_restores_previous_on_start_failure(tmp_path):
    path = tmp_path / "singbox.json"
    path.write_text('{"new": true}')
    core = FakeCore(path, running=False, start_ok=False)
    assert main._swap_onto(core, b'{"old": true}') is False
    assert json.loads(path.read_text()) == {"old": True}


async def test_cycle_snapshots_previous_config_before_run_cycle_replaces_it(tmp_path, monkeypatch):
    singbox_path = tmp_path / "singbox.json"
    singbox_path.write_text('{"old": true}')
    core = FakeCore(singbox_path, restart_sequence=[False, True])
    settings = main.validate_config(_cfg(tmp_path))
    store = Store(str(tmp_path / "status.json"))

    async def fake_run_cycle(**_kwargs):
        singbox_path.write_text('{"new": true}')
        result = CycleResult(sources_ok=1, tested=4, working=1, written=True)
        result.sources = []
        result.source_reports = [{"name": "s", "url": "https://example.com/sub.txt", "ok": True, "links": 4, "error": ""}]
        result.singbox_meta = [{"tag": "vless-1", "scheme": "vless", "server": "1.1.1.1", "port": 443}]
        return result

    monkeypatch.setattr(main, "run_cycle", fake_run_cycle)
    ok = await main.cycle(settings, core, None, store=store)

    assert ok is False
    assert [text for _, text in core.seen] == ['{"new": true}', '{"old": true}']
    assert json.loads(singbox_path.read_text()) == {"old": True}
    snap = store.snapshot()
    assert snap["last_cycle"]["swap_ok"] is False
    assert snap["pool"]["singbox"] == []


async def test_cycle_passes_store_blacklist_to_collector(tmp_path, monkeypatch):
    core = FakeCore(tmp_path / "singbox.json", running=False)
    settings = main.validate_config(_cfg(tmp_path))
    store = Store(str(tmp_path / "status.json"))
    store.add_blacklist("vless-bad", "bad")
    seen = {}

    async def fake_run_cycle(**kwargs):
        seen.update(kwargs)
        return CycleResult()

    monkeypatch.setattr(main, "run_cycle", fake_run_cycle)
    await main.cycle(settings, core, None, store=store)
    assert seen["blacklist"] == {"vless-bad"}


async def test_serve_cancels_inflight_cycle_on_stop(tmp_path, monkeypatch):
    config_path = tmp_path / "sources.yaml"
    main.write_config(config_path, _cfg(tmp_path))
    monkeypatch.setenv("PROXGATE_HEALTH_FILE", str(tmp_path / "health.json"))
    monkeypatch.delenv("PROXGATE_PANEL_PASSWORD", raising=False)

    class ServeCore:
        binary = "sing-box"
        config_path = str(tmp_path / "singbox.json")
        proc = None

        def __init__(self):
            self.started = False
            self.stopped = False

        def running(self):
            return self.started and not self.stopped

        def start(self):
            self.started = True
            return True

        def stop(self):
            self.stopped = True

        def restart(self):
            return True

    core = ServeCore()
    settings = main.validate_config(_cfg(tmp_path))
    started = asyncio.Event()
    cancelled = asyncio.Event()
    handlers = {}

    monkeypatch.setattr(main.signal, "signal", lambda sig, fn: handlers.__setitem__(sig, fn))

    async def slow_cycle(*_args, **_kwargs):
        started.set()
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    monkeypatch.setattr(main, "cycle", slow_cycle)
    task = asyncio.create_task(
        main.serve(settings, core, None, config_path=str(config_path)))
    await asyncio.wait_for(started.wait(), timeout=5)
    handlers[main.signal.SIGTERM](main.signal.SIGTERM, None)
    await asyncio.wait_for(task, timeout=5)

    assert cancelled.is_set()
    assert core.stopped is True


async def test_serve_starts_panel_and_wakes_on_refresh(tmp_path, monkeypatch):
    import base64
    import socket

    import httpx

    config_path = tmp_path / "sources.yaml"
    main.write_config(config_path, _cfg(tmp_path))
    monkeypatch.setenv("PROXGATE_HEALTH_FILE", str(tmp_path / "health.json"))
    monkeypatch.setenv("PROXGATE_PANEL_PASSWORD", "pw")
    monkeypatch.setenv("PROXGATE_PANEL_USER", "admin")
    monkeypatch.setenv("PROXGATE_PANEL_HOST", "127.0.0.1")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    monkeypatch.setenv("PROXGATE_PANEL_PORT", str(port))

    class ServeCore:
        binary = "sing-box"
        config_path = str(tmp_path / "singbox.json")
        proc = None

        def running(self):
            return True

        def start(self):
            return True

        def stop(self):
            return None

        def restart(self):
            return True

    core = ServeCore()
    settings = main.validate_config(_cfg(tmp_path))
    cycles = []
    handlers = {}
    monkeypatch.setattr(main.signal, "signal", lambda sig, fn: handlers.__setitem__(sig, fn))

    async def fast_cycle(*_args, **_kwargs):
        cycles.append(1)
        return CycleResult()

    monkeypatch.setattr(main, "cycle", fast_cycle)
    task = asyncio.create_task(
        main.serve(settings, core, None, config_path=str(config_path)))
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}
    try:
        status = None
        for _ in range(50):
            await asyncio.sleep(0.05)
            try:
                async with httpx.AsyncClient() as client:
                    res = await client.get("http://127.0.0.1:%d/api/status" % port, headers=auth)
                if res.status_code == 200:
                    status = res.json()
                    break
            except Exception:                      # noqa: BLE001
                pass
        assert status is not None and status["ok"] is True
        headers = {**auth, "X-Requested-With": "proxgate-panel"}
        async with httpx.AsyncClient() as client:
            res = await client.post("http://127.0.0.1:%d/api/refresh" % port, headers=headers)
        assert res.status_code == 200
        for _ in range(50):
            if len(cycles) >= 2:
                break
            await asyncio.sleep(0.05)
        assert len(cycles) >= 2
    finally:
        handlers[main.signal.SIGTERM](main.signal.SIGTERM, None)
        await asyncio.wait_for(task, timeout=5)
