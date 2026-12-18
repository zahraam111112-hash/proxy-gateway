"""Live resource monitor and settings-based load estimates."""
from types import SimpleNamespace

import pytest

from proxgate import resources


def test_estimate_load_levels_and_reasons():
    low = resources.estimate_load(
        {"mode": "vpn", "limit": "20", "concurrency": "1", "timeout": "5",
         "goal": "connected", "goal_count": "5", "max_total": "100",
         "speed_bytes": "500000", "speed_timeout": "10"}, browser_available=False)
    assert low["level"] == "low" and low["label"] == "کم"
    assert low["mode"] == "vpn" and low["ram_base_mb"] < 80
    assert low["ram_with_browser_mb"] is None
    assert any("مرورگر" in r for r in low["reasons"])

    high = resources.estimate_load(
        {"mode": "vpn", "limit": "200", "concurrency": "8", "timeout": "60",
         "goal": "fast_gemini", "goal_count": "40", "max_total": "2000",
         "speed_bytes": "5000000", "speed_timeout": "40"}, browser_available=True)
    assert high["level"] == "high" and high["label"] == "زیاد"
    assert high["ram_with_browser_mb"] > high["ram_base_mb"] > 80
    joined = " ".join(high["reasons"])
    assert "limit" in joined or "۲۰۰" in joined or "200" in joined
    assert "هم‌زمانی" in joined and "جمینای" in joined
    assert high["score"] > low["score"]

    mid = resources.estimate_load(
        {"limit": "50", "concurrency": "3", "timeout": "6", "goal": "connected"},
        browser_available=True)
    assert mid["level"] in ("medium", "high")
    assert mid["ram_with_browser_mb"] is not None


def test_estimate_proxy_mode_is_light():
    res = resources.estimate_load(
        {"mode": "proxy", "pxLimit": "100", "pxConcurrency": "8", "pxTimeout": "2.5"},
        browser_available=True)
    assert res["mode"] == "proxy" and res["level"] == "low"
    assert "sing-box" in res["summary"] and "مرورگر" in res["summary"]
    heavy = resources.estimate_load(
        {"mode": "proxy", "pxLimit": "500", "pxConcurrency": "32", "pxTimeout": "20"},
        browser_available=True)
    assert heavy["score"] > res["score"]
    assert heavy["level"] in ("medium", "high")


def test_guide_items_cover_settings():
    guide = resources.guide_items()
    keys = {item["key"] for item in guide}
    for expected in ("limit", "concurrency", "gemini", "timeout", "speed", "proxy"):
        assert expected in keys
    assert all(item["title"] and item["text"] for item in guide)


class _Proc:
    def __init__(self, pid, name, rss_mb, cpu_secs, kids=None, exe="", cmd=None):
        self.pid = pid
        self._name = name
        self._rss = int(rss_mb * 1024 * 1024)
        self.cpu_secs = float(cpu_secs)
        self._kids = kids or []
        self._exe = exe
        self._cmd = cmd or []

    def memory_info(self):
        return SimpleNamespace(rss=self._rss)

    def cpu_times(self):
        return SimpleNamespace(user=self.cpu_secs * 0.6, system=self.cpu_secs * 0.4)

    def name(self):
        return self._name

    def exe(self):
        return self._exe

    def cmdline(self):
        return list(self._cmd)

    def children(self, recursive=True):
        out = list(self._kids)
        if recursive:
            for kid in self._kids:
                out.extend(kid.children(recursive=True))
        return out


def test_resource_monitor_samples_tree_cpu_and_memory(monkeypatch):
    now = [100.0]

    class FakePsutil:
        logical = 4

        def __init__(self):
            self.sys_tick = [0.0, 0.0]   # busy, total

        def cpu_count(self, logical=True):
            return 4

        def cpu_times(self):
            busy, total = self.sys_tick
            idle = max(0.0, total - busy)
            return SimpleNamespace(user=max(0.0, busy - idle * 0.1), nice=0.0,
                                    system=idle * 0.1, idle=idle, iowait=0.0,
                                    irq=0.0, softirq=0.0, steal=0.0)

        def virtual_memory(self):
            return SimpleNamespace(total=8 * 1024 ** 3, available=6 * 1024 ** 3,
                                   percent=25.0)

    fake = FakePsutil()
    main = _Proc(100, "ProxGateLocal.exe", 20, 1.0, exe="ProxGateLocal.exe")
    singbox = _Proc(200, "sing-box.exe", 10, 0.5, exe="sing-box.exe")
    chrome = _Proc(300, "chrome.exe", 100, 0.0, exe="chrome.exe")
    helper = _Proc(301, "chrome.exe", 50, 0.0, exe="chrome.exe")
    chrome._kids = [helper]
    main._kids = [singbox, chrome]
    procs = {100: main, 200: singbox, 300: chrome, 301: helper}
    fake.Process = lambda pid: procs[int(pid)]
    monkeypatch.setattr(resources, "psutil", fake)
    monkeypatch.setattr(resources.time, "time", lambda: 1000.0)

    monitor = resources.ResourceMonitor(pid=100, clock=lambda: now[0])
    first = monitor.sample()
    assert first["available"] is True
    assert first["process"]["rss_mb"] == 180.0
    assert first["process"]["cpu_percent"] == 0.0
    assert first["process"]["children"] == 3
    assert first["process"]["rss_percent"] == pytest.approx(180 / 8192 * 100, abs=0.1)
    groups = {g["key"]: g for g in first["breakdown"]}
    assert groups["main"]["rss_mb"] == 20.0 and groups["main"]["count"] == 1
    assert groups["singbox"]["rss_mb"] == 10.0 and groups["singbox"]["count"] == 1
    assert groups["browser"]["rss_mb"] == 150.0 and groups["browser"]["count"] == 2
    assert groups["other"]["count"] == 0
    assert first["system"]["logical_cpus"] == 4

    # 2 seconds pass; the tree consumes 6 CPU-seconds -> 75% of 4 cores total.
    now[0] = 102.0
    main.cpu_secs += 2.0
    singbox.cpu_secs += 2.0
    chrome.cpu_secs += 2.0
    fake.sys_tick = [4.0, 8.0]                 # 50% system busy this interval
    second = monitor.sample()
    assert second["process"]["cpu_percent"] == 75.0
    assert second["process"]["peak_cpu_percent"] == 75.0
    assert second["system"]["cpu_total_percent"] == 50.0
    assert second["system"]["memory_used_percent"] == 25.0
    assert second["system"]["memory_total_mb"] == 8192.0
    assert second["system"]["memory_used_mb"] == 2048.0
    groups2 = {g["key"]: g for g in second["breakdown"]}
    assert groups2["main"]["cpu_percent"] == 25.0
    assert groups2["singbox"]["cpu_percent"] == 25.0
    assert groups2["browser"]["cpu_percent"] == 25.0
    assert second["samples"] == 2


def test_resource_monitor_unavailable_without_psutil(monkeypatch):
    monkeypatch.setattr(resources, "psutil", None)
    monitor = resources.ResourceMonitor(pid=123)
    assert monitor.ensure_started() is False
    snap = monitor.snapshot()
    assert snap["available"] is False
    report = resources.build_report(snap, {"limit": "50", "concurrency": "3"})
    assert report["ok"] is True and report["available"] is False
    assert report["estimate"]["level"] in ("low", "medium", "high")
    assert report["guide"]
