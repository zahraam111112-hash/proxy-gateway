"""Stage 3 tests: local batching and adaptive download-speed sampling."""
import socket
import threading
import time

import pytest

from proxgate import local_probe


def test_group_config_gives_each_candidate_its_own_inbound_and_route():
    candidates = [
        {"tag": "a", "profile": {"type": "shadowsocks", "server": "1.1.1.1",
                                 "server_port": 8388, "method": "aes-256-gcm",
                                 "password": "x", "tag": "old"}},
        {"tag": "b", "profile": {"type": "vless", "server": "2.2.2.2",
                                 "server_port": 443, "uuid": "u"}},
    ]
    cfg = local_probe._group_singbox_config(candidates, [21001, 21002])
    assert [i["listen_port"] for i in cfg["inbounds"]] == [21001, 21002]
    assert [i["tag"] for i in cfg["inbounds"]] == ["in-0", "in-1"]
    assert [o["tag"] for o in cfg["outbounds"]] == ["p-0", "p-1"]
    assert cfg["outbounds"][0]["server"] == "1.1.1.1"
    assert cfg["outbounds"][1]["server"] == "2.2.2.2"
    assert cfg["route"]["rules"] == [
        {"inbound": ["in-0"], "outbound": "p-0"},
        {"inbound": ["in-1"], "outbound": "p-1"},
    ]
    assert cfg["route"]["final"] == "p-0"


def test_proxy_fetch_adaptive_time_cap_stops_early():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    stop = threading.Event()

    def serve():
        conn, _ = server.accept()
        try:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
            for _ in range(100):
                if stop.is_set():
                    break
                conn.sendall(b"x" * 100)
                time.sleep(0.03)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        started = time.monotonic()
        res = local_probe.proxy_fetch(
            "127.0.0.1", port, "http://example.com/file", 5.0,
            max_bytes=100000, max_time_s=0.2)
        elapsed = time.monotonic() - started
    finally:
        stop.set()
        thread.join(timeout=2)
        server.close()
    assert res["status"] == 200
    assert res["capped"] is True
    assert 0 < res["bytes"] < 100000
    assert elapsed < 2.0


def test_probe_candidates_batches_multiple_candidates_into_one_process(monkeypatch):
    launches = []

    class FakeProc:
        def poll(self):
            return None

        def terminate(self):
            pass

        def wait(self, timeout=None):
            return 0

    class FakeFile:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def write(self, *_a):
            pass

    def fake_popen(cmd, **kwargs):
        launches.append((cmd, kwargs))
        return FakeProc()

    monkeypatch.setattr(local_probe.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(local_probe, "wait_for_ports", lambda ports, deadline, proc: True)
    monkeypatch.setattr(local_probe, "_kill_proc", lambda proc: None)

    def fake_checks(candidate, port, **kwargs):
        return {"tag": candidate["tag"], "ok": True, "connected": True,
                "speed_mbps": 3.0, "latency_ms": 10.0, "server": candidate["server"],
                "port": candidate["port"], "scheme": "vless"}

    monkeypatch.setattr(local_probe, "_run_checks_on_port", fake_checks)
    candidates = [
        {"tag": "t%d" % i, "server": "1.2.3.%d" % i, "port": 443,
         "profile": {"type": "vless", "server": "1.2.3.%d" % i, "server_port": 443, "uuid": "u"}}
        for i in range(5)
    ]
    progress = []
    results = local_probe.probe_candidates(
        candidates, binary="fake-sing-box", test_url="https://x/204",
        timeout_s=1.0, startup_s=1.0, concurrency=2, local_batch_size=8,
        progress_cb=lambda res, done, total: progress.append((res["tag"], done, total)),
    )
    assert len(launches) == 1                  # all five packed into one core process
    import os as _os
    import subprocess as _sp
    if _os.name == "nt":
        assert launches[0][1].get("creationflags", 0) & getattr(_sp, "CREATE_NO_WINDOW", 0)
        assert launches[0][1].get("startupinfo") is not None
    assert sorted(r["tag"] for r in results) == ["t0", "t1", "t2", "t3", "t4"]
    assert len(progress) == 5 and progress[-1][1:] == (5, 5)


def test_probe_candidates_falls_back_when_batch_process_fails(monkeypatch):
    def fake_popen(cmd, **kwargs):
        raise OSError("cannot start")

    monkeypatch.setattr(local_probe.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(local_probe, "_kill_proc", lambda proc: None)

    calls = []

    def fake_single(candidate, **kwargs):
        calls.append(candidate["tag"])
        return {"tag": candidate["tag"], "ok": False, "error": "core did not start"}

    monkeypatch.setattr(local_probe, "test_candidate", fake_single)
    candidates = [
        {"tag": "a", "profile": {"type": "vless", "server": "1.1.1.1", "server_port": 443}},
        {"tag": "b", "profile": {"type": "vless", "server": "2.2.2.2", "server_port": 443}},
    ]
    results = local_probe.probe_candidates(
        candidates, binary="fake", test_url="https://x/204",
        timeout_s=1.0, startup_s=1.0, concurrency=2, local_batch_size=8)
    assert sorted(calls) == ["a", "b"]
    assert sorted(r["tag"] for r in results) == ["a", "b"]
