"""Windows installer / portable package helper tests (no real shell changes)."""
import json
import os
import sys

import pytest

from proxgate import local_gui, win_setup


@pytest.fixture(autouse=True)
def _clean_data_env():
    import os
    old = os.environ.get("PROXGATE_DATA_DIR")
    yield
    if old is None:
        os.environ.pop("PROXGATE_DATA_DIR", None)
    else:
        os.environ["PROXGATE_DATA_DIR"] = old


def test_resolve_runtime_explicit_dir_sets_env(tmp_path):
    target = tmp_path / "mydata"
    info = local_gui.resolve_runtime(str(target))
    assert info["mode"] == "custom"
    assert info["data_dir"] == str(target.resolve())
    assert target.is_dir()
    assert local_gui.local_probe.default_data_dir() == str(target.resolve())
    assert local_gui.local_probe.default_gemini_profile().endswith("gemini-profile")


def test_resolve_runtime_frozen_portable_uses_folder_next_to_exe(tmp_path, monkeypatch):
    monkeypatch.delenv("PROXGATE_DATA_DIR", raising=False)
    exe = tmp_path / "ProxGateLocal.exe"
    exe.write_bytes(b"x")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe), raising=False)
    info = local_gui.resolve_runtime(None)
    assert info["mode"] == "portable"
    assert info["data_dir"] == str((tmp_path / "ProxGateLocal-data").resolve())
    assert (tmp_path / "ProxGateLocal-data").is_dir()


def test_resolve_runtime_frozen_installed_reads_marker(tmp_path, monkeypatch):
    monkeypatch.delenv("PROXGATE_DATA_DIR", raising=False)
    exe = tmp_path / "ProxGateLocal.exe"
    exe.write_bytes(b"x")
    data = tmp_path / "data"
    (tmp_path / "install.json").write_text(json.dumps({"data_dir": str(data)}), encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe), raising=False)
    info = local_gui.resolve_runtime(None)
    assert info["mode"] == "installed"
    assert info["data_dir"] == str(data.resolve())
    assert data.is_dir()


def test_saved_settings_never_store_token_or_password(tmp_path):
    local_gui.save_saved_settings(str(tmp_path), {
        "server": "https://x/proxgate", "client": "pc1", "limit": "20",
        "token": "secret-token", "password": "secret-pw", "user": "admin",
    })
    saved = local_gui.load_saved_settings(str(tmp_path))
    assert saved == {"server": "https://x/proxgate", "client": "pc1", "limit": "20"}
    raw = (tmp_path / local_gui.SETTINGS_FILENAME).read_text(encoding="utf-8")
    assert "secret" not in raw


def test_parse_switches_handles_windows_and_unix_flags():
    opts = win_setup.parse_switches(["/S", "/D=C:\\Apps\\PG", "--no-shortcuts", "--launch"])
    assert opts["silent"] is True and opts["dir"] == "C:\\Apps\\PG"
    assert opts["no_shortcuts"] is True and opts["launch"] is True
    opts2 = win_setup.parse_switches(["--portable", "--dir", "C:\\Portable", "--version"])
    assert opts2["portable"] is True and opts2["dir"] == "C:\\Portable" and opts2["version"] is True


def test_extract_portable_writes_exe_and_readme(tmp_path):
    payload = tmp_path / "payload.exe"
    payload.write_bytes(b"MZfake-payload")
    target = tmp_path / "Portable"
    result = win_setup.extract_portable(str(payload), str(target), version="0.2.0")
    assert result["mode"] == "portable"
    assert (target / "ProxGateLocal.exe").read_bytes() == b"MZfake-payload"
    assert (target / "README-PORTABLE.txt").is_file()
    assert not (target / "install.json").exists()  # stays portable, no marker
    assert result["data_dir"] == str((target / "ProxGateLocal-data").resolve())


def test_install_app_writes_marker_with_data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(win_setup.platform, "system", lambda: "Linux")
    payload = tmp_path / "payload.exe"
    payload.write_bytes(b"MZfake-payload")
    install_dir = tmp_path / "Installed"
    result = win_setup.install_app(str(payload), str(install_dir), shortcuts=False,
                                   launch=False, version="0.2.0")
    assert result["mode"] == "installed"
    assert (install_dir / "ProxGateLocal.exe").read_bytes() == b"MZfake-payload"
    marker = json.loads((install_dir / "install.json").read_text(encoding="utf-8"))
    assert marker["version"] == "0.2.0"
    assert marker["data_dir"] == str((install_dir / "data").resolve())
    assert (install_dir / "data").is_dir()


def test_copy_payload_fails_on_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        win_setup.copy_payload(str(tmp_path / "missing.exe"), str(tmp_path / "out.exe"))


def test_payload_path_uses_embedded_file_when_frozen(tmp_path, monkeypatch):
    meipass = tmp_path / "mei"
    meipass.mkdir()
    payload = meipass / "ProxGateLocal.exe"
    payload.write_bytes(b"\0" * (1024 * 1024 + 10))
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(meipass), raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "ProxGateLocal-Setup.exe"), raising=False)
    assert win_setup.payload_exe_path() == str(payload)


def test_uninstall_script_escapes_quotes_and_removes_shortcuts(tmp_path):
    script = win_setup._uninstall_script(str(tmp_path / "O'Brien"), str(tmp_path / "ctl"))
    assert "O''Brien" in script
    assert "ProxGateLocal.lnk" in script
    assert "Uninstall\\ProxGateLocal" in script


def test_local_gui_settings_endpoint_and_runtime(tmp_path):
    import threading

    import httpx

    local_gui.save_saved_settings(str(tmp_path), {"server": "https://saved.test", "limit": "15"})
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server="https://example.test/proxgate", default_client="tester",
        runtime_info={"mode": "portable", "data_dir": str(tmp_path), "version": "0.2.0"})
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(base_url="http://127.0.0.1:%d" % port) as client:
            st = client.get("/api/state").json()
            assert st["runtime"]["mode"] == "portable"
            settings = client.get("/api/settings").json()
            assert settings["settings"] == {"server": "https://saved.test", "limit": "15"}
    finally:
        server.shutdown()
        server.server_close()


def test_vazirmatn_fonts_are_bundled():
    assert win_setup.asset_path("fonts/Vazirmatn-Regular.ttf")
    assert win_setup.asset_path("fonts/Vazirmatn-Bold.ttf")
    assert os.path.getsize(win_setup.asset_path("fonts/Vazirmatn-Regular.ttf")) > 50000
