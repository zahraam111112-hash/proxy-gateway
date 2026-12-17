"""Optional Authenticode signing helpers for the Windows build."""
import subprocess

import pytest

from proxgate import signing


def test_signing_config_absent_by_default():
    assert signing.signing_config({}) is None


def test_signing_config_pfx_and_thumbprint(tmp_path):
    pfx = tmp_path / "cert.pfx"
    pfx.write_bytes(b"x")
    cfg = signing.signing_config({
        "PROXGATE_SIGN_PFX": str(pfx),
        "PROXGATE_SIGN_PASSWORD": "s3cret",
    })
    assert cfg["pfx"] == str(pfx) and cfg["password"] == "s3cret"
    assert cfg["timestamp"] == signing.DEFAULT_TIMESTAMP
    assert cfg["thumbprint"] == ""
    with pytest.raises(RuntimeError):
        signing.signing_config({"PROXGATE_SIGN_PFX": str(tmp_path / "missing.pfx")})
    thumb = signing.signing_config({
        "PROXGATE_SIGN_THUMBPRINT": "AA BB CC",
        "PROXGATE_SIGN_TIMESTAMP": "",
    })
    assert thumb["thumbprint"] == "AABBCC" and thumb["timestamp"] == ""


def test_build_sign_command_and_redaction(tmp_path):
    pfx = tmp_path / "cert.pfx"
    pfx.write_bytes(b"x")
    cfg = signing.signing_config({
        "PROXGATE_SIGN_PFX": str(pfx),
        "PROXGATE_SIGN_PASSWORD": "p@ss",
    })
    cmd = signing.build_sign_command("signtool.exe", "app.exe", cfg,
                                     description="ProxGate Local")
    assert cmd[:2] == ["signtool.exe", "sign"]
    assert "/fd" in cmd and "SHA256" in cmd
    assert "/f" in cmd and str(pfx) in cmd
    idx = cmd.index("/p")
    assert cmd[idx + 1] == "p@ss"
    assert "/tr" in cmd and "/td" in cmd
    assert cmd[-1] == "app.exe"
    logged = signing.redact_command(cmd)
    assert "p@ss" not in logged and "***" in logged

    cfg2 = signing.signing_config({
        "PROXGATE_SIGN_THUMBPRINT": "abc123",
        "PROXGATE_SIGN_TIMESTAMP": "",
    })
    cmd2 = signing.build_sign_command("signtool", "setup.exe", cfg2)
    assert "/sha1" in cmd2 and "abc123" in cmd2
    assert "/tr" not in cmd2 and "/td" not in cmd2
    assert cmd2[-1] == "setup.exe"


def test_sign_file_skips_without_config():
    called = []
    result = signing.sign_file("x.exe", None, runner=lambda *a, **k: called.append(a))
    assert result is False
    assert called == []


def test_sign_file_runs_runner_and_handles_failure():
    cfg = {
        "pfx": "c.pfx", "password": "pw", "thumbprint": "",
        "timestamp": "", "description": "d", "signtool": "",
    }
    calls = []

    def ok_runner(cmd, **kw):
        calls.append((cmd, kw))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    logs = []
    assert signing.sign_file("a.exe", cfg, signtool="signtool",
                             runner=ok_runner, log=logs.append) is True
    assert calls and calls[0][0][-1].endswith("a.exe")
    assert "pw" not in " ".join(logs)

    def bad_runner(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 1, "", "bad cert")

    with pytest.raises(RuntimeError, match="bad cert"):
        signing.sign_file("a.exe", cfg, signtool="signtool",
                          runner=bad_runner, log=lambda *_: None)
