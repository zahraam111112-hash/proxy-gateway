"""Optional Authenticode code signing for the Windows build.

Builds stay unsigned when no certificate is configured. To sign, provide one
of these before running ``tools/build_windows.py``:

  PROXGATE_SIGN_PFX=/path/to/cert.pfx  +  PROXGATE_SIGN_PASSWORD=...
  PROXGATE_SIGN_THUMBPRINT=<sha1 thumbprint of a cert in the Windows store>

Optional overrides:

  PROXGATE_SIGN_TIMESTAMP=http://timestamp.digicert.com   ("" disables RFC 3161)
  PROXGATE_SIGN_DESCRIPTION=ProxGate Local
  PROXGATE_SIGNTOOL=C:\\path\\to\\signtool.exe
"""
from __future__ import annotations

import glob
import os
import shutil
import subprocess

DEFAULT_TIMESTAMP = "http://timestamp.digicert.com"
DEFAULT_DESCRIPTION = "ProxGate Local"


def find_signtool(env=None) -> str | None:
    env = os.environ if env is None else env
    explicit = (env.get("PROXGATE_SIGNTOOL") or "").strip()
    if explicit and os.path.isfile(explicit):
        return explicit
    which = shutil.which("signtool")
    if which:
        return which
    bases = [
        env.get("ProgramFiles(x86)") or r"C:\Program Files (x86)",
        env.get("ProgramFiles") or r"C:\Program Files",
    ]
    for base in bases:
        pattern = os.path.join(base, "Windows Kits", "10", "bin", "*", "x64", "signtool.exe")
        matches = sorted(glob.glob(pattern), reverse=True)
        if matches:
            return matches[0]
    return None


def signing_config(env=None) -> dict | None:
    """Read signing settings from the environment; None when unconfigured."""
    env = os.environ if env is None else env
    pfx = (env.get("PROXGATE_SIGN_PFX") or "").strip()
    thumbprint = (env.get("PROXGATE_SIGN_THUMBPRINT") or "").strip().replace(" ", "")
    if not pfx and not thumbprint:
        return None
    if pfx and not os.path.isfile(pfx):
        raise RuntimeError("PROXGATE_SIGN_PFX file not found: %s" % pfx)
    timestamp = env["PROXGATE_SIGN_TIMESTAMP"] if "PROXGATE_SIGN_TIMESTAMP" in env else DEFAULT_TIMESTAMP
    description = env.get("PROXGATE_SIGN_DESCRIPTION") or DEFAULT_DESCRIPTION
    return {
        "pfx": pfx,
        "password": env.get("PROXGATE_SIGN_PASSWORD") or "",
        "thumbprint": thumbprint,
        "timestamp": str(timestamp).strip(),
        "description": str(description).strip(),
        "signtool": (env.get("PROXGATE_SIGNTOOL") or "").strip(),
    }


def build_sign_command(signtool: str, path: str, config: dict,
                       description: str | None = None) -> list:
    desc = str(description or config.get("description") or DEFAULT_DESCRIPTION)
    cmd = [str(signtool), "sign", "/fd", "SHA256", "/d", desc]
    timestamp = str(config.get("timestamp") or "").strip()
    if timestamp:
        cmd += ["/tr", timestamp, "/td", "SHA256"]
    if config.get("pfx"):
        cmd += ["/f", str(config["pfx"])]
        password = str(config.get("password") or "")
        if password:
            cmd += ["/p", password]
    else:
        cmd += ["/sha1", str(config["thumbprint"])]
    cmd.append(str(path))
    return cmd


def redact_command(cmd: list) -> str:
    """Format a command for logs without leaking a /p password."""
    out: list = []
    mask = False
    for part in cmd:
        text = str(part)
        if mask:
            out.append("***")
            mask = False
            continue
        out.append(text)
        if text == "/p":
            mask = True
    return " ".join(out)


def sign_file(path, config, *, signtool=None, runner=subprocess.run,
              description: str | None = None, log=print) -> bool:
    """Sign one PE file with Authenticode. Returns False when unconfigured."""
    if not config:
        return False
    target = os.path.abspath(str(path))
    tool = signtool or find_signtool({"PROXGATE_SIGNTOOL": config.get("signtool") or ""})
    if not tool:
        raise RuntimeError(
            "signtool.exe not found; install the Windows SDK or set PROXGATE_SIGNTOOL")
    if not config.get("pfx") and not config.get("thumbprint"):
        raise RuntimeError("no signing certificate configured")
    cmd = build_sign_command(tool, target, config, description=description)
    log("[sign] " + redact_command(cmd))
    proc = runner(cmd, capture_output=True, text=True)
    code = getattr(proc, "returncode", 1)
    if code != 0:
        detail = (getattr(proc, "stderr", "") or getattr(proc, "stdout", "") or "").strip()
        raise RuntimeError("signtool failed (%s): %s" % (code, detail[:400]))
    return True
