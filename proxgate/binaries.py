"""Fetch-on-demand sing-box binaries for the local probe agent.

The laptop in Iran often cannot download from GitHub directly, while the
gateway server can. The panel caches the official release binary on the state
volume and serves it through the authenticated loopback panel; the local agent
asks for the binary matching its OS/architecture.
"""
from __future__ import annotations

import logging
import os
import tarfile
import tempfile
import threading
import urllib.request
import zipfile

logger = logging.getLogger("proxgate.binaries")

SINGBOX_VERSION = "1.14.9"
_RELEASE = "https://github.com/SagerNet/sing-box/releases/download/v%s/sing-box-%s-%s"
_SUPPORTED = {
    ("windows", "amd64"): "windows-amd64.zip",
    ("windows", "arm64"): "windows-arm64.zip",
    ("linux", "amd64"): "linux-amd64.tar.gz",
    ("linux", "arm64"): "linux-arm64.tar.gz",
    ("darwin", "amd64"): "darwin-amd64.tar.gz",
    ("darwin", "arm64"): "darwin-arm64.tar.gz",
}
_LOCK = threading.Lock()


def supported_targets() -> list[tuple[str, str]]:
    return sorted(_SUPPORTED)


def binary_path(state_dir: str, os_name: str, arch: str) -> str:
    ext = ".exe" if os_name == "windows" else ""
    return os.path.join(state_dir, "bin", "sing-box-%s-%s%s" % (os_name, arch, ext))


def _extract(archive_path: str, asset: str, dest: str) -> None:
    directory = os.path.dirname(dest)
    os.makedirs(directory, exist_ok=True)
    tmp = dest + ".tmp.%d" % os.getpid()
    try:
        if asset.endswith(".zip"):
            with zipfile.ZipFile(archive_path) as zf:
                member = next(
                    (m for m in zf.namelist()
                     if m.endswith("/sing-box.exe") or m == "sing-box.exe"),
                    None,
                )
                if member is None:
                    raise RuntimeError("sing-box.exe not found in archive")
                with zf.open(member) as src, open(tmp, "wb") as out:
                    while True:
                        chunk = src.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                member = next(
                    (m for m in tf.getmembers()
                     if m.isfile() and (m.name.endswith("/sing-box") or m.name == "sing-box")),
                    None,
                )
                if member is None:
                    raise RuntimeError("sing-box not found in archive")
                src = tf.extractfile(member)
                if src is None:
                    raise RuntimeError("cannot read sing-box from archive")
                with src, open(tmp, "wb") as out:
                    while True:
                        chunk = src.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
        if os.path.getsize(tmp) < 1024 * 1024:
            raise RuntimeError("downloaded binary looks truncated")
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def ensure_sing_box(state_dir: str, os_name: str, arch: str) -> str:
    """Return the cached binary path, downloading the official release if needed."""
    os_name = (os_name or "").strip().lower()
    arch = (arch or "").strip().lower()
    asset = _SUPPORTED.get((os_name, arch))
    if asset is None:
        raise ValueError("unsupported platform %s/%s (supported: %s)" % (
            os_name or "?", arch or "?",
            ", ".join("%s/%s" % pair for pair in supported_targets())))
    dest = binary_path(state_dir, os_name, arch)
    if os.path.exists(dest) and os.path.getsize(dest) > 1024 * 1024:
        return dest
    with _LOCK:
        if os.path.exists(dest) and os.path.getsize(dest) > 1024 * 1024:
            return dest
        url = _RELEASE % (SINGBOX_VERSION, SINGBOX_VERSION, asset)
        logger.info("downloading %s -> %s", url, dest)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        fd, archive = tempfile.mkstemp(prefix="singbox-", suffix=os.path.splitext(asset)[1],
                                       dir=os.path.dirname(dest))
        os.close(fd)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "proxgate/1"})
            with urllib.request.urlopen(req, timeout=120.0) as response, open(archive, "wb") as handle:
                while True:
                    chunk = response.read(1 << 16)
                    if not chunk:
                        break
                    handle.write(chunk)
            _extract(archive, asset, dest)
            logger.info("cached %s (%d bytes)", dest, os.path.getsize(dest))
        except Exception:
            try:
                os.unlink(archive)
            except OSError:
                pass
            raise
        else:
            try:
                os.unlink(archive)
            except OSError:
                pass
    return dest
