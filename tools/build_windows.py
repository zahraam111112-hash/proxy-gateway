#!/usr/bin/env python3
"""Build the Windows portable app and installer for ProxGateLocal.

Outputs in dist/:
  ProxGateLocal.exe            single-file portable GUI (no install, no Python)
  ProxGateLocal-Portable.zip   same app + README-PORTABLE.txt ready for USB
  ProxGateLocal-Setup.exe      per-user installer + portable extractor (GUI/silent)
  SHA256SUMS.txt               checksums for the three artifacts

Run from a Windows machine with PyInstaller installed:
    python tools/build_windows.py
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
DIST = ROOT / "dist"
ASSETS = ROOT / "assets"
ICON = ASSETS / "proxgate.ico"


def ensure_icon() -> Path:
    ASSETS.mkdir(parents=True, exist_ok=True)
    if ICON.exists() and ICON.stat().st_size > 1000 and (ASSETS / "proxgate.png").exists():
        return ICON
    script = ROOT / "tools" / "make_icon.py"
    if script.exists():
        proc = subprocess.run([sys.executable, str(script)], cwd=str(ROOT))
        if proc.returncode == 0 and ICON.exists():
            return ICON
    raise SystemExit("assets/proxgate.ico could not be generated")


def run(cmd: list[str]) -> None:
    print("+", " ".join(str(c) for c in cmd), flush=True)
    proc = subprocess.run(cmd, cwd=str(ROOT))
    if proc.returncode != 0:
        raise SystemExit("build command failed with exit code %d" % proc.returncode)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def build_main_exe() -> Path:
    run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
         str(ROOT / "ProxGateLocal.spec")])
    exe = DIST / "ProxGateLocal.exe"
    if not exe.is_file() or exe.stat().st_size < 5 * 1024 * 1024:
        raise SystemExit("ProxGateLocal.exe was not produced correctly")
    return exe


def build_portable_zip(exe: Path) -> Path:
    # Stage in a unique temp directory: an older portable copy may still be
    # running from dist/ProxGateLocal-Portable (Windows locks its exe).
    from proxgate.win_setup import PORTABLE_README
    import tempfile
    zip_path = DIST / "ProxGateLocal-Portable.zip"
    if zip_path.exists():
        zip_path.unlink()
    with tempfile.TemporaryDirectory(prefix="pg-portable-") as tmp:
        portable_dir = Path(tmp) / "ProxGateLocal-Portable"
        portable_dir.mkdir(parents=True)
        shutil.copy2(exe, portable_dir / "ProxGateLocal.exe")
        (portable_dir / "README-PORTABLE.txt").write_text(PORTABLE_README, encoding="utf-8-sig")
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for item in sorted(portable_dir.iterdir()):
                zf.write(item, "ProxGateLocal-Portable/" + item.name)
    return zip_path


def build_setup_exe(exe: Path, icon: Path) -> Path:
    setup_dist = DIST
    work = ROOT / "build" / "setup"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    add_data = "%s%s." % (str(exe), os.pathsep)
    cmd = [
        sys.executable, "-m", "PyInstaller", "--noconfirm",
        "--onefile", "--windowed", "--name", "ProxGateLocal-Setup",
        "--paths", str(ROOT),
        "--distpath", str(setup_dist),
        "--workpath", str(work),
        "--specpath", str(work),
    ]
    if icon.exists():
        cmd += ["--icon", str(icon)]
    cmd += ["--add-data", add_data, str(ROOT / "tools" / "proxgate_setup_entry.py")]
    if ASSETS.is_dir():
        cmd += ["--add-data", "%s%sassets" % (str(ASSETS), os.pathsep)]
    run(cmd)
    setup = DIST / "ProxGateLocal-Setup.exe"
    if not setup.is_file() or setup.stat().st_size < 5 * 1024 * 1024:
        raise SystemExit("ProxGateLocal-Setup.exe was not produced correctly")
    return setup


def main() -> int:
    if sys.platform != "win32":
        print("This build script targets Windows (PyInstaller must produce Windows exes).",
              file=sys.stderr)
        return 2
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("PyInstaller is required: python -m pip install pyinstaller", file=sys.stderr)
        return 2
    DIST.mkdir(parents=True, exist_ok=True)
    icon = ensure_icon()
    from proxgate.signing import sign_file, signing_config
    try:
        sign_cfg = signing_config()
    except RuntimeError as exc:
        print("code-signing configuration error: %s" % exc, file=sys.stderr)
        return 2
    if sign_cfg:
        print("==> code signing enabled (Authenticode / SHA-256)", flush=True)
    else:
        print("==> no code-signing certificate configured "
              "(PROXGATE_SIGN_PFX or PROXGATE_SIGN_THUMBPRINT); building unsigned",
              flush=True)
    print("==> building ProxGateLocal.exe", flush=True)
    exe = build_main_exe()
    if sign_cfg:
        print("==> signing ProxGateLocal.exe", flush=True)
        sign_file(exe, sign_cfg, description="ProxGate Local")
    print("==> building portable zip", flush=True)
    zip_path = build_portable_zip(exe)
    print("==> building ProxGateLocal-Setup.exe", flush=True)
    setup = build_setup_exe(exe, icon)
    if sign_cfg:
        print("==> signing ProxGateLocal-Setup.exe", flush=True)
        sign_file(setup, sign_cfg, description="ProxGate Local Setup")
    sums = ["%s  %s" % (sha256(p), p.name) for p in (exe, setup, zip_path)]
    (DIST / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
    from proxgate import __version__ as app_ver
    manifest = {
        "version": app_ver,
        "sha256": sha256(exe),
        "size": exe.stat().st_size,
        "notes": ("اولویت کاندیدای تازه + وزن‌دهی بازده منابع/پروتکل‌ها؛ اسکن IP تمیز Cloudflare از شبکهٔ لپ‌تاپ و ساخت واریانت‌های Worker؛ مهاجرت رکوردهای ping-only به تست مجدد و گزینهٔ «شامل‌کردن سرور-مرده»؛ لایهٔ کیفیت «خوب» (≥1Mbps + نمونهٔ دوم ۲۵۶KiB + جیتر ≤۵۰۰ms) و خروجی good؛ پایش بازده منابع در پنل + " + "اصلاح سرعت‌سنجی/پایداری: کانفیگ‌های فقط‌پینگ و نمونه‌های ناقص (زیر ۶۴KiB یا زیر ۰٫۲Mbps) دیگر در متصل/پایدار/خروجی‌ها قرار نمی‌گیرند؛ کف قابل‌استفاده در حالت خودکار سرعت حفظ می‌شود + " + "حالت خودکار سرعت (تنظیم پویا حداقل/سریع و نمونه‌گیری بر اساس سرعت فعلی اینترنت) + "
                  "تست پایداری اتصال (تکرار درخواست‌ها و خروجی/هدف «پایدار») + "
                  "رفع باگ‌های حساب کاربری: ارسال صحیح توکن نشست به لیست موفق‌های قبلی و خروجی‌ها پس از ورود، "
                  "حفظ توکن در تنظیمات اجرا و جلوگیری از پاک‌شدن آن، نگه‌داشتن نام کاربری جدا از نام دستگاه در پروفایل‌ها + "
                  "سیستم حساب کاربری و همگام‌سازی بین دستگاه‌ها: هر نصب نام کاربری پیش‌فرض یکتا در دیتابیس دارد، "
                  "امکان تغییر نام کاربری با بررسی یکتایی در سرور، حالت مهمان پیش‌فرض بدون رمز، ثبت‌نام اختیاری با رمز "
                  "برای فعال‌سازی همگام‌سازی، ورود با همان حساب روی گوشی/سیستم دیگر از صفحه /local-client/account/، "
                  "فهرست دستگاه‌های هر حساب و مشاهده/خروجی کانفیگ‌های موفق مشترک + "
                  "ارتقای بخش پراکسی تلگرام: تست کامل و واقعی MTProto (تأیید هندشیک FakeTLS با secret و پاسخ تلگرام) + "
                  "SPEED TEST زمان اتصال تا پاسخ تلگرام، تب‌های مرتب تست/لیست/خروجی، فیلتر و مرتب‌سازی سرعت، "
                  "خروجی‌های تأیید تلگرام لوکال/سرور و سالم + "
                  "بازیابی لیست کانفیگ‌های موفق قبلی و تست مجدد آن‌ها + ثبت لینک خام موفق‌ها + کپی/QR و تست هدف‌محور + "
                  "گزارش لحظه‌ای مصرف RAM و CPU + خروجی متنی/سابسکریپشن/ZIP و دستهٔ success"),
        "published_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    (DIST / "latest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\nBuilt artifacts in %s:" % DIST)
    for line in sums:
        print("  " + line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
