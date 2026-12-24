"""Windows installer / portable extractor for ProxGateLocal.

Built into ``ProxGateLocal-Setup.exe``: a per-user installer (no admin
required) that copies the app to ``%LOCALAPPDATA%\\Programs\\ProxGateLocal``,
creates Desktop + Start Menu shortcuts and an uninstall entry, and can also
extract a completely portable copy next to the setup file. The portable copy
keeps its cache/sing-box/Gemini profile in ``ProxGateLocal-data`` beside the
exe, so the whole folder can be moved to another PC or USB stick.

Silent/automation switches:
    ProxGateLocal-Setup.exe /S [/D=<install dir>] [--no-shortcuts] [--launch]
    ProxGateLocal-Setup.exe --portable [--dir=<target dir>] [--no-launch] [--launch]
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

APP_ID = "ProxGateLocal"
DISPLAY_NAME = "ProxGate Local Tester"
PUBLISHER = "ProxGate"
REGISTRY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ProxGateLocal"
SHORTCUT_NAME = "ProxGateLocal.lnk"
PORTABLE_README = """ProxGate Local Tester — نسخهٔ پرتابل (Portable)

روش استفاده:
1) روی ProxGateLocal.exe دابل‌کلیک کنید؛ پنجرهٔ برنامه در مرورگر باز می‌شود.
2) آدرس پنل (همان آدرسی که صفحهٔ دانلود نمایش می‌دهد) و کد دسترسی تست را وارد کنید
   و «شروع تست» را بزنید.
3) خروجی‌های آمادهٔ v2rayN را دانلود کنید.

داده‌های برنامه (sing-box دانلودشده، پروفایل ورود گوگل و تنظیمات) در پوشهٔ
ProxGateLocal-data کنار همین فایل ذخیره می‌شوند؛ برای انتقال به سیستم دیگر
کل همین پوشه را کپی کنید. برای حذف، همین پوشه را پاک کنید؛ نیازی به نصب یا
تغییر رجیستری نیست.

نکته: این برنامه نیازی به Python، SSH یا نصب ندارد و برای اجرا فقط به
اینترنت معمولی سیستم و دسترسی به دامنهٔ پنل نیاز دارد.
"""


def app_version() -> str:
    try:
        from . import __version__

        return __version__
    except Exception:                              # noqa: BLE001
        return "0.6.1"


def local_appdata() -> str:
    return os.environ.get("LOCALAPPDATA") or os.path.join(
        os.path.expanduser("~"), "AppData", "Local")


def default_install_dir() -> str:
    return os.path.join(local_appdata(), "Programs", APP_ID)


def setup_control_dir() -> str:
    return os.path.join(local_appdata(), APP_ID + "-Setup")


def repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def portable_dir_next_to_setup() -> str:
    if getattr(sys, "frozen", False):
        base = os.path.dirname(os.path.abspath(sys.executable))
    else:
        base = os.path.join(repo_root(), "dist")
    return os.path.join(base, APP_ID + "-Portable")


def payload_exe_path() -> str:
    """Locate the embedded ProxGateLocal.exe payload."""
    candidates = []
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", "")
        if meipass:
            candidates.append(os.path.join(meipass, "ProxGateLocal.exe"))
        candidates.append(os.path.join(os.path.dirname(os.path.abspath(sys.executable)),
                                       "ProxGateLocal.exe"))
    candidates.append(os.path.join(repo_root(), "dist", "ProxGateLocal.exe"))
    for path in candidates:
        if os.path.isfile(path) and os.path.getsize(path) > 1024 * 1024:
            return path
    raise FileNotFoundError(
        "ProxGateLocal.exe payload not found (build it with tools/build_windows.py first)")


def copy_payload(payload: str, dest_exe: str) -> None:
    if not os.path.isfile(payload):
        raise FileNotFoundError("payload not found: %s" % payload)
    dest_dir = os.path.dirname(os.path.abspath(dest_exe))
    os.makedirs(dest_dir, exist_ok=True)
    if os.path.abspath(payload) == os.path.abspath(dest_exe):
        return
    tmp = dest_exe + ".new"
    try:
        shutil.copy2(payload, tmp)
        os.replace(tmp, dest_exe)
    except PermissionError as exc:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise RuntimeError(
            "نوشتن فایل اجرایی ممکن نشد؛ اگر ProxGateLocal باز است آن را ببندید و دوباره تلاش کنید."
        ) from exc
    except Exception:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_text_atomic(path: str, text: str, encoding: str = "utf-8") -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding=encoding) as handle:
        handle.write(text)
    os.replace(tmp, path)


def _write_json_atomic(path: str, data: dict) -> None:
    _write_text_atomic(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def _ps_quote(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


_CREATE_SHORTCUT_PS = r"""
$ErrorActionPreference = 'Stop'
$target = $env:PG_TARGET
$work = $env:PG_WORKDIR
$ws = New-Object -ComObject WScript.Shell
$paths = @(
  (Join-Path ([Environment]::GetFolderPath('Desktop')) 'ProxGateLocal.lnk'),
  (Join-Path ([Environment]::GetFolderPath('Programs')) 'ProxGateLocal.lnk')
)
foreach ($p in $paths) {
  $parent = Split-Path -Parent $p
  if (-not (Test-Path -LiteralPath $parent)) { continue }
  $s = $ws.CreateShortcut($p)
  $s.TargetPath = $target
  $s.WorkingDirectory = $work
  $s.IconLocation = $target + ',0'
  $s.Description = 'ProxGate Local Tester'
  $s.Save()
}
"""


def _powershell(script: str, env: dict | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if platform.system() == "Windows" else 0
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
         "-WindowStyle", "Hidden", "-Command", script],
        capture_output=True, text=True, timeout=timeout,
        env=env or os.environ.copy(), creationflags=creationflags,
    )


def create_shortcuts(exe_path: str, install_dir: str) -> bool:
    if platform.system() != "Windows":
        return False
    env = os.environ.copy()
    env["PG_TARGET"] = os.path.abspath(exe_path)
    env["PG_WORKDIR"] = os.path.abspath(install_dir)
    proc = _powershell(_CREATE_SHORTCUT_PS, env=env)
    if proc.returncode != 0:
        raise RuntimeError("ساخت میان‌بر ناموفق بود: %s" % (
            (proc.stderr or proc.stdout or "").strip()[:300]))
    return True


def _uninstall_script(install_dir: str, control_dir: str) -> str:
    return "\n".join([
        "$ErrorActionPreference = 'SilentlyContinue'",
        "Start-Sleep -Milliseconds 800",
        "Get-Process -Name 'ProxGateLocal' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
        "Remove-Item -LiteralPath %s -Recurse -Force -ErrorAction SilentlyContinue" % _ps_quote(install_dir),
        "Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('Desktop')) 'ProxGateLocal.lnk') -Force -ErrorAction SilentlyContinue",
        "Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('Programs')) 'ProxGateLocal.lnk') -Force -ErrorAction SilentlyContinue",
        "& reg.exe delete 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ProxGateLocal' /f | Out-Null",
        "Start-Sleep -Milliseconds 300",
        "Remove-Item -LiteralPath %s -Recurse -Force -ErrorAction SilentlyContinue" % _ps_quote(control_dir),
        "",
    ])


def register_uninstall(install_dir: str, uninstall_script: str, version: str) -> None:
    if platform.system() != "Windows":
        return
    import winreg

    exe_path = os.path.join(install_dir, "ProxGateLocal.exe")
    uninstall_cmd = (
        'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%s"'
        % uninstall_script
    )
    values = [
        ("DisplayName", DISPLAY_NAME),
        ("DisplayVersion", version),
        ("Publisher", PUBLISHER),
        ("InstallLocation", install_dir),
        ("DisplayIcon", exe_path + ",0"),
        ("UninstallString", uninstall_cmd),
        ("QuietUninstallString", uninstall_cmd),
        ("InstallDate", datetime.now().strftime("%Y%m%d")),
        ("NoModify", 1),
        ("NoRepair", 1),
    ]
    key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, REGISTRY_PATH)
    try:
        for name, value in values:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ if isinstance(value, str) else winreg.REG_DWORD, value)
    finally:
        winreg.CloseKey(key)


def launch_exe(exe_path: str, working_dir: str) -> None:
    creationflags = 0
    if platform.system() == "Windows":
        creationflags = (getattr(subprocess, "DETACHED_PROCESS", 0)
                         | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    subprocess.Popen([exe_path], cwd=working_dir, close_fds=True,
                     creationflags=creationflags)


def install_app(payload: str, install_dir: str, *, shortcuts: bool = True,
                launch: bool = False, version: str | None = None) -> dict:
    version = version or app_version()
    install_dir = os.path.abspath(os.path.expanduser(install_dir))
    exe_path = os.path.join(install_dir, "ProxGateLocal.exe")
    copy_payload(payload, exe_path)
    data_dir = os.path.join(install_dir, "data")
    os.makedirs(data_dir, exist_ok=True)
    info = {
        "app": APP_ID,
        "display_name": DISPLAY_NAME,
        "version": version,
        "installed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "install_dir": install_dir,
        "data_dir": data_dir,
        "portable": False,
    }
    _write_json_atomic(os.path.join(install_dir, "install.json"), info)
    uninstall_script = ""
    if platform.system() == "Windows":
        if shortcuts:
            create_shortcuts(exe_path, install_dir)
        control = setup_control_dir()
        os.makedirs(control, exist_ok=True)
        uninstall_script = os.path.join(control, "uninstall.ps1")
        _write_text_atomic(uninstall_script, _uninstall_script(install_dir, control), "utf-8-sig")
        register_uninstall(install_dir, uninstall_script, version)
    if launch:
        launch_exe(exe_path, install_dir)
    return {
        "ok": True,
        "mode": "installed",
        "version": version,
        "install_dir": install_dir,
        "exe": exe_path,
        "data_dir": data_dir,
        "shortcuts": bool(shortcuts and platform.system() == "Windows"),
        "uninstall_script": uninstall_script,
    }


def extract_portable(payload: str, target_dir: str, *, launch: bool = False,
                     version: str | None = None) -> dict:
    version = version or app_version()
    target_dir = os.path.abspath(os.path.expanduser(target_dir))
    exe_path = os.path.join(target_dir, "ProxGateLocal.exe")
    copy_payload(payload, exe_path)
    readme_path = os.path.join(target_dir, "README-PORTABLE.txt")
    _write_text_atomic(readme_path, PORTABLE_README, "utf-8-sig")
    if launch:
        launch_exe(exe_path, target_dir)
    return {
        "ok": True,
        "mode": "portable",
        "version": version,
        "target_dir": target_dir,
        "exe": exe_path,
        "data_dir": os.path.join(target_dir, "ProxGateLocal-data"),
        "readme": readme_path,
    }


# ---------------------------------------------------------------------------
# GUI / CLI
# ---------------------------------------------------------------------------

def asset_path(name: str) -> str | None:
    """Find a bundled asset (icon/logo) in the frozen setup or repo assets."""
    candidates = []
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        candidates.append(os.path.join(meipass, "assets", name))
    candidates.append(os.path.join(repo_root(), "assets", name))
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def _center_window(win, width: int, height: int) -> None:
    win.update_idletasks()
    try:
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        x = max(0, (sw - width) // 2)
        y = max(0, (sh - height) // 2 - 20)
        win.geometry("%dx%d+%d+%d" % (width, height, x, y))
    except Exception:
        win.geometry("%dx%d" % (width, height))


def register_bundled_fonts() -> bool:
    """Load bundled Vazirmatn TTFs for this process only (no system install)."""
    if platform.system() != "Windows":
        return False
    try:
        import ctypes
        ok = False
        for name in ("Vazirmatn-Regular.ttf", "Vazirmatn-Bold.ttf"):
            path = asset_path(os.path.join("fonts", name))
            if path:
                added = ctypes.windll.gdi32.AddFontResourceExW(path, 0x10, 0)
                ok = ok or bool(added)
        return ok
    except Exception:
        return False


def run_gui(payload: str, version: str) -> int:
    import threading
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    BG = "#070c12"
    PANEL = "#101a26"
    PANEL2 = "#0b141f"
    LINE = "#22344a"
    TEXT = "#e9f1fa"
    MUTED = "#8ba0b8"
    DIM = "#63788f"
    ACCENT = "#2dd4bf"
    ACCENT2 = "#38bdf8"
    OK = "#34d399"
    BAD = "#f87171"
    WARN = "#fbbf24"

    registered_font = register_bundled_fonts()
    root = tk.Tk()
    from tkinter import font as tkfont
    try:
        families = set(tkfont.families(root))
    except Exception:
        families = set()
    has_vazir = "Vazirmatn" in families
    FONT = "Vazirmatn" if (registered_font and has_vazir) else "Tahoma"
    FONT_UI = "Vazirmatn" if (registered_font and has_vazir) else "Segoe UI"
    def fa(text):
        return "\u200f" + str(text)
    root.title(fa("نصب ProxGate Local - نسخهٔ %s" % version))
    root.configure(bg=BG)
    root.resizable(False, False)
    _center_window(root, 820, 850)
    ico = asset_path("proxgate.ico")
    png = asset_path("proxgate.png")
    if ico:
        try:
            root.iconbitmap(default=ico)
        except Exception:
            pass

    outer = tk.Frame(root, bg=BG)
    outer.pack(fill="both", expand=True, padx=20, pady=18)

    # ---------- header ----------
    header = tk.Frame(outer, bg=BG)
    header.pack(fill="x", pady=(0, 14))
    logo_photo = None
    if png:
        try:
            img = tk.PhotoImage(file=png)
            factor = max(1, int(round(img.width() / 68)))
            logo_photo = img.subsample(factor, factor)
            tk.Label(header, image=logo_photo, bg=BG).pack(side="right", padx=(14, 0))
        except Exception:
            logo_photo = None
    text_box = tk.Frame(header, bg=BG)
    text_box.pack(side="right", fill="x", expand=True)
    title_row = tk.Frame(text_box, bg=BG)
    title_row.pack(anchor="e")
    tk.Label(title_row, text="ProxGate Local", font=(FONT_UI, 22, "bold"),
             fg=TEXT, bg=BG).pack(side="right")
    tk.Label(title_row, text="  v%s" % version, font=(FONT_UI, 10, "bold"),
             fg=ACCENT, bg="#0d2228", padx=8, pady=2).pack(side="right", padx=(8, 0), pady=6)
    tk.Label(text_box, text=fa("نصب‌کننده و سازندهٔ نسخهٔ پرتابل بدون نیاز به دسترسی ادمین"),
             font=(FONT, 9), fg=MUTED, bg=BG, anchor="e", justify="right").pack(anchor="e", pady=(2, 0))

    # ---------- variables ----------
    install_dir_var = tk.StringVar(value=default_install_dir())
    portable_dir_var = tk.StringVar(value=portable_dir_next_to_setup())
    launch_var = tk.BooleanVar(value=True)
    shortcuts_var = tk.BooleanVar(value=True)

    # ---------- helpers ----------
    def card(parent, accent=ACCENT):
        wrap = tk.Frame(parent, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        strip = tk.Frame(wrap, bg=accent, width=4)
        strip.pack(side="right", fill="y")
        body = tk.Frame(wrap, bg=PANEL)
        body.pack(side="right", fill="both", expand=True, padx=16, pady=13)
        return wrap, body

    def styled_button(parent, text, command, *, primary=False, width=None):
        bg = ACCENT if primary else PANEL2
        fg = "#03222b" if primary else TEXT
        active_bg = ACCENT2 if primary else "#1a2b40"
        btn = tk.Button(parent, text=text, command=command, font=(FONT, 10, "bold"),
                        bg=bg, fg=fg, activebackground=active_bg,
                        activeforeground=fg, relief="flat", bd=0,
                        padx=16, pady=9, cursor="hand2", highlightthickness=0)
        if width:
            btn.configure(width=width)
        btn.bind("<Enter>", lambda e: btn.configure(bg=active_bg) if str(btn["state"]) != "disabled" else None)
        btn.bind("<Leave>", lambda e: btn.configure(bg=bg) if str(btn["state"]) != "disabled" else None)
        return btn

    def small_button(parent, text, command):
        btn = tk.Button(parent, text=text, command=command, font=(FONT, 8),
                        bg="#142131", fg=MUTED, activebackground="#1a2b40",
                        activeforeground=TEXT, relief="flat", bd=0,
                        padx=10, pady=5, cursor="hand2", highlightthickness=0)
        return btn

    def path_row(parent, var, choose_command):
        row = tk.Frame(parent, bg=PANEL)
        row.pack(fill="x", pady=(7, 8))
        entry = tk.Entry(row, textvariable=var, font=("Consolas", 9), bg="#08101a",
                         fg=ACCENT2, insertbackground=ACCENT2, relief="flat",
                         highlightthickness=1, highlightbackground=LINE,
                         highlightcolor=ACCENT, justify="left")
        entry.pack(side="right", fill="x", expand=True, ipady=5)
        btn = small_button(row, fa("تغییر مسیر…"), choose_command)
        btn.pack(side="right", padx=(8, 0))
        return entry

    def choose_install_dir():
        current = os.path.dirname(install_dir_var.get().strip() or default_install_dir())
        if not os.path.isdir(current):
            current = os.path.expanduser("~")
        picked = filedialog.askdirectory(parent=root, initialdir=current,
                                         title="پوشهٔ نصب را انتخاب کنید")
        if picked:
            if os.path.basename(os.path.normpath(picked)).lower() != APP_ID.lower():
                picked = os.path.join(picked, APP_ID)
            install_dir_var.set(picked)

    def choose_portable_dir():
        current = os.path.dirname(portable_dir_var.get().strip() or portable_dir_next_to_setup())
        if not os.path.isdir(current):
            current = os.path.expanduser("~")
        picked = filedialog.askdirectory(parent=root, initialdir=current,
                                         title="پوشهٔ مقصد نسخهٔ پرتابل را انتخاب کنید")
        if picked:
            portable_dir_var.set(picked)

    def checkbox(parent, text, var):
        return tk.Checkbutton(parent, text=text, variable=var, font=(FONT, 9),
                              fg=TEXT, bg=PANEL, selectcolor="#0b1622",
                              activebackground=PANEL, activeforeground=TEXT,
                              highlightthickness=0, bd=0, anchor="e", cursor="hand2")

    # ---------- install card ----------
    wrap1, body1 = card(outer, ACCENT)
    wrap1.pack(fill="x", pady=(0, 12))
    head1 = tk.Frame(body1, bg=PANEL)
    head1.pack(fill="x")
    tk.Label(head1, text=fa("۱. نصب روی این سیستم"), font=(FONT, 12, "bold"),
             fg=TEXT, bg=PANEL).pack(side="right")
    tk.Label(head1, text=fa("پیشنهادی"), font=(FONT, 8, "bold"), fg="#99f6e4",
             bg="#0d2b2a", padx=8, pady=2).pack(side="right", padx=(10, 0))
    tk.Label(body1, text=fa("برنامه در پوشهٔ انتخابی نصب می‌شود، میان‌بر دسکتاپ و منوی استارت ساخته می‌شود و از بخش برنامه‌های تنظیمات ویندوز قابل حذف است. این روش به دسترسی ادمین نیاز ندارد."),
             font=(FONT, 9), fg=MUTED, bg=PANEL, justify="right", anchor="e",
             wraplength=690).pack(anchor="e", pady=(6, 0))
    path_row(body1, install_dir_var, choose_install_dir)
    opt1 = tk.Frame(body1, bg=PANEL)
    opt1.pack(fill="x")
    checkbox(opt1, fa("ساخت میان‌بر دسکتاپ و منوی استارت"), shortcuts_var).pack(anchor="e")
    btn_install = styled_button(body1, fa("نصب روی این سیستم و ساخت میان‌بر"), None, primary=True)
    btn_install.pack(anchor="e", pady=(10, 0))

    # ---------- portable card ----------
    wrap2, body2 = card(outer, ACCENT2)
    wrap2.pack(fill="x", pady=(0, 12))
    head2 = tk.Frame(body2, bg=PANEL)
    head2.pack(fill="x")
    tk.Label(head2, text=fa("۲. ساخت نسخهٔ پرتابل بدون نصب"), font=(FONT, 12, "bold"),
             fg=TEXT, bg=PANEL).pack(side="right")
    tk.Label(head2, text=fa("قابل حمل روی فلش"), font=(FONT, 8, "bold"), fg="#bae6fd",
             bg="#0c2233", padx=8, pady=2).pack(side="right", padx=(10, 0))
    tk.Label(body2, text=fa("فقط فایل اجرایی و راهنما در پوشهٔ انتخابی قرار می‌گیرد. همهٔ داده‌ها شامل فایل هسته، پروفایل گوگل و تنظیمات در پوشهٔ کنار برنامه ذخیره می‌شود و با کپی همان پوشه به سیستم دیگر منتقل می‌شود."),
             font=(FONT, 9), fg=MUTED, bg=PANEL, justify="right", anchor="e",
             wraplength=690).pack(anchor="e", pady=(6, 0))
    path_row(body2, portable_dir_var, choose_portable_dir)
    btn_portable = styled_button(body2, fa("ساخت نسخهٔ پرتابل در این پوشه"), None)
    btn_portable.pack(anchor="e", pady=(2, 0))

    # ---------- options + status ----------
    opts = tk.Frame(outer, bg=BG)
    opts.pack(fill="x", pady=(2, 10))
    chk = tk.Checkbutton(opts, text=fa("اجرای برنامه پس از اتمام"), variable=launch_var,
                         font=(FONT, 9), fg=TEXT, bg=BG, selectcolor="#0c1622",
                         activebackground=BG, activeforeground=TEXT,
                         highlightthickness=0, bd=0, cursor="hand2")
    chk.pack(side="right")
    tk.Label(opts, text=fa("حالت پرتابل بدون تغییر در رجیستری است و حالت نصب حذف کامل دارد"), font=(FONT, 8),
             fg=DIM, bg=BG).pack(side="left")

    status_box = tk.Frame(outer, bg=PANEL2, highlightbackground=LINE, highlightthickness=1)
    status_box.pack(fill="x", pady=(0, 10))
    st_body = tk.Frame(status_box, bg=PANEL2)
    st_body.pack(fill="x", padx=14, pady=11)
    status_title = tk.Label(st_body, text=fa("آماده برای شروع"), font=(FONT, 10, "bold"),
                            fg=TEXT, bg=PANEL2, anchor="e", justify="right")
    status_title.pack(anchor="e")
    status_detail = tk.Label(st_body, text=fa("یکی از دو گزینهٔ بالا را انتخاب کنید."), font=(FONT, 9),
                             fg=MUTED, bg=PANEL2, anchor="e", justify="right", wraplength=710)
    status_detail.pack(anchor="e", pady=(2, 0))
    progress_style = ttk.Style(root)
    try:
        progress_style.theme_use("clam")
    except Exception:
        pass
    progress_style.configure("PG.Horizontal.TProgressbar", troughcolor="#0a121c",
                             background=ACCENT, bordercolor="#0a121c",
                             lightcolor=ACCENT, darkcolor=ACCENT)
    progress = ttk.Progressbar(st_body, style="PG.Horizontal.TProgressbar",
                               orient="horizontal", mode="indeterminate")

    result_actions = tk.Frame(st_body, bg=PANEL2)

    busy_state = {"busy": False}

    def set_busy(busy: bool):
        busy_state["busy"] = busy
        state_val = "disabled" if busy else "normal"
        btn_install.configure(state=state_val)
        btn_portable.configure(state=state_val)
        if busy:
            progress.pack(fill="x", pady=(9, 0))
            progress.start(12)
        else:
            try:
                progress.stop()
            except Exception:
                pass
            progress.pack_forget()

    def set_status(kind: str, title: str, detail: str):
        colors = {"ok": OK, "bad": BAD, "busy": WARN, "idle": MUTED}
        border = {"ok": "#1f5f4b", "bad": "#6b2a2a", "busy": "#5c4a1b", "idle": LINE}
        color = colors.get(kind, MUTED)
        status_box.configure(highlightbackground=border.get(kind, LINE),
                             highlightcolor=border.get(kind, LINE))
        status_title.configure(text=fa(title), fg=color)
        status_detail.configure(text=fa(detail))

    def clear_result_actions():
        for child in result_actions.winfo_children():
            child.destroy()
        result_actions.pack_forget()

    def add_result_buttons(folder: str, exe_path: str):
        clear_result_actions()
        btn_open = small_button(result_actions, fa("باز کردن پوشه"), lambda: _open_folder(folder))
        btn_open.pack(side="right", padx=(6, 0))
        if exe_path and os.path.isfile(exe_path):
            btn_run = small_button(result_actions, fa("اجرای برنامه"), lambda: launch_exe(exe_path, folder))
            btn_run.pack(side="right", padx=(6, 0))
        btn_close = small_button(result_actions, fa("پایان"), root.destroy)
        btn_close.pack(side="right")
        result_actions.pack(anchor="e", pady=(9, 0))

    def _open_folder(folder: str):
        try:
            if platform.system() == "Windows":
                os.startfile(folder)  # type: ignore[attr-defined]
            else:
                subprocess.Popen(["xdg-open", folder])
        except Exception:
            pass

    def run_worker(action, folder: str, extra: str = ""):
        if busy_state["busy"]:
            return
        if not folder or not folder.strip():
            messagebox.showwarning("مسیر نامعتبر", "لطفاً یک مسیر معتبر انتخاب کنید.", parent=root)
            return
        set_busy(True)
        clear_result_actions()
        set_status("busy", fa("در حال انجام…" if action == "install" else "در حال ساخت نسخهٔ پرتابل…"),
                   fa(extra))
        result_holder = {}

        def work():
            try:
                if action == "install":
                    result_holder["result"] = install_app(
                        payload, os.path.abspath(os.path.expanduser(folder)),
                        shortcuts=bool(shortcuts_var.get()),
                        launch=False, version=version)
                else:
                    result_holder["result"] = extract_portable(
                        payload, os.path.abspath(os.path.expanduser(folder)),
                        launch=False, version=version)
            except Exception as exc:               # noqa: BLE001
                result_holder["error"] = str(exc)

        thread = threading.Thread(target=work, daemon=True)
        thread.start()

        def wait_done():
            if thread.is_alive():
                root.after(80, wait_done)
                return
            set_busy(False)
            if "error" in result_holder:
                set_status("bad", fa("عملیات ناموفق بود"), fa(result_holder["error"]))
                return
            result = result_holder["result"]
            folder_out = result.get("install_dir") or result.get("target_dir") or folder
            if action == "install":
                title = fa("نصب با موفقیت انجام شد")
                detail = fa("برنامه در مسیر %s نصب شد. داده‌ها و کش در پوشهٔ data کنار برنامه ذخیره می‌شود. برای حذف از بخش برنامه‌های تنظیمات ویندوز استفاده کنید." % folder_out)
                exe_path = result.get("exe", "")
            else:
                title = fa("نسخهٔ پرتابل آماده شد")
                detail = fa("پوشهٔ پرتابل در مسیر %s ساخته شد. فایل اجرایی کنار همین پوشه است؛ داده‌ها در پوشهٔ کنار برنامه ذخیره می‌شود." % folder_out)
                exe_path = result.get("exe", "")
            set_status("ok", title, detail)
            add_result_buttons(folder_out, exe_path)
            if launch_var.get():
                try:
                    launch_exe(exe_path, folder_out)
                except Exception:
                    pass

        root.after(100, wait_done)

    def do_install():
        run_worker("install", install_dir_var.get().strip(),
                   fa("در حال کپی برنامه، ساخت میان‌برها و ثبت در فهرست برنامه‌های ویندوز…"))

    def do_portable():
        run_worker("portable", portable_dir_var.get().strip(),
                   fa("در حال کپی فایل اجرایی و راهنمای نسخهٔ پرتابل…"))

    btn_install.configure(command=do_install)
    btn_portable.configure(command=do_portable)
    try:
        root.lift()
        root.focus_force()
        root.attributes("-topmost", True)
        root.after(350, lambda: root.attributes("-topmost", False))
    except Exception:
        pass
    root.mainloop()
    return 0

def parse_switches(args: list[str]) -> dict:
    opts = {"silent": False, "portable": False, "launch": False, "no_shortcuts": False,
            "version": False, "dir": None}
    i = 0
    while i < len(args):
        a = args[i]
        low = a.lower()
        if low in ("/s", "/silent", "-s", "--silent", "--quiet"):
            opts["silent"] = True
        elif low in ("--portable", "/portable"):
            opts["portable"] = True
        elif low in ("--launch", "/launch"):
            opts["launch"] = True
        elif low in ("--no-shortcuts", "/no-shortcuts"):
            opts["no_shortcuts"] = True
        elif low in ("--version", "/version"):
            opts["version"] = True
        elif low in ("--dir", "/dir") and i + 1 < len(args):
            opts["dir"] = args[i + 1]
            i += 1
        elif a.lower().startswith("/d="):
            opts["dir"] = a[3:]
        elif a.startswith("--dir="):
            opts["dir"] = a[len("--dir="):]
        i += 1
    return opts


def _say(text: str, err: bool = False) -> None:
    stream = sys.stderr if err else sys.stdout
    if stream is None:
        return
    try:
        stream.write(str(text) + "\n")
        stream.flush()
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    opts = parse_switches(args)
    version = app_version()
    if opts["version"]:
        _say(version)
        return 0
    try:
        payload = payload_exe_path()
        if opts["portable"]:
            target = opts["dir"] or portable_dir_next_to_setup()
            result = extract_portable(payload, target, launch=opts["launch"], version=version)
            if opts["silent"] or not getattr(sys, "frozen", False) or "--cli" in args:
                _say(json.dumps(result, ensure_ascii=False))
            return 0
        if opts["silent"]:
            install_dir = opts["dir"] or default_install_dir()
            result = install_app(payload, install_dir,
                                 shortcuts=not opts["no_shortcuts"],
                                 launch=opts["launch"], version=version)
            if not getattr(sys, "frozen", False) or "--cli" in args:
                _say(json.dumps(result, ensure_ascii=False))
            return 0
        return run_gui(payload, version)
    except Exception as exc:                       # noqa: BLE001
        if getattr(sys, "frozen", False) and not opts["silent"]:
            try:
                from tkinter import messagebox
                messagebox.showerror("ProxGate Local Setup", str(exc))
            except Exception:
                pass
        _say("setup error: %s" % exc, err=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
