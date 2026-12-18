"""Live resource-usage reporting and load estimates for ProxGate Local.

Tracks the local GUI process tree (the app itself plus helper processes such
as sing-box and headless Chromium used for Gemini checks) using psutil, and
produces human-readable estimates of how the current test settings affect
RAM/CPU usage.
"""
from __future__ import annotations

import copy
import os
import threading
import time

try:
    import psutil
except Exception:                              # noqa: BLE001
    psutil = None

LEVEL_LABELS_FA = {"low": "کم", "medium": "متوسط", "high": "زیاد"}

GUIDE_ITEMS = [
    {
        "key": "limit",
        "title": "تعداد کانفیگ در هر دور (limit)",
        "text": "limit کم (مثلاً ۲۰) دستهٔ sing-box را سبک نگه می‌دارد و رم کمتری می‌گیرد. limit زیاد (۱۵۰ تا ۵۰۰) باید صدها outbound/inbound را هم‌زمان بسازد؛ رم بیشتر و راه‌اندازی کندتر. حالت متعادل حدود ۵۰ است.",
    },
    {
        "key": "concurrency",
        "title": "تست هم‌زمان (concurrency)",
        "text": "۱ تا ۲ کم‌ترین فشار CPU و سوکت را دارد؛ ۳ تا ۴ متعادل است؛ ۵ تا ۸ فشار CPU/شبکه و تعداد اتصال‌های باز را زیاد می‌کند. روی لپ‌تاپ ضعیف ۲ نگه دارید.",
    },
    {
        "key": "gemini",
        "title": "بررسی جمینای با مرورگر headless",
        "text": "سنگین‌ترین بخش برنامه است: برای هر کانفیگ متصل یک مرورگر Chromium موقت (حدود ۱۰۰ تا ۳۰۰ مگابایت رم و مصرف CPU قابل‌توجه) اجرا می‌شود. اگر Chrome/Edge/Brave نصب نباشد این بررسی انجام نمی‌شود و مصرف خیلی کمتر است.",
    },
    {
        "key": "timeout",
        "title": "تایم‌اوت اتصال (timeout)",
        "text": "تایم‌اوت کوتاه (۴ تا ۶ ثانیه) اتصال‌های ناموفق را سریع می‌بندد و منابع را آزاد می‌کند؛ تایم‌اوت ۳۰ تا ۹۰ ثانیه مدت باز ماندن اتصال‌ها و اشغال حافظه/سوکت را بیشتر می‌کند.",
    },
    {
        "key": "speed",
        "title": "نمونهٔ سرعت (speed_bytes / speed_timeout)",
        "text": "نمونهٔ ۱ مگابایتی با تایم‌اوت ۱۲ ثانیه متعادل است. حجم‌های ۵ تا ۱۰ مگابایتی ترافیک و زمان بیشتری می‌گیرند و مصرف CPU/شبکه را کمی بالا می‌برند.",
    },
    {
        "key": "duration",
        "title": "تعداد هدف و سقف کل تست (goal_count / max_total)",
        "text": "این تنظیمات مصرف پیک را زیاد نمی‌کنند، اما مدت اجرای تست و مجموع کار CPU/شبکه را بالا می‌برند. برای تست کوتاه‌تر max_total را کم کنید.",
    },
    {
        "key": "proxy",
        "title": "تب جستجوی پراکسی تلگرام (MTProto)",
        "text": "سبک‌ترین حالت است: فقط سوکت و تردهای پایتون اجرا می‌شوند؛ نه sing-box اجرا می‌شود و نه مرورگر جمینای. هم‌زمانی ۱ تا ۸ مصرف کمی دارد؛ ۱۶ تا ۳۲ فقط تعداد ترد/سوکت هم‌زمان را بیشتر می‌کند.",
    },
    {
        "key": "idle",
        "title": "زمان بیکاری",
        "text": "وقتی تستی در حال اجرا نیست، برنامه فقط یک سرور محلی کوچک است؛ مصرف CPU تقریباً صفر و مصرف رم در پایین‌ترین حد است.",
    },
]


def _as_int(value, default: int, lo: int, hi: int) -> int:
    try:
        number = int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, number))


def _as_float(value, default: float, lo: float, hi: float) -> float:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return default
    if number != number:                       # NaN
        return default
    return max(lo, min(hi, number))


def _truthy(value) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def estimate_load(settings: dict | None, *, browser_available: bool = True) -> dict:
    """Estimate how heavy the local app will be for the given settings.

    This is a coarse guidance estimate only; the live section uses the real
    measured RSS/CPU from psutil for the exact numbers.
    """
    s = settings if isinstance(settings, dict) else {}
    mode = "proxy" if str(s.get("mode") or "vpn").strip().lower() == "proxy" else "vpn"
    reasons: list[str] = []

    if mode == "proxy":
        limit = _as_int(s.get("pxLimit") or s.get("limit"), 100, 1, 1000)
        conc = _as_int(s.get("pxConcurrency") or s.get("concurrency"), 8, 1, 64)
        timeout = _as_float(s.get("pxTimeout") or s.get("timeout"), 2.5, 0.5, 60.0)
        score = 8
        if conc <= 4:
            reasons.append("هم‌زمانی پراکسی %d: تعداد ترد/سوکت کم" % conc)
        elif conc <= 10:
            score += 12
            reasons.append("هم‌زمانی پراکسی %d: بار شبکه/CPU متوسط" % conc)
        elif conc <= 20:
            score += 25
            reasons.append("هم‌زمانی پراکسی %d: ترد/سوکت هم‌زمان زیاد" % conc)
        else:
            score += 38
            reasons.append("هم‌زمانی پراکسی %d: نزدیک به سقف؛ فشار CPU/سوکت بالا" % conc)
        if limit <= 100:
            reasons.append("تعداد هر دور %d: سبک" % limit)
        elif limit <= 300:
            score += 8
            reasons.append("تعداد هر دور %d: متوسط" % limit)
        else:
            score += 18
            reasons.append("تعداد هر دور %d: لیست بزرگ؛ پردازش و حافظهٔ بیشتر" % limit)
        if timeout > 10:
            score += 4
            reasons.append("تایم‌اوت %.1f ثانیه: اتصال‌های ناموفق بیشتر باز می‌مانند" % timeout)
        score = min(100, score)
        if score <= 35:
            level = "low"
        elif score <= 65:
            level = "medium"
        else:
            level = "high"
        base_mb = int(round((28 + min(limit, 1000) * 0.02 + conc * 0.4) / 5.0) * 5)
        cpu_hint = {
            "low": "کم — بیشتر زمان صرف انتظار شبکه می‌شود.",
            "medium": "متوسط — چند سوکت/ترد هم‌زمان.",
            "high": "زیاد — هم‌زمانی بالا و تردهای زیاد پایتون.",
        }[level]
        summary = (
            "حالت جستجوی پراکسی تلگرام (MTProto): فقط سوکت/ترد پایتون اجرا می‌شود و "
            "sing-box و مرورگر جمینای اجرا نمی‌شوند؛ بنابراین مصرف از حالت VPN سبک‌تر است. "
            "بار تقریبی با تنظیمات فعلی: %s (limit=%d، هم‌زمانی=%d، تایم‌اوت=%.1f ثانیه)."
            % (LEVEL_LABELS_FA[level], limit, conc, timeout)
        )
        return {
            "mode": "proxy",
            "level": level,
            "label": LEVEL_LABELS_FA[level],
            "score": score,
            "summary": summary,
            "cpu_hint": cpu_hint,
            "ram_hint": "برآورد پایه: حدود %d مگابایت (بدون sing-box و مرورگر)." % base_mb,
            "ram_base_mb": base_mb,
            "ram_with_browser_mb": None,
            "reasons": reasons,
            "settings": {"limit": limit, "concurrency": conc, "timeout": timeout},
        }

    limit = _as_int(s.get("limit"), 50, 1, 500)
    conc = _as_int(s.get("concurrency"), 3, 1, 8)
    timeout = _as_float(s.get("timeout"), 6.0, 1.0, 90.0)
    goal = str(s.get("goal") or "connected").strip().lower()
    goal_count = _as_int(s.get("goal_count"), 10, 1, 100)
    max_total = _as_int(s.get("max_total"), 500, 1, 5000)
    speed_bytes = _as_int(s.get("speed_bytes"), 1_000_000, 65536, 10_000_000)
    speed_timeout = _as_float(s.get("speed_timeout"), 12.0, 2.0, 90.0)
    retest = _truthy(s.get("retest_previous"))
    score = 10

    if limit <= 20:
        reasons.append("اندازهٔ هر دور %d کانفیگ: سبک‌ترین حالت برای sing-box" % limit)
    elif limit <= 60:
        score += 10
        reasons.append("اندازهٔ هر دور %d کانفیگ: مصرف رم sing-box در حد متعادل" % limit)
    elif limit <= 150:
        score += 26
        reasons.append("اندازهٔ هر دور %d کانفیگ: sing-box باید ده‌ها outbound/inbound بسازد؛ رم بیشتر و راه‌اندازی کندتر" % limit)
    else:
        score += 44
        reasons.append("اندازهٔ هر دور %d کانفیگ: دستهٔ سنگین؛ مصرف رم و CPU راه‌اندازی sing-box زیاد" % limit)

    if conc <= 2:
        reasons.append("تست هم‌زمانی %d: کم‌ترین فشار CPU/سوکت" % conc)
    elif conc <= 4:
        score += 14
        reasons.append("تست هم‌زمانی %d: بار متوسط شبکه و CPU" % conc)
    elif conc <= 6:
        score += 27
        reasons.append("تست هم‌زمانی %d: چند اتصال موازی؛ CPU و حافظهٔ موقت بیشتر" % conc)
    else:
        score += 40
        reasons.append("تست هم‌زمانی %d: نزدیک به سقف؛ فشار CPU و سوکت بالا" % conc)

    if timeout > 30:
        score += 6
        reasons.append("تایم‌اوت %.0f ثانیه: اتصال‌های ناموفق مدت زیادی باز می‌مانند" % timeout)
    elif timeout > 10:
        score += 2
        reasons.append("تایم‌اوت %.0f ثانیه: زمان انتظار نسبتاً طولانی" % timeout)
    else:
        reasons.append("تایم‌اوت %.0f ثانیه: اتصال‌های ناموفق سریع بسته می‌شوند" % timeout)

    if browser_available:
        score += 22
        reasons.append(
            "مرورگر Chromium برای بررسی جمینای فعال است: برای هر کانفیگ متصل یک مرورگر headless "
            "(حدود ۱۰۰ تا ۳۰۰ مگابایت رم و CPU قابل‌توجه) اجرا می‌شود")
    else:
        reasons.append(
            "مرورگر Chrome/Edge/Brave پیدا نشده: بررسی جمینای با مرورگر انجام نمی‌شود "
            "(مصرف خیلی کمتر، اما نتیجهٔ جمینای ممکن است خالی بماند)")

    if speed_bytes > 2_000_000:
        score += 6
        reasons.append("حجم نمونهٔ سرعت %.1f مگابایت: ترافیک و زمان تست بیشتر" % (speed_bytes / 1_000_000.0))
    elif speed_bytes > 1_200_000:
        score += 2
        reasons.append("حجم نمونهٔ سرعت %.1f مگابایت: کمی بیشتر از حالت متعادل" % (speed_bytes / 1_000_000.0))
    elif speed_bytes <= 600_000:
        reasons.append("حجم نمونهٔ سرعت کوچک: ترافیک کمتر در هر تست")
    if speed_timeout > 25:
        score += 4
        reasons.append("تایم‌اوت تست سرعت %.0f ثانیه: در تست‌های کند زمان بیشتری اشغال می‌شود" % speed_timeout)

    if max_total > 1000:
        score += 6
        reasons.append("سقف کل تست %d: مدت اجرا طولانی‌تر (پیک را بالا نمی‌برد ولی مجموع انرژی/زمان بیشتر است)" % max_total)
    elif max_total > 500:
        score += 2
        reasons.append("سقف کل تست %d: کمی طولانی‌تر از پیش‌فرض" % max_total)
    if retest:
        score += 4
        reasons.append("تست مجدد موفق‌های قبلی فعال است: یک دور اضافه روی لیست قبلی اجرا می‌شود")
    if goal in ("gemini", "fast_gemini"):
        reasons.append("هدف «جمینای» انتخاب شده: تست تا پیدا شدن کانفیگ‌های سالم ادامه دارد و هر کانفیگ متصل بررسی مرورگری می‌گیرد")
    if goal_count > 30:
        score += 3
        reasons.append("تعداد هدف %d: تا رسیدن به این تعداد ممکن است دورهای بیشتری اجرا شود" % goal_count)

    score = min(100, score)
    if score <= 35:
        level = "low"
    elif score <= 65:
        level = "medium"
    else:
        level = "high"

    base_exact = 30 + min(limit, 500) * 0.25 + conc * 4
    base_mb = int(round(base_exact / 5.0) * 5)
    with_browser_mb = base_mb + 100 + min(limit, 500) * 0.1 + conc * 8 if browser_available else None
    with_browser_mb = int(round(with_browser_mb / 10.0) * 10) if with_browser_mb is not None else None
    if browser_available:
        ram_hint = (
            "برآورد تقریبی: پایه حدود %d مگابایت؛ هنگام اجرای مرورگر بررسی جمینای پیک کوتاه تا حدود %d مگابایت."
            % (base_mb, with_browser_mb)
        )
    else:
        ram_hint = "برآورد تقریبی: حدود %d مگابایت (مرورگر جمینای غیرفعال است)." % base_mb
    cpu_hint = {
        "low": "کم — بیشتر زمان تست صرف انتظار شبکه می‌شود.",
        "medium": "متوسط — چند اتصال هم‌زمان؛ پیک کوتاه هنگام راه‌اندازی sing-box و بررسی جمینای.",
        "high": "زیاد — دسته‌های بزرگ/هم‌زمانی بالا و بررسی headless جمینای؛ روی سیستم ضعیف کاهش دهید.",
    }[level]
    summary = (
        "بار تقریبی با تنظیمات فعلی: %s (limit=%d، هم‌زمانی=%d، تایم‌اوت=%.0f ثانیه). %s"
        % (LEVEL_LABELS_FA[level], limit, conc, timeout, ram_hint)
    )
    return {
        "mode": "vpn",
        "level": level,
        "label": LEVEL_LABELS_FA[level],
        "score": score,
        "summary": summary,
        "cpu_hint": cpu_hint,
        "ram_hint": ram_hint,
        "ram_base_mb": base_mb,
        "ram_with_browser_mb": with_browser_mb,
        "reasons": reasons,
        "settings": {
            "limit": limit, "concurrency": conc, "timeout": timeout,
            "goal": goal, "goal_count": goal_count, "max_total": max_total,
            "speed_bytes": speed_bytes, "speed_timeout": speed_timeout,
            "retest_previous": retest, "browser_available": bool(browser_available),
        },
    }


def guide_items() -> list[dict]:
    return [dict(item) for item in GUIDE_ITEMS]


_GROUP_LABELS_FA = {
    "main": "برنامهٔ اصلی ProxGateLocal",
    "singbox": "هستهٔ sing-box (تست کانفیگ)",
    "browser": "مرورگر بررسی جمینای",
    "other": "سایر پروسه‌های زیرمجموعه",
}


class ResourceMonitor:
    """Samples memory/CPU for this process and its child processes."""

    def __init__(self, pid: int | None = None, *, clock=None, interval_s: float = 1.0):
        self.pid = int(pid or os.getpid())
        self._clock = clock or time.monotonic
        self._interval_s = max(0.2, float(interval_s))
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._started_wall = time.time()
        self._last_mono: float | None = None
        self._prev_cpu: dict[int, float] = {}
        self._prev_sys: tuple[float, float] | None = None
        self._peak_rss_mb = 0.0
        self._peak_cpu = 0.0
        self._samples = 0
        self._latest = self._unavailable("هنوز نمونه‌برداری انجام نشده است", pending=True)

    # -- public API ---------------------------------------------------
    def ensure_started(self) -> bool:
        if psutil is None:
            with self._lock:
                self._latest = self._unavailable("کتابخانهٔ psutil در دسترس نیست")
            return False
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return True
            try:
                self.sample()
            except Exception:                  # noqa: BLE001
                pass
            thread = threading.Thread(target=self._run, name="proxgate-resource-monitor",
                                      daemon=True)
            self._thread = thread
            thread.start()
        return True

    def snapshot(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._latest)

    def sample(self) -> dict:
        now = self._clock()
        with self._lock:
            if psutil is None:
                self._latest = self._unavailable("کتابخانهٔ psutil در دسترس نیست")
                return copy.deepcopy(self._latest)
            try:
                data = self._sample_locked(now)
            except Exception as exc:           # noqa: BLE001
                data = self._unavailable("خطا در خواندن مصرف منابع: %s" % str(exc)[:120])
            self._latest = data
            return copy.deepcopy(data)

    # -- internals ----------------------------------------------------
    def _run(self) -> None:
        while True:
            time.sleep(self._interval_s)
            try:
                self.sample()
            except Exception:                  # noqa: BLE001
                pass

    def _unavailable(self, reason: str, *, pending: bool = False) -> dict:
        return {
            "available": False,
            "pending": bool(pending),
            "reason": reason,
            "pid": self.pid,
            "process": {
                "rss_mb": None, "peak_rss_mb": None, "cpu_percent": None,
                "peak_cpu_percent": None, "children": 0, "rss_percent": None,
            },
            "system": {
                "cpu_total_percent": None, "memory_used_percent": None,
                "memory_total_mb": None, "memory_used_mb": None,
                "memory_available_mb": None, "logical_cpus": None,
            },
            "breakdown": [],
            "samples": self._samples,
            "checked_at": time.time(),
        }

    @staticmethod
    def _safe(call, default=None):
        try:
            return call()
        except Exception:                      # noqa: BLE001
            return default

    def _classify(self, proc, pid: int) -> str:
        if pid == self.pid:
            return "main"
        parts = []
        name = self._safe(lambda: proc.name(), "") or ""
        exe = self._safe(lambda: proc.exe(), "") or ""
        cmd = self._safe(lambda: proc.cmdline(), []) or []
        parts.extend([str(name), str(exe)] + [str(x) for x in cmd])
        low = " ".join(parts).lower()
        if "sing-box" in low or "singbox" in low:
            return "singbox"
        if any(token in low for token in (
                "chrome", "msedge", "brave", "firefox", "chromium",
                "headless_shell", "vivaldi", "opera")):
            return "browser"
        return "other"

    def _process_tree(self) -> list[tuple[object, str]]:
        root = psutil.Process(self.pid)
        entries = [root]
        try:
            entries.extend(root.children(recursive=True))
        except Exception:                      # noqa: BLE001
            pass
        result = []
        for proc in entries:
            try:
                pid = int(proc.pid)
            except Exception:                  # noqa: BLE001
                continue
            result.append((proc, self._classify(proc, pid)))
        return result

    def _system_cpu_percent(self) -> float | None:
        try:
            times = psutil.cpu_times()
        except Exception:                      # noqa: BLE001
            return None
        fields = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
        vals = {f: float(getattr(times, f, 0.0) or 0.0) for f in fields}
        total = sum(vals.values())
        idle = vals["idle"] + vals["iowait"]
        busy = max(0.0, total - idle)
        pct = None
        if self._prev_sys is not None:
            prev_total, prev_busy = self._prev_sys
            delta_total = total - prev_total
            delta_busy = busy - prev_busy
            if delta_total > 0:
                pct = max(0.0, min(100.0, delta_busy / delta_total * 100.0))
        self._prev_sys = (total, busy)
        return pct

    def _sample_locked(self, now: float) -> dict:
        dt = 0.0 if self._last_mono is None else max(0.0, now - self._last_mono)
        logical = max(1, int(self._safe(lambda: psutil.cpu_count(logical=True), 1) or 1))
        tree = self._process_tree()
        groups = {
            "main": {"rss_mb": 0.0, "raw_cpu": 0.0, "count": 0},
            "singbox": {"rss_mb": 0.0, "raw_cpu": 0.0, "count": 0},
            "browser": {"rss_mb": 0.0, "raw_cpu": 0.0, "count": 0},
            "other": {"rss_mb": 0.0, "raw_cpu": 0.0, "count": 0},
        }
        group_pids: dict[str, list[int]] = {"main": [], "singbox": [], "browser": [], "other": []}
        new_prev: dict[int, float] = {}
        tree_rss_mb = 0.0
        tree_raw_cpu = 0.0
        for proc, kind in tree:
            pid = int(proc.pid)
            rss = float(self._safe(lambda p=proc: p.memory_info().rss, 0) or 0) / (1024.0 * 1024.0)
            cput = self._safe(lambda p=proc: p.cpu_times(), None)
            cpu_secs = 0.0
            if cput is not None:
                cpu_secs = float(getattr(cput, "user", 0.0) or 0.0) + float(getattr(cput, "system", 0.0) or 0.0)
            raw_pct = 0.0
            if dt > 0 and pid in self._prev_cpu:
                delta_cpu = cpu_secs - self._prev_cpu[pid]
                if delta_cpu > 0:
                    raw_pct = min(delta_cpu / dt * 100.0, logical * 100.0 * 1.5)
            new_prev[pid] = cpu_secs
            g = groups[kind]
            g["rss_mb"] += rss
            g["raw_cpu"] += raw_pct
            g["count"] += 1
            group_pids[kind].append(pid)
            tree_rss_mb += rss
            tree_raw_cpu += raw_pct
        self._prev_cpu = new_prev
        self._last_mono = now

        process_cpu = max(0.0, min(100.0, tree_raw_cpu / logical))
        if process_cpu > self._peak_cpu:
            self._peak_cpu = process_cpu
        if tree_rss_mb > self._peak_rss_mb:
            self._peak_rss_mb = tree_rss_mb

        vmem = self._safe(lambda: psutil.virtual_memory(), None)
        mem_total = mem_avail = mem_used = mem_pct = None
        if vmem is not None:
            mem_total = int(getattr(vmem, "total", 0) or 0)
            mem_avail = int(getattr(vmem, "available", 0) or 0)
            mem_used = max(0, mem_total - mem_avail)
            mem_pct = float(getattr(vmem, "percent", 0.0) or (mem_used / mem_total * 100.0 if mem_total else 0.0))
        total_mb = mem_total / (1024.0 * 1024.0) if mem_total else None
        rss_pct = (tree_rss_mb / total_mb * 100.0) if total_mb else None
        sys_cpu = self._system_cpu_percent()

        breakdown = []
        for key in ("main", "singbox", "browser", "other"):
            g = groups[key]
            breakdown.append({
                "key": key,
                "label": _GROUP_LABELS_FA[key],
                "count": int(g["count"]),
                "pids": group_pids[key],
                "rss_mb": round(g["rss_mb"], 1),
                "cpu_percent": round(max(0.0, min(100.0, g["raw_cpu"] / logical)), 1),
            })
        self._samples += 1
        return {
            "available": True,
            "pending": False,
            "reason": "",
            "pid": self.pid,
            "process": {
                "rss_mb": round(tree_rss_mb, 1),
                "peak_rss_mb": round(self._peak_rss_mb, 1),
                "cpu_percent": round(process_cpu, 1),
                "peak_cpu_percent": round(self._peak_cpu, 1),
                "children": max(0, len(tree) - 1),
                "rss_percent": round(rss_pct, 2) if rss_pct is not None else None,
            },
            "system": {
                "cpu_total_percent": round(sys_cpu, 1) if sys_cpu is not None else None,
                "memory_used_percent": round(mem_pct, 1) if mem_pct is not None else None,
                "memory_total_mb": round(total_mb, 0) if total_mb is not None else None,
                "memory_used_mb": round(mem_used / (1024.0 * 1024.0), 0) if mem_used is not None else None,
                "memory_available_mb": round(mem_avail / (1024.0 * 1024.0), 0) if mem_avail is not None else None,
                "logical_cpus": logical,
            },
            "breakdown": breakdown,
            "samples": self._samples,
            "uptime_s": round(time.time() - self._started_wall, 1),
            "checked_at": time.time(),
        }


def build_report(monitor_snapshot: dict, settings: dict | None,
                 *, browser_available: bool = True) -> dict:
    """Combine live measurements with the settings-based estimate/guide."""
    snap = dict(monitor_snapshot or {})
    estimate = estimate_load(settings or {}, browser_available=browser_available)
    report = {
        "ok": True,
        "available": bool(snap.get("available")),
        "reason": snap.get("reason") or "",
        "pid": snap.get("pid", os.getpid()),
        "process": snap.get("process") or {},
        "system": snap.get("system") or {},
        "breakdown": snap.get("breakdown") or [],
        "samples": snap.get("samples", 0),
        "uptime_s": snap.get("uptime_s", 0),
        "checked_at": snap.get("checked_at", 0),
        "estimate": estimate,
        "guide": guide_items(),
    }
    return report
