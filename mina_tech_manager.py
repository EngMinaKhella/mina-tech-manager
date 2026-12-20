# -*- coding: utf-8 -*-
"""
Mina Tech Manager  (v3.1)
=========================
A Windows PC manager inspired by Microsoft PC Manager:
  - Live monitoring for CPU, RAM, and ALL drives (C:, D:, E:, ...).
  - Interactive Disk Space Scanner (Top 20 folders/files including hidden .git, cache, CapCut, etc.).
  - Safe Cleaner with interactive Preview modal before deleting anything.
  - Background tray icon with dynamic health color + native Windows toast notifications (winotify / pystray).
  - Hang ("Not responding") detection & safe RAM trimming before asking the user to act.
  - Gemini AI Advisor with FULL support for Google's new Auth Keys (AQ. prefix) AND legacy AIza keys,
    plus Windows DPAPI local encryption so the API key is never stored in plaintext.

Safety rules (strict):
  - NEVER closes any program or deletes any file without explicit user approval.
  - NEVER touches antivirus, Windows, System32, Program Files, or user projects/documents.
  - Logs every action to a rotating log file under %LOCALAPPDATA%\\MinaTechManager\\log.txt.

Requirements:
  pip install psutil pystray pillow google-genai winotify
  (google-genai and winotify are optional; built-in REST & tray notify fallbacks are included.)
"""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import datetime
import getpass
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import queue
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, scrolledtext

try:
    import winreg
except ImportError:
    winreg = None

import psutil
import pystray
from PIL import Image, ImageDraw

# Optional official Google GenAI SDK (recommended for AQ. Auth Keys & Vertex Express)
try:
    from google import genai
    from google.genai import types as genai_types
    HAS_GENAI_SDK = True
except Exception:
    genai = None
    genai_types = None
    HAS_GENAI_SDK = False

# Optional native Windows toast notifications
try:
    from winotify import Notification as ToastNotification
    HAS_WINOTIFY = True
except Exception:
    ToastNotification = None
    HAS_WINOTIFY = False

IS_WINDOWS = os.name == "nt"

# ----------------------------- constants ----------------------------
APP_NAME = "Mina Tech Manager"
APP_VERSION = "3.1"
DRIVE = "C:\\"
MB = 1024 ** 2
GB = 1024 ** 3
CHECK_EVERY_SEC = 30
COOLDOWN_SEC = 30 * 60
MIN_PROC_MB = 300
TEMP_AGE_HOURS = 24
TEMP_SUGGEST_MB = 500
SUGGESTION_TTL_SEC = 60 * 60
HUNG_WAIT_SEC = 45

PROTECTED = {
    "system", "system idle process", "registry", "memory compression",
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "svchost.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe",
    "sihost.exe", "ctfmon.exe", "taskhostw.exe", "runtimebroker.exe",
    "searchhost.exe", "searchindexer.exe", "startmenuexperiencehost.exe",
    "shellexperiencehost.exe", "textinputhost.exe", "audiodg.exe",
    "wudfhost.exe", "spoolsv.exe", "taskmgr.exe", "conhost.exe",
    "securityhealthservice.exe", "securityhealthsystray.exe",
    "msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe",
    "python.exe", "pythonw.exe", "py.exe", "pyw.exe",
}
ANTIVIRUS_WORDS = (
    "defender", "avast", "avg", "kaspersky", "norton", "mcafee",
    "bitdefender", "eset", "avira", "malwarebytes", "sophos", "trend",
)

# Folder names commonly responsible for hidden disk bloat (detection only — never auto-deleted)
BLOAT_FOLDER_NAMES = {
    ".git", "node_modules", "__pycache__", ".cache", ".npm", ".gradle",
    "capcut", "cache", "code cache", "gpucache", "crashdumps",
}

GEMINI_MODEL_PRESETS = [
    "gemini-3.5-flash-lite",
    "gemini-2.5-flash",
    "gemini-2.5-pro",
    "gemini-2.0-flash",
    "gemini-2.0-flash-lite",
]

AUTH_MODE_LABELS = {
    "auto": "تلقائي (موصى به)",
    "sdk_studio": "Google GenAI SDK (AI Studio)",
    "rest_header": "REST (x-goog-api-key)",
    "rest_query": "REST (?key=...)",
    "sdk_vertex_express": "Google GenAI SDK (Vertex Express)",
    "rest_vertex_express": "REST (Vertex Express)",
}

# ------------------------- data folder / log ------------------------
DATA_DIR = os.path.join(
    os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
    "MinaTechManager",
)
os.makedirs(DATA_DIR, exist_ok=True)
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
LOG_PATH = os.path.join(DATA_DIR, "log.txt")

log = logging.getLogger("mtm")
log.setLevel(logging.INFO)
if not log.handlers:
    _fh = RotatingFileHandler(
        LOG_PATH, maxBytes=2 * MB, backupCount=3, encoding="utf-8"
    )
    _fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(_fh)


# ----------------------- Windows DPAPI Encryption -------------------
class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _dpapi_protect(plaintext: str) -> str:
    """Encrypt a secret string using Windows DPAPI (bound to the current user account)."""
    if not plaintext:
        return ""
    raw = plaintext.encode("utf-8")
    if not IS_WINDOWS:
        # Non-Windows fallback for testing syntax only (obfuscated, not secure)
        return "b64:" + base64.b64encode(raw).decode("ascii")
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = _DATA_BLOB(len(raw), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
        out_blob = _DATA_BLOB()
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            APP_NAME,
            None,
            None,
            None,
            0,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise OSError("CryptProtectData returned FALSE")
        try:
            enc_bytes = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return "dpapi:" + base64.b64encode(enc_bytes).decode("ascii")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        log.exception("DPAPI encrypt failed")
        raise


def _dpapi_unprotect(stored: str) -> str:
    """Decrypt a secret string stored by _dpapi_protect."""
    if not stored:
        return ""
    if stored.startswith("b64:"):
        try:
            return base64.b64decode(stored[4:].encode("ascii")).decode("utf-8")
        except Exception:
            return ""
    if not stored.startswith("dpapi:"):
        # Legacy plaintext value
        return stored
    if not IS_WINDOWS:
        return ""
    try:
        enc_bytes = base64.b64decode(stored[6:].encode("ascii"))
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_buf = ctypes.create_string_buffer(enc_bytes, len(enc_bytes))
        in_blob = _DATA_BLOB(len(enc_bytes), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
        out_blob = _DATA_BLOB()
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            0,
            ctypes.byref(out_blob),
        )
        if not ok:
            log.warning("CryptUnprotectData returned FALSE")
            return ""
        try:
            dec_bytes = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return dec_bytes.decode("utf-8")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        log.exception("DPAPI decrypt failed")
        return ""


def sanitize_api_key(key: str) -> str:
    """Treat API keys as opaque tokens: trim whitespace, quotes, and accidental line breaks."""
    if not key:
        return ""
    return key.strip().strip('"').strip("'").replace("\r", "").replace("\n", "").strip()


def detect_key_type(key: str) -> str:
    """Return human-readable label for the key format without rejecting any prefix."""
    k = sanitize_api_key(key)
    if not k:
        return "غير مُضاف"
    if k.startswith("AQ."):
        return "Google Auth Key (AQ.)"
    if k.startswith("AIza"):
        return "Google Standard Key (AIza)"
    return "Custom API Key"


# ------------------------------ config ------------------------------
DEFAULTS = {
    "gemini_key_enc": "",
    "gemini_auth_mode": "auto",        # auto or specific strategy
    "gemini_last_working_mode": "",    # cached mode that succeeded last
    "model": "gemini-3.5-flash-lite",
    "auto_safe": True,                 # safe auto-fix (trim memory) when RAM is high
    "ai_auto": True,                   # ask Gemini by itself when RAM is high / app hangs
    "min_free_gb": 15,
    "ram_high": 80,
    "use_winotify": True,
}

_api_key_runtime = ""


def load_cfg() -> dict:
    global _api_key_runtime
    data = dict(DEFAULTS)
    migrated = False
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            # Automatic migration from v2 plaintext "gemini_key" -> DPAPI encrypted "gemini_key_enc"
            legacy_key = raw.pop("gemini_key", None)
            data.update(raw)
            if legacy_key and not data.get("gemini_key_enc"):
                _api_key_runtime = sanitize_api_key(str(legacy_key))
                if _api_key_runtime:
                    data["gemini_key_enc"] = _dpapi_protect(_api_key_runtime)
                migrated = True
    except (OSError, ValueError):
        pass

    if data.get("gemini_key_enc") and not _api_key_runtime:
        _api_key_runtime = sanitize_api_key(_dpapi_unprotect(data["gemini_key_enc"]))

    if migrated:
        try:
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            log.info("Migrated legacy plaintext key to encrypted storage.")
        except OSError:
            log.exception("Failed saving migrated config")
    return data


def get_api_key() -> str:
    return _api_key_runtime


def set_api_key(raw_key: str) -> None:
    global _api_key_runtime
    cleaned = sanitize_api_key(raw_key)
    _api_key_runtime = cleaned
    cfg["gemini_key_enc"] = _dpapi_protect(cleaned) if cleaned else ""
    cfg["gemini_last_working_mode"] = ""


def save_cfg() -> None:
    try:
        # Guarantee no plaintext key ever sneaks into config.json
        cfg.pop("gemini_key", None)
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except OSError:
        log.exception("save_cfg failed")


cfg = load_cfg()

# ------------------------------ state -------------------------------
lock = threading.Lock()
stop_event = threading.Event()
scan_cancel_event = threading.Event()
ui_q: queue.Queue = queue.Queue()
pending: dict = {}
last_fire: dict = {}
hung_since: dict = {}
events: list[str] = []
last_temp_check = 0.0
scan_running = False
tray_icon = None
tray_state = "ok"
app = None


def post(fn):
    ui_q.put(fn)


def cooldown(key, seconds=COOLDOWN_SEC) -> bool:
    now = time.time()
    with lock:
        if now - last_fire.get(key, 0) >= seconds:
            last_fire[key] = now
            return True
    return False


def log_event(msg: str) -> None:
    line = "%s  %s" % (datetime.datetime.now().strftime("%H:%M:%S"), msg)
    events.append(line)
    del events[:-250]
    log.info(msg)
    post(lambda: app and app.append_log(line))


def notify(msg: str, title: str = APP_NAME) -> None:
    log_event(msg.replace("\n", " "))
    # Prefer native Windows toast via winotify if enabled & installed
    if IS_WINDOWS and HAS_WINOTIFY and cfg.get("use_winotify", True):
        try:
            toast = ToastNotification(
                app_id=APP_NAME,
                title=title,
                msg=msg[:240],
                duration="short",
            )
            toast.show()
            return
        except Exception:
            log.exception("winotify failed, falling back to pystray")
    try:
        if tray_icon is not None:
            tray_icon.notify(msg, title)
    except Exception:
        log.exception("pystray notify failed")


# ----------------------------- pending list -------------------------
def add_pending(key, text, action, notify_text=None):
    now = time.time()
    with lock:
        if key in pending:
            pending[key]["text"] = text
        else:
            pending[key] = {"text": text, "action": action, "created": now}
    if cooldown("n:" + key):
        notify(notify_text or (text + "\nافتح النافذة > المقترحات وادوس موافق."))
    post(lambda: app and app.refresh_pending())


def purge_expired():
    now = time.time()
    changed = False
    with lock:
        for k in [k for k, v in pending.items() if now - v["created"] > SUGGESTION_TTL_SEC]:
            del pending[k]
            changed = True
    if changed:
        post(lambda: app and app.refresh_pending())


def approve(key):
    with lock:
        item = pending.pop(key, None)
    post(lambda: app and app.refresh_pending())
    if not item:
        return

    def run():
        try:
            notify(item["action"]())
        except Exception:
            log.exception("action failed")
            notify("حصلت مشكلة أثناء التنفيذ. التفاصيل في log.txt")

    threading.Thread(target=run, daemon=True).start()


def dismiss(key):
    with lock:
        pending.pop(key, None)
    post(lambda: app and app.refresh_pending())


# ------------------------------ disk --------------------------------
def fmt_size(num_bytes: int) -> str:
    if num_bytes >= GB:
        return "%.2f GB" % (num_bytes / GB)
    if num_bytes >= MB:
        return "%.1f MB" % (num_bytes / MB)
    if num_bytes >= 1024:
        return "%.0f KB" % (num_bytes / 1024)
    return "%d B" % num_bytes


def free_gb(path: str = DRIVE) -> float:
    return psutil.disk_usage(path).free / GB


def list_fixed_drives() -> list[dict]:
    drives = []
    seen = set()
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in (part.opts or "").lower() or not part.fstype:
            continue
        mp = part.mountpoint
        if mp in seen:
            continue
        seen.add(mp)
        try:
            du = psutil.disk_usage(mp)
            drives.append({
                "mount": mp,
                "total": du.total,
                "used": du.used,
                "free": du.free,
                "percent": du.percent,
            })
        except OSError:
            pass
    drives.sort(key=lambda d: d["mount"])
    return drives


def temp_dirs() -> list[str]:
    out = []
    for d in (
        os.environ.get("TEMP"),
        os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "Temp"),
    ):
        if d and os.path.isdir(d) and d not in out:
            out.append(d)
    return out


def _folder_stats(path: str, older_than_hours: float | None = None) -> tuple[int, int]:
    """Return (total_bytes, file_count) for a directory without following symlinks."""
    cutoff = (time.time() - older_than_hours * 3600) if older_than_hours is not None else None
    total = 0
    count = 0
    if not path or not os.path.isdir(path):
        return 0, 0
    stack = [path]
    while stack:
        p = stack.pop()
        try:
            with os.scandir(p) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            st = e.stat(follow_symlinks=False)
                            if cutoff is None or st.st_mtime < cutoff:
                                total += st.st_size
                                count += 1
                    except OSError:
                        pass
        except OSError:
            pass
    return total, count


def _clean_folder(path: str, older_than_hours: float | None = None) -> tuple[int, int]:
    """Delete files inside path safely (never touches root system/project folders)."""
    cutoff = (time.time() - older_than_hours * 3600) if older_than_hours is not None else None
    freed = 0
    deleted = 0
    if not path or not os.path.isdir(path):
        return 0, 0
    for root, dirs, files in os.walk(path, topdown=False):
        for f in files:
            fp = os.path.join(root, f)
            try:
                st = os.stat(fp)
                if cutoff is None or st.st_mtime < cutoff:
                    os.remove(fp)
                    freed += st.st_size
                    deleted += 1
            except OSError:
                pass
        for dd in dirs:
            dp = os.path.join(root, dd)
            if dp != path:
                try:
                    os.rmdir(dp)
                except OSError:
                    pass
    return freed, deleted


def old_temp_size() -> int:
    total = 0
    for d in temp_dirs():
        sz, _cnt = _folder_stats(d, older_than_hours=TEMP_AGE_HOURS)
        total += sz
    return total


def clean_temp() -> str:
    freed = 0
    deleted = 0
    for d in temp_dirs():
        f, c = _clean_folder(d, older_than_hours=TEMP_AGE_HOURS)
        freed += f
        deleted += c
    log.info("clean_temp: deleted %d files, freed %s", deleted, fmt_size(freed))
    return "تم تنظيف الملفات المؤقتة (%d ملف): اتحرر %s. فاضل على C %.1f جيجا." % (
        deleted, fmt_size(freed), free_gb()
    )


def get_clean_targets() -> list[dict]:
    """Safe, well-known temporary/cache directories ONLY. Never touches projects or Windows files."""
    local = os.environ.get("LOCALAPPDATA", "")
    win = os.environ.get("SystemRoot", "C:\\Windows")
    targets = []

    candidates = [
        ("user_temp", "ملفات Temp للمستخدم (أقدم من 24 ساعة)", os.environ.get("TEMP", ""), TEMP_AGE_HOURS),
        ("win_temp", "ملفات Windows Temp (أقدم من 24 ساعة)", os.path.join(win, "Temp"), TEMP_AGE_HOURS),
        ("crash_dumps", "تقارير انهيار البرامج (CrashDumps)", os.path.join(local, "CrashDumps"), None),
        ("chrome_cache", "كاش متصفح Google Chrome",
         os.path.join(local, "Google", "Chrome", "User Data", "Default", "Cache", "Cache_Data"), None),
        ("chrome_code_cache", "كاش كود Google Chrome",
         os.path.join(local, "Google", "Chrome", "User Data", "Default", "Code Cache"), None),
        ("edge_cache", "كاش متصفح Microsoft Edge",
         os.path.join(local, "Microsoft", "Edge", "User Data", "Default", "Cache", "Cache_Data"), None),
        ("brave_cache", "كاش متصفح Brave",
         os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Cache", "Cache_Data"), None),
        ("pip_cache", "كاش مكتبات Python (pip)",
         os.path.join(local, "pip", "Cache"), None),
        ("d3d_cache", "كاش الرسوميات المؤقت (D3DSCache)",
         os.path.join(local, "D3DSCache"), 7 * 24),
        ("thumbnails", "مصغرات الصور (Explorer Thumbnails)",
         os.path.join(local, "Microsoft", "Windows", "Explorer"), None),
    ]

    for tid, label, path, age_h in candidates:
        if not path or not os.path.isdir(path):
            continue
        # Special guard: only match thumbcache_*.db files for thumbnails
        if tid == "thumbnails":
            sz, cnt = 0, 0
            try:
                for f in os.listdir(path):
                    if f.lower().startswith("thumbcache_") and f.lower().endswith(".db"):
                        fp = os.path.join(path, f)
                        try:
                            sz += os.path.getsize(fp)
                            cnt += 1
                        except OSError:
                            pass
            except OSError:
                pass
            if sz > 0:
                targets.append({"id": tid, "label": label, "path": path, "age_h": age_h, "size": sz, "count": cnt})
            continue

        sz, cnt = _folder_stats(path, older_than_hours=age_h)
        if sz > 0:
            targets.append({"id": tid, "label": label, "path": path, "age_h": age_h, "size": sz, "count": cnt})
    targets.sort(key=lambda x: x["size"], reverse=True)
    return targets


def clean_selected_targets(selected: list[dict]) -> str:
    total_freed = 0
    total_files = 0
    for t in selected:
        if t["id"] == "thumbnails":
            try:
                for f in os.listdir(t["path"]):
                    if f.lower().startswith("thumbcache_") and f.lower().endswith(".db"):
                        fp = os.path.join(t["path"], f)
                        try:
                            st = os.stat(fp)
                            os.remove(fp)
                            total_freed += st.st_size
                            total_files += 1
                        except OSError:
                            pass
            except OSError:
                pass
            continue
        freed, cnt = _clean_folder(t["path"], older_than_hours=t.get("age_h"))
        total_freed += freed
        total_files += cnt
        log.info("Cleaned [%s] (%s): %d files, %s", t["id"], t["path"], cnt, fmt_size(freed))
    return "تم التنظيف بنجاح: اتمسح %d ملف واتحرر %s. فاضل على C %.1f جيجا." % (
        total_files, fmt_size(total_freed), free_gb()
    )


# ------------------------------ processes ---------------------------
def is_protected(name: str) -> bool:
    n = name.lower()
    return n in PROTECTED or any(w in n for w in ANTIVIRUS_WORDS)


def heavy_groups(min_mb: int = MIN_PROC_MB):
    """The current user's non-protected apps, grouped by name, biggest RAM first."""
    me = getpass.getuser().lower()
    my_pid = os.getpid()
    groups = {}
    for p in psutil.process_iter(["pid", "name", "username", "memory_info"]):
        try:
            info = p.info
            name = info.get("name") or ""
            user = (info.get("username") or "").lower()
            mi = info.get("memory_info")
            if not name or mi is None or info["pid"] == my_pid:
                continue
            if me and user and not (user == me or user.endswith("\\" + me)):
                continue
            if is_protected(name):
                continue
            g = groups.setdefault(name, {"rss": 0, "pids": []})
            g["rss"] += mi.rss
            g["pids"].append(info["pid"])
        except (psutil.Error, KeyError):
            pass
    big = [(n, g) for n, g in groups.items() if g["rss"] >= min_mb * MB]
    big.sort(key=lambda x: x[1]["rss"], reverse=True)
    return big


def kill_by_name(name: str) -> str:
    if is_protected(name):
        return "ما ينفعش أقفل %s، ده برنامج نظام أو أنتي فايروس." % name
    groups = {n.lower(): g for n, g in heavy_groups(0)}
    g = groups.get(name.lower())
    if not g:
        return "%s مش شغال دلوقتي." % name
    procs, freed = [], 0
    for pid in g["pids"]:
        try:
            p = psutil.Process(pid)
            if p.name().lower() != name.lower():
                continue
            freed += p.memory_info().rss
            p.terminate()
            procs.append(p)
        except psutil.Error:
            pass
    psutil.wait_procs(procs, timeout=5)
    log.info("Closed %s (%d procs), freed %.0f MB RAM", name, len(procs), freed / MB)
    return "تم إغلاق %s وتحرر حوالي %.0f ميجا رام." % (name, freed / MB)


# --- Windows memory trimming & hung window detection ---
if IS_WINDOWS:
    _k32 = ctypes.windll.kernel32
    _psapi = ctypes.windll.psapi
    _k32.OpenProcess.restype = ctypes.c_void_p
    _k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_bool, ctypes.c_ulong]
    _k32.CloseHandle.argtypes = [ctypes.c_void_p]
    _psapi.EmptyWorkingSet.argtypes = [ctypes.c_void_p]

    _user32 = ctypes.windll.user32
    _WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    _user32.IsHungAppWindow.argtypes = [ctypes.c_void_p]
    _user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
    _user32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
else:
    _k32 = _psapi = _user32 = _WNDENUMPROC = None


def trim_memory_all() -> str:
    if not IS_WINDOWS:
        return "تحرير الرام متاح على ويندوز فقط."
    before = psutil.virtual_memory().available
    count = 0
    for _name, g in heavy_groups(100):
        for pid in g["pids"]:
            h = _k32.OpenProcess(0x0100 | 0x0400, False, pid)
            if h:
                if _psapi.EmptyWorkingSet(h):
                    count += 1
                _k32.CloseHandle(h)
    time.sleep(1.5)
    after = psutil.virtual_memory().available
    freed = max(0, after - before)
    return "حررت الرام من %d عملية. اتوفر حوالي %.0f ميجا. الرام دلوقتي %d%%." % (
        count, freed / MB, psutil.virtual_memory().percent
    )


def hung_apps() -> list[tuple[int, str]]:
    if not IS_WINDOWS:
        return []
    pids = set()

    def cb(hwnd, _lparam):
        try:
            if _user32.IsWindowVisible(hwnd) and _user32.IsHungAppWindow(hwnd):
                pid = ctypes.c_ulong()
                _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                pids.add(pid.value)
        except Exception:
            pass
        return True

    _user32.EnumWindows(_WNDENUMPROC(cb), 0)
    out = []
    for pid in pids:
        try:
            out.append((pid, psutil.Process(pid).name()))
        except psutil.Error:
            pass
    return out


# ------------------------------ Gemini (AQ. & AIza) -----------------
def _format_gemini_error(code: int | None, detail: str) -> str:
    d_low = (detail or "").lower()
    if code == 401 or "access_token_type_unsupported" in d_low or "api_key_invalid" in d_low:
        return (
            "خطأ 401 (مصادقة): المفتاح مرفوض على هذا المسار. "
            "إذا كان مفتاحك يبدأ بـ AQ. تأكد أنه مُنشأ من Google AI Studio وأن Generative Language API مفعّلة للمشروع، "
            "أو جرّب مسار Vertex Express من الإعدادات."
        )
    if code == 403:
        return "خطأ 403 (صلاحية): المشروع لا يملك صلاحية الوصول للموديل أو الفوترة/الحصة مقيّدة. (%s)" % detail[:180]
    if code == 404:
        return "خطأ 404: اسم الموديل '%s' غير موجود أو غير متاح لمفتاحك. جرّب gemini-3.5-flash-lite." % cfg["model"]
    if code == 429:
        return "خطأ 429: تم تجاوز حد الطلبات (Rate Limit / Quota). انتظر دقيقة وجرّب تاني."
    if code:
        return "Gemini رجّع خطأ %s: %s" % (code, detail[:240])
    return detail[:280]


def _call_sdk(key: str, model: str, prompt: str, system: str | None, json_mode: bool, vertexai: bool) -> str:
    if not HAS_GENAI_SDK:
        raise RuntimeError("مكتبة google-genai غير مثبّتة.")
    client = genai.Client(api_key=key, vertexai=True) if vertexai else genai.Client(api_key=key)
    conf_kwargs = {}
    if system:
        conf_kwargs["system_instruction"] = system
    if json_mode:
        conf_kwargs["response_mime_type"] = "application/json"
    config = genai_types.GenerateContentConfig(**conf_kwargs) if conf_kwargs else None
    resp = client.models.generate_content(
        model=model,
        contents=prompt,
        config=config,
    )
    text = getattr(resp, "text", None)
    if not text:
        raise RuntimeError("رد Gemini جه فاضي.")
    return text


def _call_rest(url: str, headers: dict, prompt: str, system: str | None, json_mode: bool) -> str:
    body = {"contents": [{"role": "user", "parts": [{"text": prompt}]}]}
    if system:
        body["systemInstruction"] = {"parts": [{"text": system}]}
    if json_mode:
        body["generationConfig"] = {"responseMimeType": "application/json"}
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "ignore")[:400]
        err = RuntimeError(_format_gemini_error(e.code, detail))
        err.http_code = e.code  # type: ignore[attr-defined]
        raise err
    except urllib.error.URLError as e:
        raise RuntimeError("مفيش اتصال بالإنترنت أو Gemini مش متاح: %s" % e.reason)
    try:
        return data["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError):
        raise RuntimeError("رد Gemini جه فاضي أو بشكل غير متوقع.")


def _run_strategy(strategy: str, key: str, model: str, prompt: str, system: str | None, json_mode: bool) -> str:
    q_key = urllib.parse.quote(key, safe="")
    if strategy == "sdk_studio":
        return _call_sdk(key, model, prompt, system, json_mode, vertexai=False)
    if strategy == "rest_header":
        url = "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent" % model
        return _call_rest(url, {"Content-Type": "application/json", "x-goog-api-key": key}, prompt, system, json_mode)
    if strategy == "rest_query":
        url = "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s" % (model, q_key)
        return _call_rest(url, {"Content-Type": "application/json"}, prompt, system, json_mode)
    if strategy == "sdk_vertex_express":
        return _call_sdk(key, model, prompt, system, json_mode, vertexai=True)
    if strategy == "rest_vertex_express":
        url = "https://aiplatform.googleapis.com/v1/publishers/google/models/%s:generateContent?key=%s" % (model, q_key)
        return _call_rest(url, {"Content-Type": "application/json"}, prompt, system, json_mode)
    raise RuntimeError("وضع اتصال غير معروف: %s" % strategy)


def _strategy_order(preferred: str = "auto") -> list[str]:
    base = []
    if HAS_GENAI_SDK:
        base.append("sdk_studio")
    base.extend(["rest_header", "rest_query"])
    if HAS_GENAI_SDK:
        base.append("sdk_vertex_express")
    base.append("rest_vertex_express")

    if preferred and preferred != "auto":
        return [preferred] + [s for s in base if s != preferred]

    last_ok = cfg.get("gemini_last_working_mode", "")
    if last_ok in base:
        return [last_ok] + [s for s in base if s != last_ok]
    return base


def gemini(prompt: str, system: str | None = None, json_mode: bool = False,
           override_key: str | None = None, override_model: str | None = None,
           override_mode: str | None = None) -> tuple[str, str]:
    """
    Call Gemini using AQ. or AIza API keys.
    Returns (response_text, winning_strategy).
    """
    key = sanitize_api_key(override_key if override_key is not None else get_api_key())
    if not key:
        raise RuntimeError("مفيش مفتاح Gemini. حطه من تبويب الإعدادات.")
    model = (override_model or cfg.get("model") or DEFAULTS["model"]).strip()
    mode = override_mode or cfg.get("gemini_auth_mode") or "auto"

    # If user explicitly locked a mode (not auto), only try that one
    strategies = [mode] if (mode != "auto") else _strategy_order("auto")
    errors = []
    for strat in strategies:
        try:
            text = _run_strategy(strat, key, model, prompt, system, json_mode)
            if override_key is None and cfg.get("gemini_last_working_mode") != strat:
                cfg["gemini_last_working_mode"] = strat
                save_cfg()
            return text, strat
        except Exception as e:
            msg = str(e)
            errors.append("[%s] %s" % (strat, msg))
            log.warning("Gemini strategy %s failed: %s", strat, msg)
            # Do not burn extra calls if rate-limited
            if "429" in msg:
                raise RuntimeError(msg)
    if mode == "auto" and errors:
        # Keep the complete diagnostic trail: later Vertex Express failures can
        # otherwise hide the original AI Studio / standard REST authentication error.
        summary = " | ".join(errors)
        raise RuntimeError("فشلت كل مسارات Gemini (%d): %s" % (len(errors), summary))
    raise RuntimeError(errors[-1] if errors else "فشل الاتصال بـ Gemini.")


def test_gemini_key(key: str, model: str, mode: str = "auto") -> tuple[bool, str, str]:
    """Quickly validate an AQ. or AIza key and detect the working auth path."""
    cleaned = sanitize_api_key(key)
    if not cleaned:
        return False, "", "الصق المفتاح الأول."
    try:
        text, winning = gemini(
            "Reply with exactly: OK",
            system="You are a connectivity test. Reply with OK only.",
            override_key=cleaned,
            override_model=model,
            override_mode=mode,
        )
        label = AUTH_MODE_LABELS.get(winning, winning)
        return True, winning, "نجح الاتصال!\nنوع المفتاح: %s\nالمسار الناجح: %s\nالرد: %s" % (
            detect_key_type(cleaned), label, text.strip()[:40]
        )
    except Exception as e:
        return False, "", "فشل الاختبار.\nنوع المفتاح: %s\n%s" % (detect_key_type(cleaned), e)


def snapshot() -> dict:
    vm = psutil.virtual_memory()
    du = psutil.disk_usage(DRIVE)
    return {
        "disk_c_free_gb": round(du.free / GB, 1),
        "disk_c_total_gb": round(du.total / GB, 1),
        "drives": [
            {"drive": d["mount"], "free_gb": round(d["free"] / GB, 1), "total_gb": round(d["total"] / GB, 1)}
            for d in list_fixed_drives()
        ],
        "ram_percent": vm.percent,
        "ram_total_gb": round(vm.total / GB, 1),
        "cpu_percent": psutil.cpu_percent(None),
        "old_temp_files_mb": int(old_temp_size() / MB),
        "top_user_apps": [
            {"name": n, "ram_mb": int(g["rss"] / MB), "processes": len(g["pids"])}
            for n, g in heavy_groups(100)[:12]
        ],
        "not_responding": [n for _p, n in hung_apps()],
    }


ADVISOR_SYSTEM = (
    "You are the advisor inside Mina Tech Manager, a Windows PC manager app. You receive a JSON snapshot of the PC "
    "(only app names and numbers). Reply ONLY with JSON: "
    '{"summary": "<2 short sentences in Egyptian Arabic>", '
    '"actions": [{"type": "close_app" | "trim_memory" | "clean_temp", '
    '"target": "<exact app name from top_user_apps, only for close_app>", '
    '"reason": "<one short sentence in Egyptian Arabic>"}]}. '
    "Rules: never suggest closing system processes, explorer.exe, or antivirus. "
    "Only suggest close_app for names that appear in top_user_apps or not_responding. "
    "Suggest at most 3 actions. If the PC is healthy return an empty actions list. "
    "You only recommend; the human decides."
)

CHAT_SYSTEM = (
    "You are the assistant inside Mina Tech Manager, a Windows PC manager. "
    "Answer in Egyptian Arabic, short and practical. You get a snapshot of the PC (names and numbers only). "
    "You cannot run anything yourself; suggest steps and the user presses the buttons. "
    "Never advise disabling antivirus or deleting system files."
)


def parse_json(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:]
    return json.loads(text.strip())


def ai_advice_job(auto: bool = False) -> None:
    try:
        snap = snapshot()
        raw, _strat = gemini(
            "PC snapshot:\n" + json.dumps(snap, ensure_ascii=False),
            system=ADVISOR_SYSTEM,
            json_mode=True,
        )
        data = parse_json(raw)
    except Exception as e:
        log.exception("ai advice failed")
        if not auto:
            notify("الذكاء الاصطناعي: %s" % e)
            post(lambda err=str(e): app and app.show_ai_text("خطأ: %s" % err, who="النظام"))
        return
    summary = str(data.get("summary", "")).strip()
    valid_names = {n.lower() for n, _g in heavy_groups(0)} | {n.lower() for _p, n in hung_apps()}
    added = 0
    for a in (data.get("actions") or [])[:3]:
        t = a.get("type")
        reason = str(a.get("reason", "")).strip()
        if t == "close_app":
            target = str(a.get("target", "")).strip()
            if not target or is_protected(target) or target.lower() not in valid_names:
                continue
            add_pending(
                "ai:close:" + target.lower(),
                "اقفل %s - %s" % (target, reason),
                (lambda n=target: kill_by_name(n)),
            )
            added += 1
        elif t == "trim_memory":
            add_pending("ai:trim", "حرر الرام (آمن) - " + reason, trim_memory_all)
            added += 1
        elif t == "clean_temp":
            add_pending("clean_temp", "نظّف الملفات المؤقتة القديمة - " + reason, clean_temp)
            added += 1
    notify("نصيحة الذكاء الاصطناعي: %s%s" % (
        summary or "الجهاز كويس.",
        ("\nفيه %d اقتراح في تبويب المقترحات." % added) if added else "",
    ))
    post(lambda: app and app.show_ai_text(summary or "الجهاز كويس ومفيش حاجة محتاجة تتعمل."))


# ---------------------------- monitoring ----------------------------
def _update_tray_health(ram: float, fg: float) -> None:
    global tray_state
    if ram >= cfg["ram_high"] or fg < cfg["min_free_gb"]:
        new_state = "crit"
    elif ram >= cfg["ram_high"] - 10 or fg < cfg["min_free_gb"] + 5:
        new_state = "warn"
    else:
        new_state = "ok"
    if new_state != tray_state and tray_icon is not None:
        tray_state = new_state
        try:
            tray_icon.icon = make_icon_image(new_state)
        except Exception:
            pass


def check_once():
    global last_temp_check
    purge_expired()
    now = time.time()

    # --- disk ---
    fg = free_gb()
    if fg < cfg["min_free_gb"] or now - last_temp_check > 1800:
        last_temp_check = now
        tb = old_temp_size()
        if tb >= TEMP_SUGGEST_MB * MB:
            add_pending(
                "clean_temp",
                "نظّف الملفات المؤقتة (%.1f جيجا)" % (tb / GB),
                clean_temp,
                "C فاضل %.1f جيجا وفيه %.1f جيجا ملفات مؤقتة ينفع تتمسح. اضغط موافق من المقترحات." % (
                    fg, tb / GB
                ),
            )
    if fg < cfg["min_free_gb"] and cooldown("disk_low"):
        notify("مساحة C قليلة: فاضل %.1f جيجا.\nجرب تبويب: فحص المساحة." % fg)

    # --- RAM: safe auto-fix first, then recommendations ---
    ram = psutil.virtual_memory().percent
    if ram >= cfg["ram_high"]:
        if cfg["auto_safe"] and cooldown("auto_trim", 300):
            notify("الرام عالية (%d%%). بحاول أحررها تلقائي..." % ram)
            notify(trim_memory_all())
            ram = psutil.virtual_memory().percent
        if ram >= cfg["ram_high"]:
            for name, g in heavy_groups()[:3]:
                add_pending(
                    "kill:" + name.lower(),
                    "اقفل %s (واخد %.1f جيجا رام) - احفظ شغلك الأول" % (name, g["rss"] / GB),
                    (lambda n=name: kill_by_name(n)),
                )
            if cfg["ai_auto"] and get_api_key() and cooldown("ai_auto", 900):
                threading.Thread(target=ai_advice_job, args=(True,), daemon=True).start()

    # --- Not responding apps ---
    current = {}
    for pid, name in hung_apps():
        current[pid] = name
        first = hung_since.setdefault(pid, now)
        if now - first >= HUNG_WAIT_SEC:
            if is_protected(name):
                if cooldown("hung:" + name.lower()):
                    notify("%s واقف (Not Responding). ده برنامج نظام فمش هقفله، استنى شوية." % name)
            else:
                if cfg["auto_safe"] and psutil.virtual_memory().percent >= 75 and cooldown("hung_trim", 180):
                    notify(trim_memory_all())
                add_pending(
                    "hung:" + name.lower(),
                    "%s واقف ومش بيرد من أكتر من %d ثانية. اقفله؟" % (name, HUNG_WAIT_SEC),
                    (lambda n=name: kill_by_name(n)),
                )
                if cfg["ai_auto"] and get_api_key() and cooldown("ai_hung", 900):
                    threading.Thread(target=ai_advice_job, args=(True,), daemon=True).start()
    for pid in [p for p in hung_since if p not in current]:
        del hung_since[pid]

    _update_tray_health(ram, fg)


def monitor_loop():
    time.sleep(5)
    while not stop_event.is_set():
        try:
            check_once()
        except Exception:
            log.exception("check_once failed")
        stop_event.wait(CHECK_EVERY_SEC)


# ------------------------------ scanner & reports -------------------
def desktop_dir() -> str:
    d = os.path.join(os.environ.get("USERPROFILE", os.path.expanduser("~")), "Desktop")
    return d if os.path.isdir(d) else os.path.expanduser("~")


def dir_size(path: str, cancel_event: threading.Event | None = None) -> int:
    total = 0
    stack = [path]
    while stack:
        if cancel_event and cancel_event.is_set():
            break
        p = stack.pop()
        try:
            with os.scandir(p) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            total += e.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
        except OSError:
            pass
    return total


def scan_path_top20(root_path: str, progress_cb=None, cancel_event: threading.Event | None = None):
    """
    Scan root_path and return (top20_items, hidden_bloat_items).
    Includes hidden folders like .git, AppData, .cache, CapCut, etc.
    """
    items = []
    bloat = []

    try:
        entries = list(os.scandir(root_path))
    except OSError:
        return [], []

    total_entries = max(1, len(entries))
    for idx, e in enumerate(entries, start=1):
        if cancel_event and cancel_event.is_set():
            break
        if progress_cb:
            progress_cb(idx, total_entries, e.name)
        try:
            if e.is_symlink():
                continue
            if e.is_dir(follow_symlinks=False):
                sz = dir_size(e.path, cancel_event)
                is_hidden = e.name.startswith(".") or e.name.lower() in {"appdata", "programdata"}
                items.append((e.path, sz, is_hidden, "مجلد"))
                if e.name.lower() in BLOAT_FOLDER_NAMES and sz >= 50 * MB:
                    bloat.append((e.path, sz))
            else:
                sz = e.stat(follow_symlinks=False).st_size
                items.append((e.path, sz, e.name.startswith("."), "ملف"))
        except OSError:
            pass

    # Also peek one level into user profile for hidden bloat like ~/.git, ~/.cache, AppData/Local/CapCut
    user_home = os.path.expanduser("~")
    if os.path.abspath(root_path).rstrip("\\/").lower() == os.path.abspath(DRIVE).rstrip("\\/").lower():
        extra_roots = [
            user_home,
            os.path.join(user_home, "AppData", "Local"),
        ]
    elif os.path.abspath(root_path).lower() == os.path.abspath(user_home).lower():
        extra_roots = [os.path.join(user_home, "AppData", "Local")]
    else:
        extra_roots = []

    seen_bloat = {p.lower() for p, _ in bloat}
    for er in extra_roots:
        if cancel_event and cancel_event.is_set():
            break
        if not os.path.isdir(er):
            continue
        try:
            with os.scandir(er) as it:
                for e in it:
                    if cancel_event and cancel_event.is_set():
                        break
                    if e.name.lower() in BLOAT_FOLDER_NAMES and e.path.lower() not in seen_bloat:
                        if e.is_dir(follow_symlinks=False):
                            sz = dir_size(e.path, cancel_event)
                            if sz >= 100 * MB:
                                bloat.append((e.path, sz))
                                seen_bloat.add(e.path.lower())
        except OSError:
            pass

    items.sort(key=lambda x: x[1], reverse=True)
    bloat.sort(key=lambda x: x[1], reverse=True)
    return items[:20], bloat[:15]


def export_scan_report(root_path: str, top_items: list, bloat_items: list) -> str:
    du = psutil.disk_usage(DRIVE if not os.path.exists(root_path) else root_path)
    lines = [
        "Mina Tech Manager v%s - تقرير المساحة (%s)" % (APP_VERSION, root_path),
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "",
        "الكلي: %.1f جيجا | المستخدم: %.1f جيجا | الفاضي: %.1f جيجا" % (
            du.total / GB, du.used / GB, du.free / GB
        ),
        "",
        "=== أكبر 20 عنصر ===",
    ]
    for path, size, is_hidden, kind in top_items:
        tag = "[مخفي] " if is_hidden else ""
        lines.append("%9.2f GB   %s%s (%s)" % (size / GB, tag, path, kind))

    if bloat_items:
        lines += ["", "=== مجلدات مخفية / كاش ضخمة مكتشفة ==="]
        for path, size in bloat_items:
            lines.append("%9.2f GB   %s" % (size / GB, path))

    lines += [
        "",
        "ملاحظة: شغّل البرنامج كـ Administrator عشان الأرقام تبقى أدق.",
        "ملفات النظام زي WinSxS و hiberfil.sys و pagefile.sys متتمسحش يدوي.",
    ]
    report = os.path.join(desktop_dir(), "Mina_Tech_Disk_Report.txt")
    with open(report, "w", encoding="utf-8-sig") as f:
        f.write("\n".join(lines))
    return report


def installed_programs():
    if not winreg:
        return []
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, base),
        (winreg.HKEY_LOCAL_MACHINE, base.replace("SOFTWARE\\", "SOFTWARE\\WOW6432Node\\")),
        (winreg.HKEY_CURRENT_USER, base),
    ]
    found = {}
    for hive, path in roots:
        try:
            key = winreg.OpenKey(hive, path)
        except OSError:
            continue
        with key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                try:
                    sub = winreg.EnumKey(key, i)
                    with winreg.OpenKey(key, sub) as sk:
                        name = winreg.QueryValueEx(sk, "DisplayName")[0]
                        try:
                            size = int(winreg.QueryValueEx(sk, "EstimatedSize")[0]) * 1024
                        except (OSError, ValueError):
                            size = 0
                        try:
                            date = str(winreg.QueryValueEx(sk, "InstallDate")[0])
                        except OSError:
                            date = ""
                        if name and name not in found:
                            found[name] = (size, date)
                except OSError:
                    pass
    return sorted(found.items(), key=lambda x: x[1][0], reverse=True)


def programs_report():
    try:
        lines = [
            "Mina Tech Manager v%s - البرامج المثبتة حسب الحجم" % APP_VERSION,
            datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
            "",
            "ويندوز مش بيسجل آخر مرة استخدمت فيها برنامج، فانت اللي تحدد إيه مش بتستخدمه.",
            "للحذف: الإعدادات > التطبيقات > التطبيقات المثبتة.",
            "",
        ]
        for name, (size, date) in installed_programs()[:60]:
            st = "%7.2f GB" % (size / GB) if size else "   غير معروف"
            lines.append("%s   %s   %s" % (st, date or "--------", name))
        report = os.path.join(desktop_dir(), "Mina_Tech_Programs_Report.txt")
        with open(report, "w", encoding="utf-8-sig") as f:
            f.write("\n".join(lines))
        notify("تقرير البرامج على سطح المكتب.")
        if IS_WINDOWS:
            os.startfile(report)
    except Exception:
        log.exception("programs report failed")
        notify("التقرير فشل. التفاصيل في log.txt")


# ----------------------------- autostart ----------------------------
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME = "MinaTechManager"


def autostart_enabled() -> bool:
    if not winreg:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, RUN_NAME)
            return True
    except OSError:
        return False


def set_autostart(enable: bool) -> None:
    if not winreg:
        return
    if getattr(sys, "frozen", False):
        cmd = '"%s" --tray' % sys.executable
    else:
        exe = sys.executable
        pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.exists(pyw):
            exe = pyw
        cmd = '"%s" "%s" --tray' % (exe, os.path.abspath(__file__))
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if enable:
                winreg.SetValueEx(k, RUN_NAME, 0, winreg.REG_SZ, cmd)
            elif autostart_enabled():
                winreg.DeleteValue(k, RUN_NAME)
    except OSError:
        log.exception("autostart failed")


# -------------------------------- UI --------------------------------
BG = "#111827"
CARD = "#1F2937"
TEXT = "#F9FAFB"
MUTED = "#9CA3AF"
ACCENT = "#2563EB"
GREEN = "#10B981"
AMBER = "#F59E0B"
RED = "#EF4444"

FONT = ("Segoe UI", 10)
FONT_B = ("Segoe UI", 11, "bold")
FONT_TITLE = ("Segoe UI", 14, "bold")


def _bar_style(percent: float) -> str:
    if percent >= 85:
        return "Red.Horizontal.TProgressbar"
    if percent >= 70:
        return "Amber.Horizontal.TProgressbar"
    return "Green.Horizontal.TProgressbar"


class CleanerPreviewDialog(tk.Toplevel):
    """Shows every cleanable cache category + exact size BEFORE deleting anything."""

    def __init__(self, parent, targets: list[dict]):
        super().__init__(parent)
        self.title("معاينة التنظيف الآمن — " + APP_NAME)
        self.geometry("680x460")
        self.configure(bg=BG)
        self.transient(parent)
        self.grab_set()
        self.targets = targets
        self.vars: list[tuple[tk.BooleanVar, dict]] = []

        ttk.Label(
            self,
            text="اختر الملفات المؤقتة/الكاش اللي عاوز تمسحها (مش بيقرب لمشاريعك أو ملفات النظام):",
            font=FONT_B,
            background=BG,
            foreground=TEXT,
            wraplength=640,
        ).pack(anchor="w", padx=14, pady=(12, 8))

        frame = tk.Frame(self, bg=CARD, bd=1, relief="flat")
        frame.pack(fill="both", expand=True, padx=14, pady=4)

        canvas = tk.Canvas(frame, bg=CARD, highlightthickness=0)
        sb = ttk.Scrollbar(frame, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=CARD)
        inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=sb.set)
        canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        for t in targets:
            var = tk.BooleanVar(value=True)
            var.trace_add("write", lambda *_a: self.update_total())
            self.vars.append((var, t))
            row = tk.Frame(inner, bg=CARD)
            row.pack(fill="x", padx=8, pady=5)
            cb = ttk.Checkbutton(row, text="%s" % t["label"], variable=var)
            cb.pack(side="left")
            info = tk.Label(
                row,
                text="%s  (%d ملف)" % (fmt_size(t["size"]), t["count"]),
                bg=CARD,
                fg=AMBER,
                font=FONT_B,
            )
            info.pack(side="right", padx=8)

        self.lbl_total = tk.Label(self, text="", bg=BG, fg=GREEN, font=FONT_B)
        self.lbl_total.pack(anchor="w", padx=14, pady=(8, 4))
        self.update_total()

        btn_row = tk.Frame(self, bg=BG)
        btn_row.pack(fill="x", padx=14, pady=(4, 12))
        ttk.Button(btn_row, text="تأكيد ومسح المحدد", command=self.confirm).pack(side="right", padx=4)
        ttk.Button(btn_row, text="إلغاء", command=self.destroy).pack(side="right", padx=4)

    def update_total(self):
        tot = sum(t["size"] for v, t in self.vars if v.get())
        self.lbl_total.config(text="إجمالي المساحة اللي هتتوفر تقريباً: %s" % fmt_size(tot))

    def confirm(self):
        selected = [t for v, t in self.vars if v.get()]
        self.destroy()
        if not selected:
            return
        threading.Thread(
            target=lambda: notify(clean_selected_targets(selected)),
            daemon=True,
        ).start()


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("%s v%s" % (APP_NAME, APP_VERSION))
        root.geometry("880x660")
        root.minsize(760, 560)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.hide)

        self._setup_styles()

        self.last_scan_items = []
        self.last_scan_bloat = []
        self.last_scan_root = DRIVE

        header = tk.Frame(root, bg=BG)
        header.pack(fill="x", padx=12, pady=(10, 4))
        tk.Label(
            header,
            text="%s  v%s" % (APP_NAME, APP_VERSION),
            bg=BG,
            fg=TEXT,
            font=FONT_TITLE,
        ).pack(side="left")
        sdk_badge = "SDK: جاهز" if HAS_GENAI_SDK else "REST: نشط"
        toast_badge = "Toast: winotify" if HAS_WINOTIFY else "Toast: Tray"
        tk.Label(
            header,
            text="  |  ".join([sdk_badge, toast_badge, "Key: " + detect_key_type(get_api_key())]),
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 9),
        ).pack(side="right")

        self.nb = ttk.Notebook(root)
        self.nb.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        self.build_home()
        self.build_scanner()
        self.build_pending_tab()
        self.build_programs()
        self.build_ai()
        self.build_settings()

        self.poll_queue()
        self.tick()
        if not get_api_key():
            root.after(700, self.ask_key_first_time)

    def _setup_styles(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(".", background=BG, foreground=TEXT, font=FONT)
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("TLabel", background=BG, foreground=TEXT, font=FONT)
        style.configure("Card.TLabel", background=CARD, foreground=TEXT, font=FONT)
        style.configure("TCheckbutton", background=BG, foreground=TEXT, font=FONT)
        # Explicit field colors prevent white-on-white text on Windows' clam theme.
        style.configure(
            "TEntry",
            fieldbackground="#1F2937",
            foreground="#F9FAFB",
            insertcolor="#F9FAFB",
        )
        style.map(
            "TEntry",
            fieldbackground=[("disabled", "#111827"), ("!disabled", "#1F2937")],
            foreground=[("disabled", "#9CA3AF"), ("!disabled", "#F9FAFB")],
        )
        style.configure(
            "TCombobox",
            fieldbackground="#1F2937",
            background="#374151",
            foreground="#F9FAFB",
            arrowcolor="#F9FAFB",
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", "#1F2937"), ("disabled", "#111827"), ("!disabled", "#1F2937")],
            background=[("active", "#4B5563"), ("readonly", "#374151")],
            foreground=[("readonly", "#F9FAFB"), ("disabled", "#9CA3AF"), ("!disabled", "#F9FAFB")],
        )
        style.configure("TButton", padding=(10, 6), font=FONT)
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(12, 6), font=FONT)
        style.map("TNotebook.Tab", background=[("selected", CARD)], foreground=[("selected", TEXT)])
        style.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT, rowheight=24)
        style.configure("Treeview.Heading", background="#374151", foreground=TEXT, font=FONT_B)

        for name, color in (
            ("Green.Horizontal.TProgressbar", GREEN),
            ("Amber.Horizontal.TProgressbar", AMBER),
            ("Red.Horizontal.TProgressbar", RED),
        ):
            style.configure(name, troughcolor="#374151", background=color, thickness=14)

    # ----- window control -----
    def show(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def hide(self):
        self.root.withdraw()

    # ----- queue + timer -----
    def poll_queue(self):
        try:
            while True:
                ui_q.get_nowait()()
        except queue.Empty:
            pass
        except Exception:
            log.exception("ui callback failed")
        self.root.after(200, self.poll_queue)

    def tick(self):
        try:
            if self.root.state() != "withdrawn":
                self.update_gauges()
                if self.nb.index(self.nb.select()) == 3:
                    self.refresh_programs()
        except Exception:
            log.exception("tick failed")
        self.root.after(3000, self.tick)

    # ----- home -----
    def build_home(self):
        f = ttk.Frame(self.nb, padding=14)
        self.nb.add(f, text="  الرئيسية  ")

        gauges = tk.Frame(f, bg=CARD, padx=14, pady=12)
        gauges.pack(fill="x", pady=(0, 10))

        self.lbl_c = tk.Label(gauges, text="", bg=CARD, fg=TEXT, font=FONT_B)
        self.lbl_c.pack(anchor="w")
        self.pb_c = ttk.Progressbar(gauges, maximum=100, style="Green.Horizontal.TProgressbar")
        self.pb_c.pack(fill="x", pady=(2, 8))

        self.lbl_ram = tk.Label(gauges, text="", bg=CARD, fg=TEXT, font=FONT_B)
        self.lbl_ram.pack(anchor="w")
        self.pb_ram = ttk.Progressbar(gauges, maximum=100, style="Green.Horizontal.TProgressbar")
        self.pb_ram.pack(fill="x", pady=(2, 8))

        self.lbl_cpu = tk.Label(gauges, text="", bg=CARD, fg=TEXT, font=FONT_B)
        self.lbl_cpu.pack(anchor="w")
        self.pb_cpu = ttk.Progressbar(gauges, maximum=100, style="Green.Horizontal.TProgressbar")
        self.pb_cpu.pack(fill="x", pady=(2, 6))

        self.drives_lbl = tk.Label(gauges, text="", bg=CARD, fg=MUTED, font=("Segoe UI", 9))
        self.drives_lbl.pack(anchor="w", pady=(4, 0))

        row = ttk.Frame(f)
        row.pack(anchor="w", pady=6)
        ttk.Button(row, text="حرّر الرام (آمن)",
                   command=lambda: self.bg(lambda: notify(trim_memory_all()))).pack(side="left", padx=3)
        ttk.Button(row, text="معاينة وتنظيف الكاش",
                   command=self.open_cleaner_preview).pack(side="left", padx=3)
        ttk.Button(row, text="فحص المساحة (Top 20)",
                   command=lambda: self.nb.select(1)).pack(side="left", padx=3)
        ttk.Button(row, text="نصيحة Gemini",
                   command=lambda: self.bg(lambda: ai_advice_job(False))).pack(side="left", padx=3)

        ttk.Label(f, text="سجل الأحداث:", font=FONT_B).pack(anchor="w", pady=(10, 2))
        self.log_box = scrolledtext.ScrolledText(
            f, height=13, font=("Consolas", 9), bg="#0B1120", fg="#E5E7EB",
            insertbackground=TEXT, state="disabled",
        )
        self.log_box.pack(fill="both", expand=True)
        for line in events:
            self.append_log(line)

    def update_gauges(self):
        du = psutil.disk_usage(DRIVE)
        vm = psutil.virtual_memory()
        cpu = psutil.cpu_percent(None)

        self.lbl_c.config(text="درايف C: فاضل %.1f جيجا من %.0f  (%.0f%% مستخدم)" % (
            du.free / GB, du.total / GB, du.percent))
        self.pb_c.config(value=du.percent, style=_bar_style(du.percent))

        self.lbl_ram.config(text="الرام: %d%%  (%.1f من %.1f جيجا)" % (
            vm.percent, (vm.total - vm.available) / GB, vm.total / GB))
        self.pb_ram.config(value=vm.percent, style=_bar_style(vm.percent))

        self.lbl_cpu.config(text="المعالج (CPU): %d%%" % cpu)
        self.pb_cpu.config(value=cpu, style=_bar_style(cpu))

        others = []
        for d in list_fixed_drives():
            if d["mount"].upper().startswith("C:"):
                continue
            others.append("%s فاضل %.1f GB من %.0f GB" % (d["mount"], d["free"] / GB, d["total"] / GB))
        self.drives_lbl.config(
            text=("باقي الهاردات:  " + "   |   ".join(others)) if others else "لا توجد درايفات إضافية."
        )

    def append_log(self, line: str):
        self.log_box.config(state="normal")
        self.log_box.insert("end", line + "\n")
        self.log_box.see("end")
        self.log_box.config(state="disabled")

    def bg(self, fn):
        def run():
            try:
                fn()
            except Exception:
                log.exception("bg job failed")
                notify("حصلت مشكلة. التفاصيل في log.txt")
        threading.Thread(target=run, daemon=True).start()

    def open_cleaner_preview(self):
        notify("بحسب حجم ملفات الكاش والمؤقتة للمعاينة...")

        def job():
            targets = get_clean_targets()
            if not targets:
                post(lambda: messagebox.showinfo(APP_NAME, "مفيش ملفات مؤقتة أو كاش كبيرة دلوقتي. الجهاز نضيف!"))
                return
            post(lambda: CleanerPreviewDialog(self.root, targets))

        threading.Thread(target=job, daemon=True).start()

    # ----- interactive disk scanner tab -----
    def build_scanner(self):
        f = ttk.Frame(self.nb, padding=10)
        self.nb.add(f, text="  فحص المساحة  ")

        top = ttk.Frame(f)
        top.pack(fill="x", pady=(0, 6))
        ttk.Label(top, text="اختار المسار:").pack(side="left")

        options = [d["mount"] for d in list_fixed_drives()] or [DRIVE]
        user_home = os.path.expanduser("~")
        if user_home not in options:
            options.append(user_home)

        self.scan_target_var = tk.StringVar(value=DRIVE if DRIVE in options else options[0])
        ttk.Combobox(top, textvariable=self.scan_target_var, values=options, width=32, state="readonly").pack(
            side="left", padx=6
        )
        ttk.Button(top, text="ابدأ الفحص", command=self.start_scan).pack(side="left", padx=3)
        ttk.Button(top, text="إيقاف", command=scan_cancel_event.set).pack(side="left", padx=3)
        ttk.Button(top, text="تصدير تقرير TXT", command=self.export_current_scan).pack(side="right", padx=3)

        self.scan_status_var = tk.StringVar(value="اضغط 'ابدأ الفحص' لعرض أكبر 20 مجلد/ملف (بما فيهم المخفي زي .git).")
        ttk.Label(f, textvariable=self.scan_status_var, foreground=MUTED).pack(anchor="w", pady=(0, 6))

        ttk.Label(f, text="أكبر 20 مجلد / ملف:", font=FONT_B).pack(anchor="w")
        cols = ("size", "kind", "hidden", "path")
        self.scan_tree = ttk.Treeview(f, columns=cols, show="headings", height=11, selectmode="browse")
        self.scan_tree.heading("size", text="الحجم")
        self.scan_tree.heading("kind", text="النوع")
        self.scan_tree.heading("hidden", text="مخفي؟")
        self.scan_tree.heading("path", text="المسار")
        self.scan_tree.column("size", width=110, anchor="e")
        self.scan_tree.column("kind", width=70, anchor="center")
        self.scan_tree.column("hidden", width=70, anchor="center")
        self.scan_tree.column("path", width=520)
        self.scan_tree.pack(fill="both", expand=True, pady=(2, 8))
        self.scan_tree.bind("<Double-1>", lambda _e: self.open_selected_scan_path())

        ttk.Label(f, text="مجلدات مخفية وكاش ضخمة مكتشفة (للمراجعة فقط — مش بتتمسح تلقائي):", font=FONT_B).pack(anchor="w")
        self.bloat_tree = ttk.Treeview(f, columns=("size", "path"), show="headings", height=5, selectmode="browse")
        self.bloat_tree.heading("size", text="الحجم")
        self.bloat_tree.heading("path", text="المسار")
        self.bloat_tree.column("size", width=110, anchor="e")
        self.bloat_tree.column("path", width=660)
        self.bloat_tree.pack(fill="x", pady=(2, 6))
        self.bloat_tree.bind("<Double-1>", lambda _e: self.open_selected_bloat_path())

        btn_row = ttk.Frame(f)
        btn_row.pack(anchor="w")
        ttk.Button(btn_row, text="افتح المحدد في Explorer", command=self.open_selected_scan_path).pack(side="left", padx=3)
        ttk.Button(btn_row, text="انسخ المسار", command=self.copy_selected_scan_path).pack(side="left", padx=3)

    def start_scan(self):
        global scan_running
        if scan_running:
            messagebox.showinfo(APP_NAME, "الفحص شغال بالفعل.")
            return
        root_path = self.scan_target_var.get()
        scan_cancel_event.clear()
        scan_running = True
        self.last_scan_root = root_path
        self.scan_tree.delete(*self.scan_tree.get_children())
        self.bloat_tree.delete(*self.bloat_tree.get_children())
        self.scan_status_var.set("جاري فحص %s ..." % root_path)

        def progress(idx, total, name):
            post(lambda i=idx, t=total, n=name: self.scan_status_var.set(
                "جاري الفحص (%d/%d): %s" % (i, t, n[:45])
            ))

        def job():
            global scan_running
            try:
                items, bloat = scan_path_top20(root_path, progress_cb=progress, cancel_event=scan_cancel_event)
                self.last_scan_items = items
                self.last_scan_bloat = bloat

                def render():
                    for path, size, is_hidden, kind in items:
                        self.scan_tree.insert("", "end", values=(
                            fmt_size(size), kind, "نعم" if is_hidden else "لا", path
                        ))
                    for path, size in bloat:
                        self.bloat_tree.insert("", "end", values=(fmt_size(size), path))
                    cancelled = scan_cancel_event.is_set()
                    self.scan_status_var.set(
                        ("تم إيقاف الفحص. عُرض %d عنصر." if cancelled else "خلص الفحص! عُرض أكبر %d عنصر و %d مجلد كاش/مخفي.")
                        % (len(items), len(bloat)) if not cancelled else "تم إيقاف الفحص. عُرض %d عنصر." % len(items)
                    )
                post(render)
            except Exception:
                log.exception("scan_path_top20 failed")
                post(lambda: self.scan_status_var.set("حصل خطأ أثناء الفحص. راجع log.txt."))
            finally:
                scan_running = False

        threading.Thread(target=job, daemon=True).start()

    def _open_path(self, path: str):
        if path and os.path.exists(path):
            if IS_WINDOWS:
                os.startfile(path if os.path.isdir(path) else os.path.dirname(path))

    def open_selected_scan_path(self):
        sel = self.scan_tree.selection()
        if sel:
            self._open_path(self.scan_tree.item(sel[0])["values"][3])

    def open_selected_bloat_path(self):
        sel = self.bloat_tree.selection()
        if sel:
            self._open_path(self.bloat_tree.item(sel[0])["values"][1])

    def copy_selected_scan_path(self):
        sel = self.scan_tree.selection()
        if sel:
            path = self.scan_tree.item(sel[0])["values"][3]
            self.root.clipboard_clear()
            self.root.clipboard_append(path)
            notify("اتنسخ المسار: " + path)

    def export_current_scan(self):
        if not self.last_scan_items:
            messagebox.showinfo(APP_NAME, "شغّل الفحص الأول قبل التصدير.")
            return
        try:
            report = export_scan_report(self.last_scan_root, self.last_scan_items, self.last_scan_bloat)
            notify("اتحفظ التقرير على سطح المكتب.")
            if IS_WINDOWS:
                os.startfile(report)
        except Exception:
            log.exception("export scan failed")
            notify("فشل تصدير التقرير. التفاصيل في log.txt")

    # ----- pending tab -----
    def build_pending_tab(self):
        outer = ttk.Frame(self.nb, padding=10)
        self.nb.add(outer, text="  المقترحات  ")
        ttk.Label(outer, text="مفيش حاجة بتتنفذ غير لما تدوس موافق:", font=FONT_B).pack(anchor="w")
        self.pending_frame = ttk.Frame(outer)
        self.pending_frame.pack(fill="both", expand=True, pady=8)
        self.refresh_pending()

    def refresh_pending(self):
        for w in self.pending_frame.winfo_children():
            w.destroy()
        with lock:
            items = list(pending.items())
        if not items:
            ttk.Label(self.pending_frame, text="مفيش اقتراحات دلوقتي. الجهاز تمام.").pack(anchor="w", pady=10)
            return
        for key, item in items:
            row = tk.Frame(self.pending_frame, bg=CARD, padx=10, pady=8)
            row.pack(fill="x", pady=4)
            tk.Label(row, text=item["text"], bg=CARD, fg=TEXT, wraplength=540, justify="left").pack(
                side="left", fill="x", expand=True
            )
            ttk.Button(row, text="تجاهل", command=lambda k=key: dismiss(k)).pack(side="right", padx=3)
            ttk.Button(row, text="موافق ونفّذ", command=lambda k=key: approve(k)).pack(side="right", padx=3)

    # ----- programs tab -----
    def build_programs(self):
        f = ttk.Frame(self.nb, padding=10)
        self.nb.add(f, text="  البرامج الشغالة  ")
        cols = ("name", "ram", "count")
        self.tree = ttk.Treeview(f, columns=cols, show="headings", height=16, selectmode="browse")
        self.tree.heading("name", text="البرنامج")
        self.tree.heading("ram", text="الرام (ميجا)")
        self.tree.heading("count", text="عدد العمليات")
        self.tree.column("name", width=380)
        self.tree.column("ram", width=130, anchor="e")
        self.tree.column("count", width=120, anchor="e")
        self.tree.pack(fill="both", expand=True)
        row = ttk.Frame(f)
        row.pack(anchor="w", pady=8)
        ttk.Button(row, text="اقفل البرنامج المحدد", command=self.close_selected).pack(side="left", padx=3)
        ttk.Button(row, text="تحديث القايمة", command=self.refresh_programs).pack(side="left", padx=3)
        ttk.Button(row, text="تقرير البرامج المثبتة",
                   command=lambda: self.bg(programs_report)).pack(side="left", padx=3)
        ttk.Label(f, text="بتظهر برامجك أنت بس. برامج ويندوز والأنتي فايروس مخفية ومحمية.").pack(anchor="w")

    def refresh_programs(self):
        sel = self.tree.selection()
        selected_name = self.tree.item(sel[0])["values"][0] if sel else None
        self.tree.delete(*self.tree.get_children())
        for name, g in heavy_groups(40)[:50]:
            iid = self.tree.insert("", "end", values=(name, int(g["rss"] / MB), len(g["pids"])))
            if name == selected_name:
                self.tree.selection_set(iid)

    def close_selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "اختار برنامج من القايمة الأول.")
            return
        name = self.tree.item(sel[0])["values"][0]
        if messagebox.askyesno(APP_NAME, "هقفل %s. أي شغل مش محفوظ فيه هيضيع. تكمل؟" % name):
            self.bg(lambda: notify(kill_by_name(name)))

    # ----- AI tab -----
    def build_ai(self):
        f = ttk.Frame(self.nb, padding=10)
        self.nb.add(f, text="  الذكاء الاصطناعي  ")
        ttk.Label(
            f,
            text="اسأل Gemini عن جهازك (يدعم مفاتيح AQ. الحديثة ومفاتيح AIza القديمة — بيشوف أسماء البرامج والأرقام بس):",
            font=FONT_B,
            wraplength=820,
        ).pack(anchor="w")
        self.ai_box = scrolledtext.ScrolledText(
            f, height=18, font=("Segoe UI", 10), wrap="word",
            bg="#0B1120", fg="#E5E7EB", insertbackground=TEXT, state="disabled",
        )
        self.ai_box.pack(fill="both", expand=True, pady=6)
        row = ttk.Frame(f)
        row.pack(fill="x")
        self.ai_entry = ttk.Entry(row, font=FONT)
        self.ai_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.ai_entry.bind("<Return>", lambda _e: self.ask_ai())
        ttk.Button(row, text="اسأل", command=self.ask_ai).pack(side="left")
        ttk.Button(row, text="حلّل جهازي",
                   command=lambda: self.bg(lambda: ai_advice_job(False))).pack(side="left", padx=4)

    def show_ai_text(self, text: str, who: str = "Gemini"):
        self.ai_box.config(state="normal")
        self.ai_box.insert("end", "%s: %s\n\n" % (who, text))
        self.ai_box.see("end")
        self.ai_box.config(state="disabled")

    def ask_ai(self):
        q = self.ai_entry.get().strip()
        if not q:
            return
        self.ai_entry.delete(0, "end")
        self.show_ai_text(q, who="أنا")

        def job():
            try:
                prompt = "PC snapshot:\n%s\n\nUser question: %s" % (
                    json.dumps(snapshot(), ensure_ascii=False), q
                )
                ans, _strat = gemini(prompt, system=CHAT_SYSTEM)
                post(lambda: self.show_ai_text(ans))
            except Exception as e:
                post(lambda err=str(e): self.show_ai_text("حصل خطأ: %s" % err, who="النظام"))

        threading.Thread(target=job, daemon=True).start()

    # ----- settings -----
    def build_settings(self):
        f = ttk.Frame(self.nb, padding=14)
        self.nb.add(f, text="  الإعدادات  ")

        ttk.Label(f, text="مفتاح Gemini API (يدعم AQ. و AIza):", font=FONT_B).pack(anchor="w")
        key_row = ttk.Frame(f)
        key_row.pack(fill="x", pady=(2, 2))
        self.key_var = tk.StringVar(value=get_api_key())
        self.key_entry = ttk.Entry(key_row, textvariable=self.key_var, show="*", width=56, font=FONT)
        self.key_entry.pack(side="left")
        ttk.Button(key_row, text="اختبار المفتاح", command=self.test_key_clicked).pack(side="left", padx=6)

        self.show_key_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            key_row,
            text="إظهار",
            variable=self.show_key_var,
            command=lambda: self.key_entry.config(show="" if self.show_key_var.get() else "*"),
        ).pack(side="left")

        self.key_info_lbl = ttk.Label(
            f,
            text="المفتاح بيتحفظ مشفّر محلياً على جهازك (Windows DPAPI). نوع المفتاح الحالي: %s" % detect_key_type(get_api_key()),
            foreground=MUTED,
        )
        self.key_info_lbl.pack(anchor="w", pady=(0, 10))

        m_row = ttk.Frame(f)
        m_row.pack(anchor="w", pady=(0, 10))
        ttk.Label(m_row, text="الموديل:").pack(side="left")
        self.model_var = tk.StringVar(value=cfg["model"])
        ttk.Combobox(m_row, textvariable=self.model_var, values=GEMINI_MODEL_PRESETS, width=26).pack(
            side="left", padx=8
        )

        ttk.Label(m_row, text="مسار الاتصال:").pack(side="left", padx=(14, 0))
        self.mode_var = tk.StringVar(value=cfg.get("gemini_auth_mode", "auto"))
        ttk.Combobox(
            m_row,
            textvariable=self.mode_var,
            values=list(AUTH_MODE_LABELS.keys()),
            width=22,
            state="readonly",
        ).pack(side="left", padx=8)

        self.auto_safe_var = tk.BooleanVar(value=cfg["auto_safe"])
        self.ai_auto_var = tk.BooleanVar(value=cfg["ai_auto"])
        self.winotify_var = tk.BooleanVar(value=cfg.get("use_winotify", True))
        self.start_var = tk.BooleanVar(value=autostart_enabled())

        ttk.Checkbutton(
            f, text="حرّر الرام تلقائي لما تعلى (آمن، مفيش حاجة بتتقفل)", variable=self.auto_safe_var
        ).pack(anchor="w")
        ttk.Checkbutton(
            f, text="اسأل Gemini تلقائي لما الرام تعلى أو برنامج يهنج", variable=self.ai_auto_var
        ).pack(anchor="w")
        ttk.Checkbutton(
            f, text="استخدم إشعارات ويندوز الأصلية (winotify)", variable=self.winotify_var
        ).pack(anchor="w")
        ttk.Checkbutton(
            f, text="شغّل البرنامج مع الويندوز (بيفتح في الخلفية)", variable=self.start_var
        ).pack(anchor="w", pady=(0, 10))

        r1 = ttk.Frame(f)
        r1.pack(anchor="w", pady=2)
        ttk.Label(r1, text="نبهني لو C أقل من (جيجا):").pack(side="left")
        self.min_free_var = tk.StringVar(value=str(cfg["min_free_gb"]))
        ttk.Entry(r1, textvariable=self.min_free_var, width=6).pack(side="left", padx=6)

        r2 = ttk.Frame(f)
        r2.pack(anchor="w", pady=2)
        ttk.Label(r2, text="الرام العالية بعد (%):").pack(side="left")
        self.ram_var = tk.StringVar(value=str(cfg["ram_high"]))
        ttk.Entry(r2, textvariable=self.ram_var, width=6).pack(side="left", padx=6)

        btn_row = ttk.Frame(f)
        btn_row.pack(anchor="w", pady=14)
        ttk.Button(btn_row, text="احفظ الإعدادات", command=self.save_settings).pack(side="left", padx=3)
        ttk.Button(btn_row, text="افتح فولدر البيانات والـ log",
                   command=lambda: IS_WINDOWS and os.startfile(DATA_DIR)).pack(side="left", padx=3)

    def test_key_clicked(self):
        k = sanitize_api_key(self.key_var.get())
        m = self.model_var.get().strip() or DEFAULTS["model"]
        mode = self.mode_var.get() or "auto"
        self.key_info_lbl.config(text="جاري اختبار المفتاح...", foreground=AMBER)

        def job():
            ok, winning, msg = test_gemini_key(k, m, mode)

            def done():
                self.key_info_lbl.config(
                    text="نوع المفتاح: %s" % detect_key_type(k),
                    foreground=GREEN if ok else RED,
                )
                if ok:
                    if winning:
                        cfg["gemini_last_working_mode"] = winning
                    messagebox.showinfo(APP_NAME, msg)
                else:
                    messagebox.showerror(APP_NAME, msg)

            post(done)

        threading.Thread(target=job, daemon=True).start()

    def save_settings(self):
        try:
            cfg["min_free_gb"] = max(1, int(self.min_free_var.get()))
            cfg["ram_high"] = min(99, max(50, int(self.ram_var.get())))
        except ValueError:
            messagebox.showerror(APP_NAME, "الأرقام لازم تكون أرقام صحيحة.")
            return
        set_api_key(self.key_var.get())
        cfg["model"] = self.model_var.get().strip() or DEFAULTS["model"]
        cfg["gemini_auth_mode"] = self.mode_var.get() or "auto"
        cfg["auto_safe"] = bool(self.auto_safe_var.get())
        cfg["ai_auto"] = bool(self.ai_auto_var.get())
        cfg["use_winotify"] = bool(self.winotify_var.get())
        save_cfg()
        set_autostart(bool(self.start_var.get()))
        self.key_info_lbl.config(
            text="تم الحفظ (مشفّر DPAPI). نوع المفتاح: %s" % detect_key_type(get_api_key()),
            foreground=GREEN,
        )
        messagebox.showinfo(APP_NAME, "تم الحفظ بنجاح.")

    def ask_key_first_time(self):
        self.show()
        key = simpledialog.askstring(
            APP_NAME,
            "أهلاً يا مينا.\nالصق مفتاح Gemini API هنا (يدعم المفاتيح التي تبدأ بـ AQ. أو AIza).\n"
            "(هيتحفظ مشفّر على جهازك بس. تقدر تدوس Cancel وتحطه بعدين من الإعدادات)",
            show="*",
            parent=self.root,
        )
        if key and sanitize_api_key(key):
            set_api_key(key)
            save_cfg()
            self.key_var.set(get_api_key())
            self.key_info_lbl.config(
                text="اتحفظ مشفّر DPAPI. نوع المفتاح: %s" % detect_key_type(get_api_key()),
                foreground=GREEN,
            )
            notify("اتحفظ المفتاح مشفّراً. الذكاء الاصطناعي جاهز.")


# ------------------------------- tray -------------------------------
def make_icon_image(state: str = "ok") -> Image.Image:
    color_map = {"ok": (24, 90, 190), "warn": (217, 119, 6), "crit": (220, 38, 38)}
    img = Image.new("RGB", (64, 64), color_map.get(state, (24, 90, 190)))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((4, 4, 60, 60), radius=12, outline=(255, 255, 255), width=3)
    d.text((22, 20), "M", fill=(255, 255, 255))
    return img


def start_tray(root: tk.Tk):
    global tray_icon

    def on_open(_i, _m):
        post(lambda: app.show())

    def on_trim(_i, _m):
        threading.Thread(target=lambda: notify(trim_memory_all()), daemon=True).start()

    def on_quit(_i, _m):
        stop_event.set()
        try:
            tray_icon.stop()
        except Exception:
            pass
        post(root.destroy)

    menu = pystray.Menu(
        pystray.MenuItem("فتح النافذة", on_open, default=True),
        pystray.MenuItem("حرّر الرام (آمن)", on_trim),
        pystray.MenuItem("خروج", on_quit),
    )
    tray_icon = pystray.Icon("MinaTechManager", make_icon_image("ok"), APP_NAME, menu)
    tray_icon.run_detached()


def main():
    global app
    if IS_WINDOWS:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
        mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "MinaTechManagerMutex")
        if ctypes.windll.kernel32.GetLastError() == 183:  # already running
            return
        _keep = mutex

    root = tk.Tk()
    app = App(root)
    start_tray(root)
    psutil.cpu_percent(None)
    threading.Thread(target=monitor_loop, daemon=True).start()
    if "--tray" in sys.argv:
        root.withdraw()
    notify("شغال v%s. هراقب الجهاز وأسألك قبل أي مسح أو إغلاق." % APP_VERSION)
    root.mainloop()


if __name__ == "__main__":
    main()
