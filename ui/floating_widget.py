import base64
import ctypes
import math
import queue
import struct
import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk
import zlib

from core import audit_log, platform_utils, storage
from core.platform_utils import IS_MACOS, IS_WINDOWS, UI_FONT
from ui.tray_icon import WindowsTrayIcon

if IS_WINDOWS:
    from ctypes import wintypes

_TRANSPARENT_KEY = "#010203"
_PILL_HEIGHT = 34
_PILL_PNG_CACHE = {}
_SHELL_IGNORE_CLASSES = {
    "Shell_TrayWnd",
    "Shell_SecondaryTrayWnd",
    "Progman",
    "WorkerW",
    "TaskListThumbnailWnd",
    "NotifyIconOverflowWindow",
    "TopLevelWindowForOverflowXamlIsland",
    "Xaml_WindowedPopupClass",
    "XamlExplorerHostIslandWindow",
    "Windows.UI.Core.CoreWindow",
    "Windows.UI.Composition.DesktopWindowContentBridge",
    "Shell_InputSwitchTopLevelWindow",
    "ForegroundStaging",
    "MultitaskingViewFrame",
    "ApplicationManager_DesktopShellWindow",
    "ImmersiveLauncher",
}
_SHELL_IGNORE_EXES = {
    "explorer.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "textinputhost.exe",
    "shellhost.exe",
    "lockapp.exe",
}

_THEMES = {
    "idle": {
        "bg": (236, 253, 245),       # #ecfdf5 soft emerald tint
        "border": (16, 185, 129),    # #10b981 emerald
        "dot": (16, 185, 129),       # #10b981
        "fg": "#065f46",
    },
    "idle_pulse": {
        "bg": (209, 250, 229),       # #d1fae5 vivid mint pulse
        "border": (5, 150, 105),     # #059669
        "dot": (5, 150, 105),        # #059669
        "fg": "#064e3b",
    },
    "busy": {
        "bg": (255, 247, 237),       # #fff7ed soft warm peach
        "border": (251, 146, 60),    # #fb923c
        "dot": (234, 88, 12),        # #ea580c
        "fg": "#9a3412",
    },
    "error": {
        "bg": (254, 242, 242),       # #fef2f2 soft rose
        "border": (239, 68, 68),     # #ef4444
        "dot": (220, 38, 38),        # #dc2626
        "fg": "#991b1b",
    },
    "unknown": {
        "bg": (248, 250, 252),       # #f8fafc clean light slate
        "border": (148, 163, 184),   # #94a3b8
        "dot": (100, 116, 139),      # #64748b
        "fg": "#334155",
    },
}


def _encode_png_rgba(width, height, pixels):
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        start = y * stride
        raw.extend(pixels[start : start + stride])

    def chunk(tag, data):
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def _rounded_rect_sdf(px, py, x0, y0, x1, y1, radius):
    cx = max(x0 + radius, min(px, x1 - radius))
    cy = max(y0 + radius, min(py, y1 - radius))
    dx = px - cx
    dy = py - cy
    outside = math.hypot(dx, dy) - radius
    if outside > 0:
        return outside
    return max(x0 - px, px - x1, y0 - py, py - y1, outside)


def _pill_png_b64(width, height, theme_key, key_outside=False):
    cache_key = (width, height, theme_key, bool(key_outside))
    cached = _PILL_PNG_CACHE.get(cache_key)
    if cached is not None:
        return cached

    spec = _THEMES.get(theme_key, _THEMES["unknown"])
    bg_r, bg_g, bg_b = spec["bg"]
    bd_r, bd_g, bd_b = spec["border"]
    dt_r, dt_g, dt_b = spec["dot"]

    radius = (height - 2) / 2.0
    border_w = 1.4
    dot_cx, dot_cy, dot_r = 16.0, height / 2.0, 4.6
    samples = 4
    inv_s2 = 1.0 / (samples * samples)
    buf = bytearray(width * height * 4)

    for y in range(height):
        for x in range(width):
            out_hits = 0
            in_fill = 0
            in_dot = 0
            for sy in range(samples):
                py = y + (sy + 0.5) / samples
                for sx in range(samples):
                    px = x + (sx + 0.5) / samples
                    d = _rounded_rect_sdf(px, py, 0.5, 0.5, width - 0.5, height - 0.5, radius)
                    if d <= 0.0:
                        out_hits += 1
                        if d <= -border_w:
                            in_fill += 1
                            if math.hypot(px - dot_cx, py - dot_cy) <= dot_r:
                                in_dot += 1
            idx = (y * width + x) * 4
            if out_hits == 0:
                if key_outside:
                    buf[idx : idx + 4] = bytes((1, 2, 3, 255))
                continue

            # For Windows -transparentcolor, avoid blending exterior edge against key color (zero dark halo).
            if key_outside:
                if out_hits < (samples * samples) // 2:
                    buf[idx : idx + 4] = bytes((1, 2, 3, 255))
                    continue
                fill_frac = in_fill / float(out_hits)
                dot_frac = in_dot / float(out_hits)
                r = bd_r * (1.0 - fill_frac) + bg_r * fill_frac
                g = bd_g * (1.0 - fill_frac) + bg_g * fill_frac
                b = bd_b * (1.0 - fill_frac) + bg_b * fill_frac
                if dot_frac > 0.0:
                    r = r * (1.0 - dot_frac) + dt_r * dot_frac
                    g = g * (1.0 - dot_frac) + dt_g * dot_frac
                    b = b * (1.0 - dot_frac) + dt_b * dot_frac
                buf[idx : idx + 4] = bytes((int(round(r)), int(round(g)), int(round(b)), 255))
            else:
                alpha = out_hits * inv_s2
                fill_frac = in_fill / float(out_hits)
                dot_frac = in_dot / float(out_hits)
                r = bd_r * (1.0 - fill_frac) + bg_r * fill_frac
                g = bd_g * (1.0 - fill_frac) + bg_g * fill_frac
                b = bd_b * (1.0 - fill_frac) + bg_b * fill_frac
                if dot_frac > 0.0:
                    r = r * (1.0 - dot_frac) + dt_r * dot_frac
                    g = g * (1.0 - dot_frac) + dt_g * dot_frac
                    b = b * (1.0 - dot_frac) + dt_b * dot_frac
                buf[idx : idx + 4] = bytes((int(round(r)), int(round(g)), int(round(b)), int(round(alpha * 255))))

    encoded = base64.b64encode(_encode_png_rgba(width, height, buf)).decode("ascii")
    _PILL_PNG_CACHE[cache_key] = encoded
    return encoded


def compute_taskbar_dock_rect(tray_rect, notify_rect, rebar_rect, screen_w, screen_h, width, height):
    """Compute (x, y, tray_top, tray_bottom) right beside TrayNotifyWnd, or None if unusable/hidden."""
    if not tray_rect or len(tray_rect) != 4:
        return None
    tl, tt, tr, tb = [int(v) for v in tray_rect]
    tray_w = tr - tl
    tray_h = tb - tt
    if tray_w < width + 40 or tray_h < 24 or tray_h > 120:
        return None
    # Detect auto-hidden bottom or top taskbar slid off-screen.
    if tt >= screen_h - 4 or tb <= 4:
        return None
    y = tt + max(0, (tray_h - height) // 2)
    nl = nr = 0
    if notify_rect and len(notify_rect) == 4:
        nl, _nt, nr, _nb = [int(v) for v in notify_rect]
    if nl > tl and nr <= tr + 16:
        x = nl - width - 10
    else:
        x = tr - width - 200
    if rebar_rect and len(rebar_rect) == 4:
        rl, _rt, rr, _rb = [int(v) for v in rebar_rect]
        if rr > rl and (nl <= tl or rr < nl) and x < rr + 8:
            x = min((nl - width - 4) if nl > tl else (tr - width - 8), rr + 8)
    x = max(tl + 8, min(x, tr - width - 8))
    return (int(x), int(y), int(tt), int(tb))


def _win_process_exe_name(hwnd):
    if not IS_WINDOWS or not hwnd:
        return ""
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return ""
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        hproc = kernel32.OpenProcess(0x1000, False, pid.value)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not hproc:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(260)
            size = wintypes.DWORD(260)
            if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
                return buf.value.rsplit("\\", 1)[-1].lower()
        finally:
            kernel32.CloseHandle(hproc)
    except Exception:
        pass
    return ""


def _win_is_cloaked(hwnd):
    if not IS_WINDOWS or not hwnd:
        return False
    try:
        dwmapi = ctypes.windll.dwmapi
        cloaked = wintypes.DWORD(0)
        # DWMWA_CLOAKED = 14
        if dwmapi.DwmGetWindowAttribute(hwnd, 14, ctypes.byref(cloaked), ctypes.sizeof(cloaked)) == 0:
            return bool(cloaked.value)
    except Exception:
        pass
    return False


def _win_visible_window_rect(hwnd):
    if not IS_WINDOWS or not hwnd:
        return None
    try:
        dwmapi = ctypes.windll.dwmapi
        rc = wintypes.RECT()
        # DWMWA_EXTENDED_FRAME_BOUNDS = 9 returns true visible bounds without invisible Win11 shadow frame.
        if dwmapi.DwmGetWindowAttribute(hwnd, 9, ctypes.byref(rc), ctypes.sizeof(rc)) == 0:
            return (rc.left, rc.top, rc.right, rc.bottom)
    except Exception:
        pass
    try:
        user32 = ctypes.windll.user32
        rc = wintypes.RECT()
        if user32.GetWindowRect(hwnd, ctypes.byref(rc)):
            return (rc.left, rc.top, rc.right, rc.bottom)
    except Exception:
        pass
    return None


def _query_win_taskbar_slot(screen_w, screen_h, width, height, own_hwnds=()):
    """Query live Win32 Shell_TrayWnd / TrayNotifyWnd geometry and fullscreen foreground state."""
    if not IS_WINDOWS:
        return None, False
    try:
        user32 = ctypes.windll.user32
        tray = user32.FindWindowW("Shell_TrayWnd", None)
        if not tray or not user32.IsWindowVisible(tray):
            return None, False
        rc_tray = wintypes.RECT()
        if not user32.GetWindowRect(tray, ctypes.byref(rc_tray)):
            return None, False
        tray_rect = (rc_tray.left, rc_tray.top, rc_tray.right, rc_tray.bottom)

        notify_rect = None
        notify = user32.FindWindowExW(tray, None, "TrayNotifyWnd", None)
        if notify:
            rc_notify = wintypes.RECT()
            if user32.GetWindowRect(notify, ctypes.byref(rc_notify)):
                notify_rect = (rc_notify.left, rc_notify.top, rc_notify.right, rc_notify.bottom)

        rebar_rect = None
        rebar = user32.FindWindowExW(tray, None, "ReBarWindow32", None)
        if rebar:
            rc_rebar = wintypes.RECT()
            if user32.GetWindowRect(rebar, ctypes.byref(rc_rebar)):
                rebar_rect = (rc_rebar.left, rc_rebar.top, rc_rebar.right, rc_rebar.bottom)

        # Check whether a true (non-maximized) visible non-shell foreground window covers the entire screen
        # including the taskbar area (e.g. F11 / video / presentation fullscreen).
        fullscreen = False
        fg = user32.GetForegroundWindow()
        if (
            fg
            and fg != tray
            and fg not in own_hwnds
            and user32.IsWindowVisible(fg)
            and not user32.IsZoomed(fg)
            and not _win_is_cloaked(fg)
        ):
            buf = ctypes.create_unicode_buffer(128)
            user32.GetClassNameW(fg, buf, 128)
            if buf.value not in _SHELL_IGNORE_CLASSES and _win_process_exe_name(fg) not in _SHELL_IGNORE_EXES:
                fg_rect = _win_visible_window_rect(fg)
                if fg_rect is not None:
                    fl, ft, fr, fb = fg_rect
                    if (
                        fl <= 2
                        and ft <= 2
                        and fr >= screen_w - 2
                        and fb >= screen_h - 2
                    ):
                        fullscreen = True

        slot = compute_taskbar_dock_rect(tray_rect, notify_rect, rebar_rect, screen_w, screen_h, width, height)
        return slot, fullscreen
    except Exception:
        return None, False


def _win_detach_owner_and_toolwindow(widget):
    """Detach floating capsule from main window owner so hiding main window to tray never drops the capsule."""
    if not IS_WINDOWS or widget is None:
        return
    try:
        user32 = ctypes.windll.user32
        wid = widget.winfo_id()
        user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
        user32.GetAncestor.restype = wintypes.HWND
        hwnd = user32.GetAncestor(wid, 2) or wid
        set_ptr = getattr(user32, "SetWindowLongPtrW", user32.SetWindowLongW)
        get_ptr = getattr(user32, "GetWindowLongPtrW", user32.GetWindowLongW)
        set_ptr.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_ssize_t]
        set_ptr.restype = ctypes.c_ssize_t
        get_ptr.argtypes = [wintypes.HWND, ctypes.c_int]
        get_ptr.restype = ctypes.c_ssize_t
        # GWLP_HWNDPARENT = -8 -> 0 detaches from root owner; GWL_EXSTYLE = -20 -> WS_EX_TOOLWINDOW (0x80)
        set_ptr(hwnd, -8, 0)
        ex_style = get_ptr(hwnd, -20)
        set_ptr(hwnd, -20, (ex_style | 0x00000080) & ~0x00040000)
    except Exception:
        pass


def _win_capsule_hwnd(user32, widget):
    user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetAncestor.restype = wintypes.HWND
    wid = widget.winfo_id()
    return user32.GetAncestor(wid, 2) or wid  # GA_ROOT


def _win_position_capsule(user32, hwnd, x=0, y=0, w=0, h=0, *, move=False, show=False):
    user32.SetWindowPos.argtypes = [
        wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.UINT
    ]
    user32.SetWindowPos.restype = wintypes.BOOL
    flags = 0x0010 | 0x0200  # SWP_NOACTIVATE | SWP_NOOWNERZORDER
    if not move:
        flags |= 0x0001 | 0x0002  # SWP_NOSIZE | SWP_NOMOVE
    if show:
        flags |= 0x0040  # SWP_SHOWWINDOW
    user32.SetWindowPos(hwnd, ctypes.c_void_p(-1), int(x), int(y), int(w), int(h), flags)


def _win_topmost_noactivate(widget, x, y, w, h, move=True, show=False):
    if not IS_WINDOWS or widget is None:
        return
    try:
        user32 = ctypes.windll.user32
        hwnd = _win_capsule_hwnd(user32, widget)
        _win_position_capsule(user32, hwnd, x, y, w, h, move=move, show=show)
    except Exception:
        pass


def _win_restore_dock_order(user32, hwnd):
    """Only raise a visible capsule when the taskbar covers its center."""
    rect = wintypes.RECT()
    if not user32.IsWindowVisible(hwnd) or not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
        return
    center = wintypes.POINT((rect.left + rect.right) // 2, (rect.top + rect.bottom) // 2)
    hit = user32.WindowFromPoint(center)
    if not hit:
        return
    cover = user32.GetAncestor(hit, 2)
    if cover and cover != hwnd and cover == user32.FindWindowW("Shell_TrayWnd", None):
        _win_position_capsule(user32, hwnd)


if IS_WINDOWS:
    _dock_rechecks = {}

    # Keep the callback alive even if a cancelled WM_TIMER was already queued.
    @ctypes.WINFUNCTYPE(None, wintypes.HWND, wintypes.UINT, ctypes.c_size_t, wintypes.DWORD)
    def _win_recheck_dock(_window, _message, timer_id, _time):
        pending = _dock_rechecks.pop(timer_id, None)
        if pending is not None:
            user32, hwnd = pending
            user32.KillTimer(None, timer_id)
            _win_restore_dock_order(user32, hwnd)


def _win_watch_taskbar(widget):
    """Watch for the taskbar rising above the docked capsule on the Tk thread."""
    if not IS_WINDOWS:
        return None
    try:
        user32 = ctypes.WinDLL("user32")
        hwnd = _win_capsule_hwnd(user32, widget)
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        user32.WindowFromPoint.argtypes = [wintypes.POINT]
        user32.WindowFromPoint.restype = wintypes.HWND
        user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        user32.FindWindowW.restype = wintypes.HWND
        user32.GetDesktopWindow.restype = wintypes.HWND
        desktop = user32.GetDesktopWindow()
        user32.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, type(_win_recheck_dock)]
        user32.SetTimer.restype = ctypes.c_size_t
        user32.KillTimer.argtypes = [wintypes.HWND, ctypes.c_size_t]
        user32.UnhookWinEvent.argtypes = [wintypes.HANDLE]
        event_proc = ctypes.WINFUNCTYPE(
            None, wintypes.HANDLE, wintypes.DWORD, wintypes.HWND, wintypes.LONG,
            wintypes.LONG, wintypes.DWORD, wintypes.DWORD,
        )

        foreground = 0x0003  # EVENT_SYSTEM_FOREGROUND
        reorder = 0x8004  # EVENT_OBJECT_REORDER

        @event_proc
        def on_event(_hook, event, window, _obj, _child, _thread, _time):
            # No Tk calls, geometry changes or fullscreen samples from a native callback.
            if event == reorder:
                # Explorer often raises the tray just after activation. Catch the
                # actual Z-order change before the fallback timer, ignoring list
                # and child-control reorders elsewhere on the desktop.
                if window == desktop and any(target == hwnd for _, target in _dock_rechecks.values()):
                    _win_restore_dock_order(user32, hwnd)
                return
            _win_restore_dock_order(user32, hwnd)
            # Keep the one-shot fallback for shells that don't report reordering.
            if window and window == user32.FindWindowW("Shell_TrayWnd", None):
                timer = user32.SetTimer(None, 0, 10, _win_recheck_dock)
                if timer:
                    _dock_rechecks[timer] = (user32, hwnd)

        user32.SetWinEventHook.argtypes = [
            wintypes.DWORD, wintypes.DWORD, wintypes.HMODULE, event_proc,
            wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ]
        user32.SetWinEventHook.restype = wintypes.HANDLE
        flags = 0x0002  # WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS
        handle = user32.SetWinEventHook(foreground, foreground, None, on_event, 0, 0, flags)
        if handle:
            try:
                order_hook = user32.SetWinEventHook(reorder, reorder, None, on_event, 0, 0, flags)
            except OSError:
                order_hook = None  # Keep the foreground callback and timer alive.

            def stop(callback=on_event):  # Hold a strong reference until both hooks are removed.
                if order_hook:
                    user32.UnhookWinEvent(order_hook)
                user32.UnhookWinEvent(handle)
                for timer, (_, target) in list(_dock_rechecks.items()):
                    if target == hwnd:
                        user32.KillTimer(None, timer)
                        _dock_rechecks.pop(timer, None)
            return stop
    except (AttributeError, OSError, tk.TclError):
        pass
    return None  # The regular dock timer also repairs the Z order.


def compute_context_menu_anchor(event_x, event_y, win_rect, taskbar_slot, screen_w, screen_h, is_docked):
    """Return (x, y, bottom_align) placing the context menu cleanly outside the taskbar and capsule."""
    wx, wy, ww, wh = [int(v) for v in win_rect]
    x = int(event_x) if event_x is not None else wx
    if is_docked and taskbar_slot and len(taskbar_slot) == 4:
        sx, _sy, tray_top, tray_bottom = [int(v) for v in taskbar_slot]
        x = max(8, min(sx, max(8, int(screen_w) - 8)))
        if tray_top >= int(screen_h) // 2:
            # Bottom taskbar: bottom edge of popup menu sits 4px above taskbar top edge.
            return (x, max(8, tray_top - 4), True)
        # Top taskbar: top edge of popup menu sits 4px below taskbar bottom edge.
        return (x, min(int(screen_h) - 8, tray_bottom + 4), False)
    # Free-floating mode: anchor outside the capsule so the menu never covers the capsule.
    x = max(8, min(x, max(8, int(screen_w) - 8)))
    if wy + wh // 2 >= int(screen_h) // 2:
        return (x, max(8, wy - 4), True)
    return (x, min(int(screen_h) - 8, wy + wh + 4), False)


def _win_show_popup_menu(widget, menu_items, x, y, bottom_align=True):
    """Show a native Win32 popup menu anchored cleanly with TPM_BOTTOMALIGN / TPM_TOPALIGN.

    Returns (handled: bool, selected_cmd_id: int | None).
    """
    if not IS_WINDOWS or widget is None:
        return False, None
    try:
        user32 = ctypes.WinDLL("user32")
        hwnd = _win_capsule_hwnd(user32, widget)
        if not hwnd:
            return False, None

        user32.CreatePopupMenu.argtypes = []
        user32.CreatePopupMenu.restype = wintypes.HMENU
        user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
        user32.AppendMenuW.restype = wintypes.BOOL
        user32.DestroyMenu.argtypes = [wintypes.HMENU]
        user32.DestroyMenu.restype = wintypes.BOOL
        user32.SetForegroundWindow.argtypes = [wintypes.HWND]
        user32.SetForegroundWindow.restype = wintypes.BOOL
        user32.TrackPopupMenu.argtypes = [
            wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, wintypes.HWND, ctypes.c_void_p,
        ]
        user32.TrackPopupMenu.restype = wintypes.BOOL
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t]
        user32.PostMessageW.restype = wintypes.BOOL

        hmenu = user32.CreatePopupMenu()
        if not hmenu:
            return False, None
        try:
            MF_STRING = 0x00000000
            MF_GRAYED = 0x00000001
            MF_CHECKED = 0x00000008
            MF_SEPARATOR = 0x00000800
            for item in menu_items:
                if item is None:
                    user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
                    continue
                flags = MF_STRING
                if item.get("disabled"):
                    flags |= MF_GRAYED
                if item.get("checked"):
                    flags |= MF_CHECKED
                user32.AppendMenuW(hmenu, flags, int(item["id"]), str(item["label"]))

            # TPM_LEFTALIGN (0x0000) | TPM_RIGHTBUTTON (0x0002) | TPM_NONOTIFY (0x0080) | TPM_RETURNCMD (0x0100)
            tpm_flags = 0x0002 | 0x0080 | 0x0100 | (0x0020 if bottom_align else 0x0000)
            user32.SetForegroundWindow(hwnd)
            chosen = int(user32.TrackPopupMenu(hmenu, tpm_flags, int(x), int(y), 0, hwnd, None))
            user32.PostMessageW(hwnd, 0x0000, 0, 0)  # WM_NULL per Microsoft Q135788
            return True, (chosen if chosen > 0 else None)
        finally:
            user32.DestroyMenu(hmenu)
    except Exception:
        return False, None


class FloatingWidgetMixin:
    def _init_floating_state(self):
        self._floating_win = None
        self._floating_canvas = None
        self._floating_popup = None
        self._floating_menu = None
        self._floating_bg_img = None
        self._floating_width = 128
        self._floating_hover_after_id = None
        self._floating_leave_after_id = None
        self._floating_pulse_after_id = None
        self._floating_dock_after_id = None
        self._floating_dock_hook = None
        self._floating_pulse_remaining = 0
        self._floating_pulse_phase = False
        self._floating_prev_idle = None
        self._floating_drag = None
        self._floating_last_snapshot = None
        self._floating_taskbar_slot = None
        self._floating_hidden_by_fullscreen = False
        self._floating_fullscreen_hits = 0
        self._floating_last_geom = None
        self._tray_queue = queue.Queue()
        self._tray_icon = None
        self._closing = False
        if audit_log._is_test_process():
            self._ui_prefs = storage.default_ui_prefs()
        else:
            self._ui_prefs = storage.load_ui_prefs()

    def _init_tray_icon(self):
        if not IS_WINDOWS or audit_log._is_test_process():
            return False
        if self._tray_icon is not None:
            return self._tray_active()
        tray = WindowsTrayIcon(self._tray_queue)
        if tray.start():
            self._tray_icon = tray
            self._sync_tray_icon()
            return True
        return False

    def _tray_active(self):
        tray = getattr(self, "_tray_icon", None)
        return bool(tray is not None and tray.active)

    def _stop_tray_icon(self):
        tray = getattr(self, "_tray_icon", None)
        self._tray_icon = None
        if tray is not None:
            try:
                tray.stop()
            except Exception:
                pass

    def _drain_tray_actions(self):
        q = getattr(self, "_tray_queue", None)
        if q is None:
            return False
        while True:
            try:
                action = q.get_nowait()
            except queue.Empty:
                return False
            if action == "show":
                self._show_main_window()
            elif action == "copy_idle_ips":
                self.copy_idle_ips()
            elif action == "toggle_floating":
                self.toggle_floating_widget()
            elif action == "toggle_close_to_tray":
                self._toggle_close_to_tray()
            elif action == "exit":
                if self.on_close():
                    return True

    def _sync_tray_icon(self, snap=None):
        if not self._tray_active():
            return
        if snap is None:
            snap = self._floating_last_snapshot or self._collect_floating_snapshot()
        idle_n = len(snap["idle"])
        abn_n = len(snap["abnormal"])
        total = snap["total"]
        if total == 0:
            status_key = "unknown"
            tip = "Ascend 机器监控 · 暂无监控机器"
        elif idle_n > 0:
            status_key = "idle"
            tip = f"Ascend 机器监控 · {snap['scope_label']} · 空闲 {idle_n}/{total} 台"
        elif snap["busy_count"] > 0:
            status_key = "busy"
            tip = f"Ascend 机器监控 · {snap['scope_label']} · 全忙 {snap['busy_count']}/{total} 台"
        elif abn_n > 0:
            status_key = "error"
            tip = f"Ascend 机器监控 · {snap['scope_label']} · 异常 {abn_n}/{total} 台"
        else:
            status_key = "unknown"
            tip = f"Ascend 机器监控 · {snap['scope_label']} · 待检测 {total} 台"
        if abn_n > 0 and status_key != "error":
            tip += f" · 异常 {abn_n}"
        self._tray_icon.update(
            tooltip=tip,
            status_key=status_key,
            idle_count=idle_n,
            floating_open=self.is_floating_open(),
            close_to_tray=bool(self._ui_prefs.get("close_to_tray", True)),
        )

    def _toggle_close_to_tray(self):
        self._ui_prefs["close_to_tray"] = not bool(self._ui_prefs.get("close_to_tray", True))
        self._persist_ui_prefs()
        self._sync_tray_icon()

    def on_window_close_request(self):
        if self._tray_active() and self._ui_prefs.get("close_to_tray", True):
            self._hide_main_to_tray()
            return
        self.on_close()

    def _hide_main_to_tray(self):
        if not self._tray_active() and not self.is_floating_open():
            self.open_floating_widget(persist=True)
        try:
            self.root.withdraw()
        except tk.TclError:
            pass
        if self._is_taskbar_dock_mode() and self.is_floating_open():
            self.root.after(40, lambda: self._apply_taskbar_dock_position(show=True))

    def _is_taskbar_dock_mode(self):
        return IS_WINDOWS and self._ui_prefs.get("floating_dock") == "taskbar"

    def _floating_idle_alpha(self):
        return 0.98 if self._is_taskbar_dock_mode() else 0.86

    def _own_window_hwnds(self):
        if not IS_WINDOWS:
            return ()
        hwnds = []
        user32 = ctypes.windll.user32
        for widget in (self.root, self._floating_win, self._floating_popup):
            if widget is None:
                continue
            try:
                if widget.winfo_exists():
                    wid = widget.winfo_id()
                    hwnds.append(wid)
                    anc = user32.GetAncestor(wid, 2)
                    if anc:
                        hwnds.append(anc)
            except Exception:
                pass
        return tuple(hwnds)

    def _persist_ui_prefs(self):
        if audit_log._is_test_process():
            return
        try:
            storage.save_ui_prefs(self._ui_prefs)
        except Exception:
            pass

    def _sync_floating_toggle_button(self):
        btn = getattr(self, "floating_btn", None)
        if btn is None:
            return
        try:
            if btn.winfo_exists():
                active = self.is_floating_open()
                btn.configure(text="悬浮窗 ✓" if active else "悬浮窗")
        except tk.TclError:
            pass

    def is_floating_open(self):
        win = getattr(self, "_floating_win", None)
        if win is None:
            return False
        try:
            return bool(win.winfo_exists())
        except tk.TclError:
            return False

    def toggle_floating_widget(self):
        if self.is_floating_open():
            self.close_floating_widget(restore_main=True, persist=True)
        else:
            self.open_floating_widget(persist=True)

    def _default_floating_position(self, width):
        screen_w = max(self.root.winfo_screenwidth(), 800)
        screen_h = max(self.root.winfo_screenheight(), 600)
        x = max(16, screen_w - width - 28)
        y = max(48, screen_h - _PILL_HEIGHT - 84)
        return x, y

    def _clamp_floating_position(self, x, y, width):
        screen_w = max(self.root.winfo_screenwidth(), 800)
        screen_h = max(self.root.winfo_screenheight(), 600)
        x = max(6, min(int(x), screen_w - width - 6))
        y = max(6, min(int(y), screen_h - _PILL_HEIGHT - 42))
        return x, y

    def open_floating_widget(self, persist=True):
        if self.is_floating_open():
            try:
                self._floating_win.lift()
            except tk.TclError:
                pass
            self._update_floating_widget()
            self._sync_floating_toggle_button()
            return self._floating_win

        win = tk.Toplevel(self.root)
        win.withdraw()
        win.overrideredirect(True)
        win.bind("<Destroy>", self._stop_taskbar_watch, add="+")
        try:
            win.attributes("-topmost", True)
        except tk.TclError:
            pass
        try:
            win.attributes("-alpha", self._floating_idle_alpha())
        except tk.TclError:
            pass

        canvas_bg = _TRANSPARENT_KEY if IS_WINDOWS else "#f8fafc"
        if IS_WINDOWS:
            win.configure(bg=_TRANSPARENT_KEY)
            try:
                win.attributes("-transparentcolor", _TRANSPARENT_KEY)
            except tk.TclError:
                canvas_bg = "#f8fafc"
        elif IS_MACOS:
            try:
                win.tk.call("::tk::unsupported::MacWindowStyle", "style", win._w, "plain", "none")
            except tk.TclError:
                pass
            try:
                win.attributes("-transparent", True)
                canvas_bg = "systemTransparent"
                win.configure(bg="systemTransparent")
            except tk.TclError:
                win.configure(bg="#f8fafc")
                canvas_bg = "#f8fafc"
        else:
            win.configure(bg="#f8fafc")

        canvas = tk.Canvas(
            win,
            width=self._floating_width,
            height=_PILL_HEIGHT,
            bg=canvas_bg,
            highlightthickness=0,
            borderwidth=0,
            cursor="hand2",
        )
        canvas.pack(fill="both", expand=True)

        self._floating_win = win
        self._floating_canvas = canvas
        self._floating_use_key_mask = IS_WINDOWS and canvas_bg == _TRANSPARENT_KEY

        menu = tk.Menu(win, tearoff=False)
        self._floating_menu = menu

        for widget in (win, canvas):
            widget.bind("<Enter>", self._on_floating_enter)
            widget.bind("<Leave>", self._on_floating_leave)
            widget.bind("<ButtonPress-1>", self._on_floating_b1_press)
            widget.bind("<B1-Motion>", self._on_floating_b1_motion)
            widget.bind("<ButtonRelease-1>", self._on_floating_b1_release)
            widget.bind("<Button-3>", self._on_floating_context_menu)
            if IS_MACOS:
                widget.bind("<Button-2>", self._on_floating_context_menu)
                widget.bind("<Control-Button-1>", self._on_floating_context_menu)

        self._floating_prev_idle = None
        self._floating_hidden_by_fullscreen = False
        self._floating_fullscreen_hits = 0
        self._floating_last_geom = None
        self._update_floating_widget(trigger_pulse=False)
        win.update_idletasks()
        _win_detach_owner_and_toolwindow(win)

        placed_in_taskbar = False
        if self._is_taskbar_dock_mode():
            placed_in_taskbar = self._apply_taskbar_dock_position(show=True)

        if not placed_in_taskbar:
            fx = self._ui_prefs.get("floating_x")
            fy = self._ui_prefs.get("floating_y")
            if fx is None or fy is None:
                fx, fy = self._default_floating_position(self._floating_width)
            else:
                fx, fy = self._clamp_floating_position(fx, fy, self._floating_width)
            win.geometry(f"{self._floating_width}x{_PILL_HEIGHT}+{fx}+{fy}")
            win.deiconify()
            try:
                win.lift()
            except tk.TclError:
                pass
            self._ui_prefs["floating_x"] = fx
            self._ui_prefs["floating_y"] = fy

        self._ui_prefs["floating_enabled"] = True
        if persist:
            self._persist_ui_prefs()
        self._sync_floating_toggle_button()
        self._sync_tray_icon()
        if self._is_taskbar_dock_mode():
            self._start_taskbar_watch()
        return win

    def close_floating_widget(self, restore_main=True, persist=True):
        self._stop_taskbar_watch()
        self._cancel_floating_timers()
        self._hide_floating_popup()
        win = getattr(self, "_floating_win", None)
        self._floating_win = None
        self._floating_canvas = None
        self._floating_menu = None
        self._floating_bg_img = None
        if win is not None:
            try:
                if win.winfo_exists():
                    win.destroy()
            except tk.TclError:
                pass
        self._ui_prefs["floating_enabled"] = False
        if persist:
            self._persist_ui_prefs()
        if restore_main:
            self._show_main_window()
        self._sync_floating_toggle_button()
        self._sync_tray_icon()

    def _cancel_floating_timers(self):
        for attr in (
            "_floating_hover_after_id",
            "_floating_leave_after_id",
            "_floating_pulse_after_id",
            "_floating_dock_after_id",
        ):
            after_id = getattr(self, attr, None)
            if after_id:
                try:
                    self.root.after_cancel(after_id)
                except tk.TclError:
                    pass
                setattr(self, attr, None)
        self._floating_pulse_remaining = 0
        self._floating_pulse_phase = False

    def _apply_taskbar_dock_position(self, show=False):
        if not self.is_floating_open() or not self._is_taskbar_dock_mode():
            return False
        win = self._floating_win
        screen_w = max(self.root.winfo_screenwidth(), 800)
        screen_h = max(self.root.winfo_screenheight(), 600)
        slot, fullscreen = _query_win_taskbar_slot(
            screen_w,
            screen_h,
            self._floating_width,
            _PILL_HEIGHT,
            own_hwnds=self._own_window_hwnds(),
        )
        self._floating_taskbar_slot = slot
        if fullscreen or slot is None:
            if slot is None:
                self._floating_fullscreen_hits = 2
            else:
                self._floating_fullscreen_hits = getattr(self, "_floating_fullscreen_hits", 0) + 1
            if self._floating_fullscreen_hits >= 2 and not self._floating_hidden_by_fullscreen and not show:
                self._floating_hidden_by_fullscreen = True
                self._hide_floating_popup()
                try:
                    win.withdraw()
                except tk.TclError:
                    pass
            return False

        self._floating_fullscreen_hits = 0
        x, y, _tray_top, _tray_bottom = slot
        geom = (int(x), int(y), int(self._floating_width), int(_PILL_HEIGHT))
        try:
            need_show = show or self._floating_hidden_by_fullscreen or win.state() == "withdrawn"
            geom_changed = geom != getattr(self, "_floating_last_geom", None)
            if geom_changed or need_show:
                win.geometry(f"{self._floating_width}x{_PILL_HEIGHT}+{x}+{y}")
                self._floating_last_geom = geom
            if need_show:
                win.deiconify()
                self._floating_hidden_by_fullscreen = False
            _win_topmost_noactivate(
                win, x, y, self._floating_width, _PILL_HEIGHT,
                move=(geom_changed or need_show),
                show=need_show,
            )
            if self._floating_popup is not None and self._floating_popup.winfo_exists() and self._floating_popup.state() != "withdrawn":
                self._floating_popup.lift()
        except tk.TclError:
            return False
        return True

    def _start_taskbar_watch(self):
        if self._floating_dock_hook is None:
            self._floating_dock_hook = _win_watch_taskbar(self._floating_win)
        self._schedule_taskbar_dock_sync()

    def _stop_taskbar_watch(self, event=None):
        if event is not None and event.widget is not self._floating_win:
            return
        if self._floating_dock_hook is not None:
            self._floating_dock_hook()
            self._floating_dock_hook = None

    def _schedule_taskbar_dock_sync(self):
        if self._floating_dock_after_id:
            try:
                self.root.after_cancel(self._floating_dock_after_id)
            except tk.TclError:
                pass
            self._floating_dock_after_id = None
        if self.is_floating_open() and self._is_taskbar_dock_mode():
            self._floating_dock_after_id = self.root.after(250, self._on_taskbar_dock_tick)

    def _on_taskbar_dock_tick(self):
        self._floating_dock_after_id = None
        if not self.is_floating_open() or not self._is_taskbar_dock_mode():
            return
        self._apply_taskbar_dock_position(show=False)
        self._schedule_taskbar_dock_sync()

    def _set_floating_dock_mode(self, mode):
        target = "taskbar" if (mode == "taskbar" and IS_WINDOWS) else "float"
        self._ui_prefs["floating_dock"] = target
        self._persist_ui_prefs()
        if not self.is_floating_open():
            return
        self._hide_floating_popup()
        try:
            self._floating_win.attributes("-alpha", self._floating_idle_alpha())
        except tk.TclError:
            pass
        if target == "taskbar":
            self._apply_taskbar_dock_position(show=True)
            self._start_taskbar_watch()
        else:
            self._stop_taskbar_watch()
            if self._floating_dock_after_id:
                try:
                    self.root.after_cancel(self._floating_dock_after_id)
                except tk.TclError:
                    pass
                self._floating_dock_after_id = None
            self._floating_hidden_by_fullscreen = False
            fx = self._ui_prefs.get("floating_x")
            fy = self._ui_prefs.get("floating_y")
            if fx is None or fy is None:
                fx, fy = self._default_floating_position(self._floating_width)
            else:
                fx, fy = self._clamp_floating_position(fx, fy, self._floating_width)
            try:
                self._floating_win.geometry(f"{self._floating_width}x{_PILL_HEIGHT}+{fx}+{fy}")
                self._floating_win.deiconify()
                self._floating_win.lift()
            except tk.TclError:
                pass

    def _show_main_window(self):
        try:
            if not self.root.winfo_exists():
                return
            self.root.deiconify()
            if self.root.state() == "iconic":
                self.root.state("normal")
            self.root.lift()
            self.root.focus_force()
            platform_utils.bring_window_to_front(self.root)
        except tk.TclError:
            pass

    def _toggle_main_window_visibility(self):
        try:
            if not self.root.winfo_exists():
                return
            state = self.root.state()
            if state in ("withdrawn", "iconic"):
                self._show_main_window()
            elif self._tray_active() and self._ui_prefs.get("close_to_tray", True):
                self._hide_main_to_tray()
            else:
                self.root.iconify()
        except tk.TclError:
            pass

    def _hide_main_to_floating(self):
        if not self.is_floating_open():
            self.open_floating_widget(persist=True)
        try:
            self.root.withdraw()
        except tk.TclError:
            pass

    def _collect_floating_snapshot(self):
        scope = self._ui_prefs.get("floating_scope", "current")
        visible = self.visible_items()
        if scope == "common":
            scoped = [(ident, row) for ident, row in visible if "常用" in (row.get("groups") or ())]
            scope_label = "常用"
        else:
            scoped = visible
            scope_label = self.active_group

        total = len(scoped)
        idle_items = []
        busy_items = []
        abnormal_items = []
        unknown_count = 0

        for ident, row in scoped:
            values, tag = self.row_status_summary(row)
            is_error, is_locked = self.row_status_flags(row, values=values, tag=tag)
            npu_timeouts = int(row.get("npu_timeouts", 0) or 0)
            is_stale_timeout = npu_timeouts > 0
            ip, port, _user = row["target"]
            addr = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
            status_text = f"采集超时（第 {npu_timeouts} 次）" if is_stale_timeout and not is_error else values[0]
            item = {
                "ident": ident,
                "ip": ip,
                "addr": addr,
                "status": status_text,
                "units": values[1],
                "conn": row.get("display_status") or ("已暂停" if row.get("paused") else "等待连接"),
                "locked": is_locked,
                "error": is_error or is_stale_timeout,
                "stale_timeout": is_stale_timeout,
                "tag": tag,
            }
            if is_error or is_stale_timeout:
                abnormal_items.append(item)
            if tag == "ok" and not is_error and not is_stale_timeout:
                idle_items.append(item)
            elif tag == "busy" and not is_stale_timeout:
                busy_items.append(item)
            elif tag == "unknown" and not is_error and not is_stale_timeout:
                unknown_count += 1

        # Unlocked idle machines first, then self-locked idle machines.
        idle_items.sort(key=lambda x: (1 if x["locked"] else 0, x["addr"]))

        return {
            "scope": scope,
            "scope_label": scope_label,
            "active_group": self.active_group,
            "total": total,
            "idle": idle_items,
            "busy_count": len(busy_items),
            "abnormal": abnormal_items,
            "unknown_count": unknown_count,
        }

    def _update_floating_widget(self, trigger_pulse=True):
        floating_open = self.is_floating_open()
        tray_active = self._tray_active()
        if not floating_open and not tray_active:
            return
        snap = self._collect_floating_snapshot()
        self._floating_last_snapshot = snap
        self._sync_tray_icon(snap)
        if not floating_open:
            return

        idle_n = len(snap["idle"])
        abn_n = len(snap["abnormal"])
        total = snap["total"]
        prev_idle = self._floating_prev_idle
        self._floating_prev_idle = idle_n

        if (
            trigger_pulse
            and self._ui_prefs.get("floating_alert", True)
            and prev_idle == 0
            and idle_n > 0
        ):
            self._start_floating_pulse()

        if total == 0:
            theme = "unknown"
            main_text = "无机器" if snap["scope"] == "current" else "常用无监控"
        elif idle_n > 0:
            theme = "idle_pulse" if self._floating_pulse_phase else "idle"
            main_text = f"空闲 {idle_n}/{total}"
        elif snap["busy_count"] > 0:
            theme = "busy"
            main_text = f"全忙 {snap['busy_count']}/{total}"
        elif abn_n > 0:
            theme = "error"
            main_text = f"异常 {abn_n}/{total}"
        else:
            theme = "unknown"
            main_text = f"待检测 {total}"

        warn_text = f"⚠{abn_n}" if (abn_n > 0 and theme != "error") else ""
        width = self._measure_pill_width(main_text, warn_text)

        self._render_floating_pill(width, theme, main_text, warn_text)

        if self._floating_popup is not None:
            try:
                if self._floating_popup.winfo_exists():
                    self._populate_floating_popup(self._floating_popup, snap)
            except tk.TclError:
                pass

    def _measure_pill_width(self, main_text, warn_text=""):
        try:
            fnt = tkfont.Font(root=self.root, family=UI_FONT, size=9, weight="bold")
            main_w = fnt.measure(main_text)
            warn_w = (fnt.measure(warn_text) + 12) if warn_text else 0
            return max(106, min(210, 28 + main_w + warn_w + 14))
        except tk.TclError:
            est = 34 + len(main_text) * 10 + (len(warn_text) * 10 + 14 if warn_text else 12)
            return max(106, min(210, est))

    def _render_floating_pill(self, width, theme_key, main_text, warn_text):
        win = self._floating_win
        canvas = self._floating_canvas
        if win is None or canvas is None:
            return
        try:
            if not win.winfo_exists() or not canvas.winfo_exists():
                return
        except tk.TclError:
            return

        if width != self._floating_width:
            old_w = self._floating_width
            self._floating_width = width
            try:
                canvas.configure(width=width, height=_PILL_HEIGHT)
                if self._is_taskbar_dock_mode() and self._apply_taskbar_dock_position(show=False):
                    pass
                else:
                    cur_x = win.winfo_x()
                    cur_y = win.winfo_y()
                    screen_w = max(self.root.winfo_screenwidth(), 800)
                    # Keep right edge anchored when docked on the right half of screen.
                    if cur_x + old_w // 2 > screen_w // 2:
                        cur_x = cur_x + old_w - width
                    cur_x, cur_y = self._clamp_floating_position(cur_x, cur_y, width)
                    win.geometry(f"{width}x{_PILL_HEIGHT}+{cur_x}+{cur_y}")
            except tk.TclError:
                pass

        b64 = _pill_png_b64(width, _PILL_HEIGHT, theme_key, key_outside=self._floating_use_key_mask)
        img = tk.PhotoImage(master=win, data=b64)
        self._floating_bg_img = img

        spec = _THEMES.get(theme_key, _THEMES["unknown"])
        canvas.delete("all")
        canvas.create_image(0, 0, anchor="nw", image=img)
        canvas.create_text(
            28,
            _PILL_HEIGHT // 2,
            anchor="w",
            text=main_text,
            fill=spec["fg"],
            font=(UI_FONT, 9, "bold"),
        )
        if warn_text:
            canvas.create_text(
                width - 11,
                _PILL_HEIGHT // 2,
                anchor="e",
                text=warn_text,
                fill="#dc2626",
                font=(UI_FONT, 9, "bold"),
            )

    def _start_floating_pulse(self):
        if self._floating_pulse_after_id:
            try:
                self.root.after_cancel(self._floating_pulse_after_id)
            except tk.TclError:
                pass
            self._floating_pulse_after_id = None
        self._floating_pulse_remaining = 8
        self._floating_pulse_phase = True
        self._step_floating_pulse()

    def _step_floating_pulse(self):
        self._floating_pulse_after_id = None
        if not self.is_floating_open():
            self._floating_pulse_phase = False
            self._floating_pulse_remaining = 0
            return
        if self._floating_pulse_remaining <= 0:
            self._floating_pulse_phase = False
            self._update_floating_widget(trigger_pulse=False)
            return
        self._floating_pulse_remaining -= 1
        self._floating_pulse_phase = not self._floating_pulse_phase
        self._update_floating_widget(trigger_pulse=False)
        self._floating_pulse_after_id = self.root.after(420, self._step_floating_pulse)

    def _on_floating_enter(self, _event=None):
        if self._floating_leave_after_id:
            try:
                self.root.after_cancel(self._floating_leave_after_id)
            except tk.TclError:
                pass
            self._floating_leave_after_id = None
        if self.is_floating_open():
            try:
                self._floating_win.attributes("-alpha", 0.99)
            except tk.TclError:
                pass
        if self._floating_drag is None and not self._floating_hover_after_id:
            self._floating_hover_after_id = self.root.after(220, self._show_floating_popup)

    def _on_floating_leave(self, _event=None):
        if self._floating_hover_after_id:
            try:
                self.root.after_cancel(self._floating_hover_after_id)
            except tk.TclError:
                pass
            self._floating_hover_after_id = None
        if self._floating_leave_after_id:
            try:
                self.root.after_cancel(self._floating_leave_after_id)
            except tk.TclError:
                pass
        self._floating_leave_after_id = self.root.after(260, self._maybe_finish_floating_hover)

    def _pointer_inside_widget(self, widget):
        if widget is None:
            return False
        try:
            if not widget.winfo_exists():
                return False
            px, py = widget.winfo_pointerxy()
            x0, y0 = widget.winfo_rootx(), widget.winfo_rooty()
            return x0 <= px <= x0 + widget.winfo_width() and y0 <= py <= y0 + widget.winfo_height()
        except tk.TclError:
            return False

    def _maybe_finish_floating_hover(self):
        self._floating_leave_after_id = None
        if self._pointer_inside_widget(self._floating_win) or self._pointer_inside_widget(self._floating_popup):
            return
        self._hide_floating_popup()
        if self.is_floating_open():
            try:
                self._floating_win.attributes("-alpha", self._floating_idle_alpha())
            except tk.TclError:
                pass

    def _show_floating_popup(self):
        self._floating_hover_after_id = None
        if not self.is_floating_open() or self._floating_drag is not None:
            return
        if not self._pointer_inside_widget(self._floating_win):
            return
        snap = self._floating_last_snapshot or self._collect_floating_snapshot()
        popup = self._floating_popup
        if popup is None or not popup.winfo_exists():
            popup = tk.Toplevel(self.root)
            popup.withdraw()
            popup.overrideredirect(True)
            try:
                popup.attributes("-topmost", True)
            except tk.TclError:
                pass
            popup.configure(bg="#cbd5e1", padx=1, pady=1)
            popup.bind("<Enter>", self._on_floating_enter)
            popup.bind("<Leave>", self._on_floating_leave)
            self._floating_popup = popup
        self._populate_floating_popup(popup, snap)
        popup.update_idletasks()
        pw = max(250, popup.winfo_reqwidth())
        ph = popup.winfo_reqheight()

        wx = self._floating_win.winfo_rootx()
        wy = self._floating_win.winfo_rooty()
        ww = self._floating_win.winfo_width()
        screen_w = max(self.root.winfo_screenwidth(), 800)
        screen_h = max(self.root.winfo_screenheight(), 600)

        px = max(8, min(wx + ww - pw, screen_w - pw - 8))
        anchor_top = self._floating_taskbar_slot[2] if (self._is_taskbar_dock_mode() and self._floating_taskbar_slot) else wy
        if anchor_top - ph - 8 >= 8:
            py = anchor_top - ph - 8
        else:
            py = min(screen_h - ph - 40, wy + _PILL_HEIGHT + 8)
        popup.geometry(f"{pw}x{ph}+{px}+{py}")
        popup.deiconify()
        try:
            popup.lift()
        except tk.TclError:
            pass

    def _populate_floating_popup(self, popup, snap):
        for child in list(popup.winfo_children()):
            child.destroy()
        body = tk.Frame(popup, bg="#ffffff")
        body.pack(fill="both", expand=True)

        header = tk.Frame(body, bg="#edf3fb", padx=10, pady=6)
        header.pack(fill="x")
        title_txt = f"{snap['scope_label']}  ·  空闲 {len(snap['idle'])} / {snap['total']} 台"
        tk.Label(
            header, text=title_txt, bg="#edf3fb", fg="#153f75",
            font=(UI_FONT, 9, "bold"), anchor="w",
        ).pack(side="left")
        if snap["abnormal"]:
            tk.Label(
                header, text=f"⚠ 异常 {len(snap['abnormal'])}", bg="#edf3fb", fg="#dc2626",
                font=(UI_FONT, 9, "bold"),
            ).pack(side="right", padx=(8, 0))

        content = tk.Frame(body, bg="#ffffff", padx=8, pady=6)
        content.pack(fill="both", expand=True)

        if snap["idle"]:
            sec_bar = tk.Frame(content, bg="#ffffff")
            sec_bar.pack(fill="x", pady=(0, 3))
            tk.Label(
                sec_bar, text="可用空闲机器（点击定位）", bg="#ffffff", fg="#526b85",
                font=(UI_FONT, 8), anchor="w",
            ).pack(side="left")
            copy_all_lbl = tk.Label(
                sec_bar, text="复制全部 IP", bg="#ecfdf5", fg="#147861",
                font=(UI_FONT, 8, "bold"), padx=6, pady=1, cursor="hand2",
            )
            copy_all_lbl.pack(side="right")
            copy_all_lbl.bind("<Enter>", lambda _e, w=copy_all_lbl: w.configure(bg="#d1fae5"))
            copy_all_lbl.bind("<Leave>", lambda _e, w=copy_all_lbl: w.configure(bg="#ecfdf5"))
            copy_all_lbl.bind("<Button-1>", lambda _e, w=copy_all_lbl: self.copy_idle_ips(label_widget=w))
            for item in snap["idle"][:6]:
                self._add_popup_machine_row(content, item, is_idle=True)
            if len(snap["idle"]) > 6:
                tk.Label(
                    content, text=f"… 另有 {len(snap['idle']) - 6} 台空闲机器，点击胶囊查看全部",
                    bg="#ffffff", fg="#64748b", font=(UI_FONT, 8), anchor="w", padx=4,
                ).pack(fill="x", pady=(2, 0))
        elif snap["total"] == 0:
            msg = "当前分组暂无机器"
            if snap["scope"] == "common" and snap["active_group"] not in (storage.ALL_GROUP, "常用"):
                msg = f"当前主窗仅监控「{snap['active_group']}」，未包含「常用」"
            tk.Label(content, text=msg, bg="#ffffff", fg="#64748b", font=(UI_FONT, 9), anchor="w", padx=4, pady=4).pack(fill="x")
        elif snap["busy_count"] > 0:
            tk.Label(
                content,
                text=f"当前暂无空闲机器（{snap['busy_count']} 台有进程占用）",
                bg="#ffffff", fg="#9a3412", font=(UI_FONT, 9), anchor="w", padx=4, pady=4,
            ).pack(fill="x")
        else:
            tk.Label(
                content, text="暂无已连接空闲机器，请稍候或查看异常列表",
                bg="#ffffff", fg="#64748b", font=(UI_FONT, 9), anchor="w", padx=4, pady=4,
            ).pack(fill="x")

        if snap["abnormal"]:
            tk.Frame(content, bg="#e2e8f0", height=1).pack(fill="x", pady=(5, 4))
            tk.Label(
                content, text="异常 / 离线机器", bg="#ffffff", fg="#b91c1c",
                font=(UI_FONT, 8, "bold"), anchor="w",
            ).pack(fill="x", pady=(0, 2))
            for item in snap["abnormal"][:3]:
                self._add_popup_machine_row(content, item, is_idle=False)
            if len(snap["abnormal"]) > 3:
                tk.Label(
                    content, text=f"… 另有 {len(snap['abnormal']) - 3} 台异常，点击胶囊查看",
                    bg="#ffffff", fg="#b91c1c", font=(UI_FONT, 8), anchor="w", padx=4,
                ).pack(fill="x", pady=(2, 0))

        footer = tk.Frame(body, bg="#f8fafc", padx=10, pady=4)
        footer.pack(fill="x")
        footer_hint = (
            "单击呼出/收起主窗  ·  右键切换悬浮模式或设置"
            if self._is_taskbar_dock_mode()
            else "单击呼出/收起主窗  ·  左键拖动  ·  右键停靠任务栏或设置"
        )
        tk.Label(
            footer, text=footer_hint,
            bg="#f8fafc", fg="#64748b", font=(UI_FONT, 8), anchor="w",
        ).pack(side="left")

    def _add_popup_machine_row(self, parent, item, is_idle=True):
        row_frame = tk.Frame(parent, bg="#ffffff", padx=4, pady=2, cursor="hand2")
        row_frame.pack(fill="x")

        dot_color = "#10b981" if is_idle else "#dc2626"
        dot_char = "●" if is_idle else "▲"
        dot_lbl = tk.Label(row_frame, text=dot_char, bg="#ffffff", fg=dot_color, font=(UI_FONT, 8))
        dot_lbl.pack(side="left", padx=(0, 5))

        addr_lbl = tk.Label(
            row_frame, text=item["addr"], bg="#ffffff",
            fg="#0f172a" if is_idle else "#991b1b",
            font=(UI_FONT, 9, "bold" if is_idle else "normal"), anchor="w",
        )
        addr_lbl.pack(side="left")

        if is_idle:
            tag_txt = "已独占" if item["locked"] else (item["units"] if item["units"] != "—" else "空闲")
            tag_fg = "#2463ba" if item["locked"] else "#147861"
        else:
            reason = item["status"] if item["status"] != "未知" else item["conn"]
            tag_txt = reason[:14]
            tag_fg = "#b91c1c"
        tag_lbl = tk.Label(row_frame, text=tag_txt, bg="#ffffff", fg=tag_fg, font=(UI_FONT, 8), padx=6)
        tag_lbl.pack(side="left")

        if is_idle:
            ssh_btn = tk.Label(
                row_frame, text="SSH", bg="#edf3fb", fg="#2463ba",
                font=(UI_FONT, 8, "bold"), padx=6, pady=1, cursor="hand2",
            )
            ssh_btn.pack(side="right", padx=(4, 0))
            ssh_btn.bind("<Enter>", lambda _e, w=ssh_btn: w.configure(bg="#dbeafe"))
            ssh_btn.bind("<Leave>", lambda _e, w=ssh_btn: w.configure(bg="#edf3fb"))
            ssh_btn.bind("<Button-1>", lambda _e, ident=item["ident"]: self._floating_quick_ssh(ident))

        copy_btn = tk.Label(
            row_frame, text="复制IP", bg="#f1f5f9", fg="#334155",
            font=(UI_FONT, 8), padx=5, pady=1, cursor="hand2",
        )
        copy_btn.pack(side="right", padx=(6, 0))
        copy_btn.bind("<Enter>", lambda _e, w=copy_btn: w.configure(bg="#e2e8f0"))
        copy_btn.bind("<Leave>", lambda _e, w=copy_btn: w.configure(bg="#f1f5f9"))
        copy_btn.bind("<Button-1>", lambda _e, ip=item["ip"], w=copy_btn: self._floating_copy_ip(ip, label_widget=w))

        hover_targets = [row_frame, dot_lbl, addr_lbl, tag_lbl]

        def set_bg(color):
            for w in hover_targets:
                try:
                    w.configure(bg=color)
                except tk.TclError:
                    pass

        for w in hover_targets:
            w.bind("<Enter>", lambda _e: set_bg("#eff6ff"))
            w.bind("<Leave>", lambda _e: set_bg("#ffffff"))
            w.bind("<Button-1>", lambda _e, ident=item["ident"]: self._floating_focus_machine(ident))

    def _floating_focus_machine(self, ident):
        self._hide_floating_popup()
        self._show_main_window()
        if self.table.exists(ident):
            self.table.selection_set(ident)
            self.table.focus(ident)
            self.table.see(ident)
            self.render()

    def _copy_text_silent(self, text):
        if not text:
            return False
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.root.update_idletasks()
            return True
        except tk.TclError:
            return False

    def _flash_copy_label(self, label_widget, original_text, original_fg):
        if label_widget is None:
            return
        try:
            if not label_widget.winfo_exists():
                return
            label_widget.configure(text="已复制 ✓", fg="#147861")
            self.root.after(
                1400,
                lambda w=label_widget, txt=original_text, fg=original_fg: (
                    w.winfo_exists() and w.configure(text=txt, fg=fg)
                ),
            )
        except tk.TclError:
            pass

    def _floating_copy_ip(self, ip, label_widget=None):
        if self._copy_text_silent(ip):
            self._flash_copy_label(label_widget, "复制IP", "#334155")
        return "break"

    def copy_idle_ips(self, label_widget=None):
        snap = self._collect_floating_snapshot()
        ips = []
        seen = set()
        for item in snap["idle"]:
            ip = item.get("ip")
            if ip and ip not in seen:
                seen.add(ip)
                ips.append(ip)
        text = ", ".join(ips)
        if text and self._copy_text_silent(text):
            self._flash_copy_label(label_widget, "复制全部 IP", "#147861")
        return text

    def _floating_quick_ssh(self, ident):
        self._hide_floating_popup()
        if self.table.exists(ident):
            self.table.selection_set(ident)
            self.table.focus(ident)
            self.render()
            self.open_powershell_ssh()

    def _hide_floating_popup(self):
        popup = getattr(self, "_floating_popup", None)
        if popup is not None:
            try:
                if popup.winfo_exists():
                    popup.withdraw()
            except tk.TclError:
                pass

    def _on_floating_b1_press(self, event):
        if not self.is_floating_open():
            return
        self._hide_floating_popup()
        if self._floating_hover_after_id:
            try:
                self.root.after_cancel(self._floating_hover_after_id)
            except tk.TclError:
                pass
            self._floating_hover_after_id = None
        self._floating_drag = {
            "start_rx": event.x_root,
            "start_ry": event.y_root,
            "win_x": self._floating_win.winfo_x(),
            "win_y": self._floating_win.winfo_y(),
            "moved": False,
        }

    def _on_floating_b1_motion(self, event):
        drag = self._floating_drag
        if not drag or not self.is_floating_open() or self._is_taskbar_dock_mode():
            return
        dx = event.x_root - drag["start_rx"]
        dy = event.y_root - drag["start_ry"]
        if not drag["moved"] and (abs(dx) >= 4 or abs(dy) >= 4):
            drag["moved"] = True
        if not drag["moved"]:
            return
        nx, ny = self._clamp_floating_position(drag["win_x"] + dx, drag["win_y"] + dy, self._floating_width)
        try:
            self._floating_win.geometry(f"{self._floating_width}x{_PILL_HEIGHT}+{nx}+{ny}")
        except tk.TclError:
            pass

    def _on_floating_b1_release(self, _event=None):
        drag = self._floating_drag
        self._floating_drag = None
        if not drag or not self.is_floating_open():
            return
        if self._is_taskbar_dock_mode() or not drag["moved"]:
            self._toggle_main_window_visibility()
            return
        try:
            nx = self._floating_win.winfo_x()
            ny = self._floating_win.winfo_y()
            screen_w = max(self.root.winfo_screenwidth(), 800)
            if nx <= 22:
                nx = 8
            elif nx + self._floating_width >= screen_w - 22:
                nx = screen_w - self._floating_width - 8
            nx, ny = self._clamp_floating_position(nx, ny, self._floating_width)
            self._floating_win.geometry(f"{self._floating_width}x{_PILL_HEIGHT}+{nx}+{ny}")
            self._ui_prefs["floating_x"] = nx
            self._ui_prefs["floating_y"] = ny
            self._persist_ui_prefs()
        except tk.TclError:
            pass

    def _set_floating_scope(self, scope):
        self._ui_prefs["floating_scope"] = "common" if scope == "common" else "current"
        self._floating_prev_idle = None
        self._persist_ui_prefs()
        self._update_floating_widget(trigger_pulse=False)

    def _toggle_floating_alert(self):
        self._ui_prefs["floating_alert"] = not bool(self._ui_prefs.get("floating_alert", True))
        self._persist_ui_prefs()

    def _reset_floating_position(self):
        if not self.is_floating_open():
            return
        fx, fy = self._default_floating_position(self._floating_width)
        try:
            self._floating_win.geometry(f"{self._floating_width}x{_PILL_HEIGHT}+{fx}+{fy}")
        except tk.TclError:
            pass
        self._ui_prefs["floating_x"] = fx
        self._ui_prefs["floating_y"] = fy
        self._persist_ui_prefs()

    def _on_floating_context_menu(self, event):
        if not self.is_floating_open() or self._floating_menu is None:
            return
        self._hide_floating_popup()
        if self._floating_hover_after_id:
            try:
                self.root.after_cancel(self._floating_hover_after_id)
            except tk.TclError:
                pass
            self._floating_hover_after_id = None

        try:
            main_hidden = self.root.state() in ("withdrawn", "iconic")
        except tk.TclError:
            main_hidden = False

        items = []
        callbacks = {}

        def add_item(label, command=None, disabled=False, checked=False):
            cmd_id = len(callbacks) + 1
            items.append({"id": cmd_id, "label": label, "disabled": disabled, "checked": checked})
            if command is not None and not disabled:
                callbacks[cmd_id] = command

        def add_sep():
            items.append(None)

        if main_hidden:
            add_item("显示主窗口", self._show_main_window)
        else:
            if self._tray_active():
                add_item("隐藏主窗口到系统托盘（^）", self._hide_main_to_tray)
            else:
                add_item("收起主窗口到任务栏", self._toggle_main_window_visibility)
                add_item("隐藏主窗口（仅留悬浮窗）", self._hide_main_to_floating)

        snap = self._floating_last_snapshot or self._collect_floating_snapshot()
        idle_n = len(snap["idle"])
        if idle_n > 0:
            add_item(f"复制全部空闲 IP（{idle_n} 台）", self.copy_idle_ips)
        else:
            add_item("暂无空闲 IP 可复制", disabled=True)
        add_sep()

        if IS_WINDOWS:
            dock_mode = self._ui_prefs.get("floating_dock", "taskbar")
            add_item(
                "停靠任务栏（托盘左侧）",
                lambda: self._set_floating_dock_mode("taskbar"),
                checked=(dock_mode == "taskbar"),
            )
            add_item(
                "桌面自由悬浮",
                lambda: self._set_floating_dock_mode("float"),
                checked=(dock_mode != "taskbar"),
            )
            add_sep()

        scope = self._ui_prefs.get("floating_scope", "current")
        add_item(
            f"统计范围：当前分组（{self.active_group}）",
            lambda: self._set_floating_scope("current"),
            checked=(scope != "common"),
        )
        add_item(
            "统计范围：仅「常用」分组",
            lambda: self._set_floating_scope("common"),
            checked=(scope == "common"),
        )
        add_sep()

        add_item(
            "出现空闲机器时闪烁提醒",
            self._toggle_floating_alert,
            checked=bool(self._ui_prefs.get("floating_alert", True)),
        )
        if self._tray_active():
            add_item(
                "点关闭 (×) 时隐藏到托盘（^）",
                self._toggle_close_to_tray,
                checked=bool(self._ui_prefs.get("close_to_tray", True)),
            )
        if not self._is_taskbar_dock_mode():
            add_item("重置停靠位置（右下角）", self._reset_floating_position)
        add_sep()
        add_item("关闭悬浮窗", lambda: self.close_floating_widget(restore_main=True, persist=True))
        add_item("退出监控程序", self.on_close)

        win = self._floating_win
        try:
            win_rect = (win.winfo_rootx(), win.winfo_rooty(), win.winfo_width(), win.winfo_height())
            screen_w = max(self.root.winfo_screenwidth(), 800)
            screen_h = max(self.root.winfo_screenheight(), 600)
        except tk.TclError:
            win_rect = (event.x_root, event.y_root, self._floating_width, _PILL_HEIGHT)
            screen_w, screen_h = 1920, 1080

        mx, my, bottom_align = compute_context_menu_anchor(
            event.x_root,
            event.y_root,
            win_rect,
            self._floating_taskbar_slot,
            screen_w,
            screen_h,
            is_docked=self._is_taskbar_dock_mode(),
        )

        if IS_WINDOWS:
            handled, chosen = _win_show_popup_menu(win, items, mx, my, bottom_align=bottom_align)
            if handled:
                if chosen and chosen in callbacks:
                    callbacks[chosen]()
                return

        menu = self._floating_menu
        menu.delete(0, tk.END)
        for item in items:
            if item is None:
                menu.add_separator()
                continue
            prefix = "✓ " if item["checked"] else ""
            menu.add_command(
                label=prefix + item["label"],
                command=callbacks.get(item["id"]),
                state="disabled" if item["disabled"] else "normal",
            )
        try:
            menu.update_idletasks()
            menu_h = menu.winfo_reqheight()
            pop_y = max(8, my - menu_h) if bottom_align else my
            menu.tk_popup(mx, pop_y)
        finally:
            menu.grab_release()
