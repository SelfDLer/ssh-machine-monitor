"""Zero-dependency Windows System Tray (Notification Area) icon via Win32 Shell_NotifyIconW."""
import ctypes
import math
import os
import struct
import threading
import zlib

from core.platform_utils import IS_WINDOWS

if IS_WINDOWS:
    from ctypes import wintypes

    LRESULT = ctypes.c_ssize_t
    WPARAM = ctypes.c_size_t
    LPARAM = ctypes.c_ssize_t

    WM_DESTROY = 0x0002
    WM_CLOSE = 0x0010
    WM_COMMAND = 0x0111
    WM_LBUTTONUP = 0x0202
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205
    WM_APP = 0x8000
    WM_TRAY_CALLBACK = WM_APP + 20
    WM_TRAY_UPDATE = WM_APP + 21

    NIM_ADD = 0x00000000
    NIM_MODIFY = 0x00000001
    NIM_DELETE = 0x00000002

    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004

    MF_STRING = 0x00000000
    MF_GRAYED = 0x00000001
    MF_CHECKED = 0x00000008
    MF_SEPARATOR = 0x00000800

    TPM_RIGHTBUTTON = 0x0002
    TPM_BOTTOMALIGN = 0x0020
    TPM_NONOTIFY = 0x0080
    TPM_RETURNCMD = 0x0100

    HWND_MESSAGE = ctypes.c_void_p(-3)

    CMD_SHOW = 1001
    CMD_COPY_IDLE = 1002
    CMD_TOGGLE_FLOATING = 1003
    CMD_TOGGLE_CLOSE_TRAY = 1004
    CMD_EXIT = 1005

    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT),
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HANDLE),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
            ("hIconSm", wintypes.HICON),
        ]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", GUID),
            ("hBalloonIcon", wintypes.HICON),
        ]

    _user32 = ctypes.windll.user32
    _kernel32 = ctypes.windll.kernel32
    _shell32 = ctypes.windll.shell32

    _kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetModuleHandleW.restype = wintypes.HMODULE

    _user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    _user32.RegisterWindowMessageW.restype = wintypes.UINT

    _user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
    _user32.RegisterClassExW.restype = wintypes.ATOM

    _user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    _user32.UnregisterClassW.restype = wintypes.BOOL

    _user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    _user32.CreateWindowExW.restype = wintypes.HWND

    _user32.DestroyWindow.argtypes = [wintypes.HWND]
    _user32.DestroyWindow.restype = wintypes.BOOL

    _user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    _user32.DefWindowProcW.restype = LRESULT

    _user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    _user32.PostMessageW.restype = wintypes.BOOL

    _user32.PostQuitMessage.argtypes = [ctypes.c_int]
    _user32.PostQuitMessage.restype = None

    _user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    _user32.GetMessageW.restype = wintypes.BOOL

    _user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    _user32.TranslateMessage.restype = wintypes.BOOL

    _user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    _user32.DispatchMessageW.restype = LRESULT

    _user32.CreatePopupMenu.argtypes = []
    _user32.CreatePopupMenu.restype = wintypes.HMENU

    _user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    _user32.AppendMenuW.restype = wintypes.BOOL

    _user32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
    _user32.SetMenuDefaultItem.restype = wintypes.BOOL

    _user32.DestroyMenu.argtypes = [wintypes.HMENU]
    _user32.DestroyMenu.restype = wintypes.BOOL

    _user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    _user32.SetForegroundWindow.restype = wintypes.BOOL

    _user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    _user32.GetCursorPos.restype = wintypes.BOOL

    _user32.TrackPopupMenu.argtypes = [
        wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int,
        ctypes.c_int, wintypes.HWND, ctypes.c_void_p,
    ]
    _user32.TrackPopupMenu.restype = wintypes.UINT

    _user32.CreateIconFromResourceEx.argtypes = [
        ctypes.c_char_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, wintypes.UINT,
    ]
    _user32.CreateIconFromResourceEx.restype = wintypes.HICON

    _user32.DestroyIcon.argtypes = [wintypes.HICON]
    _user32.DestroyIcon.restype = wintypes.BOOL

    _shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    _shell32.Shell_NotifyIconW.restype = wintypes.BOOL


_TRAY_PNG_CACHE = {}
_BADGE_COLORS = {
    "idle": (16, 185, 129),     # #10b981 emerald
    "busy": (245, 158, 11),     # #f59e0b amber
    "error": (239, 68, 68),     # #ef4444 crimson
    "unknown": (148, 163, 184), # #94a3b8 slate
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


def _blend(buf, width, x, y, r, g, b, a):
    if a <= 0.0:
        return
    a = min(1.0, a)
    idx = (y * width + x) * 4
    dr, dg, db, da = buf[idx] / 255.0, buf[idx + 1] / 255.0, buf[idx + 2] / 255.0, buf[idx + 3] / 255.0
    out_a = a + da * (1.0 - a)
    if out_a <= 0.0:
        return
    out_r = (r / 255.0 * a + dr * da * (1.0 - a)) / out_a
    out_g = (g / 255.0 * a + dg * da * (1.0 - a)) / out_a
    out_b = (b / 255.0 * a + db * da * (1.0 - a)) / out_a
    buf[idx] = int(round(out_r * 255))
    buf[idx + 1] = int(round(out_g * 255))
    buf[idx + 2] = int(round(out_b * 255))
    buf[idx + 3] = int(round(out_a * 255))


def _rounded_rect_inside(px, py, x0, y0, x1, y1, r):
    cx = max(x0 + r, min(px, x1 - r))
    cy = max(y0 + r, min(py, y1 - r))
    return math.hypot(px - cx, py - cy) <= r


def render_tray_icon_png(status_key="unknown"):
    """Render a crisp 32x32 anti-aliased Ascend Monitor badge PNG with status dot."""
    key = status_key if status_key in _BADGE_COLORS else "unknown"
    cached = _TRAY_PNG_CACHE.get(key)
    if cached is not None:
        return cached
    w = h = 32
    buf = bytearray(w * h * 4)
    dr, dg, db = _BADGE_COLORS[key]
    samples = 4
    inv_s2 = 1.0 / (samples * samples)
    for y in range(h):
        for x in range(w):
            tile_c = bar_c = ring_c = dot_c = 0
            for sy in range(samples):
                py = y + (sy + 0.5) / samples
                for sx in range(samples):
                    px = x + (sx + 0.5) / samples
                    if _rounded_rect_inside(px, py, 2.0, 2.0, 28.0, 28.0, 6.5):
                        tile_c += 1
                    # Three clean server/rack horizontal bars inside the rounded blue tile
                    in_bar = (
                        _rounded_rect_inside(px, py, 7.0, 8.0, 23.0, 11.4, 1.4)
                        or _rounded_rect_inside(px, py, 7.0, 13.6, 23.0, 17.0, 1.4)
                        or _rounded_rect_inside(px, py, 7.0, 19.2, 17.5, 22.6, 1.4)
                    )
                    if in_bar:
                        bar_c += 1
                    # Bottom-right live status dot with white halo ring
                    dist_dot = math.hypot(px - 24.0, py - 24.0)
                    if dist_dot <= 7.0:
                        ring_c += 1
                    if dist_dot <= 5.1:
                        dot_c += 1
            if tile_c:
                # Subtle top-to-bottom blue gradient (#1d4ed8 -> #2563eb)
                t = y / float(h)
                _blend(buf, w, x, y, int(29 + 14 * t), int(78 + 24 * t), int(216 + 18 * t), tile_c * inv_s2)
            if bar_c:
                _blend(buf, w, x, y, 255, 255, 255, bar_c * inv_s2 * 0.94)
            if ring_c:
                _blend(buf, w, x, y, 255, 255, 255, ring_c * inv_s2)
            if dot_c:
                _blend(buf, w, x, y, dr, dg, db, dot_c * inv_s2)
    png = _encode_png_rgba(w, h, buf)
    _TRAY_PNG_CACHE[key] = png
    return png


class WindowsTrayIcon:
    """Runs a dedicated Win32 message-only window for the system tray icon."""

    def __init__(self, action_queue):
        self.action_queue = action_queue
        self._lock = threading.Lock()
        self._state = {
            "tooltip": "Ascend 机器监控",
            "status_key": "unknown",
            "idle_count": 0,
            "floating_open": False,
            "close_to_tray": True,
        }
        self._thread = None
        self._hwnd = None
        self._ready = threading.Event()
        self._started = False
        self._class_name = f"AscendMachineMonitorTray_{os.getpid()}_{id(self)}"
        self._hicons = {}
        self._taskbar_created_msg = 0
        self._wndproc_ref = None

    @property
    def active(self):
        return bool(self._started and self._hwnd)

    def start(self):
        if not IS_WINDOWS or self._thread is not None:
            return False
        self._ready.clear()
        self._thread = threading.Thread(target=self._run_loop, name="win-tray-icon", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=1.5)
        return self.active

    def update(self, tooltip=None, status_key=None, idle_count=None, floating_open=None, close_to_tray=None):
        if not IS_WINDOWS:
            return
        with self._lock:
            changed = False
            if tooltip is not None and tooltip != self._state["tooltip"]:
                self._state["tooltip"] = str(tooltip)[:120]
                changed = True
            if status_key is not None and status_key != self._state["status_key"]:
                self._state["status_key"] = status_key if status_key in _BADGE_COLORS else "unknown"
                changed = True
            if idle_count is not None:
                self._state["idle_count"] = max(0, int(idle_count))
            if floating_open is not None:
                self._state["floating_open"] = bool(floating_open)
            if close_to_tray is not None:
                self._state["close_to_tray"] = bool(close_to_tray)
            hwnd = self._hwnd
        if changed and hwnd:
            try:
                _user32.PostMessageW(hwnd, WM_TRAY_UPDATE, 0, 0)
            except Exception:
                pass

    def stop(self):
        if not IS_WINDOWS:
            return
        hwnd = self._hwnd
        if hwnd:
            try:
                _user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
            except Exception:
                pass
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.2)
        self._thread = None
        self._hwnd = None
        self._started = False

    def _get_hicon(self, status_key):
        key = status_key if status_key in _BADGE_COLORS else "unknown"
        hicon = self._hicons.get(key)
        if hicon:
            return hicon
        png = render_tray_icon_png(key)
        hicon = _user32.CreateIconFromResourceEx(png, len(png), True, 0x00030000, 32, 32, 0)
        if hicon:
            self._hicons[key] = hicon
        return hicon

    def _build_nid(self, hwnd):
        with self._lock:
            tip = self._state["tooltip"]
            status_key = self._state["status_key"]
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = WM_TRAY_CALLBACK
        nid.hIcon = self._get_hicon(status_key)
        nid.szTip = tip[:127]
        return nid

    def _show_context_menu(self, hwnd):
        with self._lock:
            idle_n = self._state["idle_count"]
            floating_open = self._state["floating_open"]
            close_to_tray = self._state["close_to_tray"]

        hmenu = _user32.CreatePopupMenu()
        if not hmenu:
            return
        try:
            _user32.AppendMenuW(hmenu, MF_STRING, CMD_SHOW, "显示主窗口")
            _user32.SetMenuDefaultItem(hmenu, CMD_SHOW, 0)
            _user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
            if idle_n > 0:
                _user32.AppendMenuW(hmenu, MF_STRING, CMD_COPY_IDLE, f"复制全部空闲 IP（{idle_n} 台）")
            else:
                _user32.AppendMenuW(hmenu, MF_STRING | MF_GRAYED, CMD_COPY_IDLE, "暂无空闲 IP 可复制")
            float_label = "关闭悬浮状态胶囊" if floating_open else "开启悬浮状态胶囊"
            _user32.AppendMenuW(hmenu, MF_STRING, CMD_TOGGLE_FLOATING, float_label)
            close_flags = MF_STRING | (MF_CHECKED if close_to_tray else 0)
            _user32.AppendMenuW(hmenu, close_flags, CMD_TOGGLE_CLOSE_TRAY, "点关闭 (×) 时隐藏到托盘")
            _user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
            _user32.AppendMenuW(hmenu, MF_STRING, CMD_EXIT, "退出监控程序")

            pt = wintypes.POINT()
            _user32.GetCursorPos(ctypes.byref(pt))
            _user32.SetForegroundWindow(hwnd)
            cmd = _user32.TrackPopupMenu(
                hmenu,
                TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_NONOTIFY | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                hwnd,
                None,
            )
            _user32.PostMessageW(hwnd, 0, 0, 0)
            if cmd == CMD_SHOW:
                self.action_queue.put("show")
            elif cmd == CMD_COPY_IDLE:
                self.action_queue.put("copy_idle_ips")
            elif cmd == CMD_TOGGLE_FLOATING:
                self.action_queue.put("toggle_floating")
            elif cmd == CMD_TOGGLE_CLOSE_TRAY:
                self.action_queue.put("toggle_close_to_tray")
            elif cmd == CMD_EXIT:
                self.action_queue.put("exit")
        finally:
            _user32.DestroyMenu(hmenu)

    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == WM_TRAY_CALLBACK:
            ev = lparam & 0xFFFF
            if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                self.action_queue.put("show")
                return 0
            if ev == WM_RBUTTONUP:
                self._show_context_menu(hwnd)
                return 0
        elif msg == WM_TRAY_UPDATE:
            nid = self._build_nid(hwnd)
            if not _shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid)):
                _shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))
            return 0
        elif self._taskbar_created_msg and msg == self._taskbar_created_msg:
            nid = self._build_nid(hwnd)
            _shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))
            return 0
        elif msg == WM_CLOSE:
            nid = NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
            nid.hWnd = hwnd
            nid.uID = 1
            _shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
            _user32.DestroyWindow(hwnd)
            return 0
        elif msg == WM_DESTROY:
            _user32.PostQuitMessage(0)
            return 0
        return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _run_loop(self):
        hinst = _kernel32.GetModuleHandleW(None)
        self._taskbar_created_msg = _user32.RegisterWindowMessageW("TaskbarCreated")
        self._wndproc_ref = WNDPROC(self._wndproc)

        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = self._class_name

        atom = _user32.RegisterClassExW(ctypes.byref(wc))
        if not atom:
            self._ready.set()
            return

        # Use a hidden top-level window (parent=None, without WS_VISIBLE) instead of
        # HWND_MESSAGE so Windows delivers the "TaskbarCreated" broadcast when
        # explorer.exe restarts and the tray icon recovers automatically.
        hwnd = _user32.CreateWindowExW(
            0, self._class_name, "AscendMonitorTray", 0,
            0, 0, 0, 0,
            None, None, hinst, None,
        )
        if not hwnd:
            _user32.UnregisterClassW(self._class_name, hinst)
            self._ready.set()
            return

        self._hwnd = hwnd
        nid = self._build_nid(hwnd)
        added = bool(_shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))
        self._started = added
        self._ready.set()
        if not added:
            _user32.DestroyWindow(hwnd)
            _user32.UnregisterClassW(self._class_name, hinst)
            self._hwnd = None
            return

        msg = wintypes.MSG()
        while _user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            _user32.TranslateMessage(ctypes.byref(msg))
            _user32.DispatchMessageW(ctypes.byref(msg))

        for hicon in list(self._hicons.values()):
            try:
                _user32.DestroyIcon(hicon)
            except Exception:
                pass
        self._hicons.clear()
        self._hwnd = None
        self._started = False
        try:
            _user32.UnregisterClassW(self._class_name, hinst)
        except Exception:
            pass
