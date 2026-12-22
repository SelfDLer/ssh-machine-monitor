import base64
import calendar
import concurrent.futures
import ctypes
import hashlib
import ipaddress
import os
from pathlib import Path
import queue
import re
import shlex
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from datetime import datetime, timedelta
from tkinter import filedialog, messagebox, ttk

if os.name == "nt":
    from ctypes import wintypes

import paramiko
import storage
import npu
import actions
import exclusive
import ssh_keys
from overview import summarize

IS_WINDOWS = os.name == "nt"
IS_MACOS = sys.platform == "darwin"
UI_FONT = "Microsoft YaHei UI" if IS_WINDOWS else ("PingFang SC" if IS_MACOS else "Noto Sans CJK SC")
MONO_FONT = "Consolas" if IS_WINDOWS else ("Menlo" if IS_MACOS else "DejaVu Sans Mono")
TERMINAL_MENU_LABEL = "打开 PowerShell 登录" if IS_WINDOWS else "打开终端登录"


def fingerprint(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


ERROR_ALREADY_EXISTS = 183
_CAFFEINATE_PROC = None


def acquire_single_instance_lock(name="Local\\AscendMachineMonitorSingleInstance"):
    if os.name != "nt":
        try:
            import fcntl
        except ImportError:
            return None
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or "instance")).strip("._") or "instance"
        try:
            lock_dir = storage.app_data_dir()
            lock_dir.mkdir(parents=True, exist_ok=True)
            lock_path = lock_dir / f".{safe_name}.lock"
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        except OSError:
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        except OSError:
            os.close(fd)
            return None
        return os.fdopen(fd, "r+")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.CreateMutexW(None, False, name)
    if not handle:
        return None
    if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(handle)
        return False
    return handle


def release_single_instance_lock(handle):
    if not handle:
        return
    if os.name != "nt":
        try:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        try:
            handle.close()
        except Exception:
            pass
        return
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(handle)
    except Exception:
        pass


ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001


def set_prevent_idle_sleep(enabled):
    global _CAFFEINATE_PROC
    if os.name != "nt":
        if sys.platform != "darwin":
            return False
        try:
            if enabled:
                if _CAFFEINATE_PROC is None or _CAFFEINATE_PROC.poll() is not None:
                    _CAFFEINATE_PROC = subprocess.Popen(
                        ["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                return True
            if _CAFFEINATE_PROC is not None:
                try:
                    _CAFFEINATE_PROC.terminate()
                    _CAFFEINATE_PROC.wait(timeout=2)
                except Exception:
                    try:
                        _CAFFEINATE_PROC.kill()
                    except Exception:
                        pass
                _CAFFEINATE_PROC = None
            return True
        except Exception:
            return False
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.SetThreadExecutionState.argtypes = [wintypes.DWORD]
        kernel32.SetThreadExecutionState.restype = wintypes.DWORD
        flags = (ES_CONTINUOUS | ES_SYSTEM_REQUIRED) if enabled else ES_CONTINUOUS
        return bool(kernel32.SetThreadExecutionState(flags))
    except Exception:
        return False


class Monitor:
    TERMINAL_MENU_LABEL = TERMINAL_MENU_LABEL

    def __init__(self, root):
        self.root = root
        root.title("Ascend 机器监控 v0.11.2")
        root.minsize(960, 620)
        root.configure(bg="#f3f6fa")
        self.center_window(root, 1280, 840)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", font=(UI_FONT, 10))
        style.configure("TFrame", background="#f3f6fa")
        style.configure("TLabel", background="#f3f6fa", foreground="#24354b")
        style.configure("TLabelframe", background="#f3f6fa", bordercolor="#cfdbe8")
        style.configure("TLabelframe.Label", background="#f3f6fa", foreground="#1f3b5c", font=(UI_FONT, 10, "bold"))
        style.configure("TCheckbutton", background="#f3f6fa", foreground="#24354b")
        style.map("TCheckbutton", background=[("active", "#f3f6fa")])
        style.configure("TRadiobutton", background="#f3f6fa", foreground="#24354b")
        style.map("TRadiobutton", background=[("active", "#f3f6fa")])
        style.configure("TMenubutton", padding=(10, 5), background="#ffffff", borderwidth=1)
        style.configure("Title.TLabel", font=(UI_FONT, 16, "bold"))
        style.configure("Summary.TLabel", foreground="#526b85")
        style.configure("TButton", padding=(12, 5), background="#ffffff", borderwidth=1)
        style.configure("Primary.TButton", background="#2463ba", foreground="white")
        style.map("Primary.TButton", background=[("active", "#174b94")])
        style.configure("Treeview", rowheight=30, background="white", fieldbackground="white", borderwidth=0)
        style.configure("Treeview.Heading", padding=7, background="#e8eef6", foreground="#52667f", relief="flat")
        style.map("Treeview", background=[("selected", "#dbeafe")], foreground=[("disabled", "#999999")])
        style.configure("TNotebook", background="#f3f6fa", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(14, 5), background="#e8eef6")
        style.map("TNotebook.Tab", background=[("selected", "#ffffff")])
        frame = ttk.Frame(root, padding=(16, 12, 16, 10))
        frame.pack(fill="both", expand=True)
        header = ttk.Frame(frame)
        header.pack(fill="x")
        ttk.Label(header, text="Ascend 机器监控", style="Title.TLabel").pack(side="left")
        ttk.Button(header, text="＋ 添加机器", style="Primary.TButton", command=self.new_machine).pack(side="right")
        summary_row = ttk.Frame(frame)
        summary_row.pack(fill="x", pady=(4, 6))
        self.summary = ttk.Label(summary_row, text="添加机器开始监控", style="Summary.TLabel")
        self.summary.pack(side="left")
        self.schedule_banner = ttk.Label(summary_row, text="", foreground="#ab5311")
        self.schedule_banner.pack(side="right")
        toolbar = ttk.Frame(frame)
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Label(toolbar, text="分组：").pack(side="left")
        self.group_var = tk.StringVar(value=storage.ALL_GROUP)
        self.group_selector = ttk.Combobox(toolbar, textvariable=self.group_var, state="readonly", width=18)
        self.group_selector.pack(side="left", padx=(2, 6))
        self.group_selector.bind("<<ComboboxSelected>>", self.on_group_selected)
        ttk.Button(toolbar, text="管理分组…", command=self.manage_groups_dialog).pack(side="left")
        self.group_monitor_hint = ttk.Label(toolbar, text="", foreground="#2463ba")
        self.group_monitor_hint.pack(side="left", padx=(10, 0))
        self.single_buttons = []
        for title, callback in [("编辑连接", self.edit), ("连接诊断", self.details)]:
            button = ttk.Button(toolbar, text=title, command=callback, state="disabled")
            button.pack(side="right", padx=(6, 0))
            self.single_buttons.append(button)
        self.selected_label = ttk.Label(toolbar, text="右键选中行操作", style="Summary.TLabel")
        self.selected_label.pack(side="right", padx=(0, 8))
        menu = tk.Menu(root, tearoff=False)
        menu.add_command(label=self.TERMINAL_MENU_LABEL, command=self.open_powershell_ssh, state="disabled")
        menu.add_command(label="重新连接", command=self.reconnect_selected)
        menu.add_command(label="设置所属分组…", command=self.set_groups_dialog)
        menu.add_command(label="管理 / 推送公钥…", command=self.manage_ssh_keys_dialog)
        menu.add_separator()
        menu.add_command(label="一键独占锁定…", command=self.exclusive_lock_dialog)
        menu.add_command(label="一键恢复解锁…", command=self.exclusive_restore_dialog, state="disabled")
        menu.add_command(label="设置定时恢复…", command=self.schedule_restore_dialog, state="disabled")
        menu.add_command(label="查看独占凭据与状态…", command=self.exclusive_info_dialog)
        menu.add_separator()
        menu.add_command(label="发送 wall 通知…", command=lambda: self.batch_dialog("wall"))
        menu.add_command(label="释放 host 页缓存…", command=lambda: self.batch_dialog("cache"))
        menu.add_separator()
        menu.add_command(label="结束 NPU 占用进程…", command=lambda: self.batch_dialog("kill"))
        menu.add_separator()
        menu.add_command(label="移除机器…", command=self.confirm_remove)
        self.operation_popup = menu
        self.action_busy = False
        select_hint = "左键拖动 / Cmd / Shift 多选，Cmd+A 全选" if IS_MACOS else "左键拖动 / Ctrl / Shift 多选，Ctrl+A 全选"
        ttk.Label(
            frame,
            text=f"自动刷新 · 10 秒  ｜  仅监控当前所选分组  ｜  右键选中行执行操作  ｜  {select_hint}  ｜  点击表头排序，拖动分隔线调高度",
            style="Summary.TLabel",
            anchor="w",
        ).pack(side="bottom", fill="x", pady=(6, 0))
        panes = ttk.Panedwindow(frame, orient="vertical")
        panes.pack(fill="both", expand=True)
        fleet = ttk.Frame(panes)
        detail = ttk.Frame(panes, padding=(0, 8, 0, 0))
        panes.add(fleet, weight=1)
        panes.add(detail, weight=1)
        self._column_labels = {
            "地址": "地址",
            "分组": "分组",
            "连接状态": "连接状态",
            "独占状态": "独占状态",
            "占用状态": "占用状态",
            "占用 NPU": "占用 / 总单元",
            "负载未归属": "负载未归属",
            "平均利用率": "平均利用率",
            "显存 GiB": "显存 GiB",
            "进程数": "进程数",
            "最近检测": "最近检测",
        }
        self.sort_column = "地址"
        self.sort_reverse = False
        self.table = self.make_table(fleet,
            tuple(self._column_labels.keys()),
            (145, 105, 112, 125, 115, 112, 92, 92, 122, 66, 84), 5, expand=True)
        self._update_sort_headings()
        self.table.configure(selectmode="extended")
        self._drag_anchor = None
        self._drag_from_empty = False
        self._drag_start_y = 0
        self._drag_active = False
        self._drag_ctrl = False
        self._drag_base_selection = ()
        self.table.bind("<<TreeviewSelect>>", self.render)
        self.table.bind("<ButtonPress-1>", self._on_table_b1_press)
        self.table.bind("<B1-Motion>", self._on_table_b1_drag)
        self.table.bind("<ButtonRelease-1>", self._on_table_b1_release)
        self.table.bind("<Double-1>", self.open_details)
        self.table.bind("<Control-a>", self.select_all)
        self.table.bind("<Control-A>", self.select_all)
        if IS_MACOS:
            self.table.bind("<Command-a>", self.select_all)
            self.table.bind("<Command-A>", self.select_all)
        self.table.bind("<Button-3>", self.open_context_menu)
        if IS_MACOS:
            self.table.bind("<Button-2>", self.open_context_menu)
            self.table.bind("<Control-Button-1>", self.open_context_menu)
        root.bind_all("<MouseWheel>", self._on_mousewheel)
        root.bind_all("<Shift-MouseWheel>", lambda e: self._on_mousewheel(e, horizontal=True))
        detail_head = ttk.Frame(detail)
        detail_head.pack(fill="x", pady=(0, 4))
        self.selection_title = ttk.Label(detail_head, text="选择机器查看资源", font=(UI_FONT, 11, "bold"))
        self.selection_title.pack(side="left", anchor="n")
        self.resource_status = ttk.Label(detail_head, text="", wraplength=900, style="Summary.TLabel")
        self.resource_status.pack(side="left", padx=(14, 0), anchor="n")
        detail.bind("<Configure>", lambda event: self.resource_status.configure(wraplength=max(260, event.width - 230)))
        self.detail_tabs = ttk.Notebook(detail)
        self.detail_tabs.pack(fill="both", expand=True)
        devices = ttk.Frame(self.detail_tabs)
        processes = ttk.Frame(self.detail_tabs)
        raw = ttk.Frame(self.detail_tabs)
        for page, title in [(devices, "NPU 设备"), (processes, "占用进程与目录"), (raw, "原始输出")]:
            self.detail_tabs.add(page, text=title)
        self.device_table = self.make_table(devices,
            ("NPU", "型号", "状态", "健康", "利用率 %", "显存 MB", "温度 °C", "功耗 W"),
            (65, 130, 175, 65, 85, 150, 80, 90), 5, expand=True)
        self.process_panes = ttk.Panedwindow(processes, orient="vertical")
        self.process_panes.pack(fill="both", expand=True)
        proc_table_pane = ttk.Frame(self.process_panes)
        self.process_table = self.make_table(proc_table_pane,
            ("NPU", "PID", "进程名", "显存 MB", "工作目录"), (60, 85, 160, 90, 500), 4, expand=True)
        self.process_table_container = proc_table_pane
        self.process_panes.add(proc_table_pane, weight=1)
        for fixed_col in ("NPU", "PID", "进程名", "显存 MB"):
            self.process_table.column(fixed_col, stretch=False)
        self.process_table.column("工作目录", anchor="w", stretch=True)
        self.process_table.heading("工作目录", anchor="w")
        self.process_table.bind("<<TreeviewSelect>>", self.show_process)
        self.process_table.bind("<Button-1>", self._on_process_table_click)
        self.process_table.bind("<Double-1>", self._on_process_table_double_click)
        self.process_table.bind("<Escape>", lambda _e: self.hide_process_details())

        self.process_details_card = tk.Frame(self.process_panes, bg="#cfdbe8", bd=0, padx=1, pady=1)
        card_inner = tk.Frame(self.process_details_card, bg="#ffffff")
        card_inner.pack(fill="both", expand=True)
        card_grip = tk.Frame(card_inner, bg="#d7e4f4", height=4, cursor="sb_v_double_arrow")
        card_grip.pack(fill="x")
        card_header = tk.Frame(card_inner, bg="#edf3fb", padx=8, pady=4, cursor="sb_v_double_arrow")
        card_header.pack(fill="x")
        card_grip_icon = tk.Label(
            card_header, text="⋮⋮", bg="#edf3fb", fg="#7b96b8",
            font=(UI_FONT, 9, "bold"), cursor="sb_v_double_arrow", padx=2,
        )
        card_grip_icon.pack(side="left")
        self.process_details_title = tk.Label(
            card_header, text="", bg="#edf3fb", fg="#153f75",
            font=(UI_FONT, 9, "bold"), anchor="w", cursor="sb_v_double_arrow",
        )
        self.process_details_title.pack(side="left", fill="x", expand=True, padx=(4, 8))
        tk.Button(
            card_header, text="收起 ✕", command=self.hide_process_details,
            bg="#edf3fb", fg="#526b85", activebackground="#dce8f8", activeforeground="#153f75",
            relief="flat", borderwidth=0, cursor="hand2", font=(UI_FONT, 9), padx=6, pady=0,
        ).pack(side="right")
        tk.Button(
            card_header, text="大窗查看 ↗", command=self.open_process_detail_dialog,
            bg="#edf3fb", fg="#2463ba", activebackground="#dce8f8", activeforeground="#153f75",
            relief="flat", borderwidth=0, cursor="hand2", font=(UI_FONT, 9), padx=6, pady=0,
        ).pack(side="right", padx=(0, 2))
        self.process_copy_btn = tk.Button(
            card_header, text="复制", command=self.copy_process_details,
            bg="#edf3fb", fg="#526b85", activebackground="#dce8f8", activeforeground="#153f75",
            relief="flat", borderwidth=0, cursor="hand2", font=(UI_FONT, 9), padx=6, pady=0,
        )
        self.process_copy_btn.pack(side="right", padx=(0, 2))
        for drag_widget in (card_grip, card_header, card_grip_icon, self.process_details_title):
            drag_widget.bind("<ButtonPress-1>", self._on_process_header_press)
            drag_widget.bind("<B1-Motion>", self._on_process_header_drag)
            drag_widget.bind("<ButtonRelease-1>", self._on_process_header_release)
        self.process_panes.bind("<ButtonRelease-1>", self._on_process_panes_release)

        card_body = tk.Frame(card_inner, bg="#ffffff", padx=10, pady=5)
        card_body.pack(fill="both", expand=True)
        self.process_details = tk.Text(
            card_body, height=1, wrap="char",
            font=(UI_FONT, 9), bg="#ffffff", fg="#1f2937",
            relief="flat", borderwidth=0, highlightthickness=0,
            tabs=("82",), spacing1=1, spacing3=2,
        )
        self.process_details_scroll = ttk.Scrollbar(card_body, orient="vertical", command=self.process_details.yview)

        def _sync_details_scroll(first, last):
            self.process_details_scroll.set(first, last)
            if float(first) <= 0.0 and float(last) >= 1.0:
                if self.process_details_scroll.winfo_manager():
                    self.process_details_scroll.pack_forget()
            elif not self.process_details_scroll.winfo_manager():
                self.process_details_scroll.pack(side="right", fill="y", before=self.process_details)

        self.process_details.configure(yscrollcommand=_sync_details_scroll, state="disabled")
        self.process_details.pack(side="left", fill="both", expand=True)
        self._configure_process_detail_tags(self.process_details)
        self._process_details_visible = False
        self._process_details_height = None
        self._proc_sash_after_id = None
        self._proc_sash_drag_y = None
        self._proc_sash_drag_start = 0
        self._current_process = None
        self.raw_text = tk.Text(raw, wrap="none", font=(MONO_FONT, 10), bg="#142338", fg="#d8e8fa", height=8)
        raw_vscroll = ttk.Scrollbar(raw, orient="vertical", command=self.raw_text.yview)
        raw_vscroll.pack(side="right", fill="y")
        raw_scroll = ttk.Scrollbar(raw, orient="horizontal", command=self.raw_text.xview)
        raw_scroll.pack(side="bottom", fill="x")
        self.raw_text.pack(fill="both", expand=True)
        self.raw_text.configure(yscrollcommand=raw_vscroll.set, xscrollcommand=raw_scroll.set, state="disabled")
        self.entry_window = tk.Toplevel(root)
        self.entry_window.withdraw()
        self.entry_window.title("机器连接")
        self.entry_window.configure(bg="#f3f6fa")
        self.entry_window.resizable(False, False)
        self.entry_window.transient(root)
        self.entry_window.protocol("WM_DELETE_WINDOW", self.entry_window.withdraw)
        self.entry_window.bind("<Escape>", lambda _e: self.entry_window.withdraw())
        form = ttk.Frame(self.entry_window, padding=24)
        form.pack(fill="both", expand=True)
        form.columnconfigure(1, weight=1)
        self.fields = []
        for i, (label, value) in enumerate([("机器 IP", ""), ("SSH 端口", "22"), ("用户名", "root"), ("密码", "")]):
            ttk.Label(form, text=label).grid(row=i, column=0, sticky="w", padx=(0, 14), pady=8)
            entry = ttk.Entry(form, width=28, show="*" if i == 3 else "")
            entry.insert(0, value)
            entry.bind("<Return>", lambda _e: self.add())
            entry.grid(row=i, column=1, sticky="ew", pady=8)
            self.fields.append(entry)
        ttk.Label(form, text="SSH 私钥（可选）").grid(row=4, column=0, sticky="w", padx=(0, 14), pady=(8, 4))
        key_row = ttk.Frame(form)
        key_row.grid(row=4, column=1, sticky="ew", pady=(8, 4))
        self.ssh_key_var = tk.StringVar(value="")
        self._entry_key_display_map = {}
        self._entry_last_resolved_key = ""
        self._entry_is_locked = False
        self._entry_suppress_auto_check = False
        self.ssh_key_combo = ttk.Combobox(key_row, textvariable=self.ssh_key_var, width=22)
        self.ssh_key_combo.pack(side="left", fill="x", expand=True)
        ttk.Button(key_row, text="浏览…", command=self._browse_entry_ssh_key).pack(side="left", padx=(6, 0))
        self.detect_key_btn = ttk.Button(key_row, text="检测可用", command=self._detect_entry_ssh_keys)
        self.detect_key_btn.pack(side="left", padx=(6, 0))
        self.auto_push_key_var = tk.BooleanVar(value=False)
        self.auto_push_key_check = ttk.Checkbutton(
            form,
            text="首次连接先用密码登录，自动追加公钥到远端（去重、不覆盖他人）",
            variable=self.auto_push_key_var,
            state="disabled",
        )
        self.auto_push_key_check.grid(row=5, column=1, sticky="w", pady=(0, 2))
        self.ssh_key_var.trace_add("write", self._on_entry_ssh_key_changed)
        self.entry_key_status = ttk.Label(
            form,
            text="留空仅用密码；指定私钥后首次密码登录会自动追加公钥，后续优先免密（独占锁定时仍用独占密钥）",
            style="Summary.TLabel",
            wraplength=400,
        )
        self.entry_key_status.grid(row=6, column=1, sticky="w", pady=(0, 4))
        ttk.Label(form, text="所属分组").grid(row=7, column=0, sticky="w", padx=(0, 14), pady=(8, 4))
        self.groups_entry = ttk.Entry(form, width=28)
        self.groups_entry.bind("<Return>", lambda _e: self.add())
        self.groups_entry.grid(row=7, column=1, sticky="ew", pady=(8, 4))
        ttk.Label(form, text="多个分组用逗号分隔（可同时属于多个组），留空为未分组", style="Summary.TLabel").grid(
            row=8, column=1, sticky="w", pady=(0, 4)
        )
        self.entry_group_chips = ttk.Frame(form)
        self.entry_group_chips.grid(row=9, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        self.edit_lock_hint = ttk.Label(form, text="", foreground="#b91c1c", wraplength=460)
        self.edit_lock_hint.grid(row=10, column=0, columnspan=2, sticky="w", pady=(0, 4))
        btn_row = ttk.Frame(form)
        btn_row.grid(row=11, column=0, columnspan=2, sticky="ew", pady=(10, 8))
        ttk.Button(btn_row, text="取消", command=self.entry_window.withdraw).pack(side="left")
        ttk.Button(btn_row, text="保存并连接", style="Primary.TButton", command=self.add).pack(side="right")
        cred_hint = (
            "密码使用当前 Windows 账户加密保存"
            if IS_WINDOWS
            else ("密码使用当前 macOS 钥匙串加密保存" if IS_MACOS else "密码使用本地加密密钥保存")
        )
        ttk.Label(form, text=cred_hint, style="Summary.TLabel").grid(row=12, columnspan=2, pady=(2, 0))
        self.targets = {}
        self.events = queue.Queue()
        self._auto_restore_queue = queue.Queue()
        self._auto_restore_running = False
        self._sleep_prevented = False
        self._last_schedule_notice = ""
        self.sequence = 0
        self.editing = None
        self.defined_groups = []
        self.active_group = storage.ALL_GROUP
        self._group_display_map = {}
        try:
            loaded_rows = storage.load()
        except Exception as exc:
            loaded_rows = []
            account_hint = "Windows 账户" if IS_WINDOWS else ("macOS 钥匙串" if IS_MACOS else "本地加密密钥")
            messagebox.showerror("读取保存信息失败", f"无法恢复机器信息，请检查配置文件或 {account_hint}。\n{exc}")
        if loaded_rows:
            group_meta = storage.load_groups()
            self.defined_groups = list(group_meta.get("groups", []))
            self.active_group = group_meta.get("active_group", storage.ALL_GROUP)
        for row in loaded_rows:
            for g in storage.normalize_groups(row.get("groups")):
                if g not in self.defined_groups:
                    self.defined_groups.append(g)
        if self.active_group not in storage.RESERVED_GROUPS and self.active_group not in self.defined_groups:
            self.active_group = storage.ALL_GROUP
        startup_now = datetime.now().astimezone()
        has_missed_schedules = False
        for row in loaded_rows:
            info = row.get("exclusive")
            if info and info.get("auto_restore_at"):
                scheduled_dt = exclusive.parse_iso_datetime(info.get("auto_restore_at"))
                if scheduled_dt is not None and scheduled_dt <= startup_now:
                    row["auto_restore_missed"] = True
                    has_missed_schedules = True
            self.insert(row)
        self.refresh_group_selector()
        self._sync_sleep_prevention()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        if has_missed_schedules:
            root.after(450, self._notify_missed_schedules)
        root.after(100, self.tick)

    def on_close(self):
        if getattr(self, "_proc_sash_after_id", None):
            try:
                self.root.after_cancel(self._proc_sash_after_id)
            except tk.TclError:
                pass
            self._proc_sash_after_id = None
        if self._sleep_prevented:
            set_prevent_idle_sleep(False)
            self._sleep_prevented = False
        self.root.destroy()

    def center_window(self, window, width, height, parent=None, fit_content=False):
        window.update_idletasks()
        screen_w = max(window.winfo_screenwidth(), 800)
        screen_h = max(window.winfo_screenheight(), 600)
        if fit_content:
            width = max(width, window.winfo_reqwidth() + 16)
            height = max(height, window.winfo_reqheight() + 16)
        w = min(width, max(screen_w - 48, 400))
        h = min(height, max(screen_h - 80, 340))
        if parent is not None and parent.winfo_viewable() and parent.winfo_width() > 1 and parent.winfo_height() > 1:
            x = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
            y = parent.winfo_rooty() + (parent.winfo_height() - h) // 2
        else:
            x = (screen_w - w) // 2
            y = (screen_h - h) // 2
        x = max(16, min(x, screen_w - w - 16))
        y = max(16, min(y, screen_h - h - 48))
        window.geometry(f"{w}x{h}+{x}+{y}")

    def make_dialog(self, title, width, height, min_w=None, min_h=None):
        dialog = tk.Toplevel(self.root)
        dialog.withdraw()
        dialog.title(title)
        dialog.configure(bg="#f3f6fa")
        if min_w and min_h:
            dialog.minsize(min_w, min_h)
        dialog.transient(self.root)
        return dialog

    def show_dialog(self, dialog, width, height, modal=True):
        self.center_window(dialog, width, height, parent=self.root, fit_content=True)
        dialog.deiconify()
        dialog.lift()
        dialog.focus_force()
        if modal and self.root.winfo_viewable():
            try:
                dialog.grab_set()
            except tk.TclError:
                pass

    def make_scrolled_text(self, parent, height=5, **kwargs):
        wrap_frame = ttk.Frame(parent)
        text = tk.Text(wrap_frame, height=height, **kwargs)
        scroll = ttk.Scrollbar(wrap_frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)
        return wrap_frame, text

    def _on_mousewheel(self, event, horizontal=False):
        delta = getattr(event, "delta", 0)
        if not delta:
            return None
        try:
            target = event.widget.winfo_containing(event.x_root, event.y_root)
        except Exception:
            target = None
        if target is None:
            target = event.widget
        if target is None:
            return None
        if isinstance(target, (ttk.Combobox, ttk.Spinbox)) or "popdown" in str(target).lower():
            return None

        if IS_MACOS and abs(delta) < 120:
            step = -int(delta)
            scroll_units = lambda widget: step
        else:
            step = -int(delta / 120) if abs(delta) >= 120 else (-1 if delta > 0 else 1)
            scroll_units = lambda widget: step * (2 if isinstance(widget, tk.Canvas) else 3)
        cur = target
        while cur is not None:
            if isinstance(cur, (ttk.Combobox, ttk.Spinbox)) or "popdown" in str(cur).lower():
                return None
            if isinstance(cur, (ttk.Treeview, tk.Listbox, tk.Text, tk.Canvas)):
                try:
                    if horizontal:
                        first, last = cur.xview()
                        if last - first < 0.9999:
                            cur.xview_scroll(step if (IS_MACOS and abs(delta) < 120) else step * 3, "units")
                            return "break"
                    else:
                        if isinstance(cur, tk.Canvas) and not cur.cget("scrollregion"):
                            pass
                        else:
                            first, last = cur.yview()
                            if last - first < 0.9999:
                                cur.yview_scroll(scroll_units(cur), "units")
                                return "break"
                except tk.TclError:
                    pass
            if isinstance(cur, (tk.Tk, tk.Toplevel)):
                break
            cur = getattr(cur, "master", None)
        return None

    def _on_table_b1_press(self, event):
        self._drag_anchor = None
        self._drag_from_empty = False
        self._drag_active = False
        self._drag_ctrl = False
        self._drag_base_selection = ()
        region = self.table.identify_region(event.x, event.y)
        if region in ("heading", "separator"):
            return None
        if event.state & 0x0001:
            return None
        row_id = self.table.identify_row(event.y)
        self._drag_start_y = event.y
        self._drag_ctrl = bool(event.state & (0x0008 | 0x0004))
        self._drag_base_selection = tuple(self.table.selection()) if self._drag_ctrl else ()
        if region in ("cell", "tree") and row_id:
            self._drag_anchor = row_id
            return None
        # Clicked empty space inside the table body: clear selection (unless Ctrl held) and allow drag-select from here.
        self._drag_from_empty = True
        if not self._drag_ctrl and self.table.selection():
            self.table.selection_remove(*self.table.selection())
            self.table.focus("")
            self.render()
        return "break"

    def _rows_overlapping_band(self, y_lo, y_hi):
        overlapping = []
        for cid in self.table.get_children():
            box = self.table.bbox(cid)
            if not box:
                continue
            row_top = box[1]
            row_bottom = box[1] + box[3]
            if row_bottom >= y_lo and row_top <= y_hi:
                overlapping.append(cid)
        return overlapping

    def _on_table_b1_drag(self, event):
        if not self._drag_anchor and not self._drag_from_empty:
            return None
        children = self.table.get_children()
        if not children:
            return None

        if self._drag_from_empty:
            if abs(event.y - self._drag_start_y) < 4 and not self._drag_active:
                return "break"
            self._drag_active = True
            row_id = self.table.identify_row(event.y)
            y_lo = min(self._drag_start_y, event.y)
            y_hi = max(self._drag_start_y, event.y)
            overlapping = self._rows_overlapping_band(y_lo, y_hi)
            if self._drag_anchor is None:
                if overlapping:
                    self._drag_anchor = overlapping[-1] if event.y <= self._drag_start_y else overlapping[0]
                elif row_id:
                    self._drag_anchor = row_id
            if not row_id:
                height = self.table.winfo_height()
                if event.y < 28:
                    self.table.yview_scroll(-1, "units")
                    row_id = self.table.identify_row(30) or children[0]
                elif height > 0 and event.y >= height - 4 and self._drag_anchor is not None and event.y > self._drag_start_y:
                    self.table.yview_scroll(1, "units")
                    row_id = self.table.identify_row(max(30, height - 10)) or children[-1]
                elif not overlapping:
                    if tuple(self.table.selection()) != self._drag_base_selection:
                        self.table.selection_set(self._drag_base_selection)
                    return "break"
                else:
                    row_id = overlapping[0] if event.y <= self._drag_start_y else overlapping[-1]
            if not self._drag_anchor or self._drag_anchor not in children or not row_id or row_id not in children:
                return "break"
        else:
            if self._drag_anchor not in children:
                return None
            row_id = self.table.identify_row(event.y)
            if not row_id:
                height = self.table.winfo_height()
                if event.y < 28:
                    self.table.yview_scroll(-1, "units")
                    row_id = self.table.identify_row(30) or children[0]
                elif height > 0 and event.y >= height - 4:
                    self.table.yview_scroll(1, "units")
                    row_id = self.table.identify_row(max(30, height - 10)) or children[-1]
                else:
                    return "break" if self._drag_active else None
            if not self._drag_active:
                if row_id == self._drag_anchor and abs(event.y - self._drag_start_y) < 6:
                    return None
                self._drag_active = True

        anchor_idx = children.index(self._drag_anchor)
        target_idx = children.index(row_id)
        lo, hi = (anchor_idx, target_idx) if anchor_idx <= target_idx else (target_idx, anchor_idx)
        dragged = list(children[lo : hi + 1])
        if self._drag_ctrl:
            merged = list(self._drag_base_selection)
            seen = set(merged)
            for item in dragged:
                if item not in seen:
                    seen.add(item)
                    merged.append(item)
            new_selection = tuple(merged)
        else:
            new_selection = tuple(dragged)
        if tuple(self.table.selection()) != new_selection:
            self.table.selection_set(new_selection)
        self.table.focus(row_id)
        self.table.see(row_id)
        return "break"

    def _on_table_b1_release(self, event):
        self._drag_anchor = None
        self._drag_from_empty = False
        self._drag_active = False
        self._drag_ctrl = False
        self._drag_base_selection = ()
        return None

    def open_context_menu(self, event):
        row_id = self.table.identify_row(event.y)
        if not row_id:
            return
        if row_id not in self.table.selection():
            self.table.selection_set(row_id)
            self.table.focus(row_id)
            self.render()
        try:
            self.operation_popup.tk_popup(event.x_root, event.y_root)
        finally:
            self.operation_popup.grab_release()

    def select_all(self, event=None):
        self.table.selection_set(self.table.get_children())
        return "break"

    def all_group_names(self):
        names = list(self.defined_groups)
        seen = set(names)
        for row in self.targets.values():
            for group in row.get("groups", ()):
                if group not in seen:
                    seen.add(group)
                    names.append(group)
        names.sort(key=storage.group_sort_key)
        return names

    def is_in_active_group(self, row):
        if self.active_group == storage.ALL_GROUP:
            return True
        groups = row.get("groups", ())
        if self.active_group == storage.UNGROUPED_GROUP:
            return len(groups) == 0
        return self.active_group in groups

    def target_sort_key(self, row):
        ip, port, user = row["target"]
        try:
            parsed = ipaddress.ip_address(ip)
            return (0, parsed.version, int(parsed), int(port), user)
        except ValueError:
            return (1, 0, str(ip), int(port), user)

    def row_status_summary(self, row):
        values = list(summarize(row.get("resources")))
        if values[0] == "未知" and row.get("connection_status") == "连接成功":
            resource_status = row.get("resource_status", "")
            if resource_status.startswith("NPU 采集超时"):
                values[0] = "采集超时"
            elif resource_status.startswith("NPU 采集"):
                values[0] = "采集异常"
        if values[0] in ("驱动卡死", "采集异常", "采集超时"):
            tag = "error"
        elif values[0].startswith(("有进程占用", "有负载")) or "异常" in values[0]:
            tag = "busy"
        elif values[0] == "未知":
            tag = "unknown"
        else:
            tag = "ok"
        return tuple(values), tag

    def column_sort_value(self, row, column):
        values, _ = self.row_status_summary(row)
        if column == "分组":
            groups = row.get("groups", ())
            return (bool(groups), self.format_groups(row))
        if column == "连接状态":
            status = row.get("display_status") or ("已暂停" if row.get("paused") else "等待连接")
            return (True, status)
        if column == "独占状态":
            label = self.exclusive_label(row)
            if label.startswith("已独占"):
                rank = 0
            elif label.startswith("待恢复"):
                rank = 1
            else:
                rank = 2
            return (True, rank)
        if column == "占用状态":
            base = values[0].split(" · ")[0]
            rank = {
                "驱动卡死": 0,
                "采集异常": 1,
                "采集超时": 2,
                "有进程占用": 3,
                "有负载": 4,
                "未发现占用": 5,
                "未知": 6,
            }.get(base, 7)
            return (base != "未知", rank)
        if column == "占用 NPU":
            parts = values[1].split("/")
            if len(parts) == 2 and parts[0].strip().isdigit() and parts[1].strip().isdigit():
                return (True, (int(parts[0].strip()), int(parts[1].strip())))
            return (False, (-1, -1))
        if column == "负载未归属":
            if values[2].isdigit():
                return (True, int(values[2]))
            return (False, -1)
        if column == "平均利用率":
            if values[3].endswith("%"):
                try:
                    return (True, float(values[3][:-1]))
                except ValueError:
                    pass
            return (False, -1.0)
        if column == "显存 GiB":
            parts = values[4].split("/")
            if len(parts) == 2:
                try:
                    return (True, (float(parts[0].strip()), float(parts[1].strip())))
                except ValueError:
                    pass
            return (False, (-1.0, -1.0))
        if column == "进程数":
            if values[5].isdigit():
                return (True, int(values[5]))
            return (False, -1)
        if column == "最近检测":
            checked = row.get("last_checked", "—")
            return (checked != "—", checked)
        return (True, self.target_sort_key(row))

    def _update_sort_headings(self):
        for col, label in self._column_labels.items():
            arrow = ""
            if col == self.sort_column:
                arrow = " ▼" if self.sort_reverse else " ▲"
            self.table.heading(col, text=label + arrow, anchor="center", command=lambda c=col: self.sort_by_column(c))

    def sort_by_column(self, column):
        if column not in self._column_labels:
            return
        numeric_desc_first = {"占用 NPU", "负载未归属", "平均利用率", "显存 GiB", "进程数"}
        if self.sort_column == column:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = column
            self.sort_reverse = column in numeric_desc_first
        self._update_sort_headings()
        for idx, (ident, _row) in enumerate(self.visible_items()):
            if self.table.exists(ident):
                self.table.move(ident, "", idx)

    def visible_items(self):
        items = [(ident, row) for ident, row in self.targets.items() if self.is_in_active_group(row)]
        if self.sort_column == "地址":
            items.sort(key=lambda pair: self.target_sort_key(pair[1]), reverse=self.sort_reverse)
            return items
        present = []
        missing = []
        for ident, row in items:
            has_val, primary = self.column_sort_value(row, self.sort_column)
            bucket = present if has_val else missing
            bucket.append((primary, self.target_sort_key(row), ident, row))
        present.sort(key=lambda item: item[1])
        present.sort(key=lambda item: item[0], reverse=self.sort_reverse)
        missing.sort(key=lambda item: item[1])
        return [(ident, row) for _, _, ident, row in present] + [(ident, row) for _, _, ident, row in missing]

    def format_groups(self, row):
        groups = row.get("groups", ())
        return ", ".join(groups) if groups else "—"

    def persist_groups(self):
        try:
            storage.save_groups(self.all_group_names(), self.active_group)
        except Exception as exc:
            messagebox.showerror("保存分组失败", f"分组配置尚未保存到磁盘。\n{exc}")

    def refresh_group_selector(self):
        all_names = self.all_group_names()
        self.defined_groups = all_names
        if self.active_group not in storage.RESERVED_GROUPS and self.active_group not in all_names:
            self.active_group = storage.ALL_GROUP
        options = []
        mapping = {}
        total = len(self.targets)
        all_label = f"{storage.ALL_GROUP} ({total})"
        options.append(all_label)
        mapping[all_label] = storage.ALL_GROUP
        active_label = all_label
        for name in all_names:
            count = sum(name in row.get("groups", ()) for row in self.targets.values())
            label = f"{name} ({count})"
            options.append(label)
            mapping[label] = name
            if name == self.active_group:
                active_label = label
        ungrouped_count = sum(not row.get("groups") for row in self.targets.values())
        if ungrouped_count or self.active_group == storage.UNGROUPED_GROUP:
            ungrouped_label = f"{storage.UNGROUPED_GROUP} ({ungrouped_count})"
            options.append(ungrouped_label)
            mapping[ungrouped_label] = storage.UNGROUPED_GROUP
            if self.active_group == storage.UNGROUPED_GROUP:
                active_label = ungrouped_label
        self._group_display_map = mapping
        self.group_selector.configure(values=options)
        self.group_var.set(active_label)
        if self.active_group == storage.ALL_GROUP:
            self.group_monitor_hint.configure(text="")
        else:
            hidden = total - len(self.visible_items())
            hint = f"仅监控「{self.active_group}」分组"
            if hidden > 0:
                hint += f"（其余 {hidden} 台已暂停后台监控）"
            self.group_monitor_hint.configure(text=hint)

    def on_group_selected(self, event=None):
        chosen = self._group_display_map.get(self.group_var.get(), storage.ALL_GROUP)
        self.switch_group(chosen)

    def switch_group(self, group_name):
        if group_name not in storage.RESERVED_GROUPS and group_name not in self.all_group_names():
            group_name = storage.ALL_GROUP
        self.active_group = group_name
        for ident, row in self.targets.items():
            if self.is_in_active_group(row):
                if not row["paused"] and not row["in_flight"] and not row.get("exclusive_busy"):
                    row["due"] = 0
            else:
                row["due"] = float("inf")
        self.persist_groups()
        self.rebuild_table(keep_selection=True)

    def _insert_table_row(self, ident, row, index="end"):
        ip, port, _user = row["target"]
        address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        status_text = row.get("display_status") or ("已暂停" if row["paused"] else "等待连接")
        last_checked = row.get("last_checked", "—")
        self.table.insert("", index, iid=ident, values=(
            address,
            self.format_groups(row),
            status_text,
            self.exclusive_label(row),
            "未知", "—", "—", "—", "—", "—",
            last_checked,
        ))

    def rebuild_table(self, keep_selection=True):
        previous_selection = list(self.table.selection()) if keep_selection else []
        self.table.delete(*self.table.get_children())
        visible = self.visible_items()
        visible_ids = [ident for ident, _ in visible]
        for ident, row in visible:
            self._insert_table_row(ident, row)
        retained = [ident for ident in previous_selection if ident in visible_ids]
        if retained:
            self.table.selection_set(retained)
            self.table.focus(retained[0])
        elif visible_ids:
            self.table.selection_set(visible_ids[0])
            self.table.focus(visible_ids[0])
        self.refresh_group_selector()
        self.render()

    def _refresh_entry_group_chips(self):
        for child in self.entry_group_chips.winfo_children():
            child.destroy()
        names = self.all_group_names()
        if not names:
            return
        ttk.Label(self.entry_group_chips, text="快速切换已有分组：", style="Summary.TLabel").pack(anchor="w", pady=(0, 4))
        chips_wrap = ttk.Frame(self.entry_group_chips)
        chips_wrap.pack(fill="x")
        current = set(storage.normalize_groups(self.groups_entry.get()))
        for idx, name in enumerate(names):
            var = tk.BooleanVar(value=name in current)

            def toggle(group_name=name, state_var=var):
                selected = storage.normalize_groups(self.groups_entry.get())
                if state_var.get():
                    if group_name not in selected:
                        selected.append(group_name)
                else:
                    selected = [item for item in selected if item != group_name]
                self.groups_entry.delete(0, tk.END)
                self.groups_entry.insert(0, ", ".join(selected))

            chk = ttk.Checkbutton(chips_wrap, text=name, variable=var, command=toggle)
            chk.grid(row=idx // 4, column=idx % 4, sticky="w", padx=(0, 10), pady=2)

    def set_groups_dialog(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        dialog = self.make_dialog("设置所属分组", 580, 500, min_w=500, min_h=420)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        ttk.Label(container, text=f"已选机器 · {len(selected)} 台", font=(UI_FONT, 12, "bold")).pack(anchor="w")
        preview = ", ".join(f"{self.targets[ident]['target'][0]}:{self.targets[ident]['target'][1]}" for ident in selected[:5])
        if len(selected) > 5:
            preview += f" 等共 {len(selected)} 台"
        ttk.Label(container, text=preview, style="Summary.TLabel", wraplength=520).pack(anchor="w", pady=(2, 10))

        mode_var = tk.StringVar(value="replace" if len(selected) == 1 else "add")
        mode_frame = ttk.LabelFrame(container, text="应用方式", padding=8)
        mode_frame.pack(fill="x", pady=(0, 10))
        ttk.Radiobutton(mode_frame, text="设为勾选的分组（覆盖原分组）", variable=mode_var, value="replace").pack(anchor="w")
        ttk.Radiobutton(mode_frame, text="添加到勾选的分组（保留原有其他分组）", variable=mode_var, value="add").pack(anchor="w")
        ttk.Radiobutton(mode_frame, text="从勾选的分组中移除", variable=mode_var, value="remove").pack(anchor="w")

        add_frame = ttk.Frame(container)
        add_frame.pack(fill="x", pady=(0, 8))
        ttk.Label(add_frame, text="新建分组：").pack(side="left")
        new_group_var = tk.StringVar()
        new_group_entry = ttk.Entry(add_frame, textvariable=new_group_var)
        new_group_entry.pack(side="left", fill="x", expand=True, padx=(6, 6))

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Button(bottom, text="取消", command=dialog.destroy).pack(side="right", padx=(8, 0))

        list_frame = ttk.LabelFrame(container, text="选择分组（每台机器可同时属于多个组）", padding=8)
        list_frame.pack(fill="both", expand=True)

        canvas = tk.Canvas(list_frame, bg="#f3f6fa", highlightthickness=0, height=150, yscrollincrement=20)
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=canvas.yview)
        checks_holder = ttk.Frame(canvas)
        checks_holder.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=checks_holder, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        group_vars = {}
        known_groups = list(self.all_group_names())

        def render_checks():
            for child in checks_holder.winfo_children():
                child.destroy()
            if not known_groups:
                ttk.Label(checks_holder, text="暂无自定义分组，可在上方输入新组名并点击「添加」。", style="Summary.TLabel").pack(anchor="w", pady=6)
                return
            for name in known_groups:
                if name not in group_vars:
                    member_count = sum(name in self.targets[ident].get("groups", ()) for ident in selected)
                    initial = (member_count == len(selected)) if len(selected) == 1 else False
                    group_vars[name] = tk.BooleanVar(value=initial)
                member_count = sum(name in self.targets[ident].get("groups", ()) for ident in selected)
                suffix = f"  （当前选中已有 {member_count}/{len(selected)} 台在此组）" if len(selected) > 1 and member_count else ""
                ttk.Checkbutton(checks_holder, text=name + suffix, variable=group_vars[name]).pack(anchor="w", pady=2)

        def create_inline_group(_event=None):
            raw = new_group_var.get().strip()
            if not raw:
                return
            if raw in storage.RESERVED_GROUPS:
                messagebox.showerror("分组名无效", f"「{raw}」为系统保留名称，请换一个名称。", parent=dialog)
                return
            added = storage.normalize_groups(raw)
            if not added:
                messagebox.showerror("分组名无效", "请输入有效的分组名称。", parent=dialog)
                return
            for name in added:
                if name not in known_groups:
                    known_groups.append(name)
                group_vars[name] = tk.BooleanVar(value=True)
            known_groups.sort(key=storage.group_sort_key)
            new_group_var.set("")
            render_checks()

        ttk.Button(add_frame, text="添加", command=create_inline_group).pack(side="right")
        new_group_entry.bind("<Return>", create_inline_group)
        render_checks()

        def apply_groups():
            if new_group_var.get().strip():
                create_inline_group()
            chosen = [name for name in known_groups if group_vars.get(name) and group_vars[name].get()]
            mode = mode_var.get()
            for name in known_groups:
                if name not in self.defined_groups:
                    self.defined_groups.append(name)
            for ident in selected:
                row = self.targets.get(ident)
                if row is None:
                    continue
                current = list(row.get("groups", ()))
                if mode == "replace":
                    updated = list(chosen)
                elif mode == "add":
                    updated = storage.normalize_groups(current + chosen)
                else:
                    remove_set = set(chosen)
                    updated = [g for g in current if g not in remove_set]
                row["groups"] = updated
                if self.is_in_active_group(row):
                    if not row["paused"] and not row["in_flight"] and not row.get("exclusive_busy"):
                        row["due"] = min(row.get("due", 0), 0)
                else:
                    row["due"] = float("inf")
            self.persist()
            self.persist_groups()
            self.rebuild_table(keep_selection=True)
            dialog.destroy()

        ttk.Button(bottom, text="保存分组", style="Primary.TButton", command=apply_groups).pack(side="right")
        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        self.show_dialog(dialog, 580, 500)

    def manage_groups_dialog(self):
        dialog = self.make_dialog("管理分组", 520, 460, min_w=460, min_h=380)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        ttk.Label(container, text="自定义分组管理", font=(UI_FONT, 12, "bold")).pack(anchor="w")
        ttk.Label(container, text="每台机器可属于多个分组；主页切换分组时仅监控当前分组内的机器。", style="Summary.TLabel").pack(anchor="w", pady=(2, 10))

        create_row = ttk.Frame(container)
        create_row.pack(fill="x", pady=(0, 10))
        ttk.Label(create_row, text="新建分组：").pack(side="left")
        name_var = tk.StringVar()
        name_entry = ttk.Entry(create_row, textvariable=name_var)
        name_entry.pack(side="left", fill="x", expand=True, padx=(6, 6))

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Button(bottom, text="关闭", command=dialog.destroy).pack(side="right")

        action_row = ttk.Frame(container)
        action_row.pack(side="bottom", fill="x", pady=(8, 0))

        list_wrap = ttk.Frame(container)
        list_wrap.pack(fill="both", expand=True)
        listbox = tk.Listbox(list_wrap, font=(UI_FONT, 10), activestyle="none",
                             selectbackground="#dbeafe", selectforeground="#153f75", relief="solid", borderwidth=1)
        scroll = ttk.Scrollbar(list_wrap, orient="vertical", command=listbox.yview)
        listbox.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        listbox.pack(side="left", fill="both", expand=True)

        displayed_groups = []

        def refresh_list():
            displayed_groups[:] = self.all_group_names()
            listbox.delete(0, tk.END)
            for name in displayed_groups:
                count = sum(name in row.get("groups", ()) for row in self.targets.values())
                marker = "  [当前监控]" if name == self.active_group else ""
                listbox.insert(tk.END, f"{name}  （{count} 台机器）{marker}")

        def add_group(_event=None):
            raw = name_var.get().strip()
            if not raw:
                return
            if raw in storage.RESERVED_GROUPS:
                messagebox.showerror("分组名无效", f"「{raw}」为系统保留名称。", parent=dialog)
                return
            names = storage.normalize_groups(raw)
            if not names:
                messagebox.showerror("分组名无效", "请输入有效的分组名称。", parent=dialog)
                return
            for name in names:
                if name not in self.defined_groups:
                    self.defined_groups.append(name)
            name_var.set("")
            self.persist_groups()
            self.refresh_group_selector()
            refresh_list()

        def rename_group():
            sel = listbox.curselection()
            if not sel:
                messagebox.showinfo("选择分组", "请先在列表中选择一个分组。", parent=dialog)
                return
            old_name = displayed_groups[sel[0]]
            new_raw = name_var.get().strip()
            if not new_raw:
                name_var.set(old_name)
                name_entry.focus_set()
                name_entry.select_range(0, tk.END)
                messagebox.showinfo("输入新名称", "请在上方「新建分组」输入框修改为新名称后，再点击「重命名」。", parent=dialog)
                return
            if new_raw in storage.RESERVED_GROUPS:
                messagebox.showerror("名称无效", f"「{new_raw}」为系统保留名称。", parent=dialog)
                return
            parsed = storage.normalize_groups(new_raw)
            if len(parsed) != 1:
                messagebox.showerror("名称无效", "重命名仅支持单个分组名，且不能包含逗号等分隔符。", parent=dialog)
                return
            new_name = parsed[0]
            if new_name == old_name:
                return
            if new_name in self.all_group_names():
                messagebox.showerror("名称已存在", f"分组「{new_name}」已存在。", parent=dialog)
                return
            self.defined_groups = [new_name if g == old_name else g for g in self.defined_groups]
            for row in self.targets.values():
                if old_name in row.get("groups", ()):
                    row["groups"] = storage.normalize_groups([new_name if g == old_name else g for g in row["groups"]])
            if self.active_group == old_name:
                self.active_group = new_name
            name_var.set("")
            self.persist()
            self.persist_groups()
            self.rebuild_table(keep_selection=True)
            refresh_list()

        def delete_group():
            sel = listbox.curselection()
            if not sel:
                messagebox.showinfo("选择分组", "请先在列表中选择一个分组。", parent=dialog)
                return
            target_name = displayed_groups[sel[0]]
            if not messagebox.askyesno("删除分组", f"删除分组「{target_name}」？\n仅移除该分组标签，不会删除机器本身。", parent=dialog):
                return
            self.defined_groups = [g for g in self.defined_groups if g != target_name]
            for row in self.targets.values():
                if target_name in row.get("groups", ()):
                    row["groups"] = [g for g in row["groups"] if g != target_name]
            if self.active_group == target_name:
                self.active_group = storage.ALL_GROUP
                for row in self.targets.values():
                    if not row["paused"] and not row["in_flight"] and not row.get("exclusive_busy"):
                        row["due"] = 0
            self.persist()
            self.persist_groups()
            self.rebuild_table(keep_selection=True)
            refresh_list()

        ttk.Button(create_row, text="新建", style="Primary.TButton", command=add_group).pack(side="right")
        name_entry.bind("<Return>", add_group)
        ttk.Button(action_row, text="重命名选中分组", command=rename_group).pack(side="left")
        ttk.Button(action_row, text="删除选中分组", command=delete_group).pack(side="left", padx=(8, 0))
        refresh_list()
        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        self.show_dialog(dialog, 520, 460)

    def reconnect_selected(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        triggered = 0
        busy_skipped = 0
        for ident in selected:
            row = self.targets.get(ident)
            if row is None:
                continue
            if row.get("exclusive_busy"):
                busy_skipped += 1
                continue
            # Supersede any slow or hung in-flight probe so reconnect reacts immediately.
            row["generation"] = row.get("generation", 0) + 1
            row["in_flight"] = False
            row["paused"] = False
            row["single_retry"] = True
            row["npu_timeouts"] = 0
            row["ssh_key_rejected"] = False
            row["key_status_note"] = ""
            row["due"] = 0
            row["connection_status"] = "正在重新连接（单次）"
            row["resource_status"] = "正在发起单次重新连接…"
            row["display_status"] = "正在重连"
            if self.table.exists(ident):
                self.table.set(ident, "连接状态", "正在重连")
            triggered += 1
        if triggered:
            self.persist()
            self.refresh_overview()
            self.render()
            self.root.update_idletasks()
        elif busy_skipped:
            messagebox.showinfo("操作进行中", "选中的机器正在执行独占锁定或恢复，请等待操作完成后再重连。")

    def confirm_remove(self):
        selected = self.table.selection()
        count = len(selected)
        if not count:
            return
        locked = sum(bool(self.targets[ident].get("exclusive")) for ident in selected)
        prompt = f"移除选中的 {count} 台机器及本地保存的连接信息？"
        if locked:
            prompt = (
                f"选中的机器中有 {locked} 台正处于独占锁定或待恢复状态！\n"
                "移除会删除本地保存的原始密码与密钥备份（服务器远端备份目录仍保留），"
                "建议先执行「一键恢复解锁」。\n\n确定仍要移除吗？"
            )
        if messagebox.askyesno("移除机器", prompt):
            self.remove()

    def exclusive_label(self, row):
        info = row.get("exclusive")
        if not info:
            return "未锁定"
        base = "已独占" if info.get("state") == "locked" else "待恢复"
        if row.get("auto_restore_active"):
            return f"{base} · 自动恢复中"
        if row.get("auto_restore_missed"):
            return f"{base} · 定时已过期"
        if row.get("auto_restore_failed"):
            return f"{base} · 定时失败"
        scheduled = info.get("auto_restore_at")
        if scheduled:
            short = exclusive.format_restore_time_short(scheduled)
            if short:
                return f"{base} · {short}恢复"
        return base

    def _sync_sleep_prevention(self):
        pending_count = 0
        for row in self.targets.values():
            info = row.get("exclusive")
            if (info and info.get("auto_restore_at")
                    and not row.get("auto_restore_missed")
                    and not row.get("auto_restore_failed")):
                pending_count += 1
        need_awake = pending_count > 0
        if need_awake != self._sleep_prevented:
            set_prevent_idle_sleep(need_awake)
            self._sleep_prevented = need_awake
        if pending_count > 0:
            self.schedule_banner.configure(
                text=f"定时恢复待执行：{pending_count} 台（等待期间防空闲睡眠）",
                foreground="#ab5311",
            )
        elif self._last_schedule_notice:
            self.schedule_banner.configure(text=self._last_schedule_notice, foreground="#147861")
        else:
            self.schedule_banner.configure(text="")

    def _build_datetime_picker(self, parent, initial_dt=None):
        default_dt = initial_dt or (datetime.now().astimezone() + timedelta(hours=2)).replace(second=0, microsecond=0)
        row_frame = ttk.Frame(parent)
        year_var = tk.StringVar(value=str(default_dt.year))
        month_var = tk.StringVar(value=f"{default_dt.month:02d}")
        day_var = tk.StringVar(value=f"{default_dt.day:02d}")
        hour_var = tk.StringVar(value=f"{default_dt.hour:02d}")
        minute_var = tk.StringVar(value=f"{default_dt.minute:02d}")

        year_spin = ttk.Spinbox(row_frame, from_=2024, to=2100, textvariable=year_var, width=5)
        month_spin = ttk.Spinbox(row_frame, from_=1, to=12, textvariable=month_var, width=3, format="%02.0f")
        day_spin = ttk.Spinbox(row_frame, from_=1, to=31, textvariable=day_var, width=3, format="%02.0f")
        hour_spin = ttk.Spinbox(row_frame, from_=0, to=23, textvariable=hour_var, width=3, format="%02.0f")
        minute_spin = ttk.Spinbox(row_frame, from_=0, to=59, textvariable=minute_var, width=3, format="%02.0f")

        def sync_month_days(*_args):
            try:
                y = int(year_var.get())
                m = int(month_var.get())
                if 2000 <= y <= 2199 and 1 <= m <= 12:
                    max_day = calendar.monthrange(y, m)[1]
                    day_spin.configure(to=max_day)
                    cur_d = int(day_var.get())
                    if cur_d > max_day:
                        day_var.set(f"{max_day:02d}")
            except (TypeError, ValueError):
                pass

        year_var.trace_add("write", sync_month_days)
        month_var.trace_add("write", sync_month_days)
        sync_month_days()

        for widget, suffix, pad in (
            (year_spin, "年", (0, 6)),
            (month_spin, "月", (0, 6)),
            (day_spin, "日", (0, 14)),
            (hour_spin, "时", (0, 6)),
            (minute_spin, "分", (0, 0)),
        ):
            widget.pack(side="left")
            ttk.Label(row_frame, text=suffix).pack(side="left", padx=(3, pad[1]))

        widgets = (year_spin, month_spin, day_spin, hour_spin, minute_spin)

        def get_iso():
            return exclusive.parse_restore_time(
                year_var.get(), month_var.get(), day_var.get(), hour_var.get(), minute_var.get()
            )

        def set_enabled(enabled):
            state = "normal" if enabled else "disabled"
            for w in widgets:
                w.configure(state=state)

        return row_frame, get_iso, set_enabled

    def schedule_restore_dialog(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台已独占锁定的机器。")
            return
        eligible = [ident for ident in selected if self.targets.get(ident) and self.targets[ident].get("exclusive")]
        if not eligible:
            messagebox.showinfo("未处于独占状态", "选中的机器当前均未处于独占锁定状态，无法设置定时恢复。")
            return

        dialog = self.make_dialog("设置定时恢复", 620, 420, min_w=560, min_h=380)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        ttk.Label(container, text=f"目标机器 · {len(eligible)} 台已锁定机器", font=(UI_FONT, 12, "bold")).pack(anchor="w")
        ttk.Label(
            container,
            text="到达指定年月日与时间后由本程序自动执行恢复；随时可手动点击「一键恢复解锁」或取消定时。",
            style="Summary.TLabel",
            wraplength=560,
        ).pack(anchor="w", pady=(2, 10))

        list_wrap, list_box = self.make_scrolled_text(
            container, height=5, wrap="word", relief="flat", bg="#eef4fc", fg="#24354b",
            font=(UI_FONT, 9), padx=10, pady=6
        )
        list_wrap.pack(fill="x", pady=(0, 10))
        existing_dt = None
        has_existing = False
        for ident in eligible:
            row = self.targets[ident]
            info = row["exclusive"]
            at_str = info.get("auto_restore_at")
            if at_str:
                has_existing = True
                parsed = exclusive.parse_iso_datetime(at_str)
                if existing_dt is None and parsed is not None and parsed > datetime.now().astimezone():
                    existing_dt = parsed
                sched_desc = f"当前定时：{exclusive.format_restore_time_full(at_str)}"
            else:
                sched_desc = "未设置定时"
            list_box.insert("end", f"{row['target'][0]}:{row['target'][1]}  用户 {row['target'][2]}  [{sched_desc}]\n")
        list_box.configure(state="disabled")

        picker_frame = ttk.LabelFrame(container, text="选择自动恢复时间（本地时间）", padding=10)
        picker_frame.pack(fill="x", pady=(0, 10))
        picker_row, get_iso, _set_enabled = self._build_datetime_picker(picker_frame, initial_dt=existing_dt)
        picker_row.pack(anchor="w")

        cleanup_var = tk.BooleanVar(
            value=all((self.targets[ident]["exclusive"].get("auto_restore_cleanup_key", True)) for ident in eligible)
        )
        ttk.Checkbutton(
            container,
            text="恢复成功后若无其他已锁定机器共用，删除对应的本地临时私钥文件",
            variable=cleanup_var,
        ).pack(anchor="w", pady=(0, 6))
        sleep_os = "Windows" if IS_WINDOWS else ("macOS" if IS_MACOS else "系统")
        ttk.Label(
            container,
            text=f"说明：纯本地定时触发（不改动服务器 cron/systemd）。等待期间将自动防止 {sleep_os} 空闲睡眠（允许正常息屏）。",
            style="Summary.TLabel",
            wraplength=560,
        ).pack(anchor="w")

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(12, 0))

        def clear_schedule():
            for ident in eligible:
                row = self.targets.get(ident)
                if row and row.get("exclusive"):
                    row["exclusive"].pop("auto_restore_at", None)
                    row["exclusive"].pop("auto_restore_cleanup_key", None)
                    row.pop("auto_restore_missed", None)
                    row.pop("auto_restore_failed", None)
                    row.pop("auto_restore_attempts", None)
                    row.pop("auto_restore_retry_at", None)
            self._last_schedule_notice = ""
            self.persist()
            self._sync_sleep_prevention()
            self.refresh_overview()
            self.render()
            dialog.destroy()

        def save_schedule():
            try:
                iso_target = get_iso()
            except ValueError as exc:
                messagebox.showerror("时间无效", str(exc), parent=dialog)
                return
            cleanup_flag = bool(cleanup_var.get())
            for ident in eligible:
                row = self.targets.get(ident)
                if row and row.get("exclusive"):
                    row["exclusive"]["auto_restore_at"] = iso_target
                    row["exclusive"]["auto_restore_cleanup_key"] = cleanup_flag
                    row.pop("auto_restore_missed", None)
                    row.pop("auto_restore_failed", None)
                    row.pop("auto_restore_attempts", None)
                    row.pop("auto_restore_retry_at", None)
            self._last_schedule_notice = ""
            self.persist()
            self._sync_sleep_prevention()
            self.refresh_overview()
            self.render()
            dialog.destroy()

        ttk.Button(
            bottom,
            text="取消定时恢复",
            command=clear_schedule,
            state="normal" if has_existing else "disabled",
        ).pack(side="left")
        ttk.Button(bottom, text="关闭", command=dialog.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(bottom, text="保存定时恢复", style="Primary.TButton", command=save_schedule).pack(side="right")
        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        self.show_dialog(dialog, 620, 420)

    def _notify_missed_schedules(self):
        if not self.root.winfo_viewable():
            return
        missed = [
            (ident, row)
            for ident, row in self.targets.items()
            if row.get("exclusive") and row.get("auto_restore_missed")
        ]
        if not missed:
            return
        lines = []
        for _ident, row in missed[:8]:
            at_str = exclusive.format_restore_time_full(row["exclusive"].get("auto_restore_at"))
            lines.append(f"  · {row['target'][0]}:{row['target'][1]}（预定 {at_str}）")
        if len(missed) > 8:
            lines.append(f"  … 等共 {len(missed)} 台")
        prompt = (
            "以下机器在软件未运行期间已超过预定的定时恢复时间：\n\n"
            + "\n".join(lines)
            + "\n\n是否立即执行恢复解锁？\n"
            "选「是」立即恢复；选「否」将保留当前独占锁定并清除过期定时（您仍可随时手动恢复）。"
        )
        if messagebox.askyesno("存在已过期的定时恢复", prompt, parent=self.root):
            due_idents = []
            for ident, row in missed:
                row.pop("auto_restore_missed", None)
                due_idents.append(ident)
            self._start_auto_restore(due_idents)
        else:
            for _ident, row in missed:
                row.pop("auto_restore_missed", None)
                if row.get("exclusive"):
                    row["exclusive"].pop("auto_restore_at", None)
                    row["exclusive"].pop("auto_restore_cleanup_key", None)
            self.persist()
            self._sync_sleep_prevention()
            self.refresh_overview()
            self.render()

    def _start_auto_restore(self, idents):
        if self.action_busy or self._auto_restore_running or not idents:
            return
        jobs = []
        for ident in idents:
            row = self.targets.get(ident)
            if row is None or not row.get("exclusive") or row.get("exclusive_busy"):
                continue
            row["exclusive_busy"] = True
            row["auto_restore_active"] = True
            row["generation"] = row.get("generation", 0) + 1
            row["in_flight"] = False
            row["resource_status"] = "到达预定时间，正在自动恢复原始公钥与密码…"
            cleanup_key = bool(row["exclusive"].get("auto_restore_cleanup_key", True))
            jobs.append((ident, dict(row), cleanup_key))
        if not jobs:
            return
        self.action_busy = True
        self._auto_restore_running = True
        self.refresh_overview()
        self.render()

        def auto_worker(job_list):
            job_idents = [ident for ident, _, _ in job_list]
            succeeded = 0
            failed = 0
            for ident, row_snapshot, cleanup_key in job_list:
                try:
                    outcome = exclusive.restore_machine(row_snapshot)
                    done_event = threading.Event()
                    self._auto_restore_queue.put((
                        "restored",
                        ident,
                        outcome["original_password"],
                        outcome.get("temp_key_path"),
                        cleanup_key,
                        done_event,
                    ))
                    done_event.wait(timeout=15)
                    succeeded += 1
                except Exception as exc:
                    failed += 1
                    self._auto_restore_queue.put(("failed", ident, str(exc)))
            self._auto_restore_queue.put(("done", job_idents, succeeded, failed))

        threading.Thread(target=auto_worker, args=(jobs,), daemon=True).start()

    def _drain_auto_restore_events(self):
        changed = False
        while not self._auto_restore_queue.empty():
            item = self._auto_restore_queue.get_nowait()
            kind = item[0]
            if kind == "restored":
                _, ident, original_password, temp_key_path, delete_temp_keys, done_event = item
                row = self.targets.get(ident)
                if row is not None:
                    if original_password:
                        row["password"] = original_password
                    row["exclusive"] = None
                    row["failures"] = 0
                    row["paused"] = False
                    row["ssh_key_rejected"] = False
                    row["key_status_note"] = ""
                    row["proc_password_failed"] = False
                    row["proc_password_blocked"].clear()
                    row.pop("auto_restore_missed", None)
                    row.pop("auto_restore_failed", None)
                    row.pop("auto_restore_attempts", None)
                    row.pop("auto_restore_retry_at", None)
                    row["due"] = 0 if self.is_in_active_group(row) else float("inf")
                    row["resource_status"] = f"已于 {datetime.now().strftime('%H:%M:%S')} 定时自动恢复解锁（原始公钥与密码已还原）"
                    self.persist()
                    if delete_temp_keys and temp_key_path:
                        still_used = any(
                            (other.get("exclusive") or {}).get("temp_key_path") == temp_key_path
                            for other in self.targets.values()
                        )
                        if not still_used and os.path.isfile(temp_key_path):
                            try:
                                os.unlink(temp_key_path)
                            except OSError:
                                pass
                    changed = True
                done_event.set()
            elif kind == "failed":
                _, ident, err_text = item
                row = self.targets.get(ident)
                if row is not None:
                    attempts = row.get("auto_restore_attempts", 0) + 1
                    row["auto_restore_attempts"] = attempts
                    if attempts < 3:
                        row["auto_restore_retry_at"] = time.monotonic() + 30
                        row["resource_status"] = (
                            f"定时自动恢复第 {attempts} 次失败，30 秒后自动重试（原始备份完好，也可随时手动恢复）：{err_text}"
                        )
                    else:
                        row["auto_restore_failed"] = err_text
                        row["resource_status"] = (
                            f"定时自动恢复连续失败 3 次（原始备份完好，请右键「一键恢复解锁」手动恢复）：{err_text}"
                        )
                    changed = True
            elif kind == "done":
                _, job_idents, succeeded, failed = item
                for ident in job_idents:
                    row = self.targets.get(ident)
                    if row is not None:
                        row["exclusive_busy"] = False
                        row["auto_restore_active"] = False
                        if not row.get("paused") and self.is_in_active_group(row):
                            row["due"] = 0
                self._auto_restore_running = False
                self.action_busy = False
                now_hm = datetime.now().strftime("%H:%M")
                if succeeded and not failed:
                    self._last_schedule_notice = f"{now_hm} 定时恢复完成（{succeeded} 台已还原）"
                elif failed:
                    self._last_schedule_notice = f"{now_hm} 定时恢复：成功 {succeeded} 台，失败 {failed} 台（可手动恢复）"
                self._sync_sleep_prevention()
                changed = True
        if changed:
            self.refresh_overview()
            self.render()

    def _check_scheduled_restores(self, now=None):
        if self.action_busy or self._auto_restore_running:
            return
        current = now if now is not None else datetime.now().astimezone()
        mono_now = time.monotonic()
        due_idents = []
        for ident, row in self.targets.items():
            info = row.get("exclusive")
            if not info or not info.get("auto_restore_at"):
                continue
            if row.get("exclusive_busy") or row.get("auto_restore_missed") or row.get("auto_restore_failed"):
                continue
            if mono_now < row.get("auto_restore_retry_at", 0):
                continue
            scheduled_dt = exclusive.parse_iso_datetime(info["auto_restore_at"])
            if scheduled_dt is not None and scheduled_dt <= current:
                due_idents.append(ident)
        if due_idents:
            self._start_auto_restore(due_idents)

    def _copy_to_clipboard(self, text, parent=None, button=None, original_label=None):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update_idletasks()
        if button is not None:
            label = original_label or button.cget("text")
            button.configure(text="已复制 ✓")
            owner = parent or self.root
            owner.after(1600, lambda: button.winfo_exists() and button.configure(text=label))
        else:
            messagebox.showinfo("已复制", "已复制到剪贴板。", parent=parent or self.root)

    def _open_directory(self, path, parent=None):
        folder = Path(path)
        folder.mkdir(parents=True, exist_ok=True)
        try:
            if IS_WINDOWS:
                os.startfile(str(folder))
            elif IS_MACOS:
                subprocess.Popen(["open", str(folder)])
            else:
                subprocess.Popen(["xdg-open", str(folder)])
        except Exception as exc:
            messagebox.showerror("无法打开目录", f"{folder}\n{exc}", parent=parent or self.root)

    def row_ssh_key_path(self, row, require_exists=False):
        if require_exists:
            return exclusive.preferred_auth_key_path(row)
        info = (row or {}).get("exclusive") or {}
        if info:
            for field in ("temp_key_path", "auth_key_path"):
                candidate = info.get(field)
                if candidate:
                    return candidate
            return None
        configured = str((row or {}).get("ssh_key_path") or "").strip()
        return configured or None

    def _format_ssh_command(self, target, key_path=None):
        ip, port, user = target
        parts = ["ssh"]
        if key_path:
            parts.extend(["-i", f'"{key_path}"'])
        if port != 22:
            parts.extend(["-p", str(port)])
        parts.append(f"{user}@{ip}")
        return " ".join(parts)

    def build_powershell_ssh_command(self, row):
        ip, port, user = row["target"]
        key_path = self.row_ssh_key_path(row, require_exists=True)
        ps_quote = lambda text: "'" + str(text).replace("'", "''") + "'"
        title = f"SSH {user}@{ip}" + (f":{port}" if port != 22 else "")
        ssh_args = ["ssh"]
        if key_path:
            ssh_args.extend(["-i", key_path])
        if port != 22:
            ssh_args.extend(["-p", str(port)])
        ssh_args.append(f"{user}@{ip}")
        ps_script = (
            f"$Host.UI.RawUI.WindowTitle = {ps_quote(title)}; "
            + "& " + " ".join(ps_quote(arg) for arg in ssh_args)
        )
        return ["powershell.exe", "-NoExit", "-Command", ps_script]

    def build_terminal_ssh_command(self, row):
        ip, port, user = row["target"]
        key_path = self.row_ssh_key_path(row, require_exists=True)
        ssh_parts = ["ssh"]
        if key_path:
            ssh_parts.extend(["-i", key_path])
        if port != 22:
            ssh_parts.extend(["-p", str(port)])
        ssh_parts.append(f"{user}@{ip}")
        ssh_cmd = " ".join(shlex.quote(part) for part in ssh_parts)
        return [
            "osascript",
            "-e", "on run argv",
            "-e", 'tell application "Terminal"',
            "-e", "activate",
            "-e", "do script (item 1 of argv)",
            "-e", "end tell",
            "-e", "end run",
            "--",
            ssh_cmd,
        ]

    def open_powershell_ssh(self):
        selected = self.table.selection()
        term_name = "PowerShell" if IS_WINDOWS else "终端"
        if len(selected) != 1:
            messagebox.showinfo("选择一台机器", f"请先选择一台机器，再打开 {term_name} 登录。")
            return
        row = self.targets.get(selected[0])
        if row is None:
            return
        if IS_WINDOWS:
            cmd = self.build_powershell_ssh_command(row)
            try:
                subprocess.Popen(cmd, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))
            except OSError as exc:
                messagebox.showerror("启动 PowerShell 失败", f"无法打开 PowerShell 执行 SSH 登录：\n{exc}")
        elif IS_MACOS:
            cmd = self.build_terminal_ssh_command(row)
            try:
                subprocess.Popen(cmd)
            except OSError as exc:
                messagebox.showerror("启动终端失败", f"无法打开 macOS 终端执行 SSH 登录：\n{exc}")
        else:
            ssh_text = self._format_ssh_command(row["target"], self.row_ssh_key_path(row, require_exists=True))
            self._copy_to_clipboard(ssh_text)
            messagebox.showinfo("SSH 登录命令已复制", f"已在剪贴板复制以下登录命令，请在终端中粘贴执行：\n\n{ssh_text}")

    def manage_ssh_keys_dialog(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        if self.action_busy:
            messagebox.showinfo("操作进行中", "请等待当前批量操作结束。")
            return

        eligible = []
        locked_skipped = []
        unconfirmed_skipped = []
        for ident in selected:
            row = self.targets.get(ident)
            if row is None:
                continue
            addr = f"{row['target'][0]}:{row['target'][1]}"
            if row.get("exclusive") or row.get("exclusive_busy"):
                locked_skipped.append(addr)
            elif not row.get("key"):
                unconfirmed_skipped.append(addr)
            else:
                eligible.append((ident, dict(row)))

        if not eligible:
            reasons = []
            if locked_skipped:
                reasons.append(
                    f"以下 {len(locked_skipped)} 台机器处于独占锁定状态（独占期间修改 authorized_keys 会在恢复解锁时被覆盖，请先恢复解锁后再永久管理公钥）：\n  "
                    + ", ".join(locked_skipped)
                )
            if unconfirmed_skipped:
                reasons.append(
                    f"以下 {len(unconfirmed_skipped)} 台机器尚未确认主机指纹（请先完成首次连接并确认指纹）：\n  "
                    + ", ".join(unconfirmed_skipped)
                )
            messagebox.showwarning("无法管理公钥", "\n\n".join(reasons) or "没有可操作的机器。")
            return

        dialog = self.make_dialog("管理 / 推送 SSH 公钥", 820, 670, min_w=740, min_h=590)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        header = ttk.Frame(container)
        header.pack(fill="x", pady=(0, 6))
        ttk.Label(header, text=f"管理 / 推送 SSH 公钥 · 目标 {len(eligible)} 台", font=(UI_FONT, 12, "bold")).pack(side="left")
        ttk.Label(header, text="自动去重 · 不覆盖他人公钥", style="Summary.TLabel").pack(side="right")

        skip_notes = []
        if locked_skipped:
            skip_notes.append(f"已自动跳过 {len(locked_skipped)} 台独占锁定机器（恢复解锁后才可永久修改公钥）")
        if unconfirmed_skipped:
            skip_notes.append(f"已自动跳过 {len(unconfirmed_skipped)} 台未确认指纹机器")
        if skip_notes:
            ttk.Label(
                container,
                text="⚠ " + "；".join(skip_notes),
                foreground="#ab5311",
                wraplength=770,
            ).pack(anchor="w", pady=(0, 6))

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Label(
            bottom,
            text="安全机制：替换时先写入并验证新公钥，再移除勾选旧公钥",
            style="Summary.TLabel",
        ).pack(side="left")
        close_btn = ttk.Button(bottom, text="关闭", command=dialog.destroy)
        close_btn.pack(side="right", padx=(8, 0))
        submit_btn = ttk.Button(bottom, text="确认执行", style="Primary.TButton")
        submit_btn.pack(side="right")

        # --- Section 1: New public key configuration ---
        sec1 = ttk.LabelFrame(container, text="1. 新公钥设置", padding=10)
        sec1.pack(fill="x", pady=(0, 8))

        push_mode = tk.StringVar(value="local")
        mode_row = ttk.Frame(sec1)
        mode_row.pack(fill="x", pady=(0, 6))
        for val, label in (
            ("local", "使用本机 ~/.ssh 公钥"),
            ("generate", "新建 Ed25519 密钥对并推送"),
            ("paste", "手动粘贴公钥"),
            ("remove_only", "仅移除下方勾选的旧公钥"),
        ):
            ttk.Radiobutton(mode_row, text=label, value=val, variable=push_mode).pack(side="left", padx=(0, 14))

        mode_body = ttk.Frame(sec1)
        mode_body.pack(fill="x")

        # Mode A: Local key selector
        local_frame = ttk.Frame(mode_body)
        local_key_var = tk.StringVar()
        local_key_map = {}
        local_key_combo = ttk.Combobox(local_frame, textvariable=local_key_var, state="readonly")
        local_key_combo.pack(side="left", fill="x", expand=True)
        local_detail_label = ttk.Label(sec1, text="", style="Summary.TLabel")

        def refresh_local_keys():
            local_key_map.clear()
            options = []
            for item in ssh_keys.list_local_keys():
                if not item.get("content"):
                    continue
                if item.get("usable_private"):
                    priv_tag = "配套私钥可用"
                elif item.get("encrypted"):
                    priv_tag = "配套私钥带口令"
                else:
                    priv_tag = "仅公钥"
                display = f"{item['pub_name']}  [{item['fingerprint'][:20]}…]  ({priv_tag})"
                local_key_map[display] = item
                options.append(display)
            local_key_combo.configure(values=options)
            if options:
                if local_key_var.get() not in local_key_map:
                    local_key_var.set(options[0])
                update_local_detail()
            else:
                local_key_var.set("")
                local_detail_label.configure(text="未在本机 ~/.ssh/ 找到可用公钥，可选择「新建 Ed25519 密钥对」或「手动粘贴公钥」。")

        def update_local_detail(_event=None):
            item = local_key_map.get(local_key_var.get())
            if not item:
                local_detail_label.configure(text="")
                return
            priv_text = item["private_key_path"] if item.get("private_key_path") else "未找到配套本地私钥"
            comment_text = f"  ·  备注：{item['comment']}" if item.get("comment") else ""
            local_detail_label.configure(text=f"指纹：{item['fingerprint']}{comment_text}  ·  私钥：{priv_text}")

        local_key_combo.bind("<<ComboboxSelected>>", update_local_detail)
        ttk.Button(local_frame, text="刷新", command=refresh_local_keys).pack(side="right", padx=(6, 0))

        # Mode B: Generate new keypair in ~/.ssh
        gen_frame = ttk.Frame(mode_body)
        ttk.Label(gen_frame, text="密钥文件名：").pack(side="left")
        gen_name_var = tk.StringVar(value="id_ed25519_monitor")
        ttk.Entry(gen_frame, textvariable=gen_name_var, width=22).pack(side="left", padx=(2, 12))
        ttk.Label(gen_frame, text="备注：").pack(side="left")
        default_comment = f"{os.environ.get('USERNAME', os.environ.get('USER', 'user'))}@{socket.gethostname()}"
        gen_comment_var = tk.StringVar(value=default_comment)
        ttk.Entry(gen_frame, textvariable=gen_comment_var, width=26).pack(side="left", fill="x", expand=True)

        # Mode C: Paste public key
        paste_frame = ttk.Frame(mode_body)
        paste_wrap, paste_box = self.make_scrolled_text(
            paste_frame, height=2, wrap="word", font=(MONO_FONT, 9), bg="white", fg="#1f2937"
        )
        paste_wrap.pack(fill="x", expand=True)

        # Mode D: Remove only
        remove_only_frame = ttk.Frame(mode_body)
        ttk.Label(
            remove_only_frame,
            text="不追加任何新公钥，仅从选中机器的 authorized_keys 中精准移除下方勾选的旧公钥。",
            style="Summary.TLabel",
        ).pack(anchor="w")

        bind_key_var = tk.BooleanVar(value=True)
        bind_key_check = ttk.Checkbutton(
            sec1,
            text="推送成功后，自动将配套本地私钥绑定到这些机器的连接配置（优先免密登录）",
            variable=bind_key_var,
        )

        def sync_mode(*_args):
            for child in (local_frame, gen_frame, paste_frame, remove_only_frame):
                child.pack_forget()
            local_detail_label.pack_forget()
            bind_key_check.pack_forget()
            m = push_mode.get()
            if m == "local":
                local_frame.pack(fill="x")
                local_detail_label.pack(anchor="w", pady=(4, 0))
                update_local_detail()
                bind_key_check.configure(state="normal")
                bind_key_check.pack(anchor="w", pady=(6, 0))
            elif m == "generate":
                gen_frame.pack(fill="x")
                local_detail_label.configure(text=f"将在 {ssh_keys.default_ssh_dir()} 下新建密钥对（绝不覆盖已有同名文件）。")
                local_detail_label.pack(anchor="w", pady=(4, 0))
                bind_key_check.configure(state="normal")
                bind_key_check.pack(anchor="w", pady=(6, 0))
            elif m == "paste":
                paste_frame.pack(fill="x")
                local_detail_label.configure(text="粘贴 1 行或多行 OpenSSH 公钥（ssh-ed25519 / ssh-rsa / ecdsa-...）；若与本机私钥匹配也可自动绑定。")
                local_detail_label.pack(anchor="w", pady=(4, 0))
                bind_key_check.configure(state="normal")
                bind_key_check.pack(anchor="w", pady=(6, 0))
            else:
                remove_only_frame.pack(fill="x")
                bind_key_check.configure(state="disabled")

        push_mode.trace_add("write", sync_mode)
        refresh_local_keys()
        sync_mode()

        # --- Section 2: Remote authorized_keys scan & targeted replace/remove ---
        sec2 = ttk.LabelFrame(container, text="2. 替换 / 清理远端旧公钥（可选；不勾选则仅安全追加并自动去重）", padding=10)
        sec2.pack(fill="both", expand=False, pady=(0, 8))

        scan_bar = ttk.Frame(sec2)
        scan_bar.pack(fill="x", pady=(0, 6))
        scan_btn = ttk.Button(scan_bar, text="扫描远端公钥")
        scan_btn.pack(side="left")
        only_local_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            scan_bar,
            text="仅显示匹配本机的密钥（防误删他人）",
            variable=only_local_var,
        ).pack(side="left", padx=(10, 0))
        scan_status = ttk.Label(
            scan_bar,
            text="仅追加时无需扫描；如需替换或移除旧公钥请先扫描",
            style="Summary.TLabel",
        )
        scan_status.pack(side="right")

        tree_wrap = ttk.Frame(sec2)
        tree_wrap.pack(fill="both", expand=True)
        key_tree = ttk.Treeview(
            tree_wrap,
            columns=("check", "match", "fp", "comment", "hosts"),
            show="headings",
            height=5,
            selectmode="browse",
        )
        for col, title, width, anchor in (
            ("check", "移除", 46, "center"),
            ("match", "归属识别", 150, "w"),
            ("fp", "指纹", 220, "w"),
            ("comment", "备注", 170, "w"),
            ("hosts", "命中机器", 110, "center"),
        ):
            key_tree.heading(col, text=title, anchor=anchor)
            key_tree.column(col, width=width, minwidth=40, anchor=anchor, stretch=(col == "comment"))
        key_tree_scroll = ttk.Scrollbar(tree_wrap, orient="vertical", command=key_tree.yview)
        key_tree.configure(yscrollcommand=key_tree_scroll.set)
        key_tree_scroll.pack(side="right", fill="y")
        key_tree.pack(side="left", fill="both", expand=True)
        key_tree.tag_configure("local", foreground="#1d4ed8", font=(UI_FONT, 9, "bold"))
        key_tree.tag_configure("other", foreground="#5b6b7d")

        # Aggregated remote keys: identity (key_type, key_blob) -> info dict
        scanned_keys = {}
        checked_identities = set()
        tree_iid_to_identity = {}
        scan_state = {"busy": False}

        def refresh_scan_tree(*_args):
            key_tree.delete(*key_tree.get_children())
            tree_iid_to_identity.clear()
            only_local = only_local_var.get()
            ordered = sorted(
                scanned_keys.values(),
                key=lambda rec: (not rec["is_local"], -len(rec["hosts"]), rec["fingerprint"]),
            )
            shown = 0
            for idx, rec in enumerate(ordered):
                if only_local and not rec["is_local"]:
                    continue
                ident = rec["identity"]
                iid = f"k{idx}"
                tree_iid_to_identity[iid] = ident
                checked = ident in checked_identities
                match_label = (
                    "本机: " + ", ".join(sorted(rec["local_names"]))
                    if rec["is_local"]
                    else "其他（未匹配本机）"
                )
                hosts_label = f"{len(rec['hosts'])} / {len(eligible)} 台"
                key_tree.insert(
                    "",
                    "end",
                    iid=iid,
                    values=(
                        "☑" if checked else "☐",
                        match_label,
                        rec["fingerprint"],
                        rec["comment"] or "—",
                        hosts_label,
                    ),
                    tags=("local" if rec["is_local"] else "other",),
                )
                shown += 1
            if scanned_keys:
                local_cnt = sum(1 for r in scanned_keys.values() if r["is_local"])
                total_cnt = len(scanned_keys)
                sel_cnt = len(checked_identities)
                scan_status.configure(
                    text=f"共 {total_cnt} 把远端公钥（匹配本机 {local_cnt} 把 · 已勾选移除 {sel_cnt} 把）"
                )
                if only_local and shown == 0:
                    scan_status.configure(
                        text=f"共 {total_cnt} 把远端公钥，未匹配本机密钥（取消勾选「仅显示匹配本机」可查看全部）"
                    )

        only_local_var.trace_add("write", refresh_scan_tree)

        def on_tree_click(event):
            iid = key_tree.identify_row(event.y)
            if not iid or iid not in tree_iid_to_identity:
                return
            ident = tree_iid_to_identity[iid]
            if ident in checked_identities:
                checked_identities.remove(ident)
            else:
                checked_identities.add(ident)
            key_tree.set(iid, "check", "☑" if ident in checked_identities else "☐")
            local_cnt = sum(1 for r in scanned_keys.values() if r["is_local"])
            scan_status.configure(
                text=f"共 {len(scanned_keys)} 把远端公钥（匹配本机 {local_cnt} 把 · 已勾选移除 {len(checked_identities)} 把）"
            )

        key_tree.bind("<Button-1>", on_tree_click)

        # --- Section 3: Execution log ---
        log_wrap, log_box = self.make_scrolled_text(
            container, height=5, wrap="word", font=(MONO_FONT, 9),
            bg="#142338", fg="#d8e8fa", relief="flat", padx=10, pady=8,
        )
        log_wrap.pack(fill="both", expand=True)
        log_box.configure(state="disabled")

        def append_log(message):
            if not dialog.winfo_exists():
                return
            log_box.configure(state="normal")
            log_box.insert("end", message + "\n")
            log_box.see("end")
            log_box.configure(state="disabled")

        def start_scan():
            if scan_state["busy"] or self.action_busy:
                return
            scan_state["busy"] = True
            scan_btn.configure(state="disabled")
            submit_btn.configure(state="disabled")
            scan_status.configure(text=f"正在并发扫描 {len(eligible)} 台机器的远端公钥…")
            append_log(f"开始只读扫描 {len(eligible)} 台机器的 ~/.ssh/authorized_keys …")
            scan_q = queue.Queue()
            local_snapshot = ssh_keys.list_local_keys()

            def scan_worker():
                def scan_one(item):
                    _ident, r_snap = item
                    addr = f"{r_snap['target'][0]}:{r_snap['target'][1]}"
                    try:
                        return addr, ssh_keys.scan_remote_authorized_keys(r_snap, local_keys=local_snapshot), None
                    except Exception as exc:
                        return addr, None, str(exc)

                workers = min(6, max(1, len(eligible)))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    for addr, res, err in pool.map(scan_one, eligible):
                        scan_q.put(("host", addr, res, err))
                scan_q.put(("done",))

            def poll_scan():
                if not dialog.winfo_exists():
                    return
                finished = False
                while not scan_q.empty():
                    ev = scan_q.get_nowait()
                    if ev[0] == "host":
                        _, addr, res, err = ev
                        if err:
                            append_log(f"{addr}  扫描失败：{err}")
                        else:
                            entries = res.get("entries") or []
                            matched = res.get("matched_local_keys") or []
                            warn = "（注意：sshd 关闭了 PubkeyAuthentication）" if res.get("pubkey_auth_disabled") else ""
                            append_log(f"{addr}  扫描完成：共 {len(entries)} 把公钥，匹配本机 {len(matched)} 把{warn}")
                            for entry in entries:
                                ident = (entry["key_type"], entry["key_blob"])
                                rec = scanned_keys.setdefault(ident, {
                                    "identity": ident,
                                    "key_type": entry["key_type"],
                                    "key_blob": entry["key_blob"],
                                    "fingerprint": entry["fingerprint"],
                                    "comment": entry.get("comment") or "",
                                    "is_local": False,
                                    "local_names": set(),
                                    "hosts": set(),
                                })
                                rec["hosts"].add(addr)
                                if not rec["comment"] and entry.get("comment"):
                                    rec["comment"] = entry["comment"]
                                if entry.get("is_local"):
                                    rec["is_local"] = True
                                    for lm in entry.get("local_matches") or ():
                                        rec["local_names"].add(lm["name"])
                    elif ev[0] == "done":
                        finished = True
                if finished:
                    scan_state["busy"] = False
                    scan_btn.configure(state="normal")
                    submit_btn.configure(state="normal")
                    refresh_scan_tree()
                    return
                dialog.after(80, poll_scan)

            scanned_keys.clear()
            checked_identities.clear()
            threading.Thread(target=scan_worker, daemon=True).start()
            dialog.after(80, poll_scan)

        scan_btn.configure(command=start_scan)

        pending = queue.Queue()

        def poll_exec():
            if not dialog.winfo_exists():
                return
            while not pending.empty():
                item = pending.get_nowait()
                kind = item[0]
                if kind == "log":
                    append_log(item[1])
                elif kind == "host_done":
                    _, ident, bind_priv, removed_identities = item
                    row = self.targets.get(ident)
                    if row is not None:
                        changed = False
                        row["ssh_key_rejected"] = False
                        row["key_status_note"] = ""
                        if row.get("auto_push_ssh_key"):
                            row["auto_push_ssh_key"] = False
                            changed = True
                        if bind_priv:
                            row["ssh_key_path"] = bind_priv
                            changed = True
                        elif removed_identities and row.get("ssh_key_path"):
                            cur_check = ssh_keys.validate_private_key_file(row["ssh_key_path"])
                            if cur_check.get("ok") and (cur_check["key_type"], cur_check["key_blob"]) in removed_identities:
                                row["ssh_key_path"] = ""
                                append_log(f"{row['target'][0]}:{row['target'][1]}  原绑定的本地私钥已从远端移除，已自动取消绑定")
                                changed = True
                        if changed:
                            self.persist()
                        if not row.get("paused") and self.is_in_active_group(row):
                            row["due"] = 0
                elif kind == "done":
                    _, ok_count, total_count, generated_note = item
                    self.action_busy = False
                    scan_btn.configure(state="normal")
                    submit_btn.configure(state="normal")
                    close_btn.configure(state="normal")
                    dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
                    append_log(f"完成：成功 {ok_count} / {total_count} 台。{generated_note}")
                    self.refresh_overview()
                    self.render()
                    refresh_local_keys()
                    return
            dialog.after(80, poll_exec)

        def submit():
            if self.action_busy or scan_state["busy"]:
                return
            mode = push_mode.get()
            add_keys_list = []
            bind_priv_path = None
            verify_priv_path = None
            gen_params = None

            if mode == "local":
                chosen = local_key_map.get(local_key_var.get())
                if not chosen:
                    messagebox.showerror("未选择公钥", "请选择一把本机公钥，或切换其他方式。", parent=dialog)
                    return
                add_keys_list = [chosen["content"]]
                if chosen.get("usable_private") and chosen.get("private_key_path"):
                    verify_priv_path = chosen["private_key_path"]
                    if bind_key_var.get():
                        bind_priv_path = chosen["private_key_path"]
            elif mode == "generate":
                gname = gen_name_var.get().strip()
                gcomment = gen_comment_var.get().strip()
                if not gname or not ssh_keys.KEY_FILENAME_RE.fullmatch(gname) or gname.lower().endswith(".pub"):
                    messagebox.showerror("文件名无效", "密钥名称仅支持字母、数字、点、下划线和连字符（且不能以 .pub 结尾）。", parent=dialog)
                    return
                target_priv = ssh_keys.default_ssh_dir() / gname
                target_pub = ssh_keys.default_ssh_dir() / f"{gname}.pub"
                if target_priv.exists() or target_pub.exists():
                    messagebox.showerror("密钥已存在", f"本机已存在同名密钥：{target_priv}\n请更换名称以避免覆盖。", parent=dialog)
                    return
                gen_params = (gname, gcomment)
            elif mode == "paste":
                raw_paste = paste_box.get("1.0", tk.END).strip()
                try:
                    normalized = exclusive.validate_public_keys(raw_paste)
                except ValueError as exc:
                    messagebox.showerror("公钥无效", str(exc), parent=dialog)
                    return
                add_keys_list = normalized.splitlines()
                matched_priv = exclusive.find_matching_private_key(normalized)
                if matched_priv:
                    chk = ssh_keys.validate_private_key_file(matched_priv)
                    if chk.get("ok"):
                        verify_priv_path = matched_priv
                        if bind_key_var.get():
                            bind_priv_path = matched_priv

            remove_records = [scanned_keys[ident] for ident in checked_identities if ident in scanned_keys]
            if mode == "remove_only" and not remove_records:
                messagebox.showerror("未勾选旧公钥", "请先点击「扫描远端公钥」，并勾选要移除的旧公钥。", parent=dialog)
                return

            # Filter out any removal that overlaps with the new key being added
            new_identities = set()
            for line in add_keys_list:
                parsed = ssh_keys.parse_authorized_key_line(line)
                if parsed:
                    new_identities.add((parsed["key_type"], parsed["key_blob"]))
            effective_removes = [r for r in remove_records if r["identity"] not in new_identities]
            if mode == "remove_only" and not effective_removes:
                messagebox.showerror("无有效移除项", "没有可移除的旧公钥。", parent=dialog)
                return

            # Extra safety confirmation when removing non-local keys (possibly colleagues' keys!)
            non_local_removes = [r for r in effective_removes if not r["is_local"]]
            if non_local_removes:
                warn_lines = "\n".join(
                    f"  · {r['fingerprint']}  ({r['comment'] or '无备注'}，命中 {len(r['hosts'])} 台)"
                    for r in non_local_removes
                )
                if not messagebox.askyesno(
                    "高风险确认：移除非本机公钥",
                    f"警告：你勾选了 {len(non_local_removes)} 把未与本机 ~/.ssh/ 匹配的远端公钥，可能是其他同事的公钥！\n\n"
                    f"{warn_lines}\n\n"
                    "移除后对应用户将无法用该密钥免密登录，确定仍要继续移除吗？",
                    icon="warning",
                    parent=dialog,
                ):
                    return

            summary_bits = [f"目标机器：{len(eligible)} 台"]
            if mode == "generate":
                summary_bits.append(f"新建并推送密钥：{gen_params[0]}（保存至 ~/.ssh/）")
            elif add_keys_list:
                summary_bits.append(f"安全追加公钥：{len(add_keys_list)} 把（自动去重，不覆盖他人公钥）")
            if effective_removes:
                summary_bits.append(f"精准移除旧公钥：{len(effective_removes)} 把（仅删除勾选条目）")
            if mode != "remove_only":
                if mode == "generate" and bind_key_var.get():
                    summary_bits.append("推送后自动绑定新建私钥到连接配置：是")
                elif bind_priv_path:
                    summary_bits.append(f"推送后自动绑定私钥：{bind_priv_path}")
                elif bind_key_var.get():
                    summary_bits.append("自动绑定私钥：未找到可用的无口令配套私钥（仅推送公钥）")
            if not messagebox.askyesno("确认执行公钥变更", "\n".join(summary_bits) + "\n\n确定继续吗？", parent=dialog):
                return

            generated_note = ""
            if gen_params is not None:
                try:
                    created = ssh_keys.generate_local_keypair(gen_params[0], comment=gen_params[1])
                except Exception as exc:
                    messagebox.showerror("生成密钥失败", str(exc), parent=dialog)
                    return
                add_keys_list = [created["public_key"]]
                verify_priv_path = created["private_key_path"]
                if bind_key_var.get():
                    bind_priv_path = created["private_key_path"]
                generated_note = f" 已新建本地密钥：{created['private_key_path']}"
                append_log(f"已新建本机密钥对：{created['private_key_path']}（{created['fingerprint']}）")

            remove_pairs = [list(r["identity"]) for r in effective_removes]
            remove_id_set = {r["identity"] for r in effective_removes}

            self.action_busy = True
            scan_btn.configure(state="disabled")
            submit_btn.configure(state="disabled")
            close_btn.configure(state="disabled")
            dialog.protocol("WM_DELETE_WINDOW", lambda: None)

            def exec_worker():
                ok_count = 0

                def run_one(item):
                    ident, r_snap = item
                    addr = f"{r_snap['target'][0]}:{r_snap['target'][1]}"
                    try:
                        res = ssh_keys.apply_authorized_keys_change(
                            r_snap,
                            add_keys=add_keys_list,
                            remove_identities=remove_pairs,
                            verify_new_key_path=verify_priv_path,
                            on_output=lambda msg: pending.put(("log", f"{addr}  {msg}")),
                        )
                        bits = []
                        if res["added"]:
                            bits.append(f"新增 {len(res['added'])} 把")
                        if res["already_present"]:
                            bits.append(f"已存在跳过 {len(res['already_present'])} 把")
                        if res["removed"]:
                            bits.append(f"移除旧公钥 {len(res['removed'])} 把")
                        if res["verified"]:
                            bits.append("免密验证通过")
                        elif res["verify_error"]:
                            bits.append(f"免密验证提示：{res['verify_error']}")
                        if bind_priv_path:
                            bits.append("已绑定本地私钥")
                        pending.put(("log", f"{addr}  ✓ {'，'.join(bits) or '完成'}（当前共 {res['total_keys']} 把公钥）"))
                        pending.put(("host_done", ident, bind_priv_path, remove_id_set))
                        return True
                    except Exception as exc:
                        pending.put(("log", f"{addr}  ✗ 失败：{exc}"))
                        return False

                workers = min(6, max(1, len(eligible)))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    for succeeded in pool.map(run_one, eligible):
                        if succeeded:
                            ok_count += 1
                pending.put(("done", ok_count, len(eligible), generated_note))

            threading.Thread(target=exec_worker, daemon=True).start()
            dialog.after(80, poll_exec)

        submit_btn.configure(command=submit)
        dialog.bind("<Escape>", lambda _e: (not self.action_busy and not scan_state["busy"]) and dialog.destroy())
        self.show_dialog(dialog, 820, 670)

    def exclusive_lock_dialog(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        if self.action_busy:
            messagebox.showinfo("操作进行中", "请等待当前批量操作结束。")
            return

        dialog = self.make_dialog("一键独占锁定", 780, 650, min_w=700, min_h=560)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        header = ttk.Frame(container)
        header.pack(fill="x", pady=(0, 6))
        ttk.Label(header, text=f"目标机器 · {len(selected)} 台", font=(UI_FONT, 12, "bold")).pack(side="left")
        ttk.Label(header, text="先备份原密码与公钥到本地及远端，再生效锁定", style="Summary.TLabel").pack(side="right")

        targets_wrap, targets_box = self.make_scrolled_text(
            container, height=3, wrap="word", relief="flat", bg="#eef4fc", fg="#24354b",
            font=(UI_FONT, 9), padx=10, pady=6
        )
        targets_wrap.pack(fill="x", pady=(0, 10))
        eligible = []
        for ident in selected:
            row = self.targets[ident]
            address = f"{row['target'][0]}:{row['target'][1]}  用户 {row['target'][2]}"
            if row.get("exclusive"):
                targets_box.insert("end", f"{address}  [{self.exclusive_label(row)}，将跳过以防覆盖原始备份]\n")
            elif not row.get("key"):
                targets_box.insert("end", f"{address}  [未确认主机指纹，将跳过]\n")
            else:
                eligible.append(ident)
                targets_box.insert("end", f"{address}  [待独占锁定]\n")
        targets_box.configure(state="disabled")

        pw_frame = ttk.LabelFrame(container, text="1. 统一临时密码（可直接输入自定义密码或随机生成）", padding=10)
        pw_frame.pack(fill="x", pady=(0, 10))
        pw_var = tk.StringVar(value=exclusive.generate_temp_password())
        pw_entry = ttk.Entry(pw_frame, textvariable=pw_var, width=32, show="*")
        pw_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        show_pw = tk.BooleanVar(value=False)

        def toggle_pw():
            pw_entry.configure(show="" if show_pw.get() else "*")

        ttk.Checkbutton(pw_frame, text="显示", variable=show_pw, command=toggle_pw).pack(side="left", padx=(0, 8))
        ttk.Button(pw_frame, text="随机生成", command=lambda: pw_var.set(exclusive.generate_temp_password())).pack(side="left", padx=(0, 6))
        copy_pw_btn = ttk.Button(pw_frame, text="复制密码")
        copy_pw_btn.configure(command=lambda: self._copy_to_clipboard(pw_var.get(), parent=dialog, button=copy_pw_btn, original_label="复制密码"))
        copy_pw_btn.pack(side="left")

        key_frame = ttk.LabelFrame(container, text="2. SSH 公钥策略（原 authorized_keys 将备份并迁移到远端备份目录）", padding=10)
        key_frame.pack(fill="x", pady=(0, 10))
        local_pubkeys = exclusive.list_local_pubkeys()
        detected_path = local_pubkeys[0]["path"] if local_pubkeys else None
        detected_pubkey = local_pubkeys[0]["content"] if local_pubkeys else ""
        key_mode = tk.StringVar(value="custom" if detected_pubkey else "temp")

        mode_row = ttk.Frame(key_frame)
        mode_row.pack(fill="x", pady=(0, 6))
        ttk.Radiobutton(mode_row, text="仅保留我指定的公钥", variable=key_mode, value="custom").pack(side="left", padx=(0, 18))
        ttk.Radiobutton(mode_row, text="本地自动生成临时 Ed25519 密钥对", variable=key_mode, value="temp").pack(side="left")

        key_body = ttk.Frame(key_frame)
        key_body.pack(fill="x")

        temp_panel = ttk.Frame(key_body)
        ttk.Label(temp_panel, text=f"确认后自动生成临时密钥对，私钥保存至：{exclusive.default_keys_dir()}", style="Summary.TLabel").pack(side="left")
        ttk.Button(temp_panel, text="打开目录", command=lambda: self._open_directory(exclusive.default_keys_dir(), parent=dialog)).pack(side="right")

        custom_panel = ttk.Frame(key_body)
        custom_header = ttk.Frame(custom_panel)
        custom_header.pack(fill="x")
        pubkey_hint = f"已自动载入本机公钥：{detected_path}" if detected_path else "可粘贴一条或多条 OpenSSH 公钥（ssh-ed25519 / ssh-rsa 等）"
        pubkey_hint_label = ttk.Label(custom_header, text=pubkey_hint, style="Summary.TLabel")
        pubkey_hint_label.pack(side="left")

        pubkey_wrap, pubkey_text = self.make_scrolled_text(custom_panel, height=3, wrap="word", font=(MONO_FONT, 9))

        def load_pubkey_file():
            chosen = filedialog.askopenfilename(
                parent=dialog,
                title="选择 SSH 公钥文件",
                initialdir=str(Path.home() / ".ssh") if (Path.home() / ".ssh").exists() else str(Path.home()),
                filetypes=[("SSH 公钥 (*.pub)", "*.pub"), ("所有文件", "*.*")],
            )
            if not chosen:
                return
            try:
                content = Path(chosen).read_text(encoding="utf-8").strip()
                exclusive.validate_public_keys(content)
            except Exception as exc:
                messagebox.showerror("公钥文件无效", str(exc), parent=dialog)
                return
            key_mode.set("custom")
            pubkey_text.delete("1.0", tk.END)
            pubkey_text.insert("1.0", content)
            pubkey_hint_label.configure(text=f"已载入：{chosen}")
            sync_key_mode()

        ttk.Button(custom_header, text="导入 .pub 文件…", command=load_pubkey_file).pack(side="right")
        if len(local_pubkeys) > 1:
            local_key_map = {item["name"]: item for item in local_pubkeys}
            local_key_var = tk.StringVar(value=local_pubkeys[0]["name"])

            def on_local_key_chosen(_event=None):
                picked = local_key_map.get(local_key_var.get())
                if not picked:
                    return
                pubkey_text.delete("1.0", tk.END)
                pubkey_text.insert("1.0", picked["content"])
                pubkey_hint_label.configure(text=f"已载入本机公钥：{picked['path']}")

            key_combo = ttk.Combobox(
                custom_header,
                textvariable=local_key_var,
                values=[item["name"] for item in local_pubkeys],
                state="readonly",
                width=26,
            )
            key_combo.bind("<<ComboboxSelected>>", on_local_key_chosen)
            key_combo.pack(side="right", padx=(0, 8))
            ttk.Label(custom_header, text="本机公钥：", style="Summary.TLabel").pack(side="right")
        pubkey_wrap.pack(fill="x", pady=(4, 0))
        if detected_pubkey:
            pubkey_text.insert("1.0", detected_pubkey)

        def sync_key_mode(*_args):
            if key_mode.get() == "custom":
                temp_panel.pack_forget()
                custom_panel.pack(fill="x")
            else:
                custom_panel.pack_forget()
                temp_panel.pack(fill="x", pady=(2, 0))

        key_mode.trace_add("write", sync_key_mode)
        sync_key_mode()

        opt_frame = ttk.LabelFrame(container, text="3. 远端备份路径与踢出策略", padding=10)
        opt_frame.pack(fill="x", pady=(0, 10))
        backup_row = ttk.Frame(opt_frame)
        backup_row.pack(fill="x", pady=(0, 6))
        ttk.Label(backup_row, text="远端备份目录：").pack(side="left")
        backup_dir_var = tk.StringVar(value=exclusive.DEFAULT_BACKUP_DIR)
        ttk.Entry(backup_row, textvariable=backup_dir_var, width=42).pack(side="left", fill="x", expand=True, padx=(6, 0))

        kick_var = tk.BooleanVar(value=True)
        keep_ip_var = tk.BooleanVar(value=False)
        keep_ip_check = ttk.Checkbutton(opt_frame, text="保留来自本机同一源 IP 的已有 SSH 连接（如当前已打开的 Xshell / VS Code）", variable=keep_ip_var)

        def sync_kick():
            keep_ip_check.configure(state="normal" if kick_var.get() else "disabled")
            if not kick_var.get():
                keep_ip_var.set(False)

        ttk.Checkbutton(opt_frame, text="踢掉其他所有 SSH 连接（自动保护 sshd 主进程与本程序当前通道）", variable=kick_var, command=sync_kick).pack(anchor="w")
        keep_ip_check.pack(anchor="w", padx=(20, 0), pady=(2, 0))

        sched_var = tk.BooleanVar(value=False)
        sched_row = ttk.Frame(opt_frame)
        sched_row.pack(fill="x", pady=(6, 0))
        picker_row, get_sched_iso, set_sched_enabled = self._build_datetime_picker(sched_row)

        def sync_sched():
            set_sched_enabled(sched_var.get())

        ttk.Checkbutton(
            sched_row,
            text="定时自动恢复解锁：",
            variable=sched_var,
            command=sync_sched,
        ).pack(side="left", padx=(0, 6))
        picker_row.pack(side="left")
        sync_sched()

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        summary_state = {"text": "", "key_path": None}
        preflight_state = {"passed_idents": [], "checked_params": None}

        copy_summary_btn = ttk.Button(bottom, text="复制临时连接信息", state="disabled")
        copy_summary_btn.configure(
            command=lambda: self._copy_to_clipboard(summary_state["text"], parent=dialog, button=copy_summary_btn, original_label="复制临时连接信息")
        )
        copy_summary_btn.pack(side="left")

        close_btn = ttk.Button(bottom, text="取消", command=dialog.destroy)
        close_btn.pack(side="right", padx=(8, 0))

        result_wrap, result = self.make_scrolled_text(
            container, height=7, wrap="word", state="disabled", font=(UI_FONT, 9),
            bg="#ffffff", fg="#24354b", relief="solid", borderwidth=1, padx=8, pady=6
        )
        result.tag_configure("pass", foreground="#147861")
        result.tag_configure("warn", foreground="#ab5311")
        result.tag_configure("fail", foreground="#b91c1c")
        result.tag_configure("head", foreground="#1f3b5c", font=(UI_FONT, 9, "bold"))
        result_wrap.pack(fill="both", expand=True)

        def on_escape(_event=None):
            if not self.action_busy:
                dialog.destroy()

        dialog.bind("<Escape>", on_escape)

        pending = queue.Queue()

        def clear_log():
            result.configure(state="normal")
            result.delete("1.0", tk.END)
            result.configure(state="disabled")

        def append_log(line, tag=None):
            result.configure(state="normal")
            if tag:
                result.insert("end", line + "\n", tag)
            else:
                result.insert("end", line + "\n")
            result.see("end")
            result.configure(state="disabled")

        def invalidate_preflight(*_args):
            if preflight_state["passed_idents"] or preflight_state["checked_params"] is not None:
                preflight_state["passed_idents"] = []
                preflight_state["checked_params"] = None
                submit_btn.configure(text="第二步：确认执行独占锁定", state="disabled")

        backup_dir_var.trace_add("write", invalidate_preflight)
        kick_var.trace_add("write", invalidate_preflight)
        keep_ip_var.trace_add("write", invalidate_preflight)

        def preflight_worker(jobs, backup_dir, kick_others, keep_same_ip):
            passed = []
            failed = 0
            pending.put(("log", f"开始只读前置安全检查（共 {len(jobs)} 台，不会修改服务器任何文件、密码或连接）…", "head"))
            for ident, row_snapshot in jobs:
                address = f"{row_snapshot['target'][0]}:{row_snapshot['target'][1]}"
                try:
                    report = exclusive.preflight_check_machine(
                        row_snapshot,
                        backup_dir=backup_dir,
                        kick_others=kick_others,
                        keep_same_ip=keep_same_ip,
                    )
                except Exception as exc:
                    failed += 1
                    pending.put(("log", f"✗ [拦截] {address}  前置检查连接/执行失败：{exc}", "fail"))
                    continue

                info = report.get("info") or {}
                warnings = report.get("warnings") or []
                errors = report.get("errors") or []
                if report.get("ok"):
                    passed.append(ident)
                    ak_desc = (
                        f"原 authorized_keys {info.get('auth_keys_count', 0)} 条（{info.get('auth_keys_bytes', 0)} 字节）"
                        if info.get("auth_keys_exists")
                        else "原无 authorized_keys 文件"
                    )
                    free_desc = f"备份分区剩余 {info['backup_free_mb']} MB" if info.get("backup_free_mb") is not None else "分区可写"
                    ssh_count = info.get("other_ssh_count", 0)
                    ssh_desc = f"其他 SSH 连接 {ssh_count} 个"
                    if info.get("kept_same_ip_count"):
                        ssh_desc += f"（保留同源 IP {info['kept_same_ip_count']} 个）"
                    pending.put(("log", f"✓ [通过] {address}  /etc/shadow 可读写且恢复工具就绪 · {ak_desc} · {free_desc} · {ssh_desc}", "pass"))
                    preview = info.get("other_ssh_preview") or []
                    if kick_others and preview:
                        pending.put(("log", "    将被踢出连接预览：" + ", ".join(preview), None))
                else:
                    failed += 1
                    pending.put(("log", f"✗ [拦截] {address}  未通过安全检查，将禁止锁定：", "fail"))
                    for err_msg in errors:
                        pending.put(("log", f"    · 阻断项：{err_msg}", "fail"))
                for warn_msg in warnings:
                    pending.put(("log", f"    ⚠ 提示：{warn_msg}", "warn"))

            pending.put(("preflight_done", passed, failed, len(jobs), (backup_dir, kick_others, keep_same_ip)))

        def worker(jobs, temp_password, public_keys, backup_dir, kick_others, keep_same_ip, selected_mode, saved_key_path, auto_restore_at):
            job_idents = [ident for ident, _ in jobs]
            succeeded_targets = []
            for ident, row_snapshot in jobs:
                address = f"{row_snapshot['target'][0]}:{row_snapshot['target'][1]}"
                try:
                    def stage_hook(record, machine_id=ident):
                        done_event = threading.Event()
                        pending.put(("stage_backup", machine_id, record, done_event))
                        if not done_event.wait(timeout=15):
                            raise RuntimeError("本地保存加密备份超时，已中止远程变更")

                    def rollback_hook(machine_id=ident):
                        done_event = threading.Event()
                        pending.put(("rolled_back", machine_id, done_event))
                        done_event.wait(timeout=15)

                    outcome = exclusive.lock_machine(
                        row_snapshot,
                        temp_password=temp_password,
                        public_keys=public_keys,
                        backup_dir=backup_dir,
                        kick_others=kick_others,
                        keep_same_ip=keep_same_ip,
                        key_mode=selected_mode,
                        temp_key_path=saved_key_path,
                        on_output=lambda msg, host=address: pending.put(("log", f"{host}  {msg}", None)),
                        on_backup_ready=stage_hook,
                        on_rollback=rollback_hook,
                    )
                    if auto_restore_at:
                        outcome["backup"]["auto_restore_at"] = auto_restore_at
                        outcome["backup"]["auto_restore_cleanup_key"] = True
                    done_event = threading.Event()
                    pending.put(("locked", ident, temp_password, outcome["backup"], done_event))
                    done_event.wait(timeout=15)
                    effective_key = outcome["backup"].get("temp_key_path") or outcome["backup"].get("auth_key_path")
                    succeeded_targets.append((row_snapshot["target"], effective_key))
                except Exception as exc:
                    pending.put(("log", f"{address}  独占锁定失败：{exc}", "fail"))
            pending.put(("done", job_idents, succeeded_targets, temp_password, saved_key_path))

        def poll():
            while not pending.empty():
                item = pending.get_nowait()
                kind = item[0]
                if kind == "log":
                    append_log(item[1], item[2] if len(item) > 2 else None)
                elif kind == "preflight_done":
                    _, passed_idents, failed_count, total_count, params_sig = item
                    self.action_busy = False
                    dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
                    check_btn.configure(state="normal")
                    close_btn.configure(state="normal")
                    preflight_state["passed_idents"] = passed_idents
                    preflight_state["checked_params"] = params_sig
                    if passed_idents:
                        submit_btn.configure(text=f"第二步：确认执行锁定（{len(passed_idents)} 台）", state="normal")
                        note = f"前置安全检查完成：{len(passed_idents)} / {total_count} 台通过"
                        if failed_count:
                            note += f"（{failed_count} 台被拦截，执行时会自动跳过）"
                        note += "。请核对上方结果后，点击「第二步：确认执行锁定」。"
                        append_log(note, "pass" if not failed_count else "warn")
                    else:
                        submit_btn.configure(text="第二步：确认执行独占锁定", state="disabled")
                        append_log(f"前置安全检查未通过：0 / {total_count} 台通过，已阻止执行锁定。请先排查上方阻断项。", "fail")
                    return
                elif kind == "stage_backup":
                    _, ident, record, done_event = item
                    row = self.targets.get(ident)
                    if row is not None:
                        row["exclusive"] = record
                        self.persist()
                        self.refresh_overview()
                    done_event.set()
                elif kind == "rolled_back":
                    _, ident, done_event = item
                    row = self.targets.get(ident)
                    if row is not None:
                        row["exclusive"] = None
                        self.persist()
                        self.refresh_overview()
                        self.render()
                    done_event.set()
                elif kind == "locked":
                    _, ident, new_password, record, done_event = item
                    row = self.targets.get(ident)
                    if row is not None:
                        row["password"] = new_password
                        row["exclusive"] = record
                        row["failures"] = 0
                        row["paused"] = False
                        row["ssh_key_rejected"] = False
                        row["key_status_note"] = ""
                        row["proc_password_failed"] = False
                        row["proc_password_blocked"].clear()
                        row["due"] = 0
                        self.persist()
                        self._sync_sleep_prevention()
                        self.refresh_overview()
                        self.render()
                    done_event.set()
                elif kind == "done":
                    _, job_idents, succeeded_targets, used_pw, used_key_path = item
                    for ident in job_idents:
                        row = self.targets.get(ident)
                        if row is not None:
                            row["exclusive_busy"] = False
                            row["due"] = 0
                    self.action_busy = False
                    dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
                    close_btn.configure(text="完成并关闭", state="normal")
                    if succeeded_targets:
                        lines = [f"统一临时密码：{used_pw}"]
                        first_key = used_key_path or next((kp for _, kp in succeeded_targets if kp), None)
                        if used_key_path:
                            lines.append(f"本地临时私钥：{used_key_path}")
                        elif first_key:
                            lines.append(f"匹配本机私钥：{first_key}")
                        lines.append("SSH 登录命令：")
                        for target, key_path in succeeded_targets:
                            lines.append("  " + self._format_ssh_command(target, key_path))
                        summary_state["text"] = "\n".join(lines)
                        summary_state["key_path"] = first_key
                        copy_summary_btn.configure(state="normal")
                        append_log(f"完成：成功锁定 {len(succeeded_targets)} / {len(job_idents)} 台机器。", "pass")
                        if used_key_path:
                            append_log(f"临时私钥已保存至：{used_key_path}", "head")
                        elif first_key:
                            append_log(f"匹配本机私钥：{first_key}", "head")
                    else:
                        append_log("未成功锁定任何机器，请检查上方错误信息。", "fail")
                    self.render()
                    return
            dialog.after(150, poll)

        def run_preflight():
            if not eligible:
                messagebox.showinfo("无可锁定机器", "选中的机器均已锁定或尚未确认主机指纹。", parent=dialog)
                return
            try:
                exclusive.validate_temp_password(pw_var.get())
                clean_backup = exclusive.validate_backup_dir(backup_dir_var.get())
                if key_mode.get() == "custom":
                    exclusive.validate_public_keys(pubkey_text.get("1.0", "end-1c"))
                if sched_var.get():
                    get_sched_iso()
            except Exception as exc:
                messagebox.showerror("参数校验失败", str(exc), parent=dialog)
                return
            if self.action_busy:
                return
            self.action_busy = True
            preflight_state["passed_idents"] = []
            preflight_state["checked_params"] = None
            check_btn.configure(state="disabled")
            submit_btn.configure(text="第二步：确认执行独占锁定", state="disabled")
            close_btn.configure(state="disabled")
            dialog.protocol("WM_DELETE_WINDOW", lambda: None)
            clear_log()
            jobs = [(ident, dict(self.targets[ident])) for ident in eligible if ident in self.targets]
            threading.Thread(
                target=preflight_worker,
                args=(jobs, clean_backup, kick_var.get(), keep_ip_var.get()),
                daemon=True,
            ).start()
            poll()

        def submit():
            passed_idents = [ident for ident in preflight_state["passed_idents"] if ident in self.targets and not self.targets[ident].get("exclusive")]
            if not passed_idents:
                messagebox.showinfo("请先执行安全检查", "请先点击「第一步：前置安全检查（只读）」，确认目标机器全部必要条件满足后再执行锁定。", parent=dialog)
                return
            try:
                temp_password = exclusive.validate_temp_password(pw_var.get())
                clean_backup = exclusive.validate_backup_dir(backup_dir_var.get())
                selected_mode = key_mode.get()
                public_keys = None
                if selected_mode == "custom":
                    public_keys = exclusive.validate_public_keys(pubkey_text.get("1.0", "end-1c"))
                auto_restore_at = get_sched_iso() if sched_var.get() else None
            except Exception as exc:
                messagebox.showerror("参数校验失败", str(exc), parent=dialog)
                return

            if preflight_state["checked_params"] != (clean_backup, kick_var.get(), keep_ip_var.get()):
                messagebox.showinfo("参数已修改", "备份目录或踢出策略在检查后发生了变动，请重新执行一次前置安全检查。", parent=dialog)
                invalidate_preflight()
                return

            skipped_count = len(eligible) - len(passed_idents)
            confirm_text = (
                f"已通过只读前置安全检查：{len(passed_idents)} 台机器"
                + (f"（另有 {skipped_count} 台未通过检查，将自动跳过）\n" if skipped_count else "\n")
                + f"\n即将按以下安全顺序执行：\n"
                + f"1. 备份原始 /etc/shadow 哈希与 authorized_keys 至 {clean_backup}/<用户> 及本地加密配置\n"
                + "2. 仅保留本次指定的公钥，并统一更改为临时密码\n"
                + "3. 保持原 SSH 连接不断开，先验证新临时密码与本机私钥可登录（失败则自动回滚还原）\n"
                + ("4. 新凭据验证通过后，再踢掉其他 SSH 连接\n" if kick_var.get() else "")
                + (f"5. 定时恢复：将于 {exclusive.format_restore_time_full(auto_restore_at)} 自动执行恢复解锁（随时可手动恢复或取消）\n" if auto_restore_at else "")
                + "\n确认正式执行独占锁定吗？"
            )
            if not messagebox.askyesno("最终确认执行独占锁定", confirm_text, parent=dialog):
                return
            if self.action_busy:
                return
            saved_key_path = None
            if selected_mode != "custom":
                try:
                    private_pem, public_line, fp = exclusive.generate_temp_keypair()
                    saved_key_path = exclusive.save_temp_private_key(private_pem)
                    public_keys = exclusive.validate_public_keys(public_line)
                    append_log(f"已生成本地临时 Ed25519 密钥对（{fp}），私钥已保存至：{saved_key_path}", "head")
                except Exception as exc:
                    messagebox.showerror("生成临时密钥失败", str(exc), parent=dialog)
                    return
            self.action_busy = True
            check_btn.configure(state="disabled")
            submit_btn.configure(state="disabled")
            close_btn.configure(state="disabled")
            dialog.protocol("WM_DELETE_WINDOW", lambda: None)
            append_log("──────── 开始正式执行独占锁定 ────────", "head")
            jobs = []
            for ident in passed_idents:
                row = self.targets[ident]
                row["exclusive_busy"] = True
                row["generation"] = row.get("generation", 0) + 1
                row["in_flight"] = False
                jobs.append((ident, dict(row)))
            threading.Thread(
                target=worker,
                args=(jobs, temp_password, public_keys, clean_backup, kick_var.get(), keep_ip_var.get(), selected_mode, saved_key_path, auto_restore_at),
                daemon=True,
            ).start()
            poll()

        submit_btn = ttk.Button(bottom, text="第二步：确认执行独占锁定", style="Primary.TButton", state="disabled", command=submit)
        submit_btn.pack(side="right")
        check_btn = ttk.Button(bottom, text="第一步：前置安全检查（只读）", command=run_preflight, state="normal" if eligible else "disabled")
        check_btn.pack(side="right", padx=(0, 8))
        append_log("提示：为防止改不回密码或还原不了密钥，正式锁定前必须先执行「第一步：前置安全检查（只读）」。", "head")
        self.show_dialog(dialog, 820, 680)

    def exclusive_restore_dialog(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        if self.action_busy:
            messagebox.showinfo("操作进行中", "请等待当前批量操作结束。")
            return

        dialog = self.make_dialog("一键恢复解锁", 740, 520, min_w=660, min_h=460)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        header = ttk.Frame(container)
        header.pack(fill="x", pady=(0, 6))
        ttk.Label(header, text=f"目标机器 · {len(selected)} 台", font=(UI_FONT, 12, "bold")).pack(side="left")
        ttk.Label(header, text="整文件还原原始公钥与原始密码，不残留临时密钥", style="Summary.TLabel").pack(side="right")

        targets_wrap, targets_box = self.make_scrolled_text(
            container, height=5, wrap="word", relief="flat", bg="#eef4fc", fg="#24354b",
            font=(UI_FONT, 9), padx=10, pady=6
        )
        targets_wrap.pack(fill="x", pady=(0, 10))
        eligible = []
        for ident in selected:
            row = self.targets[ident]
            address = f"{row['target'][0]}:{row['target'][1]}  用户 {row['target'][2]}"
            info = row.get("exclusive")
            if not info:
                targets_box.insert("end", f"{address}  [未锁定，将跳过]\n")
            elif row.get("exclusive_busy"):
                targets_box.insert("end", f"{address}  [正在执行自动恢复，将跳过]\n")
            else:
                eligible.append(ident)
                targets_box.insert(
                    "end",
                    f"{address}  [{self.exclusive_label(row)} · 锁定于 {info.get('locked_at', '未知')} · 备份目录 {info.get('remote_backup_dir', '')}]\n",
                )
        targets_box.configure(state="disabled")

        cleanup_key_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            container,
            text="若无其他已锁定机器共用，恢复成功后删除对应的本地临时私钥文件",
            variable=cleanup_key_var,
        ).pack(anchor="w", pady=(0, 8))

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        close_btn = ttk.Button(bottom, text="取消", command=dialog.destroy)
        close_btn.pack(side="right", padx=(8, 0))

        result_wrap, result = self.make_scrolled_text(
            container, height=8, wrap="word", state="disabled", font=(UI_FONT, 9),
            bg="#ffffff", fg="#24354b", relief="solid", borderwidth=1, padx=8, pady=6
        )
        result_wrap.pack(fill="both", expand=True)
        dialog.bind("<Escape>", lambda _e: (not self.action_busy) and dialog.destroy())

        pending = queue.Queue()

        def append_log(line):
            result.configure(state="normal")
            result.insert("end", line + "\n")
            result.see("end")
            result.configure(state="disabled")

        def worker(jobs, delete_temp_keys):
            job_idents = [ident for ident, _ in jobs]
            restored_count = 0
            for ident, row_snapshot in jobs:
                address = f"{row_snapshot['target'][0]}:{row_snapshot['target'][1]}"
                try:
                    outcome = exclusive.restore_machine(
                        row_snapshot,
                        on_output=lambda msg, host=address: pending.put(("log", f"{host}  {msg}")),
                    )
                    done_event = threading.Event()
                    pending.put(("restored", ident, outcome["original_password"], outcome.get("temp_key_path"), delete_temp_keys, done_event))
                    done_event.wait(timeout=15)
                    restored_count += 1
                except Exception as exc:
                    pending.put(("log", f"{address}  恢复解锁失败：{exc}"))
            pending.put(("done", job_idents, restored_count))

        def poll():
            while not pending.empty():
                item = pending.get_nowait()
                kind = item[0]
                if kind == "log":
                    append_log(item[1])
                elif kind == "restored":
                    _, ident, original_password, temp_key_path, delete_temp_keys, done_event = item
                    row = self.targets.get(ident)
                    if row is not None:
                        if original_password:
                            row["password"] = original_password
                        row["exclusive"] = None
                        row["failures"] = 0
                        row["paused"] = False
                        row["ssh_key_rejected"] = False
                        row["key_status_note"] = ""
                        row["proc_password_failed"] = False
                        row["proc_password_blocked"].clear()
                        row.pop("auto_restore_missed", None)
                        row.pop("auto_restore_failed", None)
                        row.pop("auto_restore_attempts", None)
                        row.pop("auto_restore_retry_at", None)
                        row["due"] = 0
                        self.persist()
                        self._sync_sleep_prevention()
                        if delete_temp_keys and temp_key_path:
                            still_used = any(
                                (other.get("exclusive") or {}).get("temp_key_path") == temp_key_path
                                for other in self.targets.values()
                            )
                            if not still_used and os.path.isfile(temp_key_path):
                                try:
                                    os.unlink(temp_key_path)
                                    append_log(f"已清理不再使用的本地临时私钥：{temp_key_path}")
                                except OSError:
                                    pass
                        self.refresh_overview()
                        self.render()
                    done_event.set()
                elif kind == "done":
                    _, job_idents, restored_count = item
                    for ident in job_idents:
                        row = self.targets.get(ident)
                        if row is not None:
                            row["exclusive_busy"] = False
                            row["due"] = 0
                    self.action_busy = False
                    dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
                    close_btn.configure(text="完成并关闭", state="normal")
                    append_log(f"完成：成功恢复 {restored_count} / {len(job_idents)} 台机器的原始公钥与密码。")
                    self.render()
                    return
            dialog.after(150, poll)

        def submit():
            if not eligible:
                messagebox.showinfo("无需恢复", "选中的机器当前均未处于独占锁定状态。", parent=dialog)
                return
            if not messagebox.askyesno(
                "确认一键恢复解锁",
                f"即将把 {len(eligible)} 台机器恢复为锁定前的原始公钥和原始密码，并清理远端备份目录。\n\n确认立即恢复吗？",
                parent=dialog,
            ):
                return
            if self.action_busy:
                return
            self.action_busy = True
            submit_btn.configure(state="disabled")
            close_btn.configure(state="disabled")
            dialog.protocol("WM_DELETE_WINDOW", lambda: None)
            jobs = []
            for ident in eligible:
                row = self.targets[ident]
                row["exclusive_busy"] = True
                row["generation"] = row.get("generation", 0) + 1
                row["in_flight"] = False
                jobs.append((ident, dict(row)))
            threading.Thread(target=worker, args=(jobs, cleanup_key_var.get()), daemon=True).start()
            poll()

        submit_btn = ttk.Button(bottom, text="确认一键恢复解锁", style="Primary.TButton", command=submit)
        submit_btn.pack(side="right")
        self.show_dialog(dialog, 740, 520)

    def exclusive_info_dialog(self):
        selected = self.table.selection()
        candidates = [self.targets[ident] for ident in selected if self.targets[ident].get("exclusive")]
        if not candidates:
            candidates = [row for _, row in self.visible_items() if row.get("exclusive")]
        if not candidates:
            candidates = [row for row in self.targets.values() if row.get("exclusive")]
        if not candidates:
            messagebox.showinfo("独占状态", "当前没有处于独占锁定状态的机器。")
            return

        dialog = self.make_dialog("独占锁定凭据与状态", 740, 480, min_w=640, min_h=400)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        show_secret = tk.BooleanVar(value=False)
        bar = ttk.Frame(container)
        bar.pack(side="bottom", fill="x", pady=(10, 0))
        box_wrap, box = self.make_scrolled_text(
            container, height=12, wrap="word", font=(MONO_FONT, 10),
            bg="#142338", fg="#d8e8fa", relief="flat", padx=12, pady=10
        )
        box_wrap.pack(fill="both", expand=True)

        def build_text(reveal):
            lines = []
            for row in candidates:
                info = row["exclusive"]
                ip, port, user = row["target"]
                pw_display = row["password"] if reveal else "••••••••（点击下方「显示明文密码」查看）"
                lines.append(f"机器：{ip}:{port}  用户：{user}  状态：{self.exclusive_label(row)}")
                lines.append(f"  锁定时间：{info.get('locked_at', '未知')}")
                if info.get("auto_restore_at"):
                    lines.append(f"  定时恢复：{exclusive.format_restore_time_full(info['auto_restore_at'])}")
                lines.append(f"  远端备份：{info.get('remote_backup_dir', '未知')}")
                lines.append(f"  临时密码：{pw_display}")
                key_path = self.row_ssh_key_path(row)
                if key_path:
                    key_label = "本地临时私钥" if info.get("temp_key_path") == key_path else "匹配本机私钥"
                    lines.append(f"  {key_label}：{key_path}")
                lines.append(f"  登录命令：{self._format_ssh_command(row['target'], key_path)}")
                lines.append("")
            return "\n".join(lines).rstrip()

        def refresh_text():
            self.set_text(box, build_text(show_secret.get()))

        refresh_text()

        ttk.Checkbutton(bar, text="显示明文密码", variable=show_secret, command=refresh_text).pack(side="left")
        ttk.Button(bar, text="关闭", command=dialog.destroy).pack(side="right", padx=(8, 0))
        copy_info_btn = ttk.Button(bar, text="复制连接信息（含密码）", style="Primary.TButton")
        copy_info_btn.configure(
            command=lambda: self._copy_to_clipboard(build_text(True), parent=dialog, button=copy_info_btn, original_label="复制连接信息（含密码）")
        )
        copy_info_btn.pack(side="right")
        ttk.Button(
            bar,
            text="打开密钥目录",
            command=lambda: self._open_directory(exclusive.default_keys_dir(), parent=dialog),
        ).pack(side="right", padx=(0, 8))
        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        self.show_dialog(dialog, 740, 480)

    def batch_dialog(self, kind):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        if self.action_busy:
            messagebox.showinfo("操作进行中", "请等待当前批量操作结束。")
            return
        rows = [(ident, dict(self.targets[ident])) for ident in selected]
        dialog = self.make_dialog({"wall": "发送通知", "cache": "释放 host 页缓存", "kill": "结束 NPU 进程"}[kind], 760, 600, min_w=680, min_h=520)
        ttk.Label(dialog, text=f"目标机器 · {len(rows)} 台", font=(UI_FONT, 12, "bold")).pack(anchor="w", padx=16, pady=(16, 0))
        targets_wrap, targets = self.make_scrolled_text(dialog, height=6, wrap="word", relief="flat", bg="#eef4fc", fg="#24354b", padx=10, pady=8)
        targets_wrap.pack(fill="both", expand=True, padx=16, pady=10)
        plans = []
        for ident, row in rows:
            processes = list({p["pid"]: p for p in (row.get("resources") or {}).get("processes", [])}.values())
            plans.append((ident, row, processes))
            targets.insert("end", f"{row['target'][0]}:{row['target'][1]}  用户 {row['target'][2]}\n")
            if kind == "kill":
                for process in processes:
                    targets.insert("end", f"  PID {process['pid']}  {process['name']}  {process.get('cwd', '')}\n")
                if not processes:
                    targets.insert("end", "  没有可确认的 NPU 占用进程，将跳过\n")
        targets.configure(state="disabled")
        if kind == "kill":
            ttk.Label(
                dialog,
                text="一键连根停止：自动连同对应的任务启动器（torchrun / vLLM / SGLang / Ray 会话等）及子进程一并清理；先发 SIGTERM 等 3 秒，未退出自动 SIGKILL 强杀。\n系统服务、SSH、Shell 及容器本身受硬边界保护，绝不会被误杀。",
                wraplength=710,
                style="Summary.TLabel",
            ).pack(anchor="w", padx=16, pady=(0, 6))
        if kind == "cache":
            ttk.Label(dialog, text="执行 sync 后写入 drop_caches=1，仅释放可回收的文件页缓存。\n文件内容和进程继续保留。需要 root 权限，后续磁盘读取可能暂时增加。").pack(padx=16)
        notice = tk.Text(dialog, height=4, wrap="word")
        if kind == "wall":
            notice.pack(fill="x", padx=16)
            notice.insert("1.0", actions.DEFAULT_NOTICE)
            ttk.Label(dialog, text="wall 广播给目标机器上接收通知的登录终端。").pack(padx=16)
        button_bar = ttk.Frame(dialog)
        button_bar.pack(side="bottom", fill="x", padx=16, pady=(6, 12))
        close_btn = ttk.Button(button_bar, text="取消", command=dialog.destroy)
        close_btn.pack(side="right", padx=(8, 0))
        result_wrap, result = self.make_scrolled_text(
            dialog, height=7, wrap="word", state="disabled", font=(UI_FONT, 9),
            bg="#ffffff", fg="#24354b", relief="solid", borderwidth=1, padx=8, pady=6
        )
        result_wrap.pack(fill="both", expand=True, padx=16, pady=(6, 4))
        pending = queue.Queue()

        def run_one(ident, row, remote_command):
            address = f"{row['target'][0]}:{row['target'][1]}"
            try:
                pending.put(f"{address}  正在连接并执行，请等待…")
                stream_cb = None if kind == "kill" else (
                    lambda text, host=address: pending.put(f"{host}  {text.strip()}")
                )
                output = actions.run(row, remote_command, kind=kind, on_output=stream_cb)
                if kind == "kill":
                    summary_line, detail_lines = actions.format_kill_result(output)
                    pending.put(f"{address}  {summary_line}")
                    for line in detail_lines[:10]:
                        pending.put(f"    · {line}")
                    if len(detail_lines) > 10:
                        pending.put(f"    · … 等共 {len(detail_lines)} 条进程记录")
                else:
                    pending.put(f"{address}  命令已正常结束" if output.strip() else
                                f"{address}  命令执行成功（通知是否被阅读无法确认）")
            except Exception as exc:
                pending.put(f"{address}  失败或结果未确认：{exc}")

        def worker(jobs, skipped_notes):
            for note in skipped_notes:
                pending.put(note)
            if len(jobs) <= 1:
                for ident, row, remote_command in jobs:
                    run_one(ident, row, remote_command)
            else:
                max_workers = min(8, len(jobs))
                with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
                    futures = [executor.submit(run_one, ident, row, remote_command) for ident, row, remote_command in jobs]
                    for fut in futures:
                        fut.result()
            pending.put(("done", [ident for ident, _, _ in jobs]))

        def poll():
            while not pending.empty():
                value = pending.get_nowait()
                if isinstance(value, tuple) and value[0] == "done":
                    finished_idents = value[1]
                    self.action_busy = False
                    dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
                    close_btn.configure(text="完成并关闭", state="normal")
                    if kind == "kill":
                        for ident in finished_idents:
                            row = self.targets.get(ident)
                            if row is not None and not row.get("paused") and self.is_in_active_group(row):
                                row["due"] = 0
                    return
                result.configure(state="normal")
                result.insert("end", value + "\n")
                result.see("end")
                result.configure(state="disabled")
            dialog.after(150, poll)

        def submit():
            jobs = []
            skipped_notes = []
            for ident, row, processes in plans:
                if kind == "kill" and not processes:
                    continue
                try:
                    cmd = actions.command(kind, processes, notice.get("1.0", "end-1c"))
                except (ValueError, KeyError, TypeError) as exc:
                    if kind == "kill":
                        skipped_notes.append(f"{row['target'][0]}:{row['target'][1]}  已跳过：{exc}")
                        continue
                    messagebox.showerror("无法执行", str(exc), parent=dialog)
                    return
                jobs.append((ident, row, cmd))
            if not jobs:
                detail = "\n".join(skipped_notes) if skipped_notes else "选中的机器没有可处理的进程。"
                messagebox.showinfo("无需执行", detail, parent=dialog)
                return
            if self.action_busy:
                return
            self.action_busy = True
            button.configure(state="disabled")
            close_btn.configure(state="disabled")
            dialog.protocol("WM_DELETE_WINDOW", lambda: None)
            threading.Thread(target=worker, args=(jobs, skipped_notes), daemon=True).start()
            poll()

        button = ttk.Button(button_bar, text="确认发送" if kind == "wall" else "确认执行", style="Primary.TButton", command=submit)
        button.pack(side="right")
        dialog.bind("<Escape>", lambda _e: (not self.action_busy) and dialog.destroy())
        self.show_dialog(dialog, 760, 600)

    def make_table(self, parent, columns, widths, height, expand=False):
        container = ttk.Frame(parent)
        container.pack(fill="both", expand=expand)
        table = ttk.Treeview(container, columns=columns, show="headings", height=height, selectmode="browse")
        for name, width in zip(columns, widths):
            table.heading(name, text=name, anchor="center")
            table.column(name, width=width, minwidth=45, anchor="center")
        scroll = ttk.Scrollbar(container, command=table.yview)
        table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        horizontal = ttk.Scrollbar(container, orient="horizontal", command=table.xview)

        def _sync_hscroll(first, last):
            horizontal.set(first, last)
            if float(first) <= 0.0 and float(last) >= 1.0:
                if horizontal.winfo_manager():
                    horizontal.pack_forget()
            elif not horizontal.winfo_manager():
                horizontal.pack(side="bottom", fill="x", before=table)

        table.configure(xscrollcommand=_sync_hscroll)
        table.pack(fill="both", expand=True)
        table.tag_configure("busy", foreground="#c2410c", background="#fff7ed", font=(UI_FONT, 10, "bold"))
        table.tag_configure("error", foreground="#b91c1c", background="#fef2f2", font=(UI_FONT, 10, "bold"))
        table.tag_configure("ok", foreground="#147861")
        table.tag_configure("unknown", foreground="#5b6b7d")
        return table

    def open_details(self, event=None):
        if self.table.selection():
            self.render()
            self.detail_tabs.focus_set()

    def refresh_overview(self):
        visible = self.visible_items()
        visible_rows = [row for _, row in visible]
        online = sum(row.get("connection_status") == "连接成功" for row in visible_rows)
        known = [row for row in visible_rows if (row.get("resources") or {}).get("devices")]
        busy = sum(summarize(row["resources"])[0].startswith(("有进程占用", "有负载")) for row in known)
        locked = sum(bool(row.get("exclusive")) and row["exclusive"].get("state") == "locked" for row in visible_rows)
        abnormal = 0
        for ident, row in visible:
            values, tag = self.row_status_summary(row)
            if tag == "error":
                abnormal += 1
            if not self.table.exists(ident):
                continue
            self.table.set(ident, "分组", self.format_groups(row))
            self.table.set(ident, "独占状态", self.exclusive_label(row))
            for column, value in zip(("占用状态", "占用 NPU", "负载未归属", "平均利用率", "显存 GiB", "进程数"), values):
                self.table.set(ident, column, value)
            self.table.item(ident, tags=(tag,))
        if self.active_group == storage.ALL_GROUP:
            prefix = f"机器 {len(visible_rows)} 台"
        else:
            prefix = f"分组「{self.active_group}」 {len(visible_rows)} / {len(self.targets)} 台"
        summary = f"{prefix}    ·    已连接 {online} 台    ·    有占用或负载 {busy} 台    ·    占用未知 {len(visible_rows) - len(known)} 台"
        if abnormal:
            summary += f"    ·    采集异常 {abnormal} 台"
        if locked:
            summary += f"    ·    已独占 {locked} 台"
        self.summary.configure(text=summary)

    def set_text(self, widget, value):
        widget.configure(state="normal")
        widget.delete("1.0", tk.END)
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def render(self, event=None):
        previous_machine = getattr(self, "active_machine", None)
        selected_process = self.process_table.selection()
        previous_pid = self.process_table.set(selected_process[0], "PID") if selected_process else None
        for table in (self.device_table, self.process_table):
            table.delete(*table.get_children())
        self.set_text(self.process_details, "")
        self.set_text(self.raw_text, "")
        selected = self.table.selection()
        names = [self.table.set(ident, "地址") for ident in selected]
        self.selected_label.configure(
            text=f"已选 {len(names)} 台（右键操作）" if names else "右键选中行操作"
        )
        has_locked = any(bool(self.targets[ident].get("exclusive")) for ident in selected)
        for label, enabled in (
            (self.TERMINAL_MENU_LABEL, len(names) == 1),
            ("一键恢复解锁…", has_locked),
            ("设置定时恢复…", has_locked),
        ):
            target_state = "normal" if enabled else "disabled"
            if str(self.operation_popup.entrycget(label, "state")) != target_state:
                self.operation_popup.entryconfigure(label, state=target_state)
        for button in self.single_buttons:
            target_state = "normal" if len(names) == 1 else "disabled"
            if str(button.cget("state")) != target_state:
                button.configure(state=target_state)
        self.refresh_overview()
        if not selected:
            self.active_machine = None
            self.hide_process_details(clear_selection=False)
            self.selection_title.configure(text="选择机器查看资源")
            self.resource_status.configure(text="")
            return
        focused = self.table.focus()
        active = focused if focused in selected else selected[0]
        row = self.targets[active]
        self.active_machine = active
        self.selection_title.configure(text=f"{row['target'][0]}  ·  NPU 资源")
        data = row.get("resources") or {}
        self.resource_status.configure(text=row.get("resource_status", "等待连接与采集"))
        devices = data.get("devices", [])
        processes = data.get("processes", [])
        for device in devices:
            self.device_table.insert("", "end", values=(
                device["id"], device["name"], device["occupation"], device["health"],
                device["utilization"], device["memory"], device["temperature"], device["power"]),
                tags=("busy" if device["occupation"] != "未发现占用进程" else "ok",))
        for index, process in enumerate(processes):
            self.process_table.insert("", "end", iid=str(index), values=(
                process["device"], process["pid"], process["name"], process["memory"], process["cwd"]))
        self.set_text(self.raw_text, data.get("raw", ""))
        matched_proc = False
        if active == previous_machine and previous_pid:
            for index, process in enumerate(processes):
                if str(process["pid"]) == previous_pid:
                    self.process_table.selection_set(str(index))
                    self.show_process()
                    matched_proc = True
                    break
        if not matched_proc:
            self.hide_process_details(clear_selection=False)

    def _configure_process_detail_tags(self, text_widget, indent=82, font_size=9):
        text_widget.tag_configure("lbl", foreground="#526b85", font=(UI_FONT, font_size, "bold"), lmargin1=2, lmargin2=indent)
        text_widget.tag_configure("accent", foreground="#1d4ed8", font=(UI_FONT, font_size, "bold"), lmargin1=2, lmargin2=indent)
        text_widget.tag_configure("val", foreground="#1f2937", font=(UI_FONT, font_size), lmargin1=2, lmargin2=indent)
        text_widget.tag_configure("cont", foreground="#334155", font=(UI_FONT, font_size), lmargin1=indent, lmargin2=indent)

    def _populate_process_details_widget(self, text_widget, rows):
        text_widget.configure(state="normal")
        text_widget.delete("1.0", tk.END)
        for row_idx, (label, value, style) in enumerate(rows):
            if row_idx > 0:
                text_widget.insert("end", "\n")
            val_lines = value.splitlines() or ["—"]
            text_widget.insert("end", f"{label}\t", "lbl")
            text_widget.insert("end", val_lines[0], style)
            for extra in val_lines[1:]:
                text_widget.insert("end", "\n" + extra, "cont")
        text_widget.configure(state="disabled")

    def _format_process_details_plain(self, process, machine_addr=""):
        header = npu.format_process_detail_header(process)
        lines = [f"{machine_addr}  ·  {header}" if machine_addr else header]
        for label, value, _style in npu.format_process_detail_rows(process):
            val_lines = value.splitlines() or ["—"]
            lines.append(f"{label}：{val_lines[0]}")
            for extra in val_lines[1:]:
                lines.append(f"    {extra}")
        return "\n".join(lines)

    def _apply_process_details_sash(self):
        self._proc_sash_after_id = None
        if not self._process_details_visible:
            return
        try:
            if not self.process_panes.winfo_exists():
                return
            self.process_panes.update_idletasks()
            total_h = self.process_panes.winfo_height()
            if total_h < 140 or len(self.process_panes.panes()) < 2:
                return
            desired_h = self._process_details_height
            if desired_h is None:
                desired_h = max(148, int(total_h * 0.54))
            desired_h = max(84, min(desired_h, total_h - 56))
            self.process_panes.sashpos(0, total_h - desired_h)
        except tk.TclError:
            pass

    def _on_process_panes_release(self, _event=None):
        if not self._process_details_visible:
            return
        try:
            total_h = self.process_panes.winfo_height()
            if total_h >= 140 and len(self.process_panes.panes()) >= 2:
                sash_y = self.process_panes.sashpos(0)
                if 0 < sash_y < total_h:
                    self._process_details_height = max(84, min(total_h - sash_y, total_h - 56))
        except tk.TclError:
            pass

    def _on_process_header_press(self, event):
        if not self._process_details_visible:
            return
        try:
            if len(self.process_panes.panes()) < 2:
                return
            self._proc_sash_drag_y = event.y_root
            self._proc_sash_drag_start = self.process_panes.sashpos(0)
        except tk.TclError:
            self._proc_sash_drag_y = None

    def _on_process_header_drag(self, event):
        if self._proc_sash_drag_y is None or not self._process_details_visible:
            return
        try:
            total_h = self.process_panes.winfo_height()
            if total_h < 140 or len(self.process_panes.panes()) < 2:
                return
            delta = event.y_root - self._proc_sash_drag_y
            new_pos = max(56, min(total_h - 84, self._proc_sash_drag_start + delta))
            self.process_panes.sashpos(0, new_pos)
            self._process_details_height = total_h - new_pos
        except tk.TclError:
            pass

    def _on_process_header_release(self, _event=None):
        self._proc_sash_drag_y = None

    def _on_process_table_click(self, event):
        if self.process_table.identify_region(event.x, event.y) == "nothing" or not self.process_table.identify_row(event.y):
            self.hide_process_details()

    def _on_process_table_double_click(self, event):
        if self.process_table.identify_region(event.x, event.y) in ("cell", "tree") and self.process_table.identify_row(event.y):
            self.open_process_detail_dialog()

    def _selected_process_context(self):
        if self._current_process is not None:
            row = self.targets.get(self.active_machine) or {}
            addr = f"{row['target'][0]}:{row['target'][1]}" if row.get("target") else ""
            return self._current_process, addr
        selected = self.process_table.selection()
        if not selected or not self.active_machine:
            return None, ""
        row = self.targets.get(self.active_machine) or {}
        processes = (row.get("resources") or {}).get("processes", [])
        idx = int(selected[0])
        if not 0 <= idx < len(processes):
            return None, ""
        addr = f"{row['target'][0]}:{row['target'][1]}" if row.get("target") else ""
        return processes[idx], addr

    def copy_process_details(self):
        process, addr = self._selected_process_context()
        if process is None:
            return
        text = self._format_process_details_plain(process, machine_addr=addr)
        self._copy_to_clipboard(text, parent=self.root, button=self.process_copy_btn, original_label="复制")

    def open_process_detail_dialog(self, _event=None):
        process, addr = self._selected_process_context()
        if process is None:
            return
        header = npu.format_process_detail_header(process)
        title = f"进程详情 · {addr} · PID {process['pid']}" if addr else f"进程详情 · PID {process['pid']}"
        dialog = self.make_dialog(title, 880, 540, min_w=620, min_h=380)
        container = ttk.Frame(dialog, padding=14)
        container.pack(fill="both", expand=True)

        head_bar = ttk.Frame(container)
        head_bar.pack(fill="x", pady=(0, 8))
        ttk.Label(head_bar, text=f"{addr}  ·  {header}" if addr else header, font=(UI_FONT, 11, "bold")).pack(side="left")

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Button(bottom, text="关闭", command=dialog.destroy).pack(side="right", padx=(8, 0))
        plain_text = self._format_process_details_plain(process, machine_addr=addr)
        copy_btn = ttk.Button(bottom, text="复制全部详情", style="Primary.TButton")
        copy_btn.configure(
            command=lambda: self._copy_to_clipboard(plain_text, parent=dialog, button=copy_btn, original_label="复制全部详情")
        )
        copy_btn.pack(side="right")

        box_frame = tk.Frame(container, bg="#cfdbe8", padx=1, pady=1)
        box_frame.pack(fill="both", expand=True)
        box_inner = tk.Frame(box_frame, bg="#ffffff", padx=12, pady=8)
        box_inner.pack(fill="both", expand=True)
        text = tk.Text(
            box_inner, wrap="char",
            font=(UI_FONT, 10), bg="#ffffff", fg="#1f2937",
            relief="flat", borderwidth=0, highlightthickness=0,
            tabs=("92",), spacing1=2, spacing3=4,
        )
        scroll = ttk.Scrollbar(box_inner, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)
        self._configure_process_detail_tags(text, indent=92, font_size=10)
        self._populate_process_details_widget(text, npu.format_process_detail_rows(process))
        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        self.show_dialog(dialog, 880, 540, modal=False)
        return dialog

    def hide_process_details(self, clear_selection=True):
        if getattr(self, "_proc_sash_after_id", None):
            try:
                self.root.after_cancel(self._proc_sash_after_id)
            except tk.TclError:
                pass
            self._proc_sash_after_id = None
        if clear_selection and self.process_table.selection():
            self.process_table.selection_remove(*self.process_table.selection())
        if self._process_details_visible:
            try:
                cur_h = self.process_details_card.winfo_height()
                if cur_h >= 84:
                    self._process_details_height = cur_h
            except tk.TclError:
                pass
            try:
                self.process_panes.forget(self.process_details_card)
            except tk.TclError:
                pass
            self._process_details_visible = False
        self._current_process = None

    def show_process(self, event=None):
        machine = self.table.selection()
        selected = self.process_table.selection()
        if not (machine and selected):
            self.hide_process_details(clear_selection=False)
            return
        processes = (self.targets.get(self.active_machine) or {}).get("resources", {}).get("processes", [])
        idx = int(selected[0])
        if not 0 <= idx < len(processes):
            self.hide_process_details(clear_selection=False)
            return
        process = processes[idx]
        same_pid = bool(self._current_process and str(self._current_process.get("pid")) == str(process.get("pid")))
        prev_yview = self.process_details.yview()[0] if (same_pid and self._process_details_visible) else 0.0
        self._current_process = process
        self.process_details_title.configure(text=npu.format_process_detail_header(process))
        rows = npu.format_process_detail_rows(process)
        self._populate_process_details_widget(self.process_details, rows)
        if same_pid and prev_yview > 0.0:
            self.process_details.yview_moveto(prev_yview)
        if not self._process_details_visible:
            self.process_panes.add(self.process_details_card, weight=1)
            self._process_details_visible = True
            if self._proc_sash_after_id:
                try:
                    self.root.after_cancel(self._proc_sash_after_id)
                except tk.TclError:
                    pass
            self._proc_sash_after_id = self.root.after_idle(self._apply_process_details_sash)

    def persist(self):
        try:
            ordered = sorted(self.targets.values(), key=self.target_sort_key)
            storage.save(ordered)
            storage.save_groups(self.all_group_names(), self.active_group)
        except Exception as exc:
            messagebox.showerror("保存失败", f"本次修改尚未保存到磁盘。\n{exc}")

    def insert(self, row):
        self.sequence += 1
        ident = str(self.sequence)
        row.setdefault("failures", 0)
        row.setdefault("paused", False)
        row.setdefault("exclusive", None)
        row["ssh_key_path"] = str(row.get("ssh_key_path") or "").strip()
        row["auto_push_ssh_key"] = (
            bool(row.get("auto_push_ssh_key", False))
            if (row["ssh_key_path"] and not row.get("exclusive"))
            else False
        )
        row["ssh_key_rejected"] = False
        row.setdefault("key_status_note", "")
        row.setdefault("last_auth_method", "")
        row["groups"] = storage.normalize_groups(row.get("groups"))
        for g in row["groups"]:
            if g not in self.defined_groups:
                self.defined_groups.append(g)
        row["exclusive_busy"] = False
        row["generation"] = 0
        row["in_flight"] = False
        row.setdefault("last_checked", "—")
        row["proc_password_blocked"] = threading.Event()
        if row.get("proc_password_failed", False):
            row["proc_password_blocked"].set()
        if row["paused"]:
            row["due"] = float("inf")
            row["connection_status"] = "已暂停，请编辑连接并保存重连"
            row["display_status"] = "已暂停"
        else:
            row.setdefault("display_status", "等待连接")
        if not self.is_in_active_group(row):
            row["due"] = float("inf")
        self.targets[ident] = row
        if self.is_in_active_group(row):
            visible_ids = [item_id for item_id, _ in self.visible_items()]
            self._insert_table_row(ident, row, index=visible_ids.index(ident))
            if not self.table.selection():
                self.table.selection_set(ident)
        self.refresh_group_selector()
        self.render()

    NO_SSH_KEY_LABEL = "（不使用，仅密码登录）"

    def _refresh_entry_ssh_key_options(self, current_path=""):
        mapping = {self.NO_SSH_KEY_LABEL: ""}
        options = [self.NO_SSH_KEY_LABEL]
        selected_label = self.NO_SSH_KEY_LABEL
        cleaned_current = str(current_path or "").strip()
        norm_current = os.path.normcase(os.path.abspath(cleaned_current)) if cleaned_current else ""

        for item in ssh_keys.list_local_keys():
            priv = item.get("private_key_path")
            if not priv:
                continue
            status = "带口令" if item.get("encrypted") else "可用"
            label = f"{item['name']}  ({status})  —  {priv}"
            mapping[label] = priv
            options.append(label)
            if norm_current and os.path.normcase(os.path.abspath(priv)) == norm_current:
                selected_label = label

        if cleaned_current and selected_label == self.NO_SSH_KEY_LABEL:
            options.append(cleaned_current)
            selected_label = cleaned_current

        self._entry_key_display_map = mapping
        self.ssh_key_combo.configure(values=options)
        self.ssh_key_var.set(selected_label)

    def _resolve_entry_ssh_key_path(self):
        raw = (self.ssh_key_var.get() or "").strip()
        if not raw or raw == self.NO_SSH_KEY_LABEL:
            return ""
        if raw in self._entry_key_display_map:
            return self._entry_key_display_map[raw]
        return raw

    def _on_entry_ssh_key_changed(self, *_args):
        resolved = self._resolve_entry_ssh_key_path()
        prev = getattr(self, "_entry_last_resolved_key", "")
        self._entry_last_resolved_key = resolved
        if not resolved or getattr(self, "_entry_is_locked", False):
            self.auto_push_key_check.configure(state="disabled")
            self.auto_push_key_var.set(False)
            return
        self.auto_push_key_check.configure(state="normal")
        if resolved != prev and not getattr(self, "_entry_suppress_auto_check", False):
            self.auto_push_key_var.set(True)

    def _browse_entry_ssh_key(self):
        initial_dir = str(ssh_keys.default_ssh_dir()) if ssh_keys.default_ssh_dir().is_dir() else str(Path.home())
        chosen = filedialog.askopenfilename(
            parent=self.entry_window,
            title="选择本地 SSH 私钥文件",
            initialdir=initial_dir,
        )
        if not chosen:
            return
        check = ssh_keys.validate_private_key_file(chosen)
        if not check.get("ok"):
            messagebox.showerror("私钥不可用", check.get("error", "无法加载所选私钥"), parent=self.entry_window)
            return
        self.ssh_key_var.set(chosen)
        self.entry_key_status.configure(
            text=f"已选择私钥（{check['key_type']} {check['fingerprint'][:22]}…）",
            foreground="#147861",
        )

    def _pick_detected_ssh_key(self, matches, total_remote_keys):
        picker = self.make_dialog("选择本机可用私钥", 640, 340, min_w=540, min_h=280)
        picker.transient(self.entry_window)
        container = ttk.Frame(picker, padding=16)
        container.pack(fill="both", expand=True)
        ttk.Label(
            container,
            text=f"检测到 {len(matches)} 把本机私钥可直接免密登录（远端共 {total_remote_keys} 把公钥），请选择要绑定的私钥：",
            wraplength=590,
        ).pack(anchor="w", pady=(0, 8))

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Button(bottom, text="取消", command=picker.destroy).pack(side="left")

        tree_wrap = ttk.Frame(container)
        tree_wrap.pack(fill="both", expand=True)
        tree = ttk.Treeview(tree_wrap, columns=("name", "line", "fp", "comment"), show="headings", height=6, selectmode="browse")
        for col, title, width in (
            ("name", "本地私钥", 140),
            ("line", "远端行号", 70),
            ("fp", "公钥指纹", 220),
            ("comment", "备注", 150),
        ):
            tree.heading(col, text=title, anchor="w" if col != "line" else "center")
            tree.column(col, width=width, anchor="w" if col != "line" else "center")
        scroll = ttk.Scrollbar(tree_wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)

        for idx, item in enumerate(matches):
            tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(item["name"], f"第 {item['line_no']} 行", item["fingerprint"], item.get("comment") or "—"),
            )
        if matches:
            tree.selection_set("0")

        def choose(_event=None):
            sel = tree.selection()
            if not sel:
                return
            picked = matches[int(sel[0])]
            self._entry_suppress_auto_check = True
            try:
                self._refresh_entry_ssh_key_options(picked["private_key_path"])
                self.auto_push_key_var.set(False)
            finally:
                self._entry_suppress_auto_check = False
            self._on_entry_ssh_key_changed()
            self.entry_key_status.configure(
                text=f"已绑定可用私钥：{picked['name']}（远端第 {picked['line_no']} 行，无需重复推送）",
                foreground="#147861",
            )
            picker.destroy()

        tree.bind("<Double-1>", choose)
        ttk.Button(bottom, text="选用该私钥", style="Primary.TButton", command=choose).pack(side="right")
        picker.bind("<Escape>", lambda _e: picker.destroy())
        self.show_dialog(picker, 640, 340)

    def _detect_entry_ssh_keys(self):
        ip, port_raw, user, password = [e.get() for e in self.fields]
        try:
            ip = str(ipaddress.ip_address(ip.strip()))
            port = int(port_raw)
            if not 1 <= port <= 65535 or not user.strip() or not password:
                raise ValueError
        except ValueError:
            messagebox.showerror("信息不完整", "请先填写有效的 IP、端口、用户名和密码。", parent=self.entry_window)
            return
        target = (ip, port, user.strip())
        existing_row = None
        if self.editing and self.editing in self.targets:
            cand = self.targets[self.editing]
            if cand["target"][:2] == target[:2]:
                existing_row = cand
        if existing_row is None:
            for cand in self.targets.values():
                if cand["target"][:2] == target[:2]:
                    existing_row = cand
                    break
        if existing_row is None or not existing_row.get("key"):
            messagebox.showinfo(
                "尚未确认主机指纹",
                "请先点击「保存并连接」完成首次连接并确认主机指纹，再使用「检测可用」识别免密密钥。",
                parent=self.entry_window,
            )
            return
        probe_row = dict(existing_row)
        probe_row["target"] = target
        probe_row["password"] = password
        probe_row["ssh_key_path"] = self._resolve_entry_ssh_key_path()

        self.detect_key_btn.configure(state="disabled")
        self.entry_key_status.configure(text="正在连接并比对远端公钥与本机 ~/.ssh/ 密钥…", foreground="#2463ba")
        result_q = queue.Queue()

        def worker():
            try:
                res = ssh_keys.scan_remote_authorized_keys(probe_row)
                result_q.put(("ok", res))
            except Exception as exc:
                result_q.put(("err", str(exc)))

        def poll():
            if not self.entry_window.winfo_exists():
                return
            try:
                kind, payload = result_q.get_nowait()
            except queue.Empty:
                self.entry_window.after(80, poll)
                return
            self.detect_key_btn.configure(state="normal")
            if kind == "err":
                self.entry_key_status.configure(text=f"检测失败：{payload}", foreground="#b91c1c")
                return
            matches = payload.get("matched_local_keys") or []
            total_remote = len(payload.get("entries") or [])
            if not matches:
                self.entry_key_status.configure(
                    text=f"远端共 {total_remote} 把公钥，未匹配到本机 ~/.ssh/ 可用私钥（保存后可右键「管理 / 推送公钥…」推送）",
                    foreground="#526b85",
                )
            elif len(matches) == 1:
                m = matches[0]
                self._entry_suppress_auto_check = True
                try:
                    self._refresh_entry_ssh_key_options(m["private_key_path"])
                    self.auto_push_key_var.set(False)
                finally:
                    self._entry_suppress_auto_check = False
                self._on_entry_ssh_key_changed()
                self.entry_key_status.configure(
                    text=f"已自动识别并选中：{m['name']}（远端第 {m['line_no']} 行 · {m['fingerprint'][:20]}…，无需重复推送）",
                    foreground="#147861",
                )
            else:
                self.entry_key_status.configure(
                    text=f"检测到 {len(matches)} 把可用本机私钥，请在弹窗中选择一把绑定。",
                    foreground="#147861",
                )
                self._pick_detected_ssh_key(matches, total_remote)

        threading.Thread(target=worker, daemon=True).start()
        self.entry_window.after(80, poll)

    def new_machine(self):
        self.editing = None
        for entry, value in zip(self.fields, ("", "22", "root", "")):
            entry.delete(0, tk.END)
            entry.insert(0, value)
        self._entry_is_locked = False
        self._entry_last_resolved_key = ""
        self._entry_suppress_auto_check = True
        try:
            self._refresh_entry_ssh_key_options("")
            self.auto_push_key_var.set(False)
        finally:
            self._entry_suppress_auto_check = False
        self._on_entry_ssh_key_changed()
        self.entry_key_status.configure(
            text="留空仅用密码；指定私钥后首次密码登录会自动追加公钥，后续优先免密（独占锁定时仍用独占密钥）",
            foreground="#526b85",
        )
        self.groups_entry.delete(0, tk.END)
        if self.active_group not in storage.RESERVED_GROUPS:
            self.groups_entry.insert(0, self.active_group)
        self.edit_lock_hint.configure(text="")
        self._refresh_entry_group_chips()
        self.center_window(self.entry_window, 560, 500, parent=self.root, fit_content=True)
        self.entry_window.deiconify()
        self.entry_window.lift()
        self.fields[0].focus_set()

    def edit(self):
        if len(self.table.selection()) != 1:
            messagebox.showinfo("选择一台机器", "请在概览中选择一台机器进行编辑。")
            return
        self.editing = self.table.selection()[0]
        row = self.targets[self.editing]
        for field, value in zip(self.fields, (*row["target"], row["password"])):
            field.delete(0, tk.END)
            field.insert(0, value)
        self._entry_is_locked = bool(row.get("exclusive"))
        self._entry_suppress_auto_check = True
        try:
            self._refresh_entry_ssh_key_options(row.get("ssh_key_path", ""))
            self.auto_push_key_var.set(
                bool(row.get("auto_push_ssh_key", False)) and not self._entry_is_locked
            )
        finally:
            self._entry_suppress_auto_check = False
        self._on_entry_ssh_key_changed()
        self.entry_key_status.configure(
            text="留空仅用密码；指定私钥后首次密码登录会自动追加公钥，后续优先免密（独占锁定时仍用独占密钥）",
            foreground="#526b85",
        )
        self.groups_entry.delete(0, tk.END)
        self.groups_entry.insert(0, ", ".join(row.get("groups", ())))
        self.edit_lock_hint.configure(
            text="当前机器处于独占锁定状态：不可修改 IP 或用户名（以免本地原始备份失效）。" if row.get("exclusive") else ""
        )
        self._refresh_entry_group_chips()
        self.center_window(self.entry_window, 560, 500, parent=self.root, fit_content=True)
        self.entry_window.deiconify()
        self.entry_window.lift()
        self.fields[0].focus_set()

    def details(self):
        if not self.table.selection():
            return
        row = self.targets[self.table.selection()[0]]
        lines = [row.get("connection_status", "等待连接")]
        auth_method = row.get("last_auth_method")
        if auth_method == "publickey":
            lines.append("\n最近登录认证：SSH 私钥免密登录")
        elif auth_method == "password":
            lines.append("\n最近登录认证：密码登录")
        cfg_key = row.get("ssh_key_path", "")
        active_key = self.row_ssh_key_path(row, require_exists=False)
        if row.get("exclusive") and active_key:
            lines.append(f"当前生效密钥（独占模式）：{active_key}")
            if cfg_key and cfg_key != active_key:
                lines.append(f"常规配置私钥（恢复后生效）：{cfg_key}")
        elif cfg_key:
            exists_note = "" if os.path.isfile(cfg_key) else "（文件不存在，当前回退密码登录）"
            lines.append(f"配置私钥：{cfg_key}{exists_note}")
            if row.get("auto_push_ssh_key"):
                lines.append("公钥状态：待首次密码登录后自动将对应公钥追加到远端")
            elif row.get("key_status_note"):
                lines.append(f"公钥状态：{row['key_status_note']}")
            elif row.get("ssh_key_rejected"):
                lines.append("公钥状态：远端未接受该私钥，已回退密码登录（可右键「管理 / 推送公钥…」推送）")
        else:
            lines.append("认证配置：仅密码登录（未绑定本地私钥）")
        lines.append(f"登录命令：{self._format_ssh_command(row['target'], self.row_ssh_key_path(row, require_exists=True))}")
        messagebox.showinfo("连接诊断", "\n".join(lines))

    def add(self):
        ip, port, user, password = [e.get() for e in self.fields]
        try:
            ip = str(ipaddress.ip_address(ip.strip()))
            port = int(port)
            if not 1 <= port <= 65535 or not user.strip() or not password:
                raise ValueError
        except ValueError:
            messagebox.showerror("输入有误", "请填写有效 IP、端口（1–65535）、用户名和密码。", parent=self.entry_window)
            return
        ssh_key_path = self._resolve_entry_ssh_key_path()
        if ssh_key_path:
            check = ssh_keys.validate_private_key_file(ssh_key_path)
            if not check.get("ok"):
                messagebox.showerror("SSH 私钥不可用", check.get("error", "私钥文件无效"), parent=self.entry_window)
                return
        groups = storage.normalize_groups(self.groups_entry.get())
        target = (ip, port, user.strip())
        existing = next((ident for ident, row in self.targets.items()
                         if row["target"] == target), None)
        ident = self.editing or existing
        if existing and existing != ident:
            messagebox.showerror("机器已存在", "请编辑已有的机器记录。", parent=self.entry_window)
            return
        key = None
        preserved_exclusive = None
        if ident in self.targets:
            old_row = self.targets[ident]
            if old_row.get("exclusive") and (old_row["target"][0] != target[0] or old_row["target"][2] != target[2]):
                messagebox.showerror(
                    "禁止修改已独占机器地址或用户",
                    "该机器当前处于独占锁定状态，修改 IP 或用户名会导致本地原始密码与密钥备份失效。\n\n"
                    "请先执行「一键恢复解锁」后再修改地址或用户，或仅修改密码、端口与分组。",
                    parent=self.entry_window,
                )
                return
            old = self.targets.pop(ident)
            if old["target"][:2] == target[:2]:
                key = old["key"]
            if old["target"][0] == target[0] and old["target"][2] == target[2]:
                preserved_exclusive = old.get("exclusive")
            if self.table.exists(ident):
                self.table.delete(ident)
        self.editing = None
        self.fields[3].delete(0, tk.END)
        auto_push_ssh_key = bool(ssh_key_path and self.auto_push_key_var.get() and not preserved_exclusive)
        self.insert(dict(
            target=target,
            password=password,
            key=key,
            due=0,
            exclusive=preserved_exclusive,
            groups=groups,
            ssh_key_path=ssh_key_path,
            auto_push_ssh_key=auto_push_ssh_key,
        ))
        self.persist()
        self.entry_window.withdraw()

    def remove(self):
        for ident in self.table.selection():
            self.targets.pop(ident, None)
            if self.table.exists(ident):
                self.table.delete(ident)
            if self.editing == ident:
                self.editing = None
        self.persist()
        self._sync_sleep_prevention()
        self.refresh_group_selector()
        self.render()

    def probe(self, ident, target, password, known, elevation=None, generation=None):
        ip, port, user = target
        status, key, pause = "连接成功", None, False
        resources, resource_status = None, "等待采集"
        probe_row = dict(elevation) if elevation is not None else None
        was_key_rejected = bool((elevation or {}).get("ssh_key_rejected"))
        probe_meta = {}
        try:
            with socket.create_connection((ip, port), timeout=8) as sock:
                with paramiko.Transport(sock) as transport:
                    exclusive.start_ssh_client(transport)
                    actual = transport.get_remote_server_key()
                    if known is None:
                        status, key = "等待确认主机指纹", fingerprint(actual)
                    elif fingerprint(actual) != known:
                        status, pause = "连接失败：主机指纹已改变", True
                    else:
                        auth_method = exclusive.authenticate_transport(transport, user, password, row=probe_row)
                        if not transport.is_authenticated():
                            status, pause = "连接失败：需要额外认证", False
                        else:
                            probe_meta["auth_method"] = auth_method
                            if probe_row is not None and not probe_row.get("exclusive"):
                                if probe_row.get("auto_push_ssh_key") and probe_row.get("ssh_key_path"):
                                    try:
                                        push_res = ssh_keys.push_key_on_transport(
                                            transport,
                                            user,
                                            probe_row["ssh_key_path"],
                                            elevation=probe_row,
                                        )
                                        probe_meta["auto_push_done"] = True
                                        probe_meta["ssh_key_rejected"] = False
                                        if push_res.get("added"):
                                            probe_meta["key_status_note"] = "首次密码登录成功，已自动将对应公钥追加至远端（后续将优先免密登录）"
                                        else:
                                            probe_meta["key_status_note"] = "远端已存在该公钥，后续将优先免密登录"
                                    except Exception as push_exc:
                                        probe_meta["auto_push_done"] = True
                                        probe_meta["ssh_key_rejected"] = True
                                        probe_meta["key_status_note"] = (
                                            f"首次密码登录成功，但自动推送公钥失败（已暂用密码登录，可右键「管理 / 推送公钥…」重试）：{push_exc}"
                                        )
                                elif auth_method == "publickey":
                                    probe_meta["ssh_key_rejected"] = False
                                    probe_meta["key_status_note"] = ""
                                elif probe_row.get("ssh_key_rejected") and not was_key_rejected:
                                    probe_meta["ssh_key_rejected"] = True
                                    probe_meta["key_status_note"] = (
                                        "远端未接受所选私钥（可能尚未推送或 sshd 禁止公钥登录），已回退密码登录；可右键「管理 / 推送公钥…」处理"
                                    )
                            try:
                                resources = npu.collect(transport, elevation=probe_row)
                                resource_status = resources["warning"] or f"采集成功 · {len(resources['devices'])} 个设备单元 · {len(resources['processes'])} 条占用记录"
                            except npu.SudoError as exc:
                                resource_status = f"NPU 采集权限不足（SSH 已连接）：{exc}"
                            except TimeoutError as exc:
                                resource_status = f"NPU 采集超时（SSH 已连接）：{exc}"
                            except Exception as exc:
                                resource_status = f"NPU 采集失败（SSH 已连接）：{exc}"
        except paramiko.BadAuthenticationType as exc:
            status, pause = "认证失败：服务器不支持密码登录，允许方式 " + ", ".join(exc.allowed_types), False
        except paramiko.AuthenticationException as exc:
            if exclusive._is_auth_timeout_error(exc):
                status, pause = "连接超时：SSH 认证响应超时（服务器高负载或 PAM 响应缓慢，非密码错误）", False
            else:
                status, pause = "认证失败：用户名或密码错误，或服务器禁止该账户登录（服务器未提供具体原因）", False
        except ConnectionRefusedError:
            status = "连接失败：端口拒绝连接，请检查 SSH 服务及端口"
        except TimeoutError as exc:
            msg = str(exc).strip()
            status = f"连接超时：{msg}" if msg.startswith("SSH ") else "连接超时：请检查 IP、网络、防火墙及服务器响应"
        except OSError as exc:
            status = f"网络连接失败：{exc}"
        except EOFError as exc:
            msg = str(exc).strip()
            status = f"连接中断：{msg}" if msg.startswith("SSH ") else "连接中断：服务器提前关闭了连接"
        except paramiko.SSHException as exc:
            msg = str(exc)
            low = msg.lower()
            if "banner" in low or "timeout" in low:
                status = f"连接超时：SSH 握手或协议响应超时（服务器高负载或连接拥堵）：{msg}"
            elif "no existing session" in low:
                status = "连接中断：SSH 握手未完成或服务端提前断开连接（服务器高负载或 sshd 并发受限）"
            else:
                status = f"SSH 协议或握手失败：{msg}"
        except Exception as exc:
            status, pause = f"检测失败：{type(exc).__name__}", False
        finally:
            if probe_meta:
                self.events.put((ident, status, key, pause, resources, resource_status, generation, probe_meta))
            elif generation is None:
                self.events.put((ident, status, key, pause, resources, resource_status))
            else:
                self.events.put((ident, status, key, pause, resources, resource_status, generation))

    def tick(self):
        self._drain_auto_restore_events()
        updated_ids = set()
        while not self.events.empty():
            event = self.events.get_nowait()
            ident, status, key, pause, resources, resource_status = event[:6]
            generation = event[6] if len(event) > 6 else None
            probe_meta = event[7] if len(event) > 7 else None
            row = self.targets.get(ident)
            if row is None:
                continue
            if generation is not None and generation != row.get("generation", 0):
                continue
            row["in_flight"] = False
            single_retry = row.pop("single_retry", False)
            meta_persisted = False
            if probe_meta:
                if probe_meta.get("auto_push_done") and row.get("auto_push_ssh_key"):
                    row["auto_push_ssh_key"] = False
                    meta_persisted = True
                if "ssh_key_rejected" in probe_meta:
                    row["ssh_key_rejected"] = bool(probe_meta["ssh_key_rejected"])
                if "key_status_note" in probe_meta:
                    row["key_status_note"] = probe_meta["key_status_note"]
                if "auth_method" in probe_meta:
                    row["last_auth_method"] = probe_meta["auth_method"]
            if row.get("proc_password_failed", False) != row["proc_password_blocked"].is_set():
                row["proc_password_failed"] = row["proc_password_blocked"].is_set()
                meta_persisted = True
            if meta_persisted:
                self.persist()
            previous = (row["failures"], row["paused"])
            in_group = self.is_in_active_group(row)
            due = time.monotonic() + 10
            if key:
                if not in_group:
                    row["due"] = float("inf")
                    continue
                ip, port, _user = row["target"]
                address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
                if messagebox.askyesno("首次连接", f"{address}\n\n{key}\n\n请与管理员提供的 SSH 主机指纹核对。信任此主机吗？"):
                    row["key"], due = key, 0
                    if single_retry:
                        row["single_retry"] = True
                    self.persist()
                else:
                    status, pause = "已暂停：未信任主机", True
            display_status = "已连接"
            if status == "连接成功":
                row["failures"] = 0
            elif not key and not pause:
                if single_retry:
                    row["failures"] = max(row["failures"] + 1, 4)
                    pause = True
                    display_status = "已暂停 · 重连失败"
                    status += "；单次重连失败，已暂停，可重新连接或编辑连接"
                else:
                    row["failures"] += 1
                    pause = row["failures"] >= 4
                    display_status = "已暂停 · 重试耗尽" if pause else f"待重试 {row['failures']}/3"
                    status += "；" + ("已重试 3 次，请编辑连接并保存重连" if pause else f"10 秒后重试 {row['failures']}/3")
            else:
                display_status = "已暂停" if pause else "准备连接"
            row["paused"] = pause
            if previous != (row["failures"], row["paused"]):
                self.persist()
            row["connection_status"] = status
            row["display_status"] = display_status
            if status == "连接成功" and resources is not None:
                row["npu_timeouts"] = 0
                row["resources"] = resources
                row["resource_status"] = resource_status
            elif status == "连接成功" and resources is None and resource_status.startswith("NPU 采集超时"):
                row["npu_timeouts"] = row.get("npu_timeouts", 0) + 1
                if row.get("resources") and row["npu_timeouts"] <= 2:
                    row["resource_status"] = f"本次采集超时（第 {row['npu_timeouts']} 次，已保留上次数据，稍后自动重试）：{resource_status}"
                else:
                    row["resources"] = None
                    row["resource_status"] = resource_status
            else:
                row["npu_timeouts"] = 0
                row["resources"] = resources
                row["resource_status"] = resource_status if status == "连接成功" else status
            row["due"] = float("inf") if (pause or not in_group) else due
            now_text = datetime.now().strftime("%H:%M:%S")
            row["last_checked"] = now_text
            if self.table.exists(ident):
                self.table.set(ident, "连接状态", display_status)
                self.table.set(ident, "最近检测", now_text)
            updated_ids.add(ident)
        if updated_ids:
            self.refresh_overview()
            selected = self.table.selection()
            active = getattr(self, "active_machine", None)
            if selected and (active in updated_ids or (active not in selected and any(i in updated_ids for i in selected))):
                self.render()
        for ident, row in self.targets.items():
            if (self.is_in_active_group(row) and not row["paused"]
                    and not row["in_flight"] and not row.get("exclusive_busy")
                    and row["due"] <= time.monotonic()):
                row["due"] = float("inf")
                row["in_flight"] = True
                if not row.get("single_retry") and (not row["key"] or row.get("last_checked", "—") == "—"):
                    row["display_status"] = "正在连接"
                    if self.table.exists(ident):
                        self.table.set(ident, "连接状态", "正在连接")
                threading.Thread(target=self.probe, daemon=True, args=(
                    ident, row["target"], row["password"], row["key"], dict(row), row.get("generation", 0)
                )).start()
        self._check_scheduled_restores()
        self.root.after(200, self.tick)


def run_smoke_test():
    """Verify packaged runtime: Tk/ttk, cryptography/paramiko, and local credential encryption."""
    probe = b"monitor-smoke-test"
    assert storage.protect(storage.protect(probe), decrypt=True) == probe
    orig_load = storage.load
    orig_load_groups = storage.load_groups
    storage.load = lambda *a, **kw: []
    storage.load_groups = lambda *a, **kw: {"groups": [], "active_group": storage.ALL_GROUP}
    window = tk.Tk()
    window.withdraw()
    try:
        app = Monitor(window)
        window.update_idletasks()
        assert app.table is not None
        assert app.process_panes is not None
    finally:
        window.destroy()
        storage.load = orig_load
        storage.load_groups = orig_load_groups


if __name__ == "__main__":
    if "--smoke-test" in sys.argv[1:]:
        run_smoke_test()
        sys.exit(0)
    mutex_handle = acquire_single_instance_lock()
    if mutex_handle is False:
        temp_root = tk.Tk()
        temp_root.withdraw()
        messagebox.showwarning(
            "程序已在运行",
            "Ascend 机器监控已在运行中。\n\n为防止多开窗口互相覆盖加密配置与独占备份，请切换到已打开的窗口使用。",
            parent=temp_root,
        )
        temp_root.destroy()
    else:
        try:
            window = tk.Tk()
            Monitor(window)
            window.mainloop()
        finally:
            release_single_instance_lock(mutex_handle)
