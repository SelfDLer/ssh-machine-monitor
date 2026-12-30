import contextlib
import ipaddress
import os
import queue
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

import paramiko
from core import audit_log, exclusive, npu, platform_utils, ssh_keys, ssh_transport, storage
from core.overview import summarize
from core.platform_utils import (
    IS_MACOS,
    IS_WINDOWS,
    MONO_FONT,
    TERMINAL_MENU_LABEL,
    UI_FONT,
    acquire_single_instance_lock,
    release_single_instance_lock,
    set_prevent_idle_sleep,
)
from core.ssh_transport import host_key_fingerprint as fingerprint
from ui import (
    BatchDialogsMixin,
    ConnectionInfoMixin,
    ExclusiveDialogsMixin,
    FloatingWidgetMixin,
    GroupDialogsMixin,
    LogViewerMixin,
    ProcessPanelMixin,
    SshKeysDialogsMixin,
    TableInteractionMixin,
    build_status_icons,
)


class Monitor(
    TableInteractionMixin,
    FloatingWidgetMixin,
    ProcessPanelMixin,
    ConnectionInfoMixin,
    LogViewerMixin,
    GroupDialogsMixin,
    SshKeysDialogsMixin,
    ExclusiveDialogsMixin,
    BatchDialogsMixin,
):
    TERMINAL_MENU_LABEL = TERMINAL_MENU_LABEL

    def __init__(self, root, activation_handle=None):
        self.root = root
        self._activation_handle = activation_handle
        root.title("Ascend 机器监控 v0.11.5")
        root.minsize(960, 620)
        root.configure(bg="#f3f6fa")
        self.center_window(root, 1280, 840)
        self._setup_styles(root)
        self._init_floating_state()
        self._build_main_window(root)
        self._build_entry_dialog(root)
        self._init_runtime_state()
        has_missed_schedules = self._load_saved_state()
        self.refresh_group_selector()
        self._sync_sleep_prevention()
        self._init_tray_icon()
        if self._ui_prefs.get("floating_enabled"):
            self.open_floating_widget(persist=False)
        audit_log.write("系统", f"启动 Ascend 机器监控 v0.11.5（已载入 {len(self.targets)} 台机器，当前分组：{self.active_group}）")
        root.protocol("WM_DELETE_WINDOW", self.on_window_close_request)
        if has_missed_schedules:
            root.after(450, self._notify_missed_schedules)
        root.after(100, self.tick)

    def _setup_styles(self, root):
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
        style.configure("Fleet.Treeview", rowheight=30, background="white", fieldbackground="white", borderwidth=0, indent=0)
        style.map("Fleet.Treeview", background=[("selected", "#dbeafe")], foreground=[("disabled", "#999999")])
        style.layout(
            "Fleet.Treeview.Item",
            [
                (
                    "Treeitem.padding",
                    {
                        "sticky": "nswe",
                        "children": [
                            ("Treeitem.image", {"side": "left", "sticky": ""}),
                            ("Treeitem.text", {"sticky": "nswe"}),
                        ],
                    },
                )
            ],
        )
        style.configure("TNotebook", background="#f3f6fa", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(14, 5), background="#e8eef6")
        style.map("TNotebook.Tab", background=[("selected", "#ffffff")])

    def _build_main_window(self, root):
        frame = ttk.Frame(root, padding=(16, 12, 16, 10))
        frame.pack(fill="both", expand=True)
        header = ttk.Frame(frame)
        header.pack(fill="x")
        ttk.Label(header, text="Ascend 机器监控", style="Title.TLabel").pack(side="left")
        ttk.Button(header, text="＋ 添加机器", style="Primary.TButton", command=self.new_machine).pack(side="right")
        ttk.Button(header, text="运行日志", command=self.open_log_dialog).pack(side="right", padx=(0, 8))
        self.floating_btn = ttk.Button(header, text="悬浮窗", command=self.toggle_floating_widget)
        self.floating_btn.pack(side="right", padx=(0, 8))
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
        self.selected_label = ttk.Label(toolbar, text="右键选中行操作", style="Summary.TLabel")
        self.selected_label.pack(side="right")

        menu = tk.Menu(root, tearoff=False)
        menu.add_command(label=self.TERMINAL_MENU_LABEL, command=self.open_powershell_ssh, state="disabled")
        menu.add_command(label="连接与凭据…", command=self.details, state="disabled")
        menu.add_command(label="重新连接", command=self.reconnect_selected)
        menu.add_separator()
        menu.add_command(label="一键独占锁定…", command=self.exclusive_lock_dialog)
        menu.add_command(label="一键恢复解锁…", command=self.exclusive_restore_dialog, state="disabled")
        menu.add_command(label="设置定时恢复…", command=self.schedule_restore_dialog, state="disabled")
        menu.add_separator()
        menu.add_command(label="结束 NPU 占用进程…", command=lambda: self.batch_dialog("kill"))
        menu.add_command(label="释放 host 页缓存…", command=lambda: self.batch_dialog("cache"))
        menu.add_command(label="发送 wall 通知…", command=lambda: self.batch_dialog("wall"))
        menu.add_separator()
        menu.add_command(label="编辑连接…", command=self.edit, state="disabled")
        menu.add_command(label="设置所属分组…", command=self.set_groups_dialog)
        menu.add_command(label="管理 / 推送公钥…", command=self.manage_ssh_keys_dialog)
        menu.add_separator()
        menu.add_command(label="移除机器…", command=self.confirm_remove)
        self.operation_popup = menu
        self.action_busy = False

        select_hint = "左键拖动 / Cmd / Shift 多选，Cmd+A 全选" if IS_MACOS else "左键拖动 / Ctrl / Shift 多选，Ctrl+A 全选"
        ttk.Label(
            frame,
            text=f"自动刷新 · 10 秒（长连接保持）  ｜  仅监控当前所选分组  ｜  右键选中行执行操作  ｜  {select_hint}  ｜  点击表头排序，拖动分隔线调高度",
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
        self._status_icons = build_status_icons(root)
        self.sort_column = "地址"
        self.sort_reverse = False
        self.table = self.make_table(
            fleet,
            tuple(self._column_labels.keys()),
            (176, 105, 112, 125, 115, 112, 92, 92, 122, 66, 84),
            5,
            expand=True,
            tree_first_column=True,
        )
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
        self.device_table = self.make_table(
            devices,
            ("NPU", "型号", "状态", "健康", "利用率 %", "显存 MB", "温度 °C", "功耗 W"),
            (65, 130, 175, 65, 85, 150, 80, 90),
            5,
            expand=True,
        )
        self._build_process_tab(processes)
        self.raw_text = tk.Text(raw, wrap="none", font=(MONO_FONT, 10), bg="#142338", fg="#d8e8fa", height=8)
        raw_vscroll = ttk.Scrollbar(raw, orient="vertical", command=self.raw_text.yview)
        raw_vscroll.pack(side="right", fill="y")
        raw_scroll = ttk.Scrollbar(raw, orient="horizontal", command=self.raw_text.xview)
        raw_scroll.pack(side="bottom", fill="x")
        self.raw_text.pack(fill="both", expand=True)
        self.raw_text.configure(yscrollcommand=raw_vscroll.set, xscrollcommand=raw_scroll.set, state="disabled")

    def _build_entry_dialog(self, root):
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

    def _init_runtime_state(self):
        self.targets = {}
        self.events = queue.Queue()
        self._auto_restore_queue = queue.Queue()
        self._auto_restore_running = False
        self._sleep_prevented = False
        self._last_schedule_notice = ""
        self._sessions = {}
        self._sessions_lock = threading.Lock()
        self.sequence = 0
        self.editing = None
        self.defined_groups = []
        self.active_group = storage.ALL_GROUP
        self._group_display_map = {}
        self._storage_load_failed = False
        self._storage_load_error = ""
        self._storage_corrupt_backup = None

    def _session_auth_sig(self, row_like, target, password, known):
        info = (row_like or {}).get("exclusive") or {}
        is_locked = bool(info)
        auto_push = bool((not is_locked) and (row_like or {}).get("auto_push_ssh_key"))
        pref_key = None if auto_push else exclusive.preferred_auth_key_path(row_like)
        return (target, password, known, is_locked, pref_key, auto_push)

    def _checkout_session(self, ident, auth_sig=None):
        sessions = getattr(self, "_sessions", None)
        lock = getattr(self, "_sessions_lock", None)
        if sessions is None or lock is None:
            return None
        with lock:
            session = sessions.pop(ident, None)
        if session is None:
            return None
        if auth_sig is not None and session.get("auth_sig") != auth_sig:
            ssh_transport.close_session_pair(session.get("sock"), session.get("transport"))
            return None
        if not ssh_transport.is_transport_usable(session.get("transport")):
            ssh_transport.close_session_pair(session.get("sock"), session.get("transport"))
            return None
        return session

    def _checkin_session(self, ident, session, expected_generation=None):
        if session is None:
            return False
        sessions = getattr(self, "_sessions", None)
        lock = getattr(self, "_sessions_lock", None)
        targets = getattr(self, "targets", None)
        if sessions is None or lock is None or targets is None:
            ssh_transport.close_session_pair(session.get("sock"), session.get("transport"))
            return False
        row = targets.get(ident)
        keep = (
            row is not None
            and (expected_generation is None or row.get("generation", 0) == expected_generation)
            and self.is_in_active_group(row)
            and not row.get("paused")
            and not row.get("exclusive_busy")
            and ssh_transport.is_transport_usable(session.get("transport"))
            and session.get("auth_sig") == self._session_auth_sig(row, row["target"], row["password"], row.get("key"))
        )
        if not keep:
            ssh_transport.close_session_pair(session.get("sock"), session.get("transport"))
            return False
        displaced = None
        with lock:
            displaced = sessions.get(ident)
            sessions[ident] = session
        if displaced is not None and displaced is not session:
            ssh_transport.close_session_pair(displaced.get("sock"), displaced.get("transport"))
        return True

    def _close_session(self, ident):
        sessions = getattr(self, "_sessions", None)
        lock = getattr(self, "_sessions_lock", None)
        if sessions is None or lock is None:
            return
        with lock:
            session = sessions.pop(ident, None)
        if session is not None:
            ssh_transport.close_session_pair(session.get("sock"), session.get("transport"))

    def _close_all_sessions(self):
        sessions = getattr(self, "_sessions", None)
        lock = getattr(self, "_sessions_lock", None)
        if sessions is None or lock is None:
            return
        with lock:
            items = list(sessions.values())
            sessions.clear()
        for session in items:
            ssh_transport.close_session_pair(session.get("sock"), session.get("transport"))

    @contextlib.contextmanager
    def borrow_session(self, ident, keep_on_success=True):
        row = getattr(self, "targets", {}).get(ident)
        auth_sig = (
            self._session_auth_sig(row, row["target"], row["password"], row.get("key"))
            if row is not None and row.get("key")
            else None
        )
        session = self._checkout_session(ident, auth_sig=auth_sig) if auth_sig is not None else None
        transport = session["transport"] if session is not None else None
        ok = False
        try:
            yield transport
            ok = True
        finally:
            if session is not None:
                if ok and keep_on_success and ssh_transport.is_transport_usable(transport):
                    self._checkin_session(ident, session)
                else:
                    ssh_transport.close_session_pair(session.get("sock"), transport)

    def _load_saved_state(self):
        self._storage_load_failed = False
        self._storage_load_error = ""
        self._storage_corrupt_backup = None
        try:
            loaded_rows = storage.load()
        except Exception as exc:
            self._storage_load_failed = True
            self._storage_load_error = str(exc)
            loaded_rows = list(getattr(exc, "rows", None) or [])
            backup_path = getattr(exc, "backup_path", None)
            self._storage_corrupt_backup = backup_path
            account_hint = "Windows 账户" if IS_WINDOWS else ("macOS 钥匙串" if IS_MACOS else "本地加密密钥")
            backup_note = f"\n原配置文件已自动备份至：\n{backup_path}\n" if backup_path else "\n"
            partial_note = (
                f"\n其余 {len(loaded_rows)} 台可读机器已以只读保护模式载入（仍可查看凭据或恢复解锁）。"
                if loaded_rows
                else ""
            )
            audit_log.write(
                "系统",
                f"读取配置文件失败，已禁止覆盖写入原配置（{exc}）"
                + (f"；备份路径：{backup_path}" if backup_path else ""),
                level="ERROR",
            )
            messagebox.showerror(
                "读取保存信息失败（已禁止覆盖原配置）",
                f"无法完整恢复机器信息，请检查配置文件或 {account_hint}。\n{exc}"
                f"{backup_note}"
                "为防止覆盖丢失原有机器记录与独占加密备份，本次会话已暂停写入配置文件。"
                f"{partial_note}\n请先排查或修复原配置后重启程序。",
            )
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
            if info and info.get("state") == "locked" and info.get("auto_restore_at"):
                scheduled_dt = exclusive.parse_iso_datetime(info.get("auto_restore_at"))
                if scheduled_dt is not None and scheduled_dt <= startup_now:
                    row["auto_restore_missed"] = True
                    has_missed_schedules = True
            self.insert(row)
        return has_missed_schedules

    def on_close(self, force=False):
        if not force and (getattr(self, "action_busy", False) or getattr(self, "_auto_restore_running", False)):
            self._show_main_window()
            messagebox.showwarning(
                "操作进行中，暂不可退出",
                "当前正在执行独占锁定、恢复解锁或批量远程操作。\n"
                "为防止中断正在进行的密码/密钥变更或自动回滚，请等待当前操作完成后再退出程序。",
                parent=self.root,
            )
            return False
        self._closing = True
        if getattr(self, "_proc_sash_after_id", None):
            try:
                self.root.after_cancel(self._proc_sash_after_id)
            except tk.TclError:
                pass
            self._proc_sash_after_id = None
        if self._sleep_prevented:
            set_prevent_idle_sleep(False)
            self._sleep_prevented = False
        self.close_floating_widget(restore_main=False, persist=False)
        self._stop_tray_icon()
        if getattr(self, "_activation_handle", None):
            platform_utils.close_activation_signal(self._activation_handle)
            self._activation_handle = None
        self._close_all_sessions()
        audit_log.write("系统", "正常关闭程序并释放全部 SSH 长连接")
        self.root.destroy()
        return True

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
        elif values[0].startswith(("有进程占用", "有负载")):
            tag = "busy"
        elif values[0] == "未知":
            tag = "unknown"
        else:
            tag = "ok"
        return tuple(values), tag

    def row_status_flags(self, row, values=None, tag=None):
        if values is None or tag is None:
            values, tag = self.row_status_summary(row)
        info = row.get("exclusive") or None
        is_locked = bool(info)
        is_collection_error = tag == "error" or "异常" in values[0]
        is_conn_error = bool(row.get("paused")) or int(row.get("failures", 0) or 0) > 0
        is_exclusive_error = bool(info) and (
            info.get("state") != "locked"
            or bool(row.get("auto_restore_missed"))
            or bool(row.get("auto_restore_failed"))
        )
        return (is_collection_error or is_conn_error or is_exclusive_error), is_locked

    def row_badge_key(self, row, values=None, tag=None):
        is_error, is_locked = self.row_status_flags(row, values=values, tag=tag)
        if is_error and is_locked:
            return "error_lock"
        if is_error:
            return "error"
        if is_locked:
            return "lock"
        return "none"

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
            heading_id = "#0" if col == "地址" else col
            self.table.heading(heading_id, text=label + arrow, anchor="center", command=lambda c=col: self.sort_by_column(c))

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
        if getattr(self, "_storage_load_failed", False):
            return False
        try:
            storage.save_groups(self.all_group_names(), self.active_group)
            return True
        except Exception as exc:
            messagebox.showerror("保存分组失败", f"分组配置尚未保存到磁盘。\n{exc}")
            return False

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
                self._close_session(ident)
        self.persist_groups()
        self.rebuild_table(keep_selection=True)

    def _insert_table_row(self, ident, row, index="end"):
        ip, port, _user = row["target"]
        address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        status_text = row.get("display_status") or ("已暂停" if row["paused"] else "等待连接")
        last_checked = row.get("last_checked", "—")
        badge_key = self.row_badge_key(row)
        self.table.insert(
            "",
            index,
            iid=ident,
            text=address,
            image=self._status_icons[badge_key],
            values=(
                address,
                self.format_groups(row),
                status_text,
                self.exclusive_label(row),
                "未知", "—", "—", "—", "—", "—",
                last_checked,
            ),
        )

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
            self._close_session(ident)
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
        scheduled = info.get("auto_restore_at") if info.get("state") == "locked" else None
        if scheduled:
            short = exclusive.format_restore_time_short(scheduled)
            if short:
                return f"{base} · {short}恢复"
        return base

    def _sync_sleep_prevention(self):
        pending_count = 0
        for row in self.targets.values():
            info = row.get("exclusive")
            if (info and info.get("state") == "locked" and info.get("auto_restore_at")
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
        audit_log.write("定时恢复", f"到达预定时间，开始自动恢复 {len(jobs)} 台机器")
        self.refresh_overview()
        self.render()

        def auto_worker(job_list):
            job_idents = [ident for ident, _, _ in job_list]
            succeeded = 0
            failed = 0
            for ident, row_snapshot, cleanup_key in job_list:
                try:
                    with self.borrow_session(ident, keep_on_success=False) as live_transport:
                        if live_transport is not None:
                            outcome = exclusive.restore_machine(row_snapshot, transport=live_transport)
                        else:
                            outcome = exclusive.restore_machine(row_snapshot)
                    if outcome.get("verified") is False:
                        raise exclusive.RestoreVerificationError(
                            f"原密码登录验证未通过（{outcome.get('verify_error') or '验证失败'}），已保留本地独占备份与临时私钥",
                            remote=outcome.get("remote"),
                            verify_error=outcome.get("verify_error"),
                            original_password=outcome.get("original_password", ""),
                            temp_key_path=outcome.get("temp_key_path"),
                        )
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
                except exclusive.RestoreVerificationError as exc:
                    failed += 1
                    self._auto_restore_queue.put(("verify_failed", ident, str(exc)))
                except Exception as exc:
                    failed += 1
                    self._auto_restore_queue.put(("failed", ident, str(exc)))
            self._auto_restore_queue.put(("done", job_idents, succeeded, failed))

        threading.Thread(target=auto_worker, args=(jobs,), daemon=True).start()

    def _cleanup_unused_temp_key(self, temp_key_path):
        if not temp_key_path or getattr(self, "_storage_load_failed", False):
            return False
        target_norm = os.path.normcase(os.path.abspath(str(temp_key_path)))
        still_used = False
        for other in self.targets.values():
            info = other.get("exclusive") or {}
            candidates = (
                info.get("temp_key_path"),
                info.get("auth_key_path"),
                other.get("ssh_key_path"),
            )
            for cand in candidates:
                if cand and os.path.normcase(os.path.abspath(str(cand))) == target_norm:
                    still_used = True
                    break
            if still_used:
                break
        if not still_used and os.path.isfile(temp_key_path):
            try:
                os.unlink(temp_key_path)
                return True
            except OSError:
                return False
        return False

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
                    audit_log.write("定时恢复", "自动恢复解锁成功（原始公钥与密码已还原）", target=row["target"])
                    persisted = bool(self.persist(include_groups=False))
                    if persisted and delete_temp_keys and self._cleanup_unused_temp_key(temp_key_path):
                        audit_log.write("定时恢复", f"已清理不再共用的本地临时私钥：{temp_key_path}", target=row["target"])
                    elif not persisted:
                        row["resource_status"] = "远端已恢复解锁，但本地配置写盘失败（已保留本地临时私钥，请检查磁盘权限）"
                        audit_log.write("定时恢复", "远端已恢复解锁，但本地配置写盘失败，已保留本地临时私钥", level="WARN", target=row["target"])
                    changed = True
                done_event.set()
            elif kind == "verify_failed":
                _, ident, err_text = item
                row = self.targets.get(ident)
                if row is not None:
                    if row.get("exclusive"):
                        row["exclusive"]["state"] = "restore_unverified"
                        row["exclusive"]["credentials_active"] = False
                        row["exclusive"].pop("auto_restore_at", None)
                        row["exclusive"].pop("auto_restore_cleanup_key", None)
                        row["exclusive"]["restore_verify_error"] = err_text
                    row["auto_restore_failed"] = err_text
                    row["resource_status"] = (
                        f"定时恢复已执行远端还原，但原密码验登失败（已停止自动重试并保留本地备份与临时私钥，请人工核实）：{err_text}"
                    )
                    audit_log.write(
                        "定时恢复",
                        f"远端恢复已执行但原密码验登失败，已停止自动重试并保留备份：{err_text}",
                        level="ERROR",
                        target=row["target"],
                    )
                    self.persist(include_groups=False)
                    changed = True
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
                        audit_log.write("定时恢复", f"第 {attempts}/3 次自动恢复失败，30 秒后重试：{err_text}", level="WARN", target=row["target"])
                    else:
                        row["auto_restore_failed"] = err_text
                        row["resource_status"] = (
                            f"定时自动恢复连续失败 3 次（原始备份完好，请右键「一键恢复解锁」手动恢复）：{err_text}"
                        )
                        audit_log.write("定时恢复", f"连续 3 次自动恢复失败（备份完好，请手动恢复）：{err_text}", level="ERROR", target=row["target"])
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
                    audit_log.write("定时恢复", f"本批自动恢复全部完成（成功 {succeeded} 台）")
                elif failed:
                    self._last_schedule_notice = f"{now_hm} 定时恢复：成功 {succeeded} 台，失败 {failed} 台（可手动恢复）"
                    audit_log.write("定时恢复", f"本批自动恢复结束：成功 {succeeded} 台，失败 {failed} 台", level="WARN")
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
            if not info or info.get("state") != "locked" or not info.get("auto_restore_at"):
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
        try:
            platform_utils.open_directory(path)
        except Exception as exc:
            messagebox.showerror("无法打开目录", f"{path}\n{exc}", parent=parent or self.root)

    def row_ssh_key_path(self, row, require_exists=False):
        if require_exists:
            return ssh_transport.preferred_auth_key_path(row)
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
        return platform_utils.format_ssh_command(target, key_path=key_path)

    def build_powershell_ssh_command(self, row):
        return platform_utils.build_powershell_ssh_command(
            row["target"], key_path=self.row_ssh_key_path(row, require_exists=True)
        )

    def build_terminal_ssh_command(self, row):
        return platform_utils.build_terminal_ssh_command(
            row["target"], key_path=self.row_ssh_key_path(row, require_exists=True)
        )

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
            if tag == "error" or "异常" in values[0]:
                abnormal += 1
            if not self.table.exists(ident):
                continue
            ip, port, _user = row["target"]
            address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
            badge_key = self.row_badge_key(row, values=values, tag=tag)
            self.table.set(ident, "地址", address)
            self.table.set(ident, "分组", self.format_groups(row))
            self.table.set(ident, "独占状态", self.exclusive_label(row))
            for column, value in zip(("占用状态", "占用 NPU", "负载未归属", "平均利用率", "显存 GiB", "进程数"), values):
                self.table.set(ident, column, value)
            self.table.item(ident, text=address, image=self._status_icons[badge_key], tags=(tag,))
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
        self._update_floating_widget()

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
        has_confirmed_locked = any((self.targets[ident].get("exclusive") or {}).get("state") == "locked" for ident in selected)
        has_unlocked = any(not bool(self.targets[ident].get("exclusive")) for ident in selected)
        can_edit = len(names) == 1 and not bool(self.targets[selected[0]].get("exclusive"))
        for label, enabled in (
            (self.TERMINAL_MENU_LABEL, len(names) == 1),
            ("连接与凭据…", len(names) >= 1),
            ("一键独占锁定…", has_unlocked),
            ("一键恢复解锁…", has_locked),
            ("设置定时恢复…", has_confirmed_locked),
            ("编辑连接…", can_edit),
            ("管理 / 推送公钥…", has_unlocked),
        ):
            target_state = "normal" if enabled else "disabled"
            if str(self.operation_popup.entrycget(label, "state")) != target_state:
                self.operation_popup.entryconfigure(label, state=target_state)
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
            if device.get("health") and device["health"] != "OK":
                dev_tag = "error"
            elif device["occupation"] != "未发现占用进程":
                dev_tag = "busy"
            else:
                dev_tag = "ok"
            self.device_table.insert("", "end", values=(
                device["id"], device["name"], device["occupation"], device["health"],
                device["utilization"], device["memory"], device["temperature"], device["power"]),
                tags=(dev_tag,))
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

    def persist(self, raise_on_error=False, include_groups=True):
        if getattr(self, "_storage_load_failed", False):
            backup_hint = (
                f"\n原配置备份路径：{self._storage_corrupt_backup}"
                if getattr(self, "_storage_corrupt_backup", None)
                else ""
            )
            msg = (
                "启动时读取配置文件失败，已禁止覆盖原配置文件以保护已有机器与独占加密备份。"
                f"请先排查或修复原配置后重启程序。{backup_hint}"
            )
            if raise_on_error:
                raise RuntimeError(msg)
            messagebox.showerror("已阻止覆盖原配置", msg)
            return False
        try:
            ordered = sorted(self.targets.values(), key=self.target_sort_key)
            storage.save(ordered)
        except Exception as exc:
            if raise_on_error:
                raise
            messagebox.showerror("保存失败", f"本次修改尚未保存到磁盘。\n{exc}")
            return False
        if include_groups:
            try:
                storage.save_groups(self.all_group_names(), self.active_group)
            except Exception as exc:
                audit_log.write("系统", f"机器配置已保存，但分组元数据保存失败：{exc}", level="WARN")
                if not raise_on_error:
                    messagebox.showwarning("分组保存失败", f"机器配置已保存，但分组列表写入失败：\n{exc}")
        return True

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
        ident = self.table.selection()[0]
        row = self.targets[ident]
        if row.get("exclusive"):
            messagebox.showinfo(
                "独占期间禁止编辑连接",
                "该机器当前处于独占锁定状态，为防止破坏本地备份或清空主机指纹，独占期间已禁用「编辑连接」。\n\n"
                "· 如需查看或复制临时密码与 SSH 登录命令，请右键选择「连接与凭据…」；\n"
                "· 如需调整分组，请右键选择「设置所属分组…」；\n"
                "· 如需修改连接参数，请先执行「一键恢复解锁」。",
            )
            return
        self.editing = ident
        for field, value in zip(self.fields, (*row["target"], row["password"])):
            field.delete(0, tk.END)
            field.insert(0, value)
        self._entry_is_locked = False
        self._entry_suppress_auto_check = True
        try:
            self._refresh_entry_ssh_key_options(row.get("ssh_key_path", ""))
            self.auto_push_key_var.set(bool(row.get("auto_push_ssh_key", False)))
        finally:
            self._entry_suppress_auto_check = False
        self._on_entry_ssh_key_changed()
        self.entry_key_status.configure(
            text="留空仅用密码；指定私钥后首次密码登录会自动追加公钥，后续优先免密（独占锁定时仍用独占密钥）",
            foreground="#526b85",
        )
        self.groups_entry.delete(0, tk.END)
        self.groups_entry.insert(0, ", ".join(row.get("groups", ())))
        self.edit_lock_hint.configure(text="")
        self._refresh_entry_group_chips()
        self.center_window(self.entry_window, 560, 500, parent=self.root, fit_content=True)
        self.entry_window.deiconify()
        self.entry_window.lift()
        self.fields[0].focus_set()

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
            if old_row.get("exclusive") and old_row["target"] != target:
                messagebox.showerror(
                    "禁止修改已独占机器连接地址",
                    "该机器当前处于独占锁定状态，修改 IP、端口或用户名会导致本地原始密码/密钥备份或主机指纹失效。\n\n"
                    "请先执行「一键恢复解锁」后再修改连接信息。",
                    parent=self.entry_window,
                )
                return
            self._close_session(ident)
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
            self._close_session(ident)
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
        use_pool = hasattr(self, "_sessions") and hasattr(self, "_sessions_lock") and known is not None
        auth_sig = self._session_auth_sig(probe_row, target, password, known) if use_pool else None

        def collect_on(transport, reused=False):
            nonlocal resources, resource_status
            try:
                resources = npu.collect(transport, elevation=probe_row)
                resource_status = resources["warning"] or f"采集成功 · {len(resources['devices'])} 个设备单元 · {len(resources['processes'])} 条占用记录"
                return "ok"
            except npu.SudoError as exc:
                resource_status = f"NPU 采集权限不足（SSH 已连接）：{exc}"
                return "keep"
            except TimeoutError as exc:
                resource_status = f"NPU 采集超时（SSH 已连接）：{exc}"
                if ssh_transport.is_transport_usable(transport) and (probe_row or {}).get("npu_timeouts", 0) < 2:
                    return "keep"
                return "drop"
            except Exception as exc:
                if reused and ssh_transport.is_dead_transport_error(exc, transport):
                    return "reconnect"
                resource_status = f"NPU 采集失败（SSH 已连接）：{exc}"
                return "keep" if ssh_transport.is_transport_usable(transport) else "drop"

        try:
            reused_handled = False
            if use_pool:
                cached = self._checkout_session(ident, auth_sig=auth_sig)
                if cached is not None:
                    cached_transport = cached["transport"]
                    outcome = collect_on(cached_transport, reused=True)
                    if outcome == "reconnect":
                        ssh_transport.close_session_pair(cached.get("sock"), cached_transport)
                    else:
                        reuse_count = int(cached.get("reuse_count") or 0) + 1
                        cached["reuse_count"] = reuse_count
                        if cached.get("auth_method"):
                            probe_meta["auth_method"] = cached["auth_method"]
                        probe_meta["session_reused"] = True
                        probe_meta["session_reuse_count"] = reuse_count
                        if outcome in ("ok", "keep"):
                            self._checkin_session(ident, cached, expected_generation=generation)
                        else:
                            ssh_transport.close_session_pair(cached.get("sock"), cached_transport)
                        reused_handled = True

            if not reused_handled:
                sock_cm = socket.create_connection((ip, port), timeout=8)
                sock = sock_cm.__enter__()
                keep_open = False
                transport = None
                transport_cm = None
                try:
                    transport_cm = paramiko.Transport(sock)
                    transport = transport_cm.__enter__()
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
                            ssh_transport.enable_keepalive(transport)
                            probe_meta["auth_method"] = auth_method
                            probe_meta["session_reused"] = False
                            probe_meta["session_reuse_count"] = 0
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
                            outcome = collect_on(transport, reused=False)
                            if (
                                use_pool
                                and outcome in ("ok", "keep")
                                and not probe_meta.get("auto_push_done")
                                and ssh_transport.is_transport_usable(transport)
                            ):
                                session = {
                                    "sock": sock,
                                    "transport": transport,
                                    "auth_sig": auth_sig,
                                    "auth_method": auth_method,
                                    "reuse_count": 0,
                                }
                                self._checkin_session(ident, session, expected_generation=generation)
                                keep_open = True
                finally:
                    if not keep_open:
                        if transport_cm is not None:
                            try:
                                transport_cm.__exit__(None, None, None)
                            except Exception:
                                ssh_transport.close_session_pair(None, transport)
                        try:
                            sock_cm.__exit__(None, None, None)
                        except Exception:
                            ssh_transport.close_session_pair(sock, None)
        except paramiko.BadAuthenticationType as exc:
            status, pause = (
                "认证失败：服务器不支持密码登录（允许方式 " + ", ".join(exc.allowed_types) + "），已立即暂停以防触发账户锁定",
                True,
            )
        except paramiko.AuthenticationException as exc:
            if exclusive._is_auth_timeout_error(exc):
                status, pause = "连接超时：SSH 认证响应超时（服务器高负载或 PAM 响应缓慢，非密码错误）", False
            else:
                status, pause = (
                    "认证失败：用户名或密码错误，或服务器禁止该账户登录；已立即暂停以防触发账户锁定（请编辑连接或重新连接）",
                    True,
                )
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
        if platform_utils.poll_activation_signal(getattr(self, "_activation_handle", None)):
            self._show_main_window()
        if self._drain_tray_actions():
            return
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
                if "session_reused" in probe_meta:
                    row["session_reused"] = bool(probe_meta["session_reused"])
                if "session_reuse_count" in probe_meta:
                    row["session_reuse_count"] = int(probe_meta["session_reuse_count"] or 0)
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
            if pause:
                self._close_session(ident)
            if previous != (row["failures"], row["paused"]):
                self.persist()
            prev_conn_status = row.get("connection_status")
            prev_res_alert = row.get("_last_res_alert", "")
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
            if status != prev_conn_status and not key:
                lvl = "INFO" if status == "连接成功" else ("ERROR" if pause else "WARN")
                audit_log.write("连接状态", status, level=lvl, target=row["target"], redact_secrets=(row.get("password", ""),))
            res_alert = ""
            if status == "连接成功":
                res_warn = (resources or {}).get("warning", "") if isinstance(resources, dict) else ""
                if "驱动" in res_warn and "卡死" in res_warn:
                    res_alert = res_warn
                elif resource_status.startswith(("NPU 采集超时", "NPU 采集失败", "NPU 采集权限不足")):
                    res_alert = resource_status
            if res_alert != prev_res_alert:
                row["_last_res_alert"] = res_alert
                if res_alert:
                    lvl = "ERROR" if "卡死" in res_alert else "WARN"
                    audit_log.write("连接状态", res_alert, level=lvl, target=row["target"], redact_secrets=(row.get("password", ""),))
                elif prev_res_alert and status == "连接成功":
                    audit_log.write("连接状态", "NPU 采集已恢复正常", level="INFO", target=row["target"])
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
                if not row.get("single_retry") and (not row.get("key") or row.get("last_checked", "—") == "—"):
                    row["display_status"] = "正在连接"
                    if self.table.exists(ident):
                        self.table.set(ident, "连接状态", "正在连接")
                threading.Thread(target=self.probe, daemon=True, args=(
                    ident, row["target"], row["password"], row.get("key"), dict(row), row.get("generation", 0)
                )).start()
        self._check_scheduled_restores()
        self.root.after(200, self.tick)


def run_smoke_test():
    """Verify packaged runtime: Tk/ttk, cryptography/paramiko, and local credential encryption."""
    probe = b"monitor-smoke-test"
    assert storage.protect(storage.protect(probe), decrypt=True) == probe
    orig_load = storage.load
    orig_load_groups = storage.load_groups
    orig_load_ui_prefs = storage.load_ui_prefs
    storage.load = lambda *a, **kw: []
    storage.load_groups = lambda *a, **kw: {"groups": [], "active_group": storage.ALL_GROUP}
    storage.load_ui_prefs = lambda *a, **kw: storage.default_ui_prefs()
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
        storage.load_ui_prefs = orig_load_ui_prefs


if __name__ == "__main__":
    if "--smoke-test" in sys.argv[1:]:
        run_smoke_test()
        sys.exit(0)
    mutex_handle = acquire_single_instance_lock()
    if mutex_handle is False:
        if platform_utils.signal_existing_instance():
            sys.exit(0)
        temp_root = tk.Tk()
        temp_root.withdraw()
        messagebox.showwarning(
            "程序已在运行",
            "Ascend 机器监控已在运行中。\n\n为防止多开窗口互相覆盖加密配置与独占备份，请切换到已打开的窗口使用。",
            parent=temp_root,
        )
        temp_root.destroy()
    else:
        activation_handle = platform_utils.create_activation_signal()
        try:
            window = tk.Tk()
            Monitor(window, activation_handle=activation_handle)
            window.mainloop()
        finally:
            platform_utils.close_activation_signal(activation_handle)
            release_single_instance_lock(mutex_handle)
