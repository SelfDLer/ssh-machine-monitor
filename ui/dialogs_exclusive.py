import calendar
import os
from pathlib import Path
import queue
import threading
import tkinter as tk
from datetime import datetime, timedelta
from tkinter import filedialog, messagebox, ttk

from core import exclusive
from core.platform_utils import IS_MACOS, IS_WINDOWS, MONO_FONT, UI_FONT

class ExclusiveDialogsMixin:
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
                    with self.borrow_session(ident, keep_on_success=True) as live_transport:
                        report = exclusive.preflight_check_machine(
                            row_snapshot,
                            backup_dir=backup_dir,
                            kick_others=kick_others,
                            keep_same_ip=keep_same_ip,
                            transport=live_transport,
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

                    with self.borrow_session(ident, keep_on_success=False) as live_transport:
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
                            transport=live_transport,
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
                    with self.borrow_session(ident, keep_on_success=False) as live_transport:
                        outcome = exclusive.restore_machine(
                            row_snapshot,
                            on_output=lambda msg, host=address: pending.put(("log", f"{host}  {msg}")),
                            transport=live_transport,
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
