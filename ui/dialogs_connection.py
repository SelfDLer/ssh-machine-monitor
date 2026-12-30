import os
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, ttk

from core import exclusive
from core.platform_utils import MONO_FONT, UI_FONT


class ConnectionInfoMixin:
    def _connection_key_dir(self, rows):
        for row in rows:
            key_path = self.row_ssh_key_path(row, require_exists=False)
            if key_path:
                parent = Path(key_path).parent
                if parent.exists():
                    return parent
        if any((row.get("exclusive") or {}).get("key_mode") == "temp" for row in rows):
            return exclusive.default_keys_dir()
        ssh_dir = Path.home() / ".ssh"
        if ssh_dir.exists():
            return ssh_dir
        return exclusive.default_keys_dir()

    def _effective_display_password(self, row):
        info = (row or {}).get("exclusive") or {}
        if info:
            if info.get("temp_password"):
                return info["temp_password"]
            if info.get("state") == "locked":
                return (row or {}).get("password", "")
            return ""
        return (row or {}).get("password", "")

    def _build_connection_info_text(self, rows, reveal_password=False):
        blocks = []
        for row in rows:
            ip, port, user = row["target"]
            address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
            info = row.get("exclusive") or {}
            lines = [f"机器：{address}   用户：{user}   独占状态：{self.exclusive_label(row)}"]

            conn_status = row.get("connection_status", "等待连接")
            lines.append(f"  连接状态：{conn_status}")
            auth_method = row.get("last_auth_method")
            if auth_method == "publickey":
                auth_desc = "SSH 私钥免密登录"
            elif auth_method == "password":
                auth_desc = "密码登录"
            else:
                auth_desc = "尚未完成认证"
            if conn_status == "连接成功":
                reuse_count = int(row.get("session_reuse_count") or 0)
                if row.get("session_reused") and reuse_count > 0:
                    mode_desc = f"SSH 长连接保持中（已复用 {reuse_count} 次）"
                else:
                    mode_desc = "SSH 长连接已建立（后续 10 秒采集自动复用）"
                lines.append(f"  认证与连接：{auth_desc}  ·  {mode_desc}")
            else:
                lines.append(f"  最近认证：{auth_desc}")

            if row.get("groups"):
                lines.append(f"  所属分组：{self.format_groups(row)}")

            is_confirmed_locked = (
                bool(info)
                and info.get("state") != "restore_unverified"
                and (info.get("state") == "locked" or bool(info.get("credentials_active")))
            )
            if is_confirmed_locked:
                pw_label = "临时密码"
                effective_pw = self._effective_display_password(row)
                pw_value = effective_pw if reveal_password else "••••••••（勾选左下角「显示明文密码」查看）"
                lines.append(f"  {pw_label}：{pw_value}")
            elif info:
                cur_pw = row.get("password", "")
                temp_pw = info.get("temp_password", "")
                orig_pw = info.get("original_password", "")
                cur_val = cur_pw if reveal_password else "••••••••（独占状态待确认，勾选「显示明文密码」核对）"
                lines.append(f"  当前连接密码：{cur_val}")
                if temp_pw:
                    temp_val = temp_pw if reveal_password else "••••••••"
                    lines.append(f"  独占临时密码：{temp_val}")
                if orig_pw:
                    orig_val = orig_pw if reveal_password else "••••••••"
                    lines.append(f"  备份原密码：{orig_val}")
                if info.get("restore_verify_error"):
                    lines.append(f"  恢复验登异常：{info['restore_verify_error']}")
            else:
                pw_value = row.get("password", "") if reveal_password else "••••••••（勾选左下角「显示明文密码」查看）"
                lines.append(f"  当前密码：{pw_value}")

            cfg_key = row.get("ssh_key_path", "")
            active_key = self.row_ssh_key_path(row, require_exists=False)
            if info and active_key:
                key_label = "独占临时私钥" if info.get("temp_key_path") == active_key else "独占匹配私钥"
                exists_note = "" if os.path.isfile(active_key) else "（文件不存在）"
                lines.append(f"  {key_label}：{active_key}{exists_note}")
                if cfg_key and cfg_key != active_key:
                    lines.append(f"  常规配置私钥（恢复后生效）：{cfg_key}")
            elif cfg_key:
                exists_note = "" if os.path.isfile(cfg_key) else "（文件不存在，当前回退密码登录）"
                lines.append(f"  配置私钥：{cfg_key}{exists_note}")
                if row.get("auto_push_ssh_key"):
                    lines.append("  公钥状态：待首次密码登录后自动将对应公钥追加到远端")
                elif row.get("key_status_note"):
                    lines.append(f"  公钥状态：{row['key_status_note']}")
                elif row.get("ssh_key_rejected"):
                    lines.append("  公钥状态：远端未接受该私钥，已回退密码登录（可右键「管理 / 推送公钥…」推送）")
            else:
                lines.append("  密钥配置：仅密码登录（未绑定本地私钥）")

            if info:
                lines.append(f"  锁定时间：{info.get('locked_at', '未知')}")
                if info.get("auto_restore_at"):
                    lines.append(f"  定时恢复：{exclusive.format_restore_time_full(info['auto_restore_at'])}")
                if info.get("kick_error"):
                    lines.append(f"  踢出会话警告：{info['kick_error']}")
                lines.append(f"  远端备份：{info.get('remote_backup_dir', '未知')}")

            effective_key = self.row_ssh_key_path(row, require_exists=True)
            lines.append(f"  登录命令：{self._format_ssh_command(row['target'], effective_key)}")
            blocks.append("\n".join(lines))
        return "\n\n".join(blocks)

    def _build_ssh_commands_text(self, rows):
        return "\n".join(
            self._format_ssh_command(row["target"], self.row_ssh_key_path(row, require_exists=True))
            for row in rows
        )

    def _build_ips_text(self, rows):
        return "\n".join(row["target"][0] for row in rows)

    def details(self):
        selected = self.table.selection()
        rows = [self.targets[ident] for ident in selected if ident in self.targets]
        if not rows:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return

        single = len(rows) == 1
        locked_count = sum(bool(row.get("exclusive")) for row in rows)
        if single:
            ip, port, _user = rows[0]["target"]
            title_suffix = f"{ip}:{port}" + ("（已独占）" if rows[0].get("exclusive") else "")
            header_text = f"连接信息与诊断  ·  {title_suffix}"
        else:
            header_text = f"连接信息与凭据  ·  已选 {len(rows)} 台" + (f"（其中 {locked_count} 台已独占）" if locked_count else "")

        dialog = self.make_dialog("连接与凭据", 800, 520, min_w=700, min_h=430)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        header = ttk.Frame(container)
        header.pack(fill="x", pady=(0, 8))
        ttk.Label(header, text=header_text, font=(UI_FONT, 12, "bold")).pack(side="left")
        ttk.Label(header, text="支持鼠标框选 Ctrl+C 复制或使用下方快捷按钮", style="Summary.TLabel").pack(side="right")

        show_secret = tk.BooleanVar(value=False)

        footer = ttk.Frame(container)
        footer.pack(side="bottom", fill="x", pady=(10, 0))
        action_row = ttk.Frame(footer)
        action_row.pack(fill="x", pady=(0, 8))
        bottom_row = ttk.Frame(footer)
        bottom_row.pack(fill="x")

        box_wrap, box = self.make_scrolled_text(
            container,
            height=13,
            wrap="word",
            font=(MONO_FONT, 10),
            bg="#142338",
            fg="#d8e8fa",
            insertbackground="#d8e8fa",
            selectbackground="#2f66ad",
            selectforeground="#ffffff",
            relief="flat",
            padx=12,
            pady=10,
        )
        box_wrap.pack(fill="both", expand=True)

        def refresh_text():
            self.set_text(box, self._build_connection_info_text(rows, reveal_password=show_secret.get()))

        refresh_text()

        ip_label = "复制 IP" if single else f"复制全部 IP（{len(rows)}）"
        copy_ip_btn = ttk.Button(action_row, text=ip_label)
        copy_ip_btn.configure(
            command=lambda: self._copy_to_clipboard(
                self._build_ips_text(rows), parent=dialog, button=copy_ip_btn, original_label=ip_label
            )
        )
        copy_ip_btn.pack(side="left", padx=(0, 8))

        if single:
            single_info = rows[0].get("exclusive") or {}
            single_confirmed = (
                bool(single_info)
                and single_info.get("state") != "restore_unverified"
                and (single_info.get("state") == "locked" or bool(single_info.get("credentials_active")))
            )
            if single_confirmed:
                pw_label = "复制临时密码"
                captured_temp_pw = self._effective_display_password(rows[0])

                def copy_locked_temp_pw(target_row=rows[0], snap_pw=captured_temp_pw):
                    if not target_row.get("exclusive"):
                        messagebox.showinfo(
                            "独占状态已结束",
                            "该机器已完成恢复解锁，原临时密码已失效。请关闭后重新打开「连接与凭据」查看当前密码。",
                            parent=dialog,
                        )
                        return
                    self._copy_to_clipboard(
                        snap_pw,
                        parent=dialog,
                        button=copy_pw_btn,
                        original_label=pw_label,
                    )

                copy_pw_btn = ttk.Button(action_row, text=pw_label, command=copy_locked_temp_pw)
                copy_pw_btn.pack(side="left", padx=(0, 8))
            elif single_info:
                temp_pw = single_info.get("temp_password", "")
                orig_pw = single_info.get("original_password") or rows[0].get("password", "")
                if temp_pw:
                    tmp_label = "复制临时密码"
                    copy_tmp_btn = ttk.Button(action_row, text=tmp_label)
                    copy_tmp_btn.configure(
                        command=lambda: self._copy_to_clipboard(
                            temp_pw, parent=dialog, button=copy_tmp_btn, original_label=tmp_label
                        )
                    )
                    copy_tmp_btn.pack(side="left", padx=(0, 8))
                if orig_pw and orig_pw != temp_pw:
                    orig_label = "复制原密码"
                    copy_orig_btn = ttk.Button(action_row, text=orig_label)
                    copy_orig_btn.configure(
                        command=lambda: self._copy_to_clipboard(
                            orig_pw, parent=dialog, button=copy_orig_btn, original_label=orig_label
                        )
                    )
                    copy_orig_btn.pack(side="left", padx=(0, 8))
            else:
                pw_label = "复制密码"
                copy_pw_btn = ttk.Button(action_row, text=pw_label)
                copy_pw_btn.configure(
                    command=lambda: self._copy_to_clipboard(
                        rows[0].get("password", ""),
                        parent=dialog,
                        button=copy_pw_btn,
                        original_label=pw_label,
                    )
                )
                copy_pw_btn.pack(side="left", padx=(0, 8))

        ssh_label = "复制 SSH 命令" if single else "复制全部 SSH 命令"
        copy_ssh_btn = ttk.Button(action_row, text=ssh_label)
        copy_ssh_btn.configure(
            command=lambda: self._copy_to_clipboard(
                self._build_ssh_commands_text(rows), parent=dialog, button=copy_ssh_btn, original_label=ssh_label
            )
        )
        copy_ssh_btn.pack(side="left", padx=(0, 8))

        diag_label = "复制诊断（不含密码）"
        copy_diag_btn = ttk.Button(action_row, text=diag_label)
        copy_diag_btn.configure(
            command=lambda: self._copy_to_clipboard(
                self._build_connection_info_text(rows, reveal_password=False),
                parent=dialog,
                button=copy_diag_btn,
                original_label=diag_label,
            )
        )
        copy_diag_btn.pack(side="left", padx=(0, 8))

        key_dir = self._connection_key_dir(rows)
        ttk.Button(
            action_row,
            text="打开密钥目录",
            command=lambda: self._open_directory(key_dir, parent=dialog),
        ).pack(side="left")

        ttk.Checkbutton(bottom_row, text="显示明文密码", variable=show_secret, command=refresh_text).pack(side="left")
        ttk.Button(bottom_row, text="关闭", command=dialog.destroy).pack(side="right", padx=(8, 0))

        full_label = "复制连接信息（含密码）"
        captured_full_text = self._build_connection_info_text(rows, reveal_password=True)
        captured_states = [
            ((r.get("exclusive") or {}).get("state") if r.get("exclusive") else None)
            for r in rows
        ]

        def copy_full_info():
            current_states = [
                ((r.get("exclusive") or {}).get("state") if r.get("exclusive") else None)
                for r in rows
            ]
            if current_states != captured_states:
                messagebox.showinfo(
                    "独占状态已变更",
                    "所选机器的独占/恢复状态已发生变化，为避免复制与窗口显示不一致的凭据或泄露原密码，请关闭后重新打开「连接与凭据」。",
                    parent=dialog,
                )
                return
            self._copy_to_clipboard(
                captured_full_text,
                parent=dialog,
                button=copy_full_btn,
                original_label=full_label,
            )

        copy_full_btn = ttk.Button(bottom_row, text=full_label, style="Primary.TButton", command=copy_full_info)
        copy_full_btn.pack(side="right")

        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        self.show_dialog(dialog, 800, 520)

    def exclusive_info_dialog(self):
        return self.details()
