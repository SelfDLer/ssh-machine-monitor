import tkinter as tk
from tkinter import messagebox, ttk

from core import audit_log
from core.platform_utils import MONO_FONT, UI_FONT


LOG_CATEGORIES = ("全部", "独占锁定", "独占恢复", "定时恢复", "批量操作", "公钥管理", "连接状态", "系统")
LOG_LEVELS = (
    ("全部级别", None),
    ("仅告警与错误", "WARN_ERROR"),
    ("仅错误", "ERROR"),
)


class LogViewerMixin:
    def open_log_dialog(self):
        dialog = self.make_dialog("运行与操作日志", 880, 560, min_w=740, min_h=440)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        header = ttk.Frame(container)
        header.pack(fill="x", pady=(0, 8))
        ttk.Label(header, text="运行与操作日志（自动脱敏 · 自动轮转）", font=(UI_FONT, 12, "bold")).pack(side="left")
        meta_label = ttk.Label(header, text="", style="Summary.TLabel")
        meta_label.pack(side="right")

        filter_bar = ttk.Frame(container)
        filter_bar.pack(fill="x", pady=(0, 8))
        ttk.Label(filter_bar, text="分类：").pack(side="left")
        cat_var = tk.StringVar(value="全部")
        cat_combo = ttk.Combobox(filter_bar, textvariable=cat_var, values=LOG_CATEGORIES, state="readonly", width=12)
        cat_combo.pack(side="left", padx=(2, 12))

        ttk.Label(filter_bar, text="级别：").pack(side="left")
        level_map = {label: val for label, val in LOG_LEVELS}
        level_var = tk.StringVar(value=LOG_LEVELS[0][0])
        level_combo = ttk.Combobox(
            filter_bar, textvariable=level_var, values=[label for label, _ in LOG_LEVELS], state="readonly", width=14
        )
        level_combo.pack(side="left", padx=(2, 12))

        path_hint = ttk.Label(filter_bar, text=f"文件：{audit_log.log_path()}", style="Summary.TLabel")
        path_hint.pack(side="right")

        footer = ttk.Frame(container)
        footer.pack(side="bottom", fill="x", pady=(10, 0))

        box_wrap, box = self.make_scrolled_text(
            container,
            height=18,
            wrap="none",
            font=(MONO_FONT, 9),
            bg="#142338",
            fg="#d8e8fa",
            insertbackground="#d8e8fa",
            selectbackground="#2f66ad",
            selectforeground="#ffffff",
            relief="flat",
            padx=10,
            pady=8,
        )
        h_scroll = ttk.Scrollbar(box_wrap, orient="horizontal", command=box.xview)
        box.configure(xscrollcommand=h_scroll.set)
        h_scroll.pack(side="bottom", fill="x")
        box.tag_configure("warn", foreground="#f6c453")
        box.tag_configure("error", foreground="#ff8b8b")
        box.tag_configure("muted", foreground="#8ca6c4")
        box_wrap.pack(fill="both", expand=True)

        current_text = {"value": ""}

        def refresh_logs(*_args):
            lines = audit_log.read_recent(
                max_lines=600,
                level_filter=level_map.get(level_var.get()),
                category_filter=cat_var.get(),
            )
            size_kb = audit_log.total_size_bytes() / 1024.0
            meta_label.configure(text=f"共显示 {len(lines)} 条  ·  磁盘占用 {size_kb:.1f} KB（上限 3 MB）")
            box.configure(state="normal")
            box.delete("1.0", tk.END)
            if not lines:
                current_text["value"] = ""
                box.insert("1.0", "暂无符合条件的日志记录。\n（常规 10 秒正常轮询不会写入日志，仅记录连接变化、独占锁/恢复、定时任务、批量操作与公钥变更。）", "muted")
            else:
                current_text["value"] = "\n".join(lines)
                for line in lines:
                    tag = "error" if " [ERROR] " in line else ("warn" if " [WARN] " in line else None)
                    if tag:
                        box.insert("end", line + "\n", tag)
                    else:
                        box.insert("end", line + "\n")
                box.see("end")
            box.configure(state="disabled")

        cat_combo.bind("<<ComboboxSelected>>", refresh_logs)
        level_combo.bind("<<ComboboxSelected>>", refresh_logs)
        ttk.Button(filter_bar, text="刷新", command=refresh_logs).pack(side="left")

        def clear_all():
            if not messagebox.askyesno("清空日志", "确认清空全部本地历史日志文件吗？（不影响任何机器配置与独占备份）", parent=dialog):
                return
            audit_log.clear_logs()
            refresh_logs()

        ttk.Button(
            footer,
            text="打开日志目录",
            command=lambda: self._open_directory(audit_log.log_dir(), parent=dialog),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(footer, text="清空日志", command=clear_all).pack(side="left")

        ttk.Button(footer, text="关闭", command=dialog.destroy).pack(side="right", padx=(8, 0))
        copy_btn = ttk.Button(footer, text="复制当前日志", style="Primary.TButton")
        copy_btn.configure(
            command=lambda: self._copy_to_clipboard(
                current_text["value"] or "暂无日志", parent=dialog, button=copy_btn, original_label="复制当前日志"
            )
        )
        copy_btn.pack(side="right")

        refresh_logs()
        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        self.show_dialog(dialog, 880, 560)
