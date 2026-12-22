import tkinter as tk
from tkinter import ttk

from core import npu
from core.platform_utils import UI_FONT

class ProcessPanelMixin:
    def _build_process_tab(self, parent):
        self.process_panes = ttk.Panedwindow(parent, orient="vertical")
        self.process_panes.pack(fill="both", expand=True)
        proc_table_pane = ttk.Frame(self.process_panes)
        self.process_table = self.make_table(
            proc_table_pane,
            ("NPU", "PID", "进程名", "显存 MB", "工作目录"),
            (60, 85, 160, 90, 500),
            4,
            expand=True,
        )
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
