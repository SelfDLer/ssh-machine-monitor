import tkinter as tk
from tkinter import messagebox, ttk

from core import storage
from core.platform_utils import UI_FONT

class GroupDialogsMixin:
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
                    self._close_session(ident)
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
