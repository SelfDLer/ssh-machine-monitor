import concurrent.futures
import ipaddress
import os
from pathlib import Path
import queue
import socket
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from core import audit_log, exclusive, ssh_keys
from core.platform_utils import MONO_FONT, UI_FONT

class SshKeysDialogsMixin:
    NO_SSH_KEY_LABEL = "（不使用，仅密码登录）"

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
                    ident, r_snap = item
                    addr = f"{r_snap['target'][0]}:{r_snap['target'][1]}"
                    try:
                        with self.borrow_session(ident, keep_on_success=True) as live_transport:
                            return addr, ssh_keys.scan_remote_authorized_keys(r_snap, local_keys=local_snapshot, transport=live_transport), None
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

            if mode in ("local", "paste") and add_keys_list and effective_removes and not verify_priv_path:
                messagebox.showerror(
                    "无法安全替换公钥",
                    "同时追加新公钥并移除旧公钥时，必须有可用的本机无口令配套私钥，以便先验证新公钥可正常免密登录，再删除旧公钥。\n\n"
                    "当前所选/粘贴的新公钥未匹配到可用的本机无口令私钥，已阻止直接替换以防失联。\n"
                    "建议：\n"
                    "1. 先取消勾选旧公钥，仅追加新公钥并手动确认新密钥可登录后，再用「仅移除旧公钥」清理；或\n"
                    "2. 选择本机已有无口令配套私钥的密钥，或使用「新建 Ed25519 密钥对」。",
                    parent=dialog,
                )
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
                        with self.borrow_session(ident, keep_on_success=not bool(bind_priv_path or remove_pairs)) as live_transport:
                            res = ssh_keys.apply_authorized_keys_change(
                                r_snap,
                                add_keys=add_keys_list,
                                remove_identities=remove_pairs,
                                verify_new_key_path=verify_priv_path,
                                on_output=lambda msg: pending.put(("log", f"{addr}  {msg}")),
                                transport=live_transport,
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
                        summary_txt = "，".join(bits) or "完成"
                        pending.put(("log", f"{addr}  ✓ {summary_txt}（当前共 {res['total_keys']} 把公钥）"))
                        audit_log.write("公钥管理", f"{summary_txt}（当前共 {res['total_keys']} 把公钥）", target=r_snap["target"])
                        pending.put(("host_done", ident, bind_priv_path, remove_id_set))
                        return True
                    except Exception as exc:
                        pending.put(("log", f"{addr}  ✗ 失败：{exc}"))
                        audit_log.write("公钥管理", f"公钥变更失败：{exc}", level="ERROR", target=r_snap["target"], redact_secrets=(r_snap.get("password", ""),))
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
