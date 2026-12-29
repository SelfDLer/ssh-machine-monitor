import concurrent.futures
import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from core import actions, audit_log
from core.platform_utils import UI_FONT

class BatchDialogsMixin:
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
                with self.borrow_session(ident, keep_on_success=True) as live_transport:
                    output = actions.run(row, remote_command, kind=kind, on_output=stream_cb, transport=live_transport)
                if kind == "kill":
                    summary_line, detail_lines = actions.format_kill_result(output)
                    pending.put(f"{address}  {summary_line}")
                    audit_log.write("批量操作", f"[结束 NPU 进程] {summary_line}", target=row["target"])
                    for line in detail_lines[:10]:
                        pending.put(f"    · {line}")
                    if len(detail_lines) > 10:
                        pending.put(f"    · … 等共 {len(detail_lines)} 条进程记录")
                else:
                    msg = "命令已正常结束" if output.strip() else "命令执行成功（通知是否被阅读无法确认）"
                    pending.put(f"{address}  {msg}")
                    op_name = {"wall": "wall 通知", "cache": "释放页缓存"}.get(kind, kind)
                    audit_log.write("批量操作", f"[{op_name}] {msg}", target=row["target"])
            except Exception as exc:
                pending.put(f"{address}  失败或结果未确认：{exc}")
                op_name = {"wall": "wall 通知", "cache": "释放页缓存", "kill": "结束 NPU 进程"}.get(kind, kind)
                audit_log.write("批量操作", f"[{op_name}] 失败：{exc}", level="ERROR", target=row["target"], redact_secrets=(row.get("password", ""),))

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
