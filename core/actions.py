import json
import shlex

from core import npu, ssh_transport

DEFAULT_NOTICE = "各位同学好，这几台机器即将用于任务，请暂时不要占用 NPU 卡，并及时释放已有占用。感谢配合！"


def command(kind, processes=(), message="", force=False, escalate=True, grace_seconds=3.0):
    if kind == "wall":
        if not message.strip() or len(message) > 4000:
            raise ValueError("通知须为 1–4000 个字符")
        if any(ord(c) < 32 and c not in "\n\t" for c in message):
            raise ValueError("通知中含有终端控制字符")
        return "printf '%s\\n' " + shlex.quote(message) + " | wall"
    if kind == "cache":
        return ("printf '阶段 1/2：正在同步磁盘，等待写回完成\\n' && sync && "
                "printf '阶段 2/2：同步完成，正在释放可回收文件页缓存\\n' && "
                "printf '1\\n' > /proc/sys/vm/drop_caches && printf '完成：页缓存释放请求已执行\\n'")
    if kind != "kill":
        raise ValueError("未知操作")
    targets = []
    skipped_invalid = 0
    for proc in processes:
        pid_raw = proc.get("pid") if isinstance(proc, dict) else None
        start_raw = proc.get("starttime") if isinstance(proc, dict) else None
        if str(pid_raw).isdigit() and int(pid_raw) > 1 and start_raw is not None and str(start_raw).isdigit():
            pair = (int(pid_raw), str(start_raw))
            if pair not in targets:
                targets.append(pair)
        else:
            skipped_invalid += 1
    if not targets:
        raise ValueError("缺少可验证的进程身份（进程可能已退出），请等待监控刷新")
    script = r"""
import errno, json, os, re, signal, time

SEEDS = TARGETS
FORCE_ONLY = FORCE_FLAG
AUTO_ESCALATE = ESCALATE_FLAG
GRACE_SECONDS = GRACE_VAL
SKIPPED_INVALID = SKIPPED_VAL
SIGKILL_NUM = getattr(signal, "SIGKILL", 9)

PROTECTED_EXACT_COMM = {
    "systemd", "init", "sshd", "sshd-session",
    "bash", "sh", "dash", "zsh", "fish", "csh", "tcsh", "ksh",
    "tmux", "tmux: server", "screen", "login", "su", "sudo", "agetty", "getty",
    "cron", "crond", "atd", "rsyslogd", "systemd-journal", "dbus-daemon",
    "dockerd", "containerd", "runc", "crio", "kubelet", "kube-proxy",
    "docker", "docker-cli", "podman", "nerdctl", "ctr", "crictl", "kubectl",
    "supervisord", "tini", "dumb-init", "s6-svscan", "s6-supervise",
    "npu-smi", "ada", "dmp_daemon", "slogd", "sklogd", "hdcd", "tsdaemon",
    "device_manager", "ascend-dmi", "msnpureport", "drv_daemon",
    "firewalld", "fail2ban-server", "tuned", "nginx", "httpd", "mysqld", "postgres",
    "node", "code-server",
}
PROTECTED_CMDLINE_TOKENS = (
    "supervisord", "jupyter-lab", "jupyter-notebook", "jupyterhub",
    "ipykernel", "ipykernel_launcher",
    "vscode-server", "code-server", "containerd-shim", "docker-proxy",
    "/usr/sbin/sshd", "/sbin/init", "/lib/systemd/systemd",
    "firewalld", "fail2ban", "unattended-upgrade",
)
NON_LAUNCHER_PYTHON_TOKENS = (
    "jupyter", "ipykernel", "notebook", "labapp", "ipython",
    "uvicorn", "gunicorn", "fastapi", "flask", "django", "http.server",
    "airflow", "celery", "mlflow", "tensorboard", "streamlit", "gradio",
    "pytest", "unittest", "code-server", "vscode",
)
STRICT_LAUNCHER_TOKENS = (
    "torchrun", "torch.distributed.run", "torch.distributed.launch",
    "deepspeed", "msrun",
    "raylet", "gcs_server", "ray::", "ray/_private/",
)
FRAMEWORK_LAUNCHER_CMDS = (
    "accelerate", "vllm", "sglang", "verl", "openrlhf",
    "llamafactory", "llamafactory-cli", "llama_factory",
    "megatron", "mindspeed", "mindie",
)
RAY_TOKENS = ("ray::", "raylet", "gcs_server", "ray/_private/")
RAY_SESSION_RE = re.compile(r"(session_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}_\d+_\d+)")


def read_stat(pid):
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as stream:
            raw = stream.read()
        lparen = raw.find("(")
        rparen = raw.rfind(")")
        if lparen == -1 or rparen == -1 or rparen <= lparen:
            return None
        comm = raw[lparen + 1:rparen]
        rest = raw[rparen + 1:].split()
        return {"state": rest[0], "ppid": int(rest[1]), "starttime": rest[19], "comm": comm}
    except Exception:
        return None


def read_cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as stream:
            raw = stream.read()
        return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def read_status_meta(pid):
    uid = None
    is_container_init = False
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        uid = int(parts[1])
                elif line.startswith("NSpid:"):
                    parts = line.split()[1:]
                    if len(parts) > 1 and parts[-1] == "1":
                        is_container_init = True
    except Exception:
        pass
    return uid, is_container_init


def read_ns_pid(pid):
    try:
        return os.readlink(f"/proc/{pid}/ns/pid")
    except Exception:
        return None


def read_cwd(pid):
    try:
        return os.readlink(f"/proc/{pid}/cwd")
    except Exception:
        return ""


def is_protected(pid, comm, cmdline, own_ancestors):
    if pid <= 1 or pid in own_ancestors:
        return True
    low_comm = (comm or "").strip().lower()
    low_cmd = (cmdline or "").lower()
    if low_comm in PROTECTED_EXACT_COMM:
        return True
    if low_comm.startswith(("containerd-shim", "systemd-", "kworker", "kthread", "migration")):
        return True
    return any(tok in low_cmd for tok in PROTECTED_CMDLINE_TOKENS)


def is_python_comm(comm, cmdline):
    low_comm = (comm or "").strip().lower()
    if re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", low_comm):
        return True
    first = (cmdline.split()[0] if cmdline.split() else "").rsplit("/", 1)[-1].lower()
    return bool(re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", first))


def _python_script_identity(cmdline):
    tokens = (cmdline or "").split()
    if len(tokens) < 2:
        return ""
    idx = 1
    while idx < len(tokens) and tokens[idx].startswith("-"):
        flag = tokens[idx]
        if flag in ("-m", "-c"):
            return f"{flag} {tokens[idx + 1]}" if idx + 1 < len(tokens) else ""
        if flag in ("-W", "-X"):
            idx += 2
            continue
        idx += 1
    if idx >= len(tokens):
        return ""
    return tokens[idx]


def _matches_framework_launcher(comm, cmdline):
    low_comm = (comm or "").strip().lower()
    if low_comm in FRAMEWORK_LAUNCHER_CMDS:
        return True
    tokens = (cmdline or "").split()
    if not tokens:
        return False
    first_base = tokens[0].rsplit("/", 1)[-1].lower()
    if first_base in FRAMEWORK_LAUNCHER_CMDS:
        return True
    if is_python_comm(comm, cmdline):
        script_id = _python_script_identity(cmdline).lower()
        if script_id.startswith("-m "):
            mod_root = script_id[3:].split(".", 1)[0]
            if mod_root in FRAMEWORK_LAUNCHER_CMDS:
                return True
        elif script_id and not script_id.startswith("-"):
            base = script_id.rsplit("/", 1)[-1]
            stem = base[:-3] if base.endswith(".py") else base
            if stem in FRAMEWORK_LAUNCHER_CMDS:
                return True
    return False


def is_workload_launcher(parent_info, child_info):
    low_comm = (parent_info.get("comm") or "").lower()
    low_cmd = (parent_info.get("cmdline") or "").lower()
    if any(tok in low_comm or tok in low_cmd for tok in NON_LAUNCHER_PYTHON_TOKENS):
        return False
    if any(tok in low_comm or tok in low_cmd for tok in STRICT_LAUNCHER_TOKENS):
        return True
    if _matches_framework_launcher(parent_info.get("comm"), parent_info.get("cmdline")):
        return True
    parent_cwd = parent_info.get("cwd") or ""
    child_cwd = child_info.get("cwd") or ""
    if not (child_cwd and parent_cwd == child_cwd
            and parent_cwd not in ("/", "/root", "/tmp", "/var", "/etc")
            and is_python_comm(parent_info.get("comm"), parent_info.get("cmdline"))):
        return False
    parent_script = _python_script_identity(parent_info.get("cmdline"))
    child_script = _python_script_identity(child_info.get("cmdline"))
    if parent_script and child_script and parent_script == child_script and not parent_script.startswith("-c "):
        return True
    return False


def send_signal_verified(pid, expected_start, sig):
    st = read_stat(pid)
    if st is None:
        return "exited", None
    if st["starttime"] != expected_start:
        return "changed", st["state"]
    if st["state"] == "Z":
        return "exited", "Z"
    fd = None
    try:
        if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
            try:
                fd = os.pidfd_open(pid)
                st2 = read_stat(pid)
                if st2 is None:
                    return "exited", None
                if st2["starttime"] != expected_start:
                    return "changed", st2["state"]
                signal.pidfd_send_signal(fd, sig)
                return "signaled", st2["state"]
            except OSError as exc:
                if exc.errno not in (errno.ENOSYS, errno.EPERM, errno.EINVAL):
                    raise
        st2 = read_stat(pid)
        if st2 is None:
            return "exited", None
        if st2["starttime"] != expected_start:
            return "changed", st2["state"]
        os.kill(pid, sig)
        return "signaled", st2["state"]
    except ProcessLookupError:
        return "exited", None
    except Exception as exc:
        return f"error:{exc}", st["state"]
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


own_ancestors = set()
cur = os.getpid()
for _ in range(64):
    if not cur or cur <= 1 or cur in own_ancestors:
        break
    own_ancestors.add(cur)
    st = read_stat(cur)
    if not st or st["ppid"] == cur:
        break
    cur = st["ppid"]
own_ancestors.add(1)

proc_table = {}
children_map = {}
try:
    proc_entries = [int(name) for name in os.listdir("/proc") if name.isdigit()]
except OSError:
    proc_entries = []

for pid in proc_entries:
    st = read_stat(pid)
    if st is None:
        continue
    proc_table[pid] = st
    children_map.setdefault(st["ppid"], []).append(pid)

meta_cache = {}


def get_full_info(pid):
    if pid in meta_cache:
        return meta_cache[pid]
    st = proc_table.get(pid) or read_stat(pid)
    if st is None:
        return None
    uid, is_ctr_init = read_status_meta(pid)
    info = {
        "pid": pid,
        "state": st["state"],
        "ppid": st["ppid"],
        "starttime": st["starttime"],
        "comm": st["comm"],
        "cmdline": read_cmdline(pid),
        "uid": uid,
        "is_container_init": is_ctr_init,
        "ns_pid": read_ns_pid(pid),
        "cwd": read_cwd(pid),
    }
    meta_cache[pid] = info
    return info


plan = {}
root_seeds = []
ray_sessions = set()
details = []
summary = {
    "npu_count": 0,
    "extra_count": 0,
    "exited_sigterm": 0,
    "exited_sigkill": 0,
    "already_exited": 0,
    "d_state": 0,
    "still_alive": 0,
    "skipped_changed": 0,
    "skipped_invalid": SKIPPED_INVALID,
    "errors": 0,
}
d_state_pids = []

# 1. Verify NPU seed PIDs first.
for pid, expected_start in SEEDS:
    info = get_full_info(pid)
    if info is None:
        summary["already_exited"] += 1
        details.append(f"{pid}: 已退出")
        continue
    if info["starttime"] != expected_start:
        summary["skipped_changed"] += 1
        details.append(f"{pid}: 身份已变化，跳过")
        continue
    if info["is_container_init"] or is_protected(pid, info["comm"], info["cmdline"], own_ancestors):
        summary["skipped_changed"] += 1
        reason = "容器初始化进程受保护，跳过" if info["is_container_init"] else "受系统保护，跳过"
        details.append(f"{pid} ({info['comm']}): {reason}")
        continue
    summary["npu_count"] += 1
    plan[pid] = {"starttime": info["starttime"], "role": "npu", "comm": info["comm"], "depth": 0}

    # Climb upward strictly along safe AI workload launchers within the same PID namespace and UID.
    top_pid = pid
    child_info = info
    for hop in range(1, 9):
        ppid = child_info["ppid"]
        if not ppid or ppid <= 1 or ppid == child_info["pid"]:
            break
        pinfo = get_full_info(ppid)
        if pinfo is None:
            break
        if pinfo["is_container_init"] or is_protected(ppid, pinfo["comm"], pinfo["cmdline"], own_ancestors):
            break
        if child_info["ns_pid"] is None or pinfo["ns_pid"] != child_info["ns_pid"]:
            break
        if child_info["uid"] is None or pinfo["uid"] != child_info["uid"]:
            break
        if not is_workload_launcher(pinfo, child_info):
            break
        top_pid = ppid
        if ppid not in plan:
            plan[ppid] = {"starttime": pinfo["starttime"], "role": "launcher", "comm": pinfo["comm"], "depth": -hop}
        else:
            plan[ppid]["depth"] = min(plan[ppid]["depth"], -hop)
        child_info = pinfo

    root_seeds.append((top_pid, info["ns_pid"], info["uid"]))

    # Detect Ray session from either the worker or its climbed launcher (e.g., raylet).
    for candidate_pid in (pid, top_pid):
        cinfo = get_full_info(candidate_pid)
        if not cinfo:
            continue
        low_blob = (cinfo["comm"] + " " + cinfo["cmdline"]).lower()
        if any(tok in low_blob for tok in RAY_TOKENS):
            m = RAY_SESSION_RE.search(cinfo["cmdline"])
            if m and cinfo["ns_pid"] is not None and cinfo["uid"] is not None:
                ray_sessions.add((cinfo["ns_pid"], cinfo["uid"], m.group(1)))

# 2. If any NPU worker belongs to a Ray session, include sibling daemons of that exact Ray session only.
if ray_sessions:
    for pid in proc_table:
        if pid in plan or pid in own_ancestors or pid <= 1:
            continue
        cmd = read_cmdline(pid)
        if "session_" not in cmd:
            continue
        m = RAY_SESSION_RE.search(cmd)
        if not m:
            continue
        info = get_full_info(pid)
        if info is None or info["is_container_init"] or is_protected(pid, info["comm"], info["cmdline"], own_ancestors):
            continue
        low_blob = (info["comm"] + " " + info["cmdline"]).lower()
        if not any(tok in low_blob for tok in RAY_TOKENS):
            continue
        if (info["ns_pid"], info["uid"], m.group(1)) in ray_sessions:
            plan[pid] = {"starttime": info["starttime"], "role": "launcher", "comm": info["comm"], "depth": -10}
            root_seeds.append((pid, info["ns_pid"], info["uid"]))

# 3. Walk downward from all safe roots to include descendant workers (DataLoader, detokenizer, etc.).
for root_pid, root_ns, root_uid in root_seeds:
    if root_ns is None or root_uid is None:
        continue
    queue = [(root_pid, 0)]
    visited = {root_pid}
    while queue:
        node, dist = queue.pop(0)
        for child_pid in children_map.get(node, ()):
            if child_pid in visited or child_pid in own_ancestors or child_pid <= 1:
                continue
            visited.add(child_pid)
            cinfo = get_full_info(child_pid)
            if cinfo is None or cinfo["is_container_init"] or is_protected(child_pid, cinfo["comm"], cinfo["cmdline"], own_ancestors):
                continue
            if cinfo["ns_pid"] is None or cinfo["ns_pid"] != root_ns:
                continue
            if cinfo["uid"] is None or cinfo["uid"] != root_uid:
                continue
            if child_pid not in plan:
                plan[child_pid] = {"starttime": cinfo["starttime"], "role": "child", "comm": cinfo["comm"], "depth": dist + 1}
            queue.append((child_pid, dist + 1))

for pid, entry in plan.items():
    if entry["role"] != "npu":
        summary["extra_count"] += 1

# Order: topmost launchers first, then NPU seeds, then children (prevents respawning during teardown).
ordered_pids = sorted(plan.keys(), key=lambda p: (plan[p]["depth"], p))
role_zh = {"npu": "NPU", "launcher": "启动器", "child": "子进程"}

active = {}
first_sig = SIGKILL_NUM if FORCE_ONLY else signal.SIGTERM
for pid in ordered_pids:
    entry = plan[pid]
    res, st_char = send_signal_verified(pid, entry["starttime"], first_sig)
    if res == "exited":
        summary["already_exited"] += 1
        details.append(f"{pid} ({entry['comm']}, {role_zh[entry['role']]}): 已退出")
    elif res == "changed":
        summary["skipped_changed"] += 1
        details.append(f"{pid} ({entry['comm']}, {role_zh[entry['role']]}): 身份已变化，跳过")
    elif res.startswith("error:"):
        summary["errors"] += 1
        details.append(f"{pid} ({entry['comm']}, {role_zh[entry['role']]}): {res[6:]}")
    else:
        active[pid] = {"entry": entry, "stage": "sigkill" if FORCE_ONLY else "sigterm"}


def poll_until_dead(pending_map, wait_seconds):
    deadline = time.monotonic() + max(0.0, wait_seconds)
    while pending_map:
        for pid in list(pending_map):
            st = read_stat(pid)
            expected = pending_map[pid]["entry"]["starttime"]
            if st is None or st["starttime"] != expected or st["state"] == "Z":
                done_item = pending_map.pop(pid)
                entry = done_item["entry"]
                if done_item["stage"] == "sigkill":
                    summary["exited_sigkill"] += 1
                    details.append(f"{pid} ({entry['comm']}, {role_zh[entry['role']]}): 自动 SIGKILL 后已退出")
                else:
                    summary["exited_sigterm"] += 1
                    details.append(f"{pid} ({entry['comm']}, {role_zh[entry['role']]}): SIGTERM 后已退出")
        if not pending_map or time.monotonic() >= deadline:
            break
        time.sleep(min(0.2, max(0.01, deadline - time.monotonic())))


if active and GRACE_SECONDS > 0:
    poll_until_dead(active, 2.0 if FORCE_ONLY else GRACE_SECONDS)

# Phase 2: Automatic SIGKILL escalation for any survivors after grace window.
if active and not FORCE_ONLY and AUTO_ESCALATE:
    survivors = sorted(active.keys(), key=lambda p: (plan[p]["depth"], p))
    for pid in survivors:
        entry = active[pid]["entry"]
        res, _st = send_signal_verified(pid, entry["starttime"], SIGKILL_NUM)
        if res == "exited":
            active.pop(pid, None)
            summary["exited_sigterm"] += 1
            details.append(f"{pid} ({entry['comm']}, {role_zh[entry['role']]}): SIGTERM 后已退出")
        elif res == "changed":
            active.pop(pid, None)
            summary["skipped_changed"] += 1
            details.append(f"{pid} ({entry['comm']}, {role_zh[entry['role']]}): 身份已变化，跳过")
        elif res.startswith("error:"):
            active.pop(pid, None)
            summary["errors"] += 1
            details.append(f"{pid} ({entry['comm']}, {role_zh[entry['role']]}): 强杀失败 {res[6:]}")
        else:
            active[pid]["stage"] = "sigkill"
    if active:
        poll_until_dead(active, 2.0)

# Report any remaining processes (typically kernel D-state hangs).
for pid, item in active.items():
    entry = item["entry"]
    st = read_stat(pid)
    if st is not None and st["starttime"] == entry["starttime"] and st["state"] == "D":
        summary["d_state"] += 1
        d_state_pids.append(pid)
        details.append(f"{pid} ({entry['comm']}, {role_zh[entry['role']]}): 处于内核 D 状态，任何信号均无法终止")
    else:
        summary["still_alive"] += 1
        details.append(f"{pid} ({entry['comm']}, {role_zh[entry['role']]}): 信号已发送，暂未退出")

print(json.dumps({
    "ok": summary["errors"] == 0 and summary["d_state"] == 0 and summary["still_alive"] == 0,
    "summary": summary,
    "d_state_pids": d_state_pids,
    "details": details,
}, ensure_ascii=False))
""".replace("TARGETS", repr(targets)) \
        .replace("FORCE_FLAG", repr(bool(force))) \
        .replace("ESCALATE_FLAG", repr(bool(escalate))) \
        .replace("GRACE_VAL", repr(float(grace_seconds))) \
        .replace("SKIPPED_VAL", repr(int(skipped_invalid)))
    return "python3 -c " + shlex.quote(script)


def format_kill_result(raw_output):
    text = (raw_output or "").strip()
    if not text:
        return "命令已执行（未返回进程明细）", []
    try:
        data = json.loads(text)
    except ValueError:
        return text, []
    if not isinstance(data, dict) or "summary" not in data:
        return text, []
    s = data["summary"]
    total_stopped = s.get("exited_sigterm", 0) + s.get("exited_sigkill", 0)
    parts = []
    if total_stopped:
        detail_bits = []
        if s.get("exited_sigterm"):
            detail_bits.append(f"SIGTERM 退出 {s['exited_sigterm']}")
        if s.get("exited_sigkill"):
            detail_bits.append(f"自动强杀 {s['exited_sigkill']}")
        scope = f"{s.get('npu_count', 0)} 个占卡进程"
        if s.get("extra_count"):
            scope += f" + {s['extra_count']} 个关联启动/子进程"
        parts.append(f"已彻底停止 {total_stopped} 个进程（含 {scope}；{'，'.join(detail_bits)}）")
    elif s.get("already_exited"):
        parts.append(f"{s['already_exited']} 个目标进程已提前退出")
    else:
        parts.append("未停止任何新进程")
    if s.get("d_state"):
        pids_str = ", ".join(str(p) for p in data.get("d_state_pids", ()))
        parts.append(f"⚠ {s['d_state']} 个进程处于内核 D 状态无法终止（PID {pids_str}），需排查驱动或重启节点")
    if s.get("still_alive"):
        parts.append(f"⚠ 仍有 {s['still_alive']} 个进程暂未退出，请刷新查看")
    if s.get("skipped_changed"):
        parts.append(f"跳过 {s['skipped_changed']} 个身份变化/受保护进程")
    if s.get("skipped_invalid"):
        parts.append(f"忽略 {s['skipped_invalid']} 条已失效记录")
    if s.get("errors"):
        parts.append(f"{s['errors']} 条发信号失败")
    return "；".join(parts), list(data.get("details") or [])


def run(row, remote_command, kind=None, on_output=None, transport=None):
    label = {"cache": "host 页缓存清理", "wall": "wall 通知", "kill": "结束进程"}.get(kind, "远程命令")
    timeout = 180 if kind == "cache" else 45
    if ssh_transport.is_transport_usable(transport):
        try:
            return npu.execute(transport, remote_command, timeout=timeout,
                               label=label, on_output=on_output, elevation=row)
        except Exception as exc:
            if not ssh_transport.is_dead_transport_error(exc, transport):
                raise
    sock, fresh_transport = ssh_transport.open_transport(row, prefer_row_key=True)
    try:
        return npu.execute(fresh_transport, remote_command, timeout=timeout,
                           label=label, on_output=on_output, elevation=row)
    finally:
        ssh_transport.close_session_pair(sock, fresh_transport)
