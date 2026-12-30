import base64
import json
import codecs
import re
import shlex
import socket
import threading
import time
import uuid
import paramiko

MTU_SAFE_CMD_LIMIT = 850
MTU_SAFE_STDIN_LIMIT = 700
MTU_CHUNK_SIZE = 600


class SudoError(RuntimeError):
    pass


class CommandError(RuntimeError):
    def __init__(self, detail, stdout, stderr, code):
        super().__init__(detail)
        self.stdout, self.stderr, self.code = stdout, stderr, code


def _redact(text, secrets_list):
    for item in secrets_list:
        if item:
            text = text.replace(item, "[已隐藏]")
    return text


def _build_chunked_bootstrap(ack_token, elevate):
    boot_py = (
        "import base64,subprocess,sys\n"
        "def rd():\n"
        " b=[]\n"
        " for l in sys.stdin:\n"
        "  s=l.strip()\n"
        "  if s=='.':break\n"
        f"  b.append(s);sys.stderr.write('{ack_token}\\n');sys.stderr.flush()\n"
        " return base64.b64decode(''.join(b))\n"
        "c=rd().decode();d=rd()\n"
        "p=subprocess.Popen(['/bin/sh','-c',c],stdin=subprocess.PIPE)\n"
        "p.communicate(d)\n"
        "sys.exit(p.returncode)\n"
    )
    prefix = "sudo -n -- /bin/sh -c " if elevate else "/bin/sh -c "
    return prefix + shlex.quote("python3 -c " + shlex.quote(boot_py))


def execute(transport, command, timeout=15, label="远程命令", on_output=None, elevation=None,
            stdin_secret=None, stdin_payload=None, redact_secrets=()):
    settings = elevation or {}
    target = settings.get("target")
    elevate = bool(target and target[2] != "root")
    secret = stdin_secret or settings.get("password", "")
    secrets_to_redact = [item for item in (secret, stdin_secret, *redact_secrets) if isinstance(item, str) and item]
    sensitive_stream = (stdin_secret is not None) or bool(redact_secrets)
    marker = "__MONITOR_" + uuid.uuid4().hex
    script = (
        'export PATH=/usr/local/Ascend/driver/tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n'
        + ('test "$(id -u)" = 0 || exit 1\n' if elevate else "")
        + f"printf '%s\\n' '{marker}_READY' >&2\n"
        + f"printf '%s\\n' '{marker}_START' >&2\n"
        + "(\n" + command + "\n)\n"
        + "rc=$?\n"
        + f"printf '{marker}_END:%s\\n' \"$rc\" >&2\n"
        + 'exit "$rc"'
    )
    direct_command = ("sudo -n -- /bin/sh -c " if elevate else "/bin/sh -c ") + shlex.quote(script)
    stdin_bytes = b""
    if stdin_payload is not None:
        stdin_bytes = (json.dumps(stdin_payload, ensure_ascii=False) + '\n').encode('utf-8')
    elif stdin_secret is not None:
        stdin_bytes = (json.dumps(stdin_secret) + '\n').encode('utf-8')

    use_chunked = (
        len(direct_command.encode("utf-8")) > MTU_SAFE_CMD_LIMIT
        or len(stdin_bytes) > MTU_SAFE_STDIN_LIMIT
    )
    ack_token = f"{marker}_ACK"
    wire_command = _build_chunked_bootstrap(ack_token, elevate) if use_chunked else direct_command

    if use_chunked:
        sock = getattr(transport, "sock", None)
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:
                pass

    with transport.open_session(timeout=5) as channel:
        channel.settimeout(timeout)
        exec_timed_out = threading.Event()

        def _abort_exec():
            exec_timed_out.set()
            try:
                channel.close()
            except Exception:
                pass

        exec_timer = threading.Timer(max(1.0, float(timeout)), _abort_exec)
        exec_timer.daemon = True
        exec_timer.start()
        try:
            channel.exec_command(wire_command)
        except Exception as exec_exc:
            if exec_timed_out.is_set():
                raise TimeoutError(
                    f"{label}等待超过 {timeout} 秒；SSH 命令启动阶段超时（远端未响应 exec 请求），远端完成状态未确认。"
                ) from exec_exc
            raise
        finally:
            exec_timer.cancel()
        if exec_timed_out.is_set():
            raise TimeoutError(
                f"{label}等待超过 {timeout} 秒；SSH 命令启动阶段超时（远端未响应 exec 请求），远端完成状态未确认。"
            )
        output, errors = bytearray(), bytearray()
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        deadline = time.monotonic() + timeout
        if use_chunked:
            ack_marker = (ack_token + "\n").encode("ascii")

            def send_chunked_stream(raw_bytes):
                if raw_bytes:
                    encoded = base64.b64encode(raw_bytes).decode("ascii")
                    for offset in range(0, len(encoded), MTU_CHUNK_SIZE):
                        piece = (encoded[offset:offset + MTU_CHUNK_SIZE] + "\n").encode("ascii")
                        channel.sendall(piece)
                        while True:
                            if channel.recv_stderr_ready():
                                errors.extend(channel.recv_stderr(65536))
                                if ack_marker in errors:
                                    idx = errors.find(ack_marker)
                                    del errors[idx:idx + len(ack_marker)]
                                    break
                            if channel.exit_status_ready() and not channel.recv_stderr_ready():
                                return False
                            if time.monotonic() > deadline:
                                raise TimeoutError(f"{label}等待超过 {timeout} 秒；命令分片投递阶段超时，远端完成状态未确认。")
                            time.sleep(0.005)
                channel.sendall(b".\n")
                return True

            if send_chunked_stream(script.encode("utf-8")):
                send_chunked_stream(stdin_bytes)
            channel.shutdown_write()
        else:
            if stdin_bytes:
                channel.sendall(stdin_bytes)
            channel.shutdown_write()
        while True:
            if channel.recv_ready():
                chunk = channel.recv(65536)
                output.extend(chunk)
                decoded = decoder.decode(chunk)
                if on_output and decoded and not sensitive_stream:
                    on_output(decoded)
            if channel.recv_stderr_ready():
                errors.extend(channel.recv_stderr(65536))
            if len(output) + len(errors) > 2_000_000:
                raise RuntimeError("远端输出过大")
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if time.monotonic() > deadline:
                out_text = _redact(output.decode("utf-8", errors="replace"), secrets_to_redact)
                err_text = _redact(errors.decode("utf-8", errors="replace"), secrets_to_redact)
                phase = "提权或命令启动阶段" if elevate else "命令启动阶段"
                if marker + "_READY" in err_text:
                    phase = "执行环境已就绪"
                if marker + "_START" in err_text:
                    phase = "命令执行阶段"
                if marker + "_END:" in err_text:
                    phase = "命令已结束，等待 SSH 通道退出"
                clean_err = "\n".join(
                    line for line in err_text.splitlines()
                    if not line.startswith(marker + "_")
                )
                detail = f"{label}等待超过 {timeout} 秒；{phase}，远端完成状态未确认。\nstdout：{out_text.strip()[-500:] or '无'}\nstderr：{clean_err.strip()[-500:] or '无'}"
                raise TimeoutError(detail)
            time.sleep(0.02)
        code = channel.recv_exit_status()
        stdout = output.decode("utf-8", errors="replace")
        stderr = errors.decode("utf-8", errors="replace")
        if sensitive_stream:
            stdout = _redact(stdout, secrets_to_redact)
            stderr = _redact(stderr, secrets_to_redact)
        if on_output and sensitive_stream and stdout:
            on_output(stdout)
        if code:
            clean_stderr = "\n".join(
                line for line in stderr.splitlines()
                if not line.startswith(marker + "_")
            ).strip()
            detail = clean_stderr or stdout.strip() or f"命令退出码 {code}"
            if secrets_to_redact:
                detail = _redact(detail, secrets_to_redact)
            if elevate:
                raise SudoError(f"sudo 或提权后命令失败：{detail}。需要服务器允许免交互执行 sudo /bin/sh；仅授权 sudo su 的环境需管理员核对授权。")
            raise CommandError(detail, stdout, clean_stderr, code)
        return stdout


def parse(raw):
    devices, processes = [], []
    process_section = False
    current = None
    for line in raw.splitlines():
        if "Process id" in line and "Process name" in line:
            process_section = True
            continue
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if process_section:
            if len(cells) < 4 or not cells[1].isdigit():
                continue
            ids = cells[0].split()
            if not ids or not all(value.isdigit() for value in ids):
                continue
            processes.append(dict(device="/".join(ids), pid=int(cells[1]), name=cells[2],
                                  memory=cells[3], cwd="待采集", executable="待采集"))
        elif len(cells) == 3 and re.fullmatch(r"\d+\s+\S*[A-Za-z]\S*", cells[0]):
            # 26.x: NPU and model share a cell; each NPU has multiple chips.
            number, name = cells[0].split(None, 1)
            metrics = cells[2].split()
            current = dict(id=number, npu_id=number, name=name, health=cells[1],
                           power=metrics[0] if metrics else "—",
                           temperature=metrics[1] if len(metrics) > 1 else "—",
                           utilization="—", memory="—")
            devices.append(current)
        elif current and len(cells) == 3 and re.fullmatch(r"\d+\s+\d+", cells[0]):
            chip, physical = cells[0].split()
            if "chip_id" in current:
                current = dict(current)
                devices.append(current)
            current.update(id=current["npu_id"] + "/" + chip,
                           chip_id=chip, physical_id=physical)
            values = cells[2].split()
            pairs = re.findall(r"(\d+)\s*/\s*(\d+)", cells[2])
            if values:
                current["utilization"] = values[0]
            if pairs:
                current["memory"] = " / ".join(pairs[-1])
        elif len(cells) >= 4 and cells[0].isdigit():
            metrics = cells[3].split()
            current = dict(id=cells[0], name=cells[1], health=cells[2],
                           power=metrics[0] if metrics else "—",
                           temperature=metrics[1] if len(metrics) > 1 else "—",
                           utilization="—", memory="—")
            devices.append(current)
        elif current and len(cells) >= 4 and not cells[0]:
            values = cells[3].split()
            pairs = re.findall(r"(\d+)\s*/\s*(\d+)", cells[3])
            if values:
                current["utilization"] = values[0]
            if pairs:
                current["memory"] = " / ".join(pairs[-1])
    if not devices:
        raise ValueError("未识别到 NPU 设备，可能是驱动输出格式不受支持")
    for device in devices:
        matching = [p for p in processes
                    if (p["device"] == device["id"] if "/" in p["device"] and "/" in device["id"]
                        else p["device"].split("/")[0] == device["id"].split("/")[0])]
        utilization = device["utilization"]
        device["occupation"] = "被占用" if matching else "未发现占用进程"
        if not matching and re.fullmatch(r"\d+(?:\.\d+)?", utilization) and float(utilization) > 0:
            device["occupation"] = "有负载，进程未报告"
    return dict(devices=devices, processes=processes, raw=raw, warning="")


def recover_process_paths(transport, details, password=None):
    if getattr(transport, '_monitor_proc_password_failed', False) is True:
        password = None
    # Only numeric proc paths and fixed read-only commands cross the sudo boundary.
    targets = [(int(pid), field, suffix)
               for pid, row in details.items() if str(pid).isdigit() and int(pid) > 0
               for field, suffix in [('cwd', 'cwd'), ('executable', 'exe')]
               if row.get(field) == '权限不足']
    if not targets:
        return []
    script = """
import json, subprocess, time, sys, os
os.environ['LC_ALL'] = 'C'
result = {}
errors = []
password = json.loads(sys.stdin.readline()) if HAS_PASSWORD else None
deadline = time.monotonic() + 5
for pid, field, suffix in TARGETS:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        errors.append('进程目录读取达到本轮时间上限')
        break
    try:
        value = subprocess.check_output(
            ['/usr/bin/sudo', '-n', '--', '/usr/bin/readlink', '--',
             '/proc/%d/%s' % (pid, suffix)],
            stdin=subprocess.DEVNULL, stderr=subprocess.PIPE,
            timeout=min(2, remaining))
        text = value.decode('utf-8', 'replace')
        result.setdefault(str(pid), {})[field] = text[:-1] if text.endswith('\\n') else text
    except subprocess.CalledProcessError as exc:
        error = (exc.stderr or b'').decode('utf-8', 'replace').strip()
        if password and 'a password is required' in error:
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    errors.append('进程目录读取达到本轮时间上限')
                    break
                value = subprocess.check_output(
                    ['/usr/bin/sudo', '-S', '-p', '', '--', '/usr/bin/readlink', '--',
                     '/proc/%d/%s' % (pid, suffix)],
                    input=(password + '\\n').encode('utf-8'), stderr=subprocess.PIPE,
                    timeout=min(2, remaining))
                text = value.decode('utf-8', 'replace')
                result.setdefault(str(pid), {})[field] = text[:-1] if text.endswith('\\n') else text
                continue
            except (OSError, subprocess.SubprocessError) as auth_exc:
                error = (getattr(auth_exc, 'stderr', None) or b'').decode('utf-8', 'replace').strip() or str(auth_exc)
                errors.append(error.replace(password, '[已隐藏]'))
                result['_auth_failed'] = True
                break  # Never retry a rejected password for every process.
        errors.append(error or 'readlink 未返回路径（进程可能已退出）')
        if 'sudo:' in error:
            break
        # A vanished process must not prevent reading the remaining processes.
    except (OSError, subprocess.SubprocessError) as exc:
        errors.append(str(exc))
        break
result['_errors'] = errors[:3]
print(json.dumps(result))
""".replace('TARGETS', repr(targets)).replace('HAS_PASSWORD', repr(bool(password)))
    kwargs = {'stdin_secret': password} if password else {}
    try:
        recovered = json.loads(execute(transport, 'python3 -c ' + shlex.quote(script),
                                       timeout=8, label='进程目录只读权限回退', **kwargs))
    except Exception:
        # An interrupted response cannot prove authentication was not attempted.
        if password and transport is not None:
            transport._monitor_proc_password_failed = True
        raise
    if recovered.get('_auth_failed') and transport is not None:
        transport._monitor_proc_password_failed = True
    for pid, field, _ in targets:
        value = recovered.get(str(pid), {}).get(field)
        if isinstance(value, str) and value.startswith('/'):
            details[str(pid)][field] = value
    return recovered.get('_errors', [])


def read_process_details(transport, script):
    # Retry only read-only queries on a still authenticated transport.
    # Never retry sudo authentication or deterministic command failures here.
    compact = "\n".join(
        line for line in script.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )
    cmd = "python3 -c " + shlex.quote(compact or script)
    for attempt in range(2):
        try:
            return execute(transport, cmd, timeout=20, label="进程目录采集")
        except (EOFError, OSError, paramiko.SSHException):
            if attempt or transport is None or not transport.is_active():
                raise


def build_process_details_script(pids):
    return r"""
import calendar, json, os, re, shutil, subprocess, time
try:
    import pwd
except ImportError:
    pwd = None

PIDS = PID_LIST
SAFE_ENV_KEYS = {
    "SSH_CLIENT", "SSH_CONNECTION", "VIRTUAL_ENV", "CONDA_PREFIX",
    "CONDA_DEFAULT_ENV", "PYTHONPATH", "MASTER_ADDR", "WORLD_SIZE",
    "RANK", "HOSTNAME",
}
SAFE_OWNER_ENV_KEYS = {
    "USER", "LOGNAME", "SUDO_USER", "USERNAME", "OWNER", "CREATOR",
    "JOB_USER", "MA_USER", "VC_USER", "SLURM_JOB_USER", "PBS_O_LOGNAME",
    "RAY_JOB_ID", "JOB_ID", "TASK_ID", "EXP_NAME", "EXPERIMENT_NAME",
    "RUN_NAME", "TASK_NAME", "JOB_NAME", "PROJECT_NAME",
    "WANDB_ENTITY", "WANDB_USERNAME", "WANDB_PROJECT", "WANDB_NAME", "WANDB_RUN_GROUP",
    "SWANLAB_PROJECT", "SWANLAB_WORKSPACE", "SWANLAB_EXP_NAME",
    "OUTPUT_DIR", "SAVE_DIR", "CHECKPOINT_DIR", "LOG_DIR", "WORK_DIR",
    "MODEL_PATH", "DATA_PATH",
    "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
}
SECRET_KEY_WORDS = ("token", "secret", "key", "pass", "pwd", "auth", "cred", "cookie", "cert", "sig")
NOISE_MOUNT_PREFIXES = (
    "/dev", "/proc", "/sys", "/etc", "/run", "/var/run", "/var/log/npu",
    "/var/log/ascend", "/usr/local/Ascend", "/usr/local/sbin", "/usr/local/lib",
    "/usr/local/lib64", "/usr/bin", "/usr/lib", "/usr/lib64", "/usr/share",
    "/lib", "/lib64", "/sbin", "/bin", "/var/lib/docker", "/var/lib/containerd",
)
PERSONAL_MOUNT_PREFIXES = (
    "/mnt/", "/home/", "/data/", "/workspace/", "/root/",
    "/cfs/", "/nas/", "/nfs/", "/storage/", "/work/", "/users/",
)
LABEL_KEEP_WORDS = (
    "user", "owner", "creator", "author", "job", "task", "exp", "project",
    "workspace", "working_dir", "team", "group", "account", "email", "uid",
)
LABEL_NOISE_PREFIXES = (
    "org.opencontainers.", "org.label-schema.", "maintainer", "desktop.docker.",
    "io.kubernetes.container.hash", "io.kubernetes.pod.uid", "build",
)
SECRET_ARG_RE = re.compile(
    r"(?i)((?:--?(?:api[-_]?key|token|secret|password|passwd|pwd|auth|hf[-_]?token|"
    r"wandb[-_]?api[-_]?key|swanlab[-_]?api[-_]?key)|"
    r"\b(?:API_KEY|TOKEN|SECRET|PASSWORD|PASSWD|HF_TOKEN|WANDB_API_KEY|SWANLAB_API_KEY))"
    r"\s*(?:=|\s+)\s*)(?:\"[^\"]*\"|'[^']*'|[^\s'\";]+)"
)
SECRET_FLAG_ONLY_RE = re.compile(
    r"(?i)^--?(?:api[-_]?key|token|secret|password|passwd|pwd|auth|hf[-_]?token|"
    r"wandb[-_]?api[-_]?key|swanlab[-_]?api[-_]?key)$"
)
SECRET_ASSIGN_RE = re.compile(
    r"(?i)^((?:--?(?:api[-_]?key|token|secret|password|passwd|pwd|auth|hf[-_]?token|"
    r"wandb[-_]?api[-_]?key|swanlab[-_]?api[-_]?key)|"
    r"(?:API_KEY|TOKEN|SECRET|PASSWORD|PASSWD|HF_TOKEN|WANDB_API_KEY|SWANLAB_API_KEY))=).*$"
)
DRIVER_NOISE_TOKENS = (
    "ray::", "raylet", "gcs_server", "ray/dashboard", "dashboard.py",
    "log_monitor.py", "runtime_env/agent", "plasma_store", "redis-server",
    "containerd-shim", "docker-init", "dumb-init", "supervisord", "npu-smi",
)

btime = None
try:
    with open("/proc/stat", "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("btime "):
                btime = int(line.split()[1])
                break
except Exception:
    pass
try:
    clk_tck = os.sysconf("SC_CLK_TCK")
except Exception:
    clk_tck = 100


def redact_cmd(text):
    if not text:
        return ""
    return SECRET_ARG_RE.sub(r"\1[已隐藏]", text)


def redact_argv(argv):
    out = []
    hide_next = False
    for part in argv:
        if hide_next:
            out.append("[已隐藏]")
            hide_next = False
            continue
        if SECRET_FLAG_ONLY_RE.match(part):
            out.append(part)
            hide_next = True
            continue
        m_assign = SECRET_ASSIGN_RE.match(part)
        if m_assign:
            out.append(m_assign.group(1) + "[已隐藏]")
            continue
        out.append(redact_cmd(part))
    return " ".join(out)


def is_secret_key(key):
    kl = str(key or "").lower()
    return any(w in kl for w in SECRET_KEY_WORDS)


def is_noise_mount(src, dst=""):
    if not src or not src.startswith("/") or src == "/":
        return True
    if any(src == p or src.startswith(p + "/") for p in NOISE_MOUNT_PREFIXES):
        return True
    if dst and dst.startswith(("/proc", "/sys", "/dev", "/etc", "/run")):
        return True
    base = os.path.basename(src)
    if base.endswith(".so") or ".so." in base:
        return True
    return False


def mount_sort_key(item):
    src, dst, rw = item
    personal = src.startswith(PERSONAL_MOUNT_PREFIXES)
    if personal and rw:
        rank = 0
    elif personal:
        rank = 1
    elif rw:
        rank = 2
    else:
        rank = 3
    return (rank, src, dst)


def format_mount_item(src, dst, rw):
    return f"{src} -> {dst}" if rw else f"{src} -> {dst} (只读)"


def parse_iso_ts(raw):
    if not raw:
        return None
    m = re.match(
        r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$",
        raw.strip(),
    )
    if not m:
        return None
    yr, mo, dy, hr, mi, sc, tz = m.groups()
    tm = (int(yr), int(mo), int(dy), int(hr), int(mi), int(sc), 0, 0, -1)
    if not tz:
        return time.mktime(tm)
    utc_ts = calendar.timegm(tm)
    if tz == "Z":
        return float(utc_ts)
    tz_clean = tz.replace(":", "")
    sign = 1 if tz_clean[0] == "+" else -1
    off_sec = (int(tz_clean[1:3]) * 3600 + int(tz_clean[3:5]) * 60) * sign
    return float(utc_ts - off_sec)


def read_stat_fields(pid):
    try:
        raw = open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace").read()
        rest = raw.rsplit(")", 1)[1].split()
        return int(rest[1]), rest[19]
    except Exception:
        return None, None


def read_cmdline(pid, limit=400):
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
        parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
        return redact_argv(parts).strip()[:limit]
    except Exception:
        return ""


def read_env_keys(pid, allowed_keys):
    out = {}
    try:
        raw = open(f"/proc/{pid}/environ", "rb").read()
        for entry in raw.split(b"\x00"):
            if b"=" not in entry:
                continue
            k, v = entry.split(b"=", 1)
            ks = k.decode("utf-8", errors="replace")
            if ks in allowed_keys and not is_secret_key(ks):
                vs = v.decode("utf-8", errors="replace").strip()[:300]
                if vs:
                    out[ks] = vs
    except Exception:
        pass
    return out


def read_safe_env(pid):
    return read_env_keys(pid, SAFE_ENV_KEYS)


def filter_owner_env_map(pairs):
    hints = {}
    ssh_ip = ""
    for ks, vs in pairs:
        ks = (ks or "").strip()
        vs = (vs or "").strip()[:180]
        if not ks or not vs or is_secret_key(ks):
            continue
        if ks in ("SSH_CLIENT", "SSH_CONNECTION"):
            if not ssh_ip:
                ssh_ip = vs.split()[0]
            continue
        if ks not in SAFE_OWNER_ENV_KEYS:
            continue
        if ks in ("USER", "LOGNAME", "USERNAME", "SUDO_USER") and vs.lower() in ("root", "0"):
            continue
        hints[ks] = vs
    return hints, ssh_ip


def read_stdout_log(pid):
    for fd in ("1", "2"):
        try:
            target = os.readlink(f"/proc/{pid}/fd/{fd}")
        except Exception:
            continue
        if target and target.startswith("/") and not target.startswith(("/dev/", "/proc/", "/sys/")):
            return target[:300]
    return ""


def read_write_paths(pid):
    paths = []
    seen = set()
    fd_dir = f"/proc/{pid}/fd"
    try:
        entries = sorted(os.listdir(fd_dir), key=lambda x: int(x) if x.isdigit() else 999999)[:40]
    except Exception:
        return paths
    for name in entries:
        try:
            target = os.readlink(os.path.join(fd_dir, name))
        except Exception:
            continue
        if not target.startswith(("/mnt/", "/data/", "/home/", "/workspace/", "/root/")):
            continue
        if target.endswith((".so", ".pyc", ".whl", ".bin", ".safetensors")):
            continue
        writable = False
        try:
            for line in open(f"/proc/{pid}/fdinfo/{name}", "r", encoding="utf-8", errors="replace"):
                if line.startswith("flags:"):
                    flags = int(line.split()[1], 8)
                    if (flags & 3) in (1, 2):
                        writable = True
                    break
        except Exception:
            pass
        if writable and target not in seen:
            seen.add(target)
            paths.append(target[:300])
            if len(paths) >= 2:
                break
    return paths


def read_container_marker(pid):
    cid = ""
    in_ns = False
    try:
        cg = open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="replace").read()
        m = re.search(r"(?:docker|containerd|cri-containerd|libpod|podman)[-/]([0-9a-f]{12,64})", cg)
        if not m:
            m = re.search(r"/([0-9a-f]{64})(?:\.scope)?\b", cg)
        if m:
            cid = m.group(1)
            in_ns = True
    except Exception:
        pass
    if not in_ns:
        try:
            for line in open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace"):
                if line.startswith("NSpid:"):
                    if len(line.split()) > 2:
                        in_ns = True
                    break
        except Exception:
            pass
    return cid, in_ns


def read_mountinfo_hints(pid):
    raw_mounts = []
    seen = set()
    try:
        for line in open(f"/proc/{pid}/mountinfo", "r", encoding="utf-8", errors="replace"):
            parts = line.split()
            if len(parts) < 6:
                continue
            src_root, dst, opts = parts[3], parts[4], parts[5]
            if is_noise_mount(src_root, dst):
                continue
            rw = "ro" not in opts.split(",")
            key = (src_root, dst)
            if key not in seen:
                seen.add(key)
                raw_mounts.append((src_root, dst, rw))
    except Exception:
        pass
    raw_mounts.sort(key=mount_sort_key)
    return [format_mount_item(*m) for m in raw_mounts[:8]]


def read_git_author(path):
    if not path or not path.startswith("/"):
        return ""
    cur = path.rstrip("/")
    stop_dirs = {"/", "/mnt", "/mnt/share", "/home", "/data", "/workspace", "/root", "/opt", "/tmp", "/var", "/var/tmp"}
    for _ in range(3):
        if not cur or cur in stop_dirs:
            break
        git_dir = f"{cur}/.git"
        try:
            if os.path.isdir(git_dir):
                log_path = f"{git_dir}/logs/HEAD"
                try:
                    with open(log_path, "rb") as fh:
                        fh.seek(0, os.SEEK_END)
                        size = fh.tell()
                        fh.seek(max(0, size - 2048))
                        tail = fh.read().decode("utf-8", errors="replace").splitlines()
                    for line in reversed(tail):
                        line = line.strip()
                        if not line:
                            continue
                        m = re.match(r"^[0-9a-f]{40}\s+[0-9a-f]{40}\s+(.+?)\s+<([^>\s]+)>\s+\d+", line)
                        if m:
                            name, email = m.group(1).strip()[:80], m.group(2).strip()[:100]
                            if name and email:
                                return f"{name} <{email}>"
                            if name or email:
                                return name or email
                        break
                except Exception:
                    pass
                cfg_path = f"{git_dir}/config"
                try:
                    with open(cfg_path, "r", encoding="utf-8", errors="replace") as fh:
                        cfg = fh.read(8192)
                    in_user = False
                    u_name = ""
                    u_email = ""
                    for line in cfg.splitlines():
                        s = line.strip()
                        if s.startswith("["):
                            in_user = s.lower() == "[user]"
                            continue
                        if not in_user or "=" not in s:
                            continue
                        k, v = [p.strip() for p in s.split("=", 1)]
                        if k.lower() == "name":
                            u_name = v.strip("\"'")[:80]
                        elif k.lower() == "email":
                            u_email = v.strip("\"'")[:100]
                    if u_name and u_email:
                        return f"{u_name} <{u_email}>"
                    if u_name or u_email:
                        return u_name or u_email
                except Exception:
                    pass
                break
        except Exception:
            break
        parent = cur.rsplit("/", 1)[0] if "/" in cur else ""
        if not parent or parent == cur:
            break
        cur = parent
    return ""


def read_uid_name(pid):
    try:
        for line in open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace"):
            if line.startswith("Uid:"):
                uid = int(line.split()[1])
                if uid == 0:
                    return ""
                if pwd is not None:
                    try:
                        return pwd.getpwuid(uid).pw_name
                    except Exception:
                        pass
                return f"uid:{uid}"
    except Exception:
        pass
    return ""


def trace_ssh_ancestors(pid, max_hops=6):
    cur = pid
    seen = set()
    for _ in range(max_hops):
        if not cur or cur <= 1 or cur in seen:
            break
        seen.add(cur)
        ev = read_env_keys(cur, {"SSH_CLIENT", "SSH_CONNECTION", "SUDO_USER", "USER"})
        ssh_raw = ev.get("SSH_CLIENT") or ev.get("SSH_CONNECTION") or ""
        if ssh_raw:
            ip = ssh_raw.split()[0]
            user = ev.get("SUDO_USER") or ev.get("USER") or ""
            return ip, user
        cur, _ = read_stat_fields(cur)
    return "", ""


def self_monitor_ssh_ip():
    raw = os.environ.get("SSH_CLIENT") or os.environ.get("SSH_CONNECTION") or ""
    if raw:
        return raw.split()[0]
    ip, _ = trace_ssh_ancestors(os.getpid(), max_hops=4)
    return ip


def parse_last_ssh_sessions():
    sessions = []
    last_bin = shutil.which("last")
    if not last_bin:
        return sessions
    try:
        env_c = dict(os.environ)
        env_c["LC_ALL"] = "C"
        proc = subprocess.run(
            [last_bin, "-n", "30", "-i", "-F"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=1.2,
            env=env_c,
        )
        if proc.returncode != 0:
            return sessions
        text = proc.stdout.decode("utf-8", errors="replace")
    except Exception:
        return sessions
    pat = re.compile(
        r"^(\S+)\s+(pts/\d+|tty\S*)\s+(\S+)\s+"
        r"([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+\s+\d{4})\s*(.*)$"
    )
    end_pat = re.compile(r"^-\s+([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+\s+\d{4})")
    for line in text.splitlines():
        m = pat.match(line.strip())
        if not m:
            continue
        user, _tty, ip, start_str, tail = m.groups()
        if user in ("reboot", "shutdown", "wtmp") or ip in ("0.0.0.0", "127.0.0.1", "::1", ":0", ""):
            continue
        try:
            start_ts = time.mktime(time.strptime(start_str, "%a %b %d %H:%M:%S %Y"))
        except Exception:
            continue
        still_in = "still logged in" in tail
        end_ts = None
        if not still_in:
            em = end_pat.match(tail.strip())
            if em:
                try:
                    end_ts = time.mktime(time.strptime(em.group(1), "%a %b %d %H:%M:%S %Y"))
                except Exception:
                    pass
        sessions.append({
            "user": user,
            "ip": ip,
            "start_ts": start_ts,
            "end_ts": end_ts,
            "still_in": still_in,
        })
    return sessions


def rank_driver_cmdline(cmd, worker_cmds):
    if not cmd or cmd in worker_cmds:
        return None
    low = cmd.lower()
    if any(tok in low for tok in DRIVER_NOISE_TOKENS):
        return None
    parts = cmd.split()
    if not parts:
        return None
    base = os.path.basename(parts[0]).lower()
    if base in ("sleep", "tail", "cat", "top", "htop", "sshd", "tini", "s6-svscan", "pause"):
        return None
    if base in ("bash", "sh", "zsh", "dash", "fish") and len(parts) <= 1:
        return None
    if base.startswith("python") and len(parts) <= 1:
        return None
    if base.startswith(("python", "torchrun", "deepspeed", "accelerate", "vllm", "sglang", "lmdeploy", "swift", "llamafactory", "ray")):
        return (0, -len(cmd))
    if base in ("bash", "sh", "zsh") and len(parts) > 1:
        return (1, -len(cmd))
    if len(parts) > 1:
        return (2, -len(cmd))
    return None


result = {}
container_ids = set()
pid_containers = {}
worker_cmds = set()

for pid in PIDS:
    row = {}
    ppid, starttime = read_stat_fields(pid)
    row["starttime"] = starttime
    if btime and starttime and starttime.isdigit() and clk_tck:
        try:
            ts = btime + int(starttime) / float(clk_tck)
            row["started_at"] = time.strftime("%m-%d %H:%M:%S", time.localtime(ts))
        except Exception:
            pass
    for field, suffix in [("cwd", "cwd"), ("executable", "exe")]:
        try:
            row[field] = os.readlink(f"/proc/{pid}/{suffix}")
        except PermissionError:
            row[field] = "权限不足"
        except FileNotFoundError:
            row[field] = "进程已退出或不在当前 PID 命名空间"
        except OSError as exc:
            row[field] = str(exc)
    cmdline = read_cmdline(pid)
    if cmdline:
        row["cmdline"] = cmdline
        worker_cmds.add(cmdline)
    env = read_safe_env(pid)
    owner_env, _ = filter_owner_env_map(read_env_keys(pid, SAFE_OWNER_ENV_KEYS).items())
    # Fill missing SSH_CLIENT / VIRTUAL_ENV / CONDA_PREFIX from up to 3 parent hops.
    cur = ppid
    seen_anc = {pid}
    for _ in range(3):
        if not cur or cur <= 1 or cur in seen_anc:
            break
        if ("SSH_CLIENT" in env or "SSH_CONNECTION" in env) and ("VIRTUAL_ENV" in env or "CONDA_PREFIX" in env):
            break
        seen_anc.add(cur)
        penv = read_safe_env(cur)
        for key in ("SSH_CLIENT", "SSH_CONNECTION", "VIRTUAL_ENV", "CONDA_PREFIX", "CONDA_DEFAULT_ENV", "PYTHONPATH"):
            if key not in env and key in penv:
                env[key] = penv[key]
        cur, _ = read_stat_fields(cur)
    if env:
        row["env"] = env
        ssh_raw = env.get("SSH_CLIENT") or env.get("SSH_CONNECTION") or ""
        if ssh_raw:
            row["ssh_client"] = ssh_raw.split()[0]
    if owner_env:
        row["owner_env"] = owner_env
    proc_user = read_uid_name(pid)
    if proc_user:
        row["proc_user"] = proc_user
    stdout_log = read_stdout_log(pid)
    if stdout_log:
        row["stdout_log"] = stdout_log
    write_paths = read_write_paths(pid)
    if write_paths:
        row["write_paths"] = write_paths
    cid, in_ns = read_container_marker(pid)
    if cid or in_ns:
        pid_containers[pid] = (cid, in_ns)
        if cid:
            container_ids.add(cid)
    else:
        g_author = read_git_author(row.get("cwd", ""))
        if g_author:
            row["git_authors"] = [g_author]
    result[str(pid)] = row

docker_meta = {}
docker_bin = shutil.which("docker")
if docker_bin and container_ids:
    try:
        proc = subprocess.run(
            [docker_bin, "inspect", *sorted(container_ids)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=2.5,
        )
        if proc.returncode == 0:
            raw_out = proc.stdout.decode("utf-8", errors="replace").strip()
            if raw_out.startswith("["):
                items = json.loads(raw_out)
                for obj in items:
                    if not isinstance(obj, dict):
                        continue
                    full_id = str(obj.get("Id") or "").strip()
                    cname = str(obj.get("Name") or "").strip().lstrip("/")
                    cfg = obj.get("Config") or {}
                    image = str(cfg.get("Image") or "").strip()
                    created_ts = parse_iso_ts(obj.get("Created") or "")
                    created_str = time.strftime("%m-%d %H:%M:%S", time.localtime(created_ts)) if created_ts else ""
                    raw_mounts = []
                    mount_sources = []
                    for mnt in obj.get("Mounts") or ():
                        if not isinstance(mnt, dict) or mnt.get("Type") != "bind":
                            continue
                        src = str(mnt.get("Source") or "").strip()
                        dst = str(mnt.get("Destination") or "").strip()
                        rw = bool(mnt.get("RW", True))
                        if is_noise_mount(src, dst):
                            continue
                        raw_mounts.append((src, dst, rw))
                    raw_mounts.sort(key=mount_sort_key)
                    mounts = [format_mount_item(*m) for m in raw_mounts[:8]]
                    mount_sources = [m[0] for m in raw_mounts[:4]]
                    # Filter high-signal non-secret labels
                    labels = {}
                    for lk, lv in (cfg.get("Labels") or {}).items():
                        lkl = str(lk or "").lower()
                        lvs = str(lv or "").strip()[:120]
                        if not lvs or is_secret_key(lkl):
                            continue
                        if any(lkl.startswith(pref) for pref in LABEL_NOISE_PREFIXES):
                            continue
                        if any(w in lkl for w in LABEL_KEEP_WORDS):
                            labels[str(lk)] = lvs
                            if len(labels) >= 6:
                                break
                    # Filter safe owner/experiment env vars
                    env_pairs = []
                    for entry in cfg.get("Env") or ():
                        if isinstance(entry, str) and "=" in entry:
                            k, v = entry.split("=", 1)
                            env_pairs.append((k, v))
                    env_hints, env_ssh = filter_owner_env_map(env_pairs)
                    # Entrypoint + Cmd
                    ep = cfg.get("Entrypoint") or []
                    cmd_list = cfg.get("Cmd") or []
                    if isinstance(ep, str):
                        ep = [ep]
                    if isinstance(cmd_list, str):
                        cmd_list = [cmd_list]
                    start_cmd = redact_cmd(" ".join(str(x) for x in [*ep, *cmd_list] if x).strip())[:240]
                    if start_cmd.lower() in ("/bin/bash", "bash", "/bin/sh", "sh", "sleep infinity", "sleep inf"):
                        start_cmd = ""
                    c_user = str(cfg.get("User") or "").strip()
                    if c_user.lower() in ("root", "0", "0:0"):
                        c_user = ""
                    meta = {
                        "id": full_id[:12],
                        "name": cname,
                        "image": image,
                        "mounts": mounts,
                        "created": created_str,
                        "_created_ts": created_ts,
                        "_mount_sources": mount_sources,
                    }
                    if labels:
                        meta["labels"] = labels
                    if env_hints:
                        meta["env_hints"] = env_hints
                    if env_ssh:
                        meta["ssh_hints"] = [{"ip": env_ssh, "via": "容器环境变量"}]
                    if start_cmd:
                        meta["start_cmd"] = start_cmd
                    if c_user:
                        meta["user"] = c_user
                    if full_id:
                        docker_meta[full_id] = meta
                        docker_meta[full_id[:12]] = meta
            else:
                # Legacy tab-delimited fallback
                for line in raw_out.splitlines():
                    parts = line.split("\t")
                    if len(parts) < 4:
                        continue
                    full_id, cname, image, raw_mounts_s = parts[0].strip(), parts[1].strip().lstrip("/"), parts[2].strip(), parts[3]
                    raw_mounts = []
                    for item in raw_mounts_s.split(";"):
                        item = item.strip()
                        if "->" not in item:
                            continue
                        src, dst = item.split("->", 1)
                        if is_noise_mount(src, dst):
                            continue
                        raw_mounts.append((src, dst, True))
                    raw_mounts.sort(key=mount_sort_key)
                    meta = {
                        "id": full_id[:12],
                        "name": cname,
                        "image": image,
                        "mounts": [format_mount_item(*m) for m in raw_mounts[:8]],
                    }
                    docker_meta[full_id] = meta
                    docker_meta[full_id[:12]] = meta
    except Exception:
        pass

# Single bounded host /proc pass when containers are present:
# 1) find real Ray/training driver commands & env hints inside the same container
# 2) find host docker run/exec/attach processes controlling the container -> exact SSH source IP
# 3) collect active interactive SSH sessions on the host
host_active_ssh = []
last_sessions = []
self_ip = self_monitor_ssh_ip() if pid_containers else ""
if pid_containers:
    cid_short_map = {}
    name_to_short = {}
    for _p, (cid, _in_ns) in pid_containers.items():
        if not cid:
            continue
        short = cid[:12]
        info = docker_meta.get(cid) or docker_meta.get(short)
        cid_short_map[short] = info
        if info and info.get("name"):
            name_to_short[info["name"]] = short

    driver_candidates = {s: [] for s in cid_short_map}
    attached_ssh = {s: [] for s in cid_short_map}
    driver_env_merged = {s: {} for s in cid_short_map}
    driver_ssh_found = {s: [] for s in cid_short_map}
    active_ssh_seen = set()

    scan_deadline = time.monotonic() + 1.5
    try:
        proc_entries = [e for e in os.listdir("/proc") if e.isdigit()]
    except Exception:
        proc_entries = []

    for entry in proc_entries:
        if time.monotonic() > scan_deadline:
            break
        hp = int(entry)
        if hp in (os.getpid(), os.getppid()):
            continue
        matched_short = ""
        try:
            cg = open(f"/proc/{hp}/cgroup", "r", encoding="utf-8", errors="replace").read()
            for short in cid_short_map:
                if short in cg:
                    matched_short = short
                    break
        except Exception:
            pass
        if matched_short:
            cmd = read_cmdline(hp, limit=300)
            score = rank_driver_cmdline(cmd, worker_cmds)
            if score is not None:
                driver_candidates[matched_short].append((score, cmd))
                ev_map, d_ssh = filter_owner_env_map(
                    read_env_keys(hp, SAFE_OWNER_ENV_KEYS | {"SSH_CLIENT", "SSH_CONNECTION"}).items()
                )
                if ev_map:
                    for k, v in ev_map.items():
                        driver_env_merged[matched_short].setdefault(k, v)
                if d_ssh and d_ssh not in driver_ssh_found[matched_short]:
                    driver_ssh_found[matched_short].append(d_ssh)
            continue

        # Host process: check if it is controlling one of our target containers or is an active PTY SSH session
        cmd = read_cmdline(hp, limit=260)
        if cmd:
            cmd_low = cmd.lower()
            if any(w in cmd_low for w in ("docker", "podman", "nerdctl", "kubectl", "bash", "sh", "python")):
                hit_short = ""
                for cname, short in name_to_short.items():
                    if cname and cname in cmd:
                        hit_short = short
                        break
                if not hit_short:
                    for short in cid_short_map:
                        if short in cmd:
                            hit_short = short
                            break
                if hit_short:
                    sip, suser = trace_ssh_ancestors(hp, max_hops=6)
                    if sip:
                        via = " ".join(cmd.split()[:2])
                        rec = {"ip": sip, "user": suser, "via": via, "self": sip == self_ip}
                        if not any(x["ip"] == sip and x["via"] == via for x in attached_ssh[hit_short]):
                            attached_ssh[hit_short].append(rec)
        # Interactive SSH login shell check (has /dev/pts/* on fd/0)
        try:
            fd0 = os.readlink(f"/proc/{hp}/fd/0")
        except Exception:
            fd0 = ""
        if fd0.startswith("/dev/pts/"):
            ev = read_env_keys(hp, {"SSH_CLIENT", "SSH_CONNECTION", "USER", "SUDO_USER"})
            ssh_raw = ev.get("SSH_CLIENT") or ev.get("SSH_CONNECTION") or ""
            if ssh_raw:
                sip = ssh_raw.split()[0]
                suser = ev.get("SUDO_USER") or ev.get("USER") or ""
                if sip and sip not in ("127.0.0.1", "::1") and (suser, sip) not in active_ssh_seen:
                    active_ssh_seen.add((suser, sip))
                    host_active_ssh.append({"ip": sip, "user": suser, "self": sip == self_ip})

    last_sessions = parse_last_ssh_sessions()
    for s in last_sessions:
        if s["still_in"] and (s["user"], s["ip"]) not in active_ssh_seen:
            active_ssh_seen.add((s["user"], s["ip"]))
            host_active_ssh.append({"ip": s["ip"], "user": s["user"], "self": s["ip"] == self_ip})

    for short, info in cid_short_map.items():
        if not info:
            continue
        cands = sorted(driver_candidates.get(short) or (), key=lambda x: x[0])
        uniq_cmds = []
        for _sc, c in cands:
            if c not in uniq_cmds:
                uniq_cmds.append(c)
                if len(uniq_cmds) >= 2:
                    break
        if uniq_cmds:
            info["driver_cmds"] = uniq_cmds
        if driver_env_merged.get(short):
            merged = dict(info.get("env_hints") or {})
            for k, v in driver_env_merged[short].items():
                merged.setdefault(k, v)
            info["env_hints"] = merged
        ssh_hints = list(info.get("ssh_hints") or ())
        for rec in attached_ssh.get(short) or ():
            if not any(x["ip"] == rec["ip"] for x in ssh_hints):
                ssh_hints.append(rec)
        for sip in driver_ssh_found.get(short) or ():
            if not any(x["ip"] == sip for x in ssh_hints):
                ssh_hints.append({"ip": sip, "via": "容器内会话", "self": sip == self_ip})
        if ssh_hints:
            info["ssh_hints"] = ssh_hints[:3]
        # Correlate container creation time with host `last` SSH logins
        created_ts = info.get("_created_ts")
        if created_ts and last_sessions:
            matched = []
            for s in last_sessions:
                if s["start_ts"] > created_ts + 120:
                    continue
                if s["end_ts"] is not None and s["end_ts"] < created_ts - 60:
                    continue
                age = created_ts - s["start_ts"]
                if age > 86400 * 7:
                    continue
                matched.append((abs(age), s))
            matched.sort(key=lambda x: x[0])
            created_ssh = []
            seen_cs = set()
            for _age, s in matched:
                key = (s["user"], s["ip"])
                if key in seen_cs:
                    continue
                seen_cs.add(key)
                created_ssh.append({
                    "ip": s["ip"],
                    "user": s["user"],
                    "login_at": time.strftime("%m-%d %H:%M", time.localtime(s["start_ts"])),
                    "self": s["ip"] == self_ip,
                })
                if len(created_ssh) >= 3:
                    break
            if created_ssh:
                info["created_ssh"] = created_ssh
        if host_active_ssh:
            info["host_active_ssh"] = host_active_ssh[:4]

for pid, (cid, _in_ns) in pid_containers.items():
    info = docker_meta.get(cid) or docker_meta.get(cid[:12])
    if info:
        cdict = {k: v for k, v in info.items() if not k.startswith("_")}
        if not cdict.get("mounts"):
            cdict["mounts"] = read_mountinfo_hints(pid)
        mount_sources = info.get("_mount_sources") or []
    else:
        cdict = {
            "id": cid[:12] if cid else "容器内",
            "name": "",
            "image": "",
            "mounts": read_mountinfo_hints(pid),
        }
        if host_active_ssh:
            cdict["host_active_ssh"] = host_active_ssh[:4]
        mount_sources = [m.split("->", 1)[0].strip() for m in cdict["mounts"][:4]]
    # Read-only git author check (container cwd + top host mount sources)
    git_authors = []
    cwd_val = result[str(pid)].get("cwd", "")
    cand_dirs = []
    if cwd_val and cwd_val.startswith("/") and cwd_val not in ("/", "/root", "/tmp"):
        cand_dirs.append(f"/proc/{pid}/root{cwd_val}")
    cand_dirs.extend(mount_sources[:3])
    for d in cand_dirs:
        ga = read_git_author(d)
        if ga and ga not in git_authors:
            git_authors.append(ga)
            if len(git_authors) >= 2:
                break
    if git_authors:
        cdict["git_authors"] = git_authors
    result[str(pid)]["container"] = cdict

print(json.dumps(result, ensure_ascii=False))
""".replace("PID_LIST", repr(pids))


def _is_temp_ray_path(path):
    return bool(path and path.startswith("/tmp/") and ("/session_" in path or "/_ray_pkg_" in path or "/ray/" in path))


def _is_system_code_path(path):
    if not path:
        return True
    system_prefixes = (
        "/usr/local/Ascend", "/usr/lib/", "/usr/lib64/", "/usr/local/lib/",
        "/usr/local/lib64/", "/lib/", "/lib64/", "/opt/conda/",
    )
    return any(path == p.rstrip("/") or path.startswith(p) for p in system_prefixes)


def extract_personal_path_hint(process):
    candidates = []
    ro_candidates = []
    container = process.get("container") or {}
    for m in container.get("mounts") or ():
        is_ro = "(只读)" in m
        src = m.split("->", 1)[0].strip()
        if src:
            (ro_candidates if is_ro else candidates).append(src)
    env = process.get("env") or {}
    for key in ("VIRTUAL_ENV", "CONDA_PREFIX"):
        if env.get(key):
            candidates.append(env[key])
    if env.get("PYTHONPATH"):
        for piece in env["PYTHONPATH"].split(":"):
            p = piece.strip()
            if p and not _is_system_code_path(p):
                candidates.append(p)
    for key in ("executable", "cwd", "stdout_log"):
        val = process.get(key)
        if isinstance(val, str) and val.startswith("/"):
            candidates.append(val)
    candidates.extend(ro_candidates)

    ignored = ("/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/etc/", "/dev/", "/proc/", "/sys/", "/opt/conda/")
    for path in candidates:
        if path in ("/", "/root", "/tmp") or any(path.startswith(pref) for pref in ignored) or _is_temp_ray_path(path):
            continue
        m = re.match(r"^(/mnt/[^/]+/[^/]+|/home/[^/]+|/data/[^/]+|/workspace/[^/]+|/root/[^/]+)", path)
        if m:
            return m.group(1)
    return ""


def format_process_source(process):
    container = process.get("container")
    if isinstance(container, dict):
        label = container.get("name") or container.get("id") or "容器内"
        return f"容器: {label}"
    ssh_ip = process.get("ssh_client")
    if ssh_ip:
        return ssh_ip
    env = process.get("env") or {}
    if env.get("MASTER_ADDR"):
        return f"主 {env['MASTER_ADDR']}"
    return "—"


def format_process_path_column(process):
    cwd = process.get("cwd") or "—"
    if cwd not in ("/", "/root", "/workspace", "—", "待采集"):
        return cwd
    hint = extract_personal_path_hint(process)
    if hint and hint != cwd:
        return hint
    return cwd


def format_owner_clue(process):
    parts = []
    src = format_process_source(process)
    if src != "—":
        parts.append(src)
    hint = extract_personal_path_hint(process)
    if hint:
        parts.append(hint)
    return " · ".join(parts) if parts else "—"


def format_process_detail_header(process):
    bits = [f"PID {process['pid']} · {process['name']}"]
    if process.get("started_at"):
        bits.append(f"启动于 {process['started_at']}")
    return "    ".join(bits)


def _format_ssh_tag(item):
    ip = item.get("ip", "")
    user = item.get("user") or ""
    tag = f"{user}@{ip}" if (user and user != "root") else ip
    if item.get("self"):
        tag += " [本机同源]"
    return tag


def format_process_detail_rows(process):
    """Return clean, strictly single-concept (label, value, emphasis) rows for the collapsible detail card."""
    env = process.get("env") or {}
    container = process.get("container") if isinstance(process.get("container"), dict) else None
    rows = []

    # 1. Login / SSH provenance (bare-metal direct SSH, or container live/creation-time/host SSH)
    if process.get("ssh_client"):
        rows.append(("登录来源", f"{process['ssh_client']}（发起会话的 SSH 源 IP）", "accent"))
    elif container:
        ssh_lines = []
        shown_ips = set()
        for item in container.get("ssh_hints") or ():
            ip = item.get("ip")
            if not ip or ip in shown_ips:
                continue
            shown_ips.add(ip)
            via = item.get("via") or "关联会话"
            ssh_lines.append(f"{_format_ssh_tag(item)}（控制该容器的 SSH 源 IP · {via}）")
        created_ssh = [x for x in (container.get("created_ssh") or ()) if x.get("ip") and x["ip"] not in shown_ips]
        if created_ssh:
            created_txt = container.get("created") or ""
            label_time = f"容器创建 {created_txt} 时段" if created_txt else "容器创建时段"
            items_txt = "、".join(
                f"{_format_ssh_tag(x)} ({x['login_at']} 登录)" if x.get("login_at") else _format_ssh_tag(x)
                for x in created_ssh[:3]
            )
            ssh_lines.append(f"{items_txt}（{label_time}在线/登录）")
            shown_ips.update(x["ip"] for x in created_ssh[:3])
        active_other = [x for x in (container.get("host_active_ssh") or ()) if x.get("ip") and x["ip"] not in shown_ips]
        if active_other:
            items_txt = "、".join(_format_ssh_tag(x) for x in active_other[:4])
            ssh_lines.append(f"宿主机当前其他在线 SSH：{items_txt}")
        if ssh_lines:
            rows.append(("登录来源", "\n".join(ssh_lines), "accent"))

    # 2. Container identity & creation time
    if container:
        c_title = container.get("name") or container.get("id") or "容器内进程"
        meta_bits = []
        if container.get("id") and container.get("name"):
            meta_bits.append(container["id"])
        if container.get("image"):
            meta_bits.append(container["image"])
        if container.get("created"):
            meta_bits.append(f"创建于 {container['created']}")
        val = f"{c_title}（{' · '.join(meta_bits)}）" if meta_bits else c_title
        rows.append(("所属容器", val, "accent"))

    # 3. High-signal owner clues (labels, safe env vars, git authors, non-root user)
    clue_lines = []
    if container and container.get("labels"):
        lbl_str = " · ".join(f"{k}={v}" for k, v in list(container["labels"].items())[:4])
        clue_lines.append(f"容器标签：{lbl_str}")
    merged_owner_env = {}
    if container and container.get("env_hints"):
        merged_owner_env.update(container["env_hints"])
    if process.get("owner_env"):
        for k, v in process["owner_env"].items():
            merged_owner_env.setdefault(k, v)
    if merged_owner_env:
        env_str = " · ".join(f"{k}={v}" for k, v in list(merged_owner_env.items())[:5])
        clue_lines.append(f"环境变量：{env_str}")
    git_authors = list((container or {}).get("git_authors") or ())
    for ga in process.get("git_authors") or ():
        if ga not in git_authors:
            git_authors.append(ga)
    if git_authors:
        clue_lines.append(f"代码作者：{' / '.join(git_authors[:2])}")
    run_user = (container or {}).get("user") or process.get("proc_user") or ""
    if run_user:
        clue_lines.append(f"运行账号：{run_user}")
    if clue_lines:
        rows.append(("归属线索", "\n".join(clue_lines), "accent"))

    # 4. Denoised host bind mounts (writable personal mounts first, no .so noise)
    if container and container.get("mounts"):
        rows.append(("宿主挂载", "\n".join(container["mounts"][:6]), "val"))

    # 5. Real driver / container entrypoint command (surfaces real train script hidden behind ray::WorkerDict)
    cmd = (process.get("cmdline") or "").strip()
    if container:
        driver_lines = []
        for dc in container.get("driver_cmds") or ():
            dc = dc.strip()
            if dc and dc != cmd and dc not in driver_lines:
                driver_lines.append(dc[:240] + ("..." if len(dc) > 240 else ""))
        start_cmd = (container.get("start_cmd") or "").strip()
        if start_cmd and start_cmd != cmd and start_cmd not in driver_lines and len(driver_lines) < 2:
            driver_lines.append(f"[容器启动] {start_cmd[:220]}")
        if driver_lines:
            rows.append(("容器主控", "\n".join(driver_lines[:2]), "val"))

    rows.append(("工作目录", process.get("cwd", "—"), "val"))

    write_outputs = []
    for p in process.get("write_paths") or ():
        if p and not _is_temp_ray_path(p) and p not in write_outputs:
            write_outputs.append(p)
    stdout_log = process.get("stdout_log") or ""
    if stdout_log and not _is_temp_ray_path(stdout_log) and stdout_log not in write_outputs:
        write_outputs.append(stdout_log)
    if write_outputs:
        rows.append(("写入输出", "\n".join(write_outputs[:2]), "val"))

    proj_paths = []
    if env.get("PYTHONPATH"):
        for piece in env["PYTHONPATH"].split(":"):
            p = piece.strip()
            if p and p.startswith("/") and not _is_temp_ray_path(p) and not _is_system_code_path(p) and p not in proj_paths:
                proj_paths.append(p)
    if proj_paths:
        shown = proj_paths[:3]
        if len(proj_paths) > 3:
            shown[-1] += f"（其余 {len(proj_paths) - 3} 个略）"
        rows.append(("项目代码", "\n".join(shown), "val"))

    exe = process.get("executable", "—")
    env_path = env.get("VIRTUAL_ENV") or env.get("CONDA_PREFIX") or ""
    if env_path and env_path not in exe:
        env_val = f"{exe}\n虚拟环境：{env_path}"
    else:
        env_val = exe
    rows.append(("运行环境", env_val, "val"))

    if cmd and cmd != process.get("name"):
        if len(cmd) > 180:
            cmd = cmd[:177] + "..."
        rows.append(("启动命令", cmd, "val"))

    if env.get("MASTER_ADDR") or env.get("WORLD_SIZE"):
        dist = []
        if env.get("WORLD_SIZE"):
            dist.append(f"{env['WORLD_SIZE']} 卡")
        if env.get("MASTER_ADDR"):
            dist.append(f"主节点 {env['MASTER_ADDR']}")
        if env.get("RANK"):
            dist.append(f"Rank {env['RANK']}")
        rows.append(("分布式", " · ".join(dist), "val"))

    return rows


def format_process_details(process):
    lines = [format_process_detail_header(process)]
    for label, value, _style in format_process_detail_rows(process):
        lines.append(f"{label}  {value}")
    return "\n".join(lines)


def collect(transport, elevation=None):
    # Query as the SSH user first. Permission to run npu-smi does not imply
    # permission to run an arbitrary root shell (or vice versa).
    resolve = 'export PATH=/usr/local/bin:/usr/local/sbin:$PATH; npu_bin=$(command -v npu-smi) || exit 127; '
    d_state_guard = (
        'stuck=$(ps -eo pid=,stat=,etimes=,comm= 2>/dev/null | '
        'awk \'$2 ~ /^D/ && $4 == "npu-smi" && ($3 + 0) >= 30 {c++; if (c <= 5) printf "%s(%ss) ", $1, $3} '
        'END {if (c > 5) printf "等共%d个", c}\'); '
        'if [ -n "$stuck" ]; then printf "__MONITOR_NPUSMI_D_STATE__:%s\\n" "$stuck"; exit 0; fi; '
    )
    command = (
        resolve
        + d_state_guard
        + 'if command -v timeout >/dev/null 2>&1; then LC_ALL=C timeout -k 2 28 "$npu_bin" info 2>&1; '
        + 'else LC_ALL=C "$npu_bin" info 2>&1; fi'
    )
    failure = None
    try:
        raw = execute(transport, command, timeout=30, label="NPU 信息采集")
    except CommandError as exc:
        if exc.code == 124:
            raise TimeoutError("NPU 信息采集等待超过 28 秒（远端 npu-smi 响应缓慢，已自动终止本次查询）") from exc
        failure = exc
        raw = exc.stdout + "\n" + exc.stderr
    if raw.startswith("__MONITOR_NPUSMI_D_STATE__:"):
        stuck = raw.split(":", 1)[1].strip()
        detail = f"远端 NPU/UB 驱动存在内核 D 状态（不可中断睡眠）卡死的 npu-smi 进程（{stuck}），已跳过本次采集以防继续堆积拖高负载，请排查驱动或重启节点"
        return dict(devices=[], processes=[], raw=detail, warning=detail, error_kind="driver_hang")
    access_error = re.search(r"dcmi module initialize failed|DrvMngGetConsoleLogLevel failed|permission denied", raw, re.I)
    target = (elevation or {}).get("target")
    if access_error and target and target[2] != "root":
        try:
            raw = execute(transport, resolve + 'LC_ALL=C sudo -n -- "$npu_bin" info 2>&1',
                          timeout=30, label="NPU 信息采集（sudo npu-smi）")
            failure = None
        except CommandError as exc:
            return dict(devices=[], processes=[], raw=raw + "\n" + exc.stdout + "\n" + exc.stderr,
                        warning="NPU 访问失败，sudo npu-smi 也未成功（SSH 已连接）：" + str(exc),
                        error_kind="npu_error")
    if failure or re.search(r"dcmi module initialize failed|DrvMngGetConsoleLogLevel failed", raw, re.I):
        return dict(devices=[], processes=[], raw=raw,
                    warning="NPU 命令失败（SSH 已连接），请检查设备权限或驱动：" + (str(failure) if failure else raw.strip()),
                    error_kind="npu_error")
    try:
        result = parse(raw)
    except ValueError as exc:
        return dict(devices=[], processes=[], raw=raw, warning=str(exc), error_kind="npu_error")
    pids = sorted({p["pid"] for p in result["processes"]})
    if not pids:
        return result
    script = build_process_details_script(pids)
    try:
        details = json.loads(read_process_details(transport, script))
        recovery_errors = []
        if target and target[2] != 'root':
            blocked = (elevation or {}).get('proc_password_blocked')
            password = (elevation or {}).get('password')
            if blocked is not None and blocked.is_set():
                password = None
            try:
                recovery_errors = recover_process_paths(transport, details, password)
            except Exception as exc:
                # A directory fallback must not discard already collected data.
                recovery_errors = [str(exc)]
            finally:
                if blocked is not None and getattr(transport, '_monitor_proc_password_failed', False) is True:
                    blocked.set()
            if blocked is not None and blocked.is_set():
                recovery_errors.append('密码提权失败或结果未确认，已停止自动密码尝试；请编辑连接并保存重连')
        for process in result["processes"]:
            process.update(details.get(str(process["pid"]), {}))
        denied = sum(any(p.get(field) == '权限不足' for field in ('cwd', 'executable'))
                     for p in result['processes'])
        if denied:
            result['warning'] = f'{denied} 条进程记录的目录或可执行文件权限不足（SSH 和 NPU 采集正常）。'
            if target and target[2] == 'root':
                result['warning'] += '请检查容器权限、/proc 挂载权限及 PID 命名空间。'
            else:
                result['warning'] += ('请使用有 /proc 读取权限的账号，或由管理员授权指定 /proc/PID/cwd、exe 的 '
                                      'sudo /usr/bin/readlink -- 查询；已尝试现有授权与可用的 SSH 登录密码。')
            if recovery_errors:
                diagnostic = '; '.join(recovery_errors)
                password = (elevation or {}).get('password')
                if password:
                    diagnostic = diagnostic.replace(password, '[已隐藏]')
                result['warning'] += ' 具体原因：' + diagnostic[:500]
                result['raw'] += '\n\n进程目录权限诊断：\n' + diagnostic[:2000]
    except SudoError:
        raise
    except Exception as exc:
        detail = str(exc)
        password = (elevation or {}).get("password")
        if password:
            detail = detail.replace(password, "[已隐藏]")
        result["warning"] = f"进程目录读取失败（NPU 数据已保留）：{detail}"
        result["raw"] += "\n\n进程目录采集诊断：\n" + detail[:2000]
        for process in result["processes"]:
            process["cwd"] = process["executable"] = "读取失败，见状态提示"
    return result
