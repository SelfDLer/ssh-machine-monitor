import base64
import json
import codecs
import re
import shlex
import socket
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
        channel.exec_command(wire_command)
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
    for attempt in range(2):
        try:
            return execute(transport, "python3 -c " + shlex.quote(script),
                           timeout=20, label="进程目录采集")
        except (EOFError, OSError, paramiko.SSHException):
            if attempt or transport is None or not transport.is_active():
                raise


def build_process_details_script(pids):
    return r"""
import json, os, re, shutil, subprocess, time

PIDS = PID_LIST
SAFE_ENV_KEYS = {
    "SSH_CLIENT", "SSH_CONNECTION", "VIRTUAL_ENV", "CONDA_PREFIX",
    "CONDA_DEFAULT_ENV", "PYTHONPATH", "MASTER_ADDR", "WORLD_SIZE",
    "RANK", "HOSTNAME",
}
NOISE_MOUNT_PREFIXES = (
    "/dev", "/proc", "/sys", "/etc", "/run", "/var/run", "/var/log/npu",
    "/var/log/ascend", "/usr/local/Ascend", "/usr/local/sbin", "/usr/bin",
    "/usr/lib", "/lib", "/sbin", "/bin",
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


def read_stat_fields(pid):
    try:
        raw = open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace").read()
        rest = raw.rsplit(")", 1)[1].split()
        return int(rest[1]), rest[19]
    except Exception:
        return None, None


def read_cmdline(pid):
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
        return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()[:400]
    except Exception:
        return ""


def read_safe_env(pid):
    out = {}
    try:
        raw = open(f"/proc/{pid}/environ", "rb").read()
        for entry in raw.split(b"\x00"):
            if b"=" not in entry:
                continue
            k, v = entry.split(b"=", 1)
            ks = k.decode("utf-8", errors="replace")
            if ks in SAFE_ENV_KEYS:
                out[ks] = v.decode("utf-8", errors="replace").strip()[:300]
    except Exception:
        pass
    return out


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
    mounts = []
    seen = set()
    try:
        for line in open(f"/proc/{pid}/mountinfo", "r", encoding="utf-8", errors="replace"):
            parts = line.split()
            if len(parts) < 5:
                continue
            src_root, dst = parts[3], parts[4]
            if not src_root.startswith("/") or src_root == "/":
                continue
            if any(src_root == p or src_root.startswith(p + "/") for p in NOISE_MOUNT_PREFIXES):
                continue
            if dst.startswith(("/proc", "/sys", "/dev", "/etc", "/run")):
                continue
            pair = f"{src_root} -> {dst}"
            if pair not in seen:
                seen.add(pair)
                mounts.append(pair)
                if len(mounts) >= 6:
                    break
    except Exception:
        pass
    return mounts


result = {}
container_ids = set()
pid_containers = {}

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
    env = read_safe_env(pid)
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
    result[str(pid)] = row

docker_meta = {}
docker_bin = shutil.which("docker")
if docker_bin and container_ids:
    try:
        fmt = "{{.Id}}\t{{.Name}}\t{{.Config.Image}}\t{{range .Mounts}}{{if eq .Type \"bind\"}}{{.Source}}->{{.Destination}};{{end}}{{end}}"
        proc = subprocess.run(
            [docker_bin, "inspect", "--format", fmt, *sorted(container_ids)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=2,
        )
        if proc.returncode == 0:
            for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
                parts = line.split("\t")
                if len(parts) < 4:
                    continue
                full_id, cname, image, raw_mounts = parts[0].strip(), parts[1].strip().lstrip("/"), parts[2].strip(), parts[3]
                mounts = []
                for item in raw_mounts.split(";"):
                    item = item.strip()
                    if "->" not in item:
                        continue
                    src, dst = item.split("->", 1)
                    if any(src == p or src.startswith(p + "/") for p in NOISE_MOUNT_PREFIXES):
                        continue
                    mounts.append(f"{src} -> {dst}")
                meta = {"id": full_id[:12], "name": cname, "image": image, "mounts": mounts[:6]}
                docker_meta[full_id] = meta
                docker_meta[full_id[:12]] = meta
    except Exception:
        pass

for pid, (cid, _in_ns) in pid_containers.items():
    info = docker_meta.get(cid) or docker_meta.get(cid[:12])
    if info:
        cdict = dict(info)
        if not cdict.get("mounts"):
            cdict["mounts"] = read_mountinfo_hints(pid)
    else:
        cdict = {
            "id": cid[:12] if cid else "容器内",
            "name": "",
            "image": "",
            "mounts": read_mountinfo_hints(pid),
        }
    result[str(pid)]["container"] = cdict

print(json.dumps(result, ensure_ascii=False))
""".replace("PID_LIST", repr(pids))


def _is_temp_ray_path(path):
    return bool(path and path.startswith("/tmp/") and ("/session_" in path or "/_ray_pkg_" in path or "/ray/" in path))


def extract_personal_path_hint(process):
    candidates = []
    container = process.get("container") or {}
    for m in container.get("mounts") or ():
        src = m.split("->", 1)[0].strip()
        if src:
            candidates.append(src)
    env = process.get("env") or {}
    for key in ("VIRTUAL_ENV", "CONDA_PREFIX"):
        if env.get(key):
            candidates.append(env[key])
    if env.get("PYTHONPATH"):
        for piece in env["PYTHONPATH"].split(":"):
            if piece.strip():
                candidates.append(piece.strip())
    for key in ("executable", "cwd", "stdout_log"):
        val = process.get(key)
        if isinstance(val, str) and val.startswith("/"):
            candidates.append(val)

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


def format_process_detail_rows(process):
    """Return clean, strictly single-concept (label, value, emphasis) rows for the collapsible detail card."""
    env = process.get("env") or {}
    rows = []

    if process.get("ssh_client"):
        rows.append(("登录来源", f"{process['ssh_client']}（发起会话的 SSH 源 IP）", "accent"))

    container = process.get("container")
    if isinstance(container, dict):
        c_title = container.get("name") or container.get("id") or "容器内进程"
        meta_bits = []
        if container.get("id") and container.get("name"):
            meta_bits.append(container["id"])
        if container.get("image"):
            meta_bits.append(container["image"])
        val = f"{c_title}（{' · '.join(meta_bits)}）" if meta_bits else c_title
        rows.append(("所属容器", val, "accent"))
        if container.get("mounts"):
            rows.append(("宿主挂载", "\n".join(container["mounts"][:4]), "val"))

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
            if p and p.startswith("/") and not _is_temp_ray_path(p) and p not in proj_paths:
                proj_paths.append(p)
    if proj_paths:
        proj_val = proj_paths[0]
        if len(proj_paths) > 1:
            proj_val += f"（共 {len(proj_paths)} 个代码路径）"
        rows.append(("项目代码", proj_val, "val"))

    exe = process.get("executable", "—")
    env_path = env.get("VIRTUAL_ENV") or env.get("CONDA_PREFIX") or ""
    if env_path and env_path not in exe:
        env_val = f"{exe}\n虚拟环境：{env_path}"
    else:
        env_val = exe
    rows.append(("运行环境", env_val, "val"))

    cmd = (process.get("cmdline") or "").strip()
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
