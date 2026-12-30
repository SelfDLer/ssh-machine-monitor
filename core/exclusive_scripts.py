import shlex


def build_preflight_check_command(target_user, backup_dir, kick_others=True, keep_same_ip=False):
    script = r"""
import json, os, pwd, re, shutil, stat, subprocess, sys

target_user = TARGET_USER
backup_root = BACKUP_DIR
kick_others = KICK_OTHERS
keep_same_ip = KEEP_SAME_IP

errors = []
warnings = []
info = {}

if os.geteuid() != 0:
    errors.append("当前会话非 root 权限（euid != 0），无法安全修改并还原密码与密钥")
    print(json.dumps({"ok": False, "errors": errors, "warnings": warnings, "info": info}, ensure_ascii=False))
    sys.exit(0)

try:
    pw = pwd.getpwnam(target_user)
except KeyError:
    errors.append(f"目标用户不存在：{target_user}")
    print(json.dumps({"ok": False, "errors": errors, "warnings": warnings, "info": info}, ensure_ascii=False))
    sys.exit(0)

info["target_user"] = target_user
info["home_dir"] = pw.pw_dir

if not os.path.isdir(pw.pw_dir):
    errors.append(f"目标用户主目录不存在：{pw.pw_dir}")


def check_fs_writable_and_space(path, label, min_mb=10):
    cur = path
    while cur and not os.path.exists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    if not cur or not os.path.exists(cur):
        errors.append(f"{label} 所在路径不可访问：{path}")
        return None
    try:
        stv = os.statvfs(cur)
        if hasattr(os, "ST_RDONLY") and (stv.f_flag & os.ST_RDONLY):
            errors.append(f"{label} 所在文件系统为只读挂载（{cur}）")
        free_mb = (stv.f_bavail * stv.f_frsize) / (1024 * 1024)
        if free_mb < min_mb:
            errors.append(f"{label} 所在分区剩余空间不足（仅剩 {free_mb:.1f} MB，至少需要 {min_mb} MB）")
        return round(free_mb, 1)
    except OSError as exc:
        errors.append(f"无法检测 {label} 分区状态：{exc}")
        return None


def check_immutable(path, label):
    lsattr_bin = shutil.which("lsattr")
    if not lsattr_bin or not os.path.exists(path):
        return
    try:
        proc = subprocess.run(
            [lsattr_bin, "-d", path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=3,
        )
        if proc.returncode == 0:
            line = proc.stdout.decode("utf-8", errors="replace").strip()
            flags = line.split()[0] if line.split() else ""
            if "i" in flags or "a" in flags:
                errors.append(f"{label}（{path}）设置了不可变/仅追加属性（lsattr: {flags}），无法安全替换或还原")
    except Exception:
        pass


# 1. Backup directory collision & partition checks
user_backup_dir = os.path.join(backup_root, target_user)
meta_path = os.path.join(user_backup_dir, "backup_meta.json")
if os.path.exists(meta_path):
    errors.append(f"远端已存在独占备份（{user_backup_dir}），请先恢复解锁，禁止重复锁定覆盖原始凭据")
info["backup_free_mb"] = check_fs_writable_and_space(backup_root, "远端备份目录")

# 2. Password backup & restore readiness checks
info["etc_free_mb"] = check_fs_writable_and_space("/etc", "/etc 目录")
check_immutable("/etc/shadow", "/etc/shadow")
shadow_found = False
shadow_hash = ""
try:
    with open("/etc/shadow", "r", encoding="utf-8", errors="surrogateescape") as fh:
        for line in fh:
            parts = line.rstrip("\n").split(":")
            if parts and parts[0] == target_user:
                shadow_found = True
                shadow_hash = parts[1] if len(parts) > 1 else ""
                break
except OSError as exc:
    errors.append(f"无法读取 /etc/shadow：{exc}")

if not shadow_found:
    errors.append(f"/etc/shadow 中未找到用户 {target_user}，无法备份原密码哈希")
elif not shadow_hash:
    warnings.append(f"/etc/shadow 中 {target_user} 原密码字段为空，恢复时将按原空密码或本地备份处理")
elif shadow_hash in ("!", "*", "!!", "!*"):
    warnings.append(f"/etc/shadow 中 {target_user} 原密码状态为锁定（{shadow_hash}），锁定后请留意恢复验证")
info["shadow_ok"] = shadow_found

chpasswd_bin = shutil.which("chpasswd") or ("/usr/sbin/chpasswd" if os.path.exists("/usr/sbin/chpasswd") else None)
usermod_bin = shutil.which("usermod") or ("/usr/sbin/usermod" if os.path.exists("/usr/sbin/usermod") else None)
if not chpasswd_bin or not os.access(chpasswd_bin, os.X_OK):
    errors.append("缺少可执行的 chpasswd 命令，无法安全修改与恢复密码")
else:
    info["chpasswd_bin"] = chpasswd_bin
    try:
        help_proc = subprocess.run([chpasswd_bin, "--help"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3)
        help_text = (help_proc.stdout + help_proc.stderr).decode("utf-8", errors="replace")
        supports_e = ("-e" in help_text) or ("--encrypted" in help_text)
        info["chpasswd_encrypted_flag"] = supports_e
        if not supports_e and (not usermod_bin or not os.access(usermod_bin, os.X_OK)):
            errors.append("chpasswd 不支持 -e 且未找到 usermod，无法精确还原 /etc/shadow 原密码哈希")
    except Exception:
        pass
if usermod_bin and os.access(usermod_bin, os.X_OK):
    info["usermod_bin"] = usermod_bin

# 3. SSH authorized_keys & .ssh directory checks
ssh_dir = os.path.join(pw.pw_dir, ".ssh")
info["home_free_mb"] = check_fs_writable_and_space(pw.pw_dir, "用户主目录")
if os.path.exists(ssh_dir):
    if not os.path.isdir(ssh_dir) or os.path.islink(ssh_dir):
        errors.append(f"{ssh_dir} 不是常规目录，已中止以防误操作符号链接")
    else:
        check_immutable(ssh_dir, ".ssh 目录")

for fname, info_key in (("authorized_keys", "auth_keys"), ("authorized_keys2", "auth_keys2")):
    fpath = os.path.join(ssh_dir, fname)
    if os.path.lexists(fpath):
        if os.path.islink(fpath):
            errors.append(f"{fpath} 是符号链接，为防止破坏外部挂载密钥文件已中止")
        elif not os.path.isfile(fpath):
            errors.append(f"{fpath} 不是普通文件，无法安全备份与还原")
        else:
            check_immutable(fpath, fname)
            try:
                raw = open(fpath, "rb").read()
                lines = [ln.strip() for ln in raw.decode("utf-8", errors="replace").splitlines()
                         if ln.strip() and not ln.strip().startswith("#")]
                info[f"{info_key}_exists"] = True
                info[f"{info_key}_bytes"] = len(raw)
                info[f"{info_key}_count"] = len(lines)
            except OSError as exc:
                errors.append(f"无法读取 {fpath}：{exc}")
    else:
        info[f"{info_key}_exists"] = False
        info[f"{info_key}_count"] = 0

# 4. sshd configuration inspection (read-only)
sshd_bin = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
sshd_cfg = {}
if sshd_bin and os.access(sshd_bin, os.X_OK):
    try:
        proc = subprocess.run([sshd_bin, "-T"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=4)
        if proc.returncode == 0:
            for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2:
                    sshd_cfg[parts[0].lower()] = parts[1].strip()
    except Exception:
        pass

if sshd_cfg:
    ak_files = sshd_cfg.get("authorizedkeysfile", "")
    if ak_files:
        tokens = ak_files.split()
        standard = {".ssh/authorized_keys", ".ssh/authorized_keys2", "%h/.ssh/authorized_keys", "%h/.ssh/authorized_keys2"}
        non_std = [t for t in tokens if t not in standard]
        if non_std:
            errors.append(f"sshd 配置了非标准 AuthorizedKeysFile（{ak_files}），当前工具仅备份/还原 ~/.ssh/authorized_keys(2)")
        info["authorized_keys_file"] = ak_files
    if sshd_cfg.get("pubkeyauthentication", "yes").lower() == "no":
        warnings.append("sshd 当前关闭了 PubkeyAuthentication（公钥登录不可用，锁定后只能用临时密码登录）")
    if sshd_cfg.get("passwordauthentication", "yes").lower() == "no":
        warnings.append("sshd 配置显示 PasswordAuthentication=no（请确认当前密码登录方式未被 PAM/Match 限制）")
    if sshd_cfg.get("permitrootlogin"):
        info["permit_root_login"] = sshd_cfg["permitrootlogin"]

# 5. Inspect other active SSH sessions (read-only preview) & fail2ban check
def read_stat(pid):
    try:
        raw = open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace").read()
        rest = raw.rsplit(")", 1)[1].split()
        return int(rest[1]), rest[19]
    except Exception:
        return None, None

def read_comm(pid):
    try:
        return open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace").read().strip()
    except Exception:
        return ""

def read_cmdline(pid):
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
        return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except Exception:
        return ""

def read_ssh_ip(pid):
    try:
        raw = open(f"/proc/{pid}/environ", "rb").read()
        for entry in raw.split(b"\x00"):
            if entry.startswith((b"SSH_CONNECTION=", b"SSH_CLIENT=")):
                value = entry.split(b"=", 1)[1].decode("utf-8", errors="replace").strip()
                if value:
                    return value.split()[0]
    except Exception:
        return None
    return None

ancestors = set()
cur = os.getpid()
while cur and cur > 1 and cur not in ancestors:
    ancestors.add(cur)
    ppid, _ = read_stat(cur)
    if not ppid or ppid == cur:
        break
    cur = ppid
ancestors.add(1)

master_pids = set()
for pidfile in ("/run/sshd.pid", "/var/run/sshd.pid"):
    try:
        text = open(pidfile, "r", encoding="utf-8").read().strip()
        if text.isdigit():
            master_pids.add(int(text))
    except OSError:
        pass

ppid_map = {}
children_map = {}
all_pids = []
fail2ban_running = False
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    pid = int(entry)
    ppid, _ = read_stat(pid)
    if ppid is None:
        continue
    all_pids.append(pid)
    ppid_map[pid] = ppid
    children_map.setdefault(ppid, []).append(pid)
    comm = read_comm(pid)
    if "fail2ban" in comm:
        fail2ban_running = True

if fail2ban_running:
    warnings.append("检测到服务器正在运行 fail2ban：若共用同一跳板机 IP，队友频繁用旧密码重连可能触发临时封 IP")

my_ip = None
for env_key in ("SSH_CONNECTION", "SSH_CLIENT"):
    val = os.environ.get(env_key, "").strip()
    if val:
        my_ip = val.split()[0]
        break
if not my_ip:
    for anc in ancestors:
        my_ip = read_ssh_ip(anc)
        if my_ip:
            break

session_re = re.compile(
    r"^(?:sshd|sshd-session):\s+(?:\[(?:accepted|net|rexec)\]|(\S+)(?:@(\S+)|\s+\[(?:priv|net|accepted)\]))"
)
other_sessions = []
kept_same_ip_count = 0
candidates = {}
for pid in all_pids:
    if pid <= 1 or pid in ancestors or pid in master_pids:
        continue
    comm = read_comm(pid)
    cmdline = read_cmdline(pid)
    if comm not in ("sshd", "sshd-session") and not cmdline.startswith(("sshd:", "sshd-session:")):
        continue
    if "[listener]" in cmdline or "/sshd" in cmdline or "sshd -D" in cmdline:
        continue
    if session_re.match(cmdline):
        candidates[pid] = cmdline

def session_ip(pid):
    queue = [pid]
    seen = set()
    while queue:
        node = queue.pop(0)
        if node in seen:
            continue
        seen.add(node)
        ip = read_ssh_ip(node)
        if ip:
            return ip
        queue.extend(children_map.get(node, ()))
    return None

protected_sessions = set()
if keep_same_ip and my_ip:
    for pid in candidates:
        if session_ip(pid) == my_ip:
            protected_sessions.add(pid)
            parent = ppid_map.get(pid)
            if parent in candidates:
                protected_sessions.add(parent)
            for child in children_map.get(pid, ()):
                if child in candidates:
                    protected_sessions.add(child)

for pid, cmdline in candidates.items():
    if pid in protected_sessions:
        kept_same_ip_count += 1
    else:
        other_sessions.append({"pid": pid, "cmdline": cmdline})

info["other_ssh_count"] = len(other_sessions)
info["other_ssh_preview"] = [item["cmdline"] for item in other_sessions[:6]]
info["kept_same_ip_count"] = kept_same_ip_count

print(json.dumps({
    "ok": len(errors) == 0,
    "errors": errors,
    "warnings": warnings,
    "info": info,
}, ensure_ascii=False))
""".replace("TARGET_USER", repr(target_user)) \
        .replace("BACKUP_DIR", repr(backup_dir)) \
        .replace("KICK_OTHERS", repr(bool(kick_others))) \
        .replace("KEEP_SAME_IP", repr(bool(keep_same_ip)))
    return "python3 -c " + shlex.quote(script)


def build_stage_backup_command(target_user, backup_dir):
    script = r"""
import base64, hashlib, json, os, pwd, shlex, stat, sys
from datetime import datetime, timezone

target_user = TARGET_USER
backup_root = BACKUP_DIR

if os.geteuid() != 0:
    sys.stderr.write("需要 root 权限才能执行独占锁定\n")
    sys.exit(2)

try:
    pw = pwd.getpwnam(target_user)
except KeyError:
    sys.stderr.write(f"目标用户不存在: {target_user}\n")
    sys.exit(3)

user_backup_dir = os.path.join(backup_root, target_user)
meta_path = os.path.join(user_backup_dir, "backup_meta.json")
if os.path.exists(meta_path):
    try:
        existing = json.loads(open(meta_path, "r", encoding="utf-8").read())
    except Exception:
        existing = {}
    print(json.dumps({
        "already_locked": True,
        "remote_backup_dir": user_backup_dir,
        "locked_at": existing.get("locked_at", ""),
        "state": existing.get("state", "unknown"),
    }, ensure_ascii=False))
    sys.exit(0)

shadow_hash = None
try:
    with open("/etc/shadow", "r", encoding="utf-8", errors="surrogateescape") as fh:
        for line in fh:
            parts = line.rstrip("\n").split(":")
            if parts and parts[0] == target_user:
                shadow_hash = parts[1] if len(parts) > 1 else ""
                break
except OSError as exc:
    sys.stderr.write(f"无法读取 /etc/shadow: {exc}\n")
    sys.exit(4)

if shadow_hash is None:
    sys.stderr.write(f"/etc/shadow 中未找到用户: {target_user}\n")
    sys.exit(5)

ssh_dir = os.path.join(pw.pw_dir, ".ssh")

def read_key_file(path):
    if not os.path.exists(path):
        return False, 0o600, b"", ""
    st = os.stat(path)
    data = open(path, "rb").read()
    return True, stat.S_IMODE(st.st_mode), data, hashlib.sha256(data).hexdigest()

ak_path = os.path.join(ssh_dir, "authorized_keys")
ak2_path = os.path.join(ssh_dir, "authorized_keys2")
ak_existed, ak_mode, ak_data, ak_sha = read_key_file(ak_path)
ak2_existed, ak2_mode, ak2_data, ak2_sha = read_key_file(ak2_path)

backup_root_existed = os.path.exists(backup_root)
user_dir_existed = os.path.exists(user_backup_dir)
if user_dir_existed:
    if not os.path.isdir(user_backup_dir):
        sys.stderr.write(f"远端备份路径不是目录: {user_backup_dir}\n")
        sys.exit(8)
    if os.listdir(user_backup_dir):
        sys.stderr.write(
            f"远端备份子目录已存在且非空（{user_backup_dir}），为避免影响已有文件或权限，请更换专用备份目录\n"
        )
        sys.exit(8)
os.makedirs(backup_root, mode=0o700, exist_ok=True)
if not backup_root_existed:
    os.chmod(backup_root, 0o700)
os.makedirs(user_backup_dir, mode=0o700, exist_ok=True)
if not user_dir_existed:
    os.chmod(user_backup_dir, 0o700)

def write_atomic(path, raw_bytes, mode):
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw_bytes)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

if ak_existed:
    bak_ak = os.path.join(user_backup_dir, "authorized_keys.bak")
    write_atomic(bak_ak, ak_data, 0o600)
    if hashlib.sha256(open(bak_ak, "rb").read()).hexdigest() != ak_sha:
        sys.stderr.write("备份 authorized_keys 校验失败\n")
        sys.exit(6)

if ak2_existed:
    bak_ak2 = os.path.join(user_backup_dir, "authorized_keys2.bak")
    write_atomic(bak_ak2, ak2_data, 0o600)
    if hashlib.sha256(open(bak_ak2, "rb").read()).hexdigest() != ak2_sha:
        sys.stderr.write("备份 authorized_keys2 校验失败\n")
        sys.exit(7)

locked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
meta = {
    "version": 1,
    "state": "staged",
    "target_user": target_user,
    "home_dir": pw.pw_dir,
    "uid": pw.pw_uid,
    "gid": pw.pw_gid,
    "locked_at": locked_at,
    "remote_backup_dir": user_backup_dir,
    "shadow_hash": shadow_hash,
    "auth_keys_existed": ak_existed,
    "auth_keys_mode": ak_mode,
    "auth_keys_sha256": ak_sha,
    "auth_keys2_existed": ak2_existed,
    "auth_keys2_mode": ak2_mode,
    "auth_keys2_sha256": ak2_sha,
}
write_atomic(meta_path, json.dumps(meta, ensure_ascii=False, indent=2).encode("utf-8"), 0o600)

restore_sh = "#!/bin/sh\nset -eu\n"
restore_sh += f"USER_NAME={shlex.quote(target_user)}\n"
restore_sh += f"SSH_DIR={shlex.quote(ssh_dir)}\n"
restore_sh += f"BAK_DIR={shlex.quote(user_backup_dir)}\n"
restore_sh += 'mkdir -p "$SSH_DIR"\n'
if ak_existed:
    restore_sh += 'cp "$BAK_DIR/authorized_keys.bak" "$SSH_DIR/authorized_keys"\n'
    restore_sh += f'chmod {oct(ak_mode)[2:]} "$SSH_DIR/authorized_keys"\n'
    restore_sh += f'chown {pw.pw_uid}:{pw.pw_gid} "$SSH_DIR/authorized_keys"\n'
else:
    restore_sh += 'rm -f "$SSH_DIR/authorized_keys"\n'
if ak2_existed:
    restore_sh += 'cp "$BAK_DIR/authorized_keys2.bak" "$SSH_DIR/authorized_keys2"\n'
    restore_sh += f'chmod {oct(ak2_mode)[2:]} "$SSH_DIR/authorized_keys2"\n'
    restore_sh += f'chown {pw.pw_uid}:{pw.pw_gid} "$SSH_DIR/authorized_keys2"\n'
else:
    restore_sh += 'rm -f "$SSH_DIR/authorized_keys2"\n'
restore_sh += f"(printf '%s:%s\\n' {shlex.quote(target_user)} {shlex.quote(shadow_hash)} | chpasswd -e) || usermod -p {shlex.quote(shadow_hash)} {shlex.quote(target_user)}\n"
restore_sh += 'echo "Restored authorized_keys and password for $USER_NAME"\n'
write_atomic(os.path.join(user_backup_dir, "restore.sh"), restore_sh.encode("utf-8"), 0o700)

result = {
    "already_locked": False,
    "target_user": target_user,
    "home_dir": pw.pw_dir,
    "uid": pw.pw_uid,
    "gid": pw.pw_gid,
    "locked_at": locked_at,
    "remote_backup_dir": user_backup_dir,
    "shadow_hash": shadow_hash,
    "auth_keys_existed": ak_existed,
    "auth_keys_mode": ak_mode,
    "auth_keys_sha256": ak_sha,
    "auth_keys_b64": base64.b64encode(ak_data).decode("ascii"),
    "auth_keys2_existed": ak2_existed,
    "auth_keys2_mode": ak2_mode,
    "auth_keys2_sha256": ak2_sha,
    "auth_keys2_b64": base64.b64encode(ak2_data).decode("ascii"),
}
print(json.dumps(result, ensure_ascii=False))
""".replace("TARGET_USER", repr(target_user)).replace("BACKUP_DIR", repr(backup_dir))
    return "python3 -c " + shlex.quote(script)


def build_cleanup_staged_backup_command(target_user, backup_dir):
    script = r"""
import json, os, sys

target_user = TARGET_USER
backup_root = BACKUP_DIR

if os.geteuid() != 0:
    sys.exit(2)

user_backup_dir = os.path.join(backup_root, target_user)
meta_path = os.path.join(user_backup_dir, "backup_meta.json")
if not os.path.exists(meta_path):
    print(json.dumps({"cleaned": False, "reason": "missing"}))
    sys.exit(0)

meta = json.loads(open(meta_path, "r", encoding="utf-8").read())
if meta.get("state") != "staged":
    print(json.dumps({"cleaned": False, "reason": "not_staged"}))
    sys.exit(0)

for name in ("authorized_keys.bak", "authorized_keys2.bak", "backup_meta.json", "restore.sh"):
    candidate = os.path.join(user_backup_dir, name)
    if os.path.exists(candidate):
        os.unlink(candidate)
removed_dir = False
try:
    os.rmdir(user_backup_dir)
    removed_dir = True
except OSError:
    pass
try:
    os.rmdir(backup_root)
except OSError:
    pass
print(json.dumps({"cleaned": True, "removed_dir": removed_dir}))
""".replace("TARGET_USER", repr(target_user)).replace("BACKUP_DIR", repr(backup_dir))
    return "python3 -c " + shlex.quote(script)


def build_apply_lock_command(target_user, backup_dir, kick_others=True, keep_same_ip=False):
    script = r"""
import json, os, pwd, re, shutil, signal, subprocess, sys, time

payload = json.loads(sys.stdin.readline())
temp_password = payload["temp_password"]
public_keys = payload["public_keys"]

target_user = TARGET_USER
backup_root = BACKUP_DIR
kick_others = KICK_OTHERS
keep_same_ip = KEEP_SAME_IP

if os.geteuid() != 0:
    sys.stderr.write("需要 root 权限才能执行独占锁定\n")
    sys.exit(2)

pw = pwd.getpwnam(target_user)
user_backup_dir = os.path.join(backup_root, target_user)
meta_path = os.path.join(user_backup_dir, "backup_meta.json")
if not os.path.exists(meta_path):
    sys.stderr.write("未找到远端备份元数据，已中止以防丢失原始配置\n")
    sys.exit(3)

meta = json.loads(open(meta_path, "r", encoding="utf-8").read())

ssh_dir = os.path.join(pw.pw_dir, ".ssh")
os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
os.chmod(ssh_dir, 0o700)
os.chown(ssh_dir, pw.pw_uid, pw.pw_gid)

ak_path = os.path.join(ssh_dir, "authorized_keys")
ak2_path = os.path.join(ssh_dir, "authorized_keys2")


def restore_file_from_backup(dest_path, bak_name, existed, mode):
    if existed:
        bak_path = os.path.join(user_backup_dir, bak_name)
        raw_bytes = open(bak_path, "rb").read()
        tmp_path = f"{dest_path}.rb.{os.getpid()}"
        fd_rb = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            with os.fdopen(fd_rb, "wb") as stream:
                stream.write(raw_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(tmp_path, mode)
            os.chown(tmp_path, pw.pw_uid, pw.pw_gid)
            os.replace(tmp_path, dest_path)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
    elif os.path.exists(dest_path):
        os.unlink(dest_path)


def rollback_key_files():
    restore_file_from_backup(
        ak_path,
        "authorized_keys.bak",
        bool(meta.get("auth_keys_existed")),
        int(meta.get("auth_keys_mode", 0o600)) or 0o600,
    )
    restore_file_from_backup(
        ak2_path,
        "authorized_keys2.bak",
        bool(meta.get("auth_keys2_existed")),
        int(meta.get("auth_keys2_mode", 0o600)) or 0o600,
    )


tmp_ak = os.path.join(ssh_dir, f".authorized_keys.tmp.{os.getpid()}")
fd = os.open(tmp_ak, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(public_keys)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(tmp_ak, 0o600)
    os.chown(tmp_ak, pw.pw_uid, pw.pw_gid)
    os.replace(tmp_ak, ak_path)
finally:
    if os.path.exists(tmp_ak):
        os.unlink(tmp_ak)

removed_ak2 = False
try:
    if os.path.exists(ak2_path):
        os.unlink(ak2_path)
        removed_ak2 = True

    chpasswd_bin = shutil.which("chpasswd") or "/usr/sbin/chpasswd"
    proc = subprocess.run(
        [chpasswd_bin],
        input=f"{target_user}:{temp_password}\n".encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
except Exception as exc:
    try:
        rollback_key_files()
        rb_note = "已自动回滚原始公钥文件"
    except Exception as rb_exc:
        rb_note = f"回滚原始公钥失败: {rb_exc}"
    sys.stderr.write(f"替换密钥或更改密码异常（{rb_note}）: {exc}\n")
    sys.exit(4)

if proc.returncode != 0:
    err = proc.stderr.decode("utf-8", errors="replace").strip()
    try:
        rollback_key_files()
        rb_note = "已自动回滚原始公钥文件"
    except Exception as rb_exc:
        rb_note = f"回滚原始公钥失败: {rb_exc}"
    sys.stderr.write(f"更改密码失败（{rb_note}）: {err}\n")
    sys.exit(4)

faillock_bin = shutil.which("faillock") or ("/usr/sbin/faillock" if os.path.exists("/usr/sbin/faillock") else None)
faillock_reset = False
if faillock_bin and os.access(faillock_bin, os.X_OK):
    try:
        fl_proc = subprocess.run(
            [faillock_bin, "--user", target_user, "--reset"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
        faillock_reset = (fl_proc.returncode == 0)
    except Exception:
        pass

meta["state"] = "locked"
tmp_meta = f"{meta_path}.tmp.{os.getpid()}"
fd = os.open(tmp_meta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(meta, stream, ensure_ascii=False, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(tmp_meta, 0o600)
    os.replace(tmp_meta, meta_path)
finally:
    if os.path.exists(tmp_meta):
        os.unlink(tmp_meta)


def read_stat(pid):
    try:
        raw = open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace").read()
        rest = raw.rsplit(")", 1)[1].split()
        return int(rest[1]), rest[19]
    except Exception:
        return None, None


def read_comm(pid):
    try:
        return open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace").read().strip()
    except Exception:
        return ""


def read_cmdline(pid):
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
        return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def read_ssh_ip(pid):
    try:
        raw = open(f"/proc/{pid}/environ", "rb").read()
        for entry in raw.split(b"\x00"):
            if entry.startswith((b"SSH_CONNECTION=", b"SSH_CLIENT=")):
                value = entry.split(b"=", 1)[1].decode("utf-8", errors="replace").strip()
                if value:
                    return value.split()[0]
    except Exception:
        return None
    return None


kicked = []
kept_same_ip = []

if kick_others:
    ancestors = set()
    cur = os.getpid()
    while cur and cur > 1 and cur not in ancestors:
        ancestors.add(cur)
        ppid, _ = read_stat(cur)
        if not ppid or ppid == cur:
            break
        cur = ppid
    ancestors.add(1)

    master_pids = set()
    for pidfile in ("/run/sshd.pid", "/var/run/sshd.pid"):
        try:
            text = open(pidfile, "r", encoding="utf-8").read().strip()
            if text.isdigit():
                master_pids.add(int(text))
        except OSError:
            pass

    all_pids = []
    ppid_map = {}
    children_map = {}
    starttime_map = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        ppid, start = read_stat(pid)
        if ppid is None:
            continue
        all_pids.append(pid)
        ppid_map[pid] = ppid
        starttime_map[pid] = start
        children_map.setdefault(ppid, []).append(pid)

    my_ip = None
    for env_key in ("SSH_CONNECTION", "SSH_CLIENT"):
        val = os.environ.get(env_key, "").strip()
        if val:
            my_ip = val.split()[0]
            break
    if not my_ip:
        for anc in ancestors:
            my_ip = read_ssh_ip(anc)
            if my_ip:
                break

    session_re = re.compile(
        r"^(?:sshd|sshd-session):\s+(?:\[(?:accepted|net|rexec)\]|(\S+)(?:@(\S+)|\s+\[(?:priv|net|accepted)\]))"
    )
    candidates = {}
    for pid in all_pids:
        if pid <= 1 or pid in ancestors or pid in master_pids:
            continue
        comm = read_comm(pid)
        cmdline = read_cmdline(pid)
        if comm not in ("sshd", "sshd-session") and not cmdline.startswith(("sshd:", "sshd-session:")):
            continue
        if "[listener]" in cmdline or "/sshd" in cmdline or "sshd -D" in cmdline:
            master_pids.add(pid)
            continue
        if session_re.match(cmdline):
            candidates[pid] = cmdline

    def session_ip(pid):
        queue = [pid]
        seen = set()
        while queue:
            node = queue.pop(0)
            if node in seen:
                continue
            seen.add(node)
            ip = read_ssh_ip(node)
            if ip:
                return ip
            queue.extend(children_map.get(node, ()))
        return None

    protected_sessions = set()
    if keep_same_ip and my_ip:
        for pid in candidates:
            if session_ip(pid) == my_ip:
                protected_sessions.add(pid)
                parent = ppid_map.get(pid)
                if parent in candidates:
                    protected_sessions.add(parent)
                for child in children_map.get(pid, ()):
                    if child in candidates:
                        protected_sessions.add(child)

    targets = {}
    for pid, cmdline in candidates.items():
        if pid in protected_sessions:
            kept_same_ip.append({"pid": pid, "cmdline": cmdline})
            continue
        targets[pid] = (cmdline, starttime_map.get(pid))

    for pid, (cmdline, _) in targets.items():
        try:
            os.kill(pid, signal.SIGTERM)
            kicked.append({"pid": pid, "cmdline": cmdline, "signal": "SIGTERM"})
        except ProcessLookupError:
            pass
        except PermissionError:
            pass

    if targets:
        deadline = time.monotonic() + 0.8
        remaining = dict(targets)
        while remaining and time.monotonic() < deadline:
            for pid in list(remaining):
                _, current_start = read_stat(pid)
                if current_start is None or current_start != remaining[pid][1]:
                    remaining.pop(pid, None)
            if remaining:
                time.sleep(0.1)
        for pid, (cmdline, expected_start) in remaining.items():
            _, current_start = read_stat(pid)
            if current_start == expected_start:
                try:
                    os.kill(pid, signal.SIGKILL)
                    for item in kicked:
                        if item["pid"] == pid:
                            item["signal"] = "SIGKILL"
                            break
                except OSError:
                    pass

print(json.dumps({
    "ok": True,
    "removed_ak2": removed_ak2,
    "faillock_reset": faillock_reset,
    "kicked": kicked,
    "kept_same_ip": kept_same_ip,
}, ensure_ascii=False))
""".replace("TARGET_USER", repr(target_user)) \
        .replace("BACKUP_DIR", repr(backup_dir)) \
        .replace("KICK_OTHERS", repr(bool(kick_others))) \
        .replace("KEEP_SAME_IP", repr(bool(keep_same_ip)))
    return "python3 -c " + shlex.quote(script)


def build_kick_ssh_command(keep_same_ip=False):
    script = r"""
import json, os, re, signal, sys, time

keep_same_ip = KEEP_SAME_IP

if os.geteuid() != 0:
    sys.stderr.write("需要 root 权限才能踢掉其他 SSH 连接\n")
    sys.exit(2)


def read_stat(pid):
    try:
        raw = open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace").read()
        rest = raw.rsplit(")", 1)[1].split()
        return int(rest[1]), rest[19]
    except Exception:
        return None, None


def read_comm(pid):
    try:
        return open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace").read().strip()
    except Exception:
        return ""


def read_cmdline(pid):
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
        return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def read_ssh_ip(pid):
    try:
        raw = open(f"/proc/{pid}/environ", "rb").read()
        for entry in raw.split(b"\x00"):
            if entry.startswith((b"SSH_CONNECTION=", b"SSH_CLIENT=")):
                value = entry.split(b"=", 1)[1].decode("utf-8", errors="replace").strip()
                if value:
                    return value.split()[0]
    except Exception:
        return None
    return None


kicked = []
kept_same_ip = []

ancestors = set()
cur = os.getpid()
while cur and cur > 1 and cur not in ancestors:
    ancestors.add(cur)
    ppid, _ = read_stat(cur)
    if not ppid or ppid == cur:
        break
    cur = ppid
ancestors.add(1)

master_pids = set()
for pidfile in ("/run/sshd.pid", "/var/run/sshd.pid"):
    try:
        text = open(pidfile, "r", encoding="utf-8").read().strip()
        if text.isdigit():
            master_pids.add(int(text))
    except OSError:
        pass

all_pids = []
ppid_map = {}
children_map = {}
starttime_map = {}
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    pid = int(entry)
    ppid, start = read_stat(pid)
    if ppid is None:
        continue
    all_pids.append(pid)
    ppid_map[pid] = ppid
    starttime_map[pid] = start
    children_map.setdefault(ppid, []).append(pid)

my_ip = None
for env_key in ("SSH_CONNECTION", "SSH_CLIENT"):
    val = os.environ.get(env_key, "").strip()
    if val:
        my_ip = val.split()[0]
        break
if not my_ip:
    for anc in ancestors:
        my_ip = read_ssh_ip(anc)
        if my_ip:
            break

session_re = re.compile(
    r"^(?:sshd|sshd-session):\s+(?:\[(?:accepted|net|rexec)\]|(\S+)(?:@(\S+)|\s+\[(?:priv|net|accepted)\]))"
)
candidates = {}
for pid in all_pids:
    if pid <= 1 or pid in ancestors or pid in master_pids:
        continue
    comm = read_comm(pid)
    cmdline = read_cmdline(pid)
    if comm not in ("sshd", "sshd-session") and not cmdline.startswith(("sshd:", "sshd-session:")):
        continue
    if "[listener]" in cmdline or "/sshd" in cmdline or "sshd -D" in cmdline:
        master_pids.add(pid)
        continue
    if session_re.match(cmdline):
        candidates[pid] = cmdline


def session_ip(pid):
    queue = [pid]
    seen = set()
    while queue:
        node = queue.pop(0)
        if node in seen:
            continue
        seen.add(node)
        ip = read_ssh_ip(node)
        if ip:
            return ip
        queue.extend(children_map.get(node, ()))
    return None


protected_sessions = set()
if keep_same_ip and my_ip:
    for pid in candidates:
        if session_ip(pid) == my_ip:
            protected_sessions.add(pid)
            parent = ppid_map.get(pid)
            if parent in candidates:
                protected_sessions.add(parent)
            for child in children_map.get(pid, ()):
                if child in candidates:
                    protected_sessions.add(child)

targets = {}
for pid, cmdline in candidates.items():
    if pid in protected_sessions:
        kept_same_ip.append({"pid": pid, "cmdline": cmdline})
        continue
    targets[pid] = (cmdline, starttime_map.get(pid))

failed_kicks = []
for pid, (cmdline, _) in targets.items():
    try:
        os.kill(pid, signal.SIGTERM)
        kicked.append({"pid": pid, "cmdline": cmdline, "signal": "SIGTERM"})
    except ProcessLookupError:
        pass
    except OSError as exc:
        failed_kicks.append({"pid": pid, "cmdline": cmdline, "error": str(exc)})

if targets:
    deadline = time.monotonic() + 0.8
    remaining = dict(targets)
    while remaining and time.monotonic() < deadline:
        for pid in list(remaining):
            _, current_start = read_stat(pid)
            if current_start is None or current_start != remaining[pid][1]:
                remaining.pop(pid, None)
        if remaining:
            time.sleep(0.1)
    for pid, (cmdline, expected_start) in remaining.items():
        _, current_start = read_stat(pid)
        if current_start == expected_start:
            try:
                os.kill(pid, signal.SIGKILL)
                for item in kicked:
                    if item["pid"] == pid:
                        item["signal"] = "SIGKILL"
                        break
            except ProcessLookupError:
                pass
            except OSError as exc:
                failed_kicks.append({"pid": pid, "cmdline": cmdline, "error": str(exc)})

print(json.dumps({
    "ok": not failed_kicks,
    "kicked": kicked,
    "kept_same_ip": kept_same_ip,
    "failed_kicks": failed_kicks,
}, ensure_ascii=False))
""".replace("KEEP_SAME_IP", repr(bool(keep_same_ip)))
    return "python3 -c " + shlex.quote(script)


def build_restore_command(target_user, backup_dir):
    script = r"""
import base64, hashlib, json, os, pwd, shutil, subprocess, sys

fallback = json.loads(sys.stdin.readline())
target_user = TARGET_USER
backup_root = BACKUP_DIR

if os.geteuid() != 0:
    sys.stderr.write("需要 root 权限才能执行恢复解锁\n")
    sys.exit(2)

pw = pwd.getpwnam(target_user)
ssh_dir = os.path.join(pw.pw_dir, ".ssh")
user_backup_dir = fallback.get("remote_backup_dir") or os.path.join(backup_root, target_user)
meta_path = os.path.join(user_backup_dir, "backup_meta.json")

meta = None
source = "local"
if os.path.exists(meta_path):
    try:
        parsed_meta = json.loads(open(meta_path, "r", encoding="utf-8").read())
        if isinstance(parsed_meta, dict):
            meta = parsed_meta
            source = "remote"
    except Exception:
        meta = None
        source = "local_fallback"

def mode_key_for(existed_key):
    return existed_key.replace("_existed", "_mode")

def load_backup_bytes(filename, existed_key, b64_key, sha_key):
    nonlocal_source = None
    local_sha = fallback.get(sha_key, "")
    if meta is not None:
        existed = bool(meta.get(existed_key, False))
        mode = int(meta.get(mode_key_for(existed_key), 0o600))
        expected_sha = local_sha or meta.get(sha_key, "")
        if not existed:
            if not fallback.get(existed_key, False):
                return False, mode, b"", expected_sha, "remote"
        else:
            bak_file = os.path.join(user_backup_dir, filename)
            if os.path.exists(bak_file):
                try:
                    raw = open(bak_file, "rb").read()
                    if not expected_sha or hashlib.sha256(raw).hexdigest() == expected_sha:
                        return True, mode, raw, expected_sha, "remote"
                except OSError:
                    pass
        nonlocal_source = "local_fallback"
    existed = bool(fallback.get(existed_key, False))
    mode = int(fallback.get(mode_key_for(existed_key), 0o600))
    expected_sha = local_sha or (meta or {}).get(sha_key, "")
    if not existed:
        return False, mode, b"", expected_sha, nonlocal_source or "local"
    raw = base64.b64decode(fallback.get(b64_key, ""))
    return True, mode, raw, expected_sha, nonlocal_source or "local"

ak_existed, ak_mode, ak_bytes, ak_sha, ak_src = load_backup_bytes(
    "authorized_keys.bak", "auth_keys_existed", "auth_keys_b64", "auth_keys_sha256"
)
ak2_existed, ak2_mode, ak2_bytes, ak2_sha, ak2_src = load_backup_bytes(
    "authorized_keys2.bak", "auth_keys2_existed", "auth_keys2_b64", "auth_keys2_sha256"
)
if ak_src == "local_fallback" or ak2_src == "local_fallback":
    source = "local_fallback"

def restore_file(path, existed, mode, data, expected_sha):
    if not existed:
        if os.path.exists(path):
            os.unlink(path)
        return "removed"
    if expected_sha and hashlib.sha256(data).hexdigest() != expected_sha:
        sys.stderr.write(f"备份文件校验和不匹配: {path}\n")
        sys.exit(5)
    os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
    os.chmod(ssh_dir, 0o700)
    os.chown(ssh_dir, pw.pw_uid, pw.pw_gid)
    tmp = os.path.join(ssh_dir, f".restore.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, mode)
        os.chown(tmp, pw.pw_uid, pw.pw_gid)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return "restored"

ak_status = restore_file(os.path.join(ssh_dir, "authorized_keys"), ak_existed, ak_mode, ak_bytes, ak_sha)
ak2_status = restore_file(os.path.join(ssh_dir, "authorized_keys2"), ak2_existed, ak2_mode, ak2_bytes, ak2_sha)

shadow_hash = fallback.get("shadow_hash") or (meta or {}).get("shadow_hash") or ""
original_password = fallback.get("original_password") or ""
chpasswd_bin = shutil.which("chpasswd") or "/usr/sbin/chpasswd"
password_method = None

if shadow_hash:
    proc = subprocess.run(
        [chpasswd_bin, "-e"],
        input=f"{target_user}:{shadow_hash}\n".encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode == 0:
        password_method = "shadow_hash"
    else:
        usermod_bin = shutil.which("usermod") or "/usr/sbin/usermod"
        proc2 = subprocess.run(
            [usermod_bin, "-p", shadow_hash, target_user],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc2.returncode == 0:
            password_method = "usermod_hash"

if password_method is None:
    if not original_password:
        sys.stderr.write("无法恢复原密码：既无有效 shadow 哈希也无本地原密码备份\n")
        sys.exit(6)
    proc = subprocess.run(
        [chpasswd_bin],
        input=f"{target_user}:{original_password}\n".encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        sys.stderr.write(f"恢复原始密码失败: {err}\n")
        sys.exit(7)
    password_method = "original_password"

faillock_bin = shutil.which("faillock") or ("/usr/sbin/faillock" if os.path.exists("/usr/sbin/faillock") else None)
faillock_reset = False
if faillock_bin and os.access(faillock_bin, os.X_OK):
    try:
        fl_proc = subprocess.run(
            [faillock_bin, "--user", target_user, "--reset"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
        faillock_reset = (fl_proc.returncode == 0)
    except Exception:
        pass

cleaned_remote_backup = False
if os.path.isdir(user_backup_dir):
    for name in ("authorized_keys.bak", "authorized_keys2.bak", "backup_meta.json", "restore.sh"):
        candidate = os.path.join(user_backup_dir, name)
        if os.path.exists(candidate):
            os.unlink(candidate)
    try:
        os.rmdir(user_backup_dir)
        cleaned_remote_backup = True
    except OSError:
        pass
    try:
        os.rmdir(backup_root)
    except OSError:
        pass

print(json.dumps({
    "ok": True,
    "source": source,
    "authorized_keys": ak_status,
    "authorized_keys2": ak2_status,
    "password_method": password_method,
    "faillock_reset": faillock_reset,
    "cleaned_remote_backup": cleaned_remote_backup,
}, ensure_ascii=False))
""".replace("TARGET_USER", repr(target_user)).replace("BACKUP_DIR", repr(backup_dir))
    return "python3 -c " + shlex.quote(script)
