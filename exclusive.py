import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import subprocess
import tempfile
from datetime import datetime, timezone

import paramiko
import npu

DEFAULT_BACKUP_DIR = "/var/backups/ssh-monitor-exclusive"
KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-dss",
)
FORBIDDEN_BACKUP_DIRS = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64",
    "/opt", "/proc", "/root", "/root/.ssh", "/run", "/sbin", "/srv",
    "/sys", "/tmp", "/usr", "/var",
}


def generate_temp_password(length=18):
    if length < 8:
        raise ValueError("随机密码长度不能小于 8")
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "!@#%^&*_-+="
    pool = upper + lower + digits + symbols
    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    chars.extend(secrets.choice(pool) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def validate_temp_password(password):
    if not isinstance(password, str) or not 4 <= len(password) <= 128:
        raise ValueError("临时密码长度须为 4–128 个字符")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        raise ValueError("临时密码不能包含换行或控制字符")
    return password


def validate_public_keys(text):
    if not isinstance(text, str):
        raise ValueError("公钥格式无效")
    lines = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in line):
            raise ValueError("公钥包含非法控制字符")
        parts = line.split()
        if len(parts) < 2 or parts[0] not in KEY_TYPES:
            raise ValueError(f"不支持的 SSH 公钥类型或格式：{line[:40]}")
        try:
            blob = base64.b64decode(parts[1], validate=True)
        except Exception as exc:
            raise ValueError("SSH 公钥 Base64 内容无效") from exc
        if len(blob) < 16:
            raise ValueError("SSH 公钥内容过短")
        lines.append(line)
    if not lines:
        raise ValueError("请至少提供一条有效的 SSH 公钥")
    return "\n".join(lines) + "\n"


def validate_backup_dir(path):
    if not isinstance(path, str):
        raise ValueError("远端备份目录无效")
    cleaned = path.strip()
    if not cleaned.startswith("/"):
        raise ValueError("远端备份目录必须为 Linux 绝对路径（以 / 开头）")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("远端备份目录不能包含控制字符")
    if ".." in cleaned.split("/"):
        raise ValueError("远端备份目录不能包含 ..")
    normalized = "/" + "/".join(part for part in cleaned.split("/") if part)
    if normalized in FORBIDDEN_BACKUP_DIRS or normalized.endswith("/.ssh"):
        raise ValueError(f"为防止误删系统或 SSH 目录，禁止使用 {normalized} 作为备份路径")
    if not re.fullmatch(r"/[A-Za-z0-9._/\-]+", normalized):
        raise ValueError("远端备份目录仅允许字母、数字及 / . _ - 字符")
    return normalized


def parse_restore_time(year, month, day, hour, minute, second=0, now=None):
    try:
        y = int(str(year).strip())
        m = int(str(month).strip())
        d = int(str(day).strip())
        h = int(str(hour).strip())
        mi = int(str(minute).strip())
        s = int(str(second).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError("请输入有效的年月日与时分数字") from exc
    if not 2000 <= y <= 2199:
        raise ValueError("年份须在 2000–2199 之间")
    try:
        naive = datetime(y, m, d, h, mi, s)
    except ValueError as exc:
        raise ValueError(f"日期或时间无效（例如该月没有这一天）：{exc}") from exc
    current = now if now is not None else datetime.now().astimezone()
    if current.tzinfo is None:
        current = current.astimezone()
    target = naive.replace(tzinfo=current.tzinfo)
    if target <= current:
        raise ValueError("定时恢复时间必须晚于当前时间")
    return target.isoformat(timespec="seconds")


def parse_iso_datetime(value):
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.now().astimezone().tzinfo)
    return dt.astimezone()


def format_restore_time_short(value, now=None):
    dt = parse_iso_datetime(value)
    if dt is None:
        return ""
    current = now if now is not None else datetime.now().astimezone()
    if current.tzinfo is None:
        current = current.astimezone()
    dt = dt.astimezone(current.tzinfo)
    if dt.date() == current.date():
        return dt.strftime("%H:%M")
    return dt.strftime("%m-%d %H:%M")


def format_restore_time_full(value, tz=None):
    dt = parse_iso_datetime(value)
    if dt is None:
        return ""
    if tz is not None:
        dt = dt.astimezone(tz)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def list_local_pubkeys(ssh_dir=None):
    directory = Path(ssh_dir) if ssh_dir else (Path.home() / ".ssh")
    try:
        if not directory.is_dir():
            return []
        pub_candidates = list(directory.glob("*.pub"))
    except OSError:
        return []
    priority = ("id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub")

    def sort_key(path):
        name = path.name.lower()
        if name in priority:
            return (0, priority.index(name), name)
        if "remote" in name or "server" in name:
            return (1, 0, name)
        if name.startswith("id_") and "git" not in name:
            return (2, 0, name)
        if name.startswith("id_"):
            return (3, 0, name)
        return (4, 0, name)

    results = []
    for candidate in sorted(pub_candidates, key=sort_key):
        if not candidate.is_file():
            continue
        try:
            content = candidate.read_text(encoding="utf-8").strip()
            validate_public_keys(content)
        except Exception:
            continue
        private_candidate = candidate.with_suffix("")
        results.append({
            "path": str(candidate),
            "name": candidate.name,
            "content": content,
            "private_key_path": str(private_candidate) if private_candidate.is_file() else None,
        })
    return results


def detect_default_local_pubkey(ssh_dir=None):
    keys = list_local_pubkeys(ssh_dir=ssh_dir)
    if not keys:
        return None, ""
    return keys[0]["path"], keys[0]["content"]


def find_matching_private_key(public_keys_text, ssh_dir=None):
    try:
        normalized = validate_public_keys(public_keys_text)
    except Exception:
        return None
    wanted = {tuple(line.split()[:2]) for line in normalized.splitlines() if line.strip()}
    for item in list_local_pubkeys(ssh_dir=ssh_dir):
        if not item.get("private_key_path"):
            continue
        for line in item["content"].splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and (parts[0], parts[1]) in wanted:
                return item["private_key_path"]
    return None


def preferred_auth_key_path(row):
    info = (row or {}).get("exclusive") or {}
    if info:
        for field in ("temp_key_path", "auth_key_path"):
            candidate = info.get(field)
            if candidate and os.path.isfile(candidate):
                return candidate
        return None
    configured = str((row or {}).get("ssh_key_path") or "").strip()
    if configured and os.path.isfile(configured):
        return configured
    return None


def _is_auth_timeout_error(exc):
    return "timeout" in str(exc or "").lower()


def authenticate_transport(transport, user, password, row=None):
    info = (row or {}).get("exclusive") or {}
    is_locked = bool(info)
    skip_pubkey = (not is_locked) and bool(
        (row or {}).get("auto_push_ssh_key") or (row or {}).get("ssh_key_rejected")
    )
    key_path = None if skip_pubkey else preferred_auth_key_path(row)
    if key_path:
        try:
            pkey = _load_private_key(key_path)
            transport.auth_publickey(user, pkey)
            if transport.is_authenticated():
                return "publickey"
        except paramiko.AuthenticationException as exc:
            if _is_auth_timeout_error(exc):
                raise
            if row is not None and not is_locked:
                row["ssh_key_rejected"] = True
            if not transport.is_active():
                raise
        except paramiko.BadAuthenticationType:
            if row is not None and not is_locked:
                row["ssh_key_rejected"] = True
            if not transport.is_active():
                raise
        except paramiko.SSHException as exc:
            if _is_auth_timeout_error(exc) or not transport.is_active():
                raise
        except (TimeoutError, socket.timeout, EOFError, OSError):
            raise
        except Exception:
            if not transport.is_active():
                raise
    transport.auth_password(user, password)
    return "password"


def default_keys_dir():
    import storage
    return storage.app_data_dir() / "exclusive_keys"


def _pubkey_fingerprint(public_key_line):
    blob = base64.b64decode(public_key_line.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def generate_temp_keypair(label=None):
    comment = label or f"monitor-exclusive-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        private_key = ed25519.Ed25519PrivateKey.generate()
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.OpenSSH,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")
        public_body = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode("utf-8")
        public_line = f"{public_body} {comment}"
        return private_pem, public_line, _pubkey_fingerprint(public_line)
    except Exception:
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / "temp_key"
            subprocess.run(
                ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(key_path)],
                check=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            private_pem = key_path.read_text(encoding="utf-8")
            public_line = Path(str(key_path) + ".pub").read_text(encoding="utf-8").strip()
            return private_pem, public_line, _pubkey_fingerprint(public_line)


def save_temp_private_key(private_key_pem, directory=None, name=None):
    target_dir = Path(directory) if directory else default_keys_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(target_dir, 0o700)
        except OSError:
            pass
    filename = name or f"exclusive_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}.key"
    path = target_dir / filename
    descriptor, temporary = tempfile.mkstemp(dir=target_dir)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(private_key_pem)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    if os.name == "nt":
        username = os.environ.get("USERNAME")
        if username:
            try:
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:F"],
                    check=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except OSError:
                pass
    else:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return str(path)


def _load_private_key(key_path):
    loaders = [paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey]
    last_error = None
    for cls in loaders:
        try:
            return cls.from_private_key_file(key_path)
        except paramiko.PasswordRequiredException:
            raise
        except Exception as exc:
            last_error = exc
    raise RuntimeError(f"无法加载本地私钥 {key_path}：{last_error}")


def start_ssh_client(transport, banner_timeout=20, handshake_timeout=25, auth_timeout=30):
    transport.auth_timeout = auth_timeout
    transport.banner_timeout = banner_timeout
    transport.start_client(timeout=handshake_timeout)
    if not transport.is_active():
        saved_exc = getattr(transport, "get_exception", lambda: None)()
        if isinstance(saved_exc, Exception):
            raise saved_exc
        raise EOFError("SSH 握手阶段服务端提前断开连接（服务器高负载或 sshd 并发受限）")
    if not getattr(transport, "initial_kex_done", True):
        raise TimeoutError(f"SSH 握手（Banner/KEX）超过 {handshake_timeout} 秒未完成（服务器高负载或 sshd 响应缓慢）")


def _open_transport(row, password=None, key_path=None, prefer_row_key=False):
    ip, port, user = row["target"]
    secret = row["password"] if password is None else password
    sock = socket.create_connection((ip, port), timeout=8)
    try:
        transport = paramiko.Transport(sock)
        try:
            try:
                start_ssh_client(transport)
                key = transport.get_remote_server_key()
            except paramiko.SSHException as exc:
                low = str(exc).lower()
                if "no existing session" in low:
                    raise TimeoutError("SSH 握手未完成或服务端提前断开连接（服务器高负载或 sshd 并发受限）") from exc
                if "banner" in low or "timeout" in low:
                    raise TimeoutError(f"SSH 握手或协议响应超时（服务器高负载或连接拥堵）：{exc}") from exc
                raise
            actual = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            if not row.get("key") or actual != row["key"]:
                raise RuntimeError("主机指纹未确认或已改变")
            try:
                if key_path:
                    pkey = _load_private_key(key_path)
                    transport.auth_publickey(user, pkey)
                elif prefer_row_key:
                    authenticate_transport(transport, user, secret, row=row)
                else:
                    transport.auth_password(user, secret)
            except paramiko.AuthenticationException as exc:
                if _is_auth_timeout_error(exc):
                    raise TimeoutError("SSH 认证响应超时（服务器高负载或 PAM 响应缓慢，非密码错误）") from exc
                raise
            except paramiko.SSHException as exc:
                low = str(exc).lower()
                if "no existing session" in low:
                    raise TimeoutError("SSH 会话在认证阶段被服务端提前断开（服务器高负载或 sshd 并发受限）") from exc
                raise
            if not transport.is_authenticated():
                raise RuntimeError("SSH 认证失败")
            return sock, transport
        except Exception:
            transport.close()
            raise
    except Exception:
        sock.close()
        raise


def verify_password_login(row, password):
    sock, transport = _open_transport(row, password=password)
    try:
        return True
    finally:
        transport.close()
        sock.close()


def verify_pubkey_login(row, key_path):
    sock, transport = _open_transport(row, key_path=key_path)
    try:
        return True
    finally:
        transport.close()
        sock.close()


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


def check_local_dpapi_ready():
    import storage
    probe = b"exclusive-preflight-probe"
    encrypted = storage.protect(probe)
    decrypted = storage.protect(encrypted, decrypt=True)
    if decrypted != probe:
        if os.name == "nt":
            raise RuntimeError("本地 Windows DPAPI 加解密自检失败，无法安全保存本地备份")
        raise RuntimeError("本地凭据加密存储自检失败，无法安全保存本地备份")
    cfg_dir = storage.config_path().parent
    cfg_dir.mkdir(parents=True, exist_ok=True)
    if not os.access(cfg_dir, os.W_OK):
        raise RuntimeError(f"本地配置目录不可写：{cfg_dir}")


def preflight_check_machine(row, backup_dir=DEFAULT_BACKUP_DIR, kick_others=True, keep_same_ip=False):
    clean_backup_dir = validate_backup_dir(backup_dir)
    if row.get("exclusive"):
        return {
            "ok": False,
            "errors": ["该机器本地已处于独占锁定或待恢复状态，禁止重复锁定覆盖原始备份"],
            "warnings": [],
            "info": {},
        }
    check_local_dpapi_ready()
    target_user = row["target"][2]
    sock, transport = _open_transport(row, prefer_row_key=True)
    try:
        cmd = build_preflight_check_command(
            target_user, clean_backup_dir, kick_others=kick_others, keep_same_ip=keep_same_ip
        )
        raw = npu.execute(
            transport,
            cmd,
            timeout=25,
            label="独占锁定前置只读安全检查",
            elevation=row,
        )
        return json.loads(raw)
    finally:
        transport.close()
        sock.close()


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

os.makedirs(backup_root, mode=0o700, exist_ok=True)
os.chmod(backup_root, 0o700)
os.makedirs(user_backup_dir, mode=0o700, exist_ok=True)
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

ssh_dir = os.path.join(pw.pw_dir, ".ssh")
os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
os.chmod(ssh_dir, 0o700)
os.chown(ssh_dir, pw.pw_uid, pw.pw_gid)

ak_path = os.path.join(ssh_dir, "authorized_keys")
ak2_path = os.path.join(ssh_dir, "authorized_keys2")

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
if proc.returncode != 0:
    err = proc.stderr.decode("utf-8", errors="replace").strip()
    sys.stderr.write(f"更改密码失败: {err}\n")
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

meta = json.loads(open(meta_path, "r", encoding="utf-8").read())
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

for pid, (cmdline, _) in targets.items():
    try:
        os.kill(pid, signal.SIGTERM)
        kicked.append({"pid": pid, "cmdline": cmdline, "signal": "SIGTERM"})
    except (ProcessLookupError, PermissionError):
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
    "kicked": kicked,
    "kept_same_ip": kept_same_ip,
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


def _build_fallback_payload(exclusive):
    return {
        "remote_backup_dir": exclusive.get("remote_backup_dir", ""),
        "shadow_hash": exclusive.get("shadow_hash", ""),
        "original_password": exclusive.get("original_password", ""),
        "auth_keys_existed": exclusive.get("auth_keys_existed", False),
        "auth_keys_mode": exclusive.get("auth_keys_mode", 0o600),
        "auth_keys_sha256": exclusive.get("auth_keys_sha256", ""),
        "auth_keys_b64": exclusive.get("auth_keys_b64", ""),
        "auth_keys2_existed": exclusive.get("auth_keys2_existed", False),
        "auth_keys2_mode": exclusive.get("auth_keys2_mode", 0o600),
        "auth_keys2_sha256": exclusive.get("auth_keys2_sha256", ""),
        "auth_keys2_b64": exclusive.get("auth_keys2_b64", ""),
    }


def lock_machine(
    row,
    temp_password,
    public_keys,
    backup_dir=DEFAULT_BACKUP_DIR,
    kick_others=True,
    keep_same_ip=False,
    key_mode="custom",
    temp_key_path=None,
    on_output=None,
    on_backup_ready=None,
    on_rollback=None,
):
    validate_temp_password(temp_password)
    normalized_keys = validate_public_keys(public_keys)
    clean_backup_dir = validate_backup_dir(backup_dir)
    if row.get("exclusive") and row["exclusive"].get("state") == "locked":
        raise RuntimeError("该机器本地已处于独占锁定状态，请先恢复解锁，避免覆盖原始备份")

    target_user = row["target"][2]
    log = on_output or (lambda _msg: None)
    log("阶段 1/4：连接服务器并备份原有公钥与密码哈希…")
    sock, transport = _open_transport(row, prefer_row_key=True)
    kicked = []
    kept_same_ip = []
    try:
        stage_cmd = build_stage_backup_command(target_user, clean_backup_dir)
        stage_raw = npu.execute(
            transport,
            stage_cmd,
            timeout=30,
            label="独占锁定（备份原始凭据）",
            elevation=row,
        )
        stage = json.loads(stage_raw)
        if stage.get("already_locked"):
            raise RuntimeError(
                f"远端已存在独占备份（{stage.get('remote_backup_dir')}），已中止以防覆盖原始密钥和密码；请先恢复解锁"
            )

        matched_auth_key = temp_key_path or find_matching_private_key(normalized_keys)
        backup_record = {
            "version": 1,
            "state": "staged",
            "target_user": target_user,
            "locked_at": stage["locked_at"],
            "backup_root": clean_backup_dir,
            "remote_backup_dir": stage["remote_backup_dir"],
            "original_password": row["password"],
            "temp_password": temp_password,
            "shadow_hash": stage["shadow_hash"],
            "auth_keys_existed": stage["auth_keys_existed"],
            "auth_keys_mode": stage["auth_keys_mode"],
            "auth_keys_sha256": stage["auth_keys_sha256"],
            "auth_keys_b64": stage["auth_keys_b64"],
            "auth_keys2_existed": stage["auth_keys2_existed"],
            "auth_keys2_mode": stage["auth_keys2_mode"],
            "auth_keys2_sha256": stage["auth_keys2_sha256"],
            "auth_keys2_b64": stage["auth_keys2_b64"],
            "key_mode": key_mode,
            "temp_key_path": temp_key_path,
            "auth_key_path": matched_auth_key,
            "temp_pubkey_fingerprint": _pubkey_fingerprint(normalized_keys.splitlines()[0]),
        }
        if on_backup_ready:
            on_backup_ready(dict(backup_record))
        log(f"阶段 2/4：已将原公钥迁移备份至 {stage['remote_backup_dir']} 并落盘本地加密备份，正在写入新公钥并更改临时密码…")

        apply_cmd = build_apply_lock_command(
            target_user, clean_backup_dir, kick_others=False, keep_same_ip=False
        )
        npu.execute(
            transport,
            apply_cmd,
            timeout=45,
            label="独占锁定（替换密钥与密码）",
            elevation=row,
            stdin_payload={"temp_password": temp_password, "public_keys": normalized_keys},
            redact_secrets=(temp_password, row["password"]),
        )

        # Verify new temporary password (and matching local private key if present)
        # BEFORE kicking other SSH sessions, while the original authenticated SSH
        # transport is still open for automatic rollback.
        verify_key_path = matched_auth_key if (matched_auth_key and os.path.isfile(matched_auth_key)) else None
        pubkey_verified = None
        log(
            "阶段 3/4：正在使用新临时密码与本机私钥验证 SSH 登录（通过后才踢掉其他连接）…"
            if verify_key_path
            else "阶段 3/4：正在使用新临时密码验证 SSH 登录（通过后才踢掉其他连接）…"
        )
        try:
            verify_password_login(row, temp_password)
            if verify_key_path:
                try:
                    verify_pubkey_login(row, verify_key_path)
                    pubkey_verified = True
                except paramiko.PasswordRequiredException:
                    pubkey_verified = "passphrase_skipped"
                    log("提示：本机私钥受口令保护，已跳过自动免密验证（新临时密码登录验证已通过）。")
        except Exception as verify_exc:
            log(f"警告：新凭据登录验证失败（{verify_exc}），正在通过原 SSH 通道自动回滚…")
            try:
                rollback_cmd = build_restore_command(target_user, clean_backup_dir)
                npu.execute(
                    transport,
                    rollback_cmd,
                    timeout=45,
                    label="独占锁定（自动回滚恢复）",
                    elevation=row,
                    stdin_payload=_build_fallback_payload(backup_record),
                    redact_secrets=(row["password"], temp_password, backup_record.get("shadow_hash", "")),
                )
            except Exception as rollback_exc:
                raise RuntimeError(
                    f"新凭据登录验证失败（{verify_exc}），且自动回滚未确认成功（{rollback_exc}）；"
                    "本地与远端备份均保留，请点击「一键恢复解锁」完成恢复"
                ) from rollback_exc
            if on_rollback:
                on_rollback()
            raise RuntimeError(
                f"新凭据登录验证失败（{verify_exc}），已自动回滚还原原始公钥与密码，未踢掉其他连接"
            ) from verify_exc

        if kick_others:
            kick_cmd = build_kick_ssh_command(keep_same_ip=keep_same_ip)
            kick_raw = npu.execute(
                transport,
                kick_cmd,
                timeout=30,
                label="独占锁定（踢掉其他 SSH 连接）",
                elevation=row,
            )
            kick_res = json.loads(kick_raw)
            kicked = kick_res.get("kicked", [])
            kept_same_ip = kick_res.get("kept_same_ip", [])
    finally:
        transport.close()
        sock.close()

    backup_record["state"] = "locked"
    backup_record["kicked_count"] = len(kicked)
    verify_desc = "新密码与私钥免密登录验证通过" if pubkey_verified is True else "新密码登录验证通过"
    summary = f"阶段 4/4：独占锁定完成（{verify_desc}，踢掉 {len(kicked)} 个其他 SSH 连接"
    if kept_same_ip:
        summary += f"，保留 {len(kept_same_ip)} 个同源 IP 连接"
    summary += "）"
    log(summary)

    return {
        "backup": backup_record,
        "kicked": kicked,
        "kept_same_ip": kept_same_ip,
        "verified": True,
        "pubkey_verified": pubkey_verified,
        "verify_error": None,
    }


def restore_machine(row, on_output=None):
    exclusive = row.get("exclusive")
    if not exclusive:
        raise RuntimeError("该机器没有本地独占锁定记录")

    target_user = exclusive.get("target_user") or row["target"][2]
    backup_root = exclusive.get("backup_root") or DEFAULT_BACKUP_DIR
    original_password = exclusive.get("original_password", "")
    temp_password = exclusive.get("temp_password", "")
    temp_key_path = exclusive.get("temp_key_path")
    auth_key_path = exclusive.get("auth_key_path")
    log = on_output or (lambda _msg: None)
    log("阶段 1/3：连接服务器准备恢复原始公钥与密码…")

    key_candidates = []
    for candidate in (temp_key_path, auth_key_path):
        if candidate and candidate not in key_candidates and os.path.isfile(candidate):
            key_candidates.append(candidate)

    password_candidates = []
    for candidate in (row.get("password"), temp_password, original_password):
        if candidate and candidate not in password_candidates:
            password_candidates.append(candidate)

    sock = transport = None
    last_error = None
    for kp in key_candidates:
        try:
            log("优先使用本机私钥连接恢复（避免受 pam_faillock 密码锁定影响）…")
            sock, transport = _open_transport(row, key_path=kp)
            break
        except Exception as exc:
            last_error = exc
    if transport is None:
        if key_candidates:
            log("本机私钥认证未通过，回退至密码连接恢复…")
        for secret in password_candidates:
            try:
                sock, transport = _open_transport(row, password=secret)
                break
            except Exception as exc:
                last_error = exc
    if transport is None:
        raise RuntimeError(f"无法连接服务器以恢复：{last_error}")

    try:
        restore_cmd = build_restore_command(target_user, backup_root)
        fallback_payload = _build_fallback_payload(exclusive)
        log("阶段 2/3：正在恢复原始 authorized_keys 与原始密码，并清理远端备份…")
        raw = npu.execute(
            transport,
            restore_cmd,
            timeout=45,
            label="恢复解锁（还原密钥与密码）",
            elevation=row,
            stdin_payload=fallback_payload,
            redact_secrets=(original_password, temp_password, row.get("password", ""), exclusive.get("shadow_hash", "")),
        )
        res = json.loads(raw)
    finally:
        transport.close()
        sock.close()

    verified = False
    verify_error = None
    if original_password:
        try:
            verify_password_login(row, original_password)
            verified = True
        except Exception as exc:
            verify_error = str(exc)

    ak_msg = "已还原" if res.get("authorized_keys") == "restored" else "已移除临时文件（原无公钥文件）"
    src_note = "，已自动回退本地加密备份" if res.get("source") == "local_fallback" else ""
    faillock_note = "，已清理 faillock 锁定计数" if res.get("faillock_reset") else ""
    status_line = f"阶段 3/3：恢复完成（公钥{ak_msg}{src_note}，密码恢复方式 {res.get('password_method')}{faillock_note}"
    status_line += "，原密码登录验证通过）" if verified else (f"，验证提示：{verify_error}）" if verify_error else "）")
    log(status_line)

    return {
        "original_password": original_password,
        "remote": res,
        "verified": verified,
        "verify_error": verify_error,
        "temp_key_path": temp_key_path,
    }
