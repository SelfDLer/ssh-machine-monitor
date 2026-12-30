import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
from datetime import datetime

import paramiko
from core import npu, ssh_transport
from core.exclusive_scripts import (
    build_apply_lock_command,
    build_cleanup_staged_backup_command,
    build_kick_ssh_command,
    build_preflight_check_command,
    build_restore_command,
    build_stage_backup_command,
)
from core.ssh_transport import (
    is_auth_timeout_error as _is_auth_timeout_error,
    load_private_key as _load_private_key,
    preferred_auth_key_path,
    start_ssh_client,
)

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
    "/", "/bin", "/boot", "/data", "/dev", "/etc", "/home", "/lib", "/lib64",
    "/media", "/mnt", "/mnt/share", "/opt", "/proc", "/root", "/root/.ssh",
    "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var", "/var/backups",
    "/var/tmp", "/workspace",
}


class RestoreVerificationError(RuntimeError):
    """Raised when remote restore already succeeded but post-restore login verification failed."""

    def __init__(self, message, remote=None, verify_error=None, original_password="", temp_key_path=None):
        super().__init__(message)
        self.remote = remote
        self.verify_error = verify_error
        self.original_password = original_password
        self.temp_key_path = temp_key_path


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


def default_keys_dir():
    from core import storage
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


def authenticate_transport(transport, user, password, row=None):
    return ssh_transport.authenticate_transport(
        transport, user, password, row=row, key_loader=_load_private_key
    )


def _open_transport(row, password=None, key_path=None, prefer_row_key=False, retries=None, on_retry=None):
    kwargs = dict(
        password=password,
        key_path=key_path,
        prefer_row_key=prefer_row_key,
        key_loader=_load_private_key,
    )
    if retries is not None:
        kwargs["retries"] = retries
    if on_retry is not None:
        kwargs["on_retry"] = on_retry
    return ssh_transport.open_transport(row, **kwargs)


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


def check_local_dpapi_ready():
    from core import storage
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


def preflight_check_machine(row, backup_dir=DEFAULT_BACKUP_DIR, kick_others=True, keep_same_ip=False, transport=None):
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
    cmd = build_preflight_check_command(
        target_user, clean_backup_dir, kick_others=kick_others, keep_same_ip=keep_same_ip
    )
    if ssh_transport.is_transport_usable(transport):
        try:
            raw = npu.execute(
                transport,
                cmd,
                timeout=25,
                label="独占锁定前置只读安全检查",
                elevation=row,
            )
            return json.loads(raw)
        except Exception as exc:
            if not ssh_transport.is_dead_transport_error(exc, transport):
                raise
    sock, fresh_transport = _open_transport(row, prefer_row_key=True)
    try:
        raw = npu.execute(
            fresh_transport,
            cmd,
            timeout=25,
            label="独占锁定前置只读安全检查",
            elevation=row,
        )
        return json.loads(raw)
    finally:
        ssh_transport.close_session_pair(sock, fresh_transport)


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
    transport=None,
):
    validate_temp_password(temp_password)
    normalized_keys = validate_public_keys(public_keys)
    clean_backup_dir = validate_backup_dir(backup_dir)
    if row.get("exclusive") and row["exclusive"].get("state") == "locked":
        raise RuntimeError("该机器本地已处于独占锁定状态，请先恢复解锁，避免覆盖原始备份")

    target_user = row["target"][2]
    log = on_output or (lambda _msg: None)
    owned_sock = None
    active_transport = None
    stage_cmd = build_stage_backup_command(target_user, clean_backup_dir)
    stage_raw = None
    if ssh_transport.is_transport_usable(transport):
        log("阶段 1/4：复用已建立的 SSH 长连接，备份原有公钥与密码哈希…")
        try:
            stage_raw = npu.execute(
                transport,
                stage_cmd,
                timeout=30,
                label="独占锁定（备份原始凭据）",
                elevation=row,
            )
            active_transport = transport
        except Exception as exc:
            if not ssh_transport.is_dead_transport_error(exc, transport):
                raise
            log("提示：复用连接已失效，正在重新建立 SSH 连接…")
    if active_transport is None:
        log("阶段 1/4：连接服务器并备份原有公钥与密码哈希…")
        owned_sock, active_transport = _open_transport(row, prefer_row_key=True)
    kicked = []
    kept_same_ip = []
    try:
        if stage_raw is None:
            stage_raw = npu.execute(
                active_transport,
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
            try:
                on_backup_ready(dict(backup_record))
            except Exception:
                try:
                    cleanup_cmd = build_cleanup_staged_backup_command(target_user, clean_backup_dir)
                    npu.execute(
                        active_transport,
                        cleanup_cmd,
                        timeout=15,
                        label="独占锁定（清理未应用的远端暂存备份）",
                        elevation=row,
                    )
                except Exception:
                    pass
                raise
        log(f"阶段 2/4：已将原公钥迁移备份至 {stage['remote_backup_dir']} 并落盘本地加密备份，正在写入新公钥并更改临时密码…")

        apply_cmd = build_apply_lock_command(
            target_user, clean_backup_dir, kick_others=False, keep_same_ip=False
        )
        pubkey_verified = None
        stage_desc = "替换密钥或更改临时密码失败"
        try:
            npu.execute(
                active_transport,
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
            stage_desc = "新凭据登录验证失败"
            verify_key_path = matched_auth_key if (matched_auth_key and os.path.isfile(matched_auth_key)) else None
            log(
                "阶段 3/4：正在使用新临时密码与本机私钥验证 SSH 登录（遇偶发握手超时将自动重试，通过后才踢掉其他连接）…"
                if verify_key_path
                else "阶段 3/4：正在使用新临时密码验证 SSH 登录（遇偶发握手超时将自动重试，通过后才踢掉其他连接）…"
            )
            verify_password_login(row, temp_password)
            if verify_key_path:
                try:
                    verify_pubkey_login(row, verify_key_path)
                    pubkey_verified = True
                except paramiko.PasswordRequiredException:
                    pubkey_verified = "passphrase_skipped"
                    log("提示：本机私钥受口令保护，已跳过自动免密验证（新临时密码登录验证已通过）。")
            backup_record["credentials_active"] = True
        except Exception as apply_or_verify_exc:
            log(f"警告：{stage_desc}（{apply_or_verify_exc}），正在通过原 SSH 通道自动回滚…")
            try:
                rollback_cmd = build_restore_command(target_user, clean_backup_dir)
                npu.execute(
                    active_transport,
                    rollback_cmd,
                    timeout=45,
                    label="独占锁定（自动回滚恢复）",
                    elevation=row,
                    stdin_payload=_build_fallback_payload(backup_record),
                    redact_secrets=(row["password"], temp_password, backup_record.get("shadow_hash", "")),
                )
            except Exception as rollback_exc:
                raise RuntimeError(
                    f"{stage_desc}（{apply_or_verify_exc}），且自动回滚未确认成功（{rollback_exc}）；"
                    "本地与远端备份均保留，请点击「一键恢复解锁」完成恢复"
                ) from rollback_exc
            if on_rollback:
                on_rollback()
            raise RuntimeError(
                f"{stage_desc}（{apply_or_verify_exc}），已自动回滚还原原始公钥与密码，未踢掉其他连接"
            ) from apply_or_verify_exc

        kick_error = None
        if kick_others:
            try:
                kick_cmd = build_kick_ssh_command(keep_same_ip=keep_same_ip)
                kick_raw = npu.execute(
                    active_transport,
                    kick_cmd,
                    timeout=30,
                    label="独占锁定（踢掉其他 SSH 连接）",
                    elevation=row,
                )
                kick_res = json.loads(kick_raw)
                kicked = kick_res.get("kicked", [])
                kept_same_ip = kick_res.get("kept_same_ip", [])
                failed_kicks = kick_res.get("failed_kicks") or []
                if failed_kicks:
                    kick_error = "部分 SSH 会话未能终止：" + "; ".join(
                        f"PID {item.get('pid')} ({item.get('error', '未知错误')})"
                        for item in failed_kicks
                    )
                    log(
                        f"警告：新公钥与临时密码已生效且验证通过，但{kick_error}；"
                        "已保留独占锁定状态与新凭据，请留意是否仍有旧会话在线。"
                    )
            except Exception as kick_exc:
                kick_error = str(kick_exc).strip() or type(kick_exc).__name__
                log(
                    f"警告：新公钥与临时密码已生效且验证通过，但踢出其他 SSH 连接失败（{kick_error}）；"
                    "已保留独占锁定状态与新凭据，请留意是否仍有旧会话在线。"
                )
    finally:
        if owned_sock is not None:
            ssh_transport.close_session_pair(owned_sock, active_transport)

    backup_record["state"] = "locked"
    backup_record["kicked_count"] = len(kicked)
    if kick_error:
        backup_record["kick_error"] = kick_error
    verify_desc = "新密码与私钥免密登录验证通过" if pubkey_verified is True else "新密码登录验证通过"
    if kick_error:
        summary = f"阶段 4/4：独占锁定已生效（{verify_desc}，但踢出其他 SSH 连接失败：{kick_error}）"
    else:
        summary = f"阶段 4/4：独占锁定完成（{verify_desc}，踢掉 {len(kicked)} 个其他 SSH 连接"
        if kept_same_ip:
            summary += f"，保留 {len(kept_same_ip)} 个同源 IP 连接"
        summary += "）"
    log(summary)

    return {
        "backup": backup_record,
        "kicked": kicked,
        "kept_same_ip": kept_same_ip,
        "kick_error": kick_error,
        "verified": True,
        "pubkey_verified": pubkey_verified,
        "verify_error": None,
    }


def restore_machine(row, on_output=None, transport=None):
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
    restore_cmd = build_restore_command(target_user, backup_root)
    fallback_payload = _build_fallback_payload(exclusive)
    redactions = (original_password, temp_password, row.get("password", ""), exclusive.get("shadow_hash", ""))

    res = None
    if ssh_transport.is_transport_usable(transport):
        log("阶段 1/3：复用已建立的 SSH 长连接准备恢复原始公钥与密码…")
        try:
            log("阶段 2/3：正在恢复原始 authorized_keys 与原始密码，并清理远端备份…")
            raw = npu.execute(
                transport,
                restore_cmd,
                timeout=45,
                label="恢复解锁（还原密钥与密码）",
                elevation=row,
                stdin_payload=fallback_payload,
                redact_secrets=redactions,
            )
            res = json.loads(raw)
        except Exception as exc:
            if not ssh_transport.is_dead_transport_error(exc, transport):
                raise
            log("提示：复用连接已失效，正在重新建立 SSH 连接以恢复…")

    if res is None:
        log("阶段 1/3：连接服务器准备恢复原始公钥与密码…")
        key_candidates = []
        row_ssh_key = str(row.get("ssh_key_path") or "").strip() or None
        for candidate in (temp_key_path, auth_key_path, row_ssh_key):
            if candidate and candidate not in key_candidates and os.path.isfile(candidate):
                key_candidates.append(candidate)

        password_candidates = []
        for candidate in (row.get("password"), temp_password, original_password):
            if candidate and candidate not in password_candidates:
                password_candidates.append(candidate)

        sock = fresh_transport = None
        last_error = None
        for kp in key_candidates:
            try:
                log("优先使用本机私钥连接恢复（避免受 pam_faillock 密码锁定影响）…")
                sock, fresh_transport = _open_transport(row, key_path=kp)
                break
            except Exception as exc:
                last_error = exc
        if fresh_transport is None:
            if key_candidates:
                log("本机私钥认证未通过，回退至密码连接恢复…")
            for secret in password_candidates:
                try:
                    sock, fresh_transport = _open_transport(row, password=secret)
                    break
                except Exception as exc:
                    last_error = exc
        if fresh_transport is None:
            raise RuntimeError(f"无法连接服务器以恢复：{last_error}")

        try:
            log("阶段 2/3：正在恢复原始 authorized_keys 与原始密码，并清理远端备份…")
            raw = npu.execute(
                fresh_transport,
                restore_cmd,
                timeout=45,
                label="恢复解锁（还原密钥与密码）",
                elevation=row,
                stdin_payload=fallback_payload,
                redact_secrets=redactions,
            )
            res = json.loads(raw)
        finally:
            ssh_transport.close_session_pair(sock, fresh_transport)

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
    if original_password and not verified:
        log(
            f"阶段 3/3：警告 — 远端恢复命令已执行（公钥{ak_msg}{src_note}，密码恢复方式 {res.get('password_method')}{faillock_note}），"
            f"但原密码登录验证失败（{verify_error}）；已保留本地独占记录与临时私钥，请排查后重试恢复。"
        )
        raise RestoreVerificationError(
            f"远端恢复命令已执行，但原密码登录验证失败（{verify_error}）；"
            "已保留本地独占备份与临时私钥以防失联，请先人工确认后再决定是否重试「一键恢复解锁」",
            remote=res,
            verify_error=verify_error,
            original_password=original_password,
            temp_key_path=temp_key_path,
        )
    status_line = f"阶段 3/3：恢复完成（公钥{ak_msg}{src_note}，密码恢复方式 {res.get('password_method')}{faillock_note}"
    status_line += "，原密码登录验证通过）" if verified else "）"
    log(status_line)

    return {
        "original_password": original_password,
        "remote": res,
        "verified": verified,
        "verify_error": verify_error,
        "temp_key_path": temp_key_path,
    }
