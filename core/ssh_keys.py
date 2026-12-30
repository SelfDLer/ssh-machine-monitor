import base64
import getpass
import hashlib
import json
import os
import re
import shlex
import socket
import subprocess
import tempfile
from pathlib import Path

import paramiko

from core import exclusive, npu, ssh_transport

SUPPORTED_KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
)
SUPPORTED_KEY_TYPE_SET = set(SUPPORTED_KEY_TYPES)
KEY_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PRIVATE_KEY_HEADER_RE = re.compile(
    rb"-----BEGIN (?:OPENSSH|RSA|EC|DSA) PRIVATE KEY-----"
)


def default_ssh_dir():
    return Path.home() / ".ssh"


def key_fingerprint(key_blob):
    raw = base64.b64decode(key_blob.encode("ascii"), validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


def parse_authorized_key_line(line):
    """Parse an OpenSSH public key or authorized_keys line (including optional leading options).

    Returns a dict with key_type, key_blob, fingerprint, comment, options, raw,
    or None if the line is blank, a comment, or not a recognized SSH public key.
    """
    raw = (line or "").strip()
    if not raw or raw.startswith("#"):
        return None
    # Split respecting quoted option strings (e.g. command="foo bar",from="1.2.3.4" ssh-ed25519 AAAA... comment)
    tokens = []
    idx = 0
    length = len(raw)
    while idx < length:
        while idx < length and raw[idx] in " \t":
            idx += 1
        if idx >= length:
            break
        start = idx
        in_quote = False
        while idx < length:
            ch = raw[idx]
            if ch == "\\" and in_quote and idx + 1 < length:
                idx += 2
                continue
            if ch == '"':
                in_quote = not in_quote
                idx += 1
                continue
            if not in_quote and ch in " \t":
                break
            idx += 1
        tokens.append((start, idx, raw[start:idx]))
    if len(tokens) < 2:
        return None

    type_pos = None
    for i, (_s, _e, tok) in enumerate(tokens):
        if tok in SUPPORTED_KEY_TYPE_SET and i + 1 < len(tokens):
            type_pos = i
            break
    if type_pos is None:
        return None

    key_type = tokens[type_pos][2]
    key_blob = tokens[type_pos + 1][2]
    try:
        fp = key_fingerprint(key_blob)
    except Exception:
        return None

    options = raw[:tokens[type_pos][0]].strip() if type_pos > 0 else ""
    comment = raw[tokens[type_pos + 1][1]:].strip() if type_pos + 1 < len(tokens) else ""
    return {
        "key_type": key_type,
        "key_blob": key_blob,
        "fingerprint": fp,
        "comment": comment,
        "options": options,
        "raw": raw,
    }


def _pubkey_from_pkey(pkey):
    key_type = pkey.get_name()
    key_blob = pkey.get_base64()
    fp = key_fingerprint(key_blob)
    return key_type, key_blob, fp


def validate_private_key_file(path):
    """Validate that a local private key file exists, is readable, and is usable without passphrase."""
    cleaned = str(path or "").strip()
    if not cleaned:
        return {"ok": False, "encrypted": False, "error": "未指定私钥路径"}
    file_path = Path(cleaned)
    if not file_path.is_file():
        return {"ok": False, "encrypted": False, "error": f"找不到私钥文件：{cleaned}"}
    if file_path.suffix.lower() == ".pub":
        return {"ok": False, "encrypted": False, "error": "选择的是 .pub 公钥文件，请选择对应的私钥文件（不含 .pub 后缀）"}
    try:
        pkey = exclusive._load_private_key(str(file_path))
    except paramiko.PasswordRequiredException:
        return {
            "ok": False,
            "encrypted": True,
            "error": "该私钥设置了口令保护（passphrase），后台免密监控无法自动解锁；请换用无口令私钥或留空使用密码。",
        }
    except Exception as exc:
        return {"ok": False, "encrypted": False, "error": f"私钥文件无法解析：{exc}"}

    key_type, key_blob, fp = _pubkey_from_pkey(pkey)
    pub_candidate = Path(str(file_path) + ".pub")
    comment = ""
    pub_path = None
    if pub_candidate.is_file():
        try:
            parsed = parse_authorized_key_line(pub_candidate.read_text(encoding="utf-8").splitlines()[0])
            if parsed and parsed["key_type"] == key_type and parsed["key_blob"] == key_blob:
                comment = parsed["comment"]
                pub_path = str(pub_candidate)
        except Exception:
            pass
    pubkey_line = f"{key_type} {key_blob}" + (f" {comment}" if comment else "")
    return {
        "ok": True,
        "encrypted": False,
        "private_key_path": str(file_path),
        "pub_path": pub_path,
        "key_type": key_type,
        "key_blob": key_blob,
        "fingerprint": fp,
        "comment": comment,
        "pubkey_line": pubkey_line,
    }


def list_local_keys(ssh_dir=None):
    """Discover local SSH keys in ~/.ssh (both .pub files and standalone private keys)."""
    directory = Path(ssh_dir) if ssh_dir else default_ssh_dir()
    try:
        if not directory.is_dir():
            return []
        pub_files = list(directory.glob("*.pub"))
        all_entries = list(directory.iterdir())
    except OSError:
        return []
    priority = ("id_ed25519", "id_ecdsa", "id_rsa")

    def sort_key(name):
        stem = name[:-4].lower() if name.lower().endswith(".pub") else name.lower()
        if stem in priority:
            return (0, priority.index(stem), name.lower())
        if "remote" in stem or "server" in stem or "cluster" in stem or "monitor" in stem:
            return (1, 0, name.lower())
        if stem.startswith("id_") and "git" not in stem:
            return (2, 0, name.lower())
        if stem.startswith("id_"):
            return (3, 0, name.lower())
        return (4, 0, name.lower())

    records = []
    seen_private = set()
    seen_pub = set()

    for pub_file in sorted(pub_files, key=lambda p: sort_key(p.name)):
        if not pub_file.is_file():
            continue
        try:
            text = pub_file.read_text(encoding="utf-8").strip()
            lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            if not lines:
                continue
            parsed = parse_authorized_key_line(lines[0])
            if not parsed:
                continue
        except Exception:
            continue

        priv_candidate = pub_file.with_suffix("")
        priv_path = str(priv_candidate) if priv_candidate.is_file() else None
        encrypted = False
        usable_private = False
        if priv_path:
            check = validate_private_key_file(priv_path)
            encrypted = bool(check.get("encrypted"))
            usable_private = bool(check.get("ok"))
            seen_private.add(os.path.normcase(os.path.abspath(priv_path)))
        seen_pub.add(os.path.normcase(os.path.abspath(str(pub_file))))
        records.append({
            "name": priv_candidate.name if priv_path else pub_file.name,
            "pub_name": pub_file.name,
            "pub_path": str(pub_file),
            "private_key_path": priv_path,
            "usable_private": usable_private,
            "encrypted": encrypted,
            "key_type": parsed["key_type"],
            "key_blob": parsed["key_blob"],
            "fingerprint": parsed["fingerprint"],
            "comment": parsed["comment"],
            "content": f"{parsed['key_type']} {parsed['key_blob']}" + (f" {parsed['comment']}" if parsed["comment"] else ""),
        })

    # Also detect standalone private keys without a matching .pub file.
    skip_names = {"known_hosts", "known_hosts.old", "config", "authorized_keys", "authorized_keys2", "environment"}
    for candidate in sorted(all_entries, key=lambda p: sort_key(p.name)):
        if not candidate.is_file():
            continue
        if candidate.name.lower() in skip_names or candidate.suffix.lower() == ".pub":
            continue
        norm = os.path.normcase(os.path.abspath(str(candidate)))
        if norm in seen_private:
            continue
        try:
            head = candidate.read_bytes()[:128]
        except OSError:
            continue
        if not PRIVATE_KEY_HEADER_RE.search(head):
            continue
        check = validate_private_key_file(str(candidate))
        if check.get("ok"):
            records.append({
                "name": candidate.name,
                "pub_name": f"{candidate.name} (仅私钥)",
                "pub_path": None,
                "private_key_path": str(candidate),
                "usable_private": True,
                "encrypted": False,
                "key_type": check["key_type"],
                "key_blob": check["key_blob"],
                "fingerprint": check["fingerprint"],
                "comment": check["comment"],
                "content": check["pubkey_line"],
            })
        elif check.get("encrypted"):
            records.append({
                "name": candidate.name,
                "pub_name": f"{candidate.name} (带口令)",
                "pub_path": None,
                "private_key_path": str(candidate),
                "usable_private": False,
                "encrypted": True,
                "key_type": "",
                "key_blob": "",
                "fingerprint": "",
                "comment": "",
                "content": "",
            })

    records.sort(key=lambda item: sort_key(item["name"]))
    return records


def generate_local_keypair(name, ssh_dir=None, comment=None):
    """Generate a new Ed25519 keypair under ~/.ssh without overwriting existing files."""
    clean_name = str(name or "").strip()
    if not clean_name or not KEY_FILENAME_RE.fullmatch(clean_name) or clean_name.lower().endswith(".pub"):
        raise ValueError("密钥名称仅支持字母、数字、点、下划线和连字符（1–64 字符，且不能以 .pub 结尾）")
    target_dir = Path(ssh_dir) if ssh_dir else default_ssh_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    priv_path = target_dir / clean_name
    pub_path = target_dir / f"{clean_name}.pub"
    if priv_path.exists() or pub_path.exists():
        raise FileExistsError(f"密钥文件已存在：{priv_path}（请换一个名称以避免覆盖已有密钥）")

    label = (comment or "").strip()
    if not label:
        try:
            label = f"{getpass.getuser()}@{socket.gethostname()}"
        except Exception:
            label = clean_name
    private_pem, public_line, fp = exclusive.generate_temp_keypair(label=label)

    # Write private key atomically with restricted permissions
    saved_priv = exclusive.save_temp_private_key(private_pem, directory=target_dir, name=clean_name)
    descriptor, tmp_pub = tempfile.mkstemp(dir=target_dir, prefix=f".{clean_name}.pub.")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(public_line + "\n")
        os.replace(tmp_pub, pub_path)
    finally:
        if os.path.exists(tmp_pub):
            os.unlink(tmp_pub)
    if os.name != "nt":
        try:
            os.chmod(pub_path, 0o644)
        except OSError:
            pass

    parsed = parse_authorized_key_line(public_line)
    return {
        "name": clean_name,
        "private_key_path": saved_priv,
        "pub_path": str(pub_path),
        "public_key": public_line,
        "key_type": parsed["key_type"],
        "key_blob": parsed["key_blob"],
        "fingerprint": fp,
        "comment": parsed["comment"],
    }


def build_scan_authorized_keys_command(target_user):
    script = r"""
import base64, hashlib, json, os, pwd, shutil, stat, subprocess, sys

target_user = TARGET_USER
SUPPORTED = {
    "ssh-ed25519", "ssh-rsa",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
}

try:
    pw = pwd.getpwnam(target_user)
except KeyError:
    sys.stderr.write(f"目标用户不存在: {target_user}\n")
    sys.exit(2)

ak_path = os.path.join(pw.pw_dir, ".ssh", "authorized_keys")
entries = []
exists = os.path.isfile(ak_path)
mode = None

def parse_line(raw):
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    tokens = []
    i, n = 0, len(s)
    while i < n:
        while i < n and s[i] in " \t":
            i += 1
        if i >= n:
            break
        start = i
        in_q = False
        while i < n:
            ch = s[i]
            if ch == "\\" and in_q and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_q = not in_q
                i += 1
                continue
            if not in_q and ch in " \t":
                break
            i += 1
        tokens.append((start, i, s[start:i]))
    type_pos = None
    for idx, (_a, _b, tok) in enumerate(tokens):
        if tok in SUPPORTED and idx + 1 < len(tokens):
            type_pos = idx
            break
    if type_pos is None:
        return None
    ktype = tokens[type_pos][2]
    kblob = tokens[type_pos + 1][2]
    try:
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(kblob.encode("ascii"), validate=True)).digest()).decode("ascii").rstrip("=")
    except Exception:
        return None
    options = s[:tokens[type_pos][0]].strip() if type_pos > 0 else ""
    comment = s[tokens[type_pos + 1][1]:].strip() if type_pos + 1 < len(tokens) else ""
    return {
        "key_type": ktype,
        "key_blob": kblob,
        "fingerprint": fp,
        "comment": comment,
        "options": options,
    }

if exists:
    try:
        mode = oct(stat.S_IMODE(os.stat(ak_path).st_mode))
    except OSError:
        pass
    with open(ak_path, "r", encoding="utf-8", errors="replace") as stream:
        for line_no, line in enumerate(stream, 1):
            parsed = parse_line(line)
            if parsed:
                parsed["line_no"] = line_no
                entries.append(parsed)

pubkey_auth_disabled = False
sshd_bin = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
if sshd_bin and os.access(sshd_bin, os.X_OK):
    try:
        proc = subprocess.run([sshd_bin, "-T"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
        if proc.returncode == 0:
            for raw_l in proc.stdout.decode("utf-8", errors="replace").splitlines():
                parts = raw_l.strip().split(None, 1)
                if len(parts) == 2 and parts[0].lower() == "pubkeyauthentication" and parts[1].strip().lower() == "no":
                    pubkey_auth_disabled = True
    except Exception:
        pass

print(json.dumps({
    "ok": True,
    "path": ak_path,
    "exists": exists,
    "mode": mode,
    "pubkey_auth_disabled": pubkey_auth_disabled,
    "entries": entries,
}, ensure_ascii=False))
""".replace("TARGET_USER", repr(target_user))
    return "python3 -c " + shlex.quote(script)


def build_modify_authorized_keys_command(target_user):
    script = r"""
import base64, hashlib, json, os, pwd, shutil, stat, subprocess, sys, tempfile

target_user = TARGET_USER
SUPPORTED = {
    "ssh-ed25519", "ssh-rsa",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
}

def parse_line(raw):
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    tokens = []
    i, n = 0, len(s)
    while i < n:
        while i < n and s[i] in " \t":
            i += 1
        if i >= n:
            break
        start = i
        in_q = False
        while i < n:
            ch = s[i]
            if ch == "\\" and in_q and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_q = not in_q
                i += 1
                continue
            if not in_q and ch in " \t":
                break
            i += 1
        tokens.append((start, i, s[start:i]))
    type_pos = None
    for idx, (_a, _b, tok) in enumerate(tokens):
        if tok in SUPPORTED and idx + 1 < len(tokens):
            type_pos = idx
            break
    if type_pos is None:
        return None
    ktype = tokens[type_pos][2]
    kblob = tokens[type_pos + 1][2]
    try:
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(kblob.encode("ascii"), validate=True)).digest()).decode("ascii").rstrip("=")
    except Exception:
        return None
    return (ktype, kblob, fp)

try:
    payload = json.loads(sys.stdin.read() or "{}")
    if isinstance(payload, str):
        payload = json.loads(payload)
except Exception as exc:
    sys.stderr.write(f"无效的公钥操作载荷: {exc}\n")
    sys.exit(2)

add_keys = payload.get("add_keys") or []
remove_pairs = {(item[0], item[1]) for item in (payload.get("remove_identities") or []) if isinstance(item, (list, tuple)) and len(item) == 2}

try:
    pw = pwd.getpwnam(target_user)
except KeyError:
    sys.stderr.write(f"目标用户不存在: {target_user}\n")
    sys.exit(2)

ssh_dir = os.path.join(pw.pw_dir, ".ssh")
ak_path = os.path.join(ssh_dir, "authorized_keys")
if not os.path.isdir(ssh_dir):
    os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
if os.geteuid() == 0:
    os.chown(ssh_dir, pw.pw_uid, pw.pw_gid)
os.chmod(ssh_dir, 0o700)

existing_lines = []
if os.path.isfile(ak_path):
    with open(ak_path, "r", encoding="utf-8", errors="replace") as stream:
        existing_lines = stream.read().splitlines()

kept_lines = []
removed = []
remaining_identities = set()
for line in existing_lines:
    parsed = parse_line(line)
    if parsed is not None:
        ident = (parsed[0], parsed[1])
        if ident in remove_pairs:
            removed.append(parsed[2])
            continue
        remaining_identities.add(ident)
    kept_lines.append(line)

added = []
already_present = []
for raw_key in add_keys:
    clean_key = (raw_key or "").strip()
    parsed = parse_line(clean_key)
    if parsed is None:
        sys.stderr.write("包含无效的 SSH 公钥行\n")
        sys.exit(2)
    ident = (parsed[0], parsed[1])
    if ident in remaining_identities:
        already_present.append(parsed[2])
        continue
    kept_lines.append(clean_key)
    remaining_identities.add(ident)
    added.append(parsed[2])

content = ("\n".join(kept_lines) + "\n") if kept_lines else ""
fd, tmp_path = tempfile.mkstemp(dir=ssh_dir, prefix=".authorized_keys.tmp.")
try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
        out.write(content)
        out.flush()
        os.fsync(out.fileno())
    if os.geteuid() == 0:
        os.chown(tmp_path, pw.pw_uid, pw.pw_gid)
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, ak_path)
finally:
    if os.path.exists(tmp_path):
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

restorecon = shutil.which("restorecon")
if restorecon:
    try:
        subprocess.run([restorecon, "-R", ssh_dir], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    except Exception:
        pass

print(json.dumps({
    "ok": True,
    "path": ak_path,
    "added": added,
    "already_present": already_present,
    "removed": removed,
    "total_keys": len(remaining_identities),
}, ensure_ascii=False))
""".replace("TARGET_USER", repr(target_user))
    return "python3 -c " + shlex.quote(script)


def scan_remote_authorized_keys(row, local_keys=None, transport=None):
    """Read-only scan of remote ~/.ssh/authorized_keys matched against local ~/.ssh keys."""
    if not row.get("key"):
        raise RuntimeError("主机指纹尚未确认，请先在主界面完成首次连接并确认指纹")
    keys = list_local_keys() if local_keys is None else list(local_keys)
    by_identity = {}
    for item in keys:
        if item.get("key_type") and item.get("key_blob"):
            by_identity.setdefault((item["key_type"], item["key_blob"]), []).append(item)

    target_user = row["target"][2]
    exec_ctx = {"password": row.get("password", "")}
    cmd = build_scan_authorized_keys_command(target_user)
    data = None
    if ssh_transport.is_transport_usable(transport):
        try:
            raw = npu.execute(transport, cmd, timeout=25, label="扫描远端公钥", elevation=exec_ctx)
            data = json.loads(raw)
        except Exception as exc:
            if not ssh_transport.is_dead_transport_error(exc, transport):
                raise
    if data is None:
        sock, fresh_transport = exclusive._open_transport(row, prefer_row_key=True)
        try:
            raw = npu.execute(fresh_transport, cmd, timeout=25, label="扫描远端公钥", elevation=exec_ctx)
            data = json.loads(raw)
        finally:
            ssh_transport.close_session_pair(sock, fresh_transport)

    entries = []
    matched_local = []
    seen_local_priv = set()
    for entry in data.get("entries", []):
        ident = (entry["key_type"], entry["key_blob"])
        matches = list(by_identity.get(ident, ()))
        enriched = dict(entry)
        enriched["local_matches"] = matches
        enriched["is_local"] = bool(matches)
        entries.append(enriched)
        for m in matches:
            priv = m.get("private_key_path")
            if priv and m.get("usable_private") and priv not in seen_local_priv:
                seen_local_priv.add(priv)
                matched_local.append({
                    "name": m["name"],
                    "private_key_path": priv,
                    "fingerprint": m["fingerprint"],
                    "comment": entry.get("comment") or m.get("comment") or "",
                    "line_no": entry["line_no"],
                })

    return {
        "path": data.get("path", ""),
        "exists": bool(data.get("exists")),
        "mode": data.get("mode"),
        "pubkey_auth_disabled": bool(data.get("pubkey_auth_disabled")),
        "entries": entries,
        "matched_local_keys": matched_local,
    }


def apply_authorized_keys_change(
    row,
    add_keys=(),
    remove_identities=(),
    verify_new_key_path=None,
    on_output=None,
    transport=None,
    allow_unverified_replace=False,
):
    """Safely append and/or replace targeted keys in remote ~/.ssh/authorized_keys.

    Safety invariants:
    - Refuses locked machines so changes aren't silently wiped on exclusive restore.
    - Preserves all unselected keys byte-for-byte.
    - When both adding and removing (replace), writes & verifies the new key BEFORE removing old keys.
    """
    if row.get("exclusive"):
        raise RuntimeError("该机器当前处于独占锁定或待恢复状态，请先执行「一键恢复解锁」后再永久添加或替换公钥")
    if not row.get("key"):
        raise RuntimeError("主机指纹尚未确认，请先在主界面完成首次连接并确认指纹")

    normalized_add = []
    add_identity_set = set()
    for raw in add_keys:
        if not raw or not str(raw).strip():
            continue
        cleaned_block = exclusive.validate_public_keys(str(raw))
        for line in cleaned_block.splitlines():
            parsed = parse_authorized_key_line(line)
            if not parsed:
                raise ValueError("公钥格式无效")
            ident = (parsed["key_type"], parsed["key_blob"])
            if ident not in add_identity_set:
                add_identity_set.add(ident)
                normalized_add.append(line)

    clean_remove = []
    seen_rem = set()
    for item in remove_identities:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        pair = (str(item[0]), str(item[1]))
        if pair in add_identity_set:
            continue
        if pair not in seen_rem:
            seen_rem.add(pair)
            clean_remove.append([pair[0], pair[1]])

    if not normalized_add and not clean_remove:
        raise ValueError("没有需要添加或移除的公钥变更（新公钥与勾选的旧公钥相同，或未选择任何操作）")

    if normalized_add and clean_remove and not allow_unverified_replace:
        if not verify_new_key_path or not os.path.isfile(verify_new_key_path):
            raise RuntimeError(
                "替换公钥（同时追加新公钥并移除旧公钥）需要可用的本机配套私钥，以便先验证新公钥可免密登录；"
                "当前缺少可用私钥，已中止操作以防删除旧公钥后失联"
            )
        priv_check = validate_private_key_file(verify_new_key_path)
        if not priv_check.get("ok"):
            raise RuntimeError(
                f"替换公钥时提供的本机私钥不可用（{priv_check.get('error') or '无法解析'}），"
                "无法验证新公钥可免密登录，已中止操作以防删除旧公钥后失联"
            )
        priv_identity = (priv_check["key_type"], priv_check["key_blob"])
        if priv_identity not in add_identity_set:
            raise RuntimeError(
                "替换公钥时提供的本机私钥与待添加的新公钥不配对，无法验证新公钥可免密登录，已中止操作以防删除旧公钥后失联"
            )

    log = on_output or (lambda _msg: None)
    target_user = row["target"][2]
    cmd = build_modify_authorized_keys_command(target_user)
    added = []
    already_present = []
    removed = []
    verified = False
    verify_error = None
    total_keys = 0

    exec_ctx = {"password": row.get("password", "")}
    owned_sock = None
    active_transport = transport if ssh_transport.is_transport_usable(transport) else None
    if active_transport is None:
        owned_sock, active_transport = exclusive._open_transport(row, prefer_row_key=True)
    try:
        if normalized_add:
            log("阶段 1：正在安全追加新公钥（自动去重，不覆盖他人公钥）…")
            payload = {"add_keys": normalized_add, "remove_identities": []}
            try:
                raw = npu.execute(active_transport, cmd, timeout=30, label="写入公钥", elevation=exec_ctx, stdin_payload=payload)
            except Exception as exc:
                if owned_sock is not None or not ssh_transport.is_dead_transport_error(exc, active_transport):
                    raise
                owned_sock, active_transport = exclusive._open_transport(row, prefer_row_key=True)
                raw = npu.execute(active_transport, cmd, timeout=30, label="写入公钥", elevation=exec_ctx, stdin_payload=payload)
            res1 = json.loads(raw)
            added = list(res1.get("added") or [])
            already_present = list(res1.get("already_present") or [])
            total_keys = int(res1.get("total_keys") or 0)

            if verify_new_key_path and os.path.isfile(verify_new_key_path):
                log("阶段 2：正在使用配套本地私钥验证免密登录…")
                try:
                    exclusive.verify_pubkey_login(row, verify_new_key_path)
                    verified = True
                except Exception as exc:
                    verify_error = str(exc)
                    if clean_remove:
                        raise RuntimeError(
                            f"新公钥已写入但免密登录验证未通过（{verify_error}），已中止删除旧公钥以确保访问安全"
                        )
            elif clean_remove and not allow_unverified_replace:
                raise RuntimeError(
                    "新公钥已安全追加，但无法定位配套本地私钥完成免密登录验证，已中止删除旧公钥以确保访问安全"
                )

        if clean_remove:
            step_label = "阶段 3：新公钥验证通过，正在精准移除勾选的旧公钥…" if normalized_add else "正在精准移除勾选的旧公钥…"
            log(step_label)
            payload2 = {"add_keys": [], "remove_identities": clean_remove}
            try:
                raw2 = npu.execute(active_transport, cmd, timeout=30, label="移除旧公钥", elevation=exec_ctx, stdin_payload=payload2)
            except Exception as exc:
                if normalized_add or owned_sock is not None or not ssh_transport.is_dead_transport_error(exc, active_transport):
                    raise
                owned_sock, active_transport = exclusive._open_transport(row, prefer_row_key=True)
                raw2 = npu.execute(active_transport, cmd, timeout=30, label="移除旧公钥", elevation=exec_ctx, stdin_payload=payload2)
            res2 = json.loads(raw2)
            removed = list(res2.get("removed") or [])
            total_keys = int(res2.get("total_keys") or 0)
    finally:
        if owned_sock is not None:
            ssh_transport.close_session_pair(owned_sock, active_transport)

    return {
        "ok": True,
        "added": added,
        "already_present": already_present,
        "removed": removed,
        "verified": verified,
        "verify_error": verify_error,
        "total_keys": total_keys,
    }


def push_key_on_transport(transport, target_user, private_key_path, elevation=None):
    """Safely append the matching public key of private_key_path over an already-authenticated transport.

    Deduplicates by (key_type, key_blob), preserves all existing keys byte-for-byte,
    maintains 0700/0600 permissions and SELinux context, and uses MTU-safe chunked delivery.
    """
    check = validate_private_key_file(private_key_path)
    if not check.get("ok"):
        raise RuntimeError(check.get("error", "私钥文件不可用"))
    pubkey_line = check["pubkey_line"]
    cmd = build_modify_authorized_keys_command(target_user)
    payload = {"add_keys": [pubkey_line], "remove_identities": []}
    exec_ctx = {"password": (elevation or {}).get("password", "")}
    raw = npu.execute(
        transport,
        cmd,
        timeout=30,
        label="自动推送公钥",
        elevation=exec_ctx,
        stdin_payload=payload,
    )
    res = json.loads(raw)
    return {
        "ok": True,
        "added": list(res.get("added") or []),
        "already_present": list(res.get("already_present") or []),
        "total_keys": int(res.get("total_keys") or 0),
        "fingerprint": check["fingerprint"],
    }
