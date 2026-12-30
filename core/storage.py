import base64
import ctypes
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

if os.name == "nt":
    from ctypes import wintypes

ALL_GROUP = "全部机器"
UNGROUPED_GROUP = "未分组"
RESERVED_GROUPS = {ALL_GROUP, UNGROUPED_GROUP}

_POSIX_MAGIC = b"MMGCM1"
_KEYCHAIN_SERVICE = "AscendMachineMonitor"
_KEYCHAIN_ACCOUNT = "master-key"
_POSIX_MASTER_KEY_CACHE = None


def normalize_groups(groups):
    if groups is None:
        return []
    if isinstance(groups, str):
        raw_items = re.split(r"[,，;；、\n]+", groups)
    else:
        raw_items = list(groups)
    result = []
    seen = set()
    for item in raw_items:
        if not isinstance(item, str):
            continue
        name = item.strip()
        if not name or name in RESERVED_GROUPS or name in seen:
            continue
        seen.add(name)
        result.append(name)
    return result


def group_sort_key(name):
    text = str(name or "").strip()
    if text == "常用":
        tier = 0
    elif text and not text[0].isdigit():
        tier = 1
    else:
        tier = 2
    tokens = []
    for part in re.split(r"(\d+)", text):
        if not part:
            continue
        if part.isdigit():
            tokens.append((0, int(part), len(part), part))
        else:
            tokens.append((1, part.lower(), part))
    return (tier, tokens, text)


if os.name == "nt":
    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def app_data_dir():
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "MachineMonitor"
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "MachineMonitor"
        return Path.home() / "AppData" / "Local" / "MachineMonitor"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "MachineMonitor"
    return Path.home() / ".config" / "MachineMonitor"


def _protect_windows(data, decrypt=False):
    buffer = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    result = Blob()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    function = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                         ctypes.POINTER(Blob)]
    function.restype = wintypes.BOOL
    if not function(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    kernel = ctypes.WinDLL("kernel32")
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        kernel.LocalFree(result.data)


class KeychainReadError(RuntimeError):
    """Raised when macOS Keychain cannot be read safely (locked/denied/timeout/corrupt)."""


def _read_macos_keychain_key():
    if sys.platform != "darwin":
        return None
    try:
        proc = subprocess.run(
            ["/usr/bin/security", "find-generic-password", "-s", _KEYCHAIN_SERVICE, "-a", _KEYCHAIN_ACCOUNT, "-w"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
        )
    except Exception as exc:
        raise KeychainReadError(f"读取 macOS 钥匙串主密钥超时或异常：{exc}") from exc
    if proc.returncode != 0:
        err = (proc.stderr or "").strip()
        if proc.returncode == 44 or "could not be found" in err.lower():
            return None
        raise KeychainReadError(
            f"无法读取 macOS 钥匙串主密钥（可能已锁定或未授权，退出码 {proc.returncode}）：{err or '未知错误'}"
        )
    secret = (proc.stdout or "").strip()
    try:
        raw = bytes.fromhex(secret)
        if len(raw) != 32:
            raise ValueError("密钥长度无效")
        return raw
    except ValueError as exc:
        raise KeychainReadError("macOS 钥匙串中的主密钥格式无效或已损坏") from exc


def _write_macos_keychain_key(raw_key):
    if sys.platform != "darwin":
        return False
    try:
        proc = subprocess.run(
            [
                "/usr/bin/security", "add-generic-password",
                "-s", _KEYCHAIN_SERVICE,
                "-a", _KEYCHAIN_ACCOUNT,
                "-l", "Ascend Machine Monitor Master Key",
                "-w", raw_key.hex(),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _master_key_file():
    return app_data_dir() / ".master.key"


def _load_or_create_posix_master_key(create=True):
    global _POSIX_MASTER_KEY_CACHE
    if _POSIX_MASTER_KEY_CACHE is not None:
        return _POSIX_MASTER_KEY_CACHE

    key = _read_macos_keychain_key()
    if key is not None:
        _POSIX_MASTER_KEY_CACHE = key
        return key

    key_file = _master_key_file()
    if key_file.is_file():
        try:
            raw = bytes.fromhex(key_file.read_text(encoding="utf-8").strip())
            if len(raw) == 32:
                _POSIX_MASTER_KEY_CACHE = raw
                return raw
            raise ValueError("密钥长度无效")
        except Exception as exc:
            raise KeychainReadError(f"本地主密钥文件已损坏，已阻止覆盖重建：{key_file}（{exc}）") from exc

    if not create:
        raise KeychainReadError(
            "未找到用于解密历史凭据的主密钥（macOS 钥匙串与本地密钥文件均不存在），已阻止生成新密钥覆盖原配置"
        )

    raw = os.urandom(32)
    if _write_macos_keychain_key(raw):
        _POSIX_MASTER_KEY_CACHE = raw
        return raw

    key_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(key_file.parent, 0o700)
    except OSError:
        pass
    descriptor, temporary = tempfile.mkstemp(dir=key_file.parent, prefix=".master.key.")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(raw.hex() + "\n")
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, key_file)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    _POSIX_MASTER_KEY_CACHE = raw
    return raw


def _protect_posix(data, decrypt=False):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _load_or_create_posix_master_key(create=not decrypt)
    aesgcm = AESGCM(key)
    if not decrypt:
        nonce = os.urandom(12)
        return _POSIX_MAGIC + nonce + aesgcm.encrypt(nonce, data, None)
    if not data.startswith(_POSIX_MAGIC) or len(data) < len(_POSIX_MAGIC) + 12 + 16:
        raise ValueError("加密凭据格式无效或已损坏")
    offset = len(_POSIX_MAGIC)
    nonce = data[offset:offset + 12]
    ciphertext = data[offset + 12:]
    return aesgcm.decrypt(nonce, ciphertext, None)


def protect(data, decrypt=False):
    if os.name == "nt":
        return _protect_windows(data, decrypt=decrypt)
    return _protect_posix(data, decrypt=decrypt)


def config_path():
    return app_data_dir() / "machines.json"


def groups_config_path():
    return app_data_dir() / "groups.json"


def _write_json_atomic(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    descriptor, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False)
        if os.name != "nt":
            try:
                os.chmod(temporary, 0o600)
            except OSError:
                pass
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def save_groups(defined_groups, active_group=ALL_GROUP, path=None):
    path = path or groups_config_path()
    groups = normalize_groups(defined_groups)
    active = active_group if isinstance(active_group, str) and active_group.strip() else ALL_GROUP
    if active not in RESERVED_GROUPS and active not in groups:
        active = ALL_GROUP
    _write_json_atomic(path, {"groups": groups, "active_group": active})


def load_groups(path=None):
    path = path or groups_config_path()
    if not path.exists():
        return {"groups": [], "active_group": ALL_GROUP}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"groups": [], "active_group": ALL_GROUP}
        groups = normalize_groups(data.get("groups", []))
        active = data.get("active_group", ALL_GROUP)
        if not isinstance(active, str) or (active not in RESERVED_GROUPS and active not in groups):
            active = ALL_GROUP
        return {"groups": groups, "active_group": active}
    except Exception:
        return {"groups": [], "active_group": ALL_GROUP}


def ui_prefs_path(path=None):
    return Path(path) if path is not None else (app_data_dir() / "ui_prefs.json")


def default_ui_prefs():
    return {
        "floating_enabled": False,
        "floating_dock": "taskbar" if os.name == "nt" else "float",
        "floating_x": None,
        "floating_y": None,
        "floating_alert": True,
        "floating_scope": "current",
        "close_to_tray": os.name == "nt",
    }


def load_ui_prefs(path=None):
    defaults = default_ui_prefs()
    target = ui_prefs_path(path)
    if not target.exists():
        return defaults
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return defaults
        out = dict(defaults)
        out["floating_enabled"] = bool(data.get("floating_enabled", False))
        dock = str(data.get("floating_dock") or defaults["floating_dock"])
        out["floating_dock"] = dock if dock in ("taskbar", "float") else defaults["floating_dock"]
        fx, fy = data.get("floating_x"), data.get("floating_y")
        out["floating_x"] = int(fx) if isinstance(fx, (int, float)) and not isinstance(fx, bool) else None
        out["floating_y"] = int(fy) if isinstance(fy, (int, float)) and not isinstance(fy, bool) else None
        out["floating_alert"] = bool(data.get("floating_alert", True))
        scope = str(data.get("floating_scope") or "current")
        out["floating_scope"] = scope if scope in ("current", "common") else "current"
        out["close_to_tray"] = bool(data.get("close_to_tray", defaults["close_to_tray"]))
        return out
    except Exception:
        return defaults


def save_ui_prefs(prefs, path=None):
    clean = default_ui_prefs()
    if isinstance(prefs, dict):
        clean["floating_enabled"] = bool(prefs.get("floating_enabled", False))
        dock = str(prefs.get("floating_dock") or clean["floating_dock"])
        clean["floating_dock"] = dock if dock in ("taskbar", "float") else clean["floating_dock"]
        fx, fy = prefs.get("floating_x"), prefs.get("floating_y")
        clean["floating_x"] = int(fx) if isinstance(fx, (int, float)) and not isinstance(fx, bool) else None
        clean["floating_y"] = int(fy) if isinstance(fy, (int, float)) and not isinstance(fy, bool) else None
        clean["floating_alert"] = bool(prefs.get("floating_alert", True))
        scope = str(prefs.get("floating_scope") or "current")
        clean["floating_scope"] = scope if scope in ("current", "common") else "current"
        clean["close_to_tray"] = bool(prefs.get("close_to_tray", clean["close_to_tray"]))
    _write_json_atomic(ui_prefs_path(path), clean)


def save(rows, path=None):
    path = path or config_path()
    data = []
    for row in rows:
        item = dict(target=row["target"], key=row["key"], paused=row.get("paused", False), failures=row.get("failures", 0),
                    proc_password_failed=row.get("proc_password_failed", False),
                    groups=normalize_groups(row.get("groups")),
                    password=base64.b64encode(protect(row["password"].encode())).decode())
        ssh_key_path = str(row.get("ssh_key_path") or "").strip()
        if ssh_key_path:
            item["ssh_key_path"] = ssh_key_path
            if row.get("auto_push_ssh_key"):
                item["auto_push_ssh_key"] = True
        if row.get("exclusive"):
            encoded = json.dumps(row["exclusive"], ensure_ascii=False).encode("utf-8")
            item["exclusive"] = base64.b64encode(protect(encoded)).decode()
        data.append(item)
    _write_json_atomic(path, data)


class PartialLoadError(RuntimeError):
    def __init__(self, message, rows=None, errors=None, backup_path=None):
        super().__init__(message)
        self.rows = list(rows or [])
        self.errors = list(errors or [])
        self.backup_path = backup_path


def backup_corrupt_config(path=None):
    source = Path(path) if path is not None else config_path()
    if not source.exists():
        return None
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_path = source.with_name(f"{source.name}.corrupt.{stamp}.bak")
    counter = 1
    while backup_path.exists():
        backup_path = source.with_name(f"{source.name}.corrupt.{stamp}.{counter}.bak")
        counter += 1
    shutil.copy2(source, backup_path)
    if os.name != "nt":
        try:
            os.chmod(backup_path, 0o600)
        except OSError:
            pass
    return backup_path


def _safe_backup_corrupt_config(path):
    try:
        return backup_corrupt_config(path)
    except Exception:
        return None


def load(path=None):
    path = Path(path) if path is not None else config_path()
    if not path.exists():
        return []
    import ipaddress

    try:
        raw_rows = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw_rows, list):
            raise ValueError("配置文件顶层格式必须为列表")
    except Exception as exc:
        backup_path = _safe_backup_corrupt_config(path)
        raise PartialLoadError(
            f"配置文件解析失败：{exc}",
            rows=[],
            errors=[(None, None, str(exc))],
            backup_path=backup_path,
        ) from exc

    loaded_rows = []
    errors = []
    for idx, raw_row in enumerate(raw_rows):
        target_hint = None
        try:
            if not isinstance(raw_row, dict):
                raise ValueError("记录格式不是对象")
            row = dict(raw_row)
            target = row["target"]
            if not isinstance(target, (list, tuple)) or len(target) != 3:
                raise ValueError("保存的机器地址格式无效")
            ip, port, user = target
            target_hint = f"{ip}:{port}"
            ipaddress.ip_address(ip)
            if not isinstance(port, int) or not 1 <= port <= 65535 or not isinstance(user, str):
                raise ValueError("保存的机器信息无效")
            if "key" not in row or (row["key"] is not None and not isinstance(row["key"], str)):
                raise ValueError("保存的主机指纹字段缺失或无效")
            row["target"] = (ip, port, user)
            row["password"] = protect(base64.b64decode(row["password"]), decrypt=True).decode()
            row["groups"] = normalize_groups(row.get("groups"))
            row["ssh_key_path"] = str(row.get("ssh_key_path") or "").strip()
            row["auto_push_ssh_key"] = bool(row.get("auto_push_ssh_key", False)) if row["ssh_key_path"] else False
            if row.get("exclusive"):
                decoded = protect(base64.b64decode(row["exclusive"]), decrypt=True).decode("utf-8")
                row["exclusive"] = json.loads(decoded)
            else:
                row["exclusive"] = None
            row.pop("sudo_mode", None)
            row.pop("sudo_password", None)
            row["paused"] = bool(row.get("paused", False))
            row["failures"] = max(0, int(row.get("failures", 0)))
            row["due"] = float("inf") if row["paused"] else 0
            loaded_rows.append(row)
        except Exception as exc:
            errors.append((idx, target_hint, str(exc)))

    if errors:
        backup_path = _safe_backup_corrupt_config(path)
        first_idx, first_hint, first_err = errors[0]
        label = first_hint or f"第 {first_idx + 1} 条"
        raise PartialLoadError(
            f"共 {len(errors)} / {len(raw_rows)} 条机器记录读取或解密失败（如 {label}：{first_err}）",
            rows=loaded_rows,
            errors=errors,
            backup_path=backup_path,
        )
    return loaded_rows
