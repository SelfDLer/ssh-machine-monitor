import base64
import ctypes
import json
import os
from pathlib import Path
import re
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
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    secret = (proc.stdout or "").strip()
    try:
        raw = bytes.fromhex(secret)
        return raw if len(raw) == 32 else None
    except ValueError:
        return None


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
                "-U",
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


def _load_or_create_posix_master_key():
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
        except Exception:
            pass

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

    key = _load_or_create_posix_master_key()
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
        "minimize_to_tray": os.name == "nt",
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
        out["minimize_to_tray"] = bool(data.get("minimize_to_tray", defaults["minimize_to_tray"]))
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
        clean["minimize_to_tray"] = bool(prefs.get("minimize_to_tray", clean["minimize_to_tray"]))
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


def load(path=None):
    path = path or config_path()
    if not path.exists():
        return []
    rows = json.loads(path.read_text(encoding="utf-8"))
    for row in rows:
        ip, port, user = row["target"]
        import ipaddress
        ipaddress.ip_address(ip)
        if not isinstance(port, int) or not 1 <= port <= 65535 or not isinstance(user, str):
            raise ValueError("保存的机器信息无效")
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
    return rows
