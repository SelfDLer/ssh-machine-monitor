import base64
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import re
import tempfile

ALL_GROUP = "全部机器"
UNGROUPED_GROUP = "未分组"
RESERVED_GROUPS = {ALL_GROUP, UNGROUPED_GROUP}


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


class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def protect(data, decrypt=False):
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


def config_path():
    return Path(os.environ["LOCALAPPDATA"]) / "MachineMonitor" / "machines.json"


def groups_config_path():
    return Path(os.environ["LOCALAPPDATA"]) / "MachineMonitor" / "groups.json"


def _write_json_atomic(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False)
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
