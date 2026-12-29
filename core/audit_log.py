from datetime import datetime
import os
from pathlib import Path
import re
import sys
import threading

from core import storage

MAX_LOG_BYTES = 1 * 1024 * 1024  # 1 MiB per file
BACKUP_COUNT = 2  # monitor.log + .1 + .2 (at most ~3 MiB total)

_LOCK = threading.Lock()
_SHADOW_HASH_RE = re.compile(r"\$(?:1|2[aby]?|5|6|y)\$[^\s'\"`\\,;]+")
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


def _is_test_process():
    if "--smoke-test" in sys.argv[1:]:
        return True
    if getattr(sys, "frozen", False):
        return False
    if "pytest" in sys.modules:
        return True
    main_mod = sys.modules.get("__main__")
    main_file = str(getattr(main_mod, "__file__", "") or "").replace("\\", "/").lower()
    if main_file.endswith(("/unittest/__main__.py", "/unittest/main.py")):
        return True
    if os.path.basename(main_file).startswith("test_"):
        return True
    argv0 = os.path.basename(str(sys.argv[0] if sys.argv else "")).lower()
    if argv0 in ("pytest", "pytest.exe") or argv0.startswith("test_"):
        return True
    return False


def _logging_active(base_dir=None):
    if base_dir is not None:
        return True
    if _is_test_process() and os.environ.get("MONITOR_ENABLE_TEST_LOG") != "1":
        return False
    return True


def log_dir(base_dir=None):
    root = Path(base_dir) if base_dir is not None else storage.app_data_dir()
    return root / "logs"


def log_path(base_dir=None):
    return log_dir(base_dir) / "monitor.log"


def sanitize_text(text, redact_secrets=()):
    value = str(text or "")
    for secret in redact_secrets or ():
        if secret:
            value = value.replace(str(secret), "***")
    value = _PEM_BLOCK_RE.sub("[REDACTED PRIVATE KEY]", value)
    value = _SHADOW_HASH_RE.sub("$***", value)
    # Collapse multi-line messages to keep one audit entry per line
    value = " | ".join(part.strip() for part in value.splitlines() if part.strip())
    if len(value) > 1200:
        value = value[:1197] + "..."
    return value


def _rotate_if_needed(path, incoming_bytes):
    try:
        if not path.exists():
            return
        if path.stat().st_size + incoming_bytes <= MAX_LOG_BYTES:
            return
    except OSError:
        return
    for idx in range(BACKUP_COUNT, 0, -1):
        src = path.with_name(f"{path.name}.{idx - 1}") if idx > 1 else path
        dst = path.with_name(f"{path.name}.{idx}")
        if src.exists():
            try:
                os.replace(src, dst)
            except OSError:
                pass


def write(category, message, level="INFO", target=None, redact_secrets=(), base_dir=None):
    """Append a single redacted audit line with automatic size rotation. Never raises."""
    if not _logging_active(base_dir=base_dir):
        return False
    clean_level = str(level or "INFO").upper()
    if clean_level not in ("INFO", "WARN", "ERROR"):
        clean_level = "INFO"
    clean_cat = sanitize_text(category or "系统")
    clean_msg = sanitize_text(message, redact_secrets=redact_secrets)
    if not clean_msg:
        return False
    prefix_target = ""
    if target:
        if isinstance(target, (tuple, list)) and len(target) >= 2:
            ip, port = target[0], target[1]
            prefix_target = f"[{ip}]:{port} " if ":" in str(ip) else f"{ip}:{port} "
        else:
            prefix_target = f"{sanitize_text(target)} "
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{timestamp} [{clean_level}] [{clean_cat}] {prefix_target}{clean_msg}\n"
    encoded = line.encode("utf-8", errors="replace")

    target_path = log_path(base_dir)
    with _LOCK:
        try:
            target_path.parent.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                try:
                    os.chmod(target_path.parent, 0o700)
                except OSError:
                    pass
            _rotate_if_needed(target_path, len(encoded))
            existed = target_path.exists()
            with open(target_path, "ab") as stream:
                stream.write(encoded)
            if not existed and os.name != "nt":
                try:
                    os.chmod(target_path, 0o600)
                except OSError:
                    pass
            return True
        except OSError:
            return False


def _ordered_log_files(base_dir=None):
    current = log_path(base_dir)
    files = []
    for idx in range(BACKUP_COUNT, 0, -1):
        candidate = current.with_name(f"{current.name}.{idx}")
        if candidate.is_file():
            files.append(candidate)
    if current.is_file():
        files.append(current)
    return files


def read_recent(max_lines=500, level_filter=None, category_filter=None, base_dir=None):
    """Read up to max_lines recent log entries matching optional level/category filters."""
    with _LOCK:
        files = _ordered_log_files(base_dir)
        lines = []
        for path in files:
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines.extend(content.splitlines())

    if level_filter == "WARN_ERROR":
        lines = [line for line in lines if " [WARN] " in line or " [ERROR] " in line]
    elif level_filter in ("INFO", "WARN", "ERROR"):
        token = f" [{level_filter}] "
        lines = [line for line in lines if token in line]

    if category_filter and category_filter != "全部":
        token = f"] [{category_filter}] "
        lines = [line for line in lines if token in line]

    if max_lines and len(lines) > max_lines:
        lines = lines[-max_lines:]
    return lines


def total_size_bytes(base_dir=None):
    total = 0
    for path in _ordered_log_files(base_dir):
        try:
            total += path.stat().st_size
        except OSError:
            pass
    return total


def clear_logs(base_dir=None):
    with _LOCK:
        for path in _ordered_log_files(base_dir):
            try:
                path.unlink()
            except OSError:
                try:
                    path.write_text("", encoding="utf-8")
                except OSError:
                    pass
