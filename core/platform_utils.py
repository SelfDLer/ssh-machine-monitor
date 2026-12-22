import ctypes
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

from core import storage

if os.name == "nt":
    from ctypes import wintypes

IS_WINDOWS = os.name == "nt"
IS_MACOS = sys.platform == "darwin"
UI_FONT = "Microsoft YaHei UI" if IS_WINDOWS else ("PingFang SC" if IS_MACOS else "Noto Sans CJK SC")
MONO_FONT = "Consolas" if IS_WINDOWS else ("Menlo" if IS_MACOS else "DejaVu Sans Mono")
TERMINAL_MENU_LABEL = "打开 PowerShell 登录" if IS_WINDOWS else "打开终端登录"

ERROR_ALREADY_EXISTS = 183
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
_CAFFEINATE_PROC = None


def acquire_single_instance_lock(name="Local\\AscendMachineMonitorSingleInstance"):
    if os.name != "nt":
        try:
            import fcntl
        except ImportError:
            return None
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", str(name or "instance")).strip("._") or "instance"
        try:
            lock_dir = storage.app_data_dir()
            lock_dir.mkdir(parents=True, exist_ok=True)
            lock_path = lock_dir / f".{safe_name}.lock"
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        except OSError:
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        except OSError:
            os.close(fd)
            return None
        return os.fdopen(fd, "r+")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.CreateMutexW(None, False, name)
    if not handle:
        return None
    if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(handle)
        return False
    return handle


def release_single_instance_lock(handle):
    if not handle:
        return
    if os.name != "nt":
        try:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass
        try:
            handle.close()
        except Exception:
            pass
        return
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(handle)
    except Exception:
        pass


def set_prevent_idle_sleep(enabled):
    global _CAFFEINATE_PROC
    if os.name != "nt":
        if sys.platform != "darwin":
            return False
        try:
            if enabled:
                if _CAFFEINATE_PROC is None or _CAFFEINATE_PROC.poll() is not None:
                    _CAFFEINATE_PROC = subprocess.Popen(
                        ["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                return True
            if _CAFFEINATE_PROC is not None:
                try:
                    _CAFFEINATE_PROC.terminate()
                    _CAFFEINATE_PROC.wait(timeout=2)
                except Exception:
                    try:
                        _CAFFEINATE_PROC.kill()
                    except Exception:
                        pass
                _CAFFEINATE_PROC = None
            return True
        except Exception:
            return False
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.SetThreadExecutionState.argtypes = [wintypes.DWORD]
        kernel32.SetThreadExecutionState.restype = wintypes.DWORD
        flags = (ES_CONTINUOUS | ES_SYSTEM_REQUIRED) if enabled else ES_CONTINUOUS
        return bool(kernel32.SetThreadExecutionState(flags))
    except Exception:
        return False


def open_directory(path):
    folder = Path(path)
    folder.mkdir(parents=True, exist_ok=True)
    if IS_WINDOWS:
        os.startfile(str(folder))
    elif IS_MACOS:
        subprocess.Popen(["open", str(folder)])
    else:
        subprocess.Popen(["xdg-open", str(folder)])


def format_ssh_command(target, key_path=None):
    ip, port, user = target
    parts = ["ssh"]
    if key_path:
        parts.extend(["-i", f'"{key_path}"'])
    if port != 22:
        parts.extend(["-p", str(port)])
    parts.append(f"{user}@{ip}")
    return " ".join(parts)


def build_powershell_ssh_command(target, key_path=None):
    ip, port, user = target
    ps_quote = lambda text: "'" + str(text).replace("'", "''") + "'"
    title = f"SSH {user}@{ip}" + (f":{port}" if port != 22 else "")
    ssh_args = ["ssh"]
    if key_path:
        ssh_args.extend(["-i", key_path])
    if port != 22:
        ssh_args.extend(["-p", str(port)])
    ssh_args.append(f"{user}@{ip}")
    ps_script = (
        f"$Host.UI.RawUI.WindowTitle = {ps_quote(title)}; "
        + "& " + " ".join(ps_quote(arg) for arg in ssh_args)
    )
    return ["powershell.exe", "-NoExit", "-Command", ps_script]


def build_terminal_ssh_command(target, key_path=None):
    ip, port, user = target
    ssh_parts = ["ssh"]
    if key_path:
        ssh_parts.extend(["-i", key_path])
    if port != 22:
        ssh_parts.extend(["-p", str(port)])
    ssh_parts.append(f"{user}@{ip}")
    ssh_cmd = " ".join(shlex.quote(part) for part in ssh_parts)
    return [
        "osascript",
        "-e", "on run argv",
        "-e", 'tell application "Terminal"',
        "-e", "activate",
        "-e", "do script (item 1 of argv)",
        "-e", "end tell",
        "-e", "end run",
        "--",
        ssh_cmd,
    ]
