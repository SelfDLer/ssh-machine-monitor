import base64
import hashlib
import os
import socket
import time

import paramiko

DEFAULT_KEEPALIVE_INTERVAL = 30
DEFAULT_CONNECT_RETRIES = 3
DEFAULT_RETRY_BASE_DELAY = 1.5


def host_key_fingerprint(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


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


def is_auth_timeout_error(exc):
    return "timeout" in str(exc or "").lower()


def is_transient_connect_error(exc):
    """Return True only for transient handshake/banner/timeout/drop errors safe to retry.

    Real authentication failures (wrong password / rejected key), host-key mismatches,
    passphrase-protected keys, and ConnectionRefusedError are NEVER retried.
    """
    if isinstance(exc, (ConnectionRefusedError, paramiko.PasswordRequiredException, paramiko.BadAuthenticationType)):
        return False
    if isinstance(exc, paramiko.AuthenticationException):
        return is_auth_timeout_error(exc)
    if isinstance(exc, (TimeoutError, socket.timeout, EOFError, ConnectionResetError, BrokenPipeError)):
        return True
    if isinstance(exc, paramiko.SSHException):
        low = str(exc or "").lower()
        return any(
            token in low
            for token in (
                "banner",
                "timeout",
                "timed out",
                "no existing session",
                "connection reset",
                "eof",
                "reading ssh protocol",
            )
        )
    return False


def is_transport_usable(transport):
    if transport is None:
        return False
    try:
        return bool(transport.is_active() and transport.is_authenticated())
    except Exception:
        return False


def is_dead_transport_error(exc, transport=None):
    if transport is not None and not is_transport_usable(transport):
        return True
    if isinstance(exc, (EOFError, ConnectionResetError, BrokenPipeError, paramiko.SSHException)):
        if isinstance(exc, (paramiko.AuthenticationException, paramiko.BadAuthenticationType)):
            return False
        return True
    if isinstance(exc, OSError) and not isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    return False


def close_session_pair(sock, transport):
    if transport is not None:
        try:
            transport.close()
        except Exception:
            pass
    if sock is not None:
        try:
            sock.close()
        except Exception:
            pass


def enable_keepalive(transport, interval=DEFAULT_KEEPALIVE_INTERVAL):
    setter = getattr(transport, "set_keepalive", None)
    if callable(setter) and interval:
        try:
            setter(interval)
        except Exception:
            pass


def load_private_key(key_path):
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


def authenticate_transport(transport, user, password, row=None, key_loader=None):
    info = (row or {}).get("exclusive") or {}
    is_locked = bool(info)
    skip_pubkey = (not is_locked) and bool(
        (row or {}).get("auto_push_ssh_key") or (row or {}).get("ssh_key_rejected")
    )
    key_path = None if skip_pubkey else preferred_auth_key_path(row)
    loader = key_loader or load_private_key
    if key_path:
        try:
            pkey = loader(key_path)
            transport.auth_publickey(user, pkey)
            if transport.is_authenticated():
                return "publickey"
        except paramiko.AuthenticationException as exc:
            if is_auth_timeout_error(exc):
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
            if is_auth_timeout_error(exc) or not transport.is_active():
                raise
        except (TimeoutError, socket.timeout, EOFError, OSError):
            raise
        except Exception:
            if not transport.is_active():
                raise
    transport.auth_password(user, password)
    return "password"


def _open_transport_once(row, password=None, key_path=None, prefer_row_key=False, key_loader=None):
    ip, port, user = row["target"]
    secret = row["password"] if password is None else password
    loader = key_loader or load_private_key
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
            actual = host_key_fingerprint(key)
            if not row.get("key") or actual != row["key"]:
                raise RuntimeError("主机指纹未确认或已改变")
            try:
                if key_path:
                    pkey = loader(key_path)
                    transport.auth_publickey(user, pkey)
                elif prefer_row_key:
                    authenticate_transport(transport, user, secret, row=row, key_loader=loader)
                else:
                    transport.auth_password(user, secret)
            except paramiko.AuthenticationException as exc:
                if is_auth_timeout_error(exc):
                    raise TimeoutError("SSH 认证响应超时（服务器高负载或 PAM 响应缓慢，非密码错误）") from exc
                raise
            except paramiko.SSHException as exc:
                if "no existing session" in str(exc).lower():
                    raise TimeoutError("SSH 会话在认证阶段被服务端提前断开（服务器高负载或 sshd 并发受限）") from exc
                raise
            if not transport.is_authenticated():
                raise RuntimeError("SSH 认证失败")
            enable_keepalive(transport)
            return sock, transport
        except Exception:
            transport.close()
            raise
    except Exception:
        sock.close()
        raise


def open_transport(
    row,
    password=None,
    key_path=None,
    prefer_row_key=False,
    key_loader=None,
    retries=DEFAULT_CONNECT_RETRIES,
    retry_delay=DEFAULT_RETRY_BASE_DELAY,
    on_retry=None,
):
    attempts = max(1, int(retries or 1))
    for attempt in range(1, attempts + 1):
        try:
            return _open_transport_once(
                row,
                password=password,
                key_path=key_path,
                prefer_row_key=prefer_row_key,
                key_loader=key_loader,
            )
        except Exception as exc:
            if attempt >= attempts or not is_transient_connect_error(exc):
                raise
            if on_retry is not None:
                try:
                    on_retry(attempt, attempts, exc)
                except Exception:
                    pass
            delay = max(0.0, float(retry_delay)) * attempt
            if delay > 0:
                time.sleep(delay)
