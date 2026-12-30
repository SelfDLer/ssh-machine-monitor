import base64
import gc
import json
import runpy
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from core import exclusive, npu, storage

SAMPLE_PUBKEY = "ssh-ed25519 " + base64.b64encode(b"0" * 32).decode() + " me@laptop"


class ExclusiveValidationTests(unittest.TestCase):
    def test_password_generation_and_validation(self):
        pw = exclusive.generate_temp_password(20)
        self.assertEqual(len(pw), 20)
        self.assertEqual(exclusive.validate_temp_password(pw), pw)
        for bad in ("", "123", "abc\ndef", "bad\x00pass"):
            with self.assertRaises(ValueError):
                exclusive.validate_temp_password(bad)

    def test_public_key_validation(self):
        normalized = exclusive.validate_public_keys(f"# comment\n\n{SAMPLE_PUBKEY}\n")
        self.assertEqual(normalized, SAMPLE_PUBKEY + "\n")
        for bad in ("", "# only comment", "ssh-ed25519 not_base64!!!", "invalid-type AAAA", f"{SAMPLE_PUBKEY}\x07"):
            with self.assertRaises(ValueError):
                exclusive.validate_public_keys(bad)

    def test_backup_dir_validation(self):
        self.assertEqual(
            exclusive.validate_backup_dir("/var/backups/ssh-monitor-exclusive/"),
            "/var/backups/ssh-monitor-exclusive",
        )
        for bad in ("relative/path", "/", "/root", "/root/.ssh", "/etc", "/tmp/../etc/bak", "/var/bak;rm -rf /"):
            with self.assertRaises(ValueError):
                exclusive.validate_backup_dir(bad)

    def test_schedule_restore_time_parsing_and_formatting(self):
        from datetime import datetime, timezone, timedelta

        tz = timezone(timedelta(hours=8))
        now = datetime(2026, 12, 20, 10, 30, 0, tzinfo=tz)

        iso_same_day = exclusive.parse_restore_time(2026, 12, 20, 14, 5, now=now)
        self.assertEqual(iso_same_day, "2026-12-20T14:05:00+08:00")
        self.assertEqual(exclusive.format_restore_time_short(iso_same_day, now=now), "14:05")
        self.assertEqual(exclusive.format_restore_time_full(iso_same_day, tz=tz), "2026-12-20 14:05:00")
        self.assertEqual(exclusive.format_restore_time_full(iso_same_day, tz=timezone.utc), "2026-12-20 06:05:00")

        iso_next_day = exclusive.parse_restore_time("2026", "12", "21", "08", "00", now=now)
        self.assertEqual(exclusive.format_restore_time_short(iso_next_day, now=now), "12-21 08:00")

        # Past time and invalid calendar date must be rejected.
        with self.assertRaises(ValueError):
            exclusive.parse_restore_time(2026, 12, 20, 10, 30, now=now)
        with self.assertRaises(ValueError):
            exclusive.parse_restore_time(2026, 12, 20, 9, 0, now=now)
        with self.assertRaises(ValueError):
            exclusive.parse_restore_time(2026, 2, 30, 12, 0, now=now)

    def test_generate_and_save_temp_keypair(self):
        private_pem, public_line, fp = exclusive.generate_temp_keypair("unit-test")
        self.assertIn("BEGIN OPENSSH PRIVATE KEY", private_pem)
        self.assertTrue(public_line.startswith("ssh-ed25519 "))
        self.assertTrue(public_line.endswith(" unit-test"))
        self.assertTrue(fp.startswith("SHA256:"))
        self.assertEqual(exclusive.validate_public_keys(public_line), public_line + "\n")
        with tempfile.TemporaryDirectory() as directory:
            saved = exclusive.save_temp_private_key(private_pem, directory=directory, name="temp.key")
            self.assertTrue(Path(saved).is_file())
            self.assertEqual(Path(saved).read_text(encoding="utf-8"), private_pem)

    def test_list_local_pubkeys_and_match_private_key(self):
        with tempfile.TemporaryDirectory() as directory:
            ssh_dir = Path(directory)
            git_pub = "ssh-ed25519 " + base64.b64encode(b"1" * 32).decode() + " git@host"
            srv_pub = "ssh-ed25519 " + base64.b64encode(b"2" * 32).decode() + " srv@host"
            (ssh_dir / "id_ed25519_git.pub").write_text(git_pub + "\n", encoding="utf-8")
            (ssh_dir / "id_ed25519_git").write_text("priv-git", encoding="utf-8")
            (ssh_dir / "id_ed25519_remote_servers.pub").write_text(srv_pub + "\n", encoding="utf-8")
            (ssh_dir / "id_ed25519_remote_servers").write_text("priv-srv", encoding="utf-8")
            (ssh_dir / "broken.pub").write_text("not-a-valid-key\n", encoding="utf-8")

            found = exclusive.list_local_pubkeys(ssh_dir=ssh_dir)
            self.assertEqual([item["name"] for item in found], ["id_ed25519_remote_servers.pub", "id_ed25519_git.pub"])
            matched = exclusive.find_matching_private_key(srv_pub, ssh_dir=ssh_dir)
            self.assertEqual(matched, str(ssh_dir / "id_ed25519_remote_servers"))

    def test_authenticate_transport_prefers_pubkey_when_locked(self):
        with tempfile.TemporaryDirectory() as directory:
            key_file = Path(directory) / "temp.key"
            key_file.write_text("dummy", encoding="utf-8")
            row = {"exclusive": {"temp_key_path": str(key_file)}}
            transport = MagicMock()
            transport.is_authenticated.return_value = True
            with patch.object(exclusive, "_load_private_key", return_value="PKEY") as loader:
                method = exclusive.authenticate_transport(transport, "root", "pw", row=row)
            self.assertEqual(method, "publickey")
            loader.assert_called_once_with(str(key_file))
            transport.auth_publickey.assert_called_once_with("root", "PKEY")
            transport.auth_password.assert_not_called()

            # Falls back to password if pubkey auth fails.
            transport2 = MagicMock()
            transport2.auth_publickey.side_effect = RuntimeError("rejected")
            with patch.object(exclusive, "_load_private_key", return_value="PKEY"):
                method2 = exclusive.authenticate_transport(transport2, "root", "pw", row=row)
            self.assertEqual(method2, "password")
            transport2.auth_password.assert_called_once_with("root", "pw")


class ExclusiveWorkflowTests(unittest.TestCase):
    def test_lock_machine_two_phase_and_no_secrets_in_command(self):
        row = {"target": ("10.0.0.1", 22, "root"), "password": "old-secret-password", "key": "SHA256:abc"}
        stage_response = {
            "already_locked": False,
            "target_user": "root",
            "home_dir": "/root",
            "uid": 0,
            "gid": 0,
            "locked_at": "2026-12-10T07:00:00Z",
            "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
            "shadow_hash": "$6$salt$originalhash",
            "auth_keys_existed": True,
            "auth_keys_mode": 0o600,
            "auth_keys_sha256": "deadbeef",
            "auth_keys_b64": base64.b64encode(b"ssh-ed25519 AAAAC3... old@host\n").decode(),
            "auth_keys2_existed": False,
            "auth_keys2_mode": 0o600,
            "auth_keys2_sha256": "",
            "auth_keys2_b64": "",
        }
        apply_response = {
            "ok": True,
            "removed_ak2": False,
            "kicked": [],
            "kept_same_ip": [],
        }
        kick_response = {
            "ok": True,
            "kicked": [{"pid": 2001, "cmdline": "sshd: root@pts/1", "signal": "SIGTERM"}],
            "kept_same_ip": [],
        }
        order = []
        sock, transport = MagicMock(), MagicMock()

        def fake_execute(_transport, command, **kwargs):
            if "backup_meta.json" in command and "already_locked" in command:
                order.append("stage")
                return json.dumps(stage_response)
            if "stdin_payload" in kwargs and "temp_password" in kwargs["stdin_payload"]:
                order.append("apply_credentials")
                self.assertNotIn("NewTempPass!99", command)
                self.assertNotIn(SAMPLE_PUBKEY, command)
                self.assertEqual(kwargs["stdin_payload"]["temp_password"], "NewTempPass!99")
                self.assertEqual(kwargs["stdin_payload"]["public_keys"], SAMPLE_PUBKEY + "\n")
                self.assertIn("NewTempPass!99", kwargs["redact_secrets"])
                self.assertIn("old-secret-password", kwargs["redact_secrets"])
                return json.dumps(apply_response)
            order.append("kick_others")
            return json.dumps(kick_response)

        def fake_backup_ready(record):
            order.append("persist_local_backup")
            self.assertEqual(record["state"], "staged")
            self.assertEqual(record["original_password"], "old-secret-password")
            self.assertEqual(record["temp_password"], "NewTempPass!99")
            self.assertEqual(record["shadow_hash"], "$6$salt$originalhash")

        def fake_verify(target_row, password):
            order.append("verify_new_password")
            self.assertEqual(password, "NewTempPass!99")
            # Original SSH transport must remain open while verifying the new password.
            transport.close.assert_not_called()
            return True

        with patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                patch.object(npu, "execute", side_effect=fake_execute), \
                patch.object(exclusive, "verify_password_login", side_effect=fake_verify) as verify:
            result = exclusive.lock_machine(
                row,
                temp_password="NewTempPass!99",
                public_keys=SAMPLE_PUBKEY,
                on_backup_ready=fake_backup_ready,
            )

        self.assertEqual(order, ["stage", "persist_local_backup", "apply_credentials", "verify_new_password", "kick_others"])
        self.assertEqual(result["backup"]["state"], "locked")
        self.assertEqual(len(result["kicked"]), 1)
        self.assertTrue(result["verified"])
        verify.assert_called_once_with(row, "NewTempPass!99")
        transport.close.assert_called_once()

    def test_lock_auto_rollbacks_if_new_password_verification_fails(self):
        row = {"target": ("10.0.0.1", 22, "root"), "password": "old-secret-password", "key": "SHA256:abc"}
        stage_response = {
            "already_locked": False,
            "target_user": "root",
            "home_dir": "/root",
            "uid": 0,
            "gid": 0,
            "locked_at": "2026-12-10T07:00:00Z",
            "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
            "shadow_hash": "$6$salt$originalhash",
            "auth_keys_existed": True,
            "auth_keys_mode": 0o600,
            "auth_keys_sha256": "deadbeef",
            "auth_keys_b64": base64.b64encode(b"old-key\n").decode(),
            "auth_keys2_existed": False,
            "auth_keys2_mode": 0o600,
            "auth_keys2_sha256": "",
            "auth_keys2_b64": "",
        }
        order = []
        sock, transport = MagicMock(), MagicMock()
        on_rollback = Mock()

        def fake_execute(_transport, command, **kwargs):
            if "already_locked" in command:
                order.append("stage")
                return json.dumps(stage_response)
            if kwargs.get("label") == "独占锁定（替换密钥与密码）":
                order.append("apply_credentials")
                return json.dumps({"ok": True, "removed_ak2": False, "kicked": [], "kept_same_ip": []})
            if kwargs.get("label") == "独占锁定（自动回滚恢复）":
                order.append("rollback")
                transport.close.assert_not_called()
                self.assertEqual(kwargs["stdin_payload"]["original_password"], "old-secret-password")
                return json.dumps({"ok": True, "source": "remote", "authorized_keys": "restored", "password_method": "shadow_hash"})
            order.append("unexpected_kick")
            return json.dumps({"ok": True, "kicked": []})

        with patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                patch.object(npu, "execute", side_effect=fake_execute), \
                patch.object(exclusive, "verify_password_login", side_effect=RuntimeError("PAM rejected")):
            with self.assertRaises(RuntimeError) as err:
                exclusive.lock_machine(
                    row,
                    temp_password="NewTempPass!99",
                    public_keys=SAMPLE_PUBKEY,
                    on_rollback=on_rollback,
                )

        self.assertEqual(order, ["stage", "apply_credentials", "rollback"])
        self.assertIn("已自动回滚", str(err.exception))
        on_rollback.assert_called_once()
        transport.close.assert_called_once()

    def test_lock_verifies_pubkey_login_and_rollbacks_if_pubkey_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            key_file = Path(directory) / "temp.key"
            key_file.write_text("dummy-key", encoding="utf-8")
            row = {"target": ("10.0.0.1", 22, "root"), "password": "old-secret-password", "key": "SHA256:abc"}
            stage_response = {
                "already_locked": False,
                "target_user": "root",
                "home_dir": "/root",
                "uid": 0,
                "gid": 0,
                "locked_at": "2026-12-10T07:00:00Z",
                "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
                "shadow_hash": "$6$salt$originalhash",
                "auth_keys_existed": True,
                "auth_keys_mode": 0o600,
                "auth_keys_sha256": "deadbeef",
                "auth_keys_b64": base64.b64encode(b"old-key\n").decode(),
                "auth_keys2_existed": False,
                "auth_keys2_mode": 0o600,
                "auth_keys2_sha256": "",
                "auth_keys2_b64": "",
            }

            # Case 1: Both password and pubkey verify pass -> kicks others and reports pubkey_verified=True.
            sock, transport = MagicMock(), MagicMock()
            order = []

            def fake_execute_ok(_transport, command, **kwargs):
                if "already_locked" in command:
                    order.append("stage")
                    return json.dumps(stage_response)
                if kwargs.get("label") == "独占锁定（替换密钥与密码）":
                    order.append("apply")
                    return json.dumps({"ok": True, "removed_ak2": False, "faillock_reset": True, "kicked": [], "kept_same_ip": []})
                order.append("kick")
                return json.dumps({"ok": True, "kicked": [], "kept_same_ip": []})

            with patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                    patch.object(npu, "execute", side_effect=fake_execute_ok), \
                    patch.object(exclusive, "verify_password_login", side_effect=lambda *_: order.append("verify_pw") or True), \
                    patch.object(exclusive, "verify_pubkey_login", side_effect=lambda *_: order.append("verify_key") or True) as verify_key:
                result = exclusive.lock_machine(
                    row,
                    temp_password="NewTempPass!99",
                    public_keys=SAMPLE_PUBKEY,
                    key_mode="temp",
                    temp_key_path=str(key_file),
                )
            self.assertEqual(order, ["stage", "apply", "verify_pw", "verify_key", "kick"])
            self.assertTrue(result["pubkey_verified"])
            verify_key.assert_called_once_with(row, str(key_file))

            # Case 2: Pubkey login rejected -> auto-rollbacks and does not kick.
            sock2, transport2 = MagicMock(), MagicMock()
            order2 = []
            on_rollback = Mock()

            def fake_execute_rb(_transport, command, **kwargs):
                if "already_locked" in command:
                    order2.append("stage")
                    return json.dumps(stage_response)
                if kwargs.get("label") == "独占锁定（替换密钥与密码）":
                    order2.append("apply")
                    return json.dumps({"ok": True, "removed_ak2": False, "kicked": [], "kept_same_ip": []})
                if kwargs.get("label") == "独占锁定（自动回滚恢复）":
                    order2.append("rollback")
                    return json.dumps({"ok": True, "source": "remote", "authorized_keys": "restored", "password_method": "shadow_hash"})
                order2.append("unexpected_kick")
                return json.dumps({"ok": True, "kicked": []})

            with patch.object(exclusive, "_open_transport", return_value=(sock2, transport2)), \
                    patch.object(npu, "execute", side_effect=fake_execute_rb), \
                    patch.object(exclusive, "verify_password_login", return_value=True), \
                    patch.object(exclusive, "verify_pubkey_login", side_effect=RuntimeError("pubkey denied")):
                with self.assertRaises(RuntimeError) as err:
                    exclusive.lock_machine(
                        row,
                        temp_password="NewTempPass!99",
                        public_keys=SAMPLE_PUBKEY,
                        key_mode="temp",
                        temp_key_path=str(key_file),
                        on_rollback=on_rollback,
                    )
            self.assertEqual(order2, ["stage", "apply", "rollback"])
            self.assertIn("已自动回滚", str(err.exception))
            on_rollback.assert_called_once()

            # Case 3: Passphrase-protected local private key skips auto-verify cleanly without rollback.
            sock3, transport3 = MagicMock(), MagicMock()
            with patch.object(exclusive, "_open_transport", return_value=(sock3, transport3)), \
                    patch.object(npu, "execute", side_effect=fake_execute_ok), \
                    patch.object(exclusive, "verify_password_login", return_value=True), \
                    patch.object(exclusive, "verify_pubkey_login", side_effect=exclusive.paramiko.PasswordRequiredException("encrypted")):
                res3 = exclusive.lock_machine(
                    row,
                    temp_password="NewTempPass!99",
                    public_keys=SAMPLE_PUBKEY,
                    key_mode="custom",
                    temp_key_path=str(key_file),
                )
            self.assertEqual(res3["pubkey_verified"], "passphrase_skipped")

    def test_lock_aborts_when_remote_already_locked(self):
        row = {"target": ("10.0.0.1", 22, "root"), "password": "old", "key": "SHA256:abc"}
        sock, transport = MagicMock(), MagicMock()
        on_backup_ready = Mock()
        with patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                patch.object(npu, "execute", return_value=json.dumps({
                    "already_locked": True,
                    "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
                })) as execute:
            with self.assertRaises(RuntimeError) as err:
                exclusive.lock_machine(row, "NewTempPass!99", SAMPLE_PUBKEY, on_backup_ready=on_backup_ready)
        self.assertIn("远端已存在独占备份", str(err.exception))
        execute.assert_called_once()
        on_backup_ready.assert_not_called()

    def test_lock_aborts_when_local_already_locked(self):
        row = {
            "target": ("10.0.0.1", 22, "root"),
            "password": "temp",
            "key": "SHA256:abc",
            "exclusive": {"state": "locked"},
        }
        with patch.object(exclusive, "_open_transport") as open_conn:
            with self.assertRaises(RuntimeError):
                exclusive.lock_machine(row, "NewTempPass!99", SAMPLE_PUBKEY)
        open_conn.assert_not_called()

    def test_restore_falls_back_to_original_password_auth(self):
        row = {
            "target": ("10.0.0.1", 22, "root"),
            "password": "NewTempPass!99",
            "key": "SHA256:abc",
            "exclusive": {
                "state": "staged",
                "target_user": "root",
                "backup_root": "/var/backups/ssh-monitor-exclusive",
                "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
                "original_password": "old-secret-password",
                "shadow_hash": "$6$salt$originalhash",
                "auth_keys_existed": True,
                "auth_keys_mode": 0o600,
                "auth_keys_sha256": "abc",
                "auth_keys_b64": "",
                "temp_key_path": "C:/temp/exclusive.key",
            },
        }
        sock, transport = MagicMock(), MagicMock()
        with patch.object(exclusive, "_open_transport", side_effect=[RuntimeError("auth failed"), (sock, transport)]) as open_conn, \
                patch.object(npu, "execute", return_value=json.dumps({
                    "ok": True, "source": "remote", "authorized_keys": "restored",
                    "authorized_keys2": "removed", "password_method": "shadow_hash",
                    "cleaned_remote_backup": True,
                })) as execute, \
                patch.object(exclusive, "verify_password_login", return_value=True) as verify:
            result = exclusive.restore_machine(row)

        self.assertEqual(open_conn.call_count, 2)
        self.assertEqual(open_conn.call_args_list[0].kwargs["password"], "NewTempPass!99")
        self.assertEqual(open_conn.call_args_list[1].kwargs["password"], "old-secret-password")
        self.assertIn("old-secret-password", execute.call_args.kwargs["redact_secrets"])
        self.assertIn("$6$salt$originalhash", execute.call_args.kwargs["redact_secrets"])
        self.assertEqual(result["original_password"], "old-secret-password")
        self.assertTrue(result["verified"])
        verify.assert_called_once_with(row, "old-secret-password")

    def test_restore_prefers_private_key_first_and_falls_back_to_passwords(self):
        with tempfile.TemporaryDirectory() as directory:
            key_file = Path(directory) / "temp.key"
            key_file.write_text("dummy-key", encoding="utf-8")
            row = {
                "target": ("10.0.0.1", 22, "root"),
                "password": "old-secret-password",
                "key": "SHA256:abc",
                "exclusive": {
                    "state": "staged",
                    "target_user": "root",
                    "backup_root": "/var/backups/ssh-monitor-exclusive",
                    "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
                    "original_password": "old-secret-password",
                    "temp_password": "NewTempPass!99",
                    "shadow_hash": "$6$salt$originalhash",
                    "auth_keys_existed": True,
                    "auth_keys_mode": 0o600,
                    "auth_keys_sha256": "abc",
                    "auth_keys_b64": "",
                    "temp_key_path": str(key_file),
                },
            }
            sock, transport = MagicMock(), MagicMock()
            # Private key must be tried FIRST so pam_faillock password lockouts are avoided.
            with patch.object(exclusive, "_open_transport", return_value=(sock, transport)) as open_conn, \
                    patch.object(npu, "execute", return_value=json.dumps({
                        "ok": True, "source": "remote", "authorized_keys": "restored",
                        "authorized_keys2": "removed", "password_method": "shadow_hash",
                        "faillock_reset": True, "cleaned_remote_backup": True,
                    })), \
                    patch.object(exclusive, "verify_password_login", return_value=True):
                result = exclusive.restore_machine(row)

            self.assertEqual(open_conn.call_count, 1)
            self.assertEqual(open_conn.call_args_list[0].kwargs["key_path"], str(key_file))
            self.assertTrue(result["remote"]["faillock_reset"])

            # If private key fails, falls back through row password -> staged temp password.
            sock2, transport2 = MagicMock(), MagicMock()
            with patch.object(
                exclusive,
                "_open_transport",
                side_effect=[RuntimeError("key rejected"), RuntimeError("old pw failed"), (sock2, transport2)],
            ) as open_conn2, \
                    patch.object(npu, "execute", return_value=json.dumps({
                        "ok": True, "source": "local_fallback", "authorized_keys": "restored",
                        "authorized_keys2": "removed", "password_method": "shadow_hash",
                        "cleaned_remote_backup": True,
                    })), \
                    patch.object(exclusive, "verify_password_login", return_value=True):
                result2 = exclusive.restore_machine(row)

            self.assertEqual(open_conn2.call_count, 3)
            self.assertEqual(open_conn2.call_args_list[0].kwargs["key_path"], str(key_file))
            self.assertEqual(open_conn2.call_args_list[1].kwargs["password"], "old-secret-password")
            self.assertEqual(open_conn2.call_args_list[2].kwargs["password"], "NewTempPass!99")
            self.assertEqual(result2["remote"]["source"], "local_fallback")

    def test_preflight_check_readonly_pass_and_local_block(self):
        locked_row = {
            "target": ("10.0.0.1", 22, "root"),
            "password": "temp",
            "key": "SHA256:abc",
            "exclusive": {"state": "locked"},
        }
        with patch.object(exclusive, "_open_transport") as open_conn:
            blocked = exclusive.preflight_check_machine(locked_row)
        self.assertFalse(blocked["ok"])
        self.assertTrue(blocked["errors"])
        open_conn.assert_not_called()

        clean_row = {"target": ("10.0.0.1", 22, "root"), "password": "old", "key": "SHA256:abc"}
        sock, transport = MagicMock(), MagicMock()
        sample_report = {
            "ok": True,
            "errors": [],
            "warnings": [],
            "info": {"auth_keys_exists": True, "auth_keys_count": 3, "auth_keys_bytes": 320, "backup_free_mb": 2048.0, "other_ssh_count": 1},
        }
        with patch.object(exclusive, "check_local_dpapi_ready") as dpapi_check, \
                patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                patch.object(npu, "execute", return_value=json.dumps(sample_report)) as execute:
            res = exclusive.preflight_check_machine(clean_row, backup_dir="/var/backups/ssh-monitor-exclusive")
        dpapi_check.assert_called_once()
        execute.assert_called_once()
        self.assertTrue(res["ok"])
        self.assertEqual(res["info"]["auth_keys_count"], 3)
        transport.close.assert_called_once()

    def test_remote_scripts_are_valid_python(self):
        preflight_cmd = exclusive.build_preflight_check_command("root", "/var/backups/ssh-monitor-exclusive", True, False)
        stage_cmd = exclusive.build_stage_backup_command("root", "/var/backups/ssh-monitor-exclusive")
        restore_cmd = exclusive.build_restore_command("root", "/var/backups/ssh-monitor-exclusive")
        apply_cmd = exclusive.build_apply_lock_command("root", "/var/backups/ssh-monitor-exclusive", True, True)
        for cmd in (
            preflight_cmd,
            stage_cmd,
            exclusive.build_cleanup_staged_backup_command("root", "/var/backups/ssh-monitor-exclusive"),
            apply_cmd,
            exclusive.build_kick_ssh_command(True),
            restore_cmd,
        ):
            parts = shlex.split(cmd)
            self.assertEqual(parts[:2], ["python3", "-c"])
            compile(parts[2], "<remote_script>", "exec")
        self.assertIn("ST_RDONLY", preflight_cmd)
        self.assertIn("lsattr", preflight_cmd)
        self.assertIn("authorizedkeysfile", preflight_cmd)
        self.assertIn("usermod -p", stage_cmd)
        self.assertIn("faillock", apply_cmd)
        self.assertIn("faillock", restore_cmd)
        self.assertIn("local_fallback", restore_cmd)


class ExclusiveIntegrationTests(unittest.TestCase):
    def tearDown(self):
        gc.collect()
    def test_npu_execute_stdin_payload_and_multi_secret_redaction(self):
        transport = MagicMock()
        channel = transport.open_session.return_value.__enter__.return_value
        channel.recv_ready.side_effect = [True, False, False]
        channel.recv.return_value = b"temp_secret leaked"
        channel.recv_stderr_ready.side_effect = [True, False, False]
        channel.recv_stderr.return_value = b"old_secret denied"
        channel.exit_status_ready.side_effect = [False, True]
        channel.recv_exit_status.return_value = 1
        progress = []
        with patch.object(npu.time, "sleep"):
            with self.assertRaises(npu.CommandError) as error:
                npu.execute(
                    transport,
                    "python3 -c pass",
                    stdin_payload={"pw": "temp_secret"},
                    redact_secrets=("temp_secret", "old_secret"),
                    on_output=progress.append,
                )
        channel.sendall.assert_called_once_with(b'{"pw": "temp_secret"}\n')
        for text in (str(error.exception), error.exception.stdout, error.exception.stderr, "".join(progress)):
            self.assertNotIn("temp_secret", text)
            self.assertNotIn("old_secret", text)

    def test_storage_encrypts_exclusive_backup_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "machines.json"
            backup = {
                "state": "locked",
                "original_password": "OrigRootPassword!1",
                "shadow_hash": "$6$salt$supersecrethash",
                "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
                "temp_key_path": "C:/keys/temp.key",
            }
            storage.save([dict(target=("127.0.0.1", 22, "root"), password="TempPassword!2",
                               key="SHA256:test", exclusive=backup)], path)
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("OrigRootPassword!1", raw)
            self.assertNotIn("supersecrethash", raw)
            self.assertNotIn("TempPassword!2", raw)
            loaded = storage.load(path)[0]
            self.assertEqual(loaded["password"], "TempPassword!2")
            self.assertEqual(loaded["exclusive"], backup)

    def test_monitor_exclusive_column_stale_generation_and_edit_preservation(self):
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            app.persist = Mock()
            backup = {"state": "locked", "original_password": "orig", "remote_backup_dir": "/var/backups/test/root"}
            app.insert(dict(target=("127.0.0.1", 22, "root"), password="temp",
                            key="known", due=float("inf"), exclusive=backup))
            self.assertEqual(app.table.set("1", "独占状态"), "已独占")
            self.assertIn("已独占 1 台", app.summary.cget("text"))
            self.assertEqual(str(app.operation_popup.entrycget("一键恢复解锁…", "state")), "normal")

            # Stale generation event must be ignored so credential rotation never increments failure count.
            app.targets["1"]["generation"] = 2
            app.events.put(("1", "认证失败", None, False, None, "等待采集", 1))
            app.tick()
            self.assertEqual(app.targets["1"]["failures"], 0)

            # Locked machine disables edit, lock, and key actions in right-click popup.
            app.table.selection_set("1")
            app.render()
            self.assertEqual(str(app.operation_popup.entrycget("编辑连接…", "state")), "disabled")
            self.assertEqual(str(app.operation_popup.entrycget("连接与凭据…", "state")), "normal")
            self.assertEqual(str(app.operation_popup.entrycget("一键独占锁定…", "state")), "disabled")
            self.assertEqual(str(app.operation_popup.entrycget("管理 / 推送公钥…", "state")), "disabled")
            with patch.object(module["messagebox"], "showinfo") as showinfo:
                app.edit()
            showinfo.assert_called_once()
            self.assertIsNone(app.editing)
            self.assertEqual(app.targets["1"]["exclusive"], backup)
            self.assertEqual(app.table.set("1", "独占状态"), "已独占")

            # Programmatic add() on same locked target still preserves exclusive backup.
            app.editing = "1"
            for field, value in zip(app.fields, ("127.0.0.1", "22", "root", "temp")):
                field.delete(0, "end")
                field.insert(0, value)
            app.add()
            self.assertEqual(app.targets["2"]["exclusive"], backup)
            self.assertEqual(app.table.set("2", "独占状态"), "已独占")
        finally:
            root.destroy()
            gc.collect()

    def test_single_shot_reconnect_attempts_once_and_recovers(self):
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.insert(dict(target=("127.0.0.1", 22, "root"), password="test",
                            key="known", paused=True, failures=4, due=float("inf")))
            row = app.targets["1"]
            app.table.selection_set("1")
            self.assertEqual(str(app.operation_popup.entrycget("重新连接", "state")), "normal")

            with patch.object(module["threading"], "Thread") as thread:
                app.reconnect_selected()
                app.tick()
                self.assertEqual(thread.call_count, 1)
                self.assertTrue(row["single_retry"])
                # First single-shot reconnect fails -> must immediately pause without retrying.
                app.events.put(("1", "认证失败", None, False, None, "等待采集", row["generation"]))
                app.tick()
                self.assertTrue(row["paused"])
                self.assertEqual(row["due"], float("inf"))
                self.assertEqual(app.table.set("1", "连接状态"), "已暂停 · 重连失败")
                app.tick()
                self.assertEqual(thread.call_count, 1)

                # Another single-shot reconnect succeeds -> clears failure count and resumes monitoring.
                app.reconnect_selected()
                app.tick()
                self.assertEqual(thread.call_count, 2)
                app.events.put(("1", "连接成功", None, False, None, "采集成功", row["generation"]))
                app.tick()
                self.assertFalse(row["paused"])
                self.assertEqual(row["failures"], 0)
                self.assertEqual(app.table.set("1", "连接状态"), "已连接")

                # Reconnect clicked while an old probe is stuck in_flight must supersede it immediately.
                row["in_flight"] = True
                stale_gen = row["generation"]
                app.reconnect_selected()
                self.assertGreater(row["generation"], stale_gen)
                self.assertFalse(row["in_flight"])
                self.assertEqual(app.table.set("1", "连接状态"), "正在重连")
                app.tick()
                self.assertEqual(thread.call_count, 3)
                # Late failure from superseded probe must be ignored.
                app.events.put(("1", "连接超时", None, False, None, "等待采集", stale_gen))
                app.tick()
                self.assertTrue(row["in_flight"])
                self.assertFalse(row["paused"])
        finally:
            root.destroy()
            gc.collect()

    def test_single_instance_mutex_blocks_duplicate(self):
        module = runpy.run_path("monitor.pyw")
        mutex_name = "Local\\AscendMachineMonitorUnitTestMutex_9f3a"
        first = module["acquire_single_instance_lock"](mutex_name)
        try:
            self.assertTrue(first)
            second = module["acquire_single_instance_lock"](mutex_name)
            self.assertIs(second, False)
        finally:
            module["release_single_instance_lock"](first)
        third = module["acquire_single_instance_lock"](mutex_name)
        try:
            self.assertTrue(third)
        finally:
            module["release_single_instance_lock"](third)

    def test_npu_timeout_strips_markers_and_preserves_recent_resources(self):
        # Remote timeout command exit code 124 maps to clean TimeoutError.
        with patch.object(npu, "execute", side_effect=npu.CommandError("timeout", "", "", 124)):
            with self.assertRaises(TimeoutError) as err:
                npu.collect(None, elevation={"target": ("10.0.0.1", 22, "root")})
        self.assertIn("28 秒", str(err.exception))

        # Pre-existing D-state npu-smi skips running npu-smi info and reports clear driver warning.
        with patch.object(npu, "execute", return_value="__MONITOR_NPUSMI_D_STATE__:160917(9000s) 等共10个\n") as execute:
            d_res = npu.collect(None, elevation={"target": ("10.0.0.1", 22, "root")})
        execute.assert_called_once()
        self.assertEqual(d_res["devices"], [])
        self.assertIn("D 状态", d_res["warning"])
        self.assertIn("160917(9000s)", d_res["warning"])

        # Transient NPU timeout keeps last valid snapshot for up to 2 consecutive timeouts.
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.insert(dict(target=("10.0.0.1", 22, "root"), password="test", key="known", due=float("inf")))
            snapshot = {"devices": [{"id": "0", "name": "Ascend", "occupation": "被占用", "health": "OK",
                                     "utilization": "50", "memory": "1024 / 65536", "temperature": "40", "power": "100"}],
                        "processes": [{"device": "0", "pid": 99, "name": "python", "memory": "1024", "cwd": "/work", "executable": "/bin/python"}],
                        "raw": "ok", "warning": ""}
            app.events.put(("1", "连接成功", None, False, snapshot, "采集成功"))
            app.tick()
            self.assertEqual(app.table.set("1", "占用状态"), "有进程占用")
            self.assertEqual(app.table.set("1", "地址"), "10.0.0.1:22")
            self.assertEqual(app.table.item("1", "text"), "10.0.0.1:22")
            fg_map = module["ttk"].Style(root).map("Treeview", "foreground")
            self.assertFalse(any("selected" in str(state) for state, _ in fg_map))
            self.assertEqual(str(app.table.tag_configure("busy", "foreground")), "#c2410c")
            self.assertEqual(str(app.table.tag_configure("busy", "background")), "#fff7ed")
            self.assertEqual(app.table.item("1", "image"), (str(app._status_icons["none"]),))

            # 1st & 2nd transient timeouts retain last snapshot without flashing error icon.
            for attempt in (1, 2):
                app.events.put(("1", "连接成功", None, False, None, "NPU 采集超时（SSH 已连接）：超过 28 秒"))
                app.tick()
                self.assertEqual(app.targets["1"]["resources"], snapshot)
                self.assertIn(f"第 {attempt} 次", app.targets["1"]["resource_status"])
                self.assertEqual(app.table.item("1", "image"), (str(app._status_icons["none"]),))

            # 3rd consecutive timeout clears stale snapshot, shows error triangle icon, and keeps neutral row color.
            app.events.put(("1", "连接成功", None, False, None, "NPU 采集超时（SSH 已连接）：超过 28 秒"))
            app.tick()
            self.assertIsNone(app.targets["1"]["resources"])
            self.assertEqual(app.table.set("1", "占用状态"), "采集超时")
            self.assertEqual(app.table.item("1", "tags"), ("error",))
            self.assertEqual(str(app.table.tag_configure("error", "foreground")), "#5b6b7d")
            self.assertEqual(str(app.table.tag_configure("error", "background")), "")
            self.assertEqual(app.table.item("1", "image"), (str(app._status_icons["error"]),))

            # D-state driver hang shows error triangle icon; combining with exclusive lock shows both icons.
            app.events.put(("1", "连接成功", None, False, d_res, d_res["warning"]))
            app.tick()
            self.assertEqual(app.table.set("1", "占用状态"), "驱动卡死")
            self.assertEqual(app.table.item("1", "tags"), ("error",))
            self.assertEqual(app.table.item("1", "image"), (str(app._status_icons["error"]),))
            self.assertIn("采集异常 1 台", app.summary.cget("text"))

            app.targets["1"]["exclusive"] = {"state": "locked", "original_password": "orig"}
            app.refresh_overview()
            self.assertEqual(app.table.item("1", "image"), (str(app._status_icons["error_lock"]),))

            # Healthy locked busy row keeps busy color and displays lock icon only.
            app.events.put(("1", "连接成功", None, False, snapshot, "采集成功"))
            app.tick()
            self.assertEqual(app.table.item("1", "tags"), ("busy",))
            self.assertEqual(app.table.item("1", "image"), (str(app._status_icons["lock"]),))

            # Unhealthy busy NPU keeps busy row color, shows error+lock badge (or error when unlocked),
            # counts as abnormal in summary, and highlights the unhealthy card red in device_table.
            app.targets["1"]["exclusive"] = None
            unhealthy = {
                "devices": [{"id": "0", "name": "Ascend950", "occupation": "被占用", "health": "Warning",
                             "utilization": "20", "memory": "1024 / 65536", "temperature": "55", "power": "180"}],
                "processes": [{"device": "0", "pid": 88, "name": "python", "memory": "1024", "cwd": "/work"}],
                "raw": "",
                "warning": "",
            }
            app.events.put(("1", "连接成功", None, False, unhealthy, "采集成功"))
            app.tick()
            self.assertEqual(app.table.set("1", "占用状态"), "有进程占用 · 健康异常")
            self.assertEqual(app.table.item("1", "tags"), ("busy",))
            self.assertEqual(app.table.item("1", "image"), (str(app._status_icons["error"]),))
            self.assertIn("采集异常 1 台", app.summary.cget("text"))
            app.table.selection_set("1")
            app.render()
            dev_ids = app.device_table.get_children()
            self.assertEqual(len(dev_ids), 1)
            self.assertEqual(app.device_table.item(dev_ids[0], "tags"), ("error",))
            self.assertEqual(str(app.device_table.tag_configure("error", "foreground")), "#b91c1c")

            # Connection failure / paused state also shows error triangle icon without coloring row as busy.
            app.targets["1"]["resources"] = None
            app.targets["1"]["paused"] = True
            app.refresh_overview()
            self.assertEqual(app.table.item("1", "tags"), ("unknown",))
            self.assertEqual(app.table.item("1", "image"), (str(app._status_icons["error"]),))
        finally:
            root.destroy()
            gc.collect()

    def test_powershell_ssh_edit_lock_guard_and_column_sorting(self):
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.persist_groups = Mock()

            # Toolbar dropdown removed; right-click popup handles actions.
            self.assertFalse(hasattr(app, "operation_menu"))

            with tempfile.TemporaryDirectory() as directory:
                custom_key = Path(directory) / "my 'remote' key"
                custom_key.write_text("dummy", encoding="utf-8")
                backup = {
                    "state": "locked",
                    "original_password": "orig",
                    "auth_key_path": str(custom_key),
                    "remote_backup_dir": "/var/backups/test/root",
                }
                app.insert(dict(target=("10.10.1.2", 2222, "root"), password="temp",
                                key="known", due=float("inf"), exclusive=backup))
                app.insert(dict(target=("10.10.1.3", 22, "root"), password="p3",
                                key="known", due=float("inf")))
                app.insert(dict(target=("10.10.1.4", 22, "root"), password="p4",
                                key="known", due=float("inf")))

                # PowerShell SSH command includes custom auth_key_path (-i), custom port (-p), and safely escapes quotes.
                cmd = app.build_powershell_ssh_command(app.targets["1"])
                self.assertEqual(cmd[:3], ["powershell.exe", "-NoExit", "-Command"])
                self.assertIn("'-i'", cmd[3])
                self.assertIn("my ''remote'' key", cmd[3])
                self.assertIn("'-p' '2222'", cmd[3])
                self.assertIn("'root@10.10.1.2'", cmd[3])
                self.assertEqual(app.row_ssh_key_path(app.targets["1"]), str(custom_key))

                app.table.selection_set("1")
                app.render()
                with patch.object(module["subprocess"], "Popen") as popen:
                    app.open_powershell_ssh()
                popen.assert_called_once()
                expected_open_cmd = (
                    app.build_terminal_ssh_command(app.targets["1"])
                    if sys.platform == "darwin"
                    else cmd
                )
                self.assertEqual(popen.call_args.args[0], expected_open_cmd)

                # Locked machine blocks UI edit() and backend add() blocks changing IP, port, or username.
                self.assertEqual(str(app.operation_popup.entrycget("编辑连接…", "state")), "disabled")
                self.assertEqual(str(app.operation_popup.entrycget("连接与凭据…", "state")), "normal")
                self.assertEqual(str(app.operation_popup.entrycget("释放 host 页缓存…", "state")), "normal")
                self.assertEqual(str(app.operation_popup.entrycget("发送 wall 通知…", "state")), "normal")
                with patch.object(module["messagebox"], "showinfo") as showinfo:
                    app.edit()
                showinfo.assert_called_once()

                app.editing = "1"
                for field, value in zip(app.fields, ("10.10.1.99", "2222", "root", "temp")):
                    field.delete(0, "end")
                    field.insert(0, value)
                with patch.object(module["messagebox"], "showerror") as showerror:
                    app.add()
                showerror.assert_called_once()

                # Changing port on a locked machine must also be blocked to protect host key fingerprint.
                for field, value in zip(app.fields, ("10.10.1.2", "2223", "root", "temp")):
                    field.delete(0, "end")
                    field.insert(0, value)
                with patch.object(module["messagebox"], "showerror") as showerror_port:
                    app.add()
                showerror_port.assert_called_once()
                app.editing = None
                self.assertIn("1", app.targets)
                self.assertEqual(app.targets["1"]["target"], ("10.10.1.2", 2222, "root"))
                self.assertEqual(app.targets["1"]["exclusive"], backup)

                # Unified connection & credentials dialog: masked vs revealed, single & multi-machine copy texts.
                app.targets["1"]["connection_status"] = "连接成功"
                app.targets["1"]["last_auth_method"] = "publickey"
                app.targets["1"]["session_reused"] = True
                app.targets["1"]["session_reuse_count"] = 5
                masked = app._build_connection_info_text([app.targets["1"]], reveal_password=False)
                self.assertIn("10.10.1.2:2222", masked)
                self.assertIn("SSH 长连接保持中（已复用 5 次）", masked)
                self.assertIn("••••••••", masked)
                self.assertNotIn("临时密码：temp", masked)
                self.assertIn(str(custom_key), masked)
                self.assertIn("/var/backups/test/root", masked)
                revealed = app._build_connection_info_text([app.targets["1"]], reveal_password=True)
                self.assertIn("临时密码：temp", revealed)
                self.assertEqual(app._connection_key_dir([app.targets["1"]]), Path(directory))

                # Multi-select (mixed locked + unlocked): info enabled, edit disabled, lock/key enabled for unlocked.
                app.table.selection_set(("1", "2"))
                app.render()
                self.assertEqual(str(app.operation_popup.entrycget("编辑连接…", "state")), "disabled")
                self.assertEqual(str(app.operation_popup.entrycget("连接与凭据…", "state")), "normal")
                self.assertEqual(str(app.operation_popup.entrycget("一键独占锁定…", "state")), "normal")
                self.assertEqual(str(app.operation_popup.entrycget("管理 / 推送公钥…", "state")), "normal")
                self.assertEqual(str(app.operation_popup.entrycget("一键恢复解锁…", "state")), "normal")
                self.assertEqual(app._build_ips_text([app.targets["1"], app.targets["2"]]), "10.10.1.2\n10.10.1.3")
                cmds_text = app._build_ssh_commands_text([app.targets["1"], app.targets["2"]])
                self.assertIn("root@10.10.1.2", cmds_text)
                self.assertIn("root@10.10.1.3", cmds_text)
                app.details()
                for child in list(root.winfo_children()):
                    if isinstance(child, module["tk"].Toplevel) and child is not app.entry_window:
                        child.destroy()

                # Column header sorting: utilization sorts highest first with unknown/missing rows at bottom.
                low = {"devices": [{"id": "0", "name": "Ascend", "occupation": "未发现占用进程", "health": "OK",
                                    "utilization": "10", "memory": "1024 / 65536", "temperature": "40", "power": "100"}],
                       "processes": [], "raw": "", "warning": ""}
                high = {"devices": [{"id": "0", "name": "Ascend", "occupation": "被占用", "health": "OK",
                                     "utilization": "85", "memory": "32768 / 65536", "temperature": "50", "power": "200"}],
                        "processes": [{"device": "0", "pid": 1, "name": "py", "memory": "100", "cwd": "/", "executable": "/py"}],
                        "raw": "", "warning": ""}
                app.events.put(("1", "连接成功", None, False, low, "采集成功"))
                app.events.put(("2", "连接成功", None, False, high, "采集成功"))
                app.tick()

                app.sort_by_column("平均利用率")
                self.assertEqual(app.table.get_children(), ("2", "1", "3"))
                app.sort_by_column("平均利用率")
                self.assertEqual(app.table.get_children(), ("1", "2", "3"))
                app.sort_by_column("地址")
                self.assertEqual(app.table.get_children(), ("1", "2", "3"))

                # Selecting all machines and refreshing must not redundantly call operation_popup.entryconfigure.
                app.select_all()
                app.table.focus("1")
                app.render()
                with patch.object(app.operation_popup, "entryconfigure") as menu_cfg, \
                        patch.object(app, "render", wraps=app.render) as render_spy:
                    # Non-active selected machine updates -> overview updates, render & menu entryconfigure skipped.
                    app.events.put(("2", "连接成功", None, False, high, "采集成功"))
                    app.tick()
                    render_spy.assert_not_called()
                    menu_cfg.assert_not_called()
                    # Active selected machine updates -> render runs, but unchanged menu states skip entryconfigure.
                    app.events.put(("1", "连接成功", None, False, low, "采集成功"))
                    app.tick()
                    render_spy.assert_called_once()
                    menu_cfg.assert_not_called()

                # Process detail card stays collapsed by default and opens only when a process is clicked.
                app.table.selection_set("2")
                app.table.focus("2")
                app.render()
                self.assertEqual(app.process_table["columns"], ("NPU", "PID", "进程名", "显存 MB", "工作目录"))
                self.assertFalse(app._process_details_visible)
                self.assertEqual(len(app.process_panes.panes()), 1)
                self.assertEqual(str(app.process_details.cget("wrap")), "char")
                app.process_table.selection_set("0")
                app.show_process()
                self.assertTrue(app._process_details_visible)
                self.assertEqual(len(app.process_panes.panes()), 2)
                plain = app._format_process_details_plain(app._current_process, machine_addr="10.10.1.2:22")
                self.assertIn("10.10.1.2:22", plain)
                self.assertIn("PID 1", plain)
                # Pop-out resizable detail dialog opens and closes cleanly.
                dlg = app.open_process_detail_dialog()
                self.assertIsNotNone(dlg)
                self.assertTrue(dlg.winfo_exists())
                dlg.destroy()
                # Switching to another machine collapses the detail card cleanly.
                app.table.selection_set("1")
                app.table.focus("1")
                app.render()
                self.assertFalse(app._process_details_visible)
                self.assertEqual(len(app.process_panes.panes()), 1)
        finally:
            root.destroy()
            gc.collect()

    def test_scheduled_auto_restore_cross_group_missed_guard_and_failure_preservation(self):
        from datetime import datetime, timedelta
        import time as _time

        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            now = datetime.now().astimezone()
            past_iso = (now - timedelta(hours=1)).isoformat(timespec="seconds")
            future_iso = (now + timedelta(hours=2)).isoformat(timespec="seconds")
            missed_row = {
                "target": ("10.0.0.1", 22, "root"),
                "password": "temp",
                "key": "known",
                "groups": ["A"],
                "due": float("inf"),
                "exclusive": {
                    "state": "locked",
                    "original_password": "orig1",
                    "remote_backup_dir": "/var/backups/test/root",
                    "auto_restore_at": past_iso,
                },
            }
            with patch.object(storage, "load", return_value=[missed_row]), \
                    patch.object(storage, "load_groups", return_value={"groups": ["A", "B"], "active_group": "B"}), \
                    patch.object(module["Monitor"], "_sync_sleep_prevention"):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.persist_groups = Mock()

            # Startup missed schedule must NOT silently auto-restore on tick().
            self.assertTrue(app.targets["1"].get("auto_restore_missed"))
            self.assertEqual(app.exclusive_label(app.targets["1"]), "已独占 · 定时已过期")
            with patch.object(exclusive, "restore_machine") as restore_mock:
                app._check_scheduled_restores(now=now + timedelta(minutes=5))
                restore_mock.assert_not_called()

            # Insert a machine in non-active group "A" with a future schedule and temp key file.
            with tempfile.TemporaryDirectory() as directory:
                temp_key = Path(directory) / "sched.key"
                temp_key.write_text("dummy", encoding="utf-8")
                app.insert({
                    "target": ("10.0.0.2", 22, "root"),
                    "password": "temp2",
                    "key": "known",
                    "groups": ["A"],
                    "due": float("inf"),
                    "exclusive": {
                        "state": "locked",
                        "original_password": "orig2",
                        "temp_key_path": str(temp_key),
                        "remote_backup_dir": "/var/backups/test/root",
                        "auto_restore_at": future_iso,
                        "auto_restore_cleanup_key": True,
                    },
                })
                self.assertIn("恢复", app.exclusive_label(app.targets["2"]))

                # Must NOT trigger while manual action_busy is True.
                app.action_busy = True
                with patch.object(exclusive, "restore_machine") as restore_mock:
                    app._check_scheduled_restores(now=now + timedelta(hours=3))
                    restore_mock.assert_not_called()
                app.action_busy = False

                # When time reaches scheduled deadline, triggers even though active group is "B".
                with patch.object(
                    exclusive,
                    "restore_machine",
                    return_value={"original_password": "orig2", "temp_key_path": str(temp_key), "remote": {"ok": True}},
                ) as restore_mock:
                    app._check_scheduled_restores(now=now + timedelta(hours=3))
                    deadline = _time.monotonic() + 3.0
                    while app._auto_restore_running and _time.monotonic() < deadline:
                        app._drain_auto_restore_events()
                        _time.sleep(0.02)
                    app._drain_auto_restore_events()

                restore_mock.assert_called_once()
                self.assertEqual(app.targets["2"]["password"], "orig2")
                self.assertIsNone(app.targets["2"]["exclusive"])
                self.assertFalse(temp_key.exists())
                # Non-active group machine stays paused from polling.
                self.assertEqual(app.targets["2"]["due"], float("inf"))

                # Failed scheduled restore preserves original backup so manual restore still works.
                app.insert({
                    "target": ("10.0.0.3", 22, "root"),
                    "password": "temp3",
                    "key": "known",
                    "groups": ["B"],
                    "due": float("inf"),
                    "exclusive": {
                        "state": "locked",
                        "original_password": "orig3",
                        "remote_backup_dir": "/var/backups/test/root",
                        "auto_restore_at": future_iso,
                    },
                })
                with patch.object(exclusive, "restore_machine", side_effect=RuntimeError("network down")):
                    for _attempt in range(3):
                        app.targets["3"]["auto_restore_retry_at"] = 0
                        app._check_scheduled_restores(now=now + timedelta(hours=3))
                        deadline = _time.monotonic() + 3.0
                        while app._auto_restore_running and _time.monotonic() < deadline:
                            app._drain_auto_restore_events()
                            _time.sleep(0.02)
                        app._drain_auto_restore_events()
                self.assertEqual(app.targets["3"]["exclusive"]["original_password"], "orig3")
                self.assertEqual(app.exclusive_label(app.targets["3"]), "已独占 · 定时失败")
        finally:
            root.destroy()
            gc.collect()


class HighRiskSecurityRegressionTests(unittest.TestCase):
    def tearDown(self):
        gc.collect()

    @staticmethod
    def _sample_stage_response():
        return {
            "already_locked": False,
            "target_user": "root",
            "home_dir": "/root",
            "uid": 0,
            "gid": 0,
            "locked_at": "2026-12-30T10:00:00Z",
            "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
            "shadow_hash": "$6$salt$originalhash",
            "auth_keys_existed": True,
            "auth_keys_mode": 0o600,
            "auth_keys_sha256": "deadbeef",
            "auth_keys_b64": base64.b64encode(b"ssh-ed25519 AAAAC3... old@host\n").decode(),
            "auth_keys2_existed": False,
            "auth_keys2_mode": 0o600,
            "auth_keys2_sha256": "",
            "auth_keys2_b64": "",
        }

    def test_1_local_backup_save_failure_aborts_lock_and_cleans_remote_stage(self):
        row = {"target": ("10.0.0.1", 22, "root"), "password": "old-secret-password", "key": "SHA256:abc"}
        order = []
        sock, transport = MagicMock(), MagicMock()

        def fake_execute(_transport, command, **kwargs):
            label = kwargs.get("label", "")
            if "备份原始凭据" in label:
                order.append("stage")
                return json.dumps(self._sample_stage_response())
            if "清理未应用的远端暂存备份" in label:
                order.append("cleanup_staged")
                return json.dumps({"cleaned": True})
            order.append(f"unexpected:{label}")
            return json.dumps({"ok": True})

        def failing_backup_ready(_record):
            order.append("persist_failed")
            raise RuntimeError("DPAPI save failed")

        with patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                patch.object(npu, "execute", side_effect=fake_execute):
            with self.assertRaises(RuntimeError) as err:
                exclusive.lock_machine(
                    row,
                    temp_password="NewTempPass!99",
                    public_keys=SAMPLE_PUBKEY,
                    on_backup_ready=failing_backup_ready,
                )

        self.assertIn("DPAPI save failed", str(err.exception))
        self.assertEqual(order, ["stage", "persist_failed", "cleanup_staged"])
        transport.close.assert_called_once()

    def test_2_apply_script_rolls_back_keys_on_chpasswd_failure_and_lock_rolls_back(self):
        import io
        import types

        # Part A: Execute actual remote apply script with chpasswd returning non-zero.
        with tempfile.TemporaryDirectory() as directory:
            home_dir = Path(directory) / "home"
            ssh_dir = home_dir / ".ssh"
            ssh_dir.mkdir(parents=True)
            orig_ak = b"ssh-ed25519 AAAAC3... original-ak@host\n"
            orig_ak2 = b"ssh-ed25519 AAAAC3... original-ak2@host\n"
            (ssh_dir / "authorized_keys").write_bytes(orig_ak)
            (ssh_dir / "authorized_keys2").write_bytes(orig_ak2)

            backup_root = Path(directory) / "backups"
            user_bak = backup_root / "root"
            user_bak.mkdir(parents=True)
            (user_bak / "authorized_keys.bak").write_bytes(orig_ak)
            (user_bak / "authorized_keys2.bak").write_bytes(orig_ak2)
            (user_bak / "backup_meta.json").write_text(json.dumps({
                "version": 1,
                "state": "staged",
                "target_user": "root",
                "auth_keys_existed": True,
                "auth_keys_mode": 0o600,
                "auth_keys2_existed": True,
                "auth_keys2_mode": 0o600,
            }), encoding="utf-8")

            cmd = exclusive.build_apply_lock_command("root", str(backup_root), kick_others=False, keep_same_ip=False)
            script = shlex.split(cmd)[2]
            fake_pwd = types.ModuleType("pwd")
            fake_pwd.getpwnam = lambda _u: types.SimpleNamespace(pw_dir=str(home_dir), pw_uid=0, pw_gid=0)
            fake_proc = types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"chpasswd: PAM auth error\n")
            stderr_buf = io.StringIO()
            stdin_buf = io.StringIO(json.dumps({"temp_password": "NewTempPass!99", "public_keys": SAMPLE_PUBKEY + "\n"}) + "\n")

            with patch.dict(sys.modules, {"pwd": fake_pwd}), \
                    patch("os.geteuid", create=True, return_value=0), \
                    patch("os.chown", create=True), \
                    patch("subprocess.run", return_value=fake_proc), \
                    patch("sys.stdin", stdin_buf), \
                    patch("sys.stderr", stderr_buf):
                with self.assertRaises(SystemExit) as exit_ctx:
                    exec(script, {})

            self.assertEqual(exit_ctx.exception.code, 4)
            self.assertIn("已自动回滚原始公钥文件", stderr_buf.getvalue())
            self.assertEqual((ssh_dir / "authorized_keys").read_bytes(), orig_ak)
            self.assertEqual((ssh_dir / "authorized_keys2").read_bytes(), orig_ak2)

        # Part B: Host-side lock_machine triggers automatic rollback when apply_cmd fails.
        row = {"target": ("10.0.0.1", 22, "root"), "password": "old-secret-password", "key": "SHA256:abc"}
        order = []
        sock, transport = MagicMock(), MagicMock()
        on_rollback = Mock()

        def fake_execute(_transport, _command, **kwargs):
            label = kwargs.get("label", "")
            if "备份原始凭据" in label:
                order.append("stage")
                return json.dumps(self._sample_stage_response())
            if "替换密钥与密码" in label:
                order.append("apply_failed")
                raise RuntimeError("chpasswd failed")
            if "自动回滚恢复" in label:
                order.append("rollback")
                return json.dumps({"ok": True, "source": "remote", "authorized_keys": "restored", "password_method": "shadow_hash"})
            order.append(f"unexpected:{label}")
            return json.dumps({"ok": True})

        with patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                patch.object(npu, "execute", side_effect=fake_execute):
            with self.assertRaises(RuntimeError) as err:
                exclusive.lock_machine(
                    row,
                    temp_password="NewTempPass!99",
                    public_keys=SAMPLE_PUBKEY,
                    on_rollback=on_rollback,
                )

        self.assertEqual(order, ["stage", "apply_failed", "rollback"])
        self.assertIn("已自动回滚", str(err.exception))
        on_rollback.assert_called_once()

    def test_3_kick_failure_preserves_locked_state_and_connection_info_uses_temp_password(self):
        row = {"target": ("10.0.0.1", 22, "root"), "password": "old-secret-password", "key": "SHA256:abc"}
        sock, transport = MagicMock(), MagicMock()

        def fake_execute(_transport, _command, **kwargs):
            label = kwargs.get("label", "")
            if "备份原始凭据" in label:
                return json.dumps(self._sample_stage_response())
            if "替换密钥与密码" in label:
                return json.dumps({"ok": True, "removed_ak2": False, "kicked": [], "kept_same_ip": []})
            if "踢掉其他 SSH 连接" in label:
                raise RuntimeError("kick command timed out")
            raise AssertionError(f"unexpected label: {label}")

        with patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                patch.object(npu, "execute", side_effect=fake_execute), \
                patch.object(exclusive, "verify_password_login", return_value=True):
            result = exclusive.lock_machine(
                row,
                temp_password="NewTempPass!99",
                public_keys=SAMPLE_PUBKEY,
                kick_others=True,
            )

        self.assertEqual(result["backup"]["state"], "locked")
        self.assertEqual(result["backup"]["temp_password"], "NewTempPass!99")
        self.assertIn("kick command timed out", result["kick_error"])
        self.assertIn("kick command timed out", result["backup"]["kick_error"])
        self.assertTrue(result["verified"])

        # Connection dialog must copy/display temp_password even if row["password"] wasn't updated yet.
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            stale_row = {
                "target": ("10.0.0.1", 22, "root"),
                "password": "old-secret-password",
                "exclusive": result["backup"],
            }
            self.assertEqual(app._effective_display_password(stale_row), "NewTempPass!99")
            text = app._build_connection_info_text([stale_row], reveal_password=True)
            self.assertIn("临时密码：NewTempPass!99", text)
            self.assertIn("踢出会话警告：kick command timed out", text)
            self.assertNotIn("old-secret-password", text)
        finally:
            root.destroy()

    def test_4_restore_verify_failure_raises_and_preserves_backup_and_temp_key(self):
        import time as _time
        from datetime import datetime, timedelta

        with tempfile.TemporaryDirectory() as directory:
            temp_key = Path(directory) / "temp_restore.key"
            temp_key.write_text("dummy-private-key", encoding="utf-8")
            row = {
                "target": ("10.0.0.1", 22, "root"),
                "password": "NewTempPass!99",
                "key": "SHA256:abc",
                "exclusive": {
                    "state": "locked",
                    "target_user": "root",
                    "backup_root": "/var/backups/ssh-monitor-exclusive",
                    "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
                    "original_password": "old-secret-password",
                    "temp_password": "NewTempPass!99",
                    "shadow_hash": "$6$salt$originalhash",
                    "auth_keys_existed": True,
                    "auth_keys_mode": 0o600,
                    "auth_keys_sha256": "abc",
                    "auth_keys_b64": "",
                    "temp_key_path": str(temp_key),
                },
            }
            sock, transport = MagicMock(), MagicMock()
            with patch.object(exclusive, "_open_transport", return_value=(sock, transport)), \
                    patch.object(npu, "execute", return_value=json.dumps({
                        "ok": True, "source": "remote", "authorized_keys": "restored",
                        "authorized_keys2": "removed", "password_method": "shadow_hash",
                        "cleaned_remote_backup": True,
                    })), \
                    patch.object(exclusive, "verify_password_login", side_effect=RuntimeError("auth rejected")):
                with self.assertRaises(RuntimeError) as err:
                    exclusive.restore_machine(row)
            self.assertIn("已保留本地独占备份与临时私钥", str(err.exception))
            self.assertTrue(temp_key.exists())

            # Auto-restore worker must also reject verified=False without deleting exclusive record or temp key.
            module = runpy.run_path("monitor.pyw")
            root = module["tk"].Tk()
            root.withdraw()
            try:
                now = datetime.now().astimezone()
                future_iso = (now + timedelta(hours=1)).isoformat(timespec="seconds")
                with patch.object(storage, "load", return_value=[]), \
                        patch.object(module["Monitor"], "_sync_sleep_prevention"):
                    app = module["Monitor"](root)
                app.persist = Mock()
                app.persist_groups = Mock()
                row_copy = dict(row)
                row_copy["due"] = float("inf")
                row_copy["exclusive"] = dict(row["exclusive"], auto_restore_at=future_iso, auto_restore_cleanup_key=True)
                app.insert(row_copy)

                with patch.object(
                    exclusive,
                    "restore_machine",
                    return_value={
                        "original_password": "old-secret-password",
                        "temp_key_path": str(temp_key),
                        "remote": {"ok": True},
                        "verified": False,
                        "verify_error": "auth rejected",
                    },
                ):
                    app._check_scheduled_restores(now=now + timedelta(hours=2))
                    deadline = _time.monotonic() + 3.0
                    while app._auto_restore_running and _time.monotonic() < deadline:
                        app._drain_auto_restore_events()
                        _time.sleep(0.02)
                    app._drain_auto_restore_events()

                self.assertIsNotNone(app.targets["1"]["exclusive"])
                self.assertEqual(app.targets["1"]["exclusive"]["original_password"], "old-secret-password")
                self.assertTrue(temp_key.exists())
            finally:
                root.destroy()

    def test_7_corrupt_storage_backs_up_and_blocks_overwrite_in_monitor(self):
        with tempfile.TemporaryDirectory() as directory:
            cfg = Path(directory) / "machines.json"
            storage.save([
                dict(
                    target=("10.0.0.1", 22, "root"),
                    password="good-password",
                    key="SHA256:good",
                    exclusive={"state": "locked", "original_password": "orig-1"},
                ),
                dict(target=("10.0.0.2", 22, "root"), password="bad-password", key="SHA256:bad"),
            ], cfg)

            # Corrupt only the second record's encrypted password.
            raw_list = json.loads(cfg.read_text(encoding="utf-8"))
            raw_list[1]["password"] = "not-valid-base64!!!"
            corrupt_text = json.dumps(raw_list, ensure_ascii=False, indent=2)
            cfg.write_text(corrupt_text, encoding="utf-8")

            with self.assertRaises(storage.PartialLoadError) as ctx:
                storage.load(cfg)
            err = ctx.exception
            self.assertEqual(len(err.rows), 1)
            self.assertEqual(err.rows[0]["target"], ("10.0.0.1", 22, "root"))
            self.assertEqual(err.rows[0]["exclusive"]["original_password"], "orig-1")
            self.assertEqual(len(err.errors), 1)
            self.assertIsNotNone(err.backup_path)
            self.assertTrue(Path(err.backup_path).exists())
            self.assertEqual(Path(err.backup_path).read_text(encoding="utf-8"), corrupt_text)

            # Boot Monitor with that PartialLoadError -> must load healthy row read-only and refuse persist()!
            module = runpy.run_path("monitor.pyw")
            root = module["tk"].Tk()
            root.withdraw()
            try:
                with patch.object(storage, "load", side_effect=err), \
                        patch.object(module["messagebox"], "showerror") as show_err, \
                        patch.object(storage, "save") as save_mock, \
                        patch.object(storage, "save_groups") as save_groups_mock:
                    app = module["Monitor"](root)
                    self.assertTrue(app._storage_load_failed)
                    self.assertEqual(len(app.targets), 1)
                    self.assertEqual(app.targets["1"]["target"], ("10.0.0.1", 22, "root"))

                    # Normal persist returns False and never overwrites machines.json.
                    self.assertFalse(app.persist())
                    self.assertFalse(app.persist_groups())
                    save_mock.assert_not_called()
                    save_groups_mock.assert_not_called()

                    # raise_on_error=True raises (blocking exclusive lock stage_backup).
                    with self.assertRaises(RuntimeError):
                        app.persist(raise_on_error=True)
                    save_mock.assert_not_called()
                    self.assertGreaterEqual(show_err.call_count, 2)
            finally:
                root.destroy()

    def test_8_stage_backup_preserves_existing_root_mode_and_forbids_shared_roots(self):
        import builtins
        import io
        import os
        import types

        for forbidden in ("/var/tmp", "/mnt", "/mnt/share", "/media", "/data", "/workspace", "/var/backups"):
            with self.assertRaises(ValueError):
                exclusive.validate_backup_dir(forbidden)

        with tempfile.TemporaryDirectory() as directory:
            home_dir = Path(directory) / "home"
            (home_dir / ".ssh").mkdir(parents=True)
            (home_dir / ".ssh" / "authorized_keys").write_text(SAMPLE_PUBKEY + "\n", encoding="utf-8")

            existing_root = Path(directory) / "shared_existing"
            existing_root.mkdir()
            fresh_root = Path(directory) / "fresh_root"

            real_open = builtins.open

            def run_stage(backup_root_path):
                cmd = exclusive.build_stage_backup_command("root", str(backup_root_path))
                script = shlex.split(cmd)[2]
                fake_pwd = types.ModuleType("pwd")
                fake_pwd.getpwnam = lambda _u: types.SimpleNamespace(pw_dir=str(home_dir), pw_uid=0, pw_gid=0)
                chmod_calls = []
                real_chmod = os.chmod

                def tracking_chmod(p, mode):
                    chmod_calls.append((os.path.normpath(str(p)), mode))
                    return real_chmod(p, mode)

                def fake_open(p, *args, **kwargs):
                    if str(p) == "/etc/shadow":
                        return io.StringIO("root:$6$salt$hash:19000:0:99999:7:::\n")
                    return real_open(p, *args, **kwargs)

                stdout_buf = io.StringIO()
                with patch.dict(sys.modules, {"pwd": fake_pwd}), \
                        patch("os.geteuid", create=True, return_value=0), \
                        patch("os.chmod", side_effect=tracking_chmod), \
                        patch("builtins.open", side_effect=fake_open), \
                        patch("sys.stdout", stdout_buf):
                    exec(script, {})
                return json.loads(stdout_buf.getvalue()), chmod_calls

            res1, chmods1 = run_stage(existing_root)
            self.assertFalse(res1["already_locked"])
            norm_existing = os.path.normpath(str(existing_root))
            norm_user1 = os.path.normpath(str(existing_root / "root"))
            self.assertNotIn((norm_existing, 0o700), chmods1)
            self.assertIn((norm_user1, 0o700), chmods1)

            res2, chmods2 = run_stage(fresh_root)
            self.assertFalse(res2["already_locked"])
            norm_fresh = os.path.normpath(str(fresh_root))
            norm_user2 = os.path.normpath(str(fresh_root / "root"))
            self.assertIn((norm_fresh, 0o700), chmods2)
            self.assertIn((norm_user2, 0o700), chmods2)

    def test_new1_nonempty_user_dir_blocked_and_cleanup_never_rmtree(self):
        import builtins
        import io
        import types

        with tempfile.TemporaryDirectory() as directory:
            home_dir = Path(directory) / "home"
            (home_dir / ".ssh").mkdir(parents=True)
            (home_dir / ".ssh" / "authorized_keys").write_text(SAMPLE_PUBKEY + "\n", encoding="utf-8")

            # Existing non-empty user_backup_dir without backup_meta.json MUST be rejected by stage script.
            busy_root = Path(directory) / "busy_root"
            busy_user = busy_root / "root"
            busy_user.mkdir(parents=True)
            keep_file = busy_user / "important_user_data.txt"
            keep_file.write_text("keep-me", encoding="utf-8")

            real_open = builtins.open
            fake_pwd = types.ModuleType("pwd")
            fake_pwd.getpwnam = lambda _u: types.SimpleNamespace(pw_dir=str(home_dir), pw_uid=0, pw_gid=0)

            def fake_open(p, *args, **kwargs):
                if str(p) == "/etc/shadow":
                    return io.StringIO("root:$6$salt$hash:19000:0:99999:7:::\n")
                return real_open(p, *args, **kwargs)

            stage_script = shlex.split(exclusive.build_stage_backup_command("root", str(busy_root)))[2]
            err_buf = io.StringIO()
            with patch.dict(sys.modules, {"pwd": fake_pwd}), \
                    patch("os.geteuid", create=True, return_value=0), \
                    patch("builtins.open", side_effect=fake_open), \
                    patch("sys.stderr", err_buf):
                with self.assertRaises(SystemExit) as ex:
                    exec(stage_script, {})
            self.assertEqual(ex.exception.code, 8)
            self.assertTrue(keep_file.exists())

            # Cleanup script deletes ONLY our 4 known files and NEVER recursively deletes unrelated files!
            (busy_user / "backup_meta.json").write_text(json.dumps({"state": "staged"}), encoding="utf-8")
            (busy_user / "authorized_keys.bak").write_text("old", encoding="utf-8")
            cleanup_script = shlex.split(exclusive.build_cleanup_staged_backup_command("root", str(busy_root)))[2]
            out_buf = io.StringIO()
            with patch("os.geteuid", create=True, return_value=0), patch("sys.stdout", out_buf):
                exec(cleanup_script, {})
            out = json.loads(out_buf.getvalue())
            self.assertTrue(out["cleaned"])
            self.assertFalse(out["removed_dir"])
            self.assertFalse((busy_user / "backup_meta.json").exists())
            self.assertFalse((busy_user / "authorized_keys.bak").exists())
            self.assertTrue(keep_file.exists())

    def test_new2_new3_new4_new5_and_auth_pause_and_busy_exit_guards(self):
        import time as _time
        from datetime import datetime, timedelta

        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with tempfile.TemporaryDirectory() as directory:
                temp_key = Path(directory) / "shared_temp.key"
                temp_key.write_text("dummy", encoding="utf-8")
                with patch.object(storage, "load", return_value=[]), \
                        patch.object(module["Monitor"], "_sync_sleep_prevention"):
                    app = module["Monitor"](root)

                # NEW-2: Partial storage load failure MUST disable temp-key cleanup so unloaded hosts keep their key!
                app._storage_load_failed = True
                self.assertFalse(app._cleanup_unused_temp_key(str(temp_key)))
                self.assertTrue(temp_key.exists())
                app._storage_load_failed = False

                # NEW-4: persist(include_groups=False) saves machines.json independently; groups.json error does not fail machines.json save!
                with patch.object(storage, "save") as save_m, \
                        patch.object(storage, "save_groups", side_effect=OSError("groups readonly")) as save_g, \
                        patch.object(module["messagebox"], "showwarning"):
                    self.assertTrue(app.persist(raise_on_error=True, include_groups=False))
                    save_m.assert_called_once()
                    save_g.assert_not_called()
                    self.assertTrue(app.persist(raise_on_error=True, include_groups=True))
                    save_g.assert_called_once()

                # #3 Connection dialog never copies original_password when temp_password is missing in staged state.
                staged_no_temp = {
                    "target": ("10.0.0.9", 22, "root"),
                    "password": "orig-secret-password",
                    "exclusive": {"state": "staged", "original_password": "orig-secret-password"},
                }
                self.assertEqual(app._effective_display_password(staged_no_temp), "")

                # NEW-3 (#4): RestoreVerificationError stops auto-restore immediately (0 auto-retries!).
                now = datetime.now().astimezone()
                future_iso = (now + timedelta(hours=1)).isoformat(timespec="seconds")
                app.persist = Mock(return_value=True)
                app.insert({
                    "target": ("10.0.0.8", 22, "root"),
                    "password": "temp8",
                    "key": "known",
                    "due": float("inf"),
                    "exclusive": {
                        "state": "locked",
                        "original_password": "orig8",
                        "temp_key_path": str(temp_key),
                        "remote_backup_dir": "/var/backups/test/root",
                        "auto_restore_at": future_iso,
                        "auto_restore_cleanup_key": True,
                    },
                })
                with patch.object(
                    exclusive,
                    "restore_machine",
                    side_effect=exclusive.RestoreVerificationError("verify failed after restore"),
                ) as restore_mock:
                    app._check_scheduled_restores(now=now + timedelta(hours=2))
                    deadline = _time.monotonic() + 3.0
                    while app._auto_restore_running and _time.monotonic() < deadline:
                        app._drain_auto_restore_events()
                        _time.sleep(0.02)
                    app._drain_auto_restore_events()
                    self.assertEqual(restore_mock.call_count, 1)
                    self.assertEqual(app.targets["1"]["exclusive"]["state"], "restore_unverified")
                    self.assertTrue(app.targets["1"].get("auto_restore_failed"))
                    self.assertTrue(temp_key.exists())
                    # Subsequent scheduled checks must NOT auto-retry full restore!
                    app.targets["1"].pop("auto_restore_retry_at", None)
                    app._check_scheduled_restores(now=now + timedelta(hours=3))
                    self.assertEqual(restore_mock.call_count, 1)

                # NEW-5: failed_kicks reported by remote kick script populate kick_error while preserving locked state.
                row_k = {"target": ("10.0.0.7", 22, "root"), "password": "old", "key": "SHA256:k"}
                sock_k, tr_k = MagicMock(), MagicMock()

                def fake_exec_fk(_t, _cmd, **kwargs):
                    lbl = kwargs.get("label", "")
                    if "备份原始凭据" in lbl:
                        return json.dumps(self._sample_stage_response())
                    if "替换密钥与密码" in lbl:
                        return json.dumps({"ok": True, "removed_ak2": False, "kicked": [], "kept_same_ip": []})
                    return json.dumps({
                        "ok": False,
                        "kicked": [],
                        "kept_same_ip": [],
                        "failed_kicks": [{"pid": 2001, "error": "Operation not permitted"}],
                    })

                with patch.object(exclusive, "_open_transport", return_value=(sock_k, tr_k)), \
                        patch.object(npu, "execute", side_effect=fake_exec_fk), \
                        patch.object(exclusive, "verify_password_login", return_value=True):
                    res_fk = exclusive.lock_machine(row_k, "NewTempPass!99", SAMPLE_PUBKEY, kick_others=True)
                self.assertEqual(res_fk["backup"]["state"], "locked")
                self.assertIn("2001", res_fk["kick_error"])

                # #11: Definite password AuthenticationException pauses immediately (1 try, no 4x faillock hammer);
                # PAM auth timeout keeps pause=False for retries.
                with patch.object(module["socket"], "create_connection"), \
                        patch.object(module["paramiko"], "Transport") as tr_cls, \
                        patch.dict(module["Monitor"].probe.__globals__, fingerprint=lambda _k: "known"), \
                        patch.object(exclusive, "authenticate_transport", side_effect=module["paramiko"].AuthenticationException("Authentication failed.")):
                    tr_cls.return_value.__enter__.return_value = MagicMock()
                    app.probe("1", ("10.0.0.8", 22, "root"), "wrong", "known", {"target": ("10.0.0.8", 22, "root"), "password": "wrong", "key": "known"}, 1)
                ev_fail = app.events.get_nowait()
                self.assertTrue(ev_fail[3])  # pause == True immediately

                with patch.object(module["socket"], "create_connection"), \
                        patch.object(module["paramiko"], "Transport") as tr_cls, \
                        patch.dict(module["Monitor"].probe.__globals__, fingerprint=lambda _k: "known"), \
                        patch.object(exclusive, "authenticate_transport", side_effect=module["paramiko"].AuthenticationException("Authentication timeout.")):
                    tr_cls.return_value.__enter__.return_value = MagicMock()
                    app.probe("1", ("10.0.0.8", 22, "root"), "pw", "known", {"target": ("10.0.0.8", 22, "root"), "password": "pw", "key": "known"}, 1)
                ev_to = app.events.get_nowait()
                self.assertFalse(ev_to[3])  # pause == False for PAM timeout

                # #13: Tray exit / on_close blocked while action_busy or _auto_restore_running is True.
                app.action_busy = True
                with patch.object(module["messagebox"], "showwarning") as warn_box, \
                        patch.object(app, "_show_main_window") as show_main:
                    app._tray_queue.put("exit")
                    self.assertFalse(app._drain_tray_actions())
                    warn_box.assert_called_once()
                    show_main.assert_called_once()
                    self.assertTrue(root.winfo_exists())
                app.action_busy = False
        finally:
            if root.winfo_exists():
                root.destroy()

    def test_round3_targeted_fixes_staged_schedule_unverified_state_persist_eof_and_missing_key(self):
        import time as _time
        from datetime import datetime, timedelta

        # #4: Missing "key" field in machines.json is rejected cleanly by storage.load() as PartialLoadError.
        with tempfile.TemporaryDirectory() as directory:
            cfg = Path(directory) / "machines.json"
            storage.save([dict(target=("10.0.0.1", 22, "root"), password="pw1", key="SHA256:ok")], cfg)
            raw_items = json.loads(cfg.read_text(encoding="utf-8"))
            raw_items[0].pop("key")
            cfg.write_text(json.dumps(raw_items), encoding="utf-8")
            with self.assertRaises(storage.PartialLoadError) as ctx:
                storage.load(cfg)
            self.assertEqual(len(ctx.exception.rows), 0)
            self.assertEqual(len(ctx.exception.errors), 1)

        # #6: Empty EOFError() during kick_others sets non-empty kick_error ("EOFError") while staying locked.
        row_eof = {"target": ("10.0.0.2", 22, "root"), "password": "old", "key": "SHA256:k"}
        sock_e, tr_e = MagicMock(), MagicMock()

        def fake_exec_eof(_t, _cmd, **kwargs):
            lbl = kwargs.get("label", "")
            if "备份原始凭据" in lbl:
                return json.dumps(self._sample_stage_response())
            if "替换密钥与密码" in lbl:
                return json.dumps({"ok": True, "removed_ak2": False, "kicked": [], "kept_same_ip": []})
            raise EOFError()

        with patch.object(exclusive, "_open_transport", return_value=(sock_e, tr_e)), \
                patch.object(npu, "execute", side_effect=fake_exec_eof), \
                patch.object(exclusive, "verify_password_login", return_value=True):
            res_eof = exclusive.lock_machine(row_eof, "NewTempPass!99", SAMPLE_PUBKEY, kick_others=True)
        self.assertEqual(res_eof["backup"]["state"], "locked")
        self.assertEqual(res_eof["kick_error"], "EOFError")
        self.assertEqual(res_eof["backup"]["kick_error"], "EOFError")

        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with tempfile.TemporaryDirectory() as directory:
                temp_key = Path(directory) / "keep_on_persist_fail.key"
                temp_key.write_text("dummy", encoding="utf-8")
                now = datetime.now().astimezone()
                past_iso = (now - timedelta(minutes=10)).isoformat(timespec="seconds")
                future_iso = (now + timedelta(hours=1)).isoformat(timespec="seconds")

                # NEW-6: Staged record with auto_restore_at must NEVER trigger missed-schedule or auto-restore!
                staged_row = {
                    "target": ("10.0.0.3", 22, "root"),
                    "password": "orig3",
                    "key": "known",
                    "due": float("inf"),
                    "exclusive": {
                        "state": "staged",
                        "original_password": "orig3",
                        "temp_password": "temp3",
                        "auto_restore_at": past_iso,
                    },
                }
                with patch.object(storage, "load", return_value=[staged_row]), \
                        patch.object(storage, "load_groups", return_value={"groups": [], "active_group": storage.ALL_GROUP}), \
                        patch.object(module["Monitor"], "_sync_sleep_prevention"):
                    app = module["Monitor"](root)
                self.assertFalse(app.targets["1"].get("auto_restore_missed", False))
                with patch.object(exclusive, "restore_machine") as restore_mock:
                    app._check_scheduled_restores(now=now + timedelta(hours=2))
                    restore_mock.assert_not_called()

                # NEW-7: verify_failed clears credentials_active & auto_restore_at so connection info shows
                # original password & verify error, and schedule menu entry is disabled.
                app.persist = Mock(return_value=True)
                app.insert({
                    "target": ("10.0.0.4", 22, "root"),
                    "password": "temp4",
                    "key": "known",
                    "due": float("inf"),
                    "exclusive": {
                        "state": "locked",
                        "credentials_active": True,
                        "original_password": "orig4",
                        "temp_password": "temp4",
                        "auto_restore_at": future_iso,
                        "temp_key_path": str(temp_key),
                    },
                })
                with patch.object(
                    exclusive,
                    "restore_machine",
                    side_effect=exclusive.RestoreVerificationError("orig pw rejected"),
                ):
                    app._check_scheduled_restores(now=now + timedelta(hours=2))
                    deadline = _time.monotonic() + 3.0
                    while app._auto_restore_running and _time.monotonic() < deadline:
                        app._drain_auto_restore_events()
                        _time.sleep(0.02)
                    app._drain_auto_restore_events()

                ex4 = app.targets["2"]["exclusive"]
                self.assertEqual(ex4["state"], "restore_unverified")
                self.assertFalse(ex4["credentials_active"])
                self.assertNotIn("auto_restore_at", ex4)
                info_txt = app._build_connection_info_text([app.targets["2"]], reveal_password=True)
                self.assertIn("备份原密码：orig4", info_txt)
                self.assertIn("恢复验登异常：orig pw rejected", info_txt)
                # Legacy restore_unverified record with stale credentials_active=True must also show original password & error.
                legacy_unverified = {
                    "target": ("10.0.0.4", 22, "root"),
                    "password": "temp4",
                    "exclusive": {
                        "state": "restore_unverified",
                        "credentials_active": True,
                        "original_password": "orig4",
                        "temp_password": "temp4",
                        "restore_verify_error": "legacy err",
                    },
                }
                legacy_txt = app._build_connection_info_text([legacy_unverified], reveal_password=True)
                self.assertIn("备份原密码：orig4", legacy_txt)
                self.assertIn("恢复验登异常：legacy err", legacy_txt)
                app.table.selection_set("2")
                app.render()
                self.assertEqual(str(app.operation_popup.entrycget("设置定时恢复…", "state")), "disabled")

                # #3: When persist() returns False during auto-restore completion, temp key MUST NOT be deleted!
                app.persist = Mock(return_value=False)
                app.insert({
                    "target": ("10.0.0.5", 22, "root"),
                    "password": "temp5",
                    "key": "known",
                    "due": float("inf"),
                    "exclusive": {
                        "state": "locked",
                        "original_password": "orig5",
                        "temp_password": "temp5",
                        "temp_key_path": str(temp_key),
                        "auto_restore_at": future_iso,
                        "auto_restore_cleanup_key": True,
                    },
                })
                # Clear temp_key_path from row 2 so row 3 is the only reference to temp_key.
                app.targets["2"]["exclusive"]["temp_key_path"] = None
                with patch.object(
                    exclusive,
                    "restore_machine",
                    return_value={"original_password": "orig5", "temp_key_path": str(temp_key), "remote": {"ok": True}, "verified": True},
                ):
                    app._check_scheduled_restores(now=now + timedelta(hours=2))
                    deadline = _time.monotonic() + 3.0
                    while app._auto_restore_running and _time.monotonic() < deadline:
                        app._drain_auto_restore_events()
                        _time.sleep(0.02)
                    app._drain_auto_restore_events()
                self.assertTrue(temp_key.exists())
        finally:
            if root.winfo_exists():
                root.destroy()


if __name__ == "__main__":
    unittest.main()
