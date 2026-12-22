import gc
import json
import runpy
import tkinter as tk
import unittest
from unittest.mock import MagicMock, Mock, patch

import paramiko

import actions
import exclusive
import npu
import ssh_keys
import ssh_transport
import storage

SAMPLE_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl tester@host"


class PersistentSshAndRetryTests(unittest.TestCase):
    def test_open_transport_retries_transient_banner_and_auth_timeouts_only(self):
        row = {"target": ("10.0.0.5", 22, "root"), "password": "pw", "key": "known"}

        # 1. Banner timeout + auth timeout -> retries and succeeds on 3rd attempt with keepalive enabled
        t_banner = MagicMock()
        t_banner.start_client.side_effect = paramiko.SSHException("Error reading SSH protocol banner")

        t_auth_to = MagicMock()
        t_auth_to.is_active.return_value = True
        t_auth_to.initial_kex_done = True
        t_auth_to.auth_password.side_effect = paramiko.AuthenticationException("Authentication timeout.")

        t_ok = MagicMock()
        t_ok.is_active.return_value = True
        t_ok.initial_kex_done = True
        t_ok.is_authenticated.return_value = True

        retries_seen = []
        with patch.object(ssh_transport.socket, "create_connection", side_effect=[MagicMock(), MagicMock(), MagicMock()]) as conn, \
                patch.object(ssh_transport.paramiko, "Transport", side_effect=[t_banner, t_auth_to, t_ok]), \
                patch.object(ssh_transport, "host_key_fingerprint", return_value="known"), \
                patch.object(ssh_transport.time, "sleep") as sleep_mock:
            sock, tr = ssh_transport.open_transport(
                row,
                retries=3,
                retry_delay=0.5,
                on_retry=lambda attempt, total, exc: retries_seen.append((attempt, total, type(exc).__name__)),
            )
        self.assertIs(tr, t_ok)
        self.assertEqual(conn.call_count, 3)
        self.assertEqual(len(retries_seen), 2)
        self.assertEqual(sleep_mock.call_count, 2)
        t_ok.set_keepalive.assert_called_once_with(ssh_transport.DEFAULT_KEEPALIVE_INTERVAL)
        ssh_transport.close_session_pair(sock, tr)

        # 2. Real authentication failure (wrong password) must NOT retry
        t_bad_pw = MagicMock()
        t_bad_pw.is_active.return_value = True
        t_bad_pw.initial_kex_done = True
        t_bad_pw.auth_password.side_effect = paramiko.AuthenticationException("Authentication failed.")
        with patch.object(ssh_transport.socket, "create_connection", return_value=MagicMock()) as conn2, \
                patch.object(ssh_transport.paramiko, "Transport", return_value=t_bad_pw), \
                patch.object(ssh_transport, "host_key_fingerprint", return_value="known"), \
                patch.object(ssh_transport.time, "sleep") as sleep_mock2:
            with self.assertRaises(paramiko.AuthenticationException):
                ssh_transport.open_transport(row, retries=3, retry_delay=0.1)
        self.assertEqual(conn2.call_count, 1)
        sleep_mock2.assert_not_called()

        # 3. ConnectionRefusedError must NOT retry
        with patch.object(ssh_transport.socket, "create_connection", side_effect=ConnectionRefusedError("refused")) as conn3, \
                patch.object(ssh_transport.time, "sleep") as sleep_mock3:
            with self.assertRaises(ConnectionRefusedError):
                ssh_transport.open_transport(row, retries=3, retry_delay=0.1)
        self.assertEqual(conn3.call_count, 1)
        sleep_mock3.assert_not_called()

        # 4. Host fingerprint mismatch must NOT retry
        t_fp = MagicMock()
        t_fp.is_active.return_value = True
        t_fp.initial_kex_done = True
        with patch.object(ssh_transport.socket, "create_connection", return_value=MagicMock()) as conn4, \
                patch.object(ssh_transport.paramiko, "Transport", return_value=t_fp), \
                patch.object(ssh_transport, "host_key_fingerprint", return_value="DIFFERENT"), \
                patch.object(ssh_transport.time, "sleep") as sleep_mock4:
            with self.assertRaises(RuntimeError):
                ssh_transport.open_transport(row, retries=3, retry_delay=0.1)
        self.assertEqual(conn4.call_count, 1)
        sleep_mock4.assert_not_called()

    def test_monitor_reuses_persistent_session_and_auto_reconnects_on_drop(self):
        module = runpy.run_path("monitor.pyw")
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tk unavailable: {exc}")
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]), \
                    patch.object(storage, "load_groups", return_value={"groups": ["A", "B"], "active_group": "A"}), \
                    patch.object(root, "after"):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.persist_groups = Mock()
            app.defined_groups = ["A", "B"]
            app.active_group = "A"

            app.insert({
                "target": ("10.0.0.10", 22, "root"),
                "password": "pw",
                "key": "known",
                "groups": ["A"],
                "due": float("inf"),
            })
            ident = "1"
            row = app.targets[ident]

            sock1 = MagicMock()
            sock1.__enter__.return_value = sock1
            tr1 = MagicMock()
            tr1.__enter__.return_value = tr1
            tr1.is_active.return_value = True
            tr1.is_authenticated.return_value = True

            fake_res = {"devices": [], "processes": [], "raw": "", "warning": ""}
            with patch.object(module["socket"], "create_connection", return_value=sock1) as conn_mock, \
                    patch.object(module["paramiko"], "Transport", return_value=tr1) as tr_factory, \
                    patch.dict(module["Monitor"].probe.__globals__, fingerprint=lambda _k: "known"), \
                    patch.object(npu, "collect", return_value=fake_res) as collect_mock:
                # Probe 1: establishes persistent connection and caches it
                app.probe(ident, row["target"], row["password"], row["key"], dict(row), row["generation"])
                with patch.object(root, "after"):
                    app.tick()
                self.assertEqual(conn_mock.call_count, 1)
                self.assertEqual(tr_factory.call_count, 1)
                tr1.set_keepalive.assert_called_once_with(ssh_transport.DEFAULT_KEEPALIVE_INTERVAL)
                self.assertIn(ident, app._sessions)
                self.assertFalse(row["session_reused"])
                self.assertEqual(row["session_reuse_count"], 0)

                # Probe 2 & 3: reuse the cached transport with ZERO new TCP/SSH connections
                app.probe(ident, row["target"], row["password"], row["key"], dict(row), row["generation"])
                with patch.object(root, "after"):
                    app.tick()
                app.probe(ident, row["target"], row["password"], row["key"], dict(row), row["generation"])
                with patch.object(root, "after"):
                    app.tick()
                self.assertEqual(conn_mock.call_count, 1)
                self.assertEqual(tr_factory.call_count, 1)
                self.assertEqual(collect_mock.call_count, 3)
                self.assertTrue(row["session_reused"])
                self.assertEqual(row["session_reuse_count"], 2)

            # Probe 4: cached transport drops mid-collect -> auto closes dead transport and reconnects cleanly
            sock2 = MagicMock()
            sock2.__enter__.return_value = sock2
            tr2 = MagicMock()
            tr2.__enter__.return_value = tr2
            tr2.is_active.return_value = True
            tr2.is_authenticated.return_value = True

            def flaky_collect(transport, elevation=None):
                if transport is tr1:
                    tr1.is_active.return_value = False
                    raise EOFError("connection dropped by peer")
                return fake_res

            with patch.object(module["socket"], "create_connection", return_value=sock2) as conn_mock2, \
                    patch.object(module["paramiko"], "Transport", return_value=tr2) as tr_factory2, \
                    patch.dict(module["Monitor"].probe.__globals__, fingerprint=lambda _k: "known"), \
                    patch.object(npu, "collect", side_effect=flaky_collect):
                app.probe(ident, row["target"], row["password"], row["key"], dict(row), row["generation"])
                with patch.object(root, "after"):
                    app.tick()
            self.assertEqual(conn_mock2.call_count, 1)
            self.assertEqual(tr_factory2.call_count, 1)
            tr1.close.assert_called()
            self.assertEqual(row["connection_status"], "连接成功")
            self.assertIs(app._sessions[ident]["transport"], tr2)

            # Switching away from group "A" to "B" closes cached session for machine in "A"
            app.switch_group("B")
            self.assertNotIn(ident, app._sessions)
            tr2.close.assert_called()

            # Switch back to "A", place a fresh session, verify reconnect_selected & on_close clean it up
            app.switch_group("A")
            tr3 = MagicMock()
            tr3.is_active.return_value = True
            tr3.is_authenticated.return_value = True
            app._sessions[ident] = {
                "sock": MagicMock(),
                "transport": tr3,
                "auth_sig": app._session_auth_sig(row, row["target"], row["password"], row["key"]),
                "auth_method": "password",
                "reuse_count": 0,
            }
            app.table.selection_set(ident)
            app.reconnect_selected()
            self.assertNotIn(ident, app._sessions)
            tr3.close.assert_called()

            # Verify on_close closes all active sessions
            tr4 = MagicMock()
            tr4.is_active.return_value = True
            tr4.is_authenticated.return_value = True
            app._sessions[ident] = {
                "sock": MagicMock(),
                "transport": tr4,
                "auth_sig": app._session_auth_sig(row, row["target"], row["password"], row["key"]),
                "auth_method": "password",
                "reuse_count": 0,
            }
            app.on_close()
            self.assertEqual(app._sessions, {})
            tr4.close.assert_called()
        finally:
            try:
                if root.winfo_exists():
                    root.destroy()
            except tk.TclError:
                pass
            gc.collect()

    def test_exclusive_actions_and_ssh_keys_reuse_borrowed_transport(self):
        row = {"target": ("10.0.0.20", 22, "root"), "password": "oldpw", "key": "known", "exclusive": None}
        live_tr = MagicMock()
        live_tr.is_active.return_value = True
        live_tr.is_authenticated.return_value = True

        # 1. preflight_check_machine reuses live transport without calling _open_transport or closing live_tr
        pf_json = json.dumps({"ok": True, "errors": [], "warnings": [], "info": {}})
        with patch.object(exclusive, "check_local_dpapi_ready"), \
                patch.object(exclusive, "_open_transport") as open_mock, \
                patch.object(npu, "execute", return_value=pf_json) as exec_mock:
            pf = exclusive.preflight_check_machine(row, transport=live_tr)
        self.assertTrue(pf["ok"])
        open_mock.assert_not_called()
        self.assertIs(exec_mock.call_args.args[0], live_tr)
        live_tr.close.assert_not_called()

        # 2. lock_machine reuses live transport for stage, apply, and kick without calling _open_transport
        stage_json = json.dumps({
            "already_locked": False,
            "locked_at": "2026-12-22 22:00:00",
            "remote_backup_dir": "/var/backups/ssh-monitor-exclusive/root",
            "shadow_hash": "$6$salt$hash",
            "auth_keys_existed": True,
            "auth_keys_mode": 0o600,
            "auth_keys_sha256": "abc",
            "auth_keys_b64": "",
            "auth_keys2_existed": False,
            "auth_keys2_mode": 0o600,
            "auth_keys2_sha256": "",
            "auth_keys2_b64": "",
        })
        kick_json = json.dumps({"kicked": [], "kept_same_ip": []})
        with patch.object(exclusive, "_open_transport") as open_mock, \
                patch.object(exclusive, "find_matching_private_key", return_value=None), \
                patch.object(exclusive, "verify_password_login", return_value=True), \
                patch.object(npu, "execute", side_effect=[stage_json, '{"ok":true}', kick_json]) as exec_mock:
            outcome = exclusive.lock_machine(row, "TempPass!2026", SAMPLE_PUBKEY, transport=live_tr)
        self.assertEqual(outcome["backup"]["state"], "locked")
        open_mock.assert_not_called()
        self.assertEqual(exec_mock.call_count, 3)
        for call in exec_mock.call_args_list:
            self.assertIs(call.args[0], live_tr)
        live_tr.close.assert_not_called()

        # 3. restore_machine reuses live transport without calling _open_transport
        locked_row = dict(row)
        locked_row["password"] = "TempPass!2026"
        locked_row["exclusive"] = outcome["backup"]
        restore_json = json.dumps({"authorized_keys": "restored", "password_method": "chpasswd -e", "source": "remote"})
        with patch.object(exclusive, "_open_transport") as open_mock, \
                patch.object(exclusive, "verify_password_login", return_value=True), \
                patch.object(npu, "execute", return_value=restore_json) as exec_mock:
            res = exclusive.restore_machine(locked_row, transport=live_tr)
        self.assertEqual(res["original_password"], "oldpw")
        open_mock.assert_not_called()
        self.assertIs(exec_mock.call_args.args[0], live_tr)

        # 4. actions.run reuses live transport, and falls back to open_transport if live transport drops
        with patch.object(ssh_transport, "open_transport") as open_mock, \
                patch.object(npu, "execute", return_value="ok") as exec_mock:
            out = actions.run(row, "echo ok", kind="wall", transport=live_tr)
        self.assertEqual(out, "ok")
        open_mock.assert_not_called()

        dead_tr = MagicMock()
        dead_tr.is_active.return_value = True
        dead_tr.is_authenticated.return_value = True
        fresh_sock, fresh_tr = MagicMock(), MagicMock()

        def dead_then_ok(tr, *_args, **_kwargs):
            if tr is dead_tr:
                dead_tr.is_active.return_value = False
                raise EOFError("dead channel")
            return "recovered"

        with patch.object(ssh_transport, "open_transport", return_value=(fresh_sock, fresh_tr)) as open_mock, \
                patch.object(npu, "execute", side_effect=dead_then_ok):
            out2 = actions.run(row, "echo ok", kind="wall", transport=dead_tr)
        self.assertEqual(out2, "recovered")
        open_mock.assert_called_once()
        fresh_tr.close.assert_called_once()

        # 5. ssh_keys.scan_remote_authorized_keys reuses live transport without calling _open_transport
        scan_json = json.dumps({"path": "/root/.ssh/authorized_keys", "exists": True, "mode": "600", "entries": []})
        with patch.object(exclusive, "_open_transport") as open_mock, \
                patch.object(npu, "execute", return_value=scan_json) as exec_mock:
            scan = ssh_keys.scan_remote_authorized_keys(row, local_keys=[], transport=live_tr)
        self.assertTrue(scan["exists"])
        open_mock.assert_not_called()
        self.assertIs(exec_mock.call_args.args[0], live_tr)


if __name__ == "__main__":
    unittest.main()
