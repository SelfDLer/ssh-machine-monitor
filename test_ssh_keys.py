import gc
import json
import os
import runpy
import sys
import tempfile
import tkinter as tk
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import exclusive
import npu
import ssh_keys
import storage


class SshKeysUnitTests(unittest.TestCase):
    def test_parse_authorized_key_line_handles_plain_options_and_invalid(self):
        _pem, pub, fp = exclusive.generate_temp_keypair(label="alice@host")
        parsed = ssh_keys.parse_authorized_key_line(pub)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["key_type"], "ssh-ed25519")
        self.assertEqual(parsed["fingerprint"], fp)
        self.assertEqual(parsed["comment"], "alice@host")
        self.assertEqual(parsed["options"], "")

        opt_line = f'from="10.0.0.1",command="/bin/echo hi" {pub}'
        parsed_opt = ssh_keys.parse_authorized_key_line(opt_line)
        self.assertIsNotNone(parsed_opt)
        self.assertEqual(parsed_opt["fingerprint"], fp)
        self.assertEqual(parsed_opt["options"], 'from="10.0.0.1",command="/bin/echo hi"')
        self.assertEqual(parsed_opt["comment"], "alice@host")

        self.assertIsNone(ssh_keys.parse_authorized_key_line(""))
        self.assertIsNone(ssh_keys.parse_authorized_key_line("# comment ssh-ed25519 AAAA"))
        self.assertIsNone(ssh_keys.parse_authorized_key_line("ssh-ed25519 !!!not_base64!!! bad"))

    def test_generate_validate_and_list_local_keys_including_standalone_private(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            created = ssh_keys.generate_local_keypair("id_ed25519_test", ssh_dir=tmpdir, comment="dev@pc")
            self.assertTrue(os.path.isfile(created["private_key_path"]))
            self.assertTrue(os.path.isfile(created["pub_path"]))
            self.assertEqual(created["comment"], "dev@pc")

            # Must refuse to overwrite existing keypair
            with self.assertRaises(FileExistsError):
                ssh_keys.generate_local_keypair("id_ed25519_test", ssh_dir=tmpdir)

            # Invalid names rejected
            for bad in ("", "../escape", "foo.pub", "bad/name"):
                with self.assertRaises(ValueError):
                    ssh_keys.generate_local_keypair(bad, ssh_dir=tmpdir)

            # Validation passes on private key, rejects .pub and missing path
            chk = ssh_keys.validate_private_key_file(created["private_key_path"])
            self.assertTrue(chk["ok"])
            self.assertEqual(chk["fingerprint"], created["fingerprint"])
            self.assertFalse(ssh_keys.validate_private_key_file(created["pub_path"])["ok"])
            self.assertFalse(ssh_keys.validate_private_key_file(str(Path(tmpdir) / "missing"))["ok"])

            # Create a standalone private key without a .pub file
            pem2, _pub2, fp2 = exclusive.generate_temp_keypair(label="standalone")
            standalone_path = exclusive.save_temp_private_key(pem2, directory=tmpdir, name="custom_cluster.key")

            discovered = ssh_keys.list_local_keys(ssh_dir=tmpdir)
            by_priv = {item["private_key_path"]: item for item in discovered if item.get("private_key_path")}
            self.assertIn(created["private_key_path"], by_priv)
            self.assertIn(standalone_path, by_priv)
            self.assertEqual(by_priv[standalone_path]["fingerprint"], fp2)
            self.assertTrue(by_priv[standalone_path]["usable_private"])

    def test_storage_ssh_key_path_roundtrip_and_backward_compatibility(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = Path(tmpdir) / "machines.json"
            with patch.object(storage, "protect", side_effect=lambda data, decrypt=False: data):
                storage.save([
                    {
                        "target": ("10.0.0.1", 22, "root"),
                        "password": "secret",
                        "key": "SHA256:host1",
                        "ssh_key_path": r"C:\Users\demo\.ssh\id_ed25519",
                        "groups": ["A"],
                    },
                    {
                        "target": ("10.0.0.2", 22, "root"),
                        "password": "secret2",
                        "key": "SHA256:host2",
                        "groups": [],
                    },
                ], path=cfg)
                loaded = storage.load(path=cfg)
            self.assertEqual(loaded[0]["ssh_key_path"], r"C:\Users\demo\.ssh\id_ed25519")
            self.assertEqual(loaded[1]["ssh_key_path"], "")

    def test_preferred_auth_key_path_respects_lock_precedence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pem1, _, _ = exclusive.generate_temp_keypair(label="regular")
            pem2, _, _ = exclusive.generate_temp_keypair(label="exclusive")
            reg_key = exclusive.save_temp_private_key(pem1, directory=tmpdir, name="id_regular")
            exc_key = exclusive.save_temp_private_key(pem2, directory=tmpdir, name="id_exclusive")

            # Unlocked row uses configured ssh_key_path
            unlocked_row = {"ssh_key_path": reg_key, "exclusive": None}
            self.assertEqual(exclusive.preferred_auth_key_path(unlocked_row), reg_key)

            # Locked row strictly prefers exclusive temp_key_path, NOT pre-lock ssh_key_path
            locked_row = {
                "ssh_key_path": reg_key,
                "exclusive": {"state": "locked", "temp_key_path": exc_key},
            }
            self.assertEqual(exclusive.preferred_auth_key_path(locked_row), exc_key)

            # Locked row with missing exclusive key does NOT fall back to pre-lock ssh_key_path
            locked_no_key = {
                "ssh_key_path": reg_key,
                "exclusive": {"state": "locked", "temp_key_path": str(Path(tmpdir) / "gone")},
            }
            self.assertIsNone(exclusive.preferred_auth_key_path(locked_no_key))

            # authenticate_transport tries ssh_key_path first when unlocked, falls back to password
            transport = Mock()
            transport.is_authenticated.return_value = True
            method = exclusive.authenticate_transport(transport, "root", "pw", row=unlocked_row)
            self.assertEqual(method, "publickey")
            transport.auth_publickey.assert_called_once()
            transport.auth_password.assert_not_called()

            transport2 = Mock()
            transport2.auth_publickey.side_effect = RuntimeError("rejected")
            method2 = exclusive.authenticate_transport(transport2, "root", "pw", row=unlocked_row)
            self.assertEqual(method2, "password")
            transport2.auth_password.assert_called_once_with("root", "pw")


class SshKeysRemoteWorkflowTests(unittest.TestCase):
    def test_scan_remote_authorized_keys_matches_local_keys(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            k1 = ssh_keys.generate_local_keypair("id_ed25519_a", ssh_dir=tmpdir, comment="me@pc")
            _pem_other, pub_other, fp_other = exclusive.generate_temp_keypair(label="colleague@other")
            parsed_other = ssh_keys.parse_authorized_key_line(pub_other)

            row = {"target": ("10.0.0.1", 22, "root"), "password": "pw", "key": "SHA256:host", "exclusive": None}
            fake_sock, fake_transport = Mock(), Mock()
            remote_json = json.dumps({
                "ok": True,
                "path": "/root/.ssh/authorized_keys",
                "exists": True,
                "mode": "0o600",
                "pubkey_auth_disabled": False,
                "entries": [
                    {
                        "line_no": 1,
                        "key_type": parsed_other["key_type"],
                        "key_blob": parsed_other["key_blob"],
                        "fingerprint": fp_other,
                        "comment": "colleague@other",
                        "options": "",
                    },
                    {
                        "line_no": 2,
                        "key_type": k1["key_type"],
                        "key_blob": k1["key_blob"],
                        "fingerprint": k1["fingerprint"],
                        "comment": "me@pc",
                        "options": "",
                    },
                ],
            })
            local_list = ssh_keys.list_local_keys(ssh_dir=tmpdir)
            with patch.object(exclusive, "_open_transport", return_value=(fake_sock, fake_transport)), \
                    patch.object(npu, "execute", return_value=remote_json):
                res = ssh_keys.scan_remote_authorized_keys(row, local_keys=local_list)

            self.assertEqual(len(res["entries"]), 2)
            self.assertFalse(res["entries"][0]["is_local"])
            self.assertTrue(res["entries"][1]["is_local"])
            self.assertEqual(len(res["matched_local_keys"]), 1)
            self.assertEqual(res["matched_local_keys"][0]["private_key_path"], k1["private_key_path"])
            self.assertEqual(res["matched_local_keys"][0]["line_no"], 2)

    def test_apply_authorized_keys_change_blocks_locked_and_runs_two_phase_safe_replace(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            new_k = ssh_keys.generate_local_keypair("id_new", ssh_dir=tmpdir, comment="new@pc")
            old_k = ssh_keys.generate_local_keypair("id_old", ssh_dir=tmpdir, comment="old@pc")

            # Locked host must be rejected outright
            locked_row = {
                "target": ("10.0.0.1", 22, "root"),
                "password": "pw",
                "key": "SHA256:host",
                "exclusive": {"state": "locked"},
            }
            with self.assertRaises(RuntimeError) as ctx:
                ssh_keys.apply_authorized_keys_change(locked_row, add_keys=[new_k["public_key"]])
            self.assertIn("独占锁定", str(ctx.exception))

            # Unconfirmed host fingerprint must be rejected
            unconfirmed_row = {"target": ("10.0.0.1", 22, "root"), "password": "pw", "key": None, "exclusive": None}
            with self.assertRaises(RuntimeError):
                ssh_keys.apply_authorized_keys_change(unconfirmed_row, add_keys=[new_k["public_key"]])

            row = {"target": ("10.0.0.1", 22, "root"), "password": "pw", "key": "SHA256:host", "exclusive": None}

            # Case 1: Two-phase replace when verify SUCCEEDS -> phase 1 adds only, verify runs, phase 3 removes old
            events = []

            def fake_exec(_t, _cmd, stdin_payload=None, **_kw):
                payload = json.loads(stdin_payload)
                events.append(("exec", payload))
                if payload["add_keys"]:
                    return json.dumps({
                        "ok": True,
                        "added": [new_k["fingerprint"]],
                        "already_present": [],
                        "removed": [],
                        "total_keys": 3,
                    })
                return json.dumps({
                    "ok": True,
                    "added": [],
                    "already_present": [],
                    "removed": [old_k["fingerprint"]],
                    "total_keys": 2,
                })

            def fake_verify(_row, kp):
                events.append(("verify", kp))
                return True

            with patch.object(exclusive, "_open_transport", return_value=(Mock(), Mock())), \
                    patch.object(npu, "execute", side_effect=fake_exec), \
                    patch.object(exclusive, "verify_pubkey_login", side_effect=fake_verify):
                res = ssh_keys.apply_authorized_keys_change(
                    row,
                    add_keys=[new_k["public_key"]],
                    remove_identities=[(old_k["key_type"], old_k["key_blob"])],
                    verify_new_key_path=new_k["private_key_path"],
                )

            self.assertTrue(res["verified"])
            self.assertEqual(res["added"], [new_k["fingerprint"]])
            self.assertEqual(res["removed"], [old_k["fingerprint"]])
            self.assertEqual(len(events), 3)
            self.assertEqual(events[0][0], "exec")
            self.assertEqual(events[0][1]["remove_identities"], [])
            self.assertEqual(events[1], ("verify", new_k["private_key_path"]))
            self.assertEqual(events[2][0], "exec")
            self.assertEqual(events[2][1]["add_keys"], [])
            self.assertEqual(events[2][1]["remove_identities"], [[old_k["key_type"], old_k["key_blob"]]])

            # Case 2: Two-phase replace when verify FAILS -> old key MUST NOT be removed!
            events2 = []

            def fake_exec2(_t, _cmd, stdin_payload=None, **_kw):
                payload = json.loads(stdin_payload)
                events2.append(("exec", payload))
                return json.dumps({"ok": True, "added": [new_k["fingerprint"]], "already_present": [], "removed": [], "total_keys": 3})

            with patch.object(exclusive, "_open_transport", return_value=(Mock(), Mock())), \
                    patch.object(npu, "execute", side_effect=fake_exec2), \
                    patch.object(exclusive, "verify_pubkey_login", side_effect=RuntimeError("pubkey rejected")):
                with self.assertRaises(RuntimeError) as ctx2:
                    ssh_keys.apply_authorized_keys_change(
                        row,
                        add_keys=[new_k["public_key"]],
                        remove_identities=[(old_k["key_type"], old_k["key_blob"])],
                        verify_new_key_path=new_k["private_key_path"],
                    )
            self.assertIn("已中止删除旧公钥", str(ctx2.exception))
            self.assertEqual(len(events2), 1)  # Only add phase ran; remove phase was never executed!

    def test_remote_modify_script_preserves_other_keys_dedups_and_removes_targeted(self):
        """Execute the actual generated remote Python script against a temporary authorized_keys file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            home_dir = Path(tmpdir)
            ssh_dir = home_dir / ".ssh"
            ssh_dir.mkdir()
            ak_file = ssh_dir / "authorized_keys"

            _p1, pub_other, _fp_other = exclusive.generate_temp_keypair(label="colleague@host")
            _p2, pub_old, fp_old = exclusive.generate_temp_keypair(label="my-old@pc")
            _p3, pub_new, fp_new = exclusive.generate_temp_keypair(label="my-new@pc")
            parsed_old = ssh_keys.parse_authorized_key_line(pub_old)

            ak_file.write_text(
                "# existing header comment\n"
                f'from="10.0.0.9" {pub_other}\n'
                f"{pub_old}\n",
                encoding="utf-8",
            )

            cmd = ssh_keys.build_modify_authorized_keys_command("root")
            # Extract the python script inside `python3 -c '...'`
            import shlex
            parts = shlex.split(cmd)
            self.assertEqual(parts[:2], ["python3", "-c"])
            script_code = parts[2]

            fake_pwd = types.ModuleType("pwd")
            fake_pwd.getpwnam = lambda _u: types.SimpleNamespace(pw_dir=str(home_dir), pw_uid=0, pw_gid=0)

            import io
            payload_add = json.dumps({"add_keys": [pub_new, pub_new], "remove_identities": []})
            stdout_buf = io.StringIO()
            with patch.dict(sys.modules, {"pwd": fake_pwd}), \
                    patch.object(os, "geteuid", create=True, return_value=1000), \
                    patch("shutil.which", return_value=None), \
                    patch.object(sys, "stdin", io.StringIO(payload_add)), \
                    patch.object(sys, "stdout", stdout_buf):
                exec(compile(script_code, "<modify_ak>", "exec"), {"__name__": "__main__"})
            res_add = json.loads(stdout_buf.getvalue())
            self.assertEqual(res_add["added"], [fp_new])
            self.assertEqual(res_add["already_present"], [fp_new])
            self.assertEqual(res_add["total_keys"], 3)

            # Now remove ONLY old key; colleague key with options + comment + new key must stay untouched!
            payload_rem = json.dumps({
                "add_keys": [],
                "remove_identities": [[parsed_old["key_type"], parsed_old["key_blob"]]],
            })
            stdout_buf2 = io.StringIO()
            with patch.dict(sys.modules, {"pwd": fake_pwd}), \
                    patch.object(os, "geteuid", create=True, return_value=1000), \
                    patch("shutil.which", return_value=None), \
                    patch.object(sys, "stdin", io.StringIO(payload_rem)), \
                    patch.object(sys, "stdout", stdout_buf2):
                exec(compile(script_code, "<modify_ak>", "exec"), {"__name__": "__main__"})
            res_rem = json.loads(stdout_buf2.getvalue())
            self.assertEqual(res_rem["removed"], [fp_old])
            self.assertEqual(res_rem["total_keys"], 2)

            final_text = ak_file.read_text(encoding="utf-8")
            self.assertIn("# existing header comment", final_text)
            self.assertIn(f'from="10.0.0.9" {pub_other}', final_text)
            self.assertIn(pub_new, final_text)
            self.assertNotIn(pub_old, final_text)


class MonitorSshKeyIntegrationTests(unittest.TestCase):
    def tearDown(self):
        gc.collect()
    def test_monitor_entry_add_edit_and_powershell_with_ssh_key_path(self):
        module = runpy.run_path(str(Path(__file__).with_name("monitor.pyw")))
        root = tk.Tk()
        root.withdraw()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                created = ssh_keys.generate_local_keypair("id_ed25519_ui", ssh_dir=tmpdir, comment="ui@pc")
                with patch.object(storage, "load", return_value=[]), \
                        patch.object(storage, "load_groups", return_value={"groups": [], "active_group": storage.ALL_GROUP}), \
                        patch.object(ssh_keys, "list_local_keys", return_value=ssh_keys.list_local_keys(ssh_dir=tmpdir)):
                    app = module["Monitor"](root)
                    app.persist = Mock()
                    app.persist_groups = Mock()

                    # Add machine with password + optional ssh_key_path
                    app.new_machine()
                    for entry, val in zip(app.fields, ("10.0.0.8", "22", "root", "pw123")):
                        entry.delete(0, tk.END)
                        entry.insert(0, val)
                    app.ssh_key_var.set(created["private_key_path"])
                    app.add()

                    self.assertEqual(len(app.targets), 1)
                    row = next(iter(app.targets.values()))
                    self.assertEqual(row["ssh_key_path"], created["private_key_path"])
                    self.assertEqual(app.row_ssh_key_path(row, require_exists=True), created["private_key_path"])

                    ps_cmd = app.build_powershell_ssh_command(row)
                    self.assertIn("-i", ps_cmd[-1])
                    self.assertIn(created["private_key_path"], ps_cmd[-1])

                    # Edit reloads configured key; password still required
                    ident = next(iter(app.targets.keys()))
                    app.table.selection_set(ident)
                    app.edit()
                    self.assertEqual(app._resolve_entry_ssh_key_path(), created["private_key_path"])

                    # Blank password must still be rejected
                    app.fields[3].delete(0, tk.END)
                    with patch.object(module["messagebox"], "showerror") as err_mock:
                        app.add()
                        err_mock.assert_called_once()
                    self.assertEqual(len(app.targets), 1)
        finally:
            root.destroy()
            gc.collect()


if __name__ == "__main__":
    unittest.main()
