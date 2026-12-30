import gc
import os
import runpy
import shlex
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from core import exclusive, storage


class MacOSCompatTests(unittest.TestCase):
    def tearDown(self):
        storage._POSIX_MASTER_KEY_CACHE = None
        gc.collect()

    def test_posix_aesgcm_protect_roundtrip_and_keychain_priority(self):
        storage._POSIX_MASTER_KEY_CACHE = None
        saved_keys = []
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_app_dir = Path(tmpdir) / "MachineMonitor"

            def fake_write(raw):
                saved_keys.append(raw)
                return True

            with patch.object(storage, "app_data_dir", return_value=fake_app_dir), \
                    patch.object(storage, "_read_macos_keychain_key", return_value=None), \
                    patch.object(storage, "_write_macos_keychain_key", side_effect=fake_write):
                blob = storage._protect_posix(b"super-secret-password", decrypt=False)
                self.assertTrue(blob.startswith(storage._POSIX_MAGIC))
                self.assertEqual(len(saved_keys), 1)
                self.assertEqual(len(saved_keys[0]), 32)
                # Must not write local fallback key file when Keychain succeeded
                self.assertFalse((fake_app_dir / ".master.key").exists())

                plain = storage._protect_posix(blob, decrypt=True)
                self.assertEqual(plain, b"super-secret-password")

                # Tampered ciphertext must fail authentication
                tampered = blob[:-1] + bytes([blob[-1] ^ 0xFF])
                with self.assertRaises(Exception):
                    storage._protect_posix(tampered, decrypt=True)

            # Re-reading after clearing cache uses Keychain key cleanly
            storage._POSIX_MASTER_KEY_CACHE = None
            with patch.object(storage, "app_data_dir", return_value=fake_app_dir), \
                    patch.object(storage, "_read_macos_keychain_key", return_value=saved_keys[0]):
                self.assertEqual(storage._protect_posix(blob, decrypt=True), b"super-secret-password")

    def test_posix_protect_falls_back_to_master_key_file_when_keychain_unavailable(self):
        storage._POSIX_MASTER_KEY_CACHE = None
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_app_dir = Path(tmpdir) / "MachineMonitor"
            with patch.object(storage, "app_data_dir", return_value=fake_app_dir), \
                    patch.object(storage, "_read_macos_keychain_key", return_value=None), \
                    patch.object(storage, "_write_macos_keychain_key", return_value=False):
                blob = storage._protect_posix(b"fallback-secret", decrypt=False)
                key_file = fake_app_dir / ".master.key"
                self.assertTrue(key_file.is_file())

                # Simulate fresh process restart: clear cache and decrypt using persisted key file
                storage._POSIX_MASTER_KEY_CACHE = None
                self.assertEqual(storage._protect_posix(blob, decrypt=True), b"fallback-secret")

    def test_app_data_dir_and_exclusive_keys_dir_on_macos(self):
        with tempfile.TemporaryDirectory() as fake_home:
            with patch.object(storage.sys, "platform", "darwin"), \
                    patch.object(storage.Path, "home", return_value=Path(fake_home)):
                app_dir = storage.app_data_dir()
                self.assertEqual(app_dir, Path(fake_home) / "Library" / "Application Support" / "MachineMonitor")
                self.assertEqual(
                    exclusive.default_keys_dir(),
                    Path(fake_home) / "Library" / "Application Support" / "MachineMonitor" / "exclusive_keys",
                )

    def test_monitor_build_terminal_ssh_command_quotes_spaces_and_quotes_safely(self):
        module = runpy.run_path(str(Path(__file__).resolve().parent.parent / "monitor.pyw"))
        root = tk.Tk()
        root.withdraw()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                key_file = Path(tmpdir) / "my 'mac' key"
                key_file.write_text("dummy", encoding="utf-8")
                with patch.object(storage, "load", return_value=[]), \
                        patch.object(storage, "load_groups", return_value={"groups": [], "active_group": storage.ALL_GROUP}):
                    app = module["Monitor"](root)
                    app.persist = Mock()
                    app.persist_groups = Mock()
                    row = {
                        "target": ("10.10.1.2", 2222, "root"),
                        "password": "pw",
                        "key": "known",
                        "ssh_key_path": str(key_file),
                        "exclusive": None,
                    }
                    cmd = app.build_terminal_ssh_command(row)
                    self.assertEqual(cmd[0], "osascript")
                    self.assertIn("--", cmd)
                    ssh_cmd = cmd[-1]
                    parsed = shlex.split(ssh_cmd)
                    self.assertEqual(parsed, ["ssh", "-i", str(key_file), "-p", "2222", "root@10.10.1.2"])
        finally:
            root.destroy()
            gc.collect()

    def test_15_macos_keychain_read_failure_never_generates_or_overwrites_key(self):
        import types

        storage._POSIX_MASTER_KEY_CACHE = None
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_app_dir = Path(tmpdir) / "MachineMonitor"
            fake_key = b"\x11" * 32
            with patch.object(storage, "app_data_dir", return_value=fake_app_dir), \
                    patch.object(storage, "_read_macos_keychain_key", return_value=fake_key):
                blob = storage._protect_posix(b"precious-backup", decrypt=False)

            # Case A: Keychain temporarily locked / denied (rc=128 != 44) -> raises KeychainReadError, never writes!
            storage._POSIX_MASTER_KEY_CACHE = None
            locked_proc = types.SimpleNamespace(returncode=128, stdout="", stderr="User interaction is not allowed.")
            with patch.object(storage.sys, "platform", "darwin"), \
                    patch.object(storage, "app_data_dir", return_value=fake_app_dir), \
                    patch.object(storage.subprocess, "run", return_value=locked_proc) as run_mock, \
                    patch.object(storage, "_write_macos_keychain_key") as write_mock:
                with self.assertRaises(storage.KeychainReadError):
                    storage._protect_posix(blob, decrypt=True)
                with self.assertRaises(storage.KeychainReadError):
                    storage._protect_posix(b"new-data", decrypt=False)
            write_mock.assert_not_called()
            self.assertFalse((fake_app_dir / ".master.key").exists())
            self.assertEqual(run_mock.call_count, 2)

            # Case B: Keychain returns item-not-found (rc=44) during decrypt=True -> NEVER creates new key!
            storage._POSIX_MASTER_KEY_CACHE = None
            missing_proc = types.SimpleNamespace(returncode=44, stdout="", stderr="The specified item could not be found in the keychain.")
            with patch.object(storage.sys, "platform", "darwin"), \
                    patch.object(storage, "app_data_dir", return_value=fake_app_dir), \
                    patch.object(storage.subprocess, "run", return_value=missing_proc), \
                    patch.object(storage, "_write_macos_keychain_key") as write_mock2:
                with self.assertRaises(storage.KeychainReadError):
                    storage._protect_posix(blob, decrypt=True)
            write_mock2.assert_not_called()
            self.assertFalse((fake_app_dir / ".master.key").exists())

            # Case C: _write_macos_keychain_key must NOT pass -U (no silent overwrite of existing Keychain key).
            ok_proc = types.SimpleNamespace(returncode=0, stdout="", stderr="")
            with patch.object(storage.sys, "platform", "darwin"), \
                    patch.object(storage.subprocess, "run", return_value=ok_proc) as write_run:
                self.assertTrue(storage._write_macos_keychain_key(fake_key))
            cmd_args = write_run.call_args.args[0]
            self.assertNotIn("-U", cmd_args)

    def test_smoke_test_initializes_gui_and_storage_cleanly(self):
        module = runpy.run_path(str(Path(__file__).resolve().parent.parent / "monitor.pyw"))
        module["run_smoke_test"]()
        gc.collect()


if __name__ == "__main__":
    unittest.main()
