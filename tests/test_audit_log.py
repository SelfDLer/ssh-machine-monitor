import gc
from pathlib import Path
import runpy
import tempfile
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

from core import audit_log, storage


class AuditLogAndCleanupTests(unittest.TestCase):
    def test_redaction_filtering_rotation_and_clear(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            secret_pw = "SuperSecret!99"
            fake_hash = "$6$salt123$abcdef1234567890"
            fake_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef\n-----END OPENSSH PRIVATE KEY-----"

            ok = audit_log.write(
                "独占锁定",
                f"锁定失败 pw={secret_pw} hash={fake_hash}\n{fake_pem}",
                level="ERROR",
                target=("10.0.0.1", 22, "root"),
                redact_secrets=(secret_pw,),
                base_dir=base,
            )
            self.assertTrue(ok)
            audit_log.write("定时恢复", "第 1/3 次重试", level="WARN", target=("10.0.0.2", 22, "root"), base_dir=base)
            audit_log.write("连接状态", "连接成功", level="INFO", target=("10.0.0.3", 22, "root"), base_dir=base)

            all_lines = audit_log.read_recent(max_lines=100, base_dir=base)
            self.assertEqual(len(all_lines), 3)
            self.assertNotIn(secret_pw, all_lines[0])
            self.assertNotIn(fake_hash, all_lines[0])
            self.assertNotIn("abcdef", all_lines[0])
            self.assertIn("***", all_lines[0])
            self.assertIn("[REDACTED PRIVATE KEY]", all_lines[0])
            self.assertIn("10.0.0.1:22", all_lines[0])

            warn_err = audit_log.read_recent(level_filter="WARN_ERROR", base_dir=base)
            self.assertEqual(len(warn_err), 2)
            only_err = audit_log.read_recent(level_filter="ERROR", base_dir=base)
            self.assertEqual(len(only_err), 1)
            only_sched = audit_log.read_recent(category_filter="定时恢复", base_dir=base)
            self.assertEqual(len(only_sched), 1)
            self.assertGreater(audit_log.total_size_bytes(base_dir=base), 0)

            # Force rotation with small MAX_LOG_BYTES and ensure chronological order across backups
            with patch.object(audit_log, "MAX_LOG_BYTES", 220), patch.object(audit_log, "BACKUP_COUNT", 2):
                for idx in range(12):
                    audit_log.write("批量操作", f"batch-entry-{idx:02d}-" + ("x" * 60), base_dir=base)
            self.assertTrue((base / "logs" / "monitor.log").is_file())
            self.assertTrue((base / "logs" / "monitor.log.1").is_file())
            rotated = audit_log.read_recent(max_lines=50, base_dir=base)
            self.assertIn("batch-entry-11-", rotated[-1])
            self.assertLessEqual(audit_log.total_size_bytes(base_dir=base), 1200)

            audit_log.clear_logs(base_dir=base)
            self.assertEqual(audit_log.read_recent(base_dir=base), [])
            self.assertEqual(audit_log.total_size_bytes(base_dir=base), 0)

    def test_default_logging_suppressed_under_unittest_without_opt_in(self):
        # Prevents unit tests from writing noise into the real user AppData log file.
        with patch.dict("os.environ", {}, clear=False):
            self.assertFalse(audit_log.write("系统", "should not write to real appdata"))
        # Normal monitor.pyw / frozen runtime MUST remain active even though paramiko/invoke loads unittest.
        fake_main = type("MainMod", (), {"__file__": r"C:\app\monitor.pyw"})()
        with patch.dict("sys.modules", {"__main__": fake_main}, clear=False), \
                patch.object(audit_log.sys, "argv", ["monitor.pyw"]):
            self.assertTrue(audit_log._logging_active())
        with patch.object(audit_log.sys, "frozen", True, create=True), \
                patch.object(audit_log.sys, "argv", ["MachineMonitor-v0.12.0.exe"]):
            self.assertTrue(audit_log._logging_active())
        with patch.object(audit_log.sys, "frozen", True, create=True), \
                patch.object(audit_log.sys, "argv", ["MachineMonitor-v0.12.0.exe", "--smoke-test"]):
            self.assertFalse(audit_log._logging_active())

    def test_monitor_log_viewer_transition_dedup_and_orphan_temp_key_cleanup(self):
        module = runpy.run_path("monitor.pyw")
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tk unavailable: {exc}")
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]), \
                    patch.object(root, "after"):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.persist_groups = Mock()

            app.insert({
                "target": ("10.0.0.9", 22, "root"),
                "password": "pw",
                "key": "known",
                "due": float("inf"),
            })

            # Repeated identical healthy ticks must log ONLY the first status transition, zero 10s spam.
            ok_res = {"devices": [], "processes": [], "raw": "", "warning": ""}
            with patch.object(audit_log, "write") as log_mock, patch.object(root, "after"):
                app.events.put(("1", "连接成功", None, False, ok_res, "采集成功"))
                app.tick()
                app.events.put(("1", "连接成功", None, False, ok_res, "采集成功"))
                app.tick()
                app.events.put(("1", "连接成功", None, False, ok_res, "采集成功"))
                app.tick()
            conn_calls = [c for c in log_mock.call_args_list if c.args and c.args[0] == "连接状态"]
            self.assertEqual(len(conn_calls), 1)

            # Orphan temp key cleanup preserves keys still referenced by any locked/staged machine,
            # and deletes keys once zero machines reference them.
            with tempfile.TemporaryDirectory() as tmpdir:
                shared_key = Path(tmpdir) / "shared.key"
                shared_key.write_text("dummy", encoding="utf-8")
                orphan_key = Path(tmpdir) / "orphan.key"
                orphan_key.write_text("dummy", encoding="utf-8")

                app.targets["1"]["exclusive"] = {"state": "locked", "temp_key_path": str(shared_key)}
                self.assertFalse(app._cleanup_unused_temp_key(str(shared_key)))
                self.assertTrue(shared_key.exists())

                self.assertTrue(app._cleanup_unused_temp_key(str(orphan_key)))
                self.assertFalse(orphan_key.exists())

                # Once the last machine referencing shared_key is unlocked, cleanup removes it too.
                app.targets["1"]["exclusive"] = None
                self.assertTrue(app._cleanup_unused_temp_key(str(shared_key)))
                self.assertFalse(shared_key.exists())

                # Log viewer dialog constructs cleanly against an isolated log directory.
                with patch.object(storage, "app_data_dir", return_value=Path(tmpdir)):
                    audit_log.write("系统", "dialog smoke line", base_dir=Path(tmpdir))
                    app.open_log_dialog()
                    for child in list(root.winfo_children()):
                        if isinstance(child, tk.Toplevel) and child is not app.entry_window:
                            child.destroy()
        finally:
            try:
                if root.winfo_exists():
                    root.destroy()
            except tk.TclError:
                pass
            gc.collect()


if __name__ == "__main__":
    unittest.main()
