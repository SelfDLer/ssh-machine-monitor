import gc
from pathlib import Path
import runpy
import tempfile
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

from core import storage


class FloatingWidgetTests(unittest.TestCase):
    def test_ui_prefs_roundtrip_and_sanitization(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pref_path = Path(tmpdir) / "ui_prefs.json"
            self.assertEqual(storage.load_ui_prefs(pref_path), storage.default_ui_prefs())

            storage.save_ui_prefs(
                {
                    "floating_enabled": True,
                    "floating_x": 1240,
                    "floating_y": 680,
                    "floating_alert": False,
                    "floating_scope": "common",
                },
                path=pref_path,
            )
            loaded = storage.load_ui_prefs(pref_path)
            self.assertTrue(loaded["floating_enabled"])
            self.assertEqual((loaded["floating_x"], loaded["floating_y"]), (1240, 680))
            self.assertFalse(loaded["floating_alert"])
            self.assertEqual(loaded["floating_scope"], "common")

            # Invalid scope/coords fall back cleanly.
            pref_path.write_text('{"floating_scope": "bogus", "floating_x": "bad", "floating_y": true}', encoding="utf-8")
            sanitized = storage.load_ui_prefs(pref_path)
            self.assertEqual(sanitized["floating_scope"], "current")
            self.assertIsNone(sanitized["floating_x"])
            self.assertIsNone(sanitized["floating_y"])

    def test_floating_capsule_lifecycle_live_updates_pulse_and_scope(self):
        module = runpy.run_path("monitor.pyw")
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Tk unavailable: {exc}")
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]), \
                    patch.object(storage, "load_groups", return_value={"groups": ["常用", "14柜"], "active_group": storage.ALL_GROUP}), \
                    patch.object(root, "after", return_value="after_id"):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.persist_groups = Mock()

            # Default closed under test/clean profile
            self.assertFalse(app.is_floating_open())
            self.assertEqual(app.floating_btn.cget("text"), "悬浮窗")

            app.insert({
                "target": ("10.0.1.1", 22, "root"),
                "password": "pw",
                "key": "known",
                "groups": ["常用"],
                "due": float("inf"),
            })
            app.insert({
                "target": ("10.0.1.2", 22, "root"),
                "password": "pw",
                "key": "known",
                "groups": ["14柜"],
                "due": float("inf"),
            })

            busy_snap = {
                "devices": [{"id": "0", "name": "Ascend950", "occupation": "被占用", "health": "OK",
                             "utilization": "80", "memory": "4096 / 65536", "temperature": "50", "power": "200"}],
                "processes": [{"device": "0", "pid": 11, "name": "python", "memory": "4096", "cwd": "/work"}],
                "raw": "",
                "warning": "",
            }
            idle_snap = {
                "devices": [{"id": "0", "name": "Ascend950", "occupation": "未发现占用进程", "health": "OK",
                             "utilization": "0", "memory": "0 / 65536", "temperature": "35", "power": "80"}],
                "processes": [],
                "raw": "",
                "warning": "",
            }

            with patch.object(root, "after", return_value="after_id"):
                app.events.put(("1", "连接成功", None, False, busy_snap, "采集成功"))
                app.events.put(("2", "连接成功", None, False, busy_snap, "采集成功"))
                app.tick()

                # Open floating capsule while all machines are busy
                app.toggle_floating_widget()
                self.assertTrue(app.is_floating_open())
                self.assertEqual(app.floating_btn.cget("text"), "悬浮窗 ✓")
                self.assertEqual(len(app._floating_last_snapshot["idle"]), 0)
                self.assertEqual(app._floating_last_snapshot["busy_count"], 2)
                self.assertEqual(app._floating_pulse_remaining, 0)

                # Machine 1 becomes idle (0 -> 1): triggers gentle pulse reminder!
                app.events.put(("1", "连接成功", None, False, idle_snap, "采集成功"))
                app.tick()
                self.assertEqual(len(app._floating_last_snapshot["idle"]), 1)
                self.assertEqual(app._floating_last_snapshot["idle"][0]["addr"], "10.0.1.1:22")
                self.assertGreater(app._floating_pulse_remaining, 0)

                # Machine 2 hits error while machine 1 is idle
                app.targets["2"]["resources"] = {"devices": [], "processes": [], "raw": "", "warning": "D 状态卡死", "error_kind": "driver_hang"}
                app.refresh_overview()
                self.assertEqual(len(app._floating_last_snapshot["abnormal"]), 1)
                self.assertEqual(len(app._floating_last_snapshot["idle"]), 1)

                # Switching scope to "common" filters to the 常用 group only (1 machine: 10.0.1.1)
                app._set_floating_scope("common")
                self.assertEqual(app._floating_last_snapshot["total"], 1)
                self.assertEqual(len(app._floating_last_snapshot["idle"]), 1)
                self.assertEqual(len(app._floating_last_snapshot["abnormal"]), 0)

                # Hover popup populates cleanly and clicking a row focuses the machine in main table.
                popup = tk.Toplevel(root)
                popup.withdraw()
                app._floating_popup = popup
                app._populate_floating_popup(popup, app._floating_last_snapshot)
                self.assertGreater(len(popup.winfo_children()), 0)
                app._floating_focus_machine("1")
                self.assertEqual(app.table.selection(), ("1",))

                # Close floating capsule restores button label and cleans up popup.
                app.close_floating_widget(restore_main=False, persist=False)
                self.assertFalse(app.is_floating_open())
                self.assertEqual(app.floating_btn.cget("text"), "悬浮窗")
        finally:
            try:
                if root.winfo_exists():
                    root.destroy()
            except tk.TclError:
                pass
            gc.collect()


if __name__ == "__main__":
    unittest.main()
