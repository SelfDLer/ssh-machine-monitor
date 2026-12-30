import gc
from pathlib import Path
import runpy
import tempfile
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

from core import platform_utils, storage
from ui import floating_widget, tray_icon


class FloatingWidgetTests(unittest.TestCase):
    def test_ui_prefs_roundtrip_and_sanitization(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pref_path = Path(tmpdir) / "ui_prefs.json"
            self.assertEqual(storage.load_ui_prefs(pref_path), storage.default_ui_prefs())

            storage.save_ui_prefs(
                {
                    "floating_enabled": True,
                    "floating_dock": "float",
                    "floating_x": 1240,
                    "floating_y": 680,
                    "floating_alert": False,
                    "floating_scope": "common",
                    "close_to_tray": False,
                },
                path=pref_path,
            )
            loaded = storage.load_ui_prefs(pref_path)
            self.assertTrue(loaded["floating_enabled"])
            self.assertEqual(loaded["floating_dock"], "float")
            self.assertEqual((loaded["floating_x"], loaded["floating_y"]), (1240, 680))
            self.assertFalse(loaded["floating_alert"])
            self.assertEqual(loaded["floating_scope"], "common")
            self.assertFalse(loaded["close_to_tray"])

            # Invalid scope/dock/coords fall back cleanly.
            pref_path.write_text(
                '{"floating_scope": "bogus", "floating_dock": "side", "floating_x": "bad", "floating_y": true}',
                encoding="utf-8",
            )
            sanitized = storage.load_ui_prefs(pref_path)
            self.assertEqual(sanitized["floating_scope"], "current")
            self.assertEqual(sanitized["floating_dock"], storage.default_ui_prefs()["floating_dock"])
            self.assertIsNone(sanitized["floating_x"])
            self.assertIsNone(sanitized["floating_y"])

    def test_compute_taskbar_dock_rect_geometry_and_auto_hide(self):
        # Real Windows 11 2560x1440 taskbar layout: vertically centered & 10px left of TrayNotifyWnd.
        slot = floating_widget.compute_taskbar_dock_rect(
            tray_rect=(0, 1392, 2560, 1440),
            notify_rect=(2315, 1392, 2560, 1440),
            rebar_rect=(926, 1392, 1370, 1440),
            screen_w=2560,
            screen_h=1440,
            width=140,
            height=34,
        )
        self.assertEqual(slot, (2165, 1399, 1392, 1440))

        # Auto-hidden taskbar slid off bottom edge returns None.
        hidden = floating_widget.compute_taskbar_dock_rect(
            tray_rect=(0, 1438, 2560, 1486),
            notify_rect=(2315, 1438, 2560, 1486),
            rebar_rect=(926, 1438, 1370, 1486),
            screen_w=2560,
            screen_h=1440,
            width=140,
            height=34,
        )
        self.assertIsNone(hidden)

        # Narrow screen avoids overlapping ReBarWindow32 app icons.
        tight = floating_widget.compute_taskbar_dock_rect(
            tray_rect=(0, 720, 1280, 768),
            notify_rect=(1050, 720, 1280, 768),
            rebar_rect=(200, 720, 920, 768),
            screen_w=1280,
            screen_h=768,
            width=140,
            height=34,
        )
        self.assertIsNotNone(tight)
        self.assertGreaterEqual(tight[0], 900)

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

                # #9: When previously-idle machine 1 hits 1st/2nd NPU timeout (retaining stale idle snapshot),
                # floating capsule MUST NOT list it as idle or allow copy_idle_ips to hand it out!
                app.events.put(("1", "连接成功", None, False, None, "NPU 采集超时（SSH 已连接）：超过 28 秒"))
                app.tick()
                self.assertEqual(app.targets["1"]["npu_timeouts"], 1)
                self.assertEqual(len(app._floating_last_snapshot["idle"]), 0)
                self.assertTrue(any(it["addr"] == "10.0.1.1:22" and it.get("stale_timeout") for it in app._floating_last_snapshot["abnormal"]))
                # Recover machine 1 back to healthy idle for the remaining checks.
                app.events.put(("1", "连接成功", None, False, idle_snap, "采集成功"))
                app.tick()
                self.assertEqual(len(app._floating_last_snapshot["idle"]), 1)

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

                # Copy idle IPs copies bare IPs (no :port) for easy pasting to agents.
                copied = []
                with patch.object(app, "_copy_text_silent", side_effect=lambda t: (copied.append(t), True)[1]):
                    idle_text = app.copy_idle_ips()
                    self.assertEqual(idle_text, "10.0.1.1")
                    self.assertEqual(copied[-1], "10.0.1.1")
                    app._floating_copy_ip("10.0.1.2")
                    self.assertEqual(copied[-1], "10.0.1.2")
                    # Tray action queue dispatches copy_idle_ips & toggle_close_to_tray on Tk thread.
                    app._tray_queue.put("copy_idle_ips")
                    app._tray_queue.put("toggle_close_to_tray")
                    orig_close = app._ui_prefs["close_to_tray"]
                    self.assertFalse(app._drain_tray_actions())
                    self.assertEqual(app._ui_prefs["close_to_tray"], not orig_close)

                # Close request hides to tray when tray active & close_to_tray=True, otherwise calls on_close.
                app._ui_prefs["close_to_tray"] = True
                with patch.object(app, "_tray_active", return_value=True), \
                        patch.object(app, "_hide_main_to_tray") as hide_mock, \
                        patch.object(app, "on_close") as close_mock:
                    app.on_window_close_request()
                    hide_mock.assert_called_once()
                    close_mock.assert_not_called()

                app._ui_prefs["close_to_tray"] = False
                with patch.object(app, "_tray_active", return_value=True), \
                        patch.object(app, "_hide_main_to_tray") as hide_mock, \
                        patch.object(app, "on_close") as close_mock:
                    app.on_window_close_request()
                    hide_mock.assert_not_called()
                    close_mock.assert_called_once()

                # Single-instance activation event wakes up existing instance and auto-resets.
                evt_name = f"Local\\AscendMonitorTestActivate_{id(self)}"
                sig_handle = platform_utils.create_activation_signal(evt_name)
                try:
                    self.assertIsNotNone(sig_handle)
                    self.assertFalse(platform_utils.poll_activation_signal(sig_handle))
                    self.assertTrue(platform_utils.signal_existing_instance(evt_name))
                    self.assertTrue(platform_utils.poll_activation_signal(sig_handle))
                    self.assertFalse(platform_utils.poll_activation_signal(sig_handle))
                finally:
                    platform_utils.close_activation_signal(sig_handle)

                # Tray PNG renderer produces valid PNG headers for every status badge.
                for st in ("idle", "busy", "error", "unknown"):
                    png = tray_icon.render_tray_icon_png(st)
                    self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))

                # #14: Tray window must NOT use HWND_MESSAGE (so TaskbarCreated broadcasts recover after Explorer restart).
                import inspect
                run_code_lines = [
                    line for line in inspect.getsource(tray_icon.WindowsTrayIcon._run_loop).splitlines()
                    if not line.lstrip().startswith("#")
                ]
                self.assertNotIn("HWND_MESSAGE", "\n".join(run_code_lines))

                # Fullscreen hide requires 2 consecutive hits (debounces single-frame app launch flicker)
                # and unchanged dock geometry avoids redundant win.geometry() redraws.
                app._ui_prefs["floating_dock"] = "taskbar"
                with patch.object(floating_widget, "IS_WINDOWS", True), \
                        patch.object(floating_widget, "_win_topmost_noactivate") as topmost_mock:
                    with patch.object(floating_widget, "_query_win_taskbar_slot", return_value=((1200, 1038, 1032, 1080), False)):
                        self.assertTrue(app._apply_taskbar_dock_position(show=True))
                        self.assertTrue(topmost_mock.call_args.kwargs["move"])
                        self.assertTrue(app._apply_taskbar_dock_position(show=False))
                        self.assertFalse(topmost_mock.call_args.kwargs["move"])
                        self.assertFalse(topmost_mock.call_args.kwargs["show"])
                    # Single transient fullscreen frame must NOT hide the capsule!
                    with patch.object(floating_widget, "_query_win_taskbar_slot", return_value=((1200, 1038, 1032, 1080), True)):
                        app._apply_taskbar_dock_position(show=False)
                        self.assertFalse(app._floating_hidden_by_fullscreen)
                        # Second consecutive fullscreen frame hides cleanly.
                        app._apply_taskbar_dock_position(show=False)
                        self.assertTrue(app._floating_hidden_by_fullscreen)
                    # Leaving fullscreen restores capsule cleanly.
                    with patch.object(floating_widget, "_query_win_taskbar_slot", return_value=((1200, 1038, 1032, 1080), False)):
                        self.assertTrue(app._apply_taskbar_dock_position(show=False))
                        self.assertFalse(app._floating_hidden_by_fullscreen)
                app._ui_prefs["floating_dock"] = "float"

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
