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

    def test_context_menu_anchor_clears_taskbar_and_floating_capsule(self):
        # Bottom taskbar: menu bottom edge sits 4px above tray_top (1032 - 4 = 1028).
        mx, my, bottom_align = floating_widget.compute_context_menu_anchor(
            event_x=1590,
            event_y=1055,
            win_rect=(1532, 1039, 128, 34),
            taskbar_slot=(1532, 1039, 1032, 1080),
            screen_w=1920,
            screen_h=1080,
            is_docked=True,
        )
        self.assertEqual((mx, my, bottom_align), (1532, 1028, True))

        # Top taskbar: menu top edge sits 4px below tray_bottom (48 + 4 = 52).
        mx2, my2, bottom_align2 = floating_widget.compute_context_menu_anchor(
            event_x=1590,
            event_y=20,
            win_rect=(1532, 7, 128, 34),
            taskbar_slot=(1532, 7, 0, 48),
            screen_w=1920,
            screen_h=1080,
            is_docked=True,
        )
        self.assertEqual((mx2, my2, bottom_align2), (1532, 52, False))

        # Free-floating near bottom half: menu sits 4px above capsule top.
        mx3, my3, bottom_align3 = floating_widget.compute_context_menu_anchor(
            event_x=1600,
            event_y=920,
            win_rect=(1550, 900, 128, 34),
            taskbar_slot=None,
            screen_w=1920,
            screen_h=1080,
            is_docked=False,
        )
        self.assertEqual((mx3, my3, bottom_align3), (1600, 896, True))

        # Free-floating near top half: menu sits 4px below capsule bottom.
        mx4, my4, bottom_align4 = floating_widget.compute_context_menu_anchor(
            event_x=300,
            event_y=60,
            win_rect=(260, 40, 128, 34),
            taskbar_slot=None,
            screen_w=1920,
            screen_h=1080,
            is_docked=False,
        )
        self.assertEqual((mx4, my4, bottom_align4), (300, 78, False))

    @unittest.skipUnless(floating_widget.IS_WINDOWS, "Win32 popup menu")
    def test_win_show_popup_menu_uses_bottom_align_and_destroys_menu(self):
        user32 = Mock()
        user32.GetAncestor.return_value = 555
        user32.CreatePopupMenu.return_value = 777
        user32.TrackPopupMenu.return_value = 2
        widget = Mock()
        widget.winfo_id.return_value = 500
        items = [
            {"id": 1, "label": "显示主窗口", "disabled": False, "checked": False},
            None,
            {"id": 2, "label": "退出监控程序", "disabled": False, "checked": True},
        ]
        with patch.object(floating_widget.ctypes, "WinDLL", return_value=user32):
            handled, chosen = floating_widget._win_show_popup_menu(widget, items, 1532, 1028, bottom_align=True)
        self.assertTrue(handled)
        self.assertEqual(chosen, 2)
        tpm_args = user32.TrackPopupMenu.call_args.args
        self.assertEqual(tpm_args[0], 777)
        self.assertTrue(tpm_args[1] & 0x0020)  # TPM_BOTTOMALIGN
        self.assertEqual((tpm_args[2], tpm_args[3]), (1532, 1028))
        user32.DestroyMenu.assert_called_once_with(777)

    @unittest.skipUnless(floating_widget.IS_WINDOWS, "Win32 dock ordering")
    def test_foreground_event_repairs_only_taskbar_occlusion_without_activation(self):
        user32 = Mock()
        user32.GetAncestor.return_value = 111  # Capsule wrapper HWND
        user32.FindWindowW.return_value = 222  # Shell_TrayWnd
        user32.SetWinEventHook.side_effect = [333, 0]  # Only the foreground hook is available.
        widget = Mock()
        widget.winfo_id.return_value = 100

        def get_rect(hwnd, ptr):
            rect = ptr._obj
            rect.left, rect.top, rect.right, rect.bottom = 2179, 1399, 2305, 1433
            return True

        user32.GetWindowRect.side_effect = get_rect
        user32.WindowFromPoint.return_value = 444
        with patch.object(floating_widget.ctypes, "WinDLL", return_value=user32):
            stop = floating_widget._win_watch_taskbar(widget)
            self.addCleanup(stop)
            hooks = user32.SetWinEventHook.call_args_list
            callback = hooks[0].args[3]
            self.assertEqual([hook.args[:2] for hook in hooks], [(3, 3), (0x8004, 0x8004)])
            for visible, cover in ((False, 222), (True, 111), (True, 555)):
                user32.IsWindowVisible.return_value = visible
                user32.GetAncestor.return_value = cover
                callback(333, 3, 555, 0, 0, 0, 0)
            user32.SetWindowPos.assert_not_called()
            user32.SetTimer.assert_not_called()

            # Foreground notification can arrive before Explorer moves the taskbar.
            user32.GetAncestor.return_value = 111
            user32.SetTimer.return_value = 1234
            callback(333, 3, 222, 0, 0, 0, 0)
            user32.SetWindowPos.assert_not_called()
            user32.GetAncestor.return_value = 222
            recheck = user32.SetTimer.call_args.args[3]
            recheck(None, 0, 1234, 0)
            user32.KillTimer.assert_called_once_with(None, 1234)
            pt = user32.WindowFromPoint.call_args.args[0]
            self.assertEqual((pt.x, pt.y), (2242, 1416))
            user32.SetWindowPos.assert_called_once()
            hwnd, order, x, y, width, height, flags = user32.SetWindowPos.call_args.args
            self.assertEqual(hwnd, 111)
            self.assertEqual(order.value, floating_widget.ctypes.c_void_p(-1).value)
            self.assertEqual((x, y, width, height), (0, 0, 0, 0))
            self.assertEqual(flags, 0x0213)  # NOACTIVATE | NOOWNERZORDER | NOMOVE | NOSIZE
            widget.winfo_id.assert_called_once()
            # Already covered at notification time: repair immediately. Closing the
            # widget must also make the second, already queued callback harmless.
            callback(333, 3, 222, 0, 0, 0, 0)
            self.assertEqual(user32.SetWindowPos.call_count, 2)
            self.doCleanups()
            user32.UnhookWinEvent.assert_called_once_with(333)
            recheck(None, 0, 1234, 0)
            self.assertEqual(user32.SetWindowPos.call_count, 2)

    @unittest.skipUnless(floating_widget.IS_WINDOWS, "Win32 dock ordering")
    def test_desktop_reorder_repairs_delayed_taskbar_occlusion_before_timer(self):
        user32 = Mock()
        user32.GetDesktopWindow.return_value = 10
        user32.GetAncestor.return_value = 111  # Capsule
        user32.FindWindowW.return_value = 222  # Shell_TrayWnd
        user32.SetWinEventHook.side_effect = [333, 444]
        user32.SetTimer.return_value = 555
        with patch.object(floating_widget.ctypes, "WinDLL", return_value=user32):
            stop = floating_widget._win_watch_taskbar(Mock())
            self.addCleanup(stop)
            foreground, reorder = (hook.args[3] for hook in user32.SetWinEventHook.call_args_list)
            reorder(444, 0x8004, 10, 0, 0, 0, 0)
            user32.WindowFromPoint.assert_not_called()

            foreground(333, 3, 222, 0, 0, 0, 0)
            user32.GetAncestor.return_value = 222  # Explorer raises the tray after activation.
            reorder(444, 0x8004, 999, 0, 0, 0, 0)
            user32.SetWindowPos.assert_not_called()
            reorder(444, 0x8004, 10, 0, 0, 0, 0)
            user32.SetWindowPos.assert_called_once()

            user32.GetAncestor.return_value = 111
            user32.SetTimer.call_args.args[3](None, 0, 555, 0)
            user32.GetAncestor.return_value = 222
            reorder(444, 0x8004, 10, 0, 0, 0, 0)
            user32.SetWindowPos.assert_called_once()
            self.doCleanups()
            self.assertCountEqual([hook.args[0] for hook in user32.UnhookWinEvent.call_args_list], [333, 444])

    @unittest.skipUnless(floating_widget.IS_WINDOWS, "Win32 dock lifecycle")
    def test_dock_hook_lifetime_and_timer_fallback(self):
        app = floating_widget.FloatingWidgetMixin()
        app._init_floating_state()
        app.root = Mock()
        app._floating_win = Mock()
        app._ui_prefs.update(floating_x=40, floating_y=80)
        app._apply_taskbar_dock_position = Mock()
        app._clamp_floating_position = Mock(return_value=(40, 80))
        stop1, stop2 = Mock(), Mock()
        with patch.object(floating_widget, "_win_watch_taskbar", side_effect=[stop1, None, stop2]) as watch:
            app._set_floating_dock_mode("taskbar")
            app._set_floating_dock_mode("taskbar")
            watch.assert_called_once()
            app._set_floating_dock_mode("float")
            stop1.assert_called_once()
            self.assertIsNone(app._floating_dock_hook)
            app.root.after.reset_mock()
            app._set_floating_dock_mode("taskbar")
            self.assertIsNone(app._floating_dock_hook)
            app.root.after.assert_called_once_with(250, app._on_taskbar_dock_tick)
            app._set_floating_dock_mode("taskbar")
            app.close_floating_widget(restore_main=False, persist=False)
            stop1.assert_called_once()
            stop2.assert_called_once()
            self.assertIsNone(app._floating_dock_hook)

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
                # Exercise the dock state machine without touching Win32 on macOS.
                with patch.object(floating_widget, "IS_WINDOWS", True), \
                        patch.object(app, "_own_window_hwnds", return_value=()), \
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
