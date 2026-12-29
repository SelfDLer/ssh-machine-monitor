import copy
import runpy
import unittest
from unittest.mock import patch, Mock

from core import npu, storage
from core.overview import summarize
from tests.test_npu import SAMPLE


class OverviewTests(unittest.TestCase):
    def test_process_counts_are_unique(self):
        data = npu.parse(SAMPLE)
        data["processes"].append(dict(data["processes"][0], device="1"))
        self.assertEqual(summarize(data), ("有进程占用", "1 / 1", "0", "94.0%", "73.1 / 96.0", "1"))

    def test_missing_data_is_unknown_and_errors_are_labeled(self):
        self.assertEqual(summarize(None)[0], "未知")
        self.assertEqual(summarize({"devices": []})[1], "—")
        self.assertEqual(
            summarize({"devices": [], "error_kind": "driver_hang", "warning": "D 状态卡死"})[0],
            "驱动卡死",
        )
        self.assertEqual(
            summarize({"devices": [], "error_kind": "npu_error", "warning": "dcmi error"})[0],
            "采集异常",
        )

    def test_unattributed_load_and_partial_metrics(self):
        data = npu.parse(SAMPLE.replace("| 0 | 1431866 | sglangschedul | 1751 |", ""))
        self.assertEqual(summarize(data)[:3], ("有负载", "0 / 1", "1"))
        data["devices"][0]["memory"] = "—"
        data["devices"][0]["utilization"] = "—"
        self.assertEqual(summarize(data)[3:5], ("未知", "未知"))

    def test_background_machine_updates_and_disconnect(self):
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            app.persist = Mock()
            for number in range(3):
                app.insert(dict(target=(f"127.0.0.{number + 1}", 22, "root"),
                                password="test", key="known", due=float("inf")))
            busy = npu.parse(SAMPLE)
            idle = copy.deepcopy(busy)
            idle["devices"][0].update(occupation="未发现占用进程", utilization="0")
            idle["processes"] = []
            app.events.put(("1", "连接成功", None, False, idle, "采集成功"))
            app.events.put(("2", "连接成功", None, False, busy, "采集成功"))
            app.events.put(("3", "连接超时", None, False, None, "等待采集"))
            app.tick()
            self.assertEqual(app.table.selection(), ("1",))
            self.assertEqual(app.table.set("2", "占用状态"), "有进程占用")
            self.assertEqual(app.table.set("3", "占用状态"), "未知")
            self.assertIn("已连接 2 台", app.summary.cget("text"))
            app.events.put(("2", "连接超时", None, False, None, "等待采集"))
            app.tick()
            self.assertEqual(app.table.set("2", "进程数"), "—")
            app.table.selection_set("1")
            app.open_details()
            self.assertEqual(app.detail_tabs.index(app.detail_tabs.select()), 0)
            self.assertEqual(len(app.device_table.get_children()), 1)
            app.select_all()
            app.table.focus("1")
            app.render()
            self.assertEqual(len(app.table.selection()), 3)
            self.assertFalse(hasattr(app, "single_buttons"))
            self.assertFalse(hasattr(app, "info_button"))
            self.assertEqual(str(app.operation_popup.entrycget("编辑连接…", "state")), "disabled")
            self.assertEqual(str(app.operation_popup.entrycget("连接与凭据…", "state")), "normal")
            self.assertEqual(str(app.operation_popup.entrycget(app.TERMINAL_MENU_LABEL, "state")), "disabled")
            self.assertEqual(str(app.operation_popup.entrycget("重新连接", "state")), "normal")
            app.new_machine()
            self.assertIsNone(app.editing)
            self.assertEqual([field.get() for field in app.fields], ["", "22", "root", ""])
            app.table.selection_set("1")
            app.render()
            self.assertEqual(str(app.operation_popup.entrycget(app.TERMINAL_MENU_LABEL, "state")), "normal")
            self.assertEqual(str(app.operation_popup.entrycget("编辑连接…", "state")), "normal")
            app.edit()
            self.assertEqual(app.fields[0].get(), "127.0.0.1")
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
