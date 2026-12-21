import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import storage


class GroupStorageTests(unittest.TestCase):
    def test_normalize_groups_splits_deduplicates_and_filters_reserved(self):
        self.assertEqual(
            storage.normalize_groups(" 训练组, 推理组，训练组、全部机器; 未分组 \n 910B "),
            ["训练组", "推理组", "910B"],
        )
        self.assertEqual(storage.normalize_groups([" A ", "", "B", "A", "全部机器"]), ["A", "B"])
        self.assertEqual(storage.normalize_groups(None), [])

    def test_machine_groups_roundtrip_and_backward_compatibility(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "machines.json"
            storage.save([
                dict(target=("10.0.0.1", 22, "root"), password="pw1", key="k1", groups=["训练组", "公共组"]),
                dict(target=("10.0.0.2", 22, "root"), password="pw2", key="k2"),
            ], path)
            rows = storage.load(path)
            self.assertEqual(rows[0]["groups"], ["训练组", "公共组"])
            self.assertEqual(rows[1]["groups"], [])

    def test_group_preferences_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "groups.json"
            storage.save_groups(["训练组", "推理组"], "训练组", path)
            loaded = storage.load_groups(path)
            self.assertEqual(loaded, {"groups": ["训练组", "推理组"], "active_group": "训练组"})

            storage.save_groups(["训练组"], "不存在的组", path)
            self.assertEqual(storage.load_groups(path)["active_group"], storage.ALL_GROUP)


class GroupMonitorTests(unittest.TestCase):
    def test_multi_group_filtering_and_active_group_only_monitoring(self):
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.persist_groups = Mock()

            app.insert(dict(target=("10.0.0.1", 22, "root"), password="p1", key="k1", due=0, groups=["训练组", "公共组"]))
            app.insert(dict(target=("10.0.0.2", 22, "root"), password="p2", key="k2", due=0, groups=["推理组", "公共组"]))
            app.insert(dict(target=("10.0.0.3", 22, "root"), password="p3", key="k3", due=0, groups=[]))

            # Switch to 训练组 -> only machine 1 is visible and monitored.
            app.switch_group("训练组")
            self.assertEqual(app.table.get_children(), ("1",))
            self.assertEqual(app.table.set("1", "分组"), "训练组, 公共组")
            self.assertIn("仅监控「训练组」分组", app.group_monitor_hint.cget("text"))
            with patch.object(module["threading"], "Thread") as thread:
                app.tick()
                self.assertEqual(thread.call_count, 1)
                self.assertEqual(thread.call_args.kwargs["args"][0], "1")

            # Switch to 推理组 while machine 1's probe is still in-flight ->
            # machine 1's late event must not crash or reschedule while hidden; only machine 2 is probed.
            app.switch_group("推理组")
            self.assertEqual(app.table.get_children(), ("2",))
            app.events.put(("1", "连接成功", None, False, None, "采集成功", app.targets["1"]["generation"]))
            with patch.object(module["threading"], "Thread") as thread:
                app.tick()
                self.assertFalse(app.targets["1"]["in_flight"])
                self.assertEqual(app.targets["1"]["due"], float("inf"))
                self.assertEqual(thread.call_count, 1)
                self.assertEqual(thread.call_args.kwargs["args"][0], "2")

            # Machine 2 finishes probe.
            app.events.put(("2", "连接成功", None, False, None, "采集成功", app.targets["2"]["generation"]))
            app.tick()

            # Switch to 公共组 -> both machine 1 and machine 2 belong to 公共组 and both are monitored.
            app.switch_group("公共组")
            self.assertEqual(app.table.get_children(), ("1", "2"))
            with patch.object(module["threading"], "Thread") as thread:
                app.tick()
                probed = {call.kwargs["args"][0] for call in thread.call_args_list}
                self.assertEqual(probed, {"1", "2"})

            # Switch to 未分组 -> only machine 3 is visible and monitored.
            app.switch_group(storage.UNGROUPED_GROUP)
            self.assertEqual(app.table.get_children(), ("3",))
            with patch.object(module["threading"], "Thread") as thread:
                app.tick()
                self.assertEqual(thread.call_count, 1)
                self.assertEqual(thread.call_args.kwargs["args"][0], "3")

            # Adding a machine while a specific group is active pre-fills that group.
            app.switch_group("训练组")
            app.new_machine()
            self.assertEqual(app.groups_entry.get(), "训练组")
            app.fields[0].insert(0, "10.0.0.4")
            app.fields[3].insert(0, "p4")
            app.groups_entry.delete(0, "end")
            app.groups_entry.insert(0, "训练组, 新建组")
            app.add()
            self.assertEqual(app.targets["4"]["groups"], ["训练组", "新建组"])
            self.assertIn("4", app.table.get_children())
            self.assertIn("新建组", app.all_group_names())
        finally:
            root.destroy()

    def test_table_auto_sorts_by_numeric_ip_even_after_edit(self):
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.persist_groups = Mock()

            for ip in ("10.20.1.2", "10.10.1.10", "10.10.1.2", "10.10.1.8", "10.20.1.1"):
                app.insert(dict(target=(ip, 22, "root"), password="p", key="k", due=float("inf")))

            addresses = [app.table.set(ident, "地址") for ident in app.table.get_children()]
            self.assertEqual(
                addresses,
                ["10.10.1.2:22", "10.10.1.8:22", "10.10.1.10:22", "10.20.1.1:22", "10.20.1.2:22"],
            )

            # Editing 10.10.1.8 must keep it in exact sorted position instead of moving it to the end.
            target_id = next(ident for ident in app.table.get_children() if app.table.set(ident, "地址") == "10.10.1.8:22")
            app.table.selection_set(target_id)
            app.edit()
            app.add()
            addresses_after = [app.table.set(ident, "地址") for ident in app.table.get_children()]
            self.assertEqual(
                addresses_after,
                ["10.10.1.2:22", "10.10.1.8:22", "10.10.1.10:22", "10.20.1.1:22", "10.20.1.2:22"],
            )
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
