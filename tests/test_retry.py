import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from core import storage


class RetryTests(unittest.TestCase):
    def test_exhaustion_manual_resume_and_recovery(self):
        module = runpy.run_path("monitor.pyw")
        root = module["tk"].Tk()
        root.withdraw()
        try:
            with patch.object(storage, "load", return_value=[]):
                app = module["Monitor"](root)
            app.persist = Mock()
            app.insert(dict(target=("127.0.0.1", 22, "root"), password="test",
                            key="known", due=float("inf")))
            row = app.targets["1"]
            row["proc_password_blocked"].set()
            for attempt in range(1, 5):
                app.events.put(("1", "认证失败", None, False, None, "等待采集"))
                app.tick()
                self.assertEqual(row["failures"], attempt)
                self.assertEqual(row["paused"], attempt == 4)
            self.assertEqual(row["due"], float("inf"))
            with patch.object(module["threading"], "Thread") as thread:
                app.tick()
                thread.assert_not_called()
                app.edit()
                app.add()
                row = app.targets["2"]
                self.assertFalse(row["paused"])
                self.assertFalse(row["proc_password_blocked"].is_set())
                self.assertEqual(row["failures"], 0)
                app.tick()
                thread.assert_called_once()
                app.tick()
                thread.assert_called_once()
            app.events.put(("2", "连接成功", None, False, None, "NPU 采集失败"))
            app.tick()
            self.assertEqual(row["failures"], 0)
            self.assertFalse(row["paused"])
        finally:
            root.destroy()

    def test_paused_state_survives_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "machines.json"
            storage.save([dict(target=("127.0.0.1", 22, "root"), password="test",
                               key="known", paused=True, failures=4, proc_password_failed=True)], path)
            row = storage.load(path)[0]
            self.assertTrue(row["paused"])
            self.assertTrue(row["proc_password_failed"])
            self.assertEqual(row["due"], float("inf"))
            self.assertEqual(row["failures"], 4)


if __name__ == "__main__":
    unittest.main()
