import queue
import runpy
import unittest
from unittest.mock import MagicMock, patch

from core import npu
from core.overview import summarize
from tests.test_npu import SAMPLE


MULTICHIP = """
| NPU   Name | Health | Power(W) Temp(C) Hugepages-Usage(page) |
| Chip  Phy-ID | Bus-Id | AICore(%) Memory-Usage(MB) HBM-Usage(MB) |
| 0 Ascend910 | OK | 160.4 33 0 / 0 |
| 0 0 | 0000:9D:00.0 | 0 0 / 0 3218 / 65536 |
| 0 Ascend910 | OK | - 33 0 / 0 |
| 1 1 | 0000:9F:00.0 | 0.5 0 / 0 2906/ 65536 |
| NPU Chip | Process id | Process name | Process memory(MB) | Process id in container |
| 0 0 | 42 | python | 200 | 7 |
"""
ROW = {"target": ("127.0.0.1", 22, "user"), "password": "secret"}
DENIED = "DrvMngGetConsoleLogLevel failed. (ret=4)\ndcmi module initialize failed. ret is -8005"


class CollectionRegressionTests(unittest.TestCase):
    def test_multichip_ids_metrics_and_process_attribution(self):
        data = npu.parse(MULTICHIP)
        self.assertEqual([d["id"] for d in data["devices"]], ["0/0", "0/1"])
        self.assertEqual([d["physical_id"] for d in data["devices"]], ["0", "1"])
        self.assertEqual([d["memory"] for d in data["devices"]], ["3218 / 65536", "2906 / 65536"])
        self.assertEqual(data["devices"][1]["power"], "-")
        self.assertEqual(data["devices"][0]["occupation"], "被占用")
        self.assertEqual(data["devices"][1]["occupation"], "有负载，进程未报告")
        self.assertEqual(data["processes"][0]["pid"], 42)
        self.assertEqual(summarize(data)[1:3], ("1 / 2", "1"))
        self.assertEqual(summarize(data)[4], "6.0 / 128.0")

    def test_multiple_chips_under_single_device_header(self):
        raw = MULTICHIP.replace("| 0 Ascend910 | OK | - 33 0 / 0 |\n", "")
        data = npu.parse(raw)
        self.assertEqual([d["id"] for d in data["devices"]], ["0/0", "0/1"])
        self.assertEqual([d["occupation"] for d in data["devices"]], ["被占用", "有负载，进程未报告"])

    def test_direct_query_does_not_require_root_shell(self):
        with patch.object(npu, "execute", side_effect=[SAMPLE, '{}']) as execute:
            result = npu.collect(None, elevation=ROW)
        self.assertEqual(result["warning"], "")
        for call in execute.call_args_list:
            self.assertNotIn("sudo", call.args[1])
            self.assertNotIn("elevation", call.kwargs)

    def test_permission_failure_retries_only_npu_command(self):
        for first in (DENIED, npu.CommandError(DENIED, DENIED, '', 1)):
            with self.subTest(first=type(first).__name__):
                with patch.object(npu, "execute", side_effect=[first, SAMPLE, '{}']) as execute:
                    result = npu.collect(None, elevation=ROW)
                self.assertEqual(result["warning"], "")
                command = execute.call_args_list[1].args[1]
                self.assertIn('sudo -n -- "$npu_bin" info', command)
                self.assertNotIn('/bin/sh', command)
                self.assertNotIn('secret', command)
                self.assertNotIn('sudo', execute.call_args_list[2].args[1])

    def test_sudo_denied_preserves_raw_and_is_collection_warning(self):
        error = npu.CommandError('sudo: a password is required', '', 'sudo: a password is required', 1)
        with patch.object(npu, "execute", side_effect=[DENIED, error]):
            result = npu.collect(None, elevation=ROW)
        self.assertEqual(result["devices"], [])
        self.assertIn('SSH 已连接', result["warning"])
        self.assertIn('-8005', result["raw"])
        self.assertIn('password is required', result["raw"])

    def test_unknown_output_does_not_escalate(self):
        with patch.object(npu, "execute", return_value='unsupported') as execute:
            result = npu.collect(None, elevation=ROW)
        execute.assert_called_once()
        self.assertIn('未识别', result["warning"])

    def test_missing_binary_does_not_escalate(self):
        with patch.object(npu, "execute", side_effect=npu.CommandError('not found', '', 'not found', 127)) as execute:
            result = npu.collect(None, elevation=ROW)
        execute.assert_called_once()
        self.assertIn('not found', result['raw'])

    def test_root_driver_error_does_not_retry_sudo(self):
        with patch.object(npu, "execute", return_value=DENIED) as execute:
            result = npu.collect(None, elevation={'target': ('host', 22, 'root')})
        execute.assert_called_once()
        self.assertIn('设备权限或驱动', result['warning'])

    def test_timeout_is_not_retried(self):
        with patch.object(npu, "execute", side_effect=TimeoutError('command timeout')) as execute:
            with self.assertRaises(TimeoutError):
                npu.collect(None, elevation=ROW)
        execute.assert_called_once()

    def test_probe_keeps_ssh_connected_on_sudo_failure(self):
        module = runpy.run_path('monitor.pyw')
        app = module['Monitor'].__new__(module['Monitor'])
        app.events = queue.Queue()
        transport = MagicMock()
        with patch.object(module['socket'], 'create_connection'), \
                patch.object(module['paramiko'], 'Transport') as factory, \
                patch.dict(module['Monitor'].probe.__globals__, fingerprint=lambda key: 'known'), \
                patch.object(npu, 'collect', side_effect=npu.SudoError('denied')):
            factory.return_value.__enter__.return_value = transport
            app.probe('1', ROW['target'], 'secret', 'known', ROW)
        event = app.events.get_nowait()
        self.assertEqual(event[1], '连接成功')
        self.assertIn('NPU 采集权限不足', event[5])


if __name__ == '__main__':
    unittest.main()
