import unittest
from unittest.mock import Mock, patch
from core import npu

class DirectoryRetryTests(unittest.TestCase):
    def test_transient_channel_retries_once(self):
        with patch.object(npu, 'execute', side_effect=[EOFError('closed'), '{}']) as run:
            self.assertEqual(npu.read_process_details(Mock(), 'pass'), '{}')
        self.assertEqual(run.call_count, 2)

    def test_repeated_failure_is_bounded(self):
        with patch.object(npu, 'execute', side_effect=TimeoutError('timeout')) as run:
            with self.assertRaises(TimeoutError):
                npu.read_process_details(Mock(), 'pass')
        self.assertEqual(run.call_count, 2)

    def test_dead_transport_not_retried(self):
        transport = Mock()
        transport.is_active.return_value = False
        with patch.object(npu, 'execute', side_effect=EOFError()) as run:
            with self.assertRaises(EOFError):
                npu.read_process_details(transport, 'pass')
        self.assertEqual(run.call_count, 1)

    def test_permission_failure_not_retried(self):
        with patch.object(npu, 'execute', side_effect=npu.CommandError('denied', '', '', 1)) as run:
            with self.assertRaises(npu.CommandError):
                npu.read_process_details(Mock(), 'pass')
        self.assertEqual(run.call_count, 1)
