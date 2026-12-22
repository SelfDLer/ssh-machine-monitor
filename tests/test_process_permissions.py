import contextlib
import io
import json
import shlex
import subprocess
import unittest
from unittest.mock import patch

from core import npu
from tests.test_npu import SAMPLE

ROW = {'target': ('host', 22, 'user')}
DENIED = {'1431866': {'cwd': '权限不足', 'executable': '/bin/python', 'starttime': '123'}}


class ProcessPermissionsTests(unittest.TestCase):
    def test_recovery_preserves_existing_fields(self):
        with patch.object(npu, 'execute', side_effect=[SAMPLE, json.dumps(DENIED),
                '{"1431866":{"cwd":"/workspace/train"}}']) as execute:
            result = npu.collect(None, ROW)
        self.assertEqual(execute.call_count, 3)
        self.assertEqual(result['warning'], '')
        self.assertEqual(result['processes'][0]['cwd'], '/workspace/train')
        self.assertEqual(result['processes'][0]['executable'], '/bin/python')
        self.assertEqual(result['processes'][0]['starttime'], '123')
        self.assertNotIn('elevation', execute.call_args.kwargs)

    def test_denied_timeout_and_invalid_response_preserve_npu(self):
        for fallback in ('{}', TimeoutError('timeout'), 'invalid json'):
            with self.subTest(fallback=str(fallback)):
                with patch.object(npu, 'execute', side_effect=[SAMPLE, json.dumps(DENIED), fallback]):
                    result = npu.collect(None, ROW)
                self.assertEqual(len(result['devices']), 1)
                self.assertEqual(result['processes'][0]['executable'], '/bin/python')
                self.assertIn('SSH 和 NPU 采集正常', result['warning'])

    def test_root_does_not_retry_sudo(self):
        with patch.object(npu, 'execute', side_effect=[SAMPLE, json.dumps(DENIED)]) as execute:
            result = npu.collect(None, {'target': ('host', 22, 'root')})
        self.assertEqual(execute.call_count, 2)
        self.assertTrue(result['warning'])

    def test_remote_script_uses_fixed_readonly_argv(self):
        details = json.loads(json.dumps(DENIED))
        with patch.object(npu, 'execute', return_value='{}') as execute:
            npu.recover_process_paths(None, details)
        script = shlex.split(execute.call_args.args[1])[2]
        output = io.StringIO()
        with patch('subprocess.check_output', return_value=b'/space dir/\n') as run, contextlib.redirect_stdout(output):
            exec(script, {})
        self.assertEqual(run.call_args.args[0], ['/usr/bin/sudo', '-n', '--', '/usr/bin/readlink', '--', '/proc/1431866/cwd'])
        self.assertEqual(json.loads(output.getvalue())['1431866']['cwd'], '/space dir/')

    def test_remote_script_stops_after_denial(self):
        details = {'12': {'cwd': '权限不足', 'executable': '权限不足'}}
        with patch.object(npu, 'execute', return_value='{}') as execute:
            npu.recover_process_paths(None, details)
        script = shlex.split(execute.call_args.args[1])[2]
        with patch('subprocess.check_output', side_effect=subprocess.CalledProcessError(1, 'sudo', stderr=b'sudo: not allowed')) as run, contextlib.redirect_stdout(io.StringIO()):
            exec(script, {})
        self.assertEqual(run.call_count, 1)

    def test_password_fallback_and_no_secret_in_command(self):
        details = json.loads(json.dumps(DENIED))
        with patch.object(npu, 'execute', return_value='{}') as execute:
            npu.recover_process_paths(None, details, 'private-password')
        self.assertNotIn('private-password', execute.call_args.args[1])
        self.assertEqual(execute.call_args.kwargs['stdin_secret'], 'private-password')
        script = shlex.split(execute.call_args.args[1])[2]
        error = subprocess.CalledProcessError(1, 'sudo', stderr=b'sudo: a password is required')
        output = io.StringIO()
        with patch('sys.stdin', io.StringIO('"private-password"\n')), patch('subprocess.check_output', side_effect=[error, b'/train\n']) as run, contextlib.redirect_stdout(output):
            exec(script, {})
        self.assertEqual(run.call_args.args[0][1], '-S')
        self.assertEqual(run.call_args.kwargs['input'], b'private-password\n')
        self.assertEqual(json.loads(output.getvalue())['1431866']['cwd'], '/train')

    def test_vanished_process_does_not_block_remaining_paths(self):
        details = {'12': {'cwd': '权限不足', 'executable': '权限不足'}}
        with patch.object(npu, 'execute', return_value='{}') as execute:
            npu.recover_process_paths(None, details)
        script = shlex.split(execute.call_args.args[1])[2]
        output = io.StringIO()
        with patch('subprocess.check_output', side_effect=[subprocess.CalledProcessError(1, 'readlink'), b'/bin/python\n']), contextlib.redirect_stdout(output):
            exec(script, {})
        self.assertEqual(json.loads(output.getvalue())['12']['executable'], '/bin/python')

    def test_password_rejection_disabled_until_reconnect(self):
        from types import SimpleNamespace
        transport = SimpleNamespace()
        with patch.object(npu, 'execute', return_value='{"_auth_failed":true}'):
            npu.recover_process_paths(transport, json.loads(json.dumps(DENIED)), 'secret')
        with patch.object(npu, 'execute', return_value='{}') as execute:
            npu.recover_process_paths(transport, json.loads(json.dumps(DENIED)), 'secret')
        self.assertNotIn('stdin_secret', execute.call_args.kwargs)

    def test_rejected_password_stops_and_redacts_diagnostic(self):
        with patch.object(npu, 'execute', return_value='{}') as execute:
            npu.recover_process_paths(None, {'12': {'cwd': '权限不足', 'executable': '权限不足'}}, 'secret')
        script = shlex.split(execute.call_args.args[1])[2]
        errors = [subprocess.CalledProcessError(1, 'sudo', stderr=b'sudo: a password is required'),
                  subprocess.CalledProcessError(1, 'sudo', stderr=b'sudo: secret incorrect password')]
        output = io.StringIO()
        with patch('sys.stdin', io.StringIO('"secret"\n')), patch('subprocess.check_output', side_effect=errors) as run, contextlib.redirect_stdout(output):
            exec(script, {})
        self.assertEqual(run.call_count, 2)
        self.assertTrue(json.loads(output.getvalue())['_auth_failed'])
        self.assertNotIn('secret', output.getvalue())

    def test_exited_process_does_not_trigger_sudo(self):
        with patch.object(npu, 'execute') as execute:
            npu.recover_process_paths(None, {'12': {'cwd': '进程已退出或不在当前 PID 命名空间'}})
        execute.assert_not_called()

    def test_total_time_budget_stops_commands(self):
        details = {'12': {'cwd': '权限不足', 'executable': '权限不足'}}
        with patch.object(npu, 'execute', return_value='{}') as execute:
            npu.recover_process_paths(None, details)
        script = shlex.split(execute.call_args.args[1])[2]
        with patch('time.monotonic', side_effect=[0, 6]), patch('subprocess.check_output') as run, contextlib.redirect_stdout(io.StringIO()):
            exec(script, {})
        run.assert_not_called()

    def test_invalid_path_does_not_replace_denied_field(self):
        details = json.loads(json.dumps(DENIED))
        with patch.object(npu, 'execute', return_value='{"1431866":{"cwd":"relative/path"}}'):
            npu.recover_process_paths(None, details)
        self.assertEqual(details['1431866']['cwd'], '权限不足')
        self.assertEqual(details['1431866']['executable'], '/bin/python')


    def test_password_failure_survives_automatic_new_transport(self):
        import threading
        from types import SimpleNamespace
        blocked = threading.Event()
        row = dict(ROW, password='secret', proc_password_blocked=blocked)
        first = SimpleNamespace()
        with patch.object(npu, 'execute', side_effect=[SAMPLE, json.dumps(DENIED), '{"_auth_failed":true}']):
            npu.collect(first, row)
        self.assertTrue(blocked.is_set())
        with patch.object(npu, 'execute', side_effect=[SAMPLE, json.dumps(DENIED), '{}']) as execute:
            result = npu.collect(SimpleNamespace(), dict(row))
        self.assertNotIn('stdin_secret', execute.call_args.kwargs)
        self.assertIn('已停止自动密码尝试', result['warning'])

    def test_uncertain_authentication_blocks_next_password(self):
        from types import SimpleNamespace
        transport = SimpleNamespace()
        with patch.object(npu, 'execute', side_effect=TimeoutError('timeout')):
            with self.assertRaises(TimeoutError):
                npu.recover_process_paths(transport, json.loads(json.dumps(DENIED)), 'secret')
        self.assertTrue(transport._monitor_proc_password_failed)
