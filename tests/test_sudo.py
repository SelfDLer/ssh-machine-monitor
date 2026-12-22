import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock
from core import npu, storage


class SudoTests(unittest.TestCase):
    def channel(self, stderr=b"", code=0):
        transport = MagicMock()
        channel = transport.open_session.return_value.__enter__.return_value
        channel.recv_ready.return_value = False
        channel.recv_stderr_ready.side_effect = [True, False]
        channel.recv_stderr.return_value = stderr
        channel.exit_status_ready.return_value = True
        channel.recv_exit_status.return_value = code
        return transport, channel

    def test_noninteractive_command(self):
        transport, channel = self.channel()
        npu.execute(transport, "id -u", elevation={"target": ("127.0.0.1", 22, "user"), "password": "secret"})
        command = channel.exec_command.call_args.args[0]
        self.assertTrue(command.startswith("sudo -n -- /bin/sh -c "))
        self.assertNotIn("su - root", command)
        self.assertNotIn("secret", command)
        self.assertIn("id -u", command)
        channel.sendall.assert_not_called()
        channel.shutdown_write.assert_called_once()

    def test_denied_sudo_reports_failure(self):
        transport, channel = self.channel(b"sudo: a password is required", 1)
        with self.assertRaises(npu.SudoError):
            npu.execute(transport, "id -u", elevation={"target": ("127.0.0.1", 22, "user"), "password": "secret"})
        self.assertTrue(channel.exec_command.call_args.args[0].startswith("sudo -n -- /bin/sh -c "))

    def test_root_executes_directly(self):
        transport, channel = self.channel()
        npu.execute(transport, "id -u", elevation={"target": ("127.0.0.1", 22, "root"), "password": "secret"})
        self.assertTrue(channel.exec_command.call_args.args[0].startswith("/bin/sh -c "))
        channel.sendall.assert_not_called()

    def test_sudo_credentials_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            row = dict(target=("127.0.0.1", 22, "user"), key=None, password="ssh",
                       sudo_mode="密码", sudo_password="different-secret")
            storage.save([row], path)
            self.assertNotIn("different-secret", path.read_text())
            self.assertNotIn("sudo_password", storage.load(path)[0])


if __name__ == "__main__":
    unittest.main()
