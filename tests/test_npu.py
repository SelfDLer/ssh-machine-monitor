import unittest
from unittest.mock import patch

from core import npu


SAMPLE = """
| 0 | Ascend950DT | OK | 717.6 50 0 / 0 |
|   |             | NA | 94 0 / 0 74860 / 98304 |
| NPU ID | Process id | Process name | Process memory(MB) |
| 0 | 1431866 | sglangschedul | 1751 |
"""


class NpuTests(unittest.TestCase):
    def test_busy_device_and_directory(self):
        with patch.object(npu, "execute", side_effect=[
            SAMPLE, '{"1431866": {"cwd": "/workspace/train", "executable": "/usr/bin/python3"}}'
        ]):
            result = npu.collect(None)
        self.assertEqual(result["devices"][0]["occupation"], "被占用")
        self.assertEqual(result["devices"][0]["memory"], "74860 / 98304")
        self.assertEqual(result["processes"][0]["cwd"], "/workspace/train")

    def test_idle_device(self):
        raw = SAMPLE.replace("| 0 | 1431866 | sglangschedul | 1751 |", "").replace("94 0", "0 0")
        result = npu.parse(raw)
        self.assertEqual(result["devices"][0]["occupation"], "未发现占用进程")

    def test_unknown_format_preserves_raw(self):
        with patch.object(npu, "execute", return_value="unsupported output"):
            result = npu.collect(None)
        self.assertTrue(result["warning"])
        self.assertEqual(result["raw"], "unsupported output")

    def test_directory_failure_preserves_devices(self):
        with patch.object(npu, "execute", side_effect=[SAMPLE, RuntimeError("denied")]):
            result = npu.collect(None)
        self.assertEqual(len(result["devices"]), 1)
        self.assertIn("denied", result["warning"])

    def test_owner_clue_and_container_details_formatting_and_script(self):
        import io
        import json

        script = npu.build_process_details_script([101, 202])
        compile(script, "<process_details>", "exec")

        files = {
            "/proc/stat": "cpu 0 0\nbtime 1766100000\n",
            "/proc/101/stat": "101 (ray::Worker) S 100 " + " ".join(["0"] * 17 + ["5000"]),
            "/proc/100/stat": "100 (raylet) S 1 " + " ".join(["0"] * 17 + ["4000"]),
            "/proc/101/cmdline": b"ray::WorkerDict.actor_rollout\x00",
            "/proc/101/environ": b"MASTER_ADDR=10.0.0.3\x00WORLD_SIZE=32\x00API_TOKEN=secret_should_ignore\x00",
            "/proc/100/environ": b"SSH_CLIENT=10.1.2.3 54321 22\x00VIRTUAL_ENV=/mnt/share/alice/env/rl\x00",
            "/proc/101/cgroup": "0::/system.slice/sshd.service\n",
            "/proc/101/status": "Name:\tray::Worker\nNSpid:\t101\n",
            "/proc/202/stat": "202 (python3) S 200 " + " ".join(["0"] * 17 + ["6000"]),
            "/proc/200/stat": "200 (bash) S 1 " + " ".join(["0"] * 17 + ["5500"]),
            "/proc/202/cmdline": b"python3\x00-m\x00vllm.entrypoints.openai.api_server\x00",
            "/proc/202/environ": b"HOSTNAME=ctr01\x00",
            "/proc/200/environ": b"",
            "/proc/202/cgroup": "0::/system.slice/docker-abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890.scope\n",
            "/proc/202/status": "Name:\tpython3\nNSpid:\t202\t15\n",
            "/proc/202/mountinfo": "100 90 0:50 /mnt/share/bob/proj /workspace rw - ext4 /dev/sda1 rw\n",
        }
        links = {
            "/proc/101/cwd": "/root",
            "/proc/101/exe": "/mnt/share/bob/env/rl/bin/python3",
            "/proc/101/fd/1": "/mnt/share/alice/logs/train.out",
            "/proc/202/cwd": "/workspace",
            "/proc/202/exe": "/usr/bin/python3.10",
            "/proc/202/fd/1": "/dev/pts/0",
        }

        def fake_open(path, mode="r", *args, **kwargs):
            if path not in files:
                raise FileNotFoundError(path)
            val = files[path]
            if "b" in mode:
                return io.BytesIO(val if isinstance(val, bytes) else val.encode("utf-8"))
            return io.StringIO(val if isinstance(val, str) else val.decode("utf-8"))

        def fake_readlink(path):
            if path not in links:
                raise FileNotFoundError(path)
            return links[path]

        fake_docker_out = (
            "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890\t"
            "/bob_vllm_dev\tvllm-ascend:latest\t/mnt/share/bob->/workspace;/dev/davinci0->/dev/davinci0;\n"
        ).encode("utf-8")

        class FakeProc:
            returncode = 0
            stdout = fake_docker_out
            stderr = b""

        buf = io.StringIO()
        with patch("builtins.open", side_effect=fake_open), \
                patch("os.readlink", side_effect=fake_readlink), \
                patch("os.listdir", side_effect=FileNotFoundError), \
                patch("shutil.which", return_value="/usr/bin/docker"), \
                patch("subprocess.run", return_value=FakeProc()), \
                patch("sys.stdout", buf):
            exec(script, {})

        parsed = json.loads(buf.getvalue())
        # Bare-metal Ray worker separates login source, write output, code, and env without conflating them.
        p101 = dict(pid=101, name="ray::Worker", **parsed["101"])
        self.assertEqual(p101["ssh_client"], "10.1.2.3")
        self.assertNotIn("API_TOKEN", p101.get("env", {}))
        detail101 = npu.format_process_details(p101)
        self.assertIn("登录来源  10.1.2.3", detail101)
        self.assertIn("工作目录  /root", detail101)
        self.assertIn("写入输出  /mnt/share/alice/logs/train.out", detail101)
        self.assertIn("运行环境  /mnt/share/bob/env/rl/bin/python3", detail101)
        self.assertIn("32 卡", detail101)
        # Ray temporary session logs & _ray_pkg_ paths are filtered out from clean display.
        p101["stdout_log"] = "/tmp/rm3m/session_2026-12-20_16-08-14_123_456/logs/worker.out"
        p101["env"]["PYTHONPATH"] = "/tmp/rm3m/session_2026-12-20_16-08-14_123_456/runtime_resources/_ray_pkg_abc:/mnt/share/charlie/verl"
        clean_detail = npu.format_process_details(p101)
        self.assertNotIn("_ray_pkg_", clean_detail)
        self.assertNotIn("logs/worker.out", clean_detail)
        self.assertIn("项目代码  /mnt/share/charlie/verl", clean_detail)

        # Containerized vLLM process exposes container name, image, and filtered host bind mount.
        p202 = dict(pid=202, name="python3", **parsed["202"])
        self.assertEqual(p202["container"]["name"], "bob_vllm_dev")
        self.assertEqual(p202["container"]["mounts"], ["/mnt/share/bob -> /workspace"])
        detail202 = npu.format_process_details(p202)
        self.assertIn("所属容器  bob_vllm_dev", detail202)
        self.assertIn("宿主挂载  /mnt/share/bob -> /workspace", detail202)


if __name__ == "__main__":
    unittest.main()
