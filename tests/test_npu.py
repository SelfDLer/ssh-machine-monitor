import unittest
from unittest.mock import MagicMock, patch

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

    def test_container_ray_deep_owner_tracing_redaction_and_denoising(self):
        import io
        import json
        import os
        import time

        script = npu.build_process_details_script([301])
        compile(script, "<process_details_deep>", "exec")

        full_cid = "42b63cbf7e4890abcdef1234567890abcdef1234567890abcdef1234567890ab"
        short_cid = full_cid[:12]
        repo_dir = "/mnt/share/zhangsan/verl"

        # Use a fixed UTC timestamp and build matching `last -n 30 -i -F` local time around it.
        created_epoch = 1767009432.0  # 2025-12-29T11:57:12Z
        login_start = time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(created_epoch - 300))
        login_end = time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(created_epoch + 600))
        active_start = time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(created_epoch + 1800))

        docker_json = json.dumps([
            {
                "Id": full_cid,
                "Name": "/q4-210-8npu-1229-1957-ck634b",
                "Created": "2025-12-29T11:57:12.123456Z",
                "Config": {
                    "Image": "qwen4-rl-a5:torch210",
                    "User": "",
                    "Cmd": ["bash", "/inputs/launch.sh", "--api-key", "sk-secret-cmd"],
                    "Labels": {
                        "owner": "zhangsan",
                        "com.example.job_id": "job-q4-007",
                        "org.opencontainers.image.title": "should-ignore",
                        "api_token": "should-never-appear",
                    },
                    "Env": [
                        "USER=root",
                        "WANDB_ENTITY=zhangsan_rl",
                        "EXP_NAME=q4_rebase_v2",
                        "WANDB_API_KEY=wandb_secret_123",
                        "HF_TOKEN=hf_secret_456",
                    ],
                },
                "Mounts": [
                    {"Type": "bind", "Source": "/usr/lib64/libnl-3.so.200", "Destination": "/usr/lib64/libnl-3.so.200", "RW": True},
                    {"Type": "bind", "Source": "/usr/lib64/libummu.so.1", "Destination": "/usr/lib64/libummu.so.1", "RW": True},
                    {"Type": "bind", "Source": "/mnt/share/shared_data/q4", "Destination": "/inputs", "RW": False},
                    {"Type": "bind", "Source": "/mnt/share/zhangsan/q4_out", "Destination": "/output", "RW": True},
                    {"Type": "bind", "Source": repo_dir, "Destination": "/opt/qwen4/verl", "RW": True},
                ],
            }
        ]).encode("utf-8")

        last_out = (
            f"root     pts/1        10.2.3.40        {active_start}   still logged in\n"
            f"alice    pts/0        10.2.3.55        {login_start} - {login_end}  (00:15)\n"
            f"reboot   system boot  0.0.0.0          {login_start}   still running\n"
        ).encode("utf-8")

        files = {
            "/proc/stat": "cpu 0 0\nbtime 1766100000\n",
            # Target NPU worker inside container
            "/proc/301/stat": "301 (ray::WorkerDict) S 300 " + " ".join(["0"] * 17 + ["5000"]),
            "/proc/300/stat": "300 (raylet) S 1 " + " ".join(["0"] * 17 + ["4000"]),
            "/proc/301/cmdline": b"ray::WorkerDict\x00",
            "/proc/301/environ": (
                b"PYTHONPATH=/usr/local/Ascend/cann-9.3.0/python/site-packages:"
                b"/opt/qwen4/verl:/mnt/share/zhangsan/custom_ops\x00"
                b"MASTER_ADDR=172.17.0.3\x00WORLD_SIZE=8\x00RANK=0\x00"
            ),
            "/proc/300/environ": b"",
            "/proc/301/cgroup": f"0::/system.slice/docker-{full_cid}.scope\n",
            "/proc/301/status": "Name:\tray::WorkerDict\nUid:\t0\t0\t0\t0\nNSpid:\t301\t25\n",
            # Git metadata inside mounted repo (includes a sensitive remote URL that must NEVER leak!)
            f"{repo_dir}/.git/config": (
                "[remote \"origin\"]\n"
                "\turl = https://oauth2:ghp_SUPERSECRETTOKEN@github.com/org/verl.git\n"
                "[user]\n"
                "\tname = Config Fallback\n"
                "\temail = fallback@example.com\n"
            ),
            f"{repo_dir}/.git/logs/HEAD": (
                "0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 "
                "Zhang San <zhangsan@corp.com> 1766999800 +0800\tcommit: tune qwen4 rl\n"
            ),
            # Sibling Ray driver inside the same container
            "/proc/302/cgroup": f"0::/system.slice/docker-{full_cid}.scope\n",
            "/proc/302/cmdline": (
                b"python3\x00-m\x00verl.trainer.main_ppo\x00"
                b"trainer.experiment_name=q4_zs_run\x00"
                b"--token=tok_hidden_999\x00"
            ),
            "/proc/302/environ": b"SWANLAB_WORKSPACE=zs_team\x00SWANLAB_API_KEY=swan_secret\x00",
            # Ray daemon noise inside container (must be ignored)
            "/proc/303/cgroup": f"0::/system.slice/docker-{full_cid}.scope\n",
            "/proc/303/cmdline": b"/usr/local/bin/python3\x00/site-packages/ray/dashboard/dashboard.py\x00",
            # Host `docker exec` process attached to the container with SSH ancestor
            "/proc/401/cgroup": "0::/user.slice/user-0.slice\n",
            "/proc/401/cmdline": b"docker\x00exec\x00-it\x00q4-210-8npu-1229-1957-ck634b\x00bash\x00",
            "/proc/401/stat": "401 (docker) S 400 " + " ".join(["0"] * 17 + ["6000"]),
            "/proc/401/environ": b"",
            "/proc/400/stat": "400 (bash) S 1 " + " ".join(["0"] * 17 + ["5900"]),
            "/proc/400/environ": b"SSH_CLIENT=10.2.3.88 55111 22\x00USER=root\x00",
        }
        links = {
            "/proc/301/cwd": "/opt/qwen4/verl",
            "/proc/301/exe": "/usr/local/python3.12/bin/python3.12",
            "/proc/301/fd/1": "/output/ray/worker.out",
            "/proc/400/fd/0": "/dev/pts/3",
        }

        def fake_open(path, mode="r", *args, **kwargs):
            if path in files:
                val = files[path]
                if "b" in mode:
                    return io.BytesIO(val if isinstance(val, bytes) else val.encode("utf-8"))
                return io.StringIO(val if isinstance(val, str) else val.decode("utf-8"))
            raise FileNotFoundError(path)

        def fake_readlink(path):
            if path in links:
                return links[path]
            raise FileNotFoundError(path)

        def fake_listdir(path):
            if path == "/proc":
                return ["301", "302", "303", "400", "401"]
            raise FileNotFoundError(path)

        def fake_isdir(path):
            return path == f"{repo_dir}/.git"

        class FakeProc:
            def __init__(self, stdout):
                self.returncode = 0
                self.stdout = stdout
                self.stderr = b""

        def fake_run(argv, *args, **kwargs):
            if argv and "docker" in argv[0]:
                return FakeProc(docker_json)
            if argv and "last" in argv[0]:
                return FakeProc(last_out)
            return FakeProc(b"")

        def fake_which(name):
            if name in ("docker", "last"):
                return f"/usr/bin/{name}"
            return None

        buf = io.StringIO()
        with patch("builtins.open", side_effect=fake_open), \
                patch("os.readlink", side_effect=fake_readlink), \
                patch("os.listdir", side_effect=fake_listdir), \
                patch("os.path.isdir", side_effect=fake_isdir), \
                patch("shutil.which", side_effect=fake_which), \
                patch("subprocess.run", side_effect=fake_run), \
                patch.dict(os.environ, {"SSH_CLIENT": "10.2.3.99 44444 22"}, clear=False), \
                patch("sys.stdout", buf):
            exec(script, {})

        parsed = json.loads(buf.getvalue())
        p301 = dict(pid=301, name="ray::WorkerDict", **parsed["301"])
        ctr = p301["container"]
        self.assertEqual(ctr["id"], short_cid)
        # System .so mounts are stripped; writable personal mount ranks ahead of read-only input mount.
        self.assertFalse(any("libnl-3" in m or "libummu" in m for m in ctr["mounts"]))
        self.assertEqual(ctr["mounts"][0], "/mnt/share/zhangsan/q4_out -> /output")
        self.assertIn("/mnt/share/shared_data/q4 -> /inputs (只读)", ctr["mounts"])
        # Real Ray driver is discovered and secrets are redacted.
        self.assertTrue(any("verl.trainer.main_ppo" in c for c in ctr["driver_cmds"]))
        self.assertFalse(any("dashboard.py" in c for c in ctr["driver_cmds"]))
        self.assertFalse(any("tok_hidden_999" in c for c in ctr["driver_cmds"]))
        self.assertNotIn("sk-secret-cmd", ctr.get("start_cmd", ""))
        # Safe labels & env merged from container + driver; all secret keys stripped.
        self.assertEqual(ctr["labels"].get("owner"), "zhangsan")
        self.assertNotIn("api_token", ctr["labels"])
        self.assertEqual(ctr["env_hints"].get("WANDB_ENTITY"), "zhangsan_rl")
        self.assertEqual(ctr["env_hints"].get("SWANLAB_WORKSPACE"), "zs_team")
        self.assertNotIn("WANDB_API_KEY", ctr["env_hints"])
        self.assertNotIn("HF_TOKEN", ctr["env_hints"])
        self.assertNotIn("SWANLAB_API_KEY", ctr["env_hints"])
        # Git author extracted without leaking remote token URL.
        self.assertEqual(ctr["git_authors"], ["Zhang San <zhangsan@corp.com>"])
        # Live attached docker exec SSH + creation-time SSH + active host SSH all captured.
        self.assertTrue(any(x["ip"] == "10.2.3.88" for x in ctr["ssh_hints"]))
        self.assertTrue(any(x["ip"] == "10.2.3.55" for x in ctr["created_ssh"]))
        self.assertTrue(any(x["ip"] == "10.2.3.40" for x in ctr["host_active_ssh"]))

        detail = npu.format_process_details(p301)
        self.assertIn("10.2.3.88（控制该容器的 SSH 源 IP · docker exec）", detail)
        self.assertIn("alice@10.2.3.55", detail)
        self.assertIn("10.2.3.40", detail)
        self.assertIn("owner=zhangsan", detail)
        self.assertIn("WANDB_ENTITY=zhangsan_rl", detail)
        self.assertIn("Zhang San <zhangsan@corp.com>", detail)
        self.assertIn("容器主控  python3 -m verl.trainer.main_ppo", detail)
        # Ascend CANN system path is stripped from 项目代码; real user code paths are shown.
        self.assertNotIn("/usr/local/Ascend/cann-9.3.0", detail)
        self.assertIn("项目代码  /opt/qwen4/verl", detail)
        self.assertIn("/mnt/share/zhangsan/custom_ops", detail)
        # Zero secret leakage anywhere in rendered details.
        for secret in ("ghp_SUPERSECRETTOKEN", "wandb_secret_123", "hf_secret_456", "tok_hidden_999", "sk-secret-cmd", "swan_secret"):
            self.assertNotIn(secret, detail)

    def test_10_execute_times_out_when_exec_command_hangs(self):
        import threading as _threading

        closed = _threading.Event()

        class HangingChannel:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def settimeout(self, _t):
                pass

            def exec_command(self, _cmd):
                closed.wait(timeout=5.0)
                raise npu.paramiko.SSHException("Channel closed.")

            def close(self):
                closed.set()

        transport = MagicMock()
        transport.open_session.return_value = HangingChannel()

        orig_timer = npu.threading.Timer
        # Use a short 0.15s timer in test so unit tests stay fast while exercising the real abort path.
        with patch.object(npu.threading, "Timer", side_effect=lambda _sec, fn: orig_timer(0.15, fn)):
            with self.assertRaises(TimeoutError) as ctx:
                npu.execute(transport, "echo hi", timeout=1, label="测试启动超时")
        self.assertTrue(closed.is_set())
        self.assertIn("SSH 命令启动阶段超时", str(ctx.exception))

    def test_12_cmdline_redacts_quoted_and_spaced_secrets(self):
        script = npu.build_process_details_script([999])
        ns = {}
        # Compile and extract redact_argv / redact_cmd helpers from the remote script cleanly.
        lines = script.splitlines()
        helper_src = "\n".join(line for line in lines[:lines.index("def is_secret_key(key):")])
        exec(helper_src, ns)
        redacted_argv = ns["redact_argv"]([
            "python3", "train.py",
            "--password", "my secret pass",
            "--token='quoted tok'",
            "WANDB_API_KEY=wb_space key",
            "--lr", "1e-4",
        ])
        for secret in ("my secret pass", "quoted tok", "wb_space key"):
            self.assertNotIn(secret, redacted_argv)
        self.assertIn("--lr 1e-4", redacted_argv)
        redacted_str = ns["redact_cmd"]('python3 app.py --password "a b c" --api-key \'x y z\' --ok 1')
        self.assertNotIn("a b c", redacted_str)
        self.assertNotIn("x y z", redacted_str)
        self.assertIn("--ok 1", redacted_str)


if __name__ == "__main__":
    unittest.main()
