import io
import json
import shlex
import signal
import unittest
from unittest.mock import mock_open, patch
from core import actions


def _make_stat(pid, comm, state="S", ppid=1, starttime="100"):
    fields = ["0"] * 20
    fields[0] = state
    fields[1] = str(ppid)
    fields[19] = str(starttime)
    return f"{pid} ({comm}) " + " ".join(fields)


def _run_kill_with_fake_proc(processes, proc_map, grace_seconds=0.05, force=False, escalate=True):
    """Execute the generated remote kill script against a simulated Linux /proc tree."""
    script = shlex.split(actions.command("kill", processes, force=force, escalate=escalate, grace_seconds=grace_seconds))[2]
    live = {pid: dict(info) for pid, info in proc_map.items()}
    signaled = []

    def fake_listdir(path):
        if path == "/proc":
            return [str(pid) for pid in live.keys()]
        raise FileNotFoundError(path)

    def fake_open(path, mode="r", *args, **kwargs):
        parts = str(path).split("/")
        if len(parts) == 4 and parts[1] == "proc" and parts[2].isdigit():
            pid = int(parts[2])
            if pid not in live:
                raise FileNotFoundError(path)
            info = live[pid]
            leaf = parts[3]
            if leaf == "stat":
                text = _make_stat(pid, info["comm"], info.get("state", "S"), info.get("ppid", 1), info["starttime"])
                return io.StringIO(text)
            if leaf == "cmdline":
                raw = info.get("cmdline", "").replace(" ", "\x00").encode("utf-8")
                return io.BytesIO(raw) if "b" in mode else io.StringIO(info.get("cmdline", ""))
            if leaf == "status":
                uid = info.get("uid", 0)
                nspid = info.get("nspid", str(pid))
                return io.StringIO(f"Name:\t{info['comm']}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nNSpid:\t{nspid}\n")
        raise FileNotFoundError(path)

    def fake_readlink(path):
        parts = str(path).split("/")
        if len(parts) >= 4 and parts[1] == "proc" and parts[2].isdigit():
            pid = int(parts[2])
            if pid not in live:
                raise FileNotFoundError(path)
            info = live[pid]
            if parts[3] == "cwd":
                return info.get("cwd", "/work")
            if len(parts) == 5 and parts[3] == "ns" and parts[4] == "pid":
                return info.get("ns_pid", "pid:[4026531836]")
        raise FileNotFoundError(path)

    def fake_kill(pid, sig):
        if pid not in live:
            raise ProcessLookupError(pid)
        signaled.append((pid, sig))
        info = live[pid]
        if info.get("state") == "D":
            return  # D-state ignores all signals.
        if sig == signal.SIGTERM and info.get("ignore_sigterm"):
            return  # Stubborn process survives SIGTERM until SIGKILL.
        live.pop(pid, None)

    buf = io.StringIO()
    with patch("os.listdir", side_effect=fake_listdir), \
            patch("builtins.open", side_effect=fake_open), \
            patch("os.readlink", side_effect=fake_readlink), \
            patch("os.kill", side_effect=fake_kill), \
            patch("os.getpid", return_value=99999), \
            patch("time.sleep"), \
            patch("sys.stdout", buf):
        exec(script, {})
    return json.loads(buf.getvalue()), signaled, live


class ActionTests(unittest.TestCase):
    def test_cache_scope(self):
        command = actions.command("cache")
        self.assertIn("&& sync &&", command)
        self.assertIn("printf '1\\n' > /proc/sys/vm/drop_caches", command)
        self.assertLess(command.index("阶段 1/2"), command.index("&& sync"))
        self.assertLess(command.index("阶段 2/2"), command.index("/proc/sys/vm/drop_caches"))

    def test_wall_is_literal(self):
        message = "请勿占卡\n$(touch /tmp/example); 'test'"
        self.assertEqual(shlex.split(actions.command("wall", message=message)),
                         ["printf", "%s\\n", message, "|", "wall"])

    def test_changed_identity_never_signaled(self):
        script = shlex.split(actions.command("kill", [{"pid": 123, "starttime": "456"}], grace_seconds=0))[2]
        stat = "123 (process) " + " ".join(["0"] * 19 + ["999"])
        with patch("os.pidfd_open", create=True, return_value=5), patch("os.close"), \
                patch("builtins.open", mock_open(read_data=stat)), \
                patch("signal.pidfd_send_signal", create=True) as send, \
                patch("sys.stdout", new_callable=io.StringIO):
            exec(script, {})
        send.assert_not_called()

    def test_matching_identity_signaled_with_pidfd(self):
        script = shlex.split(actions.command("kill", [{"pid": 123, "starttime": "456"}], escalate=False, grace_seconds=0))[2]
        stat = "123 (process) " + " ".join(["0"] * 19 + ["456"])
        with patch("os.pidfd_open", create=True, return_value=5), patch("os.close"), \
                patch("builtins.open", mock_open(read_data=stat)), \
                patch("signal.pidfd_send_signal", create=True) as send, \
                patch("sys.stdout", new_callable=io.StringIO):
            exec(script, {})
        send.assert_called_once()

    def test_torchrun_tree_kills_launcher_first_escalates_sigkill_and_protects_system(self):
        proc_map = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init"},
            10: {"comm": "sshd", "ppid": 1, "starttime": "10", "cmdline": "/usr/sbin/sshd -D"},
            20: {"comm": "bash", "ppid": 10, "starttime": "20", "cmdline": "-bash"},
            30: {"comm": "torchrun", "ppid": 20, "starttime": "30", "cmdline": "python3 /usr/bin/torchrun --nproc_per_node=2 train.py", "cwd": "/work/sft"},
            31: {"comm": "python3", "ppid": 30, "starttime": "31", "cmdline": "python3 train.py", "cwd": "/work/sft", "ignore_sigterm": True},
            32: {"comm": "python3", "ppid": 31, "starttime": "32", "cmdline": "python3 dataloader", "cwd": "/work/sft"},
            40: {"comm": "slogd", "ppid": 1, "starttime": "40", "cmdline": "/usr/local/Ascend/driver/slogd"},
            50: {"comm": "python3", "ppid": 1, "starttime": "50", "cmdline": "python3 /usr/bin/firewalld"},
        }
        res, signaled, live = _run_kill_with_fake_proc(
            [{"pid": 31, "starttime": "31"}, {"pid": 999, "starttime": None}],
            proc_map,
        )
        # Launcher (30) must be signaled BEFORE NPU worker (31) and DataLoader child (32).
        first_order = [pid for pid, sig in signaled if sig == signal.SIGTERM]
        self.assertEqual(first_order, [30, 31, 32])
        # Worker 31 ignored SIGTERM -> must be automatically escalated to SIGKILL (9).
        sigkill_pids = [pid for pid, sig in signaled if sig == getattr(signal, "SIGKILL", 9)]
        self.assertEqual(sigkill_pids, [31])
        # System processes, shell, Ascend daemon, and unrelated python firewalld remain completely untouched.
        for protected_pid in (1, 10, 20, 40, 50):
            self.assertIn(protected_pid, live)
        for killed_pid in (30, 31, 32):
            self.assertNotIn(killed_pid, live)
        self.assertTrue(res["ok"])
        self.assertEqual(res["summary"]["exited_sigterm"], 2)
        self.assertEqual(res["summary"]["exited_sigkill"], 1)
        self.assertEqual(res["summary"]["skipped_invalid"], 1)
        summary_text, _ = actions.format_kill_result(json.dumps(res, ensure_ascii=False))
        self.assertIn("已彻底停止 3 个进程", summary_text)
        self.assertIn("自动强杀 1", summary_text)

    def test_ray_session_isolated_and_supervisord_and_container_boundaries_protected(self):
        sess_a = "session_2026-12-20_01-00-00_111111_100"
        sess_b = "session_2026-12-20_02-00-00_222222_200"
        proc_map = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init", "ns_pid": "pid:[1]"},
            # Host containerd-shim and Container A (ns_pid = pid:[100])
            100: {"comm": "containerd-shim", "ppid": 1, "starttime": "100", "cmdline": "containerd-shim-runc-v2", "ns_pid": "pid:[1]"},
            101: {"comm": "python3", "ppid": 100, "starttime": "101", "cmdline": "python3 /usr/bin/supervisord", "ns_pid": "pid:[100]", "nspid": "101 1"},
            102: {"comm": "raylet", "ppid": 101, "starttime": "102", "cmdline": f"/ray/raylet --session_name={sess_a}", "ns_pid": "pid:[100]", "nspid": "102 15"},
            103: {"comm": "gcs_server", "ppid": 101, "starttime": "103", "cmdline": f"/ray/gcs_server --session-name={sess_a}", "ns_pid": "pid:[100]", "nspid": "103 16"},
            104: {"comm": "ray::WorkerDict", "ppid": 102, "starttime": "104", "cmdline": "ray::WorkerDict", "ns_pid": "pid:[100]", "nspid": "104 20"},
            105: {"comm": "nginx", "ppid": 101, "starttime": "105", "cmdline": "nginx: master process", "ns_pid": "pid:[100]", "nspid": "105 25"},
            # Separate Ray cluster in Container B (must NEVER be touched!)
            202: {"comm": "raylet", "ppid": 1, "starttime": "202", "cmdline": f"/ray/raylet --session_name={sess_b}", "ns_pid": "pid:[200]", "nspid": "202 10"},
            203: {"comm": "ray::Worker", "ppid": 202, "starttime": "203", "cmdline": "ray::Worker", "ns_pid": "pid:[200]", "nspid": "203 11"},
        }
        res, _signaled, live = _run_kill_with_fake_proc([{"pid": 104, "starttime": "104"}], proc_map)
        # All of Ray session A (raylet + gcs_server + worker) must be terminated.
        for pid in (102, 103, 104):
            self.assertNotIn(pid, live)
        # containerd-shim, supervisord (container PID 1), sibling nginx, and Container B's Ray MUST remain untouched!
        for pid in (1, 100, 101, 105, 202, 203):
            self.assertIn(pid, live)
        self.assertTrue(res["ok"])

    def test_d_state_process_is_explicitly_reported(self):
        proc_map = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init"},
            500: {"comm": "python3", "state": "D", "ppid": 1, "starttime": "500", "cmdline": "python3 train.py"},
        }
        res, _signaled, live = _run_kill_with_fake_proc([{"pid": 500, "starttime": "500"}], proc_map)
        self.assertFalse(res["ok"])
        self.assertEqual(res["summary"]["d_state"], 1)
        self.assertEqual(res["d_state_pids"], [500])
        self.assertIn(500, live)
        summary_text, _ = actions.format_kill_result(json.dumps(res, ensure_ascii=False))
        self.assertIn("内核 D 状态无法终止", summary_text)
        self.assertIn("500", summary_text)

    def test_container_init_seed_is_protected_and_not_killed(self):
        proc_map = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init", "ns_pid": "pid:[1]"},
            400: {
                "comm": "python3",
                "ppid": 100,
                "starttime": "400",
                "cmdline": "python3 train.py",
                "ns_pid": "pid:[400]",
                "nspid": "400 1",
                "uid": 0,
            },
        }
        res, signaled, live = _run_kill_with_fake_proc([{"pid": 400, "starttime": "400"}], proc_map)
        self.assertEqual(signaled, [])
        self.assertIn(400, live)
        self.assertEqual(res["summary"]["skipped_changed"], 1)
        self.assertEqual(res["summary"]["npu_count"], 0)

    def test_downward_walk_enforces_uid_and_namespace_isolation(self):
        proc_map = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init", "ns_pid": "pid:[1]", "uid": 0},
            30: {
                "comm": "torchrun",
                "ppid": 1,
                "starttime": "30",
                "cmdline": "python3 /usr/bin/torchrun train.py",
                "cwd": "/work/proj",
                "ns_pid": "pid:[1]",
                "uid": 1000,
            },
            31: {
                "comm": "python3",
                "ppid": 30,
                "starttime": "31",
                "cmdline": "python3 train.py",
                "cwd": "/work/proj",
                "ns_pid": "pid:[1]",
                "uid": 1000,
            },
            32: {
                "comm": "python3",
                "ppid": 31,
                "starttime": "32",
                "cmdline": "python3 dataloader",
                "cwd": "/work/proj",
                "ns_pid": "pid:[1]",
                "uid": 1000,
            },
            33: {
                "comm": "python3",
                "ppid": 30,
                "starttime": "33",
                "cmdline": "python3 other_user_task.py",
                "cwd": "/work/proj",
                "ns_pid": "pid:[1]",
                "uid": 1001,
            },
            34: {
                "comm": "python3",
                "ppid": 30,
                "starttime": "34",
                "cmdline": "python3 other_ns_task.py",
                "cwd": "/work/proj",
                "ns_pid": "pid:[999]",
                "uid": 1000,
            },
        }
        _res, _signaled, live = _run_kill_with_fake_proc([{"pid": 31, "starttime": "31"}], proc_map)
        for pid in (30, 31, 32):
            self.assertNotIn(pid, live)
        # Different UID (33) and different PID namespace (34) children must NEVER be touched.
        self.assertIn(33, live)
        self.assertIn(34, live)

    def test_unrelated_same_cwd_python_parent_and_jupyter_not_climbed_while_same_script_is(self):
        # Case A: Generic Python orchestrator/scheduler in same cwd spawns unrelated sibling -> do NOT climb!
        proc_map = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init"},
            60: {"comm": "python3", "ppid": 1, "starttime": "60", "cmdline": "python3 scheduler.py", "cwd": "/work/proj", "uid": 1000},
            61: {"comm": "python3", "ppid": 60, "starttime": "61", "cmdline": "python3 train_npu.py", "cwd": "/work/proj", "uid": 1000},
            62: {"comm": "python3", "ppid": 60, "starttime": "62", "cmdline": "python3 eval_sibling.py", "cwd": "/work/proj", "uid": 1000},
        }
        _res, _signaled, live = _run_kill_with_fake_proc([{"pid": 61, "starttime": "61"}], proc_map)
        self.assertNotIn(61, live)
        self.assertIn(60, live)
        self.assertIn(62, live)

        # Case B: Custom Python parent using multiprocessing.spawn with unrelated sibling -> MUST NOT climb!
        proc_map_mp_parent = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init"},
            70: {"comm": "python3", "ppid": 1, "starttime": "70", "cmdline": "python3 custom_controller.py", "cwd": "/work/nb", "uid": 1000},
            71: {"comm": "python3", "ppid": 70, "starttime": "71", "cmdline": "python3 -c from multiprocessing.spawn import spawn_main", "cwd": "/work/nb", "uid": 1000},
            72: {"comm": "python3", "ppid": 70, "starttime": "72", "cmdline": "python3 unrelated_sibling.py", "cwd": "/work/nb", "uid": 1000},
        }
        _res2, _signaled2, live2 = _run_kill_with_fake_proc([{"pid": 71, "starttime": "71"}], proc_map_mp_parent)
        self.assertNotIn(71, live2)
        self.assertIn(70, live2)
        self.assertIn(72, live2)

        # Case C: Unrelated script living under a /workspace/vllm/ directory -> MUST NOT match substring "vllm"!
        proc_map_dir = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init"},
            75: {"comm": "python3", "ppid": 1, "starttime": "75", "cmdline": "python3 /workspace/vllm/watch_cluster.py", "cwd": "/workspace/vllm", "uid": 1000},
            76: {"comm": "python3", "ppid": 75, "starttime": "76", "cmdline": "python3 /workspace/vllm/infer.py", "cwd": "/workspace/vllm", "uid": 1000},
            77: {"comm": "python3", "ppid": 75, "starttime": "77", "cmdline": "python3 /workspace/vllm/other_job.py", "cwd": "/workspace/vllm", "uid": 1000},
        }
        _res_dir, _sig_dir, live_dir = _run_kill_with_fake_proc([{"pid": 76, "starttime": "76"}], proc_map_dir)
        self.assertNotIn(76, live_dir)
        self.assertIn(75, live_dir)
        self.assertIn(77, live_dir)

        # Case D: Forked identical script in same cwd + real framework `-m vllm.entrypoints...` DO climb cleanly!
        proc_map_fork = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init"},
            80: {"comm": "python3", "ppid": 1, "starttime": "80", "cmdline": "python3 train.py --epochs 10", "cwd": "/work/proj", "uid": 1000},
            81: {"comm": "python3", "ppid": 80, "starttime": "81", "cmdline": "python3 train.py --epochs 10", "cwd": "/work/proj", "uid": 1000},
        }
        _res3, signaled3, live3 = _run_kill_with_fake_proc([{"pid": 81, "starttime": "81"}], proc_map_fork)
        self.assertNotIn(80, live3)
        self.assertNotIn(81, live3)
        self.assertEqual([pid for pid, sig in signaled3 if sig == signal.SIGTERM], [80, 81])

        proc_map_vllm = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init"},
            90: {"comm": "python3", "ppid": 1, "starttime": "90", "cmdline": "python3 -m vllm.entrypoints.openai.api_server", "cwd": "/work/vllm", "uid": 1000},
            91: {"comm": "python3", "ppid": 90, "starttime": "91", "cmdline": "python3 -c from multiprocessing.spawn import spawn_main", "cwd": "/work/vllm", "uid": 1000},
        }
        _res4, _sig4, live4 = _run_kill_with_fake_proc([{"pid": 91, "starttime": "91"}], proc_map_vllm)
        self.assertNotIn(90, live4)
        self.assertNotIn(91, live4)

    def test_ray_log_tail_and_docker_cli_not_killed(self):
        sess = "session_2026-12-30_01-00-00_111111_100"
        proc_map = {
            1: {"comm": "systemd", "ppid": 0, "starttime": "1", "cmdline": "/sbin/init"},
            100: {"comm": "docker", "ppid": 1, "starttime": "100", "cmdline": "docker exec -it c1 vllm serve", "uid": 0},
            101: {"comm": "raylet", "ppid": 100, "starttime": "101", "cmdline": f"/ray/raylet --session_name={sess}", "uid": 0},
            102: {"comm": "ray::WorkerDict", "ppid": 101, "starttime": "102", "cmdline": "ray::WorkerDict", "uid": 0},
            103: {"comm": "tail", "ppid": 1, "starttime": "103", "cmdline": f"tail -f /tmp/ray/{sess}/logs/worker.log", "uid": 0},
        }
        _res, _sig, live = _run_kill_with_fake_proc([{"pid": 102, "starttime": "102"}], proc_map)
        self.assertNotIn(101, live)
        self.assertNotIn(102, live)
        # docker CLI and unrelated `tail -f` watching Ray logs MUST survive!
        self.assertIn(100, live)
        self.assertIn(103, live)


if __name__ == "__main__":
    unittest.main()
