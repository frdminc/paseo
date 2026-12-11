import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest import mock


script = runpy.run_path(str(Path(__file__).with_name("fork10_wait_ready.py")))
wait_ready = script["wait_ready"]
main = script["main"]
Supervisor = script["Supervisor"]
ReadinessError = script["ReadinessError"]
ReadinessInputError = script["ReadinessInputError"]


class FakeClock:
    def __init__(self):
        self.now = 100.0
        self.intervals = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.intervals.append(seconds)
        self.now += seconds


class WaitReadyTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.home = Path(self.scratch.name)
        self.clock = FakeClock()
        self.active = Supervisor(9012, 95_000_000, 0)
        self.before = {"supervisor": Supervisor(9011, 90_000_000, 0)._asdict()}
        self.service = mock.Mock(return_value=self.active)

    def wait(self, publication):
        with mock.patch.dict(wait_ready.__globals__, {
            "time": self.clock,
            "active_supervisor": self.service,
            "endpoint_is_published": publication,
            "ensure_service_home": mock.Mock(),
        }):
            return wait_ready(self.home, self.before, mock.Mock())

    def test_polls_for_publication_even_with_a_running_service(self):
        publication = mock.Mock(side_effect=[False, False, True])
        self.assertEqual(self.wait(publication), (self.active, 15.0))
        self.assertEqual(self.clock.intervals, [5, 5])
        self.assertEqual(publication.call_args.args, (self.home / "paseo.pid", 9012))

    def test_times_out_at_300_seconds(self):
        with self.assertRaisesRegex(ReadinessError, "within 300 s"):
            self.wait(mock.Mock(return_value=False))
        self.assertTrue(all(seconds == 5 for seconds in self.clock.intervals))
        self.assertEqual(sum(self.clock.intervals), 300)

    def test_service_restart_refuses_before_accepting_a_publication(self):
        self.service.side_effect = [self.active, self.active, Supervisor(9013, 100_000_000, 1)]
        with self.assertRaisesRegex(ReadinessError, "restarted while checking readiness"):
            self.wait(mock.Mock(return_value=True))
        self.assertEqual(self.clock.intervals, [])

    def test_service_restart_during_poll_refuses_before_rechecking_the_lock(self):
        self.service.side_effect = [self.active, self.active, Supervisor(9013, 100_000_000, 1)]
        publication = mock.Mock(return_value=False)
        with self.assertRaisesRegex(ReadinessError, "restarted while waiting for readiness"):
            self.wait(publication)
        publication.assert_called_once()
        self.assertEqual(self.clock.intervals, [5])

    def test_same_pid_with_different_start_or_restart_count_is_refused(self):
        for replacement in (Supervisor(9012, 96_000_000, 0), Supervisor(9012, 95_000_000, 1)):
            with self.subTest(replacement=replacement):
                self.service.side_effect = [self.active, replacement]
                with self.assertRaisesRegex(ReadinessError, "restarted while waiting"):
                    self.wait(mock.Mock(return_value=True))

    def test_before_activation_identity_and_earlier_automatic_restart_are_refused(self):
        for state, message in (
            (Supervisor(9011, 90_000_000, 0), "pre-activation supervisor"),
            (Supervisor(9012, 90_000_000, 0), "pre-activation supervisor"),
            (Supervisor(9012, 95_000_000, 3), "already restarted 3"),
        ):
            with self.subTest(state=state):
                self.service.return_value = state
                publication = mock.Mock(return_value=True)
                with self.assertRaisesRegex(ReadinessError, message):
                    self.wait(publication)
                publication.assert_not_called()

    def test_publication_observed_after_hard_bound_is_refused(self):
        def publication(*args):
            self.clock.now += 300.01
            return True

        with self.assertRaisesRegex(ReadinessError, "within 300 s"):
            self.wait(publication)
        self.assertEqual(self.clock.intervals, [])

    def test_service_exit_during_wait_refuses_without_waiting_out_the_bound(self):
        self.service.side_effect = [self.active, self.active, ReadinessError("service stopped")]
        with self.assertRaisesRegex(ReadinessError, "service stopped"):
            self.wait(mock.Mock(return_value=False))
        self.assertEqual(self.clock.intervals, [5])

    def test_lock_must_publish_an_endpoint_for_the_current_pid(self):
        endpoint = script["endpoint_is_published"]
        path = self.home / "paseo.pid"
        self.assertFalse(endpoint(path, 9012))
        for data in (
            {"pid": 9011, "listen": "127.0.0.1:7263", "serverId": "srv_prior"},
            {"pid": 9012, "listen": "127.0.0.1:7263", "serverId": None},
            {"pid": 9012, "listen": None, "serverId": None},
        ):
            path.write_text(json.dumps(data))
            self.assertFalse(endpoint(path, 9012))
        path.write_text("{")
        self.assertFalse(endpoint(path, 9012))
        path.write_text(json.dumps({
            "pid": 9012, "listen": "127.0.0.1:7263", "serverId": "srv_current",
        }))
        self.assertTrue(endpoint(path, 9012))

    def test_pid_lock_refuses_symlinks_fifos_and_other_owners(self):
        endpoint = script["endpoint_is_published"]
        path = self.home / "paseo.pid"
        target = self.home / "real"
        target.write_text('{"pid":9012,"listen":"127.0.0.1:7263","serverId":"srv_current"}')
        path.symlink_to(target)
        with self.assertRaises(OSError):
            endpoint(path, 9012)
        path.unlink()
        os.mkfifo(path)
        with self.assertRaisesRegex(ReadinessInputError, "regular file"):
            endpoint(path, 9012)
        path.unlink()
        path.write_bytes(target.read_bytes())
        with mock.patch.object(os, "getuid", return_value=path.stat().st_uid + 1):
            with self.assertRaisesRegex(ReadinessInputError, "owned by"):
                endpoint(path, 9012)

    def test_each_inactive_systemd_state_is_refused(self):
        for active, substate in (("active", "exited"), ("activating", "running")):
            with self.subTest(active=active, substate=substate):
                output = f"ActiveState={active}\nSubState={substate}\nMainPID=9012\n"
                output += "ExecMainStartTimestampMonotonic=95000000\nNRestarts=0\n"
                result = subprocess.CompletedProcess([], 0, output, "")
                with mock.patch.object(subprocess, "run", return_value=result):
                    with self.assertRaisesRegex(ReadinessError, f"{active}/{substate}"):
                        script["active_supervisor"]()

    def test_long_readiness_is_logged_and_warned_without_failure(self):
        before = self.home / "before.json"
        before.write_text(json.dumps({"paseo_home": str(self.home)}))
        for elapsed in (120.0, 120.1):
            with self.subTest(elapsed=elapsed):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.dict(main.__globals__, {"wait_ready": lambda *_: (self.active, elapsed)}):
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        self.assertEqual(main(["--paseo-home", str(self.home), "--before", str(before)]), 0)
                self.assertEqual(json.loads(out.getvalue())["observed_after_start_seconds"], elapsed)
                self.assertEqual(bool(err.getvalue()), elapsed > 120)

    def test_worker_failure_is_recorded_even_before_first_poll(self):
        path = self.home / "daemon.log"
        path.write_text("historic startup\n")
        info = path.stat()
        before = self.home / "before.json"
        before.write_text(json.dumps({
            "paseo_home": str(self.home), "supervisor": self.before["supervisor"],
            "log_device": info.st_dev, "log_inode": info.st_ino, "log_offset": info.st_size,
        }))
        with path.open("a") as log:
            for pid, message in (
                (9011, "Worker exited"),
                (9012, "Starting daemon worker"),
                (9012, "Worker crashed (code 1). Restarting worker..."),
            ):
                log.write(json.dumps({
                    "name": "DaemonRunner", "pid": pid, "msg": message, "time": "2026-12-05T22:27:34Z",
                }) + "\n")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["--paseo-home", str(self.home), "--before", str(before)]), 1)
        self.assertIn('"event": "worker_failure", "supervisor_pid": 9012', err.getvalue())
        self.assertNotIn('"supervisor_pid": 9011', err.getvalue())

    def test_capture_from_wrong_home_is_an_input_stop(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["--paseo-home", str(self.home), "--before", str(self.home / "missing")]), 2)
        self.assertIn("READY INPUT", err.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
