"""Hermetic macOS readiness tests. The live process table is never queried."""

import contextlib
import datetime
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import mac_wait_ready as mr


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.log = self.home / "daemon.log"
        self.log.touch()
        self.lock = self.home / "paseo.pid"
        self.now = int(time.time()) - 30
        self.old = mr.Process(101, 1, self.now - 20, mr.SUPERVISOR_TITLE)
        self.sup = mr.Process(102, 1, self.now + 1, mr.SUPERVISOR_TITLE)
        self.worker = mr.Process(103, 102, self.now + 1, mr.WORKER_TITLE)
        self.proc = []
        self.elapsed = 0
        self.tick = lambda: None
        self.before = {
            "paseo_home": str(self.home), "captured": self.now - 5, "launch": self.now,
            "supervisor": self.old._asdict(), "cursor": mr.log_position(self.home),
            "observed_worker_restarts": 0,
        }

    def event(self, msg, pid=None, ready_seconds=20):
        timestamp = datetime.datetime.fromtimestamp(
            self.sup.started + ready_seconds, datetime.timezone.utc
        ).isoformat()
        with self.log.open("a") as handle:
            handle.write(json.dumps({
                "pid": pid or self.sup.pid, "time": timestamp, "name": "DaemonRunner", "msg": msg,
            }) + "\n")

    def lock_for(self, pid, ready):
        self.lock.write_text(json.dumps({
            "pid": pid, "listen": "127.0.0.1:7263" if ready else None, "serverId": "srv_test" if ready else None,
        }))

    def launch(self):
        self.proc = [self.sup, self.worker]
        self.event("Starting daemon worker (IPC restart and crash restart enabled)")
        self.event("Spawning worker")
        self.lock_for(self.sup.pid, False)

    def publish(self, ready_seconds=20):
        self.event("Worker ready", ready_seconds=ready_seconds)
        self.lock_for(self.sup.pid, True)

    def sleep(self, seconds):
        self.assertGreater(seconds, 0)
        self.assertLessEqual(seconds, 5)
        self.elapsed += seconds
        self.tick()

    def wait(self):
        return mr.wait_ready(self.home, self.before, probe=lambda: self.proc,
                             mono=lambda: self.elapsed, sleep=self.sleep)

    def test_capture_records_pid_start_and_observed_restarts(self):
        self.event("Spawning worker", self.old.pid)
        self.event("Worker exited", self.old.pid)
        self.event("Spawning worker", self.old.pid)
        self.lock_for(self.old.pid, True)
        with mock.patch.object(mr, "processes", return_value=[self.old]):
            capture = mr.capture(self.home)
        self.assertEqual(capture["supervisor"], self.old._asdict())
        self.assertEqual(capture["observed_worker_restarts"], 1)

    def test_macos_ps_retains_padding_after_the_process_title(self):
        uid = mr.os.getuid()
        result = mock.Mock(stdout=(
            f" 1434   754 {uid:4} Fri Dec  4 08:37:08 2026 Paseo Supervisor    \n"
            f" 1443  1434 {uid:4} Fri Dec  4 08:37:08 2026 Paseo Daemon   \n"
            f" 1444  1434 {uid:4} Fri Dec  4 08:37:08 2026 Paseo Daemon similar-but-not-exact\n"
            f" 1445  1434 {uid + 1:4} Fri Dec  4 08:37:08 2026 Paseo Daemon   \n"
        ))
        with mock.patch.object(mr.subprocess, "run", return_value=result):
            found = mr.processes()
        self.assertEqual([(p.pid, p.ppid, p.command) for p in found], [
            (1434, 754, mr.SUPERVISOR_TITLE), (1443, 1434, mr.WORKER_TITLE),
        ])

    def test_no_active_owner_requires_explicit_stopped_capture(self):
        with mock.patch.object(mr, "processes", return_value=[]):
            with self.assertRaisesRegex(mr.ReadinessError, "active supervisor"):
                mr.capture(self.home)
            self.assertIsNone(mr.capture(self.home, allow_stopped=True)["supervisor"])
        with mock.patch.object(mr, "processes", return_value=[self.worker]):
            with self.assertRaisesRegex(mr.ReadinessError, "active supervisor"):
                mr.capture(self.home, allow_stopped=True)

    def test_wait_requires_real_publication_and_ignores_old_shutdown(self):
        self.event("Worker exited", self.old.pid)
        self.launch()
        def publish_on_second_poll():
            if self.elapsed == 5:
                self.event("Worker ready")  # Source logs this before updating the lock.
            if self.elapsed == 10:
                self.lock_for(self.sup.pid, True)
        self.tick = publish_on_second_poll
        result = self.wait()
        self.assertEqual(self.elapsed, 10)
        self.assertTrue(result["ok"])
        self.assertTrue(result["observed_at"].endswith("Z"))
        self.assertEqual(result["server_id"], "srv_test")
        self.assertEqual(result["before_supervisor"], {"pid": self.old.pid, "start_time": self.old.started})
        self.assertEqual(
            result["after_supervisor"],
            {"pid": self.sup.pid, "start_time": self.sup.started, "worker_pid": self.worker.pid},
        )
        self.assertEqual(result["restarts"], 0)
        self.assertEqual(result["supervisor_pid"], self.sup.pid)
        self.assertEqual(result["worker_pid"], self.worker.pid)
        self.assertEqual(result["observed_after_start_seconds"], 20)

    def test_lock_or_open_port_without_lifecycle_publication_cannot_pass(self):
        self.launch()
        self.lock_for(self.sup.pid, True)
        with self.assertRaisesRegex(mr.ReadinessError, "within 300 s"):
            self.wait()
        self.assertEqual(self.elapsed, 300)

    def test_warn_above_120_seconds_without_rejecting_ready(self):
        self.launch()
        self.publish(ready_seconds=121)
        ready = self.wait()
        self.assertIn("READY WARN", mr.warning(ready))
        self.assertFalse(mr.warning({"observed_after_start_seconds": 120}))

    def test_ready_cannot_be_recovered_by_new_wait_if_startup_exceeded_300_seconds(self):
        self.launch()
        self.publish(ready_seconds=301)
        with self.assertRaisesRegex(mr.ReadinessError, "outside its 300 s activation window"):
            self.wait()

    def test_old_supervisor_and_same_start_are_rejected(self):
        self.lock_for(self.old.pid, True)
        self.proc = [self.old]
        with self.assertRaisesRegex(mr.ReadinessError, "still owns"):
            self.wait()
        self.launch()
        self.proc = [self.sup._replace(started=self.old.started), self.worker]
        with self.assertRaisesRegex(mr.ReadinessError, "did not start a new supervisor"):
            self.wait()

    def test_missing_supervisor_after_start_fails_without_waiting(self):
        self.launch()
        self.proc = []
        with self.assertRaisesRegex(mr.ReadinessError, "exited before publishing"):
            self.wait()
        self.assertEqual(self.elapsed, 0)

    def test_supervisor_restart_already_in_log_and_worker_failure_stop(self):
        self.launch()
        self.event("Starting daemon worker", pid=105)
        with self.assertRaisesRegex(mr.ReadinessError, "exited or restarted"):
            self.wait()
        self.log.write_bytes(b"")
        self.launch()
        self.event("Worker crashed (9). Restarting worker...")
        with self.assertRaisesRegex(mr.ReadinessError, "exited or restarted"):
            self.wait()

    def test_worker_pid_changes_without_log_event(self):
        self.launch()
        self.tick = lambda: self.proc.__setitem__(1, self.worker._replace(pid=105))
        with self.assertRaisesRegex(mr.ReadinessError, "worker exited or changed"):
            self.wait()
        self.assertEqual(self.elapsed, 5)

    def test_new_supervisor_disappears_during_the_wait(self):
        self.launch()
        self.tick = self.proc.clear
        with self.assertRaisesRegex(mr.ReadinessError, "exited before publishing"):
            self.wait()
        self.assertEqual(self.elapsed, 5)

    def test_malformed_supervisor_record_cannot_hide_a_failure(self):
        self.launch()
        self.publish()
        with self.log.open("ab") as handle:
            handle.write(b'{"name":"DaemonRunner", corrupt\n')
        with self.assertRaisesRegex(mr.ReadinessError, "malformed supervisor"):
            self.wait()

    def test_wait_follows_retained_lifecycle_across_rotations(self):
        self.launch()
        self.log.rename(self.home / "20261205-2300-01-daemon.log")
        self.log.touch()
        self.publish()
        self.log.rename(self.home / "20261205-2300-02-daemon.log")
        self.log.touch()
        self.assertEqual(self.wait()["supervisor_pid"], self.sup.pid)
        self.event("Worker exited")
        with self.assertRaisesRegex(mr.ReadinessError, "exited or restarted"):
            self.wait()

    def test_rollback_arms_restored_log_and_keeps_pre_rollback_identity(self):
        (self.home / "restored").write_bytes(b"")
        (self.home / "restored").replace(self.log)
        with self.assertRaisesRegex(mr.ReadinessError, "daemon.log changed"):
            self.wait()
        self.before = mr.arm(self.home, self.before)
        self.assertEqual(self.before["supervisor"], self.old._asdict())
        self.sup = self.sup._replace(started=int(time.time()))
        self.worker = self.worker._replace(started=self.sup.started)
        self.launch()
        self.publish()
        self.assertEqual(self.wait()["supervisor_pid"], self.sup.pid)

    def test_private_before_is_required_on_cli(self):
        before = self.home / "before.json"
        before.write_text(json.dumps(self.before))
        before.chmod(0o644)
        error = io.StringIO()
        with contextlib.redirect_stderr(error), mock.patch.object(mr, "wait_ready") as wait:
            self.assertEqual(mr.main(["--paseo-home", str(self.home), "--before", str(before)]), 1)
        self.assertIn("permissions", error.getvalue())
        wait.assert_not_called()


if __name__ == "__main__":
    unittest.main()
