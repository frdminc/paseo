#!/usr/bin/env python3
"""Offline unit tests for linux_verify.py."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_verify as lv  # noqa: E402


class LinuxVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "paseo-home"
        self.home.mkdir()
        self.cli = self.tmp / "fake-paseo"
        self.cli.write_text("#!/bin/sh\n", encoding="utf-8")
        self.cli.chmod(0o755)
        (self.home / "paseo.pid").write_text(
            json.dumps({"pid": 1234, "serverId": "srv_N-kMZYxz7uv1"}), encoding="utf-8"
        )
        (self.home / "config.json").write_text('{"relay":{"enabled":true}}\n', encoding="utf-8")
        (self.home / "identity.key").write_text("secret-key-material-never-printed\n", encoding="utf-8")
        conn = sqlite3.connect(str(self.home / "paseo.db"))
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        conn.commit()
        conn.close()
        self.old_rev = "1" * 40
        self.new_rev = "2" * 40

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _runner(
        self,
        *,
        rev: str,
        version: str = "0.21.1",
        fork_build: str = "djbclark fork 13",
        features: dict | None = None,
        agents: list[str] | None = None,
        connected: str = "reachable",
        service_user: str = "djbclark",
    ):
        agent_list = agents if agents is not None else ["agt_1", "agt_2"]
        status_obj = {
            "localDaemon": "running",
            "connectedDaemon": connected,
            "serverId": "srv_N-kMZYxz7uv1",
            "pid": 1234,
            "daemonVersion": version,
            "forkBuild": fork_build,
            "features": features if features is not None else {},
            "relay": {"enabled": True, "mode": "protected"},
        }

        def run(argv, *, label, env=None, timeout=60):
            if label == "nixos-version --configuration-revision":
                return subprocess.CompletedProcess(argv, 0, rev + "\n", "")
            if label == "paseo daemon status":
                return subprocess.CompletedProcess(argv, 0, json.dumps(status_obj), "")
            if label == "inspect paseo.service User/MainPID":
                return subprocess.CompletedProcess(argv, 0, f"User={service_user}\nMainPID=1234\n", "")
            if label == "paseo ls -a -g --background --json":
                return subprocess.CompletedProcess(
                    argv, 0, json.dumps([{"id": aid} for aid in agent_list]), ""
                )
            raise AssertionError(f"unexpected label: {label}")

        return run

    def test_capture_forward_verify_and_rollback_verify(self) -> None:
        baseline = self.tmp / "baseline.json"
        snap = lv.capture_linux_state(
            host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
            runner=self._runner(rev=self.old_rev, fork_build="djbclark fork 13"),
        )
        # Raw secret key material MUST never appear in baseline JSON
        self.assertNotIn("secret-key-material-never-printed", json.dumps(snap))
        self.assertIn("identity.key", snap["identity_file_hashes"])
        self.assertEqual(snap["sqlite_quick_check"], {"paseo.db": "ok"})
        baseline.write_text(json.dumps(snap), encoding="utf-8")

        # Forward verify passes with Fork 15 features and new agent added (subset OK)
        out_fwd = self.tmp / "after.json"
        res_fwd = lv.verify_linux_state(
            before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
            expect_revision=self.new_rev, out_path=out_fwd,
            expect_version="0.21.1", expect_fork_build="djbclark fork 15",
            expect_features={"crossTabTimelineSearch": True, "pluginSourcePinning": True},
            runner=self._runner(
                rev=self.new_rev, fork_build="djbclark fork 15",
                features={"crossTabTimelineSearch": True, "pluginSourcePinning": True},
                agents=["agt_1", "agt_2", "agt_3"],
            ),
        )
        self.assertTrue(res_fwd["ok"])
        self.assertEqual(res_fwd["mode"], "forward")

        # Rollback verify passes on old Fork 13 without Fork 15 features
        out_rb = self.tmp / "rb-after.json"
        res_rb = lv.verify_linux_state(
            before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
            expect_revision=self.old_rev, out_path=out_rb, rollback=True,
            runner=self._runner(rev=self.old_rev, fork_build="djbclark fork 13", features={}),
        )
        self.assertTrue(res_rb["ok"])
        self.assertEqual(res_rb["mode"], "rollback")

    def test_fail_closed_on_unreachable_changed_key_dropped_agent_and_missing_feature(self) -> None:
        baseline = self.tmp / "baseline.json"
        snap = lv.capture_linux_state(
            host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
            runner=self._runner(rev=self.old_rev),
        )
        baseline.write_text(json.dumps(snap), encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "not running/reachable"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "x.json",
                runner=self._runner(rev=self.new_rev, connected="not_probed"),
            )

        with self.assertRaisesRegex(ValueError, "missing 1 pre-upgrade agent"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "x.json",
                runner=self._runner(rev=self.new_rev, agents=["agt_1"]),
            )

        with self.assertRaisesRegex(ValueError, "crossTabTimelineSearch"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "x.json",
                expect_features={"crossTabTimelineSearch": True},
                runner=self._runner(rev=self.new_rev, features={"crossTabTimelineSearch": False}),
            )

        (self.home / "identity.key").write_text("tampered\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "persisted identity file changed"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "x.json",
                runner=self._runner(rev=self.new_rev),
            )


if __name__ == "__main__":
    unittest.main()
