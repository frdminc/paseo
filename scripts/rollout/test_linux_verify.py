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
from contextlib import redirect_stderr, redirect_stdout
import io

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_verify as lv  # noqa: E402
import mac_canary_receipt as mcr  # noqa: E402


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
        (self.home / "server-id").write_text("srv_N-kMZYxz7uv1\n", encoding="utf-8")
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
        service_home: str | None = None,
        main_pid: int = 1234,
        main_pid_seq: list[int] | None = None,
        exec_start: str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15/bin/paseo-server",
    ):
        agent_list = agents if agents is not None else ["agt_1", "agt_2"]
        pid_seq = list(main_pid_seq) if main_pid_seq is not None else [main_pid]
        pid_idx = {"i": 0}
        eff_home = str(self.home.resolve()) if service_home is None else service_home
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
                mp = pid_seq[min(pid_idx["i"], len(pid_seq) - 1)]
                pid_idx["i"] += 1
                user_line = f"User={service_user}\n" if service_user is not None else ""
                return subprocess.CompletedProcess(
                    argv, 0,
                    f"{user_line}MainPID={mp}\nActiveState=active\nSubState=running\n"
                    f"Environment=PASEO_HOME={eff_home} PATH=/usr/bin\n"
                    f"ExecStart={{ path={exec_start} ; argv[]={exec_start} ; }}\n",
                    "",
                )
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
        mcr._write_json_with_sidecar(baseline, snap)

        # Forward verify passes with Fork 15 features, bound package path, and new agent added (subset OK)
        out_fwd = self.tmp / "after.json"
        pkg_out = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15"
        pins_path = self.tmp / "pins.json"
        import base64
        tarball_hex = "d" * 64
        tarball_sri = "sha256-" + base64.b64encode(bytes.fromhex(tarball_hex)).decode("ascii")
        mcr._write_json_with_sidecar(pins_path, {
            "rollout_scope": "linux-only",
            "rollout_id": "test-rollout",
            "source_sha": "a" * 40,
            "tree_sha": "b" * 40,
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": "2" * 40,
            "paseo_nix_tarball_sha256": tarball_hex,
            "kit_manifest_sha256": "c" * 64,
            "linux_deploy_remotes": {
                "vps-hub": "https://github.com/djbclark/site-djbclark.git",
                "dann": "https://github.com/djbclark/site-dann.git",
            },
            "linux_deploy_targets": {
                "vps-hub": {
                    "target_sha": self.new_rev,
                    "deploy_branch": "deploy-vps-hub",
                    "deploy_remote_url": "https://github.com/djbclark/site-djbclark.git",
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": "2" * 40,
                    "paseo_nix_nar_hash": tarball_sri,
                    "paseo_nix_tarball_sha256": tarball_hex,
                    "evaluated_paseo_package_out_path": pkg_out,
                    "evaluated_paseo_package_drv": pkg_out + ".drv",
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tarball_sri,
                    "evaluated_toplevel_ci_run": "https://example.invalid/run/1",
                },
                "dann": {
                    "target_sha": self.new_rev,
                    "deploy_branch": "deploy-dann",
                    "deploy_remote_url": "https://github.com/djbclark/site-dann.git",
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": "2" * 40,
                    "paseo_nix_nar_hash": tarball_sri,
                    "paseo_nix_tarball_sha256": tarball_hex,
                    "evaluated_paseo_package_out_path": pkg_out,
                    "evaluated_paseo_package_drv": pkg_out + ".drv",
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tarball_sri,
                    "evaluated_toplevel_ci_run": "https://example.invalid/run/2",
                },
            },
        })
        res_fwd = lv.verify_linux_state(
            before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
            expect_revision=self.new_rev, out_path=out_fwd,
            pins_file=pins_path,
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
        self.assertEqual(res_fwd["expected_package_path"], pkg_out)

        # R4-M2: missing both --pins-file and --expect-package-path fails closed in forward mode
        with self.assertRaisesRegex(ValueError, "requires --pins-file or --expect-package-path"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "missing-pkg.json",
                runner=self._runner(rev=self.new_rev, fork_build="djbclark fork 15"),
            )

        # R4-M2: matching version/fork/features but different ExecStart package fails closed
        with self.assertRaisesRegex(ValueError, "ExecStart path .* does not start with expected package prefix"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "wrong-pkg.json",
                pins_file=pins_path,
                expect_version="0.21.1", expect_fork_build="djbclark fork 15",
                expect_features={"crossTabTimelineSearch": True, "pluginSourcePinning": True},
                runner=self._runner(
                    rev=self.new_rev, fork_build="djbclark fork 15",
                    features={"crossTabTimelineSearch": True, "pluginSourcePinning": True},
                    exec_start="/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-paseo-bin-0.21.1-fork15/bin/paseo-server",
                ),
            )

        # R4-M2: mismatched pins target_sha and tampered pins sidecar fail closed
        with self.assertRaisesRegex(ValueError, "does not match --expect-revision"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.old_rev, out_path=self.tmp / "bad-pin-rev.json",
                pins_file=pins_path,
                runner=self._runner(rev=self.old_rev),
            )
        pins_path.with_name("pins.json.sha256").write_text("0" * 64 + "  pins.json\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "digest mismatch|sidecar"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "bad-pin-sha.json",
                pins_file=pins_path,
                runner=self._runner(rev=self.new_rev),
            )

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
        mcr._write_json_with_sidecar(baseline, snap)

        pkg_out = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15"
        with self.assertRaisesRegex(ValueError, "not running/reachable"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "x.json",
                expect_package_path=pkg_out,
                runner=self._runner(rev=self.new_rev, connected="not_probed"),
            )

        with self.assertRaisesRegex(ValueError, "missing 1 pre-upgrade agent"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "x.json",
                expect_package_path=pkg_out,
                runner=self._runner(rev=self.new_rev, agents=["agt_1"]),
            )

        with self.assertRaisesRegex(ValueError, "crossTabTimelineSearch"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "x.json",
                expect_package_path=pkg_out,
                expect_features={"crossTabTimelineSearch": True},
                runner=self._runner(rev=self.new_rev, features={"crossTabTimelineSearch": False}),
            )

        (self.home / "identity.key").write_text("tampered\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "persisted identity file changed"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "x.json",
                expect_package_path=pkg_out,
                runner=self._runner(rev=self.new_rev),
            )

    def test_r2_m4_and_l1_mandatory_sidecar_supervisor_home_sqlite_and_nested_agent_ids(self) -> None:
        baseline = self.tmp / "baseline.json"
        snap = lv.capture_linux_state(
            host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
            runner=self._runner(rev=self.old_rev),
        )
        # Missing sidecar MUST fail closed
        pkg_out = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15"
        baseline.write_text(json.dumps(snap), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "sidecar"):
            lv.verify_linux_state(
                before_path=baseline, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "x.json",
                expect_package_path=pkg_out,
                runner=self._runner(rev=self.new_rev),
            )
        mcr._write_json_with_sidecar(baseline, snap)

        # Missing User, wrong service PASEO_HOME, MainPID mismatch, MainPID changing mid-collection
        with self.assertRaisesRegex(ValueError, "missing required non-empty User"):
            lv.capture_linux_state(
                host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                runner=self._runner(rev=self.new_rev, service_user=""),
            )
        with self.assertRaisesRegex(ValueError, "PASEO_HOME"):
            lv.capture_linux_state(
                host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                runner=self._runner(rev=self.new_rev, service_home=str(self.tmp / "other-home")),
            )
        with self.assertRaisesRegex(ValueError, "MainPID"):
            lv.capture_linux_state(
                host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                runner=self._runner(rev=self.new_rev, main_pid=9999),
            )
        with self.assertRaisesRegex(ValueError, "MainPID 5678 != daemon/paseo.pid supervisor pid 1234"):
            lv.capture_linux_state(
                host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                runner=self._runner(rev=self.new_rev, main_pid_seq=[1234, 5678]),
            )

        # Malformed baseline agent_ids containing non-hashable object -> JSON stderr + exit 1 (no traceback!)
        bad_agents_base = self.tmp / "bad-agents.json"
        mcr._write_json_with_sidecar(bad_agents_base, {**snap, "agent_ids": [{"nested": 1}]})
        with self.assertRaisesRegex(ValueError, "agent_ids must be a list of non-empty strings"):
            lv.verify_linux_state(
                before_path=bad_agents_base, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                expect_revision=self.new_rev, out_path=self.tmp / "x.json",
                expect_package_path=pkg_out,
                runner=self._runner(rev=self.new_rev),
            )

        # Missing or symlinked paseo.db MUST fail closed
        db_file = self.home / "paseo.db"
        db_copy = self.tmp / "paseo-moved.db"
        db_file.rename(db_copy)
        with self.assertRaisesRegex(ValueError, "missing"):
            lv.capture_linux_state(
                host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                runner=self._runner(rev=self.new_rev),
            )
        db_file.symlink_to(db_copy)
        with self.assertRaisesRegex(ValueError, "symlink"):
            lv.capture_linux_state(
                host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                runner=self._runner(rev=self.new_rev),
            )
        db_file.unlink()
        db_copy.rename(db_file)

        # CLI JSON error contract when sidecar missing
        no_side = self.tmp / "no-side.json"
        no_side.write_text(json.dumps(snap), encoding="utf-8")
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = lv.main([
                "--verify", "--before", str(no_side), "--host", "vps-hub",
                "--paseo-home", str(self.home), "--paseo-cli", str(self.cli),
                "--expect-revision", self.new_rev, "--expect-package-path", pkg_out,
                "--out", str(self.tmp / "out.json"),
            ])
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(err_buf.getvalue())["ok"])

    def test_r3_m2_rejects_digest_valid_incomplete_baselines(self) -> None:
        snap = lv.capture_linux_state(
            host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
            runner=self._runner(rev=self.old_rev),
        )
        cases = [
            ("empty identity_file_hashes", {**snap, "identity_file_hashes": {}}, "non-empty map"),
            ("missing server-id hash", {**snap, "identity_file_hashes": {"config.json": "a" * 64}}, "server-id"),
            ("omitted relay", {k: v for k, v in snap.items() if k != "relay"}, "relay must be an object"),
            ("malformed relay", {**snap, "relay": {}}, "boolean 'present'"),
            ("missing daemon_version", {**snap, "daemon_version": None}, "daemon_version"),
            ("empty fork_build", {**snap, "fork_build": ""}, "fork_build"),
        ]
        for label, payload, regex in cases:
            with self.subTest(label=label):
                p = self.tmp / f"incomplete-{label.replace(' ', '_')}.json"
                mcr._write_json_with_sidecar(p, payload)
                with self.assertRaisesRegex(ValueError, regex):
                    lv.verify_linux_state(
                        before_path=p, host="vps-hub", paseo_home=self.home, paseo_cli=self.cli,
                        expect_revision=self.old_rev, out_path=self.tmp / "out-inc.json",
                        rollback=True, runner=self._runner(rev=self.old_rev),
                    )


if __name__ == "__main__":
    unittest.main()
