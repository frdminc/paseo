#!/usr/bin/env python3
"""Offline unit tests for linux_rollback.py and nix_timer_hold.sh."""
from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_promote as lp  # noqa: E402
import linux_rollback as lr  # noqa: E402
import mac_canary_receipt as mcr  # noqa: E402


class LinuxRollbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.repo = self.tmp / "paseo-repo"
        (self.repo / ".ade").mkdir(parents=True)
        (self.repo / "docs" / "rollout").mkdir(parents=True)
        (self.repo / "scripts" / "rollout").mkdir(parents=True)
        (self.repo / ".ade" / "rollout.toml").write_text("schema = 1\n", encoding="utf-8")
        (self.repo / "docs" / "rollout" / "RUNBOOK.md").write_text("# rb\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "linux_rollback.py").write_text("# ok\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "nix_timer_hold.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "cs.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "linux_promote.py").write_text("# ok\n", encoding="utf-8")

        self.bare = self.tmp / "remote.git"
        subprocess.run(["git", "init", "--bare", "-q", str(self.bare)], check=True)
        self.deploy = self.tmp / "site-djbclark"
        self.deploy.mkdir()
        subprocess.run(["git", "-C", str(self.deploy), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "remote", "add", "origin", str(self.bare)], check=True)
        (self.deploy / "flake.nix").write_text("{ v = 0; }\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.deploy), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "commit", "-q", "-m", "v0"], check=True)
        self.prev_sha = subprocess.run(
            ["git", "-C", str(self.deploy), "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
        ).stdout.strip()
        (self.deploy / "flake.nix").write_text("{ v = 1; }\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.deploy), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "commit", "-q", "-m", "v1"], check=True)
        self.promoted_sha = subprocess.run(
            ["git", "-C", str(self.deploy), "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
        ).stdout.strip()
        subprocess.run(
            ["git", "-C", str(self.deploy), "push", "-q", "origin", f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )

        self.run_dir = self.tmp / "run"
        self.run_dir.mkdir(mode=0o700)
        self.km = self.tmp / "kit-manifest.json"
        mcr.build_kit_manifest(repo_root=self.repo, out_path=self.km)
        self.now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.rollout_id = "paseo-v0.21.1-fork15-linux"
        self.pre_file = self.run_dir / "pre-promote-deploy-sha.json"
        mcr._write_json_with_sidecar(self.pre_file, {
            "schema": 1,
            "host": "vps-hub",
            "rollout_id": self.rollout_id,
            "deploy_remote": "origin",
            "deploy_remote_url": str(self.bare),
            "deploy_branch": "deploy-vps-hub",
            "previous_deploy_sha": self.prev_sha,
            "target_sha": self.promoted_sha,
            "recorded_at": mcr._format_utc(self.now),
        })
        self.home = self.tmp / "paseo-home"
        self.home.mkdir()
        (self.home / "paseo.pid").write_text(
            json.dumps({"pid": 1111, "serverId": "srv_N-kMZYxz7uv1"}), encoding="utf-8"
        )
        self.cli = self.tmp / "fake-paseo"
        self.cli.write_text("#!/bin/sh\n", encoding="utf-8")
        self.cli.chmod(0o755)
        self.baseline = self.run_dir / "linux-baseline.json"
        mcr._write_json_with_sidecar(self.baseline, {
            "schema": 1,
            "observed_at": mcr._format_utc(self.now),
            "host": "vps-hub",
            "paseo_home": str(self.home.resolve()),
            "configuration_revision": self.prev_sha,
            "server_id": "srv_N-kMZYxz7uv1",
            "supervisor_pid": 1111,
            "daemon_version": "0.21.1",
            "fork_build": "djbclark fork 13",
            "features": {},
            "service_user": "djbclark",
            "service_main_pid": 1111,
            "relay": {"present": False},
            "identity_file_hashes": {},
            "sqlite_quick_check": {},
            "agent_count": 1,
            "agent_ids": ["agt_1"],
        })
        self.valid_dropin = "[Timer]\nOnCalendar=\nPersistent=false\n"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_approval(self, target_sha: str) -> Path:
        p = self.run_dir / f"rb-approval-{target_sha[:8]}.json"
        mcr.issue_approval_receipt(
            out_path=p,
            question_card_id="qc-rb-1",
            issued_by="mac-lead",
            host="vps-hub",
            deploy_remote_url=str(self.bare),
            deploy_branch="deploy-vps-hub",
            target_sha=target_sha,
            previous_deploy_sha=self.prev_sha,
            rollout_id=self.rollout_id,
            action="rollback",
            now=self.now,
        )
        return p

    def _runner(self, *, calls: list[str], fail_label: str | None = None, svc_state: str = "ActiveState=inactive\nSubState=dead\nLoadState=loaded\n", rev_seq: list[str] | None = None):
        revs = list(rev_seq or [self.promoted_sha, self.prev_sha])

        def run(argv, *, label, capture=True, timeout=360, env=None):
            calls.append(label)
            if fail_label and label == fail_label:
                raise RuntimeError(f"injected failure at {label}")
            if argv[0] == "git":
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
            if label == "check nixos-upgrade.service inactive":
                return subprocess.CompletedProcess(argv, 0, svc_state, "")
            if label == "check no queued nixos-upgrade jobs":
                return subprocess.CompletedProcess(argv, 0, "", "")
            if label == "check nixos-upgrade.timer excluded":
                return subprocess.CompletedProcess(
                    argv, 0,
                    f"ActiveState=inactive\nSubState=dead\nLoadState=loaded\nUnitFileState=enabled\nDropInPaths={lp.HOLD_DROPIN_PATH}\nTimersCalendar=\nNextElapseUSecRealtime=n/a\nNextElapseUSecMonotonic=n/a\n",
                    "",
                )
            if label == "verify nixos-upgrade.timer restored":
                return subprocess.CompletedProcess(argv, 0, "ActiveState=active\nSubState=waiting\n", "")
            if label == "check pre-rollback configuration-revision":
                return subprocess.CompletedProcess(argv, 0, revs[0] + "\n", "")
            if label == "nixos-version --configuration-revision":
                return subprocess.CompletedProcess(argv, 0, revs[-1] + "\n", "")
            if label == "paseo daemon status":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "localDaemon": "running", "connectedDaemon": "reachable",
                        "serverId": "srv_N-kMZYxz7uv1", "pid": 1111,
                        "daemonVersion": "0.21.1", "forkBuild": "djbclark fork 13",
                        "features": {},
                    }),
                    "",
                )
            if label == "inspect paseo.service User/MainPID":
                return subprocess.CompletedProcess(argv, 0, "User=djbclark\nMainPID=1111\n", "")
            if label == "paseo ls -a -g --background --json":
                return subprocess.CompletedProcess(argv, 0, json.dumps([{"id": "agt_1"}]), "")
            return subprocess.CompletedProcess(argv, 0, '{"ok": true}', "")

        return run

    def test_cas_rollback_and_finally_restore_on_failure(self) -> None:
        calls: list[str] = []
        res = lr.run_linux_rollback(
            host="vps-hub", run_dir=self.run_dir, kit_manifest_path=self.km,
            approval_file=self._make_approval(self.prev_sha), pre_promote_file=self.pre_file,
            baseline_file=self.baseline, paseo_home=self.home, paseo_cli=self.cli,
            deploy_repo=self.deploy, deploy_branch="deploy-vps-hub",
            mode="full", revert_strategy="cas", repo_root=self.repo,
            upgrade_cmd="echo rb-upgrade", timer_hold_quiesce_cmd="echo quiesce", timer_hold_restore_cmd="echo restore",
            runner=self._runner(calls=calls), dropin_reader=lambda _p: self.valid_dropin,
            stat_fn=lambda _p: (_ for _ in ()).throw(FileNotFoundError(2, "no such file")),
            now=self.now,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["timer_restored"])
        self.assertIn("rollback nix_timer_hold restore", calls)

        # Pre-mutation hold: remote and host already at previous_deploy_sha -> refuse without rollback
        calls2: list[str] = []
        with self.assertRaisesRegex(ValueError, "pre-mutation hold"):
            lr.run_linux_rollback(
                host="vps-hub", run_dir=self.run_dir, kit_manifest_path=self.km,
                approval_file=self._make_approval(self.prev_sha), pre_promote_file=self.pre_file,
                baseline_file=self.baseline, paseo_home=self.home, paseo_cli=self.cli,
                deploy_repo=self.deploy, deploy_branch="deploy-vps-hub",
                mode="full", revert_strategy="cas", repo_root=self.repo,
                runner=self._runner(calls=calls2, rev_seq=[self.prev_sha, self.prev_sha]),
                dropin_reader=lambda _p: self.valid_dropin,
                now=self.now,
            )
        self.assertNotIn("rollback nix_timer_hold quiesce", calls2)

        # Failure during rollback activation MUST STILL restore timer in finally:
        subprocess.run(
            ["git", "-C", str(self.deploy), "push", "--force", "-q", "origin", f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )
        calls3: list[str] = []
        with self.assertRaisesRegex(RuntimeError, "injected failure at rollback nixos-upgrade activation"):
            lr.run_linux_rollback(
                host="vps-hub", run_dir=self.run_dir, kit_manifest_path=self.km,
                approval_file=self._make_approval(self.prev_sha), pre_promote_file=self.pre_file,
                baseline_file=self.baseline, paseo_home=self.home, paseo_cli=self.cli,
                deploy_repo=self.deploy, deploy_branch="deploy-vps-hub",
                mode="full", revert_strategy="cas", repo_root=self.repo,
                timer_hold_quiesce_cmd="echo quiesce", timer_hold_restore_cmd="echo restore",
                runner=self._runner(calls=calls3, fail_label="rollback nixos-upgrade activation"),
                dropin_reader=lambda _p: self.valid_dropin,
                stat_fn=lambda _p: (_ for _ in ()).throw(FileNotFoundError(2, "no such file")),
                now=self.now,
            )
        self.assertIn("rollback nix_timer_hold restore", calls3)

    def test_revert_commit_and_active_service_refusal_and_shell_helper(self) -> None:
        # Create a revert commit with identical tree to prev_sha descending from promoted_sha
        subprocess.run(["git", "-C", str(self.deploy), "revert", "--no-edit", self.promoted_sha], check=True, capture_output=True)
        rev_sha = subprocess.run(
            ["git", "-C", str(self.deploy), "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
        ).stdout.strip()
        calls: list[str] = []
        with self.assertRaisesRegex(ValueError, "refusing rollback timer hold"):
            lr.run_linux_rollback(
                host="vps-hub", run_dir=self.run_dir, kit_manifest_path=self.km,
                approval_file=self._make_approval(rev_sha), pre_promote_file=self.pre_file,
                baseline_file=self.baseline, paseo_home=self.home, paseo_cli=self.cli,
                deploy_repo=self.deploy, deploy_branch="deploy-vps-hub",
                mode="full", revert_strategy="revert-commit", revert_commit_sha=rev_sha,
                repo_root=self.repo,
                runner=self._runner(calls=calls, svc_state="ActiveState=activating\nSubState=start\nLoadState=loaded\n", rev_seq=[self.promoted_sha, rev_sha]),
                dropin_reader=lambda _p: self.valid_dropin,
                now=self.now,
            )
        self.assertNotIn("rollback nix_timer_hold quiesce", calls)

        helper = Path(__file__).resolve().parent / "nix_timer_hold.sh"
        self.assertEqual(subprocess.run(["/bin/sh", "-n", str(helper)], capture_output=True).returncode, 0)
        h = subprocess.run(["/bin/sh", str(helper), "--help"], capture_output=True, text=True)
        self.assertEqual(h.returncode, 0)
        self.assertIn("status", h.stdout)


if __name__ == "__main__":
    unittest.main()
