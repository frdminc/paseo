#!/usr/bin/env python3
"""Offline unit tests for linux_promote.py: real git deploy SHA verification & multi-host sibling race."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_promote as lp  # noqa: E402
import mac_canary_receipt as mcr  # noqa: E402


def _hex(ch: str, n: int = 64) -> str:
    return ch * n


class LinuxPromoteTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.repo = self.tmp / "paseo-repo"
        (self.repo / ".ade").mkdir(parents=True)
        (self.repo / "docs" / "rollout").mkdir(parents=True)
        (self.repo / "scripts" / "rollout").mkdir(parents=True)
        (self.repo / ".ade" / "rollout.toml").write_text("schema = 1\n", encoding="utf-8")
        (self.repo / "docs" / "rollout" / "RUNBOOK.md").write_text("# runbook\n", encoding="utf-8")
        (self.repo / "docs" / "rollout" / "lessons.md").write_text("# lessons\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "cs.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "linux_promote.py").write_text("# ok\n", encoding="utf-8")

        # Real bare remote + local deploy checkout for site-djbclark / site-dann
        self.bare_remote = self.tmp / "remote-site.git"
        subprocess.run(["git", "init", "--bare", "-q", str(self.bare_remote)], check=True)
        self.deploy_repo = self.tmp / "site-djbclark"
        self.deploy_repo.mkdir()
        subprocess.run(["git", "-C", str(self.deploy_repo), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.deploy_repo), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.deploy_repo), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(self.deploy_repo), "remote", "add", "origin", str(self.bare_remote)], check=True)
        (self.deploy_repo / "flake.nix").write_text("{}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.deploy_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.deploy_repo), "commit", "-q", "-m", "v0.21.1 pin"], check=True)
        self.target_sha = subprocess.run(
            ["git", "-C", str(self.deploy_repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()

        # Single authoritative controller directory (simulating live bigmac controller)
        self.auth_ctrl = self.tmp / "authoritative-controller"
        self.auth_ctrl.mkdir(mode=0o700)
        self.kit_manifest = self.auth_ctrl / "kit-manifest.json"
        km = mcr.build_kit_manifest(repo_root=self.repo, out_path=self.kit_manifest)

        self.now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.rollout_id = "paseo-v0.21.1-fork13-20261211"
        self.pins = {
            "rollout_id": self.rollout_id,
            "source_sha": _hex("a", 40),
            "tree_sha": _hex("b", 40),
            "release_tag": "v0.21.1-fork13",
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 13",
            "macos_zip_sha256": _hex("1", 64),
            "macos_asar_sha256": _hex("2", 64),
            "macos_cdhash": _hex("c", 40),
            "macos_team_id": "XWZC8G497C",
            "kit_manifest_sha256": km["kit_manifest_sha256"],
        }
        (self.auth_ctrl / "pins.json").write_text(json.dumps(self.pins), encoding="utf-8")
        mcr.write_control_state(
            control_state_path=self.auth_ctrl / "control_state.json",
            pins_file=self.auth_ctrl / "pins.json",
            admitted_hosts=["vps-hub", "dann"],
            now=self.now,
        )

        # Build valid unbroken mac canary PASS receipt in authoritative controller dir
        ev = self.tmp / "ev"
        ev.mkdir()
        mhome = "/Users/djbclark/.paseo"
        mrun = str(self.tmp / "mac-run")
        morun = str(self.tmp / "mac-online")
        t0 = self.now - dt.timedelta(minutes=20)
        fmt = lambda delta_m: (t0 + dt.timedelta(minutes=delta_m)).strftime("%Y-%m-%dT%H:%M:%SZ")
        (ev / "bi.json").write_text(json.dumps({
            "observed_at": fmt(0), "server_id": "srv_Tx7RCZhoP1fs", "paseo_home": mhome, "supervisor_pid": 1001,
        }), encoding="utf-8")
        (ev / "r.json").write_text(json.dumps({
            "ok": True, "observed_at": fmt(2), "server_id": "srv_Tx7RCZhoP1fs", "paseo_home": mhome, "restarts": 0,
            "before_supervisor": {"pid": 1001, "start_time": 1700000000},
            "after_supervisor": {"pid": 2002, "start_time": 1700000120, "worker_pid": 2003},
        }), encoding="utf-8")
        (ev / "ai.json").write_text(json.dumps({
            "ok": True, "match": True, "observed_at": fmt(3), "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": mhome, "supervisor_pid": 2002, "differences": [],
        }), encoding="utf-8")
        (ev / "p.json").write_text(json.dumps({
            "ok": True, "status": "PASS", "observed_at": fmt(4), "host": "mac", "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": mhome, "supervisor_pid": 2002,
            "plugins": [{"id": "vitals", "outcome": "current", "version": "1.3.1"}],
        }), encoding="utf-8")
        (ev / "smoke.log").write_text("SMOKE PASS\n", encoding="utf-8")
        mcr.record_smoke_receipt(
            host="mac", run_dir=mrun, paseo_home=mhome, readiness_after=ev / "r.json",
            smoke_log=ev / "smoke.log", pins_file=self.auth_ctrl / "pins.json",
            out_path=ev / "s.json", now=t0 + dt.timedelta(minutes=5),
        )
        (ev / "pq.json").write_text(json.dumps({
            "observed_at": fmt(6), "server_id": "srv_Tx7RCZhoP1fs", "paseo_home": mhome,
            "supervisor": {"pid": 2002, "started": 1700000120},
        }), encoding="utf-8")
        (ev / "pqr.json").write_text(json.dumps({
            "ok": True, "observed_at": fmt(8), "server_id": "srv_Tx7RCZhoP1fs", "paseo_home": mhome, "restarts": 0,
            "before_supervisor": {"pid": 2002, "start_time": 1700000120},
            "after_supervisor": {"pid": 3003, "start_time": 1700000480, "worker_pid": 3004},
        }), encoding="utf-8")
        mcr.record_online_quit_receipt(
            run_dir=mrun, online_run_dir=morun, paseo_home=mhome,
            pre_quit_capture=ev / "pq.json", post_quit_readiness=ev / "pqr.json",
            pins_file=self.auth_ctrl / "pins.json", updater_inert_verified=True,
            out_path=ev / "oq.json", now=t0 + dt.timedelta(minutes=9),
        )
        mcr.produce_receipt(
            rollout_id=self.rollout_id, run_dir=mrun, pins_file=self.auth_ctrl / "pins.json",
            before_identity=ev / "bi.json", readiness_after=ev / "r.json", after_identity=ev / "ai.json",
            plugin_inventory=ev / "p.json", smoke_receipt=ev / "s.json",
            pre_quit_capture=ev / "pq.json", post_quit_readiness=ev / "pqr.json",
            online_quit_receipt=ev / "oq.json", out_path=self.auth_ctrl / "mac-canary-pass.json",
            now=t0 + dt.timedelta(minutes=10),
        )

        # Distinct host-local control copies for vps-hub and dann
        self.vps_ctrl = self.tmp / "host-vps-hub-ctrl"
        self.dann_ctrl = self.tmp / "host-dann-ctrl"
        shutil.copytree(self.auth_ctrl, self.vps_ctrl)
        shutil.copytree(self.auth_ctrl, self.dann_ctrl)

        self.vps_run = self.tmp / "vps-hub-run"
        self.vps_run.mkdir(mode=0o700)
        self.dann_run = self.tmp / "dann-run"
        self.dann_run.mkdir(mode=0o700)
        self.paseo_home = self.tmp / "service-home"
        self.paseo_home.mkdir()

        self.vps_approval = self.vps_run / "approval.json"
        mcr.issue_approval_receipt(
            out_path=self.vps_approval,
            question_card_id="qc-vps-hub-01",
            issued_by="bigmac-lead",
            host="vps-hub",
            deploy_branch="deploy-vps-hub",
            target_sha=self.target_sha,
            rollout_id=self.rollout_id,
            now=self.now,
        )
        self.dann_approval = self.dann_run / "approval.json"
        mcr.issue_approval_receipt(
            out_path=self.dann_approval,
            question_card_id="qc-dann-01",
            issued_by="bigmac-lead",
            host="dann",
            deploy_branch="deploy-dann",
            target_sha=self.target_sha,
            rollout_id=self.rollout_id,
            now=self.now,
        )
        self.controller_cmd = f"{shlex.quote(sys.executable)} -I -B {shlex.quote(str(lp.HERE / 'mac_canary_receipt.py'))}"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _hybrid_runner(self, *, fail_label: str | None = None, calls: list[str] | None = None):
        """Runs REAL git and REAL authoritative controller commands; stubs only systemd/quiet/wait."""
        def runner(argv, *, label, capture=True, timeout=360):
            if calls is not None:
                calls.append(label)
            if fail_label and label == fail_label:
                raise RuntimeError(f"injected failure at {label}")
            if argv[0] == "git" or "controller-" in label:
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout)
            return subprocess.CompletedProcess(argv, 0, '{"status":"ready"}', "")
        return runner

    def test_apply_promotes_and_verifies_real_git_deploy_sha(self) -> None:
        calls: list[str] = []
        res = lp.run_linux_promote(
            host="vps-hub",
            run_dir=self.vps_run,
            paseo_home=self.paseo_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            deploy_repo=self.deploy_repo,
            deploy_branch="deploy-vps-hub",
            deploy_remote="origin",
            target_sha=self.target_sha,
            approval_file=self.vps_approval,
            receipt_path=self.vps_ctrl / "mac-canary-pass.json",
            pins_file=self.vps_ctrl / "pins.json",
            control_state_path=self.vps_ctrl / "control_state.json",
            kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
            controller_cmd=self.controller_cmd,
            controller_dir=str(self.auth_ctrl),
            repo_root=self.repo,
            upgrade_cmd="echo upgrade",
            apply=True,
            runner=self._hybrid_runner(calls=calls),
            now=self.now,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["promoted_sha"], self.target_sha)
        # Confirm the REAL bare remote branch head now equals target_sha
        remote_head = subprocess.run(
            ["git", "--git-dir", str(self.bare_remote), "rev-parse", "refs/heads/deploy-vps-hub"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertEqual(remote_head, self.target_sha)
        self.assertIn("authoritative controller-grant (pre-promote)", calls)
        self.assertIn("deploy branch promotion push", calls)
        self.assertIn("verify promoted deploy branch SHA", calls)
        self.assertIn("authoritative controller-grant (pre-activate)", calls)

    def test_refuses_wrong_deploy_branch_and_missing_approval_sidecar(self) -> None:
        # Wrong deploy branch for vps-hub -> refused before any command
        with self.assertRaisesRegex(ValueError, "violates host contract"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.paseo_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-dann",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(),
                now=self.now,
            )

        # Missing approval .sha256 sidecar -> refused
        self.vps_approval.with_name(self.vps_approval.name + ".sha256").unlink()
        with self.assertRaisesRegex(ValueError, "operator approval receipt sha256 sidecar does not exist"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.paseo_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(),
                now=self.now,
            )

    def test_sibling_race_vps_hub_failure_blocks_dann_despite_admitted_local_copy(self) -> None:
        """Two distinct host-local state dirs (vps-hub & dann both ADMITTED locally) +
        ONE shared authoritative controller: vps-hub fails -> dann is blocked immediately."""
        # 1. vps-hub fails during nixos-upgrade activation -> synchronously revokes authoritative controller
        with self.assertRaisesRegex(RuntimeError, "injected failure at nixos-upgrade activation"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.paseo_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(fail_label="nixos-upgrade activation"),
                now=self.now,
            )

        # Verify dann's OWN local copy still says ADMITTED (simulating stale sync race!)
        dann_local = json.loads((self.dann_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(dann_local["status"], "ADMITTED")
        self.assertFalse(dann_local["revoked"])

        # 2. dann attempts forward promote -> IMMEDIATELY blocked at authoritative controller-grant!
        dann_calls: list[str] = []
        with self.assertRaisesRegex(RuntimeError, "revoked by vps-hub"):
            lp.run_linux_promote(
                host="dann",
                run_dir=self.dann_run,
                paseo_home=self.paseo_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-dann",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.dann_approval,
                receipt_path=self.dann_ctrl / "mac-canary-pass.json",
                pins_file=self.dann_ctrl / "pins.json",
                control_state_path=self.dann_ctrl / "control_state.json",
                kit_manifest_path=self.dann_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(calls=dann_calls),
                now=self.now,
            )
        # Prove dann NEVER pushed deploy-dann or ran nixos-upgrade!
        self.assertNotIn("deploy branch promotion push", dann_calls)
        self.assertNotIn("nixos-upgrade activation", dann_calls)


if __name__ == "__main__":
    unittest.main()
