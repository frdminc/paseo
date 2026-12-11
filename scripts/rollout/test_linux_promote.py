#!/usr/bin/env python3
"""Offline unit tests for linux_promote.py (fresh admission, approval binding, revocation)."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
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
        self.repo = self.tmp / "repo"
        (self.repo / ".ade").mkdir(parents=True)
        (self.repo / "docs" / "rollout").mkdir(parents=True)
        (self.repo / "scripts" / "rollout").mkdir(parents=True)
        (self.repo / ".ade" / "rollout.toml").write_text("schema = 1\n", encoding="utf-8")
        (self.repo / "docs" / "rollout" / "RUNBOOK.md").write_text("# runbook\n", encoding="utf-8")
        (self.repo / "docs" / "rollout" / "lessons.md").write_text("# lessons\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "cs.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "linux_promote.py").write_text("# ok\n", encoding="utf-8")

        self.control = self.tmp / "control"
        self.control.mkdir(mode=0o700)
        self.kit_manifest = self.control / "kit-manifest.json"
        km = mcr.build_kit_manifest(repo_root=self.repo, out_path=self.kit_manifest)

        self.now = dt.datetime(2026, 12, 11, 14, 45, 0, tzinfo=dt.timezone.utc)
        self.rollout_id = "paseo-v0.21.1-fork13-20261211"
        self.target_sha = _hex("d", 40)
        self.pins_file = self.control / "pins.json"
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
        self.pins_file.write_text(json.dumps(self.pins), encoding="utf-8")
        self.control_state = self.control / "control_state.json"
        mcr.write_control_state(
            control_state_path=self.control_state,
            pins_file=self.pins_file,
            admitted_hosts=["vps-hub", "dann"],
            now=self.now,
        )

        # Produce a real valid mac canary receipt
        mac_run = str(self.tmp / "mac-run-1")
        mac_online = str(self.tmp / "mac-run-online")
        ev = self.tmp / "ev"
        ev.mkdir()
        (ev / "r.json").write_text(json.dumps({
            "ok": True, "server_id": "srv_Tx7RCZhoP1fs", "restarts": 0,
            "before_supervisor": {"pid": 1001, "start_time": 1700000000},
            "after_supervisor": {"pid": 2002, "start_time": 1700000100, "worker_pid": 2003},
        }), encoding="utf-8")
        (ev / "s.json").write_text(json.dumps({
            "ok": True, "host": "mac", "server_id": "srv_Tx7RCZhoP1fs", "run_dir": mac_run,
            "version": "0.21.1", "fork_build": "djbclark fork 13",
            "cdhash": self.pins["macos_cdhash"], "asar_sha256": self.pins["macos_asar_sha256"],
        }), encoding="utf-8")
        (ev / "i.json").write_text(json.dumps({
            "ok": True, "match": True, "server_id": "srv_Tx7RCZhoP1fs", "differences": [],
        }), encoding="utf-8")
        (ev / "pqr.json").write_text(json.dumps({
            "ok": True, "server_id": "srv_Tx7RCZhoP1fs", "restarts": 0,
            "before_supervisor": {"pid": 2002, "start_time": 1700000100},
            "after_supervisor": {"pid": 3003, "start_time": 1700000500, "worker_pid": 3004},
        }), encoding="utf-8")
        pqr_sha = hashlib.sha256((ev / "pqr.json").read_bytes()).hexdigest()
        (ev / "oq.json").write_text(json.dumps({
            "ok": True, "updater_inert": True, "online_run_dir": mac_online,
            "server_id": "srv_Tx7RCZhoP1fs", "cdhash": self.pins["macos_cdhash"],
            "asar_sha256": self.pins["macos_asar_sha256"], "post_quit_readiness_sha256": pqr_sha,
        }), encoding="utf-8")
        (ev / "p.json").write_text(json.dumps({
            "ok": True, "status": "PASS", "host": "mac", "server_id": "srv_Tx7RCZhoP1fs",
            "plugins": [{"id": "vitals", "outcome": "current", "version": "1.3.1"}],
        }), encoding="utf-8")
        self.receipt = self.control / "mac-canary-pass.json"
        mcr.produce_receipt(
            rollout_id=self.rollout_id,
            run_dir=mac_run,
            pins_file=self.pins_file,
            readiness_after=ev / "r.json",
            smoke_receipt=ev / "s.json",
            identity_compare=ev / "i.json",
            online_quit_receipt=ev / "oq.json",
            post_quit_readiness=ev / "pqr.json",
            plugin_inventory=ev / "p.json",
            out_path=self.receipt,
            now=self.now,
        )

        self.run_dir = self.tmp / "vps-hub-run"
        self.run_dir.mkdir(mode=0o700)
        self.paseo_home = self.tmp / "service-home"
        self.paseo_home.mkdir()
        self.approval = self.run_dir / "approval.json"
        self.approval.write_text(json.dumps({
            "schema": 1,
            "channel": "question-card",
            "question_card_id": "qc-vps-hub-001",
            "approved_by": "djbclark",
            "host": "vps-hub",
            "target_sha": self.target_sha,
            "rollout_id": self.rollout_id,
            "approved_at": "2026-12-11T14:44:00Z",
        }), encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_apply_succeeds_with_fresh_controller_and_valid_approval(self) -> None:
        calls: list[str] = []

        def fake_runner(argv, *, label, capture=True, timeout=360):
            calls.append(label)
            out = '{"status":"ready"}' if "wait_ready" in label else "ok"
            return subprocess.CompletedProcess(argv, 0, out, "")

        res = lp.run_linux_promote(
            host="vps-hub",
            run_dir=self.run_dir,
            paseo_home=self.paseo_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            target_sha=self.target_sha,
            approval_file=self.approval,
            receipt_path=self.receipt,
            pins_file=self.pins_file,
            control_state_path=self.control_state,
            kit_manifest_path=self.kit_manifest,
            repo_root=self.repo,
            promote_cmd="echo promote",
            upgrade_cmd="echo upgrade",
            apply=True,
            runner=fake_runner,
            now=self.now,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "apply")
        self.assertEqual(calls, [
            "fork10_quiet_gate --check",
            "fork10_wait_ready --capture",
            "deploy promotion",
            "fork10_quiet_gate --check (pre-upgrade)",
            "nixos-upgrade activation",
            "fork10_wait_ready --before",
        ])
        self.assertTrue((self.run_dir / "readiness-before.json").is_file())
        self.assertTrue((self.run_dir / "readiness-after.json").is_file())

    def test_stale_and_revoked_controller_block_before_any_command(self) -> None:
        calls: list[str] = []

        def spy_runner(argv, *, label, capture=True, timeout=360):
            calls.append(label)
            return subprocess.CompletedProcess(argv, 0, "ok", "")

        # Stale controller (>15m)
        with self.assertRaisesRegex(ValueError, "controller state is stale"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.run_dir,
                paseo_home=self.paseo_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                target_sha=self.target_sha,
                approval_file=self.approval,
                receipt_path=self.receipt,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                apply=True,
                runner=spy_runner,
                now=self.now + dt.timedelta(minutes=20),
            )
        self.assertEqual(calls, [])

        # Revoked sibling blocks immediately
        mcr.revoke_admission(
            control_state_path=self.control_state,
            host="dann",
            reason="dann readiness timed out",
            rollout_id=self.rollout_id,
            now=self.now,
        )
        with self.assertRaisesRegex(ValueError, "revoked by dann"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.run_dir,
                paseo_home=self.paseo_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                target_sha=self.target_sha,
                approval_file=self.approval,
                receipt_path=self.receipt,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                apply=True,
                runner=spy_runner,
                now=self.now,
            )
        self.assertEqual(calls, [])

    def test_bad_approval_blocks_and_upgrade_failure_revokes_siblings(self) -> None:
        bad_approval = json.loads(self.approval.read_text(encoding="utf-8"))
        bad_approval["channel"] = "peer-agent"
        self.approval.write_text(json.dumps(bad_approval), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "question-card"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.run_dir,
                paseo_home=self.paseo_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                target_sha=self.target_sha,
                approval_file=self.approval,
                receipt_path=self.receipt,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                apply=True,
                now=self.now,
            )

        # Restore valid approval, fail upgrade -> automatically revokes control_state.json
        bad_approval["channel"] = "question-card"
        self.approval.write_text(json.dumps(bad_approval), encoding="utf-8")

        def fail_on_upgrade(argv, *, label, capture=True, timeout=360):
            if label == "nixos-upgrade activation":
                raise RuntimeError("nixos-upgrade exited 1")
            return subprocess.CompletedProcess(argv, 0, "{}", "")

        with self.assertRaisesRegex(RuntimeError, "nixos-upgrade exited 1"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.run_dir,
                paseo_home=self.paseo_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                target_sha=self.target_sha,
                approval_file=self.approval,
                receipt_path=self.receipt,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                apply=True,
                runner=fail_on_upgrade,
                now=self.now,
            )
        state = json.loads(self.control_state.read_text(encoding="utf-8"))
        self.assertTrue(state["revoked"])
        self.assertEqual(state["status"], "REVOKED")
        self.assertEqual(state["revoked_by_host"], "vps-hub")


if __name__ == "__main__":
    unittest.main()
