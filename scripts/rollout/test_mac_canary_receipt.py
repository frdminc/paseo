#!/usr/bin/env python3
"""Offline unit tests for mac_canary_receipt.py (unbroken chain, assemblers, controller grants, SemVer)."""
from __future__ import annotations

import datetime as dt
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mac_canary_receipt as mcr  # noqa: E402


def _hex(ch: str, n: int = 64) -> str:
    return ch * n


class MacCanaryReceiptTests(unittest.TestCase):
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
        (self.repo / "scripts" / "rollout" / "helper.py").write_text("print('ok')\n", encoding="utf-8")

        self.control_dir = self.tmp / "control"
        self.control_dir.mkdir(mode=0o700)
        self.kit_manifest = self.control_dir / "kit-manifest.json"
        km = mcr.build_kit_manifest(repo_root=self.repo, out_path=self.kit_manifest)
        self.kit_sha = km["kit_manifest_sha256"]

        self.t0 = dt.datetime(2026, 12, 11, 14, 0, 0, tzinfo=dt.timezone.utc)
        self.rollout_id = "paseo-v0.21.1-fork13-20261211"
        self.paseo_home = "/Users/djbclark/.paseo"
        self.run_dir = str(self.tmp / "runs" / "20261211T140000Z")
        self.online_run_dir = str(self.tmp / "runs" / "20261211T141500Z-online-smoke")
        self.pins_file = self.control_dir / "pins.json"
        self.control_state = self.control_dir / "control_state.json"
        self.receipt_file = self.control_dir / "mac-canary-pass.json"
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
            "kit_manifest_sha256": self.kit_sha,
        }
        self.pins_file.write_text(json.dumps(self.pins), encoding="utf-8")
        mcr.write_control_state(
            control_state_path=self.control_state,
            pins_file=self.pins_file,
            admitted_hosts=["bigmac", "vps-hub", "dann"],
            offline_handoff_approved_hosts=["bigmac"],
            now=self.t0 + dt.timedelta(minutes=20),
        )

        # Build a complete, monotonically ordered single-run evidence chain via real helpers
        self.ev = self.tmp / "ev"
        self.ev.mkdir()
        self.before_identity = self.ev / "identity-before.json"
        self.before_identity.write_text(json.dumps({
            "observed_at": "2026-12-11T14:00:00Z",
            "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": self.paseo_home,
            "supervisor_pid": 1001,
            "supervisor": {"pid": 1001},
        }), encoding="utf-8")

        self.readiness = self.ev / "readiness-after.json"
        self.readiness.write_text(json.dumps({
            "ok": True,
            "status": "ready",
            "observed_at": "2026-12-11T14:03:00Z",
            "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": self.paseo_home,
            "restarts": 0,
            "before_supervisor": {"pid": 1001, "start_time": 1700000000},
            "after_supervisor": {"pid": 2002, "start_time": 1700000180, "worker_pid": 2003},
        }), encoding="utf-8")

        self.after_identity = self.ev / "identity-compare.json"
        self.after_identity.write_text(json.dumps({
            "ok": True,
            "match": True,
            "status": "same",
            "observed_at": "2026-12-11T14:04:00Z",
            "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": self.paseo_home,
            "supervisor_pid": 2002,
            "supervisor": {"pid": 2002},
            "differences": [],
        }), encoding="utf-8")

        self.plugins = self.ev / "plugin-inventory-after.json"
        self.plugins.write_text(json.dumps({
            "ok": True,
            "status": "PASS",
            "observed_at": "2026-12-11T14:05:00Z",
            "host": "mac",
            "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": self.paseo_home,
            "supervisor_pid": 2002,
            "supervisor": {"pid": 2002},
            "required_plugins": {"vitals": "1.3.1"},
            "plugins": [{"id": "vitals", "outcome": "current", "version": "1.3.1"}],
        }), encoding="utf-8")

        self.smoke_log = self.ev / "smoke.log"
        self.smoke_log.write_text("1a ok\nSMOKE PASS. Scheduling stays frozen.\n", encoding="utf-8")
        self.smoke = self.ev / "smoke-receipt.json"
        mcr.record_smoke_receipt(
            host="mac",
            run_dir=self.run_dir,
            paseo_home=self.paseo_home,
            readiness_after=self.readiness,
            smoke_log=self.smoke_log,
            pins_file=self.pins_file,
            out_path=self.smoke,
            now=self.t0 + dt.timedelta(minutes=6),
        )

        self.pre_quit_capture = self.ev / "online-readiness-before.json"
        self.pre_quit_capture.write_text(json.dumps({
            "paseo_home": self.paseo_home,
            "observed_at": "2026-12-11T14:08:00Z",
            "server_id": "srv_Tx7RCZhoP1fs",
            "supervisor": {"pid": 2002, "ppid": 1, "started": 1700000180, "command": "Paseo Supervisor"},
        }), encoding="utf-8")

        self.post_quit_readiness = self.ev / "online-readiness-after.json"
        self.post_quit_readiness.write_text(json.dumps({
            "ok": True,
            "status": "ready",
            "observed_at": "2026-12-11T14:10:00Z",
            "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": self.paseo_home,
            "restarts": 0,
            "before_supervisor": {"pid": 2002, "start_time": 1700000180},
            "after_supervisor": {"pid": 3003, "start_time": 1700000600, "worker_pid": 3004},
        }), encoding="utf-8")

        self.online_quit = self.ev / "online-quit-receipt.json"
        mcr.record_online_quit_receipt(
            run_dir=self.run_dir,
            online_run_dir=self.online_run_dir,
            paseo_home=self.paseo_home,
            pre_quit_capture=self.pre_quit_capture,
            post_quit_readiness=self.post_quit_readiness,
            pins_file=self.pins_file,
            updater_inert_verified=True,
            out_path=self.online_quit,
            now=self.t0 + dt.timedelta(minutes=11),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = mcr.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _produce(self, now: dt.datetime | None = None) -> dict:
        return mcr.produce_receipt(
            rollout_id=self.rollout_id,
            run_dir=self.run_dir,
            pins_file=self.pins_file,
            before_identity=self.before_identity,
            readiness_after=self.readiness,
            after_identity=self.after_identity,
            plugin_inventory=self.plugins,
            smoke_receipt=self.smoke,
            pre_quit_capture=self.pre_quit_capture,
            post_quit_readiness=self.post_quit_readiness,
            online_quit_receipt=self.online_quit,
            out_path=self.receipt_file,
            now=now or (self.t0 + dt.timedelta(minutes=12)),
        )

    def test_end_to_end_assembler_producer_controller_grant_and_verify(self) -> None:
        receipt = self._produce()
        self.assertEqual(receipt["status"], "PASS")
        self.assertEqual(stat.S_IMODE(self.receipt_file.stat().st_mode), 0o600)
        self.assertEqual(len(receipt["evidence"]), 8)

        # Authoritative controller grant succeeds for admitted host
        grant = mcr.issue_controller_grant(
            control_dir=self.control_dir,
            host="vps-hub",
            target_sha=_hex("d", 40),
            phase="pre-promote",
            repo_root=self.repo,
            now=self.t0 + dt.timedelta(minutes=21),
        )
        self.assertTrue(grant["ok"])
        self.assertEqual(grant["host"], "vps-hub")
        self.assertEqual(grant["phase"], "pre-promote")

        # Authoritative controller-revoke immediately blocks subsequent grants
        mcr.revoke_admission(
            control_state_path=self.control_state,
            host="vps-hub",
            reason="post-upgrade check failed",
            rollout_id=self.rollout_id,
            now=self.t0 + dt.timedelta(minutes=22),
        )
        with self.assertRaisesRegex(ValueError, "revoked by vps-hub"):
            mcr.issue_controller_grant(
                control_dir=self.control_dir,
                host="dann",
                target_sha=_hex("d", 40),
                phase="pre-activate",
                repo_root=self.repo,
                now=self.t0 + dt.timedelta(minutes=22),
            )

    def test_rejects_broken_supervisor_lineage_and_mixed_run_artifacts(self) -> None:
        # 1. Pre-quit capture from a DIFFERENT supervisor PID breaks lineage
        bad_pq = json.loads(self.pre_quit_capture.read_text(encoding="utf-8"))
        bad_pq["supervisor"]["pid"] = 9999
        self.pre_quit_capture.write_text(json.dumps(bad_pq), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "broken supervisor lineage: pre-quit capture"):
            self._produce()

        # Restore pre-quit capture; test after-identity from a stale run PID
        bad_pq["supervisor"]["pid"] = 2002
        self.pre_quit_capture.write_text(json.dumps(bad_pq), encoding="utf-8")
        bad_ai = json.loads(self.after_identity.read_text(encoding="utf-8"))
        bad_ai["supervisor_pid"] = 1001
        self.after_identity.write_text(json.dumps(bad_ai), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "broken supervisor lineage: after-identity"):
            self._produce()

        # Restore after-identity; test plugin inventory from a different PID
        bad_ai["supervisor_pid"] = 2002
        self.after_identity.write_text(json.dumps(bad_ai), encoding="utf-8")
        bad_p = json.loads(self.plugins.read_text(encoding="utf-8"))
        bad_p["supervisor_pid"] = 7777
        self.plugins.write_text(json.dumps(bad_p), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "broken supervisor lineage: plugin-inventory"):
            self._produce()

    def test_rejects_out_of_order_timestamps_and_prerelease_vitals(self) -> None:
        # Out-of-order observed_at (plugins timestamp older than after_identity)
        bad_p = json.loads(self.plugins.read_text(encoding="utf-8"))
        bad_p["observed_at"] = "2026-12-11T14:03:30Z"
        self.plugins.write_text(json.dumps(bad_p), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "out-of-order observed_at"):
            self._produce()

        # SemVer prerelease 1.3.1-rc.1 < 1.3.1 must fail closed in produce
        bad_p["observed_at"] = "2026-12-11T14:05:00Z"
        bad_p["plugins"][0]["version"] = "1.3.1-rc.1"
        self.plugins.write_text(json.dumps(bad_p), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "1.3.1-rc.1"):
            self._produce()

    def test_record_smoke_and_record_online_quit_reject_invalid_inputs(self) -> None:
        bad_log = self.ev / "bad-smoke.log"
        bad_log.write_text("FAIL 1c agent ids\nROLLBACK TRIGGER\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "SMOKE PASS"):
            mcr.record_smoke_receipt(
                host="mac",
                run_dir=self.run_dir,
                paseo_home=self.paseo_home,
                readiness_after=self.readiness,
                smoke_log=bad_log,
                pins_file=self.pins_file,
                out_path=self.ev / "bad-smoke.json",
            )

        # Unchanged post-quit supervisor must fail (no hand-crafted unchanged shortcut)
        same_pqr = json.loads(self.post_quit_readiness.read_text(encoding="utf-8"))
        same_pqr["after_supervisor"]["pid"] = 2002
        same_pqr["after_supervisor"]["start_time"] = 1700000180
        same_pqr_path = self.ev / "same-pqr.json"
        same_pqr_path.write_text(json.dumps(same_pqr), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "new relaunched supervisor"):
            mcr.record_online_quit_receipt(
                run_dir=self.run_dir,
                online_run_dir=self.online_run_dir,
                paseo_home=self.paseo_home,
                pre_quit_capture=self.pre_quit_capture,
                post_quit_readiness=same_pqr_path,
                pins_file=self.pins_file,
                updater_inert_verified=True,
                out_path=self.ev / "bad-oq.json",
            )


if __name__ == "__main__":
    unittest.main()
