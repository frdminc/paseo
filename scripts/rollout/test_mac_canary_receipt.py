#!/usr/bin/env python3
"""Offline unit tests for mac_canary_receipt.py (kit manifest, control state, produce, verify, revoke)."""
from __future__ import annotations

import datetime as dt
import hashlib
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

        self.rollout_id = "paseo-v0.21.1-fork13-20261211"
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
        )

        self.readiness = self.tmp / "readiness-after.json"
        self.readiness.write_text(
            json.dumps({
                "ok": True,
                "status": "ready",
                "server_id": "srv_Tx7RCZhoP1fs",
                "restarts": 0,
                "before_supervisor": {"pid": 1001, "start_time": 1700000000},
                "after_supervisor": {"pid": 2002, "start_time": 1700000100, "worker_pid": 2003},
            }),
            encoding="utf-8",
        )
        self.smoke = self.tmp / "smoke-receipt.json"
        self.smoke.write_text(
            json.dumps({
                "ok": True,
                "host": "mac",
                "server_id": "srv_Tx7RCZhoP1fs",
                "run_dir": self.run_dir,
                "version": "0.21.1",
                "fork_build": "djbclark fork 13",
                "cdhash": self.pins["macos_cdhash"],
                "asar_sha256": self.pins["macos_asar_sha256"],
            }),
            encoding="utf-8",
        )
        self.identity = self.tmp / "identity-compare.json"
        self.identity.write_text(
            json.dumps({
                "ok": True,
                "match": True,
                "status": "same",
                "server_id": "srv_Tx7RCZhoP1fs",
                "differences": [],
            }),
            encoding="utf-8",
        )
        self.post_quit_readiness = self.tmp / "online-readiness-after.json"
        self.post_quit_readiness.write_text(
            json.dumps({
                "ok": True,
                "status": "ready",
                "server_id": "srv_Tx7RCZhoP1fs",
                "restarts": 0,
                "before_supervisor": {"pid": 2002, "start_time": 1700000100},
                "after_supervisor": {"pid": 3003, "start_time": 1700000500, "worker_pid": 3004},
            }),
            encoding="utf-8",
        )
        pqr_sha = hashlib.sha256(self.post_quit_readiness.read_bytes()).hexdigest()
        self.online_quit = self.tmp / "online-quit-receipt.json"
        self.online_quit.write_text(
            json.dumps({
                "ok": True,
                "updater_inert": True,
                "online_run_dir": self.online_run_dir,
                "server_id": "srv_Tx7RCZhoP1fs",
                "cdhash": self.pins["macos_cdhash"],
                "asar_sha256": self.pins["macos_asar_sha256"],
                "post_quit_readiness_path": str(self.post_quit_readiness),
                "post_quit_readiness_sha256": pqr_sha,
            }),
            encoding="utf-8",
        )
        self.plugins = self.tmp / "plugin-inventory-after.json"
        self.plugins.write_text(
            json.dumps({
                "ok": True,
                "status": "PASS",
                "host": "mac",
                "server_id": "srv_Tx7RCZhoP1fs",
                "required_plugins": {"vitals": "1.3.1"},
                "plugins": [{"id": "vitals", "outcome": "current", "version": "1.3.1"}],
            }),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = mcr.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _produce_valid(self, now: dt.datetime | None = None) -> dict:
        return mcr.produce_receipt(
            rollout_id=self.rollout_id,
            run_dir=self.run_dir,
            pins_file=self.pins_file,
            readiness_after=self.readiness,
            smoke_receipt=self.smoke,
            identity_compare=self.identity,
            online_quit_receipt=self.online_quit,
            post_quit_readiness=self.post_quit_readiness,
            plugin_inventory=self.plugins,
            out_path=self.receipt_file,
            now=now,
        )

    def test_produce_and_verify_valid_fixture_and_kit_manifest(self) -> None:
        rc, _, err = self._run_cli([
            "produce",
            "--rollout-id", self.rollout_id,
            "--run-dir", self.run_dir,
            "--pins-file", str(self.pins_file),
            "--readiness-after", str(self.readiness),
            "--smoke-receipt", str(self.smoke),
            "--identity-compare", str(self.identity),
            "--online-quit-receipt", str(self.online_quit),
            "--post-quit-readiness", str(self.post_quit_readiness),
            "--plugin-inventory", str(self.plugins),
            "--out", str(self.receipt_file),
        ])
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(self.receipt_file.stat().st_mode), 0o600)
        self.assertTrue(self.receipt_file.with_name(self.receipt_file.name + ".sha256").is_file())

        rc_v, out_v, err_v = self._run_cli([
            "verify",
            "--host", "bigmac",
            "--receipt", str(self.receipt_file),
            "--pins-file", str(self.pins_file),
            "--control-state", str(self.control_state),
            "--kit-manifest", str(self.kit_manifest),
            "--repo-root", str(self.repo),
            "--require-offline-handoff",
            "--expect-rollout-id", self.rollout_id,
        ])
        self.assertEqual(rc_v, 0, err_v)
        verdict = json.loads(out_v)
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["host"], "bigmac")
        self.assertEqual(verdict["kit_manifest_sha256"], self.kit_sha)

    def test_kit_manifest_detects_tampered_file_and_missing_sidecar(self) -> None:
        self._produce_valid()
        # Tamper a kit file on disk
        (self.repo / "scripts" / "rollout" / "helper.py").write_text("print('tampered')\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "kit file digest mismatch"):
            mcr.verify_downstream_admission(
                host="vps-hub",
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
            )
        (self.repo / "scripts" / "rollout" / "helper.py").write_text("print('ok')\n", encoding="utf-8")

        # Missing kit-manifest .sha256 sidecar must fail closed
        self.kit_manifest.with_name(self.kit_manifest.name + ".sha256").unlink()
        with self.assertRaisesRegex(ValueError, "kit manifest sha256 sidecar does not exist"):
            mcr.verify_downstream_admission(
                host="vps-hub",
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
            )

    def test_produce_rejects_generic_or_mismatched_subgate_evidence(self) -> None:
        # Generic ok/status without real observed fields must fail
        self.readiness.write_text(json.dumps({"ok": True, "status": "ready"}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "server_id"):
            self._produce_valid()

        # Unchanged supervisor PID on initial activation must fail
        self.readiness.write_text(
            json.dumps({
                "ok": True,
                "server_id": "srv_Tx7RCZhoP1fs",
                "restarts": 0,
                "before_supervisor": {"pid": 1001, "start_time": 1700000000},
                "after_supervisor": {"pid": 1001, "start_time": 1700000100, "worker_pid": 2003},
            }),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "new supervisor PID"):
            self._produce_valid()

        # Restore readiness; break smoke run_dir binding
        self.readiness.write_text(
            json.dumps({
                "ok": True,
                "server_id": "srv_Tx7RCZhoP1fs",
                "restarts": 0,
                "before_supervisor": {"pid": 1001, "start_time": 1700000000},
                "after_supervisor": {"pid": 2002, "start_time": 1700000100, "worker_pid": 2003},
            }),
            encoding="utf-8",
        )
        bad_smoke = json.loads(self.smoke.read_text(encoding="utf-8"))
        bad_smoke["run_dir"] = "/tmp/other-run"
        self.smoke.write_text(json.dumps(bad_smoke), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "run_dir"):
            self._produce_valid()

        # Restore smoke; break online-quit nested dir and post-quit readiness digest
        bad_smoke["run_dir"] = self.run_dir
        self.smoke.write_text(json.dumps(bad_smoke), encoding="utf-8")
        bad_oq = json.loads(self.online_quit.read_text(encoding="utf-8"))
        bad_oq["online_run_dir"] = self.run_dir + "/nested"
        self.online_quit.write_text(json.dumps(bad_oq), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "distinct sibling"):
            self._produce_valid()

        bad_oq["online_run_dir"] = self.online_run_dir
        bad_oq["post_quit_readiness_sha256"] = _hex("0", 64)
        self.online_quit.write_text(json.dumps(bad_oq), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "post_quit_readiness_sha256"):
            self._produce_valid()

    def test_mandatory_sidecars_and_fresh_controller_state(self) -> None:
        now = dt.datetime(2026, 12, 11, 14, 30, 0, tzinfo=dt.timezone.utc)
        self._produce_valid(now=now)
        mcr.write_control_state(
            control_state_path=self.control_state,
            pins_file=self.pins_file,
            admitted_hosts=["bigmac", "vps-hub"],
            offline_handoff_approved_hosts=["bigmac"],
            now=now,
        )

        # Missing receipt .sha256 sidecar must fail closed (never optional!)
        receipt_sidecar = self.receipt_file.with_name(self.receipt_file.name + ".sha256")
        saved_sidecar = receipt_sidecar.read_bytes()
        receipt_sidecar.unlink()
        with self.assertRaisesRegex(ValueError, "canary receipt sha256 sidecar does not exist"):
            mcr.verify_downstream_admission(
                host="vps-hub",
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                now=now,
            )
        receipt_sidecar.write_bytes(saved_sidecar)

        # Missing controller state fails closed (never treated as clear!)
        ctrl_sidecar = self.control_state.with_name(self.control_state.name + ".sha256")
        saved_ctrl = self.control_state.read_bytes()
        saved_ctrl_sha = ctrl_sidecar.read_bytes()
        self.control_state.unlink()
        with self.assertRaisesRegex(ValueError, "controller state does not exist"):
            mcr.verify_downstream_admission(
                host="vps-hub",
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                now=now,
            )
        self.control_state.write_bytes(saved_ctrl)
        ctrl_sidecar.write_bytes(saved_ctrl_sha)

        # Stale controller state (>15m) fails closed
        with self.assertRaisesRegex(ValueError, "controller state is stale"):
            mcr.verify_downstream_admission(
                host="vps-hub",
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                now=now + dt.timedelta(minutes=20),
            )

        # Host not in admitted_hosts fails closed
        with self.assertRaisesRegex(ValueError, "not in controller admitted_hosts"):
            mcr.verify_downstream_admission(
                host="dann",
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                now=now,
            )

        # Revoke rewrites control_state.json + sidecar and blocks all downstream hosts
        mcr.revoke_admission(
            control_state_path=self.control_state,
            host="vps-hub",
            reason="post-upgrade verify failed",
            rollout_id=self.rollout_id,
            now=now,
        )
        with self.assertRaisesRegex(ValueError, "revoked by vps-hub.*post-upgrade verify failed"):
            mcr.verify_downstream_admission(
                host="bigmac",
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                require_offline_handoff=True,
                now=now,
            )


if __name__ == "__main__":
    unittest.main()
