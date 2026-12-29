#!/usr/bin/env python3
"""Offline unit tests for mac_canary_receipt.py (controller-consume, real updater inspection, freshness, SemVer)."""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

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

        # Real on-disk mock app bundle + signed zip + home + clean log for inspect-updater-bundle
        self.app_path = self.tmp / "Paseo.app"
        res_dir = self.app_path / "Contents" / "Resources"
        res_dir.mkdir(parents=True)
        (res_dir / "app.asar").write_bytes(b"real-asar-bytes-v0.21.1")
        (res_dir / "disable-app-updates").write_text("1\n", encoding="utf-8")
        self.zip_path = self.tmp / "Paseo-arm64-signed.zip"
        self.zip_path.write_bytes(b"real-zip-bytes-v0.21.1")
        self.asar_sha = hashlib.sha256((res_dir / "app.asar").read_bytes()).hexdigest()
        self.zip_sha = hashlib.sha256(self.zip_path.read_bytes()).hexdigest()
        self.cdhash = _hex("c", 40)

        self.paseo_home_path = self.tmp / "mac-paseo-home"
        self.paseo_home_path.mkdir()
        (self.paseo_home_path / "paseo.pid").write_text(
            json.dumps({"pid": 3003, "serverId": "srv_Tx7RCZhoP1fs", "listen": "127.0.0.1:6767"}),
            encoding="utf-8",
        )
        self.paseo_home = str(self.paseo_home_path)
        self.log_file = self.tmp / "main.log"
        self.log_file.write_text("[info] Paseo started cleanly\n", encoding="utf-8")

        self.t0 = dt.datetime(2026, 12, 11, 14, 0, 0, tzinfo=dt.timezone.utc)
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
            "macos_zip_sha256": self.zip_sha,
            "macos_asar_sha256": self.asar_sha,
            "macos_cdhash": self.cdhash,
            "macos_team_id": "XWZC8G497C",
            "macos_cert_sha256": "7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150",
            "kit_manifest_sha256": self.kit_sha,
        }
        self.pins_file.write_text(json.dumps(self.pins), encoding="utf-8")
        mcr.write_control_state(
            control_state_path=self.control_state,
            pins_file=self.pins_file,
            admitted_hosts=["bigmac", "vps-hub", "dann"],
            offline_handoff_approved_hosts=["bigmac"],
            expected_canary_run_dir=self.run_dir,
            now=self.t0 + dt.timedelta(minutes=20),
        )

        self.ev = self.tmp / "ev"
        self.ev.mkdir()
        self.before_identity = self.ev / "identity-before.json"
        self.before_identity.write_text(json.dumps({
            "observed_at": "2026-12-11T14:00:00Z",
            "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": self.paseo_home,
            "supervisor_pid": 1001,
        }), encoding="utf-8")

        self.readiness = self.ev / "readiness-after.json"
        self.readiness.write_text(json.dumps({
            "ok": True,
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
            "observed_at": "2026-12-11T14:04:00Z",
            "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": self.paseo_home,
            "supervisor_pid": 2002,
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
            "plugins": [{"id": "vitals", "outcome": "current", "version": "1.3.1"}],
        }), encoding="utf-8")

        self.smoke_log = self.ev / "smoke.log"
        self.smoke_log.write_text("1a ok\nSMOKE PASS.\n", encoding="utf-8")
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
            "observed_at": "2026-12-11T14:10:00Z",
            "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": self.paseo_home,
            "restarts": 0,
            "before_supervisor": {"pid": 2002, "start_time": 1700000180},
            "after_supervisor": {"pid": 3003, "start_time": 1700000600, "worker_pid": 3004},
        }), encoding="utf-8")

        self.updater_evidence = self.ev / "updater-inert.json"
        mcr.inspect_updater_bundle(
            host="mac",
            app_path=self.app_path,
            zip_path=self.zip_path,
            paseo_home=self.paseo_home_path,
            run_dir=self.online_run_dir,
            log_file=self.log_file,
            out_path=self.updater_evidence,
            codesign_fn=lambda _p: f"CDHash={self.cdhash}\nTeamIdentifier=XWZC8G497C\n",
            cert_sha256_fn=lambda _p: "7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150",
            now=self.t0 + dt.timedelta(minutes=10, seconds=30),
        )

        self.online_quit = self.ev / "online-quit-receipt.json"
        mcr.record_online_quit_receipt(
            host="mac",
            run_dir=self.run_dir,
            online_run_dir=self.online_run_dir,
            paseo_home=self.paseo_home,
            pre_quit_capture=self.pre_quit_capture,
            post_quit_readiness=self.post_quit_readiness,
            updater_evidence=self.updater_evidence,
            pins_file=self.pins_file,
            out_path=self.online_quit,
            now=self.t0 + dt.timedelta(minutes=11),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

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

    def test_held_grant_revocation_and_delayed_expiry_at_consume(self) -> None:
        self._produce()
        t_grant = self.t0 + dt.timedelta(minutes=21)
        sha = _hex("d", 40)

        # Both siblings obtain unexpired grants at generation G
        g_vps = mcr.issue_controller_grant(
            control_dir=self.control_dir, host="vps-hub", target_sha=sha,
            phase="pre-promote", repo_root=self.repo, ttl_seconds=120, now=t_grant,
        )
        g_dann = mcr.issue_controller_grant(
            control_dir=self.control_dir, host="dann", target_sha=sha,
            phase="pre-promote", repo_root=self.repo, ttl_seconds=120, now=t_grant,
        )

        # Delayed expiry: attempting to consume past grant.expires_at fails closed
        with self.assertRaisesRegex(ValueError, "expired"):
            mcr.consume_controller_grant(
                control_dir=self.control_dir, host="vps-hub", grant_id=g_vps["grant_id"],
                target_sha=sha, phase="pre-promote", repo_root=self.repo,
                now=t_grant + dt.timedelta(seconds=121),
            )

        # vps-hub consumes while valid -> enters in_flight; exact same-grant retry is idempotent
        consumed = mcr.consume_controller_grant(
            control_dir=self.control_dir, host="vps-hub", grant_id=g_vps["grant_id"],
            target_sha=sha, phase="pre-promote", repo_root=self.repo,
            now=t_grant + dt.timedelta(seconds=10),
        )
        self.assertTrue(consumed["ok"])
        self.assertEqual(consumed["status"], "CONSUMED")
        self.assertFalse(consumed["idempotent_retry"])
        retry = mcr.consume_controller_grant(
            control_dir=self.control_dir, host="vps-hub", grant_id=g_vps["grant_id"],
            target_sha=sha, phase="pre-promote", repo_root=self.repo,
            now=t_grant + dt.timedelta(seconds=11),
        )
        self.assertTrue(retry["idempotent_retry"])
        self.assertEqual(retry["grant_id"], g_vps["grant_id"])

        # vps-hub fails -> revokes controller (bumping generation); dann tries to consume its
        # ALREADY-HELD unexpired grant -> IMMEDIATELY REJECTED!
        mcr.revoke_admission(
            control_state_path=self.control_state, host="vps-hub",
            reason="deploy failed", rollout_id=self.rollout_id,
            now=t_grant + dt.timedelta(seconds=20),
        )
        with self.assertRaisesRegex(ValueError, "revoked by vps-hub"):
            mcr.consume_controller_grant(
                control_dir=self.control_dir, host="dann", grant_id=g_dann["grant_id"],
                target_sha=sha, phase="pre-promote", repo_root=self.repo,
                now=t_grant + dt.timedelta(seconds=25),
            )

    def test_rejects_restamping_stale_evidence_and_replay_from_other_run_dir(self) -> None:
        # Refuses to restamp a historical chain older than max_evidence_age_hours (12h)
        with self.assertRaisesRegex(ValueError, "refusing to restamp stale evidence"):
            self._produce(now=self.t0 + dt.timedelta(hours=13))

        # Produce fresh receipt, then tamper produced_at forward while final_observed_at is expired
        self._produce(now=self.t0 + dt.timedelta(minutes=12))
        now_late = self.t0 + dt.timedelta(hours=25)
        mcr.write_control_state(
            control_state_path=self.control_state,
            pins_file=self.pins_file,
            admitted_hosts=["bigmac", "vps-hub"],
            expected_canary_run_dir=self.run_dir,
            now=now_late,
        )
        rec = json.loads(self.receipt_file.read_text(encoding="utf-8"))
        rec["produced_at"] = mcr._format_utc(now_late)
        mcr._write_json_with_sidecar(self.receipt_file, rec)
        with self.assertRaisesRegex(ValueError, "final_observed_at expired"):
            mcr.verify_downstream_admission(
                host="vps-hub",
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                max_age_hours=24.0,
                now=now_late,
            )

        # Replay from a different run_dir must fail closed
        self._produce(now=self.t0 + dt.timedelta(minutes=12))
        mcr.write_control_state(
            control_state_path=self.control_state,
            pins_file=self.pins_file,
            admitted_hosts=["bigmac", "vps-hub"],
            expected_canary_run_dir="/tmp/some-other-intended-run",
            now=self.t0 + dt.timedelta(minutes=20),
        )
        with self.assertRaisesRegex(ValueError, "run_dir"):
            mcr.verify_downstream_admission(
                host="vps-hub",
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                control_state_path=self.control_state,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                now=self.t0 + dt.timedelta(minutes=21),
            )

    def test_real_updater_inspection_works_on_bigmac_and_rejects_dirty_or_mismatched_bundle(self) -> None:
        # Host-common inspect-updater-bundle succeeds on bigmac too!
        bigmac_home = self.tmp / "bigmac-home"
        bigmac_home.mkdir()
        (bigmac_home / "paseo.pid").write_text(
            json.dumps({"pid": 4004, "serverId": "srv_3QHQeiJniWBD"}), encoding="utf-8"
        )
        ev = mcr.inspect_updater_bundle(
            host="bigmac",
            app_path=self.app_path,
            zip_path=self.zip_path,
            paseo_home=bigmac_home,
            run_dir=self.online_run_dir,
            log_file=self.log_file,
            out_path=self.ev / "bigmac-updater.json",
            codesign_fn=lambda _p: f"CDHash={self.cdhash}\nTeamIdentifier=XWZC8G497C\n",
            cert_sha256_fn=lambda _p: "7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150",
        )
        self.assertTrue(ev["ok"])
        self.assertEqual(ev["host"], "bigmac")
        self.assertEqual(ev["observed_asar_sha256"], self.asar_sha)

        # Canary-only recorders still reject bigmac
        with self.assertRaisesRegex(ValueError, "must be 'mac'"):
            mcr.record_smoke_receipt(
                host="bigmac", run_dir=self.run_dir, paseo_home=str(bigmac_home),
                readiness_after=self.readiness, smoke_log=self.smoke_log,
                pins_file=self.pins_file, out_path=self.ev / "bm-smoke.json",
            )
        with self.assertRaisesRegex(ValueError, "must be 'mac'"):
            mcr.record_online_quit_receipt(
                host="bigmac", run_dir=self.run_dir, online_run_dir=self.online_run_dir,
                paseo_home=str(bigmac_home), pre_quit_capture=self.pre_quit_capture,
                post_quit_readiness=self.post_quit_readiness, updater_evidence=self.updater_evidence,
                pins_file=self.pins_file, out_path=self.ev / "bm-oq.json",
            )

        # Present app-update.yml fails inspect-updater-bundle
        yml = self.app_path / "Contents" / "Resources" / "app-update.yml"
        yml.write_text("provider: github\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "app-update.yml must be absent"):
            mcr.inspect_updater_bundle(
                host="mac", app_path=self.app_path, zip_path=self.zip_path,
                paseo_home=self.paseo_home_path, run_dir=self.online_run_dir,
                log_file=self.log_file, out_path=self.ev / "bad-yml.json",
                codesign_fn=lambda _p: f"CDHash={self.cdhash}\nTeamIdentifier=XWZC8G497C\n",
            cert_sha256_fn=lambda _p: "7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150",
            )
        yml.unlink()

        # Dirty updater log fails inspect-updater-bundle
        dirty_log = self.tmp / "dirty.log"
        dirty_log.write_text("Downloading update 0.21.2\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "updater log is not clean"):
            mcr.inspect_updater_bundle(
                host="mac", app_path=self.app_path, zip_path=self.zip_path,
                paseo_home=self.paseo_home_path, run_dir=self.online_run_dir,
                log_file=dirty_log, out_path=self.ev / "bad-log.json",
                codesign_fn=lambda _p: f"CDHash={self.cdhash}\nTeamIdentifier=XWZC8G497C\n",
            cert_sha256_fn=lambda _p: "7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150",
            )

        # Mismatched observed_asar_sha256 fails record-online-quit
        bad_ue = json.loads(self.updater_evidence.read_text(encoding="utf-8"))
        bad_ue["observed_asar_sha256"] = _hex("f", 64)
        bad_ue_path = self.ev / "bad-asar-ue.json"
        bad_ue_path.write_text(json.dumps(bad_ue), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "observed_asar_sha256"):
            mcr.record_online_quit_receipt(
                host="mac", run_dir=self.run_dir, online_run_dir=self.online_run_dir,
                paseo_home=self.paseo_home, pre_quit_capture=self.pre_quit_capture,
                post_quit_readiness=self.post_quit_readiness, updater_evidence=bad_ue_path,
                pins_file=self.pins_file, out_path=self.ev / "bad-oq.json",
            )

        # Wrong leaf cert SHA-256 fails closed
        bad_cert_ue = json.loads(self.updater_evidence.read_text(encoding="utf-8"))
        bad_cert_ue["observed_cert_sha256"] = _hex("9", 64)
        bad_cert_path = self.ev / "bad-cert-ue.json"
        bad_cert_path.write_text(json.dumps(bad_cert_ue), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "observed_cert_sha256"):
            mcr.record_online_quit_receipt(
                host="mac", run_dir=self.run_dir, online_run_dir=self.online_run_dir,
                paseo_home=self.paseo_home, pre_quit_capture=self.pre_quit_capture,
                post_quit_readiness=self.post_quit_readiness, updater_evidence=bad_cert_path,
                pins_file=self.pins_file, out_path=self.ev / "bad-cert-oq.json",
            )

    def test_rejects_broken_lineage_out_of_order_and_prerelease_vitals(self) -> None:
        bad_p = json.loads(self.plugins.read_text(encoding="utf-8"))
        bad_p["plugins"][0]["version"] = "1.3.1-rc.1"
        self.plugins.write_text(json.dumps(bad_p), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "1.3.1-rc.1"):
            self._produce()

        bad_p["plugins"][0]["version"] = "1.3.1"
        bad_p["observed_at"] = "2026-12-11T14:03:30Z"
        self.plugins.write_text(json.dumps(bad_p), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "out-of-order"):
            self._produce()

        bad_p["observed_at"] = "2026-12-11T14:05:00Z"
        bad_p["supervisor_pid"] = 9999
        self.plugins.write_text(json.dumps(bad_p), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "broken supervisor lineage"):
            self._produce()

    def test_refresh_preserves_in_flight_blocks_revoked_clear_and_gates_bigmac_handoff(self) -> None:
        self._produce()
        t_ops = self.t0 + dt.timedelta(minutes=21)
        sha = _hex("d", 40)

        # vps-hub obtains & consumes grant -> enters in_flight; dann also holds an active grant
        g_vps = mcr.issue_controller_grant(
            control_dir=self.control_dir, host="vps-hub", target_sha=sha,
            phase="pre-promote", repo_root=self.repo, ttl_seconds=120, now=t_ops,
        )
        g_dann = mcr.issue_controller_grant(
            control_dir=self.control_dir, host="dann", target_sha=sha,
            phase="pre-promote", repo_root=self.repo, ttl_seconds=120, now=t_ops,
        )
        mcr.consume_controller_grant(
            control_dir=self.control_dir, host="vps-hub", grant_id=g_vps["grant_id"],
            target_sha=sha, phase="pre-promote", repo_root=self.repo, now=t_ops + dt.timedelta(seconds=5),
        )

        # Ordinary refresh preserves in_flight["vps-hub"] and dann's unexpired grant!
        refreshed = mcr.write_control_state(
            control_state_path=self.control_state,
            pins_file=self.pins_file,
            admitted_hosts=["vps-hub", "dann"],
            expected_canary_run_dir=self.run_dir,
            now=t_ops + dt.timedelta(seconds=10),
        )
        self.assertIn("vps-hub", refreshed["in_flight"])
        self.assertIn(g_dann["grant_id"], refreshed["grants"])

        # Approving bigmac offline handoff while vps-hub is in_flight MUST fail closed!
        with self.assertRaisesRegex(ValueError, "cannot approve bigmac offline handoff while hosts are in_flight"):
            mcr.write_control_state(
                control_state_path=self.control_state,
                pins_file=self.pins_file,
                admitted_hosts=["bigmac"],
                offline_handoff_approved_hosts=["bigmac"],
                expected_canary_run_dir=self.run_dir,
                now=t_ops + dt.timedelta(seconds=12),
            )

        # Terminal reconciliation via controller-complete clears in_flight["vps-hub"]
        comp = mcr.complete_controller_operation(
            control_dir=self.control_dir,
            host="vps-hub",
            grant_id=g_vps["grant_id"],
            phase="pre-promote",
            outcome="succeeded",
            observed_revision=sha,
            now=t_ops + dt.timedelta(seconds=15),
        )
        self.assertEqual(comp["in_flight_remaining"], [])
        self.assertEqual(comp["record"]["outcome"], "succeeded")

        # Now bigmac offline handoff succeeds!
        bigmac_ok = mcr.write_control_state(
            control_state_path=self.control_state,
            pins_file=self.pins_file,
            admitted_hosts=["bigmac"],
            offline_handoff_approved_hosts=["bigmac"],
            expected_canary_run_dir=self.run_dir,
            now=t_ops + dt.timedelta(seconds=20),
        )
        self.assertIn("bigmac", bigmac_ok["offline_handoff_approved_hosts"])

        # Revoke -> ordinary admit MUST FAIL CLOSED (never silently clears REVOKED!)
        rev = mcr.revoke_admission(
            control_state_path=self.control_state,
            host="vps-hub",
            reason="upgrade failed",
            rollout_id=self.rollout_id,
            now=t_ops + dt.timedelta(seconds=25),
        )
        with self.assertRaisesRegex(ValueError, "cannot refresh REVOKED controller state"):
            mcr.write_control_state(
                control_state_path=self.control_state,
                pins_file=self.pins_file,
                admitted_hosts=["vps-hub"],
                expected_canary_run_dir=self.run_dir,
                now=t_ops + dt.timedelta(seconds=30),
            )

        # Wrong generation on controller-readmit fails; exact revoked generation succeeds & bumps generation
        with self.assertRaisesRegex(ValueError, "from_revoked_generation"):
            mcr.readmit_control_state(
                control_state_path=self.control_state,
                pins_file=self.pins_file,
                from_revoked_generation=rev["generation"] - 1,
                recovery_reason="rolled back and verified",
                admitted_hosts=["vps-hub"],
                expected_canary_run_dir=self.run_dir,
                now=t_ops + dt.timedelta(seconds=35),
            )
        readmitted = mcr.readmit_control_state(
            control_state_path=self.control_state,
            pins_file=self.pins_file,
            from_revoked_generation=rev["generation"],
            recovery_reason="rolled back and verified",
            admitted_hosts=["vps-hub"],
            expected_canary_run_dir=self.run_dir,
            now=t_ops + dt.timedelta(seconds=35),
        )
        self.assertEqual(readmitted["status"], "ADMITTED")
        self.assertEqual(readmitted["generation"], rev["generation"] + 1)
        self.assertEqual(readmitted["readmitted_from_generation"], rev["generation"])

    def test_consume_samples_clock_after_lock_and_validation(self) -> None:
        self._produce()
        t_grant = self.t0 + dt.timedelta(minutes=21)
        sha = _hex("e", 40)
        grant = mcr.issue_controller_grant(
            control_dir=self.control_dir,
            host="vps-hub",
            target_sha=sha,
            phase="pre-promote",
            repo_root=self.repo,
            ttl_seconds=60,
            now=t_grant,
        )

        # Simulate clock staying valid before/during verify_kit_manifest, then advancing past
        # grant.expires_at INSIDE the lock/validation boundary!
        current_time = [t_grant + dt.timedelta(seconds=10)]
        orig_verify_kit = mcr.verify_kit_manifest

        def slow_verify_kit(*args, **kwargs):
            res = orig_verify_kit(*args, **kwargs)
            current_time[0] = t_grant + dt.timedelta(seconds=65)  # elapsed past 60s TTL during validation!
            return res

        with mock.patch.object(mcr, "verify_kit_manifest", side_effect=slow_verify_kit):
            with self.assertRaisesRegex(ValueError, "expired .* before mutation"):
                mcr.consume_controller_grant(
                    control_dir=self.control_dir,
                    host="vps-hub",
                    grant_id=grant["grant_id"],
                    target_sha=sha,
                    phase="pre-promote",
                    repo_root=self.repo,
                    clock=lambda: current_time[0],
                )

    def test_mandatory_expected_canary_run_dir_in_admit_and_verify(self) -> None:
        self._produce()
        # Missing expected_canary_run_dir fails in write_control_state
        with self.assertRaisesRegex(ValueError, "--expected-canary-run-dir is required"):
            mcr.write_control_state(
                control_state_path=self.control_state,
                pins_file=self.pins_file,
                admitted_hosts=["vps-hub"],
                expected_canary_run_dir=None,
                now=self.t0 + dt.timedelta(minutes=20),
            )
        # CLI `admit` without --expected-canary-run-dir fails closed (rc=1) for non-linux-only pins
        with contextlib.redirect_stderr(io.StringIO()):
            rc = mcr.main([
                "admit",
                "--control-state", str(self.control_state),
                "--pins-file", str(self.pins_file),
                "--admit-host", "vps-hub",
            ])
        self.assertEqual(rc, 1)

        # Stripping expected_canary_run_dir from a detached control_state copy fails closed in verify
        raw = json.loads(self.control_state.read_text(encoding="utf-8"))
        raw["expected_canary_run_dir"] = None
        bad_cs = self.control_dir / "bad-no-run-dir.json"
        mcr._write_json_with_sidecar(bad_cs, raw)
        with self.assertRaisesRegex(ValueError, "missing mandatory non-empty expected_canary_run_dir"):
            mcr.verify_downstream_admission(
                host="vps-hub",
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                control_state_path=bad_cs,
                kit_manifest_path=self.kit_manifest,
                repo_root=self.repo,
                now=self.t0 + dt.timedelta(minutes=21),
            )

    def test_rejects_conflicting_same_host_grant_overwrite_and_allows_idempotent_retry(self) -> None:
        self._produce()
        t_ops = self.t0 + dt.timedelta(minutes=21)
        sha = _hex("f", 40)

        # Issue TWO distinct valid pre-promote grants (G1, G2) for vps-hub BEFORE consuming either
        g1 = mcr.issue_controller_grant(
            control_dir=self.control_dir, host="vps-hub", target_sha=sha,
            phase="pre-promote", repo_root=self.repo, ttl_seconds=120, now=t_ops,
        )
        g2 = mcr.issue_controller_grant(
            control_dir=self.control_dir, host="vps-hub", target_sha=sha,
            phase="pre-promote", repo_root=self.repo, ttl_seconds=120, now=t_ops,
        )
        self.assertNotEqual(g1["grant_id"], g2["grant_id"])

        # Consume G1 -> enters in_flight["vps-hub"]
        c1 = mcr.consume_controller_grant(
            control_dir=self.control_dir, host="vps-hub", grant_id=g1["grant_id"],
            target_sha=sha, phase="pre-promote", repo_root=self.repo, now=t_ops + dt.timedelta(seconds=5),
        )
        self.assertFalse(c1["idempotent_retry"])

        # Attempting to issue a new grant for vps-hub while G1 is in_flight MUST FAIL CLOSED
        with self.assertRaisesRegex(ValueError, "already has an unresolved in_flight operation"):
            mcr.issue_controller_grant(
                control_dir=self.control_dir, host="vps-hub", target_sha=sha,
                phase="pre-promote", repo_root=self.repo, ttl_seconds=120,
                now=t_ops + dt.timedelta(seconds=6),
            )

        # Attempting to consume G2 (different grant_id) while G1 is in_flight MUST FAIL CLOSED
        # and leave in_flight["vps-hub"]["grant_id"] == G1 intact!
        with self.assertRaisesRegex(ValueError, "refusing to overwrite"):
            mcr.consume_controller_grant(
                control_dir=self.control_dir, host="vps-hub", grant_id=g2["grant_id"],
                target_sha=sha, phase="pre-promote", repo_root=self.repo,
                now=t_ops + dt.timedelta(seconds=7),
            )
        state = json.loads(self.control_state.read_text(encoding="utf-8"))
        self.assertEqual(state["in_flight"]["vps-hub"]["grant_id"], g1["grant_id"])

        # Exact same-grant retry of G1 while G1 is still in_flight -> safe idempotent success
        retry = mcr.consume_controller_grant(
            control_dir=self.control_dir, host="vps-hub", grant_id=g1["grant_id"],
            target_sha=sha, phase="pre-promote", repo_root=self.repo,
            now=t_ops + dt.timedelta(seconds=8),
        )
        self.assertTrue(retry["ok"])
        self.assertTrue(retry["idempotent_retry"])
        self.assertEqual(retry["grant_id"], g1["grant_id"])

        # Complete G1 -> succeeds and clears in_flight["vps-hub"]
        comp = mcr.complete_controller_operation(
            control_dir=self.control_dir, host="vps-hub", grant_id=g1["grant_id"],
            phase="pre-promote", outcome="succeeded", observed_revision=sha,
            now=t_ops + dt.timedelta(seconds=10),
        )
        self.assertEqual(comp["in_flight_remaining"], [])

        # Replaying G1 AFTER completion MUST FAIL CLOSED ("already consumed")!
        with self.assertRaisesRegex(ValueError, "already consumed"):
            mcr.consume_controller_grant(
                control_dir=self.control_dir, host="vps-hub", grant_id=g1["grant_id"],
                target_sha=sha, phase="pre-promote", repo_root=self.repo,
                now=t_ops + dt.timedelta(seconds=12),
            )

    def test_linux_only_admission_and_guards(self) -> None:
        import base64
        linux_ctrl = self.tmp / "linux-ctrl"
        linux_ctrl.mkdir(mode=0o700)
        sha = _hex("e", 40)
        nar_hash = "sha256-" + ("A" * 43) + "="
        tb_hex = _hex("d", 64)
        tb_sri = "sha256-" + base64.b64encode(bytes.fromhex(tb_hex)).decode("ascii")
        (self.repo / "docs" / "rollout" / "fork15-release-record.json").write_text(json.dumps({
            "schema": 1,
            "source_sha": _hex("a", 40),
            "tree_sha": _hex("b", 40),
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": _hex("c", 40),
            "paseo_nix_nar_hash": nar_hash,
            "paseo_nix_release_tag": "paseo-0.21.1-fork15-r5",
            "paseo_nix_tarball_url": "https://example.invalid/paseo.tar.gz",
            "paseo_nix_tarball_sri": tb_sri,
            "paseo_nix_tarball_sha256": tb_hex,
        }), encoding="utf-8")
        km = mcr.build_kit_manifest(repo_root=self.repo, out_path=linux_ctrl / "kit-manifest.json")
        linux_pins_path = linux_ctrl / "pins.json"
        linux_pins = {
            "rollout_scope": "linux-only",
            "rollout_id": "paseo-v0.21.1-fork15-linux",
            "source_sha": _hex("a", 40),
            "tree_sha": _hex("b", 40),
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": _hex("c", 40),
            "paseo_nix_tarball_sha256": tb_hex,
            "kit_manifest_sha256": km["kit_manifest_sha256"],
            "linux_deploy_remotes": {
                "vps-hub": "https://github.com/djbclark/site-djbclark.git",
                "dann": "https://github.com/djbclark/site-dann.git",
            },
            "linux_deploy_targets": {
                "vps-hub": {
                    "deploy_remote_url": "https://github.com/djbclark/site-djbclark.git",
                    "deploy_branch": "deploy-vps-hub",
                    "target_sha": sha,
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": _hex("c", 40),
                    "paseo_nix_nar_hash": nar_hash,
                    "paseo_nix_tarball_sha256": tb_hex,
                    "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                    "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tb_sri,
                    "evaluated_toplevel_ci_run": "https://github.com/frdminc/site-djbclark/actions/runs/1",
                },
                "dann": {
                    "deploy_remote_url": "https://github.com/djbclark/site-dann.git",
                    "deploy_branch": "deploy-dann",
                    "target_sha": sha,
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": _hex("c", 40),
                    "paseo_nix_nar_hash": nar_hash,
                    "paseo_nix_tarball_sha256": tb_hex,
                    "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                    "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tb_sri,
                    "evaluated_toplevel_ci_run": "https://github.com/djbclark/site-dann/actions/runs/2",
                },
            },
        }
        mcr._write_json_with_sidecar(linux_pins_path, linux_pins)
        linux_cs = linux_ctrl / "control_state.json"

        # M2: reject 41..63 hex git SHA, bad version/fork_build, extra keys, extra remote key, NaN age
        bad_cases = [
            ("50-hex source_sha", {**linux_pins, "source_sha": "a" * 50}, "40-char lowercase hex"),
            ("bad new_version", {**linux_pins, "new_version": "not-semver"}, "valid semver"),
            ("bad new_fork_build", {**linux_pins, "new_fork_build": "15"}, "djbclark fork <N>"),
            ("extra key", {**linux_pins, "expected_canary_run_dir": "/tmp/x"}, "unexpected keys"),
            ("extra remote key", {**linux_pins, "linux_deploy_remotes": {**linux_pins["linux_deploy_remotes"], "bigmac": "https://example.com/r.git"}}, "keys must be exactly"),
            ("missing target", {k: v for k, v in linux_pins.items() if k != "linux_deploy_targets"}, "missing linux_deploy_targets"),
        ]
        for label, bad_obj, pat in bad_cases:
            bad_p = linux_ctrl / "bad-pins.json"
            bad_p.write_text(json.dumps(bad_obj), encoding="utf-8")
            with self.subTest(bad_pins=label):
                with self.assertRaisesRegex(ValueError, pat):
                    mcr.load_pins(bad_p, linux_only=True)

        # Refuse bigmac, offline handoff, or expected_canary_run_dir under linux-only pins
        with self.assertRaisesRegex(ValueError, "subset of"):
            mcr.write_control_state(
                control_state_path=linux_cs,
                pins_file=linux_pins_path,
                admitted_hosts=["bigmac"],
                now=self.t0,
            )
        with self.assertRaisesRegex(ValueError, "offline_handoff_approved_hosts is refused"):
            mcr.write_control_state(
                control_state_path=linux_cs,
                pins_file=linux_pins_path,
                admitted_hosts=["vps-hub"],
                offline_handoff_approved_hosts=["vps-hub"],
                now=self.t0,
            )
        with self.assertRaisesRegex(ValueError, "expected_canary_run_dir must be omitted"):
            mcr.write_control_state(
                control_state_path=linux_cs,
                pins_file=linux_pins_path,
                admitted_hosts=["vps-hub"],
                expected_canary_run_dir="/tmp/some-mac-run",
                now=self.t0,
            )

        # Admit vps-hub + dann cleanly with no mac canary
        mcr.write_control_state(
            control_state_path=linux_cs,
            pins_file=linux_pins_path,
            admitted_hosts=["vps-hub", "dann"],
            now=self.t0,
        )
        # M4: missing pins.json.sha256 fails closed in verify_linux_admission and load_pins(require_sidecar=True)
        linux_pins_sidecar = linux_pins_path.with_name(linux_pins_path.name + ".sha256")
        saved_sidecar = linux_pins_sidecar.read_bytes()
        linux_pins_sidecar.unlink()
        try:
            with self.assertRaisesRegex(ValueError, "pins file sha256 sidecar does not exist"):
                mcr.load_pins(linux_pins_path, linux_only=True, require_sidecar=True)
            with self.assertRaisesRegex(ValueError, "pins file sha256 sidecar does not exist"):
                mcr.verify_linux_admission(
                    host="vps-hub",
                    pins_file=linux_pins_path,
                    control_state_path=linux_cs,
                    kit_manifest_path=linux_ctrl / "kit-manifest.json",
                    repo_root=self.repo,
                    expect_rollout_id="paseo-v0.21.1-fork15-linux",
                    now=self.t0 + dt.timedelta(minutes=2),
                )
        finally:
            linux_pins_sidecar.write_bytes(saved_sidecar)

        verdict = mcr.verify_linux_admission(
            host="vps-hub",
            pins_file=linux_pins_path,
            control_state_path=linux_cs,
            kit_manifest_path=linux_ctrl / "kit-manifest.json",
            repo_root=self.repo,
            expect_rollout_id="paseo-v0.21.1-fork15-linux",
            now=self.t0 + dt.timedelta(minutes=2),
        )
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["scope"], "linux-only")
        self.assertEqual(verdict["rollout_scope"], "linux-only")
        self.assertIsNone(verdict["expected_canary_run_dir"])

        # M2: NaN / inf max_age rejected; malformed falsy offline_handoff_approved_hosts rejected
        for bad_age in (float("nan"), float("inf"), -1.0, 0.0):
            with self.assertRaisesRegex(ValueError, "finite number > 0"):
                mcr.verify_linux_admission(
                    host="vps-hub",
                    pins_file=linux_pins_path,
                    control_state_path=linux_cs,
                    kit_manifest_path=linux_ctrl / "kit-manifest.json",
                    repo_root=self.repo,
                    control_max_age_minutes=bad_age,
                    now=self.t0 + dt.timedelta(minutes=2),
                )

        bad_cs = linux_ctrl / "bad-cs.json"
        cs_data = json.loads(linux_cs.read_text(encoding="utf-8"))
        cs_data["offline_handoff_approved_hosts"] = ""
        mcr._write_json_with_sidecar(bad_cs, cs_data)
        with self.assertRaisesRegex(ValueError, "must be a list"):
            mcr.verify_linux_admission(
                host="vps-hub",
                pins_file=linux_pins_path,
                control_state_path=bad_cs,
                kit_manifest_path=linux_ctrl / "kit-manifest.json",
                repo_root=self.repo,
                now=self.t0 + dt.timedelta(minutes=2),
            )

        # verify_downstream_admission refuses linux-only pins explicitly
        dummy_rec = linux_ctrl / "dummy-receipt.json"
        mcr._write_json_with_sidecar(dummy_rec, {"schema": 1})
        with self.assertRaisesRegex(ValueError, "refuses rollout_scope='linux-only'"):
            mcr.verify_downstream_admission(
                host="vps-hub",
                receipt_path=dummy_rec,
                pins_file=linux_pins_path,
                control_state_path=linux_cs,
                kit_manifest_path=linux_ctrl / "kit-manifest.json",
                repo_root=self.repo,
                now=self.t0 + dt.timedelta(minutes=2),
            )

        # verify_linux_admission refuses mac/bigmac
        with self.assertRaisesRegex(ValueError, "linux-only admission host"):
            mcr.verify_linux_admission(
                host="bigmac",
                pins_file=linux_pins_path,
                control_state_path=linux_cs,
                kit_manifest_path=linux_ctrl / "kit-manifest.json",
                repo_root=self.repo,
                now=self.t0 + dt.timedelta(minutes=2),
            )

        # H1: Controller grant + consume bind pins_sha256, rollout_scope, and linux_deploy_targets[host].target_sha
        with self.assertRaisesRegex(ValueError, "target_sha .* != pinned"):
            mcr.issue_controller_grant(
                control_dir=linux_ctrl, host="vps-hub", target_sha=_hex("f", 40),
                phase="pre-promote", repo_root=self.repo, now=self.t0 + dt.timedelta(minutes=3),
            )
        with self.assertRaisesRegex(ValueError, "pins_sha256"):
            mcr.issue_controller_grant(
                control_dir=linux_ctrl, host="vps-hub", target_sha=sha,
                phase="pre-promote", repo_root=self.repo,
                expect_pins_sha256="0" * 64,
                now=self.t0 + dt.timedelta(minutes=3),
            )
        g = mcr.issue_controller_grant(
            control_dir=linux_ctrl, host="vps-hub", target_sha=sha,
            phase="pre-promote", repo_root=self.repo,
            expect_pins_sha256=verdict["pins_sha256"],
            expect_scope="linux-only",
            now=self.t0 + dt.timedelta(minutes=3),
        )
        self.assertEqual(g["pins_sha256"], verdict["pins_sha256"])
        self.assertEqual(g["rollout_scope"], "linux-only")
        c = mcr.consume_controller_grant(
            control_dir=linux_ctrl, host="vps-hub", grant_id=g["grant_id"],
            target_sha=sha, phase="pre-promote", repo_root=self.repo,
            expect_pins_sha256=verdict["pins_sha256"],
            expect_scope="linux-only",
            now=self.t0 + dt.timedelta(minutes=3, seconds=5),
        )
        self.assertTrue(c["ok"])
        self.assertEqual(c["pins_sha256"], verdict["pins_sha256"])

        # L1: unreadable/missing file exits 1 with JSON stderr (no traceback)
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_miss = mcr.main([
                "verify-linux", "--host", "vps-hub",
                "--pins-file", str(linux_ctrl / "missing-pins.json"),
                "--control-state", str(linux_cs),
                "--kit-manifest", str(linux_ctrl / "kit-manifest.json"),
            ])
        self.assertEqual(rc_miss, 1)
        self.assertFalse(json.loads(err_buf.getvalue())["ok"])

        # R2-L1: scalar inside in_flight[host] emits structured JSON stderr + exit 1 (no AttributeError)
        bad_if = linux_ctrl / "bad-if.json"
        cs_bad_if = json.loads(linux_cs.read_text(encoding="utf-8"))
        cs_bad_if["in_flight"] = {"vps-hub": "scalar-not-object"}
        mcr._write_json_with_sidecar(bad_if, cs_bad_if)
        err_if = io.StringIO()
        with contextlib.redirect_stderr(err_if):
            rc_if = mcr.main([
                "verify-linux", "--host", "vps-hub",
                "--pins-file", str(linux_pins_path),
                "--control-state", str(bad_if),
                "--kit-manifest", str(linux_ctrl / "kit-manifest.json"),
                "--repo-root", str(self.repo),
            ])
        self.assertEqual(rc_if, 1)
        self.assertIn("must be an object", json.loads(err_if.getvalue())["error"])

        # R2-H1: mismatched source_sha against reviewed release record fails closed
        bad_rr_pins = linux_ctrl / "bad-rr-pins.json"
        bad_rr_pins.write_text(json.dumps({**linux_pins, "source_sha": _hex("1", 40)}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "reviewed release record"):
            mcr.verify_pins_against_release_record(json.loads(bad_rr_pins.read_text(encoding="utf-8")), self.repo)

        # R3-H6: rollback claim refuses while in_flight is non-empty, admits one owner once settled, and blocks concurrent caller
        apr_sha = _hex("7", 64)
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=linux_ctrl, host="vps-hub",
                rollout_id="paseo-v0.21.1-fork15-linux",
                approval_sha256=apr_sha, reason="test rollback while in_flight",
                now=self.t0 + dt.timedelta(minutes=3, seconds=10),
            )
        # Reconcile forward in_flight slot first
        mcr.complete_controller_operation(
            control_dir=linux_ctrl, host="vps-hub", grant_id=g["grant_id"],
            phase="pre-promote", outcome="failed", observed_revision="failed",
            reason="simulated failure", now=self.t0 + dt.timedelta(minutes=3, seconds=15),
        )
        claim1 = mcr.claim_controller_rollback(
            control_dir=linux_ctrl, host="vps-hub",
            rollout_id="paseo-v0.21.1-fork15-linux",
            approval_sha256=apr_sha, reason="test rollback claim",
            attempt_id="rba_967",
            now=self.t0 + dt.timedelta(minutes=3, seconds=20),
        )
        cid = claim1["rollback_owner"]["claim_id"]
        with self.assertRaisesRegex(ValueError, "already owned"):
            mcr.claim_controller_rollback(
                control_dir=linux_ctrl, host="dann",
                rollout_id="paseo-v0.21.1-fork15-linux",
                approval_sha256=apr_sha, reason="second caller",
                now=self.t0 + dt.timedelta(minutes=3, seconds=25),
            )
        claim_resume = mcr.claim_controller_rollback(
            control_dir=linux_ctrl, host="vps-hub",
            rollout_id="paseo-v0.21.1-fork15-linux",
            approval_sha256=apr_sha, reason="resume caller",
            resume_claim_id=cid, attempt_id="rba_967",
            now=self.t0 + dt.timedelta(minutes=3, seconds=26),
        )
        self.assertTrue(claim_resume["resumed"])
        rel = mcr.release_controller_rollback(
            control_dir=linux_ctrl, host="vps-hub", claim_id=cid,
            attempt_id="rba_967", fence_seq=1,
            outcome="succeeded", observed_revision=sha,
            now=self.t0 + dt.timedelta(minutes=3, seconds=30),
        )
        self.assertEqual(rel["status"], "RELEASED")
        # H2: matching retry of completed release is idempotent; conflicting retry fails closed
        rel_retry = mcr.release_controller_rollback(
            control_dir=linux_ctrl, host="vps-hub", claim_id=cid,
            attempt_id="rba_967", fence_seq=1,
            outcome="succeeded", observed_revision=sha,
            now=self.t0 + dt.timedelta(minutes=3, seconds=31),
        )
        self.assertTrue(rel_retry["idempotent_retry"])
        with self.assertRaisesRegex(ValueError, "different outcome/attempt/fence/revision"):
            mcr.release_controller_rollback(
                control_dir=linux_ctrl, host="vps-hub", claim_id=cid,
                attempt_id="rba_967", fence_seq=1,
                outcome="aborted", observed_revision="aborted",
                now=self.t0 + dt.timedelta(minutes=3, seconds=32),
            )
        # H2: resuming a completed claim or unmatched stale resume_claim_id is refused
        with self.assertRaisesRegex(ValueError, "already completed"):
            mcr.claim_controller_rollback(
                control_dir=linux_ctrl, host="vps-hub",
                rollout_id="paseo-v0.21.1-fork15-linux",
                approval_sha256=apr_sha, reason="replay completed",
                resume_claim_id=cid, now=self.t0 + dt.timedelta(minutes=3, seconds=33),
            )
        with self.assertRaisesRegex(ValueError, "stale resume_claim_id"):
            mcr.claim_controller_rollback(
                control_dir=linux_ctrl, host="vps-hub",
                rollout_id="paseo-v0.21.1-fork15-linux",
                approval_sha256=apr_sha, reason="unknown stale",
                resume_claim_id="rbc_doesnotexist", now=self.t0 + dt.timedelta(minutes=3, seconds=34),
            )

        # Revoked state fails closed
        mcr.revoke_admission(
            control_state_path=linux_cs, host="vps-hub", reason="test revoke", now=self.t0 + dt.timedelta(minutes=4),
        )
        with self.assertRaisesRegex(ValueError, "revoked"):
            mcr.verify_linux_admission(
                host="dann",
                pins_file=linux_pins_path,
                control_state_path=linux_cs,
                kit_manifest_path=linux_ctrl / "kit-manifest.json",
                repo_root=self.repo,
                now=self.t0 + dt.timedelta(minutes=4, seconds=10),
            )

    def test_r7_atomic_journal_status_attempt_end_conflict_and_multi_renewal(self) -> None:
        # H4: generation-atomic journal preserves previous generation on pre-commit abort and detects tampering
        jpath = self.tmp / "r7-journal.json"
        env1 = mcr._write_atomic_journal(jpath, {"schema": 1, "phase": "claimed", "claim_state": "active"})
        self.assertEqual(env1["generation"], 1)
        with self.assertRaisesRegex(RuntimeError, "pre-commit abort"):
            mcr._write_atomic_journal(
                jpath,
                {"schema": 1, "phase": "release_pending", "claim_state": "release_pending"},
                on_before_commit=lambda _g, _p: (_ for _ in ()).throw(RuntimeError("pre-commit abort")),
            )
        rec = mcr._read_atomic_journal(jpath, "r7 journal")
        self.assertEqual(rec["generation"], 1)
        self.assertEqual(rec["phase"], "claimed")
        gen1 = jpath.parent / ".r7-journal.json.generations" / "gen-000001.json"
        gen1.write_text('{"schema": 1, "phase": "tampered"}\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "sha256 mismatch"):
            mcr._read_atomic_journal(jpath, "r7 journal")

        # M1/M3/H2: multi-renewal A -> B -> C with handoff digest binding, conflicting attempt-end, and read-only status
        ctrl = self.tmp / "r7-ctrl"
        ctrl.mkdir(mode=0o700)
        cs = ctrl / "control_state.json"
        mcr._write_json_with_sidecar(cs, {
            "schema": 1, "generation": 1, "rollout_id": "r7-rollout",
            "status": "ADMITTED", "revoked": False, "updated_at": mcr._format_utc(self.t0),
            "admitted_hosts": ["vps-hub"], "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": None, "grants": {}, "in_flight": {}, "completed_operations": [],
        })
        apr_a, apr_b, apr_c, apr_foreign = _hex("a", 64), _hex("b", 64), _hex("c", 64), _hex("f", 64)
        hr_sha = _hex("9", 64)
        c1 = mcr.claim_controller_rollback(
            control_dir=ctrl, host="vps-hub", rollout_id="r7-rollout",
            approval_sha256=apr_a, reason="r7 revert",
            request_id="rbr_r7", phase="revert", attempt_id="rba_1", now=self.t0,
        )
        cid = c1["rollback_owner"]["claim_id"]
        st_act = mcr.inspect_controller_rollback_status(control_dir=ctrl, host="vps-hub", claim_id=cid)
        self.assertEqual(st_act["status"], "ACTIVE")
        self.assertFalse(st_act["already_released"])

        mcr.end_controller_rollback_attempt(
            control_dir=ctrl, host="vps-hub", claim_id=cid, attempt_id="rba_1",
            outcome="handed_off", handoff_receipt_sha256=hr_sha, now=self.t0,
        )
        # Idempotent retry with matching outcome passes; conflicting outcome fails closed
        idem = mcr.end_controller_rollback_attempt(
            control_dir=ctrl, host="vps-hub", claim_id=cid, attempt_id="rba_1",
            outcome="handed_off", handoff_receipt_sha256=hr_sha, now=self.t0,
        )
        self.assertTrue(idem["idempotent_retry"])
        with self.assertRaisesRegex(ValueError, "conflicting outcome"):
            mcr.end_controller_rollback_attempt(
                control_dir=ctrl, host="vps-hub", claim_id=cid, attempt_id="rba_1",
                outcome="failed", now=self.t0,
            )

        # Renewal B superseding A with original handoff approval A and receipt digest succeeds
        mcr.claim_controller_rollback(
            control_dir=ctrl, host="vps-hub", rollout_id="r7-rollout",
            approval_sha256=apr_b, reason="renew B",
            resume_claim_id=cid, supersedes_approval_sha256=apr_a,
            handoff_approval_sha256=apr_a, handoff_receipt_sha256=hr_sha,
            phase="activate", attempt_id="rba_2", now=self.t0,
        )
        mcr.end_controller_rollback_attempt(
            control_dir=ctrl, host="vps-hub", claim_id=cid, attempt_id="rba_2",
            outcome="failed", now=self.t0,
        )
        # Negative cases BEFORE valid renewal C: validate-before-mutate leaves approval_sha256 at B
        with self.assertRaisesRegex(ValueError, "handoff_receipt_sha256 mismatch"):
            mcr.claim_controller_rollback(
                control_dir=ctrl, host="vps-hub", rollout_id="r7-rollout",
                approval_sha256=apr_c, reason="bad receipt",
                resume_claim_id=cid, supersedes_approval_sha256=apr_b,
                handoff_approval_sha256=apr_a, handoff_receipt_sha256=_hex("0", 64),
                phase="activate", attempt_id="rba_3", now=self.t0,
            )
        with self.assertRaisesRegex(ValueError, "handoff_approval_sha256 mismatch"):
            mcr.claim_controller_rollback(
                control_dir=ctrl, host="vps-hub", rollout_id="r7-rollout",
                approval_sha256=apr_c, reason="foreign handoff",
                resume_claim_id=cid, supersedes_approval_sha256=apr_b,
                handoff_approval_sha256=apr_foreign, handoff_receipt_sha256=hr_sha,
                phase="activate", attempt_id="rba_3", now=self.t0,
            )
        with self.assertRaisesRegex(ValueError, "cyclic approval renewal"):
            mcr.claim_controller_rollback(
                control_dir=ctrl, host="vps-hub", rollout_id="r7-rollout",
                approval_sha256=apr_a, reason="cycle back to A",
                resume_claim_id=cid, supersedes_approval_sha256=apr_b,
                handoff_approval_sha256=apr_a, handoff_receipt_sha256=hr_sha,
                phase="activate", attempt_id="rba_3", now=self.t0,
            )
        # Valid renewal C superseding B still carries original handoff approval A + digest
        c3 = mcr.claim_controller_rollback(
            control_dir=ctrl, host="vps-hub", rollout_id="r7-rollout",
            approval_sha256=apr_c, reason="renew C",
            resume_claim_id=cid, supersedes_approval_sha256=apr_b,
            handoff_approval_sha256=apr_a, handoff_receipt_sha256=hr_sha,
            phase="activate", attempt_id="rba_3", now=self.t0,
        )
        self.assertEqual(c3["rollback_owner"]["approval_sha256"], apr_c)
        self.assertEqual(c3["rollback_owner"]["superseded_approval_sha256s"], [apr_a, apr_b])
        rev = _hex("d", 40)
        mcr.release_controller_rollback(
            control_dir=ctrl, host="vps-hub", claim_id=cid, attempt_id="rba_3",
            fence_seq=3, outcome="succeeded", observed_revision=rev, now=self.t0,
        )
        st_rel = mcr.inspect_controller_rollback_status(
            control_dir=ctrl, host="vps-hub", claim_id=cid, attempt_id="rba_3",
            outcome="succeeded", observed_revision=rev,
        )
        self.assertEqual(st_rel["status"], "ALREADY_RELEASED")
        self.assertTrue(st_rel["already_released"])

    def test_r8_controller_atomic_commit_h3_m1_m2(self) -> None:
        # ---- H2: controller generation-atomic commit survives crash between state & sidecar and after commit ----
        ctrl = self.tmp / "r8-ctrl"
        ctrl.mkdir(mode=0o700)
        cs = ctrl / "control_state.json"
        pins_file = ctrl / "pins.json"
        sha_rev = _hex("d", 40)
        linux_pins = {
            "rollout_id": "r8-rollout",
            "rollout_scope": "linux-only",
            "source_sha": _hex("a", 40),
            "tree_sha": _hex("b", 40),
            "release_tag": "v0.21.1-fork15",
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": _hex("c", 40),
            "paseo_nix_nar_hash": "sha256-test",
            "kit_manifest_sha256": self.kit_sha,
            "linux_deploy_targets": {
                "vps-hub": {
                    "deploy_branch": "deploy-vps-hub",
                    "deploy_remote_url": "https://github.com/frdminc/site-djbclark.git",
                    "target_sha": sha_rev,
                    "evaluated_paseo_package_out_path": "/nix/store/aaaa-paseo",
                    "evaluated_paseo_package_drv_path": "/nix/store/aaaa-paseo.drv",
                },
            },
        }
        mcr._write_json_with_sidecar(pins_file, linux_pins)
        (ctrl / "kit-manifest.json").write_bytes(self.kit_manifest.read_bytes())
        (ctrl / "kit-manifest.json.sha256").write_bytes(
            self.kit_manifest.with_name(self.kit_manifest.name + ".sha256").read_bytes()
        )
        mcr._write_control_state_atomic(cs, {
            "schema": 1, "generation": 1, "rollout_id": "r8-rollout",
            "rollout_scope": "linux-only",
            "status": "ADMITTED", "revoked": False, "updated_at": mcr._format_utc(self.t0),
            "pins_sha256": _hex("1", 64), "kit_manifest_sha256": self.kit_sha,
            "admitted_hosts": ["vps-hub"], "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": None, "grants": {}, "in_flight": {}, "completed_operations": [],
        })
        apr_a = _hex("2", 64)
        for hook_stage in ("between_state_and_sidecar", "after_commit"):
            c_h2 = mcr.claim_controller_rollback(
                control_dir=ctrl, host="vps-hub", rollout_id="r8-rollout",
                approval_sha256=apr_a, reason=f"h2-{hook_stage}",
                request_id=f"rbr_{hook_stage}", phase="full", attempt_id=f"rba_{hook_stage}",
                now=self.t0,
            )
            cid_h2 = c_h2["rollback_owner"]["claim_id"]

            def _crash(stage: str, _p: Path, _target=hook_stage) -> None:
                if stage == _target:
                    raise RuntimeError(f"simulated crash at {stage}")

            mcr._CONTROL_STATE_WRITE_HOOK = _crash
            try:
                with self.assertRaisesRegex(RuntimeError, f"simulated crash at {hook_stage}"):
                    mcr.release_controller_rollback(
                        control_dir=ctrl, host="vps-hub", claim_id=cid_h2,
                        attempt_id=f"rba_{hook_stage}", fence_seq=1,
                        outcome="succeeded", observed_revision=sha_rev, now=self.t0,
                    )
            finally:
                mcr._CONTROL_STATE_WRITE_HOOK = None

            # Read-only status MUST succeed without mutating CURRENT.json mirror_pending=True!
            ptr_file = ctrl / ".control_state.json.generations" / "CURRENT.json"
            self.assertTrue(json.loads(ptr_file.read_text(encoding="utf-8"))["mirror_pending"])
            st_ro = mcr.inspect_controller_rollback_status(
                control_dir=ctrl, host="vps-hub", claim_id=cid_h2,
                attempt_id=f"rba_{hook_stage}", fence_seq=1,
                outcome="succeeded", observed_revision=sha_rev,
            )
            self.assertEqual(st_ro["status"], "ALREADY_RELEASED")
            self.assertTrue(json.loads(ptr_file.read_text(encoding="utf-8"))["mirror_pending"])

            # Mutating retry returns idempotent_retry=True and repairs sidecar + mirror_pending=False!
            ret = mcr.release_controller_rollback(
                control_dir=ctrl, host="vps-hub", claim_id=cid_h2,
                attempt_id=f"rba_{hook_stage}", fence_seq=1,
                outcome="succeeded", observed_revision=sha_rev, now=self.t0,
            )
            self.assertTrue(ret["idempotent_retry"])
            self.assertFalse(json.loads(ptr_file.read_text(encoding="utf-8"))["mirror_pending"])
            _, cs_sha = mcr._read_regular_json(cs, "repaired cs")
            mcr._verify_mandatory_sidecar(cs, cs_sha, "repaired cs")

        # Arbitrary corrupt sidecar when mirror_pending=False STILL fails closed
        sc_path = cs.with_name(cs.name + ".sha256")
        saved_sc = sc_path.read_bytes()
        sc_path.write_text("0" * 64 + "  control_state.json\n", encoding="utf-8")
        try:
            with self.assertRaisesRegex(ValueError, "sha256 mismatch"):
                mcr.inspect_controller_rollback_status(control_dir=ctrl, host="vps-hub", claim_id=cid_h2)
        finally:
            sc_path.write_bytes(saved_sc)

        # ---- H3: superseded attempt A cannot release after B ends failed; explicit abort-owner works ----
        c_h3 = mcr.claim_controller_rollback(
            control_dir=ctrl, host="vps-hub", rollout_id="r8-rollout",
            approval_sha256=apr_a, reason="h3 test",
            request_id="rbr_h3", phase="full", attempt_id="rba_A", now=self.t0,
        )
        cid_h3 = c_h3["rollback_owner"]["claim_id"]
        mcr.claim_controller_rollback(
            control_dir=ctrl, host="vps-hub", rollout_id="r8-rollout",
            approval_sha256=apr_a, reason="supersede A",
            resume_claim_id=cid_h3, phase="full", attempt_id="rba_B",
            supersede_attempt_id="rba_A", now=self.t0,
        )
        mcr.end_controller_rollback_attempt(
            control_dir=ctrl, host="vps-hub", claim_id=cid_h3, attempt_id="rba_B",
            fence_seq=2, outcome="failed", reason="B failed", now=self.t0,
        )
        for bad_att, bad_fence in (("rba_A", 1), ("rba_A", None), (None, None)):
            with self.assertRaisesRegex(ValueError, "no active attempt"):
                mcr.release_controller_rollback(
                    control_dir=ctrl, host="vps-hub", claim_id=cid_h3,
                    attempt_id=bad_att, fence_seq=bad_fence,
                    outcome="succeeded", observed_revision=sha_rev, now=self.t0,
                )
        with self.assertRaisesRegex(ValueError, "expected_fence_seq mismatch"):
            mcr.abort_controller_rollback_owner(
                control_dir=ctrl, host="vps-hub", claim_id=cid_h3,
                expected_fence_seq=1, reason="wrong fence", now=self.t0,
            )
        ab = mcr.abort_controller_rollback_owner(
            control_dir=ctrl, host="vps-hub", claim_id=cid_h3,
            expected_fence_seq=2, reason="operator owner-only abort after B failed", now=self.t0,
        )
        self.assertEqual(ab["status"], "OWNER_ABORTED")
        ab_retry = mcr.abort_controller_rollback_owner(
            control_dir=ctrl, host="vps-hub", claim_id=cid_h3,
            expected_fence_seq=2, reason="retry", now=self.t0,
        )
        self.assertTrue(ab_retry["idempotent_retry"])

        # ---- M1: implicit replacement of bound handoff_receipt_sha256 rejected; explicit allowed ----
        hr1, hr2 = _hex("5", 64), _hex("6", 64)
        c_m1 = mcr.claim_controller_rollback(
            control_dir=ctrl, host="vps-hub", rollout_id="r8-rollout",
            approval_sha256=apr_a, reason="m1 test",
            request_id="rbr_m1", phase="revert", attempt_id="rba_m1a", now=self.t0,
        )
        cid_m1 = c_m1["rollback_owner"]["claim_id"]
        mcr.end_controller_rollback_attempt(
            control_dir=ctrl, host="vps-hub", claim_id=cid_m1, attempt_id="rba_m1a",
            fence_seq=1, outcome="handed_off", handoff_receipt_sha256=hr1, now=self.t0,
        )
        mcr.claim_controller_rollback(
            control_dir=ctrl, host="vps-hub", rollout_id="r8-rollout",
            approval_sha256=apr_a, reason="m1 second revert",
            resume_claim_id=cid_m1, phase="revert", attempt_id="rba_m1b", now=self.t0,
        )
        with self.assertRaisesRegex(ValueError, "refusing implicit replacement"):
            mcr.end_controller_rollback_attempt(
                control_dir=ctrl, host="vps-hub", claim_id=cid_m1, attempt_id="rba_m1b",
                fence_seq=2, outcome="handed_off", handoff_receipt_sha256=hr2, now=self.t0,
            )
        rep = mcr.end_controller_rollback_attempt(
            control_dir=ctrl, host="vps-hub", claim_id=cid_m1, attempt_id="rba_m1b",
            fence_seq=2, outcome="handed_off", handoff_receipt_sha256=hr2,
            replace_handoff_receipt_sha256=hr1, now=self.t0,
        )
        self.assertEqual(rep["rollback_owner"]["handoff_receipt_sha256"], hr2)
        self.assertEqual(rep["rollback_owner"]["replaced_handoff_receipt_sha256s"], [hr1])
        mcr.abort_controller_rollback_owner(
            control_dir=ctrl, host="vps-hub", claim_id=cid_m1,
            expected_fence_seq=2, reason="clean up m1", now=self.t0,
        )

        # ---- M2: historical status & idempotent release remain visible after a new claim becomes active ----
        c_m2_new = mcr.claim_controller_rollback(
            control_dir=ctrl, host="dann", rollout_id="r8-rollout",
            approval_sha256=apr_a, reason="new dann owner",
            request_id="rbr_m2_new", phase="full", attempt_id="rba_m2_new", now=self.t0,
        )
        self.assertNotEqual(c_m2_new["rollback_owner"]["claim_id"], cid_h2)
        st_hist = mcr.inspect_controller_rollback_status(
            control_dir=ctrl, host="vps-hub", claim_id=cid_h2,
            attempt_id="rba_after_commit", fence_seq=1,
            outcome="succeeded", observed_revision=sha_rev,
        )
        self.assertEqual(st_hist["status"], "ALREADY_RELEASED")
        self.assertTrue(st_hist["already_released"])
        rel_hist = mcr.release_controller_rollback(
            control_dir=ctrl, host="vps-hub", claim_id=cid_h2,
            attempt_id="rba_after_commit", fence_seq=1,
            outcome="succeeded", observed_revision=sha_rev, now=self.t0,
        )
        self.assertTrue(rel_hist["idempotent_retry"])

    def test_r9_h1_h2_m1_m2_regressions(self) -> None:
        import base64
        import shutil

        r9_repo = self.tmp / "r9-repo"
        shutil.copytree(self.repo, r9_repo)
        sha_a, sha_b, sha_c, sha_rev = _hex("a", 40), _hex("b", 40), _hex("c", 40), _hex("d", 40)
        nar_hash = "sha256-" + ("A" * 43) + "="
        tb_hex = _hex("e", 64)
        tb_sri = "sha256-" + base64.b64encode(bytes.fromhex(tb_hex)).decode("ascii")
        (r9_repo / "docs" / "rollout" / "fork15-release-record.json").write_text(json.dumps({
            "schema": 1,
            "source_sha": sha_a,
            "tree_sha": sha_b,
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": sha_c,
            "paseo_nix_nar_hash": nar_hash,
            "paseo_nix_release_tag": "paseo-0.21.1-fork15-r5",
            "paseo_nix_tarball_url": "https://example.invalid/paseo.tar.gz",
            "paseo_nix_tarball_sri": tb_sri,
            "paseo_nix_tarball_sha256": tb_hex,
        }), encoding="utf-8")

        def _make_linux_ctrl(name: str):
            cdir = self.tmp / name
            cdir.mkdir(mode=0o700)
            km = mcr.build_kit_manifest(repo_root=r9_repo, out_path=cdir / "kit-manifest.json")
            pf = cdir / "pins.json"
            pins_obj = {
                "rollout_scope": "linux-only",
                "rollout_id": "r9-rollout",
                "source_sha": sha_a,
                "tree_sha": sha_b,
                "new_version": "0.21.1",
                "new_fork_build": "djbclark fork 15",
                "paseo_nix_rev": sha_c,
                "paseo_nix_tarball_sha256": tb_hex,
                "kit_manifest_sha256": km["kit_manifest_sha256"],
                "linux_deploy_remotes": {
                    "vps-hub": "https://github.com/frdminc/site-djbclark.git",
                    "dann": "https://github.com/djbclark/site-dann.git",
                },
                "linux_deploy_targets": {
                    "vps-hub": {
                        "deploy_remote_url": "https://github.com/frdminc/site-djbclark.git",
                        "deploy_branch": "deploy-vps-hub",
                        "target_sha": sha_rev,
                        "flake_lock_path": "nixos/flake.lock",
                        "paseo_nix_rev": sha_c,
                        "paseo_nix_nar_hash": nar_hash,
                        "paseo_nix_tarball_sha256": tb_hex,
                        "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                        "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                        "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                        "evaluated_paseo_src_sri": tb_sri,
                        "evaluated_toplevel_ci_run": "https://github.com/frdminc/site-djbclark/actions/runs/1",
                    },
                    "dann": {
                        "deploy_remote_url": "https://github.com/djbclark/site-dann.git",
                        "deploy_branch": "deploy-dann",
                        "target_sha": sha_rev,
                        "flake_lock_path": "nixos/flake.lock",
                        "paseo_nix_rev": sha_c,
                        "paseo_nix_nar_hash": nar_hash,
                        "paseo_nix_tarball_sha256": tb_hex,
                        "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                        "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                        "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                        "evaluated_paseo_src_sri": tb_sri,
                        "evaluated_toplevel_ci_run": "https://github.com/djbclark/site-dann/actions/runs/2",
                    },
                },
            }
            mcr._write_json_with_sidecar(pf, pins_obj)
            return cdir, cdir / "control_state.json", pf, cdir / "kit-manifest.json"

        # ---- H1: valid older mirror pair cannot override committed generation; detached mirror still reads ----
        h1_dir, h1_cs, h1_pf, h1_km = _make_linux_ctrl("r9-h1")
        mcr.write_control_state(
            control_state_path=h1_cs, pins_file=h1_pf,
            admitted_hosts=["vps-hub"], repo_root=r9_repo, now=self.t0,
        )
        old_mirror = h1_cs.read_bytes()
        old_sc = h1_cs.with_name(h1_cs.name + ".sha256").read_bytes()
        # Detached mirror copy with no CURRENT.json continues to read cleanly
        det_dir = self.tmp / "r9-h1-detached"
        det_dir.mkdir(mode=0o700)
        det_cs = det_dir / "control_state.json"
        det_cs.write_bytes(old_mirror)
        det_cs.with_name(det_cs.name + ".sha256").write_bytes(old_sc)
        self.assertTrue(mcr.verify_linux_admission(
            host="vps-hub", pins_file=h1_pf, control_state_path=det_cs,
            kit_manifest_path=h1_km, repo_root=r9_repo, now=self.t0,
        )["ok"])
        # Commit gen 2 REVOKED, then put gen-1 valid mirror pair back while CURRENT.json says mirror_pending=False
        mcr.revoke_admission(control_state_path=h1_cs, host="vps-hub", reason="revoked gen 2", now=self.t0)
        h1_cs.write_bytes(old_mirror)
        h1_cs.with_name(h1_cs.name + ".sha256").write_bytes(old_sc)
        for fn in (
            lambda: mcr.verify_linux_admission(
                host="vps-hub", pins_file=h1_pf, control_state_path=h1_cs,
                kit_manifest_path=h1_km, repo_root=r9_repo, now=self.t0,
            ),
            lambda: mcr.issue_controller_grant(
                control_dir=h1_dir, host="vps-hub", target_sha=sha_rev,
                phase="pre-promote", repo_root=r9_repo, now=self.t0,
            ),
            lambda: mcr.complete_controller_operation(
                control_dir=h1_dir, host="vps-hub", grant_id="grt_none",
                phase="pre-promote", outcome="succeeded", observed_revision=sha_rev, now=self.t0,
            ),
            lambda: mcr.claim_controller_rollback(
                control_dir=h1_dir, host="vps-hub", rollout_id="r9-rollout",
                approval_sha256=_hex("1", 64), reason="stale mirror", now=self.t0,
            ),
        ):
            with self.assertRaisesRegex(ValueError, "compatibility mirror digest mismatch"):
                fn()

        # ---- H2 part 1: damaged mirror with valid CURRENT preserves in_flight across revoke_admission ----
        h2a_dir, h2a_cs, h2a_pf, h2a_km = _make_linux_ctrl("r9-h2a")
        mcr.write_control_state(
            control_state_path=h2a_cs, pins_file=h2a_pf,
            admitted_hosts=["vps-hub"], repo_root=r9_repo, now=self.t0,
        )
        g_h2a = mcr.issue_controller_grant(
            control_dir=h2a_dir, host="vps-hub", target_sha=sha_rev,
            phase="pre-promote", repo_root=r9_repo, now=self.t0,
        )
        mcr.consume_controller_grant(
            control_dir=h2a_dir, host="vps-hub", grant_id=g_h2a["grant_id"],
            target_sha=sha_rev, phase="pre-promote", repo_root=r9_repo, now=self.t0,
        )
        h2a_cs.write_text("{corrupt-mirror", encoding="utf-8")
        h2a_cs.with_name(h2a_cs.name + ".sha256").write_text("0" * 64 + "  control_state.json\n", encoding="utf-8")
        rev_h2a = mcr.revoke_admission(
            control_state_path=h2a_cs, host="vps-hub", reason="mirror damaged", now=self.t0,
        )
        self.assertEqual(rev_h2a["status"], "REVOKED")
        self.assertIn("vps-hub", rev_h2a["in_flight"])
        self.assertEqual(rev_h2a["in_flight"]["vps-hub"]["grant_id"], g_h2a["grant_id"])
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=h2a_dir, host="vps-hub", rollout_id="r9-rollout",
                approval_sha256=_hex("2", 64), reason="blocked by preserved in_flight", now=self.t0,
            )
        # Bonus catch: complete_controller_operation recovers cleanly via _read_control_state_atomic too
        mcr.complete_controller_operation(
            control_dir=h2a_dir, host="vps-hub", grant_id=g_h2a["grant_id"],
            phase="pre-promote", outcome="failed", observed_revision="failed", now=self.t0,
        )

        # ---- H2 part 2: unrecoverable authoritative read emits REVOKED_INDETERMINATE and blocks every op ----
        h2b_dir, h2b_cs, h2b_pf, h2b_km = _make_linux_ctrl("r9-h2b")
        mcr.write_control_state(
            control_state_path=h2b_cs, pins_file=h2b_pf,
            admitted_hosts=["vps-hub"], repo_root=r9_repo, now=self.t0,
        )
        h2b_ptr = h2b_dir / ".control_state.json.generations" / "CURRENT.json"
        h2b_ptr.write_text("{corrupt-pointer", encoding="utf-8")
        ind1 = mcr.revoke_admission(
            control_state_path=h2b_cs, host="vps-hub", reason="corrupt ptr", now=self.t0,
        )
        self.assertEqual(ind1["status"], "REVOKED_INDETERMINATE")
        self.assertTrue(ind1["revoked"])
        self.assertTrue(ind1["authoritative_state_indeterminate"])
        self.assertIsNone(ind1["in_flight"])
        self.assertIsNone(ind1["completed_operations"])
        # Second revoke preserves REVOKED_INDETERMINATE (never clears to empty in_flight)
        ind2 = mcr.revoke_admission(
            control_state_path=h2b_cs, host="vps-hub", reason="second revoke", now=self.t0,
        )
        self.assertEqual(ind2["status"], "REVOKED_INDETERMINATE")
        self.assertTrue(ind2["authoritative_state_indeterminate"])
        self.assertIsNone(ind2["in_flight"])
        for fn in (
            lambda: mcr.verify_linux_admission(
                host="vps-hub", pins_file=h2b_pf, control_state_path=h2b_cs,
                kit_manifest_path=h2b_km, repo_root=r9_repo, now=self.t0,
            ),
            lambda: mcr.write_control_state(
                control_state_path=h2b_cs, pins_file=h2b_pf,
                admitted_hosts=["vps-hub"], repo_root=r9_repo, now=self.t0,
            ),
            lambda: mcr.readmit_control_state(
                control_state_path=h2b_cs, pins_file=h2b_pf,
                from_revoked_generation=ind2["generation"], recovery_reason="try clear",
                admitted_hosts=["vps-hub"], repo_root=r9_repo, now=self.t0,
            ),
            lambda: mcr.issue_controller_grant(
                control_dir=h2b_dir, host="vps-hub", target_sha=sha_rev,
                phase="pre-promote", repo_root=r9_repo, now=self.t0,
            ),
            lambda: mcr.consume_controller_grant(
                control_dir=h2b_dir, host="vps-hub", grant_id="grt_x",
                target_sha=sha_rev, phase="pre-promote", repo_root=r9_repo, now=self.t0,
            ),
            lambda: mcr.complete_controller_operation(
                control_dir=h2b_dir, host="vps-hub", grant_id="grt_x",
                phase="pre-promote", outcome="succeeded", observed_revision=sha_rev, now=self.t0,
            ),
            lambda: mcr.claim_controller_rollback(
                control_dir=h2b_dir, host="vps-hub", rollout_id="r9-rollout",
                approval_sha256=_hex("3", 64), reason="try claim", now=self.t0,
            ),
            lambda: mcr.inspect_controller_rollback_status(
                control_dir=h2b_dir, host="vps-hub", claim_id="rbc_x",
            ),
            lambda: mcr.release_controller_rollback(
                control_dir=h2b_dir, host="vps-hub", claim_id="rbc_x",
                attempt_id="rba_x", fence_seq=1, outcome="succeeded",
                observed_revision=sha_rev, now=self.t0,
            ),
            lambda: mcr.abort_controller_rollback_owner(
                control_dir=h2b_dir, host="vps-hub", claim_id="rbc_x",
                expected_fence_seq=1, reason="try abort", now=self.t0,
            ),
        ):
            with self.assertRaisesRegex(ValueError, "REVOKED_INDETERMINATE"):
                fn()

        # ---- M1: first committed generation survives crash after_commit & between_state_and_sidecar ----
        m1a_dir, m1a_cs, m1a_pf, m1a_km = _make_linux_ctrl("r9-m1a")

        def _crash_after_commit(stage: str, _p: Path) -> None:
            if stage == "after_commit":
                raise RuntimeError("first-write after_commit crash")

        mcr._CONTROL_STATE_WRITE_HOOK = _crash_after_commit
        try:
            with self.assertRaisesRegex(RuntimeError, "first-write after_commit crash"):
                mcr.write_control_state(
                    control_state_path=m1a_cs, pins_file=m1a_pf,
                    admitted_hosts=["vps-hub"], repo_root=r9_repo, now=self.t0,
                )
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None
        self.assertFalse(m1a_cs.exists())
        m1a_ptr = m1a_dir / ".control_state.json.generations" / "CURRENT.json"
        self.assertTrue(json.loads(m1a_ptr.read_text(encoding="utf-8"))["mirror_pending"])
        # Read-only verify recovers gen 1 without clearing mirror_pending
        self.assertTrue(mcr.verify_linux_admission(
            host="vps-hub", pins_file=m1a_pf, control_state_path=m1a_cs,
            kit_manifest_path=m1a_km, repo_root=r9_repo, now=self.t0,
        )["ok"])
        self.assertTrue(json.loads(m1a_ptr.read_text(encoding="utf-8"))["mirror_pending"])
        # Orphan sidecar without mirror on first write MUST fail closed
        m1a_sc = m1a_cs.with_name(m1a_cs.name + ".sha256")
        m1a_sc.write_text("0" * 64 + "  control_state.json\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "pending mirror recovery"):
            mcr.verify_linux_admission(
                host="vps-hub", pins_file=m1a_pf, control_state_path=m1a_cs,
                kit_manifest_path=m1a_km, repo_root=r9_repo, now=self.t0,
            )
        m1a_sc.unlink()
        # Retrying write_control_state repairs mirror + sidecar + mirror_pending=False
        mcr.write_control_state(
            control_state_path=m1a_cs, pins_file=m1a_pf,
            admitted_hosts=["vps-hub"], repo_root=r9_repo, now=self.t0,
        )
        self.assertTrue(m1a_cs.exists())
        self.assertTrue(m1a_sc.exists())
        self.assertFalse(json.loads(m1a_ptr.read_text(encoding="utf-8"))["mirror_pending"])

        # First-write REVOKED crashing after_commit: retry of write_control_state MUST NOT overwrite it!
        m1b_dir, m1b_cs, m1b_pf, _m1b_km = _make_linux_ctrl("r9-m1b")
        mcr._CONTROL_STATE_WRITE_HOOK = _crash_after_commit
        try:
            with self.assertRaisesRegex(RuntimeError, "first-write after_commit crash"):
                mcr.revoke_admission(
                    control_state_path=m1b_cs, host="vps-hub", reason="initial revoke", now=self.t0,
                )
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None
        self.assertFalse(m1b_cs.exists())
        with self.assertRaisesRegex(ValueError, "cannot refresh REVOKED"):
            mcr.write_control_state(
                control_state_path=m1b_cs, pins_file=m1b_pf,
                admitted_hosts=["vps-hub"], repo_root=r9_repo, now=self.t0,
            )

        # First-write crash between_state_and_sidecar (mirror exists, sidecar absent)
        m1c_dir, m1c_cs, m1c_pf, m1c_km = _make_linux_ctrl("r9-m1c")

        def _crash_between(stage: str, _p: Path) -> None:
            if stage == "between_state_and_sidecar":
                raise RuntimeError("first-write between crash")

        mcr._CONTROL_STATE_WRITE_HOOK = _crash_between
        try:
            with self.assertRaisesRegex(RuntimeError, "first-write between crash"):
                mcr.write_control_state(
                    control_state_path=m1c_cs, pins_file=m1c_pf,
                    admitted_hosts=["vps-hub"], repo_root=r9_repo, now=self.t0,
                )
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None
        self.assertTrue(m1c_cs.exists())
        self.assertFalse(m1c_cs.with_name(m1c_cs.name + ".sha256").exists())
        self.assertTrue(mcr.verify_linux_admission(
            host="vps-hub", pins_file=m1c_pf, control_state_path=m1c_cs,
            kit_manifest_path=m1c_km, repo_root=r9_repo, now=self.t0,
        )["ok"])

        # ---- M2: retired attempt IDs rejected on supersession; live release requires positive --fence-seq ----
        m2_dir, m2_cs, m2_pf, _m2_km = _make_linux_ctrl("r9-m2")
        mcr.write_control_state(
            control_state_path=m2_cs, pins_file=m2_pf,
            admitted_hosts=["vps-hub"], repo_root=r9_repo, now=self.t0,
        )
        apr_m2 = _hex("4", 64)
        c_m2 = mcr.claim_controller_rollback(
            control_dir=m2_dir, host="vps-hub", rollout_id="r9-rollout",
            approval_sha256=apr_m2, reason="m2 1",
            request_id="rbr_m2", phase="full", attempt_id="rba_1", now=self.t0,
        )
        cid_m2 = c_m2["rollback_owner"]["claim_id"]
        mcr.end_controller_rollback_attempt(
            control_dir=m2_dir, host="vps-hub", claim_id=cid_m2,
            attempt_id="rba_1", fence_seq=1, outcome="failed", now=self.t0,
        )
        mcr.claim_controller_rollback(
            control_dir=m2_dir, host="vps-hub", rollout_id="r9-rollout",
            approval_sha256=apr_m2, reason="m2 2",
            resume_claim_id=cid_m2, phase="full", attempt_id="rba_2", now=self.t0,
        )
        # Reusing ended rba_1 on supersession MUST fail closed
        with self.assertRaisesRegex(ValueError, "already ended"):
            mcr.claim_controller_rollback(
                control_dir=m2_dir, host="vps-hub", rollout_id="r9-rollout",
                approval_sha256=apr_m2, reason="reuse rba_1",
                resume_claim_id=cid_m2, phase="full", attempt_id="rba_1",
                supersede_attempt_id="rba_2", now=self.t0,
            )
        # Superseding rba_2 with itself (same or different phase) MUST fail closed
        with self.assertRaisesRegex(ValueError, "cannot supersede attempt"):
            mcr.claim_controller_rollback(
                control_dir=m2_dir, host="vps-hub", rollout_id="r9-rollout",
                approval_sha256=apr_m2, reason="self supersede same phase",
                resume_claim_id=cid_m2, phase="full", attempt_id="rba_2",
                supersede_attempt_id="rba_2", now=self.t0,
            )
        with self.assertRaisesRegex(ValueError, "must differ from superseded"):
            mcr.claim_controller_rollback(
                control_dir=m2_dir, host="vps-hub", rollout_id="r9-rollout",
                approval_sha256=apr_m2, reason="self supersede diff phase",
                resume_claim_id=cid_m2, phase="activate", attempt_id="rba_2",
                supersede_attempt_id="rba_2", now=self.t0,
            )
        # Live release without fence_seq fails closed; CLI requires --fence-seq
        with self.assertRaisesRegex(ValueError, "requires positive --fence-seq"):
            mcr.release_controller_rollback(
                control_dir=m2_dir, host="vps-hub", claim_id=cid_m2,
                attempt_id="rba_2", fence_seq=None, outcome="succeeded",
                observed_revision=sha_rev, now=self.t0,
            )
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                mcr.main([
                    "controller-rollback-release",
                    "--control-dir", str(m2_dir), "--host", "vps-hub",
                    "--claim-id", cid_m2, "--attempt-id", "rba_2",
                    "--outcome", "succeeded", "--observed-revision", sha_rev,
                ])
        self.assertEqual(cm.exception.code, 2)
        # Exact fence_seq succeeds, and historical release retry without fence_seq still succeeds
        mcr.release_controller_rollback(
            control_dir=m2_dir, host="vps-hub", claim_id=cid_m2,
            attempt_id="rba_2", fence_seq=2, outcome="succeeded",
            observed_revision=sha_rev, now=self.t0,
        )
        hist = mcr.release_controller_rollback(
            control_dir=m2_dir, host="vps-hub", claim_id=cid_m2,
            attempt_id="rba_2", fence_seq=None, outcome="succeeded",
            observed_revision=sha_rev, now=self.t0,
        )
        self.assertTrue(hist["idempotent_retry"])

    def test_r10_h1_h2_m1_regressions(self) -> None:
        import base64
        import shutil

        r10_repo = self.tmp / "r10-repo"
        shutil.copytree(self.repo, r10_repo)
        sha_a, sha_b, sha_c, sha_rev = _hex("a", 40), _hex("b", 40), _hex("c", 40), _hex("d", 40)
        nar_hash = "sha256-" + ("A" * 43) + "="
        tb_hex = _hex("e", 64)
        tb_sri = "sha256-" + base64.b64encode(bytes.fromhex(tb_hex)).decode("ascii")
        (r10_repo / "docs" / "rollout" / "fork15-release-record.json").write_text(json.dumps({
            "schema": 1,
            "source_sha": sha_a,
            "tree_sha": sha_b,
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": sha_c,
            "paseo_nix_nar_hash": nar_hash,
            "paseo_nix_release_tag": "paseo-0.21.1-fork15-r5",
            "paseo_nix_tarball_url": "https://example.invalid/paseo.tar.gz",
            "paseo_nix_tarball_sri": tb_sri,
            "paseo_nix_tarball_sha256": tb_hex,
        }), encoding="utf-8")

        def _make_linux_ctrl(name: str):
            cdir = self.tmp / name
            cdir.mkdir(mode=0o700)
            km = mcr.build_kit_manifest(repo_root=r10_repo, out_path=cdir / "kit-manifest.json")
            pf = cdir / "pins.json"
            pins_obj = {
                "rollout_scope": "linux-only",
                "rollout_id": "r10-rollout",
                "source_sha": sha_a,
                "tree_sha": sha_b,
                "new_version": "0.21.1",
                "new_fork_build": "djbclark fork 15",
                "paseo_nix_rev": sha_c,
                "paseo_nix_tarball_sha256": tb_hex,
                "kit_manifest_sha256": km["kit_manifest_sha256"],
                "linux_deploy_remotes": {
                    "vps-hub": "https://github.com/frdminc/site-djbclark.git",
                    "dann": "https://github.com/djbclark/site-dann.git",
                },
                "linux_deploy_targets": {
                    "vps-hub": {
                        "deploy_remote_url": "https://github.com/frdminc/site-djbclark.git",
                        "deploy_branch": "deploy-vps-hub",
                        "target_sha": sha_rev,
                        "flake_lock_path": "nixos/flake.lock",
                        "paseo_nix_rev": sha_c,
                        "paseo_nix_nar_hash": nar_hash,
                        "paseo_nix_tarball_sha256": tb_hex,
                        "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                        "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                        "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                        "evaluated_paseo_src_sri": tb_sri,
                        "evaluated_toplevel_ci_run": "https://github.com/frdminc/site-djbclark/actions/runs/1",
                    },
                    "dann": {
                        "deploy_remote_url": "https://github.com/djbclark/site-dann.git",
                        "deploy_branch": "deploy-dann",
                        "target_sha": sha_rev,
                        "flake_lock_path": "nixos/flake.lock",
                        "paseo_nix_rev": sha_c,
                        "paseo_nix_nar_hash": nar_hash,
                        "paseo_nix_tarball_sha256": tb_hex,
                        "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                        "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                        "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                        "evaluated_paseo_src_sri": tb_sri,
                        "evaluated_toplevel_ci_run": "https://github.com/djbclark/site-dann/actions/runs/2",
                    },
                },
            }
            mcr._write_json_with_sidecar(pf, pins_obj)
            return cdir, cdir / "control_state.json", pf, cdir / "kit-manifest.json"

        # ---- H1: detached snapshot revoke keeps two-file contract; delegating on journaled dir avoids deadlock ----
        auth_dir, auth_cs, auth_pf, auth_km = _make_linux_ctrl("r10-h1-auth")
        mcr.write_control_state(
            control_state_path=auth_cs, pins_file=auth_pf,
            admitted_hosts=["vps-hub"], repo_root=r10_repo, now=self.t0,
        )
        det_dir = self.tmp / "r10-h1-det"
        det_dir.mkdir(mode=0o700)
        det_cs = det_dir / "control_state.json"
        for fn in ("control_state.json", "control_state.json.sha256", "pins.json", "pins.json.sha256", "kit-manifest.json", "kit-manifest.json.sha256"):
            shutil.copy2(auth_dir / fn, det_dir / fn)
        rev_det = mcr.revoke_detached_control_state_snapshot(
            control_state_path=det_cs, host="vps-hub", reason="local failure", now=self.t0,
        )
        self.assertEqual(rev_det["status"], "REVOKED")
        self.assertFalse((det_dir / ".control_state.json.generations").exists())
        with self.assertRaisesRegex(ValueError, "revoked"):
            mcr.verify_linux_admission(
                host="vps-hub", pins_file=det_dir / "pins.json", control_state_path=det_cs,
                kit_manifest_path=det_dir / "kit-manifest.json", repo_root=r10_repo, now=self.t0,
            )
        # Pure two-file refresh from readmitted authoritative controller recovers the detached host
        shutil.copy2(auth_cs, det_cs)
        shutil.copy2(auth_cs.with_name(auth_cs.name + ".sha256"), det_cs.with_name(det_cs.name + ".sha256"))
        self.assertTrue(mcr.verify_linux_admission(
            host="vps-hub", pins_file=det_dir / "pins.json", control_state_path=det_cs,
            kit_manifest_path=det_dir / "kit-manifest.json", repo_root=r10_repo, now=self.t0,
        )["ok"])
        # Corrupt detached snapshot -> two-file REVOKED_INDETERMINATE with no generations dir
        det_cs.write_text("{corrupt", encoding="utf-8")
        ind_det = mcr.revoke_detached_control_state_snapshot(
            control_state_path=det_cs, host="vps-hub", reason="corrupt local", now=self.t0,
        )
        self.assertEqual(ind_det["status"], "REVOKED_INDETERMINATE")
        self.assertFalse((det_dir / ".control_state.json.generations").exists())
        # Calling revoke_detached_control_state_snapshot on journaled controller dir delegates cleanly
        rev_auth = mcr.revoke_detached_control_state_snapshot(
            control_state_path=auth_cs, host="vps-hub", reason="delegated auth revoke", now=self.t0,
        )
        self.assertEqual(rev_auth["status"], "REVOKED")
        self.assertEqual(
            json.loads((auth_dir / ".control_state.json.generations" / "CURRENT.json").read_text(encoding="utf-8"))["seq"],
            2,
        )

        # ---- H2: missing CURRENT.json in initialized generations dir fails closed (never falls back to old mirror) ----
        h2_dir, h2_cs, h2_pf, h2_km = _make_linux_ctrl("r10-h2")
        mcr.write_control_state(
            control_state_path=h2_cs, pins_file=h2_pf,
            admitted_hosts=["vps-hub"], repo_root=r10_repo, now=self.t0,
        )
        gen1_mirror = h2_cs.read_bytes()
        gen1_sc = h2_cs.with_name(h2_cs.name + ".sha256").read_bytes()
        mcr.revoke_admission(control_state_path=h2_cs, host="vps-hub", reason="gen2 revoked", now=self.t0)
        h2_gen_dir = h2_dir / ".control_state.json.generations"
        gen1_bytes = (h2_gen_dir / "seq-000001.json").read_bytes()
        gen2_bytes = (h2_gen_dir / "seq-000002.json").read_bytes()
        (h2_gen_dir / "CURRENT.json").unlink()
        h2_cs.write_bytes(gen1_mirror)
        h2_cs.with_name(h2_cs.name + ".sha256").write_bytes(gen1_sc)
        for fn in (
            lambda: mcr.verify_linux_admission(
                host="vps-hub", pins_file=h2_pf, control_state_path=h2_cs,
                kit_manifest_path=h2_km, repo_root=r10_repo, now=self.t0,
            ),
            lambda: mcr.write_control_state(
                control_state_path=h2_cs, pins_file=h2_pf,
                admitted_hosts=["vps-hub"], repo_root=r10_repo, now=self.t0,
            ),
            lambda: mcr.issue_controller_grant(
                control_dir=h2_dir, host="vps-hub", target_sha=sha_rev,
                phase="pre-promote", repo_root=r10_repo, now=self.t0,
            ),
            lambda: mcr.consume_controller_grant(
                control_dir=h2_dir, host="vps-hub", grant_id="grt_none",
                target_sha=sha_rev, phase="pre-promote", repo_root=r10_repo, now=self.t0,
            ),
            lambda: mcr.complete_controller_operation(
                control_dir=h2_dir, host="vps-hub", grant_id="grt_none",
                phase="pre-promote", outcome="succeeded", observed_revision=sha_rev, now=self.t0,
            ),
            lambda: mcr.claim_controller_rollback(
                control_dir=h2_dir, host="vps-hub", rollout_id="r10-rollout",
                approval_sha256=_hex("1", 64), reason="missing ptr", now=self.t0,
            ),
        ):
            with self.assertRaisesRegex(ValueError, "without CURRENT.json pointer"):
                fn()
        ind_h2 = mcr.revoke_admission(control_state_path=h2_cs, host="vps-hub", reason="ptr lost", now=self.t0)
        self.assertEqual(ind_h2["status"], "REVOKED_INDETERMINATE")
        self.assertTrue((h2_gen_dir / "seq-000003.json").exists())
        self.assertEqual((h2_gen_dir / "seq-000001.json").read_bytes(), gen1_bytes)
        self.assertEqual((h2_gen_dir / "seq-000002.json").read_bytes(), gen2_bytes)

        # Empty generations directory (no CURRENT.json, no .initializing.json) also fails closed
        emp_dir, emp_cs, emp_pf, emp_km = _make_linux_ctrl("r10-h2-empty")
        mcr._write_json_with_sidecar(emp_cs, {
            "schema": 1, "generation": 1, "rollout_id": "r10-rollout", "rollout_scope": "linux-only",
            "status": "ADMITTED", "revoked": False, "updated_at": mcr._format_utc(self.t0),
            "pins_sha256": mcr._sha256_file(emp_pf, "pins"),
            "kit_manifest_sha256": mcr._sha256_file(emp_km, "km"),
            "admitted_hosts": ["vps-hub"], "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": None, "grants": {}, "in_flight": {}, "completed_operations": [],
        })
        (emp_dir / ".control_state.json.generations").mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "without CURRENT.json pointer"):
            mcr.verify_linux_admission(
                host="vps-hub", pins_file=emp_pf, control_state_path=emp_cs,
                kit_manifest_path=emp_km, repo_root=r10_repo, now=self.t0,
            )

        # Single atomic first publication (R11 H1): pre-rename crash cleans up tmp dir and leaves no generations dir
        mig_dir, mig_cs, mig_pf, mig_km = _make_linux_ctrl("r10-h2-mig")
        mcr._write_json_with_sidecar(mig_cs, {
            "schema": 1, "generation": 1, "rollout_id": "r10-rollout", "rollout_scope": "linux-only",
            "status": "ADMITTED", "revoked": False, "updated_at": mcr._format_utc(self.t0),
            "pins_sha256": mcr._sha256_file(mig_pf, "pins"),
            "kit_manifest_sha256": mcr._sha256_file(mig_km, "km"),
            "admitted_hosts": ["vps-hub"], "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": None, "grants": {}, "in_flight": {}, "completed_operations": [],
        })

        def _crash_before_first(stage: str, _p: Path) -> None:
            if stage == "before_first_commit":
                raise RuntimeError("crash before first commit")

        mcr._CONTROL_STATE_WRITE_HOOK = _crash_before_first
        try:
            with self.assertRaisesRegex(RuntimeError, "crash before first commit"):
                mcr.write_control_state(
                    control_state_path=mig_cs, pins_file=mig_pf,
                    admitted_hosts=["vps-hub"], repo_root=r10_repo, now=self.t0,
                )
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None
        self.assertFalse((mig_dir / ".control_state.json.generations").exists())
        self.assertTrue(mcr.verify_linux_admission(
            host="vps-hub", pins_file=mig_pf, control_state_path=mig_cs,
            kit_manifest_path=mig_km, repo_root=r10_repo, now=self.t0,
        )["ok"])
        mcr.write_control_state(
            control_state_path=mig_cs, pins_file=mig_pf,
            admitted_hosts=["vps-hub"], repo_root=r10_repo, now=self.t0,
        )
        self.assertEqual(
            json.loads((mig_dir / ".control_state.json.generations" / "CURRENT.json").read_text(encoding="utf-8"))["seq"],
            1,
        )

        # Interrupted fresh controller init before rename cleans up tmp dir and retries cleanly
        fresh_dir, fresh_cs, fresh_pf, fresh_km = _make_linux_ctrl("r10-h2-fresh")
        mcr._CONTROL_STATE_WRITE_HOOK = _crash_before_first
        try:
            with self.assertRaisesRegex(RuntimeError, "crash before first commit"):
                mcr.write_control_state(
                    control_state_path=fresh_cs, pins_file=fresh_pf,
                    admitted_hosts=["vps-hub"], repo_root=r10_repo, now=self.t0,
                )
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None
        self.assertFalse((fresh_dir / ".control_state.json.generations").exists())
        self.assertFalse(fresh_cs.exists())
        mcr.write_control_state(
            control_state_path=fresh_cs, pins_file=fresh_pf,
            admitted_hosts=["vps-hub"], repo_root=r10_repo, now=self.t0,
        )
        self.assertTrue(mcr.verify_linux_admission(
            host="vps-hub", pins_file=fresh_pf, control_state_path=fresh_cs,
            kit_manifest_path=fresh_km, repo_root=r10_repo, now=self.t0,
        )["ok"])

        # Exact R10 H1 regression: first REVOKED commit stops at after_commit (old ADMITTED mirror intact),
        # then CURRENT.json is lost -> every op fails closed and never falls back to ADMITTED or reuses seq 1.
        h1r_dir, h1r_cs, h1r_pf, h1r_km = _make_linux_ctrl("r11-h1-lost-ptr")
        mcr._write_json_with_sidecar(h1r_cs, {
            "schema": 1, "generation": 1, "rollout_id": "r10-rollout", "rollout_scope": "linux-only",
            "status": "ADMITTED", "revoked": False, "updated_at": mcr._format_utc(self.t0),
            "pins_sha256": mcr._sha256_file(h1r_pf, "pins"),
            "kit_manifest_sha256": mcr._sha256_file(h1r_km, "km"),
            "admitted_hosts": ["vps-hub"], "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": None, "grants": {}, "in_flight": {}, "completed_operations": [],
        })

        def _crash_after_first(stage: str, _p: Path) -> None:
            if stage == "after_commit":
                raise RuntimeError("r11 after_commit first revoke crash")

        mcr._CONTROL_STATE_WRITE_HOOK = _crash_after_first
        try:
            with self.assertRaisesRegex(RuntimeError, "r11 after_commit first revoke crash"):
                mcr.revoke_admission(
                    control_state_path=h1r_cs, host="vps-hub", reason="first commit revoked", now=self.t0,
                )
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None
        h1r_gen_dir = h1r_dir / ".control_state.json.generations"
        self.assertFalse((h1r_gen_dir / ".initializing.json").exists())
        seq1_bytes = (h1r_gen_dir / "seq-000001.json").read_bytes()
        self.assertEqual(json.loads(seq1_bytes.decode("utf-8"))["status"], "REVOKED")
        (h1r_gen_dir / "CURRENT.json").unlink()
        for fn in (
            lambda: mcr.verify_linux_admission(
                host="vps-hub", pins_file=h1r_pf, control_state_path=h1r_cs,
                kit_manifest_path=h1r_km, repo_root=r10_repo, now=self.t0,
            ),
            lambda: mcr.write_control_state(
                control_state_path=h1r_cs, pins_file=h1r_pf,
                admitted_hosts=["vps-hub"], repo_root=r10_repo, now=self.t0,
            ),
            lambda: mcr.issue_controller_grant(
                control_dir=h1r_dir, host="vps-hub", target_sha=sha_rev,
                phase="pre-promote", repo_root=r10_repo, now=self.t0,
            ),
            lambda: mcr.consume_controller_grant(
                control_dir=h1r_dir, host="vps-hub", grant_id="grt_none",
                target_sha=sha_rev, phase="pre-promote", repo_root=r10_repo, now=self.t0,
            ),
            lambda: mcr.complete_controller_operation(
                control_dir=h1r_dir, host="vps-hub", grant_id="grt_none",
                phase="pre-promote", outcome="succeeded", observed_revision=sha_rev, now=self.t0,
            ),
            lambda: mcr.claim_controller_rollback(
                control_dir=h1r_dir, host="vps-hub", rollout_id="r10-rollout",
                approval_sha256=_hex("9", 64), reason="lost ptr after first commit", now=self.t0,
            ),
        ):
            with self.assertRaisesRegex(ValueError, "without CURRENT.json pointer"):
                fn()
        ind_h1r = mcr.revoke_admission(
            control_state_path=h1r_cs, host="vps-hub", reason="recover lost ptr", now=self.t0,
        )
        self.assertEqual(ind_h1r["status"], "REVOKED_INDETERMINATE")
        self.assertTrue((h1r_gen_dir / "seq-000002.json").exists())
        self.assertEqual((h1r_gen_dir / "seq-000001.json").read_bytes(), seq1_bytes)

        # ---- M1: revoke from damaged mirror pre-repairs mirror before committing REVOKED ----
        m1_dir, m1_cs, m1_pf, m1_km = _make_linux_ctrl("r10-m1")
        mcr.write_control_state(
            control_state_path=m1_cs, pins_file=m1_pf,
            admitted_hosts=["vps-hub"], repo_root=r10_repo, now=self.t0,
        )
        g_m1 = mcr.issue_controller_grant(
            control_dir=m1_dir, host="vps-hub", target_sha=sha_rev,
            phase="pre-promote", repo_root=r10_repo, now=self.t0,
        )
        mcr.consume_controller_grant(
            control_dir=m1_dir, host="vps-hub", grant_id=g_m1["grant_id"],
            target_sha=sha_rev, phase="pre-promote", repo_root=r10_repo, now=self.t0,
        )
        m1_cs.write_text("{corrupt-mirror", encoding="utf-8")
        m1_cs.with_name(m1_cs.name + ".sha256").write_text("0" * 64 + "  control_state.json\n", encoding="utf-8")

        def _crash_after_commit(stage: str, _p: Path) -> None:
            if stage == "after_commit":
                raise RuntimeError("m1 after_commit crash")

        mcr._CONTROL_STATE_WRITE_HOOK = _crash_after_commit
        try:
            with self.assertRaisesRegex(RuntimeError, "m1 after_commit crash"):
                mcr.revoke_admission(
                    control_state_path=m1_cs, host="vps-hub", reason="damaged mirror revoke", now=self.t0,
                )
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None
        m1_ptr = m1_dir / ".control_state.json.generations" / "CURRENT.json"
        self.assertTrue(json.loads(m1_ptr.read_text(encoding="utf-8"))["mirror_pending"])
        # Normal read-only readers immediately see REVOKED (not corrupt JSON or pending mismatch)
        with self.assertRaisesRegex(ValueError, "revoked by vps-hub"):
            mcr.verify_linux_admission(
                host="vps-hub", pins_file=m1_pf, control_state_path=m1_cs,
                kit_manifest_path=m1_km, repo_root=r10_repo, now=self.t0,
            )
        self.assertTrue(json.loads(m1_ptr.read_text(encoding="utf-8"))["mirror_pending"])
        st_m1 = mcr.inspect_controller_rollback_status(control_dir=m1_dir, host="vps-hub", claim_id="rbc_none")
        self.assertEqual(st_m1["status"], "NOT_FOUND")
        # Mutating rollback claim repairs mirror to REVOKED (mirror_pending=False) and still refuses due to in_flight
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=m1_dir, host="vps-hub", rollout_id="r10-rollout",
                approval_sha256=_hex("7", 64), reason="blocked by in_flight", now=self.t0,
            )
        self.assertFalse(json.loads(m1_ptr.read_text(encoding="utf-8"))["mirror_pending"])
        mcr.complete_controller_operation(
            control_dir=m1_dir, host="vps-hub", grant_id=g_m1["grant_id"],
            phase="pre-promote", outcome="failed", observed_revision="failed", now=self.t0,
        )

        # REVOKED_INDETERMINATE crashing after_commit over a corrupt mirror immediately surfaces to readers
        m1i_dir, m1i_cs, m1i_pf, m1i_km = _make_linux_ctrl("r10-m1-ind")
        mcr.write_control_state(
            control_state_path=m1i_cs, pins_file=m1i_pf,
            admitted_hosts=["vps-hub"], repo_root=r10_repo, now=self.t0,
        )
        m1i_cs.write_text("{corrupt-mirror", encoding="utf-8")
        (m1i_dir / ".control_state.json.generations" / "CURRENT.json").write_text("{corrupt-ptr", encoding="utf-8")
        mcr._CONTROL_STATE_WRITE_HOOK = _crash_after_commit
        try:
            with self.assertRaisesRegex(RuntimeError, "m1 after_commit crash"):
                mcr.revoke_admission(
                    control_state_path=m1i_cs, host="vps-hub", reason="ind after_commit", now=self.t0,
                )
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None
        with self.assertRaisesRegex(ValueError, "REVOKED_INDETERMINATE"):
            mcr.verify_linux_admission(
                host="vps-hub", pins_file=m1i_pf, control_state_path=m1i_cs,
                kit_manifest_path=m1i_km, repo_root=r10_repo, now=self.t0,
            )

    def test_r12_h1_completion_reconciliation_and_guarded_revoke(self) -> None:
        import base64
        import io
        import shutil
        from contextlib import redirect_stdout

        r12_repo = self.tmp / "r12-repo"
        shutil.copytree(self.repo, r12_repo)
        sha_a, sha_b, sha_c, sha_rev = _hex("a", 40), _hex("b", 40), _hex("c", 40), _hex("d", 40)
        nar_hash = "sha256-" + ("A" * 43) + "="
        tb_hex = _hex("e", 64)
        tb_sri = "sha256-" + base64.b64encode(bytes.fromhex(tb_hex)).decode("ascii")
        (r12_repo / "docs" / "rollout" / "fork15-release-record.json").write_text(json.dumps({
            "schema": 1,
            "source_sha": sha_a,
            "tree_sha": sha_b,
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": sha_c,
            "paseo_nix_nar_hash": nar_hash,
            "paseo_nix_release_tag": "paseo-0.21.1-fork15-r5",
            "paseo_nix_tarball_url": "https://example.invalid/paseo.tar.gz",
            "paseo_nix_tarball_sri": tb_sri,
            "paseo_nix_tarball_sha256": tb_hex,
        }), encoding="utf-8")

        cdir = self.tmp / "r12-ctrl"
        cdir.mkdir(mode=0o700)
        km = mcr.build_kit_manifest(repo_root=r12_repo, out_path=cdir / "kit-manifest.json")
        pf = cdir / "pins.json"
        mcr._write_json_with_sidecar(pf, {
            "rollout_scope": "linux-only",
            "rollout_id": "r12-rollout",
            "source_sha": sha_a,
            "tree_sha": sha_b,
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": sha_c,
            "paseo_nix_tarball_sha256": tb_hex,
            "kit_manifest_sha256": km["kit_manifest_sha256"],
            "linux_deploy_remotes": {
                "vps-hub": "https://github.com/frdminc/site-djbclark.git",
                "dann": "https://github.com/djbclark/site-dann.git",
            },
            "linux_deploy_targets": {
                "vps-hub": {
                    "deploy_remote_url": "https://github.com/frdminc/site-djbclark.git",
                    "deploy_branch": "deploy-vps-hub",
                    "target_sha": sha_rev,
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": sha_c,
                    "paseo_nix_nar_hash": nar_hash,
                    "paseo_nix_tarball_sha256": tb_hex,
                    "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                    "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tb_sri,
                    "evaluated_toplevel_ci_run": "https://github.com/frdminc/site-djbclark/actions/runs/1",
                },
                "dann": {
                    "deploy_remote_url": "https://github.com/djbclark/site-dann.git",
                    "deploy_branch": "deploy-dann",
                    "target_sha": sha_rev,
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": sha_c,
                    "paseo_nix_nar_hash": nar_hash,
                    "paseo_nix_tarball_sha256": tb_hex,
                    "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                    "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tb_sri,
                    "evaluated_toplevel_ci_run": "https://github.com/djbclark/site-dann/actions/runs/2",
                },
            },
        })
        cs = cdir / "control_state.json"
        mcr.write_control_state(
            control_state_path=cs, pins_file=pf,
            admitted_hosts=["vps-hub", "dann"], repo_root=r12_repo, now=self.t0,
        )

        # Grant + consume vps-hub and sibling dann; verify rollout_id stored in in_flight.
        g_vps = mcr.issue_controller_grant(
            control_dir=cdir, host="vps-hub", target_sha=sha_rev,
            phase="pre-promote", repo_root=r12_repo, now=self.t0,
        )
        mcr.consume_controller_grant(
            control_dir=cdir, host="vps-hub", grant_id=g_vps["grant_id"],
            target_sha=sha_rev, phase="pre-promote", repo_root=r12_repo, now=self.t0,
        )
        g_sib = mcr.issue_controller_grant(
            control_dir=cdir, host="dann", target_sha=sha_rev,
            phase="pre-promote", repo_root=r12_repo, now=self.t0,
        )
        mcr.consume_controller_grant(
            control_dir=cdir, host="dann", grant_id=g_sib["grant_id"],
            target_sha=sha_rev, phase="pre-promote", repo_root=r12_repo, now=self.t0,
        )
        cur_state = json.loads(cs.read_text(encoding="utf-8"))
        self.assertEqual(cur_state["in_flight"]["vps-hub"]["rollout_id"], "r12-rollout")
        self.assertEqual(cur_state["in_flight"]["dann"]["rollout_id"], "r12-rollout")

        # Complete vps-hub via CLI --rollout-id, then idempotently retry matching succeeded completion.
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mcr.main([
                "controller-complete",
                "--control-dir", str(cdir), "--host", "vps-hub",
                "--grant-id", g_vps["grant_id"], "--phase", "pre-promote",
                "--outcome", "succeeded", "--observed-revision", sha_rev,
                "--rollout-id", "r12-rollout",
            ])
        self.assertEqual(rc, 0)
        comp1 = json.loads(buf.getvalue())
        self.assertFalse(comp1["idempotent_retry"])
        self.assertFalse(comp1["already_completed"])
        self.assertEqual(comp1["record"]["rollout_id"], "r12-rollout")

        buf_retry = io.StringIO()
        with redirect_stdout(buf_retry):
            rc = mcr.main([
                "controller-complete",
                "--control-dir", str(cdir), "--host", "vps-hub",
                "--grant-id", g_vps["grant_id"], "--phase", "pre-promote",
                "--outcome", "succeeded", "--observed-revision", sha_rev,
                "--rollout-id", "r12-rollout",
            ])
        self.assertEqual(rc, 0)
        comp_retry = json.loads(buf_retry.getvalue())
        self.assertTrue(comp_retry["idempotent_retry"])
        self.assertTrue(comp_retry["already_completed"])
        self.assertEqual(comp_retry["generation"], 1)
        self.assertEqual(len(json.loads(cs.read_text(encoding="utf-8"))["completed_operations"]), 1)

        # Conflicting outcome or revision on committed succeeded record is refused without mutation.
        with self.assertRaisesRegex(ValueError, "already completed with outcome='succeeded'"):
            mcr.complete_controller_operation(
                control_dir=cdir, host="vps-hub", grant_id=g_vps["grant_id"],
                phase="pre-promote", outcome="failed", observed_revision="failed",
                rollout_id="r12-rollout", now=self.t0,
            )
        with self.assertRaisesRegex(ValueError, "already completed with outcome='succeeded'"):
            mcr.complete_controller_operation(
                control_dir=cdir, host="vps-hub", grant_id=g_vps["grant_id"],
                phase="pre-promote", outcome="succeeded", observed_revision=sha_a,
                rollout_id="r12-rollout", now=self.t0,
            )
        # Wrong rollout_id refused on both completed record and active sibling slot.
        with self.assertRaisesRegex(ValueError, "no active in_flight operation"):
            mcr.complete_controller_operation(
                control_dir=cdir, host="vps-hub", grant_id=g_vps["grant_id"],
                phase="pre-promote", outcome="succeeded", observed_revision=sha_rev,
                rollout_id="other-rollout", now=self.t0,
            )
        with self.assertRaisesRegex(ValueError, "belongs to rollout_id='r12-rollout'"):
            mcr.complete_controller_operation(
                control_dir=cdir, host="dann", grant_id=g_sib["grant_id"],
                phase="pre-promote", outcome="failed", observed_revision="failed",
                rollout_id="other-rollout", now=self.t0,
            )
        st_mid = json.loads(cs.read_text(encoding="utf-8"))
        self.assertEqual(st_mid["status"], "ADMITTED")
        self.assertIn("dann", st_mid["in_flight"])
        self.assertEqual(st_mid["completed_operations"][0]["outcome"], "succeeded")

        # Complete sibling dann as failed -> transitions to REVOKED at generation 2; retry is idempotent.
        comp_sib = mcr.complete_controller_operation(
            control_dir=cdir, host="dann", grant_id=g_sib["grant_id"],
            phase="pre-promote", outcome="failed", observed_revision="failed",
            reason="dann failed", rollout_id="r12-rollout", now=self.t0,
        )
        self.assertEqual(comp_sib["controller_status"], "REVOKED")
        self.assertEqual(comp_sib["generation"], 2)
        comp_sib_retry = mcr.complete_controller_operation(
            control_dir=cdir, host="dann", grant_id=g_sib["grant_id"],
            phase="pre-promote", outcome="failed", observed_revision="failed",
            reason="dann failed", rollout_id="r12-rollout", now=self.t0,
        )
        self.assertTrue(comp_sib_retry["idempotent_retry"])
        self.assertEqual(comp_sib_retry["generation"], 2)
        with self.assertRaisesRegex(ValueError, "already completed with outcome='failed'"):
            mcr.complete_controller_operation(
                control_dir=cdir, host="dann", grant_id=g_sib["grant_id"],
                phase="pre-promote", outcome="succeeded", observed_revision=sha_rev,
                rollout_id="r12-rollout", now=self.t0,
            )
        self.assertEqual(len(json.loads(cs.read_text(encoding="utf-8"))["completed_operations"]), 2)

        # Guarded revoke validations: parameter checks, missing dir, indeterminate dir.
        with self.assertRaisesRegex(ValueError, "requires expect_rollout_id"):
            mcr.revoke_admission(
                control_state_path=cs, host="vps-hub", reason="bad",
                expect_generation=1, now=self.t0,
            )
        with self.assertRaisesRegex(ValueError, "disagrees with expect_rollout_id"):
            mcr.revoke_admission(
                control_state_path=cs, host="vps-hub", reason="bad",
                rollout_id="r12-rollout", expect_rollout_id="other-rollout", now=self.t0,
            )
        missing_cs = self.tmp / "r12-missing" / "control_state.json"
        missing_cs.parent.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "does not exist"):
            mcr.revoke_admission(
                control_state_path=missing_cs, host="vps-hub", reason="missing",
                expect_rollout_id="r12-rollout", now=self.t0,
            )
        ind_dir = self.tmp / "r12-ind"
        ind_dir.mkdir(mode=0o700)
        (ind_dir / ".control_state.json.generations").mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "indeterminate"):
            mcr.revoke_admission(
                control_state_path=ind_dir / "control_state.json", host="vps-hub",
                reason="ind", expect_rollout_id="r12-rollout", now=self.t0,
            )

        # Already-REVOKED same rollout_id: idempotent (already_revoked=True), no gen bump, no clobber.
        buf_rev = io.StringIO()
        with redirect_stdout(buf_rev):
            rc = mcr.main([
                "controller-revoke",
                "--control-dir", str(cdir), "--host", "vps-hub",
                "--reason", "late failure handler", "--rollout-id", "r12-rollout",
                "--expect-rollout-id", "r12-rollout", "--expect-generation", "1",
            ])
        self.assertEqual(rc, 0)
        rev_idem = json.loads(buf_rev.getvalue())
        self.assertTrue(rev_idem["already_revoked"])
        self.assertEqual(rev_idem["generation"], 2)
        self.assertEqual(rev_idem["revoked_by_host"], "dann")
        with self.assertRaisesRegex(ValueError, "generation=2 < expected 3"):
            mcr.revoke_admission(
                control_state_path=cs, host="vps-hub", reason="future gen",
                expect_rollout_id="r12-rollout", expect_generation=3, now=self.t0,
            )
        with self.assertRaisesRegex(ValueError, "rollout_id='r12-rollout' != expected 'other-rollout'"):
            mcr.revoke_admission(
                control_state_path=cs, host="vps-hub", reason="wrong rollout",
                expect_rollout_id="other-rollout", expect_generation=2, now=self.t0,
            )

        # Readmit gen 2 -> gen 3; stale expect_generation=1 refused; matching gen=3 preserves sibling + history.
        mcr.readmit_control_state(
            control_state_path=cs, pins_file=pf, from_revoked_generation=2,
            recovery_reason="retry r12", admitted_hosts=["vps-hub", "dann"],
            repo_root=r12_repo, now=self.t0,
        )
        with self.assertRaisesRegex(ValueError, "generation=3 != expected 1"):
            mcr.revoke_admission(
                control_state_path=cs, host="vps-hub", reason="stale revoke",
                expect_rollout_id="r12-rollout", expect_generation=1, now=self.t0,
            )
        self.assertEqual(json.loads(cs.read_text(encoding="utf-8"))["status"], "ADMITTED")
        g_sib2 = mcr.issue_controller_grant(
            control_dir=cdir, host="dann", target_sha=sha_rev,
            phase="pre-promote", repo_root=r12_repo, now=self.t0,
        )
        mcr.consume_controller_grant(
            control_dir=cdir, host="dann", grant_id=g_sib2["grant_id"],
            target_sha=sha_rev, phase="pre-promote", repo_root=r12_repo, now=self.t0,
        )
        rev_ok = mcr.revoke_admission(
            control_state_path=cs, host="vps-hub", reason="guarded revoke gen 3",
            expect_rollout_id="r12-rollout", expect_generation=3, now=self.t0,
        )
        self.assertEqual(rev_ok["status"], "REVOKED")
        self.assertEqual(rev_ok["generation"], 4)
        self.assertEqual(rev_ok["revoked_by_host"], "vps-hub")
        self.assertIn("dann", rev_ok["in_flight"])
        self.assertEqual(len(rev_ok["completed_operations"]), 2)

    def test_r13_h1_definitive_pre_commit_refusal_vs_uncertain_failure(self) -> None:
        import base64
        import io
        import shutil
        from contextlib import redirect_stderr, redirect_stdout

        r13_repo = self.tmp / "r13-repo"
        shutil.copytree(self.repo, r13_repo)
        sha_a, sha_b, sha_c, sha_rev = _hex("a", 40), _hex("b", 40), _hex("c", 40), _hex("d", 40)
        nar_hash = "sha256-" + ("A" * 43) + "="
        tb_hex = _hex("e", 64)
        tb_sri = "sha256-" + base64.b64encode(bytes.fromhex(tb_hex)).decode("ascii")
        (r13_repo / "docs" / "rollout" / "fork15-release-record.json").write_text(json.dumps({
            "schema": 1,
            "source_sha": sha_a,
            "tree_sha": sha_b,
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": sha_c,
            "paseo_nix_nar_hash": nar_hash,
            "paseo_nix_release_tag": "paseo-0.21.1-fork15-r5",
            "paseo_nix_tarball_url": "https://example.invalid/paseo.tar.gz",
            "paseo_nix_tarball_sri": tb_sri,
            "paseo_nix_tarball_sha256": tb_hex,
        }), encoding="utf-8")

        cdir = self.tmp / "r13-ctrl"
        cdir.mkdir(mode=0o700)
        km = mcr.build_kit_manifest(repo_root=r13_repo, out_path=cdir / "kit-manifest.json")
        pf = cdir / "pins.json"
        mcr._write_json_with_sidecar(pf, {
            "rollout_scope": "linux-only",
            "rollout_id": "r13-rollout",
            "source_sha": sha_a,
            "tree_sha": sha_b,
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": sha_c,
            "paseo_nix_tarball_sha256": tb_hex,
            "kit_manifest_sha256": km["kit_manifest_sha256"],
            "linux_deploy_remotes": {
                "vps-hub": "https://github.com/frdminc/site-djbclark.git",
                "dann": "https://github.com/djbclark/site-dann.git",
            },
            "linux_deploy_targets": {
                "vps-hub": {
                    "deploy_remote_url": "https://github.com/frdminc/site-djbclark.git",
                    "deploy_branch": "deploy-vps-hub",
                    "target_sha": sha_rev,
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": sha_c,
                    "paseo_nix_nar_hash": nar_hash,
                    "paseo_nix_tarball_sha256": tb_hex,
                    "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                    "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tb_sri,
                    "evaluated_toplevel_ci_run": "https://github.com/frdminc/site-djbclark/actions/runs/1",
                },
                "dann": {
                    "deploy_remote_url": "https://github.com/djbclark/site-dann.git",
                    "deploy_branch": "deploy-dann",
                    "target_sha": sha_rev,
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": sha_c,
                    "paseo_nix_nar_hash": nar_hash,
                    "paseo_nix_tarball_sha256": tb_hex,
                    "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                    "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tb_sri,
                    "evaluated_toplevel_ci_run": "https://github.com/djbclark/site-dann/actions/runs/2",
                },
            },
        })
        cs = cdir / "control_state.json"
        mcr.write_control_state(
            control_state_path=cs, pins_file=pf,
            admitted_hosts=["vps-hub", "dann"], repo_root=r13_repo,
        )

        def _invoke(argv: list[str]) -> tuple[int, str, str]:
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = mcr.main(argv)
            return rc, out_buf.getvalue(), err_buf.getvalue()

        # Unknown grant consume -> definitive pre-commit REFUSED
        rc, out, err = _invoke([
            "controller-consume", "--control-dir", str(cdir), "--host", "vps-hub",
            "--grant-id", "grt_missing", "--target-sha", sha_rev, "--phase", "pre-promote",
            "--repo-root", str(r13_repo),
        ])
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        payload = json.loads(err)
        self.assertEqual(payload["status"], "REFUSED")
        self.assertIs(payload["definitive_refusal"], True)
        self.assertIs(payload["committed"], False)

        # Wrong target_sha on consume -> definitive pre-commit REFUSED
        rc, out, err = _invoke([
            "controller-consume", "--control-dir", str(cdir), "--host", "vps-hub",
            "--grant-id", "grt_missing", "--target-sha", sha_a, "--phase", "pre-promote",
            "--repo-root", str(r13_repo),
        ])
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertEqual(json.loads(err)["status"], "REFUSED")
        self.assertIs(json.loads(err)["definitive_refusal"], True)

        # Unresolved in_flight slot on controller-grant -> definitive pre-commit REFUSED
        g1 = mcr.issue_controller_grant(
            control_dir=cdir, host="vps-hub", target_sha=sha_rev,
            phase="pre-promote", repo_root=r13_repo,
        )
        mcr.consume_controller_grant(
            control_dir=cdir, host="vps-hub", grant_id=g1["grant_id"],
            target_sha=sha_rev, phase="pre-promote", repo_root=r13_repo,
        )
        rc, out, err = _invoke([
            "controller-grant", "--control-dir", str(cdir), "--host", "vps-hub",
            "--target-sha", sha_rev, "--phase", "pre-activate", "--repo-root", str(r13_repo),
        ])
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        payload = json.loads(err)
        self.assertEqual(payload["status"], "REFUSED")
        self.assertIs(payload["definitive_refusal"], True)
        self.assertIs(payload["committed"], False)

        # Post-commit after_commit failure on controller-consume -> non-definitive FAIL (slot committed!)
        g2 = mcr.issue_controller_grant(
            control_dir=cdir, host="dann", target_sha=sha_rev,
            phase="pre-promote", repo_root=r13_repo,
        )

        def _crash_after_commit(stage: str, _p: Path) -> None:
            if stage == "after_commit":
                raise RuntimeError("post-commit mirror write crash")

        mcr._CONTROL_STATE_WRITE_HOOK = _crash_after_commit
        try:
            rc, out, err = _invoke([
                "controller-consume", "--control-dir", str(cdir), "--host", "dann",
                "--grant-id", g2["grant_id"], "--target-sha", sha_rev, "--phase", "pre-promote",
                "--repo-root", str(r13_repo),
            ])
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        payload = json.loads(err)
        self.assertEqual(payload["status"], "FAIL")
        self.assertNotIn("definitive_refusal", payload)
        self.assertNotIn("committed", payload)
        st_after = mcr._read_control_state_atomic(cs, "ctrl", repair_mirror=True)[0]
        self.assertIn("dann", st_after["in_flight"])
        self.assertEqual(st_after["in_flight"]["dann"]["grant_id"], g2["grant_id"])

        # Complete both slots (dann failed -> REVOKED gen 2); grant on REVOKED -> REFUSED.
        mcr.complete_controller_operation(
            control_dir=cdir, host="vps-hub", grant_id=g1["grant_id"],
            phase="pre-promote", outcome="succeeded", observed_revision=sha_rev,
        )
        mcr.complete_controller_operation(
            control_dir=cdir, host="dann", grant_id=g2["grant_id"],
            phase="pre-promote", outcome="failed", observed_revision="failed",
        )
        rc, out, err = _invoke([
            "controller-grant", "--control-dir", str(cdir), "--host", "vps-hub",
            "--target-sha", sha_rev, "--phase", "pre-promote", "--repo-root", str(r13_repo),
        ])
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        payload = json.loads(err)
        self.assertEqual(payload["status"], "REFUSED")
        self.assertIs(payload["definitive_refusal"], True)
        self.assertIs(payload["committed"], False)

        # Readmit to gen 3, then post-commit after_commit failure on controller-grant -> non-definitive FAIL.
        mcr.readmit_control_state(
            control_state_path=cs, pins_file=pf, from_revoked_generation=2,
            recovery_reason="r13 post-commit grant test", admitted_hosts=["vps-hub", "dann"],
            repo_root=r13_repo,
        )
        mcr._CONTROL_STATE_WRITE_HOOK = _crash_after_commit
        try:
            rc, out, err = _invoke([
                "controller-grant", "--control-dir", str(cdir), "--host", "vps-hub",
                "--target-sha", sha_rev, "--phase", "pre-promote", "--repo-root", str(r13_repo),
            ])
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        payload = json.loads(err)
        self.assertEqual(payload["status"], "FAIL")
        self.assertNotIn("definitive_refusal", payload)
        self.assertNotIn("committed", payload)


if __name__ == "__main__":
    unittest.main()
