#!/usr/bin/env python3
"""Offline unit tests for mac_canary_receipt.py (produce, verify, revoke)."""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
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
        self.rollout_id = "paseo-v0.21.1-fork13-20261211"
        self.pins_file = self.tmp / "pins.json"
        self.hold_file = self.tmp / "rollout.hold.json"
        self.receipt_file = self.tmp / "mac-canary-pass.json"
        self.pins = {
            "rollout_id": self.rollout_id,
            "source_sha": _hex("a", 40),
            "tree_sha": _hex("b", 40),
            "release_tag": "v0.21.1-fork13",
            "macos_zip_sha256": _hex("1", 64),
            "macos_asar_sha256": _hex("2", 64),
            "macos_cdhash": _hex("c", 40),
            "macos_team_id": "XWZC8G497C",
            "kit_manifest_sha256": _hex("3", 64),
        }
        self.pins_file.write_text(json.dumps(self.pins), encoding="utf-8")

        self.evidence = {
            "readiness": self.tmp / "readiness-after.json",
            "smoke": self.tmp / "smoke-receipt.json",
            "identity": self.tmp / "identity-compare.json",
            "online_quit": self.tmp / "online-quit-receipt.json",
            "plugins": self.tmp / "plugin-inventory-after.json",
        }
        self.evidence["readiness"].write_text(
            json.dumps({"status": "ready", "server_id": "srv_Tx7RCZhoP1fs", "pid": 4242}),
            encoding="utf-8",
        )
        self.evidence["smoke"].write_text(
            json.dumps({"ok": True, "status": "PASS", "seconds": 35}),
            encoding="utf-8",
        )
        self.evidence["identity"].write_text(
            json.dumps({"status": "same", "differences": []}),
            encoding="utf-8",
        )
        self.evidence["online_quit"].write_text(
            json.dumps({"ok": True, "status": "PASS", "shipit": "inactive"}),
            encoding="utf-8",
        )
        self.evidence["plugins"].write_text(
            json.dumps({"ok": True, "status": "PASS", "host": "mac", "vitals": "1.3.1"}),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = mcr.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _produce_valid(self) -> dict:
        return mcr.produce_receipt(
            rollout_id=self.rollout_id,
            pins_file=self.pins_file,
            evidence_paths=self.evidence,
            out_path=self.receipt_file,
        )

    def test_produce_and_verify_valid_fixture(self) -> None:
        rc, out, err = self._run_cli([
            "produce",
            "--rollout-id", self.rollout_id,
            "--pins-file", str(self.pins_file),
            "--readiness-after", str(self.evidence["readiness"]),
            "--smoke-receipt", str(self.evidence["smoke"]),
            "--identity-compare", str(self.evidence["identity"]),
            "--online-quit-receipt", str(self.evidence["online_quit"]),
            "--plugin-inventory", str(self.evidence["plugins"]),
            "--out", str(self.receipt_file),
        ])
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(self.receipt_file.stat().st_mode), 0o600)
        sha_file = self.receipt_file.with_name(self.receipt_file.name + ".sha256")
        self.assertTrue(sha_file.is_file())
        self.assertEqual(stat.S_IMODE(sha_file.stat().st_mode), 0o600)
        expected_sha = hashlib.sha256(self.receipt_file.read_bytes()).hexdigest()
        self.assertTrue(sha_file.read_text(encoding="utf-8").startswith(expected_sha + "  "))

        rc_v, out_v, err_v = self._run_cli([
            "verify",
            "--receipt", str(self.receipt_file),
            "--pins-file", str(self.pins_file),
            "--hold-file", str(self.hold_file),
            "--expect-rollout-id", self.rollout_id,
        ])
        self.assertEqual(rc_v, 0, err_v)
        verdict = json.loads(out_v)
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["status"], "PASS")
        self.assertEqual(verdict["server_id"], "srv_Tx7RCZhoP1fs")

    def test_produce_refuses_missing_or_failing_evidence(self) -> None:
        # Missing sub-gate file
        self.evidence["plugins"].unlink()
        with self.assertRaisesRegex(ValueError, "plugins evidence does not exist"):
            self._produce_valid()
        self.assertFalse(self.receipt_file.exists())

        # Failing identity compare
        self.evidence["plugins"].write_text(json.dumps({"ok": True, "status": "PASS", "host": "mac"}), encoding="utf-8")
        self.evidence["identity"].write_text(
            json.dumps({"status": "mismatch", "differences": ["server_id"]}),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "differences"):
            self._produce_valid()

        # Wrong host / server_id
        self.evidence["identity"].write_text(json.dumps({"status": "same", "differences": []}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "host must be 'mac'"):
            mcr.produce_receipt(
                rollout_id=self.rollout_id,
                pins_file=self.pins_file,
                evidence_paths=self.evidence,
                out_path=self.receipt_file,
                host="bigmac",
            )
        with self.assertRaisesRegex(ValueError, "server_id must be"):
            mcr.produce_receipt(
                rollout_id=self.rollout_id,
                pins_file=self.pins_file,
                evidence_paths=self.evidence,
                out_path=self.receipt_file,
                server_id="srv_3QHQeiJniWBD",
            )

    def test_verify_rejects_absent_and_malformed_receipt(self) -> None:
        rc, _, err = self._run_cli([
            "verify",
            "--receipt", str(self.receipt_file),
            "--pins-file", str(self.pins_file),
            "--hold-file", str(self.hold_file),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("does not exist", err)

        self.receipt_file.write_text("{not-json", encoding="utf-8")
        rc, _, err = self._run_cli([
            "verify",
            "--receipt", str(self.receipt_file),
            "--pins-file", str(self.pins_file),
            "--hold-file", str(self.hold_file),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("not valid JSON", err)

    def test_verify_rejects_non_pass_wrong_host_wrong_server_and_missing_subgate(self) -> None:
        receipt = self._produce_valid()
        sha_path = self.receipt_file.with_name(self.receipt_file.name + ".sha256")
        sha_path.unlink()  # test JSON checks directly without digest sidecar blocking first

        mutations = [
            ("non-PASS status", lambda r: r.update({"status": "HOLD"}), "status is not PASS"),
            ("wrong host", lambda r: r.update({"host": "bigmac"}), "host is not 'mac'"),
            ("wrong server_id", lambda r: r.update({"server_id": "srv_3QHQeiJniWBD"}), "server_id is not"),
            ("missing evidence subgate", lambda r: r["evidence"].pop("online_quit"), "missing evidence entry"),
            ("failing evidence subgate", lambda r: r["evidence"]["plugins"].update({"status": "FAIL"}), "not PASS"),
            ("bad evidence sha256", lambda r: r["evidence"]["smoke"].update({"sha256": "deadbeef"}), "64-hex sha256"),
        ]
        for label, mutate, expected_err in mutations:
            with self.subTest(case=label):
                copy = json.loads(json.dumps(receipt))
                mutate(copy)
                self.receipt_file.write_text(json.dumps(copy), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, expected_err):
                    mcr.verify_receipt(
                        receipt_path=self.receipt_file,
                        pins_file=self.pins_file,
                        hold_file=self.hold_file,
                    )

    def test_verify_rejects_tampered_receipt_with_sha256_sidecar(self) -> None:
        self._produce_valid()
        data = json.loads(self.receipt_file.read_text(encoding="utf-8"))
        data["status"] = "PASS"
        self.receipt_file.write_text(json.dumps(data) + "\n# tampered\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "not valid JSON|digest mismatch"):
            mcr.verify_receipt(
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                hold_file=self.hold_file,
            )

    def test_verify_rejects_stale_and_future_receipt(self) -> None:
        now = dt.datetime(2026, 12, 11, 14, 0, 0, tzinfo=dt.timezone.utc)
        mcr.produce_receipt(
            rollout_id=self.rollout_id,
            pins_file=self.pins_file,
            evidence_paths=self.evidence,
            out_path=self.receipt_file,
            now=now - dt.timedelta(hours=25),
        )
        with self.assertRaisesRegex(ValueError, "expired"):
            mcr.verify_receipt(
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                hold_file=self.hold_file,
                max_age_hours=24.0,
                now=now,
            )

        mcr.produce_receipt(
            rollout_id=self.rollout_id,
            pins_file=self.pins_file,
            evidence_paths=self.evidence,
            out_path=self.receipt_file,
            now=now + dt.timedelta(minutes=10),
        )
        with self.assertRaisesRegex(ValueError, "in the future"):
            mcr.verify_receipt(
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                hold_file=self.hold_file,
                now=now,
            )

    def test_verify_rejects_mismatched_pins(self) -> None:
        self._produce_valid()
        for key, bad_val in (
            ("source_sha", _hex("f", 40)),
            ("tree_sha", _hex("e", 40)),
            ("release_tag", "v0.21.1-wrong"),
            ("macos_zip_sha256", _hex("9", 64)),
            ("macos_asar_sha256", _hex("8", 64)),
            ("macos_cdhash", _hex("d", 40)),
            ("macos_team_id", "WRONGTEAM1"),
            ("kit_manifest_sha256", _hex("7", 64)),
        ):
            with self.subTest(pin=key):
                bad_pins = dict(self.pins)
                bad_pins[key] = bad_val
                bad_file = self.tmp / f"pins-{key}.json"
                bad_file.write_text(json.dumps(bad_pins), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, f"pin mismatch for {key}"):
                    mcr.verify_receipt(
                        receipt_path=self.receipt_file,
                        pins_file=bad_file,
                        hold_file=self.hold_file,
                    )

    def test_revoke_writes_hold_marker_and_blocks_verify(self) -> None:
        self._produce_valid()
        # Passes before revocation
        self.assertTrue(
            mcr.verify_receipt(
                receipt_path=self.receipt_file,
                pins_file=self.pins_file,
                hold_file=self.hold_file,
            )["ok"]
        )
        # Revoke via CLI
        rc_r, out_r, err_r = self._run_cli([
            "revoke",
            "--hold-file", str(self.hold_file),
            "--host", "vps-hub",
            "--reason", "linux-verify failed after promotion",
            "--rollout-id", self.rollout_id,
        ])
        self.assertEqual(rc_r, 0, err_r)
        self.assertEqual(stat.S_IMODE(self.hold_file.stat().st_mode), 0o600)
        marker = json.loads(out_r)
        self.assertTrue(marker["revoked"])

        # Verify now fails closed with revocation reason
        rc_v, _, err_v = self._run_cli([
            "verify",
            "--receipt", str(self.receipt_file),
            "--pins-file", str(self.pins_file),
            "--hold-file", str(self.hold_file),
        ])
        self.assertNotEqual(rc_v, 0)
        self.assertIn("revoked", err_v)
        self.assertIn("linux-verify failed after promotion", err_v)


if __name__ == "__main__":
    unittest.main()
