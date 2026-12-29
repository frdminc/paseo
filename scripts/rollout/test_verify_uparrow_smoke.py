#!/usr/bin/env python3
"""Offline unit tests for verify_uparrow_smoke.py."""
from __future__ import annotations

import datetime as dt
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_uparrow_smoke as vus  # noqa: E402


class VerifyUparrowSmokeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "paseo-home"
        self.home.mkdir()
        self.out = self.tmp / "uparrow-smoke-after.json"
        self.env_log = self.tmp / "smoke-env.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _now_iso(self, delta_seconds: int = 0) -> str:
        return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=delta_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _good_receipt(self, *, host: str = "vps-hub", case_ids=("a", "b", "c", "d", "e")) -> dict:
        return {
            "schema": "ade.uparrow-smoke.receipt/v1",
            "host": host,
            "paseo_version": "0.21.1",
            "started_at": self._now_iso(-15),
            "finished_at": self._now_iso(0),
            "ok": True,
            "cases": [
                {
                    "id": cid,
                    "kind": f"case-{cid}",
                    "sent_at": self._now_iso(-10),
                    "delivered_at": self._now_iso(-5),
                    "delivered": True,
                    "mechanism": "idle_drain" if cid in ("a", "c", "d") else "soft_steer",
                    "detail": "ok",
                }
                for cid in case_ids
            ],
            "queue_age": {"held_idle": 0, "stuck_idle": 0, "aged_running": 0},
            "scratch_agent": {"id": "agt_smoke_1", "archived": True},
        }

    def _make_smoke_cli(self, *, receipt: dict, rc: int = 0) -> Path:
        cli = self.tmp / "fake-ade-uparrow-smoke"
        script = f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
Path({str(self.env_log)!r}).write_text(json.dumps({{
    "argv": sys.argv[1:],
    "PASEO_HOME": os.environ.get("PASEO_HOME"),
    "PASEO_HOST": os.environ.get("PASEO_HOST"),
    "PASEO_AGENT_ID": os.environ.get("PASEO_AGENT_ID"),
}}))
sys.stdout.write({json.dumps(receipt)!r})
raise SystemExit({rc})
"""
        cli.write_text(script, encoding="utf-8")
        cli.chmod(0o755)
        return cli

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"PASEO_HOST": "wss://bad", "PASEO_AGENT_ID": "bad-agent"}):
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = vus.main(argv)
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def test_pass_full_and_cross_host_and_scrubs_env(self) -> None:
        cli = self._make_smoke_cli(receipt=self._good_receipt(case_ids=("a", "b", "c", "d", "e", "f")))
        rc, out, err = self._run_cli([
            "--ade-uparrow-smoke", str(cli), "--host", "vps-hub",
            "--paseo-home", str(self.home), "--peer-host", "wss://bigmac.ts.net:7263",
            "--out", str(self.out),
        ])
        self.assertEqual(rc, 0, msg=err)
        self.assertTrue(json.loads(out)["ok"])
        logged = json.loads(self.env_log.read_text(encoding="utf-8"))
        self.assertEqual(logged["argv"], ["run", "--host", "vps-hub", "--peer-host", "wss://bigmac.ts.net:7263", "--json"])
        self.assertEqual(logged["PASEO_HOME"], str(self.home))
        self.assertIsNone(logged["PASEO_HOST"])
        self.assertIsNone(logged["PASEO_AGENT_ID"])

    def test_fail_closed_conditions(self) -> None:
        # 1. held_idle > 0
        bad_held = self._good_receipt()
        bad_held["queue_age"]["held_idle"] = 1
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=bad_held)), "--host", "vps-hub", "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("held_idle", err)

        # 2. stuck_idle bool False (not int 0)
        bad_bool = self._good_receipt()
        bad_bool["queue_age"]["stuck_idle"] = False
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=bad_bool)), "--host", "vps-hub", "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("stuck_idle", err)

        # 3. Missing case e when not --quick
        missing_e = self._good_receipt(case_ids=("a", "b", "c", "d"))
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=missing_e)), "--host", "vps-hub", "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("missing required smoke cases: e", err)

        # 4. Same receipt passes with --quick
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=missing_e)), "--host", "vps-hub", "--quick", "--out", str(self.out)])
        self.assertEqual(rc, 0, msg=err)

        # 5. Scratch agent not archived -> fail
        unarchived = self._good_receipt()
        unarchived["scratch_agent"]["archived"] = False
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=unarchived)), "--host", "vps-hub", "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("not archived", err)

        # 6. Case d undelivered -> fail
        undeliv = self._good_receipt()
        undeliv["cases"][3]["delivered"] = False
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=undeliv)), "--host", "vps-hub", "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("case 'd' not delivered", err)

        # 7. Stale finished_at -> fail
        stale = self._good_receipt()
        stale["started_at"] = "2020-01-01T00:00:00Z"
        stale["finished_at"] = "2020-01-01T00:01:00Z"
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=stale)), "--host", "vps-hub", "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("freshness", err)

        # 8. Non-zero exit -> fail
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=self._good_receipt(), rc=1)), "--host", "vps-hub", "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("exited 1", err)


if __name__ == "__main__":
    unittest.main()
