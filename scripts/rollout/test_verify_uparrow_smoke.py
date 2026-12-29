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
        fake_paseo = self.tmp / "fake-paseo"
        fake_paseo.write_text("#!/bin/sh\n", encoding="utf-8")
        fake_paseo.chmod(0o755)
        cli = self._make_smoke_cli(receipt=self._good_receipt(case_ids=("a", "b", "c", "d", "e", "f")))

        # --peer-host without --self-url MUST fail closed
        rc_bad, _, err_bad = self._run_cli([
            "--ade-uparrow-smoke", str(cli), "--host", "vps-hub",
            "--paseo-home", str(self.home), "--paseo-cli", str(fake_paseo),
            "--peer-host", "wss://bigmac.ts.net:7263",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc_bad, 0)
        self.assertIn("--self-url", err_bad)

        # Both --peer-host and --self-url forwarded; --paseo and ADE_PASEO_BIN override inherited env
        with mock.patch.dict(os.environ, {"ADE_PASEO_BIN": "/bad/paseo"}):
            rc, out, err = self._run_cli([
                "--ade-uparrow-smoke", str(cli), "--host", "vps-hub",
                "--paseo-home", str(self.home), "--paseo-cli", str(fake_paseo),
                "--peer-host", "wss://bigmac.ts.net:7263",
                "--self-url", "wss://vps-hub.ts.net:6767",
                "--out", str(self.out),
            ])
        self.assertEqual(rc, 0, msg=err)
        self.assertTrue(json.loads(out)["ok"])
        logged = json.loads(self.env_log.read_text(encoding="utf-8"))
        self.assertEqual(
            logged["argv"],
            [
                "run", "--host", "vps-hub",
                "--paseo", str(fake_paseo),
                "--peer-host", "wss://bigmac.ts.net:7263",
                "--self-url", "wss://vps-hub.ts.net:6767",
                "--json",
            ],
        )
        self.assertEqual(logged["PASEO_HOME"], str(self.home))
        self.assertIsNone(logged["PASEO_HOST"])
        self.assertIsNone(logged["PASEO_AGENT_ID"])

        # Real ade-uparrow-smoke receipt shape (result="pass", exit=0, cleanup, promoted, daemon.serverId)
        real_receipt = {
            "schema": "ade.uparrow-smoke.receipt/v1",
            "host": "vps-hub",
            "started_at": self._now_iso(-15),
            "finished_at": self._now_iso(0),
            "result": "pass",
            "exit": 0,
            "failed": [],
            "daemon": {"serverId": "srv_N-kMZYxz7uv1"},
            "cases": [
                {"id": cid, "delivered": True, **({"promoted": True} if cid in ("b", "e") else {})}
                for cid in ("a", "b", "c", "d", "e")
            ],
            "queue_age": {"ok": True, "held_idle": 0, "stuck_idle": 0},
            "cleanup": [{"agent_archived": True, "workspace_archived": True, "scratch_dir": "/tmp/s"}],
        }
        rc_real, _, err_real = self._run_cli([
            "--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=real_receipt)),
            "--host", "vps-hub", "--expected-server-id", "srv_N-kMZYxz7uv1", "--out", str(self.out),
        ])
        self.assertEqual(rc_real, 0, msg=err_real)

        # Wrong serverId or unpromoted case b fails closed
        bad_sid = {**real_receipt, "daemon": {"serverId": "srv_DIviLykMZPIM"}}
        rc_sid, _, err_sid = self._run_cli([
            "--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=bad_sid)),
            "--host", "vps-hub", "--expected-server-id", "srv_N-kMZYxz7uv1", "--out", str(self.out),
        ])
        self.assertNotEqual(rc_sid, 0)
        self.assertIn("serverId", err_sid)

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
