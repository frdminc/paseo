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

    def _make_paseo_shim(
        self,
        *,
        target_sid: str = "srv_N-kMZYxz7uv1",
        self_sid: str = "srv_N-kMZYxz7uv1",
        peer_sid: str = "srv_3QHQeiJniWBD",
        queue_api: bool = True,
        name: str | None = None,
    ) -> Path:
        fname = name or f"fake-paseo-{target_sid}-{self_sid}-{peer_sid}-{queue_api}"
        paseo = self.tmp / fname
        script = f"""#!{sys.executable}
import json, sys
args = sys.argv[1:]
host = None
if len(args) >= 2 and args[0] == "--host":
    host = args[1]
    args = args[2:]
if args[:2] == ["daemon", "status"]:
    sid = {target_sid!r}
    if host == "wss://bigmac.ts.net:7263":
        sid = {peer_sid!r}
    elif host == "wss://vps-hub.ts.net:6767":
        sid = {self_sid!r}
    elif host in (None, "vps-hub"):
        sid = {target_sid!r}
    else:
        sid = {peer_sid!r}
    sys.stdout.write(json.dumps({{
        "localDaemon": "running",
        "connectedDaemon": "reachable",
        "serverId": sid,
        "features": {{"queueReadinessApi": {queue_api!r}}},
    }}))
    raise SystemExit(0)
sys.stderr.write("unexpected args: " + repr(sys.argv[1:]))
raise SystemExit(2)
"""
        paseo.write_text(script, encoding="utf-8")
        paseo.chmod(0o755)
        return paseo

    def _good_receipt(self, *, host: str = "vps-hub", case_ids=("a", "b", "c", "d", "e")) -> dict:
        return {
            "schema": "ade.uparrow-smoke.receipt/v1",
            "host": host,
            "paseo_version": "0.21.1",
            "started_at": self._now_iso(-15),
            "finished_at": self._now_iso(0),
            "result": "pass",
            "exit": 0,
            "error": None,
            "failed": [],
            "daemon": {"serverId": "srv_N-kMZYxz7uv1"},
            "cases": [
                {
                    "id": cid,
                    "kind": f"case-{cid}",
                    "sent_at": self._now_iso(-10),
                    "delivered_at": self._now_iso(-5),
                    "delivered": True,
                    "mechanism": "idle_drain" if cid in ("a", "c", "d") else "soft_steer",
                    **({"promoted": True} if cid in ("b", "e", "f") else {}),
                    "detail": "ok",
                }
                for cid in case_ids
            ],
            "queue_age": {"ok": True, "held_idle": 0, "stuck_idle": 0, "aged_running": 0},
            "cleanup": [{"agent_archived": True, "workspace_archived": True, "scratch_dir": "/tmp/s"}],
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
        fake_paseo = self._make_paseo_shim()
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
                "--expected-peer-server-id", "srv_3QHQeiJniWBD",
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

        # Pre-mutation wrong target serverId or wrong --self-url MUST fail BEFORE launching child!
        sentinel = self.tmp / "child-ran.flag"
        if self.env_log.exists():
            self.env_log.unlink()
        bad_paseo = self._make_paseo_shim(target_sid="srv_DIviLykMZPIM")
        rc_pre, _, err_pre = self._run_cli([
            "--ade-uparrow-smoke", str(cli), "--host", "vps-hub",
            "--paseo-cli", str(bad_paseo), "--out", str(self.out),
        ])
        self.assertNotEqual(rc_pre, 0)
        self.assertIn("pre-mutation target daemon serverId", err_pre)
        self.assertFalse(self.env_log.exists(), "child smoke CLI must NOT run on wrong target serverId")
        self.assertFalse(sentinel.exists())

        bad_self = self._make_paseo_shim(self_sid="srv_3QHQeiJniWBD")
        rc_self, _, err_self = self._run_cli([
            "--ade-uparrow-smoke", str(cli), "--host", "vps-hub",
            "--paseo-cli", str(bad_self),
            "--peer-host", "wss://bigmac.ts.net:7263",
            "--self-url", "wss://vps-hub.ts.net:6767",
            "--expected-peer-server-id", "srv_3QHQeiJniWBD",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc_self, 0)
        self.assertIn("--self-url", err_self)
        self.assertFalse(self.env_log.exists(), "child smoke CLI must NOT run on wrong --self-url")

        # R3-M1: peer mode requires --expected-peer-server-id
        rc_nops, _, err_nops = self._run_cli([
            "--ade-uparrow-smoke", str(cli), "--host", "vps-hub",
            "--paseo-cli", str(fake_paseo),
            "--peer-host", "wss://bigmac.ts.net:7263",
            "--self-url", "wss://vps-hub.ts.net:6767",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc_nops, 0)
        self.assertIn("--expected-peer-server-id is required", err_nops)
        self.assertFalse(self.env_log.exists())

        loop_peer = self._make_paseo_shim(peer_sid="srv_N-kMZYxz7uv1")
        rc_lp, _, err_lp = self._run_cli([
            "--ade-uparrow-smoke", str(cli), "--host", "vps-hub",
            "--paseo-cli", str(loop_peer),
            "--peer-host", "wss://bigmac.ts.net:7263",
            "--self-url", "wss://vps-hub.ts.net:6767",
            "--expected-peer-server-id", "srv_3QHQeiJniWBD",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc_lp, 0)
        self.assertIn("--peer-host", err_lp)
        self.assertFalse(self.env_log.exists(), "child smoke CLI must NOT run when peer points to target")

        # R3-M1: peer missing queueReadinessApi=true fails closed before child launches
        no_q_peer = self.tmp / "fake-paseo-no-peer-qapi"
        no_q_peer.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "args = sys.argv[1:]\n"
            "if '--host' in args:\n"
            "    h = args[args.index('--host') + 1]\n"
            "    if h == 'wss://bigmac.ts.net:7263':\n"
            "        print(json.dumps({'connectedDaemon': 'reachable', 'serverId': 'srv_3QHQeiJniWBD', 'features': {}}))\n"
            "        sys.exit(0)\n"
            "print(json.dumps({'localDaemon': 'running', 'connectedDaemon': 'reachable', 'serverId': 'srv_N-kMZYxz7uv1', 'features': {'queueReadinessApi': True}}))\n",
            encoding="utf-8",
        )
        no_q_peer.chmod(0o755)
        rc_pq, _, err_pq = self._run_cli([
            "--ade-uparrow-smoke", str(cli), "--host", "vps-hub",
            "--paseo-cli", str(no_q_peer),
            "--peer-host", "wss://bigmac.ts.net:7263",
            "--self-url", "wss://vps-hub.ts.net:6767",
            "--expected-peer-server-id", "srv_3QHQeiJniWBD",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc_pq, 0)
        self.assertIn("queueReadinessApi", err_pq)
        self.assertFalse(self.env_log.exists())

        # Real ade-uparrow-smoke receipt shape (result="pass", exit=0, cleanup, promoted, daemon.serverId)
        real_receipt = self._good_receipt()
        rc_real, _, err_real = self._run_cli([
            "--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=real_receipt)),
            "--host", "vps-hub", "--paseo-cli", str(fake_paseo),
            "--expected-server-id", "srv_N-kMZYxz7uv1", "--out", str(self.out),
        ])
        self.assertEqual(rc_real, 0, msg=err_real)

        # Known-host receipt missing daemon.serverId MUST fail closed even without --expected-server-id
        no_sid = {**real_receipt, "daemon": {}}
        rc_ns, _, err_ns = self._run_cli([
            "--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=no_sid)),
            "--host", "vps-hub", "--paseo-cli", str(fake_paseo), "--out", str(self.out),
        ])
        self.assertNotEqual(rc_ns, 0)
        self.assertIn("serverId", err_ns)

        # Omitted promoted field on case b/e/f MUST fail closed
        no_promo = self._good_receipt()
        del no_promo["cases"][1]["promoted"]
        rc_np, _, err_np = self._run_cli([
            "--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=no_promo)),
            "--host", "vps-hub", "--paseo-cli", str(fake_paseo), "--out", str(self.out),
        ])
        self.assertNotEqual(rc_np, 0)
        self.assertIn("missing promoted=true", err_np)

        # Case f without promoted=true MUST fail closed (R2-M3)
        f_no_promo = self._good_receipt(case_ids=("a", "b", "c", "d", "e", "f"))
        del f_no_promo["cases"][5]["promoted"]
        rc_fp, _, err_fp = self._run_cli([
            "--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=f_no_promo)),
            "--host", "vps-hub", "--paseo-cli", str(fake_paseo),
            "--peer-host", "wss://bigmac.ts.net:7263",
            "--self-url", "wss://vps-hub.ts.net:6767",
            "--expected-peer-server-id", "srv_3QHQeiJniWBD",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc_fp, 0)
        self.assertIn("case 'f' missing promoted=true", err_fp)

        # Wrong serverId fails closed
        bad_sid = {**real_receipt, "daemon": {"serverId": "srv_DIviLykMZPIM"}}
        rc_sid, _, err_sid = self._run_cli([
            "--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=bad_sid)),
            "--host", "vps-hub", "--paseo-cli", str(fake_paseo),
            "--expected-server-id", "srv_N-kMZYxz7uv1", "--out", str(self.out),
        ])
        self.assertNotEqual(rc_sid, 0)
        self.assertIn("serverId", err_sid)

    def test_fail_closed_conditions(self) -> None:
        fake_paseo = self._make_paseo_shim()
        # 1. held_idle > 0
        bad_held = self._good_receipt()
        bad_held["queue_age"]["held_idle"] = 1
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=bad_held)), "--host", "vps-hub", "--paseo-cli", str(fake_paseo), "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("held_idle", err)

        # 2. stuck_idle bool False (not int 0)
        bad_bool = self._good_receipt()
        bad_bool["queue_age"]["stuck_idle"] = False
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=bad_bool)), "--host", "vps-hub", "--paseo-cli", str(fake_paseo), "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("stuck_idle", err)

        # 3. Missing case e when not --quick
        missing_e = self._good_receipt(case_ids=("a", "b", "c", "d"))
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=missing_e)), "--host", "vps-hub", "--paseo-cli", str(fake_paseo), "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("missing required smoke cases: e", err)

        # 4. Same receipt passes with --quick
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=missing_e)), "--host", "vps-hub", "--paseo-cli", str(fake_paseo), "--quick", "--out", str(self.out)])
        self.assertEqual(rc, 0, msg=err)

        # 5. Scratch agent not archived -> fail
        unarchived = self._good_receipt()
        unarchived["cleanup"][0]["agent_archived"] = False
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=unarchived)), "--host", "vps-hub", "--paseo-cli", str(fake_paseo), "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("not archived", err)

        # 6. Case d undelivered -> fail
        undeliv = self._good_receipt()
        undeliv["cases"][3]["delivered"] = False
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=undeliv)), "--host", "vps-hub", "--paseo-cli", str(fake_paseo), "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("case 'd' not delivered", err)

        # 7. Stale finished_at -> fail
        stale = self._good_receipt()
        stale["started_at"] = "2020-01-01T00:00:00Z"
        stale["finished_at"] = "2020-01-01T00:01:00Z"
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=stale)), "--host", "vps-hub", "--paseo-cli", str(fake_paseo), "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("freshness", err)

        # 8. Non-zero exit -> fail
        rc, _, err = self._run_cli(["--ade-uparrow-smoke", str(self._make_smoke_cli(receipt=self._good_receipt(), rc=1)), "--host", "vps-hub", "--paseo-cli", str(fake_paseo), "--out", str(self.out)])
        self.assertNotEqual(rc, 0)
        self.assertIn("exited 1", err)


if __name__ == "__main__":
    unittest.main()
