#!/usr/bin/env python3
"""Offline unit tests for verify_plugins.py using fake Paseo CLI shims."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_plugins as vp  # noqa: E402


class VerifyPluginsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "paseo-home"
        self.home.mkdir()
        self.local_plugin_dir = self.tmp / "local-plugin"
        self.local_plugin_dir.mkdir()
        self.out = self.tmp / "plugin-inventory-after.json"
        self.env_log = self.tmp / "shim-env.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_shim(self, *, ls_out: str, check_out: str, ls_rc: int = 0, check_rc: int = 0) -> Path:
        shim = self.tmp / "fake-paseo"
        script = f"""#!{sys.executable}
import json, os, sys
from pathlib import Path

Path({str(self.env_log)!r}).write_text(json.dumps({{
    "PASEO_HOME": os.environ.get("PASEO_HOME"),
    "PASEO_HOST": os.environ.get("PASEO_HOST"),
    "PASEO_AGENT_ID": os.environ.get("PASEO_AGENT_ID"),
    "argv": sys.argv[1:],
}}))

args = sys.argv[1:]
if args[:2] == ["plugin", "ls"]:
    sys.stdout.write({ls_out!r})
    raise SystemExit({ls_rc})
if args[:2] == ["plugin", "update"]:
    sys.stdout.write({check_out!r})
    raise SystemExit({check_rc})
sys.stderr.write("unexpected args: " + repr(args))
raise SystemExit(2)
"""
        shim.write_text(script, encoding="utf-8")
        shim.chmod(0o755)
        return shim

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = vp.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_pass_on_mac_with_vitals_131_and_scrubbed_env(self) -> None:
        ls_payload = [
            {
                "id": "vitals",
                "status": "running",
                "enabled": True,
                "path": str(self.tmp / "vitals"),
                "installation": {"currentRevision": "1.3.1"},
            },
            {
                "id": "ade-claim",
                "status": "running",
                "enabled": True,
                "path": str(self.local_plugin_dir),
            },
        ]
        check_payload = [
            {"id": "vitals", "outcome": "current", "current": {"currentRevision": "1.3.1"}},
            {"id": "ade-claim", "outcome": "local"},
        ]
        shim = self._make_shim(ls_out=json.dumps(ls_payload), check_out=json.dumps(check_payload))

        with mock.patch.dict(os.environ, {"PASEO_HOST": "wrong-host", "PASEO_AGENT_ID": "leaked-agent"}):
            rc, out, err = self._run_cli([
                "--paseo-cli", str(shim),
                "--paseo-home", str(self.home),
                "--host", "mac",
                "--out", str(self.out),
            ])
        self.assertEqual(rc, 0, err)
        self.assertTrue(self.out.is_file())
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o600)
        receipt = json.loads(out)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["status"], "PASS")
        self.assertEqual(receipt["required_plugins"], {"vitals": "1.3.1"})
        seen_env = json.loads(self.env_log.read_text(encoding="utf-8"))
        self.assertEqual(seen_env["PASEO_HOME"], str(self.home))
        self.assertIsNone(seen_env["PASEO_HOST"])
        self.assertIsNone(seen_env["PASEO_AGENT_ID"])

    def test_fails_on_missing_cli_and_nonzero_exit(self) -> None:
        rc, _, err = self._run_cli([
            "--paseo-cli", str(self.tmp / "missing-paseo"),
            "--paseo-home", str(self.home),
            "--host", "vps-hub",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("missing or not executable", err)
        self.assertFalse(self.out.exists())

        shim = self._make_shim(ls_out="", check_out="[]", ls_rc=1)
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim),
            "--paseo-home", str(self.home),
            "--host", "vps-hub",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("exited 1", err)

    def test_fails_on_empty_or_corrupt_inventory(self) -> None:
        for bad_ls, msg in (("[]", "empty"), ("{not-json", "invalid JSON")):
            with self.subTest(bad_ls=bad_ls):
                shim = self._make_shim(ls_out=bad_ls, check_out="[]")
                rc, _, err = self._run_cli([
                    "--paseo-cli", str(shim),
                    "--paseo-home", str(self.home),
                    "--host", "vps-hub",
                    "--out", str(self.out),
                ])
                self.assertNotEqual(rc, 0)
                self.assertIn(msg, err)

    def test_fails_on_disabled_plugin_check_error(self) -> None:
        ls_payload = [
            {"id": "disabled-one", "status": "disabled", "enabled": False, "path": str(self.local_plugin_dir)},
        ]
        check_payload = [
            {"id": "disabled-one", "outcome": "error", "error": "upstream registry unreachable"},
        ]
        shim = self._make_shim(ls_out=json.dumps(ls_payload), check_out=json.dumps(check_payload))
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim),
            "--paseo-home", str(self.home),
            "--host", "vps-hub",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("disabled-one", err)
        self.assertIn("upstream registry unreachable", err)
        self.assertFalse(self.out.exists())

    def test_fails_on_stale_plugin_revision(self) -> None:
        ls_payload = [
            {"id": "alpha", "status": "running", "enabled": True, "installation": {"currentRevision": "1.0.0"}},
        ]
        check_payload = [
            {
                "id": "alpha",
                "outcome": "update",
                "current": {"currentRevision": "1.0.0"},
                "target": {"kind": "npm", "version": "1.1.0"},
            },
        ]
        shim = self._make_shim(ls_out=json.dumps(ls_payload), check_out=json.dumps(check_payload))
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim),
            "--paseo-home", str(self.home),
            "--host", "dann",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("stale", err)

    def test_mac_fails_when_vitals_missing_too_old_or_not_current(self) -> None:
        cases = [
            (
                "missing vitals",
                [{"id": "other", "status": "running", "enabled": True, "installation": {"currentRevision": "2.0.0"}}],
                [{"id": "other", "outcome": "current", "current": {"currentRevision": "2.0.0"}}],
                "vitals",
            ),
            (
                "vitals 1.3.0 < 1.3.1",
                [{"id": "vitals", "status": "running", "enabled": True, "installation": {"currentRevision": "1.3.0"}}],
                [{"id": "vitals", "outcome": "current", "current": {"currentRevision": "1.3.0"}}],
                "below minimum",
            ),
            (
                "vitals installed-newer instead of current",
                [{"id": "vitals", "status": "running", "enabled": True, "installation": {"currentRevision": "1.3.2"}}],
                [{"id": "vitals", "outcome": "installed-newer", "current": {"currentRevision": "1.3.2"}}],
                "expected 'current'",
            ),
        ]
        for label, ls_p, chk_p, expected_err in cases:
            with self.subTest(case=label):
                shim = self._make_shim(ls_out=json.dumps(ls_p), check_out=json.dumps(chk_p))
                rc, _, err = self._run_cli([
                    "--paseo-cli", str(shim),
                    "--paseo-home", str(self.home),
                    "--host", "mac",
                    "--out", str(self.out),
                ])
                self.assertNotEqual(rc, 0)
                self.assertIn(expected_err, err)
                self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
