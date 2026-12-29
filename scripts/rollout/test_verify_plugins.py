#!/usr/bin/env python3
"""Offline unit tests for verify_plugins.py using realistic Paseo CLI JSON shapes."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import subprocess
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
        self.out = self.tmp / "plugin-inventory-after.json"
        self.env_log = self.tmp / "shim-env.json"

        # Git-installed vitals checkout with real paseo-plugin.json / package.json
        self.vitals_dir = self.tmp / "installed-vitals"
        self.vitals_dir.mkdir()
        (self.vitals_dir / "paseo-plugin.json").write_text(
            json.dumps({"id": "vitals", "version": "1.3.1"}),
            encoding="utf-8",
        )

        # Directory plugin backed by a real clean git repo
        self.dir_plugin = self.tmp / "ade-claim"
        self.dir_plugin.mkdir()
        (self.dir_plugin / "paseo-plugin.json").write_text(
            json.dumps({"id": "ade-claim", "version": "0.4.0"}),
            encoding="utf-8",
        )
        (self.dir_plugin / "index.server.ts").write_text("export default {};\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.dir_plugin), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.dir_plugin), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.dir_plugin), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(self.dir_plugin), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.dir_plugin), "commit", "-q", "-m", "init"], check=True)
        self.dir_git_head = subprocess.run(
            ["git", "-C", str(self.dir_plugin), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.dir_snap_sha = vp.compute_directory_snapshot_sha256(self.dir_plugin)

        self.owner_pins_file = self.tmp / "owner-pins.json"
        self.owner_pins_file.write_text(
            json.dumps({
                "plugins": {
                    "ade-claim": {
                        "path": str(self.dir_plugin),
                        "manifest_version": "0.4.0",
                        "git_head": self.dir_git_head,
                        "snapshot_sha256": self.dir_snap_sha,
                    }
                }
            }),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_shim(
        self,
        *,
        ls_out: str,
        check_out: str,
        server_id: str = "srv_Tx7RCZhoP1fs",
        ls_rc: int = 0,
        check_rc: int = 0,
        status_rc: int = 0,
        name: str = "fake-paseo",
    ) -> Path:
        status_out = json.dumps({
            "localDaemon": "running",
            "connectedDaemon": "reachable",
            "serverId": server_id,
            "home": str(self.home),
            "pid": 4242,
        })
        shim = self.tmp / name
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
if args[:2] == ["daemon", "status"]:
    sys.stdout.write({status_out!r})
    raise SystemExit({status_rc})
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

    def _real_git_vitals_ls(self, commit_sha: str = "a" * 40) -> dict:
        return {
            "id": "vitals",
            "status": "running",
            "enabled": True,
            "required": False,
            "path": str(self.vitals_dir),
            "source": "git",
            "remote": "https://github.com/frdminc/paseo-plugin-vitals.git",
            "commit": commit_sha,
            "installation": {
                "identity": {"kind": "git", "remote": "https://github.com/frdminc/paseo-plugin-vitals.git"},
                "currentRevision": commit_sha,
            },
        }

    def _real_dir_plugin_ls(self) -> dict:
        return {
            "id": "ade-claim",
            "status": "running",
            "enabled": True,
            "required": False,
            "path": str(self.dir_plugin),
            "source": "directory",
            "installation": {"identity": {"kind": "directory", "path": str(self.dir_plugin)}},
        }

    def test_pass_git_vitals_commit_sha_with_manifest_version_and_pinned_directory(self) -> None:
        commit_sha = "1234567890abcdef1234567890abcdef12345678"
        ls_payload = [self._real_git_vitals_ls(commit_sha), self._real_dir_plugin_ls()]
        check_payload = [
            {"id": "vitals", "outcome": "current", "current": {"currentRevision": commit_sha}},
            {"id": "ade-claim", "outcome": "local"},
        ]
        (self.home / "paseo.pid").write_text(
            json.dumps({"pid": 4242, "serverId": "srv_Tx7RCZhoP1fs", "listen": "127.0.0.1:6767"}),
            encoding="utf-8",
        )
        shim = self._make_shim(ls_out=json.dumps(ls_payload), check_out=json.dumps(check_payload))

        with mock.patch.dict(os.environ, {"PASEO_HOST": "wrong-host", "PASEO_AGENT_ID": "leaked-agent"}):
            rc, out, err = self._run_cli([
                "--paseo-cli", str(shim),
                "--paseo-home", str(self.home),
                "--host", "mac",
                "--owner-pins", str(self.owner_pins_file),
                "--out", str(self.out),
            ])
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o600)
        receipt = json.loads(out)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["server_id"], "srv_Tx7RCZhoP1fs")
        vitals = next(p for p in receipt["plugins"] if p["id"] == "vitals")
        self.assertEqual(vitals["revision"], commit_sha)
        self.assertEqual(vitals["version"], "1.3.1")
        seen_env = json.loads(self.env_log.read_text(encoding="utf-8"))
        self.assertEqual(seen_env["PASEO_HOME"], str(self.home))
        self.assertIsNone(seen_env["PASEO_HOST"])
        self.assertIsNone(seen_env["PASEO_AGENT_ID"])

    def test_git_vitals_fails_when_manifest_version_old_or_missing(self) -> None:
        commit_sha = "abcdef1234567890abcdef1234567890abcdef12"
        ls_payload = [self._real_git_vitals_ls(commit_sha)]
        check_payload = [{"id": "vitals", "outcome": "current", "current": {"currentRevision": commit_sha}}]
        shim = self._make_shim(ls_out=json.dumps(ls_payload), check_out=json.dumps(check_payload))

        # 1.3.0 < 1.3.1 -> fail
        (self.vitals_dir / "paseo-plugin.json").write_text(
            json.dumps({"id": "vitals", "version": "1.3.0"}), encoding="utf-8"
        )
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim), "--paseo-home", str(self.home), "--host", "mac", "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("below minimum", err)

        # SemVer prerelease 1.3.1-rc.1 < 1.3.1 -> fail; 1.3.2 -> pass
        (self.vitals_dir / "paseo-plugin.json").write_text(
            json.dumps({"id": "vitals", "version": "1.3.1-rc.1"}), encoding="utf-8"
        )
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim), "--paseo-home", str(self.home), "--host", "mac", "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("below minimum", err)

        (self.vitals_dir / "paseo-plugin.json").write_text(
            json.dumps({"id": "vitals", "version": "1.3.2"}), encoding="utf-8"
        )
        rc, out, err = self._run_cli([
            "--paseo-cli", str(shim), "--paseo-home", str(self.home), "--host", "mac", "--out", str(self.out),
        ])
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["supervisor_pid"], 4242)

        # Missing version (only commit SHA in revision) -> fail (never treat commit SHA as semver)
        (self.vitals_dir / "paseo-plugin.json").write_text(json.dumps({"id": "vitals"}), encoding="utf-8")
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim), "--paseo-home", str(self.home), "--host", "mac", "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("no authoritative semantic version", err)

    def test_directory_plugin_fails_unpinned_dirty_wrong_head_or_wrong_manifest_version(self) -> None:
        ls_payload = [self._real_dir_plugin_ls()]
        check_payload = [{"id": "ade-claim", "outcome": "local"}]
        shim = self._make_shim(
            ls_out=json.dumps(ls_payload),
            check_out=json.dumps(check_payload),
            server_id="srv_N-kMZYxz7uv1",
        )

        # 1. Missing --owner-pins -> fail
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim), "--paseo-home", str(self.home), "--host", "vps-hub", "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("requires --owner-pins", err)

        # 2. Wrong manifest version -> fail
        bad_pins = self.tmp / "bad-ver-pins.json"
        bad_pins.write_text(json.dumps({
            "ade-claim": {"path": str(self.dir_plugin), "manifest_version": "0.5.0", "git_head": self.dir_git_head}
        }), encoding="utf-8")
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(bad_pins), "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("manifest version", err)

        # 3. Wrong git HEAD -> fail
        bad_head_pins = self.tmp / "bad-head-pins.json"
        bad_head_pins.write_text(json.dumps({
            "ade-claim": {"path": str(self.dir_plugin), "manifest_version": "0.4.0", "git_head": "f" * 40}
        }), encoding="utf-8")
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(bad_head_pins), "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("git HEAD", err)

        # 4. Dirty working tree -> fail
        (self.dir_plugin / "untracked.txt").write_text("dirty\n", encoding="utf-8")
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file), "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("dirty", err)
        (self.dir_plugin / "untracked.txt").unlink()

    def test_fails_on_wrong_server_id_disabled_error_and_missing_cli(self) -> None:
        # Missing CLI
        rc, _, err = self._run_cli([
            "--paseo-cli", str(self.tmp / "missing-paseo"),
            "--paseo-home", str(self.home), "--host", "vps-hub", "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("missing or not executable", err)

        # Wrong daemon serverId for host
        ls_payload = [{"id": "alpha", "status": "running", "enabled": True, "path": str(self.vitals_dir),
                       "npm": {"packageName": "alpha", "requestedSpec": "^1.0.0", "version": "1.0.0", "integrity": "sha512-x"}}]
        check_payload = [{"id": "alpha", "outcome": "current", "current": {"currentRevision": "1.0.0"}}]
        shim = self._make_shim(ls_out=json.dumps(ls_payload), check_out=json.dumps(check_payload), server_id="srv_WRONG")
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim), "--paseo-home", str(self.home), "--host", "vps-hub", "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("srv_WRONG", err)

        # Disabled plugin check error -> fail (never downgraded to warning)
        ls_dis = [{"id": "disabled-one", "status": "disabled", "enabled": False, "path": str(self.dir_plugin)}]
        chk_dis = [{"id": "disabled-one", "outcome": "error", "error": "upstream registry unreachable"}]
        shim_dis = self._make_shim(
            ls_out=json.dumps(ls_dis), check_out=json.dumps(chk_dis), server_id="srv_N-kMZYxz7uv1"
        )
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim_dis), "--paseo-home", str(self.home), "--host", "vps-hub", "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("upstream registry unreachable", err)

    def _make_fleet_cli(self, *, receipt: dict | str, rc: int = 0) -> Path:
        cli = self.tmp / "fake-ade-paseo-plugins"
        payload = receipt if isinstance(receipt, str) else json.dumps(receipt)
        fleet_env_log = self.tmp / "fleet-env.json"
        script = f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
Path({str(fleet_env_log)!r}).write_text(json.dumps({{
    "argv": sys.argv[1:],
    "PASEO_HOME": os.environ.get("PASEO_HOME"),
    "PASEO_HOST": os.environ.get("PASEO_HOST"),
    "PASEO_AGENT_ID": os.environ.get("PASEO_AGENT_ID"),
    "PATH": os.environ.get("PATH", ""),
}}))
sys.stdout.write({payload!r})
raise SystemExit({rc})
"""
        cli.write_text(script, encoding="utf-8")
        cli.chmod(0o755)
        return cli

    def test_fleet_manifest_verification_and_fork_pin_enforcement(self) -> None:
        import datetime as dt
        import hashlib

        manifest = self.tmp / "paseo-plugins.toml"
        manifest_bytes = b'schema = 1\n[[plugin]]\nid = "better-paseo"\n'
        manifest.write_bytes(manifest_bytes)
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        plugins_dir = self.home / "plugins"
        plugins_dir.mkdir(parents=True, exist_ok=True)
        sources_file = plugins_dir / "sources.json"
        sources_file.write_text(
            json.dumps({
                "better-paseo": {
                    "kind": "git",
                    "remote": "https://github.com/frdminc/better-paseo.git",
                    "ref": "main",
                    "commit": "a" * 40,
                    "pinned": True,
                }
            }),
            encoding="utf-8",
        )

        ls_ok = [
            {
                "id": "better-paseo",
                "status": "running",
                "enabled": True,
                "path": str(self.vitals_dir),
                "installation": {
                    "identity": {
                        "kind": "git",
                        "remote": "https://github.com/frdminc/better-paseo.git",
                        "pluginPath": ".",
                        "pinned": True,
                    },
                    "currentRevision": "a" * 40,
                },
            },
            {
                "id": "ade-claim",
                "status": "running",
                "enabled": True,
                "path": str(self.dir_plugin),
                "installation": {
                    "identity": {"kind": "directory", "path": str(self.dir_plugin)},
                },
            },
        ]
        chk_ok = [
            {"id": "better-paseo", "outcome": "current", "current": {"currentRevision": "a" * 40}},
            {"id": "ade-claim", "outcome": "local"},
        ]
        paseo_shim = self._make_shim(ls_out=json.dumps(ls_ok), check_out=json.dumps(chk_ok), server_id="srv_N-kMZYxz7uv1")

        def make_receipt(**overrides):
            base = {
                "schema": "ade.paseo-plugins.receipt/v1",
                "mode": "verify",
                "host": "vps-hub",
                "paseo_home": str(self.home),
                "manifest_path": str(manifest),
                "manifest_sha256": manifest_sha,
                "generated_at": now_iso,
                "ok": True,
                "restart_required": False,
                "plugins": [
                    {
                        "id": "better-paseo",
                        "kind": "owned",
                        "in_scope": True,
                        "expected": {"source": "git", "url": "https://github.com/frdminc/better-paseo.git", "ref": "main", "path": ".", "enabled": True},
                        "actual": {"installed": True, "enabled": True, "status": "ok", "source": "git", "url": "https://github.com/frdminc/better-paseo.git", "ref": "main", "commit": "a" * 40, "registry": None},
                        "state": "ok",
                        "action": "none",
                        "detail": "",
                    },
                    {
                        "id": "ade-claim",
                        "kind": "owned",
                        "in_scope": True,
                        "expected": {"source": "directory", "path": str(self.dir_plugin), "enabled": True},
                        "actual": {"installed": True, "enabled": True, "status": "ok", "source": "directory", "registry": None},
                        "state": "ok",
                        "action": "none",
                        "detail": "",
                    },
                ],
                "summary": {"ok": 2, "drift": 0, "failed": 0, "out_of_scope": 0},
            }
            base.update(overrides)
            return base

        fleet_cli = self._make_fleet_cli(receipt=make_receipt())

        # 1. Passing pinned fork + directory owned verification, exact argv, --require-commit/--require-remote, and scrubbed env
        rc, out, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--require-pinned-forks",
            "--require-commit", f"better-paseo={'a' * 40}",
            "--require-remote", "better-paseo=https://github.com/frdminc/better-paseo.git",
            "--out", str(self.out),
        ])
        self.assertEqual(rc, 0, msg=err)
        parsed = json.loads(out)
        self.assertEqual(parsed["required_plugin_commits"], {"better-paseo": "a" * 40})
        self.assertEqual(parsed["required_plugin_remotes"], {"better-paseo": "https://github.com/frdminc/better-paseo.git"})

        # 1b. Wrong commit / wrong remote on otherwise healthy pinned plugin -> fail closed
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--require-pinned-forks",
            "--require-commit", f"better-paseo={'b' * 40}",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("required commit", err)

        # 1c. R2-M2: ls vs check revision disagreement fails closed
        chk_mismatch = [
            {"id": "better-paseo", "outcome": "current", "current": {"currentRevision": "c" * 40}},
            {"id": "ade-claim", "outcome": "local"},
        ]
        shim_mismatch = self._make_shim(
            ls_out=json.dumps(ls_ok),
            check_out=json.dumps(chk_mismatch),
            server_id="srv_N-kMZYxz7uv1",
            name="fake-paseo-mismatch",
        )
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim_mismatch), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--require-pinned-forks",
            "--require-commit", f"better-paseo={'a' * 40}",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("live revision mismatch", err)

        # 1d. R3-H1: production managed-source.ts schema omits commit/currentRevision/revision and PASSES;
        # conflicting legacy commit, wrong kind, missing remote, wrong hex ref, pinned+registry, and missing entry FAIL.
        sources_file.write_text(
            json.dumps({
                "better-paseo": {
                    "kind": "git",
                    "remote": "https://github.com/frdminc/better-paseo.git",
                    "pinned": True,
                }
            }),
            encoding="utf-8",
        )
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--require-pinned-forks",
            "--require-commit", f"better-paseo={'a' * 40}",
            "--require-remote", "better-paseo=https://github.com/frdminc/better-paseo.git",
            "--out", str(self.out),
        ])
        self.assertEqual(rc, 0, msg=f"production sources.json without commit must pass: {err}")

        # 1d-ii. Conflicting legacy commit in sources.json fails closed
        sources_file.write_text(
            json.dumps({
                "better-paseo": {
                    "kind": "git",
                    "remote": "https://github.com/frdminc/better-paseo.git",
                    "commit": "f" * 40,
                    "pinned": True,
                }
            }),
            encoding="utf-8",
        )
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--require-pinned-forks",
            "--require-commit", f"better-paseo={'a' * 40}",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("sources.json commit", err)

        # 1d-iii. Conflicting update --check currentCommit fails closed
        chk_bad_commit = [
            {"id": "better-paseo", "outcome": "current", "currentCommit": "c" * 40},
            {"id": "ade-claim", "outcome": "local"},
        ]
        shim_bad_cc = self._make_shim(
            ls_out=json.dumps(ls_ok),
            check_out=json.dumps(chk_bad_commit),
            server_id="srv_N-kMZYxz7uv1",
            name="fake-paseo-bad-cc",
        )
        sources_file.write_text(
            json.dumps({
                "better-paseo": {
                    "kind": "git",
                    "remote": "https://github.com/frdminc/better-paseo.git",
                    "ref": "main",
                    "pinned": True,
                }
            }),
            encoding="utf-8",
        )
        rc, _, err = self._run_cli([
            "--paseo-cli", str(shim_bad_cc), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--require-pinned-forks",
            "--require-commit", f"better-paseo={'a' * 40}",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("live revision mismatch", err)

        # 1d-iv. Wrong 40-hex ref in sources.json fails closed
        sources_file.write_text(
            json.dumps({
                "better-paseo": {
                    "kind": "git",
                    "remote": "https://github.com/frdminc/better-paseo.git",
                    "ref": "9" * 40,
                    "pinned": True,
                }
            }),
            encoding="utf-8",
        )
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--require-pinned-forks",
            "--require-commit", f"better-paseo={'a' * 40}",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("sources.json ref", err)

        # 1d-v. Missing sources.json entry fails closed (both fleet pinned check & required commit check)
        sources_file.write_text("{}", encoding="utf-8")
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--require-pinned-forks",
            "--require-commit", f"better-paseo={'a' * 40}",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("sources.json", err)

        # Restore production schema (no commit field) for remaining checks
        sources_file.write_text(
            json.dumps({
                "better-paseo": {
                    "kind": "git",
                    "remote": "https://github.com/frdminc/better-paseo.git",
                    "ref": "a" * 40,
                    "pinned": True,
                }
            }),
            encoding="utf-8",
        )

        # 1e. R2-M2: pinned rollout manifest docs/rollout/paseo-plugins-fork15.toml pins exact commits
        import tomllib
        pinned_manifest = Path(__file__).resolve().parents[2] / "docs" / "rollout" / "paseo-plugins-fork15.toml"
        pdata = tomllib.loads(pinned_manifest.read_text(encoding="utf-8"))
        by_pid = {p["id"]: p for p in pdata["plugin"]}
        self.assertEqual(by_pid["transcript-search"]["ref"], "5ccdd7d1347efe75125eec76d05f59579cd0f45e")
        self.assertTrue(by_pid["transcript-search"]["fork"])
        self.assertEqual(by_pid["go-to-session"]["ref"], "093244cd01c65525a8f3c820101b8aa3d324fb25")
        self.assertFalse(by_pid["go-to-session"]["fork"])

        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--require-pinned-forks",
            "--require-remote", "better-paseo=https://github.com/other/better-paseo.git",
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("live remote", err)
        self.assertEqual(parsed["fleet_plugins"]["manifest_sha256"], manifest_sha)
        self.assertEqual(parsed["fleet_plugins"]["pinned_forks_verified"], ["better-paseo"])
        self.assertEqual(parsed["fleet_plugins"]["directory_owned_verified"], ["ade-claim"])
        logged = json.loads((self.tmp / "fleet-env.json").read_text(encoding="utf-8"))
        self.assertEqual(
            logged["argv"],
            ["verify", "--manifest", str(manifest), "--paseo-home", str(self.home), "--host", "vps-hub", "--json"],
        )
        self.assertEqual(logged["PASEO_HOME"], str(self.home))
        self.assertIsNone(logged["PASEO_HOST"])
        self.assertIsNone(logged["PASEO_AGENT_ID"])
        self.assertTrue(logged["PATH"].startswith(str(paseo_shim.resolve().parent)))

        # 2. Flag pairing errors
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--fleet-manifest", str(manifest), "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("must be passed together", err)

        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--require-pinned-forks", "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("requires --fleet-manifest", err)

        # 3. Crafted/stale receipt failures (exit 0)
        for label, bad_receipt, needle in [
            ("wrong_schema", make_receipt(schema="bad/v0"), "receipt schema"),
            ("wrong_mode", make_receipt(mode="reconcile"), "receipt mode"),
            ("ok_false", make_receipt(ok=False), "reported ok=False"),
            ("restart_required", make_receipt(restart_required=True), "restart_required"),
            ("wrong_host", make_receipt(host="mac"), "receipt host"),
            ("empty_home", make_receipt(paseo_home=""), "paseo_home"),
            ("wrong_sha", make_receipt(manifest_sha256="0" * 64), "manifest_sha256"),
            ("stale_ts", make_receipt(generated_at="2020-01-01T00:00:00Z"), "freshness"),
            ("pin_capable_false", make_receipt(pin_capable=False), "pin_capable=False"),
            ("unknown_ref", make_receipt(plugins=[{**make_receipt()["plugins"][0], "state": "unknown_ref"}, make_receipt()["plugins"][1]]), "unknown_ref"),
            ("row_unpinned", make_receipt(plugins=[{**make_receipt()["plugins"][0], "pinned": False}, make_receipt()["plugins"][1]]), "has pinned=False"),
            ("bool_drift", make_receipt(summary={"ok": 2, "drift": False, "failed": 0, "out_of_scope": 0}), "non-negative int"),
            ("count_mismatch", make_receipt(summary={"ok": 1, "drift": 0, "failed": 0, "out_of_scope": 0}), "summary.ok"),
            ("non_bool_in_scope", make_receipt(plugins=[{**make_receipt()["plugins"][0], "in_scope": "true"}, make_receipt()["plugins"][1]]), "non-boolean in_scope"),
            ("duplicate_id", make_receipt(plugins=[make_receipt()["plugins"][0], make_receipt()["plugins"][0]]), "duplicate plugin id"),
            ("drift_state", make_receipt(plugins=[{**make_receipt()["plugins"][0], "state": "upstream_binding"}, make_receipt()["plugins"][1]]), "upstream_binding"),
            ("actual_registry", make_receipt(plugins=[{**make_receipt()["plugins"][0], "actual": {**make_receipt()["plugins"][0]["actual"], "registry": {"id": "up/bp"}}}, make_receipt()["plugins"][1]]), "forbidden upstream registry binding"),
        ]:
            rc, _, err = self._run_cli([
                "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
                "--owner-pins", str(self.owner_pins_file),
                "--ade-paseo-plugins", str(self._make_fleet_cli(receipt=bad_receipt)), "--fleet-manifest", str(manifest),
                "--require-pinned-forks", "--out", str(self.out),
            ])
            self.assertNotEqual(rc, 0, msg=f"{label} unexpectedly passed")
            self.assertIn(needle, err, msg=f"{label} error {err!r} missing {needle!r}")

        # 4. Missing pinned=true in sources.json -> fail closed
        sources_file.write_text(
            json.dumps({"better-paseo": {"kind": "git", "remote": "https://github.com/frdminc/better-paseo.git"}}),
            encoding="utf-8",
        )
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--require-pinned-forks", "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("missing pinned=true", err)

        # 5. Corrupt non-dict entry in sources.json -> fail closed
        sources_file.write_text(json.dumps({"better-paseo": None}), encoding="utf-8")
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("must be a JSON object", err)

        # 6. Dangling symlink at sources.json -> fail closed
        sources_file.unlink()
        sources_file.symlink_to(self.tmp / "nonexistent-target.json")
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("must not be a symlink", err)
        sources_file.unlink()

        # 7. Upstream registry binding in sources.json -> fail closed even without --require-pinned-forks
        sources_file.write_text(
            json.dumps({
                "better-paseo": {
                    "kind": "git",
                    "remote": "https://github.com/frdminc/better-paseo.git",
                    "pinned": True,
                    "registry": {"url": "https://plugins.paseo.sh", "id": "roundreddot/better-paseo"},
                }
            }),
            encoding="utf-8",
        )
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(fleet_cli), "--fleet-manifest", str(manifest),
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("forbidden upstream registry binding", err)

        # 8. Non-zero exit from ade-paseo-plugins -> fail closed
        bad_cli = self._make_fleet_cli(receipt=make_receipt(ok=False, summary={"ok": 0, "drift": 2, "failed": 0, "out_of_scope": 0}), rc=1)
        rc, _, err = self._run_cli([
            "--paseo-cli", str(paseo_shim), "--paseo-home", str(self.home), "--host", "vps-hub",
            "--owner-pins", str(self.owner_pins_file),
            "--ade-paseo-plugins", str(bad_cli), "--fleet-manifest", str(manifest),
            "--out", str(self.out),
        ])
        self.assertNotEqual(rc, 0)
        self.assertIn("exited 1", err)


if __name__ == "__main__":
    unittest.main()
