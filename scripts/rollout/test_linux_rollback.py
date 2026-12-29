#!/usr/bin/env python3
"""Offline unit tests for linux_rollback.py and nix_timer_hold.sh."""
from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_promote as lp  # noqa: E402
import linux_rollback as lr  # noqa: E402
import mac_canary_receipt as mcr  # noqa: E402


class LinuxRollbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.repo = self.tmp / "paseo-repo"
        (self.repo / ".ade").mkdir(parents=True)
        (self.repo / "docs" / "rollout").mkdir(parents=True)
        (self.repo / "scripts" / "rollout").mkdir(parents=True)
        (self.repo / ".ade" / "rollout.toml").write_text("schema = 1\n", encoding="utf-8")
        (self.repo / "docs" / "rollout" / "RUNBOOK.md").write_text("# rb\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "linux_rollback.py").write_text("# ok\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "nix_timer_hold.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "cs.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "linux_promote.py").write_text("# ok\n", encoding="utf-8")

        self.bare = self.tmp / "remote.git"
        subprocess.run(["git", "init", "--bare", "-q", str(self.bare)], check=True)
        self.deploy = self.tmp / "site-djbclark"
        self.deploy.mkdir()
        subprocess.run(["git", "-C", str(self.deploy), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "remote", "add", "origin", str(self.bare)], check=True)
        (self.deploy / "flake.nix").write_text("{ v = 0; }\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.deploy), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "commit", "-q", "-m", "v0"], check=True)
        self.prev_sha = subprocess.run(
            ["git", "-C", str(self.deploy), "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
        ).stdout.strip()
        (self.deploy / "flake.nix").write_text("{ v = 1; }\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.deploy), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "commit", "-q", "-m", "v1"], check=True)
        self.promoted_sha = subprocess.run(
            ["git", "-C", str(self.deploy), "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
        ).stdout.strip()
        subprocess.run(
            ["git", "-C", str(self.deploy), "push", "-q", "origin", f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )

        self.run_dir = self.tmp / "run"
        self.run_dir.mkdir(mode=0o700)
        self.km = self.tmp / "kit-manifest.json"
        mcr.build_kit_manifest(repo_root=self.repo, out_path=self.km)
        self.now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.rollout_id = "paseo-v0.21.1-fork15-linux"
        self.pre_file = self.run_dir / "pre-promote-deploy-sha.json"
        mcr._write_json_with_sidecar(self.pre_file, {
            "schema": 1,
            "host": "vps-hub",
            "rollout_id": self.rollout_id,
            "deploy_remote": "origin",
            "deploy_remote_url": str(self.bare),
            "deploy_branch": "deploy-vps-hub",
            "previous_deploy_sha": self.prev_sha,
            "target_sha": self.promoted_sha,
            "recorded_at": mcr._format_utc(self.now),
        })
        self.home = self.tmp / "paseo-home"
        self.home.mkdir()
        (self.home / "paseo.pid").write_text(
            json.dumps({"pid": 1111, "serverId": "srv_N-kMZYxz7uv1"}), encoding="utf-8"
        )
        import hashlib
        (self.home / "config.json").write_text('{"relay":{"enabled":true}}\n', encoding="utf-8")
        (self.home / "server-id").write_text("srv_N-kMZYxz7uv1\n", encoding="utf-8")
        self.cfg_sha = hashlib.sha256((self.home / "config.json").read_bytes()).hexdigest()
        self.sid_sha = hashlib.sha256((self.home / "server-id").read_bytes()).hexdigest()
        conn = sqlite3.connect(str(self.home / "paseo.db"))
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        conn.commit()
        conn.close()
        self.ctrl_dir = self.tmp / "auth-ctrl"
        self.ctrl_dir.mkdir(mode=0o700)
        self.ctrl_state = self.ctrl_dir / "control_state.json"
        mcr._write_json_with_sidecar(self.ctrl_state, {
            "schema": 1, "generation": 1, "rollout_id": self.rollout_id,
            "status": "ADMITTED", "revoked": False, "updated_at": mcr._format_utc(self.now),
            "admitted_hosts": ["vps-hub"], "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": None, "grants": {}, "in_flight": {}, "completed_operations": [],
        })
        self.unit_script = self.tmp / "nixos-upgrade-start"
        self.unit_script.write_text(
            f"#!/bin/sh\nnixos-rebuild switch --flake 'git+file://{self.bare}?ref=deploy-vps-hub#vps-hub'\n",
            encoding="utf-8",
        )
        self.cli = self.tmp / "fake-paseo"
        self.cli.write_text("#!/bin/sh\n", encoding="utf-8")
        self.cli.chmod(0o755)
        self.baseline = self.run_dir / "linux-baseline.json"
        mcr._write_json_with_sidecar(self.baseline, {
            "schema": 1,
            "observed_at": mcr._format_utc(self.now),
            "host": "vps-hub",
            "paseo_home": str(self.home.resolve()),
            "configuration_revision": self.prev_sha,
            "server_id": "srv_N-kMZYxz7uv1",
            "supervisor_pid": 1111,
            "daemon_version": "0.21.1",
            "fork_build": "djbclark fork 13",
            "features": {},
            "service_user": "djbclark",
            "service_main_pid": 1111,
            "relay": {"present": False},
            "identity_file_hashes": {"config.json": self.cfg_sha, "server-id": self.sid_sha},
            "sqlite_quick_check": {"paseo.db": "ok"},
            "agent_count": 1,
            "agent_ids": ["agt_1"],
        })
        self.valid_dropin = "[Timer]\nOnCalendar=\nPersistent=false\n"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_approval(self, target_sha: str) -> Path:
        p = self.run_dir / f"rb-approval-{target_sha[:8]}.json"
        mcr.issue_approval_receipt(
            out_path=p,
            question_card_id="qc-rb-1",
            issued_by="mac-lead",
            host="vps-hub",
            deploy_remote_url=str(self.bare),
            deploy_branch="deploy-vps-hub",
            target_sha=target_sha,
            previous_deploy_sha=self.prev_sha,
            rollout_id=self.rollout_id,
            action="rollback",
            now=self.now,
        )
        return p

    def _runner(
        self,
        *,
        calls: list[str],
        fail_label: str | None = None,
        svc_state: str = "ActiveState=inactive\nSubState=dead\nLoadState=loaded\nInvocationID=inv0\n",
        rev_seq: list[str] | None = None,
        restored_timer: str | None = None,
        quiesce_exc: BaseException | None = None,
    ):
        revs = list(rev_seq or [self.promoted_sha, self.prev_sha])
        good_restored = restored_timer or (
            "LoadState=loaded\nActiveState=active\nSubState=waiting\nUnitFileState=enabled\n"
            "DropInPaths=\nTimersCalendar={ OnCalendar=*-*-* 04:00:00 ; next_elapse=Wed 2026-12-30 04:00:00 UTC }\n"
            "NextElapseUSecRealtime=Wed 2026-12-30 04:00:00 UTC\nNextElapseUSecMonotonic=0\n"
        )

        def run(argv, *, label, capture=True, timeout=360, env=None):
            calls.append(label)
            if quiesce_exc is not None and label == "rollback nix_timer_hold quiesce":
                raise quiesce_exc
            if fail_label and label == fail_label:
                raise RuntimeError(f"injected failure at {label}")
            if argv[0] == "git":
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
            if label == "authoritative controller-rollback-claim":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "status": "REVOKED", "revoked": True, "resumed": False,
                        "rollback_owner": {"claim_id": "rbc_0123456789abcdef", "host": "vps-hub"},
                    }),
                    "",
                )
            if label == "authoritative controller-rollback-release (succeeded)":
                return subprocess.CompletedProcess(argv, 0, json.dumps({"ok": True, "status": "RELEASED"}), "")
            if label == "inspect nixos-upgrade unit":
                return subprocess.CompletedProcess(argv, 0, f"[Service]\nExecStart={self.unit_script}\n", "")
            if label == "check nixos-upgrade.service inactive":
                return subprocess.CompletedProcess(argv, 0, svc_state, "")
            if label == "check no queued nixos-upgrade jobs":
                return subprocess.CompletedProcess(argv, 0, "", "")
            if label == "check nixos-upgrade.timer excluded":
                return subprocess.CompletedProcess(
                    argv, 0,
                    f"ActiveState=inactive\nSubState=dead\nLoadState=loaded\nUnitFileState=enabled\nDropInPaths={lp.HOLD_DROPIN_PATH}\nTimersCalendar=\nNextElapseUSecRealtime=n/a\nNextElapseUSecMonotonic=n/a\n",
                    "",
                )
            if label == "verify nixos-upgrade.timer restored":
                return subprocess.CompletedProcess(argv, 0, good_restored, "")
            if label == "check pre-rollback configuration-revision":
                return subprocess.CompletedProcess(argv, 0, revs[0] + "\n", "")
            if label == "nixos-version --configuration-revision":
                return subprocess.CompletedProcess(argv, 0, revs[-1] + "\n", "")
            if label in ("paseo daemon status", "verify local daemon server_id"):
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "localDaemon": "running", "connectedDaemon": "reachable",
                        "serverId": "srv_N-kMZYxz7uv1", "pid": 1111,
                        "daemonVersion": "0.21.1", "forkBuild": "djbclark fork 13",
                        "features": {},
                    }),
                    "",
                )
            if label == "inspect paseo.service User/MainPID":
                return subprocess.CompletedProcess(
                    argv, 0,
                    f"User=djbclark\nMainPID=1111\nActiveState=active\nSubState=running\n"
                    f"Environment=PASEO_HOME={self.home.resolve()}\n",
                    "",
                )
            if label == "paseo ls -a -g --background --json":
                return subprocess.CompletedProcess(argv, 0, json.dumps([{"id": "agt_1"}]), "")
            return subprocess.CompletedProcess(argv, 0, '{"ok": true}', "")

        return run

    def _common_kwargs(self, *, calls, **overrides):
        kw = {
            "host": "vps-hub",
            "run_dir": self.run_dir,
            "kit_manifest_path": self.km,
            "approval_file": self._make_approval(self.prev_sha),
            "pre_promote_file": self.pre_file,
            "baseline_file": self.baseline,
            "paseo_home": self.home,
            "paseo_cli": self.cli,
            "deploy_repo": self.deploy,
            "deploy_branch": "deploy-vps-hub",
            "mode": "full",
            "revert_strategy": "cas",
            "controller_cmd": "echo ctrl",
            "controller_dir": str(self.ctrl_dir),
            "control_state_path": self.ctrl_state,
            "repo_root": self.repo,
            "upgrade_cmd": "echo rb-upgrade",
            "timer_hold_quiesce_cmd": "echo quiesce",
            "timer_hold_restore_cmd": "echo restore",
            "runner": self._runner(calls=calls),
            "hostname_fn": lambda: "vps-hub",
            "script_reader": lambda p: Path(p).read_text(encoding="utf-8"),
            "dropin_reader": lambda _p: self.valid_dropin,
            "stat_fn": lambda _p: (_ for _ in ()).throw(FileNotFoundError(2, "no such file")),
            "now": self.now,
        }
        kw.update(overrides)
        return kw

    def test_cas_rollback_and_finally_restore_on_failure(self) -> None:
        calls: list[str] = []
        res = lr.run_linux_rollback(**self._common_kwargs(calls=calls))
        self.assertTrue(res["ok"])
        self.assertTrue(res["timer_restored"])
        self.assertIn("rollback nix_timer_hold restore", calls)

        # Pre-mutation hold: fresh run where remote and host are already at previous_deploy_sha -> refuse without rollback
        fresh_run = self.tmp / "fresh-hold-run"
        fresh_run.mkdir(mode=0o700)
        calls2: list[str] = []
        with self.assertRaisesRegex(ValueError, "pre-mutation hold"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=calls2,
                run_dir=fresh_run,
                runner=self._runner(calls=calls2, rev_seq=[self.prev_sha, self.prev_sha]),
            ))
        self.assertNotIn("rollback nix_timer_hold quiesce", calls2)

        # Failure during rollback activation MUST STILL restore timer in finally:
        subprocess.run(
            ["git", "-C", str(self.deploy), "push", "--force", "-q", "origin", f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )
        (self.run_dir / "rollback-state.json").unlink(missing_ok=True)
        (self.run_dir / "rollback-state.json.sha256").unlink(missing_ok=True)
        calls3: list[str] = []
        with self.assertRaisesRegex(RuntimeError, "injected failure at rollback nixos-upgrade activation"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=calls3,
                runner=self._runner(calls=calls3, fail_label="rollback nixos-upgrade activation"),
            ))
        self.assertIn("rollback nix_timer_hold restore", calls3)

        # Failure/timeout DURING quiesce itself MUST STILL restore timer in finally: (R2-H3)
        calls4: list[str] = []
        with self.assertRaisesRegex(subprocess.TimeoutExpired, "timed out"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=calls4,
                runner=self._runner(calls=calls4, quiesce_exc=subprocess.TimeoutExpired("quiesce", 30)),
            ))
        self.assertIn("rollback nix_timer_hold restore", calls4)
        # Resumable checkpoint skipped re-pushing branch on calls4!
        self.assertNotIn("CAS rollback push", calls4)

    def test_revert_commit_and_active_service_refusal_and_shell_helper(self) -> None:
        # Create a revert commit with identical tree to prev_sha descending from promoted_sha
        subprocess.run(["git", "-C", str(self.deploy), "revert", "--no-edit", self.promoted_sha], check=True, capture_output=True)
        rev_sha = subprocess.run(
            ["git", "-C", str(self.deploy), "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
        ).stdout.strip()
        calls: list[str] = []
        with self.assertRaisesRegex(ValueError, "refusing rollback timer hold"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=calls,
                approval_file=self._make_approval(rev_sha),
                revert_strategy="revert-commit",
                revert_commit_sha=rev_sha,
                runner=self._runner(
                    calls=calls,
                    svc_state="ActiveState=activating\nSubState=start\nLoadState=loaded\nInvocationID=inv1\n",
                    rev_seq=[self.promoted_sha, rev_sha],
                ),
            ))
        self.assertNotIn("rollback nix_timer_hold quiesce", calls)
        # R2-H3: remote branch MUST NOT have been mutated when service is active!
        remote_head = lr._query_remote_head(self.deploy, str(self.bare), "deploy-vps-hub", lp._run_cmd)
        self.assertEqual(remote_head, self.promoted_sha)

        # R2-H5: wrong hostname & empty controller flags refused BEFORE any mutation
        calls_h: list[str] = []
        with self.assertRaisesRegex(ValueError, "executing hostname"):
            lr.run_linux_rollback(**self._common_kwargs(calls=calls_h, hostname_fn=lambda: "dann"))
        self.assertNotIn("CAS rollback push", calls_h)
        with self.assertRaisesRegex(ValueError, "mandatory rollback revocation"):
            lr.run_linux_rollback(**self._common_kwargs(calls=[], controller_cmd="", controller_dir=""))

        # R3-H4: split revert-only -> activate-only requires --target-ssh & verifies remote preflight; emits revert-receipt.json
        split_run = self.tmp / "split-rb-run"
        split_run.mkdir(mode=0o700)
        rcpt = split_run / "revert-receipt.json"
        ap = self._make_approval(self.prev_sha)
        subprocess.run(
            ["git", "-C", str(self.deploy), "push", "--force", "-q", "origin", f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )
        # Missing --target-ssh fails closed on revert-only
        with self.assertRaisesRegex(ValueError, "--target-ssh is required"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=split_run, mode="revert-only",
                approval_file=ap, revert_receipt_path=rcpt,
            ))

        def ssh_rb_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label == "verify remote hostname":
                return subprocess.CompletedProcess(argv, 0, "vps-hub\n", "")
            if label in ("inspect paseo.service User/MainPID", "verify remote paseo.service"):
                return subprocess.CompletedProcess(
                    argv, 0,
                    f"User=djbclark\nMainPID=1111\nActiveState=active\nSubState=running\nEnvironment=PASEO_HOME={self.home.resolve()}\n",
                    "",
                )
            if label == "read remote paseo.pid":
                return subprocess.CompletedProcess(argv, 0, json.dumps({"pid": 1111, "serverId": "srv_N-kMZYxz7uv1"}), "")
            if label == "verify remote daemon server_id":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({"localDaemon": "running", "connectedDaemon": "reachable", "serverId": "srv_N-kMZYxz7uv1", "pid": 1111}),
                    "",
                )
            return self._runner(calls=[])(argv, label=label, capture=capture, timeout=timeout, env=env)

        rv = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=split_run, mode="revert-only", target_ssh="vps-hub",
            paseo_home=self.home.resolve(),
            approval_file=ap, revert_receipt_path=rcpt, runner=ssh_rb_runner,
        ))
        self.assertTrue(rcpt.is_file())
        self.assertEqual(rv["revert_receipt"], str(rcpt))
        self.assertEqual(json.loads(rcpt.read_text(encoding="utf-8"))["rollback_claim_id"], "rbc_0123456789abcdef")

        # R3-H4: lost ACK recovery in revert-only when write-ahead branch_restore_pending matches remote restore_sha
        rcpt.unlink()
        rcpt.with_name(rcpt.name + ".sha256").unlink()
        mcr._write_json_with_sidecar(split_run / "rollback-state.json", {
            "schema": 1,
            "phase": "branch_restore_pending",
            "host": "vps-hub",
            "rollout_id": self.rollout_id,
            "promoted_sha": self.promoted_sha,
            "previous_deploy_sha": self.prev_sha,
            "restored_sha": self.prev_sha,
            "revert_strategy": "cas",
            "approval_sha256": json.loads(ap.with_name(ap.name + ".sha256").read_text(encoding="utf-8").split()[0] and f'"{ap.with_name(ap.name + ".sha256").read_text(encoding="utf-8").split()[0]}"'),
            "rollback_claim_id": "rbc_0123456789abcdef",
            "updated_at": mcr._format_utc(self.now),
        })
        rv_resume = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=split_run, mode="revert-only", target_ssh="vps-hub",
            paseo_home=self.home.resolve(),
            approval_file=ap, revert_receipt_path=rcpt, runner=ssh_rb_runner,
        ))
        self.assertTrue(rv_resume["branch_resumed_from_checkpoint"])
        self.assertTrue(rcpt.is_file())

        with self.assertRaisesRegex(ValueError, "revert receipt"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=split_run, mode="activate-only",
                approval_file=ap, revert_receipt_path=split_run / "missing-revert.json",
            ))

        # R3-H6: quiesce pre-write refusal (exit 3 / exit 4) MUST NOT run restore!
        subprocess.run(
            ["git", "-C", str(self.deploy), "push", "--force", "-q", "origin", f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )
        refuse_run = self.tmp / "refuse-rb-run"
        refuse_run.mkdir(mode=0o700)
        for refusal_rc in (3, 4):
            calls_ref: list[str] = []
            base_ref = self._runner(calls=calls_ref)

            def refuse_runner(argv, *, label, capture=True, timeout=360, env=None, _rc=refusal_rc, _base=base_ref):
                if label == "rollback nix_timer_hold quiesce":
                    calls_ref.append(label)
                    return subprocess.CompletedProcess(argv, _rc, "", f"refused exit {_rc}")
                return _base(argv, label=label, capture=capture, timeout=timeout, env=env)

            with self.assertRaisesRegex(RuntimeError, f"refused \\(exit {refusal_rc}\\)"):
                lr.run_linux_rollback(**self._common_kwargs(
                    calls=calls_ref, run_dir=refuse_run, runner=refuse_runner,
                ))
            self.assertNotIn("rollback nix_timer_hold restore", calls_ref)

        # R2-H3 & R3-H6: nix_timer_hold.sh fails loudly on list-jobs error and enforces --owner
        helper = Path(__file__).resolve().parent / "nix_timer_hold.sh"
        self.assertEqual(subprocess.run(["/bin/sh", "-n", str(helper)], capture_output=True).returncode, 0)
        h = subprocess.run(["/bin/sh", str(helper), "--help"], capture_output=True, text=True)
        self.assertEqual(h.returncode, 0)
        self.assertIn("--owner", h.stdout)
        fake_bin = self.tmp / "fake-systemctl-bin"
        fake_bin.mkdir()
        fake_sc = fake_bin / "systemctl"
        fake_sc.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"show\" ] && [ \"$4\" = \"ActiveState\" ]; then echo inactive; exit 0; fi\n"
            "if [ \"$1\" = \"show\" ] && [ \"$4\" = \"SubState\" ]; then echo dead; exit 0; fi\n"
            "if [ \"$1\" = \"list-jobs\" ]; then echo 'systemctl boom' >&2; exit 1; fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        fake_sc.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        q_res = subprocess.run(["/bin/sh", str(helper), "quiesce", "--owner", "rbc_1234"], capture_output=True, text=True, env=env)
        self.assertNotEqual(q_res.returncode, 0, "nix_timer_hold.sh must NOT mask systemctl list-jobs failure")
        q_no_owner = subprocess.run(["/bin/sh", str(helper), "quiesce"], capture_output=True, text=True, env=env)
        self.assertEqual(q_no_owner.returncode, 2)

    def test_r4_remote_revert_only_without_local_home_and_incomplete_baseline_rejected(self) -> None:
        # Remote revert-only runs on mac where /nonexistent-remote-dann/paseo-home does not exist locally.
        remote_home = Path("/nonexistent-remote-dann/paseo-home")
        remote_run = self.tmp / "remote-rv-run"
        remote_run.mkdir(mode=0o700)
        remote_baseline = remote_run / "linux-baseline.json"
        base_obj = json.loads(self.baseline.read_text(encoding="utf-8"))
        base_obj["paseo_home"] = str(remote_home)
        mcr._write_json_with_sidecar(remote_baseline, base_obj)

        def remote_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label == "verify remote hostname":
                return subprocess.CompletedProcess(argv, 0, "vps-hub\n", "")
            if label in ("inspect paseo.service User/MainPID", "verify remote paseo.service"):
                return subprocess.CompletedProcess(
                    argv, 0,
                    f"User=djbclark\nMainPID=1111\nActiveState=active\nSubState=running\nEnvironment=PASEO_HOME={remote_home}\n",
                    "",
                )
            if label == "read remote paseo.pid":
                return subprocess.CompletedProcess(argv, 0, json.dumps({"pid": 1111, "serverId": "srv_N-kMZYxz7uv1"}), "")
            if label == "verify remote daemon server_id":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({"localDaemon": "running", "connectedDaemon": "reachable", "serverId": "srv_N-kMZYxz7uv1", "pid": 1111}),
                    "",
                )
            return self._runner(calls=[])(argv, label=label, capture=capture, timeout=timeout, env=env)

        subprocess.run(
            ["git", "-C", str(self.deploy), "push", "--force", "-q", "origin", f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )
        rv = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=remote_run, mode="revert-only", target_ssh="vps-hub",
            baseline_file=remote_baseline, paseo_home=remote_home,
            approval_file=self._make_approval(self.prev_sha),
            revert_receipt_path=remote_run / "revert-receipt.json",
            runner=remote_runner,
        ))
        self.assertTrue(rv["ok"])
        self.assertTrue((remote_run / "revert-receipt.json").is_file())

        # Incomplete digest-valid baseline (empty identity_file_hashes) rejected BEFORE any push.
        bad_baseline = remote_run / "bad-baseline.json"
        mcr._write_json_with_sidecar(bad_baseline, {**base_obj, "identity_file_hashes": {}})
        calls_bad: list[str] = []
        with self.assertRaisesRegex(ValueError, "identity_file_hashes"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=calls_bad, run_dir=remote_run, mode="revert-only", target_ssh="vps-hub",
                baseline_file=bad_baseline, paseo_home=remote_home,
                approval_file=self._make_approval(self.prev_sha),
                runner=remote_runner,
            ))
        self.assertNotIn("CAS rollback push", calls_bad)


if __name__ == "__main__":
    unittest.main()
