#!/usr/bin/env python3
"""Offline unit tests for linux_rollback.py and nix_timer_hold.sh."""
from __future__ import annotations

import datetime as dt
import hashlib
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
        (self.repo / "scripts" / "rollout" / "fork10_wait_ready.py").write_text("# ready\n", encoding="utf-8")

        self.bare = self.tmp / "remote.git"
        self.vps_url = "https://github.com/frdminc/site-djbclark.git"
        subprocess.run(["git", "init", "--bare", "-q", str(self.bare)], check=True)
        self.deploy = self.tmp / "site-djbclark"
        self.deploy.mkdir()
        subprocess.run(["git", "-C", str(self.deploy), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(self.deploy), "remote", "add", "origin", self.vps_url], check=True)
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
            ["git", "-C", str(self.deploy), "push", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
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
            "deploy_remote_url": self.vps_url,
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
            "#!/bin/sh\nnixos-rebuild switch --flake 'github:frdminc/site-djbclark/deploy-vps-hub?dir=nixos#vps-hub'\n",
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
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            target_sha=target_sha,
            previous_deploy_sha=self.prev_sha,
            rollout_id=self.rollout_id,
            action="rollback",
            now=self.now,
        )
        return p

    def _map_git_argv(self, argv: list[str]) -> list[str]:
        if argv[0] == "git" and any(a in ("push", "ls-remote") for a in argv):
            return [str(self.bare) if a == self.vps_url else a for a in argv]
        return argv

    def _runner(
        self,
        *,
        calls: list[str],
        fail_label: str | None = None,
        svc_state: str = (
            "ActiveState=inactive\nSubState=dead\nLoadState=loaded\n"
            "MainPID=0\nControlPID=0\nControlGroup=\nInvocationID=inv0\n"
        ),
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

        reset_done = {"v": False}

        def run(argv, *, label, capture=True, timeout=360, env=None):
            calls.append(label)
            if quiesce_exc is not None and label == "rollback nix_timer_hold quiesce":
                raise quiesce_exc
            if fail_label and label == fail_label:
                raise RuntimeError(f"injected failure at {label}")
            if argv[0] == "git":
                return lp._run_cmd(self._map_git_argv(argv), label=label, capture=capture, timeout=timeout, env=env)
            if label == "reset failed nixos-upgrade.service":
                reset_done["v"] = True
                return subprocess.CompletedProcess(argv, 0, "", "")
            if label == "authoritative controller-rollback-claim":
                att_id = argv[argv.index("--attempt-id") + 1] if "--attempt-id" in argv else "rba_mock"
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "status": "REVOKED", "revoked": True, "resumed": False,
                        "rollback_owner": {
                            "claim_id": "rbc_0123456789abcdef",
                            "host": "vps-hub",
                            "fence_seq": 1,
                            "active_attempt": {"attempt_id": att_id, "fence_seq": 1},
                        },
                    }),
                    "",
                )
            if label == "authoritative controller-rollback-release (succeeded)":
                return subprocess.CompletedProcess(argv, 0, json.dumps({"ok": True, "status": "RELEASED"}), "")
            if label == "inspect nixos-upgrade unit":
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart={self.unit_script}\n",
                    "",
                )
            if label == "inspect nixos-upgrade loaded unit":
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    "\n".join([
                        json.dumps({"type": "s", "data": "loaded"}),
                        json.dumps({"type": "b", "data": False}),
                        json.dumps({"type": "s", "data": "/etc/systemd/system/nixos-upgrade.service"}),
                        json.dumps({"type": "as", "data": []}),
                    ]) + "\n",
                    "",
                )
            if label == "inspect nixos-upgrade loaded service":
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    "\n".join([
                        json.dumps({"type": "s", "data": ""}),
                        json.dumps({"type": "s", "data": ""}),
                        json.dumps({"type": "s", "data": ""}),
                        json.dumps({"type": "as", "data": []}),
                        json.dumps({"type": "as", "data": []}),
                        json.dumps({"type": "a(sasasttttuii)", "data": [[str(self.unit_script), [str(self.unit_script)], [], 0, 0, 0, 0, 0, 0, 0]]}),
                    ]) + "\n",
                    "",
                )
            if label == "check nixos-upgrade.service inactive":
                state_out = (
                    "ActiveState=inactive\nSubState=dead\nLoadState=loaded\n"
                    "MainPID=0\nControlPID=0\nControlGroup=\nInvocationID=inv0\n"
                    if reset_done["v"]
                    else svc_state
                )
                return subprocess.CompletedProcess(argv, 0, state_out, "")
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
            "approval_file": overrides["approval_file"] if "approval_file" in overrides else self._make_approval(self.prev_sha),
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
            "upgrade_cmd": lp.DEFAULT_PINNED_UPGRADE_CMD,
            "timer_hold_quiesce_cmd": f"sudo /bin/sh {shlex.quote(str(self.repo / 'scripts' / 'rollout' / 'nix_timer_hold.sh'))} quiesce",
            "timer_hold_restore_cmd": f"sudo /bin/sh {shlex.quote(str(self.repo / 'scripts' / 'rollout' / 'nix_timer_hold.sh'))} restore",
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
            ["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )
        (self.run_dir / "rollback-state.json").unlink(missing_ok=True)
        (self.run_dir / "rollback-state.json.sha256").unlink(missing_ok=True)
        calls3: list[str] = []
        with self.assertRaisesRegex(RuntimeError, "injected failure at rollback pinned nixos-rebuild switch activation"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=calls3,
                runner=self._runner(calls=calls3, fail_label="rollback pinned nixos-rebuild switch activation"),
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
                    svc_state=(
                        "ActiveState=activating\nSubState=start\nLoadState=loaded\n"
                        "MainPID=0\nControlPID=0\nControlGroup=\nInvocationID=inv1\n"
                    ),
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
            ["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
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
            ["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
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
            ["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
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

    def test_r5_request_id_renewal_fencing_settled_failed_and_stale_lock_reclaim(self) -> None:
        # 1. R4-H2 & R4-H3: real controller claim with persistent request_id, lost-ACK recovery,
        # concurrent resume refusal, attempt handoff, and expired split-handoff renewal.
        ctrl = self.tmp / "r5-ctrl"
        ctrl.mkdir(mode=0o700)
        cs = ctrl / "control_state.json"
        mcr._write_json_with_sidecar(cs, {
            "schema": 1, "generation": 1, "rollout_id": self.rollout_id,
            "status": "ADMITTED", "revoked": False, "updated_at": mcr._format_utc(self.now),
            "admitted_hosts": ["vps-hub"], "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": None, "grants": {}, "in_flight": {}, "completed_operations": [],
        })
        old_ap = self._make_approval(self.prev_sha)
        old_ap_sha = old_ap.with_name(old_ap.name + ".sha256").read_text(encoding="utf-8").split()[0]
        c1 = mcr.claim_controller_rollback(
            control_dir=ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256=old_ap_sha, reason="initial revert",
            request_id="rbr_lostack1", phase="revert", attempt_id="rba_1", now=self.now,
        )
        cid = c1["rollback_owner"]["claim_id"]
        # Retry with same request_id + attempt_id recovers committed claim idempotently
        c1_retry = mcr.claim_controller_rollback(
            control_dir=ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256=old_ap_sha, reason="retry after lost ack",
            request_id="rbr_lostack1", phase="revert", attempt_id="rba_1", now=self.now,
        )
        self.assertTrue(c1_retry["resumed"])
        self.assertEqual(c1_retry["rollback_owner"]["claim_id"], cid)
        # Concurrent resume with different attempt_id REFUSED while rba_1 is active
        with self.assertRaisesRegex(ValueError, "already has active attempt"):
            mcr.claim_controller_rollback(
                control_dir=ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256=old_ap_sha, reason="concurrent",
                resume_claim_id=cid, phase="activate", attempt_id="rba_2", now=self.now,
            )
        # End rba_1 (handed_off), issue renewed rollback approval, and resume with rba_2
        mcr.end_controller_rollback_attempt(
            control_dir=ctrl, host="vps-hub", claim_id=cid, attempt_id="rba_1",
            outcome="handed_off", now=self.now,
        )
        new_ap = self.run_dir / "rb-approval-renew.json"
        renew_meta = mcr.issue_approval_receipt(
            out_path=new_ap, question_card_id="qc-rb-renew", issued_by="mac-lead",
            host="vps-hub", deploy_remote_url=self.vps_url, deploy_branch="deploy-vps-hub",
            target_sha=self.prev_sha, previous_deploy_sha=self.prev_sha,
            rollout_id=self.rollout_id, action="rollback",
            renew_claim_id=cid, supersedes_approval_sha256=old_ap_sha, now=self.now,
        )
        c2 = mcr.claim_controller_rollback(
            control_dir=ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256=renew_meta["approval_sha256"], reason="renewed activate",
            resume_claim_id=cid, supersedes_approval_sha256=old_ap_sha,
            phase="activate", attempt_id="rba_2", now=self.now,
        )
        self.assertEqual(c2["rollback_owner"]["approval_sha256"], renew_meta["approval_sha256"])
        self.assertEqual(c2["rollback_owner"]["fence_seq"], 2)
        # Stale attempt rba_1 cannot release claim owned by rba_2
        with self.assertRaisesRegex(ValueError, "fence mismatch"):
            mcr.release_controller_rollback(
                control_dir=ctrl, host="vps-hub", claim_id=cid, attempt_id="rba_1",
                fence_seq=1, outcome="succeeded", observed_revision=self.prev_sha, now=self.now,
            )
        rel = mcr.release_controller_rollback(
            control_dir=ctrl, host="vps-hub", claim_id=cid, attempt_id="rba_2",
            fence_seq=2, outcome="succeeded", observed_revision=self.prev_sha, now=self.now,
        )
        self.assertEqual(rel["status"], "RELEASED")

        # 2. R4-H4: settled ActiveState=failed/SubState=failed accepted & reset-failed executed;
        # failed with live cgroup PID rejected.
        subprocess.run(
            ["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )
        sf_run = self.tmp / "settled-failed-run"
        sf_run.mkdir(mode=0o700)
        sf_calls: list[str] = []
        failed_svc = (
            "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
            "MainPID=0\nControlPID=0\nControlGroup=/system.slice/nixos-upgrade.service\n"
            "Result=exit-code\nInvocationID=inv-fail\n"
        )
        with self.assertRaisesRegex(ValueError, "still populated"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=sf_calls, run_dir=sf_run,
                runner=self._runner(calls=sf_calls, svc_state=failed_svc),
                cgroup_probe=lambda _cg: {"status": "populated", "populated": 1},
            ))
        sf_res = lr.run_linux_rollback(**self._common_kwargs(
            calls=sf_calls, run_dir=sf_run,
            runner=self._runner(calls=sf_calls, svc_state=failed_svc),
            cgroup_probe=lambda _cg: {"status": "unpopulated", "populated": 0, "procs": []},
        ))
        self.assertTrue(sf_res["settled_failed_before_rollback"])
        self.assertTrue(sf_res["reset_failed_executed"])
        self.assertIn("reset failed nixos-upgrade.service", sf_calls)

        # 3. R4-H3 / R5-H3: shared persistent kernel flock refuses concurrent rollback activation
        # AND blocks standalone nix_timer_hold.sh restore (--owner AND --force-recover).
        import fcntl
        lock_run = self.tmp / "lock-run"
        lock_run.mkdir(mode=0o700)
        lock_path = self.tmp / "shared-rb.lock"
        subprocess.run(
            ["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )
        # First quiesce succeeds so lock_path is recorded in lock pointer, then test concurrent lock refusal
        helper_src = Path(__file__).resolve().parent / "nix_timer_hold.sh"
        helper_copy = self.tmp / "nix_timer_hold_test.sh"
        dropin_dir = self.tmp / "dropin-dir"
        cg_root = self.tmp / "cg-root"
        (cg_root / "system.slice").mkdir(parents=True)
        txt = (
            helper_src.read_text(encoding="utf-8")
            .replace('DROPIN_DIR="/run/systemd/system/nixos-upgrade.timer.d"', f'DROPIN_DIR="{dropin_dir}"')
            .replace('CGROUP_ROOT="/sys/fs/cgroup"', f'CGROUP_ROOT="{cg_root}"')
        )
        helper_copy.write_text(txt, encoding="utf-8")
        helper_copy.chmod(0o755)
        fake_bin = self.tmp / "fake-r5-bin"
        fake_bin.mkdir()
        fake_sc = fake_bin / "systemctl"
        fake_sc.write_text(
            "#!/bin/sh\n"
            "args=\"$*\"\n"
            "case \"$args\" in\n"
            "  *\"-p LoadState -p ActiveState -p SubState -p MainPID -p ControlPID -p ControlGroup nixos-upgrade.service\"*)\n"
            "    printf 'LoadState=loaded\\nActiveState=failed\\nSubState=failed\\nMainPID=0\\nControlPID=0\\nControlGroup=/system.slice/nixos-upgrade.service\\n' ;;\n"
            "  *\"ActiveState\"*\"nixos-upgrade.timer\"*) if [ -e \"" + str(dropin_dir) + "/99-paseo-rollout-hold.conf\" ]; then echo inactive; else echo active; fi ;;\n"
            "  *\"SubState\"*\"nixos-upgrade.timer\"*) echo waiting ;;\n"
            "  *\"LoadState\"*\"nixos-upgrade.timer\"*) echo loaded ;;\n"
            "  *\"DropInPaths\"*\"nixos-upgrade.timer\"*) if [ -e \"" + str(dropin_dir) + "/99-paseo-rollout-hold.conf\" ]; then echo \"" + str(dropin_dir) + "/99-paseo-rollout-hold.conf\"; else echo ''; fi ;;\n"
            "  *\"TimersCalendar\"*\"nixos-upgrade.timer\"*) if [ -e \"" + str(dropin_dir) + "/99-paseo-rollout-hold.conf\" ]; then echo ''; else echo 'OnCalendar=04:00'; fi ;;\n"
            "  *\"NextElapseUSecRealtime\"*\"nixos-upgrade.timer\"*) if [ -e \"" + str(dropin_dir) + "/99-paseo-rollout-hold.conf\" ]; then echo n/a; else echo 'Wed 2026-12-30 04:00:00 UTC'; fi ;;\n"
            "  *\"NextElapseUSecMonotonic\"*\"nixos-upgrade.timer\"*) echo n/a ;;\n"
            "  *list-jobs*) true ;;\n"
            "esac\n"
            "exit 0\n",
            encoding="utf-8",
        )
        fake_sc.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"

        # M2: populated cgroup.events (even with empty cgroup.procs) refuses quiesce (exit 3)
        unit_cg = cg_root / "system.slice" / "nixos-upgrade.service"
        unit_cg.mkdir(parents=True)
        (unit_cg / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
        (unit_cg / "cgroup.procs").write_text("", encoding="utf-8")
        q_pop = subprocess.run(
            ["/bin/sh", str(helper_copy), "quiesce", "--owner", "rbc_1.rba_1", "--lock-file", str(lock_path)],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(q_pop.returncode, 3, msg=q_pop.stderr)

        # Clean unpopulated cgroup.events allows quiesce (exit 0)
        (unit_cg / "cgroup.events").write_text("populated 0\nfrozen 0\n", encoding="utf-8")
        q_ok = subprocess.run(
            ["/bin/sh", str(helper_copy), "quiesce", "--owner", "rbc_1.rba_1", "--lock-file", str(lock_path)],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(q_ok.returncode, 0, msg=q_ok.stderr)
        # Same-owner duplicate quiesce MUST be refused (exit 4)
        q_dup = subprocess.run(
            ["/bin/sh", str(helper_copy), "quiesce", "--owner", "rbc_1.rba_1", "--lock-file", str(lock_path)],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(q_dup.returncode, 4, msg=q_dup.stderr)

        # While kernel flock is held, rollback AND BOTH restore modes fail closed (exit 4 / RuntimeError)
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(RuntimeError, "refused \\(exit 4\\)|holds target lock"):
                # Real quiesce returns exit 4 when lock_path is flocked
                r_q = subprocess.run(
                    ["/bin/sh", str(helper_copy), "quiesce", "--owner", "rbc_2.rba_2", "--lock-file", str(lock_path)],
                    capture_output=True, text=True, env=env,
                )
                self.assertEqual(r_q.returncode, 4, msg=r_q.stderr)
                raise RuntimeError("refused (exit 4)")
            for r_args in (["restore", "--owner", "rbc_1.rba_1"], ["restore", "--force-recover"]):
                r_busy = subprocess.run(["/bin/sh", str(helper_copy), *r_args], capture_output=True, text=True, env=env)
                self.assertEqual(r_busy.returncode, 4, msg=r_busy.stderr)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

        # After lock release, live switch_active child PID/PGID STILL blocks BOTH restore modes (exit 4)
        meta_path = lock_path.with_name(lock_path.name + ".meta.json")
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
        try:
            meta_path.write_text(json.dumps({
                "schema": 1,
                "switch_state": "running",
                "switch_active": True,
                "switch_pid": sleeper.pid,
                "switch_pgid": sleeper.pid,
            }) + "\n", encoding="utf-8")
            for r_args in (["restore", "--owner", "rbc_1.rba_1"], ["restore", "--force-recover"]):
                r_live = subprocess.run(["/bin/sh", str(helper_copy), *r_args], capture_output=True, text=True, env=env)
                self.assertEqual(r_live.returncode, 4, msg=r_live.stderr)
        finally:
            sleeper.terminate()
            sleeper.wait(timeout=5)
        # Missing PID/PGID while switch_active=true also refuses restore (exit 4)
        meta_path.write_text(json.dumps({
            "schema": 1,
            "switch_state": "running",
            "switch_active": True,
            "switch_pid": None,
            "switch_pgid": None,
        }) + "\n", encoding="utf-8")
        r_unk = subprocess.run(["/bin/sh", str(helper_copy), "restore", "--force-recover"], capture_output=True, text=True, env=env)
        self.assertEqual(r_unk.returncode, 4, msg=r_unk.stderr)
        # Once switch process has exited (dead PID/PGID), restore succeeds (exit 0)
        meta_path.write_text(json.dumps({
            "schema": 1,
            "switch_state": "running",
            "switch_active": True,
            "switch_pid": sleeper.pid,
            "switch_pgid": sleeper.pid,
        }) + "\n", encoding="utf-8")
        r_dead = subprocess.run(["/bin/sh", str(helper_copy), "restore", "--owner", "rbc_1.rba_1"], capture_output=True, text=True, env=env)
        self.assertEqual(r_dead.returncode, 0, msg=r_dead.stderr)

        # 5. R4-M1: tampered local helper SHA rejected
        bad_helper = self.tmp / "bad-helper.sh"
        bad_helper.write_text("#!/bin/sh\necho tampered\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "sha256 mismatch"):
            lr._verify_local_helper_sha(bad_helper, "0" * 64, "nix_timer_hold.sh")

    def test_r6_h1_h2_h3_h4_m2_m3_regressions(self) -> None:
        # H1 & M3: invalid upgrade_cmd and arbitrary timer_hold cmds fail BEFORE claim or branch push
        bad_run = self.tmp / "r6-bad-cmds"
        bad_run.mkdir(mode=0o700)
        calls_bad: list[str] = []
        with self.assertRaisesRegex(ValueError, "upgrade_cmd"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=calls_bad, run_dir=bad_run, upgrade_cmd="echo rb-upgrade {pinned_flake_uri}",
            ))
        self.assertNotIn("authoritative controller-rollback-claim", calls_bad)
        with self.assertRaisesRegex(ValueError, "timer_hold_quiesce_cmd"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=calls_bad, run_dir=bad_run, timer_hold_quiesce_cmd="echo quiesce",
            ))
        self.assertNotIn("authoritative controller-rollback-claim", calls_bad)

        # M2: missing MainPID / ControlPID / ControlGroup and probe_error all fail closed
        for label_case, bad_svc in (
            ("missing MainPID", "LoadState=loaded\nActiveState=failed\nSubState=failed\nControlPID=0\nControlGroup=\n"),
            ("missing ControlPID", "LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\nControlGroup=\n"),
            ("missing ControlGroup", "LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\nControlPID=0\n"),
        ):
            with self.subTest(m2=label_case):
                with self.assertRaisesRegex(ValueError, "missing required"):
                    lr._verify_service_idle_before_hold(
                        service_state_cmd="systemctl show",
                        list_jobs_cmd="systemctl list-jobs",
                        runner=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, bad_svc, ""),
                        cgroup_probe=lambda _cg: {"status": "absent"},
                    )
        with self.assertRaisesRegex(ValueError, "cgroup probe failed"):
            lr._verify_service_idle_before_hold(
                service_state_cmd="systemctl show",
                list_jobs_cmd="systemctl list-jobs",
                runner=lambda argv, **kw: subprocess.CompletedProcess(
                    argv, 0,
                    "LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\nControlPID=0\nControlGroup=/system.slice/nixos-upgrade.service\n",
                    "",
                ),
                cgroup_probe=lambda _cg: {"status": "probe_error", "error": "EACCES"},
            )

        # H2: (a) resumed run at branch_restored persists new attempt_id BEFORE claim and reuses it on lost ACK;
        # (b) lost ACK on release leaves release_pending, retry completes idempotently via real controller.
        h2_ctrl = self.tmp / "r6-h2-ctrl"
        h2_ctrl.mkdir(mode=0o700)
        h2_cs = h2_ctrl / "control_state.json"
        mcr._write_json_with_sidecar(h2_cs, {
            "schema": 1, "generation": 1, "rollout_id": self.rollout_id,
            "status": "ADMITTED", "revoked": False, "updated_at": mcr._format_utc(self.now),
            "admitted_hosts": ["vps-hub"], "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": None, "grants": {}, "in_flight": {}, "completed_operations": [],
        })
        h2_run = self.tmp / "r6-h2-run"
        h2_run.mkdir(mode=0o700)
        h2_ap = self._make_approval(self.prev_sha)
        h2_ap_sha = h2_ap.with_name(h2_ap.name + ".sha256").read_text(encoding="utf-8").split()[0]
        seed_claim = mcr.claim_controller_rollback(
            control_dir=h2_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256=h2_ap_sha, reason="seed revert",
            request_id="rbr_seed1", phase="revert", attempt_id="rba_seed1", now=self.now,
        )
        seed_cid = seed_claim["rollback_owner"]["claim_id"]
        mcr.end_controller_rollback_attempt(
            control_dir=h2_ctrl, host="vps-hub", claim_id=seed_cid, attempt_id="rba_seed1",
            outcome="handed_off", now=self.now,
        )
        # Seed checkpoint at branch_restored + attempt_ended; push branch to prev_sha
        subprocess.run(
            ["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )
        lr._write_rollback_state(
            h2_run / "rollback-state.json",
            phase="branch_restored", branch_state="restored", claim_state="attempt_ended",
            host="vps-hub", rollout_id=self.rollout_id, promoted_sha=self.promoted_sha,
            previous_deploy_sha=self.prev_sha, restored_sha=self.prev_sha, revert_strategy="cas",
            approval_sha256=h2_ap_sha, claim_request_id="rbr_seed1", claim_attempt_id="rba_seed1",
            rollback_claim_id=seed_cid, now=self.now,
        )
        seen_attempts: list[str] = []
        drop_flag = {"claim": True, "release": True}
        activated_flag = {"done": False}
        real_ctrl_cmd = f"{shlex.quote(sys.executable)} -I -B {shlex.quote(str(lp.HERE / 'mac_canary_receipt.py'))}"
        h2_base = self._runner(calls=[])

        def h2_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label == "check pre-rollback configuration-revision" and activated_flag["done"]:
                return subprocess.CompletedProcess(argv, 0, self.prev_sha + "\n", "")
            if label == "rollback pinned nixos-rebuild switch activation":
                activated_flag["done"] = True
                return h2_base(argv, label=label, capture=capture, timeout=timeout, env=env)
            if label == "authoritative controller-rollback-claim":
                idx = argv.index("--attempt-id")
                seen_attempts.append(argv[idx + 1])
                proc = lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
                if drop_flag["claim"]:
                    drop_flag["claim"] = False
                    raise RuntimeError("simulated lost ACK after controller claim commit")
                return proc
            if label == "authoritative controller-rollback-release (succeeded)":
                proc = lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
                if drop_flag["release"]:
                    drop_flag["release"] = False
                    raise RuntimeError("simulated lost ACK after controller release commit")
                return proc
            return h2_base(argv, label=label, capture=capture, timeout=timeout, env=env)

        with self.assertRaisesRegex(RuntimeError, "lost ACK after controller claim commit"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=h2_run, approval_file=h2_ap,
                controller_cmd=real_ctrl_cmd, controller_dir=str(h2_ctrl), control_state_path=h2_cs,
                runner=h2_runner,
            ))
        cp_after_claim_drop = json.loads((h2_run / "rollback-state.json").read_text(encoding="utf-8"))
        self.assertEqual(cp_after_claim_drop["claim_state"], "claim_pending")
        self.assertEqual(cp_after_claim_drop["branch_state"], "restored")
        with self.assertRaisesRegex(RuntimeError, "lost ACK after controller release commit"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=h2_run, approval_file=h2_ap,
                controller_cmd=real_ctrl_cmd, controller_dir=str(h2_ctrl), control_state_path=h2_cs,
                runner=h2_runner,
            ))
        self.assertEqual(seen_attempts[0], seen_attempts[1], "lost-ACK retry MUST reuse persisted attempt_id")
        cp_rel_pend = json.loads((h2_run / "rollback-state.json").read_text(encoding="utf-8"))
        self.assertEqual(cp_rel_pend["claim_state"], "release_pending")
        # Retry from release_pending completes idempotently without re-claiming or re-switching
        h2_done = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=h2_run, approval_file=h2_ap,
            controller_cmd=real_ctrl_cmd, controller_dir=str(h2_ctrl), control_state_path=h2_cs,
            runner=h2_runner,
        ))
        self.assertTrue(h2_done["resumed_release"])
        self.assertEqual(len(seen_attempts), 2)
        cp_verified = json.loads((h2_run / "rollback-state.json").read_text(encoding="utf-8"))
        self.assertEqual(cp_verified["claim_state"], "released")
        self.assertEqual(cp_verified["phase"], "verified")

        # H4: deploy_ref_drift before switch AND after verify fail closed, restore timer, and preserve owner
        for drift_stage in ("before_switch", "after_verify"):
            subprocess.run(
                ["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )
            dr_run = self.tmp / f"r6-drift-{drift_stage}"
            dr_run.mkdir(mode=0o700)
            dr_calls: list[str] = []
            dr_base = self._runner(calls=dr_calls)

            def drift_runner(argv, *, label, capture=True, timeout=360, env=None, _stage=drift_stage, _base=dr_base):
                if _stage == "before_switch" and label == "fork10_wait_ready rollback --capture":
                    subprocess.run(
                        ["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
                        check=True,
                    )
                if _stage == "after_verify" and label == "fork10_wait_ready rollback --before":
                    subprocess.run(
                        ["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"],
                        check=True,
                    )
                return _base(argv, label=label, capture=capture, timeout=timeout, env=env)

            with self.subTest(h4=drift_stage):
                with self.assertRaisesRegex(RuntimeError, "deploy_ref_drift"):
                    lr.run_linux_rollback(**self._common_kwargs(
                        calls=dr_calls, run_dir=dr_run, runner=drift_runner,
                    ))
                self.assertIn("rollback nix_timer_hold restore", dr_calls)
                self.assertNotIn("authoritative controller-rollback-release (succeeded)", dr_calls)

        # M3: open-FD SHA-256 bootstrap executes intact copy and rejects tampered snapshot
        snap = self.tmp / "snap.sh"
        snap.write_text("#!/bin/sh\necho \"PINNED:$1\"\n", encoding="utf-8")
        snap_sha = hashlib.sha256(snap.read_bytes()).hexdigest()
        ok_sh = subprocess.run(
            lr._build_pinned_sh_helper_argv(
                priv_prefix=(), python_bin=sys.executable, snapshot_path=snap,
                expected_sha256=snap_sha, helper_args=["hello"],
            ),
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(ok_sh.returncode, 0, msg=ok_sh.stderr)
        self.assertEqual(ok_sh.stdout.strip(), "PINNED:hello")
        snap.write_text("#!/bin/sh\necho TAMPERED\n", encoding="utf-8")
        bad_sh = subprocess.run(
            lr._build_pinned_sh_helper_argv(
                priv_prefix=(), python_bin=sys.executable, snapshot_path=snap,
                expected_sha256=snap_sha, helper_args=["hello"],
            ),
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(bad_sh.returncode, 0)
        self.assertIn("sha256 mismatch", bad_sh.stderr)

        # H3: _run_switch_supervised terminates child process group on timeout cleanly
        lf = self.tmp / "sup.lock"
        sup_meta = lr._lock_meta_path(lf)
        with self.assertRaises(subprocess.TimeoutExpired):
            lr._run_switch_supervised(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                priv_prefix=(), meta_path=sup_meta, claim_id="rbc_s", attempt_id="rba_s",
                runner=lp._run_cmd, label="test switch timeout", now=self.now, timeout=1,
            )
        meta = json.loads(sup_meta.read_text(encoding="utf-8"))
        self.assertFalse(meta["switch_active"])
        self.assertEqual(meta["switch_state"], "idle")

    def _make_timer_hold_sandbox(self, name: str):
        helper_src = Path(__file__).resolve().parent / "nix_timer_hold.sh"
        helper_copy = self.tmp / f"nix_timer_hold_{name}.sh"
        dropin_dir = self.tmp / f"dropin-{name}"
        cg_root = self.tmp / f"cg-{name}"
        (cg_root / "system.slice").mkdir(parents=True)
        txt = (
            helper_src.read_text(encoding="utf-8")
            .replace('DROPIN_DIR="/run/systemd/system/nixos-upgrade.timer.d"', f'DROPIN_DIR="{dropin_dir}"')
            .replace('CGROUP_ROOT="/sys/fs/cgroup"', f'CGROUP_ROOT="{cg_root}"')
        )
        helper_copy.write_text(txt, encoding="utf-8")
        helper_copy.chmod(0o755)
        fake_bin = self.tmp / f"fake-bin-{name}"
        fake_bin.mkdir()
        fake_sc = fake_bin / "systemctl"
        fake_sc.write_text(
            "#!/bin/sh\n"
            "args=\"$*\"\n"
            "case \"$args\" in\n"
            "  *\"-p LoadState -p ActiveState -p SubState -p MainPID -p ControlPID -p ControlGroup nixos-upgrade.service\"*)\n"
            "    printf 'LoadState=loaded\\nActiveState=inactive\\nSubState=dead\\nMainPID=0\\nControlPID=0\\nControlGroup=\\n' ;;\n"
            "  *\"ActiveState\"*\"nixos-upgrade.timer\"*) if [ -e \"" + str(dropin_dir) + "/99-paseo-rollout-hold.conf\" ]; then echo inactive; else echo active; fi ;;\n"
            "  *\"SubState\"*\"nixos-upgrade.timer\"*) echo waiting ;;\n"
            "  *\"LoadState\"*\"nixos-upgrade.timer\"*) echo loaded ;;\n"
            "  *\"DropInPaths\"*\"nixos-upgrade.timer\"*) if [ -e \"" + str(dropin_dir) + "/99-paseo-rollout-hold.conf\" ]; then echo \"" + str(dropin_dir) + "/99-paseo-rollout-hold.conf\"; else echo ''; fi ;;\n"
            "  *\"TimersCalendar\"*\"nixos-upgrade.timer\"*) if [ -e \"" + str(dropin_dir) + "/99-paseo-rollout-hold.conf\" ]; then echo ''; else echo 'OnCalendar=04:00'; fi ;;\n"
            "  *\"NextElapseUSecRealtime\"*\"nixos-upgrade.timer\"*) if [ -e \"" + str(dropin_dir) + "/99-paseo-rollout-hold.conf\" ]; then echo n/a; else echo 'Wed 2026-12-30 04:00:00 UTC'; fi ;;\n"
            "  *\"NextElapseUSecMonotonic\"*\"nixos-upgrade.timer\"*) echo n/a ;;\n"
            "  *list-jobs*) true ;;\n"
            "esac\n"
            "exit 0\n",
            encoding="utf-8",
        )
        fake_sc.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        return helper_copy, dropin_dir, env

    def _new_ctrl(self, name: str):
        ctrl = self.tmp / f"ctrl-{name}"
        ctrl.mkdir(mode=0o700)
        cs = ctrl / "control_state.json"
        mcr._write_json_with_sidecar(cs, {
            "schema": 1, "generation": 1, "rollout_id": self.rollout_id,
            "status": "ADMITTED", "revoked": False, "updated_at": mcr._format_utc(self.now),
            "admitted_hosts": ["vps-hub"], "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": None, "grants": {}, "in_flight": {}, "completed_operations": [],
        })
        ctrl_cmd = f"{shlex.quote(sys.executable)} -I -B {shlex.quote(str(lp.HERE / 'mac_canary_receipt.py'))}"
        return ctrl, cs, ctrl_cmd

    def test_r7_h1_h2_h3_h4_m1_m3_regressions(self) -> None:
        import fcntl

        # ---- H1: pipe-gated launch_pending blocks restore & prevents command execution on pre-publish abort ----
        helper_h1, _dropin_h1, env_h1 = self._make_timer_hold_sandbox("r7-h1")
        h1_lock = self.tmp / "r7-h1.lock"
        h1_meta = lr._lock_meta_path(h1_lock)
        q_res = subprocess.run(
            ["/bin/sh", str(helper_h1), "quiesce", "--owner", "rbc_h1.rba_h1", "--lock-file", str(h1_lock)],
            capture_output=True, text=True, env=env_h1,
        )
        self.assertEqual(q_res.returncode, 0, msg=q_res.stderr)
        self.assertEqual(json.loads(h1_meta.read_text(encoding="utf-8"))["switch_state"], "quiesced")

        # (a) Interrupt inside on_after_spawn: marker never created, launch_pending blocks both restore modes (exit 4)
        marker_a = self.tmp / "r7-h1-marker-a"
        cmd_a = [sys.executable, "-c", f"import pathlib; pathlib.Path({str(marker_a)!r}).write_text('ran')"]

        def abort_after_spawn(_pid: int) -> None:
            m = json.loads(h1_meta.read_text(encoding="utf-8"))
            self.assertEqual(m["switch_state"], "launch_pending")
            self.assertTrue(m["switch_active"])
            for r_args in (["restore", "--owner", "rbc_h1.rba_h1"], ["restore", "--force-recover"]):
                rr = subprocess.run(["/bin/sh", str(helper_h1), *r_args], capture_output=True, text=True, env=env_h1)
                self.assertEqual(rr.returncode, 4, msg=rr.stderr)
            raise RuntimeError("simulated interrupt after spawn before identity publish")

        with self.assertRaisesRegex(RuntimeError, "simulated interrupt after spawn"):
            lr._run_switch_supervised(
                cmd_a, priv_prefix=(), meta_path=h1_meta, claim_id="rbc_h1", attempt_id="rba_h1",
                runner=lp._run_cmd, label="r7 h1 abort", now=self.now, on_after_spawn=abort_after_spawn,
            )
        self.assertFalse(marker_a.exists(), "gated child must NEVER exec before GO\\n")

        # (b) Simulated SIGKILL leaving gate closed without GO\n and launch_pending on disk
        marker_b = self.tmp / "r7-h1-marker-b"
        cmd_b = [sys.executable, "-c", f"import pathlib; pathlib.Path({str(marker_b)!r}).write_text('ran')"]
        lr._write_lock_metadata(h1_meta, {
            "schema": 1, "switch_state": "launch_pending", "switch_active": True,
            "switch_pid": None, "switch_pgid": None, "switch_starttime": None,
        })
        gate_r, gate_w = os.pipe()
        gated = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", lr._SWITCH_LAUNCH_GATE, str(gate_r), *cmd_b],
            start_new_session=True, pass_fds=(gate_r,),
        )
        os.close(gate_r)
        os.close(gate_w)  # parent died without writing GO\n
        self.assertEqual(gated.wait(timeout=5), 97)
        self.assertFalse(marker_b.exists())
        rr_lp = subprocess.run(["/bin/sh", str(helper_h1), "restore", "--force-recover"], capture_output=True, text=True, env=env_h1)
        self.assertEqual(rr_lp.returncode, 4, msg=rr_lp.stderr)

        # (c) Empty (0-byte) or missing .meta.json while hold exists refuses restore (exit 4)
        h1_meta.write_text("", encoding="utf-8")
        rr_empty = subprocess.run(["/bin/sh", str(helper_h1), "restore", "--force-recover"], capture_output=True, text=True, env=env_h1)
        self.assertEqual(rr_empty.returncode, 4, msg=rr_empty.stderr)
        h1_meta.unlink()
        rr_miss = subprocess.run(["/bin/sh", str(helper_h1), "restore", "--owner", "rbc_h1.rba_h1"], capture_output=True, text=True, env=env_h1)
        self.assertEqual(rr_miss.returncode, 4, msg=rr_miss.stderr)

        # (d) Normal execution sends GO\n, observes running + PID/PGID during run, and settles to idle
        marker_d = self.tmp / "r7-h1-marker-d"
        obs_meta_d: dict[str, object] = {}
        cmd_d = [
            sys.executable, "-c",
            f"import json, pathlib, time; p = pathlib.Path({str(h1_meta)!r}); "
            f"m = json.loads(p.read_text()); pathlib.Path({str(marker_d)!r}).write_text(json.dumps(m))",
        ]
        lr._run_switch_supervised(
            cmd_d, priv_prefix=(), meta_path=h1_meta, claim_id="rbc_h1", attempt_id="rba_h1",
            runner=lp._run_cmd, label="r7 h1 normal", now=self.now,
        )
        obs_meta_d = json.loads(marker_d.read_text(encoding="utf-8"))
        self.assertEqual(obs_meta_d["switch_state"], "running")
        self.assertIsInstance(obs_meta_d["switch_pid"], int)
        self.assertEqual(obs_meta_d["switch_pgid"], obs_meta_d["switch_pid"])
        end_meta_d = json.loads(h1_meta.read_text(encoding="utf-8"))
        self.assertEqual(end_meta_d["switch_state"], "idle")
        self.assertFalse(end_meta_d["switch_active"])
        rr_ok = subprocess.run(["/bin/sh", str(helper_h1), "restore", "--owner", "rbc_h1.rba_h1"], capture_output=True, text=True, env=env_h1)
        self.assertEqual(rr_ok.returncode, 0, msg=rr_ok.stderr)
        self.assertFalse(h1_meta.exists())

        # ---- H2: release_pending retry requires fresh branch, revision & timer; preserves historical release on drift ----
        h2_ctrl, h2_cs, h2_ctrl_cmd = self._new_ctrl("r7-h2")
        h2_ap = self._make_approval(self.prev_sha)
        h2_ap_sha = h2_ap.with_name(h2_ap.name + ".sha256").read_text(encoding="utf-8").split()[0]
        c_h2 = mcr.claim_controller_rollback(
            control_dir=h2_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256=h2_ap_sha, reason="h2 test",
            request_id="rbr_r7h2", phase="full", attempt_id="rba_r7h2", now=self.now,
        )
        cid_h2 = c_h2["rollback_owner"]["claim_id"]
        h2_run = self.tmp / "r7-h2-run"
        h2_run.mkdir(mode=0o700)
        lr._write_rollback_state(
            h2_run / "rollback-state.json",
            phase="release_pending", branch_state="restored", claim_state="release_pending",
            host="vps-hub", rollout_id=self.rollout_id, promoted_sha=self.promoted_sha,
            previous_deploy_sha=self.prev_sha, restored_sha=self.prev_sha, revert_strategy="cas",
            approval_sha256=h2_ap_sha, claim_request_id="rbr_r7h2", claim_attempt_id="rba_r7h2",
            rollback_claim_id=cid_h2, activated_revision=self.prev_sha, pending_release_outcome="succeeded",
            now=self.now,
        )
        h2_real_base = self._runner(calls=[])

        def _h2_dispatch_runner(rev: str, timer_out: str | None = None, calls_log: list[str] | None = None):
            def _r(argv, *, label, capture=True, timeout=360, env=None):
                if calls_log is not None:
                    calls_log.append(label)
                if label.startswith("authoritative controller-rollback-"):
                    return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
                if label == "check pre-rollback configuration-revision":
                    return subprocess.CompletedProcess(argv, 0, rev + "\n", "")
                if label == "verify nixos-upgrade.timer restored" and timer_out is not None:
                    return subprocess.CompletedProcess(argv, 0, timer_out, "")
                return h2_real_base(argv, label=label, capture=capture, timeout=timeout, env=env)
            return _r

        # (a1) Remote ref drifted before release committed -> refused, controller still holds rollback_owner
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"], check=True)
        calls_h2a: list[str] = []
        with self.assertRaisesRegex(RuntimeError, "release_retry_drift.*deploy_ref_drift"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=h2_run, approval_file=h2_ap,
                controller_cmd=h2_ctrl_cmd, controller_dir=str(h2_ctrl), control_state_path=h2_cs,
                runner=_h2_dispatch_runner(self.prev_sha, calls_log=calls_h2a),
            ))
        self.assertNotIn("authoritative controller-rollback-release (succeeded)", calls_h2a)
        self.assertIsNotNone(json.loads(h2_cs.read_text(encoding="utf-8"))["rollback_owner"])

        # (a2) Local revision drifted -> refused
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.prev_sha}:refs/heads/deploy-vps-hub"], check=True)
        with self.assertRaisesRegex(RuntimeError, "release_retry_drift.*local_revision_drift"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=h2_run, approval_file=h2_ap,
                controller_cmd=h2_ctrl_cmd, controller_dir=str(h2_ctrl), control_state_path=h2_cs,
                runner=_h2_dispatch_runner(self.promoted_sha),
            ))

        # (a3) Timer still inactive -> refused
        bad_timer = (
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=enabled\n"
            "DropInPaths=\nTimersCalendar=\nNextElapseUSecRealtime=n/a\nNextElapseUSecMonotonic=0\n"
        )
        with self.assertRaisesRegex(RuntimeError, "release_retry_drift.*timer_state_drift"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=h2_run, approval_file=h2_ap,
                controller_cmd=h2_ctrl_cmd, controller_dir=str(h2_ctrl), control_state_path=h2_cs,
                runner=_h2_dispatch_runner(self.prev_sha, timer_out=bad_timer),
            ))

        # (b) Already released in controller (lost ACK) + subsequent remote ref drift -> preserve historical release & raise
        mcr.release_controller_rollback(
            control_dir=h2_ctrl, host="vps-hub", claim_id=cid_h2, attempt_id="rba_r7h2",
            fence_seq=1, outcome="succeeded", observed_revision=self.prev_sha, now=self.now,
        )
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"], check=True)
        with self.assertRaisesRegex(RuntimeError, "reconciliation_failure.*already committed and preserved"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=h2_run, approval_file=h2_ap,
                controller_cmd=h2_ctrl_cmd, controller_dir=str(h2_ctrl), control_state_path=h2_cs,
                runner=_h2_dispatch_runner(self.prev_sha),
            ))
        h2_final_state = mcr._read_atomic_journal(h2_run / "rollback-state.json", "h2 final")
        self.assertEqual(h2_final_state["claim_state"], "released")
        self.assertTrue(h2_final_state["historical_release_preserved"])
        self.assertIn("deploy_ref_drift", h2_final_state["reconciliation_drift"])

        # ---- H3: per-run flock blocks competing process before controller; quiesce exit 4 leaves active_attempt intact ----
        h3_run = self.tmp / "r7-h3-run"
        h3_run.mkdir(mode=0o700)
        h3_lock_fd = os.open(str(h3_run / ".rollback-run.lock"), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(h3_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            calls_h3: list[str] = []
            with self.assertRaisesRegex(RuntimeError, "already active in run_dir"):
                lr.run_linux_rollback(**self._common_kwargs(calls=calls_h3, run_dir=h3_run))
            self.assertEqual(calls_h3, [])
        finally:
            fcntl.flock(h3_lock_fd, fcntl.LOCK_UN)
            os.close(h3_lock_fd)

        h3_ctrl, h3_cs, h3_ctrl_cmd = self._new_ctrl("r7-h3")
        h3_ap = self._make_approval(self.prev_sha)
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"], check=True)
        h3_calls: list[str] = []
        h3_base = self._runner(calls=h3_calls)

        def h3_exit4_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label.startswith("authoritative controller-rollback-"):
                h3_calls.append(label)
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
            if label == "rollback nix_timer_hold quiesce":
                h3_calls.append(label)
                return subprocess.CompletedProcess(argv, 4, "", "locked by active owner")
            return h3_base(argv, label=label, capture=capture, timeout=timeout, env=env)

        with self.assertRaisesRegex(RuntimeError, "refused \\(exit 4\\)"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=h3_calls, run_dir=h3_run, approval_file=h3_ap,
                controller_cmd=h3_ctrl_cmd, controller_dir=str(h3_ctrl), control_state_path=h3_cs,
                runner=h3_exit4_runner,
            ))
        self.assertNotIn("rollback nix_timer_hold restore", h3_calls)
        self.assertFalse(any("controller-rollback-attempt-end" in c for c in h3_calls))
        h3_owner = json.loads(h3_cs.read_text(encoding="utf-8"))["rollback_owner"]
        self.assertIsInstance(h3_owner["active_attempt"], dict)

        # ---- H4: generation-atomic journal survives pre-commit interruption & detects tampering ----
        h4_journal = self.tmp / "r7-h4-journal.json"
        mcr._write_atomic_journal(h4_journal, {"schema": 1, "phase": "claimed", "claim_state": "active"})

        def _abort_commit(_gen: int, _gen_file: Path) -> None:
            raise RuntimeError("simulated SIGKILL before journal commit rename")

        with self.assertRaisesRegex(RuntimeError, "simulated SIGKILL"):
            mcr._write_atomic_journal(
                h4_journal,
                {"schema": 1, "phase": "release_pending", "claim_state": "release_pending"},
                on_before_commit=_abort_commit,
            )
        recovered = mcr._read_atomic_journal(h4_journal, "r7-h4")
        self.assertEqual(recovered["phase"], "claimed")
        self.assertEqual(recovered["generation"], 1)
        # Tamper envelope -> fails closed
        tampered = json.loads(h4_journal.read_text(encoding="utf-8"))
        tampered["phase"] = "verified"
        h4_journal.write_text(json.dumps(tampered) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "record_sha256 mismatch"):
            mcr._read_atomic_journal(h4_journal, "r7-h4")

        # ---- M1: lost response on attempt-end replays matching outcome (revert-only & failed activation) ----
        m1_ctrl, m1_cs, m1_ctrl_cmd = self._new_ctrl("r7-m1-rv")
        m1_run = self.tmp / "r7-m1-rv-run"
        m1_run.mkdir(mode=0o700)
        m1_rcpt = m1_run / "revert-receipt.json"
        m1_ap = self._make_approval(self.prev_sha)
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"], check=True)
        m1_drop = {"end": True}

        def m1_ssh_runner(argv, *, label, capture=True, timeout=360, env=None):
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
            if label.startswith("authoritative controller-rollback-"):
                proc = lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
                if label == "authoritative controller-rollback-attempt-end (handed_off)" and m1_drop["end"]:
                    m1_drop["end"] = False
                    raise RuntimeError("simulated lost response after handed_off attempt-end commit")
                return proc
            return self._runner(calls=[])(argv, label=label, capture=capture, timeout=timeout, env=env)

        with self.assertRaisesRegex(RuntimeError, "lost response after handed_off"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=m1_run, mode="revert-only", target_ssh="vps-hub",
                paseo_home=self.home.resolve(), approval_file=m1_ap, revert_receipt_path=m1_rcpt,
                controller_cmd=m1_ctrl_cmd, controller_dir=str(m1_ctrl), control_state_path=m1_cs,
                runner=m1_ssh_runner,
            ))
        self.assertEqual(mcr._read_atomic_journal(m1_run / "rollback-state.json", "m1 rv")["claim_state"], "attempt_end_pending")
        m1_rv_res = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=m1_run, mode="revert-only", target_ssh="vps-hub",
            paseo_home=self.home.resolve(), approval_file=m1_ap, revert_receipt_path=m1_rcpt,
            controller_cmd=m1_ctrl_cmd, controller_dir=str(m1_ctrl), control_state_path=m1_cs,
            runner=m1_ssh_runner,
        ))
        self.assertTrue(m1_rv_res["resumed_attempt_end"])
        self.assertEqual(mcr._read_atomic_journal(m1_run / "rollback-state.json", "m1 rv")["claim_state"], "attempt_ended")

        # (b) M1 failed activation lost response -> retry replays failed & completes with fresh attempt_id
        # Also exercises M3: two successive renewals A -> B -> C validating the SAME original revert-receipt.json (A)!
        m3_cid = m1_rv_res["rollback_claim_id"]
        m1_ap_sha = m1_ap.with_name(m1_ap.name + ".sha256").read_text(encoding="utf-8").split()[0]
        ap_b = self.run_dir / "rb-approval-B.json"
        meta_b = mcr.issue_approval_receipt(
            out_path=ap_b, question_card_id="qc-rb-B", issued_by="mac-lead",
            host="vps-hub", deploy_remote_url=self.vps_url, deploy_branch="deploy-vps-hub",
            target_sha=self.prev_sha, previous_deploy_sha=self.prev_sha,
            rollout_id=self.rollout_id, action="rollback",
            renew_claim_id=m3_cid, supersedes_approval_sha256=m1_ap_sha, now=self.now,
        )
        m3_drop = {"fail_end": True}
        m3_base = self._runner(calls=[])
        m3_fail_switch = {"on": True}
        m3_activated = {"done": False}
        seen_m3_attempts: list[str] = []

        def m3_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label == "authoritative controller-rollback-claim":
                seen_m3_attempts.append(argv[argv.index("--attempt-id") + 1])
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
            if label.startswith("authoritative controller-rollback-"):
                proc = lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
                if label == "authoritative controller-rollback-attempt-end (failed)" and m3_drop["fail_end"]:
                    m3_drop["fail_end"] = False
                    raise RuntimeError("simulated lost response after failed attempt-end commit")
                return proc
            if label == "rollback pinned nixos-rebuild switch activation":
                if m3_fail_switch["on"]:
                    m3_fail_switch["on"] = False
                    raise RuntimeError("simulated switch failure on renewal B")
                m3_activated["done"] = True
            if label == "check pre-rollback configuration-revision" and m3_activated["done"]:
                return subprocess.CompletedProcess(argv, 0, self.prev_sha + "\n", "")
            return m3_base(argv, label=label, capture=capture, timeout=timeout, env=env)

        with self.assertRaisesRegex(RuntimeError, "simulated switch failure on renewal B"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=m1_run, mode="activate-only",
                approval_file=ap_b, revert_receipt_path=m1_rcpt,
                controller_cmd=m1_ctrl_cmd, controller_dir=str(m1_ctrl), control_state_path=m1_cs,
                runner=m3_runner,
            ))
        self.assertEqual(mcr._read_atomic_journal(m1_run / "rollback-state.json", "m3")["claim_state"], "attempt_end_pending")

        # Negative M3: skipped renewal C claiming to supersede A while B is active is rejected
        ap_c_bad = self.run_dir / "rb-approval-C-bad.json"
        mcr.issue_approval_receipt(
            out_path=ap_c_bad, question_card_id="qc-rb-C-bad", issued_by="mac-lead",
            host="vps-hub", deploy_remote_url=self.vps_url, deploy_branch="deploy-vps-hub",
            target_sha=self.prev_sha, previous_deploy_sha=self.prev_sha,
            rollout_id=self.rollout_id, action="rollback",
            renew_claim_id=m3_cid, supersedes_approval_sha256=m1_ap_sha, now=self.now,
        )
        with self.assertRaisesRegex(RuntimeError, "approval_sha256 mismatch"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=m1_run, mode="activate-only",
                approval_file=ap_c_bad, revert_receipt_path=m1_rcpt,
                controller_cmd=m1_ctrl_cmd, controller_dir=str(m1_ctrl), control_state_path=m1_cs,
                runner=m3_runner,
            ))
        # After the attempt_end_pending replay succeeded, claim_pending persisted the new attempt_id
        # before the controller rejected ap_c_bad; active_attempt remains ended (None) in the controller.
        self.assertEqual(mcr._read_atomic_journal(m1_run / "rollback-state.json", "m3")["claim_state"], "claim_pending")
        self.assertIsNone(json.loads(m1_cs.read_text(encoding="utf-8"))["rollback_owner"]["active_attempt"])

        # Valid second renewal C superseding B while using the SAME original revert-receipt.json (naming A)!
        ap_c = self.run_dir / "rb-approval-C.json"
        mcr.issue_approval_receipt(
            out_path=ap_c, question_card_id="qc-rb-C", issued_by="mac-lead",
            host="vps-hub", deploy_remote_url=self.vps_url, deploy_branch="deploy-vps-hub",
            target_sha=self.prev_sha, previous_deploy_sha=self.prev_sha,
            rollout_id=self.rollout_id, action="rollback",
            renew_claim_id=m3_cid, supersedes_approval_sha256=meta_b["approval_sha256"], now=self.now,
        )
        m3_ok = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=m1_run, mode="activate-only",
            approval_file=ap_c, revert_receipt_path=m1_rcpt,
            controller_cmd=m1_ctrl_cmd, controller_dir=str(m1_ctrl), control_state_path=m1_cs,
            runner=m3_runner,
        ))
        self.assertTrue(m3_ok["ok"])
        self.assertEqual(len(seen_m3_attempts), 3)
        self.assertNotEqual(seen_m3_attempts[0], seen_m3_attempts[2])
        self.assertEqual(seen_m3_attempts[1], seen_m3_attempts[2])
        self.assertEqual(mcr._read_atomic_journal(m1_run / "rollback-state.json", "m3 done")["claim_state"], "released")

    def test_r8_h1_h2_h3_m1_m2_m3_regressions(self) -> None:
        import signal
        import time

        # ---- H1: dead pre-GO pipe-gated wrapper -> reconcile-pre-go -> restore -> subsequent quiesce ----
        helper_h1, _dropin_h1, env_h1 = self._make_timer_hold_sandbox("r8-h1")
        h1_lock = self.tmp / "r8-h1.lock"
        h1_meta = lr._lock_meta_path(h1_lock)
        owner_h1 = "rbc_r8h1.rba_r8h1"
        q0 = subprocess.run(
            ["/bin/sh", str(helper_h1), "quiesce", "--owner", owner_h1, "--lock-file", str(h1_lock)],
            capture_output=True, text=True, env=env_h1,
        )
        self.assertEqual(q0.returncode, 0, msg=q0.stderr)

        marker = self.tmp / "r8-h1-marker"
        ready_flag = self.tmp / "r8-h1-ready"
        wrapper_code = (
            "import json, os, pathlib, subprocess, sys, time\n"
            "meta_p = pathlib.Path(sys.argv[1])\n"
            "ready_p = pathlib.Path(sys.argv[2])\n"
            "marker_p = pathlib.Path(sys.argv[3])\n"
            "owner = sys.argv[4]\n"
            "gate_src = sys.argv[5]\n"
            "cid, aid = owner.split('.', 1)\n"
            "def st(pid):\n"
            "    try:\n"
            "        t = pathlib.Path(f'/proc/{pid}/stat').read_text()\n"
            "        return t[t.rfind(') ') + 2:].split()[19]\n"
            "    except OSError:\n"
            "        return None\n"
            "meta = {\n"
            "    'schema': 1, 'owner': owner, 'claim_id': cid, 'attempt_id': aid,\n"
            "    'launch_id': 'lnch_r8h1', 'launch_mode': 'pipe_gated',\n"
            "    'wrapper_pid': os.getpid(), 'wrapper_starttime': st(os.getpid()),\n"
            "    'switch_state': 'launch_pending', 'switch_active': True,\n"
            "    'switch_pid': None, 'switch_pgid': None, 'switch_starttime': None,\n"
            "}\n"
            "meta_p.write_text(json.dumps(meta) + '\\n')\n"
            "gr, gw = os.pipe()\n"
            "cmd = [sys.executable, '-c', f'import pathlib; pathlib.Path({str(marker_p)!r}).write_text(\"ran\")']\n"
            "subprocess.Popen([sys.executable, '-I', '-B', '-c', gate_src, str(gr), *cmd], start_new_session=True, pass_fds=(gr,))\n"
            "os.close(gr)\n"
            "ready_p.write_text('ready')\n"
            "time.sleep(30)\n"
        )
        wrapper = subprocess.Popen(
            [sys.executable, "-c", wrapper_code, str(h1_meta), str(ready_flag), str(marker), owner_h1, lr._SWITCH_LAUNCH_GATE],
        )
        deadline = time.monotonic() + 5.0
        while not ready_flag.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(ready_flag.exists())

        # While wrapper is STILL alive, reconcile-pre-go MUST refuse (exit 4)
        rec_live = subprocess.run(
            ["/bin/sh", str(helper_h1), "reconcile-pre-go", "--owner", owner_h1],
            capture_output=True, text=True, env=env_h1,
        )
        self.assertEqual(rec_live.returncode, 4, msg=rec_live.stderr)

        # SIGKILL wrapper before running/GO\n; gated child exits 97 without touching marker
        os.kill(wrapper.pid, signal.SIGKILL)
        wrapper.wait(timeout=5)
        time.sleep(0.2)
        self.assertFalse(marker.exists())

        # Both restore modes still refuse raw launch_pending (exit 4)
        for r_args in (["restore", "--owner", owner_h1], ["restore", "--force-recover"]):
            rr = subprocess.run(["/bin/sh", str(helper_h1), *r_args], capture_output=True, text=True, env=env_h1)
            self.assertEqual(rr.returncode, 4, msg=rr.stderr)
        # Wrong owner refuses reconcile-pre-go (exit 4)
        rec_bad_owner = subprocess.run(
            ["/bin/sh", str(helper_h1), "reconcile-pre-go", "--owner", "rbc_other.rba_other"],
            capture_output=True, text=True, env=env_h1,
        )
        self.assertEqual(rec_bad_owner.returncode, 4, msg=rec_bad_owner.stderr)
        # Valid owner-bound reconcile-pre-go succeeds, transitions to idle, then restore + fresh quiesce succeed!
        rec_ok = subprocess.run(
            ["/bin/sh", str(helper_h1), "reconcile-pre-go", "--owner", owner_h1],
            capture_output=True, text=True, env=env_h1,
        )
        self.assertEqual(rec_ok.returncode, 0, msg=rec_ok.stderr)
        rec_meta = json.loads(h1_meta.read_text(encoding="utf-8"))
        self.assertEqual(rec_meta["switch_state"], "idle")
        self.assertEqual(rec_meta["reconciled_from"], "launch_pending")
        self.assertFalse(rec_meta["switch_active"])
        res_ok = subprocess.run(
            ["/bin/sh", str(helper_h1), "restore", "--owner", owner_h1],
            capture_output=True, text=True, env=env_h1,
        )
        self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr)
        q1 = subprocess.run(
            ["/bin/sh", str(helper_h1), "quiesce", "--owner", "rbc_next.rba_next", "--lock-file", str(h1_lock)],
            capture_output=True, text=True, env=env_h1,
        )
        self.assertEqual(q1.returncode, 0, msg=q1.stderr)
        subprocess.run(
            ["/bin/sh", str(helper_h1), "restore", "--owner", "rbc_next.rba_next"],
            capture_output=True, text=True, env=env_h1, check=True,
        )

        # ---- H2: real controller interrupted between state & sidecar during release recovers on worker retry ----
        h2_ctrl, h2_cs, h2_ctrl_cmd = self._new_ctrl("r8-h2")
        h2_ap = self._make_approval(self.prev_sha)
        h2_ap_sha = h2_ap.with_name(h2_ap.name + ".sha256").read_text(encoding="utf-8").split()[0]
        c_h2 = mcr.claim_controller_rollback(
            control_dir=h2_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256=h2_ap_sha, reason="r8 h2",
            request_id="rbr_r8h2", phase="full", attempt_id="rba_r8h2", now=self.now,
        )
        cid_h2 = c_h2["rollback_owner"]["claim_id"]

        def _hook(stage: str, _p: Path) -> None:
            if stage == "between_state_and_sidecar":
                raise RuntimeError("simulated mid-release crash")

        mcr._CONTROL_STATE_WRITE_HOOK = _hook
        try:
            with self.assertRaisesRegex(RuntimeError, "simulated mid-release crash"):
                mcr.release_controller_rollback(
                    control_dir=h2_ctrl, host="vps-hub", claim_id=cid_h2,
                    attempt_id="rba_r8h2", fence_seq=1,
                    outcome="succeeded", observed_revision=self.prev_sha, now=self.now,
                )
        finally:
            mcr._CONTROL_STATE_WRITE_HOOK = None

        h2_run = self.tmp / "r8-h2-run"
        h2_run.mkdir(mode=0o700)
        lr._write_rollback_state(
            h2_run / "rollback-state.json",
            phase="release_pending", branch_state="restored", claim_state="release_pending",
            host="vps-hub", rollout_id=self.rollout_id, promoted_sha=self.promoted_sha,
            previous_deploy_sha=self.prev_sha, restored_sha=self.prev_sha, revert_strategy="cas",
            approval_sha256=h2_ap_sha, claim_request_id="rbr_r8h2", claim_attempt_id="rba_r8h2",
            claim_fence_seq=1, rollback_claim_id=cid_h2, activated_revision=self.prev_sha,
            pending_release_outcome="succeeded", now=self.now,
        )
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.prev_sha}:refs/heads/deploy-vps-hub"], check=True)
        h2_base = self._runner(calls=[])

        def h2_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label.startswith("authoritative controller-rollback-"):
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
            if label == "check pre-rollback configuration-revision":
                return subprocess.CompletedProcess(argv, 0, self.prev_sha + "\n", "")
            return h2_base(argv, label=label, capture=capture, timeout=timeout, env=env)

        h2_done = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=h2_run, approval_file=h2_ap,
            controller_cmd=h2_ctrl_cmd, controller_dir=str(h2_ctrl), control_state_path=h2_cs,
            runner=h2_runner,
        ))
        self.assertTrue(h2_done["resumed_release"])
        ptr = json.loads((h2_ctrl / ".control_state.json.generations" / "CURRENT.json").read_text(encoding="utf-8"))
        self.assertFalse(ptr["mirror_pending"])

        # ---- H3: superseded attempt A's release_pending fails closed after replacement B ends failed ----
        h3_ctrl, h3_cs, h3_ctrl_cmd = self._new_ctrl("r8-h3")
        c_h3 = mcr.claim_controller_rollback(
            control_dir=h3_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256=h2_ap_sha, reason="r8 h3 A",
            request_id="rbr_r8h3", phase="full", attempt_id="rba_A", now=self.now,
        )
        cid_h3 = c_h3["rollback_owner"]["claim_id"]
        mcr.claim_controller_rollback(
            control_dir=h3_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256=h2_ap_sha, reason="r8 h3 B",
            resume_claim_id=cid_h3, phase="full", attempt_id="rba_B",
            supersede_attempt_id="rba_A", now=self.now,
        )
        mcr.end_controller_rollback_attempt(
            control_dir=h3_ctrl, host="vps-hub", claim_id=cid_h3, attempt_id="rba_B",
            fence_seq=2, outcome="failed", reason="B failed", now=self.now,
        )
        h3_run = self.tmp / "r8-h3-run"
        h3_run.mkdir(mode=0o700)
        lr._write_rollback_state(
            h3_run / "rollback-state.json",
            phase="release_pending", branch_state="restored", claim_state="release_pending",
            host="vps-hub", rollout_id=self.rollout_id, promoted_sha=self.promoted_sha,
            previous_deploy_sha=self.prev_sha, restored_sha=self.prev_sha, revert_strategy="cas",
            approval_sha256=h2_ap_sha, claim_request_id="rbr_r8h3", claim_attempt_id="rba_A",
            claim_fence_seq=1, rollback_claim_id=cid_h3, activated_revision=self.prev_sha,
            pending_release_outcome="succeeded", now=self.now,
        )
        with self.assertRaisesRegex(RuntimeError, "no active attempt"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=h3_run, approval_file=h2_ap,
                controller_cmd=h3_ctrl_cmd, controller_dir=str(h3_ctrl), control_state_path=h3_cs,
                runner=h2_runner,
            ))

        # ---- M1: retrying completed revert-only handoff returns identical receipt without re-claiming ----
        m1_ctrl, m1_cs, m1_ctrl_cmd = self._new_ctrl("r8-m1")
        m1_run = self.tmp / "r8-m1-run"
        m1_run.mkdir(mode=0o700)
        m1_rcpt = m1_run / "revert-receipt.json"
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"], check=True)
        m1_claims: list[str] = []

        def m1_ssh_runner(argv, *, label, capture=True, timeout=360, env=None):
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
            if label == "authoritative controller-rollback-claim":
                m1_claims.append(label)
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
            if label.startswith("authoritative controller-rollback-"):
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
            return h2_base(argv, label=label, capture=capture, timeout=timeout, env=env)

        rv1 = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=m1_run, mode="revert-only", target_ssh="vps-hub",
            paseo_home=self.home.resolve(), approval_file=h2_ap, revert_receipt_path=m1_rcpt,
            controller_cmd=m1_ctrl_cmd, controller_dir=str(m1_ctrl), control_state_path=m1_cs,
            runner=m1_ssh_runner,
        ))
        rcpt_bytes_1 = m1_rcpt.read_bytes()
        rv2 = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=m1_run, mode="revert-only", target_ssh="vps-hub",
            paseo_home=self.home.resolve(), approval_file=h2_ap, revert_receipt_path=m1_rcpt,
            controller_cmd=m1_ctrl_cmd, controller_dir=str(m1_ctrl), control_state_path=m1_cs,
            runner=m1_ssh_runner,
        ))
        self.assertTrue(rv2["resumed_completed_handoff"])
        self.assertEqual(rv1["handoff_receipt_sha256"], rv2["handoff_receipt_sha256"])
        self.assertEqual(m1_rcpt.read_bytes(), rcpt_bytes_1)
        self.assertEqual(len(m1_claims), 1)
        # activate-only succeeds using the original receipt
        act_res = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=m1_run, mode="activate-only",
            approval_file=h2_ap, revert_receipt_path=m1_rcpt,
            controller_cmd=m1_ctrl_cmd, controller_dir=str(m1_ctrl), control_state_path=m1_cs,
            runner=h2_runner,
        ))
        self.assertTrue(act_res["ok"])

        # ---- M2: historical release preserved even after a new rollback_owner starts on dann ----
        mcr.claim_controller_rollback(
            control_dir=h2_ctrl, host="dann", rollout_id=self.rollout_id,
            approval_sha256=h2_ap_sha, reason="new dann claim",
            request_id="rbr_r8m2_dann", phase="full", attempt_id="rba_r8m2_dann", now=self.now,
        )
        m2_run = self.tmp / "r8-m2-run"
        m2_run.mkdir(mode=0o700)
        lr._write_rollback_state(
            m2_run / "rollback-state.json",
            phase="release_pending", branch_state="restored", claim_state="release_pending",
            host="vps-hub", rollout_id=self.rollout_id, promoted_sha=self.promoted_sha,
            previous_deploy_sha=self.prev_sha, restored_sha=self.prev_sha, revert_strategy="cas",
            approval_sha256=h2_ap_sha, claim_request_id="rbr_r8h2", claim_attempt_id="rba_r8h2",
            claim_fence_seq=1, rollback_claim_id=cid_h2, activated_revision=self.prev_sha,
            pending_release_outcome="succeeded", now=self.now,
        )
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"], check=True)
        with self.assertRaisesRegex(RuntimeError, "reconciliation_failure.*already committed and preserved"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=m2_run, approval_file=h2_ap,
                controller_cmd=h2_ctrl_cmd, controller_dir=str(h2_ctrl), control_state_path=h2_cs,
                runner=h2_runner,
            ))
        m2_state = mcr._read_atomic_journal(m2_run / "rollback-state.json", "r8 m2")
        self.assertTrue(m2_state["historical_release_preserved"])
        self.assertEqual(
            json.loads(h2_cs.read_text(encoding="utf-8"))["rollback_owner"]["host"],
            "dann",
        )

        # ---- M3: settled legacy R6 lock record migrates in-place (preserving inode); ambiguous/live/corrupt refuse ----
        helper_m3, _dropin_m3, env_m3 = self._make_timer_hold_sandbox("r8-m3")
        m3_lock = self.tmp / "r8-m3.lock"
        m3_lock.write_text(json.dumps({
            "switch_active": False, "switch_pid": None, "switch_pgid": None,
        }) + "\n", encoding="utf-8")
        orig_ino = m3_lock.stat().st_ino
        qm3 = subprocess.run(
            ["/bin/sh", str(helper_m3), "quiesce", "--owner", "rbc_m3.rba_m3", "--lock-file", str(m3_lock)],
            capture_output=True, text=True, env=env_m3,
        )
        self.assertEqual(qm3.returncode, 0, msg=qm3.stderr)
        self.assertEqual(m3_lock.stat().st_ino, orig_ino)
        self.assertEqual(m3_lock.read_text(encoding="utf-8"), "")
        # Also test restore migrating a settled R6 record written directly into the lock inode
        m3_lock.write_text(json.dumps({
            "switch_active": False, "switch_pid": None, "switch_pgid": None,
        }) + "\n", encoding="utf-8")
        rm3 = subprocess.run(
            ["/bin/sh", str(helper_m3), "restore", "--owner", "rbc_m3.rba_m3"],
            capture_output=True, text=True, env=env_m3,
        )
        self.assertEqual(rm3.returncode, 0, msg=rm3.stderr)
        self.assertEqual(m3_lock.stat().st_ino, orig_ino)
        self.assertEqual(m3_lock.read_text(encoding="utf-8"), "")
        # Ambiguous and corrupt legacy lock records refuse exit 4 without truncating!
        for bad_raw in (
            json.dumps({"switch_active": True, "switch_pid": None, "switch_pgid": None}) + "\n",
            "{not-json",
        ):
            m3_lock.write_text(bad_raw, encoding="utf-8")
            rb = subprocess.run(
                ["/bin/sh", str(helper_m3), "quiesce", "--owner", "rbc_m3b.rba_m3b", "--lock-file", str(m3_lock)],
                capture_output=True, text=True, env=env_m3,
            )
            self.assertEqual(rb.returncode, 4, msg=rb.stderr)
            self.assertEqual(m3_lock.read_text(encoding="utf-8"), bad_raw)

    def test_r9_m2_m3_regressions(self) -> None:
        # ---- M2 (worker): missing/mismatched fence_seq in claim response fails BEFORE any push ----
        bad_claim_cases = [
            ("missing_fence", {"status": "REVOKED", "revoked": True, "rollback_owner": {"claim_id": "rbc_x", "active_attempt": {"attempt_id": "a"}}}),
            ("mismatched_fence", {"status": "REVOKED", "revoked": True, "rollback_owner": {"claim_id": "rbc_x", "fence_seq": 2, "active_attempt": {"attempt_id": "a", "fence_seq": 1}}}),
            ("missing_active_attempt", {"status": "REVOKED", "revoked": True, "rollback_owner": {"claim_id": "rbc_x", "fence_seq": 1, "active_attempt": None}}),
        ]
        for case_name, payload in bad_claim_cases:
            with self.subTest(bad_claim=case_name):
                with self.assertRaises(RuntimeError):
                    lr._verify_rollback_claim_result(
                        subprocess.CompletedProcess(["cmd"], 0, json.dumps(payload), ""),
                        expected_attempt_id="a",
                    )

        # Missing active_attempt.fence_seq via run_linux_rollback stops before CAS push
        m2_ctrl, m2_cs, m2_ctrl_cmd = self._new_ctrl("r9-m2-claim")
        m2_ap = self._make_approval(self.prev_sha)
        m2_ap_sha = m2_ap.with_name(m2_ap.name + ".sha256").read_text(encoding="utf-8").split()[0]
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"], check=True)
        m2_calls: list[str] = []
        m2_base = self._runner(calls=m2_calls)

        def bad_claim_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label == "authoritative controller-rollback-claim":
                m2_calls.append(label)
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "status": "REVOKED",
                        "revoked": True,
                        "rollback_owner": {
                            "claim_id": "rbc_badfence",
                            "fence_seq": 1,
                            "active_attempt": {"attempt_id": "rba_wrong"},
                        },
                    }),
                    "",
                )
            return m2_base(argv, label=label, capture=capture, timeout=timeout, env=env)

        m2_bad_run = self.tmp / "r9-m2-bad-run"
        m2_bad_run.mkdir(mode=0o700)
        with self.assertRaisesRegex(RuntimeError, "attempt_id|fence_seq"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=m2_calls, run_dir=m2_bad_run, approval_file=m2_ap,
                controller_cmd=m2_ctrl_cmd, controller_dir=str(m2_ctrl), control_state_path=m2_cs,
                runner=bad_claim_runner,
            ))
        self.assertNotIn("CAS rollback push", m2_calls)

        # claim_fence_seq survives across branch_restore_pending / branch_restored checkpoints on full run
        m2_ok_run = self.tmp / "r9-m2-ok-run"
        m2_ok_run.mkdir(mode=0o700)
        seen_fence_in_branch: list[int | None] = []
        orig_write_state = lr._write_rollback_state

        def _spy_write_state(path: Path, **kw):
            if kw.get("phase") in ("branch_restore_pending", "branch_restored"):
                seen_fence_in_branch.append(kw.get("claim_fence_seq"))
            return orig_write_state(path, **kw)

        def m2_real_ctrl_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label.startswith("authoritative controller-rollback-"):
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
            return m2_base(argv, label=label, capture=capture, timeout=timeout, env=env)

        orig_fn = lr._write_rollback_state
        lr._write_rollback_state = _spy_write_state
        try:
            lr.run_linux_rollback(**self._common_kwargs(
                calls=[], run_dir=m2_ok_run, approval_file=m2_ap,
                controller_cmd=m2_ctrl_cmd, controller_dir=str(m2_ctrl), control_state_path=m2_cs,
                runner=m2_real_ctrl_runner,
            ))
        finally:
            lr._write_rollback_state = orig_fn
        self.assertEqual(seen_fence_in_branch, [1, 1])

        # Legacy pre-R8 release_pending checkpoint lacking claim_fence_seq:
        # (a) uncommitted in controller -> fails closed BEFORE calling controller-rollback-release
        leg_ctrl, leg_cs, leg_ctrl_cmd = self._new_ctrl("r9-m2-leg")
        leg_c = mcr.claim_controller_rollback(
            control_dir=leg_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256=m2_ap_sha, reason="legacy",
            request_id="rbr_leg", phase="full", attempt_id="rba_leg", now=self.now,
        )
        leg_cid = leg_c["rollback_owner"]["claim_id"]
        leg_run = self.tmp / "r9-m2-leg-run"
        leg_run.mkdir(mode=0o700)
        lr._write_rollback_state(
            leg_run / "rollback-state.json",
            phase="release_pending", branch_state="restored", claim_state="release_pending",
            host="vps-hub", rollout_id=self.rollout_id, promoted_sha=self.promoted_sha,
            previous_deploy_sha=self.prev_sha, restored_sha=self.prev_sha, revert_strategy="cas",
            approval_sha256=m2_ap_sha, claim_request_id="rbr_leg", claim_attempt_id="rba_leg",
            claim_fence_seq=None, rollback_claim_id=leg_cid, activated_revision=self.prev_sha,
            pending_release_outcome="succeeded", now=self.now,
        )
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.prev_sha}:refs/heads/deploy-vps-hub"], check=True)
        leg_calls: list[str] = []
        leg_base = self._runner(calls=leg_calls)

        def leg_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label.startswith("authoritative controller-rollback-"):
                leg_calls.append(label)
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
            if label == "check pre-rollback configuration-revision":
                return subprocess.CompletedProcess(argv, 0, self.prev_sha + "\n", "")
            return leg_base(argv, label=label, capture=capture, timeout=timeout, env=env)

        with self.assertRaisesRegex(RuntimeError, "lacks claim_fence_seq"):
            lr.run_linux_rollback(**self._common_kwargs(
                calls=leg_calls, run_dir=leg_run, approval_file=m2_ap,
                controller_cmd=leg_ctrl_cmd, controller_dir=str(leg_ctrl), control_state_path=leg_cs,
                runner=leg_runner,
            ))
        self.assertNotIn("authoritative controller-rollback-release (succeeded)", leg_calls)
        # (b) already released in controller -> read-only status reconciles cleanly
        mcr.release_controller_rollback(
            control_dir=leg_ctrl, host="vps-hub", claim_id=leg_cid,
            attempt_id="rba_leg", fence_seq=1, outcome="succeeded",
            observed_revision=self.prev_sha, now=self.now,
        )
        leg_ok = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=leg_run, approval_file=m2_ap,
            controller_cmd=leg_ctrl_cmd, controller_dir=str(leg_ctrl), control_state_path=leg_cs,
            runner=leg_runner,
        ))
        self.assertTrue(leg_ok["resumed_release"])
        self.assertEqual(leg_ok["claim_fence_seq"], 1)
        leg_state = mcr._read_atomic_journal(leg_run / "rollback-state.json", "leg done")
        self.assertEqual(leg_state["claim_state"], "released")
        self.assertEqual(leg_state["claim_fence_seq"], 1)

        # ---- M3: direct R8 restore of interrupted R6 hold (no .meta.json) ----
        def _seed_r6_hold(dropin_dir: Path, lock_path: Path, owner: str, lock_payload: str) -> int:
            dropin_dir.mkdir(parents=True, exist_ok=True)
            (dropin_dir / "99-paseo-rollout-hold.conf").write_text(f"# Owner: {owner}\n[Timer]\nPersistent=false\n", encoding="utf-8")
            (dropin_dir / ".paseo-rollout-hold.owner").write_text(f"{owner}\n", encoding="utf-8")
            (dropin_dir / ".paseo-rollout-hold.lockpath").write_text(f"{lock_path}\n", encoding="utf-8")
            lock_path.write_text(lock_payload, encoding="utf-8")
            meta_p = lr._lock_meta_path(lock_path)
            if meta_p.exists():
                meta_p.unlink()
            return lock_path.stat().st_ino

        helper_m3, dropin_m3, env_m3 = self._make_timer_hold_sandbox("r9-m3")
        owner_r6 = "rbc_r6.rba_r6"
        lock_r6 = self.tmp / "r9-m3.lock"
        meta_r6 = lr._lock_meta_path(lock_r6)

        # (1) Wrong --owner refuses exit 4 WITHOUT truncating lock file or creating .meta.json
        dead_proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
        dead_proc.wait(timeout=5)
        dead_payload = json.dumps({"switch_active": True, "switch_pid": dead_proc.pid, "switch_pgid": dead_proc.pid}) + "\n"
        orig_ino = _seed_r6_hold(dropin_m3, lock_r6, owner_r6, dead_payload)
        rw = subprocess.run(
            ["/bin/sh", str(helper_m3), "restore", "--owner", "rbc_wrong.rba_wrong"],
            capture_output=True, text=True, env=env_m3,
        )
        self.assertEqual(rw.returncode, 4, msg=rw.stderr)
        self.assertEqual(lock_r6.read_text(encoding="utf-8"), dead_payload)
        self.assertFalse(meta_r6.exists())

        # (2) Live PID refuses exit 4 for BOTH --owner and --force-recover without truncating or writing .meta.json
        live_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
        try:
            live_payload = json.dumps({"switch_active": True, "switch_pid": live_proc.pid, "switch_pgid": live_proc.pid}) + "\n"
            _seed_r6_hold(dropin_m3, lock_r6, owner_r6, live_payload)
            for r_args in (["restore", "--owner", owner_r6], ["restore", "--force-recover"]):
                rl = subprocess.run(["/bin/sh", str(helper_m3), *r_args], capture_output=True, text=True, env=env_m3)
                self.assertEqual(rl.returncode, 4, msg=rl.stderr)
                self.assertEqual(lock_r6.read_text(encoding="utf-8"), live_payload)
                self.assertFalse(meta_r6.exists())
        finally:
            live_proc.terminate()
            live_proc.wait(timeout=5)

        # (3) Settled R6 hold (switch_active=true dead PID/PGID, and switch_active=false null PID/PGID) restores directly
        for idx, payload in enumerate((
            dead_payload,
            json.dumps({"switch_active": False, "switch_pid": None, "switch_pgid": None}) + "\n",
        )):
            with self.subTest(r6_settled_direct=idx):
                _seed_r6_hold(dropin_m3, lock_r6, owner_r6, payload)
                rok = subprocess.run(
                    ["/bin/sh", str(helper_m3), "restore", "--owner", owner_r6],
                    capture_output=True, text=True, env=env_m3,
                )
                self.assertEqual(rok.returncode, 0, msg=rok.stderr)
                self.assertEqual(lock_r6.stat().st_ino, orig_ino)
                self.assertEqual(lock_r6.read_text(encoding="utf-8"), "")
                self.assertFalse((dropin_m3 / "99-paseo-rollout-hold.conf").exists())
                self.assertFalse((dropin_m3 / ".paseo-rollout-hold.owner").exists())
                self.assertFalse((dropin_m3 / ".paseo-rollout-hold.lockpath").exists())
                self.assertFalse(meta_r6.exists())

        # (4) Direct --force-recover on settled R6 hold also succeeds
        _seed_r6_hold(dropin_m3, lock_r6, owner_r6, dead_payload)
        rf = subprocess.run(
            ["/bin/sh", str(helper_m3), "restore", "--force-recover"],
            capture_output=True, text=True, env=env_m3,
        )
        self.assertEqual(rf.returncode, 0, msg=rf.stderr)
        self.assertEqual(lock_r6.stat().st_ino, orig_ino)
        self.assertEqual(lock_r6.read_text(encoding="utf-8"), "")
        self.assertFalse(meta_r6.exists())

        # (5) Service temporarily active -> exit 3, durable settled .meta.json preserved, retry succeeds once settled
        _seed_r6_hold(dropin_m3, lock_r6, owner_r6, dead_payload)
        active_bin = self.tmp / "fake-bin-r9-m3-active"
        active_bin.mkdir()
        active_sc = active_bin / "systemctl"
        active_sc.write_text(
            "#!/bin/sh\n"
            "case \"$*\" in\n"
            "  *\"-p LoadState -p ActiveState -p SubState -p MainPID -p ControlPID -p ControlGroup nixos-upgrade.service\"*)\n"
            "    printf 'LoadState=loaded\\nActiveState=activating\\nSubState=start\\nMainPID=42\\nControlPID=0\\nControlGroup=/system.slice/nixos-upgrade.service\\n'\n"
            "    exit 0 ;;\n"
            "esac\n"
            "exit 0\n",
            encoding="utf-8",
        )
        active_sc.chmod(0o755)
        env_active = dict(env_m3)
        env_active["PATH"] = f"{active_bin}:{env_m3['PATH']}"
        r_busy = subprocess.run(
            ["/bin/sh", str(helper_m3), "restore", "--owner", owner_r6],
            capture_output=True, text=True, env=env_active,
        )
        self.assertEqual(r_busy.returncode, 3, msg=r_busy.stderr)
        self.assertTrue(meta_r6.exists())
        migrated_meta = json.loads(meta_r6.read_text(encoding="utf-8"))
        self.assertTrue(migrated_meta["migrated_from_legacy_lock"])
        self.assertEqual(migrated_meta["switch_state"], "idle")
        self.assertEqual(lock_r6.read_text(encoding="utf-8"), "")
        # Retry once service settles -> succeeds cleanly
        r_retry = subprocess.run(
            ["/bin/sh", str(helper_m3), "restore", "--owner", owner_r6],
            capture_output=True, text=True, env=env_m3,
        )
        self.assertEqual(r_retry.returncode, 0, msg=r_retry.stderr)
        self.assertFalse(meta_r6.exists())
        self.assertFalse((dropin_m3 / "99-paseo-rollout-hold.conf").exists())

        # (6) Indeterminate hold (drop-in present, no .meta.json, empty lock file) STILL refuses exit 4
        _seed_r6_hold(dropin_m3, lock_r6, owner_r6, "")
        r_ind = subprocess.run(
            ["/bin/sh", str(helper_m3), "restore", "--owner", owner_r6],
            capture_output=True, text=True, env=env_m3,
        )
        self.assertEqual(r_ind.returncode, 4, msg=r_ind.stderr)
        self.assertTrue((dropin_m3 / "99-paseo-rollout-hold.conf").exists())

    def test_r10_h1_detached_rollback_two_file_refresh(self) -> None:
        auth_dir, auth_cs, auth_ctrl_cmd = self._new_ctrl("r10-rb-auth")
        det_dir = self.tmp / "r10-rb-det"
        det_dir.mkdir(mode=0o700)
        det_cs = det_dir / "control_state.json"
        shutil.copy2(auth_cs, det_cs)
        shutil.copy2(auth_cs.with_name(auth_cs.name + ".sha256"), det_cs.with_name(det_cs.name + ".sha256"))
        ap = self._make_approval(self.prev_sha)
        subprocess.run(["git", "-C", str(self.deploy), "push", "--force", "-q", str(self.bare), f"{self.promoted_sha}:refs/heads/deploy-vps-hub"], check=True)
        rb_run = self.tmp / "r10-rb-run"
        rb_run.mkdir(mode=0o700)
        base_r = self._runner(calls=[])

        def rb_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label.startswith("authoritative controller-rollback-"):
                return lp._run_cmd(argv, label=label, capture=capture, timeout=timeout, env=env)
            return base_r(argv, label=label, capture=capture, timeout=timeout, env=env)

        res = lr.run_linux_rollback(**self._common_kwargs(
            calls=[], run_dir=rb_run, approval_file=ap,
            controller_cmd=auth_ctrl_cmd, controller_dir=str(auth_dir), control_state_path=det_cs,
            runner=rb_runner,
        ))
        self.assertTrue(res["ok"])
        self.assertFalse((det_dir / ".control_state.json.generations").exists())
        self.assertEqual(json.loads(det_cs.read_text(encoding="utf-8"))["status"], "REVOKED")
        # Readmit authoritative controller and refresh ONLY the documented two files on the detached host
        pins_sha = "a" * 64
        km_sha = "b" * 64
        pins_path = auth_dir / "pins.json"
        import base64
        tb_hex = "e" * 64
        tb_sri = "sha256-" + base64.b64encode(bytes.fromhex(tb_hex)).decode("ascii")
        pins_obj = {
            "rollout_scope": "linux-only",
            "rollout_id": self.rollout_id,
            "source_sha": "1" * 40,
            "tree_sha": "2" * 40,
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": "3" * 40,
            "paseo_nix_tarball_sha256": tb_hex,
            "kit_manifest_sha256": km_sha,
            "linux_deploy_remotes": {
                "vps-hub": self.vps_url,
                "dann": "https://github.com/djbclark/site-dann.git",
            },
            "linux_deploy_targets": {
                "vps-hub": {
                    "deploy_remote_url": self.vps_url,
                    "deploy_branch": "deploy-vps-hub",
                    "target_sha": self.promoted_sha,
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": "3" * 40,
                    "paseo_nix_nar_hash": "sha256-" + ("A" * 43) + "=",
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
                    "target_sha": self.promoted_sha,
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": "3" * 40,
                    "paseo_nix_nar_hash": "sha256-" + ("A" * 43) + "=",
                    "paseo_nix_tarball_sha256": tb_hex,
                    "evaluated_paseo_package_out_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15",
                    "evaluated_paseo_package_drv": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv",
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tb_sri,
                    "evaluated_toplevel_ci_run": "https://github.com/djbclark/site-dann/actions/runs/2",
                },
            },
        }
        pins_sha = mcr._write_json_with_sidecar(pins_path, pins_obj)
        rev_gen = json.loads(auth_cs.read_text(encoding="utf-8"))["generation"]
        mcr.readmit_control_state(
            control_state_path=auth_cs, pins_file=pins_path,
            from_revoked_generation=rev_gen, recovery_reason="recovered after rollback",
            admitted_hosts=["vps-hub"], now=self.now,
        )
        shutil.copy2(auth_cs, det_cs)
        shutil.copy2(auth_cs.with_name(auth_cs.name + ".sha256"), det_cs.with_name(det_cs.name + ".sha256"))
        verdict = mcr.verify_control_state(
            control_state_path=det_cs, pins=pins_obj, pins_sha=pins_sha,
            host="vps-hub", now=self.now,
        )
        self.assertEqual(verdict["admitted_hosts"], ["vps-hub"])

    def test_indirect_flake_registry_rollback_switch_argv(self) -> None:
        unit_script = "/nix/store/fake-upgrade-script/bin/nixos-upgrade-start"
        unit_text = f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart={unit_script}\n"
        registry_json = json.dumps({
            "version": 2,
            "flakes": [{
                "exact": True,
                "from": {"id": "vps-hub-config", "type": "indirect"},
                "to": {
                    "type": "git",
                    "url": "https://github.com/frdminc/site-djbclark",
                    "ref": "deploy-vps-hub",
                    "dir": "nixos",
                },
            }],
        })
        files = {
            unit_script: "#!/bin/sh\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n",
            lp.SYSTEM_NIX_REGISTRY_PATH: registry_json,
        }
        def _ind_runner(argv, *, label="inspect nixos-upgrade unit", **kw):
            if label == "inspect nixos-upgrade loaded unit":
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    "\n".join([
                        json.dumps({"type": "s", "data": "loaded"}),
                        json.dumps({"type": "b", "data": False}),
                        json.dumps({"type": "s", "data": "/etc/systemd/system/nixos-upgrade.service"}),
                        json.dumps({"type": "as", "data": []}),
                    ]) + "\n",
                    "",
                )
            if label == "inspect nixos-upgrade loaded service":
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    "\n".join([
                        json.dumps({"type": "s", "data": ""}),
                        json.dumps({"type": "s", "data": ""}),
                        json.dumps({"type": "s", "data": ""}),
                        json.dumps({"type": "as", "data": []}),
                        json.dumps({"type": "as", "data": []}),
                        json.dumps({"type": "a(sasasttttuii)", "data": [[unit_script, [unit_script], [], 0, 0, 0, 0, 0, 0, 0]]}),
                    ]) + "\n",
                    "",
                )
            return subprocess.CompletedProcess(argv, 0, unit_text, "")

        unit_info = lp._verify_upgrade_unit_target(
            host="vps-hub",
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
            runner=_ind_runner,
            script_reader=files.__getitem__,
            effective_registry_probe=lambda _ctx: {
                "use_registries": "true",
                "flake_registry": "",
                "registry_freshness": "offline-local-only",
                "registry_list": (
                    "system flake:vps-hub-config "
                    "git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"
                ),
            },
        )
        switch_argv, pinned_restore_uri = lp._build_approved_switch_argv(
            upgrade_cmd=lp.DEFAULT_PINNED_UPGRADE_CMD,
            host="vps-hub",
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            target_sha=self.prev_sha,
            unit_info=unit_info,
        )
        expected = f"git+https://github.com/frdminc/site-djbclark?rev={self.prev_sha}&dir=nixos#vps-hub"
        self.assertEqual(pinned_restore_uri, expected)
        self.assertEqual(switch_argv, [lp.NIXOS_REBUILD_BIN, "switch", "--flake", expected])
        self.assertEqual(unit_info["registry_path"], lp.SYSTEM_NIX_REGISTRY_PATH)

        # M3: split revert-receipt provenance catches indirect->direct, alias->alias, and missing fields
        rv_path = self.tmp / "r29-m3-revert-receipt.json"
        ap_sha = "a" * 64
        km_sha = "b" * 64
        rv_payload = {
            "schema": 1, "ok": True, "host": "vps-hub", "rollout_id": self.rollout_id,
            "deploy_remote_url": self.vps_url, "deploy_branch": "deploy-vps-hub",
            "previous_deploy_sha": self.prev_sha, "restored_sha": self.prev_sha,
            "revert_strategy": "cas", "approval_sha256": ap_sha,
            "kit_manifest_sha256": km_sha, "rollback_claim_id": "rbc_1234",
            "unit_flake_uri": unit_info["flake_uri"],
            "unit_raw_flake_uri": unit_info["raw_flake_uri"],
            "unit_registry_path": unit_info["registry_path"],
            "unit_flake_dir": unit_info["flake_dir"],
            "unit_exec_scripts": unit_info["exec_scripts"],
            "recorded_at": mcr._format_utc(self.now),
        }
        mcr._write_json_with_sidecar(rv_path, rv_payload)
        lr._verify_revert_receipt(
            revert_receipt_path=rv_path, host="vps-hub", rollout_id=self.rollout_id,
            deploy_remote_url=self.vps_url, deploy_branch="deploy-vps-hub",
            previous_deploy_sha=self.prev_sha, restored_sha=self.prev_sha,
            revert_strategy="cas", approval_sha256=ap_sha,
            kit_manifest_sha256=km_sha, unit_info=unit_info,
        )
        for label, alt_info in (
            ("indirect-to-direct", {**unit_info, "raw_flake_uri": unit_info["flake_uri"], "registry_path": ""}),
            ("alias-to-alias", {**unit_info, "raw_flake_uri": "other-alias#vps-hub"}),
        ):
            with self.subTest(m3=label):
                with self.assertRaisesRegex(ValueError, "unit_raw_flake_uri"):
                    lr._verify_revert_receipt(
                        revert_receipt_path=rv_path, host="vps-hub", rollout_id=self.rollout_id,
                        deploy_remote_url=self.vps_url, deploy_branch="deploy-vps-hub",
                        previous_deploy_sha=self.prev_sha, restored_sha=self.prev_sha,
                        revert_strategy="cas", approval_sha256=ap_sha,
                        kit_manifest_sha256=km_sha, unit_info=alt_info,
                    )
        rv_missing = self.tmp / "r29-m3-rv-missing.json"
        mcr._write_json_with_sidecar(rv_missing, {k: v for k, v in rv_payload.items() if k != "unit_raw_flake_uri"})
        with self.assertRaisesRegex(ValueError, "missing required unit_raw_flake_uri"):
            lr._verify_revert_receipt(
                revert_receipt_path=rv_missing, host="vps-hub", rollout_id=self.rollout_id,
                deploy_remote_url=self.vps_url, deploy_branch="deploy-vps-hub",
                previous_deploy_sha=self.prev_sha, restored_sha=self.prev_sha,
                revert_strategy="cas", approval_sha256=ap_sha,
                kit_manifest_sha256=km_sha, unit_info=unit_info,
            )


if __name__ == "__main__":
    unittest.main()
