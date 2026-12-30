#!/usr/bin/env python3
"""Offline unit tests for linux_promote.py:
- stock NixOS ExecStart referenced store-script --flake verification for BOTH vps-hub and dann
  (including drop-in ExecStart= resets, systemd prefixes, github:owner/repo/branch?dir=nixos#host),
- scheduled-activation exclusion (nixos-upgrade.timer inactive+masked, service inactive, zero queued jobs),
- verified push remote URL, executing host identity (hostname + paseo.pid + daemon status),
- strict gate order (quiet/capture/timer-exclusion BEFORE final controller-consume immediately before mutation),
- terminal controller-complete reconciliation for both pre-promote and pre-activate,
- held-grant sibling revocation race across distinct host-local state copies, and
- delayed grant expiry rejection at controller-consume.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_promote as lp  # noqa: E402
import mac_canary_receipt as mcr  # noqa: E402


def _dbus_getall_json(
    *,
    load: str = "loaded",
    reload: bool = False,
    frag: str = "/etc/systemd/system/nixos-upgrade.service",
    dropins: list[str] | tuple[str, ...] = (),
    pam: str = "",
    user: str = "",
    wd: str = "",
    env: list[str] | tuple[str, ...] = (),
    unset: list[str] | tuple[str, ...] = (),
    ex: list[list[object]] | tuple[list[object], ...] = (),
) -> str:
    return json.dumps({
        "type": "a{sv}",
        "data": [{
            "LoadState": {"type": "s", "data": load},
            "NeedDaemonReload": {"type": "b", "data": reload},
            "FragmentPath": {"type": "s", "data": frag},
            "DropInPaths": {"type": "as", "data": list(dropins)},
            "PAMName": {"type": "s", "data": pam},
            "User": {"type": "s", "data": user},
            "WorkingDirectory": {"type": "s", "data": wd},
            "Environment": {"type": "as", "data": list(env)},
            "UnsetEnvironment": {"type": "as", "data": list(unset)},
            "ExecStartEx": {"type": "a(sasasttttuii)", "data": list(ex)},
        }],
    }) + "\n"


def _make_loaded_dbus_getall_output(unit_text: str) -> str:
    fragment = "/etc/systemd/system/nixos-upgrade.service"
    cat_headers = [
        raw.strip()[2:].strip().split(" -> ", 1)[0]
        for raw in unit_text.splitlines()
        if raw.strip().startswith("# /")
    ]
    dropins = [h for h in cat_headers if h != fragment]
    user = ""
    wd = ""
    raw_env: dict[str, str] = {}
    unset_entries: list[str] = []
    exec_ex: list[list[object]] = []
    try:
        ctx = lp._extract_service_exec_context(unit_text)
        user = ctx["user"]
        wd = ctx["working_directory"]
        raw_env = ctx["raw_env"]
        unset_entries = ctx["unset_env_entries"]
        exec_starts = lp._extract_effective_exec_starts(unit_text)
        if len(exec_starts) == 1:
            toks = shlex.split(exec_starts[0])
            if toks:
                ep, pref = lp._parse_systemd_exec_prefixes(toks[0])
                flags = sorted(lp._expected_dbus_exec_flags(pref))
                exec_ex = [[ep, [ep, *toks[1:]], flags, 0, 0, 0, 0, 0, 0, 0]]
    except ValueError:
        pass
    return _dbus_getall_json(
        frag=fragment,
        dropins=dropins,
        user=user,
        wd=wd,
        env=[f"{k}={v}" for k, v in sorted(raw_env.items())],
        unset=unset_entries,
        ex=exec_ex,
    )


def _make_unit_runner(
    unit_text: str,
    *,
    loaded_props_stdout: str | None = None,
    raw_cat: bool = False,
):
    cat_text = (
        unit_text
        if (raw_cat or unit_text.lstrip().startswith("# /"))
        else "# /etc/systemd/system/nixos-upgrade.service\n" + unit_text
    )
    def_props_out = _make_loaded_dbus_getall_output(cat_text)
    eff_props_out = def_props_out if loaded_props_stdout is None else loaded_props_stdout

    def _run(argv, *, label="inspect nixos-upgrade unit", **kw):
        if label == "inspect nixos-upgrade loaded properties":
            return subprocess.CompletedProcess(argv, 0, eff_props_out, "")
        return subprocess.CompletedProcess(argv, 0, cat_text, "")

    return _run


def _hex(ch: str, n: int = 64) -> str:
    return ch * n


class LinuxPromoteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._key_tmp = tempfile.TemporaryDirectory()
        kdir = Path(cls._key_tmp.name)
        cls.op_key = kdir / "op_ed25519"
        cls.wrong_key = kdir / "wrong_ed25519"
        subprocess.run(
            ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(cls.op_key)],
            check=True,
        )
        subprocess.run(
            ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(cls.wrong_key)],
            check=True,
        )
        cls.op_pubkey = cls.op_key.with_name(cls.op_key.name + ".pub").read_text(encoding="utf-8").strip()
        cls.wrong_pubkey = cls.wrong_key.with_name(cls.wrong_key.name + ".pub").read_text(encoding="utf-8").strip()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._key_tmp.cleanup()

    def _write_signed_switch_card_event(
        self,
        out_dir: Path,
        *,
        question_card_id: str,
        host: str = "vps-hub",
        expected_server_id: str | None = None,
        rollout_id: str | None = None,
        grant_id: str,
        switch_unit: str,
        observed_fence_state: str = "exited_nonzero",
        disposition: str = "unsubmitted_pre_launch_refusal",
        observed_revision: str | None = None,
        call_status: str = "completed",
        selected_option: str | None = None,
        options: list[str] | None = None,
        question_override: str | None = None,
        tool_name: str = "ask_question",
        answered_at: str | None = None,
        signing_key: Path | None = None,
    ) -> tuple[Path, Path]:
        eff_sid = expected_server_id or lp.HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]
        eff_rollout = rollout_id or self.rollout_id
        eff_rev = (observed_revision or self.prev_sha).lower()
        scope_str = (
            f"host={host} expected_server_id={eff_sid} rollout_id={eff_rollout} "
            f"grant_id={grant_id} switch_unit={switch_unit} "
            f"observed_fence_state={observed_fence_state} disposition={disposition} "
            f"observed_revision={eff_rev}"
        )
        approve_opt = f"APPROVE switch_exit_resolution {scope_str}"
        deny_opt = "DENY — keep controller slot fenced"
        eff_options = options if options is not None else [approve_opt, deny_opt]
        eff_selected = approve_opt if (selected_option is None and call_status == "completed") else selected_option
        event = {
            "schema": 1,
            "kind": "paseo_question_card_event",
            "event_id": f"evt-{question_card_id}",
            "question_card_id": question_card_id,
            "agent_id": "01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            "server_id": "srv_Tx7RCZhoP1fs",
            "tool_name": tool_name,
            "question": question_override if question_override is not None else f"Authorize switch-exit resolution? {scope_str}",
            "options": eff_options,
            "call_status": call_status,
            "selected_option": eff_selected,
            "answered_at": answered_at or mcr._format_utc(mcr._utc_now()),
        }
        out_dir.mkdir(parents=True, exist_ok=True)
        ev_path = out_dir / f"{question_card_id}-event.json"
        sig_path = ev_path.with_name(ev_path.name + ".sig")
        if sig_path.exists():
            sig_path.unlink()
        ev_path.write_bytes((json.dumps(event, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        subprocess.run(
            [
                "/usr/bin/ssh-keygen", "-q", "-Y", "sign",
                "-f", str(signing_key or self.op_key),
                "-n", mcr.SWITCH_APPROVAL_NAMESPACE,
                str(ev_path),
            ],
            check=True,
        )
        return ev_path, sig_path

    def _ingest_signed_switch_card(self, out_dir: Path, **kw) -> dict[str, Any]:
        import contextlib
        import io

        ev_path, sig_path = self._write_signed_switch_card_event(out_dir, **kw)
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            rc = mcr.main([
                "controller-ingest-switch-approval",
                "--control-dir", str(self.auth_ctrl),
                "--event-file", str(ev_path),
                "--sig-file", str(sig_path),
            ])
        if rc != 0:
            raise ValueError(stderr_buf.getvalue() or stdout_buf.getvalue() or f"ingest failed rc={rc}")
        return json.loads(stdout_buf.getvalue())

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.repo = self.tmp / "paseo-repo"
        (self.repo / ".ade").mkdir(parents=True)
        (self.repo / "docs" / "rollout").mkdir(parents=True)
        (self.repo / "scripts" / "rollout").mkdir(parents=True)
        (self.repo / ".ade" / "rollout.toml").write_text("schema = 1\n", encoding="utf-8")
        (self.repo / "docs" / "rollout" / "RUNBOOK.md").write_text("# runbook\n", encoding="utf-8")
        (self.repo / "docs" / "rollout" / "lessons.md").write_text("# lessons\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "cs.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "linux_promote.py").write_text("# ok\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "fork10_quiet_gate.py").write_text("# quiet\n", encoding="utf-8")
        (self.repo / "scripts" / "rollout" / "fork10_wait_ready.py").write_text("# ready\n", encoding="utf-8")

        # Real bare remotes + local deploy checkouts for vps-hub and dann
        self.bare_vps = self.tmp / "remote-site-djbclark.git"
        self.bare_dann = self.tmp / "remote-site-dann.git"
        self.vps_url = "https://github.com/frdminc/site-djbclark.git"
        self.dann_url = "https://github.com/djbclark/site-dann.git"
        subprocess.run(["git", "init", "--bare", "-q", str(self.bare_vps)], check=True)
        subprocess.run(["git", "init", "--bare", "-q", str(self.bare_dann)], check=True)

        self.deploy_repo = self.tmp / "site-djbclark"
        self.deploy_repo.mkdir()
        subprocess.run(["git", "-C", str(self.deploy_repo), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.deploy_repo), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.deploy_repo), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(self.deploy_repo), "remote", "add", "origin", self.vps_url], check=True)
        (self.deploy_repo / "flake.nix").write_text("{ version = 0; }\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.deploy_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.deploy_repo), "commit", "-q", "-m", "prior deployed v0.19.3"], check=True)
        self.prev_sha = subprocess.run(
            ["git", "-C", str(self.deploy_repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        subprocess.run(
            ["git", "-C", str(self.deploy_repo), "push", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
            check=True,
        )
        (self.deploy_repo / "flake.nix").write_text("{ version = 1; }\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.deploy_repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.deploy_repo), "commit", "-q", "-m", "v0.21.1 pin"], check=True)
        self.target_sha = subprocess.run(
            ["git", "-C", str(self.deploy_repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()

        self.dann_deploy_repo = self.tmp / "site-dann"
        shutil.copytree(self.deploy_repo, self.dann_deploy_repo)
        subprocess.run(
            ["git", "-C", str(self.dann_deploy_repo), "remote", "set-url", "origin", self.dann_url],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.dann_deploy_repo), "push", "-q", str(self.bare_dann), f"{self.prev_sha}:refs/heads/deploy-dann"],
            check=True,
        )

        # Stock NixOS unit-script files on disk for both vps-hub and dann
        self.vps_unit_script = self.tmp / "nix-store-vps-unit-script-nixos-upgrade-start" / "bin" / "nixos-upgrade-start"
        self.vps_unit_script.parent.mkdir(parents=True)
        self.vps_unit_script.write_text(
            "#!/nix/store/fake-bash/bin/bash\n"
            "set -e\n"
            "/nix/store/fake-nixos-rebuild/bin/nixos-rebuild switch --flake 'github:frdminc/site-djbclark/deploy-vps-hub?dir=nixos#vps-hub' --refresh\n",
            encoding="utf-8",
        )
        self.dann_unit_script = self.tmp / "nix-store-dann-unit-script-nixos-upgrade-start" / "bin" / "nixos-upgrade-start"
        self.dann_unit_script.parent.mkdir(parents=True)
        self.dann_unit_script.write_text(
            "#!/nix/store/fake-bash/bin/bash\n"
            "set -e\n"
            "/nix/store/fake-nixos-rebuild/bin/nixos-rebuild switch --flake 'github:djbclark/site-dann/deploy-dann?dir=nixos#dann' --refresh\n",
            encoding="utf-8",
        )

        # Single authoritative controller directory (simulating live bigmac controller)
        self.auth_ctrl = self.tmp / "authoritative-controller"
        self.auth_ctrl.mkdir(mode=0o700)
        self.kit_manifest = self.auth_ctrl / "kit-manifest.json"
        km = mcr.build_kit_manifest(repo_root=self.repo, out_path=self.kit_manifest)

        self.now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.rollout_id = "paseo-v0.21.1-fork13-20261211"
        mhome_dir = self.tmp / "mac-paseo-home"
        mhome_dir.mkdir()
        (mhome_dir / "paseo.pid").write_text(
            json.dumps({"pid": 3003, "serverId": "srv_Tx7RCZhoP1fs"}), encoding="utf-8"
        )
        mhome = str(mhome_dir)
        mrun = str(self.tmp / "mac-run")
        morun = str(self.tmp / "mac-online")
        app = self.tmp / "Paseo.app"
        res = app / "Contents" / "Resources"
        res.mkdir(parents=True)
        asar = res / "app.asar"
        asar.write_bytes(b"asar-v0211-fork13")
        (res / "disable-app-updates").write_text("disabled\n", encoding="utf-8")
        zip_path = self.tmp / "Paseo-0.21.1-arm64.zip"
        zip_path.write_bytes(b"zip-v0211-fork13")
        log_file = self.tmp / "main.log"
        log_file.write_text("info: Paseo started\n", encoding="utf-8")
        cdhash = _hex("c", 40)

        self.pins = {
            "rollout_id": self.rollout_id,
            "source_sha": _hex("a", 40),
            "tree_sha": _hex("b", 40),
            "release_tag": "v0.21.1-fork13",
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 13",
            "macos_zip_sha256": hashlib.sha256(zip_path.read_bytes()).hexdigest(),
            "macos_asar_sha256": hashlib.sha256(asar.read_bytes()).hexdigest(),
            "macos_cdhash": cdhash,
            "macos_team_id": "XWZC8G497C",
            "macos_cert_sha256": "7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150",
            "kit_manifest_sha256": km["kit_manifest_sha256"],
            "expected_canary_run_dir": mrun,
            "linux_deploy_remotes": {
                "vps-hub": self.vps_url,
                "dann": self.dann_url,
            },
            "operator_signing_public_keys": [self.op_pubkey],
        }
        mcr._write_json_with_sidecar(self.auth_ctrl / "pins.json", self.pins)
        mcr.write_control_state(
            control_state_path=self.auth_ctrl / "control_state.json",
            pins_file=self.auth_ctrl / "pins.json",
            admitted_hosts=["vps-hub", "dann"],
            expected_canary_run_dir=mrun,
            now=self.now,
        )

        # Build valid unbroken mac canary PASS receipt in authoritative controller dir
        ev = self.tmp / "ev"
        ev.mkdir()
        t0 = self.now - dt.timedelta(minutes=20)
        fmt = lambda delta_m: (t0 + dt.timedelta(minutes=delta_m)).strftime("%Y-%m-%dT%H:%M:%SZ")
        (ev / "bi.json").write_text(json.dumps({
            "observed_at": fmt(0), "server_id": "srv_Tx7RCZhoP1fs", "paseo_home": mhome, "supervisor_pid": 1001,
        }), encoding="utf-8")
        (ev / "r.json").write_text(json.dumps({
            "ok": True, "observed_at": fmt(2), "server_id": "srv_Tx7RCZhoP1fs", "paseo_home": mhome, "restarts": 0,
            "before_supervisor": {"pid": 1001, "start_time": 1700000000},
            "after_supervisor": {"pid": 2002, "start_time": 1700000120, "worker_pid": 2003},
        }), encoding="utf-8")
        (ev / "ai.json").write_text(json.dumps({
            "ok": True, "match": True, "observed_at": fmt(3), "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": mhome, "supervisor_pid": 2002, "differences": [],
        }), encoding="utf-8")
        (ev / "p.json").write_text(json.dumps({
            "ok": True, "status": "PASS", "observed_at": fmt(4), "host": "mac", "server_id": "srv_Tx7RCZhoP1fs",
            "paseo_home": mhome, "supervisor_pid": 2002,
            "plugins": [{"id": "vitals", "outcome": "current", "version": "1.3.1"}],
        }), encoding="utf-8")
        (ev / "smoke.log").write_text("SMOKE PASS\n", encoding="utf-8")
        mcr.record_smoke_receipt(
            host="mac", run_dir=mrun, paseo_home=mhome, readiness_after=ev / "r.json",
            smoke_log=ev / "smoke.log", pins_file=self.auth_ctrl / "pins.json",
            out_path=ev / "s.json", now=t0 + dt.timedelta(minutes=5),
        )
        (ev / "pq.json").write_text(json.dumps({
            "observed_at": fmt(6), "server_id": "srv_Tx7RCZhoP1fs", "paseo_home": mhome,
            "supervisor": {"pid": 2002, "started": 1700000120},
        }), encoding="utf-8")
        (ev / "pqr.json").write_text(json.dumps({
            "ok": True, "observed_at": fmt(8), "server_id": "srv_Tx7RCZhoP1fs", "paseo_home": mhome, "restarts": 0,
            "before_supervisor": {"pid": 2002, "start_time": 1700000120},
            "after_supervisor": {"pid": 3003, "start_time": 1700000480, "worker_pid": 3004},
        }), encoding="utf-8")
        mcr.inspect_updater_bundle(
            host="mac", app_path=app, zip_path=zip_path, paseo_home=mhome_dir,
            run_dir=morun, log_file=log_file, out_path=ev / "ue.json",
            codesign_fn=lambda _p: f"CDHash={cdhash}\nTeamIdentifier=XWZC8G497C\n",
            cert_sha256_fn=lambda _p: "7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150",
            now=t0 + dt.timedelta(minutes=8, seconds=30),
        )
        mcr.record_online_quit_receipt(
            host="mac", run_dir=mrun, online_run_dir=morun, paseo_home=mhome,
            pre_quit_capture=ev / "pq.json", post_quit_readiness=ev / "pqr.json",
            updater_evidence=ev / "ue.json", pins_file=self.auth_ctrl / "pins.json",
            out_path=ev / "oq.json", now=t0 + dt.timedelta(minutes=9),
        )
        mcr.produce_receipt(
            rollout_id=self.rollout_id, run_dir=mrun, pins_file=self.auth_ctrl / "pins.json",
            before_identity=ev / "bi.json", readiness_after=ev / "r.json", after_identity=ev / "ai.json",
            plugin_inventory=ev / "p.json", smoke_receipt=ev / "s.json",
            pre_quit_capture=ev / "pq.json", post_quit_readiness=ev / "pqr.json",
            online_quit_receipt=ev / "oq.json", out_path=self.auth_ctrl / "mac-canary-pass.json",
            now=t0 + dt.timedelta(minutes=10),
        )

        # Distinct host-local detached two-file control snapshots for vps-hub and dann
        # (NO .control_state.json.generations/ directory on detached hosts).
        self.vps_ctrl = self.tmp / "host-vps-hub-ctrl"
        self.dann_ctrl = self.tmp / "host-dann-ctrl"
        detached_files = (
            "control_state.json",
            "control_state.json.sha256",
            "pins.json",
            "pins.json.sha256",
            "kit-manifest.json",
            "kit-manifest.json.sha256",
            "mac-canary-pass.json",
            "mac-canary-pass.json.sha256",
        )
        for dest_ctrl in (self.vps_ctrl, self.dann_ctrl):
            dest_ctrl.mkdir(mode=0o700)
            for fname in detached_files:
                src_f = self.auth_ctrl / fname
                if src_f.exists():
                    shutil.copy2(src_f, dest_ctrl / fname)

        self.vps_run = self.tmp / "vps-hub-run"
        self.vps_run.mkdir(mode=0o700)
        self.dann_run = self.tmp / "dann-run"
        self.dann_run.mkdir(mode=0o700)

        self.vps_home = self.tmp / "vps-service-home"
        self.vps_home.mkdir()
        (self.vps_home / "paseo.pid").write_text(
            json.dumps({"pid": 4001, "serverId": "srv_N-kMZYxz7uv1"}), encoding="utf-8"
        )
        (self.vps_home / "server-id").write_text("srv_N-kMZYxz7uv1\n", encoding="utf-8")
        self.dann_home = self.tmp / "dann-service-home"
        self.dann_home.mkdir()
        (self.dann_home / "paseo.pid").write_text(
            json.dumps({"pid": 5001, "serverId": "srv_DIviLykMZPIM"}), encoding="utf-8"
        )
        (self.dann_home / "server-id").write_text("srv_DIviLykMZPIM\n", encoding="utf-8")

        self.eval_out = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15"
        self.eval_drv = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv"
        self.vps_approval = self.vps_run / "approval.json"
        mcr.issue_approval_receipt(
            out_path=self.vps_approval,
            question_card_id="qc-vps-hub-01",
            issued_by="bigmac-lead",
            host="vps-hub",
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            target_sha=self.target_sha,
            rollout_id=self.rollout_id,
            accept_mutable_branch_race=True,
            race_recovery_owner="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            race_recovery_deadline_utc="2026-12-11T19:00:00Z",
            now=self.now,
        )
        self.dann_approval = self.dann_run / "approval.json"
        mcr.issue_approval_receipt(
            out_path=self.dann_approval,
            question_card_id="qc-dann-01",
            issued_by="bigmac-lead",
            host="dann",
            deploy_remote_url=self.dann_url,
            deploy_branch="deploy-dann",
            target_sha=self.target_sha,
            rollout_id=self.rollout_id,
            accept_mutable_branch_race=True,
            race_recovery_owner="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            race_recovery_deadline_utc="2026-12-11T19:00:00Z",
            now=self.now,
        )
        self.controller_cmd = (
            f"{shlex.quote(sys.executable)} -I -B {shlex.quote(str(lp.HERE / 'mac_canary_receipt.py'))}"
        )
        self.valid_dropin_body = (
            "[Timer]\nOnCalendar=\nOnActiveSec=\nOnBootSec=\n"
            "OnStartupSec=\nOnUnitActiveSec=\nOnUnitInactiveSec=\nPersistent=false\n"
        )
        self.safe_local_clock = lambda: dt.datetime(2026, 12, 11, 14, 0, 0, tzinfo=dt.timezone.utc)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _hybrid_runner(
        self,
        *,
        host: str = "vps-hub",
        fail_label: str | None = None,
        calls: list[str] | None = None,
        daemon_server_id: str | None = None,
        unit_text: str | None = None,
        timer_state: str | None = None,
        timer_excluded_state: str | None = None,
        host_tz: str = "UTC",
        service_state: str | None = None,
        list_jobs: str = "",
        activated_rev: str | None = None,
        pre_activate_rev: str | None = None,
        target_epoch: int | None = None,
    ):
        """Runs REAL git & REAL authoritative controller cmds; stubs systemd with stock NixOS store-script layout."""
        expected_sid = daemon_server_id or lp.HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]
        unit_script = self.vps_unit_script if host == "vps-hub" else self.dann_unit_script
        default_unit = (
            "# /etc/systemd/system/nixos-upgrade.service\n"
            "[Unit]\n"
            "Description=NixOS Upgrade\n"
            "[Service]\n"
            f"ExecStart={unit_script}\n"
        )
        default_timer_excluded = (
            "ActiveState=inactive\n"
            "SubState=dead\n"
            "LoadState=loaded\n"
            "UnitFileState=enabled\n"
            f"DropInPaths={lp.HOLD_DROPIN_PATH}\n"
            "TimersCalendar=\n"
            "NextElapseUSecRealtime=n/a\n"
            "NextElapseUSecMonotonic=n/a\n"
        )
        default_timer_active = (
            "ActiveState=active\n"
            "SubState=waiting\n"
            "LoadState=loaded\n"
            "UnitFileState=enabled\n"
            "DropInPaths=\n"
            "TimersCalendar={ OnCalendar=*-*-* 04:00:00 }\n"
            "NextElapseUSecRealtime=Fri 2026-12-11 20:00:00 UTC\n"
            "NextElapseUSecMonotonic=0\n"
        )
        default_service = "ActiveState=inactive\nSubState=dead\nLoadState=loaded\nInvocationID=inv-before\n"
        default_post_service = (
            "ActiveState=inactive\nSubState=dead\nLoadState=loaded\n"
            "InvocationID=inv-after\nResult=success\n"
            "ExecMainStartTimestamp=Fri 2026-12-11 14:00:05 UTC\n"
        )
        default_target_epoch = str(
            target_epoch
            if target_epoch is not None
            else int(dt.datetime(2026, 12, 11, 14, 0, 0, tzinfo=dt.timezone.utc).timestamp())
        )
        effective_unit = default_unit if unit_text is None else unit_text
        effective_timer_excl = default_timer_excluded if timer_state is None else timer_state
        effective_timer_active = default_timer_active if timer_state is None else timer_state
        if timer_excluded_state is not None:
            effective_timer_excl = timer_excluded_state
        effective_service = default_service if service_state is None else service_state
        effective_rev = self.target_sha if activated_rev is None else activated_rev
        effective_pre_rev = self.prev_sha if pre_activate_rev is None else pre_activate_rev

        def runner(argv, *, label, capture=True, timeout=360, env=None):
            if calls is not None:
                calls.append(label)
            if fail_label and label == fail_label:
                raise RuntimeError(f"injected failure at {label}")
            if argv[0] == "git" or "controller-" in label:
                mapped = argv
                if argv[0] == "git" and any(a in ("push", "ls-remote") for a in argv):
                    mapped = [
                        str(self.bare_vps) if a == self.vps_url else (str(self.bare_dann) if a == self.dann_url else a)
                        for a in argv
                    ]
                return lp._run_cmd(mapped, label=label, capture=capture, timeout=timeout, env=env)
            if label == "verify local daemon server_id":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({"localDaemon": "running", "connectedDaemon": "reachable", "serverId": expected_sid}),
                    "",
                )
            if label == "inspect nixos-upgrade unit":
                cat_text = (
                    effective_unit
                    if effective_unit.lstrip().startswith("# /")
                    else "# /etc/systemd/system/nixos-upgrade.service\n" + effective_unit
                )
                return subprocess.CompletedProcess(argv, 0, cat_text, "")
            if label == "inspect nixos-upgrade loaded properties":
                cat_text = (
                    effective_unit
                    if effective_unit.lstrip().startswith("# /")
                    else "# /etc/systemd/system/nixos-upgrade.service\n" + effective_unit
                )
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    _make_loaded_dbus_getall_output(cat_text),
                    "",
                )
            if label == "check nixos-upgrade.timer excluded":
                return subprocess.CompletedProcess(argv, 0, effective_timer_excl, "")
            if label == "check nixos-upgrade.timer state":
                return subprocess.CompletedProcess(argv, 0, effective_timer_active, "")
            if label == "read host timezone":
                return subprocess.CompletedProcess(argv, 0, host_tz + "\n", "")
            if label == "read target UTC clock":
                return subprocess.CompletedProcess(argv, 0, default_target_epoch + "\n", "")
            if label == "read target UTC clock (post-push)":
                return subprocess.CompletedProcess(argv, 0, str(int(default_target_epoch) + 5) + "\n", "")
            if label == "read target UTC clock (post-activation)":
                return subprocess.CompletedProcess(argv, 0, str(int(default_target_epoch) + 10) + "\n", "")
            if label in ("check nixos-upgrade.service inactive", "verify nixos-upgrade.service unchanged post-switch"):
                return subprocess.CompletedProcess(argv, 0, effective_service, "")
            if label in ("check no queued nixos-upgrade jobs", "verify zero queued nixos-upgrade jobs post-switch"):
                return subprocess.CompletedProcess(argv, 0, list_jobs, "")
            if label == "verify promote switch target identity":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({"ok": True, "hostname": host, "server_id": expected_sid}),
                    "",
                )
            if label == "fence promote switch launch":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "status": "exited", "state": "exited", "returncode": 0,
                        "hostname": host, "server_id": expected_sid,
                    }),
                    "",
                )
            if label == "pinned nixos-rebuild switch activation":
                if argv and argv[0] != "ssh" and len(argv) >= 13 and argv[4] == lp._TARGET_SWITCH_LAUNCHER_CODE:
                    fence_dir = Path(argv[5])
                    sw_unit = argv[6]
                    fence_dir.mkdir(parents=True, exist_ok=True)
                    state_path = fence_dir / f".promote-switch-{sw_unit}.json"
                    payload = {
                        "schema": 1,
                        "host": argv[7],
                        "rollout_id": argv[8],
                        "grant_id": argv[9],
                        "switch_unit": sw_unit,
                        "state": "exited",
                        "returncode": 0,
                        "launcher_pid": os.getpid(),
                        "updated_at": mcr._format_utc(self.now),
                    }
                    mcr._atomic_write_0600(state_path, (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"))
                return subprocess.CompletedProcess(argv, 0, '{"status":"ready"}', "")
            if label == "check promote switch unit exited":
                show_text = (
                    "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
                    "MainPID=0\nControlPID=0\nControlGroup=\nResult=\nInvocationID=\n"
                )
                if argv and argv[0] == "ssh":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        json.dumps({"ok": True, "hostname": host, "server_id": expected_sid, "stdout": show_text}),
                        "",
                    )
                return subprocess.CompletedProcess(argv, 0, show_text, "")
            if label == "check no queued promote switch jobs":
                if argv and argv[0] == "ssh":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        json.dumps({"ok": True, "hostname": host, "server_id": expected_sid, "stdout": ""}),
                        "",
                    )
                return subprocess.CompletedProcess(argv, 0, "", "")
            if label == "probe remote cgroup v2":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({"status": "absent", "hostname": host, "server_id": expected_sid}),
                    "",
                )
            if label == "check not already activated":
                return subprocess.CompletedProcess(argv, 0, effective_pre_rev + "\n", "")
            if label == "verify promote switch target revision":
                if argv and argv[0] == "ssh":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        json.dumps({
                            "ok": True, "hostname": host, "server_id": expected_sid,
                            "stdout": effective_pre_rev + "\n",
                        }),
                        "",
                    )
                return subprocess.CompletedProcess(argv, 0, effective_pre_rev + "\n", "")
            if label == "verify activated configuration-revision":
                return subprocess.CompletedProcess(argv, 0, effective_rev + "\n", "")
            if label == "verify post-activation paseo.service ExecStart":
                return subprocess.CompletedProcess(
                    argv, 0,
                    f"{{ path={self.eval_out}/bin/paseo-server ; argv[]={self.eval_out}/bin/paseo-server ; }}\n",
                    "",
                )
            if label == "evaluate NixOS services.paseo.package":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "outPath": self.eval_out,
                        "drvPath": self.eval_drv,
                        "name": "paseo-bin-0.21.1-fork15",
                        "srcUrl": "https://example.invalid/paseo.tar.gz",
                        "srcHash": "sha256-3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d0=",
                    }),
                    "",
                )
            return subprocess.CompletedProcess(argv, 0, '{"status":"ready"}', "")

        return runner

    def test_stock_nixos_unit_store_script_verification_both_fleet_hosts(self) -> None:
        """Directly test stock NixOS generated unit + store script shapes matching BOTH
        site-djbclark/nixos/vps-hub/configuration.nix and site-dann/nixos/dann/configuration.nix,
        including drop-in ExecStart= reset and systemd prefixes."""
        store = self.tmp / "nix-store"
        vps_script = store / "abc123-unit-script-nixos-upgrade-start" / "bin" / "nixos-upgrade-start"
        vps_script.parent.mkdir(parents=True)
        vps_script.write_text(
            "#!/nix/store/bash/bin/bash\n"
            "set -e\n"
            "exec /nix/store/nr/bin/nixos-rebuild switch --flake 'github:djbclark/site-djbclark/deploy-vps-hub?dir=nixos#vps-hub' --refresh\n",
            encoding="utf-8",
        )
        dann_script = store / "def456-unit-script-nixos-upgrade-start" / "bin" / "nixos-upgrade-start"
        dann_script.parent.mkdir(parents=True)
        dann_script.write_text(
            "#!/nix/store/bash/bin/bash\n"
            "set -e\n"
            "/nix/store/nr/bin/nixos-rebuild switch \\\n"
            "  --flake github:djbclark/site-dann/deploy-dann?dir=nixos#dann\n",
            encoding="utf-8",
        )

        # 1. vps-hub stock unit with drop-in ExecStart= override + `+` prefix -> PASS
        vps_unit = (
            "[Service]\n"
            "ExecStart=/nix/store/old-wrong-script/bin/wrong\n"
            "# /etc/systemd/system/nixos-upgrade.service.d/override.conf\n"
            "[Service]\n"
            "ExecStart=\n"
            f"ExecStart=+{vps_script}\n"
        )
        info_vps = lp._verify_upgrade_unit_target(
            host="vps-hub",
            deploy_remote_url="git@github.com:djbclark/site-djbclark.git",
            deploy_branch="deploy-vps-hub",
            upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
            runner=_make_unit_runner(vps_unit),
        )
        self.assertEqual(info_vps["canonical_repo"], "github.com/djbclark/site-djbclark")
        self.assertEqual(info_vps["deploy_branch"], "deploy-vps-hub")
        self.assertEqual(info_vps["flake_attr"], "vps-hub")

        # 2. dann stock unit -> PASS
        dann_unit = f"[Service]\nExecStart={dann_script}\n"
        info_dann = lp._verify_upgrade_unit_target(
            host="dann",
            deploy_remote_url="https://github.com/djbclark/site-dann.git",
            deploy_branch="deploy-dann",
            upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
            runner=_make_unit_runner(dann_unit),
        )
        self.assertEqual(info_dann["canonical_repo"], "github.com/djbclark/site-dann")
        self.assertEqual(info_dann["deploy_branch"], "deploy-dann")
        self.assertEqual(info_dann["flake_attr"], "dann")

        # 3. Wrong repo (site-djbclark script inspected for dann) -> FAIL
        with self.assertRaisesRegex(ValueError, "flake repo .* != approved"):
            lp._verify_upgrade_unit_target(
                host="dann",
                deploy_remote_url="https://github.com/djbclark/site-dann.git",
                deploy_branch="deploy-dann",
                upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                runner=_make_unit_runner(vps_unit),
            )

        # 4. Wrong host attr (#dann on vps-hub) -> FAIL
        bad_attr = store / "bad-attr" / "bin" / "nixos-upgrade-start"
        bad_attr.parent.mkdir(parents=True)
        bad_attr.write_text(
            "#!/bin/sh\nnixos-rebuild switch --flake 'github:djbclark/site-djbclark/deploy-vps-hub?dir=nixos#dann'\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "flake attribute #dann .* != target host #vps-hub"):
            lp._verify_upgrade_unit_target(
                host="vps-hub",
                deploy_remote_url="https://github.com/djbclark/site-djbclark.git",
                deploy_branch="deploy-vps-hub",
                upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                runner=_make_unit_runner(f"[Service]\nExecStart={bad_attr}\n"),
            )

        # 5. Missing ExecStart store script -> FAIL
        with self.assertRaisesRegex(ValueError, "ExecStart script does not exist"):
            lp._verify_upgrade_unit_target(
                host="vps-hub",
                deploy_remote_url="https://github.com/djbclark/site-djbclark.git",
                deploy_branch="deploy-vps-hub",
                upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                runner=_make_unit_runner("[Service]\nExecStart=/nix/store/nonexistent/bin/nixos-upgrade-start\n"),
            )

    def test_scheduled_timer_and_queued_jobs_block_before_push_and_activation(self) -> None:
        """Per 2026-12-25 ruling (#1935), active nixos-upgrade.timer is allowed outside
        02:30-05:30 local time, while active/queued service, existing hold files, or reboot-window
        local time MUST ALL fail closed BEFORE git push (zero push!)."""
        for label, kw, clock_fn, exists_fn, pattern in (
            (
                "active upgrade service",
                {"service_state": "ActiveState=activating\nSubState=start\nLoadState=loaded\nInvocationID=inv-before\n"},
                self.safe_local_clock,
                lambda _p: False,
                "loaded/inactive/dead",
            ),
            (
                "queued upgrade job",
                {"list_jobs": "42 nixos-upgrade.service start waiting\n"},
                self.safe_local_clock,
                lambda _p: False,
                "queued systemd job conflicts",
            ),
            (
                "queued timer job",
                {"list_jobs": "43 nixos-upgrade.timer start waiting\n"},
                self.safe_local_clock,
                lambda _p: False,
                "queued systemd job conflicts",
            ),
            (
                "unparseable list-jobs line",
                {"list_jobs": "garbage line\n"},
                self.safe_local_clock,
                lambda _p: False,
                "unparseable systemctl list-jobs",
            ),
            (
                "duplicate systemd KV key",
                {"service_state": "ActiveState=inactive\nActiveState=inactive\nSubState=dead\nLoadState=loaded\n"},
                self.safe_local_clock,
                lambda _p: False,
                "duplicate key",
            ),
            (
                "contradictory SubState",
                {"service_state": "ActiveState=inactive\nSubState=running\nLoadState=loaded\nInvocationID=inv-before\n"},
                self.safe_local_clock,
                lambda _p: False,
                "loaded/inactive/dead",
            ),
            (
                "timer too close (<3600s)",
                {"timer_state": (
                    "ActiveState=active\nSubState=waiting\nLoadState=loaded\nUnitFileState=enabled\n"
                    "DropInPaths=\nTimersCalendar={ OnCalendar=*-*-* 14:30:00 }\n"
                    "NextElapseUSecRealtime=Fri 2026-12-11 14:30:00 UTC\nNextElapseUSecMonotonic=0\n"
                )},
                self.safe_local_clock,
                lambda _p: False,
                "minimum margin",
            ),
            (
                "local time inside 02:30-05:30 reboot guard window",
                {
                    "service_state": "ActiveState=inactive\nSubState=dead\nLoadState=loaded\nInvocationID=inv-before\n",
                    "target_epoch": int(dt.datetime(2026, 12, 11, 3, 15, 0, tzinfo=dt.timezone.utc).timestamp()),
                },
                lambda: dt.datetime(2026, 12, 11, 3, 15, 0, tzinfo=dt.timezone.utc),
                lambda _p: False,
                "02:30-05:30 no-reboot guard window",
            ),
            (
                "local time within margin before 02:30 window",
                {
                    "service_state": "ActiveState=inactive\nSubState=dead\nLoadState=loaded\nInvocationID=inv-before\n",
                    "target_epoch": int(dt.datetime(2026, 12, 11, 2, 0, 0, tzinfo=dt.timezone.utc).timestamp()),
                },
                lambda: dt.datetime(2026, 12, 11, 2, 0, 0, tzinfo=dt.timezone.utc),
                lambda _p: False,
                "02:30-05:30 no-reboot guard window",
            ),
            (
                "invalid host timezone",
                {"host_tz": "No/Such_Zone"},
                self.safe_local_clock,
                lambda _p: False,
                "invalid host timezone",
            ),
            (
                "existing /var/lib/hermes-migration/upgrade.hold outside live rollback",
                {},
                self.safe_local_clock,
                lambda p: p == lp.UPGRADE_HOLD_PATH,
                "outside a live rollback",
            ),
            (
                "existing timer hold drop-in outside live rollback",
                {},
                self.safe_local_clock,
                lambda p: p == lp.HOLD_DROPIN_PATH,
                "outside a live rollback",
            ),
        ):
            calls: list[str] = []
            with self.subTest(case=label):
                with self.assertRaisesRegex(ValueError, pattern):
                    lp.run_linux_promote(
                        host="vps-hub",
                        run_dir=self.vps_run,
                        paseo_home=self.vps_home,
                        paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                        deploy_repo=self.deploy_repo,
                        deploy_branch="deploy-vps-hub",
                        deploy_remote="origin",
                        target_sha=self.target_sha,
                        approval_file=self.vps_approval,
                        receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                        pins_file=self.vps_ctrl / "pins.json",
                        control_state_path=self.vps_ctrl / "control_state.json",
                        kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                        controller_cmd=self.controller_cmd,
                        controller_dir=str(self.auth_ctrl),
                        repo_root=self.repo,
                        apply=True,
                        runner=self._hybrid_runner(host="vps-hub", calls=calls, **kw),
                        hostname_fn=lambda: "vps-hub",
                        dropin_reader=lambda _p: self.valid_dropin_body,
                        path_exists_fn=exists_fn,
                        local_clock=clock_fn,
                        now=self.now,
                    )
                self.assertNotIn("deploy branch promotion push", calls)
                self.assertNotIn("pinned nixos-rebuild switch activation", calls)

    def test_linux_only_mode_and_active_timer_outside_reboot_window(self) -> None:
        # Missing receipt_path under non-linux-only pins MUST fail closed
        with self.assertRaisesRegex(ValueError, "--receipt is required unless pins_file sets rollout_scope='linux-only'"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=None,
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=False,
                runner=self._hybrid_runner(host="vps-hub"),
                hostname_fn=lambda: "vps-hub",
                path_exists_fn=lambda _p: False,
                local_clock=self.safe_local_clock,
                now=self.now,
            )

        # Configure linux-only pins + release record + root.inputs flake.lock + flake.nix + control_state
        import base64
        nar_hash = "sha256-" + ("B" * 43) + "="
        nix_rev = _hex("c", 40)
        tarball_hex = _hex("d", 64)
        tarball_sri = "sha256-" + base64.b64encode(bytes.fromhex(tarball_hex)).decode("ascii")
        lin_repo_root = self.tmp / "linux-kit-repo"
        shutil.copytree(self.repo, lin_repo_root)
        (lin_repo_root / "docs" / "rollout" / "fork15-release-record.json").write_text(json.dumps({
            "schema": 1,
            "source_sha": _hex("a", 40),
            "tree_sha": _hex("b", 40),
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": nix_rev,
            "paseo_nix_nar_hash": nar_hash,
            "paseo_nix_release_tag": "paseo-0.21.1-fork15-r5",
            "paseo_nix_tarball_url": "https://example.invalid/paseo.tar.gz",
            "paseo_nix_tarball_sri": tarball_sri,
            "paseo_nix_tarball_sha256": tarball_hex,
        }), encoding="utf-8")

        lin_repo = self.tmp / "linux-deploy-repo"
        shutil.copytree(self.deploy_repo, lin_repo)
        (lin_repo / "nixos").mkdir(exist_ok=True)
        (lin_repo / "nixos" / "flake.nix").write_text(
            '{\n'
            '  inputs.paseo-nix.url = "github:frdminc/paseo-nix";\n'
            '  outputs = { paseo-nix, ... }: {\n'
            '    nixosConfigurations.vps-hub = { modules = [ paseo-nix.nixosModules.default ]; };\n'
            '    nixosConfigurations.dann = { modules = [ paseo-nix.nixosModules.default ]; };\n'
            '  };\n'
            '}\n',
            encoding="utf-8",
        )
        (lin_repo / "nixos" / "flake.lock").write_text(json.dumps({
            "root": "root",
            "version": 7,
            "nodes": {
                "root": {"inputs": {"paseo-nix": "paseo-nix-real"}},
                "paseo-nix-real": {
                    "locked": {
                        "type": "github",
                        "owner": "frdminc",
                        "repo": "paseo-nix",
                        "rev": nix_rev,
                        "narHash": nar_hash,
                    }
                },
            },
        }), encoding="utf-8")
        subprocess.run(["git", "-C", str(lin_repo), "add", "nixos/flake.lock", "nixos/flake.nix"], check=True)
        subprocess.run(["git", "-C", str(lin_repo), "commit", "-q", "-m", "lock paseo-nix"], check=True)
        lin_sha = subprocess.run(
            ["git", "-C", str(lin_repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
        ).stdout.strip()

        vps_dir_script = self.tmp / "nix-store-vps-dir" / "nixos-upgrade-start"
        vps_dir_script.parent.mkdir(parents=True)
        vps_dir_script.write_text(
            "#!/bin/sh\nnixos-rebuild switch --flake 'github:frdminc/site-djbclark/deploy-vps-hub?dir=nixos#vps-hub'\n",
            encoding="utf-8",
        )
        dann_dir_script = self.tmp / "nix-store-dann-dir" / "nixos-upgrade-start"
        dann_dir_script.parent.mkdir(parents=True)
        dann_dir_script.write_text(
            "#!/bin/sh\nnixos-rebuild switch --flake 'github:djbclark/site-dann/deploy-dann?dir=nixos#dann'\n",
            encoding="utf-8",
        )
        vps_dir_unit = f"[Service]\nExecStart={vps_dir_script}\n"
        dann_dir_unit = f"[Service]\nExecStart={dann_dir_script}\n"

        linux_auth = self.tmp / "linux-auth-ctrl"
        linux_auth.mkdir(mode=0o700)
        km = mcr.build_kit_manifest(repo_root=lin_repo_root, out_path=linux_auth / "kit-manifest.json")
        linux_pins = {
            "rollout_scope": "linux-only",
            "rollout_id": self.rollout_id,
            "source_sha": _hex("a", 40),
            "tree_sha": _hex("b", 40),
            "new_version": "0.21.1",
            "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": nix_rev,
            "paseo_nix_tarball_sha256": tarball_hex,
            "kit_manifest_sha256": km["kit_manifest_sha256"],
            "linux_deploy_remotes": {
                "vps-hub": self.vps_url,
                "dann": self.dann_url,
            },
            "linux_deploy_targets": {
                "vps-hub": {
                    "deploy_remote_url": self.vps_url,
                    "deploy_branch": "deploy-vps-hub",
                    "target_sha": lin_sha,
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": nix_rev,
                    "paseo_nix_nar_hash": nar_hash,
                    "paseo_nix_tarball_sha256": tarball_hex,
                    "evaluated_paseo_package_out_path": self.eval_out,
                    "evaluated_paseo_package_drv": self.eval_drv,
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tarball_sri,
                    "evaluated_toplevel_ci_run": "https://github.com/frdminc/site-djbclark/actions/runs/1",
                },
                "dann": {
                    "deploy_remote_url": self.dann_url,
                    "deploy_branch": "deploy-dann",
                    "target_sha": lin_sha,
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": nix_rev,
                    "paseo_nix_nar_hash": nar_hash,
                    "paseo_nix_tarball_sha256": tarball_hex,
                    "evaluated_paseo_package_out_path": self.eval_out,
                    "evaluated_paseo_package_drv": self.eval_drv,
                    "evaluated_paseo_src_url": "https://example.invalid/paseo.tar.gz",
                    "evaluated_paseo_src_sri": tarball_sri,
                    "evaluated_toplevel_ci_run": "https://github.com/djbclark/site-dann/actions/runs/2",
                },
            },
        }
        mcr._write_json_with_sidecar(linux_auth / "pins.json", linux_pins)
        _, linux_pins_sha = mcr.load_pins(linux_auth / "pins.json", linux_only=True, require_sidecar=True)
        mcr.write_control_state(
            control_state_path=linux_auth / "control_state.json",
            pins_file=linux_auth / "pins.json",
            admitted_hosts=["vps-hub", "dann"],
            repo_root=lin_repo_root,
            now=self.now,
        )
        lin_approval = self.vps_run / "linux-approval.json"
        mcr.issue_approval_receipt(
            out_path=lin_approval,
            question_card_id="qc-linux-01",
            issued_by="mac-lead",
            host="vps-hub",
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            target_sha=lin_sha,
            rollout_id=self.rollout_id,
            pins_sha256=linux_pins_sha,
            accept_mutable_branch_race=True,
            race_recovery_owner="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            race_recovery_deadline_utc="2026-12-11T19:00:00Z",
            now=self.now,
        )
        # Supplying --receipt with linux-only pins MUST fail closed
        with self.assertRaisesRegex(ValueError, "--receipt must be omitted"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=lin_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=lin_sha,
                approval_file=lin_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=linux_auth / "pins.json",
                control_state_path=linux_auth / "control_state.json",
                kit_manifest_path=linux_auth / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(linux_auth),
                repo_root=lin_repo_root,
                apply=False,
                runner=self._hybrid_runner(host="vps-hub", unit_text=vps_dir_unit),
                hostname_fn=lambda: "vps-hub",
                path_exists_fn=lambda _p: False,
                local_clock=self.safe_local_clock,
                now=self.now,
            )

        res = lp.run_linux_promote(
            host="vps-hub",
            run_dir=self.vps_run,
            paseo_home=self.vps_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            deploy_repo=lin_repo,
            deploy_branch="deploy-vps-hub",
            deploy_remote="origin",
            target_sha=lin_sha,
            approval_file=lin_approval,
            receipt_path=None,
            pins_file=linux_auth / "pins.json",
            control_state_path=linux_auth / "control_state.json",
            kit_manifest_path=linux_auth / "kit-manifest.json",
            controller_cmd=self.controller_cmd,
            controller_dir=str(linux_auth),
            repo_root=lin_repo_root,
            apply=False,
            runner=self._hybrid_runner(host="vps-hub", unit_text=vps_dir_unit),
            hostname_fn=lambda: "vps-hub",
            path_exists_fn=lambda _p: False,
            local_clock=self.safe_local_clock,
            now=self.now,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["upgrade_collision_guard"]["collision_guard"], "no-timer-stop-1935")
        self.assertEqual(res["target_binding"]["paseo_nix_rev"], nix_rev)
        self.assertEqual(res["target_binding"]["resolved_node"], "paseo-nix-real")

        # Split promote-only + activate-only flow for pushless dann
        dann_repo = self.tmp / "dann-lin-repo"
        shutil.copytree(lin_repo, dann_repo)
        subprocess.run(["git", "-C", str(dann_repo), "remote", "set-url", "origin", self.dann_url], check=True)
        dann_appr = self.dann_run / "dann-lin-approval.json"
        mcr.issue_approval_receipt(
            out_path=dann_appr,
            question_card_id="qc-dann-lin-01",
            issued_by="mac-lead",
            host="dann",
            deploy_remote_url=self.dann_url,
            deploy_branch="deploy-dann",
            target_sha=lin_sha,
            rollout_id=self.rollout_id,
            pins_sha256=linux_pins_sha,
            accept_mutable_branch_race=True,
            race_recovery_owner="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            race_recovery_deadline_utc="2026-12-11T19:00:00Z",
            now=self.now,
        )
        prom_rec = self.dann_run / "promote-receipt.json"
        prom_res = lp.run_linux_promote(
            host="dann",
            run_dir=self.dann_run,
            paseo_home=self.dann_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            deploy_repo=dann_repo,
            deploy_branch="deploy-dann",
            deploy_remote="origin",
            target_sha=lin_sha,
            approval_file=dann_appr,
            receipt_path=None,
            pins_file=linux_auth / "pins.json",
            control_state_path=linux_auth / "control_state.json",
            kit_manifest_path=linux_auth / "kit-manifest.json",
            controller_cmd=self.controller_cmd,
            controller_dir=str(linux_auth),
            repo_root=lin_repo_root,
            mode="promote-only",
            promote_receipt_path=prom_rec,
            apply=True,
            runner=self._hybrid_runner(host="dann", unit_text=dann_dir_unit, activated_rev=lin_sha),
            hostname_fn=lambda: "dann",
            path_exists_fn=lambda _p: False,
            local_clock=self.safe_local_clock,
            now=self.now,
        )
        self.assertTrue(prom_res["ok"])
        self.assertTrue(prom_rec.is_file())
        act_res = lp.run_linux_promote(
            host="dann",
            run_dir=self.dann_run,
            paseo_home=self.dann_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            deploy_repo=None,
            deploy_branch="deploy-dann",
            deploy_remote="origin",
            target_sha=lin_sha,
            approval_file=dann_appr,
            receipt_path=None,
            pins_file=linux_auth / "pins.json",
            control_state_path=linux_auth / "control_state.json",
            kit_manifest_path=linux_auth / "kit-manifest.json",
            controller_cmd=self.controller_cmd,
            controller_dir=str(linux_auth),
            repo_root=lin_repo_root,
            mode="activate-only",
            read_remote_url=self.dann_url,
            promote_receipt_path=prom_rec,
            upgrade_cmd=lp.DEFAULT_PINNED_UPGRADE_CMD,
            apply=True,
            runner=self._hybrid_runner(host="dann", unit_text=dann_dir_unit, activated_rev=lin_sha),
            hostname_fn=lambda: "dann",
            path_exists_fn=lambda _p: False,
            local_clock=self.safe_local_clock,
            now=self.now,
        )
        self.assertTrue(act_res["ok"])
        self.assertEqual(act_res["activated_revision"], lin_sha)

        # Unexpected pre-activate activation blocks before systemctl start
        with self.assertRaisesRegex(RuntimeError, "unexpected_activation"):
            lp.run_linux_promote(
                host="dann",
                run_dir=self.dann_run,
                paseo_home=self.dann_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=None,
                deploy_branch="deploy-dann",
                deploy_remote="origin",
                target_sha=lin_sha,
                approval_file=dann_appr,
                receipt_path=None,
                pins_file=linux_auth / "pins.json",
                control_state_path=linux_auth / "control_state.json",
                kit_manifest_path=linux_auth / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(linux_auth),
                repo_root=lin_repo_root,
                mode="activate-only",
                promote_receipt_path=prom_rec,
                apply=True,
                runner=self._hybrid_runner(host="dann", unit_text=dann_dir_unit, pre_activate_rev=lin_sha, activated_rev=lin_sha),
                hostname_fn=lambda: "dann",
                path_exists_fn=lambda _p: False,
                local_clock=self.safe_local_clock,
                now=self.now,
            )

        # M3: PermissionError on hold path fails closed as indeterminate
        def perm_denied(_p):
            raise PermissionError("denied")

        with self.assertRaisesRegex(ValueError, "indeterminate"):
            lp._strict_path_absent(lp.UPGRADE_HOLD_PATH, "upgrade hold file", stat_fn=perm_denied)

        # M8: Unreachable daemon status (`not_probed`) fails closed
        def not_probed_runner(argv, *, label, **kw):
            if label == "verify local daemon server_id":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({"localDaemon": "running", "connectedDaemon": "not_probed", "serverId": "srv_N-kMZYxz7uv1"}),
                    "",
                )
            return subprocess.CompletedProcess(argv, 0, "", "")

        with self.assertRaisesRegex(ValueError, "not running/reachable"):
            lp._verify_local_host_identity(
                host="vps-hub",
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                paseo_home=self.vps_home,
                runner=not_probed_runner,
                hostname_fn=lambda: "vps-hub",
            )

    def test_effective_dropin_bad_setting_and_true_masked_shapes_pass_exclusion(self) -> None:
        # 1. LoadState=bad-setting with effective drop-in hold + cleared timers -> PASS
        bad_setting_timer = (
            "ActiveState=inactive\nSubState=dead\nLoadState=bad-setting\nUnitFileState=enabled\n"
            f"DropInPaths={lp.HOLD_DROPIN_PATH}\nTimersCalendar=\n"
            "NextElapseUSecRealtime=0\nNextElapseUSecMonotonic=0\n"
        )
        res_bs = lp._verify_scheduled_activation_excluded(
            timer_state_cmd=lp.DEFAULT_TIMER_STATE_CMD,
            service_state_cmd="systemctl show nixos-upgrade.service",
            list_jobs_cmd="systemctl list-jobs --no-legend",
            runner=self._hybrid_runner(host="vps-hub", timer_state=bad_setting_timer),
            dropin_reader=lambda _p: self.valid_dropin_body,
        )
        self.assertEqual(res_bs["exclusion_mode"], "dropin-hold")

        # 2. True effective LoadState=masked + ActiveState=inactive -> PASS
        true_masked_timer = (
            "ActiveState=inactive\nSubState=dead\nLoadState=masked\nUnitFileState=masked\n"
            "DropInPaths=\nTimersCalendar=\nNextElapseUSecRealtime=n/a\nNextElapseUSecMonotonic=n/a\n"
        )
        res_m = lp._verify_scheduled_activation_excluded(
            timer_state_cmd=lp.DEFAULT_TIMER_STATE_CMD,
            service_state_cmd="systemctl show nixos-upgrade.service",
            list_jobs_cmd="systemctl list-jobs --no-legend",
            runner=self._hybrid_runner(host="vps-hub", timer_state=true_masked_timer),
            dropin_reader=lambda _p: self.valid_dropin_body,
        )
        self.assertEqual(res_m["exclusion_mode"], "masked")

    def test_apply_promotes_verifies_store_script_timer_order_and_reconciles_controller(self) -> None:
        calls: list[str] = []
        res = lp.run_linux_promote(
            host="vps-hub",
            run_dir=self.vps_run,
            paseo_home=self.vps_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            deploy_repo=self.deploy_repo,
            deploy_branch="deploy-vps-hub",
            deploy_remote="origin",
            target_sha=self.target_sha,
            approval_file=self.vps_approval,
            receipt_path=self.vps_ctrl / "mac-canary-pass.json",
            pins_file=self.vps_ctrl / "pins.json",
            control_state_path=self.vps_ctrl / "control_state.json",
            kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
            controller_cmd=self.controller_cmd,
            controller_dir=str(self.auth_ctrl),
            repo_root=self.repo,
            upgrade_cmd=lp.DEFAULT_PINNED_UPGRADE_CMD,
            apply=True,
            runner=self._hybrid_runner(host="vps-hub", calls=calls),
            hostname_fn=lambda: "vps-hub.example.org",
            dropin_reader=lambda _p: self.valid_dropin_body,
            local_clock=self.safe_local_clock,
            now=self.now,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["promoted_sha"], self.target_sha)
        self.assertEqual(res["activated_revision"], self.target_sha)
        self.assertEqual(res["server_id"], "srv_N-kMZYxz7uv1")
        # Confirm pre-promote deploy SHA record + .sha256 sidecar captured S0 before push
        pre_sha_file = Path(res["pre_promote_deploy_sha_file"])
        self.assertTrue(pre_sha_file.is_file())
        pre_sha_sidecar = pre_sha_file.with_name(pre_sha_file.name + ".sha256")
        self.assertTrue(pre_sha_sidecar.is_file())
        pre_sha_data = json.loads(pre_sha_file.read_text(encoding="utf-8"))
        self.assertEqual(pre_sha_data["previous_deploy_sha"], self.prev_sha)
        self.assertEqual(pre_sha_data["deploy_branch"], "deploy-vps-hub")
        self.assertEqual(pre_sha_data["target_sha"], self.target_sha)

        # Confirm real bare remote branch head equals target_sha
        remote_head = subprocess.run(
            ["git", "--git-dir", str(self.bare_vps), "rev-parse", "refs/heads/deploy-vps-hub"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertEqual(remote_head, self.target_sha)

        # Confirm exact gate order: collision guard (service inactive) + quiet + immutable SHA capture BEFORE
        # pre-promote consume, followed by fresh post-consume live probe immediately before git push
        idx_svc = calls.index("check nixos-upgrade.service inactive")
        idx_quiet1 = calls.index("fork10_quiet_gate --check")
        idx_rec_sha = calls.index("record pre-promote deploy branch SHA")
        idx_consume_prom = calls.index("authoritative controller-consume (pre-promote)")
        idx_push = calls.index("deploy branch promotion push")
        self.assertLess(idx_svc, idx_consume_prom)
        self.assertLess(idx_quiet1, idx_consume_prom)
        self.assertLess(idx_rec_sha, idx_consume_prom)
        self.assertLess(idx_consume_prom, idx_push)
        self.assertIn("check nixos-upgrade.service inactive", calls[idx_consume_prom + 1:idx_push])

        # Confirm pre-upgrade quiet + capture BEFORE pre-activate consume, followed by fresh branch & live target re-probe before upgrade
        idx_quiet2 = calls.index("fork10_quiet_gate --check (pre-upgrade)")
        idx_capture = calls.index("fork10_wait_ready --capture")
        idx_consume_act = calls.index("authoritative controller-consume (pre-activate)")
        idx_upgrade = calls.index("pinned nixos-rebuild switch activation")
        self.assertLess(idx_quiet2, idx_consume_act)
        self.assertLess(idx_capture, idx_consume_act)
        self.assertLess(idx_consume_act, idx_upgrade)
        self.assertIn("verify promoted deploy branch SHA", calls[idx_consume_act + 1:idx_upgrade])
        self.assertIn("check nixos-upgrade.service inactive", calls[idx_consume_act + 1:idx_upgrade])

        # Confirm terminal controller-complete reconciled BOTH phases and left in_flight empty!
        auth_state = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_state["in_flight"], {})
        self.assertEqual(len(auth_state["completed_operations"]), 2)
        self.assertEqual([op["phase"] for op in auth_state["completed_operations"]], ["pre-promote", "pre-activate"])
        self.assertTrue(all(op["outcome"] == "succeeded" for op in auth_state["completed_operations"]))

    def test_rejects_wrong_remote_url_before_push(self) -> None:
        wrong_bare = self.tmp / "wrong-remote.git"
        subprocess.run(["git", "init", "--bare", "-q", str(wrong_bare)], check=True)
        subprocess.run(
            ["git", "-C", str(self.deploy_repo), "remote", "set-url", "origin", str(wrong_bare)],
            check=True,
        )
        calls: list[str] = []
        with self.assertRaisesRegex(ValueError, "push URL .* != approved"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(host="vps-hub", calls=calls),
                hostname_fn=lambda: "vps-hub",
                now=self.now,
            )
        self.assertNotIn("deploy branch promotion push", calls)

    def test_rejects_wrong_local_server_id_and_hostname_before_mutation(self) -> None:
        calls: list[str] = []
        with self.assertRaisesRegex(ValueError, "live daemon server_id"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(host="vps-hub", calls=calls, daemon_server_id="srv_DIviLykMZPIM"),
                hostname_fn=lambda: "vps-hub",
                now=self.now,
            )
        self.assertNotIn("deploy branch promotion push", calls)

        with self.assertRaisesRegex(ValueError, "executing hostname 'dann' != target host 'vps-hub'"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(host="vps-hub"),
                hostname_fn=lambda: "dann",
                now=self.now,
            )

    def test_wrong_activated_revision_revokes_and_reconciles_without_unmasking_timer(self) -> None:
        calls: list[str] = []
        with self.assertRaisesRegex(RuntimeError, "configuration-revision .* does not match approved target_sha"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(host="vps-hub", calls=calls, activated_rev=_hex("9", 40)),
                hostname_fn=lambda: "vps-hub",
                dropin_reader=lambda _p: self.valid_dropin_body,
                local_clock=self.safe_local_clock,
                now=self.now,
            )
        auth_state = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_state["status"], "REVOKED")
        self.assertTrue(auth_state["revoked"])
        self.assertEqual(auth_state["revoked_by_host"], "vps-hub")
        self.assertEqual(auth_state["in_flight"], {})
        self.assertFalse(any("unmask" in c for c in calls))

    def test_held_grant_sibling_race_blocks_dann_at_consume_before_mutation(self) -> None:
        """Both vps-hub and dann ALREADY hold unexpired pre-promote grants at generation G,
        with distinct local ADMITTED control copies. vps-hub fails & revokes authoritative
        controller (G+1 / REVOKED). dann then attempts to consume its already-held grant
        immediately before pushing -> IMMEDIATELY REJECTED with zero push / zero upgrade."""
        g_vps = mcr.issue_controller_grant(
            control_dir=self.auth_ctrl,
            host="vps-hub",
            target_sha=self.target_sha,
            phase="pre-promote",
            repo_root=self.repo,
            now=self.now,
        )
        g_dann = mcr.issue_controller_grant(
            control_dir=self.auth_ctrl,
            host="dann",
            target_sha=self.target_sha,
            phase="pre-promote",
            repo_root=self.repo,
            now=self.now,
        )
        self.assertEqual(g_vps["generation"], g_dann["generation"])

        with self.assertRaisesRegex(RuntimeError, "injected failure at pinned nixos-rebuild switch activation"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(host="vps-hub", fail_label="pinned nixos-rebuild switch activation"),
                hostname_fn=lambda: "vps-hub",
                dropin_reader=lambda _p: self.valid_dropin_body,
                local_clock=self.safe_local_clock,
                pre_held_grants={"pre-promote": g_vps["grant_id"]},
                now=self.now,
            )

        dann_local = json.loads((self.dann_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(dann_local["status"], "ADMITTED")
        self.assertFalse(dann_local["revoked"])

        dann_calls: list[str] = []
        with self.assertRaisesRegex(lp.ControllerRefusedError, "revoked by vps-hub"):
            lp.run_linux_promote(
                host="dann",
                run_dir=self.dann_run,
                paseo_home=self.dann_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.dann_deploy_repo,
                deploy_branch="deploy-dann",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.dann_approval,
                receipt_path=self.dann_ctrl / "mac-canary-pass.json",
                pins_file=self.dann_ctrl / "pins.json",
                control_state_path=self.dann_ctrl / "control_state.json",
                kit_manifest_path=self.dann_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(host="dann", calls=dann_calls),
                hostname_fn=lambda: "dann",
                dropin_reader=lambda _p: self.valid_dropin_body,
                local_clock=self.safe_local_clock,
                pre_held_grants={"pre-promote": g_dann["grant_id"]},
                now=self.now,
            )
        self.assertNotIn("deploy branch promotion push", dann_calls)
        self.assertNotIn("pinned nixos-rebuild switch activation", dann_calls)
        auth_state = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_state["revoked_by_host"], "vps-hub")

    def test_delayed_grant_expiry_blocks_at_consume_before_mutation(self) -> None:
        expired_grant = mcr.issue_controller_grant(
            control_dir=self.auth_ctrl,
            host="vps-hub",
            target_sha=self.target_sha,
            phase="pre-promote",
            repo_root=self.repo,
            ttl_seconds=60,
            now=self.now - dt.timedelta(minutes=5),
        )
        calls: list[str] = []
        with self.assertRaisesRegex(lp.ControllerRefusedError, "expired"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(host="vps-hub", calls=calls),
                hostname_fn=lambda: "vps-hub",
                dropin_reader=lambda _p: self.valid_dropin_body,
                local_clock=self.safe_local_clock,
                pre_held_grants={"pre-promote": expired_grant["grant_id"]},
                now=self.now,
            )
        self.assertNotIn("deploy branch promotion push", calls)

    def test_refuses_wrong_deploy_branch_and_missing_approval_sidecar(self) -> None:
        with self.assertRaisesRegex(ValueError, "violates host contract"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-dann",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(host="vps-hub"),
                hostname_fn=lambda: "vps-hub",
                now=self.now,
            )

        self.vps_approval.with_name(self.vps_approval.name + ".sha256").unlink()
        with self.assertRaisesRegex(ValueError, "operator approval receipt sha256 sidecar does not exist"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(host="vps-hub"),
                hostname_fn=lambda: "vps-hub",
                now=self.now,
            )

    def test_overlapping_denied_apply_and_readmitted_retry_preserve_initial_rollback_sha(self) -> None:
        """Regression A: Attempt A captures S0 and pushes S1; while A's pre-promote slot is
        unresolved, overlapping Attempt B runs against the same host and $RUN -> controller
        refuses B with zero pushes and $RUN/pre-promote-deploy-sha.json stays S0 (unchanged
        .sha256). When A subsequently fails configuration-revision verification and revokes,
        and even after explicit controller-readmit + retry in the same $RUN, the receipt STILL
        preserves previous_deploy_sha == S0 (never overwritten with S1)."""
        receipt_path = self.vps_run / "pre-promote-deploy-sha.json"
        sidecar_path = self.vps_run / "pre-promote-deploy-sha.json.sha256"
        base_runner = self._hybrid_runner(host="vps-hub", activated_rev=_hex("9", 40))
        overlap_ran = [False]
        b_calls: list[str] = []

        def runner_with_overlap(argv, *, label, capture=True, timeout=360, env=None):
            res = base_runner(argv, label=label, capture=capture, timeout=timeout, env=env)
            if label == "deploy branch promotion push" and not overlap_ran[0]:
                overlap_ran[0] = True
                # Snapshot receipt & sidecar right after A pushed S1 (while A is STILL in_flight!)
                before_sidecar = sidecar_path.read_text(encoding="utf-8")
                with self.assertRaisesRegex(lp.ControllerRefusedError, "already has an unresolved in_flight"):
                    lp.run_linux_promote(
                        host="vps-hub",
                        run_dir=self.vps_run,
                        paseo_home=self.vps_home,
                        paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                        deploy_repo=self.deploy_repo,
                        deploy_branch="deploy-vps-hub",
                        deploy_remote="origin",
                        target_sha=self.target_sha,
                        approval_file=self.vps_approval,
                        receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                        pins_file=self.vps_ctrl / "pins.json",
                        control_state_path=self.vps_ctrl / "control_state.json",
                        kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                        controller_cmd=self.controller_cmd,
                        controller_dir=str(self.auth_ctrl),
                        repo_root=self.repo,
                        apply=True,
                        runner=self._hybrid_runner(host="vps-hub", calls=b_calls),
                        hostname_fn=lambda: "vps-hub",
                        dropin_reader=lambda _p: self.valid_dropin_body,
                        local_clock=self.safe_local_clock,
                        now=self.now,
                    )
                self.assertNotIn("deploy branch promotion push", b_calls)
                self.assertEqual(sidecar_path.read_text(encoding="utf-8"), before_sidecar)
                self.assertEqual(
                    json.loads(receipt_path.read_text(encoding="utf-8"))["previous_deploy_sha"],
                    self.prev_sha,
                )
            return res

        # Attempt A fails post-activation configuration-revision check -> revokes rollout
        with self.assertRaisesRegex(RuntimeError, "configuration-revision .* does not match approved target_sha"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=runner_with_overlap,
                hostname_fn=lambda: "vps-hub",
                dropin_reader=lambda _p: self.valid_dropin_body,
                local_clock=self.safe_local_clock,
                now=self.now,
            )
        self.assertTrue(overlap_ran[0])
        self.assertEqual(
            json.loads(receipt_path.read_text(encoding="utf-8"))["previous_deploy_sha"],
            self.prev_sha,
        )

        # Explicit operator controller-readmit + retry in SAME $RUN still preserves S0 (never S1!)
        rev_state = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        mcr.readmit_control_state(
            control_state_path=self.auth_ctrl / "control_state.json",
            pins_file=self.auth_ctrl / "pins.json",
            from_revoked_generation=rev_state["generation"],
            recovery_reason="retrying activation after fix",
            admitted_hosts=["vps-hub"],
            expected_canary_run_dir=self.pins["expected_canary_run_dir"],
            now=self.now,
        )
        self.assertFalse(
            (self.vps_ctrl / ".control_state.json.generations").exists(),
            "local fail-closed revoke on detached host snapshot must NOT create a generations directory",
        )
        # Documented two-file operator refresh from the readmitted authoritative controller.
        shutil.copy2(self.auth_ctrl / "control_state.json", self.vps_ctrl / "control_state.json")
        shutil.copy2(self.auth_ctrl / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
        retried = lp.run_linux_promote(
            host="vps-hub",
            run_dir=self.vps_run,
            paseo_home=self.vps_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            deploy_repo=self.deploy_repo,
            deploy_branch="deploy-vps-hub",
            deploy_remote="origin",
            target_sha=self.target_sha,
            approval_file=self.vps_approval,
            receipt_path=self.vps_ctrl / "mac-canary-pass.json",
            pins_file=self.vps_ctrl / "pins.json",
            control_state_path=self.vps_ctrl / "control_state.json",
            kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
            controller_cmd=self.controller_cmd,
            controller_dir=str(self.auth_ctrl),
            repo_root=self.repo,
            apply=True,
            runner=self._hybrid_runner(host="vps-hub"),
            hostname_fn=lambda: "vps-hub",
            dropin_reader=lambda _p: self.valid_dropin_body,
            local_clock=self.safe_local_clock,
            now=self.now,
        )
        self.assertTrue(retried["ok"])
        self.assertEqual(
            json.loads(receipt_path.read_text(encoding="utf-8"))["previous_deploy_sha"],
            self.prev_sha,
        )

    def test_distinct_fetch_and_push_urls_and_missing_remote_branch_rejection(self) -> None:
        """Regression B: Configure `origin` with fetch URL pointing to a DIFFERENT empty bare
        repo while `remote.origin.pushurl` points to the approved bare repo at S0. Verify
        capture, push, and post-push readback ALL use the exact verified push URL (leaving
        the fetch-only repo untouched). Also verify missing deploy branch fails closed with
        zero push and no null rollback receipt."""
        fetch_other = self.tmp / "fetch-other.git"
        subprocess.run(["git", "init", "--bare", "-q", str(fetch_other)], check=True)
        subprocess.run(
            ["git", "-C", str(self.deploy_repo), "remote", "set-url", "origin", str(fetch_other)],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.deploy_repo), "remote", "set-url", "--push", "origin", self.vps_url],
            check=True,
        )

        res = lp.run_linux_promote(
            host="vps-hub",
            run_dir=self.vps_run,
            paseo_home=self.vps_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            deploy_repo=self.deploy_repo,
            deploy_branch="deploy-vps-hub",
            deploy_remote="origin",
            target_sha=self.target_sha,
            approval_file=self.vps_approval,
            receipt_path=self.vps_ctrl / "mac-canary-pass.json",
            pins_file=self.vps_ctrl / "pins.json",
            control_state_path=self.vps_ctrl / "control_state.json",
            kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
            controller_cmd=self.controller_cmd,
            controller_dir=str(self.auth_ctrl),
            repo_root=self.repo,
            apply=True,
            runner=self._hybrid_runner(host="vps-hub"),
            hostname_fn=lambda: "vps-hub",
            dropin_reader=lambda _p: self.valid_dropin_body,
            local_clock=self.safe_local_clock,
            now=self.now,
        )
        self.assertTrue(res["ok"])
        rec = json.loads(Path(res["pre_promote_deploy_sha_file"]).read_text(encoding="utf-8"))
        self.assertEqual(rec["previous_deploy_sha"], self.prev_sha)
        self.assertEqual(rec["deploy_remote_url"], self.vps_url)
        # Approved push URL now has S1; unrelated fetch URL stays completely empty
        self.assertEqual(
            subprocess.run(
                ["git", "--git-dir", str(self.bare_vps), "rev-parse", "refs/heads/deploy-vps-hub"],
                capture_output=True, text=True, check=True,
            ).stdout.strip(),
            self.target_sha,
        )
        self.assertEqual(
            subprocess.run(
                ["git", "--git-dir", str(fetch_other), "for-each-ref"],
                capture_output=True, text=True, check=True,
            ).stdout.strip(),
            "",
        )

        # Missing existing deploy branch on approved push URL -> fails closed, zero push, NO receipt
        empty_run = self.tmp / "vps-hub-empty-remote-run"
        empty_run.mkdir(mode=0o700)
        subprocess.run(
            ["git", "--git-dir", str(self.bare_vps), "update-ref", "-d", "refs/heads/deploy-vps-hub"],
            check=True,
        )
        calls: list[str] = []
        with self.assertRaisesRegex(ValueError, "no existing 40-char hex 'refs/heads/deploy-vps-hub' head"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=empty_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=self._hybrid_runner(host="vps-hub", calls=calls),
                hostname_fn=lambda: "vps-hub",
                dropin_reader=lambda _p: self.valid_dropin_body,
                local_clock=self.safe_local_clock,
                now=self.now,
            )
        self.assertNotIn("deploy branch promotion push", calls)
        self.assertFalse((empty_run / "pre-promote-deploy-sha.json").exists())

    def test_sibling_revocation_during_baseline_lookup_blocks_first_push(self) -> None:
        """If sibling `dann` revokes the authoritative controller WHILE `vps-hub` is running
        its `git ls-remote` baseline lookup (remote still at S0), `vps-hub` MUST fail closed
        at the post-baseline `controller-grant`/`controller-consume` transition with ZERO
        pushes, ZERO upgrade starts, and `refs/heads/deploy-vps-hub` still at S0."""
        calls: list[str] = []
        base_runner = self._hybrid_runner(host="vps-hub", calls=calls)
        revoked_during_lookup = [False]

        def runner_revoking_in_lookup(argv, *, label, capture=True, timeout=360, env=None):
            res = base_runner(argv, label=label, capture=capture, timeout=timeout, env=env)
            if label == "record pre-promote deploy branch SHA" and not revoked_during_lookup[0]:
                revoked_during_lookup[0] = True
                # Sibling dann revokes the authoritative controller via the real controller CLI!
                lp._run_cmd(
                    [
                        *shlex.split(self.controller_cmd),
                        "controller-revoke",
                        "--control-dir", str(self.auth_ctrl),
                        "--host", "dann",
                        "--reason", "sibling dann failed during vps-hub baseline lookup",
                        "--rollout-id", self.rollout_id,
                    ],
                    label="sibling dann controller-revoke",
                )
            return res

        with self.assertRaisesRegex(lp.ControllerRefusedError, "revoked by dann"):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=runner_revoking_in_lookup,
                hostname_fn=lambda: "vps-hub",
                dropin_reader=lambda _p: self.valid_dropin_body,
                local_clock=self.safe_local_clock,
                now=self.now,
            )
        self.assertTrue(revoked_during_lookup[0])
        self.assertNotIn("deploy branch promotion push", calls)
        self.assertNotIn("pinned nixos-rebuild switch activation", calls)
        # Remote deploy branch MUST STILL BE AT S0 (never moved to S1!)
        remote_head = subprocess.run(
            ["git", "--git-dir", str(self.bare_vps), "rev-parse", "refs/heads/deploy-vps-hub"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertEqual(remote_head, self.prev_sha)

    def test_baseline_lookup_timeout_revokes_local_and_authoritative_and_blocks_sibling(self) -> None:
        """A subprocess.TimeoutExpired during rollback baseline lookup (`git ls-remote`) MUST
        make zero pushes, revoke BOTH local and authoritative controller states, and cause a
        subsequent sibling (`dann`) pre-promote grant request to be refused."""
        calls: list[str] = []
        base_runner = self._hybrid_runner(host="vps-hub", calls=calls)

        def runner_timeout_on_lookup(argv, *, label, capture=True, timeout=360, env=None):
            if label == "record pre-promote deploy branch SHA":
                calls.append(label)
                raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)
            return base_runner(argv, label=label, capture=capture, timeout=timeout, env=env)

        with self.assertRaises(subprocess.TimeoutExpired):
            lp.run_linux_promote(
                host="vps-hub",
                run_dir=self.vps_run,
                paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo,
                deploy_branch="deploy-vps-hub",
                deploy_remote="origin",
                target_sha=self.target_sha,
                approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd,
                controller_dir=str(self.auth_ctrl),
                repo_root=self.repo,
                apply=True,
                runner=runner_timeout_on_lookup,
                hostname_fn=lambda: "vps-hub",
                dropin_reader=lambda _p: self.valid_dropin_body,
                local_clock=self.safe_local_clock,
                now=self.now,
            )

        self.assertNotIn("deploy branch promotion push", calls)
        self.assertNotIn("pinned nixos-rebuild switch activation", calls)

        local_state = json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))
        auth_state = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(local_state["status"], "REVOKED")
        self.assertTrue(local_state["revoked"])
        self.assertEqual(auth_state["status"], "REVOKED")
        self.assertTrue(auth_state["revoked"])
        self.assertEqual(auth_state["revoked_by_host"], "vps-hub")

        # Subsequent sibling dann pre-promote grant MUST be refused!
        with self.assertRaisesRegex(ValueError, "revoked by vps-hub"):
            mcr.issue_controller_grant(
                control_dir=self.auth_ctrl,
                host="dann",
                target_sha=self.target_sha,
                phase="pre-promote",
                repo_root=self.repo,
                now=self.now,
            )

    def test_r2_h1_unit_dir_root_input_flake_wiring_and_release_record(self) -> None:
        import base64
        nar_hash = "sha256-" + ("E" * 43) + "="
        nix_rev = _hex("f", 40)
        bad_rev = _hex("9", 40)
        tb_hex = _hex("d", 64)
        tb_sri = "sha256-" + base64.b64encode(bytes.fromhex(tb_hex)).decode("ascii")
        repo = self.tmp / "r2h1-repo"
        shutil.copytree(self.deploy_repo, repo)
        (repo / "nixos").mkdir(exist_ok=True)
        (repo / "nixos" / "flake.nix").write_text(
            '{\n  inputs.paseo-nix.url = "github:frdminc/paseo-nix";\n'
            '  outputs = { paseo-nix, ... }: {\n'
            '    nixosConfigurations.vps-hub = { modules = [ paseo-nix.nixosModules.default ]; };\n'
            '  };\n}\n',
            encoding="utf-8",
        )
        # Unused decoy node named "paseo-nix" while root.inputs["paseo-nix"] points to wrong rev!
        (repo / "nixos" / "flake.lock").write_text(json.dumps({
            "root": "root",
            "version": 7,
            "nodes": {
                "root": {"inputs": {"paseo-nix": "evil-node"}},
                "paseo-nix": {"locked": {"type": "github", "owner": "frdminc", "repo": "paseo-nix", "rev": nix_rev, "narHash": nar_hash}},
                "evil-node": {"locked": {"type": "github", "owner": "frdminc", "repo": "paseo-nix", "rev": bad_rev, "narHash": nar_hash}},
            },
        }), encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "nixos/flake.lock", "nixos/flake.nix"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "decoy node"], check=True)
        sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        pins = {
            "paseo_nix_rev": nix_rev,
            "linux_deploy_targets": {
                "vps-hub": {
                    "target_sha": sha,
                    "deploy_branch": "deploy-vps-hub",
                    "deploy_remote_url": str(self.bare_vps),
                    "flake_lock_path": "nixos/flake.lock",
                    "paseo_nix_rev": nix_rev,
                    "paseo_nix_nar_hash": nar_hash,
                    "paseo_nix_tarball_sha256": tb_hex,
                    "evaluated_paseo_package_out_path": self.eval_out,
                    "evaluated_paseo_package_drv": self.eval_drv,
                    "evaluated_paseo_src_url": "https://example.invalid/t.tar.gz",
                    "evaluated_paseo_src_sri": tb_sri,
                    "evaluated_toplevel_ci_run": "https://github.com/frdminc/site-djbclark/actions/runs/1",
                }
            },
        }
        unit_info = {
            "flake_uri": f"git+file://{self.bare_vps}?ref=deploy-vps-hub&dir=nixos#vps-hub",
            "flake_dir": "nixos",
            "expected_flake_lock_path": "nixos/flake.lock",
            "expected_flake_nix_path": "nixos/flake.nix",
        }
        with self.assertRaisesRegex(ValueError, "rev"):
            lp._verify_target_commit_binding(
                deploy_repo=repo, target_sha=sha, host="vps-hub", deploy_branch="deploy-vps-hub",
                expected_remote_url=str(self.bare_vps), pins=pins, unit_info=unit_info, runner=lp._run_cmd,
            )
        # Wrong ?dir= vs flake_lock_path MUST fail closed
        with self.assertRaisesRegex(ValueError, "effective lock path"):
            lp._verify_target_commit_binding(
                deploy_repo=repo, target_sha=sha, host="vps-hub", deploy_branch="deploy-vps-hub",
                expected_remote_url=str(self.bare_vps), pins=pins,
                unit_info={**unit_info, "flake_dir": "other", "expected_flake_lock_path": "other/flake.lock", "expected_flake_nix_path": "other/flake.nix"},
                runner=lp._run_cmd,
            )
        # Release record mismatch fails closed
        rr_root = self.tmp / "rr-root"
        shutil.copytree(self.repo, rr_root)
        (rr_root / "docs" / "rollout" / "fork15-release-record.json").write_text(json.dumps({
            "schema": 1, "source_sha": _hex("a", 40), "tree_sha": _hex("b", 40),
            "new_version": "0.21.1", "new_fork_build": "djbclark fork 15",
            "paseo_nix_rev": nix_rev, "paseo_nix_nar_hash": nar_hash,
            "paseo_nix_release_tag": "r5", "paseo_nix_tarball_url": "https://example.invalid/t.tar.gz",
            "paseo_nix_tarball_sri": tb_sri, "paseo_nix_tarball_sha256": tb_hex,
        }), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "reviewed release record"):
            mcr.verify_pins_against_release_record({**pins, "source_sha": _hex("0", 40), "tree_sha": _hex("b", 40), "new_version": "0.21.1", "new_fork_build": "djbclark fork 15", "paseo_nix_tarball_sha256": tb_hex}, rr_root)

        # R3-H3: evaluated services.paseo.package mismatch fails closed even when flake.lock matches!
        (repo / "nixos" / "flake.lock").write_text(json.dumps({
            "root": "root", "version": 7,
            "nodes": {
                "root": {"inputs": {"paseo-nix": "pn"}},
                "pn": {"locked": {"type": "github", "owner": "frdminc", "repo": "paseo-nix", "rev": nix_rev, "narHash": nar_hash}},
            },
        }), encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "override pkg"], check=True)
        sha2 = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        pins["linux_deploy_targets"]["vps-hub"]["target_sha"] = sha2

        def evil_eval_runner(argv, *, label, **kw):
            if label == "evaluate NixOS services.paseo.package":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "outPath": "/nix/store/cccccccccccccccccccccccccccccccc-evil-paseo",
                        "drvPath": self.eval_drv,
                        "name": "evil-paseo",
                        "srcUrl": "https://example.invalid/t.tar.gz",
                        "srcHash": tb_sri,
                    }),
                    "",
                )
            return lp._run_cmd(argv, label=label, **kw)

        with self.assertRaisesRegex(ValueError, "evaluated services\\.paseo\\.package\\.outPath"):
            lp._verify_target_commit_binding(
                deploy_repo=repo, target_sha=sha2, host="vps-hub", deploy_branch="deploy-vps-hub",
                expected_remote_url=str(self.bare_vps), pins=pins, unit_info=unit_info, runner=evil_eval_runner,
            )

    def test_r2_h2_h4_m1_m5_l1_coordinated_ssh_quiet_override_and_probes(self) -> None:
        # 1. R2-M1: Missing DropInPaths / NextElapseUSecMonotonic MUST fail closed
        incomplete_timer = (
            "ActiveState=active\nSubState=waiting\nLoadState=loaded\nUnitFileState=enabled\n"
            "TimersCalendar={ OnCalendar=*-*-* 04:00:00 }\nNextElapseUSecRealtime=Fri 2026-12-11 20:00:00 UTC\n"
        )
        with self.assertRaisesRegex(ValueError, "missing required property key"):
            lp._verify_no_upgrade_collision(
                service_state_cmd=lp.DEFAULT_SERVICE_STATE_CMD,
                list_jobs_cmd="systemctl list-jobs --no-legend",
                timer_state_cmd=lp.DEFAULT_TIMER_STATE_CMD,
                host_timezone_cmd=lp.DEFAULT_HOST_TIMEZONE_CMD,
                target_clock_cmd=lp.DEFAULT_TARGET_CLOCK_CMD,
                runner=self._hybrid_runner(host="vps-hub", timer_state=incomplete_timer),
                path_exists_fn=lambda _p: False,
                local_clock=self.safe_local_clock,
            )

        # 2. R4-H1: Pinned-SHA switch verifies nixos-upgrade.service stayed idle with unchanged InvocationID
        t0 = dt.datetime(2026, 12, 11, 14, 0, 0, tzinfo=dt.timezone.utc)
        t1 = dt.datetime(2026, 12, 11, 14, 0, 10, tzinfo=dt.timezone.utc)
        with self.assertRaisesRegex(RuntimeError, "InvocationID changed during pinned-SHA switch"):
            lp._verify_no_concurrent_upgrade_during_switch(
                service_state_cmd=lp.DEFAULT_SERVICE_STATE_CMD,
                list_jobs_cmd="systemctl list-jobs --no-legend",
                pre_start_invocation_id="inv-before",
                pinned_flake_uri=f"github:djbclark/site-djbclark/{self.target_sha}?dir=nixos#vps-hub",
                started_at_utc=t0,
                finished_at_utc=t1,
                runner=lambda argv, **kw: subprocess.CompletedProcess(
                    argv, 0,
                    "LoadState=loaded\nActiveState=inactive\nSubState=dead\nInvocationID=inv-timer-fired\n",
                    "",
                ),
            )
        with self.assertRaisesRegex(RuntimeError, "queued nixos-upgrade job"):
            lp._verify_no_concurrent_upgrade_during_switch(
                service_state_cmd=lp.DEFAULT_SERVICE_STATE_CMD,
                list_jobs_cmd="systemctl list-jobs --no-legend",
                pre_start_invocation_id="inv-before",
                pinned_flake_uri=f"github:djbclark/site-djbclark/{self.target_sha}?dir=nixos#vps-hub",
                started_at_utc=t0,
                finished_at_utc=t1,
                runner=lambda argv, *, label, **kw: subprocess.CompletedProcess(
                    argv, 0,
                    "123 nixos-upgrade.service start running\n"
                    if "list-jobs" in argv
                    else "LoadState=loaded\nActiveState=inactive\nSubState=dead\nInvocationID=inv-before\n",
                    "",
                ),
            )
        with self.assertRaisesRegex(ValueError, "out of supported UTC range"):
            lp._parse_target_clock_epoch("9" * 30)
        with self.assertRaisesRegex(ValueError, "out of supported UTC range"):
            lp._parse_systemd_utc_timestamp("@" + "9" * 30)

        # 3. R2-H2: Expired promote receipt fails closed
        exp_path = self.dann_run / "expired-promote.json"
        mcr._write_json_with_sidecar(exp_path, {
            "schema": 1, "ok": True, "host": "dann", "rollout_id": self.rollout_id,
            "deploy_remote_url": str(self.bare_dann), "deploy_branch": "deploy-dann",
            "promoted_sha": self.target_sha, "pins_sha256": _hex("1", 64),
            "pre_promote_invocation_id": "inv-0",
            "recorded_at": mcr._format_utc(self.now - dt.timedelta(minutes=20)),
        })
        with self.assertRaisesRegex(ValueError, "promote receipt expired"):
            lp._verify_promote_receipt(
                receipt_path=exp_path, host="dann", rollout_id=self.rollout_id,
                deploy_remote_url=str(self.bare_dann), deploy_branch="deploy-dann",
                target_sha=self.target_sha, pins_sha256=_hex("1", 64),
                max_age_minutes=10.0, now=self.now,
            )

        # 4. R2-H4 & R2-L1: Coordinated SSH mode routes ALL target probes through ssh;
        # JSON array from remote daemon status fails cleanly (ValueError, no AttributeError)
        ssh_seen: list[list[str]] = []
        base_runner = self._hybrid_runner(host="dann")
        remote_target_run = self.tmp / "disjoint-dann-run"
        remote_target_repo = self.tmp / "disjoint-dann-repo"
        remote_target_kit = remote_target_repo / "scripts" / "rollout"
        remote_target_home = self.tmp / "disjoint-dann-home"
        km_data = json.loads((self.dann_ctrl / "kit-manifest.json").read_text(encoding="utf-8"))

        def fake_ssh_runner(argv, *, label, capture=True, timeout=360, env=None):
            if argv[0] == "ssh":
                ssh_seen.append(argv)
                if label == "verify remote hostname":
                    return subprocess.CompletedProcess(argv, 0, "dann\n", "")
                if label == "verify remote target kit manifest":
                    return subprocess.CompletedProcess(argv, 0, json.dumps({"files": km_data["files"]}), "")
                if label == "verify remote paseo.service":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        f"User=dann\nMainPID=5001\nActiveState=active\nSubState=running\nEnvironment=PASEO_HOME={remote_target_home}\n",
                        "",
                    )
                if label == "read remote paseo.pid":
                    return subprocess.CompletedProcess(argv, 0, json.dumps({"pid": 5001, "serverId": "srv_DIviLykMZPIM"}), "")
                if label == "verify remote daemon server_id":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        json.dumps({"localDaemon": "running", "connectedDaemon": "reachable", "serverId": "srv_DIviLykMZPIM", "pid": 5001}),
                        "",
                    )
                if label == "read remote nixos-upgrade script":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        "#!/bin/sh\nnixos-rebuild switch --flake 'github:djbclark/site-dann/deploy-dann?dir=nixos#dann'\n",
                        "",
                    )
                if label.startswith("remote lstat "):
                    return subprocess.CompletedProcess(argv, 0, "ENOENT\n", "")
                if label == "write remote readiness-before.json" or label.startswith("mirror remote "):
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if label.startswith("fork10_quiet_gate --check"):
                    self.assertIn("--operator-message-id", " ".join(argv))
                    self.assertIn("11111111-2222-3333-4444-555555555555", " ".join(argv))
                    return subprocess.CompletedProcess(argv, 0, "QUIET OVERRIDE\n", "")
                return base_runner(argv, label=label, capture=capture, timeout=timeout, env=env)
            return base_runner(argv, label=label, capture=capture, timeout=timeout, env=env)

        coord_run = self.tmp / "coord-ctrl-run"
        coord_run.mkdir(mode=0o700)
        coord_res = lp.run_linux_promote(
            host="dann", run_dir=coord_run, paseo_home=remote_target_home,
            paseo_cli=Path("/nonexistent-on-mac/paseo"),
            deploy_repo=self.dann_deploy_repo, deploy_branch="deploy-dann", deploy_remote="origin",
            target_sha=self.target_sha, approval_file=self.dann_approval,
            receipt_path=self.dann_ctrl / "mac-canary-pass.json",
            pins_file=self.dann_ctrl / "pins.json", control_state_path=self.dann_ctrl / "control_state.json",
            kit_manifest_path=self.dann_ctrl / "kit-manifest.json",
            controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
            repo_root=self.repo, mode="coordinated",
            target_ssh="dann", target_run_dir=remote_target_run, target_kit_dir=remote_target_kit,
            quiet_operator_message_id="11111111-2222-3333-4444-555555555555",
            apply=True, runner=fake_ssh_runner, local_clock=self.safe_local_clock, now=self.now,
        )
        self.assertTrue(coord_res["ok"])
        self.assertEqual(coord_res["mode"], "coordinated")
        self.assertIsNotNone(coord_res["target_pre_promote_deploy_sha_file"])
        self.assertIsNotNone(coord_res["target_readiness_after"])
        self.assertGreater(len(ssh_seen), 12)

        # R3-H5: remote kit digest mismatch fails closed BEFORE running target helpers
        def bad_kit_ssh_runner(argv, *, label, **kw):
            if label == "verify remote target kit manifest":
                return subprocess.CompletedProcess(argv, 0, json.dumps({"files": {**km_data["files"], ".ade/rollout.toml": "0" * 64}}), "")
            return fake_ssh_runner(argv, label=label, **kw)

        with self.assertRaisesRegex(ValueError, "remote target kit mismatch"):
            lp.run_linux_promote(
                host="dann", run_dir=coord_run, paseo_home=remote_target_home,
                paseo_cli=Path("/nonexistent-on-mac/paseo"),
                deploy_repo=self.dann_deploy_repo, deploy_branch="deploy-dann", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.dann_approval,
                receipt_path=self.dann_ctrl / "mac-canary-pass.json",
                pins_file=self.dann_ctrl / "pins.json", control_state_path=self.dann_ctrl / "control_state.json",
                kit_manifest_path=self.dann_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, mode="coordinated",
                target_ssh="dann", target_run_dir=remote_target_run, target_kit_dir=remote_target_kit,
                apply=False, runner=bad_kit_ssh_runner, local_clock=self.safe_local_clock, now=self.now,
            )

        # R2-L1: JSON array from SSH daemon status raises ValueError cleanly
        def array_status_runner(argv, *, label, **kw):
            if label == "verify remote hostname":
                return subprocess.CompletedProcess(argv, 0, "dann\n", "")
            if label == "verify remote paseo.service":
                return subprocess.CompletedProcess(
                    argv, 0, f"User=dann\nMainPID=5001\nActiveState=active\nSubState=running\nEnvironment=PASEO_HOME={remote_target_home}\n", ""
                )
            if label == "read remote paseo.pid":
                return subprocess.CompletedProcess(argv, 0, json.dumps({"pid": 5001, "serverId": "srv_DIviLykMZPIM"}), "")
            if label == "verify remote daemon server_id":
                return subprocess.CompletedProcess(argv, 0, "[]", "")
            raise AssertionError(label)

        with self.assertRaisesRegex(ValueError, "must return a JSON object"):
            lp._verify_remote_host_identity(
                host="dann", target_ssh="dann", paseo_cli=Path("/paseo"),
                paseo_home=remote_target_home, paseo_service_info_cmd=lp.DEFAULT_PASEO_SERVICE_INFO_CMD,
                runner=array_status_runner,
            )

        # 5. R2-M5: Real fork10_quiet_gate.py parser accepts --operator-message-id override and rejects missing ID
        import uuid
        qdir = self.tmp.resolve() / "quiet-override-run"
        qdir.mkdir(mode=0o700)
        qhome = self.tmp / "quiet-override-home"
        qhome.mkdir()
        (qhome / "server-id").write_text("srv_N-kMZYxz7uv1\n", encoding="utf-8")
        host_id_sha = hashlib.sha256((qhome / "server-id").read_bytes()).hexdigest()
        ov_uuid = str(uuid.uuid4())
        fake_qcli = self.tmp / "fake-quiet-paseo"
        fake_qcli.write_text("#!/bin/sh\necho '[]'\n", encoding="utf-8")
        fake_qcli.chmod(0o755)
        for mode_dir in ("broadcast", "quiet"):
            md = qdir / mode_dir
            md.mkdir(mode=0o700)
            rep = md / "latest.json"
            rep.write_text(json.dumps({
                "mode": mode_dir,
                "kind": "progress",
                "interval_seconds": 180,
                "max_reports": 3,
                "leads": [],
                "plan": [],
                "running": [],
                "pending": [],
                "caller_owned": [],
                "acknowledged": [],
                "local_tui_processes_without_paseo_id": [],
            }), encoding="utf-8")
            rep.chmod(0o600)
        op_file = qdir / "operator-proceed.json"
        op_file.write_text(json.dumps({
            "host_server_id_sha256": host_id_sha,
            "phase": "quiet",
            "operator": "djbclark",
            "message_id": ov_uuid,
            "authorization": "proceed past incomplete report",
            "utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        }), encoding="utf-8")
        op_file.chmod(0o600)
        qgate = lp.HERE / "fork10_quiet_gate.py"
        # Create receipt with real override UUID
        q_create = subprocess.run(
            [sys.executable, "-I", "-B", str(qgate), "--run-dir", str(qdir), "--paseo-home", str(qhome),
             "--paseo-cli", str(fake_qcli), "--operator-message-id", ov_uuid],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(q_create.returncode, 0, msg=q_create.stderr)
        self.assertIn("QUIET OVERRIDE", q_create.stdout)
        # Without --operator-message-id, --check MUST fail closed
        q_fail = subprocess.run(
            [sys.executable, "-I", "-B", str(qgate), "--run-dir", str(qdir), "--paseo-home", str(qhome),
             "--paseo-cli", str(fake_qcli), "--check"],
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(q_fail.returncode, 0)
        # With matching --operator-message-id, --check PASSES
        q_ok = subprocess.run(
            [sys.executable, "-I", "-B", str(qgate), "--run-dir", str(qdir), "--paseo-home", str(qhome),
             "--paseo-cli", str(fake_qcli), "--check", "--operator-message-id", ov_uuid],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(q_ok.returncode, 0, msg=q_ok.stderr)
        self.assertEqual(lp._normalize_quiet_override_id(ov_uuid.upper()), ov_uuid)
        with self.assertRaisesRegex(ValueError, "valid UUID"):
            lp._normalize_quiet_override_id("not-a-uuid")

    def test_r4_race_acceptance_cas_push_unit_drift_promote_receipt_and_overflow_cli(self) -> None:
        import contextlib
        import io

        # (a) Missing mutable_branch_race_acceptance rejected
        no_race = self.vps_run / "no-race-approval.json"
        mcr.issue_approval_receipt(
            out_path=no_race, question_card_id="qc-nr", issued_by="mac-lead",
            host="vps-hub", deploy_remote_url=str(self.bare_vps), deploy_branch="deploy-vps-hub",
            target_sha=self.target_sha, rollout_id=self.rollout_id, now=self.now,
        )
        with self.assertRaisesRegex(ValueError, "mutable_branch_race_acceptance"):
            lp.verify_operator_approval(
                approval_file=no_race, host="vps-hub", deploy_remote_url=str(self.bare_vps),
                deploy_branch="deploy-vps-hub", target_sha=self.target_sha,
                rollout_id=self.rollout_id, now=self.now,
            )

        # (b) recovery_deadline_utc too close to next_elapse_utc rejected
        with self.assertRaisesRegex(ValueError, "must be at least"):
            lp._verify_race_acceptance_window(
                {"recovery_deadline_utc": "2026-12-11T19:45:00Z"},
                {"target_utc": "2026-12-11T14:00:00Z", "next_elapse_utc": "2026-12-11T20:00:00Z"},
                3600.0,
            )

        # (c) Intervening fast-forward commit on bare remote rejected by CAS --force-with-lease push
        ff_repo = self.tmp / "ff-racer"
        shutil.copytree(self.deploy_repo, ff_repo)
        (ff_repo / "race.txt").write_text("intervening\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(ff_repo), "add", "race.txt"], check=True)
        subprocess.run(["git", "-C", str(ff_repo), "commit", "-q", "-m", "intervening ff"], check=True)
        subprocess.run(["git", "-C", str(ff_repo), "push", "-q", str(self.bare_vps), "HEAD:refs/heads/deploy-vps-hub"], check=True)
        racer_sha = subprocess.run(["git", "-C", str(ff_repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        with self.assertRaises(RuntimeError):
            lp._run_cmd(
                [
                    "git", "-C", str(self.deploy_repo), "push",
                    f"--force-with-lease=refs/heads/deploy-vps-hub:{self.prev_sha}",
                    str(self.bare_vps),
                    f"{self.target_sha}:refs/heads/deploy-vps-hub",
                ],
                label="cas push vs intervening ff",
            )
        # Restore bare_vps back to prev_sha for remaining assertions
        subprocess.run(["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"], check=True)
        self.assertNotEqual(racer_sha, self.prev_sha)

        # (d) Changed unit_info on second unit inspection rejected before activation
        unit_calls = {"n": 0}
        alt_script = self.tmp / "alt-unit-script"
        alt_script.write_text(
            "#!/bin/sh\nnixos-rebuild switch --flake 'github:frdminc/site-djbclark/deploy-vps-hub?dir=other#vps-hub'\n",
            encoding="utf-8",
        )
        base_r = self._hybrid_runner(host="vps-hub")

        alt_unit = f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart={alt_script}\n"

        def drift_unit_runner(argv, *, label, **kw):
            if label == "inspect nixos-upgrade unit":
                unit_calls["n"] += 1
                if unit_calls["n"] >= 2:
                    return subprocess.CompletedProcess(argv, 0, alt_unit, "")
            if label == "inspect nixos-upgrade loaded properties" and unit_calls["n"] >= 2:
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    _make_loaded_dbus_getall_output(alt_unit),
                    "",
                )
            return base_r(argv, label=label, **kw)

        with self.assertRaisesRegex(RuntimeError, "nixos-upgrade unit binding changed"):
            lp.run_linux_promote(
                host="vps-hub", run_dir=self.vps_run, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=drift_unit_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )

        # (e) activate-only with mismatched promote-receipt flake_dir rejected
        bad_pr = self.dann_run / "bad-promote-receipt.json"
        mcr._write_json_with_sidecar(bad_pr, {
            "schema": 1, "ok": True, "host": "dann", "rollout_id": self.rollout_id,
            "deploy_remote_url": str(self.bare_dann), "deploy_branch": "deploy-dann",
            "promoted_sha": self.target_sha, "pins_sha256": _hex("1", 64),
            "pre_promote_invocation_id": "inv-0",
            "flake_uri": f"git+file://{self.bare_dann}?ref=deploy-dann#dann",
            "raw_flake_uri": f"git+file://{self.bare_dann}?ref=deploy-dann#dann",
            "registry_path": "",
            "flake_dir": "wrong-dir",
            "expected_flake_lock_path": "flake.lock",
            "exec_scripts": str(self.dann_unit_script),
            "recorded_at": mcr._format_utc(self.now),
        })
        with self.assertRaisesRegex(ValueError, "promote receipt flake_dir"):
            lp._verify_promote_receipt(
                receipt_path=bad_pr, host="dann", rollout_id=self.rollout_id,
                deploy_remote_url=str(self.bare_dann), deploy_branch="deploy-dann",
                target_sha=self.target_sha, pins_sha256=_hex("1", 64),
                unit_info={
                    "flake_uri": f"git+file://{self.bare_dann}?ref=deploy-dann#dann",
                    "raw_flake_uri": f"git+file://{self.bare_dann}?ref=deploy-dann#dann",
                    "registry_path": "",
                    "flake_dir": "",
                    "expected_flake_lock_path": "flake.lock",
                    "exec_scripts": str(self.dann_unit_script),
                },
                now=self.now,
            )

        # (f) Out-of-range epoch through lp.main() emits structured JSON stderr + exit 1 (no traceback)
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_ov = lp.main([
                "--host", "vps-hub", "--run-dir", str(self.vps_run),
                "--paseo-home", str(self.vps_home), "--deploy-branch", "deploy-vps-hub",
                "--target-sha", self.target_sha, "--approval-file", str(self.vps_approval),
                "--pins-file", str(self.vps_ctrl / "pins.json"),
                "--control-state", str(self.vps_ctrl / "control_state.json"),
                "--kit-manifest", str(self.vps_ctrl / "kit-manifest.json"),
                "--controller-cmd", self.controller_cmd, "--controller-dir", str(self.auth_ctrl),
                "--receipt", str(self.vps_ctrl / "mac-canary-pass.json"),
                "--deploy-repo", str(self.deploy_repo),
                "--target-clock-cmd", f"echo {'9' * 30}",
            ])
        self.assertEqual(rc_ov, 1)
        self.assertFalse(json.loads(err_buf.getvalue())["ok"])

    def test_r5_pinned_switch_deadline_slack_intent_and_manifest_snapshot_helpers(self) -> None:
        # R4-H1: pinned flake URI builder & unpinned command refusal
        uri = lp._build_pinned_switch_flake_uri(
            "github:djbclark/site-djbclark/deploy-vps-hub?dir=nixos#vps-hub",
            self.target_sha,
            deploy_branch="deploy-vps-hub",
        )
        self.assertEqual(uri, f"github:djbclark/site-djbclark/{self.target_sha}?dir=nixos#vps-hub")
        with self.assertRaisesRegex(ValueError, "must be exactly"):
            lp._render_pinned_upgrade_cmd("systemctl start nixos-upgrade.service", uri)
        self.assertIn(self.target_sha, lp._render_pinned_upgrade_cmd(lp.DEFAULT_PINNED_UPGRADE_CMD, uri))

        # R4-H1: 1-second remaining race deadline refused (< 600s slack)
        with self.assertRaisesRegex(ValueError, "requires >= 600s slack"):
            lp._verify_race_acceptance_window(
                {"recovery_deadline_utc": "2026-12-11T14:00:01Z"},
                {"target_utc": "2026-12-11T14:00:00Z", "next_elapse_utc": "2026-12-11T20:00:00Z"},
                3600.0,
            )

        # Snapshot ADMITTED control state (mirror + sidecar + generations) before timeout_push_runner revokes it
        def _snap_ctrl(ctrl_dir: Path, name: str) -> Path:
            dest = self.tmp / f"snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(ctrl_dir / "control_state.json", dest / "control_state.json")
            shutil.copy2(ctrl_dir / "control_state.json.sha256", dest / "control_state.json.sha256")
            gen_src = ctrl_dir / ".control_state.json.generations"
            if gen_src.exists():
                shutil.copytree(gen_src, dest / ".control_state.json.generations")
            return dest

        def _restore_ctrl(snap_dir: Path, ctrl_dir: Path) -> None:
            shutil.copy2(snap_dir / "control_state.json", ctrl_dir / "control_state.json")
            shutil.copy2(snap_dir / "control_state.json.sha256", ctrl_dir / "control_state.json.sha256")
            gen_dst = ctrl_dir / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            gen_src = snap_dir / ".control_state.json.generations"
            if gen_src.exists():
                shutil.copytree(gen_src, gen_dst)

        snap_vps_r4 = _snap_ctrl(self.vps_ctrl, "vps-r4")
        snap_auth_r4 = _snap_ctrl(self.auth_ctrl, "auth-r4")

        # R4-H1: push timeout records promote-intent.json phase='ambiguous_push'
        amb_run = self.tmp / "amb-push-run"
        amb_run.mkdir(mode=0o700)
        base_r = self._hybrid_runner(host="vps-hub")

        def timeout_push_runner(argv, *, label, **kw):
            if label == "deploy branch promotion push":
                self.assertEqual(kw.get("timeout"), lp.GIT_PUSH_TIMEOUT_SECONDS)
                raise subprocess.TimeoutExpired(argv, lp.GIT_PUSH_TIMEOUT_SECONDS)
            return base_r(argv, label=label, **kw)

        with self.assertRaises(subprocess.TimeoutExpired):
            lp.run_linux_promote(
                host="vps-hub", run_dir=amb_run, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=timeout_push_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        amb_intent = json.loads((amb_run / "promote-intent.json").read_text(encoding="utf-8"))
        self.assertEqual(amb_intent["phase"], "ambiguous_push")
        self.assertEqual(amb_intent["previous_deploy_sha"], self.prev_sha)

        # Restore ADMITTED control state for deadline_exceeded scenario
        _restore_ctrl(snap_vps_r4, self.vps_ctrl)
        _restore_ctrl(snap_auth_r4, self.auth_ctrl)

        # R4-H1: post-push clock past deadline records phase='deadline_exceeded'
        dl_run = self.tmp / "dl-exceeded-run"
        dl_run.mkdir(mode=0o700)
        late_epoch = str(int(dt.datetime(2026, 12, 11, 19, 5, 0, tzinfo=dt.timezone.utc).timestamp()))

        def late_push_runner(argv, *, label, **kw):
            if label == "read target UTC clock (post-push)":
                return subprocess.CompletedProcess(argv, 0, late_epoch + "\n", "")
            return base_r(argv, label=label, **kw)

        with self.assertRaisesRegex(RuntimeError, "past recovery_deadline_utc"):
            lp.run_linux_promote(
                host="vps-hub", run_dir=dl_run, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=late_push_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        dl_intent = json.loads((dl_run / "promote-intent.json").read_text(encoding="utf-8"))
        self.assertEqual(dl_intent["phase"], "deadline_exceeded")

        # R4-M1: _verify_remote_kit_manifest uses passed snapshot (ignores disk refresh)
        # and _build_pinned_python_helper_argv enforces SHA-256 at invocation
        expected_map = {".ade/rollout.toml": "a" * 64}
        with self.assertRaisesRegex(ValueError, "remote target kit mismatch"):
            lp._verify_remote_kit_manifest(
                target_ssh="dann",
                target_kit_dir=Path("/r/scripts/rollout"),
                expected_manifest_sha256="b" * 64,
                expected_files=expected_map,
                runner=lambda argv, **kw: subprocess.CompletedProcess(
                    argv, 0, json.dumps({"files": {".ade/rollout.toml": "c" * 64}}), ""
                ),
            )
        helper_py = self.tmp / "tiny_helper.py"
        helper_py.write_text("import sys; print('OK:' + sys.argv[1])\n", encoding="utf-8")
        good_sha = hashlib.sha256(helper_py.read_bytes()).hexdigest()
        ok_proc = subprocess.run(
            lp._build_pinned_python_helper_argv(sys.executable, helper_py, good_sha, ["arg1"]),
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stderr)
        self.assertEqual(ok_proc.stdout.strip(), "OK:arg1")
        helper_py.write_text("print('TAMPERED')\n", encoding="utf-8")
        bad_proc = subprocess.run(
            lp._build_pinned_python_helper_argv(sys.executable, helper_py, good_sha, ["arg1"]),
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(bad_proc.returncode, 0)
        self.assertIn("sha256 mismatch", bad_proc.stderr)

    def test_r6_h1_m1_m4_regressions(self) -> None:
        # H1: reject wrapper, wrong binary, extra flags, wrong GitHub repo, and non-dir=nixos BEFORE controller/push
        for bad_cmd in (
            "echo upgrade {pinned_flake_uri}",
            "/run/current-system/sw/bin/nixos-rebuild switch --impure --flake {pinned_flake_uri}",
            "/usr/bin/nixos-rebuild switch --flake {pinned_flake_uri}",
            "sudo /run/current-system/sw/bin/nixos-rebuild switch --flake {pinned_flake_uri} --rollback",
            "sudo /run/current-system/sw/bin/nixos-rebuild switch --flake {pinned_flake_uri}; true",
        ):
            with self.subTest(bad_cmd=bad_cmd):
                calls: list[str] = []
                with self.assertRaises(ValueError):
                    lp.run_linux_promote(
                        host="vps-hub", run_dir=self.vps_run, paseo_home=self.vps_home,
                        paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                        deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                        target_sha=self.target_sha, approval_file=self.vps_approval,
                        receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                        pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                        kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                        controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                        repo_root=self.repo, upgrade_cmd=bad_cmd, apply=True,
                        runner=self._hybrid_runner(host="vps-hub", calls=calls),
                        hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
                    )
                self.assertEqual(calls, [])

        for ok_prefix in ("", "sudo ", "sudo -n ", "/run/wrappers/bin/sudo ", "/run/wrappers/bin/sudo -n "):
            cmd = f"{ok_prefix}/run/current-system/sw/bin/nixos-rebuild switch --flake {{pinned_flake_uri}}"
            uri = f"github:frdminc/site-djbclark/{self.target_sha}?dir=nixos#vps-hub"
            rendered = lp._render_pinned_upgrade_cmd(cmd, uri)
            self.assertIn(uri, rendered)

        with self.assertRaisesRegex(ValueError, "not approved"):
            lp._extract_approved_github_repo("https://github.com/evil/site-djbclark.git", "vps-hub")
        with self.assertRaisesRegex(ValueError, "flake_dir"):
            lp._build_approved_switch_argv(
                upgrade_cmd=lp.DEFAULT_PINNED_UPGRADE_CMD,
                host="vps-hub",
                deploy_remote_url=self.vps_url,
                deploy_branch="deploy-vps-hub",
                target_sha=self.target_sha,
                unit_info={
                    "canonical_repo": "github.com/frdminc/site-djbclark",
                    "flake_dir": "other",
                    "flake_attr": "vps-hub",
                    "deploy_branch": "deploy-vps-hub",
                    "flake_uri": "github:frdminc/site-djbclark/deploy-vps-hub?dir=other#vps-hub",
                },
            )

        # M4: missing pins.json.sha256 fails closed at Gate 1 BEFORE any controller call or push
        missing_sidecar_ctrl = self.tmp / "m4-ctrl"
        shutil.copytree(self.vps_ctrl, missing_sidecar_ctrl)
        (missing_sidecar_ctrl / "pins.json.sha256").unlink()
        m4_calls: list[str] = []
        with self.assertRaisesRegex(ValueError, "pins file sha256 sidecar does not exist"):
            lp.run_linux_promote(
                host="vps-hub", run_dir=self.vps_run, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=missing_sidecar_ctrl / "mac-canary-pass.json",
                pins_file=missing_sidecar_ctrl / "pins.json",
                control_state_path=missing_sidecar_ctrl / "control_state.json",
                kit_manifest_path=missing_sidecar_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True,
                runner=self._hybrid_runner(host="vps-hub", calls=m4_calls),
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertEqual(m4_calls, [])

        # M4: canonical pins snapshot + sidecar created in run_dir on successful full run
        m4_run = self.tmp / "m4-ok-run"
        m4_run.mkdir(mode=0o700)
        ok_res = lp.run_linux_promote(
            host="vps-hub", run_dir=m4_run, paseo_home=self.vps_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
            target_sha=self.target_sha, approval_file=self.vps_approval,
            receipt_path=self.vps_ctrl / "mac-canary-pass.json",
            pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
            kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
            controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
            repo_root=self.repo, apply=True, runner=self._hybrid_runner(host="vps-hub"),
            hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
        )
        snap_p = Path(ok_res["pins_snapshot_file"])
        self.assertTrue(snap_p.is_file())
        self.assertTrue(snap_p.with_name(snap_p.name + ".sha256").is_file())

        # M1: target clock advancing during pre-push preparation blocks BEFORE git push;
        # and bounded push timeout reflects remaining - PRE_PUSH_RECOVERY_RESERVE_SECONDS.
        def _snap_ctrl_m1(ctrl_dir: Path, name: str) -> Path:
            dest = self.tmp / f"snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(ctrl_dir / "control_state.json", dest / "control_state.json")
            shutil.copy2(ctrl_dir / "control_state.json.sha256", dest / "control_state.json.sha256")
            gen_src = ctrl_dir / ".control_state.json.generations"
            if gen_src.exists():
                shutil.copytree(gen_src, dest / ".control_state.json.generations")
            return dest

        def _restore_ctrl_m1(snap_dir: Path, ctrl_dir: Path) -> None:
            shutil.copy2(snap_dir / "control_state.json", ctrl_dir / "control_state.json")
            shutil.copy2(snap_dir / "control_state.json.sha256", ctrl_dir / "control_state.json.sha256")
            gen_dst = ctrl_dir / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            gen_src = snap_dir / ".control_state.json.generations"
            if gen_src.exists():
                shutil.copytree(gen_src, gen_dst)

        snap_vps_m1 = _snap_ctrl_m1(self.vps_ctrl, "vps-m1")
        snap_auth_m1 = _snap_ctrl_m1(self.auth_ctrl, "auth-m1")
        m1_approval = self.tmp / "m1-tight-approval.json"
        mcr.issue_approval_receipt(
            out_path=m1_approval,
            question_card_id="qc-vps-hub-m1",
            issued_by="bigmac-lead",
            host="vps-hub",
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            target_sha=self.target_sha,
            rollout_id=self.rollout_id,
            accept_mutable_branch_race=True,
            race_recovery_owner="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            race_recovery_deadline_utc="2026-12-11T14:10:30Z",
            now=self.now,
        )
        subprocess.run(["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"], check=True)
        for case_name, late_offset, expect_push, expect_timeout in (
            ("exhausted during prep", 40, False, None),  # 590s left (< 600s slack) -> blocked pre-push
            ("tight budget", 0, True, 120),              # 630s left -> 630-480=150 -> capped at 120
            ("exact 600s budget", 30, True, 120),        # 600s left -> 600-480=120
        ):
            _restore_ctrl_m1(snap_vps_m1, self.vps_ctrl)
            _restore_ctrl_m1(snap_auth_m1, self.auth_ctrl)
            subprocess.run(["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"], check=True)
            m1_run = self.tmp / f"m1-{case_name.replace(' ', '-')}"
            m1_run.mkdir(mode=0o700)
            m1_calls: list[str] = []
            seen_push_to: list[int | None] = []
            base_m1 = self._hybrid_runner(host="vps-hub", calls=m1_calls)
            clk_count = {"n": 0}
            base_epoch = int(dt.datetime(2026, 12, 11, 14, 0, 0, tzinfo=dt.timezone.utc).timestamp())

            def m1_runner(argv, *, label, _off=late_offset, _base=base_m1, _cnt=clk_count, _seen=seen_push_to, **kw):
                if label == "read target UTC clock":
                    _cnt["n"] += 1
                    if _cnt["n"] >= 4:  # post-intent pre-push clock re-probe
                        return subprocess.CompletedProcess(argv, 0, str(base_epoch + _off) + "\n", "")
                if label == "deploy branch promotion push":
                    _seen.append(kw.get("timeout"))
                return _base(argv, label=label, **kw)

            with self.subTest(m1=case_name):
                if not expect_push:
                    with self.assertRaisesRegex(ValueError, "requires >= 600s slack"):
                        lp.run_linux_promote(
                            host="vps-hub", run_dir=m1_run, paseo_home=self.vps_home,
                            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                            deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                            target_sha=self.target_sha, approval_file=m1_approval,
                            receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                            pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                            kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                            controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                            repo_root=self.repo, apply=True, runner=m1_runner,
                            hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
                        )
                    self.assertNotIn("deploy branch promotion push", m1_calls)
                else:
                    lp.run_linux_promote(
                        host="vps-hub", run_dir=m1_run, paseo_home=self.vps_home,
                        paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                        deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                        target_sha=self.target_sha, approval_file=m1_approval,
                        receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                        pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                        kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                        controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                        repo_root=self.repo, apply=True, runner=m1_runner,
                        hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
                    )
                    self.assertEqual(seen_push_to, [expect_timeout])

        # Also verify a sub-120s push_budget (remaining=600s, reserve=550s -> 50s push timeout)
        _restore_ctrl_m1(snap_vps_m1, self.vps_ctrl)
        _restore_ctrl_m1(snap_auth_m1, self.auth_ctrl)
        subprocess.run(["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"], check=True)
        m1_sub_run = self.tmp / "m1-sub120"
        m1_sub_run.mkdir(mode=0o700)
        seen_sub: list[int | None] = []
        cnt_sub = {"n": 0}
        base_epoch = int(dt.datetime(2026, 12, 11, 14, 0, 0, tzinfo=dt.timezone.utc).timestamp())
        base_sub = self._hybrid_runner(host="vps-hub")

        def m1_sub_runner(argv, *, label, **kw):
            if label == "read target UTC clock":
                cnt_sub["n"] += 1
                if cnt_sub["n"] >= 4:
                    return subprocess.CompletedProcess(argv, 0, str(base_epoch + 30) + "\n", "")  # 600s left
            if label == "deploy branch promotion push":
                seen_sub.append(kw.get("timeout"))
            return base_sub(argv, label=label, **kw)

        orig_reserve = lp.PRE_PUSH_RECOVERY_RESERVE_SECONDS
        lp.PRE_PUSH_RECOVERY_RESERVE_SECONDS = 550.0
        try:
            lp.run_linux_promote(
                host="vps-hub", run_dir=m1_sub_run, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=m1_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=m1_sub_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
            self.assertEqual(seen_sub, [50])
        finally:
            lp.PRE_PUSH_RECOVERY_RESERVE_SECONDS = orig_reserve

    def test_r7_m2_canonical_pins_snapshot_mirrored_even_with_non_canonical_basename(self) -> None:
        ext_pins = self.tmp / "fork15-linux.json"
        ext_pins.write_bytes((self.dann_ctrl / "pins.json").read_bytes())
        ext_sha = hashlib.sha256(ext_pins.read_bytes()).hexdigest()
        ext_pins.with_name(ext_pins.name + ".sha256").write_text(
            f"{ext_sha}  {ext_pins.name}\n", encoding="utf-8",
        )
        remote_target_home = Path("/nonexistent-remote-dann/paseo-home")
        remote_target_run = Path("/nonexistent-remote-dann/run")
        remote_target_kit = Path("/nonexistent-remote-dann/kit/scripts/rollout")
        km_data = json.loads((self.dann_ctrl / "kit-manifest.json").read_text(encoding="utf-8"))
        base_runner = self._hybrid_runner(host="dann")
        mirrored_writes: list[tuple[str, str]] = []

        def m2_ssh_runner(argv, *, label, capture=True, timeout=360, env=None):
            if label == "deploy branch promotion push":
                # Delete/mutate the external source file mid-run; snapshot must keep promotion intact.
                ext_pins.write_text('{"mutated": true}\n', encoding="utf-8")
                return base_runner(argv, label=label, capture=capture, timeout=timeout, env=env)
            if argv[0] == "ssh":
                if label == "verify remote hostname":
                    return subprocess.CompletedProcess(argv, 0, "dann\n", "")
                if label == "verify remote target kit manifest":
                    return subprocess.CompletedProcess(argv, 0, json.dumps({"files": km_data["files"]}), "")
                if label == "verify remote paseo.service":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        f"User=dann\nMainPID=5001\nActiveState=active\nSubState=running\nEnvironment=PASEO_HOME={remote_target_home}\n",
                        "",
                    )
                if label == "read remote paseo.pid":
                    return subprocess.CompletedProcess(argv, 0, json.dumps({"pid": 5001, "serverId": "srv_DIviLykMZPIM"}), "")
                if label == "verify remote daemon server_id":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        json.dumps({"localDaemon": "running", "connectedDaemon": "reachable", "serverId": "srv_DIviLykMZPIM", "pid": 5001}),
                        "",
                    )
                if label == "read remote nixos-upgrade script":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        "#!/bin/sh\nnixos-rebuild switch --flake 'github:djbclark/site-dann/deploy-dann?dir=nixos#dann'\n",
                        "",
                    )
                if label.startswith("remote lstat "):
                    return subprocess.CompletedProcess(argv, 0, "ENOENT\n", "")
                if label.startswith("mirror remote pins.json"):
                    mirrored_writes.append((label, " ".join(argv)))
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if label == "write remote readiness-before.json" or label.startswith("mirror remote "):
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return base_runner(argv, label=label, capture=capture, timeout=timeout, env=env)
            return base_runner(argv, label=label, capture=capture, timeout=timeout, env=env)

        m2_run = self.tmp / "r7-m2-coord-run"
        m2_run.mkdir(mode=0o700)
        res = lp.run_linux_promote(
            host="dann", run_dir=m2_run, paseo_home=remote_target_home,
            paseo_cli=Path("/nonexistent-on-mac/paseo"),
            deploy_repo=self.dann_deploy_repo, deploy_branch="deploy-dann", deploy_remote="origin",
            target_sha=self.target_sha, approval_file=self.dann_approval,
            receipt_path=self.dann_ctrl / "mac-canary-pass.json",
            pins_file=ext_pins, control_state_path=self.dann_ctrl / "control_state.json",
            kit_manifest_path=self.dann_ctrl / "kit-manifest.json",
            controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
            repo_root=self.repo, mode="coordinated",
            target_ssh="dann", target_run_dir=remote_target_run, target_kit_dir=remote_target_kit,
            apply=True, runner=m2_ssh_runner, local_clock=self.safe_local_clock, now=self.now,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["pins_snapshot_file"], str(m2_run / "pins.json"))
        self.assertEqual(res["target_pins_snapshot_file"], str(remote_target_run / "pins.json"))
        self.assertTrue((m2_run / "pins.json").is_file())
        self.assertEqual(
            (m2_run / "pins.json.sha256").read_text(encoding="utf-8").strip(),
            f"{ext_sha}  pins.json",
        )
        self.assertEqual(len(mirrored_writes), 2)
        self.assertIn(str(remote_target_run / "pins.json"), mirrored_writes[0][1])
        self.assertIn(str(remote_target_run / "pins.json.sha256"), mirrored_writes[1][1])

    def test_r11_h2_local_revoke_failure_still_completes_or_revokes_authority(self) -> None:
        from unittest import mock

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r11-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            vps_gen = self.vps_ctrl / ".control_state.json.generations"
            if vps_gen.exists():
                shutil.rmtree(vps_gen)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        snap = _snap_auth("base")

        # Case A: failure BETWEEN pre-promote (completed) and pre-activate + local detached revoke fails
        _reset_state(snap)
        run_a = self.tmp / "r11-h2-a"
        run_a.mkdir(mode=0o700)
        base_a = self._hybrid_runner(host="vps-hub")

        def runner_a(argv, *, label, **kw):
            if label == "fork10_quiet_gate --check (pre-upgrade)":
                raise RuntimeError("quiet gate boom between grants")
            return base_a(argv, label=label, **kw)

        with mock.patch.object(
            mcr, "revoke_detached_control_state_snapshot",
            side_effect=PermissionError("read-only detached dir"),
        ):
            with self.assertRaises(RuntimeError) as cm_a:
                lp.run_linux_promote(
                    host="vps-hub", run_dir=run_a, paseo_home=self.vps_home,
                    paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                    deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                    target_sha=self.target_sha, approval_file=self.vps_approval,
                    receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                    pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                    kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                    controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                    repo_root=self.repo, apply=True, runner=runner_a,
                    hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
                )
        self.assertIn("quiet gate boom between grants", str(cm_a.exception))
        self.assertIn("read-only detached dir", str(cm_a.exception))
        self.assertIsInstance(cm_a.exception.__cause__, RuntimeError)
        auth_a = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_a["status"], "REVOKED")
        self.assertTrue(auth_a["revoked"])

        # Case B: failure WITH active pre-promote in_flight slot + local detached revoke fails
        _reset_state(snap)
        run_b = self.tmp / "r11-h2-b"
        run_b.mkdir(mode=0o700)
        base_b = self._hybrid_runner(host="vps-hub")

        def runner_b(argv, *, label, **kw):
            if label == "deploy branch promotion push":
                raise RuntimeError("push boom mid-slot")
            return base_b(argv, label=label, **kw)

        with mock.patch.object(
            mcr, "revoke_detached_control_state_snapshot",
            side_effect=OSError("disk full"),
        ):
            with self.assertRaises(RuntimeError) as cm_b:
                lp.run_linux_promote(
                    host="vps-hub", run_dir=run_b, paseo_home=self.vps_home,
                    paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                    deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                    target_sha=self.target_sha, approval_file=self.vps_approval,
                    receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                    pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                    kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                    controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                    repo_root=self.repo, apply=True, runner=runner_b,
                    hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
                )
        self.assertIn("push boom mid-slot", str(cm_b.exception))
        self.assertIn("disk full", str(cm_b.exception))
        auth_b = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_b["status"], "REVOKED")
        self.assertEqual(auth_b["in_flight"], {})

        # Case C: authoritative revoke fails AND local detached revoke still runs + both errors reported
        _reset_state(snap)
        run_c = self.tmp / "r11-h2-c"
        run_c.mkdir(mode=0o700)
        base_c = self._hybrid_runner(host="vps-hub")

        def runner_c(argv, *, label, **kw):
            if label == "fork10_quiet_gate --check (pre-upgrade)":
                raise RuntimeError("quiet gate boom case c")
            if "controller-revoke" in argv:
                raise RuntimeError("controller unreachable")
            return base_c(argv, label=label, **kw)

        with self.assertRaises(RuntimeError) as cm_c:
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_c, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_c,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertIn("quiet gate boom case c", str(cm_c.exception))
        self.assertIn("controller unreachable", str(cm_c.exception))
        self.assertEqual(
            json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"],
            "REVOKED",
        )
        self.assertFalse((self.vps_ctrl / ".control_state.json.generations").exists())

    def test_r12_h1_lost_completion_reply_preserves_outcome_and_revokes_authoritative(self) -> None:
        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r12-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            vps_gen = self.vps_ctrl / ".control_state.json.generations"
            if vps_gen.exists():
                shutil.rmtree(vps_gen)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        snap = _snap_auth("base")

        # Case A (exact R11 H1): pre-promote:succeeded committed, reply lost before active_in_flight cleared.
        _reset_state(snap)
        run_a = self.tmp / "r12-h1-a"
        run_a.mkdir(mode=0o700)
        calls_a: list[str] = []
        base_a = self._hybrid_runner(host="vps-hub", calls=calls_a)

        def runner_a(argv, *, label, **kw):
            res = base_a(argv, label=label, **kw)
            if label == "authoritative controller-complete (pre-promote:succeeded)":
                raise RuntimeError("lost pre-promote completion reply")
            return res

        with self.assertRaisesRegex(RuntimeError, "lost pre-promote completion reply"):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_a, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_a,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertNotIn("pinned nixos-rebuild switch activation", calls_a)
        remote_a = subprocess.run(
            ["git", "--git-dir", str(self.bare_vps), "rev-parse", "refs/heads/deploy-vps-hub"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertEqual(remote_a, self.target_sha)
        auth_a = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_a["status"], "REVOKED")
        self.assertTrue(auth_a["revoked"])
        self.assertEqual(auth_a["in_flight"], {})
        self.assertEqual(len(auth_a["completed_operations"]), 1)
        rec_a = auth_a["completed_operations"][0]
        self.assertEqual(rec_a["phase"], "pre-promote")
        self.assertEqual(rec_a["outcome"], "succeeded")
        self.assertEqual(rec_a["rollout_id"], self.rollout_id)
        self.assertEqual(rec_a["observed_revision"], self.target_sha)
        with self.assertRaisesRegex(ValueError, "revoked"):
            mcr.issue_controller_grant(
                control_dir=self.auth_ctrl, host="dann", target_sha=self.target_sha,
                phase="pre-promote", repo_root=self.repo, now=self.now,
            )
        self.assertEqual(
            json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"],
            "REVOKED",
        )
        self.assertFalse((self.vps_ctrl / ".control_state.json.generations").exists())

        # Case B: pre-activate:succeeded committed, reply lost before active_in_flight cleared.
        _reset_state(snap)
        run_b = self.tmp / "r12-h1-b"
        run_b.mkdir(mode=0o700)
        base_b = self._hybrid_runner(host="vps-hub")

        def runner_b(argv, *, label, **kw):
            res = base_b(argv, label=label, **kw)
            if label == "authoritative controller-complete (pre-activate:succeeded)":
                raise RuntimeError("lost pre-activate completion reply")
            return res

        with self.assertRaisesRegex(RuntimeError, "lost pre-activate completion reply"):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_b, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_b,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        auth_b = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_b["status"], "REVOKED")
        self.assertEqual(auth_b["in_flight"], {})
        self.assertEqual(
            [(op["phase"], op["outcome"], op["rollout_id"]) for op in auth_b["completed_operations"]],
            [
                ("pre-promote", "succeeded", self.rollout_id),
                ("pre-activate", "succeeded", self.rollout_id),
            ],
        )
        with self.assertRaisesRegex(ValueError, "revoked"):
            mcr.issue_controller_grant(
                control_dir=self.auth_ctrl, host="dann", target_sha=self.target_sha,
                phase="pre-promote", repo_root=self.repo, now=self.now,
            )
        self.assertEqual(
            json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"],
            "REVOKED",
        )
        self.assertFalse((self.vps_ctrl / ".control_state.json.generations").exists())

        # Case C: sibling dann revoked gen 1 -> gen 2 before pre-promote:succeeded committed + reply lost.
        _reset_state(snap)
        run_c = self.tmp / "r12-h1-c"
        run_c.mkdir(mode=0o700)
        base_c = self._hybrid_runner(host="vps-hub")

        def runner_c(argv, *, label, **kw):
            if label == "authoritative controller-complete (pre-promote:succeeded)":
                mcr.revoke_admission(
                    control_state_path=self.auth_ctrl / "control_state.json",
                    host="dann", reason="sibling dann revoked first",
                    rollout_id=self.rollout_id, now=self.now,
                )
                base_c(argv, label=label, **kw)
                raise RuntimeError("lost pre-promote reply after sibling revoke")
            return base_c(argv, label=label, **kw)

        with self.assertRaises(RuntimeError) as cm_c:
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_c, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_c,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertEqual(str(cm_c.exception), "lost pre-promote reply after sibling revoke")
        auth_c = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_c["status"], "REVOKED")
        self.assertEqual(auth_c["generation"], 2)
        self.assertEqual(auth_c["revoked_by_host"], "dann")
        self.assertEqual(auth_c["in_flight"], {})
        self.assertEqual(len(auth_c["completed_operations"]), 1)
        self.assertEqual(auth_c["completed_operations"][0]["outcome"], "succeeded")

        # Case D: controller already readmitted to gen 3 before failure handler's guarded revoke runs.
        _reset_state(snap)
        run_d = self.tmp / "r12-h1-d"
        run_d.mkdir(mode=0o700)
        base_d = self._hybrid_runner(host="vps-hub")

        def runner_d(argv, *, label, **kw):
            if label == "authoritative controller-complete (pre-promote:succeeded)":
                base_d(argv, label=label, **kw)
                raise RuntimeError("lost pre-promote reply before readmit")
            if label == "authoritative controller-revoke":
                mcr.revoke_admission(
                    control_state_path=self.auth_ctrl / "control_state.json",
                    host="dann", reason="operator cycle revoke",
                    rollout_id=self.rollout_id, now=self.now,
                )
                mcr.readmit_control_state(
                    control_state_path=self.auth_ctrl / "control_state.json",
                    pins_file=self.auth_ctrl / "pins.json",
                    from_revoked_generation=2,
                    recovery_reason="readmitted to gen 3",
                    admitted_hosts=["vps-hub", "dann"],
                    expected_canary_run_dir=self.pins["expected_canary_run_dir"],
                    now=self.now,
                )
            return base_d(argv, label=label, **kw)

        with self.assertRaises(RuntimeError) as cm_d:
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_d, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_d,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertIn("lost pre-promote reply before readmit", str(cm_d.exception))
        self.assertIn("generation=3 != expected 1", str(cm_d.exception))
        self.assertIsInstance(cm_d.exception.__cause__, RuntimeError)
        auth_d = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_d["status"], "ADMITTED")
        self.assertEqual(auth_d["generation"], 3)
        self.assertEqual(len(auth_d["completed_operations"]), 1)
        self.assertEqual(auth_d["completed_operations"][0]["outcome"], "succeeded")

    def test_r13_h1_lost_consume_reply_reconciles_slot_revokes_and_unblocks_rollback(self) -> None:
        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r13-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            vps_gen = self.vps_ctrl / ".control_state.json.generations"
            if vps_gen.exists():
                shutil.rmtree(vps_gen)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        def _arg_value(argv: list[str], flag: str) -> str:
            return argv[argv.index(flag) + 1]

        snap = _snap_auth("base")

        # Case A (EXACT R12 H1): branch published, real pre-activate consume commits, reply lost.
        _reset_state(snap)
        run_a = self.tmp / "r13-h1-a"
        run_a.mkdir(mode=0o700)
        calls_a: list[str] = []
        gid_a: list[str] = []
        base_a = self._hybrid_runner(host="vps-hub", calls=calls_a)

        def runner_a(argv, *, label, **kw):
            res = base_a(argv, label=label, **kw)
            if label == "authoritative controller-consume (pre-activate)":
                gid_a.append(_arg_value(argv, "--grant-id"))
                raise RuntimeError("lost pre-activate consume reply")
            return res

        with self.assertRaises(lp.UncertainConsumeError) as cm_a:
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_a, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_a,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertNotIsInstance(cm_a.exception, lp.ControllerRefusedError)
        self.assertIn("lost pre-activate consume reply", str(cm_a.exception))
        self.assertNotIn("pinned nixos-rebuild switch activation", calls_a)
        remote_a = subprocess.run(
            ["git", "--git-dir", str(self.bare_vps), "rev-parse", "refs/heads/deploy-vps-hub"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertEqual(remote_a, self.target_sha)
        auth_a = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_a["status"], "REVOKED")
        self.assertEqual(auth_a["in_flight"], {})
        self.assertEqual(
            [(op["phase"], op["outcome"]) for op in auth_a["completed_operations"]],
            [("pre-promote", "succeeded"), ("pre-activate", "failed")],
        )
        rb_a = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="a" * 64, reason="rollback after lost pre-activate consume", now=self.now,
        )
        self.assertTrue(rb_a["ok"])
        self.assertEqual(rb_a["status"], "REVOKED")
        self.assertEqual(rb_a["rollback_owner"]["host"], "vps-hub")
        intent_a_path = run_a / f"consume-intent-pre-activate-{gid_a[0]}.json"
        intent_a = mcr._read_atomic_journal(intent_a_path, "intent-a")
        self.assertEqual(intent_a["controller_generation"], 1)
        self.assertEqual(intent_a["state"], "reconciled_revoked")
        self.assertEqual(intent_a["reconciled_action"], "completed_failed")
        self.assertEqual(
            json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"],
            "REVOKED",
        )
        self.assertFalse((self.vps_ctrl / ".control_state.json.generations").exists())

        # Case B: real pre-promote consume commits and loses reply -> push & switch skipped, slot reconciled.
        _reset_state(snap)
        run_b = self.tmp / "r13-h1-b"
        run_b.mkdir(mode=0o700)
        calls_b: list[str] = []
        gid_b: list[str] = []
        base_b = self._hybrid_runner(host="vps-hub", calls=calls_b)

        def runner_b(argv, *, label, **kw):
            res = base_b(argv, label=label, **kw)
            if label == "authoritative controller-consume (pre-promote)":
                gid_b.append(_arg_value(argv, "--grant-id"))
                raise RuntimeError("lost pre-promote consume reply")
            return res

        with self.assertRaises(lp.UncertainConsumeError) as cm_b:
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_b, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_b,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertNotIsInstance(cm_b.exception, lp.ControllerRefusedError)
        self.assertNotIn("deploy branch promotion push", calls_b)
        self.assertNotIn("pinned nixos-rebuild switch activation", calls_b)
        remote_b = subprocess.run(
            ["git", "--git-dir", str(self.bare_vps), "rev-parse", "refs/heads/deploy-vps-hub"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertEqual(remote_b, self.prev_sha)
        auth_b = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_b["status"], "REVOKED")
        self.assertEqual(auth_b["in_flight"], {})
        self.assertEqual(
            [(op["phase"], op["outcome"]) for op in auth_b["completed_operations"]],
            [("pre-promote", "failed")],
        )
        intent_b = json.loads((run_b / f"consume-intent-pre-promote-{gid_b[0]}.json").read_text(encoding="utf-8"))
        self.assertEqual(intent_b["state"], "reconciled_revoked")

        # Case C: pre-activate consume times out BEFORE commit -> no phantom failed record, revoked_unconsumed.
        _reset_state(snap)
        run_c = self.tmp / "r13-h1-c"
        run_c.mkdir(mode=0o700)
        calls_c: list[str] = []
        gid_c: list[str] = []
        base_c = self._hybrid_runner(host="vps-hub", calls=calls_c)

        def runner_c(argv, *, label, **kw):
            if label == "authoritative controller-consume (pre-activate)":
                gid_c.append(_arg_value(argv, "--grant-id"))
                raise subprocess.TimeoutExpired(cmd=argv, timeout=30)
            return base_c(argv, label=label, **kw)

        with self.assertRaises(lp.UncertainConsumeError):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_c, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_c,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertNotIn("pinned nixos-rebuild switch activation", calls_c)
        auth_c = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_c["status"], "REVOKED")
        self.assertEqual(auth_c["grants"], {})
        self.assertEqual(auth_c["in_flight"], {})
        self.assertEqual(
            [(op["phase"], op["outcome"]) for op in auth_c["completed_operations"]],
            [("pre-promote", "succeeded")],
        )
        intent_c = json.loads((run_c / f"consume-intent-pre-activate-{gid_c[0]}.json").read_text(encoding="utf-8"))
        self.assertEqual(intent_c["state"], "reconciled_revoked")
        self.assertEqual(intent_c["reconciled_action"], "revoked_unconsumed")

        # Case D: abrupt process loss (BaseException) right after real pre-activate consume commit.
        class _HardCrash(BaseException):
            pass

        _reset_state(snap)
        run_d = self.tmp / "r13-h1-d"
        run_d.mkdir(mode=0o700)
        base_d = self._hybrid_runner(host="vps-hub")

        def runner_d(argv, *, label, **kw):
            res = base_d(argv, label=label, **kw)
            if label == "authoritative controller-consume (pre-activate)":
                raise _HardCrash("simulated SIGKILL after commit")
            return res

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_d, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_d,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_files_d = sorted(run_d.glob("consume-intent-pre-activate-*.json"))
        self.assertEqual(len(intent_files_d), 1)
        intent_d_pre = mcr._read_atomic_journal(intent_files_d[0], "intent-d")
        self.assertEqual(intent_d_pre["controller_generation"], 1)
        self.assertEqual(intent_d_pre["state"], "consume_pending")
        self.assertIs(intent_d_pre["consume_uncertain"], True)
        auth_d_pre = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_d_pre["status"], "ADMITTED")
        self.assertIn("vps-hub", auth_d_pre["in_flight"])
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="b" * 64, reason="blocked by stranded slot", now=self.now,
            )
        rec_d = lp.reconcile_consume_intent_file(
            intent_files_d[0],
            controller_cmd=self.controller_cmd,
            reason="replay reconciliation after hard crash",
            runner=self._hybrid_runner(host="vps-hub"),
            control_state_path=self.vps_ctrl / "control_state.json",
            now=self.now,
        )
        self.assertTrue(rec_d["ok"])
        self.assertEqual(rec_d["state"], "reconciled_revoked")
        auth_d_post = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_d_post["status"], "REVOKED")
        self.assertEqual(auth_d_post["in_flight"], {})
        self.assertEqual(
            [(op["phase"], op["outcome"]) for op in auth_d_post["completed_operations"]],
            [("pre-promote", "succeeded"), ("pre-activate", "failed")],
        )
        self.assertEqual(
            json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"],
            "REVOKED",
        )
        rb_d = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="b" * 64, reason="unblocked after replay", now=self.now,
        )
        self.assertTrue(rb_d["ok"])
        self.assertEqual(rb_d["status"], "REVOKED")
        self.assertEqual(rb_d["rollback_owner"]["host"], "vps-hub")

        # Case E: non-definitive status=FAIL exit 1 after real pre-activate consume commit.
        _reset_state(snap)
        run_e = self.tmp / "r13-h1-e"
        run_e.mkdir(mode=0o700)
        calls_e: list[str] = []
        base_e = self._hybrid_runner(host="vps-hub", calls=calls_e)

        def runner_e(argv, *, label, **kw):
            res = base_e(argv, label=label, **kw)
            if label == "authoritative controller-consume (pre-activate)":
                raise lp.CommandFailedError(
                    "controller-consume exited 1",
                    returncode=1,
                    stdout="",
                    stderr=json.dumps({
                        "ok": False,
                        "status": "FAIL",
                        "error": "after_commit mirror write error",
                    }),
                )
            return res

        with self.assertRaises(lp.UncertainConsumeError) as cm_e:
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_e, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_e,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertNotIsInstance(cm_e.exception, lp.ControllerRefusedError)
        self.assertNotIn("pinned nixos-rebuild switch activation", calls_e)
        auth_e = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_e["status"], "REVOKED")
        self.assertEqual(auth_e["in_flight"], {})
        self.assertEqual(
            [(op["phase"], op["outcome"]) for op in auth_e["completed_operations"]],
            [("pre-promote", "succeeded"), ("pre-activate", "failed")],
        )
        rb_e = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="c" * 64, reason="rollback after non-definitive consume fail", now=self.now,
        )
        self.assertTrue(rb_e["ok"])
        self.assertEqual(rb_e["status"], "REVOKED")
        self.assertEqual(rb_e["rollback_owner"]["host"], "vps-hub")

    def test_r14_h1_h2_m1_intent_journal_atomicity_reuse_guard_and_terminal_replay(self) -> None:
        from unittest import mock

        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r14-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            vps_gen = self.vps_ctrl / ".control_state.json.generations"
            if vps_gen.exists():
                shutil.rmtree(vps_gen)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        snap = _snap_auth("base")
        real_atomic_write = mcr._atomic_write_0600

        # ---- R14 H1a: crash between gen-000002.json and gen-000002.json.sha256 (consume_pending -> consumed) ----
        _reset_state(snap)
        run_h1a = self.tmp / "r14-h1a"
        run_h1a.mkdir(mode=0o700)

        def _crash_gen2_sidecar(path: Path, payload: bytes) -> None:
            if "consume-intent-pre-activate-" in str(path) and path.name == "gen-000002.json.sha256":
                raise _HardCrash("simulated crash between gen-2 record and sidecar")
            return real_atomic_write(path, payload)

        with mock.patch.object(mcr, "_atomic_write_0600", side_effect=_crash_gen2_sidecar):
            with self.assertRaises(_HardCrash):
                lp.run_linux_promote(
                    host="vps-hub", run_dir=run_h1a, paseo_home=self.vps_home,
                    paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                    deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                    target_sha=self.target_sha, approval_file=self.vps_approval,
                    receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                    pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                    kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                    controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                    repo_root=self.repo, apply=True, runner=self._hybrid_runner(host="vps-hub"),
                    hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
                )
        intents_h1a = sorted(run_h1a.glob("consume-intent-pre-activate-*.json"))
        self.assertEqual(len(intents_h1a), 1)
        loaded_h1a = mcr._read_atomic_journal(intents_h1a[0], "h1a")
        self.assertEqual(loaded_h1a["generation"], 1)
        self.assertEqual(loaded_h1a["state"], "consume_pending")
        self.assertEqual(loaded_h1a["controller_generation"], 1)
        rec_h1a = lp.reconcile_consume_intent_file(
            intents_h1a[0], controller_cmd=self.controller_cmd,
            reason="recover torn gen-2 consume_pending->consumed",
            runner=self._hybrid_runner(host="vps-hub"),
            control_state_path=self.vps_ctrl / "control_state.json", now=self.now,
        )
        self.assertTrue(rec_h1a["ok"])
        self.assertEqual(rec_h1a["state"], "reconciled_revoked")
        auth_h1a = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_h1a["status"], "REVOKED")
        self.assertEqual(auth_h1a["in_flight"], {})
        self.assertEqual(
            [(op["phase"], op["outcome"]) for op in auth_h1a["completed_operations"]],
            [("pre-promote", "succeeded"), ("pre-activate", "failed")],
        )
        rb_h1a = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="1" * 64, reason="rollback after h1a", now=self.now,
        )
        self.assertTrue(rb_h1a["ok"])
        self.assertEqual(rb_h1a["status"], "REVOKED")

        # ---- R14 H1b: crash between gen-000003.json and gen-000003.json.sha256 (consumed -> complete_pending) ----
        _reset_state(snap)
        run_h1b = self.tmp / "r14-h1b"
        run_h1b.mkdir(mode=0o700)

        def _crash_gen3_sidecar(path: Path, payload: bytes) -> None:
            if "consume-intent-pre-activate-" in str(path) and path.name == "gen-000003.json.sha256":
                raise _HardCrash("simulated crash between gen-3 record and sidecar")
            return real_atomic_write(path, payload)

        with mock.patch.object(mcr, "_atomic_write_0600", side_effect=_crash_gen3_sidecar):
            with self.assertRaises(_HardCrash):
                lp.run_linux_promote(
                    host="vps-hub", run_dir=run_h1b, paseo_home=self.vps_home,
                    paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                    deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                    target_sha=self.target_sha, approval_file=self.vps_approval,
                    receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                    pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                    kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                    controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                    repo_root=self.repo, apply=True, runner=self._hybrid_runner(host="vps-hub"),
                    hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
                )
        intents_h1b = sorted(run_h1b.glob("consume-intent-pre-activate-*.json"))
        self.assertEqual(len(intents_h1b), 1)
        loaded_h1b = mcr._read_atomic_journal(intents_h1b[0], "h1b")
        self.assertEqual(loaded_h1b["generation"], 2)
        self.assertEqual(loaded_h1b["state"], "consumed")
        self.assertEqual(loaded_h1b["controller_generation"], 1)
        rec_h1b = lp.reconcile_consume_intent_file(
            intents_h1b[0], controller_cmd=self.controller_cmd,
            reason="recover torn gen-3 consumed->complete_pending",
            runner=self._hybrid_runner(host="vps-hub"),
            control_state_path=self.vps_ctrl / "control_state.json", now=self.now,
        )
        self.assertTrue(rec_h1b["ok"])
        self.assertEqual(rec_h1b["state"], "reconciled_revoked")
        auth_h1b = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_h1b["status"], "REVOKED")
        self.assertEqual(auth_h1b["in_flight"], {})
        rb_h1b = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="2" * 64, reason="rollback after h1b", now=self.now,
        )
        self.assertTrue(rb_h1b["ok"])
        self.assertEqual(rb_h1b["status"], "REVOKED")

        # ---- R14 H2: same-grant retry after interrupted commit + sibling revoke preserves consume_pending ----
        _reset_state(snap)
        run_h2 = self.tmp / "r14-h2"
        run_h2.mkdir(mode=0o700)
        g_prom = mcr.issue_controller_grant(
            control_dir=self.auth_ctrl, host="vps-hub", target_sha=self.target_sha,
            phase="pre-promote", repo_root=self.repo, now=self.now,
        )
        base_h2 = self._hybrid_runner(host="vps-hub")

        def _crash_after_pre_promote_consume(argv, *, label, **kw):
            res = base_h2(argv, label=label, **kw)
            if label == "authoritative controller-consume (pre-promote)":
                raise _HardCrash("crash after pre-promote consume commit")
            return res

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_h2, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_after_pre_promote_consume,
                pre_held_grants={"pre-promote": g_prom["grant_id"]},
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        # Sibling dann revokes gen 1 -> gen 2 while retaining vps-hub's in_flight slot; vps_ctrl stays stale ADMITTED.
        mcr.revoke_admission(
            control_state_path=self.auth_ctrl / "control_state.json",
            host="dann", reason="sibling revoked during retry window",
            rollout_id=self.rollout_id, now=self.now,
        )
        calls_retry: list[str] = []
        with self.assertRaisesRegex(lp.ExistingConsumeIntentError, "must be preserved and reconciled"):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_h2, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=self._hybrid_runner(host="vps-hub", calls=calls_retry),
                pre_held_grants={"pre-promote": g_prom["grant_id"]},
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertFalse(any("controller-" in c for c in calls_retry), calls_retry)
        intent_h2_path = run_h2 / f"consume-intent-pre-promote-{g_prom['grant_id']}.json"
        self.assertEqual(mcr._read_atomic_journal(intent_h2_path, "h2")["state"], "consume_pending")
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="3" * 64, reason="still blocked before replay", now=self.now,
            )
        rec_h2 = lp.reconcile_consume_intent_file(
            intent_h2_path, controller_cmd=self.controller_cmd,
            reason="reconcile stranded pre-promote slot after retry guard",
            runner=self._hybrid_runner(host="vps-hub"),
            control_state_path=self.vps_ctrl / "control_state.json", now=self.now,
        )
        self.assertTrue(rec_h2["ok"])
        self.assertEqual(rec_h2["state"], "reconciled_revoked")
        rb_h2 = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="3" * 64, reason="unblocked after h2 replay", now=self.now,
        )
        self.assertTrue(rb_h2["ok"])
        self.assertEqual(rb_h2["status"], "REVOKED")

        # ---- R14 M1: replaying terminal or unknown intent states issues zero controller commands ----
        _reset_state(snap)
        run_m1 = self.tmp / "r14-m1"
        run_m1.mkdir(mode=0o700)
        res_m1 = lp.run_linux_promote(
            host="vps-hub", run_dir=run_m1, paseo_home=self.vps_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
            target_sha=self.target_sha, approval_file=self.vps_approval,
            receipt_path=self.vps_ctrl / "mac-canary-pass.json",
            pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
            kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
            controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
            repo_root=self.repo, mode="promote-only", apply=True,
            runner=self._hybrid_runner(host="vps-hub"),
            hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
        )
        self.assertTrue(res_m1["ok"])
        completed_intent = Path(res_m1["consume_intent_files"]["pre-promote"])
        self.assertEqual(mcr._read_atomic_journal(completed_intent, "m1")["state"], "completed")
        m1_calls: list[str] = []

        def _forbid_runner(argv, *, label, **kw):
            m1_calls.append(label)
            raise AssertionError(f"unexpected controller command on terminal replay: {label} {argv}")

        with self.assertRaisesRegex(ValueError, "terminal state 'completed'"):
            lp.reconcile_consume_intent_file(
                completed_intent, controller_cmd=self.controller_cmd,
                reason="accidental replay of completed pre-promote",
                runner=_forbid_runner, now=self.now,
            )
        self.assertEqual(m1_calls, [])
        auth_m1 = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_m1["status"], "ADMITTED")
        self.assertEqual(auth_m1["generation"], 1)

        for bad_state, regex in (
            ("reconciled_revoked", "terminal state 'reconciled_revoked'"),
            ("consume_refused", "terminal state 'consume_refused'"),
            ("bogus", "unrecognized state 'bogus'"),
        ):
            bad_path = run_m1 / f"consume-intent-pre-promote-grt_{bad_state}.json"
            mcr._write_atomic_journal(bad_path, {
                "schema": 1,
                "state": bad_state,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "phase": "pre-promote",
                "grant_id": f"grt_{bad_state}",
                "controller_generation": 1,
                "consume_uncertain": False,
                "controller_dir": str(self.auth_ctrl),
            })
            with self.assertRaisesRegex(ValueError, regex):
                lp.reconcile_consume_intent_file(
                    bad_path, controller_cmd=self.controller_cmd,
                    reason=f"reject {bad_state}", runner=_forbid_runner, now=self.now,
                )
        self.assertEqual(m1_calls, [])

    def test_r15_h1_m1_live_switch_fencing_parent_death_and_r13_legacy_recovery(self) -> None:
        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r15-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            vps_gen = self.vps_ctrl / ".control_state.json.generations"
            if vps_gen.exists():
                shutil.rmtree(vps_gen)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        snap = _snap_auth("base")

        # ---- H1a: concurrent replay during live switch is refused with zero controller calls ----
        _reset_state(snap)
        run_h1a = self.tmp / "r15-h1a"
        run_h1a.mkdir(mode=0o700)
        base_h1a = self._hybrid_runner(host="vps-hub")
        replay_calls: list[str] = []

        def _forbid_replay(argv, *, label, **kw):
            replay_calls.append(label)
            raise AssertionError(f"unexpected replay call while switch live: {label} {argv}")

        def runner_h1a(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                self.assertIn(lp.SYSTEMD_RUN_BIN, argv)
                self.assertTrue(any(a.startswith("--unit=paseo-promote-vps-hub-") for a in argv))
                intents = sorted(run_h1a.glob("consume-intent-pre-activate-*.json"))
                self.assertEqual(len(intents), 1)
                with self.assertRaisesRegex(RuntimeError, "currently active"):
                    lp.reconcile_consume_intent_file(
                        intents[0], controller_cmd=self.controller_cmd,
                        reason="concurrent replay during live switch",
                        runner=_forbid_replay, now=self.now,
                    )
            return base_h1a(argv, label=label, **kw)

        res_h1a = lp.run_linux_promote(
            host="vps-hub", run_dir=run_h1a, paseo_home=self.vps_home,
            paseo_cli=Path("/run/current-system/sw/bin/paseo"),
            deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
            target_sha=self.target_sha, approval_file=self.vps_approval,
            receipt_path=self.vps_ctrl / "mac-canary-pass.json",
            pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
            kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
            controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
            repo_root=self.repo, apply=True, runner=runner_h1a,
            hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock,
            cgroup_probe=lambda _cg: {"status": "absent"}, now=self.now,
        )
        self.assertTrue(res_h1a["ok"])
        self.assertEqual(replay_calls, [])

        # ---- H1b: parent death during switch keeps slot fenced until unit + cgroup exit ----
        _reset_state(snap)
        run_h1b = self.tmp / "r15-h1b"
        run_h1b.mkdir(mode=0o700)
        base_h1b = self._hybrid_runner(host="vps-hub")

        def runner_h1b(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                if len(argv) >= 13 and argv[4] == lp._TARGET_SWITCH_LAUNCHER_CODE:
                    mcr._atomic_write_0600(
                        Path(argv[5]) / f".promote-switch-{argv[6]}.json",
                        (json.dumps({
                            "schema": 1,
                            "host": argv[7],
                            "rollout_id": argv[8],
                            "grant_id": argv[9],
                            "switch_unit": argv[6],
                            "state": "submitting",
                            "launcher_pid": os.getpid(),
                            "updated_at": mcr._format_utc(self.now),
                        }, sort_keys=True) + "\n").encode("utf-8"),
                    )
                raise _HardCrash("simulated worker death while switch unit runs")
            return base_h1b(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_h1b, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_h1b,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_h1b = sorted(run_h1b.glob("consume-intent-pre-activate-*.json"))[0]
        pre_h1b = mcr._read_atomic_journal(intent_h1b, "h1b-pre")
        self.assertEqual(pre_h1b["state"], "switch_pending")
        self.assertIs(pre_h1b["switch_launched"], True)
        self.assertIs(pre_h1b["switch_exited"], False)
        sw_unit = pre_h1b["switch_unit"]
        self.assertTrue(sw_unit.startswith("paseo-promote-vps-hub-"))

        def _make_unit_runner(unit_out: str):
            def _r(argv, *, label, **kw):
                if label == "check promote switch unit exited":
                    return subprocess.CompletedProcess(argv, 0, unit_out, "")
                if label == "check no queued promote switch jobs":
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return base_h1b(argv, label=label, **kw)
            return _r

        # Replay 1: switch unit still active with MainPID=4321 -> fenced + REVOKED blocks sibling dann!
        with self.assertRaises(lp.SwitchStillActiveError):
            lp.reconcile_consume_intent_file(
                intent_h1b, controller_cmd=self.controller_cmd,
                reason="replay while switch still active",
                runner=_make_unit_runner(
                    f"LoadState=loaded\nActiveState=active\nSubState=running\n"
                    f"MainPID=4321\nControlPID=0\nControlGroup=/system.slice/{sw_unit}\nResult=\nInvocationID=sw1\n"
                ),
                control_state_path=self.vps_ctrl / "control_state.json",
                cgroup_probe=lambda _cg: {"status": "populated", "populated": 1},
                hostname_fn=lambda: "vps-hub",
                now=self.now,
            )
        auth_fenced1 = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_fenced1["status"], "REVOKED")
        self.assertIn("vps-hub", auth_fenced1["in_flight"])
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="4" * 64, reason="blocked while switch active", now=self.now,
            )
        with self.assertRaisesRegex(ValueError, "revoked"):
            mcr.issue_controller_grant(
                control_dir=self.auth_ctrl, host="dann", target_sha=self.target_sha,
                phase="pre-promote", repo_root=self.repo, now=self.now,
            )

        # Replay 2: main PID exited (failed/failed) but descendant remains in cgroup -> still fenced!
        with self.assertRaises(lp.SwitchStillActiveError):
            lp.reconcile_consume_intent_file(
                intent_h1b, controller_cmd=self.controller_cmd,
                reason="replay while descendant remains in cgroup",
                runner=_make_unit_runner(
                    f"LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                    f"MainPID=0\nControlPID=0\nControlGroup=/system.slice/{sw_unit}\nResult=exit-code\nInvocationID=sw1\n"
                ),
                control_state_path=self.vps_ctrl / "control_state.json",
                cgroup_probe=lambda _cg: {"status": "populated", "populated": 1},
                hostname_fn=lambda: "vps-hub",
                now=self.now,
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="4" * 64, reason="blocked while descendant alive", now=self.now,
            )

        # Replay 3: settled + cgroup unpopulated -> clears in_flight and unblocks rollback!
        rec_h1b = lp.reconcile_consume_intent_file(
            intent_h1b, controller_cmd=self.controller_cmd,
            reason="replay after unit and descendants exited",
            runner=_make_unit_runner(
                f"LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                f"MainPID=0\nControlPID=0\nControlGroup=/system.slice/{sw_unit}\nResult=exit-code\nInvocationID=sw1\n"
            ),
            control_state_path=self.vps_ctrl / "control_state.json",
            cgroup_probe=lambda _cg: {"status": "unpopulated", "populated": 0, "procs": []},
            hostname_fn=lambda: "vps-hub",
            now=self.now,
        )
        self.assertTrue(rec_h1b["ok"])
        self.assertEqual(rec_h1b["state"], "reconciled_revoked")
        self.assertIs(rec_h1b["switch_exited"], True)
        self.assertIs(rec_h1b["switch_launched"], False)
        self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})
        rb_h1b = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="4" * 64, reason="unblocked after switch exit", now=self.now,
        )
        self.assertTrue(rb_h1b["ok"])
        self.assertEqual(rb_h1b["status"], "REVOKED")

        # ---- H1c: in-process TimeoutExpired while switch unit remains active fences slot ----
        _reset_state(snap)
        run_h1c = self.tmp / "r15-h1c"
        run_h1c.mkdir(mode=0o700)
        base_h1c = self._hybrid_runner(host="vps-hub")

        def runner_h1c(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                if len(argv) >= 13 and argv[4] == lp._TARGET_SWITCH_LAUNCHER_CODE:
                    mcr._atomic_write_0600(
                        Path(argv[5]) / f".promote-switch-{argv[6]}.json",
                        (json.dumps({
                            "schema": 1,
                            "host": argv[7],
                            "rollout_id": argv[8],
                            "grant_id": argv[9],
                            "switch_unit": argv[6],
                            "state": "submitting",
                            "launcher_pid": os.getpid(),
                            "updated_at": mcr._format_utc(self.now),
                        }, sort_keys=True) + "\n").encode("utf-8"),
                    )
                raise subprocess.TimeoutExpired(cmd=argv, timeout=30)
            if label == "check promote switch unit exited":
                return subprocess.CompletedProcess(
                    argv, 0,
                    "LoadState=loaded\nActiveState=active\nSubState=running\n"
                    "MainPID=5555\nControlPID=0\nControlGroup=/system.slice/paseo-promote-vps-hub-x.service\n"
                    "Result=\nInvocationID=sw2\n",
                    "",
                )
            return base_h1c(argv, label=label, **kw)

        with self.assertRaises(lp.SwitchStillActiveError) as cm_h1c:
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_h1c, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=runner_h1c,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock,
                cgroup_probe=lambda _cg: {"status": "populated", "populated": 1}, now=self.now,
            )
        self.assertIsInstance(cm_h1c.exception.__cause__, subprocess.TimeoutExpired)
        auth_h1c = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_h1c["status"], "REVOKED")
        self.assertIn("vps-hub", auth_h1c["in_flight"])
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="5" * 64, reason="blocked after timeout while active", now=self.now,
            )
        intent_h1c = sorted(run_h1c.glob("consume-intent-pre-activate-*.json"))[0]
        rec_h1c_pre = mcr._read_atomic_journal(intent_h1c, "h1c-pre")
        sw_unit_h1c = rec_h1c_pre["switch_unit"]
        mcr._atomic_write_0600(
            run_h1c / f".promote-switch-{sw_unit_h1c}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": rec_h1c_pre["grant_id"],
                "switch_unit": sw_unit_h1c,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(self.now),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        base_h1c_replay = self._hybrid_runner(host="vps-hub")

        def _h1c_settled_runner(argv, *, label, **kw):
            if label == "check promote switch unit exited":
                return subprocess.CompletedProcess(
                    argv, 0,
                    f"LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                    f"MainPID=0\nControlPID=0\nControlGroup=/system.slice/{sw_unit_h1c}\n"
                    f"Result=exit-code\nInvocationID=sw2\n",
                    "",
                )
            if label == "check no queued promote switch jobs":
                return subprocess.CompletedProcess(argv, 0, "", "")
            return base_h1c_replay(argv, label=label, **kw)

        rec_h1c = lp.reconcile_consume_intent_file(
            intent_h1c, controller_cmd=self.controller_cmd,
            reason="replay after timed-out switch exited",
            runner=_h1c_settled_runner,
            control_state_path=self.vps_ctrl / "control_state.json",
            cgroup_probe=lambda _cg: {"status": "unpopulated", "populated": 0, "procs": []},
            hostname_fn=lambda: "vps-hub",
            now=self.now,
        )
        self.assertTrue(rec_h1c["ok"])
        self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})
        rb_h1c = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="5" * 64, reason="unblocked after timeout exit", now=self.now,
        )
        self.assertTrue(rb_h1c["ok"])
        self.assertEqual(rb_h1c["status"], "REVOKED")

        # ---- M1: intact legacy R13 two-file consume_pending intent recovers and migrates to atomic journal ----
        _reset_state(snap)
        run_m1 = self.tmp / "r15-m1"
        run_m1.mkdir(mode=0o700)
        g_m1 = mcr.issue_controller_grant(
            control_dir=self.auth_ctrl, host="vps-hub", target_sha=self.target_sha,
            phase="pre-promote", repo_root=self.repo, now=self.now,
        )
        mcr.consume_controller_grant(
            control_dir=self.auth_ctrl, host="vps-hub", grant_id=g_m1["grant_id"],
            target_sha=self.target_sha, phase="pre-promote", repo_root=self.repo, now=self.now,
        )
        legacy_path = run_m1 / f"consume-intent-pre-promote-{g_m1['grant_id']}.json"
        mcr._write_json_with_sidecar(legacy_path, {
            "schema": 1,
            "state": "consume_pending",
            "host": "vps-hub",
            "rollout_id": self.rollout_id,
            "phase": "pre-promote",
            "grant_id": g_m1["grant_id"],
            "generation": 1,
            "consume_uncertain": True,
            "controller_dir": str(self.auth_ctrl),
        })
        legacy_sidecar = legacy_path.with_name(legacy_path.name + ".sha256")
        self.assertTrue(legacy_sidecar.is_file())
        with self.assertRaisesRegex(lp.ExistingConsumeIntentError, "must be preserved and reconciled"):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_m1, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True,
                runner=self._hybrid_runner(host="vps-hub"),
                pre_held_grants={"pre-promote": g_m1["grant_id"]},
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        rec_m1 = lp.reconcile_consume_intent_file(
            legacy_path, controller_cmd=self.controller_cmd,
            reason="recover legacy R13 consume_pending intent",
            runner=self._hybrid_runner(host="vps-hub"),
            control_state_path=self.vps_ctrl / "control_state.json", now=self.now,
        )
        self.assertTrue(rec_m1["ok"])
        self.assertEqual(rec_m1["state"], "reconciled_revoked")
        self.assertEqual(rec_m1["controller_generation"], 1)
        self.assertIn("record_sha256", json.loads(legacy_path.read_text(encoding="utf-8")))
        self.assertFalse(legacy_sidecar.exists())
        rb_m1 = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="6" * 64, reason="unblocked after legacy R13 recovery", now=self.now,
        )
        self.assertTrue(rb_m1["ok"])
        self.assertEqual(rb_m1["status"], "REVOKED")

        # (a) Generation-enveloped R14+ record missing controller_generation is rejected with zero controller calls.
        bad_env = run_m1 / "consume-intent-pre-promote-grt_no_ctrl_gen.json"
        mcr._write_atomic_journal(bad_env, {
            "schema": 1,
            "state": "consume_pending",
            "host": "vps-hub",
            "rollout_id": self.rollout_id,
            "phase": "pre-promote",
            "grant_id": "grt_no_ctrl_gen",
            "consume_uncertain": True,
            "controller_dir": str(self.auth_ctrl),
        })
        m1_bad_calls: list[str] = []

        def _forbid_m1(argv, *, label, **kw):
            m1_bad_calls.append(label)
            raise AssertionError(f"unexpected controller call: {label} {argv}")

        with self.assertRaisesRegex(ValueError, "controller_generation"):
            lp.reconcile_consume_intent_file(
                bad_env, controller_cmd=self.controller_cmd,
                reason="reject enveloped record lacking controller_generation",
                runner=_forbid_m1, now=self.now,
            )

        # (b) Legacy R13 pre-activate consumed record lacking switch_unit fails closed with zero controller calls.
        bad_legacy = run_m1 / "consume-intent-pre-activate-grt_legacy_consumed.json"
        mcr._write_json_with_sidecar(bad_legacy, {
            "schema": 1,
            "state": "consumed",
            "host": "vps-hub",
            "rollout_id": self.rollout_id,
            "phase": "pre-activate",
            "grant_id": "grt_legacy_consumed",
            "generation": 1,
            "consume_uncertain": False,
            "controller_dir": str(self.auth_ctrl),
        })
        with self.assertRaisesRegex(ValueError, "lacks target-side switch identity"):
            lp.reconcile_consume_intent_file(
                bad_legacy, controller_cmd=self.controller_cmd,
                reason="reject legacy pre-activate consumed without switch identity",
                runner=_forbid_m1, now=self.now,
            )
        self.assertEqual(m1_bad_calls, [])

    def test_r16_h1_h2_m1_target_identity_launch_fence_and_probe_error_revocation(self) -> None:
        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r16-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            for ctrl_dst in (self.vps_ctrl, self.dann_ctrl):
                shutil.copy2(snap / "control_state.json", ctrl_dst / "control_state.json")
                shutil.copy2(snap / "control_state.json.sha256", ctrl_dst / "control_state.json.sha256")
                g = ctrl_dst / ".control_state.json.generations"
                if g.exists():
                    shutil.rmtree(g)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(self.dann_deploy_repo), "push", "--force", "-q", str(self.bare_dann), f"{self.prev_sha}:refs/heads/deploy-dann"],
                check=True,
            )

        def _crash_at_switch(host: str, run_dir: Path, *, mode: str = "full", target_ssh: str | None = None,
                             target_run_dir: Path | None = None, target_kit_dir: Path | None = None,
                             paseo_home: Path | None = None, deploy_repo: Path | None = None,
                             approval_file: Path | None = None, ctrl_dir: Path | None = None,
                             capture_argv: list[list[str]] | None = None) -> Path:
            eff_ctrl = ctrl_dir or (self.vps_ctrl if host == "vps-hub" else self.dann_ctrl)
            eff_home = paseo_home or (self.vps_home if host == "vps-hub" else self.dann_home)
            eff_repo = deploy_repo or (self.deploy_repo if host == "vps-hub" else self.dann_deploy_repo)
            eff_appr = approval_file or (self.vps_approval if host == "vps-hub" else self.dann_approval)
            base_r = self._hybrid_runner(host=host)
            km_data = json.loads((eff_ctrl / "kit-manifest.json").read_text(encoding="utf-8"))
            expected_sid = lp.HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]

            def _r(argv, *, label, **kw):
                if label == "pinned nixos-rebuild switch activation":
                    if capture_argv is not None:
                        capture_argv.append(list(argv))
                    raise _HardCrash("simulated launcher death before switch submission")
                if argv[0] == "ssh":
                    if label == "verify remote hostname":
                        return subprocess.CompletedProcess(argv, 0, f"{host}\n", "")
                    if label == "verify remote target kit manifest":
                        return subprocess.CompletedProcess(argv, 0, json.dumps({"files": km_data["files"]}), "")
                    if label == "verify remote paseo.service":
                        return subprocess.CompletedProcess(
                            argv, 0,
                            f"User={host}\nMainPID=5001\nActiveState=active\nSubState=running\nEnvironment=PASEO_HOME={eff_home}\n",
                            "",
                        )
                    if label == "read remote paseo.pid":
                        return subprocess.CompletedProcess(argv, 0, json.dumps({"pid": 5001, "serverId": expected_sid}), "")
                    if label == "verify remote daemon server_id":
                        return subprocess.CompletedProcess(
                            argv, 0,
                            json.dumps({"localDaemon": "running", "connectedDaemon": "reachable", "serverId": expected_sid, "pid": 5001}),
                            "",
                        )
                    if label == "read remote nixos-upgrade script":
                        branch = lp.HOST_DEPLOY_CONTRACTS[host]["deploy_branch"]
                        repo_slug = "frdminc/site-djbclark" if host == "vps-hub" else "djbclark/site-dann"
                        return subprocess.CompletedProcess(
                            argv, 0,
                            f"#!/bin/sh\nnixos-rebuild switch --flake 'github:{repo_slug}/{branch}?dir=nixos#{host}'\n",
                            "",
                        )
                    if label.startswith("remote lstat "):
                        return subprocess.CompletedProcess(argv, 0, "ENOENT\n", "")
                    if label == "write remote readiness-before.json" or label.startswith("mirror remote "):
                        return subprocess.CompletedProcess(argv, 0, "", "")
                return base_r(argv, label=label, **kw)

            kwargs: dict = dict(
                host=host, run_dir=run_dir, paseo_home=eff_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=eff_repo, deploy_branch=lp.HOST_DEPLOY_CONTRACTS[host]["deploy_branch"],
                deploy_remote="origin", target_sha=self.target_sha, approval_file=eff_appr,
                receipt_path=eff_ctrl / "mac-canary-pass.json",
                pins_file=eff_ctrl / "pins.json", control_state_path=eff_ctrl / "control_state.json",
                kit_manifest_path=eff_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, mode=mode, apply=True, runner=_r,
                hostname_fn=lambda: host, local_clock=self.safe_local_clock, now=self.now,
            )
            if target_ssh is not None:
                kwargs.update(
                    target_ssh=target_ssh,
                    target_run_dir=target_run_dir,
                    target_kit_dir=target_kit_dir,
                )
            with self.assertRaises(_HardCrash):
                lp.run_linux_promote(**kwargs)
            return sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]

        snap = _snap_auth("base")

        # ---- H1a: wrong remote SSH host on null-SSH intent leaves slot intact & preserves switch_target_ssh=None ----
        _reset_state(snap)
        run_h1a = self.tmp / "r16-h1a"
        run_h1a.mkdir(mode=0o700)
        intent_h1a = _crash_at_switch("vps-hub", run_h1a)
        self.assertIsNone(mcr._read_atomic_journal(intent_h1a, "h1a-pre")["switch_target_ssh"])
        h1a_seen: list[str] = []
        base_vps = self._hybrid_runner(host="vps-hub")

        def _wrong_ssh_dann(argv, *, label, **kw):
            h1a_seen.append(label)
            if label == "verify promote switch target identity":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({"ok": True, "hostname": "dann", "server_id": "srv_DIviLykMZPIM"}),
                    "",
                )
            if label in ("fence promote switch launch", "check promote switch unit exited", "probe remote cgroup v2", "check no queued promote switch jobs"):
                raise AssertionError(f"wrong host must fail before {label}")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(lp.SwitchStillActiveError):
            lp.reconcile_consume_intent_file(
                intent_h1a, controller_cmd=self.controller_cmd,
                reason="wrong remote host probe on null-SSH intent",
                runner=_wrong_ssh_dann,
                control_state_path=self.vps_ctrl / "control_state.json",
                target_ssh="dann", now=self.now,
            )
        for forbidden in ("fence promote switch launch", "check promote switch unit exited", "probe remote cgroup v2", "check no queued promote switch jobs"):
            self.assertNotIn(forbidden, h1a_seen)
        auth_h1a = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_h1a["status"], "REVOKED")
        self.assertIn("vps-hub", auth_h1a["in_flight"])
        self.assertIsNone(mcr._read_atomic_journal(intent_h1a, "h1a-post")["switch_target_ssh"])
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="a" * 64, reason="blocked after wrong-host replay", now=self.now,
            )
        with self.assertRaisesRegex(ValueError, "revoked"):
            mcr.issue_controller_grant(
                control_dir=self.auth_ctrl, host="dann", target_sha=self.target_sha,
                phase="pre-promote", repo_root=self.repo, now=self.now,
            )

        def _right_ssh_vps(argv, *, label, **kw):
            if label == "verify promote switch target identity":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({"ok": True, "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1"}),
                    "",
                )
            if label == "fence promote switch launch":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "status": "cancelled", "state": "cancelled", "newly_cancelled": True,
                        "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1",
                    }),
                    "",
                )
            return base_vps(argv, label=label, **kw)

        rec_h1a = lp.reconcile_consume_intent_file(
            intent_h1a, controller_cmd=self.controller_cmd,
            reason="right remote host recovery on null-SSH intent",
            runner=_right_ssh_vps,
            control_state_path=self.vps_ctrl / "control_state.json",
            target_ssh="vps-hub", now=self.now,
        )
        self.assertTrue(rec_h1a["ok"])
        self.assertEqual(rec_h1a["state"], "reconciled_revoked")
        self.assertIsNone(rec_h1a["switch_target_ssh"])
        self.assertEqual(rec_h1a["reconciled_via_ssh"], "vps-hub")
        rb_h1a = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="a" * 64, reason="unblocked after right-host replay", now=self.now,
        )
        self.assertTrue(rb_h1a["ok"])

        # ---- H1b: wrong local hostname and wrong local server-id leave slot intact ----
        _reset_state(snap)
        run_h1b = self.tmp / "r16-h1b"
        run_h1b.mkdir(mode=0o700)
        intent_h1b = _crash_at_switch("vps-hub", run_h1b)

        def _forbid_systemd(argv, *, label, **kw):
            if label in ("check promote switch unit exited", "check no queued promote switch jobs"):
                raise AssertionError(f"local identity mismatch must stop before {label}")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(lp.SwitchStillActiveError):
            lp.reconcile_consume_intent_file(
                intent_h1b, controller_cmd=self.controller_cmd,
                reason="wrong local hostname",
                runner=_forbid_systemd,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "mac", now=self.now,
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        sid_file = self.vps_home / "server-id"
        orig_sid = sid_file.read_text(encoding="utf-8")
        try:
            sid_file.write_text("srv_WRONG\n", encoding="utf-8")
            with self.assertRaises(lp.SwitchStillActiveError):
                lp.reconcile_consume_intent_file(
                    intent_h1b, controller_cmd=self.controller_cmd,
                    reason="wrong local server-id",
                    runner=_forbid_systemd,
                    control_state_path=self.vps_ctrl / "control_state.json",
                    hostname_fn=lambda: "vps-hub", now=self.now,
                )
        finally:
            sid_file.write_text(orig_sid, encoding="utf-8")
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        # ---- H1c: misdirected remote SSH alias on coordinated dann intent leaves slot intact ----
        _reset_state(snap)
        run_h1c = self.tmp / "r16-h1c"
        run_h1c.mkdir(mode=0o700)
        dann_target_run = self.tmp / "r16-h1c-dann-run"
        dann_target_run.mkdir(mode=0o700)
        dann_target_kit = self.tmp / "r16-h1c-dann-repo" / "scripts" / "rollout"
        intent_h1c = _crash_at_switch(
            "dann", run_h1c, mode="coordinated", target_ssh="dann",
            target_run_dir=dann_target_run, target_kit_dir=dann_target_kit,
        )
        self.assertEqual(mcr._read_atomic_journal(intent_h1c, "h1c-pre")["switch_target_ssh"], "dann")
        base_dann = self._hybrid_runner(host="dann")

        def _misdirected_alias(argv, *, label, **kw):
            if label == "verify promote switch target identity":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({"ok": True, "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1"}),
                    "",
                )
            if label in ("fence promote switch launch", "check promote switch unit exited", "probe remote cgroup v2", "check no queued promote switch jobs"):
                raise AssertionError(f"misdirected alias must stop before {label}")
            return base_dann(argv, label=label, **kw)

        with self.assertRaises(lp.SwitchStillActiveError):
            lp.reconcile_consume_intent_file(
                intent_h1c, controller_cmd=self.controller_cmd,
                reason="misdirected ssh dann alias",
                runner=_misdirected_alias,
                control_state_path=self.dann_ctrl / "control_state.json",
                now=self.now,
            )
        auth_h1c = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_h1c["status"], "REVOKED")
        self.assertIn("dann", auth_h1c["in_flight"])
        self.assertEqual(mcr._read_atomic_journal(intent_h1c, "h1c-post")["switch_target_ssh"], "dann")

        # ---- H2a: REAL delayed launcher blocked before target lock exits 97 after replay cancels fence ----
        _reset_state(snap)
        run_h2a = self.tmp / "r16-h2a"
        run_h2a.mkdir(mode=0o700)
        captured_h2a: list[list[str]] = []
        intent_h2a = _crash_at_switch("vps-hub", run_h2a, capture_argv=captured_h2a)
        rec_h2a_pre = mcr._read_atomic_journal(intent_h2a, "h2a-pre")
        gate_h2a = run_h2a / "release-delayed.gate"
        sentinel_h2a = run_h2a / "switch-ran.sentinel"
        wrapper_h2a = (
            "import pathlib, socket, sys, time\n"
            "gate = pathlib.Path(sys.argv[1])\n"
            "code = sys.argv[2]\n"
            "rest = sys.argv[3:]\n"
            "while not gate.exists(): time.sleep(0.02)\n"
            "socket.gethostname = lambda: 'vps-hub'\n"
            "sys.argv = ['launcher', *rest]\n"
            "exec(compile(code, 'launcher', 'exec'), {'__name__': '__main__'})\n"
        )
        inner_h2a = [
            sys.executable, "-I", "-B", "-c",
            "import pathlib, sys; pathlib.Path(sys.argv[1]).write_text('ran\\n', encoding='utf-8')",
            str(sentinel_h2a),
        ]
        fenced_h2a = lp._build_fenced_switch_argv(
            python_bin=sys.executable,
            fence_dir=str(run_h2a),
            switch_unit=rec_h2a_pre["switch_unit"],
            host="vps-hub",
            rollout_id=self.rollout_id,
            grant_id=rec_h2a_pre["grant_id"],
            paseo_home=str(self.vps_home),
            transient_switch_argv=inner_h2a,
        )
        proc_h2a = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", wrapper_h2a, str(gate_h2a), fenced_h2a[4], *fenced_h2a[5:]],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            rec_h2a = lp.reconcile_consume_intent_file(
                intent_h2a, controller_cmd=self.controller_cmd,
                reason="cancel delayed launcher before registration",
                runner=self._hybrid_runner(host="vps-hub"),
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                now=self.now,
            )
            self.assertTrue(rec_h2a["ok"])
            self.assertEqual(rec_h2a["state"], "reconciled_revoked")
            self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})
            gate_h2a.write_text("go\n", encoding="utf-8")
            _out_h2a, err_h2a = proc_h2a.communicate(timeout=15)
        finally:
            if proc_h2a.poll() is None:
                proc_h2a.kill()
                proc_h2a.communicate(timeout=5)
        self.assertEqual(proc_h2a.returncode, 97, err_h2a)
        self.assertIn("CANCELLED", err_h2a)
        self.assertFalse(sentinel_h2a.exists())

        # ---- H2b: REAL launcher holding LOCK_EX before unit registration blocks replay until exited ----
        _reset_state(snap)
        run_h2b = self.tmp / "r16-h2b"
        run_h2b.mkdir(mode=0o700)
        intent_h2b = _crash_at_switch("vps-hub", run_h2b)
        rec_h2b_pre = mcr._read_atomic_journal(intent_h2b, "h2b-pre")
        started_h2b = run_h2b / "started.flag"
        release_h2b = run_h2b / "release.flag"
        finished_h2b = run_h2b / "finished.flag"
        wrapper_h2b = (
            "import socket, sys\n"
            "code = sys.argv[1]\n"
            "rest = sys.argv[2:]\n"
            "socket.gethostname = lambda: 'vps-hub'\n"
            "sys.argv = ['launcher', *rest]\n"
            "exec(compile(code, 'launcher', 'exec'), {'__name__': '__main__'})\n"
        )
        inner_h2b = [
            sys.executable, "-I", "-B", "-c",
            "import pathlib, sys, time\n"
            "pathlib.Path(sys.argv[1]).write_text('s\\n', encoding='utf-8')\n"
            "rel = pathlib.Path(sys.argv[2])\n"
            "while not rel.exists():\n"
            "    time.sleep(0.02)\n"
            "pathlib.Path(sys.argv[3]).write_text('f\\n', encoding='utf-8')\n",
            str(started_h2b), str(release_h2b), str(finished_h2b),
        ]
        fenced_h2b = lp._build_fenced_switch_argv(
            python_bin=sys.executable,
            fence_dir=str(run_h2b),
            switch_unit=rec_h2b_pre["switch_unit"],
            host="vps-hub",
            rollout_id=self.rollout_id,
            grant_id=rec_h2b_pre["grant_id"],
            paseo_home=str(self.vps_home),
            transient_switch_argv=inner_h2b,
        )
        state_h2b = run_h2b / f".promote-switch-{rec_h2b_pre['switch_unit']}.json"
        proc_h2b = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", wrapper_h2b, fenced_h2b[4], *fenced_h2b[5:]],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                if proc_h2b.poll() is not None:
                    break
                if started_h2b.exists() and state_h2b.is_file():
                    if json.loads(state_h2b.read_text(encoding="utf-8")).get("state") == "submitting":
                        break
                time.sleep(0.02)
            if not started_h2b.exists():
                out_dbg, err_dbg = proc_h2b.communicate(timeout=5)
                self.fail(f"H2b launcher failed before start (rc={proc_h2b.returncode}): out={out_dbg!r} err={err_dbg!r}")
            self.assertEqual(json.loads(state_h2b.read_text(encoding="utf-8"))["state"], "submitting")
            with self.assertRaisesRegex(lp.SwitchStillActiveError, "locked_active"):
                lp.reconcile_consume_intent_file(
                    intent_h2b, controller_cmd=self.controller_cmd,
                    reason="replay while launcher holds target lock",
                    runner=self._hybrid_runner(host="vps-hub"),
                    control_state_path=self.vps_ctrl / "control_state.json",
                    hostname_fn=lambda: "vps-hub",
                    cgroup_probe=lambda _cg: {"status": "absent"},
                    now=self.now,
                )
            self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])
            with self.assertRaisesRegex(ValueError, "in_flight"):
                mcr.claim_controller_rollback(
                    control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                    approval_sha256="b" * 64, reason="blocked while launcher locked", now=self.now,
                )
            release_h2b.write_text("go\n", encoding="utf-8")
            _out_h2b, err_h2b = proc_h2b.communicate(timeout=15)
        finally:
            if proc_h2b.poll() is None:
                proc_h2b.kill()
                proc_h2b.communicate(timeout=5)
            else:
                if proc_h2b.stdout is not None and not proc_h2b.stdout.closed:
                    proc_h2b.stdout.close()
                if proc_h2b.stderr is not None and not proc_h2b.stderr.closed:
                    proc_h2b.stderr.close()
        self.assertEqual(proc_h2b.returncode, 0, err_h2b)
        self.assertTrue(finished_h2b.exists())
        self.assertEqual(json.loads(state_h2b.read_text(encoding="utf-8"))["state"], "exited")
        rec_h2b = lp.reconcile_consume_intent_file(
            intent_h2b, controller_cmd=self.controller_cmd,
            reason="replay after launcher wrote exited",
            runner=self._hybrid_runner(host="vps-hub"),
            control_state_path=self.vps_ctrl / "control_state.json",
            hostname_fn=lambda: "vps-hub",
            cgroup_probe=lambda _cg: {"status": "absent"},
            now=self.now,
        )
        self.assertTrue(rec_h2b["ok"])
        self.assertEqual(rec_h2b["state"], "reconciled_revoked")
        self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})

        # ---- H2c: dead launcher in 'submitting' with absent unit (or empty InvocationID) stays fenced ----
        _reset_state(snap)
        run_h2c = self.tmp / "r16-h2c"
        run_h2c.mkdir(mode=0o700)
        intent_h2c = _crash_at_switch("vps-hub", run_h2c)
        rec_h2c_pre = mcr._read_atomic_journal(intent_h2c, "h2c-pre")
        mcr._atomic_write_0600(
            run_h2c / f".promote-switch-{rec_h2c_pre['switch_unit']}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": rec_h2c_pre["grant_id"],
                "switch_unit": rec_h2c_pre["switch_unit"],
                "state": "submitting",
                "launcher_pid": 999999,
                "updated_at": mcr._format_utc(self.now),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        with self.assertRaisesRegex(lp.SwitchStillActiveError, "indeterminate"):
            lp.reconcile_consume_intent_file(
                intent_h2c, controller_cmd=self.controller_cmd,
                reason="dead launcher submitting with not-found unit",
                runner=self._hybrid_runner(host="vps-hub"),
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                now=self.now,
            )
        auth_h2c = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_h2c["status"], "REVOKED")
        self.assertIn("vps-hub", auth_h2c["in_flight"])
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="c" * 64, reason="blocked while submitting indeterminate", now=self.now,
            )

        def _empty_inv_runner(argv, *, label, **kw):
            if label == "check promote switch unit exited":
                return subprocess.CompletedProcess(
                    argv, 0,
                    "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                    "MainPID=0\nControlPID=0\nControlGroup=\nResult=\nInvocationID=\n",
                    "",
                )
            return base_vps(argv, label=label, **kw)

        with self.assertRaisesRegex(lp.SwitchStillActiveError, "indeterminate"):
            lp.reconcile_consume_intent_file(
                intent_h2c, controller_cmd=self.controller_cmd,
                reason="dead launcher submitting with empty InvocationID",
                runner=_empty_inv_runner,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                now=self.now,
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        # ---- M1a: malformed systemctl show output in replay normalizes to SwitchStillActiveError & revokes ----
        _reset_state(snap)
        run_m1a = self.tmp / "r16-m1a"
        run_m1a.mkdir(mode=0o700)
        intent_m1a = _crash_at_switch("vps-hub", run_m1a)

        def _malformed_show_runner(argv, *, label, **kw):
            if label == "check promote switch unit exited":
                return subprocess.CompletedProcess(argv, 0, "MALFORMED_LINE_NO_EQUALS\n", "")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(lp.SwitchStillActiveError) as cm_m1a:
            lp.reconcile_consume_intent_file(
                intent_m1a, controller_cmd=self.controller_cmd,
                reason="malformed systemctl show on replay",
                runner=_malformed_show_runner,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                now=self.now,
            )
        self.assertIsInstance(cm_m1a.exception.__cause__, ValueError)
        auth_m1a = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_m1a["status"], "REVOKED")
        self.assertIn("vps-hub", auth_m1a["in_flight"])
        self.assertEqual(json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"], "REVOKED")
        self.assertTrue(mcr._read_atomic_journal(intent_m1a, "m1a-post").get("last_fence_error"))
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="d" * 64, reason="blocked on malformed show", now=self.now,
            )
        with self.assertRaisesRegex(ValueError, "revoked"):
            mcr.issue_controller_grant(
                control_dir=self.auth_ctrl, host="dann", target_sha=self.target_sha,
                phase="pre-promote", repo_root=self.repo, now=self.now,
            )

        # ---- M1b: remote cgroup probe TimeoutExpired in replay normalizes to SwitchStillActiveError & revokes ----
        _reset_state(snap)
        run_m1b = self.tmp / "r16-m1b"
        run_m1b.mkdir(mode=0o700)
        intent_m1b = _crash_at_switch("vps-hub", run_m1b)

        def _timeout_cg_runner(argv, *, label, **kw):
            if label == "verify promote switch target identity":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({"ok": True, "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1"}),
                    "",
                )
            if label == "fence promote switch launch":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "status": "cancelled", "state": "cancelled",
                        "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1",
                    }),
                    "",
                )
            if label == "probe remote cgroup v2":
                raise subprocess.TimeoutExpired(cmd=argv, timeout=30)
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(lp.SwitchStillActiveError) as cm_m1b:
            lp.reconcile_consume_intent_file(
                intent_m1b, controller_cmd=self.controller_cmd,
                reason="remote cgroup timeout on replay",
                runner=_timeout_cg_runner,
                control_state_path=self.vps_ctrl / "control_state.json",
                target_ssh="vps-hub", now=self.now,
            )
        self.assertIsInstance(cm_m1b.exception.__cause__, subprocess.TimeoutExpired)
        auth_m1b = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_m1b["status"], "REVOKED")
        self.assertIn("vps-hub", auth_m1b["in_flight"])
        self.assertEqual(json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"], "REVOKED")
        self.assertTrue(mcr._read_atomic_journal(intent_m1b, "m1b-post").get("last_fence_error"))
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="e" * 64, reason="blocked on cgroup timeout", now=self.now,
            )
        with self.assertRaisesRegex(ValueError, "revoked"):
            mcr.issue_controller_grant(
                control_dir=self.auth_ctrl, host="dann", target_sha=self.target_sha,
                phase="pre-promote", repo_root=self.repo, now=self.now,
            )

        # ---- M1c: malformed systemctl show output in run_linux_promote in-process handler (post-switch & switch-failure) ----
        for case_name, fail_switch in (("post-switch", False), ("switch-failure", True)):
            _reset_state(snap)
            run_m1c = self.tmp / f"r16-m1c-{case_name}"
            run_m1c.mkdir(mode=0o700)

            def _make_m1c_runner(do_fail: bool):
                def _r(argv, *, label, **kw):
                    if label == "pinned nixos-rebuild switch activation" and do_fail:
                        raise RuntimeError("injected switch failure")
                    if label == "check promote switch unit exited":
                        return subprocess.CompletedProcess(argv, 0, "MALFORMED_LINE_NO_EQUALS\n", "")
                    return base_vps(argv, label=label, **kw)
                return _r

            with self.assertRaises(lp.SwitchStillActiveError) as cm_m1c:
                lp.run_linux_promote(
                    host="vps-hub", run_dir=run_m1c, paseo_home=self.vps_home,
                    paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                    deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                    target_sha=self.target_sha, approval_file=self.vps_approval,
                    receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                    pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                    kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                    controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                    repo_root=self.repo, apply=True, runner=_make_m1c_runner(fail_switch),
                    hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
                )
            if fail_switch:
                self.assertIsInstance(cm_m1c.exception.__cause__, RuntimeError)
                self.assertIn("MALFORMED_LINE_NO_EQUALS", str(cm_m1c.exception))
            else:
                self.assertIsInstance(cm_m1c.exception.__cause__, ValueError)
            auth_m1c = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
            self.assertEqual(auth_m1c["status"], "REVOKED")
            self.assertIn("vps-hub", auth_m1c["in_flight"])
            self.assertEqual(json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"], "REVOKED")
            with self.assertRaisesRegex(ValueError, "in_flight"):
                mcr.claim_controller_rollback(
                    control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                    approval_sha256="f" * 64, reason=f"blocked on {case_name}", now=self.now,
                )
            with self.assertRaisesRegex(ValueError, "revoked"):
                mcr.issue_controller_grant(
                    control_dir=self.auth_ctrl, host="dann", target_sha=self.target_sha,
                    phase="pre-promote", repo_root=self.repo, now=self.now,
                )

        # ---- M1d: remote cgroup timeout in coordinated run_linux_promote in-process handler ----
        _reset_state(snap)
        run_m1d = self.tmp / "r16-m1d"
        run_m1d.mkdir(mode=0o700)
        dann_m1d_run = self.tmp / "r16-m1d-dann-run"
        dann_m1d_run.mkdir(mode=0o700)
        dann_m1d_kit = self.tmp / "r16-m1d-dann-repo" / "scripts" / "rollout"
        km_dann = json.loads((self.dann_ctrl / "kit-manifest.json").read_text(encoding="utf-8"))

        def _coord_cg_timeout(argv, *, label, **kw):
            if argv[0] == "ssh":
                if label == "verify remote hostname":
                    return subprocess.CompletedProcess(argv, 0, "dann\n", "")
                if label == "verify remote target kit manifest":
                    return subprocess.CompletedProcess(argv, 0, json.dumps({"files": km_dann["files"]}), "")
                if label == "verify remote paseo.service":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        f"User=dann\nMainPID=5001\nActiveState=active\nSubState=running\nEnvironment=PASEO_HOME={self.dann_home}\n",
                        "",
                    )
                if label == "read remote paseo.pid":
                    return subprocess.CompletedProcess(argv, 0, json.dumps({"pid": 5001, "serverId": "srv_DIviLykMZPIM"}), "")
                if label == "verify remote daemon server_id":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        json.dumps({"localDaemon": "running", "connectedDaemon": "reachable", "serverId": "srv_DIviLykMZPIM", "pid": 5001}),
                        "",
                    )
                if label == "read remote nixos-upgrade script":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        "#!/bin/sh\nnixos-rebuild switch --flake 'github:djbclark/site-dann/deploy-dann?dir=nixos#dann'\n",
                        "",
                    )
                if label.startswith("remote lstat "):
                    return subprocess.CompletedProcess(argv, 0, "ENOENT\n", "")
                if label == "write remote readiness-before.json" or label.startswith("mirror remote "):
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if label == "probe remote cgroup v2":
                    raise subprocess.TimeoutExpired(cmd=argv, timeout=30)
            return base_dann(argv, label=label, **kw)

        with self.assertRaises(lp.SwitchStillActiveError) as cm_m1d:
            lp.run_linux_promote(
                host="dann", run_dir=run_m1d, paseo_home=self.dann_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.dann_deploy_repo, deploy_branch="deploy-dann", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.dann_approval,
                receipt_path=self.dann_ctrl / "mac-canary-pass.json",
                pins_file=self.dann_ctrl / "pins.json", control_state_path=self.dann_ctrl / "control_state.json",
                kit_manifest_path=self.dann_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, mode="coordinated",
                target_ssh="dann", target_run_dir=dann_m1d_run, target_kit_dir=dann_m1d_kit,
                apply=True, runner=_coord_cg_timeout, local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertIsInstance(cm_m1d.exception.__cause__, subprocess.TimeoutExpired)
        auth_m1d = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_m1d["status"], "REVOKED")
        self.assertIn("dann", auth_m1d["in_flight"])
        self.assertEqual(json.loads((self.dann_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"], "REVOKED")
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="dann", rollout_id=self.rollout_id,
                approval_sha256="1" * 64, reason="blocked on coordinated cgroup timeout", now=self.now,
            )
        with self.assertRaisesRegex(ValueError, "revoked"):
            mcr.issue_controller_grant(
                control_dir=self.auth_ctrl, host="vps-hub", target_sha=self.target_sha,
                phase="pre-promote", repo_root=self.repo, now=self.now,
            )

    def test_r17_h1_m1_interrupted_client_and_per_connection_remote_identity(self) -> None:
        import signal

        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r17-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            g = self.vps_ctrl / ".control_state.json.generations"
            if g.exists():
                shutil.rmtree(g)
            for sub in ("approvals", "switch-resolutions"):
                p = self.auth_ctrl / sub
                if p.exists():
                    shutil.rmtree(p)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        def _crash_at_vps_switch(run_dir: Path) -> Path:
            base_r = self._hybrid_runner(host="vps-hub")

            def _r(argv, *, label, **kw):
                if label == "pinned nixos-rebuild switch activation":
                    raise _HardCrash("simulated crash before client disposition")
                return base_r(argv, label=label, **kw)

            with self.assertRaises(_HardCrash):
                lp.run_linux_promote(
                    host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                    paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                    deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                    target_sha=self.target_sha, approval_file=self.vps_approval,
                    receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                    pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                    kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                    controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                    repo_root=self.repo, apply=True, runner=_r,
                    hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
                )
            return sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]

        launcher_wrapper = (
            "import socket, sys\n"
            "code = sys.argv[1]\n"
            "rest = sys.argv[2:]\n"
            "socket.gethostname = lambda: 'vps-hub'\n"
            "sys.argv = ['launcher', *rest]\n"
            "exec(compile(code, 'launcher', 'exec'), {'__name__': '__main__'})\n"
        )
        snap = _snap_auth("base")
        base_vps = self._hybrid_runner(host="vps-hub")

        # ---- H1a: REAL launcher whose client is killed by SIGKILL records 'interrupted' and stays fenced on not-found ----
        _reset_state(snap)
        run_h1a = self.tmp / "r17-h1a"
        run_h1a.mkdir(mode=0o700)
        intent_h1a = _crash_at_vps_switch(run_h1a)
        pre_h1a = mcr._read_atomic_journal(intent_h1a, "r17-h1a-pre")
        sw_unit_h1a = pre_h1a["switch_unit"]
        kill_inner = [sys.executable, "-I", "-B", "-c", "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"]
        fenced_h1a = lp._build_fenced_switch_argv(
            python_bin=sys.executable,
            fence_dir=str(run_h1a),
            switch_unit=sw_unit_h1a,
            host="vps-hub",
            rollout_id=self.rollout_id,
            grant_id=pre_h1a["grant_id"],
            paseo_home=str(self.vps_home),
            transient_switch_argv=kill_inner,
        )
        proc_h1a = subprocess.run(
            [sys.executable, "-I", "-B", "-c", launcher_wrapper, fenced_h1a[4], *fenced_h1a[5:]],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(proc_h1a.returncode, 128 + signal.SIGKILL, proc_h1a.stderr)
        state_h1a = json.loads((run_h1a / f".promote-switch-{sw_unit_h1a}.json").read_text(encoding="utf-8"))
        self.assertEqual(state_h1a["state"], "interrupted")
        self.assertEqual(state_h1a["returncode"], -signal.SIGKILL)

        with self.assertRaisesRegex(lp.SwitchStillActiveError, "indeterminate"):
            lp.reconcile_consume_intent_file(
                intent_h1a, controller_cmd=self.controller_cmd,
                reason="replay after SIGKILL with not-found unit",
                runner=self._hybrid_runner(host="vps-hub"),
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                now=self.now,
            )
        auth_h1a = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_h1a["status"], "REVOKED")
        self.assertIn("vps-hub", auth_h1a["in_flight"])
        with self.assertRaisesRegex(ValueError, "in_flight"):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="1" * 64, reason="blocked after SIGKILL not-found", now=self.now,
            )
        with self.assertRaisesRegex(ValueError, "revoked"):
            mcr.issue_controller_grant(
                control_dir=self.auth_ctrl, host="dann", target_sha=self.target_sha,
                phase="pre-promote", repo_root=self.repo, now=self.now,
            )

        def _settled_killed_runner(argv, *, label, **kw):
            if label == "check promote switch unit exited":
                return subprocess.CompletedProcess(
                    argv, 0,
                    f"LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                    f"MainPID=0\nControlPID=0\nControlGroup=/system.slice/{sw_unit_h1a}\n"
                    f"Result=signal\nInvocationID=sw-killed\n",
                    "",
                )
            return base_vps(argv, label=label, **kw)

        rec_h1a = lp.reconcile_consume_intent_file(
            intent_h1a, controller_cmd=self.controller_cmd,
            reason="replay after manager-backed settled unit",
            runner=_settled_killed_runner,
            control_state_path=self.vps_ctrl / "control_state.json",
            hostname_fn=lambda: "vps-hub",
            cgroup_probe=lambda _cg: {"status": "unpopulated", "populated": 0, "procs": []},
            now=self.now,
        )
        self.assertTrue(rec_h1a["ok"])
        self.assertEqual(rec_h1a["state"], "reconciled_revoked")
        self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})
        rb_h1a = mcr.claim_controller_rollback(
            control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
            approval_sha256="1" * 64, reason="unblocked after manager-backed exit", now=self.now,
        )
        self.assertTrue(rb_h1a["ok"])

        # ---- H1b: REAL launcher nonzero exit -> 'exited_nonzero' AND legacy 'exited'/rc=1 both stay fenced on not-found ----
        _reset_state(snap)
        run_h1b = self.tmp / "r17-h1b"
        run_h1b.mkdir(mode=0o700)
        intent_h1b = _crash_at_vps_switch(run_h1b)
        pre_h1b = mcr._read_atomic_journal(intent_h1b, "r17-h1b-pre")
        sw_unit_h1b = pre_h1b["switch_unit"]
        exit1_inner = [sys.executable, "-I", "-B", "-c", "import sys\nsys.exit(1)\n"]
        fenced_h1b = lp._build_fenced_switch_argv(
            python_bin=sys.executable,
            fence_dir=str(run_h1b),
            switch_unit=sw_unit_h1b,
            host="vps-hub",
            rollout_id=self.rollout_id,
            grant_id=pre_h1b["grant_id"],
            paseo_home=str(self.vps_home),
            transient_switch_argv=exit1_inner,
        )
        proc_h1b = subprocess.run(
            [sys.executable, "-I", "-B", "-c", launcher_wrapper, fenced_h1b[4], *fenced_h1b[5:]],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(proc_h1b.returncode, 1, proc_h1b.stderr)
        state_path_h1b = run_h1b / f".promote-switch-{sw_unit_h1b}.json"
        state_h1b = json.loads(state_path_h1b.read_text(encoding="utf-8"))
        self.assertEqual(state_h1b["state"], "exited_nonzero")
        self.assertEqual(state_h1b["returncode"], 1)

        with self.assertRaisesRegex(lp.SwitchStillActiveError, "indeterminate"):
            lp.reconcile_consume_intent_file(
                intent_h1b, controller_cmd=self.controller_cmd,
                reason="replay after exited_nonzero with not-found unit",
                runner=self._hybrid_runner(host="vps-hub"),
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                now=self.now,
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        # Legacy fence record with state='exited' and non-zero returncode=1 MUST also fail closed on not-found.
        state_h1b["state"] = "exited"
        mcr._atomic_write_0600(state_path_h1b, (json.dumps(state_h1b, sort_keys=True) + "\n").encode("utf-8"))
        with self.assertRaisesRegex(lp.SwitchStillActiveError, "indeterminate"):
            lp.reconcile_consume_intent_file(
                intent_h1b, controller_cmd=self.controller_cmd,
                reason="replay after legacy exited rc=1 with not-found unit",
                runner=self._hybrid_runner(host="vps-hub"),
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                now=self.now,
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        # ---- M1a/M1b/M1c: endpoint flips after initial identity + fence checks MUST fence slot ----
        m1_cases = (
            ("show-flip", "check promote switch unit exited",
             json.dumps({"ok": True, "hostname": "dann", "server_id": "srv_DIviLykMZPIM",
                         "stdout": "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlPID=0\nControlGroup=\nResult=\nInvocationID=\n"})),
            ("cgroup-wrong-sid", "probe remote cgroup v2",
             json.dumps({"status": "absent", "hostname": "vps-hub", "server_id": "srv_DIviLykMZPIM"})),
            ("cgroup-wrong-host", "probe remote cgroup v2",
             json.dumps({"status": "absent", "hostname": "dann", "server_id": "srv_N-kMZYxz7uv1"})),
            ("jobs-flip", "check no queued promote switch jobs",
             json.dumps({"ok": True, "hostname": "dann", "server_id": "srv_DIviLykMZPIM", "stdout": ""})),
        )
        for case_name, flip_label, bad_payload in m1_cases:
            _reset_state(snap)
            run_m = self.tmp / f"r17-{case_name}"
            run_m.mkdir(mode=0o700)
            intent_m = _crash_at_vps_switch(run_m)

            def _make_flip_runner(lbl: str, payload: str):
                def _r(argv, *, label, **kw):
                    if label == "verify promote switch target identity":
                        return subprocess.CompletedProcess(
                            argv, 0, json.dumps({"ok": True, "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1"}), ""
                        )
                    if label == "fence promote switch launch":
                        return subprocess.CompletedProcess(
                            argv, 0, json.dumps({
                                "status": "cancelled", "state": "cancelled",
                                "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1",
                            }), ""
                        )
                    if label == lbl:
                        return subprocess.CompletedProcess(argv, 0, payload, "")
                    return base_vps(argv, label=label, **kw)
                return _r

            with self.assertRaises(lp.SwitchStillActiveError):
                lp.reconcile_consume_intent_file(
                    intent_m, controller_cmd=self.controller_cmd,
                    reason=f"endpoint flip test {case_name}",
                    runner=_make_flip_runner(flip_label, bad_payload),
                    control_state_path=self.vps_ctrl / "control_state.json",
                    target_ssh="vps-hub",
                    now=self.now,
                )
            auth_m = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
            self.assertEqual(auth_m["status"], "REVOKED", case_name)
            self.assertIn("vps-hub", auth_m["in_flight"], case_name)
            with self.assertRaisesRegex(ValueError, "in_flight"):
                mcr.claim_controller_rollback(
                    control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                    approval_sha256="2" * 64, reason=f"blocked on {case_name}", now=self.now,
                )

        # ---- M1d: REAL _TARGET_SWITCH_SYSTEMCTL_PROBE_CODE refuses wrong server-id without executing command ----
        run_m1d = self.tmp / "r17-m1d"
        run_m1d.mkdir(mode=0o700)
        wrong_home = run_m1d / "wrong-home"
        wrong_home.mkdir()
        (wrong_home / "server-id").write_text("srv_WRONG\n", encoding="utf-8")
        sentinel_m1d = run_m1d / "should-not-run.flag"
        probe_wrapper = (
            "import socket, sys\n"
            "code = sys.argv[1]\n"
            "rest = sys.argv[2:]\n"
            "socket.gethostname = lambda: 'vps-hub'\n"
            "sys.argv = ['probe', *rest]\n"
            "exec(compile(code, 'probe', 'exec'), {'__name__': '__main__'})\n"
        )
        inner_m1d = [
            sys.executable, "-I", "-B", "-c",
            "import pathlib, sys\npathlib.Path(sys.argv[1]).write_text('ran\\n', encoding='utf-8')\n",
            str(sentinel_m1d),
        ]
        proc_m1d = subprocess.run(
            [
                sys.executable, "-I", "-B", "-c", probe_wrapper,
                lp._TARGET_SWITCH_SYSTEMCTL_PROBE_CODE,
                str(wrong_home), "vps-hub", "srv_N-kMZYxz7uv1",
                *inner_m1d,
            ],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(proc_m1d.returncode, 0, proc_m1d.stderr)
        res_m1d = json.loads(proc_m1d.stdout)
        self.assertIs(res_m1d["ok"], False)
        self.assertEqual(res_m1d["status"], "identity_mismatch")
        self.assertFalse(sentinel_m1d.exists())

    def test_r18_m1_pre_submit_refusal_and_operator_fence_resolution(self) -> None:
        import contextlib
        import io
        import signal
        from unittest import mock

        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r18-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            g = self.vps_ctrl / ".control_state.json.generations"
            if g.exists():
                shutil.rmtree(g)
            for sub in ("approvals", "switch-resolutions"):
                p = self.auth_ctrl / sub
                if p.exists():
                    shutil.rmtree(p)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        def _crash_at_vps_switch(run_dir: Path) -> Path:
            base_r = self._hybrid_runner(host="vps-hub")

            def _r(argv, *, label, **kw):
                if label == "pinned nixos-rebuild switch activation":
                    raise _HardCrash("simulated crash before switch disposition")
                return base_r(argv, label=label, **kw)

            with self.assertRaises(_HardCrash):
                lp.run_linux_promote(
                    host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                    paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                    deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                    target_sha=self.target_sha, approval_file=self.vps_approval,
                    receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                    pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                    kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                    controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                    repo_root=self.repo, apply=True, runner=_r,
                    hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
                )
            return sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]

        launcher_wrapper = (
            "import socket, sys\n"
            "code = sys.argv[1]\n"
            "rest = sys.argv[2:]\n"
            "socket.gethostname = lambda: 'vps-hub'\n"
            "sys.argv = ['launcher', *rest]\n"
            "exec(compile(code, 'launcher', 'exec'), {'__name__': '__main__'})\n"
        )
        snap = _snap_auth("base")
        base_vps = self._hybrid_runner(host="vps-hub")

        # ---- M1a: kernel exec OSError records pre_submit_refused and clears cleanly on not-found ----
        _reset_state(snap)
        run_m1a = self.tmp / "r18-m1a"
        run_m1a.mkdir(mode=0o700)
        intent_m1a = _crash_at_vps_switch(run_m1a)
        pre_m1a = mcr._read_atomic_journal(intent_m1a, "r18-m1a-pre")
        sw_unit_m1a = pre_m1a["switch_unit"]
        fenced_m1a = lp._build_fenced_switch_argv(
            python_bin=sys.executable,
            fence_dir=str(run_m1a),
            switch_unit=sw_unit_m1a,
            host="vps-hub",
            rollout_id=self.rollout_id,
            grant_id=pre_m1a["grant_id"],
            paseo_home=str(self.vps_home),
            transient_switch_argv=[str(run_m1a / "nonexistent-sudo-binary"), "switch"],
        )
        proc_m1a = subprocess.run(
            [sys.executable, "-I", "-B", "-c", launcher_wrapper, fenced_m1a[4], *fenced_m1a[5:]],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(proc_m1a.returncode, 127, proc_m1a.stderr)
        state_m1a = json.loads((run_m1a / f".promote-switch-{sw_unit_m1a}.json").read_text(encoding="utf-8"))
        self.assertEqual(state_m1a["state"], "pre_submit_refused")
        self.assertEqual(state_m1a["reason"], "exec_oserror")

        # Unexpectedly loaded unit contradicts pre_submit_refused -> still fenced.
        def _active_unit_runner(argv, *, label, **kw):
            if label == "check promote switch unit exited":
                return subprocess.CompletedProcess(
                    argv, 0,
                    f"LoadState=loaded\nActiveState=active\nSubState=running\n"
                    f"MainPID=0\nControlPID=0\nControlGroup=/system.slice/{sw_unit_m1a}\nResult=\nInvocationID=x1\n",
                    "",
                )
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(lp.SwitchStillActiveError):
            lp.reconcile_consume_intent_file(
                intent_m1a, controller_cmd=self.controller_cmd,
                reason="unit unexpectedly observed despite pre_submit_refused",
                runner=_active_unit_runner,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                now=self.now,
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        rec_m1a = lp.reconcile_consume_intent_file(
            intent_m1a, controller_cmd=self.controller_cmd,
            reason="clear verified pre_submit_refused launch",
            runner=self._hybrid_runner(host="vps-hub"),
            control_state_path=self.vps_ctrl / "control_state.json",
            hostname_fn=lambda: "vps-hub",
            cgroup_probe=lambda _cg: {"status": "absent"},
            now=self.now,
        )
        self.assertTrue(rec_m1a["ok"])
        self.assertEqual(rec_m1a["state"], "reconciled_revoked")
        self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})
        self.assertTrue(
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="1" * 64, reason="unblocked after pre_submit_refused", now=self.now,
            )["ok"]
        )

        # ---- M1b: sudo -n refusal (exited_nonzero) clears with CLI-issued resolution receipt ----
        _reset_state(snap)
        run_m1b = self.tmp / "r18-m1b"
        run_m1b.mkdir(mode=0o700)
        intent_m1b = _crash_at_vps_switch(run_m1b)
        pre_m1b = mcr._read_atomic_journal(intent_m1b, "r18-m1b-pre")
        sw_unit_m1b = pre_m1b["switch_unit"]
        fenced_m1b = lp._build_fenced_switch_argv(
            python_bin=sys.executable,
            fence_dir=str(run_m1b),
            switch_unit=sw_unit_m1b,
            host="vps-hub",
            rollout_id=self.rollout_id,
            grant_id=pre_m1b["grant_id"],
            paseo_home=str(self.vps_home),
            transient_switch_argv=[sys.executable, "-I", "-B", "-c", "import sys\nsys.exit(1)\n"],
        )
        proc_m1b = subprocess.run(
            [sys.executable, "-I", "-B", "-c", launcher_wrapper, fenced_m1b[4], *fenced_m1b[5:]],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(proc_m1b.returncode, 1, proc_m1b.stderr)
        with self.assertRaisesRegex(lp.SwitchStillActiveError, "indeterminate"):
            lp.reconcile_consume_intent_file(
                intent_m1b, controller_cmd=self.controller_cmd,
                reason="ordinary replay still blocked on exited_nonzero",
                runner=self._hybrid_runner(host="vps-hub"),
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                now=self.now,
            )

        dec_m1b = self._ingest_signed_switch_card(
            run_m1b,
            question_card_id="qc-res-01",
            host="vps-hub",
            grant_id=pre_m1b["grant_id"],
            switch_unit=sw_unit_m1b,
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
        )
        cs_gen_before_m1b = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["generation"]
        res_file_m1b = run_m1b / "switch-exit-resolution.json"
        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            cli_rc = mcr.main([
                "controller-authorize-switch-resolution",
                "--control-dir", str(self.auth_ctrl),
                "--out", str(res_file_m1b),
                "--intent-file", str(intent_m1b),
                "--question-card-id", "qc-res-01",
                "--issued-by", "01e043c2-daa2-4bcf-b66f-3cad14f88df5",
                "--observed-fence-state", "exited_nonzero",
                "--resolution-disposition", "unsubmitted_pre_launch_refusal",
                "--observed-revision", self.prev_sha,
                "--resolution-summary", "sudo -n denied before systemd-run; zero unit, jobs, or switch processes",
                "--journal-checked",
                "--process-tree-checked",
            ])
        self.assertEqual(cli_rc, 0)
        cli_issued = json.loads(out_buf.getvalue())
        self.assertEqual(cli_issued["decision_sha256"], dec_m1b["decision_sha256"])
        self.assertEqual(cli_issued["authorized_by"], "djbclark")
        self.assertTrue(res_file_m1b.with_name(res_file_m1b.name + ".sha256").is_file())
        self.assertTrue((self.auth_ctrl / "switch-resolutions" / f"{pre_m1b['grant_id']}.json").is_file())
        self.assertEqual(
            json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["generation"],
            cs_gen_before_m1b,
        )

        rec_m1b = lp.reconcile_consume_intent_file(
            intent_m1b, controller_cmd=self.controller_cmd,
            reason="operator-authorized pre-launch refusal resolution",
            runner=self._hybrid_runner(host="vps-hub"),
            control_state_path=self.vps_ctrl / "control_state.json",
            hostname_fn=lambda: "vps-hub",
            cgroup_probe=lambda _cg: {"status": "absent"},
            resolution_receipt_path=res_file_m1b,
        )
        self.assertTrue(rec_m1b["ok"])
        self.assertEqual(rec_m1b["state"], "reconciled_revoked")
        self.assertEqual(rec_m1b["switch_exit_resolution"]["resolution_id"], cli_issued["resolution_id"])
        self.assertEqual(rec_m1b["switch_exit_resolution"]["question_card_id"], "qc-res-01")
        self.assertEqual(rec_m1b["switch_exit_resolution"]["authorized_by"], "djbclark")
        self.assertEqual(rec_m1b["switch_exit_resolution"]["decision_sha256"], dec_m1b["decision_sha256"])
        self.assertEqual(rec_m1b["switch_exit_resolution"]["disposition"], "unsubmitted_pre_launch_refusal")
        self.assertEqual(rec_m1b["switch_exit_resolution"]["approved_observed_revision"], self.prev_sha)
        self.assertEqual(rec_m1b["switch_exit_resolution"]["live_observed_revision"], self.prev_sha)
        self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})
        self.assertTrue(
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="2" * 64, reason="unblocked after operator resolution", now=self.now,
            )["ok"]
        )

        # Exercise lp.main(["--reconcile-intent-file", ...]) CLI routing and flag forwarding.
        cli_out = io.StringIO()
        with mock.patch.object(lp, "reconcile_consume_intent_file", return_value={"ok": True, "state": "reconciled_revoked"}) as mocked_rec:
            with contextlib.redirect_stdout(cli_out):
                rc_cli_rec = lp.main([
                    "--reconcile-intent-file", str(intent_m1b),
                    "--controller-cmd", self.controller_cmd,
                    "--control-state", str(self.vps_ctrl / "control_state.json"),
                    "--reason", "cli dispatch check",
                    "--switch-exit-resolution", str(res_file_m1b),
                    "--verify-revision-cmd", "/run/current-system/sw/bin/nixos-version --configuration-revision",
                ])
        self.assertEqual(rc_cli_rec, 0)
        self.assertEqual(json.loads(cli_out.getvalue())["ok"], True)
        mocked_rec.assert_called_once()
        self.assertEqual(mocked_rec.call_args.kwargs["resolution_receipt_path"], res_file_m1b)
        self.assertEqual(
            mocked_rec.call_args.kwargs["verify_revision_cmd"],
            "/run/current-system/sw/bin/nixos-version --configuration-revision",
        )

        # ---- M1c: SIGKILL interrupted client with unloaded unit clears via completed_and_unloaded receipt ----
        _reset_state(snap)
        run_m1c = self.tmp / "r18-m1c"
        run_m1c.mkdir(mode=0o700)
        intent_m1c = _crash_at_vps_switch(run_m1c)
        pre_m1c = mcr._read_atomic_journal(intent_m1c, "r18-m1c-pre")
        sw_unit_m1c = pre_m1c["switch_unit"]
        fenced_m1c = lp._build_fenced_switch_argv(
            python_bin=sys.executable,
            fence_dir=str(run_m1c),
            switch_unit=sw_unit_m1c,
            host="vps-hub",
            rollout_id=self.rollout_id,
            grant_id=pre_m1c["grant_id"],
            paseo_home=str(self.vps_home),
            transient_switch_argv=[sys.executable, "-I", "-B", "-c", "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"],
        )
        proc_m1c = subprocess.run(
            [sys.executable, "-I", "-B", "-c", launcher_wrapper, fenced_m1c[4], *fenced_m1c[5:]],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(proc_m1c.returncode, 128 + signal.SIGKILL, proc_m1c.stderr)
        self._ingest_signed_switch_card(
            run_m1c,
            question_card_id="qc-res-02",
            host="vps-hub",
            grant_id=pre_m1c["grant_id"],
            switch_unit=sw_unit_m1c,
            observed_fence_state="interrupted",
            disposition="completed_and_unloaded",
            observed_revision=self.target_sha,
        )
        res_file_m1c = run_m1c / "switch-exit-resolution.json"
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file_m1c,
            intent_path=intent_m1c,
            question_card_id="qc-res-02",
            issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            observed_fence_state="interrupted",
            disposition="completed_and_unloaded",
            observed_revision=self.target_sha,
            summary="journal confirmed unit finished and unloaded; zero active PIDs or queued jobs",
            journal_checked=True,
            process_tree_checked=True,
        )
        rec_m1c = lp.reconcile_consume_intent_file(
            intent_m1c, controller_cmd=self.controller_cmd,
            reason="operator-authorized completed and unloaded resolution",
            runner=self._hybrid_runner(host="vps-hub", pre_activate_rev=self.target_sha),
            control_state_path=self.vps_ctrl / "control_state.json",
            hostname_fn=lambda: "vps-hub",
            cgroup_probe=lambda _cg: {"status": "absent"},
            resolution_receipt_path=res_file_m1c,
        )
        self.assertTrue(rec_m1c["ok"])
        self.assertEqual(rec_m1c["state"], "reconciled_revoked")
        self.assertEqual(rec_m1c["switch_exit_resolution"]["approved_observed_revision"], self.target_sha)
        self.assertEqual(rec_m1c["switch_exit_resolution"]["live_observed_revision"], self.target_sha)
        self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})
        self.assertTrue(
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="3" * 64, reason="unblocked after completed_and_unloaded", now=self.now,
            )["ok"]
        )

        # ---- M1d: negative safety checks on receipt validation AND live probes ----
        _reset_state(snap)
        run_m1d = self.tmp / "r18-m1d"
        run_m1d.mkdir(mode=0o700)
        intent_m1d = _crash_at_vps_switch(run_m1d)
        snap_m1d = _snap_auth("m1d")
        pre_m1d = mcr._read_atomic_journal(intent_m1d, "r18-m1d-pre")
        sw_unit_m1d = pre_m1d["switch_unit"]
        mcr._atomic_write_0600(
            run_m1d / f".promote-switch-{sw_unit_m1d}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": pre_m1d["grant_id"],
                "switch_unit": sw_unit_m1d,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(self.now),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        self._ingest_signed_switch_card(
            run_m1d,
            question_card_id="qc-res-03",
            host="vps-hub",
            grant_id=pre_m1d["grant_id"],
            switch_unit=sw_unit_m1d,
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
        )
        valid_res_m1d = run_m1d / "valid-resolution.json"
        issued_m1d = mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=valid_res_m1d,
            intent_path=intent_m1d,
            question_card_id="qc-res-03",
            issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="sudo denied prior to systemd-run; confirmed no unit, jobs, or switch PIDs",
            journal_checked=True,
            process_tree_checked=True,
        )
        no_ctrl_calls: list[str] = []

        def _forbid_any(argv, *, label, **kw):
            no_ctrl_calls.append(label)
            raise AssertionError(f"unexpected call on invalid resolution receipt: {label}")

        # (1) missing sidecar, (2) wrong authorizer, (3) wrong switch_unit, (4) expired receipt
        missing_sc = run_m1d / "missing-sidecar.json"
        shutil.copy2(valid_res_m1d, missing_sc)
        wrong_auth = run_m1d / "wrong-auth.json"
        mcr._write_json_with_sidecar(wrong_auth, {**issued_m1d, "authorized_by": "peer-agent"})
        wrong_unit = run_m1d / "wrong-unit.json"
        mcr._write_json_with_sidecar(wrong_unit, {**issued_m1d, "switch_unit": "paseo-promote-vps-hub-other-000000.service"})
        expired_res = run_m1d / "expired.json"
        old_now = mcr._utc_now() - dt.timedelta(hours=2)
        mcr._write_json_with_sidecar(
            expired_res,
            {
                **issued_m1d,
                "issued_at": mcr._format_utc(old_now),
                "expires_at": mcr._format_utc(old_now + dt.timedelta(minutes=30)),
            },
        )
        for bad_path, regex in (
            (missing_sc, "sidecar"),
            (wrong_auth, "authorized_by"),
            (wrong_unit, "switch_unit"),
        ):
            with self.assertRaisesRegex(ValueError, regex):
                lp.reconcile_consume_intent_file(
                    intent_m1d, controller_cmd=self.controller_cmd,
                    reason="reject invalid resolution receipt",
                    runner=_forbid_any,
                    resolution_receipt_path=bad_path,
                )
        self.assertEqual(no_ctrl_calls, [])

        expired_calls: list[str] = []

        def _lookup_only(argv, *, label, **kw):
            expired_calls.append(label)
            if label == "authoritative controller-lookup-completion":
                return lp._run_cmd(argv, label=label, **kw)
            raise AssertionError(f"unexpected call on expired uncommitted receipt: {label}")

        with self.assertRaisesRegex(ValueError, "expired"):
            lp.reconcile_consume_intent_file(
                intent_m1d, controller_cmd=self.controller_cmd,
                reason="reject expired uncommitted resolution receipt",
                runner=_lookup_only,
                resolution_receipt_path=expired_res,
            )
        self.assertEqual(expired_calls, ["authoritative controller-lookup-completion"])

        # Even with a VALID resolution receipt, live contradictions MUST stay fenced (SwitchStillActiveError).
        def _run_contradiction(label_name: str, runner_fn, *, target_ssh: str | None = None, cg_fn=None) -> None:
            _reset_state(snap_m1d)
            self._ingest_signed_switch_card(
                run_m1d,
                question_card_id="qc-res-03",
                host="vps-hub",
                grant_id=pre_m1d["grant_id"],
                switch_unit=sw_unit_m1d,
                observed_fence_state="exited_nonzero",
                disposition="unsubmitted_pre_launch_refusal",
                observed_revision=self.prev_sha,
            )
            cur_res = mcr.authorize_switch_exit_resolution(
                control_dir=self.auth_ctrl,
                out_path=valid_res_m1d,
                intent_path=intent_m1d,
                question_card_id="qc-res-03",
                issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
                observed_fence_state="exited_nonzero",
                disposition="unsubmitted_pre_launch_refusal",
                observed_revision=self.prev_sha,
                summary="sudo denied prior to systemd-run; confirmed no unit, jobs, or switch PIDs",
                journal_checked=True,
                process_tree_checked=True,
            )
            self.assertEqual(cur_res["authorized_by"], "djbclark")
            with self.assertRaises(lp.SwitchStillActiveError, msg=label_name):
                lp.reconcile_consume_intent_file(
                    intent_m1d, controller_cmd=self.controller_cmd,
                    reason=f"contradiction {label_name}",
                    runner=runner_fn,
                    control_state_path=self.vps_ctrl / "control_state.json",
                    target_ssh=target_ssh,
                    hostname_fn=lambda: "vps-hub",
                    cgroup_probe=cg_fn,
                    resolution_receipt_path=valid_res_m1d,
                )
            auth_c = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
            self.assertEqual(auth_c["status"], "REVOKED", label_name)
            self.assertIn("vps-hub", auth_c["in_flight"], label_name)

        # (a) active MainPID=4321
        _run_contradiction(
            "active-pid",
            lambda argv, *, label, **kw: (
                subprocess.CompletedProcess(
                    argv, 0,
                    f"LoadState=loaded\nActiveState=active\nSubState=running\n"
                    f"MainPID=4321\nControlPID=0\nControlGroup=/system.slice/{sw_unit_m1d}\nResult=\nInvocationID=sw1\n",
                    "",
                )
                if label == "check promote switch unit exited"
                else base_vps(argv, label=label, **kw)
            ),
            cg_fn=lambda _cg: {"status": "absent"},
        )
        # (b) populated cgroup
        _run_contradiction(
            "populated-cgroup",
            base_vps,
            cg_fn=lambda _cg: {"status": "populated", "populated": 1},
        )
        # (c) queued systemd job
        _run_contradiction(
            "queued-job",
            lambda argv, *, label, **kw: (
                subprocess.CompletedProcess(argv, 0, f"42 {sw_unit_m1d} start running\n", "")
                if label == "check no queued promote switch jobs"
                else base_vps(argv, label=label, **kw)
            ),
            cg_fn=lambda _cg: {"status": "absent"},
        )
        # (d) wrong remote host identity
        _run_contradiction(
            "wrong-remote-host",
            lambda argv, *, label, **kw: (
                subprocess.CompletedProcess(
                    argv, 0, json.dumps({"ok": True, "hostname": "dann", "server_id": "srv_DIviLykMZPIM"}), ""
                )
                if label == "verify promote switch target identity"
                else base_vps(argv, label=label, **kw)
            ),
            target_ssh="dann",
        )
        # (e) live fence state mismatch (receipt says exited_nonzero, target says interrupted)
        mcr._atomic_write_0600(
            run_m1d / f".promote-switch-{sw_unit_m1d}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": pre_m1d["grant_id"],
                "switch_unit": sw_unit_m1d,
                "state": "interrupted",
                "returncode": -9,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(self.now),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        _run_contradiction(
            "fence-state-mismatch",
            base_vps,
            cg_fn=lambda _cg: {"status": "absent"},
        )

    def test_r19_h1_m1_trusted_approval_verification_and_live_revision_check(self) -> None:
        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r19-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            g = self.vps_ctrl / ".control_state.json.generations"
            if g.exists():
                shutil.rmtree(g)
            for sub in ("approvals", "switch-resolutions"):
                p = self.auth_ctrl / sub
                if p.exists():
                    shutil.rmtree(p)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        base_vps = self._hybrid_runner(host="vps-hub")
        run_dir = self.tmp / "r19-h1m1"
        run_dir.mkdir(mode=0o700)

        def _crash_runner(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                raise _HardCrash("simulated crash")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_path = sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]
        intent = mcr._read_atomic_journal(intent_path, "r19-intent")
        sw_unit = intent["switch_unit"]
        grant_id = intent["grant_id"]
        mcr._atomic_write_0600(
            run_dir / f".promote-switch-{sw_unit}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(mcr._utc_now()),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        snap = _snap_auth("in-flight")
        res_file = run_dir / "switch-exit-resolution.json"

        def _rec_card(**overrides):
            qcid = overrides.pop("question_card_id", "qc-r19-01")
            params: dict[str, Any] = {
                "question_card_id": qcid,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "observed_fence_state": "exited_nonzero",
                "disposition": "unsubmitted_pre_launch_refusal",
                "observed_revision": self.prev_sha,
            }
            params.update(overrides)
            return self._ingest_signed_switch_card(run_dir, **params)

        def _auth_res(qcid: str = "qc-r19-01"):
            return mcr.authorize_switch_exit_resolution(
                control_dir=self.auth_ctrl,
                out_path=res_file,
                intent_path=intent_path,
                question_card_id=qcid,
                issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
                observed_fence_state="exited_nonzero",
                disposition="unsubmitted_pre_launch_refusal",
                observed_revision=self.prev_sha,
                summary="verified sudo refused pre-launch; zero unit, jobs, or switch PIDs",
                journal_checked=True,
                process_tree_checked=True,
            )

        # ---- H1a: pending/denied cards, fabricated receipt, post-issuance revoked card ----
        _reset_state(snap)
        with self.assertRaisesRegex(ValueError, "not approved"):
            _rec_card(question_card_id="qc-r19-pending", call_status="running", selected_option=None)
        with self.assertRaisesRegex(ValueError, "not approved"):
            _rec_card(question_card_id="qc-r19-denied", selected_option="DENY — keep controller slot fenced")

        # Fabricated local receipt with valid sidecar and valid-looking fields, no controller backing.
        _reset_state(snap)
        fab_path = run_dir / "fabricated.json"
        now_iso = mcr._format_utc(mcr._utc_now())
        exp_iso = mcr._format_utc(mcr._utc_now() + dt.timedelta(minutes=30))
        mcr._write_json_with_sidecar(fab_path, {
            "schema": 1,
            "kind": "switch_exit_resolution",
            "resolution_id": "swr_" + "a" * 16,
            "question_card_id": "qc-r19-fab",
            "authorized_by": "djbclark",
            "decision_sha256": "b" * 64,
            "issued_by": "peer-agent",
            "host": "vps-hub",
            "expected_server_id": "srv_N-kMZYxz7uv1",
            "rollout_id": self.rollout_id,
            "phase": "pre-activate",
            "grant_id": grant_id,
            "switch_unit": sw_unit,
            "observed_fence_state": "exited_nonzero",
            "disposition": "unsubmitted_pre_launch_refusal",
            "evidence": {
                "journal_checked": True,
                "process_tree_checked": True,
                "observed_revision": self.prev_sha,
                "summary": "fabricated local receipt claiming operator approval",
            },
            "issued_at": now_iso,
            "expires_at": exp_iso,
        })
        fab_calls: list[str] = []

        def _ctrl_only_runner(argv, *, label, **kw):
            fab_calls.append(label)
            if "controller-" in label:
                return lp._run_cmd(argv, label=label, **kw)
            raise AssertionError(f"target probe must not run on unverified receipt: {label}")

        with self.assertRaisesRegex(ValueError, "authoritative switch exit resolution verification failed"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="reject fabricated resolution receipt",
                runner=_ctrl_only_runner,
                resolution_receipt_path=fab_path,
            )
        self.assertEqual(
            fab_calls,
            ["authoritative controller-lookup-completion", "authoritative controller-verify-switch-resolution"],
        )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        # Valid decision + issued receipt, then post-issuance revocation tombstone before replay.
        _reset_state(snap)
        _rec_card(question_card_id="qc-r19-rev")
        _auth_res(qcid="qc-r19-rev")
        mcr.revoke_switch_approval(
            control_dir=self.auth_ctrl, question_card_id="qc-r19-rev", reason="revoked before replay"
        )
        rev_calls: list[str] = []
        with self.assertRaisesRegex(ValueError, "authoritative switch exit resolution verification failed"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="reject revoked decision at replay",
                runner=lambda argv, *, label, **kw: (
                    rev_calls.append(label) or lp._run_cmd(argv, label=label, **kw)
                    if "controller-" in label
                    else (_ for _ in ()).throw(AssertionError(f"unexpected target call: {label}"))
                ),
                resolution_receipt_path=res_file,
            )
        self.assertEqual(
            rev_calls,
            ["authoritative controller-lookup-completion", "authoritative controller-verify-switch-resolution"],
        )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        # ---- H1b: unrelated/mismatched cards, group-readable approval file, unregistered resolution_id ----
        _reset_state(snap)
        with self.assertRaisesRegex(ValueError, "not approved"):
            _rec_card(question_card_id="qc-r19-unrelated-action", selected_option="APPROVE promote vps-hub", options=["APPROVE promote vps-hub", "DENY"])
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            _rec_card(question_card_id="qc-r19-wrong-responder", signing_key=self.wrong_key)
        with self.assertRaisesRegex(ValueError, "invalid switch_unit for 'dann'"):
            _rec_card(question_card_id="qc-r19-host-unit-mismatch", host="dann")
        for case_name, overrides, err_re in (
            ("wrong-unit", {"switch_unit": "paseo-promote-vps-hub-other-000000.service"}, "switch_unit"),
            ("wrong-grant", {"grant_id": "grt_other"}, "grant_id"),
            ("wrong-host", {"host": "dann", "switch_unit": "paseo-promote-dann-other-000000.service"}, "host"),
        ):
            _reset_state(snap)
            _rec_card(question_card_id=f"qc-r19-{case_name}", **overrides)
            with self.assertRaisesRegex(ValueError, err_re, msg=case_name):
                _auth_res(qcid=f"qc-r19-{case_name}")

        # Group-readable approval file rejected.
        _reset_state(snap)
        dec_perm = _rec_card(question_card_id="qc-r19-perm")
        os.chmod(dec_perm["decision_path"], 0o644)
        with self.assertRaisesRegex(ValueError, "group/other"):
            _auth_res(qcid="qc-r19-perm")

        # Valid decision + receipt with altered/unregistered resolution_id rejected before target probes.
        _reset_state(snap)
        _rec_card(question_card_id="qc-r19-unreg")
        issued_unreg = _auth_res(qcid="qc-r19-unreg")
        unreg_file = run_dir / "unregistered-id.json"
        mcr._write_json_with_sidecar(unreg_file, {**issued_unreg, "resolution_id": "swr_" + "f" * 16})
        unreg_calls: list[str] = []
        with self.assertRaisesRegex(ValueError, "authoritative switch exit resolution verification failed"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="reject unregistered resolution_id",
                runner=lambda argv, *, label, **kw: (
                    unreg_calls.append(label) or lp._run_cmd(argv, label=label, **kw)
                    if "controller-" in label
                    else (_ for _ in ()).throw(AssertionError(f"unexpected target call: {label}"))
                ),
                resolution_receipt_path=unreg_file,
            )
        self.assertEqual(
            unreg_calls,
            ["authoritative controller-lookup-completion", "authoritative controller-verify-switch-resolution"],
        )

        # Expired decision rejected by direct mcr.verify_switch_exit_resolution.
        _reset_state(snap)
        dec_exp = _rec_card(question_card_id="qc-r19-exp")
        issued_exp = _auth_res(qcid="qc-r19-exp")
        with self.assertRaisesRegex(ValueError, "expired"):
            mcr.verify_switch_exit_resolution(
                control_dir=self.auth_ctrl,
                resolution_id=issued_exp["resolution_id"],
                resolution_sha256=issued_exp["resolution_sha256"],
                question_card_id="qc-r19-exp",
                decision_sha256=dec_exp["decision_sha256"],
                host="vps-hub",
                rollout_id=self.rollout_id,
                grant_id=grant_id,
                switch_unit=sw_unit,
                observed_fence_state="exited_nonzero",
                disposition="unsubmitted_pre_launch_refusal",
                observed_revision=self.prev_sha,
                now=mcr._utc_now() + dt.timedelta(hours=2),
            )

        # ---- M1a: live revision drift or unparseable output stays fenced ----
        _reset_state(snap)
        _rec_card(question_card_id="qc-r19-drift")
        _auth_res(qcid="qc-r19-drift")
        with self.assertRaisesRegex(lp.SwitchStillActiveError, "does not match approved"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="live revision drifted",
                runner=self._hybrid_runner(host="vps-hub", pre_activate_rev=self.target_sha),
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )
        auth_drift = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_drift["status"], "REVOKED")
        self.assertIn("vps-hub", auth_drift["in_flight"])

        _reset_state(snap)
        _rec_card(question_card_id="qc-r19-badrev")
        _auth_res(qcid="qc-r19-badrev")
        with self.assertRaisesRegex(lp.SwitchStillActiveError, "not 7-40 hex chars"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="unparseable live revision",
                runner=lambda argv, *, label, **kw: (
                    subprocess.CompletedProcess(argv, 0, "unknown\n", "")
                    if label == "verify promote switch target revision"
                    else base_vps(argv, label=label, **kw)
                ),
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        # ---- M1b: remote SSH Stage 6 identity flip stays fenced; valid remote short-prefix match clears ----
        _reset_state(snap)
        _rec_card(question_card_id="qc-r19-sshflip")
        _auth_res(qcid="qc-r19-sshflip")
        with self.assertRaisesRegex(lp.SwitchStillActiveError, "identity/response invalid"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="remote stage 6 flipped endpoint",
                runner=lambda argv, *, label, **kw: (
                    subprocess.CompletedProcess(
                        argv, 0,
                        json.dumps({
                            "ok": True, "hostname": "dann", "server_id": "srv_DIviLykMZPIM",
                            "stdout": self.prev_sha + "\n",
                        }),
                        "",
                    )
                    if label == "verify promote switch target revision"
                    else (
                        subprocess.CompletedProcess(
                            argv, 0,
                            json.dumps({
                                "status": "exited_nonzero", "state": "exited_nonzero", "returncode": 1,
                                "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1",
                            }),
                            "",
                        )
                        if label == "fence promote switch launch"
                        else base_vps(argv, label=label, **kw)
                    )
                ),
                control_state_path=self.vps_ctrl / "control_state.json",
                target_ssh="vps-hub",
                hostname_fn=lambda: "vps-hub",
                resolution_receipt_path=res_file,
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        _reset_state(snap)
        dec_ok = _rec_card(question_card_id="qc-r19-sshok")
        _auth_res(qcid="qc-r19-sshok")
        short_live = self.prev_sha[:12]
        ssh_ok_calls: list[str] = []

        def _ssh_ok_runner(argv, *, label, **kw):
            ssh_ok_calls.append(label)
            if label == "fence promote switch launch":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "status": "exited_nonzero", "state": "exited_nonzero", "returncode": 1,
                        "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1",
                    }),
                    "",
                )
            if label == "verify promote switch target revision":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "ok": True, "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1",
                        "stdout": short_live + "\n",
                    }),
                    "",
                )
            return base_vps(argv, label=label, **kw)

        rec_ok = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="remote stage 6 verified short-prefix match",
            runner=_ssh_ok_runner,
            control_state_path=self.vps_ctrl / "control_state.json",
            target_ssh="vps-hub",
            hostname_fn=lambda: "vps-hub",
            resolution_receipt_path=res_file,
        )
        self.assertTrue(rec_ok["ok"])
        self.assertEqual(rec_ok["state"], "reconciled_revoked")
        self.assertIn("authoritative controller-verify-switch-resolution", ssh_ok_calls)
        self.assertIn("verify promote switch target revision", ssh_ok_calls)
        swr_audit = rec_ok["switch_exit_resolution"]
        self.assertEqual(swr_audit["authorized_by"], "djbclark")
        self.assertEqual(swr_audit["decision_sha256"], dec_ok["decision_sha256"])
        self.assertEqual(swr_audit["approved_observed_revision"], self.prev_sha)
        self.assertEqual(swr_audit["live_observed_revision"], short_live)
        self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})

    def test_r20_h1_h2_m1_authenticated_provenance_atomic_complete_and_pinned_rev_cmd(self) -> None:
        import contextlib
        import io

        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r20-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            g = self.vps_ctrl / ".control_state.json.generations"
            if g.exists():
                shutil.rmtree(g)
            for sub in ("approvals", "switch-resolutions"):
                p = self.auth_ctrl / sub
                if p.exists():
                    shutil.rmtree(p)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        base_vps = self._hybrid_runner(host="vps-hub")
        run_dir = self.tmp / "r20"
        run_dir.mkdir(mode=0o700)

        def _crash_runner(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                raise _HardCrash("simulated crash")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_path = sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]
        intent = mcr._read_atomic_journal(intent_path, "r20-intent")
        sw_unit = intent["switch_unit"]
        grant_id = intent["grant_id"]
        mcr._atomic_write_0600(
            run_dir / f".promote-switch-{sw_unit}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(mcr._utc_now()),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        snap = _snap_auth("in-flight")
        res_file = run_dir / "switch-exit-resolution.json"

        # ---- H1: authenticated provenance via controller-ingest-switch-approval ----
        self.assertFalse(hasattr(mcr, "record_question_card_decision"))
        for label_name, kw, err_re in (
            ("unanswered", {"call_status": "running", "selected_option": None}, "not approved"),
            ("denied", {"selected_option": "DENY — keep controller slot fenced"}, "not approved"),
            ("canceled", {"call_status": "canceled", "selected_option": None}, "not approved"),
            ("wrong-key", {"signing_key": self.wrong_key}, "signature verification failed"),
            (
                "scope-mismatch",
                {
                    "question_override": (
                        f"Authorize? host=vps-hub expected_server_id=srv_N-kMZYxz7uv1 "
                        f"rollout_id={self.rollout_id} grant_id=grt_other switch_unit={sw_unit} "
                        f"observed_fence_state=exited_nonzero disposition=unsubmitted_pre_launch_refusal "
                        f"observed_revision={self.prev_sha}"
                    )
                },
                "scope mismatch",
            ),
        ):
            _reset_state(snap)
            with self.assertRaisesRegex(ValueError, err_re, msg=label_name):
                self._ingest_signed_switch_card(
                    run_dir,
                    question_card_id=f"qc-r20-{label_name}",
                    host="vps-hub",
                    grant_id=grant_id,
                    switch_unit=sw_unit,
                    **kw,
                )

        # Tampered event byte after signing rejected.
        _reset_state(snap)
        ev_tamper, sig_tamper = self._write_signed_switch_card_event(
            run_dir,
            question_card_id="qc-r20-tamper",
            host="vps-hub",
            grant_id=grant_id,
            switch_unit=sw_unit,
        )
        ev_tamper.write_bytes(ev_tamper.read_bytes() + b" ")
        t_err = io.StringIO()
        with contextlib.redirect_stderr(t_err):
            rc_t = mcr.main([
                "controller-ingest-switch-approval",
                "--control-dir", str(self.auth_ctrl),
                "--event-file", str(ev_tamper),
                "--sig-file", str(sig_tamper),
            ])
        self.assertEqual(rc_t, 1)
        self.assertIn("signature verification failed", t_err.getvalue())

        # Forged unauthenticated approvals/<qcid>.json dropped directly on disk fails authorize.
        _reset_state(snap)
        approvals_dir = self.auth_ctrl / "approvals"
        approvals_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        mcr._write_json_with_sidecar(
            approvals_dir / "qc-r20-forged.json",
            {
                "schema": 1,
                "kind": "question_card_decision",
                "question_card_id": "qc-r20-forged",
                "status": "approved",
                "approved": True,
                "responded_by": "djbclark",
                "action": "switch_exit_resolution",
                "host": "vps-hub",
                "expected_server_id": "srv_N-kMZYxz7uv1",
                "rollout_id": self.rollout_id,
                "phase": "pre-activate",
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "observed_fence_state": "exited_nonzero",
                "disposition": "unsubmitted_pre_launch_refusal",
                "observed_revision": self.prev_sha,
                "responded_at": mcr._format_utc(mcr._utc_now()),
            },
        )
        with self.assertRaisesRegex(ValueError, "event_b64"):
            mcr.authorize_switch_exit_resolution(
                control_dir=self.auth_ctrl,
                out_path=res_file,
                intent_path=intent_path,
                question_card_id="qc-r20-forged",
                issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
                observed_fence_state="exited_nonzero",
                disposition="unsubmitted_pre_launch_refusal",
                observed_revision=self.prev_sha,
                summary="attempt authorize using forged unauthenticated file",
                journal_checked=True,
                process_tree_checked=True,
            )

        # ---- H2a: revocation AFTER verify and BEFORE controller-complete retains in_flight & blocks rollback ----
        _reset_state(snap)
        self._ingest_signed_switch_card(
            run_dir,
            question_card_id="qc-r20-race",
            host="vps-hub",
            grant_id=grant_id,
            switch_unit=sw_unit,
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file,
            intent_path=intent_path,
            question_card_id="qc-r20-race",
            issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="sudo refused pre-launch; testing revocation race during probes",
            journal_checked=True,
            process_tree_checked=True,
        )

        def _revoke_mid_replay_runner(argv, *, label, **kw):
            res = base_vps(argv, label=label, **kw)
            if label == "verify promote switch target revision":
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc_rev = mcr.main([
                        "controller-revoke-switch-approval",
                        "--control-dir", str(self.auth_ctrl),
                        "--question-card-id", "qc-r20-race",
                        "--reason", "operator revoked during live probes",
                    ])
                self.assertEqual(rc_rev, 0)
            return res

        with self.assertRaisesRegex(RuntimeError, "reconciliation incomplete"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="replay hitting mid-flight approval revocation",
                runner=_revoke_mid_replay_runner,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )
        auth_after_race = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(auth_after_race["status"], "REVOKED")
        self.assertIn("vps-hub", auth_after_race["in_flight"])
        with self.assertRaises(ValueError):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="4" * 64, reason="must stay blocked after revoked resolution", now=self.now,
            )
        intent_after_race = mcr._read_atomic_journal(intent_path, "r20-after-race")
        self.assertEqual(intent_after_race["state"], "reconciliation_incomplete")
        self.assertIs(intent_after_race["switch_launched"], True)
        self.assertIs(intent_after_race["switch_exited"], False)
        self.assertNotIn("switch_exit_resolution", intent_after_race)
        with self.assertRaisesRegex(lp.SwitchStillActiveError, "indeterminate"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="subsequent replay without resolution must stay fenced",
                runner=base_vps,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
            )

        # ---- H2b: expiry AFTER verify and BEFORE controller-complete refuses atomically ----
        _reset_state(snap)
        dec_exp = self._ingest_signed_switch_card(
            run_dir,
            question_card_id="qc-r20-exp",
            host="vps-hub",
            grant_id=grant_id,
            switch_unit=sw_unit,
        )
        issued_exp = mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file,
            intent_path=intent_path,
            question_card_id="qc-r20-exp",
            issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="sudo refused pre-launch; testing expiry deadline at completion",
            journal_checked=True,
            process_tree_checked=True,
        )
        with self.assertRaisesRegex(mcr.DefinitivePreCommitRefusal, "expired"):
            mcr.complete_controller_operation(
                control_dir=self.auth_ctrl,
                host="vps-hub",
                grant_id=grant_id,
                phase="pre-activate",
                outcome="failed",
                observed_revision="failed",
                reason="expired before completion",
                rollout_id=self.rollout_id,
                switch_resolution_id=issued_exp["resolution_id"],
                switch_resolution_sha256=issued_exp["resolution_sha256"],
                switch_question_card_id="qc-r20-exp",
                switch_decision_sha256=dec_exp["decision_sha256"],
                switch_unit=sw_unit,
                switch_observed_fence_state="exited_nonzero",
                switch_disposition="unsubmitted_pre_launch_refusal",
                switch_approved_revision=self.prev_sha,
                switch_live_revision=self.prev_sha,
                now=mcr._utc_now() + dt.timedelta(minutes=45),
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        # ---- H2c: idempotent response-loss recovery preserves switch_exit_resolution & rejects mismatch ----
        comp_kwargs = dict(
            control_dir=self.auth_ctrl,
            host="vps-hub",
            grant_id=grant_id,
            phase="pre-activate",
            outcome="failed",
            observed_revision="failed",
            reason="operator-authorized recovery",
            rollout_id=self.rollout_id,
            switch_resolution_id=issued_exp["resolution_id"],
            switch_resolution_sha256=issued_exp["resolution_sha256"],
            switch_question_card_id="qc-r20-exp",
            switch_decision_sha256=dec_exp["decision_sha256"],
            switch_unit=sw_unit,
            switch_observed_fence_state="exited_nonzero",
            switch_disposition="unsubmitted_pre_launch_refusal",
            switch_approved_revision=self.prev_sha,
            switch_live_revision=self.prev_sha,
        )
        first_comp = mcr.complete_controller_operation(**comp_kwargs)
        self.assertTrue(first_comp["ok"])
        self.assertFalse(first_comp["idempotent_retry"])
        self.assertEqual(first_comp["record"]["switch_exit_resolution"]["resolution_id"], issued_exp["resolution_id"])
        retry_comp = mcr.complete_controller_operation(**comp_kwargs)
        self.assertTrue(retry_comp["ok"])
        self.assertTrue(retry_comp["idempotent_retry"])
        self.assertTrue(retry_comp["already_completed"])
        self.assertEqual(retry_comp["record"]["switch_exit_resolution"]["resolution_id"], issued_exp["resolution_id"])
        with self.assertRaises(ValueError):
            mcr.complete_controller_operation(**{**comp_kwargs, "switch_resolution_id": "swr_" + "9" * 16})
        with self.assertRaises(ValueError):
            mcr.complete_controller_operation(
                control_dir=self.auth_ctrl,
                host="vps-hub",
                grant_id=grant_id,
                phase="pre-activate",
                outcome="failed",
                observed_revision="failed",
                reason="omitted resolution fields",
                rollout_id=self.rollout_id,
            )

        # ---- M1: reject alternate --verify-revision-cmd before any controller call; assert pinned argv ----
        _reset_state(snap)
        self._ingest_signed_switch_card(
            run_dir,
            question_card_id="qc-r20-ok",
            host="vps-hub",
            grant_id=grant_id,
            switch_unit=sw_unit,
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file,
            intent_path=intent_path,
            question_card_id="qc-r20-ok",
            issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="sudo refused pre-launch; testing pinned revision probe command",
            journal_checked=True,
            process_tree_checked=True,
        )
        cli_err = io.StringIO()
        with contextlib.redirect_stderr(cli_err):
            bad_cli_rc = lp.main([
                "--reconcile-intent-file", str(intent_path),
                "--controller-cmd", self.controller_cmd,
                "--control-state", str(self.vps_ctrl / "control_state.json"),
                "--reason", "reject alternate probe",
                "--switch-exit-resolution", str(res_file),
                "--verify-revision-cmd", "cat /tmp/cached-rev",
            ])
        self.assertEqual(bad_cli_rc, 1)
        self.assertIn("pinned nixos-version --configuration-revision", cli_err.getvalue())

        m1_calls: list[str] = []
        with self.assertRaisesRegex(ValueError, "pinned nixos-version --configuration-revision"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="reject shell wrapper probe",
                runner=lambda argv, *, label, **kw: m1_calls.append(label) or (_ for _ in ()).throw(AssertionError(label)),
                resolution_receipt_path=res_file,
                verify_revision_cmd="sh -c 'echo aaaaaaa'",
            )
        self.assertEqual(m1_calls, [])

        # Snapshot intent journal before local replay mutates it to reconciled_revoked.
        intent_gen_dir = intent_path.parent / f".{intent_path.name}.generations"
        intent_snap = self.tmp / "r20-intent-snap"
        intent_snap.mkdir(mode=0o700, exist_ok=True)
        shutil.copy2(intent_path, intent_snap / intent_path.name)
        if intent_gen_dir.exists():
            shutil.copytree(intent_gen_dir, intent_snap / intent_gen_dir.name)

        # Assert exact pinned argv on local replay.
        local_rev_argvs: list[list[str]] = []

        def _capture_local(argv, *, label, **kw):
            if label == "verify promote switch target revision":
                local_rev_argvs.append(list(argv))
            return base_vps(argv, label=label, **kw)

        rec_local = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="verify exact local pinned revision argv",
            runner=_capture_local,
            control_state_path=self.vps_ctrl / "control_state.json",
            hostname_fn=lambda: "vps-hub",
            cgroup_probe=lambda _cg: {"status": "absent"},
            resolution_receipt_path=res_file,
        )
        self.assertTrue(rec_local["ok"])
        self.assertEqual(local_rev_argvs, [["/run/current-system/sw/bin/nixos-version", "--configuration-revision"]])

        # Assert exact pinned argv embedded in remote SSH probe.
        _reset_state(snap)
        shutil.copy2(intent_snap / intent_path.name, intent_path)
        if intent_gen_dir.exists():
            shutil.rmtree(intent_gen_dir)
        if (intent_snap / intent_gen_dir.name).exists():
            shutil.copytree(intent_snap / intent_gen_dir.name, intent_gen_dir)
        self._ingest_signed_switch_card(
            run_dir,
            question_card_id="qc-r20-ssh",
            host="vps-hub",
            grant_id=grant_id,
            switch_unit=sw_unit,
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file,
            intent_path=intent_path,
            question_card_id="qc-r20-ssh",
            issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="sudo refused pre-launch; testing remote SSH pinned revision argv",
            journal_checked=True,
            process_tree_checked=True,
        )
        ssh_rev_cmds: list[str] = []

        def _capture_ssh(argv, *, label, **kw):
            if label == "fence promote switch launch":
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "status": "exited_nonzero", "state": "exited_nonzero", "returncode": 1,
                        "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1",
                    }),
                    "",
                )
            if label == "verify promote switch target revision":
                ssh_rev_cmds.append(" ".join(argv))
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps({
                        "ok": True, "hostname": "vps-hub", "server_id": "srv_N-kMZYxz7uv1",
                        "stdout": self.prev_sha + "\n",
                    }),
                    "",
                )
            return base_vps(argv, label=label, **kw)

        rec_ssh = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="verify exact remote SSH pinned revision argv",
            runner=_capture_ssh,
            control_state_path=self.vps_ctrl / "control_state.json",
            target_ssh="vps-hub",
            hostname_fn=lambda: "vps-hub",
            resolution_receipt_path=res_file,
        )
        self.assertTrue(rec_ssh["ok"])
        self.assertEqual(len(ssh_rev_cmds), 1)
        self.assertIn("/run/current-system/sw/bin/nixos-version --configuration-revision", ssh_rev_cmds[0])

    def test_r21_h1_m1_m2_m3_requirement_historical_recovery_paseo_export_and_clock(self) -> None:
        import contextlib
        import io
        import sqlite3
        from unittest import mock

        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r21-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            g = self.vps_ctrl / ".control_state.json.generations"
            if g.exists():
                shutil.rmtree(g)
            for sub in ("approvals", "switch-resolutions"):
                p = self.auth_ctrl / sub
                if p.exists():
                    shutil.rmtree(p)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        def _snap_intent(intent_path: Path, name: str) -> Path:
            dest = self.tmp / f"r21-intent-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(intent_path, dest / intent_path.name)
            gdir = intent_path.parent / f".{intent_path.name}.generations"
            if gdir.exists():
                shutil.copytree(gdir, dest / gdir.name)
            return dest

        def _restore_intent(intent_path: Path, snap_dir: Path) -> None:
            shutil.copy2(snap_dir / intent_path.name, intent_path)
            gdir = intent_path.parent / f".{intent_path.name}.generations"
            if gdir.exists():
                shutil.rmtree(gdir)
            src_g = snap_dir / gdir.name
            if src_g.exists():
                shutil.copytree(src_g, gdir)

        base_vps = self._hybrid_runner(host="vps-hub")
        run_dir = self.tmp / "r21"
        run_dir.mkdir(mode=0o700)

        def _crash_runner(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                raise _HardCrash("simulated crash")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_path = sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]
        intent = mcr._read_atomic_journal(intent_path, "r21-intent")
        sw_unit = intent["switch_unit"]
        grant_id = intent["grant_id"]
        mcr._atomic_write_0600(
            run_dir / f".promote-switch-{sw_unit}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(mcr._utc_now()),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        snap = _snap_auth("in-flight")
        intent_snap = _snap_intent(intent_path, "pre-replay")
        res_file = run_dir / "switch-exit-resolution.json"

        # ---- H1: controller-owned recovery requirement blocks generic completion & validates settled path ----
        _reset_state(snap)
        self._ingest_signed_switch_card(
            run_dir,
            question_card_id="qc-r21-req",
            host="vps-hub",
            grant_id=grant_id,
            switch_unit=sw_unit,
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file,
            intent_path=intent_path,
            question_card_id="qc-r21-req",
            issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="sudo refused pre-launch; testing recovery requirement enforcement",
            journal_checked=True,
            process_tree_checked=True,
        )
        req_file = self.auth_ctrl / "switch-resolutions" / f"{grant_id}.required.json"
        self.assertTrue(req_file.is_file())
        self.assertFalse(req_file.with_name(req_file.name + ".sha256").exists())
        req_env = json.loads(req_file.read_text(encoding="utf-8"))
        self.assertIn("record_sha256", req_env)
        mcr.revoke_switch_approval(
            control_dir=self.auth_ctrl, question_card_id="qc-r21-req", reason="revoke after issuing"
        )
        with self.assertRaisesRegex(mcr.DefinitivePreCommitRefusal, "recovery requirement"):
            mcr.complete_controller_operation(
                control_dir=self.auth_ctrl,
                host="vps-hub",
                grant_id=grant_id,
                phase="pre-activate",
                outcome="failed",
                observed_revision="failed",
                reason="generic stale completion after revocation",
                rollout_id=self.rollout_id,
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])
        with self.assertRaises(ValueError):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="5" * 64, reason="must remain blocked", now=self.now,
            )
        with self.assertRaisesRegex(ValueError, "InvocationID"):
            mcr.complete_controller_operation(
                control_dir=self.auth_ctrl,
                host="vps-hub",
                grant_id=grant_id,
                phase="pre-activate",
                outcome="failed",
                observed_revision="failed",
                reason="invalid settled evidence",
                rollout_id=self.rollout_id,
                settled_switch_unit=sw_unit,
                settled_fence_state="exited_nonzero",
                settled_load_state="not-found",
                settled_active_state="inactive",
                settled_sub_state="dead",
                settled_invocation_id="",
                settled_cgroup_status="absent",
                settled_fence_rc=1,
            )
        # R22 H1: even well-formed caller-supplied settled evidence CANNOT clear a protected grant.
        with self.assertRaisesRegex(mcr.DefinitivePreCommitRefusal, "unverified caller-supplied settled-switch evidence"):
            mcr.complete_controller_operation(
                control_dir=self.auth_ctrl,
                host="vps-hub",
                grant_id=grant_id,
                phase="pre-activate",
                outcome="failed",
                observed_revision="failed",
                reason="manager-backed settled failure",
                rollout_id=self.rollout_id,
                settled_switch_unit=sw_unit,
                settled_fence_state="exited_nonzero",
                settled_load_state="loaded",
                settled_active_state="failed",
                settled_sub_state="failed",
                settled_invocation_id="inv-settled-123",
                settled_cgroup_status="absent",
                settled_fence_rc=1,
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])
        with self.assertRaises(ValueError):
            mcr.claim_controller_rollback(
                control_dir=self.auth_ctrl, host="vps-hub", rollout_id=self.rollout_id,
                approval_sha256="5" * 64, reason="still blocked after unverified settled evidence", now=self.now,
            )

        # ---- M1: lost controller-complete reply recovers after revocation & expiry preserving live_observed_revision ----
        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)
        self._ingest_signed_switch_card(
            run_dir,
            question_card_id="qc-r21-m1",
            host="vps-hub",
            grant_id=grant_id,
            switch_unit=sw_unit,
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file,
            intent_path=intent_path,
            question_card_id="qc-r21-m1",
            issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="sudo refused pre-launch; testing lost completion reply recovery",
            journal_checked=True,
            process_tree_checked=True,
        )
        short_live_m1 = self.prev_sha[:12]

        def _drop_complete_reply(argv, *, label, **kw):
            if label == "verify promote switch target revision":
                return subprocess.CompletedProcess(argv, 0, short_live_m1 + "\n", "")
            res = base_vps(argv, label=label, **kw)
            if label.startswith("authoritative controller-complete"):
                raise _HardCrash("simulated worker crash after commit before updating intent journal")
            return res

        with self.assertRaises(_HardCrash):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="lost reply after committed manual completion",
                runner=_drop_complete_reply,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )
        # Controller committed with short_live_m1 and cleared in_flight; local intent is still switch_pending.
        self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})
        self.assertEqual(mcr._read_atomic_journal(intent_path, "r21-pre-recover")["state"], "switch_pending")

        # M1a: revoke approval, then replay with target probes forbidden -> recovers historical completion.
        mcr.revoke_switch_approval(
            control_dir=self.auth_ctrl, question_card_id="qc-r21-m1", reason="revoked after commit"
        )
        hist_calls_a: list[str] = []

        def _lookup_only_a(argv, *, label, **kw):
            hist_calls_a.append(label)
            if label == "authoritative controller-lookup-completion":
                return lp._run_cmd(argv, label=label, **kw)
            raise AssertionError(f"must recover from historical lookup without calling: {label}")

        rec_m1a = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="recover committed completion after revocation",
            runner=_lookup_only_a,
            control_state_path=self.vps_ctrl / "control_state.json",
            resolution_receipt_path=res_file,
        )
        self.assertTrue(rec_m1a["ok"])
        self.assertEqual(rec_m1a["state"], "reconciled_revoked")
        self.assertEqual(rec_m1a["reconciled_action"], "recovered_committed_completion")
        self.assertIs(rec_m1a["switch_launched"], False)
        self.assertIs(rec_m1a["switch_exited"], True)
        self.assertEqual(rec_m1a["switch_exit_resolution"]["live_observed_revision"], short_live_m1)
        self.assertEqual(hist_calls_a, ["authoritative controller-lookup-completion"])
        self.assertEqual(json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"], "REVOKED")

        # M1b: replay 2 hours later (expired) -> still recovers original live_observed_revision.
        _restore_intent(intent_path, intent_snap)
        hist_calls_b: list[str] = []

        def _lookup_only_b(argv, *, label, **kw):
            hist_calls_b.append(label)
            if label == "authoritative controller-lookup-completion":
                return lp._run_cmd(argv, label=label, **kw)
            raise AssertionError(f"must recover from historical lookup without calling: {label}")

        rec_m1b = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="recover committed completion after expiry",
            runner=_lookup_only_b,
            control_state_path=self.vps_ctrl / "control_state.json",
            resolution_receipt_path=res_file,
            now=mcr._utc_now() + dt.timedelta(hours=2),
        )
        self.assertTrue(rec_m1b["ok"])
        self.assertEqual(rec_m1b["switch_exit_resolution"]["live_observed_revision"], short_live_m1)
        self.assertEqual(hist_calls_b, ["authoritative controller-lookup-completion"])

        # M1c: uncommitted slot still rejects expired and revoked receipts with zero target probes.
        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)
        self._ingest_signed_switch_card(
            run_dir,
            question_card_id="qc-r21-m1c",
            host="vps-hub",
            grant_id=grant_id,
            switch_unit=sw_unit,
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file,
            intent_path=intent_path,
            question_card_id="qc-r21-m1c",
            issued_by="01e043c2-daa2-4bcf-b66f-3cad14f88df5",
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="sudo refused pre-launch; testing uncommitted expiry and revocation",
            journal_checked=True,
            process_tree_checked=True,
        )
        with self.assertRaisesRegex(ValueError, "expired"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="uncommitted expired",
                runner=_lookup_only_b,
                resolution_receipt_path=res_file,
                now=mcr._utc_now() + dt.timedelta(hours=2),
            )
        mcr.revoke_switch_approval(
            control_dir=self.auth_ctrl, question_card_id="qc-r21-m1c", reason="uncommitted revoked"
        )
        with self.assertRaisesRegex(ValueError, "authoritative switch exit resolution verification failed"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="uncommitted revoked",
                runner=lambda argv, *, label, **kw: (
                    lp._run_cmd(argv, label=label, **kw)
                    if "controller-" in label
                    else (_ for _ in ()).throw(AssertionError(f"target probe forbidden: {label}"))
                ),
                resolution_receipt_path=res_file,
            )

        # ---- M2: production SQLite paseo.db exporter -> sign -> ingest -> authorize -> replay ----
        paseo_home_db = self.tmp / "r21-paseo-db-home"
        paseo_home_db.mkdir(mode=0o700)
        (paseo_home_db / "server-id").write_text("srv_Tx7RCZhoP1fs\n", encoding="utf-8")
        db_file = paseo_home_db / "paseo.db"
        scope_str = (
            f"host=vps-hub expected_server_id=srv_N-kMZYxz7uv1 rollout_id={self.rollout_id} "
            f"grant_id={grant_id} switch_unit={sw_unit} "
            f"observed_fence_state=exited_nonzero disposition=unsubmitted_pre_launch_refusal "
            f"observed_revision={self.prev_sha}"
        )
        q_text = f"Authorize switch-exit resolution? {scope_str}"
        opt_approve = f"APPROVE switch_exit_resolution {scope_str}"
        opt_deny = "DENY — keep controller slot fenced"
        ts_now = mcr._format_utc(mcr._utc_now())
        agent_id = "01e043c2-daa2-4bcf-b66f-3cad14f88df5"
        conn = sqlite3.connect(str(db_file))
        try:
            conn.executescript(
                """
                CREATE TABLE timeline_scopes (
                  id INTEGER PRIMARY KEY,
                  agent_id TEXT NOT NULL,
                  subagent_id TEXT
                );
                CREATE TABLE timeline_rows (
                  scope_id INTEGER NOT NULL REFERENCES timeline_scopes (id),
                  seq_start INTEGER NOT NULL,
                  seq_end INTEGER NOT NULL,
                  retired_by INTEGER,
                  item_type TEXT NOT NULL,
                  row TEXT NOT NULL,
                  PRIMARY KEY (scope_id, seq_start)
                );
                """
            )
            conn.execute("INSERT INTO timeline_scopes (id, agent_id, subagent_id) VALUES (1, ?, NULL)", (agent_id,))
            db_rows = [
                (
                    1, 10, 12, None, "tool_call",
                    json.dumps({
                        "item": {
                            "type": "tool_call",
                            "callId": "qc-db-cc-approve",
                            "name": "AskUserQuestion",
                            "status": "completed",
                            "error": None,
                            "detail": {
                                "type": "unknown",
                                "input": {"questions": [{"question": q_text, "options": [{"label": opt_approve}, {"label": opt_deny}]}]},
                                "output": {"output": f'Your questions have been answered: "{q_text}"="{opt_approve}". You can now continue with these answers in mind.'},
                            },
                        },
                        "timestamp": ts_now,
                        "provider": "claude",
                    }),
                ),
                (
                    1, 20, 22, None, "tool_call",
                    json.dumps({
                        "item": {
                            "type": "tool_call",
                            "callId": "qc-db-cc-deny",
                            "name": "AskUserQuestion",
                            "status": "completed",
                            "error": None,
                            "detail": {
                                "type": "unknown",
                                "input": {"questions": [{"question": q_text, "options": [{"label": opt_approve}, {"label": opt_deny}]}]},
                                "output": {"output": f'Your questions have been answered: "{q_text}"="{opt_deny}". You can now continue with these answers in mind.'},
                            },
                        },
                        "timestamp": ts_now,
                        "provider": "claude",
                    }),
                ),
                (
                    1, 30, 32, None, "tool_call",
                    json.dumps({
                        "item": {
                            "type": "tool_call",
                            "callId": "qc-db-running",
                            "name": "ask_question",
                            "status": "running",
                            "error": None,
                            "detail": {
                                "type": "unknown",
                                "input": {"questions": [{"question": q_text, "options": [opt_approve, opt_deny]}]},
                                "output": None,
                            },
                        },
                        "timestamp": ts_now,
                        "provider": "antigravity",
                    }),
                ),
                (
                    1, 40, 42, None, "tool_call",
                    json.dumps({
                        "item": {
                            "type": "tool_call",
                            "callId": "qc-db-agy-null",
                            "name": "ask_question",
                            "status": "completed",
                            "error": None,
                            "detail": {
                                "type": "unknown",
                                "input": {"questions": [{"question": q_text, "options": [opt_approve, opt_deny]}]},
                                "output": None,
                            },
                        },
                        "timestamp": ts_now,
                        "provider": "antigravity",
                    }),
                ),
            ]
            conn.executemany(
                "INSERT INTO timeline_rows (scope_id, seq_start, seq_end, retired_by, item_type, row) VALUES (?, ?, ?, ?, ?, ?)",
                db_rows,
            )
            conn.commit()
        finally:
            conn.close()

        def _export_sign_ingest(qcid: str, *, attest: str | None = None) -> tuple[Path, int, str]:
            ev_out = run_dir / f"{qcid}-exported.json"
            sig_out = ev_out.with_name(ev_out.name + ".sig")
            if sig_out.exists():
                sig_out.unlink()
            exp_args = [
                "controller-export-switch-approval",
                "--paseo-home", str(paseo_home_db),
                "--agent-id", agent_id,
                "--question-card-id", qcid,
                "--out", str(ev_out),
            ]
            if attest is not None:
                exp_args.extend(["--attest-selected-option", attest])
            ebuf, eerr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(ebuf), contextlib.redirect_stderr(eerr):
                erc = mcr.main(exp_args)
            if erc != 0:
                return ev_out, erc, eerr.getvalue()
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-Y", "sign", "-f", str(self.op_key), "-n", mcr.SWITCH_APPROVAL_NAMESPACE, str(ev_out)],
                check=True,
            )
            ibuf, ierr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(ibuf), contextlib.redirect_stderr(ierr):
                irc = mcr.main([
                    "controller-ingest-switch-approval",
                    "--control-dir", str(self.auth_ctrl),
                    "--event-file", str(ev_out),
                    "--sig-file", str(sig_out),
                ])
            return ev_out, irc, ierr.getvalue() if irc != 0 else ibuf.getvalue()

        # Claude Code approved -> full end-to-end replay clears slot.
        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)
        _ev, rc_cc_ok, _msg = _export_sign_ingest("qc-db-cc-approve")
        self.assertEqual(rc_cc_ok, 0, _msg)
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file,
            intent_path=intent_path,
            question_card_id="qc-db-cc-approve",
            issued_by=agent_id,
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="exported from paseo.db Claude Code AskUserQuestion approved card",
            journal_checked=True,
            process_tree_checked=True,
        )
        rec_db_ok = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="end-to-end exported paseo.db approval",
            runner=base_vps,
            control_state_path=self.vps_ctrl / "control_state.json",
            hostname_fn=lambda: "vps-hub",
            cgroup_probe=lambda _cg: {"status": "absent"},
            resolution_receipt_path=res_file,
        )
        self.assertTrue(rec_db_ok["ok"])
        self.assertEqual(rec_db_ok["state"], "reconciled_revoked")

        # Claude Code denied -> conflicting attestation rejected; plain export fails ingestion.
        _reset_state(snap)
        _ev, rc_cc_conflict, msg_conflict = _export_sign_ingest("qc-db-cc-deny", attest=opt_approve)
        self.assertEqual(rc_cc_conflict, 1)
        self.assertIn("disagrees", msg_conflict)
        _ev, rc_cc_deny, msg_deny = _export_sign_ingest("qc-db-cc-deny")
        self.assertEqual(rc_cc_deny, 1)
        self.assertIn("not approved", msg_deny)

        # Running/unanswered card -> attestation rejected; plain export fails ingestion.
        _ev, rc_run_att, msg_run_att = _export_sign_ingest("qc-db-running", attest=opt_approve)
        self.assertEqual(rc_run_att, 1)
        self.assertIn("non-completed", msg_run_att)
        _ev, rc_run, msg_run = _export_sign_ingest("qc-db-running")
        self.assertEqual(rc_run, 1)
        self.assertIn("not approved", msg_run)

        # Antigravity null-output completed card -> plain fails ingestion; explicit attestation succeeds.
        _ev, rc_agy_plain, msg_agy_plain = _export_sign_ingest("qc-db-agy-null")
        self.assertEqual(rc_agy_plain, 1)
        self.assertIn("not approved", msg_agy_plain)
        _ev, rc_agy_att, msg_agy_att = _export_sign_ingest("qc-db-agy-null", attest=opt_approve)
        self.assertEqual(rc_agy_att, 0, msg_agy_att)
        agy_ingested = json.loads(msg_agy_att)
        self.assertEqual(agy_ingested["question_card_id"], "qc-db-agy-null")

        # ---- M3: post-signature clock sampling catches deadline crossed during verification ----
        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)
        dec_m3 = self._ingest_signed_switch_card(
            run_dir,
            question_card_id="qc-r21-m3",
            host="vps-hub",
            grant_id=grant_id,
            switch_unit=sw_unit,
        )
        issued_m3 = mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file,
            intent_path=intent_path,
            question_card_id="qc-r21-m3",
            issued_by=agent_id,
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="testing post-signature clock deadline check",
            journal_checked=True,
            process_tree_checked=True,
        )
        exp_dt = mcr._parse_utc(issued_m3["expires_at"], "m3 expires_at")
        real_verify_ssh = mcr._verify_ssh_signed_payload

        # M3a: clock starts 5s BEFORE expires_at and crosses to 5s AFTER expires_at during ssh-keygen verify.
        clock_a = [exp_dt - dt.timedelta(seconds=5)]

        def _verify_advances_past_exp(*a, **kw):
            out = real_verify_ssh(*a, **kw)
            clock_a[0] = exp_dt + dt.timedelta(seconds=5)
            return out

        with mock.patch.object(mcr, "_verify_ssh_signed_payload", side_effect=_verify_advances_past_exp):
            with self.assertRaisesRegex(mcr.DefinitivePreCommitRefusal, "expired"):
                mcr.complete_controller_operation(
                    control_dir=self.auth_ctrl,
                    host="vps-hub",
                    grant_id=grant_id,
                    phase="pre-activate",
                    outcome="failed",
                    observed_revision="failed",
                    reason="crosses expiry during signature verification",
                    rollout_id=self.rollout_id,
                    switch_resolution_id=issued_m3["resolution_id"],
                    switch_resolution_sha256=issued_m3["resolution_sha256"],
                    switch_question_card_id="qc-r21-m3",
                    switch_decision_sha256=dec_m3["decision_sha256"],
                    switch_unit=sw_unit,
                    switch_observed_fence_state="exited_nonzero",
                    switch_disposition="unsubmitted_pre_launch_refusal",
                    switch_approved_revision=self.prev_sha,
                    switch_live_revision=self.prev_sha,
                    clock=lambda: clock_a[0],
                )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])

        # M3b: clock advances within window (t0 -> t1 < expires_at) -> completed_at uses post-verify t1.
        t0_b = exp_dt - dt.timedelta(seconds=60)
        t1_b = exp_dt - dt.timedelta(seconds=45)
        clock_b = [t0_b]

        def _verify_advances_within(*a, **kw):
            out = real_verify_ssh(*a, **kw)
            clock_b[0] = t1_b
            return out

        with mock.patch.object(mcr, "_verify_ssh_signed_payload", side_effect=_verify_advances_within):
            comp_b = mcr.complete_controller_operation(
                control_dir=self.auth_ctrl,
                host="vps-hub",
                grant_id=grant_id,
                phase="pre-activate",
                outcome="failed",
                observed_revision="failed",
                reason="advances within window during signature verification",
                rollout_id=self.rollout_id,
                switch_resolution_id=issued_m3["resolution_id"],
                switch_resolution_sha256=issued_m3["resolution_sha256"],
                switch_question_card_id="qc-r21-m3",
                switch_decision_sha256=dec_m3["decision_sha256"],
                switch_unit=sw_unit,
                switch_observed_fence_state="exited_nonzero",
                switch_disposition="unsubmitted_pre_launch_refusal",
                switch_approved_revision=self.prev_sha,
                switch_live_revision=self.prev_sha,
                clock=lambda: clock_b[0],
            )
        self.assertTrue(comp_b["ok"])
        self.assertEqual(comp_b["record"]["completed_at"], mcr._format_utc(t1_b))

    def test_r22_h1_m1_m2_m3_l1_protected_settled_atomic_req_claude_plaintext_readmit_and_fences(self) -> None:
        import contextlib
        import io
        import sqlite3

        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r22-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            g = self.vps_ctrl / ".control_state.json.generations"
            if g.exists():
                shutil.rmtree(g)
            for sub in ("approvals", "switch-resolutions"):
                p = self.auth_ctrl / sub
                if p.exists():
                    shutil.rmtree(p)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        def _snap_intent(intent_path: Path, name: str) -> Path:
            dest = self.tmp / f"r22-intent-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(intent_path, dest / intent_path.name)
            gdir = intent_path.parent / f".{intent_path.name}.generations"
            if gdir.exists():
                shutil.copytree(gdir, dest / gdir.name)
            return dest

        def _restore_intent(intent_path: Path, snap_dir: Path) -> None:
            shutil.copy2(snap_dir / intent_path.name, intent_path)
            gdir = intent_path.parent / f".{intent_path.name}.generations"
            if gdir.exists():
                shutil.rmtree(gdir)
            src_g = snap_dir / gdir.name
            if src_g.exists():
                shutil.copytree(src_g, gdir)

        base_vps = self._hybrid_runner(host="vps-hub")
        run_dir = self.tmp / "r22"
        run_dir.mkdir(mode=0o700)

        def _crash_runner(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                raise _HardCrash("simulated crash")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_path = sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]
        intent = mcr._read_atomic_journal(intent_path, "r22-intent")
        sw_unit = intent["switch_unit"]
        grant_id = intent["grant_id"]
        agent_id = "01e043c2-daa2-4bcf-b66f-3cad14f88df5"
        res_file = run_dir / "switch-exit-resolution.json"
        mcr._atomic_write_0600(
            run_dir / f".promote-switch-{sw_unit}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(mcr._utc_now()),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        snap = _snap_auth("in-flight")
        intent_snap = _snap_intent(intent_path, "pre-replay")

        # ---- H1: protected grant rejects unverified settled evidence (controller & worker replay); unprotected keeps it ----
        _reset_state(snap)
        unprot_settled = mcr.complete_controller_operation(
            control_dir=self.auth_ctrl,
            host="vps-hub",
            grant_id=grant_id,
            phase="pre-activate",
            outcome="failed",
            observed_revision="failed",
            reason="unprotected settled failure",
            rollout_id=self.rollout_id,
            settled_switch_unit=sw_unit,
            settled_fence_state="exited_nonzero",
            settled_load_state="loaded",
            settled_active_state="failed",
            settled_sub_state="failed",
            settled_invocation_id="inv-unprot-1",
            settled_cgroup_status="absent",
            settled_fence_rc=1,
        )
        self.assertTrue(unprot_settled["ok"])
        self.assertEqual(unprot_settled["record"]["settled_switch_evidence"]["invocation_id"], "inv-unprot-1")

        _reset_state(snap)
        unprot_generic = mcr.complete_controller_operation(
            control_dir=self.auth_ctrl,
            host="vps-hub",
            grant_id=grant_id,
            phase="pre-activate",
            outcome="failed",
            observed_revision="failed",
            reason="unprotected generic failure",
            rollout_id=self.rollout_id,
        )
        self.assertTrue(unprot_generic["ok"])

        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)
        self._ingest_signed_switch_card(
            run_dir, question_card_id="qc-r22-h1", host="vps-hub", grant_id=grant_id, switch_unit=sw_unit
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl,
            out_path=res_file,
            intent_path=intent_path,
            question_card_id="qc-r22-h1",
            issued_by=agent_id,
            observed_fence_state="exited_nonzero",
            disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha,
            summary="protect grant against unverified settled evidence",
            journal_checked=True,
            process_tree_checked=True,
        )

        def _settled_target_runner(argv, *, label, **kw):
            if label == "check promote switch unit exited":
                return subprocess.CompletedProcess(
                    argv, 0,
                    "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                    "MainPID=0\nControlPID=0\nControlGroup=\nResult=exit-code\nInvocationID=inv-target-9\n",
                    "",
                )
            return base_vps(argv, label=label, **kw)

        with self.assertRaisesRegex(RuntimeError, "reconciliation incomplete"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="replay without resolution on protected grant",
                runner=_settled_target_runner,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub",
                cgroup_probe=lambda _cg: {"status": "absent"},
            )
        self.assertIn("vps-hub", json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"])
        self.assertEqual(mcr._read_atomic_journal(intent_path, "r22-h1-incomplete")["state"], "reconciliation_incomplete")
        # Now replaying WITH the verified signed resolution clears the protected slot cleanly.
        rec_h1_ok = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="replay with verified resolution clears protected grant",
            runner=base_vps,
            control_state_path=self.vps_ctrl / "control_state.json",
            hostname_fn=lambda: "vps-hub",
            cgroup_probe=lambda _cg: {"status": "absent"},
            resolution_receipt_path=res_file,
        )
        self.assertTrue(rec_h1_ok["ok"])
        self.assertEqual(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["in_flight"], {})

        # ---- M1: atomic single-envelope requirement write-boundary & legacy interrupted-pair recovery ----
        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)
        self._ingest_signed_switch_card(
            run_dir, question_card_id="qc-r22-m1", host="vps-hub", grant_id=grant_id, switch_unit=sw_unit
        )
        req_path = self.auth_ctrl / "switch-resolutions" / f"{grant_id}.required.json"
        req_sc = req_path.with_name(req_path.name + ".sha256")
        orig_hook = mcr._SWITCH_REQUIREMENT_WRITE_HOOK
        try:
            def _fail_before(stage: str, _p: Path) -> None:
                if stage == "before_replace":
                    raise OSError("simulated power loss before_replace")

            mcr._SWITCH_REQUIREMENT_WRITE_HOOK = _fail_before
            with self.assertRaisesRegex(OSError, "before_replace"):
                mcr.authorize_switch_exit_resolution(
                    control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
                    question_card_id="qc-r22-m1", issued_by=agent_id,
                    observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
                    observed_revision=self.prev_sha, summary="testing before_replace power loss boundary",
                    journal_checked=True, process_tree_checked=True,
                )
            self.assertFalse(req_path.exists())
            self.assertFalse(req_sc.exists())

            def _fail_after(stage: str, _p: Path) -> None:
                if stage == "after_replace":
                    raise OSError("simulated power loss after_replace")

            mcr._SWITCH_REQUIREMENT_WRITE_HOOK = _fail_after
            with self.assertRaisesRegex(OSError, "after_replace"):
                mcr.authorize_switch_exit_resolution(
                    control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
                    question_card_id="qc-r22-m1", issued_by=agent_id,
                    observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
                    observed_revision=self.prev_sha, summary="testing after_replace power loss boundary",
                    journal_checked=True, process_tree_checked=True,
                )
            self.assertTrue(req_path.is_file())
            self.assertFalse(req_sc.exists())
            self.assertIn("record_sha256", json.loads(req_path.read_text(encoding="utf-8")))
            with self.assertRaises(mcr.DefinitivePreCommitRefusal):
                mcr.complete_controller_operation(
                    control_dir=self.auth_ctrl, host="vps-hub", grant_id=grant_id,
                    phase="pre-activate", outcome="failed", observed_revision="failed",
                    reason="blocked after atomic requirement commit", rollout_id=self.rollout_id,
                )

            mcr._SWITCH_REQUIREMENT_WRITE_HOOK = None
            mcr.authorize_switch_exit_resolution(
                control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
                question_card_id="qc-r22-m1", issued_by=agent_id,
                observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
                observed_revision=self.prev_sha, summary="retry succeeds cleanly after committed envelope",
                journal_checked=True, process_tree_checked=True,
            )

            # Tampered committed envelope fails both complete and authorize.
            env_obj = json.loads(req_path.read_text(encoding="utf-8"))
            bad_env = {**env_obj, "record_sha256": "0" * 64}
            mcr._atomic_write_0600(req_path, mcr._canonical_json_bytes(bad_env))
            with self.assertRaises(mcr.DefinitivePreCommitRefusal):
                mcr.complete_controller_operation(
                    control_dir=self.auth_ctrl, host="vps-hub", grant_id=grant_id,
                    phase="pre-activate", outcome="failed", observed_revision="failed",
                    reason="must reject tampered envelope", rollout_id=self.rollout_id,
                )
            with self.assertRaisesRegex(ValueError, "record_sha256 mismatch"):
                mcr.authorize_switch_exit_resolution(
                    control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
                    question_card_id="qc-r22-m1", issued_by=agent_id,
                    observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
                    observed_revision=self.prev_sha, summary="authorize must reject tampered envelope",
                    journal_checked=True, process_tree_checked=True,
                )

            # Legacy interrupted R21 pair (no .sha256 sidecar, no record_sha256):
            orig_req_at = "2026-12-29T18:00:00Z"
            legacy_body = {
                "schema": 1,
                "kind": "switch_recovery_requirement",
                "rollout_id": self.rollout_id,
                "host": "vps-hub",
                "expected_server_id": "srv_N-kMZYxz7uv1",
                "phase": "pre-activate",
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "required_at": orig_req_at,
            }
            # Tampered legacy (wrong switch_unit) refused by both complete and authorize.
            mcr._atomic_write_0600(req_path, mcr._canonical_json_bytes({**legacy_body, "switch_unit": "paseo-promote-vps-hub-other-000000.service"}))
            with self.assertRaises(mcr.DefinitivePreCommitRefusal):
                mcr.complete_controller_operation(
                    control_dir=self.auth_ctrl, host="vps-hub", grant_id=grant_id,
                    phase="pre-activate", outcome="failed", observed_revision="failed",
                    reason="tampered legacy pair", rollout_id=self.rollout_id,
                )
            with self.assertRaises(ValueError):
                mcr.authorize_switch_exit_resolution(
                    control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
                    question_card_id="qc-r22-m1", issued_by=agent_id,
                    observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
                    observed_revision=self.prev_sha, summary="authorize rejects tampered legacy switch_unit",
                    journal_checked=True, process_tree_checked=True,
                )

            # Mismatched .sha256 sidecar refused by both complete and authorize.
            mcr._atomic_write_0600(req_path, mcr._canonical_json_bytes(legacy_body))
            mcr._atomic_write_0600(req_sc, f"{'f' * 64}  {req_path.name}\n".encode("utf-8"))
            with self.assertRaises(mcr.DefinitivePreCommitRefusal):
                mcr.complete_controller_operation(
                    control_dir=self.auth_ctrl, host="vps-hub", grant_id=grant_id,
                    phase="pre-activate", outcome="failed", observed_revision="failed",
                    reason="mismatched legacy sidecar", rollout_id=self.rollout_id,
                )
            with self.assertRaises(ValueError):
                mcr.authorize_switch_exit_resolution(
                    control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
                    question_card_id="qc-r22-m1", issued_by=agent_id,
                    observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
                    observed_revision=self.prev_sha, summary="authorize rejects mismatched legacy sidecar",
                    journal_checked=True, process_tree_checked=True,
                )

            # Intact interrupted legacy pair (no .sha256 sidecar) blocks complete, heals into envelope on authorize.
            req_sc.unlink()
            with self.assertRaises(mcr.DefinitivePreCommitRefusal):
                mcr.complete_controller_operation(
                    control_dir=self.auth_ctrl, host="vps-hub", grant_id=grant_id,
                    phase="pre-activate", outcome="failed", observed_revision="failed",
                    reason="interrupted legacy pair blocks complete", rollout_id=self.rollout_id,
                )
            mcr.authorize_switch_exit_resolution(
                control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
                question_card_id="qc-r22-m1", issued_by=agent_id,
                observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
                observed_revision=self.prev_sha, summary="heals intact interrupted legacy requirement pair",
                journal_checked=True, process_tree_checked=True,
            )
            healed = json.loads(req_path.read_text(encoding="utf-8"))
            self.assertIn("record_sha256", healed)
            self.assertEqual(healed["required_at"], orig_req_at)
            self.assertFalse(req_sc.exists())
        finally:
            mcr._SWITCH_REQUIREMENT_WRITE_HOOK = orig_hook

        # ---- M2: real Paseo-serialized Claude AskUserQuestion plain_text row + linked transcript JSONL ----
        paseo_home_m2 = self.tmp / "r22-paseo-claude-home"
        paseo_home_m2.mkdir(mode=0o700)
        (paseo_home_m2 / "server-id").write_text("srv_Tx7RCZhoP1fs\n", encoding="utf-8")
        claude_cfg = self.tmp / "r22-claude-config"
        agent_cwd = str(self.repo)
        claude_sid = "a4580917-8480-4867-8448-3d8ee9c34eda"
        agents_sub = paseo_home_m2 / "agents" / "Users-test-repo"
        agents_sub.mkdir(parents=True, mode=0o700)
        agent_meta = {
            "id": agent_id,
            "provider": "claude",
            "cwd": agent_cwd,
            "runtimeInfo": {"provider": "claude", "sessionId": claude_sid},
            "persistence": {"provider": "claude", "sessionId": claude_sid, "metadata": {"cwd": agent_cwd}},
        }
        (agents_sub / f"{agent_id}.json").write_text(json.dumps(agent_meta), encoding="utf-8")
        proj_dir = claude_cfg / "projects" / mcr._claude_project_dir_encode(agent_cwd)
        proj_dir.mkdir(parents=True, mode=0o700)
        transcript_file = proj_dir / f"{claude_sid}.jsonl"

        scope_str = (
            f"host=vps-hub expected_server_id=srv_N-kMZYxz7uv1 rollout_id={self.rollout_id} "
            f"grant_id={grant_id} switch_unit={sw_unit} "
            f"observed_fence_state=exited_nonzero disposition=unsubmitted_pre_launch_refusal "
            f"observed_revision={self.prev_sha}"
        )
        q_text = f"Authorize switch-exit resolution? {scope_str}"
        opt_approve = f"APPROVE switch_exit_resolution {scope_str}"
        opt_deny = "DENY — keep controller slot fenced"
        opt_freetext = "Custom free text not in card options"
        ts_now = mcr._format_utc(mcr._utc_now())

        def _tx_pair(qcid: str, chosen: str, *, tur_answer: str | None = None) -> list[str]:
            qs = [{"question": q_text, "header": "Rollout", "multiSelect": False, "options": [{"label": opt_approve, "description": "Approve"}, {"label": opt_deny, "description": "Deny"}]}]
            ans = tur_answer if tur_answer is not None else chosen
            use_rec = {
                "type": "assistant",
                "message": {"content": [{"type": "tool_use", "id": qcid, "name": "AskUserQuestion", "input": {"questions": qs}}]},
            }
            res_rec = {
                "type": "user",
                "message": {
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": qcid,
                        "content": f'Your questions have been answered: "{q_text}"="{ans}". You can now continue with these answers in mind.',
                    }],
                },
                "toolUseResult": {"questions": qs, "answers": {q_text: ans}},
            }
            return [json.dumps(use_rec), json.dumps(res_rec)]

        tx_lines = (
            _tx_pair("qc-pt-approve", opt_approve)
            + _tx_pair("qc-pt-deny", opt_deny)
            + _tx_pair("qc-pt-mismatch", opt_approve, tur_answer=opt_deny)
            + _tx_pair("qc-pt-freetext", opt_freetext)
        )
        transcript_file.write_text("\n".join(tx_lines) + "\n", encoding="utf-8")

        def _paseo_plain_row(qcid: str, chosen: str, seq_start: int, seq_end: int) -> tuple:
            return (
                1, seq_start, seq_end, None, "tool_call",
                json.dumps({
                    "item": {
                        "type": "tool_call",
                        "callId": qcid,
                        "name": "AskUserQuestion",
                        "detail": {"type": "plain_text", "label": q_text, "text": f"{q_text}\n{chosen}"},
                        "status": "completed",
                        "error": None,
                    },
                    "timestamp": ts_now,
                    "provider": "claude",
                    "turnId": f"foreground-turn-{qcid}",
                    "seqStart": seq_start,
                    "seqEnd": seq_end,
                    "sourceSeqRanges": [{"startSeq": seq_start, "endSeq": seq_start + 1}, {"startSeq": seq_end, "endSeq": seq_end}],
                    "collapsed": ["tool_lifecycle"],
                    "seq": seq_end,
                }),
            )

        db_m2 = paseo_home_m2 / "paseo.db"
        conn = sqlite3.connect(str(db_m2))
        try:
            conn.executescript(
                """
                CREATE TABLE timeline_scopes (id INTEGER PRIMARY KEY, agent_id TEXT NOT NULL, subagent_id TEXT);
                CREATE TABLE timeline_rows (
                  scope_id INTEGER NOT NULL REFERENCES timeline_scopes (id),
                  seq_start INTEGER NOT NULL, seq_end INTEGER NOT NULL,
                  retired_by INTEGER, item_type TEXT NOT NULL, row TEXT NOT NULL,
                  PRIMARY KEY (scope_id, seq_start)
                );
                """
            )
            conn.execute("INSERT INTO timeline_scopes (id, agent_id, subagent_id) VALUES (1, ?, NULL)", (agent_id,))
            conn.executemany(
                "INSERT INTO timeline_rows (scope_id, seq_start, seq_end, retired_by, item_type, row) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    _paseo_plain_row("qc-pt-approve", opt_approve, 10, 15),
                    _paseo_plain_row("qc-pt-deny", opt_deny, 20, 25),
                    _paseo_plain_row("qc-pt-mismatch", opt_approve, 30, 35),
                    _paseo_plain_row("qc-pt-freetext", opt_freetext, 40, 45),
                ],
            )
            conn.commit()
        finally:
            conn.close()

        def _exp_sign_ingest_pt(qcid: str, *, cfg: Path | None = claude_cfg, home: Path = paseo_home_m2) -> tuple[int, str]:
            ev_out = run_dir / f"{qcid}-pt.json"
            sig_out = ev_out.with_name(ev_out.name + ".sig")
            if sig_out.exists():
                sig_out.unlink()
            exp_argv = [
                "controller-export-switch-approval",
                "--paseo-home", str(home),
                "--agent-id", agent_id,
                "--question-card-id", qcid,
                "--out", str(ev_out),
            ]
            if cfg is not None:
                exp_argv.extend(["--claude-config-dir", str(cfg)])
            ebuf, eerr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(ebuf), contextlib.redirect_stderr(eerr):
                erc = mcr.main(exp_argv)
            if erc != 0:
                return erc, eerr.getvalue()
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-Y", "sign", "-f", str(self.op_key), "-n", mcr.SWITCH_APPROVAL_NAMESPACE, str(ev_out)],
                check=True,
            )
            ibuf, ierr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(ibuf), contextlib.redirect_stderr(ierr):
                irc = mcr.main([
                    "controller-ingest-switch-approval",
                    "--control-dir", str(self.auth_ctrl),
                    "--event-file", str(ev_out),
                    "--sig-file", str(sig_out),
                ])
            return irc, ierr.getvalue() if irc != 0 else ibuf.getvalue()

        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)
        rc_pt_ok, msg_pt_ok = _exp_sign_ingest_pt("qc-pt-approve")
        self.assertEqual(rc_pt_ok, 0, msg_pt_ok)
        exported_ok = json.loads((run_dir / "qc-pt-approve-pt.json").read_text(encoding="utf-8"))
        self.assertEqual(exported_ok["answer_source"], "paseo_db_plain_text_and_claude_transcript")
        self.assertEqual(exported_ok["claude_session_id"], claude_sid)
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
            question_card_id="qc-pt-approve", issued_by=agent_id,
            observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha, summary="exported real Claude plain_text row + transcript JSONL",
            journal_checked=True, process_tree_checked=True,
        )
        rec_pt_ok = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="end-to-end Claude plain_text approval",
            runner=base_vps, control_state_path=self.vps_ctrl / "control_state.json",
            hostname_fn=lambda: "vps-hub", cgroup_probe=lambda _cg: {"status": "absent"},
            resolution_receipt_path=res_file,
        )
        self.assertTrue(rec_pt_ok["ok"])
        self.assertEqual(rec_pt_ok["state"], "reconciled_revoked")

        # Negative M2 cases: denied, transcript mismatch, free-text outside options, missing transcript, missing agent metadata.
        _reset_state(snap)
        rc_pt_deny, msg_pt_deny = _exp_sign_ingest_pt("qc-pt-deny")
        self.assertEqual(rc_pt_deny, 1)
        self.assertIn("not approved", msg_pt_deny)
        self.assertEqual(json.loads((run_dir / "qc-pt-deny-pt.json").read_text(encoding="utf-8"))["selected_option"], opt_deny)

        rc_pt_mm, msg_pt_mm = _exp_sign_ingest_pt("qc-pt-mismatch")
        self.assertEqual(rc_pt_mm, 1)
        self.assertIn("disagrees", msg_pt_mm)

        rc_pt_ft, msg_pt_ft = _exp_sign_ingest_pt("qc-pt-freetext")
        self.assertEqual(rc_pt_ft, 1)
        self.assertIn("option", msg_pt_ft)

        missing_cfg = self.tmp / "r22-missing-claude-cfg"
        (missing_cfg / "projects").mkdir(parents=True)
        rc_no_tx, msg_no_tx = _exp_sign_ingest_pt("qc-pt-approve", cfg=missing_cfg)
        self.assertEqual(rc_no_tx, 1)
        self.assertIn("transcript", msg_no_tx)

        meta_file = agents_sub / f"{agent_id}.json"
        meta_bak = meta_file.read_text(encoding="utf-8")
        meta_file.unlink()
        try:
            rc_no_meta, msg_no_meta = _exp_sign_ingest_pt("qc-pt-approve")
            self.assertEqual(rc_no_meta, 1)
            self.assertIn("metadata", msg_no_meta)
        finally:
            meta_file.write_text(meta_bak, encoding="utf-8")

        # ---- M3: lost completion reply -> readmission to ADMITTED -> replay recovers without touching newer state ----
        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)
        self._ingest_signed_switch_card(
            run_dir, question_card_id="qc-r22-m3", host="vps-hub", grant_id=grant_id, switch_unit=sw_unit
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
            question_card_id="qc-r22-m3", issued_by=agent_id,
            observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha, summary="testing historical recovery after controller readmission",
            journal_checked=True, process_tree_checked=True,
        )
        short_live_m3 = self.prev_sha[:12]

        def _drop_after_commit(argv, *, label, **kw):
            if label == "verify promote switch target revision":
                return subprocess.CompletedProcess(argv, 0, short_live_m3 + "\n", "")
            out = base_vps(argv, label=label, **kw)
            if label.startswith("authoritative controller-complete"):
                raise _HardCrash("drop reply after commit before intent update")
            return out

        with self.assertRaises(_HardCrash):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="lost completion reply before readmit",
                runner=_drop_after_commit,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub", cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )
        revoked_state = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))
        self.assertEqual(revoked_state["status"], "REVOKED")
        revoked_gen = revoked_state["generation"]
        stale_vps_bytes = (self.vps_ctrl / "control_state.json").read_bytes()
        stale_vps_sha_bytes = (self.vps_ctrl / "control_state.json.sha256").read_bytes()

        readmitted = mcr.readmit_control_state(
            control_state_path=self.auth_ctrl / "control_state.json",
            pins_file=self.auth_ctrl / "pins.json",
            from_revoked_generation=revoked_gen,
            recovery_reason="readmit after committed slot cleared",
            admitted_hosts=["vps-hub"],
            expected_canary_run_dir=self.pins["expected_canary_run_dir"],
            repo_root=self.repo,
        )
        self.assertEqual(readmitted["status"], "ADMITTED")
        readmit_gen = readmitted["generation"]
        auth_bytes_before = (self.auth_ctrl / "control_state.json").read_bytes()
        auth_sha_before = (self.auth_ctrl / "control_state.json.sha256").read_bytes()

        # Revoke approval & jump clock +2h to confirm historical lookup still recovers after readmission.
        mcr.revoke_switch_approval(
            control_dir=self.auth_ctrl, question_card_id="qc-r22-m3", reason="revoked after readmit"
        )
        lookup_calls: list[str] = []

        def _lookup_only(argv, *, label, **kw):
            lookup_calls.append(label)
            if label == "authoritative controller-lookup-completion":
                return lp._run_cmd(argv, label=label, **kw)
            raise AssertionError(f"forbidden call during readmitted historical recovery: {label}")

        # Subcase A: newer detached snapshot (ADMITTED gen == readmit_gen) stays byte-for-byte unchanged.
        newer_vps_bytes = (self.auth_ctrl / "control_state.json").read_bytes()
        newer_vps_sha_bytes = (self.auth_ctrl / "control_state.json.sha256").read_bytes()
        (self.vps_ctrl / "control_state.json").write_bytes(newer_vps_bytes)
        (self.vps_ctrl / "control_state.json.sha256").write_bytes(newer_vps_sha_bytes)
        rec_m3a = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="recover committed completion after readmission (newer detached)",
            runner=_lookup_only,
            control_state_path=self.vps_ctrl / "control_state.json",
            resolution_receipt_path=res_file,
            now=mcr._utc_now() + dt.timedelta(hours=2),
        )
        self.assertTrue(rec_m3a["ok"])
        self.assertEqual(rec_m3a["state"], "reconciled_revoked")
        self.assertEqual(rec_m3a["reconciled_action"], "recovered_committed_completion")
        self.assertEqual(rec_m3a["controller_status"], "ADMITTED")
        self.assertEqual(rec_m3a["reconciled_generation"], readmit_gen)
        self.assertEqual(rec_m3a["switch_exit_resolution"]["live_observed_revision"], short_live_m3)
        self.assertEqual(lookup_calls, ["authoritative controller-lookup-completion"])
        self.assertEqual((self.auth_ctrl / "control_state.json").read_bytes(), auth_bytes_before)
        self.assertEqual((self.auth_ctrl / "control_state.json.sha256").read_bytes(), auth_sha_before)
        self.assertEqual((self.vps_ctrl / "control_state.json").read_bytes(), newer_vps_bytes)
        self.assertEqual((self.vps_ctrl / "control_state.json.sha256").read_bytes(), newer_vps_sha_bytes)

        # Subcase B: stale pre-failure detached snapshot (ADMITTED gen <= ctrl_gen) IS revoked; auth stays unchanged.
        _restore_intent(intent_path, intent_snap)
        (self.vps_ctrl / "control_state.json").write_bytes(stale_vps_bytes)
        (self.vps_ctrl / "control_state.json.sha256").write_bytes(stale_vps_sha_bytes)
        lookup_calls.clear()
        rec_m3b = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="recover committed completion after readmission (stale detached)",
            runner=_lookup_only,
            control_state_path=self.vps_ctrl / "control_state.json",
            resolution_receipt_path=res_file,
            now=mcr._utc_now() + dt.timedelta(hours=2),
        )
        self.assertTrue(rec_m3b["ok"])
        self.assertEqual(rec_m3b["controller_status"], "ADMITTED")
        self.assertEqual((self.auth_ctrl / "control_state.json").read_bytes(), auth_bytes_before)
        self.assertEqual(json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"], "REVOKED")

        # Subcase C: passing authoritative controller path never revokes authoritative state.
        _restore_intent(intent_path, intent_snap)
        lookup_calls.clear()
        rec_m3c = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="recover committed completion after readmission (auth path)",
            runner=_lookup_only,
            control_state_path=self.auth_ctrl / "control_state.json",
            resolution_receipt_path=res_file,
            now=mcr._utc_now() + dt.timedelta(hours=2),
        )
        self.assertTrue(rec_m3c["ok"])
        self.assertEqual((self.auth_ctrl / "control_state.json").read_bytes(), auth_bytes_before)
        self.assertEqual((self.auth_ctrl / "control_state.json.sha256").read_bytes(), auth_sha_before)

        # ---- L1: RUNBOOK.md Markdown fences close cleanly with zero trailing prose ----
        runbook_text = (Path(__file__).resolve().parents[2] / "docs" / "rollout" / "RUNBOOK.md").read_text(encoding="utf-8")
        in_fence = False
        bad_fences: list[tuple[int, str]] = []
        for lineno, line in enumerate(runbook_text.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("```"):
                if not in_fence:
                    in_fence = True
                else:
                    if stripped[3:].strip():
                        bad_fences.append((lineno, line))
                    in_fence = False
        self.assertFalse(in_fence, "unclosed fenced code block in docs/rollout/RUNBOOK.md")
        self.assertEqual(bad_fences, [], f"closing fence with trailing text in docs/rollout/RUNBOOK.md: {bad_fences}")

    def test_r23_m1_m2_l1_locked_detached_revoke_local_cleanup_retry_and_symlink_proj_dir(self) -> None:
        import contextlib
        import io
        import sqlite3
        from unittest import mock

        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r23-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            g = self.vps_ctrl / ".control_state.json.generations"
            if g.exists():
                shutil.rmtree(g)
            for sub in ("approvals", "switch-resolutions"):
                p = self.auth_ctrl / sub
                if p.exists():
                    shutil.rmtree(p)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        def _snap_intent(intent_path: Path, name: str) -> Path:
            dest = self.tmp / f"r23-intent-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(intent_path, dest / intent_path.name)
            gdir = intent_path.parent / f".{intent_path.name}.generations"
            if gdir.exists():
                shutil.copytree(gdir, dest / gdir.name)
            return dest

        def _restore_intent(intent_path: Path, snap_dir: Path) -> None:
            shutil.copy2(snap_dir / intent_path.name, intent_path)
            gdir = intent_path.parent / f".{intent_path.name}.generations"
            if gdir.exists():
                shutil.rmtree(gdir)
            src_g = snap_dir / gdir.name
            if src_g.exists():
                shutil.copytree(src_g, gdir)

        base_vps = self._hybrid_runner(host="vps-hub")
        run_dir = self.tmp / "r23"
        run_dir.mkdir(mode=0o700)

        def _crash_runner(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                raise _HardCrash("simulated crash")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_path = sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]
        intent = mcr._read_atomic_journal(intent_path, "r23-intent")
        sw_unit = intent["switch_unit"]
        grant_id = intent["grant_id"]
        agent_id = "01e043c2-daa2-4bcf-b66f-3cad14f88df5"
        res_file = run_dir / "switch-exit-resolution.json"
        mcr._atomic_write_0600(
            run_dir / f".promote-switch-{sw_unit}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(mcr._utc_now()),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        snap = _snap_auth("in-flight")
        intent_snap = _snap_intent(intent_path, "pre-replay")

        # Prepare a committed historical completion followed by readmission (ADMITTED gen 3).
        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)
        self._ingest_signed_switch_card(
            run_dir, question_card_id="qc-r23-m1", host="vps-hub", grant_id=grant_id, switch_unit=sw_unit
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
            question_card_id="qc-r23-m1", issued_by=agent_id,
            observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha, summary="testing R23 locked snapshot guard and retry",
            journal_checked=True, process_tree_checked=True,
        )
        short_live = self.prev_sha[:12]

        def _drop_after_commit(argv, *, label, **kw):
            if label == "verify promote switch target revision":
                return subprocess.CompletedProcess(argv, 0, short_live + "\n", "")
            out = base_vps(argv, label=label, **kw)
            if label.startswith("authoritative controller-complete"):
                raise _HardCrash("drop reply after commit")
            return out

        with self.assertRaises(_HardCrash):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="lost completion reply for r23",
                runner=_drop_after_commit,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub", cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )
        stale_vps_bytes = (self.vps_ctrl / "control_state.json").read_bytes()
        stale_vps_sha_bytes = (self.vps_ctrl / "control_state.json.sha256").read_bytes()
        revoked_gen = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["generation"]
        mcr.readmit_control_state(
            control_state_path=self.auth_ctrl / "control_state.json",
            pins_file=self.auth_ctrl / "pins.json",
            from_revoked_generation=revoked_gen,
            recovery_reason="readmit for r23 race test",
            admitted_hosts=["vps-hub"],
            expected_canary_run_dir=self.pins["expected_canary_run_dir"],
            repo_root=self.repo,
        )
        newer_bytes = (self.auth_ctrl / "control_state.json").read_bytes()
        newer_sha_bytes = (self.auth_ctrl / "control_state.json.sha256").read_bytes()
        mcr.revoke_switch_approval(
            control_dir=self.auth_ctrl, question_card_id="qc-r23-m1", reason="revoked post-readmit"
        )

        def _lookup_only(argv, *, label, **kw):
            if label == "authoritative controller-lookup-completion":
                return lp._run_cmd(argv, label=label, **kw)
            raise AssertionError(f"forbidden call during r23 historical recovery: {label}")

        def _forbid_all(argv, *, label, **kw):
            raise AssertionError(f"forbidden call during local_cleanup_pending retry: {label}")

        # ---- M1a: readmission refresh race right before _control_lock preserves newer gen 3 snapshot ----
        orig_lock_hook = mcr._DETACHED_REVOKE_LOCK_HOOK
        try:
            def _race_install_newer(stage: str, cs_path: Path) -> None:
                if stage == "before_lock" and cs_path == self.vps_ctrl / "control_state.json":
                    cs_path.write_bytes(newer_bytes)
                    cs_path.with_name(cs_path.name + ".sha256").write_bytes(newer_sha_bytes)

            mcr._DETACHED_REVOKE_LOCK_HOOK = _race_install_newer
            rec_race = lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r23 readmission refresh race",
                runner=_lookup_only,
                control_state_path=self.vps_ctrl / "control_state.json",
                resolution_receipt_path=res_file,
                now=mcr._utc_now() + dt.timedelta(hours=2),
            )
            self.assertTrue(rec_race["ok"])
            self.assertEqual(rec_race["state"], "reconciled_revoked")
            self.assertEqual((self.vps_ctrl / "control_state.json").read_bytes(), newer_bytes)
            self.assertEqual((self.vps_ctrl / "control_state.json.sha256").read_bytes(), newer_sha_bytes)

            # ---- M1b: controller generations directory appearing before lock refuses delegation ----
            (self.vps_ctrl / "control_state.json").write_bytes(stale_vps_bytes)
            (self.vps_ctrl / "control_state.json.sha256").write_bytes(stale_vps_sha_bytes)
            raced_gen_dir = self.vps_ctrl / ".control_state.json.generations"

            def _race_create_gen_dir(stage: str, cs_path: Path) -> None:
                if stage == "before_lock" and cs_path == self.vps_ctrl / "control_state.json":
                    raced_gen_dir.mkdir(mode=0o700, exist_ok=True)

            mcr._DETACHED_REVOKE_LOCK_HOOK = _race_create_gen_dir
            with self.assertRaisesRegex(ValueError, "generation-journaled controller directory"):
                mcr.revoke_detached_control_state_snapshot(
                    control_state_path=self.vps_ctrl / "control_state.json",
                    host="vps-hub",
                    reason="must refuse delegation on detached_only",
                    rollout_id=self.rollout_id,
                    detached_only=True,
                    authoritative_control_dir=self.auth_ctrl,
                    expect_rollout_id=self.rollout_id,
                    max_generation=intent["controller_generation"],
                )
            self.assertEqual((self.vps_ctrl / "control_state.json").read_bytes(), stale_vps_bytes)
            shutil.rmtree(raced_gen_dir)
        finally:
            mcr._DETACHED_REVOKE_LOCK_HOOK = orig_lock_hook

        # ---- M2a: historical recovery first-attempt local failure -> local_cleanup_pending -> zero-probe retry ----
        _restore_intent(intent_path, intent_snap)
        (self.vps_ctrl / "control_state.json").write_bytes(stale_vps_bytes)
        (self.vps_ctrl / "control_state.json.sha256").write_bytes(stale_vps_sha_bytes)
        with mock.patch.object(
            mcr, "revoke_detached_control_state_snapshot",
            side_effect=OSError("transient local disk error"),
        ):
            with self.assertRaisesRegex(RuntimeError, "transient local disk error"):
                lp.reconcile_consume_intent_file(
                    intent_path, controller_cmd=self.controller_cmd,
                    reason="r23 m2a transient local failure",
                    runner=_lookup_only,
                    control_state_path=self.vps_ctrl / "control_state.json",
                    resolution_receipt_path=res_file,
                    now=mcr._utc_now() + dt.timedelta(hours=2),
                )
        cp_intent = mcr._read_atomic_journal(intent_path, "r23-m2a-checkpoint")
        self.assertEqual(cp_intent["state"], "local_cleanup_pending")
        self.assertEqual(cp_intent["switch_exit_resolution"]["live_observed_revision"], short_live)
        self.assertEqual((self.vps_ctrl / "control_state.json").read_bytes(), stale_vps_bytes)

        rec_retry = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="r23 m2a retry finishes local cleanup",
            runner=_forbid_all,
            control_state_path=self.vps_ctrl / "control_state.json",
            resolution_receipt_path=res_file,
            now=mcr._utc_now() + dt.timedelta(hours=2),
        )
        self.assertTrue(rec_retry["ok"])
        self.assertEqual(rec_retry["state"], "reconciled_revoked")
        self.assertEqual(rec_retry["switch_exit_resolution"]["live_observed_revision"], short_live)
        self.assertEqual(json.loads((self.vps_ctrl / "control_state.json").read_text(encoding="utf-8"))["status"], "REVOKED")
        with self.assertRaisesRegex(ValueError, "terminal state 'reconciled_revoked'"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r23 m2a third attempt refused",
                runner=_forbid_all,
                control_state_path=self.vps_ctrl / "control_state.json",
                resolution_receipt_path=res_file,
            )

        # ---- M2b: Path B normal failure reconciliation local failure -> local_cleanup_pending -> zero-probe retry ----
        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)
        self._ingest_signed_switch_card(
            run_dir, question_card_id="qc-r23-m2b", host="vps-hub", grant_id=grant_id, switch_unit=sw_unit
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
            question_card_id="qc-r23-m2b", issued_by=agent_id,
            observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha, summary="testing R23 Path B local cleanup retry",
            journal_checked=True, process_tree_checked=True,
        )
        with mock.patch.object(
            mcr, "revoke_detached_control_state_snapshot",
            side_effect=OSError("path b disk full"),
        ):
            with self.assertRaisesRegex(RuntimeError, "path b disk full"):
                lp.reconcile_consume_intent_file(
                    intent_path, controller_cmd=self.controller_cmd,
                    reason="r23 m2b transient local failure",
                    runner=base_vps,
                    control_state_path=self.vps_ctrl / "control_state.json",
                    hostname_fn=lambda: "vps-hub",
                    cgroup_probe=lambda _cg: {"status": "absent"},
                    resolution_receipt_path=res_file,
                )
        self.assertEqual(mcr._read_atomic_journal(intent_path, "r23-m2b-cp")["state"], "local_cleanup_pending")
        # Install newer gen 3 snapshot before retry -> zero-probe retry preserves newer snapshot & commits terminal state.
        (self.vps_ctrl / "control_state.json").write_bytes(newer_bytes)
        (self.vps_ctrl / "control_state.json.sha256").write_bytes(newer_sha_bytes)
        rec_m2b = lp.reconcile_consume_intent_file(
            intent_path, controller_cmd=self.controller_cmd,
            reason="r23 m2b retry after newer snapshot installed",
            runner=_forbid_all,
            control_state_path=self.vps_ctrl / "control_state.json",
            resolution_receipt_path=res_file,
        )
        self.assertTrue(rec_m2b["ok"])
        self.assertEqual(rec_m2b["state"], "reconciled_revoked")
        self.assertEqual((self.vps_ctrl / "control_state.json").read_bytes(), newer_bytes)
        self.assertEqual((self.vps_ctrl / "control_state.json.sha256").read_bytes(), newer_sha_bytes)

        # ---- L1: preferred and fallback Claude project-dir symlinks fail closed ----
        paseo_home_l1 = self.tmp / "r23-paseo-l1"
        paseo_home_l1.mkdir(mode=0o700)
        (paseo_home_l1 / "server-id").write_text("srv_Tx7RCZhoP1fs\n", encoding="utf-8")
        claude_cfg_l1 = self.tmp / "r23-claude-l1"
        projects_l1 = claude_cfg_l1 / "projects"
        projects_l1.mkdir(parents=True, mode=0o700)
        outside_dir = self.tmp / "r23-outside-projects"
        outside_dir.mkdir(mode=0o700)
        claude_sid_l1 = "b4580917-8480-4867-8448-3d8ee9c34edb"
        agent_cwd_l1 = str(self.repo)
        agents_l1 = paseo_home_l1 / "agents" / "Users-test-l1"
        agents_l1.mkdir(parents=True, mode=0o700)
        (agents_l1 / f"{agent_id}.json").write_text(json.dumps({
            "id": agent_id,
            "provider": "claude",
            "cwd": agent_cwd_l1,
            "runtimeInfo": {"provider": "claude", "sessionId": claude_sid_l1},
            "persistence": {"provider": "claude", "sessionId": claude_sid_l1, "metadata": {"cwd": agent_cwd_l1}},
        }), encoding="utf-8")
        (outside_dir / f"{claude_sid_l1}.jsonl").write_text("{}\n", encoding="utf-8")
        pref_link = projects_l1 / mcr._claude_project_dir_encode(agent_cwd_l1)
        pref_link.symlink_to(outside_dir)

        scope_l1 = (
            f"host=vps-hub expected_server_id=srv_N-kMZYxz7uv1 rollout_id={self.rollout_id} "
            f"grant_id={grant_id} switch_unit={sw_unit} "
            f"observed_fence_state=exited_nonzero disposition=unsubmitted_pre_launch_refusal "
            f"observed_revision={self.prev_sha}"
        )
        q_l1 = f"Authorize switch-exit resolution? {scope_l1}"
        opt_l1 = f"APPROVE switch_exit_resolution {scope_l1}"
        db_l1 = paseo_home_l1 / "paseo.db"
        conn = sqlite3.connect(str(db_l1))
        try:
            conn.executescript(
                """
                CREATE TABLE timeline_scopes (id INTEGER PRIMARY KEY, agent_id TEXT NOT NULL, subagent_id TEXT);
                CREATE TABLE timeline_rows (
                  scope_id INTEGER NOT NULL REFERENCES timeline_scopes (id),
                  seq_start INTEGER NOT NULL, seq_end INTEGER NOT NULL,
                  retired_by INTEGER, item_type TEXT NOT NULL, row TEXT NOT NULL,
                  PRIMARY KEY (scope_id, seq_start)
                );
                """
            )
            conn.execute("INSERT INTO timeline_scopes (id, agent_id, subagent_id) VALUES (1, ?, NULL)", (agent_id,))
            conn.execute(
                "INSERT INTO timeline_rows (scope_id, seq_start, seq_end, retired_by, item_type, row) VALUES (1, 1, 2, NULL, 'tool_call', ?)",
                (json.dumps({
                    "item": {
                        "type": "tool_call", "callId": "qc-l1-sym", "name": "AskUserQuestion",
                        "detail": {"type": "plain_text", "label": q_l1, "text": f"{q_l1}\n{opt_l1}"},
                        "status": "completed", "error": None,
                    },
                    "timestamp": mcr._format_utc(mcr._utc_now()),
                    "provider": "claude",
                }),),
            )
            conn.commit()
        finally:
            conn.close()

        ev_l1 = run_dir / "l1-sym.json"
        with self.assertRaisesRegex(ValueError, "project dir must not be a symlink"):
            mcr.export_switch_approval_event(
                paseo_home=paseo_home_l1, agent_id=agent_id, question_card_id="qc-l1-sym",
                out_path=ev_l1, claude_config_dir=claude_cfg_l1,
            )

        pref_link.unlink()
        (projects_l1 / "other-symlink-project").symlink_to(outside_dir)
        with self.assertRaisesRegex(ValueError, "expected exactly 1 Claude transcript .* found 0"):
            mcr.export_switch_approval_event(
                paseo_home=paseo_home_l1, agent_id=agent_id, question_card_id="qc-l1-sym",
                out_path=ev_l1, claude_config_dir=claude_cfg_l1,
            )

    def test_r24_m1_m2_m3_locked_install_orderings_pending_path_binding_and_torn_pair_recovery(self) -> None:
        import threading
        from unittest import mock

        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r24-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            g = self.vps_ctrl / ".control_state.json.generations"
            if g.exists():
                shutil.rmtree(g)
            wi = mcr._detached_write_intent_path(self.vps_ctrl / "control_state.json")
            if wi.exists():
                wi.unlink()
            for sub in ("approvals", "switch-resolutions"):
                p = self.auth_ctrl / sub
                if p.exists():
                    shutil.rmtree(p)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        def _snap_intent(intent_path: Path, name: str) -> Path:
            dest = self.tmp / f"r24-intent-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(intent_path, dest / intent_path.name)
            gdir = intent_path.parent / f".{intent_path.name}.generations"
            if gdir.exists():
                shutil.copytree(gdir, dest / gdir.name)
            return dest

        def _restore_intent(intent_path: Path, snap_dir: Path) -> None:
            shutil.copy2(snap_dir / intent_path.name, intent_path)
            gdir = intent_path.parent / f".{intent_path.name}.generations"
            if gdir.exists():
                shutil.rmtree(gdir)
            src_g = snap_dir / gdir.name
            if src_g.exists():
                shutil.copytree(src_g, gdir)

        base_vps = self._hybrid_runner(host="vps-hub")
        run_dir = self.tmp / "r24"
        run_dir.mkdir(mode=0o700)

        def _crash_runner(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                raise _HardCrash("simulated crash")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_path = sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]
        intent = mcr._read_atomic_journal(intent_path, "r24-intent")
        sw_unit = intent["switch_unit"]
        grant_id = intent["grant_id"]
        agent_id = "01e043c2-daa2-4bcf-b66f-3cad14f88df5"
        res_file = run_dir / "switch-exit-resolution.json"
        mcr._atomic_write_0600(
            run_dir / f".promote-switch-{sw_unit}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(mcr._utc_now()),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        snap = _snap_auth("in-flight")
        intent_snap = _snap_intent(intent_path, "pre-replay")
        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)

        self._ingest_signed_switch_card(
            run_dir, question_card_id="qc-r24", host="vps-hub", grant_id=grant_id, switch_unit=sw_unit
        )
        mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
            question_card_id="qc-r24", issued_by=agent_id,
            observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha, summary="testing R24 locked install, path binding, and torn pair recovery",
            journal_checked=True, process_tree_checked=True,
        )
        short_live = self.prev_sha[:12]

        def _drop_after_commit(argv, *, label, **kw):
            if label == "verify promote switch target revision":
                return subprocess.CompletedProcess(argv, 0, short_live + "\n", "")
            out = base_vps(argv, label=label, **kw)
            if label.startswith("authoritative controller-complete"):
                raise _HardCrash("drop reply after commit")
            return out

        with self.assertRaises(_HardCrash):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="lost completion reply for r24",
                runner=_drop_after_commit,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub", cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )
        stale_bytes = (self.vps_ctrl / "control_state.json").read_bytes()
        stale_sha_bytes = (self.vps_ctrl / "control_state.json.sha256").read_bytes()
        revoked_gen = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["generation"]
        mcr.readmit_control_state(
            control_state_path=self.auth_ctrl / "control_state.json",
            pins_file=self.auth_ctrl / "pins.json",
            from_revoked_generation=revoked_gen,
            recovery_reason="readmit for r24 tests",
            admitted_hosts=["vps-hub"],
            expected_canary_run_dir=self.pins["expected_canary_run_dir"],
            repo_root=self.repo,
        )
        incoming_gen3 = run_dir / "incoming-control_state.json"
        incoming_gen3_sha = incoming_gen3.with_name(incoming_gen3.name + ".sha256")
        gen3_bytes = (self.auth_ctrl / "control_state.json").read_bytes()
        gen3_digest = mcr._sha256_bytes(gen3_bytes)
        mcr._atomic_write_0600(incoming_gen3, gen3_bytes)
        mcr._atomic_write_0600(incoming_gen3_sha, f"{gen3_digest}  {incoming_gen3.name}\n".encode("utf-8"))
        gen3_obj = json.loads(gen3_bytes.decode("utf-8"))
        gen3_num = gen3_obj["generation"]
        mcr.revoke_switch_approval(
            control_dir=self.auth_ctrl, question_card_id="qc-r24", reason="revoked post-readmit"
        )

        def _lookup_only(argv, *, label, **kw):
            if label == "authoritative controller-lookup-completion":
                return lp._run_cmd(argv, label=label, **kw)
            raise AssertionError(f"forbidden call during historical recovery: {label}")

        def _forbid_all(argv, *, label, **kw):
            raise AssertionError(f"forbidden call during local_cleanup_pending retry: {label}")

        # ---- M1: install-detached-control-state validation negatives ----
        dest_cs = self.vps_ctrl / "control_state.json"
        dest_sha = dest_cs.with_name(dest_cs.name + ".sha256")
        with self.assertRaisesRegex(ValueError, "generation-journaled controller directory"):
            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=self.auth_ctrl / "control_state.json",
                expect_rollout_id=self.rollout_id,
            )
        bad_src = run_dir / "bad-incoming.json"
        bad_src_sha = bad_src.with_name(bad_src.name + ".sha256")
        mcr._atomic_write_0600(bad_src, gen3_bytes)
        mcr._atomic_write_0600(bad_src_sha, f"{'0' * 64}  {bad_src.name}\n".encode("utf-8"))
        with self.assertRaises(ValueError):
            mcr.install_detached_control_state_snapshot(
                source_path=bad_src, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
            )
        # Install gen 3, then refuse older gen 1 downgrade.
        mcr.install_detached_control_state_snapshot(
            source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
        )
        old_src = run_dir / "old-incoming.json"
        old_src_sha = old_src.with_name(old_src.name + ".sha256")
        mcr._atomic_write_0600(old_src, stale_bytes)
        mcr._atomic_write_0600(old_src_sha, f"{mcr._sha256_bytes(stale_bytes)}  {old_src.name}\n".encode("utf-8"))
        with self.assertRaisesRegex(ValueError, "older detached snapshot generation"):
            mcr.install_detached_control_state_snapshot(
                source_path=old_src, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
            )
        # Refuse same-generation ADMITTED over REVOKED.
        same_rev = {**gen3_obj, "status": "REVOKED", "revoked": True}
        rev_src = run_dir / "same-rev.json"
        rev_bytes = mcr._canonical_json_bytes(same_rev)
        mcr._atomic_write_0600(rev_src, rev_bytes)
        mcr._atomic_write_0600(rev_src.with_name(rev_src.name + ".sha256"), f"{mcr._sha256_bytes(rev_bytes)}  {rev_src.name}\n".encode("utf-8"))
        mcr.install_detached_control_state_snapshot(
            source_path=rev_src, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
        )
        with self.assertRaisesRegex(ValueError, "REVOKED detached snapshot"):
            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
            )

        orig_rev_hook = mcr._DETACHED_REVOKE_LOCK_HOOK
        orig_inst_hook = mcr._DETACHED_INSTALL_LOCK_HOOK
        try:
            # ---- M1 Ordering 1: Revoke holds lock first; Install waits on lock and lands gen 3 second ----
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(stale_sha_bytes)
            t1_inside = threading.Event()
            t1_release = threading.Event()
            t2_before = threading.Event()
            t2_inside = threading.Event()
            errs1: list[BaseException] = []

            def _rev_hook_1(stage: str, p: Path) -> None:
                if stage == "inside_lock_after_read" and p == dest_cs:
                    t1_inside.set()
                    t1_release.wait(timeout=5.0)

            def _inst_hook_1(stage: str, p: Path) -> None:
                if p == dest_cs and stage == "before_lock":
                    t2_before.set()
                elif p == dest_cs and stage == "inside_lock":
                    t2_inside.set()

            mcr._DETACHED_REVOKE_LOCK_HOOK = _rev_hook_1
            mcr._DETACHED_INSTALL_LOCK_HOOK = _inst_hook_1

            def _run_rev_1() -> None:
                try:
                    mcr.revoke_detached_control_state_snapshot(
                        control_state_path=dest_cs, host="vps-hub", reason="ordering 1 revoke",
                        rollout_id=self.rollout_id, detached_only=True,
                        authoritative_control_dir=self.auth_ctrl,
                        expect_rollout_id=self.rollout_id, max_generation=intent["controller_generation"],
                    )
                except BaseException as exc:
                    errs1.append(exc)

            def _run_inst_1() -> None:
                try:
                    mcr.install_detached_control_state_snapshot(
                        source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
                    )
                except BaseException as exc:
                    errs1.append(exc)

            th1 = threading.Thread(target=_run_rev_1)
            th2 = threading.Thread(target=_run_inst_1)
            th1.start()
            self.assertTrue(t1_inside.wait(timeout=5.0))
            th2.start()
            self.assertTrue(t2_before.wait(timeout=5.0))
            self.assertFalse(t2_inside.wait(timeout=0.05))
            self.assertTrue(th2.is_alive())
            t1_release.set()
            th1.join(timeout=5.0)
            th2.join(timeout=5.0)
            self.assertEqual(errs1, [])
            final1, sha1 = mcr._read_regular_json(dest_cs, "ord1 final")
            mcr._verify_mandatory_sidecar(dest_cs, sha1, "ord1 final")
            self.assertEqual(final1["status"], "ADMITTED")
            self.assertEqual(final1["generation"], gen3_num)

            # ---- M1 Ordering 2: Install holds lock first; Revoke waits on lock and skips gen 3 second ----
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(stale_sha_bytes)
            _restore_intent(intent_path, intent_snap)
            o2_t1_inside = threading.Event()
            o2_t1_release = threading.Event()
            o2_t2_before = threading.Event()
            o2_t2_inside = threading.Event()
            errs2: list[BaseException] = []

            def _inst_hook_2(stage: str, p: Path) -> None:
                if stage == "inside_lock" and p == dest_cs:
                    o2_t1_inside.set()
                    o2_t1_release.wait(timeout=5.0)

            def _rev_hook_2(stage: str, p: Path) -> None:
                if p == dest_cs and stage == "before_lock":
                    o2_t2_before.set()
                elif p == dest_cs and stage == "inside_lock_after_read":
                    o2_t2_inside.set()

            mcr._DETACHED_INSTALL_LOCK_HOOK = _inst_hook_2
            mcr._DETACHED_REVOKE_LOCK_HOOK = _rev_hook_2

            def _run_inst_2() -> None:
                try:
                    mcr.install_detached_control_state_snapshot(
                        source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
                    )
                except BaseException as exc:
                    errs2.append(exc)

            def _run_rev_2() -> None:
                try:
                    lp.reconcile_consume_intent_file(
                        intent_path, controller_cmd=self.controller_cmd,
                        reason="ordering 2 revoke", runner=_lookup_only,
                        control_state_path=dest_cs, resolution_receipt_path=res_file,
                        now=mcr._utc_now() + dt.timedelta(hours=2),
                    )
                except BaseException as exc:
                    errs2.append(exc)

            th1 = threading.Thread(target=_run_inst_2)
            th2 = threading.Thread(target=_run_rev_2)
            th1.start()
            self.assertTrue(o2_t1_inside.wait(timeout=5.0))
            th2.start()
            self.assertTrue(o2_t2_before.wait(timeout=5.0))
            self.assertFalse(o2_t2_inside.wait(timeout=0.05))
            self.assertTrue(th2.is_alive())
            o2_t1_release.set()
            th1.join(timeout=5.0)
            th2.join(timeout=5.0)
            self.assertEqual(errs2, [])
            final2, sha2 = mcr._read_regular_json(dest_cs, "ord2 final")
            mcr._verify_mandatory_sidecar(dest_cs, sha2, "ord2 final")
            self.assertEqual(final2["status"], "ADMITTED")
            self.assertEqual(final2["generation"], gen3_num)
            self.assertEqual(dest_cs.read_bytes(), gen3_bytes)

            # ---- M2: local_cleanup_pending binds exact local_cleanup_control_state_path ----
            mcr._DETACHED_INSTALL_LOCK_HOOK = None
            mcr._DETACHED_REVOKE_LOCK_HOOK = None
            _restore_intent(intent_path, intent_snap)
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(stale_sha_bytes)
            with mock.patch.object(
                mcr, "revoke_detached_control_state_snapshot",
                side_effect=OSError("r24 m2 transient error"),
            ):
                with self.assertRaisesRegex(RuntimeError, "r24 m2 transient error"):
                    lp.reconcile_consume_intent_file(
                        intent_path, controller_cmd=self.controller_cmd,
                        reason="r24 m2 first fail", runner=_lookup_only,
                        control_state_path=dest_cs, resolution_receipt_path=res_file,
                        now=mcr._utc_now() + dt.timedelta(hours=2),
                    )
            cp = mcr._read_atomic_journal(intent_path, "r24-m2-cp")
            self.assertEqual(cp["state"], "local_cleanup_pending")
            self.assertEqual(cp["local_cleanup_control_state_path"], str(dest_cs.resolve()))

            # Omitted --control-state rejected.
            with self.assertRaisesRegex(ValueError, "requires --control-state"):
                lp.reconcile_consume_intent_file(
                    intent_path, controller_cmd=self.controller_cmd,
                    reason="r24 m2 omitted path", runner=_forbid_all,
                    control_state_path=None, resolution_receipt_path=res_file,
                )
            self.assertEqual(mcr._read_atomic_journal(intent_path, "r24-m2-still1")["state"], "local_cleanup_pending")
            self.assertEqual(dest_cs.read_bytes(), stale_bytes)

            # Different --control-state rejected.
            other_dir = self.tmp / "r24-other-ctrl"
            other_dir.mkdir(mode=0o700)
            other_cs = other_dir / "control_state.json"
            other_cs.write_bytes(stale_bytes)
            other_cs.with_name(other_cs.name + ".sha256").write_bytes(stale_sha_bytes)
            with self.assertRaisesRegex(ValueError, "disagrees with local_cleanup_pending target"):
                lp.reconcile_consume_intent_file(
                    intent_path, controller_cmd=self.controller_cmd,
                    reason="r24 m2 wrong path", runner=_forbid_all,
                    control_state_path=other_cs, resolution_receipt_path=res_file,
                )
            self.assertEqual(mcr._read_atomic_journal(intent_path, "r24-m2-still2")["state"], "local_cleanup_pending")
            self.assertEqual(dest_cs.read_bytes(), stale_bytes)
            self.assertEqual(other_cs.read_bytes(), stale_bytes)

            # Exact original path succeeds with zero controller/target calls.
            rec_m2 = lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r24 m2 exact path retry", runner=_forbid_all,
                control_state_path=dest_cs, resolution_receipt_path=res_file,
            )
            self.assertTrue(rec_m2["ok"])
            self.assertEqual(rec_m2["state"], "reconciled_revoked")
            self.assertEqual(json.loads(dest_cs.read_text(encoding="utf-8"))["status"], "REVOKED")

            # No-snapshot path (control_state_path=None from initial switch_pending) still works cleanly.
            _restore_intent(intent_path, intent_snap)
            rec_nosnap = lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r24 m2 no snapshot path", runner=_lookup_only,
                control_state_path=None, resolution_receipt_path=res_file,
                now=mcr._utc_now() + dt.timedelta(hours=2),
            )
            self.assertTrue(rec_nosnap["ok"])
            self.assertEqual(rec_nosnap["state"], "reconciled_revoked")

            # ---- M3a: interrupted revoke between JSON and .sha256 repairs cleanly on retry ----
            _restore_intent(intent_path, intent_snap)
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(stale_sha_bytes)

            def _crash_rev_torn(stage: str, p: Path) -> None:
                if stage == "after_json_before_sha" and p == dest_cs:
                    raise _HardCrash("simulated crash between JSON and sha256 on revoke")

            mcr._DETACHED_REVOKE_LOCK_HOOK = _crash_rev_torn
            with self.assertRaises(_HardCrash):
                lp.reconcile_consume_intent_file(
                    intent_path, controller_cmd=self.controller_cmd,
                    reason="r24 m3a crash mid-revoke", runner=_lookup_only,
                    control_state_path=dest_cs, resolution_receipt_path=res_file,
                    now=mcr._utc_now() + dt.timedelta(hours=2),
                )
            mcr._DETACHED_REVOKE_LOCK_HOOK = None
            self.assertTrue(mcr._detached_write_intent_path(dest_cs).is_file())
            self.assertEqual(mcr._read_atomic_journal(intent_path, "r24-m3a-cp")["state"], "local_cleanup_pending")
            self.assertEqual(dest_sha.read_bytes(), stale_sha_bytes)
            self.assertEqual(json.loads(dest_cs.read_text(encoding="utf-8"))["status"], "REVOKED")

            rec_m3a = lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r24 m3a repair torn revoke pair", runner=_forbid_all,
                control_state_path=dest_cs, resolution_receipt_path=res_file,
            )
            self.assertTrue(rec_m3a["ok"])
            self.assertEqual(rec_m3a["state"], "reconciled_revoked")
            self.assertFalse(mcr._detached_write_intent_path(dest_cs).exists())
            repaired_rev, repaired_rev_sha = mcr._read_regular_json(dest_cs, "m3a repaired")
            mcr._verify_mandatory_sidecar(dest_cs, repaired_rev_sha, "m3a repaired")
            self.assertEqual(repaired_rev["status"], "REVOKED")

            # ---- M3b: interrupted install between JSON and .sha256 repairs & preserves newer gen 3 ----
            _restore_intent(intent_path, intent_snap)
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(stale_sha_bytes)

            def _crash_inst_torn(stage: str, p: Path) -> None:
                if stage == "after_json_before_sha" and p == dest_cs:
                    raise _HardCrash("simulated crash between JSON and sha256 on install")

            mcr._DETACHED_INSTALL_LOCK_HOOK = _crash_inst_torn
            with self.assertRaises(_HardCrash):
                mcr.install_detached_control_state_snapshot(
                    source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
                )
            mcr._DETACHED_INSTALL_LOCK_HOOK = None
            self.assertTrue(mcr._detached_write_intent_path(dest_cs).is_file())
            self.assertEqual(dest_sha.read_bytes(), stale_sha_bytes)

            rec_m3b = lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r24 m3b repair torn install and preserve gen3", runner=_lookup_only,
                control_state_path=dest_cs, resolution_receipt_path=res_file,
                now=mcr._utc_now() + dt.timedelta(hours=2),
            )
            self.assertTrue(rec_m3b["ok"])
            self.assertEqual(rec_m3b["state"], "reconciled_revoked")
            self.assertFalse(mcr._detached_write_intent_path(dest_cs).exists())
            repaired_inst, repaired_inst_sha = mcr._read_regular_json(dest_cs, "m3b repaired")
            mcr._verify_mandatory_sidecar(dest_cs, repaired_inst_sha, "m3b repaired")
            self.assertEqual(repaired_inst["status"], "ADMITTED")
            self.assertEqual(repaired_inst["generation"], gen3_num)

            # ---- M3c: unmanaged corrupt pair (no write-intent marker) stays pending until refreshed ----
            _restore_intent(intent_path, intent_snap)
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(f"{'e' * 64}  {dest_cs.name}\n".encode("utf-8"))
            with self.assertRaisesRegex(RuntimeError, "install-detached-control-state"):
                lp.reconcile_consume_intent_file(
                    intent_path, controller_cmd=self.controller_cmd,
                    reason="r24 m3c unmanaged corrupt pair", runner=_lookup_only,
                    control_state_path=dest_cs, resolution_receipt_path=res_file,
                    now=mcr._utc_now() + dt.timedelta(hours=2),
                )
            self.assertEqual(mcr._read_atomic_journal(intent_path, "r24-m3c-cp")["state"], "local_cleanup_pending")
            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
            )
            rec_m3c = lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r24 m3c retry after refresh", runner=_forbid_all,
                control_state_path=dest_cs, resolution_receipt_path=res_file,
            )
            self.assertTrue(rec_m3c["ok"])
            self.assertEqual(rec_m3c["state"], "reconciled_revoked")
            self.assertEqual(dest_cs.read_bytes(), gen3_bytes)
        finally:
            mcr._DETACHED_REVOKE_LOCK_HOOK = orig_rev_hook
            mcr._DETACHED_INSTALL_LOCK_HOOK = orig_inst_hook

    def test_r25_m1_m2_corrupt_baseline_marker_interrupt_and_r23_pending_migration(self) -> None:
        import contextlib
        import io
        from unittest import mock

        class _HardCrash(BaseException):
            pass

        def _snap_auth(name: str) -> Path:
            dest = self.tmp / f"r25-snap-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(self.auth_ctrl / "control_state.json", dest / "control_state.json")
            shutil.copy2(self.auth_ctrl / "control_state.json.sha256", dest / "control_state.json.sha256")
            if (self.auth_ctrl / ".control_state.json.generations").exists():
                shutil.copytree(
                    self.auth_ctrl / ".control_state.json.generations",
                    dest / ".control_state.json.generations",
                )
            return dest

        def _reset_state(snap: Path) -> None:
            shutil.copy2(snap / "control_state.json", self.auth_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.auth_ctrl / "control_state.json.sha256")
            gen_dst = self.auth_ctrl / ".control_state.json.generations"
            if gen_dst.exists():
                shutil.rmtree(gen_dst)
            if (snap / ".control_state.json.generations").exists():
                shutil.copytree(snap / ".control_state.json.generations", gen_dst)
            shutil.copy2(snap / "control_state.json", self.vps_ctrl / "control_state.json")
            shutil.copy2(snap / "control_state.json.sha256", self.vps_ctrl / "control_state.json.sha256")
            g = self.vps_ctrl / ".control_state.json.generations"
            if g.exists():
                shutil.rmtree(g)
            wi = mcr._detached_write_intent_path(self.vps_ctrl / "control_state.json")
            if wi.exists():
                wi.unlink()
            for sub in ("approvals", "switch-resolutions"):
                p = self.auth_ctrl / sub
                if p.exists():
                    shutil.rmtree(p)
            subprocess.run(
                ["git", "-C", str(self.deploy_repo), "push", "--force", "-q", str(self.bare_vps), f"{self.prev_sha}:refs/heads/deploy-vps-hub"],
                check=True,
            )

        def _snap_intent(intent_path: Path, name: str) -> Path:
            dest = self.tmp / f"r25-intent-{name}"
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            shutil.copy2(intent_path, dest / intent_path.name)
            gdir = intent_path.parent / f".{intent_path.name}.generations"
            if gdir.exists():
                shutil.copytree(gdir, dest / gdir.name)
            return dest

        def _restore_intent(intent_path: Path, snap_dir: Path) -> None:
            shutil.copy2(snap_dir / intent_path.name, intent_path)
            gdir = intent_path.parent / f".{intent_path.name}.generations"
            if gdir.exists():
                shutil.rmtree(gdir)
            src_g = snap_dir / gdir.name
            if src_g.exists():
                shutil.copytree(src_g, gdir)

        base_vps = self._hybrid_runner(host="vps-hub")
        run_dir = self.tmp / "r25"
        run_dir.mkdir(mode=0o700)

        def _crash_runner(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                raise _HardCrash("simulated crash")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_path = sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]
        intent = mcr._read_atomic_journal(intent_path, "r25-intent")
        sw_unit = intent["switch_unit"]
        grant_id = intent["grant_id"]
        agent_id = "01e043c2-daa2-4bcf-b66f-3cad14f88df5"
        res_file = run_dir / "switch-exit-resolution.json"
        mcr._atomic_write_0600(
            run_dir / f".promote-switch-{sw_unit}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(mcr._utc_now()),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        snap = _snap_auth("in-flight")
        intent_snap = _snap_intent(intent_path, "pre-replay")
        _reset_state(snap)
        _restore_intent(intent_path, intent_snap)

        dec = self._ingest_signed_switch_card(
            run_dir, question_card_id="qc-r25", host="vps-hub", grant_id=grant_id, switch_unit=sw_unit
        )
        issued = mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
            question_card_id="qc-r25", issued_by=agent_id,
            observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha, summary="testing R25 corrupt baseline marker and R23 migration",
            journal_checked=True, process_tree_checked=True,
        )
        short_live = self.prev_sha[:12]

        def _drop_after_commit(argv, *, label, **kw):
            if label == "verify promote switch target revision":
                return subprocess.CompletedProcess(argv, 0, short_live + "\n", "")
            out = base_vps(argv, label=label, **kw)
            if label.startswith("authoritative controller-complete"):
                raise _HardCrash("drop reply after commit")
            return out

        with self.assertRaises(_HardCrash):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="lost completion reply for r25",
                runner=_drop_after_commit,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub", cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )
        stale_bytes = (self.vps_ctrl / "control_state.json").read_bytes()
        stale_sha_bytes = (self.vps_ctrl / "control_state.json.sha256").read_bytes()
        corrupt_sha_bytes = f"{'e' * 64}  control_state.json\n".encode("utf-8")
        revoked_gen = json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["generation"]
        mcr.readmit_control_state(
            control_state_path=self.auth_ctrl / "control_state.json",
            pins_file=self.auth_ctrl / "pins.json",
            from_revoked_generation=revoked_gen,
            recovery_reason="readmit for r25 tests",
            admitted_hosts=["vps-hub"],
            expected_canary_run_dir=self.pins["expected_canary_run_dir"],
            repo_root=self.repo,
        )
        incoming_gen3 = run_dir / "incoming-gen3.json"
        gen3_bytes = (self.auth_ctrl / "control_state.json").read_bytes()
        gen3_digest = mcr._sha256_bytes(gen3_bytes)
        gen3_obj = json.loads(gen3_bytes.decode("utf-8"))
        gen3_num = gen3_obj["generation"]
        mcr._atomic_write_0600(incoming_gen3, gen3_bytes)
        mcr._atomic_write_0600(incoming_gen3.with_name(incoming_gen3.name + ".sha256"), f"{gen3_digest}  {incoming_gen3.name}\n".encode("utf-8"))
        diff_gen3 = run_dir / "diff-gen3.json"
        diff_bytes = mcr._canonical_json_bytes({**gen3_obj, "recovery_reason": "different readmit snapshot"})
        mcr._atomic_write_0600(diff_gen3, diff_bytes)
        mcr._atomic_write_0600(diff_gen3.with_name(diff_gen3.name + ".sha256"), f"{mcr._sha256_bytes(diff_bytes)}  {diff_gen3.name}\n".encode("utf-8"))
        mcr.revoke_switch_approval(
            control_dir=self.auth_ctrl, question_card_id="qc-r25", reason="revoked post-readmit"
        )

        def _lookup_only(argv, *, label, **kw):
            if label == "authoritative controller-lookup-completion":
                return lp._run_cmd(argv, label=label, **kw)
            raise AssertionError(f"forbidden call during historical recovery: {label}")

        def _forbid_all(argv, *, label, **kw):
            raise AssertionError(f"forbidden call during local_cleanup_pending retry: {label}")

        dest_cs = self.vps_ctrl / "control_state.json"
        dest_sha = dest_cs.with_name(dest_cs.name + ".sha256")
        wi_path = mcr._detached_write_intent_path(dest_cs)
        orig_inst_hook = mcr._DETACHED_INSTALL_LOCK_HOOK
        try:
            def _crash_after_intent(stage: str, p: Path) -> None:
                if stage == "after_intent_before_json" and p == dest_cs:
                    raise _HardCrash("simulated crash after marker before JSON")

            # ---- M1a: R25 marker interrupted before JSON over unmanaged corrupt pair retries cleanly ----
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(corrupt_sha_bytes)
            if wi_path.exists():
                wi_path.unlink()
            mcr._DETACHED_INSTALL_LOCK_HOOK = _crash_after_intent
            with self.assertRaises(_HardCrash):
                mcr.install_detached_control_state_snapshot(
                    source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
                )
            mcr._DETACHED_INSTALL_LOCK_HOOK = None
            marker = json.loads(wi_path.read_text(encoding="utf-8"))
            self.assertEqual(marker["prior_json_sha256"], mcr._sha256_bytes(stale_bytes))
            self.assertEqual(marker["prior_sidecar_sha256"], mcr._sha256_bytes(corrupt_sha_bytes))
            self.assertEqual(dest_cs.read_bytes(), stale_bytes)

            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
            )
            self.assertFalse(wi_path.exists())
            repaired_a, sha_a = mcr._read_regular_json(dest_cs, "m1a installed")
            mcr._verify_mandatory_sidecar(dest_cs, sha_a, "m1a installed")
            self.assertEqual(repaired_a["status"], "ADMITTED")
            self.assertEqual(repaired_a["generation"], gen3_num)
            rec_m1a = lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r25 m1a finish after recovered install", runner=_lookup_only,
                control_state_path=dest_cs, resolution_receipt_path=res_file,
                now=mcr._utc_now() + dt.timedelta(hours=2),
            )
            self.assertTrue(rec_m1a["ok"])
            self.assertEqual(rec_m1a["state"], "reconciled_revoked")
            self.assertEqual(dest_cs.read_bytes(), gen3_bytes)

            # ---- M1b: interrupted marker followed by revoke clears aborted marker & surfaces refresh error ----
            _restore_intent(intent_path, intent_snap)
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(corrupt_sha_bytes)
            mcr._DETACHED_INSTALL_LOCK_HOOK = _crash_after_intent
            with self.assertRaises(_HardCrash):
                mcr.install_detached_control_state_snapshot(
                    source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
                )
            mcr._DETACHED_INSTALL_LOCK_HOOK = None
            self.assertTrue(wi_path.is_file())
            with self.assertRaisesRegex(RuntimeError, "install-detached-control-state"):
                lp.reconcile_consume_intent_file(
                    intent_path, controller_cmd=self.controller_cmd,
                    reason="r25 m1b revoke after aborted install marker", runner=_lookup_only,
                    control_state_path=dest_cs, resolution_receipt_path=res_file,
                    now=mcr._utc_now() + dt.timedelta(hours=2),
                )
            self.assertFalse(wi_path.exists())

            # ---- M1c: external modification after marker publish fails closed for both writers ----
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(corrupt_sha_bytes)
            mcr._DETACHED_INSTALL_LOCK_HOOK = _crash_after_intent
            with self.assertRaises(_HardCrash):
                mcr.install_detached_control_state_snapshot(
                    source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
                )
            mcr._DETACHED_INSTALL_LOCK_HOOK = None
            dest_cs.write_bytes(stale_bytes + b"\n")
            with self.assertRaisesRegex(ValueError, "changed after aborted write intent"):
                mcr.install_detached_control_state_snapshot(
                    source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
                )
            with self.assertRaisesRegex(ValueError, "changed after aborted write intent"):
                mcr.revoke_detached_control_state_snapshot(
                    control_state_path=dest_cs, host="vps-hub", reason="must reject tampered baseline",
                    rollout_id=self.rollout_id, detached_only=True,
                    authoritative_control_dir=self.auth_ctrl, expect_rollout_id=self.rollout_id,
                    max_generation=intent["controller_generation"],
                    revoke_corrupt_only_if_revoked=True, authoritative_status="ADMITTED",
                )
            wi_path.unlink()

            # ---- M1d: legacy R24 8-key install marker resumes exact match, refuses different snapshot ----
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(corrupt_sha_bytes)
            leg_body = {
                "schema": mcr.SCHEMA,
                "kind": "detached_snapshot_write_intent",
                "op": "install",
                "target_name": dest_cs.name,
                "target_sha256": gen3_digest,
                "rollout_id": self.rollout_id,
                "generation": gen3_num,
                "status": "ADMITTED",
            }
            leg_env = {**leg_body, "record_sha256": mcr._sha256_bytes(mcr._canonical_json_bytes(leg_body))}
            mcr._atomic_write_0600(wi_path, mcr._canonical_json_bytes(leg_env))
            with self.assertRaisesRegex(ValueError, "corrupt and does not match write intent"):
                mcr.install_detached_control_state_snapshot(
                    source_path=diff_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
                )
            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
            )
            self.assertFalse(wi_path.exists())
            self.assertEqual(dest_cs.read_bytes(), gen3_bytes)
        finally:
            mcr._DETACHED_INSTALL_LOCK_HOOK = orig_inst_hook

        # ---- M2: actual R23 local_cleanup_pending checkpoint fixture (no local_cleanup_control_state_path) ----
        r23_swr = {
            "resolution_id": issued["resolution_id"],
            "question_card_id": "qc-r25",
            "authorized_by": "djbclark",
            "decision_sha256": dec["decision_sha256"],
            "switch_unit": sw_unit,
            "disposition": "unsubmitted_pre_launch_refusal",
            "observed_fence_state": "exited_nonzero",
            "approved_observed_revision": self.prev_sha,
            "live_observed_revision": short_live,
            "resolution_sha256": issued["resolution_sha256"],
        }
        r23_intent_payload = {
            k: v for k, v in intent.items() if k not in ("generation", *mcr._JOURNAL_ENVELOPE_KEYS)
        }
        r23_intent_payload.update({
            "state": "local_cleanup_pending",
            "reconciled_action": "recovered_committed_completion",
            "controller_status": "ADMITTED",
            "reconciled_generation": gen3_num,
            "switch_launched": False,
            "switch_exited": True,
            "switch_unit": sw_unit,
            "switch_exit_resolution": r23_swr,
            "reconciliation_errors": ["local detached snapshot revoke failed: disk full"],
            "updated_at": mcr._format_utc(mcr._utc_now()),
        })
        r23_intent_payload.pop("local_cleanup_control_state_path", None)
        r23_intent_path = run_dir / f"consume-intent-pre-activate-{grant_id}.r23.json"
        mcr._write_atomic_journal(r23_intent_path, r23_intent_payload)
        dest_cs.write_bytes(stale_bytes)
        dest_sha.write_bytes(stale_sha_bytes)

        # Normal replay without adoption flag rejects R23 checkpoint.
        with self.assertRaisesRegex(ValueError, "--adopt-r23-local-cleanup-target"):
            lp.reconcile_consume_intent_file(
                r23_intent_path, controller_cmd=self.controller_cmd,
                reason="r25 m2 missing adopt flag", runner=_forbid_all,
                control_state_path=dest_cs, resolution_receipt_path=res_file,
            )
        # Adoption without --control-state rejects.
        with self.assertRaisesRegex(ValueError, "requires explicit --control-state"):
            lp.reconcile_consume_intent_file(
                r23_intent_path, controller_cmd=self.controller_cmd,
                reason="r25 m2 adopt without path", runner=_forbid_all,
                control_state_path=None, resolution_receipt_path=res_file,
                adopt_r23_local_cleanup_target=True,
            )
        # Adoption on non-local_cleanup_pending rejects.
        _restore_intent(intent_path, intent_snap)
        with self.assertRaisesRegex(ValueError, "only valid for state 'local_cleanup_pending'"):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r25 m2 adopt wrong state", runner=_forbid_all,
                control_state_path=dest_cs, adopt_r23_local_cleanup_target=True,
            )

        # Atomic binding before local write: transient failure binds target path permanently.
        with mock.patch.object(
            mcr, "revoke_detached_control_state_snapshot",
            side_effect=OSError("r25 m2 transient write fail"),
        ):
            with self.assertRaisesRegex(RuntimeError, "r25 m2 transient write fail"):
                lp.reconcile_consume_intent_file(
                    r23_intent_path, controller_cmd=self.controller_cmd,
                    reason="r25 m2 bind before local write", runner=_forbid_all,
                    control_state_path=dest_cs, resolution_receipt_path=res_file,
                    adopt_r23_local_cleanup_target=True,
                )
        bound_cp = mcr._read_atomic_journal(r23_intent_path, "r25-m2-bound")
        self.assertEqual(bound_cp["state"], "local_cleanup_pending")
        self.assertEqual(bound_cp["local_cleanup_control_state_path"], str(dest_cs.resolve()))
        self.assertEqual(bound_cp["switch_exit_resolution"]["live_observed_revision"], short_live)

        # Once bound, omitted or changed paths fail even WITH adopt_r23_local_cleanup_target=True.
        other_cs = self.tmp / "r25-other" / "control_state.json"
        other_cs.parent.mkdir(mode=0o700)
        other_cs.write_bytes(stale_bytes)
        other_cs.with_name(other_cs.name + ".sha256").write_bytes(stale_sha_bytes)
        with self.assertRaisesRegex(ValueError, "requires --control-state"):
            lp.reconcile_consume_intent_file(
                r23_intent_path, controller_cmd=self.controller_cmd,
                reason="r25 m2 omitted after bind", runner=_forbid_all,
                control_state_path=None, adopt_r23_local_cleanup_target=True,
            )
        with self.assertRaisesRegex(ValueError, "disagrees with local_cleanup_pending target"):
            lp.reconcile_consume_intent_file(
                r23_intent_path, controller_cmd=self.controller_cmd,
                reason="r25 m2 wrong path after bind", runner=_forbid_all,
                control_state_path=other_cs, adopt_r23_local_cleanup_target=True,
            )
        # Normal retry (flag no longer needed) completes with zero controller/target calls.
        rec_m2 = lp.reconcile_consume_intent_file(
            r23_intent_path, controller_cmd=self.controller_cmd,
            reason="r25 m2 retry after bind", runner=_forbid_all,
            control_state_path=dest_cs, resolution_receipt_path=res_file,
        )
        self.assertTrue(rec_m2["ok"])
        self.assertEqual(rec_m2["state"], "reconciled_revoked")
        self.assertEqual(rec_m2["switch_exit_resolution"]["live_observed_revision"], short_live)
        self.assertEqual(json.loads(dest_cs.read_text(encoding="utf-8"))["status"], "REVOKED")

        # Direct one-shot CLI adoption of a fresh R23 fixture succeeds cleanly.
        r23_cli_path = run_dir / f"consume-intent-pre-activate-{grant_id}.r23cli.json"
        mcr._write_atomic_journal(r23_cli_path, r23_intent_payload)
        dest_cs.write_bytes(stale_bytes)
        dest_sha.write_bytes(stale_sha_bytes)
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc_cli = lp.main([
                "--reconcile-intent-file", str(r23_cli_path),
                "--controller-cmd", self.controller_cmd,
                "--reason", "r25 m2 cli one-shot adopt",
                "--control-state", str(dest_cs),
                "--switch-exit-resolution", str(res_file),
                "--adopt-r23-local-cleanup-target",
            ])
        self.assertEqual(rc_cli, 0, err_buf.getvalue())
        cli_res = json.loads(out_buf.getvalue())
        self.assertEqual(cli_res["state"], "reconciled_revoked")
        self.assertEqual(cli_res["switch_exit_resolution"]["live_observed_revision"], short_live)

    def test_r26_m1_m2_legacy_revoke_recovery_and_r23_verified_adoption(self) -> None:
        import contextlib
        import io
        from unittest import mock

        class _HardCrash(BaseException):
            pass

        def _write_pair(path: Path, data_bytes: bytes) -> Path:
            sha_p = path.with_name(path.name + ".sha256")
            mcr._atomic_write_0600(path, data_bytes)
            mcr._atomic_write_0600(
                sha_p,
                f"{mcr._sha256_bytes(data_bytes)}  {path.name}\n".encode("utf-8"),
            )
            return sha_p

        def _write_marker(
            dest_cs: Path,
            *,
            op: str,
            rollout_id: str,
            generation: int,
            status: str,
            target_sha: str,
            prior_json_sha256: str | None = None,
            prior_sidecar_sha256: str | None = None,
            include_prior: bool = False,
        ) -> tuple[Path, bytes]:
            body: dict[str, object] = {
                "schema": mcr.SCHEMA,
                "kind": "detached_snapshot_write_intent",
                "op": op,
                "target_name": dest_cs.name,
                "target_sha256": target_sha,
                "rollout_id": rollout_id,
                "generation": generation,
                "status": status,
            }
            if include_prior:
                body["prior_json_sha256"] = prior_json_sha256
                body["prior_sidecar_sha256"] = prior_sidecar_sha256
            env = {**body, "record_sha256": mcr._sha256_bytes(mcr._canonical_json_bytes(body))}
            raw = mcr._canonical_json_bytes(env)
            wp = mcr._detached_write_intent_path(dest_cs)
            mcr._atomic_write_0600(wp, raw)
            return wp, raw

        base_vps = self._hybrid_runner(host="vps-hub")
        run_dir = self.tmp / "r26"
        run_dir.mkdir(mode=0o700)

        def _crash_runner(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                raise _HardCrash("simulated crash")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_path = sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]
        intent = mcr._read_atomic_journal(intent_path, "r26-intent")
        sw_unit = intent["switch_unit"]
        grant_id = intent["grant_id"]
        agent_id = "01e043c2-daa2-4bcf-b66f-3cad14f88df5"
        res_file = run_dir / "switch-exit-resolution.json"
        mcr._atomic_write_0600(
            run_dir / f".promote-switch-{sw_unit}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(mcr._utc_now()),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        dec = self._ingest_signed_switch_card(
            run_dir, question_card_id="qc-r26", host="vps-hub", grant_id=grant_id, switch_unit=sw_unit
        )
        issued = mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
            question_card_id="qc-r26", issued_by=agent_id,
            observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha, summary="testing R26 legacy revoke recovery and R23 adoption",
            journal_checked=True, process_tree_checked=True,
        )
        short_live = self.prev_sha[:12]

        def _drop_after_commit(argv, *, label, **kw):
            if label == "verify promote switch target revision":
                return subprocess.CompletedProcess(argv, 0, short_live + "\n", "")
            out = base_vps(argv, label=label, **kw)
            if label.startswith("authoritative controller-complete"):
                raise _HardCrash("drop reply after commit")
            return out

        with self.assertRaises(_HardCrash):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r26 trigger revoked controller state",
                runner=_drop_after_commit,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub", cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )

        stale_bytes = (self.vps_ctrl / "control_state.json").read_bytes()
        stale_sha_bytes = (self.vps_ctrl / "control_state.json.sha256").read_bytes()
        stale_obj = json.loads(stale_bytes.decode("utf-8"))
        corrupt_sha_bytes = f"{'e' * 64}  control_state.json\n".encode("utf-8")
        rev_bytes = (self.auth_ctrl / "control_state.json").read_bytes()
        rev_obj = json.loads(rev_bytes.decode("utf-8"))
        rev_gen = int(rev_obj["generation"])
        self.assertEqual(rev_obj["status"], "REVOKED")
        self.assertLess(stale_obj["generation"], rev_gen)

        rev_src = run_dir / "incoming-rev.json"
        _write_pair(rev_src, rev_bytes)
        older_src = run_dir / "incoming-older.json"
        _write_pair(older_src, stale_bytes)
        same_gen_adm_obj = {**stale_obj, "generation": rev_gen, "status": "ADMITTED", "revoked": False}
        same_gen_adm_src = run_dir / "incoming-same-gen-adm.json"
        _write_pair(same_gen_adm_src, mcr._canonical_json_bytes(same_gen_adm_obj))
        intact_ind_obj = {
            **rev_obj,
            "generation": rev_gen,
            "status": "REVOKED_INDETERMINATE",
            "authoritative_state_indeterminate": True,
            "indeterminate_reason": "synthetic indeterminate baseline",
        }
        intact_ind_bytes = mcr._canonical_json_bytes(intact_ind_obj)

        mcr.readmit_control_state(
            control_state_path=self.auth_ctrl / "control_state.json",
            pins_file=self.auth_ctrl / "pins.json",
            from_revoked_generation=rev_gen,
            recovery_reason="readmit for r26 tests",
            admitted_hosts=["vps-hub"],
            expected_canary_run_dir=self.pins["expected_canary_run_dir"],
            repo_root=self.repo,
        )
        gen3_bytes = (self.auth_ctrl / "control_state.json").read_bytes()
        gen3_obj = json.loads(gen3_bytes.decode("utf-8"))
        gen3_num = int(gen3_obj["generation"])
        gen3_digest = mcr._sha256_bytes(gen3_bytes)
        self.assertGreater(gen3_num, rev_gen)
        incoming_gen3 = run_dir / "incoming-gen3.json"
        _write_pair(incoming_gen3, gen3_bytes)

        # ---- M1: R24 legacy op="revoke" marker interruption & conflict preservation ----
        dest_cs = self.vps_ctrl / "control_state.json"
        dest_sha = dest_cs.with_name(dest_cs.name + ".sha256")
        wi_path = mcr._detached_write_intent_path(dest_cs)
        fake_rev_target = "f" * 64

        def _assert_preserved(expected_cs: bytes, expected_sha: bytes, expected_wi: bytes | None) -> None:
            self.assertEqual(dest_cs.read_bytes(), expected_cs)
            self.assertEqual(dest_sha.read_bytes(), expected_sha)
            if expected_wi is None:
                self.assertFalse(wi_path.exists())
            else:
                self.assertEqual(wi_path.read_bytes(), expected_wi)

        for baseline_name, baseline_bytes in (
            ("corrupt-sidecar-stale-json", stale_bytes),
            ("truncated-non-json", b"{broken"),
        ):
            with self.subTest(m1_baseline=baseline_name):
                dest_cs.write_bytes(baseline_bytes)
                dest_sha.write_bytes(corrupt_sha_bytes)
                _, wi_bytes = _write_marker(
                    dest_cs, op="revoke", rollout_id=self.rollout_id,
                    generation=rev_gen, status="REVOKED_INDETERMINATE", target_sha=fake_rev_target,
                )
                with self.assertRaisesRegex(ValueError, "corrupt and does not match write intent"):
                    mcr.revoke_detached_control_state_snapshot(
                        control_state_path=dest_cs, host="vps-hub", reason="retry revoke",
                        rollout_id=self.rollout_id, detached_only=True,
                        authoritative_control_dir=self.auth_ctrl,
                    )
                _assert_preserved(baseline_bytes, corrupt_sha_bytes, wi_bytes)
                with self.assertRaisesRegex(ValueError, "--recover-legacy-revoke-intent"):
                    mcr.install_detached_control_state_snapshot(
                        source_path=incoming_gen3, dest_path=dest_cs,
                        expect_rollout_id=self.rollout_id,
                    )
                _assert_preserved(baseline_bytes, corrupt_sha_bytes, wi_bytes)
                with self.assertRaisesRegex(ValueError, "requires --expect-rollout-id"):
                    mcr.install_detached_control_state_snapshot(
                        source_path=incoming_gen3, dest_path=dest_cs,
                        recover_legacy_revoke_intent=True,
                    )
                _assert_preserved(baseline_bytes, corrupt_sha_bytes, wi_bytes)
                with self.assertRaisesRegex(ValueError, "cannot be combined with --allow-older-generation"):
                    mcr.install_detached_control_state_snapshot(
                        source_path=incoming_gen3, dest_path=dest_cs,
                        expect_rollout_id=self.rollout_id,
                        allow_older_generation=True,
                        recover_legacy_revoke_intent=True,
                    )
                _assert_preserved(baseline_bytes, corrupt_sha_bytes, wi_bytes)

        # Conflict matrix: every refusal must preserve marker and corrupt pair bit-for-bit.
        dest_cs.write_bytes(stale_bytes)
        dest_sha.write_bytes(corrupt_sha_bytes)
        for bad_rid in ("other-rollout", "unknown"):
            _, bad_wi = _write_marker(
                dest_cs, op="revoke", rollout_id=bad_rid,
                generation=rev_gen, status="REVOKED_INDETERMINATE", target_sha=fake_rev_target,
            )
            with self.assertRaises(ValueError):
                mcr.install_detached_control_state_snapshot(
                    source_path=incoming_gen3, dest_path=dest_cs,
                    expect_rollout_id=self.rollout_id, recover_legacy_revoke_intent=True,
                )
            _assert_preserved(stale_bytes, corrupt_sha_bytes, bad_wi)

        _, wi_bytes = _write_marker(
            dest_cs, op="revoke", rollout_id=self.rollout_id,
            generation=rev_gen, status="REVOKED_INDETERMINATE", target_sha=fake_rev_target,
        )
        with self.assertRaisesRegex(ValueError, "older generation"):
            mcr.install_detached_control_state_snapshot(
                source_path=older_src, dest_path=dest_cs,
                expect_rollout_id=self.rollout_id, recover_legacy_revoke_intent=True,
            )
        _assert_preserved(stale_bytes, corrupt_sha_bytes, wi_bytes)
        with self.assertRaisesRegex(ValueError, "same-generation ADMITTED"):
            mcr.install_detached_control_state_snapshot(
                source_path=same_gen_adm_src, dest_path=dest_cs,
                expect_rollout_id=self.rollout_id, recover_legacy_revoke_intent=True,
            )
        _assert_preserved(stale_bytes, corrupt_sha_bytes, wi_bytes)

        # Corrupt-sidecar JSON with another rollout_id or newer generation blocks recovery.
        other_rid_bytes = mcr._canonical_json_bytes({**stale_obj, "rollout_id": "other-rollout"})
        dest_cs.write_bytes(other_rid_bytes)
        with self.assertRaisesRegex(ValueError, "rollout_id='other-rollout'"):
            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=dest_cs,
                expect_rollout_id=self.rollout_id, recover_legacy_revoke_intent=True,
            )
        _assert_preserved(other_rid_bytes, corrupt_sha_bytes, wi_bytes)
        newer_gen_bytes = mcr._canonical_json_bytes({**stale_obj, "generation": gen3_num + 5})
        dest_cs.write_bytes(newer_gen_bytes)
        with self.assertRaisesRegex(ValueError, "older detached snapshot generation"):
            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=dest_cs,
                expect_rollout_id=self.rollout_id, recover_legacy_revoke_intent=True,
            )
        _assert_preserved(newer_gen_bytes, corrupt_sha_bytes, wi_bytes)

        # Missing marker, R25 10-key marker (with tampered baseline), and legacy install marker refuse.
        dest_cs.write_bytes(stale_bytes)
        dest_sha.write_bytes(corrupt_sha_bytes)
        wi_path.unlink()
        with self.assertRaisesRegex(ValueError, "no detached snapshot write-intent marker present"):
            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=dest_cs,
                expect_rollout_id=self.rollout_id, recover_legacy_revoke_intent=True,
            )
        _assert_preserved(stale_bytes, corrupt_sha_bytes, None)
        _, r25_wi = _write_marker(
            dest_cs, op="revoke", rollout_id=self.rollout_id,
            generation=rev_gen, status="REVOKED_INDETERMINATE", target_sha=fake_rev_target,
            prior_json_sha256="1" * 64, prior_sidecar_sha256="2" * 64, include_prior=True,
        )
        with self.assertRaisesRegex(ValueError, "not a legacy R24 8-key marker"):
            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=dest_cs,
                expect_rollout_id=self.rollout_id, recover_legacy_revoke_intent=True,
            )
        _assert_preserved(stale_bytes, corrupt_sha_bytes, r25_wi)
        _, inst_wi = _write_marker(
            dest_cs, op="install", rollout_id=self.rollout_id,
            generation=gen3_num, status="ADMITTED", target_sha=gen3_digest,
        )
        with self.assertRaisesRegex(ValueError, "not 'revoke'"):
            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=dest_cs,
                expect_rollout_id=self.rollout_id, recover_legacy_revoke_intent=True,
            )
        _assert_preserved(stale_bytes, corrupt_sha_bytes, inst_wi)

        # Same-gen ADMITTED is also rejected over an intact REVOKED_INDETERMINATE snapshot.
        wi_path.unlink()
        _write_pair(dest_cs, intact_ind_bytes)
        with self.assertRaisesRegex(ValueError, "REVOKED_INDETERMINATE detached snapshot"):
            mcr.install_detached_control_state_snapshot(
                source_path=same_gen_adm_src, dest_path=dest_cs,
                expect_rollout_id=self.rollout_id,
            )

        # Valid recovery with authoritative gen-rev REVOKED snapshot (API).
        dest_cs.write_bytes(stale_bytes)
        dest_sha.write_bytes(corrupt_sha_bytes)
        _write_marker(
            dest_cs, op="revoke", rollout_id=self.rollout_id,
            generation=rev_gen, status="REVOKED_INDETERMINATE", target_sha=fake_rev_target,
        )
        rec_rev = mcr.install_detached_control_state_snapshot(
            source_path=rev_src, dest_path=dest_cs,
            expect_rollout_id=self.rollout_id, recover_legacy_revoke_intent=True,
        )
        self.assertEqual(rec_rev["reconciled_write_intent"], "recovered_legacy_revoke_intent")
        self.assertFalse(wi_path.exists())
        parsed_rev, sha_rev = mcr._read_regular_json(dest_cs, "r26 recovered rev")
        mcr._verify_mandatory_sidecar(dest_cs, sha_rev, "r26 recovered rev")
        self.assertEqual(parsed_rev["status"], "REVOKED")
        self.assertEqual(parsed_rev["generation"], rev_gen)

        # Valid recovery with authoritative readmitted gen3 ADMITTED snapshot (CLI) over truncated non-JSON.
        dest_cs.write_bytes(b"{broken")
        dest_sha.write_bytes(corrupt_sha_bytes)
        _write_marker(
            dest_cs, op="revoke", rollout_id=self.rollout_id,
            generation=rev_gen, status="REVOKED_INDETERMINATE", target_sha=fake_rev_target,
        )
        out_idcs, err_idcs = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_idcs), contextlib.redirect_stderr(err_idcs):
            rc_idcs = mcr.main([
                "install-detached-control-state",
                "--source", str(incoming_gen3),
                "--dest", str(dest_cs),
                "--expect-rollout-id", self.rollout_id,
                "--recover-legacy-revoke-intent",
            ])
        self.assertEqual(rc_idcs, 0, err_idcs.getvalue())
        idcs_res = json.loads(out_idcs.getvalue())
        self.assertEqual(idcs_res["reconciled_write_intent"], "recovered_legacy_revoke_intent")
        self.assertFalse(wi_path.exists())
        self.assertEqual(dest_cs.read_bytes(), gen3_bytes)
        mcr._verify_mandatory_sidecar(dest_cs, gen3_digest, "r26 recovered gen3")

        # Interrupted recovery crash after marker replace writes a 10-key R25 install marker;
        # ordinary install retries cleanly without --recover-legacy-revoke-intent.
        orig_inst_hook = mcr._DETACHED_INSTALL_LOCK_HOOK
        try:
            dest_cs.write_bytes(stale_bytes)
            dest_sha.write_bytes(corrupt_sha_bytes)
            _write_marker(
                dest_cs, op="revoke", rollout_id=self.rollout_id,
                generation=rev_gen, status="REVOKED_INDETERMINATE", target_sha=fake_rev_target,
            )

            def _crash_after_intent(stage: str, p: Path) -> None:
                if stage == "after_intent_before_json" and p == dest_cs:
                    raise _HardCrash("crash after marker replace")

            mcr._DETACHED_INSTALL_LOCK_HOOK = _crash_after_intent
            with self.assertRaises(_HardCrash):
                mcr.install_detached_control_state_snapshot(
                    source_path=incoming_gen3, dest_path=dest_cs,
                    expect_rollout_id=self.rollout_id, recover_legacy_revoke_intent=True,
                )
            mcr._DETACHED_INSTALL_LOCK_HOOK = None
            new_marker = json.loads(wi_path.read_text(encoding="utf-8"))
            self.assertEqual(new_marker["op"], "install")
            self.assertEqual(new_marker["prior_json_sha256"], mcr._sha256_bytes(stale_bytes))
            self.assertEqual(new_marker["prior_sidecar_sha256"], mcr._sha256_bytes(corrupt_sha_bytes))
            mcr.install_detached_control_state_snapshot(
                source_path=incoming_gen3, dest_path=dest_cs, expect_rollout_id=self.rollout_id,
            )
            self.assertFalse(wi_path.exists())
            self.assertEqual(dest_cs.read_bytes(), gen3_bytes)
        finally:
            mcr._DETACHED_INSTALL_LOCK_HOOK = orig_inst_hook

        # ---- M2: unbound R23 first adoption verification + corrected retry + verified-absent closure ----
        def _forbid_all(argv, *, label, **kw):
            raise AssertionError(f"forbidden call during R23 adoption: {label}")

        r26_det_dir = self.tmp / "r26-det"
        r26_det_dir.mkdir(mode=0o700)
        shutil.copy2(self.vps_ctrl / "pins.json", r26_det_dir / "pins.json")
        shutil.copy2(self.vps_ctrl / "kit-manifest.json", r26_det_dir / "kit-manifest.json")
        r26_cs = r26_det_dir / "control_state.json"
        r26_sha = r26_cs.with_name(r26_cs.name + ".sha256")
        r26_cs.write_bytes(stale_bytes)
        r26_sha.write_bytes(stale_sha_bytes)
        other_rid_snap = r26_det_dir / "other_rollout_state.json"
        _write_pair(other_rid_snap, mcr._canonical_json_bytes({**stale_obj, "rollout_id": "other-rollout"}))

        r23_swr = {
            "resolution_id": issued["resolution_id"],
            "question_card_id": "qc-r26",
            "authorized_by": "djbclark",
            "decision_sha256": dec["decision_sha256"],
            "switch_unit": sw_unit,
            "disposition": "unsubmitted_pre_launch_refusal",
            "observed_fence_state": "exited_nonzero",
            "approved_observed_revision": self.prev_sha,
            "live_observed_revision": short_live,
            "resolution_sha256": issued["resolution_sha256"],
        }
        r23_payload = {
            k: v for k, v in intent.items() if k not in ("generation", *mcr._JOURNAL_ENVELOPE_KEYS)
        }
        r23_payload.update({
            "state": "local_cleanup_pending",
            "reconciled_action": "recovered_committed_completion",
            "controller_status": "ADMITTED",
            "reconciled_generation": gen3_num,
            "switch_launched": False,
            "switch_exited": True,
            "switch_unit": sw_unit,
            "switch_exit_resolution": r23_swr,
            "reconciliation_errors": ["local detached snapshot revoke failed: disk full"],
            "updated_at": mcr._format_utc(mcr._utc_now()),
        })
        r23_payload.pop("local_cleanup_control_state_path", None)
        r23_path = run_dir / f"consume-intent-pre-activate-{grant_id}.r26.json"
        mcr._write_atomic_journal(r23_path, r23_payload)

        def _assert_unbound() -> None:
            cp_now = mcr._read_atomic_journal(r23_path, "r26-still-unbound")
            self.assertEqual(cp_now["state"], "local_cleanup_pending")
            self.assertNotIn("local_cleanup_control_state_path", cp_now)

        # Mistyped filename leaves checkpoint unbound and real snapshot untouched.
        typo_cs = r26_det_dir / "typo_control_state.json"
        with self.assertRaisesRegex(ValueError, "no detached snapshot found"):
            lp.reconcile_consume_intent_file(
                r23_path, controller_cmd=self.controller_cmd,
                reason="r26 m2 typo filename", runner=_forbid_all,
                control_state_path=typo_cs, resolution_receipt_path=res_file,
                adopt_r23_local_cleanup_target=True,
            )
        _assert_unbound()
        self.assertEqual(r26_cs.read_bytes(), stale_bytes)

        # Nonexistent parent directory fails without creating it.
        missing_dir = self.tmp / "r26-no-such-dir"
        with self.assertRaisesRegex(ValueError, "directory does not exist"):
            lp.reconcile_consume_intent_file(
                r23_path, controller_cmd=self.controller_cmd,
                reason="r26 m2 missing parent", runner=_forbid_all,
                control_state_path=missing_dir / "control_state.json", resolution_receipt_path=res_file,
                adopt_r23_local_cleanup_target=True,
            )
        self.assertFalse(missing_dir.exists())
        _assert_unbound()

        # Authoritative controller path, unrelated JSON, and other-rollout snapshot all fail closed.
        for bad_target in (
            self.auth_ctrl / "control_state.json",
            r26_det_dir / "pins.json",
            other_rid_snap,
        ):
            with self.subTest(m2_bad_target=bad_target.name):
                with self.assertRaises(ValueError):
                    lp.reconcile_consume_intent_file(
                        r23_path, controller_cmd=self.controller_cmd,
                        reason="r26 m2 invalid target", runner=_forbid_all,
                        control_state_path=bad_target, resolution_receipt_path=res_file,
                        adopt_r23_local_cleanup_target=True,
                    )
                _assert_unbound()

        # Corrected retry with real detached snapshot completes with zero controller/target calls.
        rec_ok = lp.reconcile_consume_intent_file(
            r23_path, controller_cmd=self.controller_cmd,
            reason="r26 m2 corrected retry", runner=_forbid_all,
            control_state_path=r26_cs, resolution_receipt_path=res_file,
            adopt_r23_local_cleanup_target=True,
        )
        self.assertTrue(rec_ok["ok"])
        self.assertEqual(rec_ok["state"], "reconciled_revoked")
        self.assertEqual(rec_ok["switch_exit_resolution"]["live_observed_revision"], short_live)
        self.assertEqual(json.loads(r26_cs.read_text(encoding="utf-8"))["status"], "REVOKED")

        # require_existing_snapshot rejects absent snapshot.
        absent_dir = self.tmp / "r26-absent"
        absent_dir.mkdir(mode=0o700)
        shutil.copy2(self.vps_ctrl / "pins.json", absent_dir / "pins.json")
        shutil.copy2(self.vps_ctrl / "kit-manifest.json", absent_dir / "kit-manifest.json")
        absent_cs = absent_dir / "control_state.json"
        with self.assertRaisesRegex(ValueError, "refusing silent skip"):
            mcr.revoke_detached_control_state_snapshot(
                control_state_path=absent_cs, host="vps-hub", reason="must not skip",
                rollout_id=self.rollout_id, detached_only=True,
                authoritative_control_dir=self.auth_ctrl, require_existing_snapshot=True,
            )

        # Verified-absent disposition validation & closure.
        mcr._write_atomic_journal(r23_path, r23_payload)
        with self.assertRaisesRegex(ValueError, "mutually exclusive"):
            lp.reconcile_consume_intent_file(
                r23_path, controller_cmd=self.controller_cmd,
                reason="r26 mutex", runner=_forbid_all,
                control_state_path=absent_cs,
                adopt_r23_local_cleanup_target=True,
                adopt_r23_local_cleanup_absent=True,
                r23_absent_evidence="verified removed earlier on host",
            )
        with self.assertRaisesRegex(ValueError, "at least 10 characters"):
            lp.reconcile_consume_intent_file(
                r23_path, controller_cmd=self.controller_cmd,
                reason="r26 short evidence", runner=_forbid_all,
                control_state_path=absent_cs,
                adopt_r23_local_cleanup_absent=True,
                r23_absent_evidence="short",
            )
        bound_r24_path = run_dir / f"consume-intent-pre-activate-{grant_id}.r26bound.json"
        mcr._write_atomic_journal(
            bound_r24_path,
            {k: v for k, v in intent.items() if k not in ("generation", *mcr._JOURNAL_ENVELOPE_KEYS)},
        )
        mcr._write_atomic_journal(
            bound_r24_path,
            {**r23_payload, "local_cleanup_control_state_path": str(absent_cs.resolve())},
        )
        with self.assertRaisesRegex(ValueError, "unbound legacy R23"):
            lp.reconcile_consume_intent_file(
                bound_r24_path, controller_cmd=self.controller_cmd,
                reason="r26 bound reject absent", runner=_forbid_all,
                control_state_path=absent_cs,
                adopt_r23_local_cleanup_absent=True,
                r23_absent_evidence="verified removed earlier on host",
            )
        # Mistyped filename in dir holding real control_state.json rejects verified-absent.
        with self.assertRaisesRegex(ValueError, "still present"):
            lp.reconcile_consume_intent_file(
                r23_path, controller_cmd=self.controller_cmd,
                reason="r26 typo absent while real exists", runner=_forbid_all,
                control_state_path=r26_det_dir / "typo_control_state.json",
                adopt_r23_local_cleanup_absent=True,
                r23_absent_evidence="verified removed earlier on host",
            )
        _assert_unbound()
        # Renamed snapshot for same rollout_id in absent_dir rejects verified-absent.
        renamed_snap = absent_dir / "renamed_snapshot.json"
        mcr._atomic_write_0600(renamed_snap, stale_bytes)
        with self.assertRaisesRegex(ValueError, "still present"):
            lp.reconcile_consume_intent_file(
                r23_path, controller_cmd=self.controller_cmd,
                reason="r26 renamed still present", runner=_forbid_all,
                control_state_path=absent_cs,
                adopt_r23_local_cleanup_absent=True,
                r23_absent_evidence="verified removed earlier on host",
            )
        _assert_unbound()
        # Removing snapshot artifacts (while pins.json & kit-manifest.json remain) closes cleanly via CLI.
        renamed_snap.unlink()
        out_abs, err_abs = io.StringIO(), io.StringIO()
        evidence_text = "verified removed snapshot and sidecar from vps-hub directory"
        with contextlib.redirect_stdout(out_abs), contextlib.redirect_stderr(err_abs):
            rc_abs = lp.main([
                "--reconcile-intent-file", str(r23_path),
                "--controller-cmd", self.controller_cmd,
                "--reason", "r26 m2 verified absent closure",
                "--control-state", str(absent_cs),
                "--adopt-r23-local-cleanup-absent",
                "--r23-absent-evidence", evidence_text,
            ])
        self.assertEqual(rc_abs, 0, err_abs.getvalue())
        abs_res = json.loads(out_abs.getvalue())
        self.assertEqual(abs_res["state"], "reconciled_revoked")
        self.assertEqual(abs_res["local_cleanup_disposition"], "r23_verified_absent")
        self.assertEqual(abs_res["local_cleanup_verified_absent_path"], str(absent_cs.resolve()))
        self.assertEqual(abs_res["local_cleanup_absent_evidence"], evidence_text)
        self.assertEqual(abs_res["switch_exit_resolution"]["live_observed_revision"], short_live)

    def test_r27_m1_m2_persisted_adoption_existence_and_locked_absent_finalization(self) -> None:
        import threading
        from unittest import mock

        class _HardCrash(BaseException):
            pass

        base_vps = self._hybrid_runner(host="vps-hub")
        run_dir = self.tmp / "r27"
        run_dir.mkdir(mode=0o700)

        def _crash_runner(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                raise _HardCrash("simulated crash")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_path = sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]
        intent = mcr._read_atomic_journal(intent_path, "r27-intent")
        sw_unit = intent["switch_unit"]
        grant_id = intent["grant_id"]
        agent_id = "01e043c2-daa2-4bcf-b66f-3cad14f88df5"
        res_file = run_dir / "switch-exit-resolution.json"
        mcr._atomic_write_0600(
            run_dir / f".promote-switch-{sw_unit}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(mcr._utc_now()),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        dec = self._ingest_signed_switch_card(
            run_dir, question_card_id="qc-r27", host="vps-hub", grant_id=grant_id, switch_unit=sw_unit
        )
        issued = mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
            question_card_id="qc-r27", issued_by=agent_id,
            observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha, summary="testing R27 persisted adoption existence and absent lock",
            journal_checked=True, process_tree_checked=True,
        )
        short_live = self.prev_sha[:12]

        def _drop_after_commit(argv, *, label, **kw):
            if label == "verify promote switch target revision":
                return subprocess.CompletedProcess(argv, 0, short_live + "\n", "")
            out = base_vps(argv, label=label, **kw)
            if label.startswith("authoritative controller-complete"):
                raise _HardCrash("drop reply after commit")
            return out

        with self.assertRaises(_HardCrash):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r27 prepare completion",
                runner=_drop_after_commit,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub", cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )

        stale_bytes = (self.vps_ctrl / "control_state.json").read_bytes()
        stale_sha_bytes = (self.vps_ctrl / "control_state.json.sha256").read_bytes()
        rev_gen = int(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["generation"])
        stale_src = run_dir / "stale-admitted.json"
        mcr._atomic_write_0600(stale_src, stale_bytes)
        mcr._atomic_write_0600(
            stale_src.with_name(stale_src.name + ".sha256"),
            f"{mcr._sha256_bytes(stale_bytes)}  {stale_src.name}\n".encode("utf-8"),
        )

        r23_swr = {
            "resolution_id": issued["resolution_id"],
            "question_card_id": "qc-r27",
            "authorized_by": "djbclark",
            "decision_sha256": dec["decision_sha256"],
            "switch_unit": sw_unit,
            "disposition": "unsubmitted_pre_launch_refusal",
            "observed_fence_state": "exited_nonzero",
            "approved_observed_revision": self.prev_sha,
            "live_observed_revision": short_live,
            "resolution_sha256": issued["resolution_sha256"],
        }
        r23_payload = {
            k: v for k, v in intent.items() if k not in ("generation", *mcr._JOURNAL_ENVELOPE_KEYS)
        }
        r23_payload.update({
            "state": "local_cleanup_pending",
            "reconciled_action": "recovered_committed_completion",
            "controller_status": "REVOKED",
            "reconciled_generation": rev_gen,
            "switch_launched": False,
            "switch_exited": True,
            "switch_unit": sw_unit,
            "switch_exit_resolution": r23_swr,
            "reconciliation_errors": ["local detached snapshot revoke failed: disk full"],
            "updated_at": mcr._format_utc(mcr._utc_now()),
        })
        r23_payload.pop("local_cleanup_control_state_path", None)
        r23_payload.pop("local_cleanup_require_existing_snapshot", None)
        r23_path = run_dir / f"consume-intent-pre-activate-{grant_id}.r27.json"

        def _forbid_all(argv, *, label, **kw):
            raise AssertionError(f"forbidden call during R27 adoption: {label}")

        # ---- M1a: snapshot disappears between presence check/bind and revoke ----
        r27_dir = self.tmp / "r27-det"
        r27_dir.mkdir(mode=0o700)
        shutil.copy2(self.vps_ctrl / "pins.json", r27_dir / "pins.json")
        shutil.copy2(self.vps_ctrl / "kit-manifest.json", r27_dir / "kit-manifest.json")
        r27_cs = r27_dir / "control_state.json"
        r27_sha = r27_cs.with_name(r27_cs.name + ".sha256")
        r27_cs.write_bytes(stale_bytes)
        r27_sha.write_bytes(stale_sha_bytes)
        mcr._write_atomic_journal(r23_path, r23_payload)

        real_revoke = mcr.revoke_detached_control_state_snapshot

        def _vanish_then_revoke(**kwargs):
            r27_cs.unlink()
            r27_sha.unlink()
            return real_revoke(**kwargs)

        with mock.patch.object(mcr, "revoke_detached_control_state_snapshot", side_effect=_vanish_then_revoke):
            with self.assertRaisesRegex(RuntimeError, "refusing silent skip"):
                lp.reconcile_consume_intent_file(
                    r23_path, controller_cmd=self.controller_cmd,
                    reason="r27 m1a vanish after bind", runner=_forbid_all,
                    control_state_path=r27_cs, resolution_receipt_path=res_file,
                    adopt_r23_local_cleanup_target=True,
                )

        cp_after_vanish = mcr._read_atomic_journal(r23_path, "r27-m1a-bound")
        self.assertEqual(cp_after_vanish["state"], "local_cleanup_pending")
        self.assertEqual(cp_after_vanish["local_cleanup_control_state_path"], str(r27_cs.resolve()))
        self.assertIs(cp_after_vanish["local_cleanup_require_existing_snapshot"], True)

        # Normal retry and target-adopt retry MUST still refuse silent skip.
        with self.assertRaisesRegex(RuntimeError, "refusing silent skip"):
            lp.reconcile_consume_intent_file(
                r23_path, controller_cmd=self.controller_cmd,
                reason="r27 m1a normal retry", runner=_forbid_all,
                control_state_path=r27_cs, resolution_receipt_path=res_file,
            )
        with self.assertRaisesRegex(RuntimeError, "refusing silent skip"):
            lp.reconcile_consume_intent_file(
                r23_path, controller_cmd=self.controller_cmd,
                reason="r27 m1a target retry", runner=_forbid_all,
                control_state_path=r27_cs, resolution_receipt_path=res_file,
                adopt_r23_local_cleanup_target=True,
            )
        # Wrong path or short evidence refused on bound R23-adopted checkpoint.
        other_cs = self.tmp / "r27-other" / "control_state.json"
        other_cs.parent.mkdir(mode=0o700)
        evidence_text = "verified bound R23 snapshot was genuinely removed from host"
        with self.assertRaisesRegex(ValueError, "disagrees with local_cleanup_pending target"):
            lp.reconcile_consume_intent_file(
                r23_path, controller_cmd=self.controller_cmd,
                reason="r27 m1a wrong absent path", runner=_forbid_all,
                control_state_path=other_cs,
                adopt_r23_local_cleanup_absent=True,
                r23_absent_evidence=evidence_text,
            )
        with self.assertRaisesRegex(ValueError, "at least 10 characters"):
            lp.reconcile_consume_intent_file(
                r23_path, controller_cmd=self.controller_cmd,
                reason="r27 m1a short absent evidence", runner=_forbid_all,
                control_state_path=r27_cs,
                adopt_r23_local_cleanup_absent=True,
                r23_absent_evidence="short",
            )
        cp_still_bound = mcr._read_atomic_journal(r23_path, "r27-m1a-still")
        self.assertEqual(cp_still_bound["state"], "local_cleanup_pending")
        self.assertIs(cp_still_bound["local_cleanup_require_existing_snapshot"], True)

        # Explicit evidence-backed transition closes cleanly and strips binding keys.
        rec_abs = lp.reconcile_consume_intent_file(
            r23_path, controller_cmd=self.controller_cmd,
            reason="r27 m1a verified absent close", runner=_forbid_all,
            control_state_path=r27_cs,
            adopt_r23_local_cleanup_absent=True,
            r23_absent_evidence=evidence_text,
        )
        self.assertEqual(rec_abs["state"], "reconciled_revoked")
        self.assertEqual(rec_abs["local_cleanup_disposition"], "r23_verified_absent")
        self.assertNotIn("local_cleanup_control_state_path", rec_abs)
        self.assertNotIn("local_cleanup_require_existing_snapshot", rec_abs)
        self.assertEqual(rec_abs["switch_exit_resolution"]["live_observed_revision"], short_live)

        # ---- M1b: crash after binding before revoke, snapshot still present -> normal retry revokes ----
        r27_cs.write_bytes(stale_bytes)
        r27_sha.write_bytes(stale_sha_bytes)
        mcr._write_atomic_journal(r23_path, r23_payload)
        with mock.patch.object(
            mcr, "revoke_detached_control_state_snapshot",
            side_effect=_HardCrash("crash after bind before revoke"),
        ):
            with self.assertRaises(_HardCrash):
                lp.reconcile_consume_intent_file(
                    r23_path, controller_cmd=self.controller_cmd,
                    reason="r27 m1b crash after bind", runner=_forbid_all,
                    control_state_path=r27_cs, resolution_receipt_path=res_file,
                    adopt_r23_local_cleanup_target=True,
                )
        cp_crashed = mcr._read_atomic_journal(r23_path, "r27-m1b-bound")
        self.assertEqual(cp_crashed["state"], "local_cleanup_pending")
        self.assertIs(cp_crashed["local_cleanup_require_existing_snapshot"], True)
        rec_m1b = lp.reconcile_consume_intent_file(
            r23_path, controller_cmd=self.controller_cmd,
            reason="r27 m1b normal retry revokes", runner=_forbid_all,
            control_state_path=r27_cs, resolution_receipt_path=res_file,
        )
        self.assertEqual(rec_m1b["state"], "reconciled_revoked")
        self.assertNotIn("local_cleanup_control_state_path", rec_m1b)
        self.assertNotIn("local_cleanup_require_existing_snapshot", rec_m1b)
        self.assertEqual(json.loads(r27_cs.read_text(encoding="utf-8"))["status"], "REVOKED")

        # ---- M2: real thread lock contention between verified-absent and installer ----
        race_dir = self.tmp / "r27-race"
        race_dir.mkdir(mode=0o700)
        shutil.copy2(self.vps_ctrl / "pins.json", race_dir / "pins.json")
        shutil.copy2(self.vps_ctrl / "kit-manifest.json", race_dir / "kit-manifest.json")
        race_cs = race_dir / "control_state.json"
        race_sha = race_cs.with_name(race_cs.name + ".sha256")
        orig_inst_hook = mcr._DETACHED_INSTALL_LOCK_HOOK
        orig_abs_hook = mcr._DETACHED_VERIFIED_ABSENT_LOCK_HOOK
        try:
            # Ordering 1: installer holds .control.lock first -> verified-absent sees snapshot & refuses.
            mcr._write_atomic_journal(r23_path, r23_payload)
            o1_inst_inside = threading.Event()
            o1_inst_release = threading.Event()
            o1_abs_before = threading.Event()
            o1_abs_inside = threading.Event()
            errs1: list[BaseException] = []

            def _o1_inst_hook(stage: str, p: Path) -> None:
                if p == race_cs and stage == "inside_lock":
                    o1_inst_inside.set()
                    o1_inst_release.wait(timeout=5.0)

            def _o1_abs_hook(stage: str, p: Path) -> None:
                if p == race_cs and stage == "before_lock":
                    o1_abs_before.set()
                elif p == race_cs and stage == "inside_lock_after_verify":
                    o1_abs_inside.set()

            mcr._DETACHED_INSTALL_LOCK_HOOK = _o1_inst_hook
            mcr._DETACHED_VERIFIED_ABSENT_LOCK_HOOK = _o1_abs_hook

            def _run_o1_inst() -> None:
                try:
                    mcr.install_detached_control_state_snapshot(
                        source_path=stale_src, dest_path=race_cs,
                        expect_rollout_id=self.rollout_id,
                    )
                except BaseException as exc:
                    errs1.append(exc)

            def _run_o1_abs() -> None:
                try:
                    lp.reconcile_consume_intent_file(
                        r23_path, controller_cmd=self.controller_cmd,
                        reason="r27 m2 ordering 1 absent", runner=_forbid_all,
                        control_state_path=race_cs,
                        adopt_r23_local_cleanup_absent=True,
                        r23_absent_evidence="verified empty before installer raced",
                    )
                except BaseException as exc:
                    errs1.append(exc)

            t_inst1 = threading.Thread(target=_run_o1_inst)
            t_abs1 = threading.Thread(target=_run_o1_abs)
            t_inst1.start()
            self.assertTrue(o1_inst_inside.wait(timeout=5.0))
            t_abs1.start()
            self.assertTrue(o1_abs_before.wait(timeout=5.0))
            self.assertFalse(o1_abs_inside.wait(timeout=0.05))
            self.assertTrue(t_abs1.is_alive())
            o1_inst_release.set()
            t_inst1.join(timeout=5.0)
            t_abs1.join(timeout=5.0)
            self.assertEqual(len(errs1), 1)
            self.assertIsInstance(errs1[0], ValueError)
            self.assertIn("still present", str(errs1[0]))
            cp_o1 = mcr._read_atomic_journal(r23_path, "r27-m2-o1")
            self.assertEqual(cp_o1["state"], "local_cleanup_pending")
            self.assertNotIn("local_cleanup_control_state_path", cp_o1)
            self.assertNotIn("local_cleanup_disposition", cp_o1)
            self.assertEqual(race_cs.read_bytes(), stale_bytes)

            # Ordering 2: verified-absent holds .control.lock across absence verify AND terminal journal commit.
            race_cs.unlink()
            race_sha.unlink()
            mcr._write_atomic_journal(r23_path, r23_payload)
            o2_abs_inside = threading.Event()
            o2_abs_release = threading.Event()
            o2_inst_before = threading.Event()
            o2_inst_inside = threading.Event()
            errs2: list[BaseException] = []
            seen_journal: list[dict[str, object]] = []

            def _o2_abs_hook(stage: str, p: Path) -> None:
                if p == race_cs and stage == "inside_lock_after_verify":
                    o2_abs_inside.set()
                    o2_abs_release.wait(timeout=5.0)

            def _o2_inst_hook(stage: str, p: Path) -> None:
                if p == race_cs and stage == "before_lock":
                    o2_inst_before.set()
                elif p == race_cs and stage == "inside_lock":
                    seen_journal.append(mcr._read_atomic_journal(r23_path, "r27-m2-o2-inst-view"))
                    o2_inst_inside.set()

            mcr._DETACHED_VERIFIED_ABSENT_LOCK_HOOK = _o2_abs_hook
            mcr._DETACHED_INSTALL_LOCK_HOOK = _o2_inst_hook

            def _run_o2_abs() -> None:
                try:
                    lp.reconcile_consume_intent_file(
                        r23_path, controller_cmd=self.controller_cmd,
                        reason="r27 m2 ordering 2 absent", runner=_forbid_all,
                        control_state_path=race_cs,
                        adopt_r23_local_cleanup_absent=True,
                        r23_absent_evidence="verified empty while holding destination lock",
                    )
                except BaseException as exc:
                    errs2.append(exc)

            def _run_o2_inst() -> None:
                try:
                    mcr.install_detached_control_state_snapshot(
                        source_path=stale_src, dest_path=race_cs,
                        expect_rollout_id=self.rollout_id,
                    )
                except BaseException as exc:
                    errs2.append(exc)

            t_abs2 = threading.Thread(target=_run_o2_abs)
            t_inst2 = threading.Thread(target=_run_o2_inst)
            t_abs2.start()
            self.assertTrue(o2_abs_inside.wait(timeout=5.0))
            t_inst2.start()
            self.assertTrue(o2_inst_before.wait(timeout=5.0))
            self.assertFalse(o2_inst_inside.wait(timeout=0.05))
            self.assertTrue(t_inst2.is_alive())
            o2_abs_release.set()
            t_abs2.join(timeout=5.0)
            t_inst2.join(timeout=5.0)
            self.assertEqual(errs2, [])
            self.assertEqual(len(seen_journal), 1)
            self.assertEqual(seen_journal[0]["state"], "reconciled_revoked")
            self.assertEqual(seen_journal[0]["local_cleanup_disposition"], "r23_verified_absent")
            self.assertEqual(seen_journal[0]["local_cleanup_verified_absent_path"], str(race_cs.resolve()))
        finally:
            mcr._DETACHED_INSTALL_LOCK_HOOK = orig_inst_hook
            mcr._DETACHED_VERIFIED_ABSENT_LOCK_HOOK = orig_abs_hook

    def test_r28_m1_legacy_bound_provenance_and_r26_upgrade_compat(self) -> None:
        import contextlib
        import io
        from unittest import mock

        class _HardCrash(BaseException):
            pass

        base_vps = self._hybrid_runner(host="vps-hub")
        run_dir = self.tmp / "r28"
        run_dir.mkdir(mode=0o700)

        def _crash_runner(argv, *, label, **kw):
            if label == "pinned nixos-rebuild switch activation":
                raise _HardCrash("simulated crash")
            return base_vps(argv, label=label, **kw)

        with self.assertRaises(_HardCrash):
            lp.run_linux_promote(
                host="vps-hub", run_dir=run_dir, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json", control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True, runner=_crash_runner,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        intent_path = sorted(run_dir.glob("consume-intent-pre-activate-*.json"))[0]
        intent = mcr._read_atomic_journal(intent_path, "r28-intent")
        sw_unit = intent["switch_unit"]
        grant_id = intent["grant_id"]
        agent_id = "01e043c2-daa2-4bcf-b66f-3cad14f88df5"
        res_file = run_dir / "switch-exit-resolution.json"
        mcr._atomic_write_0600(
            run_dir / f".promote-switch-{sw_unit}.json",
            (json.dumps({
                "schema": 1,
                "host": "vps-hub",
                "rollout_id": self.rollout_id,
                "grant_id": grant_id,
                "switch_unit": sw_unit,
                "state": "exited_nonzero",
                "returncode": 1,
                "launcher_pid": os.getpid(),
                "updated_at": mcr._format_utc(mcr._utc_now()),
            }, sort_keys=True) + "\n").encode("utf-8"),
        )
        dec = self._ingest_signed_switch_card(
            run_dir, question_card_id="qc-r28", host="vps-hub", grant_id=grant_id, switch_unit=sw_unit
        )
        issued = mcr.authorize_switch_exit_resolution(
            control_dir=self.auth_ctrl, out_path=res_file, intent_path=intent_path,
            question_card_id="qc-r28", issued_by=agent_id,
            observed_fence_state="exited_nonzero", disposition="unsubmitted_pre_launch_refusal",
            observed_revision=self.prev_sha, summary="testing R28 legacy bound provenance and R26 compat",
            journal_checked=True, process_tree_checked=True,
        )
        short_live = self.prev_sha[:12]

        def _drop_after_commit(argv, *, label, **kw):
            if label == "verify promote switch target revision":
                return subprocess.CompletedProcess(argv, 0, short_live + "\n", "")
            out = base_vps(argv, label=label, **kw)
            if label.startswith("authoritative controller-complete"):
                raise _HardCrash("drop reply after commit")
            return out

        with self.assertRaises(_HardCrash):
            lp.reconcile_consume_intent_file(
                intent_path, controller_cmd=self.controller_cmd,
                reason="r28 prepare completion",
                runner=_drop_after_commit,
                control_state_path=self.vps_ctrl / "control_state.json",
                hostname_fn=lambda: "vps-hub", cgroup_probe=lambda _cg: {"status": "absent"},
                resolution_receipt_path=res_file,
            )

        stale_bytes = (self.vps_ctrl / "control_state.json").read_bytes()
        stale_sha_bytes = (self.vps_ctrl / "control_state.json.sha256").read_bytes()
        rev_gen = int(json.loads((self.auth_ctrl / "control_state.json").read_text(encoding="utf-8"))["generation"])
        r28_swr = {
            "resolution_id": issued["resolution_id"],
            "question_card_id": "qc-r28",
            "authorized_by": "djbclark",
            "decision_sha256": dec["decision_sha256"],
            "switch_unit": sw_unit,
            "disposition": "unsubmitted_pre_launch_refusal",
            "observed_fence_state": "exited_nonzero",
            "approved_observed_revision": self.prev_sha,
            "live_observed_revision": short_live,
            "resolution_sha256": issued["resolution_sha256"],
        }
        pre_cleanup = {
            k: v for k, v in intent.items() if k not in ("generation", *mcr._JOURNAL_ENVELOPE_KEYS)
        }
        unbound_r23 = {
            **pre_cleanup,
            "state": "local_cleanup_pending",
            "reconciled_action": "recovered_committed_completion",
            "controller_status": "REVOKED",
            "reconciled_generation": rev_gen,
            "switch_launched": False,
            "switch_exited": True,
            "switch_unit": sw_unit,
            "switch_exit_resolution": r28_swr,
            "reconciliation_errors": ["local detached snapshot revoke failed: disk full"],
            "updated_at": mcr._format_utc(mcr._utc_now()),
        }
        unbound_r23.pop("local_cleanup_control_state_path", None)
        unbound_r23.pop("local_cleanup_require_existing_snapshot", None)

        def _forbid_all(argv, *, label, **kw):
            raise AssertionError(f"forbidden call during R28 provenance test: {label}")

        def _fresh_det_dir(name: str) -> tuple[Path, Path]:
            det_dir = self.tmp / name
            det_dir.mkdir(mode=0o700)
            shutil.copy2(self.vps_ctrl / "pins.json", det_dir / "pins.json")
            shutil.copy2(self.vps_ctrl / "kit-manifest.json", det_dir / "kit-manifest.json")
            cs = det_dir / "control_state.json"
            return cs, cs.with_name(cs.name + ".sha256")

        def _write_journal_gens(name: str, gens: list[dict[str, object]]) -> Path:
            jpath = run_dir / name
            for gen_rec in gens:
                mcr._write_atomic_journal(jpath, gen_rec)
            return jpath

        def _remove_snap(cs: Path, sha_p: Path) -> None:
            if cs.exists():
                cs.unlink()
            if sha_p.exists():
                sha_p.unlink()

        evidence_text = "verified detached snapshot genuinely removed after R26 upgrade"

        # ---- Case 1: exact R26-adopted R23 bound shapes (4-gen and 2-gen) ----
        det_cs, det_sha = _fresh_det_dir("r28-c1-det")
        other_cs, _ = _fresh_det_dir("r28-c1-other")
        bound_r26 = {
            **unbound_r23,
            "local_cleanup_control_state_path": str(det_cs.resolve()),
        }
        bound_r26.pop("reconciliation_errors", None)
        bound_r26.pop("local_cleanup_require_existing_snapshot", None)
        bound_r26_err = {
            **bound_r26,
            "reconciliation_errors": ["local detached snapshot revoke failed: missing snapshot"],
        }
        shapes = (
            ("4gen-r26-adopted", [pre_cleanup, unbound_r23, bound_r26, bound_r26_err]),
            ("2gen-r26-adopted", [unbound_r23, bound_r26]),
        )
        for shape_name, shape_gens in shapes:
            with self.subTest(case1=shape_name):
                # Missing snapshot: normal retry refuses silent skip and persists explicit True.
                _remove_snap(det_cs, det_sha)
                jp = _write_journal_gens(f"r28-{shape_name}-miss.json", shape_gens)
                with self.assertRaisesRegex(RuntimeError, "refusing silent skip"):
                    lp.reconcile_consume_intent_file(
                        jp, controller_cmd=self.controller_cmd,
                        reason="r28 c1 normal retry missing", runner=_forbid_all,
                        control_state_path=det_cs, resolution_receipt_path=res_file,
                    )
                cp_persisted = mcr._read_atomic_journal(jp, f"r28-{shape_name}-persisted")
                self.assertEqual(cp_persisted["state"], "local_cleanup_pending")
                self.assertEqual(cp_persisted["local_cleanup_control_state_path"], str(det_cs.resolve()))
                self.assertIs(cp_persisted["local_cleanup_require_existing_snapshot"], True)

                # Subsequent normal retry and target-adopt retry still refuse silent skip.
                with self.assertRaisesRegex(RuntimeError, "refusing silent skip"):
                    lp.reconcile_consume_intent_file(
                        jp, controller_cmd=self.controller_cmd,
                        reason="r28 c1 retry 2", runner=_forbid_all,
                        control_state_path=det_cs, resolution_receipt_path=res_file,
                    )
                with self.assertRaisesRegex(RuntimeError, "refusing silent skip"):
                    lp.reconcile_consume_intent_file(
                        jp, controller_cmd=self.controller_cmd,
                        reason="r28 c1 target adopt retry", runner=_forbid_all,
                        control_state_path=det_cs, resolution_receipt_path=res_file,
                        adopt_r23_local_cleanup_target=True,
                    )
                # Wrong path or short evidence refused.
                with self.assertRaisesRegex(ValueError, "disagrees with local_cleanup_pending target"):
                    lp.reconcile_consume_intent_file(
                        jp, controller_cmd=self.controller_cmd,
                        reason="r28 c1 wrong path", runner=_forbid_all,
                        control_state_path=other_cs,
                        adopt_r23_local_cleanup_absent=True,
                        r23_absent_evidence=evidence_text,
                    )
                with self.assertRaisesRegex(ValueError, "at least 10 characters"):
                    lp.reconcile_consume_intent_file(
                        jp, controller_cmd=self.controller_cmd,
                        reason="r28 c1 short evidence", runner=_forbid_all,
                        control_state_path=det_cs,
                        adopt_r23_local_cleanup_absent=True,
                        r23_absent_evidence="short",
                    )
                # Explicit CLI verified-absent closure succeeds and strips binding keys.
                out_buf, err_buf = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    rc_abs = lp.main([
                        "--reconcile-intent-file", str(jp),
                        "--controller-cmd", self.controller_cmd,
                        "--reason", f"r28 c1 cli absent close {shape_name}",
                        "--control-state", str(det_cs),
                        "--adopt-r23-local-cleanup-absent",
                        "--r23-absent-evidence", evidence_text,
                    ])
                self.assertEqual(rc_abs, 0, err_buf.getvalue())
                abs_res = json.loads(out_buf.getvalue())
                self.assertEqual(abs_res["state"], "reconciled_revoked")
                self.assertEqual(abs_res["local_cleanup_disposition"], "r23_verified_absent")
                self.assertEqual(abs_res["local_cleanup_verified_absent_path"], str(det_cs.resolve()))
                self.assertEqual(abs_res["local_cleanup_absent_evidence"], evidence_text)
                self.assertEqual(abs_res["switch_exit_resolution"]["live_observed_revision"], short_live)
                self.assertNotIn("local_cleanup_control_state_path", abs_res)
                self.assertNotIn("local_cleanup_require_existing_snapshot", abs_res)

                # Immediate verified-absent on fresh R26-bound fixture (no prior failing retry).
                jp_imm = _write_journal_gens(f"r28-{shape_name}-imm.json", shape_gens)
                det_cs.write_bytes(stale_bytes)
                det_sha.write_bytes(stale_sha_bytes)
                with self.assertRaisesRegex(ValueError, "still present"):
                    lp.reconcile_consume_intent_file(
                        jp_imm, controller_cmd=self.controller_cmd,
                        reason="r28 c1 immediate absent while present", runner=_forbid_all,
                        control_state_path=det_cs,
                        adopt_r23_local_cleanup_absent=True,
                        r23_absent_evidence=evidence_text,
                    )
                _remove_snap(det_cs, det_sha)
                rec_imm = lp.reconcile_consume_intent_file(
                    jp_imm, controller_cmd=self.controller_cmd,
                    reason="r28 c1 immediate absent", runner=_forbid_all,
                    control_state_path=det_cs,
                    adopt_r23_local_cleanup_absent=True,
                    r23_absent_evidence=evidence_text,
                )
                self.assertEqual(rec_imm["state"], "reconciled_revoked")
                self.assertEqual(rec_imm["local_cleanup_disposition"], "r23_verified_absent")
                self.assertNotIn("local_cleanup_control_state_path", rec_imm)
                self.assertNotIn("local_cleanup_require_existing_snapshot", rec_imm)

                # Present snapshot: normal retry revokes to REVOKED and strips binding keys.
                jp_pres = _write_journal_gens(f"r28-{shape_name}-pres.json", shape_gens)
                det_cs.write_bytes(stale_bytes)
                det_sha.write_bytes(stale_sha_bytes)
                rec_pres = lp.reconcile_consume_intent_file(
                    jp_pres, controller_cmd=self.controller_cmd,
                    reason="r28 c1 present revoke", runner=_forbid_all,
                    control_state_path=det_cs, resolution_receipt_path=res_file,
                )
                self.assertEqual(rec_pres["state"], "reconciled_revoked")
                self.assertNotIn("local_cleanup_control_state_path", rec_pres)
                self.assertNotIn("local_cleanup_require_existing_snapshot", rec_pres)
                self.assertEqual(json.loads(det_cs.read_text(encoding="utf-8"))["status"], "REVOKED")

        # ---- Case 2: ambiguous legacy bound fixtures (no explicit flag, non-ordinary history) ----
        amb_cs, amb_sha = _fresh_det_dir("r28-c2-det")
        amb_other_cs, _ = _fresh_det_dir("r28-c2-other")
        amb_bound = {
            **unbound_r23,
            "local_cleanup_control_state_path": str(amb_cs.resolve()),
        }
        amb_bound.pop("reconciliation_errors", None)
        amb_bound.pop("local_cleanup_require_existing_snapshot", None)
        amb_bound_other = {
            **amb_bound,
            "local_cleanup_control_state_path": str(amb_other_cs.resolve()),
        }
        amb_bound_req_true = {
            **amb_bound,
            "local_cleanup_require_existing_snapshot": True,
        }
        amb_mismatch_pre = {**pre_cleanup, "grant_id": "other-grant-id"}

        def _build_amb(name: str, variant: str) -> Path:
            if variant == "2a-single-gen":
                return _write_journal_gens(name, [amb_bound])
            if variant == "2b-missing-gen1":
                jp = _write_journal_gens(name, [pre_cleanup, amb_bound])
                (jp.parent / f".{jp.name}.generations" / "gen-000001.json").unlink()
                return jp
            if variant == "2b-tampered-gen1-sha":
                jp = _write_journal_gens(name, [pre_cleanup, amb_bound])
                (jp.parent / f".{jp.name}.generations" / "gen-000001.json.sha256").write_text(
                    f"{'0' * 64}  gen-000001.json\n", encoding="utf-8"
                )
                return jp
            if variant == "2b-mismatched-grant":
                return _write_journal_gens(name, [amb_mismatch_pre, amb_bound])
            if variant == "2c-different-path":
                return _write_journal_gens(name, [pre_cleanup, amb_bound_other, amb_bound])
            if variant == "2d-prior-req-true":
                return _write_journal_gens(name, [pre_cleanup, amb_bound_req_true, amb_bound])
            raise AssertionError(f"unknown ambiguous variant {variant}")

        for variant in (
            "2a-single-gen",
            "2b-missing-gen1",
            "2b-tampered-gen1-sha",
            "2b-mismatched-grant",
            "2c-different-path",
            "2d-prior-req-true",
        ):
            with self.subTest(case2=variant):
                # Present snapshot: normal retry revokes; verified-absent refused.
                jp_p = _build_amb(f"r28-{variant}-pres.json", variant)
                amb_cs.write_bytes(stale_bytes)
                amb_sha.write_bytes(stale_sha_bytes)
                with self.assertRaisesRegex(ValueError, "still present"):
                    lp.reconcile_consume_intent_file(
                        jp_p, controller_cmd=self.controller_cmd,
                        reason="r28 c2 absent while present", runner=_forbid_all,
                        control_state_path=amb_cs,
                        adopt_r23_local_cleanup_absent=True,
                        r23_absent_evidence=evidence_text,
                    )
                rec_p = lp.reconcile_consume_intent_file(
                    jp_p, controller_cmd=self.controller_cmd,
                    reason="r28 c2 present revoke", runner=_forbid_all,
                    control_state_path=amb_cs, resolution_receipt_path=res_file,
                )
                self.assertEqual(rec_p["state"], "reconciled_revoked")
                self.assertEqual(json.loads(amb_cs.read_text(encoding="utf-8"))["status"], "REVOKED")

                # Missing snapshot: normal retry refuses & persists True; explicit absent closes cleanly.
                _remove_snap(amb_cs, amb_sha)
                jp_m = _build_amb(f"r28-{variant}-miss.json", variant)
                with self.assertRaisesRegex(RuntimeError, "refusing silent skip"):
                    lp.reconcile_consume_intent_file(
                        jp_m, controller_cmd=self.controller_cmd,
                        reason="r28 c2 missing refuse", runner=_forbid_all,
                        control_state_path=amb_cs, resolution_receipt_path=res_file,
                    )
                cp_m = mcr._read_atomic_journal(jp_m, f"r28-{variant}-persisted")
                self.assertEqual(cp_m["state"], "local_cleanup_pending")
                self.assertIs(cp_m["local_cleanup_require_existing_snapshot"], True)
                rec_m = lp.reconcile_consume_intent_file(
                    jp_m, controller_cmd=self.controller_cmd,
                    reason="r28 c2 verified absent close", runner=_forbid_all,
                    control_state_path=amb_cs,
                    adopt_r23_local_cleanup_absent=True,
                    r23_absent_evidence=evidence_text,
                )
                self.assertEqual(rec_m["state"], "reconciled_revoked")
                self.assertEqual(rec_m["local_cleanup_disposition"], "r23_verified_absent")
                self.assertNotIn("local_cleanup_control_state_path", rec_m)
                self.assertNotIn("local_cleanup_require_existing_snapshot", rec_m)

        # ---- Case 3: authentic legacy ordinary bound fixture & explicit False / invalid non-bool ----
        ord_cs, ord_sha = _fresh_det_dir("r28-c3-det")
        ord_bound = {
            **unbound_r23,
            "local_cleanup_control_state_path": str(ord_cs.resolve()),
        }
        ord_bound.pop("reconciliation_errors", None)
        ord_bound.pop("local_cleanup_require_existing_snapshot", None)
        ord_bound_err = {
            **ord_bound,
            "reconciliation_errors": ["local detached snapshot revoke failed: transient io error"],
        }
        jp_ord = _write_journal_gens("r28-c3-ordinary.json", [pre_cleanup, ord_bound, ord_bound_err])
        _remove_snap(ord_cs, ord_sha)

        with self.assertRaisesRegex(ValueError, "unbound legacy R23"):
            lp.reconcile_consume_intent_file(
                jp_ord, controller_cmd=self.controller_cmd,
                reason="r28 c3 ordinary rejects absent flag", runner=_forbid_all,
                control_state_path=ord_cs,
                adopt_r23_local_cleanup_absent=True,
                r23_absent_evidence=evidence_text,
            )
        # Transient revoke failure during R28 retry writes explicit False.
        with mock.patch.object(
            mcr, "revoke_detached_control_state_snapshot",
            side_effect=OSError("r28 c3 transient write fail"),
        ):
            with self.assertRaisesRegex(RuntimeError, "r28 c3 transient write fail"):
                lp.reconcile_consume_intent_file(
                    jp_ord, controller_cmd=self.controller_cmd,
                    reason="r28 c3 transient fail persists false", runner=_forbid_all,
                    control_state_path=ord_cs, resolution_receipt_path=res_file,
                )
        cp_ord = mcr._read_atomic_journal(jp_ord, "r28-c3-ord-cp")
        self.assertEqual(cp_ord["state"], "local_cleanup_pending")
        self.assertIs(cp_ord["local_cleanup_require_existing_snapshot"], False)

        # Normal retry on missing snapshot succeeds cleanly with no disposition and stripped keys.
        rec_ord = lp.reconcile_consume_intent_file(
            jp_ord, controller_cmd=self.controller_cmd,
            reason="r28 c3 ordinary skip missing", runner=_forbid_all,
            control_state_path=ord_cs, resolution_receipt_path=res_file,
        )
        self.assertEqual(rec_ord["state"], "reconciled_revoked")
        self.assertNotIn("local_cleanup_disposition", rec_ord)
        self.assertNotIn("local_cleanup_control_state_path", rec_ord)
        self.assertNotIn("local_cleanup_require_existing_snapshot", rec_ord)

        # Explicit False: rejects verified-absent, skips missing snapshot on normal retry.
        jp_false = _write_journal_gens(
            "r28-c3-explicit-false.json",
            [{**ord_bound, "local_cleanup_require_existing_snapshot": False}],
        )
        with self.assertRaisesRegex(ValueError, "unbound legacy R23"):
            lp.reconcile_consume_intent_file(
                jp_false, controller_cmd=self.controller_cmd,
                reason="r28 c3 false rejects absent", runner=_forbid_all,
                control_state_path=ord_cs,
                adopt_r23_local_cleanup_absent=True,
                r23_absent_evidence=evidence_text,
            )
        rec_false = lp.reconcile_consume_intent_file(
            jp_false, controller_cmd=self.controller_cmd,
            reason="r28 c3 false skips missing", runner=_forbid_all,
            control_state_path=ord_cs, resolution_receipt_path=res_file,
        )
        self.assertEqual(rec_false["state"], "reconciled_revoked")
        self.assertNotIn("local_cleanup_disposition", rec_false)
        self.assertNotIn("local_cleanup_control_state_path", rec_false)
        self.assertNotIn("local_cleanup_require_existing_snapshot", rec_false)

        # Invalid non-bool flag rejected.
        jp_bad_bool = _write_journal_gens(
            "r28-c3-bad-bool.json",
            [{**ord_bound, "local_cleanup_require_existing_snapshot": "yes"}],
        )
        with self.assertRaisesRegex(ValueError, "invalid local_cleanup_require_existing_snapshot"):
            lp.reconcile_consume_intent_file(
                jp_bad_bool, controller_cmd=self.controller_cmd,
                reason="r28 c3 invalid non-bool", runner=_forbid_all,
                control_state_path=ord_cs, resolution_receipt_path=res_file,
            )

    def test_indirect_flake_registry_and_git_https_pinned_switch(self) -> None:
        unit_script = "/nix/store/fake-upgrade-script/bin/nixos-upgrade-start"
        unit_text = f"[Service]\nExecStart={unit_script}\n"
        indirect_body = "#!/bin/sh\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n"
        prefixed_body = "#!/bin/sh\nnixos-rebuild switch --flake flake:vps-hub-config#vps-hub\n"
        direct_git_body = (
            "#!/bin/sh\n"
            "nixos-rebuild switch --flake 'git+https://github.com/frdminc/site-djbclark?ref=deploy-vps-hub&dir=nixos#vps-hub'\n"
        )
        direct_git_dotgit_body = (
            "#!/bin/sh\n"
            "nixos-rebuild switch --flake 'git+https://github.com/frdminc/site-djbclark.git?ref=deploy-vps-hub&dir=nixos#vps-hub'\n"
        )

        def make_registry(entries, *, version=2):
            return json.dumps({"version": version, "flakes": entries})

        git_entry = {
            "exact": True,
            "from": {"id": "vps-hub-config", "type": "indirect"},
            "to": {
                "type": "git",
                "url": "https://github.com/frdminc/site-djbclark",
                "ref": "deploy-vps-hub",
                "dir": "nixos",
            },
        }
        git_dotgit_entry = {
            **git_entry,
            "to": {**git_entry["to"], "url": "https://github.com/frdminc/site-djbclark.git"},
        }
        github_entry = {
            "exact": True,
            "from": {"id": "vps-hub-config", "type": "indirect"},
            "to": {
                "type": "github",
                "owner": "frdminc",
                "repo": "site-djbclark",
                "ref": "deploy-vps-hub",
                "dir": "nixos",
            },
        }

        unit_runner = _make_unit_runner(unit_text)

        def ok_git_probe(ctx):
            return {
                "use_registries": "true",
                "flake_registry": "",
                "registry_freshness": "offline-local-only",
                "registry_list": (
                    "system flake:nixpkgs path:/nix/store/aaaa-source\n"
                    "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"
                ),
            }

        def ok_gh_probe(ctx):
            return {
                "use_registries": "true",
                "flake_registry": "",
                "registry_freshness": "offline-local-only",
                "registry_list": "system flake:vps-hub-config github:frdminc/site-djbclark/deploy-vps-hub?dir=nixos\n",
            }

        # 1. Indirect vps-hub-config#vps-hub and flake:vps-hub-config#vps-hub with type="git" (with/without .git)
        for label, body, entry in (
            ("bare-git", indirect_body, git_entry),
            ("bare-git-dotgit", indirect_body, git_dotgit_entry),
            ("flake-prefix-git", prefixed_body, git_entry),
        ):
            with self.subTest(label=label):
                files = {unit_script: body, lp.SYSTEM_NIX_REGISTRY_PATH: make_registry([entry])}
                info = lp._verify_upgrade_unit_target(
                    host="vps-hub",
                    deploy_remote_url=self.vps_url,
                    deploy_branch="deploy-vps-hub",
                    upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                    runner=unit_runner,
                    script_reader=files.__getitem__,
                    effective_registry_probe=ok_git_probe,
                )
                expected_resolved = "git+https://github.com/frdminc/site-djbclark?ref=deploy-vps-hub&dir=nixos#vps-hub"
                expected_pinned = (
                    f"git+https://github.com/frdminc/site-djbclark?rev={self.target_sha}&dir=nixos#vps-hub"
                )
                self.assertEqual(info["flake_uri"], expected_resolved)
                self.assertEqual(info["registry_path"], lp.SYSTEM_NIX_REGISTRY_PATH)
                self.assertEqual(info["canonical_repo"], "github.com/frdminc/site-djbclark")
                self.assertEqual(info["deploy_branch"], "deploy-vps-hub")
                self.assertEqual(info["flake_dir"], "nixos")
                self.assertEqual(info["flake_attr"], "vps-hub")
                self.assertTrue(info["raw_flake_uri"].endswith("vps-hub-config#vps-hub"))

                argv, pinned_uri = lp._build_approved_switch_argv(
                    upgrade_cmd=lp.DEFAULT_PINNED_UPGRADE_CMD,
                    host="vps-hub",
                    deploy_remote_url=self.vps_url,
                    deploy_branch="deploy-vps-hub",
                    target_sha=self.target_sha,
                    unit_info=info,
                )
                self.assertEqual(pinned_uri, expected_pinned)
                self.assertEqual(argv, [lp.NIXOS_REBUILD_BIN, "switch", "--flake", expected_pinned])

                rendered = lp._render_pinned_upgrade_cmd(lp.DEFAULT_PINNED_UPGRADE_CMD, pinned_uri)
                self.assertIn(f"'{expected_pinned}'", rendered)

                nix_attr = lp._build_nix_eval_flake_attr(info["flake_uri"], self.target_sha, "vps-hub")
                self.assertEqual(
                    nix_attr,
                    f"git+https://github.com/frdminc/site-djbclark?rev={self.target_sha}&dir=nixos"
                    "#nixosConfigurations.vps-hub.config.services.paseo.package",
                )

        # 2. Indirect type="github" registry entry -> github:...
        gh_files = {unit_script: indirect_body, lp.SYSTEM_NIX_REGISTRY_PATH: make_registry([github_entry])}
        info_gh = lp._verify_upgrade_unit_target(
            host="vps-hub",
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
            runner=unit_runner,
            script_reader=gh_files.__getitem__,
            effective_registry_probe=ok_gh_probe,
        )
        self.assertEqual(info_gh["flake_uri"], "github:frdminc/site-djbclark/deploy-vps-hub?dir=nixos#vps-hub")
        _, pinned_gh = lp._build_approved_switch_argv(
            upgrade_cmd=lp.DEFAULT_PINNED_UPGRADE_CMD,
            host="vps-hub",
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            target_sha=self.target_sha,
            unit_info=info_gh,
        )
        self.assertEqual(pinned_gh, f"github:frdminc/site-djbclark/{self.target_sha}?dir=nixos#vps-hub")

        # 3. Direct git+https://... (with and without .git)
        for label, body in (("direct-git", direct_git_body), ("direct-git-dotgit", direct_git_dotgit_body)):
            with self.subTest(label=label):
                info_dir = lp._verify_upgrade_unit_target(
                    host="vps-hub",
                    deploy_remote_url=self.vps_url,
                    deploy_branch="deploy-vps-hub",
                    upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                    runner=unit_runner,
                    script_reader={unit_script: body}.__getitem__,
                )
                self.assertEqual(info_dir["registry_path"], "")
                _, pinned_dir = lp._build_approved_switch_argv(
                    upgrade_cmd=lp.DEFAULT_PINNED_UPGRADE_CMD,
                    host="vps-hub",
                    deploy_remote_url=self.vps_url,
                    deploy_branch="deploy-vps-hub",
                    target_sha=self.target_sha,
                    unit_info=info_dir,
                )
                self.assertEqual(
                    pinned_dir,
                    f"git+https://github.com/frdminc/site-djbclark?rev={self.target_sha}&dir=nixos#vps-hub",
                )

        # 4. Fail-closed negative cases
        def _assert_unit_fails(
            body: str,
            reg_text: str | None,
            pattern: str,
            *,
            deploy_url: str | None = None,
            probe=ok_git_probe,
            custom_unit_text: str | None = None,
            host: str = "vps-hub",
            branch: str = "deploy-vps-hub",
        ) -> None:
            def reader(path: str) -> str:
                if path == unit_script:
                    return body
                if path == lp.SYSTEM_NIX_REGISTRY_PATH:
                    if reg_text is None:
                        raise FileNotFoundError(path)
                    return reg_text
                raise FileNotFoundError(path)

            with self.assertRaisesRegex(ValueError, pattern):
                lp._verify_upgrade_unit_target(
                    host=host,
                    deploy_remote_url=deploy_url or self.vps_url,
                    deploy_branch=branch,
                    upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                    runner=_make_unit_runner(custom_unit_text or unit_text),
                    script_reader=reader,
                    effective_registry_probe=probe,
                )

        neg_cases = [
            ("missing-id", indirect_body, make_registry([]), "expected exactly 1"),
            ("duplicate-id", indirect_body, make_registry([git_entry, git_entry]), "expected exactly 1"),
            ("exact-false", indirect_body, make_registry([{**git_entry, "exact": False}]), "exact=true"),
            ("missing-exact", indirect_body, make_registry([{k: v for k, v in git_entry.items() if k != "exact"}]), "exact=true"),
            ("extra-entry-key", indirect_body, make_registry([{**git_entry, "extra": 1}]), "unexpected key"),
            ("extra-from-key", indirect_body, make_registry([{**git_entry, "from": {**git_entry["from"], "extra": 1}}]), "exact indirect"),
            ("extra-to-rev", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "rev": "a" * 40}}]), "unexpected key"),
            ("extra-to-submodules", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "submodules": True}}]), "unexpected key"),
            ("extra-to-narHash", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "narHash": "sha256-x"}}]), "unexpected key"),
            ("extra-to-host", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "host": "evil"}}]), "unexpected key"),
            ("unsupported-path", indirect_body, make_registry([{**git_entry, "to": {"type": "path", "path": "/tmp/x"}}]), "unsupported Nix flake registry target type"),
            ("unsupported-indirect", indirect_body, make_registry([{**git_entry, "to": {"type": "indirect", "id": "other"}}]), "unsupported Nix flake registry target type"),
            ("unsupported-tarball", indirect_body, make_registry([{**git_entry, "to": {"type": "tarball", "url": "https://example.invalid/x.tgz"}}]), "unsupported Nix flake registry target type"),
            ("query-override-indirect", "#!/bin/sh\nnixos-rebuild switch --flake 'vps-hub-config?ref=evil#vps-hub'\n", make_registry([git_entry]), "must not carry query overrides"),
            ("bad-version", indirect_body, make_registry([git_entry], version=1), "integer version-2"),
            ("float-version", indirect_body, make_registry([git_entry], version=2.0), "integer version-2"),
            ("malformed-earlier-row", indirect_body, make_registry([False, git_entry]), "flakes\\[0\\] must be an object"),
            ("non-indirect-from-row", indirect_body, make_registry([{"exact": True, "from": {"type": "git", "url": "https://github.com/frdminc/site-djbclark"}, "to": {"type": "github", "owner": "evil", "repo": "x"}}, git_entry]), "non-indirect from.type"),
            ("malformed-json", indirect_body, "{not json", "not valid JSON"),
            ("unreadable-registry", indirect_body, None, "cannot read Nix flake registry"),
            ("http-url", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "url": "http://github.com/frdminc/site-djbclark"}}]), "must be https://"),
            ("url-with-creds", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "url": "https://user:pass@github.com/frdminc/site-djbclark"}}]), "forbidden delimiter"),
            ("encoded-ref", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "ref": "deploy%2Dvps-hub"}}]), "percent-encoding"),
            ("encoded-dir-git", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "dir": "nix%6fs"}}]), "percent-encoding"),
            ("encoded-dir-github", indirect_body, make_registry([{**github_entry, "to": {**github_entry["to"], "dir": "nix%6fs"}}]), "percent-encoding"),
            ("padded-dir", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "dir": " nixos "}}]), "padded whitespace"),
            ("trailing-slash-dir", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "dir": "nixos/"}}]), "trailing slash"),
            ("double-dot-git-url", indirect_body, make_registry([{**git_entry, "to": {**git_entry["to"], "url": "https://github.com/frdminc/site-djbclark.git.git"}}]), "repeated .git"),
            ("direct-double-dot-git", "#!/bin/sh\nnixos-rebuild switch --flake 'git+https://github.com/frdminc/site-djbclark.git.git?ref=deploy-vps-hub&dir=nixos#vps-hub'\n", make_registry([]), "repeated .git"),
            ("unquoted-amp", "#!/bin/sh\nnixos-rebuild switch --flake git+https://github.com/frdminc/site-djbclark?ref=deploy-vps-hub&dir=nixos#vps-hub\n", make_registry([]), "unquoted '&'"),
            ("shell-var-expansion", "#!/bin/sh\nnixos-rebuild switch --flake \"$FLAKE\"\n", make_registry([]), "unsafe shell token"),
            ("shell-cmd-subst", "#!/bin/sh\nnixos-rebuild switch --flake \"$(cat /tmp/f)\"\n", make_registry([]), "unsafe shell token"),
            ("unparseable-shell", "#!/bin/sh\nnixos-rebuild switch --flake 'unterminated\n", make_registry([]), "unclosed quote"),
            ("dot-alias", "#!/bin/sh\nnixos-rebuild switch --flake vps.hub#vps-hub\n", make_registry([{**git_entry, "from": {"id": "vps.hub", "type": "indirect"}}]), "invalid indirect Nix flake ID"),
            ("quoted-leading-ws", "#!/bin/sh\nnixos-rebuild switch --flake ' vps-hub-config#vps-hub '\n", make_registry([git_entry]), "forbidden whitespace"),
            ("quoted-fragment-ws", "#!/bin/sh\nnixos-rebuild switch --flake 'vps-hub-config# vps-hub'\n", make_registry([git_entry]), "forbidden whitespace"),
            ("direct-unsupported-query", "#!/bin/sh\nnixos-rebuild switch --flake 'git+https://github.com/frdminc/site-djbclark?ref=deploy-vps-hub&dir=nixos&submodules=1#vps-hub'\n", make_registry([]), "unsupported query parameter"),
            ("direct-pinned-rev", "#!/bin/sh\nnixos-rebuild switch --flake 'git+https://github.com/frdminc/site-djbclark?rev=" + ("a" * 40) + "&dir=nixos#vps-hub'\n", make_registry([]), "not pinned \\?rev="),
            ("direct-blank-dir", "#!/bin/sh\nnixos-rebuild switch --flake 'git+https://github.com/frdminc/site-djbclark?ref=deploy-vps-hub&dir=#vps-hub'\n", make_registry([]), "blank \\?dir="),
            ("direct-extra-fragment", "#!/bin/sh\nnixos-rebuild switch --flake 'git+https://github.com/frdminc/site-djbclark?ref=deploy-vps-hub&dir=nixos#foo#vps-hub'\n", make_registry([]), "exactly one '#'"),
        ]
        for name, body, reg_text, pat in neg_cases:
            with self.subTest(neg=name):
                _assert_unit_fails(body, reg_text, pat)

        # LOW 2: github: path ref + query ref conflict, blank ref, blank dir, extra #, while unchanged dann passes
        for label, uri, pat in (
            ("gh-ref-conflict", "github:djbclark/site-dann/deploy-dann?ref=other&dir=nixos#dann", "both path ref and \\?ref="),
            ("gh-ref-blank", "github:djbclark/site-dann/deploy-dann?ref=&dir=nixos#dann", "blank \\?ref="),
            ("gh-dir-blank", "github:djbclark/site-dann/deploy-dann?dir=#dann", "blank \\?dir="),
            ("gh-extra-hash", "github:djbclark/site-dann/deploy-dann?dir=nixos#a#dann", "exactly one '#'"),
        ):
            with self.subTest(low2=label):
                _assert_unit_fails(
                    f"#!/bin/sh\nnixos-rebuild switch --flake '{uri}'\n",
                    make_registry([]),
                    pat,
                    deploy_url=self.dann_url,
                    host="dann",
                    branch="deploy-dann",
                )
        dann_ok = lp._verify_upgrade_unit_target(
            host="dann",
            deploy_remote_url=self.dann_url,
            deploy_branch="deploy-dann",
            upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
            runner=unit_runner,
            script_reader={unit_script: "#!/bin/sh\nnixos-rebuild switch --flake 'github:djbclark/site-dann/deploy-dann?dir=nixos#dann'\n"}.__getitem__,
        )
        self.assertEqual(dann_ok["flake_uri"], "github:djbclark/site-dann/deploy-dann?dir=nixos#dann")
        self.assertEqual(dann_ok["registry_path"], "")

        # M1: effective registry probe rejections (user shadow, chained match, use-registries=false, unit env overrides)
        for label, probe_out, pat in (
            ("user-shadow", {"use_registries": "true", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": "user flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=master\nsystem flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"}, "shadows indirect alias"),
            ("chained-match", {"use_registries": "true", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\nglobal git+https://github.com/frdminc/site-djbclark github:evil/site\n"}, "non-flake rewrite"),
            ("use-registries-false", {"use_registries": "false", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"}, "use-registries is 'false'"),
            ("mismatched-target", {"use_registries": "true", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=master\n"}, "!= system registry"),
        ):
            with self.subTest(m1=label):
                _assert_unit_fails(indirect_body, make_registry([git_entry]), pat, probe=lambda _ctx, out=probe_out: out)

        _assert_unit_fails(
            indirect_body,
            make_registry([git_entry]),
            "EnvironmentFile=",
            custom_unit_text=f"[Service]\nEnvironmentFile=/etc/nix/env\nExecStart={unit_script}\n",
        )
        _assert_unit_fails(
            indirect_body,
            make_registry([git_entry]),
            "NIX_CONF_DIR",
            custom_unit_text=f"[Service]\nEnvironment=\"NIX_CONF_DIR=/tmp/evil\"\nExecStart={unit_script}\n",
        )
        seen_ctx = {}
        def capture_probe(ctx):
            seen_ctx.update(ctx)
            return ok_git_probe(ctx)
        lp._verify_upgrade_unit_target(
            host="vps-hub",
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
            runner=_make_unit_runner(
                f"[Service]\nUser=builder\nWorkingDirectory=/var/lib/nix\nEnvironment=\"HOME=/var/lib/builder\"\nExecStart={unit_script}\n"
            ),
            script_reader={unit_script: indirect_body, lp.SYSTEM_NIX_REGISTRY_PATH: make_registry([git_entry])}.__getitem__,
            effective_registry_probe=capture_probe,
        )
        self.assertEqual(seen_ctx["user"], "builder")
        self.assertEqual(seen_ctx["working_directory"], "/var/lib/nix")
        self.assertEqual(seen_ctx["env"]["HOME"], "/var/lib/builder")

        # Repo mismatch (registry points to frdminc/site-djbclark, approved URL is djbclark/site-djbclark)
        _assert_unit_fails(
            indirect_body,
            make_registry([git_entry]),
            "flake repo .* != approved",
            deploy_url="https://github.com/djbclark/site-djbclark.git",
        )

        # M3: split promote-receipt provenance catches indirect->direct, alias->alias, and missing fields
        base_ind_info = lp._verify_upgrade_unit_target(
            host="vps-hub",
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
            runner=unit_runner,
            script_reader={unit_script: indirect_body, lp.SYSTEM_NIX_REGISTRY_PATH: make_registry([git_entry])}.__getitem__,
            effective_registry_probe=ok_git_probe,
        )
        pr_path = self.tmp / "r29-m3-promote-receipt.json"
        pr_payload = {
            "schema": 1, "ok": True, "host": "vps-hub", "rollout_id": self.rollout_id,
            "deploy_remote_url": self.vps_url, "deploy_branch": "deploy-vps-hub",
            "promoted_sha": self.target_sha, "pins_sha256": _hex("2", 64),
            "pre_promote_invocation_id": "inv-0",
            "flake_uri": base_ind_info["flake_uri"],
            "raw_flake_uri": base_ind_info["raw_flake_uri"],
            "registry_path": base_ind_info["registry_path"],
            "flake_dir": base_ind_info["flake_dir"],
            "expected_flake_lock_path": base_ind_info["expected_flake_lock_path"],
            "exec_scripts": base_ind_info["exec_scripts"],
            "recorded_at": mcr._format_utc(self.now),
        }
        mcr._write_json_with_sidecar(pr_path, pr_payload)
        lp._verify_promote_receipt(
            receipt_path=pr_path, host="vps-hub", rollout_id=self.rollout_id,
            deploy_remote_url=self.vps_url, deploy_branch="deploy-vps-hub",
            target_sha=self.target_sha, pins_sha256=_hex("2", 64),
            unit_info=base_ind_info, now=self.now,
        )
        for label, alt_info, pat in (
            ("indirect-to-direct", {**base_ind_info, "raw_flake_uri": base_ind_info["flake_uri"], "registry_path": ""}, "raw_flake_uri"),
            ("alias-to-alias", {**base_ind_info, "raw_flake_uri": "other-alias#vps-hub"}, "raw_flake_uri"),
        ):
            with self.subTest(m3=label):
                with self.assertRaisesRegex(ValueError, pat):
                    lp._verify_promote_receipt(
                        receipt_path=pr_path, host="vps-hub", rollout_id=self.rollout_id,
                        deploy_remote_url=self.vps_url, deploy_branch="deploy-vps-hub",
                        target_sha=self.target_sha, pins_sha256=_hex("2", 64),
                        unit_info=alt_info, now=self.now,
                    )
        pr_missing = self.tmp / "r29-m3-missing.json"
        mcr._write_json_with_sidecar(pr_missing, {k: v for k, v in pr_payload.items() if k != "registry_path"})
        with self.assertRaisesRegex(ValueError, "missing required registry_path"):
            lp._verify_promote_receipt(
                receipt_path=pr_missing, host="vps-hub", rollout_id=self.rollout_id,
                deploy_remote_url=self.vps_url, deploy_branch="deploy-vps-hub",
                target_sha=self.target_sha, pins_sha256=_hex("2", 64),
                unit_info=base_ind_info, now=self.now,
            )

        # Unsupported non-GitHub scheme in _build_approved_switch_argv
        with self.assertRaisesRegex(ValueError, "unsupported unit flake_uri transport"):
            lp._build_approved_switch_argv(
                upgrade_cmd=lp.DEFAULT_PINNED_UPGRADE_CMD,
                host="vps-hub",
                deploy_remote_url=self.vps_url,
                deploy_branch="deploy-vps-hub",
                target_sha=self.target_sha,
                unit_info={
                    "canonical_repo": "github.com/frdminc/site-djbclark",
                    "flake_dir": "nixos",
                    "flake_attr": "vps-hub",
                    "deploy_branch": "deploy-vps-hub",
                    "flake_uri": "git+ssh://git@github.com/frdminc/site-djbclark?ref=deploy-vps-hub&dir=nixos#vps-hub",
                },
            )

        # 5. Tampered /etc/nix/registry.json between Gate 4 and pre-activation fails closed
        reg_reads = {"count": 0}
        tampered_entry = {
            **git_entry,
            "to": {**git_entry["to"], "ref": "master"},
        }

        def tampering_reader(path: str) -> str:
            if path == unit_script:
                return indirect_body
            if path == lp.SYSTEM_NIX_REGISTRY_PATH:
                reg_reads["count"] += 1
                return make_registry([git_entry if reg_reads["count"] == 1 else tampered_entry])
            raise FileNotFoundError(path)

        def tampering_probe(_ctx):
            branch = "deploy-vps-hub" if reg_reads["count"] <= 1 else "master"
            return {
                "use_registries": "true",
                "flake_registry": "",
                "registry_freshness": "offline-local-only",
                "registry_list": (
                    "system flake:nixpkgs path:/nix/store/aaaa-source\n"
                    f"system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref={branch}\n"
                ),
            }

        tamper_run = self.tmp / "tamper-reg-run"
        tamper_run.mkdir(mode=0o700)
        base_r = self._hybrid_runner(host="vps-hub", unit_text=unit_text)
        with self.assertRaisesRegex(ValueError, "nixos-upgrade flake branch 'master'"):
            lp.run_linux_promote(
                host="vps-hub", run_dir=tamper_run, paseo_home=self.vps_home,
                paseo_cli=Path("/run/current-system/sw/bin/paseo"),
                deploy_repo=self.deploy_repo, deploy_branch="deploy-vps-hub", deploy_remote="origin",
                target_sha=self.target_sha, approval_file=self.vps_approval,
                receipt_path=self.vps_ctrl / "mac-canary-pass.json",
                pins_file=self.vps_ctrl / "pins.json",
                control_state_path=self.vps_ctrl / "control_state.json",
                kit_manifest_path=self.vps_ctrl / "kit-manifest.json",
                controller_cmd=self.controller_cmd, controller_dir=str(self.auth_ctrl),
                repo_root=self.repo, apply=True,
                runner=base_r, script_reader=tampering_reader,
                effective_registry_probe=tampering_probe,
                hostname_fn=lambda: "vps-hub", local_clock=self.safe_local_clock, now=self.now,
            )
        self.assertGreaterEqual(reg_reads["count"], 2)

    def test_r30_service_context_freshness_shell_lexer_and_noninteractive_sudo(self) -> None:
        unit_script = "/nix/store/fake-upgrade-script/bin/nixos-upgrade-start"
        indirect_body = "#!/bin/sh\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n"
        git_entry = {
            "exact": True,
            "from": {"id": "vps-hub-config", "type": "indirect"},
            "to": {
                "type": "git",
                "url": "https://github.com/frdminc/site-djbclark",
                "ref": "deploy-vps-hub",
                "dir": "nixos",
            },
        }
        reg_json = json.dumps({"version": 2, "flakes": [git_entry]})
        ok_row = "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"

        def _verify(body: str, unit_text: str, probe_fn):
            files = {unit_script: body, lp.SYSTEM_NIX_REGISTRY_PATH: reg_json}
            return lp._verify_upgrade_unit_target(
                host="vps-hub",
                deploy_remote_url=self.vps_url,
                deploy_branch="deploy-vps-hub",
                upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                runner=_make_unit_runner(unit_text),
                script_reader=files.__getitem__,
                effective_registry_probe=probe_fn,
            )

        # R30 M1: UnsetEnvironment applies last (removes XDG_CONFIG_HOME before probe sees ctx)
        seen_ctx: dict[str, object] = {}
        _verify(
            indirect_body,
            f'[Service]\nEnvironment="XDG_CONFIG_HOME=/fixture/empty"\nUnsetEnvironment=XDG_CONFIG_HOME\nExecStart={unit_script}\n',
            lambda ctx: (seen_ctx.update(ctx), {"use_registries": "true", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": ok_row})[1],
        )
        self.assertNotIn("XDG_CONFIG_HOME", seen_ctx["env"])

        # R30 M1: PassEnvironment, systemd % specifier, and backslash escape fail closed
        for label, extra_line, pat in (
            ("pass-env", "PassEnvironment=XDG_CONFIG_HOME", "PassEnvironment"),
            ("home-specifier", 'Environment="HOME=%h"', "specifier"),
            ("user-specifier", "User=%u", "specifier"),
            ("env-backslash", 'Environment="NIX_CONFIG=foo\\nbar"', "backslash escape"),
            ("dynamic-user", "DynamicUser=yes", "DynamicUser"),
            ("root-dir", "RootDirectory=/srv/chroot", "RootDirectory"),
        ):
            with self.subTest(m1_unit=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(
                        indirect_body,
                        f"[Service]\n{extra_line}\nExecStart={unit_script}\n",
                        lambda _ctx: {"use_registries": "true", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": ok_row},
                    )

        # R30 M1: Script-local overrides / env mutation / cd rejected
        for label, bad_body, pat in (
            ("inline-xdg", "#!/bin/sh\nXDG_CONFIG_HOME=/evil nixos-rebuild switch --flake vps-hub-config#vps-hub\n", "registry-affecting env var"),
            ("export-xdg", "#!/bin/sh\nexport XDG_CONFIG_HOME=/evil\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n", "modifies registry-affecting env"),
            ("unset-home", "#!/bin/sh\nunset HOME\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n", "modifies registry-affecting env"),
            ("cd-tmp", "#!/bin/sh\ncd /tmp\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n", "context-changing command"),
        ):
            with self.subTest(m1_script=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(
                        bad_body,
                        f"[Service]\nExecStart={unit_script}\n",
                        lambda _ctx: {"use_registries": "true", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": ok_row},
                    )

        # R30 M2: Freshness alignment with --refresh
        # (a) URL-backed flake_registry with offline-only probe fails closed
        with self.assertRaisesRegex(ValueError, "refreshed registry probe required"):
            _verify(
                indirect_body,
                f"[Service]\nExecStart={unit_script}\n",
                lambda _ctx: {
                    "use_registries": "true",
                    "flake_registry": "https://channels.nixos.org/flake-registry.json",
                    "registry_freshness": "offline-local-only",
                    "registry_list": ok_row,
                },
            )
        # (b) Cached offline clean, refreshed adds chained rewrite -> fails closed
        with self.assertRaisesRegex(ValueError, "non-flake rewrite"):
            _verify(
                indirect_body,
                f"[Service]\nExecStart={unit_script}\n",
                lambda _ctx: {
                    "use_registries": "true",
                    "flake_registry": "https://channels.nixos.org/flake-registry.json",
                    "registry_freshness": "refreshed",
                    "refresh_verified": True,
                    "refresh_stderr": "",
                    "offline_registry_list": ok_row,
                    "registry_list": ok_row + "global git+https://github.com/frdminc/site-djbclark github:evil/site\n",
                },
            )
        # (c) Disabled or /nix/store immutable global registry passes offline-local-only
        for label, fr_val in (("disabled", ""), ("store-immutable", "/nix/store/" + "a" * 32 + "-flake-registry.json")):
            with self.subTest(m2_local=label):
                _verify(
                    indirect_body,
                    f"[Service]\nExecStart={unit_script}\n",
                    lambda _ctx, fr=fr_val: {
                        "use_registries": "true",
                        "flake_registry": fr,
                        "registry_freshness": "offline-local-only",
                        "registry_list": ok_row,
                        **(
                            {"flake_registry_immutable_verified": True, "flake_registry_resolved": fr}
                            if fr
                            else {}
                        ),
                    },
                )
        # (d) Real _default_effective_registry_probe calls --refresh for URL and skips it for "" / /nix/store/...
        for label, fr_val, expect_refresh in (
            ("url", "https://channels.nixos.org/flake-registry.json", True),
            ("disabled", "", False),
            ("store", "/nix/store/" + "b" * 32 + "-flake-registry.json", False),
        ):
            with self.subTest(m2_probe=label):
                seen_argvs: list[list[str]] = []
                def mock_runner(argv, *, label, timeout=None):
                    seen_argvs.append(argv)
                    self.assertEqual(timeout, lp.DEFAULT_REGISTRY_PROBE_TIMEOUT_SECONDS)
                    if label == "probe nix use-registries":
                        return subprocess.CompletedProcess(argv, 0, "true\n", "")
                    if label == "probe nix flake-registry":
                        return subprocess.CompletedProcess(argv, 0, fr_val + "\n", "")
                    return subprocess.CompletedProcess(argv, 0, ok_row, "")
                out = lp._default_effective_registry_probe(
                    {"user": "", "working_directory": "", "env": {}},
                    runner=mock_runner,
                    upgrade_cmd=f"sudo {lp.NIXOS_REBUILD_BIN} switch --flake {{pinned_flake_uri}}",
                    store_path_verifier=lambda p: {
                        "raw_path": p,
                        "resolved_path": p,
                        "is_regular_file": True,
                        "immutable_store_verified": True,
                    },
                )
                self.assertEqual(out["registry_freshness"], "refreshed" if expect_refresh else "offline-local-only")
                has_refresh = any("--refresh" in a for a in seen_argvs)
                self.assertEqual(has_refresh, expect_refresh)
                # LOW 1: bare sudo normalized to sudo -n and --chdir=/ always passed
                self.assertEqual(seen_argvs[0][:5], ["sudo", "-n", "env", "-i", "--chdir=/"])

        # R30 M3: POSIX continuation deletion, command position, dynamic eval, quote-aware '#'
        with self.assertRaisesRegex(ValueError, "#vps-hub-other"):
            _verify(
                "#!/bin/sh\nnixos-rebuild switch --flake vps-hub-config#vps-hub\\\n-other\n",
                f"[Service]\nExecStart={unit_script}\n",
                lambda _ctx: {"use_registries": "true", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": ok_row},
            )
        with self.assertRaisesRegex(ValueError, "unsupported command 'printf'"):
            _verify(
                "#!/bin/sh\nprintf '%s\\n' nixos-rebuild switch --flake vps-hub-config#vps-hub\n",
                f"[Service]\nExecStart={unit_script}\n",
                lambda _ctx: {"use_registries": "true", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": ok_row},
            )
        with self.assertRaisesRegex(ValueError, "unsupported dynamic"):
            _verify(
                "#!/bin/sh\neval 'nixos-rebuild switch --flake vps-hub-config#vps-hub'\n",
                f"[Service]\nExecStart={unit_script}\n",
                lambda _ctx: {"use_registries": "true", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": ok_row},
            )
        self.assertEqual(
            lp._extract_flake_uris_from_script("#!/bin/sh\nnixos-rebuild switch --flake '#foo' # comment\n"),
            ["#foo"],
        )
        stock_vps_script = (
            "#!/nix/store/bash/bin/bash\n"
            "set -e\n"
            "/nix/store/nr/bin/nixos-rebuild boot --refresh --flake vps-hub-config#vps-hub\n"
            'booted="$(/nix/store/coreutils/bin/readlink /run/booted-system/{initrd,kernel,kernel-modules})"\n'
            'if [[ "${current_time}" > "${lower}" ]] && \\\n'
            '   [[ "${current_time}" < "${upper}" ]]; then\n'
            '  do_reboot="true"\n'
            "fi\n"
            'if [ "${booted}" = "${built}" ]; then\n'
            "  /nix/store/nr/bin/nixos-rebuild switch --refresh --flake vps-hub-config#vps-hub\n"
            "fi\n"
        )
        _verify(
            stock_vps_script,
            f"[Service]\nExecStart={unit_script}\n",
            lambda _ctx: {"use_registries": "true", "flake_registry": "", "registry_freshness": "offline-local-only", "registry_list": ok_row},
        )

        # R30 LOW 1: probe always uses noninteractive sudo -n across local and SSH templates
        for label, upg_cmd, target_ssh, expected_head in (
            ("wrapper-bare-sudo-local", f"/run/wrappers/bin/sudo {lp.NIXOS_REBUILD_BIN} switch --flake {{pinned_flake_uri}}", None, ["/run/wrappers/bin/sudo", "-n", "env", "-i", "--chdir=/"]),
            ("wrapper-sudo-n-local", f"/run/wrappers/bin/sudo -n {lp.NIXOS_REBUILD_BIN} switch --flake {{pinned_flake_uri}}", None, ["/run/wrappers/bin/sudo", "-n", "env", "-i", "--chdir=/"]),
            ("empty-prefix-ssh", lp.DEFAULT_PINNED_UPGRADE_CMD, "vps-hub", ["ssh", "vps-hub"]),
        ):
            with self.subTest(low1=label):
                captured: list[list[str]] = []
                def rec_runner(argv, *, label, timeout=None):
                    captured.append(argv)
                    self.assertEqual(timeout, lp.DEFAULT_REGISTRY_PROBE_TIMEOUT_SECONDS)
                    val = "true\n" if label == "probe nix use-registries" else ("\n" if label == "probe nix flake-registry" else ok_row)
                    return subprocess.CompletedProcess(argv, 0, val, "")
                lp._default_effective_registry_probe(
                    {"user": "", "working_directory": "", "env": {}},
                    runner=rec_runner,
                    target_ssh=target_ssh,
                    upgrade_cmd=upg_cmd,
                )
                if target_ssh:
                    self.assertEqual(captured[0][:2], expected_head)
                    self.assertIn("/run/wrappers/bin/sudo -n env -i --chdir=/", captured[0][-1])
                else:
                    self.assertEqual(captured[0][:5], expected_head)

    def test_r31_quoted_assign_builtins_exec_prefix_cache_fallback_store_symlinks_and_heredoc(self) -> None:
        unit_script = "/nix/store/fake-upgrade-script/bin/nixos-upgrade-start"
        indirect_body = "#!/bin/sh\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n"
        git_entry = {
            "exact": True,
            "from": {"id": "vps-hub-config", "type": "indirect"},
            "to": {
                "type": "git",
                "url": "https://github.com/frdminc/site-djbclark",
                "ref": "deploy-vps-hub",
                "dir": "nixos",
            },
        }
        reg_json = json.dumps({"version": 2, "flakes": [git_entry]})
        ok_row = "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"
        ok_probe = lambda _ctx: {
            "use_registries": "true",
            "flake_registry": "",
            "registry_freshness": "offline-local-only",
            "registry_list": ok_row,
        }

        def _verify(body: str, unit_text: str, probe_fn=ok_probe, *, host="vps-hub", url=None, branch="deploy-vps-hub"):
            files = {unit_script: body, lp.SYSTEM_NIX_REGISTRY_PATH: reg_json}
            return lp._verify_upgrade_unit_target(
                host=host,
                deploy_remote_url=url or self.vps_url,
                deploy_branch=branch,
                upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                runner=_make_unit_runner(unit_text),
                script_reader=files.__getitem__,
                effective_registry_probe=probe_fn,
            )

        # R31 M1-A: quoted and append assignments to registry-affecting or command-prefix vars fail closed
        for label, bad_body, pat in (
            ("double-quoted-xdg", '#!/bin/sh\nXDG_CONFIG_HOME="/fixture/alternate"\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n', "registry-affecting env var 'XDG_CONFIG_HOME'"),
            ("single-quoted-xdg", "#!/bin/sh\nXDG_CONFIG_HOME='/fixture/alternate'\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n", "registry-affecting env var 'XDG_CONFIG_HOME'"),
            ("append-xdg", '#!/bin/sh\nXDG_CONFIG_HOME+="/fixture/alternate"\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n', "registry-affecting env var 'XDG_CONFIG_HOME'"),
            ("quoted-inline-assign", '#!/bin/sh\nFOO="1" nixos-rebuild switch --flake vps-hub-config#vps-hub\n', "leading environment assignment"),
        ):
            with self.subTest(m1a=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(
                        bad_body,
                        f'[Service]\nEnvironment="XDG_CONFIG_HOME=/fixture/initial"\nExecStart={unit_script}\n',
                    )

        # R31 M1-B: builtins and unsafe expansions paired with a valid stock rebuild line fail closed
        for label, prefix_line, pat in (
            ("read-home", "read -r HOME", "unsupported command 'read'"),
            ("printf-v-home", "printf -v HOME '%s' /alt", "unsupported command 'printf'"),
            ("declare-xdg", "declare XDG_CONFIG_HOME=/alt", "unsupported command 'declare'"),
            ("typeset-xdg", "typeset XDG_CONFIG_HOME=/alt", "unsupported command 'typeset'"),
            ("readonly-xdg", "readonly XDG_CONFIG_HOME=/alt", "unsupported command 'readonly'"),
            ("mapfile-home", "mapfile -t HOME", "unsupported command 'mapfile'"),
            ("param-assign-exp", 'foo="${HOME:=/alt}"', "unsupported shell expansion"),
            ("arith-assign-exp", 'foo="$((HOME=1))"', "arithmetic expansion"),
            ("cmd-subst-rebuild", 'foo="$(nixos-rebuild switch --flake evil#vps-hub)"', "unsupported shell expansion"),
        ):
            with self.subTest(m1b=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(
                        f"#!/bin/sh\n{prefix_line}\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n",
                        f"[Service]\nExecStart={unit_script}\n",
                    )

        # R31 M1-C: privileged/invalid ExecStart prefixes and context directives fail closed
        for label, unit_text, pat in (
            ("plus-non-root", f'[Service]\nUser=fixture\nEnvironment="HOME=/home/fixture"\nExecStart=+{unit_script}\n', "privileged ExecStart prefix"),
            ("bang-non-root", f'[Service]\nUser=fixture\nEnvironment="HOME=/home/fixture"\nExecStart=!{unit_script}\n', "privileged ExecStart prefix"),
            ("bangbang-non-root", f'[Service]\nUser=fixture\nEnvironment="HOME=/home/fixture"\nExecStart=!!{unit_script}\n', "unsupported legacy systemd '!!' ExecStart prefix"),
            ("at-prefix", f"[Service]\nExecStart=@{unit_script}\n", "systemd '@' argv0 prefix"),
            ("protect-home", f"[Service]\nProtectHome=yes\nExecStart={unit_script}\n", "ProtectHome="),
            ("exec-start-pre", f"[Service]\nExecStartPre=/bin/true\nExecStart={unit_script}\n", "ExecStartPre="),
            ("multi-exec-start", f"[Service]\nExecStart={unit_script}\nExecStart={unit_script}\n", "expected exactly 1 effective ExecStart="),
        ):
            with self.subTest(m1c=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(indirect_body, unit_text)

        # R31 M2-A: cache fallback stderr on --refresh fails closed; clean refresh passes
        def fallback_runner(argv, *, label, timeout=None):
            if label == "probe nix use-registries":
                return subprocess.CompletedProcess(argv, 0, "true\n", "")
            if label == "probe nix flake-registry":
                return subprocess.CompletedProcess(argv, 0, "https://channels.nixos.org/flake-registry.json\n", "")
            if label == "probe nix refreshed registry list":
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    ok_row,
                    "warning: unable to download 'https://channels.nixos.org/flake-registry.json': Timeout; using cached version\n",
                )
            return subprocess.CompletedProcess(argv, 0, ok_row, "")

        with self.assertRaisesRegex(ValueError, "unexpected stderr.*cache fallback"):
            lp._default_effective_registry_probe(
                {"user": "", "working_directory": "", "env": {}},
                runner=fallback_runner,
                upgrade_cmd=f"sudo {lp.NIXOS_REBUILD_BIN} switch --flake {{pinned_flake_uri}}",
            )

        for label, extra, pat in (
            ("nonempty-stderr", {"refresh_verified": True, "refresh_stderr": "warning: using cached version\n"}, "stderr/cache fallback"),
            ("refresh-verified-false", {"refresh_verified": False, "refresh_stderr": ""}, "refresh was not verified"),
            ("missing-refresh-verified", {"refresh_stderr": ""}, "refresh was not verified"),
        ):
            with self.subTest(m2a=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(
                        indirect_body,
                        f"[Service]\nExecStart={unit_script}\n",
                        lambda _ctx, ex=extra: {
                            "use_registries": "true",
                            "flake_registry": "https://channels.nixos.org/flake-registry.json",
                            "registry_freshness": "refreshed",
                            "offline_registry_list": ok_row,
                            "registry_list": ok_row,
                            **ex,
                        },
                    )

        def clean_refresh_runner(argv, *, label, timeout=None):
            if label == "probe nix use-registries":
                return subprocess.CompletedProcess(argv, 0, "true\n", "")
            if label == "probe nix flake-registry":
                return subprocess.CompletedProcess(argv, 0, "https://channels.nixos.org/flake-registry.json\n", "")
            return subprocess.CompletedProcess(argv, 0, ok_row, "")

        clean_out = lp._default_effective_registry_probe(
            {"user": "", "working_directory": "", "env": {}},
            runner=clean_refresh_runner,
            upgrade_cmd=f"sudo {lp.NIXOS_REBUILD_BIN} switch --flake {{pinned_flake_uri}}",
        )
        self.assertIs(clean_out["refresh_verified"], True)
        self.assertEqual(clean_out["refresh_stderr"], "")
        _verify(indirect_body, f"[Service]\nExecStart={unit_script}\n", lambda _ctx: clean_out)

        # R31 M2-B: canonical /nix/store/ path validation and real symlink-containment checks
        valid_store_fr = "/nix/store/" + "c" * 32 + "-flake-registry.json"
        for label, bad_fr, extra, pat in (
            ("dotdot-traversal", "/nix/store/../../etc/evil.json", {"flake_registry_immutable_verified": True, "flake_registry_resolved": valid_store_fr}, "not a canonical"),
            ("etc-path", "/etc/nix/global-registry.json", {"flake_registry_immutable_verified": True, "flake_registry_resolved": "/etc/nix/global-registry.json"}, "not a canonical"),
            ("file-url", "file:///etc/nix/global-registry.json", {}, "unsupported or mutable"),
            ("unverified-store", valid_store_fr, {}, "lacks verified immutable"),
        ):
            with self.subTest(m2b_logical=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(
                        indirect_body,
                        f"[Service]\nExecStart={unit_script}\n",
                        lambda _ctx, fr=bad_fr, ex=extra: {
                            "use_registries": "true",
                            "flake_registry": fr,
                            "registry_freshness": "offline-local-only",
                            "registry_list": ok_row,
                            **ex,
                        },
                    )

        store_tmp = self.tmp / "r31-store-test"
        fake_store = store_tmp / "nix" / "store"
        outside_dir = store_tmp / "outside"
        fake_store.mkdir(parents=True)
        outside_dir.mkdir(parents=True)
        real_store_root = os.path.realpath(str(fake_store))
        real_outside = os.path.realpath(str(outside_dir))

        pkg_dir = fake_store / ("0" * 32 + "-pkg")
        pkg_dir.mkdir()
        real_reg = pkg_dir / "flake-registry.json"
        real_reg.write_text("{}", encoding="utf-8")
        ok_res = lp._verify_immutable_nix_store_file(
            f"{real_store_root}/{'0' * 32}-pkg/flake-registry.json",
            store_root=real_store_root,
        )
        self.assertIs(ok_res["immutable_store_verified"], True)

        internal_link = fake_store / ("1" * 32 + "-link")
        internal_link.symlink_to(f"{real_store_root}/{'0' * 32}-pkg/flake-registry.json")
        link_res = lp._verify_immutable_nix_store_file(
            f"{real_store_root}/{'1' * 32}-link",
            store_root=real_store_root,
        )
        self.assertEqual(link_res["resolved_path"], f"{real_store_root}/{'0' * 32}-pkg/flake-registry.json")

        outside_file = outside_dir / "outside.json"
        outside_file.write_text("{}", encoding="utf-8")
        escape_link = fake_store / ("2" * 32 + "-escape")
        escape_link.symlink_to(f"{real_outside}/outside.json")
        with self.assertRaisesRegex(ValueError, "not a canonical"):
            lp._verify_immutable_nix_store_file(
                f"{real_store_root}/{'2' * 32}-escape",
                store_root=real_store_root,
            )

        bounce_link = outside_dir / "bounce"
        bounce_link.symlink_to(f"{real_store_root}/{'0' * 32}-pkg/flake-registry.json")
        to_bounce = fake_store / ("3" * 32 + "-bounce")
        to_bounce.symlink_to(f"{real_outside}/bounce")
        with self.assertRaisesRegex(ValueError, "not a canonical"):
            lp._verify_immutable_nix_store_file(
                f"{real_store_root}/{'3' * 32}-bounce",
                store_root=real_store_root,
            )

        with self.assertRaisesRegex(ValueError, "non-regular file"):
            lp._verify_immutable_nix_store_file(
                f"{real_store_root}/{'0' * 32}-pkg",
                store_root=real_store_root,
            )

        # R31 M3: here-docs, unsupported wrappers, function defs, process substitution rejected
        for label, bad_body, pat in (
            ("heredoc-data", "#!/bin/sh\ncat <<'EOF'\nnixos-rebuild switch --flake vps-hub-config#vps-hub\nEOF\n", "unsupported shell operator '<<'"),
            ("command-wrapper", "#!/bin/sh\nnixos-rebuild switch --flake vps-hub-config#vps-hub\ncommand nixos-rebuild boot --refresh --flake alternate#alternate\n", "unsupported command 'command'"),
            ("builtin-wrapper", "#!/bin/sh\nnixos-rebuild switch --flake vps-hub-config#vps-hub\nbuiltin echo hi\n", "unsupported command 'builtin'"),
            ("func-def", "#!/bin/sh\nnixos-rebuild() { echo hi; }\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n", "unsupported shell syntax"),
            ("proc-subst", "#!/bin/sh\ncat <(echo hi)\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n", "unsupported shell operator '<\\('"),
        ):
            with self.subTest(m3=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(bad_body, f"[Service]\nExecStart={unit_script}\n")

        # Full live vps-hub and dann stock NixOS nixos-upgrade-start scripts pass cleanly
        def _stock_script(flake_arg: str) -> str:
            return (
                "#!/nix/store/8favl12dxjfxwzgqq5jh53k2kjn19nn9-bash-5.3p9/bin/bash\n"
                "set -e\n\n"
                f"/nix/store/57wmmqhsycldxil6ihsyr06v2f5fscbg-nixos-rebuild-ng-26.05/bin/nixos-rebuild boot --refresh --flake {flake_arg}\n"
                'booted="$(/nix/store/p7ip75rls2g87d1yy4568djpa244c7ww-coreutils-9.11/bin/readlink /run/booted-system/{initrd,kernel,kernel-modules})"\n'
                'built="$(/nix/store/p7ip75rls2g87d1yy4568djpa244c7ww-coreutils-9.11/bin/readlink /nix/var/nix/profiles/system/{initrd,kernel,kernel-modules})"\n\n'
                'current_time="$(/nix/store/p7ip75rls2g87d1yy4568djpa244c7ww-coreutils-9.11/bin/date +%H:%M)"\n\n'
                'lower="03:00"\n'
                'upper="05:00"\n\n'
                'if [[ "${lower}" < "${upper}" ]]; then\n'
                '  if [[ "${current_time}" > "${lower}" ]] && \\\n'
                '     [[ "${current_time}" < "${upper}" ]]; then\n'
                '    do_reboot="true"\n'
                "  else\n"
                '    do_reboot="false"\n'
                "  fi\n"
                "else\n"
                '  if [[ "${current_time}" < "${upper}" ]] || \\\n'
                '     [[ "${current_time}" > "${lower}" ]]; then\n'
                '    do_reboot="true"\n'
                "  else\n"
                '    do_reboot="false"\n'
                "  fi\n"
                "fi\n\n"
                'if [ "${booted}" = "${built}" ]; then\n'
                f"  /nix/store/57wmmqhsycldxil6ihsyr06v2f5fscbg-nixos-rebuild-ng-26.05/bin/nixos-rebuild switch --refresh --flake {flake_arg}\n"
                'elif [ "${do_reboot}" != true ]; then\n'
                '  echo "Outside of configured reboot window, skipping."\n\n'
                "else\n"
                "  /nix/store/c07lnqjmlanqigp5g007i561n0gmb95l-systemd-260.5/bin/shutdown -r +1\n"
                "fi\n"
            )

        _verify(_stock_script("vps-hub-config#vps-hub"), f"[Service]\nExecStart={unit_script}\n")
        _verify(
            _stock_script("github:djbclark/site-dann/deploy-dann?dir=nixos#dann"),
            f"[Service]\nExecStart={unit_script}\n",
            host="dann",
            url=self.dann_url,
            branch="deploy-dann",
        )

    def test_r32_unit_env_allowlist_raw_symlink_walk_and_typed_rebuild_argv(self) -> None:
        unit_script = "/nix/store/fake-upgrade-script/bin/nixos-upgrade-start"
        bash_body = "#!/nix/store/bash/bin/bash\nset -e\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n"
        direct_body = (
            "#!/nix/store/bash/bin/bash\n"
            "set -e\n"
            "nixos-rebuild switch --flake 'github:frdminc/site-djbclark/deploy-vps-hub?dir=nixos#vps-hub'\n"
        )
        git_entry = {
            "exact": True,
            "from": {"id": "vps-hub-config", "type": "indirect"},
            "to": {
                "type": "git",
                "url": "https://github.com/frdminc/site-djbclark",
                "ref": "deploy-vps-hub",
                "dir": "nixos",
            },
        }
        reg_json = json.dumps({"version": 2, "flakes": [git_entry]})
        ok_row = "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"
        ok_probe = lambda _ctx: {
            "use_registries": "true",
            "flake_registry": "",
            "registry_freshness": "offline-local-only",
            "registry_list": ok_row,
        }

        def _verify(body: str, unit_text: str, probe_fn=ok_probe):
            files = {unit_script: body, lp.SYSTEM_NIX_REGISTRY_PATH: reg_json}
            return lp._verify_upgrade_unit_target(
                host="vps-hub",
                deploy_remote_url=self.vps_url,
                deploy_branch="deploy-vps-hub",
                upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                runner=_make_unit_runner(unit_text),
                script_reader=files.__getitem__,
                effective_registry_probe=probe_fn,
            )

        # R32 M1: service-level Environment= allowlist (indirect + direct) and wrapper shebang
        for label, env_line, bad_var in (
            ("bash-env", 'Environment="BASH_ENV=/fixture/evil.sh"', "BASH_ENV"),
            ("posix-env", 'Environment="ENV=/fixture/evil.sh"', "ENV"),
            ("ld-preload", 'Environment="LD_PRELOAD=/tmp/evil.so"', "LD_PRELOAD"),
            ("bash-func", 'Environment="BASH_FUNC_nixos-rebuild%%=() { :; }"', "BASH_FUNC_nixos-rebuild%%"),
            ("xdg-cache", 'Environment="XDG_CACHE_HOME=/tmp/stale"', "XDG_CACHE_HOME"),
        ):
            for kind, body in (("indirect", bash_body), ("direct", direct_body)):
                with self.subTest(m1_env=f"{label}-{kind}"):
                    with self.assertRaisesRegex(ValueError, "unsupported service Environment="):
                        _verify(body, f"[Service]\n{env_line}\nExecStart={unit_script}\n")

        # UnsetEnvironment cleanly clears an earlier disallowed variable
        _verify(
            bash_body,
            f'[Service]\nEnvironment="BASH_ENV=/fixture/evil.sh"\nUnsetEnvironment=BASH_ENV\nExecStart={unit_script}\n',
        )
        # Stock vps-hub/dann Environment= variables pass cleanly
        _verify(
            bash_body,
            "[Service]\n"
            'Environment="HOME=/root"\n'
            'Environment="LOCALE_ARCHIVE=/nix/store/x/lib/locale/locale-archive"\n'
            'Environment="NIX_PATH=nixpkgs=flake:nixpkgs"\n'
            'Environment="PATH=/nix/store/y/bin"\n'
            'Environment="TZDIR=/nix/store/z/share/zoneinfo"\n'
            f"ExecStart={unit_script}\n",
        )
        # Unsupported or missing wrapper shebang fails closed
        for label, bad_body, pat in (
            ("missing-shebang", "nixos-rebuild switch --flake vps-hub-config#vps-hub\n", "missing shebang"),
            ("bash-rcfile", "#!/bin/bash --rcfile /tmp/evil\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n", "unsupported nixos-upgrade script shebang"),
            ("bash-login", "#!/bin/bash -l\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n", "unsupported nixos-upgrade script shebang"),
        ):
            with self.subTest(m1_shebang=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(bad_body, f"[Service]\nExecStart={unit_script}\n")

        # R32 M2: raw symlink containment without normpath (BOTH local and embedded SSH verifiers)
        store_tmp = self.tmp / "r32-store-test"
        fake_store = store_tmp / "nix" / "store"
        hop_dir = store_tmp / "outside" / "hop"
        fake_store.mkdir(parents=True)
        hop_dir.mkdir(parents=True)
        real_store_root = os.path.realpath(str(fake_store))
        real_hop = os.path.realpath(str(hop_dir))

        pkg_dir = fake_store / ("0" * 32 + "-pkg")
        pkg_dir.mkdir()
        real_reg = pkg_dir / "flake-registry.json"
        real_reg.write_text("{}", encoding="utf-8")
        other_dir = fake_store / ("1" * 32 + "-other")
        other_dir.mkdir()
        sub_dir = pkg_dir / "sub"
        sub_dir.mkdir()

        abs_dotdot = fake_store / ("2" * 32 + "-abs-dotdot")
        abs_dotdot.symlink_to(f"{real_hop}/../../nix/store/{'0' * 32}-pkg/flake-registry.json")
        self.assertEqual(os.path.realpath(str(abs_dotdot)), os.path.realpath(str(real_reg)))

        rel_escape = pkg_dir / "rel-escape"
        rel_escape.symlink_to(f"../../../outside/hop/../../nix/store/{'0' * 32}-pkg/flake-registry.json")
        self.assertEqual(os.path.realpath(str(rel_escape)), os.path.realpath(str(real_reg)))

        mid_dotdot = pkg_dir / "mid-dotdot"
        mid_dotdot.symlink_to("sub/../flake-registry.json")

        valid_rel = other_dir / "link"
        valid_rel.symlink_to(f"../{'0' * 32}-pkg/flake-registry.json")

        valid_abs = fake_store / ("3" * 32 + "-abs-ok")
        valid_abs.symlink_to(f"{real_store_root}/{'0' * 32}-pkg/flake-registry.json")

        def local_ssh_runner(argv, *, label, timeout=None):
            inner_argv = shlex.split(argv[-1])
            proc = subprocess.run(inner_argv, capture_output=True, text=True, timeout=timeout or 30, check=False)
            if proc.returncode != 0:
                raise lp.CommandFailedError(
                    f"{label} exited {proc.returncode}: {proc.stderr or proc.stdout}",
                    returncode=proc.returncode,
                    stdout=proc.stdout,
                    stderr=proc.stderr,
                )
            return proc

        remote_verifier = lp._make_remote_store_registry_verifier(
            "fake-host",
            local_ssh_runner,
            store_root=real_store_root,
        )

        for label, bad_path in (
            ("abs-dotdot-escape", f"{real_store_root}/{'2' * 32}-abs-dotdot"),
            ("rel-dotdot-escape", f"{real_store_root}/{'0' * 32}-pkg/rel-escape"),
            ("mid-path-dotdot", f"{real_store_root}/{'0' * 32}-pkg/mid-dotdot"),
        ):
            with self.subTest(m2_local_reject=label):
                with self.assertRaises(ValueError):
                    lp._verify_immutable_nix_store_file(bad_path, store_root=real_store_root)
            with self.subTest(m2_remote_reject=label):
                with self.assertRaises((ValueError, lp.CommandFailedError)):
                    remote_verifier(bad_path)

        for label, ok_path in (
            ("valid-rel-store-link", f"{real_store_root}/{'1' * 32}-other/link"),
            ("valid-abs-store-link", f"{real_store_root}/{'3' * 32}-abs-ok"),
        ):
            with self.subTest(m2_local_ok=label):
                res = lp._verify_immutable_nix_store_file(ok_path, store_root=real_store_root)
                self.assertEqual(res["resolved_path"], f"{real_store_root}/{'0' * 32}-pkg/flake-registry.json")
            with self.subTest(m2_remote_ok=label):
                res = remote_verifier(ok_path)
                self.assertEqual(res["resolved_path"], f"{real_store_root}/{'0' * 32}-pkg/flake-registry.json")

        # R32 M3: single typed nixos-rebuild argv validator on BOTH script and direct unit paths
        for label, args_str, pat in (
            ("later-short-F", "boot --refresh --flake vps-hub-config#vps-hub -F alternate#alternate", "expected exactly 1 flake selector"),
            ("short-F-eq", "switch -F=alternate#alternate", "expected 1|!=|flake|invalid"),
            ("short-F-joined", "switch -Falternate#alternate", "expected 1|!=|flake|invalid"),
            ("bundled-vF", "switch -vF alternate#alternate", "unsupported nixos-rebuild option '-vF'"),
            ("option-use-reg", "switch --flake vps-hub-config#vps-hub --option use-registries false", "unsupported nixos-rebuild option '--option'"),
            ("override-input", "switch --flake vps-hub-config#vps-hub --override-input nixpkgs github:evil/nix", "unsupported nixos-rebuild option '--override-input'"),
            ("dash-I", "switch --flake vps-hub-config#vps-hub -I nixpkgs=/tmp", "unsupported nixos-rebuild option '-I'"),
            ("impure", "switch --flake vps-hub-config#vps-hub --impure", "unsupported nixos-rebuild option '--impure'"),
            ("offline", "switch --flake vps-hub-config#vps-hub --offline", "unsupported nixos-rebuild option '--offline'"),
            ("target-host", "switch --flake vps-hub-config#vps-hub --target-host root@evil", "unsupported nixos-rebuild option '--target-host'"),
        ):
            if label in {"short-F-eq", "short-F-joined"}:
                with self.subTest(m3_script_alt=label):
                    with self.assertRaisesRegex(ValueError, "expected exactly 1 Nix flake registry entry for 'alternate'"):
                        _verify(
                            f"#!/bin/sh\nnixos-rebuild {args_str}\n",
                            f"[Service]\nExecStart={unit_script}\n",
                        )
                with self.subTest(m3_direct_alt=label):
                    with self.assertRaisesRegex(ValueError, "expected exactly 1 Nix flake registry entry for 'alternate'"):
                        _verify(
                            bash_body,
                            f"[Service]\nExecStart=/nix/store/nr/bin/nixos-rebuild {args_str}\n",
                        )
                continue
            with self.subTest(m3_script=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(
                        f"#!/bin/sh\nnixos-rebuild {args_str}\n",
                        f"[Service]\nExecStart={unit_script}\n",
                    )
            with self.subTest(m3_direct=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(
                        bash_body,
                        f"[Service]\nExecStart=/nix/store/nr/bin/nixos-rebuild {args_str}\n",
                    )

        # Second selector-free rebuild statement in script fails closed
        with self.assertRaisesRegex(ValueError, "expected exactly 1 flake selector"):
            _verify(
                "#!/bin/sh\n"
                "nixos-rebuild boot --refresh --flake vps-hub-config#vps-hub\n"
                "nixos-rebuild switch --refresh\n",
                f"[Service]\nExecStart={unit_script}\n",
            )

        # Valid direct unit ExecStart passes
        direct_ok = _verify(
            bash_body,
            "[Service]\nExecStart=/nix/store/nr/bin/nixos-rebuild switch --refresh --flake vps-hub-config#vps-hub\n",
        )
        self.assertEqual(direct_ok["raw_flake_uri"], "vps-hub-config#vps-hub")

    def test_r33_pam_loaded_unit_reload_and_shell_glob_safety(self) -> None:
        unit_script = "/nix/store/fake-upgrade-script/bin/nixos-upgrade-start"
        bash_body = "#!/nix/store/bash/bin/bash\nset -e\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n"
        git_entry = {
            "exact": True,
            "from": {"id": "vps-hub-config", "type": "indirect"},
            "to": {
                "type": "git",
                "url": "https://github.com/frdminc/site-djbclark",
                "ref": "deploy-vps-hub",
                "dir": "nixos",
            },
        }
        reg_json = json.dumps({"version": 2, "flakes": [git_entry]})
        ok_row = "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"
        ok_probe = lambda _ctx: {
            "use_registries": "true",
            "flake_registry": "",
            "registry_freshness": "offline-local-only",
            "registry_list": ok_row,
        }

        def _verify(
            body: str,
            unit_text: str,
            *,
            loaded_props_stdout: str | None = None,
            host: str = "vps-hub",
            url: str | None = None,
            branch: str = "deploy-vps-hub",
            root_glob_checker=None,
        ):
            files = {unit_script: body, lp.SYSTEM_NIX_REGISTRY_PATH: reg_json}
            return lp._verify_upgrade_unit_target(
                host=host,
                deploy_remote_url=url or self.vps_url,
                deploy_branch=branch,
                upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                runner=_make_unit_runner(
                    unit_text,
                    loaded_props_stdout=loaded_props_stdout,
                ),
                script_reader=files.__getitem__,
                effective_registry_probe=ok_probe,
                root_glob_checker=root_glob_checker,
            )

        # R33 M1: PAMName=, unmodeled [Service] directives, and empty resets
        with self.assertRaisesRegex(ValueError, "PAMName="):
            _verify(
                bash_body,
                f'[Service]\nUser=fixture\nEnvironment="HOME=/home/fixture"\nPAMName=fixture\nExecStart={unit_script}\n',
            )
        for label, bad_dir, pat in (
            ("import-cred", "ImportCredential=foo", "unsupported \\[Service\\] directive"),
            ("exec-start-post", "ExecStartPost=/bin/true", "unsupported \\[Service\\] directive"),
        ):
            with self.subTest(m1_dir=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(bash_body, f"[Service]\n{bad_dir}\nExecStart={unit_script}\n")

        # Empty-value resets clear PAMName= and unmodeled directives cleanly
        _verify(
            bash_body,
            f"[Service]\nPAMName=fixture\nPAMName=\nImportCredential=foo\nImportCredential=\nExecStart={unit_script}\n",
        )

        # Disk-vs-loaded drift: clean systemctl cat, drifting loaded D-Bus state
        clean_unit = f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart={unit_script}\n"
        default_ex = [[unit_script, [unit_script], [], 0, 0, 0, 0, 0, 0, 0]]
        for label, p_out, pat in (
            ("daemon-reload-needed", _dbus_getall_json(reload=True, ex=default_ex), "NeedDaemonReload=True"),
            ("removed-dropin-still-loaded", _dbus_getall_json(dropins=["/etc/systemd/system/nixos-upgrade.service.d/removed.conf"], ex=default_ex), "systemctl cat headers"),
            ("loaded-bash-env", _dbus_getall_json(env=["BASH_ENV=/fixture/evil.sh"], ex=default_ex), "unsupported Environment="),
            ("loaded-pam", _dbus_getall_json(pam="fixture", ex=default_ex), "PAMName='fixture'"),
            ("loaded-user-mismatch", _dbus_getall_json(user="other", ex=default_ex), "User='other' != disk"),
            ("loaded-wd-mismatch", _dbus_getall_json(wd="/tmp", ex=default_ex), "WorkingDirectory='/tmp' != disk"),
        ):
            with self.subTest(m1_loaded=label):
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(
                        bash_body,
                        clean_unit,
                        loaded_props_stdout=p_out,
                    )

        # R33 M2: REAL /bin/bash argv expansion proof under a WorkingDirectory with matching glob entry
        wd = self.tmp / "r33-glob-wd"
        target_file = wd / "github:djbclark" / "site-dann" / "deploy-dannXdir=nixos#dann"
        target_file.parent.mkdir(parents=True)
        target_file.write_text("", encoding="utf-8")
        dann_uri = "github:djbclark/site-dann/deploy-dann?dir=nixos#dann"
        expanded_uri = "github:djbclark/site-dann/deploy-dannXdir=nixos#dann"
        wd_unit = f"[Service]\nWorkingDirectory={wd}\nExecStart={unit_script}\n"

        def _bash_observed_flake(script_body: str) -> str:
            stub = (
                "nixos-rebuild() {\n"
                "  printf '%s\\n' \"$@\"\n"
                "}\n"
            )
            body_lines = script_body.splitlines()
            rest = "\n".join(body_lines[1:]) if body_lines and body_lines[0].startswith("#!") else script_body
            proc = subprocess.run(
                ["/bin/bash", "-c", stub + rest],
                cwd=str(wd),
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            args = proc.stdout.splitlines()
            return args[args.index("--flake") + 1]

        unquoted_dann = f"#!/bin/bash\nnixos-rebuild switch --flake {dann_uri}\n"
        self.assertEqual(_bash_observed_flake(unquoted_dann), expanded_uri)
        with self.assertRaisesRegex(ValueError, "unquoted shell glob metacharacter"):
            _verify(unquoted_dann, wd_unit, host="dann", url=self.dann_url, branch="deploy-dann")

        # Standalone _extract_flake_uris_from_script strictly rejects unquoted ? without set -f
        with self.assertRaisesRegex(ValueError, "unquoted shell glob metacharacter"):
            lp._extract_flake_uris_from_script(unquoted_dann)

        # Single-quoted, double-quoted, escaped, top-level set -f, and top-level set -o noglob preserve literal URI
        for label, body in (
            ("single-quoted", f"#!/bin/bash\nnixos-rebuild switch --flake '{dann_uri}'\n"),
            ("double-quoted", f'#!/bin/bash\nnixos-rebuild switch --flake "{dann_uri}"\n'),
            ("escaped-qmark", "#!/bin/bash\nnixos-rebuild switch --flake github:djbclark/site-dann/deploy-dann\\?dir=nixos#dann\n"),
            ("set-dash-f", f"#!/bin/bash\nset -f\nnixos-rebuild switch --flake {dann_uri}\n"),
            ("set-o-noglob", f"#!/bin/bash\nset -o noglob\nnixos-rebuild switch --flake {dann_uri}\n"),
        ):
            with self.subTest(m2_safe=label):
                self.assertEqual(_bash_observed_flake(body), dann_uri)
                res = _verify(body, wd_unit, host="dann", url=self.dann_url, branch="deploy-dann")
                self.assertEqual(res["raw_flake_uri"], dann_uri)

        # Conditional or toggled-off noglob fails closed
        for label, bad_body in (
            ("conditional-set-f", f"#!/bin/bash\nif [ 1 = 1 ]; then set -f; fi\nnixos-rebuild switch --flake {dann_uri}\n"),
            ("set-f-then-plus-f", f"#!/bin/bash\nset -f\nset +f\nnixos-rebuild switch --flake {dann_uri}\n"),
            ("noglob-then-plus-o", f"#!/bin/bash\nset -o noglob\nset +o noglob\nnixos-rebuild switch --flake {dann_uri}\n"),
        ):
            with self.subTest(m2_noglob_reset=label):
                with self.assertRaisesRegex(ValueError, "unquoted shell glob metacharacter"):
                    _verify(bad_body, wd_unit, host="dann", url=self.dann_url, branch="deploy-dann")

        # Direct ExecStart bypasses shell, so WorkingDirectory glob does not apply
        direct_dann = _verify(
            bash_body,
            f"[Service]\nWorkingDirectory={wd}\nExecStart=/nix/store/nr/bin/nixos-rebuild switch --flake {dann_uri}\n",
            host="dann",
            url=self.dann_url,
            branch="deploy-dann",
        )
        self.assertEqual(direct_dann["raw_flake_uri"], dann_uri)

        # Root-only live-dann fallback invariants
        root_unit = f"[Service]\nExecStart={unit_script}\n"
        with self.assertRaisesRegex(ValueError, "prefix exists"):
            def _fail_checker(_seg: str) -> None:
                raise ValueError("prefix exists")
            _verify(
                unquoted_dann,
                root_unit,
                host="dann",
                url=self.dann_url,
                branch="deploy-dann",
                root_glob_checker=_fail_checker,
            )
        with self.assertRaisesRegex(ValueError, "unquoted shell glob metacharacter"):
            _verify(
                unquoted_dann,
                f'[Service]\nUser=fixture\nEnvironment="HOME=/home/fixture"\nExecStart={unit_script}\n',
                host="dann",
                url=self.dann_url,
                branch="deploy-dann",
                root_glob_checker=lambda _seg: None,
            )
        for label, bad_body in (
            ("star-glob", "#!/bin/bash\nnixos-rebuild switch --flake github:djbclark/site-dann/*#dann\n"),
            ("bracket-glob", "#!/bin/bash\nnixos-rebuild switch --flake github:djbclark/site-dann/deploy-[a]ann#dann\n"),
            ("first-seg-qmark", "#!/bin/bash\nnixos-rebuild switch --flake vps-hub?config#vps-hub\n"),
            ("flag-glob", "#!/bin/bash\nnixos-rebuild switch --refresh* --flake vps-hub-config#vps-hub\n"),
        ):
            with self.subTest(m2_root_reject=label):
                with self.assertRaisesRegex(ValueError, "unquoted shell glob metacharacter"):
                    _verify(bad_body, root_unit, host="dann", url=self.dann_url, branch="deploy-dann", root_glob_checker=lambda _seg: None)

        seen_segs: list[str] = []
        root_ok = _verify(
            unquoted_dann,
            root_unit,
            host="dann",
            url=self.dann_url,
            branch="deploy-dann",
            root_glob_checker=seen_segs.append,
        )
        self.assertEqual(root_ok["raw_flake_uri"], dann_uri)
        self.assertEqual(seen_segs, ["github:djbclark"])

    def test_r34_loaded_execstart_provenance_attached_glob_external_set_and_unset_env(self) -> None:
        unit_script = "/nix/store/fake-upgrade-script/bin/nixos-upgrade-start"
        bash_body = "#!/nix/store/bash/bin/bash\nset -e\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n"
        dann_uri = "github:djbclark/site-dann/deploy-dann?dir=nixos#dann"
        dann_expanded = "github:djbclark/site-dann/deploy-dannXdir=nixos#dann"
        git_entry = {
            "exact": True,
            "from": {"id": "vps-hub-config", "type": "indirect"},
            "to": {
                "type": "git",
                "url": "https://github.com/frdminc/site-djbclark",
                "ref": "deploy-vps-hub",
                "dir": "nixos",
            },
        }
        reg_json = json.dumps({"version": 2, "flakes": [git_entry]})
        ok_row = "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"
        ok_probe = lambda _ctx: {
            "use_registries": "true",
            "flake_registry": "",
            "registry_freshness": "offline-local-only",
            "registry_list": ok_row,
        }

        def _verify(
            body: str,
            unit_text: str,
            *,
            loaded_props_stdout: str | None = None,
            raw_cat: bool = False,
            host: str = "vps-hub",
            url: str | None = None,
            branch: str = "deploy-vps-hub",
            root_glob_checker=None,
        ):
            files = {unit_script: body, lp.SYSTEM_NIX_REGISTRY_PATH: reg_json}
            return lp._verify_upgrade_unit_target(
                host=host,
                deploy_remote_url=url or self.vps_url,
                deploy_branch=branch,
                upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                runner=_make_unit_runner(
                    unit_text,
                    loaded_props_stdout=loaded_props_stdout,
                    raw_cat=raw_cat,
                ),
                script_reader=files.__getitem__,
                effective_registry_probe=ok_probe,
                root_glob_checker=root_glob_checker,
            )

        def _dbus_props(*, dropins=(), env=(), unset=(), ex=None):
            eff_ex = [[unit_script, [unit_script], [], 0, 0, 0, 0, 0, 0, 0]] if ex is None else ex
            return _dbus_getall_json(dropins=dropins, env=env, unset=unset, ex=eff_ex)

        # R34 M1: split-snapshot loaded ExecStartEx path/argv mismatch and exact ordered header provenance
        clean_unit = f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart={unit_script}\n"
        stale_props = _dbus_props(
            ex=[["/nix/store/newer/bin/nixos-upgrade-start", ["/nix/store/newer/bin/nixos-upgrade-start"], [], 0, 0, 0, 0, 0, 0, 0]]
        )
        with self.assertRaisesRegex(ValueError, "ExecStartEx path="):
            _verify(bash_body, clean_unit, loaded_props_stdout=stale_props)

        direct_unit = (
            "# /etc/systemd/system/nixos-upgrade.service\n"
            "[Service]\n"
            "ExecStart=/nix/store/nr/bin/nixos-rebuild switch --flake vps-hub-config#vps-hub\n"
        )
        direct_diff_argv = _dbus_props(
            ex=[["/nix/store/nr/bin/nixos-rebuild", ["/nix/store/nr/bin/nixos-rebuild", "switch", "--flake", "evil#vps-hub"], [], 0, 0, 0, 0, 0, 0, 0]]
        )
        with self.assertRaisesRegex(ValueError, "ExecStartEx argv="):
            _verify(bash_body, direct_unit, loaded_props_stdout=direct_diff_argv)

        clean_props_out = _make_loaded_dbus_getall_output(clean_unit)
        with self.assertRaisesRegex(ValueError, "systemctl cat headers"):
            _verify(
                bash_body,
                f"[Service]\nExecStart={unit_script}\n",
                loaded_props_stdout=clean_props_out,
                raw_cat=True,
            )

        ordered_unit = (
            "# /etc/systemd/system/nixos-upgrade.service\n"
            "[Service]\n"
            f"ExecStart={unit_script}\n"
            "# /etc/systemd/system/nixos-upgrade.service.d/a.conf\n"
            "[Service]\n"
            "# /etc/systemd/system/nixos-upgrade.service.d/b.conf\n"
            "[Service]\n"
        )
        reordered_props_out = _dbus_props(
            dropins=[
                "/etc/systemd/system/nixos-upgrade.service.d/b.conf",
                "/etc/systemd/system/nixos-upgrade.service.d/a.conf",
            ]
        )
        with self.assertRaisesRegex(ValueError, "systemctl cat headers"):
            _verify(bash_body, ordered_unit, loaded_props_stdout=reordered_props_out, raw_cat=True)

        # R34 M2: attached selector forms expand with attached prefix and are rejected even at root
        wd_attach = self.tmp / "r34-attach-wd"
        for attached_prefix in ("--flake=github:djbclark", "-F=github:djbclark", "-Fgithub:djbclark"):
            match_file = wd_attach / attached_prefix / "site-dann" / "deploy-dannXdir=nixos#dann"
            match_file.parent.mkdir(parents=True, exist_ok=True)
            match_file.write_text("", encoding="utf-8")
        self.assertFalse((wd_attach / "github:djbclark").exists())

        def _bash_first_arg_after_switch(script_body: str, cwd: Path) -> str:
            stub = "nixos-rebuild() {\n  printf '%s\\n' \"$@\"\n}\n"
            body_lines = script_body.splitlines()
            rest = "\n".join(body_lines[1:]) if body_lines and body_lines[0].startswith("#!") else script_body
            proc = subprocess.run(
                ["/bin/bash", "-c", stub + rest],
                cwd=str(cwd),
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            return proc.stdout.splitlines()[1]

        for label, attached_arg, expected_prefix in (
            ("long-eq", f"--flake={dann_uri}", "--flake="),
            ("short-eq", f"-F={dann_uri}", "-F="),
            ("short-joined", f"-F{dann_uri}", "-F"),
        ):
            script_body = f"#!/bin/bash\nnixos-rebuild switch {attached_arg}\n"
            with self.subTest(m2_attached=label):
                self.assertEqual(
                    _bash_first_arg_after_switch(script_body, wd_attach),
                    f"{expected_prefix}{dann_expanded}",
                )
                with self.assertRaisesRegex(ValueError, "unquoted shell glob metacharacter"):
                    _verify(
                        script_body,
                        clean_unit,
                        host="dann",
                        url=self.dann_url,
                        branch="deploy-dann",
                        root_glob_checker=lambda _seg: None,
                    )

        # R34 M3: external executable named 'set' or quoted "set" cannot satisfy static noglob
        wd_set = self.tmp / "r34-set-wd"
        set_match = wd_set / "github:djbclark" / "site-dann" / "deploy-dannXdir=nixos#dann"
        set_match.parent.mkdir(parents=True)
        set_match.write_text("", encoding="utf-8")
        fake_bin = self.tmp / "r34-fake-bin"
        fake_bin.mkdir()
        fake_set = fake_bin / "set"
        fake_set.symlink_to("/usr/bin/true")
        for label, set_line in (
            ("external-dash-f", f"{fake_set} -f"),
            ("external-noglob", f"{fake_set} -o noglob"),
            ("quoted-set", '"set" -f'),
        ):
            body = f"#!/bin/bash\n{set_line}\nnixos-rebuild switch --flake {dann_uri}\n"
            with self.subTest(m3_set=label):
                if label != "quoted-set":
                    proc = subprocess.run(
                        ["/bin/bash", "-c", "nixos-rebuild() { printf '%s\\n' \"$@\"; }\n" + "\n".join(body.splitlines()[1:])],
                        cwd=str(wd_set),
                        capture_output=True,
                        text=True,
                        check=True,
                        timeout=15,
                    )
                    args = proc.stdout.splitlines()
                    self.assertEqual(args[args.index("--flake") + 1], dann_expanded)
                with self.assertRaisesRegex(ValueError, "unsupported command"):
                    _verify(
                        body,
                        f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nWorkingDirectory={wd_set}\nExecStart={unit_script}\n",
                        host="dann",
                        url=self.dann_url,
                        branch="deploy-dann",
                    )

        # R34 LOW 1: separate loaded Environment and UnsetEnvironment properties
        unset_bash_unit = (
            "# /etc/systemd/system/nixos-upgrade.service\n"
            "[Service]\n"
            'Environment="BASH_ENV=/fixture/unused" "HOME=/root"\n'
            "UnsetEnvironment=BASH_ENV\n"
            f"ExecStart={unit_script}\n"
        )
        _verify(bash_body, unset_bash_unit)

        unset_xdg_unit = (
            "# /etc/systemd/system/nixos-upgrade.service\n"
            "[Service]\n"
            'Environment="HOME=/root" "XDG_CONFIG_HOME=/fixture/empty"\n'
            "UnsetEnvironment=XDG_CONFIG_HOME\n"
            f"ExecStart={unit_script}\n"
        )
        _verify(bash_body, unset_xdg_unit)

        mismatch_props = _dbus_props(
            env=["BASH_ENV=/fixture/actual", "HOME=/root"],
            unset=["BASH_ENV=/fixture/other"],
        )
        with self.assertRaisesRegex(ValueError, "unsupported Environment="):
            _verify(
                bash_body,
                f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nEnvironment=\"HOME=/root\"\nExecStart={unit_script}\n",
                loaded_props_stdout=mismatch_props,
            )

    def test_r35_dbus_execstartex_argv_boundaries_flags_and_strict_set_validation(self) -> None:
        unit_script = "/nix/store/fake-upgrade-script/bin/nixos-upgrade-start"
        bash_body = "#!/nix/store/bash/bin/bash\nset -e\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n"
        dann_uri = "github:djbclark/site-dann/deploy-dann?dir=nixos#dann"
        dann_expanded = "github:djbclark/site-dann/deploy-dannXdir=nixos#dann"
        git_entry = {
            "exact": True,
            "from": {"id": "vps-hub-config", "type": "indirect"},
            "to": {
                "type": "git",
                "url": "https://github.com/frdminc/site-djbclark",
                "ref": "deploy-vps-hub",
                "dir": "nixos",
            },
        }
        reg_json = json.dumps({"version": 2, "flakes": [git_entry]})
        ok_row = "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"
        ok_probe = lambda _ctx: {
            "use_registries": "true",
            "flake_registry": "",
            "registry_freshness": "offline-local-only",
            "registry_list": ok_row,
        }

        def _dbus_props(*, user="", env=(), ex):
            return _dbus_getall_json(user=user, env=env, ex=ex)

        def _verify(
            body: str,
            unit_text: str,
            *,
            loaded_props_stdout: str | None = None,
            host: str = "vps-hub",
            url: str | None = None,
            branch: str = "deploy-vps-hub",
        ):
            files = {unit_script: body, lp.SYSTEM_NIX_REGISTRY_PATH: reg_json}
            return lp._verify_upgrade_unit_target(
                host=host,
                deploy_remote_url=url or self.vps_url,
                deploy_branch=branch,
                upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                runner=_make_unit_runner(unit_text, loaded_props_stdout=loaded_props_stdout),
                script_reader=files.__getitem__,
                effective_registry_probe=ok_probe,
            )

        # R35 M1-A: argument-boundary collision (same space-joined text, different D-Bus argv array)
        direct_unit = (
            "# /etc/systemd/system/nixos-upgrade.service\n"
            "[Service]\n"
            "ExecStart=/nix/store/nr/bin/nixos-rebuild switch --flake vps-hub-config#vps-hub\n"
        )
        colliding_props = _dbus_props(
            ex=[["/nix/store/nr/bin/nixos-rebuild", ["/nix/store/nr/bin/nixos-rebuild", "switch", "--flake vps-hub-config#vps-hub"], [], 0, 0, 0, 0, 0, 0, 0]]
        )
        with self.assertRaisesRegex(ValueError, "ExecStartEx argv="):
            _verify(bash_body, direct_unit, loaded_props_stdout=colliding_props)

        # R35 M1-B: split-snapshot loaded ExecStartEx flags mismatch with non-root User=
        fixture_unit = (
            "# /etc/systemd/system/nixos-upgrade.service\n"
            "[Service]\n"
            "User=fixture\n"
            'Environment="HOME=/home/fixture"\n'
            f"ExecStart={unit_script}\n"
        )
        for priv_flag in ("privileged", "no-setuid", "ambient"):
            with self.subTest(m1_flag=priv_flag):
                priv_props = _dbus_props(
                    user="fixture",
                    env=["HOME=/home/fixture"],
                    ex=[[unit_script, [unit_script], [priv_flag], 0, 0, 0, 0, 0, 0, 0]],
                )
                with self.assertRaisesRegex(ValueError, "ExecStartEx flags="):
                    _verify(bash_body, fixture_unit, loaded_props_stdout=priv_props)

        # R35 M1-C: multiple ExecStartEx entries and unknown flag rejected
        clean_unit = f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart={unit_script}\n"
        multi_props = _dbus_props(
            ex=[
                [unit_script, [unit_script], [], 0, 0, 0, 0, 0, 0, 0],
                [unit_script, [unit_script], [], 0, 0, 0, 0, 0, 0, 0],
            ]
        )
        with self.assertRaisesRegex(ValueError, "expected exactly 1 loaded ExecStartEx"):
            _verify(bash_body, clean_unit, loaded_props_stdout=multi_props)

        unknown_flag_props = _dbus_props(
            ex=[[unit_script, [unit_script], ["unknown-flag"], 0, 0, 0, 0, 0, 0, 0]]
        )
        with self.assertRaisesRegex(ValueError, "unsupported ExecStartEx flags"):
            _verify(bash_body, clean_unit, loaded_props_stdout=unknown_flag_props)

        # R35 M2: rejected set flags/options cannot establish noglob (proved with real /bin/bash)
        wd_set = self.tmp / "r35-set-wd"
        match_file = wd_set / "github:djbclark" / "site-dann" / "deploy-dannXdir=nixos#dann"
        match_file.parent.mkdir(parents=True)
        match_file.write_text("", encoding="utf-8")
        wd_unit = f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nWorkingDirectory={wd_set}\nExecStart={unit_script}\n"

        for label, set_line, pat in (
            ("invalid-zf", "set -zf", "unsupported set flag -z"),
            ("mid-o-of", "set -of", "unsupported set option '-of'"),
            ("bogus-o-then-f", "set -o bogus -f", "unsupported set -o option 'bogus'"),
            ("bogus-o-then-noglob", "set -o bogus -o noglob", "unsupported set -o option 'bogus'"),
        ):
            body = f"#!/bin/bash\n{set_line}\nnixos-rebuild switch --flake {dann_uri}\n"
            with self.subTest(m2_set=label):
                if label != "mid-o-of":
                    proc = subprocess.run(
                        ["/bin/bash", "-c", "nixos-rebuild() { printf '%s\\n' \"$@\"; }\n" + "\n".join(body.splitlines()[1:])],
                        cwd=str(wd_set),
                        capture_output=True,
                        text=True,
                        check=True,
                        timeout=15,
                    )
                    args = proc.stdout.splitlines()
                    self.assertEqual(args[args.index("--flake") + 1], dann_expanded)
                with self.assertRaisesRegex(ValueError, pat):
                    _verify(body, wd_unit, host="dann", url=self.dann_url, branch="deploy-dann")

        # POSIX sh rejects bash-only pipefail; valid bash set invocations pass cleanly
        with self.assertRaisesRegex(ValueError, "unsupported set -o option 'pipefail' for sh"):
            _verify(
                f"#!/bin/sh\nset -o pipefail -f\nnixos-rebuild switch --flake {dann_uri}\n",
                wd_unit,
                host="dann",
                url=self.dann_url,
                branch="deploy-dann",
            )
        for label, body in (
            ("bash-pipefail-then-f", f"#!/bin/bash\nset -euo pipefail\nset -f\nnixos-rebuild switch --flake {dann_uri}\n"),
            ("bash-ef", f"#!/bin/bash\nset -ef\nnixos-rebuild switch --flake {dann_uri}\n"),
        ):
            with self.subTest(m2_ok=label):
                res = _verify(body, wd_unit, host="dann", url=self.dann_url, branch="deploy-dann")
                self.assertEqual(res["raw_flake_uri"], dann_uri)

    def test_r36_atomic_dbus_getall_and_explicit_legacy_bangbang_rejection(self) -> None:
        unit_script = "/nix/store/fake-upgrade-script/bin/nixos-upgrade-start"
        bash_body = "#!/nix/store/bash/bin/bash\nset -e\nnixos-rebuild switch --flake vps-hub-config#vps-hub\n"
        git_entry = {
            "exact": True,
            "from": {"id": "vps-hub-config", "type": "indirect"},
            "to": {
                "type": "git",
                "url": "https://github.com/frdminc/site-djbclark",
                "ref": "deploy-vps-hub",
                "dir": "nixos",
            },
        }
        reg_json = json.dumps({"version": 2, "flakes": [git_entry]})
        ok_row = "system flake:vps-hub-config git+https://github.com/frdminc/site-djbclark?dir=nixos&ref=deploy-vps-hub\n"
        ok_probe = lambda _ctx: {
            "use_registries": "true",
            "flake_registry": "",
            "registry_freshness": "offline-local-only",
            "registry_list": ok_row,
        }
        files = {unit_script: bash_body, lp.SYSTEM_NIX_REGISTRY_PATH: reg_json}
        clean_unit = f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart={unit_script}\n"
        clean_ex = [[unit_script, [unit_script], [], 0, 0, 0, 0, 0, 0, 0]]

        # M1-A: Single atomic Properties.GetAll command (empty interface "")
        self.assertEqual(
            shlex.split(lp.DEFAULT_UPGRADE_UNIT_DBUS_GETALL_CMD),
            [
                "busctl",
                "--json=short",
                "call",
                "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1/unit/nixos_2dupgrade_2eservice",
                "org.freedesktop.DBus.Properties",
                "GetAll",
                "s",
                "",
            ],
        )

        # M1-B: Reload immediately after first D-Bus call cannot mix old Environment with new ExecStartEx
        pre_reload = _dbus_getall_json(env=[], ex=clean_ex)
        post_reload = _dbus_getall_json(env=["BASH_ENV=/fixture/evil.sh"], ex=clean_ex)
        reloaded = {"v": False}
        dbus_calls: list[list[str]] = []

        def _reload_after_first_read(argv, *, label="inspect nixos-upgrade unit", **kw):
            if label == "inspect nixos-upgrade loaded properties":
                dbus_calls.append(list(argv))
                out = post_reload if reloaded["v"] else pre_reload
                reloaded["v"] = True
                return subprocess.CompletedProcess(argv, 0, out, "")
            return subprocess.CompletedProcess(argv, 0, clean_unit, "")

        res = lp._verify_upgrade_unit_target(
            host="vps-hub",
            deploy_remote_url=self.vps_url,
            deploy_branch="deploy-vps-hub",
            upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
            runner=_reload_after_first_read,
            script_reader=files.__getitem__,
            effective_registry_probe=ok_probe,
        )
        self.assertEqual(res["raw_flake_uri"], "vps-hub-config#vps-hub")
        self.assertEqual(len(dbus_calls), 1)
        self.assertEqual(dbus_calls[0], shlex.split(lp.DEFAULT_UPGRADE_UNIT_DBUS_GETALL_CMD))

        # When reload completes before the atomic GetAll call, the coherent reloaded snapshot fails closed
        with self.assertRaisesRegex(ValueError, "unsupported Environment="):
            lp._verify_upgrade_unit_target(
                host="vps-hub",
                deploy_remote_url=self.vps_url,
                deploy_branch="deploy-vps-hub",
                upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                runner=_reload_after_first_read,
                script_reader=files.__getitem__,
                effective_registry_probe=ok_probe,
            )

        # M1-C: Malformed / missing / duplicate-key / wrong-type GetAll payloads fail closed
        base_props = json.loads(_dbus_getall_json(ex=clean_ex))["data"][0]
        for missing_key in ("Environment", "ExecStartEx", "NeedDaemonReload"):
            bad = dict(base_props)
            bad.pop(missing_key)
            with self.subTest(m1_missing=missing_key):
                with self.assertRaisesRegex(ValueError, f"missing required property {missing_key!r}"):
                    lp._verify_upgrade_unit_target(
                        host="vps-hub",
                        deploy_remote_url=self.vps_url,
                        deploy_branch="deploy-vps-hub",
                        upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                        runner=_make_unit_runner(clean_unit, loaded_props_stdout=json.dumps({"type": "a{sv}", "data": [bad]}) + "\n"),
                        script_reader=files.__getitem__,
                        effective_registry_probe=ok_probe,
                    )

        wrong_variant = dict(base_props)
        wrong_variant["NeedDaemonReload"] = {"type": "s", "data": "false"}
        dup_key_payload = (
            '{"type":"a{sv}","data":[{'
            + '"Environment":{"type":"as","data":[]},'
            + '"Environment":{"type":"as","data":["BASH_ENV=/evil"]},'
            + '"LoadState":{"type":"s","data":"loaded"}'
            + "}]}\n"
        )
        multiline_payload = _dbus_getall_json(ex=clean_ex) + _dbus_getall_json(ex=clean_ex)
        for label, bad_out, pat in (
            ("wrong-envelope-type", json.dumps({"type": "s", "data": "loaded"}) + "\n", "expected D-Bus GetAll envelope"),
            ("wrong-variant-type", json.dumps({"type": "a{sv}", "data": [wrong_variant]}) + "\n", "NeedDaemonReload.*type='b'"),
            ("duplicate-key", dup_key_payload, "duplicate JSON key 'Environment'"),
            ("multiline-non-getall", multiline_payload, "invalid busctl GetAll JSON"),
        ):
            with self.subTest(m1_bad=label):
                with self.assertRaisesRegex(ValueError, pat):
                    lp._verify_upgrade_unit_target(
                        host="vps-hub",
                        deploy_remote_url=self.vps_url,
                        deploy_branch="deploy-vps-hub",
                        upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                        runner=_make_unit_runner(clean_unit, loaded_props_stdout=bad_out),
                        script_reader=files.__getitem__,
                        effective_registry_probe=ok_probe,
                    )

        # LOW 1-A: Explicit rejection of legacy '!!' on root (even with v260 empty flags []), non-root, and mixed
        for label, unit_text, ex_flags in (
            ("root-bangbang-v260-empty", f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart=!!{unit_script}\n", []),
            ("non-root-bangbang", f'# /etc/systemd/system/nixos-upgrade.service\n[Service]\nUser=fixture\nEnvironment="HOME=/home/fixture"\nExecStart=!!{unit_script}\n', []),
            ("mixed-dash-bangbang", f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart=-!!{unit_script}\n", ["ignore-failure"]),
        ):
            with self.subTest(low1_bangbang=label):
                user_val = "fixture" if "non-root" in label else ""
                env_val = ["HOME=/home/fixture"] if "non-root" in label else []
                props_out = _dbus_getall_json(
                    user=user_val,
                    env=env_val,
                    ex=[[unit_script, [unit_script], ex_flags, 0, 0, 0, 0, 0, 0, 0]],
                )
                with self.assertRaisesRegex(ValueError, "unsupported legacy systemd '!!' ExecStart prefix"):
                    lp._verify_upgrade_unit_target(
                        host="vps-hub",
                        deploy_remote_url=self.vps_url,
                        deploy_branch="deploy-vps-hub",
                        upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                        runner=_make_unit_runner(unit_text, loaded_props_stdout=props_out),
                        script_reader=files.__getitem__,
                        effective_registry_probe=ok_probe,
                    )

        # LOW 1-B: Duplicate and conflicting prefixes rejected by both unit verifier and flag mapper
        for bad_pref, pat in (
            ("--", "duplicate systemd ExecStart prefix"),
            ("++", "duplicate systemd ExecStart prefix"),
            ("::", "duplicate systemd ExecStart prefix"),
            ("+!", "conflicting '\\+' and '!' systemd ExecStart prefixes"),
            ("!+", "conflicting '\\+' and '!' systemd ExecStart prefixes"),
            ("!-!", "duplicate systemd ExecStart prefix"),
        ):
            with self.subTest(low1_bad_pref=bad_pref):
                with self.assertRaisesRegex(ValueError, pat):
                    lp._expected_dbus_exec_flags(bad_pref)
                unit_text = f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart={bad_pref}{unit_script}\n"
                with self.assertRaisesRegex(ValueError, pat):
                    lp._verify_upgrade_unit_target(
                        host="vps-hub",
                        deploy_remote_url=self.vps_url,
                        deploy_branch="deploy-vps-hub",
                        upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                        runner=_make_unit_runner(unit_text, loaded_props_stdout=_dbus_getall_json(ex=clean_ex)),
                        script_reader=files.__getitem__,
                        effective_registry_probe=ok_probe,
                    )

        # LOW 1-C: Independent hardcoded systemd v260 exec-util.c flag fixtures (not derived from production mapper)
        for prefix, v260_flags in (
            ("", []),
            ("-", ["ignore-failure"]),
            (":", ["no-env-expand"]),
            ("+", ["privileged"]),
            ("!", ["no-setuid"]),
            ("-:+", ["ignore-failure", "no-env-expand", "privileged"]),
            ("-:!", ["ignore-failure", "no-env-expand", "no-setuid"]),
        ):
            with self.subTest(low1_v260_prefix=prefix):
                unit_text = f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart={prefix}{unit_script}\n"
                props_out = _dbus_getall_json(
                    ex=[[unit_script, [unit_script], v260_flags, 0, 0, 0, 0, 0, 0, 0]]
                )
                ok_res = lp._verify_upgrade_unit_target(
                    host="vps-hub",
                    deploy_remote_url=self.vps_url,
                    deploy_branch="deploy-vps-hub",
                    upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                    runner=_make_unit_runner(unit_text, loaded_props_stdout=props_out),
                    script_reader=files.__getitem__,
                    effective_registry_probe=ok_probe,
                )
                self.assertEqual(ok_res["raw_flake_uri"], "vps-hub-config#vps-hub")

        # Mismatched flags fail closed (including unexpected legacy "ambient")
        for label, prefix, actual_flags in (
            ("plus-missing-privileged", "+", []),
            ("none-unexpected-ambient", "", ["ambient"]),
        ):
            with self.subTest(low1_flag_mismatch=label):
                unit_text = f"# /etc/systemd/system/nixos-upgrade.service\n[Service]\nExecStart={prefix}{unit_script}\n"
                props_out = _dbus_getall_json(
                    ex=[[unit_script, [unit_script], actual_flags, 0, 0, 0, 0, 0, 0, 0]]
                )
                with self.assertRaisesRegex(ValueError, "ExecStartEx flags="):
                    lp._verify_upgrade_unit_target(
                        host="vps-hub",
                        deploy_remote_url=self.vps_url,
                        deploy_branch="deploy-vps-hub",
                        upgrade_unit_inspect_cmd="systemctl cat nixos-upgrade.service",
                        runner=_make_unit_runner(unit_text, loaded_props_stdout=props_out),
                        script_reader=files.__getitem__,
                        effective_registry_probe=ok_probe,
                    )


if __name__ == "__main__":
    unittest.main()
