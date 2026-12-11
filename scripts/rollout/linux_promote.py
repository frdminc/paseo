#!/usr/bin/env python3
"""Executable Linux NixOS forward promotion & activation entry point.

Binds EVERY step of a NixOS host rollout to the approved target SHA and the
single authoritative controller:
1. External kit manifest (`kit-manifest.json` + mandatory `.sha256`),
2. Local controller state (`control_state.json` + `.sha256`) and mac canary PASS receipt,
3. Controller-issued `question-card` approval receipt (+ mandatory `.sha256` sidecar)
   bound to host, deploy_branch, target_sha, and rollout_id,
4. Host-specific deploy contract (`vps-hub` -> `deploy-vps-hub`, `dann` -> `deploy-dann`)
   with deterministic `git push <target_sha>:refs/heads/<deploy_branch>` AND verified
   `git ls-remote` head equality BEFORE triggering `nixos-upgrade.service`,
5. Synchronous authoritative controller `controller-grant` at BOTH `pre-promote` and
   `pre-activate` boundaries (closing the sibling local-copy race), and
6. Synchronous `controller-revoke` on the authoritative controller + local revocation
   on any failure (leaving `nix-rollback` separately runnable).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import mac_canary_receipt as mcr  # noqa: E402

HOST_DEPLOY_CONTRACTS = {
    "vps-hub": {"deploy_branch": "deploy-vps-hub", "repo_label": "site-djbclark"},
    "dann": {"deploy_branch": "deploy-dann", "repo_label": "site-dann"},
}
NIX_HOSTS = tuple(HOST_DEPLOY_CONTRACTS.keys())
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
DEFAULT_APPROVAL_MAX_AGE_MINUTES = 30.0
MAX_FUTURE_SKEW_SECONDS = 300


def verify_operator_approval(
    *,
    approval_file: Path,
    host: str,
    deploy_branch: str,
    target_sha: str,
    rollout_id: str,
    max_age_minutes: float = DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if not SHA40_RE.match(target_sha):
        raise ValueError(f"--target-sha must be a 40-char lowercase hex commit SHA, got {target_sha!r}")
    data, digest = mcr._read_regular_json(approval_file, "operator approval receipt")
    mcr._verify_mandatory_sidecar(approval_file, digest, "operator approval receipt")
    if data.get("schema") != 1:
        raise ValueError(f"unsupported approval schema: {data.get('schema')!r}")
    if data.get("channel") != "question-card":
        raise ValueError(f"approval channel must be 'question-card', got {data.get('channel')!r}")
    if data.get("approved") is not True:
        raise ValueError(f"approval receipt must assert approved=True, got {data.get('approved')!r}")
    for key in ("approval_id", "question_card_id", "issued_by"):
        val = data.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"approval receipt missing non-empty {key}")
    if data.get("approved_by") != "djbclark":
        raise ValueError(f"approval must be by operator 'djbclark', got {data.get('approved_by')!r}")
    if data.get("host") != host:
        raise ValueError(f"approval host {data.get('host')!r} != target host {host!r}")
    if data.get("deploy_branch") != deploy_branch:
        raise ValueError(f"approval deploy_branch {data.get('deploy_branch')!r} != {deploy_branch!r}")
    if data.get("target_sha") != target_sha:
        raise ValueError(f"approval target_sha {data.get('target_sha')!r} != {target_sha!r}")
    if data.get("rollout_id") != rollout_id:
        raise ValueError(f"approval rollout_id {data.get('rollout_id')!r} != {rollout_id!r}")
    issued_at = mcr._parse_utc(data.get("issued_at") or data.get("approved_at"), "issued_at")
    current = (now or mcr._utc_now()).astimezone(dt.timezone.utc)
    age_seconds = (current - issued_at).total_seconds()
    if age_seconds < -MAX_FUTURE_SKEW_SECONDS:
        raise ValueError(f"approval timestamp is in the future: {data.get('issued_at')!r}")
    if age_seconds > max_age_minutes * 60.0:
        raise ValueError(
            f"operator approval expired: age {age_seconds / 60.0:.2f}m exceeds {max_age_minutes:g}m"
        )
    return {
        "approval_id": data["approval_id"].strip(),
        "question_card_id": data["question_card_id"].strip(),
        "issued_by": data["issued_by"].strip(),
        "approval_sha256": digest,
        "issued_at": data.get("issued_at") or data.get("approved_at"),
    }


def _run_cmd(argv: list[str], *, label: str, capture: bool = True, timeout: int = 360) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, capture_output=capture, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        detail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[:400]
        raise RuntimeError(f"{label} exited {proc.returncode}: {detail}")
    return proc


def _request_authoritative_grant(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    target_sha: str,
    rollout_id: str,
    phase: str,
    repo_root: Path | None,
    runner,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    argv = [
        *shlex.split(controller_cmd),
        "controller-grant",
        "--control-dir", controller_dir,
        "--host", host,
        "--target-sha", target_sha,
        "--phase", phase,
    ]
    if repo_root is not None:
        argv.extend(["--repo-root", str(repo_root)])
    proc = runner(argv, label=f"authoritative controller-grant ({phase})")
    try:
        grant = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"authoritative controller-grant returned invalid JSON: {exc}") from exc
    if not isinstance(grant, dict) or grant.get("ok") is not True:
        raise ValueError(f"authoritative controller refused grant ({phase}): {grant!r}")
    if grant.get("host") != host or grant.get("target_sha") != target_sha or grant.get("phase") != phase:
        raise ValueError(f"authoritative grant binding mismatch: {grant!r}")
    if grant.get("rollout_id") != rollout_id:
        raise ValueError(f"authoritative grant rollout_id {grant.get('rollout_id')!r} != {rollout_id!r}")
    expires = mcr._parse_utc(grant.get("expires_at"), "grant.expires_at")
    current = (now or mcr._utc_now()).astimezone(dt.timezone.utc)
    if current > expires:
        raise ValueError(f"authoritative grant already expired at {grant.get('expires_at')}")
    return grant


def _revoke_authoritative_controller(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    reason: str,
    rollout_id: str,
    runner,
) -> None:
    argv = [
        *shlex.split(controller_cmd),
        "controller-revoke",
        "--control-dir", controller_dir,
        "--host", host,
        "--reason", reason,
        "--rollout-id", rollout_id,
    ]
    runner(argv, label="authoritative controller-revoke")


def _verify_remote_deploy_sha(
    *,
    deploy_repo: Path,
    deploy_remote: str,
    deploy_branch: str,
    expected_sha: str,
    runner,
) -> str:
    proc = runner(
        ["git", "-C", str(deploy_repo), "ls-remote", "--heads", deploy_remote, deploy_branch],
        label="verify promoted deploy branch SHA",
    )
    target_ref = f"refs/heads/{deploy_branch}"
    observed: str | None = None
    for line in (proc.stdout or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == target_ref:
            observed = parts[0].strip()
            break
    if observed != expected_sha:
        raise RuntimeError(
            f"remote {deploy_remote}/{deploy_branch} head {observed!r} != approved target_sha {expected_sha!r}"
        )
    return observed


def run_linux_promote(
    *,
    host: str,
    run_dir: Path,
    paseo_home: Path,
    paseo_cli: Path,
    deploy_repo: Path,
    deploy_branch: str,
    deploy_remote: str,
    target_sha: str,
    approval_file: Path,
    receipt_path: Path,
    pins_file: Path,
    control_state_path: Path,
    kit_manifest_path: Path,
    controller_cmd: str,
    controller_dir: str,
    repo_root: Path | None = None,
    upgrade_cmd: str = "systemctl start nixos-upgrade.service",
    apply: bool = False,
    control_max_age_minutes: float = mcr.DEFAULT_CONTROL_MAX_AGE_MINUTES,
    approval_max_age_minutes: float = DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    python_bin: str = sys.executable,
    runner=_run_cmd,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if host not in HOST_DEPLOY_CONTRACTS:
        raise ValueError(f"host must be one of {NIX_HOSTS}, got {host!r}")
    expected_branch = HOST_DEPLOY_CONTRACTS[host]["deploy_branch"]
    if deploy_branch != expected_branch:
        raise ValueError(
            f"deploy_branch {deploy_branch!r} violates host contract for {host!r} (expected {expected_branch!r})"
        )
    if not run_dir.is_dir():
        raise ValueError(f"run_dir is not an existing directory: {run_dir}")
    if not deploy_repo.is_dir():
        raise ValueError(f"deploy_repo is not an existing directory: {deploy_repo}")
    if not controller_cmd.strip() or not controller_dir.strip():
        raise ValueError("--controller-cmd and --controller-dir are required for authoritative controller checks")

    # Gate 1: Local external kit manifest + fresh local control_state + mac canary receipt
    admission = mcr.verify_downstream_admission(
        host=host,
        receipt_path=receipt_path,
        pins_file=pins_file,
        control_state_path=control_state_path,
        kit_manifest_path=kit_manifest_path,
        repo_root=repo_root,
        control_max_age_minutes=control_max_age_minutes,
        now=now,
    )

    # Gate 2: Controller-issued question-card approval receipt (+ mandatory .sha256 sidecar)
    approval = verify_operator_approval(
        approval_file=approval_file,
        host=host,
        deploy_branch=deploy_branch,
        target_sha=target_sha,
        rollout_id=admission["rollout_id"],
        max_age_minutes=approval_max_age_minutes,
        now=now,
    )

    # Gate 3: Verify exact target_sha commit exists in deploy_repo
    rev_proc = runner(
        ["git", "-C", str(deploy_repo), "rev-parse", "--verify", f"{target_sha}^{{commit}}"],
        label="verify target_sha in deploy_repo",
    )
    resolved_sha = (rev_proc.stdout or "").strip()
    if resolved_sha != target_sha:
        raise ValueError(f"deploy_repo commit {resolved_sha!r} != approved target_sha {target_sha!r}")

    # Gate 4: Synchronous authoritative controller grant (pre-promote)
    pre_promote_grant = _request_authoritative_grant(
        controller_cmd=controller_cmd,
        controller_dir=controller_dir,
        host=host,
        target_sha=target_sha,
        rollout_id=admission["rollout_id"],
        phase="pre-promote",
        repo_root=repo_root,
        runner=runner,
        now=now,
    )

    # Gate 5: Fresh quiet-gate check
    quiet_argv = [
        python_bin, "-I", "-B", str(HERE / "fork10_quiet_gate.py"),
        "--run-dir", str(run_dir),
        "--paseo-home", str(paseo_home),
        "--paseo-cli", str(paseo_cli),
        "--check",
    ]
    runner(quiet_argv, label="fork10_quiet_gate --check")

    if not apply:
        return {
            "ok": True,
            "mode": "check",
            "host": host,
            "deploy_branch": deploy_branch,
            "target_sha": target_sha,
            "rollout_id": admission["rollout_id"],
            "approval_id": approval["approval_id"],
            "question_card_id": approval["question_card_id"],
            "pre_promote_grant_id": pre_promote_grant["grant_id"],
        }

    before_path = run_dir / "readiness-before.json"
    after_path = run_dir / "readiness-after.json"
    try:
        # Step A: Deterministic host-bound deploy branch promotion
        runner(
            [
                "git", "-C", str(deploy_repo), "push", deploy_remote,
                f"{target_sha}:refs/heads/{deploy_branch}",
            ],
            label="deploy branch promotion push",
        )
        # Step B: Verify remote deploy branch head equals exact approved target_sha BEFORE upgrade
        verified_sha = _verify_remote_deploy_sha(
            deploy_repo=deploy_repo,
            deploy_remote=deploy_remote,
            deploy_branch=deploy_branch,
            expected_sha=target_sha,
            runner=runner,
        )

        # Step C: Synchronous authoritative controller grant (pre-activate) + fresh quiet check
        pre_activate_grant = _request_authoritative_grant(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            target_sha=target_sha,
            rollout_id=admission["rollout_id"],
            phase="pre-activate",
            repo_root=repo_root,
            runner=runner,
            now=now,
        )
        runner(quiet_argv, label="fork10_quiet_gate --check (pre-upgrade)")

        # Step D: Pre-activation readiness capture -> upgrade unit -> post-activation readiness wait
        cap_proc = runner(
            [
                python_bin, "-I", "-B", str(HERE / "fork10_wait_ready.py"),
                "--paseo-home", str(paseo_home),
                "--capture",
            ],
            label="fork10_wait_ready --capture",
        )
        mcr._atomic_write_0600(before_path, (cap_proc.stdout or "").encode("utf-8"))

        runner(shlex.split(upgrade_cmd), label="nixos-upgrade activation")

        wait_proc = runner(
            [
                python_bin, "-I", "-B", str(HERE / "fork10_wait_ready.py"),
                "--paseo-home", str(paseo_home),
                "--before", str(before_path),
            ],
            label="fork10_wait_ready --before",
        )
        mcr._atomic_write_0600(after_path, (wait_proc.stdout or "").encode("utf-8"))
    except Exception as exc:
        reason = f"linux_promote failed on {host}: {exc}"
        # Always revoke local copy AND synchronously propagate to authoritative controller
        mcr.revoke_admission(
            control_state_path=control_state_path,
            host=host,
            reason=reason,
            rollout_id=admission["rollout_id"],
            now=now,
        )
        _revoke_authoritative_controller(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            reason=reason,
            rollout_id=admission["rollout_id"],
            runner=runner,
        )
        raise

    return {
        "ok": True,
        "mode": "apply",
        "host": host,
        "deploy_branch": deploy_branch,
        "promoted_sha": verified_sha,
        "rollout_id": admission["rollout_id"],
        "approval_id": approval["approval_id"],
        "question_card_id": approval["question_card_id"],
        "pre_promote_grant_id": pre_promote_grant["grant_id"],
        "pre_activate_grant_id": pre_activate_grant["grant_id"],
        "readiness_before": str(before_path),
        "readiness_after": str(after_path),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=NIX_HOSTS)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--paseo-home", required=True, type=Path)
    parser.add_argument("--paseo-cli", type=Path, default=Path("/run/current-system/sw/bin/paseo"))
    parser.add_argument("--deploy-repo", required=True, type=Path)
    parser.add_argument("--deploy-branch", required=True)
    parser.add_argument("--deploy-remote", default="origin")
    parser.add_argument("--target-sha", required=True)
    parser.add_argument("--approval-file", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--pins-file", required=True, type=Path)
    parser.add_argument("--control-state", required=True, type=Path)
    parser.add_argument("--kit-manifest", required=True, type=Path)
    parser.add_argument("--controller-cmd", required=True)
    parser.add_argument("--controller-dir", required=True)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--upgrade-cmd", default="systemctl start nixos-upgrade.service")
    parser.add_argument("--control-max-age-minutes", type=float, default=mcr.DEFAULT_CONTROL_MAX_AGE_MINUTES)
    parser.add_argument("--approval-max-age-minutes", type=float, default=DEFAULT_APPROVAL_MAX_AGE_MINUTES)
    parser.add_argument("--apply", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = run_linux_promote(
            host=args.host,
            run_dir=args.run_dir,
            paseo_home=args.paseo_home,
            paseo_cli=args.paseo_cli,
            deploy_repo=args.deploy_repo,
            deploy_branch=args.deploy_branch,
            deploy_remote=args.deploy_remote,
            target_sha=args.target_sha,
            approval_file=args.approval_file,
            receipt_path=args.receipt,
            pins_file=args.pins_file,
            control_state_path=args.control_state,
            kit_manifest_path=args.kit_manifest,
            controller_cmd=args.controller_cmd,
            controller_dir=args.controller_dir,
            repo_root=args.repo_root,
            upgrade_cmd=args.upgrade_cmd,
            apply=args.apply,
            control_max_age_minutes=args.control_max_age_minutes,
            approval_max_age_minutes=args.approval_max_age_minutes,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
