#!/usr/bin/env python3
"""Executable Linux NixOS forward promotion & activation entry point.

Binds:
1. External kit manifest (`kit-manifest.json` + mandatory `.sha256`),
2. Mandatory fresh controller admission state (`control_state.json` + `.sha256`)
   and verified `mac` canary PASS receipt (`mac-canary-pass.json` + `.sha256`),
3. Operator `question-card` approval JSON bound to host, target SHA, and rollout ID,
4. Fresh `fork10_quiet_gate.py --check` receipt, and
5. Two-phase `fork10_wait_ready.py` capture -> promotion/upgrade -> wait.

Fails closed on stale/revoked controller state, missing/mismatched approval card,
or failed quiet check. On any post-mutation failure, immediately rewrites
`control_state.json` to `REVOKED` so unstarted sibling hosts halt while keeping
`nix-rollback` separately runnable.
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

NIX_HOSTS = ("vps-hub", "dann")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
DEFAULT_APPROVAL_MAX_AGE_MINUTES = 30.0
MAX_FUTURE_SKEW_SECONDS = 300


def verify_operator_approval(
    *,
    approval_file: Path,
    host: str,
    target_sha: str,
    rollout_id: str,
    max_age_minutes: float = DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if not SHA40_RE.match(target_sha):
        raise ValueError(f"--target-sha must be a 40-char lowercase hex commit SHA, got {target_sha!r}")
    data, digest = mcr._read_regular_json(approval_file, "operator approval file")
    if data.get("schema") != 1:
        raise ValueError(f"unsupported approval schema: {data.get('schema')!r}")
    if data.get("channel") != "question-card":
        raise ValueError(f"approval channel must be 'question-card', got {data.get('channel')!r}")
    card_id = data.get("question_card_id")
    if not isinstance(card_id, str) or not card_id.strip():
        raise ValueError("approval file missing non-empty question_card_id")
    if data.get("approved_by") != "djbclark":
        raise ValueError(f"approval must be by operator 'djbclark', got {data.get('approved_by')!r}")
    if data.get("host") != host:
        raise ValueError(f"approval host {data.get('host')!r} != target host {host!r}")
    if data.get("target_sha") != target_sha:
        raise ValueError(f"approval target_sha {data.get('target_sha')!r} != {target_sha!r}")
    if data.get("rollout_id") != rollout_id:
        raise ValueError(f"approval rollout_id {data.get('rollout_id')!r} != {rollout_id!r}")
    approved_at = mcr._parse_utc(data.get("approved_at"), "approved_at")
    current = (now or mcr._utc_now()).astimezone(dt.timezone.utc)
    age_seconds = (current - approved_at).total_seconds()
    if age_seconds < -MAX_FUTURE_SKEW_SECONDS:
        raise ValueError(f"approval timestamp is in the future: {data.get('approved_at')!r}")
    if age_seconds > max_age_minutes * 60.0:
        raise ValueError(
            f"operator approval expired: age {age_seconds / 60.0:.2f}m exceeds {max_age_minutes:g}m"
        )
    return {
        "question_card_id": card_id.strip(),
        "approval_sha256": digest,
        "approved_at": data["approved_at"],
    }


def _run_cmd(argv: list[str], *, label: str, capture: bool = True, timeout: int = 360) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, capture_output=capture, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        detail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[:400]
        raise RuntimeError(f"{label} exited {proc.returncode}: {detail}")
    return proc


def run_linux_promote(
    *,
    host: str,
    run_dir: Path,
    paseo_home: Path,
    paseo_cli: Path,
    target_sha: str,
    approval_file: Path,
    receipt_path: Path,
    pins_file: Path,
    control_state_path: Path,
    kit_manifest_path: Path,
    repo_root: Path | None = None,
    promote_cmd: str | None = None,
    upgrade_cmd: str = "systemctl start nixos-upgrade.service",
    apply: bool = False,
    control_max_age_minutes: float = mcr.DEFAULT_CONTROL_MAX_AGE_MINUTES,
    approval_max_age_minutes: float = DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    python_bin: str = sys.executable,
    runner=_run_cmd,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if host not in NIX_HOSTS:
        raise ValueError(f"host must be one of {NIX_HOSTS}, got {host!r}")
    if not run_dir.is_dir():
        raise ValueError(f"run_dir is not an existing directory: {run_dir}")

    # Gate 1: External kit manifest + mandatory fresh controller state + mac canary receipt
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

    # Gate 2: Operator question-card approval bound to host, target_sha, and rollout_id
    approval = verify_operator_approval(
        approval_file=approval_file,
        host=host,
        target_sha=target_sha,
        rollout_id=admission["rollout_id"],
        max_age_minutes=approval_max_age_minutes,
        now=now,
    )

    # Gate 3: Fresh quiet-gate check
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
            "target_sha": target_sha,
            "rollout_id": admission["rollout_id"],
            "question_card_id": approval["question_card_id"],
        }

    # Pre-activation readiness capture
    before_path = run_dir / "readiness-before.json"
    after_path = run_dir / "readiness-after.json"
    cap_proc = runner(
        [
            python_bin, "-I", "-B", str(HERE / "fork10_wait_ready.py"),
            "--paseo-home", str(paseo_home),
            "--capture",
        ],
        label="fork10_wait_ready --capture",
    )
    mcr._atomic_write_0600(before_path, (cap_proc.stdout or "").encode("utf-8"))

    try:
        # Optional deploy-branch promotion command
        if promote_cmd:
            runner(shlex.split(promote_cmd), label="deploy promotion")

        # Re-check admission + quiet immediately before nixos-upgrade activation
        mcr.verify_downstream_admission(
            host=host,
            receipt_path=receipt_path,
            pins_file=pins_file,
            control_state_path=control_state_path,
            kit_manifest_path=kit_manifest_path,
            repo_root=repo_root,
            control_max_age_minutes=control_max_age_minutes,
            now=now,
        )
        runner(quiet_argv, label="fork10_quiet_gate --check (pre-upgrade)")

        # Trigger nixos-upgrade activation
        runner(shlex.split(upgrade_cmd), label="nixos-upgrade activation")

        # Two-phase readiness wait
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
        mcr.revoke_admission(
            control_state_path=control_state_path,
            host=host,
            reason=f"linux_promote failed: {exc}",
            rollout_id=admission["rollout_id"],
            now=now,
        )
        raise

    return {
        "ok": True,
        "mode": "apply",
        "host": host,
        "target_sha": target_sha,
        "rollout_id": admission["rollout_id"],
        "question_card_id": approval["question_card_id"],
        "readiness_before": str(before_path),
        "readiness_after": str(after_path),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=NIX_HOSTS)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--paseo-home", required=True, type=Path)
    parser.add_argument("--paseo-cli", type=Path, default=Path("/run/current-system/sw/bin/paseo"))
    parser.add_argument("--target-sha", required=True)
    parser.add_argument("--approval-file", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--pins-file", required=True, type=Path)
    parser.add_argument("--control-state", required=True, type=Path)
    parser.add_argument("--kit-manifest", required=True, type=Path)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--promote-cmd", default=None)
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
            target_sha=args.target_sha,
            approval_file=args.approval_file,
            receipt_path=args.receipt,
            pins_file=args.pins_file,
            control_state_path=args.control_state,
            kit_manifest_path=args.kit_manifest,
            repo_root=args.repo_root,
            promote_cmd=args.promote_cmd,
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
