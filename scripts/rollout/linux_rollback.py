#!/usr/bin/env python3
"""Transactional, separately approved Linux NixOS rollback executor (R1 H3, #1935).

Runs even when the authoritative controller is REVOKED, while independently
verifying the external kit manifest (+ .sha256) and a dedicated rollback
`question-card` approval receipt (`action == "rollback"`).

Safety guarantees:
- Pre-mutation hold: if the remote deploy branch and local configuration revision
  are already at `previous_deploy_sha`, refuses without starting rollback.
- Branch restoration uses either compare-and-swap (`--force-with-lease`) or a
  fast-forward revert commit whose tree matches `previous_deploy_sha`.
- Refuses to install the rollback-only timer hold drop-in while
  `nixos-upgrade.service` is active or queued.
- Restores `nixos-upgrade.timer` inside a `finally:` block on EVERY exit path
  (success, failure, or KeyboardInterrupt) and verifies the timer is active and
  the drop-in is absent before returning.
- Verifies restored state using `linux_verify.py --verify --rollback` against
  the pre-upgrade baseline's old `daemon_version` and `fork_build`.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import linux_promote as lp  # noqa: E402
import linux_verify as lv  # noqa: E402
import mac_canary_receipt as mcr  # noqa: E402

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
REV_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
ROLLBACK_MODES = ("full", "revert-only", "activate-only")
REVERT_STRATEGIES = ("cas", "revert-commit")


def _verify_rollback_approval(
    *,
    approval_file: Path,
    host: str,
    deploy_remote_url: str,
    deploy_branch: str,
    target_sha: str,
    previous_deploy_sha: str,
    rollout_id: str,
    max_age_minutes: float = lp.DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    mcr._validate_positive_finite(max_age_minutes, "approval_max_age_minutes")
    data, digest = mcr._read_regular_json(approval_file, "rollback approval receipt")
    mcr._verify_mandatory_sidecar(approval_file, digest, "rollback approval receipt")
    if data.get("schema") != 1:
        raise ValueError(f"unsupported rollback approval schema: {data.get('schema')!r}")
    if data.get("channel") != "question-card":
        raise ValueError(f"rollback approval channel must be 'question-card', got {data.get('channel')!r}")
    if data.get("action") != "rollback":
        raise ValueError(f"rollback approval action must be 'rollback', got {data.get('action')!r}")
    if data.get("approved") is not True or data.get("approved_by") != "djbclark":
        raise ValueError("rollback approval must assert approved=True and approved_by='djbclark'")
    for key in ("approval_id", "question_card_id", "issued_by"):
        val = data.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"rollback approval missing non-empty {key}")
    if data.get("host") != host:
        raise ValueError(f"rollback approval host {data.get('host')!r} != {host!r}")
    approved_remote = data.get("deploy_remote_url")
    if not isinstance(approved_remote, str) or lp._normalize_git_url(approved_remote) != lp._normalize_git_url(
        deploy_remote_url
    ):
        raise ValueError(
            f"rollback approval deploy_remote_url {approved_remote!r} != {deploy_remote_url!r}"
        )
    if data.get("deploy_branch") != deploy_branch:
        raise ValueError(f"rollback approval deploy_branch {data.get('deploy_branch')!r} != {deploy_branch!r}")
    if data.get("target_sha") != target_sha:
        raise ValueError(f"rollback approval target_sha {data.get('target_sha')!r} != {target_sha!r}")
    if data.get("previous_deploy_sha") != previous_deploy_sha:
        raise ValueError(
            f"rollback approval previous_deploy_sha {data.get('previous_deploy_sha')!r} != {previous_deploy_sha!r}"
        )
    if data.get("rollout_id") != rollout_id:
        raise ValueError(f"rollback approval rollout_id {data.get('rollout_id')!r} != {rollout_id!r}")
    issued_at = mcr._parse_utc(data.get("issued_at") or data.get("approved_at"), "rollback approval issued_at")
    current = (now or mcr._utc_now()).astimezone(dt.timezone.utc)
    age_s = (current - issued_at).total_seconds()
    if age_s < -lp.MAX_FUTURE_SKEW_SECONDS:
        raise ValueError("rollback approval timestamp is in the future")
    if age_s > max_age_minutes * 60.0:
        raise ValueError(
            f"rollback approval expired: age {age_s / 60.0:.2f}m exceeds {max_age_minutes:g}m"
        )
    return {
        "approval_id": data["approval_id"].strip(),
        "question_card_id": data["question_card_id"].strip(),
        "approval_sha256": digest,
    }


def _query_remote_head(deploy_repo: Path | None, push_url: str, deploy_branch: str, runner) -> str | None:
    target_ref = f"refs/heads/{deploy_branch}"
    cmd = ["git"]
    if deploy_repo is not None:
        cmd.extend(["-C", str(deploy_repo)])
    cmd.extend(["ls-remote", "--heads", push_url, target_ref])
    proc = runner(cmd, label="query remote deploy branch head")
    for line in (proc.stdout or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == target_ref:
            return parts[0].strip()
    return None


def _revisions_match(obs: str, exp: str) -> bool:
    o = obs.strip().lower()
    e = exp.strip().lower()
    return bool(REV_HEX_RE.fullmatch(o) and REV_HEX_RE.fullmatch(e) and (o == e or e.startswith(o) or o.startswith(e)))


def _verify_service_idle_before_hold(*, service_state_cmd: str, list_jobs_cmd: str, runner) -> None:
    svc_proc = runner(shlex.split(service_state_cmd), label="check nixos-upgrade.service inactive")
    svc_kv = lp._parse_systemd_kv(svc_proc.stdout or "")
    if svc_kv.get("ActiveState") != "inactive" or svc_kv.get("SubState") != "dead":
        raise ValueError(
            f"refusing rollback timer hold; nixos-upgrade.service is ActiveState={svc_kv.get('ActiveState')!r}, "
            f"SubState={svc_kv.get('SubState')!r}"
        )
    jobs_proc = runner(shlex.split(list_jobs_cmd), label="check no queued nixos-upgrade jobs")
    for line in (jobs_proc.stdout or "").splitlines():
        text = line.strip()
        if not text:
            continue
        if not re.match(r"^\d+\s+\S+\s+\S+\s+\S+$", text):
            raise ValueError(f"unparseable systemctl list-jobs line: {text!r}")
        unit = text.split()[1]
        if unit in ("nixos-upgrade.service", "nixos-upgrade.timer"):
            raise ValueError(f"refusing rollback timer hold; queued systemd job: {text!r}")


def _verify_timer_restored(
    *,
    timer_state_cmd: str,
    hold_dropin_path: str,
    runner,
    stat_fn: Callable[[str], Any] = os.lstat,
) -> None:
    lp._strict_path_absent(hold_dropin_path, "timer hold drop-in", stat_fn=stat_fn)
    proc = runner(shlex.split(timer_state_cmd), label="verify nixos-upgrade.timer restored")
    kv = lp._parse_systemd_kv(proc.stdout or "")
    if kv.get("ActiveState") != "active":
        raise RuntimeError(
            f"nixos-upgrade.timer did not return to active after rollback restore (ActiveState={kv.get('ActiveState')!r})"
        )


def run_linux_rollback(
    *,
    host: str,
    run_dir: Path,
    kit_manifest_path: Path,
    approval_file: Path,
    pre_promote_file: Path,
    baseline_file: Path | None = None,
    paseo_home: Path | None = None,
    paseo_cli: Path = Path("/run/current-system/sw/bin/paseo"),
    deploy_repo: Path | None = None,
    deploy_branch: str,
    deploy_remote: str = "origin",
    mode: str = "full",
    revert_strategy: str = "cas",
    revert_commit_sha: str | None = None,
    controller_cmd: str = "",
    controller_dir: str = "",
    control_state_path: Path | None = None,
    repo_root: Path | None = None,
    upgrade_cmd: str = "systemctl start nixos-upgrade.service",
    timer_hold_quiesce_cmd: str | None = None,
    timer_hold_restore_cmd: str | None = None,
    timer_state_cmd: str = lp.DEFAULT_TIMER_STATE_CMD,
    service_state_cmd: str = "systemctl show -p ActiveState -p SubState -p LoadState nixos-upgrade.service",
    list_jobs_cmd: str = "systemctl list-jobs --no-legend",
    verify_revision_cmd: str = "nixos-version --configuration-revision",
    service_info_cmd: str = "systemctl show -p User -p MainPID paseo.service",
    approval_max_age_minutes: float = lp.DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    python_bin: str = sys.executable,
    runner=lp._run_cmd,
    dropin_reader: Callable[[str], str] = lp._default_dropin_reader,
    stat_fn: Callable[[str], Any] = os.lstat,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if host not in lp.HOST_DEPLOY_CONTRACTS:
        raise ValueError(f"host must be one of {lp.NIX_HOSTS}, got {host!r}")
    if mode not in ROLLBACK_MODES:
        raise ValueError(f"mode must be one of {ROLLBACK_MODES}, got {mode!r}")
    if revert_strategy not in REVERT_STRATEGIES:
        raise ValueError(f"revert_strategy must be one of {REVERT_STRATEGIES}, got {revert_strategy!r}")
    expected_branch = lp.HOST_DEPLOY_CONTRACTS[host]["deploy_branch"]
    if deploy_branch != expected_branch:
        raise ValueError(f"deploy_branch {deploy_branch!r} != expected {expected_branch!r} for {host!r}")
    if not run_dir.is_dir():
        raise ValueError(f"run_dir is not an existing directory: {run_dir}")
    if mode in ("full", "revert-only") and (deploy_repo is None or not deploy_repo.is_dir()):
        raise ValueError(f"--deploy-repo is required for rollback mode {mode!r}")
    if mode in ("full", "activate-only"):
        if baseline_file is None or not baseline_file.is_file():
            raise ValueError(f"--baseline is required for rollback mode {mode!r}")
        if paseo_home is None or not paseo_home.is_dir():
            raise ValueError(f"--paseo-home is required for rollback mode {mode!r}")

    effective_root = repo_root if repo_root is not None else Path(__file__).resolve().parents[2]
    # Runnable even when REVOKED, but ALWAYS verifies external kit manifest independently.
    kit_info = mcr.verify_kit_manifest(repo_root=effective_root, manifest_path=kit_manifest_path)

    pre_rec, pre_sha = mcr._read_regular_json(pre_promote_file, "pre-promote deploy SHA receipt")
    mcr._verify_mandatory_sidecar(pre_promote_file, pre_sha, "pre-promote deploy SHA receipt")
    if pre_rec.get("schema") != 1:
        raise ValueError(f"unsupported pre-promote receipt schema: {pre_rec.get('schema')!r}")
    if pre_rec.get("host") != host or pre_rec.get("deploy_branch") != deploy_branch:
        raise ValueError("pre-promote receipt host/deploy_branch mismatch")
    prev_sha = pre_rec.get("previous_deploy_sha")
    promoted_sha = pre_rec.get("target_sha")
    rollout_id = pre_rec.get("rollout_id")
    push_url = pre_rec.get("deploy_remote_url")
    if not isinstance(prev_sha, str) or not SHA40_RE.match(prev_sha):
        raise ValueError(f"invalid previous_deploy_sha: {prev_sha!r}")
    if not isinstance(promoted_sha, str) or not SHA40_RE.match(promoted_sha):
        raise ValueError(f"invalid promoted target_sha: {promoted_sha!r}")
    if not isinstance(rollout_id, str) or not rollout_id.strip():
        raise ValueError("pre-promote receipt missing rollout_id")
    if not isinstance(push_url, str) or not push_url.strip():
        raise ValueError("pre-promote receipt missing deploy_remote_url")

    if revert_strategy == "revert-commit":
        if not revert_commit_sha or not SHA40_RE.match(revert_commit_sha):
            raise ValueError("--revert-commit-sha (40-hex) is required for --revert-strategy revert-commit")
        restore_sha = revert_commit_sha
    else:
        restore_sha = prev_sha

    approval = _verify_rollback_approval(
        approval_file=approval_file,
        host=host,
        deploy_remote_url=push_url,
        deploy_branch=deploy_branch,
        target_sha=restore_sha,
        previous_deploy_sha=prev_sha,
        rollout_id=rollout_id.strip(),
        max_age_minutes=approval_max_age_minutes,
        now=now,
    )

    if mode in ("full", "revert-only"):
        assert deploy_repo is not None
        lp._verify_deploy_remote_url(
            deploy_repo=deploy_repo,
            deploy_remote=deploy_remote,
            expected_remote_url=push_url,
            runner=runner,
        )

    remote_head = _query_remote_head(deploy_repo, push_url, deploy_branch, runner)
    local_rev: str | None = None
    if mode in ("full", "activate-only"):
        rev_proc = runner(shlex.split(verify_revision_cmd), label="check pre-rollback configuration-revision")
        local_rev = (rev_proc.stdout or "").strip().lower()

    # Pre-mutation guard: do NOT start rollback if nothing was mutated!
    if remote_head == prev_sha and (mode == "revert-only" or (local_rev is not None and _revisions_match(local_rev, prev_sha))):
        raise ValueError(
            "pre-mutation hold: nothing mutated (remote deploy branch and host revision already at "
            f"previous_deploy_sha {prev_sha}); rollback not required"
        )

    # Synchronously revoke controller before any rollback mutation.
    if controller_cmd.strip() and controller_dir.strip():
        lp._revoke_authoritative_controller(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            reason=f"live rollback started on {host} (approval {approval['approval_id']})",
            rollout_id=rollout_id.strip(),
            runner=runner,
        )
    if control_state_path is not None:
        mcr.revoke_admission(
            control_state_path=control_state_path,
            host=host,
            reason=f"live rollback started on {host} (approval {approval['approval_id']})",
            rollout_id=rollout_id.strip(),
            now=now,
        )

    # Branch restoration step
    restored_remote_sha = remote_head
    if mode in ("full", "revert-only"):
        assert deploy_repo is not None
        if revert_strategy == "cas":
            if remote_head != promoted_sha:
                raise ValueError(
                    f"CAS rollback refused: remote {deploy_branch} head {remote_head!r} != promoted {promoted_sha!r}"
                )
            runner(
                [
                    "git", "-C", str(deploy_repo), "push",
                    f"--force-with-lease=refs/heads/{deploy_branch}:{promoted_sha}",
                    push_url,
                    f"{prev_sha}:refs/heads/{deploy_branch}",
                ],
                label="CAS rollback push",
            )
        else:
            prev_tree = runner(
                ["git", "-C", str(deploy_repo), "rev-parse", f"{prev_sha}^{{tree}}"],
                label="read previous tree",
            ).stdout.strip()
            rev_tree = runner(
                ["git", "-C", str(deploy_repo), "rev-parse", f"{restore_sha}^{{tree}}"],
                label="read revert-commit tree",
            ).stdout.strip()
            if rev_tree != prev_tree:
                raise ValueError(
                    f"revert-commit tree {rev_tree!r} != previous_deploy_sha tree {prev_tree!r}"
                )
            if remote_head != promoted_sha:
                raise ValueError(
                    f"revert-commit rollback refused: remote head {remote_head!r} != promoted {promoted_sha!r}"
                )
            runner(
                ["git", "-C", str(deploy_repo), "merge-base", "--is-ancestor", promoted_sha, restore_sha],
                label="verify revert-commit descends from promoted SHA",
            )
            runner(
                ["git", "-C", str(deploy_repo), "push", push_url, f"{restore_sha}:refs/heads/{deploy_branch}"],
                label="fast-forward revert-commit push",
            )
        restored_remote_sha = lp._verify_remote_deploy_sha(
            deploy_repo=deploy_repo,
            push_url=push_url,
            deploy_branch=deploy_branch,
            expected_sha=restore_sha,
            runner=runner,
        )
    elif remote_head != restore_sha:
        raise ValueError(
            f"activate-only rollback requires remote {deploy_branch} head {restore_sha!r}, observed {remote_head!r}"
        )

    result: dict[str, Any] = {
        "ok": True,
        "mode": mode,
        "host": host,
        "revert_strategy": revert_strategy,
        "previous_deploy_sha": prev_sha,
        "restored_sha": restore_sha,
        "remote_head": restored_remote_sha,
        "rollout_id": rollout_id.strip(),
        "approval_id": approval["approval_id"],
        "kit_manifest_sha256": kit_info["kit_manifest_sha256"],
    }

    if mode == "revert-only":
        return result

    # Target activation with rollback-only timer hold and unconditional finally restore!
    assert baseline_file is not None and paseo_home is not None
    quiesce_cmd = timer_hold_quiesce_cmd or f"sudo /bin/sh {shlex.quote(str(HERE / 'nix_timer_hold.sh'))} quiesce"
    restore_cmd = timer_hold_restore_cmd or f"sudo /bin/sh {shlex.quote(str(HERE / 'nix_timer_hold.sh'))} restore"

    _verify_service_idle_before_hold(
        service_state_cmd=service_state_cmd,
        list_jobs_cmd=list_jobs_cmd,
        runner=runner,
    )
    runner(shlex.split(quiesce_cmd), label="rollback nix_timer_hold quiesce")

    primary_error: BaseException | None = None
    restore_error: Exception | None = None
    rb_before = run_dir / "readiness-rollback-before.json"
    rb_after = run_dir / "readiness-rollback-after.json"
    rb_verify = run_dir / "linux-verify-rollback-after.json"
    try:
        lp._verify_scheduled_activation_excluded(
            timer_state_cmd=timer_state_cmd,
            service_state_cmd=service_state_cmd,
            list_jobs_cmd=list_jobs_cmd,
            runner=runner,
            dropin_reader=dropin_reader,
        )
        cap_proc = runner(
            [
                python_bin, "-I", "-B", str(HERE / "fork10_wait_ready.py"),
                "--paseo-home", str(paseo_home),
                "--capture",
            ],
            label="fork10_wait_ready rollback --capture",
        )
        mcr._atomic_write_0600(rb_before, (cap_proc.stdout or "").encode("utf-8"))
        runner(shlex.split(upgrade_cmd), label="rollback nixos-upgrade activation")
        wait_proc = runner(
            [
                python_bin, "-I", "-B", str(HERE / "fork10_wait_ready.py"),
                "--paseo-home", str(paseo_home),
                "--before", str(rb_before),
            ],
            label="fork10_wait_ready rollback --before",
        )
        mcr._atomic_write_0600(rb_after, (wait_proc.stdout or "").encode("utf-8"))
        verify_receipt = lv.verify_linux_state(
            before_path=baseline_file,
            host=host,
            paseo_home=paseo_home,
            paseo_cli=paseo_cli,
            expect_revision=restore_sha,
            out_path=rb_verify,
            rollback=True,
            revision_cmd=verify_revision_cmd,
            service_info_cmd=service_info_cmd,
            runner=runner,
        )
        result["readiness_rollback_before"] = str(rb_before)
        result["readiness_rollback_after"] = str(rb_after)
        result["verify_receipt"] = str(rb_verify)
        result["activated_revision"] = verify_receipt["configuration_revision"]
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        try:
            runner(shlex.split(restore_cmd), label="rollback nix_timer_hold restore")
            _verify_timer_restored(
                timer_state_cmd=timer_state_cmd,
                hold_dropin_path=lp.HOLD_DROPIN_PATH,
                runner=runner,
                stat_fn=stat_fn,
            )
            result["timer_restored"] = True
        except Exception as r_exc:
            restore_error = r_exc
            if primary_error is None:
                raise RuntimeError(f"rollback timer restore failed: {r_exc}") from r_exc
            raise RuntimeError(
                f"rollback failed ({primary_error}) AND timer restore failed ({restore_error}); "
                "manual nix_timer_hold.sh restore required"
            ) from primary_error

    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=lp.NIX_HOSTS)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--kit-manifest", required=True, type=Path)
    parser.add_argument("--approval-file", required=True, type=Path)
    parser.add_argument("--pre-promote-file", required=True, type=Path)
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument("--paseo-home", type=Path, default=None)
    parser.add_argument("--paseo-cli", type=Path, default=Path("/run/current-system/sw/bin/paseo"))
    parser.add_argument("--deploy-repo", type=Path, default=None)
    parser.add_argument("--deploy-branch", required=True)
    parser.add_argument("--deploy-remote", default="origin")
    parser.add_argument("--mode", default="full", choices=ROLLBACK_MODES)
    parser.add_argument("--revert-strategy", default="cas", choices=REVERT_STRATEGIES)
    parser.add_argument("--revert-commit-sha", default=None)
    parser.add_argument("--controller-cmd", default="")
    parser.add_argument("--controller-dir", default="")
    parser.add_argument("--control-state", type=Path, default=None)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--upgrade-cmd", default="systemctl start nixos-upgrade.service")
    parser.add_argument("--timer-hold-quiesce-cmd", default=None)
    parser.add_argument("--timer-hold-restore-cmd", default=None)
    parser.add_argument("--timer-state-cmd", default=lp.DEFAULT_TIMER_STATE_CMD)
    parser.add_argument(
        "--service-state-cmd",
        default="systemctl show -p ActiveState -p SubState -p LoadState nixos-upgrade.service",
    )
    parser.add_argument("--list-jobs-cmd", default="systemctl list-jobs --no-legend")
    parser.add_argument("--verify-revision-cmd", default="nixos-version --configuration-revision")
    parser.add_argument("--service-info-cmd", default="systemctl show -p User -p MainPID paseo.service")
    parser.add_argument("--approval-max-age-minutes", type=float, default=lp.DEFAULT_APPROVAL_MAX_AGE_MINUTES)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = run_linux_rollback(
            host=args.host,
            run_dir=args.run_dir,
            kit_manifest_path=args.kit_manifest,
            approval_file=args.approval_file,
            pre_promote_file=args.pre_promote_file,
            baseline_file=args.baseline,
            paseo_home=args.paseo_home,
            paseo_cli=args.paseo_cli,
            deploy_repo=args.deploy_repo,
            deploy_branch=args.deploy_branch,
            deploy_remote=args.deploy_remote,
            mode=args.mode,
            revert_strategy=args.revert_strategy,
            revert_commit_sha=args.revert_commit_sha,
            controller_cmd=args.controller_cmd,
            controller_dir=args.controller_dir,
            control_state_path=args.control_state,
            repo_root=args.repo_root,
            upgrade_cmd=args.upgrade_cmd,
            timer_hold_quiesce_cmd=args.timer_hold_quiesce_cmd,
            timer_hold_restore_cmd=args.timer_hold_restore_cmd,
            timer_state_cmd=args.timer_state_cmd,
            service_state_cmd=args.service_state_cmd,
            list_jobs_cmd=args.list_jobs_cmd,
            verify_revision_cmd=args.verify_revision_cmd,
            service_info_cmd=args.service_info_cmd,
            approval_max_age_minutes=args.approval_max_age_minutes,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
