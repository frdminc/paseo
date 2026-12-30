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
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time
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
DEFAULT_ROLLBACK_SERVICE_STATE_CMD = (
    "systemctl show -p LoadState -p ActiveState -p SubState -p MainPID -p ControlPID "
    "-p ControlGroup -p Result -p InvocationID nixos-upgrade.service"
)
DEFAULT_RESET_FAILED_CMD = "systemctl reset-failed nixos-upgrade.service"
DEFAULT_SWITCH_TIMEOUT_SECONDS = 1800
_PINNED_SH_BOOTSTRAP = (
    "import hashlib, os, stat, subprocess, sys\n"
    "p = sys.argv[1]\n"
    "exp = sys.argv[2]\n"
    "flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)\n"
    "fd = os.open(p, flags)\n"
    "try:\n"
    "    st = os.fstat(fd)\n"
    "    if not stat.S_ISREG(st.st_mode):\n"
    "        raise SystemExit(f'non-regular helper: {p}')\n"
    "    chunks = []\n"
    "    while True:\n"
    "        chunk = os.read(fd, 65536)\n"
    "        if not chunk:\n"
    "            break\n"
    "        chunks.append(chunk)\n"
    "finally:\n"
    "    os.close(fd)\n"
    "raw = b''.join(chunks)\n"
    "obs = hashlib.sha256(raw).hexdigest()\n"
    "if obs != exp:\n"
    "    raise SystemExit(f'helper sha256 mismatch for {p}: {obs} != {exp}')\n"
    "rc = subprocess.run(['/bin/sh', '-s', '--', *sys.argv[3:]], input=raw, check=False).returncode\n"
    "sys.exit(rc)\n"
)


_SWITCH_LAUNCH_GATE = (
    "import os, sys\n"
    "fd = int(sys.argv[1])\n"
    "chunks = []\n"
    "while True:\n"
    "    chunk = os.read(fd, 16)\n"
    "    if not chunk:\n"
    "        break\n"
    "    chunks.append(chunk)\n"
    "os.close(fd)\n"
    "if b''.join(chunks) != b'GO\\n':\n"
    "    sys.exit(97)\n"
    "os.execvp(sys.argv[2], sys.argv[2:])\n"
)


class _SwitchDescendantsSurvivedError(RuntimeError):
    """Raised when a timed-out or failed rollback switch leaves live descendants in its PGID."""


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
    renew_claim_id = mcr._validate_rollback_token(data.get("renew_claim_id"), "renew_claim_id")
    supersedes_sha = data.get("supersedes_approval_sha256")
    if (renew_claim_id is None) != (supersedes_sha is None):
        raise ValueError("rollback approval must specify renew_claim_id and supersedes_approval_sha256 together")
    if supersedes_sha is not None and (not isinstance(supersedes_sha, str) or not mcr.SHA256_RE.fullmatch(supersedes_sha)):
        raise ValueError(f"rollback approval invalid supersedes_approval_sha256: {supersedes_sha!r}")
    return {
        "approval_id": data["approval_id"].strip(),
        "question_card_id": data["question_card_id"].strip(),
        "approval_sha256": digest,
        "renew_claim_id": renew_claim_id,
        "supersedes_approval_sha256": supersedes_sha,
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


def _default_cgroup_probe(control_group: str) -> dict[str, Any]:
    cg_root = Path("/sys/fs/cgroup")
    if not cg_root.is_dir() or not os.access(cg_root, os.R_OK | os.X_OK):
        return {"status": "probe_error", "error": f"cgroup root {cg_root} inaccessible"}
    rel = (control_group.strip() or "/system.slice/nixos-upgrade.service").lstrip("/")
    cg_dir = cg_root / rel
    try:
        os.lstat(cg_dir)
    except OSError as exc:
        if exc.errno == errno.ENOENT and os.access(cg_dir.parent, os.R_OK | os.X_OK):
            return {"status": "absent"}
        return {"status": "probe_error", "error": f"cannot stat cgroup {cg_dir}: {exc}"}
    ev_path = cg_dir / "cgroup.events"
    try:
        ev_txt = ev_path.read_text(encoding="utf-8")
    except OSError as exc:
        return {"status": "probe_error", "error": f"cannot read {ev_path}: {exc}"}
    pop_vals: list[str] = []
    for line in ev_txt.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "populated":
            pop_vals.append(parts[1])
    if len(pop_vals) != 1 or not pop_vals[0].isdigit():
        return {"status": "probe_error", "error": f"invalid cgroup.events populated={pop_vals!r} in {ev_path}"}
    populated = int(pop_vals[0])
    if populated != 0:
        return {"status": "populated", "populated": populated}
    procs_path = cg_dir / "cgroup.procs"
    try:
        procs_txt = procs_path.read_text(encoding="utf-8")
    except OSError as exc:
        return {"status": "probe_error", "error": f"cannot read {procs_path}: {exc}"}
    procs = procs_txt.split()
    if procs:
        return {"status": "populated", "populated": 1, "procs": procs}
    return {"status": "unpopulated", "populated": 0, "procs": []}


def _make_remote_cgroup_probe(target_ssh: str, runner) -> Callable[[str], dict[str, Any]]:
    remote_code = (
        "import errno, json, os, pathlib, sys\n"
        "cg_root = pathlib.Path('/sys/fs/cgroup')\n"
        "if not cg_root.is_dir() or not os.access(cg_root, os.R_OK | os.X_OK):\n"
        "    print(json.dumps({'status': 'probe_error', 'error': 'cgroup root inaccessible'})); sys.exit(0)\n"
        "rel = (sys.argv[1].strip() or '/system.slice/nixos-upgrade.service').lstrip('/')\n"
        "cg_dir = cg_root / rel\n"
        "try:\n"
        "    os.lstat(cg_dir)\n"
        "except OSError as exc:\n"
        "    if exc.errno == errno.ENOENT and os.access(cg_dir.parent, os.R_OK | os.X_OK):\n"
        "        print(json.dumps({'status': 'absent'})); sys.exit(0)\n"
        "    print(json.dumps({'status': 'probe_error', 'error': str(exc)})); sys.exit(0)\n"
        "try:\n"
        "    ev_txt = (cg_dir / 'cgroup.events').read_text(encoding='utf-8')\n"
        "except OSError as exc:\n"
        "    print(json.dumps({'status': 'probe_error', 'error': f'cgroup.events: {exc}'})); sys.exit(0)\n"
        "pop_vals = [l.split()[1] for l in ev_txt.splitlines() if len(l.split()) == 2 and l.split()[0] == 'populated']\n"
        "if len(pop_vals) != 1 or not pop_vals[0].isdigit():\n"
        "    print(json.dumps({'status': 'probe_error', 'error': f'invalid populated={pop_vals!r}'})); sys.exit(0)\n"
        "if int(pop_vals[0]) != 0:\n"
        "    print(json.dumps({'status': 'populated', 'populated': int(pop_vals[0])})); sys.exit(0)\n"
        "try:\n"
        "    procs = (cg_dir / 'cgroup.procs').read_text(encoding='utf-8').split()\n"
        "except OSError as exc:\n"
        "    print(json.dumps({'status': 'probe_error', 'error': f'cgroup.procs: {exc}'})); sys.exit(0)\n"
        "if procs:\n"
        "    print(json.dumps({'status': 'populated', 'populated': 1, 'procs': procs})); sys.exit(0)\n"
        "print(json.dumps({'status': 'unpopulated', 'populated': 0, 'procs': []}))\n"
    )

    def _probe(control_group: str) -> dict[str, Any]:
        cmd = f"python3 -I -B -c {shlex.quote(remote_code)} {shlex.quote(control_group)}"
        proc = runner(shlex.split(lp._wrap_ssh_cmd(target_ssh, cmd)), label="probe remote cgroup v2")
        try:
            data = json.loads(proc.stdout or "")
        except json.JSONDecodeError as exc:
            return {"status": "probe_error", "error": f"invalid JSON from remote cgroup probe: {exc}"}
        return data if isinstance(data, dict) else {"status": "probe_error", "error": f"unexpected probe output: {data!r}"}

    return _probe


def _verify_service_idle_before_hold(
    *,
    service_state_cmd: str,
    list_jobs_cmd: str,
    runner,
    cgroup_probe: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    svc_proc = runner(shlex.split(service_state_cmd), label="check nixos-upgrade.service inactive")
    svc_kv = lp._parse_systemd_kv(svc_proc.stdout or "")
    lp._require_keys(
        svc_kv,
        ("LoadState", "ActiveState", "SubState", "MainPID", "ControlPID", "ControlGroup"),
        "nixos-upgrade.service",
    )
    if svc_kv["LoadState"] != "loaded":
        raise ValueError(
            f"refusing rollback timer hold; nixos-upgrade.service is LoadState={svc_kv['LoadState']!r} (expected 'loaded')"
        )
    main_pid = svc_kv["MainPID"].strip()
    ctrl_pid = svc_kv["ControlPID"].strip()
    if main_pid != "0" or ctrl_pid != "0":
        raise ValueError(
            f"refusing rollback timer hold; nixos-upgrade.service has non-zero or invalid PIDs "
            f"MainPID={main_pid!r}, ControlPID={ctrl_pid!r}"
        )
    settled_failed = False
    cg = svc_kv["ControlGroup"].strip()
    if svc_kv["ActiveState"] == "inactive" and svc_kv["SubState"] == "dead":
        settled_failed = False
    elif svc_kv["ActiveState"] == "failed" and svc_kv["SubState"] == "failed":
        settled_failed = True
    else:
        raise ValueError(
            f"refusing rollback timer hold; nixos-upgrade.service is LoadState={svc_kv['LoadState']!r}, "
            f"ActiveState={svc_kv['ActiveState']!r}, SubState={svc_kv['SubState']!r}"
        )
    if settled_failed or cg:
        probe_fn = cgroup_probe or _default_cgroup_probe
        probe_res = probe_fn(cg)
        status = probe_res.get("status") if isinstance(probe_res, dict) else "probe_error"
        if status == "populated":
            raise ValueError(
                f"refusing rollback timer hold; nixos-upgrade.service cgroup {cg or '/system.slice/nixos-upgrade.service'!r} "
                f"is still populated: {probe_res!r}"
            )
        if status not in ("absent", "unpopulated"):
            raise ValueError(
                f"refusing rollback timer hold; cgroup probe failed for {cg or '/system.slice/nixos-upgrade.service'!r}: "
                f"{probe_res!r}"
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
    return {
        "settled_failed": settled_failed,
        "prior_result": svc_kv.get("Result", ""),
        "prior_invocation_id": svc_kv.get("InvocationID", ""),
    }


def _read_regular_bytes_verified(path: Path, expected_sha256: str, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"{label} missing, symlink, or unreadable ({path}): {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} is not a regular file: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_sha256:
        raise ValueError(f"{label} sha256 mismatch: {actual} != {expected_sha256}")
    return raw


def _verify_local_helper_sha(path: Path, expected_sha256: str, label: str) -> None:
    _read_regular_bytes_verified(path, expected_sha256, label)


def _snapshot_verified_helper(src_path: Path, dst_path: Path, expected_sha256: str, label: str) -> Path:
    raw = _read_regular_bytes_verified(src_path, expected_sha256, label)
    tmp_path = dst_path.with_name(f".{dst_path.name}.tmp.{os.getpid()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    if tmp_path.exists() or tmp_path.is_symlink():
        tmp_path.unlink()
    fd = os.open(str(tmp_path), flags, 0o400)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dst_path)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    return dst_path


def _parse_approved_timer_hold_cmd(
    cmd_str: str | None,
    *,
    expected_action: str,
    default_script: Path,
) -> tuple[tuple[str, ...], Path]:
    if cmd_str is None:
        return ("sudo",), default_script
    if not isinstance(cmd_str, str) or not cmd_str.strip():
        raise ValueError(f"timer_hold_{expected_action}_cmd must be a non-empty string")
    if any(ch in cmd_str for ch in lp.SWITCH_SHELL_META_CHARS):
        raise ValueError(f"timer_hold_{expected_action}_cmd contains forbidden shell metacharacters: {cmd_str!r}")
    try:
        tokens = shlex.split(cmd_str)
    except ValueError as exc:
        raise ValueError(f"timer_hold_{expected_action}_cmd failed tokenization: {exc}") from exc
    if "/bin/sh" not in tokens:
        raise ValueError(
            f"timer_hold_{expected_action}_cmd must invoke '[<sudo prefix>] /bin/sh <script> {expected_action}' "
            f"(got {cmd_str!r})"
        )
    sh_idx = tokens.index("/bin/sh")
    priv_prefix = tuple(tokens[:sh_idx])
    if priv_prefix not in lp.ALLOWED_SWITCH_PRIVILEGE_PREFIXES:
        raise ValueError(f"timer_hold_{expected_action}_cmd privilege prefix {priv_prefix!r} is not approved")
    rest = tokens[sh_idx + 1:]
    if len(rest) < 2 or rest[1] != expected_action:
        raise ValueError(
            f"timer_hold_{expected_action}_cmd must pass '<script> {expected_action}' after /bin/sh (got {cmd_str!r})"
        )
    script_path = Path(rest[0])
    if not script_path.is_absolute():
        raise ValueError(f"timer_hold_{expected_action}_cmd script path must be absolute: {rest[0]!r}")
    extra = rest[2:]
    i = 0
    while i < len(extra):
        if extra[i] in ("--owner", "--lock-file") and i + 1 < len(extra):
            i += 2
        else:
            raise ValueError(
                f"timer_hold_{expected_action}_cmd contains unexpected arguments {extra!r}"
            )
    return priv_prefix, script_path


def _build_pinned_sh_helper_argv(
    *,
    priv_prefix: tuple[str, ...],
    python_bin: str,
    snapshot_path: Path,
    expected_sha256: str,
    helper_args: list[str],
) -> list[str]:
    if not isinstance(expected_sha256, str) or not mcr.SHA256_RE.fullmatch(expected_sha256):
        raise ValueError(f"invalid expected SHA-256 for shell helper {snapshot_path}: {expected_sha256!r}")
    return [
        *priv_prefix,
        python_bin,
        "-I",
        "-B",
        "-c",
        _PINNED_SH_BOOTSTRAP,
        str(snapshot_path),
        expected_sha256,
        *helper_args,
    ]


def _read_proc_starttime(pid: int) -> str | None:
    try:
        txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    pos = txt.rfind(") ")
    if pos == -1:
        return None
    fields = txt[pos + 2:].split()
    return fields[19] if len(fields) >= 20 else None


def _process_group_has_live_members(pgid: int) -> bool:
    proc_root = Path("/proc")
    if proc_root.is_dir():
        target = str(pgid)
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                txt = (entry / "stat").read_text(encoding="utf-8")
            except OSError:
                continue
            pos = txt.rfind(") ")
            if pos == -1:
                continue
            fields = txt[pos + 2:].split()
            if len(fields) >= 3 and fields[0] != "Z":
                if fields[2] == target or (len(fields) >= 4 and fields[3] == target):
                    return True
        return False
    try:
        os.kill(-pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _lock_meta_path(lock_path: Path) -> Path:
    return lock_path.with_name(lock_path.name + ".meta.json")


def _write_lock_metadata(meta_path: Path, payload: dict[str, Any]) -> None:
    if meta_path.is_symlink():
        raise RuntimeError(f"lock metadata path must not be a symlink: {meta_path}")
    raw = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
    mcr._atomic_write_0600(meta_path, raw)


def _signal_pgid(pgid: int, sig: int, priv_prefix: tuple[str, ...]) -> None:
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        return
    except PermissionError:
        sig_name = "-KILL" if sig == signal.SIGKILL else "-TERM"
        subprocess.run([*priv_prefix, "/bin/kill", sig_name, "--", f"-{pgid}"], check=False, capture_output=True)


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write to switch launch gate pipe")
        written += n


def _run_switch_supervised(
    argv: list[str],
    *,
    priv_prefix: tuple[str, ...],
    meta_path: Path,
    claim_id: str,
    attempt_id: str,
    runner,
    label: str,
    now: dt.datetime | None,
    timeout: int = DEFAULT_SWITCH_TIMEOUT_SECONDS,
    python_bin: str = sys.executable,
    on_after_spawn: Callable[[int], None] | None = None,
) -> subprocess.CompletedProcess:
    base_meta = {
        "schema": 1,
        "owner": f"{claim_id}.{attempt_id}",
        "claim_id": claim_id,
        "attempt_id": attempt_id,
        "launch_id": secrets.token_hex(8),
        "launch_mode": "pipe_gated",
        "wrapper_pid": os.getpid(),
        "wrapper_starttime": _read_proc_starttime(os.getpid()),
        "started_at": mcr._format_utc(now or mcr._utc_now()),
    }
    _write_lock_metadata(meta_path, {
        **base_meta,
        "switch_state": "launch_pending",
        "switch_active": True,
        "switch_pid": None,
        "switch_pgid": None,
        "switch_starttime": None,
    })
    if runner is not lp._run_cmd:
        _write_lock_metadata(meta_path, {
            **base_meta,
            "switch_state": "running",
            "switch_active": True,
            "switch_pid": None,
            "switch_pgid": None,
            "switch_starttime": None,
        })
        try:
            proc = runner(argv, label=label)
        except BaseException as exc:
            if isinstance(exc, _SwitchDescendantsSurvivedError):
                raise
            _write_lock_metadata(meta_path, {
                **base_meta,
                "switch_state": "idle",
                "switch_active": False,
                "switch_pid": None,
                "switch_pgid": None,
                "switch_starttime": None,
            })
            raise
        _write_lock_metadata(meta_path, {
            **base_meta,
            "switch_state": "idle",
            "switch_active": False,
            "switch_pid": None,
            "switch_pgid": None,
            "switch_starttime": None,
        })
        return proc

    gate_r, gate_w = os.pipe()
    proc: subprocess.Popen | None = None
    pgid: int | None = None
    sw_start: str | None = None
    gate_w_open = True
    try:
        try:
            proc = subprocess.Popen(
                [python_bin, "-I", "-B", "-c", _SWITCH_LAUNCH_GATE, str(gate_r), *argv],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
                pass_fds=(gate_r,),
            )
        finally:
            os.close(gate_r)
        pgid = proc.pid
        if on_after_spawn is not None:
            on_after_spawn(proc.pid)
        sw_start = _read_proc_starttime(proc.pid)
        _write_lock_metadata(meta_path, {
            **base_meta,
            "switch_state": "running",
            "switch_active": True,
            "switch_pid": proc.pid,
            "switch_pgid": pgid,
            "switch_starttime": sw_start,
        })
        _write_all_fd(gate_w, b"GO\n")
        os.close(gate_w)
        gate_w_open = False
        stdout, stderr = proc.communicate(timeout=timeout)
    except BaseException as exc:
        if gate_w_open:
            try:
                os.close(gate_w)
            except OSError:
                pass
            gate_w_open = False
        if proc is not None and pgid is not None:
            _signal_pgid(pgid, signal.SIGTERM, priv_prefix)
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                _signal_pgid(pgid, signal.SIGKILL, priv_prefix)
                try:
                    proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
            if _process_group_has_live_members(pgid):
                _write_lock_metadata(meta_path, {
                    **base_meta,
                    "switch_state": "descendants_survived",
                    "switch_active": True,
                    "switch_pid": proc.pid,
                    "switch_pgid": pgid,
                    "switch_starttime": sw_start,
                })
                raise _SwitchDescendantsSurvivedError(
                    f"{label} interrupted/timed out ({exc}) and process group pgid={pgid} still has live descendants"
                ) from exc
        _write_lock_metadata(meta_path, {
            **base_meta,
            "switch_state": "idle",
            "switch_active": False,
            "switch_pid": None,
            "switch_pgid": None,
            "switch_starttime": None,
        })
        raise
    assert proc is not None and pgid is not None
    if _process_group_has_live_members(pgid):
        _write_lock_metadata(meta_path, {
            **base_meta,
            "switch_state": "descendants_survived",
            "switch_active": True,
            "switch_pid": proc.pid,
            "switch_pgid": pgid,
            "switch_starttime": sw_start,
        })
        raise _SwitchDescendantsSurvivedError(
            f"{label} exited {proc.returncode} while process group pgid={pgid} still has live descendants"
        )
    _write_lock_metadata(meta_path, {
        **base_meta,
        "switch_state": "idle",
        "switch_active": False,
        "switch_pid": None,
        "switch_pgid": None,
        "switch_starttime": None,
    })
    if proc.returncode != 0:
        detail = ((stderr or "") + "\n" + (stdout or "")).strip()[:400]
        raise RuntimeError(f"{label} exited {proc.returncode}: {detail}")
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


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
    lp._require_keys(kv, lp.REQUIRED_TIMER_KEYS, "nixos-upgrade.timer (restore)")
    dropins = kv["DropInPaths"].split()
    if hold_dropin_path in dropins:
        raise RuntimeError(f"hold drop-in {hold_dropin_path!r} still loaded in DropInPaths after restore")
    if kv["LoadState"] != "loaded" or kv["ActiveState"] != "active" or kv["SubState"] != "waiting":
        raise RuntimeError(
            f"nixos-upgrade.timer did not return to loaded/active/waiting after rollback restore "
            f"(LoadState={kv['LoadState']!r}, ActiveState={kv['ActiveState']!r}, SubState={kv['SubState']!r})"
        )
    if not kv["TimersCalendar"].strip():
        raise RuntimeError("nixos-upgrade.timer TimersCalendar is empty after rollback restore")
    lp._parse_systemd_utc_timestamp(kv["NextElapseUSecRealtime"])
    if kv["NextElapseUSecMonotonic"].strip().lower() not in lp.EMPTY_ELAPSE_VALUES:
        raise RuntimeError(
            f"nixos-upgrade.timer has unexpected NextElapseUSecMonotonic={kv['NextElapseUSecMonotonic']!r} after restore"
        )


def _verify_rollback_baseline(
    *,
    baseline_file: Path,
    host: str,
    paseo_home: Path,
    prev_sha: str,
    remote_path: bool = False,
) -> dict[str, Any]:
    baseline, _sha = mcr._read_regular_json(baseline_file, "linux baseline")
    mcr._verify_mandatory_sidecar(baseline_file, _sha, "linux baseline")
    return lv.validate_linux_baseline(
        baseline,
        host=host,
        paseo_home=paseo_home,
        expected_revision=prev_sha,
        expected_server_id=lp.HOST_DEPLOY_CONTRACTS[host]["expected_server_id"],
        remote_path=remote_path,
    )


def _verify_rollback_host_identity(
    *,
    host: str,
    paseo_home: Path,
    paseo_cli: Path,
    expected_user: str,
    service_info_cmd: str,
    allow_stopped_daemon: bool,
    runner,
    hostname_fn: Callable[[], str],
    target_ssh: str | None = None,
) -> str:
    expected_sid = lp.HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]
    if target_ssh:
        hn_proc = runner(shlex.split(lp._wrap_ssh_cmd(target_ssh, "hostname -s")), label="verify remote hostname")
        observed_hostname = (hn_proc.stdout or "").strip().split(".", 1)[0]
    else:
        observed_hostname = (hostname_fn() or "").strip().split(".", 1)[0]
    if observed_hostname != host:
        raise ValueError(f"executing hostname {observed_hostname!r} != target host {host!r}")

    eff_svc_cmd = lp._wrap_ssh_cmd(target_ssh, service_info_cmd)
    svc_proc = runner(shlex.split(eff_svc_cmd), label="inspect paseo.service User/MainPID")
    svc_info = lv._parse_service_info(svc_proc.stdout or "")
    if svc_info.get("user") != expected_user:
        raise ValueError(
            f"paseo.service User {svc_info.get('user')!r} != baseline service_user {expected_user!r}"
        )
    svc_home = svc_info.get("paseo_home")
    if not isinstance(svc_home, str) or not svc_home.strip():
        raise ValueError(
            f"paseo.service PASEO_HOME {svc_home!r} != supplied {str(paseo_home)!r}"
        )
    if target_ssh:
        if os.path.normpath(svc_home.strip()) != os.path.normpath(str(paseo_home)):
            raise ValueError(
                f"paseo.service PASEO_HOME {svc_home!r} != supplied {str(paseo_home)!r}"
            )
    elif Path(svc_home).resolve() != paseo_home.resolve():
        raise ValueError(
            f"paseo.service PASEO_HOME {svc_home!r} != supplied {paseo_home.resolve()!r}"
        )

    if allow_stopped_daemon:
        if target_ssh:
            sid_reader = (
                "import pathlib, sys; "
                "p = pathlib.Path(sys.argv[1]); "
                "sys.exit(2) if (not p.is_file() or p.is_symlink()) else sys.stdout.write(p.read_text(encoding='utf-8'))"
            )
            sid_cmd = f"python3 -I -B -c {shlex.quote(sid_reader)} {shlex.quote(str(paseo_home / 'server-id'))}"
            sid_proc = runner(shlex.split(lp._wrap_ssh_cmd(target_ssh, sid_cmd)), label="read remote server-id")
            file_sid = (sid_proc.stdout or "").strip()
        else:
            sid_file = paseo_home / "server-id"
            if not sid_file.is_file() or sid_file.is_symlink():
                raise ValueError(f"paseo_home/server-id missing or symlink: {sid_file}")
            file_sid = sid_file.read_text(encoding="utf-8").strip()
        if file_sid != expected_sid:
            raise ValueError(f"paseo_home/server-id {file_sid!r} != expected {expected_sid!r}")
        return file_sid

    if target_ssh:
        return lp._verify_remote_host_identity(
            host=host,
            target_ssh=target_ssh,
            paseo_cli=paseo_cli,
            paseo_home=paseo_home,
            paseo_service_info_cmd=service_info_cmd,
            runner=runner,
        )
    return lp._verify_local_host_identity(
        host=host,
        paseo_cli=paseo_cli,
        paseo_home=paseo_home,
        runner=runner,
        hostname_fn=hostname_fn,
    )


def _verify_revert_receipt(
    *,
    revert_receipt_path: Path,
    host: str,
    rollout_id: str,
    deploy_remote_url: str,
    deploy_branch: str,
    previous_deploy_sha: str,
    restored_sha: str,
    revert_strategy: str,
    approval_sha256: str,
    kit_manifest_sha256: str,
    renew_claim_id: str | None = None,
    supersedes_approval_sha256: str | None = None,
    unit_info: dict[str, str] | None = None,
) -> tuple[dict[str, Any], str]:
    data, digest = mcr._read_regular_json(revert_receipt_path, "rollback revert receipt")
    mcr._verify_mandatory_sidecar(revert_receipt_path, digest, "rollback revert receipt")
    if data.get("schema") != 1 or data.get("ok") is not True:
        raise ValueError("revert receipt must have schema=1 and ok=True")
    checks = {
        "host": host,
        "rollout_id": rollout_id,
        "deploy_branch": deploy_branch,
        "previous_deploy_sha": previous_deploy_sha,
        "restored_sha": restored_sha,
        "revert_strategy": revert_strategy,
        "kit_manifest_sha256": kit_manifest_sha256,
    }
    for k, exp in checks.items():
        if data.get(k) != exp:
            raise ValueError(f"revert receipt {k} {data.get(k)!r} != expected {exp!r}")
    if lp._normalize_git_url(str(data.get("deploy_remote_url") or "")) != lp._normalize_git_url(deploy_remote_url):
        raise ValueError("revert receipt deploy_remote_url mismatch")
    rec_claim = data.get("rollback_claim_id")
    if not isinstance(rec_claim, str) or not rec_claim.strip():
        raise ValueError("revert receipt missing non-empty rollback_claim_id")
    rec_approval_sha = data.get("approval_sha256")
    if not isinstance(rec_approval_sha, str) or not mcr.SHA256_RE.fullmatch(rec_approval_sha):
        raise ValueError(f"revert receipt has invalid approval_sha256: {rec_approval_sha!r}")
    if renew_claim_id is None:
        if rec_approval_sha != approval_sha256:
            raise ValueError(
                f"revert receipt approval_sha256 {rec_approval_sha!r} != expected {approval_sha256!r}"
            )
    else:
        if rec_claim.strip() != renew_claim_id:
            raise ValueError(
                f"revert receipt rollback_claim_id {rec_claim.strip()!r} != renewed claim {renew_claim_id!r}"
            )
        # Multi-renewal chain membership (A -> B -> C) is validated authoritatively by the controller.
    if unit_info is not None:
        for req_key in ("unit_raw_flake_uri", "unit_registry_path"):
            if req_key not in data or not isinstance(data.get(req_key), str):
                raise ValueError(f"revert receipt missing required {req_key} string")
        for rk, uk in (
            ("unit_flake_uri", "flake_uri"),
            ("unit_raw_flake_uri", "raw_flake_uri"),
            ("unit_registry_path", "registry_path"),
            ("unit_flake_dir", "flake_dir"),
            ("unit_exec_scripts", "exec_scripts"),
        ):
            if data.get(rk) != unit_info[uk]:
                raise ValueError(f"revert receipt {rk} {data.get(rk)!r} != fresh unit {unit_info[uk]!r}")
    return data, digest


def _load_rollback_state(
    state_path: Path,
    *,
    host: str,
    rollout_id: str,
    promoted_sha: str,
    previous_deploy_sha: str,
    restored_sha: str,
    revert_strategy: str,
) -> dict[str, Any] | None:
    if not (state_path.exists() or state_path.is_symlink()):
        return None
    data = mcr._read_atomic_journal(state_path, "rollback state checkpoint")
    if (
        data.get("schema") != 1
        or data.get("host") != host
        or data.get("rollout_id") != rollout_id
        or data.get("previous_deploy_sha") != previous_deploy_sha
        or data.get("restored_sha") != restored_sha
        or data.get("revert_strategy") != revert_strategy
    ):
        raise ValueError("rollback state checkpoint does not match current rollback parameters")
    if "promoted_sha" in data and data.get("promoted_sha") != promoted_sha:
        raise ValueError("rollback state checkpoint promoted_sha mismatch")
    phase = data.get("phase")
    if phase not in ("claim_pending", "claimed", "branch_restore_pending", "branch_restored", "release_pending", "verified"):
        raise ValueError(f"rollback state checkpoint has invalid phase {phase!r}")
    if "branch_state" not in data:
        if phase == "branch_restore_pending":
            data["branch_state"] = "restore_pending"
        elif phase in ("branch_restored", "release_pending", "verified"):
            data["branch_state"] = "restored"
        else:
            data["branch_state"] = "none"
    if data["branch_state"] not in ("none", "restore_pending", "restored"):
        raise ValueError(f"rollback state checkpoint has invalid branch_state {data['branch_state']!r}")
    if "claim_state" not in data:
        if phase == "claim_pending":
            data["claim_state"] = "claim_pending"
        elif phase == "release_pending":
            data["claim_state"] = "release_pending"
        elif phase == "verified":
            data["claim_state"] = "released"
        else:
            data["claim_state"] = "active"
    if data["claim_state"] not in (
        "claim_pending",
        "active",
        "attempt_end_pending",
        "attempt_ended",
        "release_pending",
        "released",
    ):
        raise ValueError(f"rollback state checkpoint has invalid claim_state {data['claim_state']!r}")
    return data


def _write_rollback_state(
    state_path: Path,
    *,
    phase: str,
    branch_state: str,
    claim_state: str,
    host: str,
    rollout_id: str,
    promoted_sha: str,
    previous_deploy_sha: str,
    restored_sha: str,
    revert_strategy: str,
    approval_sha256: str,
    claim_request_id: str,
    claim_attempt_id: str,
    rollback_claim_id: str | None,
    now: dt.datetime | None,
    claim_fence_seq: int | None = None,
    activated_revision: str | None = None,
    pending_attempt_end_outcome: str | None = None,
    pending_attempt_end_reason: str | None = None,
    pending_handoff_receipt_sha256: str | None = None,
    handoff_receipt_sha256: str | None = None,
    attempt_end_outcome: str | None = None,
    pending_release_outcome: str | None = None,
    historical_release_preserved: bool | None = None,
    reconciliation_drift: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": 1,
        "phase": phase,
        "branch_state": branch_state,
        "claim_state": claim_state,
        "host": host,
        "rollout_id": rollout_id,
        "promoted_sha": promoted_sha,
        "previous_deploy_sha": previous_deploy_sha,
        "restored_sha": restored_sha,
        "revert_strategy": revert_strategy,
        "approval_sha256": approval_sha256,
        "claim_request_id": claim_request_id,
        "claim_attempt_id": claim_attempt_id,
        "rollback_claim_id": rollback_claim_id,
        "updated_at": mcr._format_utc(now or mcr._utc_now()),
    }
    if claim_fence_seq is not None:
        payload["claim_fence_seq"] = claim_fence_seq
    if activated_revision is not None:
        payload["activated_revision"] = activated_revision
    if pending_attempt_end_outcome is not None:
        payload["pending_attempt_end_outcome"] = pending_attempt_end_outcome
    if pending_attempt_end_reason is not None:
        payload["pending_attempt_end_reason"] = pending_attempt_end_reason
    if pending_handoff_receipt_sha256 is not None:
        payload["pending_handoff_receipt_sha256"] = pending_handoff_receipt_sha256
    if handoff_receipt_sha256 is not None:
        payload["handoff_receipt_sha256"] = handoff_receipt_sha256
    if attempt_end_outcome is not None:
        payload["attempt_end_outcome"] = attempt_end_outcome
    if pending_release_outcome is not None:
        payload["pending_release_outcome"] = pending_release_outcome
    if historical_release_preserved is not None:
        payload["historical_release_preserved"] = historical_release_preserved
    if reconciliation_drift is not None:
        payload["reconciliation_drift"] = reconciliation_drift
    return mcr._write_atomic_journal(state_path, payload)


def _verify_rollback_claim_result(
    proc: subprocess.CompletedProcess,
    *,
    expected_attempt_id: str | None = None,
) -> tuple[str, int]:
    try:
        data = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"controller-rollback-claim returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("status") != "REVOKED" or data.get("revoked") is not True:
        raise RuntimeError(f"controller-rollback-claim did not confirm REVOKED state: {data!r}")
    owner = data.get("rollback_owner")
    if not isinstance(owner, dict) or not isinstance(owner.get("claim_id"), str) or not owner["claim_id"].strip():
        raise RuntimeError(f"controller-rollback-claim missing rollback_owner.claim_id: {data!r}")
    active_att = owner.get("active_attempt")
    if not isinstance(active_att, dict):
        raise RuntimeError(f"controller-rollback-claim missing rollback_owner.active_attempt: {data!r}")
    if expected_attempt_id is not None and active_att.get("attempt_id") != expected_attempt_id:
        raise RuntimeError(
            f"controller-rollback-claim active_attempt.attempt_id {active_att.get('attempt_id')!r} "
            f"!= expected {expected_attempt_id!r}"
        )
    att_fence = active_att.get("fence_seq")
    owner_fence = owner.get("fence_seq")
    if type(att_fence) is not int or att_fence < 1 or type(owner_fence) is not int or owner_fence < 1:
        raise RuntimeError(
            f"controller-rollback-claim missing positive fence_seq "
            f"(active={att_fence!r}, owner={owner_fence!r})"
        )
    if att_fence != owner_fence:
        raise RuntimeError(
            f"controller-rollback-claim fence_seq mismatch "
            f"(active={att_fence!r}, owner={owner_fence!r})"
        )
    return owner["claim_id"].strip(), att_fence


def _end_authoritative_rollback_attempt(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    claim_id: str,
    attempt_id: str,
    outcome: str,
    reason: str | None,
    handoff_receipt_sha256: str | None = None,
    fence_seq: int | None = None,
    runner,
) -> dict[str, Any]:
    argv = [
        *shlex.split(controller_cmd),
        "controller-rollback-attempt-end",
        "--control-dir", controller_dir,
        "--host", host,
        "--claim-id", claim_id,
        "--attempt-id", attempt_id,
        "--outcome", outcome,
    ]
    if reason:
        argv.extend(["--reason", reason])
    if handoff_receipt_sha256:
        argv.extend(["--handoff-receipt-sha256", handoff_receipt_sha256])
    if fence_seq is not None:
        argv.extend(["--fence-seq", str(fence_seq)])
    proc = runner(argv, label=f"authoritative controller-rollback-attempt-end ({outcome})")
    return json.loads(proc.stdout or "{}")


def _inspect_authoritative_rollback_status(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    claim_id: str,
    attempt_id: str | None = None,
    fence_seq: int | None = None,
    outcome: str = "succeeded",
    observed_revision: str | None = None,
    runner,
) -> dict[str, Any]:
    argv = [
        *shlex.split(controller_cmd),
        "controller-rollback-status",
        "--control-dir", controller_dir,
        "--host", host,
        "--claim-id", claim_id,
        "--outcome", outcome,
    ]
    if attempt_id:
        argv.extend(["--attempt-id", attempt_id])
    if fence_seq is not None:
        argv.extend(["--fence-seq", str(fence_seq)])
    if observed_revision:
        argv.extend(["--observed-revision", observed_revision])
    proc = runner(argv, label="authoritative controller-rollback-status")
    return json.loads(proc.stdout or "{}")


def _release_authoritative_rollback(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    claim_id: str,
    attempt_id: str,
    fence_seq: int,
    outcome: str,
    observed_revision: str,
    reason: str | None,
    runner,
) -> dict[str, Any]:
    if not isinstance(attempt_id, str) or not attempt_id.strip():
        raise ValueError("attempt_id must be a non-empty string for live controller-rollback-release")
    if type(fence_seq) is not int or fence_seq < 1:
        raise ValueError(f"fence_seq must be a positive integer for live controller-rollback-release, got {fence_seq!r}")
    argv = [
        *shlex.split(controller_cmd),
        "controller-rollback-release",
        "--control-dir", controller_dir,
        "--host", host,
        "--claim-id", claim_id,
        "--attempt-id", attempt_id.strip(),
        "--fence-seq", str(fence_seq),
        "--outcome", outcome,
        "--observed-revision", observed_revision,
    ]
    if reason:
        argv.extend(["--reason", reason])
    proc = runner(argv, label=f"authoritative controller-rollback-release ({outcome})")
    return json.loads(proc.stdout or "{}")


def _append_owner_arg(cmd_str: str, claim_id: str) -> list[str]:
    argv = shlex.split(cmd_str)
    if "--owner" not in argv and "--force-recover" not in argv:
        argv.extend(["--owner", claim_id])
    return argv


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
    read_remote_url: str | None = None,
    revert_receipt_path: Path | None = None,
    mode: str = "full",
    revert_strategy: str = "cas",
    revert_commit_sha: str | None = None,
    controller_cmd: str,
    controller_dir: str,
    control_state_path: Path,
    repo_root: Path | None = None,
    target_ssh: str | None = None,
    target_run_dir: Path | None = None,
    target_kit_dir: Path | None = None,
    allow_stopped_daemon: bool = False,
    upgrade_cmd: str = lp.DEFAULT_PINNED_UPGRADE_CMD,
    reset_failed_cmd: str = DEFAULT_RESET_FAILED_CMD,
    upgrade_unit_inspect_cmd: str = "systemctl cat nixos-upgrade.service",
    timer_hold_quiesce_cmd: str | None = None,
    timer_hold_restore_cmd: str | None = None,
    timer_state_cmd: str = lp.DEFAULT_TIMER_STATE_CMD,
    service_state_cmd: str = DEFAULT_ROLLBACK_SERVICE_STATE_CMD,
    list_jobs_cmd: str = "systemctl list-jobs --no-legend",
    verify_revision_cmd: str = "nixos-version --configuration-revision",
    service_info_cmd: str = lv.DEFAULT_SERVICE_INFO_CMD,
    target_lock_file: Path | None = None,
    supersede_attempt_id: str | None = None,
    approval_max_age_minutes: float = lp.DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    python_bin: str = sys.executable,
    runner=lp._run_cmd,
    hostname_fn: Callable[[], str] = socket.gethostname,
    script_reader: Callable[[str], str] | None = None,
    effective_registry_probe: Callable[[dict[str, Any]], dict[str, str]] | None = None,
    cgroup_probe: Callable[[str], dict[str, Any]] | None = None,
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
    switch_priv_prefix: tuple[str, ...] = ()
    quiesce_priv_prefix: tuple[str, ...] = ("sudo",)
    restore_priv_prefix: tuple[str, ...] = ("sudo",)
    quiesce_src_script: Path = HERE / "nix_timer_hold.sh"
    restore_src_script: Path = HERE / "nix_timer_hold.sh"
    if mode in ("full", "activate-only"):
        switch_priv_prefix = lp._parse_approved_switch_prefix(upgrade_cmd)
        quiesce_priv_prefix, quiesce_src_script = _parse_approved_timer_hold_cmd(
            timer_hold_quiesce_cmd,
            expected_action="quiesce",
            default_script=HERE / "nix_timer_hold.sh",
        )
        restore_priv_prefix, restore_src_script = _parse_approved_timer_hold_cmd(
            timer_hold_restore_cmd,
            expected_action="restore",
            default_script=HERE / "nix_timer_hold.sh",
        )
        if quiesce_src_script != restore_src_script:
            raise ValueError(
                f"timer_hold quiesce script {str(quiesce_src_script)!r} != restore script {str(restore_src_script)!r}"
            )
    expected_branch = lp.HOST_DEPLOY_CONTRACTS[host]["deploy_branch"]
    if deploy_branch != expected_branch:
        raise ValueError(f"deploy_branch {deploy_branch!r} != expected {expected_branch!r} for {host!r}")
    if not run_dir.is_dir():
        raise ValueError(f"run_dir is not an existing directory: {run_dir}")

    # H3: serialize every rollback invocation sharing run_dir BEFORE reading journal or calling controller.
    run_lock_path = run_dir / ".rollback-run.lock"
    run_lock_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    run_lock_fd = os.open(str(run_lock_path), run_lock_flags, 0o600)
    run_lock_held = False
    try:
        if not stat.S_ISREG(os.fstat(run_lock_fd).st_mode):
            raise RuntimeError(f"rollback run lock {run_lock_path} is not a regular file")
        try:
            fcntl.flock(run_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            run_lock_held = True
        except BlockingIOError as exc:
            raise RuntimeError(
                f"another linux_rollback process is already active in run_dir {run_dir}; "
                "refusing concurrent invocation"
            ) from exc
        return _run_linux_rollback_locked(
            host=host,
            run_dir=run_dir,
            kit_manifest_path=kit_manifest_path,
            approval_file=approval_file,
            pre_promote_file=pre_promote_file,
            baseline_file=baseline_file,
            paseo_home=paseo_home,
            paseo_cli=paseo_cli,
            deploy_repo=deploy_repo,
            deploy_branch=deploy_branch,
            deploy_remote=deploy_remote,
            read_remote_url=read_remote_url,
            revert_receipt_path=revert_receipt_path,
            mode=mode,
            revert_strategy=revert_strategy,
            revert_commit_sha=revert_commit_sha,
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            control_state_path=control_state_path,
            repo_root=repo_root,
            target_ssh=target_ssh,
            target_run_dir=target_run_dir,
            target_kit_dir=target_kit_dir,
            allow_stopped_daemon=allow_stopped_daemon,
            upgrade_cmd=upgrade_cmd,
            reset_failed_cmd=reset_failed_cmd,
            upgrade_unit_inspect_cmd=upgrade_unit_inspect_cmd,
            timer_hold_quiesce_cmd=timer_hold_quiesce_cmd,
            timer_hold_restore_cmd=timer_hold_restore_cmd,
            timer_state_cmd=timer_state_cmd,
            service_state_cmd=service_state_cmd,
            list_jobs_cmd=list_jobs_cmd,
            verify_revision_cmd=verify_revision_cmd,
            service_info_cmd=service_info_cmd,
            target_lock_file=target_lock_file,
            supersede_attempt_id=supersede_attempt_id,
            approval_max_age_minutes=approval_max_age_minutes,
            python_bin=python_bin,
            runner=runner,
            hostname_fn=hostname_fn,
            script_reader=script_reader,
            effective_registry_probe=effective_registry_probe,
            cgroup_probe=cgroup_probe,
            dropin_reader=dropin_reader,
            stat_fn=stat_fn,
            now=now,
            switch_priv_prefix=switch_priv_prefix,
            quiesce_priv_prefix=quiesce_priv_prefix,
            restore_priv_prefix=restore_priv_prefix,
            quiesce_src_script=quiesce_src_script,
            restore_src_script=restore_src_script,
        )
    finally:
        try:
            if run_lock_held:
                fcntl.flock(run_lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(run_lock_fd)


def _run_linux_rollback_locked(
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
    read_remote_url: str | None = None,
    revert_receipt_path: Path | None = None,
    mode: str = "full",
    revert_strategy: str = "cas",
    revert_commit_sha: str | None = None,
    controller_cmd: str,
    controller_dir: str,
    control_state_path: Path,
    repo_root: Path | None = None,
    target_ssh: str | None = None,
    target_run_dir: Path | None = None,
    target_kit_dir: Path | None = None,
    allow_stopped_daemon: bool = False,
    upgrade_cmd: str = lp.DEFAULT_PINNED_UPGRADE_CMD,
    reset_failed_cmd: str = DEFAULT_RESET_FAILED_CMD,
    upgrade_unit_inspect_cmd: str = "systemctl cat nixos-upgrade.service",
    timer_hold_quiesce_cmd: str | None = None,
    timer_hold_restore_cmd: str | None = None,
    timer_state_cmd: str = lp.DEFAULT_TIMER_STATE_CMD,
    service_state_cmd: str = DEFAULT_ROLLBACK_SERVICE_STATE_CMD,
    list_jobs_cmd: str = "systemctl list-jobs --no-legend",
    verify_revision_cmd: str = "nixos-version --configuration-revision",
    service_info_cmd: str = lv.DEFAULT_SERVICE_INFO_CMD,
    target_lock_file: Path | None = None,
    supersede_attempt_id: str | None = None,
    approval_max_age_minutes: float = lp.DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    python_bin: str = sys.executable,
    runner=lp._run_cmd,
    hostname_fn: Callable[[], str] = socket.gethostname,
    script_reader: Callable[[str], str] | None = None,
    effective_registry_probe: Callable[[dict[str, Any]], dict[str, str]] | None = None,
    cgroup_probe: Callable[[str], dict[str, Any]] | None = None,
    dropin_reader: Callable[[str], str] = lp._default_dropin_reader,
    stat_fn: Callable[[str], Any] = os.lstat,
    now: dt.datetime | None = None,
    switch_priv_prefix: tuple[str, ...] = (),
    quiesce_priv_prefix: tuple[str, ...] = ("sudo",),
    restore_priv_prefix: tuple[str, ...] = ("sudo",),
    quiesce_src_script: Path = HERE / "nix_timer_hold.sh",
    restore_src_script: Path = HERE / "nix_timer_hold.sh",
) -> dict[str, Any]:
    if not controller_cmd.strip() or not controller_dir.strip():
        raise ValueError("--controller-cmd and --controller-dir are required for mandatory rollback revocation")
    if control_state_path is None:
        raise ValueError("--control-state is required for mandatory rollback revocation")
    if mode in ("full", "revert-only") and (deploy_repo is None or not deploy_repo.is_dir()):
        raise ValueError(f"--deploy-repo is required for rollback mode {mode!r}")
    if mode == "revert-only" and not (isinstance(target_ssh, str) and target_ssh.strip()):
        raise ValueError("--target-ssh is required for rollback mode 'revert-only' to verify target preconditions")
    if baseline_file is None or not baseline_file.is_file():
        raise ValueError(f"--baseline is required for rollback mode {mode!r}")
    if mode == "revert-only":
        if paseo_home is None or not str(paseo_home).strip().startswith("/"):
            raise ValueError(f"--paseo-home must be an absolute remote path for rollback mode 'revert-only', got {paseo_home!r}")
    elif paseo_home is None or not paseo_home.is_dir():
        raise ValueError(f"--paseo-home is required for rollback mode {mode!r}")
    use_ssh = mode == "revert-only" and bool(target_ssh and target_ssh.strip())
    eff_target_ssh = target_ssh.strip() if use_ssh and target_ssh else None
    eff_script_reader = (
        script_reader
        if script_reader is not None
        else (lp._make_remote_script_reader(eff_target_ssh, runner) if eff_target_ssh else lp._default_script_reader)
    )
    eff_cg_probe = (
        cgroup_probe
        if cgroup_probe is not None
        else (_make_remote_cgroup_probe(eff_target_ssh, runner) if eff_target_ssh else _default_cgroup_probe)
    )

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

    eff_read_url = push_url
    if read_remote_url is not None and read_remote_url.strip():
        eff_read_url = read_remote_url.strip()
        if lp._canonical_repo_identity(eff_read_url) != lp._canonical_repo_identity(push_url):
            raise ValueError(f"--read-remote-url {eff_read_url!r} does not match approved repo {push_url!r}")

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

    eff_revert_receipt = revert_receipt_path or (run_dir / "revert-receipt.json")
    rollback_state_path = run_dir / "rollback-state.json"

    if mode in ("full", "revert-only"):
        assert deploy_repo is not None
        lp._verify_deploy_remote_url(
            deploy_repo=deploy_repo,
            deploy_remote=deploy_remote,
            expected_remote_url=push_url,
            runner=runner,
        )

    if eff_target_ssh and target_kit_dir is not None:
        lp._verify_remote_kit_manifest(
            target_ssh=eff_target_ssh,
            target_kit_dir=target_kit_dir,
            expected_manifest_sha256=kit_info["kit_manifest_sha256"],
            expected_files=kit_info["files"],
            runner=runner,
        )

    # Prove baseline, target host identity, unit target, and idle service BEFORE ANY mutation (all 3 modes)!
    assert baseline_file is not None and paseo_home is not None
    baseline_obj = _verify_rollback_baseline(
        baseline_file=baseline_file,
        host=host,
        paseo_home=paseo_home,
        prev_sha=prev_sha,
        remote_path=bool(eff_target_ssh),
    )
    _verify_rollback_host_identity(
        host=host,
        paseo_home=paseo_home,
        paseo_cli=paseo_cli,
        expected_user=baseline_obj["service_user"],
        service_info_cmd=service_info_cmd,
        allow_stopped_daemon=allow_stopped_daemon,
        runner=runner,
        hostname_fn=hostname_fn,
        target_ssh=eff_target_ssh,
    )
    unit_info = lp._verify_upgrade_unit_target(
        host=host,
        deploy_remote_url=push_url,
        deploy_branch=deploy_branch,
        upgrade_unit_inspect_cmd=lp._wrap_ssh_cmd(eff_target_ssh, upgrade_unit_inspect_cmd),
        runner=runner,
        script_reader=eff_script_reader,
        target_ssh=eff_target_ssh,
        upgrade_cmd=upgrade_cmd if mode in ("full", "activate-only") else lp.DEFAULT_PINNED_UPGRADE_CMD,
        effective_registry_probe=effective_registry_probe,
    )
    switch_argv, pinned_restore_uri = lp._build_approved_switch_argv(
        upgrade_cmd=upgrade_cmd if mode in ("full", "activate-only") else lp.DEFAULT_PINNED_UPGRADE_CMD,
        host=host,
        deploy_remote_url=push_url,
        deploy_branch=deploy_branch,
        target_sha=restore_sha,
        unit_info=unit_info,
    )
    ready_rel = "scripts/rollout/fork10_wait_ready.py"
    hold_rel = "scripts/rollout/nix_timer_hold.sh"
    ready_sha = kit_info["files"].get(ready_rel)
    hold_sha = kit_info["files"].get(hold_rel)
    verified_hold_copy: Path | None = None
    if mode in ("full", "activate-only"):
        if not ready_sha or not hold_sha:
            raise ValueError(f"kit manifest missing helper digests for {ready_rel!r} / {hold_rel!r}")
        verified_hold_copy = _snapshot_verified_helper(
            quiesce_src_script,
            run_dir / ".verified-nix_timer_hold.sh",
            hold_sha,
            "nix_timer_hold.sh",
        )
    idle_info = _verify_service_idle_before_hold(
        service_state_cmd=lp._wrap_ssh_cmd(eff_target_ssh, service_state_cmd),
        list_jobs_cmd=lp._wrap_ssh_cmd(eff_target_ssh, list_jobs_cmd),
        runner=runner,
        cgroup_probe=eff_cg_probe,
    )

    revert_rec: dict[str, Any] | None = None
    revert_rec_digest: str | None = None
    if mode == "activate-only":
        revert_rec, revert_rec_digest = _verify_revert_receipt(
            revert_receipt_path=eff_revert_receipt,
            host=host,
            rollout_id=rollout_id.strip(),
            deploy_remote_url=push_url,
            deploy_branch=deploy_branch,
            previous_deploy_sha=prev_sha,
            restored_sha=restore_sha,
            revert_strategy=revert_strategy,
            approval_sha256=approval["approval_sha256"],
            kit_manifest_sha256=kit_info["kit_manifest_sha256"],
            renew_claim_id=approval.get("renew_claim_id"),
            supersedes_approval_sha256=approval.get("supersedes_approval_sha256"),
            unit_info=unit_info,
        )

    remote_head = _query_remote_head(deploy_repo, eff_read_url if mode == "activate-only" else push_url, deploy_branch, runner)
    rev_proc = runner(shlex.split(lp._wrap_ssh_cmd(eff_target_ssh, verify_revision_cmd)), label="check pre-rollback configuration-revision")
    local_rev = (rev_proc.stdout or "").strip().lower()

    def _phase_for_branch(bs: str, default_phase: str) -> str:
        if bs == "restored":
            return "branch_restored"
        if bs == "restore_pending":
            return "branch_restore_pending"
        return default_phase

    def _journal_and_end_attempt(
        *,
        claim_id: str,
        attempt_id: str,
        outcome: str,
        reason: str | None,
        branch_state: str,
        request_id: str,
        fence_seq: int | None = None,
        handoff_receipt_sha256: str | None = None,
    ) -> None:
        _write_rollback_state(
            rollback_state_path,
            phase=_phase_for_branch(branch_state, "claimed"),
            branch_state=branch_state,
            claim_state="attempt_end_pending",
            host=host,
            rollout_id=rollout_id.strip(),
            promoted_sha=promoted_sha,
            previous_deploy_sha=prev_sha,
            restored_sha=restore_sha,
            revert_strategy=revert_strategy,
            approval_sha256=approval["approval_sha256"],
            claim_request_id=request_id,
            claim_attempt_id=attempt_id,
            claim_fence_seq=fence_seq,
            rollback_claim_id=claim_id,
            pending_attempt_end_outcome=outcome,
            pending_attempt_end_reason=reason,
            pending_handoff_receipt_sha256=handoff_receipt_sha256,
            now=now,
        )
        _end_authoritative_rollback_attempt(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            claim_id=claim_id,
            attempt_id=attempt_id,
            outcome=outcome,
            reason=reason,
            handoff_receipt_sha256=handoff_receipt_sha256,
            fence_seq=fence_seq,
            runner=runner,
        )
        _write_rollback_state(
            rollback_state_path,
            phase=_phase_for_branch(branch_state, "claimed"),
            branch_state=branch_state,
            claim_state="attempt_ended",
            host=host,
            rollout_id=rollout_id.strip(),
            promoted_sha=promoted_sha,
            previous_deploy_sha=prev_sha,
            restored_sha=restore_sha,
            revert_strategy=revert_strategy,
            approval_sha256=approval["approval_sha256"],
            claim_request_id=request_id,
            claim_attempt_id=attempt_id,
            claim_fence_seq=fence_seq,
            rollback_claim_id=claim_id,
            handoff_receipt_sha256=handoff_receipt_sha256,
            attempt_end_outcome=outcome,
            now=now,
        )

    # Load resumable write-ahead rollback checkpoint BEFORE pre-mutation hold check!
    existing_state = _load_rollback_state(
        rollback_state_path,
        host=host,
        rollout_id=rollout_id.strip(),
        promoted_sha=promoted_sha,
        previous_deploy_sha=prev_sha,
        restored_sha=restore_sha,
        revert_strategy=revert_strategy,
    )

    if existing_state is not None and (
        existing_state.get("phase") == "verified" or existing_state.get("claim_state") == "released"
    ):
        raise ValueError(
            f"rollback claim {existing_state.get('rollback_claim_id')!r} already verified/released; "
            "refusing duplicate rollback"
        )

    # M1: replay pending attempt-end BEFORE attempting any claim retry.
    if existing_state is not None and existing_state.get("claim_state") == "attempt_end_pending":
        pe_claim = existing_state.get("rollback_claim_id")
        pe_attempt = existing_state.get("claim_attempt_id")
        pe_fence_raw = existing_state.get("claim_fence_seq")
        pe_fence = pe_fence_raw if type(pe_fence_raw) is int and pe_fence_raw >= 1 else None
        pe_outcome = existing_state.get("pending_attempt_end_outcome")
        pe_reason = existing_state.get("pending_attempt_end_reason")
        pe_hr_sha = existing_state.get("pending_handoff_receipt_sha256")
        pe_req = str(existing_state.get("claim_request_id") or "")
        pe_bs = existing_state["branch_state"]
        if not isinstance(pe_claim, str) or not pe_claim.strip():
            raise ValueError("attempt_end_pending checkpoint missing rollback_claim_id")
        if not isinstance(pe_attempt, str) or not pe_attempt.strip():
            raise ValueError("attempt_end_pending checkpoint missing claim_attempt_id")
        if pe_outcome not in ("handed_off", "failed", "aborted"):
            raise ValueError(
                f"attempt_end_pending checkpoint has invalid pending_attempt_end_outcome {pe_outcome!r}"
            )
        _end_authoritative_rollback_attempt(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            claim_id=pe_claim.strip(),
            attempt_id=pe_attempt.strip(),
            outcome=pe_outcome,
            reason=str(pe_reason) if isinstance(pe_reason, str) else None,
            handoff_receipt_sha256=str(pe_hr_sha) if isinstance(pe_hr_sha, str) and pe_hr_sha else None,
            fence_seq=pe_fence,
            runner=runner,
        )
        _write_rollback_state(
            rollback_state_path,
            phase=_phase_for_branch(pe_bs, "claimed"),
            branch_state=pe_bs,
            claim_state="attempt_ended",
            host=host,
            rollout_id=rollout_id.strip(),
            promoted_sha=promoted_sha,
            previous_deploy_sha=prev_sha,
            restored_sha=restore_sha,
            revert_strategy=revert_strategy,
            approval_sha256=approval["approval_sha256"],
            claim_request_id=pe_req,
            claim_attempt_id=pe_attempt.strip(),
            claim_fence_seq=pe_fence,
            rollback_claim_id=pe_claim.strip(),
            handoff_receipt_sha256=str(pe_hr_sha) if isinstance(pe_hr_sha, str) and pe_hr_sha else None,
            attempt_end_outcome=pe_outcome,
            now=now,
        )
        if mode == "revert-only" and pe_outcome == "handed_off":
            if remote_head != restore_sha:
                raise RuntimeError(
                    f"deploy_ref_drift resuming revert-only attempt-end: {deploy_branch} head "
                    f"{remote_head!r} != {restore_sha!r}"
                )
            _rv_data, rv_digest = _verify_revert_receipt(
                revert_receipt_path=eff_revert_receipt,
                host=host,
                rollout_id=rollout_id.strip(),
                deploy_remote_url=push_url,
                deploy_branch=deploy_branch,
                previous_deploy_sha=prev_sha,
                restored_sha=restore_sha,
                revert_strategy=revert_strategy,
                approval_sha256=approval["approval_sha256"],
                kit_manifest_sha256=kit_info["kit_manifest_sha256"],
                renew_claim_id=approval.get("renew_claim_id"),
                supersedes_approval_sha256=approval.get("supersedes_approval_sha256"),
                unit_info=unit_info,
            )
            if isinstance(pe_hr_sha, str) and pe_hr_sha and rv_digest != pe_hr_sha:
                raise ValueError(
                    f"existing revert-receipt.json digest {rv_digest!r} != journaled handoff_receipt_sha256 {pe_hr_sha!r}"
                )
            if eff_target_ssh and target_run_dir is not None:
                rec_sidecar = eff_revert_receipt.with_name(eff_revert_receipt.name + ".sha256")
                lp._write_remote_file_0600(
                    eff_target_ssh,
                    str(target_run_dir / eff_revert_receipt.name),
                    eff_revert_receipt.read_bytes(),
                    runner,
                    label="mirror remote revert-receipt.json",
                )
                lp._write_remote_file_0600(
                    eff_target_ssh,
                    str(target_run_dir / rec_sidecar.name),
                    rec_sidecar.read_bytes(),
                    runner,
                    label="mirror remote revert-receipt.json.sha256",
                )
            return {
                "ok": True,
                "mode": mode,
                "host": host,
                "revert_strategy": revert_strategy,
                "previous_deploy_sha": prev_sha,
                "restored_sha": restore_sha,
                "remote_head": remote_head,
                "rollout_id": rollout_id.strip(),
                "approval_id": approval["approval_id"],
                "kit_manifest_sha256": kit_info["kit_manifest_sha256"],
                "rollback_claim_id": pe_claim.strip(),
                "rollback_attempt_id": pe_attempt.strip(),
                "claim_fence_seq": pe_fence,
                "claim_request_id": pe_req,
                "handoff_receipt_sha256": rv_digest,
                "revert_receipt": str(eff_revert_receipt),
                "resumed_attempt_end": True,
            }
        existing_state["claim_state"] = "attempt_ended"
        existing_state["attempt_end_outcome"] = pe_outcome

    # M1: retrying an already-ended revert-only handoff returns/re-mirrors the bound receipt without re-claiming.
    if (
        mode == "revert-only"
        and existing_state is not None
        and existing_state.get("claim_state") == "attempt_ended"
        and existing_state.get("attempt_end_outcome") == "handed_off"
    ):
        ch_claim = existing_state.get("rollback_claim_id")
        ch_attempt = existing_state.get("claim_attempt_id")
        ch_fence_raw = existing_state.get("claim_fence_seq")
        ch_fence = ch_fence_raw if type(ch_fence_raw) is int and ch_fence_raw >= 1 else None
        ch_req = str(existing_state.get("claim_request_id") or "")
        expected_hr = existing_state.get("handoff_receipt_sha256")
        if remote_head != restore_sha:
            raise RuntimeError(
                f"deploy_ref_drift resuming completed handoff: {deploy_branch} head "
                f"{remote_head!r} != {restore_sha!r}"
            )
        rv_data, rv_digest = _verify_revert_receipt(
            revert_receipt_path=eff_revert_receipt,
            host=host,
            rollout_id=rollout_id.strip(),
            deploy_remote_url=push_url,
            deploy_branch=deploy_branch,
            previous_deploy_sha=prev_sha,
            restored_sha=restore_sha,
            revert_strategy=revert_strategy,
            approval_sha256=approval["approval_sha256"],
            kit_manifest_sha256=kit_info["kit_manifest_sha256"],
            renew_claim_id=approval.get("renew_claim_id"),
            supersedes_approval_sha256=approval.get("supersedes_approval_sha256"),
            unit_info=unit_info,
        )
        if not isinstance(ch_claim, str) or rv_data.get("rollback_claim_id") != ch_claim.strip():
            raise ValueError(
                f"existing revert-receipt.json rollback_claim_id {rv_data.get('rollback_claim_id')!r} "
                f"!= journaled {ch_claim!r}"
            )
        if isinstance(expected_hr, str) and expected_hr and rv_digest != expected_hr:
            raise ValueError(
                f"existing revert-receipt.json digest mismatch against journaled handoff_receipt_sha256: "
                f"{rv_digest!r} != {expected_hr!r}"
            )
        if eff_target_ssh and target_run_dir is not None:
            rec_sidecar = eff_revert_receipt.with_name(eff_revert_receipt.name + ".sha256")
            lp._write_remote_file_0600(
                eff_target_ssh,
                str(target_run_dir / eff_revert_receipt.name),
                eff_revert_receipt.read_bytes(),
                runner,
                label="mirror remote revert-receipt.json",
            )
            lp._write_remote_file_0600(
                eff_target_ssh,
                str(target_run_dir / rec_sidecar.name),
                rec_sidecar.read_bytes(),
                runner,
                label="mirror remote revert-receipt.json.sha256",
            )
        return {
            "ok": True,
            "mode": mode,
            "host": host,
            "revert_strategy": revert_strategy,
            "previous_deploy_sha": prev_sha,
            "restored_sha": restore_sha,
            "remote_head": remote_head,
            "rollout_id": rollout_id.strip(),
            "approval_id": approval["approval_id"],
            "kit_manifest_sha256": kit_info["kit_manifest_sha256"],
            "rollback_claim_id": ch_claim.strip(),
            "rollback_attempt_id": ch_attempt.strip() if isinstance(ch_attempt, str) else None,
            "claim_fence_seq": ch_fence,
            "claim_request_id": ch_req,
            "handoff_receipt_sha256": rv_digest,
            "revert_receipt": str(eff_revert_receipt),
            "resumed_completed_handoff": True,
        }

    if existing_state is not None and existing_state.get("claim_state") == "release_pending":
        rp_claim = existing_state.get("rollback_claim_id")
        rp_attempt = existing_state.get("claim_attempt_id")
        rp_fence_raw = existing_state.get("claim_fence_seq")
        rp_fence = rp_fence_raw if type(rp_fence_raw) is int and rp_fence_raw >= 1 else None
        rp_outcome = existing_state.get("pending_release_outcome") or "succeeded"
        rp_rev = existing_state.get("activated_revision") or restore_sha
        rp_req = str(existing_state.get("claim_request_id") or "")
        rp_bs = existing_state["branch_state"]
        if not isinstance(rp_claim, str) or not rp_claim.strip():
            raise ValueError("release_pending checkpoint missing rollback_claim_id")
        if not isinstance(rp_attempt, str) or not rp_attempt.strip():
            raise ValueError("release_pending checkpoint missing claim_attempt_id")
        if rp_outcome == "aborted":
            if rp_fence is None:
                status_res = _inspect_authoritative_rollback_status(
                    controller_cmd=controller_cmd,
                    controller_dir=controller_dir,
                    host=host,
                    claim_id=rp_claim.strip(),
                    attempt_id=rp_attempt.strip(),
                    fence_seq=None,
                    outcome="aborted",
                    observed_revision="aborted",
                    runner=runner,
                )
                if status_res.get("already_released") is True:
                    rec_obj = status_res.get("record")
                    hist_fence_raw = rec_obj.get("fence_seq") if isinstance(rec_obj, dict) else None
                    hist_fence = hist_fence_raw if type(hist_fence_raw) is int and hist_fence_raw >= 1 else None
                    _write_rollback_state(
                        rollback_state_path,
                        phase="verified",
                        branch_state=rp_bs,
                        claim_state="released",
                        host=host,
                        rollout_id=rollout_id.strip(),
                        promoted_sha=promoted_sha,
                        previous_deploy_sha=prev_sha,
                        restored_sha=restore_sha,
                        revert_strategy=revert_strategy,
                        approval_sha256=approval["approval_sha256"],
                        claim_request_id=rp_req,
                        claim_attempt_id=rp_attempt.strip(),
                        claim_fence_seq=hist_fence,
                        rollback_claim_id=rp_claim.strip(),
                        activated_revision="aborted",
                        pending_release_outcome="aborted",
                        now=now,
                    )
                    raise RuntimeError(
                        f"reconciled pending aborted rollback release for {rp_claim.strip()}; "
                        "start a new rollback if still required"
                    )
                raise RuntimeError(
                    f"legacy release_pending checkpoint for {rp_claim.strip()} lacks claim_fence_seq; "
                    "refusing sequence-less live release (verify active fence on controller and release with explicit --fence-seq)"
                )
            _release_authoritative_rollback(
                controller_cmd=controller_cmd,
                controller_dir=controller_dir,
                host=host,
                claim_id=rp_claim.strip(),
                attempt_id=rp_attempt.strip(),
                fence_seq=rp_fence,
                outcome="aborted",
                observed_revision="aborted",
                reason="reconciled pending aborted rollback release",
                runner=runner,
            )
            _write_rollback_state(
                rollback_state_path,
                phase="verified",
                branch_state=rp_bs,
                claim_state="released",
                host=host,
                rollout_id=rollout_id.strip(),
                promoted_sha=promoted_sha,
                previous_deploy_sha=prev_sha,
                restored_sha=restore_sha,
                revert_strategy=revert_strategy,
                approval_sha256=approval["approval_sha256"],
                claim_request_id=rp_req,
                claim_attempt_id=rp_attempt.strip(),
                claim_fence_seq=rp_fence,
                rollback_claim_id=rp_claim.strip(),
                activated_revision="aborted",
                pending_release_outcome="aborted",
                now=now,
            )
            raise RuntimeError(
                f"reconciled pending aborted rollback release for {rp_claim.strip()}; "
                "start a new rollback if still required"
            )
        if mode == "revert-only":
            raise ValueError("release_pending checkpoint is invalid in revert-only mode")

        # H2: require fresh remote branch, local revision, and restored timer evidence on release retry.
        drift_reasons: list[str] = []
        if remote_head != restore_sha:
            drift_reasons.append(
                f"deploy_ref_drift: {deploy_branch} head {remote_head!r} != {restore_sha!r}"
            )
        if not _revisions_match(local_rev, restore_sha) or not _revisions_match(local_rev, str(rp_rev)):
            drift_reasons.append(
                f"local_revision_drift: configuration-revision {local_rev!r} != expected {restore_sha!r}/{str(rp_rev)!r}"
            )
        try:
            _verify_timer_restored(
                timer_state_cmd=timer_state_cmd,
                hold_dropin_path=lp.HOLD_DROPIN_PATH,
                runner=runner,
                stat_fn=stat_fn,
            )
        except Exception as timer_exc:
            drift_reasons.append(f"timer_state_drift: {timer_exc}")

        if drift_reasons:
            drift_summary = "; ".join(drift_reasons)
            status_res = _inspect_authoritative_rollback_status(
                controller_cmd=controller_cmd,
                controller_dir=controller_dir,
                host=host,
                claim_id=rp_claim.strip(),
                attempt_id=rp_attempt.strip(),
                fence_seq=rp_fence,
                outcome="succeeded",
                observed_revision=str(rp_rev),
                runner=runner,
            )
            if status_res.get("already_released") is True:
                _write_rollback_state(
                    rollback_state_path,
                    phase="verified",
                    branch_state=rp_bs,
                    claim_state="released",
                    host=host,
                    rollout_id=rollout_id.strip(),
                    promoted_sha=promoted_sha,
                    previous_deploy_sha=prev_sha,
                    restored_sha=restore_sha,
                    revert_strategy=revert_strategy,
                    approval_sha256=approval["approval_sha256"],
                    claim_request_id=rp_req,
                    claim_attempt_id=rp_attempt.strip(),
                    claim_fence_seq=rp_fence,
                    rollback_claim_id=rp_claim.strip(),
                    activated_revision=str(rp_rev),
                    pending_release_outcome="succeeded",
                    historical_release_preserved=True,
                    reconciliation_drift=drift_summary,
                    now=now,
                )
                raise RuntimeError(
                    f"reconciliation_failure: historical controller release of {rp_claim.strip()} "
                    f"already committed and preserved, but live state drifted: {drift_summary}"
                )
            raise RuntimeError(
                f"release_retry_drift: refusing uncommitted release for {rp_claim.strip()}: {drift_summary}"
            )

        if rp_fence is None:
            status_res = _inspect_authoritative_rollback_status(
                controller_cmd=controller_cmd,
                controller_dir=controller_dir,
                host=host,
                claim_id=rp_claim.strip(),
                attempt_id=rp_attempt.strip(),
                fence_seq=None,
                outcome="succeeded",
                observed_revision=str(rp_rev),
                runner=runner,
            )
            if status_res.get("already_released") is True:
                rec_obj = status_res.get("record")
                hist_fence_raw = rec_obj.get("fence_seq") if isinstance(rec_obj, dict) else None
                hist_fence = hist_fence_raw if type(hist_fence_raw) is int and hist_fence_raw >= 1 else None
                _write_rollback_state(
                    rollback_state_path,
                    phase="verified",
                    branch_state=rp_bs,
                    claim_state="released",
                    host=host,
                    rollout_id=rollout_id.strip(),
                    promoted_sha=promoted_sha,
                    previous_deploy_sha=prev_sha,
                    restored_sha=restore_sha,
                    revert_strategy=revert_strategy,
                    approval_sha256=approval["approval_sha256"],
                    claim_request_id=rp_req,
                    claim_attempt_id=rp_attempt.strip(),
                    claim_fence_seq=hist_fence,
                    rollback_claim_id=rp_claim.strip(),
                    activated_revision=str(rp_rev),
                    pending_release_outcome="succeeded",
                    now=now,
                )
                return {
                    "ok": True,
                    "mode": mode,
                    "host": host,
                    "revert_strategy": revert_strategy,
                    "previous_deploy_sha": prev_sha,
                    "restored_sha": restore_sha,
                    "remote_head": remote_head,
                    "rollout_id": rollout_id.strip(),
                    "approval_id": approval["approval_id"],
                    "kit_manifest_sha256": kit_info["kit_manifest_sha256"],
                    "rollback_claim_id": rp_claim.strip(),
                    "rollback_attempt_id": rp_attempt.strip(),
                    "claim_fence_seq": hist_fence,
                    "claim_request_id": rp_req,
                    "activated_revision": str(rp_rev),
                    "pinned_flake_uri": pinned_restore_uri,
                    "timer_restored": True,
                    "resumed_release": True,
                }
            raise RuntimeError(
                f"legacy release_pending checkpoint for {rp_claim.strip()} lacks claim_fence_seq; "
                "refusing sequence-less live release (verify active fence on controller and release with explicit --fence-seq)"
            )

        _release_authoritative_rollback(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            claim_id=rp_claim.strip(),
            attempt_id=rp_attempt.strip(),
            fence_seq=rp_fence,
            outcome="succeeded",
            observed_revision=str(rp_rev),
            reason=None,
            runner=runner,
        )
        _write_rollback_state(
            rollback_state_path,
            phase="verified",
            branch_state=rp_bs,
            claim_state="released",
            host=host,
            rollout_id=rollout_id.strip(),
            promoted_sha=promoted_sha,
            previous_deploy_sha=prev_sha,
            restored_sha=restore_sha,
            revert_strategy=revert_strategy,
            approval_sha256=approval["approval_sha256"],
            claim_request_id=rp_req,
            claim_attempt_id=rp_attempt.strip(),
            claim_fence_seq=rp_fence,
            rollback_claim_id=rp_claim.strip(),
            activated_revision=str(rp_rev),
            pending_release_outcome="succeeded",
            now=now,
        )
        return {
            "ok": True,
            "mode": mode,
            "host": host,
            "revert_strategy": revert_strategy,
            "previous_deploy_sha": prev_sha,
            "restored_sha": restore_sha,
            "remote_head": remote_head,
            "rollout_id": rollout_id.strip(),
            "approval_id": approval["approval_id"],
            "kit_manifest_sha256": kit_info["kit_manifest_sha256"],
            "rollback_claim_id": rp_claim.strip(),
            "rollback_attempt_id": rp_attempt.strip(),
            "claim_request_id": rp_req,
            "activated_revision": str(rp_rev),
            "pinned_flake_uri": pinned_restore_uri,
            "timer_restored": True,
            "resumed_release": True,
        }

    # Pre-mutation guard: do NOT start rollback if nothing was mutated and no pending/restored intent exists!
    if existing_state is None and remote_head == prev_sha and _revisions_match(local_rev, prev_sha):
        raise ValueError(
            "pre-mutation hold: nothing mutated (remote deploy branch and host revision already at "
            f"previous_deploy_sha {prev_sha}); rollback not required"
        )

    cur_branch_state = existing_state["branch_state"] if existing_state is not None else "none"
    branch_already_restored = (
        mode in ("full", "revert-only")
        and existing_state is not None
        and cur_branch_state in ("restore_pending", "restored")
        and remote_head == restore_sha
    )

    # Pre-claim git checks so invalid branch/tree/ancestry NEVER leaks a rollback_owner claim.
    if mode in ("full", "revert-only"):
        assert deploy_repo is not None
        if revert_strategy == "revert-commit":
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
            runner(
                ["git", "-C", str(deploy_repo), "merge-base", "--is-ancestor", promoted_sha, restore_sha],
                label="verify revert-commit descends from promoted SHA",
            )
        if not branch_already_restored and remote_head != promoted_sha:
            label_prefix = "CAS" if revert_strategy == "cas" else "revert-commit"
            raise ValueError(
                f"{label_prefix} rollback refused: remote {deploy_branch} head {remote_head!r} != promoted {promoted_sha!r}"
            )
    elif mode == "activate-only" and remote_head != restore_sha:
        raise ValueError(
            f"activate-only rollback requires remote {deploy_branch} head {restore_sha!r}, observed {remote_head!r}"
        )

    # Determine resume claim ID + persistent request_id + fenced attempt_id.
    resume_claim_id: str | None = None
    if mode == "activate-only" and revert_rec is not None:
        resume_claim_id = revert_rec["rollback_claim_id"]
    elif existing_state is not None and isinstance(existing_state.get("rollback_claim_id"), str):
        resume_claim_id = existing_state["rollback_claim_id"].strip() or None
    claim_phase = "full" if mode == "full" else ("revert" if mode == "revert-only" else "activate")
    has_supersede = bool(supersede_attempt_id and supersede_attempt_id.strip())
    if existing_state is not None and isinstance(existing_state.get("claim_request_id"), str) and existing_state["claim_request_id"].strip():
        claim_request_id = existing_state["claim_request_id"].strip()
    else:
        claim_request_id = f"rbr_{secrets.token_hex(8)}"
    if (
        existing_state is not None
        and existing_state.get("claim_state") in ("claim_pending", "active")
        and not has_supersede
        and isinstance(existing_state.get("claim_attempt_id"), str)
        and existing_state["claim_attempt_id"].strip()
    ):
        attempt_id = existing_state["claim_attempt_id"].strip()
    else:
        attempt_id = f"rba_{secrets.token_hex(8)}"

    # ALWAYS persist claim_pending + attempt_id independently of branch_state BEFORE claiming (H2).
    _write_rollback_state(
        rollback_state_path,
        phase=_phase_for_branch(cur_branch_state, "claim_pending"),
        branch_state=cur_branch_state,
        claim_state="claim_pending",
        host=host,
        rollout_id=rollout_id.strip(),
        promoted_sha=promoted_sha,
        previous_deploy_sha=prev_sha,
        restored_sha=restore_sha,
        revert_strategy=revert_strategy,
        approval_sha256=approval["approval_sha256"],
        claim_request_id=claim_request_id,
        claim_attempt_id=attempt_id,
        rollback_claim_id=resume_claim_id,
        now=now,
    )

    # Mandatory authoritative revocation + exclusive fenced rollback_owner claim (requires in_flight == {})!
    claim_argv = [
        *shlex.split(controller_cmd),
        "controller-rollback-claim",
        "--control-dir", controller_dir,
        "--host", host,
        "--rollout-id", rollout_id.strip(),
        "--approval-sha256", approval["approval_sha256"],
        "--reason", f"live rollback started on {host} (approval {approval['approval_id']})",
        "--request-id", claim_request_id,
        "--phase", claim_phase,
        "--attempt-id", attempt_id,
    ]
    if resume_claim_id:
        claim_argv.extend(["--resume-claim-id", resume_claim_id])
    if approval.get("supersedes_approval_sha256"):
        claim_argv.extend(["--supersedes-approval-sha256", approval["supersedes_approval_sha256"]])
    if mode == "activate-only" and revert_rec is not None and revert_rec_digest is not None:
        claim_argv.extend(["--handoff-approval-sha256", revert_rec["approval_sha256"]])
        claim_argv.extend(["--handoff-receipt-sha256", revert_rec_digest])
    if has_supersede:
        claim_argv.extend(["--supersede-attempt-id", supersede_attempt_id.strip()])
    claim_proc = runner(claim_argv, label="authoritative controller-rollback-claim")
    claim_id, claim_fence_seq = _verify_rollback_claim_result(claim_proc, expected_attempt_id=attempt_id)
    checkpoint_written = cur_branch_state != "none"
    _write_rollback_state(
        rollback_state_path,
        phase=_phase_for_branch(cur_branch_state, "claimed"),
        branch_state=cur_branch_state,
        claim_state="active",
        host=host,
        rollout_id=rollout_id.strip(),
        promoted_sha=promoted_sha,
        previous_deploy_sha=prev_sha,
        restored_sha=restore_sha,
        revert_strategy=revert_strategy,
        approval_sha256=approval["approval_sha256"],
        claim_request_id=claim_request_id,
        claim_attempt_id=attempt_id,
        claim_fence_seq=claim_fence_seq,
        rollback_claim_id=claim_id,
        now=now,
    )
    try:
        mcr.revoke_detached_control_state_snapshot(
            control_state_path=control_state_path,
            host=host,
            reason=f"live rollback started on {host} (approval {approval['approval_id']})",
            rollout_id=rollout_id.strip(),
            now=now,
        )

        # Branch restoration step with write-ahead intent checkpoint for lost-ACK recovery.
        restored_remote_sha = remote_head
        if mode in ("full", "revert-only") and branch_already_restored:
            assert deploy_repo is not None
            cur_branch_state = "restored"
            _write_rollback_state(
                rollback_state_path,
                phase="branch_restored",
                branch_state=cur_branch_state,
                claim_state="active",
                host=host,
                rollout_id=rollout_id.strip(),
                promoted_sha=promoted_sha,
                previous_deploy_sha=prev_sha,
                restored_sha=restore_sha,
                revert_strategy=revert_strategy,
                approval_sha256=approval["approval_sha256"],
                claim_request_id=claim_request_id,
                claim_attempt_id=attempt_id,
                claim_fence_seq=claim_fence_seq,
                rollback_claim_id=claim_id,
                now=now,
            )
            checkpoint_written = True
        elif mode in ("full", "revert-only"):
            assert deploy_repo is not None
            cur_branch_state = "restore_pending"
            _write_rollback_state(
                rollback_state_path,
                phase="branch_restore_pending",
                branch_state=cur_branch_state,
                claim_state="active",
                host=host,
                rollout_id=rollout_id.strip(),
                promoted_sha=promoted_sha,
                previous_deploy_sha=prev_sha,
                restored_sha=restore_sha,
                revert_strategy=revert_strategy,
                approval_sha256=approval["approval_sha256"],
                claim_request_id=claim_request_id,
                claim_attempt_id=attempt_id,
                claim_fence_seq=claim_fence_seq,
                rollback_claim_id=claim_id,
                now=now,
            )
            checkpoint_written = True
            if revert_strategy == "cas":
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
            cur_branch_state = "restored"
            _write_rollback_state(
                rollback_state_path,
                phase="branch_restored",
                branch_state=cur_branch_state,
                claim_state="active",
                host=host,
                rollout_id=rollout_id.strip(),
                promoted_sha=promoted_sha,
                previous_deploy_sha=prev_sha,
                restored_sha=restore_sha,
                revert_strategy=revert_strategy,
                approval_sha256=approval["approval_sha256"],
                claim_request_id=claim_request_id,
                claim_attempt_id=attempt_id,
                claim_fence_seq=claim_fence_seq,
                rollback_claim_id=claim_id,
                now=now,
            )
    except BaseException as exc:
        if resume_claim_id is None and not checkpoint_written:
            try:
                _write_rollback_state(
                    rollback_state_path,
                    phase="release_pending",
                    branch_state=cur_branch_state,
                    claim_state="release_pending",
                    host=host,
                    rollout_id=rollout_id.strip(),
                    promoted_sha=promoted_sha,
                    previous_deploy_sha=prev_sha,
                    restored_sha=restore_sha,
                    revert_strategy=revert_strategy,
                    approval_sha256=approval["approval_sha256"],
                    claim_request_id=claim_request_id,
                    claim_attempt_id=attempt_id,
                    claim_fence_seq=claim_fence_seq,
                    rollback_claim_id=claim_id,
                    activated_revision="aborted",
                    pending_release_outcome="aborted",
                    now=now,
                )
                _release_authoritative_rollback(
                    controller_cmd=controller_cmd,
                    controller_dir=controller_dir,
                    host=host,
                    claim_id=claim_id,
                    attempt_id=attempt_id,
                    fence_seq=claim_fence_seq,
                    outcome="aborted",
                    observed_revision="aborted",
                    reason=str(exc),
                    runner=runner,
                )
                _write_rollback_state(
                    rollback_state_path,
                    phase="verified",
                    branch_state=cur_branch_state,
                    claim_state="released",
                    host=host,
                    rollout_id=rollout_id.strip(),
                    promoted_sha=promoted_sha,
                    previous_deploy_sha=prev_sha,
                    restored_sha=restore_sha,
                    revert_strategy=revert_strategy,
                    approval_sha256=approval["approval_sha256"],
                    claim_request_id=claim_request_id,
                    claim_attempt_id=attempt_id,
                    claim_fence_seq=claim_fence_seq,
                    rollback_claim_id=claim_id,
                    activated_revision="aborted",
                    pending_release_outcome="aborted",
                    now=now,
                )
            except Exception:
                pass
        elif resume_claim_id is not None:
            try:
                _journal_and_end_attempt(
                    claim_id=claim_id,
                    attempt_id=attempt_id,
                    outcome="failed",
                    reason=str(exc),
                    branch_state=cur_branch_state,
                    request_id=claim_request_id,
                    fence_seq=claim_fence_seq,
                )
            except Exception:
                pass
        raise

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
        "rollback_claim_id": claim_id,
        "rollback_attempt_id": attempt_id,
        "claim_request_id": claim_request_id,
        "settled_failed_before_rollback": idle_info["settled_failed"],
        "branch_resumed_from_checkpoint": branch_already_restored,
    }

    if mode == "revert-only":
        revert_rec_out = {
            "schema": 1,
            "ok": True,
            "host": host,
            "rollout_id": rollout_id.strip(),
            "deploy_remote_url": push_url,
            "deploy_branch": deploy_branch,
            "previous_deploy_sha": prev_sha,
            "restored_sha": restore_sha,
            "revert_strategy": revert_strategy,
            "approval_sha256": approval["approval_sha256"],
            "kit_manifest_sha256": kit_info["kit_manifest_sha256"],
            "rollback_claim_id": claim_id,
            "unit_flake_uri": unit_info["flake_uri"],
            "unit_raw_flake_uri": unit_info["raw_flake_uri"],
            "unit_registry_path": unit_info["registry_path"],
            "unit_flake_dir": unit_info["flake_dir"],
            "unit_exec_scripts": unit_info["exec_scripts"],
            "recorded_at": mcr._format_utc(now or mcr._utc_now()),
        }
        rv_digest = mcr._write_json_with_sidecar(eff_revert_receipt, revert_rec_out)
        if eff_target_ssh and target_run_dir is not None:
            rec_sidecar = eff_revert_receipt.with_name(eff_revert_receipt.name + ".sha256")
            lp._write_remote_file_0600(
                eff_target_ssh,
                str(target_run_dir / eff_revert_receipt.name),
                eff_revert_receipt.read_bytes(),
                runner,
                label="mirror remote revert-receipt.json",
            )
            lp._write_remote_file_0600(
                eff_target_ssh,
                str(target_run_dir / rec_sidecar.name),
                rec_sidecar.read_bytes(),
                runner,
                label="mirror remote revert-receipt.json.sha256",
            )
        _journal_and_end_attempt(
            claim_id=claim_id,
            attempt_id=attempt_id,
            outcome="handed_off",
            reason="revert-only complete; ready for activate-only",
            branch_state=cur_branch_state,
            request_id=claim_request_id,
            fence_seq=claim_fence_seq,
            handoff_receipt_sha256=rv_digest,
        )
        return {**result, "revert_receipt": str(eff_revert_receipt), "handoff_receipt_sha256": rv_digest}

    # Target activation with verified immutable helper copy (M3), single shared kernel flock (H3),
    # strict cgroup v2 check + reset-failed (M2), typed pinned switch supervision (H1/H3),
    # deploy-ref drift rechecks (H4), and release-pending journal (H2).
    fenced_owner = f"{claim_id}.{attempt_id}"
    assert ready_sha and hold_sha and verified_hold_copy is not None
    eff_target_lock = target_lock_file or (paseo_home / ".paseo-rollout-rollback.lock")
    lock_open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    pre_lock_fd = os.open(str(eff_target_lock), lock_open_flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(pre_lock_fd).st_mode):
            raise RuntimeError(f"target lock {eff_target_lock} is not a regular file")
    finally:
        os.close(pre_lock_fd)
    quiesce_argv = _build_pinned_sh_helper_argv(
        priv_prefix=quiesce_priv_prefix,
        python_bin=python_bin,
        snapshot_path=verified_hold_copy,
        expected_sha256=hold_sha,
        helper_args=["quiesce", "--owner", fenced_owner, "--lock-file", str(eff_target_lock)],
    )
    restore_argv = _build_pinned_sh_helper_argv(
        priv_prefix=restore_priv_prefix,
        python_bin=python_bin,
        snapshot_path=verified_hold_copy,
        expected_sha256=hold_sha,
        helper_args=["restore", "--owner", fenced_owner, "--lock-file", str(eff_target_lock)],
    )
    result["pinned_flake_uri"] = pinned_restore_uri
    read_url_for_drift = eff_read_url if mode == "activate-only" else push_url

    primary_error: BaseException | None = None
    restore_error: Exception | None = None
    quiesce_acquired = False
    competing_lock_refusal = False
    switch_descendants_survived = False
    lock_fd: int | None = None
    lock_held = False
    eff_target_meta = _lock_meta_path(eff_target_lock)
    rb_before = run_dir / "readiness-rollback-before.json"
    rb_after = run_dir / "readiness-rollback-after.json"
    rb_verify = run_dir / "linux-verify-rollback-after.json"
    try:
        try:
            if lp._runner_accepts_kwarg(runner, "allow_fail"):
                q_proc = runner(quiesce_argv, label="rollback nix_timer_hold quiesce", allow_fail=True)
            else:
                q_proc = runner(quiesce_argv, label="rollback nix_timer_hold quiesce")
        except BaseException:
            # Ambiguous failure after invocation (timeout/signal/non-zero without exit code): assume hold may exist.
            quiesce_acquired = True
            raise
        if q_proc.returncode in (3, 4):
            # Explicit pre-write refusal (3=service active/queued/cgroup, 4=locked/other owner): NEVER steal/restore!
            if q_proc.returncode == 4:
                competing_lock_refusal = True
            detail = ((q_proc.stderr or "") + "\n" + (q_proc.stdout or "")).strip()[:400]
            raise RuntimeError(f"rollback nix_timer_hold quiesce refused (exit {q_proc.returncode}): {detail}")
        if q_proc.returncode != 0:
            quiesce_acquired = True
            detail = ((q_proc.stderr or "") + "\n" + (q_proc.stdout or "")).strip()[:400]
            raise RuntimeError(f"rollback nix_timer_hold quiesce exited {q_proc.returncode}: {detail}")
        quiesce_acquired = True

        # Acquire the exact SAME persistent kernel flock file used by nix_timer_hold.sh (H3).
        lock_fd = os.open(str(eff_target_lock), lock_open_flags, 0o600)
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            raise RuntimeError(f"target lock {eff_target_lock} is not a regular file")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            lock_held = True
        except BlockingIOError as exc:
            competing_lock_refusal = True
            raise RuntimeError(
                f"another rollback or timer recovery holds target lock {eff_target_lock}; refusing concurrent activation"
            ) from exc
        _write_lock_metadata(eff_target_meta, {
            "schema": 1,
            "owner": fenced_owner,
            "claim_id": claim_id,
            "attempt_id": attempt_id,
            "wrapper_pid": os.getpid(),
            "wrapper_starttime": _read_proc_starttime(os.getpid()),
            "switch_state": "quiesced",
            "switch_active": False,
            "switch_pid": None,
            "switch_pgid": None,
            "switch_starttime": None,
            "started_at": mcr._format_utc(now or mcr._utc_now()),
        })

        idle_info = _verify_service_idle_before_hold(
            service_state_cmd=service_state_cmd,
            list_jobs_cmd=list_jobs_cmd,
            runner=runner,
            cgroup_probe=eff_cg_probe,
        )
        result["settled_failed_before_rollback"] = idle_info["settled_failed"]
        if idle_info["settled_failed"]:
            runner(shlex.split(reset_failed_cmd), label="reset failed nixos-upgrade.service")
            result["reset_failed_executed"] = True
        else:
            result["reset_failed_executed"] = False
        lp._verify_scheduled_activation_excluded(
            timer_state_cmd=timer_state_cmd,
            service_state_cmd=service_state_cmd,
            list_jobs_cmd=list_jobs_cmd,
            runner=runner,
            dropin_reader=dropin_reader,
        )

        cap_argv = lp._build_pinned_python_helper_argv(
            python_bin,
            HERE / "fork10_wait_ready.py",
            ready_sha,
            ["--paseo-home", str(paseo_home), "--capture"],
        )
        cap_proc = runner(cap_argv, label="fork10_wait_ready rollback --capture")
        mcr._atomic_write_0600(rb_before, (cap_proc.stdout or "").encode("utf-8"))

        # H4 Check 1: recheck authorized deploy ref immediately BEFORE switch.
        pre_switch_head = _query_remote_head(deploy_repo, read_url_for_drift, deploy_branch, runner)
        if pre_switch_head != restore_sha:
            raise RuntimeError(
                f"deploy_ref_drift before switch: {deploy_branch} head {pre_switch_head!r} != {restore_sha!r}"
            )

        _run_switch_supervised(
            switch_argv,
            priv_prefix=switch_priv_prefix,
            meta_path=eff_target_meta,
            claim_id=claim_id,
            attempt_id=attempt_id,
            runner=runner,
            label="rollback pinned nixos-rebuild switch activation",
            now=now,
            python_bin=python_bin,
        )
        wait_argv = lp._build_pinned_python_helper_argv(
            python_bin,
            HERE / "fork10_wait_ready.py",
            ready_sha,
            ["--paseo-home", str(paseo_home), "--before", str(rb_before)],
        )
        wait_proc = runner(wait_argv, label="fork10_wait_ready rollback --before")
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

        # H4 Check 2: recheck authorized deploy ref immediately AFTER verify.
        post_verify_head = _query_remote_head(deploy_repo, read_url_for_drift, deploy_branch, runner)
        if post_verify_head != restore_sha:
            raise RuntimeError(
                f"deploy_ref_drift after verify: {deploy_branch} head {post_verify_head!r} != {restore_sha!r}"
            )

        result["readiness_rollback_before"] = str(rb_before)
        result["readiness_rollback_after"] = str(rb_after)
        result["verify_receipt"] = str(rb_verify)
        result["activated_revision"] = verify_receipt["configuration_revision"]
    except _SwitchDescendantsSurvivedError as exc:
        switch_descendants_survived = True
        primary_error = exc
        raise
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        if lock_fd is not None:
            try:
                if lock_held:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        if switch_descendants_survived or competing_lock_refusal:
            # Never re-enable nixos-upgrade.timer or clear controller active_attempt while
            # a switch descendant may still be active or a competing lock holder owns the target.
            pass
        else:
            if quiesce_acquired:
                try:
                    runner(restore_argv, label="rollback nix_timer_hold restore")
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
                        primary_error = RuntimeError(f"rollback timer restore failed: {r_exc}")
                    else:
                        primary_error = RuntimeError(
                            f"rollback failed ({primary_error}) AND timer restore failed ({restore_error}); "
                            f"manual nix_timer_hold.sh restore --owner {fenced_owner} required"
                        )
            if primary_error is not None:
                try:
                    _journal_and_end_attempt(
                        claim_id=claim_id,
                        attempt_id=attempt_id,
                        outcome="failed",
                        reason=str(primary_error),
                        branch_state=cur_branch_state,
                        request_id=claim_request_id,
                        fence_seq=claim_fence_seq,
                    )
                except Exception:
                    pass
            if restore_error is not None:
                raise primary_error

    # H4 Check 3: recheck authorized deploy ref after timer restore and BEFORE terminal release.
    pre_release_head = _query_remote_head(deploy_repo, read_url_for_drift, deploy_branch, runner)
    if pre_release_head != restore_sha:
        drift_msg = (
            f"deploy_ref_drift before release: {deploy_branch} head {pre_release_head!r} != {restore_sha!r}"
        )
        try:
            _journal_and_end_attempt(
                claim_id=claim_id,
                attempt_id=attempt_id,
                outcome="failed",
                reason=drift_msg,
                branch_state=cur_branch_state,
                request_id=claim_request_id,
                fence_seq=claim_fence_seq,
            )
        except Exception:
            pass
        raise RuntimeError(drift_msg)

    # H2: Journal release_pending BEFORE sending terminal controller-rollback-release.
    _write_rollback_state(
        rollback_state_path,
        phase="release_pending",
        branch_state=cur_branch_state,
        claim_state="release_pending",
        host=host,
        rollout_id=rollout_id.strip(),
        promoted_sha=promoted_sha,
        previous_deploy_sha=prev_sha,
        restored_sha=restore_sha,
        revert_strategy=revert_strategy,
        approval_sha256=approval["approval_sha256"],
        claim_request_id=claim_request_id,
        claim_attempt_id=attempt_id,
        claim_fence_seq=claim_fence_seq,
        rollback_claim_id=claim_id,
        activated_revision=result["activated_revision"],
        pending_release_outcome="succeeded",
        now=now,
    )
    _release_authoritative_rollback(
        controller_cmd=controller_cmd,
        controller_dir=controller_dir,
        host=host,
        claim_id=claim_id,
        attempt_id=attempt_id,
        fence_seq=claim_fence_seq,
        outcome="succeeded",
        observed_revision=result["activated_revision"],
        reason=None,
        runner=runner,
    )
    _write_rollback_state(
        rollback_state_path,
        phase="verified",
        branch_state=cur_branch_state,
        claim_state="released",
        host=host,
        rollout_id=rollout_id.strip(),
        promoted_sha=promoted_sha,
        previous_deploy_sha=prev_sha,
        restored_sha=restore_sha,
        revert_strategy=revert_strategy,
        approval_sha256=approval["approval_sha256"],
        claim_request_id=claim_request_id,
        claim_attempt_id=attempt_id,
        claim_fence_seq=claim_fence_seq,
        rollback_claim_id=claim_id,
        activated_revision=result["activated_revision"],
        pending_release_outcome="succeeded",
        now=now,
    )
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
    parser.add_argument("--read-remote-url", default=None)
    parser.add_argument("--revert-receipt", type=Path, default=None)
    parser.add_argument("--mode", default="full", choices=ROLLBACK_MODES)
    parser.add_argument("--revert-strategy", default="cas", choices=REVERT_STRATEGIES)
    parser.add_argument("--revert-commit-sha", default=None)
    parser.add_argument("--controller-cmd", required=True)
    parser.add_argument("--controller-dir", required=True)
    parser.add_argument("--control-state", required=True, type=Path)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--target-ssh", default=None, help="SSH alias for remote target preflight in revert-only mode")
    parser.add_argument("--target-run-dir", type=Path, default=None, help="Remote run directory for mirroring revert-receipt.json")
    parser.add_argument("--target-kit-dir", type=Path, default=None, help="Remote scripts/rollout directory verified against kit manifest")
    parser.add_argument("--allow-stopped-daemon", action="store_true", default=False)
    parser.add_argument("--upgrade-cmd", default=lp.DEFAULT_PINNED_UPGRADE_CMD)
    parser.add_argument("--reset-failed-cmd", default=DEFAULT_RESET_FAILED_CMD)
    parser.add_argument("--upgrade-unit-inspect-cmd", default="systemctl cat nixos-upgrade.service")
    parser.add_argument("--timer-hold-quiesce-cmd", default=None)
    parser.add_argument("--timer-hold-restore-cmd", default=None)
    parser.add_argument("--timer-state-cmd", default=lp.DEFAULT_TIMER_STATE_CMD)
    parser.add_argument("--service-state-cmd", default=DEFAULT_ROLLBACK_SERVICE_STATE_CMD)
    parser.add_argument("--list-jobs-cmd", default="systemctl list-jobs --no-legend")
    parser.add_argument("--verify-revision-cmd", default="nixos-version --configuration-revision")
    parser.add_argument("--service-info-cmd", default=lv.DEFAULT_SERVICE_INFO_CMD)
    parser.add_argument("--target-lock-file", type=Path, default=None)
    parser.add_argument("--supersede-attempt-id", default=None)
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
            read_remote_url=args.read_remote_url,
            revert_receipt_path=args.revert_receipt,
            mode=args.mode,
            revert_strategy=args.revert_strategy,
            revert_commit_sha=args.revert_commit_sha,
            controller_cmd=args.controller_cmd,
            controller_dir=args.controller_dir,
            control_state_path=args.control_state,
            repo_root=args.repo_root,
            target_ssh=args.target_ssh,
            target_run_dir=args.target_run_dir,
            target_kit_dir=args.target_kit_dir,
            allow_stopped_daemon=args.allow_stopped_daemon,
            upgrade_cmd=args.upgrade_cmd,
            reset_failed_cmd=args.reset_failed_cmd,
            upgrade_unit_inspect_cmd=args.upgrade_unit_inspect_cmd,
            timer_hold_quiesce_cmd=args.timer_hold_quiesce_cmd,
            timer_hold_restore_cmd=args.timer_hold_restore_cmd,
            timer_state_cmd=args.timer_state_cmd,
            service_state_cmd=args.service_state_cmd,
            list_jobs_cmd=args.list_jobs_cmd,
            verify_revision_cmd=args.verify_revision_cmd,
            service_info_cmd=args.service_info_cmd,
            target_lock_file=args.target_lock_file,
            supersede_attempt_id=args.supersede_attempt_id,
            approval_max_age_minutes=args.approval_max_age_minutes,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
