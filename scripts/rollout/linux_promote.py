#!/usr/bin/env python3
"""Executable Linux NixOS forward promotion & activation entry point.

Binds EVERY step of a NixOS host rollout to the approved target SHA, the
approved deploy destination, the executing host's live daemon identity, the
excluded scheduled-upgrade timer boundary, and the single authoritative controller:
1. External kit manifest (`kit-manifest.json` + mandatory `.sha256`),
2. Local controller state (`control_state.json` + `.sha256`, with mandatory
   `expected_canary_run_dir`) and mac canary PASS receipt,
3. Controller-issued `question-card` approval receipt (+ mandatory `.sha256` sidecar)
   bound to host, deploy_remote_url, deploy_branch, target_sha, and rollout_id,
4. Host-specific deploy contract (`vps-hub` -> `deploy-vps-hub` / `srv_N-kMZYxz7uv1`,
   `dann` -> `deploy-dann` / `srv_DIviLykMZPIM`) verifying:
   - `git remote get-url --push` matches `pins.json` & approval `deploy_remote_url`,
   - executing hostname + `paseo.pid` + live `paseo daemon status --json` match `expected_server_id`,
   - stock NixOS `systemctl cat nixos-upgrade.service` effective `ExecStart` (handling drop-in
     `ExecStart=` resets and systemd command prefixes) -> referenced store script body `--flake`
     URI matches approved deploy repo, `deploy_branch`, and `#<host>` attribute,
   - scheduled-activation exclusion (`nixos-upgrade.timer` inactive + masked/masked-runtime,
     `nixos-upgrade.service` inactive, zero queued `nixos-upgrade.*` jobs) BEFORE push AND
     BEFORE manual activation,
   - deterministic `git push <target_sha>:refs/heads/<deploy_branch>` + `git ls-remote` head equality,
   - post-activation `nixos-version --configuration-revision` matches `target_sha`,
5. Gate ordering: quiet checks, host identity checks, unit store-script inspection,
   timer/job exclusion, and readiness baseline capture all complete BEFORE the final
   serialized authoritative `controller-consume` (`IN_FLIGHT` transition) immediately
   preceding `git push` and immediately preceding `systemctl start nixos-upgrade.service`,
6. Terminal reconciliation via `controller-complete` on both `pre-promote` and `pre-activate`
   outcomes (clearing `in_flight` on success, or atomically clearing `in_flight` + revoking
   the authoritative controller on failure while leaving `nixos-upgrade.timer` masked and
   `nix-rollback` separately runnable).
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
from typing import Any, Callable
from urllib.parse import parse_qs
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import mac_canary_receipt as mcr  # noqa: E402

HOST_DEPLOY_CONTRACTS = {
    "vps-hub": {
        "deploy_branch": "deploy-vps-hub",
        "repo_label": "site-djbclark",
        "expected_server_id": "srv_N-kMZYxz7uv1",
    },
    "dann": {
        "deploy_branch": "deploy-dann",
        "repo_label": "site-dann",
        "expected_server_id": "srv_DIviLykMZPIM",
    },
}
NIX_HOSTS = tuple(HOST_DEPLOY_CONTRACTS.keys())
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
REV_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
DEFAULT_APPROVAL_MAX_AGE_MINUTES = 30.0
MAX_FUTURE_SKEW_SECONDS = 300
SYSTEMD_EXEC_PREFIXES = ("@", "-", ":", "+", "!")
HOLD_DROPIN_PATH = "/run/systemd/system/nixos-upgrade.timer.d/99-paseo-rollout-hold.conf"
UPGRADE_HOLD_PATH = "/var/lib/hermes-migration/upgrade.hold"
EMPTY_ELAPSE_VALUES = frozenset({"", "0", "n/a", "infinity"})
# Both vps-hub and dann configure allowReboot=true with rebootWindow 03:00-05:00 local time.
# Fail closed inside 02:30-05:30 (+/- 30m buffer) so a /run drop-in cannot disappear on auto-reboot.
REBOOT_GUARD_START_MIN = 2 * 60 + 30
REBOOT_GUARD_END_MIN = 5 * 60 + 30
DEFAULT_TIMER_STATE_CMD = (
    "systemctl show --timestamp=utc -p ActiveState -p SubState -p LoadState -p UnitFileState "
    "-p DropInPaths -p TimersCalendar -p NextElapseUSecRealtime -p NextElapseUSecMonotonic "
    "nixos-upgrade.timer"
)
DEFAULT_HOST_TIMEZONE_CMD = "timedatectl show -p Timezone --value"
DEFAULT_MIN_TIMER_MARGIN_SECONDS = 3600.0
PROMOTE_MODES = ("full", "promote-only", "activate-only")
SYSTEMD_JOB_LINE_RE = re.compile(r"^\d+\s+(\S+)\s+\S+\s+\S+$")
SYSTEMD_UTC_RE = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+)?(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+UTC$"
)


class ControllerRefusedError(RuntimeError):
    """Raised when the authoritative controller refuses a grant or consume before mutation."""


def _normalize_git_url(url: str) -> str:
    s = url.strip()
    while s.endswith("/"):
        s = s[:-1]
    if s.endswith(".git"):
        s = s[:-4]
    return s


def _canonical_repo_identity(url: str) -> str:
    """Return scheme-independent repo locator (host/owner/repo or normalized local path)."""
    norm = _normalize_git_url(url)
    if norm.startswith("git+"):
        norm = norm[4:]
    if norm.startswith("github:"):
        parts = [p for p in norm[len("github:"):].split("?", 1)[0].split("#", 1)[0].split("/") if p]
        if len(parts) >= 2:
            return f"github.com/{parts[0]}/{parts[1]}"
    if norm.startswith("gitlab:"):
        parts = [p for p in norm[len("gitlab:"):].split("?", 1)[0].split("#", 1)[0].split("/") if p]
        if len(parts) >= 2:
            return f"gitlab.com/{parts[0]}/{parts[1]}"
    if "://" in norm:
        scheme, rest = norm.split("://", 1)
        if scheme == "file":
            return rest.split("?", 1)[0].split("#", 1)[0]
        host_part = rest.split("/", 1)[0]
        if "@" in host_part:
            rest = rest.split("@", 1)[1]
        return rest.split("?", 1)[0].split("#", 1)[0]
    scp_m = re.match(r"^(?:[^@]+@)?([^:/]+):(.+)$", norm)
    if scp_m:
        return f"{scp_m.group(1)}/{scp_m.group(2).lstrip('/')}"
    return norm


def _expected_remote_url_from_pins_obj(pins: dict[str, Any], host: str) -> str:
    remotes = pins.get("linux_deploy_remotes")
    if not isinstance(remotes, dict):
        raise ValueError("pins_file missing linux_deploy_remotes map")
    url = remotes.get(host)
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"pins_file missing linux_deploy_remotes[{host!r}]")
    return url.strip()


def _verify_target_commit_binding(
    *,
    deploy_repo: Path,
    target_sha: str,
    host: str,
    deploy_branch: str,
    expected_remote_url: str,
    pins: dict[str, Any],
    runner,
) -> dict[str, str] | None:
    targets = pins.get("linux_deploy_targets")
    if targets is None:
        return None
    if not isinstance(targets, dict) or host not in targets:
        raise ValueError(f"pins missing linux_deploy_targets[{host!r}]")
    spec = targets[host]
    if target_sha != spec["target_sha"]:
        raise ValueError(
            f"target_sha {target_sha!r} != pinned linux_deploy_targets[{host!r}].target_sha {spec['target_sha']!r}"
        )
    if deploy_branch != spec["deploy_branch"]:
        raise ValueError(
            f"deploy_branch {deploy_branch!r} != pinned linux_deploy_targets[{host!r}].deploy_branch {spec['deploy_branch']!r}"
        )
    if _normalize_git_url(spec["deploy_remote_url"]) != _normalize_git_url(expected_remote_url):
        raise ValueError(
            f"pinned deploy_remote_url {spec['deploy_remote_url']!r} != {expected_remote_url!r}"
        )
    lock_path = spec["flake_lock_path"]
    proc = runner(
        ["git", "-C", str(deploy_repo), "show", f"{target_sha}:{lock_path}"],
        label=f"read {lock_path} at target_sha",
    )
    try:
        lock_data = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise ValueError(f"{lock_path} at {target_sha} is not valid JSON: {exc}") from exc
    nodes = lock_data.get("nodes") if isinstance(lock_data, dict) else None
    paseo_node = nodes.get("paseo-nix") if isinstance(nodes, dict) else None
    locked = paseo_node.get("locked") if isinstance(paseo_node, dict) else None
    if not isinstance(locked, dict):
        raise ValueError(f"{lock_path} at {target_sha} missing nodes.paseo-nix.locked")
    if locked.get("owner") != "frdminc" or locked.get("repo") != "paseo-nix":
        raise ValueError(
            f"{lock_path} at {target_sha} paseo-nix locked owner/repo mismatch: "
            f"{locked.get('owner')!r}/{locked.get('repo')!r}"
        )
    if locked.get("rev") != spec["paseo_nix_rev"] or locked.get("rev") != pins.get("paseo_nix_rev", locked.get("rev")):
        raise ValueError(
            f"{lock_path} at {target_sha} paseo-nix rev {locked.get('rev')!r} != pinned {spec['paseo_nix_rev']!r}"
        )
    if locked.get("narHash") != spec["paseo_nix_nar_hash"]:
        raise ValueError(
            f"{lock_path} at {target_sha} paseo-nix narHash {locked.get('narHash')!r} != pinned {spec['paseo_nix_nar_hash']!r}"
        )
    return {
        "flake_lock_path": lock_path,
        "paseo_nix_rev": locked["rev"],
        "paseo_nix_nar_hash": locked["narHash"],
    }


def verify_operator_approval(
    *,
    approval_file: Path,
    host: str,
    deploy_remote_url: str,
    deploy_branch: str,
    target_sha: str,
    rollout_id: str,
    expected_pins_sha256: str | None = None,
    require_pins_sha256: bool = False,
    max_age_minutes: float = DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    mcr._validate_positive_finite(max_age_minutes, "approval_max_age_minutes")
    if not SHA40_RE.match(target_sha):
        raise ValueError(f"--target-sha must be a 40-char lowercase hex commit SHA, got {target_sha!r}")
    data, digest = mcr._read_regular_json(approval_file, "operator approval receipt")
    mcr._verify_mandatory_sidecar(approval_file, digest, "operator approval receipt")
    if data.get("schema") != 1:
        raise ValueError(f"unsupported approval schema: {data.get('schema')!r}")
    if data.get("channel") != "question-card":
        raise ValueError(f"approval channel must be 'question-card', got {data.get('channel')!r}")
    if data.get("action", "promote") != "promote":
        raise ValueError(f"approval action must be 'promote', got {data.get('action')!r}")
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
    approved_remote = data.get("deploy_remote_url")
    if not isinstance(approved_remote, str) or not approved_remote.strip():
        raise ValueError("approval receipt missing non-empty deploy_remote_url")
    if _normalize_git_url(approved_remote) != _normalize_git_url(deploy_remote_url):
        raise ValueError(
            f"approval deploy_remote_url {approved_remote!r} != pinned {deploy_remote_url!r}"
        )
    if data.get("deploy_branch") != deploy_branch:
        raise ValueError(f"approval deploy_branch {data.get('deploy_branch')!r} != {deploy_branch!r}")
    if data.get("target_sha") != target_sha:
        raise ValueError(f"approval target_sha {data.get('target_sha')!r} != {target_sha!r}")
    if data.get("rollout_id") != rollout_id:
        raise ValueError(f"approval rollout_id {data.get('rollout_id')!r} != {rollout_id!r}")
    if require_pins_sha256 or "pins_sha256" in data:
        if expected_pins_sha256 is None or data.get("pins_sha256") != expected_pins_sha256:
            raise ValueError(
                f"approval pins_sha256 {data.get('pins_sha256')!r} != admitted {expected_pins_sha256!r}"
            )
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
        "deploy_remote_url": approved_remote.strip(),
        "approval_sha256": digest,
        "issued_at": data.get("issued_at") or data.get("approved_at"),
    }


def _run_cmd(
    argv: list[str],
    *,
    label: str,
    capture: bool = True,
    timeout: int = 360,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, capture_output=capture, text=True, timeout=timeout, check=False, env=env)
    if proc.returncode != 0:
        detail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[:400]
        raise RuntimeError(f"{label} exited {proc.returncode}: {detail}")
    return proc


def _default_script_reader(exec_path: str) -> str:
    p = Path(exec_path)
    if not p.is_file():
        raise ValueError(f"nixos-upgrade ExecStart script does not exist or is not a file: {exec_path!r}")
    try:
        return p.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read nixos-upgrade ExecStart script {exec_path!r}: {exc}") from exc


def _extract_effective_exec_starts(unit_text: str) -> list[str]:
    """Parse `systemctl cat` respecting [Service] and drop-in `ExecStart=` reset semantics."""
    # Join systemd backslash line continuations first
    logical_lines: list[str] = []
    buf = ""
    for raw in unit_text.splitlines():
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith(("#", ";"))):
            continue
        if raw.endswith("\\"):
            buf += raw[:-1] + " "
        else:
            logical_lines.append((buf + raw).strip())
            buf = ""
    if buf.strip():
        logical_lines.append(buf.strip())

    in_service = False
    exec_starts: list[str] = []
    for line in logical_lines:
        if line.startswith("[") and line.endswith("]"):
            in_service = line == "[Service]"
            continue
        if not in_service:
            continue
        m = re.match(r"^ExecStart\s*=\s*(.*)$", line)
        if not m:
            continue
        val = m.group(1).strip()
        if val == "":
            exec_starts = []
        else:
            exec_starts.append(val)
    return exec_starts


def _strip_systemd_exec_prefixes(first_token: str) -> tuple[str, bool]:
    """Strip systemd ExecStart prefixes (@, -, :, +, !, !!). Returns (exec_path, has_at_prefix)."""
    has_at = False
    tok = first_token
    while tok and tok[0] in SYSTEMD_EXEC_PREFIXES:
        if tok[0] == "@":
            has_at = True
        tok = tok[1:]
    return tok, has_at


def _extract_flake_uris_from_tokens(tokens: list[str]) -> list[str]:
    uris: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--flake" and i + 1 < len(tokens):
            uris.append(tokens[i + 1])
            i += 2
            continue
        if tok.startswith("--flake="):
            uris.append(tok[len("--flake="):])
        i += 1
    return uris


def _extract_flake_uris_from_script(script_text: str) -> list[str]:
    """Extract all `--flake <uri>` / `--flake=<uri>` arguments passed to `nixos-rebuild` in script body."""
    # Join shell backslash continuations
    joined = re.sub(r"\\\r?\n", " ", script_text)
    uris: list[str] = []
    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "nixos-rebuild" not in line and "--flake" not in line:
            continue
        try:
            tokens = shlex.split(line, comments=False)
        except ValueError:
            # Fallback regex if shell script contains complex subshell syntax on the same line
            for m in re.finditer(r"""--flake(?:=|\s+)(?:'([^']+)'|"([^"]+)"|([^\s;&|]+))""", line):
                uri = m.group(1) or m.group(2) or m.group(3)
                if uri:
                    uris.append(uri)
            continue
        if any(Path(t).name == "nixos-rebuild" or t == "nixos-rebuild" for t in tokens):
            uris.extend(_extract_flake_uris_from_tokens(tokens))
    return uris


def _parse_flake_uri(flake_uri: str) -> tuple[str, str, str]:
    """Parse a NixOS flake URI into (canonical_repo, branch_ref, host_attr)."""
    raw = flake_uri.strip()
    if "#" not in raw:
        raise ValueError(f"flake URI {flake_uri!r} missing required #<host> attribute")
    base_and_q, attr = raw.rsplit("#", 1)
    attr = attr.strip()
    if not attr:
        raise ValueError(f"flake URI {flake_uri!r} has empty #<host> attribute")

    if "?" in base_and_q:
        base, query_str = base_and_q.split("?", 1)
        qs = parse_qs(query_str)
    else:
        base, qs = base_and_q, {}

    ref_from_query = qs.get("ref", [None])[0]

    # github:<owner>/<repo>[/<ref>] (exact fleet shape: github:djbclark/site-djbclark/deploy-vps-hub?dir=nixos#vps-hub)
    if base.startswith(("github:", "gitlab:")):
        provider, rest = base.split(":", 1)
        host_domain = "github.com" if provider == "github" else "gitlab.com"
        parts = [p for p in rest.split("/") if p]
        if len(parts) < 2:
            raise ValueError(f"malformed {provider}: flake URI {flake_uri!r}")
        canonical_repo = f"{host_domain}/{parts[0]}/{parts[1]}"
        ref_from_path = "/".join(parts[2:]) if len(parts) > 2 else None
        branch = ref_from_path or ref_from_query
        if not branch:
            raise ValueError(f"flake URI {flake_uri!r} does not pin a deploy branch")
        return canonical_repo, branch, attr

    # git+https://..., git+ssh://..., git+file://..., https://...
    canonical_repo = _canonical_repo_identity(base)
    if not ref_from_query:
        raise ValueError(f"flake URI {flake_uri!r} missing ?ref=<deploy_branch>")
    return canonical_repo, ref_from_query, attr


def _verify_upgrade_unit_target(
    *,
    host: str,
    deploy_remote_url: str,
    deploy_branch: str,
    upgrade_unit_inspect_cmd: str,
    runner,
    script_reader: Callable[[str], str] = _default_script_reader,
) -> dict[str, str]:
    """Inspect `systemctl cat nixos-upgrade.service` AND its referenced store script body."""
    proc = runner(shlex.split(upgrade_unit_inspect_cmd), label="inspect nixos-upgrade unit")
    unit_text = (proc.stdout or "").strip()
    if not unit_text:
        raise ValueError("nixos-upgrade unit inspection returned empty output")

    exec_starts = _extract_effective_exec_starts(unit_text)
    if not exec_starts:
        raise ValueError("nixos-upgrade.service has no effective ExecStart= line")

    flake_uris: list[str] = []
    inspected_scripts: list[str] = []
    for entry in exec_starts:
        tokens = shlex.split(entry)
        if not tokens:
            continue
        exec_path, _has_at = _strip_systemd_exec_prefixes(tokens[0])
        if not exec_path:
            raise ValueError(f"malformed ExecStart entry in nixos-upgrade.service: {entry!r}")
        if Path(exec_path).name == "nixos-rebuild":
            flake_uris.extend(_extract_flake_uris_from_tokens(tokens[1:]))
            inspected_scripts.append(exec_path)
        else:
            body = script_reader(exec_path)
            inspected_scripts.append(exec_path)
            flake_uris.extend(_extract_flake_uris_from_script(body))

    distinct_uris = sorted(set(flake_uris))
    if not distinct_uris:
        raise ValueError(
            f"no --flake target found in nixos-upgrade ExecStart script(s): {inspected_scripts!r}"
        )
    if len(distinct_uris) != 1:
        raise ValueError(f"ambiguous multiple --flake targets in nixos-upgrade unit: {distinct_uris!r}")

    flake_uri = distinct_uris[0]
    observed_repo, observed_branch, observed_attr = _parse_flake_uri(flake_uri)
    expected_repo = _canonical_repo_identity(deploy_remote_url)

    if observed_repo != expected_repo:
        raise ValueError(
            f"nixos-upgrade flake repo {observed_repo!r} (from {flake_uri!r}) != approved {expected_repo!r}"
        )
    if observed_branch != deploy_branch:
        raise ValueError(
            f"nixos-upgrade flake branch {observed_branch!r} (from {flake_uri!r}) != approved {deploy_branch!r}"
        )
    if observed_attr != host:
        raise ValueError(
            f"nixos-upgrade flake attribute #{observed_attr} (from {flake_uri!r}) != target host #{host}"
        )

    return {
        "exec_scripts": ",".join(inspected_scripts),
        "flake_uri": flake_uri,
        "canonical_repo": observed_repo,
        "deploy_branch": observed_branch,
        "flake_attr": observed_attr,
    }


def _parse_systemd_kv(stdout: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (stdout or "").splitlines():
        if not line.strip():
            continue
        if "=" not in line:
            raise ValueError(f"malformed systemctl key=value line: {line!r}")
        k, v = line.split("=", 1)
        key = k.strip()
        if not key:
            raise ValueError(f"empty key in systemctl key=value line: {line!r}")
        if key in out:
            raise ValueError(f"duplicate key {key!r} in systemctl output")
        out[key] = v.strip()
    return out


def _strict_path_absent(path: str, label: str, stat_fn: Callable[[str], Any] = os.lstat) -> None:
    try:
        stat_fn(path)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return
        raise ValueError(f"indeterminate {label} state at {path!r}: {exc}") from exc
    raise ValueError(
        f"unexpected {label} {path!r} exists outside a live rollback (2026-12-25 ruling #1935)"
    )


def _parse_systemd_utc_timestamp(raw: str) -> dt.datetime:
    text = (raw or "").strip()
    if text.lower() in EMPTY_ELAPSE_VALUES:
        raise ValueError(f"missing or empty systemd UTC timestamp: {raw!r}")
    if text.startswith("@") and text[1:].isdigit():
        return dt.datetime.fromtimestamp(int(text[1:]), tz=dt.timezone.utc)
    if text.isdigit():
        return dt.datetime.fromtimestamp(int(text), tz=dt.timezone.utc)
    m = SYSTEMD_UTC_RE.fullmatch(text)
    if m:
        return dt.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
    if text.endswith("Z") or "+00:00" in text:
        return mcr._parse_utc(text, "NextElapseUSecRealtime")
    raise ValueError(f"unparseable or non-UTC systemd timestamp: {raw!r}")


def _default_dropin_reader(path: str) -> str:
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"nixos-upgrade.timer hold drop-in file does not exist: {path!r}")
    try:
        return p.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read nixos-upgrade.timer hold drop-in {path!r}: {exc}") from exc


def _verify_hold_dropin_contents(body: str) -> None:
    in_timer = False
    clears_on_calendar = False
    disables_persistent = False
    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_timer = line == "[Timer]"
            continue
        if not in_timer:
            continue
        if re.match(r"^OnCalendar\s*=\s*$", line):
            clears_on_calendar = True
        elif re.match(r"^Persistent\s*=\s*(?:false|no|0)\s*$", line, re.IGNORECASE):
            disables_persistent = True
    if not clears_on_calendar or not disables_persistent:
        raise ValueError(
            f"hold drop-in {HOLD_DROPIN_PATH!r} must contain [Timer] with empty OnCalendar= and Persistent=false"
        )


def _verify_outside_reboot_window(
    local_clock: Callable[[], dt.datetime] | None = None,
    *,
    host_timezone: str | None = None,
    margin_seconds: float = DEFAULT_MIN_TIMER_MARGIN_SECONDS,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Fail closed if host local time (or any moment within `margin_seconds`) falls inside 02:30-05:30."""
    margin_s = mcr._validate_positive_finite(margin_seconds, "min_timer_margin_seconds")
    if local_clock is not None:
        sampled = local_clock()
        if sampled.tzinfo is None:
            raise ValueError("local_clock must return a timezone-aware datetime")
        if host_timezone is not None:
            try:
                tz = ZoneInfo(host_timezone)
            except (ZoneInfoNotFoundError, ValueError) as exc:
                raise ValueError(f"invalid host timezone {host_timezone!r}: {exc}") from exc
            local_now = sampled.astimezone(tz)
        else:
            local_now = sampled
    elif host_timezone is not None:
        try:
            tz = ZoneInfo(host_timezone)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"invalid host timezone {host_timezone!r}: {exc}") from exc
        base_utc = (now_utc or mcr._utc_now()).astimezone(dt.timezone.utc)
        local_now = base_utc.astimezone(tz)
    else:
        base_utc = (now_utc or mcr._utc_now()).astimezone(dt.timezone.utc)
        local_now = base_utc.astimezone()

    start_utc = local_now.astimezone(dt.timezone.utc)
    tzinfo = local_now.tzinfo
    assert tzinfo is not None
    step_s = 60.0
    offset = 0.0
    while True:
        sample = (start_utc + dt.timedelta(seconds=offset)).astimezone(tzinfo)
        minutes = sample.hour * 60 + sample.minute
        if REBOOT_GUARD_START_MIN <= minutes <= REBOOT_GUARD_END_MIN:
            raise ValueError(
                f"host local time {local_now.strftime('%H:%M %Z')} (checking +{int(offset)}s -> "
                f"{sample.strftime('%H:%M %Z')}) falls inside the 02:30-05:30 no-reboot guard window "
                "(rebootWindow 03:00-05:00 +/- 30m)"
            )
        if offset >= margin_s:
            break
        offset = min(offset + step_s, margin_s)
    return {
        "local_time": local_now.strftime("%H:%M"),
        "timezone": str(host_timezone or local_now.tzname() or "local"),
        "margin_seconds": margin_s,
        "outside_reboot_window": True,
    }


def _verify_scheduled_activation_excluded(
    *,
    timer_state_cmd: str,
    service_state_cmd: str,
    list_jobs_cmd: str,
    runner,
    dropin_reader: Callable[[str], str] = _default_dropin_reader,
) -> dict[str, Any]:
    """Fail closed unless persistent `nixos-upgrade.timer` is effectively excluded in the running
    systemd manager (NOT a shadowed /run mask while LoadState=loaded!), `nixos-upgrade.service`
    is inactive, and zero `nixos-upgrade.*` jobs are queued."""
    timer_proc = runner(shlex.split(timer_state_cmd), label="check nixos-upgrade.timer excluded")
    timer_kv = _parse_systemd_kv(timer_proc.stdout or "")
    t_active = timer_kv.get("ActiveState", "")
    t_load = timer_kv.get("LoadState", "")
    t_unit_file = timer_kv.get("UnitFileState", "")
    t_dropins = timer_kv.get("DropInPaths", "").split()
    t_cal = timer_kv.get("TimersCalendar", "").strip()
    t_next_rt = timer_kv.get("NextElapseUSecRealtime", "").strip().lower()
    t_next_mono = timer_kv.get("NextElapseUSecMonotonic", "").strip().lower()

    if t_active != "inactive":
        raise ValueError(
            f"scheduled nixos-upgrade.timer must be inactive before promotion/activation (ActiveState={t_active!r}); "
            "run nix-timer-quiesce first"
        )

    exclusion_mode: str | None = None
    if t_load == "masked":
        exclusion_mode = "masked"
    elif t_load in ("loaded", "bad-setting") and HOLD_DROPIN_PATH in t_dropins:
        if t_cal != "":
            raise ValueError(
                f"nixos-upgrade.timer drop-in {HOLD_DROPIN_PATH!r} present but TimersCalendar is still non-empty: {t_cal!r}"
            )
        if t_next_rt not in EMPTY_ELAPSE_VALUES:
            raise ValueError(
                f"nixos-upgrade.timer still has NextElapseUSecRealtime={timer_kv.get('NextElapseUSecRealtime')!r}"
            )
        if t_next_mono not in EMPTY_ELAPSE_VALUES:
            raise ValueError(
                f"nixos-upgrade.timer still has NextElapseUSecMonotonic={timer_kv.get('NextElapseUSecMonotonic')!r}"
            )
        _verify_hold_dropin_contents(dropin_reader(HOLD_DROPIN_PATH))
        exclusion_mode = "dropin-hold"
    else:
        raise ValueError(
            f"persistent nixos-upgrade.timer is NOT effectively excluded in the running systemd manager "
            f"(LoadState={t_load!r}, UnitFileState={t_unit_file!r}, DropInPaths={t_dropins!r}); "
            f"note that `systemctl mask --runtime` is shadowed by /etc/systemd/system on NixOS — "
            f"install effective drop-in {HOLD_DROPIN_PATH!r} via nix-timer-quiesce"
        )

    svc_proc = runner(shlex.split(service_state_cmd), label="check nixos-upgrade.service inactive")
    svc_kv = _parse_systemd_kv(svc_proc.stdout or "")
    s_active = svc_kv.get("ActiveState", "")
    if s_active != "inactive":
        raise ValueError(
            f"nixos-upgrade.service must be inactive before promotion/activation (ActiveState={s_active!r})"
        )

    jobs_proc = runner(shlex.split(list_jobs_cmd), label="check no queued nixos-upgrade jobs")
    for line in (jobs_proc.stdout or "").splitlines():
        if "nixos-upgrade.service" in line or "nixos-upgrade.timer" in line:
            raise ValueError(f"queued systemd job conflicts with rollout boundary: {line.strip()!r}")

    return {
        "exclusion_mode": exclusion_mode,
        "timer_active_state": t_active,
        "timer_load_state": t_load,
        "timer_unit_file_state": t_unit_file,
        "dropin_paths": t_dropins,
        "service_active_state": s_active,
        "queued_upgrade_jobs": 0,
    }


def _verify_no_upgrade_collision(
    *,
    service_state_cmd: str,
    list_jobs_cmd: str,
    timer_state_cmd: str = DEFAULT_TIMER_STATE_CMD,
    host_timezone_cmd: str = DEFAULT_HOST_TIMEZONE_CMD,
    min_timer_margin_seconds: float = DEFAULT_MIN_TIMER_MARGIN_SECONDS,
    runner,
    upgrade_hold_path: str = UPGRADE_HOLD_PATH,
    hold_dropin_path: str = HOLD_DROPIN_PATH,
    path_exists_fn: Callable[[str], bool] | None = None,
    stat_fn: Callable[[str], Any] = os.lstat,
    local_clock: Callable[[], dt.datetime] | None = None,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Forward-deploy collision guard compliant with 2026-12-25 ruling (#1935).

    NEVER stops `nixos-upgrade.timer`, installs a timer hold drop-in, or places
    `/var/lib/hermes-migration/upgrade.hold` outside a live rollback. Fails closed
    on indeterminate state, active/queued service or timer jobs, existing hold
    artifacts, insufficient margin before `NextElapseUSecRealtime`, or any point
    inside the 02:30-05:30 host-TZ reboot guard window.
    """
    margin_s = mcr._validate_positive_finite(min_timer_margin_seconds, "min_timer_margin_seconds")
    if path_exists_fn is not None:
        if path_exists_fn(upgrade_hold_path):
            raise ValueError(
                f"unexpected {upgrade_hold_path!r} exists outside a live rollback (2026-12-25 ruling #1935); "
                "remove it before ordinary forward deployment"
            )
        if path_exists_fn(hold_dropin_path):
            raise ValueError(
                f"unexpected timer hold drop-in {hold_dropin_path!r} exists outside a live rollback "
                "(2026-12-25 ruling #1935); restore nixos-upgrade.timer before ordinary forward deployment"
            )
    else:
        _strict_path_absent(upgrade_hold_path, "upgrade hold file", stat_fn=stat_fn)
        _strict_path_absent(hold_dropin_path, "timer hold drop-in", stat_fn=stat_fn)

    svc_proc = runner(shlex.split(service_state_cmd), label="check nixos-upgrade.service inactive")
    svc_kv = _parse_systemd_kv(svc_proc.stdout or "")
    s_load = svc_kv.get("LoadState", "")
    s_active = svc_kv.get("ActiveState", "")
    s_sub = svc_kv.get("SubState", "")
    if s_load != "loaded" or s_active != "inactive" or s_sub != "dead":
        raise ValueError(
            f"nixos-upgrade.service must be loaded/inactive/dead before promotion/activation "
            f"(LoadState={s_load!r}, ActiveState={s_active!r}, SubState={s_sub!r})"
        )

    jobs_proc = runner(shlex.split(list_jobs_cmd), label="check no queued nixos-upgrade jobs")
    for line in (jobs_proc.stdout or "").splitlines():
        text = line.strip()
        if not text:
            continue
        m = SYSTEMD_JOB_LINE_RE.fullmatch(text)
        if not m:
            raise ValueError(f"unparseable systemctl list-jobs output: {text!r}")
        if m.group(1) in ("nixos-upgrade.service", "nixos-upgrade.timer"):
            raise ValueError(f"queued systemd job conflicts with rollout boundary: {text!r}")

    timer_proc = runner(shlex.split(timer_state_cmd), label="check nixos-upgrade.timer state")
    timer_kv = _parse_systemd_kv(timer_proc.stdout or "")
    t_load = timer_kv.get("LoadState", "")
    t_active = timer_kv.get("ActiveState", "")
    t_sub = timer_kv.get("SubState", "")
    t_dropins = timer_kv.get("DropInPaths", "").split()
    t_next_mono = timer_kv.get("NextElapseUSecMonotonic", "").strip().lower()
    if t_load != "loaded" or t_active != "active" or t_sub != "waiting":
        raise ValueError(
            f"nixos-upgrade.timer must be loaded/active/waiting during forward deploy "
            f"(LoadState={t_load!r}, ActiveState={t_active!r}, SubState={t_sub!r})"
        )
    if hold_dropin_path in t_dropins:
        raise ValueError(
            f"unexpected timer hold drop-in {hold_dropin_path!r} loaded in DropInPaths outside a live rollback"
        )
    if t_next_mono not in EMPTY_ELAPSE_VALUES:
        raise ValueError(
            f"unexpected non-empty NextElapseUSecMonotonic={timer_kv.get('NextElapseUSecMonotonic')!r}"
        )
    next_elapse_utc = _parse_systemd_utc_timestamp(timer_kv.get("NextElapseUSecRealtime", ""))

    tz_proc = runner(shlex.split(host_timezone_cmd), label="read host timezone")
    host_tz = (tz_proc.stdout or "").strip()
    if not host_tz:
        raise ValueError("host timezone probe returned empty value")

    current_utc = (
        local_clock().astimezone(dt.timezone.utc)
        if local_clock is not None
        else (now_utc or mcr._utc_now()).astimezone(dt.timezone.utc)
    )
    margin_remaining = (next_elapse_utc - current_utc).total_seconds()
    if margin_remaining < margin_s:
        raise ValueError(
            f"nixos-upgrade.timer next elapse {mcr._format_utc(next_elapse_utc)} is only "
            f"{margin_remaining:.0f}s away (minimum margin {margin_s:.0f}s)"
        )

    window_info = _verify_outside_reboot_window(
        local_clock,
        host_timezone=host_tz,
        margin_seconds=margin_s,
        now_utc=current_utc,
    )

    return {
        "collision_guard": "no-timer-stop-1935",
        "service_load_state": s_load,
        "service_active_state": s_active,
        "service_sub_state": s_sub,
        "timer_active_state": t_active,
        "timer_sub_state": t_sub,
        "queued_upgrade_jobs": 0,
        "upgrade_hold_absent": True,
        "timer_dropin_absent": True,
        "next_elapse_utc": mcr._format_utc(next_elapse_utc),
        "margin_remaining_seconds": round(margin_remaining, 2),
        "host_timezone": host_tz,
        "reboot_window": window_info,
    }


def _recheck_boundary_margin(
    collision_info: dict[str, Any],
    *,
    min_timer_margin_seconds: float,
    local_clock: Callable[[], dt.datetime] | None = None,
    now_utc: dt.datetime | None = None,
) -> None:
    """In-process post-controller-roundtrip margin & reboot-window recheck right before mutation."""
    current_utc = (
        local_clock().astimezone(dt.timezone.utc)
        if local_clock is not None
        else (now_utc or mcr._utc_now()).astimezone(dt.timezone.utc)
    )
    next_elapse_utc = mcr._parse_utc(collision_info["next_elapse_utc"], "next_elapse_utc")
    remaining = (next_elapse_utc - current_utc).total_seconds()
    if remaining < min_timer_margin_seconds:
        raise ValueError(
            f"controller round-trip crossed into timer margin: {remaining:.0f}s < {min_timer_margin_seconds:.0f}s"
        )
    _verify_outside_reboot_window(
        local_clock,
        host_timezone=collision_info["host_timezone"],
        margin_seconds=min_timer_margin_seconds,
        now_utc=current_utc,
    )


def _verify_deploy_remote_url(
    *,
    deploy_repo: Path,
    deploy_remote: str,
    expected_remote_url: str,
    runner,
) -> str:
    proc = runner(
        ["git", "-C", str(deploy_repo), "remote", "get-url", "--push", deploy_remote],
        label="verify deploy remote push URL",
    )
    observed = (proc.stdout or "").strip()
    if not observed:
        raise ValueError(f"git remote get-url --push {deploy_remote!r} returned empty URL")
    if _normalize_git_url(observed) != _normalize_git_url(expected_remote_url):
        raise ValueError(
            f"deploy remote {deploy_remote!r} push URL {observed!r} != approved {expected_remote_url!r}"
        )
    return observed


def _verify_local_host_identity(
    *,
    host: str,
    paseo_cli: Path,
    paseo_home: Path,
    runner,
    hostname_fn: Callable[[], str] = socket.gethostname,
) -> str:
    expected_server_id = HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]
    observed_hostname = (hostname_fn() or "").strip().split(".", 1)[0]
    if observed_hostname != host:
        raise ValueError(f"executing hostname {observed_hostname!r} != target host {host!r}")

    pid_data, _ = mcr._read_regular_json(paseo_home / "paseo.pid", "local paseo.pid")
    pid_server_id = pid_data.get("serverId") or pid_data.get("server_id")
    if pid_server_id != expected_server_id:
        raise ValueError(
            f"local paseo.pid serverId {pid_server_id!r} != expected {expected_server_id!r} for {host!r}"
        )

    clean_env = dict(os.environ)
    clean_env.pop("PASEO_HOST", None)
    clean_env.pop("PASEO_AGENT_ID", None)
    clean_env["PASEO_HOME"] = str(paseo_home)
    proc = runner(
        [str(paseo_cli), "daemon", "status", "--json"],
        label="verify local daemon server_id",
        env=clean_env,
    )
    try:
        status_data = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise ValueError(f"paseo daemon status --json returned invalid JSON: {exc}") from exc
    if not isinstance(status_data, dict):
        raise ValueError("paseo daemon status --json must return a JSON object")
    daemon_obj = status_data.get("daemon") if isinstance(status_data.get("daemon"), dict) else {}
    if status_data.get("localDaemon") != "running" or status_data.get("connectedDaemon") != "reachable":
        raise ValueError(
            f"daemon not running/reachable on {host!r}: "
            f"localDaemon={status_data.get('localDaemon')!r}, "
            f"connectedDaemon={status_data.get('connectedDaemon')!r}"
        )
    status_pid = status_data.get("pid")
    file_pid = pid_data.get("pid")
    if type(status_pid) is int and status_pid > 1 and type(file_pid) is int and file_pid > 1:
        if status_pid != file_pid:
            raise ValueError(f"daemon status pid {status_pid} != paseo.pid pid {file_pid}")
    observed_sid = (
        status_data.get("serverId")
        or status_data.get("server_id")
        or daemon_obj.get("serverId")
        or daemon_obj.get("server_id")
    )
    if observed_sid != expected_server_id or observed_sid != pid_server_id:
        raise ValueError(
            f"live daemon server_id {observed_sid!r} != expected {expected_server_id!r} for {host!r}"
        )
    return observed_sid


def _verify_activated_revision(
    *,
    target_sha: str,
    verify_revision_cmd: str,
    runner,
) -> str:
    proc = runner(shlex.split(verify_revision_cmd), label="verify activated configuration-revision")
    rev = (proc.stdout or "").strip()
    if not REV_HEX_RE.fullmatch(rev) or not target_sha.startswith(rev.lower()):
        raise RuntimeError(
            f"activated NixOS configuration-revision {rev!r} does not match approved target_sha {target_sha!r}"
        )
    return rev.lower()


def _request_authoritative_grant(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    target_sha: str,
    rollout_id: str,
    phase: str,
    expect_pins_sha256: str,
    expect_scope: str,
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
        "--expect-pins-sha256", expect_pins_sha256,
        "--expect-scope", expect_scope,
    ]
    if repo_root is not None:
        argv.extend(["--repo-root", str(repo_root)])
    try:
        proc = runner(argv, label=f"authoritative controller-grant ({phase})")
    except Exception as exc:
        raise ControllerRefusedError(str(exc)) from exc
    try:
        grant = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ControllerRefusedError(f"authoritative controller-grant returned invalid JSON: {exc}") from exc
    if not isinstance(grant, dict) or grant.get("ok") is not True:
        raise ControllerRefusedError(f"authoritative controller refused grant ({phase}): {grant!r}")
    if grant.get("host") != host or grant.get("target_sha") != target_sha or grant.get("phase") != phase:
        raise ControllerRefusedError(f"authoritative grant binding mismatch: {grant!r}")
    if grant.get("rollout_id") != rollout_id:
        raise ControllerRefusedError(f"authoritative grant rollout_id {grant.get('rollout_id')!r} != {rollout_id!r}")
    if grant.get("pins_sha256") != expect_pins_sha256:
        raise ControllerRefusedError(
            f"authoritative grant pins_sha256 {grant.get('pins_sha256')!r} != {expect_pins_sha256!r}"
        )
    if grant.get("rollout_scope") != expect_scope:
        raise ControllerRefusedError(
            f"authoritative grant rollout_scope {grant.get('rollout_scope')!r} != {expect_scope!r}"
        )
    expires = mcr._parse_utc(grant.get("expires_at"), "grant.expires_at")
    current = (now or mcr._utc_now()).astimezone(dt.timezone.utc)
    if current > expires:
        raise ControllerRefusedError(f"authoritative grant already expired at {grant.get('expires_at')}")
    return grant


def _consume_authoritative_grant(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    grant_id: str,
    target_sha: str,
    rollout_id: str,
    phase: str,
    expect_pins_sha256: str,
    expect_scope: str,
    repo_root: Path | None,
    runner,
) -> dict[str, Any]:
    argv = [
        *shlex.split(controller_cmd),
        "controller-consume",
        "--control-dir", controller_dir,
        "--host", host,
        "--grant-id", grant_id,
        "--target-sha", target_sha,
        "--phase", phase,
        "--expect-pins-sha256", expect_pins_sha256,
        "--expect-scope", expect_scope,
    ]
    if repo_root is not None:
        argv.extend(["--repo-root", str(repo_root)])
    try:
        proc = runner(argv, label=f"authoritative controller-consume ({phase})")
    except Exception as exc:
        raise ControllerRefusedError(str(exc)) from exc
    try:
        consumed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ControllerRefusedError(f"authoritative controller-consume returned invalid JSON: {exc}") from exc
    if not isinstance(consumed, dict) or consumed.get("ok") is not True or consumed.get("status") != "CONSUMED":
        raise ControllerRefusedError(f"authoritative controller refused consume ({phase}): {consumed!r}")
    if (
        consumed.get("host") != host
        or consumed.get("grant_id") != grant_id
        or consumed.get("target_sha") != target_sha
        or consumed.get("phase") != phase
        or consumed.get("rollout_id") != rollout_id
        or consumed.get("pins_sha256") != expect_pins_sha256
        or consumed.get("rollout_scope") != expect_scope
    ):
        raise ControllerRefusedError(f"authoritative consume binding mismatch: {consumed!r}")
    return consumed


def _acquire_and_consume_grant(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    target_sha: str,
    rollout_id: str,
    phase: str,
    expect_pins_sha256: str,
    expect_scope: str,
    repo_root: Path | None,
    runner,
    pre_held_grants: dict[str, str] | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Immediately before mutation, acquire (if not pre-held) and atomically consume the grant."""
    if pre_held_grants and phase in pre_held_grants:
        grant_id = pre_held_grants[phase]
    else:
        grant = _request_authoritative_grant(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            target_sha=target_sha,
            rollout_id=rollout_id,
            phase=phase,
            expect_pins_sha256=expect_pins_sha256,
            expect_scope=expect_scope,
            repo_root=repo_root,
            runner=runner,
            now=now,
        )
        grant_id = grant["grant_id"]
    return _consume_authoritative_grant(
        controller_cmd=controller_cmd,
        controller_dir=controller_dir,
        host=host,
        grant_id=grant_id,
        target_sha=target_sha,
        rollout_id=rollout_id,
        phase=phase,
        expect_pins_sha256=expect_pins_sha256,
        expect_scope=expect_scope,
        repo_root=repo_root,
        runner=runner,
    )


def _complete_authoritative_operation(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    grant_id: str,
    phase: str,
    outcome: str,
    observed_revision: str,
    reason: str | None,
    runner,
) -> dict[str, Any]:
    argv = [
        *shlex.split(controller_cmd),
        "controller-complete",
        "--control-dir", controller_dir,
        "--host", host,
        "--grant-id", grant_id,
        "--phase", phase,
        "--outcome", outcome,
        "--observed-revision", observed_revision,
    ]
    if reason:
        argv.extend(["--reason", reason])
    proc = runner(argv, label=f"authoritative controller-complete ({phase}:{outcome})")
    return json.loads(proc.stdout)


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


@contextlib.contextmanager
def _run_dir_lock(run_dir: Path):
    lock_path = run_dir / ".pre-promote-deploy-sha.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _write_exclusive_0600_with_sidecar(out_path: Path, payload: dict[str, Any]) -> str:
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            out_path.unlink()
        except OSError:
            pass
        raise
    sidecar = out_path.with_name(out_path.name + ".sha256")
    mcr._atomic_write_0600(sidecar, f"{digest}  {out_path.name}\n".encode("utf-8"))
    return digest


def _record_pre_promote_deploy_sha(
    *,
    host: str,
    rollout_id: str,
    run_dir: Path,
    deploy_repo: Path,
    deploy_remote: str,
    push_url: str,
    deploy_branch: str,
    target_sha: str,
    runner,
    now: dt.datetime | None = None,
) -> Path:
    """Capture or validate the immutable pre-promote rollback SHA receipt against the verified push URL.

    Serialized under `$RUN/.pre-promote-deploy-sha.lock`:
    - First capture: queries exact `push_url`, requires an existing 40-char lowercase hex
      `previous_deploy_sha` != `target_sha`, and writes `$RUN/pre-promote-deploy-sha.json`
      create-exclusively (`O_CREAT | O_EXCL`, mode 0600) plus mandatory `.sha256` sidecar.
    - Subsequent retry/readmission in the same `$RUN`: NEVER overwrites; verifies `.sha256`
      and all binding fields (`host`, `rollout_id`, `deploy_branch`, normalized `push_url`,
      and `previous_deploy_sha` != `target_sha`).
    """
    out_path = run_dir / "pre-promote-deploy-sha.json"
    with _run_dir_lock(run_dir):
        if out_path.exists() or out_path.is_symlink():
            existing, digest = mcr._read_regular_json(out_path, "pre-promote deploy SHA receipt")
            mcr._verify_mandatory_sidecar(out_path, digest, "pre-promote deploy SHA receipt")
            if existing.get("schema") != 1:
                raise ValueError(f"unsupported pre-promote receipt schema: {existing.get('schema')!r}")
            if existing.get("host") != host:
                raise ValueError(f"pre-promote receipt host {existing.get('host')!r} != {host!r}")
            if existing.get("rollout_id") != rollout_id:
                raise ValueError(
                    f"pre-promote receipt rollout_id {existing.get('rollout_id')!r} != {rollout_id!r}"
                )
            if existing.get("deploy_branch") != deploy_branch:
                raise ValueError(
                    f"pre-promote receipt deploy_branch {existing.get('deploy_branch')!r} != {deploy_branch!r}"
                )
            rec_url = existing.get("deploy_remote_url")
            if not isinstance(rec_url, str) or _normalize_git_url(rec_url) != _normalize_git_url(push_url):
                raise ValueError(
                    f"pre-promote receipt deploy_remote_url {rec_url!r} != verified push URL {push_url!r}"
                )
            prev = existing.get("previous_deploy_sha")
            if not isinstance(prev, str) or not SHA40_RE.match(prev):
                raise ValueError(f"pre-promote receipt has invalid previous_deploy_sha: {prev!r}")
            if prev == target_sha:
                raise ValueError(
                    f"pre-promote receipt previous_deploy_sha {prev!r} equals target_sha {target_sha!r}"
                )
            return out_path

        target_ref = f"refs/heads/{deploy_branch}"
        proc = runner(
            ["git", "-C", str(deploy_repo), "ls-remote", "--heads", push_url, target_ref],
            label="record pre-promote deploy branch SHA",
        )
        prev_sha: str | None = None
        for line in (proc.stdout or "").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] == target_ref:
                prev_sha = parts[0].strip()
                break
        if not prev_sha or not SHA40_RE.match(prev_sha):
            raise ValueError(
                f"verified push URL {push_url!r} has no existing 40-char hex {target_ref!r} head "
                f"(observed {prev_sha!r}); refusing to push without a rollback baseline SHA"
            )
        if prev_sha == target_sha:
            raise ValueError(
                f"verified push URL {push_url!r} {target_ref!r} is already at target_sha {target_sha!r}; "
                "refusing to record target_sha as its own rollback baseline"
            )
        record = {
            "schema": 1,
            "host": host,
            "rollout_id": rollout_id,
            "deploy_remote": deploy_remote,
            "deploy_remote_url": push_url,
            "deploy_branch": deploy_branch,
            "previous_deploy_sha": prev_sha,
            "target_sha": target_sha,
            "recorded_at": mcr._format_utc(now or mcr._utc_now()),
        }
        _write_exclusive_0600_with_sidecar(out_path, record)
        return out_path


def _verify_remote_deploy_sha(
    *,
    deploy_repo: Path | None,
    push_url: str,
    deploy_branch: str,
    expected_sha: str,
    runner,
) -> str:
    target_ref = f"refs/heads/{deploy_branch}"
    cmd = ["git"]
    if deploy_repo is not None:
        cmd.extend(["-C", str(deploy_repo)])
    cmd.extend(["ls-remote", "--heads", push_url, target_ref])
    proc = runner(cmd, label="verify promoted deploy branch SHA")
    observed: str | None = None
    for line in (proc.stdout or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == target_ref:
            observed = parts[0].strip()
            break
    if observed != expected_sha:
        raise RuntimeError(
            f"verified push URL {push_url!r} {target_ref!r} head {observed!r} != approved target_sha {expected_sha!r}"
        )
    return observed


def _verify_promote_receipt(
    *,
    receipt_path: Path,
    host: str,
    rollout_id: str,
    deploy_remote_url: str,
    deploy_branch: str,
    target_sha: str,
    pins_sha256: str,
) -> dict[str, Any]:
    data, digest = mcr._read_regular_json(receipt_path, "promote receipt")
    mcr._verify_mandatory_sidecar(receipt_path, digest, "promote receipt")
    if data.get("schema") != 1 or data.get("ok") is not True:
        raise ValueError("promote receipt must have schema=1 and ok=True")
    if data.get("host") != host:
        raise ValueError(f"promote receipt host {data.get('host')!r} != {host!r}")
    if data.get("rollout_id") != rollout_id:
        raise ValueError(f"promote receipt rollout_id {data.get('rollout_id')!r} != {rollout_id!r}")
    if _normalize_git_url(str(data.get("deploy_remote_url") or "")) != _normalize_git_url(deploy_remote_url):
        raise ValueError("promote receipt deploy_remote_url mismatch")
    if data.get("deploy_branch") != deploy_branch:
        raise ValueError("promote receipt deploy_branch mismatch")
    if data.get("promoted_sha") != target_sha:
        raise ValueError("promote receipt promoted_sha mismatch")
    if data.get("pins_sha256") != pins_sha256:
        raise ValueError(f"promote receipt pins_sha256 {data.get('pins_sha256')!r} != {pins_sha256!r}")
    return data


def _wrap_ssh_cmd(target_ssh: str | None, cmd: str) -> str:
    if not target_ssh:
        return cmd
    return f"ssh {shlex.quote(target_ssh)} {shlex.quote(cmd)}"


def _check_not_unexpectedly_activated(
    *,
    target_sha: str,
    verify_revision_cmd: str,
    runner,
) -> None:
    proc = runner(shlex.split(verify_revision_cmd), label="check not already activated")
    rev = (proc.stdout or "").strip().lower()
    if REV_HEX_RE.fullmatch(rev) and target_sha.startswith(rev):
        raise RuntimeError(
            f"unexpected_activation: host configuration-revision {rev!r} already matches target_sha {target_sha!r}; "
            "scheduled upgrade likely fired between promotion and activation — reconcile before starting unit"
        )


def run_linux_promote(
    *,
    host: str,
    run_dir: Path,
    paseo_home: Path,
    paseo_cli: Path,
    deploy_repo: Path | None,
    deploy_branch: str,
    deploy_remote: str,
    target_sha: str,
    approval_file: Path,
    receipt_path: Path | None = None,
    pins_file: Path,
    control_state_path: Path,
    kit_manifest_path: Path,
    controller_cmd: str,
    controller_dir: str,
    repo_root: Path | None = None,
    mode: str = "full",
    target_ssh: str | None = None,
    promote_receipt_path: Path | None = None,
    upgrade_cmd: str = "systemctl start nixos-upgrade.service",
    upgrade_unit_inspect_cmd: str = "systemctl cat nixos-upgrade.service",
    timer_state_cmd: str = DEFAULT_TIMER_STATE_CMD,
    service_state_cmd: str = "systemctl show -p ActiveState -p SubState -p LoadState nixos-upgrade.service",
    list_jobs_cmd: str = "systemctl list-jobs --no-legend",
    host_timezone_cmd: str = DEFAULT_HOST_TIMEZONE_CMD,
    min_timer_margin_seconds: float = DEFAULT_MIN_TIMER_MARGIN_SECONDS,
    verify_revision_cmd: str = "nixos-version --configuration-revision",
    apply: bool = False,
    control_max_age_minutes: float = mcr.DEFAULT_CONTROL_MAX_AGE_MINUTES,
    approval_max_age_minutes: float = DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    python_bin: str = sys.executable,
    runner=_run_cmd,
    hostname_fn: Callable[[], str] = socket.gethostname,
    script_reader: Callable[[str], str] = _default_script_reader,
    dropin_reader: Callable[[str], str] = _default_dropin_reader,
    upgrade_hold_path: str = UPGRADE_HOLD_PATH,
    hold_dropin_path: str = HOLD_DROPIN_PATH,
    path_exists_fn: Callable[[str], bool] | None = None,
    stat_fn: Callable[[str], Any] = os.lstat,
    local_clock: Callable[[], dt.datetime] | None = None,
    pre_held_grants: dict[str, str] | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if host not in HOST_DEPLOY_CONTRACTS:
        raise ValueError(f"host must be one of {NIX_HOSTS}, got {host!r}")
    if mode not in PROMOTE_MODES:
        raise ValueError(f"mode must be one of {PROMOTE_MODES}, got {mode!r}")
    expected_branch = HOST_DEPLOY_CONTRACTS[host]["deploy_branch"]
    if deploy_branch != expected_branch:
        raise ValueError(
            f"deploy_branch {deploy_branch!r} violates host contract for {host!r} (expected {expected_branch!r})"
        )
    if not run_dir.is_dir():
        raise ValueError(f"run_dir is not an existing directory: {run_dir}")
    if mode in ("full", "promote-only") and (deploy_repo is None or not deploy_repo.is_dir()):
        raise ValueError(f"--deploy-repo is required for mode {mode!r}")
    if not controller_cmd.strip() or not controller_dir.strip():
        raise ValueError("--controller-cmd and --controller-dir are required for authoritative controller checks")
    mcr._validate_positive_finite(min_timer_margin_seconds, "min_timer_margin_seconds")

    # Gate 1: Explicit scope/receipt contract; load pins ONCE through admission verifier (no disk re-read!)
    raw_pins, _ = mcr.load_pins(pins_file)
    is_linux_only = raw_pins.get("rollout_scope") == "linux-only"
    if is_linux_only and receipt_path is not None:
        raise ValueError("--receipt must be omitted when pins_file sets rollout_scope='linux-only'")
    if not is_linux_only and receipt_path is None:
        raise ValueError("--receipt is required unless pins_file sets rollout_scope='linux-only'")

    if is_linux_only:
        admission = mcr.verify_linux_admission(
            host=host,
            pins_file=pins_file,
            control_state_path=control_state_path,
            kit_manifest_path=kit_manifest_path,
            repo_root=repo_root,
            control_max_age_minutes=control_max_age_minutes,
            now=now,
        )
    else:
        assert receipt_path is not None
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
    admitted_pins = admission["pins"]
    admitted_pins_sha = admission["pins_sha256"]
    admitted_scope = admission["rollout_scope"]
    expected_remote_url = _expected_remote_url_from_pins_obj(admitted_pins, host)

    # Gate 2: Controller-issued question-card approval receipt (+ mandatory .sha256 sidecar)
    approval = verify_operator_approval(
        approval_file=approval_file,
        host=host,
        deploy_remote_url=expected_remote_url,
        deploy_branch=deploy_branch,
        target_sha=target_sha,
        rollout_id=admission["rollout_id"],
        expected_pins_sha256=admitted_pins_sha,
        require_pins_sha256=is_linux_only,
        max_age_minutes=approval_max_age_minutes,
        now=now,
    )

    eff_promote_receipt = promote_receipt_path or (run_dir / "promote-receipt.json")
    observed_remote_url = expected_remote_url
    target_binding: dict[str, str] | None = None

    # Gate 3: Commit, flake.lock binding, and push remote URL (full / promote-only) OR promote receipt (activate-only)
    if mode in ("full", "promote-only"):
        assert deploy_repo is not None
        rev_proc = runner(
            ["git", "-C", str(deploy_repo), "rev-parse", "--verify", f"{target_sha}^{{commit}}"],
            label="verify target_sha in deploy_repo",
        )
        resolved_sha = (rev_proc.stdout or "").strip()
        if resolved_sha != target_sha:
            raise ValueError(f"deploy_repo commit {resolved_sha!r} != approved target_sha {target_sha!r}")
        observed_remote_url = _verify_deploy_remote_url(
            deploy_repo=deploy_repo,
            deploy_remote=deploy_remote,
            expected_remote_url=expected_remote_url,
            runner=runner,
        )
        target_binding = _verify_target_commit_binding(
            deploy_repo=deploy_repo,
            target_sha=target_sha,
            host=host,
            deploy_branch=deploy_branch,
            expected_remote_url=observed_remote_url,
            pins=admitted_pins,
            runner=runner,
        )
    else:
        _verify_promote_receipt(
            receipt_path=eff_promote_receipt,
            host=host,
            rollout_id=admission["rollout_id"],
            deploy_remote_url=expected_remote_url,
            deploy_branch=deploy_branch,
            target_sha=target_sha,
            pins_sha256=admitted_pins_sha,
        )
        _verify_remote_deploy_sha(
            deploy_repo=deploy_repo,
            push_url=expected_remote_url,
            deploy_branch=deploy_branch,
            expected_sha=target_sha,
            runner=runner,
        )

    eff_unit_cmd = _wrap_ssh_cmd(target_ssh if mode == "promote-only" else None, upgrade_unit_inspect_cmd)
    eff_svc_cmd = _wrap_ssh_cmd(target_ssh if mode == "promote-only" else None, service_state_cmd)
    eff_jobs_cmd = _wrap_ssh_cmd(target_ssh if mode == "promote-only" else None, list_jobs_cmd)
    eff_timer_cmd = _wrap_ssh_cmd(target_ssh if mode == "promote-only" else None, timer_state_cmd)
    eff_tz_cmd = _wrap_ssh_cmd(target_ssh if mode == "promote-only" else None, host_timezone_cmd)
    eff_rev_cmd = _wrap_ssh_cmd(target_ssh if mode == "promote-only" else None, verify_revision_cmd)

    # Gate 4: Target host identity (local in full/activate-only; optional SSH probe in promote-only)
    if mode == "promote-only" and target_ssh:
        expected_sid = HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]
        id_proc = runner(
            shlex.split(_wrap_ssh_cmd(target_ssh, f"{shlex.quote(str(paseo_cli))} daemon status --json")),
            label="verify remote daemon server_id",
        )
        status_data = json.loads(id_proc.stdout or "")
        if status_data.get("localDaemon") != "running" or status_data.get("connectedDaemon") != "reachable":
            raise ValueError(f"remote daemon not running/reachable on {target_ssh!r}")
        observed_server_id = status_data.get("serverId") or status_data.get("server_id")
        if observed_server_id != expected_sid:
            raise ValueError(f"remote daemon server_id {observed_server_id!r} != expected {expected_sid!r}")
    else:
        observed_server_id = _verify_local_host_identity(
            host=host,
            paseo_cli=paseo_cli,
            paseo_home=paseo_home,
            runner=runner,
            hostname_fn=hostname_fn,
        )

    # Gate 5: Inspect stock NixOS unit ExecStart store script --flake target
    unit_info = _verify_upgrade_unit_target(
        host=host,
        deploy_remote_url=expected_remote_url,
        deploy_branch=deploy_branch,
        upgrade_unit_inspect_cmd=eff_unit_cmd,
        runner=runner,
        script_reader=script_reader,
    )

    # Gate 6: Strict #1935 collision guard + next-elapse margin + host-TZ 02:30-05:30 guard
    collision_info = _verify_no_upgrade_collision(
        service_state_cmd=eff_svc_cmd,
        list_jobs_cmd=eff_jobs_cmd,
        timer_state_cmd=eff_timer_cmd,
        host_timezone_cmd=eff_tz_cmd,
        min_timer_margin_seconds=min_timer_margin_seconds,
        runner=runner,
        upgrade_hold_path=upgrade_hold_path,
        hold_dropin_path=hold_dropin_path,
        path_exists_fn=path_exists_fn,
        stat_fn=stat_fn,
        local_clock=local_clock,
        now_utc=now,
    )

    # Gate 7: Fresh quiet-gate check BEFORE acquiring/consuming any grant
    quiet_argv = [
        python_bin, "-I", "-B", str(HERE / "fork10_quiet_gate.py"),
        "--run-dir", str(run_dir),
        "--paseo-home", str(paseo_home),
        "--paseo-cli", str(paseo_cli),
        "--check",
    ]
    runner(quiet_argv, label="fork10_quiet_gate --check")

    if not apply:
        check_phase = "pre-activate" if mode == "activate-only" else "pre-promote"
        check_grant = _request_authoritative_grant(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            target_sha=target_sha,
            rollout_id=admission["rollout_id"],
            phase=check_phase,
            expect_pins_sha256=admitted_pins_sha,
            expect_scope=admitted_scope,
            repo_root=repo_root,
            runner=runner,
            now=now,
        )
        return {
            "ok": True,
            "mode": "check",
            "promote_mode": mode,
            "host": host,
            "server_id": observed_server_id,
            "deploy_remote_url": observed_remote_url,
            "deploy_branch": deploy_branch,
            "flake_uri": unit_info["flake_uri"],
            "target_binding": target_binding,
            "reboot_window": collision_info["reboot_window"],
            "upgrade_collision_guard": collision_info,
            "target_sha": target_sha,
            "rollout_id": admission["rollout_id"],
            "rollout_scope": admitted_scope,
            "pins_sha256": admitted_pins_sha,
            "approval_id": approval["approval_id"],
            "question_card_id": approval["question_card_id"],
            "pre_promote_grant_id": check_grant["grant_id"],
        }

    before_path = run_dir / "readiness-before.json"
    after_path = run_dir / "readiness-after.json"
    pre_promote_sha_path: Path | None = None
    pre_promote_consumed: dict[str, Any] | None = None
    pre_activate_consumed: dict[str, Any] | None = None
    verified_sha: str | None = None
    activated_rev: str | None = None
    active_in_flight: tuple[str, str] | None = None
    try:
        if mode in ("full", "promote-only"):
            assert deploy_repo is not None
            pre_promote_sha_path = _record_pre_promote_deploy_sha(
                host=host,
                rollout_id=admission["rollout_id"],
                run_dir=run_dir,
                deploy_repo=deploy_repo,
                deploy_remote=deploy_remote,
                push_url=observed_remote_url,
                deploy_branch=deploy_branch,
                target_sha=target_sha,
                runner=runner,
                now=now,
            )
            # Re-verify collision + margin at exact pre-promote boundary
            collision_info = _verify_no_upgrade_collision(
                service_state_cmd=eff_svc_cmd,
                list_jobs_cmd=eff_jobs_cmd,
                timer_state_cmd=eff_timer_cmd,
                host_timezone_cmd=eff_tz_cmd,
                min_timer_margin_seconds=min_timer_margin_seconds,
                runner=runner,
                upgrade_hold_path=upgrade_hold_path,
                hold_dropin_path=hold_dropin_path,
                path_exists_fn=path_exists_fn,
                stat_fn=stat_fn,
                local_clock=local_clock,
                now_utc=now,
            )
            pre_promote_consumed = _acquire_and_consume_grant(
                controller_cmd=controller_cmd,
                controller_dir=controller_dir,
                host=host,
                target_sha=target_sha,
                rollout_id=admission["rollout_id"],
                phase="pre-promote",
                expect_pins_sha256=admitted_pins_sha,
                expect_scope=admitted_scope,
                repo_root=repo_root,
                runner=runner,
                pre_held_grants=pre_held_grants,
                now=now,
            )
            active_in_flight = ("pre-promote", pre_promote_consumed["grant_id"])
            _recheck_boundary_margin(
                collision_info,
                min_timer_margin_seconds=min_timer_margin_seconds,
                local_clock=local_clock,
                now_utc=now,
            )
            runner(
                [
                    "git", "-C", str(deploy_repo), "push", observed_remote_url,
                    f"{target_sha}:refs/heads/{deploy_branch}",
                ],
                label="deploy branch promotion push",
            )
            verified_sha = _verify_remote_deploy_sha(
                deploy_repo=deploy_repo,
                push_url=observed_remote_url,
                deploy_branch=deploy_branch,
                expected_sha=target_sha,
                runner=runner,
            )
            _complete_authoritative_operation(
                controller_cmd=controller_cmd,
                controller_dir=controller_dir,
                host=host,
                grant_id=pre_promote_consumed["grant_id"],
                phase="pre-promote",
                outcome="succeeded",
                observed_revision=verified_sha,
                reason=None,
                runner=runner,
            )
            active_in_flight = None
            if mode == "promote-only":
                receipt_obj = {
                    "schema": 1,
                    "ok": True,
                    "host": host,
                    "server_id": observed_server_id,
                    "rollout_id": admission["rollout_id"],
                    "rollout_scope": admitted_scope,
                    "pins_sha256": admitted_pins_sha,
                    "deploy_remote_url": observed_remote_url,
                    "deploy_branch": deploy_branch,
                    "promoted_sha": verified_sha,
                    "pre_promote_grant_id": pre_promote_consumed["grant_id"],
                    "pre_promote_deploy_sha_file": str(pre_promote_sha_path),
                    "recorded_at": mcr._format_utc(now or mcr._utc_now()),
                }
                mcr._write_json_with_sidecar(eff_promote_receipt, receipt_obj)
                return {**receipt_obj, "mode": "promote-only", "promote_receipt": str(eff_promote_receipt)}

        # Step B: Pre-activation checks ALL complete BEFORE acquiring/consuming pre-activate grant
        _verify_local_host_identity(
            host=host,
            paseo_cli=paseo_cli,
            paseo_home=paseo_home,
            runner=runner,
            hostname_fn=hostname_fn,
        )
        _verify_upgrade_unit_target(
            host=host,
            deploy_remote_url=expected_remote_url,
            deploy_branch=deploy_branch,
            upgrade_unit_inspect_cmd=eff_unit_cmd,
            runner=runner,
            script_reader=script_reader,
        )
        _check_not_unexpectedly_activated(
            target_sha=target_sha,
            verify_revision_cmd=eff_rev_cmd,
            runner=runner,
        )
        collision_info = _verify_no_upgrade_collision(
            service_state_cmd=eff_svc_cmd,
            list_jobs_cmd=eff_jobs_cmd,
            timer_state_cmd=eff_timer_cmd,
            host_timezone_cmd=eff_tz_cmd,
            min_timer_margin_seconds=min_timer_margin_seconds,
            runner=runner,
            upgrade_hold_path=upgrade_hold_path,
            hold_dropin_path=hold_dropin_path,
            path_exists_fn=path_exists_fn,
            stat_fn=stat_fn,
            local_clock=local_clock,
            now_utc=now,
        )
        runner(quiet_argv, label="fork10_quiet_gate --check (pre-upgrade)")
        cap_proc = runner(
            [
                python_bin, "-I", "-B", str(HERE / "fork10_wait_ready.py"),
                "--paseo-home", str(paseo_home),
                "--capture",
            ],
            label="fork10_wait_ready --capture",
        )
        mcr._atomic_write_0600(before_path, (cap_proc.stdout or "").encode("utf-8"))

        # Step C: VERY LAST pre-activation call -> serialized controller-consume (pre-activate)
        pre_activate_consumed = _acquire_and_consume_grant(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            target_sha=target_sha,
            rollout_id=admission["rollout_id"],
            phase="pre-activate",
            expect_pins_sha256=admitted_pins_sha,
            expect_scope=admitted_scope,
            repo_root=repo_root,
            runner=runner,
            pre_held_grants=pre_held_grants,
            now=now,
        )
        active_in_flight = ("pre-activate", pre_activate_consumed["grant_id"])
        _recheck_boundary_margin(
            collision_info,
            min_timer_margin_seconds=min_timer_margin_seconds,
            local_clock=local_clock,
            now_utc=now,
        )
        runner(shlex.split(upgrade_cmd), label="nixos-upgrade activation")

        # Step D: Readiness wait + post-activation configuration-revision verification + terminal reconcile
        wait_proc = runner(
            [
                python_bin, "-I", "-B", str(HERE / "fork10_wait_ready.py"),
                "--paseo-home", str(paseo_home),
                "--before", str(before_path),
            ],
            label="fork10_wait_ready --before",
        )
        mcr._atomic_write_0600(after_path, (wait_proc.stdout or "").encode("utf-8"))
        activated_rev = _verify_activated_revision(
            target_sha=target_sha,
            verify_revision_cmd=eff_rev_cmd,
            runner=runner,
        )
        _complete_authoritative_operation(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            grant_id=pre_activate_consumed["grant_id"],
            phase="pre-activate",
            outcome="succeeded",
            observed_revision=activated_rev,
            reason=None,
            runner=runner,
        )
        active_in_flight = None
    except ControllerRefusedError as exc:
        mcr.revoke_admission(
            control_state_path=control_state_path,
            host=host,
            reason=f"controller refused {host}: {exc}",
            rollout_id=admission["rollout_id"],
            now=now,
        )
        raise
    except Exception as exc:
        reason = f"linux_promote failed on {host}: {exc}"
        mcr.revoke_admission(
            control_state_path=control_state_path,
            host=host,
            reason=reason,
            rollout_id=admission["rollout_id"],
            now=now,
        )
        if active_in_flight is not None:
            phase_name, gid = active_in_flight
            _complete_authoritative_operation(
                controller_cmd=controller_cmd,
                controller_dir=controller_dir,
                host=host,
                grant_id=gid,
                phase=phase_name,
                outcome="failed",
                observed_revision="failed",
                reason=reason,
                runner=runner,
            )
        else:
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
        "mode": mode if mode != "full" else "apply",
        "host": host,
        "server_id": observed_server_id,
        "deploy_remote_url": observed_remote_url,
        "deploy_branch": deploy_branch,
        "flake_uri": unit_info["flake_uri"],
        "target_binding": target_binding,
        "promoted_sha": verified_sha or target_sha,
        "activated_revision": activated_rev,
        "rollout_id": admission["rollout_id"],
        "rollout_scope": admitted_scope,
        "pins_sha256": admitted_pins_sha,
        "approval_id": approval["approval_id"],
        "question_card_id": approval["question_card_id"],
        "pre_promote_grant_id": pre_promote_consumed["grant_id"] if pre_promote_consumed else None,
        "pre_activate_grant_id": pre_activate_consumed["grant_id"] if pre_activate_consumed else None,
        "pre_promote_deploy_sha_file": str(pre_promote_sha_path) if pre_promote_sha_path else None,
        "readiness_before": str(before_path),
        "readiness_after": str(after_path),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, choices=NIX_HOSTS)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--paseo-home", required=True, type=Path)
    parser.add_argument("--paseo-cli", type=Path, default=Path("/run/current-system/sw/bin/paseo"))
    parser.add_argument("--deploy-repo", type=Path, default=None)
    parser.add_argument("--deploy-branch", required=True)
    parser.add_argument("--deploy-remote", default="origin")
    parser.add_argument("--target-sha", required=True)
    parser.add_argument("--approval-file", required=True, type=Path)
    parser.add_argument("--receipt", type=Path, default=None)
    parser.add_argument("--pins-file", required=True, type=Path)
    parser.add_argument("--control-state", required=True, type=Path)
    parser.add_argument("--kit-manifest", required=True, type=Path)
    parser.add_argument("--controller-cmd", required=True)
    parser.add_argument("--controller-dir", required=True)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--mode", default="full", choices=PROMOTE_MODES)
    parser.add_argument("--target-ssh", default=None)
    parser.add_argument("--promote-receipt", type=Path, default=None)
    parser.add_argument("--upgrade-cmd", default="systemctl start nixos-upgrade.service")
    parser.add_argument("--upgrade-unit-inspect-cmd", default="systemctl cat nixos-upgrade.service")
    parser.add_argument(
        "--timer-state-cmd",
        default=DEFAULT_TIMER_STATE_CMD,
    )
    parser.add_argument(
        "--service-state-cmd",
        default="systemctl show -p ActiveState -p SubState -p LoadState nixos-upgrade.service",
    )
    parser.add_argument("--list-jobs-cmd", default="systemctl list-jobs --no-legend")
    parser.add_argument("--host-timezone-cmd", default=DEFAULT_HOST_TIMEZONE_CMD)
    parser.add_argument("--min-timer-margin-seconds", type=float, default=DEFAULT_MIN_TIMER_MARGIN_SECONDS)
    parser.add_argument("--verify-revision-cmd", default="nixos-version --configuration-revision")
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
            mode=args.mode,
            target_ssh=args.target_ssh,
            promote_receipt_path=args.promote_receipt,
            upgrade_cmd=args.upgrade_cmd,
            upgrade_unit_inspect_cmd=args.upgrade_unit_inspect_cmd,
            timer_state_cmd=args.timer_state_cmd,
            service_state_cmd=args.service_state_cmd,
            list_jobs_cmd=args.list_jobs_cmd,
            host_timezone_cmd=args.host_timezone_cmd,
            min_timer_margin_seconds=args.min_timer_margin_seconds,
            verify_revision_cmd=args.verify_revision_cmd,
            apply=args.apply,
            control_max_age_minutes=args.control_max_age_minutes,
            approval_max_age_minutes=args.approval_max_age_minutes,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
