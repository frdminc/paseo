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
   - active timer collision guard per 2026-12-25 ruling #1935 (no timer stop/masking during
     forward promotion; `nixos-upgrade.service` inactive, zero queued `nixos-upgrade.*` jobs,
     target UTC margin, and host-TZ reboot-window check) BEFORE push AND BEFORE activation,
   - deterministic `git push <target_sha>:refs/heads/<deploy_branch>` + `git ls-remote` head equality,
   - post-activation `nixos-version --configuration-revision` matches `target_sha`,
5. Gate ordering: quiet checks, host identity checks, unit store-script inspection,
   active timer collision guard, and readiness baseline capture all complete BEFORE the final
   serialized authoritative `controller-consume` (`IN_FLIGHT` transition) immediately
   preceding `git push` (`pre-promote`) and immediately preceding launching the fenced
   pinned-SHA transient switch (`systemd-run --wait --pipe --unit=paseo-promote-<host>-<grant_id>-<launch_id>.service -- /run/current-system/sw/bin/nixos-rebuild switch --flake ...`) (`pre-activate`),
6. Terminal reconciliation via `controller-complete` on both `pre-promote` and `pre-activate`
   outcomes (clearing `in_flight` on success, or atomically clearing `in_flight` + revoking
   the authoritative controller on failure while leaving `nixos-upgrade.timer` active and
   `nix-rollback` separately runnable).
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import inspect
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable
from urllib.parse import parse_qs
import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import mac_canary_receipt as mcr  # noqa: E402

HOST_DEPLOY_CONTRACTS = {
    "vps-hub": {
        "deploy_branch": "deploy-vps-hub",
        "repo_label": "site-djbclark",
        "expected_server_id": "srv_N-kMZYxz7uv1",
        "approved_github_repos": ("frdminc/site-djbclark", "djbclark/site-djbclark"),
        "expected_flake_dir": "nixos",
    },
    "dann": {
        "deploy_branch": "deploy-dann",
        "repo_label": "site-dann",
        "expected_server_id": "srv_DIviLykMZPIM",
        "approved_github_repos": ("djbclark/site-dann", "frdminc/site-dann"),
        "expected_flake_dir": "nixos",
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
DEFAULT_SERVICE_STATE_CMD = (
    "systemctl show -p ActiveState -p SubState -p LoadState -p InvocationID nixos-upgrade.service"
)
DEFAULT_UPGRADE_UNIT_DBUS_GETALL_CMD = (
    "busctl --json=short call org.freedesktop.systemd1 "
    "/org/freedesktop/systemd1/unit/nixos_2dupgrade_2eservice "
    'org.freedesktop.DBus.Properties GetAll s ""'
)
REQUIRED_DBUS_UPGRADE_UNIT_PROPS: tuple[tuple[str, str], ...] = (
    ("LoadState", "s"),
    ("NeedDaemonReload", "b"),
    ("FragmentPath", "s"),
    ("DropInPaths", "as"),
    ("PAMName", "s"),
    ("User", "s"),
    ("WorkingDirectory", "s"),
    ("Environment", "as"),
    ("UnsetEnvironment", "as"),
    ("ExecStartEx", "a(sasasttttuii)"),
)
# "ambient" is legacy systemd <258 only; kept here so unexpected D-Bus values stay classified
# as privileged while "!!" is rejected explicitly as unsupported.
ALLOWED_DBUS_EXEC_FLAGS = frozenset({
    "ignore-failure",
    "privileged",
    "no-setuid",
    "ambient",
    "no-env-expand",
})
PRIVILEGED_DBUS_EXEC_FLAGS = frozenset({"privileged", "no-setuid", "ambient"})
DEFAULT_POST_SERVICE_STATE_CMD = (
    "systemctl show --timestamp=utc -p ActiveState -p SubState -p LoadState "
    "-p InvocationID -p Result -p ExecMainStartTimestamp nixos-upgrade.service"
)
DEFAULT_TARGET_CLOCK_CMD = "date -u +%s"
DEFAULT_HOST_TIMEZONE_CMD = "timedatectl show -p Timezone --value"
DEFAULT_PASEO_SERVICE_INFO_CMD = (
    "systemctl show -p User -p MainPID -p ActiveState -p SubState -p Environment paseo.service"
)
REQUIRED_TIMER_KEYS = (
    "LoadState",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "DropInPaths",
    "TimersCalendar",
    "NextElapseUSecRealtime",
    "NextElapseUSecMonotonic",
)
REQUIRED_SERVICE_KEYS = (
    "LoadState",
    "ActiveState",
    "SubState",
    "InvocationID",
)
REQUIRED_POST_SERVICE_KEYS = (
    "LoadState",
    "ActiveState",
    "SubState",
    "InvocationID",
    "Result",
    "ExecMainStartTimestamp",
)
DEFAULT_MIN_TIMER_MARGIN_SECONDS = 3600.0
DEFAULT_PROMOTE_RECEIPT_MAX_AGE_MINUTES = 10.0
DEFAULT_MAX_PROBE_RTT_SECONDS = 30.0
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 300.0
DEFAULT_MAX_CONTROLLER_ROUNDTRIP_SECONDS = 60.0
DEFAULT_NIX_EVAL_BIN = "/run/current-system/sw/bin/nix"
NIXOS_REBUILD_BIN = "/run/current-system/sw/bin/nixos-rebuild"
SYSTEMD_RUN_BIN = "/run/current-system/sw/bin/systemd-run"
SWITCH_UNIT_RE = re.compile(r"^paseo-promote-(?:vps-hub|dann)-[A-Za-z0-9_.-]+\.service$")
ALLOWED_SWITCH_PRIVILEGE_PREFIXES = (
    (),
    ("sudo",),
    ("sudo", "-n"),
    ("/run/wrappers/bin/sudo",),
    ("/run/wrappers/bin/sudo", "-n"),
)
SWITCH_SHELL_META_CHARS = ("\n", "\r", ";", "|", "&", "$", "`", "<", ">", "(", ")")
SYSTEM_NIX_REGISTRY_PATH = "/etc/nix/registry.json"
DEFAULT_REGISTRY_PROBE_TIMEOUT_SECONDS = 30
REGISTRY_AFFECTING_ENV_VARS = frozenset({
    "HOME",
    "XDG_CONFIG_HOME",
    "NIX_CONFIG",
    "NIX_USER_CONF_FILES",
    "NIX_CONF_DIR",
})
SCRIPT_FORBIDDEN_ENV_VARS = REGISTRY_AFFECTING_ENV_VARS | frozenset({
    "PATH",
    "NIX_PATH",
    "NIX_REMOTE",
    "IFS",
    "BASH_ENV",
    "ENV",
})
NIX_STORE_ENTRY_RE = re.compile(r"^[0-9abcdfghijklmnpqrsvwxyz]{32}-[A-Za-z0-9+_.-]+$")
SHELL_READONLY_VAR_EXP_RE = re.compile(r"^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$")
ALLOWED_SCRIPT_LEAF_CMDS = frozenset({"echo", "shutdown", "true", "false"})
ALLOWED_CMD_SUBST_CMDS = frozenset({"readlink", "date"})
ALLOWED_SET_SHORT_FLAGS = frozenset({"e", "u", "f", "x", "v", "C", "n"})
ALLOWED_POSIX_SET_O_OPTIONS = frozenset({
    "errexit",
    "nounset",
    "noglob",
    "xtrace",
    "verbose",
    "noclobber",
})
ALLOWED_BASH_SET_O_OPTIONS = ALLOWED_POSIX_SET_O_OPTIONS | frozenset({"pipefail"})
ALLOWED_SERVICE_ENV_VARS = frozenset({
    "HOME",
    "XDG_CONFIG_HOME",
    "NIX_CONFIG",
    "NIX_USER_CONF_FILES",
    "NIX_CONF_DIR",
    "PATH",
    "NIX_PATH",
    "LOCALE_ARCHIVE",
    "TZDIR",
    "TZ",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
})
ALLOWED_REBUILD_ACTIONS = frozenset({"switch", "boot"})
ALLOWED_REBUILD_BOOL_FLAGS = frozenset({
    "--refresh",
    "--no-reexec",
    "--print-build-logs",
    "-L",
    "--show-trace",
    "--verbose",
    "-v",
    "--keep-going",
    "-k",
})
ALLOWED_SERVICE_DIRECTIVES = frozenset({
    "Type",
    "ExecStart",
    "Environment",
    "UnsetEnvironment",
    "User",
    "WorkingDirectory",
    "X-RestartIfChanged",
    "RemainAfterExit",
    "TimeoutStartSec",
    "TimeoutStopSec",
    "Restart",
    "RestartSec",
    "KillMode",
    "KillSignal",
    "SuccessExitStatus",
    "StandardOutput",
    "StandardError",
    "SyslogIdentifier",
    "Nice",
    "IOSchedulingClass",
    "IOSchedulingPriority",
    "CPUWeight",
    "CPUQuota",
    "MemoryMax",
})
SHELL_GLOB_CHARS = frozenset({"*", "?", "["})
FORBIDDEN_SERVICE_CONTEXT_DIRECTIVES = frozenset({
    "EnvironmentFile",
    "PassEnvironment",
    "RootDirectory",
    "RootImage",
    "BindPaths",
    "BindReadOnlyPaths",
    "TemporaryFileSystem",
    "InaccessiblePaths",
})
INDIRECT_FLAKE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
GITHUB_IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
REGISTRY_GITHUB_HTTPS_URL_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
SAFE_USER_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
PINNED_GITHUB_FLAKE_RE = re.compile(
    r"^github:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/([0-9a-f]{40})\?dir=([A-Za-z0-9_./-]+)#([A-Za-z0-9_.-]+)$"
)
PINNED_GIT_HTTPS_GITHUB_FLAKE_RE = re.compile(
    r"^git\+https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\?rev=([0-9a-f]{40})&dir=([A-Za-z0-9_./-]+)#([A-Za-z0-9_.-]+)$"
)
DEFAULT_PINNED_UPGRADE_CMD = f"{NIXOS_REBUILD_BIN} switch --flake {{pinned_flake_uri}}"
GIT_PUSH_TIMEOUT_SECONDS = 120
PRE_PUSH_PREP_TIMEOUT_SECONDS = 30
PRE_PUSH_RECOVERY_RESERVE_SECONDS = 480.0
MIN_GIT_PUSH_BUDGET_SECONDS = 15
MIN_PRE_PUSH_DEADLINE_SLACK_SECONDS = 600.0
MIN_SANE_EPOCH = 0
MAX_SANE_EPOCH = 4102444800
NIX_EVAL_APPLY_EXPR = (
    'p: { outPath = builtins.unsafeDiscardStringContext p.outPath; '
    'drvPath = builtins.unsafeDiscardStringContext p.drvPath; '
    'name = p.name or ""; '
    'srcUrl = p.src.url or (builtins.head (p.src.urls or [""])); '
    'srcHash = p.src.outputHash or ""; }'
)
PROMOTE_MODES = ("full", "coordinated", "promote-only", "activate-only")
SYSTEMD_JOB_LINE_RE = re.compile(r"^\d+\s+(\S+)\s+\S+\s+\S+$")
SYSTEMD_UTC_RE = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+)?(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+UTC$"
)


CONSUME_INTENT_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


class ControllerRefusedError(RuntimeError):
    """Raised when the authoritative controller refuses a grant or consume before mutation."""


class CommandFailedError(RuntimeError):
    """Raised by _run_cmd when a subprocess exits non-zero, retaining exit code and streams."""

    def __init__(self, message: str, *, returncode: int, stdout: str, stderr: str) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class UncertainConsumeError(RuntimeError):
    """Raised when controller-consume fails ambiguously or loses its reply after possible commit."""


UNRESOLVED_CONSUME_INTENT_STATES = frozenset({
    "consume_pending",
    "consumed",
    "switch_pending",
    "complete_pending",
    "reconciliation_incomplete",
    "local_cleanup_pending",
})
TERMINAL_CONSUME_INTENT_STATES = frozenset({
    "completed",
    "consume_refused",
    "reconciled_revoked",
})


class ExistingConsumeIntentError(ValueError):
    """Raised when a consume-intent journal already exists for a grant and must be preserved/reconciled."""


class SwitchStillActiveError(RuntimeError):
    """Raised when target-side evidence cannot establish that the forward switch unit and descendants exited."""


AMBIGUOUS_SWITCH_FENCE_STATES = frozenset({"submitting", "interrupted", "exited_nonzero", "exited"})
SWITCH_EXIT_RESOLUTION_DISPOSITIONS = frozenset({"unsubmitted_pre_launch_refusal", "completed_and_unloaded"})
MANUAL_VERIFY_REVISION_ARGV = ("/run/current-system/sw/bin/nixos-version", "--configuration-revision")
ALLOWED_MANUAL_VERIFY_REVISION_CMDS = frozenset({
    ("nixos-version", "--configuration-revision"),
    MANUAL_VERIFY_REVISION_ARGV,
})


def _validate_manual_verify_revision_cmd(verify_revision_cmd: str) -> list[str]:
    if not isinstance(verify_revision_cmd, str) or not verify_revision_cmd.strip():
        raise ValueError(
            f"manual switch-exit resolution requires pinned nixos-version --configuration-revision probe, "
            f"got {verify_revision_cmd!r}"
        )
    try:
        tokens = tuple(shlex.split(verify_revision_cmd))
    except ValueError as exc:
        raise ValueError(
            f"manual switch-exit resolution verify_revision_cmd cannot be parsed: {exc}"
        ) from exc
    if tokens not in ALLOWED_MANUAL_VERIFY_REVISION_CMDS:
        raise ValueError(
            f"manual switch-exit resolution requires pinned nixos-version --configuration-revision probe, "
            f"got {verify_revision_cmd!r}"
        )
    return list(MANUAL_VERIFY_REVISION_ARGV)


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


def _resolve_root_flake_input(lock_data: dict[str, Any], input_name: str, lock_path: str) -> tuple[str, dict[str, Any]]:
    nodes = lock_data.get("nodes")
    if not isinstance(nodes, dict):
        raise ValueError(f"{lock_path} missing nodes object")
    root_key = lock_data.get("root")
    if not isinstance(root_key, str) or not root_key.strip():
        raise ValueError(f"{lock_path} missing root node key")
    root_node = nodes.get(root_key)
    if not isinstance(root_node, dict):
        raise ValueError(f"{lock_path} missing root node {root_key!r}")
    root_inputs = root_node.get("inputs")
    if not isinstance(root_inputs, dict) or input_name not in root_inputs:
        raise ValueError(f"{lock_path} root.inputs missing {input_name!r}")

    ref = root_inputs[input_name]
    visited: set[tuple[str, str]] = set()
    if isinstance(ref, str):
        node_name = ref
    elif isinstance(ref, list) and ref and all(isinstance(seg, str) and seg for seg in ref):
        cur = root_key
        for seg in ref:
            step = (cur, seg)
            if step in visited:
                raise ValueError(f"{lock_path} cycle resolving root.inputs[{input_name!r}]")
            visited.add(step)
            cur_node = nodes.get(cur)
            if not isinstance(cur_node, dict):
                raise ValueError(f"{lock_path} missing node {cur!r} resolving {input_name!r}")
            cur_inputs = cur_node.get("inputs")
            if not isinstance(cur_inputs, dict) or seg not in cur_inputs:
                raise ValueError(f"{lock_path} missing input {seg!r} on node {cur!r}")
            nxt = cur_inputs[seg]
            if not isinstance(nxt, str) or not nxt:
                raise ValueError(f"{lock_path} unsupported nested follows resolving {input_name!r}")
            cur = nxt
        node_name = cur
    else:
        raise ValueError(f"{lock_path} malformed root.inputs[{input_name!r}]: {ref!r}")

    node = nodes.get(node_name)
    if not isinstance(node, dict):
        raise ValueError(f"{lock_path} missing resolved node {node_name!r} for {input_name!r}")
    locked = node.get("locked")
    if not isinstance(locked, dict):
        raise ValueError(f"{lock_path} resolved node {node_name!r} missing locked object")
    return node_name, locked


def _runner_accepts_allow_fail(runner) -> bool:
    return runner is _run_cmd


def _build_pinned_switch_flake_uri(
    flake_uri: str,
    target_sha: str,
    *,
    deploy_branch: str | None = None,
) -> str:
    """Derive an immutable commit-pinned flake URI for `nixos-rebuild switch --flake`."""
    if not SHA40_RE.fullmatch(target_sha):
        raise ValueError(f"target_sha must be 40-char lowercase hex for pinned switch: {target_sha!r}")
    if "#" not in flake_uri:
        raise ValueError(f"flake URI missing #<host> attribute fragment: {flake_uri!r}")
    base_and_q, attr = flake_uri.strip().rsplit("#", 1)
    if not attr.strip():
        raise ValueError(f"flake URI has empty #<host> attribute fragment: {flake_uri!r}")
    if "?" in base_and_q:
        base, query_str = base_and_q.split("?", 1)
        qs = parse_qs(query_str, keep_blank_values=True)
    else:
        base, qs = base_and_q, {}
    dir_vals = qs.get("dir", [])
    flake_dir = _validate_flake_dir(dir_vals[0]) if dir_vals else ""
    params: list[str] = []
    if base.startswith(("github:", "gitlab:")):
        provider, rest = base.split(":", 1)
        parts = [p for p in rest.split("/") if p]
        if len(parts) < 2:
            raise ValueError(f"malformed {provider}: flake URI {flake_uri!r}")
        pinned_base = f"{provider}:{parts[0]}/{parts[1]}/{target_sha}"
    else:
        if base.startswith("git+https://github.com/"):
            base_norm = base.rstrip("/")
            pinned_base = base_norm[:-4] if base_norm.endswith(".git") else base_norm
            if pinned_base.endswith(".git"):
                raise ValueError(f"flake URI has repeated .git suffix: {flake_uri!r}")
        else:
            pinned_base = base
        params.append(f"rev={target_sha}")
    if flake_dir:
        params.append(f"dir={flake_dir}")
    query = f"?{'&'.join(params)}" if params else ""
    pinned = f"{pinned_base}{query}#{attr.strip()}"
    if target_sha not in pinned:
        raise ValueError(f"pinned flake URI {pinned!r} does not contain target_sha {target_sha!r}")
    if deploy_branch and deploy_branch in pinned:
        raise ValueError(f"pinned flake URI {pinned!r} must not reference mutable branch {deploy_branch!r}")
    return pinned


def _parse_approved_switch_prefix(upgrade_cmd: str) -> tuple[str, ...]:
    """Validate upgrade_cmd matches an exact approved nixos-rebuild switch template."""
    if not isinstance(upgrade_cmd, str) or not upgrade_cmd.strip():
        raise ValueError(f"upgrade_cmd must be a non-empty string, got {upgrade_cmd!r}")
    if any(ch in upgrade_cmd for ch in SWITCH_SHELL_META_CHARS):
        raise ValueError(f"upgrade_cmd contains forbidden shell metacharacters: {upgrade_cmd!r}")
    try:
        tokens = shlex.split(upgrade_cmd)
    except ValueError as exc:
        raise ValueError(f"upgrade_cmd failed shell tokenization: {exc}") from exc
    tail = [NIXOS_REBUILD_BIN, "switch", "--flake", "{pinned_flake_uri}"]
    if len(tokens) < len(tail) or tokens[-len(tail):] != tail:
        raise ValueError(
            "upgrade_cmd must be exactly '[<approved sudo prefix>] "
            f"{NIXOS_REBUILD_BIN} switch --flake {{pinned_flake_uri}}' (got {upgrade_cmd!r})"
        )
    prefix = tuple(tokens[:-len(tail)])
    if prefix not in ALLOWED_SWITCH_PRIVILEGE_PREFIXES:
        raise ValueError(
            f"upgrade_cmd privilege prefix {prefix!r} is not in approved set "
            f"{ALLOWED_SWITCH_PRIVILEGE_PREFIXES!r}"
        )
    return prefix


def _extract_approved_github_repo(deploy_remote_url: str, host: str) -> str:
    if host not in HOST_DEPLOY_CONTRACTS:
        raise ValueError(f"unknown NixOS host {host!r}")
    canon = _canonical_repo_identity(deploy_remote_url)
    if not canon.startswith("github.com/"):
        raise ValueError(
            f"deploy_remote_url {deploy_remote_url!r} (canonical {canon!r}) must point to an approved github.com repo"
        )
    owner_repo = canon[len("github.com/"):]
    parts = owner_repo.split("/")
    if len(parts) != 2 or not all(parts):
        raise ValueError(f"malformed GitHub owner/repo from {deploy_remote_url!r}: {owner_repo!r}")
    approved = HOST_DEPLOY_CONTRACTS[host]["approved_github_repos"]
    if owner_repo not in approved:
        raise ValueError(
            f"GitHub repo {owner_repo!r} is not approved for {host!r} (expected one of {approved!r})"
        )
    return owner_repo


def _build_approved_switch_argv(
    *,
    upgrade_cmd: str,
    host: str,
    deploy_remote_url: str,
    deploy_branch: str,
    target_sha: str,
    unit_info: dict[str, str],
) -> tuple[list[str], str]:
    """Construct the exact approved nixos-rebuild switch argv from typed, verified inputs."""
    prefix = _parse_approved_switch_prefix(upgrade_cmd)
    if host not in HOST_DEPLOY_CONTRACTS:
        raise ValueError(f"host must be one of {NIX_HOSTS}, got {host!r}")
    if not SHA40_RE.fullmatch(target_sha):
        raise ValueError(f"target_sha must be 40-char lowercase hex: {target_sha!r}")
    contract = HOST_DEPLOY_CONTRACTS[host]
    owner_repo = _extract_approved_github_repo(deploy_remote_url, host)
    exp_dir = contract["expected_flake_dir"]
    if unit_info.get("canonical_repo") != f"github.com/{owner_repo}":
        raise ValueError(
            f"unit canonical_repo {unit_info.get('canonical_repo')!r} != github.com/{owner_repo}"
        )
    if unit_info.get("flake_dir") != exp_dir:
        raise ValueError(
            f"unit flake_dir {unit_info.get('flake_dir')!r} != approved {exp_dir!r} for {host!r}"
        )
    if unit_info.get("flake_attr") != host:
        raise ValueError(
            f"unit flake_attr {unit_info.get('flake_attr')!r} != target host {host!r}"
        )
    if unit_info.get("deploy_branch") != deploy_branch:
        raise ValueError(
            f"unit deploy_branch {unit_info.get('deploy_branch')!r} != {deploy_branch!r}"
        )
    unit_flake_uri = unit_info["flake_uri"]
    if unit_flake_uri.startswith("git+https://github.com/"):
        pinned_flake_uri = f"git+https://github.com/{owner_repo}?rev={target_sha}&dir={exp_dir}#{host}"
    elif unit_flake_uri.startswith("github:"):
        pinned_flake_uri = f"github:{owner_repo}/{target_sha}?dir={exp_dir}#{host}"
    else:
        raise ValueError(
            f"unsupported unit flake_uri transport for pinned switch: {unit_flake_uri!r}"
        )
    cross = _build_pinned_switch_flake_uri(
        unit_flake_uri,
        target_sha,
        deploy_branch=deploy_branch,
    )
    if cross != pinned_flake_uri:
        raise ValueError(
            f"derived pinned flake URI {cross!r} != approved typed URI {pinned_flake_uri!r}"
        )
    argv = [*prefix, NIXOS_REBUILD_BIN, "switch", "--flake", pinned_flake_uri]
    return argv, pinned_flake_uri


def _render_pinned_upgrade_cmd(upgrade_cmd: str, pinned_flake_uri: str) -> str:
    """Validate and render an approved nixos-rebuild switch command for a pinned GitHub flake URI."""
    prefix = _parse_approved_switch_prefix(upgrade_cmd)
    m = PINNED_GITHUB_FLAKE_RE.fullmatch(pinned_flake_uri) or PINNED_GIT_HTTPS_GITHUB_FLAKE_RE.fullmatch(
        pinned_flake_uri
    )
    if not m:
        raise ValueError(
            "pinned_flake_uri must match github:<owner>/<repo>/<40-hex>?dir=<dir>#<host> or "
            f"git+https://github.com/<owner>/<repo>?rev=<40-hex>&dir=<dir>#<host>, got {pinned_flake_uri!r}"
        )
    owner_repo, _sha, flake_dir, host = m.groups()
    if host not in HOST_DEPLOY_CONTRACTS:
        raise ValueError(f"pinned_flake_uri host {host!r} is not in {NIX_HOSTS!r}")
    contract = HOST_DEPLOY_CONTRACTS[host]
    if owner_repo not in contract["approved_github_repos"]:
        raise ValueError(
            f"pinned_flake_uri repo {owner_repo!r} is not approved for {host!r}"
        )
    if flake_dir != contract["expected_flake_dir"]:
        raise ValueError(
            f"pinned_flake_uri dir {flake_dir!r} != approved {contract['expected_flake_dir']!r} for {host!r}"
        )
    return shlex.join([*prefix, NIXOS_REBUILD_BIN, "switch", "--flake", pinned_flake_uri])


def _make_promote_switch_unit(host: str, grant_id: str) -> str:
    unit = f"paseo-promote-{host}-{grant_id}-{secrets.token_hex(6)}.service"
    if not SWITCH_UNIT_RE.fullmatch(unit):
        raise ValueError(f"generated invalid promote switch unit name: {unit!r}")
    return unit


def _build_transient_switch_argv(switch_argv: list[str], switch_unit: str) -> list[str]:
    if not SWITCH_UNIT_RE.fullmatch(switch_unit):
        raise ValueError(f"invalid promote switch unit name: {switch_unit!r}")
    if NIXOS_REBUILD_BIN not in switch_argv:
        raise ValueError(f"switch_argv missing {NIXOS_REBUILD_BIN!r}: {switch_argv!r}")
    idx = switch_argv.index(NIXOS_REBUILD_BIN)
    priv_prefix = switch_argv[:idx]
    rebuild_cmd = switch_argv[idx:]
    return [
        *priv_prefix,
        SYSTEMD_RUN_BIN,
        "--wait",
        "--pipe",
        f"--unit={switch_unit}",
        "--property=KillMode=control-group",
        "--",
        *rebuild_cmd,
    ]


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


def _validate_target_abs_path(raw: Any, label: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{label} must be a non-empty absolute path string, got {raw!r}")
    val = raw.strip()
    if any(ch in val for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"{label} contains forbidden control characters: {raw!r}")
    if not val.startswith("/"):
        raise ValueError(f"{label} must be an absolute path: {raw!r}")
    if ".." in PurePosixPath(val).parts:
        raise ValueError(f"{label} must not contain '..' segments: {raw!r}")
    return val


_TARGET_SWITCH_LAUNCHER_CODE = (
    "import datetime as dt, errno, fcntl, json, os, pathlib, signal, socket, stat, subprocess, sys, tempfile\n"
    "args = sys.argv[1:]\n"
    "if len(args) < 9 or args[7] != '--':\n"
    "    sys.stderr.write(json.dumps({'ok': False, 'status': 'BAD_ARGS', 'error': 'malformed launcher args'}) + '\\n')\n"
    "    sys.exit(96)\n"
    "fence_dir, switch_unit, expected_host, rollout_id, grant_id, paseo_home, expected_sid = args[:7]\n"
    "cmd = args[8:]\n"
    "obs_host = (socket.gethostname() or '').strip().split('.', 1)[0]\n"
    "if obs_host != expected_host:\n"
    "    sys.stderr.write(json.dumps({'ok': False, 'status': 'IDENTITY_MISMATCH', 'error': f'hostname {obs_host!r} != {expected_host!r}'}) + '\\n')\n"
    "    sys.exit(96)\n"
    "sid_path = pathlib.Path(paseo_home) / 'server-id'\n"
    "try:\n"
    "    if sid_path.is_symlink() or not sid_path.is_file():\n"
    "        raise ValueError(f'missing or non-regular server-id: {sid_path}')\n"
    "    obs_sid = sid_path.read_text(encoding='utf-8').strip()\n"
    "except Exception as exc:\n"
    "    sys.stderr.write(json.dumps({'ok': False, 'status': 'IDENTITY_MISMATCH', 'error': str(exc)}) + '\\n')\n"
    "    sys.exit(96)\n"
    "if obs_sid != expected_sid:\n"
    "    sys.stderr.write(json.dumps({'ok': False, 'status': 'IDENTITY_MISMATCH', 'error': f'server-id {obs_sid!r} != {expected_sid!r}'}) + '\\n')\n"
    "    sys.exit(96)\n"
    "fence_path = pathlib.Path(fence_dir)\n"
    "if fence_path.is_symlink() or not fence_path.is_dir():\n"
    "    sys.stderr.write(json.dumps({'ok': False, 'status': 'FENCE_ERROR', 'error': f'invalid fence dir: {fence_dir!r}'}) + '\\n')\n"
    "    sys.exit(96)\n"
    "lock_path = fence_path / f'.promote-switch-{switch_unit}.lock'\n"
    "state_path = fence_path / f'.promote-switch-{switch_unit}.json'\n"
    "flags = os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)\n"
    "try:\n"
    "    lock_fd = os.open(str(lock_path), flags, 0o600)\n"
    "    if not stat.S_ISREG(os.fstat(lock_fd).st_mode):\n"
    "        os.close(lock_fd)\n"
    "        raise ValueError(f'fence lock is not a regular file: {lock_path}')\n"
    "except Exception as exc:\n"
    "    sys.stderr.write(json.dumps({'ok': False, 'status': 'FENCE_ERROR', 'error': str(exc)}) + '\\n')\n"
    "    sys.exit(96)\n"
    "try:\n"
    "    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
    "except BlockingIOError:\n"
    "    os.close(lock_fd)\n"
    "    sys.stderr.write(json.dumps({'ok': False, 'status': 'LOCK_BUSY', 'error': 'switch fence lock busy'}) + '\\n')\n"
    "    sys.exit(98)\n"
    "def _write_state(payload):\n"
    "    raw = (json.dumps(payload, sort_keys=True) + '\\n').encode('utf-8')\n"
    "    fd, tmp_name = tempfile.mkstemp(prefix=f'.{state_path.name}.', suffix='.tmp', dir=str(fence_path))\n"
    "    try:\n"
    "        os.fchmod(fd, 0o600)\n"
    "        with os.fdopen(fd, 'wb') as fh:\n"
    "            fh.write(raw); fh.flush(); os.fsync(fh.fileno())\n"
    "        os.replace(tmp_name, state_path)\n"
    "        dfd = os.open(str(fence_path), os.O_RDONLY)\n"
    "        try:\n"
    "            os.fsync(dfd)\n"
    "        except OSError as exc:\n"
    "            if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):\n"
    "                raise\n"
    "        finally:\n"
    "            os.close(dfd)\n"
    "    except BaseException:\n"
    "        try: os.unlink(tmp_name)\n"
    "        except OSError: pass\n"
    "        raise\n"
    "def _utc():\n"
    "    return dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')\n"
    "try:\n"
    "    if state_path.is_symlink() or state_path.exists():\n"
    "        status = 'ALREADY_EXISTS'\n"
    "        detail = f'switch fence state already exists: {state_path}'\n"
    "        if not state_path.is_symlink() and state_path.is_file():\n"
    "            try:\n"
    "                cur = json.loads(state_path.read_text(encoding='utf-8'))\n"
    "                if isinstance(cur, dict) and cur.get('state') == 'cancelled':\n"
    "                    status = 'CANCELLED'\n"
    "                    detail = f'switch launch cancelled by fence: {switch_unit}'\n"
    "            except Exception:\n"
    "                pass\n"
    "        sys.stderr.write(json.dumps({'ok': False, 'status': status, 'error': detail}) + '\\n')\n"
    "        sys.exit(97)\n"
    "    base = {\n"
    "        'schema': 1,\n"
    "        'host': expected_host,\n"
    "        'rollout_id': rollout_id,\n"
    "        'grant_id': grant_id,\n"
    "        'switch_unit': switch_unit,\n"
    "        'launcher_pid': os.getpid(),\n"
    "    }\n"
    "    _write_state({**base, 'state': 'submitting', 'updated_at': _utc()})\n"
    "    if hasattr(signal, 'SIGHUP'):\n"
    "        signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
    "    try:\n"
    "        proc = subprocess.run(cmd, check=False)\n"
    "    except OSError as exc:\n"
    "        _write_state({**base, 'state': 'pre_submit_refused', 'reason': 'exec_oserror', 'error': str(exc)[:400], 'updated_at': _utc()})\n"
    "        sys.exit(127 if exc.errno == errno.ENOENT else 126)\n"
    "    rc = int(proc.returncode)\n"
    "    if rc == 0:\n"
    "        _write_state({**base, 'state': 'exited', 'returncode': 0, 'updated_at': _utc()})\n"
    "        sys.exit(0)\n"
    "    if rc < 0:\n"
    "        _write_state({**base, 'state': 'interrupted', 'returncode': rc, 'updated_at': _utc()})\n"
    "        sys.exit(128 + abs(rc))\n"
    "    _write_state({**base, 'state': 'exited_nonzero', 'returncode': rc, 'updated_at': _utc()})\n"
    "    sys.exit(rc)\n"
    "finally:\n"
    "    try: fcntl.flock(lock_fd, fcntl.LOCK_UN)\n"
    "    finally: os.close(lock_fd)\n"
)


def _build_fenced_switch_argv(
    *,
    python_bin: str,
    fence_dir: str,
    switch_unit: str,
    host: str,
    rollout_id: str,
    grant_id: str,
    paseo_home: str,
    transient_switch_argv: list[str],
) -> list[str]:
    if not SWITCH_UNIT_RE.fullmatch(switch_unit) or not switch_unit.startswith(f"paseo-promote-{host}-"):
        raise ValueError(f"invalid promote switch unit {switch_unit!r} for host {host!r}")
    if host not in HOST_DEPLOY_CONTRACTS:
        raise ValueError(f"unknown NixOS host {host!r}")
    clean_fence_dir = _validate_target_abs_path(fence_dir, "switch fence_dir")
    clean_home = _validate_target_abs_path(paseo_home, "switch paseo_home")
    if not isinstance(rollout_id, str) or not rollout_id.strip():
        raise ValueError(f"invalid rollout_id for fenced switch: {rollout_id!r}")
    if not isinstance(grant_id, str) or not CONSUME_INTENT_ID_RE.fullmatch(grant_id):
        raise ValueError(f"invalid grant_id for fenced switch: {grant_id!r}")
    return [
        python_bin, "-I", "-B", "-c", _TARGET_SWITCH_LAUNCHER_CODE,
        clean_fence_dir,
        switch_unit,
        host,
        rollout_id.strip(),
        grant_id.strip(),
        clean_home,
        HOST_DEPLOY_CONTRACTS[host]["expected_server_id"],
        "--",
        *transient_switch_argv,
    ]


_TARGET_SWITCH_IDENTITY_CODE = (
    "import json, pathlib, socket, sys\n"
    "paseo_home = pathlib.Path(sys.argv[1])\n"
    "obs_host = (socket.gethostname() or '').strip().split('.', 1)[0]\n"
    "sid_path = paseo_home / 'server-id'\n"
    "try:\n"
    "    if sid_path.is_symlink() or not sid_path.is_file():\n"
    "        raise ValueError(f'missing or non-regular server-id: {sid_path}')\n"
    "    obs_sid = sid_path.read_text(encoding='utf-8').strip()\n"
    "except Exception as exc:\n"
    "    print(json.dumps({'ok': False, 'hostname': obs_host, 'error': str(exc)}))\n"
    "    sys.exit(0)\n"
    "print(json.dumps({'ok': True, 'hostname': obs_host, 'server_id': obs_sid}))\n"
)


def _verify_promote_switch_target_identity(
    *,
    host: str,
    paseo_home: str,
    target_ssh: str | None,
    runner,
    hostname_fn: Callable[[], str],
) -> dict[str, str]:
    try:
        if host not in HOST_DEPLOY_CONTRACTS:
            raise ValueError(f"unknown NixOS host {host!r}")
        expected_sid = HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]
        clean_home = _validate_target_abs_path(paseo_home, "switch_paseo_home")
        if target_ssh:
            cmd = f"python3 -I -B -c {shlex.quote(_TARGET_SWITCH_IDENTITY_CODE)} {shlex.quote(clean_home)}"
            proc = runner(
                shlex.split(_wrap_ssh_cmd(target_ssh, cmd)),
                label="verify promote switch target identity",
            )
            data = json.loads(proc.stdout or "")
            if not isinstance(data, dict) or data.get("ok") is False:
                raise ValueError(f"remote identity probe failed: {data!r}")
            obs_host = str(data.get("hostname") or "").strip().split(".", 1)[0]
            obs_sid = str(data.get("server_id") or "").strip()
        else:
            obs_host = (hostname_fn() or "").strip().split(".", 1)[0]
            sid_path = Path(clean_home) / "server-id"
            if sid_path.is_symlink() or not sid_path.is_file():
                raise ValueError(f"missing or non-regular local server-id: {sid_path}")
            obs_sid = sid_path.read_text(encoding="utf-8").strip()
        if obs_host != host:
            raise ValueError(f"target hostname {obs_host!r} != expected {host!r}")
        if obs_sid != expected_sid:
            raise ValueError(f"target server-id {obs_sid!r} != expected {expected_sid!r}")
        return {"hostname": obs_host, "server_id": obs_sid}
    except SwitchStillActiveError:
        raise
    except Exception as exc:
        raise SwitchStillActiveError(
            f"cannot verify target host identity for {host!r}: {exc}"
        ) from exc


def _local_probe_or_cancel_switch_fence(
    *,
    fence_dir: str,
    switch_unit: str,
    expected_host: str,
    rollout_id: str,
    grant_id: str,
    paseo_home: str,
    expected_sid: str,
    allow_cancel: bool,
    hostname_fn: Callable[[], str],
) -> dict[str, Any]:
    obs_host = (hostname_fn() or "").strip().split(".", 1)[0]
    if obs_host != expected_host:
        return {"status": "identity_mismatch", "error": f"hostname {obs_host!r} != expected {expected_host!r}"}
    sid_path = Path(paseo_home) / "server-id"
    try:
        if sid_path.is_symlink() or not sid_path.is_file():
            return {"status": "identity_mismatch", "error": f"missing or non-regular server-id: {sid_path}"}
        obs_sid = sid_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        return {"status": "identity_mismatch", "error": f"cannot read server-id {sid_path}: {exc}"}
    if obs_sid != expected_sid:
        return {"status": "identity_mismatch", "error": f"server-id {obs_sid!r} != expected {expected_sid!r}"}
    fence_path = Path(fence_dir)
    if fence_path.is_symlink() or not fence_path.is_dir():
        return {"status": "probe_error", "error": f"invalid switch fence dir: {fence_dir!r}"}
    lock_path = fence_path / f".promote-switch-{switch_unit}.lock"
    state_path = fence_path / f".promote-switch-{switch_unit}.json"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        lock_fd = os.open(str(lock_path), flags, 0o600)
        if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
            os.close(lock_fd)
            return {"status": "probe_error", "error": f"switch fence lock is not a regular file: {lock_path}"}
    except OSError as exc:
        return {"status": "probe_error", "error": f"cannot open switch fence lock {lock_path}: {exc}"}
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "locked_active", "error": "target-side switch launcher holds active fence lock"}
        if state_path.is_symlink():
            return {"status": "probe_error", "error": f"switch fence state is a symlink: {state_path}"}
        if state_path.exists():
            if not state_path.is_file():
                return {"status": "probe_error", "error": f"switch fence state is not a regular file: {state_path}"}
            try:
                data = json.loads(state_path.read_text(encoding="utf-8"))
            except Exception as exc:
                return {"status": "probe_error", "error": f"invalid switch fence JSON {state_path}: {exc}"}
            if (
                not isinstance(data, dict)
                or data.get("schema") != 1
                or data.get("host") != expected_host
                or data.get("rollout_id") != rollout_id
                or data.get("grant_id") != grant_id
                or data.get("switch_unit") != switch_unit
            ):
                return {"status": "probe_error", "error": f"switch fence binding mismatch: {data!r}"}
            st = data.get("state")
            if st == "exited":
                rc = data.get("returncode")
                if type(rc) is not int:
                    return {"status": "probe_error", "error": f"switch fence exited missing int returncode: {rc!r}"}
                return {"status": "exited", "state": "exited", "returncode": rc}
            if st == "exited_nonzero":
                rc = data.get("returncode")
                if type(rc) is not int or rc <= 0:
                    return {"status": "probe_error", "error": f"switch fence exited_nonzero invalid returncode: {rc!r}"}
                return {"status": "exited_nonzero", "state": "exited_nonzero", "returncode": rc}
            if st == "interrupted":
                rc = data.get("returncode")
                if type(rc) is not int or rc >= 0:
                    return {"status": "probe_error", "error": f"switch fence interrupted invalid returncode: {rc!r}"}
                return {"status": "interrupted", "state": "interrupted", "returncode": rc}
            if st == "pre_submit_refused":
                rsn = data.get("reason")
                err = data.get("error")
                if not isinstance(rsn, str) or not rsn.strip() or not isinstance(err, str) or not err.strip():
                    return {"status": "probe_error", "error": f"switch fence pre_submit_refused missing reason/error: {data!r}"}
                return {"status": "pre_submit_refused", "state": "pre_submit_refused", "reason": rsn.strip(), "error": err.strip()}
            if st == "cancelled":
                return {"status": "cancelled", "state": "cancelled"}
            if st == "submitting":
                return {"status": "submitting", "state": "submitting", "launcher_pid": data.get("launcher_pid")}
            return {"status": "probe_error", "error": f"unexpected switch fence state: {st!r}"}
        if not allow_cancel:
            return {"status": "missing", "error": "switch fence state absent after switch invocation"}
        payload = {
            "schema": 1,
            "host": expected_host,
            "rollout_id": rollout_id,
            "grant_id": grant_id,
            "switch_unit": switch_unit,
            "state": "cancelled",
            "updated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        raw = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=f".{state_path.name}.", suffix=".tmp", dir=str(fence_path))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, state_path)
            dfd = os.open(str(fence_path), os.O_RDONLY)
            try:
                os.fsync(dfd)
            except OSError as exc:
                if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
                    raise
            finally:
                os.close(dfd)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return {"status": "cancelled", "state": "cancelled", "newly_cancelled": True}
    except OSError as exc:
        return {"status": "probe_error", "error": f"switch fence probe OS error: {exc}"}
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


_TARGET_SWITCH_FENCE_PROBE_CODE = (
    "import datetime as dt, errno, fcntl, json, os, pathlib, socket, stat, sys, tempfile\n"
    "fence_dir, switch_unit, expected_host, rollout_id, grant_id, paseo_home, expected_sid, allow_cancel_s = sys.argv[1:9]\n"
    "allow_cancel = allow_cancel_s == '1'\n"
    "def _emit(obj): print(json.dumps(obj, sort_keys=True)); sys.exit(0)\n"
    "obs_host = (socket.gethostname() or '').strip().split('.', 1)[0]\n"
    "if obs_host != expected_host:\n"
    "    _emit({'status': 'identity_mismatch', 'error': f'hostname {obs_host!r} != expected {expected_host!r}'})\n"
    "sid_path = pathlib.Path(paseo_home) / 'server-id'\n"
    "try:\n"
    "    if sid_path.is_symlink() or not sid_path.is_file():\n"
    "        _emit({'status': 'identity_mismatch', 'error': f'missing or non-regular server-id: {sid_path}'})\n"
    "    obs_sid = sid_path.read_text(encoding='utf-8').strip()\n"
    "except OSError as exc:\n"
    "    _emit({'status': 'identity_mismatch', 'error': f'cannot read server-id {sid_path}: {exc}'})\n"
    "if obs_sid != expected_sid:\n"
    "    _emit({'status': 'identity_mismatch', 'error': f'server-id {obs_sid!r} != expected {expected_sid!r}'})\n"
    "def _emit_bound(obj): _emit({**obj, 'hostname': obs_host, 'server_id': obs_sid})\n"
    "fence_path = pathlib.Path(fence_dir)\n"
    "if fence_path.is_symlink() or not fence_path.is_dir():\n"
    "    _emit_bound({'status': 'probe_error', 'error': f'invalid switch fence dir: {fence_dir!r}'})\n"
    "lock_path = fence_path / f'.promote-switch-{switch_unit}.lock'\n"
    "state_path = fence_path / f'.promote-switch-{switch_unit}.json'\n"
    "flags = os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)\n"
    "try:\n"
    "    lock_fd = os.open(str(lock_path), flags, 0o600)\n"
    "    if not stat.S_ISREG(os.fstat(lock_fd).st_mode):\n"
    "        os.close(lock_fd)\n"
    "        _emit_bound({'status': 'probe_error', 'error': f'switch fence lock is not a regular file: {lock_path}'})\n"
    "except OSError as exc:\n"
    "    _emit_bound({'status': 'probe_error', 'error': f'cannot open switch fence lock {lock_path}: {exc}'})\n"
    "try:\n"
    "    try:\n"
    "        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
    "    except BlockingIOError:\n"
    "        _emit_bound({'status': 'locked_active', 'error': 'target-side switch launcher holds active fence lock'})\n"
    "    if state_path.is_symlink():\n"
    "        _emit_bound({'status': 'probe_error', 'error': f'switch fence state is a symlink: {state_path}'})\n"
    "    if state_path.exists():\n"
    "        if not state_path.is_file():\n"
    "            _emit_bound({'status': 'probe_error', 'error': f'switch fence state is not a regular file: {state_path}'})\n"
    "        try:\n"
    "            data = json.loads(state_path.read_text(encoding='utf-8'))\n"
    "        except Exception as exc:\n"
    "            _emit_bound({'status': 'probe_error', 'error': f'invalid switch fence JSON {state_path}: {exc}'})\n"
    "        if (\n"
    "            not isinstance(data, dict)\n"
    "            or data.get('schema') != 1\n"
    "            or data.get('host') != expected_host\n"
    "            or data.get('rollout_id') != rollout_id\n"
    "            or data.get('grant_id') != grant_id\n"
    "            or data.get('switch_unit') != switch_unit\n"
    "        ):\n"
    "            _emit_bound({'status': 'probe_error', 'error': f'switch fence binding mismatch: {data!r}'})\n"
    "        st = data.get('state')\n"
    "        if st == 'exited':\n"
    "            rc = data.get('returncode')\n"
    "            if type(rc) is not int:\n"
    "                _emit_bound({'status': 'probe_error', 'error': f'switch fence exited missing int returncode: {rc!r}'})\n"
    "            _emit_bound({'status': 'exited', 'state': 'exited', 'returncode': rc})\n"
    "        if st == 'exited_nonzero':\n"
    "            rc = data.get('returncode')\n"
    "            if type(rc) is not int or rc <= 0:\n"
    "                _emit_bound({'status': 'probe_error', 'error': f'switch fence exited_nonzero invalid returncode: {rc!r}'})\n"
    "            _emit_bound({'status': 'exited_nonzero', 'state': 'exited_nonzero', 'returncode': rc})\n"
    "        if st == 'interrupted':\n"
    "            rc = data.get('returncode')\n"
    "            if type(rc) is not int or rc >= 0:\n"
    "                _emit_bound({'status': 'probe_error', 'error': f'switch fence interrupted invalid returncode: {rc!r}'})\n"
    "            _emit_bound({'status': 'interrupted', 'state': 'interrupted', 'returncode': rc})\n"
    "        if st == 'pre_submit_refused':\n"
    "            rsn = data.get('reason')\n"
    "            err = data.get('error')\n"
    "            if not isinstance(rsn, str) or not rsn.strip() or not isinstance(err, str) or not err.strip():\n"
    "                _emit_bound({'status': 'probe_error', 'error': f'switch fence pre_submit_refused missing reason/error: {data!r}'})\n"
    "            _emit_bound({'status': 'pre_submit_refused', 'state': 'pre_submit_refused', 'reason': rsn.strip(), 'error': err.strip()})\n"
    "        if st == 'cancelled':\n"
    "            _emit_bound({'status': 'cancelled', 'state': 'cancelled'})\n"
    "        if st == 'submitting':\n"
    "            _emit_bound({'status': 'submitting', 'state': 'submitting', 'launcher_pid': data.get('launcher_pid')})\n"
    "        _emit_bound({'status': 'probe_error', 'error': f'unexpected switch fence state: {st!r}'})\n"
    "    if not allow_cancel:\n"
    "        _emit_bound({'status': 'missing', 'error': 'switch fence state absent after switch invocation'})\n"
    "    payload = {\n"
    "        'schema': 1,\n"
    "        'host': expected_host,\n"
    "        'rollout_id': rollout_id,\n"
    "        'grant_id': grant_id,\n"
    "        'switch_unit': switch_unit,\n"
    "        'state': 'cancelled',\n"
    "        'updated_at': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),\n"
    "    }\n"
    "    raw = (json.dumps(payload, sort_keys=True) + '\\n').encode('utf-8')\n"
    "    fd, tmp_name = tempfile.mkstemp(prefix=f'.{state_path.name}.', suffix='.tmp', dir=str(fence_path))\n"
    "    try:\n"
    "        os.fchmod(fd, 0o600)\n"
    "        with os.fdopen(fd, 'wb') as fh:\n"
    "            fh.write(raw); fh.flush(); os.fsync(fh.fileno())\n"
    "        os.replace(tmp_name, state_path)\n"
    "        dfd = os.open(str(fence_path), os.O_RDONLY)\n"
    "        try:\n"
    "            os.fsync(dfd)\n"
    "        except OSError as exc:\n"
    "            if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):\n"
    "                raise\n"
    "        finally:\n"
    "            os.close(dfd)\n"
    "    except BaseException:\n"
    "        try: os.unlink(tmp_name)\n"
    "        except OSError: pass\n"
    "        raise\n"
    "    _emit_bound({'status': 'cancelled', 'state': 'cancelled', 'newly_cancelled': True})\n"
    "except OSError as exc:\n"
    "    _emit_bound({'status': 'probe_error', 'error': f'switch fence probe OS error: {exc}'})\n"
    "finally:\n"
    "    try: fcntl.flock(lock_fd, fcntl.LOCK_UN)\n"
    "    finally: os.close(lock_fd)\n"
)


def _probe_or_cancel_switch_fence(
    *,
    fence_dir: str,
    switch_unit: str,
    host: str,
    rollout_id: str,
    grant_id: str,
    paseo_home: str,
    target_ssh: str | None,
    runner,
    hostname_fn: Callable[[], str],
    allow_cancel: bool,
) -> dict[str, Any]:
    try:
        expected_sid = HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]
        if target_ssh:
            cmd = " ".join([
                "python3 -I -B -c",
                shlex.quote(_TARGET_SWITCH_FENCE_PROBE_CODE),
                shlex.quote(fence_dir),
                shlex.quote(switch_unit),
                shlex.quote(host),
                shlex.quote(rollout_id),
                shlex.quote(grant_id),
                shlex.quote(paseo_home),
                shlex.quote(expected_sid),
                "1" if allow_cancel else "0",
            ])
            proc = runner(shlex.split(_wrap_ssh_cmd(target_ssh, cmd)), label="fence promote switch launch")
            data = json.loads(proc.stdout or "")
            if not isinstance(data, dict):
                raise ValueError(f"unexpected remote fence probe output: {data!r}")
            if data.get("hostname") != host or data.get("server_id") != expected_sid:
                raise ValueError(f"remote fence probe identity mismatch for {host!r}: {data!r}")
            return data
        return _local_probe_or_cancel_switch_fence(
            fence_dir=fence_dir,
            switch_unit=switch_unit,
            expected_host=host,
            rollout_id=rollout_id,
            grant_id=grant_id,
            paseo_home=paseo_home,
            expected_sid=expected_sid,
            allow_cancel=allow_cancel,
            hostname_fn=hostname_fn,
        )
    except SwitchStillActiveError:
        raise
    except Exception as exc:
        raise SwitchStillActiveError(
            f"switch fence probe failed for {switch_unit!r} on {host!r}: {exc}"
        ) from exc


_TARGET_SWITCH_SYSTEMCTL_PROBE_CODE = (
    "import json, pathlib, socket, subprocess, sys\n"
    "paseo_home, expected_host, expected_sid = sys.argv[1:4]\n"
    "cmd = sys.argv[4:]\n"
    "obs_host = (socket.gethostname() or '').strip().split('.', 1)[0]\n"
    "if obs_host != expected_host:\n"
    "    print(json.dumps({'ok': False, 'status': 'identity_mismatch', 'hostname': obs_host, "
    "'error': f'hostname {obs_host!r} != expected {expected_host!r}'})); sys.exit(0)\n"
    "sid_path = pathlib.Path(paseo_home) / 'server-id'\n"
    "try:\n"
    "    if sid_path.is_symlink() or not sid_path.is_file():\n"
    "        raise ValueError(f'missing or non-regular server-id: {sid_path}')\n"
    "    obs_sid = sid_path.read_text(encoding='utf-8').strip()\n"
    "except Exception as exc:\n"
    "    print(json.dumps({'ok': False, 'status': 'identity_mismatch', 'hostname': obs_host, 'error': str(exc)})); sys.exit(0)\n"
    "if obs_sid != expected_sid:\n"
    "    print(json.dumps({'ok': False, 'status': 'identity_mismatch', 'hostname': obs_host, 'server_id': obs_sid, "
    "'error': f'server-id {obs_sid!r} != expected {expected_sid!r}'})); sys.exit(0)\n"
    "try:\n"
    "    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)\n"
    "except Exception as exc:\n"
    "    print(json.dumps({'ok': False, 'status': 'cmd_error', 'hostname': obs_host, 'server_id': obs_sid, 'error': str(exc)})); sys.exit(0)\n"
    "if proc.returncode != 0:\n"
    "    detail = ((proc.stderr or '') + '\\n' + (proc.stdout or '')).strip()[:400]\n"
    "    print(json.dumps({'ok': False, 'status': 'cmd_failed', 'hostname': obs_host, 'server_id': obs_sid, "
    "'returncode': int(proc.returncode), 'error': detail})); sys.exit(0)\n"
    "print(json.dumps({'ok': True, 'hostname': obs_host, 'server_id': obs_sid, 'stdout': proc.stdout or ''}))\n"
)


def _extract_bound_remote_stdout(
    raw_stdout: str,
    *,
    host: str,
    expected_sid: str,
    stage_label: str,
) -> str:
    data = json.loads(raw_stdout or "")
    if (
        not isinstance(data, dict)
        or data.get("ok") is not True
        or data.get("hostname") != host
        or data.get("server_id") != expected_sid
        or not isinstance(data.get("stdout"), str)
    ):
        raise ValueError(f"{stage_label} identity/response invalid for {host!r}: {data!r}")
    return data["stdout"]


def _make_remote_cgroup_probe(
    target_ssh: str,
    runner,
    *,
    expected_host: str | None = None,
    paseo_home: str | None = None,
    expected_server_id: str | None = None,
) -> Callable[[str], dict[str, Any]]:
    check_host = bool(expected_host)
    check_sid = bool(paseo_home and expected_server_id)
    prelude_lines = ["import errno, json, os, pathlib, socket, sys"]
    bound_fields: list[str] = []
    if check_host:
        prelude_lines.extend([
            "obs_host = (socket.gethostname() or '').strip().split('.', 1)[0]",
            f"if obs_host != {expected_host!r}:",
            f"    print(json.dumps({{'status': 'probe_error', 'hostname': obs_host, 'error': f'wrong host {{obs_host!r}} != {expected_host!r}'}})); sys.exit(0)",
        ])
        bound_fields.append("'hostname': obs_host")
    if check_sid:
        prelude_lines.extend([
            f"sid_path = pathlib.Path({paseo_home!r}) / 'server-id'",
            "try:",
            "    if sid_path.is_symlink() or not sid_path.is_file():",
            "        raise ValueError(f'missing or non-regular server-id: {sid_path}')",
            "    obs_sid = sid_path.read_text(encoding='utf-8').strip()",
            "except Exception as exc:",
            "    print(json.dumps({'status': 'probe_error', 'error': f'server-id probe failed: {exc}'})); sys.exit(0)",
            f"if obs_sid != {expected_server_id!r}:",
            f"    print(json.dumps({{'status': 'probe_error', 'server_id': obs_sid, 'error': f'wrong server-id {{obs_sid!r}} != {expected_server_id!r}'}})); sys.exit(0)",
        ])
        bound_fields.append("'server_id': obs_sid")
    bound_dict = "{" + ", ".join(bound_fields) + "}"
    prelude_lines.append(f"def _emit_cg(obj): print(json.dumps({{**obj, **{bound_dict}}})); sys.exit(0)")
    remote_code = (
        "\n".join(prelude_lines) + "\n"
        "cg_root = pathlib.Path('/sys/fs/cgroup')\n"
        "if not cg_root.is_dir() or not os.access(cg_root, os.R_OK | os.X_OK):\n"
        "    _emit_cg({'status': 'probe_error', 'error': 'cgroup root inaccessible'})\n"
        "rel = (sys.argv[1].strip() or '/system.slice/nixos-upgrade.service').lstrip('/')\n"
        "cg_dir = cg_root / rel\n"
        "try:\n"
        "    os.lstat(cg_dir)\n"
        "except OSError as exc:\n"
        "    if exc.errno == errno.ENOENT and os.access(cg_dir.parent, os.R_OK | os.X_OK):\n"
        "        _emit_cg({'status': 'absent'})\n"
        "    _emit_cg({'status': 'probe_error', 'error': str(exc)})\n"
        "try:\n"
        "    ev_txt = (cg_dir / 'cgroup.events').read_text(encoding='utf-8')\n"
        "except OSError as exc:\n"
        "    _emit_cg({'status': 'probe_error', 'error': f'cgroup.events: {exc}'})\n"
        "pop_vals = [l.split()[1] for l in ev_txt.splitlines() if len(l.split()) == 2 and l.split()[0] == 'populated']\n"
        "if len(pop_vals) != 1 or not pop_vals[0].isdigit():\n"
        "    _emit_cg({'status': 'probe_error', 'error': f'invalid populated={pop_vals!r}'})\n"
        "if int(pop_vals[0]) != 0:\n"
        "    _emit_cg({'status': 'populated', 'populated': int(pop_vals[0])})\n"
        "try:\n"
        "    procs = (cg_dir / 'cgroup.procs').read_text(encoding='utf-8').split()\n"
        "except OSError as exc:\n"
        "    _emit_cg({'status': 'probe_error', 'error': f'cgroup.procs: {exc}'})\n"
        "if procs:\n"
        "    _emit_cg({'status': 'populated', 'populated': 1, 'procs': procs})\n"
        "_emit_cg({'status': 'unpopulated', 'populated': 0, 'procs': []})\n"
    )

    def _probe(control_group: str) -> dict[str, Any]:
        cmd = f"python3 -I -B -c {shlex.quote(remote_code)} {shlex.quote(control_group)}"
        proc = runner(shlex.split(_wrap_ssh_cmd(target_ssh, cmd)), label="probe remote cgroup v2")
        try:
            data = json.loads(proc.stdout or "")
        except json.JSONDecodeError as exc:
            return {"status": "probe_error", "error": f"invalid JSON from remote cgroup probe: {exc}"}
        return data if isinstance(data, dict) else {"status": "probe_error", "error": f"unexpected probe output: {data!r}"}

    return _probe


def _verify_promote_switch_exited(
    *,
    switch_unit: str,
    host: str,
    rollout_id: str,
    grant_id: str,
    switch_target_run_dir: str,
    switch_paseo_home: str,
    target_ssh: str | None,
    runner,
    hostname_fn: Callable[[], str] = socket.gethostname,
    cgroup_probe: Callable[[str], dict[str, Any]] | None = None,
    allow_cancel_fence: bool = True,
    operator_resolution: dict[str, Any] | None = None,
    verify_revision_cmd: str = "nixos-version --configuration-revision",
) -> dict[str, Any]:
    if operator_resolution is not None and not allow_cancel_fence:
        raise SwitchStillActiveError("operator_resolution cannot be used during forward post-switch verification")
    # Stage 0: validate identifiers and target paths
    try:
        if host not in HOST_DEPLOY_CONTRACTS:
            raise ValueError(f"unknown NixOS host {host!r}")
        expected_sid = HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]
        if not SWITCH_UNIT_RE.fullmatch(switch_unit) or not switch_unit.startswith(f"paseo-promote-{host}-"):
            raise ValueError(f"invalid promote switch unit {switch_unit!r} for host {host!r}")
        clean_fence_dir = _validate_target_abs_path(switch_target_run_dir, "switch_target_run_dir")
        clean_home = _validate_target_abs_path(switch_paseo_home, "switch_paseo_home")
    except Exception as exc:
        raise SwitchStillActiveError(f"invalid switch exit check parameters: {exc}") from exc

    # Stage 1 (H1): verify target host identity over the actual probe transport before any fence/systemd/cgroup check
    _verify_promote_switch_target_identity(
        host=host,
        paseo_home=clean_home,
        target_ssh=target_ssh,
        runner=runner,
        hostname_fn=hostname_fn,
    )

    # Stage 2 (H2): verify or atomically cancel the target-side launch fence
    fence_res = _probe_or_cancel_switch_fence(
        fence_dir=clean_fence_dir,
        switch_unit=switch_unit,
        host=host,
        rollout_id=rollout_id,
        grant_id=grant_id,
        paseo_home=clean_home,
        target_ssh=target_ssh,
        runner=runner,
        hostname_fn=hostname_fn,
        allow_cancel=allow_cancel_fence,
    )
    fence_status = fence_res.get("status")
    fence_rc = fence_res.get("returncode")
    if fence_status not in ("exited", "exited_nonzero", "interrupted", "cancelled", "pre_submit_refused", "submitting"):
        raise SwitchStillActiveError(
            f"switch launch fence not settled for {switch_unit!r}: {fence_res!r}"
        )
    if not allow_cancel_fence and (fence_status != "exited" or fence_rc != 0):
        raise SwitchStillActiveError(
            f"switch launch fence did not confirm clean exit for {switch_unit!r}: {fence_res!r}"
        )
    if operator_resolution is not None:
        if fence_status != operator_resolution["observed_fence_state"] or (fence_status == "exited" and fence_rc == 0):
            raise SwitchStillActiveError(
                f"live switch fence state {fence_status!r} (returncode={fence_rc!r}) does not match "
                f"operator resolution observed_fence_state {operator_resolution['observed_fence_state']!r}"
            )

    # Stage 3 (M1): inspect systemd unit (identity-bound on SSH) and parse strictly inside SwitchStillActiveError normalization
    show_argv = [
        "systemctl", "show",
        "-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
        "-p", "MainPID", "-p", "ControlPID", "-p", "ControlGroup",
        "-p", "Result", "-p", "InvocationID",
        switch_unit,
    ]
    if target_ssh:
        show_inner = " ".join([
            "python3 -I -B -c",
            shlex.quote(_TARGET_SWITCH_SYSTEMCTL_PROBE_CODE),
            shlex.quote(clean_home),
            shlex.quote(host),
            shlex.quote(expected_sid),
            *[shlex.quote(a) for a in show_argv],
        ])
        show_cmd = _wrap_ssh_cmd(target_ssh, show_inner)
    else:
        show_cmd = shlex.join(show_argv)
    try:
        svc_proc = runner(shlex.split(show_cmd), label="check promote switch unit exited")
        show_stdout = (
            _extract_bound_remote_stdout(
                svc_proc.stdout or "",
                host=host,
                expected_sid=expected_sid,
                stage_label="check promote switch unit exited",
            )
            if target_ssh
            else (svc_proc.stdout or "")
        )
        svc_kv = _parse_systemd_kv(show_stdout)
        _require_keys(
            svc_kv,
            ("LoadState", "ActiveState", "SubState", "MainPID", "ControlPID", "ControlGroup"),
            switch_unit,
        )
    except SwitchStillActiveError:
        raise
    except Exception as exc:
        raise SwitchStillActiveError(
            f"cannot inspect promote switch unit {switch_unit!r}: {exc}"
        ) from exc

    main_pid = svc_kv["MainPID"].strip()
    ctrl_pid = svc_kv["ControlPID"].strip()
    if main_pid != "0" or ctrl_pid != "0":
        raise SwitchStillActiveError(
            f"promote switch unit {switch_unit!r} has non-zero PIDs "
            f"MainPID={main_pid!r}, ControlPID={ctrl_pid!r}"
        )
    triple = (svc_kv["LoadState"], svc_kv["ActiveState"], svc_kv["SubState"])
    cg = svc_kv["ControlGroup"].strip()
    inv_id = svc_kv.get("InvocationID", "").strip()
    if fence_status in ("cancelled", "pre_submit_refused"):
        if triple != ("not-found", "inactive", "dead") or cg != "":
            raise SwitchStillActiveError(
                f"{fence_status} promote switch unit {switch_unit!r} unexpectedly observed in systemd: "
                f"triple={triple!r}, ControlGroup={cg!r}"
            )
    elif fence_status == "exited" and fence_rc == 0:
        if triple not in (
            ("not-found", "inactive", "dead"),
            ("loaded", "inactive", "dead"),
            ("loaded", "failed", "failed"),
        ):
            raise SwitchStillActiveError(
                f"promote switch unit {switch_unit!r} is still active or unsettled: "
                f"LoadState={triple[0]!r}, ActiveState={triple[1]!r}, SubState={triple[2]!r}"
            )
    else:
        # submitting, interrupted, exited_nonzero, or exited with non-zero rc:
        # require manager-backed settled unit with non-empty InvocationID unless
        # backed by a verified, operator-authorized switch-exit resolution receipt.
        if operator_resolution is not None:
            settled_ok = (triple == ("not-found", "inactive", "dead") and cg == "") or (
                triple in (("loaded", "inactive", "dead"), ("loaded", "failed", "failed"))
            )
            if not settled_ok:
                raise SwitchStillActiveError(
                    f"promote switch unit {switch_unit!r} is still active or unsettled despite "
                    f"operator resolution {operator_resolution['resolution_id']!r}: "
                    f"triple={triple!r}, ControlGroup={cg!r}"
                )
        elif triple not in (("loaded", "inactive", "dead"), ("loaded", "failed", "failed")) or not inv_id:
            raise SwitchStillActiveError(
                f"promote switch unit {switch_unit!r} launch is indeterminate while fence is "
                f"{fence_status!r} (returncode={fence_rc!r}): triple={triple!r}, InvocationID={inv_id!r}"
            )

    # Stage 4 (M1): normalize all cgroup probe operational errors to SwitchStillActiveError (identity-bound on SSH)
    settled_failed = triple[1] == "failed" and triple[2] == "failed"
    cgroup_status = "absent" if triple == ("not-found", "inactive", "dead") else "unpopulated"
    if settled_failed or cg or cgroup_probe is not None or target_ssh is not None or sys.platform.startswith("linux"):
        probe_fn = cgroup_probe or (
            _make_remote_cgroup_probe(
                target_ssh,
                runner,
                expected_host=host,
                paseo_home=clean_home,
                expected_server_id=expected_sid,
            )
            if target_ssh
            else _default_cgroup_probe
        )
        target_cg = cg or f"/system.slice/{switch_unit}"
        try:
            probe_res = probe_fn(target_cg)
        except SwitchStillActiveError:
            raise
        except Exception as exc:
            raise SwitchStillActiveError(
                f"cgroup probe failed for promote switch unit {switch_unit!r} ({target_cg!r}): {exc}"
            ) from exc
        if target_ssh is not None and cgroup_probe is None:
            if (
                not isinstance(probe_res, dict)
                or probe_res.get("hostname") != host
                or probe_res.get("server_id") != expected_sid
            ):
                raise SwitchStillActiveError(
                    f"remote cgroup probe identity mismatch for promote switch unit {switch_unit!r} "
                    f"on {host!r}: {probe_res!r}"
                )
        status = probe_res.get("status") if isinstance(probe_res, dict) else "probe_error"
        if status == "populated":
            raise SwitchStillActiveError(
                f"promote switch unit {switch_unit!r} cgroup {target_cg!r} still populated: {probe_res!r}"
            )
        allowed_statuses = ("absent",) if fence_status in ("cancelled", "pre_submit_refused") else ("absent", "unpopulated")
        if status not in allowed_statuses:
            raise SwitchStillActiveError(
                f"cgroup probe failed for promote switch unit {switch_unit!r} ({target_cg!r}): {probe_res!r}"
            )
        cgroup_status = status

    # Stage 5 (M1): inspect queued systemd jobs (identity-bound on SSH)
    jobs_argv = ["systemctl", "list-jobs", "--no-legend"]
    if target_ssh:
        jobs_inner = " ".join([
            "python3 -I -B -c",
            shlex.quote(_TARGET_SWITCH_SYSTEMCTL_PROBE_CODE),
            shlex.quote(clean_home),
            shlex.quote(host),
            shlex.quote(expected_sid),
            *[shlex.quote(a) for a in jobs_argv],
        ])
        jobs_cmd = _wrap_ssh_cmd(target_ssh, jobs_inner)
    else:
        jobs_cmd = shlex.join(jobs_argv)
    try:
        jobs_proc = runner(shlex.split(jobs_cmd), label="check no queued promote switch jobs")
        jobs_stdout = (
            _extract_bound_remote_stdout(
                jobs_proc.stdout or "",
                host=host,
                expected_sid=expected_sid,
                stage_label="check no queued promote switch jobs",
            )
            if target_ssh
            else (jobs_proc.stdout or "")
        )
        for line in jobs_stdout.splitlines():
            text = line.strip()
            if not text:
                continue
            if not SYSTEMD_JOB_LINE_RE.match(text):
                raise ValueError(f"unparseable systemctl list-jobs line: {text!r}")
            unit = text.split()[1]
            if unit == switch_unit:
                raise SwitchStillActiveError(f"queued systemd job remains for {switch_unit!r}: {text!r}")
    except SwitchStillActiveError:
        raise
    except Exception as exc:
        raise SwitchStillActiveError(
            f"cannot inspect queued systemd jobs for promote switch unit {switch_unit!r}: {exc}"
        ) from exc
    live_observed_revision: str | None = None
    if operator_resolution is not None:
        # Stage 6 (R18 M1): confirm live target configuration revision matches approved observation
        # over the same identity-verified transport before clearing the controller slot.
        try:
            rev_argv = _validate_manual_verify_revision_cmd(verify_revision_cmd)
            if target_ssh:
                rev_inner = " ".join([
                    "python3 -I -B -c",
                    shlex.quote(_TARGET_SWITCH_SYSTEMCTL_PROBE_CODE),
                    shlex.quote(clean_home),
                    shlex.quote(host),
                    shlex.quote(expected_sid),
                    *[shlex.quote(a) for a in rev_argv],
                ])
                rev_cmd = _wrap_ssh_cmd(target_ssh, rev_inner)
            else:
                rev_cmd = shlex.join(rev_argv)
            rev_proc = runner(shlex.split(rev_cmd), label="verify promote switch target revision")
            rev_stdout = (
                _extract_bound_remote_stdout(
                    rev_proc.stdout or "",
                    host=host,
                    expected_sid=expected_sid,
                    stage_label="verify promote switch target revision",
                )
                if target_ssh
                else (rev_proc.stdout or "")
            )
            live_rev = rev_stdout.strip().lower()
            if not REV_HEX_RE.fullmatch(live_rev):
                raise ValueError(f"live target revision is not 7-40 hex chars: {rev_stdout.strip()!r}")
            approved_rev = operator_resolution["evidence"]["observed_revision"].strip().lower()
            rev_matches = live_rev == approved_rev or (
                len(approved_rev) == 40 and approved_rev.startswith(live_rev)
            )
            if not rev_matches:
                raise SwitchStillActiveError(
                    f"live target configuration revision {live_rev!r} does not match approved "
                    f"observed_revision {approved_rev!r} for resolution {operator_resolution['resolution_id']!r}"
                )
            live_observed_revision = live_rev
        except SwitchStillActiveError:
            raise
        except Exception as exc:
            raise SwitchStillActiveError(
                f"cannot verify live target configuration revision for promote switch unit {switch_unit!r}: {exc}"
            ) from exc

    out_res = {
        "switch_unit": switch_unit,
        "fence_state": fence_status,
        "fence_returncode": fence_rc,
        "load_state": triple[0],
        "active_state": triple[1],
        "sub_state": triple[2],
        "invocation_id": inv_id,
        "cgroup_status": cgroup_status,
        "result": svc_kv.get("Result", ""),
    }
    if operator_resolution is not None:
        out_res["resolution_id"] = operator_resolution["resolution_id"]
        out_res["live_observed_revision"] = live_observed_revision
    return out_res


def _run_with_optional_timeout(runner, argv: list[str], *, label: str, timeout: int):
    if _runner_accepts_kwarg(runner, "timeout"):
        return runner(argv, label=label, timeout=timeout)
    return runner(argv, label=label)


_PINNED_PY_BOOTSTRAP = (
    "import hashlib, pathlib, stat, sys\n"
    "p = pathlib.Path(sys.argv[1])\n"
    "exp = sys.argv[2]\n"
    "if p.is_symlink(): raise SystemExit(f'symlink forbidden: {p}')\n"
    "st = p.lstat()\n"
    "if not stat.S_ISREG(st.st_mode): raise SystemExit(f'non-regular helper: {p}')\n"
    "raw = p.read_bytes()\n"
    "obs = hashlib.sha256(raw).hexdigest()\n"
    "if obs != exp: raise SystemExit(f'helper sha256 mismatch for {p}: {obs} != {exp}')\n"
    "sys.argv = [str(p), *sys.argv[3:]]\n"
    "exec(compile(raw, str(p), 'exec'), {'__name__': '__main__', '__file__': str(p)})\n"
)


def _build_pinned_python_helper_argv(
    python_bin: str,
    script_path: Path,
    expected_sha256: str,
    helper_args: list[str],
) -> list[str]:
    """Execute a rollout Python helper only after verifying its exact SHA-256 at invocation."""
    if not isinstance(expected_sha256, str) or not mcr.SHA256_RE.fullmatch(expected_sha256):
        raise ValueError(f"invalid expected SHA-256 for helper {script_path}: {expected_sha256!r}")
    return [
        python_bin, "-I", "-B", "-c", _PINNED_PY_BOOTSTRAP,
        str(script_path), expected_sha256, *helper_args,
    ]


def _runner_accepts_kwarg(runner, kwarg: str) -> bool:
    if runner is _run_cmd:
        return True
    try:
        sig = inspect.signature(runner)
    except (TypeError, ValueError):
        return False
    return kwarg in sig.parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    )


def _build_nix_eval_flake_attr(flake_uri: str, target_sha: str, host: str) -> str:
    """Derive immutable commit flake attribute for evaluating services.paseo.package."""
    if not SHA40_RE.fullmatch(target_sha):
        raise ValueError(f"target_sha must be 40-char lowercase hex for nix eval: {target_sha!r}")
    base_and_q, _attr = flake_uri.strip().rsplit("#", 1)
    if "?" in base_and_q:
        base, query_str = base_and_q.split("?", 1)
        qs = parse_qs(query_str, keep_blank_values=True)
    else:
        base, qs = base_and_q, {}
    dir_vals = qs.get("dir", [])
    flake_dir = _validate_flake_dir(dir_vals[0]) if dir_vals else ""
    params: list[str] = []
    if base.startswith(("github:", "gitlab:")):
        provider, rest = base.split(":", 1)
        parts = [p for p in rest.split("/") if p]
        if len(parts) < 2:
            raise ValueError(f"malformed {provider}: flake URI {flake_uri!r}")
        pinned_base = f"{provider}:{parts[0]}/{parts[1]}/{target_sha}"
    else:
        if base.startswith("git+https://github.com/"):
            base_norm = base.rstrip("/")
            pinned_base = base_norm[:-4] if base_norm.endswith(".git") else base_norm
            if pinned_base.endswith(".git"):
                raise ValueError(f"flake URI has repeated .git suffix: {flake_uri!r}")
        else:
            pinned_base = base
        params.append(f"rev={target_sha}")
    if flake_dir:
        params.append(f"dir={flake_dir}")
    query = f"?{'&'.join(params)}" if params else ""
    return f"{pinned_base}{query}#nixosConfigurations.{host}.config.services.paseo.package"


def _extract_systemd_exec_start_path(stdout: str) -> str | None:
    text = (stdout or "").strip()
    if not text:
        return None
    m = re.search(r"\bpath=([^\s;{}]+)", text)
    if m:
        return m.group(1).strip()
    if text.startswith("ExecStart="):
        text = text[len("ExecStart="):].strip()
    first = text.split(None, 1)[0].lstrip("@-:!+")
    return first or None


def _verify_target_commit_binding(
    *,
    deploy_repo: Path,
    target_sha: str,
    host: str,
    deploy_branch: str,
    expected_remote_url: str,
    pins: dict[str, Any],
    unit_info: dict[str, str],
    runner,
    repo_root: Path | None = None,
    target_ssh: str | None = None,
    nix_eval_cmd: str | None = None,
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
    expected_lock_path = unit_info["expected_flake_lock_path"]
    if lock_path != expected_lock_path:
        raise ValueError(
            f"pinned flake_lock_path {lock_path!r} != unit --flake effective lock path {expected_lock_path!r} "
            f"(from {unit_info['flake_uri']!r})"
        )
    proc = runner(
        ["git", "-C", str(deploy_repo), "show", f"{target_sha}:{lock_path}"],
        label=f"read {lock_path} at target_sha",
    )
    try:
        lock_data = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise ValueError(f"{lock_path} at {target_sha} is not valid JSON: {exc}") from exc
    if not isinstance(lock_data, dict):
        raise ValueError(f"{lock_path} at {target_sha} must be a JSON object")
    resolved_node, locked = _resolve_root_flake_input(lock_data, "paseo-nix", lock_path)
    if locked.get("type") != "github" or locked.get("owner") != "frdminc" or locked.get("repo") != "paseo-nix":
        raise ValueError(
            f"{lock_path} at {target_sha} resolved node {resolved_node!r} locked source mismatch: "
            f"type={locked.get('type')!r} {locked.get('owner')!r}/{locked.get('repo')!r}"
        )
    if locked.get("rev") != spec["paseo_nix_rev"] or locked.get("rev") != pins.get("paseo_nix_rev", locked.get("rev")):
        raise ValueError(
            f"{lock_path} at {target_sha} paseo-nix rev {locked.get('rev')!r} != pinned {spec['paseo_nix_rev']!r}"
        )
    if locked.get("narHash") != spec["paseo_nix_nar_hash"]:
        raise ValueError(
            f"{lock_path} at {target_sha} paseo-nix narHash {locked.get('narHash')!r} != pinned {spec['paseo_nix_nar_hash']!r}"
        )

    # Real Nix evaluation of services.paseo.package (replaces textual flake.nix heuristics).
    flake_attr = _build_nix_eval_flake_attr(unit_info["flake_uri"], target_sha, host)
    if nix_eval_cmd:
        eval_argv = [*shlex.split(nix_eval_cmd), "--json", flake_attr, "--apply", NIX_EVAL_APPLY_EXPR]
    else:
        inner_eval = [DEFAULT_NIX_EVAL_BIN, "eval", "--json", flake_attr, "--apply", NIX_EVAL_APPLY_EXPR]
        eval_argv = (
            shlex.split(_wrap_ssh_cmd(target_ssh, shlex.join(inner_eval)))
            if target_ssh
            else inner_eval
        )
    eval_proc = runner(eval_argv, label="evaluate NixOS services.paseo.package")
    try:
        eval_data = json.loads(eval_proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise ValueError(f"nix eval services.paseo.package returned invalid JSON: {exc}") from exc
    if not isinstance(eval_data, dict):
        raise ValueError("nix eval services.paseo.package must return a JSON object")
    checks = (
        ("outPath", "evaluated_paseo_package_out_path"),
        ("drvPath", "evaluated_paseo_package_drv"),
        ("srcUrl", "evaluated_paseo_src_url"),
        ("srcHash", "evaluated_paseo_src_sri"),
    )
    for eval_key, spec_key in checks:
        obs_val = eval_data.get(eval_key)
        exp_val = spec[spec_key]
        if obs_val != exp_val:
            raise ValueError(
                f"evaluated services.paseo.package.{eval_key} {obs_val!r} != pinned {spec_key} {exp_val!r}"
            )
    if repo_root is not None and (repo_root / mcr.RELEASE_RECORD_REL).is_file():
        release_rec = mcr.load_release_record(repo_root)
        if eval_data["srcUrl"] != release_rec["paseo_nix_tarball_url"]:
            raise ValueError(
                f"evaluated services.paseo.package.srcUrl {eval_data['srcUrl']!r} != "
                f"release record {release_rec['paseo_nix_tarball_url']!r}"
            )
        if eval_data["srcHash"] != release_rec["paseo_nix_tarball_sri"]:
            raise ValueError(
                f"evaluated services.paseo.package.srcHash {eval_data['srcHash']!r} != "
                f"release record {release_rec['paseo_nix_tarball_sri']!r}"
            )
    return {
        "flake_lock_path": lock_path,
        "resolved_node": resolved_node,
        "paseo_nix_rev": locked["rev"],
        "paseo_nix_nar_hash": locked["narHash"],
        "evaluated_paseo_package_out_path": spec["evaluated_paseo_package_out_path"],
        "evaluated_paseo_package_drv": spec["evaluated_paseo_package_drv"],
        "evaluated_paseo_src_url": spec["evaluated_paseo_src_url"],
        "evaluated_paseo_src_sri": spec["evaluated_paseo_src_sri"],
        "evaluated_toplevel_ci_run": spec["evaluated_toplevel_ci_run"],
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
    race = data.get("mutable_branch_race_acceptance")
    if not isinstance(race, dict):
        raise ValueError(
            "approval missing required mutable_branch_race_acceptance object "
            "(issue-approval --accept-mutable-branch-race --race-recovery-owner ... --race-recovery-deadline-utc ...)"
        )
    if race.get("accepted") is not True or race.get("accepted_by") != "djbclark":
        raise ValueError("mutable_branch_race_acceptance must set accepted=True and accepted_by='djbclark'")
    for rkey in ("recovery_owner", "reason"):
        rval = race.get(rkey)
        if not isinstance(rval, str) or not rval.strip():
            raise ValueError(f"mutable_branch_race_acceptance missing non-empty {rkey}")
    race_deadline = mcr._parse_utc(race.get("recovery_deadline_utc"), "mutable_branch_race_acceptance.recovery_deadline_utc")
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
        "mutable_branch_race_acceptance": {
            "accepted": True,
            "accepted_by": "djbclark",
            "recovery_owner": race["recovery_owner"].strip(),
            "recovery_deadline_utc": mcr._format_utc(race_deadline),
            "reason": race["reason"].strip(),
        },
    }


def _verify_race_acceptance_window(
    race_acceptance: dict[str, Any],
    collision_info: dict[str, Any],
    min_timer_margin_seconds: float,
    min_deadline_slack_seconds: float = MIN_PRE_PUSH_DEADLINE_SLACK_SECONDS,
) -> None:
    deadline_utc = mcr._parse_utc(
        race_acceptance.get("recovery_deadline_utc"),
        "mutable_branch_race_acceptance.recovery_deadline_utc",
    )
    target_utc = mcr._parse_utc(collision_info["target_utc"], "target_utc")
    next_elapse_utc = mcr._parse_utc(collision_info["next_elapse_utc"], "next_elapse_utc")
    remaining = (deadline_utc - target_utc).total_seconds()
    if remaining <= 0:
        raise ValueError(
            f"mutable-branch race recovery_deadline_utc {mcr._format_utc(deadline_utc)} "
            f"already passed on target clock {mcr._format_utc(target_utc)}"
        )
    if remaining < min_deadline_slack_seconds:
        raise ValueError(
            f"mutable-branch race recovery_deadline_utc {mcr._format_utc(deadline_utc)} has only "
            f"{remaining:.0f}s remaining on target clock {mcr._format_utc(target_utc)}; "
            f"requires >= {min_deadline_slack_seconds:.0f}s slack before publication push"
        )
    buffer_required = min_timer_margin_seconds / 2.0
    if (next_elapse_utc - deadline_utc).total_seconds() < buffer_required:
        raise ValueError(
            f"mutable-branch race recovery_deadline_utc {mcr._format_utc(deadline_utc)} must be at least "
            f"{buffer_required:.0f}s before next_elapse_utc {mcr._format_utc(next_elapse_utc)}"
        )


def _run_cmd(
    argv: list[str],
    *,
    label: str,
    capture: bool = True,
    timeout: int = 360,
    env: dict[str, str] | None = None,
    allow_fail: bool = False,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, capture_output=capture, text=True, timeout=timeout, check=False, env=env)
    if proc.returncode != 0 and not allow_fail:
        detail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[:400]
        raise CommandFailedError(
            f"{label} exited {proc.returncode}: {detail}",
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )
    return proc


def _make_remote_script_reader(target_ssh: str, runner) -> Callable[[str], str]:
    remote_code = (
        "import pathlib, sys; "
        "p = pathlib.Path(sys.argv[1]); "
        "sys.exit(2) if not p.is_file() else sys.stdout.write(p.read_text(encoding='utf-8'))"
    )

    def _read(exec_path: str) -> str:
        cmd = f"python3 -I -B -c {shlex.quote(remote_code)} {shlex.quote(exec_path)}"
        proc = runner(shlex.split(_wrap_ssh_cmd(target_ssh, cmd)), label="read remote nixos-upgrade script")
        return proc.stdout or ""

    return _read


def _make_remote_stat_fn(target_ssh: str, runner) -> Callable[[str], Any]:
    remote_code = (
        "import errno, os, sys\n"
        "try:\n"
        "    os.lstat(sys.argv[1])\n"
        "    print('EXISTS')\n"
        "except OSError as e:\n"
        "    print('ENOENT' if e.errno == errno.ENOENT else f'ERR:{e.errno}:{e.strerror}')\n"
    )

    def _stat(path: str) -> bool:
        cmd = f"python3 -I -B -c {shlex.quote(remote_code)} {shlex.quote(path)}"
        proc = runner(shlex.split(_wrap_ssh_cmd(target_ssh, cmd)), label=f"remote lstat {path}")
        out = (proc.stdout or "").strip()
        if out == "ENOENT":
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
        if out == "EXISTS":
            return True
        if out.startswith("ERR:"):
            parts = out.split(":", 2)
            code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else errno.EIO
            msg = parts[2] if len(parts) > 2 else out
            raise OSError(code, msg, path)
        raise ValueError(f"unexpected remote lstat response for {path!r}: {out!r}")

    return _stat


def _verify_remote_kit_manifest(
    *,
    target_ssh: str,
    target_kit_dir: Path,
    expected_manifest_sha256: str,
    expected_files: dict[str, str],
    runner,
) -> dict[str, Any]:
    if target_kit_dir.name != "rollout" or target_kit_dir.parent.name != "scripts":
        raise ValueError(
            f"--target-kit-dir must end in scripts/rollout, got {str(target_kit_dir)!r}"
        )
    if not isinstance(expected_manifest_sha256, str) or not mcr.SHA256_RE.fullmatch(expected_manifest_sha256):
        raise ValueError(f"invalid expected_manifest_sha256: {expected_manifest_sha256!r}")
    if not isinstance(expected_files, dict) or not expected_files:
        raise ValueError("admission kit manifest snapshot missing non-empty files map")
    target_repo_root = target_kit_dir.parent.parent
    remote_code = (
        "import hashlib, json, pathlib, stat, sys\n"
        "root = pathlib.Path(sys.argv[1]).resolve()\n"
        "files = {}\n"
        "def record(p, rel):\n"
        "    if p.is_symlink(): raise SystemExit(f'symlink forbidden: {rel}')\n"
        "    st = p.lstat()\n"
        "    if not stat.S_ISREG(st.st_mode): raise SystemExit(f'non-regular file: {rel}')\n"
        "    files[rel] = hashlib.sha256(p.read_bytes()).hexdigest()\n"
        "hook = root / '.ade' / 'rollout.toml'\n"
        "if not hook.exists(): raise SystemExit('missing .ade/rollout.toml')\n"
        "record(hook, '.ade/rollout.toml')\n"
        "docs = root / 'docs' / 'rollout'\n"
        "if not docs.is_dir(): raise SystemExit('missing docs/rollout')\n"
        "for pat in ('*.md', '*.toml', '*.json'):\n"
        "    for p in sorted(docs.glob(pat)):\n"
        "        if not p.is_dir(): record(p, p.relative_to(root).as_posix())\n"
        "scripts = root / 'scripts' / 'rollout'\n"
        "if not scripts.is_dir(): raise SystemExit('missing scripts/rollout')\n"
        "for p in sorted(scripts.iterdir()):\n"
        "    if p.name == '__pycache__' or p.suffix == '.pyc' or p.name.startswith('.'): continue\n"
        "    if not p.is_dir(): record(p, p.relative_to(root).as_posix())\n"
        "print(json.dumps({'files': files}, sort_keys=True))\n"
    )
    cmd = f"python3 -I -B -c {shlex.quote(remote_code)} {shlex.quote(str(target_repo_root))}"
    proc = runner(shlex.split(_wrap_ssh_cmd(target_ssh, cmd)), label="verify remote target kit manifest")
    try:
        payload = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise ValueError(f"remote kit manifest probe returned invalid JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("files"), dict):
        raise ValueError("remote kit manifest probe missing files object")
    remote_files = payload["files"]
    if remote_files != expected_files:
        missing = sorted(set(expected_files) - set(remote_files))
        extra = sorted(set(remote_files) - set(expected_files))
        mismatched = sorted(k for k in set(expected_files) & set(remote_files) if expected_files[k] != remote_files[k])
        raise ValueError(
            f"remote target kit mismatch on {target_ssh!r} at {str(target_repo_root)!r}: "
            f"missing={missing}, extra={extra}, mismatched={mismatched}"
        )
    return {"target_repo_root": str(target_repo_root), "kit_manifest_sha256": expected_manifest_sha256, "file_count": len(remote_files)}


def _write_remote_file_0600(
    target_ssh: str,
    remote_path: str,
    payload: bytes,
    runner,
    *,
    label: str = "write remote readiness-before.json",
    timeout: int | None = None,
) -> None:
    b64 = base64.b64encode(payload).decode("ascii")
    remote_code = (
        "import base64, os, pathlib, sys, tempfile\n"
        "dst = pathlib.Path(sys.argv[1])\n"
        "data = base64.b64decode(sys.argv[2])\n"
        "dst.parent.mkdir(parents=True, exist_ok=True)\n"
        "fd, tmp = tempfile.mkstemp(prefix=f'.{dst.name}.', suffix='.tmp', dir=str(dst.parent))\n"
        "try:\n"
        "    os.fchmod(fd, 0o600)\n"
        "    with os.fdopen(fd, 'wb') as fh:\n"
        "        fh.write(data); fh.flush(); os.fsync(fh.fileno())\n"
        "    os.replace(tmp, dst)\n"
        "except BaseException:\n"
        "    try: os.unlink(tmp)\n"
        "    except OSError: pass\n"
        "    raise\n"
    )
    cmd = f"python3 -I -B -c {shlex.quote(remote_code)} {shlex.quote(remote_path)} {shlex.quote(b64)}"
    argv = shlex.split(_wrap_ssh_cmd(target_ssh, cmd))
    if timeout is not None:
        _run_with_optional_timeout(runner, argv, label=label, timeout=timeout)
    else:
        runner(argv, label=label)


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


def _parse_systemd_exec_prefixes(first_token: str) -> tuple[str, str]:
    """Strip systemd ExecStart prefixes (@, -, :, +, !, !!). Returns (exec_path, prefixes)."""
    prefixes: list[str] = []
    tok = first_token
    while tok and tok[0] in SYSTEMD_EXEC_PREFIXES:
        prefixes.append(tok[0])
        tok = tok[1:]
    return tok, "".join(prefixes)


def _strip_systemd_exec_prefixes(first_token: str) -> tuple[str, bool]:
    """Strip systemd ExecStart prefixes (@, -, :, +, !, !!). Returns (exec_path, has_at_prefix)."""
    tok, prefixes = _parse_systemd_exec_prefixes(first_token)
    return tok, ("@" in prefixes)


def _validate_and_extract_rebuild_flake_entry(
    args: list[str],
    *,
    context_line: str,
    arg_expansions: list[tuple[str, ...]] | None = None,
    arg_quoted: list[bool] | None = None,
    arg_unquoted_glob: list[bool] | None = None,
    noglob_active: bool = False,
) -> tuple[str, bool, bool]:
    """Strictly validate one nixos-rebuild argv and return (flake_selector, has_unquoted_glob, is_standalone_word)."""
    actions: list[str] = []
    flakes: list[tuple[str, bool, bool]] = []
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        exps = arg_expansions[i] if arg_expansions is not None else ()
        quoted = arg_quoted[i] if arg_quoted is not None else False
        has_glob = arg_unquoted_glob[i] if arg_unquoted_glob is not None else False
        if tok == "--":
            raise ValueError(f"unsupported '--' option terminator in nixos-rebuild command: {context_line!r}")

        is_flake = False
        is_standalone = False
        val = ""
        val_exps: tuple[str, ...] = ()
        val_glob = False
        if tok in {"--flake", "-F"}:
            if exps:
                raise ValueError(f"unsafe shell token/expansion in --flake flag: {context_line!r}")
            if i + 1 >= n:
                raise ValueError(f"missing or shell-split --flake argument in line: {context_line!r}")
            val = args[i + 1]
            val_exps = arg_expansions[i + 1] if arg_expansions is not None else ()
            val_glob = arg_unquoted_glob[i + 1] if arg_unquoted_glob is not None else False
            is_flake = True
            is_standalone = True
            i += 2
        elif tok.startswith("--flake="):
            val = tok[len("--flake="):]
            val_exps = exps
            val_glob = has_glob
            is_flake = True
            i += 1
        elif tok.startswith("-F="):
            val = tok[len("-F="):]
            val_exps = exps
            val_glob = has_glob
            is_flake = True
            i += 1
        elif tok.startswith("-F") and len(tok) > 2:
            val = tok[2:]
            val_exps = exps
            val_glob = has_glob
            is_flake = True
            i += 1

        if is_flake:
            if not val:
                raise ValueError(f"empty --flake argument in line: {context_line!r}")
            if (
                val_exps
                or val in {"&", "&&", "||"}
                or any(ch in val for ch in ("$", "`", "<", ">", ";", "|", "(", ")", "\n", "\r"))
            ):
                raise ValueError(
                    f"unsafe shell token/expansion in --flake argument {val!r}: {context_line!r}"
                )
            flakes.append((val, val_glob, is_standalone))
            continue

        if exps or (not quoted and ("$" in tok or "`" in tok)):
            raise ValueError(
                f"unsafe shell token/expansion in nixos-rebuild argument {tok!r}: {context_line!r}"
            )
        if arg_unquoted_glob is not None and has_glob and not noglob_active:
            raise ValueError(
                f"unquoted shell glob metacharacter in nixos-rebuild argument {tok!r}: {context_line!r}"
            )
        if tok in ALLOWED_REBUILD_BOOL_FLAGS:
            i += 1
            continue
        if tok.startswith("-"):
            raise ValueError(
                f"unsupported nixos-rebuild option {tok!r} in nixos-upgrade command: {context_line!r}"
            )
        if tok in ALLOWED_REBUILD_ACTIONS:
            actions.append(tok)
            i += 1
            continue
        raise ValueError(
            f"unsupported nixos-rebuild positional argument {tok!r} in nixos-upgrade command: {context_line!r}"
        )

    if len(actions) != 1:
        raise ValueError(
            f"expected exactly 1 nixos-rebuild action (switch|boot), found {actions!r}: {context_line!r}"
        )
    if len(flakes) != 1:
        raise ValueError(
            f"expected exactly 1 flake selector (--flake/-F) per nixos-rebuild command, "
            f"found {len(flakes)}: {context_line!r}"
        )
    return flakes[0]


def _validate_and_extract_rebuild_flake_uri(
    args: list[str],
    *,
    context_line: str,
    arg_expansions: list[tuple[str, ...]] | None = None,
    arg_quoted: list[bool] | None = None,
) -> str:
    """Strictly validate one nixos-rebuild argv and return its single flake selector."""
    uri, _has_glob, _is_standalone = _validate_and_extract_rebuild_flake_entry(
        args,
        context_line=context_line,
        arg_expansions=arg_expansions,
        arg_quoted=arg_quoted,
    )
    return uri


def _extract_flake_uris_from_tokens(tokens: list[str]) -> list[str]:
    return [_validate_and_extract_rebuild_flake_uri(tokens, context_line=" ".join(tokens))]


def _extract_service_exec_context(unit_text: str) -> dict[str, Any]:
    """Parse effective [Service] context, applying UnsetEnvironment= last and recording hazards."""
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

    list_forbidden = {
        "EnvironmentFile",
        "PassEnvironment",
        "BindPaths",
        "BindReadOnlyPaths",
        "TemporaryFileSystem",
        "InaccessiblePaths",
        "ExecStartPre",
        "MountImages",
        "ExtensionImages",
    }
    scalar_forbidden = {"RootDirectory", "RootImage", "PAMName"}
    truthy_vals = {"1", "yes", "true", "on"}

    in_service = False
    user = ""
    working_directory = ""
    env: dict[str, str] = {}
    unset_env_entries: list[str] = []
    forbidden: dict[str, list[str]] = {}
    unknown_directives: dict[str, list[str]] = {}
    dynamic_user = ""
    private_users = ""
    protect_home = ""
    private_mounts = ""
    exec_starts: list[str] = []
    hazards: list[str] = []
    for line in logical_lines:
        if line.startswith("[") and line.endswith("]"):
            in_service = line == "[Service]"
            continue
        if not in_service:
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9-]*)\s*=\s*(.*)$", line)
        if not m:
            raise ValueError(f"malformed [Service] directive line: {line!r}")
        key, val = m.group(1), m.group(2).strip()
        if key == "User":
            if "%" in val:
                hazards.append(f"systemd specifier in User={val!r}")
            user = val
        elif key == "WorkingDirectory":
            if "%" in val:
                hazards.append(f"systemd specifier in WorkingDirectory={val!r}")
            working_directory = val
        elif key == "Environment":
            if val == "":
                env = {}
            else:
                if "%" in val:
                    hazards.append(f"systemd specifier in Environment={val!r}")
                if "\\" in val:
                    hazards.append(f"backslash escape in Environment={val!r}")
                try:
                    items = shlex.split(val, posix=True)
                except ValueError as exc:
                    raise ValueError(f"malformed systemd Environment= line: {line!r}: {exc}") from exc
                for item in items:
                    if "=" not in item:
                        raise ValueError(f"malformed systemd Environment= entry {item!r} in {line!r}")
                    ek, ev = item.split("=", 1)
                    if not ek:
                        raise ValueError(f"empty key in systemd Environment= entry {item!r}")
                    env[ek] = ev
        elif key == "UnsetEnvironment":
            if val == "":
                unset_env_entries = []
            else:
                if "%" in val:
                    hazards.append(f"systemd specifier in UnsetEnvironment={val!r}")
                if "\\" in val:
                    hazards.append(f"backslash escape in UnsetEnvironment={val!r}")
                try:
                    items = shlex.split(val, posix=True)
                except ValueError as exc:
                    raise ValueError(f"malformed systemd UnsetEnvironment= line: {line!r}: {exc}") from exc
                unset_env_entries.extend(items)
        elif key in list_forbidden:
            if val == "":
                forbidden.pop(key, None)
            else:
                forbidden.setdefault(key, []).append(val)
        elif key in scalar_forbidden:
            if val == "":
                forbidden.pop(key, None)
            else:
                forbidden[key] = [val]
        elif key == "DynamicUser":
            dynamic_user = val
        elif key == "PrivateUsers":
            private_users = val
        elif key == "ProtectHome":
            protect_home = val
        elif key == "PrivateMounts":
            private_mounts = val
        elif key == "ExecStart":
            if val == "":
                exec_starts = []
            else:
                exec_starts.append(val)
        elif key not in ALLOWED_SERVICE_DIRECTIVES:
            if val == "":
                unknown_directives.pop(key, None)
            else:
                unknown_directives.setdefault(key, []).append(val)

    # Systemd applies UnsetEnvironment= after all Environment= directives.
    raw_env = dict(env)
    for entry in unset_env_entries:
        if "=" in entry:
            uk, uv = entry.split("=", 1)
            if env.get(uk) == uv:
                env.pop(uk, None)
        else:
            env.pop(entry, None)

    if unknown_directives:
        hazards.append(f"unsupported [Service] directive(s) {sorted(unknown_directives.keys())!r}")

    disallowed_env = sorted(set(env.keys()) - ALLOWED_SERVICE_ENV_VARS)
    if disallowed_env:
        hazards.append(f"unsupported service Environment= variable(s) {disallowed_env!r}")

    if dynamic_user.strip().lower() in truthy_vals:
        hazards.append(f"DynamicUser={dynamic_user!r}")
    if private_users.strip().lower() in truthy_vals:
        hazards.append(f"PrivateUsers={private_users!r}")
    if protect_home.strip().lower() in {"1", "yes", "true", "on", "tmpfs"}:
        hazards.append(f"ProtectHome={protect_home!r}")
    if private_mounts.strip().lower() in truthy_vals:
        hazards.append(f"PrivateMounts={private_mounts!r}")
    for entry in exec_starts:
        if "%" in entry:
            hazards.append(f"systemd specifier in ExecStart={entry!r}")
        try:
            tokens = shlex.split(entry)
        except ValueError as exc:
            raise ValueError(f"malformed systemd ExecStart= line: {entry!r}: {exc}") from exc
        if tokens:
            _exec_path, prefixes = _parse_systemd_exec_prefixes(tokens[0])
            if "$" in entry and ":" not in prefixes:
                hazards.append(f"systemd variable expansion in ExecStart={entry!r}")
            if "@" in prefixes:
                hazards.append(f"systemd '@' argv0 prefix in ExecStart={entry!r}")
            if "!!" in prefixes:
                hazards.append(
                    f"unsupported legacy systemd '!!' ExecStart prefix in ExecStart={entry!r}"
                )
            elif len(set(prefixes)) != len(prefixes):
                hazards.append(
                    f"duplicate systemd ExecStart prefix in ExecStart={entry!r}"
                )
            elif "+" in prefixes and "!" in prefixes:
                hazards.append(
                    f"conflicting '+' and '!' systemd ExecStart prefixes in ExecStart={entry!r}"
                )
            elif ("+" in prefixes or "!" in prefixes) and (user not in {"", "root"}):
                hazards.append(
                    f"privileged ExecStart prefix {prefixes!r} conflicts with non-root User={user!r}"
                )

    return {
        "user": user,
        "working_directory": working_directory,
        "env": env,
        "raw_env": raw_env,
        "unset_env_entries": list(unset_env_entries),
        "environment_files": list(forbidden.get("EnvironmentFile", [])),
        "forbidden_directives": forbidden,
        "hazards": hazards,
    }


def _join_shell_continuations(script_text: str) -> str:
    """Join POSIX backslash-newline continuations (deleting \\<nl> outside single quotes)."""
    if "\x00" in script_text:
        raise ValueError("NUL byte in nixos-upgrade script")
    out: list[str] = []
    in_single = False
    in_double = False
    in_comment = False
    at_word_start = True
    i = 0
    n = len(script_text)
    while i < n:
        ch = script_text[i]
        if in_comment:
            out.append(ch)
            if ch == "\n":
                in_comment = False
                at_word_start = True
            i += 1
            continue
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
                at_word_start = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            nxt = script_text[i + 1]
            if nxt == "\n":
                i += 2
                continue
            if nxt == "\r" and i + 2 < n and script_text[i + 2] == "\n":
                i += 3
                continue
            out.append(ch)
            out.append(nxt)
            at_word_start = False
            i += 2
            continue
        if in_double:
            out.append(ch)
            if ch == '"':
                in_double = False
            at_word_start = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            at_word_start = False
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            at_word_start = False
            out.append(ch)
            i += 1
            continue
        if ch == "#" and at_word_start:
            in_comment = True
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        if ch in (" ", "\t", "\n", "\r", ";", "&", "|", "(", ")", "<", ">"):
            at_word_start = True
        else:
            at_word_start = False
        i += 1
    if in_single or in_double:
        raise ValueError("unclosed quote in nixos-upgrade script")
    return "".join(out)


def _scan_dollar_expansion(line: str, i: int) -> tuple[str, int]:
    """Scan one active `$` expansion starting at index `i`, rejecting unsafe nested forms."""
    n = len(line)
    if i + 1 >= n:
        return "$", i + 1
    nxt = line[i + 1]
    if nxt == "(":
        if i + 2 < n and line[i + 2] == "(":
            raise ValueError(f"unsupported arithmetic expansion in nixos-upgrade script: {line!r}")
        j = i + 2
        while j < n and line[j] != ")":
            ch = line[j]
            if ch in ("'", '"', "\\", "`"):
                raise ValueError(f"unsafe shell token/expansion in command substitution: {line!r}")
            if line[j:j + 2] == "$(":
                raise ValueError(f"unsafe nested command substitution in nixos-upgrade script: {line!r}")
            if ch == "(":
                raise ValueError(f"unsafe nested parenthesis in command substitution: {line!r}")
            j += 1
        if j >= n:
            raise ValueError(f"unclosed $(...) expansion in nixos-upgrade script: {line!r}")
        return line[i:j + 1], j + 1
    if nxt == "{":
        j = line.find("}", i + 2)
        if j == -1:
            raise ValueError(f"unclosed ${{...}} expansion in nixos-upgrade script: {line!r}")
        return line[i:j + 1], j + 1
    if nxt.isalpha() or nxt == "_":
        j = i + 2
        while j < n and (line[j].isalnum() or line[j] == "_"):
            j += 1
        return line[i:j], j
    return line[i:i + 2], i + 2


def _tokenize_shell_line_with_quotes(
    line: str,
) -> list[tuple[str, bool, bool, str | None, tuple[str, ...], bool]]:
    """Tokenize one logical shell line into (text, is_operator, was_quoted, assign_var, active_expansions, has_unquoted_glob)."""
    tokens: list[tuple[str, bool, bool, str | None, tuple[str, ...], bool]] = []
    cur: list[str] = []
    cur_active = False
    cur_quoted = False
    cur_prefix_chars: list[str] = []
    cur_prefix_locked = False
    cur_assign_var: str | None = None
    cur_active_expansions: list[str] = []
    cur_unquoted_glob = False
    in_single = False
    in_double = False
    i = 0
    n = len(line)

    def _flush() -> None:
        nonlocal cur, cur_active, cur_quoted, cur_prefix_chars, cur_prefix_locked, cur_assign_var, cur_active_expansions, cur_unquoted_glob
        if cur_active:
            tokens.append((
                "".join(cur),
                False,
                cur_quoted,
                cur_assign_var,
                tuple(cur_active_expansions),
                cur_unquoted_glob,
            ))
            cur = []
            cur_active = False
            cur_quoted = False
            cur_prefix_chars = []
            cur_prefix_locked = False
            cur_assign_var = None
            cur_active_expansions = []
            cur_unquoted_glob = False

    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                in_single = False
            else:
                cur.append(ch)
            i += 1
            continue
        if in_double:
            if ch == "\\":
                if i + 1 >= n:
                    raise ValueError(f"trailing backslash in double-quoted string: {line!r}")
                nxt = line[i + 1]
                if nxt in ('"', "\\", "$", "`"):
                    cur.append(nxt)
                else:
                    cur.append("\\")
                    cur.append(nxt)
                i += 2
                continue
            if ch == "`":
                raise ValueError(f"unsupported backtick command substitution in nixos-upgrade script: {line!r}")
            if ch == "$":
                exp_text, next_i = _scan_dollar_expansion(line, i)
                cur.append(exp_text)
                cur_active_expansions.append(exp_text)
                i = next_i
                continue
            if ch == '"':
                in_double = False
            else:
                cur.append(ch)
            i += 1
            continue
        if ch in (" ", "\t", "\r"):
            _flush()
            i += 1
            continue
        if ch == "#" and not cur_active:
            break
        if ch == "'":
            in_single = True
            cur_active = True
            cur_quoted = True
            cur_prefix_locked = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            cur_active = True
            cur_quoted = True
            cur_prefix_locked = True
            i += 1
            continue
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError(f"trailing backslash in shell line: {line!r}")
            cur.append(line[i + 1])
            cur_active = True
            cur_quoted = True
            cur_prefix_locked = True
            i += 2
            continue
        if i + 1 < n and line[i:i + 2] in ("<<", "<(", ">(", ";;", ";&", "|&", "&>", ">&", "<&", "<>", ">|"):
            raise ValueError(
                f"unsupported shell operator {line[i:i + 2]!r} in nixos-upgrade script: {line!r}"
            )
        if ch in ("`", "(", ")"):
            raise ValueError(f"unsupported shell syntax {ch!r} in nixos-upgrade script: {line!r}")
        if i + 1 < n and line[i:i + 2] == "$'":
            raise ValueError(f"unsupported ANSI-C quoting in nixos-upgrade script: {line!r}")
        if ch == "$":
            exp_text, next_i = _scan_dollar_expansion(line, i)
            cur.append(exp_text)
            cur_active = True
            cur_prefix_locked = True
            cur_active_expansions.append(exp_text)
            i = next_i
            continue
        if i + 1 < n and line[i:i + 2] in ("&&", "||", ">>"):
            _flush()
            tokens.append((line[i:i + 2], True, False, None, (), False))
            i += 2
            continue
        if ch in (";", "&", "|", "<", ">"):
            _flush()
            tokens.append((ch, True, False, None, (), False))
            i += 1
            continue
        if ch in SHELL_GLOB_CHARS:
            cur_unquoted_glob = True
        if ch == "=" and not cur_prefix_locked:
            m_assign = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\+?", "".join(cur_prefix_chars))
            if m_assign:
                cur_assign_var = m_assign.group(1)
            cur_prefix_locked = True
        elif not cur_prefix_locked:
            cur_prefix_chars.append(ch)
        cur.append(ch)
        cur_active = True
        i += 1
    if in_single or in_double:
        raise ValueError(f"unclosed quote in nixos-upgrade script line: {line!r}")
    _flush()
    return tokens


def _validate_readonly_expansions(expansions: tuple[str, ...], line: str) -> None:
    for exp in expansions:
        if not SHELL_READONLY_VAR_EXP_RE.fullmatch(exp):
            raise ValueError(f"unsafe shell token/expansion {exp!r} in nixos-upgrade script: {line!r}")


def _validate_assignment_expansions(expansions: tuple[str, ...], line: str) -> None:
    for exp in expansions:
        if SHELL_READONLY_VAR_EXP_RE.fullmatch(exp):
            continue
        if exp.startswith("$(") and exp.endswith(")"):
            inner = exp[2:-1]
            if (
                inner
                and not any(ch in inner for ch in (";", "|", "&", "<", ">", "$", "`", "(", ")", "\n", "\r", "'", '"', "\\"))
            ):
                parts = inner.split()
                if (
                    parts
                    and Path(parts[0]).name in ALLOWED_CMD_SUBST_CMDS
                    and all(Path(p).name != "nixos-rebuild" for p in parts)
                ):
                    continue
        raise ValueError(f"unsupported shell expansion {exp!r} in assignment: {line!r}")


def _extract_flake_entries_from_script(script_text: str) -> list[tuple[str, bool, bool, bool]]:
    """Extract (flake_uri, has_unquoted_glob, noglob_active, is_standalone_word) using a strict grammar."""
    if not script_text.startswith("#!"):
        raise ValueError("nixos-upgrade script missing shebang")
    first_line = script_text.splitlines()[0]
    sb_parts = first_line[2:].strip().split()
    if len(sb_parts) != 1 or Path(sb_parts[0]).name not in {"sh", "bash"}:
        raise ValueError(f"unsupported nixos-upgrade script shebang {first_line!r}")
    shell_name = Path(sb_parts[0]).name
    allowed_set_o = ALLOWED_BASH_SET_O_OPTIONS if shell_name == "bash" else ALLOWED_POSIX_SET_O_OPTIONS
    split_ops = {"&&", "||", ";", "&", "|"}
    keywords = {"if", "elif", "then", "else", "!"}
    standalone_keywords = {"then", "else", "fi"}
    dynamic_cmds = {"eval", "source", ".", "cd", "pushd", "popd", "sh", "bash", "dash", "zsh"}
    env_mut_cmds = {"export", "unset"}
    joined = _join_shell_continuations(script_text)
    entries: list[tuple[str, bool, bool, bool]] = []
    if_depth = 0
    noglob_active = False
    prev_op = ""
    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = _tokenize_shell_line_with_quotes(line)
        if not tokens:
            continue

        commands: list[tuple[list[tuple[str, bool, bool, str | None, tuple[str, ...], bool]], str]] = []
        cur: list[tuple[str, bool, bool, str | None, tuple[str, ...], bool]] = []
        for tok in tokens:
            if tok[1] and tok[0] in split_ops:
                if cur:
                    commands.append((cur, tok[0]))
                    cur = []
                elif tok[0] in {"|", "&", "&&", "||"}:
                    raise ValueError(f"unexpected shell operator {tok[0]!r} in nixos-upgrade script: {line!r}")
            else:
                cur.append(tok)
        if cur:
            commands.append((cur, ""))

        for cmd_tokens, trailing_op in commands:
            cur_prev_op = prev_op
            prev_op = trailing_op
            if trailing_op == "|":
                raise ValueError(f"unsupported pipe operator in nixos-upgrade script: {line!r}")
            idx = 0
            consumed_keywords: list[str] = []
            while (
                idx < len(cmd_tokens)
                and not cmd_tokens[idx][1]
                and not cmd_tokens[idx][2]
                and cmd_tokens[idx][0] in keywords
            ):
                consumed_keywords.append(cmd_tokens[idx][0])
                idx += 1
            if "if" in consumed_keywords:
                if_depth += 1
            if idx >= len(cmd_tokens):
                if (
                    len(consumed_keywords) == 1
                    and consumed_keywords[0] in standalone_keywords
                    and trailing_op != "&"
                ):
                    continue
                raise ValueError(f"unsupported standalone control keyword(s) {consumed_keywords!r}: {line!r}")

            if (
                not consumed_keywords
                and len(cmd_tokens) == 1
                and not cmd_tokens[0][1]
                and not cmd_tokens[0][2]
                and cmd_tokens[0][0] == "fi"
            ):
                if trailing_op == "&":
                    raise ValueError(f"unsupported background operator '&' after 'fi': {line!r}")
                if_depth = max(0, if_depth - 1)
                continue

            leading_assignments: list[str] = []
            while idx < len(cmd_tokens):
                t_text, t_op, _t_quoted, t_assign_var, t_exps, _t_glob = cmd_tokens[idx]
                if not t_op and t_assign_var is not None:
                    if t_assign_var in SCRIPT_FORBIDDEN_ENV_VARS:
                        raise ValueError(
                            f"nixos-upgrade script overrides registry-affecting env var {t_assign_var!r}: {line!r}"
                        )
                    _validate_assignment_expansions(t_exps, line)
                    leading_assignments.append(t_assign_var)
                    idx += 1
                    continue
                break
            rest = cmd_tokens[idx:]
            if not rest:
                if trailing_op == "&":
                    raise ValueError(f"unsupported background operator '&' on assignment: {line!r}")
                continue

            cmd_text, cmd_is_op, cmd_quoted, _cmd_assign, _cmd_exps, _cmd_glob = rest[0]
            if cmd_is_op:
                raise ValueError(f"unexpected shell operator {cmd_text!r} in command position: {line!r}")
            cmd_base = Path(cmd_text).name if "/" in cmd_text else cmd_text

            if cmd_base in dynamic_cmds:
                raise ValueError(
                    f"unsupported dynamic or context-changing command {cmd_text!r} in nixos-upgrade script: {line!r}"
                )
            if cmd_base in env_mut_cmds:
                raise ValueError(
                    f"nixos-upgrade script modifies registry-affecting env via {cmd_base}: {line!r}"
                )

            if not cmd_quoted and cmd_text == "set":
                if leading_assignments or trailing_op == "&":
                    raise ValueError(f"unsupported context/operator on 'set' command: {line!r}")
                if len(rest) < 2:
                    raise ValueError(f"unsupported bare 'set' command in nixos-upgrade script: {line!r}")
                pending_noglob: bool | None = None
                s_idx = 1
                while s_idx < len(rest):
                    a_text, a_op, _a_quoted, _a_assign, a_exps, _a_glob = rest[s_idx]
                    if a_op or a_exps:
                        raise ValueError(f"unsupported operator/expansion in set command: {line!r}")
                    if not re.fullmatch(r"[+-][A-Za-z]+", a_text):
                        raise ValueError(f"unsupported set argument {a_text!r} in nixos-upgrade script: {line!r}")
                    sign = a_text[0]
                    flags = a_text[1:]
                    for idx_c, ch in enumerate(flags):
                        if ch == "o":
                            if idx_c != len(flags) - 1:
                                raise ValueError(
                                    f"unsupported set option {a_text!r} in nixos-upgrade script: {line!r}"
                                )
                            continue
                        if ch not in ALLOWED_SET_SHORT_FLAGS:
                            raise ValueError(
                                f"unsupported set flag -{ch} in {a_text!r}: {line!r}"
                            )
                        if ch == "f":
                            pending_noglob = sign == "-"
                    if flags[-1] == "o":
                        if s_idx + 1 >= len(rest):
                            raise ValueError(f"missing option name after {a_text!r} in set command: {line!r}")
                        opt_text, opt_op, _opt_quoted, _opt_assign, opt_exps, _opt_glob = rest[s_idx + 1]
                        if opt_op or opt_exps or opt_text not in allowed_set_o:
                            raise ValueError(
                                f"unsupported set {sign}o option {opt_text!r} for {shell_name}: {line!r}"
                            )
                        if opt_text == "noglob":
                            pending_noglob = sign == "-"
                        s_idx += 2
                        continue
                    s_idx += 1
                if pending_noglob is True:
                    if if_depth == 0 and cur_prev_op in {"", ";"}:
                        noglob_active = True
                elif pending_noglob is False:
                    noglob_active = False
                continue

            if not cmd_quoted and cmd_text in {"[", "test", "[["}:
                if leading_assignments or trailing_op == "&":
                    raise ValueError(f"unsupported context/operator on conditional {cmd_text!r}: {line!r}")
                inner_tokens = rest[1:]
                if cmd_text == "[":
                    if (
                        not inner_tokens
                        or inner_tokens[-1][1]
                        or inner_tokens[-1][2]
                        or inner_tokens[-1][0] != "]"
                    ):
                        raise ValueError(f"malformed '[' conditional in nixos-upgrade script: {line!r}")
                    inner_tokens = inner_tokens[:-1]
                    allowed_ops: frozenset[str] = frozenset()
                elif cmd_text == "[[":
                    if (
                        not inner_tokens
                        or inner_tokens[-1][1]
                        or inner_tokens[-1][2]
                        or inner_tokens[-1][0] != "]]"
                    ):
                        raise ValueError(f"malformed '[[' conditional in nixos-upgrade script: {line!r}")
                    inner_tokens = inner_tokens[:-1]
                    allowed_ops = frozenset({"<", ">"})
                else:
                    allowed_ops = frozenset()
                for a_text, a_op, _a_quoted, _a_assign, a_exps, _a_glob in inner_tokens:
                    if a_op:
                        if a_text not in allowed_ops:
                            raise ValueError(
                                f"unsupported operator {a_text!r} in conditional {cmd_text!r}: {line!r}"
                            )
                        continue
                    _validate_readonly_expansions(a_exps, line)
                    if Path(a_text).name == "nixos-rebuild":
                        raise ValueError(
                            f"unexpected nixos-rebuild reference inside conditional: {line!r}"
                        )
                continue

            if cmd_base in ALLOWED_SCRIPT_LEAF_CMDS:
                if leading_assignments or trailing_op == "&":
                    raise ValueError(f"unsupported context/operator on command {cmd_text!r}: {line!r}")
                for a_text, a_op, _a_quoted, _a_assign, a_exps, _a_glob in rest[1:]:
                    if a_op:
                        raise ValueError(
                            f"unsupported redirection/operator {a_text!r} on command {cmd_text!r}: {line!r}"
                        )
                    _validate_readonly_expansions(a_exps, line)
                    if Path(a_text).name == "nixos-rebuild":
                        raise ValueError(
                            f"unexpected nixos-rebuild reference inside {cmd_text!r} arguments: {line!r}"
                        )
                continue

            # Allow optional `exec` and/or `sudo` (`/run/wrappers/bin/sudo`) + optional `-n`.
            w_idx = 0
            saw_exec = False
            if (
                w_idx < len(rest)
                and not rest[w_idx][1]
                and not rest[w_idx][2]
                and rest[w_idx][0] == "exec"
            ):
                saw_exec = True
                w_idx += 1
            if (
                w_idx < len(rest)
                and not rest[w_idx][1]
                and not rest[w_idx][2]
                and rest[w_idx][0] in {"sudo", "/run/wrappers/bin/sudo"}
            ):
                w_idx += 1
                if (
                    w_idx < len(rest)
                    and not rest[w_idx][1]
                    and not rest[w_idx][2]
                    and rest[w_idx][0] == "-n"
                ):
                    w_idx += 1
            if w_idx >= len(rest) or rest[w_idx][1]:
                if saw_exec:
                    raise ValueError(f"unsupported exec target in nixos-upgrade script: {line!r}")
                raise ValueError(f"unsupported command {cmd_text!r} in nixos-upgrade script: {line!r}")
            target_tok = rest[w_idx][0]
            is_rebuild = Path(target_tok).name == "nixos-rebuild" or target_tok == "nixos-rebuild"
            if not is_rebuild:
                if saw_exec:
                    raise ValueError(f"unsupported exec target in nixos-upgrade script: {line!r}")
                raise ValueError(f"unsupported command {cmd_text!r} in nixos-upgrade script: {line!r}")

            if leading_assignments:
                raise ValueError(
                    f"nixos-rebuild command has leading environment assignment(s) {leading_assignments!r}: {line!r}"
                )
            if trailing_op == "&":
                raise ValueError(f"nixos-rebuild command contains unquoted '&' operator: {line!r}")
            rebuild_args = rest[w_idx + 1:]
            for a_text, a_op, _a_quoted, _a_assign, _a_exps, _a_glob in rebuild_args:
                if a_op:
                    raise ValueError(
                        f"unsupported redirection/operator {a_text!r} in nixos-rebuild command: {line!r}"
                    )
            uri, has_unquoted_glob, is_standalone_word = _validate_and_extract_rebuild_flake_entry(
                [t[0] for t in rebuild_args],
                context_line=line,
                arg_expansions=[t[4] for t in rebuild_args],
                arg_quoted=[t[2] for t in rebuild_args],
                arg_unquoted_glob=[t[5] for t in rebuild_args],
                noglob_active=noglob_active,
            )
            entries.append((uri, has_unquoted_glob, noglob_active, is_standalone_word))
    return entries


def _extract_flake_uris_from_script(script_text: str) -> list[str]:
    """Extract `--flake` URIs strictly rejecting unquoted glob metacharacters unless noglob is set."""
    uris: list[str] = []
    for uri, has_unquoted_glob, noglob_active, _is_standalone in _extract_flake_entries_from_script(script_text):
        if has_unquoted_glob and not noglob_active:
            raise ValueError(
                f"unquoted shell glob metacharacter in --flake argument {uri!r}; "
                "quote/escape the selector or enable set -f"
            )
        uris.append(uri)
    return uris


def _validate_flake_dir(raw: str) -> str:
    if raw != raw.strip():
        raise ValueError(f"flake URI has padded whitespace in ?dir= value: {raw!r}")
    if "%" in raw:
        raise ValueError(f"flake URI has forbidden percent-encoding in ?dir= value: {raw!r}")
    cleaned = raw.rstrip("/")
    if not cleaned:
        return ""
    if cleaned.startswith("/") or "\\" in cleaned or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise ValueError(f"flake URI has invalid ?dir= value: {raw!r}")
    parts = cleaned.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"flake URI has forbidden ?dir= segment: {raw!r}")
    return "/".join(parts)


def _reject_flake_uri_whitespace(flake_uri: str) -> None:
    if not isinstance(flake_uri, str) or not flake_uri:
        raise ValueError(f"flake URI must be a non-empty string, got {flake_uri!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in flake_uri):
        raise ValueError(f"flake URI contains forbidden whitespace/control chars: {flake_uri!r}")


def _parse_flake_uri(flake_uri: str) -> tuple[str, str, str, str]:
    """Parse a NixOS flake URI into (canonical_repo, branch_ref, host_attr, flake_dir)."""
    _reject_flake_uri_whitespace(flake_uri)
    if flake_uri.count("#") != 1:
        raise ValueError(f"flake URI {flake_uri!r} must contain exactly one '#' fragment delimiter")
    base_and_q, attr = flake_uri.split("#", 1)
    if not attr:
        raise ValueError(f"flake URI {flake_uri!r} has empty #<host> attribute")

    if "?" in base_and_q:
        if base_and_q.count("?") != 1:
            raise ValueError(f"flake URI {flake_uri!r} must contain at most one '?' query delimiter")
        base, query_str = base_and_q.split("?", 1)
        if "%" in query_str:
            raise ValueError(f"flake URI {flake_uri!r} has forbidden percent-encoding in query string")
        qs = parse_qs(query_str, keep_blank_values=True)
    else:
        base, qs = base_and_q, {}

    if "rev" in qs:
        raise ValueError(f"flake URI {flake_uri!r} must track mutable deploy branch, not pinned ?rev=")
    extra_q = set(qs.keys()) - {"dir", "ref"}
    if extra_q:
        raise ValueError(f"flake URI {flake_uri!r} has unsupported query parameter(s): {sorted(extra_q)!r}")

    dir_vals = qs.get("dir", [])
    if len(dir_vals) > 1:
        raise ValueError(f"flake URI {flake_uri!r} has multiple ?dir= parameters")
    if dir_vals and dir_vals[0] == "":
        raise ValueError(f"flake URI {flake_uri!r} has blank ?dir= parameter")
    flake_dir = _validate_flake_dir(dir_vals[0]) if dir_vals else ""

    ref_vals = qs.get("ref", [])
    if len(ref_vals) > 1:
        raise ValueError(f"flake URI {flake_uri!r} has multiple ?ref= parameters")
    if ref_vals and ref_vals[0] == "":
        raise ValueError(f"flake URI {flake_uri!r} has blank ?ref= parameter")
    ref_from_query = ref_vals[0] if ref_vals else None

    # github:<owner>/<repo>[/<ref>] (exact fleet shape: github:djbclark/site-djbclark/deploy-vps-hub?dir=nixos#vps-hub)
    if base.startswith(("github:", "gitlab:")):
        provider, rest = base.split(":", 1)
        host_domain = "github.com" if provider == "github" else "gitlab.com"
        parts = [p for p in rest.split("/") if p]
        if len(parts) < 2:
            raise ValueError(f"malformed {provider}: flake URI {flake_uri!r}")
        canonical_repo = f"{host_domain}/{parts[0]}/{parts[1]}"
        ref_from_path = "/".join(parts[2:]) if len(parts) > 2 else None
        if ref_from_path is not None and "ref" in qs:
            raise ValueError(
                f"flake URI {flake_uri!r} cannot specify both path ref and ?ref= query parameter"
            )
        if ref_from_path is not None and "%" in ref_from_path:
            raise ValueError(f"flake URI {flake_uri!r} has forbidden percent-encoding in path ref")
        branch = ref_from_path or ref_from_query
        if not branch:
            raise ValueError(f"flake URI {flake_uri!r} does not pin a deploy branch")
        return canonical_repo, branch, attr, flake_dir

    if base.startswith("git+https://github.com/"):
        raw_https = base[len("git+"):]
        if "%" in raw_https:
            raise ValueError(f"flake URI {flake_uri!r} has forbidden percent-encoding in git URL")
        m_url = REGISTRY_GITHUB_HTTPS_URL_RE.fullmatch(raw_https)
        if not m_url:
            raise ValueError(f"flake URI {flake_uri!r} has invalid git+https GitHub URL: {raw_https!r}")
        owner, repo = m_url.groups()
        if owner in (".", "..") or repo in (".", "..") or repo.endswith(".git"):
            raise ValueError(f"flake URI {flake_uri!r} has invalid or repeated .git GitHub repo: {raw_https!r}")
        canonical_repo = f"github.com/{owner}/{repo}"
    else:
        canonical_repo = _canonical_repo_identity(base)
    if not ref_from_query:
        raise ValueError(f"flake URI {flake_uri!r} missing ?ref=<deploy_branch>")
    return canonical_repo, ref_from_query, attr, flake_dir


def _validate_registry_ref(ref: Any, flake_id: str) -> str:
    if not isinstance(ref, str) or not ref or ref != ref.strip():
        raise ValueError(f"Nix flake registry entry {flake_id!r} has invalid ref: {ref!r}")
    if "%" in ref:
        raise ValueError(f"Nix flake registry entry {flake_id!r} ref contains forbidden percent-encoding: {ref!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in ref):
        raise ValueError(f"Nix flake registry entry {flake_id!r} ref contains whitespace/control chars: {ref!r}")
    if any(ch in ref for ch in ("?", "#", "&")):
        raise ValueError(f"Nix flake registry entry {flake_id!r} ref contains forbidden delimiter: {ref!r}")
    if ref.startswith("/") or ref.endswith("/") or ".." in ref or "//" in ref:
        raise ValueError(f"Nix flake registry entry {flake_id!r} ref has forbidden path segment: {ref!r}")
    return ref


def _validate_registry_dir(to: dict[str, Any], flake_id: str) -> str:
    if "dir" not in to or to["dir"] is None:
        return ""
    raw_dir = to["dir"]
    if not isinstance(raw_dir, str):
        raise ValueError(f"Nix flake registry entry {flake_id!r} dir must be a string, got {raw_dir!r}")
    if raw_dir != raw_dir.strip():
        raise ValueError(f"Nix flake registry entry {flake_id!r} dir has padded whitespace: {raw_dir!r}")
    if "%" in raw_dir:
        raise ValueError(f"Nix flake registry entry {flake_id!r} dir contains forbidden percent-encoding: {raw_dir!r}")
    if raw_dir.endswith("/"):
        raise ValueError(f"Nix flake registry entry {flake_id!r} dir must not have trailing slash: {raw_dir!r}")
    flake_dir = _validate_flake_dir(raw_dir)
    if not flake_dir:
        raise ValueError(f"Nix flake registry entry {flake_id!r} dir must not be empty")
    return flake_dir


def _resolve_indirect_flake_uri(
    flake_uri: str,
    *,
    registry_reader: Callable[[str], str] = _default_script_reader,
    registry_path: str = SYSTEM_NIX_REGISTRY_PATH,
) -> tuple[str, str, str, tuple[str, str, str, str] | None]:
    """Resolve an indirect Nix flake registry ID via /etc/nix/registry.json (strict fail-closed)."""
    _reject_flake_uri_whitespace(flake_uri)
    if flake_uri.count("#") != 1:
        raise ValueError(f"flake URI {flake_uri!r} must contain exactly one '#' fragment delimiter")
    base_and_q, attr = flake_uri.split("#", 1)
    if not attr:
        raise ValueError(f"flake URI {flake_uri!r} has empty #<host> attribute")

    had_flake_prefix = base_and_q.startswith("flake:")
    rest = base_and_q[6:] if had_flake_prefix else base_and_q
    base, query_str = rest.split("?", 1) if "?" in rest else (rest, None)

    if not had_flake_prefix and (":" in base or "/" in base):
        return flake_uri, "", "", None

    if not INDIRECT_FLAKE_ID_RE.fullmatch(base):
        raise ValueError(f"invalid indirect Nix flake ID in URI {flake_uri!r}: {base!r}")
    if query_str is not None:
        raise ValueError(
            f"indirect Nix flake URI {flake_uri!r} must not carry query overrides (?{query_str})"
        )

    try:
        reg_text = registry_reader(registry_path)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"cannot read Nix flake registry {registry_path!r}: {exc}") from exc
    try:
        reg = json.loads(reg_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Nix flake registry {registry_path!r} is not valid JSON: {exc}") from exc

    if (
        not isinstance(reg, dict)
        or type(reg.get("version")) is not int
        or reg["version"] != 2
        or not isinstance(reg.get("flakes"), list)
    ):
        raise ValueError(
            f"Nix flake registry {registry_path!r} must be an integer version-2 object with a flakes list"
        )

    # Validate every entry (Nix stops reading on the first malformed row and re-applies non-indirect matches).
    for idx, row in enumerate(reg["flakes"]):
        if not isinstance(row, dict):
            raise ValueError(f"Nix flake registry {registry_path!r} flakes[{idx}] must be an object")
        row_from = row.get("from")
        row_to = row.get("to")
        if not isinstance(row_from, dict) or not isinstance(row_to, dict):
            raise ValueError(f"Nix flake registry {registry_path!r} flakes[{idx}] missing from/to objects")
        if not isinstance(row_from.get("type"), str) or not isinstance(row_to.get("type"), str):
            raise ValueError(f"Nix flake registry {registry_path!r} flakes[{idx}] missing from.type/to.type strings")
        if row_from["type"] != "indirect":
            raise ValueError(
                f"Nix flake registry {registry_path!r} flakes[{idx}] has non-indirect from.type "
                f"{row_from['type']!r} (could rewrite resolved targets)"
            )

    matches = [entry for entry in reg["flakes"] if entry["from"].get("id") == base]
    if len(matches) != 1:
        raise ValueError(
            f"expected exactly 1 Nix flake registry entry for {base!r} in {registry_path!r}, found {len(matches)}"
        )
    entry = matches[0]
    extra_entry_keys = set(entry.keys()) - {"exact", "from", "to"}
    if extra_entry_keys:
        raise ValueError(
            f"Nix flake registry entry {base!r} has unexpected key(s): {sorted(extra_entry_keys)!r}"
        )
    if entry.get("exact") is not True:
        raise ValueError(f"Nix flake registry entry {base!r} must have exact=true")
    if entry["from"] != {"type": "indirect", "id": base}:
        raise ValueError(
            f"Nix flake registry entry {base!r} must have exact indirect 'from' match, got {entry['from']!r}"
        )
    to = entry["to"]
    to_type = to.get("type")
    if to_type == "git":
        extra_to_keys = set(to.keys()) - {"type", "url", "ref", "dir"}
        if extra_to_keys:
            raise ValueError(
                f"Nix flake registry entry {base!r} git target has unexpected key(s): {sorted(extra_to_keys)!r}"
            )
        url = to.get("url")
        if not isinstance(url, str) or not url or url != url.strip() or not url.startswith("https://"):
            raise ValueError(f"Nix flake registry entry {base!r} git url must be https://, got {url!r}")
        if "%" in url:
            raise ValueError(f"Nix flake registry entry {base!r} git url contains forbidden percent-encoding: {url!r}")
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
            raise ValueError(f"Nix flake registry entry {base!r} git url contains whitespace/control chars: {url!r}")
        if any(ch in url for ch in ("?", "#", "&", "@")):
            raise ValueError(f"Nix flake registry entry {base!r} git url contains forbidden delimiter: {url!r}")
        m_url = REGISTRY_GITHUB_HTTPS_URL_RE.fullmatch(url)
        if not m_url:
            raise ValueError(
                f"Nix flake registry entry {base!r} git url must be https://github.com/<owner>/<repo>[.git], got {url!r}"
            )
        owner, repo = m_url.groups()
        if owner in (".", "..") or repo in (".", "..") or repo.endswith(".git"):
            raise ValueError(
                f"Nix flake registry entry {base!r} git url has invalid or repeated .git repo: {url!r}"
            )
        clean_url = f"https://github.com/{owner}/{repo}"
        literal_repo = f"github.com/{owner}/{repo}"
        ref = _validate_registry_ref(to.get("ref"), base)
        flake_dir = _validate_registry_dir(to, base)
        params = [f"ref={ref}"] + ([f"dir={flake_dir}"] if flake_dir else [])
        resolved = f"git+{clean_url}?{'&'.join(params)}#{attr}"
        return resolved, registry_path, base, (literal_repo, ref, attr, flake_dir)

    if to_type == "github":
        extra_to_keys = set(to.keys()) - {"type", "owner", "repo", "ref", "dir"}
        if extra_to_keys:
            raise ValueError(
                f"Nix flake registry entry {base!r} github target has unexpected key(s): {sorted(extra_to_keys)!r}"
            )
        owner = to.get("owner")
        repo = to.get("repo")
        if (
            not isinstance(owner, str)
            or not GITHUB_IDENT_RE.fullmatch(owner)
            or owner in (".", "..")
        ):
            raise ValueError(f"Nix flake registry entry {base!r} has invalid github owner: {owner!r}")
        if (
            not isinstance(repo, str)
            or not GITHUB_IDENT_RE.fullmatch(repo)
            or repo in (".", "..")
            or repo.endswith(".git")
        ):
            raise ValueError(f"Nix flake registry entry {base!r} has invalid github repo: {repo!r}")
        ref = _validate_registry_ref(to.get("ref"), base)
        flake_dir = _validate_registry_dir(to, base)
        q = f"?dir={flake_dir}" if flake_dir else ""
        resolved = f"github:{owner}/{repo}/{ref}{q}#{attr}"
        return resolved, registry_path, base, (f"github.com/{owner}/{repo}", ref, attr, flake_dir)

    raise ValueError(f"unsupported Nix flake registry target type {to_type!r} for {base!r}")


def _validate_lexical_nix_store_path(path: str, *, store_root: str = "/nix/store") -> str:
    clean_root = store_root.rstrip("/")
    if (
        not isinstance(path, str)
        or not path
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in path)
        or "//" in path
        or path.endswith("/")
    ):
        raise ValueError(f"flake-registry path {path!r} is not a canonical {clean_root} store path")
    prefix = f"{clean_root}/"
    if not path.startswith(prefix):
        raise ValueError(f"flake-registry path {path!r} is not a canonical {clean_root} store path")
    rel_parts = path[len(prefix):].split("/")
    if not rel_parts or any(p in ("", ".", "..") for p in rel_parts):
        raise ValueError(f"flake-registry path {path!r} is not a canonical {clean_root} store path")
    if not NIX_STORE_ENTRY_RE.fullmatch(rel_parts[0]):
        raise ValueError(f"flake-registry path {path!r} is not a canonical {clean_root} store path")
    return path


def _resolve_raw_symlink_target_in_store(
    walk: str,
    target: str,
    remaining: list[str],
    *,
    clean_root: str,
) -> str:
    """Resolve a raw symlink target without normpath so outward-then-`..` hops cannot hide."""
    if (
        not isinstance(target, str)
        or not target
        or "\x00" in target
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in target)
        or "//" in target
        or target.endswith("/")
    ):
        raise ValueError(f"invalid raw symlink target {target!r} at {walk!r}")
    if target.startswith("/"):
        _validate_lexical_nix_store_path(target, store_root=clean_root)
        next_path = f"{target}/{'/'.join(remaining)}" if remaining else target
        _validate_lexical_nix_store_path(next_path, store_root=clean_root)
        return next_path

    parent = os.path.dirname(walk)
    cur_parts = [] if parent == clean_root else parent[len(clean_root) + 1:].split("/")
    saw_normal = False
    for seg in target.split("/"):
        if seg == "":
            raise ValueError(f"empty segment in symlink target {target!r} at {walk!r}")
        if seg == ".":
            if saw_normal:
                raise ValueError(f"symlink target {target!r} at {walk!r} uses '.' after unverified component")
            continue
        if seg == "..":
            if saw_normal:
                raise ValueError(f"symlink target {target!r} at {walk!r} uses '..' after unverified component")
            if not cur_parts:
                raise ValueError(f"symlink target {target!r} at {walk!r} escapes {clean_root!r}")
            cur_parts.pop()
            continue
        saw_normal = True
        cur_parts.append(seg)
        if len(cur_parts) == 1 and not NIX_STORE_ENTRY_RE.fullmatch(cur_parts[0]):
            raise ValueError(
                f"symlink target {target!r} at {walk!r} points to non-store entry {cur_parts[0]!r}"
            )
    if not cur_parts or not NIX_STORE_ENTRY_RE.fullmatch(cur_parts[0]):
        raise ValueError(f"symlink target {target!r} at {walk!r} does not target a valid store entry")
    next_path = f"{clean_root}/{'/'.join(cur_parts + remaining)}"
    _validate_lexical_nix_store_path(next_path, store_root=clean_root)
    return next_path


def _verify_immutable_nix_store_file(raw_path: str, *, store_root: str = "/nix/store") -> dict[str, Any]:
    clean_root = store_root.rstrip("/")
    if not clean_root.startswith("/"):
        raise ValueError(f"store_root must be absolute, got {store_root!r}")
    _validate_lexical_nix_store_path(raw_path, store_root=clean_root)
    root_parts = [p for p in clean_root.split("/") if p]
    prefix = ""
    for part in root_parts:
        prefix = f"{prefix}/{part}"
        try:
            st = os.lstat(prefix)
        except OSError as exc:
            raise ValueError(f"cannot stat Nix store prefix {prefix!r}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Nix store prefix {prefix!r} must be a real directory (not a symlink)")

    cur = raw_path
    hops = 0
    while True:
        _validate_lexical_nix_store_path(cur, store_root=clean_root)
        rel = cur[len(clean_root) + 1:]
        parts = rel.split("/")
        walk = clean_root
        followed = False
        for idx, part in enumerate(parts):
            walk = f"{walk}/{part}"
            try:
                st = os.lstat(walk)
            except OSError as exc:
                raise ValueError(f"cannot stat flake-registry path component {walk!r}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                hops += 1
                if hops > 40:
                    raise ValueError(f"too many symlink hops resolving flake-registry path {raw_path!r}")
                target = os.readlink(walk)
                cur = _resolve_raw_symlink_target_in_store(
                    walk,
                    target,
                    parts[idx + 1:],
                    clean_root=clean_root,
                )
                followed = True
                break
        if not followed:
            final_path = walk
            break
    _validate_lexical_nix_store_path(final_path, store_root=clean_root)
    final_st = os.lstat(final_path)
    if not stat.S_ISREG(final_st.st_mode):
        raise ValueError(f"flake-registry path {raw_path!r} resolved to non-regular file {final_path!r}")
    real_final = os.path.realpath(raw_path)
    if real_final != final_path:
        raise ValueError(
            f"flake-registry realpath mismatch for {raw_path!r}: {real_final!r} != {final_path!r}"
        )
    return {
        "raw_path": raw_path,
        "resolved_path": final_path,
        "is_regular_file": True,
        "immutable_store_verified": True,
    }


def _make_remote_store_registry_verifier(
    target_ssh: str,
    runner,
    *,
    store_root: str = "/nix/store",
) -> Callable[[str], dict[str, Any]]:
    clean_root = store_root.rstrip("/")
    remote_code = (
        "import json, os, re, stat, sys\n"
        "entry_re = re.compile(r'^[0-9abcdfghijklmnpqrsvwxyz]{32}-[A-Za-z0-9+_.-]+$')\n"
        "raw_path = sys.argv[1]\n"
        "clean_root = sys.argv[2].rstrip('/')\n"
        "if not clean_root.startswith('/'):\n"
        "    raise ValueError(f'store_root must be absolute: {clean_root!r}')\n"
        "def vlex(path):\n"
        "    if not isinstance(path, str) or not path or '//' in path or path.endswith('/'):\n"
        "        raise ValueError(f'non-canonical store path: {path!r}')\n"
        "    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in path):\n"
        "        raise ValueError(f'invalid chars in store path: {path!r}')\n"
        "    if not path.startswith(clean_root + '/'):\n"
        "        raise ValueError(f'path outside {clean_root}: {path!r}')\n"
        "    parts = path[len(clean_root) + 1:].split('/')\n"
        "    if not parts or any(p in ('', '.', '..') for p in parts) or not entry_re.fullmatch(parts[0]):\n"
        "        raise ValueError(f'invalid store entry: {path!r}')\n"
        "def rraw(walk, target, rem):\n"
        "    if not isinstance(target, str) or not target or '\\x00' in target or '//' in target or target.endswith('/'):\n"
        "        raise ValueError(f'invalid raw symlink target: {target!r}')\n"
        "    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in target):\n"
        "        raise ValueError(f'invalid chars in raw symlink target: {target!r}')\n"
        "    if target.startswith('/'):\n"
        "        vlex(target)\n"
        "        nxt = f\"{target}/{'/'.join(rem)}\" if rem else target\n"
        "        vlex(nxt)\n"
        "        return nxt\n"
        "    parent = os.path.dirname(walk)\n"
        "    cur_parts = [] if parent == clean_root else parent[len(clean_root) + 1:].split('/')\n"
        "    saw_normal = False\n"
        "    for seg in target.split('/'):\n"
        "        if seg == '': raise ValueError(f'empty segment in symlink: {target!r}')\n"
        "        if seg == '.':\n"
        "            if saw_normal: raise ValueError(f'mid-path dot in symlink: {target!r}')\n"
        "            continue\n"
        "        if seg == '..':\n"
        "            if saw_normal: raise ValueError(f'mid-path dotdot in symlink: {target!r}')\n"
        "            if not cur_parts: raise ValueError(f'symlink escapes {clean_root}: {target!r}')\n"
        "            cur_parts.pop()\n"
        "            continue\n"
        "        saw_normal = True\n"
        "        cur_parts.append(seg)\n"
        "        if len(cur_parts) == 1 and not entry_re.fullmatch(cur_parts[0]):\n"
        "            raise ValueError(f'symlink targets non-store entry: {cur_parts[0]!r}')\n"
        "    if not cur_parts or not entry_re.fullmatch(cur_parts[0]):\n"
        "        raise ValueError(f'symlink does not target store entry: {target!r}')\n"
        "    nxt = f\"{clean_root}/{'/'.join(cur_parts + rem)}\"\n"
        "    vlex(nxt)\n"
        "    return nxt\n"
        "vlex(raw_path)\n"
        "prefix = ''\n"
        "for part in [p for p in clean_root.split('/') if p]:\n"
        "    prefix = f'{prefix}/{part}'\n"
        "    st = os.lstat(prefix)\n"
        "    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):\n"
        "        raise ValueError(f'prefix {prefix!r} must be real dir')\n"
        "cur = raw_path\n"
        "hops = 0\n"
        "while True:\n"
        "    vlex(cur)\n"
        "    parts = cur[len(clean_root) + 1:].split('/')\n"
        "    walk = clean_root\n"
        "    followed = False\n"
        "    for idx, part in enumerate(parts):\n"
        "        walk = f'{walk}/{part}'\n"
        "        st = os.lstat(walk)\n"
        "        if stat.S_ISLNK(st.st_mode):\n"
        "            hops += 1\n"
        "            if hops > 40: raise ValueError('too many symlink hops')\n"
        "            target = os.readlink(walk)\n"
        "            cur = rraw(walk, target, parts[idx + 1:])\n"
        "            followed = True\n"
        "            break\n"
        "    if not followed:\n"
        "        final_path = walk\n"
        "        break\n"
        "vlex(final_path)\n"
        "if not stat.S_ISREG(os.lstat(final_path).st_mode):\n"
        "    raise ValueError(f'non-regular target: {final_path!r}')\n"
        "if os.path.realpath(raw_path) != final_path:\n"
        "    raise ValueError('realpath mismatch')\n"
        "print(json.dumps({'raw_path': raw_path, 'resolved_path': final_path, 'is_regular_file': True, 'immutable_store_verified': True}))\n"
    )

    def _verify(raw_path: str) -> dict[str, Any]:
        _validate_lexical_nix_store_path(raw_path, store_root=clean_root)
        cmd = f"python3 -I -B -c {shlex.quote(remote_code)} {shlex.quote(raw_path)} {shlex.quote(clean_root)}"
        proc = _run_with_optional_timeout(
            runner,
            shlex.split(_wrap_ssh_cmd(target_ssh, cmd)),
            label="verify remote immutable flake-registry store path",
            timeout=DEFAULT_REGISTRY_PROBE_TIMEOUT_SECONDS,
        )
        try:
            payload = json.loads(proc.stdout or "")
        except json.JSONDecodeError as exc:
            raise ValueError(f"remote store registry verifier returned invalid JSON: {exc}") from exc
        if not isinstance(payload, dict) or payload.get("immutable_store_verified") is not True:
            raise ValueError(f"remote store registry verification failed for {raw_path!r}: {payload!r}")
        resolved = payload.get("resolved_path")
        if not isinstance(resolved, str):
            raise ValueError(f"remote store registry verifier missing resolved_path for {raw_path!r}")
        _validate_lexical_nix_store_path(resolved, store_root=clean_root)
        return payload

    return _verify


def _default_effective_registry_probe(
    ctx: dict[str, Any],
    *,
    runner,
    target_ssh: str | None = None,
    upgrade_cmd: str = DEFAULT_PINNED_UPGRADE_CMD,
    store_path_verifier: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    env_files = ctx.get("environment_files") or []
    if env_files:
        raise ValueError(
            f"nixos-upgrade.service sets EnvironmentFile= ({env_files!r}); cannot prove effective Nix registry"
        )
    unit_env = ctx.get("env") or {}
    nix_conf_dir = unit_env.get("NIX_CONF_DIR")
    if nix_conf_dir is not None and nix_conf_dir != "/etc/nix":
        raise ValueError(
            f"nixos-upgrade.service overrides NIX_CONF_DIR={nix_conf_dir!r} (expected '/etc/nix')"
        )
    effective_user = ctx.get("user") or "root"
    if not SAFE_USER_RE.fullmatch(effective_user):
        raise ValueError(f"invalid nixos-upgrade.service User={effective_user!r}")
    effective_home = unit_env.get("HOME") or ("/root" if effective_user == "root" else "")
    if not effective_home or any(ord(ch) < 32 or ord(ch) == 127 for ch in effective_home):
        raise ValueError(
            f"cannot determine safe HOME for nixos-upgrade.service User={effective_user!r}"
        )
    effective_wd = ctx.get("working_directory") or "/"
    if not effective_wd.startswith("/") or any(ord(ch) < 32 or ord(ch) == 127 for ch in effective_wd):
        raise ValueError(f"invalid nixos-upgrade.service WorkingDirectory={effective_wd!r}")

    env_pairs = [f"HOME={effective_home}"]
    for key in ("XDG_CONFIG_HOME", "NIX_CONFIG", "NIX_USER_CONF_FILES", "NIX_CONF_DIR", "PATH", "NIX_PATH"):
        if key in unit_env:
            env_pairs.append(f"{key}={unit_env[key]}")

    parsed_prefix = _parse_approved_switch_prefix(upgrade_cmd)
    if parsed_prefix == ("sudo",):
        eff_priv: tuple[str, ...] = ("sudo", "-n")
    elif parsed_prefix == ("/run/wrappers/bin/sudo",):
        eff_priv = ("/run/wrappers/bin/sudo", "-n")
    elif parsed_prefix:
        eff_priv = parsed_prefix
    elif target_ssh or os.geteuid() != 0 or effective_user != "root":
        eff_priv = ("/run/wrappers/bin/sudo", "-n")
    else:
        eff_priv = ()
    if effective_user != "root":
        eff_priv = (*(eff_priv or ("/run/wrappers/bin/sudo", "-n")), "-u", effective_user)

    base_argv = [
        *eff_priv,
        "env",
        "-i",
        f"--chdir={effective_wd}",
        *env_pairs,
        DEFAULT_NIX_EVAL_BIN,
    ]

    def _run_nix(subargs: list[str], label: str) -> tuple[str, str]:
        cmd_argv = [*base_argv, *subargs]
        final_argv = (
            shlex.split(_wrap_ssh_cmd(target_ssh, shlex.join(cmd_argv)))
            if target_ssh
            else cmd_argv
        )
        proc = _run_with_optional_timeout(
            runner,
            final_argv,
            label=label,
            timeout=DEFAULT_REGISTRY_PROBE_TIMEOUT_SECONDS,
        )
        err = (proc.stderr or "").strip()
        if err:
            raise ValueError(
                f"{label} emitted unexpected stderr (possible cache fallback or Nix warning): {err!r}"
            )
        return proc.stdout or "", proc.stderr or ""

    use_registries, _ = _run_nix(["--offline", "config", "show", "use-registries"], "probe nix use-registries")
    flake_registry, _ = _run_nix(["--offline", "config", "show", "flake-registry"], "probe nix flake-registry")
    offline_registry_list, _ = _run_nix(["--offline", "registry", "list"], "probe nix offline registry list")
    fr = flake_registry.strip()
    if fr == "":
        return {
            "use_registries": use_registries,
            "flake_registry": "",
            "registry_freshness": "offline-local-only",
            "registry_list": offline_registry_list,
        }
    if fr.startswith("/"):
        verifier = store_path_verifier or (
            _make_remote_store_registry_verifier(target_ssh, runner)
            if target_ssh
            else _verify_immutable_nix_store_file
        )
        store_info = verifier(fr)
        return {
            "use_registries": use_registries,
            "flake_registry": fr,
            "flake_registry_resolved": store_info["resolved_path"],
            "flake_registry_immutable_verified": True,
            "registry_freshness": "offline-local-only",
            "registry_list": offline_registry_list,
        }
    if fr.startswith(("https://", "http://")):
        refreshed_registry_list, _refresh_err = _run_nix(
            ["--refresh", "registry", "list"],
            "probe nix refreshed registry list",
        )
        return {
            "use_registries": use_registries,
            "flake_registry": fr,
            "registry_freshness": "refreshed",
            "refresh_verified": True,
            "refresh_stderr": "",
            "offline_registry_list": offline_registry_list,
            "registry_list": refreshed_registry_list,
        }
    raise ValueError(f"unsupported or mutable Nix flake-registry source {fr!r}")


def _verify_effective_nix_registry(
    *,
    registry_id: str,
    expected_attr: str,
    resolved_uri: str,
    literal_parsed: tuple[str, str, str, str],
    unit_text: str,
    runner,
    target_ssh: str | None = None,
    upgrade_cmd: str = DEFAULT_PINNED_UPGRADE_CMD,
    effective_registry_probe: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> None:
    ctx = _extract_service_exec_context(unit_text)
    forbidden = ctx.get("forbidden_directives") or {}
    if forbidden:
        names = ", ".join(f"{k}={v!r}" for k, v in sorted(forbidden.items()))
        raise ValueError(
            f"nixos-upgrade.service sets unsupported context directive(s) ({names}); "
            "cannot prove effective Nix registry"
        )
    hazards = ctx.get("hazards") or []
    if hazards:
        raise ValueError(
            f"nixos-upgrade.service has unverifiable context feature(s): {hazards!r}"
        )
    nix_conf_dir = ctx["env"].get("NIX_CONF_DIR")
    if nix_conf_dir is not None and nix_conf_dir != "/etc/nix":
        raise ValueError(
            f"nixos-upgrade.service overrides NIX_CONF_DIR={nix_conf_dir!r} (expected '/etc/nix')"
        )
    if effective_registry_probe is not None:
        probe_out = effective_registry_probe(ctx)
    else:
        probe_out = _default_effective_registry_probe(
            ctx,
            runner=runner,
            target_ssh=target_ssh,
            upgrade_cmd=upgrade_cmd,
        )
    if not isinstance(probe_out, dict):
        raise ValueError("effective Nix registry probe returned non-object result")
    use_reg = str(probe_out.get("use_registries") or "").strip()
    if use_reg != "true":
        raise ValueError(
            f"effective Nix config use-registries is {use_reg!r} (expected 'true') for {registry_id!r}"
        )
    raw_fr = probe_out.get("flake_registry")
    if not isinstance(raw_fr, str):
        raise ValueError("effective Nix registry probe missing flake_registry string")
    fr = raw_fr.strip()
    if fr == "":
        pass
    elif fr.startswith("/"):
        _validate_lexical_nix_store_path(fr)
        if probe_out.get("flake_registry_immutable_verified") is not True:
            raise ValueError(
                f"effective Nix flake-registry {fr!r} lacks verified immutable /nix/store containment"
            )
        resolved_fr = probe_out.get("flake_registry_resolved")
        if not isinstance(resolved_fr, str):
            raise ValueError(
                f"effective Nix flake-registry {fr!r} missing flake_registry_resolved string"
            )
        _validate_lexical_nix_store_path(resolved_fr)
    elif fr.startswith(("https://", "http://")):
        if probe_out.get("registry_freshness") != "refreshed":
            raise ValueError(
                f"effective Nix global flake-registry {fr!r} is mutable/remote; "
                f"refreshed registry probe required (got {probe_out.get('registry_freshness')!r})"
            )
        if probe_out.get("refresh_verified") is not True:
            raise ValueError(
                f"effective Nix global flake-registry {fr!r} refresh was not verified"
            )
        refresh_stderr = probe_out.get("refresh_stderr")
        if not isinstance(refresh_stderr, str) or refresh_stderr.strip() != "":
            raise ValueError(
                f"nix --refresh registry list reported stderr/cache fallback for {fr!r}: {refresh_stderr!r}"
            )
        if not isinstance(probe_out.get("offline_registry_list"), str):
            raise ValueError(
                f"effective Nix global flake-registry {fr!r} missing offline_registry_list string"
            )
    else:
        raise ValueError(f"unsupported or mutable Nix flake-registry source {fr!r}")

    def _check_registry_list(reg_list_text: Any, view_label: str) -> None:
        if not isinstance(reg_list_text, str):
            raise ValueError(f"effective Nix registry probe missing {view_label} registry_list string")
        rows: list[tuple[str, str, str]] = []
        for raw_line in reg_list_text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 3 or parts[0] not in {"user", "system", "global"}:
                raise ValueError(f"malformed line in {view_label} nix registry list: {raw_line!r}")
            scope, from_ref, to_ref = parts
            if not from_ref.startswith("flake:"):
                raise ValueError(
                    f"{view_label} nix registry contains non-flake rewrite rule {raw_line!r} (chained-match risk)"
                )
            rows.append((scope, from_ref, to_ref))

        exact_from = f"flake:{registry_id}"
        prefix_from = f"{exact_from}/"
        for scope, from_ref, _to_ref in rows:
            if scope == "user" and (from_ref == exact_from or from_ref.startswith(prefix_from)):
                raise ValueError(
                    f"user Nix registry shadows indirect alias {registry_id!r} in {view_label} view: {scope} {from_ref}"
                )
        matching = [row for row in rows if row[1] == exact_from or row[1].startswith(prefix_from)]
        if not matching:
            raise ValueError(f"{view_label} nix registry has no entry matching {exact_from!r}")
        if matching[0][0] != "system" or matching[0][1] != exact_from:
            raise ValueError(
                f"first {view_label} nix registry match for {registry_id!r} is not exact system entry: {matching[0]!r}"
            )
        if sum(1 for scope, _fr, _to in matching if scope == "system") != 1:
            raise ValueError(
                f"{view_label} nix registry has multiple system entries matching {registry_id!r}: {matching!r}"
            )

        eff_to = matching[0][2]
        eff_transport = "git+https://github.com/" if eff_to.startswith("git+https://github.com/") else (
            "github:" if eff_to.startswith("github:") else ""
        )
        res_transport = "git+https://github.com/" if resolved_uri.startswith("git+https://github.com/") else (
            "github:" if resolved_uri.startswith("github:") else ""
        )
        if eff_transport != res_transport or not eff_transport:
            raise ValueError(
                f"{view_label} nix registry transport for {registry_id!r} ({eff_to!r}) != system registry ({resolved_uri!r})"
            )
        eff_parsed = _parse_flake_uri(f"{eff_to}#{expected_attr}")
        if eff_parsed != literal_parsed:
            raise ValueError(
                f"{view_label} nix registry target for {registry_id!r} ({eff_parsed!r}) != system registry ({literal_parsed!r})"
            )

    _check_registry_list(probe_out.get("registry_list"), "effective")
    if probe_out.get("offline_registry_list") is not None:
        _check_registry_list(probe_out.get("offline_registry_list"), "cached-offline")


def _parse_busctl_getall_properties(
    stdout: str,
    required_types: tuple[tuple[str, str], ...],
    label: str,
) -> dict[str, Any]:
    text = (stdout or "").strip()
    if not text:
        raise ValueError(f"{label}: empty busctl GetAll JSON output")
    required_keys = {name for name, _ in required_types}
    checked_keys = required_keys | {"type", "data"}

    def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in checked_keys and k in out:
                raise ValueError(f"{label}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    try:
        obj = json.loads(text, object_pairs_hook=_strict_pairs)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label}: invalid busctl GetAll JSON: {exc}") from exc
    if (
        not isinstance(obj, dict)
        or obj.get("type") != "a{sv}"
        or not isinstance(obj.get("data"), list)
        or len(obj["data"]) != 1
        or not isinstance(obj["data"][0], dict)
    ):
        raise ValueError(
            f"{label}: expected D-Bus GetAll envelope {{'type': 'a{{sv}}', 'data': [dict]}}, got {obj!r}"
        )
    props = obj["data"][0]
    values: dict[str, Any] = {}
    for prop_name, exp_type in required_types:
        if prop_name not in props:
            raise ValueError(f"{label}: missing required property {prop_name!r}")
        variant = props[prop_name]
        if not isinstance(variant, dict) or variant.get("type") != exp_type or "data" not in variant:
            raise ValueError(
                f"{label}: property {prop_name!r} must be a D-Bus variant with type={exp_type!r}, got {variant!r}"
            )
        data = variant["data"]
        if exp_type == "s":
            if not isinstance(data, str):
                raise ValueError(
                    f"{label}: property {prop_name!r} data must be string, got {type(data).__name__}"
                )
        elif exp_type == "b":
            if type(data) is not bool:
                raise ValueError(
                    f"{label}: property {prop_name!r} data must be bool, got {type(data).__name__}"
                )
        elif exp_type == "as":
            if not isinstance(data, list) or not all(isinstance(x, str) for x in data):
                raise ValueError(
                    f"{label}: property {prop_name!r} data must be list of strings"
                )
        elif exp_type == "a(sasasttttuii)":
            if not isinstance(data, list):
                raise ValueError(
                    f"{label}: property {prop_name!r} data must be array"
                )
        values[prop_name] = data
    return values


def _expected_dbus_exec_flags(prefixes: str) -> frozenset[str]:
    if "!!" in prefixes:
        raise ValueError("unsupported legacy systemd '!!' ExecStart prefix")
    flags: set[str] = set()
    seen: set[str] = set()
    for ch in prefixes:
        if ch in seen:
            raise ValueError(f"duplicate systemd ExecStart prefix {ch!r}")
        seen.add(ch)
        if ch == "!":
            flags.add("no-setuid")
        elif ch == "+":
            flags.add("privileged")
        elif ch == "-":
            flags.add("ignore-failure")
        elif ch == ":":
            flags.add("no-env-expand")
        else:
            raise ValueError(f"unsupported systemd ExecStart prefix {ch!r}")
    if "+" in seen and "!" in seen:
        raise ValueError("conflicting '+' and '!' systemd ExecStart prefixes")
    return frozenset(flags)


def _verify_loaded_upgrade_unit_dbus_state(
    loaded_props_stdout: str,
    *,
    unit_text: str,
    ctx: dict[str, Any],
    expected_exec_path: str,
    expected_exec_argv: list[str],
    expected_exec_prefixes: str,
) -> None:
    props = _parse_busctl_getall_properties(
        loaded_props_stdout,
        REQUIRED_DBUS_UPGRADE_UNIT_PROPS,
        "nixos-upgrade.service (D-Bus GetAll)",
    )
    load_state = props["LoadState"]
    need_reload = props["NeedDaemonReload"]
    fragment_path = props["FragmentPath"]
    loaded_dropins = props["DropInPaths"]
    pam_name = props["PAMName"]
    loaded_user_raw = props["User"]
    loaded_wd = props["WorkingDirectory"]
    loaded_env_list = props["Environment"]
    loaded_unset_list = props["UnsetEnvironment"]
    exec_start_ex = props["ExecStartEx"]
    if load_state != "loaded":
        raise ValueError(
            f"nixos-upgrade.service LoadState must be 'loaded', got {load_state!r}"
        )
    if need_reload is not False:
        raise ValueError(
            "nixos-upgrade.service requires systemd daemon-reload "
            "(NeedDaemonReload=True); disk unit text may not match loaded unit"
        )
    if not fragment_path.startswith("/"):
        raise ValueError(
            f"nixos-upgrade.service FragmentPath must be absolute, got {fragment_path!r}"
        )
    if pam_name != "":
        raise ValueError(f"loaded nixos-upgrade.service sets PAMName={pam_name!r}")
    loaded_user = loaded_user_raw or "root"
    disk_user = ctx["user"] or "root"
    if loaded_user != disk_user:
        raise ValueError(
            f"loaded nixos-upgrade.service User={loaded_user!r} != disk User={disk_user!r}"
        )
    if loaded_wd != ctx["working_directory"]:
        raise ValueError(
            f"loaded nixos-upgrade.service WorkingDirectory={loaded_wd!r} "
            f"!= disk WorkingDirectory={ctx['working_directory']!r}"
        )
    loaded_env: dict[str, str] = {}
    for item in loaded_env_list:
        if "=" not in item:
            raise ValueError(
                f"malformed loaded nixos-upgrade.service Environment= entry {item!r}"
            )
        ek, ev = item.split("=", 1)
        if not ek:
            raise ValueError(
                f"empty key in loaded nixos-upgrade.service Environment= entry {item!r}"
            )
        loaded_env[ek] = ev
    for entry in loaded_unset_list:
        if "=" in entry:
            uk, uv = entry.split("=", 1)
            if loaded_env.get(uk) == uv:
                loaded_env.pop(uk, None)
        else:
            loaded_env.pop(entry, None)
    disallowed_loaded = sorted(set(loaded_env.keys()) - ALLOWED_SERVICE_ENV_VARS)
    if disallowed_loaded:
        raise ValueError(
            f"loaded nixos-upgrade.service sets unsupported Environment= variable(s) {disallowed_loaded!r}"
        )
    if loaded_env != ctx["env"]:
        raise ValueError(
            "loaded nixos-upgrade.service Environment= does not match disk unit text"
        )
    cat_headers = [
        raw.strip()[2:].strip().split(" -> ", 1)[0]
        for raw in unit_text.splitlines()
        if raw.strip().startswith("# /")
    ]
    expected_headers = [fragment_path, *loaded_dropins]
    if cat_headers != expected_headers:
        raise ValueError(
            f"systemctl cat headers {cat_headers!r} != loaded [FragmentPath, *DropInPaths] {expected_headers!r}"
        )
    if len(exec_start_ex) != 1:
        raise ValueError(
            f"expected exactly 1 loaded ExecStartEx entry in nixos-upgrade.service, found {len(exec_start_ex)}"
        )
    ex_entry = exec_start_ex[0]
    if not isinstance(ex_entry, list) or len(ex_entry) < 3:
        raise ValueError(f"malformed ExecStartEx entry: {ex_entry!r}")
    loaded_exec_path, loaded_exec_argv, loaded_exec_flags = ex_entry[0], ex_entry[1], ex_entry[2]
    if not isinstance(loaded_exec_path, str) or not loaded_exec_path.startswith("/"):
        raise ValueError(f"malformed ExecStartEx path: {loaded_exec_path!r}")
    if (
        not isinstance(loaded_exec_argv, list)
        or not loaded_exec_argv
        or not all(isinstance(a, str) for a in loaded_exec_argv)
    ):
        raise ValueError(f"malformed ExecStartEx argv: {loaded_exec_argv!r}")
    if not isinstance(loaded_exec_flags, list) or not all(isinstance(f, str) for f in loaded_exec_flags):
        raise ValueError(f"malformed ExecStartEx flags: {loaded_exec_flags!r}")
    unknown_flags = set(loaded_exec_flags) - ALLOWED_DBUS_EXEC_FLAGS
    if unknown_flags:
        raise ValueError(
            f"loaded nixos-upgrade.service has unsupported ExecStartEx flags {sorted(unknown_flags)!r}"
        )
    if loaded_exec_path != expected_exec_path:
        raise ValueError(
            f"loaded nixos-upgrade.service ExecStartEx path={loaded_exec_path!r} != disk {expected_exec_path!r}"
        )
    if loaded_exec_argv != expected_exec_argv:
        raise ValueError(
            f"loaded nixos-upgrade.service ExecStartEx argv={loaded_exec_argv!r} != disk {expected_exec_argv!r}"
        )
    expected_flag_set = _expected_dbus_exec_flags(expected_exec_prefixes)
    loaded_flag_set = frozenset(loaded_exec_flags)
    if loaded_flag_set != expected_flag_set:
        raise ValueError(
            f"loaded nixos-upgrade.service ExecStartEx flags={sorted(loaded_flag_set)!r} "
            f"!= disk {sorted(expected_flag_set)!r}"
        )
    if (loaded_flag_set & PRIVILEGED_DBUS_EXEC_FLAGS) and loaded_user != "root":
        raise ValueError(
            f"loaded nixos-upgrade.service has privileged ExecStartEx flags {sorted(loaded_flag_set)!r} "
            f"with non-root User={loaded_user_raw!r}"
        )


def _verify_root_dir_blocks_glob_prefix(
    first_seg: str,
    *,
    runner,
    target_ssh: str | None = None,
) -> None:
    if (
        not first_seg
        or "/" in first_seg
        or first_seg in (".", "..")
        or any(ch in first_seg for ch in SHELL_GLOB_CHARS)
        or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in first_seg)
    ):
        raise ValueError(
            f"unsafe unquoted flake glob prefix segment {first_seg!r}"
        )
    if target_ssh is None:
        st_root = os.lstat("/")
        if not stat.S_ISDIR(st_root.st_mode) or st_root.st_uid != 0 or (st_root.st_mode & 0o022) != 0:
            raise ValueError(
                f"root directory is not root-owned non-writable (uid={st_root.st_uid}, mode={oct(st_root.st_mode)})"
            )
        try:
            os.lstat(f"/{first_seg}")
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return
            raise ValueError(
                f"root directory cannot prove unquoted glob prefix '/{first_seg}' is absent: {exc}"
            ) from exc
        raise ValueError(
            f"root directory cannot prove unquoted glob prefix '/{first_seg}' is absent (entry exists)"
        )

    remote_code = (
        "import errno, json, os, stat, sys\n"
        "seg = sys.argv[1]\n"
        "st = os.lstat('/')\n"
        "if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022) != 0:\n"
        "    raise ValueError(f'unsafe root dir uid={st.st_uid} mode={oct(st.st_mode)}')\n"
        "try:\n"
        "    os.lstat('/' + seg)\n"
        "except OSError as exc:\n"
        "    if exc.errno != errno.ENOENT:\n"
        "        raise ValueError(f'lstat /{seg} failed: {exc}')\n"
        "    print(json.dumps({'root_safe': True, 'prefix_absent': True}))\n"
        "    raise SystemExit(0)\n"
        "raise ValueError(f'prefix /{seg} exists in root directory')\n"
    )
    cmd = f"python3 -I -B -c {shlex.quote(remote_code)} {shlex.quote(first_seg)}"
    proc = _run_with_optional_timeout(
        runner,
        shlex.split(_wrap_ssh_cmd(target_ssh, cmd)),
        label="verify root dir blocks unquoted flake glob",
        timeout=DEFAULT_REGISTRY_PROBE_TIMEOUT_SECONDS,
    )
    try:
        payload = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise ValueError(f"root dir glob check returned invalid JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("root_safe") is not True or payload.get("prefix_absent") is not True:
        raise ValueError(
            f"root directory cannot prove unquoted glob prefix '/{first_seg}' is absent: {payload!r}"
        )


def _verify_upgrade_unit_target(
    *,
    host: str,
    deploy_remote_url: str,
    deploy_branch: str,
    upgrade_unit_inspect_cmd: str,
    runner,
    script_reader: Callable[[str], str] = _default_script_reader,
    registry_reader: Callable[[str], str] | None = None,
    registry_path: str = SYSTEM_NIX_REGISTRY_PATH,
    target_ssh: str | None = None,
    upgrade_cmd: str = DEFAULT_PINNED_UPGRADE_CMD,
    effective_registry_probe: Callable[[dict[str, Any]], dict[str, str]] | None = None,
    upgrade_unit_loaded_props_cmd: str | None = None,
    root_glob_checker: Callable[[str], None] | None = None,
) -> dict[str, str]:
    """Inspect `systemctl cat nixos-upgrade.service` AND its referenced store script body."""
    proc = runner(shlex.split(upgrade_unit_inspect_cmd), label="inspect nixos-upgrade unit")
    unit_text = (proc.stdout or "").strip()
    if not unit_text:
        raise ValueError("nixos-upgrade unit inspection returned empty output")

    ctx = _extract_service_exec_context(unit_text)
    forbidden = ctx.get("forbidden_directives") or {}
    if forbidden:
        names = ", ".join(f"{k}={v!r}" for k, v in sorted(forbidden.items()))
        raise ValueError(
            f"nixos-upgrade.service sets unsupported context directive(s) ({names}); "
            "cannot prove effective Nix registry"
        )
    hazards = ctx.get("hazards") or []
    if hazards:
        raise ValueError(
            f"nixos-upgrade.service has unverifiable context feature(s): {hazards!r}"
        )
    exec_starts = _extract_effective_exec_starts(unit_text)
    if not exec_starts:
        raise ValueError("nixos-upgrade.service has no effective ExecStart= line")
    if len(exec_starts) != 1:
        raise ValueError(
            f"expected exactly 1 effective ExecStart= line in nixos-upgrade.service, found {len(exec_starts)}"
        )

    entry = exec_starts[0]
    tokens = shlex.split(entry)
    if not tokens:
        raise ValueError(f"malformed ExecStart entry in nixos-upgrade.service: {entry!r}")
    exec_path, prefixes = _parse_systemd_exec_prefixes(tokens[0])
    if not exec_path:
        raise ValueError(f"malformed ExecStart entry in nixos-upgrade.service: {entry!r}")
    if "@" in prefixes:
        raise ValueError(
            f"unsupported '@' argv0 ExecStart prefix in nixos-upgrade.service: {entry!r}"
        )
    if "!!" in prefixes:
        raise ValueError(
            f"unsupported legacy systemd '!!' ExecStart prefix in nixos-upgrade.service: {entry!r}"
        )
    expected_exec_argv = [exec_path, *tokens[1:]]

    eff_loaded_props_cmd = (
        upgrade_unit_loaded_props_cmd
        if upgrade_unit_loaded_props_cmd is not None
        else _wrap_ssh_cmd(target_ssh, DEFAULT_UPGRADE_UNIT_DBUS_GETALL_CMD)
    )
    loaded_props_proc = runner(
        shlex.split(eff_loaded_props_cmd),
        label="inspect nixos-upgrade loaded properties",
    )
    _verify_loaded_upgrade_unit_dbus_state(
        loaded_props_proc.stdout or "",
        unit_text=unit_text,
        ctx=ctx,
        expected_exec_path=exec_path,
        expected_exec_argv=expected_exec_argv,
        expected_exec_prefixes=prefixes,
    )

    flake_uris: list[str] = []
    inspected_scripts: list[str] = []
    if Path(exec_path).name == "nixos-rebuild":
        flake_uris.append(_validate_and_extract_rebuild_flake_uri(tokens[1:], context_line=entry))
        inspected_scripts.append(exec_path)
    else:
        if len(tokens) != 1:
            raise ValueError(
                f"unexpected extra arguments on nixos-upgrade ExecStart script: {entry!r}"
            )
        body = script_reader(exec_path)
        inspected_scripts.append(exec_path)
        for uri, has_unquoted_glob, noglob_active, is_standalone_word in _extract_flake_entries_from_script(body):
            if has_unquoted_glob and not noglob_active:
                root_only_ok = (
                    is_standalone_word
                    and ctx["working_directory"] in {"", "/"}
                    and ctx["user"] in {"", "root"}
                    and "*" not in uri
                    and "[" not in uri
                    and not uri.startswith("/")
                    and "/" in uri
                )
                if not root_only_ok:
                    raise ValueError(
                        f"unquoted shell glob metacharacter in --flake argument {uri!r}; "
                        "quote/escape the selector or enable set -f"
                    )
                first_seg = uri.split("/", 1)[0]
                if any(ch in first_seg for ch in SHELL_GLOB_CHARS):
                    raise ValueError(
                        f"unquoted shell glob metacharacter in --flake argument {uri!r}; "
                        "quote/escape the selector or enable set -f"
                    )
                checker = root_glob_checker or (
                    lambda seg: _verify_root_dir_blocks_glob_prefix(
                        seg,
                        runner=runner,
                        target_ssh=target_ssh,
                    )
                )
                checker(first_seg)
            flake_uris.append(uri)

    distinct_uris = sorted(set(flake_uris))
    if not distinct_uris:
        raise ValueError(
            f"no --flake target found in nixos-upgrade ExecStart script(s): {inspected_scripts!r}"
        )
    if len(distinct_uris) != 1:
        raise ValueError(f"ambiguous multiple --flake targets in nixos-upgrade unit: {distinct_uris!r}")

    raw_flake_uri = distinct_uris[0]
    eff_registry_reader = registry_reader if registry_reader is not None else script_reader
    flake_uri, used_registry_path, registry_id, literal_parsed = _resolve_indirect_flake_uri(
        raw_flake_uri,
        registry_reader=eff_registry_reader,
        registry_path=registry_path,
    )
    observed_repo, observed_branch, observed_attr, flake_dir = _parse_flake_uri(flake_uri)
    if literal_parsed is not None and (observed_repo, observed_branch, observed_attr, flake_dir) != literal_parsed:
        raise ValueError(
            f"Nix flake registry {raw_flake_uri!r} parsed values "
            f"{(observed_repo, observed_branch, observed_attr, flake_dir)!r} != literal {literal_parsed!r}"
        )
    if registry_id:
        assert literal_parsed is not None
        _verify_effective_nix_registry(
            registry_id=registry_id,
            expected_attr=observed_attr,
            resolved_uri=flake_uri,
            literal_parsed=literal_parsed,
            unit_text=unit_text,
            runner=runner,
            target_ssh=target_ssh,
            upgrade_cmd=upgrade_cmd,
            effective_registry_probe=effective_registry_probe,
        )
    expected_repo = _canonical_repo_identity(deploy_remote_url)
    origin_desc = f"{raw_flake_uri!r} -> {flake_uri!r}" if raw_flake_uri != flake_uri else f"{flake_uri!r}"

    if observed_repo != expected_repo:
        raise ValueError(
            f"nixos-upgrade flake repo {observed_repo!r} (from {origin_desc}) != approved {expected_repo!r}"
        )
    if observed_branch != deploy_branch:
        raise ValueError(
            f"nixos-upgrade flake branch {observed_branch!r} (from {origin_desc}) != approved {deploy_branch!r}"
        )
    if observed_attr != host:
        raise ValueError(
            f"nixos-upgrade flake attribute #{observed_attr} (from {origin_desc}) != target host #{host}"
        )

    expected_lock = f"{flake_dir}/flake.lock" if flake_dir else "flake.lock"
    expected_nix = f"{flake_dir}/flake.nix" if flake_dir else "flake.nix"
    return {
        "exec_scripts": ",".join(inspected_scripts),
        "flake_uri": flake_uri,
        "raw_flake_uri": raw_flake_uri,
        "registry_path": used_registry_path,
        "canonical_repo": observed_repo,
        "deploy_branch": observed_branch,
        "flake_attr": observed_attr,
        "flake_dir": flake_dir,
        "expected_flake_lock_path": expected_lock,
        "expected_flake_nix_path": expected_nix,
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


def _epoch_to_utc(raw_digits: str, label: str) -> dt.datetime:
    try:
        epoch = int(raw_digits)
    except ValueError as exc:
        raise ValueError(f"invalid numeric epoch for {label}: {raw_digits!r}") from exc
    if epoch < MIN_SANE_EPOCH or epoch > MAX_SANE_EPOCH:
        raise ValueError(f"epoch out of supported UTC range [{MIN_SANE_EPOCH}, {MAX_SANE_EPOCH}] for {label}: {raw_digits!r}")
    try:
        return dt.datetime.fromtimestamp(epoch, tz=dt.timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"unrepresentable epoch for {label}: {raw_digits!r}: {exc}") from exc


def _parse_systemd_utc_timestamp(raw: str) -> dt.datetime:
    text = (raw or "").strip()
    if text.lower() in EMPTY_ELAPSE_VALUES:
        raise ValueError(f"missing or empty systemd UTC timestamp: {raw!r}")
    if text.startswith("@") and text[1:].isdigit():
        return _epoch_to_utc(text[1:], "systemd UTC timestamp")
    if text.isdigit():
        return _epoch_to_utc(text, "systemd UTC timestamp")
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
    _require_keys(timer_kv, REQUIRED_TIMER_KEYS, "nixos-upgrade.timer (excluded)")
    t_active = timer_kv["ActiveState"]
    t_load = timer_kv["LoadState"]
    t_unit_file = timer_kv["UnitFileState"]
    t_dropins = timer_kv["DropInPaths"].split()
    t_cal = timer_kv["TimersCalendar"].strip()
    t_next_rt = timer_kv["NextElapseUSecRealtime"].strip().lower()
    t_next_mono = timer_kv["NextElapseUSecMonotonic"].strip().lower()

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


def _require_keys(kv: dict[str, str], keys: tuple[str, ...], label: str) -> None:
    missing = [k for k in keys if k not in kv]
    if missing:
        raise ValueError(f"{label} output missing required property key(s): {missing}")


def _parse_target_clock_epoch(stdout: str) -> dt.datetime:
    raw = (stdout or "").strip()
    if not raw.isdigit():
        raise ValueError(f"target UTC clock probe returned non-epoch output: {raw!r}")
    return _epoch_to_utc(raw, "target UTC clock")


def _verify_no_upgrade_collision(
    *,
    service_state_cmd: str,
    list_jobs_cmd: str,
    timer_state_cmd: str = DEFAULT_TIMER_STATE_CMD,
    host_timezone_cmd: str = DEFAULT_HOST_TIMEZONE_CMD,
    target_clock_cmd: str = DEFAULT_TARGET_CLOCK_CMD,
    min_timer_margin_seconds: float = DEFAULT_MIN_TIMER_MARGIN_SECONDS,
    max_probe_rtt_seconds: float = DEFAULT_MAX_PROBE_RTT_SECONDS,
    max_clock_skew_seconds: float = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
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
    on indeterminate state, missing systemd properties, active/queued service or
    timer jobs, existing hold artifacts, excessive probe RTT or clock skew,
    insufficient margin against the TARGET UTC clock before `NextElapseUSecRealtime`,
    or any point inside the 02:30-05:30 host-TZ reboot guard window.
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
    _require_keys(svc_kv, REQUIRED_SERVICE_KEYS, "nixos-upgrade.service")
    s_load = svc_kv["LoadState"]
    s_active = svc_kv["ActiveState"]
    s_sub = svc_kv["SubState"]
    s_inv = svc_kv["InvocationID"]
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

    t_start = time.monotonic()
    timer_proc = runner(shlex.split(timer_state_cmd), label="check nixos-upgrade.timer state")
    tz_proc = runner(shlex.split(host_timezone_cmd), label="read host timezone")
    clock_proc = runner(shlex.split(target_clock_cmd), label="read target UTC clock")
    probe_rtt = max(0.0, time.monotonic() - t_start)
    if probe_rtt > max_probe_rtt_seconds:
        raise ValueError(
            f"target timer/clock probe RTT {probe_rtt:.2f}s exceeded bound {max_probe_rtt_seconds:.0f}s"
        )

    timer_kv = _parse_systemd_kv(timer_proc.stdout or "")
    _require_keys(timer_kv, REQUIRED_TIMER_KEYS, "nixos-upgrade.timer")
    t_load = timer_kv["LoadState"]
    t_active = timer_kv["ActiveState"]
    t_sub = timer_kv["SubState"]
    t_dropins = timer_kv["DropInPaths"].split()
    t_cal = timer_kv["TimersCalendar"].strip()
    t_next_mono = timer_kv["NextElapseUSecMonotonic"].strip().lower()
    if t_load != "loaded" or t_active != "active" or t_sub != "waiting":
        raise ValueError(
            f"nixos-upgrade.timer must be loaded/active/waiting during forward deploy "
            f"(LoadState={t_load!r}, ActiveState={t_active!r}, SubState={t_sub!r})"
        )
    if not t_cal:
        raise ValueError("nixos-upgrade.timer TimersCalendar must be non-empty during forward deploy")
    if hold_dropin_path in t_dropins:
        raise ValueError(
            f"unexpected timer hold drop-in {hold_dropin_path!r} loaded in DropInPaths outside a live rollback"
        )
    if t_next_mono not in EMPTY_ELAPSE_VALUES:
        raise ValueError(
            f"unexpected non-empty NextElapseUSecMonotonic={timer_kv['NextElapseUSecMonotonic']!r}"
        )
    next_elapse_utc = _parse_systemd_utc_timestamp(timer_kv["NextElapseUSecRealtime"])

    host_tz = (tz_proc.stdout or "").strip()
    if not host_tz:
        raise ValueError("host timezone probe returned empty value")

    target_utc = _parse_target_clock_epoch(clock_proc.stdout or "")
    ctrl_utc = (
        local_clock().astimezone(dt.timezone.utc)
        if local_clock is not None
        else (now_utc or mcr._utc_now()).astimezone(dt.timezone.utc)
    )
    clock_skew = abs((target_utc - ctrl_utc).total_seconds())
    if clock_skew > max_clock_skew_seconds:
        raise ValueError(
            f"target-vs-controller UTC clock skew {clock_skew:.1f}s exceeds {max_clock_skew_seconds:.0f}s "
            f"(target={mcr._format_utc(target_utc)}, controller={mcr._format_utc(ctrl_utc)})"
        )
    margin_remaining = (next_elapse_utc - target_utc).total_seconds() - probe_rtt
    if margin_remaining < margin_s:
        raise ValueError(
            f"nixos-upgrade.timer next elapse {mcr._format_utc(next_elapse_utc)} is only "
            f"{margin_remaining:.0f}s away on target clock (RTT {probe_rtt:.2f}s, minimum margin {margin_s:.0f}s)"
        )

    window_info = _verify_outside_reboot_window(
        None,
        host_timezone=host_tz,
        margin_seconds=margin_s,
        now_utc=target_utc,
    )

    return {
        "collision_guard": "no-timer-stop-1935",
        "service_load_state": s_load,
        "service_active_state": s_active,
        "service_sub_state": s_sub,
        "service_invocation_id": s_inv,
        "timer_active_state": t_active,
        "timer_sub_state": t_sub,
        "queued_upgrade_jobs": 0,
        "upgrade_hold_absent": True,
        "timer_dropin_absent": True,
        "next_elapse_utc": mcr._format_utc(next_elapse_utc),
        "target_utc": mcr._format_utc(target_utc),
        "target_epoch_utc": int(target_utc.timestamp()),
        "probe_rtt_seconds": round(probe_rtt, 3),
        "clock_skew_seconds": round(clock_skew, 2),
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


def _verify_remote_host_identity(
    *,
    host: str,
    target_ssh: str,
    paseo_cli: Path,
    paseo_home: Path,
    paseo_service_info_cmd: str,
    runner,
) -> str:
    expected_sid = HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]
    hn_proc = runner(shlex.split(_wrap_ssh_cmd(target_ssh, "hostname -s")), label="verify remote hostname")
    observed_host = (hn_proc.stdout or "").strip().split(".", 1)[0]
    if observed_host != host:
        raise ValueError(f"remote hostname {observed_host!r} != target host {host!r}")

    svc_proc = runner(
        shlex.split(_wrap_ssh_cmd(target_ssh, paseo_service_info_cmd)),
        label="verify remote paseo.service",
    )
    svc_kv = _parse_systemd_kv(svc_proc.stdout or "")
    for key in ("User", "MainPID", "ActiveState", "SubState", "Environment"):
        if key not in svc_kv:
            raise ValueError(f"remote paseo.service missing required property {key!r}")
    if svc_kv["ActiveState"] != "active" or svc_kv["SubState"] != "running":
        raise ValueError(
            f"remote paseo.service must be active/running (ActiveState={svc_kv['ActiveState']!r}, SubState={svc_kv['SubState']!r})"
        )
    main_pid = int(svc_kv["MainPID"]) if svc_kv["MainPID"].isdigit() else 0
    if main_pid <= 1:
        raise ValueError(f"remote paseo.service MainPID invalid: {svc_kv['MainPID']!r}")
    svc_home = None
    try:
        env_toks = shlex.split(svc_kv["Environment"])
    except ValueError:
        env_toks = svc_kv["Environment"].split()
    for tok in env_toks:
        if tok.startswith("PASEO_HOME="):
            svc_home = tok[len("PASEO_HOME="):].strip() or None
    if not svc_home or svc_home.rstrip("/") != str(paseo_home).rstrip("/"):
        raise ValueError(f"remote paseo.service PASEO_HOME {svc_home!r} != supplied {str(paseo_home)!r}")

    pid_reader = (
        "import pathlib, sys; "
        "p = pathlib.Path(sys.argv[1]); "
        "sys.exit(2) if (not p.is_file() or p.is_symlink()) else sys.stdout.write(p.read_text(encoding='utf-8'))"
    )
    pid_cmd = f"python3 -I -B -c {shlex.quote(pid_reader)} {shlex.quote(str(paseo_home / 'paseo.pid'))}"
    pid_proc = runner(shlex.split(_wrap_ssh_cmd(target_ssh, pid_cmd)), label="read remote paseo.pid")
    try:
        pid_data = json.loads(pid_proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise ValueError(f"remote paseo.pid returned invalid JSON: {exc}") from exc
    if not isinstance(pid_data, dict):
        raise ValueError("remote paseo.pid must be a JSON object")
    pid_sid = pid_data.get("serverId") or pid_data.get("server_id")
    if pid_sid != expected_sid:
        raise ValueError(f"remote paseo.pid serverId {pid_sid!r} != expected {expected_sid!r}")
    if pid_data.get("pid") != main_pid:
        raise ValueError(f"remote paseo.pid pid {pid_data.get('pid')!r} != paseo.service MainPID {main_pid}")

    status_cmd = (
        f"env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME={shlex.quote(str(paseo_home))} "
        f"{shlex.quote(str(paseo_cli))} daemon status --json"
    )
    id_proc = runner(shlex.split(_wrap_ssh_cmd(target_ssh, status_cmd)), label="verify remote daemon server_id")
    try:
        status_data = json.loads(id_proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise ValueError(f"remote daemon status --json returned invalid JSON: {exc}") from exc
    if not isinstance(status_data, dict):
        raise ValueError("remote daemon status --json must return a JSON object")
    if status_data.get("localDaemon") != "running" or status_data.get("connectedDaemon") != "reachable":
        raise ValueError(f"remote daemon not running/reachable on {target_ssh!r}")
    daemon_obj = status_data.get("daemon") if isinstance(status_data.get("daemon"), dict) else {}
    observed_sid = (
        status_data.get("serverId")
        or status_data.get("server_id")
        or daemon_obj.get("serverId")
        or daemon_obj.get("server_id")
    )
    if observed_sid != expected_sid:
        raise ValueError(f"remote daemon server_id {observed_sid!r} != expected {expected_sid!r}")
    status_pid = status_data.get("pid")
    if type(status_pid) is int and status_pid > 1 and status_pid != main_pid:
        raise ValueError(f"remote daemon status pid {status_pid} != paseo.service MainPID {main_pid}")
    return observed_sid


def _verify_no_concurrent_upgrade_during_switch(
    *,
    service_state_cmd: str,
    list_jobs_cmd: str,
    pre_start_invocation_id: str,
    pinned_flake_uri: str,
    started_at_utc: dt.datetime,
    finished_at_utc: dt.datetime,
    runner,
) -> dict[str, Any]:
    """Verify nixos-upgrade.timer did not start or queue a job during pinned-SHA switch."""
    proc = runner(shlex.split(service_state_cmd), label="verify nixos-upgrade.service unchanged post-switch")
    kv = _parse_systemd_kv(proc.stdout or "")
    _require_keys(kv, REQUIRED_SERVICE_KEYS, "nixos-upgrade.service (post-switch)")
    if kv["LoadState"] != "loaded" or kv["ActiveState"] != "inactive" or kv["SubState"] != "dead":
        raise RuntimeError(
            f"nixos-upgrade.service changed during pinned-SHA switch: LoadState={kv['LoadState']!r}, "
            f"ActiveState={kv['ActiveState']!r}, SubState={kv['SubState']!r} (expected loaded/inactive/dead)"
        )
    after_inv = kv["InvocationID"].strip()
    if after_inv != pre_start_invocation_id:
        raise RuntimeError(
            f"unexpected_activation: nixos-upgrade.service InvocationID changed during pinned-SHA switch "
            f"(before={pre_start_invocation_id!r}, after={after_inv!r})"
        )
    jobs_proc = runner(shlex.split(list_jobs_cmd), label="verify zero queued nixos-upgrade jobs post-switch")
    for line in (jobs_proc.stdout or "").splitlines():
        text = line.strip()
        if not text:
            continue
        if not SYSTEMD_JOB_LINE_RE.match(text):
            raise RuntimeError(f"unparseable systemctl list-jobs line post-switch: {text!r}")
        unit = text.split()[1]
        if unit in ("nixos-upgrade.service", "nixos-upgrade.timer"):
            raise RuntimeError(f"queued nixos-upgrade job observed post-switch: {text!r}")
    return {
        "activation_method": "pinned-sha-nixos-rebuild-switch",
        "pinned_flake_uri": pinned_flake_uri,
        "upgrade_service_unchanged": True,
        "pre_start_invocation_id": pre_start_invocation_id,
        "post_activation_invocation_id": after_inv,
        "started_at_utc": mcr._format_utc(started_at_utc),
        "finished_at_utc": mcr._format_utc(finished_at_utc),
    }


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


def _parse_definitive_controller_refusal(exc: Exception) -> str | None:
    """Return refusal message ONLY for a strict pre-commit REFUSED response from the controller."""
    if not isinstance(exc, CommandFailedError) or exc.returncode != 1:
        return None
    if exc.stdout.strip() != "":
        return None
    raw_err = exc.stderr.strip()
    if not raw_err:
        return None
    try:
        payload = json.loads(raw_err)
    except json.JSONDecodeError:
        return None
    if (
        not isinstance(payload, dict)
        or payload.get("ok") is not False
        or payload.get("status") != "REFUSED"
        or payload.get("definitive_refusal") is not True
        or payload.get("committed") is not False
    ):
        return None
    msg = payload.get("error")
    if not isinstance(msg, str) or not msg.strip():
        return None
    return msg.strip()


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
        refusal_msg = _parse_definitive_controller_refusal(exc)
        if refusal_msg is not None:
            raise ControllerRefusedError(refusal_msg) from exc
        raise RuntimeError(f"uncertain controller-grant ({phase}) outcome: {exc}") from exc
    try:
        grant = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"authoritative controller-grant returned invalid JSON: {exc}") from exc
    if not isinstance(grant, dict) or grant.get("ok") is not True:
        raise RuntimeError(f"authoritative controller returned unexpected grant response ({phase}): {grant!r}")
    if not isinstance(grant.get("grant_id"), str) or not grant["grant_id"].strip():
        raise RuntimeError(f"authoritative grant missing valid grant_id: {grant!r}")
    gen = grant.get("generation")
    if isinstance(gen, bool) or type(gen) is not int or gen < 1:
        raise RuntimeError(f"authoritative grant missing valid positive generation: {grant!r}")
    if grant.get("host") != host or grant.get("target_sha") != target_sha or grant.get("phase") != phase:
        raise RuntimeError(f"authoritative grant binding mismatch: {grant!r}")
    if grant.get("rollout_id") != rollout_id:
        raise RuntimeError(f"authoritative grant rollout_id {grant.get('rollout_id')!r} != {rollout_id!r}")
    if grant.get("pins_sha256") != expect_pins_sha256:
        raise RuntimeError(
            f"authoritative grant pins_sha256 {grant.get('pins_sha256')!r} != {expect_pins_sha256!r}"
        )
    if grant.get("rollout_scope") != expect_scope:
        raise RuntimeError(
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
        refusal_msg = _parse_definitive_controller_refusal(exc)
        if refusal_msg is not None:
            raise ControllerRefusedError(refusal_msg) from exc
        raise UncertainConsumeError(
            f"uncertain controller-consume ({phase}) outcome for grant {grant_id!r}: {exc}"
        ) from exc
    try:
        consumed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise UncertainConsumeError(
            f"authoritative controller-consume returned invalid JSON for grant {grant_id!r}: {exc}"
        ) from exc
    if not isinstance(consumed, dict) or consumed.get("ok") is not True or consumed.get("status") != "CONSUMED":
        raise UncertainConsumeError(
            f"authoritative controller returned unexpected consume response ({phase}) for grant {grant_id!r}: {consumed!r}"
        )
    gen = consumed.get("generation")
    if isinstance(gen, bool) or type(gen) is not int or gen < 1:
        raise UncertainConsumeError(
            f"authoritative consume missing valid positive generation for grant {grant_id!r}: {consumed!r}"
        )
    if (
        consumed.get("host") != host
        or consumed.get("grant_id") != grant_id
        or consumed.get("target_sha") != target_sha
        or consumed.get("phase") != phase
        or consumed.get("rollout_id") != rollout_id
        or consumed.get("pins_sha256") != expect_pins_sha256
        or consumed.get("rollout_scope") != expect_scope
    ):
        raise UncertainConsumeError(
            f"authoritative consume binding mismatch for grant {grant_id!r}: {consumed!r}"
        )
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
    default_generation: int | None = None,
    on_before_consume: Callable[[str, str, int | None], None] | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Immediately before mutation, acquire (if not pre-held), record intent, and consume the grant."""
    if pre_held_grants and phase in pre_held_grants:
        grant_id = pre_held_grants[phase]
        grant_generation = default_generation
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
        grant_generation = grant["generation"]
    if on_before_consume is not None:
        on_before_consume(phase, grant_id, grant_generation)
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
    rollout_id: str | None = None,
    switch_resolution: dict[str, Any] | None = None,
    settled_switch_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if switch_resolution is not None and settled_switch_evidence is not None:
        raise ValueError("switch_resolution and settled_switch_evidence are mutually exclusive")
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
    if rollout_id is not None:
        argv.extend(["--rollout-id", rollout_id])
    if switch_resolution is not None:
        argv.extend([
            "--switch-resolution-id", switch_resolution["resolution_id"],
            "--switch-resolution-sha256", switch_resolution["resolution_sha256"],
            "--switch-question-card-id", switch_resolution["question_card_id"],
            "--switch-decision-sha256", switch_resolution["decision_sha256"],
            "--switch-unit", switch_resolution["switch_unit"],
            "--switch-observed-fence-state", switch_resolution["observed_fence_state"],
            "--switch-disposition", switch_resolution["disposition"],
            "--switch-approved-revision", switch_resolution["approved_observed_revision"],
            "--switch-live-revision", switch_resolution["live_observed_revision"],
        ])
    if settled_switch_evidence is not None:
        argv.extend([
            "--settled-switch-unit", settled_switch_evidence["switch_unit"],
            "--settled-fence-state", settled_switch_evidence["fence_state"],
            "--settled-load-state", settled_switch_evidence["load_state"],
            "--settled-active-state", settled_switch_evidence["active_state"],
            "--settled-sub-state", settled_switch_evidence["sub_state"],
            "--settled-invocation-id", settled_switch_evidence["invocation_id"],
            "--settled-cgroup-status", settled_switch_evidence["cgroup_status"],
        ])
        if settled_switch_evidence.get("fence_returncode") is not None:
            argv.extend(["--settled-fence-rc", str(settled_switch_evidence["fence_returncode"])])
    proc = runner(argv, label=f"authoritative controller-complete ({phase}:{outcome})")
    try:
        res = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"authoritative controller-complete returned invalid JSON: {exc}") from exc
    if not isinstance(res, dict) or res.get("ok") is not True or res.get("status") != "COMPLETED":
        raise RuntimeError(f"authoritative controller-complete returned unexpected response: {res!r}")
    rec = res.get("record")
    if (
        not isinstance(rec, dict)
        or rec.get("host") != host
        or rec.get("phase") != phase
        or rec.get("grant_id") != grant_id
        or rec.get("outcome") != outcome
        or rec.get("observed_revision") != observed_revision
        or (rollout_id is not None and rec.get("rollout_id") != rollout_id)
    ):
        raise RuntimeError(f"authoritative controller-complete record binding mismatch: {res!r}")
    if switch_resolution is not None:
        rec_swr = rec.get("switch_exit_resolution")
        if (
            not isinstance(rec_swr, dict)
            or rec_swr.get("resolution_id") != switch_resolution["resolution_id"]
        ):
            raise RuntimeError(f"authoritative controller-complete switch_exit_resolution mismatch: {res!r}")
    if settled_switch_evidence is not None:
        rec_set = rec.get("settled_switch_evidence")
        if (
            not isinstance(rec_set, dict)
            or rec_set.get("switch_unit") != settled_switch_evidence["switch_unit"]
        ):
            raise RuntimeError(f"authoritative controller-complete settled_switch_evidence mismatch: {res!r}")
    return res


def _revoke_authoritative_controller(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    reason: str,
    rollout_id: str,
    runner,
    expect_rollout_id: str | None = None,
    expect_generation: int | None = None,
) -> dict[str, Any]:
    argv = [
        *shlex.split(controller_cmd),
        "controller-revoke",
        "--control-dir", controller_dir,
        "--host", host,
        "--reason", reason,
        "--rollout-id", rollout_id,
    ]
    if expect_rollout_id is not None:
        argv.extend(["--expect-rollout-id", expect_rollout_id])
    if expect_generation is not None:
        argv.extend(["--expect-generation", str(expect_generation)])
    proc = runner(argv, label="authoritative controller-revoke")
    try:
        res = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"authoritative controller-revoke returned invalid JSON: {exc}") from exc
    if (
        not isinstance(res, dict)
        or res.get("status") != "REVOKED"
        or res.get("revoked") is not True
        or (expect_rollout_id is not None and res.get("rollout_id") != expect_rollout_id)
    ):
        raise RuntimeError(f"authoritative controller-revoke returned unexpected response: {res!r}")
    return res


def _consume_intent_path(run_dir: Path, phase: str, grant_id: str) -> Path:
    if phase not in ("pre-promote", "pre-activate"):
        raise ValueError(f"unsupported consume-intent phase: {phase!r}")
    if not isinstance(grant_id, str) or not CONSUME_INTENT_ID_RE.fullmatch(grant_id):
        raise ValueError(f"invalid grant_id for consume-intent path: {grant_id!r}")
    return run_dir / f"consume-intent-{phase}-{grant_id}.json"


@contextlib.contextmanager
def _consume_intent_lock(run_dir: Path):
    run_dir.mkdir(parents=True, exist_ok=True)
    lock_path = run_dir / ".consume-intent.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _open_lock_file_0600(lock_path: Path) -> int:
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError(f"lock path is not a regular file: {lock_path}")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _acquire_promote_run_lock(run_dir: Path, *, exclusive: bool) -> int:
    run_dir.mkdir(parents=True, exist_ok=True)
    lock_path = run_dir / ".promote-run.lock"
    fd = _open_lock_file_0600(lock_path)
    mode = (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
    try:
        fcntl.flock(fd, mode)
        return fd
    except BlockingIOError as exc:
        os.close(fd)
        raise RuntimeError(
            f"forward linux_promote launcher or replay is currently active in run_dir {run_dir}"
        ) from exc
    except BaseException:
        os.close(fd)
        raise


def _promote_grant_lock_path(run_dir: Path, phase: str, grant_id: str) -> Path:
    if phase not in ("pre-promote", "pre-activate"):
        raise ValueError(f"unsupported promote grant lock phase: {phase!r}")
    if not isinstance(grant_id, str) or not CONSUME_INTENT_ID_RE.fullmatch(grant_id):
        raise ValueError(f"invalid grant_id for promote grant lock path: {grant_id!r}")
    return run_dir / f".promote-launcher-{phase}-{grant_id}.lock"


def _acquire_promote_grant_lock(run_dir: Path, phase: str, grant_id: str) -> int:
    run_dir.mkdir(parents=True, exist_ok=True)
    fd = _open_lock_file_0600(_promote_grant_lock_path(run_dir, phase, grant_id))
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _close_lock_fd(fd: int | None) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _reconcile_authoritative_failure(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    rollout_id: str,
    phase_name: str | None,
    gid: str | None,
    revoke_gen: int,
    consume_uncertain: bool,
    reason: str,
    runner,
    switch_resolution: dict[str, Any] | None = None,
    settled_switch_evidence: dict[str, Any] | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Reconcile an active or uncertain slot via failed completion, falling back to guarded revoke."""
    need_guarded_revoke = True
    completed_failure_err: Exception | None = None
    auth_errors: list[str] = []
    if phase_name is not None and gid is not None:
        try:
            comp_res = _complete_authoritative_operation(
                controller_cmd=controller_cmd,
                controller_dir=controller_dir,
                host=host,
                grant_id=gid,
                phase=phase_name,
                outcome="failed",
                observed_revision="failed",
                reason=reason,
                rollout_id=rollout_id,
                switch_resolution=switch_resolution,
                settled_switch_evidence=settled_switch_evidence,
                runner=runner,
            )
            if comp_res.get("controller_status") == "REVOKED":
                need_guarded_revoke = False
                return (
                    [],
                    {
                        "reconciled_action": "completed_failed",
                        "controller_status": "REVOKED",
                        "reconciled_generation": comp_res.get("generation"),
                    },
                )
            if comp_res.get("idempotent_retry") is True:
                need_guarded_revoke = False
                return (
                    [],
                    {
                        "reconciled_action": "recovered_committed_completion",
                        "controller_status": comp_res.get("controller_status"),
                        "reconciled_generation": comp_res.get("generation"),
                    },
                )
        except Exception as err:
            completed_failure_err = err
    if need_guarded_revoke:
        try:
            rev_res = _revoke_authoritative_controller(
                controller_cmd=controller_cmd,
                controller_dir=controller_dir,
                host=host,
                reason=reason,
                rollout_id=rollout_id,
                expect_rollout_id=rollout_id,
                expect_generation=revoke_gen,
                runner=runner,
            )
            if phase_name is not None and gid is not None and completed_failure_err is not None:
                rev_in_flight = rev_res.get("in_flight")
                rev_completed = rev_res.get("completed_operations")
                host_still_in_flight = isinstance(rev_in_flight, dict) and host in rev_in_flight
                matched_completed = (
                    mcr._find_completed_operation_record(
                        rev_completed,
                        host=host,
                        phase=phase_name,
                        grant_id=gid,
                        rollout_id=rollout_id,
                    )
                    if isinstance(rev_completed, list)
                    else None
                )
                if (
                    matched_completed is not None
                    and switch_resolution is not None
                    and (
                        not isinstance(matched_completed.get("switch_exit_resolution"), dict)
                        or matched_completed["switch_exit_resolution"].get("resolution_id")
                        != switch_resolution["resolution_id"]
                    )
                ):
                    matched_completed = None
                if host_still_in_flight or (not consume_uncertain and matched_completed is None):
                    auth_errors.append(
                        f"authoritative failure completion failed "
                        f"(rollout revoked, slot reconciliation incomplete): {completed_failure_err}"
                    )
                reconciled_action = (
                    "preserved_and_revoked" if matched_completed is not None else "revoked_unconsumed"
                )
            else:
                reconciled_action = "revoked"
            return (
                auth_errors,
                {
                    "reconciled_action": reconciled_action,
                    "controller_status": rev_res.get("status"),
                    "reconciled_generation": rev_res.get("generation"),
                    "already_revoked": bool(rev_res.get("already_revoked", False)),
                },
            )
        except Exception as err:
            if completed_failure_err is not None:
                auth_errors.append(f"authoritative failure completion failed: {completed_failure_err}")
            auth_errors.append(f"authoritative guarded revoke failed: {err}")
    return (auth_errors, {})


def _verify_switch_exit_resolution_receipt(
    *,
    resolution_receipt_path: Path,
    host: str,
    rollout_id: str,
    grant_id: str,
    switch_unit: str,
    max_age_minutes: float = DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
    check_freshness: bool = True,
) -> dict[str, Any]:
    mcr._validate_positive_finite(max_age_minutes, "resolution_max_age_minutes")
    data, digest = mcr._read_regular_json(resolution_receipt_path, "switch exit resolution receipt")
    mcr._verify_mandatory_sidecar(resolution_receipt_path, digest, "switch exit resolution receipt")
    if data.get("schema") != 1 or data.get("kind") != "switch_exit_resolution":
        raise ValueError(f"invalid switch exit resolution schema/kind: {data!r}")
    res_id = data.get("resolution_id")
    if not isinstance(res_id, str) or not mcr.SWITCH_RESOLUTION_ID_RE.fullmatch(res_id.strip()):
        raise ValueError(f"switch exit resolution invalid resolution_id: {res_id!r}")
    for key in ("question_card_id", "issued_by"):
        val = data.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"switch exit resolution missing non-empty {key!r}")
    dec_sha = data.get("decision_sha256")
    if not isinstance(dec_sha, str) or not mcr.SHA256_RE.fullmatch(dec_sha.strip()):
        raise ValueError(f"switch exit resolution missing or invalid 64-hex decision_sha256: {dec_sha!r}")
    if data.get("authorized_by") != "djbclark":
        raise ValueError(f"switch exit resolution authorized_by must be 'djbclark', got {data.get('authorized_by')!r}")
    expected_sid = HOST_DEPLOY_CONTRACTS[host]["expected_server_id"]
    for key, exp in (
        ("host", host),
        ("expected_server_id", expected_sid),
        ("rollout_id", rollout_id),
        ("phase", "pre-activate"),
        ("grant_id", grant_id),
        ("switch_unit", switch_unit),
    ):
        if data.get(key) != exp:
            raise ValueError(f"switch exit resolution {key} {data.get(key)!r} != expected {exp!r}")
    obs_state = data.get("observed_fence_state")
    if obs_state not in AMBIGUOUS_SWITCH_FENCE_STATES:
        raise ValueError(f"switch exit resolution observed_fence_state invalid: {obs_state!r}")
    disp = data.get("disposition")
    if disp not in SWITCH_EXIT_RESOLUTION_DISPOSITIONS:
        raise ValueError(f"switch exit resolution disposition invalid: {disp!r}")
    ev = data.get("evidence")
    if not isinstance(ev, dict):
        raise ValueError("switch exit resolution missing evidence object")
    if ev.get("journal_checked") is not True or ev.get("process_tree_checked") is not True:
        raise ValueError("switch exit resolution evidence must confirm journal_checked and process_tree_checked")
    obs_rev = ev.get("observed_revision")
    if not isinstance(obs_rev, str) or not REV_HEX_RE.fullmatch(obs_rev.strip()):
        raise ValueError(f"switch exit resolution invalid observed_revision: {obs_rev!r}")
    summary = ev.get("summary")
    if not isinstance(summary, str) or len(summary.strip()) < 10:
        raise ValueError("switch exit resolution evidence.summary must be at least 10 characters")
    issued_at = mcr._parse_utc(data.get("issued_at"), "switch exit resolution issued_at")
    expires_at = mcr._parse_utc(data.get("expires_at"), "switch exit resolution expires_at")
    if issued_at > expires_at:
        raise ValueError(
            f"switch exit resolution expires_at {data.get('expires_at')!r} precedes issued_at {data.get('issued_at')!r}"
        )
    receipt = {**data, "resolution_sha256": digest}
    if check_freshness:
        _check_switch_exit_resolution_freshness(receipt, max_age_minutes=max_age_minutes, now=now)
    return receipt


def _check_switch_exit_resolution_freshness(
    receipt: dict[str, Any],
    *,
    max_age_minutes: float = DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
) -> None:
    issued_at = mcr._parse_utc(receipt.get("issued_at"), "switch exit resolution issued_at")
    expires_at = mcr._parse_utc(receipt.get("expires_at"), "switch exit resolution expires_at")
    current = (now or mcr._utc_now()).astimezone(dt.timezone.utc)
    age_s = (current - issued_at).total_seconds()
    if age_s < -MAX_FUTURE_SKEW_SECONDS:
        raise ValueError(f"switch exit resolution timestamp is in the future: {receipt.get('issued_at')!r}")
    if current > expires_at:
        raise ValueError(f"switch exit resolution expired at {receipt.get('expires_at')!r}")
    if age_s > max_age_minutes * 60.0:
        raise ValueError(
            f"switch exit resolution expired: age {age_s / 60.0:.2f}m exceeds {max_age_minutes:g}m"
        )


def _finalize_reconciled_intent_with_local_cleanup(
    *,
    intent_path: Path,
    payload: dict[str, Any],
    control_state_path: Path | None,
    controller_dir: str,
    host: str,
    rollout_id: str,
    ctrl_gen: int,
    reason: str,
    require_existing_snapshot: bool = False,
    now: dt.datetime | None,
) -> dict[str, Any]:
    """Checkpoint `local_cleanup_pending`, run locked guarded detached revoke, then publish `reconciled_revoked`."""
    clean_payload = {
        k: v for k, v in payload.items() if k not in ("generation", *mcr._JOURNAL_ENVELOPE_KEYS)
    }
    clean_payload.pop("last_fence_error", None)
    clean_payload.pop("reconciliation_errors", None)
    now_str = mcr._format_utc(now or mcr._utc_now())
    if control_state_path is None:
        clean_payload.pop("local_cleanup_control_state_path", None)
        clean_payload.pop("local_cleanup_require_existing_snapshot", None)
        committed = mcr._write_atomic_journal(intent_path, {
            **clean_payload,
            "state": "reconciled_revoked",
            "updated_at": now_str,
        })
        return {"ok": True, **committed}

    canonical_cs = str(control_state_path.resolve())
    pending_payload = {
        **clean_payload,
        "local_cleanup_control_state_path": canonical_cs,
        "local_cleanup_require_existing_snapshot": bool(require_existing_snapshot),
        "state": "local_cleanup_pending",
        "updated_at": now_str,
    }
    mcr._write_atomic_journal(intent_path, pending_payload)
    try:
        mcr.revoke_detached_control_state_snapshot(
            control_state_path=control_state_path,
            host=host,
            reason=reason,
            rollout_id=rollout_id,
            detached_only=True,
            authoritative_control_dir=Path(controller_dir),
            expect_rollout_id=rollout_id,
            max_generation=ctrl_gen,
            revoke_corrupt_only_if_revoked=True,
            require_existing_snapshot=require_existing_snapshot,
            authoritative_status=clean_payload.get("controller_status"),
            now=now,
        )
    except Exception as err:
        try:
            mcr._write_atomic_journal(intent_path, {
                **pending_payload,
                "reconciliation_errors": [f"local detached snapshot revoke failed: {err}"],
                "updated_at": mcr._format_utc(now or mcr._utc_now()),
            })
        except Exception:
            pass
        raise RuntimeError(
            f"consume intent reconciliation incomplete for {intent_path}: "
            f"local detached snapshot revoke failed: {err}"
        ) from err
    terminal_payload = dict(clean_payload)
    terminal_payload.pop("local_cleanup_control_state_path", None)
    terminal_payload.pop("local_cleanup_require_existing_snapshot", None)
    committed = mcr._write_atomic_journal(intent_path, {
        **terminal_payload,
        "state": "reconciled_revoked",
        "updated_at": mcr._format_utc(now or mcr._utc_now()),
    })
    return {"ok": True, **committed}


def _publish_r23_verified_absent_locked(
    *,
    intent_path: Path,
    base_payload: dict[str, Any],
    control_state_path: Path | None,
    controller_dir: str,
    rollout_id: str,
    r23_absent_evidence: str | None,
    now: dt.datetime | None,
) -> dict[str, Any]:
    """Verify absence and publish terminal `reconciled_revoked` while holding destination `.control.lock`."""
    if control_state_path is None:
        raise ValueError(
            "--adopt-r23-local-cleanup-absent requires explicit --control-state path"
        )
    if not isinstance(r23_absent_evidence, str) or len(r23_absent_evidence.strip()) < 10:
        raise ValueError(
            "--r23-absent-evidence must be at least 10 characters"
        )
    absent_payload = dict(base_payload)
    absent_payload.pop("last_fence_error", None)
    absent_payload.pop("reconciliation_errors", None)
    absent_payload.pop("local_cleanup_control_state_path", None)
    absent_payload.pop("local_cleanup_require_existing_snapshot", None)
    with mcr.hold_verified_absent_detached_snapshot_lock_for_r23(
        control_state_path=control_state_path,
        rollout_id=rollout_id,
        authoritative_control_dir=Path(controller_dir),
    ):
        committed = mcr._write_atomic_journal(intent_path, {
            **absent_payload,
            "local_cleanup_disposition": "r23_verified_absent",
            "local_cleanup_verified_absent_path": str(control_state_path.resolve()),
            "local_cleanup_absent_evidence": r23_absent_evidence.strip(),
            "state": "reconciled_revoked",
            "updated_at": mcr._format_utc(now or mcr._utc_now()),
        })
    return {"ok": True, **committed}


_PRE_LOCAL_CLEANUP_STATES = UNRESOLVED_CONSUME_INTENT_STATES - frozenset({"local_cleanup_pending"})
_LOCAL_CLEANUP_PROVENANCE_IDENTITY_KEYS = (
    "schema",
    "host",
    "rollout_id",
    "phase",
    "grant_id",
    "controller_dir",
)


def _infer_legacy_local_cleanup_provenance(
    *,
    intent_path: Path,
    current_intent: dict[str, Any],
    recorded_cs: Path,
    is_legacy_r13: bool,
) -> str:
    """Classify a bound legacy `local_cleanup_pending` checkpoint lacking an explicit existence flag.

    Returns `"r23_adopted"`, `"ordinary"`, or `"ambiguous"`.
    """
    if is_legacy_r13:
        return "ambiguous"
    current_gen = current_intent.get("generation")
    if type(current_gen) is not int or current_gen < 2:
        return "ambiguous"
    gen_dir = intent_path.parent / f".{intent_path.name}.generations"
    if gen_dir.is_symlink() or not gen_dir.is_dir():
        return "ambiguous"

    history: list[dict[str, Any]] = []
    for gen_num in range(1, current_gen + 1):
        gen_file = gen_dir / f"gen-{gen_num:06d}.json"
        try:
            gen_data, gen_digest = mcr._read_regular_json(
                gen_file, f"consume intent history generation {gen_num}"
            )
            mcr._verify_mandatory_sidecar(
                gen_file, gen_digest, f"consume intent history generation {gen_num}"
            )
        except ValueError:
            return "ambiguous"
        if type(gen_data.get("generation")) is not int or gen_data["generation"] != gen_num:
            return "ambiguous"
        for key in _LOCAL_CLEANUP_PROVENANCE_IDENTITY_KEYS:
            if gen_data.get(key) != current_intent.get(key):
                return "ambiguous"
        if gen_num == current_gen and gen_data != current_intent:
            return "ambiguous"
        history.append(gen_data)

    first_lcp_idx: int | None = None
    saw_r23_adoption = False
    for idx, gen_data in enumerate(history):
        gen_state = gen_data.get("state")
        if gen_state == "local_cleanup_pending":
            if first_lcp_idx is None:
                first_lcp_idx = idx
            if "local_cleanup_control_state_path" not in gen_data:
                saw_r23_adoption = True
                continue
            gen_req = gen_data.get("local_cleanup_require_existing_snapshot")
            if gen_req is True:
                saw_r23_adoption = True
            elif gen_req is not None and gen_req is not False:
                return "ambiguous"
            gen_cs_raw = gen_data.get("local_cleanup_control_state_path")
            if (
                not isinstance(gen_cs_raw, str)
                or not gen_cs_raw.strip()
                or not Path(gen_cs_raw.strip()).is_absolute()
            ):
                return "ambiguous"
            try:
                gen_cs = Path(gen_cs_raw.strip()).resolve()
            except OSError:
                return "ambiguous"
            if gen_cs != recorded_cs:
                return "ambiguous"
        else:
            if first_lcp_idx is not None:
                return "ambiguous"
            if gen_state not in _PRE_LOCAL_CLEANUP_STATES:
                return "ambiguous"
            if gen_data.get("local_cleanup_require_existing_snapshot") is True:
                saw_r23_adoption = True
            elif (
                "local_cleanup_control_state_path" in gen_data
                or "local_cleanup_require_existing_snapshot" in gen_data
            ):
                return "ambiguous"

    if saw_r23_adoption:
        return "r23_adopted"
    if first_lcp_idx is None or first_lcp_idx < 1:
        return "ambiguous"
    return "ordinary"


def _lookup_authoritative_completion(
    *,
    controller_cmd: str,
    controller_dir: str,
    host: str,
    rollout_id: str,
    phase: str,
    grant_id: str,
    receipt: dict[str, Any] | None = None,
    runner,
) -> dict[str, Any]:
    argv = [
        *shlex.split(controller_cmd),
        "controller-lookup-completion",
        "--control-dir", controller_dir,
        "--host", host,
        "--rollout-id", rollout_id,
        "--phase", phase,
        "--grant-id", grant_id,
    ]
    if receipt is not None:
        argv.extend([
            "--switch-resolution-id", receipt["resolution_id"].strip(),
            "--switch-resolution-sha256", receipt["resolution_sha256"].strip(),
            "--switch-question-card-id", receipt["question_card_id"].strip(),
            "--switch-decision-sha256", receipt["decision_sha256"].strip(),
            "--switch-unit", receipt["switch_unit"],
            "--switch-observed-fence-state", receipt["observed_fence_state"],
            "--switch-disposition", receipt["disposition"],
            "--switch-approved-revision", receipt["evidence"]["observed_revision"].strip().lower(),
        ])
    try:
        proc = runner(argv, label="authoritative controller-lookup-completion")
        res = json.loads(proc.stdout or "")
    except Exception as exc:
        raise ValueError(f"authoritative completion lookup failed: {exc}") from exc
    if not isinstance(res, dict) or res.get("ok") is not True or not isinstance(res.get("found"), bool):
        raise ValueError(f"authoritative completion lookup returned invalid response: {res!r}")
    return res


def _verify_authoritative_switch_resolution(
    *,
    controller_cmd: str,
    controller_dir: str,
    receipt: dict[str, Any],
    max_age_minutes: float,
    runner,
) -> dict[str, Any]:
    obs_rev = receipt["evidence"]["observed_revision"].strip().lower()
    argv = [
        *shlex.split(controller_cmd),
        "controller-verify-switch-resolution",
        "--control-dir", controller_dir,
        "--resolution-id", receipt["resolution_id"].strip(),
        "--resolution-sha256", receipt["resolution_sha256"].strip(),
        "--question-card-id", receipt["question_card_id"].strip(),
        "--decision-sha256", receipt["decision_sha256"].strip(),
        "--host", receipt["host"],
        "--rollout-id", receipt["rollout_id"],
        "--grant-id", receipt["grant_id"],
        "--switch-unit", receipt["switch_unit"],
        "--observed-fence-state", receipt["observed_fence_state"],
        "--resolution-disposition", receipt["disposition"],
        "--observed-revision", obs_rev,
        "--max-age-minutes", str(max_age_minutes),
    ]
    try:
        proc = runner(argv, label="authoritative controller-verify-switch-resolution")
        res = json.loads(proc.stdout or "")
    except Exception as exc:
        raise ValueError(
            f"authoritative switch exit resolution verification failed: {exc}"
        ) from exc
    if not isinstance(res, dict) or res.get("ok") is not True or res.get("verified") is not True:
        raise ValueError(
            f"authoritative switch exit resolution verification returned invalid response: {res!r}"
        )
    for key, exp in (
        ("resolution_id", receipt["resolution_id"].strip()),
        ("resolution_sha256", receipt["resolution_sha256"].strip()),
        ("question_card_id", receipt["question_card_id"].strip()),
        ("authorized_by", "djbclark"),
        ("decision_sha256", receipt["decision_sha256"].strip()),
        ("host", receipt["host"]),
        ("expected_server_id", receipt["expected_server_id"]),
        ("rollout_id", receipt["rollout_id"]),
        ("phase", "pre-activate"),
        ("grant_id", receipt["grant_id"]),
        ("switch_unit", receipt["switch_unit"]),
        ("observed_fence_state", receipt["observed_fence_state"]),
        ("disposition", receipt["disposition"]),
        ("observed_revision", obs_rev),
        ("expires_at", receipt["expires_at"]),
    ):
        if res.get(key) != exp:
            raise ValueError(
                f"authoritative switch exit resolution {key} {res.get(key)!r} != expected {exp!r}"
            )
    return res


def reconcile_consume_intent_file(
    intent_path: Path,
    *,
    controller_cmd: str,
    reason: str,
    runner=_run_cmd,
    control_state_path: Path | None = None,
    target_ssh: str | None = None,
    cgroup_probe: Callable[[str], dict[str, Any]] | None = None,
    hostname_fn: Callable[[], str] = socket.gethostname,
    resolution_receipt_path: Path | None = None,
    resolution_max_age_minutes: float = DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    verify_revision_cmd: str = "nixos-version --configuration-revision",
    adopt_r23_local_cleanup_target: bool = False,
    adopt_r23_local_cleanup_absent: bool = False,
    r23_absent_evidence: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Replay authoritative failure reconciliation from a preserved intent journal.

    Serializes against live forward launchers via `.promote-run.lock` (LOCK_EX) and
    per-grant `.promote-launcher-<phase>-<grant_id>.lock`, supports recovering verified
    legacy R13 `consume_pending` intents (mapping positive `generation` to
    `controller_generation` before migrating to the generation-atomic journal), and
    keeps the controller `in_flight` slot fenced until target-side identity, launch fence,
    systemd unit, cgroup v2 descendant, and `list-jobs` evidence prove any switch launch
    is cancelled or fully exited.
    """
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason must be a non-empty string")
    if target_ssh is not None and (not isinstance(target_ssh, str) or not target_ssh.strip()):
        raise ValueError(f"target_ssh must be a non-empty string when provided, got {target_ssh!r}")
    if adopt_r23_local_cleanup_target and adopt_r23_local_cleanup_absent:
        raise ValueError(
            "--adopt-r23-local-cleanup-target and --adopt-r23-local-cleanup-absent are mutually exclusive"
        )
    if r23_absent_evidence is not None and not adopt_r23_local_cleanup_absent:
        raise ValueError("--r23-absent-evidence requires --adopt-r23-local-cleanup-absent")
    run_lock_fd = _acquire_promote_run_lock(intent_path.parent, exclusive=True)
    grant_lock_fd: int | None = None
    try:
        with _consume_intent_lock(intent_path.parent):
            raw_on_disk, _ = mcr._read_regular_json(intent_path, "consume intent receipt")
            is_legacy_r13 = not any(k in raw_on_disk for k in mcr._JOURNAL_ENVELOPE_KEYS)
            intent = mcr._read_atomic_journal(intent_path, "consume intent receipt")
            if intent.get("schema") != 1:
                raise ValueError(f"unsupported consume intent schema: {intent.get('schema')!r}")
            host = intent.get("host")
            if host not in NIX_HOSTS:
                raise ValueError(f"consume intent host must be one of {NIX_HOSTS!r}, got {host!r}")
            phase = intent.get("phase")
            if phase not in ("pre-promote", "pre-activate"):
                raise ValueError(f"consume intent phase must be 'pre-promote' or 'pre-activate', got {phase!r}")
            for key in ("rollout_id", "grant_id", "controller_dir"):
                val = intent.get(key)
                if not isinstance(val, str) or not val.strip():
                    raise ValueError(f"consume intent missing non-empty {key!r}")
            grant_id = intent["grant_id"].strip()
            if not CONSUME_INTENT_ID_RE.fullmatch(grant_id):
                raise ValueError(f"consume intent has invalid grant_id: {grant_id!r}")
            consume_uncertain = intent.get("consume_uncertain")
            if not isinstance(consume_uncertain, bool):
                raise ValueError(f"consume intent consume_uncertain must be a bool, got {consume_uncertain!r}")
            state = intent.get("state")
            if state in TERMINAL_CONSUME_INTENT_STATES:
                raise ValueError(
                    f"consume intent {intent_path} is in terminal state {state!r}; refusing replay reconciliation"
                )
            if state not in UNRESOLVED_CONSUME_INTENT_STATES:
                raise ValueError(
                    f"consume intent {intent_path} has unrecognized state {state!r}; refusing replay reconciliation"
                )
            if adopt_r23_local_cleanup_target and state != "local_cleanup_pending":
                raise ValueError(
                    f"--adopt-r23-local-cleanup-target is only valid for state 'local_cleanup_pending', got {state!r}"
                )
            if adopt_r23_local_cleanup_absent and state != "local_cleanup_pending":
                raise ValueError(
                    f"--adopt-r23-local-cleanup-absent is only valid for state 'local_cleanup_pending', got {state!r}"
                )
            if is_legacy_r13:
                raw_gen = intent.get("generation")
                raw_ctrl_gen = intent.get("controller_generation")
                if raw_ctrl_gen is None:
                    if isinstance(raw_gen, bool) or type(raw_gen) is not int or raw_gen < 1:
                        raise ValueError(
                            f"legacy R13 consume intent missing valid positive generation: {raw_gen!r}"
                        )
                    ctrl_gen = raw_gen
                else:
                    if isinstance(raw_ctrl_gen, bool) or type(raw_ctrl_gen) is not int or raw_ctrl_gen < 1:
                        raise ValueError(
                            f"legacy R13 consume intent missing valid positive controller_generation: {raw_ctrl_gen!r}"
                        )
                    if raw_gen is not None and raw_gen != raw_ctrl_gen:
                        raise ValueError(
                            f"legacy R13 consume intent generation {raw_gen!r} disagrees with "
                            f"controller_generation {raw_ctrl_gen!r}"
                        )
                    ctrl_gen = raw_ctrl_gen
            else:
                ctrl_gen = intent.get("controller_generation")
                if isinstance(ctrl_gen, bool) or type(ctrl_gen) is not int or ctrl_gen < 1:
                    raise ValueError(
                        f"consume intent missing valid positive controller_generation: {ctrl_gen!r}"
                    )
            if state == "consume_pending" and consume_uncertain is not True:
                raise ValueError("consume_pending intent must have consume_uncertain=true")
            if state in ("consumed", "switch_pending", "complete_pending") and consume_uncertain is not False:
                raise ValueError(f"{state} intent must have consume_uncertain=false")

            try:
                grant_lock_fd = _acquire_promote_grant_lock(intent_path.parent, phase, grant_id)
            except BlockingIOError as exc:
                raise RuntimeError(
                    f"forward linux_promote launcher holds active lock for {phase}/{grant_id}; refusing replay"
                ) from exc

            switch_launched = False
            switch_exited = False
            switch_unit: str | None = None
            recorded_ssh: str | None = None
            eff_ssh: str | None = target_ssh.strip() if target_ssh is not None else None
            switch_target_run_dir: str | None = None
            switch_paseo_home: str | None = None
            need_switch_verify = False

            if is_legacy_r13:
                if phase == "pre-activate" and state != "consume_pending":
                    raise ValueError(
                        f"legacy R13 pre-activate intent in state {state!r} lacks target-side switch identity; "
                        "verify target switch exit before manual reconciliation"
                    )
            else:
                recorded_launched = intent.get("switch_launched")
                recorded_exited = intent.get("switch_exited")
                recorded_unit = intent.get("switch_unit")
                recorded_ssh = intent.get("switch_target_ssh")
                if recorded_ssh is not None and (not isinstance(recorded_ssh, str) or not recorded_ssh.strip()):
                    raise ValueError(f"consume intent has invalid switch_target_ssh: {recorded_ssh!r}")
                if recorded_ssh is not None:
                    recorded_ssh = recorded_ssh.strip()
                if eff_ssh is not None and recorded_ssh is not None and eff_ssh != recorded_ssh:
                    raise ValueError(
                        f"target_ssh {eff_ssh!r} disagrees with recorded switch_target_ssh {recorded_ssh!r}"
                    )
                eff_ssh = eff_ssh if eff_ssh is not None else recorded_ssh
                if phase == "pre-activate":
                    if not isinstance(recorded_launched, bool) or not isinstance(recorded_exited, bool):
                        raise ValueError(
                            f"pre-activate intent missing bool switch_launched/switch_exited: "
                            f"{recorded_launched!r}/{recorded_exited!r}"
                        )
                    switch_launched = recorded_launched
                    switch_exited = recorded_exited
                    if state in ("consume_pending", "consumed"):
                        if switch_launched is not False or switch_exited is not False or recorded_unit is not None:
                            raise ValueError(
                                f"{state} pre-activate intent has inconsistent switch fields: "
                                f"launched={switch_launched!r}, exited={switch_exited!r}, unit={recorded_unit!r}"
                            )
                        need_switch_verify = False
                        switch_unit = None
                    elif state == "switch_pending":
                        if (
                            switch_launched is not True
                            or switch_exited is not False
                            or not isinstance(recorded_unit, str)
                            or not SWITCH_UNIT_RE.fullmatch(recorded_unit)
                            or not recorded_unit.startswith(f"paseo-promote-{host}-")
                        ):
                            raise ValueError(
                                f"switch_pending pre-activate intent has invalid switch fields: "
                                f"launched={switch_launched!r}, exited={switch_exited!r}, unit={recorded_unit!r}"
                            )
                        switch_unit = recorded_unit
                        need_switch_verify = True
                    elif state == "complete_pending":
                        if (
                            switch_launched is not False
                            or switch_exited is not True
                            or not isinstance(recorded_unit, str)
                            or not SWITCH_UNIT_RE.fullmatch(recorded_unit)
                            or not recorded_unit.startswith(f"paseo-promote-{host}-")
                        ):
                            raise ValueError(
                                f"complete_pending pre-activate intent has invalid switch fields: "
                                f"launched={switch_launched!r}, exited={switch_exited!r}, unit={recorded_unit!r}"
                            )
                        switch_unit = recorded_unit
                        need_switch_verify = False
                    elif state == "reconciliation_incomplete":
                        need_switch_verify = bool(switch_launched or (recorded_unit is not None and not switch_exited))
                        if need_switch_verify:
                            if (
                                not isinstance(recorded_unit, str)
                                or not SWITCH_UNIT_RE.fullmatch(recorded_unit)
                                or not recorded_unit.startswith(f"paseo-promote-{host}-")
                            ):
                                raise ValueError(
                                    f"reconciliation_incomplete intent requires valid switch_unit for {host!r}, "
                                    f"got {recorded_unit!r}"
                                )
                            switch_unit = recorded_unit
                        else:
                            switch_unit = recorded_unit
                    if need_switch_verify:
                        switch_target_run_dir = _validate_target_abs_path(
                            intent.get("switch_target_run_dir"),
                            "switch_target_run_dir",
                        )
                        switch_paseo_home = _validate_target_abs_path(
                            intent.get("switch_paseo_home"),
                            "switch_paseo_home",
                        )

            rollout_id = intent["rollout_id"].strip()
            controller_dir = intent["controller_dir"].strip()
            base_payload = {
                k: v for k, v in intent.items() if k not in ("generation", *mcr._JOURNAL_ENVELOPE_KEYS)
            }
            if state == "local_cleanup_pending":
                rec_action = intent.get("reconciled_action")
                if rec_action not in (
                    "recovered_committed_completion",
                    "completed_failed",
                    "revoked",
                    "preserved_and_revoked",
                    "revoked_unconsumed",
                ):
                    raise ValueError(
                        f"local_cleanup_pending intent has invalid reconciled_action: {rec_action!r}"
                    )
                rec_unit = intent.get("switch_unit")
                if phase == "pre-activate" and not is_legacy_r13 and rec_unit is not None:
                    if (
                        intent.get("switch_launched") is not False
                        or intent.get("switch_exited") is not True
                        or not isinstance(rec_unit, str)
                        or not SWITCH_UNIT_RE.fullmatch(rec_unit)
                        or not rec_unit.startswith(f"paseo-promote-{host}-")
                    ):
                        raise ValueError(
                            f"local_cleanup_pending pre-activate intent has invalid switch fields: "
                            f"launched={intent.get('switch_launched')!r}, "
                            f"exited={intent.get('switch_exited')!r}, unit={rec_unit!r}"
                        )
                checkpoint_swr = intent.get("switch_exit_resolution")
                if checkpoint_swr is not None:
                    if (
                        not isinstance(checkpoint_swr, dict)
                        or not isinstance(checkpoint_swr.get("resolution_id"), str)
                        or not mcr.SWITCH_RESOLUTION_ID_RE.fullmatch(checkpoint_swr["resolution_id"].strip())
                        or not isinstance(checkpoint_swr.get("live_observed_revision"), str)
                        or not REV_HEX_RE.fullmatch(checkpoint_swr["live_observed_revision"])
                    ):
                        raise ValueError(
                            f"local_cleanup_pending intent has invalid switch_exit_resolution: {checkpoint_swr!r}"
                        )
                if resolution_receipt_path is not None:
                    if checkpoint_swr is None or rec_unit is None:
                        raise ValueError(
                            "resolution_receipt_path does not match local_cleanup_pending intent "
                            "without switch_exit_resolution"
                        )
                    verified_cp = _verify_switch_exit_resolution_receipt(
                        resolution_receipt_path=resolution_receipt_path,
                        host=host,
                        rollout_id=rollout_id,
                        grant_id=grant_id,
                        switch_unit=rec_unit,
                        max_age_minutes=resolution_max_age_minutes,
                        now=now,
                        check_freshness=False,
                    )
                    if (
                        verified_cp["resolution_id"].strip() != checkpoint_swr["resolution_id"].strip()
                        or verified_cp["decision_sha256"].strip() != checkpoint_swr.get("decision_sha256")
                        or verified_cp["switch_unit"] != checkpoint_swr.get("switch_unit")
                    ):
                        raise ValueError(
                            "resolution_receipt_path conflicts with local_cleanup_pending checkpoint"
                        )
                require_existing_snapshot = False
                if "local_cleanup_control_state_path" in intent:
                    recorded_cs_raw = intent.get("local_cleanup_control_state_path")
                    if (
                        not isinstance(recorded_cs_raw, str)
                        or not recorded_cs_raw.strip()
                        or not Path(recorded_cs_raw.strip()).is_absolute()
                    ):
                        raise ValueError(
                            "local_cleanup_pending intent missing valid absolute local_cleanup_control_state_path"
                        )
                    recorded_cs = Path(recorded_cs_raw.strip()).resolve()
                    if control_state_path is None:
                        raise ValueError(
                            f"local_cleanup_pending intent requires --control-state {str(recorded_cs)!r}; "
                            "refusing to skip scheduled local cleanup"
                        )
                    if control_state_path.resolve() != recorded_cs:
                        raise ValueError(
                            f"control_state_path {str(control_state_path.resolve())!r} disagrees with "
                            f"local_cleanup_pending target {str(recorded_cs)!r}"
                        )
                    if "local_cleanup_require_existing_snapshot" in intent:
                        recorded_require_existing = intent.get("local_cleanup_require_existing_snapshot")
                        if not isinstance(recorded_require_existing, bool):
                            raise ValueError(
                                "local_cleanup_pending intent has invalid local_cleanup_require_existing_snapshot"
                            )
                        require_existing_snapshot = recorded_require_existing
                        allow_verified_absent = recorded_require_existing
                    else:
                        provenance = _infer_legacy_local_cleanup_provenance(
                            intent_path=intent_path,
                            current_intent=intent,
                            recorded_cs=recorded_cs,
                            is_legacy_r13=is_legacy_r13,
                        )
                        require_existing_snapshot = provenance != "ordinary"
                        allow_verified_absent = provenance != "ordinary"
                    if adopt_r23_local_cleanup_absent:
                        if not allow_verified_absent:
                            raise ValueError(
                                "--adopt-r23-local-cleanup-absent is only valid for unbound legacy R23, "
                                "R23-adopted, or ambiguous legacy bound local_cleanup_pending intents"
                            )
                        return _publish_r23_verified_absent_locked(
                            intent_path=intent_path,
                            base_payload=base_payload,
                            control_state_path=control_state_path,
                            controller_dir=controller_dir,
                            rollout_id=rollout_id,
                            r23_absent_evidence=r23_absent_evidence,
                            now=now,
                        )
                elif adopt_r23_local_cleanup_absent:
                    return _publish_r23_verified_absent_locked(
                        intent_path=intent_path,
                        base_payload=base_payload,
                        control_state_path=control_state_path,
                        controller_dir=controller_dir,
                        rollout_id=rollout_id,
                        r23_absent_evidence=r23_absent_evidence,
                        now=now,
                    )
                else:
                    if not adopt_r23_local_cleanup_target:
                        raise ValueError(
                            "legacy R23 local_cleanup_pending intent lacks local_cleanup_control_state_path; "
                            "confirm the existing snapshot path with --adopt-r23-local-cleanup-target and "
                            "--control-state, or close a verified removed snapshot with "
                            "--adopt-r23-local-cleanup-absent, --control-state, and --r23-absent-evidence"
                        )
                    if control_state_path is None:
                        raise ValueError(
                            "--adopt-r23-local-cleanup-target requires explicit --control-state path"
                        )
                    mcr.verify_detached_snapshot_present_for_r23(
                        control_state_path=control_state_path,
                        rollout_id=rollout_id,
                        authoritative_control_dir=Path(controller_dir),
                    )
                    require_existing_snapshot = True
                return _finalize_reconciled_intent_with_local_cleanup(
                    intent_path=intent_path,
                    payload=base_payload,
                    control_state_path=control_state_path,
                    controller_dir=controller_dir,
                    host=host,
                    rollout_id=rollout_id,
                    ctrl_gen=ctrl_gen,
                    reason=reason.strip(),
                    require_existing_snapshot=require_existing_snapshot,
                    now=now,
                )
            if resolution_receipt_path is not None and not need_switch_verify:
                raise ValueError(
                    "resolution_receipt_path is only valid when reconciling an unresolved pre-activate switch"
                )
            verified_resolution: dict[str, Any] | None = None
            sw_exit_info: dict[str, Any] | None = None
            swr_binding: dict[str, Any] | None = None
            settled_binding: dict[str, Any] | None = None
            if need_switch_verify:
                assert switch_unit is not None
                assert switch_target_run_dir is not None
                assert switch_paseo_home is not None
                if resolution_receipt_path is not None:
                    _validate_manual_verify_revision_cmd(verify_revision_cmd)
                    verified_resolution = _verify_switch_exit_resolution_receipt(
                        resolution_receipt_path=resolution_receipt_path,
                        host=host,
                        rollout_id=rollout_id,
                        grant_id=grant_id,
                        switch_unit=switch_unit,
                        max_age_minutes=resolution_max_age_minutes,
                        now=now,
                        check_freshness=False,
                    )
                    # M1: check committed historical completion read-only BEFORE freshness/revocation checks.
                    hist = _lookup_authoritative_completion(
                        controller_cmd=controller_cmd,
                        controller_dir=controller_dir,
                        host=host,
                        rollout_id=rollout_id,
                        phase=phase,
                        grant_id=grant_id,
                        receipt=verified_resolution,
                        runner=runner,
                    )
                    if hist.get("found") is True:
                        hist_rec = hist.get("record")
                        hist_swr = hist_rec.get("switch_exit_resolution") if isinstance(hist_rec, dict) else None
                        if (
                            hist.get("conflict") is True
                            or hist.get("matched_resolution") is not True
                            or not isinstance(hist_rec, dict)
                            or hist_rec.get("host") != host
                            or hist_rec.get("rollout_id") != rollout_id
                            or hist_rec.get("phase") != phase
                            or hist_rec.get("grant_id") != grant_id
                            or hist_rec.get("outcome") != "failed"
                            or not isinstance(hist_swr, dict)
                            or not isinstance(hist_swr.get("live_observed_revision"), str)
                            or not REV_HEX_RE.fullmatch(hist_swr["live_observed_revision"])
                        ):
                            raise ValueError(
                                f"authoritative historical completion conflicts with switch exit resolution: {hist!r}"
                            )
                        hist_status = hist.get("controller_status")
                        updated_hist: dict[str, Any] = {
                            **base_payload,
                            "reconciled_action": "recovered_committed_completion",
                            "controller_status": hist_status,
                            "reconciled_generation": hist.get("generation"),
                            "controller_generation": ctrl_gen,
                            "switch_launched": False,
                            "switch_exited": True,
                            "switch_unit": switch_unit,
                            "switch_target_ssh": recorded_ssh,
                            "switch_exit_resolution": hist_swr,
                        }
                        if eff_ssh is not None:
                            updated_hist["reconciled_via_ssh"] = eff_ssh
                        if switch_target_run_dir is not None:
                            updated_hist["switch_target_run_dir"] = switch_target_run_dir
                        if switch_paseo_home is not None:
                            updated_hist["switch_paseo_home"] = switch_paseo_home
                        return _finalize_reconciled_intent_with_local_cleanup(
                            intent_path=intent_path,
                            payload=updated_hist,
                            control_state_path=control_state_path,
                            controller_dir=controller_dir,
                            host=host,
                            rollout_id=rollout_id,
                            ctrl_gen=ctrl_gen,
                            reason=reason.strip(),
                            now=now,
                        )
                    _check_switch_exit_resolution_freshness(
                        verified_resolution,
                        max_age_minutes=resolution_max_age_minutes,
                        now=now,
                    )
                    _verify_authoritative_switch_resolution(
                        controller_cmd=controller_cmd,
                        controller_dir=controller_dir,
                        receipt=verified_resolution,
                        max_age_minutes=resolution_max_age_minutes,
                        runner=runner,
                    )
                try:
                    sw_exit_info = _verify_promote_switch_exited(
                        switch_unit=switch_unit,
                        host=host,
                        rollout_id=rollout_id,
                        grant_id=grant_id,
                        switch_target_run_dir=switch_target_run_dir,
                        switch_paseo_home=switch_paseo_home,
                        target_ssh=eff_ssh,
                        runner=runner,
                        hostname_fn=hostname_fn,
                        cgroup_probe=cgroup_probe,
                        allow_cancel_fence=True,
                        operator_resolution=verified_resolution,
                        verify_revision_cmd=verify_revision_cmd,
                    )
                except SwitchStillActiveError as sw_err:
                    try:
                        _revoke_authoritative_controller(
                            controller_cmd=controller_cmd,
                            controller_dir=controller_dir,
                            host=host,
                            reason=reason.strip(),
                            rollout_id=rollout_id,
                            expect_rollout_id=rollout_id,
                            expect_generation=ctrl_gen,
                            runner=runner,
                        )
                    except Exception:
                        pass
                    mcr._write_atomic_journal(intent_path, {
                        **base_payload,
                        "controller_generation": ctrl_gen,
                        "state": "switch_pending",
                        "switch_launched": True,
                        "switch_exited": False,
                        "switch_unit": switch_unit,
                        "switch_target_ssh": recorded_ssh,
                        "switch_target_run_dir": switch_target_run_dir,
                        "switch_paseo_home": switch_paseo_home,
                        "last_fence_error": str(sw_err)[:400],
                        "updated_at": mcr._format_utc(now or mcr._utc_now()),
                    })
                    if control_state_path is not None:
                        try:
                            mcr.revoke_detached_control_state_snapshot(
                                control_state_path=control_state_path,
                                host=host,
                                reason=reason.strip(),
                                rollout_id=rollout_id,
                                now=now,
                            )
                        except Exception:
                            pass
                    raise
                if verified_resolution is not None:
                    assert sw_exit_info is not None
                    live_obs_rev = sw_exit_info.get("live_observed_revision")
                    if not isinstance(live_obs_rev, str) or not REV_HEX_RE.fullmatch(live_obs_rev):
                        raise ValueError(
                            f"missing live_observed_revision after verified switch exit: {sw_exit_info!r}"
                        )
                    swr_binding = {
                        "resolution_id": verified_resolution["resolution_id"],
                        "question_card_id": verified_resolution["question_card_id"],
                        "authorized_by": verified_resolution["authorized_by"],
                        "decision_sha256": verified_resolution["decision_sha256"],
                        "switch_unit": switch_unit,
                        "disposition": verified_resolution["disposition"],
                        "observed_fence_state": verified_resolution["observed_fence_state"],
                        "approved_observed_revision": verified_resolution["evidence"]["observed_revision"],
                        "live_observed_revision": live_obs_rev,
                        "resolution_sha256": verified_resolution["resolution_sha256"],
                    }
                elif sw_exit_info is not None:
                    settled_binding = {
                        "switch_unit": sw_exit_info["switch_unit"],
                        "fence_state": sw_exit_info["fence_state"],
                        "fence_returncode": sw_exit_info.get("fence_returncode"),
                        "load_state": sw_exit_info["load_state"],
                        "active_state": sw_exit_info["active_state"],
                        "sub_state": sw_exit_info["sub_state"],
                        "invocation_id": sw_exit_info.get("invocation_id", ""),
                        "cgroup_status": sw_exit_info.get("cgroup_status", "absent"),
                    }

            auth_errors, rec_meta = _reconcile_authoritative_failure(
                controller_cmd=controller_cmd,
                controller_dir=controller_dir,
                host=host,
                rollout_id=rollout_id,
                phase_name=phase,
                gid=grant_id,
                revoke_gen=ctrl_gen,
                consume_uncertain=consume_uncertain,
                reason=reason.strip(),
                switch_resolution=swr_binding,
                settled_switch_evidence=settled_binding,
                runner=runner,
            )
            if not auth_errors and need_switch_verify:
                switch_launched = False
                switch_exited = True
            updated: dict[str, Any] = {
                **base_payload,
                **rec_meta,
                "controller_generation": ctrl_gen,
                "switch_launched": switch_launched,
                "switch_exited": switch_exited,
                "switch_unit": switch_unit,
                "switch_target_ssh": recorded_ssh,
                "state": "reconciliation_incomplete",
                "updated_at": mcr._format_utc(now or mcr._utc_now()),
            }
            if eff_ssh is not None:
                updated["reconciled_via_ssh"] = eff_ssh
            if switch_target_run_dir is not None:
                updated["switch_target_run_dir"] = switch_target_run_dir
            if switch_paseo_home is not None:
                updated["switch_paseo_home"] = switch_paseo_home
            if swr_binding is not None and not auth_errors:
                updated["switch_exit_resolution"] = swr_binding
            elif auth_errors:
                updated.pop("switch_exit_resolution", None)
            updated.pop("last_fence_error", None)
            if not auth_errors:
                return _finalize_reconciled_intent_with_local_cleanup(
                    intent_path=intent_path,
                    payload=updated,
                    control_state_path=control_state_path,
                    controller_dir=controller_dir,
                    host=host,
                    rollout_id=rollout_id,
                    ctrl_gen=ctrl_gen,
                    reason=reason.strip(),
                    now=now,
                )
            updated["reconciliation_errors"] = list(auth_errors)
            mcr._write_atomic_journal(intent_path, updated)

        local_err: Exception | None = None
        if control_state_path is not None:
            try:
                mcr.revoke_detached_control_state_snapshot(
                    control_state_path=control_state_path,
                    host=host,
                    reason=reason.strip(),
                    rollout_id=rollout_id,
                    detached_only=True,
                    authoritative_control_dir=Path(controller_dir),
                    expect_rollout_id=rollout_id,
                    max_generation=ctrl_gen,
                    revoke_corrupt_only_if_revoked=True,
                    authoritative_status=updated.get("controller_status") or "REVOKED",
                    now=now,
                )
            except Exception as err:
                local_err = err
        parts = list(auth_errors)
        if local_err is not None:
            parts.append(f"local detached snapshot revoke failed: {local_err}")
        raise RuntimeError(f"consume intent reconciliation incomplete for {intent_path}: " + "; ".join(parts))
    finally:
        _close_lock_fd(grant_lock_fd)
        _close_lock_fd(run_lock_fd)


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
) -> tuple[Path, str]:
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
            return out_path, prev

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
        return out_path, prev_sha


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
    proc = _run_with_optional_timeout(
        runner, cmd, label="verify promoted deploy branch SHA", timeout=PRE_PUSH_PREP_TIMEOUT_SECONDS
    )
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
    unit_info: dict[str, str] | None = None,
    expected_race_acceptance: dict[str, Any] | None = None,
    expected_target_spec: dict[str, str] | None = None,
    max_age_minutes: float = DEFAULT_PROMOTE_RECEIPT_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    mcr._validate_positive_finite(max_age_minutes, "promote_receipt_max_age_minutes")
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
    if "pre_promote_invocation_id" not in data or not isinstance(data.get("pre_promote_invocation_id"), str):
        raise ValueError("promote receipt missing pre_promote_invocation_id string")
    if unit_info is not None:
        for req_key in ("raw_flake_uri", "registry_path"):
            if req_key not in data or not isinstance(data.get(req_key), str):
                raise ValueError(f"promote receipt missing required {req_key} string")
        for key in (
            "flake_uri",
            "raw_flake_uri",
            "registry_path",
            "flake_dir",
            "expected_flake_lock_path",
            "exec_scripts",
        ):
            if data.get(key) != unit_info[key]:
                raise ValueError(
                    f"promote receipt {key} {data.get(key)!r} != fresh unit {unit_info[key]!r}"
                )
    if expected_race_acceptance is not None:
        if data.get("mutable_branch_race_acceptance") != expected_race_acceptance:
            raise ValueError("promote receipt mutable_branch_race_acceptance disagrees with approval receipt")
    if expected_target_spec is not None:
        rec_binding = data.get("target_binding")
        if not isinstance(rec_binding, dict):
            raise ValueError("promote receipt missing required target_binding for pinned target")
        for key in (
            "flake_lock_path",
            "paseo_nix_rev",
            "paseo_nix_nar_hash",
            "evaluated_paseo_package_out_path",
            "evaluated_paseo_package_drv",
            "evaluated_paseo_src_url",
            "evaluated_paseo_src_sri",
            "evaluated_toplevel_ci_run",
        ):
            if rec_binding.get(key) != expected_target_spec[key]:
                raise ValueError(
                    f"promote receipt target_binding.{key} {rec_binding.get(key)!r} != pinned {expected_target_spec[key]!r}"
                )
    recorded_at = mcr._parse_utc(data.get("recorded_at"), "promote receipt recorded_at")
    current = (now or mcr._utc_now()).astimezone(dt.timezone.utc)
    age_s = (current - recorded_at).total_seconds()
    if age_s < -MAX_FUTURE_SKEW_SECONDS:
        raise ValueError(f"promote receipt timestamp is in the future: {data.get('recorded_at')!r}")
    if age_s > max_age_minutes * 60.0:
        raise ValueError(
            f"promote receipt expired: age {age_s / 60.0:.2f}m exceeds {max_age_minutes:g}m; "
            "reconcile/revert the promoted branch before activating"
        )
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


def _normalize_quiet_override_id(raw: str | None) -> str | None:
    if raw is None or not str(raw).strip():
        return None
    try:
        return str(uuid.UUID(str(raw).strip()))
    except ValueError as exc:
        raise ValueError(f"--quiet-operator-message-id must be a valid UUID, got {raw!r}") from exc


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
    target_run_dir: Path | None = None,
    target_kit_dir: Path | None = None,
    read_remote_url: str | None = None,
    promote_receipt_path: Path | None = None,
    promote_receipt_max_age_minutes: float = DEFAULT_PROMOTE_RECEIPT_MAX_AGE_MINUTES,
    quiet_operator_message_id: str | None = None,
    upgrade_cmd: str = DEFAULT_PINNED_UPGRADE_CMD,
    upgrade_unit_inspect_cmd: str = "systemctl cat nixos-upgrade.service",
    timer_state_cmd: str = DEFAULT_TIMER_STATE_CMD,
    service_state_cmd: str = DEFAULT_SERVICE_STATE_CMD,
    post_service_state_cmd: str = DEFAULT_POST_SERVICE_STATE_CMD,
    list_jobs_cmd: str = "systemctl list-jobs --no-legend",
    host_timezone_cmd: str = DEFAULT_HOST_TIMEZONE_CMD,
    target_clock_cmd: str = DEFAULT_TARGET_CLOCK_CMD,
    paseo_service_info_cmd: str = DEFAULT_PASEO_SERVICE_INFO_CMD,
    min_timer_margin_seconds: float = DEFAULT_MIN_TIMER_MARGIN_SECONDS,
    verify_revision_cmd: str = "nixos-version --configuration-revision",
    apply: bool = False,
    control_max_age_minutes: float = mcr.DEFAULT_CONTROL_MAX_AGE_MINUTES,
    approval_max_age_minutes: float = DEFAULT_APPROVAL_MAX_AGE_MINUTES,
    python_bin: str = sys.executable,
    target_python_bin: str | None = None,
    nix_eval_cmd: str | None = None,
    runner=_run_cmd,
    hostname_fn: Callable[[], str] = socket.gethostname,
    script_reader: Callable[[str], str] | None = None,
    effective_registry_probe: Callable[[dict[str, Any]], dict[str, str]] | None = None,
    dropin_reader: Callable[[str], str] = _default_dropin_reader,
    upgrade_hold_path: str = UPGRADE_HOLD_PATH,
    hold_dropin_path: str = HOLD_DROPIN_PATH,
    path_exists_fn: Callable[[str], bool] | None = None,
    stat_fn: Callable[[str], Any] | None = None,
    local_clock: Callable[[], dt.datetime] | None = None,
    cgroup_probe: Callable[[str], dict[str, Any]] | None = None,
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
    if mode in ("full", "coordinated", "promote-only") and (deploy_repo is None or not deploy_repo.is_dir()):
        raise ValueError(f"--deploy-repo is required for mode {mode!r}")
    if mode == "coordinated" and not target_ssh:
        raise ValueError("--target-ssh is required for mode 'coordinated'")
    use_ssh = mode in ("coordinated", "promote-only") and bool(target_ssh)
    if use_ssh and (target_run_dir is None or target_kit_dir is None):
        raise ValueError("--target-run-dir and --target-kit-dir are required when --target-ssh is set")
    if not controller_cmd.strip() or not controller_dir.strip():
        raise ValueError("--controller-cmd and --controller-dir are required for authoritative controller checks")
    mcr._validate_positive_finite(min_timer_margin_seconds, "min_timer_margin_seconds")
    mcr._validate_positive_finite(promote_receipt_max_age_minutes, "promote_receipt_max_age_minutes")
    if promote_receipt_max_age_minutes * 60.0 > min_timer_margin_seconds / 4.0:
        raise ValueError(
            f"promote_receipt_max_age_minutes ({promote_receipt_max_age_minutes:g}m) must be <= "
            f"one quarter of min_timer_margin_seconds ({min_timer_margin_seconds / 240.0:.2f}m)"
        )
    if mode in ("full", "coordinated", "activate-only"):
        _parse_approved_switch_prefix(upgrade_cmd)
    quiet_override_uuid = _normalize_quiet_override_id(quiet_operator_message_id)

    # Gate 1: Explicit scope/receipt contract; require mandatory pins.json.sha256 before any mutation (M4)
    raw_pins, raw_pins_sha = mcr.load_pins(pins_file, require_sidecar=True)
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
    if raw_pins_sha != admitted_pins_sha:
        raise RuntimeError(
            f"pins_file changed during admission ({raw_pins_sha} != {admitted_pins_sha})"
        )
    admitted_scope = admission["rollout_scope"]
    admitted_manifest_sha = admission["kit_manifest_sha256"]
    admitted_manifest_files = admission["kit_manifest_files"]
    # Stage canonical verified pins snapshot + sidecar in run_dir for target mirror & post-switch verification (M2/M4).
    pins_snapshot_path = run_dir / "pins.json"
    pins_snapshot_sidecar = run_dir / "pins.json.sha256"
    pins_bytes_admitted = mcr._read_regular_bytes(pins_file, "pins file")
    if hashlib.sha256(pins_bytes_admitted).hexdigest() != admitted_pins_sha:
        raise RuntimeError("pins_file changed after admission; refusing to snapshot stale pins")
    if pins_snapshot_path.resolve() != pins_file.resolve():
        mcr._atomic_write_0600(pins_snapshot_path, pins_bytes_admitted)
    mcr._atomic_write_0600(
        pins_snapshot_sidecar,
        f"{admitted_pins_sha}  pins.json\n".encode("utf-8"),
    )
    expected_remote_url = _expected_remote_url_from_pins_obj(admitted_pins, host)
    eff_read_remote_url = expected_remote_url
    if read_remote_url is not None and read_remote_url.strip():
        eff_read_remote_url = read_remote_url.strip()
        if _canonical_repo_identity(eff_read_remote_url) != _canonical_repo_identity(expected_remote_url):
            raise ValueError(
                f"--read-remote-url {eff_read_remote_url!r} does not match approved repo {expected_remote_url!r}"
            )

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

    eff_target_ssh = target_ssh if use_ssh else None
    eff_script_reader = (
        script_reader
        if script_reader is not None
        else (_make_remote_script_reader(eff_target_ssh, runner) if eff_target_ssh else _default_script_reader)
    )
    eff_stat_fn = (
        stat_fn
        if stat_fn is not None
        else (_make_remote_stat_fn(eff_target_ssh, runner) if eff_target_ssh else os.lstat)
    )
    eff_unit_cmd = _wrap_ssh_cmd(eff_target_ssh, upgrade_unit_inspect_cmd)
    eff_svc_cmd = _wrap_ssh_cmd(eff_target_ssh, service_state_cmd)
    eff_post_svc_cmd = _wrap_ssh_cmd(eff_target_ssh, post_service_state_cmd)
    eff_jobs_cmd = _wrap_ssh_cmd(eff_target_ssh, list_jobs_cmd)
    eff_timer_cmd = _wrap_ssh_cmd(eff_target_ssh, timer_state_cmd)
    eff_tz_cmd = _wrap_ssh_cmd(eff_target_ssh, host_timezone_cmd)
    eff_clock_cmd = _wrap_ssh_cmd(eff_target_ssh, target_clock_cmd)
    eff_rev_cmd = _wrap_ssh_cmd(eff_target_ssh, verify_revision_cmd)
    eff_upgrade_cmd = _wrap_ssh_cmd(eff_target_ssh, upgrade_cmd)

    # Gate 3: Target host identity (remote over SSH whenever --target-ssh is used, else local)
    if eff_target_ssh:
        observed_server_id = _verify_remote_host_identity(
            host=host,
            target_ssh=eff_target_ssh,
            paseo_cli=paseo_cli,
            paseo_home=paseo_home,
            paseo_service_info_cmd=paseo_service_info_cmd,
            runner=runner,
        )
        assert target_kit_dir is not None
        _verify_remote_kit_manifest(
            target_ssh=eff_target_ssh,
            target_kit_dir=target_kit_dir,
            expected_manifest_sha256=admitted_manifest_sha,
            expected_files=admitted_manifest_files,
            runner=runner,
        )
    else:
        observed_server_id = _verify_local_host_identity(
            host=host,
            paseo_cli=paseo_cli,
            paseo_home=paseo_home,
            runner=runner,
            hostname_fn=hostname_fn,
        )

    # Gate 4: Inspect stock NixOS unit ExecStart store script --flake target BEFORE lockfile check
    unit_info = _verify_upgrade_unit_target(
        host=host,
        deploy_remote_url=expected_remote_url,
        deploy_branch=deploy_branch,
        upgrade_unit_inspect_cmd=eff_unit_cmd,
        runner=runner,
        script_reader=eff_script_reader,
        target_ssh=eff_target_ssh,
        upgrade_cmd=upgrade_cmd if mode in ("full", "coordinated", "activate-only") else DEFAULT_PINNED_UPGRADE_CMD,
        effective_registry_probe=effective_registry_probe,
    )
    switch_argv, pinned_flake_uri = _build_approved_switch_argv(
        upgrade_cmd=upgrade_cmd if mode in ("full", "coordinated", "activate-only") else DEFAULT_PINNED_UPGRADE_CMD,
        host=host,
        deploy_remote_url=expected_remote_url,
        deploy_branch=deploy_branch,
        target_sha=target_sha,
        unit_info=unit_info,
    )

    eff_promote_receipt = promote_receipt_path or (run_dir / "promote-receipt.json")
    observed_remote_url = expected_remote_url
    target_binding: dict[str, str] | None = None
    promote_rec: dict[str, Any] | None = None

    # Gate 5: Commit, root-input flake.lock + ?dir= + flake.nix binding, and push URL OR promote receipt
    if mode in ("full", "coordinated", "promote-only"):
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
            unit_info=unit_info,
            runner=runner,
            repo_root=repo_root if repo_root is not None else Path(__file__).resolve().parents[2],
            target_ssh=eff_target_ssh,
            nix_eval_cmd=nix_eval_cmd,
        )
    else:
        targets_map = admitted_pins.get("linux_deploy_targets")
        expected_target_spec = targets_map.get(host) if isinstance(targets_map, dict) else None
        promote_rec = _verify_promote_receipt(
            receipt_path=eff_promote_receipt,
            host=host,
            rollout_id=admission["rollout_id"],
            deploy_remote_url=expected_remote_url,
            deploy_branch=deploy_branch,
            target_sha=target_sha,
            pins_sha256=admitted_pins_sha,
            unit_info=unit_info,
            expected_race_acceptance=approval["mutable_branch_race_acceptance"],
            expected_target_spec=expected_target_spec,
            max_age_minutes=promote_receipt_max_age_minutes,
            now=now,
        )
        target_binding = promote_rec.get("target_binding") if isinstance(promote_rec.get("target_binding"), dict) else None
        _verify_remote_deploy_sha(
            deploy_repo=deploy_repo,
            push_url=eff_read_remote_url,
            deploy_branch=deploy_branch,
            expected_sha=target_sha,
            runner=runner,
        )

    # Gate 6: Strict #1935 collision guard + target UTC clock + next-elapse margin + host-TZ 02:30-05:30 guard + race deadline
    collision_info = _verify_no_upgrade_collision(
        service_state_cmd=eff_svc_cmd,
        list_jobs_cmd=eff_jobs_cmd,
        timer_state_cmd=eff_timer_cmd,
        host_timezone_cmd=eff_tz_cmd,
        target_clock_cmd=eff_clock_cmd,
        min_timer_margin_seconds=min_timer_margin_seconds,
        runner=runner,
        upgrade_hold_path=upgrade_hold_path,
        hold_dropin_path=hold_dropin_path,
        path_exists_fn=path_exists_fn,
        stat_fn=eff_stat_fn,
        local_clock=local_clock,
        now_utc=now,
    )
    _verify_race_acceptance_window(
        approval["mutable_branch_race_acceptance"],
        collision_info,
        min_timer_margin_seconds,
    )
    if promote_rec is not None and collision_info["service_invocation_id"] != promote_rec["pre_promote_invocation_id"]:
        raise RuntimeError(
            f"unexpected_activation: nixos-upgrade.service InvocationID changed since promote-only "
            f"(before={promote_rec['pre_promote_invocation_id']!r}, now={collision_info['service_invocation_id']!r})"
        )

    # Gate 7: Fresh quiet-gate check ON the target host BEFORE acquiring/consuming any grant
    eff_target_run = target_run_dir if eff_target_ssh and target_run_dir is not None else run_dir
    eff_target_kit = target_kit_dir if eff_target_ssh and target_kit_dir is not None else HERE
    eff_target_py = target_python_bin or ("python3" if eff_target_ssh else python_bin)
    quiet_rel = "scripts/rollout/fork10_quiet_gate.py"
    ready_rel = "scripts/rollout/fork10_wait_ready.py"
    quiet_sha = admitted_manifest_files.get(quiet_rel)
    ready_sha = admitted_manifest_files.get(ready_rel)
    if not quiet_sha or not ready_sha:
        raise ValueError(f"admission kit manifest missing helper digests for {quiet_rel!r} / {ready_rel!r}")
    quiet_args = [
        "--run-dir", str(eff_target_run),
        "--paseo-home", str(paseo_home),
        "--paseo-cli", str(paseo_cli),
        "--check",
    ]
    if quiet_override_uuid is not None:
        quiet_args.extend(["--operator-message-id", quiet_override_uuid])
    quiet_inner = _build_pinned_python_helper_argv(
        eff_target_py,
        eff_target_kit / "fork10_quiet_gate.py",
        quiet_sha,
        quiet_args,
    )
    quiet_argv = (
        shlex.split(_wrap_ssh_cmd(eff_target_ssh, shlex.join(quiet_inner)))
        if eff_target_ssh
        else quiet_inner
    )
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
    intent_path = run_dir / "promote-intent.json"
    pre_promote_sha_path: Path | None = None
    target_pre_promote_sha_path: str | None = None
    target_pins_snapshot_path: str | None = None
    target_readiness_before_path: str | None = None
    target_readiness_after_path: str | None = None
    pre_promote_consumed: dict[str, Any] | None = None
    pre_activate_consumed: dict[str, Any] | None = None
    verified_sha: str | None = None
    activated_rev: str | None = None
    post_svc_info: dict[str, Any] | None = None
    active_in_flight: tuple[str, str, int] | None = None
    consume_uncertain = False
    current_intent_created = False
    authoritative_generation: int = admission["control_generation"]
    consume_intent_files: dict[str, str] = {}
    run_lock_fd: int | None = None
    grant_lock_fd: int | None = None
    active_switch_unit: str | None = None
    active_switch_exited = False
    race_acc = approval["mutable_branch_race_acceptance"]

    def _release_grant_lock() -> None:
        nonlocal grant_lock_fd
        fd = grant_lock_fd
        grant_lock_fd = None
        _close_lock_fd(fd)

    def _write_consume_intent_locked(
        phase: str,
        *,
        state: str,
        grant_id: str,
        controller_generation: int,
        consume_uncertain_flag: bool,
        switch_launched: bool = False,
        switch_exited: bool = False,
        switch_unit: str | None = None,
        **extra: Any,
    ) -> Path:
        path = _consume_intent_path(run_dir, phase, grant_id)
        payload = {
            "schema": 1,
            "state": state,
            "host": host,
            "rollout_id": admission["rollout_id"],
            "phase": phase,
            "grant_id": grant_id,
            "controller_generation": controller_generation,
            "consume_uncertain": consume_uncertain_flag,
            "switch_launched": switch_launched,
            "switch_exited": switch_exited,
            "switch_unit": switch_unit,
            "switch_target_ssh": eff_target_ssh if phase == "pre-activate" else None,
            "switch_target_run_dir": str(eff_target_run) if phase == "pre-activate" else None,
            "switch_paseo_home": str(paseo_home) if phase == "pre-activate" else None,
            "expected_server_id": HOST_DEPLOY_CONTRACTS[host]["expected_server_id"],
            "target_sha": target_sha,
            "pins_sha256": admitted_pins_sha,
            "rollout_scope": admitted_scope,
            "controller_dir": controller_dir,
            "deploy_branch": deploy_branch,
            "updated_at": mcr._format_utc(now or mcr._utc_now()),
            **extra,
        }
        mcr._write_atomic_journal(path, payload)
        consume_intent_files[phase] = str(path)
        return path

    def _write_consume_intent(
        phase: str,
        *,
        state: str,
        grant_id: str,
        controller_generation: int,
        consume_uncertain_flag: bool,
        switch_launched: bool = False,
        switch_exited: bool = False,
        switch_unit: str | None = None,
        **extra: Any,
    ) -> Path:
        with _consume_intent_lock(run_dir):
            return _write_consume_intent_locked(
                phase,
                state=state,
                grant_id=grant_id,
                controller_generation=controller_generation,
                consume_uncertain_flag=consume_uncertain_flag,
                switch_launched=switch_launched,
                switch_exited=switch_exited,
                switch_unit=switch_unit,
                **extra,
            )

    def _on_before_consume(phase: str, grant_id: str, grant_gen: int | None) -> None:
        nonlocal active_in_flight, consume_uncertain, authoritative_generation, current_intent_created, grant_lock_fd
        eff_gen = grant_gen if grant_gen is not None else authoritative_generation
        try:
            new_fd = _acquire_promote_grant_lock(run_dir, phase, grant_id)
        except BlockingIOError as exc:
            raise ExistingConsumeIntentError(
                f"refusing to reuse grant {grant_id!r} for phase {phase!r}: "
                "another launcher or replay holds the per-grant lock"
            ) from exc
        path = _consume_intent_path(run_dir, phase, grant_id)
        gen_dir = path.parent / f".{path.name}.generations"
        try:
            with _consume_intent_lock(run_dir):
                if path.exists() or path.is_symlink() or gen_dir.exists() or gen_dir.is_symlink():
                    existing_state = "unreadable"
                    try:
                        existing_rec = mcr._read_atomic_journal(path, "existing consume intent")
                        existing_state = repr(existing_rec.get("state"))
                    except Exception:
                        pass
                    raise ExistingConsumeIntentError(
                        f"refusing to reuse grant {grant_id!r} for phase {phase!r}: "
                        f"existing consume intent {path} (state={existing_state}) "
                        "must be preserved and reconciled before reusing this grant"
                    )
                authoritative_generation = eff_gen
                _write_consume_intent_locked(
                    phase,
                    state="consume_pending",
                    grant_id=grant_id,
                    controller_generation=eff_gen,
                    consume_uncertain_flag=True,
                )
        except BaseException:
            _close_lock_fd(new_fd)
            raise
        grant_lock_fd = new_fd
        active_in_flight = (phase, grant_id, eff_gen)
        consume_uncertain = True
        current_intent_created = True

    def _write_promote_intent(phase: str, **extra: Any) -> None:
        payload = {
            "schema": 1,
            "phase": phase,
            "host": host,
            "rollout_id": admission["rollout_id"],
            "deploy_branch": deploy_branch,
            "target_sha": target_sha,
            "pinned_flake_uri": pinned_flake_uri,
            "recovery_owner": race_acc["recovery_owner"],
            "recovery_deadline_utc": race_acc["recovery_deadline_utc"],
            "updated_at": mcr._format_utc(now or mcr._utc_now()),
            **extra,
        }
        mcr._write_json_with_sidecar(intent_path, payload)
        if eff_target_ssh:
            intent_sidecar = intent_path.with_name(intent_path.name + ".sha256")
            _write_remote_file_0600(
                eff_target_ssh,
                str(eff_target_run / intent_path.name),
                intent_path.read_bytes(),
                runner,
                label="mirror remote promote-intent.json",
                timeout=PRE_PUSH_PREP_TIMEOUT_SECONDS,
            )
            _write_remote_file_0600(
                eff_target_ssh,
                str(eff_target_run / intent_sidecar.name),
                intent_sidecar.read_bytes(),
                runner,
                label="mirror remote promote-intent.json.sha256",
                timeout=PRE_PUSH_PREP_TIMEOUT_SECONDS,
            )
    run_lock_fd = _acquire_promote_run_lock(run_dir, exclusive=False)
    try:
        if mode in ("full", "coordinated", "promote-only"):
            assert deploy_repo is not None
            pre_promote_sha_path, prev_sha = _record_pre_promote_deploy_sha(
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
            if eff_target_ssh:
                pre_sha_sidecar = pre_promote_sha_path.with_name(pre_promote_sha_path.name + ".sha256")
                target_pre_promote_sha_path = str(eff_target_run / "pre-promote-deploy-sha.json")
                _write_remote_file_0600(
                    eff_target_ssh,
                    target_pre_promote_sha_path,
                    pre_promote_sha_path.read_bytes(),
                    runner,
                    label="mirror remote pre-promote-deploy-sha.json",
                )
                _write_remote_file_0600(
                    eff_target_ssh,
                    target_pre_promote_sha_path + ".sha256",
                    pre_sha_sidecar.read_bytes(),
                    runner,
                    label="mirror remote pre-promote-deploy-sha.json.sha256",
                )
            # Re-verify collision + margin at exact pre-promote boundary
            collision_info = _verify_no_upgrade_collision(
                service_state_cmd=eff_svc_cmd,
                list_jobs_cmd=eff_jobs_cmd,
                timer_state_cmd=eff_timer_cmd,
                host_timezone_cmd=eff_tz_cmd,
                target_clock_cmd=eff_clock_cmd,
                min_timer_margin_seconds=min_timer_margin_seconds,
                runner=runner,
                upgrade_hold_path=upgrade_hold_path,
                hold_dropin_path=hold_dropin_path,
                path_exists_fn=path_exists_fn,
                stat_fn=eff_stat_fn,
                local_clock=local_clock,
                now_utc=now,
            )
            _verify_race_acceptance_window(
                approval["mutable_branch_race_acceptance"],
                collision_info,
                min_timer_margin_seconds,
            )
            t_ctrl = time.monotonic()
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
                default_generation=authoritative_generation,
                on_before_consume=_on_before_consume,
                now=now,
            )
            consume_uncertain = False
            current_intent_created = False
            authoritative_generation = pre_promote_consumed["generation"]
            active_in_flight = ("pre-promote", pre_promote_consumed["grant_id"], pre_promote_consumed["generation"])
            _write_consume_intent(
                "pre-promote",
                state="consumed",
                grant_id=pre_promote_consumed["grant_id"],
                controller_generation=pre_promote_consumed["generation"],
                consume_uncertain_flag=False,
            )
            if (time.monotonic() - t_ctrl) > DEFAULT_MAX_CONTROLLER_ROUNDTRIP_SECONDS:
                raise RuntimeError("controller round-trip exceeded 60s before deploy push")
            # Fresh live target re-probe right before push (never trust cached timer timestamp alone).
            pre_push_inv = collision_info["service_invocation_id"]
            collision_info = _verify_no_upgrade_collision(
                service_state_cmd=eff_svc_cmd,
                list_jobs_cmd=eff_jobs_cmd,
                timer_state_cmd=eff_timer_cmd,
                host_timezone_cmd=eff_tz_cmd,
                target_clock_cmd=eff_clock_cmd,
                min_timer_margin_seconds=min_timer_margin_seconds,
                runner=runner,
                upgrade_hold_path=upgrade_hold_path,
                hold_dropin_path=hold_dropin_path,
                path_exists_fn=path_exists_fn,
                stat_fn=eff_stat_fn,
                local_clock=local_clock,
                now_utc=now,
            )
            _verify_race_acceptance_window(
                approval["mutable_branch_race_acceptance"],
                collision_info,
                min_timer_margin_seconds,
            )
            if collision_info["service_invocation_id"] != pre_push_inv:
                raise RuntimeError("unexpected_activation: nixos-upgrade.service InvocationID changed during pre-promote grant")
            # Enforce fast-forward ancestry and write-ahead intent with bounded prep timeouts (M1).
            _run_with_optional_timeout(
                runner,
                ["git", "-C", str(deploy_repo), "merge-base", "--is-ancestor", prev_sha, target_sha],
                label="verify fast-forward ancestry from previous_deploy_sha",
                timeout=PRE_PUSH_PREP_TIMEOUT_SECONDS,
            )
            _write_promote_intent("push_pending", previous_deploy_sha=prev_sha)
            # Re-check target clock, timer, service, and remaining budget IMMEDIATELY before push (M1).
            collision_info = _verify_no_upgrade_collision(
                service_state_cmd=eff_svc_cmd,
                list_jobs_cmd=eff_jobs_cmd,
                timer_state_cmd=eff_timer_cmd,
                host_timezone_cmd=eff_tz_cmd,
                target_clock_cmd=eff_clock_cmd,
                min_timer_margin_seconds=min_timer_margin_seconds,
                runner=runner,
                upgrade_hold_path=upgrade_hold_path,
                hold_dropin_path=hold_dropin_path,
                path_exists_fn=path_exists_fn,
                stat_fn=eff_stat_fn,
                local_clock=local_clock,
                now_utc=now,
            )
            _verify_race_acceptance_window(
                approval["mutable_branch_race_acceptance"],
                collision_info,
                min_timer_margin_seconds,
            )
            if collision_info["service_invocation_id"] != pre_push_inv:
                raise RuntimeError("unexpected_activation: nixos-upgrade.service InvocationID changed during pre-push preparation")
            deadline_utc = mcr._parse_utc(
                race_acc["recovery_deadline_utc"],
                "mutable_branch_race_acceptance.recovery_deadline_utc",
            )
            pre_push_utc = mcr._parse_utc(collision_info["target_utc"], "target_utc")
            remaining_before_push = (deadline_utc - pre_push_utc).total_seconds()
            push_budget = int(min(GIT_PUSH_TIMEOUT_SECONDS, remaining_before_push - PRE_PUSH_RECOVERY_RESERVE_SECONDS))
            if push_budget < MIN_GIT_PUSH_BUDGET_SECONDS:
                raise RuntimeError(
                    f"insufficient pre-push deadline budget after intent preparation: "
                    f"remaining={remaining_before_push:.0f}s, reserve={PRE_PUSH_RECOVERY_RESERVE_SECONDS:.0f}s, "
                    f"push_budget={push_budget}s (< {MIN_GIT_PUSH_BUDGET_SECONDS}s)"
                )
            push_argv = [
                "git", "-C", str(deploy_repo), "push",
                f"--force-with-lease=refs/heads/{deploy_branch}:{prev_sha}",
                observed_remote_url,
                f"{target_sha}:refs/heads/{deploy_branch}",
            ]
            try:
                _run_with_optional_timeout(
                    runner, push_argv, label="deploy branch promotion push", timeout=push_budget
                )
            except BaseException as push_exc:
                _write_promote_intent(
                    "ambiguous_push",
                    previous_deploy_sha=prev_sha,
                    error=str(push_exc)[:400],
                    recovery_action=f"verify remote {deploy_branch} via git ls-remote; revert to {prev_sha} if pushed",
                )
                raise
            verified_sha = _verify_remote_deploy_sha(
                deploy_repo=deploy_repo,
                push_url=observed_remote_url,
                deploy_branch=deploy_branch,
                expected_sha=target_sha,
                runner=runner,
            )
            post_push_clock = _run_with_optional_timeout(
                runner,
                shlex.split(eff_clock_cmd),
                label="read target UTC clock (post-push)",
                timeout=PRE_PUSH_PREP_TIMEOUT_SECONDS,
            )
            post_push_utc = _parse_target_clock_epoch(post_push_clock.stdout or "")
            if post_push_utc > deadline_utc:
                _write_promote_intent(
                    "deadline_exceeded",
                    previous_deploy_sha=prev_sha,
                    verified_remote_sha=verified_sha,
                    post_push_target_utc=mcr._format_utc(post_push_utc),
                    recovery_action=(
                        f"owner {race_acc['recovery_owner']} must verify or revert {deploy_branch} "
                        f"to {prev_sha} before NextElapseUSecRealtime"
                    ),
                )
                raise RuntimeError(
                    f"deploy branch {deploy_branch} pushed at {mcr._format_utc(post_push_utc)}, "
                    f"past recovery_deadline_utc {mcr._format_utc(deadline_utc)}; "
                    f"owner {race_acc['recovery_owner']} must revert to {prev_sha} or reconcile"
                )
            _write_promote_intent(
                "pushed",
                previous_deploy_sha=prev_sha,
                verified_remote_sha=verified_sha,
                post_push_target_utc=mcr._format_utc(post_push_utc),
            )
            if eff_target_ssh:
                pins_bytes = mcr._read_regular_bytes(pins_snapshot_path, "canonical pins snapshot")
                pins_snap_sha = hashlib.sha256(pins_bytes).hexdigest()
                mcr._verify_mandatory_sidecar(pins_snapshot_path, pins_snap_sha, "canonical pins snapshot")
                if pins_snap_sha != admitted_pins_sha:
                    raise RuntimeError("canonical pins snapshot changed after admission; refusing to mirror stale pins to target")
                pins_sidecar_bytes = f"{admitted_pins_sha}  pins.json\n".encode("utf-8")
                target_pins_snapshot_path = str(eff_target_run / "pins.json")
                _write_remote_file_0600(
                    eff_target_ssh,
                    target_pins_snapshot_path,
                    pins_bytes,
                    runner,
                    label="mirror remote pins.json",
                )
                _write_remote_file_0600(
                    eff_target_ssh,
                    target_pins_snapshot_path + ".sha256",
                    pins_sidecar_bytes,
                    runner,
                    label="mirror remote pins.json.sha256",
                )
            _write_consume_intent(
                "pre-promote",
                state="complete_pending",
                grant_id=pre_promote_consumed["grant_id"],
                controller_generation=pre_promote_consumed["generation"],
                consume_uncertain_flag=False,
                expected_outcome="succeeded",
                observed_revision=verified_sha,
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
                rollout_id=admission["rollout_id"],
                runner=runner,
            )
            active_in_flight = None
            current_intent_created = False
            _write_consume_intent(
                "pre-promote",
                state="completed",
                grant_id=pre_promote_consumed["grant_id"],
                controller_generation=pre_promote_consumed["generation"],
                consume_uncertain_flag=False,
                outcome="succeeded",
                observed_revision=verified_sha,
            )
            _release_grant_lock()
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
                    "flake_uri": unit_info["flake_uri"],
                    "raw_flake_uri": unit_info["raw_flake_uri"],
                    "registry_path": unit_info["registry_path"],
                    "flake_dir": unit_info["flake_dir"],
                    "expected_flake_lock_path": unit_info["expected_flake_lock_path"],
                    "exec_scripts": unit_info["exec_scripts"],
                    "target_binding": target_binding,
                    "mutable_branch_race_acceptance": approval["mutable_branch_race_acceptance"],
                    "pre_promote_grant_id": pre_promote_consumed["grant_id"],
                    "pre_promote_deploy_sha_file": str(pre_promote_sha_path),
                    "pre_promote_invocation_id": collision_info["service_invocation_id"],
                    "target_epoch_utc": collision_info["target_epoch_utc"],
                    "next_elapse_utc": collision_info["next_elapse_utc"],
                    "quiet_operator_message_id": quiet_override_uuid,
                    "recorded_at": mcr._format_utc(now or mcr._utc_now()),
                }
                mcr._write_json_with_sidecar(eff_promote_receipt, receipt_obj)
                if eff_target_ssh:
                    rec_sidecar = eff_promote_receipt.with_name(eff_promote_receipt.name + ".sha256")
                    _write_remote_file_0600(
                        eff_target_ssh,
                        str(eff_target_run / eff_promote_receipt.name),
                        eff_promote_receipt.read_bytes(),
                        runner,
                        label="mirror remote promote-receipt.json",
                    )
                    _write_remote_file_0600(
                        eff_target_ssh,
                        str(eff_target_run / rec_sidecar.name),
                        rec_sidecar.read_bytes(),
                        runner,
                        label="mirror remote promote-receipt.json.sha256",
                    )
                return {
                    **receipt_obj,
                    "mode": "promote-only",
                    "promote_receipt": str(eff_promote_receipt),
                    "target_pre_promote_deploy_sha_file": target_pre_promote_sha_path,
                    "consume_intent_files": dict(consume_intent_files),
                }

        # Step B: Pre-activation checks ALL complete BEFORE acquiring/consuming pre-activate grant
        if eff_target_ssh:
            _verify_remote_host_identity(
                host=host,
                target_ssh=eff_target_ssh,
                paseo_cli=paseo_cli,
                paseo_home=paseo_home,
                paseo_service_info_cmd=paseo_service_info_cmd,
                runner=runner,
            )
        else:
            _verify_local_host_identity(
                host=host,
                paseo_cli=paseo_cli,
                paseo_home=paseo_home,
                runner=runner,
                hostname_fn=hostname_fn,
            )
        unit_info_after = _verify_upgrade_unit_target(
            host=host,
            deploy_remote_url=expected_remote_url,
            deploy_branch=deploy_branch,
            upgrade_unit_inspect_cmd=eff_unit_cmd,
            runner=runner,
            script_reader=eff_script_reader,
            target_ssh=eff_target_ssh,
            upgrade_cmd=upgrade_cmd if mode in ("full", "coordinated", "activate-only") else DEFAULT_PINNED_UPGRADE_CMD,
            effective_registry_probe=effective_registry_probe,
        )
        if unit_info_after != unit_info:
            raise RuntimeError(
                f"nixos-upgrade unit binding changed before activation "
                f"(before={unit_info!r}, after={unit_info_after!r})"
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
            target_clock_cmd=eff_clock_cmd,
            min_timer_margin_seconds=min_timer_margin_seconds,
            runner=runner,
            upgrade_hold_path=upgrade_hold_path,
            hold_dropin_path=hold_dropin_path,
            path_exists_fn=path_exists_fn,
            stat_fn=eff_stat_fn,
            local_clock=local_clock,
            now_utc=now,
        )
        _verify_race_acceptance_window(
            approval["mutable_branch_race_acceptance"],
            collision_info,
            min_timer_margin_seconds,
        )
        runner(quiet_argv, label="fork10_quiet_gate --check (pre-upgrade)")
        cap_inner = _build_pinned_python_helper_argv(
            eff_target_py,
            eff_target_kit / "fork10_wait_ready.py",
            ready_sha,
            ["--paseo-home", str(paseo_home), "--capture"],
        )
        cap_argv = (
            shlex.split(_wrap_ssh_cmd(eff_target_ssh, shlex.join(cap_inner)))
            if eff_target_ssh
            else cap_inner
        )
        cap_proc = runner(cap_argv, label="fork10_wait_ready --capture")
        cap_bytes = (cap_proc.stdout or "").encode("utf-8")
        mcr._atomic_write_0600(before_path, cap_bytes)
        if eff_target_ssh:
            target_readiness_before_path = str(eff_target_run / "readiness-before.json")
            _write_remote_file_0600(eff_target_ssh, target_readiness_before_path, cap_bytes, runner)

        # Step C: VERY LAST pre-activation call -> serialized controller-consume (pre-activate)
        pre_act_inv = collision_info["service_invocation_id"]
        t_ctrl = time.monotonic()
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
            default_generation=authoritative_generation,
            on_before_consume=_on_before_consume,
            now=now,
        )
        consume_uncertain = False
        current_intent_created = False
        authoritative_generation = pre_activate_consumed["generation"]
        active_in_flight = ("pre-activate", pre_activate_consumed["grant_id"], pre_activate_consumed["generation"])
        _write_consume_intent(
            "pre-activate",
            state="consumed",
            grant_id=pre_activate_consumed["grant_id"],
            controller_generation=pre_activate_consumed["generation"],
            consume_uncertain_flag=False,
        )
        if (time.monotonic() - t_ctrl) > DEFAULT_MAX_CONTROLLER_ROUNDTRIP_SECONDS:
            raise RuntimeError("controller round-trip exceeded 60s before activation")
        # Immediately before start: verify deploy branch STILL at target_sha + fresh live target probe.
        _verify_remote_deploy_sha(
            deploy_repo=deploy_repo,
            push_url=observed_remote_url if mode in ("full", "coordinated") else eff_read_remote_url,
            deploy_branch=deploy_branch,
            expected_sha=target_sha,
            runner=runner,
        )
        pre_start_info = _verify_no_upgrade_collision(
            service_state_cmd=eff_svc_cmd,
            list_jobs_cmd=eff_jobs_cmd,
            timer_state_cmd=eff_timer_cmd,
            host_timezone_cmd=eff_tz_cmd,
            target_clock_cmd=eff_clock_cmd,
            min_timer_margin_seconds=min_timer_margin_seconds,
            runner=runner,
            upgrade_hold_path=upgrade_hold_path,
            hold_dropin_path=hold_dropin_path,
            path_exists_fn=path_exists_fn,
            stat_fn=eff_stat_fn,
            local_clock=local_clock,
            now_utc=now,
        )
        _verify_race_acceptance_window(
            approval["mutable_branch_race_acceptance"],
            pre_start_info,
            min_timer_margin_seconds,
        )
        if pre_start_info["service_invocation_id"] != pre_act_inv:
            raise RuntimeError(
                f"unexpected_activation: nixos-upgrade.service InvocationID changed during pre-activate grant "
                f"(before={pre_act_inv!r}, now={pre_start_info['service_invocation_id']!r})"
            )
        pre_start_utc = mcr._parse_utc(pre_start_info["target_utc"], "pre_start_target_utc")
        switch_unit = _make_promote_switch_unit(host, pre_activate_consumed["grant_id"])
        transient_switch_argv = _build_transient_switch_argv(switch_argv, switch_unit)
        _write_consume_intent(
            "pre-activate",
            state="switch_pending",
            grant_id=pre_activate_consumed["grant_id"],
            controller_generation=pre_activate_consumed["generation"],
            consume_uncertain_flag=False,
            switch_launched=True,
            switch_exited=False,
            switch_unit=switch_unit,
            pinned_flake_uri=pinned_flake_uri,
        )
        active_switch_unit = switch_unit
        active_switch_exited = False
        fenced_switch_argv = _build_fenced_switch_argv(
            python_bin=eff_target_py,
            fence_dir=str(eff_target_run),
            switch_unit=switch_unit,
            host=host,
            rollout_id=admission["rollout_id"],
            grant_id=pre_activate_consumed["grant_id"],
            paseo_home=str(paseo_home),
            transient_switch_argv=transient_switch_argv,
        )
        exec_switch_argv = (
            shlex.split(_wrap_ssh_cmd(eff_target_ssh, shlex.join(fenced_switch_argv)))
            if eff_target_ssh
            else fenced_switch_argv
        )
        runner(
            exec_switch_argv,
            label="pinned nixos-rebuild switch activation",
        )
        _verify_promote_switch_exited(
            switch_unit=switch_unit,
            host=host,
            rollout_id=admission["rollout_id"],
            grant_id=pre_activate_consumed["grant_id"],
            switch_target_run_dir=str(eff_target_run),
            switch_paseo_home=str(paseo_home),
            target_ssh=eff_target_ssh,
            runner=runner,
            hostname_fn=hostname_fn,
            cgroup_probe=cgroup_probe,
            allow_cancel_fence=False,
        )
        active_switch_exited = True
        post_clock_proc = runner(shlex.split(eff_clock_cmd), label="read target UTC clock (post-activation)")
        post_start_utc = _parse_target_clock_epoch(post_clock_proc.stdout or "")

        # Step D: Verify timer did not fire concurrently, readiness wait, configuration-revision, ExecStart & branch head
        post_svc_info = _verify_no_concurrent_upgrade_during_switch(
            service_state_cmd=eff_svc_cmd,
            list_jobs_cmd=eff_jobs_cmd,
            pre_start_invocation_id=pre_start_info["service_invocation_id"],
            pinned_flake_uri=pinned_flake_uri,
            started_at_utc=pre_start_utc,
            finished_at_utc=post_start_utc,
            runner=runner,
        )
        wait_inner = _build_pinned_python_helper_argv(
            eff_target_py,
            eff_target_kit / "fork10_wait_ready.py",
            ready_sha,
            ["--paseo-home", str(paseo_home), "--before", str(eff_target_run / "readiness-before.json")],
        )
        wait_argv = (
            shlex.split(_wrap_ssh_cmd(eff_target_ssh, shlex.join(wait_inner)))
            if eff_target_ssh
            else wait_inner
        )
        wait_proc = runner(wait_argv, label="fork10_wait_ready --before")
        wait_bytes = (wait_proc.stdout or "").encode("utf-8")
        mcr._atomic_write_0600(after_path, wait_bytes)
        if eff_target_ssh:
            target_readiness_after_path = str(eff_target_run / "readiness-after.json")
            _write_remote_file_0600(
                eff_target_ssh,
                target_readiness_after_path,
                wait_bytes,
                runner,
                label="mirror remote readiness-after.json",
            )
        activated_rev = _verify_activated_revision(
            target_sha=target_sha,
            verify_revision_cmd=eff_rev_cmd,
            runner=runner,
        )
        if isinstance(target_binding, dict) and target_binding.get("evaluated_paseo_package_out_path"):
            exec_cmd = _wrap_ssh_cmd(eff_target_ssh, "systemctl show -p ExecStart --value paseo.service")
            exec_proc = runner(shlex.split(exec_cmd), label="verify post-activation paseo.service ExecStart")
            obs_exec_path = _extract_systemd_exec_start_path(exec_proc.stdout or "")
            exp_prefix = target_binding["evaluated_paseo_package_out_path"].rstrip("/") + "/bin/"
            if not obs_exec_path or not obs_exec_path.startswith(exp_prefix):
                raise RuntimeError(
                    f"post-activation paseo.service ExecStart {obs_exec_path!r} does not start with "
                    f"attested package prefix {exp_prefix!r}"
                )
        _verify_remote_deploy_sha(
            deploy_repo=deploy_repo,
            push_url=observed_remote_url if mode in ("full", "coordinated") else eff_read_remote_url,
            deploy_branch=deploy_branch,
            expected_sha=target_sha,
            runner=runner,
        )
        _write_promote_intent(
            "activated",
            activated_revision=activated_rev,
            verified_remote_sha=verified_sha or target_sha,
        )
        _write_consume_intent(
            "pre-activate",
            state="complete_pending",
            grant_id=pre_activate_consumed["grant_id"],
            controller_generation=pre_activate_consumed["generation"],
            consume_uncertain_flag=False,
            switch_launched=False,
            switch_exited=True,
            switch_unit=switch_unit,
            expected_outcome="succeeded",
            observed_revision=activated_rev,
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
            rollout_id=admission["rollout_id"],
            runner=runner,
        )
        active_in_flight = None
        active_switch_unit = None
        current_intent_created = False
        _write_consume_intent(
            "pre-activate",
            state="completed",
            grant_id=pre_activate_consumed["grant_id"],
            controller_generation=pre_activate_consumed["generation"],
            consume_uncertain_flag=False,
            switch_launched=False,
            switch_exited=True,
            switch_unit=switch_unit,
            outcome="succeeded",
            observed_revision=activated_rev,
        )
        _release_grant_lock()
    except ExistingConsumeIntentError:
        raise
    except ControllerRefusedError as exc:
        if active_in_flight is not None and current_intent_created:
            try:
                refused_phase, refused_gid, refused_ctrl_gen = active_in_flight
                refused_path = _consume_intent_path(run_dir, refused_phase, refused_gid)
                with _consume_intent_lock(run_dir):
                    cur = mcr._read_atomic_journal(refused_path, "consume intent")
                    if cur.get("state") == "consume_pending" and cur.get("generation") == 1:
                        _write_consume_intent_locked(
                            refused_phase,
                            state="consume_refused",
                            grant_id=refused_gid,
                            controller_generation=refused_ctrl_gen,
                            consume_uncertain_flag=False,
                            error=str(exc)[:400],
                        )
            except Exception:
                pass
        active_in_flight = None
        consume_uncertain = False
        current_intent_created = False
        try:
            mcr.revoke_detached_control_state_snapshot(
                control_state_path=control_state_path,
                host=host,
                reason=f"controller refused {host}: {exc}",
                rollout_id=admission["rollout_id"],
                now=now,
            )
        except Exception as local_err:
            raise ControllerRefusedError(
                f"{exc} (local detached snapshot revoke also failed: {local_err})"
            ) from exc
        raise
    except Exception as exc:
        rollout_id = admission["rollout_id"]
        reason = f"linux_promote failed on {host}: {exc}"
        phase_arg = active_in_flight[0] if active_in_flight is not None else None
        gid_arg = active_in_flight[1] if active_in_flight is not None else None
        revoke_gen = active_in_flight[2] if active_in_flight is not None else authoritative_generation
        local_err: Exception | None = None
        # R15/R16 H1/H2/M1: keep controller in_flight fenced while a launched switch unit or its
        # descendants may still be active (or cannot be verified exited on the target).
        if active_switch_unit is not None and not active_switch_exited:
            sw_err: SwitchStillActiveError | None = None
            if isinstance(exc, SwitchStillActiveError):
                sw_err = exc
            else:
                try:
                    _verify_promote_switch_exited(
                        switch_unit=active_switch_unit,
                        host=host,
                        rollout_id=rollout_id,
                        grant_id=gid_arg or "",
                        switch_target_run_dir=str(eff_target_run),
                        switch_paseo_home=str(paseo_home),
                        target_ssh=eff_target_ssh,
                        runner=runner,
                        hostname_fn=hostname_fn,
                        cgroup_probe=cgroup_probe,
                        allow_cancel_fence=True,
                    )
                    active_switch_exited = True
                except SwitchStillActiveError as probe_err:
                    sw_err = probe_err
            if sw_err is not None:
                try:
                    _revoke_authoritative_controller(
                        controller_cmd=controller_cmd,
                        controller_dir=controller_dir,
                        host=host,
                        reason=reason,
                        rollout_id=rollout_id,
                        expect_rollout_id=rollout_id,
                        expect_generation=revoke_gen,
                        runner=runner,
                    )
                except Exception:
                    pass
                if active_in_flight is not None:
                    try:
                        _write_consume_intent(
                            active_in_flight[0],
                            state="switch_pending",
                            grant_id=active_in_flight[1],
                            controller_generation=active_in_flight[2],
                            consume_uncertain_flag=False,
                            switch_launched=True,
                            switch_exited=False,
                            switch_unit=active_switch_unit,
                            last_fence_error=str(sw_err)[:400],
                        )
                    except Exception:
                        pass
                try:
                    mcr.revoke_detached_control_state_snapshot(
                        control_state_path=control_state_path,
                        host=host,
                        reason=reason,
                        rollout_id=rollout_id,
                        now=now,
                    )
                except Exception:
                    pass
                if isinstance(exc, SwitchStillActiveError):
                    cause = exc.__cause__ if exc.__cause__ is not None else exc
                    raise SwitchStillActiveError(
                        f"controller slot kept fenced while switch {active_switch_unit!r} "
                        f"active/unverified: {sw_err}"
                    ) from cause
                raise SwitchStillActiveError(
                    f"{exc}; controller slot kept fenced while switch {active_switch_unit!r} "
                    f"active/unverified: {sw_err}"
                ) from exc
        # R12/R13/R14 H1: reconcile an active or uncertain slot (including lost grant-consume replies)
        # by exact (rollout_id, host, phase, grant_id), preserving any committed outcome, and fall
        # back to a rollout/generation-guarded revoke independently of the local detached snapshot.
        auth_errors, rec_meta = _reconcile_authoritative_failure(
            controller_cmd=controller_cmd,
            controller_dir=controller_dir,
            host=host,
            rollout_id=rollout_id,
            phase_name=phase_arg,
            gid=gid_arg,
            revoke_gen=revoke_gen,
            consume_uncertain=consume_uncertain,
            reason=reason,
            runner=runner,
        )
        if active_in_flight is not None:
            intent_extra: dict[str, Any] = dict(rec_meta)
            if auth_errors:
                intent_extra["reconciliation_errors"] = list(auth_errors)
            else:
                intent_extra["local_cleanup_control_state_path"] = str(control_state_path.resolve())
                intent_extra["local_cleanup_require_existing_snapshot"] = False
            try:
                _write_consume_intent(
                    active_in_flight[0],
                    state="local_cleanup_pending" if not auth_errors else "reconciliation_incomplete",
                    grant_id=active_in_flight[1],
                    controller_generation=active_in_flight[2],
                    consume_uncertain_flag=consume_uncertain,
                    switch_launched=False,
                    switch_exited=bool(active_switch_exited),
                    switch_unit=active_switch_unit,
                    **intent_extra,
                )
            except Exception:
                pass
            current_intent_created = False
        try:
            if active_in_flight is not None:
                mcr.revoke_detached_control_state_snapshot(
                    control_state_path=control_state_path,
                    host=host,
                    reason=reason,
                    rollout_id=rollout_id,
                    detached_only=True,
                    authoritative_control_dir=Path(controller_dir),
                    expect_rollout_id=rollout_id,
                    max_generation=active_in_flight[2],
                    revoke_corrupt_only_if_revoked=True,
                    authoritative_status=rec_meta.get("controller_status") or ("REVOKED" if auth_errors else None),
                    now=now,
                )
            else:
                mcr.revoke_detached_control_state_snapshot(
                    control_state_path=control_state_path,
                    host=host,
                    reason=reason,
                    rollout_id=rollout_id,
                    now=now,
                )
        except Exception as err:
            local_err = err
        if active_in_flight is not None and not auth_errors and local_err is None:
            try:
                _write_consume_intent(
                    active_in_flight[0],
                    state="reconciled_revoked",
                    grant_id=active_in_flight[1],
                    controller_generation=active_in_flight[2],
                    consume_uncertain_flag=consume_uncertain,
                    switch_launched=False,
                    switch_exited=bool(active_switch_exited),
                    switch_unit=active_switch_unit,
                    **dict(rec_meta),
                )
            except Exception:
                pass
        if not auth_errors and local_err is None:
            raise
        secondary: list[str] = list(auth_errors)
        if local_err is not None:
            secondary.append(f"local detached snapshot revoke failed: {local_err}")
        raise RuntimeError(f"{exc}; " + "; ".join(secondary)) from exc
    finally:
        _release_grant_lock()
        _close_lock_fd(run_lock_fd)

    return {
        "ok": True,
        "mode": mode if mode != "full" else "apply",
        "host": host,
        "server_id": observed_server_id,
        "deploy_remote_url": observed_remote_url,
        "deploy_branch": deploy_branch,
        "flake_uri": unit_info["flake_uri"],
        "pinned_flake_uri": pinned_flake_uri,
        "promote_intent_file": str(intent_path),
        "target_binding": target_binding,
        "promoted_sha": verified_sha or target_sha,
        "activated_revision": activated_rev,
        "post_activation_service": post_svc_info,
        "rollout_id": admission["rollout_id"],
        "rollout_scope": admitted_scope,
        "pins_sha256": admitted_pins_sha,
        "pins_snapshot_file": str(pins_snapshot_path),
        "target_pins_snapshot_file": target_pins_snapshot_path,
        "approval_id": approval["approval_id"],
        "question_card_id": approval["question_card_id"],
        "pre_promote_grant_id": pre_promote_consumed["grant_id"] if pre_promote_consumed else None,
        "pre_activate_grant_id": pre_activate_consumed["grant_id"] if pre_activate_consumed else None,
        "pre_promote_deploy_sha_file": str(pre_promote_sha_path) if pre_promote_sha_path else None,
        "target_pre_promote_deploy_sha_file": target_pre_promote_sha_path,
        "readiness_before": str(before_path),
        "readiness_after": str(after_path),
        "target_readiness_before": target_readiness_before_path,
        "target_readiness_after": target_readiness_after_path,
        "consume_intent_files": dict(consume_intent_files),
        "mutable_branch_race_acceptance": approval["mutable_branch_race_acceptance"],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=None, choices=NIX_HOSTS)
    parser.add_argument("--run-dir", default=None, type=Path)
    parser.add_argument("--paseo-home", default=None, type=Path)
    parser.add_argument("--paseo-cli", type=Path, default=Path("/run/current-system/sw/bin/paseo"))
    parser.add_argument("--deploy-repo", type=Path, default=None)
    parser.add_argument("--deploy-branch", default=None)
    parser.add_argument("--deploy-remote", default="origin")
    parser.add_argument("--target-sha", default=None)
    parser.add_argument("--approval-file", default=None, type=Path)
    parser.add_argument("--receipt", type=Path, default=None)
    parser.add_argument("--pins-file", default=None, type=Path)
    parser.add_argument("--control-state", default=None, type=Path)
    parser.add_argument("--kit-manifest", default=None, type=Path)
    parser.add_argument("--controller-cmd", default=None)
    parser.add_argument("--controller-dir", default=None)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--mode", default="full", choices=PROMOTE_MODES)
    parser.add_argument("--target-ssh", default=None)
    parser.add_argument("--target-run-dir", type=Path, default=None)
    parser.add_argument("--target-kit-dir", type=Path, default=None)
    parser.add_argument("--target-python-bin", default=None)
    parser.add_argument("--nix-eval-cmd", default=None, help="Optional override command prefix for nix eval verification")
    parser.add_argument("--read-remote-url", default=None)
    parser.add_argument("--promote-receipt", type=Path, default=None)
    parser.add_argument("--promote-receipt-max-age-minutes", type=float, default=DEFAULT_PROMOTE_RECEIPT_MAX_AGE_MINUTES)
    parser.add_argument("--quiet-operator-message-id", default=None)
    parser.add_argument("--upgrade-cmd", default=DEFAULT_PINNED_UPGRADE_CMD)
    parser.add_argument("--upgrade-unit-inspect-cmd", default="systemctl cat nixos-upgrade.service")
    parser.add_argument("--timer-state-cmd", default=DEFAULT_TIMER_STATE_CMD)
    parser.add_argument("--service-state-cmd", default=DEFAULT_SERVICE_STATE_CMD)
    parser.add_argument("--post-service-state-cmd", default=DEFAULT_POST_SERVICE_STATE_CMD)
    parser.add_argument("--list-jobs-cmd", default="systemctl list-jobs --no-legend")
    parser.add_argument("--host-timezone-cmd", default=DEFAULT_HOST_TIMEZONE_CMD)
    parser.add_argument("--target-clock-cmd", default=DEFAULT_TARGET_CLOCK_CMD)
    parser.add_argument("--paseo-service-info-cmd", default=DEFAULT_PASEO_SERVICE_INFO_CMD)
    parser.add_argument("--min-timer-margin-seconds", type=float, default=DEFAULT_MIN_TIMER_MARGIN_SECONDS)
    parser.add_argument("--verify-revision-cmd", default="nixos-version --configuration-revision")
    parser.add_argument("--control-max-age-minutes", type=float, default=mcr.DEFAULT_CONTROL_MAX_AGE_MINUTES)
    parser.add_argument("--approval-max-age-minutes", type=float, default=DEFAULT_APPROVAL_MAX_AGE_MINUTES)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--reconcile-intent-file", default=None, type=Path)
    parser.add_argument("--reason", default=None)
    parser.add_argument("--switch-exit-resolution", default=None, type=Path)
    parser.add_argument("--resolution-max-age-minutes", type=float, default=DEFAULT_APPROVAL_MAX_AGE_MINUTES)
    parser.add_argument(
        "--adopt-r23-local-cleanup-target",
        action="store_true",
        help="Explicitly bind --control-state onto a legacy R23 local_cleanup_pending intent before running local cleanup.",
    )
    parser.add_argument(
        "--adopt-r23-local-cleanup-absent",
        action="store_true",
        help="Close an unbound legacy R23, R23-adopted, or ambiguous legacy bound local_cleanup_pending intent when no detached snapshot remains at --control-state.",
    )
    parser.add_argument(
        "--r23-absent-evidence",
        default=None,
        help="Operator verification summary (>=10 chars) required with --adopt-r23-local-cleanup-absent.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.adopt_r23_local_cleanup_target and args.reconcile_intent_file is None:
            raise ValueError("--adopt-r23-local-cleanup-target requires --reconcile-intent-file")
        if args.adopt_r23_local_cleanup_absent and args.reconcile_intent_file is None:
            raise ValueError("--adopt-r23-local-cleanup-absent requires --reconcile-intent-file")
        if args.r23_absent_evidence is not None and args.reconcile_intent_file is None:
            raise ValueError("--r23-absent-evidence requires --reconcile-intent-file")
        if args.reconcile_intent_file is not None:
            missing = [
                flag for flag, val in (
                    ("--controller-cmd", args.controller_cmd),
                    ("--reason", args.reason),
                )
                if val is None or not str(val).strip()
            ]
            if missing:
                raise ValueError(f"--reconcile-intent-file missing required flag(s): {', '.join(missing)}")
            if args.switch_exit_resolution is not None:
                _validate_manual_verify_revision_cmd(args.verify_revision_cmd)
            result = reconcile_consume_intent_file(
                args.reconcile_intent_file,
                controller_cmd=args.controller_cmd,
                reason=args.reason,
                control_state_path=args.control_state,
                target_ssh=args.target_ssh,
                resolution_receipt_path=args.switch_exit_resolution,
                resolution_max_age_minutes=args.resolution_max_age_minutes,
                verify_revision_cmd=args.verify_revision_cmd,
                adopt_r23_local_cleanup_target=bool(args.adopt_r23_local_cleanup_target),
                adopt_r23_local_cleanup_absent=bool(args.adopt_r23_local_cleanup_absent),
                r23_absent_evidence=args.r23_absent_evidence,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0

        missing_fwd = [
            flag for flag, val in (
                ("--host", args.host),
                ("--run-dir", args.run_dir),
                ("--paseo-home", args.paseo_home),
                ("--deploy-branch", args.deploy_branch),
                ("--target-sha", args.target_sha),
                ("--approval-file", args.approval_file),
                ("--pins-file", args.pins_file),
                ("--control-state", args.control_state),
                ("--kit-manifest", args.kit_manifest),
                ("--controller-cmd", args.controller_cmd),
                ("--controller-dir", args.controller_dir),
            )
            if val is None or (isinstance(val, str) and not val.strip())
        ]
        if missing_fwd:
            raise ValueError(f"forward linux_promote missing required flag(s): {', '.join(missing_fwd)}")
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
            target_run_dir=args.target_run_dir,
            target_kit_dir=args.target_kit_dir,
            target_python_bin=args.target_python_bin,
            nix_eval_cmd=args.nix_eval_cmd,
            read_remote_url=args.read_remote_url,
            promote_receipt_path=args.promote_receipt,
            promote_receipt_max_age_minutes=args.promote_receipt_max_age_minutes,
            quiet_operator_message_id=args.quiet_operator_message_id,
            upgrade_cmd=args.upgrade_cmd,
            upgrade_unit_inspect_cmd=args.upgrade_unit_inspect_cmd,
            timer_state_cmd=args.timer_state_cmd,
            service_state_cmd=args.service_state_cmd,
            post_service_state_cmd=args.post_service_state_cmd,
            list_jobs_cmd=args.list_jobs_cmd,
            host_timezone_cmd=args.host_timezone_cmd,
            target_clock_cmd=args.target_clock_cmd,
            paseo_service_info_cmd=args.paseo_service_info_cmd,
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
