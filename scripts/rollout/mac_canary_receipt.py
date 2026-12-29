#!/usr/bin/env python3
"""Produce, verify, and revoke the mac (srv_Tx7RCZhoP1fs) canary PASS receipt,
external kit manifest, serialized authoritative controller grants/consumption,
observed Step 9b updater/bundle inspection, and controller-issued approval receipts.

Design invariants:
- External kit manifest (`kit-manifest.json` + mandatory `.sha256`) lives outside
  the repository so no hashed input ever embeds its own digest.
- Controller state mutations (`admit`, `controller-grant`, `controller-consume`,
  `controller-revoke`, `revoke`) are serialized with `fcntl.flock` on
  `<dir>/.control.lock` and carry a monotonic `generation` counter + `in_flight`
  map so held grants from an earlier generation or past `expires_at` fail closed
  immediately before mutation.
- Canary `produce` enforces a single unbroken activation chain across real helper
  outputs, bounds freshness against `final_observed_at` (never allowing stale
  chains to be restamped with a fresh `produced_at`), binds `run_dir`, and carries
  real observed Step 9b bundle/updater inspection results (never copying pins).
- `inspect-updater-bundle` is host-common (`mac` and `bigmac`); `record-smoke`,
  `record-online-quit`, and `produce` remain strictly `mac`-canary-only.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable
import unicodedata

SCHEMA = 1
CANARY_HOST = "mac"
CANARY_SERVER_ID = "srv_Tx7RCZhoP1fs"
MAC_HOSTS = ("mac", "bigmac")
LINUX_HOSTS = ("vps-hub", "dann")
DOWNSTREAM_HOSTS = ("bigmac", "vps-hub", "dann")
MAC_SERVER_IDS = {
    "mac": "srv_Tx7RCZhoP1fs",
    "bigmac": "srv_3QHQeiJniWBD",
}
MAX_FUTURE_SKEW_SECONDS = 300
DEFAULT_CONTROL_MAX_AGE_MINUTES = 15.0
MAX_RUN_SPAN_HOURS = 12.0
DEFAULT_MAX_EVIDENCE_AGE_HOURS = 12.0


class DefinitivePreCommitRefusal(ValueError):
    """Definitive controller refusal raised strictly before any state commit."""

PIN_KEYS = (
    "rollout_id",
    "source_sha",
    "tree_sha",
    "release_tag",
    "new_version",
    "new_fork_build",
    "macos_zip_sha256",
    "macos_asar_sha256",
    "macos_cdhash",
    "macos_team_id",
    "macos_cert_sha256",
    "kit_manifest_sha256",
)
SHA256_PIN_KEYS = ("macos_zip_sha256", "macos_asar_sha256", "macos_cert_sha256", "kit_manifest_sha256")
HEX40_PIN_KEYS = ("source_sha", "tree_sha", "macos_cdhash")
LINUX_PIN_KEYS = (
    "rollout_id",
    "source_sha",
    "tree_sha",
    "new_version",
    "new_fork_build",
    "paseo_nix_rev",
    "paseo_nix_tarball_sha256",
    "kit_manifest_sha256",
)
LINUX_SHA256_PIN_KEYS = ("paseo_nix_tarball_sha256", "kit_manifest_sha256")
LINUX_HEX40_PIN_KEYS = ("source_sha", "tree_sha", "paseo_nix_rev")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SHA1_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
CDHASH_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
SRI_SHA256_RE = re.compile(r"^sha256-[A-Za-z0-9+/]{43}=$")
FORK_BUILD_RE = re.compile(r"^djbclark fork [1-9][0-9]*$")
REMOTE_URL_RE = re.compile(r"^(?:https://|ssh://|git@|file://|/)[^\s\x00-\x1f\x7f]+$")
HEX40_RE = SHA1_HEX40_RE
HOST_DEPLOY_BRANCHES = {
    "vps-hub": "deploy-vps-hub",
    "dann": "deploy-dann",
}
NIX_STORE_PKG_RE = re.compile(r"^/nix/store/[0-9a-df-np-sv-z]{32}-paseo-bin-[A-Za-z0-9.+_-]+$")
NIX_STORE_DRV_RE = re.compile(r"^/nix/store/[0-9a-df-np-sv-z]{32}-paseo-bin-[A-Za-z0-9.+_-]+\.drv$")
HTTPS_URL_RE = re.compile(r"^https://[^\s\x00-\x1f\x7f]+$")
LINUX_DEPLOY_TARGET_KEYS = (
    "deploy_remote_url",
    "deploy_branch",
    "target_sha",
    "flake_lock_path",
    "paseo_nix_rev",
    "paseo_nix_nar_hash",
    "paseo_nix_tarball_sha256",
    "evaluated_paseo_package_out_path",
    "evaluated_paseo_package_drv",
    "evaluated_paseo_src_url",
    "evaluated_paseo_src_sri",
    "evaluated_toplevel_ci_run",
)
LINUX_ALLOWED_PIN_KEYS = frozenset(LINUX_PIN_KEYS) | frozenset(
    {"rollout_scope", "linux_deploy_remotes", "linux_deploy_targets", "operator_signing_public_keys"}
)
HOST_EXPECTED_SERVER_ID = {
    "vps-hub": "srv_N-kMZYxz7uv1",
    "dann": "srv_DIviLykMZPIM",
}
QUESTION_CARD_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
GRANT_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
SWITCH_RESOLUTION_ID_RE = re.compile(r"^swr_[0-9a-f]{16}$")
SWITCH_UNIT_RE = re.compile(r"^paseo-promote-(?:vps-hub|dann)-[A-Za-z0-9_.-]+\.service$")
REV_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
AMBIGUOUS_SWITCH_FENCE_STATES = frozenset({"submitting", "interrupted", "exited_nonzero", "exited"})
SWITCH_EXIT_RESOLUTION_DISPOSITIONS = frozenset({"unsubmitted_pre_launch_refusal", "completed_and_unloaded"})
DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES = 30.0
MAX_SWITCH_RESOLUTION_FUTURE_SKEW_SECONDS = MAX_FUTURE_SKEW_SECONDS
OPENSSH_PUBKEY_RE = re.compile(
    r"^(?:ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(?:256|384|521)|"
    r"sk-ecdsa-sha2-nistp256@openssh\.com|ssh-rsa)\s+[A-Za-z0-9+/=]{32,}"
    r"(?:\s+[^\r\n\x00-\x1f\x7f]+)?$"
)
SWITCH_APPROVAL_NAMESPACE = "paseo-rollout-switch-resolution"
ALLOWED_QUESTION_TOOL_NAMES = frozenset({"ask_question", "AskUserQuestion", "request_user_input"})
SWITCH_APPROVAL_SCOPE_KEYS = (
    "host",
    "expected_server_id",
    "rollout_id",
    "grant_id",
    "switch_unit",
    "observed_fence_state",
    "disposition",
    "observed_revision",
)
SWITCH_APPROVAL_KV_RE = re.compile(
    r"\b(host|expected_server_id|rollout_id|grant_id|switch_unit|observed_fence_state|"
    r"disposition|observed_revision)=([^\s,;\"'?!)]+)"
)
SSH_KEYGEN_CANDIDATES = ("/usr/bin/ssh-keygen", "/run/current-system/sw/bin/ssh-keygen")
FULL_ALLOWED_PIN_KEYS = frozenset(PIN_KEYS) | frozenset(
    {
        "rollout_scope",
        "expected_canary_run_dir",
        "linux_deploy_remotes",
        "linux_deploy_targets",
        "paseo_nix_rev",
        "paseo_nix_tarball_sha256",
        "operator_signing_public_keys",
    }
)
SEMVER_RE = re.compile(
    r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$"
)
BAD_UPDATER_LOG_RE = re.compile(
    r"quitAndInstall|update-downloaded|update downloaded|Downloading update|update available|Checking for update",
    re.I,
)

EVIDENCE_KEYS = (
    "before_identity",
    "readiness",
    "after_identity",
    "plugins",
    "smoke",
    "pre_quit_capture",
    "post_quit_readiness",
    "online_quit",
)


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _format_utc(when: dt.datetime) -> str:
    return when.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(value: Any, field: str) -> dt.datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty UTC ISO-8601 string")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 {field}: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include explicit UTC timezone offset")
    return parsed.astimezone(dt.timezone.utc)


def _parse_semver(value: Any) -> tuple[int, int, int, tuple[tuple[int, int | str], ...] | None] | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if CDHASH_RE.match(raw):
        return None
    m = SEMVER_RE.match(raw)
    if not m:
        return None
    pre_str = m.group(4)
    if pre_str is None:
        pre: tuple[tuple[int, int | str], ...] | None = None
    else:
        parts: list[tuple[int, int | str]] = []
        for ident in pre_str.split("."):
            parts.append((0, int(ident)) if ident.isdigit() else (1, ident))
        pre = tuple(parts)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)


def _semver_gte(
    actual: tuple[int, int, int, tuple[tuple[int, int | str], ...] | None],
    minimum: tuple[int, int, int, tuple[tuple[int, int | str], ...] | None],
) -> bool:
    if actual[:3] != minimum[:3]:
        return actual[:3] > minimum[:3]
    a_pre, m_pre = actual[3], minimum[3]
    if a_pre is None:
        return True
    if m_pre is None:
        return False
    for a_id, m_id in zip(a_pre, m_pre):
        if a_id != m_id:
            return a_id > m_id
    return len(a_pre) >= len(m_pre)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path, label: str) -> str:
    try:
        if not path.exists():
            raise ValueError(f"{label} does not exist: {path}")
        if path.is_symlink():
            raise ValueError(f"{label} must not be a symlink: {path}")
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file: {path}")
        h = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError as exc:
        raise ValueError(f"cannot read {label} at {path}: {exc}") from exc


def _read_regular_bytes(path: Path, label: str) -> bytes:
    try:
        if not path.exists():
            raise ValueError(f"{label} does not exist: {path}")
        if path.is_symlink():
            raise ValueError(f"{label} must not be a symlink: {path}")
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file: {path}")
        return path.read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot read {label} at {path}: {exc}") from exc


def _read_regular_json(path: Path, label: str) -> tuple[dict[str, Any], str]:
    raw = _read_regular_bytes(path, label)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} must be a JSON object")
    return data, _sha256_bytes(raw)


def _verify_mandatory_sidecar(path: Path, digest: str, label: str) -> None:
    sha_path = path.with_name(path.name + ".sha256")
    raw = _read_regular_bytes(sha_path, f"{label} sha256 sidecar").decode("utf-8").strip()
    recorded = raw.split()[0] if raw else ""
    if not SHA256_RE.match(recorded):
        raise ValueError(f"{label} sha256 sidecar has invalid digest: {recorded!r}")
    if recorded != digest:
        raise ValueError(f"{label} sha256 mismatch: file={digest}, sidecar={recorded}")


def _fsync_dir(directory: Path) -> None:
    try:
        dfd = os.open(str(directory), os.O_RDONLY)
    except OSError as exc:
        if exc.errno in (errno.EINVAL, errno.EBADF, errno.EROFS):
            return
        raise
    try:
        os.fsync(dfd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
            raise
    finally:
        os.close(dfd)


def _atomic_write_0600(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        _fsync_dir(path.parent)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _write_json_with_sidecar(path: Path, data: dict[str, Any]) -> str:
    raw = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = _sha256_bytes(raw)
    _atomic_write_0600(path, raw)
    sha_path = path.with_name(path.name + ".sha256")
    _atomic_write_0600(sha_path, f"{digest}  {path.name}\n".encode("utf-8"))
    return digest


_JOURNAL_ENVELOPE_KEYS = ("journal_record_file", "journal_record_sha256", "record_sha256")
_JOURNAL_GEN_RE = re.compile(r"^gen-(\d{6})\.json$")


def _write_atomic_journal(
    path: Path,
    data: dict[str, Any],
    *,
    on_before_commit: Callable[[int, Path], None] | None = None,
) -> dict[str, Any]:
    if path.is_symlink():
        raise ValueError(f"journal path must not be a symlink: {path}")
    gen_dir = path.parent / f".{path.name}.generations"
    if gen_dir.is_symlink():
        raise ValueError(f"journal generations directory must not be a symlink: {gen_dir}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not gen_dir.exists():
        gen_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _fsync_dir(path.parent)
    elif not gen_dir.is_dir():
        raise ValueError(f"journal generations path is not a directory: {gen_dir}")

    max_gen = 0
    for entry in gen_dir.iterdir():
        m = _JOURNAL_GEN_RE.fullmatch(entry.name)
        if m:
            max_gen = max(max_gen, int(m.group(1)))
    if path.exists():
        try:
            cur_data, _cur_digest = _read_regular_json(path, "existing journal")
        except ValueError:
            cur_data = {}
        cur_gen = cur_data.get("generation")
        if type(cur_gen) is int and cur_gen > max_gen:
            max_gen = cur_gen
    next_gen = max_gen + 1

    record_payload = {
        k: v for k, v in data.items() if k not in ("generation", *_JOURNAL_ENVELOPE_KEYS)
    }
    record_payload["generation"] = next_gen
    record_raw = (json.dumps(record_payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    record_digest = _sha256_bytes(record_raw)

    gen_file = gen_dir / f"gen-{next_gen:06d}.json"
    gen_sha = gen_dir / f"gen-{next_gen:06d}.json.sha256"
    _atomic_write_0600(gen_file, record_raw)
    _atomic_write_0600(gen_sha, f"{record_digest}  {gen_file.name}\n".encode("utf-8"))

    if on_before_commit is not None:
        on_before_commit(next_gen, gen_file)

    rel_gen = f"{gen_dir.name}/{gen_file.name}"
    commit_body = {
        **record_payload,
        "journal_record_file": rel_gen,
        "journal_record_sha256": record_digest,
    }
    commit_body_raw = (json.dumps(commit_body, indent=2, sort_keys=True) + "\n").encode("utf-8")
    commit_envelope = {
        **commit_body,
        "record_sha256": _sha256_bytes(commit_body_raw),
    }
    envelope_raw = (json.dumps(commit_envelope, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_0600(path, envelope_raw)

    legacy_sidecar = path.with_name(path.name + ".sha256")
    try:
        if legacy_sidecar.exists() or legacy_sidecar.is_symlink():
            legacy_sidecar.unlink()
            _fsync_dir(path.parent)
    except OSError:
        pass
    return commit_envelope


def _read_atomic_journal(path: Path, label: str) -> dict[str, Any]:
    data, raw_digest = _read_regular_json(path, label)
    if any(k in data for k in _JOURNAL_ENVELOPE_KEYS):
        for k in _JOURNAL_ENVELOPE_KEYS:
            if not isinstance(data.get(k), str) or not data[k].strip():
                raise ValueError(f"{label} missing or invalid journal envelope field {k!r}")
        gen = data.get("generation")
        if type(gen) is not int or gen < 1:
            raise ValueError(f"{label} has invalid journal generation {gen!r}")
        rec_sha = data["record_sha256"]
        gen_sha = data["journal_record_sha256"]
        if not SHA256_RE.fullmatch(rec_sha) or not SHA256_RE.fullmatch(gen_sha):
            raise ValueError(f"{label} has invalid journal digest format")
        body = {k: v for k, v in data.items() if k != "record_sha256"}
        body_raw = (json.dumps(body, indent=2, sort_keys=True) + "\n").encode("utf-8")
        if _sha256_bytes(body_raw) != rec_sha:
            raise ValueError(f"{label} journal record_sha256 mismatch")
        expected_rel = f".{path.name}.generations/gen-{gen:06d}.json"
        if data["journal_record_file"] != expected_rel:
            raise ValueError(
                f"{label} journal_record_file {data['journal_record_file']!r} != expected {expected_rel!r}"
            )
        gen_dir = path.parent / f".{path.name}.generations"
        if gen_dir.is_symlink():
            raise ValueError(f"{label} generations directory must not be a symlink: {gen_dir}")
        gen_file = path.parent / expected_rel
        gen_data, gen_digest = _read_regular_json(gen_file, f"{label} generation {gen}")
        _verify_mandatory_sidecar(gen_file, gen_digest, f"{label} generation {gen}")
        if gen_digest != gen_sha:
            raise ValueError(
                f"{label} generation {gen} sha256 mismatch: file={gen_digest}, envelope={gen_sha}"
            )
        expected_gen_data = {
            k: v for k, v in body.items() if k not in ("journal_record_file", "journal_record_sha256")
        }
        if gen_data != expected_gen_data:
            raise ValueError(f"{label} generation {gen} payload does not match commit envelope")
        return gen_data
    _verify_mandatory_sidecar(path, raw_digest, label)
    return data


_CONTROL_STATE_WRITE_HOOK: Callable[[str, Path], None] | None = None
_CTRL_GEN_RE = re.compile(r"^seq-(\d{6})\.json$")


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _repair_mirror_to_committed_generation(
    cs_path: Path,
    ptr_body: dict[str, Any],
    gen_data: dict[str, Any],
    gen_digest: str,
) -> None:
    sha_path = cs_path.with_name(cs_path.name + ".sha256")
    gen_dir = cs_path.parent / f".{cs_path.name}.generations"
    ptr_path = gen_dir / "CURRENT.json"
    _atomic_write_0600(cs_path, _canonical_json_bytes(gen_data))
    _atomic_write_0600(sha_path, f"{gen_digest}  {cs_path.name}\n".encode("utf-8"))
    if ptr_body.get("mirror_pending") is True:
        committed_body = {**ptr_body, "mirror_pending": False}
        committed_env = {**committed_body, "pointer_sha256": _sha256_bytes(_canonical_json_bytes(committed_body))}
        _atomic_write_0600(ptr_path, _canonical_json_bytes(committed_env))


def _control_state_exists(cs_path: Path) -> bool:
    sha_path = cs_path.with_name(cs_path.name + ".sha256")
    gen_dir = cs_path.parent / f".{cs_path.name}.generations"
    ptr_path = gen_dir / "CURRENT.json"
    return (
        cs_path.exists()
        or cs_path.is_symlink()
        or sha_path.is_symlink()
        or gen_dir.exists()
        or gen_dir.is_symlink()
        or ptr_path.exists()
        or ptr_path.is_symlink()
    )


def _validate_and_load_committed_generation(
    cs_path: Path,
    label: str,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    gen_dir = cs_path.parent / f".{cs_path.name}.generations"
    if gen_dir.is_symlink():
        raise ValueError(f"{label} generations directory must not be a symlink: {gen_dir}")
    if not gen_dir.is_dir():
        raise ValueError(f"{label} generations path is not a directory: {gen_dir}")
    ptr_path = gen_dir / "CURRENT.json"
    if ptr_path.is_symlink():
        raise ValueError(f"{label} pointer must not be a symlink: {ptr_path}")
    ptr_data, _ptr_raw_sha = _read_regular_json(ptr_path, f"{label} pointer")
    if ptr_data.get("schema") != SCHEMA:
        raise ValueError(f"{label} pointer has unsupported schema: {ptr_data.get('schema')!r}")
    ptr_sha = ptr_data.get("pointer_sha256")
    if not isinstance(ptr_sha, str) or not SHA256_RE.fullmatch(ptr_sha):
        raise ValueError(f"{label} pointer has invalid pointer_sha256: {ptr_sha!r}")
    ptr_body = {k: v for k, v in ptr_data.items() if k != "pointer_sha256"}
    if _sha256_bytes(_canonical_json_bytes(ptr_body)) != ptr_sha:
        raise ValueError(f"{label} pointer pointer_sha256 mismatch")
    seq = ptr_body.get("seq")
    if type(seq) is not int or seq < 1:
        raise ValueError(f"{label} pointer has invalid seq: {seq!r}")
    expected_file = f"seq-{seq:06d}.json"
    if ptr_body.get("record_file") != expected_file:
        raise ValueError(
            f"{label} pointer record_file {ptr_body.get('record_file')!r} != expected {expected_file!r}"
        )
    gen_sha_expected = ptr_body.get("record_sha256")
    if not isinstance(gen_sha_expected, str) or not SHA256_RE.fullmatch(gen_sha_expected):
        raise ValueError(f"{label} pointer has invalid record_sha256: {gen_sha_expected!r}")
    mirror_pending = ptr_body.get("mirror_pending")
    if type(mirror_pending) is not bool:
        raise ValueError(f"{label} pointer has invalid mirror_pending: {mirror_pending!r}")
    prev_digest = ptr_body.get("prev_record_sha256")
    if prev_digest is not None and (not isinstance(prev_digest, str) or not SHA256_RE.fullmatch(prev_digest)):
        raise ValueError(f"{label} pointer has invalid prev_record_sha256: {prev_digest!r}")

    gen_file = gen_dir / expected_file
    gen_data, gen_digest = _read_regular_json(gen_file, f"{label} generation {seq}")
    _verify_mandatory_sidecar(gen_file, gen_digest, f"{label} generation {seq}")
    if gen_digest != gen_sha_expected:
        raise ValueError(
            f"{label} generation {seq} sha256 mismatch: file={gen_digest}, pointer={gen_sha_expected}"
        )
    return ptr_body, gen_data, gen_digest


def _require_determinate_controller_state(state: dict[str, Any], action: str = "controller operation") -> None:
    if state.get("authoritative_state_indeterminate") is True or state.get("status") == "REVOKED_INDETERMINATE":
        raise ValueError(
            f"refusing {action}: controller state is REVOKED_INDETERMINATE "
            "(prior in_flight/rollback_owner unknown; manual reconciliation required; "
            f"reason={state.get('indeterminate_reason')!r})"
        )


def _write_control_state_atomic(
    cs_path: Path,
    state: dict[str, Any],
    *,
    allow_corrupt_pointer: bool = False,
) -> str:
    """Generation-atomic commit for authoritative controller state with pure compatibility mirror."""
    if cs_path.is_symlink():
        raise ValueError(f"controller state path must not be a symlink: {cs_path}")
    sha_path = cs_path.with_name(cs_path.name + ".sha256")
    if sha_path.is_symlink():
        raise ValueError(f"controller state sha256 sidecar must not be a symlink: {sha_path}")
    gen_dir = cs_path.parent / f".{cs_path.name}.generations"
    if gen_dir.is_symlink():
        raise ValueError(f"controller state generations directory must not be a symlink: {gen_dir}")
    if gen_dir.exists() and not gen_dir.is_dir():
        raise ValueError(f"controller state generations path is not a directory: {gen_dir}")
    cs_path.parent.mkdir(parents=True, exist_ok=True)

    ptr_path = gen_dir / "CURRENT.json"
    if ptr_path.is_symlink():
        raise ValueError(f"controller state pointer must not be a symlink: {ptr_path}")

    prev_digest: str | None = None
    raw = _canonical_json_bytes(state)
    digest = _sha256_bytes(raw)
    if not gen_dir.exists():
        # Single atomic first publication: stage seq-000001.json + .sha256 + CURRENT.json
        # in a temp directory, fsync, and rename into place with no intermediate marker.
        if cs_path.exists():
            if allow_corrupt_pointer:
                try:
                    prev_digest = _sha256_file(cs_path, "existing controller state")
                except ValueError:
                    prev_digest = None
            else:
                _old_cs, prev_digest = _read_regular_json(cs_path, "existing controller state")
                _verify_mandatory_sidecar(cs_path, prev_digest, "existing controller state")
        next_seq = 1
        gen_name = f"seq-{next_seq:06d}.json"
        pending_body: dict[str, Any] = {
            "schema": SCHEMA,
            "seq": next_seq,
            "record_file": gen_name,
            "record_sha256": digest,
            "prev_record_sha256": prev_digest,
            "mirror_pending": True,
        }
        pending_env = {**pending_body, "pointer_sha256": _sha256_bytes(_canonical_json_bytes(pending_body))}
        tmp_gen = cs_path.parent / f".{cs_path.name}.generations.init.{os.getpid()}.{secrets.token_hex(6)}"
        try:
            tmp_gen.mkdir(mode=0o700, parents=False, exist_ok=False)
            _atomic_write_0600(tmp_gen / gen_name, raw)
            _atomic_write_0600(tmp_gen / f"{gen_name}.sha256", f"{digest}  {gen_name}\n".encode("utf-8"))
            _atomic_write_0600(tmp_gen / "CURRENT.json", _canonical_json_bytes(pending_env))
            _fsync_dir(tmp_gen)
            if _CONTROL_STATE_WRITE_HOOK is not None:
                _CONTROL_STATE_WRITE_HOOK("before_first_commit", cs_path)
            os.rename(tmp_gen, gen_dir)
            _fsync_dir(cs_path.parent)
        except BaseException:
            if tmp_gen.exists():
                for child in list(tmp_gen.iterdir()):
                    try:
                        child.unlink()
                    except OSError:
                        pass
                try:
                    tmp_gen.rmdir()
                except OSError:
                    pass
            raise
    else:
        max_seq = 0
        for entry in gen_dir.iterdir():
            m = _CTRL_GEN_RE.fullmatch(entry.name)
            if m:
                max_seq = max(max_seq, int(m.group(1)))
        if ptr_path.exists():
            if allow_corrupt_pointer:
                try:
                    ptr_data, _ptr_raw_sha = _read_regular_json(ptr_path, "controller state pointer")
                    p_seq = ptr_data.get("seq")
                    if type(p_seq) is int and p_seq > max_seq:
                        max_seq = p_seq
                    p_sha = ptr_data.get("record_sha256")
                    if isinstance(p_sha, str) and SHA256_RE.fullmatch(p_sha) and cs_path.exists():
                        try:
                            if _sha256_file(cs_path, "existing controller state") == p_sha:
                                prev_digest = p_sha
                        except ValueError:
                            prev_digest = None
                except Exception:
                    prev_digest = None
            else:
                ptr_body, _gen_data, gen_digest = _validate_and_load_committed_generation(cs_path, "controller state")
                p_seq = ptr_body["seq"]
                if p_seq > max_seq:
                    max_seq = p_seq
                prev_digest = gen_digest
        elif allow_corrupt_pointer:
            # Preserve ALL existing seq-*.json files untouched when recording indeterminate failure.
            prev_digest = None
        else:
            raise ValueError(
                f"controller state generations directory exists without CURRENT.json pointer: {gen_dir}"
            )
        next_seq = max_seq + 1
        gen_name = f"seq-{next_seq:06d}.json"
        gen_file = gen_dir / gen_name
        gen_sha = gen_dir / f"{gen_name}.sha256"
        _atomic_write_0600(gen_file, raw)
        _atomic_write_0600(gen_sha, f"{digest}  {gen_name}\n".encode("utf-8"))
        if _CONTROL_STATE_WRITE_HOOK is not None:
            _CONTROL_STATE_WRITE_HOOK("before_commit", cs_path)
        pending_body = {
            "schema": SCHEMA,
            "seq": next_seq,
            "record_file": gen_name,
            "record_sha256": digest,
            "prev_record_sha256": prev_digest,
            "mirror_pending": True,
        }
        pending_env = {**pending_body, "pointer_sha256": _sha256_bytes(_canonical_json_bytes(pending_body))}
        _atomic_write_0600(ptr_path, _canonical_json_bytes(pending_env))

    if _CONTROL_STATE_WRITE_HOOK is not None:
        _CONTROL_STATE_WRITE_HOOK("after_commit", cs_path)

    _atomic_write_0600(cs_path, raw)
    if _CONTROL_STATE_WRITE_HOOK is not None:
        _CONTROL_STATE_WRITE_HOOK("between_state_and_sidecar", cs_path)

    _atomic_write_0600(sha_path, f"{digest}  {cs_path.name}\n".encode("utf-8"))

    committed_body: dict[str, Any] = {
        **pending_body,
        "mirror_pending": False,
    }
    committed_env = {**committed_body, "pointer_sha256": _sha256_bytes(_canonical_json_bytes(committed_body))}
    _atomic_write_0600(ptr_path, _canonical_json_bytes(committed_env))
    return digest


def _read_control_state_atomic(
    cs_path: Path,
    label: str,
    *,
    repair_mirror: bool = False,
) -> tuple[dict[str, Any], str]:
    """Read authoritative controller state, separating detached snapshots from journaled directories."""
    if cs_path.is_symlink():
        raise ValueError(f"{label} path must not be a symlink: {cs_path}")
    sha_path = cs_path.with_name(cs_path.name + ".sha256")
    if sha_path.is_symlink():
        raise ValueError(f"{label} sha256 sidecar must not be a symlink: {sha_path}")
    gen_dir = cs_path.parent / f".{cs_path.name}.generations"
    if gen_dir.is_symlink():
        raise ValueError(f"{label} generations directory must not be a symlink: {gen_dir}")
    if gen_dir.exists() and not gen_dir.is_dir():
        raise ValueError(f"{label} generations path is not a directory: {gen_dir}")
    ptr_path = gen_dir / "CURRENT.json"
    if ptr_path.is_symlink():
        raise ValueError(f"{label} pointer must not be a symlink: {ptr_path}")

    # Case 1: pure detached two-file snapshot or pre-R8 mirror-only copy (no generations directory).
    if not gen_dir.exists():
        cs_data, cs_digest = _read_regular_json(cs_path, label)
        _verify_mandatory_sidecar(cs_path, cs_digest, label)
        return cs_data, cs_digest

    # Case 2: any generations directory without CURRENT.json pointer unconditionally fails closed (R11 H1).
    if not ptr_path.exists():
        raise ValueError(
            f"{label} generations directory exists without CURRENT.json pointer: {gen_dir}"
        )

    # Case 3: authoritative controller directory with CURRENT.json pointer.
    ptr_body, gen_data, gen_digest = _validate_and_load_committed_generation(cs_path, label)
    mirror_pending = ptr_body["mirror_pending"]
    prev_digest = ptr_body.get("prev_record_sha256")

    # Always surface committed REVOKED_INDETERMINATE immediately even if mirror replacement crashed.
    if mirror_pending and (
        gen_data.get("authoritative_state_indeterminate") is True
        or gen_data.get("status") == "REVOKED_INDETERMINATE"
    ):
        if repair_mirror:
            _repair_mirror_to_committed_generation(cs_path, ptr_body, gen_data, gen_digest)
        return gen_data, gen_digest

    cs_exists = cs_path.exists()
    sidecar_exists = sha_path.exists()
    cs_digest: str | None = None
    sidecar_recorded: str | None = None
    if sidecar_exists:
        try:
            raw_sc = _read_regular_bytes(sha_path, f"{label} sha256 sidecar").decode("utf-8").strip()
            tok = raw_sc.split()[0] if raw_sc else ""
            if SHA256_RE.fullmatch(tok):
                sidecar_recorded = tok
        except UnicodeDecodeError:
            sidecar_recorded = None
    if cs_exists:
        _cs_data, cs_digest = _read_regular_json(cs_path, label)

    if not mirror_pending:
        if not cs_exists or cs_digest is None:
            raise ValueError(
                f"{label} compatibility mirror is missing while committed generation {ptr_body['seq']} is finalized"
            )
        _verify_mandatory_sidecar(cs_path, cs_digest, label)
        if cs_digest != gen_digest:
            raise ValueError(
                f"{label} compatibility mirror digest mismatch against committed generation "
                f"{ptr_body['seq']}: mirror={cs_digest}, committed={gen_digest}"
            )
        return gen_data, gen_digest

    # Only accept the 4 exact interrupted-publication mirror states (including initial first-write crash).
    state_first_3_4a = (prev_digest is None) and (not cs_exists) and (not sidecar_exists)
    state_3_4a = (
        prev_digest is not None
        and cs_exists
        and cs_digest == prev_digest
        and sidecar_exists
        and sidecar_recorded == prev_digest
    )
    state_4a_4b = (
        cs_exists
        and cs_digest == gen_digest
        and ((not sidecar_exists) or (prev_digest is not None and sidecar_recorded == prev_digest))
    )
    state_4b_5 = cs_exists and cs_digest == gen_digest and sidecar_exists and sidecar_recorded == gen_digest
    if not (state_first_3_4a or state_3_4a or state_4a_4b or state_4b_5):
        raise ValueError(
            f"{label} sha256 mismatch during pending mirror recovery "
            f"(cs={cs_digest}, sidecar={sidecar_recorded}, committed={gen_digest}, prev={prev_digest})"
        )

    if repair_mirror:
        _repair_mirror_to_committed_generation(cs_path, ptr_body, gen_data, gen_digest)

    return gen_data, gen_digest


@contextlib.contextmanager
def _control_lock(control_dir: Path):
    control_dir.mkdir(parents=True, exist_ok=True)
    lock_path = control_dir / ".control.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


RELEASE_RECORD_REL = "docs/rollout/fork15-release-record.json"
RELEASE_RECORD_REQUIRED_STR = (
    "source_sha",
    "tree_sha",
    "new_version",
    "new_fork_build",
    "paseo_nix_rev",
    "paseo_nix_nar_hash",
    "paseo_nix_release_tag",
    "paseo_nix_tarball_url",
    "paseo_nix_tarball_sri",
    "paseo_nix_tarball_sha256",
)


def _validate_dict_map(value: Any, label: str) -> dict[str, dict[str, Any]]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    for k, v in value.items():
        if not isinstance(k, str) or not k.strip():
            raise ValueError(f"{label} contains non-string or empty key {k!r}")
        if not isinstance(v, dict):
            raise ValueError(f"{label}[{k!r}] must be an object, got {type(v).__name__}")
    return value


def _validate_completed_list(value: Any, label: str) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    for idx, item in enumerate(value):
        if not isinstance(item, dict):
            raise ValueError(f"{label}[{idx}] must be an object, got {type(item).__name__}")
    return value


def load_release_record(repo_root: Path) -> dict[str, Any]:
    path = repo_root.resolve() / RELEASE_RECORD_REL
    record, digest = _read_regular_json(path, "reviewed release record")
    if record.get("schema") != SCHEMA:
        raise ValueError(f"unsupported release record schema: {record.get('schema')!r}")
    for key in RELEASE_RECORD_REQUIRED_STR:
        val = record.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"release record missing non-empty string key {key!r}")
    for key in ("source_sha", "tree_sha", "paseo_nix_rev"):
        if not SHA1_HEX40_RE.fullmatch(record[key]):
            raise ValueError(f"release record key {key!r} must be 40-char lowercase hex")
    if not SRI_SHA256_RE.fullmatch(record["paseo_nix_nar_hash"]):
        raise ValueError("release record key 'paseo_nix_nar_hash' must be SRI sha256-<43 b64 chars>=")
    if not SRI_SHA256_RE.fullmatch(record["paseo_nix_tarball_sri"]):
        raise ValueError("release record key 'paseo_nix_tarball_sri' must be SRI sha256-<43 b64 chars>=")
    if not SHA256_RE.fullmatch(record["paseo_nix_tarball_sha256"]):
        raise ValueError("release record key 'paseo_nix_tarball_sha256' must be 64-char lowercase hex")
    try:
        decoded_hex = base64.b64decode(record["paseo_nix_tarball_sri"][len("sha256-"):], validate=True).hex()
    except (ValueError, Exception) as exc:
        raise ValueError(f"release record paseo_nix_tarball_sri is invalid base64: {exc}") from exc
    if decoded_hex != record["paseo_nix_tarball_sha256"]:
        raise ValueError(
            f"release record paseo_nix_tarball_sri decodes to {decoded_hex!r} != "
            f"paseo_nix_tarball_sha256 {record['paseo_nix_tarball_sha256']!r}"
        )
    if _parse_semver(record["new_version"]) is None:
        raise ValueError(f"release record new_version must be valid semver, got {record['new_version']!r}")
    if not FORK_BUILD_RE.fullmatch(record["new_fork_build"]):
        raise ValueError(f"release record new_fork_build must match 'djbclark fork <N>'")
    return {**record, "_sha256": digest}


def verify_pins_against_release_record(pins: dict[str, Any], repo_root: Path) -> dict[str, Any]:
    record = load_release_record(repo_root)
    for key in ("source_sha", "tree_sha", "new_version", "new_fork_build", "paseo_nix_rev", "paseo_nix_tarball_sha256"):
        if pins.get(key) != record[key]:
            raise ValueError(
                f"pins key {key!r} ({pins.get(key)!r}) != reviewed release record ({record[key]!r})"
            )
    targets = pins.get("linux_deploy_targets")
    if isinstance(targets, dict):
        for host in LINUX_HOSTS:
            entry = targets.get(host)
            if not isinstance(entry, dict):
                raise ValueError(f"pins linux_deploy_targets[{host!r}] must be an object")
            for key in ("paseo_nix_rev", "paseo_nix_nar_hash", "paseo_nix_tarball_sha256"):
                if entry.get(key) != record[key]:
                    raise ValueError(
                        f"pins linux_deploy_targets[{host!r}].{key} ({entry.get(key)!r}) != "
                        f"reviewed release record ({record[key]!r})"
                    )
            if entry.get("evaluated_paseo_src_url") != record["paseo_nix_tarball_url"]:
                raise ValueError(
                    f"pins linux_deploy_targets[{host!r}].evaluated_paseo_src_url "
                    f"({entry.get('evaluated_paseo_src_url')!r}) != reviewed release record ({record['paseo_nix_tarball_url']!r})"
                )
            if entry.get("evaluated_paseo_src_sri") != record["paseo_nix_tarball_sri"]:
                raise ValueError(
                    f"pins linux_deploy_targets[{host!r}].evaluated_paseo_src_sri "
                    f"({entry.get('evaluated_paseo_src_sri')!r}) != reviewed release record ({record['paseo_nix_tarball_sri']!r})"
                )
            ver_marker = f"-paseo-bin-{record['new_version']}"
            if ver_marker not in str(entry.get("evaluated_paseo_package_out_path") or ""):
                raise ValueError(
                    f"pins linux_deploy_targets[{host!r}].evaluated_paseo_package_out_path missing {ver_marker!r}"
                )
            if ver_marker not in str(entry.get("evaluated_paseo_package_drv") or ""):
                raise ValueError(
                    f"pins linux_deploy_targets[{host!r}].evaluated_paseo_package_drv missing {ver_marker!r}"
                )
    return record


def _kit_file_map(repo_root: Path) -> dict[str, str]:
    root = repo_root.resolve()
    files: dict[str, str] = {}

    hook = root / ".ade" / "rollout.toml"
    files[".ade/rollout.toml"] = _sha256_bytes(_read_regular_bytes(hook, ".ade/rollout.toml"))

    docs_dir = root / "docs" / "rollout"
    if not docs_dir.is_dir():
        raise ValueError(f"docs/rollout directory missing under {root}")
    for pattern in ("*.md", "*.toml", "*.json"):
        for path in sorted(docs_dir.glob(pattern)):
            if path.is_dir():
                continue
            rel = path.relative_to(root).as_posix()
            files[rel] = _sha256_bytes(_read_regular_bytes(path, rel))

    scripts_dir = root / "scripts" / "rollout"
    if not scripts_dir.is_dir():
        raise ValueError(f"scripts/rollout directory missing under {root}")
    for path in sorted(scripts_dir.iterdir()):
        if path.name == "__pycache__" or path.suffix == ".pyc" or path.name.startswith("."):
            continue
        if path.is_dir():
            continue
        rel = path.relative_to(root).as_posix()
        files[rel] = _sha256_bytes(_read_regular_bytes(path, rel))

    if len(files) < 5:
        raise ValueError(f"kit file set unexpectedly small ({len(files)} files)")
    return files


def build_kit_manifest(*, repo_root: Path, out_path: Path, now: dt.datetime | None = None) -> dict[str, Any]:
    files = _kit_file_map(repo_root)
    manifest = {
        "schema": SCHEMA,
        "generated_at": _format_utc(now or _utc_now()),
        "files": files,
    }
    digest = _write_json_with_sidecar(out_path, manifest)
    return {
        "ok": True,
        "kit_manifest": str(out_path),
        "kit_manifest_sha256": digest,
        "file_count": len(files),
    }


def verify_kit_manifest(
    *,
    repo_root: Path,
    manifest_path: Path,
    expect_sha256: str | None = None,
) -> dict[str, Any]:
    manifest, digest = _read_regular_json(manifest_path, "kit manifest")
    _verify_mandatory_sidecar(manifest_path, digest, "kit manifest")
    if expect_sha256 is not None and digest != expect_sha256:
        raise ValueError(f"kit manifest digest mismatch: actual={digest}, expected={expect_sha256}")
    if manifest.get("schema") != SCHEMA:
        raise ValueError(f"unsupported kit manifest schema: {manifest.get('schema')!r}")
    expected_files = manifest.get("files")
    if not isinstance(expected_files, dict) or not expected_files:
        raise ValueError("kit manifest missing non-empty files map")
    actual_files = _kit_file_map(repo_root)
    missing = sorted(set(expected_files) - set(actual_files))
    extra = sorted(set(actual_files) - set(expected_files))
    if missing:
        raise ValueError(f"kit missing files from manifest: {missing}")
    if extra:
        raise ValueError(f"kit has unpinned extra files: {extra}")
    mismatched = [rel for rel in sorted(expected_files) if actual_files[rel] != expected_files[rel]]
    if mismatched:
        raise ValueError(f"kit file digest mismatch for: {mismatched}")
    return {
        "ok": True,
        "kit_manifest_sha256": digest,
        "file_count": len(actual_files),
        "files": dict(expected_files),
    }


def _validate_positive_finite(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite number > 0, got {value!r}")
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0:
        raise ValueError(f"{label} must be a finite number > 0, got {value!r}")
    return fval


def _normalize_remote_url(url: str) -> str:
    s = url.strip()
    while s.endswith("/"):
        s = s[:-1]
    if s.endswith(".git"):
        s = s[:-4]
    return s


def _validate_remote_url(url: Any, label: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{label} must be a non-empty remote URL")
    cleaned = url.strip()
    if not REMOTE_URL_RE.fullmatch(cleaned):
        raise ValueError(f"{label} is not an allowed remote URL (https://, ssh://, git@, file://, or /path): {url!r}")
    return cleaned


def _validate_rel_file_path(raw: Any, label: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{label} must be a non-empty relative file path")
    if raw != raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
        raise ValueError(f"{label} must not contain whitespace or control chars: {raw!r}")
    if raw.startswith("/") or "\\" in raw:
        raise ValueError(f"{label} must be a POSIX relative path: {raw!r}")
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"{label} contains forbidden path segment: {raw!r}")
    return raw


def _validate_linux_deploy_remotes(remotes: Any, label: str) -> dict[str, str]:
    if not isinstance(remotes, dict):
        raise ValueError(f"{label} missing linux_deploy_remotes map")
    if set(remotes.keys()) != set(LINUX_HOSTS):
        raise ValueError(
            f"{label} linux_deploy_remotes keys must be exactly {sorted(LINUX_HOSTS)}, got {sorted(remotes.keys())}"
        )
    out: dict[str, str] = {}
    for host in LINUX_HOSTS:
        out[host] = _validate_remote_url(remotes[host], f"{label} linux_deploy_remotes[{host!r}]")
    return out


def _validate_linux_deploy_targets(
    targets: Any,
    remotes: dict[str, str],
    pins: dict[str, Any],
    label: str,
) -> dict[str, dict[str, str]]:
    if not isinstance(targets, dict):
        raise ValueError(f"{label} missing linux_deploy_targets map")
    if set(targets.keys()) != set(LINUX_HOSTS):
        raise ValueError(
            f"{label} linux_deploy_targets keys must be exactly {sorted(LINUX_HOSTS)}, got {sorted(targets.keys())}"
        )
    validated: dict[str, dict[str, str]] = {}
    for host in LINUX_HOSTS:
        entry = targets[host]
        if not isinstance(entry, dict):
            raise ValueError(f"{label} linux_deploy_targets[{host!r}] must be an object")
        if set(entry.keys()) != set(LINUX_DEPLOY_TARGET_KEYS):
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}] keys must be exactly {sorted(LINUX_DEPLOY_TARGET_KEYS)}, "
                f"got {sorted(entry.keys())}"
            )
        remote_url = _validate_remote_url(entry["deploy_remote_url"], f"{label} linux_deploy_targets[{host!r}].deploy_remote_url")
        if _normalize_remote_url(remote_url) != _normalize_remote_url(remotes[host]):
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].deploy_remote_url {remote_url!r} != linux_deploy_remotes[{host!r}] {remotes[host]!r}"
            )
        branch = entry["deploy_branch"]
        if branch != HOST_DEPLOY_BRANCHES[host]:
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].deploy_branch {branch!r} != {HOST_DEPLOY_BRANCHES[host]!r}"
            )
        target_sha = entry["target_sha"]
        if not isinstance(target_sha, str) or not SHA1_HEX40_RE.fullmatch(target_sha):
            raise ValueError(f"{label} linux_deploy_targets[{host!r}].target_sha must be 40-char lowercase hex")
        flake_lock_path = _validate_rel_file_path(
            entry["flake_lock_path"], f"{label} linux_deploy_targets[{host!r}].flake_lock_path"
        )
        nix_rev = entry["paseo_nix_rev"]
        if not isinstance(nix_rev, str) or not SHA1_HEX40_RE.fullmatch(nix_rev):
            raise ValueError(f"{label} linux_deploy_targets[{host!r}].paseo_nix_rev must be 40-char lowercase hex")
        if "paseo_nix_rev" in pins and nix_rev != pins["paseo_nix_rev"]:
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].paseo_nix_rev {nix_rev!r} != pins paseo_nix_rev {pins['paseo_nix_rev']!r}"
            )
        nar_hash = entry["paseo_nix_nar_hash"]
        if not isinstance(nar_hash, str) or not SRI_SHA256_RE.fullmatch(nar_hash):
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].paseo_nix_nar_hash must be SRI sha256-<43 b64 chars>="
            )
        tarball_sha = entry["paseo_nix_tarball_sha256"]
        if not isinstance(tarball_sha, str) or not SHA256_RE.fullmatch(tarball_sha):
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].paseo_nix_tarball_sha256 must be 64-char lowercase hex"
            )
        if "paseo_nix_tarball_sha256" in pins and tarball_sha != pins["paseo_nix_tarball_sha256"]:
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].paseo_nix_tarball_sha256 disagrees with pins"
            )
        eval_out = entry["evaluated_paseo_package_out_path"]
        if not isinstance(eval_out, str) or not NIX_STORE_PKG_RE.fullmatch(eval_out):
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].evaluated_paseo_package_out_path must match /nix/store/<hash>-paseo-bin-..."
            )
        eval_drv = entry["evaluated_paseo_package_drv"]
        if not isinstance(eval_drv, str) or not NIX_STORE_DRV_RE.fullmatch(eval_drv):
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].evaluated_paseo_package_drv must match /nix/store/<hash>-paseo-bin-....drv"
            )
        eval_src_url = entry["evaluated_paseo_src_url"]
        if not isinstance(eval_src_url, str) or not HTTPS_URL_RE.fullmatch(eval_src_url):
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].evaluated_paseo_src_url must be an https:// URL"
            )
        eval_src_sri = entry["evaluated_paseo_src_sri"]
        if not isinstance(eval_src_sri, str) or not SRI_SHA256_RE.fullmatch(eval_src_sri):
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].evaluated_paseo_src_sri must be SRI sha256-<43 b64 chars>="
            )
        try:
            decoded_src_hex = base64.b64decode(eval_src_sri[len("sha256-"):], validate=True).hex()
        except (ValueError, Exception) as exc:
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].evaluated_paseo_src_sri is invalid base64: {exc}"
            ) from exc
        if decoded_src_hex != tarball_sha:
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].evaluated_paseo_src_sri decodes to {decoded_src_hex!r} "
                f"!= paseo_nix_tarball_sha256 {tarball_sha!r}"
            )
        eval_ci = entry["evaluated_toplevel_ci_run"]
        if not isinstance(eval_ci, str) or not HTTPS_URL_RE.fullmatch(eval_ci):
            raise ValueError(
                f"{label} linux_deploy_targets[{host!r}].evaluated_toplevel_ci_run must be an https:// URL"
            )
        validated[host] = {
            "deploy_remote_url": remote_url,
            "deploy_branch": branch,
            "target_sha": target_sha,
            "flake_lock_path": flake_lock_path,
            "paseo_nix_rev": nix_rev,
            "paseo_nix_nar_hash": nar_hash,
            "paseo_nix_tarball_sha256": tarball_sha,
            "evaluated_paseo_package_out_path": eval_out,
            "evaluated_paseo_package_drv": eval_drv,
            "evaluated_paseo_src_url": eval_src_url,
            "evaluated_paseo_src_sri": eval_src_sri,
            "evaluated_toplevel_ci_run": eval_ci,
        }
    return validated


def load_pins(
    pins_file: Path,
    *,
    linux_only: bool = False,
    require_sidecar: bool = False,
) -> tuple[dict[str, Any], str]:
    pins, digest = _read_regular_json(pins_file, "pins file")
    if require_sidecar:
        _verify_mandatory_sidecar(pins_file, digest, "pins file")
    raw_scope = pins.get("rollout_scope")
    is_linux_only = linux_only or (raw_scope == "linux-only")
    if is_linux_only:
        if raw_scope != "linux-only":
            raise ValueError(
                f"linux-only admission requires pins rollout_scope='linux-only', got {raw_scope!r}"
            )
        extra_keys = sorted(set(pins.keys()) - LINUX_ALLOWED_PIN_KEYS)
        if extra_keys:
            raise ValueError(f"linux-only pins file contains unexpected keys: {extra_keys}")
        for key in LINUX_PIN_KEYS:
            val = pins.get(key)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"linux-only pins file missing non-empty string key {key!r}")
            if key in LINUX_SHA256_PIN_KEYS and not SHA256_RE.fullmatch(val):
                raise ValueError(f"linux-only pins file key {key!r} must be a 64-char lowercase hex SHA-256")
            if key in LINUX_HEX40_PIN_KEYS and not SHA1_HEX40_RE.fullmatch(val):
                raise ValueError(f"linux-only pins file key {key!r} must be a 40-char lowercase hex SHA-1 digest")
        if _parse_semver(pins["new_version"]) is None:
            raise ValueError(f"linux-only pins file key 'new_version' must be valid semver, got {pins['new_version']!r}")
        if not FORK_BUILD_RE.fullmatch(pins["new_fork_build"]):
            raise ValueError(
                f"linux-only pins file key 'new_fork_build' must match 'djbclark fork <N>', got {pins['new_fork_build']!r}"
            )
        remotes = _validate_linux_deploy_remotes(pins.get("linux_deploy_remotes"), "linux-only pins file")
        _validate_linux_deploy_targets(pins.get("linux_deploy_targets"), remotes, pins, "linux-only pins file")
        if "operator_signing_public_keys" in pins:
            _validate_operator_signing_public_keys(pins["operator_signing_public_keys"], "linux-only pins file")
        return pins, digest

    if "rollout_scope" in pins and raw_scope != "full":
        raise ValueError(f"full-wave pins file rollout_scope must be 'full' when present, got {raw_scope!r}")
    extra_keys = sorted(set(pins.keys()) - FULL_ALLOWED_PIN_KEYS)
    if extra_keys:
        raise ValueError(f"pins file contains unexpected keys: {extra_keys}")
    for key in PIN_KEYS:
        val = pins.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"pins file missing non-empty string key {key!r}")
        if key in SHA256_PIN_KEYS and not SHA256_RE.fullmatch(val):
            raise ValueError(f"pins file key {key!r} must be a 64-char lowercase hex SHA-256")
        if key in ("source_sha", "tree_sha") and not SHA1_HEX40_RE.fullmatch(val):
            raise ValueError(f"pins file key {key!r} must be a 40-char lowercase hex SHA-1 digest")
        if key == "macos_cdhash" and not CDHASH_RE.fullmatch(val):
            raise ValueError("pins file key 'macos_cdhash' must be a 40- or 64-char lowercase hex CDHash")
    if _parse_semver(pins["new_version"]) is None:
        raise ValueError(f"pins file key 'new_version' must be valid semver, got {pins['new_version']!r}")
    if not FORK_BUILD_RE.fullmatch(pins["new_fork_build"]):
        raise ValueError(
            f"pins file key 'new_fork_build' must match 'djbclark fork <N>', got {pins['new_fork_build']!r}"
        )
    if "paseo_nix_rev" in pins and (not isinstance(pins["paseo_nix_rev"], str) or not SHA1_HEX40_RE.fullmatch(pins["paseo_nix_rev"])):
        raise ValueError("pins file key 'paseo_nix_rev' must be a 40-char lowercase hex SHA-1 digest")
    if "paseo_nix_tarball_sha256" in pins and (
        not isinstance(pins["paseo_nix_tarball_sha256"], str) or not SHA256_RE.fullmatch(pins["paseo_nix_tarball_sha256"])
    ):
        raise ValueError("pins file key 'paseo_nix_tarball_sha256' must be a 64-char lowercase hex SHA-256")
    if "expected_canary_run_dir" in pins and (
        not isinstance(pins["expected_canary_run_dir"], str) or not pins["expected_canary_run_dir"].strip()
    ):
        raise ValueError("pins file key 'expected_canary_run_dir' must be a non-empty string")
    if "linux_deploy_remotes" in pins:
        remotes = _validate_linux_deploy_remotes(pins["linux_deploy_remotes"], "pins file")
        if "linux_deploy_targets" in pins:
            _validate_linux_deploy_targets(pins["linux_deploy_targets"], remotes, pins, "pins file")
    elif "linux_deploy_targets" in pins:
        raise ValueError("pins file linux_deploy_targets requires linux_deploy_remotes")
    if "operator_signing_public_keys" in pins:
        _validate_operator_signing_public_keys(pins["operator_signing_public_keys"], "pins file")
    return pins, digest


def _check_supervisor_obj(obj: Any, label: str, *, require_worker: bool = False) -> dict[str, int]:
    if not isinstance(obj, dict):
        raise ValueError(f"{label} must be an object")
    pid = obj.get("pid")
    start_time = obj.get("start_time") if "start_time" in obj else obj.get("started")
    if type(pid) is not int or pid <= 1:
        raise ValueError(f"{label}.pid must be an int > 1")
    if type(start_time) is not int or start_time <= 0:
        raise ValueError(f"{label}.start_time must be an int > 0")
    out: dict[str, int] = {"pid": pid, "start_time": start_time}
    if require_worker:
        wpid = obj.get("worker_pid")
        if type(wpid) is not int or wpid <= 1:
            raise ValueError(f"{label}.worker_pid must be an int > 1")
        out["worker_pid"] = wpid
    return out


def _is_nested_under(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _extract_observed_at(data: dict[str, Any], label: str) -> dt.datetime:
    raw = data.get("observed_at") or data.get("observed_utc") or data.get("captured_at_utc") or data.get("checked_at")
    return _parse_utc(raw, f"{label}.observed_at")


def _default_codesign(app_path: Path) -> str:
    proc = subprocess.run(
        ["/usr/bin/codesign", "-dv", "--verbose=4", str(app_path)],
        capture_output=True, text=True, timeout=20, check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"codesign -dv failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()[:200]}")
    return proc.stderr + "\n" + proc.stdout


def _default_cert_sha256(app_path: Path) -> str:
    tmp_dir = Path(tempfile.mkdtemp(prefix="paseo-cert-extract-"))
    try:
        prefix = str(tmp_dir / "cert-")
        proc = subprocess.run(
            ["/usr/bin/codesign", "-d", f"--extract-certificates={prefix}", str(app_path)],
            capture_output=True, text=True, timeout=20, check=False,
        )
        if proc.returncode != 0:
            raise ValueError(
                f"codesign --extract-certificates failed ({proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()[:200]}"
            )
        leaf = tmp_dir / "cert-0"
        if not leaf.is_file() or leaf.is_symlink():
            raise ValueError("codesign --extract-certificates did not emit a leaf certificate (cert-0)")
        fp = subprocess.run(
            ["/usr/bin/openssl", "x509", "-inform", "DER", "-in", str(leaf), "-noout", "-fingerprint", "-sha256"],
            capture_output=True, text=True, timeout=20, check=False,
        )
        if fp.returncode != 0:
            raise ValueError(
                f"openssl x509 -fingerprint failed ({fp.returncode}): {(fp.stderr or fp.stdout).strip()[:200]}"
            )
        raw = fp.stdout.strip()
        if "=" not in raw:
            raise ValueError(f"unexpected openssl fingerprint output: {raw!r}")
        normalized = raw.split("=", 1)[1].strip().replace(":", "").lower()
        if not SHA256_RE.match(normalized):
            raise ValueError(f"invalid extracted certificate SHA-256: {normalized!r}")
        return normalized
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def inspect_updater_bundle(
    *,
    host: str,
    app_path: Path,
    zip_path: Path,
    paseo_home: Path,
    run_dir: str,
    log_file: Path,
    out_path: Path,
    codesign_fn=_default_codesign,
    cert_sha256_fn=_default_cert_sha256,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Host-common (mac and bigmac) real on-disk bundle & updater-inert inspection."""
    if host not in MAC_HOSTS:
        raise ValueError(f"inspect-updater-bundle host must be one of {MAC_HOSTS}, got {host!r}")
    if not app_path.is_dir():
        raise ValueError(f"app_path is not an existing bundle directory: {app_path}")
    if not paseo_home.is_dir():
        raise ValueError(f"paseo_home is not an existing directory: {paseo_home}")

    resources = app_path / "Contents" / "Resources"
    app_update_yml = resources / "app-update.yml"
    if app_update_yml.exists() or app_update_yml.is_symlink():
        raise ValueError(f"updater feed config app-update.yml must be absent: {app_update_yml}")

    disable_marker = resources / "disable-app-updates"
    if not disable_marker.is_file() or disable_marker.is_symlink():
        raise ValueError(f"regular disable-app-updates marker is missing: {disable_marker}")

    observed_asar_sha256 = _sha256_file(resources / "app.asar", "installed app.asar")
    observed_zip_sha256 = _sha256_file(zip_path, "signed macOS ZIP")

    cs_out = codesign_fn(app_path)
    cdhash = None
    team_id = None
    for line in cs_out.splitlines():
        if line.startswith("CDHash="):
            cdhash = line.split("=", 1)[1].strip()
        elif line.startswith("TeamIdentifier="):
            team_id = line.split("=", 1)[1].strip()
    if not cdhash or not CDHASH_RE.fullmatch(cdhash):
        raise ValueError(f"codesign did not yield a valid CDHash: {cdhash!r}")
    if not team_id:
        raise ValueError("codesign did not yield a non-empty TeamIdentifier")
    cert_sha256 = str(cert_sha256_fn(app_path)).strip().replace(":", "").lower()
    if not SHA256_RE.match(cert_sha256):
        raise ValueError(f"codesign leaf certificate did not yield a valid SHA-256: {cert_sha256!r}")

    log_text = _read_regular_bytes(log_file, "updater/main log").decode("utf-8", errors="replace")
    bad_match = BAD_UPDATER_LOG_RE.search(log_text)
    if bad_match is not None:
        raise ValueError(f"updater log is not clean: matched forbidden pattern {bad_match.group(0)!r}")

    server_id = None
    supervisor_pid = None
    pid_file = paseo_home / "paseo.pid"
    if pid_file.is_file() and not pid_file.is_symlink():
        lock = json.loads(pid_file.read_text(encoding="utf-8"))
        if isinstance(lock, dict):
            if isinstance(lock.get("serverId"), str) and lock["serverId"].strip():
                server_id = lock["serverId"].strip()
            if type(lock.get("pid")) is int and lock["pid"] > 1:
                supervisor_pid = lock["pid"]
    if not server_id:
        sid_file = paseo_home / "server-id"
        if sid_file.is_file() and not sid_file.is_symlink():
            server_id = sid_file.read_text(encoding="utf-8").strip()
    expected_sid = MAC_SERVER_IDS[host]
    if server_id != expected_sid:
        raise ValueError(f"observed server_id {server_id!r} != expected {expected_sid!r} for host {host!r}")

    evidence = {
        "schema": SCHEMA,
        "ok": True,
        "observed_at": _format_utc(now or _utc_now()),
        "host": host,
        "server_id": server_id,
        "paseo_home": str(paseo_home),
        "run_dir": run_dir,
        "supervisor_pid": supervisor_pid,
        "app_path": str(app_path),
        "zip_path": str(zip_path),
        "app_update_yml_absent": True,
        "disable_marker_present": True,
        "updater_log_clean": True,
        "observed_asar_sha256": observed_asar_sha256,
        "observed_zip_sha256": observed_zip_sha256,
        "observed_cdhash": cdhash,
        "observed_team_id": team_id,
        "observed_cert_sha256": cert_sha256,
    }
    _atomic_write_0600(out_path, (json.dumps(evidence, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return evidence


def record_smoke_receipt(
    *,
    host: str,
    run_dir: str,
    paseo_home: str,
    readiness_after: Path,
    smoke_log: Path,
    pins_file: Path,
    out_path: Path,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if host != CANARY_HOST:
        raise ValueError(f"record-smoke host must be {CANARY_HOST!r}, got {host!r}")
    pins, _ = load_pins(pins_file)
    r_data, r_sha = _read_regular_json(readiness_after, "readiness-after")
    if r_data.get("ok") is not True or r_data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError("readiness-after must report ok=True and server_id=srv_Tx7RCZhoP1fs")
    if r_data.get("paseo_home") != paseo_home:
        raise ValueError(f"readiness-after paseo_home {r_data.get('paseo_home')!r} != {paseo_home!r}")
    sup = _check_supervisor_obj(r_data.get("after_supervisor"), "readiness-after.after_supervisor", require_worker=True)

    log_bytes = _read_regular_bytes(smoke_log, "smoke log")
    log_text = log_bytes.decode("utf-8", errors="replace")
    if "SMOKE PASS" not in log_text:
        raise ValueError("smoke log does not contain 'SMOKE PASS'")
    if "ROLLBACK TRIGGER" in log_text or "\nFAIL " in log_text or log_text.startswith("FAIL "):
        raise ValueError("smoke log contains FAIL or ROLLBACK TRIGGER")

    receipt = {
        "schema": SCHEMA,
        "ok": True,
        "observed_at": _format_utc(now or _utc_now()),
        "host": CANARY_HOST,
        "server_id": CANARY_SERVER_ID,
        "paseo_home": paseo_home,
        "run_dir": run_dir,
        "supervisor": sup,
        "readiness_after_sha256": r_sha,
        "smoke_log_sha256": _sha256_bytes(log_bytes),
        "version": pins["new_version"],
        "fork_build": pins["new_fork_build"],
        "cdhash": pins["macos_cdhash"],
        "asar_sha256": pins["macos_asar_sha256"],
    }
    _atomic_write_0600(out_path, (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return receipt


def record_online_quit_receipt(
    *,
    host: str = CANARY_HOST,
    run_dir: str,
    online_run_dir: str,
    paseo_home: str,
    pre_quit_capture: Path,
    post_quit_readiness: Path,
    updater_evidence: Path,
    pins_file: Path,
    out_path: Path,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if host != CANARY_HOST:
        raise ValueError(f"record-online-quit host must be {CANARY_HOST!r}, got {host!r}")
    if not online_run_dir.strip() or online_run_dir == run_dir or _is_nested_under(Path(online_run_dir), Path(run_dir)):
        raise ValueError("online_run_dir must be a distinct sibling directory, never equal to or nested under run_dir")

    pins, _ = load_pins(pins_file)
    pre_data, pre_sha = _read_regular_json(pre_quit_capture, "pre-quit capture")
    if pre_data.get("paseo_home") != paseo_home:
        raise ValueError(f"pre-quit capture paseo_home {pre_data.get('paseo_home')!r} != {paseo_home!r}")
    if pre_data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError(f"pre-quit capture server_id {pre_data.get('server_id')!r} != {CANARY_SERVER_ID!r}")
    pre_sup = _check_supervisor_obj(pre_data.get("supervisor"), "pre-quit capture supervisor")

    pqr_data, pqr_sha = _read_regular_json(post_quit_readiness, "post-quit readiness")
    if pqr_data.get("ok") is not True or pqr_data.get("restarts") != 0:
        raise ValueError("post-quit readiness must report ok=True and restarts=0")
    if pqr_data.get("server_id") != CANARY_SERVER_ID or pqr_data.get("paseo_home") != paseo_home:
        raise ValueError("post-quit readiness server_id or paseo_home mismatch")
    pqr_before = _check_supervisor_obj(pqr_data.get("before_supervisor"), "post-quit before_supervisor")
    pqr_after = _check_supervisor_obj(
        pqr_data.get("after_supervisor"), "post-quit after_supervisor", require_worker=True
    )
    if pqr_before != pre_sup:
        raise ValueError("post-quit readiness before_supervisor disagrees with pre-quit capture supervisor")
    if pqr_after["pid"] == pqr_before["pid"] or pqr_after["start_time"] <= pqr_before["start_time"]:
        raise ValueError("post-quit readiness did not prove a new relaunched supervisor after online quit")

    # Real observed updater & bundle evidence (NEVER copied from pins!)
    ue_data, ue_sha = _read_regular_json(updater_evidence, "updater-inert evidence")
    if ue_data.get("ok") is not True:
        raise ValueError("updater-inert evidence ok must be True")
    if ue_data.get("host") != CANARY_HOST or ue_data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError("updater-inert evidence host or server_id mismatch")
    if ue_data.get("paseo_home") != paseo_home or ue_data.get("run_dir") != online_run_dir:
        raise ValueError("updater-inert evidence paseo_home or run_dir mismatch")
    if ue_data.get("app_update_yml_absent") is not True:
        raise ValueError("updater-inert evidence reports app-update.yml is not absent")
    if ue_data.get("disable_marker_present") is not True:
        raise ValueError("updater-inert evidence reports disable-app-updates marker is not present")
    if ue_data.get("updater_log_clean") is not True:
        raise ValueError("updater-inert evidence reports dirty updater log")

    obs_asar = ue_data.get("observed_asar_sha256")
    obs_zip = ue_data.get("observed_zip_sha256")
    obs_cdhash = ue_data.get("observed_cdhash")
    obs_team = ue_data.get("observed_team_id")
    obs_cert_sha256 = ue_data.get("observed_cert_sha256")
    if obs_asar != pins["macos_asar_sha256"]:
        raise ValueError(f"observed_asar_sha256 {obs_asar!r} != pinned {pins['macos_asar_sha256']!r}")
    if obs_zip != pins["macos_zip_sha256"]:
        raise ValueError(f"observed_zip_sha256 {obs_zip!r} != pinned {pins['macos_zip_sha256']!r}")
    if obs_cdhash != pins["macos_cdhash"]:
        raise ValueError(f"observed_cdhash {obs_cdhash!r} != pinned {pins['macos_cdhash']!r}")
    if obs_team != pins["macos_team_id"]:
        raise ValueError(f"observed_team_id {obs_team!r} != pinned {pins['macos_team_id']!r}")
    if obs_cert_sha256 != pins["macos_cert_sha256"]:
        raise ValueError(f"observed_cert_sha256 {obs_cert_sha256!r} != pinned {pins['macos_cert_sha256']!r}")

    receipt = {
        "schema": SCHEMA,
        "ok": True,
        "observed_at": _format_utc(now or _utc_now()),
        "host": CANARY_HOST,
        "server_id": CANARY_SERVER_ID,
        "paseo_home": paseo_home,
        "run_dir": run_dir,
        "online_run_dir": online_run_dir,
        "before_supervisor": pqr_before,
        "after_supervisor": pqr_after,
        "pre_quit_capture_sha256": pre_sha,
        "post_quit_readiness_path": str(post_quit_readiness),
        "post_quit_readiness_sha256": pqr_sha,
        "updater_evidence_path": str(updater_evidence),
        "updater_evidence_sha256": ue_sha,
        "app_update_yml_absent": True,
        "disable_marker_present": True,
        "updater_log_clean": True,
        "observed_asar_sha256": obs_asar,
        "observed_zip_sha256": obs_zip,
        "observed_cdhash": obs_cdhash,
        "observed_team_id": obs_team,
        "observed_cert_sha256": obs_cert_sha256,
        "updater_inert": True,
    }
    _atomic_write_0600(out_path, (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return receipt


def produce_receipt(
    *,
    rollout_id: str,
    run_dir: str,
    pins_file: Path,
    before_identity: Path,
    readiness_after: Path,
    after_identity: Path,
    plugin_inventory: Path,
    smoke_receipt: Path,
    pre_quit_capture: Path,
    post_quit_readiness: Path,
    online_quit_receipt: Path,
    out_path: Path,
    host: str = CANARY_HOST,
    server_id: str = CANARY_SERVER_ID,
    max_evidence_age_hours: float = DEFAULT_MAX_EVIDENCE_AGE_HOURS,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if not isinstance(rollout_id, str) or not rollout_id.strip():
        raise ValueError("rollout_id must be a non-empty string")
    if not isinstance(run_dir, str) or not run_dir.strip():
        raise ValueError("run_dir must be a non-empty string")
    if host != CANARY_HOST:
        raise ValueError(f"canary receipt host must be {CANARY_HOST!r}, got {host!r}")
    if server_id != CANARY_SERVER_ID:
        raise ValueError(f"canary receipt server_id must be {CANARY_SERVER_ID!r}, got {server_id!r}")
    _validate_positive_finite(max_evidence_age_hours, "max_evidence_age_hours")

    pins, pins_sha = load_pins(pins_file)
    if pins["rollout_id"] != rollout_id:
        raise ValueError(f"rollout_id {rollout_id!r} disagrees with pins file rollout_id {pins['rollout_id']!r}")

    # 1. before_identity
    bi_data, bi_sha = _read_regular_json(before_identity, "before-identity")
    if bi_data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError(f"before-identity server_id {bi_data.get('server_id')!r} != {CANARY_SERVER_ID!r}")
    paseo_home = bi_data.get("paseo_home")
    if not isinstance(paseo_home, str) or not paseo_home.strip():
        raise ValueError("before-identity missing non-empty paseo_home")
    bi_pid = bi_data.get("supervisor_pid")
    if type(bi_pid) is not int or bi_pid <= 1:
        raise ValueError("before-identity missing valid supervisor_pid")
    ts_bi = _extract_observed_at(bi_data, "before-identity")

    # 2. initial readiness_after
    r_data, r_sha = _read_regular_json(readiness_after, "readiness-after")
    if r_data.get("ok") is not True or r_data.get("restarts") != 0:
        raise ValueError("readiness-after must report ok=True and restarts=0")
    if r_data.get("server_id") != CANARY_SERVER_ID or r_data.get("paseo_home") != paseo_home:
        raise ValueError("readiness-after server_id or paseo_home disagrees with before-identity")
    r_before = _check_supervisor_obj(r_data.get("before_supervisor"), "readiness-after.before_supervisor")
    r_after = _check_supervisor_obj(
        r_data.get("after_supervisor"), "readiness-after.after_supervisor", require_worker=True
    )
    if r_before["pid"] != bi_pid:
        raise ValueError(
            f"broken lineage: readiness-after before_supervisor.pid {r_before['pid']} != before-identity pid {bi_pid}"
        )
    if r_after["pid"] == r_before["pid"] or r_after["start_time"] <= r_before["start_time"]:
        raise ValueError("readiness-after did not observe a new supervisor activation")
    ts_r = _extract_observed_at(r_data, "readiness-after")

    # 3. after_identity (--compare)
    ai_data, ai_sha = _read_regular_json(after_identity, "after-identity")
    if ai_data.get("ok") is not True or ai_data.get("match") is not True or ai_data.get("differences") != []:
        raise ValueError("after-identity must report ok=True, match=True, differences=[]")
    if ai_data.get("server_id") != CANARY_SERVER_ID or ai_data.get("paseo_home") != paseo_home:
        raise ValueError("after-identity server_id or paseo_home mismatch")
    ai_pid = ai_data.get("supervisor_pid") or (
        ai_data.get("supervisor", {}).get("pid") if isinstance(ai_data.get("supervisor"), dict) else None
    )
    if ai_pid != r_after["pid"]:
        raise ValueError(
            f"broken supervisor lineage: after-identity pid {ai_pid!r} != initial activation pid {r_after['pid']}"
        )
    ts_ai = _extract_observed_at(ai_data, "after-identity")

    # 4. plugin_inventory
    p_data, p_sha = _read_regular_json(plugin_inventory, "plugin-inventory")
    if p_data.get("ok") is not True or p_data.get("status") != "PASS":
        raise ValueError("plugin-inventory must report ok=True and status='PASS'")
    if p_data.get("host") != CANARY_HOST or p_data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError("plugin-inventory host or server_id mismatch")
    if p_data.get("paseo_home") != paseo_home:
        raise ValueError(f"plugin-inventory paseo_home {p_data.get('paseo_home')!r} != {paseo_home!r}")
    p_pid = p_data.get("supervisor_pid") or (
        p_data.get("supervisor", {}).get("pid") if isinstance(p_data.get("supervisor"), dict) else None
    )
    if p_pid != r_after["pid"]:
        raise ValueError(
            f"broken supervisor lineage: plugin-inventory pid {p_pid!r} != initial activation pid {r_after['pid']}"
        )
    plugins = p_data.get("plugins")
    if not isinstance(plugins, list) or not plugins:
        raise ValueError("plugin-inventory missing non-empty plugins list")
    vitals = next((p for p in plugins if isinstance(p, dict) and p.get("id") == "vitals"), None)
    if vitals is None or vitals.get("outcome") != "current":
        raise ValueError("plugin-inventory missing required mac plugin 'vitals' with outcome='current'")
    v_ver = _parse_semver(vitals.get("version"))
    min_v = _parse_semver("1.3.1")
    assert min_v is not None
    if v_ver is None or not _semver_gte(v_ver, min_v):
        raise ValueError(f"plugin-inventory vitals version {vitals.get('version')!r} < 1.3.1 (SemVer precedence)")
    ts_p = _extract_observed_at(p_data, "plugin-inventory")

    # 5. smoke_receipt
    s_data, s_sha = _read_regular_json(smoke_receipt, "smoke-receipt")
    if s_data.get("ok") is not True:
        raise ValueError("smoke-receipt ok must be True")
    if s_data.get("host") != CANARY_HOST or s_data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError("smoke-receipt host or server_id mismatch")
    if s_data.get("paseo_home") != paseo_home or s_data.get("run_dir") != run_dir:
        raise ValueError("smoke-receipt paseo_home or run_dir mismatch")
    s_sup = _check_supervisor_obj(s_data.get("supervisor"), "smoke-receipt.supervisor", require_worker=True)
    if s_sup != r_after:
        raise ValueError(f"broken supervisor lineage: smoke supervisor {s_sup} != initial activation {r_after}")
    if (
        s_data.get("version") != pins["new_version"]
        or s_data.get("fork_build") != pins["new_fork_build"]
        or s_data.get("cdhash") != pins["macos_cdhash"]
        or s_data.get("asar_sha256") != pins["macos_asar_sha256"]
    ):
        raise ValueError("smoke-receipt artifact pins disagree with pins_file")
    ts_s = _extract_observed_at(s_data, "smoke-receipt")

    # 6. Step 9b pre_quit_capture
    pq_data, pq_sha = _read_regular_json(pre_quit_capture, "pre-quit-capture")
    if pq_data.get("paseo_home") != paseo_home or pq_data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError("pre-quit-capture paseo_home or server_id mismatch")
    pq_sup = _check_supervisor_obj(pq_data.get("supervisor"), "pre-quit-capture.supervisor")
    if pq_sup != {"pid": r_after["pid"], "start_time": r_after["start_time"]}:
        raise ValueError(
            f"broken supervisor lineage: pre-quit capture {pq_sup} != initial activation "
            f"{ {'pid': r_after['pid'], 'start_time': r_after['start_time']} }"
        )
    ts_pq = _extract_observed_at(pq_data, "pre-quit-capture")

    # 7. Step 9b post_quit_readiness
    pqr_data, pqr_sha = _read_regular_json(post_quit_readiness, "post-quit-readiness")
    if pqr_data.get("ok") is not True or pqr_data.get("restarts") != 0:
        raise ValueError("post-quit-readiness must report ok=True and restarts=0")
    if pqr_data.get("server_id") != CANARY_SERVER_ID or pqr_data.get("paseo_home") != paseo_home:
        raise ValueError("post-quit-readiness server_id or paseo_home mismatch")
    pqr_before = _check_supervisor_obj(pqr_data.get("before_supervisor"), "post-quit-readiness.before_supervisor")
    pqr_after = _check_supervisor_obj(
        pqr_data.get("after_supervisor"), "post-quit-readiness.after_supervisor", require_worker=True
    )
    if pqr_before != pq_sup:
        raise ValueError("broken supervisor lineage: post-quit before_supervisor != pre-quit capture")
    if pqr_after["pid"] == pqr_before["pid"] or pqr_after["start_time"] <= pqr_before["start_time"]:
        raise ValueError("post-quit-readiness must prove a new relaunched supervisor after online quit")
    ts_pqr = _extract_observed_at(pqr_data, "post-quit-readiness")

    # 8. Step 9b online_quit_receipt (carrying real observed updater & bundle evidence)
    oq_data, oq_sha = _read_regular_json(online_quit_receipt, "online-quit-receipt")
    if (
        oq_data.get("ok") is not True
        or oq_data.get("updater_inert") is not True
        or oq_data.get("app_update_yml_absent") is not True
        or oq_data.get("disable_marker_present") is not True
        or oq_data.get("updater_log_clean") is not True
    ):
        raise ValueError("online-quit-receipt missing verified observed updater-inert evidence")
    ue_sha = oq_data.get("updater_evidence_sha256")
    if not isinstance(ue_sha, str) or not SHA256_RE.match(ue_sha):
        raise ValueError("online-quit-receipt missing valid 64-hex updater_evidence_sha256")
    if oq_data.get("server_id") != CANARY_SERVER_ID or oq_data.get("paseo_home") != paseo_home:
        raise ValueError("online-quit-receipt server_id or paseo_home mismatch")
    if oq_data.get("run_dir") != run_dir:
        raise ValueError(f"online-quit-receipt run_dir {oq_data.get('run_dir')!r} != {run_dir!r}")
    online_run_dir = oq_data.get("online_run_dir")
    if (
        not isinstance(online_run_dir, str)
        or not online_run_dir.strip()
        or online_run_dir == run_dir
        or _is_nested_under(Path(online_run_dir), Path(run_dir))
    ):
        raise ValueError("online-quit-receipt online_run_dir must be a distinct sibling of run_dir")
    oq_before = _check_supervisor_obj(oq_data.get("before_supervisor"), "online-quit.before_supervisor")
    oq_after = _check_supervisor_obj(
        oq_data.get("after_supervisor"), "online-quit.after_supervisor", require_worker=True
    )
    if oq_before != pqr_before or oq_after != pqr_after:
        raise ValueError("online-quit-receipt supervisor lineage disagrees with post-quit-readiness")
    if oq_data.get("pre_quit_capture_sha256") != pq_sha:
        raise ValueError("online-quit-receipt pre_quit_capture_sha256 mismatch")
    if oq_data.get("post_quit_readiness_sha256") != pqr_sha:
        raise ValueError("online-quit-receipt post_quit_readiness_sha256 mismatch")
    if (
        oq_data.get("observed_asar_sha256") != pins["macos_asar_sha256"]
        or oq_data.get("observed_zip_sha256") != pins["macos_zip_sha256"]
        or oq_data.get("observed_cdhash") != pins["macos_cdhash"]
        or oq_data.get("observed_team_id") != pins["macos_team_id"]
        or oq_data.get("observed_cert_sha256") != pins["macos_cert_sha256"]
    ):
        raise ValueError("online-quit-receipt observed bundle hashes disagree with pins_file")
    ts_oq = _extract_observed_at(oq_data, "online-quit-receipt")

    # Enforce monotonic observed_at chain, bounded run span, AND fresh final observation!
    chain = [
        ("before_identity", ts_bi),
        ("readiness", ts_r),
        ("after_identity", ts_ai),
        ("plugins", ts_p),
        ("smoke", ts_s),
        ("pre_quit_capture", ts_pq),
        ("post_quit_readiness", ts_pqr),
        ("online_quit", ts_oq),
    ]
    for (prev_name, prev_ts), (cur_name, cur_ts) in zip(chain[:-1], chain[1:]):
        if cur_ts < prev_ts:
            raise ValueError(
                f"out-of-order observed_at timestamps: {cur_name} ({_format_utc(cur_ts)}) "
                f"precedes {prev_name} ({_format_utc(prev_ts)})"
            )
    span_hours = (ts_oq - ts_bi).total_seconds() / 3600.0
    if span_hours > MAX_RUN_SPAN_HOURS:
        raise ValueError(
            f"evidence span {span_hours:.2f}h exceeds bounded run window ({MAX_RUN_SPAN_HOURS:g}h)"
        )

    current = (now or _utc_now()).astimezone(dt.timezone.utc)
    if (current - ts_oq).total_seconds() < -MAX_FUTURE_SKEW_SECONDS:
        raise ValueError(f"final_observed_at {_format_utc(ts_oq)} is in the future")
    evidence_age_hours = (current - ts_oq).total_seconds() / 3600.0
    if evidence_age_hours > max_evidence_age_hours:
        raise ValueError(
            f"refusing to restamp stale evidence chain: final_observed_at age "
            f"{evidence_age_hours:.2f}h exceeds max_evidence_age_hours={max_evidence_age_hours:g}"
        )

    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "status": "PASS",
        "rollout_id": rollout_id,
        "run_dir": run_dir,
        "online_run_dir": online_run_dir,
        "paseo_home": paseo_home,
        "host": CANARY_HOST,
        "server_id": CANARY_SERVER_ID,
        "initial_activation_supervisor": r_after,
        "post_quit_supervisor": pqr_after,
        "first_observed_at": _format_utc(ts_bi),
        "final_observed_at": _format_utc(ts_oq),
        "produced_at": _format_utc(current),
        "pins_sha256": pins_sha,
        "observed_bundle": {
            "asar_sha256": oq_data["observed_asar_sha256"],
            "zip_sha256": oq_data["observed_zip_sha256"],
            "cdhash": oq_data["observed_cdhash"],
            "team_id": oq_data["observed_team_id"],
            "cert_sha256": oq_data["observed_cert_sha256"],
            "updater_evidence_sha256": ue_sha,
        },
        **{key: pins[key] for key in PIN_KEYS},
        "evidence": {
            "before_identity": {"status": "PASS", "sha256": bi_sha, "observed_at": _format_utc(ts_bi), "file": before_identity.name},
            "readiness": {"status": "PASS", "sha256": r_sha, "observed_at": _format_utc(ts_r), "file": readiness_after.name},
            "after_identity": {"status": "PASS", "sha256": ai_sha, "observed_at": _format_utc(ts_ai), "file": after_identity.name},
            "plugins": {"status": "PASS", "sha256": p_sha, "observed_at": _format_utc(ts_p), "file": plugin_inventory.name},
            "smoke": {"status": "PASS", "sha256": s_sha, "observed_at": _format_utc(ts_s), "file": smoke_receipt.name},
            "pre_quit_capture": {"status": "PASS", "sha256": pq_sha, "observed_at": _format_utc(ts_pq), "file": pre_quit_capture.name},
            "post_quit_readiness": {"status": "PASS", "sha256": pqr_sha, "observed_at": _format_utc(ts_pqr), "file": post_quit_readiness.name},
            "online_quit": {"status": "PASS", "sha256": oq_sha, "observed_at": _format_utc(ts_oq), "file": online_quit_receipt.name},
        },
    }
    _write_json_with_sidecar(out_path, receipt)
    return receipt


def _now_utc(
    clock: Callable[[], dt.datetime] | None = None,
    now: dt.datetime | None = None,
) -> dt.datetime:
    if clock is not None:
        return clock().astimezone(dt.timezone.utc)
    if now is not None:
        return now.astimezone(dt.timezone.utc)
    return _utc_now()


def verify_control_state(
    *,
    control_state_path: Path,
    pins: dict[str, Any],
    pins_sha: str,
    host: str,
    max_age_minutes: float = DEFAULT_CONTROL_MAX_AGE_MINUTES,
    require_offline_handoff: bool = False,
    expect_rollout_id: str | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    _validate_positive_finite(max_age_minutes, "control_max_age_minutes")
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"downstream host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")

    state, digest = _read_control_state_atomic(control_state_path, "controller state", repair_mirror=False)
    _require_determinate_controller_state(state, "verify_control_state")

    if state.get("schema") != SCHEMA:
        raise ValueError(f"unsupported controller state schema: {state.get('schema')!r}")
    if type(state.get("generation")) is not int or state["generation"] < 1:
        raise ValueError(f"controller state generation must be an int >= 1, got {state.get('generation')!r}")
    if type(state.get("revoked")) is not bool:
        raise ValueError(f"controller state revoked must be a bool, got {state.get('revoked')!r}")
    _validate_dict_map(state.get("grants"), "controller state grants")
    _validate_dict_map(state.get("in_flight"), "controller state in_flight")
    _validate_completed_list(state.get("completed_operations"), "controller state completed_operations")

    if state["revoked"] is True or state.get("status") != "ADMITTED":
        who = state.get("revoked_by_host") or "controller"
        why = state.get("revoked_reason") or f"status={state.get('status')!r}"
        raise ValueError(f"downstream admission revoked by {who} at {state.get('updated_at')}: {why}")

    rollout_id = state.get("rollout_id")
    if rollout_id != pins["rollout_id"]:
        raise ValueError(f"controller rollout_id {rollout_id!r} != pins {pins['rollout_id']!r}")
    if expect_rollout_id is not None and rollout_id != expect_rollout_id:
        raise ValueError(f"controller rollout_id {rollout_id!r} != expected {expect_rollout_id!r}")
    if state.get("pins_sha256") != pins_sha:
        raise ValueError(f"controller pins_sha256 {state.get('pins_sha256')!r} != actual {pins_sha!r}")
    if state.get("kit_manifest_sha256") != pins["kit_manifest_sha256"]:
        raise ValueError("controller kit_manifest_sha256 disagrees with pins")

    admitted = state.get("admitted_hosts")
    if (
        not isinstance(admitted, list)
        or not admitted
        or any(not isinstance(h, str) or not h.strip() for h in admitted)
        or len(set(admitted)) != len(admitted)
    ):
        raise ValueError(f"controller admitted_hosts must be a non-empty list of unique host strings, got {admitted!r}")
    handoff = state.get("offline_handoff_approved_hosts")
    if (
        not isinstance(handoff, list)
        or any(not isinstance(h, str) or not h.strip() for h in handoff)
        or len(set(handoff)) != len(handoff)
    ):
        raise ValueError(
            f"controller offline_handoff_approved_hosts must be a list of unique host strings, got {handoff!r}"
        )

    is_linux_only = pins.get("rollout_scope") == "linux-only"
    if is_linux_only:
        if host not in LINUX_HOSTS:
            raise ValueError(f"linux-only control state refuses host {host!r} (allowed: {LINUX_HOSTS})")
        if state.get("rollout_scope") != "linux-only":
            raise ValueError(
                f"controller state rollout_scope {state.get('rollout_scope')!r} != pins 'linux-only'"
            )
        if state.get("expected_canary_run_dir") is not None:
            raise ValueError("linux-only control state must have expected_canary_run_dir=null")
        expected_canary_run_dir = None
        if any(h not in LINUX_HOSTS for h in admitted):
            raise ValueError(f"linux-only admitted_hosts must be a non-empty subset of {LINUX_HOSTS}, got {admitted!r}")
        if host not in admitted:
            raise ValueError(f"host {host!r} is not in controller admitted_hosts {admitted!r}")
        if handoff:
            raise ValueError(f"linux-only control state refuses offline_handoff_approved_hosts {handoff!r}")
        if require_offline_handoff:
            raise ValueError("offline handoff is not supported in linux-only rollout scope")
    else:
        if "rollout_scope" in state and state.get("rollout_scope") != "full":
            raise ValueError(
                f"full-wave control state rollout_scope must be 'full' when present, got {state.get('rollout_scope')!r}"
            )
        expected_canary_run_dir = state.get("expected_canary_run_dir")
        if not isinstance(expected_canary_run_dir, str) or not expected_canary_run_dir.strip():
            raise ValueError("controller state missing mandatory non-empty expected_canary_run_dir")
        expected_canary_run_dir = expected_canary_run_dir.strip()

        if any(h not in DOWNSTREAM_HOSTS for h in admitted):
            raise ValueError(f"admitted_hosts must be a subset of {DOWNSTREAM_HOSTS}, got {admitted!r}")
        if host not in admitted:
            raise ValueError(f"host {host!r} is not in controller admitted_hosts {admitted!r}")
        if any(h not in admitted for h in handoff):
            raise ValueError(f"offline_handoff_approved_hosts {handoff!r} must be a subset of admitted_hosts")
        if require_offline_handoff:
            if host not in handoff:
                raise ValueError(f"host {host!r} is not in controller offline_handoff_approved_hosts {handoff!r}")
            in_flight = state["in_flight"]
            if in_flight:
                raise ValueError(
                    f"cannot execute {host!r} offline handoff while hosts are in_flight: {sorted(in_flight.keys())}"
                )

    updated_at = _parse_utc(state.get("updated_at"), "controller updated_at")
    current = _now_utc(clock, now)
    age_seconds = (current - updated_at).total_seconds()
    if age_seconds < -MAX_FUTURE_SKEW_SECONDS:
        raise ValueError(f"controller state timestamp is in the future: {state.get('updated_at')!r}")
    if age_seconds > max_age_minutes * 60.0:
        raise ValueError(
            f"controller state is stale: age {age_seconds / 60.0:.2f}m exceeds {max_age_minutes:g}m"
        )

    return {
        "control_state_sha256": digest,
        "control_generation": state.get("generation", 1),
        "control_age_seconds": round(max(0.0, age_seconds), 2),
        "admitted_hosts": admitted,
        "expected_canary_run_dir": expected_canary_run_dir,
    }


def verify_linux_admission(
    *,
    host: str,
    pins_file: Path,
    control_state_path: Path,
    kit_manifest_path: Path,
    repo_root: Path | None = None,
    control_max_age_minutes: float = DEFAULT_CONTROL_MAX_AGE_MINUTES,
    expect_rollout_id: str | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    if host not in LINUX_HOSTS:
        raise ValueError(f"linux-only admission host must be one of {LINUX_HOSTS}, got {host!r}")
    pins, pins_sha = load_pins(pins_file, linux_only=True, require_sidecar=True)
    effective_root = repo_root if repo_root is not None else Path(__file__).resolve().parents[2]
    kit_info = verify_kit_manifest(
        repo_root=effective_root,
        manifest_path=kit_manifest_path,
        expect_sha256=pins["kit_manifest_sha256"],
    )
    release_rec = verify_pins_against_release_record(pins, effective_root)
    ctrl_info = verify_control_state(
        control_state_path=control_state_path,
        pins=pins,
        pins_sha=pins_sha,
        host=host,
        max_age_minutes=control_max_age_minutes,
        require_offline_handoff=False,
        expect_rollout_id=expect_rollout_id,
        now=now,
        clock=clock,
    )
    return {
        "ok": True,
        "status": "PASS",
        "scope": "linux-only",
        "rollout_scope": "linux-only",
        "host": host,
        "rollout_id": pins["rollout_id"],
        "pins": pins,
        "pins_sha256": pins_sha,
        "release_record_sha256": release_rec["_sha256"],
        "kit_manifest_files": dict(kit_info["files"]),
        **ctrl_info,
        **kit_info,
    }


def verify_downstream_admission(
    *,
    host: str,
    receipt_path: Path,
    pins_file: Path,
    control_state_path: Path,
    kit_manifest_path: Path,
    repo_root: Path | None = None,
    max_age_hours: float = 24.0,
    control_max_age_minutes: float = DEFAULT_CONTROL_MAX_AGE_MINUTES,
    require_offline_handoff: bool = False,
    expect_rollout_id: str | None = None,
    expected_run_dir: str | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    _validate_positive_finite(max_age_hours, "max_age_hours")
    _validate_positive_finite(control_max_age_minutes, "control_max_age_minutes")

    pins, pins_sha = load_pins(pins_file)
    if pins.get("rollout_scope") == "linux-only":
        raise ValueError("verify (mac canary receipt) refuses rollout_scope='linux-only'; use verify-linux")
    effective_root = repo_root if repo_root is not None else Path(__file__).resolve().parents[2]
    kit_info = verify_kit_manifest(
        repo_root=effective_root,
        manifest_path=kit_manifest_path,
        expect_sha256=pins["kit_manifest_sha256"],
    )
    ctrl_info = verify_control_state(
        control_state_path=control_state_path,
        pins=pins,
        pins_sha=pins_sha,
        host=host,
        max_age_minutes=control_max_age_minutes,
        require_offline_handoff=require_offline_handoff,
        expect_rollout_id=expect_rollout_id,
        now=now,
        clock=clock,
    )

    receipt, digest = _read_regular_json(receipt_path, "canary receipt")
    _verify_mandatory_sidecar(receipt_path, digest, "canary receipt")

    if receipt.get("schema") != SCHEMA:
        raise ValueError(f"unsupported receipt schema: {receipt.get('schema')!r}")
    if receipt.get("status") != "PASS":
        raise ValueError(f"canary receipt status is not PASS: {receipt.get('status')!r}")
    if receipt.get("host") != CANARY_HOST:
        raise ValueError(f"canary receipt host is not {CANARY_HOST!r}: {receipt.get('host')!r}")
    if receipt.get("server_id") != CANARY_SERVER_ID:
        raise ValueError(f"canary receipt server_id is not {CANARY_SERVER_ID!r}: {receipt.get('server_id')!r}")
    if receipt.get("pins_sha256") != pins_sha:
        raise ValueError(f"canary receipt pins_sha256 {receipt.get('pins_sha256')!r} != actual {pins_sha!r}")

    # Mandatory intended canary run binding (never optional; prevents cross-run replay)
    receipt_run_dir = receipt.get("run_dir")
    if not isinstance(receipt_run_dir, str) or not receipt_run_dir.strip():
        raise ValueError("canary receipt missing non-empty run_dir")
    bound_run_dir = ctrl_info["expected_canary_run_dir"]
    if expected_run_dir is not None:
        if not isinstance(expected_run_dir, str) or not expected_run_dir.strip():
            raise ValueError("expected_run_dir must be a non-empty string")
        if expected_run_dir.strip() != bound_run_dir:
            raise ValueError(
                f"expected_run_dir {expected_run_dir!r} != controller expected_canary_run_dir {bound_run_dir!r}"
            )
    pins_run_dir = pins.get("expected_canary_run_dir")
    if pins_run_dir is not None and pins_run_dir != bound_run_dir:
        raise ValueError(
            f"pins expected_canary_run_dir {pins_run_dir!r} != controller expected_canary_run_dir {bound_run_dir!r}"
        )
    if receipt_run_dir != bound_run_dir:
        raise ValueError(f"canary receipt run_dir {receipt_run_dir!r} != expected {bound_run_dir!r}")

    rollout_id = receipt.get("rollout_id")
    if expect_rollout_id is not None and rollout_id != expect_rollout_id:
        raise ValueError(f"rollout_id mismatch: receipt={rollout_id!r}, expected={expect_rollout_id!r}")
    for key in PIN_KEYS:
        if receipt.get(key) != pins[key]:
            raise ValueError(f"pin mismatch for {key}: receipt={receipt.get(key)!r}, pins={pins[key]!r}")

    obs_bundle = receipt.get("observed_bundle")
    if not isinstance(obs_bundle, dict):
        raise ValueError("canary receipt missing observed_bundle object")
    if (
        obs_bundle.get("asar_sha256") != pins["macos_asar_sha256"]
        or obs_bundle.get("zip_sha256") != pins["macos_zip_sha256"]
        or obs_bundle.get("cdhash") != pins["macos_cdhash"]
        or obs_bundle.get("team_id") != pins["macos_team_id"]
        or obs_bundle.get("cert_sha256") != pins["macos_cert_sha256"]
    ):
        raise ValueError("canary receipt observed_bundle disagrees with pins")

    # Enforce BOTH produced_at freshness AND final_observed_at freshness using post-validation clock!
    produced_at = _parse_utc(receipt.get("produced_at"), "produced_at")
    final_observed_at = _parse_utc(receipt.get("final_observed_at"), "final_observed_at")
    if produced_at < final_observed_at:
        raise ValueError(
            f"canary receipt produced_at ({receipt.get('produced_at')}) precedes final_observed_at ({receipt.get('final_observed_at')})"
        )
    current = _now_utc(clock, now)
    prod_age = (current - produced_at).total_seconds()
    obs_age = (current - final_observed_at).total_seconds()
    if prod_age < -MAX_FUTURE_SKEW_SECONDS or obs_age < -MAX_FUTURE_SKEW_SECONDS:
        raise ValueError("canary receipt timestamp is in the future")
    if prod_age > max_age_hours * 3600.0:
        raise ValueError(
            f"canary receipt produced_at expired: age {prod_age / 3600.0:.2f}h exceeds max_age_hours={max_age_hours:g}"
        )
    if obs_age > max_age_hours * 3600.0:
        raise ValueError(
            f"canary receipt final_observed_at expired: age {obs_age / 3600.0:.2f}h exceeds max_age_hours={max_age_hours:g}"
        )

    evidence = receipt.get("evidence")
    if not isinstance(evidence, dict):
        raise ValueError("canary receipt missing evidence object")
    for gate in EVIDENCE_KEYS:
        entry = evidence.get(gate)
        if not isinstance(entry, dict):
            raise ValueError(f"canary receipt missing evidence entry for {gate!r}")
        if entry.get("status") != "PASS":
            raise ValueError(f"canary receipt evidence {gate!r} status is not PASS: {entry.get('status')!r}")
        ev_sha = entry.get("sha256")
        if not isinstance(ev_sha, str) or not SHA256_RE.match(ev_sha):
            raise ValueError(f"canary receipt evidence {gate!r} missing valid 64-hex sha256")

    return {
        "ok": True,
        "status": "PASS",
        "rollout_scope": "full",
        "host": host,
        "canary_host": CANARY_HOST,
        "canary_server_id": CANARY_SERVER_ID,
        "rollout_id": rollout_id,
        "canary_run_dir": receipt_run_dir,
        "pins": pins,
        "pins_sha256": pins_sha,
        "receipt_sha256": digest,
        "receipt_age_seconds": round(max(0.0, prod_age), 2),
        "final_observation_age_seconds": round(max(0.0, obs_age), 2),
        "kit_manifest_files": dict(kit_info["files"]),
        **ctrl_info,
        **kit_info,
    }


def _prune_active_grants(grants: Any, current: dt.datetime, generation: int) -> dict[str, Any]:
    if not isinstance(grants, dict):
        return {}
    kept: dict[str, Any] = {}
    for gid, grant in grants.items():
        if not isinstance(grant, dict):
            continue
        if grant.get("consumed") is True:
            continue
        if grant.get("generation") != generation:
            continue
        try:
            expires = _parse_utc(grant.get("expires_at"), "grant.expires_at")
        except ValueError:
            continue
        if current <= expires:
            kept[gid] = grant
    return kept


def write_control_state(
    *,
    control_state_path: Path,
    pins_file: Path,
    admitted_hosts: list[str],
    offline_handoff_approved_hosts: list[str] | None = None,
    expected_canary_run_dir: str | None = None,
    repo_root: Path | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Create initial ADMITTED control state or refresh an existing ADMITTED state.

    Safety invariants under `.control.lock`:
    - `expected_canary_run_dir` is mandatory (never optional).
    - NEVER silently clears a `REVOKED` state (use `readmit_control_state` / `controller-readmit`).
    - Preserves active `in_flight`, valid unconsumed `grants`, and `completed_operations` across refresh.
    - Refuses `bigmac` offline handoff if ANY host is currently in `in_flight`.
    """
    pins, pins_sha = load_pins(pins_file)
    is_linux_only = pins.get("rollout_scope") == "linux-only"
    handoff = list(offline_handoff_approved_hosts or [])
    if is_linux_only:
        if repo_root is not None:
            verify_pins_against_release_record(pins, repo_root)
        if not admitted_hosts or any(host not in LINUX_HOSTS for host in admitted_hosts):
            raise ValueError(f"linux-only admit requires non-empty subset of {LINUX_HOSTS}, got {admitted_hosts!r}")
        if handoff:
            raise ValueError("offline_handoff_approved_hosts is refused under linux-only rollout scope")
        if expected_canary_run_dir is not None and expected_canary_run_dir.strip():
            raise ValueError("expected_canary_run_dir must be omitted under linux-only rollout scope")
        expected_run: str | None = None
    else:
        if not isinstance(expected_canary_run_dir, str) or not expected_canary_run_dir.strip():
            raise ValueError("--expected-canary-run-dir is required and must be a non-empty string")
        expected_run = expected_canary_run_dir.strip()
        pins_run = pins.get("expected_canary_run_dir")
        if pins_run is not None and pins_run != expected_run:
            raise ValueError(
                f"expected_canary_run_dir {expected_run!r} disagrees with pins expected_canary_run_dir {pins_run!r}"
            )
        for host in admitted_hosts:
            if host not in DOWNSTREAM_HOSTS:
                raise ValueError(f"invalid downstream host {host!r}")
        for host in handoff:
            if host not in admitted_hosts:
                raise ValueError(f"offline handoff host {host!r} must also be in admitted_hosts")

    with _control_lock(control_state_path.parent):
        generation = 1
        preserved_in_flight: dict[str, Any] = {}
        preserved_grants: dict[str, Any] = {}
        preserved_completed: list[Any] = []
        readmitted_from = None
        recovery_reason = None

        if _control_state_exists(control_state_path):
            old, old_digest = _read_control_state_atomic(
                control_state_path, "existing controller state", repair_mirror=True
            )
            _require_determinate_controller_state(old, "admit")
            if old.get("revoked") is True or old.get("status") == "REVOKED":
                raise ValueError(
                    f"cannot refresh REVOKED controller state (generation={old.get('generation')}) via ordinary admit; "
                    "reconcile in_flight operations and use explicit controller-readmit --from-revoked-generation"
                )
            old_gen = old.get("generation")
            generation = old_gen if type(old_gen) is int and old_gen >= 1 else 1
            if isinstance(old.get("in_flight"), dict):
                preserved_in_flight = dict(old["in_flight"])
            if isinstance(old.get("completed_operations"), list):
                preserved_completed = list(old["completed_operations"])
            readmitted_from = old.get("readmitted_from_generation")
            recovery_reason = old.get("recovery_reason")
            if preserved_in_flight:
                if old.get("pins_sha256") != pins_sha or old.get("expected_canary_run_dir") != expected_run:
                    raise ValueError(
                        "cannot change pins or expected_canary_run_dir while operations are in_flight: "
                        f"{sorted(preserved_in_flight.keys())}"
                    )
            current = _now_utc(clock, now)
            preserved_grants = _prune_active_grants(old.get("grants"), current, generation)
        else:
            current = _now_utc(clock, now)

        if "bigmac" in handoff and preserved_in_flight:
            raise ValueError(
                f"cannot approve bigmac offline handoff while hosts are in_flight: {sorted(preserved_in_flight.keys())}"
            )
        if "bigmac" in preserved_in_flight and any(h in ("vps-hub", "dann") for h in admitted_hosts):
            raise ValueError("cannot admit NixOS hosts while bigmac is in_flight")

        state: dict[str, Any] = {
            "schema": SCHEMA,
            "generation": generation,
            "rollout_id": pins["rollout_id"],
            "status": "ADMITTED",
            "revoked": False,
            "revoked_by_host": None,
            "revoked_reason": None,
            "readmitted_from_generation": readmitted_from,
            "recovery_reason": recovery_reason,
            "updated_at": _format_utc(current),
            "pins_sha256": pins_sha,
            "kit_manifest_sha256": pins["kit_manifest_sha256"],
            "admitted_hosts": list(admitted_hosts),
            "offline_handoff_approved_hosts": handoff,
            "expected_canary_run_dir": expected_run,
            "grants": preserved_grants,
            "in_flight": preserved_in_flight,
            "completed_operations": preserved_completed,
        }
        if is_linux_only:
            state["rollout_scope"] = "linux-only"
        digest = _write_control_state_atomic(control_state_path, state)
    return {**state, "control_state_sha256": digest}


def readmit_control_state(
    *,
    control_state_path: Path,
    pins_file: Path,
    from_revoked_generation: int,
    recovery_reason: str,
    admitted_hosts: list[str],
    offline_handoff_approved_hosts: list[str] | None = None,
    expected_canary_run_dir: str | None = None,
    repo_root: Path | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Explicit operator recovery clearing a REVOKED state after reconciling in_flight ops."""
    pins, pins_sha = load_pins(pins_file)
    if not isinstance(recovery_reason, str) or not recovery_reason.strip():
        raise ValueError("--recovery-reason must be a non-empty string")
    is_linux_only = pins.get("rollout_scope") == "linux-only"
    handoff = list(offline_handoff_approved_hosts or [])
    if is_linux_only:
        if repo_root is not None:
            verify_pins_against_release_record(pins, repo_root)
        if not admitted_hosts or any(host not in LINUX_HOSTS for host in admitted_hosts):
            raise ValueError(
                f"linux-only controller-readmit requires non-empty subset of {LINUX_HOSTS}, got {admitted_hosts!r}"
            )
        if handoff:
            raise ValueError("offline_handoff_approved_hosts is refused under linux-only rollout scope")
        if expected_canary_run_dir is not None and expected_canary_run_dir.strip():
            raise ValueError("expected_canary_run_dir must be omitted under linux-only rollout scope")
        expected_run: str | None = None
    else:
        if not isinstance(expected_canary_run_dir, str) or not expected_canary_run_dir.strip():
            raise ValueError("--expected-canary-run-dir is required and must be a non-empty string")
        expected_run = expected_canary_run_dir.strip()
        pins_run = pins.get("expected_canary_run_dir")
        if pins_run is not None and pins_run != expected_run:
            raise ValueError(
                f"expected_canary_run_dir {expected_run!r} disagrees with pins expected_canary_run_dir {pins_run!r}"
            )
        for host in admitted_hosts:
            if host not in DOWNSTREAM_HOSTS:
                raise ValueError(f"invalid downstream host {host!r}")
        for host in handoff:
            if host not in admitted_hosts:
                raise ValueError(f"offline handoff host {host!r} must also be in admitted_hosts")

    with _control_lock(control_state_path.parent):
        old, old_digest = _read_control_state_atomic(
            control_state_path, "revoked controller state", repair_mirror=True
        )
        _require_determinate_controller_state(old, "controller-readmit")
        if old.get("revoked") is not True or old.get("status") != "REVOKED":
            raise ValueError(f"controller-readmit requires REVOKED state, got status={old.get('status')!r}")
        if old.get("generation") != from_revoked_generation:
            raise ValueError(
                f"from_revoked_generation {from_revoked_generation!r} != current generation {old.get('generation')!r}"
            )
        in_flight = old.get("in_flight")
        if isinstance(in_flight, dict) and in_flight:
            raise ValueError(
                f"cannot readmit rollout while hosts remain in_flight (reconcile via controller-complete first): "
                f"{sorted(in_flight.keys())}"
            )
        if old.get("rollback_owner") is not None:
            raise ValueError(
                f"cannot readmit rollout while rollback_owner is active: {old.get('rollback_owner')!r}; "
                "release via controller-rollback-release first"
            )
        current = _now_utc(clock, now)
        state: dict[str, Any] = {
            "schema": SCHEMA,
            "generation": from_revoked_generation + 1,
            "rollout_id": pins["rollout_id"],
            "status": "ADMITTED",
            "revoked": False,
            "revoked_by_host": None,
            "revoked_reason": None,
            "readmitted_from_generation": from_revoked_generation,
            "recovery_reason": recovery_reason.strip(),
            "updated_at": _format_utc(current),
            "pins_sha256": pins_sha,
            "kit_manifest_sha256": pins["kit_manifest_sha256"],
            "admitted_hosts": list(admitted_hosts),
            "offline_handoff_approved_hosts": handoff,
            "expected_canary_run_dir": expected_run,
            "grants": {},
            "in_flight": {},
            "rollback_owner": None,
            "completed_operations": list(old.get("completed_operations") or []),
        }
        if is_linux_only:
            state["rollout_scope"] = "linux-only"
        digest = _write_control_state_atomic(control_state_path, state)
    return {**state, "control_state_sha256": digest}


def _mirror_pair_matches_digest(cs_path: Path, expected_digest: str) -> bool:
    try:
        if not cs_path.exists() or cs_path.is_symlink():
            return False
        _data, cur_digest = _read_regular_json(cs_path, "controller state")
        _verify_mandatory_sidecar(cs_path, cur_digest, "controller state")
        return cur_digest == expected_digest
    except Exception:
        return False


def _revoke_admission_locked(
    *,
    control_state_path: Path,
    host: str,
    reason: str,
    rollout_id: str | None = None,
    expect_rollout_id: str | None = None,
    expect_generation: int | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    clean_expect_rollout: str | None = None
    if expect_rollout_id is not None:
        if not isinstance(expect_rollout_id, str) or not expect_rollout_id.strip():
            raise ValueError("expect_rollout_id must be a non-empty string")
        clean_expect_rollout = expect_rollout_id.strip()
        if rollout_id is not None and rollout_id.strip() and rollout_id.strip() != clean_expect_rollout:
            raise ValueError(
                f"rollout_id {rollout_id.strip()!r} disagrees with expect_rollout_id {clean_expect_rollout!r}"
            )
    if expect_generation is not None:
        if isinstance(expect_generation, bool) or type(expect_generation) is not int or expect_generation < 1:
            raise ValueError(f"expect_generation must be an int >= 1, got {expect_generation!r}")
        if clean_expect_rollout is None:
            raise ValueError("expect_generation requires expect_rollout_id")

    sha_path = control_state_path.with_name(control_state_path.name + ".sha256")
    gen_dir = control_state_path.parent / f".{control_state_path.name}.generations"
    ptr_path = gen_dir / "CURRENT.json"
    if control_state_path.is_symlink():
        raise ValueError(f"controller state path must not be a symlink: {control_state_path}")
    if sha_path.is_symlink():
        raise ValueError(f"controller state sha256 sidecar must not be a symlink: {sha_path}")
    if gen_dir.is_symlink():
        raise ValueError(f"controller state generations directory must not be a symlink: {gen_dir}")
    if gen_dir.exists() and not gen_dir.is_dir():
        raise ValueError(f"controller state generations path is not a directory: {gen_dir}")
    if ptr_path.is_symlink():
        raise ValueError(f"controller state pointer must not be a symlink: {ptr_path}")

    gen_exists = gen_dir.exists()
    gen_entries = list(gen_dir.iterdir()) if gen_dir.is_dir() else []
    has_any_artifact = (
        control_state_path.exists()
        or sha_path.exists()
        or ptr_path.exists()
        or gen_exists
    )
    existing: dict[str, Any] | None = None
    existing_digest: str | None = None
    indeterminate_err: str | None = None

    if not has_any_artifact:
        existing = {}
    elif ptr_path.exists():
        # H2/M1: recover committed generation independently of the compatibility mirror,
        # and repair any damaged prior mirror BEFORE committing the next REVOKED generation.
        try:
            ptr_body, gen_data, gen_digest = _validate_and_load_committed_generation(
                control_state_path, "controller state"
            )
            existing = gen_data
            existing_digest = gen_digest
            if ptr_body.get("mirror_pending") is True or not _mirror_pair_matches_digest(control_state_path, gen_digest):
                _repair_mirror_to_committed_generation(control_state_path, ptr_body, gen_data, gen_digest)
        except Exception as exc:
            indeterminate_err = f"unrecoverable committed controller generation: {exc}"
    elif gen_exists:
        # R11 H1: NEVER fall back to mirror when generations directory exists without CURRENT.json.
        indeterminate_err = (
            f"controller state generations directory exists without CURRENT.json pointer: {gen_dir}"
        )
    else:
        try:
            parsed, digest = _read_regular_json(control_state_path, "controller state")
            _verify_mandatory_sidecar(control_state_path, digest, "controller state")
            existing = parsed
            existing_digest = digest
        except Exception as exc:
            indeterminate_err = f"unrecoverable controller mirror: {exc}"

    if indeterminate_err is None and has_any_artifact and isinstance(existing, dict):
        if existing.get("authoritative_state_indeterminate") is True or existing.get("status") == "REVOKED_INDETERMINATE":
            indeterminate_err = str(
                existing.get("indeterminate_reason") or "prior state already REVOKED_INDETERMINATE"
            )
        elif (
            not isinstance(existing.get("in_flight"), dict)
            or (existing.get("rollback_owner") is not None and not isinstance(existing.get("rollback_owner"), dict))
            or not isinstance(existing.get("completed_operations"), list)
        ):
            indeterminate_err = (
                "existing controller state has malformed in_flight/rollback_owner/completed_operations"
            )

    if clean_expect_rollout is not None:
        if not has_any_artifact:
            raise ValueError(
                f"guarded revoke refused: controller state does not exist "
                f"(expected rollout_id={clean_expect_rollout!r})"
            )
        if indeterminate_err is not None:
            raise ValueError(
                f"guarded revoke refused on indeterminate controller state "
                f"(expected rollout_id={clean_expect_rollout!r}): {indeterminate_err}"
            )
        assert isinstance(existing, dict)
        actual_rollout_id = existing.get("rollout_id")
        if actual_rollout_id != clean_expect_rollout:
            raise ValueError(
                f"guarded revoke refused: controller rollout_id={actual_rollout_id!r} "
                f"!= expected {clean_expect_rollout!r}"
            )
        actual_status = existing.get("status")
        actual_gen = existing.get("generation")
        if actual_status == "REVOKED" and existing.get("revoked") is True:
            if expect_generation is not None and (
                type(actual_gen) is not int or actual_gen < expect_generation
            ):
                raise ValueError(
                    f"guarded revoke refused: revoked controller generation={actual_gen!r} "
                    f"< expected {expect_generation!r}"
                )
            return {
                **existing,
                "control_state_sha256": existing_digest,
                "already_revoked": True,
            }
        if expect_generation is not None and actual_gen != expect_generation:
            raise ValueError(
                f"guarded revoke refused: controller generation={actual_gen!r} "
                f"!= expected {expect_generation!r} "
                f"(rollout_id={actual_rollout_id!r}, status={actual_status!r})"
            )

    if isinstance(existing, dict) and type(existing.get("generation")) is int:
        prev_gen = existing["generation"]
    elif indeterminate_err is not None:
        best_gen = 1
        for entry in gen_entries:
            m = _CTRL_GEN_RE.fullmatch(entry.name)
            if not m:
                continue
            seq_num = int(m.group(1))
            if seq_num > best_gen:
                best_gen = seq_num
            try:
                g_obj, _g_sha = _read_regular_json(entry, "generation scan")
                g_val = g_obj.get("generation")
                if type(g_val) is int and g_val > best_gen:
                    best_gen = g_val
            except Exception:
                pass
        prev_gen = best_gen
    else:
        prev_gen = 0

    current = _now_utc(clock, now)
    if indeterminate_err is not None:
        state: dict[str, Any] = {
            "schema": SCHEMA,
            "generation": prev_gen + 1,
            "rollout_id": (
                rollout_id.strip()
                if rollout_id
                else (existing.get("rollout_id") if isinstance(existing, dict) else None)
            ) or "unknown",
            "status": "REVOKED_INDETERMINATE",
            "revoked": True,
            "authoritative_state_indeterminate": True,
            "indeterminate_reason": indeterminate_err,
            "revoked_by_host": host.strip(),
            "revoked_reason": reason.strip(),
            "updated_at": _format_utc(current),
            "pins_sha256": None,
            "kit_manifest_sha256": None,
            "admitted_hosts": [],
            "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": None,
            "grants": {},
            "in_flight": None,
            "rollback_owner": None,
            "completed_operations": None,
        }
        digest = _write_control_state_atomic(control_state_path, state, allow_corrupt_pointer=True)
    else:
        assert isinstance(existing, dict)
        state = {
            "schema": SCHEMA,
            "generation": prev_gen + 1,
            "rollout_id": (rollout_id.strip() if rollout_id else existing.get("rollout_id")) or "unknown",
            "status": "REVOKED",
            "revoked": True,
            "revoked_by_host": host.strip(),
            "revoked_reason": reason.strip(),
            "updated_at": _format_utc(current),
            "pins_sha256": existing.get("pins_sha256"),
            "kit_manifest_sha256": existing.get("kit_manifest_sha256"),
            "admitted_hosts": [],
            "offline_handoff_approved_hosts": [],
            "expected_canary_run_dir": existing.get("expected_canary_run_dir"),
            "grants": {},
            "in_flight": existing.get("in_flight") if isinstance(existing.get("in_flight"), dict) else {},
            "rollback_owner": existing.get("rollback_owner") if isinstance(existing.get("rollback_owner"), dict) else None,
            "completed_operations": list(existing.get("completed_operations") or []),
        }
        if "rollout_scope" in existing:
            state["rollout_scope"] = existing["rollout_scope"]
        digest = _write_control_state_atomic(control_state_path, state)
    return {**state, "control_state_sha256": digest}


def revoke_admission(
    *,
    control_state_path: Path,
    host: str,
    reason: str,
    rollout_id: str | None = None,
    expect_rollout_id: str | None = None,
    expect_generation: int | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason must be a non-empty string")
    if expect_rollout_id is not None:
        if not isinstance(expect_rollout_id, str) or not expect_rollout_id.strip():
            raise ValueError("expect_rollout_id must be a non-empty string")
        if rollout_id is not None and rollout_id.strip() and rollout_id.strip() != expect_rollout_id.strip():
            raise ValueError(
                f"rollout_id {rollout_id.strip()!r} disagrees with expect_rollout_id {expect_rollout_id.strip()!r}"
            )
    if expect_generation is not None:
        if isinstance(expect_generation, bool) or type(expect_generation) is not int or expect_generation < 1:
            raise ValueError(f"expect_generation must be an int >= 1, got {expect_generation!r}")
        if expect_rollout_id is None:
            raise ValueError("expect_generation requires expect_rollout_id")
    with _control_lock(control_state_path.parent):
        return _revoke_admission_locked(
            control_state_path=control_state_path,
            host=host,
            reason=reason,
            rollout_id=rollout_id,
            expect_rollout_id=expect_rollout_id,
            expect_generation=expect_generation,
            now=now,
            clock=clock,
        )


_DETACHED_REVOKE_LOCK_HOOK: Callable[[str, Path], None] | None = None
_DETACHED_INSTALL_LOCK_HOOK: Callable[[str, Path], None] | None = None
_DETACHED_VERIFIED_ABSENT_LOCK_HOOK: Callable[[str, Path], None] | None = None
_DETACHED_WRITE_INTENT_LEGACY_KEYS = frozenset({
    "schema",
    "kind",
    "op",
    "target_name",
    "target_sha256",
    "rollout_id",
    "generation",
    "status",
})
_DETACHED_WRITE_INTENT_KEYS = _DETACHED_WRITE_INTENT_LEGACY_KEYS | frozenset({
    "prior_json_sha256",
    "prior_sidecar_sha256",
})


def _detached_file_sha256_or_none(path: Path, label: str) -> str | None:
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink: {path}")
    if not path.exists():
        return None
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"{label} is not a regular file: {path}")
    return _sha256_bytes(path.read_bytes())


def _detached_write_intent_path(cs_path: Path) -> Path:
    return cs_path.parent / f".{cs_path.name}.write-intent.json"


def _read_detached_write_intent_marker(intent_path: Path, cs_name: str) -> tuple[dict[str, Any], bool]:
    """Read and validate a detached snapshot write-intent marker, returning `(body, has_prior_baseline)`."""
    _require_private_regular_file(intent_path, "detached snapshot write-intent")
    data, _marker_sha = _read_regular_json(intent_path, "detached snapshot write-intent")
    data_keys = set(data.keys())
    if data_keys not in (
        _DETACHED_WRITE_INTENT_KEYS | {"record_sha256"},
        _DETACHED_WRITE_INTENT_LEGACY_KEYS | {"record_sha256"},
    ):
        raise ValueError(f"invalid detached snapshot write-intent keys: {sorted(data.keys())!r}")
    rec_sha = data.get("record_sha256")
    if not isinstance(rec_sha, str) or not SHA256_RE.fullmatch(rec_sha):
        raise ValueError(f"invalid detached snapshot write-intent record_sha256: {rec_sha!r}")
    body = {k: v for k, v in data.items() if k != "record_sha256"}
    if _sha256_bytes(_canonical_json_bytes(body)) != rec_sha:
        raise ValueError("detached snapshot write-intent record_sha256 mismatch")
    if body.get("schema") != SCHEMA or body.get("kind") != "detached_snapshot_write_intent":
        raise ValueError(f"invalid detached snapshot write-intent schema/kind: {body!r}")
    op = body.get("op")
    if op not in ("revoke", "install"):
        raise ValueError(f"invalid detached snapshot write-intent op: {op!r}")
    if body.get("target_name") != cs_name:
        raise ValueError(
            f"detached snapshot write-intent target_name {body.get('target_name')!r} != {cs_name!r}"
        )
    target_sha = body.get("target_sha256")
    if not isinstance(target_sha, str) or not SHA256_RE.fullmatch(target_sha):
        raise ValueError(f"invalid detached snapshot write-intent target_sha256: {target_sha!r}")
    marker_rid = body.get("rollout_id")
    if not isinstance(marker_rid, str) or not marker_rid.strip():
        raise ValueError(f"invalid detached snapshot write-intent rollout_id: {marker_rid!r}")
    marker_gen = body.get("generation")
    if isinstance(marker_gen, bool) or type(marker_gen) is not int or marker_gen < 1:
        raise ValueError(f"invalid detached snapshot write-intent generation: {marker_gen!r}")
    marker_status = body.get("status")
    allowed_statuses = ("ADMITTED", "REVOKED") if op == "install" else ("REVOKED", "REVOKED_INDETERMINATE")
    if marker_status not in allowed_statuses:
        raise ValueError(
            f"invalid detached snapshot write-intent status {marker_status!r} for op={op!r}"
        )
    has_prior_baseline = "prior_json_sha256" in body
    if has_prior_baseline:
        for pk in ("prior_json_sha256", "prior_sidecar_sha256"):
            pv = body.get(pk)
            if pv is not None and (not isinstance(pv, str) or not SHA256_RE.fullmatch(pv)):
                raise ValueError(f"invalid detached snapshot write-intent {pk}: {pv!r}")
    return body, has_prior_baseline


def _check_detached_install_target_conflicts_locked(
    cs_path: Path,
    *,
    incoming_rollout: str,
    incoming_gen: int,
    incoming_status: str,
    allow_older_generation: bool,
    inspect_corrupt_json: bool = False,
) -> None:
    """Enforce rollout/generation/revocation monotonicity against an existing detached target."""
    if allow_older_generation:
        return
    sha_path = cs_path.with_name(cs_path.name + ".sha256")
    if not (cs_path.exists() or sha_path.exists()):
        return
    try:
        existing_dest, existing_sha = _read_regular_json(cs_path, "existing detached controller state")
        _verify_mandatory_sidecar(cs_path, existing_sha, "existing detached controller state")
    except ValueError:
        existing_dest = None
    if isinstance(existing_dest, dict):
        if inspect_corrupt_json and existing_dest.get("schema") == SCHEMA:
            ex_rid = existing_dest.get("rollout_id")
            if isinstance(ex_rid, str) and ex_rid.strip() and ex_rid.strip() not in ("unknown", incoming_rollout):
                raise ValueError(
                    f"refusing legacy revoke recovery over snapshot for rollout_id={ex_rid.strip()!r} "
                    f"(expected {incoming_rollout!r})"
                )
        if existing_dest.get("rollout_id") == incoming_rollout:
            existing_gen = existing_dest.get("generation")
            if type(existing_gen) is int and incoming_gen < existing_gen:
                raise ValueError(
                    f"refusing to install older detached snapshot generation {incoming_gen} "
                    f"over generation {existing_gen} for rollout_id={incoming_rollout!r}"
                )
            if (
                type(existing_gen) is int
                and incoming_gen == existing_gen
                and existing_dest.get("status") in ("REVOKED", "REVOKED_INDETERMINATE")
                and incoming_status == "ADMITTED"
            ):
                raise ValueError(
                    f"refusing to overwrite {existing_dest.get('status')} detached snapshot at generation "
                    f"{existing_gen} with same-generation ADMITTED snapshot"
                )
    elif inspect_corrupt_json and cs_path.exists() and stat.S_ISREG(cs_path.lstat().st_mode):
        try:
            parsed = json.loads(cs_path.read_bytes().decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        if isinstance(parsed, dict) and parsed.get("schema") == SCHEMA:
            p_rid = parsed.get("rollout_id")
            if isinstance(p_rid, str) and p_rid.strip() and p_rid.strip() not in ("unknown", incoming_rollout):
                raise ValueError(
                    f"refusing legacy revoke recovery over snapshot for rollout_id={p_rid.strip()!r} "
                    f"(expected {incoming_rollout!r})"
                )
            if p_rid == incoming_rollout:
                p_gen = parsed.get("generation")
                if type(p_gen) is int and not isinstance(p_gen, bool):
                    if incoming_gen < p_gen:
                        raise ValueError(
                            f"refusing to install older detached snapshot generation {incoming_gen} "
                            f"over generation {p_gen} for rollout_id={incoming_rollout!r}"
                        )
                    if (
                        incoming_gen == p_gen
                        and parsed.get("status") in ("REVOKED", "REVOKED_INDETERMINATE")
                        and incoming_status == "ADMITTED"
                    ):
                        raise ValueError(
                            f"refusing to overwrite {parsed.get('status')} detached snapshot at generation "
                            f"{p_gen} with same-generation ADMITTED snapshot"
                        )


def _is_valid_sidecar_text(path: Path, target_name: str) -> bool:
    try:
        txt = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    return re.fullmatch(r"[0-9a-f]{64}  " + re.escape(target_name) + r"\n?", txt) is not None


def _reconcile_detached_write_intent_locked(
    cs_path: Path,
    *,
    resume_install_sha256: str | None = None,
    resume_install_rollout_id: str | None = None,
    resume_install_generation: int | None = None,
    resume_install_status: str | None = None,
    recover_legacy_revoke_intent: bool = False,
) -> str | None:
    """Repair an interrupted detached JSON/sidecar write under `_control_lock`."""
    intent_path = _detached_write_intent_path(cs_path)
    sha_path = cs_path.with_name(cs_path.name + ".sha256")
    if intent_path.is_symlink():
        raise ValueError(f"detached snapshot write-intent must not be a symlink: {intent_path}")
    if cs_path.is_symlink():
        raise ValueError(f"controller state path must not be a symlink: {cs_path}")
    if sha_path.is_symlink():
        raise ValueError(f"controller state sha256 sidecar must not be a symlink: {sha_path}")
    if not intent_path.exists():
        if recover_legacy_revoke_intent:
            raise ValueError(
                f"no detached snapshot write-intent marker present at {intent_path}; "
                "refusing --recover-legacy-revoke-intent"
            )
        return None
    body, has_prior_baseline = _read_detached_write_intent_marker(intent_path, cs_path.name)
    target_sha = body["target_sha256"]

    if recover_legacy_revoke_intent:
        if has_prior_baseline:
            raise ValueError(
                "detached snapshot write-intent marker is not a legacy R24 8-key marker; "
                "refusing --recover-legacy-revoke-intent"
            )
        if body["op"] != "revoke":
            raise ValueError(
                f"detached snapshot write-intent marker op is {body['op']!r}, not 'revoke'; "
                "refusing --recover-legacy-revoke-intent"
            )
        if (
            resume_install_rollout_id is None
            or resume_install_generation is None
            or resume_install_status is None
        ):
            raise ValueError(
                "legacy revoke recovery requires incoming rollout_id, generation, and status"
            )
        marker_rid = body["rollout_id"].strip()
        if marker_rid == "unknown" or marker_rid != resume_install_rollout_id:
            raise ValueError(
                f"legacy revoke write-intent rollout_id {marker_rid!r} != expected "
                f"{resume_install_rollout_id!r}; refusing recovery"
            )
        marker_gen = body["generation"]
        if resume_install_generation < marker_gen:
            raise ValueError(
                f"refusing legacy revoke recovery with older generation {resume_install_generation} "
                f"below marker generation {marker_gen}"
            )
        if resume_install_generation == marker_gen and resume_install_status == "ADMITTED":
            raise ValueError(
                f"refusing legacy revoke recovery with same-generation ADMITTED snapshot at generation "
                f"{marker_gen}"
            )
        _detached_file_sha256_or_none(cs_path, "controller state")
        _detached_file_sha256_or_none(sha_path, "controller state sha256 sidecar")
        _check_detached_install_target_conflicts_locked(
            cs_path,
            incoming_rollout=resume_install_rollout_id,
            incoming_gen=resume_install_generation,
            incoming_status=resume_install_status,
            allow_older_generation=False,
            inspect_corrupt_json=True,
        )
        # Keep the marker in place so _write_detached_snapshot_pair_locked replaces it atomically.
        return "recovered_legacy_revoke_intent"

    cur_json_sha = _detached_file_sha256_or_none(cs_path, "controller state")
    if cur_json_sha == target_sha:
        expected_sidecar = f"{target_sha}  {cs_path.name}\n".encode("utf-8")
        needs_sidecar = True
        if sha_path.exists() and stat.S_ISREG(sha_path.lstat().st_mode):
            try:
                needs_sidecar = sha_path.read_bytes() != expected_sidecar
            except OSError:
                needs_sidecar = True
        if needs_sidecar:
            _atomic_write_0600(sha_path, expected_sidecar)
        intent_path.unlink()
        _fsync_dir(cs_path.parent)
        return "repaired_sidecar"

    cur_sidecar_sha = _detached_file_sha256_or_none(sha_path, "controller state sha256 sidecar")
    if has_prior_baseline:
        if cur_json_sha == body["prior_json_sha256"] and cur_sidecar_sha == body["prior_sidecar_sha256"]:
            intent_path.unlink()
            _fsync_dir(cs_path.parent)
            return "cleaned_aborted_intent"
        raise ValueError(
            f"detached snapshot pair changed after aborted write intent {target_sha!r} "
            f"(expected baseline json={body['prior_json_sha256']!r}, sidecar={body['prior_sidecar_sha256']!r}; "
            f"found json={cur_json_sha!r}, sidecar={cur_sidecar_sha!r})"
        )

    if cur_json_sha is None and cur_sidecar_sha is None:
        intent_path.unlink()
        _fsync_dir(cs_path.parent)
        return "cleaned_aborted_intent"
    if (
        body.get("op") == "install"
        and resume_install_sha256 is not None
        and body.get("target_sha256") == resume_install_sha256
        and body.get("rollout_id") == resume_install_rollout_id
        and body.get("generation") == resume_install_generation
        and body.get("status") == resume_install_status
    ):
        # Keep the marker in place so _write_detached_snapshot_pair_locked replaces it atomically.
        return "resumed_matching_install_intent"
    try:
        _prior_data, prior_sha = _read_regular_json(cs_path, "detached controller state")
        _verify_mandatory_sidecar(cs_path, prior_sha, "detached controller state")
    except ValueError as exc:
        hint = ""
        if not has_prior_baseline and body.get("op") == "revoke":
            hint = (
                "; for a validated legacy R24 revoke marker, recover with "
                "install-detached-control-state --recover-legacy-revoke-intent "
                f"--expect-rollout-id {body['rollout_id'].strip()}"
            )
        raise ValueError(
            f"detached snapshot pair is corrupt and does not match write intent {target_sha!r}: {exc}{hint}"
        ) from exc
    intent_path.unlink()
    _fsync_dir(cs_path.parent)
    return "cleaned_aborted_intent"


def verify_detached_snapshot_present_for_r23(
    *,
    control_state_path: Path,
    rollout_id: str,
    authoritative_control_dir: Path,
) -> dict[str, Any]:
    """Verify detached snapshot evidence exists at `control_state_path` before first R23 adoption."""
    if not isinstance(rollout_id, str) or not rollout_id.strip():
        raise ValueError("rollout_id must be a non-empty string")
    clean_rid = rollout_id.strip()
    parent = control_state_path.parent
    sha_path = control_state_path.with_name(control_state_path.name + ".sha256")
    intent_path = _detached_write_intent_path(control_state_path)
    gen_dir = parent / f".{control_state_path.name}.generations"
    default_gen_dir = parent / ".control_state.json.generations"
    for p, label in (
        (control_state_path, "controller state path"),
        (sha_path, "controller state sha256 sidecar"),
        (intent_path, "detached snapshot write-intent"),
        (gen_dir, "controller state generations directory"),
        (default_gen_dir, "controller state generations directory"),
    ):
        if p.is_symlink():
            raise ValueError(f"{label} must not be a symlink: {p}")
    if not parent.exists() or not parent.is_dir():
        raise ValueError(
            f"detached snapshot directory does not exist: {parent}; leaving R23 checkpoint unbound"
        )
    try:
        same_dir = parent.resolve() == authoritative_control_dir.resolve()
    except OSError as exc:
        raise ValueError(f"cannot resolve controller directory path: {exc}") from exc
    if same_dir:
        raise ValueError(
            f"refusing R23 detached cleanup adoption targeting authoritative controller directory: {parent}"
        )
    if gen_dir.exists() or default_gen_dir.exists():
        raise ValueError(
            f"refusing R23 detached cleanup adoption in generation-journaled controller directory: {parent}"
        )
    with _control_lock(parent):
        for p, label in (
            (control_state_path, "controller state path"),
            (sha_path, "controller state sha256 sidecar"),
            (intent_path, "detached snapshot write-intent"),
            (gen_dir, "controller state generations directory"),
            (default_gen_dir, "controller state generations directory"),
        ):
            if p.is_symlink():
                raise ValueError(f"{label} must not be a symlink: {p}")
        if parent.resolve() == authoritative_control_dir.resolve():
            raise ValueError(
                f"refusing R23 detached cleanup adoption targeting authoritative controller directory: {parent}"
            )
        if gen_dir.exists() or default_gen_dir.exists():
            raise ValueError(
                f"refusing R23 detached cleanup adoption in generation-journaled controller directory: {parent}"
            )
        for p, label in (
            (control_state_path, "controller state"),
            (sha_path, "controller state sha256 sidecar"),
            (intent_path, "detached snapshot write-intent"),
        ):
            if p.exists() and not stat.S_ISREG(p.lstat().st_mode):
                raise ValueError(f"{label} is not a regular file: {p}")
        if not (control_state_path.exists() or sha_path.exists() or intent_path.exists()):
            raise ValueError(
                f"no detached snapshot found at {control_state_path}; leaving R23 checkpoint unbound"
            )
        if intent_path.exists():
            body, _ = _read_detached_write_intent_marker(intent_path, control_state_path.name)
            if body["rollout_id"].strip() != clean_rid:
                raise ValueError(
                    f"detached snapshot write-intent rollout_id {body['rollout_id']!r} != expected "
                    f"{clean_rid!r}; leaving R23 checkpoint unbound"
                )
            if control_state_path.exists():
                try:
                    parsed = json.loads(control_state_path.read_bytes().decode("utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    parsed = None
                if isinstance(parsed, dict) and parsed.get("schema") == SCHEMA:
                    p_rid = parsed.get("rollout_id")
                    if isinstance(p_rid, str) and p_rid.strip() and p_rid.strip() not in ("unknown", clean_rid):
                        raise ValueError(
                            f"detached snapshot rollout_id {p_rid.strip()!r} != expected {clean_rid!r}; "
                            "leaving R23 checkpoint unbound"
                        )
            return {"ok": True, "evidence": "write_intent_marker", "path": str(control_state_path.resolve())}
        if control_state_path.exists() and sha_path.exists():
            intact: tuple[dict[str, Any], str] | None
            try:
                intact = _read_regular_json(control_state_path, "detached controller state")
                _verify_mandatory_sidecar(control_state_path, intact[1], "detached controller state")
            except ValueError:
                intact = None
            if intact is not None:
                parsed, digest = intact
                if (
                    parsed.get("schema") != SCHEMA
                    or parsed.get("status") not in ("ADMITTED", "REVOKED", "REVOKED_INDETERMINATE")
                    or isinstance(parsed.get("generation"), bool)
                    or type(parsed.get("generation")) is not int
                    or parsed["generation"] < 1
                    or parsed.get("rollout_id") != clean_rid
                ):
                    raise ValueError(
                        f"file at {control_state_path} is not a detached snapshot for rollout_id={clean_rid!r}; "
                        "leaving R23 checkpoint unbound"
                    )
                return {
                    "ok": True,
                    "evidence": "intact_snapshot",
                    "path": str(control_state_path.resolve()),
                    "control_state_sha256": digest,
                }
        if control_state_path.exists():
            decode_ok = False
            parsed_obj: Any = None
            try:
                parsed_obj = json.loads(control_state_path.read_bytes().decode("utf-8"))
                decode_ok = True
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                decode_ok = False
            if decode_ok:
                if (
                    not isinstance(parsed_obj, dict)
                    or parsed_obj.get("schema") != SCHEMA
                    or parsed_obj.get("status") not in ("ADMITTED", "REVOKED", "REVOKED_INDETERMINATE")
                    or isinstance(parsed_obj.get("generation"), bool)
                    or type(parsed_obj.get("generation")) is not int
                    or parsed_obj["generation"] < 1
                    or parsed_obj.get("rollout_id") != clean_rid
                ):
                    raise ValueError(
                        f"file at {control_state_path} is not a detached snapshot for rollout_id={clean_rid!r}; "
                        "leaving R23 checkpoint unbound"
                    )
                return {
                    "ok": True,
                    "evidence": "corrupt_or_partial_snapshot",
                    "path": str(control_state_path.resolve()),
                }
            if (sha_path.exists() and _is_valid_sidecar_text(sha_path, control_state_path.name)) or (
                control_state_path.name == "control_state.json"
            ):
                return {
                    "ok": True,
                    "evidence": "corrupt_snapshot_bytes",
                    "path": str(control_state_path.resolve()),
                }
            raise ValueError(
                f"unrecognized non-JSON file at {control_state_path} without matching sidecar; "
                "leaving R23 checkpoint unbound"
            )
        if _is_valid_sidecar_text(sha_path, control_state_path.name):
            return {"ok": True, "evidence": "orphan_sidecar", "path": str(control_state_path.resolve())}
        raise ValueError(
            f"invalid sidecar file at {sha_path}; leaving R23 checkpoint unbound"
        )


def _assert_detached_snapshot_absent_locked(
    *,
    control_state_path: Path,
    rollout_id: str,
    authoritative_control_dir: Path,
) -> dict[str, Any]:
    parent = control_state_path.parent
    sha_path = control_state_path.with_name(control_state_path.name + ".sha256")
    intent_path = _detached_write_intent_path(control_state_path)
    gen_dir = parent / f".{control_state_path.name}.generations"
    default_gen_dir = parent / ".control_state.json.generations"
    if parent.resolve() == authoritative_control_dir.resolve():
        raise ValueError(
            f"refusing R23 verified-absent closure targeting authoritative controller directory: {parent}"
        )
    for gd in (gen_dir, default_gen_dir):
        if gd.exists() or gd.is_symlink():
            raise ValueError(
                f"refusing R23 verified-absent closure in generation-journaled controller directory: {gd}"
            )
    checked: set[str] = set()
    for cand in (
        control_state_path,
        sha_path,
        intent_path,
        parent / "control_state.json",
        parent / "control_state.json.sha256",
        parent / ".control_state.json.write-intent.json",
    ):
        key = str(cand)
        if key in checked:
            continue
        checked.add(key)
        if cand.exists() or cand.is_symlink():
            raise ValueError(
                f"detached snapshot artifact still present at {cand}; "
                "use --adopt-r23-local-cleanup-target instead of --adopt-r23-local-cleanup-absent"
            )
    for entry in sorted(parent.iterdir(), key=lambda p: p.name):
        if not entry.name.endswith(".json") or entry.is_symlink():
            continue
        try:
            if not stat.S_ISREG(entry.lstat().st_mode):
                continue
            parsed = json.loads(entry.read_bytes().decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if (
            isinstance(parsed, dict)
            and parsed.get("schema") == SCHEMA
            and parsed.get("rollout_id") == rollout_id
            and (
                parsed.get("status") in ("ADMITTED", "REVOKED", "REVOKED_INDETERMINATE")
                or parsed.get("kind") == "detached_snapshot_write_intent"
            )
        ):
            raise ValueError(
                f"detached snapshot or write-intent artifact for rollout_id={rollout_id!r} still present at "
                f"{entry}; use --adopt-r23-local-cleanup-target instead of --adopt-r23-local-cleanup-absent"
            )
    return {"ok": True, "verified_absent": True, "path": str(control_state_path.resolve())}


@contextlib.contextmanager
def hold_verified_absent_detached_snapshot_lock_for_r23(
    *,
    control_state_path: Path,
    rollout_id: str,
    authoritative_control_dir: Path,
):
    """Hold destination `.control.lock` across final R23 absence verification and journal publication."""
    if not isinstance(rollout_id, str) or not rollout_id.strip():
        raise ValueError("rollout_id must be a non-empty string")
    clean_rid = rollout_id.strip()
    parent = control_state_path.parent
    gen_dir = parent / f".{control_state_path.name}.generations"
    default_gen_dir = parent / ".control_state.json.generations"
    if not parent.exists() or not parent.is_dir():
        raise ValueError(
            f"detached snapshot directory does not exist: {parent}; leaving R23 checkpoint unbound"
        )
    try:
        same_dir = parent.resolve() == authoritative_control_dir.resolve()
    except OSError as exc:
        raise ValueError(f"cannot resolve controller directory path: {exc}") from exc
    if same_dir:
        raise ValueError(
            f"refusing R23 verified-absent closure targeting authoritative controller directory: {parent}"
        )
    for gd in (gen_dir, default_gen_dir):
        if gd.exists() or gd.is_symlink():
            raise ValueError(
                f"refusing R23 verified-absent closure in generation-journaled controller directory: {gd}"
            )
    if _DETACHED_VERIFIED_ABSENT_LOCK_HOOK is not None:
        _DETACHED_VERIFIED_ABSENT_LOCK_HOOK("before_lock", control_state_path)
    with _control_lock(parent):
        info = _assert_detached_snapshot_absent_locked(
            control_state_path=control_state_path,
            rollout_id=clean_rid,
            authoritative_control_dir=authoritative_control_dir,
        )
        if _DETACHED_VERIFIED_ABSENT_LOCK_HOOK is not None:
            _DETACHED_VERIFIED_ABSENT_LOCK_HOOK("inside_lock_after_verify", control_state_path)
        yield info


def verify_detached_snapshot_absent_for_r23(
    *,
    control_state_path: Path,
    rollout_id: str,
    authoritative_control_dir: Path,
) -> dict[str, Any]:
    """Verify no detached snapshot or write-intent artifact remains before R23 verified-absent closure."""
    with hold_verified_absent_detached_snapshot_lock_for_r23(
        control_state_path=control_state_path,
        rollout_id=rollout_id,
        authoritative_control_dir=authoritative_control_dir,
    ) as info:
        return info


def _write_detached_snapshot_pair_locked(
    cs_path: Path,
    raw_bytes: bytes,
    digest: str,
    *,
    op: str,
    rollout_id: str,
    generation: int,
    status: str,
    hook: Callable[[str, Path], None] | None = None,
) -> str:
    """Publish a detached two-file snapshot with a self-verifying write-intent marker under `_control_lock`."""
    intent_path = _detached_write_intent_path(cs_path)
    sha_path = cs_path.with_name(cs_path.name + ".sha256")
    if cs_path.is_symlink():
        raise ValueError(f"controller state path must not be a symlink: {cs_path}")
    if sha_path.is_symlink():
        raise ValueError(f"controller state sha256 sidecar must not be a symlink: {sha_path}")
    if intent_path.is_symlink():
        raise ValueError(f"detached snapshot write-intent must not be a symlink: {intent_path}")
    prior_json_sha = _detached_file_sha256_or_none(cs_path, "controller state")
    prior_sidecar_sha = _detached_file_sha256_or_none(sha_path, "controller state sha256 sidecar")
    body = {
        "schema": SCHEMA,
        "kind": "detached_snapshot_write_intent",
        "op": op,
        "target_name": cs_path.name,
        "target_sha256": digest,
        "rollout_id": rollout_id,
        "generation": generation,
        "status": status,
        "prior_json_sha256": prior_json_sha,
        "prior_sidecar_sha256": prior_sidecar_sha,
    }
    envelope = {**body, "record_sha256": _sha256_bytes(_canonical_json_bytes(body))}
    _atomic_write_0600(intent_path, _canonical_json_bytes(envelope))
    if hook is not None:
        hook("after_intent_before_json", cs_path)
    _atomic_write_0600(cs_path, raw_bytes)
    if hook is not None:
        hook("after_json_before_sha", cs_path)
    _atomic_write_0600(sha_path, f"{digest}  {cs_path.name}\n".encode("utf-8"))
    intent_path.unlink()
    _fsync_dir(cs_path.parent)
    return digest


def install_detached_control_state_snapshot(
    *,
    source_path: Path,
    dest_path: Path,
    expect_rollout_id: str | None = None,
    allow_older_generation: bool = False,
    recover_legacy_revoke_intent: bool = False,
) -> dict[str, Any]:
    """Validate and install a detached two-file snapshot under the destination `.control.lock`."""
    clean_expect_rollout: str | None = None
    if expect_rollout_id is not None:
        if not isinstance(expect_rollout_id, str) or not expect_rollout_id.strip():
            raise ValueError("expect_rollout_id must be a non-empty string")
        clean_expect_rollout = expect_rollout_id.strip()
    if recover_legacy_revoke_intent and clean_expect_rollout is None:
        raise ValueError("--recover-legacy-revoke-intent requires --expect-rollout-id")
    if recover_legacy_revoke_intent and allow_older_generation:
        raise ValueError("--recover-legacy-revoke-intent cannot be combined with --allow-older-generation")
    src_sha_path = source_path.with_name(source_path.name + ".sha256")
    if source_path.is_symlink():
        raise ValueError(f"incoming detached controller state must not be a symlink: {source_path}")
    if src_sha_path.is_symlink():
        raise ValueError(f"incoming detached controller state sidecar must not be a symlink: {src_sha_path}")
    src_raw = _read_regular_bytes(source_path, "incoming detached controller state")
    src_digest = _sha256_bytes(src_raw)
    _verify_mandatory_sidecar(source_path, src_digest, "incoming detached controller state")
    try:
        src_data = json.loads(src_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"incoming detached controller state is invalid UTF-8 JSON: {exc}") from exc
    if not isinstance(src_data, dict):
        raise ValueError("incoming detached controller state must be a JSON object")
    if src_data.get("schema") != SCHEMA:
        raise ValueError(f"unsupported incoming detached snapshot schema: {src_data.get('schema')!r}")
    incoming_status = src_data.get("status")
    if incoming_status not in ("ADMITTED", "REVOKED"):
        raise ValueError(f"incoming detached snapshot status must be ADMITTED or REVOKED, got {incoming_status!r}")
    if src_data.get("authoritative_state_indeterminate") is True:
        raise ValueError("refusing to install indeterminate detached controller snapshot")
    incoming_gen = src_data.get("generation")
    if isinstance(incoming_gen, bool) or type(incoming_gen) is not int or incoming_gen < 1:
        raise ValueError(f"incoming detached snapshot generation must be an int >= 1, got {incoming_gen!r}")
    incoming_rollout_raw = src_data.get("rollout_id")
    if not isinstance(incoming_rollout_raw, str) or not incoming_rollout_raw.strip():
        raise ValueError(f"incoming detached snapshot missing non-empty rollout_id: {incoming_rollout_raw!r}")
    incoming_rollout = incoming_rollout_raw.strip()
    if clean_expect_rollout is not None and incoming_rollout != clean_expect_rollout:
        raise ValueError(
            f"incoming detached snapshot rollout_id {incoming_rollout!r} != expected {clean_expect_rollout!r}"
        )
    if not isinstance(src_data.get("in_flight"), dict) or not isinstance(src_data.get("completed_operations"), list):
        raise ValueError("incoming detached snapshot missing valid in_flight dict or completed_operations list")
    if source_path.resolve() == dest_path.resolve():
        raise ValueError(f"incoming detached snapshot source and dest must differ: {dest_path}")

    if _DETACHED_INSTALL_LOCK_HOOK is not None:
        _DETACHED_INSTALL_LOCK_HOOK("before_lock", dest_path)
    with _control_lock(dest_path.parent):
        dest_sha = dest_path.with_name(dest_path.name + ".sha256")
        dest_gen_dir = dest_path.parent / f".{dest_path.name}.generations"
        dest_intent = _detached_write_intent_path(dest_path)
        if dest_path.is_symlink():
            raise ValueError(f"controller state path must not be a symlink: {dest_path}")
        if dest_sha.is_symlink():
            raise ValueError(f"controller state sha256 sidecar must not be a symlink: {dest_sha}")
        if dest_gen_dir.is_symlink():
            raise ValueError(f"controller state generations directory must not be a symlink: {dest_gen_dir}")
        if dest_intent.is_symlink():
            raise ValueError(f"detached snapshot write-intent must not be a symlink: {dest_intent}")
        if dest_gen_dir.exists():
            raise ValueError(
                f"refusing detached snapshot install into generation-journaled controller directory: {dest_gen_dir}"
            )
        if _DETACHED_INSTALL_LOCK_HOOK is not None:
            _DETACHED_INSTALL_LOCK_HOOK("inside_lock", dest_path)
        reconcile_action = _reconcile_detached_write_intent_locked(
            dest_path,
            resume_install_sha256=src_digest,
            resume_install_rollout_id=incoming_rollout,
            resume_install_generation=incoming_gen,
            resume_install_status=incoming_status,
            recover_legacy_revoke_intent=recover_legacy_revoke_intent,
        )
        _check_detached_install_target_conflicts_locked(
            dest_path,
            incoming_rollout=incoming_rollout,
            incoming_gen=incoming_gen,
            incoming_status=incoming_status,
            allow_older_generation=allow_older_generation,
            inspect_corrupt_json=False,
        )
        _write_detached_snapshot_pair_locked(
            dest_path,
            src_raw,
            src_digest,
            op="install",
            rollout_id=incoming_rollout,
            generation=incoming_gen,
            status=incoming_status,
            hook=_DETACHED_INSTALL_LOCK_HOOK,
        )
    return {
        **src_data,
        "ok": True,
        "installed": True,
        "control_state_sha256": src_digest,
        "dest": str(dest_path),
        "reconciled_write_intent": reconcile_action,
    }


def revoke_detached_control_state_snapshot(
    *,
    control_state_path: Path,
    host: str,
    reason: str,
    rollout_id: str | None = None,
    detached_only: bool = False,
    authoritative_control_dir: Path | None = None,
    expect_rollout_id: str | None = None,
    max_generation: int | None = None,
    expect_snapshot_sha256: str | None = None,
    revoke_corrupt_only_if_revoked: bool = False,
    require_existing_snapshot: bool = False,
    authoritative_status: str | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Fail-closed local revocation preserving the two-file contract on detached host snapshots.

    When `detached_only=True`, enforces controller-directory exclusion, snapshot existence,
    and expected rollout/generation/digest guards atomically under `_control_lock`, never
    delegating to `_revoke_admission_locked` on a generation-journaled controller directory.
    Legacy callers (`detached_only=False`) retain delegation when a generations directory exists.
    """
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason must be a non-empty string")
    clean_expect_rollout: str | None = None
    if expect_rollout_id is not None:
        if not isinstance(expect_rollout_id, str) or not expect_rollout_id.strip():
            raise ValueError("expect_rollout_id must be a non-empty string")
        clean_expect_rollout = expect_rollout_id.strip()
    if max_generation is not None and (isinstance(max_generation, bool) or type(max_generation) is not int or max_generation < 1):
        raise ValueError(f"max_generation must be an int >= 1, got {max_generation!r}")
    if expect_snapshot_sha256 is not None and (
        not isinstance(expect_snapshot_sha256, str) or not SHA256_RE.fullmatch(expect_snapshot_sha256)
    ):
        raise ValueError(f"expect_snapshot_sha256 must be 64-char lowercase hex, got {expect_snapshot_sha256!r}")
    if _DETACHED_REVOKE_LOCK_HOOK is not None:
        _DETACHED_REVOKE_LOCK_HOOK("before_lock", control_state_path)
    with _control_lock(control_state_path.parent):
        sha_path = control_state_path.with_name(control_state_path.name + ".sha256")
        gen_dir = control_state_path.parent / f".{control_state_path.name}.generations"
        if control_state_path.is_symlink():
            raise ValueError(f"controller state path must not be a symlink: {control_state_path}")
        if sha_path.is_symlink():
            raise ValueError(f"controller state sha256 sidecar must not be a symlink: {sha_path}")
        if gen_dir.is_symlink():
            raise ValueError(f"controller state generations directory must not be a symlink: {gen_dir}")
        if gen_dir.exists() and not gen_dir.is_dir():
            raise ValueError(f"controller state generations path is not a directory: {gen_dir}")
        if detached_only:
            if authoritative_control_dir is not None:
                try:
                    same_dir = control_state_path.parent.resolve() == authoritative_control_dir.resolve()
                except OSError as exc:
                    raise ValueError(f"cannot resolve controller directory path: {exc}") from exc
                if same_dir:
                    return {
                        "ok": True,
                        "skipped": True,
                        "skip_reason": "authoritative_controller_dir",
                    }
            if gen_dir.exists():
                raise ValueError(
                    f"refusing detached snapshot revocation on generation-journaled controller directory: {gen_dir}"
                )
        elif gen_dir.exists():
            return _revoke_admission_locked(
                control_state_path=control_state_path,
                host=host,
                reason=reason,
                rollout_id=rollout_id,
                now=now,
                clock=clock,
            )

        _reconcile_detached_write_intent_locked(control_state_path)
        has_snapshot = control_state_path.exists() or sha_path.exists()
        if detached_only and not has_snapshot:
            if require_existing_snapshot:
                raise ValueError(
                    f"detached controller snapshot missing at {control_state_path}; "
                    "refusing silent skip during verified snapshot cleanup"
                )
            return {
                "ok": True,
                "skipped": True,
                "skip_reason": "no_detached_snapshot",
            }
        existing: dict[str, Any] | None = None
        indeterminate_err: str | None = None
        if not has_snapshot:
            existing = {}
        else:
            try:
                parsed, digest = _read_regular_json(control_state_path, "detached controller state")
                _verify_mandatory_sidecar(control_state_path, digest, "detached controller state")
                existing = parsed
            except Exception as exc:
                indeterminate_err = f"unrecoverable detached controller snapshot: {exc}"
            else:
                if detached_only:
                    if expect_snapshot_sha256 is not None and digest != expect_snapshot_sha256:
                        return {
                            "ok": True,
                            "skipped": True,
                            "skip_reason": "snapshot_digest_changed",
                            "status": parsed.get("status"),
                            "generation": parsed.get("generation"),
                            "rollout_id": parsed.get("rollout_id"),
                            "control_state_sha256": digest,
                        }
                    det_gen = parsed.get("generation")
                    matches_rollout = (
                        clean_expect_rollout is None or parsed.get("rollout_id") == clean_expect_rollout
                    )
                    matches_gen = max_generation is None or (
                        type(det_gen) is int and det_gen <= max_generation
                    )
                    if not (parsed.get("status") == "ADMITTED" and matches_rollout and matches_gen):
                        return {
                            "ok": True,
                            "skipped": True,
                            "skip_reason": "snapshot_not_stale_admitted",
                            "status": parsed.get("status"),
                            "generation": det_gen,
                            "rollout_id": parsed.get("rollout_id"),
                            "control_state_sha256": digest,
                        }
        if (
            detached_only
            and indeterminate_err is not None
            and revoke_corrupt_only_if_revoked
            and authoritative_status != "REVOKED"
        ):
            raise ValueError(
                f"detached controller snapshot is corrupt while authoritative controller status is "
                f"{authoritative_status!r}; refresh via install-detached-control-state before retrying: "
                f"{indeterminate_err}"
            )
        if _DETACHED_REVOKE_LOCK_HOOK is not None:
            _DETACHED_REVOKE_LOCK_HOOK("inside_lock_after_read", control_state_path)

        if indeterminate_err is None and has_snapshot and isinstance(existing, dict):
            if (
                existing.get("authoritative_state_indeterminate") is True
                or existing.get("status") == "REVOKED_INDETERMINATE"
            ):
                indeterminate_err = str(
                    existing.get("indeterminate_reason") or "prior state already REVOKED_INDETERMINATE"
                )
            elif (
                not isinstance(existing.get("in_flight"), dict)
                or (existing.get("rollback_owner") is not None and not isinstance(existing.get("rollback_owner"), dict))
                or not isinstance(existing.get("completed_operations"), list)
            ):
                indeterminate_err = (
                    "existing detached controller snapshot has malformed in_flight/rollback_owner/completed_operations"
                )

        if isinstance(existing, dict) and type(existing.get("generation")) is int:
            prev_gen = existing["generation"]
        elif indeterminate_err is not None:
            prev_gen = 1
        else:
            prev_gen = 0

        current = _now_utc(clock, now)
        if indeterminate_err is not None:
            state: dict[str, Any] = {
                "schema": SCHEMA,
                "generation": prev_gen + 1,
                "rollout_id": (
                    rollout_id.strip()
                    if rollout_id
                    else (existing.get("rollout_id") if isinstance(existing, dict) else None)
                ) or "unknown",
                "status": "REVOKED_INDETERMINATE",
                "revoked": True,
                "authoritative_state_indeterminate": True,
                "indeterminate_reason": indeterminate_err,
                "revoked_by_host": host.strip(),
                "revoked_reason": reason.strip(),
                "updated_at": _format_utc(current),
                "pins_sha256": None,
                "kit_manifest_sha256": None,
                "admitted_hosts": [],
                "offline_handoff_approved_hosts": [],
                "expected_canary_run_dir": None,
                "grants": {},
                "in_flight": None,
                "rollback_owner": None,
                "completed_operations": None,
            }
        else:
            assert isinstance(existing, dict)
            state = {
                "schema": SCHEMA,
                "generation": prev_gen + 1,
                "rollout_id": (rollout_id.strip() if rollout_id else existing.get("rollout_id")) or "unknown",
                "status": "REVOKED",
                "revoked": True,
                "revoked_by_host": host.strip(),
                "revoked_reason": reason.strip(),
                "updated_at": _format_utc(current),
                "pins_sha256": existing.get("pins_sha256"),
                "kit_manifest_sha256": existing.get("kit_manifest_sha256"),
                "admitted_hosts": [],
                "offline_handoff_approved_hosts": [],
                "expected_canary_run_dir": existing.get("expected_canary_run_dir"),
                "grants": {},
                "in_flight": existing.get("in_flight") if isinstance(existing.get("in_flight"), dict) else {},
                "rollback_owner": existing.get("rollback_owner") if isinstance(existing.get("rollback_owner"), dict) else None,
                "completed_operations": list(existing.get("completed_operations") or []),
            }
            if "rollout_scope" in existing:
                state["rollout_scope"] = existing["rollout_scope"]
        raw_state = _canonical_json_bytes(state)
        digest = _sha256_bytes(raw_state)
        _write_detached_snapshot_pair_locked(
            control_state_path,
            raw_state,
            digest,
            op="revoke",
            rollout_id=str(state.get("rollout_id") or "unknown"),
            generation=int(state["generation"]),
            status=str(state["status"]),
            hook=_DETACHED_REVOKE_LOCK_HOOK,
        )
    return {**state, "ok": True, "skipped": False, "control_state_sha256": digest}


_ROLLBACK_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")


def _validate_rollback_token(raw: str | None, label: str) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError(f"{label} must be a string")
    cleaned = raw.strip()
    if not cleaned:
        return None
    if not _ROLLBACK_TOKEN_RE.fullmatch(cleaned):
        raise ValueError(f"{label} contains invalid characters: {raw!r}")
    return cleaned


def claim_controller_rollback(
    *,
    control_dir: Path,
    host: str,
    rollout_id: str,
    approval_sha256: str,
    reason: str,
    resume_claim_id: str | None = None,
    request_id: str | None = None,
    supersedes_approval_sha256: str | None = None,
    handoff_approval_sha256: str | None = None,
    handoff_receipt_sha256: str | None = None,
    phase: str = "full",
    attempt_id: str | None = None,
    supersede_attempt_id: str | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Revoke forward admission and acquire the single exclusive, fenced rollback_owner claim.

    Refuses while any forward operation remains in `in_flight` (must reconcile via
    `controller-complete` first). Supports idempotent post-commit response-loss recovery
    via persistent caller `request_id`, approved renewal of an expired split handoff via
    `supersedes_approval_sha256`, multi-renewal handoff-chain validation via
    `handoff_approval_sha256` / `handoff_receipt_sha256`, and single-attempt execution
    fencing via `attempt_id` (refusing concurrent resumes unless explicitly superseding
    a dead attempt).
    """
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")
    if phase not in ("full", "revert", "activate"):
        raise ValueError(f"phase must be 'full', 'revert', or 'activate', got {phase!r}")
    if not isinstance(rollout_id, str) or not rollout_id.strip():
        raise ValueError("rollout_id must be a non-empty string")
    if not isinstance(approval_sha256, str) or not SHA256_RE.fullmatch(approval_sha256):
        raise ValueError(f"approval_sha256 must be 64-char lowercase hex, got {approval_sha256!r}")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason must be a non-empty string")
    if supersedes_approval_sha256 is not None and not SHA256_RE.fullmatch(supersedes_approval_sha256):
        raise ValueError(f"supersedes_approval_sha256 must be 64-char lowercase hex, got {supersedes_approval_sha256!r}")
    if handoff_approval_sha256 is not None and not SHA256_RE.fullmatch(handoff_approval_sha256):
        raise ValueError(f"handoff_approval_sha256 must be 64-char lowercase hex, got {handoff_approval_sha256!r}")
    if handoff_receipt_sha256 is not None and not SHA256_RE.fullmatch(handoff_receipt_sha256):
        raise ValueError(f"handoff_receipt_sha256 must be 64-char lowercase hex, got {handoff_receipt_sha256!r}")
    rid = rollout_id.strip()
    clean_resume = _validate_rollback_token(resume_claim_id, "resume_claim_id")
    clean_request = _validate_rollback_token(request_id, "request_id")
    clean_attempt = _validate_rollback_token(attempt_id, "attempt_id")
    clean_supersede_att = _validate_rollback_token(supersede_attempt_id, "supersede_attempt_id")
    clean_supersedes = supersedes_approval_sha256.strip() if isinstance(supersedes_approval_sha256, str) and supersedes_approval_sha256.strip() else None
    clean_handoff_approval = handoff_approval_sha256.strip() if isinstance(handoff_approval_sha256, str) and handoff_approval_sha256.strip() else None
    clean_handoff_receipt = handoff_receipt_sha256.strip() if isinstance(handoff_receipt_sha256, str) and handoff_receipt_sha256.strip() else None

    cs_path = control_dir / "control_state.json"
    with _control_lock(control_dir):
        state, current_digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=True)
        _require_determinate_controller_state(state, "controller-rollback-claim")
        existing_rid = state.get("rollout_id")
        if existing_rid and existing_rid != "unknown" and existing_rid != rid:
            raise ValueError(
                f"controller rollout_id {existing_rid!r} != rollback rollout_id {rid!r}"
            )
        current = _now_utc(clock, now)
        now_str = _format_utc(current)
        if state.get("status") != "REVOKED" or state.get("revoked") is not True:
            prev_gen = state.get("generation") if type(state.get("generation")) is int else 0
            state["generation"] = prev_gen + 1
            state["status"] = "REVOKED"
            state["revoked"] = True
            state["revoked_by_host"] = host
            state["revoked_reason"] = reason.strip()
            state["admitted_hosts"] = []
            state["offline_handoff_approved_hosts"] = []
            state["grants"] = {}
            state["updated_at"] = now_str
            # Persist REVOKED immediately so no new forward grant can slip in while in_flight drains.
            current_digest = _write_control_state_atomic(cs_path, state)

        in_flight = _validate_dict_map(state.get("in_flight"), "controller state in_flight")
        if in_flight:
            raise ValueError(
                f"cannot claim rollback while forward operations remain in_flight: "
                f"{sorted(in_flight.keys())}; reconcile via controller-complete first"
            )
        existing_owner = state.get("rollback_owner")
        completed_list = _validate_completed_list(
            state.get("completed_operations"), "controller state completed_operations"
        )
        if existing_owner is None:
            for rec in completed_list:
                if rec.get("phase") != "rollback" or rec.get("host") != host:
                    continue
                if (clean_resume is not None and rec.get("claim_id") == clean_resume) or (
                    clean_request is not None and rec.get("request_id") == clean_request
                ):
                    raise ValueError(
                        f"rollback claim {rec.get('claim_id')!r} already completed "
                        f"(outcome={rec.get('outcome')!r}); refusing duplicate rollback claim"
                    )
            if clean_resume is not None:
                raise ValueError(
                    f"stale resume_claim_id {clean_resume!r} has no active rollback_owner; "
                    "refusing unmatched resume"
                )
        if existing_owner is not None:
            if not isinstance(existing_owner, dict):
                raise ValueError("controller state rollback_owner must be an object or null")
            owner_id = existing_owner.get("claim_id")
            id_match = (
                existing_owner.get("host") == host
                and existing_owner.get("rollout_id") == rid
                and (
                    (clean_resume is not None and owner_id == clean_resume)
                    or (clean_request is not None and existing_owner.get("request_id") == clean_request)
                )
            )
            if not id_match:
                raise ValueError(
                    f"rollback already owned by claim {owner_id!r} "
                    f"on host {existing_owner.get('host')!r}"
                )

            # Validate ALL renewal, handoff, and attempt-fencing invariants on locals BEFORE mutating existing_owner.
            superseded_list = list(existing_owner.get("superseded_approval_sha256s") or [])
            initial_sha = existing_owner.get("initial_approval_sha256") or (
                superseded_list[0] if superseded_list else existing_owner.get("approval_sha256")
            )
            will_renew = False
            if existing_owner.get("approval_sha256") == approval_sha256:
                if clean_supersedes is not None and not (superseded_list and superseded_list[-1] == clean_supersedes):
                    raise ValueError(
                        f"rollback claim {owner_id!r} supersedes_approval_sha256 {clean_supersedes!r} "
                        f"does not match prior superseded approval {superseded_list[-1] if superseded_list else None!r}"
                    )
            elif (
                clean_supersedes is not None
                and clean_resume == owner_id
                and existing_owner.get("approval_sha256") == clean_supersedes
            ):
                if approval_sha256 in superseded_list:
                    raise ValueError(
                        f"rollback claim {owner_id!r} cyclic approval renewal refused for {approval_sha256!r}"
                    )
                will_renew = True
            else:
                raise ValueError(
                    f"rollback claim {owner_id!r} approval_sha256 mismatch "
                    f"(active={existing_owner.get('approval_sha256')!r}, requested={approval_sha256!r})"
                )

            recorded_hr = existing_owner.get("handoff_receipt_sha256")
            recorded_ha = existing_owner.get("handoff_approval_sha256")
            if recorded_hr is not None:
                if phase == "activate" and clean_handoff_receipt is None:
                    raise ValueError(
                        f"rollback claim {owner_id!r} requires --handoff-receipt-sha256 for activate"
                    )
                if clean_handoff_receipt is not None and clean_handoff_receipt != recorded_hr:
                    raise ValueError(
                        f"rollback claim {owner_id!r} handoff_receipt_sha256 mismatch "
                        f"(recorded={recorded_hr!r}, requested={clean_handoff_receipt!r})"
                    )
            if clean_handoff_approval is not None:
                if recorded_ha is not None:
                    if clean_handoff_approval != recorded_ha:
                        raise ValueError(
                            f"rollback claim {owner_id!r} handoff_approval_sha256 mismatch "
                            f"(recorded={recorded_ha!r}, requested={clean_handoff_approval!r})"
                        )
                else:
                    known_approvals = {
                        s
                        for s in (initial_sha, *superseded_list, existing_owner.get("approval_sha256"))
                        if isinstance(s, str)
                    }
                    if clean_handoff_approval not in known_approvals:
                        raise ValueError(
                            f"rollback claim {owner_id!r} handoff_approval_sha256 {clean_handoff_approval!r} "
                            "is not part of this claim's approval chain"
                        )

            ended_list = list(existing_owner.get("ended_attempts") or [])
            retired_attempt_ids = {
                e.get("attempt_id")
                for e in ended_list
                if isinstance(e, dict) and isinstance(e.get("attempt_id"), str)
            }
            cur_att = existing_owner.get("active_attempt")
            cur_seq = existing_owner.get("fence_seq") if type(existing_owner.get("fence_seq")) is int else 1
            att_action: str | None = None
            if clean_attempt is not None:
                # M2: reject retired attempt IDs on EVERY claim path, including supersession.
                if clean_attempt in retired_attempt_ids:
                    raise ValueError(
                        f"rollback attempt {clean_attempt!r} already ended; refusing reuse/replay"
                    )
                if isinstance(cur_att, dict):
                    if cur_att.get("attempt_id") == clean_attempt and cur_att.get("phase") == phase:
                        if clean_supersede_att is not None:
                            raise ValueError(
                                f"cannot supersede attempt {clean_supersede_att!r} with identical attempt_id {clean_attempt!r}"
                            )
                        att_action = "noop"
                    elif clean_supersede_att is not None and cur_att.get("attempt_id") == clean_supersede_att:
                        if clean_attempt == cur_att.get("attempt_id"):
                            raise ValueError(
                                f"replacement attempt_id {clean_attempt!r} must differ from superseded attempt {clean_supersede_att!r}"
                            )
                        att_action = "supersede"
                    else:
                        raise ValueError(
                            f"rollback claim {owner_id!r} already has active attempt "
                            f"{cur_att.get('attempt_id')!r} (phase={cur_att.get('phase')!r}); "
                            "refusing concurrent resume"
                        )
                elif cur_att is None:
                    att_action = "start"
                else:
                    raise ValueError("controller state rollback_owner.active_attempt must be an object or null")

            mutated = False
            if will_renew:
                superseded_list.append(clean_supersedes)
                existing_owner["approval_sha256"] = approval_sha256
                existing_owner["superseded_approval_sha256s"] = superseded_list
                existing_owner["renewed_at"] = now_str
                mutated = True
            if att_action == "supersede":
                ended_list.append({
                    **cur_att,
                    "outcome": "superseded",
                    "ended_at": now_str,
                })
                cur_seq += 1
                existing_owner["fence_seq"] = cur_seq
                existing_owner["active_attempt"] = {
                    "attempt_id": clean_attempt,
                    "phase": phase,
                    "fence_seq": cur_seq,
                    "started_at": now_str,
                }
                existing_owner["ended_attempts"] = ended_list
                mutated = True
            elif att_action == "start":
                cur_seq += 1
                existing_owner["fence_seq"] = cur_seq
                existing_owner["active_attempt"] = {
                    "attempt_id": clean_attempt,
                    "phase": phase,
                    "fence_seq": cur_seq,
                    "started_at": now_str,
                }
                mutated = True

            if mutated:
                state["rollback_owner"] = existing_owner
                state["updated_at"] = now_str
                current_digest = _write_control_state_atomic(cs_path, state)
            return {
                "schema": SCHEMA,
                "ok": True,
                "status": "REVOKED",
                "revoked": True,
                "resumed": True,
                "generation": state.get("generation"),
                "rollback_owner": existing_owner,
                "control_state_sha256": current_digest,
            }

        claim_id = f"rbc_{secrets.token_hex(8)}"
        active_att = (
            {
                "attempt_id": clean_attempt,
                "phase": phase,
                "fence_seq": 1,
                "started_at": now_str,
            }
            if clean_attempt is not None
            else None
        )
        owner_obj: dict[str, Any] = {
            "claim_id": claim_id,
            "host": host,
            "rollout_id": rid,
            "generation": state.get("generation"),
            "initial_approval_sha256": approval_sha256,
            "approval_sha256": approval_sha256,
            "handoff_approval_sha256": None,
            "handoff_receipt_sha256": None,
            "request_id": clean_request,
            "fence_seq": 1,
            "active_attempt": active_att,
            "superseded_approval_sha256s": [],
            "ended_attempts": [],
            "claimed_at": now_str,
        }
        state["rollback_owner"] = owner_obj
        state["updated_at"] = now_str
        new_digest = _write_control_state_atomic(cs_path, state)
    return {
        "schema": SCHEMA,
        "ok": True,
        "status": "REVOKED",
        "revoked": True,
        "resumed": False,
        "generation": state.get("generation"),
        "rollback_owner": owner_obj,
        "control_state_sha256": new_digest,
    }


def _validate_positive_fence_seq(value: int | None, label: str = "fence_seq") -> int | None:
    if value is None:
        return None
    if type(value) is not int or value < 1:
        raise ValueError(f"{label} must be a positive integer, got {value!r}")
    return value


def end_controller_rollback_attempt(
    *,
    control_dir: Path,
    host: str,
    claim_id: str,
    attempt_id: str,
    outcome: str,
    reason: str | None = None,
    handoff_receipt_sha256: str | None = None,
    replace_handoff_receipt_sha256: str | None = None,
    fence_seq: int | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Clear the fenced active_attempt on rollback_owner while retaining the claim."""
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")
    if outcome not in ("handed_off", "failed", "aborted"):
        raise ValueError(f"outcome must be 'handed_off', 'failed', or 'aborted', got {outcome!r}")
    if handoff_receipt_sha256 is not None:
        if outcome != "handed_off":
            raise ValueError("handoff_receipt_sha256 is only valid when outcome == 'handed_off'")
        if not SHA256_RE.fullmatch(handoff_receipt_sha256):
            raise ValueError(
                f"handoff_receipt_sha256 must be 64-char lowercase hex, got {handoff_receipt_sha256!r}"
            )
    if replace_handoff_receipt_sha256 is not None:
        if outcome != "handed_off":
            raise ValueError("replace_handoff_receipt_sha256 is only valid when outcome == 'handed_off'")
        if not SHA256_RE.fullmatch(replace_handoff_receipt_sha256):
            raise ValueError(
                f"replace_handoff_receipt_sha256 must be 64-char lowercase hex, got {replace_handoff_receipt_sha256!r}"
            )
    clean_fence = _validate_positive_fence_seq(fence_seq)
    clean_claim = _validate_rollback_token(claim_id, "claim_id")
    clean_attempt = _validate_rollback_token(attempt_id, "attempt_id")
    if not clean_claim or not clean_attempt:
        raise ValueError("claim_id and attempt_id must be non-empty strings")
    clean_handoff_receipt = handoff_receipt_sha256.strip() if handoff_receipt_sha256 else None
    clean_replace_receipt = replace_handoff_receipt_sha256.strip() if replace_handoff_receipt_sha256 else None

    cs_path = control_dir / "control_state.json"
    with _control_lock(control_dir):
        state, digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=True)
        _require_determinate_controller_state(state, "controller-rollback-attempt-end")
        owner = state.get("rollback_owner")
        if not isinstance(owner, dict):
            raise ValueError("no active rollback_owner claim")
        if owner.get("claim_id") != clean_claim or owner.get("host") != host:
            raise ValueError(
                f"rollback_owner mismatch: active={owner.get('claim_id')!r}/{owner.get('host')!r}, "
                f"requested={clean_claim!r}/{host!r}"
            )
        ended = list(owner.get("ended_attempts") or [])
        cur_att = owner.get("active_attempt")
        if cur_att is None:
            if ended and ended[-1].get("attempt_id") == clean_attempt:
                recorded_outcome = ended[-1].get("outcome")
                if recorded_outcome != outcome:
                    raise ValueError(
                        f"rollback attempt {clean_attempt!r} already ended with conflicting outcome "
                        f"{recorded_outcome!r} != {outcome!r}"
                    )
                if clean_fence is not None and ended[-1].get("fence_seq") != clean_fence:
                    raise ValueError(
                        f"rollback attempt {clean_attempt!r} fence_seq mismatch on idempotent retry: "
                        f"recorded={ended[-1].get('fence_seq')!r}, requested={clean_fence!r}"
                    )
                if (
                    clean_handoff_receipt is not None
                    and owner.get("handoff_receipt_sha256") is not None
                    and owner.get("handoff_receipt_sha256") != clean_handoff_receipt
                ):
                    raise ValueError(
                        f"rollback attempt {clean_attempt!r} handoff_receipt_sha256 mismatch on idempotent retry"
                    )
                return {
                    "schema": SCHEMA,
                    "ok": True,
                    "status": "ATTEMPT_ENDED",
                    "idempotent_retry": True,
                    "rollback_owner": owner,
                    "control_state_sha256": digest,
                }
            if any(isinstance(e, dict) and e.get("attempt_id") == clean_attempt for e in ended[:-1]):
                raise ValueError(
                    f"rollback attempt {clean_attempt!r} already ended earlier on rollback claim {clean_claim!r}"
                )
            raise ValueError(f"no active attempt {clean_attempt!r} on rollback claim {clean_claim!r}")
        if not isinstance(cur_att, dict) or cur_att.get("attempt_id") != clean_attempt:
            raise ValueError(
                f"active attempt mismatch: active={cur_att.get('attempt_id') if isinstance(cur_att, dict) else cur_att!r}, "
                f"requested={clean_attempt!r}"
            )
        if clean_fence is not None and cur_att.get("fence_seq") != clean_fence:
            raise ValueError(
                f"active attempt fence_seq mismatch: active={cur_att.get('fence_seq')!r}, requested={clean_fence!r}"
            )
        existing_hr = owner.get("handoff_receipt_sha256")
        replaced_hrs = list(owner.get("replaced_handoff_receipt_sha256s") or [])
        if outcome == "handed_off" and clean_handoff_receipt is not None:
            if existing_hr is not None and existing_hr != clean_handoff_receipt:
                if clean_replace_receipt != existing_hr:
                    raise ValueError(
                        f"rollback claim {clean_claim!r} already bound to handoff_receipt_sha256 "
                        f"{existing_hr!r}; refusing implicit replacement with {clean_handoff_receipt!r}"
                    )
                replaced_hrs.append(existing_hr)
            elif existing_hr is None and clean_replace_receipt is not None:
                raise ValueError(
                    f"rollback claim {clean_claim!r} has no prior handoff_receipt_sha256 to replace"
                )
        elif clean_replace_receipt is not None:
            raise ValueError("replace_handoff_receipt_sha256 requires handoff_receipt_sha256")

        now_str = _format_utc(_now_utc(clock, now))
        ended.append({
            **cur_att,
            "outcome": outcome,
            "reason": reason.strip() if isinstance(reason, str) and reason.strip() else None,
            "ended_at": now_str,
        })
        if outcome == "handed_off" and clean_handoff_receipt is not None:
            if replaced_hrs:
                owner["replaced_handoff_receipt_sha256s"] = replaced_hrs
            owner["handoff_receipt_sha256"] = clean_handoff_receipt
            owner["handoff_approval_sha256"] = owner.get("approval_sha256")
        owner["active_attempt"] = None
        owner["ended_attempts"] = ended
        state["rollback_owner"] = owner
        state["updated_at"] = now_str
        new_digest = _write_control_state_atomic(cs_path, state)
    return {
        "schema": SCHEMA,
        "ok": True,
        "status": "ATTEMPT_ENDED",
        "idempotent_retry": False,
        "rollback_owner": owner,
        "control_state_sha256": new_digest,
    }


def _find_completed_rollback_record(
    completed: list[dict[str, Any]],
    *,
    host: str,
    claim_id: str,
) -> dict[str, Any] | None:
    for rec in completed:
        if rec.get("phase") == "rollback" and rec.get("host") == host and rec.get("claim_id") == claim_id:
            return rec
    return None


def inspect_controller_rollback_status(
    *,
    control_dir: Path,
    host: str,
    claim_id: str,
    attempt_id: str | None = None,
    fence_seq: int | None = None,
    outcome: str = "succeeded",
    observed_revision: str | None = None,
) -> dict[str, Any]:
    """Read-only inspection of whether a rollback claim is already released, active, or absent."""
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")
    if outcome not in ("succeeded", "aborted"):
        raise ValueError(f"outcome must be 'succeeded' or 'aborted', got {outcome!r}")
    clean_claim = _validate_rollback_token(claim_id, "claim_id")
    if not clean_claim:
        raise ValueError("claim_id must be a non-empty string")
    clean_attempt = _validate_rollback_token(attempt_id, "attempt_id")
    clean_fence = _validate_positive_fence_seq(fence_seq)
    clean_rev = observed_revision.strip() if isinstance(observed_revision, str) and observed_revision.strip() else None

    cs_path = control_dir / "control_state.json"
    with _control_lock(control_dir):
        state, digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=False)
        _require_determinate_controller_state(state, "controller-rollback-status")
        owner = state.get("rollback_owner")
        completed = list(
            _validate_completed_list(state.get("completed_operations"), "controller state completed_operations")
        )
        # M2: check completed_operations BEFORE treating a newer active rollback_owner as a mismatch.
        rec = _find_completed_rollback_record(completed, host=host, claim_id=clean_claim)
        if rec is not None:
            if (
                rec.get("outcome") == outcome
                and (clean_attempt is None or rec.get("attempt_id") == clean_attempt)
                and (clean_fence is None or rec.get("fence_seq") == clean_fence)
                and (clean_rev is None or rec.get("observed_revision") == clean_rev)
            ):
                return {
                    "schema": SCHEMA,
                    "ok": True,
                    "status": "ALREADY_RELEASED",
                    "already_released": True,
                    "record": rec,
                    "control_state_sha256": digest,
                }
            raise ValueError(
                f"rollback claim {clean_claim!r} already completed with different "
                f"outcome/attempt/fence/revision (recorded={rec.get('outcome')!r}/"
                f"{rec.get('attempt_id')!r}/{rec.get('fence_seq')!r}/{rec.get('observed_revision')!r})"
            )
        if isinstance(owner, dict):
            if owner.get("claim_id") == clean_claim and owner.get("host") == host:
                return {
                    "schema": SCHEMA,
                    "ok": True,
                    "status": "ACTIVE",
                    "already_released": False,
                    "rollback_owner": owner,
                    "control_state_sha256": digest,
                }
            raise ValueError(
                f"rollback_owner mismatch: active={owner.get('claim_id')!r}/{owner.get('host')!r}, "
                f"requested={clean_claim!r}/{host!r}"
            )
        if owner is not None:
            raise ValueError("controller state rollback_owner must be an object or null")
        return {
            "schema": SCHEMA,
            "ok": True,
            "status": "NOT_FOUND",
            "already_released": False,
            "control_state_sha256": digest,
        }


def release_controller_rollback(
    *,
    control_dir: Path,
    host: str,
    claim_id: str,
    outcome: str,
    observed_revision: str,
    attempt_id: str | None = None,
    fence_seq: int | None = None,
    reason: str | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Release an active rollback_owner claim bound to the exact current active attempt and fence."""
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")
    if outcome not in ("succeeded", "aborted"):
        raise ValueError(f"outcome must be 'succeeded' or 'aborted', got {outcome!r}")
    if not isinstance(claim_id, str) or not claim_id.strip():
        raise ValueError("claim_id must be a non-empty string")
    if not isinstance(observed_revision, str) or not observed_revision.strip():
        raise ValueError("observed_revision must be a non-empty string")
    clean_claim = claim_id.strip()
    clean_attempt = _validate_rollback_token(attempt_id, "attempt_id")
    clean_fence = _validate_positive_fence_seq(fence_seq)

    cs_path = control_dir / "control_state.json"
    with _control_lock(control_dir):
        state, digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=True)
        _require_determinate_controller_state(state, "controller-rollback-release")
        owner = state.get("rollback_owner")
        completed = list(_validate_completed_list(state.get("completed_operations"), "controller state completed_operations"))
        # M2: match historical completed record first even if a later claim owns rollback_owner.
        rec = _find_completed_rollback_record(completed, host=host, claim_id=clean_claim)
        if rec is not None:
            if (
                rec.get("outcome") == outcome
                and rec.get("observed_revision") == observed_revision.strip()
                and (clean_attempt is None or rec.get("attempt_id") == clean_attempt)
                and (clean_fence is None or rec.get("fence_seq") == clean_fence)
            ):
                return {
                    "schema": SCHEMA,
                    "ok": True,
                    "status": "RELEASED",
                    "idempotent_retry": True,
                    "controller_status": state.get("status"),
                    "generation": state.get("generation"),
                    "record": rec,
                    "control_state_sha256": digest,
                }
            raise ValueError(
                f"rollback claim {clean_claim!r} already completed with different "
                f"outcome/attempt/fence/revision (recorded={rec.get('outcome')!r}/"
                f"{rec.get('attempt_id')!r}/{rec.get('fence_seq')!r}/{rec.get('observed_revision')!r})"
            )
        if not isinstance(owner, dict):
            raise ValueError("no active rollback_owner claim to release")
        if owner.get("claim_id") != clean_claim or owner.get("host") != host:
            raise ValueError(
                f"rollback_owner mismatch: active={owner.get('claim_id')!r}/{owner.get('host')!r}, "
                f"requested={clean_claim!r}/{host!r}"
            )
        # H3: require an exact active attempt and matching fence_seq for any live release.
        cur_att = owner.get("active_attempt")
        if not isinstance(cur_att, dict):
            raise ValueError(
                f"rollback claim {clean_claim!r} has no active attempt; refusing release "
                "(use controller-rollback-abort-owner for explicit owner-only abort)"
            )
        if clean_attempt is None:
            raise ValueError(
                f"rollback claim {clean_claim!r} has active attempt {cur_att.get('attempt_id')!r}; "
                "--attempt-id is required to release"
            )
        if cur_att.get("attempt_id") != clean_attempt:
            raise ValueError(
                f"rollback attempt fence mismatch: active={cur_att.get('attempt_id')!r}, "
                f"requested={clean_attempt!r}"
            )
        active_fence = cur_att.get("fence_seq")
        owner_fence = owner.get("fence_seq")
        if type(active_fence) is not int or active_fence < 1 or type(owner_fence) is not int or owner_fence < 1:
            raise ValueError(
                f"rollback claim {clean_claim!r} has invalid stored fence_seq "
                f"(active={active_fence!r}, owner={owner_fence!r})"
            )
        # M2: require a positive exact --fence-seq on every live release.
        if clean_fence is None:
            raise ValueError(
                f"rollback claim {clean_claim!r} live release requires positive --fence-seq "
                f"(active={active_fence!r})"
            )
        if active_fence != clean_fence or owner_fence != clean_fence:
            raise ValueError(
                f"rollback fence_seq mismatch: active={active_fence!r}, owner={owner_fence!r}, "
                f"requested={clean_fence!r}"
            )
        current = _now_utc(clock, now)
        now_str = _format_utc(current)
        record = {
            "host": host,
            "rollout_id": owner.get("rollout_id"),
            "phase": "rollback",
            "claim_id": clean_claim,
            "request_id": owner.get("request_id"),
            "attempt_id": clean_attempt,
            "fence_seq": active_fence,
            "generation": owner.get("generation"),
            "outcome": outcome,
            "observed_revision": observed_revision.strip(),
            "reason": reason.strip() if isinstance(reason, str) and reason.strip() else None,
            "claimed_at": owner.get("claimed_at"),
            "completed_at": now_str,
        }
        completed.append(record)
        state["completed_operations"] = completed
        state["rollback_owner"] = None
        state["updated_at"] = now_str
        new_digest = _write_control_state_atomic(cs_path, state)
    return {
        "schema": SCHEMA,
        "ok": True,
        "status": "RELEASED",
        "controller_status": state.get("status"),
        "generation": state.get("generation"),
        "record": record,
        "control_state_sha256": new_digest,
    }


def abort_controller_rollback_owner(
    *,
    control_dir: Path,
    host: str,
    claim_id: str,
    expected_fence_seq: int,
    reason: str,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Explicit owner-only abort clearing a rollback claim that has no active attempt."""
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")
    clean_claim = _validate_rollback_token(claim_id, "claim_id")
    if not clean_claim:
        raise ValueError("claim_id must be a non-empty string")
    clean_fence = _validate_positive_fence_seq(expected_fence_seq, "expected_fence_seq")
    assert clean_fence is not None
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason must be a non-empty string")

    cs_path = control_dir / "control_state.json"
    with _control_lock(control_dir):
        state, digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=True)
        _require_determinate_controller_state(state, "controller-rollback-abort-owner")
        owner = state.get("rollback_owner")
        completed = list(_validate_completed_list(state.get("completed_operations"), "controller state completed_operations"))
        rec = _find_completed_rollback_record(completed, host=host, claim_id=clean_claim)
        if rec is not None:
            if (
                rec.get("owner_only_abort") is True
                and rec.get("outcome") == "aborted"
                and rec.get("fence_seq") == clean_fence
            ):
                return {
                    "schema": SCHEMA,
                    "ok": True,
                    "status": "OWNER_ABORTED",
                    "idempotent_retry": True,
                    "controller_status": state.get("status"),
                    "generation": state.get("generation"),
                    "record": rec,
                    "control_state_sha256": digest,
                }
            raise ValueError(
                f"rollback claim {clean_claim!r} already completed with different record {rec!r}"
            )
        if not isinstance(owner, dict):
            raise ValueError("no active rollback_owner claim to abort")
        if owner.get("claim_id") != clean_claim or owner.get("host") != host:
            raise ValueError(
                f"rollback_owner mismatch: active={owner.get('claim_id')!r}/{owner.get('host')!r}, "
                f"requested={clean_claim!r}/{host!r}"
            )
        if owner.get("active_attempt") is not None:
            raise ValueError(
                f"rollback claim {clean_claim!r} still has active_attempt {owner.get('active_attempt')!r}; "
                "end the attempt before owner-only abort"
            )
        if owner.get("fence_seq") != clean_fence:
            raise ValueError(
                f"rollback expected_fence_seq mismatch: owner={owner.get('fence_seq')!r}, "
                f"requested={clean_fence!r}"
            )
        current = _now_utc(clock, now)
        now_str = _format_utc(current)
        record = {
            "host": host,
            "rollout_id": owner.get("rollout_id"),
            "phase": "rollback",
            "claim_id": clean_claim,
            "request_id": owner.get("request_id"),
            "attempt_id": None,
            "fence_seq": clean_fence,
            "owner_only_abort": True,
            "generation": owner.get("generation"),
            "outcome": "aborted",
            "observed_revision": "aborted",
            "reason": reason.strip(),
            "claimed_at": owner.get("claimed_at"),
            "completed_at": now_str,
        }
        completed.append(record)
        state["completed_operations"] = completed
        state["rollback_owner"] = None
        state["updated_at"] = now_str
        new_digest = _write_control_state_atomic(cs_path, state)
    return {
        "schema": SCHEMA,
        "ok": True,
        "status": "OWNER_ABORTED",
        "idempotent_retry": False,
        "controller_status": state.get("status"),
        "generation": state.get("generation"),
        "record": record,
        "control_state_sha256": new_digest,
    }


def _find_completed_operation_record(
    completed: list[dict[str, Any]],
    *,
    host: str,
    phase: str,
    grant_id: str,
    rollout_id: str | None = None,
) -> dict[str, Any] | None:
    for rec in completed:
        if (
            rec.get("host") == host
            and rec.get("phase") == phase
            and rec.get("grant_id") == grant_id
        ):
            if rollout_id is not None and rec.get("rollout_id") != rollout_id:
                continue
            return rec
    return None


def _validate_settled_switch_evidence(
    *,
    host: str,
    settled_switch_unit: str | None,
    settled_fence_state: str | None,
    settled_load_state: str | None,
    settled_active_state: str | None,
    settled_sub_state: str | None,
    settled_invocation_id: str | None,
    settled_cgroup_status: str | None,
    settled_fence_rc: int | None,
) -> dict[str, Any] | None:
    req = (
        settled_switch_unit,
        settled_fence_state,
        settled_load_state,
        settled_active_state,
        settled_sub_state,
        settled_invocation_id,
        settled_cgroup_status,
    )
    if all(v is None for v in req):
        if settled_fence_rc is not None:
            raise ValueError("settled_fence_rc cannot be supplied without the other settled_* fields")
        return None
    if any(v is None for v in req):
        raise ValueError(
            "all 7 required settled_* fields (switch_unit, fence_state, load_state, active_state, "
            "sub_state, invocation_id, cgroup_status) must be supplied together"
        )
    assert settled_switch_unit is not None and settled_fence_state is not None
    assert settled_load_state is not None and settled_active_state is not None
    assert settled_sub_state is not None and settled_invocation_id is not None
    assert settled_cgroup_status is not None
    unit = settled_switch_unit.strip()
    if not SWITCH_UNIT_RE.fullmatch(unit) or not unit.startswith(f"paseo-promote-{host}-"):
        raise ValueError(f"invalid settled_switch_unit for {host!r}: {settled_switch_unit!r}")
    fence = settled_fence_state.strip()
    if fence not in ("cancelled", "pre_submit_refused", "exited", "exited_nonzero", "interrupted", "submitting"):
        raise ValueError(f"invalid settled_fence_state: {settled_fence_state!r}")
    if settled_fence_rc is not None and (isinstance(settled_fence_rc, bool) or type(settled_fence_rc) is not int):
        raise ValueError(f"settled_fence_rc must be an int or None, got {settled_fence_rc!r}")
    load_s = settled_load_state.strip()
    active_s = settled_active_state.strip()
    sub_s = settled_sub_state.strip()
    inv_id = settled_invocation_id.strip()
    cg_status = settled_cgroup_status.strip()
    if cg_status not in ("absent", "unpopulated"):
        raise ValueError(f"settled_cgroup_status must be 'absent' or 'unpopulated', got {settled_cgroup_status!r}")
    triple = (load_s, active_s, sub_s)
    if fence in ("cancelled", "pre_submit_refused"):
        if triple != ("not-found", "inactive", "dead") or cg_status != "absent":
            raise ValueError(
                f"{fence} settled switch evidence invalid: triple={triple!r}, cgroup_status={cg_status!r}"
            )
    elif fence == "exited" and settled_fence_rc == 0:
        if triple not in (
            ("not-found", "inactive", "dead"),
            ("loaded", "inactive", "dead"),
            ("loaded", "failed", "failed"),
        ):
            raise ValueError(f"clean exited settled switch evidence has unsettled state: triple={triple!r}")
    else:
        if triple not in (("loaded", "inactive", "dead"), ("loaded", "failed", "failed")) or not inv_id:
            raise ValueError(
                f"settled switch evidence requires manager-backed inactive/failed unit with non-empty "
                f"InvocationID for fence={fence!r} (rc={settled_fence_rc!r}): triple={triple!r}, InvocationID={inv_id!r}"
            )
    return {
        "switch_unit": unit,
        "fence_state": fence,
        "fence_returncode": settled_fence_rc,
        "load_state": load_s,
        "active_state": active_s,
        "sub_state": sub_s,
        "invocation_id": inv_id,
        "cgroup_status": cg_status,
    }


_SWITCH_REQ_BODY_KEYS = frozenset({
    "schema",
    "kind",
    "rollout_id",
    "host",
    "expected_server_id",
    "phase",
    "grant_id",
    "switch_unit",
    "required_at",
})
_SWITCH_REQUIREMENT_WRITE_HOOK: Callable[[str, Path], None] | None = None


def _validate_switch_recovery_requirement_body(data: dict[str, Any], clean_grant: str) -> dict[str, Any]:
    if data.get("schema") != SCHEMA or data.get("kind") != "switch_recovery_requirement":
        raise ValueError(f"invalid switch recovery requirement schema/kind: {data!r}")
    if data.get("phase") != "pre-activate":
        raise ValueError(f"invalid switch recovery requirement phase: {data.get('phase')!r}")
    if data.get("grant_id") != clean_grant:
        raise ValueError(
            f"switch recovery requirement grant_id {data.get('grant_id')!r} != {clean_grant!r}"
        )
    req_host = data.get("host")
    if req_host not in HOST_EXPECTED_SERVER_ID:
        raise ValueError(f"invalid switch recovery requirement host: {req_host!r}")
    if data.get("expected_server_id") != HOST_EXPECTED_SERVER_ID[req_host]:
        raise ValueError(
            f"switch recovery requirement expected_server_id {data.get('expected_server_id')!r} "
            f"!= {HOST_EXPECTED_SERVER_ID[req_host]!r}"
        )
    req_rollout = data.get("rollout_id")
    if not isinstance(req_rollout, str) or not req_rollout.strip():
        raise ValueError(f"invalid switch recovery requirement rollout_id: {req_rollout!r}")
    req_unit = data.get("switch_unit")
    if (
        not isinstance(req_unit, str)
        or not SWITCH_UNIT_RE.fullmatch(req_unit)
        or not req_unit.startswith(f"paseo-promote-{req_host}-")
    ):
        raise ValueError(f"invalid switch recovery requirement switch_unit for {req_host!r}: {req_unit!r}")
    _parse_utc(data.get("required_at"), "switch recovery requirement required_at")
    return data


def _write_switch_recovery_requirement(req_path: Path, body: dict[str, Any]) -> str:
    """Atomically publish `<grant_id>.required.json` as a single self-verifying envelope."""
    legacy_sc = req_path.with_name(req_path.name + ".sha256")
    if req_path.is_symlink():
        raise ValueError(f"switch recovery requirement path must not be a symlink: {req_path}")
    if legacy_sc.is_symlink():
        raise ValueError(f"switch recovery requirement sidecar must not be a symlink: {legacy_sc}")
    if set(body.keys()) != _SWITCH_REQ_BODY_KEYS:
        raise ValueError(
            f"switch recovery requirement body keys mismatch: {sorted(body.keys())!r}"
        )
    _validate_switch_recovery_requirement_body(body, body["grant_id"])
    rec_sha = _sha256_bytes(_canonical_json_bytes(body))
    envelope = {**body, "record_sha256": rec_sha}
    payload = _canonical_json_bytes(envelope)
    req_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{req_path.name}.", suffix=".tmp", dir=str(req_path.parent))
    tmp_path = Path(tmp_name)
    replaced = False
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if _SWITCH_REQUIREMENT_WRITE_HOOK is not None:
            _SWITCH_REQUIREMENT_WRITE_HOOK("before_replace", req_path)
        os.replace(tmp_path, req_path)
        replaced = True
        _fsync_dir(req_path.parent)
        if _SWITCH_REQUIREMENT_WRITE_HOOK is not None:
            _SWITCH_REQUIREMENT_WRITE_HOOK("after_replace", req_path)
    except BaseException:
        if not replaced:
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    if legacy_sc.exists() and not legacy_sc.is_symlink():
        try:
            legacy_sc.unlink()
            _fsync_dir(req_path.parent)
        except OSError:
            pass
    return rec_sha


def _read_switch_recovery_requirement_file(req_path: Path, clean_grant: str) -> tuple[dict[str, Any], bool]:
    """Validate self-verifying envelope or legacy R21 two-file pair; returns (body, is_legacy)."""
    _require_private_dir(req_path.parent, "controller switch-resolutions directory")
    _require_private_regular_file(req_path, "switch recovery requirement")
    legacy_sc = req_path.with_name(req_path.name + ".sha256")
    if legacy_sc.is_symlink():
        raise ValueError(f"switch recovery requirement sidecar must not be a symlink: {legacy_sc}")
    data, digest = _read_regular_json(req_path, "switch recovery requirement")
    if "record_sha256" in data:
        if set(data.keys()) != _SWITCH_REQ_BODY_KEYS | {"record_sha256"}:
            raise ValueError(
                f"invalid switch recovery requirement envelope keys: {sorted(data.keys())!r}"
            )
        rec_sha = data.get("record_sha256")
        if not isinstance(rec_sha, str) or not SHA256_RE.fullmatch(rec_sha):
            raise ValueError(f"invalid switch recovery requirement record_sha256: {rec_sha!r}")
        body = {k: v for k, v in data.items() if k != "record_sha256"}
        if _sha256_bytes(_canonical_json_bytes(body)) != rec_sha:
            raise ValueError("switch recovery requirement record_sha256 mismatch")
        _validate_switch_recovery_requirement_body(body, clean_grant)
        return body, False
    _require_private_regular_file(legacy_sc, "switch recovery requirement sidecar")
    _verify_mandatory_sidecar(req_path, digest, "switch recovery requirement")
    if set(data.keys()) != _SWITCH_REQ_BODY_KEYS:
        raise ValueError(
            f"invalid legacy switch recovery requirement keys: {sorted(data.keys())!r}"
        )
    _validate_switch_recovery_requirement_body(data, clean_grant)
    return data, True


def _try_recover_interrupted_legacy_requirement(
    req_path: Path,
    *,
    expected_fields: dict[str, Any],
) -> dict[str, Any] | None:
    """Return verified body iff req_path is an exact interrupted R21 pair missing its .sha256 sidecar."""
    legacy_sc = req_path.with_name(req_path.name + ".sha256")
    if legacy_sc.exists() or legacy_sc.is_symlink():
        return None
    try:
        _require_private_dir(req_path.parent, "controller switch-resolutions directory")
        _require_private_regular_file(req_path, "interrupted switch recovery requirement")
        data, _digest = _read_regular_json(req_path, "interrupted switch recovery requirement")
        if set(data.keys()) != _SWITCH_REQ_BODY_KEYS:
            return None
        for key, expected in expected_fields.items():
            if data.get(key) != expected:
                return None
        _parse_utc(data.get("required_at"), "interrupted switch recovery requirement required_at")
        return data
    except ValueError:
        return None


def _load_switch_recovery_requirement(control_dir: Path, grant_id: str) -> dict[str, Any] | None:
    clean_grant = _validate_grant_id_safe(grant_id)
    reg_dir = control_dir / "switch-resolutions"
    if not reg_dir.exists() and not reg_dir.is_symlink():
        return None
    if reg_dir.is_symlink():
        raise DefinitivePreCommitRefusal(f"switch recovery requirement directory must not be a symlink: {reg_dir}")
    req_path = reg_dir / f"{clean_grant}.required.json"
    legacy_sc = req_path.with_name(req_path.name + ".sha256")
    reg_path = reg_dir / f"{clean_grant}.json"
    if req_path.is_symlink():
        raise DefinitivePreCommitRefusal(f"switch recovery requirement path must not be a symlink: {req_path}")
    if legacy_sc.is_symlink():
        raise DefinitivePreCommitRefusal(
            f"switch recovery requirement sidecar must not be a symlink: {legacy_sc}"
        )
    if reg_path.is_symlink():
        raise DefinitivePreCommitRefusal(f"switch resolution registry path must not be a symlink: {reg_path}")
    if req_path.exists():
        try:
            body, _is_legacy = _read_switch_recovery_requirement_file(req_path, clean_grant)
            return body
        except ValueError as exc:
            raise DefinitivePreCommitRefusal(f"invalid switch recovery requirement for {clean_grant!r}: {exc}") from exc
    if legacy_sc.exists():
        raise DefinitivePreCommitRefusal(
            f"orphan switch recovery requirement sidecar without requirement file: {legacy_sc}"
        )
    if reg_path.exists():
        try:
            _require_private_dir(reg_dir, "controller switch-resolutions directory")
            _require_private_regular_file(reg_path, "registered switch exit resolution")
            reg = _read_atomic_journal(reg_path, "registered switch exit resolution")
            if reg.get("schema") != SCHEMA or reg.get("kind") != "switch_exit_resolution":
                raise ValueError(f"invalid registered switch exit resolution schema/kind: {reg!r}")
            return {
                "schema": SCHEMA,
                "kind": "switch_recovery_requirement",
                "rollout_id": reg.get("rollout_id"),
                "host": reg.get("host"),
                "expected_server_id": reg.get("expected_server_id"),
                "phase": reg.get("phase"),
                "grant_id": reg.get("grant_id"),
                "switch_unit": reg.get("switch_unit"),
                "required_at": reg.get("issued_at"),
            }
        except ValueError as exc:
            raise DefinitivePreCommitRefusal(f"invalid registered switch resolution for {clean_grant!r}: {exc}") from exc
    return None


def lookup_controller_completion(
    *,
    control_dir: Path,
    host: str,
    rollout_id: str,
    phase: str,
    grant_id: str,
    switch_resolution_id: str | None = None,
    switch_resolution_sha256: str | None = None,
    switch_question_card_id: str | None = None,
    switch_decision_sha256: str | None = None,
    switch_unit: str | None = None,
    switch_observed_fence_state: str | None = None,
    switch_disposition: str | None = None,
    switch_approved_revision: str | None = None,
) -> dict[str, Any]:
    """Read-only exact lookup of a committed operation record without checking approval freshness or revocation."""
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")
    if phase not in ("pre-promote", "pre-activate"):
        raise ValueError(f"phase must be 'pre-promote' or 'pre-activate', got {phase!r}")
    if not isinstance(rollout_id, str) or not rollout_id.strip():
        raise ValueError("rollout_id must be a non-empty string")
    clean_rollout = rollout_id.strip()
    clean_grant = _validate_grant_id_safe(grant_id)
    swr_filter_inputs = (
        switch_resolution_id,
        switch_resolution_sha256,
        switch_question_card_id,
        switch_decision_sha256,
        switch_unit,
        switch_observed_fence_state,
        switch_disposition,
        switch_approved_revision,
    )
    swr_filter: dict[str, str] | None = None
    if any(v is not None for v in swr_filter_inputs):
        if any(v is None for v in swr_filter_inputs):
            raise ValueError("all 8 switch_* resolution identity fields must be supplied together")
        assert switch_resolution_id is not None and switch_resolution_sha256 is not None
        assert switch_question_card_id is not None and switch_decision_sha256 is not None
        assert switch_unit is not None and switch_observed_fence_state is not None
        assert switch_disposition is not None and switch_approved_revision is not None
        appr_rev = switch_approved_revision.strip().lower()
        if not REV_HEX_RE.fullmatch(appr_rev):
            raise ValueError(f"switch_approved_revision must be 7-40 hex chars, got {switch_approved_revision!r}")
        swr_filter = {
            "resolution_id": switch_resolution_id.strip(),
            "resolution_sha256": switch_resolution_sha256.strip(),
            "question_card_id": _validate_question_card_id(switch_question_card_id),
            "authorized_by": "djbclark",
            "decision_sha256": switch_decision_sha256.strip(),
            "switch_unit": switch_unit.strip(),
            "observed_fence_state": switch_observed_fence_state.strip(),
            "disposition": switch_disposition.strip(),
            "approved_observed_revision": appr_rev,
        }

    cs_path = control_dir / "control_state.json"
    with _control_lock(control_dir):
        state, _digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=False)
        _require_determinate_controller_state(state, "controller-lookup-completion")
        in_flight = _validate_dict_map(state.get("in_flight"), "controller state in_flight")
        completed = _validate_completed_list(state.get("completed_operations"), "controller state completed_operations")
        existing_rec = _find_completed_operation_record(
            completed,
            host=host,
            phase=phase,
            grant_id=clean_grant,
            rollout_id=clean_rollout,
        )
        if existing_rec is None:
            host_in_flight = (
                host in in_flight
                and in_flight[host].get("grant_id") == clean_grant
                and in_flight[host].get("phase") == phase
            )
            return {
                "schema": SCHEMA,
                "ok": True,
                "found": False,
                "matched_resolution": False,
                "conflict": False,
                "in_flight": host_in_flight,
                "controller_status": state.get("status"),
                "generation": state.get("generation"),
                "record": None,
            }
        matched_resolution = False
        conflict = False
        if swr_filter is not None:
            swr = existing_rec.get("switch_exit_resolution")
            live_rev = swr.get("live_observed_revision") if isinstance(swr, dict) else None
            if (
                existing_rec.get("outcome") == "failed"
                and isinstance(swr, dict)
                and all(swr.get(k) == v for k, v in swr_filter.items())
                and isinstance(live_rev, str)
                and REV_HEX_RE.fullmatch(live_rev)
            ):
                matched_resolution = True
            else:
                conflict = True
        return {
            "schema": SCHEMA,
            "ok": True,
            "found": True,
            "matched_resolution": matched_resolution,
            "conflict": conflict,
            "in_flight": False,
            "controller_status": state.get("status"),
            "generation": state.get("generation"),
            "record": existing_rec,
        }


def complete_controller_operation(
    *,
    control_dir: Path,
    host: str,
    grant_id: str,
    phase: str,
    outcome: str,
    observed_revision: str,
    reason: str | None = None,
    rollout_id: str | None = None,
    switch_resolution_id: str | None = None,
    switch_resolution_sha256: str | None = None,
    switch_question_card_id: str | None = None,
    switch_decision_sha256: str | None = None,
    switch_unit: str | None = None,
    switch_observed_fence_state: str | None = None,
    switch_disposition: str | None = None,
    switch_approved_revision: str | None = None,
    switch_live_revision: str | None = None,
    settled_switch_unit: str | None = None,
    settled_fence_state: str | None = None,
    settled_load_state: str | None = None,
    settled_active_state: str | None = None,
    settled_sub_state: str | None = None,
    settled_invocation_id: str | None = None,
    settled_cgroup_status: str | None = None,
    settled_fence_rc: int | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Terminal transition for an in_flight operation with observed outcome.

    Runnable even when state is already REVOKED so an in-flight sibling can reconcile
    its slot before operator recovery or bigmac offline handoff. Reconciles uncertain
    retries against `completed_operations` by exact `(rollout_id, host, phase, grant_id)`
    without overwriting committed outcomes. Enforces any controller-owned switch
    recovery requirement (`<grant_id>.required.json` or registered resolution),
    requiring a verified switch-exit resolution (revalidated under `.control.lock`
    with a fresh post-signature clock check before popping `in_flight`) and refusing
    both generic and unverified caller-supplied settled-switch evidence on protected
    grants. Unprotected grants without a recovery requirement keep ordinary failure
    completion (generic or with validated settled-switch evidence).
    If outcome != 'succeeded', atomically transitions the controller to REVOKED and
    increments generation.
    """
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")
    if phase not in ("pre-promote", "pre-activate"):
        raise ValueError(f"phase must be 'pre-promote' or 'pre-activate', got {phase!r}")
    if outcome not in ("succeeded", "failed"):
        raise ValueError(f"outcome must be 'succeeded' or 'failed', got {outcome!r}")
    if not isinstance(grant_id, str) or not grant_id.strip():
        raise ValueError("grant_id must be a non-empty string")
    clean_grant = grant_id.strip()
    if not isinstance(observed_revision, str) or not observed_revision.strip():
        raise ValueError("observed_revision must be a non-empty string")
    clean_rev = observed_revision.strip()
    clean_rollout: str | None = None
    if rollout_id is not None:
        if not isinstance(rollout_id, str) or not rollout_id.strip():
            raise ValueError("rollout_id must be a non-empty string")
        clean_rollout = rollout_id.strip()

    swr_inputs = (
        switch_resolution_id,
        switch_resolution_sha256,
        switch_question_card_id,
        switch_decision_sha256,
        switch_unit,
        switch_observed_fence_state,
        switch_disposition,
        switch_approved_revision,
        switch_live_revision,
    )
    expected_swr_record: dict[str, Any] | None = None
    if any(v is not None for v in swr_inputs):
        if any(v is None for v in swr_inputs):
            raise ValueError("all 9 switch_* resolution fields must be supplied together")
        if phase != "pre-activate" or outcome != "failed":
            raise ValueError("switch_* resolution binding requires phase='pre-activate' and outcome='failed'")
        assert switch_resolution_id is not None and switch_resolution_sha256 is not None
        assert switch_question_card_id is not None and switch_decision_sha256 is not None
        assert switch_unit is not None and switch_observed_fence_state is not None
        assert switch_disposition is not None and switch_approved_revision is not None
        assert switch_live_revision is not None
        appr_rev = switch_approved_revision.strip().lower()
        live_rev = switch_live_revision.strip().lower()
        if not REV_HEX_RE.fullmatch(appr_rev):
            raise ValueError(f"switch_approved_revision must be 7-40 hex chars, got {switch_approved_revision!r}")
        if not REV_HEX_RE.fullmatch(live_rev):
            raise ValueError(f"switch_live_revision must be 7-40 hex chars, got {switch_live_revision!r}")
        if not (live_rev == appr_rev or (len(appr_rev) == 40 and appr_rev.startswith(live_rev))):
            raise ValueError(
                f"switch_live_revision {live_rev!r} does not match switch_approved_revision {appr_rev!r}"
            )
        expected_swr_record = {
            "resolution_id": switch_resolution_id.strip(),
            "resolution_sha256": switch_resolution_sha256.strip(),
            "question_card_id": _validate_question_card_id(switch_question_card_id),
            "authorized_by": "djbclark",
            "decision_sha256": switch_decision_sha256.strip(),
            "switch_unit": switch_unit.strip(),
            "observed_fence_state": switch_observed_fence_state.strip(),
            "disposition": switch_disposition.strip(),
            "approved_observed_revision": appr_rev,
            "live_observed_revision": live_rev,
        }

    expected_settled_record = _validate_settled_switch_evidence(
        host=host,
        settled_switch_unit=settled_switch_unit,
        settled_fence_state=settled_fence_state,
        settled_load_state=settled_load_state,
        settled_active_state=settled_active_state,
        settled_sub_state=settled_sub_state,
        settled_invocation_id=settled_invocation_id,
        settled_cgroup_status=settled_cgroup_status,
        settled_fence_rc=settled_fence_rc,
    )
    if expected_settled_record is not None:
        if expected_swr_record is not None:
            raise ValueError("switch_* resolution fields and settled_* evidence fields are mutually exclusive")
        if phase != "pre-activate" or outcome != "failed":
            raise ValueError("settled_* evidence binding requires phase='pre-activate' and outcome='failed'")

    cs_path = control_dir / "control_state.json"
    with _control_lock(control_dir):
        state, digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=True)
        _require_determinate_controller_state(state, "controller-complete")
        in_flight = _validate_dict_map(state.get("in_flight"), "controller state in_flight")
        completed = list(
            _validate_completed_list(state.get("completed_operations"), "controller state completed_operations")
        )
        # Path 1: active matching in_flight slot
        if (
            host in in_flight
            and in_flight[host].get("grant_id") == clean_grant
            and in_flight[host].get("phase") == phase
        ):
            entry = in_flight[host]
            entry_rollout_id = entry.get("rollout_id") or state.get("rollout_id")
            if clean_rollout is not None:
                if entry_rollout_id != clean_rollout:
                    raise ValueError(
                        f"in_flight entry for {host!r} belongs to rollout_id={entry_rollout_id!r}, "
                        f"requested {clean_rollout!r}"
                    )
                if state.get("rollout_id") != clean_rollout:
                    raise ValueError(
                        f"controller state rollout_id={state.get('rollout_id')!r} != requested {clean_rollout!r}"
                    )
            req = _load_switch_recovery_requirement(control_dir, clean_grant)
            if req is not None:
                expected_sid = HOST_EXPECTED_SERVER_ID.get(host)
                if (
                    phase != "pre-activate"
                    or req.get("phase") != "pre-activate"
                    or req.get("host") != host
                    or req.get("rollout_id") != entry_rollout_id
                    or (expected_sid is not None and req.get("expected_server_id") != expected_sid)
                ):
                    raise DefinitivePreCommitRefusal(
                        f"grant {clean_grant!r} switch recovery requirement binding mismatch: "
                        f"req={req!r}, slot=(rollout_id={entry_rollout_id!r}, host={host!r}, phase={phase!r})"
                    )
                if outcome != "failed":
                    raise DefinitivePreCommitRefusal(
                        f"grant {clean_grant!r} has a registered switch recovery requirement; "
                        f"refusing outcome={outcome!r}"
                    )
                if expected_swr_record is None:
                    if expected_settled_record is not None:
                        raise DefinitivePreCommitRefusal(
                            f"grant {clean_grant!r} has a registered switch recovery requirement; "
                            "refusing unverified caller-supplied settled-switch evidence without a "
                            "verified switch-exit resolution"
                        )
                    raise DefinitivePreCommitRefusal(
                        f"grant {clean_grant!r} has a registered switch recovery requirement; "
                        "refusing generic failure completion without a verified switch-exit resolution"
                    )
                if expected_swr_record["switch_unit"] != req.get("switch_unit"):
                    raise DefinitivePreCommitRefusal(
                        f"switch_unit {expected_swr_record['switch_unit']!r} != "
                        f"required switch_unit {req.get('switch_unit')!r}"
                    )
            if expected_swr_record is not None:
                if not isinstance(entry_rollout_id, str) or not entry_rollout_id.strip():
                    raise DefinitivePreCommitRefusal(
                        f"in_flight entry for {host!r} missing valid rollout_id for switch-exit resolution"
                    )
                try:
                    verified_swr = _verify_switch_exit_resolution_locked(
                        control_dir=control_dir,
                        state=state,
                        resolution_id=expected_swr_record["resolution_id"],
                        resolution_sha256=expected_swr_record["resolution_sha256"],
                        question_card_id=expected_swr_record["question_card_id"],
                        decision_sha256=expected_swr_record["decision_sha256"],
                        host=host,
                        rollout_id=entry_rollout_id.strip(),
                        grant_id=clean_grant,
                        switch_unit=expected_swr_record["switch_unit"],
                        observed_fence_state=expected_swr_record["observed_fence_state"],
                        disposition=expected_swr_record["disposition"],
                        observed_revision=expected_swr_record["approved_observed_revision"],
                        max_age_minutes=DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES,
                        now=now,
                        clock=clock,
                    )
                except ValueError as exc:
                    raise DefinitivePreCommitRefusal(
                        f"switch-exit resolution revalidation failed at completion: {exc}"
                    ) from exc
                # M3: re-sample controller clock AFTER blocking signature verification before commit.
                current = _now_utc(clock, now)
                exp_dt = _parse_utc(verified_swr["expires_at"], "registered switch exit resolution expires_at")
                if current > exp_dt:
                    raise DefinitivePreCommitRefusal(
                        f"switch-exit resolution expired during verification at {verified_swr['expires_at']!r}"
                    )
                resp_dt = _parse_utc(verified_swr["responded_at"], "approval decision responded_at")
                if (current - resp_dt).total_seconds() > DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES * 60.0:
                    raise DefinitivePreCommitRefusal(
                        "approval decision expired during verification"
                    )
            else:
                current = _now_utc(clock, now)
            now_str = _format_utc(current)
            in_flight.pop(host)
            state["in_flight"] = in_flight
            record: dict[str, Any] = {
                "host": host,
                "rollout_id": entry_rollout_id,
                "phase": phase,
                "grant_id": clean_grant,
                "generation": entry.get("generation"),
                "target_sha": entry.get("target_sha"),
                "outcome": outcome,
                "observed_revision": clean_rev,
                "reason": reason.strip() if isinstance(reason, str) and reason.strip() else None,
                "entered_at": entry.get("entered_at"),
                "completed_at": now_str,
            }
            if expected_swr_record is not None:
                record["switch_exit_resolution"] = expected_swr_record
            if expected_settled_record is not None:
                record["settled_switch_evidence"] = expected_settled_record
            completed.append(record)
            state["completed_operations"] = completed

            if outcome != "succeeded":
                prev_gen = state.get("generation") if type(state.get("generation")) is int else 0
                state["generation"] = prev_gen + 1
                if state.get("status") != "REVOKED":
                    state["revoked_by_host"] = host
                    state["revoked_reason"] = record["reason"] or f"{phase} failed on {host}"
                state["status"] = "REVOKED"
                state["revoked"] = True
                state["admitted_hosts"] = []
                state["offline_handoff_approved_hosts"] = []
                state["grants"] = {}
                state["updated_at"] = now_str

            new_digest = _write_control_state_atomic(cs_path, state)
            return {
                "schema": SCHEMA,
                "ok": True,
                "status": "COMPLETED",
                "idempotent_retry": False,
                "already_completed": False,
                "controller_status": state["status"],
                "generation": state.get("generation"),
                "rollout_id": state.get("rollout_id"),
                "in_flight_remaining": sorted(state["in_flight"].keys()),
                "record": record,
                "control_state_sha256": new_digest,
            }

        # Path 2: reconcile uncertain retry against completed_operations without overwriting outcome
        existing_rec = _find_completed_operation_record(
            completed,
            host=host,
            phase=phase,
            grant_id=clean_grant,
            rollout_id=clean_rollout,
        )
        if existing_rec is not None:
            if (
                existing_rec.get("outcome") == outcome
                and existing_rec.get("observed_revision") == clean_rev
                and existing_rec.get("switch_exit_resolution") == expected_swr_record
                and existing_rec.get("settled_switch_evidence") == expected_settled_record
            ):
                return {
                    "schema": SCHEMA,
                    "ok": True,
                    "status": "COMPLETED",
                    "idempotent_retry": True,
                    "already_completed": True,
                    "controller_status": state["status"],
                    "generation": state.get("generation"),
                    "rollout_id": state.get("rollout_id"),
                    "in_flight_remaining": sorted(in_flight.keys()),
                    "record": existing_rec,
                    "control_state_sha256": digest,
                }
            raise ValueError(
                f"operation (rollout_id={existing_rec.get('rollout_id')!r}, host={host!r}, "
                f"phase={phase!r}, grant_id={clean_grant!r}) already completed with "
                f"outcome={existing_rec.get('outcome')!r} "
                f"(observed_revision={existing_rec.get('observed_revision')!r}, "
                f"switch_exit_resolution={existing_rec.get('switch_exit_resolution')!r}, "
                f"settled_switch_evidence={existing_rec.get('settled_switch_evidence')!r}, "
                f"controller_status={state.get('status')!r}); "
                f"preserving committed outcome and refusing conflicting outcome={outcome!r}"
            )

        # Path 3: neither active matching slot nor matching completed record
        if host in in_flight:
            raise ValueError(
                f"in_flight entry for {host!r} ({in_flight[host]!r}) does not match "
                f"grant_id={clean_grant!r}, phase={phase!r}"
            )
        raise ValueError(
            f"no active in_flight operation for host {host!r} "
            f"(no completed operation matching grant_id={clean_grant!r}, "
            f"phase={phase!r}, rollout_id={clean_rollout!r})"
        )


def _validate_question_card_id(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("question_card_id must be a non-empty string")
    clean = value.strip()
    if clean in (".", "..") or ".." in clean or "/" in clean or "\\" in clean:
        raise ValueError(f"invalid question_card_id: {value!r}")
    if not QUESTION_CARD_ID_RE.fullmatch(clean):
        raise ValueError(f"invalid question_card_id format: {value!r}")
    return clean


def _validate_grant_id_safe(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("grant_id must be a non-empty string")
    clean = value.strip()
    if clean in (".", "..") or "/" in clean or "\\" in clean or not GRANT_ID_RE.fullmatch(clean):
        raise ValueError(f"invalid grant_id: {value!r}")
    return clean


def _require_private_dir(path: Path, label: str) -> None:
    try:
        st = path.lstat()
    except OSError as exc:
        raise ValueError(f"missing {label}: {path} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label} must not be a symlink: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label} must be a directory: {path}")
    if st.st_uid != os.getuid():
        raise ValueError(f"{label} must be owned by current uid {os.getuid()}: {path}")
    if (st.st_mode & 0o077) != 0:
        raise ValueError(f"{label} must not be accessible by group/other (mode {oct(st.st_mode & 0o777)}): {path}")


def _require_private_regular_file(path: Path, label: str) -> None:
    try:
        st = path.lstat()
    except OSError as exc:
        raise ValueError(f"missing {label}: {path} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label} must not be a symlink: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} must be a regular file: {path}")
    if st.st_uid != os.getuid():
        raise ValueError(f"{label} must be owned by current uid {os.getuid()}: {path}")
    if (st.st_mode & 0o077) != 0:
        raise ValueError(f"{label} must not be accessible by group/other (mode {oct(st.st_mode & 0o777)}): {path}")


def _ensure_private_dir(path: Path, label: str) -> None:
    if path.exists() or path.is_symlink():
        _require_private_dir(path, label)
        return
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    _fsync_dir(path.parent)
    _require_private_dir(path, label)


def _validate_operator_signing_public_keys(raw: Any, label: str) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"{label} operator_signing_public_keys must be a non-empty list of OpenSSH public keys")
    out: list[str] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, str) or "\n" in item or "\r" in item or "\x00" in item:
            raise ValueError(f"{label} operator_signing_public_keys[{idx}] must be a single-line OpenSSH public key")
        clean = item.strip()
        if not OPENSSH_PUBKEY_RE.fullmatch(clean):
            raise ValueError(f"{label} operator_signing_public_keys[{idx}] is not a valid OpenSSH public key: {clean!r}")
        out.append(clean)
    return out


def _resolve_ssh_keygen_bin() -> str:
    for candidate in SSH_KEYGEN_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise ValueError(f"ssh-keygen binary not found at any allowed path: {SSH_KEYGEN_CANDIDATES!r}")


def _load_pinned_operator_pubkeys(control_dir: Path, state: dict[str, Any]) -> list[str]:
    pins_path = control_dir / "pins.json"
    pins, pins_sha = load_pins(pins_path)
    if state.get("pins_sha256") != pins_sha:
        raise ValueError(
            f"controller pins_sha256 {state.get('pins_sha256')!r} != pins.json {pins_sha!r}"
        )
    if state.get("rollout_id") != pins.get("rollout_id"):
        raise ValueError(
            f"controller rollout_id {state.get('rollout_id')!r} != pins.json {pins.get('rollout_id')!r}"
        )
    raw_keys = pins.get("operator_signing_public_keys")
    if raw_keys is None:
        raise ValueError("pins.json missing required operator_signing_public_keys for authenticated switch approval")
    return _validate_operator_signing_public_keys(raw_keys, "pins.json")


def _verify_ssh_signed_payload(
    payload_bytes: bytes,
    sig_bytes: bytes,
    allowed_pubkeys: list[str],
    *,
    principal: str = "djbclark",
    namespace: str = SWITCH_APPROVAL_NAMESPACE,
) -> str:
    if not isinstance(payload_bytes, (bytes, bytearray)) or not payload_bytes:
        raise ValueError("signed payload bytes must be non-empty")
    if not isinstance(sig_bytes, (bytes, bytearray)) or not sig_bytes:
        raise ValueError("detached SSH signature bytes must be non-empty")
    ssh_keygen = _resolve_ssh_keygen_bin()
    tmp_dir = Path(tempfile.mkdtemp(prefix="paseo-ssh-verify-"))
    try:
        os.chmod(tmp_dir, 0o700)
        allowed_path = tmp_dir / "allowed_signers"
        sig_path = tmp_dir / "payload.sig"
        lines = "".join(f"{principal} {pk}\n" for pk in allowed_pubkeys)
        _atomic_write_0600(allowed_path, lines.encode("utf-8"))
        _atomic_write_0600(sig_path, bytes(sig_bytes))
        proc = subprocess.run(
            [
                ssh_keygen,
                "-Y", "verify",
                "-f", str(allowed_path),
                "-I", principal,
                "-n", namespace,
                "-s", str(sig_path),
            ],
            input=bytes(payload_bytes),
            capture_output=True,
            timeout=20,
            check=False,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    stdout_text = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
    stderr_text = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
    expected_marker = f'Good "{namespace}" signature for {principal}'
    if proc.returncode != 0 or expected_marker not in stdout_text:
        raise ValueError(
            f"SSH signature verification failed for principal {principal!r} "
            f"(rc={proc.returncode}): {stderr_text or stdout_text}"
        )
    return principal


def _parse_scope_kv(text: str, label: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for match in SWITCH_APPROVAL_KV_RE.finditer(text):
        key, val = match.group(1), match.group(2)
        if key in parsed:
            raise ValueError(f"{label} contains duplicate scope key {key!r}")
        parsed[key] = val
    missing = [k for k in SWITCH_APPROVAL_SCOPE_KEYS if k not in parsed]
    if missing:
        raise ValueError(f"{label} missing required approval scope key(s): {missing}")
    return parsed


def _derive_decision_from_question_card_event(
    event_bytes: bytes,
    sig_bytes: bytes,
    allowed_pubkeys: list[str],
) -> dict[str, Any]:
    responded_by = _verify_ssh_signed_payload(
        event_bytes,
        sig_bytes,
        allowed_pubkeys,
        principal="djbclark",
        namespace=SWITCH_APPROVAL_NAMESPACE,
    )
    try:
        event = json.loads(event_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"question-card event is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(event, dict):
        raise ValueError("question-card event must be a JSON object")
    if event.get("schema") != SCHEMA or event.get("kind") != "paseo_question_card_event":
        raise ValueError(f"invalid question-card event schema/kind: {event!r}")
    for key in ("event_id", "agent_id", "server_id", "question"):
        val = event.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"question-card event missing non-empty {key!r}")
    tool_name = event.get("tool_name")
    if tool_name not in ALLOWED_QUESTION_TOOL_NAMES:
        raise ValueError(
            f"question-card event tool_name must be one of {sorted(ALLOWED_QUESTION_TOOL_NAMES)}, got {tool_name!r}"
        )
    qcid = _validate_question_card_id(event.get("question_card_id"))
    options = event.get("options")
    if not isinstance(options, list) or not options or any(not isinstance(o, str) or not o.strip() for o in options):
        raise ValueError("question-card event options must be a non-empty list of non-empty strings")
    call_status = event.get("call_status")
    selected_option = event.get("selected_option")

    result: dict[str, Any] = {
        "question_card_id": qcid,
        "event_id": event["event_id"].strip(),
        "agent_id": event["agent_id"].strip(),
        "server_id": event["server_id"].strip(),
        "tool_name": tool_name,
        "call_status": call_status,
        "responded_by": responded_by,
        "selected_option": selected_option,
        "event_sha256": _sha256_bytes(event_bytes),
        "sig_sha256": _sha256_bytes(sig_bytes),
    }

    if call_status in ("running", "pending", "waiting", "unanswered"):
        result["status"] = "unanswered"
        result["approved"] = False
        return result
    if call_status in ("failed", "canceled", "cancelled", "denied", "error"):
        result["status"] = "denied"
        result["approved"] = False
        return result
    if call_status != "completed":
        raise ValueError(f"unsupported question-card event call_status: {call_status!r}")
    if not isinstance(selected_option, str) or not selected_option.strip():
        result["status"] = "unanswered"
        result["approved"] = False
        return result
    if selected_option not in options:
        raise ValueError("question-card event selected_option is not one of the card's options")
    if not selected_option.startswith("APPROVE switch_exit_resolution "):
        result["status"] = "denied"
        result["approved"] = False
        return result

    q_scope = _parse_scope_kv(event["question"], "question-card event question")
    a_scope = _parse_scope_kv(selected_option, "question-card event selected_option")
    if q_scope != a_scope:
        raise ValueError(
            f"question-card event scope mismatch between question {q_scope!r} and selected_option {a_scope!r}"
        )
    host = a_scope["host"]
    if host not in HOST_EXPECTED_SERVER_ID:
        raise ValueError(f"question-card event host {host!r} not in {tuple(HOST_EXPECTED_SERVER_ID.keys())}")
    expected_sid = HOST_EXPECTED_SERVER_ID[host]
    if a_scope["expected_server_id"] != expected_sid:
        raise ValueError(
            f"question-card event expected_server_id {a_scope['expected_server_id']!r} != {expected_sid!r}"
        )
    rollout_id = a_scope["rollout_id"].strip()
    if not rollout_id:
        raise ValueError("question-card event rollout_id must be non-empty")
    grant_id = _validate_grant_id_safe(a_scope["grant_id"])
    switch_unit = a_scope["switch_unit"]
    if not SWITCH_UNIT_RE.fullmatch(switch_unit) or not switch_unit.startswith(f"paseo-promote-{host}-"):
        raise ValueError(f"question-card event invalid switch_unit for {host!r}: {switch_unit!r}")
    obs_state = a_scope["observed_fence_state"]
    if obs_state not in AMBIGUOUS_SWITCH_FENCE_STATES:
        raise ValueError(f"question-card event invalid observed_fence_state: {obs_state!r}")
    disp = a_scope["disposition"]
    if disp not in SWITCH_EXIT_RESOLUTION_DISPOSITIONS:
        raise ValueError(f"question-card event invalid disposition: {disp!r}")
    rev_raw = a_scope["observed_revision"]
    if not REV_HEX_RE.fullmatch(rev_raw):
        raise ValueError(f"question-card event invalid observed_revision: {rev_raw!r}")
    answered_at = _parse_utc(event.get("answered_at"), "question-card event answered_at")

    result.update({
        "status": "approved",
        "approved": True,
        "action": "switch_exit_resolution",
        "host": host,
        "expected_server_id": expected_sid,
        "rollout_id": rollout_id,
        "phase": "pre-activate",
        "grant_id": grant_id,
        "switch_unit": switch_unit,
        "observed_fence_state": obs_state,
        "disposition": disp,
        "observed_revision": rev_raw.lower(),
        "responded_at": _format_utc(answered_at),
    })
    return result


def _validate_switch_max_age_minutes(max_age_minutes: float) -> float:
    clean = _validate_positive_finite(max_age_minutes, "max_age_minutes")
    if clean > DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES:
        raise ValueError(
            f"max_age_minutes {clean:g} exceeds controller cap {DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES:g}"
        )
    return clean


def _check_approval_not_revoked(control_dir: Path, qcid: str) -> None:
    rev_path = control_dir / "approvals" / f"{qcid}.revoked.json"
    if rev_path.exists() or rev_path.is_symlink():
        raise ValueError(f"approval decision {qcid!r} has been revoked")


def _extract_paseo_card_options(raw_options: Any) -> list[str]:
    if not isinstance(raw_options, list) or not raw_options:
        raise ValueError("Paseo question card options must be a non-empty list")
    out: list[str] = []
    for idx, opt in enumerate(raw_options):
        if isinstance(opt, str) and opt.strip():
            out.append(opt)
        elif isinstance(opt, dict) and isinstance(opt.get("label"), str) and opt["label"].strip():
            out.append(opt["label"])
        else:
            raise ValueError(f"Paseo question card options[{idx}] is invalid: {opt!r}")
    return out


def _extract_paseo_recorded_answer(output_obj: Any, question_text: str, options: list[str]) -> str | None:
    if output_obj is None:
        return None
    if isinstance(output_obj, dict):
        sel = output_obj.get("selected_option")
        if isinstance(sel, str) and sel.strip():
            if sel not in options:
                raise ValueError(f"recorded selected_option {sel!r} is not in card options")
            return sel
        answers = output_obj.get("answers")
        if isinstance(answers, dict):
            if question_text in answers and isinstance(answers[question_text], str):
                val = answers[question_text]
                if val not in options:
                    raise ValueError(f"recorded answer {val!r} is not in card options")
                return val
            if len(answers) == 1:
                val = next(iter(answers.values()))
                if isinstance(val, str):
                    if val not in options:
                        raise ValueError(f"recorded answer {val!r} is not in card options")
                    return val
        raw_text = output_obj.get("output")
    elif isinstance(output_obj, str):
        raw_text = output_obj
    else:
        raise ValueError(f"unsupported Paseo question card output format: {type(output_obj).__name__}")
    if raw_text is None:
        return None
    if not isinstance(raw_text, str) or not raw_text.strip():
        return None
    marker = f'"{question_text}"="'
    idx = raw_text.find(marker)
    if idx < 0:
        raise ValueError("recorded Paseo question card output does not match card question")
    tail = raw_text[idx + len(marker):]
    for opt in sorted(options, key=len, reverse=True):
        if tail.startswith(f'{opt}".') or tail.startswith(f'{opt}", ') or tail.startswith(f'{opt}"'):
            return opt
    raise ValueError("recorded Paseo question card output answer does not match any card option")


_SAFE_ID_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _int_to_base36(value: int) -> str:
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
    n = abs(value)
    if n == 0:
        return "0"
    digits: list[str] = []
    while n:
        n, rem = divmod(n, 36)
        digits.append(alphabet[rem])
    return "".join(reversed(digits))


def _claude_project_dir_encode(cwd: str) -> str:
    """Port of packages/server/src/server/agent/providers/claude/project-dir.ts encode()."""
    try:
        canonical = os.path.realpath(cwd)
    except OSError:
        canonical = cwd
    if sys.platform == "darwin":
        canonical = unicodedata.normalize("NFC", canonical)
    replaced = re.sub(r"[^a-zA-Z0-9]", "-", canonical)
    if len(replaced) <= 200:
        return replaced
    raw_u16 = canonical.encode("utf-16-le")
    h = 0
    for i in range(0, len(raw_u16), 2):
        code_unit = int.from_bytes(raw_u16[i:i + 2], "little")
        h = ((h << 5) - h + code_unit) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    return f"{replaced[:200]}-{_int_to_base36(h)}"


def _resolve_claude_transcript_for_agent(
    paseo_home: Path,
    clean_agent: str,
    claude_config_dir: Path | None,
) -> tuple[Path, str]:
    if not _SAFE_ID_TOKEN_RE.fullmatch(clean_agent) or ".." in clean_agent:
        raise ValueError(f"invalid agent_id for Claude transcript lookup: {clean_agent!r}")
    agents_dir = paseo_home / "agents"
    if agents_dir.is_symlink() or not agents_dir.is_dir():
        raise ValueError(f"missing or non-directory Paseo agents dir: {agents_dir}")
    meta_name = f"{clean_agent}.json"
    matches: list[Path] = []
    direct = agents_dir / meta_name
    if direct.is_symlink():
        raise ValueError(f"Paseo agent metadata must not be a symlink: {direct}")
    if direct.exists():
        if not direct.is_file():
            raise ValueError(f"Paseo agent metadata is not a regular file: {direct}")
        matches.append(direct)
    for entry in sorted(agents_dir.iterdir()):
        if entry.is_symlink() or not entry.is_dir():
            continue
        cand = entry / meta_name
        if cand.is_symlink():
            raise ValueError(f"Paseo agent metadata must not be a symlink: {cand}")
        if cand.exists():
            if not cand.is_file():
                raise ValueError(f"Paseo agent metadata is not a regular file: {cand}")
            matches.append(cand)
    if len(matches) != 1:
        raise ValueError(
            f"expected exactly 1 Paseo agent metadata file for {clean_agent!r}, found {len(matches)}"
        )
    meta, _meta_sha = _read_regular_json(matches[0], "Paseo agent metadata")
    if meta.get("id") != clean_agent:
        raise ValueError(f"Paseo agent metadata id {meta.get('id')!r} != {clean_agent!r}")
    if meta.get("provider") != "claude":
        raise ValueError(f"Paseo agent {clean_agent!r} provider must be 'claude', got {meta.get('provider')!r}")
    persistence = meta.get("persistence") if isinstance(meta.get("persistence"), dict) else {}
    runtime_info = meta.get("runtimeInfo") if isinstance(meta.get("runtimeInfo"), dict) else {}
    p_sid = persistence.get("sessionId")
    r_sid = runtime_info.get("sessionId")
    p_sid_s = p_sid.strip() if isinstance(p_sid, str) and p_sid.strip() else None
    r_sid_s = r_sid.strip() if isinstance(r_sid, str) and r_sid.strip() else None
    if p_sid_s is not None and r_sid_s is not None and p_sid_s != r_sid_s:
        raise ValueError(
            f"Paseo agent {clean_agent!r} sessionId mismatch between persistence ({p_sid_s!r}) "
            f"and runtimeInfo ({r_sid_s!r})"
        )
    session_id = p_sid_s or r_sid_s
    if not session_id or not _SAFE_ID_TOKEN_RE.fullmatch(session_id) or ".." in session_id:
        raise ValueError(f"Paseo agent {clean_agent!r} missing valid Claude sessionId: {session_id!r}")
    p_meta = persistence.get("metadata") if isinstance(persistence.get("metadata"), dict) else {}
    cwd_raw = meta.get("cwd") if isinstance(meta.get("cwd"), str) and meta.get("cwd").strip() else p_meta.get("cwd")
    cwd = cwd_raw.strip() if isinstance(cwd_raw, str) and cwd_raw.strip() else None

    if claude_config_dir is not None:
        eff_claude_dir = claude_config_dir
    elif os.environ.get("CLAUDE_CONFIG_DIR"):
        eff_claude_dir = Path(os.environ["CLAUDE_CONFIG_DIR"])
    else:
        eff_claude_dir = Path.home() / ".claude"
    projects_root = eff_claude_dir / "projects"
    if (
        projects_root.is_symlink()
        or not projects_root.exists()
        or not stat.S_ISDIR(projects_root.lstat().st_mode)
    ):
        raise ValueError(f"missing or non-directory Claude projects dir: {projects_root}")
    projects_root_real = projects_root.resolve()
    jsonl_name = f"{session_id}.jsonl"

    def _validate_transcript_in_project_dir(
        project_dir: Path,
        *,
        reject_symlink_dir: bool,
    ) -> Path | None:
        if project_dir.is_symlink():
            if reject_symlink_dir:
                raise ValueError(f"Claude project dir must not be a symlink: {project_dir}")
            return None
        if not project_dir.exists():
            return None
        if not stat.S_ISDIR(project_dir.lstat().st_mode):
            return None
        proj_real = project_dir.resolve()
        if proj_real.parent != projects_root_real:
            raise ValueError(f"Claude project dir escapes projects root: {project_dir}")
        cand = project_dir / jsonl_name
        if cand.is_symlink():
            raise ValueError(f"Claude transcript must not be a symlink: {cand}")
        if not cand.exists():
            return None
        if not stat.S_ISREG(cand.lstat().st_mode):
            raise ValueError(f"Claude transcript is not a regular file: {cand}")
        if cand.resolve().parent != proj_real:
            raise ValueError(f"Claude transcript escapes project dir: {cand}")
        return cand

    if cwd is not None:
        expected = _validate_transcript_in_project_dir(
            projects_root / _claude_project_dir_encode(cwd),
            reject_symlink_dir=True,
        )
        if expected is not None:
            return expected, session_id
    found: list[Path] = []
    for entry in sorted(projects_root.iterdir()):
        cand = _validate_transcript_in_project_dir(entry, reject_symlink_dir=False)
        if cand is not None:
            found.append(cand)
    if len(found) != 1:
        raise ValueError(
            f"expected exactly 1 Claude transcript for sessionId={session_id!r} under {projects_root}, "
            f"found {len(found)}"
        )
    return found[0], session_id


def _extract_claude_transcript_question_and_answer(
    transcript_path: Path,
    qcid: str,
) -> tuple[str, list[str], str]:
    """Read original AskUserQuestion question, options, and recorded answer from a Claude JSONL transcript."""
    if (
        transcript_path.is_symlink()
        or not transcript_path.exists()
        or not stat.S_ISREG(transcript_path.lstat().st_mode)
    ):
        raise ValueError(f"missing or non-regular Claude transcript: {transcript_path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(transcript_path), flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"Claude transcript is not a regular file: {transcript_path}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            raw_text = fh.read()
    finally:
        if fd >= 0:
            os.close(fd)
    tool_uses: list[tuple[dict[str, Any], dict[str, Any]]] = []
    tool_results: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for lineno, raw_line in enumerate(raw_text.splitlines(), 1):
        if not raw_line.strip():
            continue
        try:
            rec = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"invalid JSON in Claude transcript {transcript_path} at line {lineno}: {exc}"
            ) from exc
        if not isinstance(rec, dict):
            raise ValueError(
                f"Claude transcript {transcript_path} line {lineno} must be a JSON object"
            )
        msg = rec.get("message")
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, list):
            continue
        for blk in content:
            if not isinstance(blk, dict):
                continue
            btype = blk.get("type")
            if btype == "tool_use" and blk.get("id") == qcid:
                tool_uses.append((rec, blk))
            elif btype == "tool_result" and blk.get("tool_use_id") == qcid:
                tool_results.append((rec, blk))

    if len(tool_uses) != 1:
        raise ValueError(
            f"expected exactly 1 Claude transcript tool_use for {qcid!r} in {transcript_path}, "
            f"found {len(tool_uses)}"
        )
    use_blk = tool_uses[0][1]
    if use_blk.get("name") != "AskUserQuestion":
        raise ValueError(
            f"Claude transcript tool_use {qcid!r} name must be 'AskUserQuestion', got {use_blk.get('name')!r}"
        )
    use_input = use_blk.get("input")
    if not isinstance(use_input, dict):
        raise ValueError(f"Claude transcript tool_use {qcid!r} missing input object")
    questions = use_input.get("questions")
    if not isinstance(questions, list) or len(questions) != 1 or not isinstance(questions[0], dict):
        raise ValueError(f"Claude transcript tool_use {qcid!r} must contain exactly 1 question object")
    q0 = questions[0]
    q_text = q0.get("question")
    if not isinstance(q_text, str) or not q_text.strip():
        raise ValueError(f"Claude transcript tool_use {qcid!r} missing non-empty question text")
    options = _extract_paseo_card_options(q0.get("options"))

    if len(tool_results) != 1:
        raise ValueError(
            f"expected exactly 1 Claude transcript tool_result for {qcid!r} in {transcript_path}, "
            f"found {len(tool_results)}"
        )
    res_rec, res_blk = tool_results[0]
    tur = res_rec.get("toolUseResult")
    if tur is None:
        tur = res_rec.get("tool_use_result")
    ans_from_result: str | None = None
    if tur is not None:
        if not isinstance(tur, dict):
            raise ValueError(f"Claude transcript tool_result {qcid!r} toolUseResult must be an object")
        if "questions" in tur:
            tqs = tur.get("questions")
            if not isinstance(tqs, list) or len(tqs) != 1 or not isinstance(tqs[0], dict):
                raise ValueError(
                    f"Claude transcript tool_result {qcid!r} toolUseResult.questions must have 1 question"
                )
            if tqs[0].get("question") != q_text:
                raise ValueError(
                    f"Claude transcript tool_result {qcid!r} question disagrees with tool_use question"
                )
            if "options" in tqs[0] and tqs[0]["options"] is not None:
                if _extract_paseo_card_options(tqs[0]["options"]) != options:
                    raise ValueError(
                        f"Claude transcript tool_result {qcid!r} options disagree with tool_use options"
                    )
        answers = tur.get("answers")
        if answers is not None:
            if not isinstance(answers, dict) or len(answers) != 1 or q_text not in answers:
                raise ValueError(
                    f"Claude transcript tool_result {qcid!r} toolUseResult.answers must match exact question"
                )
            val = answers[q_text]
            if not isinstance(val, str) or not val.strip():
                raise ValueError(
                    f"Claude transcript tool_result {qcid!r} toolUseResult answer must be a non-empty string"
                )
            ans_from_result = val

    raw_content = res_blk.get("content")
    if isinstance(raw_content, str):
        content_text = raw_content
    elif isinstance(raw_content, list):
        content_text = "".join(
            b["text"]
            for b in raw_content
            if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)
        )
    else:
        content_text = ""

    ans_from_content: str | None = None
    if content_text.strip() and (ans_from_result is None or f'"{q_text}"="' in content_text):
        ans_from_content = _extract_paseo_recorded_answer(content_text, q_text, options)

    if ans_from_result is not None and ans_from_content is not None and ans_from_result != ans_from_content:
        raise ValueError(
            f"Claude transcript tool_result {qcid!r} content answer {ans_from_content!r} "
            f"disagrees with toolUseResult answer {ans_from_result!r}"
        )
    final_answer = ans_from_result if ans_from_result is not None else ans_from_content
    if not isinstance(final_answer, str) or not final_answer.strip():
        raise ValueError(f"Claude transcript tool_result {qcid!r} missing recorded answer")
    if final_answer not in options:
        raise ValueError(
            f"Claude transcript tool_result {qcid!r} answer {final_answer!r} is not one of the card's options"
        )
    return q_text, options, final_answer


def export_switch_approval_event(
    *,
    paseo_home: Path,
    agent_id: str,
    question_card_id: str,
    out_path: Path,
    attest_selected_option: str | None = None,
    claude_config_dir: Path | None = None,
) -> dict[str, Any]:
    """Read an answered Paseo question card from paseo.db (read-only) and emit a signable event JSON."""
    if not isinstance(agent_id, str) or not agent_id.strip():
        raise ValueError("agent_id must be a non-empty string")
    clean_agent = agent_id.strip()
    qcid = _validate_question_card_id(question_card_id)
    sid_path = paseo_home / "server-id"
    db_path = paseo_home / "paseo.db"
    if sid_path.is_symlink() or not sid_path.is_file():
        raise ValueError(f"missing or non-regular server-id: {sid_path}")
    if db_path.is_symlink() or not db_path.is_file():
        raise ValueError(f"missing or non-regular paseo.db: {db_path}")
    server_id = sid_path.read_text(encoding="utf-8").strip()
    if not server_id:
        raise ValueError(f"empty server-id in {sid_path}")

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT r.seq_start, r.seq_end, r.row "
            "FROM timeline_rows r "
            "JOIN timeline_scopes s ON s.id = r.scope_id "
            "WHERE s.agent_id = ? AND s.subagent_id IS NULL "
            "AND r.retired_by IS NULL AND r.item_type = 'tool_call'",
            (clean_agent,),
        ).fetchall()
    finally:
        conn.close()

    matches: list[tuple[int, int, dict[str, Any]]] = []
    for seq_start, seq_end, raw_row in rows:
        try:
            row_obj = json.loads(raw_row)
        except json.JSONDecodeError:
            continue
        item = row_obj.get("item") if isinstance(row_obj, dict) else None
        if isinstance(item, dict) and item.get("callId") == qcid:
            matches.append((int(seq_start), int(seq_end), row_obj))
    if len(matches) != 1:
        raise ValueError(
            f"expected exactly 1 active Paseo question card matching callId={qcid!r} "
            f"for agent={clean_agent!r}, found {len(matches)}"
        )

    seq_start, seq_end, row_obj = matches[0]
    item = row_obj["item"]
    tool_name = item.get("name")
    if tool_name not in ALLOWED_QUESTION_TOOL_NAMES:
        raise ValueError(
            f"Paseo tool_call {qcid!r} name must be one of {sorted(ALLOWED_QUESTION_TOOL_NAMES)}, got {tool_name!r}"
        )
    detail = item.get("detail")
    call_status = item.get("status")
    timestamp = row_obj.get("timestamp")
    _parse_utc(timestamp, "Paseo question card timestamp")
    provider = str(row_obj.get("provider") or "unknown")
    claude_session_id: str | None = None

    if isinstance(detail, dict) and detail.get("type") == "plain_text":
        if tool_name != "AskUserQuestion" or call_status != "completed":
            raise ValueError(
                f"Paseo plain_text question card {qcid!r} requires AskUserQuestion completed row, "
                f"got tool={tool_name!r}, status={call_status!r}"
            )
        label = detail.get("label")
        text = detail.get("text")
        if not isinstance(label, str) or not label.strip():
            raise ValueError(f"Paseo plain_text question card {qcid!r} missing non-empty detail.label")
        if not isinstance(text, str) or not text.startswith(label + "\n"):
            raise ValueError(
                f"Paseo plain_text question card {qcid!r} detail.text does not begin with detail.label + newline"
            )
        plain_answer = text[len(label) + 1:]
        if not plain_answer.strip():
            raise ValueError(f"Paseo plain_text question card {qcid!r} missing non-empty answer in detail.text")
        transcript_path, claude_session_id = _resolve_claude_transcript_for_agent(
            paseo_home, clean_agent, claude_config_dir
        )
        t_q_text, t_options, t_answer = _extract_claude_transcript_question_and_answer(
            transcript_path, qcid
        )
        if label != t_q_text:
            raise ValueError(
                f"Paseo plain_text question card {qcid!r} label disagrees with Claude transcript question"
            )
        if plain_answer != t_answer:
            raise ValueError(
                f"Paseo plain_text question card {qcid!r} answer {plain_answer!r} disagrees with "
                f"Claude transcript answer {t_answer!r}"
            )
        if text != f"{t_q_text}\n{t_answer}":
            raise ValueError(
                f"Paseo plain_text question card {qcid!r} detail.text disagrees with Claude transcript question/answer"
            )
        if attest_selected_option is not None and attest_selected_option != plain_answer:
            raise ValueError(
                f"attested selected_option {attest_selected_option!r} disagrees with "
                f"recorded Paseo card answer {plain_answer!r}"
            )
        q_text = t_q_text
        options = t_options
        selected_option = plain_answer
        answer_source = "paseo_db_plain_text_and_claude_transcript"
    else:
        if not isinstance(detail, dict) or not isinstance(detail.get("input"), dict):
            raise ValueError(f"Paseo question card {qcid!r} missing detail.input")
        questions = detail["input"].get("questions")
        if not isinstance(questions, list) or len(questions) != 1 or not isinstance(questions[0], dict):
            raise ValueError(f"Paseo question card {qcid!r} must contain exactly 1 question object")
        q_obj = questions[0]
        q_text = q_obj.get("question")
        if not isinstance(q_text, str) or not q_text.strip():
            raise ValueError(f"Paseo question card {qcid!r} missing non-empty question text")
        options = _extract_paseo_card_options(q_obj.get("options"))

        selected_option = None
        if call_status == "completed":
            recorded = _extract_paseo_recorded_answer(detail.get("output"), q_text, options)
            if recorded is not None:
                if attest_selected_option is not None and attest_selected_option != recorded:
                    raise ValueError(
                        f"attested selected_option {attest_selected_option!r} disagrees with "
                        f"recorded Paseo card answer {recorded!r}"
                    )
                selected_option = recorded
                answer_source = "paseo_db_tool_output"
            elif attest_selected_option is not None:
                if attest_selected_option not in options:
                    raise ValueError(
                        f"attested selected_option {attest_selected_option!r} is not one of the card's options"
                    )
                selected_option = attest_selected_option
                answer_source = "operator_attested_for_null_provider_output"
            else:
                selected_option = None
                answer_source = "unanswered_or_missing_output"
        else:
            if attest_selected_option is not None:
                raise ValueError(
                    f"cannot attest selected_option for non-completed card status={call_status!r}"
                )
            selected_option = None
            answer_source = "card_not_completed"

    event: dict[str, Any] = {
        "schema": SCHEMA,
        "kind": "paseo_question_card_event",
        "event_id": f"paseo:{server_id}:{clean_agent}:{seq_start}:{qcid}",
        "question_card_id": qcid,
        "agent_id": clean_agent,
        "server_id": server_id,
        "tool_name": tool_name,
        "provider": provider,
        "paseo_db_seq_start": seq_start,
        "paseo_db_seq_end": seq_end,
        "answer_source": answer_source,
        "question": q_text,
        "options": options,
        "call_status": call_status,
        "selected_option": selected_option,
        "answered_at": timestamp,
    }
    if claude_session_id is not None:
        event["claude_session_id"] = claude_session_id
    raw = (json.dumps(event, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if out_path.is_symlink():
        raise ValueError(f"event export path must not be a symlink: {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_0600(out_path, raw)
    return {**event, "event_sha256": _sha256_bytes(raw), "out_path": str(out_path)}


def _load_and_verify_approval_decision(
    *,
    control_dir: Path,
    state: dict[str, Any],
    question_card_id: str,
    host: str,
    expected_server_id: str,
    rollout_id: str,
    grant_id: str,
    switch_unit: str,
    observed_fence_state: str,
    disposition: str,
    observed_revision: str,
    max_age_minutes: float = DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES,
    expected_decision_sha256: str | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> tuple[dict[str, Any], str, dt.datetime]:
    clean_max_age = _validate_switch_max_age_minutes(max_age_minutes)
    qcid = _validate_question_card_id(question_card_id)
    approvals_dir = control_dir / "approvals"
    _require_private_dir(approvals_dir, "controller approvals directory")
    _check_approval_not_revoked(control_dir, qcid)
    dec_path = approvals_dir / f"{qcid}.json"
    _require_private_regular_file(dec_path, "approval decision")
    sidecar_path = dec_path.with_name(dec_path.name + ".sha256")
    _require_private_regular_file(sidecar_path, "approval decision sidecar")
    data, digest = _read_regular_json(dec_path, "approval decision")
    _verify_mandatory_sidecar(dec_path, digest, "approval decision")
    if expected_decision_sha256 is not None:
        if not isinstance(expected_decision_sha256, str) or not SHA256_RE.fullmatch(expected_decision_sha256):
            raise ValueError(f"invalid expected_decision_sha256: {expected_decision_sha256!r}")
        if digest != expected_decision_sha256:
            raise ValueError(
                f"approval decision digest {digest!r} != expected {expected_decision_sha256!r}"
            )
    if data.get("schema") != SCHEMA or data.get("kind") != "question_card_decision":
        raise ValueError(f"invalid approval decision schema/kind: {data!r}")
    event_b64 = data.get("event_b64")
    sig_b64 = data.get("sig_b64")
    if not isinstance(event_b64, str) or not event_b64.strip():
        raise ValueError(f"approval decision {qcid!r} missing authenticated event_b64 payload")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        raise ValueError(f"approval decision {qcid!r} missing authenticated sig_b64 payload")
    try:
        event_bytes = base64.b64decode(event_b64.encode("ascii"), validate=True)
        sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"approval decision {qcid!r} has invalid base64 event/signature: {exc}") from exc
    if _sha256_bytes(event_bytes) != data.get("event_sha256"):
        raise ValueError(f"approval decision {qcid!r} event_sha256 mismatch")
    if _sha256_bytes(sig_bytes) != data.get("sig_sha256"):
        raise ValueError(f"approval decision {qcid!r} sig_sha256 mismatch")
    pubkeys = _load_pinned_operator_pubkeys(control_dir, state)
    derived = _derive_decision_from_question_card_event(event_bytes, sig_bytes, pubkeys)
    if derived.get("status") != "approved" or derived.get("approved") is not True:
        raise ValueError(
            f"approval decision {qcid!r} is not approved: "
            f"status={derived.get('status')!r}, approved={derived.get('approved')!r}"
        )
    if derived.get("responded_by") != "djbclark":
        raise ValueError(
            f"approval decision {qcid!r} responded_by must be 'djbclark', got {derived.get('responded_by')!r}"
        )
    rev_clean = observed_revision.strip().lower()
    for key, exp in (
        ("question_card_id", qcid),
        ("action", "switch_exit_resolution"),
        ("host", host),
        ("expected_server_id", expected_server_id),
        ("rollout_id", rollout_id),
        ("phase", "pre-activate"),
        ("grant_id", grant_id),
        ("switch_unit", switch_unit),
        ("observed_fence_state", observed_fence_state),
        ("disposition", disposition),
        ("observed_revision", rev_clean),
    ):
        if derived.get(key) != exp:
            raise ValueError(
                f"approval decision {qcid!r} {key} {derived.get(key)!r} != expected {exp!r}"
            )
    responded_at = _parse_utc(derived.get("responded_at"), "approval decision responded_at")
    # M3: sample clock AFTER blocking OpenSSH signature verification completes.
    current = _now_utc(clock, now)
    age_s = (current - responded_at).total_seconds()
    if age_s < -MAX_SWITCH_RESOLUTION_FUTURE_SKEW_SECONDS:
        raise ValueError(
            f"approval decision {qcid!r} responded_at is in the future: {derived.get('responded_at')!r}"
        )
    if age_s > clean_max_age * 60.0:
        raise ValueError(
            f"approval decision {qcid!r} expired: age {age_s / 60.0:.2f}m exceeds {clean_max_age:g}m"
        )
    return derived, digest, current


def ingest_switch_approval_event(
    *,
    control_dir: Path,
    event_file: Path,
    sig_file: Path | None = None,
    max_age_minutes: float = DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Authenticate an SSH-signed Paseo question-card event and store the derived approval decision."""
    clean_max_age = _validate_switch_max_age_minutes(max_age_minutes)
    event_bytes = _read_regular_bytes(event_file, "question-card event")
    eff_sig = sig_file if sig_file is not None else event_file.with_name(event_file.name + ".sig")
    sig_bytes = _read_regular_bytes(eff_sig, "question-card event signature")
    cs_path = control_dir / "control_state.json"
    with _control_lock(control_dir):
        state, _cs_digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=True)
        _require_determinate_controller_state(state, "controller-ingest-switch-approval")
        pubkeys = _load_pinned_operator_pubkeys(control_dir, state)
        derived = _derive_decision_from_question_card_event(event_bytes, sig_bytes, pubkeys)
        qcid = derived["question_card_id"]
        _check_approval_not_revoked(control_dir, qcid)
        if derived.get("status") != "approved" or derived.get("approved") is not True:
            raise ValueError(
                f"question-card event {qcid!r} is not approved: derived status={derived.get('status')!r}"
            )
        if derived.get("rollout_id") != state.get("rollout_id"):
            raise ValueError(
                f"question-card event {qcid!r} rollout_id {derived.get('rollout_id')!r} != "
                f"controller rollout_id {state.get('rollout_id')!r}"
            )
        current = _now_utc(clock, now)
        responded_at = _parse_utc(derived.get("responded_at"), "question-card event answered_at")
        age_s = (current - responded_at).total_seconds()
        if age_s < -MAX_SWITCH_RESOLUTION_FUTURE_SKEW_SECONDS:
            raise ValueError(
                f"question-card event {qcid!r} answered_at is in the future: {derived.get('responded_at')!r}"
            )
        if age_s > clean_max_age * 60.0:
            raise ValueError(
                f"question-card event {qcid!r} expired: age {age_s / 60.0:.2f}m exceeds {clean_max_age:g}m"
            )
        payload: dict[str, Any] = {
            "schema": SCHEMA,
            "kind": "question_card_decision",
            "question_card_id": qcid,
            "event_id": derived["event_id"],
            "agent_id": derived["agent_id"],
            "server_id": derived["server_id"],
            "tool_name": derived["tool_name"],
            "status": "approved",
            "approved": True,
            "responded_by": derived["responded_by"],
            "action": "switch_exit_resolution",
            "host": derived["host"],
            "expected_server_id": derived["expected_server_id"],
            "rollout_id": derived["rollout_id"],
            "phase": "pre-activate",
            "grant_id": derived["grant_id"],
            "switch_unit": derived["switch_unit"],
            "observed_fence_state": derived["observed_fence_state"],
            "disposition": derived["disposition"],
            "observed_revision": derived["observed_revision"],
            "responded_at": derived["responded_at"],
            "ingested_at": _format_utc(current),
            "event_sha256": derived["event_sha256"],
            "sig_sha256": derived["sig_sha256"],
            "event_b64": base64.b64encode(event_bytes).decode("ascii"),
            "sig_b64": base64.b64encode(sig_bytes).decode("ascii"),
        }
        approvals_dir = control_dir / "approvals"
        _ensure_private_dir(approvals_dir, "controller approvals directory")
        dec_path = approvals_dir / f"{qcid}.json"
        if dec_path.is_symlink():
            raise ValueError(f"approval decision path must not be a symlink: {dec_path}")
        digest = _write_json_with_sidecar(dec_path, payload)
    return {**payload, "decision_sha256": digest, "decision_path": str(dec_path)}


def revoke_switch_approval(
    *,
    control_dir: Path,
    question_card_id: str,
    reason: str,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Write an atomic revocation tombstone blocking issuance, verification, and completion for qcid."""
    qcid = _validate_question_card_id(question_card_id)
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason must be a non-empty string")
    with _control_lock(control_dir):
        approvals_dir = control_dir / "approvals"
        _ensure_private_dir(approvals_dir, "controller approvals directory")
        rev_path = approvals_dir / f"{qcid}.revoked.json"
        if rev_path.is_symlink():
            raise ValueError(f"approval revocation path must not be a symlink: {rev_path}")
        tombstone: dict[str, Any] = {
            "schema": SCHEMA,
            "kind": "switch_approval_revocation",
            "question_card_id": qcid,
            "reason": reason.strip(),
            "revoked_at": _format_utc(_now_utc(clock, now)),
        }
        digest = _write_json_with_sidecar(rev_path, tombstone)
    return {**tombstone, "ok": True, "revocation_sha256": digest, "revocation_path": str(rev_path)}


def authorize_switch_exit_resolution(
    *,
    control_dir: Path,
    out_path: Path,
    intent_path: Path,
    question_card_id: str,
    issued_by: str,
    observed_fence_state: str,
    disposition: str,
    observed_revision: str,
    summary: str,
    journal_checked: bool,
    process_tree_checked: bool,
    max_age_minutes: float = DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Verify live djbclark decision on controller, issue resolution receipt (+ .sha256), and register it."""
    clean_max_age = _validate_switch_max_age_minutes(max_age_minutes)
    qcid = _validate_question_card_id(question_card_id)
    if not isinstance(issued_by, str) or not issued_by.strip():
        raise ValueError("issued_by must be a non-empty string")
    if observed_fence_state not in AMBIGUOUS_SWITCH_FENCE_STATES:
        raise ValueError(
            f"observed_fence_state must be one of {sorted(AMBIGUOUS_SWITCH_FENCE_STATES)}, "
            f"got {observed_fence_state!r}"
        )
    if disposition not in SWITCH_EXIT_RESOLUTION_DISPOSITIONS:
        raise ValueError(
            f"disposition must be one of {sorted(SWITCH_EXIT_RESOLUTION_DISPOSITIONS)}, got {disposition!r}"
        )
    if journal_checked is not True or process_tree_checked is not True:
        raise ValueError("both journal_checked=True and process_tree_checked=True are required")
    rev_clean = (observed_revision or "").strip().lower()
    if not REV_HEX_RE.fullmatch(rev_clean):
        raise ValueError(f"observed_revision must be 7-40 hex chars, got {observed_revision!r}")
    summary_clean = (summary or "").strip()
    if len(summary_clean) < 10:
        raise ValueError("summary must be at least 10 characters explaining the on-target verification")

    cs_path = control_dir / "control_state.json"
    with _control_lock(control_dir):
        state, _cs_digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=True)
        _require_determinate_controller_state(state, "controller-authorize-switch-resolution")
        intent = _read_atomic_journal(intent_path, "consume intent receipt")
        if intent.get("schema") != SCHEMA:
            raise ValueError(f"unsupported consume intent schema: {intent.get('schema')!r}")
        if intent.get("phase") != "pre-activate":
            raise ValueError(f"switch exit resolution requires pre-activate intent, got {intent.get('phase')!r}")
        host = intent.get("host")
        if host not in HOST_EXPECTED_SERVER_ID:
            raise ValueError(f"consume intent host must be one of {tuple(HOST_EXPECTED_SERVER_ID.keys())}, got {host!r}")
        if intent.get("state") not in ("switch_pending", "reconciliation_incomplete"):
            raise ValueError(
                f"switch exit resolution requires state 'switch_pending' or 'reconciliation_incomplete', "
                f"got {intent.get('state')!r}"
            )
        rollout_id = intent.get("rollout_id")
        if not isinstance(rollout_id, str) or not rollout_id.strip():
            raise ValueError(f"consume intent missing non-empty rollout_id: {rollout_id!r}")
        rollout_id = rollout_id.strip()
        grant_id = _validate_grant_id_safe(intent.get("grant_id"))
        switch_unit = intent.get("switch_unit")
        if (
            not isinstance(switch_unit, str)
            or not SWITCH_UNIT_RE.fullmatch(switch_unit)
            or not switch_unit.startswith(f"paseo-promote-{host}-")
        ):
            raise ValueError(f"consume intent has invalid switch_unit for {host!r}: {switch_unit!r}")
        intent_ctrl_dir = intent.get("controller_dir")
        if not isinstance(intent_ctrl_dir, str) or not intent_ctrl_dir.strip():
            raise ValueError(f"consume intent missing non-empty controller_dir: {intent_ctrl_dir!r}")
        if Path(intent_ctrl_dir.strip()).resolve() != control_dir.resolve():
            raise ValueError(
                f"consume intent controller_dir {intent_ctrl_dir!r} != authoritative control_dir {str(control_dir)!r}"
            )

        in_flight = _validate_dict_map(state.get("in_flight"), "controller state in_flight")
        if host not in in_flight:
            raise ValueError(f"host {host!r} has no active in_flight entry on authoritative controller")
        entry = in_flight[host]
        entry_rollout_id = entry.get("rollout_id") or state.get("rollout_id")
        if (
            entry.get("grant_id") != grant_id
            or entry.get("phase") != "pre-activate"
            or entry_rollout_id != rollout_id
            or state.get("rollout_id") != rollout_id
        ):
            raise ValueError(
                f"in_flight entry for {host!r} does not match intent "
                f"(grant_id={grant_id!r}, phase='pre-activate', rollout_id={rollout_id!r}): {entry!r}"
            )

        expected_sid = HOST_EXPECTED_SERVER_ID[host]
        decision, decision_sha256, current = _load_and_verify_approval_decision(
            control_dir=control_dir,
            state=state,
            question_card_id=qcid,
            host=host,
            expected_server_id=expected_sid,
            rollout_id=rollout_id,
            grant_id=grant_id,
            switch_unit=switch_unit,
            observed_fence_state=observed_fence_state,
            disposition=disposition,
            observed_revision=rev_clean,
            max_age_minutes=clean_max_age,
            now=now,
            clock=clock,
        )
        # M3: refresh clock after signature verification before computing deadline / issued_at.
        current = _now_utc(clock, now)
        dec_responded_at = _parse_utc(decision["responded_at"], "approval decision responded_at")
        expires_at = min(
            dec_responded_at + dt.timedelta(minutes=clean_max_age),
            current + dt.timedelta(minutes=clean_max_age),
        )
        reg_dir = control_dir / "switch-resolutions"
        _ensure_private_dir(reg_dir, "controller switch-resolutions directory")
        # H1/M1: atomically persist single self-verifying recovery requirement BEFORE issuing or registering receipt.
        req_path = reg_dir / f"{grant_id}.required.json"
        legacy_sc = req_path.with_name(req_path.name + ".sha256")
        if req_path.is_symlink():
            raise ValueError(f"switch recovery requirement path must not be a symlink: {req_path}")
        if legacy_sc.is_symlink():
            raise ValueError(f"switch recovery requirement sidecar must not be a symlink: {legacy_sc}")
        expected_req_fields = {
            "schema": SCHEMA,
            "kind": "switch_recovery_requirement",
            "rollout_id": rollout_id,
            "host": host,
            "expected_server_id": expected_sid,
            "phase": "pre-activate",
            "grant_id": grant_id,
            "switch_unit": switch_unit,
        }
        if req_path.exists():
            try:
                existing_req, is_legacy_req = _read_switch_recovery_requirement_file(req_path, grant_id)
            except ValueError as orig_exc:
                recovered_req = _try_recover_interrupted_legacy_requirement(
                    req_path, expected_fields=expected_req_fields
                )
                if recovered_req is None:
                    raise orig_exc
                _write_switch_recovery_requirement(req_path, recovered_req)
            else:
                for k, exp in expected_req_fields.items():
                    if existing_req.get(k) != exp:
                        raise ValueError(
                            f"existing switch recovery requirement {k} {existing_req.get(k)!r} != {exp!r}"
                        )
                if is_legacy_req or legacy_sc.exists():
                    _write_switch_recovery_requirement(req_path, existing_req)
        else:
            if legacy_sc.exists():
                raise ValueError(
                    f"orphan switch recovery requirement sidecar without requirement file: {legacy_sc}"
                )
            _write_switch_recovery_requirement(req_path, {
                **expected_req_fields,
                "required_at": _format_utc(current),
            })
        payload: dict[str, Any] = {
            "schema": SCHEMA,
            "kind": "switch_exit_resolution",
            "resolution_id": f"swr_{secrets.token_hex(8)}",
            "question_card_id": qcid,
            "authorized_by": decision["responded_by"],
            "decision_sha256": decision_sha256,
            "issued_by": issued_by.strip(),
            "host": host,
            "expected_server_id": expected_sid,
            "rollout_id": rollout_id,
            "phase": "pre-activate",
            "grant_id": grant_id,
            "switch_unit": switch_unit,
            "observed_fence_state": observed_fence_state,
            "disposition": disposition,
            "evidence": {
                "journal_checked": True,
                "process_tree_checked": True,
                "observed_revision": rev_clean,
                "summary": summary_clean,
            },
            "issued_at": _format_utc(current),
            "expires_at": _format_utc(expires_at),
        }
        reg_path = reg_dir / f"{grant_id}.json"
        if reg_path.is_symlink():
            raise ValueError(f"switch resolution registry path must not be a symlink: {reg_path}")
        out_digest = _write_json_with_sidecar(out_path, payload)
        try:
            _write_atomic_journal(reg_path, {**payload, "resolution_sha256": out_digest})
        except BaseException:
            for p in (out_path, out_path.with_name(out_path.name + ".sha256")):
                try:
                    p.unlink()
                except OSError:
                    pass
            raise
    return {**payload, "resolution_sha256": out_digest, "out_path": str(out_path)}


def _verify_switch_exit_resolution_locked(
    *,
    control_dir: Path,
    state: dict[str, Any],
    resolution_id: str,
    question_card_id: str,
    decision_sha256: str,
    host: str,
    rollout_id: str,
    grant_id: str,
    switch_unit: str,
    observed_fence_state: str,
    disposition: str,
    observed_revision: str,
    resolution_sha256: str | None = None,
    max_age_minutes: float = DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    clean_max_age = _validate_switch_max_age_minutes(max_age_minutes)
    if not isinstance(resolution_id, str) or not SWITCH_RESOLUTION_ID_RE.fullmatch(resolution_id.strip()):
        raise ValueError(f"invalid resolution_id: {resolution_id!r}")
    clean_res_id = resolution_id.strip()
    qcid = _validate_question_card_id(question_card_id)
    if not isinstance(decision_sha256, str) or not SHA256_RE.fullmatch(decision_sha256.strip()):
        raise ValueError(f"invalid decision_sha256: {decision_sha256!r}")
    clean_dec_sha = decision_sha256.strip()
    clean_res_sha: str | None = None
    if resolution_sha256 is not None:
        if not isinstance(resolution_sha256, str) or not SHA256_RE.fullmatch(resolution_sha256.strip()):
            raise ValueError(f"invalid resolution_sha256: {resolution_sha256!r}")
        clean_res_sha = resolution_sha256.strip()
    if host not in HOST_EXPECTED_SERVER_ID:
        raise ValueError(f"host must be one of {tuple(HOST_EXPECTED_SERVER_ID.keys())}, got {host!r}")
    if not isinstance(rollout_id, str) or not rollout_id.strip():
        raise ValueError("rollout_id must be a non-empty string")
    clean_rollout = rollout_id.strip()
    clean_grant = _validate_grant_id_safe(grant_id)
    if (
        not isinstance(switch_unit, str)
        or not SWITCH_UNIT_RE.fullmatch(switch_unit)
        or not switch_unit.startswith(f"paseo-promote-{host}-")
    ):
        raise ValueError(f"invalid switch_unit for {host!r}: {switch_unit!r}")
    if observed_fence_state not in AMBIGUOUS_SWITCH_FENCE_STATES:
        raise ValueError(f"invalid observed_fence_state: {observed_fence_state!r}")
    if disposition not in SWITCH_EXIT_RESOLUTION_DISPOSITIONS:
        raise ValueError(f"invalid disposition: {disposition!r}")
    rev_clean = (observed_revision or "").strip().lower()
    if not REV_HEX_RE.fullmatch(rev_clean):
        raise ValueError(f"observed_revision must be 7-40 hex chars, got {observed_revision!r}")

    expected_sid = HOST_EXPECTED_SERVER_ID[host]
    in_flight = _validate_dict_map(state.get("in_flight"), "controller state in_flight")
    if host not in in_flight:
        raise ValueError(f"host {host!r} has no active in_flight entry on authoritative controller")
    entry = in_flight[host]
    entry_rollout_id = entry.get("rollout_id") or state.get("rollout_id")
    if (
        entry.get("grant_id") != clean_grant
        or entry.get("phase") != "pre-activate"
        or entry_rollout_id != clean_rollout
        or state.get("rollout_id") != clean_rollout
    ):
        raise ValueError(
            f"in_flight entry for {host!r} does not match resolution request: {entry!r}"
        )

    reg_dir = control_dir / "switch-resolutions"
    _require_private_dir(reg_dir, "controller switch-resolutions directory")
    reg_path = reg_dir / f"{clean_grant}.json"
    _require_private_regular_file(reg_path, "registered switch exit resolution")
    reg = _read_atomic_journal(reg_path, "registered switch exit resolution")
    if reg.get("schema") != SCHEMA or reg.get("kind") != "switch_exit_resolution":
        raise ValueError(f"invalid registered switch exit resolution schema/kind: {reg!r}")
    for key, exp in (
        ("resolution_id", clean_res_id),
        ("question_card_id", qcid),
        ("authorized_by", "djbclark"),
        ("decision_sha256", clean_dec_sha),
        ("host", host),
        ("expected_server_id", expected_sid),
        ("rollout_id", clean_rollout),
        ("phase", "pre-activate"),
        ("grant_id", clean_grant),
        ("switch_unit", switch_unit),
        ("observed_fence_state", observed_fence_state),
        ("disposition", disposition),
    ):
        if reg.get(key) != exp:
            raise ValueError(
                f"registered switch exit resolution {key} {reg.get(key)!r} != expected {exp!r}"
            )
    if clean_res_sha is not None and reg.get("resolution_sha256") != clean_res_sha:
        raise ValueError(
            f"registered switch exit resolution resolution_sha256 "
            f"{reg.get('resolution_sha256')!r} != expected {clean_res_sha!r}"
        )
    ev = reg.get("evidence")
    if not isinstance(ev, dict):
        raise ValueError("registered switch exit resolution missing evidence object")
    if ev.get("journal_checked") is not True or ev.get("process_tree_checked") is not True:
        raise ValueError("registered switch exit resolution evidence incomplete")
    reg_rev = ev.get("observed_revision")
    if not isinstance(reg_rev, str) or reg_rev.strip().lower() != rev_clean:
        raise ValueError(
            f"registered switch exit resolution observed_revision {reg_rev!r} != expected {rev_clean!r}"
        )
    # M3: run blocking OpenSSH signature verification FIRST, then sample a fresh clock for all deadlines.
    derived, _dec_digest, _sig_checked_at = _load_and_verify_approval_decision(
        control_dir=control_dir,
        state=state,
        question_card_id=qcid,
        host=host,
        expected_server_id=expected_sid,
        rollout_id=clean_rollout,
        grant_id=clean_grant,
        switch_unit=switch_unit,
        observed_fence_state=observed_fence_state,
        disposition=disposition,
        observed_revision=rev_clean,
        max_age_minutes=clean_max_age,
        expected_decision_sha256=clean_dec_sha,
        now=now,
        clock=clock,
    )
    post_verify_now = _now_utc(clock, now)
    issued_at = _parse_utc(reg.get("issued_at"), "registered switch exit resolution issued_at")
    expires_at = _parse_utc(reg.get("expires_at"), "registered switch exit resolution expires_at")
    if issued_at > expires_at:
        raise ValueError(
            f"registered switch exit resolution expires_at {reg.get('expires_at')!r} precedes issued_at {reg.get('issued_at')!r}"
        )
    age_s = (post_verify_now - issued_at).total_seconds()
    if age_s < -MAX_SWITCH_RESOLUTION_FUTURE_SKEW_SECONDS:
        raise ValueError(
            f"registered switch exit resolution issued_at is in the future: {reg.get('issued_at')!r}"
        )
    if post_verify_now > expires_at:
        raise ValueError(
            f"registered switch exit resolution expired at {reg.get('expires_at')!r}"
        )
    if age_s > clean_max_age * 60.0:
        raise ValueError(
            f"registered switch exit resolution expired: age {age_s / 60.0:.2f}m exceeds {clean_max_age:g}m"
        )
    responded_at = _parse_utc(derived["responded_at"], "approval decision responded_at")
    if (post_verify_now - responded_at).total_seconds() > clean_max_age * 60.0:
        raise ValueError(
            f"approval decision {qcid!r} expired after signature verification"
        )
    return {
        "schema": SCHEMA,
        "ok": True,
        "verified": True,
        "resolution_id": clean_res_id,
        "resolution_sha256": reg.get("resolution_sha256"),
        "question_card_id": qcid,
        "authorized_by": "djbclark",
        "decision_sha256": clean_dec_sha,
        "host": host,
        "expected_server_id": expected_sid,
        "rollout_id": clean_rollout,
        "phase": "pre-activate",
        "grant_id": clean_grant,
        "switch_unit": switch_unit,
        "observed_fence_state": observed_fence_state,
        "disposition": disposition,
        "observed_revision": rev_clean,
        "responded_at": derived["responded_at"],
        "expires_at": reg["expires_at"],
        "verified_at": _format_utc(post_verify_now),
    }


def verify_switch_exit_resolution(
    *,
    control_dir: Path,
    resolution_id: str,
    question_card_id: str,
    decision_sha256: str,
    host: str,
    rollout_id: str,
    grant_id: str,
    switch_unit: str,
    observed_fence_state: str,
    disposition: str,
    observed_revision: str,
    resolution_sha256: str | None = None,
    max_age_minutes: float = DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Re-verify registered switch-exit resolution and live djbclark approval decision on controller."""
    cs_path = control_dir / "control_state.json"
    with _control_lock(control_dir):
        state, _cs_digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=True)
        _require_determinate_controller_state(state, "controller-verify-switch-resolution")
        return _verify_switch_exit_resolution_locked(
            control_dir=control_dir,
            state=state,
            resolution_id=resolution_id,
            resolution_sha256=resolution_sha256,
            question_card_id=question_card_id,
            decision_sha256=decision_sha256,
            host=host,
            rollout_id=rollout_id,
            grant_id=grant_id,
            switch_unit=switch_unit,
            observed_fence_state=observed_fence_state,
            disposition=disposition,
            observed_revision=observed_revision,
            max_age_minutes=max_age_minutes,
            now=now,
            clock=clock,
        )


def issue_approval_receipt(
    *,
    out_path: Path,
    question_card_id: str,
    issued_by: str,
    host: str,
    deploy_remote_url: str,
    deploy_branch: str,
    target_sha: str,
    rollout_id: str,
    pins_sha256: str | None = None,
    action: str = "promote",
    previous_deploy_sha: str | None = None,
    renew_claim_id: str | None = None,
    supersedes_approval_sha256: str | None = None,
    accept_mutable_branch_race: bool = False,
    race_recovery_owner: str | None = None,
    race_recovery_deadline_utc: str | None = None,
    race_acceptance_reason: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"approval host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")
    if action not in ("promote", "rollback"):
        raise ValueError(f"approval action must be 'promote' or 'rollback', got {action!r}")
    if not SHA1_HEX40_RE.fullmatch(target_sha):
        raise ValueError(f"target_sha must be 40-char lowercase hex, got {target_sha!r}")
    if pins_sha256 is not None and not SHA256_RE.fullmatch(pins_sha256):
        raise ValueError(f"pins_sha256 must be 64-char lowercase hex, got {pins_sha256!r}")
    clean_renew = _validate_rollback_token(renew_claim_id, "renew_claim_id")
    clean_supersedes = (
        supersedes_approval_sha256.strip()
        if isinstance(supersedes_approval_sha256, str) and supersedes_approval_sha256.strip()
        else None
    )
    if (clean_renew is None) != (clean_supersedes is None):
        raise ValueError("--renew-claim-id and --supersedes-approval-sha256 must be specified together")
    if clean_supersedes is not None and not SHA256_RE.fullmatch(clean_supersedes):
        raise ValueError(f"supersedes_approval_sha256 must be 64-char lowercase hex, got {supersedes_approval_sha256!r}")
    if action == "rollback":
        if not previous_deploy_sha or not SHA1_HEX40_RE.fullmatch(previous_deploy_sha):
            raise ValueError("rollback approval requires 40-char lowercase hex previous_deploy_sha")
        if accept_mutable_branch_race or race_recovery_owner or race_recovery_deadline_utc or race_acceptance_reason:
            raise ValueError("mutable-branch race acceptance flags are only valid for action='promote'")
    else:
        if clean_renew is not None or clean_supersedes is not None:
            raise ValueError("--renew-claim-id and --supersedes-approval-sha256 are only valid for action='rollback'")
        if previous_deploy_sha is not None and not SHA1_HEX40_RE.fullmatch(previous_deploy_sha):
            raise ValueError("previous_deploy_sha must be 40-char lowercase hex")
    race_obj: dict[str, Any] | None = None
    any_race_flag = bool(accept_mutable_branch_race or race_recovery_owner or race_recovery_deadline_utc or race_acceptance_reason)
    if action == "promote" and any_race_flag:
        if not accept_mutable_branch_race:
            raise ValueError("--accept-mutable-branch-race is required when specifying race recovery fields")
        if not isinstance(race_recovery_owner, str) or not race_recovery_owner.strip():
            raise ValueError("--race-recovery-owner must be a non-empty string")
        parsed_deadline = _parse_utc(race_recovery_deadline_utc, "race_recovery_deadline_utc")
        eff_reason = (
            race_acceptance_reason.strip()
            if isinstance(race_acceptance_reason, str) and race_acceptance_reason.strip()
            else "Bounded mutable-branch residual race accepted pending site-repo NixOS interlock (#1935)"
        )
        race_obj = {
            "accepted": True,
            "accepted_by": "djbclark",
            "recovery_owner": race_recovery_owner.strip(),
            "recovery_deadline_utc": _format_utc(parsed_deadline),
            "reason": eff_reason,
        }
    for name, val in (
        ("question_card_id", question_card_id),
        ("issued_by", issued_by),
        ("deploy_remote_url", deploy_remote_url),
        ("deploy_branch", deploy_branch),
        ("rollout_id", rollout_id),
    ):
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"{name} must be a non-empty string")
    ts = _format_utc(now or _utc_now())
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "approval_id": f"apr_{secrets.token_hex(8)}",
        "channel": "question-card",
        "action": action,
        "question_card_id": question_card_id.strip(),
        "issued_by": issued_by.strip(),
        "approved_by": "djbclark",
        "approved": True,
        "host": host,
        "deploy_remote_url": deploy_remote_url.strip(),
        "deploy_branch": deploy_branch.strip(),
        "target_sha": target_sha,
        "rollout_id": rollout_id.strip(),
        "issued_at": ts,
        "approved_at": ts,
    }
    if pins_sha256 is not None:
        receipt["pins_sha256"] = pins_sha256
    if previous_deploy_sha is not None:
        receipt["previous_deploy_sha"] = previous_deploy_sha
    if clean_renew is not None and clean_supersedes is not None:
        receipt["renew_claim_id"] = clean_renew
        receipt["supersedes_approval_sha256"] = clean_supersedes
    if race_obj is not None:
        receipt["mutable_branch_race_acceptance"] = race_obj
    digest = _write_json_with_sidecar(out_path, receipt)
    return {**receipt, "approval_sha256": digest}


def issue_controller_grant(
    *,
    control_dir: Path,
    host: str,
    target_sha: str,
    phase: str,
    repo_root: Path | None = None,
    ttl_seconds: int = 120,
    control_max_age_minutes: float = DEFAULT_CONTROL_MAX_AGE_MINUTES,
    expect_pins_sha256: str | None = None,
    expect_scope: str | None = None,
    out_path: Path | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    commit_started = False
    try:
        if phase not in ("pre-promote", "pre-activate"):
            raise ValueError(f"grant phase must be 'pre-promote' or 'pre-activate', got {phase!r}")
        if not SHA1_HEX40_RE.fullmatch(target_sha):
            raise ValueError(f"target_sha must be 40-char lowercase hex, got {target_sha!r}")
        _validate_positive_finite(ttl_seconds, "ttl_seconds")
        if isinstance(ttl_seconds, bool) or ttl_seconds > 600:
            raise ValueError("ttl_seconds must be in 1..600")
        _validate_positive_finite(control_max_age_minutes, "control_max_age_minutes")
        if expect_pins_sha256 is not None and not SHA256_RE.fullmatch(expect_pins_sha256):
            raise ValueError(f"expect_pins_sha256 must be 64-char lowercase hex, got {expect_pins_sha256!r}")
        if expect_scope is not None and expect_scope not in ("linux-only", "full"):
            raise ValueError(f"expect_scope must be 'linux-only' or 'full', got {expect_scope!r}")
        cs_path = control_dir / "control_state.json"
        with _control_lock(control_dir):
            pins_file = control_dir / "pins.json"
            pins, _ = load_pins(pins_file)
            actual_scope = "linux-only" if pins.get("rollout_scope") == "linux-only" else "full"
            if expect_scope is not None and actual_scope != expect_scope:
                raise ValueError(f"controller rollout_scope {actual_scope!r} != expected {expect_scope!r}")
            if actual_scope == "linux-only":
                verdict = verify_linux_admission(
                    host=host,
                    pins_file=pins_file,
                    control_state_path=cs_path,
                    kit_manifest_path=control_dir / "kit-manifest.json",
                    repo_root=repo_root,
                    control_max_age_minutes=control_max_age_minutes,
                    now=now,
                    clock=clock,
                )
            else:
                verdict = verify_downstream_admission(
                    host=host,
                    receipt_path=control_dir / "mac-canary-pass.json",
                    pins_file=pins_file,
                    control_state_path=cs_path,
                    kit_manifest_path=control_dir / "kit-manifest.json",
                    repo_root=repo_root,
                    control_max_age_minutes=control_max_age_minutes,
                    now=now,
                    clock=clock,
                )
            if expect_pins_sha256 is not None and verdict["pins_sha256"] != expect_pins_sha256:
                raise ValueError(
                    f"controller pins_sha256 {verdict['pins_sha256']!r} != expected {expect_pins_sha256!r}"
                )
            targets = pins.get("linux_deploy_targets")
            if isinstance(targets, dict) and host in targets:
                if target_sha != targets[host]["target_sha"]:
                    raise ValueError(
                        f"target_sha {target_sha!r} != pinned linux_deploy_targets[{host!r}].target_sha {targets[host]['target_sha']!r}"
                    )
            state, _ = _read_control_state_atomic(cs_path, "controller state", repair_mirror=True)
            _require_determinate_controller_state(state, "controller-grant")
            in_flight = _validate_dict_map(state.get("in_flight"), "controller state in_flight")
            if host in in_flight:
                raise ValueError(
                    f"host {host!r} already has an unresolved in_flight operation "
                    f"(grant_id={in_flight[host].get('grant_id')!r}, phase={in_flight[host].get('phase')!r}); "
                    "reconcile via controller-complete before issuing a new grant"
                )
            generation = state.get("generation", 1)
            current = _now_utc(clock, now)
            grant_id = f"grt_{secrets.token_hex(8)}"
            grant = {
                "schema": SCHEMA,
                "ok": True,
                "grant_id": grant_id,
                "host": host,
                "rollout_id": verdict["rollout_id"],
                "rollout_scope": actual_scope,
                "pins_sha256": verdict["pins_sha256"],
                "target_sha": target_sha,
                "phase": phase,
                "generation": generation,
                "control_state_sha256": verdict["control_state_sha256"],
                "kit_manifest_sha256": verdict["kit_manifest_sha256"],
                "issued_at": _format_utc(current),
                "expires_at": _format_utc(current + dt.timedelta(seconds=ttl_seconds)),
                "consumed": False,
                "consumed_at": None,
            }
            grants = _validate_dict_map(state.get("grants"), "controller state grants")
            grants[grant_id] = grant
            state["grants"] = grants
            commit_started = True
            _write_control_state_atomic(cs_path, state)
    except ValueError as exc:
        if not commit_started:
            raise DefinitivePreCommitRefusal(str(exc)) from exc
        raise
    if out_path is not None:
        _write_json_with_sidecar(out_path, grant)
    return grant


def consume_controller_grant(
    *,
    control_dir: Path,
    host: str,
    grant_id: str,
    target_sha: str,
    phase: str,
    repo_root: Path | None = None,
    control_max_age_minutes: float = DEFAULT_CONTROL_MAX_AGE_MINUTES,
    expect_pins_sha256: str | None = None,
    expect_scope: str | None = None,
    now: dt.datetime | None = None,
    clock: Callable[[], dt.datetime] | None = None,
) -> dict[str, Any]:
    """Serialized atomic grant consumption + IN_FLIGHT transition immediately before mutation.

    Samples real clock time ONLY AFTER acquiring `.control.lock` AND AFTER completing
    manifest/state/receipt validation, immediately before checking grant expiry and
    recording the atomic `in_flight` transition.
    """
    commit_started = False
    try:
        if phase not in ("pre-promote", "pre-activate"):
            raise ValueError(f"consume phase must be 'pre-promote' or 'pre-activate', got {phase!r}")
        if not SHA1_HEX40_RE.fullmatch(target_sha):
            raise ValueError(f"target_sha must be 40-char lowercase hex, got {target_sha!r}")
        _validate_positive_finite(control_max_age_minutes, "control_max_age_minutes")
        if expect_pins_sha256 is not None and not SHA256_RE.fullmatch(expect_pins_sha256):
            raise ValueError(f"expect_pins_sha256 must be 64-char lowercase hex, got {expect_pins_sha256!r}")
        if expect_scope is not None and expect_scope not in ("linux-only", "full"):
            raise ValueError(f"expect_scope must be 'linux-only' or 'full', got {expect_scope!r}")
        cs_path = control_dir / "control_state.json"
        with _control_lock(control_dir):
            pins_file = control_dir / "pins.json"
            pins, _ = load_pins(pins_file)
            actual_scope = "linux-only" if pins.get("rollout_scope") == "linux-only" else "full"
            if expect_scope is not None and actual_scope != expect_scope:
                raise ValueError(f"controller rollout_scope {actual_scope!r} != expected {expect_scope!r}")
            if actual_scope == "linux-only":
                verdict = verify_linux_admission(
                    host=host,
                    pins_file=pins_file,
                    control_state_path=cs_path,
                    kit_manifest_path=control_dir / "kit-manifest.json",
                    repo_root=repo_root,
                    control_max_age_minutes=control_max_age_minutes,
                    now=now,
                    clock=clock,
                )
            else:
                verdict = verify_downstream_admission(
                    host=host,
                    receipt_path=control_dir / "mac-canary-pass.json",
                    pins_file=pins_file,
                    control_state_path=cs_path,
                    kit_manifest_path=control_dir / "kit-manifest.json",
                    repo_root=repo_root,
                    control_max_age_minutes=control_max_age_minutes,
                    now=now,
                    clock=clock,
                )
            if expect_pins_sha256 is not None and verdict["pins_sha256"] != expect_pins_sha256:
                raise ValueError(
                    f"controller pins_sha256 {verdict['pins_sha256']!r} != expected {expect_pins_sha256!r}"
                )
            targets = pins.get("linux_deploy_targets")
            if isinstance(targets, dict) and host in targets:
                if target_sha != targets[host]["target_sha"]:
                    raise ValueError(
                        f"target_sha {target_sha!r} != pinned linux_deploy_targets[{host!r}].target_sha {targets[host]['target_sha']!r}"
                    )
            state, cs_digest = _read_control_state_atomic(cs_path, "controller state", repair_mirror=True)
            _require_determinate_controller_state(state, "controller-consume")
            grants = _validate_dict_map(state.get("grants"), "controller state grants")
            if grant_id not in grants:
                raise ValueError(f"grant {grant_id!r} not found or invalidated in authoritative controller state")
            grant = grants[grant_id]
            if grant.get("generation") != state.get("generation"):
                raise ValueError(
                    f"grant generation {grant.get('generation')!r} != current controller generation {state.get('generation')!r}"
                )
            if grant.get("host") != host or grant.get("target_sha") != target_sha or grant.get("phase") != phase:
                raise ValueError(f"grant {grant_id!r} binding mismatch")
            if grant.get("rollout_id") != verdict["rollout_id"]:
                raise ValueError("grant rollout_id mismatch")
            if grant.get("pins_sha256") != verdict["pins_sha256"]:
                raise ValueError(
                    f"grant pins_sha256 {grant.get('pins_sha256')!r} != current {verdict['pins_sha256']!r}"
                )
            if grant.get("rollout_scope") != actual_scope:
                raise ValueError(
                    f"grant rollout_scope {grant.get('rollout_scope')!r} != current {actual_scope!r}"
                )

            # Sample clock AFTER lock acquisition AND AFTER all validation!
            current = _now_utc(clock, now)
            updated_at = _parse_utc(state.get("updated_at"), "controller updated_at")
            if (current - updated_at).total_seconds() > control_max_age_minutes * 60.0:
                raise ValueError(
                    f"controller state became stale before grant consume: age "
                    f"{(current - updated_at).total_seconds() / 60.0:.2f}m exceeds {control_max_age_minutes:g}m"
                )

            # Check existing in_flight[host] BEFORE consumed check:
            # - Exact same grant_id/phase/target_sha/generation already in_flight -> safe idempotent retry
            # - Any other unresolved slot for this host -> FAIL CLOSED (never overwrite in_flight[host]!)
            in_flight = _validate_dict_map(state.get("in_flight"), "controller state in_flight")
            if host in in_flight:
                existing = in_flight[host]
                if (
                    existing.get("grant_id") == grant_id
                    and existing.get("phase") == phase
                    and existing.get("generation") == state.get("generation")
                    and existing.get("target_sha") == target_sha
                ):
                    return {
                        "schema": SCHEMA,
                        "ok": True,
                        "status": "CONSUMED",
                        "idempotent_retry": True,
                        "grant_id": grant_id,
                        "host": host,
                        "phase": phase,
                        "target_sha": target_sha,
                        "generation": state.get("generation"),
                        "rollout_id": verdict["rollout_id"],
                        "rollout_scope": actual_scope,
                        "pins_sha256": verdict["pins_sha256"],
                        "entered_at": existing["entered_at"],
                        "control_state_sha256": cs_digest,
                    }
                raise ValueError(
                    f"host {host!r} already has an unresolved in_flight operation "
                    f"(grant_id={existing.get('grant_id')!r}, phase={existing.get('phase')!r}); "
                    f"refusing to overwrite with grant {grant_id!r}"
                )

            if grant.get("consumed") is True:
                raise ValueError(f"grant {grant_id!r} was already consumed at {grant.get('consumed_at')}")

            expires = _parse_utc(grant.get("expires_at"), "grant.expires_at")
            if current > expires:
                raise ValueError(f"grant {grant_id!r} expired at {grant.get('expires_at')} before mutation")

            now_str = _format_utc(current)
            grant["consumed"] = True
            grant["consumed_at"] = now_str
            in_flight[host] = {
                "phase": phase,
                "grant_id": grant_id,
                "rollout_id": verdict["rollout_id"],
                "generation": state.get("generation"),
                "target_sha": target_sha,
                "pins_sha256": verdict["pins_sha256"],
                "rollout_scope": actual_scope,
                "entered_at": now_str,
            }
            state["in_flight"] = in_flight
            commit_started = True
            new_digest = _write_control_state_atomic(cs_path, state)
    except ValueError as exc:
        if not commit_started:
            raise DefinitivePreCommitRefusal(str(exc)) from exc
        raise
    return {
        "schema": SCHEMA,
        "ok": True,
        "status": "CONSUMED",
        "idempotent_retry": False,
        "grant_id": grant_id,
        "host": host,
        "phase": phase,
        "target_sha": target_sha,
        "generation": state.get("generation"),
        "rollout_id": verdict["rollout_id"],
        "rollout_scope": actual_scope,
        "pins_sha256": verdict["pins_sha256"],
        "entered_at": now_str,
        "control_state_sha256": new_digest,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_km = sub.add_parser("kit-manifest", help="Generate external kit-manifest.json + .sha256 outside repo.")
    p_km.add_argument("--repo-root", required=True, type=Path)
    p_km.add_argument("--out", required=True, type=Path)

    p_vk = sub.add_parser("verify-kit", help="Verify installed kit files against external kit-manifest.json + .sha256.")
    p_vk.add_argument("--repo-root", required=True, type=Path)
    p_vk.add_argument("--manifest", required=True, type=Path)
    p_vk.add_argument("--expect-sha256", default=None)

    p_adm = sub.add_parser("admit", help="Create or refresh ADMITTED controller state + .sha256 (preserves in_flight, never clears REVOKED).")
    p_adm.add_argument("--control-state", required=True, type=Path)
    p_adm.add_argument("--pins-file", required=True, type=Path)
    p_adm.add_argument("--admit-host", action="append", required=True, choices=DOWNSTREAM_HOSTS)
    p_adm.add_argument("--approve-offline-handoff", action="append", default=[], choices=DOWNSTREAM_HOSTS)
    p_adm.add_argument("--expected-canary-run-dir", default=None)
    p_adm.add_argument("--repo-root", type=Path, default=None)

    p_radm = sub.add_parser("controller-readmit", help="Explicit operator recovery re-admitting a REVOKED controller after reconciling in_flight ops.")
    p_radm.add_argument("--control-state", required=True, type=Path)
    p_radm.add_argument("--pins-file", required=True, type=Path)
    p_radm.add_argument("--from-revoked-generation", required=True, type=int)
    p_radm.add_argument("--recovery-reason", required=True)
    p_radm.add_argument("--admit-host", action="append", required=True, choices=DOWNSTREAM_HOSTS)
    p_radm.add_argument("--approve-offline-handoff", action="append", default=[], choices=DOWNSTREAM_HOSTS)
    p_radm.add_argument("--expected-canary-run-dir", default=None)
    p_radm.add_argument("--repo-root", type=Path, default=None)

    p_apr = sub.add_parser("issue-approval", help="Issue controller-signed question-card approval receipt + .sha256.")
    p_apr.add_argument("--out", required=True, type=Path)
    p_apr.add_argument("--question-card-id", required=True)
    p_apr.add_argument("--issued-by", required=True)
    p_apr.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_apr.add_argument("--deploy-remote-url", required=True)
    p_apr.add_argument("--deploy-branch", required=True)
    p_apr.add_argument("--target-sha", required=True)
    p_apr.add_argument("--rollout-id", required=True)
    p_apr.add_argument("--pins-sha256", default=None)
    p_apr.add_argument("--action", default="promote", choices=("promote", "rollback"))
    p_apr.add_argument("--previous-deploy-sha", default=None)
    p_apr.add_argument("--renew-claim-id", default=None)
    p_apr.add_argument("--supersedes-approval-sha256", default=None)
    p_apr.add_argument("--accept-mutable-branch-race", action="store_true", default=False)
    p_apr.add_argument("--race-recovery-owner", default=None)
    p_apr.add_argument("--race-recovery-deadline-utc", default=None)
    p_apr.add_argument("--race-acceptance-reason", default=None)

    p_iub = sub.add_parser("inspect-updater-bundle", help="Host-common macOS Step 9b real bundle & updater-inert inspection.")
    p_iub.add_argument("--host", required=True, choices=MAC_HOSTS)
    p_iub.add_argument("--app-path", required=True, type=Path)
    p_iub.add_argument("--zip-path", required=True, type=Path)
    p_iub.add_argument("--paseo-home", required=True, type=Path)
    p_iub.add_argument("--run-dir", required=True)
    p_iub.add_argument("--log-file", required=True, type=Path)
    p_iub.add_argument("--out", required=True, type=Path)

    p_rs = sub.add_parser("record-smoke", help="mac-canary-only: assemble verified smoke-receipt.json from smoke.log and readiness.")
    p_rs.add_argument("--host", default=CANARY_HOST)
    p_rs.add_argument("--run-dir", required=True)
    p_rs.add_argument("--paseo-home", required=True)
    p_rs.add_argument("--readiness-after", required=True, type=Path)
    p_rs.add_argument("--smoke-log", required=True, type=Path)
    p_rs.add_argument("--pins-file", required=True, type=Path)
    p_rs.add_argument("--out", required=True, type=Path)

    p_roq = sub.add_parser("record-online-quit", help="mac-canary-only: assemble verified Step 9b online-quit-receipt.json.")
    p_roq.add_argument("--host", default=CANARY_HOST)
    p_roq.add_argument("--run-dir", required=True)
    p_roq.add_argument("--online-run-dir", required=True)
    p_roq.add_argument("--paseo-home", required=True)
    p_roq.add_argument("--pre-quit-capture", required=True, type=Path)
    p_roq.add_argument("--post-quit-readiness", required=True, type=Path)
    p_roq.add_argument("--updater-evidence", required=True, type=Path)
    p_roq.add_argument("--pins-file", required=True, type=Path)
    p_roq.add_argument("--out", required=True, type=Path)

    p_prod = sub.add_parser("produce", help="mac-canary-only: verify unbroken chain + fresh final observation and write PASS receipt.")
    p_prod.add_argument("--rollout-id", required=True)
    p_prod.add_argument("--run-dir", required=True)
    p_prod.add_argument("--pins-file", required=True, type=Path)
    p_prod.add_argument("--before-identity", required=True, type=Path)
    p_prod.add_argument("--readiness-after", required=True, type=Path)
    p_prod.add_argument("--after-identity", required=True, type=Path)
    p_prod.add_argument("--plugin-inventory", required=True, type=Path)
    p_prod.add_argument("--smoke-receipt", required=True, type=Path)
    p_prod.add_argument("--pre-quit-capture", required=True, type=Path)
    p_prod.add_argument("--post-quit-readiness", required=True, type=Path)
    p_prod.add_argument("--online-quit-receipt", required=True, type=Path)
    p_prod.add_argument("--out", required=True, type=Path)
    p_prod.add_argument("--host", default=CANARY_HOST)
    p_prod.add_argument("--server-id", default=CANARY_SERVER_ID)
    p_prod.add_argument("--max-evidence-age-hours", type=float, default=DEFAULT_MAX_EVIDENCE_AGE_HOURS)

    p_ver = sub.add_parser("verify", help="Fail-closed verification of kit manifest, fresh controller state, and mac canary receipt.")
    p_ver.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_ver.add_argument("--receipt", required=True, type=Path)
    p_ver.add_argument("--pins-file", required=True, type=Path)
    p_ver.add_argument("--control-state", required=True, type=Path)
    p_ver.add_argument("--kit-manifest", required=True, type=Path)
    p_ver.add_argument("--repo-root", type=Path, default=None)
    p_ver.add_argument("--max-age-hours", type=float, default=24.0)
    p_ver.add_argument("--control-max-age-minutes", type=float, default=DEFAULT_CONTROL_MAX_AGE_MINUTES)
    p_ver.add_argument("--require-offline-handoff", action="store_true")
    p_ver.add_argument("--expect-rollout-id", default=None)
    p_ver.add_argument("--expected-run-dir", default=None)

    p_vlin = sub.add_parser("verify-linux", help="Fail-closed linux-only admission verifier (Option 1: no mac canary required).")
    p_vlin.add_argument("--host", required=True, choices=LINUX_HOSTS)
    p_vlin.add_argument("--pins-file", required=True, type=Path)
    p_vlin.add_argument("--control-state", required=True, type=Path)
    p_vlin.add_argument("--kit-manifest", required=True, type=Path)
    p_vlin.add_argument("--repo-root", type=Path, default=None)
    p_vlin.add_argument("--control-max-age-minutes", type=float, default=DEFAULT_CONTROL_MAX_AGE_MINUTES)
    p_vlin.add_argument("--expect-rollout-id", default=None)

    p_rev = sub.add_parser("revoke", help="Atomically rewrite controller state to REVOKED + increment generation.")
    p_rev.add_argument("--control-state", required=True, type=Path)
    p_rev.add_argument("--host", required=True)
    p_rev.add_argument("--reason", required=True)
    p_rev.add_argument("--rollout-id", default=None)
    p_rev.add_argument("--expect-rollout-id", default=None)
    p_rev.add_argument("--expect-generation", type=int, default=None)

    p_cg = sub.add_parser("controller-grant", help="Authoritative controller check issuing a short-lived single-use grant.")
    p_cg.add_argument("--control-dir", required=True, type=Path)
    p_cg.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_cg.add_argument("--target-sha", required=True)
    p_cg.add_argument("--phase", required=True, choices=("pre-promote", "pre-activate"))
    p_cg.add_argument("--repo-root", type=Path, default=None)
    p_cg.add_argument("--ttl-seconds", type=int, default=120)
    p_cg.add_argument("--control-max-age-minutes", type=float, default=DEFAULT_CONTROL_MAX_AGE_MINUTES)
    p_cg.add_argument("--expect-pins-sha256", default=None)
    p_cg.add_argument("--expect-scope", default=None, choices=("linux-only", "full"))
    p_cg.add_argument("--out", type=Path, default=None)

    p_cc = sub.add_parser("controller-consume", help="Serialized atomic grant consumption & IN_FLIGHT transition immediately before mutation.")
    p_cc.add_argument("--control-dir", required=True, type=Path)
    p_cc.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_cc.add_argument("--grant-id", required=True)
    p_cc.add_argument("--target-sha", required=True)
    p_cc.add_argument("--phase", required=True, choices=("pre-promote", "pre-activate"))
    p_cc.add_argument("--repo-root", type=Path, default=None)
    p_cc.add_argument("--control-max-age-minutes", type=float, default=DEFAULT_CONTROL_MAX_AGE_MINUTES)
    p_cc.add_argument("--expect-pins-sha256", default=None)
    p_cc.add_argument("--expect-scope", default=None, choices=("linux-only", "full"))

    p_comp = sub.add_parser("controller-complete", help="Terminal reconciliation of an in_flight operation with observed outcome.")
    p_comp.add_argument("--control-dir", required=True, type=Path)
    p_comp.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_comp.add_argument("--grant-id", required=True)
    p_comp.add_argument("--phase", required=True, choices=("pre-promote", "pre-activate"))
    p_comp.add_argument("--outcome", required=True, choices=("succeeded", "failed"))
    p_comp.add_argument("--observed-revision", required=True)
    p_comp.add_argument("--reason", default=None)
    p_comp.add_argument("--rollout-id", default=None)
    p_comp.add_argument("--switch-resolution-id", default=None)
    p_comp.add_argument("--switch-resolution-sha256", default=None)
    p_comp.add_argument("--switch-question-card-id", default=None)
    p_comp.add_argument("--switch-decision-sha256", default=None)
    p_comp.add_argument("--switch-unit", default=None)
    p_comp.add_argument("--switch-observed-fence-state", default=None, choices=sorted(AMBIGUOUS_SWITCH_FENCE_STATES))
    p_comp.add_argument("--switch-disposition", default=None, choices=sorted(SWITCH_EXIT_RESOLUTION_DISPOSITIONS))
    p_comp.add_argument("--switch-approved-revision", default=None)
    p_comp.add_argument("--switch-live-revision", default=None)
    p_comp.add_argument("--settled-switch-unit", default=None)
    p_comp.add_argument("--settled-fence-state", default=None)
    p_comp.add_argument("--settled-load-state", default=None)
    p_comp.add_argument("--settled-active-state", default=None)
    p_comp.add_argument("--settled-sub-state", default=None)
    p_comp.add_argument("--settled-invocation-id", default=None)
    p_comp.add_argument("--settled-cgroup-status", default=None, choices=("absent", "unpopulated"))
    p_comp.add_argument("--settled-fence-rc", default=None, type=int)

    p_lc = sub.add_parser(
        "controller-lookup-completion",
        help="Read-only lookup of a committed controller completion record (ignores approval expiry/revocation).",
    )
    p_lc.add_argument("--control-dir", required=True, type=Path)
    p_lc.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_lc.add_argument("--rollout-id", required=True)
    p_lc.add_argument("--phase", required=True, choices=("pre-promote", "pre-activate"))
    p_lc.add_argument("--grant-id", required=True)
    p_lc.add_argument("--switch-resolution-id", default=None)
    p_lc.add_argument("--switch-resolution-sha256", default=None)
    p_lc.add_argument("--switch-question-card-id", default=None)
    p_lc.add_argument("--switch-decision-sha256", default=None)
    p_lc.add_argument("--switch-unit", default=None)
    p_lc.add_argument("--switch-observed-fence-state", default=None, choices=sorted(AMBIGUOUS_SWITCH_FENCE_STATES))
    p_lc.add_argument("--switch-disposition", default=None, choices=sorted(SWITCH_EXIT_RESOLUTION_DISPOSITIONS))
    p_lc.add_argument("--switch-approved-revision", default=None)

    p_cr = sub.add_parser("controller-revoke", help="Synchronously revoke the single authoritative controller directory.")
    p_cr.add_argument("--control-dir", required=True, type=Path)
    p_cr.add_argument("--host", required=True)
    p_cr.add_argument("--reason", required=True)
    p_cr.add_argument("--rollout-id", default=None)
    p_cr.add_argument("--expect-rollout-id", default=None)
    p_cr.add_argument("--expect-generation", type=int, default=None)

    p_idcs = sub.add_parser(
        "install-detached-control-state",
        help="Validate and install a detached two-file control_state.json snapshot under destination .control.lock.",
    )
    p_idcs.add_argument("--source", required=True, type=Path)
    p_idcs.add_argument("--dest", required=True, type=Path)
    p_idcs.add_argument("--expect-rollout-id", default=None)
    p_idcs.add_argument("--allow-older-generation", action="store_true")
    p_idcs.add_argument(
        "--recover-legacy-revoke-intent",
        action="store_true",
        help="Recover a validated legacy R24 op='revoke' write-intent marker over a corrupt baseline using a fresh snapshot.",
    )

    p_isa = sub.add_parser(
        "controller-ingest-switch-approval",
        help="Authenticate an SSH-signed Paseo question-card event and store its derived approval decision.",
    )
    p_isa.add_argument("--control-dir", required=True, type=Path)
    p_isa.add_argument("--event-file", required=True, type=Path)
    p_isa.add_argument("--sig-file", default=None, type=Path)
    p_isa.add_argument("--max-age-minutes", type=float, default=DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES)

    p_esa = sub.add_parser(
        "controller-export-switch-approval",
        help="Read an answered Paseo question card from paseo.db (read-only) and emit a signable event JSON.",
    )
    p_esa.add_argument("--paseo-home", required=True, type=Path)
    p_esa.add_argument("--agent-id", required=True)
    p_esa.add_argument("--question-card-id", required=True)
    p_esa.add_argument("--out", required=True, type=Path)
    p_esa.add_argument("--attest-selected-option", default=None)
    p_esa.add_argument("--claude-config-dir", default=None, type=Path)

    p_rsa = sub.add_parser(
        "controller-revoke-switch-approval",
        help="Write an atomic revocation tombstone blocking a switch-exit approval decision.",
    )
    p_rsa.add_argument("--control-dir", required=True, type=Path)
    p_rsa.add_argument("--question-card-id", required=True)
    p_rsa.add_argument("--reason", required=True)

    p_asr = sub.add_parser(
        "controller-authorize-switch-resolution",
        help="Verify live djbclark question-card decision, issue resolution receipt (+ .sha256), and register on controller.",
    )
    p_asr.add_argument("--control-dir", required=True, type=Path)
    p_asr.add_argument("--out", required=True, type=Path)
    p_asr.add_argument("--intent-file", required=True, type=Path)
    p_asr.add_argument("--question-card-id", required=True)
    p_asr.add_argument("--issued-by", required=True)
    p_asr.add_argument("--observed-fence-state", required=True, choices=sorted(AMBIGUOUS_SWITCH_FENCE_STATES))
    p_asr.add_argument("--resolution-disposition", required=True, choices=sorted(SWITCH_EXIT_RESOLUTION_DISPOSITIONS))
    p_asr.add_argument("--observed-revision", required=True)
    p_asr.add_argument("--resolution-summary", required=True)
    p_asr.add_argument("--journal-checked", action="store_true")
    p_asr.add_argument("--process-tree-checked", action="store_true")
    p_asr.add_argument("--max-age-minutes", type=float, default=DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES)

    p_vsr = sub.add_parser(
        "controller-verify-switch-resolution",
        help="Re-verify registered switch-exit resolution and live djbclark approval decision on controller.",
    )
    p_vsr.add_argument("--control-dir", required=True, type=Path)
    p_vsr.add_argument("--resolution-id", required=True)
    p_vsr.add_argument("--resolution-sha256", default=None)
    p_vsr.add_argument("--question-card-id", required=True)
    p_vsr.add_argument("--decision-sha256", required=True)
    p_vsr.add_argument("--host", required=True, choices=tuple(HOST_EXPECTED_SERVER_ID.keys()))
    p_vsr.add_argument("--rollout-id", required=True)
    p_vsr.add_argument("--grant-id", required=True)
    p_vsr.add_argument("--switch-unit", required=True)
    p_vsr.add_argument("--observed-fence-state", required=True, choices=sorted(AMBIGUOUS_SWITCH_FENCE_STATES))
    p_vsr.add_argument("--resolution-disposition", required=True, choices=sorted(SWITCH_EXIT_RESOLUTION_DISPOSITIONS))
    p_vsr.add_argument("--observed-revision", required=True)
    p_vsr.add_argument("--max-age-minutes", type=float, default=DEFAULT_SWITCH_RESOLUTION_MAX_AGE_MINUTES)

    p_rbc = sub.add_parser("controller-rollback-claim", help="Revoke admission and acquire exclusive fenced rollback_owner claim after in_flight drains.")
    p_rbc.add_argument("--control-dir", required=True, type=Path)
    p_rbc.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_rbc.add_argument("--rollout-id", required=True)
    p_rbc.add_argument("--approval-sha256", required=True)
    p_rbc.add_argument("--reason", required=True)
    p_rbc.add_argument("--resume-claim-id", default=None)
    p_rbc.add_argument("--request-id", default=None)
    p_rbc.add_argument("--supersedes-approval-sha256", default=None)
    p_rbc.add_argument("--handoff-approval-sha256", default=None)
    p_rbc.add_argument("--handoff-receipt-sha256", default=None)
    p_rbc.add_argument("--phase", default="full", choices=("full", "revert", "activate"))
    p_rbc.add_argument("--attempt-id", default=None)
    p_rbc.add_argument("--supersede-attempt-id", default=None)

    p_rba = sub.add_parser("controller-rollback-attempt-end", help="End a fenced rollback attempt while retaining rollback_owner.")
    p_rba.add_argument("--control-dir", required=True, type=Path)
    p_rba.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_rba.add_argument("--claim-id", required=True)
    p_rba.add_argument("--attempt-id", required=True)
    p_rba.add_argument("--outcome", required=True, choices=("handed_off", "failed", "aborted"))
    p_rba.add_argument("--reason", default=None)
    p_rba.add_argument("--handoff-receipt-sha256", default=None)
    p_rba.add_argument("--replace-handoff-receipt-sha256", default=None)
    p_rba.add_argument("--fence-seq", type=int, default=None)

    p_rbs = sub.add_parser("controller-rollback-status", help="Read-only inspection of rollback claim status.")
    p_rbs.add_argument("--control-dir", required=True, type=Path)
    p_rbs.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_rbs.add_argument("--claim-id", required=True)
    p_rbs.add_argument("--attempt-id", default=None)
    p_rbs.add_argument("--fence-seq", type=int, default=None)
    p_rbs.add_argument("--outcome", default="succeeded", choices=("succeeded", "aborted"))
    p_rbs.add_argument("--observed-revision", default=None)

    p_rbr = sub.add_parser("controller-rollback-release", help="Release an active rollback_owner claim with terminal outcome.")
    p_rbr.add_argument("--control-dir", required=True, type=Path)
    p_rbr.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_rbr.add_argument("--claim-id", required=True)
    p_rbr.add_argument("--attempt-id", required=True)
    p_rbr.add_argument("--fence-seq", required=True, type=int)
    p_rbr.add_argument("--outcome", required=True, choices=("succeeded", "aborted"))
    p_rbr.add_argument("--observed-revision", required=True)
    p_rbr.add_argument("--reason", default=None)

    p_rbo = sub.add_parser("controller-rollback-abort-owner", help="Explicit owner-only abort when no attempt is active.")
    p_rbo.add_argument("--control-dir", required=True, type=Path)
    p_rbo.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_rbo.add_argument("--claim-id", required=True)
    p_rbo.add_argument("--expected-fence-seq", required=True, type=int)
    p_rbo.add_argument("--reason", required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "kit-manifest":
            result = build_kit_manifest(repo_root=args.repo_root, out_path=args.out)
        elif args.cmd == "verify-kit":
            result = verify_kit_manifest(
                repo_root=args.repo_root,
                manifest_path=args.manifest,
                expect_sha256=args.expect_sha256,
            )
        elif args.cmd == "admit":
            result = write_control_state(
                control_state_path=args.control_state,
                pins_file=args.pins_file,
                admitted_hosts=args.admit_host,
                offline_handoff_approved_hosts=args.approve_offline_handoff,
                expected_canary_run_dir=args.expected_canary_run_dir,
                repo_root=args.repo_root,
            )
        elif args.cmd == "controller-readmit":
            result = readmit_control_state(
                control_state_path=args.control_state,
                pins_file=args.pins_file,
                from_revoked_generation=args.from_revoked_generation,
                recovery_reason=args.recovery_reason,
                admitted_hosts=args.admit_host,
                offline_handoff_approved_hosts=args.approve_offline_handoff,
                expected_canary_run_dir=args.expected_canary_run_dir,
                repo_root=args.repo_root,
            )
        elif args.cmd == "issue-approval":
            result = issue_approval_receipt(
                out_path=args.out,
                question_card_id=args.question_card_id,
                issued_by=args.issued_by,
                host=args.host,
                deploy_remote_url=args.deploy_remote_url,
                deploy_branch=args.deploy_branch,
                target_sha=args.target_sha,
                rollout_id=args.rollout_id,
                pins_sha256=args.pins_sha256,
                action=args.action,
                previous_deploy_sha=args.previous_deploy_sha,
                renew_claim_id=args.renew_claim_id,
                supersedes_approval_sha256=args.supersedes_approval_sha256,
                accept_mutable_branch_race=args.accept_mutable_branch_race,
                race_recovery_owner=args.race_recovery_owner,
                race_recovery_deadline_utc=args.race_recovery_deadline_utc,
                race_acceptance_reason=args.race_acceptance_reason,
            )
        elif args.cmd == "inspect-updater-bundle":
            result = inspect_updater_bundle(
                host=args.host,
                app_path=args.app_path,
                zip_path=args.zip_path,
                paseo_home=args.paseo_home,
                run_dir=args.run_dir,
                log_file=args.log_file,
                out_path=args.out,
            )
        elif args.cmd == "record-smoke":
            result = record_smoke_receipt(
                host=args.host,
                run_dir=args.run_dir,
                paseo_home=args.paseo_home,
                readiness_after=args.readiness_after,
                smoke_log=args.smoke_log,
                pins_file=args.pins_file,
                out_path=args.out,
            )
        elif args.cmd == "record-online-quit":
            result = record_online_quit_receipt(
                host=args.host,
                run_dir=args.run_dir,
                online_run_dir=args.online_run_dir,
                paseo_home=args.paseo_home,
                pre_quit_capture=args.pre_quit_capture,
                post_quit_readiness=args.post_quit_readiness,
                updater_evidence=args.updater_evidence,
                pins_file=args.pins_file,
                out_path=args.out,
            )
        elif args.cmd == "produce":
            result = produce_receipt(
                rollout_id=args.rollout_id,
                run_dir=args.run_dir,
                pins_file=args.pins_file,
                before_identity=args.before_identity,
                readiness_after=args.readiness_after,
                after_identity=args.after_identity,
                plugin_inventory=args.plugin_inventory,
                smoke_receipt=args.smoke_receipt,
                pre_quit_capture=args.pre_quit_capture,
                post_quit_readiness=args.post_quit_readiness,
                online_quit_receipt=args.online_quit_receipt,
                out_path=args.out,
                host=args.host,
                server_id=args.server_id,
                max_evidence_age_hours=args.max_evidence_age_hours,
            )
        elif args.cmd == "verify":
            result = verify_downstream_admission(
                host=args.host,
                receipt_path=args.receipt,
                pins_file=args.pins_file,
                control_state_path=args.control_state,
                kit_manifest_path=args.kit_manifest,
                repo_root=args.repo_root,
                max_age_hours=args.max_age_hours,
                control_max_age_minutes=args.control_max_age_minutes,
                require_offline_handoff=args.require_offline_handoff,
                expect_rollout_id=args.expect_rollout_id,
                expected_run_dir=args.expected_run_dir,
            )
        elif args.cmd == "verify-linux":
            result = verify_linux_admission(
                host=args.host,
                pins_file=args.pins_file,
                control_state_path=args.control_state,
                kit_manifest_path=args.kit_manifest,
                repo_root=args.repo_root,
                control_max_age_minutes=args.control_max_age_minutes,
                expect_rollout_id=args.expect_rollout_id,
            )
        elif args.cmd == "revoke":
            result = revoke_admission(
                control_state_path=args.control_state,
                host=args.host,
                reason=args.reason,
                rollout_id=args.rollout_id,
                expect_rollout_id=args.expect_rollout_id,
                expect_generation=args.expect_generation,
            )
        elif args.cmd == "controller-grant":
            result = issue_controller_grant(
                control_dir=args.control_dir,
                host=args.host,
                target_sha=args.target_sha,
                phase=args.phase,
                repo_root=args.repo_root,
                ttl_seconds=args.ttl_seconds,
                control_max_age_minutes=args.control_max_age_minutes,
                expect_pins_sha256=args.expect_pins_sha256,
                expect_scope=args.expect_scope,
                out_path=args.out,
            )
        elif args.cmd == "controller-consume":
            result = consume_controller_grant(
                control_dir=args.control_dir,
                host=args.host,
                grant_id=args.grant_id,
                target_sha=args.target_sha,
                phase=args.phase,
                repo_root=args.repo_root,
                control_max_age_minutes=args.control_max_age_minutes,
                expect_pins_sha256=args.expect_pins_sha256,
                expect_scope=args.expect_scope,
            )
        elif args.cmd == "controller-complete":
            result = complete_controller_operation(
                control_dir=args.control_dir,
                host=args.host,
                grant_id=args.grant_id,
                phase=args.phase,
                outcome=args.outcome,
                observed_revision=args.observed_revision,
                reason=args.reason,
                rollout_id=args.rollout_id,
                switch_resolution_id=args.switch_resolution_id,
                switch_resolution_sha256=args.switch_resolution_sha256,
                switch_question_card_id=args.switch_question_card_id,
                switch_decision_sha256=args.switch_decision_sha256,
                switch_unit=args.switch_unit,
                switch_observed_fence_state=args.switch_observed_fence_state,
                switch_disposition=args.switch_disposition,
                switch_approved_revision=args.switch_approved_revision,
                switch_live_revision=args.switch_live_revision,
                settled_switch_unit=args.settled_switch_unit,
                settled_fence_state=args.settled_fence_state,
                settled_load_state=args.settled_load_state,
                settled_active_state=args.settled_active_state,
                settled_sub_state=args.settled_sub_state,
                settled_invocation_id=args.settled_invocation_id,
                settled_cgroup_status=args.settled_cgroup_status,
                settled_fence_rc=args.settled_fence_rc,
            )
        elif args.cmd == "controller-lookup-completion":
            result = lookup_controller_completion(
                control_dir=args.control_dir,
                host=args.host,
                rollout_id=args.rollout_id,
                phase=args.phase,
                grant_id=args.grant_id,
                switch_resolution_id=args.switch_resolution_id,
                switch_resolution_sha256=args.switch_resolution_sha256,
                switch_question_card_id=args.switch_question_card_id,
                switch_decision_sha256=args.switch_decision_sha256,
                switch_unit=args.switch_unit,
                switch_observed_fence_state=args.switch_observed_fence_state,
                switch_disposition=args.switch_disposition,
                switch_approved_revision=args.switch_approved_revision,
            )
        elif args.cmd == "controller-revoke":
            result = revoke_admission(
                control_state_path=args.control_dir / "control_state.json",
                host=args.host,
                reason=args.reason,
                rollout_id=args.rollout_id,
                expect_rollout_id=args.expect_rollout_id,
                expect_generation=args.expect_generation,
            )
        elif args.cmd == "install-detached-control-state":
            result = install_detached_control_state_snapshot(
                source_path=args.source,
                dest_path=args.dest,
                expect_rollout_id=args.expect_rollout_id,
                allow_older_generation=bool(args.allow_older_generation),
                recover_legacy_revoke_intent=bool(args.recover_legacy_revoke_intent),
            )
        elif args.cmd == "controller-ingest-switch-approval":
            result = ingest_switch_approval_event(
                control_dir=args.control_dir,
                event_file=args.event_file,
                sig_file=args.sig_file,
                max_age_minutes=args.max_age_minutes,
            )
        elif args.cmd == "controller-export-switch-approval":
            result = export_switch_approval_event(
                paseo_home=args.paseo_home,
                agent_id=args.agent_id,
                question_card_id=args.question_card_id,
                out_path=args.out,
                attest_selected_option=args.attest_selected_option,
                claude_config_dir=args.claude_config_dir,
            )
        elif args.cmd == "controller-revoke-switch-approval":
            result = revoke_switch_approval(
                control_dir=args.control_dir,
                question_card_id=args.question_card_id,
                reason=args.reason,
            )
        elif args.cmd == "controller-authorize-switch-resolution":
            result = authorize_switch_exit_resolution(
                control_dir=args.control_dir,
                out_path=args.out,
                intent_path=args.intent_file,
                question_card_id=args.question_card_id,
                issued_by=args.issued_by,
                observed_fence_state=args.observed_fence_state,
                disposition=args.resolution_disposition,
                observed_revision=args.observed_revision,
                summary=args.resolution_summary,
                journal_checked=bool(args.journal_checked),
                process_tree_checked=bool(args.process_tree_checked),
                max_age_minutes=args.max_age_minutes,
            )
        elif args.cmd == "controller-verify-switch-resolution":
            result = verify_switch_exit_resolution(
                control_dir=args.control_dir,
                resolution_id=args.resolution_id,
                resolution_sha256=args.resolution_sha256,
                question_card_id=args.question_card_id,
                decision_sha256=args.decision_sha256,
                host=args.host,
                rollout_id=args.rollout_id,
                grant_id=args.grant_id,
                switch_unit=args.switch_unit,
                observed_fence_state=args.observed_fence_state,
                disposition=args.resolution_disposition,
                observed_revision=args.observed_revision,
                max_age_minutes=args.max_age_minutes,
            )
        elif args.cmd == "controller-rollback-claim":
            result = claim_controller_rollback(
                control_dir=args.control_dir,
                host=args.host,
                rollout_id=args.rollout_id,
                approval_sha256=args.approval_sha256,
                reason=args.reason,
                resume_claim_id=args.resume_claim_id,
                request_id=args.request_id,
                supersedes_approval_sha256=args.supersedes_approval_sha256,
                handoff_approval_sha256=args.handoff_approval_sha256,
                handoff_receipt_sha256=args.handoff_receipt_sha256,
                phase=args.phase,
                attempt_id=args.attempt_id,
                supersede_attempt_id=args.supersede_attempt_id,
            )
        elif args.cmd == "controller-rollback-attempt-end":
            result = end_controller_rollback_attempt(
                control_dir=args.control_dir,
                host=args.host,
                claim_id=args.claim_id,
                attempt_id=args.attempt_id,
                outcome=args.outcome,
                reason=args.reason,
                handoff_receipt_sha256=args.handoff_receipt_sha256,
                replace_handoff_receipt_sha256=args.replace_handoff_receipt_sha256,
                fence_seq=args.fence_seq,
            )
        elif args.cmd == "controller-rollback-status":
            result = inspect_controller_rollback_status(
                control_dir=args.control_dir,
                host=args.host,
                claim_id=args.claim_id,
                attempt_id=args.attempt_id,
                fence_seq=args.fence_seq,
                outcome=args.outcome,
                observed_revision=args.observed_revision,
            )
        elif args.cmd == "controller-rollback-release":
            result = release_controller_rollback(
                control_dir=args.control_dir,
                host=args.host,
                claim_id=args.claim_id,
                attempt_id=args.attempt_id,
                fence_seq=args.fence_seq,
                outcome=args.outcome,
                observed_revision=args.observed_revision,
                reason=args.reason,
            )
        elif args.cmd == "controller-rollback-abort-owner":
            result = abort_controller_rollback_owner(
                control_dir=args.control_dir,
                host=args.host,
                claim_id=args.claim_id,
                expected_fence_seq=args.expected_fence_seq,
                reason=args.reason,
            )
        else:
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except DefinitivePreCommitRefusal as exc:
        print(
            json.dumps({
                "ok": False,
                "status": "REFUSED",
                "definitive_refusal": True,
                "committed": False,
                "error": str(exc),
            }),
            file=sys.stderr,
        )
        return 1
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
