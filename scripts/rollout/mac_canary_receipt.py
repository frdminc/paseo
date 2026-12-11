#!/usr/bin/env python3
"""Produce, verify, and revoke the mac (srv_Tx7RCZhoP1fs) canary PASS receipt,
external kit manifest, and mandatory controller admission state.

Design invariants:
- External kit manifest (`kit-manifest.json` + mandatory `.sha256`) lives outside
  the repository so no hashed input ever embeds its own digest.
- Downstream admission requires BOTH a fresh external controller state file
  (`control_state.json` + mandatory `.sha256`) AND the verified mac canary receipt
  (`mac-canary-pass.json` + mandatory `.sha256`). An absent or stale controller
  file fails closed.
- Revocation rewrites `control_state.json` (`status: "REVOKED"`, `revoked: true`)
  and its `.sha256` atomically, blocking all forward downstream mutations while
  leaving separately authorized rollback commands runnable.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Any

SCHEMA = 1
CANARY_HOST = "mac"
CANARY_SERVER_ID = "srv_Tx7RCZhoP1fs"
DOWNSTREAM_HOSTS = ("bigmac", "vps-hub", "dann")
MAX_FUTURE_SKEW_SECONDS = 300
DEFAULT_CONTROL_MAX_AGE_MINUTES = 15.0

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
    "kit_manifest_sha256",
)
SHA256_PIN_KEYS = ("macos_zip_sha256", "macos_asar_sha256", "kit_manifest_sha256")
HEX40_PIN_KEYS = ("source_sha", "tree_sha", "macos_cdhash")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40,64}$")
SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")

EVIDENCE_KEYS = (
    "readiness",
    "smoke",
    "identity",
    "online_quit",
    "post_quit_readiness",
    "plugins",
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


def _parse_semver(value: Any) -> tuple[int, int, int] | None:
    if not isinstance(value, str):
        return None
    m = SEMVER_RE.match(value.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_regular_bytes(path: Path, label: str) -> bytes:
    if not path.exists():
        raise ValueError(f"{label} does not exist: {path}")
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink: {path}")
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} must be a regular file: {path}")
    return path.read_bytes()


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


def _kit_file_map(repo_root: Path) -> dict[str, str]:
    root = repo_root.resolve()
    files: dict[str, str] = {}

    hook = root / ".ade" / "rollout.toml"
    files[".ade/rollout.toml"] = _sha256_bytes(_read_regular_bytes(hook, ".ade/rollout.toml"))

    docs_dir = root / "docs" / "rollout"
    if not docs_dir.is_dir():
        raise ValueError(f"docs/rollout directory missing under {root}")
    for path in sorted(docs_dir.glob("*.md")):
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
    mismatched = [
        rel for rel in sorted(expected_files) if actual_files[rel] != expected_files[rel]
    ]
    if mismatched:
        raise ValueError(f"kit file digest mismatch for: {mismatched}")
    return {
        "ok": True,
        "kit_manifest_sha256": digest,
        "file_count": len(actual_files),
    }


def load_pins(pins_file: Path) -> tuple[dict[str, Any], str]:
    pins, digest = _read_regular_json(pins_file, "pins file")
    for key in PIN_KEYS:
        val = pins.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"pins file missing non-empty string key {key!r}")
        if key in SHA256_PIN_KEYS and not SHA256_RE.match(val):
            raise ValueError(f"pins file key {key!r} must be a 64-char lowercase hex SHA-256")
        if key in HEX40_PIN_KEYS and not HEX40_RE.match(val):
            raise ValueError(f"pins file key {key!r} must be a 40..64-char lowercase hex digest")
    return pins, digest


def _check_supervisor_obj(obj: Any, label: str, *, require_worker: bool = False) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValueError(f"{label} must be an object")
    pid = obj.get("pid")
    start_time = obj.get("start_time")
    if type(pid) is not int or pid <= 1:
        raise ValueError(f"{label}.pid must be an int > 1")
    if type(start_time) is not int or start_time <= 0:
        raise ValueError(f"{label}.start_time must be an int > 0")
    if require_worker:
        wpid = obj.get("worker_pid")
        if type(wpid) is not int or wpid <= 1:
            raise ValueError(f"{label}.worker_pid must be an int > 1")
    return obj


def _validate_readiness(path: Path, *, allow_unchanged: bool = False) -> tuple[dict[str, Any], str]:
    data, digest = _read_regular_json(path, "readiness evidence")
    if data.get("ok") is not True:
        raise ValueError(f"readiness evidence ok is not True: {data.get('ok')!r}")
    if data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError(f"readiness evidence server_id {data.get('server_id')!r} != {CANARY_SERVER_ID!r}")
    if data.get("restarts") != 0:
        raise ValueError(f"readiness evidence restarts must be 0, got {data.get('restarts')!r}")
    before = _check_supervisor_obj(data.get("before_supervisor"), "readiness.before_supervisor")
    after = _check_supervisor_obj(data.get("after_supervisor"), "readiness.after_supervisor", require_worker=True)
    if allow_unchanged and data.get("supervisor_unchanged") is True:
        if after["pid"] != before["pid"] or after["start_time"] != before["start_time"]:
            raise ValueError("supervisor_unchanged readiness disagrees between before_supervisor and after_supervisor")
    else:
        if after["pid"] == before["pid"]:
            raise ValueError("readiness evidence did not observe a new supervisor PID")
    return data, digest


def _validate_identity(path: Path) -> tuple[dict[str, Any], str]:
    data, digest = _read_regular_json(path, "identity evidence")
    if data.get("ok") is not True or data.get("match") is not True:
        raise ValueError("identity evidence must report ok=True and match=True")
    if data.get("differences") != []:
        raise ValueError(f"identity evidence reports differences: {data.get('differences')!r}")
    if data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError(f"identity evidence server_id {data.get('server_id')!r} != {CANARY_SERVER_ID!r}")
    return data, digest


def _validate_smoke(path: Path, *, expected_run_dir: str, pins: dict[str, Any]) -> tuple[dict[str, Any], str]:
    data, digest = _read_regular_json(path, "smoke receipt")
    if data.get("ok") is not True:
        raise ValueError("smoke receipt ok must be True")
    if data.get("host") != CANARY_HOST:
        raise ValueError(f"smoke receipt host {data.get('host')!r} != {CANARY_HOST!r}")
    if data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError(f"smoke receipt server_id {data.get('server_id')!r} != {CANARY_SERVER_ID!r}")
    if data.get("run_dir") != expected_run_dir:
        raise ValueError(f"smoke receipt run_dir {data.get('run_dir')!r} != {expected_run_dir!r}")
    if data.get("version") != pins["new_version"]:
        raise ValueError(f"smoke receipt version {data.get('version')!r} != {pins['new_version']!r}")
    if data.get("fork_build") != pins["new_fork_build"]:
        raise ValueError(f"smoke receipt fork_build {data.get('fork_build')!r} != {pins['new_fork_build']!r}")
    if data.get("cdhash") != pins["macos_cdhash"]:
        raise ValueError(f"smoke receipt cdhash {data.get('cdhash')!r} != {pins['macos_cdhash']!r}")
    if data.get("asar_sha256") != pins["macos_asar_sha256"]:
        raise ValueError(f"smoke receipt asar_sha256 {data.get('asar_sha256')!r} != {pins['macos_asar_sha256']!r}")
    return data, digest


def _is_nested_under(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _validate_online_quit(
    receipt_path: Path,
    post_quit_readiness_path: Path,
    *,
    expected_run_dir: str,
    pins: dict[str, Any],
) -> tuple[dict[str, Any], str, str]:
    pqr_data, pqr_digest = _validate_readiness(post_quit_readiness_path, allow_unchanged=True)
    data, digest = _read_regular_json(receipt_path, "online-quit receipt")
    if data.get("ok") is not True:
        raise ValueError("online-quit receipt ok must be True")
    if data.get("updater_inert") is not True:
        raise ValueError("online-quit receipt updater_inert must be True")
    if data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError(f"online-quit receipt server_id {data.get('server_id')!r} != {CANARY_SERVER_ID!r}")
    if data.get("cdhash") != pins["macos_cdhash"]:
        raise ValueError(f"online-quit receipt cdhash {data.get('cdhash')!r} != {pins['macos_cdhash']!r}")
    if data.get("asar_sha256") != pins["macos_asar_sha256"]:
        raise ValueError(f"online-quit receipt asar_sha256 {data.get('asar_sha256')!r} != {pins['macos_asar_sha256']!r}")
    online_run_dir = data.get("online_run_dir")
    if not isinstance(online_run_dir, str) or not online_run_dir.strip():
        raise ValueError("online-quit receipt missing non-empty online_run_dir")
    if online_run_dir == expected_run_dir or _is_nested_under(Path(online_run_dir), Path(expected_run_dir)):
        raise ValueError("online-quit online_run_dir must be a distinct sibling, not equal to or nested under run_dir")
    if data.get("post_quit_readiness_sha256") != pqr_digest:
        raise ValueError(
            "online-quit receipt post_quit_readiness_sha256 does not match --post-quit-readiness file"
        )
    if pqr_data.get("server_id") != data.get("server_id"):
        raise ValueError("post-quit readiness server_id disagrees with online-quit receipt")
    return data, digest, pqr_digest


def _validate_plugins(path: Path) -> tuple[dict[str, Any], str]:
    data, digest = _read_regular_json(path, "plugin inventory receipt")
    if data.get("ok") is not True or data.get("status") != "PASS":
        raise ValueError("plugin inventory receipt must report ok=True and status='PASS'")
    if data.get("host") != CANARY_HOST:
        raise ValueError(f"plugin inventory host {data.get('host')!r} != {CANARY_HOST!r}")
    if data.get("server_id") != CANARY_SERVER_ID:
        raise ValueError(f"plugin inventory server_id {data.get('server_id')!r} != {CANARY_SERVER_ID!r}")
    plugins = data.get("plugins")
    if not isinstance(plugins, list) or not plugins:
        raise ValueError("plugin inventory missing non-empty plugins list")
    vitals = next((p for p in plugins if isinstance(p, dict) and p.get("id") == "vitals"), None)
    if vitals is None:
        raise ValueError("plugin inventory missing required mac plugin 'vitals'")
    if vitals.get("outcome") != "current":
        raise ValueError(f"plugin inventory vitals outcome is {vitals.get('outcome')!r}, expected 'current'")
    ver = _parse_semver(vitals.get("version"))
    if ver is None or ver < (1, 3, 1):
        raise ValueError(f"plugin inventory vitals authoritative version {vitals.get('version')!r} < 1.3.1")
    return data, digest


def produce_receipt(
    *,
    rollout_id: str,
    run_dir: str,
    pins_file: Path,
    readiness_after: Path,
    smoke_receipt: Path,
    identity_compare: Path,
    online_quit_receipt: Path,
    post_quit_readiness: Path,
    plugin_inventory: Path,
    out_path: Path,
    host: str = CANARY_HOST,
    server_id: str = CANARY_SERVER_ID,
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

    pins, pins_sha = load_pins(pins_file)
    if pins["rollout_id"] != rollout_id:
        raise ValueError(f"rollout_id {rollout_id!r} disagrees with pins file rollout_id {pins['rollout_id']!r}")

    r_data, r_sha = _validate_readiness(readiness_after, allow_unchanged=False)
    _, s_sha = _validate_smoke(smoke_receipt, expected_run_dir=run_dir, pins=pins)
    _, i_sha = _validate_identity(identity_compare)
    oq_data, oq_sha, pqr_sha = _validate_online_quit(
        online_quit_receipt, post_quit_readiness, expected_run_dir=run_dir, pins=pins
    )
    _, p_sha = _validate_plugins(plugin_inventory)

    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "status": "PASS",
        "rollout_id": rollout_id,
        "run_dir": run_dir,
        "online_run_dir": oq_data["online_run_dir"],
        "host": CANARY_HOST,
        "server_id": CANARY_SERVER_ID,
        "activation_supervisor_pid": r_data["after_supervisor"]["pid"],
        "produced_at": _format_utc(now or _utc_now()),
        "pins_sha256": pins_sha,
        **{key: pins[key] for key in PIN_KEYS},
        "evidence": {
            "readiness": {"status": "PASS", "sha256": r_sha, "file": readiness_after.name},
            "smoke": {"status": "PASS", "sha256": s_sha, "file": smoke_receipt.name},
            "identity": {"status": "PASS", "sha256": i_sha, "file": identity_compare.name},
            "online_quit": {"status": "PASS", "sha256": oq_sha, "file": online_quit_receipt.name},
            "post_quit_readiness": {"status": "PASS", "sha256": pqr_sha, "file": post_quit_readiness.name},
            "plugins": {"status": "PASS", "sha256": p_sha, "file": plugin_inventory.name},
        },
    }
    _write_json_with_sidecar(out_path, receipt)
    return receipt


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
) -> dict[str, Any]:
    if max_age_minutes <= 0:
        raise ValueError("control_max_age_minutes must be > 0")
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"downstream host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")

    state, digest = _read_regular_json(control_state_path, "controller state")
    _verify_mandatory_sidecar(control_state_path, digest, "controller state")

    if state.get("schema") != SCHEMA:
        raise ValueError(f"unsupported controller state schema: {state.get('schema')!r}")

    updated_at = _parse_utc(state.get("updated_at"), "controller updated_at")
    current = (now or _utc_now()).astimezone(dt.timezone.utc)
    age_seconds = (current - updated_at).total_seconds()
    if age_seconds < -MAX_FUTURE_SKEW_SECONDS:
        raise ValueError(f"controller state timestamp is in the future: {state.get('updated_at')!r}")
    if age_seconds > max_age_minutes * 60.0:
        raise ValueError(
            f"controller state is stale: age {age_seconds / 60.0:.2f}m exceeds {max_age_minutes:g}m"
        )

    if state.get("revoked") is True or state.get("status") != "ADMITTED":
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
    if not isinstance(admitted, list) or host not in admitted:
        raise ValueError(f"host {host!r} is not in controller admitted_hosts {admitted!r}")
    if require_offline_handoff:
        handoff = state.get("offline_handoff_approved_hosts")
        if not isinstance(handoff, list) or host not in handoff:
            raise ValueError(f"host {host!r} is not in controller offline_handoff_approved_hosts {handoff!r}")

    return {
        "control_state_sha256": digest,
        "control_age_seconds": round(max(0.0, age_seconds), 2),
        "admitted_hosts": admitted,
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
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if max_age_hours <= 0:
        raise ValueError("max_age_hours must be > 0")

    pins, pins_sha = load_pins(pins_file)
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

    rollout_id = receipt.get("rollout_id")
    if expect_rollout_id is not None and rollout_id != expect_rollout_id:
        raise ValueError(f"rollout_id mismatch: receipt={rollout_id!r}, expected={expect_rollout_id!r}")
    for key in PIN_KEYS:
        if receipt.get(key) != pins[key]:
            raise ValueError(f"pin mismatch for {key}: receipt={receipt.get(key)!r}, pins={pins[key]!r}")

    produced_at = _parse_utc(receipt.get("produced_at"), "produced_at")
    current = (now or _utc_now()).astimezone(dt.timezone.utc)
    age_seconds = (current - produced_at).total_seconds()
    if age_seconds < -MAX_FUTURE_SKEW_SECONDS:
        raise ValueError(f"canary receipt timestamp is in the future: {receipt.get('produced_at')!r}")
    if age_seconds > max_age_hours * 3600.0:
        raise ValueError(
            f"canary receipt expired: age {age_seconds / 3600.0:.2f}h exceeds max_age_hours={max_age_hours:g}"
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
        "host": host,
        "canary_host": CANARY_HOST,
        "canary_server_id": CANARY_SERVER_ID,
        "rollout_id": rollout_id,
        "receipt_sha256": digest,
        "receipt_age_seconds": round(max(0.0, age_seconds), 2),
        **ctrl_info,
        **kit_info,
    }


def write_control_state(
    *,
    control_state_path: Path,
    pins_file: Path,
    admitted_hosts: list[str],
    offline_handoff_approved_hosts: list[str] | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    pins, pins_sha = load_pins(pins_file)
    for host in admitted_hosts:
        if host not in DOWNSTREAM_HOSTS:
            raise ValueError(f"invalid downstream host {host!r}")
    handoff = list(offline_handoff_approved_hosts or [])
    for host in handoff:
        if host not in admitted_hosts:
            raise ValueError(f"offline handoff host {host!r} must also be in admitted_hosts")
    state: dict[str, Any] = {
        "schema": SCHEMA,
        "rollout_id": pins["rollout_id"],
        "status": "ADMITTED",
        "revoked": False,
        "revoked_by_host": None,
        "revoked_reason": None,
        "updated_at": _format_utc(now or _utc_now()),
        "pins_sha256": pins_sha,
        "kit_manifest_sha256": pins["kit_manifest_sha256"],
        "admitted_hosts": list(admitted_hosts),
        "offline_handoff_approved_hosts": handoff,
    }
    digest = _write_json_with_sidecar(control_state_path, state)
    return {**state, "control_state_sha256": digest}


def revoke_admission(
    *,
    control_state_path: Path,
    host: str,
    reason: str,
    rollout_id: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason must be a non-empty string")
    existing: dict[str, Any] = {}
    if control_state_path.is_file() and not control_state_path.is_symlink():
        try:
            parsed = json.loads(control_state_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                existing = parsed
        except Exception:
            existing = {}

    state: dict[str, Any] = {
        "schema": SCHEMA,
        "rollout_id": (rollout_id.strip() if rollout_id else existing.get("rollout_id")) or "unknown",
        "status": "REVOKED",
        "revoked": True,
        "revoked_by_host": host.strip(),
        "revoked_reason": reason.strip(),
        "updated_at": _format_utc(now or _utc_now()),
        "pins_sha256": existing.get("pins_sha256"),
        "kit_manifest_sha256": existing.get("kit_manifest_sha256"),
        "admitted_hosts": [],
        "offline_handoff_approved_hosts": [],
    }
    digest = _write_json_with_sidecar(control_state_path, state)
    return {**state, "control_state_sha256": digest}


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

    p_adm = sub.add_parser("admit", help="Write fresh ADMITTED controller state + .sha256 for downstream hosts.")
    p_adm.add_argument("--control-state", required=True, type=Path)
    p_adm.add_argument("--pins-file", required=True, type=Path)
    p_adm.add_argument("--admit-host", action="append", required=True, choices=DOWNSTREAM_HOSTS)
    p_adm.add_argument("--approve-offline-handoff", action="append", default=[], choices=DOWNSTREAM_HOSTS)

    p_prod = sub.add_parser("produce", help="Verify real mac canary sub-gate evidence and write PASS receipt + .sha256.")
    p_prod.add_argument("--rollout-id", required=True)
    p_prod.add_argument("--run-dir", required=True)
    p_prod.add_argument("--pins-file", required=True, type=Path)
    p_prod.add_argument("--readiness-after", required=True, type=Path)
    p_prod.add_argument("--smoke-receipt", required=True, type=Path)
    p_prod.add_argument("--identity-compare", required=True, type=Path)
    p_prod.add_argument("--online-quit-receipt", required=True, type=Path)
    p_prod.add_argument("--post-quit-readiness", required=True, type=Path)
    p_prod.add_argument("--plugin-inventory", required=True, type=Path)
    p_prod.add_argument("--out", required=True, type=Path)
    p_prod.add_argument("--host", default=CANARY_HOST)
    p_prod.add_argument("--server-id", default=CANARY_SERVER_ID)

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

    p_rev = sub.add_parser("revoke", help="Atomically rewrite controller state to REVOKED + refresh .sha256.")
    p_rev.add_argument("--control-state", required=True, type=Path)
    p_rev.add_argument("--host", required=True)
    p_rev.add_argument("--reason", required=True)
    p_rev.add_argument("--rollout-id", default=None)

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
            )
        elif args.cmd == "produce":
            result = produce_receipt(
                rollout_id=args.rollout_id,
                run_dir=args.run_dir,
                pins_file=args.pins_file,
                readiness_after=args.readiness_after,
                smoke_receipt=args.smoke_receipt,
                identity_compare=args.identity_compare,
                online_quit_receipt=args.online_quit_receipt,
                post_quit_readiness=args.post_quit_readiness,
                plugin_inventory=args.plugin_inventory,
                out_path=args.out,
                host=args.host,
                server_id=args.server_id,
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
            )
        elif args.cmd == "revoke":
            result = revoke_admission(
                control_state_path=args.control_state,
                host=args.host,
                reason=args.reason,
                rollout_id=args.rollout_id,
            )
        else:
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except ValueError as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
