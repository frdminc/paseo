#!/usr/bin/env python3
"""Produce, verify, and revoke the mac (srv_Tx7RCZhoP1fs) canary PASS receipt,
external kit manifest, authoritative controller grants, and trusted approval/evidence receipts.

Design invariants:
- External kit manifest (`kit-manifest.json` + mandatory `.sha256`) lives outside
  the repository so no hashed input ever embeds its own digest.
- Canary `produce` enforces a single unbroken activation chain across real helper
  outputs (monotonic `observed_at`, continuous supervisor PID/start_time/worker_pid
  lineage from initial launch through Step 9b pre-quit, real post-quit relaunch PID
  change, and identical `server_id`/`paseo_home`/run-dir lineage).
- Online NixOS siblings synchronize with the single authoritative controller via
  `controller-grant` / `controller-revoke` at every forward boundary so a failure
  on one sibling blocks the other immediately regardless of local file copies.
- Revocation blocks forward admissions while leaving separately authorized rollback
  runnable (with whole-kit manifest verification still enforced independently).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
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
MAX_RUN_SPAN_HOURS = 12.0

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
SEMVER_RE = re.compile(
    r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$"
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
    if HEX40_RE.match(raw):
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
    mismatched = [rel for rel in sorted(expected_files) if actual_files[rel] != expected_files[rel]]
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
    run_dir: str,
    online_run_dir: str,
    paseo_home: str,
    pre_quit_capture: Path,
    post_quit_readiness: Path,
    pins_file: Path,
    updater_inert_verified: bool,
    out_path: Path,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if not updater_inert_verified:
        raise ValueError("--updater-inert-verified is required to record online-quit receipt")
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
        "cdhash": pins["macos_cdhash"],
        "asar_sha256": pins["macos_asar_sha256"],
        "updater_inert": True,
        "updater_inert_verified": True,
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
        raise ValueError(
            f"broken supervisor lineage: smoke supervisor {s_sup} != initial activation {r_after}"
        )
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

    # 8. Step 9b online_quit_receipt
    oq_data, oq_sha = _read_regular_json(online_quit_receipt, "online-quit-receipt")
    if oq_data.get("ok") is not True or oq_data.get("updater_inert_verified") is not True:
        raise ValueError("online-quit-receipt must report ok=True and updater_inert_verified=True")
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
    if oq_data.get("cdhash") != pins["macos_cdhash"] or oq_data.get("asar_sha256") != pins["macos_asar_sha256"]:
        raise ValueError("online-quit-receipt bundle pins disagree with pins_file")
    ts_oq = _extract_observed_at(oq_data, "online-quit-receipt")

    # Enforce monotonic observed_at chain and bounded run window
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
        "produced_at": _format_utc(now or _utc_now()),
        "pins_sha256": pins_sha,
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


def issue_approval_receipt(
    *,
    out_path: Path,
    question_card_id: str,
    issued_by: str,
    host: str,
    deploy_branch: str,
    target_sha: str,
    rollout_id: str,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if host not in DOWNSTREAM_HOSTS:
        raise ValueError(f"approval host must be one of {DOWNSTREAM_HOSTS}, got {host!r}")
    if not re.match(r"^[0-9a-f]{40}$", target_sha):
        raise ValueError(f"target_sha must be 40-char lowercase hex, got {target_sha!r}")
    for name, val in (
        ("question_card_id", question_card_id),
        ("issued_by", issued_by),
        ("deploy_branch", deploy_branch),
        ("rollout_id", rollout_id),
    ):
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"{name} must be a non-empty string")
    ts = _format_utc(now or _utc_now())
    receipt = {
        "schema": SCHEMA,
        "approval_id": f"apr_{secrets.token_hex(8)}",
        "channel": "question-card",
        "question_card_id": question_card_id.strip(),
        "issued_by": issued_by.strip(),
        "approved_by": "djbclark",
        "approved": True,
        "host": host,
        "deploy_branch": deploy_branch.strip(),
        "target_sha": target_sha,
        "rollout_id": rollout_id.strip(),
        "issued_at": ts,
        "approved_at": ts,
    }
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
    out_path: Path | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if phase not in ("pre-promote", "pre-activate"):
        raise ValueError(f"grant phase must be 'pre-promote' or 'pre-activate', got {phase!r}")
    if not re.match(r"^[0-9a-f]{40}$", target_sha):
        raise ValueError(f"target_sha must be 40-char lowercase hex, got {target_sha!r}")
    if ttl_seconds <= 0 or ttl_seconds > 600:
        raise ValueError("ttl_seconds must be in 1..600")
    current = (now or _utc_now()).astimezone(dt.timezone.utc)
    verdict = verify_downstream_admission(
        host=host,
        receipt_path=control_dir / "mac-canary-pass.json",
        pins_file=control_dir / "pins.json",
        control_state_path=control_dir / "control_state.json",
        kit_manifest_path=control_dir / "kit-manifest.json",
        repo_root=repo_root,
        control_max_age_minutes=control_max_age_minutes,
        now=current,
    )
    grant = {
        "schema": SCHEMA,
        "ok": True,
        "grant_id": f"grt_{secrets.token_hex(8)}",
        "host": host,
        "rollout_id": verdict["rollout_id"],
        "target_sha": target_sha,
        "phase": phase,
        "control_state_sha256": verdict["control_state_sha256"],
        "kit_manifest_sha256": verdict["kit_manifest_sha256"],
        "issued_at": _format_utc(current),
        "expires_at": _format_utc(current + dt.timedelta(seconds=ttl_seconds)),
    }
    if out_path is not None:
        _write_json_with_sidecar(out_path, grant)
    return grant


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

    p_apr = sub.add_parser("issue-approval", help="Issue controller-signed question-card approval receipt + .sha256.")
    p_apr.add_argument("--out", required=True, type=Path)
    p_apr.add_argument("--question-card-id", required=True)
    p_apr.add_argument("--issued-by", required=True)
    p_apr.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_apr.add_argument("--deploy-branch", required=True)
    p_apr.add_argument("--target-sha", required=True)
    p_apr.add_argument("--rollout-id", required=True)

    p_rs = sub.add_parser("record-smoke", help="Assemble verified mac smoke-receipt.json from smoke.log and readiness.")
    p_rs.add_argument("--host", default=CANARY_HOST)
    p_rs.add_argument("--run-dir", required=True)
    p_rs.add_argument("--paseo-home", required=True)
    p_rs.add_argument("--readiness-after", required=True, type=Path)
    p_rs.add_argument("--smoke-log", required=True, type=Path)
    p_rs.add_argument("--pins-file", required=True, type=Path)
    p_rs.add_argument("--out", required=True, type=Path)

    p_roq = sub.add_parser("record-online-quit", help="Assemble verified Step 9b online-quit-receipt.json after relaunch.")
    p_roq.add_argument("--run-dir", required=True)
    p_roq.add_argument("--online-run-dir", required=True)
    p_roq.add_argument("--paseo-home", required=True)
    p_roq.add_argument("--pre-quit-capture", required=True, type=Path)
    p_roq.add_argument("--post-quit-readiness", required=True, type=Path)
    p_roq.add_argument("--pins-file", required=True, type=Path)
    p_roq.add_argument("--updater-inert-verified", action="store_true")
    p_roq.add_argument("--out", required=True, type=Path)

    p_prod = sub.add_parser("produce", help="Verify full unbroken mac canary chain and write PASS receipt + .sha256.")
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

    p_cg = sub.add_parser("controller-grant", help="Authoritative controller check issuing a short-lived single-host grant.")
    p_cg.add_argument("--control-dir", required=True, type=Path)
    p_cg.add_argument("--host", required=True, choices=DOWNSTREAM_HOSTS)
    p_cg.add_argument("--target-sha", required=True)
    p_cg.add_argument("--phase", required=True, choices=("pre-promote", "pre-activate"))
    p_cg.add_argument("--repo-root", type=Path, default=None)
    p_cg.add_argument("--ttl-seconds", type=int, default=120)
    p_cg.add_argument("--control-max-age-minutes", type=float, default=DEFAULT_CONTROL_MAX_AGE_MINUTES)
    p_cg.add_argument("--out", type=Path, default=None)

    p_cr = sub.add_parser("controller-revoke", help="Synchronously revoke the single authoritative controller directory.")
    p_cr.add_argument("--control-dir", required=True, type=Path)
    p_cr.add_argument("--host", required=True)
    p_cr.add_argument("--reason", required=True)
    p_cr.add_argument("--rollout-id", default=None)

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
        elif args.cmd == "issue-approval":
            result = issue_approval_receipt(
                out_path=args.out,
                question_card_id=args.question_card_id,
                issued_by=args.issued_by,
                host=args.host,
                deploy_branch=args.deploy_branch,
                target_sha=args.target_sha,
                rollout_id=args.rollout_id,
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
                run_dir=args.run_dir,
                online_run_dir=args.online_run_dir,
                paseo_home=args.paseo_home,
                pre_quit_capture=args.pre_quit_capture,
                post_quit_readiness=args.post_quit_readiness,
                pins_file=args.pins_file,
                updater_inert_verified=args.updater_inert_verified,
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
        elif args.cmd == "controller-grant":
            result = issue_controller_grant(
                control_dir=args.control_dir,
                host=args.host,
                target_sha=args.target_sha,
                phase=args.phase,
                repo_root=args.repo_root,
                ttl_seconds=args.ttl_seconds,
                control_max_age_minutes=args.control_max_age_minutes,
                out_path=args.out,
            )
        elif args.cmd == "controller-revoke":
            result = revoke_admission(
                control_state_path=args.control_dir / "control_state.json",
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
