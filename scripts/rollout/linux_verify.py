#!/usr/bin/env python3
"""Read-only Linux continuity baseline capture and post-activation verifier.

Captures and compares:
- nixos-version --configuration-revision,
- live reachable `paseo daemon status --json` (rejects localDaemon != running or
  connectedDaemon != reachable, including `not_probed` snapshots),
- `paseo.pid` cross-check (`pid`, `serverId`),
- `paseo.service` `User` and `MainPID`,
- SHA-256 fingerprints of persisted identity/config/key/pairing files under
  PASEO_HOME (never printing raw key material or config values),
- safe relay continuity summary (enabled/mode/endpoint host only, zero secrets),
- SQLite `PRAGMA quick_check` on `*.db` / `*.sqlite` files under PASEO_HOME,
- full agent-ID subset check via `paseo ls -a -g --background --json`.

Forward mode checks `--expect-version`, `--expect-fork-build`, and `--expect-feature`.
`--rollback` mode verifies the restored daemon matches the pre-upgrade baseline's
old `daemon_version` and `fork_build` without requiring new-fork features.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import stat
import subprocess
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import mac_canary_receipt as mcr  # noqa: E402

SCHEMA = 1
DEFAULT_SERVICE_INFO_CMD = "systemctl show -p User -p MainPID -p ActiveState -p SubState -p Environment -p ExecStart paseo.service"
REV_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
SHA1_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
IDENTITY_SUBDIRS = ("keys", "auth", "pairing")
IDENTITY_EXACT_NAMES = frozenset({"config.json", "server-id", "identity.json"})
IDENTITY_SUFFIXES = (".key", ".pem", ".pub")
IDENTITY_SUBSTRS = ("keypair", "pairing", "identity")
SAFE_RELAY_KEYS = ("enabled", "status", "state", "connected", "mode", "requireProtectedSecurity")
MANDATORY_IDENTITY_FILES = ("config.json", "server-id")


def _scrubbed_env(paseo_home: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PASEO_HOST", None)
    env.pop("PASEO_AGENT_ID", None)
    env["PASEO_HOME"] = str(paseo_home)
    return env


def _run_cmd(
    argv: list[str],
    *,
    label: str,
    env: dict[str, str] | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"{label} failed to execute: {exc}") from exc
    if proc.returncode != 0:
        detail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[:400]
        raise ValueError(f"{label} exited {proc.returncode}: {detail}")
    return proc


def _is_identity_file(name: str, in_subdir: bool) -> bool:
    low = name.lower()
    if low.endswith((".db", ".sqlite", "-wal", "-shm", "-journal", ".sock", ".pid", ".lock", ".log")):
        return False
    if in_subdir:
        return True
    if name in IDENTITY_EXACT_NAMES:
        return True
    if low.endswith(IDENTITY_SUFFIXES):
        return True
    return any(tok in low for tok in IDENTITY_SUBSTRS)


def _hash_identity_files(paseo_home: Path) -> dict[str, str]:
    """Return sorted relative path -> SHA-256 hex digest for identity/config/key/pairing files."""
    hashes: dict[str, str] = {}
    root = paseo_home.resolve()

    def _record(path: Path) -> None:
        if path.is_symlink():
            target = os.readlink(path)
            hashes[path.relative_to(root).as_posix()] = "symlink:" + hashlib.sha256(
                target.encode("utf-8")
            ).hexdigest()
            return
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            return
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        hashes[path.relative_to(root).as_posix()] = h.hexdigest()

    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if _is_identity_file(entry.name, False) and (entry.is_file() or entry.is_symlink()):
            _record(entry)
    for sub_name in IDENTITY_SUBDIRS:
        sub = root / sub_name
        if not sub.exists() or sub.is_symlink() or not sub.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(sub):
            dirnames.sort()
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                if _is_identity_file(fname, True):
                    _record(full)
    return dict(sorted(hashes.items()))


def _check_sqlite_databases(paseo_home: Path) -> dict[str, str]:
    """Run read-only PRAGMA quick_check on SQLite files directly under PASEO_HOME (and db/data)."""
    root = paseo_home.resolve()
    candidates: list[Path] = []
    scan_dirs = [root]
    for sub_name in ("db", "data"):
        sub = root / sub_name
        if sub.is_symlink():
            raise ValueError(f"database directory {sub_name!r} must not be a symlink")
        if sub.is_dir():
            scan_dirs.append(sub)
    for scan_dir in scan_dirs:
        for entry in sorted(scan_dir.iterdir(), key=lambda p: p.name):
            if entry.suffix.lower() not in (".db", ".sqlite"):
                continue
            rel = entry.relative_to(root).as_posix()
            if entry.is_symlink():
                raise ValueError(f"SQLite database {rel!r} must not be a symlink")
            if not entry.is_file():
                raise ValueError(f"SQLite database {rel!r} is not a regular file")
            candidates.append(entry)

    results: dict[str, str] = {}
    for db_path in candidates:
        rel = db_path.relative_to(root).as_posix()
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
            try:
                rows = conn.execute("PRAGMA quick_check").fetchall()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise ValueError(f"SQLite quick_check failed for {rel}: {exc}") from exc
        if len(rows) != 1 or str(rows[0][0]).lower() != "ok":
            raise ValueError(f"SQLite quick_check failed for {rel}: {rows!r}")
        results[rel] = "ok"
    if "paseo.db" not in results:
        raise ValueError("required daemon SQLite database 'paseo.db' is missing under PASEO_HOME")
    return results


def _safe_relay_summary(relay_obj: Any) -> dict[str, Any]:
    """Extract non-secret continuity summary from daemon status `relay` object."""
    if not isinstance(relay_obj, dict):
        return {"present": False}
    summary: dict[str, Any] = {"present": True}
    for key in SAFE_RELAY_KEYS:
        if key in relay_obj:
            val = relay_obj[key]
            if isinstance(val, (bool, int, float)) or val is None:
                summary[key] = val
            elif isinstance(val, str):
                summary[key] = val[:120]
    endpoint = relay_obj.get("endpoint") or relay_obj.get("url")
    if isinstance(endpoint, str) and endpoint.strip():
        summary["endpoint"] = endpoint.strip()[:200]
    return summary


def _parse_agent_ids(raw_json: str) -> list[str]:
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"paseo ls returned invalid JSON: {exc}") from exc
    if isinstance(parsed, dict):
        for key in ("agents", "items", "data"):
            if isinstance(parsed.get(key), list):
                parsed = parsed[key]
                break
    if not isinstance(parsed, list):
        raise ValueError("paseo ls JSON must be a list of agent objects")
    ids: set[str] = set()
    for idx, item in enumerate(parsed):
        if not isinstance(item, dict):
            raise ValueError(f"paseo ls[{idx}] is not an object")
        aid = item.get("id") or item.get("Id")
        if not isinstance(aid, str) or not aid.strip():
            raise ValueError(f"paseo ls[{idx}] missing non-empty id")
        ids.add(aid.strip())
    return sorted(ids)


def _extract_exec_start_path(raw: str) -> str | None:
    text = (raw or "").strip()
    if not text:
        return None
    m = re.search(r"\bpath=([^\s;{}]+)", text)
    if m:
        return m.group(1).strip()
    first = text.split(None, 1)[0].lstrip("@-:!+")
    return first or None


def _parse_service_info(stdout: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in (stdout or "").splitlines() if ln.strip()]
    info: dict[str, Any] = {
        "user": None,
        "main_pid": None,
        "active_state": None,
        "sub_state": None,
        "paseo_home": None,
        "exec_start_path": None,
    }
    if any("=" in ln for ln in lines):
        seen: set[str] = set()
        for ln in lines:
            if "=" not in ln:
                raise ValueError(f"malformed paseo.service line: {ln!r}")
            k, v = ln.split("=", 1)
            k, v = k.strip(), v.strip()
            if k in seen:
                raise ValueError(f"duplicate key {k!r} in paseo.service output")
            seen.add(k)
            if k == "User" and v:
                info["user"] = v
            elif k == "MainPID" and v.isdigit():
                info["main_pid"] = int(v)
            elif k == "ActiveState" and v:
                info["active_state"] = v
            elif k == "SubState" and v:
                info["sub_state"] = v
            elif k == "ExecStart" and v:
                info["exec_start_path"] = _extract_exec_start_path(v)
            elif k == "Environment" and v:
                try:
                    env_tokens = shlex.split(v)
                except ValueError:
                    env_tokens = v.split()
                for tok in env_tokens:
                    if tok.startswith("PASEO_HOME="):
                        info["paseo_home"] = tok[len("PASEO_HOME="):].strip() or None
        return info
    raise ValueError("paseo.service inspection must emit key=value lines")


def _validate_supervisor_binding(
    *,
    svc_info: dict[str, Any],
    paseo_home: Path,
    supervisor_pid: int | None,
) -> tuple[str, int]:
    user = svc_info.get("user")
    main_pid = svc_info.get("main_pid")
    active_state = svc_info.get("active_state")
    sub_state = svc_info.get("sub_state")
    svc_home = svc_info.get("paseo_home")
    if not isinstance(user, str) or not user.strip():
        raise ValueError("paseo.service missing required non-empty User")
    if active_state != "active" or sub_state != "running":
        raise ValueError(
            f"paseo.service must be active/running (ActiveState={active_state!r}, SubState={sub_state!r})"
        )
    if type(main_pid) is not int or main_pid <= 1:
        raise ValueError(f"paseo.service MainPID must be > 1, got {main_pid!r}")
    if not isinstance(svc_home, str) or not svc_home.strip():
        raise ValueError("paseo.service Environment missing required PASEO_HOME")
    if Path(svc_home).resolve() != paseo_home.resolve():
        raise ValueError(
            f"paseo.service PASEO_HOME {Path(svc_home).resolve()!r} != supplied {paseo_home.resolve()!r}"
        )
    if supervisor_pid is None or supervisor_pid != main_pid:
        raise ValueError(
            f"paseo.service MainPID {main_pid} != daemon/paseo.pid supervisor pid {supervisor_pid!r}"
        )
    return user.strip(), main_pid


def _parse_feature_spec(spec: str) -> tuple[str, bool]:
    if "=" not in spec:
        raise ValueError(f"--expect-feature must be KEY=true|false, got {spec!r}")
    key, raw_val = spec.split("=", 1)
    key = key.strip()
    val = raw_val.strip().lower()
    if not key:
        raise ValueError(f"--expect-feature key must be non-empty: {spec!r}")
    if val == "true":
        return key, True
    if val == "false":
        return key, False
    raise ValueError(f"--expect-feature value must be 'true' or 'false', got {raw_val!r} for {key!r}")


def capture_linux_state(
    *,
    host: str,
    paseo_home: Path,
    paseo_cli: Path,
    revision_cmd: str = "nixos-version --configuration-revision",
    service_info_cmd: str = DEFAULT_SERVICE_INFO_CMD,
    runner=_run_cmd,
) -> dict[str, Any]:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    if not paseo_home.is_dir():
        raise ValueError(f"paseo_home is not an existing directory: {paseo_home}")
    if not paseo_cli.exists() or not paseo_cli.is_file() or not os.access(paseo_cli, os.X_OK):
        raise ValueError(f"paseo CLI is missing or not executable: {paseo_cli}")

    env = _scrubbed_env(paseo_home)
    rev_proc = runner(shlex.split(revision_cmd), label="nixos-version --configuration-revision", env=env)
    rev = (rev_proc.stdout or "").strip().lower()
    if not REV_HEX_RE.fullmatch(rev):
        raise ValueError(f"invalid configuration revision {rev!r}")

    status_proc = runner([str(paseo_cli), "daemon", "status", "--json"], label="paseo daemon status", env=env)
    try:
        status = json.loads(status_proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise ValueError(f"paseo daemon status --json returned invalid JSON: {exc}") from exc
    if not isinstance(status, dict):
        raise ValueError("paseo daemon status --json must return a JSON object")
    if status.get("localDaemon") != "running" or status.get("connectedDaemon") != "reachable":
        raise ValueError(
            f"daemon not running/reachable: localDaemon={status.get('localDaemon')!r}, "
            f"connectedDaemon={status.get('connectedDaemon')!r}"
        )
    server_id = status.get("serverId")
    if not isinstance(server_id, str) or not server_id.strip():
        raise ValueError("daemon status --json missing serverId")
    server_id = server_id.strip()
    supervisor_pid = status.get("pid") if type(status.get("pid")) is int and status["pid"] > 1 else None

    pid_data, _ = mcr._read_regular_json(paseo_home / "paseo.pid", "local paseo.pid")
    pid_sid = pid_data.get("serverId") or pid_data.get("server_id")
    if pid_sid != server_id:
        raise ValueError(f"daemon status serverId {server_id!r} disagrees with paseo.pid {pid_sid!r}")
    pid_num = pid_data.get("pid")
    if type(pid_num) is not int or pid_num <= 1:
        raise ValueError(f"local paseo.pid missing valid integer pid > 1, got {pid_num!r}")
    if supervisor_pid is not None and pid_num != supervisor_pid:
        raise ValueError(f"daemon status pid {supervisor_pid} disagrees with paseo.pid {pid_num}")
    supervisor_pid = pid_num

    svc_proc = runner(shlex.split(service_info_cmd), label="inspect paseo.service User/MainPID", env=env)
    svc_info = _parse_service_info(svc_proc.stdout or "")
    service_user, main_pid = _validate_supervisor_binding(
        svc_info=svc_info, paseo_home=paseo_home, supervisor_pid=supervisor_pid
    )

    daemon_version = status.get("daemonVersion")
    if not isinstance(daemon_version, str) or not daemon_version.strip():
        raise ValueError(f"daemon status --json missing non-empty daemonVersion, got {daemon_version!r}")
    fork_build = status.get("forkBuild")
    if not isinstance(fork_build, str) or not fork_build.strip():
        raise ValueError(f"daemon status --json missing non-empty forkBuild, got {fork_build!r}")

    ls_proc = runner(
        [str(paseo_cli), "ls", "-a", "-g", "--background", "--json"],
        label="paseo ls -a -g --background --json",
        env=env,
    )
    agent_ids = _parse_agent_ids(ls_proc.stdout or "")
    identity_hashes = _hash_identity_files(paseo_home)
    missing_id_files = [name for name in MANDATORY_IDENTITY_FILES if name not in identity_hashes]
    if missing_id_files:
        raise ValueError(f"required identity file(s) missing under PASEO_HOME: {missing_id_files}")
    sqlite_checks = _check_sqlite_databases(paseo_home)

    # Post-collection supervisor stability check: the same supervisor stayed active throughout.
    svc_after_proc = runner(shlex.split(service_info_cmd), label="inspect paseo.service User/MainPID", env=env)
    svc_after = _parse_service_info(svc_after_proc.stdout or "")
    pid_after, _ = mcr._read_regular_json(paseo_home / "paseo.pid", "local paseo.pid")
    pid_after_num = pid_after.get("pid")
    if (pid_after.get("serverId") or pid_after.get("server_id")) != server_id or pid_after_num != supervisor_pid:
        raise ValueError(
            f"paseo.pid changed during evidence collection (before={supervisor_pid}, after={pid_after_num!r})"
        )
    user_after, main_pid_after = _validate_supervisor_binding(
        svc_info=svc_after, paseo_home=paseo_home, supervisor_pid=pid_after_num
    )
    if main_pid_after != main_pid or user_after != service_user:
        raise ValueError(
            f"paseo.service supervisor changed during evidence collection "
            f"(before={service_user}/{main_pid}, after={user_after}/{main_pid_after})"
        )

    features = status.get("features") if isinstance(status.get("features"), dict) else {}
    captured: dict[str, Any] = {
        "schema": SCHEMA,
        "observed_at": mcr._format_utc(mcr._utc_now()),
        "host": host.strip(),
        "paseo_home": str(paseo_home.resolve()),
        "configuration_revision": rev,
        "server_id": server_id,
        "supervisor_pid": supervisor_pid,
        "daemon_version": daemon_version.strip(),
        "fork_build": fork_build.strip(),
        "features": features,
        "service_user": service_user,
        "service_main_pid": main_pid,
        "relay": _safe_relay_summary(status.get("relay")),
        "identity_file_hashes": identity_hashes,
        "sqlite_quick_check": sqlite_checks,
        "agent_count": len(agent_ids),
        "agent_ids": agent_ids,
    }
    if svc_info.get("exec_start_path"):
        captured["service_exec_start_path"] = svc_info["exec_start_path"]
    return captured


def validate_linux_baseline(
    baseline: dict[str, Any],
    *,
    host: str,
    paseo_home: Path,
    expected_revision: str | None = None,
    expected_server_id: str | None = None,
    remote_path: bool = False,
) -> dict[str, Any]:
    """Fail-closed validation of all mandatory continuity fields in a Linux baseline."""
    if baseline.get("schema") != SCHEMA:
        raise ValueError(f"unsupported linux baseline schema: {baseline.get('schema')!r}")
    if baseline.get("host") != host:
        raise ValueError(f"linux baseline host {baseline.get('host')!r} != target host {host!r}")
    before_home = baseline.get("paseo_home")
    if not isinstance(before_home, str) or not before_home.strip():
        raise ValueError("linux baseline missing non-empty paseo_home")
    if remote_path:
        if os.path.normpath(before_home.strip()) != os.path.normpath(str(paseo_home)):
            raise ValueError(
                f"linux baseline paseo_home {before_home.strip()!r} != supplied {str(paseo_home)!r}"
            )
    elif Path(before_home).resolve() != paseo_home.resolve():
        raise ValueError(
            f"linux baseline paseo_home {Path(before_home).resolve()!r} != supplied {paseo_home.resolve()!r}"
        )
    before_user = baseline.get("service_user")
    if not isinstance(before_user, str) or not before_user.strip():
        raise ValueError("linux baseline missing non-empty service_user")
    before_sid = baseline.get("server_id")
    if not isinstance(before_sid, str) or not before_sid.strip():
        raise ValueError("linux baseline missing non-empty server_id")
    if expected_server_id is not None and before_sid.strip() != expected_server_id:
        raise ValueError(
            f"linux baseline server_id {before_sid!r} != expected {expected_server_id!r}"
        )
    base_rev = baseline.get("configuration_revision")
    if not isinstance(base_rev, str) or not REV_HEX_RE.fullmatch(base_rev.strip()):
        raise ValueError(f"linux baseline missing valid configuration_revision: {base_rev!r}")
    if expected_revision is not None and not _revisions_match(base_rev, expected_revision):
        raise ValueError(
            f"linux baseline configuration_revision {base_rev!r} != expected {expected_revision!r}"
        )
    if not isinstance(baseline.get("daemon_version"), str) or not baseline["daemon_version"].strip():
        raise ValueError("linux baseline missing non-empty daemon_version")
    if not isinstance(baseline.get("fork_build"), str) or not baseline["fork_build"].strip():
        raise ValueError("linux baseline missing non-empty fork_build")
    before_hashes = baseline.get("identity_file_hashes")
    if not isinstance(before_hashes, dict) or not before_hashes or any(
        not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip()
        for k, v in before_hashes.items()
    ):
        raise ValueError("linux baseline identity_file_hashes must be a non-empty map of string paths to non-empty hashes")
    missing_id_files = [name for name in MANDATORY_IDENTITY_FILES if name not in before_hashes]
    if missing_id_files:
        raise ValueError(f"linux baseline identity_file_hashes missing mandatory file(s): {missing_id_files}")
    before_sqlite = baseline.get("sqlite_quick_check")
    if not isinstance(before_sqlite, dict) or not before_sqlite or "paseo.db" not in before_sqlite or any(
        not isinstance(k, str) or v != "ok" for k, v in before_sqlite.items()
    ):
        raise ValueError("linux baseline sqlite_quick_check must be a non-empty ok map containing 'paseo.db'")
    before_relay = baseline.get("relay")
    if not isinstance(before_relay, dict) or type(before_relay.get("present")) is not bool:
        raise ValueError("linux baseline relay must be an object with boolean 'present'")
    before_agents = baseline.get("agent_ids")
    if not isinstance(before_agents, list) or any(not isinstance(aid, str) or not aid.strip() for aid in before_agents):
        raise ValueError("linux baseline agent_ids must be a list of non-empty strings")
    return baseline


def _revisions_match(observed: str, expected: str) -> bool:
    obs = observed.strip().lower()
    exp = expected.strip().lower()
    if not REV_HEX_RE.fullmatch(obs) or not REV_HEX_RE.fullmatch(exp):
        return False
    return obs == exp or exp.startswith(obs) or obs.startswith(exp)


def verify_linux_state(
    *,
    before_path: Path,
    host: str,
    paseo_home: Path,
    paseo_cli: Path,
    expect_revision: str,
    out_path: Path,
    expect_version: str | None = None,
    expect_fork_build: str | None = None,
    expect_features: dict[str, bool] | None = None,
    expect_package_path: str | None = None,
    pins_file: Path | None = None,
    rollback: bool = False,
    revision_cmd: str = "nixos-version --configuration-revision",
    service_info_cmd: str = DEFAULT_SERVICE_INFO_CMD,
    runner=_run_cmd,
) -> dict[str, Any]:
    if not REV_HEX_RE.fullmatch(expect_revision.strip()):
        raise ValueError(f"--expect-revision must be a hex commit SHA/prefix, got {expect_revision!r}")
    resolved_package_path = expect_package_path.strip() if isinstance(expect_package_path, str) and expect_package_path.strip() else None
    if pins_file is not None:
        pins, _pins_sha = mcr.load_pins(pins_file)
        mcr._verify_mandatory_sidecar(pins_file, _pins_sha, "pins file")
        targets = pins.get("linux_deploy_targets")
        if not isinstance(targets, dict) or host not in targets:
            raise ValueError(f"pins_file missing linux_deploy_targets[{host!r}]")
        spec = targets[host]
        pin_sha = spec.get("target_sha")
        if not isinstance(pin_sha, str) or not _revisions_match(expect_revision, pin_sha):
            raise ValueError(
                f"pins_file target_sha {pin_sha!r} does not match --expect-revision {expect_revision!r}"
            )
        pin_pkg = spec.get("evaluated_paseo_package_out_path")
        if not isinstance(pin_pkg, str) or not pin_pkg.strip():
            raise ValueError(f"pins_file missing evaluated_paseo_package_out_path for {host!r}")
        if resolved_package_path is not None and resolved_package_path != pin_pkg.strip():
            raise ValueError(
                f"--expect-package-path {resolved_package_path!r} != pins_file evaluated_paseo_package_out_path {pin_pkg.strip()!r}"
            )
        resolved_package_path = pin_pkg.strip()
    if not rollback and resolved_package_path is None:
        raise ValueError(
            "forward linux verification requires --pins-file or --expect-package-path to bind paseo.service ExecStart"
        )
    before, before_sha = mcr._read_regular_json(before_path, "linux baseline")
    mcr._verify_mandatory_sidecar(before_path, before_sha, "linux baseline")
    validate_linux_baseline(before, host=host, paseo_home=paseo_home)
    before_user = before["service_user"]
    before_hashes = before["identity_file_hashes"]
    before_sqlite = before["sqlite_quick_check"]
    before_relay = before["relay"]
    before_agents = before["agent_ids"]

    after = capture_linux_state(
        host=host,
        paseo_home=paseo_home,
        paseo_cli=paseo_cli,
        revision_cmd=revision_cmd,
        service_info_cmd=service_info_cmd,
        runner=runner,
    )

    failures: list[str] = []
    if not _revisions_match(after["configuration_revision"], expect_revision):
        failures.append(
            f"configuration_revision {after['configuration_revision']!r} != expected {expect_revision!r}"
        )
    if after["server_id"] != before["server_id"]:
        failures.append(f"server_id changed: before={before['server_id']!r}, after={after['server_id']!r}")
    if after["service_user"] != before_user.strip():
        failures.append(
            f"paseo.service User changed: before={before_user!r}, after={after['service_user']!r}"
        )

    for rel, exp_hash in sorted(before_hashes.items()):
        act_hash = after["identity_file_hashes"].get(rel)
        if act_hash != exp_hash:
            failures.append(f"persisted identity file changed: {rel} (before={exp_hash!r}, after={act_hash!r})")

    for db_rel in sorted(before_sqlite.keys()):
        if after["sqlite_quick_check"].get(db_rel) != "ok":
            failures.append(
                f"SQLite database {db_rel!r} missing or not ok after activation "
                f"(observed={after['sqlite_quick_check'].get(db_rel)!r})"
            )

    if before_relay != after["relay"]:
        failures.append(f"relay continuity changed: before={before_relay!r}, after={after['relay']!r}")

    missing_agents = sorted(set(before_agents) - set(after["agent_ids"]))
    if missing_agents:
        failures.append(f"missing {len(missing_agents)} pre-upgrade agent ID(s): {missing_agents[:10]}")

    if rollback:
        if after["daemon_version"] != before["daemon_version"].strip():
            failures.append(
                f"rollback daemonVersion {after['daemon_version']!r} != baseline {before['daemon_version']!r}"
            )
        if after["fork_build"] != before["fork_build"].strip():
            failures.append(
                f"rollback forkBuild {after['fork_build']!r} != baseline {before['fork_build']!r}"
            )
    else:
        if expect_version is not None and after["daemon_version"] != expect_version:
            failures.append(f"daemonVersion {after['daemon_version']!r} != expected {expect_version!r}")
        if expect_fork_build is not None and after["fork_build"] != expect_fork_build:
            failures.append(f"forkBuild {after['fork_build']!r} != expected {expect_fork_build!r}")
        for key, expected_bool in sorted((expect_features or {}).items()):
            actual_val = after["features"].get(key)
            if actual_val is not expected_bool:
                failures.append(f"feature {key!r} is {actual_val!r}, expected {expected_bool!r}")
        if resolved_package_path is not None:
            exp_prefix = resolved_package_path.rstrip("/") + "/bin/"
            obs_exec = after.get("service_exec_start_path") or ""
            if not obs_exec.startswith(exp_prefix):
                failures.append(
                    f"paseo.service ExecStart path {obs_exec!r} does not start with expected package prefix {exp_prefix!r}"
                )

    if failures:
        raise ValueError("; ".join(failures))

    receipt = {
        "schema": SCHEMA,
        "ok": True,
        "status": "PASS",
        "mode": "rollback" if rollback else "forward",
        "observed_at": after["observed_at"],
        "host": host,
        "before_sha256": before_sha,
        "expected_revision": expect_revision.strip().lower(),
        "configuration_revision": after["configuration_revision"],
        "server_id": after["server_id"],
        "service_user": after["service_user"],
        "service_exec_start_path": after.get("service_exec_start_path"),
        "expected_package_path": resolved_package_path,
        "daemon_version": after["daemon_version"],
        "fork_build": after["fork_build"],
        "features": after["features"],
        "relay": after["relay"],
        "identity_files_checked": len(before_hashes) if isinstance(before_hashes, dict) else 0,
        "sqlite_checked": sorted(after["sqlite_quick_check"].keys()),
        "before_agent_count": len(before_agents) if isinstance(before_agents, list) else 0,
        "after_agent_count": after["agent_count"],
    }
    digest = mcr._write_json_with_sidecar(out_path, receipt)
    return {**receipt, "receipt_sha256": digest}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", action="store_true", help="Capture read-only Linux baseline JSON + .sha256.")
    mode.add_argument("--verify", action="store_true", help="Verify live Linux host against baseline JSON.")
    parser.add_argument("--host", required=True)
    parser.add_argument("--paseo-home", required=True, type=Path)
    parser.add_argument("--paseo-cli", type=Path, default=Path("/run/current-system/sw/bin/paseo"))
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--before", type=Path, default=None)
    parser.add_argument("--expect-revision", default=None)
    parser.add_argument("--expect-version", default=None)
    parser.add_argument("--expect-fork-build", default=None)
    parser.add_argument("--expect-feature", action="append", default=[], metavar="KEY=true|false")
    parser.add_argument("--expect-package-path", default=None, help="Optional expected /nix/store/...-paseo-bin-... package prefix for paseo.service ExecStart")
    parser.add_argument("--pins-file", type=Path, default=None, help="Optional admitted pins.json (+ .sha256) binding evaluated_paseo_package_out_path")
    parser.add_argument("--rollback", action="store_true", default=False)
    parser.add_argument("--revision-cmd", default="nixos-version --configuration-revision")
    parser.add_argument("--service-info-cmd", default=DEFAULT_SERVICE_INFO_CMD)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.capture:
            snap = capture_linux_state(
                host=args.host,
                paseo_home=args.paseo_home,
                paseo_cli=args.paseo_cli,
                revision_cmd=args.revision_cmd,
                service_info_cmd=args.service_info_cmd,
            )
            digest = mcr._write_json_with_sidecar(args.out, snap)
            print(json.dumps({**snap, "baseline_sha256": digest}, indent=2, sort_keys=True))
            return 0
        if args.before is None or not args.expect_revision:
            raise ValueError("--verify requires --before and --expect-revision")
        feats: dict[str, bool] = {}
        for spec in args.expect_feature:
            k, v = _parse_feature_spec(spec)
            feats[k] = v
        result = verify_linux_state(
            before_path=args.before,
            host=args.host,
            paseo_home=args.paseo_home,
            paseo_cli=args.paseo_cli,
            expect_revision=args.expect_revision,
            out_path=args.out,
            expect_version=args.expect_version,
            expect_fork_build=args.expect_fork_build,
            expect_features=feats,
            expect_package_path=args.expect_package_path,
            pins_file=args.pins_file,
            rollback=args.rollback,
            revision_cmd=args.revision_cmd,
            service_info_cmd=args.service_info_cmd,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
