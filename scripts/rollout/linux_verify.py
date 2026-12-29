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
REV_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
SHA1_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
IDENTITY_SUBDIRS = ("keys", "auth", "pairing")
IDENTITY_EXACT_NAMES = frozenset({"config.json", "server-id", "identity.json"})
IDENTITY_SUFFIXES = (".key", ".pem", ".pub")
IDENTITY_SUBSTRS = ("keypair", "pairing", "identity")
SAFE_RELAY_KEYS = ("enabled", "status", "state", "connected", "mode", "requireProtectedSecurity")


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
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if entry.is_file() and not entry.is_symlink() and entry.suffix.lower() in (".db", ".sqlite"):
            candidates.append(entry)
    for sub_name in ("db", "data"):
        sub = root / sub_name
        if sub.is_dir() and not sub.is_symlink():
            for entry in sorted(sub.iterdir(), key=lambda p: p.name):
                if entry.is_file() and not entry.is_symlink() and entry.suffix.lower() in (".db", ".sqlite"):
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


def _parse_service_info(stdout: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in (stdout or "").splitlines() if ln.strip()]
    info: dict[str, Any] = {"user": None, "main_pid": None}
    if any("=" in ln for ln in lines):
        for ln in lines:
            if "=" not in ln:
                continue
            k, v = ln.split("=", 1)
            k, v = k.strip(), v.strip()
            if k == "User" and v:
                info["user"] = v
            elif k == "MainPID" and v.isdigit():
                info["main_pid"] = int(v)
        return info
    # `--value` format: User on line 1, MainPID on line 2 (or MainPID alone)
    for ln in lines:
        if ln.isdigit() and info["main_pid"] is None:
            info["main_pid"] = int(ln)
        elif info["user"] is None and not ln.isdigit():
            info["user"] = ln
    return info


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
    service_info_cmd: str = "systemctl show -p User -p MainPID paseo.service",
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
    if type(pid_num) is int and pid_num > 1:
        if supervisor_pid is not None and pid_num != supervisor_pid:
            raise ValueError(f"daemon status pid {supervisor_pid} disagrees with paseo.pid {pid_num}")
        supervisor_pid = pid_num

    svc_proc = runner(shlex.split(service_info_cmd), label="inspect paseo.service User/MainPID", env=env)
    svc_info = _parse_service_info(svc_proc.stdout or "")

    ls_proc = runner(
        [str(paseo_cli), "ls", "-a", "-g", "--background", "--json"],
        label="paseo ls -a -g --background --json",
        env=env,
    )
    agent_ids = _parse_agent_ids(ls_proc.stdout or "")
    identity_hashes = _hash_identity_files(paseo_home)
    sqlite_checks = _check_sqlite_databases(paseo_home)

    features = status.get("features") if isinstance(status.get("features"), dict) else {}
    return {
        "schema": SCHEMA,
        "observed_at": mcr._format_utc(mcr._utc_now()),
        "host": host.strip(),
        "paseo_home": str(paseo_home.resolve()),
        "configuration_revision": rev,
        "server_id": server_id,
        "supervisor_pid": supervisor_pid,
        "daemon_version": status.get("daemonVersion"),
        "fork_build": status.get("forkBuild"),
        "features": features,
        "service_user": svc_info["user"],
        "service_main_pid": svc_info["main_pid"],
        "relay": _safe_relay_summary(status.get("relay")),
        "identity_file_hashes": identity_hashes,
        "sqlite_quick_check": sqlite_checks,
        "agent_count": len(agent_ids),
        "agent_ids": agent_ids,
    }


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
    rollback: bool = False,
    revision_cmd: str = "nixos-version --configuration-revision",
    service_info_cmd: str = "systemctl show -p User -p MainPID paseo.service",
    runner=_run_cmd,
) -> dict[str, Any]:
    if not REV_HEX_RE.fullmatch(expect_revision.strip()):
        raise ValueError(f"--expect-revision must be a hex commit SHA/prefix, got {expect_revision!r}")
    before, before_sha = mcr._read_regular_json(before_path, "linux baseline")
    sidecar = before_path.with_name(before_path.name + ".sha256")
    if sidecar.exists() or sidecar.is_symlink():
        mcr._verify_mandatory_sidecar(before_path, before_sha, "linux baseline")
    if before.get("schema") != SCHEMA:
        raise ValueError(f"unsupported linux baseline schema: {before.get('schema')!r}")
    if before.get("host") != host:
        raise ValueError(f"linux baseline host {before.get('host')!r} != target host {host!r}")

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
    if after["server_id"] != before.get("server_id"):
        failures.append(f"server_id changed: before={before.get('server_id')!r}, after={after['server_id']!r}")
    if before.get("service_user") is not None and after["service_user"] != before.get("service_user"):
        failures.append(
            f"paseo.service User changed: before={before.get('service_user')!r}, after={after['service_user']!r}"
        )

    before_hashes = before.get("identity_file_hashes")
    if not isinstance(before_hashes, dict):
        failures.append("linux baseline missing identity_file_hashes map")
    else:
        for rel, exp_hash in sorted(before_hashes.items()):
            act_hash = after["identity_file_hashes"].get(rel)
            if act_hash != exp_hash:
                failures.append(f"persisted identity file changed: {rel} (before={exp_hash!r}, after={act_hash!r})")

    before_relay = before.get("relay")
    if isinstance(before_relay, dict) and before_relay != after["relay"]:
        failures.append(f"relay continuity changed: before={before_relay!r}, after={after['relay']!r}")

    before_agents = before.get("agent_ids")
    if not isinstance(before_agents, list):
        failures.append("linux baseline missing agent_ids list")
    else:
        missing_agents = sorted(set(before_agents) - set(after["agent_ids"]))
        if missing_agents:
            failures.append(f"missing {len(missing_agents)} pre-upgrade agent ID(s): {missing_agents[:10]}")

    if rollback:
        if before.get("daemon_version") is not None and after["daemon_version"] != before.get("daemon_version"):
            failures.append(
                f"rollback daemonVersion {after['daemon_version']!r} != baseline {before.get('daemon_version')!r}"
            )
        if before.get("fork_build") is not None and after["fork_build"] != before.get("fork_build"):
            failures.append(
                f"rollback forkBuild {after['fork_build']!r} != baseline {before.get('fork_build')!r}"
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
    parser.add_argument("--rollback", action="store_true", default=False)
    parser.add_argument("--revision-cmd", default="nixos-version --configuration-revision")
    parser.add_argument("--service-info-cmd", default="systemctl show -p User -p MainPID paseo.service")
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
