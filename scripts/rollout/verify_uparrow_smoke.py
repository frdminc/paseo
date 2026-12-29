#!/usr/bin/env python3
"""Fail-closed rollout verifier wrapper for djbclark-ade's `bin/ade-uparrow-smoke`.

Executes `ade-uparrow-smoke run --host <host> [--peer-host <url>] [--quick] --json`
with scrubbed Paseo agent env, validates the `ade.uparrow-smoke.receipt/v1` schema,
freshness, per-case delivery, zero held/stuck idle queue items, and scratch-agent
cleanup, and writes an atomic 0600 PASS receipt JSON to `--out`.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from typing import Any

SCHEMA = 1
UPARROW_RECEIPT_SCHEMA = "ade.uparrow-smoke.receipt/v1"
REQUIRED_BASE_CASES = ("a", "b", "c", "d")
PROMOTION_CASES = frozenset({"b", "e", "f"})
PROMOTION_MECHANISMS = frozenset({"soft_steer", "doorbell"})
LOCAL_NAMES = {"", "local", "localhost", "127.0.0.1"}
FLEET_SERVER_IDS = {
    "mac": "srv_Tx7RCZhoP1fs",
    "bigmac": "srv_3QHQeiJniWBD",
    "vps-hub": "srv_N-kMZYxz7uv1",
    "dann": "srv_DIviLykMZPIM",
}


def _host_args_for(host: str) -> list[str]:
    h = (host or "").strip()
    if h in LOCAL_NAMES or h == socket.gethostname() or h == socket.gethostname().split(".")[0]:
        return []
    return ["--host", h]


def _probe_daemon_status(
    *,
    paseo_cli: Path,
    hargs: list[str],
    env: dict[str, str],
    label: str,
    timeout: int = 30,
) -> dict[str, Any]:
    argv = [str(paseo_cli), *hargs, "daemon", "status", "--json"]
    try:
        proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"pre-mutation {label} probe failed: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:300]
        raise ValueError(f"pre-mutation {label} probe exited {proc.returncode}: {detail}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"pre-mutation {label} probe returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"pre-mutation {label} probe must return a JSON object")
    if data.get("connectedDaemon") != "reachable":
        raise ValueError(
            f"pre-mutation {label} daemon not reachable (connectedDaemon={data.get('connectedDaemon')!r})"
        )
    if not hargs and data.get("localDaemon") != "running":
        raise ValueError(
            f"pre-mutation {label} local daemon not running (localDaemon={data.get('localDaemon')!r})"
        )
    sid = data.get("serverId") or data.get("server_id")
    if not isinstance(sid, str) or not sid.strip():
        raise ValueError(f"pre-mutation {label} probe missing daemon serverId")
    return data


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _utc_now_str() -> str:
    return _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc_iso8601(raw: Any, label: str) -> dt.datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{label} missing or not an ISO-8601 string")
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{label} is not valid ISO-8601 ({raw!r}): {exc}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{label} must include timezone offset or Z ({raw!r})")
    return parsed.astimezone(dt.timezone.utc)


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


def verify_uparrow_smoke(
    *,
    ade_uparrow_smoke: Path,
    host: str,
    out_path: Path,
    paseo_home: Path | None = None,
    paseo_cli: Path | None = None,
    peer_host: str | None = None,
    self_url: str | None = None,
    expected_server_id: str | None = None,
    expected_peer_server_id: str | None = None,
    quick: bool = False,
    timeout: int = 900,
) -> dict[str, Any]:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    peer_clean = peer_host.strip() if isinstance(peer_host, str) and peer_host.strip() else None
    self_clean = self_url.strip() if isinstance(self_url, str) and self_url.strip() else None
    if bool(peer_clean) != bool(self_clean):
        raise ValueError("--peer-host and --self-url must be passed together for cross-host case (f)")
    target_sid = expected_server_id or FLEET_SERVER_IDS.get(host)
    if not isinstance(target_sid, str) or not target_sid.strip():
        raise ValueError(
            f"unknown expected serverId for host {host!r}; pass --expected-server-id explicitly"
        )
    target_sid = target_sid.strip()
    if not ade_uparrow_smoke.exists() or not ade_uparrow_smoke.is_file() or not os.access(ade_uparrow_smoke, os.X_OK):
        raise ValueError(f"ade-uparrow-smoke is missing or not executable: {ade_uparrow_smoke}")
    if paseo_home is not None and not paseo_home.is_dir():
        raise ValueError(f"paseo_home is not an existing directory: {paseo_home}")
    if paseo_cli is None:
        raise ValueError("--paseo-cli is required for pre-mutation daemon identity verification")
    if not paseo_cli.exists() or not paseo_cli.is_file() or not os.access(paseo_cli, os.X_OK):
        raise ValueError(f"paseo CLI is missing or not executable: {paseo_cli}")

    env = dict(os.environ)
    env.pop("PASEO_HOST", None)
    env.pop("PASEO_AGENT_ID", None)
    if paseo_home is not None:
        env["PASEO_HOME"] = str(paseo_home)
    resolved_cli = str(paseo_cli.resolve())
    cli_dir = str(Path(resolved_cli).parent)
    existing_path = env.get("PATH", "")
    env["PATH"] = f"{cli_dir}:{existing_path}" if existing_path else cli_dir
    env["ADE_PASEO_BIN"] = resolved_cli

    # Pre-mutation endpoint verification BEFORE launching any mutating scratch agents.
    target_hargs = _host_args_for(host)
    target_status = _probe_daemon_status(
        paseo_cli=paseo_cli, hargs=target_hargs, env=env, label=f"target ({host})"
    )
    obs_target_sid = target_status.get("serverId") or target_status.get("server_id")
    if obs_target_sid != target_sid:
        raise ValueError(
            f"pre-mutation target daemon serverId {obs_target_sid!r} != expected {target_sid!r} for {host!r}"
        )
    target_feats = target_status.get("features") if isinstance(target_status.get("features"), dict) else {}
    if target_feats.get("queueReadinessApi") is not True:
        raise ValueError("pre-mutation target daemon missing features.queueReadinessApi=true")
    if not target_hargs and paseo_home is not None:
        pid_path = paseo_home / "paseo.pid"
        if not pid_path.is_file() or pid_path.is_symlink():
            raise ValueError(f"pre-mutation local paseo.pid missing or symlink: {pid_path}")
        try:
            pid_obj = json.loads(pid_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"pre-mutation local paseo.pid unreadable: {exc}") from exc
        if not isinstance(pid_obj, dict) or (pid_obj.get("serverId") or pid_obj.get("server_id")) != target_sid:
            raise ValueError(f"pre-mutation local paseo.pid serverId mismatch for {host!r}")
    if peer_clean and self_clean:
        self_status = _probe_daemon_status(
            paseo_cli=paseo_cli, hargs=["--host", self_clean], env=env, label=f"self-url ({self_clean})"
        )
        obs_self_sid = self_status.get("serverId") or self_status.get("server_id")
        if obs_self_sid != target_sid:
            raise ValueError(
                f"pre-mutation --self-url daemon serverId {obs_self_sid!r} != target {target_sid!r}"
            )
        peer_status = _probe_daemon_status(
            paseo_cli=paseo_cli, hargs=["--host", peer_clean], env=env, label=f"peer-host ({peer_clean})"
        )
        obs_peer_sid = peer_status.get("serverId") or peer_status.get("server_id")
        if not isinstance(expected_peer_server_id, str) or not expected_peer_server_id.strip():
            raise ValueError("--expected-peer-server-id is required whenever --peer-host and --self-url are set")
        exp_peer_sid = expected_peer_server_id.strip()
        if exp_peer_sid == target_sid:
            raise ValueError(
                f"--expected-peer-server-id {exp_peer_sid!r} must differ from target serverId {target_sid!r}"
            )
        self_feats = self_status.get("features") if isinstance(self_status.get("features"), dict) else {}
        if self_feats.get("queueReadinessApi") is not True:
            raise ValueError("pre-mutation --self-url daemon missing features.queueReadinessApi=true")
        if obs_peer_sid == target_sid:
            raise ValueError(
                f"pre-mutation --peer-host {peer_clean!r} points to target serverId {target_sid!r}"
            )
        if obs_peer_sid != exp_peer_sid:
            raise ValueError(
                f"pre-mutation --peer-host serverId {obs_peer_sid!r} != expected {exp_peer_sid!r}"
            )
        peer_feats = peer_status.get("features") if isinstance(peer_status.get("features"), dict) else {}
        if peer_feats.get("queueReadinessApi") is not True:
            raise ValueError("pre-mutation --peer-host daemon missing features.queueReadinessApi=true")

    argv = [str(ade_uparrow_smoke), "run", "--host", host, "--paseo", str(paseo_cli)]
    if peer_clean and self_clean:
        argv.extend(["--peer-host", peer_clean, "--self-url", self_clean])
    if quick:
        argv.append("--quick")
    argv.append("--json")

    try:
        proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"failed to execute ade-uparrow-smoke: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:500]
        raise ValueError(f"ade-uparrow-smoke exited {proc.returncode}: {detail}")
    try:
        receipt = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"ade-uparrow-smoke returned invalid JSON: {exc}") from exc
    if not isinstance(receipt, dict):
        raise ValueError("ade-uparrow-smoke did not return a JSON object")

    if receipt.get("schema") != UPARROW_RECEIPT_SCHEMA:
        raise ValueError(
            f"unexpected ade-uparrow-smoke receipt schema {receipt.get('schema')!r} != {UPARROW_RECEIPT_SCHEMA!r}"
        )
    if receipt.get("host") != host:
        raise ValueError(f"ade-uparrow-smoke receipt host {receipt.get('host')!r} != expected {host!r}")
    if receipt.get("result") != "pass" or receipt.get("exit") != 0:
        raise ValueError(
            f"ade-uparrow-smoke reported result={receipt.get('result')!r}, exit={receipt.get('exit')!r}"
        )
    if receipt.get("error") is not None:
        raise ValueError(f"ade-uparrow-smoke reported error={receipt.get('error')!r}")
    if "ok" in receipt and receipt.get("ok") is not True:
        raise ValueError(f"ade-uparrow-smoke reported ok={receipt.get('ok')!r}")
    if isinstance(receipt.get("failed"), list) and receipt["failed"]:
        raise ValueError(f"ade-uparrow-smoke reported failed cases: {receipt['failed']!r}")

    daemon_info = receipt.get("daemon")
    if not isinstance(daemon_info, dict):
        raise ValueError("ade-uparrow-smoke receipt missing daemon object")
    obs_sid = daemon_info.get("serverId") or daemon_info.get("server_id")
    if obs_sid != target_sid:
        raise ValueError(
            f"ade-uparrow-smoke daemon serverId {obs_sid!r} != expected {target_sid!r} for {host!r}"
        )

    started_at = _parse_utc_iso8601(receipt.get("started_at"), "ade-uparrow-smoke started_at")
    finished_at = _parse_utc_iso8601(receipt.get("finished_at"), "ade-uparrow-smoke finished_at")
    if finished_at < started_at:
        raise ValueError("ade-uparrow-smoke finished_at precedes started_at")
    max_skew = max(timeout, 0) + 300
    if abs((_utc_now() - finished_at).total_seconds()) > max_skew:
        raise ValueError(
            f"ade-uparrow-smoke finished_at {receipt.get('finished_at')!r} exceeds freshness bound ({max_skew}s)"
        )

    queue_age = receipt.get("queue_age")
    if not isinstance(queue_age, dict):
        raise ValueError("ade-uparrow-smoke receipt missing queue_age object")
    if "ok" in queue_age and queue_age.get("ok") is not True:
        raise ValueError(f"ade-uparrow-smoke queue_age.ok is {queue_age.get('ok')!r}, expected True")
    for field in ("held_idle", "stuck_idle"):
        if type(queue_age.get(field)) is not int or queue_age[field] != 0:
            raise ValueError(f"ade-uparrow-smoke queue_age.{field} is {queue_age.get(field)!r}, expected 0")

    cleanup = receipt.get("cleanup")
    if not isinstance(cleanup, list) or not cleanup:
        raise ValueError("ade-uparrow-smoke receipt missing non-empty cleanup list")
    for row in cleanup:
        if not isinstance(row, dict):
            raise ValueError(f"ade-uparrow-smoke malformed cleanup row: {row!r}")
        if row.get("agent_archived") is not True:
            raise ValueError(f"ade-uparrow-smoke scratch agent not archived: {row!r}")
        if row.get("workspace_archived") is False:
            raise ValueError(f"ade-uparrow-smoke scratch workspace not archived: {row!r}")
        if row.get("scratch_dir") and row.get("workspace_archived") is None:
            raise ValueError(f"ade-uparrow-smoke scratch workspace leaked: {row!r}")

    cases = receipt.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("ade-uparrow-smoke receipt contains no cases")
    seen_case_ids: set[str] = set()
    failures: list[str] = []
    for row in cases:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"].strip():
            failures.append(f"malformed case row: {row!r}")
            continue
        cid = row["id"].strip()
        if cid in seen_case_ids:
            failures.append(f"duplicate case id {cid!r}")
            continue
        seen_case_ids.add(cid)
        if row.get("skipped") is True:
            failures.append(f"case {cid!r} was skipped ({row.get('detail') or 'no detail'})")
        if row.get("delivered") is not True:
            failures.append(f"case {cid!r} not delivered ({row.get('detail') or 'no detail'})")
        if cid in PROMOTION_CASES:
            if row.get("promoted") is not True:
                failures.append(f"case {cid!r} missing promoted=true ({row.get('promoted')!r})")
            if row.get("mechanism") not in PROMOTION_MECHANISMS:
                failures.append(
                    f"case {cid!r} mechanism {row.get('mechanism')!r} not in {sorted(PROMOTION_MECHANISMS)}"
                )

    required_cases = list(REQUIRED_BASE_CASES)
    if not quick:
        required_cases.append("e")
    if peer_clean:
        required_cases.append("f")
    missing_cases = [cid for cid in required_cases if cid not in seen_case_ids]
    if missing_cases:
        failures.append(f"missing required smoke cases: {', '.join(missing_cases)}")
    if failures:
        raise ValueError("; ".join(failures))

    now_str = _utc_now_str()
    wrapped = {
        "schema": SCHEMA,
        "ok": True,
        "status": "PASS",
        "observed_at": now_str,
        "host": host,
        "quick": quick,
        "peer_host": peer_clean,
        "self_url": self_clean,
        "expected_peer_server_id": expected_peer_server_id.strip() if peer_clean and expected_peer_server_id else None,
        "smoke_receipt": receipt,
    }
    _atomic_write_0600(out_path, (json.dumps(wrapped, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return wrapped


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ade-uparrow-smoke",
        required=True,
        type=Path,
        help="Path to djbclark-ade bin/ade-uparrow-smoke executable",
    )
    parser.add_argument("--host", required=True, help="Target host name (mac, bigmac, vps-hub, dann)")
    parser.add_argument("--out", required=True, type=Path, help="Path to write atomic 0600 PASS JSON receipt")
    parser.add_argument("--paseo-home", type=Path, default=None, help="Effective host PASEO_HOME data root")
    parser.add_argument("--paseo-cli", type=Path, default=None, help="Verified host paseo CLI binary")
    parser.add_argument("--peer-host", default=None, help="Optional paired peer host WSS URL for cross-host case (f); requires --self-url")
    parser.add_argument("--self-url", default=None, help="This host's WSS URL as reachable from --peer-host (required with --peer-host)")
    parser.add_argument("--expected-server-id", default=None, help="Expected target daemon serverId")
    parser.add_argument("--expected-peer-server-id", default=None, help="Expected peer daemon serverId (required whenever --peer-host and --self-url are set)")
    parser.add_argument("--quick", action="store_true", default=False, help="Skip Class 3 600s case (e)")
    parser.add_argument("--timeout", type=int, default=900, help="Subprocess timeout in seconds (default 900)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        receipt = verify_uparrow_smoke(
            ade_uparrow_smoke=args.ade_uparrow_smoke,
            host=args.host,
            out_path=args.out,
            paseo_home=args.paseo_home,
            paseo_cli=args.paseo_cli,
            peer_host=args.peer_host,
            self_url=args.self_url,
            expected_server_id=args.expected_server_id,
            expected_peer_server_id=args.expected_peer_server_id,
            quick=args.quick,
            timeout=args.timeout,
        )
        print(json.dumps(receipt, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
