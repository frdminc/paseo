#!/usr/bin/env python3
"""Produce, verify, and revoke the mac (srv_Tx7RCZhoP1fs) canary rollout PASS receipt.

Downstream hosts (bigmac, vps-hub, dann) call `verify` at preflight entry and
immediately before every mutating activation. Any failure or rollback calls
`revoke` to write a hold marker that immediately blocks downstream admission.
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
MAX_FUTURE_SKEW_SECONDS = 300

PIN_KEYS = (
    "source_sha",
    "tree_sha",
    "release_tag",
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

EVIDENCE_PASS_STATUSES = {
    "readiness": {"PASS", "pass", "ready", "READY", "ok", "OK"},
    "smoke": {"PASS", "pass", "ok", "OK"},
    "identity": {"PASS", "pass", "same", "ok", "OK"},
    "online_quit": {"PASS", "pass", "ok", "OK"},
    "plugins": {"PASS", "pass", "ok", "OK"},
}
EVIDENCE_KEYS = tuple(EVIDENCE_PASS_STATUSES.keys())


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _format_utc(when: dt.datetime) -> str:
    return when.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(value: Any) -> dt.datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("produced_at must be a non-empty UTC ISO-8601 string")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include explicit UTC timezone offset")
    return parsed.astimezone(dt.timezone.utc)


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


def load_pins(pins_file: Path) -> dict[str, Any]:
    pins, _ = _read_regular_json(pins_file, "pins file")
    for key in PIN_KEYS:
        val = pins.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"pins file missing non-empty string key {key!r}")
        if key in SHA256_PIN_KEYS and not SHA256_RE.match(val):
            raise ValueError(f"pins file key {key!r} must be a 64-char lowercase hex SHA-256")
        if key in HEX40_PIN_KEYS and not HEX40_RE.match(val):
            raise ValueError(f"pins file key {key!r} must be a 40..64-char lowercase hex digest")
    return pins


def _validate_evidence(gate: str, path: Path) -> dict[str, Any]:
    data, digest = _read_regular_json(path, f"{gate} evidence")
    if "ok" in data and data["ok"] is not True:
        raise ValueError(f"{gate} evidence reports ok={data['ok']!r}")
    if "differences" in data:
        diffs = data["differences"]
        if not isinstance(diffs, list) or diffs:
            raise ValueError(f"{gate} evidence reports differences: {diffs!r}")
    status_val = data.get("status")
    allowed = EVIDENCE_PASS_STATUSES[gate]
    if status_val is not None and str(status_val) not in allowed:
        raise ValueError(f"{gate} evidence reports non-passing status {status_val!r}")
    if data.get("ok") is not True and (status_val is None or str(status_val) not in allowed):
        raise ValueError(f"{gate} evidence has no passing ok/status field")

    if gate == "readiness":
        sid = data.get("server_id") or data.get("serverId")
        if sid is not None and sid != CANARY_SERVER_ID:
            raise ValueError(f"readiness evidence server_id {sid!r} != {CANARY_SERVER_ID!r}")
    if gate == "plugins":
        host = data.get("host")
        if host is not None and host != CANARY_HOST:
            raise ValueError(f"plugins evidence host {host!r} != {CANARY_HOST!r}")

    return {
        "status": "PASS",
        "sha256": digest,
        "file": path.name,
    }


def produce_receipt(
    *,
    rollout_id: str,
    pins_file: Path,
    evidence_paths: dict[str, Path],
    out_path: Path,
    host: str = CANARY_HOST,
    server_id: str = CANARY_SERVER_ID,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if not isinstance(rollout_id, str) or not rollout_id.strip():
        raise ValueError("rollout_id must be a non-empty string")
    if host != CANARY_HOST:
        raise ValueError(f"canary receipt host must be {CANARY_HOST!r}, got {host!r}")
    if server_id != CANARY_SERVER_ID:
        raise ValueError(f"canary receipt server_id must be {CANARY_SERVER_ID!r}, got {server_id!r}")

    pins = load_pins(pins_file)
    if "rollout_id" in pins and pins["rollout_id"] != rollout_id:
        raise ValueError(f"rollout_id {rollout_id!r} disagrees with pins file rollout_id {pins['rollout_id']!r}")

    evidence: dict[str, Any] = {}
    for gate in EVIDENCE_KEYS:
        if gate not in evidence_paths:
            raise ValueError(f"missing required evidence path for {gate!r}")
        evidence[gate] = _validate_evidence(gate, evidence_paths[gate])

    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "status": "PASS",
        "rollout_id": rollout_id,
        "host": CANARY_HOST,
        "server_id": CANARY_SERVER_ID,
        "produced_at": _format_utc(now or _utc_now()),
        **{key: pins[key] for key in PIN_KEYS},
        "evidence": evidence,
    }
    raw = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = _sha256_bytes(raw)
    _atomic_write_0600(out_path, raw)
    sha_path = out_path.with_name(out_path.name + ".sha256")
    _atomic_write_0600(sha_path, f"{digest}  {out_path.name}\n".encode("utf-8"))
    return receipt


def verify_receipt(
    *,
    receipt_path: Path,
    pins_file: Path,
    hold_file: Path,
    max_age_hours: float = 24.0,
    expect_rollout_id: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if max_age_hours <= 0:
        raise ValueError("max_age_hours must be > 0")

    if hold_file.exists() or hold_file.is_symlink():
        reason = "hold marker present"
        try:
            hold_data = json.loads(hold_file.read_text(encoding="utf-8"))
            if isinstance(hold_data, dict):
                who = hold_data.get("host") or "unknown"
                why = hold_data.get("reason") or "unspecified"
                when = hold_data.get("revoked_at") or "unknown"
                reason = f"revoked by {who} at {when}: {why}"
        except Exception:
            reason = f"unreadable hold marker at {hold_file}"
        raise ValueError(f"downstream admission revoked ({reason})")

    pins = load_pins(pins_file)
    receipt, digest = _read_regular_json(receipt_path, "canary receipt")

    sha_path = receipt_path.with_name(receipt_path.name + ".sha256")
    if sha_path.exists() or sha_path.is_symlink():
        sha_text = _read_regular_bytes(sha_path, "canary receipt sha256").decode("utf-8").strip()
        recorded = sha_text.split()[0] if sha_text else ""
        if recorded != digest:
            raise ValueError(f"canary receipt digest mismatch: file={digest}, recorded={recorded!r}")

    if receipt.get("schema") != SCHEMA:
        raise ValueError(f"unsupported receipt schema: {receipt.get('schema')!r}")
    if receipt.get("status") != "PASS":
        raise ValueError(f"canary receipt status is not PASS: {receipt.get('status')!r}")
    if receipt.get("host") != CANARY_HOST:
        raise ValueError(f"canary receipt host is not {CANARY_HOST!r}: {receipt.get('host')!r}")
    if receipt.get("server_id") != CANARY_SERVER_ID:
        raise ValueError(f"canary receipt server_id is not {CANARY_SERVER_ID!r}: {receipt.get('server_id')!r}")

    rollout_id = receipt.get("rollout_id")
    if not isinstance(rollout_id, str) or not rollout_id.strip():
        raise ValueError("canary receipt missing non-empty rollout_id")
    if expect_rollout_id is not None and rollout_id != expect_rollout_id:
        raise ValueError(f"rollout_id mismatch: receipt={rollout_id!r}, expected={expect_rollout_id!r}")
    if "rollout_id" in pins and rollout_id != pins["rollout_id"]:
        raise ValueError(f"rollout_id mismatch: receipt={rollout_id!r}, pins={pins['rollout_id']!r}")

    for key in PIN_KEYS:
        if receipt.get(key) != pins[key]:
            raise ValueError(f"pin mismatch for {key}: receipt={receipt.get(key)!r}, pins={pins[key]!r}")

    produced_at = _parse_utc(receipt.get("produced_at"))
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
        "rollout_id": rollout_id,
        "host": CANARY_HOST,
        "server_id": CANARY_SERVER_ID,
        "receipt_sha256": digest,
        "age_seconds": round(max(0.0, age_seconds), 2),
    }


def revoke_admission(
    *,
    hold_file: Path,
    host: str,
    reason: str,
    rollout_id: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("reason must be a non-empty string")
    marker: dict[str, Any] = {
        "schema": SCHEMA,
        "revoked": True,
        "host": host.strip(),
        "reason": reason.strip(),
        "revoked_at": _format_utc(now or _utc_now()),
    }
    if rollout_id:
        marker["rollout_id"] = rollout_id.strip()
    raw = (json.dumps(marker, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_0600(hold_file, raw)
    return marker


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_prod = sub.add_parser("produce", help="Verify all mac canary evidence and write signed-off PASS receipt.")
    p_prod.add_argument("--rollout-id", required=True)
    p_prod.add_argument("--pins-file", required=True, type=Path)
    p_prod.add_argument("--readiness-after", required=True, type=Path)
    p_prod.add_argument("--smoke-receipt", required=True, type=Path)
    p_prod.add_argument("--identity-compare", required=True, type=Path)
    p_prod.add_argument("--online-quit-receipt", required=True, type=Path)
    p_prod.add_argument("--plugin-inventory", required=True, type=Path)
    p_prod.add_argument("--out", required=True, type=Path)
    p_prod.add_argument("--host", default=CANARY_HOST)
    p_prod.add_argument("--server-id", default=CANARY_SERVER_ID)

    p_ver = sub.add_parser("verify", help="Fail-closed verification of the mac canary PASS receipt and hold state.")
    p_ver.add_argument("--receipt", required=True, type=Path)
    p_ver.add_argument("--pins-file", required=True, type=Path)
    p_ver.add_argument("--hold-file", required=True, type=Path)
    p_ver.add_argument("--max-age-hours", type=float, default=24.0)
    p_ver.add_argument("--expect-rollout-id", default=None)

    p_rev = sub.add_parser("revoke", help="Write an atomic 0600 hold marker that revokes downstream admission.")
    p_rev.add_argument("--hold-file", required=True, type=Path)
    p_rev.add_argument("--host", required=True)
    p_rev.add_argument("--reason", required=True)
    p_rev.add_argument("--rollout-id", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.cmd == "produce":
            result = produce_receipt(
                rollout_id=args.rollout_id,
                pins_file=args.pins_file,
                evidence_paths={
                    "readiness": args.readiness_after,
                    "smoke": args.smoke_receipt,
                    "identity": args.identity_compare,
                    "online_quit": args.online_quit_receipt,
                    "plugins": args.plugin_inventory,
                },
                out_path=args.out,
                host=args.host,
                server_id=args.server_id,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.cmd == "verify":
            result = verify_receipt(
                receipt_path=args.receipt,
                pins_file=args.pins_file,
                hold_file=args.hold_file,
                max_age_hours=args.max_age_hours,
                expect_rollout_id=args.expect_rollout_id,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.cmd == "revoke":
            result = revoke_admission(
                hold_file=args.hold_file,
                host=args.host,
                reason=args.reason,
                rollout_id=args.rollout_id,
            )
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
    except ValueError as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
