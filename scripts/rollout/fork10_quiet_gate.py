#!/usr/bin/env python3
"""Validate current-host ADE broadcast and quiescence evidence before cutover."""

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time
from uuid import UUID


MAX_AGE = 15 * 60
QUIET_STATUSES = {"idle", "closed", "error", "failed", "exited", "stopped", "completed"}
RECEIPT = "quiet-gate.json"


class QuietGateError(ValueError):
    pass


def private_json(path, *, fresh=True):
    if path != path.resolve():
        raise QuietGateError(f"{path.name} has a symlink in its path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        metadata = os.fstat(handle.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o077):
            raise QuietGateError(f"{path.name} must be a private regular file owned by this user")
        if fresh and not 0 <= time.time() - metadata.st_mtime <= MAX_AGE:
            raise QuietGateError(f"{path.name} is stale")
        raw = handle.read()
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise QuietGateError(f"{path.name} must contain a JSON object")
    return data, hashlib.sha256(raw).hexdigest()


def listing(result):
    if result.returncode != 0:
        raise QuietGateError("the local Paseo agent listing failed")
    rows = json.loads(result.stdout)
    if not isinstance(rows, list):
        raise QuietGateError("the local Paseo agent listing must be a record array")
    status = {}
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("id"), str)
                or not row["id"] or row["id"] in status
                or not isinstance(row.get("status"), str) or not row["status"]):
            raise QuietGateError("the local Paseo agent listing contains an invalid or duplicate row")
        work = row.get("backgroundWork")
        if work is not None:
            if not isinstance(work, dict):
                raise QuietGateError("the local Paseo agent listing contains malformed background work")
            count = work.get("count")
            running = work.get("runningCount", count)
            if type(count) is not int or type(running) is not int or not 0 <= running <= count:
                raise QuietGateError("the local Paseo agent listing contains malformed background work")
            if running:
                status[row["id"]] = "background work running"
                continue
        status[row["id"]] = row["status"]
    return status


def explicit_ruling(run, host_id, phase, *, fresh=True, message_id=None):
    name = "operator-proceed.json" if phase == "quiet" else "operator-console.json"
    path = run / name
    if not path.exists() and not path.is_symlink():
        return None
    ruling, digest = private_json(path, fresh=fresh)
    if (ruling.get("host_server_id_sha256") != host_id or ruling.get("phase") != phase
            or ruling.get("operator") != "djbclark"
            or (message_id is not None and ruling.get("message_id") != message_id)
            or not isinstance(ruling.get("authorization"), str)
            or not ruling["authorization"].strip()):
        raise QuietGateError(f"{name} lacks this host's explicit operator authorization")
    utc = dt.datetime.fromisoformat(ruling["utc"])
    if utc.utcoffset() is None or (fresh and not 0 <= (dt.datetime.now(dt.timezone.utc) - utc).total_seconds() <= MAX_AGE):
        raise QuietGateError(f"{name} must record current timezone-aware operator authorization")
    return digest


def ade_report(run, mode, *, fresh=True):
    report, digest = private_json(run / mode / "latest.json", fresh=fresh)
    if (report.get("mode") != mode or report.get("kind") not in {"complete", "progress"}
            or report.get("interval_seconds") != 180 or report.get("max_reports") != 3
            or report.get("leads")
            or any(not isinstance(report.get(key), list) for key in (
                "plan", "running", "pending", "caller_owned", "acknowledged",
                "local_tui_processes_without_paseo_id"))):
        raise QuietGateError(f"ADE {mode} evidence is incomplete or has the wrong scope")
    return report, digest


def report_readout(broadcast, quiet):
    return {
        "reports_complete": broadcast["kind"] == quiet["kind"] == "complete",
        "reported_running": len(quiet["running"]),
        "pending": len(set(broadcast["pending"]) | set(quiet["pending"])),
        "standalone": len(quiet["local_tui_processes_without_paseo_id"]),
    }


def validate_measured(readout):
    if not readout["reports_complete"] or any(readout[key] for key in (
            "reported_running", "pending", "standalone", "active", "unacknowledged")):
        raise QuietGateError("quiescence or notice coverage is incomplete; wait for the ADE reports or secure explicit operator approval")


def check_live(run, host_id, result, *, mac=False, override=False, fresh=True, message_id=None):
    status = listing(result)
    broadcast, broadcast_sha = ade_report(run, "broadcast", fresh=fresh)
    quiet, quiet_sha = ade_report(run, "quiet", fresh=fresh)
    proceed_sha = explicit_ruling(run, host_id, "quiet", fresh=fresh, message_id=message_id) if override else None
    console_sha = explicit_ruling(run, host_id, "console", fresh=fresh) if mac else None
    if mac and console_sha is None:
        raise QuietGateError("record the operator's console confirmation before requesting the Allow dialog")
    if override and proceed_sha is None:
        raise QuietGateError("missing explicit authorization for the requested quiescence override")
    readout = report_readout(broadcast, quiet)
    readout.update(
        active=sorted(agent for agent, state in status.items() if state not in QUIET_STATUSES),
        unacknowledged=sorted(
            {agent for agent, state in status.items() if state == "idle"} - set(broadcast["acknowledged"])
        ),
    )
    if not override:
        validate_measured(readout)
    return {
        "host_server_id_sha256": host_id,
        "run": str(run),
        "broadcast_sha256": broadcast_sha,
        "quiet_sha256": quiet_sha,
        "operator_proceed_sha256": proceed_sha,
        "operator_console_sha256": console_sha,
        "operator_message_id": message_id,
        "readout": readout,
    }


def receipt_binding(receipt):
    data = {key: value for key, value in receipt.items() if key != "utc"}
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


def verified_receipt(run, host_id, *, fresh=False):
    receipt, _ = private_json(run / RECEIPT, fresh=fresh)
    if receipt.get("host_server_id_sha256") != host_id or receipt.get("run") != str(run):
        raise QuietGateError("quiescence receipt belongs to another host or run")
    reports = {}
    for mode in ("broadcast", "quiet"):
        reports[mode], digest = ade_report(run, mode, fresh=False)
        if digest != receipt.get(f"{mode}_sha256"):
            raise QuietGateError(f"ADE {mode} report changed since the quiescence gate")
    for name, phase in (("proceed", "quiet"), ("console", "console")):
        expected = receipt[f"operator_{name}_sha256"]
        if expected is not None:
            message_id = receipt.get("operator_message_id") if name == "proceed" else None
            actual = explicit_ruling(run, host_id, phase, fresh=False, message_id=message_id)
            if actual != expected:
                raise QuietGateError(f"operator {name} evidence changed since the quiescence gate")
    readout = receipt["readout"]
    if (not isinstance(readout, dict)
            or any(readout.get(k) != v for k, v in report_readout(reports["broadcast"], reports["quiet"]).items())
            or any(not isinstance(readout.get(key), list) for key in ("active", "unacknowledged"))):
        raise QuietGateError("quiescence receipt contradicts the ADE reports")
    if receipt["operator_proceed_sha256"] is None:
        validate_measured(readout)
    return receipt


def same_live_evidence(expected, observed):
    if receipt_binding(expected) != receipt_binding(observed):
        raise QuietGateError("quiescence evidence or the affected agent list changed")


def describe(readout):
    return (f"{len(readout['active'])} live active, {readout['reported_running']} ADE running, "
            f"{readout['pending']} pending, {readout['standalone']} standalone, "
            f"{len(readout['unacknowledged'])} unacknowledged idle agents")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--paseo-home", required=True, type=Path)
    parser.add_argument("--paseo-cli", required=True, type=Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--operator-message-id", type=UUID)
    args = parser.parse_args()
    try:
        run = args.run_dir.absolute()
        if (run != run.resolve() or not run.is_dir() or run.stat().st_uid != os.getuid()
                or stat.S_IMODE(run.stat().st_mode) != 0o700):
            raise QuietGateError("use a private host-local run directory with mode 0700")
        host_file = args.paseo_home / "server-id"
        if not host_file.is_file() or host_file.is_symlink():
            raise QuietGateError("the service user's server-id file is missing")
        host_id = hashlib.sha256(host_file.read_bytes()).hexdigest()
        result = subprocess.run(
            [str(args.paseo_cli), "ls", "-g", "--json", "--background", "--home", str(args.paseo_home)],
            env={key: value for key, value in os.environ.items() if not key.startswith("PASEO_")},
            capture_output=True, text=True, timeout=60,
        )
        message_id = str(args.operator_message_id) if args.operator_message_id else None
        if args.check:
            expected = verified_receipt(run, host_id, fresh=True)
            if expected["operator_message_id"] != message_id or expected["operator_console_sha256"] is not None:
                raise QuietGateError("Linux check requires the same authorized operator message ID")
        record = check_live(run, host_id, result, override=message_id is not None,
                            fresh=not args.check, message_id=message_id)
        override_notice = None
        if message_id is not None:
            override_notice = f"QUIET OVERRIDE, operator message {message_id}: {describe(record['readout'])}."
        if args.check:
            same_live_evidence(expected, record)
            print(override_notice or "QUIET PASS. The current host still meets the recorded gate.")
            return 0
        receipt = run / RECEIPT
        fd = os.open(receipt, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(record, handle)
        print(override_notice or "QUIET PASS. Run the supervisor-aware drain now.")
        return 0
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError) as error:
        print(f"QUIET STOP {error}", file=os.sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
