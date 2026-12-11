#!/usr/bin/env python3
"""Capture and wait for the macOS Paseo supervisor's readiness publication."""

import argparse
import contextlib
import datetime
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from typing import NamedTuple


INTERVAL_SECONDS = 5
WARN_SECONDS = 120
TIMEOUT_SECONDS = 300
LOG_LIMIT = 32 * 1024 * 1024
ROTATED_LOG = re.compile(r"\d{8}-\d{4}-\d{2}-daemon\.log")
SUPERVISOR_TITLE = "Paseo Supervisor"
WORKER_TITLE = "Paseo Daemon"
FAILURES = ("Worker exited", "Worker crashed", "Worker spawn failed",
            "Worker ready callback failed", "Worker exit callback failed",
            "Worker IPC channel disconnected", "Worker requested restart",
            "Restart requested", "Supervisor shutdown requested")


class ReadinessError(RuntimeError):
    pass


class Process(NamedTuple):
    pid: int
    ppid: int
    started: int
    command: str


def processes():
    result = subprocess.run(
        ["/bin/ps", "-axww", "-o", "pid=,ppid=,uid=,lstart=,command="],
        capture_output=True, text=True, check=True, timeout=INTERVAL_SECONDS,
        env={**os.environ, "LC_ALL": "C"},
    )
    selected = []
    for line in result.stdout.splitlines():
        parts = line.split(maxsplit=8)
        if len(parts) != 9 or int(parts[2]) != os.getuid():
            continue
        command = parts[8].rstrip()
        if command not in (SUPERVISOR_TITLE, WORKER_TITLE):
            continue
        start = time.strptime(" ".join(parts[3:8]), "%a %b %d %H:%M:%S %Y")
        selected.append(Process(int(parts[0]), int(parts[1]), int(time.mktime(start)), command))
    return selected


@contextlib.contextmanager
def checked_open(path, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or (private and stat.S_IMODE(info.st_mode) != 0o600)):
            raise ReadinessError(f"unexpected ownership, file type or permissions for {path.name}")
        yield handle, info


def read_capture(path):
    with checked_open(path, private=True) as (handle, _):
        return json.load(handle)


def read_lock(home):
    try:
        with checked_open(home / "paseo.pid") as (handle, _):
            lock = json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}
    if not isinstance(lock, dict) or type(lock.get("pid")) is not int:
        raise ReadinessError("invalid Paseo supervisor lock")
    return lock


def log_position(home):
    with checked_open(home / "daemon.log") as (_, info):
        return {"device": info.st_dev, "inode": info.st_ino, "offset": info.st_size}


def read_segment(handle, info, offset, limit):
    if type(offset) is not int or not 0 <= offset <= info.st_size or info.st_size - offset > limit:
        raise ReadinessError("daemon.log was truncated or exceeded the readiness scan bound")
    handle.seek(offset)
    data = handle.read(info.st_size - offset)
    if len(data) != info.st_size - offset:
        raise ReadinessError("daemon.log was truncated during the readiness scan")
    return data


def lifecycle_bytes(home, cursor):
    anchor = (cursor["device"], cursor["inode"])
    with checked_open(home / "daemon.log") as (current, info):
        endpoint = (info.st_dev, info.st_ino)
        if endpoint == anchor:
            return read_segment(current, info, cursor["offset"], LOG_LIMIT)
        siblings = sorted(p for p in home.glob("*-daemon.log") if ROTATED_LOG.fullmatch(p.name))
        data = bytearray()
        anchored = False
        for path in siblings:
            with checked_open(path) as (handle, rotated):
                key = (rotated.st_dev, rotated.st_ino)
                if key == endpoint:
                    break  # The current file rotated again after we opened it.
                if not anchored:
                    if key != anchor:
                        continue
                    anchored = True
                    offset = cursor["offset"]
                else:
                    offset = 0
                data.extend(read_segment(handle, rotated, offset, LOG_LIMIT - len(data)))
        if not anchored:
            raise ReadinessError("daemon.log changed and the captured inode was not retained")
        data.extend(read_segment(current, info, 0, LOG_LIMIT - len(data)))
        return data


def lifecycle_records(home, cursor, permitted_tail=False):
    data = lifecycle_bytes(home, cursor)
    rows = []
    for line in data.split(b"\n")[:-1]:
        try:
            entry = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError):
            # Worker stdout may contain non-JSON output. A malformed supervisor
            # record must never make a failed activation look healthy.
            if b"DaemonRunner" in line and not permitted_tail:
                raise ReadinessError("malformed supervisor lifecycle record") from None
            continue
        if isinstance(entry, dict) and entry.get("name") == "DaemonRunner":
            if type(entry.get("pid")) is not int or not isinstance(entry.get("msg"), str):
                raise ReadinessError("invalid supervisor lifecycle record")
            try:
                when = datetime.datetime.fromisoformat(entry["time"].replace("Z", "+00:00"))
                if when.tzinfo is None:
                    raise ValueError
            except (KeyError, AttributeError, ValueError):
                raise ReadinessError("invalid supervisor lifecycle timestamp") from None
            rows.append((entry["pid"], entry["msg"], when.timestamp()))
    return rows


def capture(home, allow_stopped=False):
    if not home.is_absolute() or home.stat().st_uid != os.getuid():
        raise ReadinessError("use the verified absolute Paseo home as the service account")
    lock = read_lock(home)
    procs = processes()
    supervisors = [p for p in procs if p.command == SUPERVISOR_TITLE]
    old = next((p for p in supervisors if p.pid == lock.get("pid")), None)
    workers = [p for p in procs if old and p.ppid == old.pid and p.command == WORKER_TITLE]
    if len(workers) > 1:
        raise ReadinessError("multiple workers under the pre-activation supervisor")
    cursor = log_position(home)
    if old is None:
        if not allow_stopped or procs:
            raise ReadinessError("cannot capture the active supervisor of the selected Paseo home")
        restarts = None
    else:
        # macOS has no systemd NRestarts counter. Preserve the number of
        # respawns for this PID in the retained log, excluding its initial spawn.
        historical = dict(cursor, offset=max(0, cursor["offset"] - LOG_LIMIT // 2))
        rows = lifecycle_records(home, historical, permitted_tail=True)
        spawns = sum(pid == old.pid and msg == "Spawning worker" for pid, msg, _ in rows)
        restarts = spawns - 1 if spawns else None
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "paseo_home": str(home), "captured": time.time(),
        "observed_at": now_utc,
        "server_id": lock.get("serverId").strip() if isinstance(lock.get("serverId"), str) and lock.get("serverId").strip() else None,
        "supervisor": old._asdict() if old else None, "observed_worker_restarts": restarts,
        "worker": workers[0]._asdict() if workers else None,
        "launch": time.time(), "cursor": log_position(home),
    }


def arm(home, before):
    validate_capture(home, before)
    # Restoring the stopped profile replaces daemon.log. Read the new inode
    # before opening the app, while retaining the original supervisor identity.
    return dict(before, launch=time.time(), cursor=log_position(home))


def validate_capture(home, before):
    if not home.is_absolute() or home.stat().st_uid != os.getuid():
        raise ReadinessError("use the verified absolute Paseo home as the service account")
    if before["paseo_home"] != str(home) or not 0 < before["captured"] <= before["launch"] <= time.time():
        raise ReadinessError("readiness capture has the wrong home or invalid timestamps")
    if before["supervisor"] is not None:
        old = Process(**before["supervisor"])
        if old.pid <= 1 or old.started <= 0 or old.command != SUPERVISOR_TITLE:
            raise ReadinessError("invalid pre-activation supervisor identity")


def wait_ready(home, before, probe=processes, mono=time.monotonic, sleep=time.sleep):
    validate_capture(home, before)
    old = Process(**before["supervisor"]) if before["supervisor"] else None
    deadline = mono() + TIMEOUT_SECONDS
    supervisor = worker = None
    while mono() < deadline:
        rows = [record for record in lifecycle_records(home, before["cursor"])
                if old is None or record[0] != old.pid]
        starts = [pid for pid, msg, _ in rows if msg.startswith("Starting daemon worker")]
        spawn_count = sum(msg == "Spawning worker" for _, msg, _ in rows)
        if (len(starts) > 1 or spawn_count > 1
                or len({pid for pid, _, _ in rows}) > 1
                or any(msg.startswith(FAILURES) for _, msg, _ in rows)):
            raise ReadinessError("a new supervisor or worker exited or restarted during activation")
        lock = read_lock(home)
        procs = probe()
        pid = rows[0][0] if rows else lock.get("pid")
        candidate = next((p for p in procs if p.pid == pid and p.command == SUPERVISOR_TITLE), None)
        if lock.get("pid") == (old.pid if old else None) and lock.get("pid") is not None:
            raise ReadinessError("the pre-activation supervisor still owns the readiness lock")
        if rows and candidate is None:
            # The log is read before ps. A startup record whose supervisor no
            # longer exists cannot be a slow worker initialization.
            raise ReadinessError("the new supervisor exited before publishing readiness")
        if supervisor is not None and candidate != supervisor:
            raise ReadinessError("the new supervisor exited or changed during the readiness wait")
        if candidate is not None:
            if candidate.started < int(before["launch"]) or (
                    old is not None and (candidate.pid == old.pid or candidate.started <= old.started)):
                raise ReadinessError("the activation did not start a new supervisor")
            supervisor = candidate
            children = [p for p in procs if p.ppid == supervisor.pid and p.command == WORKER_TITLE]
            next_worker = children[0] if len(children) == 1 else None
            if len(children) > 1 or (worker is not None and next_worker != worker):
                raise ReadinessError("the worker exited or changed during the readiness wait")
            worker = next_worker
        published = lock.get("pid") == pid and all(
            isinstance(lock.get(key), str) and lock[key].strip() for key in ("listen", "serverId")
        )
        ready_at = [when for row_pid, msg, when in rows if row_pid == pid and msg == "Worker ready"]
        if len(ready_at) > 1:
            raise ReadinessError("the worker published readiness more than once in this activation")
        if (supervisor and worker and published and starts == [supervisor.pid] and spawn_count == 1
                and ready_at and mono() < deadline):
            elapsed = ready_at[0] - supervisor.started
            if not 0 <= elapsed <= TIMEOUT_SECONDS:
                raise ReadinessError("the worker's recorded publication was outside its 300 s activation window")
            now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            return {
                "ok": True,
                "observed_at": now_utc,
                "server_id": lock["serverId"].strip(),
                "listen": lock["listen"].strip(),
                "paseo_home": str(home),
                "before_supervisor": (
                    {"pid": old.pid, "start_time": old.started} if old else None
                ),
                "after_supervisor": {
                    "pid": supervisor.pid,
                    "start_time": supervisor.started,
                    "worker_pid": worker.pid,
                },
                "supervisor_pid": supervisor.pid, "supervisor_start_epoch": supervisor.started,
                "worker_pid": worker.pid, "worker_start_epoch": worker.started,
                "restarts": 0,
                "worker_restarts": 0, "observed_after_start_seconds": round(elapsed, 1),
                "observed_utc": now_utc,
            }
        remaining = deadline - mono()
        if remaining > 0:
            sleep(min(INTERVAL_SECONDS, remaining))
    raise ReadinessError(f"the new supervisor did not publish readiness within {TIMEOUT_SECONDS} s")


def warning(ready):
    elapsed = ready["observed_after_start_seconds"]
    return f"READY WARN supervisor publication was observed after {elapsed:.1f} s" if elapsed > WARN_SECONDS else ""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paseo-home", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--capture", action="store_true")
    action.add_argument("--before", type=Path)
    parser.add_argument("--allow-stopped", action="store_true")
    args = parser.parse_args(argv)
    if args.allow_stopped and not args.capture:
        parser.error("--allow-stopped requires --capture")
    try:
        if args.capture:
            print(json.dumps(capture(args.paseo_home, args.allow_stopped)))
        else:
            ready = wait_ready(args.paseo_home, read_capture(args.before))
            if notice := warning(ready):
                print(notice, file=sys.stderr)
            print(json.dumps({"status": "ready", **ready}))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, ReadinessError) as error:
        print(f"READY STOP {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
