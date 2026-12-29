#!/usr/bin/env python3
"""Wait for the active Linux Paseo supervisor to publish its endpoint."""

import argparse
import datetime
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from typing import NamedTuple


INTERVAL_SECONDS = 5
WARN_SECONDS = 120
TIMEOUT_SECONDS = 300


class ReadinessError(RuntimeError):
    pass


class ReadinessInputError(RuntimeError):
    pass


class Supervisor(NamedTuple):
    pid: int
    start_usec: int
    restarts: int


def service_fields():
    result = subprocess.run(
        ["systemctl", "show", "paseo.service", "-p", "ActiveState", "-p", "SubState",
         "-p", "MainPID", "-p", "ExecMainStartTimestampMonotonic", "-p", "NRestarts"],
        capture_output=True, text=True, check=True, timeout=INTERVAL_SECONDS,
    )
    return dict(line.split("=", 1) for line in result.stdout.splitlines())


def supervisor_from(fields):
    return Supervisor(
        int(fields["MainPID"]), int(fields["ExecMainStartTimestampMonotonic"]), int(fields["NRestarts"])
    )


def active_supervisor():
    fields = service_fields()
    if fields["ActiveState"] != "active" or fields["SubState"] != "running":
        raise ReadinessError(f"paseo.service is {fields['ActiveState']}/{fields['SubState']}")
    state = supervisor_from(fields)
    if state.pid <= 1 or state.start_usec <= 0:
        raise ReadinessError("systemd did not report a running Paseo supervisor")
    return state


def ensure_service_home(paseo_home, pid):
    if pid <= 1:
        return
    values = (Path("/proc") / str(pid) / "environ").read_bytes().split(b"\0")
    if b"PASEO_HOME=" + os.fsencode(paseo_home) not in values:
        raise ReadinessInputError("use the active supervisor's verified PASEO_HOME")


def capture_before(paseo_home):
    state = supervisor_from(service_fields())
    ensure_service_home(paseo_home, state.pid)
    log = (paseo_home / "daemon.log").stat()
    return {
        "paseo_home": str(paseo_home), "supervisor": state._asdict(),
        "log_device": log.st_dev, "log_inode": log.st_ino, "log_offset": log.st_size,
    }


def lifecycle_events(paseo_home, before):
    try:
        with (paseo_home / "daemon.log").open("rb") as log:
            info = os.fstat(log.fileno())
            offset = before["log_offset"]
            if (info.st_dev, info.st_ino) != (before["log_device"], before["log_inode"]) or info.st_size < offset:
                raise ReadinessInputError("daemon.log changed since the pre-activation capture")
            log.seek(offset)
            data = log.read(info.st_size - offset)
    except OSError as error:
        raise ReadinessInputError(f"could not read the captured daemon log: {error.strerror}") from error
    events = []
    for line in data.split(b"\n"):
        try:
            entry = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(entry, dict) or entry.get("name") != "DaemonRunner":
            continue
        pid = entry.get("pid")
        if type(pid) is not int or pid == before["supervisor"]["pid"]:
            continue
        msg = entry.get("msg")
        if not isinstance(msg, str):
            continue
        if msg.startswith("Starting daemon worker"):
            event = "worker_start"
        elif msg == "Worker ready":
            event = "worker_ready"
        elif msg.startswith(("Worker exited", "Worker crashed", "Worker spawn failed", "Worker ready callback failed")):
            event = "worker_failure"
        else:
            continue
        utc = entry.get("time")
        if not isinstance(utc, str):
            continue
        try:
            datetime.datetime.fromisoformat(utc)
        except ValueError:
            continue
        events.append({"event": event, "supervisor_pid": pid, "utc": utc})
    return events


def endpoint_is_published(lock_path, pid):
    try:
        fd = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    with os.fdopen(fd, "rb") as handle:
        metadata = os.fstat(handle.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid():
            raise ReadinessInputError("paseo.pid must be a regular file owned by the Paseo service user")
        try:
            lock = json.load(handle)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
    return (
        isinstance(lock, dict)
        and lock.get("pid") == pid
        and all(isinstance(lock.get(key), str) and lock[key].strip() for key in ("listen", "serverId"))
    )


def validate_new_supervisor(original, before):
    previous = Supervisor(**before["supervisor"])
    if original.start_usec <= previous.start_usec or original.pid == previous.pid:
        raise ReadinessError("paseo.service still has the pre-activation supervisor")
    if original.restarts:
        raise ReadinessError(f"paseo.service already restarted {original.restarts} time(s) after activation")


def wait_ready(paseo_home, before, observe):
    observe()
    original = active_supervisor()
    validate_new_supervisor(original, before)
    ensure_service_home(paseo_home, original.pid)
    deadline = time.monotonic() + TIMEOUT_SECONDS
    lock_path = paseo_home / "paseo.pid"
    while time.monotonic() <= deadline:
        observe()
        if active_supervisor() != original:
            raise ReadinessError("paseo.service restarted while waiting for readiness")
        if endpoint_is_published(lock_path, original.pid):
            observe()
            if active_supervisor() != original:
                raise ReadinessError("paseo.service restarted while checking readiness")
            observed = time.monotonic()
            if observed <= deadline:
                return original, observed - original.start_usec / 1_000_000
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(INTERVAL_SECONDS, remaining))
    raise ReadinessError(f"the current supervisor did not publish readiness within {TIMEOUT_SECONDS} s")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paseo-home", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", action="store_true")
    mode.add_argument("--before", type=Path)
    args = parser.parse_args(argv)
    try:
        if not args.paseo_home.is_absolute() or args.paseo_home.stat().st_uid != os.getuid():
            raise ReadinessInputError("run as the Paseo service user with an absolute service home")
        if args.capture:
            print(json.dumps(capture_before(args.paseo_home)))
            return 0
        before = json.loads(args.before.read_bytes())
        if before["paseo_home"] != str(args.paseo_home):
            raise ReadinessInputError("the pre-activation capture belongs to another Paseo home")
        seen = set()

        def observe():
            events = lifecycle_events(args.paseo_home, before)
            for entry in events:
                key = tuple(entry.values())
                if key not in seen:
                    print(json.dumps(entry), file=sys.stderr, flush=True)
                    seen.add(key)
            if any(entry["event"] == "worker_failure" for entry in events):
                raise ReadinessError("a Paseo worker stopped or failed after activation")

        state, elapsed = wait_ready(args.paseo_home, before, observe)
    except (ReadinessError, subprocess.SubprocessError) as error:
        print(f"READY STOP {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, ReadinessInputError) as error:
        print(f"READY INPUT {error}", file=sys.stderr)
        return 2
    if elapsed > WARN_SECONDS:
        print(f"READY WARN supervisor publication was observed after {elapsed:.1f} s", file=sys.stderr)
    print(json.dumps({
        "status": "ready",
        "supervisor_pid": state.pid,
        "nrestarts": state.restarts,
        "observed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "observed_after_start_seconds": round(elapsed, 1),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
