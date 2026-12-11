#!/usr/bin/env python3
"""Read the legacy Paseo queue from the running supervisor's actual home."""

import argparse
import json
import os
import pwd
import stat
import subprocess
import sys
from pathlib import Path

MAX_INBOX_BYTES = 72 * 1024 * 1024


def command(*argv):
    result = subprocess.run(argv, check=True, capture_output=True, text=True, timeout=12)
    return result.stdout


def systemd_profile():
    data = command(
        "systemctl", "show", "paseo.service", "-p", "ActiveState", "-p", "MainPID", "-p", "User"
    )
    unit = dict(line.split("=", 1) for line in data.splitlines() if "=" in line)
    pid = int(unit.get("MainPID", "0"))
    if unit.get("ActiveState") != "active" or pid <= 1:
        raise ValueError("paseo.service does not have an active supervisor")
    if unit.get("User") != pwd.getpwuid(os.geteuid()).pw_name:
        raise ValueError("run as the Paseo service user")
    prefix = b"PASEO_HOME="
    environ = Path(f"/proc/{pid}/environ").read_bytes()
    homes = [entry[len(prefix):] for entry in environ.split(b"\0") if entry.startswith(prefix)]
    if len(homes) != 1:
        raise ValueError("could not identify the supervisor's PASEO_HOME")
    return Path(os.fsdecode(homes[0])), pid


def mac_profile(cli):
    status = json.loads(command(str(cli), "daemon", "status", "--json"))
    if status.get("localDaemon") != "running" or status.get("connectedDaemon") != "reachable":
        raise ValueError("the selected local macOS supervisor is not running and reachable")
    pid = status.get("pid")
    home = status.get("home")
    if not isinstance(pid, int) or pid <= 1 or not isinstance(home, str) or not home:
        raise ValueError("daemon status did not identify the local supervisor and home")
    return Path(home), pid


def read_inbox(home):
    if not home.is_absolute() or not home.is_dir():
        raise ValueError("the supervisor's PASEO_HOME is not an existing absolute directory")
    file = home / "agent-messages" / "pending-inboxes.json"
    try:
        fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return file, "absent", 0
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_INBOX_BYTES:
            raise ValueError("legacy inbox must be a regular file within the old size limit")
        data = handle.read(MAX_INBOX_BYTES + 1)
        after = os.fstat(handle.fileno())
    current = file.lstat()
    signature = lambda item: (item.st_dev, item.st_ino, item.st_mtime_ns, item.st_size)
    if signature(before) != signature(after) or signature(after) != signature(current):
        raise ValueError("legacy inbox changed while it was being read")
    if len(data) > MAX_INBOX_BYTES:
        raise ValueError("legacy inbox exceeded the old size limit")
    rows = json.loads(data) if data else []
    if not isinstance(rows, list):
        raise ValueError("legacy inbox is not a JSON array")
    return file, "present", len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("systemd", "mac"))
    parser.add_argument("--mac-cli", type=Path, default=Path("/Applications/Paseo.app/Contents/Resources/bin/paseo"))
    args = parser.parse_args()
    lookup = systemd_profile if args.platform == "systemd" else lambda: mac_profile(args.mac_cli)
    try:
        home, pid = lookup()
        file, state, rows = read_inbox(home)
        if lookup() != (home, pid):
            raise ValueError("the supervisor changed during the check")
    except subprocess.CalledProcessError as error:
        print(json.dumps({"status": "error", "reason": f"supervisor command exited {error.returncode}"}))
        return 2
    except (OSError, subprocess.TimeoutExpired, ValueError) as error:
        print(json.dumps({"status": "error", "reason": str(error)}))
        return 2
    print(json.dumps({
        "status": "hold" if rows else "eligible",
        "supervisor_pid": pid,
        "paseo_home": str(home),
        "legacy_file": str(file),
        "file_state": state,
        "rows": rows,
    }))
    return int(rows != 0)


if __name__ == "__main__":
    sys.exit(main())
