#!/usr/bin/env python3
"""Capture or compare macOS Paseo identity without printing key material."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys

RELAY_FIELDS = (
    "enabled", "endpoint", "publicEndpoint", "useTls", "publicUseTls", "requireProtectedSecurity",
)
IDENTITY_FIELDS = (
    "server_id", "paseo_home", "relay", "server_id_sha256", "relay_keypair_sha256",
    "pairing_identity_sha256",
)
STATUS_PROBE = """
import { connectToDaemon } from "./packages/cli/src/utils/client.ts";
const home = process.argv[2];
const client = await connectToDaemon({target: {kind: "instance", home}, timeout: 10000});
try {
  const {serverId, version, relay} = await client.getDaemonStatus({
    includeProviders: false, timeout: 10000,
  });
  process.stdout.write(JSON.stringify({serverId, version, relay}));
} finally {
  await client.close();
}
"""


def json_command(argv, *, cwd=None, stdin=None):
    result = subprocess.run(
        argv, cwd=cwd, input=stdin, capture_output=True, timeout=25, text=True, check=True
    )
    return json.loads(result.stdout)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def digest_json(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def get_status(cli):
    status = json_command([str(cli), "daemon", "status", "--json"])
    if status.get("localDaemon") != "running" or status.get("connectedDaemon") != "reachable":
        raise ValueError("the local supervisor is not running and reachable")
    return status


def capture(cli, worktree):
    local = get_status(cli)
    home = Path(local["home"])
    if not home.is_absolute() or not home.is_dir():
        raise ValueError("daemon status did not identify an existing PASEO_HOME")
    detail = local
    if not isinstance(local.get("relay"), dict):
        detail = json_command(
            ["node", "--import", "tsx", "--input-type=module", "-", str(home)],
            cwd=worktree,
            stdin=STATUS_PROBE,
        )
    if detail.get("serverId") != local.get("serverId"):
        raise ValueError("daemon status probes disagree on server identity")
    relay = {field: detail["relay"][field] for field in RELAY_FIELDS}
    keypair = (home / "daemon-keypair.json").read_bytes()
    public_key = json.loads(keypair)["publicKeyB64"]
    stored_id = (home / "server-id").read_bytes()
    server_id = local["serverId"]
    if stored_id.decode().strip() != server_id:
        raise ValueError("server-id file disagrees with the live daemon")
    agents = json_command([str(cli), "ls", "-g", "--json"])
    agent_ids = sorted(record["id"] for record in agents)
    again = get_status(cli)
    if any(again.get(field) != local.get(field) for field in ("pid", "home", "serverId", "daemonVersion")):
        raise ValueError("the selected supervisor changed during the capture")
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "observed_at": now_utc,
        "captured_at_utc": now_utc,
        "hostname": socket.gethostname(),
        "server_id": server_id,
        "daemon_version": local["daemonVersion"],
        "fork_build": local.get("forkBuild"),
        "paseo_home": str(home),
        "supervisor_pid": local["pid"],
        "supervisor": {"pid": local["pid"]},
        "relay": relay,
        "server_id_sha256": digest(stored_id),
        "relay_keypair_sha256": digest(keypair),
        "pairing_identity_sha256": digest_json(
            {"server_id": server_id, "public_key": public_key, "relay": relay}
        ),
        "agent_count": len(agent_ids),
        "agent_ids_sha256": digest_json(agent_ids),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=Path("/Applications/Paseo.app/Contents/Resources/bin/paseo"))
    parser.add_argument("--worktree", type=Path, required=True, help="Paseo source checkout with built workspace dependencies")
    parser.add_argument("--compare", type=Path, help="baseline JSON to compare")
    args = parser.parse_args()
    try:
        identity = capture(args.cli, args.worktree)
        if args.compare:
            baseline = json.loads(args.compare.read_text())
            changes = [key for key in IDENTITY_FIELDS if baseline[key] != identity[key]]
            matched = not changes
            print(json.dumps({
                "ok": matched,
                "match": matched,
                "status": "same" if matched else "mismatch",
                "observed_at": identity["observed_at"],
                "server_id": identity["server_id"],
                "paseo_home": identity["paseo_home"],
                "supervisor_pid": identity["supervisor_pid"],
                "supervisor": identity["supervisor"],
                "daemon_version": identity["daemon_version"],
                "fork_build": identity.get("fork_build"),
                "differences": changes,
            }))
            return int(bool(changes))
        print(json.dumps(identity, indent=2))
        return 0
    except (KeyError, OSError, ValueError, subprocess.SubprocessError, TypeError) as error:
        print(json.dumps({"status": "error", "error_type": type(error).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
