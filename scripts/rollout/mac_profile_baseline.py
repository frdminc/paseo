#!/usr/bin/env python3
"""Read a Mac's live Paseo baseline without editing any profile or desktop files."""

import argparse
import base64
import hashlib
import json
import plistlib
import socket
import sqlite3
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def cli_json(cli, *args):
    call = subprocess.run([str(cli), *args, "--json"], capture_output=True, text=True, timeout=45, check=True)
    return json.loads(call.stdout)


def sqlite_profile(db):
    if not db.is_file():
        return {"present": False}
    wal = db.with_name(db.name + "-wal")
    shm = db.with_name(db.name + "-shm")
    if wal.exists() and not shm.exists():
        return {"present": True, "quick_check": "deferred: read-only check requires the existing SHM file"}
    connection = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=3)
    try:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")
        checked = [row[0] for row in connection.execute("PRAGMA quick_check")]
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        tables = [row[0] for row in connection.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table' AND name LIKE '%timeline%' ORDER BY name"
        )]
        counts = {}
        for name in tables:
            ident = '"' + name.replace('"', '""') + '"'
            counts[name] = connection.execute(f"SELECT count(*) FROM {ident}").fetchone()[0]
        return {
            "present": True,
            "quick_check": "ok" if checked == ["ok"] else "failed",
            "user_version": version,
            "timeline_counts": counts,
            "wal_present": wal.exists(),
            "shm_present": shm.exists(),
        }
    finally:
        connection.close()


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--app",
        type=Path,
        default=Path("/Applications/Paseo.app"),
        help="Installed Paseo.app bundle path",
    )
    parser.add_argument(
        "--cli",
        type=Path,
        default=None,
        help="Optional override for Paseo CLI binary (default: <app>/Contents/Resources/bin/paseo)",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    app = args.app
    cli = args.cli if args.cli is not None else (app / "Contents/Resources/bin/paseo")

    status = cli_json(cli, "daemon", "status")
    if status.get("localDaemon") != "running" or status.get("connectedDaemon") != "reachable":
        raise SystemExit("The installed CLI could not verify its running local supervisor.")
    home = Path(status["home"])
    if not home.is_absolute() or not home.is_dir():
        raise SystemExit("The live Paseo home is missing or invalid.")
    agent_rows = cli_json(cli, "ls", "-a", "-g", "--background", "--home", str(home))
    agent_ids = sorted({row["id"] for row in agent_rows})
    archived_ids = sorted({row["id"] for row in agent_rows if row.get("archived") is True or row.get("archivedAt")})
    config = home / "config.json"
    relay_pref = json.loads(config.read_bytes()).get("daemon", {}).get("relay", {})
    key_file = home / "daemon-keypair.json"
    public_key = json.loads(key_file.read_bytes())["publicKeyB64"]
    key_fingerprint = hashlib.sha256(base64.b64decode(public_key, validate=True)).hexdigest()
    id_file = home / "server-id"
    if id_file.read_text().strip() != status["serverId"]:
        raise SystemExit("Live server ID and on-disk server ID differ.")
    try:
        plugins = cli_json(cli, "plugin", "ls", "--home", str(home))
        if isinstance(plugins, dict):
            plugins = plugins.get("plugins", [])
        plugin_state = [
            {
                k: row[k]
                for k in ("id", "name", "state", "status", "builtin", "builtIn", "enabled")
                if k in row and isinstance(row[k], (str, bool))
            }
            for row in plugins
            if isinstance(row, dict)
        ]
    except (subprocess.SubprocessError, ValueError):
        plugin_state = None
    userdata = home.parent / "Library/Application Support/Paseo"
    settings = userdata / "desktop-settings.json"
    cache = home.parent / "Library/Caches/@getpaseodesktop-updater/pending"
    updater = {}
    if cache.is_dir() and not cache.is_symlink():
        for item in sorted(cache.iterdir()):
            if stat.S_ISREG(item.lstat().st_mode):
                updater[item.name] = digest(item)
    plist = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    signed = subprocess.run(
        ["/usr/bin/codesign", "-dv", "--verbose=4", str(app)],
        capture_output=True,
        text=True,
        timeout=12,
        check=True,
    )
    bundle = {}
    for line in signed.stderr.splitlines():
        if line.startswith(("TeamIdentifier=", "CDHash=")):
            key, val = line.split("=", 1)
            bundle[key] = val
        elif line.startswith("Authority=") and "Authority" not in bundle:
            bundle["Authority"] = line.split("=", 1)[1]
    database = sqlite_profile(home / "paseo.db")
    second = cli_json(cli, "daemon", "status")
    for key in ("serverId", "home", "pid", "daemonVersion"):
        if status.get(key) != second.get(key):
            raise SystemExit("The selected local daemon changed during the baseline.")
    print(
        json.dumps(
            {
                "captured_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "hostname": socket.gethostname(),
                "server_id": status["serverId"],
                "daemon_version": status["daemonVersion"],
                "paseo_home": str(home),
                "listen": status["listen"],
                "supervisor_pid": status["pid"],
                "configured_relay_enabled": relay_pref.get("enabled"),
                "config_sha256": digest(config),
                "server_id_sha256": digest(id_file),
                "relay_keypair_sha256": digest(key_file),
                "relay_public_key_sha256": key_fingerprint,
                "agent_ids": agent_ids,
                "archived_agent_ids": archived_ids,
                "agent_record_fields": sorted(agent_rows[0].keys()) if agent_rows else [],
                "sqlite": database,
                "plugin_state": plugin_state,
                "desktop_userdata_present": userdata.is_dir(),
                "desktop_settings_sha256": digest(settings) if settings.is_file() else None,
                "desktop_local_storage_present": (userdata / "Local Storage").is_dir(),
                "bundle": {
                    **bundle,
                    "version": plist["CFBundleShortVersionString"],
                    "asar_sha256": digest(app / "Contents/Resources/app.asar"),
                },
                "pending_updater_sha256": updater,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
