#!/usr/bin/env python3
"""Strict daemon-bound Paseo plugin inventory and currency verifier.

Runs `<paseo-cli> plugin ls --json` and `<paseo-cli> plugin update --all --check --json`
with `PASEO_HOME` pinned to `--paseo-home` and inherited `PASEO_HOST` / `PASEO_AGENT_ID`
removed. Fails closed (exit 1) on unavailable CLI, empty/corrupt inventory, any error on
enabled OR disabled plugins, stale/unverifiable plugins, or unmet version requirements
(including automatic `vitals>=1.3.1` with `outcome == "current"` on `mac`).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any

SCHEMA = 1
SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")
VALID_OUTCOMES = {"current", "installed-newer", "local"}
BAD_PLUGIN_STATUSES = {"error", "failed", "crash", "crashed"}
MAC_DEFAULT_REQUIREMENTS = (("vitals", "1.3.1"),)


def _utc_now_str() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_semver(value: Any) -> tuple[int, int, int] | None:
    if not isinstance(value, str):
        return None
    m = SEMVER_RE.match(value.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _parse_requirement(spec: str) -> tuple[str, str, tuple[int, int, int]]:
    if "=" not in spec:
        raise ValueError(f"--require-plugin must be NAME=MIN_VERSION, got {spec!r}")
    name, ver = spec.split("=", 1)
    name = name.strip()
    ver = ver.strip()
    parsed = _parse_semver(ver)
    if not name or parsed is None:
        raise ValueError(f"invalid --require-plugin spec {spec!r}")
    return name, ver, parsed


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


def _scrubbed_env(paseo_home: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PASEO_HOST", None)
    env.pop("PASEO_AGENT_ID", None)
    env["PASEO_HOME"] = str(paseo_home)
    return env


def _run_cli_json(cli: Path, argv: list[str], env: dict[str, str], timeout: int) -> Any:
    try:
        proc = subprocess.run(
            [str(cli), *argv],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"failed to execute {cli} {' '.join(argv)}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:300]
        raise ValueError(f"{cli.name} {' '.join(argv)} exited {proc.returncode}: {detail}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{cli.name} {' '.join(argv)} returned invalid JSON: {exc}") from exc


def _extract_list(raw: Any, label: str) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        for key in ("plugins", "results", "items", "data"):
            if isinstance(raw.get(key), list):
                raw = raw[key]
                break
    if not isinstance(raw, list):
        raise ValueError(f"{label} did not return a JSON list")
    items: list[dict[str, Any]] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip():
            raise ValueError(f"{label}[{index}] is not a valid plugin object with an id")
        items.append(item)
    return items


def _extract_revision(ls_item: dict[str, Any] | None, check_item: dict[str, Any] | None) -> str | None:
    for obj in (check_item, ls_item):
        if not isinstance(obj, dict):
            continue
        cur = obj.get("current")
        if isinstance(cur, dict) and isinstance(cur.get("currentRevision"), str) and cur["currentRevision"].strip():
            return cur["currentRevision"].strip()
        inst = obj.get("installation")
        if isinstance(inst, dict) and isinstance(inst.get("currentRevision"), str) and inst["currentRevision"].strip():
            return inst["currentRevision"].strip()
        for key in ("currentRevision", "version"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def verify_plugins(
    *,
    paseo_cli: Path,
    paseo_home: Path,
    host: str,
    out_path: Path,
    require_plugins: list[str] | None = None,
    timeout: int = 45,
) -> dict[str, Any]:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    if not paseo_cli.exists() or not paseo_cli.is_file() or not os.access(paseo_cli, os.X_OK):
        raise ValueError(f"paseo CLI is missing or not executable: {paseo_cli}")
    if not paseo_home.is_dir():
        raise ValueError(f"paseo_home is not an existing directory: {paseo_home}")

    reqs: dict[str, tuple[str, tuple[int, int, int]]] = {}
    for spec in require_plugins or []:
        name, raw_ver, parsed = _parse_requirement(spec)
        reqs[name] = (raw_ver, parsed)
    if host == "mac":
        for name, raw_ver in MAC_DEFAULT_REQUIREMENTS:
            if name not in reqs:
                parsed = _parse_semver(raw_ver)
                assert parsed is not None
                reqs[name] = (raw_ver, parsed)

    env = _scrubbed_env(paseo_home)
    ls_items = _extract_list(_run_cli_json(paseo_cli, ["plugin", "ls", "--json"], env, timeout), "plugin ls")
    if not ls_items:
        raise ValueError("plugin ls returned an empty plugin inventory")

    check_items = _extract_list(
        _run_cli_json(paseo_cli, ["plugin", "update", "--all", "--check", "--json"], env, timeout),
        "plugin update --all --check",
    )

    ls_by_id = {item["id"]: item for item in ls_items}
    check_by_id = {item["id"]: item for item in check_items}

    failures: list[str] = []
    summary: list[dict[str, Any]] = []

    for pid, item in sorted(ls_by_id.items()):
        enabled = item.get("enabled")
        status = str(item.get("status") or "")
        err = item.get("error")
        if isinstance(err, str) and err.strip():
            failures.append(f"plugin {pid} (enabled={enabled}) reports error in plugin ls: {err.strip()}")
        if status.lower() in BAD_PLUGIN_STATUSES:
            failures.append(f"plugin {pid} (enabled={enabled}) has failing status {status!r}")
        if pid not in check_by_id:
            failures.append(f"plugin {pid} missing from plugin update --all --check output")

    for pid, citem in sorted(check_by_id.items()):
        ls_item = ls_by_id.get(pid)
        enabled = ls_item.get("enabled") if ls_item else None
        outcome = citem.get("outcome")
        err = citem.get("error")
        rev = _extract_revision(ls_item, citem)
        if isinstance(err, str) and err.strip():
            failures.append(f"plugin {pid} (enabled={enabled}) update check error: {err.strip()}")
        if outcome == "error":
            failures.append(f"plugin {pid} (enabled={enabled}) update check outcome is 'error'")
        elif outcome == "update" or citem.get("updateAvailable") is True:
            target = citem.get("target")
            failures.append(f"plugin {pid} is stale (outcome={outcome!r}, current={rev!r}, target={target!r})")
        elif outcome not in VALID_OUTCOMES:
            failures.append(f"plugin {pid} has unverifiable update outcome {outcome!r}")
        elif outcome == "local":
            p_path = ls_item.get("path") if ls_item else None
            if not isinstance(p_path, str) or not Path(p_path).is_dir():
                failures.append(f"local plugin {pid} directory is missing or unverifiable: {p_path!r}")
        else:
            if not rev:
                failures.append(f"plugin {pid} has no verifiable installed revision")

        summary.append({
            "id": pid,
            "enabled": enabled,
            "status": ls_item.get("status") if ls_item else None,
            "outcome": outcome,
            "revision": rev,
        })

    for req_name, (req_raw, req_tuple) in sorted(reqs.items()):
        ls_item = ls_by_id.get(req_name)
        citem = check_by_id.get(req_name)
        if ls_item is None:
            failures.append(f"required plugin {req_name!r} (>= {req_raw}) is not installed")
            continue
        if ls_item.get("enabled") is False:
            failures.append(f"required plugin {req_name!r} is disabled")
        if citem is None:
            failures.append(f"required plugin {req_name!r} missing from update --check results")
            continue
        if citem.get("outcome") != "current":
            failures.append(
                f"required plugin {req_name!r} update --check outcome is {citem.get('outcome')!r}, expected 'current'"
            )
        rev = _extract_revision(ls_item, citem)
        rev_tuple = _parse_semver(rev)
        if rev_tuple is None:
            failures.append(f"required plugin {req_name!r} has unparseable version {rev!r} (need >= {req_raw})")
        elif rev_tuple < req_tuple:
            failures.append(f"required plugin {req_name!r} version {rev!r} is below minimum {req_raw!r}")

    if failures:
        raise ValueError("; ".join(failures))

    receipt = {
        "schema": SCHEMA,
        "ok": True,
        "status": "PASS",
        "host": host,
        "paseo_cli": str(paseo_cli),
        "paseo_home": str(paseo_home),
        "checked_at": _utc_now_str(),
        "required_plugins": {k: v[0] for k, v in sorted(reqs.items())},
        "plugin_count": len(ls_items),
        "plugins": summary,
    }
    _atomic_write_0600(out_path, (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return receipt


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paseo-cli", required=True, type=Path, help="Path to the verified host paseo CLI binary")
    parser.add_argument("--paseo-home", required=True, type=Path, help="Effective host PASEO_HOME data root")
    parser.add_argument("--host", required=True, help="Target host name (mac enforces vitals>=1.3.1 current)")
    parser.add_argument("--out", required=True, type=Path, help="Path to write atomic 0600 PASS JSON receipt")
    parser.add_argument(
        "--require-plugin",
        action="append",
        default=[],
        metavar="NAME=MIN_VERSION",
        help="Repeatable minimum semver + current check requirement (e.g. vitals=1.3.1)",
    )
    parser.add_argument("--timeout", type=int, default=45, help="Per-CLI invocation timeout in seconds")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        receipt = verify_plugins(
            paseo_cli=args.paseo_cli,
            paseo_home=args.paseo_home,
            host=args.host,
            out_path=args.out,
            require_plugins=args.require_plugin,
            timeout=args.timeout,
        )
        print(json.dumps(receipt, indent=2, sort_keys=True))
        return 0
    except ValueError as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
