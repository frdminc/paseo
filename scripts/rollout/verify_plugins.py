#!/usr/bin/env python3
"""Strict source-aware, daemon-bound Paseo plugin inventory and currency verifier.

Verifies against the live host daemon CLI (`PASEO_HOME` pinned, `PASEO_HOST` and
`PASEO_AGENT_ID` stripped):
1. Observed daemon `serverId` (`paseo daemon status --json`, cross-checked against
   `paseo.pid` when present) matches `--expected-server-id` (or fleet default).
2. `paseo plugin ls --json` returns a non-empty valid inventory with zero errors
   on enabled OR disabled plugins.
3. `paseo plugin update --all --check --json` accounts for every plugin with zero
   errors (including disabled plugins) and zero stale (`outcome == "update"`) entries.
4. Directory plugins (`source == "directory"` / `installation.identity.kind == "directory"` /
   `outcome == "local"`) match `--owner-pins` (`manifest_version` + clean `git_head`
   OR deterministic `snapshot_sha256`).
5. Required plugins (`--require-plugin NAME=MIN_VERSION`, plus automatic `vitals=1.3.1`
   on `mac`) report `outcome == "current"` and an authoritative semantic version
   (from `npm.version`, CLI manifest/version, or on-disk `paseo-plugin.json` /
   `plugin.json` / `package.json`, NEVER treating a Git commit SHA as semver).
6. When `--ade-paseo-plugins` and `--fleet-manifest` are supplied, invokes
   `ade-paseo-plugins verify` (`ade.paseo-plugins.receipt/v1`), validates receipt
   integrity, counts, `restart_required == false`, and `generated_at` freshness,
   cross-checks every in-scope plugin against live `plugin ls` and `plugins/sources.json`,
   forbids upstream `registry` bindings on owned forks, and (with `--require-pinned-forks`)
   enforces `pinned == true` on every managed owned fork.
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
import subprocess
import sys
import tempfile
from typing import Any

SCHEMA = 1
FLEET_RECEIPT_SCHEMA = "ade.paseo-plugins.receipt/v1"
SEMVER_RE = re.compile(
    r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$"
)
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VALID_OUTCOMES = {"current", "installed-newer", "local"}
BAD_PLUGIN_STATUSES = {"error", "failed", "crash", "crashed"}
MAC_DEFAULT_REQUIREMENTS = (("vitals", "1.3.1"),)
FLEET_SERVER_IDS = {
    "mac": "srv_Tx7RCZhoP1fs",
    "bigmac": "srv_3QHQeiJniWBD",
    "vps-hub": "srv_N-kMZYxz7uv1",
    "dann": "srv_DIviLykMZPIM",
}
SNAPSHOT_SKIP_DIRS = {".git", "__pycache__", "node_modules"}


def _utc_now_str() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_semver(value: Any) -> tuple[int, int, int, tuple[tuple[int, int | str], ...] | None] | None:
    """Parse SemVer 2.0.0 string. Returns (major, minor, patch, prerelease_or_None).
    Prerelease is None for stable releases, or tuple of (0, int) / (1, str) identifiers."""
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if HEX40_RE.match(raw):
        return None
    m = SEMVER_RE.match(raw)
    if not m:
        return None
    pre_str = m.group(4)
    if pre_str is None:
        pre: tuple[tuple[int, int | str], ...] | None = None
    else:
        parts: list[tuple[int, int | str]] = []
        for ident in pre_str.split("."):
            if ident.isdigit():
                parts.append((0, int(ident)))
            else:
                parts.append((1, ident))
        pre = tuple(parts)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)


def _semver_gte(
    actual: tuple[int, int, int, tuple[tuple[int, int | str], ...] | None],
    minimum: tuple[int, int, int, tuple[tuple[int, int | str], ...] | None],
) -> bool:
    """SemVer 2.0.0 precedence comparison: actual >= minimum (1.3.1-rc.1 < 1.3.1)."""
    if actual[:3] != minimum[:3]:
        return actual[:3] > minimum[:3]
    a_pre, m_pre = actual[3], minimum[3]
    if a_pre is None and m_pre is None:
        return True
    if a_pre is None:
        return True  # stable > prerelease
    if m_pre is None:
        return False  # prerelease < stable
    for a_id, m_id in zip(a_pre, m_pre):
        if a_id != m_id:
            return a_id > m_id
    return len(a_pre) >= len(m_pre)


def _parse_requirement(
    spec: str,
) -> tuple[str, str, tuple[int, int, int, tuple[tuple[int, int | str], ...] | None]]:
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


def _source_kind(ls_item: dict[str, Any] | None, citem: dict[str, Any] | None) -> str:
    if isinstance(ls_item, dict):
        inst = ls_item.get("installation")
        if isinstance(inst, dict):
            ident = inst.get("identity")
            if isinstance(ident, dict) and isinstance(ident.get("kind"), str):
                return ident["kind"]
        if isinstance(ls_item.get("npm"), dict):
            return "npm"
        if isinstance(ls_item.get("source"), str):
            return ls_item["source"]
    if isinstance(citem, dict) and citem.get("outcome") == "local":
        return "directory"
    return "unknown"


def _extract_item_revision(obj: dict[str, Any] | None) -> str | None:
    if not isinstance(obj, dict):
        return None
    cur = obj.get("current")
    if isinstance(cur, dict):
        for key in ("currentRevision", "currentCommit", "commit", "revision"):
            val = cur.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    inst = obj.get("installation")
    if isinstance(inst, dict):
        for key in ("currentRevision", "currentCommit", "commit", "revision"):
            val = inst.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    for key in ("commit", "currentRevision", "currentCommit", "revision"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    npm = obj.get("npm")
    if isinstance(npm, dict) and isinstance(npm.get("version"), str) and npm["version"].strip():
        return npm["version"].strip()
    return None


def _extract_agreeing_revision(
    ls_item: dict[str, Any] | None,
    check_item: dict[str, Any] | None,
    pid: str,
) -> tuple[str | None, str | None]:
    ls_rev = _extract_item_revision(ls_item)
    check_rev = _extract_item_revision(check_item)
    if ls_rev and check_rev and ls_rev != check_rev:
        return None, (
            f"plugin {pid!r} live revision mismatch: plugin ls reports {ls_rev!r} "
            f"while plugin update --check reports {check_rev!r}"
        )
    return ls_rev or check_rev, None


def _extract_revision(ls_item: dict[str, Any] | None, check_item: dict[str, Any] | None) -> str | None:
    rev, err = _extract_agreeing_revision(ls_item, check_item, "?")
    if err:
        raise ValueError(err)
    return rev


def _read_disk_manifest_version(plugin_dir: Path) -> str | None:
    if not plugin_dir.is_dir():
        return None
    for fname in ("paseo-plugin.json", "plugin.json", "package.json"):
        mf = plugin_dir / fname
        if mf.is_file() and not mf.is_symlink():
            try:
                data = json.loads(mf.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if isinstance(data, dict) and isinstance(data.get("version"), str) and data["version"].strip():
                return data["version"].strip()
    return None


def _extract_authoritative_version(
    ls_item: dict[str, Any] | None,
    citem: dict[str, Any] | None,
    source_kind: str,
) -> str | None:
    if isinstance(ls_item, dict):
        npm = ls_item.get("npm")
        if isinstance(npm, dict) and _parse_semver(npm.get("version")) is not None:
            return str(npm["version"]).strip()
        if _parse_semver(ls_item.get("version")) is not None:
            return str(ls_item["version"]).strip()
        mf = ls_item.get("manifest")
        if isinstance(mf, dict) and _parse_semver(mf.get("version")) is not None:
            return str(mf["version"]).strip()
        p_path = ls_item.get("path")
        if isinstance(p_path, str) and p_path.strip():
            disk_ver = _read_disk_manifest_version(Path(p_path))
            if _parse_semver(disk_ver) is not None:
                return disk_ver
    if isinstance(citem, dict) and _parse_semver(citem.get("version")) is not None:
        return str(citem["version"]).strip()
    # Only fall back to installation.currentRevision for non-git (e.g. npm) installs;
    # a Git commit SHA in currentRevision is never an authoritative semantic version.
    if source_kind == "npm":
        rev = _extract_revision(ls_item, citem)
        if _parse_semver(rev) is not None:
            return rev
    return None


def compute_directory_snapshot_sha256(directory: Path) -> str:
    root = directory.resolve()
    if not root.is_dir():
        raise ValueError(f"directory does not exist: {directory}")
    lines: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SNAPSHOT_SKIP_DIRS)
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink():
                raise ValueError(f"symlink not allowed in pinned plugin snapshot: {full}")
            st = full.lstat()
            if not stat.S_ISREG(st.st_mode):
                continue
            h = hashlib.sha256()
            with full.open("rb") as handle:
                for chunk in iter(lambda: handle.read(65536), b""):
                    h.update(chunk)
            rel = full.relative_to(root).as_posix()
            lines.append(f"{rel}\0{h.hexdigest()}\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def _verify_directory_owner_pin(pid: str, plugin_dir: Path, owner_pins: dict[str, Any] | None) -> dict[str, Any]:
    if owner_pins is None:
        raise ValueError(f"directory plugin {pid!r} requires --owner-pins")
    pin = owner_pins.get(pid)
    if not isinstance(pin, dict):
        raise ValueError(f"directory plugin {pid!r} is missing from --owner-pins")
    if not plugin_dir.is_dir():
        raise ValueError(f"directory plugin {pid!r} path does not exist: {plugin_dir}")

    pinned_path = pin.get("path")
    if isinstance(pinned_path, str) and pinned_path.strip():
        if plugin_dir.resolve() != Path(pinned_path).resolve():
            raise ValueError(
                f"directory plugin {pid!r} path {plugin_dir.resolve()} != pinned {Path(pinned_path).resolve()}"
            )

    expected_ver = pin.get("manifest_version")
    if not isinstance(expected_ver, str) or not expected_ver.strip():
        raise ValueError(f"owner pin for directory plugin {pid!r} missing manifest_version")
    actual_ver = _read_disk_manifest_version(plugin_dir)
    if actual_ver != expected_ver.strip():
        raise ValueError(
            f"directory plugin {pid!r} manifest version {actual_ver!r} != pinned {expected_ver!r}"
        )

    git_head = pin.get("git_head")
    snap_sha = pin.get("snapshot_sha256")
    if not git_head and not snap_sha:
        raise ValueError(f"owner pin for directory plugin {pid!r} must set git_head or snapshot_sha256")

    result: dict[str, Any] = {"manifest_version": actual_ver}
    if git_head is not None:
        if not isinstance(git_head, str) or not HEX40_RE.match(git_head):
            raise ValueError(f"owner pin for {pid!r} has invalid 40-hex git_head {git_head!r}")
        head_proc = subprocess.run(
            ["git", "-C", str(plugin_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        if head_proc.returncode != 0:
            raise ValueError(f"directory plugin {pid!r} git rev-parse HEAD failed: {head_proc.stderr.strip()}")
        actual_head = head_proc.stdout.strip()
        if actual_head != git_head:
            raise ValueError(f"directory plugin {pid!r} git HEAD {actual_head} != pinned {git_head}")
        status_proc = subprocess.run(
            ["git", "-C", str(plugin_dir), "status", "--porcelain"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        if status_proc.returncode != 0 or status_proc.stdout.strip():
            raise ValueError(f"directory plugin {pid!r} git working tree is dirty")
        result["git_head"] = actual_head

    if snap_sha is not None:
        if not isinstance(snap_sha, str) or not SHA256_RE.match(snap_sha):
            raise ValueError(f"owner pin for {pid!r} has invalid 64-hex snapshot_sha256 {snap_sha!r}")
        actual_snap = compute_directory_snapshot_sha256(plugin_dir)
        if actual_snap != snap_sha:
            raise ValueError(f"directory plugin {pid!r} snapshot_sha256 {actual_snap} != pinned {snap_sha}")
        result["snapshot_sha256"] = actual_snap

    return result


def _observe_daemon_identity(cli: Path, paseo_home: Path, env: dict[str, str], timeout: int) -> tuple[str, int | None]:
    status = _run_cli_json(cli, ["daemon", "status", "--json"], env, timeout)
    if not isinstance(status, dict):
        raise ValueError("daemon status --json did not return a JSON object")
    if status.get("localDaemon") != "running" or status.get("connectedDaemon") != "reachable":
        raise ValueError(
            f"daemon not running/reachable: localDaemon={status.get('localDaemon')!r}, "
            f"connectedDaemon={status.get('connectedDaemon')!r}"
        )
    server_id = status.get("serverId")
    if not isinstance(server_id, str) or not server_id.strip():
        raise ValueError("daemon status --json missing serverId")
    server_id = server_id.strip()
    pid = status.get("pid") if type(status.get("pid")) is int and status.get("pid") > 1 else None

    pid_file = paseo_home / "paseo.pid"
    if pid_file.is_file() and not pid_file.is_symlink():
        try:
            lock = json.loads(pid_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot read paseo.pid for serverId cross-check: {exc}") from exc
        if isinstance(lock, dict) and isinstance(lock.get("serverId"), str) and lock["serverId"].strip():
            if lock["serverId"].strip() != server_id:
                raise ValueError(
                    f"daemon status serverId {server_id!r} disagrees with paseo.pid {lock['serverId']!r}"
                )
        if isinstance(lock, dict) and type(lock.get("pid")) is int and lock["pid"] > 1:
            if pid is not None and lock["pid"] != pid:
                raise ValueError(
                    f"daemon status pid {pid} disagrees with paseo.pid {lock['pid']}"
                )
            pid = lock["pid"]
    return server_id, pid


def _load_owner_pins(path: Path | None) -> dict[str, Any] | None:
    if path is None:
        return None
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"owner pins file missing or invalid: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"owner pins file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("owner pins file must be a JSON object")
    plugins_map = data.get("plugins") if isinstance(data.get("plugins"), dict) else data
    return plugins_map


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


def _load_sources_json(paseo_home: Path) -> dict[str, dict[str, Any]]:
    plugins_dir = paseo_home / "plugins"
    if plugins_dir.is_symlink():
        raise ValueError(f"plugins directory must not be a symlink: {plugins_dir}")
    sources_path = plugins_dir / "sources.json"
    if sources_path.is_symlink():
        raise ValueError(f"plugins/sources.json must not be a symlink: {sources_path}")
    if not sources_path.exists():
        return {}
    if not sources_path.is_file():
        raise ValueError(f"plugins/sources.json is not a regular file: {sources_path}")
    try:
        data = json.loads(sources_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"plugins/sources.json is unreadable or invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("plugins/sources.json must be a JSON object")
    validated: dict[str, dict[str, Any]] = {}
    for key, val in data.items():
        if not isinstance(key, str) or not key.strip() or not isinstance(val, dict):
            raise ValueError(f"plugins/sources.json entry {key!r} must be a JSON object")
        validated[key] = val
    return validated


def _normalize_remote_url(url: str) -> str:
    s = url.strip()
    while s.endswith("/"):
        s = s[:-1]
    if s.endswith(".git"):
        s = s[:-4]
    return s


def _parse_plugin_commit_spec(spec: str) -> tuple[str, str]:
    if "=" not in spec:
        raise ValueError(f"--require-commit must be PLUGIN_ID=SHA40, got {spec!r}")
    pid, sha = spec.split("=", 1)
    pid = pid.strip()
    sha = sha.strip().lower()
    if not pid or not HEX40_RE.match(sha):
        raise ValueError(f"invalid --require-commit spec {spec!r} (expected PLUGIN_ID=<40-hex>)")
    return pid, sha


def _parse_plugin_remote_spec(spec: str) -> tuple[str, str]:
    if "=" not in spec:
        raise ValueError(f"--require-remote must be PLUGIN_ID=URL, got {spec!r}")
    pid, url = spec.split("=", 1)
    pid = pid.strip()
    url = url.strip()
    if not pid or not url or any(ch.isspace() for ch in url):
        raise ValueError(f"invalid --require-remote spec {spec!r} (expected PLUGIN_ID=<url>)")
    return pid, url


def _extract_remote_url(obj: dict[str, Any] | None) -> str | None:
    if not isinstance(obj, dict):
        return None
    for key in ("remote", "url"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    inst = obj.get("installation")
    if isinstance(inst, dict):
        ident = inst.get("identity")
        if isinstance(ident, dict):
            for key in ("remote", "url"):
                val = ident.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    return None


def _verify_fleet_plugins(
    *,
    ade_paseo_plugins: Path,
    fleet_manifest: Path,
    paseo_cli: Path,
    paseo_home: Path,
    host: str,
    env: dict[str, str],
    ls_by_id: dict[str, dict[str, Any]],
    require_pinned_forks: bool,
    timeout: int,
) -> dict[str, Any]:
    if not ade_paseo_plugins.exists() or not ade_paseo_plugins.is_file() or not os.access(ade_paseo_plugins, os.X_OK):
        raise ValueError(f"ade-paseo-plugins is missing or not executable: {ade_paseo_plugins}")
    if fleet_manifest.is_symlink() or not fleet_manifest.exists() or not fleet_manifest.is_file():
        raise ValueError(f"fleet plugin manifest is missing or invalid: {fleet_manifest}")
    try:
        manifest_sha256 = hashlib.sha256(fleet_manifest.read_bytes()).hexdigest()
    except OSError as exc:
        raise ValueError(f"failed to read fleet plugin manifest {fleet_manifest}: {exc}") from exc

    fleet_env = dict(env)
    cli_dir = str(paseo_cli.resolve().parent)
    existing_path = fleet_env.get("PATH", "")
    fleet_env["PATH"] = f"{cli_dir}:{existing_path}" if existing_path else cli_dir

    argv = [
        str(ade_paseo_plugins),
        "verify",
        "--manifest",
        str(fleet_manifest),
        "--paseo-home",
        str(paseo_home),
        "--host",
        host,
        "--json",
    ]
    try:
        proc = subprocess.run(argv, env=fleet_env, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"failed to execute ade-paseo-plugins verify: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:400]
        raise ValueError(f"ade-paseo-plugins verify exited {proc.returncode}: {detail}")
    try:
        receipt = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"ade-paseo-plugins verify returned invalid JSON: {exc}") from exc
    if not isinstance(receipt, dict):
        raise ValueError("ade-paseo-plugins verify did not return a JSON object")

    if receipt.get("schema") != FLEET_RECEIPT_SCHEMA:
        raise ValueError(
            f"unexpected ade-paseo-plugins receipt schema {receipt.get('schema')!r} != {FLEET_RECEIPT_SCHEMA!r}"
        )
    if receipt.get("mode") != "verify":
        raise ValueError(f"ade-paseo-plugins receipt mode {receipt.get('mode')!r} != 'verify'")
    if receipt.get("ok") is not True:
        raise ValueError(f"ade-paseo-plugins verify reported ok={receipt.get('ok')!r}")
    if receipt.get("restart_required") is not False:
        raise ValueError(
            f"ade-paseo-plugins verify reported restart_required={receipt.get('restart_required')!r} (must be false)"
        )
    if receipt.get("host") != host:
        raise ValueError(f"ade-paseo-plugins receipt host {receipt.get('host')!r} != expected {host!r}")
    receipt_home = receipt.get("paseo_home")
    if not isinstance(receipt_home, str) or not receipt_home.strip() or Path(receipt_home).resolve() != paseo_home.resolve():
        raise ValueError(
            f"ade-paseo-plugins receipt paseo_home {receipt_home!r} != expected {str(paseo_home.resolve())!r}"
        )
    if receipt.get("manifest_sha256") != manifest_sha256:
        raise ValueError(
            f"ade-paseo-plugins receipt manifest_sha256 {receipt.get('manifest_sha256')!r} != actual {manifest_sha256!r}"
        )

    generated_at = _parse_utc_iso8601(receipt.get("generated_at"), "ade-paseo-plugins receipt generated_at")
    now_utc = dt.datetime.now(dt.timezone.utc)
    max_skew = max(timeout, 0) + 300
    if abs((now_utc - generated_at).total_seconds()) > max_skew:
        raise ValueError(
            f"ade-paseo-plugins receipt generated_at {receipt.get('generated_at')!r} exceeds freshness bound ({max_skew}s)"
        )

    summary = receipt.get("summary")
    if not isinstance(summary, dict):
        raise ValueError("ade-paseo-plugins receipt missing summary object")
    for field in ("ok", "drift", "failed", "out_of_scope"):
        if type(summary.get(field)) is not int or summary[field] < 0:
            raise ValueError(f"ade-paseo-plugins receipt summary.{field} must be a non-negative int")
    if summary["drift"] != 0 or summary["failed"] != 0:
        raise ValueError(
            f"ade-paseo-plugins verify reported drift={summary['drift']!r}, failed={summary['failed']!r}"
        )

    if require_pinned_forks and "pin_capable" in receipt and receipt.get("pin_capable") is not True:
        raise ValueError(
            f"ade-paseo-plugins verify reported pin_capable={receipt.get('pin_capable')!r} with --require-pinned-forks"
        )

    rows = receipt.get("plugins")
    if not isinstance(rows, list) or not rows:
        raise ValueError("ade-paseo-plugins receipt contains no plugins")

    sources_records = _load_sources_json(paseo_home)
    failures: list[str] = []
    pinned_forks_verified: list[str] = []
    directory_owned_verified: list[str] = []
    fleet_rows_by_id: dict[str, dict[str, Any]] = {}
    seen_ids: set[str] = set()
    in_scope_count = 0
    out_of_scope_count = 0

    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"].strip():
            failures.append(f"malformed fleet receipt row: {row!r}")
            continue
        pid = row["id"].strip()
        if pid in seen_ids:
            failures.append(f"duplicate plugin id {pid!r} in ade-paseo-plugins receipt")
            continue
        seen_ids.add(pid)
        in_scope = row.get("in_scope")
        if type(in_scope) is not bool:
            failures.append(f"fleet plugin {pid!r} has non-boolean in_scope {in_scope!r}")
            continue
        if not in_scope:
            out_of_scope_count += 1
            continue
        in_scope_count += 1
        fleet_rows_by_id[pid] = row

        state = row.get("state")
        if state != "ok":
            failures.append(f"fleet plugin {pid!r} state is {state!r} ({row.get('detail') or 'drift'})")
            continue

        expected = row.get("expected")
        if not isinstance(expected, dict) or type(expected.get("enabled")) is not bool:
            failures.append(f"fleet plugin {pid!r} missing boolean expected.enabled")
            continue
        expected_enabled = expected["enabled"]
        ls_item = ls_by_id.get(pid)
        if expected_enabled:
            if ls_item is None:
                failures.append(f"fleet plugin {pid!r} missing from live plugin ls")
                continue
            if ls_item.get("enabled") is not True:
                failures.append(f"fleet plugin {pid!r} is disabled in live plugin ls")
            if str(ls_item.get("status") or "").lower() in BAD_PLUGIN_STATUSES:
                failures.append(f"fleet plugin {pid!r} has failing status {ls_item.get('status')!r}")
        else:
            if ls_item is not None and ls_item.get("enabled") is True:
                failures.append(f"fleet plugin {pid!r} is expected disabled but enabled in live plugin ls")

        if row.get("kind") == "owned" and (ls_item is not None or pid in sources_records):
            inst = ls_item.get("installation") if isinstance(ls_item, dict) else None
            ident = inst.get("identity") if isinstance(inst, dict) and isinstance(inst.get("identity"), dict) else {}
            src_rec = sources_records.get(pid)
            actual = row.get("actual") if isinstance(row.get("actual"), dict) else {}
            expected_source = expected.get("source")
            ls_kind = _source_kind(ls_item, None)
            is_managed = (
                ident.get("kind") in {"git", "npm"}
                or src_rec is not None
                or expected_source in {"git", "npm"}
                or ls_kind in {"git", "npm"}
            )
            if is_managed:
                if (
                    ident.get("registry") is not None
                    or (src_rec is not None and src_rec.get("registry") is not None)
                    or actual.get("registry") is not None
                ):
                    failures.append(f"owned fork plugin {pid!r} has forbidden upstream registry binding")
                if require_pinned_forks:
                    ident_pinned = ident.get("pinned") is True
                    src_pinned = src_rec is not None and src_rec.get("pinned") is True
                    row_pinned_ok = "pinned" not in row or row.get("pinned") is True
                    if not ident_pinned:
                        failures.append(f"owned fork plugin {pid!r} is not pinned in live installation identity")
                    if not src_pinned:
                        failures.append(f"owned fork plugin {pid!r} is missing pinned=true in plugins/sources.json")
                    if not row_pinned_ok:
                        failures.append(f"owned fork plugin {pid!r} has pinned={row.get('pinned')!r} in ade-paseo-plugins receipt")
                    if ident_pinned and src_pinned and row_pinned_ok:
                        pinned_forks_verified.append(pid)
            elif ident.get("kind") == "directory" and src_rec is None and expected_source in (None, "directory"):
                directory_owned_verified.append(pid)
            else:
                failures.append(
                    f"owned plugin {pid!r} has unverifiable or mismatched source identity "
                    f"(expected={expected_source!r}, identity={ident.get('kind')!r}, ls_kind={ls_kind!r})"
                )

    if in_scope_count == 0:
        failures.append(f"ade-paseo-plugins receipt had 0 in-scope plugins for host {host!r}")
    if summary["ok"] != in_scope_count:
        failures.append(f"ade-paseo-plugins receipt summary.ok {summary['ok']} != in-scope count {in_scope_count}")
    if summary["out_of_scope"] != out_of_scope_count:
        failures.append(
            f"ade-paseo-plugins receipt summary.out_of_scope {summary['out_of_scope']} != actual {out_of_scope_count}"
        )
    if failures:
        raise ValueError("; ".join(failures))

    return {
        "receipt_schema": FLEET_RECEIPT_SCHEMA,
        "manifest_path": str(fleet_manifest),
        "manifest_sha256": manifest_sha256,
        "generated_at": receipt["generated_at"],
        "in_scope_count": in_scope_count,
        "summary": summary,
        "require_pinned_forks": require_pinned_forks,
        "pinned_forks_verified": sorted(pinned_forks_verified),
        "directory_owned_verified": sorted(directory_owned_verified),
        "rows_by_id": fleet_rows_by_id,
    }


def verify_plugins(
    *,
    paseo_cli: Path,
    paseo_home: Path,
    host: str,
    out_path: Path,
    expected_server_id: str | None = None,
    owner_pins_path: Path | None = None,
    require_plugins: list[str] | None = None,
    require_commits: list[str] | None = None,
    require_remotes: list[str] | None = None,
    ade_paseo_plugins: Path | None = None,
    fleet_manifest: Path | None = None,
    require_pinned_forks: bool = False,
    timeout: int = 45,
) -> dict[str, Any]:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    if not paseo_cli.exists() or not paseo_cli.is_file() or not os.access(paseo_cli, os.X_OK):
        raise ValueError(f"paseo CLI is missing or not executable: {paseo_cli}")
    if not paseo_home.is_dir():
        raise ValueError(f"paseo_home is not an existing directory: {paseo_home}")
    if (ade_paseo_plugins is None) != (fleet_manifest is None):
        raise ValueError("--ade-paseo-plugins and --fleet-manifest must be passed together")
    if require_pinned_forks and fleet_manifest is None:
        raise ValueError("--require-pinned-forks requires --fleet-manifest and --ade-paseo-plugins")

    owner_pins = _load_owner_pins(owner_pins_path)

    reqs: dict[str, tuple[str, tuple[int, int, int, tuple[tuple[int, int | str], ...] | None]]] = {}
    for spec in require_plugins or []:
        name, raw_ver, parsed = _parse_requirement(spec)
        reqs[name] = (raw_ver, parsed)
    req_commits: dict[str, str] = {}
    for spec in require_commits or []:
        pid, sha = _parse_plugin_commit_spec(spec)
        req_commits[pid] = sha
    req_remotes: dict[str, str] = {}
    for spec in require_remotes or []:
        pid, url = _parse_plugin_remote_spec(spec)
        req_remotes[pid] = url
    if host == "mac":
        for name, raw_ver in MAC_DEFAULT_REQUIREMENTS:
            if name not in reqs:
                parsed = _parse_semver(raw_ver)
                assert parsed is not None
                reqs[name] = (raw_ver, parsed)

    env = _scrubbed_env(paseo_home)
    observed_server_id, observed_pid = _observe_daemon_identity(paseo_cli, paseo_home, env, timeout)
    target_server_id = expected_server_id or FLEET_SERVER_IDS.get(host)
    if target_server_id is not None and observed_server_id != target_server_id:
        raise ValueError(
            f"observed daemon serverId {observed_server_id!r} != expected {target_server_id!r} for host {host!r}"
        )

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
        kind = _source_kind(ls_item, citem)
        rev, rev_err = _extract_agreeing_revision(ls_item, citem, pid)
        if rev_err:
            failures.append(rev_err)
        auth_ver = _extract_authoritative_version(ls_item, citem, kind)
        dir_proof: dict[str, Any] | None = None

        if isinstance(err, str) and err.strip():
            failures.append(f"plugin {pid} (enabled={enabled}) update check error: {err.strip()}")
        if outcome == "error":
            failures.append(f"plugin {pid} (enabled={enabled}) update check outcome is 'error'")
        elif outcome == "update" or citem.get("updateAvailable") is True:
            target = citem.get("target")
            failures.append(f"plugin {pid} is stale (outcome={outcome!r}, current={rev!r}, target={target!r})")
        elif outcome not in VALID_OUTCOMES:
            failures.append(f"plugin {pid} has unverifiable update outcome {outcome!r}")
        elif outcome == "local" or kind == "directory":
            p_path = ls_item.get("path") if ls_item else None
            if not isinstance(p_path, str) or not p_path.strip():
                failures.append(f"directory plugin {pid} missing path in plugin ls")
            else:
                try:
                    dir_proof = _verify_directory_owner_pin(pid, Path(p_path), owner_pins)
                except ValueError as exc:
                    failures.append(str(exc))
        else:
            if not rev:
                failures.append(f"plugin {pid} has no verifiable installed revision")

        entry: dict[str, Any] = {
            "id": pid,
            "enabled": enabled,
            "status": ls_item.get("status") if ls_item else None,
            "source_kind": kind,
            "outcome": outcome,
            "revision": rev,
            "version": auth_ver,
        }
        if dir_proof is not None:
            entry["directory_pin"] = dir_proof
        summary.append(entry)

    summary_by_id = {entry["id"]: entry for entry in summary}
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
        auth_ver = summary_by_id.get(req_name, {}).get("version")
        ver_tuple = _parse_semver(auth_ver)
        if ver_tuple is None:
            failures.append(
                f"required plugin {req_name!r} has no authoritative semantic version (got {auth_ver!r}; "
                f"git commit SHAs in revision are not accepted as semver; need >= {req_raw})"
            )
        elif not _semver_gte(ver_tuple, req_tuple):
            failures.append(
                f"required plugin {req_name!r} authoritative version {auth_ver!r} is below minimum {req_raw!r}"
            )

    if failures:
        raise ValueError("; ".join(failures))

    fleet_proof: dict[str, Any] | None = None
    fleet_rows_by_id: dict[str, dict[str, Any]] = {}
    if ade_paseo_plugins is not None and fleet_manifest is not None:
        fleet_proof = _verify_fleet_plugins(
            ade_paseo_plugins=ade_paseo_plugins,
            fleet_manifest=fleet_manifest,
            paseo_cli=paseo_cli,
            paseo_home=paseo_home,
            host=host,
            env=env,
            ls_by_id=ls_by_id,
            require_pinned_forks=require_pinned_forks,
            timeout=timeout,
        )
        fleet_rows_by_id = fleet_proof.pop("rows_by_id", {})

    if req_commits or req_remotes:
        sources_records = _load_sources_json(paseo_home)
        pin_failures: list[str] = []
        for pid, expected_sha in sorted(req_commits.items()):
            ls_item = ls_by_id.get(pid)
            citem = check_by_id.get(pid)
            if ls_item is None:
                pin_failures.append(f"required plugin {pid!r} (commit {expected_sha}) is not installed")
                continue
            if ls_item.get("enabled") is not True:
                pin_failures.append(f"required plugin {pid!r} is disabled (expected enabled at {expected_sha})")
            if str(ls_item.get("status") or "").lower() in BAD_PLUGIN_STATUSES:
                pin_failures.append(f"required plugin {pid!r} has failing status {ls_item.get('status')!r}")
            ls_rev = _extract_item_revision(ls_item)
            check_rev = _extract_item_revision(citem)
            if ls_rev != expected_sha:
                pin_failures.append(
                    f"required plugin {pid!r} plugin ls revision {ls_rev!r} != required commit {expected_sha!r}"
                )
            if check_rev is not None and check_rev != expected_sha:
                pin_failures.append(
                    f"required plugin {pid!r} update --check revision {check_rev!r} != required commit {expected_sha!r}"
                )
            src_rec = sources_records.get(pid)
            if not isinstance(src_rec, dict):
                pin_failures.append(
                    f"required plugin {pid!r} missing from plugins/sources.json (expected git record for {expected_sha!r})"
                )
            else:
                src_kind = src_rec.get("kind", "git")
                if src_kind != "git":
                    pin_failures.append(
                        f"required plugin {pid!r} sources.json kind {src_kind!r} != 'git'"
                    )
                src_remote = src_rec.get("remote")
                if not isinstance(src_remote, str) or not src_remote.strip():
                    pin_failures.append(
                        f"required plugin {pid!r} sources.json missing non-empty remote"
                    )
                if "ref" in src_rec and src_rec["ref"] is not None:
                    src_ref = src_rec["ref"]
                    if not isinstance(src_ref, str) or not src_ref.strip() or src_ref.strip().startswith("-"):
                        pin_failures.append(
                            f"required plugin {pid!r} sources.json has invalid ref {src_ref!r}"
                        )
                    elif HEX40_RE.match(src_ref.strip().lower()) and src_ref.strip().lower() != expected_sha:
                        pin_failures.append(
                            f"required plugin {pid!r} sources.json ref {src_ref!r} != required commit {expected_sha!r}"
                        )
                if "pinned" in src_rec and src_rec["pinned"] is not None:
                    if type(src_rec["pinned"]) is not bool:
                        pin_failures.append(
                            f"required plugin {pid!r} sources.json pinned must be boolean, got {src_rec['pinned']!r}"
                        )
                    elif src_rec["pinned"] is True and src_rec.get("registry") is not None:
                        pin_failures.append(
                            f"required plugin {pid!r} sources.json cannot be both pinned=true and bound to a registry"
                        )
                # managed-source.ts omits commit/currentRevision/revision in persisted sources.json;
                # only reject those legacy fields when present and conflicting.
                for legacy_key in ("commit", "currentRevision", "revision"):
                    if legacy_key in src_rec and src_rec[legacy_key] is not None:
                        legacy_val = str(src_rec[legacy_key]).strip().lower()
                        if legacy_val != expected_sha:
                            pin_failures.append(
                                f"required plugin {pid!r} sources.json {legacy_key} {src_rec[legacy_key]!r} != required commit {expected_sha!r}"
                            )
            if fleet_proof is not None:
                frow = fleet_rows_by_id.get(pid)
                actual_commit = (
                    frow["actual"].get("commit")
                    if isinstance(frow, dict) and isinstance(frow.get("actual"), dict)
                    else None
                )
                if actual_commit != expected_sha:
                    pin_failures.append(
                        f"required plugin {pid!r} fleet receipt commit {actual_commit!r} != required commit {expected_sha!r}"
                    )
        for pid, expected_url in sorted(req_remotes.items()):
            ls_item = ls_by_id.get(pid)
            if ls_item is None:
                pin_failures.append(f"required plugin {pid!r} (remote {expected_url}) is not installed")
                continue
            norm_exp = _normalize_remote_url(expected_url)
            live_remote = _extract_remote_url(ls_item)
            if not live_remote or _normalize_remote_url(live_remote) != norm_exp:
                pin_failures.append(
                    f"required plugin {pid!r} live remote {live_remote!r} != required {expected_url!r}"
                )
            src_rec = sources_records.get(pid)
            if not isinstance(src_rec, dict):
                pin_failures.append(
                    f"required plugin {pid!r} missing from plugins/sources.json (expected remote {expected_url!r})"
                )
            else:
                src_remote = _extract_remote_url(src_rec)
                if not src_remote or _normalize_remote_url(src_remote) != norm_exp:
                    pin_failures.append(
                        f"required plugin {pid!r} sources.json remote {src_remote!r} != required {expected_url!r}"
                    )
            frow = fleet_rows_by_id.get(pid)
            if isinstance(frow, dict) and isinstance(frow.get("actual"), dict):
                actual_url = frow["actual"].get("url") or frow["actual"].get("remote")
                if actual_url is not None and _normalize_remote_url(actual_url) != norm_exp:
                    pin_failures.append(
                        f"required plugin {pid!r} fleet receipt remote {actual_url!r} != required {expected_url!r}"
                    )
        if pin_failures:
            raise ValueError("; ".join(pin_failures))

    now_utc = _utc_now_str()
    receipt = {
        "schema": SCHEMA,
        "ok": True,
        "status": "PASS",
        "observed_at": now_utc,
        "host": host,
        "server_id": observed_server_id,
        "supervisor_pid": observed_pid,
        "supervisor": {"pid": observed_pid} if observed_pid is not None else None,
        "paseo_cli": str(paseo_cli),
        "paseo_home": str(paseo_home),
        "checked_at": now_utc,
        "required_plugins": {k: v[0] for k, v in sorted(reqs.items())},
        "required_plugin_commits": dict(sorted(req_commits.items())),
        "required_plugin_remotes": dict(sorted(req_remotes.items())),
        "plugin_count": len(ls_items),
        "plugins": summary,
    }
    if fleet_proof is not None:
        receipt["fleet_plugins"] = fleet_proof
    _atomic_write_0600(out_path, (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return receipt


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paseo-cli", required=True, type=Path, help="Path to the verified host paseo CLI binary")
    parser.add_argument("--paseo-home", required=True, type=Path, help="Effective host PASEO_HOME data root")
    parser.add_argument("--host", required=True, help="Target host name (mac enforces vitals>=1.3.1 current)")
    parser.add_argument("--out", required=True, type=Path, help="Path to write atomic 0600 PASS JSON receipt")
    parser.add_argument("--expected-server-id", default=None, help="Expected live daemon serverId (defaults by host)")
    parser.add_argument("--owner-pins", type=Path, default=None, help="JSON owner pins for directory plugins")
    parser.add_argument(
        "--ade-paseo-plugins",
        type=Path,
        default=None,
        help="Path to djbclark-ade bin/ade-paseo-plugins for fleet manifest convergence verification",
    )
    parser.add_argument(
        "--fleet-manifest",
        type=Path,
        default=None,
        help="Path to canonical djbclark-ade config/paseo-plugins.toml fleet plugin manifest",
    )
    parser.add_argument(
        "--require-pinned-forks",
        action="store_true",
        default=False,
        help="Fail closed unless every managed owned fork plugin has pinned=true in live identity and sources.json",
    )
    parser.add_argument(
        "--require-plugin",
        action="append",
        default=[],
        metavar="NAME=MIN_VERSION",
        help="Repeatable minimum semver + current check requirement (e.g. vitals=1.3.1)",
    )
    parser.add_argument(
        "--require-commit",
        action="append",
        default=[],
        metavar="PLUGIN_ID=SHA40",
        help="Repeatable exact 40-hex commit pin required on live plugin revision",
    )
    parser.add_argument(
        "--require-remote",
        action="append",
        default=[],
        metavar="PLUGIN_ID=URL",
        help="Repeatable exact remote URL required on live plugin identity",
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
            expected_server_id=args.expected_server_id,
            owner_pins_path=args.owner_pins,
            require_plugins=args.require_plugin,
            require_commits=args.require_commit,
            require_remotes=args.require_remote,
            ade_paseo_plugins=args.ade_paseo_plugins,
            fleet_manifest=args.fleet_manifest,
            require_pinned_forks=args.require_pinned_forks,
            timeout=args.timeout,
        )
        print(json.dumps(receipt, indent=2, sort_keys=True))
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"ok": False, "status": "FAIL", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
