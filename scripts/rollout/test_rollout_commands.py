#!/usr/bin/env python3
"""Offline parser exercise for EVERY command in .ade/rollout.toml AND docs/rollout/RUNBOOK.md.

Verifies:
1. Every `$KIT/...` script referenced by `.ade/rollout.toml` or `docs/rollout/RUNBOOK.md`
   exists in `scripts/rollout/`.
2. Zero `<placeholder>` tokens appear in any TOML command or copyable fenced `$KIT`/`CS` command.
3. Every shell wrapper passes `/bin/sh -n` and every helper passes `--help`.
4. Every `$KIT/...` or `CS ...` command in BOTH `.ade/rollout.toml` AND `docs/rollout/RUNBOOK.md`
   (including Step 9b and all macOS/NixOS recovery & rollback commands) parses cleanly through
   the target script's REAL `argparse` option parser without executing any live side effects.
"""
from __future__ import annotations

import argparse
import importlib.util
import io
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python <3.11 fallback
    import tomli as tomllib  # type: ignore

KIT_DIR = Path(__file__).resolve().parent
REPO_ROOT = KIT_DIR.parents[1]
HOOK_PATH = REPO_ROOT / ".ade" / "rollout.toml"
RUNBOOK_PATH = REPO_ROOT / "docs" / "rollout" / "RUNBOOK.md"
PLACEHOLDER_RE = re.compile(r"<[A-Za-z][A-Za-z0-9_.-]*>")
FENCE_RE = re.compile(r"```(?:sh|bash|shell)\n(.*?)```", re.DOTALL)


class _ParsedOK(Exception):
    def __init__(self, namespace: argparse.Namespace) -> None:
        self.namespace = namespace


def _dummy_vars() -> dict[str, str]:
    return {
        "KIT": str(KIT_DIR),
        "REPO_ROOT": str(REPO_ROOT),
        "RUN": "/tmp/dummy-run",
        "ONLINE_RUN": "/tmp/dummy-online-run",
        "DATA_ROOT": "/tmp/dummy-paseo-home",
        "SERVICE_HOME": "/tmp/dummy-service-home",
        "TESTED_SOURCE": str(REPO_ROOT),
        "BEFORE": "/tmp/dummy-run/pre-stop-agents.pre-quit.json",
        "HOST_NAME": "vps-hub",
        "ROLLOUT_ID": "paseo-v0.21.1-fork13-test",
        "PINS_FILE": "/tmp/dummy-pins.json",
        "KIT_MANIFEST": "/tmp/dummy-kit-manifest.json",
        "CONTROL_STATE": "/tmp/dummy-control-state.json",
        "CANARY_RECEIPT": "/tmp/dummy-canary-pass.json",
        "MAC_CANARY_RUN": "/tmp/dummy-mac-canary-run",
        "REVOKED_GEN": "2",
        "RECOVERY_REASON": "rolled back and verified",
        "OWNER_PINS": "/tmp/dummy-owner-pins.json",
        "APPROVAL_FILE": "/tmp/dummy-approval.json",
        "DEPLOY_REPO": "/tmp/dummy-deploy-repo",
        "DEPLOY_REMOTE_URL": "ssh://git@forgejo.mit.edu/djbclark/site-djbclark.git",
        "DEPLOY_BRANCH": "deploy-vps-hub",
        "DEPLOY_REMOTE": "origin",
        "TARGET_SHA": "d" * 40,
        "CONTROLLER_CMD": "python3 -I -B /tmp/mac_canary_receipt.py",
        "CONTROLLER_DIR": "/tmp/dummy-controller-dir",
        "APP_PATH": "/Applications/Paseo.app",
        "ZIP_PATH": "/tmp/Paseo-0.21.1-arm64.zip",
        "MAIN_LOG": "/tmp/main.log",
        "QUESTION_CARD_ID": "qc-dummy-01",
        "ISSUED_BY": "bigmac-lead",
        "REASON": "dummy-failure-reason",
        "PASEO_CLI": "/tmp/dummy-paseo-cli",
        "ADE": "/tmp/dummy-ade",
        "HOME": "/tmp/dummy-home",
        "B": "/tmp/dummy-base",
    }


def _expand_vars(command: str, mapping: dict[str, str]) -> str:
    def repl(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        if name not in mapping:
            raise AssertionError(f"Unmapped variable ${name} in command: {command}")
        return mapping[name]

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", repl, command)


def _split_and_chains(tokens: list[str]) -> list[list[str]]:
    parts: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if tok == "&&":
            if cur:
                parts.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        parts.append(cur)
    return parts


def _strip_redirections(tokens: list[str]) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.isdigit() and i + 1 < len(tokens) and tokens[i + 1] in (">", ">>", "<"):
            i += 3
            continue
        if tok in (">", ">>", "2>", "2>>", "<"):
            i += 2
            continue
        if re.match(r"^[0-9]?>>?$", tok):
            i += 2
            continue
        out.append(tok)
        i += 1
    return out


def _extract_runbook_shell_commands(markdown: str) -> list[tuple[str, str]]:
    commands: list[tuple[str, str]] = []
    for block_idx, match in enumerate(FENCE_RE.finditer(markdown)):
        block = match.group(1)
        joined: list[str] = []
        buf = ""
        for raw_line in block.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.endswith("\\"):
                buf += line[:-1].rstrip() + " "
            else:
                joined.append((buf + line).strip())
                buf = ""
        if buf.strip():
            joined.append(buf.strip())
        for line_idx, cmd in enumerate(joined):
            if cmd.startswith(("CS()", "export ", "umask ", "B=", "RUN=", "ONLINE_RUN=", "mkdir ")):
                continue
            if "$KIT" in cmd or cmd.startswith("CS "):
                commands.append((f"runbook.block[{block_idx}].cmd[{line_idx}]", cmd))
    return commands


def _load_module(script_path: Path):
    mod_name = f"_rollout_cmd_test_{script_path.stem}"
    spec = importlib.util.spec_from_file_location(mod_name, script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_with_real_script(script_path: Path, script_argv: list[str]) -> argparse.Namespace:
    if script_path.name == "cs.sh":
        script_path = KIT_DIR / "cutover_steps.py"
    if script_path.name == "mac-offline.sh":
        # mac-offline.sh takes exact positional HOST RUN_DIR (HOST in mac|bigmac)
        if len(script_argv) != 2 or script_argv[0] not in ("mac", "bigmac"):
            raise AssertionError(f"Invalid mac-offline.sh invocation: {script_argv}")
        return argparse.Namespace(host=script_argv[0], run_dir=script_argv[1])
    if script_path.name == "nix_timer_hold.sh":
        if len(script_argv) != 1 or script_argv[0] not in ("quiesce", "restore"):
            raise AssertionError(f"Invalid nix_timer_hold.sh invocation: {script_argv}")
        return argparse.Namespace(action=script_argv[0])
    mod = _load_module(script_path)
    if hasattr(mod, "build_parser"):
        parser = mod.build_parser()
        return parser.parse_args(script_argv)

    orig_parse = argparse.ArgumentParser.parse_args

    def intercept(self_parser, args=None, namespace=None):
        ns = orig_parse(self_parser, script_argv, namespace)
        raise _ParsedOK(ns)

    with mock.patch.object(argparse.ArgumentParser, "parse_args", intercept):
        with mock.patch.object(sys, "argv", [str(script_path), *script_argv]):
            try:
                mod.main()
            except _ParsedOK as ok:
                return ok.namespace
    raise AssertionError(f"{script_path.name} main() did not invoke ArgumentParser.parse_args")


def _hosts_for_command(label: str, raw_cmd: str) -> tuple[str, ...]:
    if any(tok in raw_cmd for tok in ("record-smoke", "record-online-quit", " produce ")):
        return ("mac",)
    if (
        "cs.sh" in raw_cmd
        or raw_cmd.startswith("CS ")
        or "mac-offline.sh" in raw_cmd
        or "inspect-updater-bundle" in raw_cmd
    ):
        return ("mac", "bigmac")
    if "linux_promote.py" in raw_cmd or "fork10_wait_ready.py" in raw_cmd:
        return ("vps-hub",)
    return ("vps-hub",)


class RolloutCommandsParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.hook = tomllib.loads(HOOK_PATH.read_text(encoding="utf-8"))
        cls.toml_commands: list[tuple[str, str]] = []
        for host in cls.hook.get("hosts", []):
            if host.get("skip"):
                continue
            readiness = host.get("readiness") or {}
            for key in ("capture", "run", "rollback_capture", "rollback_run"):
                cmd = readiness.get(key)
                if cmd:
                    cls.toml_commands.append((f"host.{host['name']}.readiness.{key}", cmd))
        for check in cls.hook.get("checks", []):
            cmd = check.get("run")
            if cmd:
                cls.toml_commands.append((f"check.{check['id']}.run", cmd))
        cls.runbook_commands = _extract_runbook_shell_commands(RUNBOOK_PATH.read_text(encoding="utf-8"))

    def test_no_placeholders_in_any_command(self) -> None:
        self.assertGreater(len(self.toml_commands), 15)
        self.assertGreater(len(self.runbook_commands), 25)
        for label, cmd in [*self.toml_commands, *self.runbook_commands]:
            with self.subTest(label=label):
                self.assertIsNone(PLACEHOLDER_RE.search(cmd), f"Placeholder in {label}: {cmd}")

    def test_shell_wrappers_syntax_and_executable(self) -> None:
        for name in ("cs.sh", "mac-offline.sh", "nix_timer_hold.sh"):
            wrapper = KIT_DIR / name
            with self.subTest(wrapper=name):
                self.assertTrue(wrapper.is_file(), f"Missing wrapper {wrapper}")
                self.assertTrue(os.access(wrapper, os.X_OK), f"Wrapper not executable: {wrapper}")
                res = subprocess.run(["/bin/sh", "-n", str(wrapper)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_all_kit_helpers_support_help_without_side_effects(self) -> None:
        helpers = (
            "cs.sh",
            "nix_timer_hold.sh",
            "cutover_steps.py",
            "linux_promote.py",
            "mac_wait_ready.py",
            "fork10_wait_ready.py",
            "fork10_quiet_gate.py",
            "drain_check.py",
            "mac_identity.py",
            "mac_profile_baseline.py",
            "mac_canary_receipt.py",
            "verify_plugins.py",
        )
        for name in helpers:
            path = KIT_DIR / name
            with self.subTest(helper=name):
                self.assertTrue(path.is_file(), f"Missing helper {path}")
                argv = [str(path), "--help"] if name.endswith(".sh") else [sys.executable, "-I", "-B", str(path), "--help"]
                res = subprocess.run(argv, capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(res.returncode, 0, f"{name} --help failed: {res.stderr}")
                self.assertIn("usage:", (res.stdout + res.stderr).lower())

    def _exercise_commands(self, items: list[tuple[str, str]]) -> int:
        kit_prefix = str(KIT_DIR) + "/"
        exercised = 0
        for label, raw_cmd in items:
            hosts = _hosts_for_command(label, raw_cmd)
            for host_name in hosts:
                mapping = _dummy_vars()
                mapping["HOST_NAME"] = host_name
                cmd_norm = raw_cmd
                if cmd_norm.startswith("CS "):
                    cmd_norm = f'"{KIT_DIR}/cs.sh" --host "$HOST_NAME" ' + cmd_norm[3:]
                expanded = _expand_vars(cmd_norm, mapping)
                lexer = shlex.shlex(expanded, posix=True, punctuation_chars=True)
                lexer.whitespace_split = True
                tokens = list(lexer)
                for idx, sub_tokens in enumerate(_split_and_chains(tokens)):
                    cleaned = _strip_redirections(sub_tokens)
                    script_idx = next((i for i, tok in enumerate(cleaned) if tok.startswith(kit_prefix)), None)
                    if script_idx is None:
                        continue
                    script_path = Path(cleaned[script_idx])
                    script_argv = cleaned[script_idx + 1:]
                    with self.subTest(
                        label=f"{label}[{idx}]", host=host_name, script=script_path.name, argv=script_argv
                    ):
                        self.assertTrue(script_path.is_file(), f"Referenced kit script missing: {script_path}")
                        out, err = io.StringIO(), io.StringIO()
                        with redirect_stdout(out), redirect_stderr(err):
                            ns = _parse_with_real_script(script_path, script_argv)
                        self.assertIsInstance(ns, argparse.Namespace)
                        exercised += 1
        return exercised

    def test_macos_common_vs_mac_canary_only_split_and_verify_phase_order(self) -> None:
        checks = self.hook.get("checks", [])
        by_id = {c["id"]: c for c in checks}
        # verify-plugin-inventory MUST be in verify phase BEFORE mac-smoke
        self.assertEqual(by_id["verify-plugin-inventory"]["phase"], "verify")
        self.assertEqual(by_id["mac-smoke"]["phase"], "verify")
        ids = [c["id"] for c in checks]
        self.assertLess(ids.index("verify-plugin-inventory"), ids.index("mac-smoke"))

        # Shared platforms=["macos"] checks MUST NOT invoke mac-canary-only subcommands
        for check in checks:
            if "macos" in (check.get("platforms") or []):
                run = check.get("run") or ""
                for mac_only in ("record-smoke", "record-online-quit", " produce "):
                    self.assertNotIn(
                        mac_only,
                        run,
                        f"Shared macOS check {check['id']!r} must not invoke mac-only {mac_only!r}",
                    )

        # mac-canary-only checks MUST be explicitly scoped to hosts=["mac"]
        for cid in ("mac-canary-record-smoke", "mac-canary-record-online-quit", "mac-canary-produce"):
            self.assertEqual(by_id[cid].get("hosts"), ["mac"], f"{cid} must be scoped to hosts=['mac']")

        # Option 1 + #1935: no forward nix-timer-quiesce/restore; linux-admission-verified scoped to Linux hosts;
        # mac-canary-verified scoped to bigmac; PR #1988 preservation/recovery checks present.
        self.assertNotIn("nix-timer-quiesce", by_id)
        self.assertNotIn("nix-timer-restore", by_id)
        self.assertEqual(by_id["linux-admission-verified"]["phase"], "preflight")
        self.assertEqual(by_id["linux-admission-verified"]["hosts"], ["vps-hub", "dann"])
        self.assertEqual(by_id["mac-canary-verified"]["phase"], "preflight")
        self.assertEqual(by_id["mac-canary-verified"]["hosts"], ["bigmac"])
        self.assertEqual(by_id["pre-activation-preservation"]["phase"], "preflight")
        self.assertEqual(by_id["post-activation-recovery"]["phase"], "post")
        self.assertEqual(by_id["nix-promote"]["phase"], "apply")

    def test_admit_readmit_and_verify_commands_bind_expected_canary_run_dir(self) -> None:
        all_cmds = [*self.toml_commands, *self.runbook_commands]
        admit_seen = 0
        readmit_seen = 0
        verify_seen = 0
        for label, raw_cmd in all_cmds:
            if "mac_canary_receipt.py" not in raw_cmd:
                continue
            if " admit " in raw_cmd:
                admit_seen += 1
                self.assertIn(
                    "--expected-canary-run-dir",
                    raw_cmd,
                    f"{label} admit command must pass --expected-canary-run-dir",
                )
            if " controller-readmit " in raw_cmd:
                readmit_seen += 1
                self.assertIn(
                    "--expected-canary-run-dir",
                    raw_cmd,
                    f"{label} controller-readmit command must pass --expected-canary-run-dir",
                )
            if " verify " in raw_cmd:
                verify_seen += 1
                self.assertIn(
                    "--expected-run-dir",
                    raw_cmd,
                    f"{label} verify command must pass --expected-run-dir",
                )
        self.assertGreaterEqual(admit_seen, 1)
        self.assertGreaterEqual(readmit_seen, 1)
        self.assertGreaterEqual(verify_seen, 2)

    def test_every_rollout_toml_kit_command_parses_with_real_parser(self) -> None:
        count = self._exercise_commands(self.toml_commands)
        self.assertGreaterEqual(count, 35, "Expected to exercise >=35 kit commands from .ade/rollout.toml")

    def test_every_runbook_fenced_kit_command_parses_with_real_parser(self) -> None:
        count = self._exercise_commands(self.runbook_commands)
        self.assertGreaterEqual(count, 50, "Expected to exercise >=50 kit/CS commands from docs/rollout/RUNBOOK.md")


if __name__ == "__main__":
    unittest.main()
