#!/usr/bin/env python3
"""Offline parser exercise for every command declared in .ade/rollout.toml.

Verifies:
1. Every `$KIT/...` script referenced by `.ade/rollout.toml` exists in `scripts/rollout/`.
2. Zero `<placeholder>` tokens appear in any `run` or `readiness` command.
3. Every shell wrapper passes `/bin/sh -n` and every helper passes `--help`.
4. Every `$KIT/...` command in `.ade/rollout.toml` (splitting `&&` chains and stripping
   redirections) parses cleanly through the target script's REAL `argparse` option parser
   without executing any live host or daemon side effects.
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
PLACEHOLDER_RE = re.compile(r"<[A-Za-z][A-Za-z0-9_.-]*>")


class _ParsedOK(Exception):
    def __init__(self, namespace: argparse.Namespace) -> None:
        self.namespace = namespace


def _dummy_vars() -> dict[str, str]:
    return {
        "KIT": str(KIT_DIR),
        "RUN": "/tmp/dummy-run",
        "ONLINE_RUN": "/tmp/dummy-online-run",
        "DATA_ROOT": "/tmp/dummy-paseo-home",
        "SERVICE_HOME": "/tmp/dummy-service-home",
        "TESTED_SOURCE": str(REPO_ROOT),
        "BEFORE": "/tmp/dummy-run/pre-stop-agents.pre-quit.json",
        "HOST_NAME": "mac",
        "ROLLOUT_ID": "paseo-v0.21.1-fork13-test",
        "PINS_FILE": "/tmp/dummy-pins.json",
        "CANARY_RECEIPT": "/tmp/dummy-canary-pass.json",
        "HOLD_FILE": "/tmp/dummy-rollout.hold.json",
        "PASEO_CLI": "/tmp/dummy-paseo-cli",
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


class RolloutCommandsParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.hook = tomllib.loads(HOOK_PATH.read_text(encoding="utf-8"))
        cls.commands: list[tuple[str, str]] = []
        for host in cls.hook.get("hosts", []):
            if host.get("skip"):
                continue
            readiness = host.get("readiness") or {}
            for key in ("capture", "run", "rollback_capture", "rollback_run"):
                cmd = readiness.get(key)
                if cmd:
                    cls.commands.append((f"host.{host['name']}.readiness.{key}", cmd))
        for check in cls.hook.get("checks", []):
            cmd = check.get("run")
            if cmd:
                cls.commands.append((f"check.{check['id']}.run", cmd))

    def test_no_placeholders_in_any_command(self) -> None:
        self.assertGreater(len(self.commands), 15)
        for label, cmd in self.commands:
            with self.subTest(label=label):
                self.assertIsNone(PLACEHOLDER_RE.search(cmd), f"Placeholder in {label}: {cmd}")

    def test_shell_wrappers_syntax_and_executable(self) -> None:
        for name in ("cs.sh", "mac-offline.sh"):
            wrapper = KIT_DIR / name
            with self.subTest(wrapper=name):
                self.assertTrue(wrapper.is_file(), f"Missing wrapper {wrapper}")
                self.assertTrue(os.access(wrapper, os.X_OK), f"Wrapper not executable: {wrapper}")
                res = subprocess.run(["/bin/sh", "-n", str(wrapper)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_all_kit_helpers_support_help_without_side_effects(self) -> None:
        helpers = (
            "cs.sh",
            "cutover_steps.py",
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

    def test_every_rollout_toml_kit_command_parses_with_real_parser(self) -> None:
        mapping = _dummy_vars()
        kit_prefix = str(KIT_DIR) + "/"
        exercised = 0
        for label, raw_cmd in self.commands:
            expanded = _expand_vars(raw_cmd, mapping)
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
                with self.subTest(label=f"{label}[{idx}]", script=script_path.name, argv=script_argv):
                    self.assertTrue(script_path.is_file(), f"Referenced kit script missing: {script_path}")
                    out, err = io.StringIO(), io.StringIO()
                    with redirect_stdout(out), redirect_stderr(err):
                        ns = _parse_with_real_script(script_path, script_argv)
                    self.assertIsInstance(ns, argparse.Namespace)
                    exercised += 1
        self.assertGreaterEqual(exercised, 25, "Expected to exercise >=25 kit commands from .ade/rollout.toml")


if __name__ == "__main__":
    unittest.main()
