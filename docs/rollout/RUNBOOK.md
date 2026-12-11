# Paseo `v0.21.1` Fork Rollout Runbook

> **HOLD — NO LIVE INSTALLS OR RESTARTS.**
> `.ade/rollout.toml` sets `[hold] auto_lift = false`. Keep every host on hold until all of the following are recorded true and the operator explicitly releases the hold:
>
> 1. Exact `v0.21.1` integration head (commit SHA and tree SHA) on `frdminc/paseo` is qualified with green CI, Debian, Android, and Hyades proof gates and an independent adversary verdict.
> 2. Public self-use GitHub Release is published with Apple Development signing (`OU=XWZC8G497C`, unnotarized) and accurate manifest pins filled below and in the reviewed executor.
> 3. Independent adversary review returns `APPROVE` on `.ade/rollout.toml`, this runbook, `docs/rollout/lessons.md`, and the exact SHA-256 digests of the executor and helper kit.

This runbook pairs with [.ade/rollout.toml](../../.ade/rollout.toml) (validated by `~/src/djbclark-ade/bin/ade-rollout-check --repo <worktree> --json`) and [docs/rollout/lessons.md](lessons.md). Generic rollout rules live in `~/src/djbclark-ade/skills/rollout/SKILL.md`.

## 1. Rollout Order and Canary Gate

The operator issued an explicit order exception (`djbclark 2026-12-11`, relayed via Fork 13 rollout lead `1f93f113-dc52-4907-bd99-fac98d3a9622`):

1. **Stage 1 — Canary (`mac`, `srv_Tx7RCZhoP1fs`):** Cut over `mac` first. Complete readiness, `mac-smoke`, `mac-identity-compare`, Step 9b (`mac-updater-online-quit` and `mac-updater-inert`), and `paseo-plugin-updates`, then record a signed-off `mac` canary PASS receipt.
2. **Stage 2 — Downstream hosts (`bigmac`, `vps-hub`, `dann`):** Admit `bigmac` (`srv_3QHQeiJniWBD`) only after the `mac` canary PASS receipt is recorded. Once `mac` passes, `vps-hub` (`srv_N-kMZYxz7uv1`) and `dann` (`srv_DIviLykMZPIM`) are eligible to run in parallel with `bigmac` and with each other.

`ade-rollout-check` emits the flat ordered list `["mac", "bigmac", "vps-hub", "dann"]` (with one expected `[order]` warning because `bigmac` precedes `vps-hub`). This runbook and the `mac-canary-verified` preflight check enforce the hard Stage 1 barrier: do not start any mutating step on `bigmac`, `vps-hub`, or `dann` without a recorded `mac` PASS receipt.

Every host runs its own independent quiet, drain, backup, readiness, verify, plugin-currency, and rollback gates. A failure on `mac` stops the rollout before any downstream host starts. A failure on a downstream host follows that check's `on_fail` (`hold`, `rollback`, or `stop`) and stops new dispatches.

## 2. Fleet Host Inventory

| Host          | Live `serverId`    | Platform | Role             | Order     | Access                                                                       | `data_root`                                                 | Rollback target                                                                       |
| ------------- | ------------------ | -------- | ---------------- | --------- | ---------------------------------------------------------------------------- | ----------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| `mac`         | `srv_Tx7RCZhoP1fs` | `macos`  | `local` (canary) | 10        | Physical Terminal / `tmux` outside Paseo + independent reporting device      | `~/.paseo`                                                  | `~/.local/state/paseo-rollback/<date>-vendor-<version>/Paseo.app`                     |
| `bigmac`      | `srv_3QHQeiJniWBD` | `macos`  | `operator-mac`   | 20        | Physical Terminal / `tmux` outside Paseo tree + independent reporting device | `~/.paseo`                                                  | `~/.local/state/paseo-rollback/<date>-vendor-<version>/Paseo.app`                     |
| `vps-hub`     | `srv_N-kMZYxz7uv1` | `nixos`  | `remote`         | 30        | SSH (`paseo.service` user)                                                   | `PASEO_HOME` of `paseo.service` (read from live supervisor) | Previous `deploy-vps-hub` promotion SHA (`site-djbclark`)                             |
| `dann`        | `srv_DIviLykMZPIM` | `nixos`  | `remote`         | 40        | SSH (`paseo.service` user)                                                   | `PASEO_HOME` of `paseo.service` (read from live supervisor) | Previous `deploy-dann` promotion SHA (`site-dann`)                                    |
| `vps-primary` | —                  | `nixos`  | `remote`         | 50 (skip) | —                                                                            | —                                                           | Skipped: test-only host, decommissioned from production rollout in favor of `vps-hub` |
| `defeat`      | —                  | `macos`  | `local`          | 60 (skip) | —                                                                            | —                                                           | Skipped: no running Paseo; macOS 10.15.8 is below the 13.0 minimum                    |

Android (`sh.paseo.fork`) ships through the release gate after verified host rollout and is not a host entry in `.ade/rollout.toml`.

## 3. Release Artifact Identity and Signing Policy

This rollout uses a **public GitHub Release for self-use**, signed with the existing Apple Development identity (`OU=XWZC8G497C`) and **not notarized**. Mark the release manifest and release notes explicitly as development-signed / unnotarized. Never use or require Developer ID or App Store Connect notarization credentials, and never store tokens or credentials in `.ade/rollout.toml`, this runbook, or run logs (`[approvals] secrets = []`).

Fill every `TBD` row below from the qualified build and reviewed kit before lifting `[hold]`. On cutover day, compare every frozen pin against the day-of baseline (`pins-vs-day-of-baseline`); any mismatch holds the host until freshly reviewed pins are issued.

| Pin                                             | Value (fill before lifting `[hold]`)                                                                                    |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Upstream tag & peeled commit SHA                | `v0.21.1` -> `cfdc734f2bf8a4468138ed1ac9d90510ab872b80`                                                                 |
| Fork integration commit SHA (`frdminc/paseo`)   | `TBD`                                                                                                                   |
| Fork integration tree SHA                       | `TBD`                                                                                                                   |
| Public GitHub Release tag & URL                 | `TBD`                                                                                                                   |
| macOS arm64 ZIP filename & byte size            | `TBD`                                                                                                                   |
| macOS arm64 ZIP SHA-256                         | `TBD`                                                                                                                   |
| macOS `app.asar` SHA-256                        | `TBD`                                                                                                                   |
| macOS bundle `CDHash`                           | `TBD`                                                                                                                   |
| macOS signing identity                          | Apple Development `OU=XWZC8G497C` (development-signed / unnotarized; zero Developer ID or ASC notarization credentials) |
| `paseo-nix` pin URL & SHA-256 (`PIN paseo`)     | `TBD` (include CI build & run URLs)                                                                                     |
| Android APK (`sh.paseo.fork`) tag & SHA-256     | `TBD`                                                                                                                   |
| Reviewed kit digest (`$KIT` scripts & executor) | `TBD`                                                                                                                   |

## 4. Shared Pre-Host Gates (All Active Hosts)

Run these steps for each host before touching installed files or services:

1. **Check gates.** Confirm `[hold]` is released by the operator. For `bigmac`, `vps-hub`, and `dann`, confirm the `mac-canary-verified` PASS receipt is recorded.
2. **Notify first.** Notify the `djbclark-ade` lead and the standing load watcher (`~/src/djbclark-ade/bin/load-watch watcher show --json`) of the host and window so the restart is not treated as an incident. Send:
   ```sh
   hermes-ping "paseo: rollout <host> starting"
   ```
3. **Create a fresh private `$RUN` directory.** Resolve the effective run base (`~/Library/Application Support/paseo-cutover` on macOS, `~/.local/state/paseo-cutover` on NixOS). Create a mode-`0700` direct child:
   ```sh
   umask 077
   RUN="<effective-run-base>/$(date -u +%Y%m%dT%H%M%SZ)"
   mkdir -m 700 "$RUN"
   ```
   Every run (primary cutover, Step 9b online quit, renewed quiet gate, recovery) uses its own fresh sibling directly under the run base. Never nest runs and never reuse another run's receipt or flag.
4. **Broadcast and quiesce.** Run `ade-tell-all-local` from a clean, verified ADE worktree (never the shared `~/src/djbclark-ade`), with `PASEO_HOME="$DATA_ROOT"` and `PASEO_HOST`/`PASEO_AGENT_ID` unset:
   ```sh
   env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE/bin/ade-tell-all-local" run \
     --message "paseo v0.21.1 fork maintenance on <host>. Pause new dispatches and reach a graceful idle point." \
     --state-dir "$RUN/broadcast" --json
   env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE/bin/ade-tell-all-local" quiet \
     --reason "paseo v0.21.1 fork rollout" --state-dir "$RUN/quiet" --json
   ```
   State the **15-minute** quiet receipt budget (`quiet.max_age_minutes = 15`) before starting. Every listing uses `--background` (`paseo ls -g --background --json`).
   - Proceed only on measured `QUIET PASS` or an operator override (`dialog` on macOS, `operator-message` question-card ID on NixOS; never a peer agent or Hermes message). An override prints `QUIET OVERRIDE` with exact counts and never contains `QUIET PASS`.
   - On NixOS, inspect the unit cgroup (`cgroup-inventory`). If `codex app-server` spawned by `plugin-process.js` inside `paseo.service` is present, verify every exact-match field of `[[quiet.allow]]` (`paseo-plugin-codex-app-server`: idle, no open rollout JSONL, no Paseo agent/session ID in env, socket stdio, no tty) before applying the standing allow. Any other non-quiet process stops the host.
5. **Day-of baseline and agent-ID inventory.** After quiescence, capture the full agent-ID set including archived:
   ```sh
   paseo ls -a -g --background --json --home "$DATA_ROOT" > "$RUN/pre-stop-agents.pre-quit.json"
   ```
   Run the host-specific baseline checks (`mac-identity` + `mac-profile-baseline` on macOS, `linux-baseline` on NixOS) and run `pins-vs-day-of-baseline`. Hold on any mismatch.
6. **Drain check.** Run `drain-check.py` (`mac` on macOS, `systemd` on NixOS as `paseo.service` user). Exit `0` passes. Exit `1` (legacy queue rows): copy the file beside the rollback snapshot and hold. Exit `2` (unverifiable home or supervisor): hold.
7. **Backup / rollback copy.** Create or verify the host's `rollback_copy` before any mutation.

## 5. macOS Cutover (`mac` Canary First, Then `bigmac`)

Variables used below: `$KIT` (hash-pinned kit directory), `$RUN` (mode-`0700` sibling run directory), `$DATA_ROOT` (`~/.paseo`), `$TESTED_SOURCE` (qualified source worktree), `$BEFORE` (`$RUN/pre-stop-agents.pre-quit.json`), and `CS` (the step-0 clean-environment wrapper for `$KIT/cutover_steps.py`).

### 5.1 Console Confirmation and Preflight

1. Confirm a physical Terminal with an attached `tmux` session outside Paseo's process tree (created while online; quote `'=<session>:0.0'` in zsh so `=` stays literal) and an independent device/channel for offline reporting. On `bigmac`, stopping the daemon also stops the orchestrating lead, so the physical Terminal carries the offline interval. Record the confirmation in `$RUN`.
2. Pause scheduled backups (such as Carbon Copy Cloner) during the window so transient mounts do not trip `lsof`.
3. Run `mac-rollback-copy`: create (with `ditto` while the daemon runs) or verify `~/.local/state/paseo-rollback/<date>-vendor-<version>/Paseo.app` (deep/strict codesign, signer, CDHash, ASAR SHA-256, byte identity to `/Applications/Paseo.app`).
4. Run `mac-quiet-gate`:
   ```sh
   CS quiet-gate --run-dir "$RUN" && CS quiet-check --run-dir "$RUN"
   ```
5. Run `drain-mac` and `mac-stop-check`:
   ```sh
   python3 -I -B "$KIT"/drain-check.py mac
   CS stop-check --run-dir "$RUN"
   ```
6. Capture pre-activation readiness **before** disconnecting or stopping the old supervisor:
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --capture > "$RUN/readiness-before.json"
   ```

### 5.2 Offline Vendor Quit (`mac-vendor-quit`)

Vendor Paseo's `before-quit` handler can install a cached update when online. Run this step in the physical Terminal / `tmux` console via `mac-offline42.sh` (or `CS quit-gate --target old --phase before --retry-network`):

1. Re-run `CS quiet-check --run-dir "$RUN"` directly before disconnecting.
2. Disconnect the Mac by any means (routes, VPN state, reachability flags, and proxy flags are diagnostics only).
3. Run the outcome-only offline probes (IPv4/IPv6 IP-literal HTTPS, update/asset host HTTPS, DNS lookup against configured and public resolvers, and CFNetwork when a system proxy is enabled). On a network-only refusal, leave the GUI open and retry in place within the bounded attempt limit (every attempt rechecks receipt freshness/scope, live listing, artifact, rollback copy, identity, pending cache, and ShipIt state). Preserve all evidence, including `ok: false` records.
4. After a clean before-pass, confirm with the lead over the independent channel, run the **final full re-probe immediately before manual `Cmd-Q`** (never automated Quit or Install), and quit the vendor GUI manually.
5. Immediately once the window closes, run `CS quit-gate --target old --phase after`.

**Offline recovery:**

- **Hold before Quit:** keep the vendor GUI open, cancel the quit, run `CS window-facts`, and ask the lead over the independent channel.
- **Hold after Quit:** keep the vendor GUI closed and run the old after-gate. If it passes, reconnect with the GUI closed and start a fresh sibling run. A failed after-gate requires a lead ruling while offline, recorded in `$RUN/lead-ruling-<utc>.txt`.

### 5.3 Apply Steps (Steps 4–8)

For every step below, run the **check form** (the same command without `--apply`) first, then run the `--apply` form attached to the physical Terminal. Never pipe an `--apply` command. Each `--apply` opens its own fresh `sudo-ask --no-window -k` Allow dialog (`hermes-ping` when each dialog appears) and may prompt for the local OS password (`/usr/bin/sudo -k`) in the physical Terminal; never copy password input into messages or logs.

1. `mac-stop`: `CS stop --run-dir "$RUN" --apply`
2. `mac-snapshot`: `CS snapshot --run-dir "$RUN" --apply`
3. `mac-stage`: `CS stage --run-dir "$RUN" --apply`
4. `mac-swap`: `CS swap --run-dir "$RUN" --apply`
5. `mac-launch`: `CS launch --run-dir "$RUN" --apply`

### 5.4 Readiness Wait and Verification

1. Wait for two-phase readiness against the pre-stop capture (5 s poll, warn > 120 s, timeout 300 s; refuses an old supervisor, any restart during startup, or missing `"Worker ready"` / `paseo.pid` publication):
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --before "$RUN/readiness-before.json" > "$RUN/readiness-after.json"
   ```
2. Run `mac-smoke` (read-only; >= 30 s on the Mac, every pre-upgrade agent ID present as a subset check, About shows the fork, no Update available callout, built-in plugins intact, SQLite `quick_check`, no App Translocation paths):
   ```sh
   CS smoke --run-dir "$RUN" --target new --window-seen --agents-before "$BEFORE" --agents-after "$RUN/after-agents.json"
   ```
3. Run `mac-identity-compare` (read-only):

   ```sh
   python3 -I -B "$KIT"/mac-identity.py --worktree "$TESTED_SOURCE" --compare "$RUN/identity-before.json"
   ```

   - Exit `0`: identity unchanged (pass).
   - Exit `1`: identity changed (`on_fail = rollback`).
   - Exit `2`: could not verify (indeterminate — hold and ask the lead without rolling back).

4. Confirm effective relay state with the operator.

### 5.5 Step 9b Online Updater Inertness (`mac-updater-online-quit` and `mac-updater-inert`)

Run only after every `verify` check passes:

1. Create a fresh sibling `$ONLINE_RUN` directly under `~/Library/Application Support/paseo-cutover`. **Never** nest it inside `$RUN` and **never** pass `--recovery` for Step 9b.
2. Repeat the warning, `ade-tell-all-local` reports, and console confirmation in `$ONLINE_RUN`. Require a measured `QUIET PASS`.
3. Capture the live fork supervisor **before** quitting:
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --capture > "$ONLINE_RUN/readiness-before.json"
   ```
4. With its own fresh Allow dialog, quit the fork GUI once while online (quitting the GUI can stop its managed daemon, and on `bigmac` the lead).
5. Run read-only `mac-updater-inert`: confirm bundle `CDHash` and `app.asar` SHA-256 are unchanged, updater cache is untouched, no `quitAndInstall` event occurred, and ShipIt is inactive.
6. Relaunch the fork GUI as approved. If Quit stopped the supervisor, run `mac_wait_ready.py --before "$ONLINE_RUN/readiness-before.json" > "$ONLINE_RUN/readiness-after.json"`; otherwise verify unchanged supervisor/worker PIDs and start times against `$ONLINE_RUN/readiness-before.json` before reconnecting agents.

### 5.6 macOS Rollback (`mac-rollback` and `mac-launch-old`)

1. Capture pre-rollback state into a **separate** file (handles an already-exited fork daemon):
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --capture --allow-stopped > "$RUN/readiness-rollback-before.json"
   ```
2. Record rollback quiet evidence in `$RUN/rollback-quiescence` with `--recovery`.
3. Quit the fork offline (`--target new`; may proceed without a live recovery listing only when no supervisor, worker, or listener remain). Run check form first, then with its own fresh Allow dialog:
   ```sh
   CS rollback --run-dir "$RUN" --apply
   ```
4. Launch the restored vendor bundle offline (re-arms the log cursor on the restored `daemon.log` while preserving the pre-rollback supervisor identity check). Run check form first, then with its own fresh Allow dialog:
   ```sh
   CS launch-old --run-dir "$RUN" --apply
   ```
5. Wait for rollback readiness using the rollback capture file:
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --before "$RUN/readiness-rollback-before.json" > "$RUN/readiness-rollback-after.json"
   ```
6. Repeat old smoke, identity comparison, and agent-continuity subset check. Preserve all failed profiles, snapshots, and logs.

## 6. NixOS Cutover (`vps-hub` and `dann`)

Eligible in parallel with `bigmac` and with each other **only after** the `mac` canary PASS receipt is recorded (`mac-canary-verified`).

### 6.1 Baseline, Preflight, and Drain

1. Capture `linux-baseline` and `agent-inventory`: `nixos-version --configuration-revision`, `paseo.service` state, daemon version and fork marker, and `paseo ls -a -g --background --json --home "$DATA_ROOT" > "$RUN/pre-stop-agents.pre-quit.json"`.
2. Inspect the unit cgroup (`cgroup-inventory`):
   ```sh
   systemctl show paseo.service -p KillMode -p ControlGroup && systemd-cgls --unit paseo.service
   ```
   `KillMode=control-group` terminates every process in the cgroup on restart; the daemon respawns its plugin helpers. Confirm any `codex app-server` child matches every field of `[[quiet.allow]]` (`paseo-plugin-codex-app-server`).
3. Run `linux-quiet-gate`:
   ```sh
   python3 -I -B "$KIT"/quiet_gate.py --run-dir "$RUN" --paseo-home "$DATA_ROOT" --paseo-cli /run/current-system/sw/bin/paseo
   ```
4. Run `drain-systemd` as the `paseo.service` user over SSH:
   ```sh
   python3 -I -B "$KIT"/drain-check.py systemd
   ```
   Verify `$SERVICE_HOME` matches the live supervisor's `PASEO_HOME`.

### 6.2 Promotion and Activation (`nix-promote`)

Requires an `operator-message` approval (djbclark's own answer to a `question-card` in the lead's session, recorded by card ID in `$RUN`; never a peer agent or Hermes message).

1. Re-run `quiet_gate.py --check` right before promotion (15-minute budget).
2. Record the current `deploy-vps-hub` (`site-djbclark`) or `deploy-dann` (`site-dann`) SHA as `rollback_copy`.
3. Promote only the verified `master` head (carrying the qualified `paseo-nix` pin) onto the host's deploy branch.
4. Re-run `quiet_gate.py --check` right before starting `nixos-upgrade.service`.
5. As the `paseo.service` user, run readiness `capture` immediately before starting `nixos-upgrade.service`:
   ```sh
   /run/current-system/sw/bin/python3 -I -B "$KIT"/fork10_wait_ready.py --paseo-home "$SERVICE_HOME" --capture > "$RUN/readiness-before.json"
   ```
6. Start `nixos-upgrade.service` and wait for it to report `Result=success`.

### 6.3 Readiness Wait and Verification (`linux-verify`)

1. Only after `nixos-upgrade.service` reports `Result=success`, run the two-phase readiness wait as the `paseo.service` user (5 s poll, warn > 120 s, timeout 300 s; `DAEMON_NOT_READY` inside the bound is not a failure):
   ```sh
   /run/current-system/sw/bin/python3 -I -B "$KIT"/fork10_wait_ready.py --paseo-home "$SERVICE_HOME" --before "$RUN/readiness-before.json" > "$RUN/readiness-after.json" 2> "$RUN/readiness-lifecycle.log"
   ```
2. Verify `nixos-version --configuration-revision` matches the promoted SHA.
3. Verify the daemon version and fork marker match the `v0.21.1` fork build.
4. Verify every pre-upgrade agent ID from `$RUN/pre-stop-agents.pre-quit.json` is still listed (subset check) and live smoke passes.

### 6.4 NixOS Rollback (`nix-rollback`)

Requires an `operator-message` approval (`question-card` ID recorded in `$RUN`).

1. Promote the recorded previous `deploy-<host>` SHA back onto the host's deploy branch.
2. As the `paseo.service` user, run `rollback_capture` into its **own** file just before starting `nixos-upgrade.service`:
   ```sh
   /run/current-system/sw/bin/python3 -I -B "$KIT"/fork10_wait_ready.py --paseo-home "$SERVICE_HOME" --capture > "$RUN/readiness-rollback-before.json"
   ```
3. Start `nixos-upgrade.service` and wait for `Result=success`.
4. Run `rollback_run` against the rollback capture file:
   ```sh
   /run/current-system/sw/bin/python3 -I -B "$KIT"/fork10_wait_ready.py --paseo-home "$SERVICE_HOME" --before "$RUN/readiness-rollback-before.json" > "$RUN/readiness-rollback-after.json" 2> "$RUN/readiness-rollback-lifecycle.log"
   ```
5. Repeat `linux-verify` against the previous version. On a failed rollback wait, hold the host, preserve all logs, and report to the lead before any further restart.

## 7. Plugin Currency Gate (`paseo-plugin-updates`, All Active Hosts)

Run after daemon readiness on every active host (requires `operator-message` approval; plugin updates do not imply a daemon restart):

1. Execute every plugin command as the host daemon/service user with `PASEO_HOME="$DATA_ROOT"` (resolved from the running supervisor on Linux) and inherited `PASEO_HOST` and `PASEO_AGENT_ID` unset.
2. Inventory every installed plugin and its source/revision into `$RUN`.
3. Dry-run, then run ADE's `30-paseo-plugins` updater for non-fork remote plugins.
4. For fork-mapped plugins, select the latest qualified version from the configured fork/channel and update through its reviewed owner path. For directory plugins, verify the owner's current source/snapshot.
5. Re-run the full plugin inventory. Hold the host if any plugin is stale or unverifiable.
6. **On `mac`:** verify `vitals >= 1.3.1` and confirm its `update --check` reports current.
7. Record per-host receipts in `$RUN`.

## 8. Completion and Handoff (`record-result`)

1. Record all fingerprints, identity comparisons, agent listings, version checks, updater-callout checks, and plugin receipts in `$RUN`.
2. Keep every rollback copy, stopped snapshot, and failed profile. This runbook authorizes no cleanup.
3. Send `hermes-ping "paseo: <host> verified"` and notify leads on that host to resume dispatch.
4. After `mac` passes, record the `mac` canary PASS receipt before admitting `bigmac`, `vps-hub`, or `dann`.
5. After all four active hosts pass, record any new project-specific lessons in [docs/rollout/lessons.md](lessons.md) and send `hermes-ping "paseo: rollout done, 4 hosts verified"` with the full release URL.
