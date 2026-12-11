# Paseo `v0.21.1` Fork 13 Rollout Runbook (rev 43 kit)

> **HOLD — NO LIVE INSTALLS OR RESTARTS.**
> `.ade/rollout.toml` sets `[hold] auto_lift = false`. Keep every host on hold until every pre-canary condition in `[hold.conditions]` (`exact-source`, `ci-green`, `runbook-review`, `nix-sha`, `artifact-pins`, `baselines`) is recorded true and the operator explicitly releases the hold. Until qualified artifact pins are populated, `cutover_steps.py` supports only `--version` in real mode and refuses every mutating step.

This runbook pairs with [.ade/rollout.toml](../../.ade/rollout.toml) (validated by `~/src/djbclark-ade/bin/ade-rollout-check --repo <worktree> --json`), the bundled executable kit in `scripts/rollout/`, and [docs/rollout/lessons.md](lessons.md). Generic rollout rules live in `~/src/djbclark-ade/skills/rollout/SKILL.md`.

## 0. Step-0 Clean-Environment Wrapper and Variables

Set these variables per host before running any command in this runbook:

- `$KIT` — absolute path to `<repo>/scripts/rollout` on the reviewed rollout revision.
- `CS` — clean-environment executor wrapper `"$KIT"/cs.sh --host "$HOST_NAME"` (`env -i` with minimal `PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `LC_ALL=C.UTF-8`, inherited `PASEO_HOST` and `PASEO_AGENT_ID` stripped, `/usr/bin/python3 -I -B "$KIT/cutover_steps.py"`).
- `$HOST_NAME` — target host name (`mac`, `bigmac`, `vps-hub`, or `dann`).
- `$RUN` — fresh mode-`0700` sibling directory directly under the host's run base.
- `$ONLINE_RUN` — Step 9b's separate mode-`0700` sibling directory directly under the run base.
- `$DATA_ROOT` — host Paseo data root (`~/.paseo` on macOS; `paseo.service` `PASEO_HOME` on NixOS).
- `$SERVICE_HOME` — Linux `paseo.service` `PASEO_HOME`, verified against the live supervisor.
- `$TESTED_SOURCE` — checked-out qualified `v0.21.1` fork worktree.
- `$BEFORE` — `$RUN/pre-stop-agents.pre-quit.json`.
- `$ROLLOUT_ID` — unique rollout ID for this wave (must match `$PINS_FILE`).
- `$PINS_FILE` — read-only JSON pin file containing `rollout_id`, `source_sha`, `tree_sha`, `release_tag`, `macos_zip_sha256`, `macos_asar_sha256`, `macos_cdhash`, `macos_team_id`, and `kit_manifest_sha256`.
- `$CANARY_RECEIPT` — path to the `mac` canary PASS receipt JSON (and sibling `.sha256`) produced by `mac_canary_receipt.py produce`.
- `$HOLD_FILE` — path to the atomic revocation/hold marker JSON written by `mac_canary_receipt.py revoke`.
- `$PASEO_CLI` — verified host `paseo` CLI binary bound to the running daemon (`/Applications/Paseo.app/Contents/Resources/bin/paseo` on macOS; `/run/current-system/sw/bin/paseo` on NixOS).

Define the convenience shell function in the physical Mac console if running interactive steps:

```sh
CS() { /bin/sh "$KIT/cs.sh" --host "$HOST_NAME" "$@"; }
```

## 1. Rollout Order, Canary Gate, and Controller Overlap Rules

The operator issued an explicit order exception (`djbclark 2026-12-11`, relayed via Fork 13 rollout lead `1f93f113-dc52-4907-bd99-fac98d3a9622`). To prevent a dead-controller race when `bigmac` stops its daemon and lead, execution follows three strict stages:

1. **Stage 1 — Serial Canary (`mac`, `srv_Tx7RCZhoP1fs`):** Cut over `mac` alone while the orchestrating lead on `bigmac` stays live. Complete readiness, `mac-smoke`, `mac-identity-compare`, Step 9b (`mac-updater-online-quit` and `mac-updater-inert`), and `verify-plugin-inventory`, then run `mac_canary_receipt.py produce` to emit `$CANARY_RECEIPT` and `$CANARY_RECEIPT.sha256`.
2. **Stage 2A — Exclusive Operator Mac (`bigmac`, `srv_3QHQeiJniWBD`):** Admit `bigmac` only after `mac_canary_receipt.py verify` exits `0`. Run `bigmac` alone through its physical Terminal / `tmux` session outside Paseo. **Zero NixOS (`vps-hub` or `dann`) promotions, upgrades, or rollbacks may overlap `bigmac`'s offline/stop/restart window**, because stopping `bigmac` stops the orchestrating lead and the `question-card` approval channel.
3. **Stage 2B — Parallel NixOS (`vps-hub`, `srv_N-kMZYxz7uv1`; `dann`, `srv_DIviLykMZPIM`):** Run `vps-hub` and `dann` in parallel **with each other** only after `mac_canary_receipt.py verify` exits `0` **and** while `bigmac`'s controlling lead is live (default: after Stage 2A verifies `bigmac` back online; if the operator explicitly elects Stage 2B before Stage 2A, both NixOS hosts must finish and verify before `bigmac` enters its offline/stop window).

### Controller, Revocation, and In-Flight Supervision

- **Controlling lead and approvals:** The live `bigmac` rollout lead supervises Stage 1 and Stage 2B and owns all `operator-message` `question-card` approvals. Stage 2A runs exclusively in `bigmac`'s physical Terminal with local `fresh-dialog` (`sudo-ask --no-window -k`) approvals.
- **Receipt storage and transfer:** Store `$PINS_FILE`, `$CANARY_RECEIPT`, `$CANARY_RECEIPT.sha256`, and `$HOLD_FILE` under the rollout control directory on `bigmac` (mode `0700`). Before any NixOS host begins preflight or executes a mutation, sync `$PINS_FILE`, `$CANARY_RECEIPT`, `$CANARY_RECEIPT.sha256`, and `$HOLD_FILE` (if present) to the host's `$RUN/control/` and run `mac_canary_receipt.py verify` there.
- **Revocation on failure or rollback:** On any failure or rollback on any host, immediately write `$HOLD_FILE` on the controller and sync it to active hosts:
  ```sh
  python3 -I -B "$KIT"/mac_canary_receipt.py revoke \
    --hold-file "$HOLD_FILE" --host "$HOST_NAME" --reason "<concise failure>" --rollout-id "$ROLLOUT_ID"
  ```
  Every downstream host re-runs `mac_canary_receipt.py verify` at preflight entry **and immediately before every mutating activation** (`nix-promote`, `mac-vendor-quit`, `mac-stop`, `mac-swap`). Any present `$HOLD_FILE` causes `verify` to exit non-zero and halt unstarted mutations immediately.
- **In-flight sibling supervision:** During Stage 2B, because `bigmac`'s controlling lead stays live, if one NixOS host fails while its sibling is already inside `nixos-upgrade.service`, the live lead revokes `$HOLD_FILE` (blocking any further mutations) and supervises the already-in-flight sibling to either clean verification or controlled `nix-rollback`.

`ade-rollout-check` emits the flat ordered list `["mac", "bigmac", "vps-hub", "dann"]` (with one expected `[order]` warning because `bigmac` precedes `vps-hub`). Every host runs its own independent quiet, drain, backup, readiness, verify, plugin-currency, and rollback gates.

## 2. Fleet Host Inventory

| Host          | Live `serverId`    | Platform | Role                      | Order     | Access                                                                       | `data_root`                                                 | Rollback target                                                                       |
| ------------- | ------------------ | -------- | ------------------------- | --------- | ---------------------------------------------------------------------------- | ----------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| `mac`         | `srv_Tx7RCZhoP1fs` | `macos`  | `local` (Stage 1 canary)  | 10        | Physical Terminal / `tmux` outside Paseo + independent reporting device      | `~/.paseo`                                                  | `~/.local/state/paseo-rollback/20261205-vendor-0.19.1/Paseo.app`                      |
| `bigmac`      | `srv_3QHQeiJniWBD` | `macos`  | `operator-mac` (Stage 2A) | 20        | Physical Terminal / `tmux` outside Paseo tree + independent reporting device | `~/.paseo`                                                  | `~/.local/state/paseo-rollback/20261206-vendor-0.19.2/Paseo.app`                      |
| `vps-hub`     | `srv_N-kMZYxz7uv1` | `nixos`  | `remote` (Stage 2B)       | 30        | SSH (`paseo.service` user)                                                   | `PASEO_HOME` of `paseo.service` (read from live supervisor) | Previous `deploy-vps-hub` promotion SHA (`site-djbclark`)                             |
| `dann`        | `srv_DIviLykMZPIM` | `nixos`  | `remote` (Stage 2B)       | 40        | SSH (`paseo.service` user)                                                   | `PASEO_HOME` of `paseo.service` (read from live supervisor) | Previous `deploy-dann` promotion SHA (`site-dann`)                                    |
| `vps-primary` | —                  | `nixos`  | `remote`                  | 50 (skip) | —                                                                            | —                                                           | Skipped: test-only host, decommissioned from production rollout in favor of `vps-hub` |
| `defeat`      | —                  | `macos`  | `local`                   | 60 (skip) | —                                                                            | —                                                           | Skipped: no running Paseo; macOS 10.15.8 is below the 13.0 minimum                    |

## 3. Release Artifact Identity, Signing Policy, and Android Timing

This rollout distinguishes two separate Android events:

1. **Pre-canary combined public GitHub Release publication (part of `[hold]` `artifact-pins`):** The qualified `v0.21.1` self-use release workflow publishes the Android APK (`sh.paseo.fork`) and the Apple Development (`OU=XWZC8G497C`, unnotarized) macOS arm64 ZIP together on the public GitHub Release tag before Stage 1 (`mac` canary) begins. Mark the release manifest and notes explicitly as development-signed / unnotarized, with zero Developer ID or App Store Connect notarization credentials.
2. **Post-rollout Android device installation:** Installing the published `sh.paseo.fork` APK onto operator phones happens only after all four server/desktop hosts verify cleanly and is not a host entry in `.ade/rollout.toml`.

Never store tokens or credentials in `.ade/rollout.toml`, this runbook, `$PINS_FILE`, or run logs (`[approvals] secrets = []`). Fill every `TBD` row below, `$PINS_FILE`, and `scripts/rollout/cutover_steps.py` (`EXPECT_REAL`) before lifting `[hold]`. On cutover day, compare every frozen pin against the day-of baseline (`pins-vs-day-of-baseline`); any mismatch holds the host until freshly reviewed pins are issued.

| Pin                                                           | Value (fill before lifting `[hold]`)                                                                                    |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Upstream tag & peeled commit SHA                              | `v0.21.1` -> `cfdc734f2bf8a4468138ed1ac9d90510ab872b80`                                                                 |
| Fork integration commit SHA (`frdminc/paseo`)                 | `TBD`                                                                                                                   |
| Fork integration tree SHA                                     | `TBD`                                                                                                                   |
| Combined public GitHub Release tag & URL                      | `TBD`                                                                                                                   |
| macOS arm64 ZIP filename & byte size                          | `TBD`                                                                                                                   |
| macOS arm64 ZIP SHA-256                                       | `TBD`                                                                                                                   |
| macOS `app.asar` SHA-256                                      | `TBD`                                                                                                                   |
| macOS bundle `CDHash`                                         | `TBD`                                                                                                                   |
| macOS signing identity                                        | Apple Development `OU=XWZC8G497C` (development-signed / unnotarized; zero Developer ID or ASC notarization credentials) |
| macOS updater disable marker                                  | Regular file `Contents/Resources/disable-app-updates` present; `app-update.yml` absent                                  |
| `paseo-nix` pin URL & SHA-256 (`PIN paseo`)                   | `TBD` (include CI build & run URLs)                                                                                     |
| Android APK (`sh.paseo.fork`) tag & SHA-256 (pre-canary pub)  | `TBD`                                                                                                                   |
| Reviewed kit manifest SHA-256 (`scripts/rollout/` + runbooks) | `TBD`                                                                                                                   |

## 4. Shared Pre-Host Gates (All Active Hosts)

Run these steps for each host before touching installed files or services:

1. **Check pre-canary hold and downstream canary gate.** Confirm `[hold]` is released by the operator. For `bigmac`, `vps-hub`, and `dann`, run `mac-canary-verified` at entry and again before every mutation:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py verify \
     --receipt "$CANARY_RECEIPT" \
     --pins-file "$PINS_FILE" \
     --hold-file "$HOLD_FILE" \
     --max-age-hours 24 \
     --expect-rollout-id "$ROLLOUT_ID"
   ```
2. **Notify first.** Notify the `djbclark-ade` lead and the standing load watcher (`~/src/djbclark-ade/bin/load-watch watcher show --json`) of the host and window so the restart is not treated as an incident. Send:
   ```sh
   hermes-ping "paseo: rollout $HOST_NAME starting"
   ```
3. **Fresh run dir.** Resolve the effective run base (`~/Library/Application Support/paseo-cutover` on macOS, `~/.local/state/paseo-cutover` on NixOS). Create a mode-`0700` direct child:
   ```sh
   umask 077
   B="<effective-run-base>"
   RUN="$B/$(date -u +%Y%m%dT%H%M%SZ)"
   mkdir -m 700 "$RUN"
   ```
   Every run (primary cutover, Step 9b online quit, renewed quiet gate, recovery) uses its own fresh sibling directly under `$B`. Never nest runs and never reuse another run's receipt or flag.
4. **Broadcast and quiesce.** Run `ade-tell-all-local` from a clean, verified ADE worktree (never the shared `~/src/djbclark-ade`), with `PASEO_HOME="$DATA_ROOT"` and `PASEO_HOST`/`PASEO_AGENT_ID` unset:
   ```sh
   env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE/bin/ade-tell-all-local" run \
     --message "paseo v0.21.1 fork maintenance on $HOST_NAME. Pause new dispatches and reach a graceful idle point." \
     --state-dir "$RUN/broadcast" --json
   env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE/bin/ade-tell-all-local" quiet \
     --reason "paseo v0.21.1 fork rollout" --state-dir "$RUN/quiet" --json
   ```
   State the **15-minute** quiet receipt budget (`quiet.max_age_minutes = 15`) before starting. Every listing uses `--background` (`paseo ls -g --background --json`).
   - Proceed only on measured `QUIET PASS` or an operator override (`dialog` on macOS, `operator-message` question-card ID on NixOS from the live `bigmac` lead; never a peer agent or Hermes message). An override prints `QUIET OVERRIDE` with exact counts and never contains `QUIET PASS`.
   - On NixOS, inspect the unit cgroup (`cgroup-inventory`). If `codex app-server` spawned by `plugin-process.js` inside `paseo.service` is present, verify every exact-match field of `[[quiet.allow]]` (`paseo-plugin-codex-app-server`, expires `2026-12-31`: idle, no open rollout JSONL, no Paseo agent/session ID in env, socket stdio, no tty) and confirm landing approval with the operator before applying. Any other non-quiet process stops the host.
5. **Day-of baseline and agent-ID inventory.** After quiescence, capture the full agent-ID set including archived:
   ```sh
   paseo ls -a -g --background --json --home "$DATA_ROOT" > "$RUN/pre-stop-agents.pre-quit.json"
   ```
   Every pre-upgrade ID must remain in the post-upgrade listing (subset check). Newly created IDs may appear after launch and are allowed.
   Run the host-specific baseline checks (`mac-identity` + `mac-profile-baseline` on macOS, `linux-baseline` on NixOS) and run `pins-vs-day-of-baseline`. Hold on any mismatch.
6. **Drain check.** Run `drain_check.py` (`mac` on macOS, `systemd` on NixOS as `paseo.service` user). Exit `0` passes. Exit `1` (legacy queue rows): copy the file beside the rollback snapshot and hold. Exit `2` (unverifiable home or supervisor): hold.
7. **Backup / rollback copy.** Create or verify the host's `rollback_copy` before any mutation.

## 5. macOS Cutover (`mac` Stage 1 Canary, Then `bigmac` Stage 2A)

### Step 1. Console Confirmation, Rollback Copy, and Quiet Gate

1. Confirm a physical Terminal with an attached `tmux` session outside Paseo's process tree (created while online; quote `'=<session>:0.0'` in zsh so `=` stays literal) and an independent device/channel for offline reporting. On `bigmac`, verify zero NixOS hosts are in flight before starting because stopping `bigmac` stops the orchestrating lead. Record the confirmation in `$RUN`.
2. Pause scheduled backups (such as Carbon Copy Cloner) during the window so transient mounts do not trip `lsof`.
3. Create (with `ditto` while the daemon runs) or verify the bundle-only rollback copy (`~/.local/state/paseo-rollback/20261205-vendor-0.19.1/Paseo.app` on `mac`; `~/.local/state/paseo-rollback/20261206-vendor-0.19.2/Paseo.app` on `bigmac`): deep/strict `codesign`, signer, CDHash, ASAR SHA-256, and byte identity to `/Applications/Paseo.app`.
4. Capture macOS baselines:
   ```sh
   python3 -I -B "$KIT"/mac_identity.py --worktree "$TESTED_SOURCE" > "$RUN/identity-before.json"
   python3 -I -B "$KIT"/mac_profile_baseline.py > "$RUN/profile-baseline.json"
   ```
5. Run the quiet gate and drain check:
   ```sh
   "$KIT"/cs.sh --host "$HOST_NAME" quiet-gate --run-dir "$RUN"
   "$KIT"/cs.sh --host "$HOST_NAME" quiet-check --run-dir "$RUN"
   python3 -I -B "$KIT"/drain_check.py mac
   "$KIT"/cs.sh --host "$HOST_NAME" stop-check --run-dir "$RUN"
   ```
6. Capture pre-activation readiness **before** disconnecting or stopping the old supervisor:
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --capture > "$RUN/readiness-before.json"
   CS readiness-capture --run-dir "$RUN" --target new
   ```

### IV. Quitting Paseo offline

A vendor GUI is already running before step 4. Vendor Paseo's `before-quit` handler (`installUpdateOnQuit`) can install a cached update when online. Run this section in the physical Terminal / `tmux` console via the guided wrapper (which calls `cs.sh`):

```sh
/bin/sh "$KIT/mac-offline.sh" "$HOST_NAME" "$RUN"
```

1. On `bigmac`, re-run `mac_canary_receipt.py verify` right before disconnecting. Re-run `CS quiet-check --run-dir "$RUN"` directly before disconnecting.
2. Disconnect the Mac by any means. Network route tables, interface state, VPN state, reachability flags, and proxy flags are diagnostics only.
3. Run `CS quit-gate --run-dir "$RUN" --target old --phase before --retry-network`. It runs outcome-only probes: direct HTTPS to two IPv4 and two IPv6 IP literals, direct HTTPS to the update/asset hosts, DNS lookups against configured and public resolvers, and CFNetwork when a system proxy is enabled. On a network-only refusal, leave the GUI open and retry in place within the bounded attempt limit. Preserve all evidence, including `ok: false` records.
4. After a clean before-pass, confirm with the lead over the independent channel, run the **final full re-probe immediately before manual `Cmd-Q`** (never automated Quit or Install), and quit the vendor GUI manually.
5. Immediately once the window closes, stay offline and run `CS quit-gate --run-dir "$RUN" --target old --phase after`.

**Offline recovery:**

- **Hold before Quit:** keep the vendor GUI open, cancel the quit, run `CS window-facts --run-dir "$RUN" --window vendor`, and ask the lead over the independent channel.
- **GUI disappears before a passing before gate:** stay offline, run `CS quit-gate --run-dir "$RUN" --target old --phase after` and `CS window-facts --run-dir "$RUN" --window vendor`, and wait for a lead ruling recorded in `$RUN/lead-ruling-<utc>.txt`.
- **Hold after Quit:** Keep the vendor GUI closed while offline and run the old after-gate. If it passes, reconnect with the GUI closed and start a fresh sibling run. A failed after-gate requires a lead ruling while offline, recorded in `$RUN/lead-ruling-<utc>.txt`.

### Step 4. Stop the Daemon (`mac-stop`)

Check form first, then `--apply` attached to the physical Terminal (never piped; fresh `sudo-ask --no-window -k` Allow dialog; expect a possible local `/usr/bin/sudo -k` OS password prompt in Terminal and never copy password input into logs):

```sh
"$KIT"/cs.sh --host "$HOST_NAME" stop --run-dir "$RUN"
"$KIT"/cs.sh --host "$HOST_NAME" stop --run-dir "$RUN" --apply
CS stop-check --run-dir "$RUN" --expect-stopped
```

### Step 5. Snapshot Stopped Profile (`mac-snapshot`)

```sh
"$KIT"/cs.sh --host "$HOST_NAME" snapshot --run-dir "$RUN"
"$KIT"/cs.sh --host "$HOST_NAME" snapshot --run-dir "$RUN" --apply
```

### Step 6. Stage the Signed Archive (`mac-stage`)

```sh
"$KIT"/cs.sh --host "$HOST_NAME" stage --run-dir "$RUN"
"$KIT"/cs.sh --host "$HOST_NAME" stage --run-dir "$RUN" --apply
```

### Step 7. Swap the Bundle (`mac-swap`)

```sh
"$KIT"/cs.sh --host "$HOST_NAME" swap --run-dir "$RUN"
"$KIT"/cs.sh --host "$HOST_NAME" swap --run-dir "$RUN" --apply
```

Leave the app closed after the swap and reconnect only at the reviewed reconnection point.

### Step 8. Launch the New Fork (`mac-launch`)

```sh
"$KIT"/cs.sh --host "$HOST_NAME" launch --run-dir "$RUN"
"$KIT"/cs.sh --host "$HOST_NAME" launch --run-dir "$RUN" --apply
```

### Step 9. Readiness Wait and Verification (`mac-smoke` and `mac-identity-compare`)

1. Wait for two-phase readiness against the pre-stop capture (5 s poll, warn > 120 s, timeout 300 s; refuses an old supervisor, any restart during startup, or missing `"Worker ready"` / `paseo.pid` publication):
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --before "$RUN/readiness-before.json" > "$RUN/readiness-after.json"
   CS readiness --run-dir "$RUN" --target new
   ```
2. Capture post-launch agent listing (including archived and background):
   ```sh
   paseo ls -a -g --background --json --home "$DATA_ROOT" > "$RUN/after-agents.json"
   ```
3. Run `mac-smoke` (read-only; >= 30 s, every pre-upgrade ID present as a subset check, About shows the fork, no Update available callout, built-in plugins intact, SQLite `quick_check`, no App Translocation paths; write `$RUN/smoke-receipt.json` with `{"ok": true, "status": "PASS"}` only after exit `0`):
   ```sh
   "$KIT"/cs.sh --host "$HOST_NAME" smoke --run-dir "$RUN" --target new --window-seen --agents-before "$BEFORE" --agents-after "$RUN/after-agents.json"
   ```
4. Run `mac-identity-compare` (read-only):

   ```sh
   python3 -I -B "$KIT"/mac_identity.py --worktree "$TESTED_SOURCE" --compare "$RUN/identity-before.json" > "$RUN/identity-compare.json"
   ```

   - Exit `0`: identity unchanged (pass).
   - Exit `1`: identity changed (`on_fail = rollback`).
   - Exit `2`: could not verify (indeterminate — hold and ask the lead without rolling back).

5. Confirm effective relay state with the operator.

#### Step 9b. Online Updater Inertness (`mac-updater-online-quit` and `mac-updater-inert`)

Run only after every `verify` check passes. Never pass `--recovery` for step 9b.

1. Create a fresh sibling directory directly under `$B`:
   ```sh
   umask 077
   ONLINE_RUN="$B/$(date -u +%Y%m%dT%H%M%SZ)-online-smoke"
   mkdir -m 700 "$ONLINE_RUN"
   ```
2. Repeat the warning, `ade-tell-all-local` reports, and console confirmation in `$ONLINE_RUN`. Require a measured `QUIET PASS`:
   ```sh
   CS quiet-gate --run-dir "$ONLINE_RUN"
   CS quiet-check --run-dir "$ONLINE_RUN"
   ```
3. Capture the live fork supervisor **before** quitting:
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --capture > "$ONLINE_RUN/readiness-before.json"
   ```
4. With its own fresh Allow dialog, quit the fork GUI once while online (quitting the GUI can stop its managed daemon, and on `bigmac` the lead; keep zero NixOS hosts overlapping).
5. Run read-only `mac-updater-inert`: confirm bundle `CDHash` and `app.asar` SHA-256 are unchanged, updater cache is untouched, no `quitAndInstall` event occurred, and ShipIt is inactive. Record `$ONLINE_RUN/online-quit-receipt.json` (`{"ok": true, "status": "PASS"}`) only when every check passes.
6. Relaunch the fork GUI as approved. If Quit stopped the supervisor, run `mac_wait_ready.py --before "$ONLINE_RUN/readiness-before.json" > "$ONLINE_RUN/readiness-after.json"`; otherwise verify unchanged supervisor/worker PIDs and start times against `$ONLINE_RUN/readiness-before.json` before reconnecting agents.

### Abort before the swap

- **Case 1 (no stopped snapshot exists):** Do not start any Paseo daemon until `$RUN/snapshot.done.json` exists. Wait briefly and run `CS stop-check --run-dir "$RUN" --expect-stopped`, or take a manual `ditto` copy of `~/.paseo` and `~/Library/Application Support/Paseo` into `$RUN/manual-<ts>`, then contact the lead.
- **Case 2 (stopped snapshot exists, vendor bundle still installed):** Do not start anything yet. Have the lead review the failure outside Paseo, record authorization in `$RUN/lead-ruling-<utc>.txt`, and only then restart the vendor daemon.

### Step 12. macOS Rollback (`mac-rollback`)

1. Immediately revoke downstream admission (`mac_canary_receipt.py revoke --hold-file "$HOLD_FILE" --host "$HOST_NAME" --reason "macOS rollback" --rollout-id "$ROLLOUT_ID"`).
2. Capture pre-rollback state into a **separate** file (handles an already-exited fork daemon):
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --capture --allow-stopped > "$RUN/readiness-rollback-before.json"
   CS readiness-capture --run-dir "$RUN" --target old
   ```
3. Record rollback quiet evidence in `$RUN/rollback-quiescence` with `--recovery`.
4. Quit the fork offline (`--target new`), then run check form first and `--apply` with its own fresh Allow dialog:
   ```sh
   "$KIT"/cs.sh --host "$HOST_NAME" rollback --run-dir "$RUN"
   "$KIT"/cs.sh --host "$HOST_NAME" rollback --run-dir "$RUN" --apply
   ```

### Step 13. Offline Launch and Guarded Quit of Restored Vendor Bundle (`mac-launch-old`)

1. Launch the restored vendor bundle offline (re-arms the log cursor on the restored `daemon.log` while preserving the pre-rollback supervisor identity check), check form first then `--apply`:
   ```sh
   CS launch-old --run-dir "$RUN"
   CS launch-old --run-dir "$RUN" --apply
   ```
2. Wait for rollback readiness using the rollback capture file:
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --before "$RUN/readiness-rollback-before.json" > "$RUN/readiness-rollback-after.json"
   CS readiness --run-dir "$RUN" --target old
   ```
3. Repeat old smoke, identity comparison, and agent-continuity subset check while offline, then perform the guarded offline quit and keep the restored pinned vendor GUI closed while reconnecting. Preserve all failed profiles, snapshots, and logs.

## 6. NixOS Cutover (`vps-hub` and `dann`, Stage 2B)

Eligible in parallel with each other **only after** `mac_canary_receipt.py verify` passes **and** while `bigmac`'s controlling lead is live (never overlapping `bigmac`'s offline/stop window).

### 6.1 Baseline, Preflight, and Drain

1. Run `mac_canary_receipt.py verify` on the synced control files (`$CANARY_RECEIPT`, `$PINS_FILE`, `$HOLD_FILE`).
2. Capture `linux-baseline` and `agent-inventory`: `nixos-version --configuration-revision`, `paseo.service` state, daemon version and fork marker, and `paseo ls -a -g --background --json --home "$DATA_ROOT" > "$RUN/pre-stop-agents.pre-quit.json"`.
3. Inspect the unit cgroup (`cgroup-inventory`):
   ```sh
   systemctl show paseo.service -p KillMode -p ControlGroup && systemd-cgls --unit paseo.service
   ```
   `KillMode=control-group` terminates every process in the cgroup on restart; the daemon respawns its plugin helpers. Confirm any `codex app-server` child matches every field of `[[quiet.allow]]` (`paseo-plugin-codex-app-server`, expires `2026-12-31`).
4. Run `linux-quiet-gate`:
   ```sh
   python3 -I -B "$KIT"/fork10_quiet_gate.py --run-dir "$RUN" --paseo-home "$DATA_ROOT" --paseo-cli /run/current-system/sw/bin/paseo
   ```
5. Run `drain-systemd` as the `paseo.service` user over SSH:
   ```sh
   python3 -I -B "$KIT"/drain_check.py systemd
   ```
   Verify `$SERVICE_HOME` matches the live supervisor's `PASEO_HOME`.

### 6.2 Promotion and Activation (`nix-promote`)

Requires an `operator-message` approval (djbclark's own answer to a `question-card` in the live `bigmac` lead's session, recorded by card ID in `$RUN`; never a peer agent or Hermes message).

1. Re-run `mac_canary_receipt.py verify` (confirming no `$HOLD_FILE` revocation) and `fork10_quiet_gate.py --check` right before promotion (15-minute budget).
2. Record the current `deploy-vps-hub` (`site-djbclark`) or `deploy-dann` (`site-dann`) SHA as `rollback_copy`.
3. Promote only the verified `master` head (carrying the qualified `paseo-nix` pin) onto the host's deploy branch.
4. Re-run `mac_canary_receipt.py verify` and `fork10_quiet_gate.py --check` right before starting `nixos-upgrade.service`.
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

Requires an `operator-message` approval (`question-card` ID recorded in `$RUN` in the live `bigmac` lead session).

1. Immediately write `$HOLD_FILE` via `mac_canary_receipt.py revoke` on the controller and sync it to block any unstarted sibling mutation while the live `bigmac` lead supervises any already-in-flight sibling.
2. Promote the recorded previous `deploy-<host>` SHA back onto the host's deploy branch.
3. As the `paseo.service` user, run `rollback_capture` into its **own** file just before starting `nixos-upgrade.service`:
   ```sh
   /run/current-system/sw/bin/python3 -I -B "$KIT"/fork10_wait_ready.py --paseo-home "$SERVICE_HOME" --capture > "$RUN/readiness-rollback-before.json"
   ```
4. Start `nixos-upgrade.service` and wait for `Result=success`.
5. Run `rollback_run` against the rollback capture file:
   ```sh
   /run/current-system/sw/bin/python3 -I -B "$KIT"/fork10_wait_ready.py --paseo-home "$SERVICE_HOME" --before "$RUN/readiness-rollback-before.json" > "$RUN/readiness-rollback-after.json" 2> "$RUN/readiness-rollback-lifecycle.log"
   ```
6. Repeat `linux-verify` against the previous version. On a failed rollback wait, hold the host, preserve all logs, and report to the lead before any further restart.

## 7. Plugin Currency Gate (`paseo-plugin-updates` and `verify-plugin-inventory`)

Run after daemon readiness on every active host (plugin updates do not imply a daemon restart):

1. Execute every plugin command as the host daemon/service user with `PASEO_HOME="$DATA_ROOT"` (resolved from the running supervisor on Linux) and inherited `PASEO_HOST` and `PASEO_AGENT_ID` unset.
2. Dry-run, then run ADE's `30-paseo-plugins` updater for non-fork remote plugins (`operator-message` approval). Update fork-mapped plugins through their reviewed owner path; verify directory plugins against owner snapshots.
3. **Do not rely on `30-paseo-plugins` exit `0` as a currency receipt** (it exits `0` when `paseo` is absent and treats disabled-plugin errors as warnings). Run the strict read-only verifier pinned to the verified daemon CLI:
   ```sh
   python3 -I -B "$KIT"/verify_plugins.py \
     --paseo-cli "$PASEO_CLI" \
     --paseo-home "$DATA_ROOT" \
     --host "$HOST_NAME" \
     --out "$RUN/plugin-inventory-after.json"
   ```
   `verify_plugins.py` scrubs `PASEO_HOST`/`PASEO_AGENT_ID`, binds `PASEO_HOME`, and fails closed (exit `1`, hold) on an unavailable CLI, empty/corrupt inventory, any error on enabled **or** disabled plugins, stale or unverifiable plugins, or unmet host requirements (on `mac`, `vitals >= 1.3.1` with `outcome == "current"` is enforced automatically).

## 8. Canary Receipt Production, Completion, and Handoff

1. **On `mac` (Stage 1 completion):** after `mac-smoke`, `mac-identity-compare`, Step 9b (`mac-updater-online-quit` + `mac-updater-inert`), and `verify-plugin-inventory` all pass, emit the atomic `0600` canary PASS receipt and `.sha256`:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py produce \
     --rollout-id "$ROLLOUT_ID" \
     --pins-file "$PINS_FILE" \
     --readiness-after "$RUN/readiness-after.json" \
     --smoke-receipt "$RUN/smoke-receipt.json" \
     --identity-compare "$RUN/identity-compare.json" \
     --online-quit-receipt "$ONLINE_RUN/online-quit-receipt.json" \
     --plugin-inventory "$RUN/plugin-inventory-after.json" \
     --out "$CANARY_RECEIPT"
   ```
2. Record all fingerprints, identity comparisons, agent listings, version checks, updater-callout checks, and plugin receipts in `$RUN` (`record-result`).
3. Keep every rollback copy, stopped snapshot, and failed profile. This runbook authorizes no cleanup.
4. Send `hermes-ping "paseo: $HOST_NAME verified"` and notify leads on that host to resume dispatch.
5. After all four active hosts pass, record any new project-specific lessons in [docs/rollout/lessons.md](lessons.md), proceed to post-rollout Android device installation (`sh.paseo.fork`), and send `hermes-ping "paseo: rollout done, 4 hosts verified"` with the full release URL.
