# Paseo `v0.21.1` Fork 15 Linux-First Rollout Runbook (Option 1)

> **HOLD — NO LIVE INSTALLS OR RESTARTS.**
> `.ade/rollout.toml` sets `[hold] auto_lift = false`. Under Option 1 (operator ruling 2026-12-29), the **Linux wave** (`vps-hub` -> `dann` serial remote-first, plus `paseo-transcript-search` `5ccdd7d1347efe75125eec76d05f59579cd0f45e` pinned and `paseo-go-to-session` `093244cd01c65525a8f3c820101b8aa3d324fb25`) advances once Linux `[hold]` conditions pass and the operator lifts the hold; **`bigmac`, `mac`, and Android APK (`fork-android-v0.21.1-r8`) stay HELD** pending `frdminc/paseo` GitHub Actions restoration (HTTP 422 disabled).

This runbook pairs with [.ade/rollout.toml](../../.ade/rollout.toml) (validated by `~/src/djbclark-ade/bin/ade-rollout-check --repo <worktree> --json`), the bundled executable kit in `scripts/rollout/`, and [docs/rollout/lessons.md](lessons.md). Generic rollout rules live in `~/src/djbclark-ade/skills/rollout/SKILL.md`.

## 0. Step-0 Clean-Environment Wrapper and Variables

Set these variables per host before running any command in this runbook:

- `$KIT` — absolute path to `<repo>/scripts/rollout` on the reviewed rollout revision.
- `$REPO_ROOT` — absolute path to the checked-out rollout revision (`$KIT/../..`).
- `CS` — clean-environment executor wrapper `"$KIT"/cs.sh --host "$HOST_NAME"` (`env -i` with minimal `PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `LC_ALL=C.UTF-8`, inherited `PASEO_HOST` and `PASEO_AGENT_ID` stripped, allowlisted `PASEO_ROLLOUT_*` control paths forwarded, `/usr/bin/python3 -I -B "$KIT/cutover_steps.py"`). Every mutating `--apply` action on `mac`, `bigmac`, `rollback`, and `launch-old` independently verifies `$PASEO_ROLLOUT_KIT_MANIFEST` (+ mandatory `.sha256`).
- `$HOST_NAME` — target host name (`mac`, `bigmac`, `vps-hub`, or `dann`).
- `$RUN` — fresh mode-`0700` sibling directory directly under the host's run base.
- `$ONLINE_RUN` — Step 9b's separate mode-`0700` sibling directory directly under the run base.
- `$DATA_ROOT` — host Paseo data root (`~/.paseo` on macOS; `paseo.service` `PASEO_HOME` on NixOS).
- `$SERVICE_HOME` — Linux `paseo.service` `PASEO_HOME`, verified against the live supervisor.
- `$TESTED_SOURCE` — checked-out qualified `v0.21.1` fork worktree.
- `$BEFORE` — `$RUN/pre-stop-agents.pre-quit.json`.
- `$ROLLOUT_ID` — unique rollout ID for this wave (matches `$PINS_FILE`).
- `$PINS_FILE` — external read-only JSON pin file. For the Option 1 Linux wave (`rollout_scope: "linux-only"`), holds `rollout_scope`, `rollout_id`, `source_sha`, `tree_sha`, `new_version`, `new_fork_build`, `paseo_nix_rev`, `paseo_nix_tarball_sha256`, `kit_manifest_sha256`, `linux_deploy_remotes`, and mandatory `linux_deploy_targets` (per-host `deploy_remote_url`, `deploy_branch`, `target_sha`, `flake_lock_path`, `paseo_nix_rev`, `paseo_nix_nar_hash`, `paseo_nix_tarball_sha256`). For the later macOS wave (`rollout_scope: "full"` or omitted), holds the full macOS/canary keys (`release_tag`, `macos_zip_sha256`, `macos_asar_sha256`, `macos_cdhash`, `macos_team_id`, `macos_cert_sha256`, `expected_canary_run_dir`, optional `linux_deploy_remotes`/`linux_deploy_targets`).
- `$PINS_SHA256` — 64-character lowercase hex SHA-256 of `$PINS_FILE` (bound into Linux approval receipts and controller grant/consume checks).
- `$KIT_MANIFEST` — external `kit-manifest.json` (+ mandatory `kit-manifest.json.sha256`) stored **outside the repository** in the rollout control directory (never embedded in `.ade/rollout.toml`, this runbook, or `cutover_steps.py`).
- `$CONTROL_STATE` — mandatory external `control_state.json` (+ mandatory `control_state.json.sha256`) refreshed by the live controller (max age 15 minutes; includes monotonic `generation`, `grants`, `in_flight`, `completed_operations`; `expected_canary_run_dir` is `null` in `linux-only` mode and mandatory non-empty in `full` macOS mode).
- `$CANARY_RECEIPT` — path to the `mac` canary PASS receipt JSON (+ mandatory `.sha256`) produced by `mac_canary_receipt.py produce` (`full` macOS wave only).
- `$MAC_CANARY_RUN` — exact Stage 1 `mac` canary `$RUN` directory path (`full` macOS wave only; omitted in `linux-only` mode).
- `$REVOKED_GEN` — exact revoked controller `generation` integer required for explicit `controller-readmit` recovery.
- `$RECOVERY_REASON` — operator explanation recorded by explicit `controller-readmit`.
- `$OWNER_PINS` — external JSON mapping every directory plugin ID to `path`, `manifest_version`, and `git_head` (clean repo) and/or deterministic `snapshot_sha256`.
- `$APPROVAL_FILE` — controller-issued `question-card` approval receipt JSON (+ mandatory `.sha256`) created by `mac_canary_receipt.py issue-approval` from djbclark's live question-card answer, bound to `approval_id`, `question_card_id`, `issued_by`, `host`, `deploy_remote_url`, `deploy_branch`, `target_sha`, and `rollout_id`.
- `$QUESTION_CARD_ID` — live Paseo question-card ID answered by djbclark.
- `$ISSUED_BY` — controlling lead ID issuing `$APPROVAL_FILE`.
- `$DEPLOY_REPO` — local checkout of the host's deploy repo (`site-djbclark` for `vps-hub`, `site-dann` for `dann`).
- `$DEPLOY_REMOTE_URL` — approved git push remote URL for `$HOST_NAME` (must match `$PINS_FILE` `linux_deploy_remotes[$HOST_NAME]`, `$APPROVAL_FILE`, and `git remote get-url --push`).
- `$READ_REMOTE_URL` — reachable read-only git remote URL for pushless `activate-only` `git ls-remote` verification (must match the canonical repository identity of `$DEPLOY_REMOTE_URL`).
- `$DEPLOY_BRANCH` — exact host deploy branch (`deploy-vps-hub` for `vps-hub`, `deploy-dann` for `dann`).
- `$DEPLOY_REMOTE` — git remote name in `$DEPLOY_REPO` (default `origin`).
- `$TARGET_SHA` — 40-character lowercase hex commit SHA promoted onto `$DEPLOY_BRANCH`.
- `$PREV_DEPLOY_SHA` — 40-character lowercase hex previous deployed commit SHA recorded in `$RUN/pre-promote-deploy-sha.json`.
- `$REVERT_COMMIT_SHA` — 40-character lowercase hex fast-forward revert commit SHA matching `$PREV_DEPLOY_SHA^{tree}` (used with `linux_rollback.py --revert-strategy revert-commit`; `issue-approval` must bind `--target-sha "$REVERT_COMMIT_SHA" --previous-deploy-sha "$PREV_DEPLOY_SHA"`).
- `$PROMOTE_RECEIPT` — atomic `0600` receipt (+ `.sha256`, default max age 10 minutes) written by `linux_promote.py --mode promote-only` and verified by `--mode activate-only`.
- `$REVERT_RECEIPT` — atomic `0600` receipt (+ `.sha256`) written by `linux_rollback.py --mode revert-only` and required by split `--mode activate-only`.
- `$QUIET_OVERRIDE_ID` — operator question-card message UUID when using a Linux quiet override (passed to both `fork10_quiet_gate.py --operator-message-id` and `linux_promote.py --quiet-operator-message-id`; never bypasses PR #1988 preservation).
- `$TARGET_SSH` — SSH host alias of the target Linux host for `linux_promote.py --mode coordinated|promote-only` remote execution and probes.
- `$TARGET_RUN` — remote target host's private mode-`0700` run directory (required when `--target-ssh` is set).
- `$TARGET_KIT` — remote target host's reviewed `<repo>/scripts/rollout` directory (required when `--target-ssh` is set).
- `$PEER_HOST` / `$SELF_URL` — paired daemon WSS URLs required together for optional `verify_uparrow_smoke.py` cross-host case `f`.
- `$CONTROLLER_CMD` — synchronous command prefix reaching the live controller's `mac_canary_receipt.py` (`mac` lead `01e043c2` for the Linux-first wave; live controller host for the later macOS wave).
- `$CONTROLLER_DIR` — single authoritative control directory path on the live controller.
- `$APP_PATH` — installed macOS app bundle path (`/Applications/Paseo.app`).
- `$ZIP_PATH` — signed macOS arm64 release ZIP path inspected by `inspect-updater-bundle`.
- `$MAIN_LOG` — macOS Electron main/updater log file inspected by `inspect-updater-bundle`.
- `$REASON` — concise failure reason passed to `revoke` / `controller-revoke` / `linux_promote.py --reconcile-intent-file`.
- `$CONSUME_INTENT_FILE` — path to an unresolved `$RUN/consume-intent-<phase>-<grant_id>.json` journal reconciled via `linux_promote.py --reconcile-intent-file`.
- `$APPROVAL_EVENT_FILE` — `paseo_question_card_event` JSON exported read-only from `<paseo_home>/paseo.db` + `<paseo_home>/server-id` via `mac_canary_receipt.py controller-export-switch-approval` (extracts recorded Claude Code `AskUserQuestion` output directly; for null-output providers like Antigravity `ask_question`, supply explicit `--attest-selected-option` matching the card option before operator SSH signing).
- `$APPROVAL_EVENT_SIG` — detached OpenSSH signature over `$APPROVAL_EVENT_FILE` created with `ssh-keygen -Y sign -n paseo-rollout-switch-resolution` using a key pinned in `$PINS_FILE` `operator_signing_public_keys`.
- `$OPERATOR_SIGNING_KEY` — djbclark's OpenSSH private signing key corresponding to a public key pinned in `$PINS_FILE` `operator_signing_public_keys`.
- `$SWITCH_RESOLUTION_FILE` — controller-authorized switch-exit resolution receipt JSON (+ mandatory `.sha256`) created by `mac_canary_receipt.py controller-authorize-switch-resolution` (which also persists the controller-owned `<controller_dir>/switch-resolutions/<grant_id>.required.json` recovery requirement blocking generic failure completion) from an authenticated SSH-signed `paseo_question_card_event` ingested via `controller-ingest-switch-approval` into `<controller_dir>/approvals/<question_card_id>.json` and registered under `<controller_dir>/switch-resolutions/<grant_id>.json` with a controller-owned `expires_at` after on-target verification.
- `$OBSERVED_FENCE_STATE` — exact live ambiguous target fence state (`submitting`, `interrupted`, `exited_nonzero`, or nonzero `exited`) bound into `$SWITCH_RESOLUTION_FILE`.
- `$RESOLUTION_DISPOSITION` — verified switch-exit resolution disposition (`unsubmitted_pre_launch_refusal` or `completed_and_unloaded`).
- `$OBSERVED_REVISION` — observed `nixos-version --configuration-revision` (7–40 hex chars) captured during on-target verification for `$SWITCH_RESOLUTION_FILE`.
- `$RESOLUTION_SUMMARY` — operator-verified summary (at least 10 characters) of journal, process-tree, cgroup, and revision evidence recorded in `$SWITCH_RESOLUTION_FILE`.
- `$PASEO_CLI` — verified host `paseo` CLI binary bound to the running daemon (`/Applications/Paseo.app/Contents/Resources/bin/paseo` on macOS; `/run/current-system/sw/bin/paseo` on NixOS).
- `$ADE` — path to the host's checked-out `djbclark-ade` repository (provides `bin/ade-paseo-plugins`; rollout convergence and verification use the reviewed pinned manifest `$REPO_ROOT/docs/rollout/paseo-plugins-fork15.toml`).

Export the allowlisted control environment variables (`PASEO_ROLLOUT_KIT_MANIFEST` is required on BOTH Macs for every mutating `--apply`, including `mac` canary and recovery/rollback) and define `CS` in the physical Mac console:

```sh
export PASEO_ROLLOUT_CONTROL_STATE="$CONTROL_STATE"
export PASEO_ROLLOUT_CANARY_RECEIPT="$CANARY_RECEIPT"
export PASEO_ROLLOUT_PINS_FILE="$PINS_FILE"
export PASEO_ROLLOUT_KIT_MANIFEST="$KIT_MANIFEST"
CS() { /bin/sh "$KIT/cs.sh" --host "$HOST_NAME" "$@"; }
```

Generate the external kit manifest once outside the repo after review sign-off:

```sh
python3 -I -B "$KIT"/mac_canary_receipt.py kit-manifest --repo-root "$REPO_ROOT" --out "$KIT_MANIFEST"
```

## 1. Rollout Order, Admission Gate, and Authoritative Controller Rules

Canonical remote-first order (`vps-hub` -> `dann` -> `bigmac` -> `mac` last), scoped under Option 1 (2026-12-29):

1. **Linux Wave 1 (`vps-hub`, `srv_N-kMZYxz7uv1`):** Serial remote host first, while orchestrating lead `01e043c2` on `mac` stays live. Admitted via `mac_canary_receipt.py verify-linux` (`rollout_scope: "linux-only"`, no `mac` canary required while `frdminc/paseo` Actions is disabled).
2. **Linux Wave 2 (`dann`, `srv_DIviLykMZPIM`):** Serial after `vps-hub` passes `linux-verify`, `verify-plugin-inventory`, `verify-uparrow-smoke`, and PR #1988 recovery confirmation.
3. **macOS Wave (`bigmac`, `srv_3QHQeiJniWBD`; then `mac`, `srv_Tx7RCZhoP1fs` last):** HELD pending `frdminc/paseo` GitHub Actions restoration and `fork-android-v0.21.1-r8` release build. When unblocked, `mac` mirrors its `0600` resume record to `vps-hub` `~/.local/state/djbclark-ade/paseo-rollout/mac-resume.txt` before stopping.

### Authoritative Controller Grants, Immediate Cross-Host Revocation, and Recovery Isolation

- **Mandatory external kit manifest on every mutating entry point:** `cutover_steps.py` enforces `verify_kit_manifest` on EVERY mutating `--apply` (and `launch --record-baseline`) on `mac`, `bigmac`, `rollback`, and `launch-old`, independently of `control_state.json`.
- **Serialized authoritative live controller gate, conflict-free `in_flight`, terminal reconciliation, and post-lock clock:** Local copies of `control_state.json` are never sufficient alone for parallel NixOS promotion or activation. Quiet checks, executing host identity verification, stock NixOS `nixos-upgrade.service` store-script inspection, active timer collision guard (no timer stop per #1935), no-reboot window check, and readiness baseline capture all complete **before** acquiring and consuming the authoritative grant. As the **very last** pre-mutation call immediately before `git push` (`pre-promote`) and immediately before launching the fenced pinned-SHA transient switch (`systemd-run --wait --pipe --unit=paseo-promote-<host>-<grant_id>-<launch_id>.service -- /run/current-system/sw/bin/nixos-rebuild switch --flake ...`) (`pre-activate`), `linux_promote.py` synchronously invokes `$CONTROLLER_CMD controller-grant` and `$CONTROLLER_CMD controller-consume` (serialized under `<controller_dir>/.control.lock` with monotonic `generation`, post-lock/post-validation clock sampling before expiry checks, conflict-free `in_flight` slots that refuse any distinct grant overwrite while keeping exact same-grant retry idempotent, and `issue_controller_grant` rejecting hosts with an unresolved slot). After each phase completes, `linux_promote.py` calls `controller-complete` to record the observed revision and clear `in_flight` (or atomically clear `in_flight` and revoke on failure).
- **Initial admission and safe refresh (on the authoritative controller):** ordinary `admit` preserves active `in_flight` entries and unexpired unconsumed `grants` across refresh and **fails closed on `REVOKED` state** (never silently clearing a revocation).
  - **Linux wave (Option 1, `rollout_scope: "linux-only"` — omit `--expected-canary-run-dir`):**
    ```sh
    python3 -I -B "$KIT"/mac_canary_receipt.py admit \
      --control-state "$CONTROL_STATE" \
      --pins-file "$PINS_FILE" \
      --admit-host "$HOST_NAME"
    ```
  - **macOS wave (HELD, `rollout_scope: "full"` — requires `--expected-canary-run-dir "$MAC_CANARY_RUN"`):**
    ```sh
    python3 -I -B "$KIT"/mac_canary_receipt.py admit \
      --control-state "$CONTROL_STATE" \
      --pins-file "$PINS_FILE" \
      --expected-canary-run-dir "$MAC_CANARY_RUN" \
      --admit-host "$HOST_NAME"
    ```
    For Stage 2A (`bigmac`), pass `--approve-offline-handoff bigmac` only after confirming `in_flight` is empty.
- **Explicit operator recovery from `REVOKED` (`controller-readmit`):** after all `in_flight` operations are reconciled via `controller-complete` and the cause is resolved, only explicit `controller-readmit` referencing the exact revoked generation can re-admit the rollout.
  - **Linux wave (`rollout_scope: "linux-only"` — omit `--expected-canary-run-dir`):**
    ```sh
    python3 -I -B "$KIT"/mac_canary_receipt.py controller-readmit \
      --control-state "$CONTROL_STATE" \
      --pins-file "$PINS_FILE" \
      --from-revoked-generation "$REVOKED_GEN" \
      --recovery-reason "$RECOVERY_REASON" \
      --admit-host "$HOST_NAME"
    ```
  - **macOS wave (HELD, `rollout_scope: "full"` — requires `--expected-canary-run-dir "$MAC_CANARY_RUN"`):**
    ```sh
    python3 -I -B "$KIT"/mac_canary_receipt.py controller-readmit \
      --control-state "$CONTROL_STATE" \
      --pins-file "$PINS_FILE" \
      --from-revoked-generation "$REVOKED_GEN" \
      --recovery-reason "$RECOVERY_REASON" \
      --expected-canary-run-dir "$MAC_CANARY_RUN" \
      --admit-host "$HOST_NAME"
    ```
- **Immediate cross-host revocation on failure or rollback:** Before calling `controller-consume`, `linux_promote.py` persists a local generation-atomic write-ahead intent journal (`$RUN/consume-intent-<phase>-<grant_id>.json` via `_write_atomic_journal` / `_read_atomic_journal`, recording `controller_generation`, `rollout_id`, `host`, `phase`, `grant_id`, and `controller_dir`) so an interruption during any intent update leaves the prior committed generation intact. Forward activation wraps the pinned transient systemd unit (`systemd-run --wait --pipe --unit=paseo-promote-<host>-<grant_id>-<launch_id>.service --property=KillMode=control-group`) in a target-side fenced launcher (`<target_run_dir>/.promote-switch-<unit>.lock` + `.json`, transitioning absent -> `submitting` -> `pre_submit_refused` on kernel `exec` `OSError` before any child starts, `exited` on clean exit `0` only, `interrupted` on signal `< 0`, or `exited_nonzero` on exit `> 0`, ignoring `SIGHUP` while `systemd-run --wait` runs) after committing `state="switch_pending"` with `switch_unit`, `switch_target_ssh`, `switch_target_run_dir`, and `switch_paseo_home`. Launcher locks (`.promote-run.lock` and `.promote-launcher-<phase>-<grant_id>.lock`) serialize replay against live launchers. Before accepting fence, systemd unit, cgroup v2 descendant, or `list-jobs` evidence, both in-process failure handling and `reconcile_consume_intent_file` verify target host identity (`hostname` and `<paseo_home>/server-id`) over the actual probe transport while keeping the recorded `switch_target_ssh` immutable; every remote exit-probe connection (identity, fence, `systemctl show`, cgroup v2, and `systemctl list-jobs`) binds its response to both `hostname` and `<paseo_home>/server-id` on that connection. If replay acquires the target launch lock before submission, it writes `cancelled` atomically so any delayed launcher exits `97` without invoking `systemd-run`; only `cancelled`, `pre_submit_refused`, and clean `exited` (`0`) may clear on `not-found`, while `submitting`, `interrupted`, and nonzero exits require manager-backed settled unit evidence with non-empty `InvocationID` (otherwise staying fenced as indeterminate). Operational errors across all exit-probe stages (identity, fence, `systemctl show` parsing, cgroup probe, and `list-jobs`) normalize to `SwitchStillActiveError`, keeping `in_flight` fenced while guarded `controller-revoke` and detached snapshot revocation still block siblings. If a sudo-prefixed refusal before `systemd-run` leaves `exited_nonzero` with no unit or an interrupted unit completes and unloads before capture, verify target `systemctl show`, `systemctl list-jobs`, `systemd-cgls`/`ps`, `journalctl`/auth logs, and `nixos-version --configuration-revision`, export the actual answered Paseo question card read-only from `$DATA_ROOT/paseo.db` to `$APPROVAL_EVENT_FILE` via `controller-export-switch-approval` (supporting both `detail.input.questions` rows and real completed Claude `AskUserQuestion` `detail.type = "plain_text"` rows by cross-checking the linked Claude session transcript JSONL for the exact original question, options, and answer, with optional `--claude-config-dir` overriding `$CLAUDE_CONFIG_DIR` / `~/.claude`; pass `--attest-selected-option` only for null-output providers like Antigravity `ask_question`), sign `$APPROVAL_EVENT_FILE` with `$OPERATOR_SIGNING_KEY` (pinned in `$PINS_FILE` `operator_signing_public_keys`), ingest it into `$CONTROLLER_DIR/approvals/$QUESTION_CARD_ID.json` via `controller-ingest-switch-approval`, authorize and register `$SWITCH_RESOLUTION_FILE` (+ `.sha256`, carrying a controller-owned `expires_at` and atomically writing `<grant_id>.required.json` as a single self-verifying `record_sha256` envelope that blocks both generic and unverified caller-supplied settled-switch completion until a verified switch-exit resolution clears the protected slot) via `controller-authorize-switch-resolution`, and replay with `--switch-exit-resolution`. Replay first queries `controller-lookup-completion` (read-only) so an already-committed completion recovers cleanly with its original `live_observed_revision` even after approval expiry, approval revocation, or subsequent controller readmission without altering the newer controller generation or revoking a newer detached snapshot. For uncommitted slots, replay re-verifies the registered receipt, live SSH-signed approval decision, and revocation tombstone via `controller-verify-switch-resolution`, runs all 6 live identity-bound target probes (with Stage 6 pinned to `/run/current-system/sw/bin/nixos-version --configuration-revision`; alternate `--verify-revision-cmd` values are rejected before any controller call), and atomically revalidates the registered resolution, signature, tombstone, and post-verification `expires_at` deadline under `controller-complete`'s lock before releasing `in_flight`:
  ```sh
  python3 -I -B "$KIT"/mac_canary_receipt.py controller-export-switch-approval \
    --paseo-home "$DATA_ROOT" \
    --agent-id "$ISSUED_BY" \
    --question-card-id "$QUESTION_CARD_ID" \
    --out "$APPROVAL_EVENT_FILE"
  /usr/bin/ssh-keygen -Y sign -f "$OPERATOR_SIGNING_KEY" -n paseo-rollout-switch-resolution "$APPROVAL_EVENT_FILE"
  python3 -I -B "$KIT"/mac_canary_receipt.py controller-ingest-switch-approval \
    --control-dir "$CONTROLLER_DIR" \
    --event-file "$APPROVAL_EVENT_FILE" \
    --sig-file "$APPROVAL_EVENT_SIG"
  python3 -I -B "$KIT"/mac_canary_receipt.py controller-authorize-switch-resolution \
    --control-dir "$CONTROLLER_DIR" \
    --out "$SWITCH_RESOLUTION_FILE" \
    --intent-file "$CONSUME_INTENT_FILE" \
    --question-card-id "$QUESTION_CARD_ID" \
    --issued-by "$ISSUED_BY" \
    --observed-fence-state "$OBSERVED_FENCE_STATE" \
    --resolution-disposition "$RESOLUTION_DISPOSITION" \
    --observed-revision "$OBSERVED_REVISION" \
    --resolution-summary "$RESOLUTION_SUMMARY" \
    --journal-checked \
    --process-tree-checked
  python3 -I -B "$KIT"/linux_promote.py \
    --reconcile-intent-file "$CONSUME_INTENT_FILE" \
    --controller-cmd "$CONTROLLER_CMD" \
    --control-state "$CONTROL_STATE" \
    --reason "$REASON" \
    --switch-exit-resolution "$SWITCH_RESOLUTION_FILE"
  ```
  To withdraw a switch-exit approval before slot completion (do NOT run this during a normal retryable recovery), run separately:
  ```sh
  python3 -I -B "$KIT"/mac_canary_receipt.py controller-revoke-switch-approval \
    --control-dir "$CONTROLLER_DIR" \
    --question-card-id "$QUESTION_CARD_ID" \
    --reason "$REASON"
  ```

  Existing intent journals are preserved and refusing to reuse the same grant (`ExistingConsumeIntentError`) requires reconciliation first so a later definitive refusal can never overwrite an earlier ambiguous consume. Only a structured pre-commit refusal (`status: "REFUSED"`, `definitive_refusal: true`, `committed: false`, exit `1`, empty stdout) is treated as `ControllerRefusedError` (local snapshot revoke only); any uncertain `controller-consume` response (transport drop, timeout, invalid JSON, or `status: "FAIL"`) is treated as `UncertainConsumeError` and reconciled on the authoritative controller by exact `(rollout_id, host, phase, grant_id)` without overwriting an already-committed outcome (passing `--rollout-id` to `controller-complete`). Whenever failure completion cannot establish `REVOKED` (for example after a lost `succeeded` reply or an unconsumed timed-out grant), `linux_promote.py` synchronously invokes a rollout- and generation-guarded `controller-revoke --expect-rollout-id ... --expect-generation ...` independently of the local detached snapshot revoke, reporting any secondary failure without losing the original error. If the worker process exits abruptly with an unresolved intent, `reconcile_consume_intent_file` validates the full intent state before issuing any controller call, permitting replay only for unresolved states (`consume_pending`, `consumed`, `switch_pending`, `complete_pending`, `reconciliation_incomplete`, `local_cleanup_pending`) and rejecting terminal states (`completed`, `consume_refused`, `reconciled_revoked`). Guarded local detached snapshot checks run atomically under `.control.lock` (refusing generation-journaled controller directories and newer/readmitted snapshots) with a self-verifying write-intent marker recording prior JSON/sidecar baseline digests to repair interrupted JSON/sidecar updates (or retry an interrupted `install-detached-control-state` over an unchanged unmanaged corrupt pair while failing closed on later external modifications) before publishing terminal `reconciled_revoked`; `local_cleanup_pending` binds `local_cleanup_control_state_path` (rejecting omitted or changed `--control-state` on retry), keeps failed local cleanup retryable without fresh approval or target probes, and refuses to mark unmanaged corrupt detached snapshots complete while the controller is non-`REVOKED` until refreshed via `install-detached-control-state`. For a validated legacy R24 `op="revoke"` write-intent marker stranded over a corrupt baseline, run `install-detached-control-state --recover-legacy-revoke-intent --expect-rollout-id "$ROLLOUT_ID"` with a fresh controller snapshot for the expected rollout (marker and old files are preserved bit-for-bit on conflict). Bound `local_cleanup_pending` checkpoints record an explicit boolean `local_cleanup_require_existing_snapshot` (`true` for R23 adoption, `false` for ordinary cleanup; stripped on terminal `reconciled_revoked`). For legacy bound `local_cleanup_pending` checkpoints lacking that explicit flag (such as an R26-adopted R23 checkpoint or a checkpoint with incomplete or unverified history), `reconcile_consume_intent_file` recovers adoption provenance from verified journal history (`gen-000001..gen-N`); if history proves R23 adoption or is ambiguous, normal retry still revokes a present snapshot while a missing snapshot refuses silent skip (persisting `local_cleanup_require_existing_snapshot: true`) and requires explicit `--adopt-r23-local-cleanup-absent --control-state "$CONTROL_STATE" --r23-absent-evidence` (>=10 chars, holding destination `.control.lock` across final absence verification and terminal journal publication). Any legacy R23 `local_cleanup_pending` checkpoint lacking `local_cleanup_control_state_path` requires explicit `--adopt-r23-local-cleanup-target` with `--control-state "$CONTROL_STATE"` backed by detached snapshot evidence at that destination before binding (leaving the checkpoint unbound if absent or mismatched and persisting `local_cleanup_require_existing_snapshot: true` across retries so a vanished snapshot never silently skips), or explicit `--adopt-r23-local-cleanup-absent --control-state "$CONTROL_STATE"` with `--r23-absent-evidence` (>=10 chars, holding destination `.control.lock` across final absence verification and terminal journal publication) when an unbound or bound R23-adopted snapshot was verified already removed, preserving its committed completion evidence. Verified legacy R13 two-file `consume_pending` intents map positive `generation` to `controller_generation` and migrate to the generation-atomic journal on recovery (generation-enveloped records strictly require `controller_generation`, and legacy R13 `pre-activate` post-consume intents without `switch_unit` fail closed). Manual emergency revocation remains available without generation guards:
  ```sh
  python3 -I -B "$KIT"/mac_canary_receipt.py controller-revoke \
    --control-dir "$CONTROLLER_DIR" \
    --host "$HOST_NAME" \
    --reason "$REASON" \
    --rollout-id "$ROLLOUT_ID"
  ```
  Any sibling holding an unexpired local `ADMITTED` copy or a previously issued grant is immediately blocked at its next serialized `controller-consume` boundary before mutating.
- **Recovery stays runnable after revocation:** `mac-rollback`, `mac-launch-old`, and `nix-rollback` do NOT require forward `ADMITTED` state, so separately authorized recovery remains runnable after revocation while still verifying the external `$KIT_MANIFEST`.

`ade-rollout-check` emits the canonical remote-first ordered list `["vps-hub", "dann", "bigmac", "mac"]`. Every host runs its own independent quiet, preservation, drain, backup, readiness, verify, plugin-currency, recovery, and rollback gates.

## 2. Fleet Host Inventory

| Host          | Live `serverId`    | Platform | Role                              | Order     | Access                                                                       | `data_root`                                                 | Rollback target                                                                       |
| ------------- | ------------------ | -------- | --------------------------------- | --------- | ---------------------------------------------------------------------------- | ----------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| `vps-hub`     | `srv_N-kMZYxz7uv1` | `nixos`  | `remote` (Linux wave 1)           | 10        | SSH (`paseo.service` user `djbclark`)                                        | `/home/djbclark/.paseo` (verified from live supervisor)     | Previous `deploy-vps-hub` promotion SHA (`site-djbclark`)                             |
| `dann`        | `srv_DIviLykMZPIM` | `nixos`  | `remote` (Linux wave 2)           | 20        | SSH (`paseo.service` user `dann`)                                            | `/home/dann/.paseo` (verified from live supervisor)         | Previous `deploy-dann` promotion SHA (`site-dann`)                                    |
| `bigmac`      | `srv_3QHQeiJniWBD` | `macos`  | `local` (HELD — macOS wave)       | 30        | Physical Terminal / `tmux` outside Paseo tree + independent reporting device | `~/.paseo`                                                  | `~/.local/state/paseo-rollback/20261218-fork13-0.21.1/Paseo.app`                      |
| `mac`         | `srv_Tx7RCZhoP1fs` | `macos`  | `operator-mac` (HELD, last)       | 40        | Physical Terminal / `tmux` outside Paseo + independent reporting device      | `~/.paseo`                                                  | `~/.local/state/paseo-rollback/20261218-fork13-0.21.1/Paseo.app`                      |
| `vps-primary` | —                  | `nixos`  | `remote`                          | 50 (skip) | —                                                                            | —                                                           | Skipped: test-only host, decommissioned from production rollout in favor of `vps-hub` |
| `defeat`      | —                  | `macos`  | `local`                           | 60 (skip) | —                                                                            | —                                                           | Skipped: no running Paseo; macOS 10.15.8 is below the 13.0 minimum                    |

## 3. Release Artifact Identity, Signing Policy, and Android Timing

This rollout distinguishes two separate Android events:

1. **Pre-canary combined public GitHub Release publication (part of `[hold]` `artifact-pins`):** The qualified `v0.21.1` self-use release workflow publishes the Android APK (`sh.paseo.fork`) and the Apple Development (`CN=Apple Development: djbclark@gmail.com (R7NDWQV585)`, `OU=XWZC8G497C`, leaf cert SHA-256 `7C:DC:6E:2F:47:D3:B6:C1:29:9A:44:E2:4F:33:29:BA:68:35:9E:28:95:84:02:BF:06:13:D4:9D:8E:DB:21:50`, unnotarized) macOS arm64 ZIP together on the public GitHub Release tag before Stage 1 (`mac` canary) begins. Mark the release manifest and notes explicitly as development-signed / unnotarized, with zero Developer ID or App Store Connect notarization credentials.
2. **Post-rollout Android device installation:** Installing the published `sh.paseo.fork` APK onto operator phones happens only after all four server/desktop hosts verify cleanly and is not a host entry in `.ade/rollout.toml`.

Never store tokens or credentials in `.ade/rollout.toml`, this runbook, `$PINS_FILE`, or run logs (`[approvals] secrets = []`). Per-wave hold release criteria under Option 1 (2026-12-29):
- **Linux wave (`vps-hub` -> `dann`):** lifts once the external `linux-only` `$PINS_FILE` (with `linux_deploy_targets` binding exact `target_sha`, `flake_lock_path`, `paseo_nix_rev`, `paseo_nix_nar_hash`, and `paseo_nix_tarball_sha256`), external `$KIT_MANIFEST`, upstream `paseo-nix` CI (`52521727833` / `52523551389`), and `site-djbclark` / `site-dann` `flake.lock` PR CI are green and the operator releases the Linux hold.
- **macOS/Android wave (`bigmac`, `mac`, APK `fork-android-v0.21.1-r8`):** stays HELD until `frdminc/paseo` GitHub Actions is restored, `fork-android-v0.21.1-r8` publishes the APK and dev-signed/unnotarized macOS arm64 ZIP, AND a separate reviewed Fork 15 macOS kit PR resolves the `bigmac`-vs-`mac` canary order and populates `scripts/rollout/cutover_steps.py` (`EXPECT_REAL`).

Keep the external `$KIT_MANIFEST` digest strictly outside the repository (in `$PINS_FILE` and `$CONTROL_STATE`) so no hashed file ever contains its own digest. On cutover day, compare every frozen pin against the day-of baseline (`pins-vs-day-of-baseline`); any mismatch holds the host until freshly reviewed pins are issued.

| Pin                                                          | Value (Fork 15 Linux-First / Option 1)                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Upstream tag & peeled commit SHA                             | `v0.21.1` -> `cfdc734f2bf8a4468138ed1ac9d90510ab872b80`                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Fork integration commit SHA (`frdminc/paseo`)                | `d16f9fc8627115ae7fbd5de29aaa669499b796d5` (`PR #49` R4 APPROVE `8cd3877b4`, `PR #55` `4da9b74b5`)                                                                                                                                                                                                                                                                                                                                                                                             |
| `paseo-nix` pin URL & SHA-256 (`PIN paseo`)                  | `PIN paseo https://github.com/frdminc/paseo-nix/releases/download/paseo-0.21.1-fork15-r5/paseo-0.21.1-fork15-linux-x64.tar.gz sha256-Bp2ZXyX0G5GXDMxp97Y65m5vfbMrfB1JSlTGJRsZNw4=` (`frdminc/paseo-nix` `main` @ `b389b53ece0b23498d1f65d0e67fcde5b6914f02`; hex `069d995f25f41b91970ccc69f7b63ae66e6f7db32b7c1d494a54c6251b19370e`; Build CI `https://github.com/frdminc/paseo-nix/actions/runs/52521727833`, Flake Check CI `https://github.com/frdminc/paseo-nix/actions/runs/52523551389`) |
| `paseo-transcript-search` (`frdminc`, `fork = true`, pinned) | `5ccdd7d1347efe75125eec76d05f59579cd0f45e` (first search rebuilds cache)                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `paseo-go-to-session` (`frdminc`, `fork = false`)            | `093244cd01c65525a8f3c820101b8aa3d324fb25`                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Combined public GitHub Release tag (HELD — macOS/Android)    | `fork-android-v0.21.1-r8` (HELD pending `frdminc/paseo` GitHub Actions restoration from HTTP 422 disabled)                                                                                                                                                                                                                                                                                                                                                                                     |
| macOS signing identity (`macos_team_id`)                     | Apple Development `CN=Apple Development: djbclark@gmail.com (R7NDWQV585)`, `OU=XWZC8G497C` (development-signed / unnotarized; zero Developer ID or ASC notarization credentials)                                                                                                                                                                                                                                                                                                               |
| macOS leaf certificate SHA-256 (`macos_cert_sha256`)         | `7C:DC:6E:2F:47:D3:B6:C1:29:9A:44:E2:4F:33:29:BA:68:35:9E:28:95:84:02:BF:06:13:D4:9D:8E:DB:21:50` (`7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150`)                                                                                                                                                                                                                                                                                                                         |
| macOS updater disable marker                                 | Regular file `Contents/Resources/disable-app-updates` present; `app-update.yml` absent                                                                                                                                                                                                                                                                                                                                                                                                         |

## 4. Shared Pre-Host Gates (All Active Hosts)

Run these steps for each host before touching installed files or services:

1. **Check pre-canary hold, external kit manifest, and downstream canary gate.** Confirm `[hold]` is released by the operator. Verify the external kit manifest on every host:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py verify-kit --repo-root "$REPO_ROOT" --manifest "$KIT_MANIFEST"
   ```
   For the Option 1 Linux wave (`vps-hub`, `dann`), run `linux-admission-verified` at entry and before every forward mutation:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py verify-linux \
     --host "$HOST_NAME" \
     --pins-file "$PINS_FILE" \
     --control-state "$CONTROL_STATE" \
     --kit-manifest "$KIT_MANIFEST" \
     --expect-rollout-id "$ROLLOUT_ID"
   ```
   For the later macOS wave (`bigmac`), run `mac-canary-verified`:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py verify \
     --host "$HOST_NAME" \
     --receipt "$CANARY_RECEIPT" \
     --pins-file "$PINS_FILE" \
     --control-state "$CONTROL_STATE" \
     --kit-manifest "$KIT_MANIFEST" \
     --max-age-hours 24 \
     --expect-rollout-id "$ROLLOUT_ID" \
     --expected-run-dir "$MAC_CANARY_RUN"
   ```
2. **Notify first.** Notify the `djbclark-ade` lead and the standing load watcher (`~/src/djbclark-ade/bin/load-watch watcher show --json`) of the host and window so the restart is not treated as an incident. Send:
   ```sh
   hermes-ping "paseo: rollout $HOST_NAME starting"
   ```
3. **Fresh run dir.** Resolve the effective run base (`~/Library/Application Support/paseo-cutover` on macOS, `~/.local/state/paseo-cutover` on NixOS). Create a mode-`0700` direct child:
   ```sh
   umask 077
   B="$HOME/Library/Application Support/paseo-cutover"
   RUN="$B/$(date -u +%Y%m%dT%H%M%SZ)"
   mkdir -m 700 "$RUN"
   ```
   (On NixOS use `B="$HOME/.local/state/paseo-cutover"`.) Every run (primary cutover, Step 9b online quit, renewed quiet gate, recovery) uses its own fresh sibling directly under `$B`. Never nest runs and never reuse another run's receipt or flag.
4. **PR #1988 preservation work log, broadcast, and quiesce.** Before broadcasting, create a private mode-`0600` work log under `$RUN` (outside rollback targets; references only, zero transcript text or secrets) covering every active task and the rollout coordinator (host, owner, agent/workspace IDs, original state, surviving child/terminal/background/external jobs, and second-host recovery path). Then run `ade-tell-all-local` from a clean, verified ADE worktree (never the shared `~/src/djbclark-ade`), with `PASEO_HOME="$DATA_ROOT"` and `PASEO_HOST`/`PASEO_AGENT_ID` unset:
   ```sh
   env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE/bin/ade-tell-all-local" run \
     --message "paseo v0.21.1 fork15 maintenance on $HOST_NAME. Pause dispatch. Finish the current unit. Preserve edits and record the next step, running jobs and handoff path for your lead before going idle." \
     --state-dir "$RUN/broadcast" --json
   env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE/bin/ade-tell-all-local" quiet \
     --reason "paseo v0.21.1 fork15 rollout" --state-dir "$RUN/quiet" --json
   ```
   Reconcile the work log with owners and classify each task as `finished`, `safely paused` (verified saved path, worktree/revision, job IDs, next action, resumer), or `blocked`. **Stop on missing checkpoints or work that would be lost even if quiet is overridden.** Repeat this checkpoint before EACH disruptive action (activation, plugin reload/restart, or rollback). Preserve staged, unstaged, and untracked edits in place; never stash, reset, or commit another writer's work. A queued notice or idle status alone cannot prove work was saved. On pre-activation abort, verify original service health and reconcile the work log before lifting the dispatch pause.
   State the **15-minute** quiet receipt budget (`quiet.max_age_minutes = 15`) before starting. Every listing uses `--background` (`paseo ls -g --background --json`).
   - Proceed only on measured `QUIET PASS` or an operator override (`dialog` on macOS, `operator-message` question-card ID on NixOS from the live `mac` lead `01e043c2-daa2-4bcf-b66f-3cad14f88df5`; never a peer agent or Hermes message). An override prints `QUIET OVERRIDE` with exact counts and never contains `QUIET PASS`.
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

1. Confirm a physical Terminal with an attached `tmux` session outside Paseo's process tree (created while online; quote `'=<session>:0.0'` in zsh so `=` stays literal) and an independent device/channel for offline reporting. Confirm `PASEO_ROLLOUT_KIT_MANIFEST` is exported on BOTH Macs. On `bigmac`, verify zero NixOS hosts are in flight and refresh `$CONTROL_STATE` with `--approve-offline-handoff bigmac`. Record the confirmation in `$RUN`.
2. Pause scheduled backups (such as Carbon Copy Cloner) during the window so transient mounts do not trip `lsof`.
3. Create (with `ditto` while the daemon runs) or verify the bundle-only rollback copy (`~/.local/state/paseo-rollback/20261218-fork13-0.21.1/Paseo.app` on both `mac` and `bigmac`, matching the installed Fork 13 `r5` bundle): deep/strict `codesign`, signer, CDHash, ASAR SHA-256, and byte identity to `/Applications/Paseo.app`.
4. Capture macOS baselines (`identity-before.json` starts the monotonic activation chain):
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

A vendor GUI is already running before step 4. Vendor Paseo's `before-quit` handler (`installUpdateOnQuit`) can install a cached update when online. Run this section in the physical Terminal / `tmux` console via the guided wrapper (which verifies `$KIT_MANIFEST` on both Macs and enforces fresh `$CONTROL_STATE` + offline handoff + `mac` canary receipt on `bigmac` before every forward step):

```sh
/bin/sh "$KIT/mac-offline.sh" "$HOST_NAME" "$RUN"
```

1. Re-run `CS quiet-check --run-dir "$RUN"` directly before disconnecting.
2. Disconnect the Mac by any means. Network route tables, interface state, VPN state, reachability flags, and proxy flags are diagnostics only.
3. Run `CS quit-gate --run-dir "$RUN" --target old --phase before --retry-network`. It runs outcome-only probes: direct HTTPS to two IPv4 and two IPv6 IP literals, direct HTTPS to the update/asset hosts, DNS lookups against configured and public resolvers, and CFNetwork when a system proxy is enabled. On a network-only refusal, leave the GUI open and retry in place within the bounded attempt limit. Preserve all evidence, including `ok: false` records.
4. After a clean before-pass, confirm with the lead over the independent channel, run the **final full re-probe immediately before manual `Cmd-Q`** (never automated Quit or Install), and quit the vendor GUI manually.
5. Immediately once the window closes, stay offline and run `CS quit-gate --run-dir "$RUN" --target old --phase after`.

**Offline recovery:**

- **Hold before Quit:** keep the vendor GUI open, cancel the quit, run `CS window-facts --run-dir "$RUN" --window vendor`, and ask the lead over the independent channel.
- **GUI disappears before a passing before gate:** stay offline, run `CS quit-gate --run-dir "$RUN" --target old --phase after` and `CS window-facts --run-dir "$RUN" --window vendor`, and wait for a lead ruling recorded in `$RUN/lead-ruling-<utc>.txt`.
- **Hold after Quit:** Keep the vendor GUI closed while offline and run the old after-gate. If it passes, reconnect with the GUI closed and start a fresh sibling run. A failed after-gate requires a lead ruling while offline, recorded in `$RUN/lead-ruling-<utc>.txt`.

### Step 4. Stop the Daemon (`mac-stop`)

Check form first, then `--apply` attached to the physical Terminal (never piped; fresh `sudo-ask --no-window -k` Allow dialog; expect a possible local `/usr/bin/sudo -k` OS password prompt in Terminal and never copy password input into logs). `cutover_steps.py` enforces external `$KIT_MANIFEST` on BOTH `mac` and `bigmac`, and additionally enforces fresh `$CONTROL_STATE` + offline handoff + `mac` canary receipt on `bigmac`:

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

> **HELD (Option 1, 2026-12-29):** Fork 15 macOS `r8` release pins (`zip_sha`, `zip_size`, `new_asar_sha`, `new_cdhash`) are intentionally unset (`None`) in `scripts/rollout/cutover_steps.py` while `frdminc/paseo` GitHub Actions is disabled (HTTP 422). All real-mode macOS executor commands refuse with `awaiting the qualified signed artifact`. A separate reviewed Fork 15 macOS kit PR must populate the `r8` pins and resolve the `bigmac`-vs-`mac` canary order before lifting the macOS wave hold.

Once unblocked, `stage` verifies the copied staged ZIP (`/Users/djbclark/.local/state/paseo-staging/20261229-fork15-0.21.1-r8/paseo-fork-v0.21.1-r8-macos-arm64.zip`), safe archive paths, pinned `app.asar` SHA-256, `codesign --verify --deep --strict`, pinned `CDHash`, pinned `TeamIdentifier` (`XWZC8G497C`), pinned Apple Development `Authority` (`Apple Development: djbclark@gmail.com (R7NDWQV585)`), and extracted leaf certificate SHA-256 (`7C:DC:6E:2F:47:D3:B6:C1:29:9A:44:E2:4F:33:29:BA:68:35:9E:28:95:84:02:BF:06:13:D4:9D:8E:DB:21:50` / `7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150`). Because development-signed/unnotarized builds do not rely on Gatekeeper/notarization, `stage --apply` clears `com.apple.quarantine` (`xattr -dr com.apple.quarantine`) on the staged bundle only **after** every hash and pinned certificate check passes, then re-verifies `codesign` and records the staged manifest:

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

### Step 9. Readiness Wait, Identity, Plugin Inventory, and Smoke (Host-Common, Then `mac`-Canary-Only)

Run these host-common steps in exact order on the newly launched supervisor (valid on **both** `mac` and `bigmac`; zero hand-assembled JSON):

1. Wait for two-phase readiness against the pre-stop capture (5 s poll, warn > 120 s, timeout 300 s; emits `ok: true`, `observed_at`, `server_id`, `paseo_home`, `before_supervisor`, `after_supervisor`, and `restarts: 0`):
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --before "$RUN/readiness-before.json" > "$RUN/readiness-after.json"
   CS readiness --run-dir "$RUN" --target new
   ```
2. Run `mac-identity-compare` (read-only; emits `ok`, `match`, `observed_at`, `server_id`, `paseo_home`, `supervisor_pid`, and `differences`):

   ```sh
   python3 -I -B "$KIT"/mac_identity.py --worktree "$TESTED_SOURCE" --compare "$RUN/identity-before.json" > "$RUN/identity-compare.json"
   ```

   - Exit `0`: identity unchanged (pass).
   - Exit `1`: identity changed (`on_fail = rollback`).
   - Exit `2`: could not verify (indeterminate — hold and ask the lead without rolling back).

3. Run `verify-plugin-inventory` (Section 7, `verify` phase, **before** `mac-smoke`) on the same live supervisor to emit `$RUN/plugin-inventory-after.json` (with observed `server_id`, `supervisor_pid`, `observed_at`, and strict SemVer 2.0.0 `vitals >= 1.3.1` on `mac`). If stale plugins are reported, hold, apply `paseo-plugin-updates`, and re-run `verify-plugin-inventory` before proceeding.
4. Capture post-launch agent listing (including archived and background) and run host-common `mac-smoke` (>= 30 s, subset check on pre-upgrade agent IDs, About shows fork, no Update available callout, built-in plugins intact, SQLite `quick_check`, no App Translocation paths):
   ```sh
   paseo ls -a -g --background --json --home "$DATA_ROOT" > "$RUN/after-agents.json"
   "$KIT"/cs.sh --host "$HOST_NAME" smoke --run-dir "$RUN" --target new --window-seen --agents-before "$BEFORE" --agents-after "$RUN/after-agents.json" > "$RUN/smoke.log"
   ```
5. Confirm effective relay state with the operator.

**`mac` canary only (`HOST_NAME=mac`, never run on `bigmac`):** after host-common `mac-smoke` passes on `mac`, assemble `$RUN/smoke-receipt.json` via `mac_canary_receipt.py record-smoke`:

```sh
python3 -I -B "$KIT"/mac_canary_receipt.py record-smoke --host mac --run-dir "$RUN" --paseo-home "$DATA_ROOT" --readiness-after "$RUN/readiness-after.json" --smoke-log "$RUN/smoke.log" --pins-file "$PINS_FILE" --out "$RUN/smoke-receipt.json"
```

#### Step 9b. Online Updater Inertness (`mac-updater-online-quit` and `mac-updater-inert`)

Run only after every `verify` check passes. Never pass `--recovery` for step 9b. Steps 1–6 are host-common (valid on **both** `mac` and `bigmac`):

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
3. Capture the live fork supervisor **before** quitting (must match Step 9's `readiness-after.json` `after_supervisor`):
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --capture > "$ONLINE_RUN/readiness-before.json"
   ```
4. With its own fresh Allow dialog, quit the fork GUI once while online (stopping its managed daemon; on `bigmac` keep zero NixOS hosts overlapping).
5. Relaunch the fork GUI as approved and prove a new relaunched supervisor via `mac_wait_ready.py`:
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --before "$ONLINE_RUN/readiness-before.json" > "$ONLINE_RUN/readiness-after.json"
   ```
6. Run host-common read-only `mac-updater-inert` (`inspect-updater-bundle`, valid on **both** `mac` and `bigmac`): inspects `$APP_PATH`, `$ZIP_PATH`, `$MAIN_LOG`, and `$DATA_ROOT/paseo.pid` directly to verify `app-update.yml` absent, `disable-app-updates` present, clean updater log (no download or `quitAndInstall` event), and records real observed `app.asar` SHA-256, ZIP SHA-256, `codesign` CDHash, `TeamIdentifier`, and extracted leaf certificate SHA-256:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py inspect-updater-bundle \
     --host "$HOST_NAME" \
     --app-path "$APP_PATH" \
     --zip-path "$ZIP_PATH" \
     --paseo-home "$DATA_ROOT" \
     --run-dir "$ONLINE_RUN" \
     --log-file "$MAIN_LOG" \
     --out "$ONLINE_RUN/updater-inert.json"
   ```

**`mac` canary only (`HOST_NAME=mac`, never run on `bigmac`):** only after both Step 9b.5 (post-quit relaunch readiness) and Step 9b.6 (`updater-inert.json`) pass, assemble `$ONLINE_RUN/online-quit-receipt.json` from the real observed evidence (zero pin-copying or bare boolean shortcuts), then reconnect agents:

```sh
python3 -I -B "$KIT"/mac_canary_receipt.py record-online-quit \
  --host mac \
  --run-dir "$RUN" \
  --online-run-dir "$ONLINE_RUN" \
  --paseo-home "$DATA_ROOT" \
  --pre-quit-capture "$ONLINE_RUN/readiness-before.json" \
  --post-quit-readiness "$ONLINE_RUN/readiness-after.json" \
  --updater-evidence "$ONLINE_RUN/updater-inert.json" \
  --pins-file "$PINS_FILE" \
  --out "$ONLINE_RUN/online-quit-receipt.json"
```

### Abort before the swap

- **Case 1 (no stopped snapshot exists):** Do not start any Paseo daemon until `$RUN/snapshot.done.json` exists. Wait briefly and run `CS stop-check --run-dir "$RUN" --expect-stopped`, or take a manual `ditto` copy of `~/.paseo` and `~/Library/Application Support/Paseo` into `$RUN/manual-<ts>`, then contact the lead.
- **Case 2 (stopped snapshot exists, vendor bundle still installed):** Do not start anything yet. Have the lead review the failure outside Paseo, record authorization in `$RUN/lead-ruling-<utc>.txt`, and only then restart the vendor daemon.

### Step 12. macOS Rollback (`mac-rollback`)

Rollback stays runnable even after `$CONTROL_STATE` is `REVOKED`, while `cutover_steps.py` still enforces external `$KIT_MANIFEST` verification independently.

1. Immediately revoke downstream forward admission on the authoritative controller:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py revoke \
     --control-state "$CONTROL_STATE" \
     --host "$HOST_NAME" \
     --reason "$REASON" \
     --rollout-id "$ROLLOUT_ID"
   ```
2. Capture pre-rollback state into a **separate** file (handles an already-exited fork daemon):
   ```sh
   python3 -I -B "$KIT"/mac_wait_ready.py --paseo-home "$DATA_ROOT" --capture --allow-stopped > "$RUN/readiness-rollback-before.json"
   CS readiness-capture --run-dir "$RUN" --target old
   ```
3. Record rollback quiet evidence in `$RUN/rollback-quiescence` with `--recovery`.
4. Quit the fork offline (`--target new`), then run check form first and `--apply` with its own fresh Allow dialog (with `PASEO_ROLLOUT_KIT_MANIFEST` exported):
   ```sh
   "$KIT"/cs.sh --host "$HOST_NAME" rollback --run-dir "$RUN"
   "$KIT"/cs.sh --host "$HOST_NAME" rollback --run-dir "$RUN" --apply
   ```

### Step 13. Offline Launch and Guarded Quit of Restored Vendor Bundle (`mac-launch-old`)

1. Launch the restored vendor bundle offline (re-arms the log cursor on the restored `daemon.log` while preserving the pre-rollback supervisor identity check; verifies `$KIT_MANIFEST` independently and stays runnable when `$CONTROL_STATE` is `REVOKED`), check form first then `--apply`:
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

## 6. NixOS Cutover (`vps-hub` -> `dann`, Serial Remote-First Wave)

Run `vps-hub` first, verify completely (including PR #1988 recovery confirmation), then run `dann`. Orchestrating lead `01e043c2` on `mac` stays live as controller throughout both Linux hosts.

### 6.1 Baseline, Preflight, Preservation, and Drain

1. Stage the fresh detached two-file snapshot at `$RUN/incoming-control_state.json` (+ `.sha256`, no `.control_state.json.generations/` directory on detached hosts), install it through the locked installer so refreshes serialize under the destination `.control.lock` (and repair any interrupted write-intent marker) with local fail-closed revokes during `linux_promote.py`/`linux_rollback.py`, sync `$KIT_MANIFEST` + `.sha256` and `linux-only` `$PINS_FILE`, then run `mac_canary_receipt.py verify-linux`:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py install-detached-control-state \
     --source "$RUN/incoming-control_state.json" \
     --dest "$CONTROL_STATE" \
     --expect-rollout-id "$ROLLOUT_ID"
   python3 -I -B "$KIT"/mac_canary_receipt.py verify-linux \
     --host "$HOST_NAME" \
     --pins-file "$PINS_FILE" \
     --control-state "$CONTROL_STATE" \
     --kit-manifest "$KIT_MANIFEST" \
     --expect-rollout-id "$ROLLOUT_ID"
   ```
2. Capture `linux-baseline` (`linux_verify.py --capture`), `agent-inventory`, and complete the PR #1988 mode-`0600` work log (`pre-activation-preservation`):
   ```sh
   python3 -I -B "$KIT"/linux_verify.py --capture --host "$HOST_NAME" --paseo-home "$SERVICE_HOME" --paseo-cli /run/current-system/sw/bin/paseo --out "$RUN/linux-baseline.json"
   ```
3. Inspect the unit cgroup (`cgroup-inventory`):
   ```sh
   systemctl show paseo.service -p KillMode -p ControlGroup && systemd-cgls --unit paseo.service
   ```
   `KillMode=control-group` terminates every process in the cgroup on restart; the daemon respawns its plugin helpers. Confirm any `codex app-server` child matches every field of `[[quiet.allow]]` (`paseo-plugin-codex-app-server`, expires `2026-12-31`).
4. Run `linux-quiet-gate` (if using an operator quiet override, append `--operator-message-id "$QUIET_OVERRIDE_ID"` here and `--quiet-operator-message-id "$QUIET_OVERRIDE_ID"` to every `linux_promote.py` call; PR #1988 preservation remains mandatory):
   ```sh
   python3 -I -B "$KIT"/fork10_quiet_gate.py --run-dir "$RUN" --paseo-home "$DATA_ROOT" --paseo-cli /run/current-system/sw/bin/paseo
   ```
5. Run `drain-systemd` as the `paseo.service` user over SSH:
   ```sh
   python3 -I -B "$KIT"/drain_check.py systemd
   ```
   Verify `$SERVICE_HOME` matches the live supervisor's `PASEO_HOME`.

### 6.2 Collision Guard, Promotion, and Activation (`nix-promote`, No Timer Stop per `#1935`)

Both `vps-hub` (`vps-hub-config#vps-hub` via `/etc/nix/registry.json` -> `git+https://github.com/frdminc/site-djbclark?ref=deploy-vps-hub&dir=nixos#vps-hub`) and `dann` (`github:djbclark/site-dann/deploy-dann?dir=nixos#dann`) enable persistent `system.autoUpgrade`. Per the **2026-12-25 operator ruling (`frdminc/djbclark-ade#1935`)**, **never** stop `nixos-upgrade.timer` or place `/var/lib/hermes-migration/upgrade.hold` outside a live rollback. Per the **2026-12-29 operator ruling**, pinned-SHA `/run/current-system/sw/bin/nixos-rebuild switch --flake <pinned-uri>` (supporting both `github:<owner>/<repo>/<EXACT_SHA>?dir=nixos#<host>` and `git+https://github.com/<owner>/<repo>?rev=<EXACT_SHA>&dir=nixos#<host>`, matching the unit's verified GitHub transport) is allowed strictly **after** pushing that exact commit SHA to `deploy-<host>` (guarded away from `nixos-upgrade.timer`); permanent bans remain on host `/etc/nixos` edits, bare `nixos-rebuild switch`, and `nixos-rebuild switch --rollback`. This eliminates the mutable-branch and systemd job-merge race on activation. `linux_promote.py` still requires explicit operator acceptance of the bounded pre-push deadline window in `$APPROVAL_FILE` (`--accept-mutable-branch-race --race-recovery-owner "$RACE_RECOVERY_OWNER" --race-recovery-deadline-utc "$RACE_RECOVERY_DEADLINE_UTC"`), enforces `recovery_deadline_utc` with >= `600s` pre-push slack after the target clock and >= `0.5 * min_timer_margin_seconds` (`1800s` default) before `NextElapseUSecRealtime`, writes durable `$RUN/promote-intent.json` (+ `.sha256`, mirrored on SSH modes) before pushing (`push_pending` -> `ambiguous_push` / `deadline_exceeded` / `pushed` -> `activated`), binds the admission-captured kit manifest snapshot and verifies each Python helper's SHA-256 at invocation, binds `docs/rollout/fork15-release-record.json`, the unit's effective `?dir=` and `root.inputs.paseo-nix` lock node, real `nix eval` verification of `services.paseo.package` (`outPath`, `drvPath`, `srcUrl`, `srcHash`) plus post-activation `paseo.service` `ExecStart` prefix check, fast-forward ancestry plus timeout-bounded (`120s`) CAS `--force-with-lease` push against `previous_deploy_sha`, target UTC clock (`date -u +%s`) with RTT (<=30s) and skew (<=300s) bounds, strict required systemd properties, `NextElapseUSecRealtime` >= `3600s` away, host-TZ `02:30–05:30` excluded across the full margin, a fresh live target and deploy-branch re-probe immediately after `controller-consume`, and post-switch verification that `nixos-upgrade.service` remained `loaded/inactive/dead` with unchanged `InvocationID` and zero queued `nixos-upgrade.*` jobs. Prefer `--mode coordinated` for pushless hosts (`dann`) so promotion, target kit verification, pinned-SHA activation, and mirrored evidence (`$RUN` and `$TARGET_RUN`: `pre-promote-deploy-sha.json`, `promote-intent.json`, canonical `pins.json` + `.sha256`, `readiness-before.json`, `readiness-after.json`) complete in one run; if split `--mode promote-only` is abandoned or its receipt exceeds the 10-minute TTL, revert the promoted branch before retrying.

1. Issue the controller-signed `question-card` approval receipt (`$APPROVAL_FILE` + mandatory `.sha256`) on the live `mac` controller (`01e043c2-daa2-4bcf-b66f-3cad14f88df5`) after djbclark answers the live question card (binding `$PINS_SHA256` and explicit mutable-branch residual-race acceptance):
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py issue-approval \
     --out "$APPROVAL_FILE" \
     --question-card-id "$QUESTION_CARD_ID" \
     --issued-by "$ISSUED_BY" \
     --host "$HOST_NAME" \
     --deploy-remote-url "$DEPLOY_REMOTE_URL" \
     --deploy-branch "$DEPLOY_BRANCH" \
     --target-sha "$TARGET_SHA" \
     --rollout-id "$ROLLOUT_ID" \
     --pins-sha256 "$PINS_SHA256" \
     --accept-mutable-branch-race \
     --race-recovery-owner "$RACE_RECOVERY_OWNER" \
     --race-recovery-deadline-utc "$RACE_RECOVERY_DEADLINE_UTC" \
     --action promote
   ```
2. Record the current `deploy-vps-hub` (`site-djbclark`) or `deploy-dann` (`site-dann`) SHA as `rollback_copy` (`linux_promote.py` also writes immutable `$RUN/pre-promote-deploy-sha.json` before pushing).
3. Stage `$PINS_FILE` together with its mandatory sibling `$PINS_FILE.sha256` sidecar (`sha256sum "$PINS_FILE" > "$PINS_FILE.sha256"`, or generated via `mac_canary_receipt.py`) **before** admission or promotion; `linux_promote.py` rejects a missing or mismatched sidecar at Gate 1 and writes a canonical verified `$RUN/pins.json` + `$RUN/pins.json.sha256` snapshot regardless of external `$PINS_FILE` basename (mirroring that exact snapshot to `$TARGET_RUN/pins.json` + `.sha256` on SSH routes).
4. Run the dry-run preflight check first (no `--apply`; uses `linux-only` admission with no `--receipt`; `--mode full` requires target-local push credentials; `--upgrade-cmd` is restricted to `[<approved sudo prefix>] /run/current-system/sw/bin/nixos-rebuild switch --flake {pinned_flake_uri}` and built from typed approved GitHub repo, `dir=nixos`, target SHA, and host, while the pre-push target clock/timer/budget are re-checked immediately after `promote-intent.json` is written and before `git push` starts):
   ```sh
   python3 -I -B "$KIT"/linux_promote.py \
     --host "$HOST_NAME" \
     --run-dir "$RUN" \
     --paseo-home "$SERVICE_HOME" \
     --paseo-cli /run/current-system/sw/bin/paseo \
     --deploy-repo "$DEPLOY_REPO" \
     --deploy-branch "$DEPLOY_BRANCH" \
     --deploy-remote "$DEPLOY_REMOTE" \
     --target-sha "$TARGET_SHA" \
     --approval-file "$APPROVAL_FILE" \
     --pins-file "$PINS_FILE" \
     --control-state "$CONTROL_STATE" \
     --kit-manifest "$KIT_MANIFEST" \
     --controller-cmd "$CONTROLLER_CMD" \
     --controller-dir "$CONTROLLER_DIR"
   ```
4. **Full mode (hosts with authenticated push access):**
   ```sh
   python3 -I -B "$KIT"/linux_promote.py \
     --host "$HOST_NAME" \
     --run-dir "$RUN" \
     --paseo-home "$SERVICE_HOME" \
     --paseo-cli /run/current-system/sw/bin/paseo \
     --deploy-repo "$DEPLOY_REPO" \
     --deploy-branch "$DEPLOY_BRANCH" \
     --deploy-remote "$DEPLOY_REMOTE" \
     --target-sha "$TARGET_SHA" \
     --approval-file "$APPROVAL_FILE" \
     --pins-file "$PINS_FILE" \
     --control-state "$CONTROL_STATE" \
     --kit-manifest "$KIT_MANIFEST" \
     --controller-cmd "$CONTROLLER_CMD" \
     --controller-dir "$CONTROLLER_DIR" \
     --apply
   ```
5. **Coordinated mode (recommended for pushless `dann`):** runs push/git/controller operations on the push origin (`mac`), verifies `$TARGET_KIT` against `$KIT_MANIFEST` before executing target helpers, executes all target probes (hostname, `paseo.service`, `paseo.pid`, daemon status, store-script read, hold-path `lstat`, `nix eval`, target UTC clock, quiet gate, readiness capture/wait, activation, `ExecStart` check, and revision check) over SSH on `$TARGET_SSH` in one run, and atomically mirrors `pre-promote-deploy-sha.json` (+ `.sha256`), `promote-intent.json` (+ `.sha256`), canonical `pins.json` (+ `.sha256`, copied from the admitted `$RUN/pins.json` snapshot regardless of external `$PINS_FILE` basename), `readiness-before.json`, and `readiness-after.json` from origin `$RUN` into target `$TARGET_RUN` (for host-local verify/rollback):
   ```sh
   python3 -I -B "$KIT"/linux_promote.py \
     --mode coordinated --target-ssh "$TARGET_SSH" --target-run-dir "$TARGET_RUN" --target-kit-dir "$TARGET_KIT" \
     --host "$HOST_NAME" --run-dir "$RUN" --paseo-home "$SERVICE_HOME" \
     --paseo-cli /run/current-system/sw/bin/paseo \
     --deploy-repo "$DEPLOY_REPO" --deploy-branch "$DEPLOY_BRANCH" --deploy-remote "$DEPLOY_REMOTE" \
     --target-sha "$TARGET_SHA" --approval-file "$APPROVAL_FILE" --pins-file "$PINS_FILE" \
     --control-state "$CONTROL_STATE" --kit-manifest "$KIT_MANIFEST" \
     --controller-cmd "$CONTROLLER_CMD" --controller-dir "$CONTROLLER_DIR" \
     --upgrade-cmd "/run/wrappers/bin/sudo -n /run/current-system/sw/bin/nixos-rebuild switch --flake {pinned_flake_uri}" --apply
   ```
6. **Split mode (alternative for `dann`; 10-minute `$PROMOTE_RECEIPT` TTL):** run `--mode promote-only` on the push origin (`mac`), copy `$PROMOTE_RECEIPT` (+ `.sha256`), `$RUN/pins.json` (+ `.sha256`), and `$RUN/pre-promote-deploy-sha.json` (+ `.sha256`) to the target host, then run `--mode activate-only` on the target host with `--read-remote-url "$READ_REMOTE_URL"` (must match the approved repo identity) and `/run/wrappers/bin/sudo -n /run/current-system/sw/bin/nixos-rebuild switch --flake {pinned_flake_uri}`:
   ```sh
   python3 -I -B "$KIT"/linux_promote.py \
     --mode promote-only --target-ssh "$TARGET_SSH" --target-run-dir "$TARGET_RUN" --target-kit-dir "$TARGET_KIT" \
     --promote-receipt "$PROMOTE_RECEIPT" \
     --host "$HOST_NAME" --run-dir "$RUN" --paseo-home "$SERVICE_HOME" \
     --paseo-cli /run/current-system/sw/bin/paseo \
     --deploy-repo "$DEPLOY_REPO" --deploy-branch "$DEPLOY_BRANCH" --deploy-remote "$DEPLOY_REMOTE" \
     --target-sha "$TARGET_SHA" --approval-file "$APPROVAL_FILE" --pins-file "$PINS_FILE" \
     --control-state "$CONTROL_STATE" --kit-manifest "$KIT_MANIFEST" \
     --controller-cmd "$CONTROLLER_CMD" --controller-dir "$CONTROLLER_DIR" --apply
   python3 -I -B "$KIT"/linux_promote.py \
     --mode activate-only --promote-receipt "$PROMOTE_RECEIPT" --read-remote-url "$READ_REMOTE_URL" \
     --host "$HOST_NAME" --run-dir "$RUN" --paseo-home "$SERVICE_HOME" \
     --paseo-cli /run/current-system/sw/bin/paseo \
     --deploy-branch "$DEPLOY_BRANCH" --target-sha "$TARGET_SHA" \
     --approval-file "$APPROVAL_FILE" --pins-file "$PINS_FILE" \
     --control-state "$CONTROL_STATE" --kit-manifest "$KIT_MANIFEST" \
     --controller-cmd "$CONTROLLER_CMD" --controller-dir "$CONTROLLER_DIR" \
     --upgrade-cmd "/run/wrappers/bin/sudo -n /run/current-system/sw/bin/nixos-rebuild switch --flake {pinned_flake_uri}" --apply
   ```
   When using an operator quiet override, pass `--quiet-operator-message-id "$QUIET_OVERRIDE_ID"` to `linux_promote.py` in every mode.

### 6.3 Readiness Wait and Verification (`linux-verify`)

1. If verifying readiness separately after pinned-SHA `nixos-rebuild switch` succeeds, run the two-phase readiness wait as the `paseo.service` user:
   ```sh
   /run/current-system/sw/bin/python3 -I -B "$KIT"/fork10_wait_ready.py --paseo-home "$SERVICE_HOME" --before "$RUN/readiness-before.json" > "$RUN/readiness-after.json" 2> "$RUN/readiness-lifecycle.log"
   ```
2. Run the read-only continuity verifier (canonical `$RUN/pins.json` or `--expect-package-path` is required in forward mode so `paseo.service` `ExecStart` is bound to the admitted `evaluated_paseo_package_out_path`; also checks reachable daemon status, `configuration-revision == $TARGET_SHA`, `daemonVersion == "0.21.1"`, `forkBuild == "djbclark fork 15"`, `features.crossTabTimelineSearch == true`, `features.pluginSourcePinning == true`, unchanged `serverId` / service `User` / identity+key+pairing SHA-256 fingerprints / relay continuity, SQLite `quick_check == ok`, and full pre-upgrade agent-ID subset):
   ```sh
   python3 -I -B "$KIT"/linux_verify.py --verify --before "$RUN/linux-baseline.json" --host "$HOST_NAME" --paseo-home "$SERVICE_HOME" --paseo-cli /run/current-system/sw/bin/paseo --pins-file "$RUN/pins.json" --expect-revision "$TARGET_SHA" --expect-version 0.21.1 --expect-fork-build "djbclark fork 15" --expect-feature crossTabTimelineSearch=true --expect-feature pluginSourcePinning=true --out "$RUN/linux-verify-after.json"
   ```
3. Run `verify-plugin-inventory` (Section 7, read-only `verify` phase), then (with separate `operator-message` approval) run `verify-uparrow-smoke` (Section 7, mutating `post` phase).

### 6.4 NixOS Rollback (`nix-rollback`, Transactional & Timer Hold Strictly Here)

Separately runnable even when `$CONTROL_STATE` is `REVOKED`. Repeat the PR #1988 preservation checkpoint before starting rollback. A pre-mutation refusal (remote branch and host revision already at `$PREV_DEPLOY_SHA`) holds without starting rollback. During a **live rollback only** (per 2026-12-25 ruling `frdminc/djbclark-ade#1935`), `linux_rollback.py`:
- Verifies `$KIT_MANIFEST` (+ `.sha256`), validates strict typed `--upgrade-cmd` and `--timer-hold-*-cmd` shapes, verifies local helper SHA-256s (`nix_timer_hold.sh`, `fork10_wait_ready.py`), snapshots an immutable read-only `.verified-nix_timer_hold.sh` copy inside `$RUN` executed via an open-FD SHA-256 bootstrap (so replacing kit files mid-switch cannot alter `restore`), and verifies a dedicated rollback approval receipt (`--action rollback --previous-deploy-sha "$PREV_DEPLOY_SHA"`).
- Maintains a generation-atomic two-axis write-ahead journal in `$RUN/rollback-state.json` (self-verifying commit envelope pointing at immutable `.$NAME.generations/gen-NNNNNN.json` + `.sha256`, retaining prior complete generations and directory-fsyncing every rename; `branch_state`: `none` / `restore_pending` / `restored`; `claim_state`: `claim_pending` / `active` / `attempt_end_pending` / `attempt_ended` / `release_pending` / `released`). Persists `claim_pending` + `claim_attempt_id` **before** `controller-rollback-claim`, persists `attempt_end_pending` + outcome/reason/handoff-receipt digest **before** `controller-rollback-attempt-end` (replaying idempotently on lost response and rejecting conflicting outcomes), persists `release_pending` **before** `controller-rollback-release` (requiring fresh remote branch, local revision, and restored timer evidence before retrying an uncommitted release, or preserving historical release while reporting reconciliation drift via read-only `controller-rollback-status`), and rejects stale unmatched resumes or duplicate claims for completed rollbacks.
- Synchronously revokes forward admission and acquires an exclusive, attempt-fenced authoritative controller `rollback_owner` claim (`controller-rollback-claim`, refusing while any forward `in_flight` slot or concurrent `active_attempt` remains, and rejecting retired attempt IDs on every claim path including supersession), handing off `revert-only` via `controller-rollback-attempt-end` (`handed_off`, binding the immutable `revert-receipt.json` digest and handoff approval), and releasing `rollback_owner` only after verified rollback (`controller-rollback-release --attempt-id --fence-seq`). Expired split handoff approvals can be renewed repeatedly (A -> B -> C) via `issue-approval --action rollback --renew-claim-id "$ROLLBACK_OWNER_ID" --supersedes-approval-sha256 "$OLD_APPROVAL_SHA256"`; the controller validates the full approval renewal chain and immutable handoff receipt digest without rejecting the original `revert-receipt.json`.
- Writes a write-ahead checkpoint (`branch_state: "restore_pending"`) **before** `git push` so a retry after lost push ACK or missing `revert-receipt.json` safely reconciles an already-restored branch instead of stranding recovery.
- Restores `$DEPLOY_BRANCH` via compare-and-swap (`--revert-strategy cas`, using `--force-with-lease`) or a tree-verified fast-forward revert commit (`--revert-strategy revert-commit --revert-commit-sha "$REVERT_COMMIT_SHA"`). Supports split `--mode revert-only` (verifying remote target kit snapshot, baseline, identity, unit `--flake` target, and idle/settled-failed service over `--target-ssh` before mutating) + `--mode activate-only` for pushless hosts (`dann`).
- Validates the complete pre-upgrade baseline (`identity_file_hashes` with `config.json` and `server-id`, `relay` object with boolean `present`, non-empty `daemon_version` and `fork_build`, `sqlite_quick_check` with `paseo.db: "ok"`, `agent_ids`) before any mutation.
- Requires explicit `LoadState`, `ActiveState`, `SubState`, `MainPID=0`, `ControlPID=0`, and `ControlGroup` properties plus recursive cgroup v2 settlement (`cgroup.events` `populated 0` and empty `cgroup.procs`, distinguishing `ENOENT` from probe errors). Accepts `inactive/dead` or settled `failed/failed` and executes `systemctl reset-failed nixos-upgrade.service` inside the shared kernel lock before switching.
- Serializes every `run_dir` invocation with `.rollback-run.lock` from before journal read through terminal handling, and serializes `quiesce`, the entire switch/readiness/verify critical section, and all `restore` entry points (including `--force-recover`) on persistent kernel-backed `flock(2)` lock files (never unlinked or renamed). Pipe-gates the rollback switch in its own session/process group until atomic companion `<lock>.meta.json` transitions `launch_pending` -> `running` with durable PID/PGID/starttime; terminates `-pgid` on timeout/failure; refuses `restore` on indeterminate/missing/empty/`launch_pending` metadata, held locks, or live recorded PID/PGID/session members; skips timer re-enable if switch descendants survive; and never runs `restore` or ends a competing owner's attempt on a pre-write exit `3`/`4` or lock refusal.
- Rechecks the authorized `$DEPLOY_BRANCH` remote head immediately **before** switch, immediately **after** verification, and after timer restore immediately **before** `release_pending`; treats any drift as `deploy_ref_drift`, preserves evidence and `rollback_owner`, and still restores the timer (unless switch descendants survived).
- Verifies the restored daemon against the pre-upgrade baseline's old `daemonVersion` and `forkBuild` via `linux_verify.py --verify --rollback` (NOT Fork 15 features).
- Unconditionally executes fenced owner-bound `nix_timer_hold.sh restore` inside `finally:` whenever the hold may have been acquired and no switch descendants survived, verifying the timer is `active` and the drop-in is absent before returning.

1. Issue the dedicated rollback approval receipt on the live `mac` controller (**use the matching command for your strategy** — `cas` approves `$PREV_DEPLOY_SHA`, whereas `revert-commit` must approve `$REVERT_COMMIT_SHA` while preserving `--previous-deploy-sha "$PREV_DEPLOY_SHA"`):
   CAS rollback approval:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py issue-approval \
     --out "$APPROVAL_FILE" \
     --question-card-id "$QUESTION_CARD_ID" \
     --issued-by "$ISSUED_BY" \
     --host "$HOST_NAME" \
     --deploy-remote-url "$DEPLOY_REMOTE_URL" \
     --deploy-branch "$DEPLOY_BRANCH" \
     --target-sha "$PREV_DEPLOY_SHA" \
     --previous-deploy-sha "$PREV_DEPLOY_SHA" \
     --rollout-id "$ROLLOUT_ID" \
     --action rollback
   ```
   Fast-forward revert-commit approval:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py issue-approval \
     --out "$APPROVAL_FILE" \
     --question-card-id "$QUESTION_CARD_ID" \
     --issued-by "$ISSUED_BY" \
     --host "$HOST_NAME" \
     --deploy-remote-url "$DEPLOY_REMOTE_URL" \
     --deploy-branch "$DEPLOY_BRANCH" \
     --target-sha "$REVERT_COMMIT_SHA" \
     --previous-deploy-sha "$PREV_DEPLOY_SHA" \
     --rollout-id "$ROLLOUT_ID" \
     --action rollback
   ```
2. Run the transactional rollback (`--controller-cmd`, `--controller-dir`, and `--control-state` are mandatory; `--baseline` `.sha256`, executing hostname, `paseo.service` `User`/`PASEO_HOME`, live `serverId` or `--allow-stopped-daemon`, unit `--flake` target, and idle `nixos-upgrade.service` are all verified before any branch mutation, and `nix_timer_hold.sh quiesce` runs inside `try/finally` with full effective schedule restore verification):
   Full CAS rollback (or substitute `--revert-strategy revert-commit --revert-commit-sha "$REVERT_COMMIT_SHA"` with the matching revert-commit approval above):
   ```sh
   python3 -I -B "$KIT"/linux_rollback.py \
     --host "$HOST_NAME" \
     --run-dir "$RUN" \
     --kit-manifest "$KIT_MANIFEST" \
     --approval-file "$APPROVAL_FILE" \
     --pre-promote-file "$RUN/pre-promote-deploy-sha.json" \
     --baseline "$RUN/linux-baseline.json" \
     --paseo-home "$SERVICE_HOME" \
     --paseo-cli /run/current-system/sw/bin/paseo \
     --deploy-repo "$DEPLOY_REPO" \
     --deploy-branch "$DEPLOY_BRANCH" \
     --deploy-remote "$DEPLOY_REMOTE" \
     --mode full \
     --revert-strategy cas \
     --controller-cmd "$CONTROLLER_CMD" \
     --controller-dir "$CONTROLLER_DIR" \
     --control-state "$CONTROL_STATE"
   ```
   Split rollback for pushless hosts (`dann`):
   ```sh
   python3 -I -B "$KIT"/linux_rollback.py \
     --mode revert-only --target-ssh "$TARGET_SSH" --target-run-dir "$TARGET_RUN" --target-kit-dir "$TARGET_KIT" \
     --revert-receipt "$REVERT_RECEIPT" \
     --host "$HOST_NAME" --run-dir "$RUN" --kit-manifest "$KIT_MANIFEST" \
     --approval-file "$APPROVAL_FILE" --pre-promote-file "$RUN/pre-promote-deploy-sha.json" \
     --baseline "$RUN/linux-baseline.json" --paseo-home "$SERVICE_HOME" \
     --paseo-cli /run/current-system/sw/bin/paseo \
     --deploy-repo "$DEPLOY_REPO" --deploy-branch "$DEPLOY_BRANCH" --deploy-remote "$DEPLOY_REMOTE" \
     --revert-strategy cas --controller-cmd "$CONTROLLER_CMD" --controller-dir "$CONTROLLER_DIR" \
     --control-state "$CONTROL_STATE"
   python3 -I -B "$KIT"/linux_rollback.py \
     --mode activate-only --revert-receipt "$REVERT_RECEIPT" --read-remote-url "$READ_REMOTE_URL" \
     --host "$HOST_NAME" --run-dir "$RUN" --kit-manifest "$KIT_MANIFEST" \
     --approval-file "$APPROVAL_FILE" --pre-promote-file "$RUN/pre-promote-deploy-sha.json" \
     --baseline "$RUN/linux-baseline.json" --paseo-home "$SERVICE_HOME" \
     --paseo-cli /run/current-system/sw/bin/paseo --deploy-branch "$DEPLOY_BRANCH" \
     --revert-strategy cas \
     --upgrade-cmd "/run/wrappers/bin/sudo -n /run/current-system/sw/bin/nixos-rebuild switch --flake {pinned_flake_uri}" \
     --reset-failed-cmd "/run/wrappers/bin/sudo -n systemctl reset-failed nixos-upgrade.service" \
     --controller-cmd "$CONTROLLER_CMD" --controller-dir "$CONTROLLER_DIR" \
     --control-state "$CONTROL_STATE"
   ```
3. Inspect timer status afterwards if any failure occurred (fenced owner-bound `restore` runs automatically in `finally:`, `status` confirms state, and `--force-recover` clears a provably dead holder's lock/drop-in after manual reconciliation). If a rollback wrapper dies in `launch_pending` before publishing `running` and releasing the launch gate pipe (child exits `97` without switching), reconcile the dead launcher record under the same lock before restoring:
   ```sh
   sudo /bin/sh "$KIT"/nix_timer_hold.sh status
   sudo /bin/sh "$KIT"/nix_timer_hold.sh reconcile-pre-go --owner "$ROLLBACK_OWNER_ID.$ATTEMPT_ID"
   sudo /bin/sh "$KIT"/nix_timer_hold.sh restore --owner "$ROLLBACK_OWNER_ID.$ATTEMPT_ID"
   ```
   Authoritative controller commits (`control_state.json`) use generation-atomic `CURRENT.json` pointers inside `.control_state.json.generations/` checked ahead of the compatibility mirror (first publication stages `seq-000001.json`, `.sha256`, and `CURRENT.json` in a temp directory renamed atomically into place with no intermediate marker, so any `.control_state.json.generations/` missing `CURRENT.json` unconditionally fails closed rather than falling back to the mirror; finalized mirror digests must match `CURRENT.json`; `control_state.json` schema stays pure for synced readers). Detached host copies hold only the two-file snapshot (`$CONTROL_STATE` + `.sha256`, no generations directory) and are installed or refreshed via `mac_canary_receipt.py install-detached-control-state` (with `--recover-legacy-revoke-intent --expect-rollout-id "$ROLLOUT_ID"` to recover a validated legacy R24 `op="revoke"` marker over a corrupt baseline while preserving marker and old files on conflict) so refreshes serialize under the same destination `.control.lock` (and write-intent recovery) as local fail-closed revokes in `linux_promote.py`/`linux_rollback.py`. `revoke` / `controller-revoke` recover committed generations independently of damaged mirrors, repair a damaged prior mirror before committing the next `REVOKED` generation, preserve existing generation files, and emit `REVOKED_INDETERMINATE` (blocking admission and mutation until manual reconciliation) if `CURRENT.json` is missing or an authoritative read is unrecoverable. Live `controller-rollback-release` requires the exact current `--attempt-id` and positive `--fence-seq`, and retired attempt IDs are rejected on every claim path including supersession (use explicit `controller-rollback-abort-owner --expected-fence-seq` only when no attempt is active); `controller-rollback-status` and historical `release` check `completed_operations` first so historical releases remain visible even after a newer owner starts. Retrying a completed `revert-only` handoff returns/re-mirrors the bound `revert-receipt.json` without re-claiming, and direct `nix_timer_hold.sh restore` migrates settled legacy R6 holds by verifying the owner and publishing settled companion metadata before truncating the lock inode in-place.

## 7. Fleet Plugin Convergence & Currency Gate (`paseo-plugin-updates` and `verify-plugin-inventory`)

Run after daemon readiness on every active host (mac, bigmac, vps-hub, dann):

1. Execute every plugin command as the host daemon/service user with `PASEO_HOME="$DATA_ROOT"` (resolved from the running supervisor on Linux) and inherited `PASEO_HOST` and `PASEO_AGENT_ID` unset.
2. Dry-run, then apply ADE's fleet plugin reconciler (`operator-message` approval) using the **reviewed pinned rollout manifest** (`$REPO_ROOT/docs/rollout/paseo-plugins-fork15.toml`, which pins `transcript-search` to `5ccdd7d1347efe75125eec76d05f59579cd0f45e` with `fork = true` and `go-to-session` to `093244cd01c65525a8f3c820101b8aa3d324fb25` with `fork = false`) so reconciliation reproduces exact Fork 15 release pins even after upstream branches advance. Repeat the PR #1988 preservation checkpoint before any plugin reload/restart (stop on missing checkpoints or work that would be lost even if quiet is overridden):
   ```sh
   env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE"/bin/ade-paseo-plugins reconcile --manifest "$REPO_ROOT"/docs/rollout/paseo-plugins-fork15.toml --paseo-home "$DATA_ROOT" --host "$HOST_NAME" --dry-run --json
   env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE"/bin/ade-paseo-plugins reconcile --manifest "$REPO_ROOT"/docs/rollout/paseo-plugins-fork15.toml --paseo-home "$DATA_ROOT" --host "$HOST_NAME" --json
   ```
   `ade-paseo-plugins reconcile` never restarts the daemon itself; it writes per-mode receipts under `~/.local/state/djbclark-ade/paseo-plugins/` (`receipt-<host>.dry-run.json`, `receipt-<host>.reconcile.json`, and `receipt-<host>.verify.json`). Check sticky `restart_required` in `receipt-<host>.reconcile.json` (not `verify`); if `true`, reload/restart the daemon through the rollout kit's gated path and clear the sticky flag via `env -u PASEO_HOST -u PASEO_AGENT_ID PASEO_HOME="$DATA_ROOT" "$ADE"/bin/ade-paseo-plugins ack-restart --host "$HOST_NAME"` (or let `daemon status --json` report a newer `startedAt`) before verifying.
3. Dry-run, then run ADE's `30-paseo-plugins` updater for non-fork upstream plugins (`operator-message` approval).
4. **Do not rely on `ade-paseo-plugins` or `30-paseo-plugins` exit `0` alone as a rollout receipt.** Run `verify_plugins.py` against the same pinned rollout manifest `$REPO_ROOT/docs/rollout/paseo-plugins-fork15.toml` with explicit `--require-commit` and `--require-remote` flags:
   ```sh
   python3 -I -B "$KIT"/verify_plugins.py \
     --paseo-cli "$PASEO_CLI" \
     --paseo-home "$DATA_ROOT" \
     --host "$HOST_NAME" \
     --owner-pins "$OWNER_PINS" \
     --ade-paseo-plugins "$ADE"/bin/ade-paseo-plugins \
     --fleet-manifest "$REPO_ROOT"/docs/rollout/paseo-plugins-fork15.toml \
     --require-pinned-forks \
     --require-commit transcript-search=5ccdd7d1347efe75125eec76d05f59579cd0f45e \
     --require-remote transcript-search=https://github.com/frdminc/paseo-transcript-search.git \
     --require-commit go-to-session=093244cd01c65525a8f3c820101b8aa3d324fb25 \
     --require-remote go-to-session=https://github.com/frdminc/paseo-go-to-session.git \
     --out "$RUN/plugin-inventory-after.json"
   ```
   `verify_plugins.py` scrubs `PASEO_HOST`/`PASEO_AGENT_ID`, binds `PASEO_HOME`, verifies the live daemon's observed `serverId` and supervisor PID (`daemon status --json` cross-checked against `paseo.pid`), runs `ade-paseo-plugins verify` (`ade.paseo-plugins.receipt/v1`) and cross-checks its SHA-256 and `in_scope` rows against live `plugin ls` + `plugins/sources.json`, enforces that every managed owned fork has `pinned: true` and NO upstream `registry` binding, enforces exact commit SHA and remote URL for `transcript-search` and `go-to-session`, verifies every directory plugin against `$OWNER_PINS` (`manifest_version` + clean `git_head` or deterministic `snapshot_sha256`), reads authoritative manifest/npm semantic versions, and fails closed (exit `1`, hold) on any error, drift, wrong commit/remote, unpinned fork, or unmet host requirement (on `mac`, authoritative `vitals >= 1.3.1` with `outcome == "current"` is enforced automatically).

5. **Approved mutating post-verify check (`verify-uparrow-smoke`, `phase = "post"`, `mutates = true`, `approval = "operator-message"`):** creates, prompts, and archives throwaway scratch agent(s), so run it only after read-only `verify` passes and operator approval is recorded. Bind `--paseo-cli` (forwarded explicitly as `--paseo` and `ADE_PASEO_BIN`); for cross-host case `f`, pass **both** `--peer-host "$PEER_HOST"` and `--self-url "$SELF_URL"` together:
   ```sh
   python3 -I -B "$KIT"/verify_uparrow_smoke.py \
     --ade-uparrow-smoke "$ADE"/bin/ade-uparrow-smoke \
     --host "$HOST_NAME" \
     --paseo-home "$DATA_ROOT" \
     --paseo-cli "$PASEO_CLI" \
     --out "$RUN/uparrow-smoke-after.json"
   ```
   Cross-host form:
   ```sh
   python3 -I -B "$KIT"/verify_uparrow_smoke.py \
     --ade-uparrow-smoke "$ADE"/bin/ade-uparrow-smoke \
     --host "$HOST_NAME" \
     --paseo-home "$DATA_ROOT" \
     --paseo-cli "$PASEO_CLI" \
     --peer-host "$PEER_HOST" \
     --self-url "$SELF_URL" \
     --expected-peer-server-id "$PEER_SERVER_ID" \
     --out "$RUN/uparrow-smoke-after.json"
   ```
   Fails closed unless exit is `0`, `result == "pass"`, `exit == 0`, `error == null`, `daemon.serverId` matches the target host (also pre-probed before launching scratch agents, alongside `--self-url` and `--peer-host`), every required case (`a`–`e`, plus `f` with `--peer-host` + `--self-url`) is delivered (`promoted == true` and `mechanism in ("soft_steer", "doorbell")` on `b`/`e`/`f`), `queue_age.held_idle == 0`, `queue_age.stuck_idle == 0`, and all scratch agents/workspaces are archived.

## 8. Canary Receipt Production, Completion, and Handoff

1. **On `mac` (Stage 1 completion):** after the unbroken activation chain (`identity-before.json` -> `readiness-after.json` -> `identity-compare.json` -> `plugin-inventory-after.json` -> `smoke-receipt.json` -> Step 9b `readiness-before.json` -> `readiness-after.json` -> `updater-inert.json` -> `online-quit-receipt.json`) completes with fresh `final_observed_at` (cannot restamp stale historical runs), emit the atomic `0600` canary PASS receipt and mandatory `.sha256`:
   ```sh
   python3 -I -B "$KIT"/mac_canary_receipt.py produce \
     --rollout-id "$ROLLOUT_ID" \
     --run-dir "$RUN" \
     --pins-file "$PINS_FILE" \
     --before-identity "$RUN/identity-before.json" \
     --readiness-after "$RUN/readiness-after.json" \
     --after-identity "$RUN/identity-compare.json" \
     --plugin-inventory "$RUN/plugin-inventory-after.json" \
     --smoke-receipt "$RUN/smoke-receipt.json" \
     --pre-quit-capture "$ONLINE_RUN/readiness-before.json" \
     --post-quit-readiness "$ONLINE_RUN/readiness-after.json" \
     --online-quit-receipt "$ONLINE_RUN/online-quit-receipt.json" \
     --out "$CANARY_RECEIPT"
   ```
2. Record all fingerprints, identity comparisons, agent listings, version checks, updater-callout checks, and plugin receipts in `$RUN` (`record-result`).
3. **PR #1988 post-activation recovery:** reconcile the mode-`0600` work log under `$RUN` against live agents and jobs (on pre-activation abort, confirm original service health first), release the dispatch pause through the same owners, resume each unfinished task once in its original agent (after checking for a surviving job, pending card, or successor; leave previously idle or finished work alone), confirm each recovery by named ACK or observed continuation, and report any missing work to the owner and operator before advancing. Keep the log for recovery.
4. Keep every rollback copy, stopped snapshot, and failed profile. This runbook authorizes no cleanup.
5. Send `hermes-ping "paseo: $HOST_NAME verified"` and notify leads on that host to resume dispatch.
6. After all active wave hosts pass, record any new project-specific lessons in [docs/rollout/lessons.md](lessons.md) and send `hermes-ping "paseo: linux wave verified"` (or `"paseo: rollout done, 4 hosts verified"` once the macOS wave completes).
