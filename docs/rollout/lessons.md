# Paseo Rollout Lessons

Project-specific lessons from Paseo fork cutovers (Forks 5–13) across macOS (`mac`, `bigmac`) and NixOS (`vps-hub`, `dann`). Generic fleet rollout lessons live in `~/src/djbclark-ade/skills/rollout/references/lessons.md`. Append new Paseo-specific findings here after each rollout.

## 1. Offline Vendor Quit and Outcome-Only Network Probes (macOS, Fork 10 rev 36–42)

- **What happened:** Vendor Paseo's `before-quit` handler installs an already-downloaded update when automatic updates are enabled, so quitting the old GUI online can overwrite the host before the fork's updater-disable marker exists. Disabling Wi-Fi on macOS also left IPv4/IPv6 default routes and `scutil --nwi` transient reachability flags alive while a VPN interface stayed present, even though HTTPS probes already failed with DNS errors.
- **Rule:** Treat vendor quit as `offline_only`. Prove the app cannot reach its update feed with outcome-only probes (IPv4/IPv6 IP-literal HTTPS, direct update/asset-host HTTPS, real DNS lookups, and CFNetwork when a system proxy is enabled), keeping routes/VPN/reachability flags as diagnostics only. Retry in place inside a physical Terminal / `tmux` session outside Paseo with bounded attempts, confirm with the lead over an independent channel, run a final full re-probe immediately before manual `Cmd-Q` (never automated Quit), and run the after-gate as soon as the window closes.

## 2. Two-Phase Readiness vs `DAEMON_NOT_READY` (NixOS & macOS, Fork 10 rev 38 / 41–42)

- **What happened:** On `vps-hub` (2026-12-05), the upgraded daemon listened on its port at +6 s, smoke ran at +32 s and failed with `DAEMON_NOT_READY`, and the supervisor logged `"Worker ready"` only at +62 s. The premature failure triggered a rollback that hit the same race. A single-phase wait that inspects the supervisor only after activation also passes an old process that never restarted.
- **Rule:** Never poll a port or sleep a fixed duration. Capture the live supervisor identity (`PID`, start time, restart count, and `daemon.log` cursor) immediately before activation into `$RUN/readiness-before.json`, then poll after activation succeeds (`fork10_wait_ready.py` on NixOS, `mac_wait_ready.py` on macOS; 5 s interval, warn > 120 s, timeout 300 s) for a new supervisor, 0 restarts, `"Worker ready"`, and `paseo.pid` publication. Use a separate rollback capture file (`readiness-rollback-before.json`); on macOS pass `--capture --allow-stopped` so an already-exited fork daemon still permits rollback capture, and let `mac-launch-old` re-arm the log cursor on the restored `daemon.log`.

## 3. `KillMode=control-group` and Plugin Helper Classification (NixOS, Fork 10 live `vps-hub`)

- **What happened:** The quiet gate refused on a process reported as standalone Codex. Process-tree inspection showed `codex app-server` spawned by Paseo's `plugin-process.js` inside `paseo.service` (idle, socket stdio, no tty, no Paseo agent/session ID, no open rollout JSONL). Because `paseo.service` uses `KillMode=control-group`, restarting the unit kills all children in its cgroup and the daemon respawns its plugin helpers.
- **Rule:** Inventory `paseo.service` with `systemctl show paseo.service -p KillMode -p ControlGroup && systemd-cgls --unit paseo.service` before restarting. Exempt daemon-owned helpers only via an exact-match `[[quiet.allow]]` entry naming specific hosts (`vps-hub`, `dann`), exact process, parent, unit, conditions, `terminated_by_restart = true`, and operator ruling. Verify the live process still matches every field on every rollout; never exempt by platform or wildcard.

## 4. Step 9b Sibling Run Directory and `--recovery` Isolation (macOS, Fork 10 rev 35 / 41–42)

- **What happened:** Nesting the Step 9b online quit smoke under `$RUN/online-smoke-quiescence` caused the executor to refuse (it accepts only direct children of `run.base`). Passing `--recovery` for Step 9b would have written into `$RUN/rollback-quiescence`, letting a later rollback reuse a stale receipt. Quitting the fork GUI can also stop its managed daemon (and on `bigmac`, the lead).
- **Rule:** Run Step 9b in a fresh mode-`0700` sibling `$ONLINE_RUN` directly under `~/Library/Application Support/paseo-cutover`. Never nest it inside `$RUN` and never pass `--recovery`. Capture the live fork supervisor with `mac_wait_ready.py --capture` **before** quitting the GUI, require a fresh Allow dialog and measured `QUIET PASS`, and keep `mac-updater-inert` strictly read-only.

## 5. Disposable Docker Proof Permissions (Linux / Hyades, Fork 12)

- **What happened:** A proof wrapper inherited `umask 077`, creating root-only directories in the Git archive build context that Docker copied over `/usr`, `/usr/local`, and `/usr/local/bin` inside the image, breaking non-root execution.
- **Rule:** Keep the scratch parent directory at `0700`, scope `umask 022` to the archive extraction subprocess, verify `0755` modes on build-context directories copied over `/usr`, `/usr/local`, and `/usr/local/bin` before building, and verify Node runs as `paseo` through the original privilege-drop path rather than a root probe alone.

## 6. macOS Dev-Signed / Unnotarized Identity Pins and Day-of Drift (macOS, Forks 10–13)

- **What happened:** On cutover day, `mac`'s pending updater cache had rotated from 0.19.1 to 0.19.2 and its rollback path differed from the shared pin. Self-use fork builds are also signed with Apple Development (`CN=Apple Development: djbclark@gmail.com (R7NDWQV585)`, `OU=XWZC8G497C`, leaf cert SHA-256 `7C:DC:6E:2F:47:D3:B6:C1:29:9A:44:E2:4F:33:29:BA:68:35:9E:28:95:84:02:BF:06:13:D4:9D:8E:DB:21:50`) without notarization, so release metadata must never imply Developer ID or notarized status, and per-host staging must clear `com.apple.quarantine` only after pinned hash and certificate checks pass rather than relying on Gatekeeper.
- **Rule:** Pin exact ZIP SHA-256, `app.asar` SHA-256, bundle `CDHash`, `TeamIdentifier` (`XWZC8G497C`), Apple Development `Authority`, and extracted leaf certificate SHA-256 (explicitly marked development-signed / unnotarized with zero Developer ID or ASC notarization credentials). Re-capture the baseline on cutover day after quiescence and compare every frozen pin (`pins-vs-day-of-baseline`); hold on any drift until freshly reviewed pins are issued.

## 7. Plugin Currency Isolation and Strict Final Inventory (NixOS & macOS, Fork 12–13)

- **What happened:** Inherited `PASEO_HOST` or `PASEO_AGENT_ID` variables or running plugin checks under the wrong account or `PASEO_HOME` can target the wrong host or report stale state. ADE's `30-paseo-plugins` updater also exits `0` when `paseo` is absent and treats disabled-plugin check errors as warnings, so its exit code cannot serve as a currency receipt.
- **Rule:** Run `paseo-plugin-updates` after daemon readiness as the host daemon/service user with `PASEO_HOME` bound to the running supervisor's `data_root` and `PASEO_HOST`/`PASEO_AGENT_ID` unset, then run `scripts/rollout/verify_plugins.py` against the verified daemon CLI. Hold on any unavailable CLI, empty/corrupt inventory, disabled-plugin check error, stale/unverifiable revision, or unmet `mac` `vitals >= 1.3.1` (`outcome == "current"`) requirement.

## 8. Canary Admission Receipts and Controller Overlap (Fleet, Fork 13 Review)

- **What happened:** Putting the completed `mac` canary inside the global `[hold]` conditions made the canary unreachable, leaving downstream admission prose-only, and allowing `bigmac` to go offline in parallel with NixOS hosts created a dead-controller race for `question-card` approvals and revocation.
- **Rule:** Keep global `[hold]` strictly pre-canary, enforce downstream admission with an executable fail-closed receipt verifier (`mac_canary_receipt.py produce|verify|revoke`) checked at entry and before every mutation, and never overlap NixOS promotions/upgrades/rollbacks with `bigmac`'s lead-stopping offline/stop window.

## 9. Renderer Console `[error]` Noise in `main.log` vs `CS smoke` Ordering (macOS, Fork 13 Live)

- **What happened:** Electron forwards renderer `console.error(...)` lines into `~/Library/Logs/Paseo/main.log`. On `mac`, Chromium's benign `ResizeObserver loop completed with undelivered notifications.` tripped `cutover_steps.py` `main_fatal()` (narrowed in `b8ef9e498`). On `bigmac`, a transient 60 s remote RPC timeout (`DAEMON_REQUEST_TIMEOUT` to `srv_Tx7RCZhoP1fs`) during Step 4 plugin updates caused `reopen-archived`'s unguarded 5 s `setInterval` (`index.client.tsx:66`) to emit 45 `[error]` lines, plus `better-paseo` (`Could not determine provider family.`) and `[baton]`, tripping `CS smoke` `1d/1e` even though `daemon.log` was clean and `main.log` had zero errors after reconnect.
- **Rule:** Run `CS smoke` on the freshly launched fork daemon before running Step 4 plugin reloads (or scope `main_fatal()` to local daemon/app/migration/updater fatals rather than third-party plugin `console.error` / remote-host `DaemonConnectionError` lines). Fix or file upstream bugs on plugins that poll unconditionally with `console.error` on transient disconnects (`saratscheff/paseo-reopen-archived`).

## 10. Scrub `HERDR_*` When Launching `Paseo.app` from a Herdr Upgrader Pane (macOS, Fork 13 Live)

- **What happened:** Running the macOS upgrade inside a Herdr PTY pane outside Paseo's process tree avoided self-termination, but launching `/Applications/Paseo.app` from that shell passed `HERDR_TAB_ID` / `HERDR_PANE_ID` into the launched `Paseo.app` (and its child Paseo agents), causing `herdr-wrapper` to later refuse closing the temporary upgrader tab as "this pane's own tab."
- **Rule:** Launch `Paseo.app` with `env -u HERDR_ENV -u HERDR_WORKSPACE_ID -u HERDR_TAB_ID -u HERDR_PANE_ID` so the desktop app never inherits an ephemeral upgrader pane's Herdr identity.

## 11. macOS `ps eww` Env Hiding and NixOS `hermes gateway` Service Exclusion (Fleet, Fork 13 Live)

- **What happened:** On `mac`, `ps eww -o command=` omitted `PASEO_AGENT_ID` for a resident Pi agent child of Paseo Daemon (`pid 23027`), causing `ade-tell-all-local` to misclassify it as a blocking standalone TUI. On `dann`, the PID-1 `hermes-agent.service` daemon (`/nix/store/.../python3.14 .../hermes gateway`) matched `PROVIDERS` as a blocking standalone `hermes` TUI.
- **Rule:** Upstreamed both fixes in `frdminc/djbclark-ade#1499` (`dd1ca3e8`): fall back to macOS `sysctl(CTL_KERN, KERN_PROCARGS2, pid)` `envp` parsing (ignoring `argv`/`apple[]`, retaining only validated UUIDs) and classify PID-1 `hermes gateway` as `hermes-gateway`.

## 12. `verify_plugins.py` Directory Pins with Tracked `CLAUDE.md` Symlinks and Missing Local Worktrees (Fleet, Fork 13 Live)

- **What happened:** On `vps-hub`, local directory plugins (`paseo-runner`, `paseo-plugin-questions-please`) had both tracked `CLAUDE.md -> AGENTS.md` symlinks (rejected by `compute_directory_snapshot_sha256`) and pre-existing untracked files (`.github/workflows/gitleaks.yml`, rejected by `git_head` clean-tree checks), preventing `verify_plugins.py --owner-pins` from pinning them even when all 32 plugins were healthy and current. Separately, directory-installed `herald` broke on reload on `mac`, `vps-hub`, and `bigmac` whenever its backing local worktree had been deleted after prior merges.
- **Rule:** Prefer Paseo-managed git/npm plugin installs (for example `frdminc/paseo-plugins-gpambrozio.git` with explicit `--ref` and `--path`) over ephemeral local worktree paths, back up `plugin-settings/<id>/` before `paseo plugin remove`, and update `verify_plugins.py` in the next kit revision so directory pins can handle repo-root doc symlinks without weakening tamper checks.

## 13. NixOS Setuid `sudo`, `nix_timer_hold.sh`, and Remote Push Credentials (`dann` & `vps-hub`, Fork 13 Live)

- **What happened:** On NixOS (`dann`), `/run/current-system/sw/bin/sudo` is not setuid (real setuid `sudo` lives at `/run/wrappers/bin/sudo`), a second `nix_timer_hold.sh quiesce` call returned rc 5 when the drop-in already existed, `dann`'s `gh` account (`technoeuphora`) lacked push access to `djbclark/site-dann`, and `controller-grant` on `bigmac` expected `mac-canary-pass.json` rather than `mac-canary-receipt.json`.
- **Rule:** Always put `/run/wrappers/bin` ahead of `/run/current-system/sw/bin` in `PATH` on NixOS, guard `nix_timer_hold.sh quiesce` idempotently, never copy GitHub push credentials onto `dann` (push `deploy-dann` from `mac`/`bigmac` under `djbclark` with full controller grant/consume/complete records), and verify the exact canary receipt filename expected by `controller-grant` during preflight.

## 14. macOS Python 3.9 `fromisoformat()` and `ditto` AppleDouble Entries (macOS, Fork 13 Live)

- **What happened:** `/usr/bin/python3` (3.9) on macOS rejects trailing `Z` in `datetime.fromisoformat()`, breaking `operator-console.json` written with `Z` timestamps. `ditto -c -k --sequesterRsrc` also emits `__MACOSX/Paseo.app/.../._*` AppleDouble entries in release ZIPs, which `zip_entry_problems()` initially rejected until narrowed in `8d24981c4`.
- **Rule:** Always write `+00:00` UTC offsets in rollout JSON receipts parsed by `/usr/bin/python3`, and keep live tests against the real `ditto`-produced release ZIP (`test_rev26_real_staged_zip_matches_every_pinned_hash`) in CI.

## 15. Never Stop `nixos-upgrade.timer` Outside a Live Rollback (NixOS, Ruling 2026-12-25)

- **What happened:** Stopping `nixos-upgrade.timer` or placing `/var/lib/hermes-migration/upgrade.hold` to protect one rollout paused every unrelated NixOS update on the host.
- **Rule:** Under the 2026-12-25 operator ruling (`frdminc/djbclark-ade#1935`), forward deploys use `linux_promote.py`'s collision guard (outside `02:30–05:30` host-TZ window across the full margin, `nixos-upgrade.service` `inactive`/`dead`, zero queued `nixos-upgrade.{service,timer}` jobs, hold artifacts absent, and `NextElapseUSecRealtime` >= `3600s` away; note that margin checks reduce race exposure without providing OS-level atomicity). Use `nix_timer_hold.sh` strictly during a live rollback via `linux_rollback.py` (which refuses to install the hold if `nixos-upgrade.service` is active/queued and restores the timer in a `finally:` block).

## 16. Per-Task Preservation Log and Recovery Confirmation (Fleet, PR #1988)

- **What happened:** A queued broadcast notice or idle status alone cannot prove unfinished edits, background jobs, or coordinator state were saved before a daemon restart.
- **Rule:** Follow `frdminc/djbclark-ade#1988` (`skills/rollout/SKILL.md`): record a private mode-`0600` work log under `$RUN` (references only, no transcripts or secrets) before broadcasting, classify every task (`finished`, `safely paused`, `blocked`), preserve edits in place without stashing/resetting/committing others' work, and after verification resume each unfinished task once in its original agent and confirm recovery by named ACK or observed continuation before advancing.

## 17. Decoupling Linux `paseo-nix` Rollout When `frdminc/paseo` Actions Is Disabled (Fleet, Fork 15)

- **What happened:** `frdminc/paseo` stopped starting GitHub Actions runs after 2026-12-19 and returned HTTP 422 `"Actions has been disabled for this repository."` on workflow dispatch despite REST permissions reporting `enabled: true`, blocking the tagged `fork-android-v0.21.1-r8` macOS ZIP and Android APK builds while non-fork `frdminc/paseo-nix` built `0.21.1-fork15` Linux x64 normally (`52521727833`).
- **Rule:** Never force an unreviewed protected release tag onto a disabled Actions repo. Under Option 1 (2026-12-29), use `rollout_scope = "linux-only"` pins (binding per-host `linux_deploy_targets`, `target_sha`, `flake_lock_path`, `paseo_nix_rev`, `paseo_nix_nar_hash`, and `paseo_nix_tarball_sha256`) and `mac_canary_receipt.py verify-linux` to advance Linux hosts (`vps-hub` -> `dann`, using split `--mode promote-only` on the push origin + `--mode activate-only` on pushless hosts like `dann`) safely while keeping `bigmac`, `mac`, and Android APK held on CI restoration.
