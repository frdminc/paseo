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

- **What happened:** On cutover day, `mac`'s pending updater cache had rotated from 0.19.1 to 0.19.2 and its rollback path differed from the shared pin. Self-use fork builds are also signed with Apple Development (`OU=XWZC8G497C`) without notarization, so release metadata must never imply Developer ID or notarized status.
- **Rule:** Pin exact ZIP SHA-256, `app.asar` SHA-256, bundle `CDHash`, and signing identity (`OU=XWZC8G497C`, explicitly marked development-signed / unnotarized with zero Developer ID or ASC notarization credentials). Re-capture the baseline on cutover day after quiescence and compare every frozen pin (`pins-vs-day-of-baseline`); hold on any drift until freshly reviewed pins are issued.

## 7. Plugin Currency Isolation and Strict Final Inventory (NixOS & macOS, Fork 12–13)

- **What happened:** Inherited `PASEO_HOST` or `PASEO_AGENT_ID` variables or running plugin checks under the wrong account or `PASEO_HOME` can target the wrong host or report stale state. ADE's `30-paseo-plugins` updater also exits `0` when `paseo` is absent and treats disabled-plugin check errors as warnings, so its exit code cannot serve as a currency receipt.
- **Rule:** Run `paseo-plugin-updates` after daemon readiness as the host daemon/service user with `PASEO_HOME` bound to the running supervisor's `data_root` and `PASEO_HOST`/`PASEO_AGENT_ID` unset, then run `scripts/rollout/verify_plugins.py` against the verified daemon CLI. Hold on any unavailable CLI, empty/corrupt inventory, disabled-plugin check error, stale/unverifiable revision, or unmet `mac` `vitals >= 1.3.1` (`outcome == "current"`) requirement.

## 8. Canary Admission Receipts and Controller Overlap (Fleet, Fork 13 Review)

- **What happened:** Putting the completed `mac` canary inside the global `[hold]` conditions made the canary unreachable, leaving downstream admission prose-only, and allowing `bigmac` to go offline in parallel with NixOS hosts created a dead-controller race for `question-card` approvals and revocation.
- **Rule:** Keep global `[hold]` strictly pre-canary, enforce downstream admission with an executable fail-closed receipt verifier (`mac_canary_receipt.py produce|verify|revoke`) checked at entry and before every mutation, and never overlap NixOS promotions/upgrades/rollbacks with `bigmac`'s lead-stopping offline/stop window.
