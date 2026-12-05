# Fork 10 on Paseo v0.19.2

Fork 10 starts from the upstream [v0.19.2 release](https://github.com/getpaseo/paseo/releases/tag/v0.19.2) at `47f784aaa0b0fdb2fb3572d6c86b2c0727f2dbf9`. Build 9 on the fork's main branch was `dc9b900d8ff17df7999d6390fe42f9e98df47b59`.

The package version stays at `0.19.2` for compatibility. About displays `djbclark fork 10`, and the daemon sends an optional `forkBuild` value that `paseo daemon status` exposes. The desktop packaging config sets `publish: null` and stages the signed bundle's regular `disable-app-updates` marker. Nix desktop on macOS uses the same packaging config. Electron on Nix Linux runs from an unpackaged layout.

## Build and verify

- Build macOS desktop locally through the machine's build admission wrapper. Use the fork's development signer on the packaged bundle. Verify the signature, update marker, and absence of `app-update.yml` before archiving. Record the signed archive and ASAR SHA-256, CDHash, and exact source commit for cutover.
- For Debian, dispatch **Desktop Packages** on the integration ref. Download `paseo-fork-debian-x64` after the run passes. The job extracts the package to check for the marker and absence of updater metadata.
- Run **Nix** on the integration ref to exercise the checked-in flake and daemon. Fleet NixOS deployment uses the separate, pinned Linux bundle and promotion flow.
- For Android, dispatch **Android Fork Release** with `fork_build=10` for proof. The signed publication uses `fork-android-v0.19.2-r10` on a commit contained in fork main. The package remains `sh.paseo.fork`. Verify its signing certificate, version code and published checksum for Obtainium.

Check focused tests before publication, including desktop update policy, Android variant identity, agent-message delivery and recovery, and shared ordering. Capture exact build and deployment evidence separately from source preparation.

## Upgrade

Desktop upgrades are manual. A running vendor macOS app can already have a vendor update pending. Follow the cutover runbook for offline shutdown, rollback snapshots, and post-swap checks. Preserve the pending updater cache. Verify the daemon's fork marker, the About label, agent listing, and the absence of the desktop update callout.

v0.19.2 stores queued agent messages in SQLite. Before switching from fork 9, check `agent-messages/pending-inboxes.json` in the home used by the running daemon. If it contains any rows, retain a copy beside the rollback snapshot and hold that host for review. Confirm an empty or absent legacy queue again at cutover.
