# Paseo fork releases

Only cut a release after it has been approved. Push a protected tag
`fork-android-v<version>-r<build>` on a commit already on `frdminc/paseo`'s `main`.
The historical name is kept for Obtainium; by default it publishes a complete GitHub
fork release, not an Android-only release. Never push plain `v*` or `desktop-v*` tags
for the fork: those target upstream workflows. Linux/Forgejo is independent.

Set up before the first tag:

- Protect `main` and `fork-android-v*` tags with repository rulesets that restrict
  who can create release tags and bar retagging. Both signing jobs require a
  protected tag, and the source must already be on `main`.
- Keep the tag-only `android-release` environment with a required reviewer and
  the existing escrowed Android signing key/certificate pin.
- Create a tag-only `macos-fork-release` environment with a required reviewer.
  Store the base64 Apple Development PKCS#12 as `MACOS_FORK_CERTIFICATE` and
  its password as `MACOS_FORK_CERTIFICATE_PASSWORD` in that environment. Keep
  both names exclusive to the environment. Set its `MACOS_FORK_TEAM_ID`
  variable to the signing team. Require approval for the exact tagged commit
  before granting credentials.
- Verify app trust and upgrade behavior before changing the signing identity.

The canonical release contains the production-signed Android APK, an Apple Silicon
(macOS 13+) ZIP, `SHA256SUMS`, and `fork-release-manifest.json`. The Mac ZIP is
Apple Development signed and unnotarized. CI verifies its architecture, bundle
identity, version, Apple Development authority, signing team, and packaged launch.
The extracted app must contain a regular `disable-app-updates` marker and no
`app-update.yml`. Both installers must match the protected tag, commit and current
run attempt. The finalizer verifies bytes in the draft, checks the tag before
publishing, and verifies the public downloads. Beta tags publish as prereleases.
By default the Mac build must pass before either installer publishes.

For self-use, verify `SHA256SUMS` before extracting the ZIP and check the app's
signature and team before opening it. Gatekeeper may block the first launch of
this unnotarized app. If you trust the verified download, use **Open Anyway** in
**System Settings → Privacy & Security** if macOS offers it. Install future fork
updates manually. [Apple's instructions for opening apps](https://support.apple.com/en-us/102445).

For an Android-only release, set the repository variable `FORK_RELEASE_MACOS=skip`
before pushing the release tag. The workflow skips the macOS build and publishes
the signed APK, `SHA256SUMS` and `fork-release-manifest.json` as its three assets. The
Android signing, signer pin, reviewer gate and tag checks still apply.

Delete `FORK_RELEASE_MACOS` after verifying the release so the next tag builds both
installers. An empty value or `required` also requires macOS. Any other value fails
the run. If you change the variable for an existing run, re-run **all jobs**.

If a run fails, inspect the reason. Don't promote a partial draft manually.
If a draft was created, inspect and explicitly remove that incomplete **draft**
before trying again, leaving the existing tag in place. Do not delete or replace
a published release. Re-run **all jobs**, not only failed jobs, so both installer
receipts belong to the same run attempt.

The manual Android proof and branch-specific Mac proof workflows still only
produce short-lived CI artifacts, not release assets. Intel Macs and DMGs are not
currently part of this fork release contract.
