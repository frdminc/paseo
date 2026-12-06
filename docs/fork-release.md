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
  Scope `MACOS_FORK_CERTIFICATE` (Developer ID Application PKCS#12, base64),
  `MACOS_FORK_CERTIFICATE_PASSWORD`, `MACOS_FORK_APPLE_ID`, and
  `MACOS_FORK_APP_PASSWORD` to this environment only, not to repository secrets.
  Set its `MACOS_FORK_TEAM_ID` variable to the expected signing/notarization team.
  Require approval for the exact tagged commit before granting credentials.
  Do not reuse an upstream or unrelated identity.
- If you later change the signing team or notarization account, verify app trust
  and upgrade behavior first. This ZIP is a manual installer, not a fork
  updater feed.

The canonical workflow publishes one signed Android APK, one Developer ID signed
and notarized Apple Silicon (macOS 13+) ZIP, `SHA256SUMS` and
`fork-release-manifest.json`. It verifies the exact extracted ZIP's architecture,
bundle identity, team, signature, stapled ticket, Gatekeeper acceptance and
packaged smoke test. The extracted app must contain a regular `disable-app-updates`
marker, and the bundle must be free of `app-update.yml`. Both installers must
match the protected tag, commit and current run attempt. The finalizer uploads
to a draft, downloads the four
assets to verify their bytes and checks the tag again before making it public.
Beta tags still publish as prereleases. By default an absent, failing or unverified
Mac build intentionally blocks Android publication too.

An Android-only release needs the repository variable `FORK_RELEASE_MACOS=skip`
(empty or `required` keeps macOS mandatory; any other value fails the run). The `plan`
job reads it once per run attempt, `build-macos` and its environment are then skipped,
and the finalizer publishes the APK, `SHA256SUMS` and `fork-release-manifest.json`
(Android asset only) after the same Android signing, signer-pin and tag checks. The
`android-release` reviewer gate and the ancestor-of-`main` guard apply unchanged. Set
the variable only for the release that needs it and clear it afterwards, because
the next release would otherwise skip macOS too. Re-run **all jobs** after changing it.

If a run fails, inspect the reason. Don't promote a partial draft manually.
If a draft was created, inspect and explicitly remove that incomplete **draft**
before trying again, leaving the existing tag in place. Do not delete or replace
a published release. Re-run **all jobs**, not only failed jobs, so both installer
receipts belong to the same run attempt.

The manual Android proof and branch-specific Mac proof workflows still only
produce short-lived CI artifacts, not release assets. Intel Macs and DMGs are not
currently part of this fork release contract.
