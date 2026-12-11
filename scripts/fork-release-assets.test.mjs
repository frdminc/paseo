import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./fork-release-assets.mjs", import.meta.url));
const tag = "fork-android-v0.18.2-beta.1-r10";
const androidAsset = "paseo-fork-v0.18.2-beta.1-r10-arm64-v8a.apk";
const macAsset = "paseo-fork-v0.18.2-beta.1-r10-macos-arm64.zip";
const env = {
  GITHUB_REF_NAME: tag,
  GITHUB_SHA: "1".repeat(40),
  GITHUB_RUN_ID: "123",
  GITHUB_RUN_ATTEMPT: "2",
};

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "paseo-fork-release-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const dirname of ["android", "macos", "out"]) mkdirSync(join(root, dirname));
  const apk = join(root, "android", androidAsset);
  const zip = join(root, "macos", macAsset);
  const out = join(root, "out");
  writeFileSync(apk, "synthetic APK");
  writeFileSync(zip, "synthetic Mac ZIP");

  function invoke(args, override = {}) {
    return spawnSync(process.execPath, [script, ...args], {
      encoding: "utf8",
      env: { ...env, ...override },
    });
  }
  function record(platform, path, override) {
    const result = invoke(["record", platform, path], override);
    assert.equal(result.status, 0, result.stderr);
  }

  return {
    root,
    apk,
    zip,
    out,
    record,
    assemble: () => invoke(["assemble", apk, zip, out]),
    assembleAndroid: () => invoke(["assemble-android", apk, out]),
  };
}

test("packages the two verified assets and manifest, ignoring extras", (t) => {
  const f = fixture(t);
  f.record("android", f.apk);
  f.record("macos", f.zip);
  writeFileSync(join(f.root, "macos", "unrelated.txt"), "never publish");
  const result = f.assemble();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(
    readdirSync(f.out).sort(),
    ["SHA256SUMS", "fork-release-manifest.json", androidAsset, macAsset].sort(),
  );
  const manifest = JSON.parse(readFileSync(join(f.out, "fork-release-manifest.json"), "utf8"));
  assert.equal(manifest.tag, tag);
  assert.equal(manifest.commit, env.GITHUB_SHA);
  assert.equal(manifest.attempt, "2");
  assert.deepEqual(Object.keys(manifest.assets), ["android", "macos"]);
  assert.equal(manifest.assets.macos.name, macAsset);
  assert.equal(manifest.assets.macos.signing, "apple-development");
  assert.equal(manifest.assets.macos.notarized, false);
  assert.match(readFileSync(join(f.out, "SHA256SUMS"), "utf8"), /^[a-f0-9]{64}  paseo-fork-v/m);
});

test("assemble-android packages only the verified APK and manifest", (t) => {
  const f = fixture(t);
  f.record("android", f.apk);
  writeFileSync(join(f.root, "android", "unrelated.txt"), "never publish");
  const result = f.assembleAndroid();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(
    readdirSync(f.out).sort(),
    ["SHA256SUMS", "fork-release-manifest.json", androidAsset].sort(),
  );
  const manifest = JSON.parse(readFileSync(join(f.out, "fork-release-manifest.json"), "utf8"));
  assert.deepEqual(Object.keys(manifest.assets), ["android"]);
  assert.match(
    readFileSync(join(f.out, "SHA256SUMS"), "utf8"),
    /^[a-f0-9]{64}  paseo-fork-v.*\.apk\n$/,
  );
});

for (const override of [{ GITHUB_SHA: "2".repeat(40) }, { GITHUB_RUN_ATTEMPT: "1" }]) {
  test("assemble-android refuses stale evidence: " + Object.keys(override)[0], (t) => {
    const f = fixture(t);
    f.record("android", f.apk, override);
    const result = f.assembleAndroid();
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Provenance does not match/);
    assert.deepEqual(readdirSync(f.out), []);
  });
}

test("assemble-android refuses modified APK bytes", (t) => {
  const f = fixture(t);
  f.record("android", f.apk);
  writeFileSync(f.apk, "synthetic apk");
  const result = f.assembleAndroid();
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Asset bytes or signing metadata do not match/);
  assert.deepEqual(readdirSync(f.out), []);
});

test("does not assemble an Android-only release", (t) => {
  const f = fixture(t);
  f.record("android", f.apk);
  assert.notEqual(f.assemble().status, 0);
  assert.deepEqual(readdirSync(f.out), []);
});

for (const override of [
  { GITHUB_SHA: "2".repeat(40) },
  { GITHUB_RUN_ID: "999" },
  { GITHUB_RUN_ATTEMPT: "1" },
]) {
  test("refuses stale macOS evidence: " + Object.keys(override)[0], (t) => {
    const f = fixture(t);
    f.record("android", f.apk);
    f.record("macos", f.zip, override);
    const result = f.assemble();
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Provenance does not match/);
    assert.deepEqual(readdirSync(f.out), []);
  });
}

test("refuses modified Mac ZIP bytes", (t) => {
  const f = fixture(t);
  f.record("android", f.apk);
  f.record("macos", f.zip);
  writeFileSync(f.zip, "synthetic MAC ZIP");
  const result = f.assemble();
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Asset bytes or signing metadata do not match/);
  assert.deepEqual(readdirSync(f.out), []);
});

test("refuses Mac evidence with different signing metadata", (t) => {
  const f = fixture(t);
  f.record("android", f.apk);
  f.record("macos", f.zip);
  const proofPath = join(f.root, "macos", "macos-provenance.json");
  const proof = JSON.parse(readFileSync(proofPath, "utf8"));
  proof.asset.notarized = true;
  writeFileSync(proofPath, JSON.stringify(proof));
  const result = f.assemble();
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /signing metadata do not match/);
  assert.deepEqual(readdirSync(f.out), []);
});
