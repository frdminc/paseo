import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { copyFile, readFile, stat, writeFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";

function expect(condition, message) {
  if (!condition) throw new Error(message);
}

function source() {
  const {
    GITHUB_REF_NAME: tag,
    GITHUB_SHA: commit,
    GITHUB_RUN_ID: runId,
    GITHUB_RUN_ATTEMPT: attempt,
  } = process.env;
  const match =
    /^fork-android-v([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?)-r([1-9][0-9]?)$/.exec(
      tag ?? "",
    );
  expect(
    match &&
      /^[0-9a-f]{40}$/.test(commit ?? "") &&
      /^[1-9][0-9]*$/.test(runId ?? "") &&
      /^[1-9][0-9]*$/.test(attempt ?? ""),
    "Expected a fork release tag, exact commit, run and attempt",
  );
  return { tag, commit, runId, attempt, version: match[1], build: Number(match[2]) };
}

async function describe(release, platform, file) {
  const suffix = { android: "arm64-v8a.apk", macos: "macos-arm64.zip" }[platform];
  const name = "paseo-fork-v" + release.version + "-r" + release.build + "-" + suffix;
  expect(suffix && basename(file) === name, "Unexpected " + platform + " asset name");
  const fileStat = await stat(file);
  expect(fileStat.isFile() && fileStat.size > 0, "Expected nonempty " + platform + " asset");
  const hash = createHash("sha256");
  for await (const block of createReadStream(file)) hash.update(block);
  const asset = { name, size: fileStat.size, sha256: hash.digest("hex") };
  return platform === "macos"
    ? { ...asset, signing: "apple-development", notarized: false }
    : asset;
}

const recordPath = (platform, file) => join(dirname(file), platform + "-provenance.json");

async function record(release, platform, file) {
  const asset = await describe(release, platform, file);
  await writeFile(
    recordPath(platform, file),
    JSON.stringify({ release, platform, asset }, null, 2) + "\n",
    { flag: "wx" },
  );
}

async function verify(release, platform, file) {
  const proof = JSON.parse(await readFile(recordPath(platform, file), "utf8"));
  const asset = await describe(release, platform, file);
  expect(
    proof.platform === platform &&
      Object.entries(release).every(([key, value]) => proof.release?.[key] === value),
    "Provenance does not match this release tag, commit, run and attempt: " + platform,
  );
  expect(
    Object.entries(asset).every(([key, value]) => proof.asset?.[key] === value),
    "Asset bytes or signing metadata do not match the CI receipt: " + platform,
  );
  return asset;
}

async function assemble(release, android, macos, out) {
  const assets = {
    android: await verify(release, "android", android),
    macos: await verify(release, "macos", macos),
  };
  // Copy only the two expected files; extra workspace or artifact files never publish.
  await copyFile(android, join(out, assets.android.name));
  await copyFile(macos, join(out, assets.macos.name));
  await writeFile(
    join(out, "SHA256SUMS"),
    Object.values(assets)
      .map((asset) => asset.sha256 + "  " + asset.name + "\n")
      .join(""),
    { flag: "wx" },
  );
  await writeFile(
    join(out, "fork-release-manifest.json"),
    JSON.stringify({ schema: 1, ...release, assets }, null, 2) + "\n",
    { flag: "wx" },
  );
}

// Android-only releases are chosen by the workflow's `plan` job (FORK_RELEASE_MACOS=skip);
// the two-platform `assemble` above still refuses to run without macOS evidence.
async function assembleAndroid(release, android, out) {
  const assets = { android: await verify(release, "android", android) };
  await copyFile(android, join(out, assets.android.name));
  await writeFile(
    join(out, "SHA256SUMS"),
    assets.android.sha256 + "  " + assets.android.name + "\n",
    {
      flag: "wx",
    },
  );
  await writeFile(
    join(out, "fork-release-manifest.json"),
    JSON.stringify({ schema: 1, ...release, assets }, null, 2) + "\n",
    { flag: "wx" },
  );
}

const [mode, ...args] = process.argv.slice(2);
if (mode === "record" && args.length === 2) {
  await record(source(), ...args);
} else if (mode === "assemble" && args.length === 3) {
  await assemble(source(), ...args);
} else if (mode === "assemble-android" && args.length === 2) {
  await assembleAndroid(source(), ...args);
} else {
  throw new Error(
    "Usage: fork-release-assets.mjs record <android|macos> <file> | assemble <apk> <zip> <out> | assemble-android <apk> <out>",
  );
}
