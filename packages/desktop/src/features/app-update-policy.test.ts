import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { APP_UPDATES_DISABLED_MARKER, areAppUpdatesDisabled } from "./app-update-policy.js";

describe("areAppUpdatesDisabled", () => {
  let resourcesPath: string;
  let markerPath: string;

  beforeEach(() => {
    resourcesPath = mkdtempSync(path.join(os.tmpdir(), "paseo-update-policy-"));
    markerPath = path.join(resourcesPath, APP_UPDATES_DISABLED_MARKER);
  });

  afterEach(() => {
    rmSync(resourcesPath, { recursive: true, force: true });
  });

  it("stays enabled with no marker and no env flag", () => {
    expect(areAppUpdatesDisabled({ resourcesPath, env: {} })).toBe(false);
  });

  it("disables updates when a regular marker file ships in the bundle", () => {
    writeFileSync(markerPath, "");
    expect(areAppUpdatesDisabled({ resourcesPath, env: {} })).toBe(true);
  });

  it.skipIf(process.platform === "win32")(
    "keeps updates enabled when the marker is a symlink to a file",
    () => {
      const target = path.join(resourcesPath, "marker-target");
      writeFileSync(target, "");
      symlinkSync(target, markerPath, "file");
      expect(areAppUpdatesDisabled({ resourcesPath, env: {} })).toBe(false);
    },
  );

  it("keeps updates enabled when the marker is a directory", () => {
    mkdirSync(markerPath);
    expect(areAppUpdatesDisabled({ resourcesPath, env: {} })).toBe(false);
  });

  it("stays enabled when there is no resources path (unpackaged)", () => {
    expect(areAppUpdatesDisabled({ resourcesPath: undefined, env: {} })).toBe(false);
  });

  it("disables updates from the env flag", () => {
    expect(areAppUpdatesDisabled({ resourcesPath, env: { PASEO_DISABLE_APP_UPDATES: "1" } })).toBe(
      true,
    );
  });

  it("ignores other env values", () => {
    expect(areAppUpdatesDisabled({ resourcesPath, env: { PASEO_DISABLE_APP_UPDATES: "0" } })).toBe(
      false,
    );
  });
});
