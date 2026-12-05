import path from "node:path";
import { describe, expect, it } from "vitest";
import { areAppUpdatesDisabled } from "./app-update-policy.js";

const resourcesPath = path.join("/Applications", "Paseo.app", "Contents", "Resources");

describe("areAppUpdatesDisabled", () => {
  it("stays enabled with no marker and no env flag", () => {
    expect(areAppUpdatesDisabled({ resourcesPath, env: {}, fileExists: () => false })).toBe(false);
  });

  it("disables updates when the marker ships in the bundle", () => {
    const seen: string[] = [];
    const disabled = areAppUpdatesDisabled({
      resourcesPath,
      env: {},
      fileExists: (filePath) => {
        seen.push(filePath);
        return true;
      },
    });
    expect(disabled).toBe(true);
    expect(seen).toEqual([path.join(resourcesPath, "disable-app-updates")]);
  });

  it("stays enabled when there is no resources path (unpackaged)", () => {
    expect(areAppUpdatesDisabled({ resourcesPath: undefined, env: {} })).toBe(false);
  });

  it("disables updates from the env flag", () => {
    expect(
      areAppUpdatesDisabled({
        resourcesPath,
        env: { PASEO_DISABLE_APP_UPDATES: "1" },
        fileExists: () => false,
      }),
    ).toBe(true);
  });

  it("ignores other env values", () => {
    expect(
      areAppUpdatesDisabled({
        resourcesPath,
        env: { PASEO_DISABLE_APP_UPDATES: "0" },
        fileExists: () => false,
      }),
    ).toBe(false);
  });
});
