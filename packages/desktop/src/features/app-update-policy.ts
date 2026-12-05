import { lstatSync } from "node:fs";
import path from "node:path";

// Downstream builds (forks) ship this empty-ish file in the signed bundle, so the
// in-app updater stays off without touching the upstream release feed baked into
// app-update.yml. Upgrades then happen only by installing a build by hand.
export const APP_UPDATES_DISABLED_MARKER = "disable-app-updates";
export const APP_UPDATES_DISABLED_ENV = "PASEO_DISABLE_APP_UPDATES";

export function areAppUpdatesDisabled(input: {
  resourcesPath: string | undefined;
  env: NodeJS.ProcessEnv;
}): boolean {
  const flag = input.env[APP_UPDATES_DISABLED_ENV];
  if (flag === "1" || flag === "true") return true;
  if (!input.resourcesPath) return false;
  const markerPath = path.join(input.resourcesPath, APP_UPDATES_DISABLED_MARKER);
  try {
    return lstatSync(markerPath, { throwIfNoEntry: false })?.isFile() ?? false;
  } catch {
    return false;
  }
}
