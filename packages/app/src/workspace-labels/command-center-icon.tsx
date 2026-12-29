import type { WorkspaceLabelColor } from "@getpaseo/protocol/workspace-labels";
import type { CommandCenterIcon } from "@/command-center/contributions";
import { resolveWorkspaceLabelCustomColor } from "./colors";
import { WorkspaceLabelDot } from "./swatch";

// One stable component per color for the life of the module — `getCommandCenterIcon` in
// `@/command-center/icon` does the same thing keyed by lucide component identity. A label's dot
// has no lucide component to key off, so the cache is keyed by color name or custom hex instead.
const cache = new Map<string, CommandCenterIcon>();

/** The color dot a label's row draws everywhere else, adapted to the command center's icon shape. */
export function getLabelCommandCenterIcon(
  color: WorkspaceLabelColor,
  customColor?: string,
): CommandCenterIcon {
  const normalizedCustom = resolveWorkspaceLabelCustomColor(customColor);
  const cacheKey = normalizedCustom ? `custom:${normalizedCustom}` : `preset:${color}`;
  const cached = cache.get(cacheKey);
  if (cached) return cached;
  function LabelCommandCenterIcon() {
    return <WorkspaceLabelDot color={color} customColor={normalizedCustom ?? undefined} />;
  }
  cache.set(cacheKey, LabelCommandCenterIcon);
  return LabelCommandCenterIcon;
}
