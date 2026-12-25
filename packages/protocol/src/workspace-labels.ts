export const WORKSPACE_LABEL_COLORS = [
  "violet",
  "sky",
  "emerald",
  "orange",
  "pink",
  "indigo",
  "teal",
  "red",
  "amber",
  "blue",
] as const;

export type WorkspaceLabelColor = (typeof WORKSPACE_LABEL_COLORS)[number];

export const WORKSPACE_LABEL_CUSTOM_COLOR_PATTERN = /^#[0-9a-f]{6}$/;
export const WORKSPACE_LABEL_CUSTOM_COLOR_MAX_INPUT_LENGTH = 32;
export const WORKSPACE_LABEL_CUSTOM_COLOR_INPUT_PATTERN = /^[ \t]*#[0-9a-fA-F]{6}[ \t]*$/;

export interface WorkspaceLabelDefinition {
  name: string;
  color: WorkspaceLabelColor;
  /** Optional opaque 6-digit hex color normalized to lowercase `#rrggbb`. */
  customColor?: string;
}

export function normalizeWorkspaceLabelName(name: string): string {
  return name.replace(/\s+/g, " ").trim();
}

export function workspaceLabelKey(name: string): string {
  return normalizeWorkspaceLabelName(name).toLowerCase();
}

/**
 * Normalize a user-supplied custom label color to lowercase opaque `#rrggbb`.
 * Rejects 3-digit shorthand, alpha channels (`#rrggbbaa`), missing `#`, non-hex strings,
 * oversized inputs, and non-horizontal outer whitespace (e.g. `\n`, `\r`, `\u00a0`).
 */
export function normalizeWorkspaceLabelCustomColor(raw: string): string | null {
  if (raw.length > WORKSPACE_LABEL_CUSTOM_COLOR_MAX_INPUT_LENGTH) return null;
  if (!WORKSPACE_LABEL_CUSTOM_COLOR_INPUT_PATTERN.test(raw)) return null;
  return raw.trim().toLowerCase();
}
