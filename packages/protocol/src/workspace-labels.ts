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
 * Rejects 3-digit shorthand, alpha channels (`#rrggbbaa`), missing `#`, and non-hex strings.
 */
export function normalizeWorkspaceLabelCustomColor(raw: string): string | null {
  const trimmed = raw.trim();
  if (!/^#[0-9a-fA-F]{6}$/.test(trimmed)) return null;
  return trimmed.toLowerCase();
}
