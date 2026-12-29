import { normalizeWorkspaceLabelCustomColor } from "@getpaseo/protocol/workspace-labels";
import { contrastRatio, hexColorWithAlpha, mixHexColors, parseHexColor } from "@/utils/color";

export type WorkspaceLabelColorScheme = "light" | "dark";

export interface CustomLabelChipColors {
  backgroundColor: string;
  foregroundColor: string;
  borderColor: string;
}

export interface CustomLabelDotColors {
  backgroundColor: string;
  borderColor: string | null;
}

const FALLBACK_SURFACE: Record<WorkspaceLabelColorScheme, string> = {
  light: "#ffffff",
  dark: "#181b1a",
};

const CONTRAST_TARGET: Record<WorkspaceLabelColorScheme, string> = {
  light: "#000000",
  dark: "#ffffff",
};

const CHIP_TINT_ALPHA: Record<WorkspaceLabelColorScheme, number> = {
  light: 0.12,
  dark: 0.16,
};

const CHIP_BORDER_ALPHA: Record<WorkspaceLabelColorScheme, number> = {
  light: 0.24,
  dark: 0.28,
};

const MIN_TEXT_CONTRAST = 4.5;
const MIN_DOT_CONTRAST = 3;
const MIN_TINT_CONTRAST = 2;

export function resolveWorkspaceLabelCustomColor(customColor?: string | null): string | null {
  if (!customColor) return null;
  return normalizeWorkspaceLabelCustomColor(customColor);
}

export function validateWorkspaceLabelCustomColorInput(raw: string): {
  customColor: string | null;
  error: "invalid" | null;
} {
  if (raw.trim().length === 0) return { customColor: null, error: null };
  const normalized = normalizeWorkspaceLabelCustomColor(raw);
  if (!normalized) return { customColor: null, error: "invalid" };
  return { customColor: normalized, error: null };
}

function resolveOpaqueSurface(colorScheme: WorkspaceLabelColorScheme, surface?: string): string {
  if (surface && parseHexColor(surface)) {
    return surface;
  }
  return FALLBACK_SURFACE[colorScheme];
}

function selectContrastTarget(
  background: string,
  colorScheme: WorkspaceLabelColorScheme,
  minContrast: number,
): string {
  const preferred = CONTRAST_TARGET[colorScheme];
  if (contrastRatio(background, preferred) >= minContrast) {
    return preferred;
  }
  const alternate = preferred === "#000000" ? "#ffffff" : "#000000";
  return contrastRatio(background, alternate) > contrastRatio(background, preferred)
    ? alternate
    : preferred;
}

function adjustColorForContrast(
  hex: string,
  background: string,
  colorScheme: WorkspaceLabelColorScheme,
  minContrast: number,
): string {
  if (contrastRatio(background, hex) >= minContrast) {
    return hex;
  }
  const target = selectContrastTarget(background, colorScheme, minContrast);
  let low = 0;
  let high = 1;
  let best = target;
  for (let step = 0; step < 10; step += 1) {
    const mid = (low + high) / 2;
    const candidate = mixHexColors(hex, target, mid);
    if (contrastRatio(background, candidate) >= minContrast) {
      best = candidate;
      high = mid;
    } else {
      low = mid;
    }
  }
  return best;
}

/**
 * Derive readable chip colors (tinted ground, border accent, and >= 4.5:1 foreground text)
 * for an arbitrary opaque `#rrggbb` custom label color in both light and dark themes.
 */
export function resolveCustomLabelChipColors(
  customColor: string,
  colorScheme: WorkspaceLabelColorScheme,
  surface?: string,
): CustomLabelChipColors {
  const normalized = normalizeWorkspaceLabelCustomColor(customColor) ?? FALLBACK_SURFACE.dark;
  const baseSurface = resolveOpaqueSurface(colorScheme, surface);
  // If the raw color sits too close to the theme surface (e.g. `#ffffff` on light or `#000000`
  // on dark), shift the tint base enough that the chip pill remains distinct against the row.
  const tintBase = adjustColorForContrast(normalized, baseSurface, colorScheme, MIN_TINT_CONTRAST);
  const alpha = CHIP_TINT_ALPHA[colorScheme];
  const compositedBackground = mixHexColors(baseSurface, tintBase, alpha);
  const foregroundColor = adjustColorForContrast(
    normalized,
    compositedBackground,
    colorScheme,
    MIN_TEXT_CONTRAST,
  );
  return {
    backgroundColor: hexColorWithAlpha(tintBase, alpha),
    foregroundColor,
    borderColor: hexColorWithAlpha(tintBase, CHIP_BORDER_ALPHA[colorScheme]),
  };
}

/**
 * Derive dot fill and optional hairline border for an arbitrary opaque `#rrggbb` custom label
 * color so low-contrast picks (e.g. `#ffffff` on light, `#000000` on dark) stay visible.
 */
export function resolveCustomLabelDotColors(
  customColor: string,
  colorScheme: WorkspaceLabelColorScheme,
  surface?: string,
): CustomLabelDotColors {
  const normalized = normalizeWorkspaceLabelCustomColor(customColor) ?? FALLBACK_SURFACE.dark;
  const baseSurface = resolveOpaqueSurface(colorScheme, surface);
  if (contrastRatio(baseSurface, normalized) >= MIN_DOT_CONTRAST) {
    return { backgroundColor: normalized, borderColor: null };
  }
  const borderColor = adjustColorForContrast(
    normalized,
    baseSurface,
    colorScheme,
    MIN_DOT_CONTRAST,
  );
  return { backgroundColor: normalized, borderColor };
}
