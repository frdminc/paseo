import { describe, expect, test } from "vitest";
import { contrastRatio, mixHexColors } from "@/utils/color";
import {
  resolveCustomLabelChipColors,
  resolveCustomLabelDotColors,
  resolveWorkspaceLabelCustomColor,
  validateWorkspaceLabelCustomColorInput,
} from "./colors";

function tintToHex(color: string): string {
  if (!color.startsWith("rgba(")) return color;
  const match = color.match(/rgba\((\d+),\s*(\d+),\s*(\d+),/);
  if (!match) throw new Error(`Unexpected tint: ${color}`);
  return `#${[match[1], match[2], match[3]]
    .map((channel) => Number(channel).toString(16).padStart(2, "0"))
    .join("")}`;
}

describe("custom workspace label color helpers", () => {
  test("validates and normalizes hex inputs and falls back to null for presets or invalid values", () => {
    expect(validateWorkspaceLabelCustomColorInput("")).toEqual({
      customColor: null,
      error: null,
    });
    expect(validateWorkspaceLabelCustomColorInput("   ")).toEqual({
      customColor: null,
      error: null,
    });
    expect(validateWorkspaceLabelCustomColorInput(" #FF55AA ")).toEqual({
      customColor: "#ff55aa",
      error: null,
    });
    for (const invalid of ["#fff", "#11223344", "112233", "orange", "#12345g"]) {
      expect(validateWorkspaceLabelCustomColorInput(invalid)).toEqual({
        customColor: null,
        error: "invalid",
      });
      expect(resolveWorkspaceLabelCustomColor(invalid)).toBeNull();
    }
    expect(resolveWorkspaceLabelCustomColor(undefined)).toBeNull();
    expect(resolveWorkspaceLabelCustomColor("#0EA5E9")).toBe("#0ea5e9");
  });

  test("guarantees readable >= 4.5:1 chip foreground contrast in both light and dark themes", () => {
    const samples = ["#000000", "#ffffff", "#ffff00", "#0000ff", "#7a6aa8", "#10b981", "#f43f5e"];
    const surfaces = [
      { scheme: "light" as const, surface: "#ffffff", alpha: 0.12 },
      { scheme: "light" as const, surface: "#f4f4f5", alpha: 0.12 },
      { scheme: "light" as const, surface: "#737373", alpha: 0.12 },
      { scheme: "dark" as const, surface: "#181b1a", alpha: 0.16 },
      { scheme: "dark" as const, surface: "#141716", alpha: 0.16 },
      { scheme: "dark" as const, surface: "#000000", alpha: 0.16 },
    ];

    for (const { scheme, surface, alpha } of surfaces) {
      for (const hex of samples) {
        const chip = resolveCustomLabelChipColors(hex, scheme, surface);
        const composited = mixHexColors(surface, tintToHex(chip.backgroundColor), alpha);
        expect(
          contrastRatio(composited, chip.foregroundColor),
          `${hex} on ${scheme} ${surface}`,
        ).toBeGreaterThanOrEqual(4.5);
      }
    }

    const midToneLight = resolveCustomLabelChipColors("#737373", "light", "#737373");
    const midToneComposited = mixHexColors(
      "#737373",
      tintToHex(midToneLight.backgroundColor),
      0.12,
    );
    expect(contrastRatio(midToneComposited, midToneLight.foregroundColor)).toBeGreaterThanOrEqual(
      4.5,
    );
    expect(contrastRatio(midToneComposited, "#000000")).toBeLessThan(4.5);
  });

  test("adds a visible contrast border only when a custom dot blends into the theme surface", () => {
    const whiteOnLight = resolveCustomLabelDotColors("#ffffff", "light", "#ffffff");
    expect(whiteOnLight.backgroundColor).toBe("#ffffff");
    expect(whiteOnLight.borderColor).not.toBeNull();
    expect(contrastRatio("#ffffff", whiteOnLight.borderColor!)).toBeGreaterThanOrEqual(3);

    const blackOnDark = resolveCustomLabelDotColors("#000000", "dark", "#141716");
    expect(blackOnDark.backgroundColor).toBe("#000000");
    expect(blackOnDark.borderColor).not.toBeNull();
    expect(contrastRatio("#141716", blackOnDark.borderColor!)).toBeGreaterThanOrEqual(3);

    const midOnLight = resolveCustomLabelDotColors("#2563eb", "light", "#ffffff");
    expect(midOnLight).toEqual({ backgroundColor: "#2563eb", borderColor: null });

    const brightOnDark = resolveCustomLabelDotColors("#38bdf8", "dark", "#141716");
    expect(brightOnDark).toEqual({ backgroundColor: "#38bdf8", borderColor: null });
  });
});
