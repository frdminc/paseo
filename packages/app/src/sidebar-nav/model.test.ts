import { describe, expect, it } from "vitest";
import type { PluginSidebarGroup } from "@/plugins/sidebar-groups";
import {
  applySharedSidebarNavOrder,
  isSidebarNavSectionKey,
  resolveSidebarNavItems,
  sidebarNavPreferencesEqual,
} from "./model";

function pluginGroup(pluginId: string, contributionId: string): PluginSidebarGroup {
  return {
    kind: "item",
    key: `${pluginId}:${contributionId}`,
    pluginId,
    contributionId,
    title: contributionId,
    targets: [],
  };
}

describe("applySharedSidebarNavOrder", () => {
  it("preserves per-device visibility flags while applying the shared header order", () => {
    const previous = [
      { key: "new-workspace", visible: true },
      { key: "history", visible: false },
      { key: "search", visible: true },
      { key: "schedules", visible: true },
    ];
    const next = applySharedSidebarNavOrder({
      section: "header",
      pluginGroups: [],
      previous,
      order: ["new-workspace", "schedules", "history", "search"],
    });
    expect(next).toEqual([
      { key: "new-workspace", visible: true },
      { key: "schedules", visible: true },
      { key: "history", visible: false },
      { key: "search", visible: true },
    ]);
  });

  it("retains remote unloaded plugin items in their shared slot and keeps local-only plugins in place", () => {
    const previous = [
      { key: "new-workspace", visible: true },
      { key: "plugin:local-only:panel", visible: false },
      { key: "history", visible: true },
      { key: "search", visible: true },
      { key: "schedules", visible: true },
    ];
    const sharedOrder = [
      "new-workspace",
      "schedules",
      "plugin:pr-radar:inbox",
      "history",
      "search",
    ];
    const next = applySharedSidebarNavOrder({
      section: "header",
      pluginGroups: [],
      previous,
      order: sharedOrder,
    });
    expect(next).toEqual([
      { key: "new-workspace", visible: true },
      { key: "plugin:local-only:panel", visible: false },
      { key: "schedules", visible: true },
      { key: "plugin:pr-radar:inbox", visible: true },
      { key: "history", visible: true },
      { key: "search", visible: true },
    ]);

    // When plugin:pr-radar:inbox later loads, it resolves in the synced slot between schedules and history.
    const resolved = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [pluginGroup("pr-radar", "inbox")],
      preferences: next,
    });
    expect(resolved.map((item) => item.key)).toEqual([
      "new-workspace",
      "schedules",
      "plugin:pr-radar:inbox",
      "history",
      "search",
    ]);
  });

  it("validates section-scoped keys and ignores empty or cross-section entries", () => {
    expect(isSidebarNavSectionKey("header", "schedules")).toBe(true);
    expect(isSidebarNavSectionKey("header", "usage")).toBe(false);
    expect(isSidebarNavSectionKey("footer", "usage")).toBe(true);
    expect(isSidebarNavSectionKey("footer", "history")).toBe(false);
    expect(isSidebarNavSectionKey("header", "plugin:pr-radar:inbox")).toBe(true);
    expect(isSidebarNavSectionKey("header", "not-a-valid-key")).toBe(false);

    const previous = [
      { key: "new-workspace", visible: true },
      { key: "history", visible: true },
      { key: "search", visible: true },
      { key: "schedules", visible: true },
    ];
    expect(
      sidebarNavPreferencesEqual(
        applySharedSidebarNavOrder({
          section: "header",
          pluginGroups: [],
          previous,
          order: ["usage", "invalid"],
        }),
        previous,
      ),
    ).toBe(true);
    expect(
      sidebarNavPreferencesEqual(
        applySharedSidebarNavOrder({
          section: "header",
          pluginGroups: [],
          previous,
          order: ["new-workspace", "history", "search", "schedules"],
        }),
        previous,
      ),
    ).toBe(true);
  });
});
