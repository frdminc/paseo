import { describe, expect, it } from "vitest";
import type { PluginSidebarGroup } from "@/plugins/sidebar-groups";
import {
  applySharedSidebarNavOrder,
  builtinSidebarNavShortcutAction,
  isSidebarNavSectionKey,
  moveSidebarNavItem,
  pluginSidebarNavKey,
  resolveSidebarNavItems,
  setSidebarNavItemVisible,
  sidebarNavPreferencesEqual,
  type SidebarNavItem,
  type SidebarNavPreference,
} from "./model";

function group(pluginId: string, contributionId: string): PluginSidebarGroup {
  return {
    kind: "item",
    key: `${pluginId}/sidebar/${contributionId}`,
    pluginId,
    contributionId,
    title: contributionId,
    targets: [],
  };
}

const kanban = group("kanban", "board");
const notes = group("notes", "inbox");
const kanbanKey = pluginSidebarNavKey(kanban);
const notesKey = pluginSidebarNavKey(notes);

function summarize(items: readonly SidebarNavItem[]): SidebarNavPreference[] {
  return items.map(({ key, visible }) => ({ key, visible }));
}

describe("resolveSidebarNavItems", () => {
  it("yields builtins then plugins, all visible, when nothing is stored", () => {
    const items = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [kanban, notes],
      preferences: [],
    });

    expect(summarize(items)).toEqual([
      { key: "new-workspace", visible: true },
      { key: "search", visible: true },
      { key: "schedules", visible: true },
      { key: kanbanKey, visible: true },
      { key: notesKey, visible: true },
    ]);
    expect(items[3]).toEqual({ kind: "plugin", key: kanbanKey, group: kanban, visible: true });
    expect(items[0]).toEqual({
      kind: "builtin",
      key: "new-workspace",
      id: "new-workspace",
      visible: true,
    });
  });

  it("keeps the stored order and appends newly available items as visible", () => {
    const items = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [notes, kanban],
      preferences: [
        { key: kanbanKey, visible: false },
        { key: "schedules", visible: true },
        { key: "new-workspace", visible: false },
      ],
    });

    expect(summarize(items)).toEqual([
      { key: kanbanKey, visible: false },
      { key: "schedules", visible: true },
      { key: "new-workspace", visible: false },
      { key: "search", visible: true },
      { key: notesKey, visible: true },
    ]);
  });

  it("skips keys that are unknown, retired, or not currently available", () => {
    const items = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [],
      preferences: [
        { key: notesKey, visible: false },
        { key: "bogus", visible: true },
        { key: "history", visible: false },
        { key: "schedules", visible: true },
      ],
    });

    expect(items.map((item) => item.key)).toEqual(["schedules", "new-workspace", "search"]);
  });

  it("lets the first of duplicate keys win", () => {
    const items = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [],
      preferences: [
        { key: "schedules", visible: false },
        { key: "schedules", visible: true },
      ],
    });

    expect(summarize(items)).toEqual([
      { key: "schedules", visible: false },
      { key: "new-workspace", visible: true },
      { key: "search", visible: true },
    ]);
  });
});

describe("resolveSidebarNavItems for the Usage item", () => {
  it("shows the Usage item by default and honors an explicit off choice", () => {
    const resolve = (preferences: SidebarNavPreference[]) =>
      summarize(resolveSidebarNavItems({ section: "footer", pluginGroups: [], preferences }));

    expect(resolve([])).toEqual([{ key: "usage", visible: true }]);
    expect(resolve([{ key: "usage", visible: false }])).toEqual([{ key: "usage", visible: false }]);
  });
});

describe("setSidebarNavItemVisible", () => {
  it("toggles one item and writes the full resolved order", () => {
    const items = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [kanban],
      preferences: [],
    });

    const next = setSidebarNavItemVisible({ items, key: "search", visible: false, previous: [] });

    expect(next).toEqual([
      { key: "new-workspace", visible: true },
      { key: "search", visible: false },
      { key: "schedules", visible: true },
      { key: kanbanKey, visible: true },
    ]);
  });

  it("carries preferences for unavailable plugins through an unrelated edit", () => {
    const previous: SidebarNavPreference[] = [
      { key: notesKey, visible: false },
      { key: "schedules", visible: true },
    ];
    const items = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [],
      preferences: previous,
    });

    const next = setSidebarNavItemVisible({ items, key: "schedules", visible: false, previous });

    expect(next).toEqual([
      { key: notesKey, visible: false },
      { key: "schedules", visible: false },
      { key: "new-workspace", visible: true },
      { key: "search", visible: true },
    ]);
  });

  it("keeps an unavailable plugin in its configured position", () => {
    const previous: SidebarNavPreference[] = [
      { key: "new-workspace", visible: true },
      { key: notesKey, visible: false },
      { key: "search", visible: true },
      { key: "schedules", visible: true },
    ];
    const items = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [],
      preferences: previous,
    });

    const next = setSidebarNavItemVisible({ items, key: "search", visible: false, previous });

    expect(next).toEqual([
      { key: "new-workspace", visible: true },
      { key: notesKey, visible: false },
      { key: "search", visible: false },
      { key: "schedules", visible: true },
    ]);
    expect(
      summarize(
        resolveSidebarNavItems({
          section: "header",
          pluginGroups: [notes],
          preferences: next,
        }),
      ),
    ).toEqual(next);
  });

  it("returns the normalized list unchanged for an unknown key", () => {
    const items = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [],
      preferences: [],
    });

    const next = setSidebarNavItemVisible({ items, key: "bogus", visible: false, previous: [] });

    expect(next).toEqual(summarize(items));
  });
});

describe("moveSidebarNavItem", () => {
  const items = resolveSidebarNavItems({
    section: "header",
    pluginGroups: [kanban],
    preferences: [],
  });
  const among = items.map((item) => item.key);

  it("moves an item up", () => {
    const next = moveSidebarNavItem({ items, among, key: "search", direction: "up", previous: [] });

    expect(next.map((preference) => preference.key)).toEqual([
      "search",
      "new-workspace",
      "schedules",
      kanbanKey,
    ]);
  });

  it("moves an item down", () => {
    const next = moveSidebarNavItem({
      items,
      among,
      key: "schedules",
      direction: "down",
      previous: [],
    });

    expect(next.map((preference) => preference.key)).toEqual([
      "new-workspace",
      "search",
      kanbanKey,
      "schedules",
    ]);
  });

  it("leaves the order alone at the boundaries", () => {
    const first = moveSidebarNavItem({
      items,
      among,
      key: "new-workspace",
      direction: "up",
      previous: [],
    });
    const last = moveSidebarNavItem({
      items,
      among,
      key: kanbanKey,
      direction: "down",
      previous: [],
    });

    expect(first).toEqual(summarize(items));
    expect(last).toEqual(summarize(items));
  });

  it("returns the normalized list unchanged for an unknown key", () => {
    const next = moveSidebarNavItem({
      items,
      among,
      key: "bogus",
      direction: "down",
      previous: [],
    });

    expect(next).toEqual(summarize(items));
  });

  it("swaps with the neighbour among the given keys and leaves the rest in place", () => {
    const withNotes = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [kanban, notes],
      preferences: [
        { key: "new-workspace", visible: true },
        { key: kanbanKey, visible: true },
        { key: "search", visible: true },
        { key: notesKey, visible: true },
        { key: "schedules", visible: true },
      ],
    });

    const next = moveSidebarNavItem({
      items: withNotes,
      among: [kanbanKey, notesKey],
      key: notesKey,
      direction: "up",
      previous: [],
    });

    expect(next.map((preference) => preference.key)).toEqual([
      "new-workspace",
      notesKey,
      "search",
      kanbanKey,
      "schedules",
    ]);
  });

  it("drops duplicate carried-over keys", () => {
    const previous: SidebarNavPreference[] = [
      { key: notesKey, visible: false },
      { key: notesKey, visible: true },
    ];

    const next = moveSidebarNavItem({ items, among, key: "schedules", direction: "up", previous });

    expect(next.filter((preference) => preference.key === notesKey)).toEqual([
      { key: notesKey, visible: false },
    ]);
  });
});

describe("builtinSidebarNavShortcutAction", () => {
  it("maps only the builtins that have a keyboard shortcut", () => {
    expect(builtinSidebarNavShortcutAction("new-workspace")).toBe("paseo/workspace.new");
    expect(builtinSidebarNavShortcutAction("search")).toBe("paseo/command-center.toggle");
    expect(builtinSidebarNavShortcutAction("schedules")).toBeNull();
  });
});

describe("footer section", () => {
  const sync = group("sync", "status");
  const syncKey = pluginSidebarNavKey(sync);

  it("resolves the Usage item first, then plugin rows", () => {
    const items = resolveSidebarNavItems({
      section: "footer",
      pluginGroups: [sync],
      preferences: [],
    });

    expect(summarize(items)).toEqual([
      { key: "usage", visible: true },
      { key: syncKey, visible: true },
    ]);
  });

  it("ignores header built-ins stored in footer preferences", () => {
    const items = resolveSidebarNavItems({
      section: "footer",
      pluginGroups: [],
      preferences: [{ key: "schedules", visible: false }],
    });

    expect(summarize(items)).toEqual([{ key: "usage", visible: true }]);
  });

  it("ignores the footer icon buttons, which are fixed and not items", () => {
    const items = resolveSidebarNavItems({
      section: "footer",
      pluginGroups: [sync],
      preferences: [
        { key: "add-project", visible: false },
        { key: "hosts", visible: false },
        { key: "import", visible: false },
        { key: "help", visible: false },
        { key: syncKey, visible: true },
        { key: "usage", visible: false },
      ],
    });

    expect(summarize(items)).toEqual([
      { key: syncKey, visible: true },
      { key: "usage", visible: false },
    ]);
  });

  it("moves and shows footer rows while keeping an unavailable plugin's entry", () => {
    const notesPreference = { key: notesKey, visible: false };
    const previous: SidebarNavPreference[] = [notesPreference];
    const items = resolveSidebarNavItems({
      section: "footer",
      pluginGroups: [sync],
      preferences: previous,
    });

    const moved = moveSidebarNavItem({
      items,
      among: items.map((item) => item.key),
      key: syncKey,
      direction: "up",
      previous,
    });
    const shown = setSidebarNavItemVisible({
      items: resolveSidebarNavItems({
        section: "footer",
        pluginGroups: [sync],
        preferences: moved,
      }),
      key: "usage",
      visible: true,
      previous: moved,
    });

    expect(shown).toEqual([
      notesPreference,
      { key: syncKey, visible: true },
      { key: "usage", visible: true },
    ]);
  });
});

describe("applySharedSidebarNavOrder", () => {
  it("applies shared order while preserving per-device visibility", () => {
    const previous: SidebarNavPreference[] = [
      { key: "new-workspace", visible: true },
      { key: "search", visible: false },
      { key: "schedules", visible: true },
    ];
    const next = applySharedSidebarNavOrder({
      section: "header",
      pluginGroups: [],
      previous,
      order: ["new-workspace", "schedules", "search"],
    });
    expect(next).toEqual([
      { key: "new-workspace", visible: true },
      { key: "schedules", visible: true },
      { key: "search", visible: false },
    ]);
  });

  it("retains remote unloaded plugin items in their shared slot and keeps local-only plugins in place", () => {
    const previous: SidebarNavPreference[] = [
      { key: "new-workspace", visible: true },
      { key: "plugin:local-only:panel", visible: false },
      { key: "search", visible: true },
      { key: "schedules", visible: true },
    ];
    const sharedOrder = ["new-workspace", "schedules", "plugin:pr-radar:inbox", "search"];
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
      { key: "search", visible: true },
    ]);

    const resolved = resolveSidebarNavItems({
      section: "header",
      pluginGroups: [group("pr-radar", "inbox")],
      preferences: next,
    });
    expect(resolved.map((item) => item.key)).toEqual([
      "new-workspace",
      "schedules",
      "plugin:pr-radar:inbox",
      "search",
    ]);
  });

  it("validates section-scoped keys and ignores empty or cross-section entries", () => {
    expect(isSidebarNavSectionKey("header", "schedules")).toBe(true);
    expect(isSidebarNavSectionKey("header", "history")).toBe(false);
    expect(isSidebarNavSectionKey("header", "usage")).toBe(false);
    expect(isSidebarNavSectionKey("footer", "usage")).toBe(true);
    expect(isSidebarNavSectionKey("footer", "schedules")).toBe(false);
    expect(isSidebarNavSectionKey("header", "plugin:pr-radar:inbox")).toBe(true);
    expect(isSidebarNavSectionKey("header", "not-a-valid-key")).toBe(false);

    const previous: SidebarNavPreference[] = [
      { key: "new-workspace", visible: true },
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
  });
});
