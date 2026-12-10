import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { en } from "@/i18n/resources/en";
import { getKeyboardShortcutSearchText } from "@/core-actions";
import {
  buildSettingsSearchIndex,
  getMatchingTranslationKeys,
  getSettingsDetailViewKey,
  getSettingsSearchText,
  getSettingsSearchTextIndex,
} from "@/screens/settings/settings-search-index";
import { SETTINGS_CONTENT_TRANSLATION_KEYS } from "@/screens/settings/settings-search-source.generated";
import type { SettingsSearchSectionSource } from "@/screens/settings/settings-search-index";

const SETTINGS_SEARCH_INDEX = buildSettingsSearchIndex([
  {
    id: "usage",
    labelKey: "settings.hostSections.usage",
    searchGroups: [{ translationPrefixes: ["providerUsage"] }],
  },
  {
    id: "shortcuts",
    labelKey: "settings.sections.shortcuts",
    searchGroups: [
      {
        translationPrefixes: [],
        getSearchText: getKeyboardShortcutSearchText,
      },
    ],
  },
  {
    id: "tools",
    labelKey: "settings.hostSections.tools",
    searchGroups: [
      {
        translationPrefixes: [
          "settings.host.tools",
          "settings.host.orchestration.systemPrompt",
          "settings.host.orchestration.enableTools",
        ],
      },
      {
        id: "agents.skills",
        titleKey: "settings.host.skills.sectionTitle",
        translationPrefixes: ["settings.host.skills"],
      },
      {
        id: "agents.profiles",
        titleKey: "settings.host.agentProfiles.sectionTitle",
        translationPrefixes: ["settings.host.agentProfiles"],
      },
    ],
  },
  {
    id: "terminals",
    labelKey: "settings.hostSections.terminals",
    searchGroups: [
      {
        id: "terminals.agents",
        translationPrefixes: [],
        getSearchText: () => "Terminal agents",
      },
    ],
  },
  {
    id: "workspaces",
    labelKey: "settings.hostSections.workspaces",
    searchGroups: [{ translationPrefixes: ["settings.metadataGeneration"] }],
  },
  {
    id: "notifications",
    labelKey: "settings.sections.notifications",
    searchGroups: [{ translationPrefixes: ["settings.notifications"] }],
  },
  {
    id: "general",
    labelKey: "settings.sections.general",
    searchGroups: [
      {
        translationPrefixes: [
          "settings.general.language",
          "settings.general.pluginExecutionBypass",
          "settings.general.externalAppLinks",
        ],
      },
      {
        id: "general.open-location",
        titleKey: "settings.layout.openInSidePane.title",
        translationPrefixes: ["settings.layout.openInSidePane"],
      },
    ],
  },
  {
    id: "daemon",
    labelKey: "settings.hostSections.daemon",
    searchGroups: [
      {
        id: "host.danger",
        titleKey: "settings.host.daemon.dangerZone",
        translationPrefixes: ["settings.host.daemon.restart.title"],
      },
    ],
  },
] satisfies readonly SettingsSearchSectionSource[]);

function translate(key: string): string {
  const value = key.split(".").reduce<unknown>((current, part) => {
    if (!current || typeof current !== "object") return undefined;
    return (current as Record<string, unknown>)[part];
  }, en);
  return typeof value === "string" ? value : key;
}

function searchText(id: string): string {
  const entry = SETTINGS_SEARCH_INDEX.find((candidate) => candidate.id === id);
  if (!entry) throw new Error(`Unknown settings search entry: ${id}`);
  return getSettingsSearchText(entry, translate);
}

describe("settings search index", () => {
  it("includes every translated leaf in a group's declared subtrees", () => {
    const usageText = searchText("usage");

    expect(usageText).toContain(en.providerUsage.title);
    expect(usageText).toContain(en.providerUsage.checkUsage);
    expect(usageText).toContain(en.providerUsage.displayAs);
    expect(searchText("shortcuts")).toContain(en.settings.shortcuts.help.openProject);
    expect(searchText("shortcuts")).not.toContain(en.settings.shortcuts.help.sendMessage);
    expect(searchText("tools")).toContain(en.settings.host.tools.groups.browser.title);
    expect(searchText("tools")).toContain(en.settings.host.orchestration.enableTools.title);
    expect(searchText("tools")).not.toContain(en.settings.host.agents.resumeOnStartup.info);
    expect(searchText("agents.skills")).toContain(en.settings.host.skills.title);
    expect(searchText("agents.profiles")).toContain(en.settings.host.agentProfiles.sectionTitle);
    expect(searchText("terminals.agents")).toContain("Terminal agents");
    expect(searchText("workspaces")).toContain(en.settings.metadataGeneration.title);
    expect(searchText("workspaces")).not.toContain(
      en.settings.project.metadata.pullRequestPlaceholder,
    );
    expect(searchText("general")).toContain(en.settings.general.pluginExecutionBypass.label);
    expect(searchText("general")).toContain(en.settings.general.externalAppLinks.label);
  });

  it("keeps split groups independent", () => {
    expect(searchText("notifications")).toContain(en.settings.notifications.playSound);
    expect(searchText("general")).not.toContain(en.settings.general.sendShortcut.label);
    expect(searchText("general.open-location")).not.toContain(
      en.settings.general.sendShortcut.label,
    );
    expect(searchText("host.danger")).toContain(en.settings.host.daemon.restart.title);
    expect(searchText("host.danger")).not.toContain(
      en.settings.host.daemon.restart.requestFailedMessage,
    );
  });

  it("caches translated search text per index and locale", () => {
    const first = getSettingsSearchTextIndex(SETTINGS_SEARCH_INDEX, "en", translate);
    const second = getSettingsSearchTextIndex(SETTINGS_SEARCH_INDEX, "en", translate);
    const otherLocale = getSettingsSearchTextIndex(SETTINGS_SEARCH_INDEX, "da", translate);

    expect(second).toBe(first);
    expect(otherLocale).not.toBe(first);
  });

  it("identifies detail views distinctly so same-route target switches clear search", () => {
    expect(getSettingsDetailViewKey({ kind: "root" })).toBeNull();
    expect(getSettingsDetailViewKey({ kind: "section", section: "general" })).toBeNull();
    expect(getSettingsDetailViewKey({ kind: "host", serverId: "a", section: "tools" })).toBeNull();

    expect(getSettingsDetailViewKey({ kind: "clientHost", serverId: "a" })).not.toBe(
      getSettingsDetailViewKey({ kind: "clientHost", serverId: "b" }),
    );
    expect(
      getSettingsDetailViewKey({ kind: "provider", serverId: "a", providerId: "claude" }),
    ).not.toBe(getSettingsDetailViewKey({ kind: "provider", serverId: "a", providerId: "codex" }));
    expect(getSettingsDetailViewKey({ kind: "project", serverId: "a", projectId: "p1" })).not.toBe(
      getSettingsDetailViewKey({ kind: "project", serverId: "a", projectId: "p2" }),
    );
    expect(
      getSettingsDetailViewKey({ kind: "plugin", serverId: "a", pluginId: "plug", screenId: "s1" }),
    ).not.toBe(
      getSettingsDetailViewKey({ kind: "plugin", serverId: "a", pluginId: "plug", screenId: "s2" }),
    );
    expect(
      getSettingsDetailViewKey({ kind: "pluginListing", serverId: "a", listingId: "l1" }),
    ).not.toBe(getSettingsDetailViewKey({ kind: "pluginListing", serverId: "a", listingId: "l2" }));
  });

  it("declares only existing English keys and prefixes in settings-screen section lists", () => {
    const screenPath = path.resolve(import.meta.dirname, "../settings-screen.tsx");
    const source = ts.createSourceFile(
      screenPath,
      fs.readFileSync(screenPath, "utf8"),
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TSX,
    );

    const exactKeys: string[] = [];
    const prefixes: string[] = [];
    let pluginsSidebarOnly = false;

    function isPluginsSectionObject(node: ts.Node): boolean {
      if (!ts.isObjectLiteralExpression(node)) return false;
      return node.properties.some(
        (prop) =>
          ts.isPropertyAssignment(prop) &&
          ts.isIdentifier(prop.name) &&
          prop.name.text === "id" &&
          ts.isStringLiteral(prop.initializer) &&
          prop.initializer.text === "plugins",
      );
    }

    function visitSectionArray(node: ts.Node, inPluginsSection = false): void {
      const currentInPlugins = inPluginsSection || isPluginsSectionObject(node);
      if (ts.isPropertyAssignment(node) && ts.isIdentifier(node.name)) {
        const propName = node.name.text;
        if (
          (propName === "labelKey" || propName === "titleKey") &&
          ts.isStringLiteral(node.initializer)
        ) {
          exactKeys.push(node.initializer.text);
        } else if (
          propName === "translationPrefixes" &&
          ts.isArrayLiteralExpression(node.initializer)
        ) {
          for (const elem of node.initializer.elements) {
            if (ts.isStringLiteral(elem)) prefixes.push(elem.text);
          }
        } else if (
          currentInPlugins &&
          propName === "resultMode" &&
          ts.isStringLiteral(node.initializer) &&
          node.initializer.text === "sidebar-only"
        ) {
          pluginsSidebarOnly = true;
        }
      }
      ts.forEachChild(node, (child) => visitSectionArray(child, currentInPlugins));
    }

    source.forEachChild((stmt) => {
      if (!ts.isVariableStatement(stmt)) return;
      for (const decl of stmt.declarationList.declarations) {
        if (
          ts.isIdentifier(decl.name) &&
          (decl.name.text === "SIDEBAR_SECTION_ITEMS" || decl.name.text === "HOST_SECTION_ITEMS") &&
          decl.initializer
        ) {
          visitSectionArray(decl.initializer);
        }
      }
    });

    expect(exactKeys.length).toBeGreaterThan(10);
    expect(prefixes.length).toBeGreaterThan(10);
    expect(pluginsSidebarOnly).toBe(true);

    for (const key of exactKeys) {
      expect(getMatchingTranslationKeys(key), `exact key ${key}`).toContain(key);
    }
    for (const prefix of prefixes) {
      expect(getMatchingTranslationKeys(prefix).length, `prefix ${prefix}`).toBeGreaterThan(0);
    }
    for (const [section, keys] of Object.entries(SETTINGS_CONTENT_TRANSLATION_KEYS)) {
      for (const key of keys) {
        expect(
          getMatchingTranslationKeys(key).length,
          `generated key ${section}:${key}`,
        ).toBeGreaterThan(0);
      }
    }
  });
});
