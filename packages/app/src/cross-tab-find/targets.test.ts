import { afterEach, describe, expect, it, vi } from "vitest";
import * as hostRuntime from "@/runtime/host-runtime";
import { useSessionStore, type Agent, type WorkspaceDescriptor } from "@/stores/session-store";
import {
  useWorkspaceLayoutStore,
  type SheetTab,
  type WorkspaceLayout,
} from "@/stores/workspace-layout-store";
import {
  collectLiveCrossTabTargets,
  resolveActiveAgentTabTarget,
  resolveCrossTabTargets,
} from "./targets";

function makeLayout(
  focusedPaneId: string,
  panes: Array<{
    id: string;
    focusedTabId: string | null;
    tabs: Array<{ tabId: string; agentId?: string; kind?: "agent" | "files" }>;
  }>,
): WorkspaceLayout {
  return {
    focusedPaneId,
    root: {
      kind: "group",
      group: {
        id: "g-1",
        direction: "horizontal",
        sizes: panes.map(() => 1 / panes.length),
        children: panes.map((pane) => ({
          kind: "pane",
          pane: {
            id: pane.id,
            focusedTabId: pane.focusedTabId,
            tabIds: pane.tabs.map((t) => t.tabId),
            tabs: pane.tabs.map((t) => ({
              tabId: t.tabId,
              createdAt: 0,
              target:
                t.kind === "files"
                  ? { kind: "files" }
                  : { kind: "agent", agentId: t.agentId ?? t.tabId },
            })),
          } as unknown as WorkspaceLayout["root"] extends { kind: "pane"; pane: infer P }
            ? P
            : never,
        })),
      },
    },
  };
}

function makeAgent(id: string, title: string): Agent {
  return { id, title } as unknown as Agent;
}

function makeWorkspace(id: string, name: string): WorkspaceDescriptor {
  return { id, name } as unknown as WorkspaceDescriptor;
}

describe("resolveCrossTabTargets", () => {
  it("scopes to current workspace agent tabs and puts the focused tab first", () => {
    const layoutByWorkspace = {
      "srv-1:ws-a": makeLayout("p1", [
        {
          id: "p1",
          focusedTabId: "t2",
          tabs: [
            { tabId: "t1", agentId: "a1" },
            { tabId: "t-files", kind: "files" },
            { tabId: "t2", agentId: "a2" },
          ],
        },
      ]),
      "srv-2:ws-b": makeLayout("p2", [
        { id: "p2", focusedTabId: "t3", tabs: [{ tabId: "t3", agentId: "a3" }] },
      ]),
    };

    const result = resolveCrossTabTargets({
      scope: "workspace",
      currentSelection: { serverId: "srv-1", workspaceId: "ws-a" },
      layoutByWorkspace,
      sheetsByWorkspace: {},
      sessions: {
        "srv-1": {
          workspaces: new Map([["ws-a", makeWorkspace("ws-a", "Alpha")]]),
          agents: new Map([
            ["a1", makeAgent("a1", "First Agent")],
            ["a2", makeAgent("a2", "Focused Agent")],
          ]),
        },
        "srv-2": {
          workspaces: new Map([["ws-b", makeWorkspace("ws-b", "Beta")]]),
          agents: new Map([["a3", makeAgent("a3", "Other Host Agent")]]),
        },
      },
      hostLabels: { "srv-1": "Mac", "srv-2": "VPS" },
      isServerConnected: () => true,
      isServerSupported: () => true,
    });

    expect(result.disconnectedTabCount).toBe(0);
    expect(result.unsupportedTabCount).toBe(0);
    expect(result.targets.map((t) => ({ agentId: t.agentId, current: t.isCurrentTab }))).toEqual([
      { agentId: "a2", current: true },
      { agentId: "a1", current: false },
    ]);
  });

  it("collects all open agent tabs across connected hosts, counts disconnected tabs, and deduplicates", () => {
    const layoutByWorkspace = {
      "srv-1:ws-a": makeLayout("p1", [
        { id: "p1", focusedTabId: "t1", tabs: [{ tabId: "t1", agentId: "a1" }] },
      ]),
      "srv-2:ws-b": makeLayout("p2", [
        { id: "p2", focusedTabId: "t2", tabs: [{ tabId: "t2", agentId: "a2" }] },
      ]),
      "srv-offline:ws-c": makeLayout("p3", [
        {
          id: "p3",
          focusedTabId: "t3",
          tabs: [
            { tabId: "t3", agentId: "a3" },
            { tabId: "t4", agentId: "a4" },
          ],
        },
      ]),
    };
    const sheetsByWorkspace: Record<string, readonly SheetTab[]> = {
      "srv-1:ws-a": [
        {
          tab: { tabId: "sheet-1", createdAt: 1, target: { kind: "agent", agentId: "a1" } },
          policy: {} as SheetTab["policy"],
          parentTabId: null,
        },
        {
          tab: { tabId: "sheet-2", createdAt: 2, target: { kind: "agent", agentId: "a5" } },
          policy: {} as SheetTab["policy"],
          parentTabId: null,
        },
      ],
    };

    const result = resolveCrossTabTargets({
      scope: "all",
      currentSelection: { serverId: "srv-1", workspaceId: "ws-a" },
      layoutByWorkspace,
      sheetsByWorkspace,
      sessions: {
        "srv-1": {
          workspaces: new Map([["ws-a", makeWorkspace("ws-a", "Alpha")]]),
          agents: new Map([
            ["a1", makeAgent("a1", "Active")],
            ["a5", makeAgent("a5", "Sheet Agent")],
          ]),
        },
        "srv-2": {
          workspaces: new Map([["ws-b", makeWorkspace("ws-b", "Beta")]]),
          agents: new Map([["a2", makeAgent("a2", "Remote Agent")]]),
        },
      },
      hostLabels: { "srv-1": "Mac", "srv-2": "VPS" },
      isServerConnected: (serverId) => serverId !== "srv-offline",
      isServerSupported: () => true,
    });

    expect(result.disconnectedTabCount).toBe(2);
    expect(result.unsupportedTabCount).toBe(0);
    expect(result.targets.map((t) => `${t.serverId}:${t.agentId}`)).toEqual([
      "srv-1:a5",
      "srv-1:a1",
      "srv-2:a2",
    ]);
    expect(result.targets[0]).toMatchObject({
      agentId: "a5",
      tabId: "sheet-2",
      isCurrentTab: true,
    });
    expect(result.targets[1]?.isCurrentTab).toBe(false);
    expect(result.targets[2]?.serverLabel).toBe("VPS");
  });

  it("excludes persisted tabs from archived or deleted workspaces and archived or deleted agents", () => {
    const layoutByWorkspace = {
      "srv-1:ws-active": makeLayout("p1", [
        {
          id: "p1",
          focusedTabId: "t1",
          tabs: [
            { tabId: "t1", agentId: "a-live" },
            { tabId: "t2", agentId: "a-archived" },
            { tabId: "t3", agentId: "a-deleted" },
          ],
        },
      ]),
      "srv-1:ws-archived": makeLayout("p2", [
        { id: "p2", focusedTabId: "t4", tabs: [{ tabId: "t4", agentId: "a-live" }] },
      ]),
      "srv-1:ws-archiving": makeLayout("p3", [
        { id: "p3", focusedTabId: "t5", tabs: [{ tabId: "t5", agentId: "a-archiving-ws" }] },
      ]),
      "srv-offline:ws-active-offline": makeLayout("p4", [
        {
          id: "p4",
          focusedTabId: "t6",
          tabs: [
            { tabId: "t6", agentId: "a-off-1" },
            { tabId: "t7", agentId: "a-off-1" },
          ],
        },
      ]),
      "srv-offline:ws-archived-offline": makeLayout("p5", [
        { id: "p5", focusedTabId: "t8", tabs: [{ tabId: "t8", agentId: "a-off-ghost" }] },
      ]),
    };

    const archivedAgent = {
      ...makeAgent("a-archived", "Archived Agent"),
      archivedAt: new Date("2026-12-01T00:00:00Z"),
    } as Agent;
    const archivingWorkspace = {
      ...makeWorkspace("ws-archiving", "Closing"),
      archivingAt: "2026-12-19T00:00:00Z",
    } as WorkspaceDescriptor;

    const result = resolveCrossTabTargets({
      scope: "all",
      currentSelection: { serverId: "srv-1", workspaceId: "ws-active" },
      layoutByWorkspace,
      sheetsByWorkspace: {},
      sessions: {
        "srv-1": {
          workspaces: new Map([
            ["ws-active", makeWorkspace("ws-active", "Active")],
            ["ws-archiving", archivingWorkspace],
          ]),
          agents: new Map([
            ["a-live", makeAgent("a-live", "Live")],
            ["a-archived", archivedAgent],
            ["a-archiving-ws", makeAgent("a-archiving-ws", "In Archiving")],
          ]),
        },
        "srv-offline": {
          workspaces: new Map([
            ["ws-active-offline", makeWorkspace("ws-active-offline", "Offline Active")],
          ]),
          agents: new Map([["a-off-1", makeAgent("a-off-1", "Offline Live")]]),
        },
      },
      hostLabels: { "srv-1": "Mac", "srv-offline": "Laptop" },
      isServerConnected: (serverId) => serverId !== "srv-offline",
      isServerSupported: () => true,
    });

    expect(result.targets.map((t) => `${t.serverId}:${t.agentId}`)).toEqual(["srv-1:a-live"]);
    expect(result.disconnectedTabCount).toBe(1);
    expect(result.unsupportedTabCount).toBe(0);
  });

  it("excludes connected hosts lacking crossTabTimelineSearch and counts only live tabs", () => {
    const layoutByWorkspace = {
      "srv-new:ws-a": makeLayout("p1", [
        { id: "p1", focusedTabId: "t1", tabs: [{ tabId: "t1", agentId: "a-new" }] },
      ]),
      "srv-old:ws-b": makeLayout("p2", [
        {
          id: "p2",
          focusedTabId: "t2",
          tabs: [
            { tabId: "t2", agentId: "a-old-live" },
            { tabId: "t3", agentId: "a-old-archived" },
            { tabId: "t4", agentId: "a-old-deleted" },
          ],
        },
      ]),
    };
    const archivedAgent = {
      ...makeAgent("a-old-archived", "Old Archived"),
      archivedAt: new Date("2026-12-01T00:00:00Z"),
    } as Agent;
    const result = resolveCrossTabTargets({
      scope: "all",
      currentSelection: { serverId: "srv-new", workspaceId: "ws-a" },
      layoutByWorkspace,
      sheetsByWorkspace: {},
      sessions: {
        "srv-new": {
          workspaces: new Map([["ws-a", makeWorkspace("ws-a", "Alpha")]]),
          agents: new Map([["a-new", makeAgent("a-new", "New Agent")]]),
        },
        "srv-old": {
          workspaces: new Map([["ws-b", makeWorkspace("ws-b", "Beta")]]),
          agents: new Map([
            ["a-old-live", makeAgent("a-old-live", "Old Live")],
            ["a-old-archived", archivedAgent],
          ]),
        },
      },
      hostLabels: { "srv-new": "Mac", "srv-old": "Legacy" },
      isServerConnected: () => true,
      isServerSupported: (serverId) => serverId !== "srv-old",
    });

    expect(result.targets.map((t) => `${t.serverId}:${t.agentId}`)).toEqual(["srv-new:a-new"]);
    expect(result.disconnectedTabCount).toBe(0);
    expect(result.unsupportedTabCount).toBe(1);
  });

  it("returns empty targets for workspace scope when no workspace is focused", () => {
    const result = resolveCrossTabTargets({
      scope: "workspace",
      currentSelection: null,
      layoutByWorkspace: {
        "srv-1:ws-a": makeLayout("p1", [
          { id: "p1", focusedTabId: "t1", tabs: [{ tabId: "t1", agentId: "a1" }] },
        ]),
      },
      sheetsByWorkspace: {},
      sessions: {},
      hostLabels: {},
      isServerConnected: () => true,
      isServerSupported: () => true,
    });
    expect(result).toEqual({ targets: [], disconnectedTabCount: 0, unsupportedTabCount: 0 });
  });

  it("resolves the focused active agent tab target", () => {
    const active = resolveActiveAgentTabTarget({
      currentSelection: { serverId: "srv-1", workspaceId: "ws-a" },
      layoutByWorkspace: {
        "srv-1:ws-a": makeLayout("p1", [
          { id: "p1", focusedTabId: "t1", tabs: [{ tabId: "t1", agentId: "a1" }] },
        ]),
      },
      sheetsByWorkspace: {},
      sessions: {
        "srv-1": {
          workspaces: new Map([["ws-a", makeWorkspace("ws-a", "Alpha")]]),
          agents: new Map([["a1", makeAgent("a1", "Lead")]]),
        },
      },
      hostLabels: { "srv-1": "Mac" },
      isServerConnected: () => true,
      isServerSupported: () => true,
    });
    expect(active).toMatchObject({
      serverId: "srv-1",
      agentId: "a1",
      agentTitle: "Lead",
      isCurrentTab: true,
    });
  });

  it("honors the topmost compact SheetTab over covered panes and returns null when a non-agent sheet covers the workspace", () => {
    const baseInput = {
      currentSelection: { serverId: "srv-1", workspaceId: "ws-a" },
      layoutByWorkspace: {
        "srv-1:ws-a": makeLayout("p1", [
          { id: "p1", focusedTabId: "t-files", tabs: [{ tabId: "t-files", kind: "files" }] },
        ]),
      },
      sessions: {
        "srv-1": {
          workspaces: new Map([["ws-a", makeWorkspace("ws-a", "Alpha")]]),
          agents: new Map([
            ["a1", makeAgent("a1", "Pane Agent")],
            ["a-sheet", makeAgent("a-sheet", "Sheet Subagent")],
          ]),
        },
      },
      hostLabels: { "srv-1": "Mac" },
      isServerConnected: () => true,
      isServerSupported: () => true,
    };

    const withAgentSheet = resolveActiveAgentTabTarget({
      ...baseInput,
      sheetsByWorkspace: {
        "srv-1:ws-a": [
          {
            tab: {
              tabId: "sheet-agent",
              createdAt: 1,
              target: { kind: "agent", agentId: "a-sheet" },
            },
            policy: {} as SheetTab["policy"],
            parentTabId: null,
          },
        ],
      },
    });
    expect(withAgentSheet).toMatchObject({
      agentId: "a-sheet",
      tabId: "sheet-agent",
      isCurrentTab: true,
    });

    const withCoveringFileSheet = resolveActiveAgentTabTarget({
      ...baseInput,
      layoutByWorkspace: {
        "srv-1:ws-a": makeLayout("p1", [
          { id: "p1", focusedTabId: "t1", tabs: [{ tabId: "t1", agentId: "a1" }] },
        ]),
      },
      sheetsByWorkspace: {
        "srv-1:ws-a": [
          {
            tab: {
              tabId: "sheet-file",
              createdAt: 2,
              target: { kind: "file", path: "README.md" },
            },
            policy: {} as SheetTab["policy"],
            parentTabId: null,
          },
        ],
      },
    });
    expect(withCoveringFileSheet).toBeNull();
  });
});

describe("collectLiveCrossTabTargets", () => {
  afterEach(() => {
    useSessionStore.getState().clearSession("srv-offline-with-client");
    useWorkspaceLayoutStore.setState({ layoutByWorkspace: {}, sheetsByWorkspace: {} });
    vi.restoreAllMocks();
  });

  it("treats an offline host snapshot that retains its SDK client as disconnected", () => {
    const serverId = "srv-offline-with-client";
    useSessionStore.getState().initializeSession(serverId, null);
    useSessionStore.setState((prev) => ({
      ...prev,
      sessions: {
        ...prev.sessions,
        [serverId]: {
          ...prev.sessions[serverId]!,
          workspaces: new Map([["ws-off", makeWorkspace("ws-off", "Offline WS")]]),
          agents: new Map([["a-off", makeAgent("a-off", "Offline Agent")]]),
          serverInfo: {
            serverId,
            hostname: null,
            version: "0.21.1",
            features: { crossTabTimelineSearch: true },
          },
        },
      },
    }));
    useWorkspaceLayoutStore.setState({
      layoutByWorkspace: {
        [`${serverId}:ws-off`]: makeLayout("p1", [
          { id: "p1", focusedTabId: "t1", tabs: [{ tabId: "t1", agentId: "a-off" }] },
        ]),
      },
      sheetsByWorkspace: {},
    });
    const fakeClient = { getLastServerInfoMessage: () => null };
    vi.spyOn(hostRuntime, "getHostRuntimeStore").mockReturnValue({
      getHosts: () => [{ serverId, label: "Offline Host" }],
      getClient: (id: string) => (id === serverId ? fakeClient : null),
      getSnapshot: (id: string) =>
        id === serverId ? { serverId, connectionStatus: "offline", client: fakeClient } : null,
    } as unknown as ReturnType<typeof hostRuntime.getHostRuntimeStore>);

    const result = collectLiveCrossTabTargets("all");
    expect(result.targets).toEqual([]);
    expect(result.disconnectedTabCount).toBe(1);
    expect(result.unsupportedTabCount).toBe(0);
  });
});
