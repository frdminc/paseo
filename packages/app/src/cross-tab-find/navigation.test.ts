import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { NavigationContainerRefWithCurrent } from "expo-router/react-navigation";
import * as revealSidebar from "@/hooks/use-reveal-workspace-in-sidebar";
import { registerWorkspaceRouteNavigationRef } from "@/navigation/workspace-route-navigation";
import { useCrossTabFindStore } from "@/stores/cross-tab-find-store";
import * as workspaceNavigationStore from "@/stores/navigation-active-workspace-store";
import { useSessionStore, type Agent, type WorkspaceDescriptor } from "@/stores/session-store";
import { useWorkspaceLayoutStore } from "@/stores/workspace-layout-store";
import { openSelectedMatch } from "./navigation";
import type { CrossTabSearchTarget } from "./targets";

function makeNavigationRef(currentRoute?: {
  name: string;
  params?: { serverId?: string; workspaceId?: string };
}) {
  const navigation = {
    isReady: () => true,
    getRootState: () => ({}),
    getCurrentRoute: () => currentRoute,
    dispatch: vi.fn(),
    addListener: () => () => {},
  };
  return {
    ...navigation,
    current: navigation,
  } as unknown as NavigationContainerRefWithCurrent<ReactNavigation.RootParamList>;
}

function makeAgent(id: string, overrides: Partial<Agent> = {}): Agent {
  return {
    id,
    serverId: "srv-1",
    title: id,
    parentAgentId: null,
    createdAt: new Date(0),
    ...overrides,
  } as unknown as Agent;
}

describe("openSelectedMatch", () => {
  let unregisterNav: (() => void) | null = null;

  beforeEach(() => {
    useCrossTabFindStore.setState({
      open: false,
      scope: "workspace",
      query: "error needle",
      pendingJump: null,
    });
    useWorkspaceLayoutStore.setState({
      layoutMode: "split-panes",
      layoutByWorkspace: {},
      sheetsByWorkspace: {},
    });
    useSessionStore.getState().initializeSession("srv-1", null);
  });

  afterEach(() => {
    unregisterNav?.();
    unregisterNav = null;
    useSessionStore.getState().clearSession("srv-1");
    vi.restoreAllMocks();
  });

  it("uncovers a covered compact SheetTab so it becomes the top interactive sheet", () => {
    const workspaceKey = "srv-1:ws-a";
    unregisterNav = registerWorkspaceRouteNavigationRef(
      makeNavigationRef({
        name: "workspace/[workspaceId]/index",
        params: { serverId: "srv-1", workspaceId: "ws-a" },
      }),
    );

    const rootAgent = makeAgent("root-a", { workspaceId: "ws-a" });
    const subAgent1 = makeAgent("sub-1", { workspaceId: "ws-a", parentAgentId: "root-a" });
    const subAgent2 = makeAgent("sub-2", { workspaceId: "ws-a", parentAgentId: "root-a" });
    useSessionStore.setState((prev) => ({
      ...prev,
      sessions: {
        ...prev.sessions,
        "srv-1": {
          ...prev.sessions["srv-1"]!,
          workspaces: new Map([["ws-a", { id: "ws-a", name: "Alpha" } as WorkspaceDescriptor]]),
          agents: new Map([
            ["root-a", rootAgent],
            ["sub-1", subAgent1],
            ["sub-2", subAgent2],
          ]),
        },
      },
    }));

    const layoutStore = useWorkspaceLayoutStore.getState();
    layoutStore.setLayoutMode("compact");
    layoutStore.openTab({
      workspaceKey,
      target: { kind: "agent", agentId: "root-a" },
      intent: "reveal",
    });
    const sheet1TabId = layoutStore.openTab({
      workspaceKey,
      target: { kind: "agent", agentId: "sub-1" },
      intent: "reveal",
    })!;
    layoutStore.openTab({
      workspaceKey,
      target: { kind: "agent", agentId: "sub-2" },
      intent: "reveal",
    });

    expect(useWorkspaceLayoutStore.getState().sheetsByWorkspace[workspaceKey]).toHaveLength(2);
    expect(
      useWorkspaceLayoutStore.getState().sheetsByWorkspace[workspaceKey]?.at(-1)?.tab.target,
    ).toEqual({ kind: "agent", agentId: "sub-2" });

    const target: CrossTabSearchTarget = {
      key: "srv-1:sub-1",
      serverId: "srv-1",
      serverLabel: "Mac",
      workspaceId: "ws-a",
      workspaceKey,
      workspaceName: "Alpha",
      tabId: sheet1TabId,
      agentId: "sub-1",
      agentTitle: "Subagent 1",
      isCurrentWorkspace: true,
      isCurrentTab: false,
    };

    const opened = openSelectedMatch(target, {
      epoch: "epoch-1",
      seq: 19,
      role: "assistant",
      count: 1,
      snippet: "error needle",
    });

    expect(opened).toBe(true);
    const sheetsAfter = useWorkspaceLayoutStore.getState().sheetsByWorkspace[workspaceKey];
    expect(sheetsAfter).toHaveLength(1);
    expect(sheetsAfter?.at(-1)?.tab.tabId).toBe(sheet1TabId);
    expect(sheetsAfter?.at(-1)?.tab.target).toEqual({ kind: "agent", agentId: "sub-1" });
    expect(useCrossTabFindStore.getState().pendingJump).toMatchObject({
      serverId: "srv-1",
      agentId: "sub-1",
      workspaceKey,
      tabId: sheet1TabId,
      query: "error needle",
      seq: 19,
      epoch: "epoch-1",
    });
  });

  it("navigates explicitly to target.workspaceId even when agent.workspaceId differs or current route drifted", () => {
    const navigateSpy = vi
      .spyOn(workspaceNavigationStore, "navigateToWorkspace")
      .mockReturnValue("/h/srv-1/workspace/ws-b");
    const revealSpy = vi.spyOn(revealSidebar, "revealWorkspaceInVisibleSidebar").mockReturnValue(1);

    // Current route is /settings (no focused workspace), even though target.isCurrentWorkspace was true when captured:
    unregisterNav = registerWorkspaceRouteNavigationRef(makeNavigationRef({ name: "settings" }));

    const crossAgent = makeAgent("agent-cross", { workspaceId: "ws-a" });
    useSessionStore.setState((prev) => ({
      ...prev,
      sessions: {
        ...prev.sessions,
        "srv-1": {
          ...prev.sessions["srv-1"]!,
          agents: new Map([["agent-cross", crossAgent]]),
        },
      },
    }));

    const tabId = useWorkspaceLayoutStore.getState().openTab({
      workspaceKey: "srv-1:ws-b",
      target: { kind: "agent", agentId: "agent-cross" },
      intent: "reveal",
    })!;

    const target: CrossTabSearchTarget = {
      key: "srv-1:agent-cross",
      serverId: "srv-1",
      serverLabel: "Mac",
      workspaceId: "ws-b",
      workspaceKey: "srv-1:ws-b",
      workspaceName: "Beta",
      tabId,
      agentId: "agent-cross",
      agentTitle: "Cross Agent",
      isCurrentWorkspace: true,
      isCurrentTab: false,
    };

    const opened = openSelectedMatch(
      target,
      { epoch: "epoch-2", seq: 7, role: "user", count: 1, snippet: "error needle" },
      { isCompact: false },
    );

    expect(opened).toBe(true);
    expect(useCrossTabFindStore.getState().pendingJump).toMatchObject({
      serverId: "srv-1",
      agentId: "agent-cross",
      workspaceKey: "srv-1:ws-b",
      tabId,
      query: "error needle",
      seq: 7,
      epoch: "epoch-2",
    });
    expect(navigateSpy).toHaveBeenCalledTimes(1);
    expect(navigateSpy).toHaveBeenCalledWith({
      serverId: "srv-1",
      workspaceId: "ws-b",
    });
    expect(revealSpy).toHaveBeenCalledTimes(1);
    expect(revealSpy).toHaveBeenCalledWith({
      serverId: "srv-1",
      workspaceId: "ws-b",
      isCompact: false,
    });
  });

  it("clears pendingJump and skips navigation when the target tab no longer exists", () => {
    const navigateSpy = vi.spyOn(workspaceNavigationStore, "navigateToWorkspace");
    useCrossTabFindStore.getState().requestJump({
      serverId: "srv-1",
      agentId: "stale-agent",
      workspaceKey: "srv-1:ws-old",
      tabId: "old-tab",
      query: "old",
      seq: 1,
      epoch: "epoch-old",
    });

    const target: CrossTabSearchTarget = {
      key: "srv-1:missing",
      serverId: "srv-1",
      serverLabel: "Mac",
      workspaceId: "ws-missing",
      workspaceKey: "srv-1:ws-missing",
      workspaceName: "Missing",
      tabId: "gone-tab",
      agentId: "missing",
      agentTitle: "Missing Agent",
      isCurrentWorkspace: false,
      isCurrentTab: false,
    };

    const opened = openSelectedMatch(target, {
      epoch: "epoch-1",
      seq: 3,
      role: "assistant",
      count: 1,
      snippet: "needle",
    });

    expect(opened).toBe(false);
    expect(navigateSpy).not.toHaveBeenCalled();
    expect(useCrossTabFindStore.getState().pendingJump).toBeNull();
  });

  it("clears a cold-workspace pendingJump when explicit-target navigation or focusTab supersedes it", () => {
    const layoutStore = useWorkspaceLayoutStore.getState();
    const otherTabId = layoutStore.openTab({
      workspaceKey: "srv-1:ws-a",
      target: { kind: "agent", agentId: "other-a" },
      intent: "reveal",
    })!;
    const targetTabId = layoutStore.openTab({
      workspaceKey: "srv-1:ws-b",
      target: { kind: "agent", agentId: "target-b" },
      intent: "reveal",
    })!;

    useCrossTabFindStore.getState().requestJump({
      serverId: "srv-1",
      agentId: "target-b",
      workspaceKey: "srv-1:ws-b",
      tabId: targetTabId,
      query: "needle",
      seq: 12,
      epoch: "epoch-1",
    });

    // Superseding explicit-target navigation (even on the same workspace) clears pendingJump.
    workspaceNavigationStore.navigateToWorkspace({
      serverId: "srv-1",
      workspaceId: "ws-b",
      target: { kind: "agent", agentId: "other-b" },
    });
    expect(useCrossTabFindStore.getState().pendingJump).toBeNull();

    // Switching focus to another tab via focusTab also clears pendingJump.
    useCrossTabFindStore.getState().requestJump({
      serverId: "srv-1",
      agentId: "target-b",
      workspaceKey: "srv-1:ws-b",
      tabId: targetTabId,
      query: "needle",
      seq: 12,
      epoch: "epoch-1",
    });
    useWorkspaceLayoutStore.getState().focusTab("srv-1:ws-a", otherTabId);
    expect(useCrossTabFindStore.getState().pendingJump).toBeNull();
  });

  it("clears pendingJump on direct selectTabInPane/focusPane destination changes while preserving same-destination and sheet jumps", () => {
    const workspaceKey = "srv-1:ws-a";
    const layoutStore = useWorkspaceLayoutStore.getState();
    const tabAId = layoutStore.openTab({
      workspaceKey,
      target: { kind: "agent", agentId: "agent-a" },
      intent: "reveal",
    })!;
    const tabBId = layoutStore.openTab({
      workspaceKey,
      target: { kind: "agent", agentId: "agent-b" },
      intent: "reveal",
    })!;
    const tabCId = layoutStore.openTab({
      workspaceKey,
      target: { kind: "agent", agentId: "agent-c" },
      intent: "reveal",
    })!;
    const pane1Id =
      useWorkspaceLayoutStore.getState().layoutByWorkspace[workspaceKey]!.focusedPaneId!;
    const pane2Id = layoutStore.splitPane(workspaceKey, {
      tabId: tabCId,
      targetPaneId: pane1Id,
      position: "right",
    })!;
    layoutStore.selectTabInPane(workspaceKey, pane1Id, tabAId);
    layoutStore.focusPane(workspaceKey, pane1Id);

    // Same-destination selectTabInPane and focusWorkspace preserve the pending jump.
    useCrossTabFindStore.getState().requestJump({
      serverId: "srv-1",
      agentId: "agent-a",
      workspaceKey,
      tabId: tabAId,
      query: "needle",
      seq: 5,
      epoch: "epoch-1",
    });
    layoutStore.selectTabInPane(workspaceKey, pane1Id, tabAId);
    expect(useCrossTabFindStore.getState().pendingJump).not.toBeNull();
    layoutStore.focusWorkspace(workspaceKey);
    expect(useCrossTabFindStore.getState().pendingJump).not.toBeNull();

    // Switching to tab B via selectTabInPane clears the pending jump.
    layoutStore.selectTabInPane(workspaceKey, pane1Id, tabBId);
    expect(useCrossTabFindStore.getState().pendingJump).toBeNull();

    // Focusing pane 2 (showing agent-c) via focusPane clears a pending jump to tab A.
    layoutStore.selectTabInPane(workspaceKey, pane1Id, tabAId);
    useCrossTabFindStore.getState().requestJump({
      serverId: "srv-1",
      agentId: "agent-a",
      workspaceKey,
      tabId: tabAId,
      query: "needle",
      seq: 5,
      epoch: "epoch-1",
    });
    layoutStore.focusPane(workspaceKey, pane2Id);
    expect(useCrossTabFindStore.getState().pendingJump).toBeNull();

    // Compact sheet jump stays preserved when focusWorkspace internally focuses the pane underneath.
    const sheetWsKey = "srv-1:ws-sheet";
    const rootAgent = makeAgent("root-s", { workspaceId: "ws-sheet" });
    const subAgent = makeAgent("sub-s", { workspaceId: "ws-sheet", parentAgentId: "root-s" });
    useSessionStore.setState((prev) => ({
      ...prev,
      sessions: {
        ...prev.sessions,
        "srv-1": {
          ...prev.sessions["srv-1"]!,
          workspaces: new Map([
            ["ws-sheet", { id: "ws-sheet", name: "Sheet" } as WorkspaceDescriptor],
          ]),
          agents: new Map([
            ["root-s", rootAgent],
            ["sub-s", subAgent],
          ]),
        },
      },
    }));
    layoutStore.setLayoutMode("compact");
    layoutStore.openTab({
      workspaceKey: sheetWsKey,
      target: { kind: "agent", agentId: "root-s" },
      intent: "reveal",
    });
    const sheetTabId = layoutStore.openTab({
      workspaceKey: sheetWsKey,
      target: { kind: "agent", agentId: "sub-s" },
      intent: "reveal",
    })!;
    useCrossTabFindStore.getState().requestJump({
      serverId: "srv-1",
      agentId: "sub-s",
      workspaceKey: sheetWsKey,
      tabId: sheetTabId,
      query: "needle",
      seq: 9,
      epoch: "epoch-1",
    });
    layoutStore.focusWorkspace(sheetWsKey);
    expect(useCrossTabFindStore.getState().pendingJump).toMatchObject({
      workspaceKey: sheetWsKey,
      tabId: sheetTabId,
    });
  });
});
