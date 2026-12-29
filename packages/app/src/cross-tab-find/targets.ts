import { getFocusedWorkspaceSelection } from "@/navigation/workspace-route-navigation";
import { getHostRuntimeStore, isHostRuntimeConnected } from "@/runtime/host-runtime";
import { useSessionStore, type Agent, type WorkspaceDescriptor } from "@/stores/session-store";
import type { CrossTabFindScope } from "@/stores/cross-tab-find-store";
import {
  collectAllPanes,
  collectAllTabs,
  useWorkspaceLayoutStore,
  type SheetTab,
  type WorkspaceLayout,
} from "@/stores/workspace-layout-store";
import { resolveWorkspaceMapKeyByIdentity } from "@/utils/workspace-identity";
import {
  buildWorkspaceTabPersistenceKey,
  parseWorkspaceTabPersistenceKey,
  type WorkspaceTab,
} from "@/workspace-tabs/model";

export interface CrossTabSearchTarget {
  key: string;
  serverId: string;
  serverLabel: string;
  workspaceId: string;
  workspaceKey: string;
  workspaceName: string;
  tabId: string;
  agentId: string;
  agentTitle: string;
  isCurrentWorkspace: boolean;
  isCurrentTab: boolean;
}

export interface ResolvedCrossTabTargets {
  targets: CrossTabSearchTarget[];
  disconnectedTabCount: number;
  unsupportedTabCount: number;
}

export interface CrossTabSessionSnapshot {
  workspaces?: Map<string, WorkspaceDescriptor>;
  agents?: Map<string, Agent>;
  agentDetails?: Map<string, Agent>;
  hasHydratedWorkspaces?: boolean;
  hasHydratedAgents?: boolean;
}

export interface ResolveCrossTabTargetsInput {
  scope: CrossTabFindScope;
  currentSelection: { serverId: string; workspaceId: string } | null;
  layoutByWorkspace: Record<string, WorkspaceLayout>;
  sheetsByWorkspace: Record<string, readonly SheetTab[]>;
  sessions: Record<string, CrossTabSessionSnapshot | undefined>;
  hostLabels: Record<string, string | undefined>;
  isServerConnected: (serverId: string) => boolean;
  isServerSupported: (serverId: string) => boolean;
}

function getFocusedTabId(layout: WorkspaceLayout | undefined): string | null {
  if (!layout?.focusedPaneId) return null;
  const panes = collectAllPanes(layout.root);
  const focused = panes.find((pane) => pane.id === layout.focusedPaneId);
  return focused?.focusedTabId ?? null;
}

/**
 * When compact sheets are open over a workspace, pane focus is suspended underneath and only
 * the topmost sheet (`sheets.at(-1)`) is interactive. Never fall back to a covered pane tab.
 */
function getEffectiveFocusedTab(
  workspaceKey: string,
  layoutByWorkspace: Record<string, WorkspaceLayout>,
  sheetsByWorkspace: Record<string, readonly SheetTab[]>,
): WorkspaceTab | null {
  const sheets = sheetsByWorkspace[workspaceKey];
  if (sheets && sheets.length > 0) {
    return sheets[sheets.length - 1]?.tab ?? null;
  }
  const layout = layoutByWorkspace[workspaceKey];
  const focusedTabId = getFocusedTabId(layout);
  if (!focusedTabId || !layout) return null;
  return collectAllTabs(layout.root).find((candidate) => candidate.tabId === focusedTabId) ?? null;
}

function collectWorkspaceTabsInOrder(
  workspaceKey: string,
  layoutByWorkspace: Record<string, WorkspaceLayout>,
  sheetsByWorkspace: Record<string, readonly SheetTab[]>,
): WorkspaceTab[] {
  const layout = layoutByWorkspace[workspaceKey];
  const paneTabs = layout ? collectAllTabs(layout.root) : [];
  const sheetTabs = (sheetsByWorkspace[workspaceKey] ?? []).map((sheet) => sheet.tab);
  return [...paneTabs, ...sheetTabs];
}

function lookupSessionWorkspace(
  session: CrossTabSessionSnapshot | undefined,
  workspaceId: string,
): WorkspaceDescriptor | undefined {
  const key = resolveWorkspaceMapKeyByIdentity({
    workspaces: session?.workspaces,
    workspaceId,
  });
  return key ? session?.workspaces?.get(key) : undefined;
}

function isWorkspaceSearchable(
  session: CrossTabSessionSnapshot | undefined,
  workspace: WorkspaceDescriptor | undefined,
  isCurrentWorkspace: boolean,
  requireSession: boolean,
): boolean {
  if (workspace?.archivingAt) return false;
  if (workspace) return true;
  if (!session) return !requireSession;
  const workspacesHydrated = session.hasHydratedWorkspaces ?? session.workspaces !== undefined;
  return isCurrentWorkspace && !workspacesHydrated;
}

function isAgentSearchable(
  session: CrossTabSessionSnapshot | undefined,
  agent: Agent | undefined,
  isCurrentWorkspace: boolean,
  requireSession: boolean,
): boolean {
  if (agent?.archivedAt != null) return false;
  if (agent) return true;
  if (!session) return !requireSession;
  const agentsHydrated = session.hasHydratedAgents ?? session.agents !== undefined;
  return isCurrentWorkspace && !agentsHydrated;
}

function workspaceDisplayName(
  workspaceId: string,
  workspace: WorkspaceDescriptor | undefined,
): string {
  const title = workspace?.title?.trim();
  if (title) return title;
  const name = workspace?.name?.trim();
  if (name) return name;
  return workspaceId;
}

function agentDisplayTitle(agentId: string, agent: Agent | undefined): string {
  const title = agent?.title?.trim();
  if (title) return title;
  return `Agent ${agentId.slice(0, 8)}`;
}

export function resolveActiveAgentTabTarget(
  input: Omit<ResolveCrossTabTargetsInput, "scope">,
): CrossTabSearchTarget | null {
  if (!input.currentSelection) return null;
  const workspaceKey = buildWorkspaceTabPersistenceKey(input.currentSelection);
  if (!workspaceKey) return null;
  const tab = getEffectiveFocusedTab(
    workspaceKey,
    input.layoutByWorkspace,
    input.sheetsByWorkspace,
  );
  if (!tab || tab.target.kind !== "agent") return null;
  const { serverId, workspaceId } = input.currentSelection;
  const session = input.sessions[serverId];
  const workspace = lookupSessionWorkspace(session, workspaceId);
  if (!isWorkspaceSearchable(session, workspace, true, true)) return null;
  const agent =
    session?.agents?.get(tab.target.agentId) ?? session?.agentDetails?.get(tab.target.agentId);
  if (!isAgentSearchable(session, agent, true, true)) return null;
  return {
    key: `${serverId}:${tab.target.agentId}`,
    serverId,
    serverLabel: input.hostLabels[serverId]?.trim() || serverId,
    workspaceId,
    workspaceKey,
    workspaceName: workspaceDisplayName(workspaceId, workspace),
    tabId: tab.tabId,
    agentId: tab.target.agentId,
    agentTitle: agentDisplayTitle(tab.target.agentId, agent),
    isCurrentWorkspace: true,
    isCurrentTab: true,
  };
}

function collectOrderedWorkspaceKeys(
  input: ResolveCrossTabTargetsInput,
  currentWorkspaceKey: string | null,
): string[] {
  if (input.scope === "workspace") {
    return currentWorkspaceKey ? [currentWorkspaceKey] : [];
  }
  const allKeys = new Set([
    ...Object.keys(input.layoutByWorkspace),
    ...Object.keys(input.sheetsByWorkspace),
  ]);
  return Array.from(allKeys).sort((a, b) => {
    if (a === currentWorkspaceKey) return -1;
    if (b === currentWorkspaceKey) return 1;
    return a.localeCompare(b);
  });
}

function compareCrossTabTargets(a: CrossTabSearchTarget, b: CrossTabSearchTarget): number {
  if (a.isCurrentTab !== b.isCurrentTab) return a.isCurrentTab ? -1 : 1;
  if (a.isCurrentWorkspace !== b.isCurrentWorkspace) return a.isCurrentWorkspace ? -1 : 1;
  if (a.isCurrentWorkspace && b.isCurrentWorkspace) return 0;
  const wsCmp = a.workspaceName.localeCompare(b.workspaceName);
  if (wsCmp !== 0) return wsCmp;
  const hostCmp = a.serverLabel.localeCompare(b.serverLabel);
  if (hostCmp !== 0) return hostCmp;
  return a.agentTitle.localeCompare(b.agentTitle);
}

function upsertCrossTabTarget(
  byKey: Map<string, CrossTabSearchTarget>,
  candidate: CrossTabSearchTarget,
): void {
  const existing = byKey.get(candidate.key);
  if (!existing) {
    byKey.set(candidate.key, candidate);
    return;
  }
  const promotesToCurrentTab = candidate.isCurrentTab && !existing.isCurrentTab;
  const promotesToCurrentWorkspace = candidate.isCurrentWorkspace && !existing.isCurrentWorkspace;
  if (promotesToCurrentTab || promotesToCurrentWorkspace) {
    byKey.set(candidate.key, {
      ...existing,
      workspaceId: candidate.workspaceId,
      workspaceKey: candidate.workspaceKey,
      workspaceName: candidate.workspaceName,
      tabId: candidate.tabId,
      isCurrentWorkspace: candidate.isCurrentWorkspace,
      isCurrentTab: candidate.isCurrentTab,
    });
  }
}

function collectSkippedAgentKeys(
  skippedKeys: Set<string>,
  serverId: string,
  workspaceId: string,
  isCurrentWorkspace: boolean,
  session: CrossTabSessionSnapshot | undefined,
  agentTabs: ReadonlyArray<WorkspaceTab & { target: { kind: "agent"; agentId: string } }>,
  requireSession: boolean,
): void {
  const workspace = lookupSessionWorkspace(session, workspaceId);
  if (!isWorkspaceSearchable(session, workspace, isCurrentWorkspace, requireSession)) return;
  for (const tab of agentTabs) {
    const agentId = tab.target.agentId;
    const agent = session?.agents?.get(agentId) ?? session?.agentDetails?.get(agentId);
    if (!isAgentSearchable(session, agent, isCurrentWorkspace, requireSession)) continue;
    skippedKeys.add(`${serverId}:${agentId}`);
  }
}

function addWorkspaceTargets(
  byKey: Map<string, CrossTabSearchTarget>,
  serverId: string,
  serverLabel: string,
  workspaceId: string,
  workspaceKey: string,
  isCurrentWorkspace: boolean,
  currentFocusedTabId: string | null,
  session: CrossTabSessionSnapshot | undefined,
  agentTabs: ReadonlyArray<WorkspaceTab & { target: { kind: "agent"; agentId: string } }>,
): void {
  const workspace = lookupSessionWorkspace(session, workspaceId);
  if (!isWorkspaceSearchable(session, workspace, isCurrentWorkspace, true)) return;
  const workspaceName = workspaceDisplayName(workspaceId, workspace);
  for (const tab of agentTabs) {
    const agentId = tab.target.agentId;
    const agent = session?.agents?.get(agentId) ?? session?.agentDetails?.get(agentId);
    if (!isAgentSearchable(session, agent, isCurrentWorkspace, true)) continue;
    upsertCrossTabTarget(byKey, {
      key: `${serverId}:${agentId}`,
      serverId,
      serverLabel,
      workspaceId,
      workspaceKey,
      workspaceName,
      tabId: tab.tabId,
      agentId,
      agentTitle: agentDisplayTitle(agentId, agent),
      isCurrentWorkspace,
      isCurrentTab: isCurrentWorkspace && tab.tabId === currentFocusedTabId,
    });
  }
}

export function resolveCrossTabTargets(
  input: ResolveCrossTabTargetsInput,
): ResolvedCrossTabTargets {
  const currentWorkspaceKey = input.currentSelection
    ? buildWorkspaceTabPersistenceKey(input.currentSelection)
    : null;
  const currentFocusedTabId = currentWorkspaceKey
    ? (getEffectiveFocusedTab(currentWorkspaceKey, input.layoutByWorkspace, input.sheetsByWorkspace)
        ?.tabId ?? null)
    : null;
  const workspaceKeys = collectOrderedWorkspaceKeys(input, currentWorkspaceKey);
  const byKey = new Map<string, CrossTabSearchTarget>();
  const disconnectedKeys = new Set<string>();
  const unsupportedKeys = new Set<string>();

  for (const workspaceKey of workspaceKeys) {
    const parsed = parseWorkspaceTabPersistenceKey(workspaceKey);
    if (!parsed) continue;
    const { serverId, workspaceId } = parsed;
    const agentTabs = collectWorkspaceTabsInOrder(
      workspaceKey,
      input.layoutByWorkspace,
      input.sheetsByWorkspace,
    ).filter(
      (tab): tab is WorkspaceTab & { target: { kind: "agent"; agentId: string } } =>
        tab.target.kind === "agent",
    );
    if (agentTabs.length === 0) continue;

    const session = input.sessions[serverId];
    const isCurrentWorkspace = workspaceKey === currentWorkspaceKey;

    if (!input.isServerConnected(serverId)) {
      collectSkippedAgentKeys(
        disconnectedKeys,
        serverId,
        workspaceId,
        isCurrentWorkspace,
        session,
        agentTabs,
        false,
      );
      continue;
    }

    if (!input.isServerSupported(serverId)) {
      collectSkippedAgentKeys(
        unsupportedKeys,
        serverId,
        workspaceId,
        isCurrentWorkspace,
        session,
        agentTabs,
        true,
      );
      continue;
    }

    addWorkspaceTargets(
      byKey,
      serverId,
      input.hostLabels[serverId]?.trim() || serverId,
      workspaceId,
      workspaceKey,
      isCurrentWorkspace,
      currentFocusedTabId,
      session,
      agentTabs,
    );
  }

  return {
    targets: Array.from(byKey.values()).sort(compareCrossTabTargets),
    disconnectedTabCount: disconnectedKeys.size,
    unsupportedTabCount: unsupportedKeys.size,
  };
}

function readLiveInputs(): Omit<ResolveCrossTabTargetsInput, "scope"> {
  const layoutState = useWorkspaceLayoutStore.getState();
  const sessionState = useSessionStore.getState();
  const runtime = getHostRuntimeStore();
  const hostLabels: Record<string, string | undefined> = {};
  for (const host of runtime.getHosts()) {
    hostLabels[host.serverId] = host.label;
  }
  return {
    currentSelection: getFocusedWorkspaceSelection(),
    layoutByWorkspace: layoutState.layoutByWorkspace,
    sheetsByWorkspace: layoutState.sheetsByWorkspace,
    sessions: sessionState.sessions,
    hostLabels,
    isServerConnected: (serverId) => isHostRuntimeConnected(runtime.getSnapshot(serverId)),
    isServerSupported: (serverId) => {
      const features =
        sessionState.sessions[serverId]?.serverInfo?.features ??
        runtime.getClient(serverId)?.getLastServerInfoMessage()?.features;
      return features?.crossTabTimelineSearch === true;
    },
  };
}

export function collectLiveCrossTabTargets(scope: CrossTabFindScope): ResolvedCrossTabTargets {
  return resolveCrossTabTargets({
    scope,
    ...readLiveInputs(),
  });
}

export function getLiveActiveAgentTabTarget(): CrossTabSearchTarget | null {
  return resolveActiveAgentTabTarget(readLiveInputs());
}
