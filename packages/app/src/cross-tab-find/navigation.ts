import { revealWorkspaceInVisibleSidebar } from "@/hooks/use-reveal-workspace-in-sidebar";
import { getFocusedWorkspaceSelection } from "@/navigation/workspace-route-navigation";
import { useCrossTabFindStore } from "@/stores/cross-tab-find-store";
import { navigateToWorkspace } from "@/stores/navigation-active-workspace-store";
import { useWorkspaceLayoutStore } from "@/stores/workspace-layout-store";
import { buildWorkspaceTabPersistenceKey } from "@/workspace-tabs/model";
import { revealWorkspaceTab, type AppOverlays } from "@/workspace-tabs/navigation";
import type { CrossTabMatchItem } from "./model";
import type { CrossTabSearchTarget } from "./targets";

export function revealAgentTargetTab(
  target: Pick<CrossTabSearchTarget, "workspaceKey" | "tabId" | "agentId">,
  overlays: AppOverlays = "follow",
): string | null {
  const store = useWorkspaceLayoutStore.getState();
  const destination = store.getTabDestination(target.workspaceKey, target.tabId);
  if (!destination) return null;
  const tabId =
    destination.kind === "sheet"
      ? store.openTab({
          workspaceKey: target.workspaceKey,
          target: { kind: "agent", agentId: target.agentId },
          intent: "reveal",
        })
      : target.tabId;
  return revealWorkspaceTab(target.workspaceKey, tabId, { overlays });
}

export function openSelectedMatch(
  target: CrossTabSearchTarget,
  match: CrossTabMatchItem,
  options?: { isCompact?: boolean },
): boolean {
  const currentQuery = useCrossTabFindStore.getState().query;
  const liveSelection = getFocusedWorkspaceSelection();
  const liveWorkspaceKey = liveSelection ? buildWorkspaceTabPersistenceKey(liveSelection) : null;
  const isSameWorkspace = liveWorkspaceKey === target.workspaceKey;
  const revealedTabId = revealAgentTargetTab(target, isSameWorkspace ? "follow" : "keep");
  if (!revealedTabId) {
    useCrossTabFindStore.getState().clearJump();
    return false;
  }
  useCrossTabFindStore.getState().requestJump({
    serverId: target.serverId,
    agentId: target.agentId,
    workspaceKey: target.workspaceKey,
    tabId: revealedTabId,
    query: currentQuery,
    seq: match.seq,
    epoch: match.epoch,
  });
  if (isSameWorkspace) {
    return true;
  }
  navigateToWorkspace({
    serverId: target.serverId,
    workspaceId: target.workspaceId,
  });
  revealWorkspaceInVisibleSidebar({
    serverId: target.serverId,
    workspaceId: target.workspaceId,
    isCompact: options?.isCompact ?? false,
  });
  return true;
}
