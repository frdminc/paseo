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
): void {
  const store = useWorkspaceLayoutStore.getState();
  const destination = store.getTabDestination(target.workspaceKey, target.tabId);
  const tabId =
    destination?.kind === "sheet"
      ? store.openTab({
          workspaceKey: target.workspaceKey,
          target: { kind: "agent", agentId: target.agentId },
          intent: "reveal",
        })
      : target.tabId;
  revealWorkspaceTab(target.workspaceKey, tabId, { overlays });
}

export function openSelectedMatch(
  target: CrossTabSearchTarget,
  match: CrossTabMatchItem,
  options?: { isCompact?: boolean },
): void {
  const currentQuery = useCrossTabFindStore.getState().query;
  useCrossTabFindStore.getState().requestJump({
    serverId: target.serverId,
    agentId: target.agentId,
    query: currentQuery,
    seq: match.seq,
  });
  const liveSelection = getFocusedWorkspaceSelection();
  const liveWorkspaceKey = liveSelection ? buildWorkspaceTabPersistenceKey(liveSelection) : null;
  if (liveWorkspaceKey === target.workspaceKey) {
    revealAgentTargetTab(target, "follow");
    return;
  }
  revealAgentTargetTab(target, "keep");
  navigateToWorkspace({
    serverId: target.serverId,
    workspaceId: target.workspaceId,
  });
  revealWorkspaceInVisibleSidebar({
    serverId: target.serverId,
    workspaceId: target.workspaceId,
    isCompact: options?.isCompact ?? false,
  });
}
