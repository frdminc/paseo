import { MAX_CHAT_SEARCH_QUERY_LENGTH } from "@getpaseo/protocol/messages";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { View, Text } from "react-native";
import { StyleSheet } from "react-native-unistyles";
import { useTranslation } from "react-i18next";
import { PaneFind, findShortcutPlatform, isFindShortcut, type PaneFindHandle } from "@/pane-find";
import { Button } from "@/components/ui/button";
import { SegmentedControl, type SegmentedControlOption } from "@/components/ui/segmented-control";
import { useEnclosingPaneContext, usePaneFocus } from "@/panels/pane-context";
import { useRetainedPanelActive } from "@/components/retained-panel";
import { buildWorkspaceTabPersistenceKey } from "@/workspace-tabs/model";
import { hasActiveOverlay } from "@/keyboard";
import { isImeComposingKeyboardEvent } from "@/utils/keyboard-ime";
import { getHostRuntimeStore } from "@/runtime/host-runtime";
import { useCrossTabFindStore, type CrossTabFindScope } from "@/stores/cross-tab-find-store";
import { planTimelinePromptJump } from "@/timeline/timeline-sync-plan";
import { ChatFindModel, type ChatFindFailure } from "./model";
import { createFindViewport } from "./viewport.web";
import type { ChatFindProps, ChatFindExpansionProps } from "./types";

type ChatFindScopeOption = "this" | CrossTabFindScope;

const SelectedMessage = createContext<string | null>(null);
const FAILURE_TEXT: Record<ChatFindFailure, string> = {
  connection: "paneFind.connectionFailure",
  historyChanged: "paneFind.historyChangedFailure",
  reveal: "paneFind.revealFailure",
};
const WIDGET_DATASET = { chatFindWidget: "true" };
const ROOT_STYLE = {
  display: "flex",
  flex: 1,
  minHeight: 0,
  position: "relative",
  outline: "none",
} as const;
let nextHighlightId = 0;

/**
 * The message chat find has landed on, for surfaces that must keep it addressable:
 * the row that lifts its render cap, and the web virtualizer that has to mount every
 * block row of it so the whole message can be counted and highlighted.
 */
export function useChatFindSelectedMessageId(): string | null {
  return useContext(SelectedMessage);
}

export function ChatFindExpansion({ messageId, children }: ChatFindExpansionProps) {
  return children(useChatFindSelectedMessageId() === messageId);
}

export function ChatFind({
  agentId,
  serverId,
  epoch,
  rewindSeq,
  items,
  viewportRef,
  revealLoadedMessage,
  visibleMessageIds,
  children,
}: ChatFindProps) {
  const { t } = useTranslation();
  const widget = useRef<PaneFindHandle>(null);
  const root = useRef<HTMLDivElement>(null);
  const bindings = useRef({ viewportRef, revealLoadedMessage, visibleMessageIds });
  bindings.current = { viewportRef, revealLoadedMessage, visibleMessageIds };
  const [highlightName] = useState(() => `paseo-chat-find-${++nextHighlightId}`);
  const { isInteractive } = usePaneFocus();
  const pane = useEnclosingPaneContext();
  const paneWorkspaceKey = pane
    ? buildWorkspaceTabPersistenceKey({ serverId: pane.serverId, workspaceId: pane.workspaceId })
    : null;
  const paneTabId = pane?.tabId ?? null;
  const active = useRetainedPanelActive();
  const pendingJump = useCrossTabFindStore((state) => state.pendingJump);
  const model = useMemo(
    () =>
      new ChatFindModel({
        search(query, cursor) {
          const client = getHostRuntimeStore().getClient(serverId);
          if (!client) return Promise.reject(new Error("Host disconnected"));
          return client.searchAgentTimeline({ agentId, query, cursor });
        },
        load(targetEpoch, seq) {
          return getHostRuntimeStore().fetchAgentTimeline(
            serverId,
            agentId,
            planTimelinePromptJump({ epoch: targetEpoch, seq }),
          );
        },
        ...createFindViewport({
          getBindings: () => bindings.current,
          getRoot: () => root.current,
          highlightName,
        }),
      }),
    [agentId, serverId, highlightName],
  );
  const state = useSyncExternalStore(model.subscribe, model.getSnapshot, model.getSnapshot);
  useEffect(() => {
    model.updateHistory(epoch, items, rewindSeq);
  }, [model, epoch, items, rewindSeq]);
  useEffect(() => () => model.close(), [model]);
  useEffect(() => {
    if (!active) model.close();
  }, [active, model]);
  useEffect(() => {
    if (!active || !isInteractive || !pendingJump || !paneWorkspaceKey || !paneTabId) return;
    if (
      pendingJump.serverId !== serverId ||
      pendingJump.agentId !== agentId ||
      pendingJump.workspaceKey !== paneWorkspaceKey ||
      pendingJump.tabId !== paneTabId
    ) {
      return;
    }
    const jump = useCrossTabFindStore.getState().consumeJump({
      serverId,
      agentId,
      workspaceKey: paneWorkspaceKey,
      tabId: paneTabId,
    });
    if (!jump) return;
    model.openAndJumpToSeq(jump.query, jump.seq, jump.epoch);
    widget.current?.focus();
  }, [active, isInteractive, pendingJump, serverId, agentId, paneWorkspaceKey, paneTabId, model]);
  useEffect(() => {
    if (!active || !isInteractive) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || hasActiveOverlay() || isImeComposingKeyboardEvent(event))
        return;
      if (isFindShortcut(event, findShortcutPlatform())) {
        event.preventDefault();
        model.open();
        widget.current?.focus();
      }
    };
    // React Native TextInput stops bubbling key events, including from the composer.
    document.addEventListener("keydown", onKeyDown, true);
    return () => document.removeEventListener("keydown", onKeyDown, true);
  }, [active, isInteractive, model]);
  const close = useCallback(() => {
    model.close();
    viewportRef.current?.focus?.();
  }, [model, viewportRef]);
  const handleScopeChange = useCallback(
    (nextScope: ChatFindScopeOption) => {
      if (nextScope === "this") return;
      const currentQuery = model.getSnapshot().query;
      model.close();
      viewportRef.current?.focus?.();
      useCrossTabFindStore.getState().openFind({ scope: nextScope, query: currentQuery });
    },
    [model, viewportRef],
  );
  const scopeOptions = useMemo<SegmentedControlOption<ChatFindScopeOption>[]>(
    () => [
      { value: "this", label: t("crossTabFind.scopeThisTab"), testID: "chat-find-scope-this" },
      {
        value: "workspace",
        label: t("crossTabFind.scopeWorkspace"),
        testID: "chat-find-scope-workspace",
      },
      { value: "all", label: t("crossTabFind.scopeAll"), testID: "chat-find-scope-all" },
    ],
    [t],
  );
  let status = "";
  if (state.phase === "searching") status = t("paneFind.searching");
  else if (state.phase === "loading") status = t("paneFind.loading");
  else if (state.phase === "error") status = t("paneFind.failed");
  else if (state.query.trim())
    status = state.count
      ? t("paneFind.position", { current: state.occurrence + 1, total: state.count })
      : t("paneFind.noMatches");
  return (
    <div ref={root} tabIndex={-1} style={ROOT_STYLE}>
      <style>{`::highlight(${highlightName}) { background-color: ${styles.highlight.backgroundColor}; color: ${styles.highlight.color}; }`}</style>
      <SelectedMessage.Provider value={state.selectedItemId}>{children}</SelectedMessage.Provider>
      {state.open && (
        <View style={styles.overlay} dataSet={WIDGET_DATASET}>
          <SegmentedControl
            size="sm"
            variant="pills"
            options={scopeOptions}
            value="this"
            onValueChange={handleScopeChange}
            style={styles.scopeBar}
          />
          <PaneFind
            ref={widget}
            query={state.query}
            maxQueryLength={MAX_CHAT_SEARCH_QUERY_LENGTH}
            status={status}
            canNavigate={state.phase === "ready" && state.count > 0}
            onQueryChange={model.setQuery}
            onNext={model.next}
            onPrevious={model.previous}
            onClose={close}
          />
          {state.failure && (
            <View style={styles.error}>
              <Text style={styles.errorText}>{t(FAILURE_TEXT[state.failure])}</Text>
              <Button size="sm" variant="ghost" onPress={model.retry}>
                {t("paneFind.retry")}
              </Button>
            </View>
          )}
        </View>
      )}
    </div>
  );
}
const styles = StyleSheet.create((theme) => ({
  overlay: {
    position: "absolute",
    top: theme.spacing[2],
    right: theme.spacing[3],
    zIndex: 10,
    maxWidth: "100%",
    alignItems: "flex-end",
  },
  scopeBar: {
    marginBottom: theme.spacing[1],
  },
  error: {
    flexDirection: "row",
    alignItems: "center",
    padding: theme.spacing[2],
    backgroundColor: theme.colors.surface1,
  },
  errorText: { color: theme.colors.foreground, fontSize: theme.fontSize.sm, flex: 1 },
  highlight: { backgroundColor: theme.colors.statusWarning, color: theme.colors.surface0 },
}));
