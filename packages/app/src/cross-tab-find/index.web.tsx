import { MAX_CHAT_SEARCH_QUERY_LENGTH } from "@getpaseo/protocol/messages";
import {
  memo,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useSyncExternalStore,
  type RefObject,
} from "react";
import { ActivityIndicator, ScrollView, Text, View } from "react-native";
import { StyleSheet, withUnistyles } from "react-native-unistyles";
import { useTranslation } from "react-i18next";
import X from "lucide-react-native/icons/x";
import { ActionScope } from "@/actions";
import { Button } from "@/components/ui/button";
import { Modal } from "@/components/ui/modal";
import { ToolbarButton } from "@/components/ui/pane-content-toolbar";
import { PressHighlight } from "@/components/ui/press-highlight";
import { SearchField } from "@/components/ui/search-field";
import { SegmentedControl, type SegmentedControlOption } from "@/components/ui/segmented-control";
import type { EditingTextInputHandle } from "@/components/ui/text-input";
import { useIsCompactFormFactor } from "@/constants/layout";
import { useOverlayRegistration, type KeyboardInputEvent } from "@/keyboard";
import { OverlayLayerProvider, useGlobalOverlayLayer } from "@/lib/overlay-root";
import { getHostRuntimeStore, isHostRuntimeConnected } from "@/runtime/host-runtime";
import {
  clampChatSearchQuery,
  useCrossTabFindStore,
  type CrossTabFindScope,
} from "@/stores/cross-tab-find-store";
import { useSessionStore } from "@/stores/session-store";
import {
  CrossTabFindModel,
  extractFallbackSnippet,
  findHighlightSegments,
  SNIPPET_FALLBACK_MAX_CHARS,
  type CrossTabFindSnapshot,
  type CrossTabMatchItem,
  type CrossTabTabResultGroup,
} from "./model";
import { openSelectedMatch, revealAgentTargetTab } from "./navigation";
import {
  collectLiveCrossTabTargets,
  getLiveActiveAgentTabTarget,
  type CrossTabSearchTarget,
} from "./targets";

type CrossTabScopeOption = "this" | CrossTabFindScope;

const CROSS_TAB_FIND_SCOPE = "paseo/cross-tab-find";
const OVERLAY_KEYS = ["Escape", "Enter", "ArrowUp", "ArrowDown"] as const;
const SELECTED_STATE = { selected: true } as const;
const UNSELECTED_STATE = { selected: false } as const;

const ThemedX = withUnistyles(X, (theme) => ({ color: theme.colors.foregroundMuted }));

function readFallbackSnippet(
  target: CrossTabSearchTarget,
  seq: number,
  role: "user" | "assistant",
  query: string,
): string | null {
  const session = useSessionStore.getState().sessions[target.serverId];
  if (!session) return null;
  const items = [
    ...(session.agentStreamTail.get(target.agentId) ?? []),
    ...(session.agentStreamHead.get(target.agentId) ?? []),
  ];
  const expectedKind = role === "user" ? "user_message" : "assistant_message";
  for (const item of items) {
    if (item.timelineCursor?.seq !== seq) continue;
    if (item.kind !== expectedKind) continue;
    return extractFallbackSnippet(item.text, query, SNIPPET_FALLBACK_MAX_CHARS);
  }
  return null;
}

function shouldYieldEnterToFocusedControl(): boolean {
  if (typeof document === "undefined") return false;
  const activeEl = document.activeElement;
  if (!activeEl) return false;
  const role = activeEl.getAttribute("role");
  return role === "button" || role === "tab" || activeEl.tagName === "BUTTON";
}

function HighlightedSnippet({ text, query }: { text: string; query: string }) {
  const keyedSegments = useMemo(() => {
    let offset = 0;
    return findHighlightSegments(text, query).map((segment) => {
      const key = `${offset}:${segment.match ? "m" : "p"}`;
      offset += segment.text.length;
      return { text: segment.text, match: segment.match, key };
    });
  }, [text, query]);

  return (
    <Text style={styles.snippetText} numberOfLines={2}>
      {keyedSegments.map((segment) =>
        segment.match ? (
          <Text key={segment.key} style={styles.snippetMatch}>
            {segment.text}
          </Text>
        ) : (
          segment.text
        ),
      )}
    </Text>
  );
}

interface MatchRowProps {
  target: CrossTabSearchTarget;
  match: CrossTabMatchItem;
  query: string;
  flatIndex: number;
  active: boolean;
  onOpen: (target: CrossTabSearchTarget, match: CrossTabMatchItem) => void;
  onSelectIndex: (index: number) => void;
}

const CrossTabMatchRow = memo(function CrossTabMatchRow({
  target,
  match,
  query,
  flatIndex,
  active,
  onOpen,
  onSelectIndex,
}: MatchRowProps) {
  const { t } = useTranslation();
  const dataSet = useMemo(() => ({ crossTabMatchIndex: String(flatIndex) }), [flatIndex]);
  const handlePress = useCallback(() => onOpen(target, match), [onOpen, target, match]);
  const handleSelect = useCallback(() => onSelectIndex(flatIndex), [onSelectIndex, flatIndex]);
  const roleLabel =
    match.role === "user" ? t("crossTabFind.roleUser") : t("crossTabFind.roleAssistant");
  const rowStyle = active ? [styles.matchRow, styles.matchRowActive] : styles.matchRow;
  const roleStyle =
    match.role === "user" ? [styles.roleChip, styles.roleChipUser] : styles.roleChip;

  return (
    <View style={styles.matchRowContainer} onPointerEnter={handleSelect}>
      <PressHighlight
        testID={`cross-tab-find-match-${flatIndex}`}
        dataSet={dataSet}
        accessibilityRole="button"
        accessibilityState={active ? SELECTED_STATE : UNSELECTED_STATE}
        onPress={handlePress}
        onFocus={handleSelect}
        style={rowStyle}
      >
        <View style={styles.matchMeta}>
          <View style={roleStyle}>
            <Text style={styles.roleChipText}>{roleLabel}</Text>
          </View>
          {match.count > 1 && (
            <Text style={styles.occurrenceBadge}>
              {t("crossTabFind.moreMatches", { count: match.count })}
            </Text>
          )}
        </View>
        <View style={styles.snippetWrap}>
          {match.snippet ? (
            <HighlightedSnippet text={match.snippet} query={query} />
          ) : (
            <Text style={styles.snippetFallback} numberOfLines={1}>
              {t("crossTabFind.fallbackSnippet", { seq: match.seq })}
            </Text>
          )}
        </View>
      </PressHighlight>
    </View>
  );
});

interface GroupSectionProps {
  group: CrossTabTabResultGroup;
  baseIndex: number;
  scope: CrossTabFindScope;
  showHostBadge: boolean;
  query: string;
  activeFlatIndex: number;
  onOpenMatch: (target: CrossTabSearchTarget, match: CrossTabMatchItem) => void;
  onSelectIndex: (index: number) => void;
}

const CrossTabGroupSection = memo(function CrossTabGroupSection({
  group,
  baseIndex,
  scope,
  showHostBadge,
  query,
  activeFlatIndex,
  onOpenMatch,
  onSelectIndex,
}: GroupSectionProps) {
  const { t } = useTranslation();
  const countLabel = group.truncated
    ? t("crossTabFind.matchCountTruncated", { count: group.totalMatches })
    : t("crossTabFind.matchCount", { count: group.totalMatches });

  return (
    <View style={styles.group}>
      <View style={styles.groupHeader}>
        <View style={styles.groupTitleRow}>
          <Text style={styles.groupTitle} numberOfLines={1}>
            {group.target.agentTitle}
          </Text>
          {scope === "all" && (
            <Text style={styles.groupContext} numberOfLines={1}>
              {group.target.workspaceName}
            </Text>
          )}
          {showHostBadge && (
            <View style={styles.hostBadge}>
              <Text style={styles.hostBadgeText}>{group.target.serverLabel}</Text>
            </View>
          )}
        </View>
        <View style={styles.countPill}>
          <Text style={styles.countPillText}>{countLabel}</Text>
        </View>
      </View>
      {group.matches.map((match, matchOffset) => {
        const flatIndex = baseIndex + matchOffset;
        return (
          <CrossTabMatchRow
            key={`${group.target.key}:${match.seq}:${match.role}`}
            target={group.target}
            match={match}
            query={query}
            flatIndex={flatIndex}
            active={flatIndex === activeFlatIndex}
            onOpen={onOpenMatch}
            onSelectIndex={onSelectIndex}
          />
        );
      })}
    </View>
  );
});

interface HeaderProps {
  inputRef: RefObject<EditingTextInputHandle | null>;
  query: string;
  scope: CrossTabFindScope;
  searching: boolean;
  hasActiveTab: boolean;
  onQueryChange: (next: string) => void;
  onScopeChange: (next: CrossTabScopeOption) => void;
  onClose: () => void;
}

function CrossTabFindHeader({
  inputRef,
  query,
  scope,
  searching,
  hasActiveTab,
  onQueryChange,
  onScopeChange,
  onClose,
}: HeaderProps) {
  const { t } = useTranslation();
  const spinner = useMemo(
    () => (searching ? <ActivityIndicator size="small" /> : undefined),
    [searching],
  );
  const scopeOptions = useMemo<SegmentedControlOption<CrossTabScopeOption>[]>(() => {
    const items: SegmentedControlOption<CrossTabScopeOption>[] = [];
    if (hasActiveTab) {
      items.push({
        value: "this",
        label: t("crossTabFind.scopeThisTab"),
        testID: "cross-tab-find-scope-this-tab",
      });
    }
    items.push(
      {
        value: "workspace",
        label: t("crossTabFind.scopeWorkspace"),
        testID: "cross-tab-find-scope-workspace",
      },
      {
        value: "all",
        label: t("crossTabFind.scopeAll"),
        testID: "cross-tab-find-scope-all",
      },
    );
    return items;
  }, [hasActiveTab, t]);

  return (
    <View style={styles.header}>
      <View style={styles.searchRow}>
        <View style={styles.searchInputWrap}>
          <SearchField
            ref={inputRef}
            testID="cross-tab-find-input"
            value={query}
            onChangeText={onQueryChange}
            placeholder={t("crossTabFind.placeholder")}
            accessibilityLabel={t("crossTabFind.title")}
            clearAccessibilityLabel={t("crossTabFind.clear")}
            maxLength={MAX_CHAT_SEARCH_QUERY_LENGTH}
            fullWidth
            autoFocus
            clearOnEscape={false}
            trailing={spinner}
          />
        </View>
        <ToolbarButton
          label={t("crossTabFind.close")}
          testID="cross-tab-find-close"
          onPress={onClose}
        >
          <ThemedX size={16} />
        </ToolbarButton>
      </View>
      <SegmentedControl
        size="sm"
        variant="pills"
        options={scopeOptions}
        value={scope}
        onValueChange={onScopeChange}
      />
    </View>
  );
}

interface StatusBarProps {
  snapshot: CrossTabFindSnapshot;
  trimmedQuery: string;
  onRetry: () => void;
}

function CrossTabFindStatusBar({ snapshot, trimmedQuery, onRetry }: StatusBarProps) {
  const { t } = useTranslation();
  let primaryLabel: string | null = null;
  if (snapshot.phase === "searching") {
    primaryLabel = t("crossTabFind.searchingProgress", {
      completed: snapshot.completedTabs,
      total: snapshot.totalTabs,
    });
  } else if (trimmedQuery && snapshot.totalTabs > 0) {
    primaryLabel = t("crossTabFind.summary", {
      matches: snapshot.totalMatchCount,
      tabs: snapshot.groups.length,
    });
  }

  return (
    <View style={styles.statusBar}>
      <View style={styles.statusMessages}>
        {primaryLabel && <Text style={styles.statusText}>{primaryLabel}</Text>}
        {snapshot.hasTruncatedTabs && (
          <Text style={styles.statusNote}>{t("crossTabFind.truncatedNote")}</Text>
        )}
        {snapshot.disconnectedTabCount > 0 && (
          <Text style={styles.statusWarning}>
            {t("crossTabFind.disconnectedNote", { count: snapshot.disconnectedTabCount })}
          </Text>
        )}
        {snapshot.unsupportedTabCount > 0 && (
          <Text style={styles.statusWarning} testID="cross-tab-find-unsupported-note">
            {t("crossTabFind.unsupportedHostNote", { count: snapshot.unsupportedTabCount })}
          </Text>
        )}
        {snapshot.failedTabs > 0 && (
          <Text style={styles.statusDanger}>
            {t("crossTabFind.failedNote", { count: snapshot.failedTabs })}
          </Text>
        )}
      </View>
      {snapshot.failedTabs > 0 && (
        <Button size="sm" variant="ghost" testID="cross-tab-find-retry" onPress={onRetry}>
          {t("crossTabFind.retry")}
        </Button>
      )}
    </View>
  );
}

interface ResultsProps {
  snapshot: CrossTabFindSnapshot;
  trimmedQuery: string;
  showHostBadge: boolean;
  onSwitchToAll: () => void;
  onOpenMatch: (target: CrossTabSearchTarget, match: CrossTabMatchItem) => void;
  onSelectIndex: (index: number) => void;
}

function CrossTabFindResults({
  snapshot,
  trimmedQuery,
  showHostBadge,
  onSwitchToAll,
  onOpenMatch,
  onSelectIndex,
}: ResultsProps) {
  const { t } = useTranslation();

  if (!snapshot.resolved) {
    return null;
  }
  if (snapshot.totalTabs === 0 && snapshot.unsupportedTabCount > 0) {
    return (
      <View style={styles.emptyState}>
        <Text style={styles.emptyText}>{t("crossTabFind.updateHostPrompt")}</Text>
        {snapshot.scope === "workspace" && (
          <Button
            size="sm"
            variant="secondary"
            testID="cross-tab-find-switch-all"
            onPress={onSwitchToAll}
          >
            {t("crossTabFind.switchToAll")}
          </Button>
        )}
      </View>
    );
  }
  if (snapshot.scope === "workspace" && snapshot.totalTabs === 0) {
    return (
      <View style={styles.emptyState}>
        <Text style={styles.emptyText}>{t("crossTabFind.noWorkspacePrompt")}</Text>
        <Button
          size="sm"
          variant="secondary"
          testID="cross-tab-find-switch-all"
          onPress={onSwitchToAll}
        >
          {t("crossTabFind.switchToAll")}
        </Button>
      </View>
    );
  }
  if (!trimmedQuery) {
    return (
      <View style={styles.emptyState}>
        <Text style={styles.emptyText}>{t("crossTabFind.emptyPrompt")}</Text>
      </View>
    );
  }
  if (snapshot.phase === "ready" && snapshot.groups.length === 0) {
    return (
      <View style={styles.emptyState}>
        <Text style={styles.emptyText}>{t("crossTabFind.noMatches")}</Text>
      </View>
    );
  }

  let runningOffset = 0;
  return (
    <>
      {snapshot.groups.map((group) => {
        const baseIndex = runningOffset;
        runningOffset += group.matches.length;
        return (
          <CrossTabGroupSection
            key={group.target.key}
            group={group}
            baseIndex={baseIndex}
            scope={snapshot.scope}
            showHostBadge={showHostBadge}
            query={trimmedQuery}
            activeFlatIndex={snapshot.activeFlatIndex}
            onOpenMatch={onOpenMatch}
            onSelectIndex={onSelectIndex}
          />
        );
      })}
    </>
  );
}

export function CrossTabFindHost() {
  const { t } = useTranslation();
  const isCompact = useIsCompactFormFactor();
  const open = useCrossTabFindStore((state) => state.open);
  const scope = useCrossTabFindStore((state) => state.scope);
  const query = useCrossTabFindStore((state) => state.query);
  const closeFind = useCrossTabFindStore((state) => state.closeFind);
  const setScope = useCrossTabFindStore((state) => state.setScope);
  const setQuery = useCrossTabFindStore((state) => state.setQuery);
  const modalLayer = useGlobalOverlayLayer("modal", open);
  const inputRef = useRef<EditingTextInputHandle>(null);
  const lastStartedRef = useRef<{ scope: CrossTabFindScope; query: string } | null>(null);

  const model = useMemo(
    () =>
      new CrossTabFindModel({
        resolveTargets: collectLiveCrossTabTargets,
        searchTab: (target, searchQuery, cursor) => {
          const runtime = getHostRuntimeStore();
          const hostSnapshot = runtime.getSnapshot(target.serverId);
          const client = isHostRuntimeConnected(hostSnapshot)
            ? (hostSnapshot?.client ?? null)
            : null;
          if (!client) return Promise.reject(new Error("Host disconnected"));
          const features =
            useSessionStore.getState().sessions[target.serverId]?.serverInfo?.features ??
            client.getLastServerInfoMessage()?.features;
          if (features?.crossTabTimelineSearch !== true) {
            return Promise.reject(new Error("Host does not support cross-tab timeline search"));
          }
          return client.searchAgentTimeline({
            agentId: target.agentId,
            query: searchQuery,
            cursor,
            excludeArchived: true,
          });
        },
        fallbackSnippet: readFallbackSnippet,
      }),
    [],
  );

  const snapshot = useSyncExternalStore(model.subscribe, model.getSnapshot, model.getSnapshot);

  useEffect(() => {
    if (!open) {
      lastStartedRef.current = null;
      model.reset();
      return;
    }
    if (lastStartedRef.current?.scope === scope && lastStartedRef.current.query === query) {
      lastStartedRef.current = null;
      return;
    }
    lastStartedRef.current = null;
    model.start(scope, query, true);
  }, [open, scope, query, model]);

  useEffect(() => () => model.reset(), [model]);

  useEffect(() => {
    if (!open || typeof document === "undefined") return;
    const selector = `[data-cross-tab-match-index="${snapshot.activeFlatIndex}"]`;
    const el = document.querySelector<HTMLElement>(selector);
    if (el && "scrollIntoView" in el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "nearest" });
    }
    if (
      el &&
      document.activeElement?.hasAttribute("data-cross-tab-match-index") &&
      document.activeElement !== el &&
      typeof el.focus === "function"
    ) {
      el.focus({ preventScroll: true });
    }
  }, [open, snapshot.activeFlatIndex, snapshot.flatMatches.length]);

  useEffect(() => {
    if (!open) return;
    const timer = setTimeout(() => {
      inputRef.current?.focus();
    }, 0);
    return () => clearTimeout(timer);
  }, [open]);

  const activeTabTarget = useMemo(() => (open ? getLiveActiveAgentTabTarget() : null), [open]);
  const showHostBadge = useMemo(
    () => open && snapshot.scope === "all" && getHostRuntimeStore().getHosts().length > 1,
    [open, snapshot.scope],
  );

  const handleClose = useCallback(() => {
    lastStartedRef.current = null;
    model.reset();
    closeFind();
  }, [closeFind, model]);

  const handleQueryChange = useCallback(
    (next: string) => {
      const clamped = clampChatSearchQuery(next);
      if (clamped !== query) {
        lastStartedRef.current = { scope, query: clamped };
      }
      setQuery(clamped);
      model.start(scope, clamped, false);
    },
    [model, query, scope, setQuery],
  );

  const handleSwitchToThisTab = useCallback(() => {
    if (!activeTabTarget) return;
    const currentQuery = useCrossTabFindStore.getState().query;
    handleClose();
    const revealedTabId = revealAgentTargetTab(activeTabTarget, "follow");
    if (!revealedTabId) {
      useCrossTabFindStore.getState().clearJump();
      return;
    }
    useCrossTabFindStore.getState().requestJump({
      serverId: activeTabTarget.serverId,
      agentId: activeTabTarget.agentId,
      workspaceKey: activeTabTarget.workspaceKey,
      tabId: revealedTabId,
      query: currentQuery,
      seq: null,
      epoch: null,
    });
  }, [activeTabTarget, handleClose]);

  const handleScopeChange = useCallback(
    (nextScope: CrossTabScopeOption) => {
      if (nextScope === "this") {
        handleSwitchToThisTab();
        return;
      }
      if (nextScope !== scope) {
        lastStartedRef.current = { scope: nextScope, query };
        setScope(nextScope);
        model.start(nextScope, query, true);
      }
      inputRef.current?.focus();
    },
    [handleSwitchToThisTab, model, query, scope, setScope],
  );

  const handleSwitchToAll = useCallback(() => handleScopeChange("all"), [handleScopeChange]);

  const handleOpenMatch = useCallback(
    (target: CrossTabSearchTarget, match: CrossTabMatchItem) => {
      handleClose();
      openSelectedMatch(target, match, { isCompact });
    },
    [handleClose, isCompact],
  );

  const handleOverlayKeyDown = useCallback(
    (event: KeyboardInputEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        handleClose();
        return true;
      }
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault();
        model.moveSelection(event.key === "ArrowDown" ? 1 : -1);
        return true;
      }
      if (event.key !== "Enter" || shouldYieldEnterToFocusedControl()) return false;
      const selected = model.getSelectedMatch();
      if (!selected) return false;
      event.preventDefault();
      handleOpenMatch(selected.target, selected.match);
      return true;
    },
    [handleClose, handleOpenMatch, model],
  );

  const overlayHandle = useOverlayRegistration({
    name: CROSS_TAB_FIND_SCOPE,
    keys: OVERLAY_KEYS,
    active: open,
    layer: modalLayer,
    onKeyDown: handleOverlayKeyDown,
  });

  if (!open) return null;
  const snapshotTrimmedQuery = snapshot.query.trim();

  return (
    <OverlayLayerProvider layer={modalLayer}>
      {/* On web, useOverlayRegistration owns Escape on keydown to avoid RN Web Modal keyup races. */}
      <Modal visible transparent animationType="fade">
        <ActionScope activation={overlayHandle.actionScope}>
          <View style={styles.overlay}>
            <PressHighlight
              accessibilityLabel={t("crossTabFind.close")}
              style={styles.backdrop}
              highlightStyle={styles.backdropHighlight}
              onPress={handleClose}
            />
            <View
              ref={overlayHandle.ref}
              testID="cross-tab-find-panel"
              tabIndex={-1}
              style={styles.panel}
            >
              <CrossTabFindHeader
                inputRef={inputRef}
                query={query}
                scope={scope}
                searching={snapshot.phase === "searching"}
                hasActiveTab={activeTabTarget !== null}
                onQueryChange={handleQueryChange}
                onScopeChange={handleScopeChange}
                onClose={handleClose}
              />
              <CrossTabFindStatusBar
                snapshot={snapshot}
                trimmedQuery={snapshotTrimmedQuery}
                onRetry={model.retry}
              />
              <ScrollView style={styles.results} contentContainerStyle={styles.resultsContent}>
                <CrossTabFindResults
                  snapshot={snapshot}
                  trimmedQuery={snapshotTrimmedQuery}
                  showHostBadge={showHostBadge}
                  onSwitchToAll={handleSwitchToAll}
                  onOpenMatch={handleOpenMatch}
                  onSelectIndex={model.selectIndex}
                />
              </ScrollView>
            </View>
          </View>
        </ActionScope>
      </Modal>
    </OverlayLayerProvider>
  );
}

const styles = StyleSheet.create((theme) => ({
  overlay: {
    flex: 1,
    justifyContent: "flex-start",
    alignItems: "center",
    paddingTop: theme.spacing[12],
  },
  backdrop: {
    ...StyleSheet.absoluteFill,
    backgroundColor: "rgba(0, 0, 0, 0.5)",
  },
  backdropHighlight: {
    backgroundColor: "rgba(0, 0, 0, 0.5)",
  },
  panel: {
    width: 720,
    height: 580,
    maxWidth: "92%",
    maxHeight: "82%",
    borderWidth: theme.borderWidth[1],
    borderColor: theme.colors.border,
    borderRadius: theme.borderRadius.lg,
    overflow: "hidden",
    backgroundColor: theme.colors.surface0,
    ...theme.shadow.lg,
  },
  header: {
    paddingHorizontal: theme.spacing[4],
    paddingTop: theme.spacing[3],
    paddingBottom: theme.spacing[2],
    gap: theme.spacing[2],
    borderBottomWidth: theme.borderWidth[1],
    borderBottomColor: theme.colors.border,
  },
  searchRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: theme.spacing[2],
  },
  searchInputWrap: {
    flex: 1,
    minWidth: 0,
  },
  statusBar: {
    minHeight: 32,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: theme.spacing[2],
    paddingHorizontal: theme.spacing[4],
    paddingVertical: theme.spacing[1],
    backgroundColor: theme.colors.surface1,
    borderBottomWidth: theme.borderWidth[1],
    borderBottomColor: theme.colors.border,
  },
  statusMessages: {
    flex: 1,
    minWidth: 0,
    flexDirection: "row",
    flexWrap: "wrap",
    alignItems: "center",
    gap: theme.spacing[2],
  },
  statusText: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.foregroundMuted,
  },
  statusNote: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.foregroundExtraMuted,
  },
  statusWarning: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.statusWarning,
  },
  statusDanger: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.statusDanger,
  },
  results: {
    flex: 1,
  },
  resultsContent: {
    paddingVertical: theme.spacing[2],
  },
  emptyState: {
    paddingHorizontal: theme.spacing[4],
    paddingVertical: theme.spacing[8],
    alignItems: "center",
    gap: theme.spacing[3],
  },
  emptyText: {
    fontSize: theme.fontSize.base,
    color: theme.colors.foregroundMuted,
    textAlign: "center",
  },
  group: {
    marginBottom: theme.spacing[2],
  },
  groupHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: theme.spacing[2],
    paddingHorizontal: theme.spacing[4],
    paddingVertical: theme.spacing[1.5],
    backgroundColor: theme.colors.surface1,
    borderTopWidth: theme.borderWidth[1],
    borderBottomWidth: theme.borderWidth[1],
    borderColor: theme.colors.border,
  },
  groupTitleRow: {
    flex: 1,
    minWidth: 0,
    flexDirection: "row",
    alignItems: "center",
    gap: theme.spacing[2],
  },
  groupTitle: {
    fontSize: theme.fontSize.sm,
    fontWeight: theme.fontWeight.semibold,
    color: theme.colors.foreground,
    flexShrink: 1,
  },
  groupContext: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.foregroundMuted,
    flexShrink: 1,
  },
  hostBadge: {
    paddingHorizontal: theme.spacing[1.5],
    paddingVertical: theme.spacing[0.5],
    borderRadius: theme.borderRadius.base,
    backgroundColor: theme.colors.surface2,
    borderWidth: theme.borderWidth[1],
    borderColor: theme.colors.border,
  },
  hostBadgeText: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.foregroundMuted,
  },
  countPill: {
    paddingHorizontal: theme.spacing[1.5],
    paddingVertical: theme.spacing[0.5],
    borderRadius: theme.borderRadius.full,
    backgroundColor: theme.colors.surface2,
  },
  countPillText: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.foregroundMuted,
    fontWeight: theme.fontWeight.medium,
  },
  matchRowContainer: {
    position: "relative",
  },
  matchRow: {
    paddingHorizontal: theme.spacing[4],
    paddingVertical: theme.spacing[2],
    gap: theme.spacing[1],
    borderBottomWidth: theme.borderWidth[1],
    borderBottomColor: theme.colors.border,
  },
  matchRowActive: {
    backgroundColor: theme.colors.surfaceSelected,
  },
  matchMeta: {
    flexDirection: "row",
    alignItems: "center",
    gap: theme.spacing[2],
  },
  roleChip: {
    paddingHorizontal: theme.spacing[1.5],
    paddingVertical: 1,
    borderRadius: theme.borderRadius.base,
    backgroundColor: theme.colors.surface2,
  },
  roleChipUser: {
    backgroundColor: theme.colors.surface3,
  },
  roleChipText: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.foregroundMuted,
    fontWeight: theme.fontWeight.medium,
  },
  occurrenceBadge: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.foregroundExtraMuted,
  },
  snippetWrap: {
    minWidth: 0,
  },
  snippetText: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.foreground,
    lineHeight: 18,
  },
  snippetMatch: {
    backgroundColor: theme.colors.statusWarningTint,
    color: theme.colors.foreground,
    fontWeight: theme.fontWeight.semibold,
  },
  snippetFallback: {
    fontSize: theme.fontSize.sm,
    color: theme.colors.foregroundExtraMuted,
    fontStyle: "italic",
  },
}));
