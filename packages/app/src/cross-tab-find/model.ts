import type { AgentTimelineSearchPayload } from "@getpaseo/client/internal/daemon-client";
import {
  MAX_CHAT_SEARCH_QUERY_LENGTH,
  MAX_CHAT_SEARCH_QUERY_TOKENS,
} from "@getpaseo/protocol/messages";
import {
  clampChatSearchQuery,
  clipWithoutSplittingSurrogate,
  type CrossTabFindScope,
} from "@/stores/cross-tab-find-store";
import type { CrossTabSearchTarget, ResolvedCrossTabTargets } from "./targets";

export const CROSS_TAB_DEBOUNCE_MS = 180;
export const CROSS_TAB_CONCURRENCY = 6;
export const CROSS_TAB_MAX_LOCATIONS_PER_TAB = 50;
export const SNIPPET_FALLBACK_MAX_CHARS = 160;
const SNIPPET_FALLBACK_LEAD_CHARS = 50;

export interface CrossTabMatchItem {
  seq: number;
  role: "user" | "assistant";
  count: number;
  snippet: string | null;
}

export interface CrossTabTabResultGroup {
  target: CrossTabSearchTarget;
  totalMatches: number;
  truncated: boolean;
  matches: CrossTabMatchItem[];
}

export interface CrossTabFlatMatch {
  target: CrossTabSearchTarget;
  match: CrossTabMatchItem;
}

export interface CrossTabFindSnapshot {
  query: string;
  scope: CrossTabFindScope;
  resolved: boolean;
  phase: "idle" | "searching" | "ready";
  totalTabs: number;
  completedTabs: number;
  disconnectedTabCount: number;
  failedTabs: number;
  hasTruncatedTabs: boolean;
  totalMatchCount: number;
  groups: CrossTabTabResultGroup[];
  flatMatches: CrossTabFlatMatch[];
  activeFlatIndex: number;
}

export interface CrossTabFindOperations {
  resolveTargets: (scope: CrossTabFindScope) => ResolvedCrossTabTargets;
  searchTab: (
    target: CrossTabSearchTarget,
    query: string,
    cursor?: number,
    signal?: AbortSignal,
  ) => Promise<AgentTimelineSearchPayload>;
  fallbackSnippet?: (
    target: CrossTabSearchTarget,
    seq: number,
    role: "user" | "assistant",
    query: string,
  ) => string | null;
  debounceMs?: number;
  concurrency?: number;
  maxLocationsPerTab?: number;
}

export interface HighlightSegment {
  text: string;
  match: boolean;
}

function escapeRegExp(part: string): string {
  return part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function buildHighlightPattern(query: string): RegExp | null {
  const clamped = clampChatSearchQuery(query.trim(), MAX_CHAT_SEARCH_QUERY_LENGTH);
  if (!clamped) return null;
  const parts = clamped.split(/\s+/).filter(Boolean).slice(0, MAX_CHAT_SEARCH_QUERY_TOKENS);
  if (parts.length === 0) return null;
  try {
    return new RegExp(parts.map(escapeRegExp).join("\\s+"), "giu");
  } catch {
    return null;
  }
}

/** Extracts a surrogate-pair-safe preview snippet around the first query match. */
export function extractFallbackSnippet(
  text: string,
  query: string,
  maxChars = SNIPPET_FALLBACK_MAX_CHARS,
): string | null {
  const normalized = text.replace(/\s+/g, " ").trim();
  if (!normalized) return null;
  if (normalized.length <= maxChars) return normalized;
  const pattern = buildHighlightPattern(query);
  const match = pattern?.exec(normalized);
  if (!match) {
    return `${clipWithoutSplittingSurrogate(normalized, 0, maxChars - 1).trimEnd()}…`;
  }
  const leadBudget = Math.max(0, Math.min(SNIPPET_FALLBACK_LEAD_CHARS, maxChars - match[0].length));
  let start = Math.max(0, match.index - leadBudget);
  const windowChars = Math.max(maxChars, Math.min(match[0].length, MAX_CHAT_SEARCH_QUERY_LENGTH));
  const end = Math.min(normalized.length, start + windowChars);
  if (end - start < maxChars && start > 0) {
    start = Math.max(0, end - maxChars);
  }
  const body = clipWithoutSplittingSurrogate(normalized, start, end).trim();
  return `${start > 0 ? "…" : ""}${body}${end < normalized.length ? "…" : ""}`;
}

/** Splits `text` into plain/matched spans for safe React rendering without HTML injection. */
export function findHighlightSegments(text: string, query: string): HighlightSegment[] {
  if (!text) return [{ text, match: false }];
  const pattern = buildHighlightPattern(query);
  if (!pattern) return [{ text, match: false }];
  const segments: HighlightSegment[] = [];
  let cursor = 0;
  for (const match of text.matchAll(pattern)) {
    const start = match.index ?? 0;
    const end = start + match[0].length;
    if (end <= start) continue;
    if (start > cursor) {
      segments.push({ text: text.slice(cursor, start), match: false });
    }
    segments.push({ text: text.slice(start, end), match: true });
    cursor = end;
  }
  if (cursor < text.length) {
    segments.push({ text: text.slice(cursor), match: false });
  }
  return segments.length > 0 ? segments : [{ text, match: false }];
}

function flattenGroups(groups: readonly CrossTabTabResultGroup[]): CrossTabFlatMatch[] {
  const flat: CrossTabFlatMatch[] = [];
  for (const group of groups) {
    for (const match of group.matches) {
      flat.push({ target: group.target, match });
    }
  }
  return flat;
}

const INITIAL_SNAPSHOT: CrossTabFindSnapshot = {
  query: "",
  scope: "workspace",
  resolved: false,
  phase: "idle",
  totalTabs: 0,
  completedTabs: 0,
  disconnectedTabCount: 0,
  failedTabs: 0,
  hasTruncatedTabs: false,
  totalMatchCount: 0,
  groups: [],
  flatMatches: [],
  activeFlatIndex: 0,
};

export class CrossTabFindModel {
  private state: CrossTabFindSnapshot = INITIAL_SNAPSHOT;
  private listeners = new Set<() => void>();
  private abort = new AbortController();
  private timer: ReturnType<typeof setTimeout> | undefined;
  private runId = 0;
  private readonly debounceMs: number;
  private readonly concurrency: number;
  private readonly maxLocationsPerTab: number;

  constructor(private readonly operations: CrossTabFindOperations) {
    this.debounceMs = operations.debounceMs ?? CROSS_TAB_DEBOUNCE_MS;
    this.concurrency = Math.max(1, operations.concurrency ?? CROSS_TAB_CONCURRENCY);
    this.maxLocationsPerTab = Math.max(
      1,
      operations.maxLocationsPerTab ?? CROSS_TAB_MAX_LOCATIONS_PER_TAB,
    );
  }

  readonly getSnapshot = () => this.state;

  readonly subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  private publish(change: Partial<CrossTabFindSnapshot>) {
    this.state = { ...this.state, ...change };
    this.listeners.forEach((listener) => listener());
  }

  readonly cancel = () => {
    this.runId += 1;
    this.abort.abort();
    this.abort = new AbortController();
    clearTimeout(this.timer);
  };

  readonly reset = () => {
    this.cancel();
    if (this.state === INITIAL_SNAPSHOT) return;
    this.state = INITIAL_SNAPSHOT;
    this.listeners.forEach((listener) => listener());
  };

  readonly start = (scope: CrossTabFindScope, query: string, immediate = false) => {
    this.cancel();
    const boundedQuery = clampChatSearchQuery(query);
    const trimmed = clampChatSearchQuery(boundedQuery.trim());
    if (!trimmed) {
      const resolved = this.operations.resolveTargets(scope);
      this.publish({
        query: boundedQuery,
        scope,
        resolved: true,
        phase: "idle",
        totalTabs: resolved.targets.length,
        completedTabs: 0,
        disconnectedTabCount: resolved.disconnectedTabCount,
        failedTabs: 0,
        hasTruncatedTabs: false,
        totalMatchCount: 0,
        groups: [],
        flatMatches: [],
        activeFlatIndex: 0,
      });
      return;
    }

    const resolved = this.operations.resolveTargets(scope);
    const activeRunId = this.runId;
    const signal = this.abort.signal;
    this.publish({
      query: boundedQuery,
      scope,
      resolved: true,
      phase: resolved.targets.length > 0 ? "searching" : "ready",
      totalTabs: resolved.targets.length,
      completedTabs: 0,
      disconnectedTabCount: resolved.disconnectedTabCount,
      failedTabs: 0,
      hasTruncatedTabs: false,
      totalMatchCount: 0,
      groups: [],
      flatMatches: [],
      activeFlatIndex: 0,
    });

    if (resolved.targets.length === 0) return;

    const execute = () => {
      void this.runSearch(activeRunId, signal, resolved.targets, trimmed);
    };
    if (immediate || this.debounceMs <= 0) {
      execute();
    } else {
      this.timer = setTimeout(execute, this.debounceMs);
    }
  };

  readonly retry = () => {
    this.start(this.state.scope, this.state.query, true);
  };

  readonly moveSelection = (delta: 1 | -1) => {
    const total = this.state.flatMatches.length;
    if (total === 0) return;
    const nextIndex = (this.state.activeFlatIndex + delta + total) % total;
    this.publish({ activeFlatIndex: nextIndex });
  };

  readonly selectIndex = (index: number) => {
    const total = this.state.flatMatches.length;
    if (total === 0) return;
    const clamped = Math.max(0, Math.min(index, total - 1));
    if (clamped !== this.state.activeFlatIndex) {
      this.publish({ activeFlatIndex: clamped });
    }
  };

  readonly getSelectedMatch = (): CrossTabFlatMatch | null => {
    return this.state.flatMatches[this.state.activeFlatIndex] ?? null;
  };

  private async runSearch(
    runId: number,
    signal: AbortSignal,
    targets: readonly CrossTabSearchTarget[],
    query: string,
  ): Promise<void> {
    const groupsByIndex = new Map<number, CrossTabTabResultGroup>();
    let nextIndex = 0;
    let completedTabs = 0;
    let failedTabs = 0;
    let hasTruncatedTabs = false;

    const publishProgress = (phase: "searching" | "ready") => {
      if (runId !== this.runId || signal.aborted) return;
      const groups = Array.from(groupsByIndex.entries())
        .sort(([a], [b]) => a - b)
        .map(([, group]) => group);
      const flatMatches = flattenGroups(groups);
      const totalMatchCount = groups.reduce((sum, group) => sum + group.totalMatches, 0);
      const activeFlatIndex =
        flatMatches.length === 0 ? 0 : Math.min(this.state.activeFlatIndex, flatMatches.length - 1);
      this.publish({
        phase,
        completedTabs,
        failedTabs,
        hasTruncatedTabs,
        totalMatchCount,
        groups,
        flatMatches,
        activeFlatIndex,
      });
    };

    const worker = async () => {
      while (!signal.aborted && runId === this.runId) {
        const index = nextIndex;
        nextIndex += 1;
        if (index >= targets.length) return;
        const target = targets[index]!;
        try {
          const result = await this.searchOneTab(target, query, signal);
          if (signal.aborted || runId !== this.runId) return;
          if (result.truncated) hasTruncatedTabs = true;
          if (result.matches.length > 0) {
            groupsByIndex.set(index, {
              target,
              totalMatches: result.matches.reduce((sum, item) => sum + item.count, 0),
              truncated: result.truncated,
              matches: result.matches,
            });
          }
        } catch {
          if (signal.aborted || runId !== this.runId) return;
          failedTabs += 1;
        }
        completedTabs += 1;
        publishProgress(completedTabs >= targets.length ? "ready" : "searching");
      }
    };

    const workerCount = Math.min(this.concurrency, targets.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));
    if (!signal.aborted && runId === this.runId) {
      publishProgress("ready");
    }
  }

  private async searchOneTab(
    target: CrossTabSearchTarget,
    query: string,
    signal: AbortSignal,
  ): Promise<{ matches: CrossTabMatchItem[]; truncated: boolean }> {
    const matches: CrossTabMatchItem[] = [];
    let cursor: number | undefined;
    let truncated = false;
    do {
      const payload = await this.operations.searchTab(target, query, cursor, signal);
      if (signal.aborted) return { matches, truncated };
      for (const location of payload.locations) {
        if (matches.length >= this.maxLocationsPerTab) {
          truncated = true;
          return { matches, truncated };
        }
        const snippet =
          location.snippet?.trim() ||
          this.operations.fallbackSnippet?.(target, location.seq, location.role, query) ||
          null;
        matches.push({
          seq: location.seq,
          role: location.role,
          // COMPAT(timelineSearchCount): hosts before v0.9.0 send no count; remove after 2027-09-22.
          count: location.count ?? 1,
          snippet,
        });
      }
      const advances =
        payload.nextCursor !== null &&
        payload.locations.length > 0 &&
        (cursor === undefined || payload.nextCursor > cursor);
      if (advances && payload.nextCursor !== null) {
        if (matches.length >= this.maxLocationsPerTab) {
          truncated = true;
          break;
        }
        cursor = payload.nextCursor;
      } else {
        if (payload.nextCursor !== null && matches.length >= this.maxLocationsPerTab) {
          truncated = true;
        }
        cursor = undefined;
      }
    } while (cursor !== undefined);
    return { matches, truncated };
  }
}
