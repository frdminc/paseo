import type { AgentTimelineSearchPayload } from "@getpaseo/client/internal/daemon-client";
import { MAX_CHAT_SEARCH_QUERY_LENGTH } from "@getpaseo/protocol/messages";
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
  epoch: string;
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
  unsupportedTabCount: number;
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
  const parts = clamped.split(/\s+/).filter(Boolean);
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

function matchIdentity(entry: CrossTabFlatMatch): string {
  return `${entry.target.key}:${entry.match.seq}:${entry.match.role}`;
}

interface ActiveSearchJob {
  runId: number;
  signal: AbortSignal;
  targets: readonly CrossTabSearchTarget[];
  query: string;
  nextIndex: number;
  groupsByIndex: Map<number, CrossTabTabResultGroup>;
  completedTabs: number;
  failedTabs: number;
  hasTruncatedTabs: boolean;
}

const INITIAL_SNAPSHOT: CrossTabFindSnapshot = {
  query: "",
  scope: "workspace",
  resolved: false,
  phase: "idle",
  totalTabs: 0,
  completedTabs: 0,
  disconnectedTabCount: 0,
  unsupportedTabCount: 0,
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
  private inFlightCount = 0;
  private activeJob: ActiveSearchJob | null = null;
  private selectedMatchKey: string | null = null;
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
    this.activeJob = null;
    this.runId += 1;
    this.abort.abort();
    this.abort = new AbortController();
    clearTimeout(this.timer);
  };

  readonly reset = () => {
    this.cancel();
    this.selectedMatchKey = null;
    if (this.state === INITIAL_SNAPSHOT) return;
    this.state = INITIAL_SNAPSHOT;
    this.listeners.forEach((listener) => listener());
  };

  readonly start = (scope: CrossTabFindScope, query: string, immediate = false) => {
    this.cancel();
    this.selectedMatchKey = null;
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
        unsupportedTabCount: resolved.unsupportedTabCount,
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
      unsupportedTabCount: resolved.unsupportedTabCount,
      failedTabs: 0,
      hasTruncatedTabs: false,
      totalMatchCount: 0,
      groups: [],
      flatMatches: [],
      activeFlatIndex: 0,
    });

    if (resolved.targets.length === 0) return;

    const execute = () => {
      if (signal.aborted || activeRunId !== this.runId) return;
      this.activeJob = {
        runId: activeRunId,
        signal,
        targets: resolved.targets,
        query: trimmed,
        nextIndex: 0,
        groupsByIndex: new Map(),
        completedTabs: 0,
        failedTabs: 0,
        hasTruncatedTabs: false,
      };
      this.pump();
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
    this.selectedMatchKey = matchIdentity(this.state.flatMatches[nextIndex]!);
    this.publish({ activeFlatIndex: nextIndex });
  };

  readonly selectIndex = (index: number) => {
    const total = this.state.flatMatches.length;
    if (total === 0) return;
    const clamped = Math.max(0, Math.min(index, total - 1));
    this.selectedMatchKey = matchIdentity(this.state.flatMatches[clamped]!);
    if (clamped !== this.state.activeFlatIndex) {
      this.publish({ activeFlatIndex: clamped });
    }
  };

  readonly getSelectedMatch = (): CrossTabFlatMatch | null => {
    return this.state.flatMatches[this.state.activeFlatIndex] ?? null;
  };

  private publishJobProgress(job: ActiveSearchJob, phase: "searching" | "ready") {
    if (job.runId !== this.runId || job.signal.aborted) return;
    const groups = Array.from(job.groupsByIndex.entries())
      .sort(([a], [b]) => a - b)
      .map(([, group]) => group);
    const flatMatches = flattenGroups(groups);
    const totalMatchCount = groups.reduce((sum, group) => sum + group.totalMatches, 0);
    let activeFlatIndex = 0;
    if (flatMatches.length > 0 && this.selectedMatchKey !== null) {
      const preserved = flatMatches.findIndex(
        (item) => matchIdentity(item) === this.selectedMatchKey,
      );
      activeFlatIndex =
        preserved >= 0 ? preserved : Math.min(this.state.activeFlatIndex, flatMatches.length - 1);
    }
    this.publish({
      phase,
      completedTabs: job.completedTabs,
      failedTabs: job.failedTabs,
      hasTruncatedTabs: job.hasTruncatedTabs,
      totalMatchCount,
      groups,
      flatMatches,
      activeFlatIndex,
    });
  }

  private pump(): void {
    while (this.inFlightCount < this.concurrency && this.activeJob !== null) {
      const job = this.activeJob;
      if (job.signal.aborted || job.runId !== this.runId) {
        this.activeJob = null;
        break;
      }
      if (job.nextIndex >= job.targets.length) {
        break;
      }
      const index = job.nextIndex;
      job.nextIndex += 1;
      const target = job.targets[index]!;
      this.inFlightCount += 1;
      void this.executeJobTarget(job, index, target);
    }
  }

  private async executeJobTarget(
    job: ActiveSearchJob,
    index: number,
    target: CrossTabSearchTarget,
  ): Promise<void> {
    try {
      const result = await this.searchOneTab(target, job.query, job.signal, job.runId);
      if (job.signal.aborted || job.runId !== this.runId) return;
      if (result.truncated) job.hasTruncatedTabs = true;
      if (result.matches.length > 0) {
        job.groupsByIndex.set(index, {
          target,
          totalMatches: result.matches.reduce((sum, item) => sum + item.count, 0),
          truncated: result.truncated,
          matches: result.matches,
        });
      }
      job.completedTabs += 1;
      const done = job.completedTabs >= job.targets.length;
      if (done && this.activeJob === job) {
        this.activeJob = null;
      }
      this.publishJobProgress(job, done ? "ready" : "searching");
    } catch {
      if (job.signal.aborted || job.runId !== this.runId) return;
      job.failedTabs += 1;
      job.completedTabs += 1;
      const done = job.completedTabs >= job.targets.length;
      if (done && this.activeJob === job) {
        this.activeJob = null;
      }
      this.publishJobProgress(job, done ? "ready" : "searching");
    } finally {
      this.inFlightCount -= 1;
      this.pump();
    }
  }

  private nextSearchCursor(
    cursor: number | undefined,
    payload: AgentTimelineSearchPayload,
    matchCount: number,
  ): { cursor: number | undefined; truncated: boolean } {
    const advances =
      payload.nextCursor !== null &&
      payload.locations.length > 0 &&
      (cursor === undefined || payload.nextCursor > cursor);
    if (advances && payload.nextCursor !== null) {
      if (matchCount >= this.maxLocationsPerTab) {
        return { cursor: undefined, truncated: true };
      }
      return { cursor: payload.nextCursor, truncated: false };
    }
    return {
      cursor: undefined,
      truncated: payload.nextCursor !== null && matchCount >= this.maxLocationsPerTab,
    };
  }

  private async searchOneTab(
    target: CrossTabSearchTarget,
    query: string,
    signal: AbortSignal,
    runId: number,
  ): Promise<{ matches: CrossTabMatchItem[]; truncated: boolean }> {
    const matches: CrossTabMatchItem[] = [];
    let cursor: number | undefined;
    let truncated = false;
    let expectedEpoch: string | null = null;
    do {
      const payload = await this.operations.searchTab(target, query, cursor, signal);
      if (signal.aborted || runId !== this.runId) return { matches, truncated };
      if (expectedEpoch !== null && payload.epoch !== expectedEpoch) {
        throw new Error("Timeline epoch changed during search");
      }
      expectedEpoch = payload.epoch;
      for (const location of payload.locations) {
        if (matches.length >= this.maxLocationsPerTab) {
          return { matches, truncated: true };
        }
        const snippet =
          location.snippet?.trim() ||
          this.operations.fallbackSnippet?.(target, location.seq, location.role, query) ||
          null;
        matches.push({
          epoch: payload.epoch,
          seq: location.seq,
          role: location.role,
          // COMPAT(timelineSearchCount): hosts before v0.9.0 send no count; remove after 2027-09-22.
          count: location.count ?? 1,
          snippet,
        });
      }
      const next = this.nextSearchCursor(cursor, payload, matches.length);
      if (next.truncated) truncated = true;
      cursor = next.cursor;
    } while (cursor !== undefined);
    return { matches, truncated };
  }
}
