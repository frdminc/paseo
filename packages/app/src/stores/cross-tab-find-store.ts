import { MAX_CHAT_SEARCH_QUERY_LENGTH } from "@getpaseo/protocol/messages";
import { create } from "zustand";

export type CrossTabFindScope = "workspace" | "all";

export interface ChatFindJumpDestination {
  serverId: string;
  agentId: string;
  workspaceKey: string;
  tabId: string;
}

export interface PendingChatFindJump extends ChatFindJumpDestination {
  query: string;
  /** `null` opens single-tab Find with `query` without jumping to a specific seq. */
  seq: number | null;
  epoch: string | null;
  requestedAt: number;
}

export const PENDING_CHAT_FIND_JUMP_TTL_MS = 15_000;

export function clipWithoutSplittingSurrogate(text: string, start: number, end: number): string {
  let safeStart = start;
  let safeEnd = end;
  if (safeStart > 0 && safeStart < text.length) {
    const code = text.charCodeAt(safeStart);
    if (code >= 0xdc00 && code <= 0xdfff) safeStart += 1;
  }
  if (safeEnd > safeStart && safeEnd < text.length) {
    const code = text.charCodeAt(safeEnd - 1);
    if (code >= 0xd800 && code <= 0xdbff) safeEnd -= 1;
  }
  return text.slice(safeStart, safeEnd);
}

export function clampChatSearchQuery(
  query: string,
  maxLength = MAX_CHAT_SEARCH_QUERY_LENGTH,
): string {
  if (query.length <= maxLength) return query;
  return clipWithoutSplittingSurrogate(query, 0, maxLength);
}

interface CrossTabFindState {
  open: boolean;
  scope: CrossTabFindScope;
  query: string;
  pendingJump: PendingChatFindJump | null;
  openFind: (options?: { scope?: CrossTabFindScope; query?: string }) => void;
  closeFind: () => void;
  setScope: (scope: CrossTabFindScope) => void;
  setQuery: (query: string) => void;
  requestJump: (jump: Omit<PendingChatFindJump, "requestedAt">, now?: number) => void;
  consumeJump: (destination: ChatFindJumpDestination, now?: number) => PendingChatFindJump | null;
  clearJump: () => void;
  clearJumpIfDestinationDiffers: (destination: {
    workspaceKey: string;
    tabId?: string | null;
  }) => void;
}

export const useCrossTabFindStore = create<CrossTabFindState>((set, get) => ({
  open: false,
  scope: "workspace",
  query: "",
  pendingJump: null,

  openFind: (options) =>
    set((state) => ({
      open: true,
      scope: options?.scope ?? state.scope,
      query: options?.query !== undefined ? clampChatSearchQuery(options.query) : state.query,
      pendingJump: null,
    })),

  closeFind: () => set({ open: false }),

  setScope: (scope) => set({ scope }),

  setQuery: (query) => set({ query: clampChatSearchQuery(query) }),

  requestJump: (jump, now = Date.now()) =>
    set({
      pendingJump: {
        ...jump,
        query: clampChatSearchQuery(jump.query),
        requestedAt: now,
      },
    }),

  consumeJump: (destination, now = Date.now()) => {
    const pending = get().pendingJump;
    if (!pending) return null;
    if (now - pending.requestedAt > PENDING_CHAT_FIND_JUMP_TTL_MS) {
      set({ pendingJump: null });
      return null;
    }
    if (
      pending.serverId !== destination.serverId ||
      pending.agentId !== destination.agentId ||
      pending.workspaceKey !== destination.workspaceKey ||
      pending.tabId !== destination.tabId
    ) {
      return null;
    }
    set({ pendingJump: null });
    return pending;
  },

  clearJump: () => set({ pendingJump: null }),

  clearJumpIfDestinationDiffers: (destination) => {
    const pending = get().pendingJump;
    if (!pending) return;
    if (
      pending.workspaceKey !== destination.workspaceKey ||
      (destination.tabId != null && pending.tabId !== destination.tabId)
    ) {
      set({ pendingJump: null });
    }
  },
}));
