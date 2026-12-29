import { MAX_CHAT_SEARCH_QUERY_LENGTH } from "@getpaseo/protocol/messages";
import { beforeEach, describe, expect, it } from "vitest";
import { PENDING_CHAT_FIND_JUMP_TTL_MS, useCrossTabFindStore } from "./cross-tab-find-store";

beforeEach(() => {
  useCrossTabFindStore.setState({
    open: false,
    scope: "workspace",
    query: "",
    pendingJump: null,
  });
});

describe("useCrossTabFindStore", () => {
  it("opens with optional scope and query overrides and preserves defaults otherwise", () => {
    useCrossTabFindStore.getState().openFind({ query: "needle" });
    expect(useCrossTabFindStore.getState()).toMatchObject({
      open: true,
      scope: "workspace",
      query: "needle",
    });

    useCrossTabFindStore.getState().openFind({ scope: "all" });
    expect(useCrossTabFindStore.getState()).toMatchObject({
      open: true,
      scope: "all",
      query: "needle",
    });

    useCrossTabFindStore.getState().closeFind();
    expect(useCrossTabFindStore.getState().open).toBe(false);
    expect(useCrossTabFindStore.getState().query).toBe("needle");
  });

  it("consumes matching jumps only for the exact four-field destination and leaves others intact", () => {
    useCrossTabFindStore.getState().requestJump(
      {
        serverId: "srv-a",
        agentId: "agent-1",
        workspaceKey: "srv-a:ws-1",
        tabId: "tab-1",
        query: "hello",
        seq: 42,
        epoch: "epoch-1",
      },
      1_000,
    );

    expect(
      useCrossTabFindStore.getState().consumeJump(
        {
          serverId: "srv-b",
          agentId: "agent-1",
          workspaceKey: "srv-a:ws-1",
          tabId: "tab-1",
        },
        1_500,
      ),
    ).toBeNull();
    expect(
      useCrossTabFindStore.getState().consumeJump(
        {
          serverId: "srv-a",
          agentId: "agent-2",
          workspaceKey: "srv-a:ws-1",
          tabId: "tab-1",
        },
        1_500,
      ),
    ).toBeNull();
    // Same host/agent in a different workspace or duplicate tab must not consume the jump.
    expect(
      useCrossTabFindStore.getState().consumeJump(
        {
          serverId: "srv-a",
          agentId: "agent-1",
          workspaceKey: "srv-a:ws-2",
          tabId: "tab-1",
        },
        1_500,
      ),
    ).toBeNull();
    expect(
      useCrossTabFindStore.getState().consumeJump(
        {
          serverId: "srv-a",
          agentId: "agent-1",
          workspaceKey: "srv-a:ws-1",
          tabId: "tab-copy",
        },
        1_500,
      ),
    ).toBeNull();
    expect(useCrossTabFindStore.getState().pendingJump).not.toBeNull();

    expect(
      useCrossTabFindStore.getState().consumeJump(
        {
          serverId: "srv-a",
          agentId: "agent-1",
          workspaceKey: "srv-a:ws-1",
          tabId: "tab-1",
        },
        2_000,
      ),
    ).toEqual({
      serverId: "srv-a",
      agentId: "agent-1",
      workspaceKey: "srv-a:ws-1",
      tabId: "tab-1",
      query: "hello",
      seq: 42,
      epoch: "epoch-1",
      requestedAt: 1_000,
    });
    expect(useCrossTabFindStore.getState().pendingJump).toBeNull();
  });

  it("clears pending jumps on superseding workspace/tab navigation and reopening find", () => {
    useCrossTabFindStore.getState().requestJump(
      {
        serverId: "srv-a",
        agentId: "agent-1",
        workspaceKey: "srv-a:ws-1",
        tabId: "tab-1",
        query: "hello",
        seq: 42,
        epoch: "epoch-1",
      },
      1_000,
    );

    useCrossTabFindStore
      .getState()
      .clearJumpIfDestinationDiffers({ workspaceKey: "srv-a:ws-1", tabId: "tab-1" });
    expect(useCrossTabFindStore.getState().pendingJump).not.toBeNull();

    useCrossTabFindStore
      .getState()
      .clearJumpIfDestinationDiffers({ workspaceKey: "srv-a:ws-1", tabId: "tab-other" });
    expect(useCrossTabFindStore.getState().pendingJump).toBeNull();

    useCrossTabFindStore.getState().requestJump(
      {
        serverId: "srv-a",
        agentId: "agent-1",
        workspaceKey: "srv-a:ws-1",
        tabId: "tab-1",
        query: "hello",
        seq: 42,
        epoch: "epoch-1",
      },
      1_000,
    );

    useCrossTabFindStore.getState().clearJumpIfDestinationDiffers({ workspaceKey: "srv-a:ws-2" });
    expect(useCrossTabFindStore.getState().pendingJump).toBeNull();

    useCrossTabFindStore.getState().requestJump(
      {
        serverId: "srv-a",
        agentId: "agent-1",
        workspaceKey: "srv-a:ws-1",
        tabId: "tab-1",
        query: "hello",
        seq: 42,
        epoch: "epoch-1",
      },
      1_000,
    );
    useCrossTabFindStore.getState().openFind({ query: "new" });
    expect(useCrossTabFindStore.getState().pendingJump).toBeNull();
  });

  it("expires stale jumps beyond TTL", () => {
    useCrossTabFindStore.getState().requestJump(
      {
        serverId: "srv-a",
        agentId: "agent-1",
        workspaceKey: "srv-a:ws-1",
        tabId: "tab-1",
        query: "hello",
        seq: 42,
        epoch: "epoch-1",
      },
      1_000,
    );

    expect(
      useCrossTabFindStore.getState().consumeJump(
        {
          serverId: "srv-a",
          agentId: "agent-1",
          workspaceKey: "srv-a:ws-1",
          tabId: "tab-1",
        },
        1_000 + PENDING_CHAT_FIND_JUMP_TTL_MS + 1,
      ),
    ).toBeNull();
    expect(useCrossTabFindStore.getState().pendingJump).toBeNull();
  });

  it("clamps oversized queries without splitting UTF-16 surrogate pairs", () => {
    const straddlingEmoji = `${"a".repeat(MAX_CHAT_SEARCH_QUERY_LENGTH - 1)}😀tail`;
    useCrossTabFindStore.getState().openFind({ query: straddlingEmoji });
    const stored = useCrossTabFindStore.getState().query;
    expect(stored.length).toBe(MAX_CHAT_SEARCH_QUERY_LENGTH - 1);
    expect(stored).not.toMatch(
      /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/,
    );
  });
});
