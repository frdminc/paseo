import { MAX_CHAT_SEARCH_QUERY_LENGTH } from "@getpaseo/protocol/messages";
import { describe, expect, it } from "vitest";
import type { AgentTimelineSearchPayload } from "@getpaseo/client/internal/daemon-client";
import { CrossTabFindModel, extractFallbackSnippet, findHighlightSegments } from "./model";
import type { CrossTabSearchTarget } from "./targets";

function target(id: string, title = id): CrossTabSearchTarget {
  return {
    key: `srv:${id}`,
    serverId: "srv",
    serverLabel: "Mac",
    workspaceId: "ws",
    workspaceKey: "srv:ws",
    workspaceName: "Main",
    tabId: `tab-${id}`,
    agentId: id,
    agentTitle: title,
    isCurrentWorkspace: true,
    isCurrentTab: id === "a1",
  };
}

function payload(
  agentId: string,
  locations: AgentTimelineSearchPayload["locations"],
  nextCursor: number | null = null,
): AgentTimelineSearchPayload {
  return {
    requestId: `req-${agentId}`,
    agentId,
    epoch: "epoch-1",
    locations,
    nextCursor,
    error: null,
  };
}

describe("findHighlightSegments", () => {
  it("highlights multi-word whitespace-normalized case-insensitive matches safely", () => {
    expect(findHighlightSegments("See Hello   World here and hello world.", "hello world")).toEqual(
      [
        { text: "See ", match: false },
        { text: "Hello   World", match: true },
        { text: " here and ", match: false },
        { text: "hello world", match: true },
        { text: ".", match: false },
      ],
    );
  });

  it("returns original text when query is blank", () => {
    expect(findHighlightSegments("plain text", "   ")).toEqual([
      { text: "plain text", match: false },
    ]);
  });

  it("never throws V8 RegExp stack overflow on multi-thousand-token queries", () => {
    const hugeQuery = Array.from({ length: 5000 }, () => "a").join(" ");
    expect(() => findHighlightSegments("some text with a b c", hugeQuery)).not.toThrow();
    expect(findHighlightSegments("no match here", hugeQuery)).toEqual([
      { text: "no match here", match: false },
    ]);
  });

  it("matches all tokens within 512 chars without silent 64-token truncation", () => {
    const onlySixtyFour = Array.from({ length: 64 }, () => "a").join(" ");
    const withMissing = `${onlySixtyFour} missing`;
    expect(findHighlightSegments(onlySixtyFour, withMissing)).toEqual([
      { text: onlySixtyFour, match: false },
    ]);
    expect(findHighlightSegments(withMissing, withMissing)).toEqual([
      { text: withMissing, match: true },
    ]);
  });
});

describe("extractFallbackSnippet", () => {
  it("slices around matches past 160 chars without splitting surrogate pairs and keeps >110-char tokens intact", () => {
    const emojiWall = `${"a".repeat(158)}😀${"b".repeat(80)}`;
    const headClip = extractFallbackSnippet(emojiWall, "unmatched_query");
    expect(headClip).not.toMatch(
      /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/,
    );

    const longToken = `https://example.com/path/${"q".repeat(115)}`;
    const deepMatch = `${"intro ".repeat(40)}😀 ${longToken} 😀${"outro ".repeat(30)}`;
    const snippet = extractFallbackSnippet(deepMatch, longToken);
    expect(snippet).toContain(longToken);
    expect(snippet).not.toMatch(
      /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/,
    );
  });
});

describe("CrossTabFindModel", () => {
  it("streams results in target order, respects concurrency cap, and supports fallback snippets", async () => {
    let inFlight = 0;
    let peak = 0;
    const targets = [target("a1"), target("a2"), target("a3"), target("a4")];
    const model = new CrossTabFindModel({
      debounceMs: 0,
      concurrency: 2,
      resolveTargets: () => ({ targets, disconnectedTabCount: 1, unsupportedTabCount: 0 }),
      async searchTab(t) {
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        await new Promise((resolve) => setTimeout(resolve, 10));
        inFlight -= 1;
        if (t.agentId === "a2") throw new Error("boom");
        if (t.agentId === "a3") return payload(t.agentId, []);
        if (t.agentId === "a4") {
          return payload(t.agentId, [{ seq: 8, role: "user", count: 2 }]);
        }
        return payload(t.agentId, [
          { seq: 3, role: "assistant", count: 1, snippet: "found needle here" },
        ]);
      },
      fallbackSnippet: (t, seq, _role, q) =>
        t.agentId === "a4" && seq === 8 ? `local fallback (${q})` : null,
    });

    model.start("workspace", "needle", true);
    await expect.poll(() => model.getSnapshot().phase).toBe("ready");

    expect(peak).toBeLessThanOrEqual(2);
    const snap = model.getSnapshot();
    expect(snap.totalTabs).toBe(4);
    expect(snap.completedTabs).toBe(4);
    expect(snap.disconnectedTabCount).toBe(1);
    expect(snap.failedTabs).toBe(1);
    expect(snap.totalMatchCount).toBe(3);
    expect(snap.groups.map((g) => g.target.agentId)).toEqual(["a1", "a4"]);
    expect(snap.groups[0]?.matches[0]?.snippet).toBe("found needle here");
    expect(snap.groups[1]?.matches[0]?.snippet).toBe("local fallback (needle)");

    model.moveSelection(1);
    expect(model.getSelectedMatch()?.target.agentId).toBe("a4");
    model.moveSelection(1);
    expect(model.getSelectedMatch()?.target.agentId).toBe("a1");
    model.moveSelection(-1);
    expect(model.getSelectedMatch()?.target.agentId).toBe("a4");

    model.reset();
    expect(model.getSnapshot()).toMatchObject({
      query: "",
      resolved: false,
      phase: "idle",
      groups: [],
      flatMatches: [],
      totalMatchCount: 0,
    });
  });

  it("clamps oversized queries before dispatching searchTab RPCs and stops non-advancing pagination cursors", async () => {
    const seenQueries: string[] = [];
    let rpcCalls = 0;
    const model = new CrossTabFindModel({
      debounceMs: 0,
      resolveTargets: () => ({
        targets: [target("a1")],
        disconnectedTabCount: 0,
        unsupportedTabCount: 0,
      }),
      async searchTab(_t, q, cursor) {
        seenQueries.push(q);
        rpcCalls += 1;
        if (cursor === undefined) {
          return payload("a1", [{ seq: 5, role: "assistant", count: 1, snippet: "hit" }], 5);
        }
        // Misbehaving daemon returns the exact same non-advancing cursor 5:
        return payload("a1", [{ seq: 5, role: "assistant", count: 1, snippet: "dup" }], 5);
      },
    });

    model.start("workspace", "q".repeat(MAX_CHAT_SEARCH_QUERY_LENGTH + 200), true);
    await expect.poll(() => model.getSnapshot().phase).toBe("ready");
    expect(seenQueries[0]?.length).toBe(MAX_CHAT_SEARCH_QUERY_LENGTH);
    expect(rpcCalls).toBe(2);
    expect(model.getSnapshot().groups[0]?.matches).toHaveLength(2);
  });

  it("caps locations per tab and marks truncated", async () => {
    const model = new CrossTabFindModel({
      debounceMs: 0,
      maxLocationsPerTab: 2,
      resolveTargets: () => ({
        targets: [target("a1")],
        disconnectedTabCount: 0,
        unsupportedTabCount: 0,
      }),
      async searchTab(_t, _q, cursor) {
        if (cursor === undefined) {
          return payload(
            "a1",
            [
              { seq: 1, role: "user", count: 1, snippet: "one" },
              { seq: 2, role: "assistant", count: 1, snippet: "two" },
            ],
            2,
          );
        }
        return payload("a1", [{ seq: 3, role: "user", count: 1, snippet: "three" }], null);
      },
    });

    model.start("workspace", "one", true);
    await expect.poll(() => model.getSnapshot().phase).toBe("ready");
    expect(model.getSnapshot().hasTruncatedTabs).toBe(true);
    expect(model.getSnapshot().groups[0]?.matches).toHaveLength(2);
    expect(model.getSnapshot().groups[0]?.truncated).toBe(true);
  });

  it("ignores stale replies after a newer query supersedes them while bounding cross-run concurrency", async () => {
    let inFlight = 0;
    let peak = 0;
    const calls: Array<{
      query: string;
      agentId: string;
      resolve: (v: AgentTimelineSearchPayload) => void;
    }> = [];
    const model = new CrossTabFindModel({
      debounceMs: 0,
      concurrency: 2,
      resolveTargets: () => ({
        targets: [target("a1"), target("a2"), target("a3")],
        disconnectedTabCount: 0,
        unsupportedTabCount: 0,
      }),
      searchTab(t, q) {
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        return new Promise((resolve) => {
          calls.push({
            query: q,
            agentId: t.agentId,
            resolve: (v) => {
              inFlight -= 1;
              resolve(v);
            },
          });
        });
      },
    });

    model.start("workspace", "q1", true);
    expect(calls.map((c) => `${c.query}:${c.agentId}`)).toEqual(["q1:a1", "q1:a2"]);

    // Replacing q1 with q2 and then q3 while 2 q1 RPCs are in flight must not dispatch q2/q3 yet.
    model.start("workspace", "q2", true);
    model.start("workspace", "q3", true);
    expect(calls).toHaveLength(2);

    // Completing the first stale q1 RPC frees one slot for q3 (skipping q2 completely).
    calls[0]!.resolve(payload("a1", [{ seq: 1, role: "user", count: 1, snippet: "stale" }]));
    await Promise.resolve();
    await Promise.resolve();
    expect(peak).toBe(2);
    expect(model.getSnapshot().groups).toEqual([]);
    expect(model.getSnapshot().phase).toBe("searching");
    expect(calls.map((c) => `${c.query}:${c.agentId}`)).toEqual(["q1:a1", "q1:a2", "q3:a1"]);

    // Completing the second stale q1 RPC frees the second slot for q3:a2.
    calls[1]!.resolve(payload("a2", [{ seq: 1, role: "user", count: 1, snippet: "stale2" }]));
    await Promise.resolve();
    await Promise.resolve();
    expect(calls.map((c) => `${c.query}:${c.agentId}`)).toEqual([
      "q1:a1",
      "q1:a2",
      "q3:a1",
      "q3:a2",
    ]);

    calls[2]!.resolve(payload("a1", [{ seq: 2, role: "assistant", count: 1, snippet: "fresh1" }]));
    await Promise.resolve();
    await Promise.resolve();
    calls[3]!.resolve(payload("a2", [{ seq: 3, role: "assistant", count: 1, snippet: "fresh2" }]));
    await Promise.resolve();
    await Promise.resolve();
    expect(calls[4]).toMatchObject({ query: "q3", agentId: "a3" });
    calls[4]!.resolve(payload("a3", []));

    await expect.poll(() => model.getSnapshot().phase).toBe("ready");
    expect(peak).toBe(2);
    expect(model.getSnapshot().groups.map((g) => g.matches[0]?.snippet)).toEqual([
      "fresh1",
      "fresh2",
    ]);
    expect(model.getSnapshot().groups[0]?.matches[0]?.epoch).toBe("epoch-1");

    // Closing/resetting while RPCs are in flight prevents dispatching queued targets.
    calls.length = 0;
    model.start("workspace", "q4", true);
    expect(calls).toHaveLength(2);
    model.reset();
    calls[0]!.resolve(payload("a1", []));
    calls[1]!.resolve(payload("a2", []));
    await Promise.resolve();
    await Promise.resolve();
    expect(calls).toHaveLength(2);
  });

  it("preserves user selection identity when an earlier group resolves later and defaults unselected to index 0", async () => {
    const resolvers = new Map<string, (v: AgentTimelineSearchPayload) => void>();
    const model = new CrossTabFindModel({
      debounceMs: 0,
      resolveTargets: () => ({
        targets: [target("a1"), target("a2")],
        disconnectedTabCount: 0,
        unsupportedTabCount: 0,
      }),
      searchTab(t) {
        return new Promise((resolve) => {
          resolvers.set(t.agentId, resolve);
        });
      },
    });

    model.start("workspace", "needle", true);
    resolvers.get("a2")!(
      payload("a2", [
        { seq: 10, role: "assistant", count: 1, snippet: "a2 hit 1" },
        { seq: 11, role: "user", count: 1, snippet: "a2 hit 2" },
      ]),
    );
    await expect.poll(() => model.getSnapshot().flatMatches.length).toBe(2);
    model.selectIndex(1);
    expect(model.getSelectedMatch()?.match.seq).toBe(11);

    resolvers.get("a1")!(payload("a1", [{ seq: 1, role: "user", count: 1, snippet: "a1 hit" }]));
    await expect.poll(() => model.getSnapshot().phase).toBe("ready");
    expect(model.getSnapshot().activeFlatIndex).toBe(2);
    expect(model.getSelectedMatch()).toMatchObject({
      target: { agentId: "a2" },
      match: { seq: 11, role: "user", epoch: "epoch-1" },
    });

    // Without explicit selection, earlier group arriving later becomes default index 0.
    resolvers.clear();
    model.start("workspace", "needle2", true);
    resolvers.get("a2")!(
      payload("a2", [{ seq: 20, role: "assistant", count: 1, snippet: "later" }]),
    );
    await expect.poll(() => model.getSnapshot().flatMatches.length).toBe(1);
    resolvers.get("a1")!(payload("a1", [{ seq: 2, role: "user", count: 1, snippet: "earlier" }]));
    await expect.poll(() => model.getSnapshot().phase).toBe("ready");
    expect(model.getSnapshot().activeFlatIndex).toBe(0);
    expect(model.getSelectedMatch()?.target.agentId).toBe("a1");
  });

  it("marks a tab failed if its timeline epoch changes mid-pagination", async () => {
    const model = new CrossTabFindModel({
      debounceMs: 0,
      resolveTargets: () => ({
        targets: [target("a1")],
        disconnectedTabCount: 0,
        unsupportedTabCount: 0,
      }),
      async searchTab(_t, _q, cursor) {
        if (cursor === undefined) {
          return {
            requestId: "r1",
            agentId: "a1",
            epoch: "epoch-1",
            locations: [{ seq: 1, role: "user", count: 1, snippet: "first" }],
            nextCursor: 1,
            error: null,
          };
        }
        return {
          requestId: "r2",
          agentId: "a1",
          epoch: "epoch-2",
          locations: [{ seq: 2, role: "assistant", count: 1, snippet: "second" }],
          nextCursor: null,
          error: null,
        };
      },
    });

    model.start("workspace", "hit", true);
    await expect.poll(() => model.getSnapshot().phase).toBe("ready");
    expect(model.getSnapshot().failedTabs).toBe(1);
    expect(model.getSnapshot().groups).toEqual([]);
  });
});
