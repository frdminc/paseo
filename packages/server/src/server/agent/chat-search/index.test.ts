import { expect, it } from "vitest";
import type { AgentTimelineItem } from "@getpaseo/protocol/agent-types";
import { searchTimeline } from "./index.js";

function rows(items: AgentTimelineItem[]) {
  return items.map((item, index) => ({ item, seq: index + 1, timestamp: "2026-09-12T00:00:00Z" }));
}

it("returns source locations for formatted assistant text and literal user text", async () => {
  const result = await searchTimeline({
    rows: rows([
      { type: "user_message", text: "hello **world**" },
      { type: "assistant_message", text: "İ😀hello **world** and hello *world*" },
      {
        type: "assistant_message",
        text: "[hello &amp; world](https://example.com)",
        messageId: "separate",
      },
    ]),
    query: "hello world",
  });
  expect(result).toEqual({
    locations: [{ seq: 2, role: "assistant", count: 2, snippet: "İ😀hello world and hello world" }],
    nextCursor: null,
  });
});

it("finds code and literal punctuation without searching tools, reasoning, or task state", async () => {
  const result = await searchTimeline({
    rows: rows([
      { type: "assistant_message", text: "```ts\nconst value = 'a.b';\n```" },
      { type: "reasoning", text: "a.b" },
      { type: "todo", items: [{ text: "a.b", completed: false }] },
      { type: "user_message", text: "axb" },
      { type: "user_message", text: "a.b" },
    ]),
    query: "a.b",
  });
  expect(result.locations).toEqual([
    { seq: 1, role: "assistant", count: 1, snippet: "const value = 'a.b';" },
    { seq: 5, role: "user", count: 1, snippet: "a.b" },
  ]);
});

it("bounds results and resumes without losing locations", async () => {
  const source = rows(
    Array.from({ length: 202 }, () => ({ type: "user_message", text: "target" })),
  );
  const first = await searchTimeline({ rows: source, query: "target" });
  expect(first.locations).toHaveLength(200);
  expect(first.nextCursor).toBe(200);
  const second = await searchTimeline({ rows: source, query: "target", cursor: first.nextCursor! });
  expect(second).toEqual({
    locations: [
      { seq: 201, role: "user", count: 1, snippet: "target" },
      { seq: 202, role: "user", count: 1, snippet: "target" },
    ],
    nextCursor: null,
  });
});

it("finds ordinary Markdown entities and line breaks without requiring identical parsers", async () => {
  const source = rows([{ type: "assistant_message", text: "hello &amp; **world**\nnext line" }]);
  expect((await searchTimeline({ rows: source, query: "hello & world" })).locations).toEqual([
    { seq: 1, role: "assistant", count: 1, snippet: "hello & world next line" },
  ]);
  expect((await searchTimeline({ rows: source, query: "world next" })).locations).toEqual([
    { seq: 1, role: "assistant", count: 1, snippet: "hello & world next line" },
  ]);
});

it("counts occurrences per rendered block rather than across block boundaries", async () => {
  const source = rows([
    { type: "assistant_message", text: "target one\n\ntarget two\n\n- target three\n- end target" },
    { type: "user_message", text: "TARGET target" },
  ]);
  expect((await searchTimeline({ rows: source, query: "target" })).locations).toEqual([
    { seq: 1, role: "assistant", count: 4, snippet: "target one" },
    { seq: 2, role: "user", count: 2, snippet: "TARGET target" },
  ]);
  expect((await searchTimeline({ rows: source, query: "end target" })).locations).toEqual([
    { seq: 1, role: "assistant", count: 1, snippet: "end target" },
  ]);
  expect((await searchTimeline({ rows: source, query: "two target" })).locations).toEqual([]);
  // Rendered text never runs from the end of one block into the start of the next, so
  // neither does a match, however contiguous the Markdown source looks.
  expect((await searchTimeline({ rows: source, query: "one target" })).locations).toEqual([]);
});

it("clips long snippets around the match with ellipses and preserves surrogate pairs", async () => {
  const prefix = `${"a".repeat(90)}😀`;
  const suffix = `😀${"b".repeat(120)}`;
  const result = await searchTimeline({
    rows: rows([{ type: "user_message", text: `${prefix} needle   phrase ${suffix}` }]),
    query: "needle phrase",
  });
  expect(result.locations).toHaveLength(1);
  const snippet = result.locations[0]!.snippet!;
  expect(snippet.startsWith("…")).toBe(true);
  expect(snippet.endsWith("…")).toBe(true);
  expect(snippet).toContain("needle phrase");
  expect(snippet.length).toBeLessThanOrEqual(162);
  expect(snippet).not.toMatch(
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/,
  );
});

it("returns plain-text snippets stripped of Markdown syntax from the first matching block", async () => {
  const result = await searchTimeline({
    rows: rows([
      {
        type: "assistant_message",
        text: "Intro paragraph without match.\n\nSee **[the guide](https://example.com)** for `exact_token` details.",
      },
    ]),
    query: "exact_token",
  });
  expect(result.locations).toEqual([
    {
      seq: 1,
      role: "assistant",
      count: 1,
      snippet: "See the guide for exact_token details.",
    },
  ]);
});

it("clamps oversized multi-thousand-token queries without throwing RegExp stack overflow", async () => {
  const hugeQuery = Array.from({ length: 5000 }, () => "a").join(" ");
  const tooShort = await searchTimeline({
    rows: rows([{ type: "user_message", text: Array.from({ length: 80 }, () => "a").join(" ") }]),
    query: hugeQuery,
  });
  expect(tooShort.locations).toHaveLength(0);

  const longEnough = await searchTimeline({
    rows: rows([{ type: "user_message", text: Array.from({ length: 300 }, () => "a").join(" ") }]),
    query: hugeQuery,
  });
  expect(longEnough.locations).toHaveLength(1);
});

it("preserves full matched tokens longer than 110 chars inside snippets so client highlighting succeeds", async () => {
  const longToken = `packages/server/src/very/deep/nested/module/${"x".repeat(95)}.ts`;
  expect(longToken.length).toBeGreaterThan(130);
  const result = await searchTimeline({
    rows: rows([
      {
        type: "assistant_message",
        text: `${"prefix ".repeat(15)}inspect \`${longToken}\` ${"suffix ".repeat(15)}`,
      },
    ]),
    query: longToken,
  });
  expect(result.locations).toHaveLength(1);
  expect(result.locations[0]?.snippet).toContain(longToken);
});

it("returns empty immediately when signal is already aborted", async () => {
  const abort = new AbortController();
  abort.abort();
  const result = await searchTimeline({
    rows: rows([{ type: "user_message", text: "needle" }]),
    query: "needle",
    signal: abort.signal,
  });
  expect(result).toEqual({ locations: [], nextCursor: null });
});

it("safely handles whitespace-only and oversized single-token queries", async () => {
  const sample = rows([{ type: "user_message", text: "a".repeat(600) }]);
  expect(await searchTimeline({ rows: sample, query: "   " })).toEqual({
    locations: [],
    nextCursor: null,
  });
  expect(await searchTimeline({ rows: sample, query: "a".repeat(612) })).toEqual({
    locations: [
      {
        seq: 1,
        role: "user",
        count: 1,
        snippet: `${"a".repeat(512)}…`,
      },
    ],
    nextCursor: null,
  });
});

it("matches all tokens within the 512-character limit without silent 64-token truncation", async () => {
  const onlySixtyFour = Array.from({ length: 64 }, () => "a").join(" ");
  const withMissing = `${onlySixtyFour} missing`;
  expect(withMissing.length).toBeLessThan(512);
  const source = rows([
    { type: "user_message", text: onlySixtyFour },
    { type: "user_message", text: withMissing },
  ]);
  const result = await searchTimeline({ rows: source, query: withMissing });
  expect(result.locations).toEqual([{ seq: 2, role: "user", count: 1, snippet: withMissing }]);
});
