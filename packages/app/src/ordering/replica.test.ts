import { expect, test } from "vitest";
import {
  OrderReplica,
  type OrderingPort,
  type OrderMembership,
  OrderItemsRemovedError,
  type SetOrderInput,
  type SetOrderResult,
} from "./replica";
import { applyOrderMove, createOrderMove } from "./move";
import { applySharedOrder, type OrderRecord } from "@getpaseo/protocol/ordering";
const scope = { kind: "tabs", workspaceId: "w" } as const;
class FakeOrdering implements OrderingPort {
  readonly calls: SetOrderInput[] = [];
  readonly replies: Array<(value: SetOrderResult) => void> = [];
  setOrder(input: SetOrderInput) {
    this.calls.push(input);
    return new Promise<SetOrderResult>((resolve) => this.replies.push(resolve));
  }
}
function setup(options?: { targets?: () => ReadonlySet<string> | undefined }) {
  const port = new FakeOrdering();
  let membership: OrderMembership = "all";
  const applied: (readonly OrderRecord[])[] = [];
  const errors: unknown[] = [];
  const replica = new OrderReplica({
    port,
    membership: () => membership,
    targets: options?.targets,
    apply: (records) => applied.push(records),
    failed: (error) => errors.push(error),
  });
  return {
    port,
    applied,
    replica,
    errors,
    setMembership: (value: OrderMembership) => {
      membership = value;
    },
  };
}
test.each([
  [["a", "b", "c", "d"], "c", ["c", "a"], ["c", "a", "b", "d"]],
  [["a", "b", "c", "d"], "a", ["c", "a"], ["b", "c", "a", "d"]],
  [["a", "b", "d"], "x", ["a", "x", "d"], ["a", "b", "x", "d"]],
  [["a", "b"], "y", ["a", "y", "x"], ["a", "y", "b"]],
  [["a", "x", "b"], "a", ["b", "a"], ["x", "b", "a"]],
  [["a", "x", "b"], "b", ["b", "a"], ["b", "a", "x"]],
] as const)(
  "moves one explicit key and preserves every other pair: %j",
  (shared, moved, local, expected) => {
    expect(applyOrderMove(shared, createOrderMove({ moved, order: local }))).toEqual(expected);
  },
);
test("snapshots and echoes never write the local cache back", () => {
  const { port, replica } = setup();
  replica.snapshot([{ scope, revision: 2, order: ["b", "a"] }]);
  replica.receive(scope, { scope, revision: 3, order: ["a", "b"] });
  replica.reapply();
  expect(port.calls).toEqual([]);
});
test("all pre-snapshot operations fold on the latest revision without a 64-operation budget", async () => {
  const { port, replica, applied } = setup();
  for (let i = 0; i < 70; i++)
    replica.reorder({
      scope,
      move: createOrderMove({ moved: `new${i}`, order: [`new${i}`, "a"] }),
    });
  expect(port.calls).toEqual([]);
  replica.snapshot([{ scope, revision: 5, order: ["a", "b"] }]);
  expect(applied).toEqual([[]]);
  expect(port.calls[0]).toEqual({
    scope,
    expectedRevision: 5,
    order: [...Array.from({ length: 70 }, (_, i) => `new${i}`), "a", "b"],
  });
  port.replies[0]!({ accepted: true, record: { scope, revision: 6, order: port.calls[0]!.order } });
  await Promise.resolve();
  expect(applied.at(-1)).toEqual([{ scope, revision: 6, order: port.calls[0]!.order }]);
});
test("conflicts rebase the same move and retain it after bounded retries until reconnect", async () => {
  const { port, replica, errors, applied } = setup();
  replica.snapshot([{ scope, revision: 1, order: ["a", "b", "c", "d"] }]);
  replica.reorder({ scope, move: createOrderMove({ moved: "c", order: ["c", "a"] }) });
  for (let i = 0; i < 3; i++) {
    expect(port.calls[i]).toEqual({
      scope,
      expectedRevision: i + 1,
      order: i === 0 ? ["c", "a", "b", "d"] : ["d", "c", "a", "b"],
    });
    port.replies[i]!({
      accepted: false,
      record: { scope, revision: i + 2, order: ["d", "a", "b", "c"] },
    });
    await Promise.resolve();
  }
  expect(errors).toHaveLength(1);
  expect(applied.at(-1)).toEqual([]);
  replica.pause();
  replica.snapshot([{ scope, revision: 8, order: ["b", "a", "c", "d"] }]);
  expect(port.calls[3]).toEqual({ scope, expectedRevision: 8, order: ["b", "c", "a", "d"] });
});
test("disconnect retains in-flight and later moves, ignoring old acknowledgements", async () => {
  const { port, replica, applied } = setup();
  replica.snapshot([{ scope, revision: 1, order: ["a", "b", "c"] }]);
  replica.reorder({ scope, move: createOrderMove({ moved: "b", order: ["b", "a", "c"] }) });
  replica.pause();
  replica.reorder({ scope, move: createOrderMove({ moved: "c", order: ["c", "b", "a"] }) });
  replica.snapshot([{ scope, revision: 9, order: ["a", "b", "c", "remote"] }]);
  expect(port.calls[1]).toEqual({ scope, expectedRevision: 9, order: ["c", "b", "a", "remote"] });

  port.replies[0]!({ accepted: true, record: { scope, revision: 2, order: ["b", "a", "c"] } });
  await Promise.resolve();
  expect(port.calls[1]).toEqual({ scope, expectedRevision: 9, order: ["c", "b", "a", "remote"] });
  expect(applied.at(-1)).toEqual([]);
  expect(port.calls).toHaveLength(2);
});
test("an accepted older response preserves a newer broadcast without replaying acknowledged moves", async () => {
  const { port, replica, applied } = setup();
  replica.snapshot([{ scope, revision: 1, order: ["a", "b"] }]);
  replica.reorder({ scope, move: createOrderMove({ moved: "b", order: ["b", "a"] }) });
  replica.receive(scope, { scope, revision: 3, order: ["a", "b"] });
  port.replies[0]!({ accepted: true, record: { scope, revision: 2, order: ["b", "a"] } });
  await Promise.resolve();
  expect(port.calls).toHaveLength(1);
  expect(applied.at(-1)).toEqual([{ scope, revision: 3, order: ["a", "b"] }]);
});

test("explicit permission cancellation restores all scopes and fences old acknowledgements without replay on write recovery", async () => {
  const { port, replica, applied, errors, setMembership } = setup();
  const pinned = { kind: "pinned" } as const;
  replica.snapshot([{ scope, revision: 1, order: ["a", "b", "c"] }]);
  replica.reorder({ scope, move: createOrderMove({ moved: "b", order: ["b", "a", "c"] }) });
  replica.pause();
  replica.reorder({ scope: pinned, move: createOrderMove({ moved: "y", order: ["y", "x"] }) });
  expect(replica.cancelPending()).toBe(true);
  expect(replica.cancelPending()).toBe(false);
  setMembership("pending");
  const records: OrderRecord[] = [
    { scope, revision: 9, order: ["a", "b", "c"] },
    { scope: pinned, revision: 4, order: ["x", "y"] },
  ];
  replica.snapshot(records);
  expect(applied.at(-1)).toEqual(records);
  const update: OrderRecord = { scope, revision: 10, order: ["b", "a", "c"] };
  replica.receive(scope, update);
  expect(applied.at(-1)).toEqual([update, records[1]]);
  port.replies[0]!({ accepted: true, record: { scope, revision: 2, order: ["b", "a", "c"] } });
  await Promise.resolve();
  expect(applied.at(-1)).toEqual([update, records[1]]);
  setMembership("all");
  replica.retry();
  expect(port.calls).toHaveLength(1);
  replica.reorder({ scope, move: createOrderMove({ moved: "c", order: ["c", "b", "a"] }) });
  expect(port.calls[1]).toEqual({ scope, expectedRevision: 10, order: ["c", "b", "a"] });
  expect(errors).toEqual([]);
});

test("a first explicit gesture initializes the complete relevant order at revision zero", () => {
  const { port, replica } = setup();
  replica.reorder({ scope, move: createOrderMove({ moved: "d", order: ["a", "d", "b", "c"] }) });
  replica.snapshot([]);
  expect(port.calls).toEqual([{ scope, expectedRevision: 0, order: ["a", "d", "b", "c"] }]);
});

test("a concurrent initializer discards its seed and replays only its move on the winning revision", async () => {
  const { port, replica } = setup();
  replica.reorder({ scope, move: createOrderMove({ moved: "d", order: ["a", "d", "b", "c"] }) });
  replica.snapshot([]);
  port.replies[0]!({
    accepted: false,
    record: { scope, revision: 1, order: ["c", "a", "b", "d"] },
  });
  await Promise.resolve();
  expect(port.calls[1]).toEqual({ scope, expectedRevision: 1, order: ["c", "a", "d", "b"] });
});

test("a losing initializer seeds only crossed unpersisted peers and leaves untouched tail items local", async () => {
  const { port, replica } = setup({ targets: () => new Set(["a", "b", "c", "d"]) });
  replica.reorder({
    scope,
    move: createOrderMove({
      moved: "b",
      before: ["a", "b", "c", "d"],
      order: ["b", "a", "c", "d"],
    }),
  });
  replica.snapshot([]);
  expect(port.calls[0]).toEqual({
    scope,
    expectedRevision: 0,
    order: ["b", "a", "c", "d"],
  });
  port.replies[0]!({
    accepted: false,
    record: { scope, revision: 1, order: ["b", "a"] },
  });
  await Promise.resolve();
  expect(port.calls[1]).toEqual({ scope, expectedRevision: 1, order: ["b", "a"] });

  const next = setup({ targets: () => new Set(["a", "b", "c", "d", "e"]) });
  next.replica.reorder({
    scope,
    move: createOrderMove({
      moved: "c",
      before: ["a", "b", "c", "d", "e"],
      order: ["a", "b", "d", "c", "e"],
    }),
  });
  next.replica.snapshot([]);
  next.port.replies[0]!({
    accepted: false,
    record: { scope, revision: 1, order: ["b", "a", "c"] },
  });
  await Promise.resolve();
  expect(next.port.calls[1]).toEqual({
    scope,
    expectedRevision: 1,
    order: ["b", "a", "d", "c"],
  });
});

test("unknown membership never drops intents; authoritative removal cancels only impossible moves and anchors", () => {
  const { port, replica, errors, setMembership } = setup();
  setMembership("pending");
  replica.reorder({ scope, move: createOrderMove({ moved: "a", order: ["a", "b", "c", "d"] }) });
  replica.reorder({ scope, move: createOrderMove({ moved: "c", order: ["c", "a", "b", "d"] }) });
  replica.snapshot([{ scope, revision: 9, order: ["b", "c", "d"] }]);
  replica.retry();
  expect(port.calls).toEqual([]);
  expect(errors).toEqual([]);
  setMembership(new Set(["b", "c", "d"]));
  replica.retry();
  expect(port.calls).toEqual([{ scope, expectedRevision: 9, order: ["c", "b", "d"] }]);
  expect(errors).toHaveLength(1);
  expect(errors[0]).toBeInstanceOf(OrderItemsRemovedError);
});

test("applyOrderMove includes an unpersisted available primary anchor instead of dropping relative placement", () => {
  const move = createOrderMove({ moved: "C", order: ["A", "B", "D", "C"] });
  expect(applyOrderMove(["A", "B", "C"], move, new Set(["A", "B", "C", "D"]))).toEqual([
    "A",
    "B",
    "D",
    "C",
  ]);
  expect(applyOrderMove(["A", "B", "C"], move, new Set(["A", "B", "C"]))).toEqual(["A", "B", "C"]);
});

test("applyOrderMove preserves unpersisted neighbors when dragging after or between newly opened tabs", () => {
  const available = new Set(["A", "B", "C", "D", "E"]);

  // Saved [A, B, C]; both clients open D after A -> [A, D, B, C]; drag A after D -> [D, A, B, C].
  const dragAfterUnpersisted = createOrderMove({
    moved: "A",
    before: ["A", "D", "B", "C"],
    order: ["D", "A", "B", "C"],
  });
  const savedAfterFirst = applyOrderMove(
    ["A", "B", "C"],
    dragAfterUnpersisted,
    new Set(["A", "B", "C", "D"]),
  );
  expect(savedAfterFirst).toEqual(["D", "A", "B", "C"]);
  expect(applySharedOrder(["A", "D", "B", "C"], savedAfterFirst)).toEqual(["D", "A", "B", "C"]);

  // Saved [A, B, C]; both clients open D, E at end -> [A, B, C, D, E]; drag C between D and E.
  // With before provided, only crossed D is seeded while untouched E remains local.
  const dragBetweenWithBefore = createOrderMove({
    moved: "C",
    before: ["A", "B", "C", "D", "E"],
    order: ["A", "B", "D", "C", "E"],
  });
  const savedAfterCrossed = applyOrderMove(["A", "B", "C"], dragBetweenWithBefore, available);
  expect(savedAfterCrossed).toEqual(["A", "B", "D", "C"]);
  expect(applySharedOrder(["A", "B", "C", "D", "E"], savedAfterCrossed)).toEqual([
    "A",
    "B",
    "D",
    "C",
    "E",
  ]);

  // Fallback without before seeds only the adjacent unpersisted span around the moved key.
  const dragBetweenFallback = createOrderMove({
    moved: "C",
    order: ["A", "B", "D", "C", "E"],
  });
  const savedAfterFallback = applyOrderMove(["A", "B", "C"], dragBetweenFallback, available);
  expect(savedAfterFallback).toEqual(["A", "B", "D", "C", "E"]);
  expect(applySharedOrder(["A", "B", "C", "D", "E"], savedAfterFallback)).toEqual([
    "A",
    "B",
    "D",
    "C",
    "E",
  ]);

  // Extra stale keys in before still compute exact crossed peers from common membership.
  const staleBeforeMove = createOrderMove({
    moved: "C",
    before: ["stale", "A", "B", "C", "D", "E"],
    order: ["A", "B", "D", "C", "E"],
  });
  expect(staleBeforeMove.crossed).toEqual(["D"]);
  expect(applyOrderMove(["A", "B", "C"], staleBeforeMove, available)).toEqual(["A", "B", "D", "C"]);
});

test("applyOrderMove scopes seeded unpersisted peers to the dragged pane", () => {
  const move = createOrderMove({ moved: "agent_a", order: ["agent_e", "agent_a"] });
  expect(
    applyOrderMove(
      ["agent_a", "agent_b"],
      move,
      new Set(["agent_a", "agent_b", "agent_d", "agent_e"]),
    ),
  ).toEqual(["agent_e", "agent_a", "agent_b"]);
});

test("re-seeding after an emptied record starts from the next gesture instead of []", async () => {
  const { port, replica } = setup();
  const sidebarScope = { kind: "sidebar", section: "header" } as const;
  replica.snapshot([{ scope: sidebarScope, revision: 2, order: [] }]);
  expect(replica.peek(sidebarScope)).toEqual({ scope: sidebarScope, revision: 2, order: [] });
  replica.reorder({
    scope: sidebarScope,
    move: createOrderMove({
      moved: "schedules",
      before: ["new-workspace", "history", "search", "schedules"],
      order: ["new-workspace", "schedules", "history", "search"],
    }),
  });
  expect(replica.hasPending(sidebarScope)).toBe(true);
  expect(port.calls).toEqual([
    {
      scope: sidebarScope,
      expectedRevision: 2,
      order: ["new-workspace", "schedules", "history", "search"],
    },
  ]);
  port.replies[0]!({
    accepted: true,
    record: {
      scope: sidebarScope,
      revision: 3,
      order: ["new-workspace", "schedules", "history", "search"],
    },
  });
  await Promise.resolve();
  expect(replica.hasPending(sidebarScope)).toBe(false);
});

test("cancelPendingWhere drops only matching scopes and leaves unrelated in-flight writes intact", async () => {
  const { port, replica, applied, setMembership } = setup();
  const sidebarScope = { kind: "sidebar", section: "header" } as const;
  replica.snapshot([
    { scope, revision: 1, order: ["a", "b"] },
    {
      scope: sidebarScope,
      revision: 1,
      order: ["new-workspace", "history", "search", "schedules"],
    },
  ]);
  replica.reorder({ scope, move: createOrderMove({ moved: "b", order: ["b", "a"] }) });
  replica.reorder({
    scope: sidebarScope,
    move: createOrderMove({
      moved: "schedules",
      order: ["new-workspace", "schedules", "history", "search"],
    }),
  });
  expect(replica.cancelPendingWhere((candidate) => candidate.kind !== "sidebar")).toBe(true);
  expect(replica.hasPending(scope)).toBe(false);
  expect(replica.hasPending(sidebarScope)).toBe(true);

  // Stale ack for cancelled tab write is ignored while unrelated sidebar write commits cleanly.
  setMembership("all");
  port.replies[0]!({ accepted: true, record: { scope, revision: 2, order: ["b", "a"] } });
  port.replies[1]!({
    accepted: true,
    record: {
      scope: sidebarScope,
      revision: 2,
      order: ["new-workspace", "schedules", "history", "search"],
    },
  });
  await Promise.resolve();
  expect(replica.hasPending(sidebarScope)).toBe(false);
  expect(port.calls).toHaveLength(2);
  expect(applied.at(-1)).toEqual([
    { scope, revision: 1, order: ["a", "b"] },
    {
      scope: sidebarScope,
      revision: 2,
      order: ["new-workspace", "schedules", "history", "search"],
    },
  ]);
});
