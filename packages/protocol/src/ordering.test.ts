import { expect, test } from "vitest";
import { WSHelloMessageSchema } from "./messages.js";
import {
  applySharedOrder,
  orderScopeKey,
  OrderSetRequestSchema,
  OrderListResponseSchema,
  OrderTargetsSetRequestSchema,
} from "./ordering.js";

test("shared order preserves local-only tabs and other hosts in their slots", () => {
  expect(
    applySharedOrder(["a", "local", "b", "other-host", "c"], ["c", "b", "a", "unopened"]),
  ).toEqual(["c", "local", "b", "other-host", "a"]);
});
test("missing and duplicate remote entries cannot erase local entries", () => {
  expect(applySharedOrder(["a", "b"], ["missing", "b", "b", "a"])).toEqual(["b", "a"]);
  expect(applySharedOrder(["a", "a", "b"], ["b", "a"])).toEqual(["b", "a", "a"]);
});
test("wire validation rejects invalid revisions and unbounded ordering payloads", () => {
  const request = {
    type: "ui.order.set.request",
    requestId: "r",
    scope: { kind: "tabs", workspaceId: "w" },
    expectedRevision: 0,
    order: ["a"],
  };
  expect(OrderSetRequestSchema.safeParse(request).success).toBe(true);
  expect(OrderSetRequestSchema.safeParse({ ...request, expectedRevision: -1 }).success).toBe(false);
  expect(
    OrderSetRequestSchema.safeParse({ ...request, order: Array(4097).fill("a") }).success,
  ).toBe(false);
});

test("old order snapshots still parse and inventories cannot select a principal namespace", () => {
  const old = { type: "ui.order.list.response", payload: { requestId: "old", records: [] } };
  expect(OrderListResponseSchema.parse(old)).toEqual(old);
  const request = {
    type: "ui.order.targets.set.request",
    requestId: "r",
    expectedRevision: 0,
    workspaces: [],
    principalId: "other",
    clientId: "spoofed",
  };
  expect(OrderTargetsSetRequestSchema.parse(request)).toEqual({
    type: "ui.order.targets.set.request",
    requestId: "r",
    expectedRevision: 0,
    workspaces: [],
  });
});

test("sidebar scopes validate header/footer sections and produce distinct scope keys", () => {
  expect(
    OrderSetRequestSchema.safeParse({
      type: "ui.order.set.request",
      requestId: "s1",
      scope: { kind: "sidebar", section: "header" },
      expectedRevision: 0,
      order: ["new-workspace", "schedules", "plugin:pr-radar:inbox"],
    }).success,
  ).toBe(true);
  expect(
    OrderSetRequestSchema.safeParse({
      type: "ui.order.set.request",
      requestId: "s2",
      scope: { kind: "sidebar", section: "footer" },
      expectedRevision: 1,
      order: ["usage", "plugin:tasks:summary"],
    }).success,
  ).toBe(true);
  expect(
    OrderSetRequestSchema.safeParse({
      type: "ui.order.set.request",
      requestId: "s3",
      scope: { kind: "sidebar", section: "middle" },
      expectedRevision: 0,
      order: ["usage"],
    }).success,
  ).toBe(false);
  expect(orderScopeKey({ kind: "sidebar", section: "header" })).not.toBe(
    orderScopeKey({ kind: "sidebar", section: "footer" }),
  );
});

test("list responses and routed hellos stay compatible without the isolation fields", () => {
  const base = { requestId: "r", records: [] };
  expect(
    OrderListResponseSchema.parse({ type: "ui.order.list.response", payload: base }).payload,
  ).not.toHaveProperty("identity");
  expect(
    OrderListResponseSchema.parse({
      type: "ui.order.list.response",
      payload: { ...base, identity: "abc" },
    }).payload.identity,
  ).toBe("abc");
  const hello = {
    type: "hello",
    clientId: "c",
    clientType: "cli",
    protocolVersion: 1,
    routed: true,
  };
  expect(
    WSHelloMessageSchema.parse({ ...hello, producer: { serverId: "a", sourceId: "owner" } })
      .producer,
  ).toEqual({ serverId: "a", sourceId: "owner" });
  expect(
    WSHelloMessageSchema.parse({
      ...hello,
      producer: { serverId: "a", sourceId: "owner", deviceId: "d" },
    }).producer?.deviceId,
  ).toBe("d");
});
