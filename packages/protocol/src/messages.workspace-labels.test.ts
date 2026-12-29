import { describe, expect, test } from "vitest";
import {
  ServerInfoStatusPayloadSchema,
  SessionInboundMessageSchema,
  SessionOutboundMessageSchema,
  WorkspaceLabelDefinitionSchema,
} from "./messages.js";
import { normalizeWorkspaceLabelCustomColor } from "./workspace-labels.js";

describe("workspace label wire schemas", () => {
  test("keeps the capability optional for old daemons", () => {
    const features = ServerInfoStatusPayloadSchema.parse({
      status: "server_info",
      serverId: "old-host",
      features: {},
    }).features;
    expect(features.workspaceLabels).toBeUndefined();
    expect(features.workspaceLabelCustomColors).toBeUndefined();
  });

  test("parses the explicit list subscription and sequenced response", () => {
    expect(
      SessionInboundMessageSchema.parse({
        type: "workspace.label.list.request",
        requestId: "req-1",
        subscribe: { subscriptionId: "labels-1" },
        sync: { generation: "generation-1", afterSeq: 4 },
      }),
    ).toMatchObject({ type: "workspace.label.list.request" });
    expect(
      SessionOutboundMessageSchema.parse({
        type: "workspace.label.list.response",
        payload: {
          requestId: "req-1",
          labels: [],
          sync: {
            mode: "changes",
            generation: "generation-1",
            headSeq: 4,
            removals: [],
          },
        },
      }),
    ).toMatchObject({ type: "workspace.label.list.response", payload: { labels: [] } });
  });

  test("accepts optional label data without requiring it on legacy workspace messages", () => {
    expect(
      SessionOutboundMessageSchema.parse({
        type: "workspace.label.update",
        payload: {
          kind: "upsert",
          label: { name: "Needs review", color: "sky" },
          generation: "generation-1",
          seq: 5,
        },
      }),
    ).toMatchObject({ payload: { label: { name: "Needs review", color: "sky" } } });
  });

  test("carries a name and a colour on one edit, and neither is required", () => {
    expect(
      SessionInboundMessageSchema.parse({
        type: "workspace.label.update.request",
        requestId: "req-edit",
        name: "Urgent",
        newName: "Priority",
        color: "sky",
      }),
    ).toMatchObject({ newName: "Priority", color: "sky" });
    // A colour-only edit and a name-only edit are the same operation with a field left out.
    expect(
      SessionInboundMessageSchema.parse({
        type: "workspace.label.update.request",
        requestId: "req-color",
        name: "Urgent",
        color: "amber",
      }),
    ).toEqual({
      type: "workspace.label.update.request",
      requestId: "req-color",
      name: "Urgent",
      color: "amber",
    });
    expect(
      SessionOutboundMessageSchema.parse({
        type: "workspace.label.update.response",
        payload: {
          requestId: "req-edit",
          label: { name: "Priority", color: "sky" },
          affectedWorkspaceCount: 2,
        },
      }),
    ).toMatchObject({ payload: { affectedWorkspaceCount: 2 } });
  });

  test("normalizes and validates optional custom hex colors while preserving named colors", () => {
    expect(normalizeWorkspaceLabelCustomColor(" #3B82F6 ")).toBe("#3b82f6");
    expect(normalizeWorkspaceLabelCustomColor("\t#00FFAA\t")).toBe("#00ffaa");
    expect(normalizeWorkspaceLabelCustomColor("#00ffaa")).toBe("#00ffaa");
    for (const invalid of [
      "",
      "   ",
      "#fff",
      "#3b82f6ff",
      "3b82f6",
      "red",
      "#zzzzzz",
      "\n#3b82f6",
      "#3b82f6\n",
      "#3b82f6\r",
      "\u00a0#3b82f6",
      "\ufeff#3b82f6",
      `${" ".repeat(26)}#3b82f6`,
    ]) {
      expect(normalizeWorkspaceLabelCustomColor(invalid)).toBeNull();
    }

    expect(
      WorkspaceLabelDefinitionSchema.parse({
        name: "Brand",
        color: "violet",
        customColor: "#3b82f6",
      }),
    ).toEqual({ name: "Brand", color: "violet", customColor: "#3b82f6" });
    expect(WorkspaceLabelDefinitionSchema.parse({ name: "Legacy", color: "amber" })).toEqual({
      name: "Legacy",
      color: "amber",
    });

    for (const invalid of ["#FFF", "#3B82F6", "#3b82f6ff", "3b82f6", " #3b82f6 ", "violet"]) {
      expect(() =>
        WorkspaceLabelDefinitionSchema.parse({
          name: "Bad",
          color: "sky",
          customColor: invalid,
        }),
      ).toThrow();
    }

    expect(
      SessionInboundMessageSchema.parse({
        type: "workspace.label.assignment.set.request",
        requestId: "req-assign-custom",
        workspaceId: "wks_1",
        label: { name: "Brand", color: "violet", customColor: " #FF5500 " },
        assigned: true,
      }),
    ).toMatchObject({ label: { name: "Brand", color: "violet", customColor: " #FF5500 " } });
    expect(
      SessionInboundMessageSchema.parse({
        type: "workspace.label.assignment.set.request",
        requestId: "req-assign-custom-tab",
        workspaceId: "wks_1",
        label: { name: "Brand", color: "violet", customColor: "\t#FF5500\t" },
        assigned: true,
      }),
    ).toMatchObject({ label: { name: "Brand", color: "violet", customColor: "\t#FF5500\t" } });
    expect(
      SessionInboundMessageSchema.parse({
        type: "workspace.label.update.request",
        requestId: "req-clear-custom",
        name: "Brand",
        customColor: null,
      }),
    ).toEqual({
      type: "workspace.label.update.request",
      requestId: "req-clear-custom",
      name: "Brand",
      customColor: null,
    });
    for (const invalid of [
      "#fff",
      "#11223344",
      "112233",
      "blue",
      "\n#3b82f6",
      "#3b82f6\n",
      "#3b82f6\r",
      "\u00a0#3b82f6",
      "\ufeff#3b82f6",
      `${"\n".repeat(1000)}#3b82f6`,
      `${" ".repeat(26)}#3b82f6`,
    ]) {
      expect(() =>
        SessionInboundMessageSchema.parse({
          type: "workspace.label.update.request",
          requestId: "req-bad-custom",
          name: "Brand",
          customColor: invalid,
        }),
      ).toThrow();
    }

    // Older clients ignore unknown keys while reading the required 10-value named `color`.
    expect(
      SessionOutboundMessageSchema.parse({
        type: "workspace.label.update",
        payload: {
          kind: "upsert",
          label: { name: "Brand", color: "indigo", customColor: "#4f46e5" },
          generation: "generation-1",
          seq: 6,
        },
      }),
    ).toMatchObject({
      payload: { label: { name: "Brand", color: "indigo", customColor: "#4f46e5" } },
    });
  });

  test("uses a distinct operation for authoritative non-mutating delete inspection", () => {
    expect(
      SessionInboundMessageSchema.parse({
        type: "workspace.label.delete.inspect.request",
        requestId: "req-delete",
        name: "Urgent",
      }),
    ).toMatchObject({ type: "workspace.label.delete.inspect.request" });
  });

  test("requires the fields promised by each operation", () => {
    expect(() =>
      SessionOutboundMessageSchema.parse({
        type: "workspace.label.assignment.set.response",
        payload: { requestId: "req-assignment", label: { name: "Urgent", color: "red" } },
      }),
    ).toThrow();
    expect(() =>
      SessionOutboundMessageSchema.parse({
        type: "workspace.label.delete.inspect.response",
        payload: { requestId: "req-inspect" },
      }),
    ).toThrow();
    expect(() =>
      SessionOutboundMessageSchema.parse({
        type: "workspace.label.update.response",
        payload: { requestId: "req-edit", label: { name: "Priority", color: "sky" } },
      }),
    ).toThrow();
  });
});
