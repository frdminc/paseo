import { describe, expect, test } from "vitest";
import {
  AgentCreateRequestSchema,
  AgentSnapshotPayloadSchema,
  OperatorCreateAttestationSchema,
  OperatorCreateOriginSchema,
  WorkspaceCreateRequestSchema,
} from "./messages.js";
import { operatorCreateAttestationPayload } from "./operator-create.js";

const attestation = {
  version: 1 as const,
  target: "agent" as const,
  actionId: "4e75ab1d-4a65-4767-b6ab-b7e0a6cb33ba",
  uiSessionId: "b0f2d2e0-c1fd-4bb0-9a07-5ca4989764b4",
  draftId: "draft-1",
  workspaceId: "wks_0123456789abcdef",
  idempotencyKey: "create-1",
  issuedAt: "2026-12-08T12:00:00.000Z",
  signature: "a".repeat(64),
};

describe("native desktop operator-create protocol", () => {
  test("accepts optional signed attestations on desktop create requests", () => {
    expect(
      AgentCreateRequestSchema.parse({
        type: "agent.create.request",
        requestId: "request-1",
        config: { provider: "codex", cwd: "/tmp/project" },
        operatorCreateAttestation: attestation,
      }).operatorCreateAttestation,
    ).toEqual(attestation);
    expect(
      WorkspaceCreateRequestSchema.parse({
        type: "workspace.create.request",
        requestId: "request-2",
        source: { kind: "directory", path: "/tmp/project" },
        operatorCreateAttestation: { ...attestation, target: "workspace" },
      }).operatorCreateAttestation?.target,
    ).toBe("workspace");
  });

  test("keeps new attestation and origin fields optional for older peers", () => {
    expect(
      AgentCreateRequestSchema.parse({
        type: "agent.create.request",
        requestId: "legacy",
        config: { provider: "codex", cwd: "/tmp/project" },
      }).operatorCreateAttestation,
    ).toBeUndefined();
    expect(OperatorCreateAttestationSchema.parse(attestation)).toEqual(attestation);
    expect(
      OperatorCreateOriginSchema.parse({
        kind: "native-desktop-ui",
        actionId: attestation.actionId,
        uiSessionId: attestation.uiSessionId,
        draftId: attestation.draftId,
        idempotencyKey: attestation.idempotencyKey,
        requestedAt: attestation.issuedAt,
      }).kind,
    ).toBe("native-desktop-ui");
    expect(AgentSnapshotPayloadSchema.shape.operatorOrigin.safeParse(undefined).success).toBe(true);
  });

  test("canonical signing payload ignores object insertion order", () => {
    const { signature: _signature, ...unsigned } = attestation;
    expect(operatorCreateAttestationPayload(unsigned)).toBe(
      operatorCreateAttestationPayload({
        version: unsigned.version,
        target: unsigned.target,
        actionId: unsigned.actionId,
        uiSessionId: unsigned.uiSessionId,
        draftId: unsigned.draftId,
        workspaceId: unsigned.workspaceId,
        idempotencyKey: unsigned.idempotencyKey,
        issuedAt: unsigned.issuedAt,
      }),
    );
  });
});
