import { describe, expect, it } from "vitest";
import {
  AgentCreateRequestSchema,
  AgentSnapshotPayloadSchema,
  ServerInfoStatusPayloadSchema,
  WorkspaceCreateRequestSchema,
} from "./messages.js";
import {
  canonicalOperatorCreateRequestBody,
  operatorCreateAttestationPayload,
} from "./operator-create.js";

const SAMPLE_ATTESTATION = {
  version: 1 as const,
  target: "agent" as const,
  actionId: "11111111-1111-4111-8111-111111111111",
  uiSessionId: "22222222-2222-4222-8222-222222222222",
  draftId: "draft-1",
  workspaceId: "wks_1",
  idempotencyKey: "draft-create:v1:draft-1:abcdef01",
  intentDigest: "b".repeat(64),
  issuedAt: "2026-12-09T12:00:00.000Z",
  signature: "a".repeat(128),
};

describe("native desktop operator-create protocol", () => {
  it("accepts optional signed Ed25519 attestations on desktop create requests", () => {
    const agentReq = AgentCreateRequestSchema.parse({
      type: "agent.create.request",
      requestId: "req-1",
      config: { provider: "codex", cwd: "/tmp/repo" },
      idempotencyKey: SAMPLE_ATTESTATION.idempotencyKey,
      operatorCreateAttestation: SAMPLE_ATTESTATION,
    });
    expect(agentReq.operatorCreateAttestation).toEqual(SAMPLE_ATTESTATION);

    const workspaceReq = WorkspaceCreateRequestSchema.parse({
      type: "workspace.create.request",
      requestId: "req-2",
      source: { kind: "directory", path: "/tmp/repo" },
      idempotencyKey: SAMPLE_ATTESTATION.idempotencyKey,
      operatorCreateAttestation: { ...SAMPLE_ATTESTATION, target: "workspace" },
    });
    expect(workspaceReq.operatorCreateAttestation?.target).toBe("workspace");
  });

  it("keeps new attestation, origin, and server_info keyId fields optional for older peers", () => {
    const req = AgentCreateRequestSchema.parse({
      type: "agent.create.request",
      requestId: "req-1",
      config: { provider: "codex", cwd: "/tmp/repo" },
    });
    expect(req.operatorCreateAttestation).toBeUndefined();

    const snapshot = AgentSnapshotPayloadSchema.parse({
      id: "agent-1",
      provider: "codex",
      cwd: "/tmp/repo",
      model: null,
      createdAt: "2026-12-09T12:00:00.000Z",
      updatedAt: "2026-12-09T12:00:00.000Z",
      lastUserMessageAt: null,
      status: "idle",
      capabilities: {
        supportsStreaming: true,
        supportsSessionPersistence: true,
        supportsDynamicModes: false,
        supportsMcpServers: false,
        supportsReasoningStream: false,
        supportsToolInvocations: true,
        supportsRewindConversation: false,
        supportsRewindFiles: false,
        supportsRewindBoth: false,
      },
      currentModeId: null,
      availableModes: [],
      pendingPermissions: [],
      persistence: null,
      title: null,
    });
    expect(snapshot.operatorOrigin).toBeUndefined();

    const serverInfoWithoutKey = ServerInfoStatusPayloadSchema.parse({
      status: "server_info",
      serverId: "srv_1",
    });
    expect(serverInfoWithoutKey.operatorCreateKeyId).toBeUndefined();

    const serverInfoWithKey = ServerInfoStatusPayloadSchema.parse({
      status: "server_info",
      serverId: "srv_1",
      operatorCreateKeyId: "key-fingerprint-1",
    });
    expect(serverInfoWithKey.operatorCreateKeyId).toBe("key-fingerprint-1");
  });

  it("canonical signing payload and intent body ignore object insertion order and normalize flat vs nested config", () => {
    const { signature: _sig, ...unsigned } = SAMPLE_ATTESTATION;
    const reordered = {
      issuedAt: unsigned.issuedAt,
      intentDigest: unsigned.intentDigest,
      idempotencyKey: unsigned.idempotencyKey,
      workspaceId: unsigned.workspaceId,
      draftId: unsigned.draftId,
      uiSessionId: unsigned.uiSessionId,
      actionId: unsigned.actionId,
      target: unsigned.target,
      version: unsigned.version,
    };
    expect(operatorCreateAttestationPayload(unsigned)).toBe(
      operatorCreateAttestationPayload(reordered),
    );

    const flat = canonicalOperatorCreateRequestBody("agent", {
      provider: "codex",
      cwd: "/tmp/repo",
      model: "gpt-5",
      initialPrompt: "hello",
      workspaceId: "wks_1",
    });
    const nested = canonicalOperatorCreateRequestBody("agent", {
      workspaceId: "wks_1",
      initialPrompt: "hello",
      config: { model: "gpt-5", cwd: "/tmp/repo", provider: "codex" },
    });
    expect(flat).toBe(nested);
  });
});
