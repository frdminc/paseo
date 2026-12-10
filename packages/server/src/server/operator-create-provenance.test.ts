import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { OperatorCreateAttestation } from "@getpaseo/protocol/messages";
import {
  canonicalOperatorCreateRequestBody,
  operatorCreateAttestationPayload,
} from "@getpaseo/protocol/operator-create";
import { verifyOperatorCreateAttestation } from "./operator-create-provenance.js";

const SAMPLE_REQUEST = {
  config: { provider: "codex", cwd: "/tmp/repo", model: "gpt-5" },
  workspaceId: "wks_1",
  initialPrompt: "hello",
};

function makeSignedAttestation(
  privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"],
  overrides: Partial<Omit<OperatorCreateAttestation, "signature">> = {},
  request: Record<string, unknown> = SAMPLE_REQUEST,
): OperatorCreateAttestation {
  const target = overrides.target ?? "agent";
  const unsigned: Omit<OperatorCreateAttestation, "signature"> = {
    version: 1,
    target,
    actionId: "11111111-1111-4111-8111-111111111111",
    uiSessionId: "22222222-2222-4222-8222-222222222222",
    draftId: "draft-1",
    workspaceId: "wks_1",
    idempotencyKey: "draft-create:v1:draft-1:abcdef01",
    intentDigest: createHash("sha256")
      .update(canonicalOperatorCreateRequestBody(target, request), "utf8")
      .digest("hex"),
    issuedAt: new Date().toISOString(),
    ...overrides,
  };
  const signature = sign(
    null,
    Buffer.from(operatorCreateAttestationPayload(unsigned), "utf8"),
    privateKey,
  ).toString("hex");
  return { ...unsigned, signature };
}

describe("verifyOperatorCreateAttestation", () => {
  it("verifies a valid Ed25519 attestation and returns persisted origin without signature", () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const attestation = makeSignedAttestation(privateKey);
    const replayCache = new Map<string, number>();

    const origin = verifyOperatorCreateAttestation(
      attestation,
      {
        target: "agent",
        workspaceId: "wks_1",
        idempotencyKey: attestation.idempotencyKey,
        request: SAMPLE_REQUEST,
      },
      { publicKey, replayCache },
    );

    expect(origin).toEqual({
      kind: "native-desktop-ui",
      actionId: attestation.actionId,
      uiSessionId: attestation.uiSessionId,
      draftId: attestation.draftId,
      workspaceId: attestation.workspaceId,
      idempotencyKey: attestation.idempotencyKey,
      requestedAt: attestation.issuedAt,
    });
  });

  it("rejects tampered request payloads, invalid signatures, replays, expired timestamps, and unkeyed daemons", () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const otherPair = generateKeyPairSync("ed25519");
    const attestation = makeSignedAttestation(privateKey);
    const replayCache = new Map<string, number>();

    // Unkeyed daemon rejects supplied attestation.
    expect(() =>
      verifyOperatorCreateAttestation(
        attestation,
        {
          target: "agent",
          workspaceId: "wks_1",
          idempotencyKey: attestation.idempotencyKey,
          request: SAMPLE_REQUEST,
        },
        { publicKey: null, replayCache },
      ),
    ).toThrow("does not match this request");

    // Wrong key rejects signature.
    expect(() =>
      verifyOperatorCreateAttestation(
        attestation,
        {
          target: "agent",
          workspaceId: "wks_1",
          idempotencyKey: attestation.idempotencyKey,
          request: SAMPLE_REQUEST,
        },
        { publicKey: otherPair.publicKey, replayCache },
      ),
    ).toThrow("signature is invalid");

    // Mutated initialPrompt / config fails intentDigest verification.
    expect(() =>
      verifyOperatorCreateAttestation(
        attestation,
        {
          target: "agent",
          workspaceId: "wks_1",
          idempotencyKey: attestation.idempotencyKey,
          request: { ...SAMPLE_REQUEST, initialPrompt: "hijacked prompt" },
        },
        { publicKey, replayCache },
      ),
    ).toThrow("does not match request payload");

    // Expired attestation fails.
    const expired = makeSignedAttestation(privateKey, {
      issuedAt: new Date(Date.now() - 11 * 60_000).toISOString(),
    });
    expect(() =>
      verifyOperatorCreateAttestation(
        expired,
        {
          target: "agent",
          workspaceId: "wks_1",
          idempotencyKey: expired.idempotencyKey,
          request: SAMPLE_REQUEST,
        },
        { publicKey, replayCache },
      ),
    ).toThrow("has expired");

    // First valid use succeeds; replaying the same actionId fails.
    verifyOperatorCreateAttestation(
      attestation,
      {
        target: "agent",
        workspaceId: "wks_1",
        idempotencyKey: attestation.idempotencyKey,
        request: SAMPLE_REQUEST,
      },
      { publicKey, replayCache },
    );
    expect(() =>
      verifyOperatorCreateAttestation(
        attestation,
        {
          target: "agent",
          workspaceId: "wks_1",
          idempotencyKey: attestation.idempotencyKey,
          request: SAMPLE_REQUEST,
        },
        { publicKey, replayCache },
      ),
    ).toThrow("already been used");
  });

  it("matches flat-config desktop requests against nested-config daemon wire requests", () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const flatWorkspaceRequest = {
      source: { kind: "directory", path: "/tmp/repo" },
      agent: {
        provider: "codex",
        cwd: "/tmp/repo",
        model: "gpt-5",
        initialPrompt: "start",
      },
    };
    const nestedWorkspaceRequest = {
      source: { kind: "directory", path: "/tmp/repo" },
      agent: {
        config: { provider: "codex", cwd: "/tmp/repo", model: "gpt-5" },
        initialPrompt: "start",
      },
    };
    const attestation = makeSignedAttestation(
      privateKey,
      { target: "workspace", workspaceId: undefined },
      flatWorkspaceRequest,
    );
    const origin = verifyOperatorCreateAttestation(
      attestation,
      {
        target: "workspace",
        workspaceId: undefined,
        idempotencyKey: attestation.idempotencyKey,
        request: nestedWorkspaceRequest,
      },
      { publicKey, replayCache: new Map() },
    );
    expect(origin?.kind).toBe("native-desktop-ui");
  });
});
