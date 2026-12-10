import { createHmac } from "node:crypto";
import { describe, expect, test } from "vitest";
import type { OperatorCreateAttestation } from "@getpaseo/protocol/messages";
import { operatorCreateAttestationPayload } from "@getpaseo/protocol/operator-create";
import { verifyOperatorCreateAttestation } from "./operator-create-provenance.js";

const key = Buffer.alloc(32, 0x42);

function signedAttestation(
  overrides: Partial<Omit<OperatorCreateAttestation, "signature">> = {},
): OperatorCreateAttestation {
  const unsigned = {
    version: 1 as const,
    target: "agent" as const,
    actionId: "4e75ab1d-4a65-4767-b6ab-b7e0a6cb33ba",
    uiSessionId: "b0f2d2e0-c1fd-4bb0-9a07-5ca4989764b4",
    draftId: "draft-1",
    workspaceId: "wks_0123456789abcdef",
    idempotencyKey: "create-1",
    issuedAt: new Date().toISOString(),
    ...overrides,
  };
  return {
    ...unsigned,
    signature: createHmac("sha256", key)
      .update(operatorCreateAttestationPayload(unsigned))
      .digest("hex"),
  };
}

describe("verifyOperatorCreateAttestation", () => {
  test("returns a normalized origin only for a valid, request-bound signature", () => {
    const attestation = signedAttestation();
    expect(
      verifyOperatorCreateAttestation(
        attestation,
        {
          target: "agent",
          workspaceId: "wks_0123456789abcdef",
          idempotencyKey: "create-1",
        },
        key,
      ),
    ).toEqual({
      kind: "native-desktop-ui",
      actionId: attestation.actionId,
      uiSessionId: attestation.uiSessionId,
      draftId: "draft-1",
      workspaceId: "wks_0123456789abcdef",
      idempotencyKey: "create-1",
      requestedAt: attestation.issuedAt,
    });
  });

  test("rejects forged signatures and mismatched target, workspace, or idempotency key", () => {
    const attestation = signedAttestation();
    expect(() =>
      verifyOperatorCreateAttestation(
        { ...attestation, signature: "0".repeat(64) },
        { target: "agent", workspaceId: attestation.workspaceId, idempotencyKey: "create-1" },
        key,
      ),
    ).toThrow("signature is invalid");
    for (const expected of [
      {
        target: "workspace" as const,
        workspaceId: attestation.workspaceId,
        idempotencyKey: "create-1",
      },
      { target: "agent" as const, workspaceId: "wks_other", idempotencyKey: "create-1" },
      { target: "agent" as const, workspaceId: attestation.workspaceId, idempotencyKey: "other" },
    ]) {
      expect(() => verifyOperatorCreateAttestation(attestation, expected, key)).toThrow(
        "does not match this request",
      );
    }
  });

  test("keeps absent attestations unmarked and rejects expired signatures", () => {
    expect(
      verifyOperatorCreateAttestation(undefined, {
        target: "agent",
      }),
    ).toBeUndefined();
    const expired = signedAttestation({ issuedAt: "2020-01-01T00:00:00.000Z" });
    expect(() =>
      verifyOperatorCreateAttestation(
        expired,
        {
          target: "agent",
          workspaceId: expired.workspaceId,
          idempotencyKey: expired.idempotencyKey,
        },
        key,
      ),
    ).toThrow("has expired");
  });
});
