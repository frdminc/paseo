import { createHmac, timingSafeEqual } from "node:crypto";
import {
  OperatorCreateAttestationSchema,
  type OperatorCreateAttestation,
  type OperatorCreateOrigin,
} from "@getpaseo/protocol/messages";
import { operatorCreateAttestationPayload } from "@getpaseo/protocol/operator-create";

const KEY_ENV = "PASEO_DESKTOP_OPERATOR_CREATE_KEY";
const encodedKey = process.env[KEY_ENV];
// This key is only for request verification. Never let provider subprocesses inherit it.
delete process.env[KEY_ENV];
const verificationKey = encodedKey ? Buffer.from(encodedKey, "base64url") : null;

export interface OperatorCreateExpectation {
  target: OperatorCreateAttestation["target"];
  workspaceId?: string;
  idempotencyKey?: string;
}

export function verifyOperatorCreateAttestation(
  raw: OperatorCreateAttestation | undefined,
  expected: OperatorCreateExpectation,
  key = verificationKey,
): OperatorCreateOrigin | undefined {
  if (raw === undefined) return undefined;
  const parsed = OperatorCreateAttestationSchema.safeParse(raw);
  if (!parsed.success) throw new Error("Invalid native desktop create attestation");
  const attestation = parsed.data;
  if (
    !key ||
    key.length !== 32 ||
    attestation.target !== expected.target ||
    attestation.workspaceId !== expected.workspaceId ||
    !expected.idempotencyKey ||
    attestation.idempotencyKey !== expected.idempotencyKey
  ) {
    throw new Error("Native desktop create attestation does not match this request");
  }
  const issuedAt = Date.parse(attestation.issuedAt);
  const now = Date.now();
  if (!Number.isFinite(issuedAt) || issuedAt > now + 30_000 || now - issuedAt > 10 * 60_000) {
    throw new Error("Native desktop create attestation has expired");
  }
  const { signature, ...unsigned } = attestation;
  const expectedSignature = createHmac("sha256", key)
    .update(operatorCreateAttestationPayload(unsigned))
    .digest();
  const suppliedSignature = Buffer.from(signature, "hex");
  if (
    suppliedSignature.length !== expectedSignature.length ||
    !timingSafeEqual(suppliedSignature, expectedSignature)
  ) {
    throw new Error("Native desktop create attestation signature is invalid");
  }
  return {
    kind: "native-desktop-ui",
    actionId: attestation.actionId,
    uiSessionId: attestation.uiSessionId,
    draftId: attestation.draftId,
    ...(attestation.workspaceId ? { workspaceId: attestation.workspaceId } : {}),
    idempotencyKey: attestation.idempotencyKey,
    requestedAt: attestation.issuedAt,
  };
}
