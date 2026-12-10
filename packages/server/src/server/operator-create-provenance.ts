import { createHash, createPublicKey, type KeyObject, timingSafeEqual, verify } from "node:crypto";
import {
  OperatorCreateAttestationSchema,
  type OperatorCreateAttestation,
  type OperatorCreateOrigin,
} from "@getpaseo/protocol/messages";
import {
  canonicalOperatorCreateRequestBody,
  operatorCreateAttestationPayload,
} from "@getpaseo/protocol/operator-create";

const PUBLIC_KEY_ENV = "PASEO_DESKTOP_OPERATOR_CREATE_PUBLIC_KEY";
const MAX_FUTURE_SKEW_MS = 30_000;
const MAX_ATTESTATION_AGE_MS = 10 * 60_000;
const MAX_REPLAY_ENTRIES = 10_000;

interface VerificationKeyState {
  publicKey: KeyObject;
  keyId: string;
}

function loadVerificationKeyFromEncoded(encoded: string | undefined): VerificationKeyState | null {
  if (!encoded) return null;
  try {
    const der = Buffer.from(encoded, "base64url");
    if (der.length === 0) return null;
    const publicKey = createPublicKey({ key: der, format: "der", type: "spki" });
    if (publicKey.asymmetricKeyType !== "ed25519") return null;
    const keyId = createHash("sha256").update(der).digest("base64url");
    return { publicKey, keyId };
  } catch {
    return null;
  }
}

const encodedPublicKey = process.env[PUBLIC_KEY_ENV];
// Remove from process.env after reading so provider subprocesses do not inherit runtime control vars.
delete process.env[PUBLIC_KEY_ENV];
const verificationState = loadVerificationKeyFromEncoded(encodedPublicKey);
const defaultUsedActionIds = new Map<string, number>();

export function getOperatorCreateVerificationKeyId(): string | null {
  return verificationState?.keyId ?? null;
}

export interface OperatorCreateExpectation {
  target: OperatorCreateAttestation["target"];
  workspaceId?: string;
  idempotencyKey?: string;
  request: Record<string, unknown>;
}

function pruneExpiredReplayEntries(cache: Map<string, number>, now: number): void {
  for (const [actionId, expiresAt] of cache) {
    if (expiresAt <= now) {
      cache.delete(actionId);
    }
  }
}

function recordReplayEntry(cache: Map<string, number>, actionId: string, expiresAt: number): void {
  cache.set(actionId, expiresAt);
  while (cache.size > MAX_REPLAY_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (!oldest) break;
    cache.delete(oldest);
  }
}

function assertAttestationMatchesRequest(
  attestation: OperatorCreateAttestation,
  expected: OperatorCreateExpectation,
  publicKey: KeyObject | null,
): void {
  if (
    !publicKey ||
    publicKey.asymmetricKeyType !== "ed25519" ||
    attestation.target !== expected.target ||
    attestation.workspaceId !== expected.workspaceId ||
    !expected.idempotencyKey ||
    attestation.idempotencyKey !== expected.idempotencyKey
  ) {
    throw new Error("Native desktop create attestation does not match this request");
  }
}

function assertAttestationCrypto(
  attestation: OperatorCreateAttestation,
  expected: OperatorCreateExpectation,
  publicKey: KeyObject,
): void {
  const expectedDigest = createHash("sha256")
    .update(canonicalOperatorCreateRequestBody(expected.target, expected.request), "utf8")
    .digest();
  const suppliedDigest = Buffer.from(attestation.intentDigest, "hex");
  if (
    suppliedDigest.length !== expectedDigest.length ||
    !timingSafeEqual(suppliedDigest, expectedDigest)
  ) {
    throw new Error("Native desktop create attestation does not match request payload");
  }

  const { signature, ...unsigned } = attestation;
  const payload = Buffer.from(operatorCreateAttestationPayload(unsigned), "utf8");
  const suppliedSignature = Buffer.from(signature, "hex");
  if (suppliedSignature.length !== 64 || !verify(null, payload, publicKey, suppliedSignature)) {
    throw new Error("Native desktop create attestation signature is invalid");
  }
}

export function verifyOperatorCreateAttestation(
  raw: OperatorCreateAttestation | undefined,
  expected: OperatorCreateExpectation,
  options?: {
    publicKey?: KeyObject | null;
    replayCache?: Map<string, number>;
    now?: number;
  },
): OperatorCreateOrigin | undefined {
  if (raw === undefined) return undefined;
  const parsed = OperatorCreateAttestationSchema.safeParse(raw);
  if (!parsed.success) throw new Error("Invalid native desktop create attestation");
  const attestation = parsed.data;
  const publicKey =
    options?.publicKey !== undefined ? options.publicKey : (verificationState?.publicKey ?? null);
  assertAttestationMatchesRequest(attestation, expected, publicKey);

  const issuedAt = Date.parse(attestation.issuedAt);
  const now = options?.now ?? Date.now();
  if (
    !Number.isFinite(issuedAt) ||
    issuedAt > now + MAX_FUTURE_SKEW_MS ||
    now - issuedAt > MAX_ATTESTATION_AGE_MS
  ) {
    throw new Error("Native desktop create attestation has expired");
  }

  assertAttestationCrypto(attestation, expected, publicKey!);

  const replayCache = options?.replayCache ?? defaultUsedActionIds;
  pruneExpiredReplayEntries(replayCache, now);
  if (replayCache.has(attestation.actionId)) {
    throw new Error("Native desktop create attestation has already been used");
  }
  recordReplayEntry(
    replayCache,
    attestation.actionId,
    issuedAt + MAX_ATTESTATION_AGE_MS + MAX_FUTURE_SKEW_MS,
  );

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
