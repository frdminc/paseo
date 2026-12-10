import type { OperatorCreateAttestation } from "./messages.js";

/** Stable field order shared by the desktop signer and daemon verifier. */
export function operatorCreateAttestationPayload(
  attestation: Omit<OperatorCreateAttestation, "signature">,
): string {
  return JSON.stringify([
    attestation.version,
    attestation.target,
    attestation.actionId,
    attestation.uiSessionId,
    attestation.draftId,
    attestation.workspaceId ?? null,
    attestation.idempotencyKey,
    attestation.issuedAt,
  ]);
}
