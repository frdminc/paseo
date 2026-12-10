import { createHash, randomUUID, sign } from "node:crypto";
import {
  OperatorCreateIntentSchema,
  type OperatorCreateAttestation,
  type OperatorCreateIntent,
} from "@getpaseo/protocol/messages";
import { operatorCreateAttestationPayload } from "@getpaseo/protocol/operator-create";
import {
  desktopOperatorCreatePublicKey,
  loadDesktopOperatorCreateKeyPair,
  resetDesktopOperatorCreateKeyForTests,
} from "./operator-create-key.js";

export { desktopOperatorCreatePublicKey, resetDesktopOperatorCreateKeyForTests };

export async function signDesktopOperatorCreateIntent(
  rawIntent: OperatorCreateIntent,
  uiSessionId: string,
): Promise<OperatorCreateAttestation | null> {
  const parsed = OperatorCreateIntentSchema.safeParse(rawIntent);
  if (!parsed.success) throw new Error("Invalid desktop operator-create intent");
  const pair = await loadDesktopOperatorCreateKeyPair();
  if (!pair) return null;
  if (parsed.data.expectedKeyId && parsed.data.expectedKeyId !== pair.keyId) {
    return null;
  }
  const intentDigest = createHash("sha256")
    .update(parsed.data.intentCanonicalJson, "utf8")
    .digest("hex");
  const unsigned: Omit<OperatorCreateAttestation, "signature"> = {
    version: 1 as const,
    target: parsed.data.target,
    draftId: parsed.data.draftId,
    ...(parsed.data.workspaceId ? { workspaceId: parsed.data.workspaceId } : {}),
    idempotencyKey: parsed.data.idempotencyKey,
    intentDigest,
    actionId: randomUUID(),
    uiSessionId,
    issuedAt: new Date().toISOString(),
  };
  const signature = sign(
    null,
    Buffer.from(operatorCreateAttestationPayload(unsigned), "utf8"),
    pair.privateKey,
  ).toString("hex");
  return { ...unsigned, signature };
}
