import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { app, safeStorage } from "electron";
import {
  OperatorCreateIntentSchema,
  type OperatorCreateAttestation,
  type OperatorCreateIntent,
} from "@getpaseo/protocol/messages";
import { operatorCreateAttestationPayload } from "@getpaseo/protocol/operator-create";

const KEY_FILE = "operator-create-capability.v1";
let keyPromise: Promise<Buffer | null> | null = null;

export function desktopOperatorCreateKey(): Promise<Buffer | null> {
  keyPromise ??= loadOrCreateKey();
  return keyPromise;
}

export async function signDesktopOperatorCreateIntent(
  rawIntent: OperatorCreateIntent,
  uiSessionId: string,
): Promise<OperatorCreateAttestation | null> {
  const parsed = OperatorCreateIntentSchema.safeParse(rawIntent);
  if (!parsed.success) throw new Error("Invalid desktop operator-create intent");
  const key = await desktopOperatorCreateKey();
  if (!key) return null;
  const unsigned = {
    version: 1 as const,
    ...parsed.data,
    actionId: randomUUID(),
    uiSessionId,
    issuedAt: new Date().toISOString(),
  };
  const signature = createHmac("sha256", key)
    .update(operatorCreateAttestationPayload(unsigned))
    .digest("hex");
  return { ...unsigned, signature };
}

async function loadOrCreateKey(): Promise<Buffer | null> {
  if (
    !safeStorage.isEncryptionAvailable() ||
    safeStorage.getSelectedStorageBackend() === "basic_text"
  ) {
    return null;
  }
  const filePath = path.join(app.getPath("userData"), KEY_FILE);
  if (existsSync(filePath)) {
    const saved = safeStorage.decryptString(readFileSync(filePath));
    if (!saved.startsWith("v1:")) throw new Error("Invalid desktop operator-create key file");
    const key = Buffer.from(saved.slice(3), "base64url");
    if (key.length !== 32) throw new Error("Invalid desktop operator-create key length");
    return key;
  }

  const key = randomBytes(32);
  const temporaryPath = `${filePath}.${randomUUID()}.tmp`;
  try {
    writeFileSync(temporaryPath, safeStorage.encryptString(`v1:${key.toString("base64url")}`), {
      flag: "wx",
      mode: 0o600,
    });
    renameSync(temporaryPath, filePath);
  } catch (error) {
    try {
      unlinkSync(temporaryPath);
    } catch {
      // The temporary file may not have been created.
    }
    try {
      // A concurrent startup may have committed the same profile key first.
      if (existsSync(filePath)) {
        const saved = safeStorage.decryptString(readFileSync(filePath));
        const existing = Buffer.from(saved.slice(3), "base64url");
        if (saved.startsWith("v1:") && existing.length === 32) return existing;
      }
    } catch {
      // Preserve the original write failure below.
    }
    throw error;
  }
  return key;
}
