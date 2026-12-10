import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
  randomUUID,
  sign,
} from "node:crypto";
import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { app, safeStorage } from "electron";
import {
  OperatorCreateIntentSchema,
  type OperatorCreateAttestation,
  type OperatorCreateIntent,
} from "@getpaseo/protocol/messages";
import { operatorCreateAttestationPayload } from "@getpaseo/protocol/operator-create";

const KEY_FILE = "operator-create-capability.v2";
const KEY_PREFIX = "v2:";

interface OperatorCreateKeyPair {
  privateKey: KeyObject;
  publicKey: string;
  keyId: string;
}

let keyPromise: Promise<OperatorCreateKeyPair | null> | null = null;

function isSafeStorageUsable(): boolean {
  if (!safeStorage.isEncryptionAvailable()) {
    return false;
  }
  // `getSelectedStorageBackend()` is Linux-only in Electron and absent on macOS/Windows.
  if (
    process.platform === "linux" &&
    typeof safeStorage.getSelectedStorageBackend === "function" &&
    safeStorage.getSelectedStorageBackend() === "basic_text"
  ) {
    return false;
  }
  return true;
}

function buildKeyPair(privateKey: KeyObject): OperatorCreateKeyPair {
  const publicKeyDer = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  const publicKey = publicKeyDer.toString("base64url");
  const keyId = createHash("sha256").update(publicKeyDer).digest("base64url");
  return { privateKey, publicKey, keyId };
}

function parseSavedPrivateKey(saved: string): OperatorCreateKeyPair {
  if (!saved.startsWith(KEY_PREFIX)) {
    throw new Error("Invalid desktop operator-create key file");
  }
  const der = Buffer.from(saved.slice(KEY_PREFIX.length), "base64url");
  const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error("Invalid desktop operator-create key type");
  }
  return buildKeyPair(privateKey);
}

function loadDesktopOperatorCreateKeyPair(): Promise<OperatorCreateKeyPair | null> {
  if (!keyPromise) {
    keyPromise = loadOrCreateKeyPair().catch(() => {
      keyPromise = null;
      return null;
    });
  }
  return keyPromise;
}

/**
 * Returns only the Ed25519 SPKI public key (base64url) and its SHA-256 fingerprint
 * for passing to the local desktop-managed daemon. The private key never leaves Electron main.
 */
export async function desktopOperatorCreatePublicKey(): Promise<{
  publicKey: string;
  keyId: string;
} | null> {
  const pair = await loadDesktopOperatorCreateKeyPair();
  return pair ? { publicKey: pair.publicKey, keyId: pair.keyId } : null;
}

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

export function resetDesktopOperatorCreateKeyForTests(): void {
  keyPromise = null;
}

async function loadOrCreateKeyPair(): Promise<OperatorCreateKeyPair | null> {
  if (!isSafeStorageUsable()) {
    return null;
  }
  const filePath = path.join(app.getPath("userData"), KEY_FILE);
  if (existsSync(filePath)) {
    try {
      const saved = safeStorage.decryptString(readFileSync(filePath));
      return parseSavedPrivateKey(saved);
    } catch {
      // Corrupt or unreadable key file (e.g. OS keychain reset): replace cleanly instead of
      // aborting daemon startup or poisoning future IPC calls.
      try {
        unlinkSync(filePath);
      } catch {
        // Ignore unlink errors; atomic rename below will still replace or surface cleanly.
      }
    }
  }

  const { privateKey } = generateKeyPairSync("ed25519");
  const privateKeyDer = privateKey.export({ type: "pkcs8", format: "der" });
  const pair = buildKeyPair(privateKey);
  const temporaryPath = `${filePath}.${randomUUID()}.tmp`;
  try {
    writeFileSync(
      temporaryPath,
      safeStorage.encryptString(`${KEY_PREFIX}${privateKeyDer.toString("base64url")}`),
      {
        flag: "wx",
        mode: 0o600,
      },
    );
    renameSync(temporaryPath, filePath);
  } catch {
    try {
      unlinkSync(temporaryPath);
    } catch {
      // The temporary file may not have been created.
    }
    try {
      // A concurrent startup may have committed the same profile key first.
      if (existsSync(filePath)) {
        const saved = safeStorage.decryptString(readFileSync(filePath));
        return parseSavedPrivateKey(saved);
      }
    } catch {
      // Fall through to returning null so daemon startup is never blocked.
    }
    return null;
  }
  return pair;
}
