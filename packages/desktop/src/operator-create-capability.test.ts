import { createPublicKey, verify } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  canonicalOperatorCreateRequestBody,
  operatorCreateAttestationPayload,
} from "@getpaseo/protocol/operator-create";

const mockElectron = vi.hoisted(() => ({
  userDataDir: "",
  encryptionAvailable: true,
  hasBackendFn: false,
  selectedBackend: "gnome_libsecret",
  decryptShouldThrow: false,
}));

vi.mock("electron", () => ({
  app: {
    getPath: () => mockElectron.userDataDir,
  },
  safeStorage: {
    isEncryptionAvailable: () => mockElectron.encryptionAvailable,
    get getSelectedStorageBackend() {
      if (!mockElectron.hasBackendFn) return undefined;
      return () => mockElectron.selectedBackend;
    },
    encryptString: (plaintext: string) => Buffer.from(`enc:${plaintext}`, "utf8"),
    decryptString: (ciphertext: Buffer) => {
      if (mockElectron.decryptShouldThrow) {
        throw new Error("Keychain decrypt failed");
      }
      const text = ciphertext.toString("utf8");
      if (!text.startsWith("enc:")) throw new Error("Corrupt ciphertext");
      return text.slice(4);
    },
  },
}));

import {
  desktopOperatorCreatePublicKey,
  resetDesktopOperatorCreateKeyForTests,
  signDesktopOperatorCreateIntent,
} from "./operator-create-capability.js";

describe("desktop operator-create Ed25519 capability", () => {
  beforeEach(() => {
    mockElectron.userDataDir = mkdtempSync(path.join(os.tmpdir(), "paseo-op-create-"));
    mockElectron.encryptionAvailable = true;
    mockElectron.hasBackendFn = false;
    mockElectron.selectedBackend = "gnome_libsecret";
    mockElectron.decryptShouldThrow = false;
    resetDesktopOperatorCreateKeyForTests();
  });

  afterEach(() => {
    resetDesktopOperatorCreateKeyForTests();
    rmSync(mockElectron.userDataDir, { recursive: true, force: true });
  });

  it("works on macOS/Windows where safeStorage.getSelectedStorageBackend is absent and signs verifiable Ed25519 attestations", async () => {
    const pubInfo = await desktopOperatorCreatePublicKey();
    expect(pubInfo).not.toBeNull();

    const intentCanonicalJson = canonicalOperatorCreateRequestBody("agent", {
      config: { provider: "codex", cwd: "/tmp/repo" },
      workspaceId: "wks_1",
      initialPrompt: "hi",
    });
    const attestation = await signDesktopOperatorCreateIntent(
      {
        target: "agent",
        draftId: "draft-1",
        workspaceId: "wks_1",
        idempotencyKey: "key-1",
        intentCanonicalJson,
        expectedKeyId: pubInfo!.keyId,
      },
      "22222222-2222-4222-8222-222222222222",
    );
    expect(attestation).not.toBeNull();

    const { signature, ...unsigned } = attestation!;
    const publicKey = createPublicKey({
      key: Buffer.from(pubInfo!.publicKey, "base64url"),
      format: "der",
      type: "spki",
    });
    expect(
      verify(
        null,
        Buffer.from(operatorCreateAttestationPayload(unsigned), "utf8"),
        publicKey,
        Buffer.from(signature, "hex"),
      ),
    ).toBe(true);

    // Mismatched expectedKeyId refuses to sign so remote/unmatched daemons never receive bad attestations.
    const skipped = await signDesktopOperatorCreateIntent(
      {
        target: "agent",
        draftId: "draft-1",
        workspaceId: "wks_1",
        idempotencyKey: "key-1",
        intentCanonicalJson,
        expectedKeyId: "some-other-host-key-id",
      },
      "22222222-2222-4222-8222-222222222222",
    );
    expect(skipped).toBeNull();
  });

  it("recovers cleanly from a corrupt key file without crashing daemon startup or poisoning keyPromise", async () => {
    const keyPath = path.join(mockElectron.userDataDir, "operator-create-capability.v2");
    writeFileSync(keyPath, Buffer.from("not-valid-encrypted-bytes"), { mode: 0o600 });

    const recovered = await desktopOperatorCreatePublicKey();
    expect(recovered).not.toBeNull();

    // Reloading from disk reuses the newly persisted keypair (same keyId).
    resetDesktopOperatorCreateKeyForTests();
    const reloaded = await desktopOperatorCreatePublicKey();
    expect(reloaded?.keyId).toBe(recovered?.keyId);
  });

  it("returns null without throwing when safeStorage encryption is unavailable", async () => {
    mockElectron.encryptionAvailable = false;
    await expect(desktopOperatorCreatePublicKey()).resolves.toBeNull();
  });
});
