import type { DaemonClient } from "@getpaseo/client/internal/daemon-client";
import type { OperatorCreateAttestation } from "@getpaseo/protocol/messages";
import { canonicalOperatorCreateRequestBody } from "@getpaseo/protocol/operator-create";
import { getDesktopHost } from "@/desktop/host";

export async function attestDesktopOperatorCreate(input: {
  client: Pick<DaemonClient, "getLastServerInfoMessage">;
  target: OperatorCreateAttestation["target"];
  draftId: string;
  workspaceId?: string;
  idempotencyKey: string;
  request: Record<string, unknown>;
}): Promise<OperatorCreateAttestation | undefined> {
  const expectedKeyId = input.client.getLastServerInfoMessage()?.operatorCreateKeyId;
  if (!expectedKeyId) return undefined;
  const attest = getDesktopHost()?.operatorCreate?.attest;
  if (!attest) return undefined;
  return (
    (await attest({
      target: input.target,
      draftId: input.draftId,
      ...(input.workspaceId ? { workspaceId: input.workspaceId } : {}),
      idempotencyKey: input.idempotencyKey,
      intentCanonicalJson: canonicalOperatorCreateRequestBody(input.target, input.request),
      expectedKeyId,
    })) ?? undefined
  );
}
