import type { OperatorCreateAttestation, OperatorCreateIntent } from "@getpaseo/protocol/messages";
import { getDesktopHost } from "@/desktop/host";

export async function attestDesktopOperatorCreate(
  intent: OperatorCreateIntent,
): Promise<OperatorCreateAttestation | undefined> {
  const attest = getDesktopHost()?.operatorCreate?.attest;
  if (!attest) return undefined;
  return (await attest(intent)) ?? undefined;
}
