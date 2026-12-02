import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test, vi } from "vitest";
import { createAgentMessageDelivery } from "./delivery.js";
import { PendingInboxStore } from "./pending-inbox-store.js";

test("archived peer receipts settle independently without replaying interrupted messages", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-archived-receipts-"));
  const store = new PendingInboxStore(home, vi.fn());
  const row = (id: string) =>
    ({
      messageId: id,
      receiptKey: id,
      recipientId: "archived",
      source: { kind: "agent-message", agentId: "peer" },
      prompt: "follow-up",
      activeTurnBehavior: "queue",
      admittedAt: new Date().toISOString(),
      held: false,
      status: "dispatching",
    }) as const;
  store.save([row("retry"), row("delivered"), row("undelivered")]);
  const dispatch = vi.fn(async () => "turn_started" as const);
  const completeReceipt = vi.fn(async (key: string) => {
    if (key === "retry") throw new Error("receipt unavailable");
  });
  const discardReceipt = vi.fn(async () => {});
  const readHistory = vi.fn(async () => new Set(["retry", "delivered"]));
  const delivery = createAgentMessageDelivery({
    pendingInboxStore: store,
    startPaused: true,
    dispatch,
    onError: vi.fn(),
    completeReceipt,
    discardReceipt,
  });
  try {
    await delivery.recoverArchivedReceipts(() => true, readHistory);
    expect(readHistory).toHaveBeenCalledOnce();
    expect(completeReceipt.mock.calls).toEqual([["retry"], ["delivered"]]);
    expect(discardReceipt).toHaveBeenCalledWith("undelivered");
    expect(store.loadQuarantine().map(({ messageId }) => messageId)).toEqual(["retry"]);
    expect(dispatch).not.toHaveBeenCalled();
  } finally {
    await delivery.close();
    await rm(home, { recursive: true, force: true });
  }
});
