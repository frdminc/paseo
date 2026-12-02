import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test, vi } from "vitest";
import { createAgentMessageDelivery } from "./delivery.js";
import pino from "pino";
import { AgentManager } from "../agent-manager.js";
import { AgentStorage } from "../agent-storage.js";
import { createTestAgentClient } from "../../test-utils/fake-agent-client.js";
import { MessageReceipts } from "../../message-receipts/index.js";
import { PendingInboxStore, type PendingAgentMessage } from "./pending-inbox-store.js";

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

test("a cold archived agent without a timeline keeps the quarantine row and pending receipt", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-cold-archived-receipt-"));
  const logger = pino({ level: "silent" });
  const storage = new AgentStorage(join(home, "agents"), logger);
  const manager = new AgentManager({
    registry: storage,
    clients: { codex: createTestAgentClient("codex") },
    logger,
  });
  const receiptsDirectory = join(home, "receipts");
  const receipts = new MessageReceipts(receiptsDirectory);
  const dispatch = vi.fn(async () => "turn_started" as const);
  const completeReceipt = vi.fn((key: string) => receipts.complete(key));
  const discardReceipt = vi.fn((key: string) => receipts.discard(key));
  const store = new PendingInboxStore(home, vi.fn());

  try {
    const agent = await manager.createAgent({ provider: "codex", cwd: home }, undefined, {
      workspaceId: undefined,
    });
    const { archivedAt } = await manager.archiveAgent(agent.id);
    expect(manager.getAgent(agent.id)).toBeNull();
    expect(await storage.get(agent.id)).toMatchObject({ archivedAt });
    const receiptKey = receipts.keyFor(agent.id, "message");
    await expect(
      receipts.send({
        agentId: agent.id,
        messageId: "message",
        request: { prompt: "follow-up" },
        async send(beforeDispatch) {
          await beforeDispatch();
          throw new Error("interrupted after marking receipt pending");
        },
      }),
    ).rejects.toThrow("interrupted");
    const receiptPath = join(receiptsDirectory, `${receiptKey}.json`);
    const pending = await readFile(receiptPath, "utf8");
    expect(JSON.parse(pending)).toMatchObject({ state: "pending" });
    store.save([peerRow(agent.id, "message", receiptKey)]);
    const delivery = createAgentMessageDelivery({
      pendingInboxStore: store,
      startPaused: true,
      dispatch,
      onError: vi.fn(),
      completeReceipt,
      discardReceipt,
    });
    try {
      await delivery.recoverArchivedReceipts(
        (id) => id === agent.id,
        (id) => manager.getDeliveredPeerMessageIds(id),
      );
      delivery.resumePending(() => false);
      await delivery.close();
      expect(store.loadQuarantine()).toEqual([
        expect.objectContaining({ recipientId: agent.id, messageId: "message", receiptKey }),
      ]);
      expect(await readFile(receiptPath, "utf8")).toBe(pending);
      expect(completeReceipt).not.toHaveBeenCalled();
      expect(discardReceipt).not.toHaveBeenCalled();
      expect(dispatch).not.toHaveBeenCalled();
    } finally {
      await delivery.close();
    }
  } finally {
    await manager.flush();
    await storage.flush();
    await rm(home, { recursive: true, force: true });
  }
});

function peerRow(
  recipientId: string,
  messageId: string,
  receiptKey = messageId,
): PendingAgentMessage {
  return {
    recipientId,
    messageId,
    receiptKey,
    source: { kind: "agent-message", agentId: "peer" },
    prompt: "follow-up",
    activeTurnBehavior: "queue",
    admittedAt: "2026-12-01T00:00:00.000Z",
    held: false,
    status: "dispatching",
  };
}

test("archived quarantine settlement keeps the same message ID for another recipient", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-quarantine-identity-"));
  const store = new PendingInboxStore(home, vi.fn());
  store.quarantine([peerRow("first", "message", "first-receipt")]);
  store.quarantine([peerRow("second", "message", "second-receipt")]);
  expect(store.loadQuarantine()).toHaveLength(2);
  const discardReceipt = vi.fn(async () => {});
  const delivery = createAgentMessageDelivery({
    pendingInboxStore: store,
    startPaused: true,
    dispatch: vi.fn(async () => "turn_started" as const),
    onError: vi.fn(),
    discardReceipt,
  });
  try {
    await delivery.recoverArchivedReceipts(
      (id) => id === "first",
      async () => new Set(),
    );
    expect(discardReceipt).toHaveBeenCalledExactlyOnceWith("first-receipt");
    expect(store.loadQuarantine()).toEqual([peerRow("second", "message", "second-receipt")]);
  } finally {
    await delivery.close();
    await rm(home, { recursive: true, force: true });
  }
});

test("archived recovery rewrites quarantine within its byte budget", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-quarantine-budget-"));
  const old = [peerRow("old", "old-1"), peerRow("old", "old-2"), peerRow("old", "old-3")];
  const incoming = [peerRow("new", "new-1"), peerRow("new", "new-2"), peerRow("new", "new-3")];
  const fileBytes = Buffer.byteLength(JSON.stringify(incoming));
  const store = new PendingInboxStore(home, vi.fn(), { fileBytes });
  store.quarantine(old);
  store.save(incoming);
  const completeReceipt = vi.fn(async () => {});
  const delivery = createAgentMessageDelivery({
    pendingInboxStore: store,
    startPaused: true,
    dispatch: vi.fn(async () => "turn_started" as const),
    onError: vi.fn(),
    completeReceipt,
  });
  try {
    await delivery.recoverArchivedReceipts(
      () => true,
      async (id) => (id === "new" ? new Set(["new-1"]) : null),
    );
    const content = await readFile(join(home, "pending-inboxes.quarantine.json"), "utf8");
    expect(Buffer.byteLength(content)).toBeLessThanOrEqual(fileBytes);
    expect(completeReceipt).toHaveBeenCalledExactlyOnceWith("new-1");
    expect(store.loadQuarantine()).toEqual(incoming.slice(1));
  } finally {
    await delivery.close();
    await rm(home, { recursive: true, force: true });
  }
});
