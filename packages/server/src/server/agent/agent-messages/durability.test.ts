import * as fs from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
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

vi.mock("node:fs", { spy: true });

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
    expect(discardReceipt).toHaveBeenCalledWith("undelivered", undefined);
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
    expect(discardReceipt).toHaveBeenCalledExactlyOnceWith("first-receipt", undefined);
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

test("a quarantine reread error preserves unresolved rows on disk and in memory", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-quarantine-reread-"));
  const warn = vi.fn();
  const store = new PendingInboxStore(home, warn);
  const path = join(home, "pending-inboxes.quarantine.json");
  const rows = [peerRow("archived", "row-settled"), peerRow("archived", "row-failed")];
  const originalFs = await vi.importActual<typeof fs>("node:fs");
  const completeReceipt = vi.fn(async (key: string) => {
    if (key !== "row-failed") return;
    vi.mocked(fs.readFileSync).mockImplementationOnce((...args) => {
      if (args[0] === path)
        throw Object.assign(new Error("quarantine temporarily unreadable"), { code: "EIO" });
      return Reflect.apply(originalFs.readFileSync, undefined, args);
    });
    throw new Error("receipt temporarily unavailable");
  });
  store.quarantine(rows);
  const original = await readFile(path, "utf8");
  const delivery = createAgentMessageDelivery({
    pendingInboxStore: store,
    startPaused: true,
    dispatch: vi.fn(async () => "turn_started" as const),
    onError: vi.fn(),
    completeReceipt,
  });
  const recover = () =>
    delivery.recoverArchivedReceipts(
      () => true,
      async () => new Set(["row-settled", "row-failed"]),
    );
  try {
    await recover();
    expect(warn).toHaveBeenCalledWith(
      expect.objectContaining({ cause: expect.objectContaining({ code: "EIO" }) }),
      "Could not update pending agent message file",
    );
    expect(await readFile(path, "utf8")).toBe(original);
    completeReceipt.mockClear().mockResolvedValue(undefined);
    await recover();
    expect(completeReceipt.mock.calls).toEqual([["row-settled"], ["row-failed"]]);
    expect(store.loadQuarantine()).toEqual([]);
  } finally {
    vi.mocked(fs.readFileSync).mockReset();
    await delivery.close();
    await rm(home, { recursive: true, force: true });
  }
});

test("a rejected quarantine merge preserves interrupted rows across admission and restart", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-quarantine-startup-"));
  const quarantine = join(home, "pending-inboxes.quarantine.json");
  const corrupt = "[{}]";
  const store = new PendingInboxStore(home, vi.fn(), { rows: 2 });
  const interrupted = { ...peerRow("archived", "interrupted"), dedupeKeys: ["notice:one"] };
  await writeFile(quarantine, corrupt);
  store.save([interrupted]);
  const dispatch = vi.fn(async () => "turn_started" as const);
  const options = { pendingInboxStore: store, startPaused: true, dispatch, onError: vi.fn() };
  const first = createAgentMessageDelivery(options);
  try {
    const duplicate = first.enqueue({
      recipientId: interrupted.recipientId,
      messageId: "duplicate",
      prompt: "duplicate",
      dedupeKeys: interrupted.dedupeKeys,
    });
    expect(duplicate.messageId).toBe(interrupted.messageId);

    const unrelated = first.enqueue({ recipientId: "other", messageId: "new", prompt: "new" });
    expect(store.load()).toEqual([expect.objectContaining({ messageId: "new" }), interrupted]);
    expect(() =>
      first.enqueue({ recipientId: "extra", messageId: "overflow", prompt: "overflow" }),
    ).toThrow("already holds 2 messages");
    first.resumePending();
    await unrelated.dispatched;
    await first.close();
    expect(store.load()).toEqual([interrupted]);
    expect(await readFile(quarantine, "utf8")).toBe(corrupt);

    await writeFile(quarantine, "[]");
    const restarted = createAgentMessageDelivery(options);
    try {
      restarted.resumePending();
      await restarted.close();
      expect(store.load()).toEqual([]);
      expect(store.loadQuarantine()).toEqual([interrupted]);
      expect(dispatch).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ recipientId: "other" }),
      );
    } finally {
      await restarted.close();
    }
  } finally {
    await first.close();
    await rm(home, { recursive: true, force: true });
  }
});

test("archived recovery removes only settled interrupted rows that quarantine rejected", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-retained-archive-"));
  const quarantine = join(home, "pending-inboxes.quarantine.json");
  const corrupt = "[{}]";
  const store = new PendingInboxStore(home, vi.fn());
  const interrupted = peerRow("archived", "keep");
  await writeFile(quarantine, corrupt);
  store.save([peerRow("archived", "settle"), interrupted]);
  const completeReceipt = vi.fn(async () => {});
  const discardReceipt = vi.fn(async () => {
    throw new Error("receipt unavailable");
  });
  const dispatch = vi.fn(async () => "turn_started" as const);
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
      () => true,
      async () => new Set(["settle"]),
    );
    expect(completeReceipt).toHaveBeenCalledExactlyOnceWith("settle");
    expect(discardReceipt).toHaveBeenCalledExactlyOnceWith("keep", undefined);
    expect(store.load()).toEqual([interrupted]);
    expect(await readFile(quarantine, "utf8")).toBe(corrupt);
    expect(dispatch).not.toHaveBeenCalled();
  } finally {
    await delivery.close();
    await rm(home, { recursive: true, force: true });
  }
});
