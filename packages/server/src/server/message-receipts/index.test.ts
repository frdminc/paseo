import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, expect, test } from "vitest";
import { MessageReceipts } from "./index.js";

const directories: string[] = [];
afterEach(async () => {
  await Promise.all(
    directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })),
  );
});
async function fixture() {
  const directory = await mkdtemp(path.join(tmpdir(), "agent-requests-"));
  directories.push(directory);
  return { directory, requests: new MessageReceipts(directory) };
}

test("message retries survive reconstruction without submitting twice", async () => {
  const { requests, directory } = await fixture();
  let deliveries = 0;
  const input = {
    agentId: "agent",
    messageId: "arrival",
    request: { text: "hello" },
    send: async (beforeDispatch: () => Promise<void>) => {
      await beforeDispatch();
      deliveries++;
    },
  };
  await Promise.all([requests.send(input), requests.send(input)]);
  await new MessageReceipts(directory).send(input);
  expect(deliveries).toBe(1);
  await requests.send({ ...input, agentId: "another" });
  expect(deliveries).toBe(2);
});

test("ambiguous provider delivery is never blindly replayed after restart", async () => {
  const { requests, directory } = await fixture();
  let deliveries = 0;
  const input = {
    agentId: "agent",
    messageId: "arrival",
    request: {},
    send: async (beforeDispatch: () => Promise<void>) => {
      await beforeDispatch();
      deliveries++;
      throw new Error("connection lost");
    },
  };
  await expect(requests.send(input)).rejects.toThrow("connection lost");
  await expect(new MessageReceipts(directory).send(input)).rejects.toThrow(
    "agent_request_outcome_unknown",
  );
  expect(deliveries).toBe(1);
});

test("a send that fails before beforeDispatch can be retried with the same message", async () => {
  const { requests, directory } = await fixture();
  let available = false;
  let sends = 0;
  const input = {
    agentId: "agent",
    messageId: "message",
    request: {},
    send: async (beforeDispatch: () => Promise<void>) => {
      if (!available) throw new Error("mode change failed");
      await beforeDispatch();
      sends++;
    },
  };
  await expect(requests.send(input)).rejects.toThrow("mode change failed");
  available = true;
  await new MessageReceipts(directory).send(input);
  available = false;
  await requests.send(input);
  expect(sends).toBe(1);
});

test("discard only removes pending receipts with the matching incarnation", async () => {
  const { requests, directory } = await fixture();
  const agentId = "agent";
  const messageId = "same-key";
  const key = requests.keyFor(agentId, messageId);
  const file = path.join(directory, `${key}.json`);
  let incarnation: string | undefined;
  const input = {
    agentId,
    messageId,
    request: { text: "hello" },
    send: async (
      beforeDispatch: () => Promise<void>,
      _discard: () => Promise<void>,
      id?: string,
    ) => {
      incarnation = id;
      await beforeDispatch();
      throw new Error("interrupted");
    },
  };
  await expect(requests.send(input)).rejects.toThrow("interrupted");
  expect(incarnation).toEqual(expect.any(String));
  const original = await readFile(file, "utf8");
  expect(JSON.parse(original)).toMatchObject({ incarnation, state: "pending" });
  await requests.discard(key);
  await requests.discard(key, "stale-incarnation");
  expect(await readFile(file, "utf8")).toBe(original);
  await requests.discard(key, incarnation);
  await expect(readFile(file, "utf8")).rejects.toMatchObject({ code: "ENOENT" });
});
