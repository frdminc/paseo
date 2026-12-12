import { afterEach, describe, expect, it, vi } from "vitest";
import { Command } from "commander";
import { buildNoWaitResult, runSendCommand } from "./send.js";

const agentId = "11111111-1111-4111-8111-111111111111";

describe("buildNoWaitResult", () => {
  it("reports the behavior the host applied to an agent's message", () => {
    expect(
      buildNoWaitResult(agentId, {
        deliveryStatus: "queued",
        activeTurnBehavior: "steer",
        guidance: "The agent is idle, so your message starts a turn now.",
      }),
    ).toEqual({
      agentId,
      status: "queued",
      activeTurnBehavior: "steer",
      message: "The agent is idle, so your message starts a turn now.",
    });
  });

  it("leaves the behavior out when the host does not report one", () => {
    expect(buildNoWaitResult(agentId, {})).toEqual({
      agentId,
      status: "sent",
      message: "Message sent, not waiting for completion",
    });
  });
});

const { connect } = vi.hoisted(() => ({ connect: vi.fn() }));
vi.mock("../../utils/registered-agent-host.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../utils/registered-agent-host.js")>()),
  connectToAgentHost: connect,
}));

const options = {
  daemonTarget: { kind: "instance" as const, home: "/origin" },
  server: "srv_registered",
  wait: false,
};
const command = new Command("send");

afterEach(() => {
  connect.mockReset();
  vi.unstubAllEnvs();
});

function routedClient(archivedAt: string | null = null, id = agentId) {
  const fetchAgent = vi.fn().mockResolvedValue({ agent: { id, archivedAt } });
  const sendAgentMessage = vi.fn().mockResolvedValue({ deliveryStatus: "queued" });
  const close = vi.fn().mockResolvedValue(undefined);
  connect.mockResolvedValue({
    client: { fetchAgent, sendAgentMessage },
    close,
    originServerId: "srv_origin",
  });
  return { fetchAgent, sendAgentMessage, close };
}

describe("registered sends", () => {
  it("sends an exact recipient a queued prompt with qualified caller provenance", async () => {
    vi.stubEnv("PASEO_AGENT_ID", "22222222-2222-4222-8222-222222222222");
    const { fetchAgent, sendAgentMessage, close } = routedClient();
    const result = await runSendCommand(agentId, "hello", options, command);
    expect(connect).toHaveBeenCalledExactlyOnceWith(options.daemonTarget, options.server);
    expect(fetchAgent).toHaveBeenCalledExactlyOnceWith({ agentId });
    expect(sendAgentMessage).toHaveBeenCalledExactlyOnceWith(
      agentId,
      "hello",
      expect.objectContaining({
        activeTurnBehavior: "queue",
        sourceAgentId: "22222222-2222-4222-8222-222222222222",
        sourceAgentServerId: "srv_origin",
      }),
    );
    expect(result.data.status).toBe("queued");
    expect(close).toHaveBeenCalledTimes(1);
  });

  it("tells the remote daemon to preserve archival even if it races a human send", async () => {
    vi.stubEnv("PASEO_AGENT_ID", undefined);
    const { sendAgentMessage } = routedClient();
    await runSendCommand(agentId, "hello", options, command);
    expect(sendAgentMessage).toHaveBeenCalledExactlyOnceWith(
      agentId,
      "hello",
      expect.objectContaining({ unarchive: false, activeTurnBehavior: "queue" }),
    );
  });

  it("refuses an archived recipient and closes the route without dispatch", async () => {
    const { sendAgentMessage, close } = routedClient("2026-12-12T00:00:00.000Z");
    await expect(runSendCommand(agentId, "hello", options, command)).rejects.toMatchObject({
      code: "AGENT_ARCHIVED",
    });
    expect(sendAgentMessage).not.toHaveBeenCalled();
    expect(close).toHaveBeenCalledTimes(1);
  });

  it("refuses a different agent from a legacy identifier lookup", async () => {
    const { sendAgentMessage } = routedClient(null, "33333333-3333-4333-8333-333333333333");
    await expect(runSendCommand(agentId, "hello", options, command)).rejects.toMatchObject({
      code: "AGENT_NOT_FOUND",
    });
    expect(sendAgentMessage).not.toHaveBeenCalled();
  });

  it.each([
    [
      "--host with --server",
      { ...options, host: "example.test:7263" },
      agentId,
      "TARGET_AMBIGUOUS",
    ],
    ["--home with --server", { ...options, home: "/profile" }, agentId, "TARGET_AMBIGUOUS"],
    ["a short ID", options, "1111111", "INVALID_AGENT_ID"],
    [
      "a direct endpoint masquerading as a server ID",
      { ...options, server: "example.test:7263" },
      agentId,
      "INVALID_SERVER_ID",
    ],
    [
      "interrupt",
      { ...options, behavior: "interrupt" as const },
      agentId,
      "INVALID_AGENT_BEHAVIOR",
    ],
  ])("refuses %s before connecting", async (_name, input, id, code) => {
    await expect(runSendCommand(id, "hello", input, command)).rejects.toMatchObject({ code });
    expect(connect).not.toHaveBeenCalled();
  });
});
