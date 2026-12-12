import { randomUUID } from "node:crypto";
import type { Command } from "commander";
import type { CommandError, CommandOptions } from "../output/index.js";
import { connectToDaemon } from "./client.js";

export interface RegisteredAgentOptions extends CommandOptions {
  server?: string;
}

export function addAgentServerOption(command: Command): Command {
  return command.option("--server <server-id>", "Use a host registered with the local daemon");
}

const SERVER_ID = /^srv_[A-Za-z0-9_-]+$/;
const AGENT_ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;

export function registeredAgentServer(
  options: RegisteredAgentOptions,
  agentId: string,
): string | undefined {
  if (options.server === undefined) return undefined;
  if (
    options.daemonTarget.kind !== "instance" ||
    options.home !== undefined ||
    options.host !== undefined
  ) {
    throw {
      code: "TARGET_AMBIGUOUS",
      message: "--server uses the local daemon. Omit --host, --home, and PASEO_HOST.",
    } satisfies CommandError;
  }
  if (!SERVER_ID.test(options.server)) {
    throw {
      code: "INVALID_SERVER_ID",
      message: "--server requires a registered server ID.",
    } satisfies CommandError;
  }
  if (!AGENT_ID.test(agentId)) {
    throw {
      code: "INVALID_AGENT_ID",
      message: "--server requires a full agent ID.",
    } satisfies CommandError;
  }
  return options.server;
}

export async function connectToAgentHost(
  target: CommandOptions["daemonTarget"],
  serverId?: string,
) {
  const origin = await connectToDaemon({ target });
  const originServerId = origin.getLastServerInfoMessage()?.serverId;
  if (!serverId || originServerId === serverId) {
    return { client: origin, originServerId, close: () => origin.close() };
  }
  const { client, close } = await createRegisteredConnection(origin, serverId);
  return { client, originServerId, close };
}

async function createRegisteredConnection(
  origin: Awaited<ReturnType<typeof connectToDaemon>>,
  serverId: string,
) {
  let remote: Awaited<ReturnType<typeof connectToDaemon>> | undefined;
  try {
    // Load the native routed transport only for registered-host calls. It uses the
    // origin daemon's authenticated link, without opening the destination endpoint.
    const { createHostChannelTransport } = await import("@getpaseo/client/node");
    const { DaemonClientCore } = await import("@getpaseo/client/node/lean");
    const scope = randomUUID();
    remote = new DaemonClientCore({
      url: "ws://routed-host/ws",
      clientId: scope,
      frameCodecs: origin.getFrameCodecs(),
      transportFactory: createHostChannelTransport(origin, serverId, scope, null),
      reconnect: { enabled: false },
    });
    await remote.connect();
    if (remote.getLastServerInfoMessage()?.serverId !== serverId) {
      throw {
        code: "HOST_IDENTITY_MISMATCH",
        message: "The registered route did not confirm the requested server identity.",
      } satisfies CommandError;
    }
    const client = remote;
    return {
      client,
      async close() {
        try {
          await client.close();
        } finally {
          await origin.close();
        }
      },
    };
  } catch (error) {
    await remote?.close().catch(() => {});
    await origin.close().catch(() => {});
    throw error;
  }
}
