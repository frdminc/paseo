import { type Command, Option } from "commander";
import type { AgentActiveTurnBehavior } from "@getpaseo/protocol/messages";
import { collectMultiple } from "../../utils/command-options.js";
import {
  addAgentServerOption,
  connectToAgentHost,
  registeredAgentServer,
  type RegisteredAgentOptions,
} from "../../utils/registered-agent-host.js";
import type { AgentMessageReceipt } from "@getpaseo/client/internal/daemon-client";
import type { SingleResult, OutputSchema, CommandError } from "../../output/index.js";
import { readFile } from "node:fs/promises";
import { extname, resolve } from "node:path";

/** Result type for agent send command */
export interface AgentSendResult {
  agentId: string;
  status: "queued" | "sent" | "completed" | "timeout" | "permission" | "error";
  /** What the host applied to an agent's message with a running turn. */
  activeTurnBehavior?: AgentActiveTurnBehavior;
  message: string;
}

/** Schema for agent send output */
export const agentSendSchema: OutputSchema<AgentSendResult> = {
  idField: "agentId",
  columns: [
    { header: "AGENT ID", field: "agentId", width: 12 },
    { header: "STATUS", field: "status", width: 12 },
    { header: "MESSAGE", field: "message", width: 40 },
  ],
};

export interface AgentSendOptions extends RegisteredAgentOptions {
  behavior?: AgentActiveTurnBehavior;
  wait?: boolean;
  image?: string[];
  prompt?: string;
  promptFile?: string;
}

export function addSendOptions(cmd: Command): Command {
  return addAgentServerOption(cmd)
    .description("Send a message/task to an existing agent")
    .argument("<id>", "Agent ID (or prefix)")
    .argument("[prompt]", "The message to send")
    .option("--prompt <text>", "Provide the message inline as a flag")
    .option("--prompt-file <path>", "Read the message from a UTF-8 text file")
    .option("--image <path>", "Attach image(s) to the message", collectMultiple, [])
    .addOption(
      new Option(
        "--behavior <behavior>",
        "From an agent (PASEO_AGENT_ID set), the daemon chooses the default. Steer joins the running turn or queues if the provider cannot steer; queue waits for the turn to end; interrupt replaces it. From a person, the default is interrupt",
      ).choices(["queue", "steer", "interrupt"]),
    )
    .option("--no-wait", "Return immediately without waiting for completion");
}

/**
 * Read image files and convert them to base64 data URIs
 */
async function readImageFiles(
  imagePaths: string[],
): Promise<Array<{ data: string; mimeType: string }>> {
  return Promise.all(
    imagePaths.map(async (path) => {
      try {
        const buffer = await readFile(path);
        const ext = extname(path).toLowerCase();

        let mimeType = "image/jpeg";
        switch (ext) {
          case ".png":
            mimeType = "image/png";
            break;
          case ".jpg":
          case ".jpeg":
            mimeType = "image/jpeg";
            break;
          case ".gif":
            mimeType = "image/gif";
            break;
          case ".webp":
            mimeType = "image/webp";
            break;
          default:
            mimeType = "image/jpeg";
        }

        return { data: buffer.toString("base64"), mimeType };
      } catch (err) {
        if (err && typeof err === "object" && "code" in err) throw err;
        const message = err instanceof Error ? err.message : String(err);
        throw {
          code: "IMAGE_READ_ERROR",
          message: `Failed to read image file: ${path}`,
          details: message,
        } satisfies CommandError;
      }
    }),
  );
}

async function resolvePromptInput(options: {
  promptArgument: string | undefined;
  promptOption: string | undefined;
  promptFile: string | undefined;
}): Promise<string> {
  const promptText = options.promptArgument?.trim();
  const promptOptionText = options.promptOption?.trim();
  const promptFilePath = options.promptFile?.trim();
  const providedSourceCount = [promptText, promptOptionText, promptFilePath].filter(Boolean).length;

  if (providedSourceCount > 1) {
    const error: CommandError = {
      code: "CONFLICTING_PROMPT_INPUT",
      message: "Provide exactly one of prompt argument, --prompt, or --prompt-file",
    };
    throw error;
  }

  if (promptText) {
    return options.promptArgument as string;
  }

  if (promptOptionText) {
    return options.promptOption as string;
  }

  if (!promptFilePath) {
    const error: CommandError = {
      code: "MISSING_PROMPT",
      message: "A prompt is required",
      details:
        "Usage: paseo agent send [options] <id> [prompt] | --prompt <text> | --prompt-file <path>",
    };
    throw error;
  }

  try {
    return await readFile(resolve(promptFilePath), "utf8");
  } catch (err) {
    if (err && typeof err === "object" && "code" in err) throw err;
    const message = err instanceof Error ? err.message : String(err);
    const error: CommandError = {
      code: "PROMPT_FILE_READ_ERROR",
      message: `Failed to read prompt file: ${promptFilePath}`,
      details: message,
    };
    throw error;
  }
}

type SendWaitState = Awaited<
  ReturnType<Awaited<ReturnType<typeof connectToAgentHost>>["client"]["waitForFinish"]>
>;

function buildSendResult(agentIdArg: string, state: SendWaitState): AgentSendResult {
  const agentId = state.final?.id ?? agentIdArg;
  if (state.status === "timeout") {
    return { agentId, status: "timeout", message: "Timed out waiting for agent to finish" };
  }
  if (state.status === "permission") {
    return { agentId, status: "permission", message: "Agent is waiting for permission" };
  }
  if (state.status === "error") {
    return {
      agentId,
      status: "error",
      message: state.error ?? "Agent finished with error",
    };
  }
  return { agentId, status: "completed", message: "Agent completed processing the message" };
}

export function buildNoWaitResult(agentId: string, receipt: AgentMessageReceipt): AgentSendResult {
  return {
    agentId,
    status: receipt.deliveryStatus ?? "sent",
    ...(receipt.activeTurnBehavior ? { activeTurnBehavior: receipt.activeTurnBehavior } : {}),
    message: sendReceiptMessage(receipt),
  };
}

function sendReceiptMessage(receipt: AgentMessageReceipt): string {
  if (receipt.deliveryStatus !== "queued") return "Message sent, not waiting for completion";
  // COMPAT(agentActiveTurnBehaviors): added in v0.17.2, remove after 2027-05-22 once daemon
  // floor >= v0.17.2. Older hosts return no guidance.
  return receipt.guidance ?? "Message queued for delivery after the current turn ends";
}

export async function runSendCommand(
  agentIdArg: string,
  prompt: string | undefined,
  options: AgentSendOptions,
  _command: Command,
): Promise<SingleResult<AgentSendResult>> {
  // Validate arguments
  if (!agentIdArg || agentIdArg.trim().length === 0) {
    const error: CommandError = {
      code: "MISSING_AGENT_ID",
      message: "Agent ID is required",
      details: "Usage: paseo agent send [options] <id> [prompt]",
    };
    throw error;
  }

  const serverId = registeredAgentServer(options, agentIdArg);
  if (serverId && options.behavior !== undefined && options.behavior !== "queue") {
    throw {
      code: "INVALID_AGENT_BEHAVIOR",
      message: "--server supports queued messages only.",
    } satisfies CommandError;
  }

  const promptInput = await resolvePromptInput({
    promptArgument: prompt,
    promptOption: options.prompt,
    promptFile: options.promptFile,
  });

  const { client, originServerId, close } = await connectToAgentHost(
    options.daemonTarget,
    serverId,
  );

  try {
    // Read image files if provided
    const images =
      options.image && options.image.length > 0 ? await readImageFiles(options.image) : undefined;

    const sourceAgentId = process.env.PASEO_AGENT_ID?.trim() || undefined;
    let destinationAgentId = agentIdArg;
    if (serverId) {
      const snapshot = await client.fetchAgent({ agentId: agentIdArg });
      if (!snapshot || snapshot.agent.id.toLowerCase() !== agentIdArg.toLowerCase()) {
        throw {
          code: "AGENT_NOT_FOUND",
          message: `Agent not found: ${agentIdArg}`,
        } satisfies CommandError;
      }
      destinationAgentId = snapshot.agent.id;
      if (snapshot.agent.archivedAt) {
        throw {
          code: "AGENT_ARCHIVED",
          message: "The registered server's agent is archived.",
        } satisfies CommandError;
      }
      if (sourceAgentId && !originServerId) {
        throw {
          code: "HOST_IDENTITY_UNKNOWN",
          message: "Could not qualify the sender with its server identity.",
        } satisfies CommandError;
      }
    }
    // The native queue also rejects an archive that races the inspection above.
    const receipt = await client.sendAgentMessage(destinationAgentId, promptInput, {
      images,
      sourceAgentId,
      ...(serverId && sourceAgentId ? { sourceAgentServerId: originServerId } : {}),
      ...(serverId && !sourceAgentId ? { unarchive: false as const } : {}),
      activeTurnBehavior: serverId ? "queue" : options.behavior,
    });

    // If --no-wait, return immediately
    if (options.wait === false) {
      await close();

      return {
        type: "single",
        data: buildNoWaitResult(destinationAgentId, receipt),
        schema: agentSendSchema,
      };
    }

    const state = await client.waitForFinish(destinationAgentId, 600000); // 10 minute timeout
    await close();

    return {
      type: "single",
      data: buildSendResult(destinationAgentId, state),
      schema: agentSendSchema,
    };
  } catch (err) {
    await close().catch(() => {});

    // Re-throw CommandError as-is
    if (err && typeof err === "object" && "code" in err) {
      throw err;
    }

    const message = err instanceof Error ? err.message : String(err);
    const error: CommandError = {
      code: "SEND_FAILED",
      message: `Failed to send message: ${message}`,
    };
    throw error;
  }
}
