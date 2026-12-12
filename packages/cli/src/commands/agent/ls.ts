import type { Command } from "commander";
import type { HostDirectory, HostSummary } from "@getpaseo/protocol/hosts";
import type { AgentSnapshotPayload } from "@getpaseo/protocol/messages";
import { connectToDaemon } from "../../utils/client.js";
import { fetchAllAgents, type AgentDirectoryClient } from "../../utils/agent-directory.js";
import type {
  CommandOptions,
  ListResult,
  SingleResult,
  OutputSchema,
  CommandError,
} from "../../output/index.js";
import { collectMultiple } from "../../utils/command-options.js";
import { isSameOrDescendantPath, shortenHomePath } from "../../utils/paths.js";
import { resolveDisplayModel } from "./display-model.js";

type FetchAgentsOptions = NonNullable<
  Parameters<Awaited<ReturnType<typeof connectToDaemon>>["fetchAgents"]>[0]
>;

export function addLsOptions(cmd: Command): Command {
  return cmd
    .description("List agents. By default excludes archived agents.")
    .option("-a, --all", "Include archived and background agents")
    .option("-g, --global", "List agents across all directories")
    .option("--fleet", "List agents across this daemon and its registered hosts")
    .option("--background", "Include background agents and agents in background workspaces")
    .option(
      "--label <key=value>",
      "Filter by label (can be used multiple times)",
      collectMultiple,
      [],
    )
    .option("--thinking <id>", "Filter by thinking option ID");
}

/** Agent list item for structured output and table display. */
export interface AgentListItem extends Pick<
  AgentSnapshotPayload,
  "createdAt" | "updatedAt" | "lastUserMessageAt" | "archivedAt" | "backgroundWork"
> {
  id: string;
  shortId: string;
  name: string;
  provider: string;
  thinking: string;
  status: string;
  cwd: string;
  created: string;
  background: boolean;
  labels: Record<string, string>;
  workspaceId: string | null;
}

/** Helper to get relative time string */
function relativeTime(date: Date | string): string {
  const now = Date.now();
  const then = new Date(date).getTime();
  const seconds = Math.floor((now - then) / 1000);

  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} minutes ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} hours ago`;
  return `${Math.floor(seconds / 86400)} days ago`;
}

/** Schema for agent ls output */
export const agentLsSchema: OutputSchema<AgentListItem> = {
  idField: "shortId",
  columns: [
    { header: "AGENT ID", field: "shortId", width: 12 },
    { header: "NAME", field: "name", width: 20 },
    { header: "PROVIDER", field: "provider", width: 15 },
    { header: "THINKING", field: "thinking", width: 12 },
    {
      header: "STATUS",
      field: "status",
      width: 10,
      color: (value) => {
        if (value === "running") return "green";
        if (value === "idle") return "yellow";
        if (value === "error") return "red";
        return undefined;
      },
    },
    { header: "CWD", field: "cwd", width: 30 },
    { header: "CREATED", field: "created", width: 15 },
  ],
};

/** Inclusive listings mark background agents so they read apart from visible ones. */
const agentLsInclusiveSchema: OutputSchema<AgentListItem> = {
  ...agentLsSchema,
  columns: [
    ...agentLsSchema.columns,
    { header: "BACKGROUND", field: (item) => (item.background ? "yes" : "-"), width: 10 },
  ],
};

/** Transform agent snapshot to AgentListItem */
function toListItem(agent: AgentSnapshotPayload): AgentListItem {
  const model = resolveDisplayModel(agent);
  return {
    id: agent.id,
    shortId: agent.id.slice(0, 7),
    name: agent.title ?? "-",
    provider: model ? `${agent.provider}/${model}` : agent.provider,
    thinking: agent.effectiveThinkingOptionId ?? "auto",
    status: agent.status,
    cwd: shortenHomePath(agent.cwd),
    created: relativeTime(agent.createdAt),
    createdAt: agent.createdAt,
    updatedAt: agent.updatedAt,
    lastUserMessageAt: agent.lastUserMessageAt,
    archivedAt: agent.archivedAt,
    backgroundWork: agent.backgroundWork,
    background: agent.background === true,
    labels: agent.labels,
    workspaceId: agent.workspaceId ?? null,
  };
}

export type AgentLsResult = ListResult<AgentListItem>;

export interface AgentLsOptions extends CommandOptions {
  /** -a: Include archived agents */
  all?: boolean;
  /** -g: List agents across all directories */
  global?: boolean;
  /** --fleet: List agents across registered hosts */
  fleet?: boolean;
  /** --background: Include background workspace agents */
  background?: boolean;
  /** Filter by specific status */
  status?: string;
  /** Filter by specific cwd */
  cwd?: string;
  /** Filter by labels (key=value format) */
  label?: string[];
  /** Filter by thinking option ID */
  thinking?: string;
}

function parseLabelFilters(labels: string[] | undefined): Record<string, string> {
  return Object.fromEntries(
    (labels ?? []).map((label) => {
      const separator = label.indexOf("=");
      const key = label.slice(0, separator);
      if (separator === -1 || !key.trim()) {
        throw {
          code: "INVALID_LABEL",
          message: `Invalid label format: ${label}`,
          details: "Labels must include a non-empty key in key=value format",
        } satisfies CommandError;
      }
      return [key, label.slice(separator + 1)];
    }),
  );
}

export function buildAgentLsFetchOptions(
  options: Pick<AgentLsOptions, "all" | "global" | "background" | "label" | "thinking">,
): FetchAgentsOptions {
  const labelFilters = parseLabelFilters(options.label);
  const normalizedThinkingOptionId = options.thinking?.trim();
  const daemonFilter: NonNullable<FetchAgentsOptions["filter"]> = {};

  if (options.all) {
    daemonFilter.includeArchived = true;
  }
  if (options.background || options.all) {
    daemonFilter.includeBackground = true;
  }
  if (Object.keys(labelFilters).length > 0) {
    daemonFilter.labels = labelFilters;
  }
  if (normalizedThinkingOptionId) {
    daemonFilter.thinkingOptionId = normalizedThinkingOptionId;
  }

  const fetchOptions: FetchAgentsOptions = {};
  if (!options.global && !options.all) {
    fetchOptions.scope = "active";
  }
  if (Object.keys(daemonFilter).length > 0) {
    fetchOptions.filter = daemonFilter;
  }
  return fetchOptions;
}

interface AgentLsClient extends AgentDirectoryClient {
  close(): Promise<void>;
}

interface FleetLsClient extends AgentLsClient {
  listHosts(): Promise<HostDirectory>;
  connectHost(serverId: string): Promise<AgentLsClient>;
}

type FleetListItem = AgentListItem & { serverId: string; hostName: string | null };

interface FleetHostResult {
  serverId: string | null;
  hostName: string | null;
  registrationId: string | null;
  status: "listed" | "disabled" | "unavailable";
  reason?: string;
}

export interface FleetAgentListing {
  complete: boolean;
  hosts: FleetHostResult[];
  agents: FleetListItem[];
}

export type AgentLsCommandResult = AgentLsResult | SingleResult<FleetAgentListing>;

async function fleetLsSchema(inclusive: boolean): Promise<OutputSchema<FleetAgentListing>> {
  const { renderTable } = await import("../../output/table.js");
  const schema = inclusive ? agentLsInclusiveSchema : agentLsSchema;
  const hostText = (host: Pick<FleetHostResult, "hostName" | "serverId">) =>
    `${host.hostName ?? "?"} (${host.serverId ?? "?"})`;
  return {
    idField: () => "",
    columns: [],
    renderHuman(result, options) {
      if (result.type !== "single") return "";
      const { agents, hosts } = result.data;
      const table = renderTable<FleetListItem>(
        {
          type: "list",
          data: agents,
          schema: {
            idField: "id",
            columns: [{ header: "HOST", field: hostText }, ...schema.columns],
          },
        },
        options,
      );
      const notes = hosts
        .filter(
          (host) =>
            host.status !== "listed" || !agents.some((agent) => agent.serverId === host.serverId),
        )
        .map(
          (host) =>
            `${hostText(host)}: ${host.status === "listed" ? "no matching agents" : (host.reason ?? host.status)}`,
        );
      return [table, ...notes].filter(Boolean).join("\n");
    },
  };
}

async function connectFleet(
  options: Parameters<typeof connectToDaemon>[0],
): Promise<FleetLsClient> {
  const origin = await connectToDaemon(options);
  try {
    // Keep the ordinary CLI lean. The full SDK opens a routed scope using the
    // daemon's saved credentials and verifies the registered server identity.
    const { createPaseoApi } = await import("@getpaseo/client");
    const api = createPaseoApi(origin);
    return {
      fetchAgents: (request) => origin.fetchAgents(request),
      listHosts: () => api.hosts.list(),
      async connectHost(serverId) {
        const remote = await api.hosts.client(serverId);
        return {
          fetchAgents: (request) => remote.agents.list(request),
          close: () => remote.dispose(),
        };
      },
      async close() {
        try {
          await api.dispose();
        } finally {
          await origin.close();
        }
      },
    };
  } catch (error) {
    await origin.close().catch(() => {});
    throw error;
  }
}

/** One inventory per server. An online registration takes precedence over inactive aliases. */
function distinctHosts(directory: HostDirectory): HostSummary[] {
  const registrations = new Map<string, HostSummary>();
  for (const host of directory.hosts) {
    if (host.serverId === directory.self.serverId) continue;
    const key = host.serverId ? `server:${host.serverId}` : `registration:${host.registrationId}`;
    const existing = registrations.get(key);
    if (!existing || (host.enabled && (!existing.enabled || host.status === "online"))) {
      registrations.set(key, host);
    }
  }
  return [...registrations.values()];
}

function registrationState(host: HostSummary): FleetHostResult {
  return {
    serverId: host.serverId,
    hostName: host.label,
    registrationId: host.registrationId,
    status: host.enabled ? "unavailable" : "disabled",
    ...(host.enabled ? { reason: host.serverId ? host.status : "server identity unknown" } : {}),
  };
}

export async function listFleetAgents(
  options: AgentLsOptions,
  connect: typeof connectFleet = connectFleet,
): Promise<SingleResult<FleetAgentListing>> {
  if (options.quiet) {
    throw {
      code: "INVALID_FLEET_OUTPUT",
      message: "--fleet requires host-qualified output. Omit --quiet.",
    } satisfies CommandError;
  }
  validateThinkingFilter(options);
  const fetchOptions = buildAgentLsFetchOptions({ ...options, global: true });
  const client = await connect({ target: options.daemonTarget });
  const hosts: FleetHostResult[] = [];
  const agents: FleetListItem[] = [];
  async function collect(
    directory: AgentDirectoryClient,
    serverId: string,
    hostName: string | null,
    registrationId: string | null,
  ) {
    const rows = filterAndSortAgents(
      await fetchAllAgents(directory, fetchOptions),
      options,
      fetchOptions,
    );
    agents.push(
      ...rows.map((agent) => ({ ...toListItem(agent), cwd: agent.cwd, serverId, hostName })),
    );
    hosts.push({ serverId, hostName, registrationId, status: "listed" });
  }
  try {
    const directory = await client.listHosts();
    await collect(client, directory.self.serverId, directory.self.label, null);
    for (const host of distinctHosts(directory)) {
      if (!host.enabled || host.status !== "online" || !host.serverId) {
        hosts.push(registrationState(host));
        continue;
      }
      let remote: AgentLsClient | undefined;
      try {
        remote = await client.connectHost(host.serverId);
        await collect(remote, host.serverId, host.label, host.registrationId);
      } catch {
        hosts.push({ ...registrationState(host), reason: "agent inventory unavailable" });
      } finally {
        await remote?.close().catch(() => {});
      }
    }
    return {
      type: "single",
      data: { complete: hosts.every((host) => host.status !== "unavailable"), hosts, agents },
      schema: await fleetLsSchema(!!(options.all || options.background)),
    };
  } finally {
    await client.close().catch(() => {});
  }
}

/**
 * Agent ls command semantics:
 * - `paseo agent ls`    → active non-archived agents
 * - `paseo agent ls -g` → global non-archived agents
 * - `paseo agent ls -a` → all agents, including archived and background
 * - `paseo agent ls -ag` → global agents, including archived
 */
export async function runLsCommand(
  options: AgentLsOptions,
  _command: Command,
): Promise<AgentLsCommandResult> {
  if (options.fleet) {
    const result = await listFleetAgents(options);
    if (!result.data.complete) process.exitCode = 2;
    return result;
  }
  return listAgents(options);
}

function validateThinkingFilter(options: AgentLsOptions): void {
  if (options.thinking !== undefined && !options.thinking.trim()) {
    throw {
      code: "INVALID_THINKING_OPTION",
      message: "--thinking cannot be empty",
    } satisfies CommandError;
  }
}

function filterAndSortAgents(
  snapshots: AgentSnapshotPayload[],
  options: AgentLsOptions,
  fetchOptions: FetchAgentsOptions,
): AgentSnapshotPayload[] {
  const labelFilters = Object.entries(fetchOptions.filter?.labels ?? {});
  const cwd = options.cwd;
  const agents = snapshots.filter(
    (agent) =>
      (options.all || !agent.archivedAt) &&
      (!options.status || agent.status === options.status) &&
      (!cwd || isSameOrDescendantPath(cwd, agent.cwd)) &&
      labelFilters.every(([key, value]) => agent.labels[key] === value),
  );
  const statusOrder: Record<string, number> = { running: 0, idle: 1 };
  return agents.sort(
    (a, b) =>
      (statusOrder[a.status] ?? 999) - (statusOrder[b.status] ?? 999) ||
      new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
  );
}

export async function listAgents(
  options: AgentLsOptions,
  connect: (
    options: Parameters<typeof connectToDaemon>[0],
  ) => Promise<AgentLsClient> = connectToDaemon,
): Promise<AgentLsResult> {
  const fetchOptions = buildAgentLsFetchOptions(options);
  const client = await connect({ target: options.daemonTarget });

  try {
    validateThinkingFilter(options);
    const agents = filterAndSortAgents(
      await fetchAllAgents(client, fetchOptions),
      options,
      fetchOptions,
    );
    await client.close();

    return {
      type: "list",
      data: agents.map(toListItem),
      schema: options.all || options.background ? agentLsInclusiveSchema : agentLsSchema,
    };
  } catch (err) {
    await client.close().catch(() => {});
    const message = err instanceof Error ? err.message : String(err);
    const error: CommandError = {
      code: "LIST_AGENTS_FAILED",
      message: `Failed to list agents: ${message}`,
    };
    throw error;
  }
}
