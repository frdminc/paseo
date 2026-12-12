import { describe, expect, it } from "vitest";
import type { HostSummary } from "@getpaseo/protocol/hosts";
import type { AgentSnapshotPayload } from "@getpaseo/protocol/messages";
import { render } from "../../output/render.js";
import { buildAgentLsFetchOptions, listAgents, listFleetAgents } from "./ls.js";

const daemonTarget = { kind: "endpoint" as const, host: "example.test:12345" };

function createPagingClient() {
  const daemonAgents = [3, 2, 1].map(
    (n): AgentSnapshotPayload => ({
      id: `${n}${n}${n}${n}${n}${n}${n}${n}-0000-4000-8000-000000000000`,
      provider: "codex",
      title: `agent ${n}`,
      status: "closed",
      archivedAt: null,
      cwd: "/tmp/project",
      createdAt: `2026-10-0${n}T00:00:00.000Z`,
      updatedAt: `2026-10-0${n}T02:00:00.000Z`,
      labels: n === 3 ? { bot: "worker", issue: "42" } : {},
      workspaceId: n === 3 ? "workspace-3" : undefined,
      model: null,
      lastUserMessageAt: n === 3 ? "2026-10-03T01:00:00.000Z" : null,
      backgroundWork: n === 3 ? { count: 2, runningCount: 1 } : undefined,
      currentModeId: null,
      availableModes: [],
      pendingPermissions: [],
      persistence: null,
      capabilities: {
        supportsStreaming: true,
        supportsSessionPersistence: true,
        supportsDynamicModes: false,
        supportsMcpServers: true,
        supportsReasoningStream: true,
        supportsToolInvocations: true,
      },
    }),
  );

  // The fake daemon pages two agents at a time, newest first by the requested key
  // (updated_at by default), and agent 1 is updated right after the first page is served.
  const fetchAgents = async (options?: {
    sort?: { key: string }[];
    page?: { cursor?: string };
  }) => {
    const key: "createdAt" | "updatedAt" =
      options?.sort?.[0]?.key === "created_at" ? "createdAt" : "updatedAt";
    const cursor = options?.page?.cursor;
    const ordered = daemonAgents
      .filter((agent) => cursor === undefined || agent[key] < cursor)
      .sort((left, right) => right[key].localeCompare(left[key]));
    const page = ordered.slice(0, 2);
    const hasMore = ordered.length > 2;
    if (cursor === undefined) {
      daemonAgents[2]!.updatedAt = "2026-10-09T00:00:00.000Z";
    }
    return {
      entries: page.map((agent) => ({ agent })),
      pageInfo: { nextCursor: hasMore ? page[page.length - 1]![key] : null },
    };
  };
  return { fetchAgents, close: async () => {} };
}

describe("buildAgentLsFetchOptions", () => {
  it("fetches active agents by default", () => {
    expect(buildAgentLsFetchOptions({})).toEqual({
      scope: "active",
    });
  });

  it("keeps label and thinking filters within the active scope", () => {
    expect(
      buildAgentLsFetchOptions({
        label: ["surface=workspace"],
        thinking: " medium ",
      }),
    ).toEqual({
      scope: "active",
      filter: {
        labels: { surface: "workspace" },
        thinkingOptionId: "medium",
      },
    });
  });

  it("preserves empty values and punctuation in repeated label filters", () => {
    const options = buildAgentLsFetchOptions({ label: ["tag=v=1,rc", "empty="] });
    expect(options.filter?.labels).toEqual({ tag: "v=1,rc", empty: "" });
  });

  it("asks the daemon for internal agents only with --internal", () => {
    expect(buildAgentLsFetchOptions({ background: true, global: true })).toEqual({
      filter: { includeBackground: true },
    });
  });

  it("fetches global non-archived agents for -g", () => {
    expect(buildAgentLsFetchOptions({ global: true })).toEqual({});
  });

  it("includes archived and background agents with -a", () => {
    expect(buildAgentLsFetchOptions({ all: true })).toEqual({
      filter: {
        includeArchived: true,
        includeBackground: true,
      },
    });
  });

  it("fetches all global agents for -a -g", () => {
    expect(buildAgentLsFetchOptions({ all: true, global: true })).toEqual({
      filter: {
        includeArchived: true,
        includeBackground: true,
      },
    });
  });

  it("applies filters to global queries", () => {
    expect(
      buildAgentLsFetchOptions({
        global: true,
        label: ["surface=workspace"],
        thinking: " medium ",
      }),
    ).toEqual({
      filter: {
        labels: { surface: "workspace" },
        thinkingOptionId: "medium",
      },
    });
  });
});

describe("runLsCommand", () => {
  it.each(["team", "=blue", "  =blue"])(
    "rejects the whole listing when a label filter is malformed (%j)",
    async (label) => {
      await expect(
        listAgents({ daemonTarget, label: ["bot=worker", label] }, async () =>
          createPagingClient(),
        ),
      ).rejects.toMatchObject({ code: "INVALID_LABEL", message: `Invalid label format: ${label}` });
    },
  );

  it("includes agent snapshot metadata in JSON listings", async () => {
    const result = await listAgents({ daemonTarget, global: true }, async () =>
      createPagingClient(),
    );
    const rows = JSON.parse(render(result, { format: "json" }));

    expect(rows).toMatchObject([
      {
        name: "agent 3",
        labels: { bot: "worker", issue: "42" },
        workspaceId: "workspace-3",
        createdAt: "2026-10-03T00:00:00.000Z",
        updatedAt: "2026-10-03T02:00:00.000Z",
        lastUserMessageAt: "2026-10-03T01:00:00.000Z",
        archivedAt: null,
        backgroundWork: { count: 2, runningCount: 1 },
      },
      { name: "agent 2", labels: {}, workspaceId: null, lastUserMessageAt: null },
      { name: "agent 1", labels: {}, workspaceId: null },
    ]);
    expect(rows[1]).not.toHaveProperty("backgroundWork");
  });

  it("lists agents on every page, including one updated during the listing", async () => {
    const result = await listAgents({ daemonTarget, all: true, global: true }, async () =>
      createPagingClient(),
    );

    expect(result.data.map((item) => item.name)).toEqual(["agent 3", "agent 2", "agent 1"]);
  });

  it("marks background agents in a BACKGROUND column only for inclusive listings", async () => {
    const client = createPagingClient();
    const fetchAgents: typeof client.fetchAgents = async (options) => {
      const page = await client.fetchAgents(options);
      return {
        ...page,
        entries: page.entries.map(({ agent }) => ({
          agent: agent.title === "agent 2" ? { ...agent, background: true } : agent,
        })),
      };
    };
    const connect = async () => ({ ...client, fetchAgents });

    const inclusive = await listAgents({ daemonTarget, all: true, global: true }, connect);
    const rows = render(inclusive, { noColor: true }).split("\n");
    expect(rows[0]).toMatch(/BACKGROUND\s*$/);
    expect(rows.slice(1).map((row) => row.trim().split(/\s+/).at(-1))).toEqual(["-", "yes", "-"]);

    const ordinary = await listAgents({ daemonTarget, global: true }, connect);
    expect(render(ordinary, { noColor: true })).not.toContain("BACKGROUND");
  });
});

function registration(id: string, changes: Partial<HostSummary> = {}): HostSummary {
  return {
    registrationId: id,
    serverId: `srv_${id}`,
    label: id,
    source: { id: "user", key: id },
    metadata: {},
    enabled: true,
    status: "online",
    targetDescription: "hidden",
    lastOnlineAt: null,
    nextRetryAt: null,
    error: null,
    ...changes,
  };
}

describe("listFleetAgents", () => {
  it("paginates the managing daemon and each registered server once, qualifying duplicate agent IDs", async () => {
    const calls: string[] = [];
    const local = createPagingClient();
    const origin = { serverId: "srv_mac", label: "mac" };
    const result = await listFleetAgents(
      { daemonTarget, fleet: true, label: ["bot=worker"] },
      async () => ({
        async listHosts() {
          return {
            self: origin,
            hosts: [
              registration("duplicate", { serverId: "srv_vps", status: "error" }),
              registration("vps"),
              registration("local-copy", { serverId: origin.serverId }),
            ],
          };
        },
        fetchAgents(options) {
          expect(options?.scope).toBeUndefined();
          expect(options?.filter?.labels).toEqual({ bot: "worker" });
          return local.fetchAgents(options);
        },
        async connectHost(serverId) {
          calls.push(`opened:${serverId}`);
          const remote = createPagingClient();
          return {
            fetchAgents(options) {
              expect(options?.scope).toBeUndefined();
              expect(options?.filter?.labels).toEqual({ bot: "worker" });
              return remote.fetchAgents(options);
            },
            async close() {
              calls.push(`closed:${serverId}`);
            },
          };
        },
        async close() {
          calls.push("closed:local");
        },
      }),
    );
    expect(calls).toEqual(["opened:srv_vps", "closed:srv_vps", "closed:local"]);
    expect(result.data.complete).toBe(true);
    expect(result.data.hosts).toMatchObject([
      { serverId: "srv_mac", hostName: "mac", status: "listed" },
      { serverId: "srv_vps", hostName: "vps", status: "listed" },
    ]);
    expect(result.data.agents).toMatchObject([
      { serverId: "srv_mac", hostName: "mac", name: "agent 3" },
      { serverId: "srv_vps", hostName: "vps", name: "agent 3" },
    ]);
    expect(result.data.agents[0]?.id).toBe(result.data.agents[1]?.id);
    expect(JSON.parse(render(result, { format: "json" }))).toEqual(
      JSON.parse(JSON.stringify(result.data)),
    );
  });

  it("reports offline and failing routes without losing reachable agents", async () => {
    const failed = createPagingClient();
    let closed = false;
    const result = await listFleetAgents({ daemonTarget, fleet: true }, async () => ({
      ...createPagingClient(),
      async listHosts() {
        return {
          self: { serverId: "srv_mac", label: "mac" },
          hosts: [
            registration("offline", { status: "offline" }),
            registration("disabled", { enabled: false, status: "disabled" }),
            registration("unknown", { serverId: null, status: "connecting" }),
            registration("refused"),
            registration("broken"),
            registration("online"),
          ],
        };
      },
      async connectHost(serverId) {
        if (serverId === "srv_refused") throw new Error("local daemon refused remote route");
        if (serverId === "srv_online") return createPagingClient();
        expect(serverId).toBe("srv_broken");
        return {
          fetchAgents(options) {
            if (options?.page?.cursor) throw new Error("route dropped mid-read");
            return failed.fetchAgents(options);
          },
          async close() {
            closed = true;
          },
        };
      },
    }));
    expect(closed).toBe(true);
    expect(result.data.complete).toBe(false);
    expect(result.data.hosts).toMatchObject([
      { serverId: "srv_mac", status: "listed" },
      { serverId: "srv_offline", status: "unavailable", reason: "offline" },
      { serverId: "srv_disabled", status: "disabled" },
      { serverId: null, status: "unavailable", reason: "server identity unknown" },
      { serverId: "srv_refused", status: "unavailable" },
      { serverId: "srv_broken", status: "unavailable" },
      { serverId: "srv_online", status: "listed" },
    ]);
    expect(result.data.agents.map(({ serverId }) => serverId)).toEqual([
      "srv_mac",
      "srv_mac",
      "srv_mac",
      "srv_online",
      "srv_online",
      "srv_online",
    ]);
    expect(render(result, { noColor: true })).toContain("offline (srv_offline): offline");
  });

  it("rejects quiet output without opening a connection", async () => {
    await expect(
      listFleetAgents({ daemonTarget, fleet: true, quiet: true }, async () => {
        throw new Error("invalid output should fail before connect");
      }),
    ).rejects.toMatchObject({ code: "INVALID_FLEET_OUTPUT" });
  });
});
