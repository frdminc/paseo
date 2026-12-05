import AsyncStorage from "@react-native-async-storage/async-storage";
import type { ServerInfoStatusPayload, SessionOutboundMessage } from "@getpaseo/protocol/messages";
import { applySharedOrder, type OrderRecord } from "@getpaseo/protocol/ordering";
import { queryClient as appQueryClient } from "@/data/query-client";
import { loadAppSettingsFromStorage, saveAppSettings } from "@/hooks/use-settings";
import { APP_SETTINGS_QUERY_KEY } from "@/hooks/use-settings/storage";
import { pluginRegistry } from "@/plugins/registry";
import {
  collectAllPanes,
  collectAllTabs,
  useWorkspaceLayoutStore,
} from "@/stores/workspace-layout-store";
import { observeOrderErrors, type OrderError } from "./intents";
import { afterEach, expect, test } from "vitest";
import type { DaemonClient, DaemonEventHandler } from "@getpaseo/client/internal/daemon-client";
import { subscriptionFixture } from "@/runtime/subscription-fixture";
import {
  normalizeProjectDescriptor,
  normalizeWorkspaceDescriptor,
  useSessionStore,
} from "@/stores/session-store";
import { useSidebarOrderStore } from "@/stores/sidebar-order-store";
import { sharedOrdering } from "./index";
import { buildWorkspaceStructureProjects } from "@/projects/workspace-structure";
import { composeWorkspaceStructure } from "@/stores/session-store-hooks/selectors";

const host = "order-host";
type Client = Pick<DaemonClient, "setOrder" | "observeOrders" | "setOrderTargets">;
class FakeClient implements Client {
  private readonly listeners = new Set<DaemonEventHandler>();
  orderGate: Promise<void> = Promise.resolve();
  targetsGate: Promise<void> = Promise.resolve();
  subscribe(listener: DaemonEventHandler) {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }
  changePermissions(permissions: ServerInfoStatusPayload["permissions"]) {
    this.permissions = permissions;
    for (const listener of this.listeners)
      listener({ type: "status", payload: this.getLastServerInfoMessage() });
  }
  records: OrderRecord[] | null = null;
  permissions: ServerInfoStatusPayload["permissions"] = ["workspace.read", "workspace.manage"];
  targetCalls = 0;
  identity: string | undefined = "principal-1";
  allowedPinned: string[] | null = null;
  receive: (message: SessionOutboundMessage) => void = () => {};
  getLastServerInfoMessage(): ServerInfoStatusPayload {
    return {
      status: "server_info",
      serverId: host,
      hostname: null,
      version: null,
      permissions: this.permissions,
    };
  }
  readonly calls: Parameters<Client["setOrder"]>[0][] = [];
  observeOrders() {
    return subscriptionFixture(
      Promise.resolve({
        requestId: "r",
        deviceRevision: 0,
        ...(this.identity === undefined ? {} : { identity: this.identity }),
        records: this.records ?? [
          {
            scope: { kind: "workspaces" as const, projectId: "p" },
            revision: 1,
            order: ["b", "a"],
          },
          { scope: { kind: "pinned" as const }, revision: 1, order: ["a", "b"] },
        ],
      }),
      (receive) => {
        this.receive = receive;
        return () => {};
      },
    );
  }
  async setOrderTargets() {
    this.targetCalls++;
    await this.targetsGate;
    return { requestId: "targets", accepted: true, revision: 1 };
  }
  async setOrder(input: Parameters<Client["setOrder"]>[0]) {
    this.calls.push(input);
    await this.orderGate;
    if (
      input.scope.kind === "pinned" &&
      this.allowedPinned &&
      input.order.some((id) => !this.allowedPinned!.includes(id))
    )
      throw new Error("Order contains a workspace outside its scope");
    return {
      requestId: "set",
      accepted: true,
      record: { scope: input.scope, revision: input.expectedRevision + 1, order: input.order },
    };
  }
}
afterEach(async () => {
  sharedOrdering.disconnect(host);
  sharedOrdering.disconnect("other-order-host");
  useSessionStore.getState().clearSession("other-order-host");
  useWorkspaceLayoutStore.setState({ layoutByWorkspace: {}, sheetsByWorkspace: {} });
  useSessionStore.getState().clearSession(host);
  useSidebarOrderStore.setState({ pinnedWorkspaceOrder: [], workspaceOrderByProject: {} });
  appQueryClient.removeQueries({ queryKey: APP_SETTINGS_QUERY_KEY });
  await AsyncStorage.clear();
});

test("live permission changes grant ordering without reconnecting", async () => {
  const client = new FakeClient();
  client.permissions = ["workspace.read"];
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
  expect(client.calls).toEqual([]);
  client.changePermissions(["workspace.read", "workspace.manage"]);
  useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
    keys: [`${host}:b`, `${host}:a`],
    gesture: { userInitiated: true, movedKey: `${host}:b` },
  });
  await expect
    .poll(() => client.calls)
    .toEqual([{ scope: { kind: "pinned" }, expectedRevision: 1, order: ["b", "a"] }]);
});

test("live permission changes cancel pending moves and ignore late acknowledgements", async () => {
  const client = new FakeClient();
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const errors: OrderError[] = [];
  const releaseErrors = observeOrderErrors((error) => errors.push(error));
  let acknowledge = () => {};
  client.orderGate = new Promise<void>((resolve) => {
    acknowledge = resolve;
  });
  try {
    await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
    useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
      keys: [`${host}:b`, `${host}:a`],
      gesture: { userInitiated: true, movedKey: `${host}:b` },
    });
    await expect.poll(() => client.calls.length).toBe(1);
    client.changePermissions(["workspace.read"]);
    expect(errors).toEqual([{ kind: "permissionLost" }]);
    expect(useSidebarOrderStore.getState().pinnedWorkspaceOrder).toEqual([
      `${host}:a`,
      `${host}:b`,
    ]);
    client.receive({
      type: "ui.order.update",
      payload: {
        scope: { kind: "pinned" },
        record: { scope: { kind: "pinned" }, revision: 3, order: ["b", "a"] },
      },
    });
    acknowledge();
    await client.orderGate;
    expect(useSidebarOrderStore.getState().pinnedWorkspaceOrder).toEqual([
      `${host}:b`,
      `${host}:a`,
    ]);
    client.changePermissions(["workspace.read", "workspace.manage"]);
    useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
      keys: [`${host}:a`, `${host}:b`],
      gesture: { userInitiated: true, movedKey: `${host}:a` },
    });
    await expect
      .poll(() => client.calls.at(-1))
      .toEqual({ scope: { kind: "pinned" }, expectedRevision: 3, order: ["a", "b"] });
    expect(client.calls).toHaveLength(2);
  } finally {
    acknowledge();
    releaseErrors();
  }
});

test("live permission changes fence a move waiting for target inventory", async () => {
  const client = new FakeClient();
  let acknowledgeTargets = () => {};
  client.targetsGate = new Promise<void>((resolve) => {
    acknowledgeTargets = resolve;
  });
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const errors: OrderError[] = [];
  const releaseErrors = observeOrderErrors((error) => errors.push(error));
  try {
    await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
    const store = useSidebarOrderStore.getState();
    store.setPinnedWorkspaceOrder({
      keys: [`${host}:b`, `${host}:a`],
      gesture: { userInitiated: true, movedKey: `${host}:b` },
    });
    await expect.poll(() => client.targetCalls).toBe(1);
    client.changePermissions(["workspace.read"]);
    client.changePermissions(["workspace.read", "workspace.manage"]);
    store.setPinnedWorkspaceOrder({
      keys: [`${host}:b`, `${host}:a`],
      gesture: { userInitiated: true, movedKey: `${host}:b` },
    });
    acknowledgeTargets();
    await expect
      .poll(() => client.calls)
      .toEqual([{ scope: { kind: "pinned" }, expectedRevision: 1, order: ["b", "a"] }]);
    expect(errors).toEqual([{ kind: "permissionLost" }]);
  } finally {
    acknowledgeTargets();
    releaseErrors();
  }
});
function populate(serverId = host) {
  const store = useSessionStore.getState();
  store.setProjects(serverId, [
    normalizeProjectDescriptor({
      projectId: "p",
      projectKey: "project-key",
      projectDisplayName: "Project",
      projectRootPath: "/repo",
      projectKind: "git",
    }),
  ]);
  store.setWorkspaces(
    serverId,
    new Map(
      ["a", "b"].map((id) => [
        id,
        normalizeWorkspaceDescriptor({
          id,
          projectId: "p",
          projectDisplayName: "Project",
          projectRootPath: "/repo",
          workspaceDirectory: `/repo/${id}`,
          projectKind: "git",
          workspaceKind: "local_checkout",
          name: id,
          status: "done",
          statusEnteredAt: null,
          activityAt: null,
          archivingAt: null,
          diffStat: null,
          scripts: [],
          pinnedAt: id === "a" ? "2026-01-01" : "2026-01-02",
        }),
      ]),
    ),
  );
}
test("a cold install restores shared Manual order without overriding automatic workspace order", async () => {
  const client = new FakeClient();
  useSessionStore.getState().initializeSession(host, null);
  await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  expect([...useSessionStore.getState().sessions[host]!.workspaces.keys()]).toEqual(["a", "b"]);
  expect(useSidebarOrderStore.getState().getWorkspaceOrder("project-key")).toEqual([
    `${host}:b`,
    `${host}:a`,
  ]);
  client.receive({
    type: "ui.order.update",
    payload: {
      scope: { kind: "workspaces", projectId: "p" },
      record: { scope: { kind: "workspaces", projectId: "p" }, revision: 2, order: ["b", "a"] },
    },
  });
  expect([...useSessionStore.getState().sessions[host]!.workspaces.keys()]).toEqual(["a", "b"]);
  const projects = buildWorkspaceStructureProjects({
    sessions: [
      {
        serverId: host,
        projects: useSessionStore.getState().sessions[host]!.projects.values(),
        workspaces: useSessionStore.getState().sessions[host]!.workspaces.values(),
      },
    ],
    workspaceSort: "created",
  });
  expect(
    composeWorkspaceStructure({ projects, projectOrder: [] }).projects[0]!.workspaceKeys,
  ).toEqual([`${host}:a`, `${host}:b`]);
  expect(
    composeWorkspaceStructure({
      projects,
      projectOrder: [],
      workspaceOrderByProject: useSidebarOrderStore.getState().workspaceOrderByProject,
    }).projects[0]!.workspaceKeys,
  ).toEqual([`${host}:b`, `${host}:a`]);
  expect(useSidebarOrderStore.getState().pinnedWorkspaceOrder).toEqual([`${host}:a`, `${host}:b`]);
  expect(client.calls).toEqual([]);
  useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
    keys: [`${host}:b`, `${host}:a`],
    gesture: {
      userInitiated: true,
      movedKey: `${host}:b`,
    },
  });
  await expect
    .poll(() => client.calls)
    .toEqual([{ scope: { kind: "pinned" }, expectedRevision: 1, order: ["b", "a"] }]);
});

test("Manual reconciliation stays local while an exact workspace gesture publishes only its host and project", async () => {
  const otherHost = "other-order-host";
  for (const id of [host, otherHost]) {
    useSessionStore.getState().initializeSession(id, null);
    populate(id);
    useSessionStore.getState().setHasHydratedWorkspaces(id, true);
  }
  const client = new FakeClient();
  const other = new FakeClient();
  await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
  await sharedOrdering.connect({
    serverId: otherHost,
    client: other,
    supported: true,
    directoryReady: true,
  });
  const store = useSidebarOrderStore.getState();
  // Directory reconciliation does not enter the gesture boundary.
  store.setWorkspaceOrder("project-key", [
    `${host}:a`,
    `${host}:b`,
    `${otherHost}:a`,
    `${otherHost}:b`,
  ]);
  expect(client.calls).toEqual([]);
  expect(other.calls).toEqual([]);
  const before = store.getWorkspaceOrder("project-key");
  const after = before.filter((key) => key !== `${host}:a`);
  after.unshift(`${host}:a`);
  store.setWorkspaceOrder("project-key", after, { userInitiated: true, movedKey: `${host}:a` });
  await expect
    .poll(() => client.calls)
    .toEqual([
      { scope: { kind: "workspaces", projectId: "p" }, expectedRevision: 1, order: ["a", "b"] },
    ]);
  expect(other.calls).toEqual([]);
  store.setWorkspaceOrder(
    "project-key",
    [`${host}:a`, `${otherHost}:b`, `${host}:b`, `${otherHost}:a`],
    { userInitiated: true, movedKey: `${host}:b` },
  );
  expect(client.calls).toHaveLength(1);
  expect(other.calls).toEqual([]);
});

test("shared Manual records resolve ambiguous project keys through the sidebar's placement identity", async () => {
  useSessionStore.getState().initializeSession(host, null);
  populate();
  const session = useSessionStore.getState().sessions[host]!;
  const project = session.projects.get("p")!;
  useSessionStore.getState().setProjects(host, [project, { ...project, projectId: "q" }]);
  useSessionStore
    .getState()
    .mergeWorkspaces(host, [{ ...session.workspaces.get("b")!, projectId: "q" }]);
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const client = new FakeClient();
  client.records = [
    { scope: { kind: "workspaces", projectId: "p" }, revision: 1, order: ["a"] },
    { scope: { kind: "workspaces", projectId: "q" }, revision: 1, order: ["b"] },
  ];
  await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
  expect(useSidebarOrderStore.getState().workspaceOrderByProject).toEqual({
    [JSON.stringify([host, "p"])]: [`${host}:a`],
    [JSON.stringify([host, "q"])]: [`${host}:b`],
  });
  expect(client.calls).toEqual([]);
});

test("offline Manual moves wait for the fresh directory and read-only authority cancels them", async () => {
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  await sharedOrdering.connect({
    serverId: host,
    client: new FakeClient(),
    supported: true,
    directoryReady: true,
  });
  sharedOrdering.disconnect(host);
  const store = useSidebarOrderStore.getState();
  store.setWorkspaceOrder("project-key", [`${host}:a`, `${host}:b`], {
    userInitiated: true,
    movedKey: `${host}:a`,
  });
  const writer = new FakeClient();
  await sharedOrdering.connect({
    serverId: host,
    client: writer,
    supported: true,
    directoryReady: false,
  });
  expect(writer.calls).toEqual([]);
  sharedOrdering.directoryReady(host);
  await expect
    .poll(() => writer.calls)
    .toEqual([
      { scope: { kind: "workspaces", projectId: "p" }, expectedRevision: 1, order: ["a", "b"] },
    ]);
  sharedOrdering.disconnect(host);
  store.setWorkspaceOrder("project-key", [`${host}:b`, `${host}:a`], {
    userInitiated: true,
    movedKey: `${host}:b`,
  });
  const reader = new FakeClient();
  reader.permissions = ["workspace.read"];
  reader.records = [
    { scope: { kind: "workspaces", projectId: "p" }, revision: 2, order: ["a", "b"] },
  ];
  const errors: OrderError[] = [];
  const release = observeOrderErrors((error) => errors.push(error));
  try {
    await sharedOrdering.connect({
      serverId: host,
      client: reader,
      supported: true,
      directoryReady: true,
    });
    expect(store.getWorkspaceOrder("project-key")).toEqual([`${host}:a`, `${host}:b`]);
    expect(reader.calls).toEqual([]);
    expect(reader.targetCalls).toBe(0);
    expect(errors).toEqual([{ kind: "permissionLost" }]);
    store.setWorkspaceOrder("project-key", [`${host}:b`, `${host}:a`], {
      userInitiated: true,
      movedKey: `${host}:b`,
    });
    expect(store.getWorkspaceOrder("project-key")).toEqual([`${host}:a`, `${host}:b`]);
    expect(reader.calls).toEqual([]);
  } finally {
    reader.changePermissions(["workspace.read", "workspace.manage"]);
    release();
  }
});
test.each(["pinned", "workspaces"] as const)(
  "an unsupported host receives no new %s ordering RPC",
  async (kind) => {
    const client = new FakeClient();
    useSessionStore.getState().initializeSession(host, null);
    populate();
    useSessionStore.getState().setHasHydratedWorkspaces(host, true);
    const errors: OrderError[] = [];
    const release = observeOrderErrors((error) => errors.push(error));
    await sharedOrdering.connect({
      serverId: host,
      client,
      supported: false,
      directoryReady: true,
    });
    const keys = [`${host}:b`, `${host}:a`];
    const gesture = { userInitiated: true as const, movedKey: `${host}:a` };
    if (kind === "pinned")
      useSidebarOrderStore.getState().setPinnedWorkspaceOrder({ keys, gesture });
    else useSidebarOrderStore.getState().setWorkspaceOrder("project-key", keys, gesture);
    expect(client.calls).toEqual([]);
    expect(errors).toEqual([{ kind: "unsupported" }]);
    release();
  },
);

test("a gesture before connect survives the first shared snapshot", async () => {
  const client = new FakeClient();
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
    keys: [`${host}:b`, `${host}:a`],
    gesture: {
      userInitiated: true,
      movedKey: `${host}:b`,
    },
  });
  await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
  await expect
    .poll(() => client.calls)
    .toEqual([{ scope: { kind: "pinned" }, expectedRevision: 1, order: ["b", "a"] }]);
});
test("pinned gestures publish only the moved host; cross-host interleaving stays local", async () => {
  const otherHost = "other-order-host";
  const first = new FakeClient();
  const second = new FakeClient();
  for (const serverId of [host, otherHost]) {
    useSessionStore.getState().initializeSession(serverId, null);
    populate(serverId);
    useSessionStore.getState().setHasHydratedWorkspaces(serverId, true);
  }
  await sharedOrdering.connect({
    serverId: host,
    client: first,
    supported: true,
    directoryReady: true,
  });
  await sharedOrdering.connect({
    serverId: otherHost,
    client: second,
    supported: true,
    directoryReady: true,
  });
  const store = useSidebarOrderStore.getState();
  store.setPinnedWorkspaceOrder({
    keys: [`${host}:a`, `${host}:b`, `${otherHost}:a`, `${otherHost}:b`],
  });
  store.setPinnedWorkspaceOrder({
    keys: [`${host}:b`, `${host}:a`, `${otherHost}:a`, `${otherHost}:b`],
    gesture: {
      userInitiated: true,
      movedKey: `${host}:b`,
    },
  });
  await expect.poll(() => first.calls.length).toBe(1);
  expect(first.calls[0]!.order).toEqual(["b", "a"]);
  expect(second.calls).toEqual([]);
  store.setPinnedWorkspaceOrder({
    keys: [`${host}:b`, `${otherHost}:a`, `${host}:a`, `${otherHost}:b`],
    gesture: {
      userInitiated: true,
      movedKey: `${host}:a`,
    },
  });
  expect(first.calls).toHaveLength(1);
  expect(second.calls).toEqual([]);
});
test("a split pane publishes the real moved target and never flattens unrelated panes", async () => {
  const client = new FakeClient();
  client.records = [
    {
      scope: { kind: "tabs", workspaceId: "a" },
      revision: 4,
      order: ["agent_a", "agent_b", "agent_c", "agent_d"],
    },
  ];
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const workspaceKey = `${host}:a`;
  const store = useWorkspaceLayoutStore.getState();
  const ids = ["a", "b", "c", "d"].map(
    (agentId) =>
      store.openTab({ workspaceKey, target: { kind: "agent", agentId }, intent: "new" })!,
  );
  const initial = useWorkspaceLayoutStore.getState().layoutByWorkspace[workspaceKey]!;
  const main = collectAllPanes(initial.root).find((pane) => pane.tabIds.includes(ids[0]!))!;
  const otherPane = store.splitPane(workspaceKey, {
    tabId: ids[1]!,
    targetPaneId: main.id,
    position: "right",
  })!;
  store.moveTabToPane(workspaceKey, ids[3]!, otherPane);
  await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
  store.reorderTabsInPane({
    workspaceKey,
    paneId: main.id,
    tabIds: [ids[2]!, ids[0]!],
    movedTabId: ids[2]!,
  });
  await expect
    .poll(() => client.calls)
    .toEqual([
      {
        scope: { kind: "tabs", workspaceId: "a" },
        expectedRevision: 4,
        order: ["agent_c", "agent_a", "agent_b", "agent_d"],
      },
    ]);
  const layout = useWorkspaceLayoutStore.getState().layoutByWorkspace[workspaceKey]!;
  const pane = collectAllPanes(layout.root).find((candidate) => candidate.id === otherPane)!;
  expect(collectAllTabs({ kind: "pane", pane }).map((tab) => tab.target)).toEqual([
    { kind: "agent", agentId: "b" },
    { kind: "agent", agentId: "d" },
  ]);
});

test("read-only hydration and layout changes never write or toast, while subscribed updates still apply", async () => {
  const client = new FakeClient();
  client.permissions = ["workspace.read"];
  const errors: OrderError[] = [];
  const release = observeOrderErrors((error) => errors.push(error));
  try {
    useSessionStore.getState().initializeSession(host, null);
    await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
    populate();
    useSessionStore.getState().setHasHydratedWorkspaces(host, true);
    const workspaceKey = `${host}:a`;
    const store = useWorkspaceLayoutStore.getState();
    const ids = ["a", "b"].map(
      (agentId) =>
        store.openTab({
          workspaceKey,
          target: { kind: "agent", agentId },
          intent: "new",
        })!,
    );
    await Promise.resolve();
    expect(client.targetCalls).toBe(0);
    store.reorderTabs({ workspaceKey, tabIds: ids.toReversed(), movedTabId: ids[1]! });
    await Promise.resolve();
    expect(client.calls).toEqual([]);
    expect(client.targetCalls).toBe(0);
    expect(errors).toEqual([]);
    client.receive({
      type: "ui.order.update",
      payload: {
        scope: { kind: "pinned" },
        record: { scope: { kind: "pinned" }, revision: 2, order: ["b", "a"] },
      },
    });
    expect(useSidebarOrderStore.getState().pinnedWorkspaceOrder).toEqual([
      `${host}:b`,
      `${host}:a`,
    ]);
  } finally {
    release();
  }
});

test("a read-only reconnect cancels offline moves, projects snapshots and updates, and later writes only new gestures", async () => {
  const otherHost = "other-order-host";
  const store = useSidebarOrderStore.getState();
  for (const serverId of [host, otherHost]) {
    useSessionStore.getState().initializeSession(serverId, null);
    populate(serverId);
    useSessionStore.getState().setHasHydratedWorkspaces(serverId, true);
    await sharedOrdering.connect({
      serverId,
      client: new FakeClient(),
      supported: true,
      directoryReady: true,
    });
    sharedOrdering.disconnect(serverId);
    store.setPinnedWorkspaceOrder({
      keys: [
        ...useSidebarOrderStore
          .getState()
          .pinnedWorkspaceOrder.filter((key) => !key.startsWith(`${serverId}:`)),
        `${serverId}:b`,
        `${serverId}:a`,
      ],
      gesture: { userInitiated: true, movedKey: `${serverId}:b` },
    });
  }
  const client = new FakeClient();
  client.permissions = ["workspace.read"];
  const errors: OrderError[] = [];
  const release = observeOrderErrors((error) => errors.push(error));
  const hostOrder = () =>
    useSidebarOrderStore
      .getState()
      .pinnedWorkspaceOrder.filter((key) => key.startsWith(`${host}:`));
  try {
    await sharedOrdering.connect({
      serverId: host,
      client,
      supported: true,
      directoryReady: false,
    });
    expect(hostOrder()).toEqual([`${host}:a`, `${host}:b`]);
    client.receive({
      type: "ui.order.update",
      payload: {
        scope: { kind: "pinned" },
        record: { scope: { kind: "pinned" }, revision: 2, order: ["b", "a"] },
      },
    });
    expect(hostOrder()).toEqual([`${host}:b`, `${host}:a`]);
    client.receive({
      type: "ui.order.update",
      payload: {
        scope: { kind: "pinned" },
        record: { scope: { kind: "pinned" }, revision: 3, order: ["a", "b"] },
      },
    });
    expect(hostOrder()).toEqual([`${host}:a`, `${host}:b`]);
    sharedOrdering.directoryReady(host);
    expect(client.calls).toEqual([]);
    expect(client.targetCalls).toBe(0);
    expect(errors).toEqual([{ kind: "permissionLost" }]);

    const other = new FakeClient();
    await sharedOrdering.connect({
      serverId: otherHost,
      client: other,
      supported: true,
      directoryReady: true,
    });
    await expect
      .poll(() => other.calls)
      .toEqual([{ scope: { kind: "pinned" }, expectedRevision: 1, order: ["b", "a"] }]);
    const writer = new FakeClient();
    writer.records = [{ scope: { kind: "pinned" }, revision: 3, order: ["a", "b"] }];
    await sharedOrdering.connect({
      serverId: host,
      client: writer,
      supported: true,
      directoryReady: true,
    });
    expect(writer.calls).toEqual([]);
    store.setPinnedWorkspaceOrder({
      keys: [`${host}:b`, `${host}:a`, `${otherHost}:b`, `${otherHost}:a`],
      gesture: { userInitiated: true, movedKey: `${host}:b` },
    });
    await expect
      .poll(() => writer.calls)
      .toEqual([{ scope: { kind: "pinned" }, expectedRevision: 3, order: ["b", "a"] }]);
    expect(errors).toEqual([{ kind: "permissionLost" }]);
  } finally {
    release();
  }
});

test("unknown connection permissions retain offline moves until an authoritative writer is ready", async () => {
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  await sharedOrdering.connect({
    serverId: host,
    client: new FakeClient(),
    supported: true,
    directoryReady: true,
  });
  sharedOrdering.disconnect(host);
  useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
    keys: [`${host}:b`, `${host}:a`],
    gesture: { userInitiated: true, movedKey: `${host}:b` },
  });
  const errors: OrderError[] = [];
  const release = observeOrderErrors((error) => errors.push(error));
  try {
    const unknown = new FakeClient();
    unknown.permissions = undefined;
    await sharedOrdering.connect({
      serverId: host,
      client: unknown,
      supported: true,
      directoryReady: false,
    });
    expect(unknown.calls).toEqual([]);
    expect(unknown.targetCalls).toBe(0);
    expect(errors).toEqual([]);
    expect(useSidebarOrderStore.getState().pinnedWorkspaceOrder).toEqual([
      `${host}:b`,
      `${host}:a`,
    ]);
    const writer = new FakeClient();
    await sharedOrdering.connect({
      serverId: host,
      client: writer,
      supported: true,
      directoryReady: false,
    });
    expect(writer.calls).toEqual([]);
    expect(writer.targetCalls).toBe(0);
    expect(errors).toEqual([]);
    sharedOrdering.directoryReady(host);
    await expect
      .poll(() => writer.calls)
      .toEqual([{ scope: { kind: "pinned" }, expectedRevision: 1, order: ["b", "a"] }]);
    expect(errors).toEqual([]);
  } finally {
    release();
  }
});

test.each(["unpin", "archive"] as const)(
  "offline pinned %s cancels only impossible moves and later gestures sync",
  async (removal) => {
    useSessionStore.getState().initializeSession(host, null);
    populate();
    const state = useSessionStore.getState();
    const b = state.sessions[host]!.workspaces.get("b")!;
    state.mergeWorkspaces(host, [{ ...b, id: "c" }]);
    state.setHasHydratedWorkspaces(host, true);
    const first = new FakeClient();
    first.records = [{ scope: { kind: "pinned" }, revision: 1, order: ["b", "a", "c"] }];
    await sharedOrdering.connect({
      serverId: host,
      client: first,
      supported: true,
      directoryReady: true,
    });
    sharedOrdering.disconnect(host);
    const store = useSidebarOrderStore.getState();
    store.setPinnedWorkspaceOrder({
      keys: [`${host}:a`, `${host}:b`, `${host}:c`],
      gesture: { userInitiated: true, movedKey: `${host}:a` },
    });
    store.setPinnedWorkspaceOrder({
      keys: [`${host}:a`, `${host}:c`, `${host}:b`],
      gesture: { userInitiated: true, movedKey: `${host}:c` },
    });
    const workspaces = new Map(useSessionStore.getState().sessions[host]!.workspaces);
    if (removal === "archive") workspaces.delete("a");
    else workspaces.set("a", { ...workspaces.get("a")!, pinnedAt: null });
    state.setWorkspaces(host, workspaces);
    const reconnected = new FakeClient();
    reconnected.records = [{ scope: { kind: "pinned" }, revision: 2, order: ["b", "c"] }];
    reconnected.allowedPinned = ["b", "c"];
    const errors: OrderError[] = [];
    const release = observeOrderErrors((error) => errors.push(error));
    try {
      await sharedOrdering.connect({
        serverId: host,
        client: reconnected,
        supported: true,
        directoryReady: true,
      });
      await expect
        .poll(() => reconnected.calls)
        .toEqual([{ scope: { kind: "pinned" }, expectedRevision: 2, order: ["c", "b"] }]);
      store.setPinnedWorkspaceOrder({
        keys: [`${host}:b`, `${host}:c`],
        gesture: { userInitiated: true, movedKey: `${host}:b` },
      });
      await expect.poll(() => reconnected.calls.at(-1)?.order).toEqual(["b", "c"]);
      expect(errors).toEqual([{ kind: "removed" }]);
    } finally {
      release();
    }
  },
);

test("reconnect cache hydration cannot cancel valid offline moves before this connection's directory is authoritative", async () => {
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const original = new FakeClient();
  await sharedOrdering.connect({
    serverId: host,
    client: original,
    supported: true,
    directoryReady: true,
  });
  sharedOrdering.disconnect(host);
  useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
    keys: [`${host}:b`, `${host}:a`],
    gesture: { userInitiated: true, movedKey: `${host}:b` },
  });
  useSessionStore.getState().setWorkspaces(host, new Map());
  useSessionStore.getState().setHasHydratedWorkspaces(host, false);
  const errors: OrderError[] = [];
  const release = observeOrderErrors((error) => errors.push(error));
  try {
    const client = new FakeClient();
    await sharedOrdering.connect({
      serverId: host,
      client,
      supported: true,
      directoryReady: false,
    });
    useSessionStore.getState().setHasHydratedWorkspaces(host, true);
    await Promise.resolve();
    expect(client.calls).toEqual([]);
    expect(client.targetCalls).toBe(0);
    expect(errors).toEqual([]);
    populate();
    sharedOrdering.directoryReady(host);
    await expect
      .poll(() => client.calls)
      .toEqual([{ scope: { kind: "pinned" }, expectedRevision: 1, order: ["b", "a"] }]);
    expect(errors).toEqual([]);
  } finally {
    release();
  }
});

test("an initial tab gesture seeds its complete pane while leaving the other pane untouched", async () => {
  const client = new FakeClient();
  client.records = [];
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const workspaceKey = `${host}:a`;
  const store = useWorkspaceLayoutStore.getState();
  const ids = ["a", "b", "c", "d", "e"].map(
    (agentId) =>
      store.openTab({
        workspaceKey,
        target: { kind: "agent", agentId },
        intent: "new",
      })!,
  );
  const initial = useWorkspaceLayoutStore.getState().layoutByWorkspace[workspaceKey]!;
  const main = collectAllPanes(initial.root).find((pane) => pane.tabIds.includes(ids[0]!))!;
  const other = store.splitPane(workspaceKey, {
    tabId: ids[1]!,
    targetPaneId: main.id,
    position: "right",
  })!;
  store.moveTabToPane(workspaceKey, ids[3]!, other);
  await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
  store.reorderTabsInPane({
    workspaceKey,
    paneId: main.id,
    tabIds: [ids[0]!, ids[4]!, ids[2]!],
    movedTabId: ids[4]!,
  });
  await expect
    .poll(() => client.calls)
    .toEqual([
      {
        scope: { kind: "tabs", workspaceId: "a" },
        expectedRevision: 0,
        order: ["agent_a", "agent_e", "agent_c"],
      },
    ]);
  const layout = useWorkspaceLayoutStore.getState().layoutByWorkspace[workspaceKey]!;
  const pane = collectAllPanes(layout.root).find((candidate) => candidate.id === other)!;
  expect(collectAllTabs({ kind: "pane", pane }).map((tab) => tab.target)).toEqual([
    { kind: "agent", agentId: "b" },
    { kind: "agent", agentId: "d" },
  ]);
});

test.each(["working_diff", "pull_request"] as const)(
  "duplicate %s tabs stay independent through local gestures and shared updates",
  async (kind) => {
    const client = new FakeClient();
    client.records = [];
    useSessionStore.getState().initializeSession(host, null);
    populate();
    useSessionStore.getState().setHasHydratedWorkspaces(host, true);
    const workspaceKey = `${host}:a`;
    const store = useWorkspaceLayoutStore.getState();
    const ids = [
      { kind },
      { kind: "agent" as const, agentId: "a" },
      { kind },
      { kind: "agent" as const, agentId: "b" },
    ].map((target) => store.openTab({ workspaceKey, target, intent: "new" })!);
    const paneId = collectAllPanes(
      useWorkspaceLayoutStore.getState().layoutByWorkspace[workspaceKey]!.root,
    ).find((pane) => pane.tabIds.includes(ids[0]!))!.id;
    const currentIds = () =>
      collectAllPanes(
        useWorkspaceLayoutStore.getState().layoutByWorkspace[workspaceKey]!.root,
      ).find((pane) => pane.id === paneId)!.tabIds;
    await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
    const dragged = [ids[0]!, ids[3]!, ids[1]!, ids[2]!];
    store.reorderTabsInPane({ workspaceKey, paneId, tabIds: dragged, movedTabId: ids[3]! });
    await expect.poll(() => client.calls.length).toBe(1);
    expect(client.calls[0]!.order).toEqual(["agent_b", "agent_a"]);
    expect(currentIds()).toEqual(dragged);

    client.receive({
      type: "ui.order.update",
      payload: {
        scope: { kind: "tabs", workspaceId: "a" },
        record: {
          scope: { kind: "tabs", workspaceId: "a" },
          revision: 2,
          order: [kind, "agent_a", "agent_b"],
        },
      },
    });
    expect(currentIds()).toEqual([ids[0], ids[1], ids[3], ids[2]]);
    const duplicateDragged = [ids[2]!, ids[0]!, ids[1]!, ids[3]!];
    store.reorderTabsInPane({
      workspaceKey,
      paneId,
      tabIds: duplicateDragged,
      movedTabId: ids[2]!,
    });
    await Promise.resolve();
    expect(client.calls).toHaveLength(1);
    expect(currentIds()).toEqual(duplicateDragged);
  },
);

test("dragging an item past an unpersisted open tab on a saved order retains the anchor on both clients", async () => {
  const client = new FakeClient();
  client.records = [
    {
      scope: { kind: "tabs", workspaceId: "a" },
      revision: 1,
      order: ["agent_a", "agent_b", "agent_c"],
    },
  ];
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const workspaceKey = `${host}:a`;
  const store = useWorkspaceLayoutStore.getState();
  const ids = ["a", "b", "c", "d"].map(
    (agentId) =>
      store.openTab({ workspaceKey, target: { kind: "agent", agentId }, intent: "new" })!,
  );
  await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
  const paneId = collectAllPanes(
    useWorkspaceLayoutStore.getState().layoutByWorkspace[workspaceKey]!.root,
  )[0]!.id;
  store.reorderTabsInPane({
    workspaceKey,
    paneId,
    tabIds: [ids[0]!, ids[1]!, ids[3]!, ids[2]!],
    movedTabId: ids[2]!,
  });
  await expect
    .poll(() => client.calls)
    .toEqual([
      {
        scope: { kind: "tabs", workspaceId: "a" },
        expectedRevision: 1,
        order: ["agent_a", "agent_b", "agent_d", "agent_c"],
      },
    ]);
  expect(
    applySharedOrder(["agent_a", "agent_b", "agent_c", "agent_d"], client.calls[0]!.order),
  ).toEqual(["agent_a", "agent_b", "agent_d", "agent_c"]);
});

test("dragging after a mid-bar unpersisted tab or between two unpersisted tabs converges on the second client", async () => {
  const client = new FakeClient();
  client.records = [
    {
      scope: { kind: "tabs", workspaceId: "a" },
      revision: 1,
      order: ["agent_a", "agent_b", "agent_c"],
    },
  ];
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const workspaceKey = `${host}:a`;
  const store = useWorkspaceLayoutStore.getState();
  const idA = store.openTab({
    workspaceKey,
    target: { kind: "agent", agentId: "a" },
    intent: "new",
  })!;
  const idD = store.openTab({
    workspaceKey,
    target: { kind: "agent", agentId: "d" },
    intent: "new",
  })!;
  const idB = store.openTab({
    workspaceKey,
    target: { kind: "agent", agentId: "b" },
    intent: "new",
  })!;
  const idC = store.openTab({
    workspaceKey,
    target: { kind: "agent", agentId: "c" },
    intent: "new",
  })!;
  await sharedOrdering.connect({ serverId: host, client, supported: true, directoryReady: true });
  const paneId = collectAllPanes(
    useWorkspaceLayoutStore.getState().layoutByWorkspace[workspaceKey]!.root,
  )[0]!.id;
  store.reorderTabsInPane({
    workspaceKey,
    paneId,
    tabIds: [idD, idA, idB, idC],
    movedTabId: idA,
  });
  await expect
    .poll(() => client.calls)
    .toEqual([
      {
        scope: { kind: "tabs", workspaceId: "a" },
        expectedRevision: 1,
        order: ["agent_d", "agent_a", "agent_b", "agent_c"],
      },
    ]);
  expect(
    applySharedOrder(["agent_a", "agent_d", "agent_b", "agent_c"], client.calls[0]!.order),
  ).toEqual(["agent_d", "agent_a", "agent_b", "agent_c"]);

  // Reset saved order to only [A, B, C] to exercise dragging between unpersisted D and E.
  sharedOrdering.disconnect(host);
  useWorkspaceLayoutStore.setState({ layoutByWorkspace: {}, sheetsByWorkspace: {} });
  const client2 = new FakeClient();
  client2.records = [
    {
      scope: { kind: "tabs", workspaceId: "a" },
      revision: 1,
      order: ["agent_a", "agent_b", "agent_c"],
    },
  ];
  const ids2 = ["a", "b", "c", "d", "e"].map(
    (agentId) =>
      store.openTab({ workspaceKey, target: { kind: "agent", agentId }, intent: "new" })!,
  );
  await sharedOrdering.connect({
    serverId: host,
    client: client2,
    supported: true,
    directoryReady: true,
  });
  const paneId2 = collectAllPanes(
    useWorkspaceLayoutStore.getState().layoutByWorkspace[workspaceKey]!.root,
  )[0]!.id;
  store.reorderTabsInPane({
    workspaceKey,
    paneId: paneId2,
    tabIds: [ids2[0]!, ids2[1]!, ids2[3]!, ids2[2]!, ids2[4]!],
    movedTabId: ids2[2]!,
  });
  await expect
    .poll(() => client2.calls)
    .toEqual([
      {
        scope: { kind: "tabs", workspaceId: "a" },
        expectedRevision: 1,
        order: ["agent_a", "agent_b", "agent_d", "agent_c"],
      },
    ]);
  expect(
    applySharedOrder(
      ["agent_a", "agent_b", "agent_c", "agent_d", "agent_e"],
      client2.calls[0]!.order,
    ),
  ).toEqual(["agent_a", "agent_b", "agent_d", "agent_c", "agent_e"]);
});

test("workspaces and pinned moves seed only crossed unpersisted items", async () => {
  const seedSession = () => {
    const store = useSessionStore.getState();
    store.initializeSession(host, null);
    store.setProjects(host, [
      normalizeProjectDescriptor({
        projectId: "p",
        projectKey: "project-key",
        projectDisplayName: "Project",
        projectRootPath: "/repo",
        projectKind: "git",
      }),
    ]);
    const timestamps: Record<string, string> = {
      w1: "2026-01-04",
      w2: "2026-01-03",
      a: "2026-01-02",
      b: "2026-01-01",
    };
    store.setWorkspaces(
      host,
      new Map(
        ["w1", "w2", "a", "b"].map((id) => [
          id,
          normalizeWorkspaceDescriptor({
            id,
            projectId: "p",
            projectDisplayName: "Project",
            projectRootPath: "/repo",
            workspaceDirectory: `/repo/${id}`,
            projectKind: "git",
            workspaceKind: "local_checkout",
            name: id,
            status: "done",
            statusEnteredAt: null,
            activityAt: null,
            archivingAt: null,
            diffStat: null,
            scripts: [],
            createdAt: timestamps[id]!,
            pinnedAt: timestamps[id]!,
          }),
        ]),
      ),
    );
    store.setHasHydratedWorkspaces(host, true);
  };

  seedSession();
  const client1 = new FakeClient();
  client1.records = [
    { scope: { kind: "workspaces", projectId: "p" }, revision: 1, order: ["a", "b"] },
    { scope: { kind: "pinned" }, revision: 1, order: ["a", "b"] },
  ];
  await sharedOrdering.connect({
    serverId: host,
    client: client1,
    supported: true,
    directoryReady: true,
  });

  const orderStore = useSidebarOrderStore.getState();
  expect(orderStore.getWorkspaceOrder("project-key")).toEqual([
    `${host}:w1`,
    `${host}:w2`,
    `${host}:a`,
    `${host}:b`,
  ]);
  expect(orderStore.getPinnedWorkspaceOrder()).toEqual([
    `${host}:w1`,
    `${host}:w2`,
    `${host}:a`,
    `${host}:b`,
  ]);

  // Drag "a" past "b": neither unpersisted "w1" nor "w2" was crossed, so neither is seeded.
  orderStore.setWorkspaceOrder(
    "project-key",
    [`${host}:w1`, `${host}:w2`, `${host}:b`, `${host}:a`],
    { userInitiated: true, movedKey: `${host}:a` },
  );
  orderStore.setPinnedWorkspaceOrder({
    keys: [`${host}:w1`, `${host}:w2`, `${host}:b`, `${host}:a`],
    gesture: { userInitiated: true, movedKey: `${host}:a` },
  });
  await expect.poll(() => client1.calls).toHaveLength(2);
  expect(client1.calls).toEqual([
    { scope: { kind: "workspaces", projectId: "p" }, expectedRevision: 1, order: ["b", "a"] },
    { scope: { kind: "pinned" }, expectedRevision: 1, order: ["b", "a"] },
  ]);

  // Reset and drag "a" before unpersisted "w2": only crossed "w2" is seeded; untouched "w1" stays local.
  sharedOrdering.disconnect(host);
  useSidebarOrderStore.setState({ pinnedWorkspaceOrder: [], workspaceOrderByProject: {} });
  seedSession();
  const client2 = new FakeClient();
  client2.records = [
    { scope: { kind: "workspaces", projectId: "p" }, revision: 1, order: ["a", "b"] },
    { scope: { kind: "pinned" }, revision: 1, order: ["a", "b"] },
  ];
  await sharedOrdering.connect({
    serverId: host,
    client: client2,
    supported: true,
    directoryReady: true,
  });
  useSidebarOrderStore
    .getState()
    .setWorkspaceOrder("project-key", [`${host}:w1`, `${host}:a`, `${host}:w2`, `${host}:b`], {
      userInitiated: true,
      movedKey: `${host}:a`,
    });
  useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
    keys: [`${host}:w1`, `${host}:a`, `${host}:w2`, `${host}:b`],
    gesture: { userInitiated: true, movedKey: `${host}:a` },
  });
  await expect.poll(() => client2.calls).toHaveLength(2);
  expect(client2.calls).toEqual([
    {
      scope: { kind: "workspaces", projectId: "p" },
      expectedRevision: 1,
      order: ["a", "w2", "b"],
    },
    { scope: { kind: "pinned" }, expectedRevision: 1, order: ["a", "w2", "b"] },
  ]);
});

test("sidebar header and footer order sync preserves per-device visibility and unloaded plugin slots", async () => {
  const { performOrderGesture } = await import("./intents");
  const client = new FakeClient();
  client.records = [
    {
      scope: { kind: "sidebar", section: "header" },
      revision: 2,
      order: ["new-workspace", "schedules", "plugin:pr-radar:inbox", "history", "search"],
    },
    {
      scope: { kind: "sidebar", section: "footer" },
      revision: 1,
      order: ["plugin:tasks:footer", "usage"],
    },
  ];
  await saveAppSettings({
    queryClient: appQueryClient,
    updates: {
      sidebarNavItems: [
        { key: "new-workspace", visible: true },
        { key: "history", visible: false },
        { key: "search", visible: true },
        { key: "schedules", visible: true },
      ],
      sidebarFooterItems: [
        { key: "usage", visible: false },
        { key: "plugin:tasks:footer", visible: true },
      ],
    },
  });
  useSessionStore.getState().initializeSession(host, null);
  await sharedOrdering.connect({
    serverId: host,
    client,
    supported: true,
    sidebarSupported: true,
    directoryReady: false,
  });

  await expect
    .poll(async () => (await loadAppSettingsFromStorage()).sidebarNavItems)
    .toEqual([
      { key: "new-workspace", visible: true },
      { key: "schedules", visible: true },
      { key: "plugin:pr-radar:inbox", visible: true },
      { key: "history", visible: false },
      { key: "search", visible: true },
    ]);
  await expect
    .poll(async () => (await loadAppSettingsFromStorage()).sidebarFooterItems)
    .toEqual([
      { key: "plugin:tasks:footer", visible: true },
      { key: "usage", visible: false },
    ]);

  // Moving Search above History publishes to the daemon without needing directoryReady.
  performOrderGesture(
    {
      kind: "sidebar",
      section: "header",
      moved: "search",
      before: ["new-workspace", "schedules", "plugin:pr-radar:inbox", "history", "search"],
      after: ["new-workspace", "schedules", "plugin:pr-radar:inbox", "search", "history"],
    },
    () => {
      void saveAppSettings({
        queryClient: appQueryClient,
        updates: {
          sidebarNavItems: [
            { key: "new-workspace", visible: true },
            { key: "schedules", visible: true },
            { key: "plugin:pr-radar:inbox", visible: true },
            { key: "search", visible: true },
            { key: "history", visible: false },
          ],
        },
      });
    },
  );
  await expect
    .poll(() => client.calls)
    .toEqual([
      {
        scope: { kind: "sidebar", section: "header" },
        expectedRevision: 2,
        order: ["new-workspace", "schedules", "plugin:pr-radar:inbox", "search", "history"],
      },
    ]);
  expect(client.targetCalls).toBe(0);
  // Suppress unused import lint if pluginRegistry listener wasn't asserted directly.
  expect(pluginRegistry.getSnapshot()).toEqual([]);
});

test("multi-host sidebar sync uses initial serverId tie-break then latest live update regardless of revision count", async () => {
  const otherHost = "other-order-host";
  const clientA = new FakeClient();
  const clientB = new FakeClient();
  clientA.records = [
    {
      scope: { kind: "sidebar", section: "header" },
      revision: 40,
      order: ["new-workspace", "history", "search", "schedules"],
    },
  ];
  clientB.records = [
    {
      scope: { kind: "sidebar", section: "header" },
      revision: 3,
      order: ["new-workspace", "schedules", "search", "history"],
    },
  ];
  useSessionStore.getState().initializeSession(host, null);
  useSessionStore.getState().initializeSession(otherHost, null);
  await sharedOrdering.connect({
    serverId: host,
    client: clientA,
    supported: true,
    sidebarSupported: true,
    directoryReady: true,
  });
  await sharedOrdering.connect({
    serverId: otherHost,
    client: clientB,
    supported: true,
    sidebarSupported: true,
    directoryReady: true,
  });

  // Initial snapshot ties on local receive sequence (0), so serverId order ("order-host" < "other-order-host") wins cleanly.
  await expect
    .poll(async () => (await loadAppSettingsFromStorage()).sidebarNavItems.map((i) => i.key))
    .toEqual(["new-workspace", "history", "search", "schedules"]);

  // A live update arriving on the lower-revision host (rev 4 vs 40) wins without ping-pong.
  clientB.receive({
    type: "ui.order.update",
    payload: {
      scope: { kind: "sidebar", section: "header" },
      record: {
        scope: { kind: "sidebar", section: "header" },
        revision: 4,
        order: ["new-workspace", "schedules", "search", "history"],
      },
    },
  });
  await expect
    .poll(async () => (await loadAppSettingsFromStorage()).sidebarNavItems.map((i) => i.key))
    .toEqual(["new-workspace", "schedules", "search", "history"]);
  expect(clientA.calls).toEqual([]);
  expect(clientB.calls).toEqual([]);
});

test("hosts without sharedOrderingSidebar report unsupportedSidebar on sidebar moves without writing", async () => {
  const { performOrderGesture } = await import("./intents");
  const client = new FakeClient();
  client.records = [];
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  await sharedOrdering.connect({
    serverId: host,
    client,
    supported: true,
    sidebarSupported: false,
    directoryReady: true,
  });

  const errors: OrderError[] = [];
  const release = observeOrderErrors((error) => errors.push(error));
  try {
    performOrderGesture(
      {
        kind: "sidebar",
        section: "header",
        moved: "schedules",
        before: ["new-workspace", "history", "search", "schedules"],
        after: ["new-workspace", "history", "schedules", "search"],
      },
      () => {},
    );
    expect(errors).toEqual([{ kind: "unsupportedSidebar" }]);
    expect(client.calls).toEqual([]);
  } finally {
    release();
  }
});

test("turning off syncWorkspaceOrder clears target inventories while leaving sidebar sync active", async () => {
  const { performOrderGesture } = await import("./intents");
  const targetInventories: Array<{
    workspaces: Array<{ workspaceId: string; targets: string[] }>;
  }> = [];
  const client = new FakeClient();
  client.setOrderTargets = async (input?: Parameters<DaemonClient["setOrderTargets"]>[0]) => {
    client.targetCalls++;
    if (input) targetInventories.push({ workspaces: input.workspaces });
    return { requestId: "targets", accepted: true, revision: client.targetCalls };
  };
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useWorkspaceLayoutStore.getState().openTab({
    workspaceKey: `${host}:a`,
    target: { kind: "agent", agentId: "1" },
    intent: "new",
  });
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  client.records = [
    { scope: { kind: "pinned" }, revision: 1, order: ["a", "b"] },
    {
      scope: { kind: "sidebar", section: "header" },
      revision: 1,
      order: ["new-workspace", "schedules", "history", "search"],
    },
  ];
  await sharedOrdering.connect({
    serverId: host,
    client,
    supported: true,
    sidebarSupported: true,
    directoryReady: true,
  });
  await expect
    .poll(() => targetInventories.at(-1))
    .toEqual({
      workspaces: [{ workspaceId: "a", targets: ["agent_1", "changes_tree", "files"] }],
    });

  // Disable workspace/tab ordering sync; pending or new workspace moves stay local without clearing targets on host.
  await saveAppSettings({
    queryClient: appQueryClient,
    updates: { syncWorkspaceOrder: false },
  });
  await expect
    .poll(() => (sharedOrdering as unknown as { applying: boolean }).applying)
    .toBe(false);
  expect(targetInventories).toHaveLength(1);

  useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
    keys: [`${host}:b`, `${host}:a`],
    gesture: { userInitiated: true, movedKey: `${host}:b` },
  });
  client.receive({
    type: "ui.order.update",
    payload: {
      scope: { kind: "pinned" },
      record: { scope: { kind: "pinned" }, revision: 2, order: ["a", "b"] },
    },
  });
  expect(useSidebarOrderStore.getState().pinnedWorkspaceOrder).toEqual([`${host}:b`, `${host}:a`]);
  expect(client.calls).toEqual([]);

  // Sidebar sync still works while workspace sync is off.
  performOrderGesture(
    {
      kind: "sidebar",
      section: "header",
      moved: "search",
      before: ["new-workspace", "schedules", "history", "search"],
      after: ["new-workspace", "schedules", "search", "history"],
    },
    () => {},
  );
  await expect
    .poll(() => client.calls)
    .toEqual([
      {
        scope: { kind: "sidebar", section: "header" },
        expectedRevision: 1,
        order: ["new-workspace", "schedules", "search", "history"],
      },
    ]);

  // Turning workspace sync back ON re-applies committed remote pinned order and resumes inventory sync.
  await saveAppSettings({
    queryClient: appQueryClient,
    updates: { syncWorkspaceOrder: true },
  });
  await expect
    .poll(() => useSidebarOrderStore.getState().pinnedWorkspaceOrder)
    .toEqual([`${host}:a`, `${host}:b`]);
  expect(targetInventories.at(-1)).toEqual({
    workspaces: [{ workspaceId: "a", targets: ["agent_1", "changes_tree", "files"] }],
  });
});

test("L4: a sidebar move across multiple unready hosts emits at most one failed toast", async () => {
  const { performOrderGesture } = await import("./intents");
  const otherHost = "other-order-host";
  let resolveA = () => {};
  let resolveB = () => {};
  const createDelayedClient = (onReady: (resolve: () => void) => void) => {
    const client = new FakeClient();
    client.observeOrders = () =>
      subscriptionFixture(
        new Promise((resolve) => {
          onReady(() => resolve({ requestId: "r", deviceRevision: 0, records: [] }));
        }),
        () => () => {},
      );
    return client;
  };
  const clientA = createDelayedClient((resolve) => {
    resolveA = resolve;
  });
  const clientB = createDelayedClient((resolve) => {
    resolveB = resolve;
  });
  useSessionStore.getState().initializeSession(host, null);
  useSessionStore.getState().initializeSession(otherHost, null);
  const errors: OrderError[] = [];
  const release = observeOrderErrors((error) => errors.push(error));
  try {
    const connA = sharedOrdering.connect({
      serverId: host,
      client: clientA,
      supported: true,
      sidebarSupported: true,
      directoryReady: true,
    });
    const connB = sharedOrdering.connect({
      serverId: otherHost,
      client: clientB,
      supported: true,
      sidebarSupported: true,
      directoryReady: true,
    });
    performOrderGesture(
      {
        kind: "sidebar",
        section: "header",
        moved: "search",
        before: ["new-workspace", "history", "search", "schedules"],
        after: ["new-workspace", "search", "history", "schedules"],
      },
      () => {},
    );
    expect(errors).toEqual([{ kind: "failed" }]);
    resolveA();
    resolveB();
    await Promise.all([connA, connB]);
  } finally {
    resolveA();
    resolveB();
    release();
  }
});

test("turning off syncSidebarNavOrder keeps sidebar moves local while workspace sync stays active", async () => {
  const { performOrderGesture } = await import("./intents");
  const client = new FakeClient();
  client.records = [
    { scope: { kind: "pinned" }, revision: 1, order: ["a", "b"] },
    {
      scope: { kind: "sidebar", section: "header" },
      revision: 1,
      order: ["new-workspace", "schedules", "history", "search"],
    },
  ];
  await saveAppSettings({
    queryClient: appQueryClient,
    updates: { syncSidebarNavOrder: false },
  });
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  await sharedOrdering.connect({
    serverId: host,
    client,
    supported: true,
    sidebarSupported: true,
    directoryReady: true,
  });

  // Remote sidebar record was not applied while disabled.
  expect((await loadAppSettingsFromStorage()).sidebarNavItems).toEqual([]);

  // Local sidebar gesture does not publish while disabled.
  performOrderGesture(
    {
      kind: "sidebar",
      section: "header",
      moved: "search",
      before: ["new-workspace", "history", "search", "schedules"],
      after: ["search", "new-workspace", "history", "schedules"],
    },
    () => {
      void saveAppSettings({
        queryClient: appQueryClient,
        updates: {
          sidebarNavItems: [
            { key: "search", visible: true },
            { key: "new-workspace", visible: true },
            { key: "history", visible: true },
            { key: "schedules", visible: true },
          ],
        },
      });
    },
  );
  expect(client.calls).toEqual([]);

  // Workspace sync still publishes while sidebar sync is disabled.
  useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
    keys: [`${host}:b`, `${host}:a`],
    gesture: { userInitiated: true, movedKey: `${host}:b` },
  });
  await expect
    .poll(() => client.calls)
    .toEqual([{ scope: { kind: "pinned" }, expectedRevision: 1, order: ["b", "a"] }]);

  // Re-enabling sidebar sync applies the host's shared order cleanly.
  await saveAppSettings({
    queryClient: appQueryClient,
    updates: { syncSidebarNavOrder: true },
  });
  await expect
    .poll(async () => (await loadAppSettingsFromStorage()).sidebarNavItems.map((i) => i.key))
    .toEqual(["new-workspace", "schedules", "history", "search"]);
});

async function movePinnedWhileFirstConnectionIsStuck(
  first: FakeClient,
  second: FakeClient,
): Promise<{ release: () => void }> {
  let release = () => {};
  first.orderGate = new Promise<void>((resolve) => {
    release = resolve;
  });
  await sharedOrdering.connect({
    serverId: host,
    client: first,
    supported: true,
    directoryReady: true,
  });
  useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
    keys: [`${host}:b`, `${host}:a`],
    gesture: { userInitiated: true, movedKey: `${host}:b` },
  });
  await expect.poll(() => first.calls.length).toBe(1);
  await sharedOrdering.connect({
    serverId: host,
    client: second,
    supported: true,
    directoryReady: true,
  });
  return { release };
}

test("a replacement connection under another identity cancels pending moves and ignores the old reply", async () => {
  const first = new FakeClient();
  const second = new FakeClient();
  second.identity = "principal-2";
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const errors: OrderError[] = [];
  const releaseErrors = observeOrderErrors((error) => errors.push(error));
  try {
    const { release } = await movePinnedWhileFirstConnectionIsStuck(first, second);
    expect(errors).toEqual([{ kind: "failed" }]);
    release();
    await first.orderGate;
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(second.calls).toEqual([]);
    expect(useSidebarOrderStore.getState().pinnedWorkspaceOrder).toEqual([
      `${host}:a`,
      `${host}:b`,
    ]);
  } finally {
    releaseErrors();
  }
});

test("a replacement connection under an unknown identity cannot replay pending moves", async () => {
  const first = new FakeClient();
  const second = new FakeClient();
  second.identity = undefined;
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  try {
    const { release } = await movePinnedWhileFirstConnectionIsStuck(first, second);
    release();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(second.calls).toEqual([]);
  } finally {
    first.orderGate = Promise.resolve();
  }
});

test("a replacement connection under the same identity replays the pending move", async () => {
  const first = new FakeClient();
  const second = new FakeClient();
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const { release } = await movePinnedWhileFirstConnectionIsStuck(first, second);
  release();
  await expect.poll(() => second.calls.length).toBe(1);
  expect(second.calls[0]).toMatchObject({ scope: { kind: "pinned" }, order: ["b", "a"] });
});

test("a replacement connection discards moves queued before the first connection named its identity", async () => {
  const first = new FakeClient();
  const second = new FakeClient();
  second.identity = "principal-2";
  let resolveFirst = () => {};
  first.observeOrders = () =>
    subscriptionFixture(
      new Promise((resolve) => {
        resolveFirst = () =>
          resolve({
            requestId: "r",
            deviceRevision: 0,
            identity: "principal-1",
            records: [{ scope: { kind: "pinned" as const }, revision: 1, order: ["a", "b"] }],
          });
      }),
      () => () => {},
    );
  useSessionStore.getState().initializeSession(host, null);
  populate();
  useSessionStore.getState().setHasHydratedWorkspaces(host, true);
  const errors: OrderError[] = [];
  const releaseErrors = observeOrderErrors((error) => errors.push(error));
  try {
    void sharedOrdering.connect({
      serverId: host,
      client: first,
      supported: true,
      directoryReady: true,
    });
    useSidebarOrderStore.getState().setPinnedWorkspaceOrder({
      keys: [`${host}:b`, `${host}:a`],
      gesture: { userInitiated: true, movedKey: `${host}:b` },
    });
    await sharedOrdering.connect({
      serverId: host,
      client: second,
      supported: true,
      directoryReady: true,
    });
    resolveFirst();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(errors).toContainEqual({ kind: "failed" });
    expect(first.calls).toEqual([]);
    expect(second.calls).toEqual([]);
    expect(useSidebarOrderStore.getState().pinnedWorkspaceOrder).toEqual([
      `${host}:a`,
      `${host}:b`,
    ]);
  } finally {
    releaseErrors();
  }
});
