import { applyTabOrder, paneTabKeys, tabKey } from "./layout";
import type { DaemonClient } from "@getpaseo/client/internal/daemon-client";
import {
  applySharedOrder,
  ordersEqual,
  type OrderRecord,
  type OrderScope,
} from "@getpaseo/protocol/ordering";
import { useSessionStore } from "@/stores/session-store";
import { useSidebarOrderStore } from "@/stores/sidebar-order-store";
import { useWorkspaceLayoutStore } from "@/stores/workspace-layout-store";
import { pluginRegistry } from "@/plugins/registry";
import { groupPluginSidebarItems } from "@/plugins/sidebar-groups";
import { applySharedSidebarNavOrder } from "@/sidebar-nav/model";
import { isOrderGesture, observeOrderIntents, reportOrderError, type OrderIntent } from "./intents";
import { createOrderMove } from "./move";
import { buildWorkspaceStructureProjects } from "@/projects/workspace-structure";
import { collectAllTabs, collectAllPanes } from "@/stores/workspace-layout-actions";
import {
  OrderReplica,
  OrderConflictError,
  OrderItemsRemovedError,
  type OrderMembership,
} from "./replica";
import {
  ensureOrderingSettingsHydrated,
  orderingSettingsReady,
  readOrderingSettings,
  subscribeOrderingSettings,
  updateSidebarPreferencesFromSync,
} from "./settings";

type OrderingClient = Pick<
  DaemonClient,
  "setOrder" | "observeOrders" | "setOrderTargets" | "getLastServerInfoMessage" | "subscribe"
>;

interface HostOrdering {
  client: OrderingClient;
  canWrite: boolean;
  permissionGeneration: number;
  directoryReady: boolean;
  sidebarSupported: boolean;
  replica: OrderReplica;
  release: () => void;
  ready: Promise<void>;
  deviceRevision: number | null;
  inventory: string | null;
  syncing: Promise<void> | null;
  /** Set when this connection replaced one whose replica may hold pending moves. */
  verifyIdentity: boolean;
}

export interface ConnectOrderingInput {
  serverId: string;
  client: OrderingClient;
  supported: boolean;
  sidebarSupported?: boolean;
  directoryReady: boolean;
}
function completeSidebarBefore(
  kind: "pinned" | "workspaces",
  serverId: string,
  projectId: string,
  session: NonNullable<ReturnType<typeof useSessionStore.getState>["sessions"][string]>,
  before: readonly string[],
  after: readonly string[],
): string[] {
  const afterSet = new Set(after);
  const filteredBefore = before.filter((id) => afterSet.has(id));
  const present = new Set(filteredBefore);
  if (kind === "pinned") {
    const defaultIds = [...session.workspaces.values()]
      .filter((w) => Boolean(w.pinnedAt))
      .sort((left, right) => right.pinnedAt!.localeCompare(left.pinnedAt!))
      .map((w) => w.id)
      .filter((id) => afterSet.has(id) && !present.has(id));
    return [...filteredBefore, ...defaultIds];
  }
  const project = buildWorkspaceStructureProjects({
    sessions: [
      {
        serverId,
        projects: session.projects.values(),
        workspaces: session.workspaces.values(),
      },
    ],
    workspaceSort: "manual",
  }).find((candidate) =>
    candidate.hosts.some((host) => host.serverId === serverId && host.projectId === projectId),
  );
  const prefix = `${serverId}:`;
  const defaultIds = (project?.workspaceKeys ?? [])
    .filter((key) => key.startsWith(prefix))
    .map((key) => key.slice(prefix.length))
    .filter((id) => afterSet.has(id) && !present.has(id));
  return [...defaultIds, ...filteredBefore];
}

class SharedOrderingController {
  private readonly replicas = new Map<string, OrderReplica>();
  /** Identity each replica last synced under; `undefined` for a daemon that names none. */
  private readonly replicaIdentities = new Map<string, string | undefined>();
  /** Servers whose latest connection has not yet reported an ordering snapshot (identity unknown). */
  private readonly unsnapshotted = new Set<string>();
  private readonly beforeTabsByIntent = new WeakMap<
    Extract<OrderIntent, { kind: "tabs" }>,
    string[]
  >();
  constructor() {
    observeOrderIntents((intent) => this.publish(intent), {
      before: (intent) => {
        if (intent.kind === "tabs") this.captureBeforeTabs(intent);
      },
    });
  }
  private readonly hosts = new Map<string, HostOrdering>();
  private applying = false;
  private readonly unsupported = new Set<string>();
  private readonly readOnly = new Set<string>();
  private readonly sidebarCapable = new Set<string>();
  private sidebarUpdateSeq = 0;
  private readonly sidebarHostSeq = new Map<string, number>();
  private readonly sidebarHostSnapshot = new Map<string, string>();

  private observing = false;

  private observeStores(): void {
    if (this.observing) return;
    this.observing = true;
    useSidebarOrderStore.subscribe((state, previous) => {
      if (
        state.pinnedWorkspaceOrder !== previous.pinnedWorkspaceOrder ||
        state.workspaceOrderByProject !== previous.workspaceOrderByProject
      )
        this.reapply();
    });
    useWorkspaceLayoutStore.subscribe((state, previous) => {
      if (
        state.layoutByWorkspace !== previous.layoutByWorkspace ||
        state.sheetsByWorkspace !== previous.sheetsByWorkspace
      ) {
        this.reapply();
        this.syncInventories();
      }
    });
    useSessionStore.subscribe((state, previous) => {
      for (const id of this.sidebarCapable) {
        if (!this.hosts.has(id) && !(id in state.sessions)) {
          this.sidebarCapable.delete(id);
        }
      }
      if (
        [...this.hosts.keys()].some(
          (id) =>
            state.sessions[id]?.workspaces !== previous.sessions[id]?.workspaces ||
            state.sessions[id]?.projects !== previous.sessions[id]?.projects ||
            state.sessions[id]?.hasHydratedWorkspaces !==
              previous.sessions[id]?.hasHydratedWorkspaces,
        )
      ) {
        this.reapply();
        this.syncInventories();
        for (const host of this.hosts.values()) host.replica.retry();
      }
    });
    useWorkspaceLayoutStore.persist.onFinishHydration(() => this.syncInventories());
    subscribeOrderingSettings((state, previous) => {
      if (previous?.syncWorkspaceOrder && !state.syncWorkspaceOrder) {
        for (const replica of this.replicas.values()) {
          replica.cancelPendingWhere((scope) => scope.kind !== "sidebar");
        }
        this.syncInventories();
      } else if (previous && !previous.syncWorkspaceOrder && state.syncWorkspaceOrder) {
        this.reapply();
        this.syncInventories();
      }
      if (previous?.syncSidebarNavOrder && !state.syncSidebarNavOrder) {
        for (const replica of this.replicas.values()) {
          replica.cancelPendingWhere((scope) => scope.kind === "sidebar");
        }
      } else if (previous && !previous.syncSidebarNavOrder && state.syncSidebarNavOrder) {
        this.reapply();
      } else if (
        state.syncSidebarNavOrder &&
        (!previous ||
          state.sidebarNavItems !== previous.sidebarNavItems ||
          state.sidebarFooterItems !== previous.sidebarFooterItems)
      ) {
        this.reapply();
      }
    });
    pluginRegistry.subscribe(() => this.reapply());
  }

  async connect(input: ConnectOrderingInput): Promise<void> {
    const existing = this.hosts.get(input.serverId);
    if (existing?.client === input.client) {
      if (input.directoryReady) this.directoryReady(input.serverId);
      return existing.ready;
    }
    this.disconnect(input.serverId);
    this.observeStores();
    // COMPAT(sharedOrderingTargets): added in v0.11.x, remove gate after 2027-04-17 once daemon floor supports target inventories.
    if (!input.supported) {
      this.unsupported.add(input.serverId);
      this.sidebarCapable.delete(input.serverId);
      return;
    }
    const sidebarSupported = input.sidebarSupported ?? input.supported;
    if (sidebarSupported) this.sidebarCapable.add(input.serverId);
    else this.sidebarCapable.delete(input.serverId);
    const permissions = input.client.getLastServerInfoMessage()?.permissions;
    const canWrite = permissions?.includes("workspace.manage") === true;
    if (canWrite) this.readOnly.delete(input.serverId);
    else this.readOnly.add(input.serverId);
    const subscription = input.client.observeOrders();
    const replica = this.replica(input.serverId);
    // Moves queued while a connection has not named its identity belong to that connection. A
    // replacement cannot tell whose authority they carry, so it discards them. Moves made before any
    // connection existed are not in this set yet and still wait for the first snapshot.
    if (this.unsnapshotted.has(input.serverId) && replica.cancelPending()) {
      reportOrderError({ kind: "failed" });
    }
    this.unsnapshotted.add(input.serverId);
    let releasePermissions = () => {};
    // A confirmed read-only connection cannot publish its offline gestures. Unknown permissions retain them.
    if (permissions !== undefined && !canWrite && replica.cancelPending())
      reportOrderError({ kind: "permissionLost" });
    const host: HostOrdering = {
      client: input.client,
      canWrite,
      permissionGeneration: 0,
      directoryReady: input.directoryReady,
      sidebarSupported,
      replica,
      release: () => {
        releasePermissions();
        replica.pause();
        void subscription.release().catch(() => undefined);
      },
      ready: Promise.resolve(),
      deviceRevision: null,
      inventory: null,
      syncing: null,
      verifyIdentity: this.replicaIdentities.has(input.serverId),
    };
    const hydration = orderingSettingsReady()
      ? Promise.resolve()
      : (async () => {
          await ensureOrderingSettingsHydrated();
          if (this.hosts.get(input.serverId) !== host) return;
          this.reapply();
          this.syncInventories();
          host.replica.retry();
        })();
    host.ready = subscription.ready.then(() => hydration);
    this.hosts.set(input.serverId, host);
    releasePermissions = input.client.subscribe((event) => {
      if (
        this.hosts.get(input.serverId) === host &&
        event.type === "status" &&
        event.payload.status === "server_info"
      )
        this.updatePermissions(input.serverId, host);
    });
    subscription.subscribe({
      snapshot: (snapshot) => {
        if (this.hosts.get(input.serverId) !== host) return;
        if (snapshot.deviceRevision === undefined)
          throw new Error("Ordering target revision is missing");
        host.deviceRevision = snapshot.deviceRevision;
        this.fenceIdentity(input.serverId, host, snapshot.identity);
        this.recordSidebarSnapshot(input.serverId, snapshot.records);
        replica.snapshot(snapshot.records);
        this.syncInventories();
      },
      update: (message) => {
        if (this.hosts.get(input.serverId) === host && message.type === "ui.order.update") {
          if (message.payload.scope.kind === "sidebar") {
            this.recordSidebarUpdate(input.serverId, message.payload.scope, message.payload.record);
          }
          replica.receive(message.payload.scope, message.payload.record);
        }
      },
      error: (error) => {
        if (this.hosts.get(input.serverId) !== host) return;
        this.disconnect(input.serverId);
        console.error("[SharedOrdering] Subscription failed", { serverId: input.serverId, error });
      },
    });
    await host.ready;
  }

  /**
   * Pending moves belong to the identity that made them. A replacement connection (a transport
   * failover, for one) may authenticate as another principal, and an older daemon names none, so
   * the moves survive only when both sides name the same identity.
   */
  private fenceIdentity(serverId: string, host: HostOrdering, identity: string | undefined): void {
    if (host.verifyIdentity) {
      host.verifyIdentity = false;
      const previous = this.replicaIdentities.get(serverId);
      if (
        (previous === undefined || previous !== identity || identity === undefined) &&
        host.replica.cancelPending()
      ) {
        reportOrderError({ kind: "failed" });
      }
    }
    this.replicaIdentities.set(serverId, identity);
    this.unsnapshotted.delete(serverId);
  }

  private updatePermissions(serverId: string, host: HostOrdering): void {
    const permissions = host.client.getLastServerInfoMessage()?.permissions;
    if (permissions === undefined) return;
    const canWrite = permissions.includes("workspace.manage");
    if (canWrite !== host.canWrite) host.permissionGeneration++;
    host.canWrite = canWrite;
    if (!canWrite) {
      this.readOnly.add(serverId);
      if (host.replica.cancelPending()) reportOrderError({ kind: "permissionLost" });
      return;
    }
    this.readOnly.delete(serverId);
    this.syncInventories();
    host.replica.retry();
  }

  directoryReady(serverId: string): void {
    const host = this.hosts.get(serverId);
    if (!host) return;
    host.directoryReady = true;
    host.replica.retry();
    this.syncInventories();
  }

  disconnect(serverId: string): void {
    this.hosts.get(serverId)?.release();
    this.hosts.delete(serverId);
    this.unsupported.delete(serverId);
    this.clearSidebarHostTracking(serverId);
  }

  private sidebarRecordKey(serverId: string, section: "header" | "footer"): string {
    return `${serverId}:${section}`;
  }

  private clearSidebarHostTracking(serverId: string): void {
    for (const section of ["header", "footer"] as const) {
      const key = this.sidebarRecordKey(serverId, section);
      this.sidebarHostSeq.delete(key);
      this.sidebarHostSnapshot.delete(key);
    }
  }

  private sidebarSignature(record: OrderRecord | null): string | null {
    if (!record || record.order.length === 0) return null;
    return `${record.revision}:${JSON.stringify(record.order)}`;
  }

  private recordSidebarSnapshot(serverId: string, records: readonly OrderRecord[]): void {
    for (const section of ["header", "footer"] as const) {
      const record =
        records.find(
          (candidate) => candidate.scope.kind === "sidebar" && candidate.scope.section === section,
        ) ?? null;
      const key = this.sidebarRecordKey(serverId, section);
      const signature = this.sidebarSignature(record);
      if (!signature) {
        this.sidebarHostSeq.delete(key);
        this.sidebarHostSnapshot.delete(key);
        continue;
      }
      this.sidebarHostSnapshot.set(key, signature);
      if (!this.sidebarHostSeq.has(key)) this.sidebarHostSeq.set(key, 0);
    }
  }

  private recordSidebarUpdate(
    serverId: string,
    scope: OrderScope,
    record: OrderRecord | null,
  ): void {
    if (scope.kind !== "sidebar") return;
    const key = this.sidebarRecordKey(serverId, scope.section);
    const signature = this.sidebarSignature(record);
    if (!signature) {
      this.sidebarHostSeq.delete(key);
      this.sidebarHostSnapshot.delete(key);
      return;
    }
    if (this.sidebarHostSnapshot.get(key) === signature) return;
    this.sidebarHostSnapshot.set(key, signature);
    this.sidebarHostSeq.set(key, ++this.sidebarUpdateSeq);
  }

  private reapply(): void {
    if (this.applying || isOrderGesture()) return;
    for (const host of this.hosts.values()) host.replica.reapply();
  }

  private apply(serverId: string, records: readonly OrderRecord[]): void {
    if (this.applying || isOrderGesture() || !orderingSettingsReady()) return;
    const settings = readOrderingSettings();
    this.applying = true;
    try {
      if (settings.syncWorkspaceOrder) this.applyWorkspaceOrders(serverId, records);
      if (settings.syncSidebarNavOrder) this.applySidebarOrders();
    } finally {
      this.applying = false;
    }
  }

  private applyWorkspaceOrders(serverId: string, records: readonly OrderRecord[]): void {
    let workspaceProjects: ReturnType<typeof buildWorkspaceStructureProjects> | undefined;
    for (const record of records) {
      const scope = record.scope;
      if (scope.kind === "sidebar") continue;
      if (scope.kind === "tabs") {
        const workspaceKey = `${serverId}:${scope.workspaceId}`;
        const store = useWorkspaceLayoutStore.getState();
        const layout = store.layoutByWorkspace[workspaceKey];
        if (!layout) continue;
        const next = applyTabOrder(layout, record.order);
        if (next !== layout)
          useWorkspaceLayoutStore.setState({
            layoutByWorkspace: { ...store.layoutByWorkspace, [workspaceKey]: next },
          });
        continue;
      }
      const store = useSidebarOrderStore.getState();
      const shared = record.order.map((id) => `${serverId}:${id}`);
      if (scope.kind === "pinned") {
        const available = [
          ...(useSessionStore.getState().sessions[serverId]?.workspaces.values() ?? []),
        ]
          .filter((workspace) => workspace.pinnedAt)
          .sort((left, right) => right.pinnedAt!.localeCompare(left.pinnedAt!))
          .map((workspace) => `${serverId}:${workspace.id}`);
        const present = new Set(store.pinnedWorkspaceOrder);
        const complete = [
          ...store.pinnedWorkspaceOrder,
          ...available.filter((key) => !present.has(key)),
        ];
        const next = applySharedOrder(complete, shared);
        if (!ordersEqual(next, store.pinnedWorkspaceOrder))
          store.setPinnedWorkspaceOrder({ keys: next });
        continue;
      }
      // Resolve display identity through the same project boundary as the sidebar.
      // Only Manual reads this cache; Created/Last prompt retain their host order.
      workspaceProjects ??= buildWorkspaceStructureProjects({
        sessions: Object.entries(useSessionStore.getState().sessions).map(([id, session]) => ({
          serverId: id,
          projects: session.projects.values(),
          workspaces: session.workspaces.values(),
        })),
        workspaceSort: "manual",
      });
      const project = workspaceProjects.find((candidate) =>
        candidate.hosts.some(
          (host) => host.serverId === serverId && host.projectId === scope.projectId,
        ),
      );
      if (!project) continue;
      const current = store.getWorkspaceOrder(project.viewKey);
      const present = new Set(current);
      const complete = [...project.workspaceKeys.filter((key) => !present.has(key)), ...current];
      const next = applySharedOrder(complete, shared);
      if (!ordersEqual(next, current)) store.setWorkspaceOrder(project.viewKey, next);
    }
  }

  private applySidebarOrders(): void {
    const plugins = pluginRegistry.getSnapshot();
    const hostsWithSidebar = [...this.hosts.entries()].filter(([, host]) => host.sidebarSupported);
    for (const section of ["header", "footer"] as const) {
      const scope: OrderScope = { kind: "sidebar", section };
      if (hostsWithSidebar.some(([, host]) => host.replica.hasPending(scope))) continue;
      let winner: { serverId: string; record: OrderRecord; seq: number } | null = null;
      for (const [hostId, host] of hostsWithSidebar) {
        const candidate = host.replica.peek(scope);
        if (!candidate || candidate.order.length === 0) continue;
        const seq = this.sidebarHostSeq.get(this.sidebarRecordKey(hostId, section)) ?? 0;
        if (
          !winner ||
          seq > winner.seq ||
          (seq === winner.seq && hostId.localeCompare(winner.serverId) < 0)
        ) {
          winner = { serverId: hostId, record: candidate, seq };
        }
      }
      if (!winner) continue;
      const winningRecord = winner.record;
      const winningServerId = winner.serverId;
      const pluginGroups = groupPluginSidebarItems(plugins, section);
      void updateSidebarPreferencesFromSync(section, (current) =>
        applySharedSidebarNavOrder({
          section,
          pluginGroups,
          previous: current,
          order: winningRecord.order,
        }),
      ).catch((error: unknown) => {
        console.error("[SharedOrdering] Failed to persist synced sidebar order", {
          serverId: winningServerId,
          section,
          error,
        });
      });
    }
  }

  private replica(serverId: string): OrderReplica {
    let replica = this.replicas.get(serverId);
    if (replica) return replica;
    replica = new OrderReplica({
      membership: (scope) => this.membership(serverId, scope),
      targets: (scope) =>
        scope.kind === "tabs"
          ? new Set(this.workspaceTargets(serverId, scope.workspaceId))
          : undefined,
      port: {
        setOrder: async (input) => {
          const host = this.hosts.get(serverId);
          if (!host) throw new Error("Ordering host is offline");
          const permissionGeneration = host.permissionGeneration;
          if (input.scope.kind !== "sidebar") await this.syncInventory(serverId, host);
          if (this.hosts.get(serverId) !== host) throw new Error("Ordering connection changed");
          if (!host.canWrite || permissionGeneration !== host.permissionGeneration)
            throw new Error("Ordering permissions changed");
          const result = await host.client.setOrder(input);
          // A reply from a replaced connection speaks for another identity; never apply it.
          if (this.hosts.get(serverId) !== host) throw new Error("Ordering connection changed");
          if (result.accepted && result.record.scope.kind === "sidebar") {
            this.recordSidebarUpdate(serverId, input.scope, result.record);
          }
          return result;
        },
      },
      apply: (records) => this.apply(serverId, records),
      failed: (error) => {
        if (error instanceof OrderItemsRemovedError) {
          reportOrderError({ kind: "removed" });
          console.warn("[SharedOrdering] Cancelled unavailable moves or anchors", {
            serverId,
            keys: error.keys,
          });
          return;
        }
        reportOrderError({ kind: error instanceof OrderConflictError ? "conflict" : "failed" });
        console.error("[SharedOrdering] Order remains pending", { serverId, error });
      },
    });
    this.replicas.set(serverId, replica);
    return replica;
  }

  private membership(serverId: string, scope: OrderScope): OrderMembership {
    const host = this.hosts.get(serverId);
    if (!orderingSettingsReady() || !host?.canWrite) return "pending";
    if (scope.kind === "sidebar") return host.sidebarSupported ? "all" : "pending";
    if (!host.directoryReady || this.inventory(serverId) === null) return "pending";
    const session = useSessionStore.getState().sessions[serverId]!;
    if (scope.kind === "tabs") return session.workspaces.has(scope.workspaceId) ? "all" : new Set();
    return new Set(
      [...session.workspaces.values()]
        .filter((workspace) =>
          scope.kind === "pinned"
            ? Boolean(workspace.pinnedAt)
            : workspace.projectId === scope.projectId,
        )
        .map((workspace) => workspace.id),
    );
  }

  private workspaceTargets(serverId: string, workspaceId: string): string[] {
    const store = useWorkspaceLayoutStore.getState();
    const workspaceKey = `${serverId}:${workspaceId}`;
    const layout = store.layoutByWorkspace[workspaceKey];
    const sheets = store.sheetsByWorkspace[workspaceKey] ?? [];
    const tabs = [
      ...(layout ? collectAllTabs(layout.root) : []),
      ...sheets.map((sheet) => sheet.tab),
    ];
    return [...new Set(tabs.map(tabKey).filter((key) => !key.startsWith("local:")))].sort();
  }

  private inventory(serverId: string) {
    if (!orderingSettingsReady()) return null;
    if (!readOrderingSettings().syncWorkspaceOrder) return null;
    const session = useSessionStore.getState().sessions[serverId];
    if (!useWorkspaceLayoutStore.persist.hasHydrated() || !session?.hasHydratedWorkspaces)
      return null;
    return [...session.workspaces.values()].flatMap((workspace) => {
      const targets = this.workspaceTargets(serverId, workspace.id);
      return targets.length ? [{ workspaceId: workspace.id, targets }] : [];
    });
  }
  private syncInventories(): void {
    for (const [serverId, host] of this.hosts) {
      if (
        !host.canWrite ||
        !host.directoryReady ||
        host.deviceRevision === null ||
        this.inventory(serverId) === null
      )
        continue;
      void this.syncInventory(serverId, host).catch((error) => {
        if (this.hosts.get(serverId) !== host || !host.canWrite) return;
        console.error("[SharedOrdering] Target inventory remains pending", { serverId, error });
        reportOrderError({ kind: "failed" });
      });
    }
  }
  private async syncInventory(serverId: string, host: HostOrdering): Promise<void> {
    if (!host.canWrite) return;
    if (host.syncing) {
      await host.syncing;
      return this.syncInventory(serverId, host);
    }
    const workspaces = this.inventory(serverId);
    if (workspaces === null || host.deviceRevision === null)
      throw new Error("Ordering inventory is not ready");
    const encoded = JSON.stringify(workspaces);
    if (encoded === host.inventory) return;
    host.syncing = (async () => {
      for (let attempt = 0; attempt < 3; attempt++) {
        if (this.hosts.get(serverId) !== host) throw new Error("Ordering connection changed");
        const result = await host.client.setOrderTargets({
          expectedRevision: host.deviceRevision!,
          workspaces,
        });
        host.deviceRevision = result.revision;
        if (result.accepted) {
          host.inventory = encoded;
          host.replica.retry();
          return;
        }
      }
      throw new OrderConflictError();
    })();
    try {
      await host.syncing;
    } finally {
      host.syncing = null;
    }
    // Closing the last target during an in-flight publication must send the new empty inventory too.
    return this.syncInventory(serverId, host);
  }

  private captureBeforeTabs(intent: Extract<OrderIntent, { kind: "tabs" }>): void {
    const layout = useWorkspaceLayoutStore.getState().layoutByWorkspace[intent.workspaceKey];
    if (!layout) return;
    const pane = collectAllPanes(layout.root).find((p) => p.id === intent.paneId);
    if (!pane) return;
    const tabs = collectAllTabs({ kind: "pane", pane });
    this.beforeTabsByIntent.set(
      intent,
      paneTabKeys(tabs).filter((key) => !key.startsWith("local:")),
    );
  }

  private publishTabs(intent: Extract<OrderIntent, { kind: "tabs" }>): void {
    if (!readOrderingSettings().syncWorkspaceOrder) return;
    const before = this.beforeTabsByIntent.get(intent);
    this.beforeTabsByIntent.delete(intent);
    const sessions = useSessionStore.getState().sessions;
    for (const [serverId, session] of Object.entries(sessions)) {
      const workspace = [...session.workspaces.values()].find(
        (w) => `${serverId}:${w.id}` === intent.workspaceKey,
      );
      if (!workspace) continue;
      if (this.readOnly.has(serverId)) {
        this.reapply();
        return;
      }
      if (this.unsupported.has(serverId)) {
        reportOrderError({ kind: "unsupported" });
        return;
      }
      const layout = useWorkspaceLayoutStore.getState().layoutByWorkspace[intent.workspaceKey];
      if (!layout) return;
      const pane = collectAllPanes(layout.root).find((p) => p.id === intent.paneId);
      if (!pane) return;
      const tabs = collectAllTabs({ kind: "pane", pane });
      const keys = paneTabKeys(tabs);
      const moved = keys[tabs.findIndex((tab) => tab.tabId === intent.movedTabId)];
      if (!moved || moved.startsWith("local:")) return;
      if (!this.hosts.has(serverId) || this.hosts.get(serverId)!.deviceRevision === null)
        reportOrderError({ kind: "failed" });
      this.replica(serverId).reorder({
        scope: { kind: "tabs", workspaceId: workspace.id },
        move: createOrderMove({
          moved,
          before,
          order: keys.filter((key) => !key.startsWith("local:")),
        }),
      });
    }
  }
  private publishSidebar(intent: Extract<OrderIntent, { kind: "sidebar" }>): void {
    if (!readOrderingSettings().syncSidebarNavOrder) return;
    if (ordersEqual(intent.before, intent.after)) return;
    const sessions = useSessionStore.getState().sessions;
    const candidateIds = new Set<string>();
    for (const [id, host] of this.hosts) {
      if (host.sidebarSupported) candidateIds.add(id);
    }
    for (const id of this.sidebarCapable) {
      if (id in sessions) candidateIds.add(id);
    }
    if (candidateIds.size === 0) {
      if (this.hosts.size > 0 || this.unsupported.size > 0) {
        reportOrderError({ kind: "unsupportedSidebar" });
      }
      return;
    }
    const writableIds = [...candidateIds].filter((id) => {
      const host = this.hosts.get(id);
      return host ? host.canWrite : !this.readOnly.has(id);
    });
    if (writableIds.length === 0) {
      this.reapply();
      return;
    }
    let reportedFailed = false;
    for (const serverId of writableIds) {
      const host = this.hosts.get(serverId);
      if ((!host || host.deviceRevision === null) && !reportedFailed) {
        reportedFailed = true;
        reportOrderError({ kind: "failed" });
      }
      this.replica(serverId).reorder({
        scope: { kind: "sidebar", section: intent.section },
        move: createOrderMove({
          moved: intent.moved,
          before: intent.before,
          order: intent.after,
        }),
      });
    }
  }

  private publish(intent: OrderIntent): void {
    if (intent.kind === "tabs") return this.publishTabs(intent);
    if (intent.kind === "sidebar") return this.publishSidebar(intent);
    if (!readOrderingSettings().syncWorkspaceOrder) return;
    const sessions = useSessionStore.getState().sessions;
    for (const [serverId, session] of Object.entries(sessions)) {
      const moved = [...session.workspaces.values()].find(
        (w) => `${serverId}:${w.id}` === intent.moved,
      );
      if (!moved) continue;
      if (this.readOnly.has(serverId)) {
        this.reapply();
        return;
      }
      const ids = new Map(
        [...session.workspaces.values()]
          .filter((w) =>
            intent.kind === "pinned" ? Boolean(w.pinnedAt) : w.projectId === moved.projectId,
          )
          .map((w) => [`${serverId}:${w.id}`, w.id]),
      );
      const projectOrder = (keys: string[]) =>
        keys.flatMap((key) => {
          const id = ids.get(key);
          return id ? [id] : [];
        });
      const before = projectOrder(intent.before);
      const after = projectOrder(intent.after);
      if (ordersEqual(before, after)) return;
      if (this.unsupported.has(serverId)) {
        reportOrderError({ kind: "unsupported" });
        return;
      }
      const scope: OrderScope =
        intent.kind === "pinned"
          ? { kind: "pinned" }
          : { kind: "workspaces", projectId: moved.projectId };
      if (!this.hosts.has(serverId) || this.hosts.get(serverId)!.deviceRevision === null)
        reportOrderError({ kind: "failed" });
      const completeBefore = completeSidebarBefore(
        intent.kind,
        serverId,
        moved.projectId,
        session,
        before,
        after,
      );
      this.replica(serverId).reorder({
        scope,
        move: createOrderMove({ moved: moved.id, before: completeBefore, order: after }),
      });
      return;
    }
  }
}
export const sharedOrdering = new SharedOrderingController();
