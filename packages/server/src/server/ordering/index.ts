import { randomUUID } from "node:crypto";
import { readFile, rename } from "node:fs/promises";
import { z } from "zod";
import {
  OrderRecordSchema,
  OrderTargetsSetRequestSchema,
  OrderSetRequestSchema,
  OrderSetResponseSchema,
  orderScopeKey,
  ordersEqual,
  type OrderRecord,
  type OrderScope,
} from "@getpaseo/protocol/ordering";
import { writeJsonFileAtomic } from "../atomic-file.js";

const MAX_ORDER_ITEMS = 4096;
const MAX_FORGOTTEN_DEVICES = 32;
const MAX_MEMORY_EPOCHS_PER_PRINCIPAL = 256;
const DEFAULT_SOURCE_DETACH_GRACE_MS = 30_000;

export class InactiveOrderScopeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InactiveOrderScopeError";
  }
}

export interface OrderChange {
  scope: OrderScope;
  record: OrderRecord | null;
}
export type OrderSetInput = Omit<z.infer<typeof OrderSetRequestSchema>, "type" | "requestId">;
export type OrderSetResult = Omit<z.infer<typeof OrderSetResponseSchema>["payload"], "requestId">;
export interface OrderingServiceInput {
  filePath: string;
  validate: (input: OrderSetInput) => Promise<void>;
  write?: typeof writeJsonFileAtomic;
  rename?: typeof rename;
  logger?: { error(obj: unknown, msg?: string): void };
  sourceDetachGraceMs?: number;
}
export interface OrderDevice {
  principalId: string;
  clientId: string;
  /**
   * An authenticated route with no stable device identity. Its inventory lives in memory for the
   * life of one lease and is never written as a durable device row.
   */
  ephemeral?: boolean;
}
export interface OrderDeviceLease extends OrderDevice {
  epoch: number;
  sourceId?: string;
}
export interface OrderPruneSnapshot {
  projectIds: ReadonlySet<string>;
  workspaceIds: ReadonlySet<string>;
  pinnedWorkspaceIds: ReadonlySet<string>;
}
export interface OrderPruneInput {
  load: () => Promise<OrderPruneSnapshot>;
}
export interface OrderSubscriptionInput {
  principalId: string;
  listener: (change: OrderChange) => void;
}
export interface AuthorizedOrderSetInput extends OrderSetInput {
  principalId: string;
  device?: OrderDeviceLease;
}
export interface OrderTargetsInput extends Omit<
  z.infer<typeof OrderTargetsSetRequestSchema>,
  "type" | "requestId"
> {
  device: OrderDeviceLease;
}
const PersistedIdSchema = z.string().min(1).max(4096);
const DeviceSchema = z.object({
  principalId: z.string(),
  clientId: z.string(),
  epoch: z.number().int().nonnegative(),
  revision: z.number().int().nonnegative(),
  workspaces: z.array(
    z.object({ workspaceId: PersistedIdSchema, targets: z.array(PersistedIdSchema) }),
  ),
  forgottenAt: z.number().int().nonnegative().optional(),
});
const PrincipalSchema = z.object({
  principalId: z.string(),
  records: z.array(OrderRecordSchema),
  sidebarRecords: z.array(OrderRecordSchema).optional(),
  evictedEpochFloor: z.number().int().nonnegative().optional(),
});
const StateSchema = z.object({
  principals: z.array(PrincipalSchema),
  devices: z.array(DeviceSchema),
});
type State = z.infer<typeof StateSchema>;
type Device = z.infer<typeof DeviceSchema>;

function mergeDeviceWorkspaces(
  workspaces: readonly Device["workspaces"][number][],
): Device["workspaces"] {
  const merged = new Map<string, Set<string>>();
  for (const workspace of workspaces) {
    let targets = merged.get(workspace.workspaceId);
    if (!targets) {
      targets = new Set<string>();
      merged.set(workspace.workspaceId, targets);
    }
    for (const target of workspace.targets) targets.add(target);
  }
  return [...merged].map(([workspaceId, targets]) => ({
    workspaceId,
    targets: [...targets],
  }));
}

function assertWorkspacesWithinLimit(
  workspaces: readonly Device["workspaces"][number][],
  message: string,
): void {
  if (
    workspaces.length > MAX_ORDER_ITEMS ||
    workspaces.some((workspace) => workspace.targets.length > MAX_ORDER_ITEMS)
  ) {
    throw new Error(message);
  }
}

function sameDeviceWorkspaces(left: Device["workspaces"], right: Device["workspaces"]): boolean {
  if (left.length !== right.length) return false;
  const byWorkspace = new Map(right.map((w) => [w.workspaceId, new Set(w.targets)]));
  for (const workspace of left) {
    const targetSet = byWorkspace.get(workspace.workspaceId);
    const leftSet = new Set(workspace.targets);
    if (!targetSet || leftSet.size !== targetSet.size) return false;
    for (const target of leftSet) {
      if (!targetSet.has(target)) return false;
    }
  }
  return true;
}

export class OrderDeviceForgottenError extends Error {
  constructor() {
    super("Device ordering preferences were forgotten; reconnect to register again");
    this.name = "OrderDeviceForgottenError";
  }
}
export class OrderingService {
  private state: State = { principals: [], devices: [] };
  private readonly listeners = new Set<OrderSubscriptionInput>();
  private readonly liveSources = new Map<string, Map<string, Device["workspaces"]>>();
  private readonly activeSources = new Map<string, string>();
  private readonly pendingDetaches = new Map<
    string,
    { key: string; timer: ReturnType<typeof setTimeout> }
  >();
  private readonly shutdownFrozenSources = new Map<string, string>();
  private readonly inFlightTargetSources = new Map<string, number>();
  private readonly inFlightWriteSources = new Map<string, { key: string; count: number }>();
  private readonly memoryEpochs = new Map<string, Map<string, number>>();
  private readonly memoryEpochFloors = new Map<string, number>();
  private queue: Promise<void> = Promise.resolve();
  private stagedEphemeral: { sourceId: string; workspaces: Device["workspaces"] } | null = null;
  /** In-memory claims of routes without a stable device id, keyed by lease source. */
  private readonly ephemeralInventories = new Map<
    string,
    { principalId: string; workspaces: Device["workspaces"]; revision: number }
  >();
  private shuttingDown = false;
  private readonly write: typeof writeJsonFileAtomic;
  private readonly renameFile: typeof rename;
  private readonly sourceDetachGraceMs: number;
  constructor(private readonly input: OrderingServiceInput) {
    this.write = input.write ?? writeJsonFileAtomic;
    this.renameFile = input.rename ?? rename;
    const grace = input.sourceDetachGraceMs ?? DEFAULT_SOURCE_DETACH_GRACE_MS;
    this.sourceDetachGraceMs = Number.isFinite(grace)
      ? Math.max(0, grace)
      : DEFAULT_SOURCE_DETACH_GRACE_MS;
  }
  async initialize(): Promise<void> {
    let raw: string;
    try {
      raw = await readFile(this.input.filePath, "utf8");
    } catch (error) {
      if (error instanceof Error && "code" in error && error.code === "ENOENT") return;
      throw error;
    }
    try {
      const value: unknown = JSON.parse(raw);
      // COMPAT(sharedOrderingStorage): added in v0.11.x, remove after 2027-04-17 once persisted arrays have upgraded.
      const parsed = Array.isArray(value)
        ? {
            principals: [
              { principalId: "owner", records: z.array(OrderRecordSchema).parse(value) },
            ],
            devices: [],
          }
        : StateSchema.parse(value);
      for (const principal of parsed.principals) {
        const sidebar = principal.records.filter((r) => r.scope.kind === "sidebar");
        if (sidebar.length > 0) {
          principal.records = principal.records.filter((r) => r.scope.kind !== "sidebar");
          principal.sidebarRecords = [...(principal.sidebarRecords ?? []), ...sidebar];
        }
      }
      this.state = parsed;
    } catch (error) {
      const backupPath = `${this.input.filePath}.corrupt-${Date.now()}`;
      try {
        await this.renameFile(this.input.filePath, backupPath);
      } catch (renameError) {
        if (
          !(renameError instanceof Error && "code" in renameError && renameError.code === "ENOENT")
        ) {
          this.input.logger?.error(
            { err: renameError, parseErr: error, filePath: this.input.filePath, backupPath },
            "Failed to quarantine corrupt ordering state file",
          );
          throw renameError;
        }
      }
      this.input.logger?.error(
        { err: error, filePath: this.input.filePath, backupPath },
        "Corrupt ordering state file moved aside; starting empty",
      );
      this.state = { principals: [], devices: [] };
    }
  }
  list(principalId: string): OrderRecord[] {
    return structuredClone(this.records(principalId));
  }
  lease(device: OrderDevice): OrderDeviceLease {
    const sourceId = randomUUID();
    this.activeSources.set(sourceId, this.deviceKey(device));
    if (device.ephemeral) {
      this.ephemeralInventories.set(sourceId, {
        principalId: device.principalId,
        workspaces: [],
        revision: 0,
      });
    }
    return {
      principalId: device.principalId,
      clientId: device.clientId,
      ...(device.ephemeral ? { ephemeral: true } : {}),
      epoch: this.effectiveEpoch(device),
      sourceId,
    };
  }
  releaseSource(device: OrderDeviceLease): void {
    if (!device.sourceId) return;
    const sourceId = device.sourceId;
    // An ephemeral route's claims end with its lease; no detach grace and no durable row to retain.
    if (this.ephemeralInventories.delete(sourceId)) {
      this.activeSources.delete(sourceId);
      return;
    }
    const key = this.deviceKey(device);
    if (this.activeSources.get(sourceId) !== key) return;
    this.activeSources.delete(sourceId);
    const hasLiveOrInFlight =
      (this.liveSources.get(key)?.has(sourceId) ?? false) ||
      (this.inFlightTargetSources.get(sourceId) ?? 0) > 0;
    if (this.shuttingDown) {
      if (hasLiveOrInFlight) this.shutdownFrozenSources.set(sourceId, key);
      return;
    }
    if (hasLiveOrInFlight && this.sourceDetachGraceMs > 0) {
      const existing = this.pendingDetaches.get(sourceId);
      if (existing) clearTimeout(existing.timer);
      const timer = setTimeout(() => {
        this.pendingDetaches.delete(sourceId);
        this.finalizeSourceDetach(device, sourceId, key);
      }, this.sourceDetachGraceMs);
      timer.unref?.();
      this.pendingDetaches.set(sourceId, { key, timer });
      return;
    }
    this.finalizeSourceDetach(device, sourceId, key);
  }
  private finalizeSourceDetach(device: OrderDeviceLease, sourceId: string, key: string): void {
    if (this.shuttingDown) {
      if (
        (this.liveSources.get(key)?.has(sourceId) ?? false) ||
        (this.inFlightTargetSources.get(sourceId) ?? 0) > 0
      ) {
        this.shutdownFrozenSources.set(sourceId, key);
      }
      return;
    }
    const sources = this.liveSources.get(key);
    const removed = sources?.delete(sourceId) ?? false;
    if (sources && sources.size === 0) this.liveSources.delete(key);
    if (
      (removed || (this.inFlightTargetSources.get(sourceId) ?? 0) > 0) &&
      this.hasActivePublishedSource(key)
    ) {
      void this.recomputeRemainingLiveSources(device).catch((error) => {
        this.input.logger?.error(
          { err: error },
          "Failed to recompute ordering targets after source detach",
        );
      });
    }
  }
  prepareForShutdown(): void {
    this.shuttingDown = true;
    for (const [sourceId, pending] of this.pendingDetaches) {
      clearTimeout(pending.timer);
      this.shutdownFrozenSources.set(sourceId, pending.key);
    }
    this.pendingDetaches.clear();
  }
  flush(): Promise<void> {
    return this.queue;
  }
  deviceRevision(device: OrderDevice): number {
    if (device.ephemeral) {
      const sourceId = (device as OrderDeviceLease).sourceId;
      return (sourceId && this.ephemeralInventories.get(sourceId)?.revision) || 0;
    }
    return this.device(device)?.revision ?? 0;
  }
  subscribe(input: OrderSubscriptionInput) {
    this.listeners.add(input);
    return {
      records: this.list(input.principalId),
      unsubscribe: () => {
        this.listeners.delete(input);
      },
    };
  }
  set(input: AuthorizedOrderSetInput): Promise<OrderSetResult> {
    return this.trackActiveWrite(input.device, () =>
      this.serialize(async () => {
        if (input.device) this.assertLease(input.device);
        await this.input.validate(input);
        // Validation is asynchronous; the lease may have ended while it ran.
        if (input.device) this.assertLease(input.device);
        const current = this.records(input.principalId).find(
          (r) => orderScopeKey(r.scope) === orderScopeKey(input.scope),
        ) ?? { scope: input.scope, revision: 0, order: [] };
        if (current.revision !== input.expectedRevision)
          return { accepted: false, record: structuredClone(current) };
        let order = [...new Set(input.order)];
        if (input.scope.kind === "tabs") {
          const held = this.targets(this.state, input.principalId, input.scope.workspaceId);
          order = order.filter((key) => held.has(key));
        }
        if (ordersEqual(current.order, order))
          return { accepted: true, record: structuredClone(current) };
        const record = OrderRecordSchema.parse({
          scope: input.scope,
          revision: current.revision + 1,
          order,
        });
        const next = structuredClone(this.state);
        const records =
          input.scope.kind === "sidebar"
            ? this.ensureSidebarRecords(next, input.principalId)
            : this.ensureRecords(next, input.principalId);
        const index = records.findIndex(
          (r) => orderScopeKey(r.scope) === orderScopeKey(input.scope),
        );
        if (index < 0) records.push(record);
        else records[index] = record;
        await this.commit(next);
        return { accepted: true, record: structuredClone(record) };
      }),
    );
  }
  setTargets(input: OrderTargetsInput) {
    const sourceId = input.device.sourceId;
    if (sourceId) {
      this.inFlightTargetSources.set(sourceId, (this.inFlightTargetSources.get(sourceId) ?? 0) + 1);
    }
    return this.trackActiveWrite(input.device, () =>
      this.serialize(async () => {
        this.assertLease(input.device);
        assertWorkspacesWithinLimit(
          input.workspaces,
          "Order target inventory exceeds maximum size",
        );
        if (input.device.ephemeral) return this.setEphemeralTargets(input);
        const current = this.device(input.device);
        const revision = current?.revision ?? 0;
        if (revision !== input.expectedRevision) return { accepted: false, revision };
        const activeWorkspaces = await this.filterActiveWorkspaces(input.workspaces);
        const sourceWorkspaces = mergeDeviceWorkspaces(activeWorkspaces);
        const key = this.deviceKey(input.device);
        const mergedWorkspaces = this.resolveMergedWorkspaces(key, sourceId, sourceWorkspaces);
        assertWorkspacesWithinLimit(
          mergedWorkspaces,
          "Merged device order target inventory exceeds maximum size",
        );
        const next = structuredClone(this.state);
        const device: Device = {
          principalId: input.device.principalId,
          clientId: input.device.clientId,
          epoch: Math.max(
            current?.epoch ?? 0,
            input.device.epoch,
            this.effectiveEpoch(input.device),
          ),
          revision: revision + 1,
          workspaces: mergedWorkspaces,
        };
        this.replaceDevice(next, device);
        this.pruneTargets(next, input.device.principalId);
        await this.commit(next);
        // Record committed targets only if the source is still active, inside detach grace, or frozen for shutdown.
        if (sourceId && this.hasLiveOrPendingSource(key, sourceId)) {
          let sources = this.liveSources.get(key);
          if (!sources) {
            sources = new Map();
            this.liveSources.set(key, sources);
          }
          sources.set(sourceId, sourceWorkspaces);
        }
        return { accepted: true, revision: device.revision };
      }),
    ).finally(() => {
      if (sourceId) {
        const remaining = (this.inFlightTargetSources.get(sourceId) ?? 1) - 1;
        if (remaining <= 0) this.inFlightTargetSources.delete(sourceId);
        else this.inFlightTargetSources.set(sourceId, remaining);
      }
    });
  }
  private async filterActiveWorkspaces(
    workspaces: OrderTargetsInput["workspaces"],
  ): Promise<OrderTargetsInput["workspaces"]> {
    const active: OrderTargetsInput["workspaces"] = [];
    for (const workspace of workspaces) {
      try {
        await this.input.validate({
          scope: { kind: "tabs", workspaceId: workspace.workspaceId },
          expectedRevision: 0,
          order: workspace.targets,
        });
        active.push(workspace);
      } catch (error) {
        if (error instanceof InactiveOrderScopeError) continue;
        throw error;
      }
    }
    return active;
  }
  private resolveMergedWorkspaces(
    key: string,
    sourceId: string | undefined,
    sourceWorkspaces: Device["workspaces"],
  ): Device["workspaces"] {
    if (!sourceId) return sourceWorkspaces;
    const liveMap = this.liveSources.get(key);
    const otherLiveWorkspaces: Device["workspaces"][number][] = [];
    if (liveMap) {
      for (const [candidateId, workspaces] of liveMap) {
        if (!this.hasLiveOrPendingSource(key, candidateId)) {
          liveMap.delete(candidateId);
          continue;
        }
        if (candidateId !== sourceId) otherLiveWorkspaces.push(...workspaces);
      }
      if (liveMap.size === 0) this.liveSources.delete(key);
    }
    if (this.hasLiveOrPendingSource(key, sourceId))
      return mergeDeviceWorkspaces([...otherLiveWorkspaces, ...sourceWorkspaces]);
    if (otherLiveWorkspaces.length > 0) return mergeDeviceWorkspaces(otherLiveWorkspaces);
    // Last live source disconnected and expired mid-validation; retain its latest inventory offline.
    return sourceWorkspaces;
  }
  private async setEphemeralTargets(
    input: OrderTargetsInput,
  ): Promise<{ accepted: boolean; revision: number }> {
    const sourceId = input.device.sourceId;
    const entry = sourceId ? this.ephemeralInventories.get(sourceId) : undefined;
    if (!sourceId || !entry) throw new Error("Order device lease is no longer active");
    if (entry.revision !== input.expectedRevision) {
      return { accepted: false, revision: entry.revision };
    }
    const active = await this.filterActiveWorkspaces(input.workspaces);
    if (this.ephemeralInventories.get(sourceId) !== entry) throw new OrderDeviceForgottenError();
    // Stage the claims for the prune, but publish revision and claims only once the write holds.
    const staged = mergeDeviceWorkspaces(active);
    const next = structuredClone(this.state);
    this.stagedEphemeral = { sourceId, workspaces: staged };
    try {
      this.pruneTargets(next, entry.principalId);
    } finally {
      this.stagedEphemeral = null;
    }
    // Commit boundary: a write admitted while the lease was live may finish after the route detaches.
    // Its durable effect (the prune and its broadcast) has happened, so report it as committed. The
    // retired inventory is never recreated, so the released claims stay released.
    await this.commit(next);
    const revision = entry.revision + 1;
    if (this.ephemeralInventories.get(sourceId) === entry) {
      entry.workspaces = staged;
      entry.revision = revision;
    }
    return { accepted: true, revision };
  }
  private recomputeRemainingLiveSources(device: OrderDevice): Promise<void> {
    return this.serialize(async () => {
      if (this.shuttingDown) return;
      const key = this.deviceKey(device);
      if (!this.hasActivePublishedSource(key)) return;
      const current = this.device(device);
      if (!current || current.forgottenAt !== undefined) return;
      const liveMap = this.liveSources.get(key);
      if (!liveMap) return;
      const remaining: Device["workspaces"][number][] = [];
      for (const [sourceId, workspaces] of liveMap) {
        if (!this.hasLiveOrPendingSource(key, sourceId)) {
          liveMap.delete(sourceId);
          continue;
        }
        remaining.push(...workspaces);
      }
      if (liveMap.size === 0) {
        this.liveSources.delete(key);
        return;
      }
      const mergedWorkspaces = mergeDeviceWorkspaces(remaining);
      if (sameDeviceWorkspaces(current.workspaces, mergedWorkspaces)) return;
      const next = structuredClone(this.state);
      this.replaceDevice(next, {
        ...current,
        workspaces: mergedWorkspaces,
      });
      this.pruneTargets(next, device.principalId);
      await this.commit(next);
    });
  }
  forgetDevice(device: OrderDevice): Promise<void> {
    return this.serialize(async () => {
      if (device.clientId.length === 0 || device.clientId.length > MAX_ORDER_ITEMS) {
        throw new Error("Invalid device clientId");
      }
      const key = this.deviceKey(device);
      const current = this.device(device);
      if (!current) {
        this.clearDeviceSources(key);
        let principalMemory = this.memoryEpochs.get(device.principalId);
        if (!principalMemory) {
          principalMemory = new Map();
          this.memoryEpochs.set(device.principalId, principalMemory);
        }
        const nextEpoch = this.effectiveEpoch(device) + 1;
        principalMemory.delete(device.clientId);
        principalMemory.set(device.clientId, nextEpoch);
        while (principalMemory.size > MAX_MEMORY_EPOCHS_PER_PRINCIPAL) {
          const oldest = principalMemory.entries().next().value;
          if (!oldest) break;
          const [oldestClientId, oldestEpoch] = oldest;
          principalMemory.delete(oldestClientId);
          this.memoryEpochFloors.set(
            device.principalId,
            Math.max(this.memoryEpochFloors.get(device.principalId) ?? 0, oldestEpoch),
          );
        }
        return;
      }
      const next = structuredClone(this.state);
      // A durable epoch fences every source that observed the previous registration.
      this.replaceDevice(next, {
        ...device,
        epoch:
          Math.max(
            current.epoch,
            this.effectiveEpoch(device),
            this.floorEpoch(device.principalId),
          ) + 1,
        revision: current.revision + 1,
        workspaces: [],
        forgottenAt: Date.now(),
      });
      this.evictForgottenDevices(next, device.principalId);
      this.pruneTargets(next, device.principalId);
      await this.commit(next);
      this.memoryEpochs.get(device.principalId)?.delete(device.clientId);
      this.clearDeviceSources(key);
    });
  }
  prune(input: OrderPruneInput): Promise<void> {
    return this.serialize(async () => {
      const snapshot = await input.load();
      const next = structuredClone(this.state);
      for (const principal of next.principals) {
        principal.records = principal.records.flatMap((record) => {
          const scope = record.scope;
          if (scope.kind === "sidebar") return [record];
          if (scope.kind === "tabs")
            return snapshot.workspaceIds.has(scope.workspaceId) ? [record] : [];
          if (scope.kind === "workspaces" && !snapshot.projectIds.has(scope.projectId)) return [];
          const available =
            scope.kind === "pinned" ? snapshot.pinnedWorkspaceIds : snapshot.workspaceIds;
          const order = record.order.filter((id) => available.has(id));
          return [
            ordersEqual(order, record.order)
              ? record
              : { ...record, order, revision: record.revision + 1 },
          ];
        });
      }
      for (const device of next.devices)
        device.workspaces = device.workspaces.filter((workspace) =>
          snapshot.workspaceIds.has(workspace.workspaceId),
        );
      if (JSON.stringify(next) !== JSON.stringify(this.state)) await this.commit(next);
      for (const sources of this.liveSources.values()) {
        for (const [sourceId, workspaces] of sources) {
          const filtered = workspaces.filter((workspace) =>
            snapshot.workspaceIds.has(workspace.workspaceId),
          );
          if (filtered.length !== workspaces.length) sources.set(sourceId, filtered);
        }
      }
    });
  }
  private recordsInState(state: State, principalId: string): OrderRecord[] {
    const principal = state.principals.find((p) => p.principalId === principalId);
    if (!principal) return [];
    return principal.sidebarRecords?.length
      ? [...principal.records, ...principal.sidebarRecords]
      : principal.records;
  }
  private records(principalId: string): OrderRecord[] {
    return this.recordsInState(this.state, principalId);
  }
  private ensurePrincipal(state: State, principalId: string): State["principals"][number] {
    let principal = state.principals.find((p) => p.principalId === principalId);
    if (!principal) {
      principal = { principalId, records: [] };
      state.principals.push(principal);
    }
    return principal;
  }
  private ensureRecords(state: State, principalId: string): OrderRecord[] {
    return this.ensurePrincipal(state, principalId).records;
  }
  private ensureSidebarRecords(state: State, principalId: string): OrderRecord[] {
    const principal = this.ensurePrincipal(state, principalId);
    principal.sidebarRecords ??= [];
    return principal.sidebarRecords;
  }
  private deviceKey(device: OrderDevice): string {
    return JSON.stringify([device.principalId, device.clientId]);
  }
  private hasActivePublishedSource(key: string): boolean {
    const liveMap = this.liveSources.get(key);
    if (!liveMap) return false;
    for (const [sourceId, mappedKey] of this.activeSources) {
      if (mappedKey === key && liveMap.has(sourceId)) return true;
    }
    return false;
  }
  private hasLiveOrPendingSource(key: string, sourceId: string): boolean {
    return (
      this.activeSources.get(sourceId) === key ||
      this.pendingDetaches.get(sourceId)?.key === key ||
      (this.shuttingDown && this.shutdownFrozenSources.get(sourceId) === key)
    );
  }
  private clearDeviceSources(key: string): void {
    this.liveSources.delete(key);
    for (const [sourceId, mappedKey] of this.activeSources) {
      if (mappedKey === key) this.activeSources.delete(sourceId);
    }
    for (const [sourceId, pending] of this.pendingDetaches) {
      if (pending.key === key) {
        clearTimeout(pending.timer);
        this.pendingDetaches.delete(sourceId);
      }
    }
    for (const [sourceId, mappedKey] of this.shutdownFrozenSources) {
      if (mappedKey === key) this.shutdownFrozenSources.delete(sourceId);
    }
    for (const [sourceId, tracked] of this.inFlightWriteSources) {
      if (tracked.key === key) this.inFlightWriteSources.delete(sourceId);
    }
  }
  private trackActiveWrite<T>(
    device: OrderDeviceLease | undefined,
    run: () => Promise<T>,
  ): Promise<T> {
    const sourceId = device?.sourceId;
    const key = device ? this.deviceKey(device) : undefined;
    const tracked =
      sourceId !== undefined && key !== undefined && this.activeSources.get(sourceId) === key;
    if (tracked) {
      const existing = this.inFlightWriteSources.get(sourceId);
      this.inFlightWriteSources.set(sourceId, { key, count: (existing?.count ?? 0) + 1 });
    }
    return run().finally(() => {
      if (!tracked || sourceId === undefined || key === undefined) return;
      const current = this.inFlightWriteSources.get(sourceId);
      if (!current || current.key !== key) return;
      if (current.count <= 1) this.inFlightWriteSources.delete(sourceId);
      else current.count--;
    });
  }
  private floorEpoch(principalId: string): number {
    const durableFloor =
      this.state.principals.find((p) => p.principalId === principalId)?.evictedEpochFloor ?? 0;
    const memoryFloor = this.memoryEpochFloors.get(principalId) ?? 0;
    return Math.max(durableFloor, memoryFloor);
  }
  private effectiveEpoch(device: OrderDevice): number {
    const memoryEpoch = this.memoryEpochs.get(device.principalId)?.get(device.clientId) ?? 0;
    const existing = this.device(device);
    if (existing) return Math.max(existing.epoch, memoryEpoch);
    return Math.max(this.floorEpoch(device.principalId), memoryEpoch);
  }
  private device(device: OrderDevice): Device | undefined {
    return this.state.devices.find(
      (d) => d.principalId === device.principalId && d.clientId === device.clientId,
    );
  }
  private assertLease(device: OrderDeviceLease): void {
    // An ephemeral lease has no durable epoch to fall back on: it is valid only while its live
    // inventory entry exists, so a released route can never finish a queued write.
    if (device.ephemeral) {
      if (device.sourceId === undefined || !this.ephemeralInventories.has(device.sourceId)) {
        throw new OrderDeviceForgottenError();
      }
      return;
    }
    // Any source tracked in activeSources or inFlightWriteSources was active when leased/enqueued
    // in this daemon run and has not been cleared by forgetDevice.
    if (device.sourceId !== undefined) {
      const key = this.deviceKey(device);
      if (
        this.activeSources.get(device.sourceId) === key ||
        this.inFlightWriteSources.get(device.sourceId)?.key === key
      ) {
        return;
      }
    }
    const existing = this.device(device);
    const memoryEpoch = this.memoryEpochs.get(device.principalId)?.get(device.clientId) ?? 0;
    const expected = existing ? Math.max(existing.epoch, memoryEpoch) : this.effectiveEpoch(device);
    if (expected !== device.epoch) throw new OrderDeviceForgottenError();
  }
  private evictForgottenDevices(state: State, principalId: string): void {
    const forgotten = state.devices
      .map((entry, index) => ({ entry, index }))
      .filter(
        ({ entry }) =>
          entry.principalId === principalId &&
          entry.forgottenAt !== undefined &&
          entry.workspaces.length === 0,
      );
    if (forgotten.length <= MAX_FORGOTTEN_DEVICES) return;
    forgotten.sort(
      (left, right) =>
        (left.entry.forgottenAt ?? 0) - (right.entry.forgottenAt ?? 0) || left.index - right.index,
    );
    const evicted = forgotten.slice(0, forgotten.length - MAX_FORGOTTEN_DEVICES);
    const maxEvictedEpoch = Math.max(...evicted.map(({ entry }) => entry.epoch));
    const principal = this.ensurePrincipal(state, principalId);
    principal.evictedEpochFloor = Math.max(principal.evictedEpochFloor ?? 0, maxEvictedEpoch);
    const drop = new Set(evicted.map(({ index }) => index));
    state.devices = state.devices.filter((_entry, index) => !drop.has(index));
  }
  private replaceDevice(state: State, device: Device): void {
    const index = state.devices.findIndex(
      (d) => d.principalId === device.principalId && d.clientId === device.clientId,
    );
    if (index < 0) state.devices.push(device);
    else state.devices[index] = device;
  }
  private targets(state: State, principalId: string, workspaceId: string): Set<string> {
    const durable = state.devices
      .filter((d) => d.principalId === principalId)
      .flatMap((d) =>
        d.workspaces.filter((w) => w.workspaceId === workspaceId).flatMap((w) => w.targets),
      );
    const ephemeral = [...this.ephemeralInventories]
      .filter(([, entry]) => entry.principalId === principalId)
      .flatMap(([sourceId, entry]) =>
        (this.stagedEphemeral?.sourceId === sourceId
          ? this.stagedEphemeral.workspaces
          : entry.workspaces
        )
          .filter((w) => w.workspaceId === workspaceId)
          .flatMap((w) => w.targets),
      );
    return new Set([...durable, ...ephemeral]);
  }
  private pruneTargets(state: State, principalId: string): void {
    const records = this.ensureRecords(state, principalId);
    for (const record of records) {
      if (record.scope.kind !== "tabs") continue;
      const held = this.targets(state, principalId, record.scope.workspaceId);
      const order = record.order.filter((key) => held.has(key));
      if (!ordersEqual(order, record.order)) {
        record.order = order;
        record.revision++;
      }
    }
  }
  private async commit(next: State): Promise<void> {
    await this.write(this.input.filePath, next);
    const previous = this.state;
    this.state = next;
    for (const subscription of this.listeners) {
      const before = this.recordsInState(previous, subscription.principalId);
      const after = this.records(subscription.principalId);
      for (const record of after) {
        const old = before.find((r) => orderScopeKey(r.scope) === orderScopeKey(record.scope));
        if (old?.revision !== record.revision)
          subscription.listener({ scope: record.scope, record: structuredClone(record) });
      }
      for (const record of before)
        if (!after.some((r) => orderScopeKey(r.scope) === orderScopeKey(record.scope)))
          subscription.listener({ scope: record.scope, record: null });
    }
  }
  private serialize<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.queue.then(operation);
    this.queue = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }
}
