import { createHash } from "node:crypto";
import type { SessionInboundMessage, SessionOutboundMessage } from "../messages.js";
import type { SessionDelivery } from "../session/owned-subscriptions/index.js";
import type { OrderingService } from "./index.js";

/**
 * The key ordering uses to lease durable device state. A direct client is its own `clientId`. A
 * routed hello carries a transient clientId (it names one route of one origin session), so a
 * restarting origin would otherwise mint a new durable device each time. When the origin supplies
 * the stable device id of the app behind the route, key by that, partitioned by the authenticated
 * principal and the origin's server and source, so one origin cannot name another's devices.
 */
export function deriveOrderingDeviceKey(input: OrderingDeviceKeyInput): string {
  const producer = input.producer;
  if (!input.routed || !producer?.deviceId) return input.clientId;
  return `route-device-${createHash("sha256")
    .update(
      JSON.stringify([input.principalId, producer.serverId, producer.sourceId, producer.deviceId]),
    )
    .digest("hex")}`;
}

/**
 * A routed hello with no stable device id (an older origin) has only a transient name, so its
 * inventory must not outlive its lease. Direct clients and stable routes keep durable rows.
 */
export function isEphemeralOrderingDevice(input: OrderingDeviceKeyInput): boolean {
  return input.routed && !input.producer?.deviceId;
}

export interface OrderingDeviceKeyInput {
  principalId: string;
  clientId: string;
  routed: boolean;
  producer?: { serverId: string; sourceId: string; deviceId?: string };
}

/** Opaque, stable name for the principal behind a connection; never the principal id itself. */
export function deriveOrderingIdentity(principalId: string): string {
  return createHash("sha256")
    .update(JSON.stringify(["ordering-identity", principalId]))
    .digest("hex");
}

export interface OrderingSessionInput {
  service: OrderingService;
  delivery: SessionDelivery;
  emit: (message: SessionOutboundMessage) => void;
  principalId: string;
  clientId: string;
  ephemeral?: boolean;
  supportsSidebar?: () => boolean;
}
export interface OrderingSessionDependency {
  service: OrderingService;
  principalId: string;
}
export interface CreateOrderingSessionInput extends Omit<
  OrderingSessionInput,
  "service" | "principalId"
> {
  ordering: OrderingSessionDependency | undefined;
}
export function createOrderingSession(input: CreateOrderingSessionInput): OrderingSession | null {
  if (!input.ordering) return null;
  return new OrderingSession({ ...input, ...input.ordering });
}
export class OrderingSession {
  private readonly leases = new WeakMap<object, ReturnType<OrderingService["lease"]>>();
  private readonly identity: string;
  constructor(private readonly input: OrderingSessionInput) {
    this.identity = deriveOrderingIdentity(input.principalId);
  }
  attach(source: object): void {
    if (this.leases.has(source)) return;
    this.leases.set(
      source,
      this.input.service.lease({
        principalId: this.input.principalId,
        clientId: this.input.clientId,
        ...(this.input.ephemeral ? { ephemeral: true } : {}),
      }),
    );
  }
  detach(source: object): void {
    const lease = this.leases.get(source);
    if (!lease) return;
    this.leases.delete(source);
    this.input.service.releaseSource(lease);
  }
  private lease() {
    const source = this.input.delivery.currentSource;
    if (!source) throw new Error("Ordering has no requesting source");
    this.attach(source);
    return this.leases.get(source)!;
  }
  dispatch(message: SessionInboundMessage): Promise<void> | undefined {
    switch (message.type) {
      case "ui.order.list.request":
        return this.list(message);
      case "ui.order.targets.set.request":
        return this.mutate(message, async () => {
          const result = await this.input.service.setTargets({ ...message, device: this.lease() });
          this.input.emit({
            type: "ui.order.targets.set.response",
            payload: { requestId: message.requestId, ...result },
          });
        });
      case "ui.order.devices.forget.request":
        return this.mutate(message, async () => {
          if (
            message.clientId !== undefined &&
            (message.clientId.length === 0 || message.clientId.length > 4096)
          ) {
            throw new Error("Invalid device clientId");
          }
          await this.input.service.forgetDevice({
            principalId: this.input.principalId,
            clientId: message.clientId ?? this.input.clientId,
          });
          this.input.emit({
            type: "ui.order.devices.forget.response",
            payload: { requestId: message.requestId },
          });
        });
      case "ui.order.set.request":
        return this.set(message);
      default:
        return undefined;
    }
  }

  private async mutate(
    request: SessionInboundMessage & { requestId: string },
    action: () => Promise<void>,
  ): Promise<void> {
    try {
      await action();
    } catch (error) {
      this.input.emit({
        type: "rpc_error",
        payload: {
          requestId: request.requestId,
          requestType: request.type,
          code: "order_update_failed",
          error: error instanceof Error ? error.message : "Order update failed",
        },
      });
    }
  }

  private async list(
    request: Extract<SessionInboundMessage, { type: "ui.order.list.request" }>,
  ): Promise<void> {
    // COMPAT(sharedOrderingSidebar): added after v0.18.2, remove gate after 2027-06-01 once client floor supports sidebar order scopes.
    const includeSidebar = this.input.supportsSidebar ? this.input.supportsSidebar() : true;
    const filterRecords = (records: ReturnType<OrderingService["list"]>) =>
      includeSidebar ? records : records.filter((record) => record.scope.kind !== "sidebar");
    if (!request.subscribe) {
      this.input.emit({
        type: "ui.order.list.response",
        payload: {
          requestId: request.requestId,
          records: filterRecords(this.input.service.list(this.input.principalId)),
          identity: this.identity,
          deviceRevision: this.input.service.deviceRevision(this.lease()),
        },
      });
      return;
    }
    let unsubscribe: (() => void) | undefined;
    const owner = this.input.delivery.begin("ui-order", request.subscribe.subscriptionId, () =>
      unsubscribe?.(),
    );
    const subscription = this.input.service.subscribe({
      principalId: this.input.principalId,
      listener: (change) => {
        if (!includeSidebar && change.scope.kind === "sidebar") return;
        owner.emit({ type: "ui.order.update", payload: change });
      },
    });
    unsubscribe = subscription.unsubscribe;
    this.input.emit({
      type: "ui.order.list.response",
      payload: {
        requestId: request.requestId,
        subscriptionId: owner.responseId,
        records: filterRecords(subscription.records),
        identity: this.identity,
        deviceRevision: this.input.service.deviceRevision(this.lease()),
      },
    });
  }

  private async set(
    request: Extract<SessionInboundMessage, { type: "ui.order.set.request" }>,
  ): Promise<void> {
    try {
      const result = await this.input.service.set({
        ...request,
        principalId: this.input.principalId,
        device: this.lease(),
      });
      this.input.emit({
        type: "ui.order.set.response",
        payload: { requestId: request.requestId, ...result },
      });
    } catch (error) {
      this.input.emit({
        type: "rpc_error",
        payload: {
          requestId: request.requestId,
          requestType: request.type,
          code: "order_update_failed",
          error: error instanceof Error ? error.message : "Order update failed",
        },
      });
    }
  }
}
