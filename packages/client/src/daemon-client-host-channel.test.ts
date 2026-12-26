import { afterEach, expect, test, vi } from "vitest";
import {
  DaemonClient,
  DaemonConnectionError,
  type DaemonTransport,
  type Logger,
} from "./daemon-client.js";

const logger: Logger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
  error: () => {},
};

const clients: DaemonClient[] = [];

afterEach(async () => {
  await Promise.all(clients.splice(0).map((client) => client.close()));
});

interface Socket {
  sent: Array<string | Uint8Array | ArrayBuffer>;
  triggerOpen: () => void;
  triggerMessage: (data: unknown) => void;
  transport: DaemonTransport;
}

function createSocket(fail: (type: string) => boolean): Socket {
  const sent: Array<string | Uint8Array | ArrayBuffer> = [];
  let onMessage: (data: unknown) => void = () => {};
  let onOpen: () => void = () => {};
  const transport: DaemonTransport = {
    send: (data) => {
      if (typeof data === "string") {
        const frame = JSON.parse(data) as { type?: string; message?: { type?: string } };
        const type = frame.type === "session" ? frame.message?.type : undefined;
        if (type && fail(type)) {
          throw Object.assign(new Error("Host channel closed"), { code: "host_offline" });
        }
      }
      sent.push(data);
    },
    close: () => {},
    onMessage: (handler) => {
      onMessage = (data) => handler(data, typeof data !== "string");
      return () => {};
    },
    onOpen: (handler) => {
      onOpen = handler;
      return () => {};
    },
    onClose: () => () => {},
    onError: () => () => {},
  };
  return {
    sent,
    transport,
    triggerOpen: () => {
      onOpen();
      sent.length = 0;
      onMessage(
        JSON.stringify({
          type: "session",
          message: {
            type: "status",
            payload: {
              status: "server_info",
              serverId: "srv_host_channel",
              hostname: null,
              version: null,
              features: { ownedSubscriptions: true },
            },
          },
        }),
      );
    },
    triggerMessage: (data) => onMessage(data),
  };
}

function session(message: unknown): string {
  return JSON.stringify({ type: "session", message });
}

function messageType(data: string | Uint8Array | ArrayBuffer | undefined): string | undefined {
  if (typeof data !== "string") return undefined;
  const frame = JSON.parse(data) as { message?: { type?: string } };
  return frame.message?.type;
}

function messageOf(data: string | Uint8Array | ArrayBuffer | undefined): {
  type?: string;
  requestId?: string;
  cwd?: string;
} {
  if (typeof data !== "string") return {};
  const frame = JSON.parse(data) as {
    message?: { type?: string; requestId?: string; cwd?: string };
  };
  return frame.message ?? {};
}

function answerTerminals(
  socket: Socket,
  request: { requestId?: string; cwd?: string },
  subscriptionId: string,
): void {
  socket.triggerMessage(
    session({
      type: "terminals_changed",
      payload: {
        requestId: request.requestId,
        subscriptionId,
        cwd: request.cwd,
        terminals: [],
      },
    }),
  );
}

function answerAgents(socket: Socket, requestId: string | undefined): void {
  socket.triggerMessage(
    session({
      type: "fetch_agents_response",
      payload: {
        requestId,
        entries: [],
        pageInfo: { nextCursor: null, prevCursor: null, hasMore: false },
      },
    }),
  );
}

function connectClient(fail: (type: string) => boolean): {
  client: DaemonClient;
  sockets: Socket[];
  reasons: string[];
} {
  const sockets: Socket[] = [];
  const client = new DaemonClient({
    url: "ws://test",
    clientId: "host-channel-drop",
    logger,
    livenessHeartbeat: false,
    reconnect: { enabled: true, baseDelayMs: 1, maxDelayMs: 1 },
    transportFactory: () => {
      const socket = createSocket(fail);
      sockets.push(socket);
      return socket.transport;
    },
  });
  clients.push(client);
  const reasons: string[] = [];
  client.subscribeConnectionStatus((state) => {
    if (state.status === "disconnected" && state.reason) reasons.push(state.reason);
  });
  return { client, sockets, reasons };
}

async function open(client: DaemonClient, sockets: Socket[]): Promise<Socket> {
  const connecting = client.connect();
  const socket = sockets[0];
  if (!socket) throw new Error("transport was not created");
  socket.triggerOpen();
  await connecting;
  return socket;
}

test("a dropped host channel restores the tab subscription and the command path", async () => {
  let dropSubscribe = true;
  const { client, sockets, reasons } = connectClient(
    (type) => dropSubscribe && type === "subscribe_terminals_request",
  );
  await open(client, sockets);

  const tab = client.observeTerminals({ cwd: "/tmp/project" });
  await vi.waitFor(() => expect(sockets.length).toBe(2));
  expect(reasons).toContain("Host channel closed");
  expect(reasons).not.toContain("Subscription request failed");
  expect(reasons).not.toContain("Subscription release failed");

  dropSubscribe = false;
  sockets[1]!.triggerOpen();
  await vi.waitFor(() =>
    expect(
      sockets[1]!.sent.some((frame) => messageType(frame) === "subscribe_terminals_request"),
    ).toBe(true),
  );
  const replayed = sockets[1]!.sent
    .map(messageOf)
    .find((message) => message.type === "subscribe_terminals_request");
  answerTerminals(sockets[1]!, replayed ?? {}, "server-terminals");
  await expect(tab.ready).resolves.toMatchObject({ subscriptionId: "server-terminals" });

  const command = client.fetchAgents({ scope: "active", requestId: "after-restore" });
  await vi.waitFor(() =>
    expect(sockets[1]!.sent.some((frame) => messageType(frame) === "fetch_agents_request")).toBe(
      true,
    ),
  );
  answerAgents(sockets[1]!, "after-restore");
  await expect(command).resolves.toMatchObject({ requestId: "after-restore" });
  expect(client.getConnectionState().status).toBe("connected");
});

test("a dropped host channel during release does not reject commands as a subscription failure", async () => {
  let dropRelease = false;
  const { client, sockets, reasons } = connectClient(
    (type) => dropRelease && type === "subscription.release.request",
  );
  const first = await open(client, sockets);

  const kept = client.observeTerminals({ cwd: "/tmp/kept" });
  await vi.waitFor(() =>
    expect(first.sent.some((frame) => messageType(frame) === "subscribe_terminals_request")).toBe(
      true,
    ),
  );
  answerTerminals(
    first,
    messageOf(first.sent.find((frame) => messageType(frame) === "subscribe_terminals_request")),
    "server-kept",
  );
  await kept.ready;

  const released = client.observeTerminals({ cwd: "/tmp/released" });
  await vi.waitFor(() =>
    expect(
      first.sent.filter((frame) => messageType(frame) === "subscribe_terminals_request"),
    ).toHaveLength(2),
  );
  const releaseFrame = first.sent.findLast(
    (frame) => messageType(frame) === "subscribe_terminals_request",
  );
  const releaseRequest = messageOf(releaseFrame);
  answerTerminals(sockets[0]!, releaseRequest, "server-released");
  await released.ready;

  const inflight = client.fetchAgents({ scope: "active", requestId: "inflight-send" });
  await vi.waitFor(() =>
    expect(first.sent.some((frame) => messageType(frame) === "fetch_agents_request")).toBe(true),
  );
  dropRelease = true;
  const releasing = released.release();

  await expect(inflight).rejects.toBeInstanceOf(DaemonConnectionError);
  await expect(inflight).rejects.toThrow("Host channel closed");
  await expect(releasing).resolves.toBeUndefined();
  expect(reasons).toContain("Host channel closed");
  expect(reasons).not.toContain("Subscription release failed");
  expect(reasons).not.toContain("Subscription request failed");

  await vi.waitFor(() => expect(sockets.length).toBe(2));
  dropRelease = false;
  sockets[1]!.triggerOpen();
  await vi.waitFor(() =>
    expect(sockets[1]!.sent.map(messageOf).some((message) => message.cwd === "/tmp/kept")).toBe(
      true,
    ),
  );
  expect(sockets[1]!.sent.map(messageOf).some((message) => message.cwd === "/tmp/released")).toBe(
    false,
  );
  const replayed = sockets[1]!.sent.map(messageOf).find((message) => message.cwd === "/tmp/kept");
  answerTerminals(sockets[1]!, replayed ?? {}, "server-kept-restored");

  const command = client.fetchAgents({ scope: "active", requestId: "after-release-restore" });
  await vi.waitFor(() =>
    expect(sockets[1]!.sent.some((frame) => messageType(frame) === "fetch_agents_request")).toBe(
      true,
    ),
  );
  answerAgents(sockets[1]!, "after-release-restore");
  await expect(command).resolves.toMatchObject({ requestId: "after-release-restore" });
  expect(client.getConnectionState().status).toBe("connected");
});

test("a subscribe request timeout rejects and releases without replaying", async () => {
  vi.useFakeTimers();
  try {
    const { client, sockets } = connectClient(() => false);
    const first = await open(client, sockets);

    const tab = client.observeTerminals({ cwd: "/tmp/timeout" });
    const rejected = expect(tab.ready).rejects.toMatchObject({
      name: "DaemonConnectionError",
      code: "DAEMON_REQUEST_TIMEOUT",
    });
    await Promise.resolve();
    expect(first.sent.some((frame) => messageType(frame) === "subscribe_terminals_request")).toBe(
      true,
    );

    await vi.advanceTimersByTimeAsync(60_000);
    await rejected;
    await vi.advanceTimersByTimeAsync(10);
    expect(sockets.length).toBe(2);

    sockets[1]!.triggerOpen();
    await vi.advanceTimersByTimeAsync(10);
    expect(
      sockets[1]!.sent.some((frame) => messageType(frame) === "subscribe_terminals_request"),
    ).toBe(false);
  } finally {
    vi.useRealTimers();
  }
});

test("a repeated dropped host channel during replay before any response stops looping and releases", async () => {
  let dropSubscribe = true;
  const { client, sockets, reasons } = connectClient(
    (type) => dropSubscribe && type === "subscribe_terminals_request",
  );
  await open(client, sockets);

  const tab = client.observeTerminals({ cwd: "/tmp/repeat-drop" });
  await vi.waitFor(() => expect(sockets.length).toBe(2));
  expect(reasons).toContain("Host channel closed");

  const rejected = expect(tab.ready).rejects.toThrow("Host channel closed");
  sockets[1]!.triggerOpen();
  await rejected;
  await vi.waitFor(() => expect(sockets.length).toBe(3));

  dropSubscribe = false;
  sockets[2]!.triggerOpen();
  await new Promise((resolve) => setTimeout(resolve, 10));
  expect(
    sockets[2]!.sent.map(messageOf).some((message) => message.cwd === "/tmp/repeat-drop"),
  ).toBe(false);

  const fresh = client.observeTerminals({ cwd: "/tmp/fresh-after-giveup" });
  await vi.waitFor(() =>
    expect(
      sockets[2]!.sent.map(messageOf).some((message) => message.cwd === "/tmp/fresh-after-giveup"),
    ).toBe(true),
  );
  const request = sockets[2]!.sent
    .map(messageOf)
    .find((message) => message.cwd === "/tmp/fresh-after-giveup");
  answerTerminals(sockets[2]!, request ?? {}, "server-fresh-after-giveup");
  await expect(fresh.ready).resolves.toMatchObject({ subscriptionId: "server-fresh-after-giveup" });
});
