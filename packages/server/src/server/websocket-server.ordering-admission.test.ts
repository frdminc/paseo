import { expect, test } from "vitest";
import { VirtualHostSocket } from "./connected-hosts/index.js";
import { helloIsRouted, sessionConnectionKey } from "./websocket-server.js";
import { deriveOrderingDeviceKey, isEphemeralOrderingDevice } from "./ordering/session.js";

const hello = {
  type: "hello" as const,
  clientId: "c",
  clientType: "cli" as const,
  protocolVersion: 1,
  routed: true,
  producer: { serverId: "origin", sourceId: "owner", deviceId: "app-1" },
};
const link = () =>
  new VirtualHostSocket(
    async () => {},
    () => {},
    () => 0,
    (data) => data,
  );
const direct = { send() {}, close() {}, readyState: 1 } as never;

test("only a socket the daemon-link endpoint created is routed, whatever its hello claims", () => {
  expect(helloIsRouted(direct, hello)).toBe(false);
  expect(helloIsRouted(link(), hello)).toBe(true);
  expect(helloIsRouted(link(), { ...hello, routed: false })).toBe(false);
});

test("direct and routed admission with equal hello metadata pick different ordering devices", () => {
  const input = (ws: never) => ({
    principalId: "owner",
    clientId: "c",
    routed: helloIsRouted(ws, hello),
    producer: helloIsRouted(ws, hello) ? hello.producer : undefined,
  });
  const routed = input(link() as never);
  const claimed = input(direct);
  expect(deriveOrderingDeviceKey(routed)).toMatch(/^route-device-/);
  expect(deriveOrderingDeviceKey(claimed)).toBe("c");
  expect(isEphemeralOrderingDevice(claimed)).toBe(false);
  // A claimed route with no device id on a direct socket is a durable direct device, not ephemeral.
  expect(
    isEphemeralOrderingDevice({
      ...claimed,
      routed: helloIsRouted(direct, { ...hello, producer: undefined }),
    }),
  ).toBe(false);
});

test("a direct hello can neither resume a routed session nor the reverse", () => {
  expect(sessionConnectionKey("owner", "c", false)).not.toBe(
    sessionConnectionKey("owner", "c", true),
  );
  expect(sessionConnectionKey("owner", "c")).toBe(sessionConnectionKey("owner", "c", false));
});
