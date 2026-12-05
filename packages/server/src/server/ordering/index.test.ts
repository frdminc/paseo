import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test, vi } from "vitest";
import { z } from "zod";
import { InactiveOrderScopeError, OrderDeviceForgottenError, OrderingService } from "./index.js";
import { createOrderingRuntime } from "./runtime.js";
import { deriveOrderingDeviceKey, deriveOrderingIdentity } from "./session.js";

const homes: string[] = [];
afterEach(async () => {
  for (const home of homes.splice(0)) await rm(home, { recursive: true, force: true });
});
async function service(write?: (path: string, value: unknown) => Promise<void>) {
  const home = await mkdtemp(join(tmpdir(), "paseo-order-"));
  homes.push(home);
  const ordering = new OrderingService({
    filePath: join(home, "order.json"),
    validate: async () => {},
    write,
  });
  await ordering.initialize();
  return { ordering, home };
}
const workspaceScope = { kind: "workspaces", projectId: "p" } as const;
test("persists a reorder and rejects a stale second client without publishing it", async () => {
  const { ordering, home } = await service();
  const updates: unknown[] = [];
  const subscription = ordering.subscribe({
    principalId: "owner",
    listener: (change) => updates.push(change),
  });
  expect(subscription.records).toEqual([]);
  expect(
    await ordering.set({
      principalId: "owner",
      scope: workspaceScope,
      expectedRevision: 0,
      order: ["b", "a"],
    }),
  ).toEqual({
    accepted: true,
    record: { scope: workspaceScope, revision: 1, order: ["b", "a"] },
  });
  expect(
    await ordering.set({
      principalId: "owner",
      scope: workspaceScope,
      expectedRevision: 0,
      order: ["a", "b"],
    }),
  ).toEqual({
    accepted: false,
    record: { scope: workspaceScope, revision: 1, order: ["b", "a"] },
  });
  expect(updates).toHaveLength(1);
  const restarted = new OrderingService({
    filePath: join(home, "order.json"),
    validate: async () => {},
  });
  await restarted.initialize();
  expect(restarted.list("owner")).toEqual([
    { scope: workspaceScope, revision: 1, order: ["b", "a"] },
  ]);
  subscription.unsubscribe();
  await ordering.set({
    principalId: "owner",
    scope: workspaceScope,
    expectedRevision: 1,
    order: ["a", "b"],
  });
  expect(updates).toHaveLength(1);
});
test("serializes concurrent writes and keeps independent scopes independent", async () => {
  const { ordering } = await service();
  await ordering.setTargets({
    device: ordering.lease({ principalId: "owner", clientId: "test" }),
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["agent_a"] }],
  });
  const results = await Promise.all([
    ordering.set({
      principalId: "owner",
      scope: workspaceScope,
      expectedRevision: 0,
      order: ["a"],
    }),
    ordering.set({
      principalId: "owner",
      scope: workspaceScope,
      expectedRevision: 0,
      order: ["b"],
    }),
    ordering.set({
      principalId: "owner",
      scope: { kind: "tabs", workspaceId: "w" },
      expectedRevision: 0,
      order: ["agent_a"],
    }),
  ]);
  expect(results.map((result) => result.accepted)).toEqual([true, false, true]);
});
test("failed persistence changes neither authority nor subscriber state", async () => {
  const { ordering } = await service(async () => {
    throw new Error("disk full");
  });
  const updates: unknown[] = [];
  ordering.subscribe({ principalId: "owner", listener: (change) => updates.push(change) });
  await expect(
    ordering.set({
      principalId: "owner",
      scope: workspaceScope,
      expectedRevision: 0,
      order: ["a"],
    }),
  ).rejects.toThrow("disk full");
  expect(ordering.list("owner")).toEqual([]);
  expect(updates).toEqual([]);
});
test("prunes archived resources and removes their tab records", async () => {
  const { ordering } = await service();
  await ordering.set({
    principalId: "owner",
    scope: workspaceScope,
    expectedRevision: 0,
    order: ["b", "a", "c"],
  });
  await ordering.setTargets({
    device: ordering.lease({ principalId: "owner", clientId: "test" }),
    expectedRevision: 0,
    workspaces: [{ workspaceId: "b", targets: ["agent_a"] }],
  });
  await ordering.set({
    principalId: "owner",
    scope: { kind: "tabs", workspaceId: "b" },
    expectedRevision: 0,
    order: ["agent_a"],
  });
  await ordering.prune({
    load: async () => ({
      projectIds: new Set(["p"]),
      workspaceIds: new Set(["a", "c"]),
      pinnedWorkspaceIds: new Set(),
    }),
  });
  expect(ordering.list("owner")).toEqual([
    { scope: workspaceScope, revision: 2, order: ["a", "c"] },
  ]);
});

test("queued prune loads current pins after preceding writes and prunes them in one revision", async () => {
  const { ordering } = await service();
  const scope = { kind: "pinned" } as const;
  await ordering.set({ principalId: "owner", scope, expectedRevision: 0, order: ["a", "b", "c"] });
  let pinned = new Set(["a"]);
  const write = ordering.set({
    principalId: "owner",
    scope,
    expectedRevision: 1,
    order: ["b", "a", "c"],
  });
  const prune = ordering.prune({
    load: async () => ({
      projectIds: new Set(["p"]),
      workspaceIds: new Set(["a", "b", "c"]),
      pinnedWorkspaceIds: pinned,
    }),
  });
  pinned = new Set(["a", "b"]);
  await write;
  await prune;
  expect(ordering.list("owner")).toEqual([{ scope, revision: 3, order: ["b", "a"] }]);
});
test("offline inventories survive reload; last holder removal and forget fence stale sources", async () => {
  const { ordering, home } = await service();
  const a = ordering.lease({ principalId: "owner", clientId: "a" });
  const b = ordering.lease({ principalId: "owner", clientId: "b" });
  const scope = { kind: "tabs", workspaceId: "w" } as const;
  const workspaces = [{ workspaceId: "w", targets: ["file_readme", "browser_1"] }];
  await ordering.setTargets({ device: a, expectedRevision: 0, workspaces });
  await ordering.setTargets({ device: b, expectedRevision: 0, workspaces });
  await ordering.set({
    principalId: "owner",
    device: a,
    scope,
    expectedRevision: 0,
    order: ["browser_1", "file_readme"],
  });
  await ordering.setTargets({ device: a, expectedRevision: 1, workspaces: [] });
  const reloaded = new OrderingService({
    filePath: join(home, "order.json"),
    validate: async () => {},
  });
  await reloaded.initialize();
  expect(reloaded.list("owner")).toEqual([
    { scope, revision: 1, order: ["browser_1", "file_readme"] },
  ]);
  await reloaded.forgetDevice({ principalId: "other", clientId: "b" });
  expect(reloaded.list("owner")[0]!.order).toEqual(["browser_1", "file_readme"]);
  await reloaded.forgetDevice(b);
  expect(reloaded.list("owner")).toEqual([{ scope, revision: 2, order: [] }]);
  await expect(reloaded.setTargets({ device: b, expectedRevision: 1, workspaces })).rejects.toThrow(
    "forgotten",
  );
  await expect(
    reloaded.set({
      principalId: "owner",
      device: b,
      scope,
      expectedRevision: 2,
      order: ["file_readme"],
    }),
  ).rejects.toThrow("forgotten");
  await reloaded.setTargets({ device: reloaded.lease(b), expectedRevision: 2, workspaces });
  expect(reloaded.deviceRevision(b)).toBe(3);
});
test("closing the last targets cannot be undone by a stale ordering write", async () => {
  const { ordering } = await service();
  const device = ordering.lease({ principalId: "owner", clientId: "a" });
  const scope = { kind: "tabs", workspaceId: "w" } as const;
  await ordering.setTargets({
    device,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["file_x"] }],
  });
  await ordering.set({
    principalId: "owner",
    device,
    scope,
    expectedRevision: 0,
    order: ["file_x"],
  });
  await ordering.setTargets({ device, expectedRevision: 1, workspaces: [] });
  const stale = await ordering.set({
    principalId: "owner",
    device,
    scope,
    expectedRevision: 1,
    order: ["file_x"],
  });
  expect(stale).toEqual({ accepted: false, record: { scope, revision: 2, order: [] } });
  const replay = await ordering.set({
    principalId: "owner",
    device,
    scope,
    expectedRevision: 2,
    order: ["file_x"],
  });
  expect(replay.record.order).toEqual([]);
});

test("shared clientId sources preserve open targets across CAS retries until detached", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    const { ordering } = await service();
    const page1 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const page2 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const scope = { kind: "tabs", workspaceId: "w" } as const;
    await ordering.setTargets({
      device: page1,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_open", "agent_a"] }],
    });
    await ordering.set({
      principalId: "owner",
      device: page1,
      scope,
      expectedRevision: 0,
      order: ["file_open", "agent_a"],
    });
    expect(
      await ordering.setTargets({
        device: page2,
        expectedRevision: 0,
        workspaces: [{ workspaceId: "w", targets: ["agent_a"] }],
      }),
    ).toEqual({ accepted: false, revision: 1 });
    expect(
      await ordering.setTargets({
        device: page2,
        expectedRevision: 1,
        workspaces: [{ workspaceId: "w", targets: ["agent_a", "browser_2"] }],
      }),
    ).toEqual({ accepted: true, revision: 2 });
    expect(ordering.list("owner")).toEqual([
      { scope, revision: 1, order: ["file_open", "agent_a"] },
    ]);
    ordering.releaseSource(page1);
    await vi.advanceTimersByTimeAsync(30_000);
    await ordering.flush();
    await ordering.setTargets({
      device: page2,
      expectedRevision: 2,
      workspaces: [{ workspaceId: "w", targets: ["agent_a"] }],
    });
    expect(ordering.list("owner")).toEqual([{ scope, revision: 2, order: ["agent_a"] }]);
  } finally {
    vi.useRealTimers();
  }
});

test("releaseSource preserves disconnected targets through reconnect grace, prunes expired siblings, and retains last-source offline state", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    const { ordering, home } = await service();
    const page1 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const page2 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const scope = { kind: "tabs", workspaceId: "w" } as const;
    await ordering.setTargets({
      device: page1,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_only_1", "agent_shared"] }],
    });
    await ordering.set({
      principalId: "owner",
      device: page1,
      scope,
      expectedRevision: 0,
      order: ["file_only_1", "agent_shared"],
    });
    await ordering.setTargets({
      device: page2,
      expectedRevision: 1,
      workspaces: [{ workspaceId: "w", targets: ["agent_shared"] }],
    });

    ordering.releaseSource(page1);
    await vi.advanceTimersByTimeAsync(29_999);
    await ordering.flush();
    expect(ordering.list("owner")).toEqual([
      { scope, revision: 1, order: ["file_only_1", "agent_shared"] },
    ]);

    await vi.advanceTimersByTimeAsync(1);
    await ordering.flush();
    expect(ordering.list("owner")).toEqual([{ scope, revision: 2, order: ["agent_shared"] }]);

    const reloaded = new OrderingService({
      filePath: join(home, "order.json"),
      validate: async () => {},
    });
    await reloaded.initialize();
    expect(reloaded.list("owner")).toEqual([{ scope, revision: 2, order: ["agent_shared"] }]);

    // Detaching the last remaining live source retains its persisted inventory offline.
    ordering.releaseSource(page2);
    await vi.advanceTimersByTimeAsync(30_000);
    await ordering.flush();
    expect(ordering.list("owner")).toEqual([{ scope, revision: 2, order: ["agent_shared"] }]);
  } finally {
    vi.useRealTimers();
  }
});

test("brief socket drop preserves exclusive tab positions across sibling publishes and reconnect, and joint disconnect stays offline", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    const { ordering } = await service();
    const page1 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const page2 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const scope = { kind: "tabs", workspaceId: "w" } as const;
    await ordering.setTargets({
      device: page1,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_only_1", "agent_shared"] }],
    });
    await ordering.set({
      principalId: "owner",
      device: page1,
      scope,
      expectedRevision: 0,
      order: ["file_only_1", "agent_shared"],
    });
    await ordering.setTargets({
      device: page2,
      expectedRevision: 1,
      workspaces: [{ workspaceId: "w", targets: ["agent_shared"] }],
    });

    ordering.releaseSource(page1);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(
      await ordering.setTargets({
        device: page2,
        expectedRevision: 2,
        workspaces: [{ workspaceId: "w", targets: ["agent_shared", "browser_2"] }],
      }),
    ).toEqual({ accepted: true, revision: 3 });
    expect(ordering.list("owner")).toEqual([
      { scope, revision: 1, order: ["file_only_1", "agent_shared"] },
    ]);

    const page1Reconnected = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    expect(
      await ordering.setTargets({
        device: page1Reconnected,
        expectedRevision: 3,
        workspaces: [{ workspaceId: "w", targets: ["file_only_1", "agent_shared"] }],
      }),
    ).toEqual({ accepted: true, revision: 4 });

    await vi.advanceTimersByTimeAsync(25_000);
    await ordering.flush();
    expect(ordering.list("owner")).toEqual([
      { scope, revision: 1, order: ["file_only_1", "agent_shared"] },
    ]);

    // If all sibling sources disconnect inside one grace window (even if an unpublished source
    // leases before the timers expire), offline inventory stays intact.
    ordering.releaseSource(page1Reconnected);
    await vi.advanceTimersByTimeAsync(1_000);
    ordering.releaseSource(page2);
    const page3Unpublished = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    await vi.advanceTimersByTimeAsync(29_000);
    await ordering.flush();
    expect(ordering.list("owner")).toEqual([
      { scope, revision: 1, order: ["file_only_1", "agent_shared"] },
    ]);
    await vi.advanceTimersByTimeAsync(1_000);
    await ordering.flush();
    expect(ordering.list("owner")).toEqual([
      { scope, revision: 1, order: ["file_only_1", "agent_shared"] },
    ]);
    ordering.releaseSource(page3Unpublished);
  } finally {
    vi.useRealTimers();
  }
});

test("prepareForShutdown cancels pending detach grace timers and preserves the offline union across late pre-close writes", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    let writeCount = 0;
    const home = await mkdtemp(join(tmpdir(), "paseo-order-shutdown-"));
    homes.push(home);
    const { writeJsonFileAtomic } = await import("../atomic-file.js");
    const filePath = join(home, "order.json");
    const ordering = new OrderingService({
      filePath,
      validate: async () => {},
      write: async (path, value) => {
        writeCount++;
        await writeJsonFileAtomic(path, value);
      },
    });
    await ordering.initialize();
    const page1 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const page2 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const page3 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const scope = { kind: "tabs", workspaceId: "w" } as const;
    await ordering.setTargets({
      device: page1,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_only_1", "agent_shared"] }],
    });
    await ordering.setTargets({
      device: page3,
      expectedRevision: 1,
      workspaces: [{ workspaceId: "w", targets: ["file_only_3", "agent_shared"] }],
    });
    await ordering.set({
      principalId: "owner",
      device: page1,
      scope,
      expectedRevision: 0,
      order: ["file_only_1", "file_only_3", "agent_shared"],
    });
    await ordering.setTargets({
      device: page2,
      expectedRevision: 2,
      workspaces: [{ workspaceId: "w", targets: ["agent_shared"] }],
    });

    const writesBeforeShutdown = writeCount;
    ordering.releaseSource(page1);
    await vi.advanceTimersByTimeAsync(1000);
    ordering.prepareForShutdown();
    ordering.releaseSource(page3);
    await vi.advanceTimersByTimeAsync(30_000);
    await ordering.flush();
    expect(writeCount).toBe(writesBeforeShutdown);
    expect(ordering.list("owner")).toEqual([
      { scope, revision: 1, order: ["file_only_1", "file_only_3", "agent_shared"] },
    ]);

    expect(
      await ordering.setTargets({
        device: page2,
        expectedRevision: 3,
        workspaces: [{ workspaceId: "w", targets: ["agent_shared", "browser_late"] }],
      }),
    ).toEqual({ accepted: true, revision: 4 });
    ordering.releaseSource(page2);
    await ordering.flush();
    expect(ordering.list("owner")).toEqual([
      { scope, revision: 1, order: ["file_only_1", "file_only_3", "agent_shared"] },
    ]);

    const reloaded = new OrderingService({ filePath, validate: async () => {} });
    await reloaded.initialize();
    expect(reloaded.list("owner")).toEqual([
      { scope, revision: 1, order: ["file_only_1", "file_only_3", "agent_shared"] },
    ]);
  } finally {
    vi.useRealTimers();
  }
});

test("releaseSource during an in-flight setTargets commit does not resurrect the detached source", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    let blockWrite = false;
    let notifyWriteStarted: () => void = () => {};
    let releaseWrite: () => void = () => {};
    const { ordering } = await service(async () => {
      if (!blockWrite) return;
      blockWrite = false;
      notifyWriteStarted();
      await new Promise<void>((resolve) => {
        releaseWrite = resolve;
      });
    });
    const page1 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const page2 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const scope = { kind: "tabs", workspaceId: "w" } as const;
    await ordering.setTargets({
      device: page1,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_closed", "agent_a"] }],
    });
    await ordering.set({
      principalId: "owner",
      device: page1,
      scope,
      expectedRevision: 0,
      order: ["file_closed", "agent_a"],
    });
    await ordering.setTargets({
      device: page2,
      expectedRevision: 1,
      workspaces: [{ workspaceId: "w", targets: ["agent_a"] }],
    });
    const writeStarted = new Promise<void>((resolve) => {
      notifyWriteStarted = resolve;
    });
    blockWrite = true;
    const inflight = ordering.setTargets({
      device: page1,
      expectedRevision: 2,
      workspaces: [{ workspaceId: "w", targets: ["file_closed", "agent_a", "file_temp"] }],
    });
    await writeStarted;
    ordering.releaseSource(page1);
    releaseWrite();
    expect(await inflight).toEqual({ accepted: true, revision: 3 });
    blockWrite = false;
    await ordering.set({
      principalId: "owner",
      device: page2,
      scope,
      expectedRevision: 1,
      order: ["file_temp", "file_closed", "agent_a"],
    });
    await vi.advanceTimersByTimeAsync(5_000);
    expect(
      await ordering.setTargets({
        device: page2,
        expectedRevision: 3,
        workspaces: [{ workspaceId: "w", targets: ["agent_a", "browser_2"] }],
      }),
    ).toEqual({ accepted: true, revision: 4 });
    expect(ordering.list("owner")).toEqual([
      { scope, revision: 2, order: ["file_temp", "file_closed", "agent_a"] },
    ]);

    await vi.advanceTimersByTimeAsync(25_000);
    await ordering.flush();
    expect(ordering.list("owner")).toEqual([{ scope, revision: 3, order: ["agent_a"] }]);
  } finally {
    vi.useRealTimers();
  }
});

test("releaseSource while first in-flight setTargets validates preserves initial targets across reconnect grace", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    let blockValidate = false;
    let notifyValidateStarted: () => void = () => {};
    let releaseValidate: () => void = () => {};
    const home = await mkdtemp(join(tmpdir(), "paseo-order-first-inflight-"));
    homes.push(home);
    const ordering = new OrderingService({
      filePath: join(home, "order.json"),
      validate: async () => {
        if (!blockValidate) return;
        blockValidate = false;
        notifyValidateStarted();
        await new Promise<void>((resolve) => {
          releaseValidate = resolve;
        });
      },
    });
    await ordering.initialize();
    const page2 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    await ordering.setTargets({
      device: page2,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["agent_a"] }],
    });

    const page1 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const scope = { kind: "tabs", workspaceId: "w" } as const;
    const validateStarted = new Promise<void>((resolve) => {
      notifyValidateStarted = resolve;
    });
    blockValidate = true;
    const inflight = ordering.setTargets({
      device: page1,
      expectedRevision: 1,
      workspaces: [{ workspaceId: "w", targets: ["file_first", "agent_a"] }],
    });
    await validateStarted;
    ordering.releaseSource(page1);
    releaseValidate();
    expect(await inflight).toEqual({ accepted: true, revision: 2 });

    await ordering.set({
      principalId: "owner",
      device: page2,
      scope,
      expectedRevision: 0,
      order: ["file_first", "agent_a"],
    });
    await vi.advanceTimersByTimeAsync(5_000);
    expect(
      await ordering.setTargets({
        device: page2,
        expectedRevision: 2,
        workspaces: [{ workspaceId: "w", targets: ["agent_a", "browser_2"] }],
      }),
    ).toEqual({ accepted: true, revision: 3 });
    expect(ordering.list("owner")).toEqual([
      { scope, revision: 1, order: ["file_first", "agent_a"] },
    ]);

    await vi.advanceTimersByTimeAsync(25_000);
    await ordering.flush();
    expect(ordering.list("owner")).toEqual([{ scope, revision: 2, order: ["agent_a"] }]);
  } finally {
    vi.useRealTimers();
  }
});

test("releaseSource of a sibling source during another source's in-flight setTargets commit is not overwritten", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    let blockWrite = false;
    let notifyWriteStarted: () => void = () => {};
    let releaseWrite: () => void = () => {};
    const { ordering } = await service(async () => {
      if (!blockWrite) return;
      blockWrite = false;
      notifyWriteStarted();
      await new Promise<void>((resolve) => {
        releaseWrite = resolve;
      });
    });
    const page1 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const page2 = ordering.lease({ principalId: "owner", clientId: "shared-profile" });
    const scope = { kind: "tabs", workspaceId: "w" } as const;
    await ordering.setTargets({
      device: page1,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_open", "agent_a"] }],
    });
    await ordering.set({
      principalId: "owner",
      device: page1,
      scope,
      expectedRevision: 0,
      order: ["file_open", "agent_a"],
    });
    const writeStarted = new Promise<void>((resolve) => {
      notifyWriteStarted = resolve;
    });
    blockWrite = true;
    const inflight = ordering.setTargets({
      device: page2,
      expectedRevision: 1,
      workspaces: [{ workspaceId: "w", targets: ["agent_a", "browser_2"] }],
    });
    await writeStarted;
    ordering.releaseSource(page1);
    releaseWrite();
    expect(await inflight).toEqual({ accepted: true, revision: 2 });
    await vi.advanceTimersByTimeAsync(30_000);
    await ordering.flush();
    // After the grace period expires without reconnect, the queued recompute prunes page1's exclusive target.
    expect(ordering.list("owner")).toEqual([{ scope, revision: 2, order: ["agent_a"] }]);
    await ordering.setTargets({
      device: page2,
      expectedRevision: 2,
      workspaces: [{ workspaceId: "w", targets: ["agent_a"] }],
    });
    expect(ordering.list("owner")).toEqual([{ scope, revision: 2, order: ["agent_a"] }]);
  } finally {
    vi.useRealTimers();
  }
});

test("setTargets skips archived or unknown workspaces and dedupes repeated workspaceIds", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-order-"));
  homes.push(home);
  const ordering = new OrderingService({
    filePath: join(home, "order.json"),
    validate: async ({ scope }) => {
      if (scope.kind === "tabs" && scope.workspaceId === "archived") {
        throw new InactiveOrderScopeError("Workspace is not active");
      }
    },
  });
  await ordering.initialize();
  const device = ordering.lease({ principalId: "owner", clientId: "desktop" });
  await expect(
    ordering.setTargets({
      device,
      expectedRevision: 0,
      workspaces: [
        { workspaceId: "archived", targets: ["file_old"] },
        { workspaceId: "active", targets: ["file_a"] },
        { workspaceId: "active", targets: ["file_a", "browser_1"] },
      ],
    }),
  ).resolves.toEqual({ accepted: true, revision: 1 });
  expect(
    await ordering.set({
      principalId: "owner",
      device,
      scope: { kind: "tabs", workspaceId: "active" },
      expectedRevision: 0,
      order: ["browser_1", "file_a"],
    }),
  ).toEqual({
    accepted: true,
    record: {
      scope: { kind: "tabs", workspaceId: "active" },
      revision: 1,
      order: ["browser_1", "file_a"],
    },
  });
});

test("initialize moves corrupt ordering files aside and starts empty", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-order-corrupt-"));
  homes.push(home);
  const filePath = join(home, "ui-order.json");
  await writeFile(filePath, "{not valid json", "utf8");
  const error = vi.fn();
  const ordering = new OrderingService({
    filePath,
    validate: async () => {},
    logger: { error },
  });
  await ordering.initialize();
  expect(ordering.list("owner")).toEqual([]);
  expect(error).toHaveBeenCalledTimes(1);
  const files = await readdir(home);
  expect(files.some((name) => name.startsWith("ui-order.json.corrupt-"))).toBe(true);
});

test("initialize preserves corrupt ordering files when quarantine rename fails and handles ENOENT", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-order-corrupt-fail-"));
  homes.push(home);
  const filePath = join(home, "ui-order.json");
  await writeFile(filePath, "{not valid json", "utf8");
  const error = vi.fn();
  const failing = new OrderingService({
    filePath,
    validate: async () => {},
    rename: async () => {
      throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
    },
    logger: { error },
  });
  await expect(failing.initialize()).rejects.toThrow("EACCES");
  expect(error).toHaveBeenCalledTimes(1);
  expect(error.mock.calls[0]![1]).toBe("Failed to quarantine corrupt ordering state file");
  expect(await readFile(filePath, "utf8")).toBe("{not valid json");

  const missingError = vi.fn();
  const vanishing = new OrderingService({
    filePath,
    validate: async () => {},
    rename: async () => {
      throw Object.assign(new Error("ENOENT: no such file"), { code: "ENOENT" });
    },
    logger: { error: missingError },
  });
  await expect(vanishing.initialize()).resolves.toBeUndefined();
  expect(vanishing.list("owner")).toEqual([]);
  expect(missingError).toHaveBeenCalledTimes(1);
  expect(missingError.mock.calls[0]![1]).toBe(
    "Corrupt ordering state file moved aside; starting empty",
  );
});

test("setTargets enforces 4096 limits on single and merged inventories without breaking large legacy loads", async () => {
  const { ordering, home } = await service();
  const filePath = join(home, "order.json");
  const source1 = ordering.lease({ principalId: "owner", clientId: "shared" });
  const source2 = ordering.lease({ principalId: "owner", clientId: "shared" });
  await ordering.setTargets({
    device: source1,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["agent_keep"] }],
  });
  await ordering.set({
    principalId: "owner",
    device: source1,
    scope: { kind: "tabs", workspaceId: "w" },
    expectedRevision: 0,
    order: ["agent_keep"],
  });

  await expect(
    ordering.setTargets({
      device: source1,
      expectedRevision: 1,
      workspaces: Array.from({ length: 4097 }, (_, i) => ({
        workspaceId: `w-${i}`,
        targets: [],
      })),
    }),
  ).rejects.toThrow("maximum size");
  await expect(
    ordering.setTargets({
      device: source1,
      expectedRevision: 1,
      workspaces: [{ workspaceId: "w", targets: Array.from({ length: 4097 }, (_, i) => `t-${i}`) }],
    }),
  ).rejects.toThrow("maximum size");

  const batch1 = Array.from({ length: 3000 }, (_, i) => `t1-${i}`);
  const batch2 = Array.from({ length: 3000 }, (_, i) => `t2-${i}`);
  await expect(
    ordering.setTargets({
      device: source1,
      expectedRevision: 1,
      workspaces: [{ workspaceId: "w", targets: batch1 }],
    }),
  ).resolves.toEqual({ accepted: true, revision: 2 });
  await expect(
    ordering.setTargets({
      device: source2,
      expectedRevision: 2,
      workspaces: [{ workspaceId: "w", targets: batch2 }],
    }),
  ).rejects.toThrow("maximum size");
  expect(ordering.deviceRevision({ principalId: "owner", clientId: "shared" })).toBe(2);

  // Legacy/oversized persisted device targets must still load cleanly without quarantining records.
  await writeFile(
    filePath,
    JSON.stringify({
      principals: [
        {
          principalId: "owner",
          records: [{ scope: workspaceScope, revision: 3, order: ["b", "a"] }],
        },
      ],
      devices: [
        {
          principalId: "owner",
          clientId: "shared",
          epoch: 0,
          revision: 4,
          workspaces: [
            {
              workspaceId: "w",
              targets: Array.from({ length: 5000 }, (_, i) => `legacy-${i}`),
            },
          ],
        },
      ],
    }),
    "utf8",
  );
  const reloaded = new OrderingService({ filePath, validate: async () => {} });
  await reloaded.initialize();
  expect(reloaded.list("owner")).toEqual([
    { scope: workspaceScope, revision: 3, order: ["b", "a"] },
  ]);
});

test("forgetDevice ignores unregistered clients, evicts per principal, and fences stale epoch-0 leases after reload", async () => {
  const { ordering, home } = await service();
  const filePath = join(home, "order.json");
  await expect(ordering.forgetDevice({ principalId: "owner", clientId: "" })).rejects.toThrow(
    "Invalid device clientId",
  );
  await ordering.forgetDevice({ principalId: "owner", clientId: "never-seen" });
  expect(
    await readFile(filePath, "utf8").then(
      () => true,
      () => false,
    ),
  ).toBe(false);

  const bystander = ordering.lease({
    principalId: "owner",
    clientId: "bystander-unregistered",
  });
  const reverseBefore = ordering.lease({
    principalId: "owner",
    clientId: "bystander-reverse",
  });
  const staleLease = ordering.lease({ principalId: "owner", clientId: "client-0" });
  await ordering.setTargets({
    device: staleLease,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
  });
  await ordering.forgetDevice({ principalId: "owner", clientId: "client-0" });

  for (let i = 1; i <= 40; i++) {
    const lease = ordering.lease({ principalId: "owner", clientId: `client-${i}` });
    await ordering.setTargets({
      device: lease,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
    });
    await ordering.forgetDevice({ principalId: "owner", clientId: `client-${i}` });
  }
  for (let i = 0; i < 40; i++) {
    const lease = ordering.lease({ principalId: "other", clientId: `other-${i}` });
    await ordering.setTargets({
      device: lease,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
    });
    await ordering.forgetDevice({ principalId: "other", clientId: `other-${i}` });
  }

  // Two live unforgotten sibling leases spanning a floor rise both succeed in either publish order.
  const bystander2 = ordering.lease({
    principalId: "owner",
    clientId: "bystander-unregistered",
  });
  expect(bystander.epoch).toBe(0);
  expect(bystander2.epoch).toBeGreaterThanOrEqual(1);
  await expect(
    ordering.setTargets({
      device: bystander,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
    }),
  ).resolves.toEqual({ accepted: true, revision: 1 });
  await expect(
    ordering.setTargets({
      device: bystander2,
      expectedRevision: 1,
      workspaces: [{ workspaceId: "w", targets: ["file_a", "file_b"] }],
    }),
  ).resolves.toEqual({ accepted: true, revision: 2 });
  await expect(
    ordering.set({
      principalId: "owner",
      device: bystander,
      scope: { kind: "tabs", workspaceId: "w" },
      expectedRevision: 0,
      order: ["file_b", "file_a"],
    }),
  ).resolves.toEqual({
    accepted: true,
    record: {
      scope: { kind: "tabs", workspaceId: "w" },
      revision: 1,
      order: ["file_b", "file_a"],
    },
  });
  const queuedTargets = ordering.setTargets({
    device: bystander,
    expectedRevision: 2,
    workspaces: [{ workspaceId: "w", targets: ["file_a", "file_c"] }],
  });
  const queuedOrder = ordering.set({
    principalId: "owner",
    device: bystander,
    scope: { kind: "tabs", workspaceId: "w" },
    expectedRevision: 1,
    order: ["file_c", "file_a"],
  });
  ordering.releaseSource(bystander);
  await expect(queuedTargets).resolves.toEqual({ accepted: true, revision: 3 });
  await expect(queuedOrder).resolves.toEqual({
    accepted: true,
    record: {
      scope: { kind: "tabs", workspaceId: "w" },
      revision: 2,
      order: ["file_c", "file_a"],
    },
  });

  const forgetPromise = ordering.forgetDevice({
    principalId: "owner",
    clientId: "bystander-unregistered",
  });
  const queuedAfterForget = ordering.setTargets({
    device: bystander2,
    expectedRevision: 3,
    workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
  });
  ordering.releaseSource(bystander2);
  await forgetPromise;
  await expect(queuedAfterForget).rejects.toThrow("forgotten");
  await expect(
    ordering.setTargets({
      device: bystander,
      expectedRevision: 3,
      workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
    }),
  ).rejects.toThrow("forgotten");
  await expect(
    ordering.setTargets({
      device: bystander2,
      expectedRevision: 3,
      workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
    }),
  ).rejects.toThrow("forgotten");

  const reverseAfter = ordering.lease({
    principalId: "owner",
    clientId: "bystander-reverse",
  });
  expect(reverseBefore.epoch).toBe(0);
  expect(reverseAfter.epoch).toBeGreaterThan(reverseBefore.epoch);
  await expect(
    ordering.setTargets({
      device: reverseAfter,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
    }),
  ).resolves.toEqual({ accepted: true, revision: 1 });
  await expect(
    ordering.setTargets({
      device: reverseBefore,
      expectedRevision: 1,
      workspaces: [{ workspaceId: "w", targets: ["file_b", "file_a"] }],
    }),
  ).resolves.toEqual({ accepted: true, revision: 2 });
  await ordering.forgetDevice({
    principalId: "owner",
    clientId: "bystander-reverse",
  });
  await expect(
    ordering.setTargets({
      device: reverseBefore,
      expectedRevision: 2,
      workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
    }),
  ).rejects.toThrow("forgotten");
  await expect(
    ordering.setTargets({
      device: reverseAfter,
      expectedRevision: 2,
      workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
    }),
  ).rejects.toThrow("forgotten");

  const persisted = JSON.parse(await readFile(filePath, "utf8")) as {
    principals: Array<{ principalId: string; evictedEpochFloor?: number }>;
    devices: Array<{ principalId: string; clientId: string }>;
  };
  expect(persisted.devices.filter((d) => d.principalId === "owner").length).toBe(32);
  expect(persisted.devices.filter((d) => d.principalId === "other").length).toBe(32);
  expect(
    persisted.principals.find((p) => p.principalId === "owner")?.evictedEpochFloor,
  ).toBeGreaterThanOrEqual(1);

  const reloaded = new OrderingService({ filePath, validate: async () => {} });
  await reloaded.initialize();
  await expect(
    reloaded.setTargets({
      device: staleLease,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
    }),
  ).rejects.toThrow("forgotten");
  await expect(
    reloaded.set({
      principalId: "owner",
      device: staleLease,
      scope: { kind: "tabs", workspaceId: "w" },
      expectedRevision: 0,
      order: ["file_a"],
    }),
  ).rejects.toThrow("forgotten");

  const freshLease = reloaded.lease({ principalId: "owner", clientId: "client-0" });
  expect(freshLease.epoch).toBeGreaterThanOrEqual(1);
  await expect(
    reloaded.setTargets({
      device: freshLease,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["file_a"] }],
    }),
  ).resolves.toEqual({ accepted: true, revision: 1 });
});

test("createOrderingRuntime coalesces registry mutations into async prune without blocking notifyMutation", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-order-runtime-"));
  homes.push(home);
  await mkdir(join(home, "projects"), { recursive: true });
  let workspaceListener:
    | ((mutation: {
        kind: "upsert" | "archive" | "remove";
        workspaceId: string;
        workspace: null;
      }) => void | Promise<void>)
    | undefined;
  let active = ["w1", "w2", "w3"];
  let listCalls = 0;
  let blockListAll = false;
  let notifyListStarted: () => void = () => {};
  let releaseListAll: () => void = () => {};
  const runtime = await createOrderingRuntime({
    paseoHome: home,
    projects: {
      initialize: async () => {},
      existsOnDisk: async () => true,
      list: async () => [
        { projectId: "p", path: home, updatedAt: "2026-01-01", archivedAt: undefined },
      ],
      get: async () => ({
        projectId: "p",
        path: home,
        updatedAt: "2026-01-01",
        archivedAt: undefined,
      }),
      upsert: async () => {},
      update: async () => null,
      archive: async () => {},
      remove: async () => {},
      subscribeToMutations: () => () => {},
    },
    workspaces: {
      initialize: async () => {},
      existsOnDisk: async () => true,
      listAll: async () => {
        listCalls++;
        if (blockListAll) {
          notifyListStarted();
          await new Promise<void>((resolve) => {
            releaseListAll = resolve;
          });
        }
        return active.map((id) => ({
          workspaceId: id,
          projectId: "p",
          directoryPath: home,
          updatedAt: "2026-01-01",
        }));
      },
      listActive: async () => [],
      get: async () => null,
      update: async () => null,
      upsert: async () => {},
      archive: async () => true,
      remove: async () => {},
      commitWorkspaceLabelMutation: async () => {
        throw new Error("unused");
      },
      subscribeToMutations: (listener) => {
        workspaceListener = listener as typeof workspaceListener;
        return () => {};
      },
    } as never,
    logger: { error: vi.fn() } as never,
  });
  try {
    await runtime.service.set({
      principalId: "owner",
      scope: { kind: "workspaces", projectId: "p" },
      expectedRevision: 0,
      order: ["w1", "w2", "w3"],
    });
    const baselineCalls = listCalls;
    active = ["w3"];
    const r1 = workspaceListener!({ kind: "archive", workspaceId: "w1", workspace: null });
    const r2 = workspaceListener!({ kind: "archive", workspaceId: "w2", workspace: null });
    expect(r1).toBeUndefined();
    expect(r2).toBeUndefined();
    await expect.poll(() => runtime.service.list("owner")[0]?.order).toEqual(["w3"]);
    expect(listCalls - baselineCalls).toBe(1);

    // dispose() awaits any in-flight async prune and its ui-order.json write before resolving.
    active = ["w3", "w1"];
    await runtime.service.set({
      principalId: "owner",
      scope: { kind: "workspaces", projectId: "p" },
      expectedRevision: 2,
      order: ["w3", "w1"],
    });
    const listStarted = new Promise<void>((resolve) => {
      notifyListStarted = resolve;
    });
    blockListAll = true;
    active = ["w3"];
    workspaceListener!({ kind: "archive", workspaceId: "w1", workspace: null });
    await listStarted;
    let disposeSettled = false;
    const disposing = (async () => {
      await runtime.dispose();
      disposeSettled = true;
    })();
    await Promise.resolve();
    expect(disposeSettled).toBe(false);
    releaseListAll();
    await disposing;
    expect(disposeSettled).toBe(true);
    expect(runtime.service.list("owner")[0]?.order).toEqual(["w3"]);
  } finally {
    releaseListAll();
    await runtime.dispose();
  }
});

test("sidebar header and footer order records persist across restarts and survive workspace/project pruning", async () => {
  const { ordering, home } = await service();
  const filePath = join(home, "order.json");
  const headerScope = { kind: "sidebar", section: "header" } as const;
  const footerScope = { kind: "sidebar", section: "footer" } as const;
  const headerOrder = ["new-workspace", "schedules", "plugin:pr-radar:inbox", "history", "search"];
  const footerOrder = ["plugin:tasks:footer", "usage"];

  expect(
    await ordering.set({
      principalId: "owner",
      scope: headerScope,
      expectedRevision: 0,
      order: headerOrder,
    }),
  ).toEqual({
    accepted: true,
    record: { scope: headerScope, revision: 1, order: headerOrder },
  });
  expect(
    await ordering.set({
      principalId: "owner",
      scope: footerScope,
      expectedRevision: 0,
      order: footerOrder,
    }),
  ).toEqual({
    accepted: true,
    record: { scope: footerScope, revision: 1, order: footerOrder },
  });

  // Workspace/project/pinned pruning must not drop or alter sidebar nav scopes.
  await ordering.prune({
    load: async () => ({
      projectIds: new Set(),
      workspaceIds: new Set(),
      pinnedWorkspaceIds: new Set(),
    }),
  });
  expect(ordering.list("owner")).toEqual([
    { scope: headerScope, revision: 1, order: headerOrder },
    { scope: footerScope, revision: 1, order: footerOrder },
  ]);

  // Empty order clears shared ordering constraints on a CAS match.
  expect(
    await ordering.set({
      principalId: "owner",
      scope: headerScope,
      expectedRevision: 1,
      order: [],
    }),
  ).toEqual({
    accepted: true,
    record: { scope: headerScope, revision: 2, order: [] },
  });

  const reloaded = new OrderingService({ filePath, validate: async () => {} });
  await reloaded.initialize();
  expect(reloaded.list("owner")).toEqual([
    { scope: headerScope, revision: 2, order: [] },
    { scope: footerScope, revision: 1, order: footerOrder },
  ]);

  // M1: persisted JSON keeps sidebar records in principal.sidebarRecords so an older daemon
  // (Build 7 / vendor v0.18.2 without "sidebar" in OrderScopeSchema) still parses cleanly.
  await ordering.set({
    principalId: "owner",
    scope: { kind: "pinned" },
    expectedRevision: 0,
    order: ["w1"],
  });
  const persisted = JSON.parse(await readFile(filePath, "utf8")) as unknown;
  const legacyScopeSchema = z.discriminatedUnion("kind", [
    z.object({ kind: z.literal("workspaces"), projectId: z.string() }),
    z.object({ kind: z.literal("tabs"), workspaceId: z.string() }),
    z.object({ kind: z.literal("pinned") }),
  ]);
  const legacyRecordSchema = z.object({
    scope: legacyScopeSchema,
    revision: z.number().int().nonnegative(),
    order: z.array(z.string()),
  });
  const legacyStateSchema = z.object({
    principals: z.array(
      z.object({
        principalId: z.string(),
        records: z.array(legacyRecordSchema),
        evictedEpochFloor: z.number().int().nonnegative().optional(),
      }),
    ),
    devices: z.array(z.unknown()),
  });
  expect(legacyStateSchema.parse(persisted)).toEqual({
    principals: [
      {
        principalId: "owner",
        records: [{ scope: { kind: "pinned" }, revision: 1, order: ["w1"] }],
      },
    ],
    devices: [],
  });
});

test("runtime validates sidebar bounds, duplicate rejection, control characters, and future builtin slugs", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-order-runtime-sidebar-"));
  homes.push(home);
  const runtime = await createOrderingRuntime({
    paseoHome: home,
    projects: {
      list: async () => [],
      get: async () => null,
      upsert: async () => {},
      update: async () => null,
      archive: async () => {},
      remove: async () => {},
      subscribeToMutations: () => () => {},
    },
    workspaces: {
      initialize: async () => {},
      existsOnDisk: async () => true,
      listAll: async () => [],
      listActive: async () => [],
      get: async () => null,
      update: async () => null,
      upsert: async () => {},
      archive: async () => true,
      remove: async () => {},
      commitWorkspaceLabelMutation: async () => {
        throw new Error("unused");
      },
      subscribeToMutations: () => () => {},
    } as never,
    logger: { error: vi.fn() } as never,
  });
  try {
    const headerScope = { kind: "sidebar", section: "header" } as const;
    const footerScope = { kind: "sidebar", section: "footer" } as const;

    // Future lowercase builtin slug is accepted; opposite-section builtin stays rejected.
    const futureResult = await runtime.service.set({
      principalId: "owner",
      scope: headerScope,
      expectedRevision: 0,
      order: ["new-workspace", "future-builtin", "plugin:pr-radar:inbox"],
    });
    expect(futureResult.accepted).toBe(true);

    await expect(
      runtime.service.set({
        principalId: "owner",
        scope: headerScope,
        expectedRevision: 1,
        order: ["usage"],
      }),
    ).rejects.toThrow("outside its scope");

    await expect(
      runtime.service.set({
        principalId: "owner",
        scope: footerScope,
        expectedRevision: 0,
        order: ["history"],
      }),
    ).rejects.toThrow("outside its scope");

    await expect(
      runtime.service.set({
        principalId: "owner",
        scope: headerScope,
        expectedRevision: 1,
        order: ["new-workspace", "new-workspace"],
      }),
    ).rejects.toThrow("duplicate item");

    await expect(
      runtime.service.set({
        principalId: "owner",
        scope: headerScope,
        expectedRevision: 1,
        order: ["plugin:pr-radar:bad\nkey"],
      }),
    ).rejects.toThrow("invalid sidebar item");

    await expect(
      runtime.service.set({
        principalId: "owner",
        scope: headerScope,
        expectedRevision: 1,
        order: [`plugin:a:${"x".repeat(260)}`],
      }),
    ).rejects.toThrow("invalid sidebar item");

    const tooMany = Array.from({ length: 257 }, (_, i) => `plugin:test:item-${i}`);
    await expect(
      runtime.service.set({
        principalId: "owner",
        scope: headerScope,
        expectedRevision: 1,
        order: tooMany,
      }),
    ).rejects.toThrow("exceeds maximum of 256 items");
  } finally {
    await runtime.dispose();
  }
});

const routedDevice = (clientId: string, overrides: { deviceId?: string; serverId?: string } = {}) =>
  deriveOrderingDeviceKey({
    principalId: "owner",
    clientId,
    routed: true,
    producer: {
      serverId: overrides.serverId ?? "origin-a",
      sourceId: "owner",
      deviceId: "deviceId" in overrides ? overrides.deviceId : "app-1",
    },
  });

test("ordering device keys are stable across origin restarts and isolated by principal, origin and device", () => {
  expect(routedDevice("route-1")).toBe(routedDevice("route-2"));
  expect(routedDevice("route-1")).not.toBe(routedDevice("route-1", { deviceId: "app-2" }));
  expect(routedDevice("route-1")).not.toBe(routedDevice("route-1", { serverId: "origin-b" }));
  expect(
    deriveOrderingDeviceKey({
      principalId: "other",
      clientId: "route-1",
      routed: true,
      producer: { serverId: "origin-a", sourceId: "owner", deviceId: "app-1" },
    }),
  ).not.toBe(routedDevice("route-1"));
  // Without a stable device id, or when not routed, the transient clientId is the key.
  expect(routedDevice("route-1", { deviceId: undefined })).toBe("route-1");
  expect(
    deriveOrderingDeviceKey({
      principalId: "owner",
      clientId: "direct-1",
      routed: false,
      producer: { serverId: "origin-a", sourceId: "owner", deviceId: "app-1" },
    }),
  ).toBe("direct-1");
});

test("ordering identity is stable per principal and does not expose the principal id", () => {
  expect(deriveOrderingIdentity("owner")).toBe(deriveOrderingIdentity("owner"));
  expect(deriveOrderingIdentity("owner")).not.toBe(deriveOrderingIdentity("other"));
  expect(deriveOrderingIdentity("owner")).not.toContain("owner");
});

test("a routed device that reconnects after an origin restart reuses its inventory so the last target can be released", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    const scope = { kind: "tabs", workspaceId: "w" } as const;
    const run = async (keyFor: (clientId: string) => string) => {
      const { ordering } = await service();
      const lease = (clientId: string) =>
        ordering.lease({ principalId: "owner", clientId: keyFor(clientId) });
      const first = lease("route-before-restart");
      await ordering.setTargets({
        device: first,
        expectedRevision: 0,
        workspaces: [{ workspaceId: "w", targets: ["tab_1", "tab_2"] }],
      });
      await ordering.set({
        principalId: "owner",
        device: first,
        scope,
        expectedRevision: 0,
        order: ["tab_1", "tab_2"],
      });
      // The origin restarts while this host stays up: the route closes, then reopens under a new id.
      ordering.releaseSource(first);
      const second = lease("route-after-restart");
      await ordering.setTargets({
        device: second,
        expectedRevision: ordering.deviceRevision(second),
        workspaces: [{ workspaceId: "w", targets: ["tab_2"] }],
      });
      await vi.advanceTimersByTimeAsync(30_000);
      await ordering.flush();
      return { first, second, list: ordering.list("owner") };
    };
    const stable = await run(routedDevice);
    expect(stable.second.clientId).toBe(stable.first.clientId);
    expect(stable.list).toEqual([{ scope, revision: 2, order: ["tab_2"] }]);
    // The transient route id alone strands the old device's claim on tab_1.
    const transient = await run((clientId) => clientId);
    expect(transient.list[0]?.order).toEqual(["tab_1", "tab_2"]);
  } finally {
    vi.useRealTimers();
  }
});

test("persisted fork 9 rows are preserved, including a direct device with a route-shaped id", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-order-legacy-"));
  homes.push(home);
  const filePath = join(home, "order.json");
  const scope = { kind: "tabs", workspaceId: "w" } as const;
  const routeShaped = `route-${"ab".repeat(32)}`;
  await writeFile(
    filePath,
    JSON.stringify({
      principals: [
        { principalId: "owner", records: [{ scope, revision: 1, order: ["tab_1", "tab_2"] }] },
      ],
      devices: [
        {
          principalId: "owner",
          clientId: routeShaped,
          epoch: 4,
          revision: 1,
          workspaces: [{ workspaceId: "w", targets: ["tab_1"] }],
        },
      ],
    }),
  );
  const ordering = new OrderingService({ filePath, validate: async () => {} });
  await ordering.initialize();
  const other = ordering.lease({ principalId: "owner", clientId: "direct-2" });
  await ordering.setTargets({
    device: other,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["tab_2"] }],
  });
  // The ambiguous row still holds tab_1: it is valid direct-device data and is never inferred away.
  expect(ordering.list("owner")).toEqual([{ scope, revision: 1, order: ["tab_1", "tab_2"] }]);
});

test("a route without a stable device id holds claims only while its lease is active", async () => {
  const { ordering, home } = await service();
  const scope = { kind: "tabs", workspaceId: "w" } as const;
  const route = () =>
    ordering.lease({ principalId: "owner", clientId: "route-transient", ephemeral: true });
  const stable = ordering.lease({ principalId: "owner", clientId: "route-device-stable" });
  await ordering.setTargets({
    device: stable,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["tab_3"] }],
  });
  const before = route();
  await ordering.setTargets({
    device: before,
    expectedRevision: ordering.deviceRevision(before),
    workspaces: [{ workspaceId: "w", targets: ["tab_1", "tab_2"] }],
  });
  await ordering.set({
    principalId: "owner",
    device: before,
    scope,
    expectedRevision: 0,
    order: ["tab_1", "tab_2", "tab_3"],
  });
  // Nothing about the route is written as a durable device row; stable devices still are.
  const persisted = JSON.parse(await readFile(join(home, "order.json"), "utf8")) as {
    devices: { clientId: string }[];
  };
  expect(persisted.devices.map((device) => device.clientId)).toEqual(["route-device-stable"]);
  // An older origin restarts while this host stays up: the route ends, a new one opens.
  ordering.releaseSource(before);
  const after = route();
  expect(ordering.deviceRevision(after)).toBe(0);
  await ordering.setTargets({
    device: after,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["tab_2"] }],
  });
  // tab_1 was claimed only by the closed route, so it leaves the shared order at once; the stable
  // device's tab_3 and the live route's tab_2 stay.
  expect(ordering.list("owner")).toEqual([{ scope, revision: 2, order: ["tab_2", "tab_3"] }]);
  ordering.releaseSource(after);
  await ordering.setTargets({
    device: stable,
    expectedRevision: ordering.deviceRevision(stable),
    workspaces: [{ workspaceId: "w", targets: ["tab_3"] }],
  });
  expect(ordering.list("owner")).toEqual([{ scope, revision: 3, order: ["tab_3"] }]);
});

test("a released ephemeral lease cannot finish a queued order write or a target update", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-order-"));
  homes.push(home);
  let openGate = () => {};
  const gate = new Promise<void>((resolve) => {
    openGate = resolve;
  });
  let gated = false;
  const ordering = new OrderingService({
    filePath: join(home, "order.json"),
    validate: async () => {
      if (gated) await gate;
    },
  });
  await ordering.initialize();
  const scope = { kind: "tabs", workspaceId: "w" } as const;
  const stable = ordering.lease({ principalId: "owner", clientId: "route-device-stable" });
  await ordering.setTargets({
    device: stable,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["tab_1", "tab_2"] }],
  });
  const route = ordering.lease({ principalId: "owner", clientId: "route-old", ephemeral: true });
  gated = true;
  const queued = ordering.set({
    principalId: "owner",
    device: route,
    scope,
    expectedRevision: 0,
    order: ["tab_2", "tab_1"],
  });
  // The older route disconnects while its write waits on scope validation.
  ordering.releaseSource(route);
  openGate();
  await expect(queued).rejects.toBeInstanceOf(OrderDeviceForgottenError);
  expect(ordering.list("owner")).toEqual([]);
  await expect(
    ordering.setTargets({
      device: route,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["tab_1"] }],
    }),
  ).rejects.toBeInstanceOf(OrderDeviceForgottenError);
});

test("a failed write leaves the ephemeral revision and claims alone and the retry succeeds at the old revision", async () => {
  let failNext = false;
  const { ordering } = await service(async (path, value) => {
    if (failNext) {
      failNext = false;
      throw new Error("disk full");
    }
    await (await import("node:fs/promises")).writeFile(path, JSON.stringify(value));
  });
  const scope = { kind: "tabs", workspaceId: "w" } as const;
  const stable = ordering.lease({ principalId: "owner", clientId: "route-device-stable" });
  await ordering.setTargets({
    device: stable,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["tab_1", "tab_2"] }],
  });
  await ordering.set({
    principalId: "owner",
    device: stable,
    scope,
    expectedRevision: 0,
    order: ["tab_1", "tab_2"],
  });
  const route = ordering.lease({ principalId: "owner", clientId: "route-old", ephemeral: true });
  failNext = true;
  await expect(
    ordering.setTargets({
      device: route,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["tab_2"] }],
    }),
  ).rejects.toThrow("disk full");
  expect(ordering.deviceRevision(route)).toBe(0);
  // The rejected claims never became visible, so a durable update cannot prune on their account.
  expect(ordering.list("owner")).toEqual([{ scope, revision: 1, order: ["tab_1", "tab_2"] }]);
  expect(
    await ordering.setTargets({
      device: route,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["tab_2"] }],
    }),
  ).toEqual({ accepted: true, revision: 1 });
  expect(ordering.deviceRevision(route)).toBe(1);
});

test("a write admitted before detach commits once; detach during validation or persistence retires the lease", async () => {
  const home = await mkdtemp(join(tmpdir(), "paseo-order-"));
  homes.push(home);
  let validateGate: Promise<void> | null = null;
  let writeGate: Promise<void> | null = null;
  let enteredWrite = () => {};
  const ordering = new OrderingService({
    filePath: join(home, "order.json"),
    validate: async () => {
      if (validateGate) await validateGate;
    },
    write: async (path, value) => {
      if (writeGate) {
        enteredWrite();
        await writeGate;
      }
      await writeFile(path, JSON.stringify(value));
    },
  });
  await ordering.initialize();
  const scope = { kind: "tabs", workspaceId: "w" } as const;
  const stable = ordering.lease({ principalId: "owner", clientId: "route-device-stable" });
  await ordering.setTargets({
    device: stable,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["tab_1", "tab_2"] }],
  });
  await ordering.set({
    principalId: "owner",
    device: stable,
    scope,
    expectedRevision: 0,
    order: ["tab_1", "tab_2"],
  });
  // Persistence pending: the route detaches after admission. The write commits, the result says so,
  // and the retired inventory is not recreated.
  const route = ordering.lease({ principalId: "owner", clientId: "route-old", ephemeral: true });
  let releaseWrite = () => {};
  writeGate = new Promise<void>((resolve) => {
    releaseWrite = resolve;
  });
  const writeEntered = new Promise<void>((resolve) => {
    enteredWrite = resolve;
  });
  const pending = ordering.setTargets({
    device: route,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["tab_2"] }],
  });
  await writeEntered;
  ordering.releaseSource(route);
  releaseWrite();
  writeGate = null;
  expect(await pending).toEqual({ accepted: true, revision: 1 });
  expect(ordering.deviceRevision(route)).toBe(0);
  await expect(
    ordering.setTargets({
      device: route,
      expectedRevision: 0,
      workspaces: [{ workspaceId: "w", targets: ["tab_2"] }],
    }),
  ).rejects.toBeInstanceOf(OrderDeviceForgottenError);
  // Validation pending: detach after the write entered validation rejects before any commit.
  const second = ordering.lease({ principalId: "owner", clientId: "route-old", ephemeral: true });
  let releaseValidate = () => {};
  validateGate = new Promise<void>((resolve) => {
    releaseValidate = resolve;
  });
  const queued = ordering.setTargets({
    device: second,
    expectedRevision: 0,
    workspaces: [{ workspaceId: "w", targets: ["tab_1"] }],
  });
  await Promise.resolve();
  ordering.releaseSource(second);
  releaseValidate();
  validateGate = null;
  await expect(queued).rejects.toBeInstanceOf(OrderDeviceForgottenError);
  // Neither detached write changed the shared order: the stable device still holds both tabs.
  expect(ordering.list("owner")).toEqual([{ scope, revision: 1, order: ["tab_1", "tab_2"] }]);
});
