import { describe, it, expect, vi } from "vitest";
import { z } from "zod";
import {
  getStructuredAgentResponse,
  generateStructuredAgentResponse,
  generateStructuredAgentResponseWithFallback,
  generateStructuredAgentResponseWithFallbackResult,
  StructuredAgentAbortedError,
  StructuredAgentFallbackError,
  StructuredAgentResponseError,
  StructuredAgentSchemaError,
  StructuredAgentTimeoutError,
  CLEANUP_TIMEOUT_MS,
  MAX_STRUCTURED_GENERATION_TIMEOUT_MS,
  clampStructuredGenerationTimeoutMs,
  prepareStructuredJsonSchemaValidator,
  raceWithDeadlineAndSignal,
  type AgentCaller,
} from "./agent-response-loop.js";
import type { AgentManager } from "./agent-manager.js";

function createScriptedCaller(responses: string[]) {
  const prompts: string[] = [];
  const caller: AgentCaller = async (prompt) => {
    prompts.push(prompt);
    const index = prompts.length - 1;
    return responses[index] ?? responses[responses.length - 1] ?? "";
  };
  return { caller, prompts };
}

describe("getStructuredAgentResponse", () => {
  it("retries on invalid JSON and succeeds", async () => {
    const schema = z.object({ title: z.string() });
    const { caller, prompts } = createScriptedCaller(["not json", '{"title":"ok"}']);

    const result = await getStructuredAgentResponse({
      caller,
      prompt: "Provide a title",
      schema,
      maxRetries: 2,
    });

    expect(result).toEqual({ title: "ok" });
    expect(prompts).toHaveLength(2);
    expect(prompts[1]).toContain("Previous response was invalid");
    expect(prompts[1]).toContain("Invalid JSON");
  });

  it("retries on schema mismatch with validation errors", async () => {
    const schema = z.object({ count: z.number() });
    const { caller, prompts } = createScriptedCaller(['{"count":"nope"}', '{"count":2}']);

    const result = await getStructuredAgentResponse({
      caller,
      prompt: "Provide a count",
      schema,
      maxRetries: 2,
    });

    expect(result).toEqual({ count: 2 });
    expect(prompts).toHaveLength(2);
    expect(prompts[1]).toContain("validation errors");
    expect(prompts[1]).toContain("count");
  });

  it("fails after maxRetries with last response and validation errors", async () => {
    const schema = z.object({ count: z.number() });
    const { caller } = createScriptedCaller(['{"count":"nope"}', '{"count":"still"}']);

    try {
      await getStructuredAgentResponse({
        caller,
        prompt: "Provide a count",
        schema,
        maxRetries: 1,
      });
      throw new Error("Expected getStructuredAgentResponse to throw");
    } catch (error) {
      expect(error).toBeInstanceOf(StructuredAgentResponseError);
      expect(error).toEqual(
        expect.objectContaining({
          name: "StructuredAgentResponseError",
          lastResponse: '{"count":"still"}',
          validationErrors: expect.arrayContaining([expect.stringContaining("count")]),
        }),
      );
    }
  });

  it("retries on raw JSON Schema validation errors and succeeds", async () => {
    const schema = {
      type: "object",
      properties: {
        name: { type: "string" },
      },
      required: ["name"],
      additionalProperties: false,
    };
    const { caller, prompts } = createScriptedCaller(['{"name": 123}', '{"name": "ok"}']);

    const result = await getStructuredAgentResponse({
      caller,
      prompt: "Provide a name",
      schema,
      maxRetries: 2,
    });

    expect(result).toEqual({ name: "ok" });
    expect(prompts).toHaveLength(2);
    expect(prompts[1]).toContain("validation errors");
  });

  it("extracts JSON from markdown code fences", async () => {
    const schema = z.object({ message: z.string() });
    const { caller } = createScriptedCaller(['```json\n{"message": "hello"}\n```']);

    const result = await getStructuredAgentResponse({
      caller,
      prompt: "Provide a message",
      schema,
      maxRetries: 0,
    });

    expect(result).toEqual({ message: "hello" });
  });

  it("extracts JSON from plain code fences", async () => {
    const schema = z.object({ value: z.number() });
    const { caller } = createScriptedCaller(['```\n{"value": 42}\n```']);

    const result = await getStructuredAgentResponse({
      caller,
      prompt: "Provide a value",
      schema,
      maxRetries: 0,
    });

    expect(result).toEqual({ value: 42 });
  });
});

describe("generateStructuredAgentResponse", () => {
  const schema = z.object({ summary: z.string() });

  function createRunnerManager(runAgent: () => Promise<{ finalText: string }>) {
    const created: string[] = [];
    const closed: string[] = [];
    const deleted: string[] = [];
    const manager = {
      createAgent: async () => {
        created.push("generator");
        return { id: "generator" };
      },
      runAgent,
      closeAgent: async (id: string) => {
        closed.push(id);
      },
      deleteAgentState: async (id: string) => {
        deleted.push(id);
      },
    } as unknown as AgentManager;
    return { manager, created, closed, deleted };
  }

  it("closes and deletes the ephemeral agent after a successful run", async () => {
    const { manager, closed, deleted } = createRunnerManager(async () => ({
      finalText: '{"summary":"ok"}',
    }));

    const result = await generateStructuredAgentResponse({
      manager,
      agentConfig: { provider: "claude", cwd: "/tmp/project" },
      prompt: "Return JSON",
      schema,
      maxRetries: 0,
    });

    expect(result).toEqual({ summary: "ok" });
    expect(closed).toEqual(["generator"]);
    expect(deleted).toEqual(["generator"]);
  });

  // Regression: a metadata-generation run that never terminates (e.g. an internal
  // agent's permission prompt has no UI to answer it) left the provider CLI
  // child process alive forever.
  it("closes the ephemeral agent when the run never finishes", async () => {
    vi.useFakeTimers();
    try {
      const { manager, closed, deleted } = createRunnerManager(() => new Promise<never>(() => {}));

      const generation = generateStructuredAgentResponse({
        manager,
        agentConfig: { provider: "claude", cwd: "/tmp/project" },
        prompt: "Return JSON",
        schema,
        timeoutMs: 25,
      });
      const settled = expect(generation).rejects.toBeInstanceOf(StructuredAgentTimeoutError);
      await vi.advanceTimersByTimeAsync(25);
      await settled;

      expect(closed).toEqual(["generator"]);
      expect(deleted).toEqual(["generator"]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("bounds the whole generation, not each retry", async () => {
    vi.useFakeTimers();
    try {
      let attempts = 0;
      const { manager, closed } = createRunnerManager(async () => {
        attempts += 1;
        await new Promise((resolve) => setTimeout(resolve, 20));
        return { finalText: "not json" };
      });

      const generation = generateStructuredAgentResponse({
        manager,
        agentConfig: { provider: "claude", cwd: "/tmp/project" },
        prompt: "Return JSON",
        schema,
        maxRetries: 100,
        timeoutMs: 60,
      });
      const settled = expect(generation).rejects.toBeInstanceOf(StructuredAgentTimeoutError);
      await vi.advanceTimersByTimeAsync(60);
      await settled;

      // A per-retry bound would have let all 101 attempts through; one shared
      // 60ms budget stops after 3 attempts and refuses any further attempt after expiry.
      expect(attempts).toBe(3);
      expect(closed).toEqual(["generator"]);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("generateStructuredAgentResponseWithFallback", () => {
  const schema = z.object({ summary: z.string() });

  function createManager(
    availability: Array<{ provider: string; available: boolean; error: string | null }>,
  ): AgentManager & { checkedProviders: string[] } {
    const checkedProviders: string[] = [];
    const availabilityByProvider = new Map(availability.map((entry) => [entry.provider, entry]));
    return {
      checkedProviders,
      getProviderAvailability: async (provider: string) => {
        checkedProviders.push(provider);
        return (
          availabilityByProvider.get(provider) ?? {
            provider,
            available: false,
            error: `No client registered for provider '${provider}'`,
          }
        );
      },
    } as unknown as AgentManager & { checkedProviders: string[] };
  }

  it("uses the first available provider in the waterfall", async () => {
    const calls: Array<{ provider: string; model?: string; persistSession?: boolean }> = [];
    const manager = createManager([
      { provider: "claude", available: true, error: null },
      { provider: "codex", available: true, error: null },
      { provider: "opencode", available: true, error: null },
    ]);

    const result = await generateStructuredAgentResponseWithFallback({
      manager,
      cwd: "/tmp/project",
      prompt: "Return JSON",
      schema,
      providers: [
        { provider: "claude", model: "haiku" },
        { provider: "codex", model: "gpt-5.4-mini" },
      ],
      persistSession: false,
      runner: async (options) => {
        calls.push({
          provider: options.agentConfig.provider,
          model: options.agentConfig.model ?? undefined,
          persistSession: options.persistSession,
        });
        return { summary: "ok" };
      },
    });

    expect(result).toEqual({ summary: "ok" });
    expect(calls).toEqual([{ provider: "claude", model: "haiku", persistSession: false }]);
    expect(manager.checkedProviders).toEqual(["claude"]);
  });

  it("skips unavailable providers and uses the next available one", async () => {
    const calls: Array<{ provider: string; model?: string }> = [];
    const manager = createManager([
      { provider: "claude", available: false, error: "missing auth" },
      { provider: "codex", available: true, error: null },
      { provider: "opencode", available: true, error: null },
    ]);

    const result = await generateStructuredAgentResponseWithFallback({
      manager,
      cwd: "/tmp/project",
      prompt: "Return JSON",
      schema,
      providers: [
        { provider: "claude", model: "haiku" },
        { provider: "codex", model: "gpt-5.4-mini" },
      ],
      runner: async (options) => {
        calls.push({
          provider: options.agentConfig.provider,
          model: options.agentConfig.model ?? undefined,
        });
        return { summary: "ok" };
      },
    });

    expect(result).toEqual({ summary: "ok" });
    expect(calls).toEqual([{ provider: "codex", model: "gpt-5.4-mini" }]);
    expect(manager.checkedProviders).toEqual(["claude", "codex"]);
  });

  it("falls back when an available provider fails", async () => {
    const calls: Array<{ provider: string; model?: string }> = [];
    const manager = createManager([
      { provider: "claude", available: true, error: null },
      { provider: "codex", available: true, error: null },
      { provider: "opencode", available: true, error: null },
    ]);

    const result = await generateStructuredAgentResponseWithFallback({
      manager,
      cwd: "/tmp/project",
      prompt: "Return JSON",
      schema,
      providers: [
        { provider: "claude", model: "haiku" },
        { provider: "codex", model: "gpt-5.4-mini" },
      ],
      runner: async (options) => {
        calls.push({
          provider: options.agentConfig.provider,
          model: options.agentConfig.model ?? undefined,
        });
        if (options.agentConfig.provider === "claude") {
          throw new Error("claude failed");
        }
        return { summary: "ok" };
      },
    });

    expect(result).toEqual({ summary: "ok" });
    expect(calls).toEqual([
      { provider: "claude", model: "haiku" },
      { provider: "codex", model: "gpt-5.4-mini" },
    ]);
    expect(manager.checkedProviders).toEqual(["claude", "codex"]);
  });

  it("spends one shared deadline across the waterfall and skips remaining providers without probing", async () => {
    vi.useFakeTimers();
    try {
      const timeouts: Array<number | undefined> = [];
      const manager = createManager([
        { provider: "claude", available: true, error: null },
        { provider: "codex", available: true, error: null },
        { provider: "opencode", available: true, error: null },
      ]);

      const generation = generateStructuredAgentResponseWithFallback({
        manager,
        cwd: "/tmp/project",
        prompt: "Return JSON",
        schema,
        providers: [
          { provider: "claude", model: "haiku" },
          { provider: "codex", model: "gpt-5.4-mini" },
          { provider: "opencode", model: "opencode/gpt-5-nano" },
        ],
        timeoutMs: 50,
        runner: async (options) => {
          timeouts.push(options.timeoutMs);
          await new Promise((resolve) => setTimeout(resolve, 30));
          throw new Error("failed");
        },
      });
      const settled = generation.catch((error: unknown) => error);
      await vi.advanceTimersByTimeAsync(100);
      const error = await settled;

      // Each candidate gets what is left of the budget, not a fresh copy of it,
      // and once it is spent the rest are skipped instead of probed or run.
      expect(error).toBeInstanceOf(StructuredAgentFallbackError);
      expect(timeouts).toEqual([50, 20]);
      expect(manager.checkedProviders).toEqual(["claude", "codex"]);
      expect((error as Error).message).toContain(
        "opencode (opencode/gpt-5-nano): skipped (structured generation deadline exceeded)",
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("logs the provider, model and error of every failed attempt", async () => {
    const warnings: Array<{ obj: object; msg?: string }> = [];
    const runnerError = new Error("connection refused");
    const manager = createManager([
      { provider: "local-llm", available: true, error: null },
      { provider: "opencode", available: false, error: "not installed" },
    ]);

    await expect(
      generateStructuredAgentResponseWithFallback({
        manager,
        cwd: "/tmp/project",
        prompt: "Return JSON",
        schema,
        schemaName: "BranchName",
        providers: [
          { provider: "local-llm", model: "qwen-local" },
          { provider: "opencode", model: "minimax-m3" },
        ],
        logger: {
          info: () => undefined,
          warn: (obj, msg) => warnings.push({ obj, msg }),
        },
        runner: async () => {
          throw runnerError;
        },
      }),
    ).rejects.toBeInstanceOf(StructuredAgentFallbackError);

    expect(warnings).toEqual([
      {
        obj: {
          err: runnerError,
          provider: "local-llm",
          model: "qwen-local",
          schemaName: "BranchName",
        },
        msg: "Structured generation: provider failed",
      },
      {
        obj: {
          provider: "opencode",
          model: "minimax-m3",
          schemaName: "BranchName",
          reason: "not installed",
        },
        msg: "Structured generation: skipping unavailable provider",
      },
    ]);
  });

  it("throws a fallback error when all providers are unavailable or fail", async () => {
    const manager = createManager([
      { provider: "claude", available: false, error: "missing auth" },
      { provider: "codex", available: true, error: null },
      { provider: "opencode", available: false, error: "not installed" },
    ]);

    await expect(
      generateStructuredAgentResponseWithFallback({
        manager,
        cwd: "/tmp/project",
        prompt: "Return JSON",
        schema,
        providers: [
          { provider: "claude", model: "haiku" },
          { provider: "codex", model: "gpt-5.4-mini" },
          { provider: "opencode", model: "opencode/gpt-5-nano" },
        ],
        runner: async () => {
          throw new Error("failed");
        },
      }),
    ).rejects.toBeInstanceOf(StructuredAgentFallbackError);
  });

  it("returns winning provider, model, and prior attempts from generateStructuredAgentResponseWithFallbackResult", async () => {
    const manager = createManager([
      { provider: "claude", available: false, error: "expired" },
      { provider: "codex", available: true, error: null },
    ]);
    const result = await generateStructuredAgentResponseWithFallbackResult({
      manager,
      cwd: "/tmp/project",
      prompt: "Return JSON",
      schema,
      providers: [
        { provider: "claude", model: "haiku" },
        { provider: "codex", model: "gpt-6-luna" },
      ],
      runner: async () => ({ branchName: "feat/ok" }),
    });
    expect(result).toEqual({
      data: { branchName: "feat/ok" },
      provider: "codex",
      model: "gpt-6-luna",
      attempts: [{ provider: "claude", model: "haiku", available: false, error: "expired" }],
    });
  });

  it("rejects $async, external $ref, over-deep, and oversized schemas before probing providers", async () => {
    const manager = createManager([
      { provider: "claude", available: true, error: null },
      { provider: "codex", available: true, error: null },
    ]);
    const runner = vi.fn(async () => ({ ok: true }));

    let deepSchema: Record<string, unknown> = { type: "string" };
    for (let i = 0; i < 20; i += 1) {
      deepSchema = { type: "object", properties: { child: deepSchema } };
    }
    const oversizedSchema = {
      type: "object",
      description: "x".repeat(70_000),
    };

    for (const badSchema of [
      { $async: true, type: "object" },
      { $ref: "https://example.com/schema.json" },
      { $dynamicRef: "#node" },
      deepSchema,
      oversizedSchema,
    ]) {
      await expect(
        generateStructuredAgentResponseWithFallbackResult({
          manager,
          cwd: "/tmp/project",
          prompt: "Return JSON",
          schema: badSchema,
          providers: [{ provider: "claude" }, { provider: "codex" }],
          runner,
        }),
      ).rejects.toBeInstanceOf(StructuredAgentSchemaError);
    }

    expect(manager.checkedProviders).toEqual([]);
    expect(runner).not.toHaveBeenCalled();
  });

  it("aborts during availability probing and skips remaining fallbacks", async () => {
    const delayedAvailable = (delayMs: number) =>
      new Promise<{ available: boolean; error: string | null }>((resolve) => {
        setTimeout(() => resolve({ available: true, error: null }), delayMs);
      });
    const controller = new AbortController();
    const checkedProviders: string[] = [];
    const manager = {
      getProviderAvailability: vi.fn(async (provider: string) => {
        checkedProviders.push(provider);
        return await delayedAvailable(100);
      }),
    } as unknown as AgentManager;

    const promise = generateStructuredAgentResponseWithFallbackResult({
      manager,
      cwd: "/tmp/project",
      prompt: "Return JSON",
      schema,
      providers: [{ provider: "claude" }, { provider: "codex" }],
      signal: controller.signal,
    });
    setTimeout(() => controller.abort(), 10);

    await expect(promise).rejects.toBeInstanceOf(StructuredAgentAbortedError);
    expect(checkedProviders).toEqual(["claude"]);
  });

  it("cleans up a late-created agent when aborted during createAgent", async () => {
    const controller = new AbortController();
    let resolveCreate!: (value: { id: string }) => void;
    const closeAgent = vi.fn(async () => undefined);
    const deleteAgentState = vi.fn(async () => undefined);
    const manager = {
      createAgent: vi.fn(
        async () =>
          await new Promise<{ id: string }>((resolve) => {
            resolveCreate = resolve;
          }),
      ),
      runAgent: vi.fn(),
      closeAgent,
      deleteAgentState,
    } as unknown as AgentManager;

    const promise = generateStructuredAgentResponse({
      manager,
      agentConfig: { provider: "codex", cwd: "/tmp/project", internal: true },
      prompt: "Return JSON",
      schema,
      signal: controller.signal,
      timeoutMs: 5_000,
    });
    controller.abort();
    await expect(promise).rejects.toBeInstanceOf(StructuredAgentAbortedError);

    resolveCreate({ id: "late-agent" });
    await vi.waitFor(() => {
      expect(closeAgent).toHaveBeenCalledWith("late-agent");
      expect(deleteAgentState).toHaveBeenCalledWith("late-agent");
    });
  });

  it("enforces the shared deadline during slow availability checks and bounds hanging cleanup", async () => {
    vi.useFakeTimers();
    try {
      const delayedAvailable = (delayMs: number) =>
        new Promise<{ available: boolean; error: string | null }>((resolve) => {
          setTimeout(() => resolve({ available: true, error: null }), delayMs);
        });
      const slowManager = {
        getProviderAvailability: vi.fn(async () => await delayedAvailable(500)),
      } as unknown as AgentManager;

      const fallbackPromise = generateStructuredAgentResponseWithFallbackResult({
        manager: slowManager,
        cwd: "/tmp/project",
        prompt: "Return JSON",
        schema,
        providers: [{ provider: "claude" }, { provider: "codex" }],
        timeoutMs: 50,
      });
      const fallbackExpectation = expect(fallbackPromise).rejects.toBeInstanceOf(
        StructuredAgentFallbackError,
      );
      await vi.advanceTimersByTimeAsync(60);
      await fallbackExpectation;

      const closeAgent = vi.fn(async () => await new Promise<void>(() => undefined));
      const deleteAgentState = vi.fn(async () => undefined);
      const hangingCleanupManager = {
        createAgent: vi.fn(async () => ({ id: "ephemeral-1" })),
        runAgent: vi.fn(async () => ({ finalText: '{"summary":"ok"}', timeline: [] })),
        closeAgent,
        deleteAgentState,
      } as unknown as AgentManager;

      const genPromise = generateStructuredAgentResponse({
        manager: hangingCleanupManager,
        agentConfig: { provider: "codex", cwd: "/tmp/project", internal: true },
        prompt: "Return JSON",
        schema,
        timeoutMs: 1_000,
      });
      const genExpectation = expect(genPromise).resolves.toEqual({ summary: "ok" });
      await vi.advanceTimersByTimeAsync(CLEANUP_TIMEOUT_MS + 10);
      await genExpectation;
      expect(closeAgent).toHaveBeenCalledWith("ephemeral-1");
    } finally {
      vi.useRealTimers();
    }
  });

  it("clamps timeoutMs above MAX_STRUCTURED_GENERATION_TIMEOUT_MS", () => {
    expect(clampStructuredGenerationTimeoutMs(99_999_999)).toBe(
      MAX_STRUCTURED_GENERATION_TIMEOUT_MS,
    );
    expect(clampStructuredGenerationTimeoutMs(0)).toBe(1);
    expect(clampStructuredGenerationTimeoutMs(Number.NaN)).toBe(300_000);
  });

  it("rejects pattern/patternProperties, allows $async property names, and enforces ownProperties", async () => {
    for (const badSchema of [
      { type: "object", properties: { name: { type: "string", pattern: "^[a-z]+$" } } },
      { type: "object", patternProperties: { "^x-": { type: "string" } } },
    ]) {
      expect(() => prepareStructuredJsonSchemaValidator(badSchema)).toThrow(
        StructuredAgentSchemaError,
      );
    }

    const literalAsyncProp = prepareStructuredJsonSchemaValidator({
      type: "object",
      properties: { $async: { type: "string" } },
      required: ["$async"],
    });
    expect(literalAsyncProp.validate({ $async: "ok" })).toEqual({
      ok: true,
      value: { $async: "ok" },
    });

    const ctorValidator = prepareStructuredJsonSchemaValidator({
      type: "object",
      properties: { constructor: { type: "string" } },
      required: ["constructor"],
    });
    expect(ctorValidator.validate({}).ok).toBe(false);
    expect(ctorValidator.validate({ constructor: "value" })).toEqual({
      ok: true,
      value: { constructor: "value" },
    });
  });

  it("reclaims an agent that fulfilled before abort propagated and preserves timedOut on fallback errors", async () => {
    vi.useFakeTimers();
    try {
      const controller = new AbortController();
      const closeAgent = vi.fn(async () => undefined);
      const deleteAgentState = vi.fn(async () => undefined);
      const alreadyResolvedCreate = {
        createAgent: vi.fn(async () => {
          controller.abort();
          return { id: "already-fulfilled-agent" };
        }),
        runAgent: vi.fn(),
        closeAgent,
        deleteAgentState,
      } as unknown as AgentManager;

      await expect(
        generateStructuredAgentResponse({
          manager: alreadyResolvedCreate,
          agentConfig: { provider: "codex", cwd: "/tmp/project", internal: true },
          prompt: "Return JSON",
          schema,
          signal: controller.signal,
          timeoutMs: 5_000,
        }),
      ).rejects.toBeInstanceOf(StructuredAgentAbortedError);

      await vi.waitFor(() => {
        expect(closeAgent).toHaveBeenCalledTimes(1);
        expect(closeAgent).toHaveBeenCalledWith("already-fulfilled-agent");
        expect(deleteAgentState).toHaveBeenCalledTimes(1);
        expect(deleteAgentState).toHaveBeenCalledWith("already-fulfilled-agent");
      });

      const slowProbe = (delayMs: number) =>
        new Promise<{ available: boolean; error: string | null }>((resolve) => {
          setTimeout(() => resolve({ available: true, error: null }), delayMs);
        });
      const slowManager = {
        getProviderAvailability: vi.fn(async () => await slowProbe(500)),
      } as unknown as AgentManager;

      const preparedValidator = prepareStructuredJsonSchemaValidator({
        type: "object",
        properties: { summary: { type: "string" } },
        required: ["summary"],
      });
      const fallbackPromise = generateStructuredAgentResponseWithFallbackResult({
        manager: slowManager,
        cwd: "/tmp/project",
        prompt: "Return JSON",
        schema: { type: "object" },
        preparedValidator,
        providers: [{ provider: "claude" }],
        timeoutMs: 50,
      });
      const caught = fallbackPromise.catch((err: unknown) => err);
      await vi.advanceTimersByTimeAsync(60);
      const err = await caught;
      expect(err).toBeInstanceOf(StructuredAgentFallbackError);
      expect((err as StructuredAgentFallbackError).timedOut).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it("rejects draft-07 object dependencies with regex and local $ref while allowing array dependencies", () => {
    expect(() =>
      prepareStructuredJsonSchemaValidator({
        type: "object",
        dependencies: {
          a: { properties: { b: { type: "string", pattern: "^a+$" } } },
        },
      }),
    ).toThrow(StructuredAgentSchemaError);

    expect(() =>
      prepareStructuredJsonSchemaValidator({
        type: "object",
        properties: { meta: { const: { pattern: "^a+$" } } },
        $ref: "#/properties/meta/const",
      }),
    ).toThrow(StructuredAgentSchemaError);

    const arrayDep = prepareStructuredJsonSchemaValidator({
      type: "object",
      dependencies: { a: ["b"] },
    });
    expect(arrayDep.validate({ a: 1 }).ok).toBe(false);
    expect(arrayDep.validate({ a: 1, b: 2 }).ok).toBe(true);
  });

  it("rejects non-finite JSON numbers before schema validation and retries", async () => {
    const anySchema = { type: "object", properties: { value: { type: "number" }, extra: {} } };
    const { caller, prompts } = createScriptedCaller([
      '{"value":1e309}',
      '{"value":1,"extra":{"nested":-1e309}}',
      '{"value":42,"extra":{"nested":3}}',
    ]);
    const result = await getStructuredAgentResponse({
      caller,
      prompt: "Return numbers",
      schema: anySchema,
      maxRetries: 2,
    });
    expect(result).toEqual({ value: 42, extra: { nested: 3 } });
    expect(prompts).toHaveLength(3);
  });

  it("converts a late rejection after deadline to timeout while preserving abort precedence", async () => {
    const nowSpy = vi.spyOn(performance, "now");
    let now = 100;
    nowSpy.mockImplementation(() => now);
    try {
      const lateReject = new Promise<string>((_, reject) => {
        setTimeout(() => {
          now = 250;
          reject(new Error("provider failed late"));
        }, 5);
      });
      await expect(raceWithDeadlineAndSignal(lateReject, 200, 100)).rejects.toBeInstanceOf(
        StructuredAgentTimeoutError,
      );

      const controller = new AbortController();
      now = 100;
      const lateAbortReject = new Promise<string>((_, reject) => {
        setTimeout(() => {
          now = 250;
          controller.abort();
          reject(new Error("provider failed after abort"));
        }, 5);
      });
      await expect(
        raceWithDeadlineAndSignal(lateAbortReject, 200, 100, controller.signal),
      ).rejects.toBeInstanceOf(StructuredAgentAbortedError);
    } finally {
      nowSpy.mockRestore();
    }
  });

  it("handles deeply nested JSON and deeply nested non-finite numbers iteratively and retries", async () => {
    const deepArray = `${"[".repeat(20_000)}${"]".repeat(20_000)}`;
    const deepInfinity = `${"[".repeat(10_000)}1e309${"]".repeat(10_000)}`;
    const speechSchema = {
      type: "object",
      properties: { speech: { type: "string" } },
      required: ["speech"],
    };
    const { caller, prompts } = createScriptedCaller([deepArray, deepInfinity, '{"speech":"ok"}']);
    const result = await getStructuredAgentResponse({
      caller,
      prompt: "Return speech",
      schema: speechSchema,
      maxRetries: 2,
    });
    expect(result).toEqual({ speech: "ok" });
    expect(prompts).toHaveLength(3);
  });
});
