import { z } from "zod";
import Ajv, { type ErrorObject, type Options as AjvOptions } from "ajv";
import type { AgentProvider, AgentSessionConfig } from "./agent-sdk-types.js";
import type { AgentManager } from "./agent-manager.js";

export interface StructuredGenerationLogger {
  info: (obj: object, msg?: string) => void;
  warn: (obj: object, msg?: string) => void;
}

export type JsonSchema = Record<string, unknown>;

export type AgentCaller = (prompt: string) => Promise<string>;

export class StructuredAgentResponseError extends Error {
  readonly lastResponse: string;
  readonly validationErrors: string[];

  constructor(message: string, options: { lastResponse: string; validationErrors: string[] }) {
    super(message);
    this.name = "StructuredAgentResponseError";
    this.lastResponse = options.lastResponse;
    this.validationErrors = options.validationErrors;
  }
}

export interface StructuredGenerationProvider {
  provider: AgentProvider;
  model?: string;
  thinkingOptionId?: string;
}

export interface StructuredGenerationAttempt {
  provider: AgentProvider;
  model: string | null;
  available: boolean;
  error: string | null;
  // Never run because an earlier candidate spent the shared deadline. Distinct
  // from `available: false`, which means the provider itself is unusable.
  skipped?: boolean;
}

// Metadata generation runs headless on an internal agent with no UI, so a
// stalled turn (for example an unanswerable permission prompt) never reaches
// the `finally` cleanup block and pins the provider CLI child (~250MB for
// `claude`) forever. Generous default so large prompts (e.g. 200k-char PR
// patches) still complete while bounding any hang.
export const DEFAULT_STRUCTURED_GENERATION_TIMEOUT_MS = 300_000;
export const MAX_STRUCTURED_GENERATION_TIMEOUT_MS = 600_000;
export const MAX_STRUCTURED_SCHEMA_BYTES = 65_536;
export const MAX_STRUCTURED_SCHEMA_DEPTH = 16;
export const MAX_STRUCTURED_SCHEMA_NODES = 512;
export const MAX_STRUCTURED_SCHEMA_PATTERN_LENGTH = 256;
export const CLEANUP_TIMEOUT_MS = 10_000;

export function clampStructuredGenerationTimeoutMs(timeoutMs?: number): number {
  if (timeoutMs === undefined || !Number.isFinite(timeoutMs)) {
    return DEFAULT_STRUCTURED_GENERATION_TIMEOUT_MS;
  }
  return Math.min(Math.max(1, Math.trunc(timeoutMs)), MAX_STRUCTURED_GENERATION_TIMEOUT_MS);
}

export class StructuredAgentSchemaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StructuredAgentSchemaError";
  }
}

export class StructuredAgentAbortedError extends Error {
  constructor(message = "Structured generation aborted") {
    super(message);
    this.name = "StructuredAgentAbortedError";
  }
}

export class StructuredAgentTimeoutError extends Error {
  readonly timeoutMs: number;

  constructor(timeoutMs: number) {
    super(`Structured generation timed out after ${timeoutMs}ms`);
    this.name = "StructuredAgentTimeoutError";
    this.timeoutMs = timeoutMs;
  }
}

export class StructuredAgentFallbackError extends Error {
  readonly attempts: StructuredGenerationAttempt[];
  readonly timedOut: boolean;

  constructor(attempts: StructuredGenerationAttempt[], options?: { timedOut?: boolean }) {
    const summary = attempts
      .map((attempt) => {
        const modelSuffix = attempt.model ? ` (${attempt.model})` : "";
        if (attempt.skipped) {
          return `${attempt.provider}${modelSuffix}: skipped${attempt.error ? ` (${attempt.error})` : ""}`;
        }
        if (!attempt.available) {
          return `${attempt.provider}${modelSuffix}: unavailable${attempt.error ? ` (${attempt.error})` : ""}`;
        }
        return `${attempt.provider}${modelSuffix}: failed${attempt.error ? ` (${attempt.error})` : ""}`;
      })
      .join("; ");

    super(
      summary.length > 0
        ? `Structured generation failed for all providers: ${summary}`
        : "Structured generation failed for all providers",
    );
    this.name = "StructuredAgentFallbackError";
    this.attempts = attempts;
    this.timedOut = options?.timedOut === true;
  }
}

export interface PreparedStructuredSchemaValidator<T = unknown> {
  jsonSchema: JsonSchema;
  validate: (value: unknown) => { ok: true; value: T } | { ok: false; errors: string[] };
}

export interface StructuredAgentResponseOptions<T> {
  caller: AgentCaller;
  prompt: string;
  schema: z.ZodType<T> | JsonSchema;
  preparedValidator?: PreparedStructuredSchemaValidator<T>;
  maxRetries?: number;
  schemaName?: string;
}

export interface StructuredAgentGenerationOptions<T> {
  manager: AgentManager;
  agentConfig: AgentSessionConfig;
  agentId?: string;
  persistSession?: boolean;
  prompt: string;
  schema: z.ZodType<T> | JsonSchema;
  preparedValidator?: PreparedStructuredSchemaValidator<T>;
  maxRetries?: number;
  schemaName?: string;
  timeoutMs?: number;
  deadlineMs?: number;
  signal?: AbortSignal;
}

export interface StructuredAgentGenerationWithFallbackOptions<T> {
  manager: AgentManager;
  cwd: string;
  prompt: string;
  schema: z.ZodType<T> | JsonSchema;
  preparedValidator?: PreparedStructuredSchemaValidator<T>;
  providers: readonly StructuredGenerationProvider[];
  agentConfigOverrides?: Omit<
    AgentSessionConfig,
    "provider" | "cwd" | "model" | "thinkingOptionId"
  >;
  persistSession?: boolean;
  maxRetries?: number;
  schemaName?: string;
  timeoutMs?: number;
  deadlineMs?: number;
  signal?: AbortSignal;
  logger?: StructuredGenerationLogger;
  runner?: <TResult>(options: StructuredAgentGenerationOptions<TResult>) => Promise<TResult>;
}

// Re-export from the legacy module path so existing server consumers keep working.
export { DEFAULT_STRUCTURED_GENERATION_PROVIDERS } from "./structured-generation-providers.js";

interface SchemaValidator<T> {
  jsonSchema: JsonSchema;
  validate: (value: unknown) => { ok: true; value: T } | { ok: false; errors: string[] };
}

function isZodSchema(value: unknown): value is z.ZodType {
  return typeof (value as z.ZodType | undefined)?.safeParse === "function";
}

function buildZodValidator<T>(schema: z.ZodType, schemaName: string): SchemaValidator<T> {
  const jsonSchema = z.toJSONSchema(schema, {
    target: "draft-07",
    unrepresentable: "any",
    io: "input",
  }) as JsonSchema;
  if (typeof jsonSchema.title !== "string") {
    jsonSchema.title = schemaName;
  }
  return {
    jsonSchema,
    validate: (value) => {
      const result = schema.safeParse(value);
      if (result.success) {
        return { ok: true, value: result.data as T };
      }
      const errors = result.error.issues.map((issue) => {
        const path = issue.path.length > 0 ? issue.path.join(".") : "(root)";
        return `${path}: ${issue.message}`;
      });
      return { ok: false, errors };
    },
  };
}

const SCHEMA_MAP_KEYWORDS = new Set(["properties", "definitions", "$defs", "dependentSchemas"]);
const SCHEMA_SINGLE_KEYWORDS = new Set([
  "additionalProperties",
  "additionalItems",
  "contains",
  "propertyNames",
  "not",
  "if",
  "then",
  "else",
  "unevaluatedProperties",
  "unevaluatedItems",
]);
const SCHEMA_ARRAY_KEYWORDS = new Set(["allOf", "anyOf", "oneOf", "prefixItems"]);

function validateStructuredSchemaProperty(key: string): void {
  if (key === "$async") {
    throw new StructuredAgentSchemaError("Async JSON schemas are not supported");
  }
  if (key === "$dynamicRef" || key === "$recursiveRef") {
    throw new StructuredAgentSchemaError("Dynamic JSON schema references are not supported");
  }
  if (key === "$ref") {
    throw new StructuredAgentSchemaError("JSON schema references are not supported");
  }
  if (key === "pattern" || key === "patternProperties") {
    throw new StructuredAgentSchemaError("Regex patterns in JSON schemas are not supported");
  }
}

function recordSchemaNode(depth: number, state: { nodes: number }): void {
  if (depth > MAX_STRUCTURED_SCHEMA_DEPTH) {
    throw new StructuredAgentSchemaError("JSON schema exceeds maximum depth");
  }
  state.nodes += 1;
  if (state.nodes > MAX_STRUCTURED_SCHEMA_NODES) {
    throw new StructuredAgentSchemaError("JSON schema exceeds maximum node count");
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function walkStructuredSchemaKeyword(
  key: string,
  entry: unknown,
  depth: number,
  state: { nodes: number },
): void {
  validateStructuredSchemaProperty(key);
  if (key === "dependencies" && isPlainRecord(entry)) {
    recordSchemaNode(depth, state);
    for (const depValue of Object.values(entry)) {
      walkStructuredJsonSchema(depValue, depth + 1, state, !Array.isArray(depValue));
    }
    return;
  }
  if (SCHEMA_MAP_KEYWORDS.has(key) && isPlainRecord(entry)) {
    recordSchemaNode(depth, state);
    for (const subschema of Object.values(entry)) {
      walkStructuredJsonSchema(subschema, depth + 1, state, true);
    }
    return;
  }
  if (SCHEMA_SINGLE_KEYWORDS.has(key) || (key === "items" && isPlainRecord(entry))) {
    walkStructuredJsonSchema(entry, depth, state, true);
    return;
  }
  if ((SCHEMA_ARRAY_KEYWORDS.has(key) || key === "items") && Array.isArray(entry)) {
    recordSchemaNode(depth, state);
    for (const subschema of entry) {
      walkStructuredJsonSchema(subschema, depth + 1, state, true);
    }
    return;
  }
  walkStructuredJsonSchema(entry, depth, state, false);
}

function walkStructuredJsonSchema(
  value: unknown,
  depth: number,
  state: { nodes: number },
  inSchemaPosition: boolean,
): void {
  if (depth > MAX_STRUCTURED_SCHEMA_DEPTH) {
    throw new StructuredAgentSchemaError("JSON schema exceeds maximum depth");
  }
  if (value === null || typeof value !== "object") {
    return;
  }
  recordSchemaNode(depth, state);
  if (Array.isArray(value)) {
    for (const item of value) {
      walkStructuredJsonSchema(item, depth + 1, state, false);
    }
    return;
  }
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (inSchemaPosition) {
      walkStructuredSchemaKeyword(key, entry, depth + 1, state);
    } else {
      walkStructuredJsonSchema(entry, depth + 1, state, false);
    }
  }
}

export function validateStructuredJsonSchema(schema: JsonSchema): void {
  if (!isPlainRecord(schema)) {
    throw new StructuredAgentSchemaError("JSON schema must be an object");
  }
  let serialized: string;
  try {
    serialized = JSON.stringify(schema);
  } catch {
    throw new StructuredAgentSchemaError("Invalid JSON schema");
  }
  if (Buffer.byteLength(serialized, "utf8") > MAX_STRUCTURED_SCHEMA_BYTES) {
    throw new StructuredAgentSchemaError("JSON schema exceeds maximum size");
  }
  walkStructuredJsonSchema(schema, 0, { nodes: 0 }, true);
}

export function prepareStructuredJsonSchemaValidator<T = unknown>(
  schema: JsonSchema,
): PreparedStructuredSchemaValidator<T> {
  return buildJsonSchemaValidator<T>(schema);
}

function buildJsonSchemaValidator<T>(schema: JsonSchema): SchemaValidator<T> {
  validateStructuredJsonSchema(schema);
  const AjvConstructor = Ajv as unknown as {
    new (options?: AjvOptions): {
      compile: (input: JsonSchema) => ((value: unknown) => unknown) & {
        errors?: ErrorObject[] | null;
        $async?: unknown;
      };
    };
  };
  const ajv = new AjvConstructor({ allErrors: true, strict: false, ownProperties: true });
  let validate: ((value: unknown) => unknown) & {
    errors?: ErrorObject[] | null;
    $async?: unknown;
  };
  try {
    validate = ajv.compile(schema);
  } catch {
    throw new StructuredAgentSchemaError("Invalid JSON schema");
  }
  if (validate.$async !== undefined) {
    throw new StructuredAgentSchemaError("Async JSON schemas are not supported");
  }
  return {
    jsonSchema: schema,
    validate: (value) => {
      const ok: unknown = validate(value);
      if (typeof ok !== "boolean") {
        if (ok !== null && typeof (ok as PromiseLike<unknown>).then === "function") {
          void Promise.resolve(ok).catch(() => undefined);
        }
        throw new StructuredAgentSchemaError("Async JSON schemas are not supported");
      }
      if (ok) {
        return { ok: true, value: value as T };
      }
      const errors = (validate.errors ?? []).map((error: ErrorObject) => {
        const path =
          error.instancePath && error.instancePath.length > 0 ? error.instancePath : "(root)";
        const message = error.message ?? "is invalid";
        return `${path}: ${message}`;
      });
      return { ok: false, errors };
    },
  };
}

function buildValidator<T>(
  schema: z.ZodType<T> | JsonSchema,
  schemaName: string,
): SchemaValidator<T> {
  if (isZodSchema(schema)) {
    return buildZodValidator(schema, schemaName);
  }
  return buildJsonSchemaValidator(schema);
}

function buildBasePrompt(prompt: string, jsonSchema: JsonSchema): string {
  const schemaText = JSON.stringify(jsonSchema, null, 2);
  return [
    prompt.trim(),
    "",
    "You must respond with JSON only that matches this JSON Schema:",
    schemaText,
  ].join("\n");
}

export function buildStructuredAgentResponsePrompt(options: {
  prompt: string;
  schema: z.ZodType | JsonSchema;
  schemaName?: string;
}): string {
  const validator = buildValidator(options.schema, options.schemaName ?? "Response");
  return buildBasePrompt(options.prompt, validator.jsonSchema);
}

function buildRetryPrompt(basePrompt: string, errors: string[]): string {
  const formattedErrors = errors.map((error) => `- ${error}`).join("\n");
  return [
    basePrompt,
    "",
    "Previous response was invalid with validation errors:",
    formattedErrors.length > 0 ? formattedErrors : "- Unknown validation error",
    "",
    "Respond again with JSON only that matches the schema.",
  ].join("\n");
}

function extractJsonFromMarkdown(text: string): string {
  const fencedMatch = text.match(/```(?:json)?\s*\n([\s\S]*?)\n```/);
  if (fencedMatch) {
    return fencedMatch[1].trim();
  }

  const extracted = extractFirstJsonSnippet(text);
  if (extracted) {
    return extracted;
  }

  return text.trim();
}

function tryParseJson(candidate: string): string | null {
  try {
    JSON.parse(candidate);
    return candidate;
  } catch {
    return null;
  }
}

function extractBalancedJsonCandidate(source: string, start: number): string | null {
  const open = source[start];
  const close = open === "{" ? "}" : "]";
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = start; i < source.length; i += 1) {
    const ch = source[i];

    if (inString) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      continue;
    }

    if (ch === open) {
      depth += 1;
      continue;
    }
    if (ch !== close) {
      continue;
    }
    depth -= 1;
    if (depth !== 0) {
      continue;
    }
    const candidate = source.slice(start, i + 1).trim();
    const parsed = tryParseJson(candidate);
    if (parsed !== null) {
      return parsed;
    }
  }

  return null;
}

function extractFirstJsonSnippet(text: string): string | null {
  const source = text.trim();
  if (!source) {
    return null;
  }

  // Try to find the first valid JSON object/array within a larger response.
  // This is intentionally provider-agnostic and improves resilience when models
  // add extra prose before/after the JSON.
  const startIndexes: number[] = [];
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === "{" || ch === "[") {
      startIndexes.push(i);
    }
  }

  for (const start of startIndexes) {
    const candidate = extractBalancedJsonCandidate(source, start);
    if (candidate !== null) {
      return candidate;
    }
  }

  return null;
}

function containsNonFiniteNumber(value: unknown): boolean {
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const current = stack.pop();
    if (typeof current === "number") {
      if (!Number.isFinite(current)) {
        return true;
      }
      continue;
    }
    if (current === null || typeof current !== "object") {
      continue;
    }
    if (Array.isArray(current)) {
      for (let i = 0; i < current.length; i += 1) {
        stack.push(current[i]);
      }
      continue;
    }
    for (const entry of Object.values(current as Record<string, unknown>)) {
      stack.push(entry);
    }
  }
  return false;
}

export async function getStructuredAgentResponse<T>(
  options: StructuredAgentResponseOptions<T>,
): Promise<T> {
  const {
    caller,
    prompt,
    schema,
    preparedValidator,
    maxRetries = 2,
    schemaName = "Response",
  } = options;
  const validator = preparedValidator ?? buildValidator(schema, schemaName);
  const basePrompt = buildBasePrompt(prompt, validator.jsonSchema);

  let attemptPrompt = basePrompt;
  let lastResponse = "";
  let lastErrors: string[] = [];

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const response = await caller(attemptPrompt);
    lastResponse = response;
    const jsonText = extractJsonFromMarkdown(response);

    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonText);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      lastErrors = [`Invalid JSON: ${message}`];
      if (attempt === maxRetries) {
        break;
      }
      attemptPrompt = buildRetryPrompt(basePrompt, lastErrors);
      continue;
    }

    if (containsNonFiniteNumber(parsed)) {
      lastErrors = ["Invalid JSON: numbers must be finite"];
      if (attempt === maxRetries) {
        break;
      }
      attemptPrompt = buildRetryPrompt(basePrompt, lastErrors);
      continue;
    }

    const validation = validator.validate(parsed);
    if (validation.ok) {
      return validation.value;
    }

    lastErrors = validation.errors;
    if (attempt === maxRetries) {
      break;
    }
    attemptPrompt = buildRetryPrompt(basePrompt, lastErrors);
  }

  throw new StructuredAgentResponseError("Agent response did not match the required JSON schema", {
    lastResponse,
    validationErrors: lastErrors,
  });
}

export async function raceWithDeadlineAndSignal<T>(
  promise: Promise<T>,
  deadlineMs: number,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<T> {
  void promise.catch(() => undefined);
  if (signal?.aborted) {
    throw new StructuredAgentAbortedError();
  }
  const remainingMs = deadlineMs - performance.now();
  if (remainingMs <= 0) {
    throw new StructuredAgentTimeoutError(timeoutMs);
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;
  try {
    const result = await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        const boundedDelay = Math.min(remainingMs, MAX_STRUCTURED_GENERATION_TIMEOUT_MS);
        timer = setTimeout(() => reject(new StructuredAgentTimeoutError(timeoutMs)), boundedDelay);
        if (signal) {
          onAbort = () => reject(new StructuredAgentAbortedError());
          signal.addEventListener("abort", onAbort, { once: true });
        }
      }),
    ]);
    if (signal?.aborted) {
      throw new StructuredAgentAbortedError();
    }
    if (deadlineMs - performance.now() <= 0) {
      throw new StructuredAgentTimeoutError(timeoutMs);
    }
    return result;
  } catch (error) {
    if (signal?.aborted || error instanceof StructuredAgentAbortedError) {
      throw new StructuredAgentAbortedError();
    }
    if (deadlineMs - performance.now() <= 0) {
      throw new StructuredAgentTimeoutError(timeoutMs);
    }
    throw error;
  } finally {
    clearTimeout(timer);
    if (signal && onAbort) {
      signal.removeEventListener("abort", onAbort);
    }
  }
}

async function cleanupAgentBounded(manager: AgentManager, agentId: string): Promise<void> {
  const cleanup = (async () => {
    try {
      await manager.closeAgent(agentId);
    } catch {
      // ignore cleanup errors
    } finally {
      await manager.deleteAgentState(agentId).catch(() => undefined);
    }
  })();
  void cleanup.catch(() => undefined);
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      cleanup,
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, CLEANUP_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export async function generateStructuredAgentResponse<T>(
  options: StructuredAgentGenerationOptions<T>,
): Promise<T> {
  const {
    manager,
    agentConfig,
    agentId,
    persistSession,
    prompt,
    schema,
    maxRetries,
    schemaName,
    signal,
  } = options;
  if (signal?.aborted) {
    throw new StructuredAgentAbortedError();
  }
  // Pre-compile before launching any provider so invalid or async schemas fail once up front.
  const preparedValidator =
    options.preparedValidator ?? buildValidator(schema, schemaName ?? "Response");
  const timeoutMs = clampStructuredGenerationTimeoutMs(options.timeoutMs);
  const deadline = options.deadlineMs ?? performance.now() + timeoutMs;

  if (signal?.aborted) {
    throw new StructuredAgentAbortedError();
  }
  if (deadline - performance.now() <= 0) {
    throw new StructuredAgentTimeoutError(timeoutMs);
  }

  const createPromise = manager.createAgent(agentConfig, agentId, {
    persistSession,
    workspaceId: undefined,
  });

  let agent: Awaited<ReturnType<AgentManager["createAgent"]>>;
  try {
    agent = await raceWithDeadlineAndSignal(createPromise, deadline, timeoutMs, signal);
  } catch (error) {
    // Attach cleanup directly from the losing path so both an already-fulfilled
    // and a late-fulfilling createPromise are reclaimed once.
    void createPromise.then(
      (created) => cleanupAgentBounded(manager, created.id),
      () => undefined,
    );
    throw error;
  }

  let stopped = false;
  try {
    const caller: AgentCaller = async (nextPrompt) => {
      if (signal?.aborted) {
        throw new StructuredAgentAbortedError();
      }
      if (stopped || deadline - performance.now() <= 0) {
        throw new StructuredAgentTimeoutError(timeoutMs);
      }
      const result = await manager.runAgent(agent.id, nextPrompt);
      if (typeof result.finalText === "string" && result.finalText.length > 0) {
        return result.finalText;
      }
      // Fallback for providers that may not populate finalText consistently.
      const lastAssistant = result.timeline.findLast((item) => item.type === "assistant_message");
      return lastAssistant?.text ?? "";
    };
    // One deadline covers creation and every retry, so a model that stalls or
    // keeps returning invalid JSON cannot extend the run past the bound.
    return await raceWithDeadlineAndSignal(
      getStructuredAgentResponse({
        caller,
        prompt,
        schema,
        preparedValidator,
        maxRetries,
        schemaName,
      }),
      deadline,
      timeoutMs,
      signal,
    );
  } catch (error) {
    stopped = true;
    throw error;
  } finally {
    stopped = true;
    await cleanupAgentBounded(manager, agent.id);
  }
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

export interface StructuredAgentGenerationResult<T> {
  data: T;
  provider: AgentProvider;
  model: string | null;
  attempts: StructuredGenerationAttempt[];
}

async function probeCandidateAvailability(params: {
  manager: AgentManager;
  candidate: StructuredGenerationProvider;
  deadline: number;
  effectiveTimeoutMs: number;
  signal?: AbortSignal;
}): Promise<{ ok: true } | { ok: false; skipped: boolean; error: string | null }> {
  const { manager, candidate, deadline, effectiveTimeoutMs, signal } = params;
  if (deadline - performance.now() <= 0) {
    return { ok: false, skipped: true, error: "structured generation deadline exceeded" };
  }
  try {
    const availabilityEntry = await raceWithDeadlineAndSignal(
      manager.getProviderAvailability(candidate.provider),
      deadline,
      effectiveTimeoutMs,
      signal,
    );
    if (!availabilityEntry.available) {
      return { ok: false, skipped: false, error: availabilityEntry.error ?? null };
    }
    return { ok: true };
  } catch (error) {
    if (error instanceof StructuredAgentAbortedError || signal?.aborted) {
      throw new StructuredAgentAbortedError();
    }
    if (error instanceof StructuredAgentTimeoutError) {
      return { ok: false, skipped: true, error: "structured generation deadline exceeded" };
    }
    throw error;
  }
}

function isNonRetryableStructuredError(error: unknown, signal?: AbortSignal): boolean {
  return (
    error instanceof StructuredAgentAbortedError ||
    error instanceof StructuredAgentSchemaError ||
    signal?.aborted === true
  );
}

function buildCandidateAgentConfig(
  candidate: StructuredGenerationProvider,
  cwd: string,
  agentConfigOverrides: StructuredAgentGenerationWithFallbackOptions<unknown>["agentConfigOverrides"],
): AgentSessionConfig {
  return {
    ...agentConfigOverrides,
    provider: candidate.provider,
    cwd,
    ...(candidate.model ? { model: candidate.model } : {}),
    ...(candidate.thinkingOptionId ? { thinkingOptionId: candidate.thinkingOptionId } : {}),
  };
}

function recordProbeFailure(params: {
  attempts: StructuredGenerationAttempt[];
  candidate: StructuredGenerationProvider;
  probe: { ok: false; skipped: boolean; error: string | null };
  available?: boolean;
  logger?: StructuredGenerationLogger;
  schemaName?: string;
}): void {
  const { attempts, candidate, probe, available = false, logger, schemaName } = params;
  attempts.push({
    provider: candidate.provider,
    model: candidate.model ?? null,
    available,
    error: probe.error,
    ...(probe.skipped ? { skipped: true } : {}),
  });
  logger?.warn(
    probe.skipped
      ? { provider: candidate.provider, model: candidate.model, schemaName }
      : {
          provider: candidate.provider,
          model: candidate.model,
          schemaName,
          reason: probe.error ?? "unavailable",
        },
    probe.skipped
      ? "Structured generation: deadline spent, skipping remaining provider"
      : "Structured generation: skipping unavailable provider",
  );
}

type FallbackCandidateOutcome<T> = { ok: true; data: T } | { ok: false; timedOut: boolean };

async function runFallbackCandidate<T>(params: {
  candidate: StructuredGenerationProvider;
  attempts: StructuredGenerationAttempt[];
  preparedValidator: PreparedStructuredSchemaValidator<T>;
  deadline: number;
  effectiveTimeoutMs: number;
  runStructured: (input: StructuredAgentGenerationOptions<T>) => Promise<T>;
  options: StructuredAgentGenerationWithFallbackOptions<T>;
}): Promise<FallbackCandidateOutcome<T>> {
  const {
    candidate,
    attempts,
    preparedValidator,
    deadline,
    effectiveTimeoutMs,
    runStructured,
    options,
  } = params;
  const {
    manager,
    cwd,
    prompt,
    schema,
    agentConfigOverrides,
    persistSession,
    maxRetries,
    schemaName,
    signal,
    logger,
  } = options;
  const probe = await probeCandidateAvailability({
    manager,
    candidate,
    deadline,
    effectiveTimeoutMs,
    signal,
  });
  if (!probe.ok) {
    recordProbeFailure({ attempts, candidate, probe, logger, schemaName });
    return { ok: false, timedOut: probe.skipped };
  }
  const remainingMs = deadline - performance.now();
  if (remainingMs <= 0) {
    recordProbeFailure({
      attempts,
      candidate,
      probe: { ok: false, skipped: true, error: "structured generation deadline exceeded" },
      available: true,
      logger,
      schemaName,
    });
    return { ok: false, timedOut: true };
  }
  try {
    const data = await runStructured({
      manager,
      prompt,
      schema,
      preparedValidator,
      maxRetries,
      schemaName,
      persistSession,
      timeoutMs: remainingMs,
      deadlineMs: deadline,
      signal,
      agentConfig: buildCandidateAgentConfig(candidate, cwd, agentConfigOverrides),
    });
    return { ok: true, data };
  } catch (error) {
    if (isNonRetryableStructuredError(error, signal)) {
      throw error instanceof StructuredAgentSchemaError ? error : new StructuredAgentAbortedError();
    }
    attempts.push({
      provider: candidate.provider,
      model: candidate.model ?? null,
      available: true,
      error: errorMessage(error),
    });
    logger?.warn(
      { err: error, provider: candidate.provider, model: candidate.model, schemaName },
      "Structured generation: provider failed",
    );
    return { ok: false, timedOut: error instanceof StructuredAgentTimeoutError };
  }
}

export async function generateStructuredAgentResponseWithFallbackResult<T>(
  options: StructuredAgentGenerationWithFallbackOptions<T>,
): Promise<StructuredAgentGenerationResult<T>> {
  const { schema, providers, schemaName, timeoutMs, deadlineMs, signal, logger, runner } = options;
  if (signal?.aborted) {
    throw new StructuredAgentAbortedError();
  }
  // Pre-compile schema once before probing or launching any provider.
  const preparedValidator =
    options.preparedValidator ?? buildValidator(schema, schemaName ?? "Response");
  if (providers.length === 0) {
    throw new StructuredAgentFallbackError([]);
  }
  // One shared deadline across the whole waterfall so an outage or hang does
  // not multiply the wait across every fallback candidate.
  const effectiveTimeoutMs = clampStructuredGenerationTimeoutMs(timeoutMs);
  const deadline = deadlineMs ?? performance.now() + effectiveTimeoutMs;
  const runStructured =
    runner ??
    ((input: StructuredAgentGenerationOptions<T>) => generateStructuredAgentResponse<T>(input));
  const attempts: StructuredGenerationAttempt[] = [];
  let sawTimeout = false;

  for (const candidate of providers) {
    if (signal?.aborted) {
      throw new StructuredAgentAbortedError();
    }
    const outcome = await runFallbackCandidate({
      candidate,
      attempts,
      preparedValidator,
      deadline,
      effectiveTimeoutMs,
      runStructured,
      options,
    });
    if (outcome.ok) {
      if (attempts.length > 0) {
        logger?.info(
          {
            provider: candidate.provider,
            model: candidate.model,
            schemaName,
            priorAttempts: attempts,
          },
          "Structured generation: succeeded after fallback",
        );
      }
      return {
        data: outcome.data,
        provider: candidate.provider,
        model: candidate.model ?? null,
        attempts,
      };
    }
    if (outcome.timedOut) sawTimeout = true;
  }

  throw new StructuredAgentFallbackError(attempts, {
    timedOut: sawTimeout && deadline - performance.now() <= 0,
  });
}

export async function generateStructuredAgentResponseWithFallback<T>(
  options: StructuredAgentGenerationWithFallbackOptions<T>,
): Promise<T> {
  const result = await generateStructuredAgentResponseWithFallbackResult(options);
  return result.data;
}
