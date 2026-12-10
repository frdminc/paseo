import type { OperatorCreateAttestation } from "./messages.js";

const AGENT_CONFIG_KEYS = [
  "provider",
  "cwd",
  "title",
  "modeId",
  "model",
  "thinkingOptionId",
  "providerOptions",
  "featureValues",
  "env",
  "mcpServers",
  "toolPolicy",
  "systemPrompt",
] as const;

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : sortJsonValue(item)));
  }
  if (!value || typeof value !== "object") {
    return value;
  }
  const sorted: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value).sort(([a], [b]) => a.localeCompare(b))) {
    if (entry !== undefined && typeof entry !== "function") {
      sorted[key] = sortJsonValue(entry);
    }
  }
  return sorted;
}

/** Deterministic canonical JSON serialization shared by desktop signer and daemon verifier. */
export function canonicalizeOperatorCreateValue(value: unknown): string {
  return JSON.stringify(sortJsonValue(value));
}

function normalizeAgentConfig(record: Record<string, unknown>): Record<string, unknown> {
  const nested =
    record.config && typeof record.config === "object" && !Array.isArray(record.config)
      ? (record.config as Record<string, unknown>)
      : {};
  const merged: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(nested)) {
    if (val !== undefined && typeof val !== "function") {
      merged[key] = val;
    }
  }
  for (const key of AGENT_CONFIG_KEYS) {
    if (merged[key] === undefined && record[key] !== undefined) {
      merged[key] = record[key];
    }
  }
  return merged;
}

function normalizeAgentIntent(record: Record<string, unknown>): Record<string, unknown> {
  return {
    config: normalizeAgentConfig(record),
    ...(record.workspaceId !== undefined ? { workspaceId: record.workspaceId } : {}),
    ...(record.initialPrompt !== undefined ? { initialPrompt: record.initialPrompt } : {}),
    ...(record.title !== undefined ? { title: record.title } : {}),
    ...(record.metadata !== undefined ? { metadata: record.metadata } : {}),
    ...(record.background !== undefined ? { background: record.background } : {}),
  };
}

/**
 * Canonical JSON representation of the security-relevant create request body
 * (`config`, `source`, `initialPrompt`, `metadata`, `workspaceId`, etc.).
 * Normalized across flat and nested `config` forms so renderer and daemon compute identical digests.
 */
export function canonicalOperatorCreateRequestBody(
  target: OperatorCreateAttestation["target"],
  request: Record<string, unknown>,
): string {
  if (target === "agent") {
    return canonicalizeOperatorCreateValue({
      target: "agent",
      ...normalizeAgentIntent(request),
    });
  }
  const agent =
    request.agent && typeof request.agent === "object" && !Array.isArray(request.agent)
      ? normalizeAgentIntent(request.agent as Record<string, unknown>)
      : null;
  return canonicalizeOperatorCreateValue({
    target: "workspace",
    ...(request.source !== undefined ? { source: request.source } : {}),
    ...(request.workspaceId !== undefined ? { workspaceId: request.workspaceId } : {}),
    ...(request.title !== undefined ? { title: request.title } : {}),
    ...(request.metadata !== undefined ? { metadata: request.metadata } : {}),
    ...(request.background !== undefined ? { background: request.background } : {}),
    ...(agent ? { agent } : {}),
  });
}

/** Stable field order shared by the desktop signer and daemon verifier. */
export function operatorCreateAttestationPayload(
  attestation: Omit<OperatorCreateAttestation, "signature">,
): string {
  return JSON.stringify([
    attestation.version,
    attestation.target,
    attestation.actionId,
    attestation.uiSessionId,
    attestation.draftId,
    attestation.workspaceId ?? null,
    attestation.idempotencyKey,
    attestation.intentDigest,
    attestation.issuedAt,
  ]);
}
