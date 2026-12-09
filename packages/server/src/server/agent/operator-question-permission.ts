import type { AgentPermissionRequest } from "./agent-sdk-types.js";

/** Operator questions must remain on the operator-facing permission path. */
export function isOperatorQuestionPermission(
  request: Pick<AgentPermissionRequest, "id" | "kind" | "name" | "metadata">,
): boolean {
  if (
    request.kind === "question" ||
    request.id.startsWith("elicitation:") ||
    request.name === "ask_question"
  ) {
    return true;
  }
  // Older persisted ACP chooser requests have a UUID and kind=tool. Their
  // duplicate allow kinds distinguish them from ordinary tool approvals.
  const options = request.metadata?.options;
  if (!Array.isArray(options)) return false;
  const allowKinds = new Set<string>();
  for (const option of options) {
    if (!option || typeof option !== "object" || !("kind" in option)) continue;
    const kind = option.kind;
    if (kind !== "allow_once" && kind !== "allow_always") continue;
    if (allowKinds.has(kind)) return true;
    allowKinds.add(kind);
  }
  return false;
}
