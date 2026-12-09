import type { AgentPermissionRequest } from "./agent-sdk-types.js";

/** Operator questions must remain on the operator-facing permission path. */
export function isOperatorQuestionPermission(
  request: Pick<AgentPermissionRequest, "id" | "kind" | "name">,
): boolean {
  return (
    request.kind === "question" ||
    request.id.startsWith("elicitation:") ||
    request.name === "ask_question"
  );
}
