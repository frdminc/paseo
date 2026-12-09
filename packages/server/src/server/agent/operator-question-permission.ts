import type { AgentPermissionRequest } from "./agent-sdk-types.js";

/** Operator questions must remain on the operator-facing permission path. */
export function isOperatorQuestionPermission(
  request: Pick<AgentPermissionRequest, "id" | "kind" | "name" | "title" | "metadata">,
): boolean {
  const questionName = (value: string | undefined) => {
    const normalized = value?.replace(/[\s_-]/g, "").toLowerCase();
    return normalized === "askquestion" || normalized === "askuserquestion";
  };
  if (
    request.kind === "question" ||
    request.id.startsWith("elicitation:") ||
    questionName(request.name) ||
    questionName(request.title)
  ) {
    return true;
  }
  // ACP chooser requests keep kind=tool for the operator UI's action buttons.
  // The duplicate allow kinds also identify older persisted chooser requests.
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
