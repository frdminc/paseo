export type OrderIntent =
  | { kind: "pinned" | "workspaces"; moved: string; before: string[]; after: string[] }
  | { kind: "tabs"; workspaceKey: string; paneId: string; movedTabId: string }
  | {
      kind: "sidebar";
      section: "header" | "footer";
      moved: string;
      before: string[];
      after: string[];
    };

const listeners = new Set<(intent: OrderIntent) => void>();
const beforeListeners = new Set<(intent: OrderIntent) => void>();
let gestureDepth = 0;
export function isOrderGesture(): boolean {
  return gestureDepth > 0;
}
export function observeOrderIntents(
  listener: (intent: OrderIntent) => void,
  options?: { before?: (intent: OrderIntent) => void },
): () => void {
  listeners.add(listener);
  const before = options?.before;
  if (before) beforeListeners.add(before);
  return () => {
    listeners.delete(listener);
    if (before) beforeListeners.delete(before);
  };
}
/** Directory reconciliation and remote application never enter the gesture boundary. */
export function performOrderGesture(intent: OrderIntent, action: () => void): void {
  for (const listener of beforeListeners) listener(intent);
  gestureDepth++;
  try {
    action();
  } finally {
    gestureDepth--;
  }
  for (const listener of listeners) listener(intent);
}

export interface OrderError {
  kind: "unsupported" | "unsupportedSidebar" | "failed" | "conflict" | "removed" | "permissionLost";
  detail?: string;
}
const errorListeners = new Set<(error: OrderError) => void>();
export function observeOrderErrors(listener: (error: OrderError) => void): () => void {
  errorListeners.add(listener);
  return () => {
    errorListeners.delete(listener);
  };
}
export function reportOrderError(error: OrderError): void {
  for (const listener of errorListeners) listener(error);
}
