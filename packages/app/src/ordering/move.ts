export type OrderAnchor = { before: string } | { after: string } | { kind: "end" };
export interface OrderMove {
  moved: string;
  anchor: OrderAnchor;
  alternatives: OrderAnchor[];
  initialOrder: string[];
  crossed?: string[];
}
export interface CreateOrderMoveInput {
  moved: string;
  order: readonly string[];
  before?: readonly string[];
}
function computeCrossedKeys(
  moved: string,
  dedupedOrder: readonly string[],
  before: readonly string[] | undefined,
): string[] | undefined {
  if (before === undefined || !dedupedOrder.includes(moved)) return undefined;
  const dedupedBefore = [...new Set(before)];
  const orderSet = new Set(dedupedOrder);
  const beforeSet = new Set(dedupedBefore);
  const commonBefore = dedupedBefore.filter((key) => orderSet.has(key));
  const commonOrder = dedupedOrder.filter((key) => beforeSet.has(key));
  const oldIndex = commonBefore.indexOf(moved);
  const newIndex = commonOrder.indexOf(moved);
  if (oldIndex < 0 || newIndex < 0) return undefined;
  if (oldIndex < newIndex) return commonOrder.slice(oldIndex, newIndex);
  if (newIndex < oldIndex) return commonOrder.slice(newIndex + 1, oldIndex + 1);
  return [];
}

export function createOrderMove({ moved, order, before }: CreateOrderMoveInput): OrderMove {
  const dedupedOrder = [...new Set(order)];
  const index = dedupedOrder.indexOf(moved);
  const anchors: OrderAnchor[] = [];
  for (let distance = 1; distance < dedupedOrder.length; distance++) {
    const next = dedupedOrder[index + distance];
    const previous = dedupedOrder[index - distance];
    if (next !== undefined) anchors.push({ before: next });
    if (previous !== undefined) anchors.push({ after: previous });
  }
  const crossed = computeCrossedKeys(moved, dedupedOrder, before);
  return {
    moved,
    initialOrder: dedupedOrder,
    anchor: anchors[0] ?? { kind: "end" },
    alternatives: anchors.slice(1),
    ...(crossed !== undefined ? { crossed } : {}),
  };
}
function insertAtAnchor(next: string[], item: string, anchor: OrderAnchor): boolean {
  if ("kind" in anchor) return false;
  const key = "before" in anchor ? anchor.before : anchor.after;
  const index = next.indexOf(key);
  if (index < 0) return false;
  next.splice(index + ("after" in anchor ? 1 : 0), 0, item);
  return true;
}

function unpersistedNeighborSpan(
  initialOrder: readonly string[],
  moved: string,
  persisted: ReadonlySet<string>,
): string[] {
  const index = initialOrder.indexOf(moved);
  if (index < 0) return [];
  let left = index - 1;
  while (left >= 0 && !persisted.has(initialOrder[left]!)) left--;
  let right = index + 1;
  while (right < initialOrder.length && !persisted.has(initialOrder[right]!)) right++;
  return initialOrder.slice(left + 1, right).filter((key) => key !== moved && !persisted.has(key));
}

/**
 * Materialize crossed unpersisted peers from `move.initialOrder` in their relative
 * positions around already-persisted keys so dragging past or between newly opened
 * items converges on every client without seeding untouched peers.
 */
function seedPeersFromInitialOrder(
  next: string[],
  initialOrder: readonly string[],
  seedSet: ReadonlySet<string>,
  fallbackIndex: number,
): void {
  if (seedSet.size === 0) return;
  const persisted = new Set(next);
  const landmarks: string[] = [];
  const seen = new Set<string>();
  for (const key of initialOrder) {
    if (!seen.has(key) && (persisted.has(key) || seedSet.has(key))) {
      seen.add(key);
      landmarks.push(key);
    }
  }
  const landmarkPersisted = new Set(landmarks.filter((peer) => persisted.has(peer)));
  if (landmarkPersisted.size === 0) {
    const unpersisted = landmarks.filter((peer) => !persisted.has(peer));
    const index = fallbackIndex >= 0 ? fallbackIndex : next.length;
    next.splice(index, 0, ...unpersisted);
    return;
  }
  const leading: string[] = [];
  let insertAfter = -1;
  for (const peer of landmarks) {
    if (persisted.has(peer)) {
      if (leading.length > 0) {
        const position = next.findIndex((candidate) => landmarkPersisted.has(candidate));
        next.splice(position, 0, ...leading);
        insertAfter = position + leading.length - 1;
        leading.length = 0;
      }
      insertAfter = Math.max(insertAfter, next.indexOf(peer));
      continue;
    }
    persisted.add(peer);
    if (insertAfter < 0) {
      leading.push(peer);
    } else {
      const position = insertAfter + 1;
      next.splice(position, 0, peer);
      insertAfter = position;
    }
  }
}

export function applyOrderMove(
  order: readonly string[],
  move: OrderMove,
  available?: ReadonlySet<string>,
): string[] {
  const movedOldIndex = order.indexOf(move.moved);
  const next = order.filter((key) => key !== move.moved);
  if (available !== undefined) {
    const persisted = new Set(next);
    const candidates =
      move.crossed ?? unpersistedNeighborSpan(move.initialOrder, move.moved, persisted);
    const seedSet = new Set(
      candidates.filter((key) => key !== move.moved && available.has(key) && !persisted.has(key)),
    );
    seedPeersFromInitialOrder(next, move.initialOrder, seedSet, movedOldIndex);
  }
  for (const anchor of [move.anchor, ...move.alternatives]) {
    if ("kind" in anchor) break;
    if (insertAtAnchor(next, move.moved, anchor)) return next;
  }
  // When no persisted or crossed landmark matches in next, materialize the primary anchor if available.
  const anchor = move.anchor;
  if ("before" in anchor && (available === undefined || available.has(anchor.before))) {
    next.push(move.moved, anchor.before);
  } else if ("after" in anchor && (available === undefined || available.has(anchor.after))) {
    next.push(anchor.after, move.moved);
  } else {
    next.push(move.moved);
  }
  return next;
}
