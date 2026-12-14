/**
 * Where "previous"/"next" lands when moving between articles.
 *
 * List order is tried first, but it isn't always enough: with auto-read on, a Hide-Read list drops each article the moment you move off it, so the one you just came from is no longer in the list and index math has nothing to step back to. The visit trail (the order entries were actually opened in) covers that case, so j/k and the reader's prev/next keep working after an article has been marked read and removed from the list.
 */
export function adjacentEntryId(
  direction: "prev" | "next",
  currentId: string | null,
  navIds: string[],
  trail: string[],
  trailIndex: number,
): string | null {
  if (!currentId) return null;

  const listIdx = navIds.indexOf(currentId);
  if (listIdx !== -1) {
    const fromList = navIds[direction === "next" ? listIdx + 1 : listIdx - 1];
    if (fromList) return fromList;
  }

  const trailIdx = trail[trailIndex] === currentId ? trailIndex : trail.lastIndexOf(currentId);
  if (trailIdx === -1) return null;
  return trail[direction === "next" ? trailIdx + 1 : trailIdx - 1] ?? null;
}

const THREAD_KEY_PREFIX = "thread:";

/** A story thread's place in `readerNavKeys`, which otherwise holds article ids. */
export function threadNavKey(slug: string): string {
  return THREAD_KEY_PREFIX + slug;
}

/** What a `readerNavKeys` entry points at. */
export function parseNavKey(key: string): { kind: "entry"; id: string } | { kind: "thread"; slug: string } {
  return key.startsWith(THREAD_KEY_PREFIX)
    ? { kind: "thread", slug: key.slice(THREAD_KEY_PREFIX.length) }
    : { kind: "entry", id: key };
}

/** The `readerNavKeys` neighbour of what's open (an article id or `thread:<slug>`), or null when it isn't in the list or is at that end of it. */
export function adjacentNavKey(direction: "prev" | "next", currentKey: string | null, keys: string[]): string | null {
  if (!currentKey) return null;
  const idx = keys.indexOf(currentKey);
  if (idx === -1) return null;
  return keys[direction === "next" ? idx + 1 : idx - 1] ?? null;
}
