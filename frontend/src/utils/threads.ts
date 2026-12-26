import type { Entry, PriorityQueueRow, ReadingListRow, StoryThread } from "@/api/types";

/** A row the server placed: one of the Priority Queue's, or one of the reading list's (whose score can be absent). */
type PlacedRow = Pick<PriorityQueueRow | ReadingListRow, "kind" | "score" | "entry" | "thread" | "absorbed_entry_ids">;
import type { DisplayItemWithDividers } from "./dayDividers";
import { groupConsecutiveEntries, type DisplayItem, type SingleItem } from "./groupEntries";

/** A story-thread row slotted into a list of entries. */
export interface ThreadItem {
  type: "thread";
  thread: StoryThread;
  /** The row's 0–10 score, its best article's (read or not). Null when the story has none to show. */
  score: number | null;
  /** Members the row absorbed (kept out of the list as standalone entries). */
  memberIds: string[];
  key: string;
}

export type QueueItem = DisplayItemWithDividers | ThreadItem;

/** The row's one-line summary, e.g. "11 outlets · 23 articles · 6 new". */
export function threadSummaryLine(thread: StoryThread): string {
  const parts = [
    `${thread.source_count} outlet${thread.source_count === 1 ? "" : "s"}`,
    `${thread.entry_count} article${thread.entry_count === 1 ? "" : "s"}`,
  ];
  const fresh = thread.unread_beats ?? 0;
  if (fresh > 0) parts.push(`${fresh} new`);
  if (thread.echo_count > 0) parts.push(`${thread.echo_count} grouped`);
  return parts.join(" · ");
}

/**
 * Render the server's ranked rows as list items, in the order they came.
 *
 * The ranking (where a thread sits, which entries it absorbed) is decided by the server (GET /api/entries/reading-list, priority sort), so nothing here reorders anything. The only work left is presentational: consecutive CVE entries from one feed collapse into a group, and a thread row between them ends a run rather than being grouped across. `flatIndex` stays an index into the entry-only stream, which is what keyboard navigation and range selection count in.
 */
export function queueItems(rows: PlacedRow[]): (DisplayItem | ThreadItem)[] {
  const out: (DisplayItem | ThreadItem)[] = [];
  let run: Entry[] = [];
  let runStart = 0;
  let entriesSeen = 0;

  const flushRun = () => {
    if (run.length === 0) return;
    for (const item of groupConsecutiveEntries(run)) {
      out.push({ ...item, flatIndex: item.flatIndex + runStart });
    }
    run = [];
  };

  for (const row of rows) {
    if (row.kind === "thread") {
      if (!row.thread) continue;
      flushRun();
      out.push({
        type: "thread",
        thread: row.thread,
        score: row.score,
        memberIds: row.absorbed_entry_ids,
        key: `thread-${row.thread.id}`,
      });
      continue;
    }
    if (!row.entry) continue;
    if (run.length === 0) runStart = entriesSeen;
    run.push({ ...row.entry, priority_score: row.score });
    entriesSeen++;
  }
  flushRun();
  return out;
}

/** A magazine-grid item: one card per entry, one card per story thread. */
export type MagazineItem = SingleItem | ThreadItem;

/**
 * Render the server's Priority Queue rows as magazine cards, in the order they came.
 *
 * A thread gets a card of its own here rather than a badge on another card: the endpoint drops every article a thread absorbed, so a grid built from the entry stream alone would lose the thread *and* its coverage — a 23-article story would contribute no cards at all.
 *
 * Deliberately not `queueItems()` with its groups flattened. Magazine view does not collapse consecutive CVE entries (one card per entry), so reusing that loop would mean undoing the grouping it had just done. `flatIndex` still counts the entry-only stream, which is what shift-range selection indexes into.
 */
export function magazineQueueItems(rows: PlacedRow[]): MagazineItem[] {
  const out: MagazineItem[] = [];
  let entriesSeen = 0;

  for (const row of rows) {
    if (row.kind === "thread") {
      if (!row.thread) continue;
      out.push({
        type: "thread",
        thread: row.thread,
        score: row.score,
        memberIds: row.absorbed_entry_ids,
        key: `thread-${row.thread.id}`,
      });
      continue;
    }
    if (!row.entry) continue;
    out.push({ type: "single", entry: { ...row.entry, priority_score: row.score }, flatIndex: entriesSeen });
    entriesSeen++;
  }
  return out;
}

/** A story as a row in an ordinary list (not the Priority Queue): ranked by its best article's score, absorbing no articles. */
export function threadListItem(thread: StoryThread): ThreadItem {
  return {
    type: "thread",
    thread,
    // A stored 0 means no signal fired on any of its articles, which reads as no score.
    score: thread.top_score || null,
    memberIds: [],
    key: `thread-${thread.id}`,
  };
}

function itemTime(item: { type: string; entry?: Entry; entries?: Entry[] }): number | null {
  const iso = item.type === "single" ? item.entry?.published_at : item.entries?.[0]?.published_at;
  const t = iso ? Date.parse(iso) : NaN;
  return Number.isNaN(t) ? null : t;
}

function threadTime(thread: StoryThread): number | null {
  const t = thread.last_seen ? Date.parse(thread.last_seen) : NaN;
  return Number.isNaN(t) ? null : t;
}

/**
 * Place stories among a list's articles by date: a story sits where its newest article would (`last_seen`), the way Starred and Bookmarked list starred and bookmarked stories beside starred and bookmarked articles.
 *
 * `items` are taken to be in `order` already; their order is never changed. With any other sort (`order` null) there is no date to interleave by, so the stories lead the list. Undated rows go last.
 */
export function interleaveThreadsByDate<T extends { type: string; entry?: Entry; entries?: Entry[] }>(
  items: T[],
  threads: StoryThread[],
  order: "newest" | "oldest" | null,
): (T | ThreadItem)[] {
  if (threads.length === 0) return items;
  const rows = threads.map(threadListItem);
  if (order == null) return [...rows, ...items];

  const sign = order === "newest" ? -1 : 1;
  // Undated sorts after every dated row in both directions.
  const cmp = (a: number | null, b: number | null) => {
    if (a == null && b == null) return 0;
    if (a == null) return 1;
    if (b == null) return -1;
    return sign * (a - b);
  };
  const sortedRows = rows
    .map((row) => ({ row, t: threadTime(row.thread) }))
    .sort((a, b) => cmp(a.t, b.t));

  const out: (T | ThreadItem)[] = [];
  let r = 0;
  for (const item of items) {
    const t = itemTime(item);
    // A story goes ahead of the first article it is newer than (or older than, oldest-first); ties keep the article first.
    while (r < sortedRows.length && cmp(sortedRows[r].t, t) < 0) out.push(sortedRows[r++].row);
    out.push(item);
  }
  while (r < sortedRows.length) out.push(sortedRows[r++].row);
  return out;
}

/** How many articles in a story are new to the reader. An unread re-report of an article already read is not: the unread list and its counts leave it out. */
export function storyUnread(thread: Pick<StoryThread, "unread_beats" | "unread_count">): number {
  return thread.unread_beats ?? thread.unread_count;
}
