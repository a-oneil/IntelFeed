import type { ThreadBeat, ThreadEntity, ThreadMember } from "@/api/types";

/** Epoch ms of the Monday (UTC) that starts the week `iso` falls in, or null for no date. */
export function weekStart(iso: string | null | undefined): number | null {
  const t = iso ? Date.parse(iso) : NaN;
  if (Number.isNaN(t)) return null;
  const d = new Date(t);
  const sinceMonday = (d.getUTCDay() + 6) % 7;
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - sinceMonday);
}

const WEEK_MS = 7 * 24 * 60 * 60 * 1000;
const weekFmt = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", timeZone: "UTC" });

/** "Dec 7" for the week starting at `start` (epoch ms, UTC). */
export function weekLabel(start: number): string {
  return weekFmt.format(new Date(start));
}

export interface CoverageWeek {
  start: number;
  label: string;
  /** Articles published that week, re-reports included. */
  count: number;
  /** A timeline entry is dated in this week. */
  hasEntry: boolean;
}

/**
 * Articles per week across the story's whole run, empty weeks included, with the weeks the timeline covers marked. Drawn above the timeline so a timeline that stops early is visible as weeks of coverage with no entry.
 */
export function coverageWeeks(members: ThreadMember[], beats: ThreadBeat[]): CoverageWeek[] {
  const counts = new Map<number, number>();
  for (const m of members) {
    const w = weekStart(m.published_at);
    if (w != null) counts.set(w, (counts.get(w) ?? 0) + 1);
  }
  if (counts.size === 0) return [];
  const marked = new Set<number>();
  for (const b of beats) {
    const w = weekStart(b.occurred_at);
    if (w != null) marked.add(w);
  }
  const first = Math.min(...counts.keys());
  const last = Math.max(...counts.keys());
  const out: CoverageWeek[] = [];
  for (let w = first; w <= last; w += WEEK_MS) {
    out.push({ start: w, label: weekLabel(w), count: counts.get(w) ?? 0, hasEntry: marked.has(w) });
  }
  return out;
}

export interface MemberWeek {
  /** Null holds the undated articles. */
  start: number | null;
  members: ThreadMember[];
  unread: number;
}

/** Articles grouped by the week they were published, newest week first and newest article first inside each. Undated articles go last. */
export function membersByWeek(members: ThreadMember[]): MemberWeek[] {
  const groups = new Map<number | null, ThreadMember[]>();
  for (const m of members) {
    const w = weekStart(m.published_at);
    const list = groups.get(w) ?? [];
    list.push(m);
    groups.set(w, list);
  }
  const time = (m: ThreadMember) => (m.published_at ? Date.parse(m.published_at) : 0);
  return [...groups.entries()]
    .sort(([a], [b]) => (b ?? -Infinity) - (a ?? -Infinity))
    .map(([start, list]) => ({
      start,
      members: [...list].sort((a, b) => time(b) - time(a)),
      unread: list.filter((m) => !m.is_read).length,
    }));
}

/** Strongest first; an article with no score sorts last, and the newer of two equals leads. */
export function byStrength(members: ThreadMember[]): ThreadMember[] {
  return [...members].sort(
    (a, b) =>
      (b.priority_score ?? -1) - (a.priority_score ?? -1) ||
      (b.published_at ?? "").localeCompare(a.published_at ?? ""),
  );
}

/** By outlet name, newest first within an outlet. */
export function byOutlet(members: ThreadMember[]): ThreadMember[] {
  const outlet = (m: ThreadMember) => (m.source ?? m.feed_title ?? "").toLowerCase();
  return [...members].sort(
    (a, b) => outlet(a).localeCompare(outlet(b)) || (b.published_at ?? "").localeCompare(a.published_at ?? ""),
  );
}

/** Re-reports keyed by the article they repeat. */
export function echoesByOriginal(members: ThreadMember[]): Map<string, ThreadMember[]> {
  const out = new Map<string, ThreadMember[]>();
  for (const m of members) {
    if (m.role !== "echo" || !m.duplicate_of_entry_id) continue;
    const list = out.get(m.duplicate_of_entry_id) ?? [];
    list.push(m);
    out.set(m.duplicate_of_entry_id, list);
  }
  return out;
}

// Who and what the story is about come before the products and techniques it touches.
const CHIP_TYPE_RANK = ["threat_actor", "malware", "cve", "tool"];

/** The header's entity chips: actors, malware, CVEs and tools first, each group in the order the server sent (most-mentioned first). */
export function orderedChips(entities: ThreadEntity[]): ThreadEntity[] {
  const rank = (e: ThreadEntity) => {
    const i = CHIP_TYPE_RANK.indexOf(e.entity_type);
    return i < 0 ? CHIP_TYPE_RANK.length : i;
  };
  return entities
    .map((e, i) => ({ e, i }))
    .sort((a, b) => rank(a.e) - rank(b.e) || a.i - b.i)
    .map(({ e }) => e);
}

/** Articles (not re-reports) that joined the story after its timeline was written. */
export function joinedSince(members: ThreadMember[], narratedAt: string | null): ThreadMember[] {
  const written = narratedAt ? Date.parse(narratedAt) : NaN;
  if (Number.isNaN(written)) return [];
  return members.filter((m) => {
    if (m.role === "echo") return false;
    const joined = Date.parse(m.added_at ?? m.published_at ?? "");
    return !Number.isNaN(joined) && joined > written;
  });
}
