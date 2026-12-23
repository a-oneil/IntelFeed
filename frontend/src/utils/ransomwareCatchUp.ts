/**
 * Watchlist alerts for ransomware disclosures that arrived while no tab was open.
 *
 * The live alert is a toast pushed over the events connection, so it only reaches a tab that is open at that moment. On each (re)connect the app asks for watched disclosures stored since the account was last told, and shows those the same way. "Last told" is `user.settings.ransomware_alerts_seen_at`, on the account rather than in localStorage, so reading the alerts on one device settles them on the others.
 */

/** Key in `user.settings`: ISO time of the newest disclosure alert this account has been shown. */
export const RANSOMWARE_SEEN_KEY = "ransomware_alerts_seen_at";

/** Disclosures shown as their own toast before the rest are folded into one count. */
export const CATCH_UP_MAX_TOASTS = 3;

/** How far back a catch-up looks, however old the marker is. */
export const CATCH_UP_MAX_DAYS = 7;

export const RANSOMWARE_PAGE = "/workbench/ransomware";

export interface CatchUpDisclosure {
  id: string;
  victim_name: string | null;
  group_name: string | null;
  watch_reason?: string | null;
  created_at?: string | null;
}

/**
 * The `created_after` to ask the server for, or null when this account has no marker yet.
 *
 * No marker means the first run: nothing is replayed and the marker starts at now. An old marker is capped to the last few days so a long absence doesn't open with a wall of history.
 */
export function catchUpSince(marker: unknown, now: Date): string | null {
  if (typeof marker !== "string") return null;
  const seen = Date.parse(marker);
  if (Number.isNaN(seen)) return null;
  const floor = now.getTime() - CATCH_UP_MAX_DAYS * 24 * 60 * 60 * 1000;
  return new Date(Math.max(seen, floor)).toISOString();
}

/** The later of two ISO times; unparseable values lose. */
export function laterOf(a: unknown, b: unknown): string | null {
  const ta = typeof a === "string" ? Date.parse(a) : NaN;
  const tb = typeof b === "string" ? Date.parse(b) : NaN;
  if (Number.isNaN(ta) && Number.isNaN(tb)) return null;
  if (Number.isNaN(tb)) return a as string;
  if (Number.isNaN(ta)) return b as string;
  return ta >= tb ? (a as string) : (b as string);
}

export interface CatchUpPlan {
  /** Shown one toast each, newest first. */
  toasts: CatchUpDisclosure[];
  /** How many more there are, shown as a single toast linking to the Ransomware page. */
  more: number;
  /** The marker to store: the newest arrival covered, never earlier than the current marker. */
  seenAt: string | null;
}

/**
 * Decide what a catch-up shows.
 *
 * @param items the newest watched disclosures stored after the marker, newest first
 * @param total how many there are in all (the list may be one page of them)
 * @param marker the current marker
 */
export function planCatchUp(
  items: CatchUpDisclosure[],
  total: number,
  marker: string | null,
  maxToasts: number = CATCH_UP_MAX_TOASTS,
): CatchUpPlan {
  const seen = new Set<string>();
  const unique = items.filter((d) => (seen.has(d.id) ? false : (seen.add(d.id), true)));
  const toasts = unique.slice(0, maxToasts);
  const more = Math.max(total, unique.length) - toasts.length;
  // Everything after the marker is accounted for, by its own toast or by the count, so the marker moves to the newest arrival.
  const seenAt = unique.reduce<string | null>((latest, d) => laterOf(latest, d.created_at), marker);
  return { toasts, more, seenAt };
}

/** The toast text for one disclosure: the same words for a live alert and a caught-up one. */
export function disclosureToastText(d: { victim_name?: string | null; group_name?: string | null }): string {
  const who = d.victim_name || "An organization";
  const grp = d.group_name ? ` by ${d.group_name}` : "";
  return `Leak-site hit: ${who} posted${grp}`;
}

/** One toast per disclosure, whichever path reports it first. */
export function disclosureToastId(disclosureId: string): string {
  return `ransomware-disclosure-${disclosureId}`;
}
