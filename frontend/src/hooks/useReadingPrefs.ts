import { useEffect } from "react";
import { useAuthStore } from "@/stores/authStore";
import { useUIStore } from "@/stores/uiStore";
import { DEFAULT_QUERY_LANGUAGE, isQueryLanguage, type QueryLanguage } from "@/utils/queryLanguage";
import { FONT_DEFAULTS, applyFonts, isRoleFont } from "@/utils/fonts";
import api from "@/api/client";
import type { User } from "@/api/types";

export type ReaderFontSize = 13 | 14 | 15 | 16 | 18 | 20;
export type ReaderLineHeight = 1.4 | 1.6 | 1.7 | 1.8 | 2.0;
/** Pixels; 0 means no limit. */
export type ReaderMaxWidth = 600 | 720 | 860 | 1000 | 0;

export const READER_FONT_SIZES: readonly ReaderFontSize[] = [13, 14, 15, 16, 18, 20];
export const READER_LINE_HEIGHTS: readonly ReaderLineHeight[] = [1.4, 1.6, 1.7, 1.8, 2.0];
export const READER_MAX_WIDTHS: readonly ReaderMaxWidth[] = [600, 720, 860, 1000, 0];

/**
 * The Settings → Reading preferences, with the shipped defaults.
 *
 * These live on the account (`users.settings`), so they follow the analyst between devices, while the toolbar toggles they seed (`uiStore`) stay per browser. The defaults are what a fresh account gets; they match what the UI store starts with on a fresh browser, so changing a default here is the one place to change first-run behavior.
 */
export interface ReadingPrefs {
  /** Which entries a feed opens on: everything, or unread only. */
  default_view: "all" | "unread";
  /** Entries fetched per page of the list. */
  entries_per_page: 25 | 50 | 100;
  /** Order of the feed list on load. */
  default_sort: "newest" | "oldest";
  /** How timestamps render app-wide (see utils/formatDate). */
  date_format: "relative" | "absolute" | "both";
  /** Article links open in a new tab instead of leaving the app. */
  open_links_new_tab: boolean;
  /** Entries scrolled past are marked read. */
  mark_read_on_scroll: boolean;
  /** Start the list in compact rows. */
  compact_view: boolean;
  /** Show the summary line under each entry title. */
  show_entry_preview: boolean;
  /** The query language IntelFeed writes queries and detection logic in for this analyst: hunt packs, default rule formats, copilot and summaries. */
  query_language: QueryLanguage;
  /** Font for the interface: lists, menus, buttons, forms (see utils/fonts). */
  font_interface: string;
  /** Font for page, card and panel titles, or "interface" to follow the interface font. */
  font_heading: string;
  /** Font for the article body in the reader, or "interface" to follow the interface font. */
  font_reader: string;
  /** Font for data and code: IDs, hashes, counts, queries, rules. */
  font_mono: string;
  /** Article text size in the reader, in pixels. */
  reader_font_size: ReaderFontSize;
  /** Article line spacing in the reader. */
  reader_line_height: ReaderLineHeight;
  /** Widest the article column grows, in pixels; 0 means no limit. */
  reader_max_width: ReaderMaxWidth;
  /** Where priority starts in this reader's own list, 0–10. Null follows the system's radar threshold. Changes the view only, never a score. */
  priority_floor: number | null;
}

export const READING_DEFAULTS: ReadingPrefs = {
  default_view: "unread",
  entries_per_page: 50,
  default_sort: "newest",
  date_format: "both",
  open_links_new_tab: true,
  mark_read_on_scroll: true,
  compact_view: false,
  show_entry_preview: true,
  query_language: DEFAULT_QUERY_LANGUAGE,
  font_interface: FONT_DEFAULTS.interface,
  font_heading: FONT_DEFAULTS.heading,
  font_reader: FONT_DEFAULTS.reader,
  font_mono: FONT_DEFAULTS.mono,
  reader_font_size: 15,
  reader_line_height: 1.7,
  reader_max_width: 1000,
  priority_floor: null,
};

const PAGE_SIZES = new Set([25, 50, 100]);

/** The account's reading preferences over the defaults. Tolerates junk values. */
export function readingPrefs(settings: Record<string, unknown> | null | undefined): ReadingPrefs {
  const s = settings ?? {};
  const pick = <K extends keyof ReadingPrefs>(key: K, ok: (v: unknown) => boolean): ReadingPrefs[K] =>
    (ok(s[key]) ? (s[key] as ReadingPrefs[K]) : READING_DEFAULTS[key]);
  return {
    default_view: pick("default_view", (v) => v === "all" || v === "unread"),
    entries_per_page: pick("entries_per_page", (v) => typeof v === "number" && PAGE_SIZES.has(v)),
    default_sort: pick("default_sort", (v) => v === "newest" || v === "oldest"),
    date_format: pick("date_format", (v) => v === "relative" || v === "absolute" || v === "both"),
    open_links_new_tab: pick("open_links_new_tab", (v) => typeof v === "boolean"),
    mark_read_on_scroll: pick("mark_read_on_scroll", (v) => typeof v === "boolean"),
    compact_view: pick("compact_view", (v) => typeof v === "boolean"),
    show_entry_preview: pick("show_entry_preview", (v) => typeof v === "boolean"),
    query_language: pick("query_language", isQueryLanguage),
    font_interface: pick("font_interface", (v) => isRoleFont("interface", v)),
    font_heading: pick("font_heading", (v) => isRoleFont("heading", v)),
    font_reader: pick("font_reader", (v) => isRoleFont("reader", v)),
    font_mono: pick("font_mono", (v) => isRoleFont("mono", v)),
    reader_font_size: pick("reader_font_size", (v) => READER_FONT_SIZES.includes(v as ReaderFontSize)),
    reader_line_height: pick("reader_line_height", (v) => READER_LINE_HEIGHTS.includes(v as ReaderLineHeight)),
    reader_max_width: pick("reader_max_width", (v) => READER_MAX_WIDTHS.includes(v as ReaderMaxWidth)),
    priority_floor: pick("priority_floor", (v) => v === null || (typeof v === "number" && v >= 0 && v <= 10)),
  };
}

/** Reading preferences of the signed-in user, re-rendering when they change. */
export function useReadingPrefs(): ReadingPrefs {
  const settings = useAuthStore((s) => s.user?.settings as Record<string, unknown> | undefined);
  return readingPrefs(settings);
}

/** Non-hook read for code outside React (formatters, query functions). */
export function currentReadingPrefs(): ReadingPrefs {
  return readingPrefs(useAuthStore.getState().user?.settings as Record<string, unknown> | undefined);
}

/** The four preferences that are really defaults for toolbar toggles: push them into the UI store. Compact view only switches the list between compact and magazine rows; an analyst on table or expanded view stays there. */
export function applyReadingPrefsToUI(prefs: ReadingPrefs): void {
  useUIStore.setState((state) => ({
    showUnreadOnly: prefs.default_view === "unread",
    unreadFallbackActive: false,
    sortOrder: prefs.default_sort,
    markReadOnScroll: prefs.mark_read_on_scroll,
    viewMode: prefs.compact_view ? "compact" : state.viewMode === "compact" ? "magazine" : state.viewMode,
  }));
}

/** What `useReadingPrefsSync` compares, so a change on any device re-applies. */
export function readingPrefsStamp(userId: string, prefs: ReadingPrefs): string {
  return `${userId}:${prefs.default_view}:${prefs.default_sort}:${prefs.mark_read_on_scroll}:${prefs.compact_view}`;
}

/**
 * Seed this browser's toolbar toggles from the account's Reading preferences.
 *
 * Mount once, app-wide. It applies when the account's preferences differ from the ones this browser last applied: first sign-in here, a different user signing in, or a preference changed in Settings on any device. In between, the analyst sets the toolbar toggles freely, per browser.
 */
export function useReadingPrefsSync(): void {
  const userId = useAuthStore((s) => s.user?.id);
  const prefs = useReadingPrefs();
  const applied = useUIStore((s) => s.readingPrefsApplied);
  const stamp = userId ? readingPrefsStamp(userId, prefs) : null;

  useEffect(() => {
    if (!stamp || stamp === applied) return;
    applyReadingPrefsToUI(prefs);
    useUIStore.setState({ readingPrefsApplied: stamp });
    // `prefs` is derived from the same settings the stamp summarizes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stamp, applied]);
}

/**
 * Save some Reading preferences on the account.
 *
 * The signed-in user's copy updates first, so the reader re-renders on the click, then `PATCH /auth/me/settings` merges just these keys server-side (a `PUT /auth/me` from a stale snapshot would revert whatever else auto-saved since). If the save fails the server's copy comes back on the next profile fetch.
 */
export async function saveReadingPrefs(patch: Partial<ReadingPrefs>): Promise<void> {
  const { user, setUser } = useAuthStore.getState();
  if (!user) return;
  setUser({ ...user, settings: { ...(user.settings ?? {}), ...patch } });
  const res = await api.patch<User>("/auth/me/settings", { settings: patch });
  setUser(res.data);
}

/** Point the font variables at the signed-in user's choices (the defaults for a visitor). Mount once, app-wide. */
export function useFontPrefs(): void {
  const prefs = useReadingPrefs();
  const { font_interface, font_heading, font_reader, font_mono } = prefs;
  useEffect(() => {
    applyFonts({ interface: font_interface, heading: font_heading, reader: font_reader, mono: font_mono });
  }, [font_interface, font_heading, font_reader, font_mono]);
}

/**
 * Carry this browser's old reader size, spacing and width up to the account, once.
 *
 * The UI store's v7 migration parks a browser's saved reader size, spacing and width in `legacyReaderTypography`. The first signed-in session that finds the account (read fresh from the server) without its own values saves them, so nobody's reader changes size on the upgrade. The parked copy is dropped once that save succeeds, or at once when there is nothing to save.
 */
export function useLegacyReaderTypographyUpload(): void {
  const userId = useAuthStore((s) => s.user?.id);
  const legacy = useUIStore((s) => s.legacyReaderTypography);
  useEffect(() => {
    if (!userId || !legacy) return;
    let cancelled = false;
    const drop = () => useUIStore.setState({ legacyReaderTypography: null });
    // Read the account fresh: the signed-in copy this browser kept can predate a size set on another device.
    api.get<User>("/auth/me").then(
      ({ data }) => {
        if (cancelled) return;
        const settings = (data.settings ?? {}) as Record<string, unknown>;
        const accountHasOwn = ["reader_font_size", "reader_line_height", "reader_max_width"].some((k) => k in settings);
        if (accountHasOwn) {
          drop();
          return;
        }
        const parsed = readingPrefs({
          reader_font_size: legacy.fontSize,
          reader_line_height: legacy.lineHeight,
          reader_max_width: legacy.maxWidth,
        });
        const patch: Partial<ReadingPrefs> = {};
        if (parsed.reader_font_size !== READING_DEFAULTS.reader_font_size) patch.reader_font_size = parsed.reader_font_size;
        if (parsed.reader_line_height !== READING_DEFAULTS.reader_line_height) patch.reader_line_height = parsed.reader_line_height;
        if (parsed.reader_max_width !== READING_DEFAULTS.reader_max_width) patch.reader_max_width = parsed.reader_max_width;
        // Dropped only once the save lands, so a failed request tries again next session instead of losing the values.
        if (Object.keys(patch).length > 0) saveReadingPrefs(patch).then(drop, () => {});
        else drop();
      },
      () => {},
    );
    return () => {
      cancelled = true;
    };
  }, [userId, legacy]);
}
