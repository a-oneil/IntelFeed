import { IconChevronDown, IconDots, IconFoldDown, IconFoldUp, IconX } from "@tabler/icons-react";
import { Fragment, memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import DOMPurify from "dompurify";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  useEntries,
  useEntriesCount,
  useReadingList,
  useMarkRead,
  useMarkAllRead,
  useToggleStar,
  useToggleBookmark,
  useBulkAction,
  usePriorityQueueCount,
  toastMarkedRead,
  type MarkAllReadScope,
} from "@/hooks/useEntries";
import { useFeeds } from "@/hooks/useFeeds";
import { useEntryIntelBadges } from "@/hooks/useEntryIntelBadges";
import { previewSnippet } from "@/utils/previewText";
import { formatAge, formatDate } from "@/utils/formatDate";
import { groupConsecutiveEntries } from "@/utils/groupEntries";
import { injectDayDividers, filterCollapsedDays, type DayDividerItem } from "@/utils/dayDividers";
import { DayDividerSummary } from "@/components/DayDividerSummary";
import { DayIntelChips, type DayFocus } from "@/components/DayIntelChips";
import { MarkDayReadButton } from "@/components/MarkDayReadButton";
import type { DailySummaryFilters } from "@/hooks/useDailySummary";
import { dayWindowIso } from "@/hooks/useDayIntel";
import { useUIStore, type SortOrder, type ViewMode } from "@/stores/uiStore";
import { saveReadingPrefs, useReadingPrefs } from "@/hooks/useReadingPrefs";
import { PriorityFloorControl, PriorityFloorPanel, floorLabel } from "@/components/PriorityFloorControl";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { usePullToRefresh } from "@/hooks/usePullToRefresh";
import { SwipeableEntryRow } from "@/components/SwipeableEntryRow";
import { CVEGroupRow } from "@/components/CVEGroupRow";
import { ThreadRow } from "@/components/ThreadRow";
import { queueItems, magazineQueueItems, interleaveThreadsByDate, type QueueItem, type MagazineItem, type ThreadItem } from "@/utils/threads";
import type { DisplayItem } from "@/utils/groupEntries";
import { useThreadList } from "@/hooks/useThreads";
import { MagazineThreadCard } from "@/components/MagazineThreadCard";
import { EntrySignalLine, EntryStateMarks, RowDate, ScoreMark, entryHasSignalLine } from "@/components/EntryIntelLine";
import { EntryTableView } from "@/components/EntryTableView";
import { IntelLevelBadge } from "@/components/IntelLevelBadge";
import type { Entry, ReadingListRow, StoryThread } from "@/api/types";
import type { EntryIntelCounts } from "@/hooks/useEntryIntelBadges";
import { FeedNameMenuButton } from "@/components/FeedNameMenuButton";
import { Hint, Segmented, Select, type SegmentedOption } from "@/components/primitives";
import { FeedTypeIcon } from "@/components/FeedTypeIcon";
import { EntryListSkeleton, MagazineSkeleton } from "@/components/Skeleton";
import { BulkActionsToolbar } from "@/components/BulkActionsToolbar";
import filterStyles from "./ContentTypeFilter.module.css";
import styles from "./EntryList.module.css";
import { ToolbarDropdown, DropdownItem, DropdownSubMenu } from "@/components/ToolbarDropdown";
import { DEFAULT_TABLE_LAYOUTS } from "@/components/table/defaultLayouts";
import { adjacentEntryId, adjacentNavKey, parseNavKey, threadNavKey } from "@/utils/entryNavigation";
import { openExternalUrl } from "@/utils/openExternal";
import { isExternalWebUrl } from "@/utils/externalLinks";
import { useIsVisitor } from "@/stores/authStore";

function stripHtml(html: string): string {
  const doc = new DOMParser().parseFromString(html, "text/html");
  return doc.body.textContent || "";
}

function formatDuration(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  if (h > 0) return `${h}:${m.toString().padStart(2, "0")}:${s.toString().padStart(2, "0")}`;
  return `${m}:${s.toString().padStart(2, "0")}`;
}

/* --------------------------------------------------------------------------
 * Narrow-pane fallback: the table's configured columns as the row's meta line
 * ------------------------------------------------------------------------ */

/** DataTable id the entry table registers under — see EntryTableView. */
const ENTRIES_TABLE_ID = "entries";
/** Most fields one narrow-pane row shows before the line stops being readable. */
const MAX_META_FIELDS = 4;
/** Below this list width line 1 of a row stacks: source, marks and age on top, the title under them. Keep in step with the `entry-list` container query in EntryList.module.css. */
const ROW_STACK_WIDTH = 900;
/** A one-line row (Compact, or a brief under Focus): 8px padding above and below a 20px line, plus the border. */
const ONE_LINE_ROW_HEIGHT = 37;
/** The heading over the articles that follow the queue: a 12px line with 12px above and 6px below. */
const SECTION_ROW_HEIGHT = 34;
/** Shared empty array, so rows that don't use the fallback get a stable prop and their memo holds. */
const NO_META_COLUMNS: string[] = [];

interface MetaColumn {
  /** Mirrors the table column's `defaultHidden` — hidden until enabled. */
  defaultHidden?: boolean;
  /** Inline rendering of the cell; null when this entry has no value for the column. */
  render: (entry: Entry, counts?: EntryIntelCounts) => ReactNode;
}

/** Tags shown as plain labels: the ones not promoted to a badge-row chip. */
function plainTagsOf(entry: Entry) {
  return (entry.tags ?? []).filter((t) => !t.display_as_chip);
}

function plainTagNames(entry: Entry): string | null {
  const names = plainTagsOf(entry).map((t) => t.name);
  return names.length ? names.join(", ") : null;
}

function domainOf(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return null;
  }
}

/** Detection-opportunity tier label; mirrors EntryTableView's `opportunity` cell. */
function opportunityLabel(c?: EntryIntelCounts): string | null {
  if (!c) return null;
  const hot = !!c.has_detection_gap && !!c.has_high_risk_cve;
  if (hot && c.has_kev_cve) return "KEV";
  if (hot) return "high-risk";
  const tier =
    c.detection_opportunity !== undefined
      ? c.detection_opportunity
      : c.has_detection_gap
        ? "actionable_gap"
        : null;
  if (tier === "actionable_gap") return "gap";
  if (tier === "telemetry_gap") return "telemetry";
  return null;
}

/**
 * Inline versions of the entry table's columns, keyed by the same column keys EntryTableView declares and listed in the same declaration order.
 *
 * EntryTableView's `COLUMNS` array isn't exported, so this is a deliberately compact copy of the *cells*. Visibility and ordering are not copied: they still come from `uiStore.tables["entries"]` layered over `DEFAULT_TABLE_LAYOUTS`, the same way DataTable layers them (see visibleMetaColumnKeys).
 *
 * Three declared columns are deliberately absent: `status` (the row already shows read/starred/bookmarked state), `title` (it is the row heading), and `summary` (a paragraph, not metadata). DataTable's checkbox column never appears here; it isn't part of the declared column set.
 */
const META_COLUMNS: Record<string, MetaColumn> = {
  source: {
    render: (e) =>
      e.feed_title ? (
        <FeedNameMenuButton feedId={e.feed_id} className={styles.feedNameBtn}>
          {e.feed_type && <FeedTypeIcon type={e.feed_type} size={11} />}
          {e.feed_title}
        </FeedNameMenuButton>
      ) : null,
  },
  date: { render: (e) => formatDate(e.published_at, "") || null },
  signal: {
    render: (e) =>
      e.priority_score != null ? (
        <ScoreMark score={e.priority_score} signals={e.top_signals} />
      ) : null,
  },
  pir: { render: (_e, c) => (c?.pir_matches?.length ? `${c.pir_matches.length} PIR` : null) },
  subject: {
    render: (_e, c) => {
      const names = [...(c?.actors ?? []), ...(c?.malware ?? [])];
      return names.length ? names.join(", ") : null;
    },
  },
  ttps: { render: (_e, c) => (c?.ttps ? `${c.ttps} TTP` : null) },
  cves: { render: (_e, c) => (c?.cves ? `${c.cves} CVE` : null) },
  rules: { render: (_e, c) => (c?.rules ? `${c.rules} rule${c.rules === 1 ? "" : "s"}` : null) },
  ai: { render: (_e, c) => (c?.ai_results ? `${c.ai_results} AI` : null) },
  opportunity: { defaultHidden: true, render: (_e, c) => opportunityLabel(c) },
  notes: {
    defaultHidden: true,
    render: (_e, c) => (c?.notes ? `${c.notes} note${c.notes === 1 ? "" : "s"}` : null),
  },
  // Chip tags already lead the badge row; this column shows the plain tags.
  tags: { render: (e) => plainTagNames(e) },
  type: { defaultHidden: true, render: (e) => (e.feed_type ? e.feed_type.replace(/_/g, " ") : null) },
  domain: { defaultHidden: true, render: (e) => domainOf(e.url) },
  author: { defaultHidden: true, render: (e) => e.author || null },
  words: {
    defaultHidden: true,
    render: (e) => (e.word_count ? `${Math.ceil(e.word_count / 200)} min` : null),
  },
};

/** The entry table's currently-visible columns, in the user's configured order. Resolution follows DataTable's: the user's stored layout wins, then the instance preset, then the column's own default. */
function visibleMetaColumnKeys(layout?: {
  columnVisibility: Record<string, boolean>;
  columnOrder: string[];
}): string[] {
  const preset = DEFAULT_TABLE_LAYOUTS[ENTRIES_TABLE_ID] ?? {};
  const order = (layout?.columnOrder.length ? layout.columnOrder : preset.order) ?? [];
  const arranged = order.filter((k) => k in META_COLUMNS);
  // Columns absent from the stored/preset order keep their declared position.
  for (const key of Object.keys(META_COLUMNS)) {
    if (!arranged.includes(key)) arranged.push(key);
  }
  return arranged.filter(
    (k) => layout?.columnVisibility[k] ?? preset.visibility?.[k] ?? !META_COLUMNS[k].defaultHidden,
  );
}

const viewIcon = (paths: ReactNode) => (
  <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    {paths}
  </svg>
);

/** The view switch, as icons. The title names each one (hover card title and accessible name); the hint says what the view looks like. */
const VIEW_MODE_OPTIONS: SegmentedOption<ViewMode>[] = [
  {
    value: "magazine",
    title: "Magazine",
    hint: { body: "Articles as a grid of cards, with the lead image when there is one." },
    label: viewIcon(<><rect x="2.5" y="2.5" width="4.5" height="4.5" rx="1" /><rect x="9" y="2.5" width="4.5" height="4.5" rx="1" /><rect x="2.5" y="9" width="4.5" height="4.5" rx="1" /><rect x="9" y="9" width="4.5" height="4.5" rx="1" /></>),
  },
  {
    value: "expanded",
    title: "Expanded",
    hint: { body: "One row per article, with a short summary under the title." },
    label: viewIcon(<><rect x="2.5" y="2.5" width="11" height="4.5" rx="1" /><rect x="2.5" y="9" width="11" height="4.5" rx="1" /></>),
  },
  {
    value: "compact",
    title: "Compact",
    hint: { body: "One row per article without the summary. Fits the most on screen." },
    label: viewIcon(<><path d="M2.5 4h11" /><path d="M2.5 8h11" /><path d="M2.5 12h11" /></>),
  },
  {
    value: "table",
    title: "Table",
    hint: { body: "Articles as rows with sortable columns.", aside: "Choose and reorder columns from the Columns menu." },
    label: viewIcon(<><rect x="2.5" y="2.5" width="11" height="11" rx="1" /><path d="M2.5 6h11" /><path d="M6.5 6v7.5" /></>),
  },
];

/** "Mark read ▾" menu button: All (the whole view), Above (everything before the selected entry, also on Shift+M) or Older than today, each with how many it would mark. One click opens the menu rather than marking anything, so the button can't clear a view by accident; every option leaves an Undo toast. The menu renders in a portal because the toolbar clips its overflow to scroll horizontally in a narrow pane. */
function MarkReadSplitButton({
  onMarkAll,
  onMarkAbove,
  onMarkOlder,
  canMarkAbove,
  counts,
  onOpenChange,
}: {
  onMarkAll: () => void;
  onMarkAbove: () => void;
  onMarkOlder: () => void;
  canMarkAbove: boolean;
  /** Unread entries each option would mark; undefined while loading or where there's no count. */
  counts: { all?: number; above: number; older?: number };
  onOpenChange?: (open: boolean) => void;
}) {
  const [open, setOpenState] = useState(false);
  const setOpen = useCallback(
    (next: boolean | ((o: boolean) => boolean)) => {
      setOpenState((o) => {
        const value = typeof next === "function" ? next(o) : next;
        onOpenChange?.(value);
        return value;
      });
    },
    [onOpenChange],
  );
  const containerRef = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const [menuStyle, setMenuStyle] = useState<CSSProperties>({});

  useLayoutEffect(() => {
    if (!open) return;
    const update = () => {
      const rect = containerRef.current?.getBoundingClientRect();
      if (!rect) return;
      setMenuStyle({ position: "fixed", top: rect.bottom + 4, left: rect.left });
    };
    update();
    window.addEventListener("resize", update);
    window.addEventListener("scroll", update, true);
    return () => {
      window.removeEventListener("resize", update);
      window.removeEventListener("scroll", update, true);
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (containerRef.current?.contains(target)) return;
      if (menuRef.current?.contains(target)) return;
      setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open, setOpen]);

  const count = (n: number | undefined) =>
    n === undefined ? null : <span className={styles.splitMenuCount}>{n.toLocaleString()}</span>;
  const pick = (fn: () => void) => () => {
    setOpen(false);
    fn();
  };

  return (
    <div className={styles.splitBtn} ref={containerRef}>
      <button
        type="button"
        className={`${styles.toolbarBtn} ${styles.menuBtn} ${open ? styles.menuBtnOpen : ""}`}
        onClick={() => setOpen((o) => !o)}
        aria-haspopup="menu"
        aria-expanded={open}
        title="Mark entries in this view as read"
      >
        Mark read
        <IconChevronDown stroke={1.75} className={styles.caret} aria-hidden />
      </button>
      {open &&
        createPortal(
          <div ref={menuRef} className={styles.splitMenu} role="menu" style={menuStyle}>
            <button
              type="button"
              role="menuitem"
              className={styles.splitMenuItem}
              disabled={counts.all === 0}
              onClick={pick(onMarkAll)}
            >
              <span className={styles.splitMenuLabel}>All in this view</span>
              {count(counts.all)}
            </button>
            <button
              type="button"
              role="menuitem"
              className={styles.splitMenuItem}
              disabled={!canMarkAbove || counts.above === 0}
              title={canMarkAbove ? undefined : "Select an entry below the first one to use this"}
              onClick={pick(onMarkAbove)}
            >
              <span className={styles.splitMenuLabel}>Above the selected entry</span>
              {canMarkAbove && count(counts.above)}
              <span className={styles.splitMenuShortcut}>&#8679;M</span>
            </button>
            <button
              type="button"
              role="menuitem"
              className={styles.splitMenuItem}
              disabled={counts.older === 0}
              onClick={pick(onMarkOlder)}
            >
              <span className={styles.splitMenuLabel}>Older than today</span>
              {count(counts.older)}
            </button>
          </div>,
          document.body,
        )}
    </div>
  );
}

/** Labels for the Sort options, in menu order. */
const SORT_LABELS: Partial<Record<SortOrder, string>> = {
  newest: "Newest",
  radar: "Priority",
  oldest: "Oldest",
  shortest: "Shortest",
  longest: "Longest",
  title_asc: "Title A-Z",
  title_desc: "Title Z-A",
};

/** The right-hand end of an expanded row's signal line: author, read time or duration, plain tags. Null when the entry has none of them. */
function entryByline(entry: Entry): ReactNode {
  const parts: ReactNode[] = [];
  if (entry.author) parts.push(entry.author);
  if (entry.feed_type !== "youtube" && entry.feed_type !== "podcast" && entry.word_count) {
    parts.push(`${Math.ceil(entry.word_count / 200)} min read`);
  }
  const seconds = entry.media?.[0]?.duration_seconds;
  if (seconds) parts.push(formatDuration(seconds));
  for (const tag of plainTagsOf(entry)) {
    parts.push(
      <span className={styles.tagInline}>
        <span className={styles.tagDot} style={{ backgroundColor: tag.color }} />
        {tag.name}
      </span>,
    );
  }
  if (parts.length === 0) return null;
  return parts.map((part, i) => (
    <span key={i}>
      {i > 0 && " · "}
      {part}
    </span>
  ));
}

// Memoized entry row, so a row doesn't re-render when another row's selection changes. Exported for reuse in search results.
export const EntryRow = memo(function EntryRow({
  entry,
  isSelected,
  isChecked,
  bulkMode,
  viewMode,
  onClick,
  onCheck,
  searchSnippet,
  intelCounts,
  intelMode,
  aiAnalysis,
  autoExtract,
  metaColumns,
  undimRead,
}: {
  entry: Entry;
  isSelected: boolean;
  isChecked: boolean;
  bulkMode: boolean;
  viewMode: "compact" | "expanded";
  onClick: () => void;
  onCheck: (e: React.MouseEvent) => void;
  /** HTML snippet from search highlighting showing why this entry matched */
  searchSnippet?: string;
  /**
   * Keep full title contrast on an already-read entry.
   *
   * The feed list is a triage queue, so it dims read rows. A search result is not: whether you read it before says nothing about how legible it should be. The unread dot is unchanged, so read and unread are still distinguishable.
   */
  undimRead?: boolean;
  /** Intel badge data for this entry */
  intelCounts?: EntryIntelCounts;
  /** Feed-level intel extraction mode */
  intelMode?: string;
  aiAnalysis?: boolean;
  /** Whether feed auto-extracts on ingest */
  autoExtract?: boolean;
  /** Table-view fallback only: the entry table's visible column keys, rendered as the row's metadata line in place of the generic source + age header. Empty or absent everywhere else, which leaves the row's normal layout unchanged. */
  metaColumns?: string[];
}) {
  const isVisitor = useIsVisitor();
  // Settings → Reading → "Show entry previews".
  const showPreview = useReadingPrefs().show_entry_preview;
  const metaFields = useMemo(() => {
    if (!metaColumns?.length) return [];
    const out: { key: string; node: ReactNode }[] = [];
    for (const key of metaColumns) {
      const node = META_COLUMNS[key]?.render(entry, intelCounts);
      if (node == null || node === "") continue;
      out.push({ key, node });
      if (out.length >= MAX_META_FIELDS) break;
    }
    return out;
  }, [metaColumns, entry, intelCounts]);
  const useColumnMeta = metaFields.length > 0;
  const compact = viewMode === "compact";
  // A compact row is one line: line 1 with the signal right after the title. A search snippet or the table's column line needs lines of its own, so those rows keep the full layout.
  const oneLine = compact && !useColumnMeta && !searchSnippet;
  const byline = compact ? null : entryByline(entry);
  const hasSignal = entryHasSignalLine(entry, intelCounts);
  const title = entry.translated_title || entry.title;
  const marks = (
    <EntryStateMarks
      echo={entry.is_echo}
      starred={entry.is_starred}
      bookmarked={entry.is_bookmarked}
      notes={intelCounts?.notes}
    />
  );
  const snippet = searchSnippet ? (
    <p className={styles.summary} dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(searchSnippet, { ALLOWED_TAGS: ["em", "mark", "strong", "b", "i", "span"], ALLOWED_ATTR: ["class"] }) }} />
  ) : null;

  return (
    <div
      className={`${styles.entryItem} ${entry.is_read || isVisitor ? styles.read : ""} ${
        undimRead || isVisitor ? styles.undimRead : ""
      } ${isSelected ? styles.selected : ""} ${isChecked ? styles.checked : ""} ${
        styles[viewMode]
      } ${compact && !oneLine ? styles.stacked : ""} ${bulkMode ? styles.bulkMode : ""}`}
      data-reveal=""
      data-selected={isSelected ? "true" : undefined}
      onClick={onClick}
    >
      <div
        className={styles.checkboxWrapper}
        onClick={(e) => { e.stopPropagation(); onCheck(e); }}
      >
        <input
          type="checkbox"
          className={styles.checkbox}
          checked={isChecked}
          onChange={() => {}}
          tabIndex={-1}
        />
      </div>
      {useColumnMeta ? (
        /* The column line shows source, age and the rest itself, so line 1's source and age would only repeat (or contradict) the user's Columns choice. */
        <div className={styles.entryContent}>
          <h3 className={styles.entryTitle}>{title}</h3>
          <div className={styles.columnMetaRow}>
            <div className={styles.columnMeta}>
              {metaFields.map(({ key, node }, i) => (
                <span key={key} className={styles.columnMetaField}>
                  {i > 0 && <span className={styles.columnMetaSep}>&middot;</span>}
                  {node}
                </span>
              ))}
            </div>
            {marks}
          </div>
          {snippet}
          <div className={styles.signalCell}>
            <EntrySignalLine entry={entry} counts={intelCounts} />
          </div>
        </div>
      ) : (
        <div className={styles.entryContent}>
          {/* Line 1, the same on every row: title, state marks, then source and age in two fixed right-hand columns. */}
          <div className={styles.l1}>
            <div className={styles.lead}>
              <h3 className={styles.entryTitle}>{title}</h3>
              {oneLine && (
                <div className={styles.inlineSignal}>
                  <EntrySignalLine entry={entry} counts={intelCounts} inline />
                </div>
              )}
            </div>
            <span className={styles.marksCell}>{marks}</span>
            <span className={styles.source}>
              <FeedNameMenuButton feedId={entry.feed_id} className={styles.feedNameBtn}>
                {intelMode && (
                  <IntelLevelBadge
                    mode={intelMode}
                    aiAnalysis={aiAnalysis}
                    autoExtract={autoExtract ?? false}
                  />
                )}
                {entry.feed_type && <FeedTypeIcon type={entry.feed_type} size={12} />}
                <span className={styles.feedName}>{entry.feed_title}</span>
              </FeedNameMenuButton>
            </span>
            <span className={styles.age} title={formatDate(entry.published_at, "")}>
              {formatAge(entry.published_at)}
            </span>
          </div>
          {snippet ??
            (!compact && showPreview && entry.summary && (
              <p className={styles.summary}>{previewSnippet(stripHtml(entry.summary), 200)}</p>
            ))}
          {!oneLine && (hasSignal || byline) && (
            <div className={styles.l3}>
              <div className={styles.signalCell}>
                <EntrySignalLine entry={entry} counts={intelCounts} />
              </div>
              {/* Author, read time and plain tags wait for hover or selection; they keep their space so nothing shifts. With no signal beside them they are the line, and always show. */}
              {byline && <span className={`${styles.byline} ${hasSignal ? "" : styles.bylineLead}`}>{byline}</span>}
            </div>
          )}
        </div>
      )}
    </div>
  );
});

const MagazineCard = memo(function MagazineCard({
  entry,
  isSelected,
  isChecked,
  bulkMode,
  onClick,
  onCheck,
  intelCounts,
  intelMode,
  aiAnalysis,
  autoExtract,
}: {
  entry: Entry;
  isSelected: boolean;
  isChecked: boolean;
  bulkMode: boolean;
  onClick: () => void;
  onCheck: (e: React.MouseEvent) => void;
  intelCounts?: EntryIntelCounts;
  intelMode?: string;
  aiAnalysis?: boolean;
  autoExtract?: boolean;
}) {
  const isVisitor = useIsVisitor();
  // An image that fails to load leaves the card as a card without one, summary included.
  const [imageFailed, setImageFailed] = useState(false);
  const hasImage = !!entry.image_url && !imageFailed;
  // A card with an image shows no summary; one without shows it in the space the image would take.
  const plainSummary = useMemo(
    () => (!hasImage && entry.summary ? previewSnippet(stripHtml(entry.summary), 420) : ""),
    [hasImage, entry.summary],
  );
  const marks = (
    <EntryStateMarks
      echo={entry.is_echo}
      starred={entry.is_starred}
      bookmarked={entry.is_bookmarked}
      notes={intelCounts?.notes}
    />
  );

  return (
    <div
      className={`${styles.magazineCard} ${entry.is_read ? styles.magazineCardRead : ""} ${isVisitor ? styles.magazineCardVisitor : ""} ${isSelected ? styles.magazineCardSelected : ""} ${isChecked ? styles.magazineCardChecked : ""} ${bulkMode ? styles.magazineBulkMode : ""}`}
      data-reveal=""
      data-selected={isSelected ? "true" : undefined}
      onClick={onClick}
    >
      <div
        className={styles.magazineCheckbox}
        onClick={(e) => { e.stopPropagation(); onCheck(e); }}
      >
        <input
          type="checkbox"
          className={styles.checkbox}
          checked={isChecked}
          onChange={() => {}}
          tabIndex={-1}
        />
      </div>
      {hasImage && (
        <div className={styles.magazineImage}>
          <img
            src={entry.image_url!}
            alt=""
            loading="lazy"
            onError={() => setImageFailed(true)}
          />
        </div>
      )}
      <div className={styles.magazineBody}>
        <div className={styles.magazineSource}>
          <span className={styles.source}>
            <FeedNameMenuButton feedId={entry.feed_id} className={styles.feedNameBtn}>
              {intelMode && (
                <IntelLevelBadge
                  mode={intelMode}
                  aiAnalysis={aiAnalysis}
                  autoExtract={autoExtract ?? false}
                />
              )}
              {entry.feed_type && <FeedTypeIcon type={entry.feed_type} size={12} />}
              <span className={styles.feedName}>{entry.feed_title}</span>
            </FeedNameMenuButton>
          </span>
          <span className={styles.spacer} />
          <RowDate value={entry.published_at} />
        </div>
        <h3 className={styles.magazineTitle}>{entry.translated_title || entry.title}</h3>
        {plainSummary && <p className={styles.magazineSummary}>{plainSummary}</p>}
        <div className={styles.magazineFoot}>
          <div className={styles.magazineSignal}>
            <EntrySignalLine entry={entry} counts={intelCounts} />
          </div>
          {marks}
        </div>
      </div>
    </div>
  );
});

/** A heading row in the list: under the Priority sort, the one over the articles that follow the queue. */
interface SectionItem {
  type: "section";
  key: string;
  label: string;
}

type ListItem = QueueItem | SectionItem;

/** One stretch of the magazine grid: a day (or, with no day dividers, a run of items) with its cards and its one-line rows. */
interface MagazineSection {
  key: string;
  divider: DayDividerItem | null;
  /** Cards: every item with Focus off; with it on, stories and articles with a priority score. */
  featured: MagazineItem[];
  /** Focus only: articles with no priority score, as one-line rows under the cards. */
  briefs: MagazineItem[];
  /** Priority sort with Focus off: the day's lower-priority rows, as cards under their own heading. */
  lower: MagazineItem[];
}

export function EntryList() {
  // Public read-only mode: no read state, no bulk actions, no AI day summaries.
  const isVisitor = useIsVisitor();
  const selectedFeedId = useUIStore((s) => s.selectedFeedId);
  const selectedCategoryId = useUIStore((s) => s.selectedCategoryId);
  const showUnreadOnly = useUIStore((s) => s.showUnreadOnly);
  const unreadFallbackActive = useUIStore((s) => s.unreadFallbackActive);
  const setUnreadFallbackActive = useUIStore((s) => s.setUnreadFallbackActive);
  const virtualFolder = useUIStore((s) => s.virtualFolder);
  // Watched, Bookmarked and Starred always list every article, read or not, so Hide read doesn't apply there.
  const showsAllArticles =
    virtualFolder === "watched" || virtualFolder === "bookmarked" || virtualFolder === "starred";
  const hideReadPref = showsAllArticles ? false : showUnreadOnly;
  const effectiveShowUnreadOnly = hideReadPref && !unreadFallbackActive;
  const setSelectedEntry = useUIStore((s) => s.setSelectedEntry);
  const setSelectedThread = useUIStore((s) => s.setSelectedThread);
  const selectedEntryId = useUIStore((s) => s.selectedEntryId);
  const storyDockEntryId = useUIStore((s) => s.storyDockEntryId);
  const selectedThreadSlug = useUIStore((s) => s.selectedThreadSlug);
  const readerNavKeys = useUIStore((s) => s.readerNavKeys);
  const readerOpen = useUIStore((s) => s.readerOpen);
  const viewMode = useUIStore((s) => s.viewMode);
  const readingPrefs = useReadingPrefs();
  const showEntryPreview = readingPrefs.show_entry_preview;
  // The reader's own cut-off for what counts as priority, kept on their account. A visitor has no account, so their list follows the system's threshold.
  const priorityFloor = isVisitor ? null : readingPrefs.priority_floor;
  const commitPriorityFloor = useCallback((value: number | null) => {
    saveReadingPrefs({ priority_floor: value }).catch(() => {});
  }, []);
  const entryListWidth = useUIStore((s) => s.entryListWidth);
  const entryListCollapsed = useUIStore((s) => s.entryListCollapsed);
  const setViewMode = useUIStore((s) => s.setViewMode);
  const sortPref = useUIStore((s) => s.sortOrder);
  const setSortOrder = useUIStore((s) => s.setSortOrder);
  // The order the article request uses. "radar" (the Priority sort) is not one of them: Priority is the server's ranked queue first and the rest of the articles, newest first, after it.
  const sortOrder: SortOrder = sortPref === "radar" ? "newest" : sortPref;
  const markReadOnScroll = useUIStore((s) => s.markReadOnScroll);
  const toggleMarkReadOnScroll = useUIStore((s) => s.toggleMarkReadOnScroll);
  const toggleUnreadOnly = useUIStore((s) => s.toggleUnreadOnly);
  const toggleHideRead = toggleUnreadOnly;
  const focusMode = useUIStore((s) => s.focusMode);
  const toggleFocusMode = useUIStore((s) => s.toggleFocusMode);
  const setShowUnreadOnly = useUIStore((s) => s.setShowUnreadOnly);
  const setHideRead = setShowUnreadOnly;
  const selectedEntryIds = useUIStore((s) => s.selectedEntryIds);
  const lastSelectedIndex = useUIStore((s) => s.lastSelectedIndex);
  const toggleEntrySelection = useUIStore((s) => s.toggleEntrySelection);
  const setEntrySelection = useUIStore((s) => s.setEntrySelection);
  const clearEntrySelection = useUIStore((s) => s.clearEntrySelection);
  const setLastSelectedIndex = useUIStore((s) => s.setLastSelectedIndex);
  const navTrail = useUIStore((s) => s.entryNavTrail);
  const navTrailIndex = useUIStore((s) => s.entryNavTrailIndex);
  const { data: feedsData } = useFeeds();
  const feedIntelMap = useMemo(() => {
    const map: Record<string, { mode: string; ai: boolean; auto: boolean }> = {};
    for (const sub of feedsData?.items ?? []) {
      map[sub.id] = {
        mode: sub.intel_extraction_mode || "selective",
        ai: sub.ai_analysis_enabled ?? true,
        auto: sub.auto_extract_on_ingest ?? false,
      };
    }
    return map;
  }, [feedsData]);
  const [changeTypeFilter, setChangeTypeFilter] = useState("");
  // The day-divider chip currently filtering the list to its own day's articles. Local rather than persisted: it is a drill-down on one divider, not a view preference to keep.
  const [dayFocus, setDayFocus] = useState<DayFocus | null>(null);

  const selectedFeed = feedsData?.items.find((s) => s.id === selectedFeedId);
  const isGitHubRepo = selectedFeed?.feed_type === "github_repo";
  const showChangeTypeFilter = isGitHubRepo;

  const isMobile = useIsMobile();
  // One-line keyboard hint under the list until the user dismisses it once.
  const [kbdHintDismissed, setKbdHintDismissed] = useState(
    () => localStorage.getItem("intelfeed-kbd-hint-dismissed") === "1",
  );
  const bulkMode = selectedEntryIds.size > 0;
  // Table view handles read/unread filtering itself via its State column filter, so the global Hide Read toggle is hidden there and must not affect the query from behind a hidden control.
  // The table needs room for its columns, its header and its per-column filter row. Opening the reader narrows the list to `entryListWidth` (300px by default), where the title column ends up ~60px wide and unreadable. Below this threshold the list falls back to the compact rows instead. The stored preference is unchanged, so closing the reader restores the table.
  const TABLE_MIN_WIDTH = 520;
  // True whenever the list shares the pane with an open reader and is narrower than the table view needs.
  const isNarrowPane =
    !isMobile && readerOpen && !entryListCollapsed && entryListWidth < TABLE_MIN_WIDTH;
  const tableTooNarrow = viewMode === "table" && isNarrowPane;
  const effectiveViewMode: typeof viewMode = tableTooNarrow ? "compact" : viewMode;
  const isTableView = effectiveViewMode === "table";
  // The main list: every feed, no folder. Stories sit among its articles, and it is the one list that offers the Priority sort.
  const mainList = !selectedFeedId && !selectedCategoryId && !virtualFolder;
  const priorityAvailable = mainList;
  // Priority sort: the server's ranked queue (articles and stories, grouped by day), then every other article, newest first.
  const priorityMode = sortPref === "radar" && priorityAvailable;
  // The queue's ranking endpoint doesn't take the day chips' filters, so its dividers show the chips as labels rather than as toggles that would do nothing.
  const onDayFocus = priorityMode ? undefined : setDayFocus;
  // The table's Columns / Clear filters controls portal into this toolbar slot, so the table needs no bar of its own.
  const [tableControlsSlot, setTableControlsSlot] = useState<HTMLSpanElement | null>(null);

  // The toolbar folds its controls into "⋯" one group at a time as it narrows, rather than all at once: Collapse all and sort go first, then the Hide read / Auto-read switches and the view icons. Measured from the bar itself, so it follows the reader split, the sidebar and the window alike. On phones the bar stays a scrolling strip.
  const [toolbarEl, setToolbarEl] = useState<HTMLDivElement | null>(null);
  const [toolbarWidth, setToolbarWidth] = useState<number | null>(null);
  useEffect(() => {
    if (!toolbarEl || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([entry]) => setToolbarWidth(entry.contentRect.width));
    ro.observe(toolbarEl);
    return () => ro.disconnect();
  }, [toolbarEl]);
  // The main list carries one more control (the priority cut-off), so it folds sooner.
  const cutoffRoom = mainList && !isVisitor ? 120 : 0;
  const TOOLBAR_FULL_WIDTH = 750 + cutoffRoom;
  const TOOLBAR_MID_WIDTH = 570 + cutoffRoom;
  const foldLevel: 0 | 1 | 2 =
    isMobile || toolbarWidth == null || toolbarWidth >= TOOLBAR_FULL_WIDTH
      ? 0
      : toolbarWidth >= TOOLBAR_MID_WIDTH
        ? 1
        : 2;

  // Focus has something to do in Magazine and Expanded. Compact is already one line per entry, so its switch shows but is off limits; the table has no such rows and no switch.
  const focusApplies = effectiveViewMode === "magazine" || effectiveViewMode === "expanded";
  const focusHint = focusApplies
    ? "Articles and stories that clear the priority threshold keep the full row. Lower priority ones shrink to one line."
    : "Compact already shows one line per entry.";

  // Fallback rows show the table's configured columns as their metadata line, so the Columns choice still applies when the table can't render. This only reads the table's persisted layout; DataTable and EntryTableView own it.
  const entriesTableLayout = useUIStore((s) => s.tables?.[ENTRIES_TABLE_ID]);
  const metaColumnKeys = useMemo(
    () => (tableTooNarrow ? visibleMetaColumnKeys(entriesTableLayout) : NO_META_COLUMNS),
    [tableTooNarrow, entriesTableLayout],
  );

  const sinceDate = useMemo(() => {
    const now = new Date();
    if (virtualFolder === "today") {
      const start = new Date(now.getFullYear(), now.getMonth(), now.getDate());
      return start.toISOString();
    }
    return undefined;
  }, [virtualFolder]);

  // The active chip limits the list to its own day. The later of the two `since` values wins, so the day filter never widens a folder window such as "today".
  const focusWindow = useMemo(
    () => (dayFocus ? dayWindowIso(dayFocus.dayKey) : null),
    [dayFocus],
  );

  // Changing scope changes which days exist, so a chip active on a day that is no longer in the list would leave an empty pane with nothing visible to clear it.
  useEffect(() => {
    setDayFocus(null);
  }, [selectedFeedId, selectedCategoryId, virtualFolder, priorityMode]);

  const filters = {
    feed_id: selectedFeedId || undefined,
    category_id: selectedCategoryId || undefined,
    is_read: !isTableView && effectiveShowUnreadOnly ? false : undefined,
    is_starred: virtualFolder === "starred" ? true : undefined,
    is_bookmarked: virtualFolder === "bookmarked" ? true : undefined,
    watched: virtualFolder === "watched" ? true : undefined,
    change_type: changeTypeFilter || undefined,
    since:
      focusWindow && (!sinceDate || focusWindow.since > sinceDate) ? focusWindow.since : sinceDate,
    before: focusWindow?.before,
    ...(dayFocus?.filter ?? {}),
    sort: sortOrder,
    dedup: true,
  };

  // Filter subset that defines the daily-summary cache key. Excludes time-window and sort fields (the divider's day_key captures the date) so switching between "today" and "all time" doesn't invalidate the cache. Also excludes `is_read`: the summary describes the day's intel regardless of which entries the viewer has read, so the Hide Read toggle (and marking the day read) shouldn't switch to a different cache entry.
  const summaryFilters: DailySummaryFilters = useMemo(
    () => ({
      feed_id: selectedFeedId || undefined,
      category_id: selectedCategoryId || undefined,
      is_starred: virtualFolder === "starred" ? true : undefined,
      is_bookmarked: virtualFolder === "bookmarked" ? true : undefined,
      change_type: changeTypeFilter || undefined,
      dedup: true,
    }),
    [
      selectedFeedId,
      selectedCategoryId,
      virtualFolder,
      changeTypeFilter,
    ],
  );

  // Threads marked read and cleared this session live in the UI store, so clearing one from the reader's top bar removes its row here too and returns its articles to the queue as standalone entries.
  const dismissedThreadIds = useUIStore((s) => s.dismissedThreadIds);

  // Stories sit among the main list's articles under every sort. That list comes assembled from the server (GET /entries/reading-list): stories placed, their articles withheld on every page, rows counted. A feed, category or folder is the plain article list, and so is the main list while a day chip narrows it: a chip keeps the articles that mention one entity, CVE or sector, which is a test of an article, not of a story.
  const storyDateOrder = sortOrder === "newest" || sortOrder === "oldest" ? sortOrder : null;
  const mergedList = mainList && !dayFocus;
  const readingQuery = useReadingList({
    enabled: mergedList,
    sort: priorityMode ? "priority" : sortOrder,
    // The table lists read articles too; its State column does the filtering.
    unreadOnly: !isTableView && effectiveShowUnreadOnly,
    excludeThreadIds: dismissedThreadIds,
    priorityFloor,
  });
  const listQuery = useEntries(filters, { enabled: !mergedList });
  const pager = mergedList ? readingQuery : listQuery;
  const { fetchNextPage, hasNextPage, isFetchingNextPage, isLoading, refetch } = pager;
  const listSettled = !isLoading;

  const markRead = useMarkRead();
  const markAllRead = useMarkAllRead();
  const toggleStar = useToggleStar();
  const toggleBookmark = useToggleBookmark();
  const bulkAction = useBulkAction();
  const [batchResult, setBatchResult] = useState<{ type: string; content: string } | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const savedScrollTopRef = useRef(0);

  const { pullDistance, isRefreshing } = usePullToRefresh({
    scrollRef,
    onRefresh: async () => { await refetch(); },
    enabled: isMobile,
  });

  // The merged list's rows, deduped by the id they carry: pagination can return a row again across page boundaries (ties / null dates), and duplicate ids collide as React keys and as virtualizer position-cache keys, stacking two copies of a row on top of each other.
  const serverRows = useMemo(() => {
    if (!mergedList) return [];
    const seen = new Set<string>();
    return (readingQuery.data?.pages ?? [])
      .flatMap((p) => p.items)
      .filter((row) => {
        const id = row.kind === "thread" ? row.thread?.id : row.entry?.id;
        if (!id || seen.has(id)) return false;
        seen.add(id);
        return true;
      });
  }, [mergedList, readingQuery.data]);
  // Priority sort: which part of its day each row is in (it cleared the priority threshold, or it is lower priority), by the id its list item carries.
  const sectionOf = useMemo(() => {
    const map = new Map<string, "ranked" | "rest">();
    for (const row of serverRows) {
      const id = row.kind === "thread" ? (row.thread ? `thread-${row.thread.id}` : null) : (row.entry?.id ?? null);
      if (id && row.section) map.set(id, row.section);
    }
    return map;
  }, [serverRows]);
  const itemSection = useCallback(
    (item: DisplayItem | ThreadItem) =>
      sectionOf.get(item.type === "thread" ? item.key : item.type === "single" ? item.entry.id : (item.entries[0]?.id ?? "")),
    [sectionOf],
  );
  // Priority sort: how many rows each day holds in each part, loaded or not (the server counts them).
  const dayTotals = useMemo(() => {
    const map = new Map<string, { ranked: number; lower: number; total: number }>();
    for (const page of mergedList ? (readingQuery.data?.pages ?? []) : []) {
      for (const d of page.days ?? []) if (d.day) map.set(d.day, d);
    }
    return map;
  }, [mergedList, readingQuery.data]);
  const queueEntries = useMemo(
    () => serverRows.flatMap((row) => (row.kind === "entry" && row.entry ? [row.entry] : [])),
    [serverRows],
  );
  const firstPage = mergedList ? readingQuery.data?.pages[0] : undefined;
  // The system's threshold, which the cut-off follows when left on Automatic. Null when the signal engine is not surfacing: nothing has a score to cut off, so there is no control.
  const automaticFloor = firstPage?.radar_threshold ?? null;
  const showPriorityFloor = mergedList && !isVisitor && automaticFloor != null;

  // Every article with a row of its own, in list order. Range selection and the reader's steps count in this.
  const entries = useMemo(() => {
    if (mergedList) return queueEntries;
    // Drop duplicate ids, for the same reason as above.
    const raw = listQuery.data?.pages.flatMap((p) => p.items) ?? [];
    const seen = new Set<string>();
    return raw.filter((e) => (seen.has(e.id) ? false : (seen.add(e.id), true)));
  }, [mergedList, queueEntries, listQuery.data]);

  // A story acts like an article made of many: Starred and Bookmarked list the stories this user starred or bookmarked as story rows beside the articles.
  const threadFolder = virtualFolder === "starred" || virtualFolder === "bookmarked";
  const folderThreadQuery = useThreadList(
    {
      starred: virtualFolder === "starred" || undefined,
      bookmarked: virtualFolder === "bookmarked" || undefined,
    },
    { enabled: threadFolder },
  );
  const folderThreads = useMemo(
    () =>
      threadFolder
        ? (folderThreadQuery.data?.threads ?? []).filter((t) => !dismissedThreadIds.includes(t.id))
        : [],
    [threadFolder, folderThreadQuery.data, dismissedThreadIds],
  );
  // Rows on screen. A story is a row of its own and is not in `entries`, so a list holding only stories has zero entries but is not empty.
  const rowCount = mergedList ? serverRows.length : entries.length + folderThreads.length;

  // Re-evaluate the fallback when the user navigates to a different scope.
  // This must be declared before the fallback effect below. When the new scope's unread result is already cached and empty, both effects run in the same commit; in the other order the fallback's `true` is overwritten by this `false`, the store value ends where it started, nothing re-renders, and the list stays blank.
  useEffect(() => {
    setUnreadFallbackActive(false);
  }, [selectedFeedId, selectedCategoryId, virtualFolder, priorityMode, setUnreadFallbackActive]);

  // When the current view has no unread entries, fall back to showing all without overwriting the user's persisted "Hide Read" preference.
  useEffect(() => {
    if (!isTableView && listSettled && rowCount === 0 && hideReadPref && !unreadFallbackActive) {
      setUnreadFallbackActive(true);
    }
  }, [isTableView, listSettled, rowCount, hideReadPref, unreadFallbackActive, setUnreadFallbackActive]);

  // Hide Read is on, but this scope has no unread left, so the list is showing read entries anyway. The toggle says "(paused)" and its hint explains why, or it would look broken: every entry is marked read, yet the list is still full.
  // `rowCount > 0` matters: a scope with no entries at all also triggers the fallback, and "you're all caught up" over an empty list would be wrong.
  const caughtUpFallback =
    hideReadPref && unreadFallbackActive && !isTableView && listSettled && rowCount > 0;

  // Mobile: continuously record list scroll position so we can restore it when the reader closes (CSS display:none resets scrollTop on re-show).
  useEffect(() => {
    if (!isMobile) return;
    const el = scrollRef.current;
    if (!el) return;
    const handler = () => {
      if (!readerOpen) {
        savedScrollTopRef.current = el.scrollTop;
      }
    };
    el.addEventListener("scroll", handler, { passive: true });
    return () => el.removeEventListener("scroll", handler);
  }, [isMobile, readerOpen, effectiveViewMode]);

  // Mobile: restore scroll position after reader closes.
  useLayoutEffect(() => {
    if (!isMobile || readerOpen) return;
    const el = scrollRef.current;
    if (el && savedScrollTopRef.current > 0) {
      el.scrollTop = savedScrollTopRef.current;
    }
  }, [isMobile, readerOpen]);

  // Group consecutive CVE entries from the same feed
  const [expandedGroups, setExpandedGroups] = useState<Set<number>>(new Set());
  // Day-collapse state lives in uiStore so it persists across reload/navigation. collapseAllMode keeps days that load in later collapsed too (see effect).
  const collapsedDaysArr = useUIStore((s) => s.collapsedDays);
  const collapseAllMode = useUIStore((s) => s.collapseAllMode);
  const toggleDayCollapsed = useUIStore((s) => s.toggleDayCollapsed);
  const collapseAllDays = useUIStore((s) => s.collapseAllDays);
  const expandAllDays = useUIStore((s) => s.expandAllDays);
  const mergeCollapsedDays = useUIStore((s) => s.mergeCollapsedDays);
  const collapsedDays = useMemo(() => new Set(collapsedDaysArr), [collapsedDaysArr]);
  // Stories sit among the articles by date when the list is date-sorted; with any other sort they lead it.
  const threadDateOrder = storyDateOrder;
  // The rows in list order, before day dividers: articles (consecutive CVE entries from one feed as a group) and stories. The main list's rows come placed by the server. Starred and Bookmarked place their saved stories by date here.
  const listItems = useMemo<(DisplayItem | ThreadItem)[]>(() => {
    if (!mergedList) return interleaveThreadsByDate(groupConsecutiveEntries(entries), folderThreads, threadDateOrder);
    // One run of rows at a time, so a CVE group never spans the two parts of a day under the Priority sort.
    const out: (DisplayItem | ThreadItem)[] = [];
    let run: typeof serverRows = [];
    let seen = 0;
    const flush = () => {
      for (const item of queueItems(run)) {
        out.push(item.type === "thread" ? item : { ...item, flatIndex: item.flatIndex + seen });
      }
      seen += run.filter((row) => row.kind === "entry" && row.entry).length;
      run = [];
    };
    for (const row of serverRows) {
      if (run.length > 0 && run[0].section !== row.section) flush();
      run.push(row);
    }
    flush();
    return out;
  }, [mergedList, serverRows, entries, folderThreads, threadDateOrder]);
  // The heading over a day's lower-priority rows under the Priority sort.
  const lowerLabel = useCallback(
    (dayKey: string | null, loaded?: number) => {
      const n = (dayKey ? dayTotals.get(dayKey)?.lower : undefined) ?? loaded;
      return n != null ? `Lower priority · ${n.toLocaleString()}` : "Lower priority";
    },
    [dayTotals],
  );

  // Day dividers only make sense when entries are date-ordered. Watched, Bookmarked and Starred are saved collections, so they list as one run with no dividers.
  const showDividers = !showsAllArticles && (sortOrder === "newest" || sortOrder === "oldest");
  // The queue always arrives grouped by day.
  const dividersShown = priorityMode || showDividers;
  // Rows in the whole list, for the day dividers' progress. The merged list's count comes with its first page: a story is one row and the articles it holds are not counted.
  const { data: articleCount } = useEntriesCount(filters, !mergedList);
  const totalCount = mergedList
    ? (firstPage?.total ?? undefined)
    : articleCount != null
      ? articleCount + folderThreads.length
      : undefined;
  const virtualItems2D = useMemo<ListItem[]>(() => {
    // The rows arrive in order with stories already folded; what's left is the CVE grouping and the day dividers. A story files under the day of its newest article, the same day the server grouped it by.
    const dated = filterCollapsedDays(injectDayDividers(listItems, dividersShown), collapsedDays);
    if (!priorityMode) return dated;
    // Priority sort: under each day, the rows that cleared the threshold, a heading, then the lower-priority rows. A day with only one kind has nothing to tell apart, so it gets no heading. The divider counts the whole day, not just what has loaded.
    const out: ListItem[] = [];
    let dayKey: string | null = null;
    let hasRanked = false;
    let headed = false;
    for (const item of dated) {
      if (item.type === "divider") {
        dayKey = item.dayKey;
        hasRanked = false;
        headed = false;
        const total = dayTotals.get(item.dayKey)?.total;
        out.push(total != null ? { ...item, dayCount: total } : item);
        continue;
      }
      const section = itemSection(item);
      if (section === "ranked") hasRanked = true;
      else if (section === "rest" && hasRanked && !headed) {
        headed = true;
        out.push({ type: "section", key: `lower-${dayKey ?? "undated"}`, label: lowerLabel(dayKey) });
      }
      out.push(item);
    }
    return out;
  }, [listItems, dividersShown, collapsedDays, priorityMode, dayTotals, itemSection, lowerLabel]);
  const magazineItems = useMemo<(MagazineItem | DayDividerItem)[]>(() => {
    if (effectiveViewMode !== "magazine") return [];
    // Built from the queue rows, not from `entries`: the endpoint leaves out every article a thread groups, so a grid built from the entry list would drop a whole story (both the thread card and its articles).
    const items: MagazineItem[] = mergedList
      ? magazineQueueItems(serverRows)
      : interleaveThreadsByDate(
          entries.map((entry, i) => ({ type: "single" as const, entry, flatIndex: i })),
          folderThreads,
          threadDateOrder,
        );
    return filterCollapsedDays(
      injectDayDividers(items, dividersShown),
      collapsedDays,
    );
  }, [mergedList, serverRows, entries, folderThreads, threadDateOrder, effectiveViewMode, dividersShown, collapsedDays]);

  // The magazine grid, a day at a time. With Focus on, the day's stories and scored articles are cards and its other articles are one-line rows across the grid under them. Without day dividers there is no group to gather those rows under, so the items keep their order and each run of them becomes a full-width list where it falls. With Focus off every item is a card.
  const magazineSections = useMemo<MagazineSection[]>(() => {
    const byDay = magazineItems.some((it) => it.type === "divider");
    const sections: MagazineSection[] = [];
    const open = (divider: DayDividerItem | null) => {
      sections.push({ key: divider ? `day-${divider.dayKey}` : `run-${sections.length}`, divider, featured: [], lower: [], briefs: [] });
    };
    for (const item of magazineItems) {
      if (item.type === "divider") {
        // Priority sort: the divider counts the whole day, not just what has loaded.
        const total = priorityMode ? dayTotals.get(item.dayKey)?.total : undefined;
        open(total != null ? { ...item, dayCount: total } : item);
        continue;
      }
      // Focus: a card means the row cleared the priority threshold, article or story alike.
      const brief = focusMode && (item.type === "single" ? item.entry.priority_score == null : item.score == null);
      const last = sections[sections.length - 1];
      if (!last || (!byDay && !brief && last.briefs.length > 0)) open(null);
      const section = sections[sections.length - 1];
      if (brief) section.briefs.push(item);
      // Priority sort with Focus off: the day's lower-priority rows are cards too, under their own heading.
      else if (priorityMode && itemSection(item) === "rest") section.lower.push(item);
      else section.featured.push(item);
    }
    return sections;
  }, [magazineItems, focusMode, priorityMode, dayTotals, itemSection]);

  // Every day key rendered by the active view, used by the collapse-all / expand-all toolbar toggle. Derived from the same item list the view renders (collapse filtering keeps the dividers) so the key set matches what's on screen. Magazine renders ungrouped singles while the list renders CVE-grouped items, and a group can span midnight, so the two views can show different day dividers; reading from the wrong one would leave some days expanded. In the Priority Queue both views date a thread by its newest article, matching the day the server grouped it under.
  const activeDividerItems = effectiveViewMode === "magazine" ? magazineItems : virtualItems2D;
  const allDayKeys = useMemo(
    () =>
      activeDividerItems
        .filter((it) => it.type === "divider")
        .map((it) => (it as { dayKey: string }).dayKey),
    [activeDividerItems],
  );
  const allDaysCollapsed =
    collapseAllMode ||
    (allDayKeys.length > 0 && allDayKeys.every((k) => collapsedDays.has(k)));
  const toggleAllDays = useCallback(() => {
    // Collapsed → expand all and leave the mode; otherwise enter collapse-all mode and collapse every rendered day. The effect below keeps days that load afterward collapsed while the mode stays on.
    if (allDaysCollapsed) expandAllDays();
    else collapseAllDays(allDayKeys);
  }, [allDaysCollapsed, allDayKeys, expandAllDays, collapseAllDays]);
  // While collapse-all is active, add any newly loaded days to the collapsed set.
  useEffect(() => {
    if (collapseAllMode) mergeCollapsedDays(allDayKeys);
  }, [collapseAllMode, allDayKeys, mergeCollapsedDays]);

  // Reset expanded groups when feed/category changes
  useEffect(() => {
    setExpandedGroups(new Set());
  }, [selectedFeedId, selectedCategoryId, virtualFolder]);

  // Fetch intel badges for all loaded entries (hook handles batching)
  const allEntryIds = useMemo(
    () => entries.map((e) => e.id),
    [entries]
  );
  const { data: intelBadges } = useEntryIntelBadges(allEntryIds);

  // Clear selection when feed/category/folder changes
  useEffect(() => {
    clearEntrySelection();
  }, [selectedFeedId, selectedCategoryId, virtualFolder, clearEntrySelection]);

  // Whether the list is narrower than the width at which line 1 of a row stacks (the same 900px the row's container query uses). Tracked as a boolean so dragging the pane edge re-renders the list only when it crosses the line.
  const [listNarrow, setListNarrow] = useState(isMobile || isNarrowPane);
  useEffect(() => {
    const el = scrollRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([entry]) => setListNarrow(entry.contentRect.width <= ROW_STACK_WIDTH));
    ro.observe(el);
    return () => ro.disconnect();
    // The three views each mount their own scroll element.
  }, [effectiveViewMode, isLoading]);

  // Virtual scrolling for compact/expanded views. Stories and articles share one anatomy, so one estimate covers both.
  const compactRows = effectiveViewMode === "compact";
  // Focus, Expanded view: an article with no priority score is a brief, drawn as a one-line (compact) row. Table-fallback rows are compact already.
  const briefRows = focusMode && effectiveViewMode === "expanded";
  // Focus: an article with no score to show is a brief. Under the Priority sort those are the rows after the ranked ones.
  const isBrief = (entry: Entry) => briefRows && entry.priority_score == null;
  // Stable between renders, so the memoized group row holds.
  const rowMode = useCallback(
    (entry: Entry): "compact" | "expanded" =>
      effectiveViewMode === "compact" || (briefRows && entry.priority_score == null) ? "compact" : "expanded",
    [effectiveViewMode, briefRows],
  );
  const stackedTitleLines = (title: string | null | undefined, perLine: number) =>
    Math.min(2, Math.max(1, Math.ceil((title?.length ?? 0) / perLine)));
  /** A one-line row. Wide, it is one fixed line whatever it carries. Narrow, it stacks: padding (16) + border + source line (18) + title (17 a line, up to two) + the signal line. */
  const oneLineSize = (title: string | null | undefined, hasSignal: boolean) =>
    listNarrow ? 38 + stackedTitleLines(title, 34) * 17 + (hasSignal ? 23 : 0) : ONE_LINE_ROW_HEIGHT;
  /** A full Expanded row: padding (24) + border, line 1 (one 21px line; narrow, the source line and a title of up to two lines), the summary (two lines), the signal line. */
  const fullSize = (title: string | null | undefined, hasSummary: boolean, hasThirdLine: boolean) =>
    25 +
    (listNarrow ? 21 + stackedTitleLines(title, 28) * 21 : 21) +
    (hasSummary ? 41 : 0) +
    (hasThirdLine ? 25 : 0);
  const baseSize = compactRows ? oneLineSize(null, true) : fullSize(null, true, true);
  const entrySize = (entry: Entry) => {
    const hasSignal = entryHasSignalLine(entry, intelBadges?.[entry.id]);
    // A table-fallback row carries the column line as well: title, columns, signal.
    if (metaColumnKeys.length > 0) return 38 + stackedTitleLines(entry.title, 34) * 17 + (hasSignal ? 23 : 0);
    if (compactRows || isBrief(entry)) return oneLineSize(entry.title, hasSignal);
    return fullSize(
      entry.title,
      showEntryPreview && !!entry.summary,
      hasSignal || !!entry.author || !!entry.word_count,
    );
  };
  const virtualizer = useVirtualizer({
    count: virtualItems2D.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: (index) => {
      const item = virtualItems2D[index];
      if (!item) return baseSize;
      if (item.type === "divider") return 32;
      if (item.type === "section") return SECTION_ROW_HEIGHT;
      if (item.type === "thread") {
        // Focus: a story under the priority threshold (no score) is a one-line row, like an unscored article.
        return compactRows || (briefRows && item.score == null)
          ? oneLineSize(item.thread.title, true)
          : fullSize(item.thread.title, showEntryPreview && !!item.thread.summary, true);
      }
      if (item.type === "single") return entrySize(item.entry);
      // Collapsed group row is slightly taller; expanded = bar + N entries
      if (expandedGroups.has(item.flatIndex)) {
        return 32 + item.entries.reduce((sum, en) => sum + entrySize(en), 0);
      }
      return 120;
    },
    overscan: isMobile ? 5 : 10,
    getItemKey: (index) => {
      const item = virtualItems2D[index];
      if (!item) return index;
      if (item.type === "divider") return `divider-${item.dayKey}`;
      if (item.type === "thread" || item.type === "section") return item.key;
      return item.type === "single" ? item.entry.id : `group-${item.flatIndex}`;
    },
  });

  // Re-measure all items when view mode, Focus, expanded groups, or divider list change
  useEffect(() => {
    virtualizer.measure();
  }, [effectiveViewMode, focusMode, listNarrow, expandedGroups, virtualItems2D.length, virtualizer]);

  // When async content (intel badges) loads, force visible elements to re-measure via the DOM. This is more reliable than measure(), which only resets estimates.
  const scrollContainerRef = scrollRef;
  useLayoutEffect(() => {
    if (!intelBadges) return;
    const container = scrollContainerRef.current;
    if (!container) return;
    // Re-measure each visible virtual item by querying its DOM element
    const elements = container.querySelectorAll<HTMLElement>("[data-index]");
    elements.forEach((el) => {
      virtualizer.measureElement(el);
    });
  }, [intelBadges, virtualizer, scrollContainerRef]);


  // Magazine loads more as it scrolls. A page can add nothing to the grid (every article on it already sits in the queue or in a story), and a short grid may not scroll at all, so also load on whenever the end of the grid is in view.
  useEffect(() => {
    if (effectiveViewMode !== "magazine" || !hasNextPage || isFetchingNextPage) return;
    const el = scrollRef.current;
    if (el && el.scrollHeight - el.scrollTop - el.clientHeight < 400) fetchNextPage();
  }, [effectiveViewMode, hasNextPage, isFetchingNextPage, fetchNextPage, rowCount]);

  // Infinite scroll: fetch more when nearing the end of the virtual list
  const virtualItems = virtualizer.getVirtualItems();
  useEffect(() => {
    const lastItem = virtualItems[virtualItems.length - 1];
    if (!lastItem) return;
    if (lastItem.index >= virtualItems2D.length - 5 && hasNextPage && !isFetchingNextPage) {
      fetchNextPage();
    }
  }, [virtualItems, virtualItems2D.length, hasNextPage, isFetchingNextPage, fetchNextPage]);

  // Auto-read (mark the previous entry read on selection change) lives in MainLayout, not here: EntryList unmounts when the list is collapsed, so an effect here would miss navigation inside the reader.

  const handleEntryClick = useCallback((entry: Entry) => {
    setSelectedEntry(entry.id);
  }, [setSelectedEntry]);

  // Selectable rows (articles and stories) in visual order, so Shift+click range selection, Select All, and the bulk toolbar cover stories alongside articles in every view.
  const {
    selectableUnits,
    entryUnitIndex,
    threadUnitIndex,
    visibleThreads,
    allSelectableEntryIds,
  } = useMemo(() => {
    const units: string[][] = [];
    const byEntry = new Map<string, number>();
    const byThread = new Map<string, number>();
    const threads: StoryThread[] = [];
    const seenThreads = new Set<string>();
    const pushEntry = (entry: Entry) => {
      if (byEntry.has(entry.id)) return;
      byEntry.set(entry.id, units.length);
      units.push([entry.id]);
    };
    const pushThread = (thread: StoryThread) => {
      if (seenThreads.has(thread.id)) return;
      seenThreads.add(thread.id);
      threads.push(thread);
      byThread.set(thread.id, units.length);
      units.push(thread.entry_ids);
    };

    if (effectiveViewMode === "magazine") {
      for (const section of magazineSections) {
        for (const item of [...section.featured, ...section.lower, ...section.briefs]) {
          if (item.type === "thread") pushThread(item.thread);
          else pushEntry(item.entry);
        }
      }
    } else {
      for (const item of listItems) {
        if (item.type === "thread") pushThread(item.thread);
        else if (item.type === "single") pushEntry(item.entry);
        else for (const entry of item.entries) pushEntry(entry);
      }
    }

    const allIds = new Set<string>();
    for (const ids of units) {
      for (const id of ids) allIds.add(id);
    }
    return {
      selectableUnits: units,
      entryUnitIndex: byEntry,
      threadUnitIndex: byThread,
      visibleThreads: threads,
      allSelectableEntryIds: Array.from(allIds),
    };
  }, [effectiveViewMode, magazineSections, listItems]);

  const isThreadChecked = useCallback(
    (thread: StoryThread) =>
      thread.entry_ids.length > 0 && thread.entry_ids.every((id) => selectedEntryIds.has(id)),
    [selectedEntryIds],
  );

  const isThreadIndeterminate = useCallback(
    (thread: StoryThread) =>
      thread.entry_ids.some((id) => selectedEntryIds.has(id)) &&
      !thread.entry_ids.every((id) => selectedEntryIds.has(id)),
    [selectedEntryIds],
  );

  const selectedThreads = useMemo(
    () =>
      visibleThreads.filter(
        (t) => t.entry_ids.length > 0 && t.entry_ids.every((id) => selectedEntryIds.has(id)),
      ),
    [visibleThreads, selectedEntryIds],
  );

  const tableQueueRows = useMemo(() => {
    if (mergedList) return serverRows;
    if (folderThreads.length === 0) return undefined;
    type TableQueueRow = Pick<ReadingListRow, "kind" | "score" | "entry" | "thread">;
    return listItems.flatMap<TableQueueRow>((item) => {
      if (item.type === "thread") {
        return [{ kind: "thread", thread: item.thread, score: item.score, entry: null }];
      }
      const itemEntries = item.type === "single" ? [item.entry] : item.entries;
      return itemEntries.map((entry) => ({
        kind: "entry",
        entry,
        score: entry.priority_score ?? null,
        thread: null,
      }));
    });
  }, [mergedList, serverRows, folderThreads.length, listItems]);

  const handleCheckboxClick = useCallback((index: number, entryId: string, e: React.MouseEvent) => {
    // Bulk actions all write; a visitor never enters bulk mode.
    if (isVisitor) return;
    const unitIndex = entryUnitIndex.get(entryId) ?? index;
    if (e.shiftKey && lastSelectedIndex !== null && lastSelectedIndex < selectableUnits.length) {
      // Range select across articles and stories in visual order
      const start = Math.min(lastSelectedIndex, unitIndex);
      const end = Math.max(lastSelectedIndex, unitIndex);
      const merged = new Set(selectedEntryIds);
      for (let i = start; i <= end; i++) {
        for (const id of selectableUnits[i] ?? []) merged.add(id);
      }
      setEntrySelection(Array.from(merged));
    } else {
      toggleEntrySelection(entryId);
    }
    setLastSelectedIndex(unitIndex);
  }, [isVisitor, entryUnitIndex, selectableUnits, lastSelectedIndex, selectedEntryIds, toggleEntrySelection, setEntrySelection, setLastSelectedIndex]);

  const handleThreadCheckboxClick = useCallback((thread: StoryThread, e?: React.MouseEvent) => {
    if (isVisitor || thread.entry_ids.length === 0) return;
    const unitIndex = threadUnitIndex.get(thread.id) ?? null;
    if (
      e?.shiftKey &&
      unitIndex !== null &&
      lastSelectedIndex !== null &&
      lastSelectedIndex < selectableUnits.length
    ) {
      const start = Math.min(lastSelectedIndex, unitIndex);
      const end = Math.max(lastSelectedIndex, unitIndex);
      const merged = new Set(selectedEntryIds);
      for (let i = start; i <= end; i++) {
        for (const id of selectableUnits[i] ?? []) merged.add(id);
      }
      setEntrySelection(Array.from(merged));
    } else {
      const next = new Set(selectedEntryIds);
      if (thread.entry_ids.every((id) => next.has(id))) {
        for (const id of thread.entry_ids) next.delete(id);
      } else {
        for (const id of thread.entry_ids) next.add(id);
      }
      setEntrySelection(Array.from(next));
    }
    if (unitIndex !== null) setLastSelectedIndex(unitIndex);
  }, [isVisitor, threadUnitIndex, selectableUnits, lastSelectedIndex, selectedEntryIds, setEntrySelection, setLastSelectedIndex]);

  const handleSelectAll = useCallback(() => {
    if (
      allSelectableEntryIds.length > 0 &&
      allSelectableEntryIds.every((id) => selectedEntryIds.has(id))
    ) {
      clearEntrySelection();
    } else {
      setEntrySelection(allSelectableEntryIds);
    }
  }, [allSelectableEntryIds, selectedEntryIds, clearEntrySelection, setEntrySelection]);

  // Mark all entries above the currently selected entry as read
  const handleMarkAboveAsRead = useCallback(() => {
    const currentIndex = entries.findIndex((e) => e.id === selectedEntryId);
    if (currentIndex <= 0) return; // Nothing above if first or not found
    const aboveIds = entries.slice(0, currentIndex).filter((e) => !e.is_read).map((e) => e.id);
    if (aboveIds.length === 0) return;
    bulkAction.mutate(
      { entry_ids: aboveIds, action: "read" },
      {
        onSuccess: () =>
          toastMarkedRead(aboveIds.length, () =>
            bulkAction.mutateAsync({ entry_ids: aboveIds, action: "unread" }),
          ),
      },
    );
  }, [entries, selectedEntryId, bulkAction]);

  // What "Mark read" covers: exactly what this view lists. The Priority sort lists the same articles as Newest, in another order, so it marks the same ones.
  const markScope: MarkAllReadScope = useMemo(
    () => ({
      feed_id: selectedFeedId || undefined,
      category_id: selectedCategoryId || undefined,
      is_starred: virtualFolder === "starred" || undefined,
      is_bookmarked: virtualFolder === "bookmarked" || undefined,
      watched: virtualFolder === "watched" || undefined,
      change_type: changeTypeFilter || undefined,
      since: filters.since || undefined,
      before: filters.before || undefined,
    }),
    [selectedFeedId, selectedCategoryId, virtualFolder, changeTypeFilter, filters.since, filters.before],
  );
  // "Older than today" = the same scope, cut off at local midnight (or the view's own earlier end).
  const olderScope: MarkAllReadScope = useMemo(() => {
    const midnight = new Date();
    midnight.setHours(0, 0, 0, 0);
    const cut = midnight.toISOString();
    return { ...markScope, before: markScope.before && markScope.before < cut ? markScope.before : cut };
  }, [markScope]);

  // Counts load only while the menu is open. dedup is off so the number matches what gets marked (duplicate copies are marked too).
  const [markMenuOpen, setMarkMenuOpen] = useState(false);
  const countEnabled = markMenuOpen && !isVisitor;
  const { data: allCount } = useEntriesCount({ ...markScope, is_read: false, dedup: false }, countEnabled);
  const { data: olderCount } = useEntriesCount({ ...olderScope, is_read: false, dedup: false }, countEnabled);
  // Unread rows in the ranked queue, shown beside "Priority" in the sort menu. A visitor has read nothing, so the number would mean nothing.
  const queueCount = usePriorityQueueCount(priorityFloor);
  const priorityCountLabel = !isVisitor && queueCount > 0 ? queueCount.toLocaleString() : undefined;
  // What the sort control shows: Priority only where it is in effect.
  const shownSort: SortOrder = priorityMode ? "radar" : sortOrder;
  const aboveCount = useMemo(() => {
    if (!markMenuOpen) return 0;
    const idx = entries.findIndex((e) => e.id === selectedEntryId);
    return idx > 0 ? entries.slice(0, idx).filter((e) => !e.is_read).length : 0;
  }, [markMenuOpen, entries, selectedEntryId]);

  // "Above" only means something with an entry selected that isn't the first.
  const canMarkAbove = !!selectedEntryId && entries.findIndex((e) => e.id === selectedEntryId) > 0;

  // The rows in the order the reader steps through them, which is the order they are listed in.
  const stepItems = listItems;

  // Build a flat navigation list of the articles (for keyboard nav)
  const navEntries = useMemo(() => {
    const result: Entry[] = [];
    for (const item of stepItems) {
      if (item.type === "thread") continue;
      if (item.type === "single") {
        result.push(item.entry);
      } else {
        // For collapsed groups, use the first entry as representative; for expanded groups, include all entries
        if (expandedGroups.has(item.flatIndex)) {
          result.push(...item.entries);
        } else {
          result.push(item.entries[0]);
        }
      }
    }
    return result;
  }, [stepItems, expandedGroups]);

  // Sync navigation list to store for prev/next buttons in reader
  const setEntryNavigationIds = useUIStore((s) => s.setEntryNavigationIds);
  const setReaderNavKeys = useUIStore((s) => s.setReaderNavKeys);
  useEffect(() => {
    setEntryNavigationIds(navEntries.map((e) => e.id));
    // A story is a row of its own, so the reader's ‹ › and j/k step onto it where it sits among the articles.
    setReaderNavKeys(
      stepItems.flatMap((item) => {
        if (item.type === "thread") return [threadNavKey(item.thread.slug)];
        if (item.type === "single") return [item.entry.id];
        return expandedGroups.has(item.flatIndex) ? item.entries.map((en) => en.id) : [item.entries[0].id];
      }),
    );
  }, [navEntries, stepItems, expandedGroups, setEntryNavigationIds, setReaderNavKeys]);

  // Keyboard navigation
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      // A <select> (native, or the themed Select's trigger) counts as typing too. Without it, keystrokes in any dropdown in a modal above this list reach the list: with a feed's "Poll interval" focused, j/k and the arrows navigated the list behind the dialog, s starred, m marked read and Enter opened an article.
      if (
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target instanceof HTMLSelectElement ||
        target?.closest?.("[data-select]") ||
        target?.isContentEditable
      ) return;
      // A modified key (⌘S, Ctrl+B) belongs to the browser, not to a list shortcut.
      if (e.metaKey || e.ctrlKey || e.altKey) return;

      // Enter on a focused external link means "follow it". Without this the shortcut below calls preventDefault() on the keypress and opens the selected entry's own URL instead; the link never fires, and neither does the external-link confirmation that guards it. Links within the app are not affected.
      if (e.key === "Enter") {
        const link = target?.closest("a[href]");
        if (link instanceof HTMLAnchorElement && isExternalWebUrl(link.getAttribute("href") ?? "")) return;
      }

      // Escape clears bulk selection
      if (e.key === "Escape" && bulkMode) {
        e.preventDefault();
        clearEntrySelection();
        return;
      }

      const currentIndex = navEntries.findIndex((en) => en.id === selectedEntryId);

      const findItemIdx = (entryId: string) =>
        virtualItems2D.findIndex((di) => {
          if (di.type === "single") return di.entry.id === entryId;
          if (di.type === "group") return di.entries.some((en) => en.id === entryId);
          return false;
        });

      const findThreadIdx = (slug: string) =>
        virtualItems2D.findIndex((di) => di.type === "thread" && di.thread.slug === slug);

      // Step through the rows as listed, stories included, so j/k land on a story row as they do on an article (and work while a story is open). For articles, fall back to the visit history: with auto-read on, the article you just came from is already gone from a Hide Read list, so list indexes alone can't step backward.
      const step = (direction: "prev" | "next") => {
        const currentKey = selectedThreadSlug ? threadNavKey(selectedThreadSlug) : selectedEntryId;
        const nextKey = adjacentNavKey(direction, currentKey, readerNavKeys);
        if (nextKey) {
          const target = parseNavKey(nextKey);
          if (target.kind === "thread") {
            setSelectedThread(target.slug);
            const idx = findThreadIdx(target.slug);
            if (idx >= 0) virtualizer.scrollToIndex(idx, { align: "auto" });
          } else {
            setSelectedEntry(target.id);
            const idx = findItemIdx(target.id);
            if (idx >= 0) virtualizer.scrollToIndex(idx, { align: "auto" });
          }
          return;
        }
        if (selectedThreadSlug) return;
        const targetId = adjacentEntryId(
          direction,
          selectedEntryId,
          navEntries.map((en) => en.id),
          navTrail,
          navTrailIndex,
        );
        if (!targetId) return;
        setSelectedEntry(targetId);
        const diIdx = findItemIdx(targetId);
        if (diIdx >= 0) virtualizer.scrollToIndex(diIdx, { align: "auto" });
      };

      // s / b / m act on the docked article when one is open beside a story or article (its toggles show these keys), else on the selected one.
      const keyTarget = storyDockEntryId ?? selectedEntryId;

      if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault();
        step("next");
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        step("prev");
      } else if (e.key === "o" || e.key === "Enter") {
        e.preventDefault();
        const current = navEntries[currentIndex];
        // "noopener" only (no noreferrer): keeps the referrer this shortcut has always sent.
        if (current?.url) openExternalUrl(current.url, { features: "noopener" });
      } else if (e.key === "s") {
        e.preventDefault();
        if (keyTarget) toggleStar.mutate(keyTarget);
      } else if (e.key === "b") {
        e.preventDefault();
        if (keyTarget) toggleBookmark.mutate(keyTarget);
      } else if (e.key === "M" && e.shiftKey) {
        e.preventDefault();
        handleMarkAboveAsRead();
      } else if (e.key === "m") {
        e.preventDefault();
        if (keyTarget) markRead.mutate(keyTarget);
      } else if (e.key === "x") {
        // Toggle checkbox for the selected story or entry (a visitor has no bulk actions)
        e.preventDefault();
        if (isVisitor) return;
        if (selectedThreadSlug) {
          const activeThread = visibleThreads.find((t) => t.slug === selectedThreadSlug);
          if (activeThread) handleThreadCheckboxClick(activeThread);
        } else {
          const current = navEntries[currentIndex];
          if (current) {
            toggleEntrySelection(current.id);
            setLastSelectedIndex(entryUnitIndex.get(current.id) ?? currentIndex);
          }
        }
      }
    };

    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  });

  // One cell of the magazine grid: a day divider, a story card or an article card.
  const renderMagazineItem = (item: MagazineItem | DayDividerItem) => {
    if (item.type === "divider") {
      const isCollapsed = collapsedDays.has(item.dayKey);
      return (
        <div
          key={`divider-${item.dayKey}`}
          className={`${styles.dayDivider} ${styles.dayDividerMagazine} ${isCollapsed ? styles.dayDividerCollapsed : ""}`}
        >
          <Hint title={isCollapsed ? "Expand day" : "Collapse day"}>
            <button
              type="button"
              className={styles.dayDividerToggle}
              onClick={(e) => {
                e.stopPropagation();
                toggleDayCollapsed(item.dayKey);
              }}
              aria-label={isCollapsed ? "Expand day" : "Collapse day"}
              aria-expanded={!isCollapsed}
            >
              <span className={isCollapsed ? styles.dayDividerCaretCollapsed : styles.dayDividerCaret}><IconChevronDown size={14} stroke={1.75} aria-hidden /></span>
            </button>
          </Hint>
          <span className={styles.dayDividerLabel}>{item.label}</span>
          {isVisitor && (<><span className={styles.dayDividerDot}>·</span>
          <span className={styles.dayDividerCount}>
            {item.dayCount}
            <span className={styles.dayDividerCountEntries}>
              {" "}{item.dayCount === 1 ? "entry" : "entries"}
            </span>
          </span></>)}
          {/* Visitors: no read state to mark, no AI summary. */}
          {!isVisitor && (<><span className={styles.dayDividerSpacer} aria-hidden />
          {/* Marks every article published that day, including the ones folded into its stories. Under every sort a divider covers its whole day, so the button always matches what the day lists. */}
          <MarkDayReadButton
            dayKey={item.dayKey}
            dayCount={item.dayCount}
            feedId={summaryFilters.feed_id}
            categoryId={summaryFilters.category_id}
          />
          <DayDividerSummary
            dayKey={item.dayKey}
            dayCount={item.dayCount}
            filters={summaryFilters}
            label={item.label}
          />
          </>)}
          <DayIntelChips
            dayKey={item.dayKey}
            filters={summaryFilters}
            focus={dayFocus}
            onFocus={onDayFocus}
          />
        </div>
      
      );
    }
    if (item.type === "thread") {
      // No expand-in-place here: the thread's timeline is a vertical list that fits a row, not a card. Clicking the card opens the story.
      return (
        <MagazineThreadCard
          key={item.key}
          thread={item.thread}
          score={item.score}
          isSelected={selectedThreadSlug === item.thread.slug}
          isChecked={isThreadChecked(item.thread)}
          isIndeterminate={isThreadIndeterminate(item.thread)}
          bulkMode={bulkMode}
          onOpen={() => setSelectedThread(item.thread.slug)}
          onCheck={(e) => handleThreadCheckboxClick(item.thread, e)}
        />
      );
    }
    if (item.type !== "single") return null;
    return (
      <MagazineCard
        key={item.entry.id}
        entry={item.entry}
        isSelected={selectedEntryId === item.entry.id}
        isChecked={selectedEntryIds.has(item.entry.id)}
        bulkMode={bulkMode}
        onClick={() => handleEntryClick(item.entry)}
        onCheck={(e) => handleCheckboxClick(item.flatIndex, item.entry.id, e)}
        intelCounts={intelBadges?.[item.entry.id]}
        intelMode={feedIntelMap[item.entry.feed_id]?.mode}
        aiAnalysis={feedIntelMap[item.entry.feed_id]?.ai}
        autoExtract={feedIntelMap[item.entry.feed_id]?.auto}
      />
    );
  };

  return (
    <div className={styles.container} role="region" aria-label="Entry list">
      {bulkMode ? (
        <BulkActionsToolbar
          selectedIds={selectedEntryIds}
          selectedThreads={selectedThreads}
          totalCount={allSelectableEntryIds.length}
          onSelectAll={handleSelectAll}
          onClearSelection={() => { clearEntrySelection(); setBatchResult(null); }}
        />
      ) : (
        <div className={styles.toolbar} ref={setToolbarEl}>
          <div className={styles.toolbarLeft}>
            {!isVisitor && <MarkReadSplitButton
              onMarkAll={() => markAllRead.mutate(markScope)}
              onMarkAbove={handleMarkAboveAsRead}
              onMarkOlder={() => markAllRead.mutate(olderScope)}
              canMarkAbove={canMarkAbove}
              counts={{
                all: allCount,
                above: aboveCount,
                older: olderCount,
              }}
              onOpenChange={setMarkMenuOpen}
            />}
            {foldLevel === 0 && !isTableView && dividersShown && allDayKeys.length > 0 && (
              <button
                type="button"
                className={styles.toolbarGhost}
                onClick={toggleAllDays}
                title={allDaysCollapsed ? "Expand all days" : "Collapse all days"}
              >
                {allDaysCollapsed ? <IconFoldDown size={14} stroke={1.75} aria-hidden /> : <IconFoldUp size={14} stroke={1.75} aria-hidden />}
                {allDaysCollapsed ? "Expand all" : "Collapse all"}
              </button>
            )}
          </div>
          <div className={styles.toolbarRight}>
            {/* Hide read stays hidden in table view, where the table's State column filter handles read/unread. Auto-read applies everywhere. The dot shows the switch state: filled accent when on, grey when off, an accent ring when Hide read is on but paused. */}
            {foldLevel < 2 && !isTableView && !isVisitor && !showsAllArticles && (
              <Hint
                title={caughtUpFallback ? "You’re all caught up" : "Hide read"}
                body={
                  caughtUpFallback
                    ? "Nothing is unread here, so Hide read is paused and every entry is showing."
                    : "Shows only articles you haven’t read yet."
                }
              >
                <button
                  type="button"
                  className={`${styles.toolbarBtn} ${styles.toggleBtn} ${effectiveShowUnreadOnly ? styles.toggleOn : ""} ${caughtUpFallback ? styles.togglePaused : ""}`}
                  // Paused, the toggle would turn filtering back on over an empty scope and pause again; a click there means "turn Hide read off".
                  onClick={caughtUpFallback ? () => setHideRead(false) : toggleHideRead}
                  aria-pressed={effectiveShowUnreadOnly || caughtUpFallback}
                >
                  <span className={styles.toggleDot} aria-hidden="true" />
                  Hide read{caughtUpFallback ? " (paused)" : ""}
                </button>
              </Hint>
            )}
            {foldLevel < 2 && !isVisitor && (
            <Hint
              title="Auto-read"
              body="Marks articles as read when they scroll out of view."
              aside="When off, articles stay unread until you mark them."
            >
              <button
                type="button"
                className={`${styles.toolbarBtn} ${styles.toggleBtn} ${markReadOnScroll ? styles.toggleOn : ""}`}
                onClick={toggleMarkReadOnScroll}
                aria-pressed={markReadOnScroll}
              >
                <span className={styles.toggleDot} aria-hidden="true" />
                Auto-read
              </button>
            </Hint>
            )}
            {/* Focus is a way of drawing the list, not a write, so visitors get it too. In Compact it has nothing to change: it stays in place, dimmed, and its hint says why. */}
            {foldLevel < 2 && !isTableView && (
              <Hint title="Focus" body={focusHint}>
                <button
                  type="button"
                  className={`${styles.toolbarBtn} ${styles.toggleBtn} ${focusMode ? styles.toggleOn : ""} ${focusApplies ? "" : styles.toggleDisabled}`}
                  onClick={focusApplies ? toggleFocusMode : undefined}
                  aria-pressed={focusMode}
                  aria-disabled={focusApplies ? undefined : true}
                >
                  <span className={styles.toggleDot} aria-hidden="true" />
                  Focus
                </button>
              </Hint>
            )}
            {foldLevel < 2 && showPriorityFloor && automaticFloor != null && (
              <PriorityFloorControl
                value={priorityFloor}
                automatic={automaticFloor}
                onCommit={commitPriorityFloor}
                buttonClassName={styles.toolbarBtn}
              />
            )}
            {isTableView && <span ref={setTableControlsSlot} className={styles.tableControlsSlot} />}
            {foldLevel === 0 && (
            <Hint
              title="Sort"
              body="How the list is ordered. Newest first by default."
              aside={priorityAvailable ? "Priority goes a day at a time: the articles and stories that clear the priority threshold by score, then that day’s lower priority ones by date." : undefined}
            >
              <span className={styles.hintAnchor}>
                <Select
                  variant="ghost"
                  value={shownSort}
                  onChange={(v) => setSortOrder(v as SortOrder)}
                  aria-label="Sort order"
                >
                  <option value="newest">Newest</option>
                  {/* The number is how many unread rows the ranked queue holds. */}
                  {priorityAvailable && (
                    <option value="radar" data-count={priorityCountLabel}>Priority</option>
                  )}
                  <option value="oldest">Oldest</option>
                  <option value="shortest">Shortest</option>
                  <option value="longest">Longest</option>
                  <option value="title_asc">Title A-Z</option>
                  <option value="title_desc">Title Z-A</option>
                </Select>
              </span>
            </Hint>
            )}
            {foldLevel < 2 && (
            <Segmented<ViewMode>
              label="View mode"
              size="sm"
              className={styles.viewSwitch}
              value={viewMode}
              onChange={setViewMode}
              options={VIEW_MODE_OPTIONS}
            />
            )}
            {foldLevel > 0 && (
              <ToolbarDropdown
                label="More"
                hideChevron
                triggerClassName={styles.moreBtn}
                trigger={<IconDots size={14} stroke={1.75} aria-hidden />}
              >
                {foldLevel === 2 && (
                  <DropdownSubMenu label={`View: ${VIEW_MODE_OPTIONS.find((o) => o.value === viewMode)?.title ?? viewMode}`}>
                    {VIEW_MODE_OPTIONS.map((o) => (
                      <DropdownItem
                        key={o.value}
                        icon={o.label}
                        label={o.title ?? o.value}
                        active={viewMode === o.value}
                        onClick={() => setViewMode(o.value)}
                      />
                    ))}
                  </DropdownSubMenu>
                )}
                {foldLevel === 2 && !isTableView && !isVisitor && !showsAllArticles && (
                  <DropdownItem
                    icon={<span className={`${styles.toggleDot} ${effectiveShowUnreadOnly ? styles.toggleDotOn : ""} ${caughtUpFallback ? styles.toggleDotPaused : ""}`} />}
                    label={caughtUpFallback ? "Hide read (paused)" : "Hide read"}
                    active={effectiveShowUnreadOnly}
                    onClick={caughtUpFallback ? () => setHideRead(false) : toggleHideRead}
                  />
                )}
                {foldLevel === 2 && !isVisitor && (
                  <DropdownItem
                    icon={<span className={`${styles.toggleDot} ${markReadOnScroll ? styles.toggleDotOn : ""}`} />}
                    label="Auto-read"
                    active={markReadOnScroll}
                    onClick={toggleMarkReadOnScroll}
                  />
                )}
                {foldLevel === 2 && !isTableView && (
                  <DropdownItem
                    icon={<span className={`${styles.toggleDot} ${focusMode ? styles.toggleDotOn : ""}`} />}
                    label="Focus"
                    active={focusMode}
                    disabled={!focusApplies}
                    onClick={toggleFocusMode}
                  />
                )}
                {foldLevel === 2 && showPriorityFloor && automaticFloor != null && (
                  <DropdownSubMenu label={floorLabel(priorityFloor)}>
                    <PriorityFloorPanel value={priorityFloor} automatic={automaticFloor} onCommit={commitPriorityFloor} />
                  </DropdownSubMenu>
                )}
                {!isTableView && dividersShown && allDayKeys.length > 0 && (
                  <DropdownItem
                    icon={allDaysCollapsed ? <IconFoldDown size={14} stroke={1.75} aria-hidden /> : <IconFoldUp size={14} stroke={1.75} aria-hidden />}
                    label={allDaysCollapsed ? "Expand all days" : "Collapse all days"}
                    onClick={toggleAllDays}
                  />
                )}
                <DropdownSubMenu label={`Sort: ${SORT_LABELS[shownSort] ?? shownSort}`}>
                  {(Object.keys(SORT_LABELS) as SortOrder[])
                    .filter((key) => key !== "radar" || priorityAvailable)
                    .map((key) => (
                      <DropdownItem
                        key={key}
                        label={SORT_LABELS[key] ?? key}
                        active={shownSort === key}
                        shortcut={key === "radar" ? priorityCountLabel : undefined}
                        onClick={() => setSortOrder(key)}
                      />
                    ))}
                </DropdownSubMenu>
                {tableTooNarrow && (
                  <div className={styles.toolbarMenuNote}>
                    Table view resumes when the list is wider than {TABLE_MIN_WIDTH}px.
                  </div>
                )}
              </ToolbarDropdown>
            )}
          </div>
        </div>
      )}

      {batchResult && (
        <div className={styles.batchResultBanner}>
          <div className={styles.batchResultHeader}>
            <strong>{batchResult.type}</strong>
            <Hint title="Close"><button aria-label="Close"
              className={styles.batchResultDismiss}
              onClick={() => setBatchResult(null)}
            >
              <IconX size={16} stroke={1.75} aria-hidden />
            </button></Hint>
          </div>
          <pre className={styles.batchResultContent}>{batchResult.content}</pre>
        </div>
      )}

      {/* A chip can filter its day down to nothing, which would take the divider and the active chip that clears it off screen. This bar is the one control that is always visible while a day filter is active. */}
      {dayFocus && !priorityMode && (
        <div className={styles.dayFocusBar}>
          <span className={styles.dayFocusLabel}>
            Showing only {dayFocus.label}
          </span>
          <button
            type="button"
            className={styles.dayFocusClear}
            onClick={() => setDayFocus(null)}
          >
            Clear filter
          </button>
        </div>
      )}

      {showChangeTypeFilter && (
        <div className={filterStyles.filterBar}>
          <div className={filterStyles.filterGroup}>
            {[
              { value: "", label: "All Changes" },
              { value: "added", label: "New Files" },
              { value: "modified", label: "Modified" },
            ].map((f) => (
              <button
                key={f.value}
                className={`${filterStyles.chip} ${changeTypeFilter === f.value ? filterStyles.chipActive : ""}`}
                onClick={() => setChangeTypeFilter(f.value)}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* View-matched loading placeholders; table view renders its own skeleton rows under its sticky header instead. */}
      {isLoading && !isTableView && (
        effectiveViewMode === "magazine" ? <MagazineSkeleton /> : <EntryListSkeleton />
      )}

      {isTableView ? (
        /* Table view — flat, sortable, filterable grid of all entries */
        <EntryTableView
          entries={entries}
          intelBadges={intelBadges}
          // Stories sit in the main list and in the Starred / Bookmarked folders; `entries` alone has neither a story's row nor the articles a live story withholds.
          queueRows={tableQueueRows}
          totalCount={totalCount ?? undefined}
          hasNextPage={!!hasNextPage}
          isFetchingNextPage={isFetchingNextPage}
          fetchNextPage={fetchNextPage}
          isLoading={isLoading}
          uploadsFeed={selectedFeed?.feed_type === "manual"}
          barSlot={tableControlsSlot}
          barButtonClassName={styles.ghostBtn}
        />
      ) : effectiveViewMode === "magazine" ? (
        /* Magazine / card grid view */
        <div ref={scrollRef} className={styles.list} onScroll={() => {
          if (!scrollRef.current || !hasNextPage || isFetchingNextPage) return;
          const { scrollTop, scrollHeight, clientHeight } = scrollRef.current;
          if (scrollHeight - scrollTop - clientHeight < 400) fetchNextPage();
        }}>
          {pullDistance > 0 && (
            <div className={styles.pullIndicator} style={{ height: pullDistance }}>
              <div className={`${styles.pullSpinner} ${isRefreshing ? styles.pullSpinnerActive : ""}`}
                   style={{ opacity: Math.min(pullDistance / 64, 1) }}>
                {isRefreshing ? "Refreshing..." : pullDistance >= 64 ? "Release to refresh" : "Pull to refresh"}
              </div>
            </div>
          )}
          <div className={styles.magazineGrid}>
            {magazineSections.map((section) => (
              <Fragment key={section.key}>
                {section.divider && renderMagazineItem(section.divider)}
                {section.featured.map(renderMagazineItem)}
                {section.lower.length > 0 && section.featured.length > 0 && (
                  <div className={`${styles.magazineBriefsLabel} ${styles.magazineSectionLabel}`}>
                    {lowerLabel(section.divider?.dayKey ?? null, section.lower.length)}
                  </div>
                )}
                {section.lower.map(renderMagazineItem)}
                {section.briefs.length > 0 && (
                  <div className={styles.magazineBriefs}>
                    {/* The label says why these are small; with no cards above them there is nothing to tell them apart from. */}
                    {section.divider && section.featured.length > 0 && (
                      <div className={styles.magazineBriefsLabel}>
                        {priorityMode
                          ? lowerLabel(section.divider.dayKey, section.briefs.length)
                          : `Lower priority · ${section.briefs.length}`}
                      </div>
                    )}
                    <div className={styles.magazineBriefList}>
                      {section.briefs.map((item) => item.type === "thread" ? (
                        <ThreadRow
                          key={item.key}
                          thread={item.thread}
                          score={item.score}
                          onOpenThread={() => setSelectedThread(item.thread.slug)}
                          isSelected={selectedThreadSlug === item.thread.slug}
                          isChecked={isThreadChecked(item.thread)}
                          isIndeterminate={isThreadIndeterminate(item.thread)}
                          bulkMode={bulkMode}
                          onCheck={(e) => handleThreadCheckboxClick(item.thread, e)}
                          viewMode="compact"
                        />
                      ) : (
                        <EntryRow
                          key={item.entry.id}
                          entry={item.entry}
                          isSelected={selectedEntryId === item.entry.id}
                          isChecked={selectedEntryIds.has(item.entry.id)}
                          bulkMode={bulkMode}
                          viewMode="compact"
                          onClick={() => handleEntryClick(item.entry)}
                          onCheck={(e) => handleCheckboxClick(item.flatIndex, item.entry.id, e)}
                          intelCounts={intelBadges?.[item.entry.id]}
                          intelMode={feedIntelMap[item.entry.feed_id]?.mode}
                          aiAnalysis={feedIntelMap[item.entry.feed_id]?.ai}
                          autoExtract={feedIntelMap[item.entry.feed_id]?.auto}
                        />
                      ))}
                    </div>
                  </div>
                )}
              </Fragment>
            ))}
          </div>
          {isFetchingNextPage && <div className={styles.loading}>Loading more...</div>}
          {/* Counted over the rendered cards, not over `entries`: a queue made entirely of story threads has no standalone entries and would otherwise show the empty message under a full grid. */}
          {listSettled && rowCount === 0 && (
            <div className={styles.empty}>No entries to display</div>
          )}
        </div>
      ) : (
        /* Compact/Expanded: virtualized list */
        <div ref={scrollRef} className={styles.list}>
          {pullDistance > 0 && (
            <div className={styles.pullIndicator} style={{ height: pullDistance }}>
              <div className={`${styles.pullSpinner} ${isRefreshing ? styles.pullSpinnerActive : ""}`}
                   style={{ opacity: Math.min(pullDistance / 64, 1) }}>
                {isRefreshing ? "Refreshing..." : pullDistance >= 64 ? "Release to refresh" : "Pull to refresh"}
              </div>
            </div>
          )}
          <div style={{ height: virtualizer.getTotalSize(), width: "100%", position: "relative" }}>
            {virtualItems.map((virtualRow) => {
              const item = virtualItems2D[virtualRow.index];
              if (!item) return null;

              const key =
                item.type === "divider"
                  ? `divider-${item.dayKey}`
                  : item.type === "thread" || item.type === "section"
                    ? item.key
                    : item.type === "single"
                      ? item.entry.id
                      : `group-${item.flatIndex}`;

              return (
                <div
                  key={key}
                  data-index={virtualRow.index}
                  ref={virtualizer.measureElement}
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    transform: `translateY(${virtualRow.start}px)`,
                  }}
                >
                  {item.type === "divider" ? (
                    (() => {
                      const isCollapsed = collapsedDays.has(item.dayKey);
                      return (
                        <div className={`${styles.dayDivider} ${isCollapsed ? styles.dayDividerCollapsed : ""}`}>
                          <Hint title={isCollapsed ? "Expand day" : "Collapse day"}>
                            <button
                              type="button"
                              className={styles.dayDividerToggle}
                              onClick={(e) => {
                                e.stopPropagation();
                                toggleDayCollapsed(item.dayKey);
                              }}
                              aria-label={isCollapsed ? "Expand day" : "Collapse day"}
                              aria-expanded={!isCollapsed}
                            >
                              <span className={isCollapsed ? styles.dayDividerCaretCollapsed : styles.dayDividerCaret}><IconChevronDown size={14} stroke={1.75} aria-hidden /></span>
                            </button>
                          </Hint>
                          <span className={styles.dayDividerLabel}>{item.label}</span>
                          {isVisitor && (<><span className={styles.dayDividerDot}>·</span>
                          <span className={styles.dayDividerCount}>
                            {item.dayCount}
                            <span className={styles.dayDividerCountEntries}>
                              {" "}{item.dayCount === 1 ? "entry" : "entries"}
                            </span>
                          </span></>)}
                          {/* Visitors: no read state to mark, no AI summary. */}
                          {!isVisitor && (<><span className={styles.dayDividerSpacer} aria-hidden />
                          <MarkDayReadButton
                            dayKey={item.dayKey}
                            dayCount={item.dayCount}
                            feedId={summaryFilters.feed_id}
                            categoryId={summaryFilters.category_id}
                          />
                          <DayDividerSummary
                            dayKey={item.dayKey}
                            dayCount={item.dayCount}
                            filters={summaryFilters}
                            label={item.label}
                          />
                          </>)}
                          <DayIntelChips
                            dayKey={item.dayKey}
                            filters={summaryFilters}
                            focus={dayFocus}
                            onFocus={onDayFocus}
                          />
                        </div>
                      );
                    })()
                  ) : item.type === "section" ? (
                    <div className={styles.sectionLabel}>{item.label}</div>
                  ) : item.type === "thread" ? (
                    (() => {
                      // Focus: a story under the priority threshold is a one-line row, with no summary.
                      const brief = briefRows && item.score == null;
                      return (
                        <ThreadRow
                          thread={item.thread}
                          score={item.score}
                          onOpenThread={() => setSelectedThread(item.thread.slug)}
                          isSelected={selectedThreadSlug === item.thread.slug}
                          isChecked={isThreadChecked(item.thread)}
                          isIndeterminate={isThreadIndeterminate(item.thread)}
                          bulkMode={bulkMode}
                          onCheck={(e) => handleThreadCheckboxClick(item.thread, e)}
                          viewMode={brief ? "compact" : (effectiveViewMode as "compact" | "expanded")}
                          showSummary={!brief && effectiveViewMode === "expanded" && showEntryPreview}
                        />
                      );
                    })()
                  ) : item.type === "group" ? (
                    <CVEGroupRow
                      group={item}
                      expanded={expandedGroups.has(item.flatIndex)}
                      onToggleExpand={() => {
                        setExpandedGroups((prev) => {
                          const next = new Set(prev);
                          if (next.has(item.flatIndex)) next.delete(item.flatIndex);
                          else next.add(item.flatIndex);
                          return next;
                        });
                      }}
                      selectedEntryId={selectedEntryId}
                      selectedEntryIds={selectedEntryIds}
                      bulkMode={bulkMode}
                      viewMode={effectiveViewMode as "compact" | "expanded"}
                      viewModeFor={rowMode}
                      onEntryClick={(id) => {
                        setSelectedEntry(id);
                        setExpandedGroups((prev) => new Set(prev).add(item.flatIndex));
                      }}
                      onCheckboxClick={handleCheckboxClick}
                      onMarkRead={
                        isVisitor
                          ? undefined
                          : () => {
                              const ids = item.entries.filter((e) => !e.is_read).map((e) => e.id);
                              if (ids.length) bulkAction.mutate({ entry_ids: ids, action: "read" });
                            }
                      }
                      isMarking={bulkAction.isPending}
                      intelBadges={intelBadges}
                      feedIntelMap={feedIntelMap}
                    />
                  ) : isMobile && !isVisitor ? (
                    <SwipeableEntryRow
                      onStar={() => toggleStar.mutate(item.entry.id)}
                      onBookmark={() => toggleBookmark.mutate(item.entry.id)}
                      onMarkRead={() => markRead.mutate(item.entry.id)}
                    >
                      <EntryRow
                        entry={item.entry}
                        isSelected={selectedEntryId === item.entry.id}
                        isChecked={selectedEntryIds.has(item.entry.id)}
                        bulkMode={bulkMode}
                        viewMode={rowMode(item.entry)}
                        onClick={() => handleEntryClick(item.entry)}
                        onCheck={(e) => handleCheckboxClick(item.flatIndex, item.entry.id, e)}
                          intelCounts={intelBadges?.[item.entry.id]}
                        intelMode={feedIntelMap[item.entry.feed_id]?.mode}
                        aiAnalysis={feedIntelMap[item.entry.feed_id]?.ai}
                        autoExtract={feedIntelMap[item.entry.feed_id]?.auto}
                        metaColumns={metaColumnKeys}
                      />
                    </SwipeableEntryRow>
                  ) : (
                    <EntryRow
                      entry={item.entry}
                      isSelected={selectedEntryId === item.entry.id}
                      isChecked={selectedEntryIds.has(item.entry.id)}
                      bulkMode={bulkMode}
                      viewMode={rowMode(item.entry)}
                      onClick={() => handleEntryClick(item.entry)}
                      onCheck={(e) => handleCheckboxClick(item.flatIndex, item.entry.id, e)}
                      intelCounts={intelBadges?.[item.entry.id]}
                      intelMode={feedIntelMap[item.entry.feed_id]?.mode}
                        aiAnalysis={feedIntelMap[item.entry.feed_id]?.ai}
                      autoExtract={feedIntelMap[item.entry.feed_id]?.auto}
                      metaColumns={metaColumnKeys}
                    />
                  )}
                </div>
              );
            })}
          </div>
          {isFetchingNextPage && <div className={styles.loading}>Loading more...</div>}
          {listSettled && rowCount === 0 && <EmptyFolderState folder={virtualFolder} />}
        </div>
      )}

      {!isMobile && !kbdHintDismissed && entries.length > 0 && (
        <div className={styles.kbdHint}>
          <span><kbd>j</kbd> <kbd>k</kbd> to move</span>
          <span><kbd>Enter</kbd> to read</span>
          <span><kbd>?</kbd> for every shortcut</span>
          <button
            className={styles.kbdHintDismiss}
            onClick={() => {
              localStorage.setItem("intelfeed-kbd-hint-dismissed", "1");
              setKbdHintDismissed(true);
            }}
          >
            Dismiss
          </button>
        </div>
      )}
    </div>
  );
}

/** Empty state for the Watched, Bookmarked and Starred folders: instead of a bare "No entries to display", which looks broken, each folder explains how articles get into it. */
function EmptyFolderState({ folder }: { folder: string | null }) {
  const navigate = useNavigate();
  if (folder === "watched") {
    return (
      <div className={styles.emptyTeach}>
        <strong>Nothing watched yet.</strong>
        <p>
          Watch a threat actor, malware family or CVE from its profile page.
          New articles that mention it are listed here.
        </p>
        <button className={styles.emptyTeachBtn} onClick={() => navigate("/workbench/explore")}>
          Browse entities to watch
        </button>
      </div>
    );
  }
  if (folder === "bookmarked") {
    return (
      <div className={styles.emptyTeach}>
        <strong>No bookmarks yet.</strong>
        <p>
          Press <kbd>b</kbd> on any article, or click Bookmark in the reader,
          to save it here.
        </p>
      </div>
    );
  }
  if (folder === "starred") {
    return (
      <div className={styles.emptyTeach}>
        <strong>Nothing starred yet.</strong>
        <p>
          Press <kbd>s</kbd> on any article, or click Star in the reader, to
          keep it here.
        </p>
      </div>
    );
  }
  return <div className={styles.empty}>No entries to display</div>;
}
