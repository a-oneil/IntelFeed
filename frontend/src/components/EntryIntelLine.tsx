import {
  IconBookmarkFilled,
  IconDiamondFilled,
  IconEye,
  IconFileFilled,
  IconFilesFilled,
  IconStarFilled,
} from "@tabler/icons-react";
import { memo, useLayoutEffect, useRef, type ReactNode } from "react";
import type { Entry, EntryExposure, StoryThread } from "@/api/types";
import type { EntryIntelCounts } from "@/hooks/useEntryIntelBadges";
import { PirSummary } from "@/components/EntryIntelBadges";
import { TagChips, chipTags } from "@/components/TagChips";
import { Hint } from "@/components/primitives";
import { formatAge, formatDate } from "@/utils/formatDate";
import { signalBand } from "@/utils/signalBand";
import { signalReason } from "@/utils/signalReason";
import styles from "./EntryIntelLine.module.css";

/* --------------------------------------------------------------------------
 * The entry list's signal line.
 *
 * One line of text that never wraps. At rest it shows the score and one reason; on hover, keyboard focus, or when the row is the selected one, the full intel line takes its place in the same grid cell, so nothing changes size.
 *
 * The row or card that owns the line marks itself with `data-reveal` (and `data-selected="true"` when selected); the CSS here keys off those attributes, so this module needs no knowledge of the row's own class names.
 * ------------------------------------------------------------------------ */

/* ----- Fitting the full line ---------------------------------------------- */

const HIDDEN_ATTR = "data-fit-hidden";
const MORE_ON_ATTR = "data-on";
const COUNT_ATTR = "data-count";

interface FitState {
  /** Re-reads the children's natural widths. Only needed when the content or the font changes. */
  measure: () => void;
  /** Hides trailing items until the line fits `width`. Arithmetic on cached widths: no layout read. */
  apply: (width: number) => void;
  lastWidth: number;
}

const fitLines = new Map<Element, FitState>();
let fitObserver: ResizeObserver | null = null;
let fontsHooked = false;

function getFitObserver(): ResizeObserver {
  if (!fitObserver) {
    // One observer for every line in the list. Its callback only does arithmetic and attribute writes.
    fitObserver = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const state = fitLines.get(entry.target);
        if (!state) continue;
        state.lastWidth = entry.contentRect.width;
        state.apply(state.lastWidth);
      }
    });
  }
  if (!fontsHooked && typeof document !== "undefined" && document.fonts?.ready) {
    fontsHooked = true;
    // Widths measured before the web font arrived are wrong; measure once more when it has.
    void document.fonts.ready.then(() => {
      for (const state of fitLines.values()) {
        state.measure();
        state.apply(state.lastWidth);
      }
    });
  }
  return fitObserver;
}

/**
 * Keeps a one-line flex row from overflowing: children marked `data-fit` are hidden whole from the end until the rest fits (nothing is ever ellipsized), and the trailing `data-more` token shows how many were hidden plus its own `data-base`, with the hidden labels as its tooltip.
 *
 * It writes attributes straight to the DOM instead of setting state, so resizing the list re-renders nothing. `signature` changes when the line's content does, which is the only time widths are re-read.
 */
function useFitLine(ref: React.RefObject<HTMLDivElement | null>, signature: string) {
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const children = Array.from(el.children) as HTMLElement[];
    const more = children.pop();
    if (!more || !more.hasAttribute("data-more")) return;
    // Things the token counts even when nothing is hidden: on the resting line, everything only the full line shows.
    const base = Number(more.dataset.base) || 0;
    const fixedCount = children.findIndex((c) => c.hasAttribute("data-fit"));

    let widths: number[] = [];
    let gap = 0;
    let moreWidth = 0;
    let shown = -1;

    // Every write is skipped when the DOM already says the same thing. React renders the everything-visible state, so mounting a row writes nothing and the width reads below don't each force a layout.
    const setAttr = (node: HTMLElement, name: string, value: string | null) => {
      if (value === null) {
        if (node.hasAttribute(name)) node.removeAttribute(name);
      } else if (node.getAttribute(name) !== value) {
        node.setAttribute(name, value);
      }
    };
    const show = (count: number) => {
      if (count === shown) return;
      shown = count;
      const hiddenLabels: string[] = [];
      let hiddenCount = 0;
      children.forEach((child, i) => {
        if (i < count) {
          setAttr(child, HIDDEN_ATTR, null);
          return;
        }
        setAttr(child, HIDDEN_ATTR, "");
        const n = child.dataset.fitN;
        hiddenCount += n === undefined ? 1 : Number(n);
        if (child.dataset.fitLabel) hiddenLabels.push(child.dataset.fitLabel);
      });
      const total = base + hiddenCount;
      // The number is drawn by CSS from this attribute, so there is no text node for React and this hook to disagree about.
      setAttr(more, COUNT_ATTR, String(total));
      setAttr(more, MORE_ON_ATTR, total > 0 ? "" : null);
      // The tooltip names what was folded away for lack of room; the full line is where the rest is read.
      setAttr(more, "title", base === 0 && hiddenLabels.length > 0 ? hiddenLabels.join(", ") : null);
    };
    show(children.length);
    if (fixedCount < 0 || typeof ResizeObserver === "undefined") return;

    const state: FitState = {
      lastWidth: Number.POSITIVE_INFINITY,
      measure: () => {
        show(children.length);
        widths = children.map((c) => c.offsetWidth);
        moreWidth = more.offsetWidth;
        gap = parseFloat(getComputedStyle(el).columnGap) || 0;
      },
      apply: (width) => {
        let total = widths.reduce((sum, w) => sum + w, 0) + gap * (widths.length - 1);
        let count = widths.length;
        // With a base count the token is always there and takes its room first.
        const tokenAlways = base > 0 ? moreWidth + (count > 0 ? gap : 0) : 0;
        if (total + tokenAlways > width + 0.5) {
          while (count > fixedCount) {
            count--;
            total -= widths[count] + (count > 0 ? gap : 0);
            const hidden = base + widths.length - count;
            // A two-digit count needs a little more room than the token that was measured.
            const token = moreWidth + (hidden >= 10 && base < 10 ? 7 : 0) + (count > 0 ? gap : 0);
            if (total + token <= width + 0.5) break;
          }
        }
        show(count);
      },
    };
    state.measure();
    fitLines.set(el, state);
    // Observing delivers the current width before the first paint, so there is no separate initial read.
    const observer = getFitObserver();
    observer.observe(el);
    return () => {
      observer.unobserve(el);
      fitLines.delete(el);
      for (const child of children) setAttr(child, HIDDEN_ATTR, null);
    };
  }, [ref, signature]);
}

/* ----- Parts --------------------------------------------------------------- */

interface TopSignal {
  type: string;
  explanation: string;
}

/** The priority score: diamond and number, coloured by band. The tooltip lists why the entry ranked. */
export function ScoreMark({ score, signals }: { score: number; signals?: TopSignal[] }) {
  const band = signalBand(score);
  const tooltip = signals?.length
    ? signals.map((s) => s.explanation).join("\n")
    : `Priority score ${score.toFixed(1)}`;
  return (
    <span className={`${styles.score} ${styles[band]}`} title={tooltip}>
      <IconDiamondFilled size={12} aria-hidden /> {score.toFixed(1)}
    </span>
  );
}

/**
 * The date at the right of a source line. A wide row shows it in the reader's date format; a row in a list narrower than about 520px, or a card narrower than about 330px, shows only the short age ("1d"), so the feed name keeps its room. Both are rendered and CSS picks one, so nothing re-renders on resize. The full date is always the tooltip.
 */
export function RowDate({ value, prefix }: { value: string | null | undefined; prefix?: string }) {
  const full = formatDate(value, "");
  if (!full) return null;
  return (
    <span className={styles.when} title={prefix ? `${prefix} ${full}` : full}>
      {prefix && `${prefix} `}
      <span className={styles.whenFull}>{full}</span>
      <span className={styles.whenShort}>{formatAge(value)}</span>
    </span>
  );
}

interface StateMarksProps {
  echo?: boolean;
  starred?: boolean;
  bookmarked?: boolean;
  notes?: number;
}

/** An article's state marks (echo, starred, bookmarked, notes) as plain coloured icons. Renders nothing when there are none. */
export function EntryStateMarks({ echo, starred, bookmarked, notes = 0 }: StateMarksProps) {
  if (!echo && !starred && !bookmarked && notes <= 0) return null;
  const noteLabel = `${notes} analyst note${notes !== 1 ? "s" : ""}`;
  return (
    <span className={styles.marks}>
      {echo && (
        <Hint title="Echo" body="A near-duplicate of an earlier article: the same story, reposted or lightly rewritten.">
          <span className={`${styles.mark} ${styles.echo}`} role="img" aria-label="Echo: near-duplicate of an earlier article">
            <IconFilesFilled size={13} aria-hidden />
          </span>
        </Hint>
      )}
      {starred && (
        <Hint title="Starred">
          <span className={`${styles.mark} ${styles.starred}`} role="img" aria-label="Starred">
            <IconStarFilled size={13} aria-hidden />
          </span>
        </Hint>
      )}
      {bookmarked && (
        <Hint title="Bookmarked">
          <span className={`${styles.mark} ${styles.bookmarked}`} role="img" aria-label="Bookmarked">
            <IconBookmarkFilled size={13} aria-hidden />
          </span>
        </Hint>
      )}
      {notes > 0 && (
        <Hint title={noteLabel}>
          <span className={`${styles.mark} ${styles.noted}`} role="img" aria-label={noteLabel}>
            <IconFileFilled size={13} aria-hidden />
            {notes > 1 && <span className={styles.markNum}>{notes}</span>}
          </span>
        </Hint>
      )}
    </span>
  );
}

type FlagKind = "kev" | "hot" | "gap" | "tel";

interface ActionFlag {
  kind: FlagKind;
  label: string;
  title: string;
  body: string;
}

/** The one flag that asks for action, strongest first. Same tiers and wording as the reader's badge row. */
function actionFlag(counts?: EntryIntelCounts): ActionFlag | null {
  if (!counts) return null;
  if (counts.has_detection_gap && counts.has_high_risk_cve) {
    return counts.has_kev_cve
      ? {
          kind: "kev",
          label: "KEV opportunity",
          title: "KEV opportunity",
          body: "A CVE in this article is on the CISA KEV list (actively exploited) and no detection rule covers it.",
        }
      : {
          kind: "hot",
          label: "high-risk opportunity",
          title: "High-risk opportunity",
          body: "A high-risk CVE in this article (high EPSS score or a public exploit) has no detection rule.",
        };
  }
  // Telemetry-aware tier; fall back to the legacy has_detection_gap flag when the payload has no detection_opportunity field.
  const tier =
    counts.detection_opportunity !== undefined
      ? counts.detection_opportunity
      : counts.has_detection_gap
        ? "actionable_gap"
        : null;
  if (tier === "actionable_gap") {
    return {
      kind: "gap",
      label: "detection opportunity",
      title: "Detection opportunity",
      body: "No detection rule covers the techniques or CVEs in this article.",
    };
  }
  if (tier === "telemetry_gap") {
    return {
      kind: "tel",
      label: "telemetry gap",
      title: "Telemetry gap",
      body: "Library rules exist for the techniques in this article, but the data sources they need aren't in your telemetry list.",
    };
  }
  return null;
}

function FlagChip({ flag }: { flag: ActionFlag }) {
  return (
    <Hint title={flag.title} body={flag.body}>
      <span className={`${styles.flag} ${styles[flag.kind]}`}>{flag.label}</span>
    </Hint>
  );
}

function WatchedVendor({ exposure }: { exposure: EntryExposure }) {
  const vendor = exposure.asset_name;
  const cves = exposure.cve_ids.slice(0, 4).join(", ");
  const watchTip = `${cves}${vendor ? ` in ${vendor}, which you follow` : " in a vendor you follow"}`;
  // covered = a rule exists (defended, or library-only "blind"); no_rule = none yet.
  const covered = exposure.posture === "defended" || exposure.posture === "blind";
  const gap = exposure.posture === "no_rule";
  return (
    <span className={`${styles.fact} ${styles.watch}`}>
      <span className={styles.watchName} title={watchTip}>
        <IconEye size={13} stroke={1.75} aria-hidden />
        <b>{vendor ?? "followed vendor"}</b>
      </span>
      {covered && <i title="A detection rule for this exists in the library">covered</i>}
      {gap && <i title="No detection rule in the library yet.">no detection</i>}
    </span>
  );
}

interface LineItem {
  key: string;
  /** What the "+N" tooltip calls this item when it is hidden. */
  label: string;
  /** How many things the item stands for (a tag group counts each tag). */
  n: number;
  node: ReactNode;
}

function plural(n: number, one: string, many: string) {
  return n === 1 ? one : many;
}

function subjectOf(counts?: EntryIntelCounts) {
  const actors = counts?.actors ?? [];
  const malware = counts?.malware ?? [];
  const name = actors[0] ?? malware[0];
  if (!name) return null;
  const total = (counts?.actor_count ?? actors.length) + (counts?.malware_count ?? malware.length);
  return {
    name,
    isActor: actors.length > 0,
    extra: total - 1,
    title: `${actors.length > 0 ? "Threat actor" : "Malware"}: ${[...actors, ...malware].join(", ")}`,
  };
}

/** Everything the full line shows after the score and the flag, in its fixed order. */
function entryItems(entry: Entry, counts?: EntryIntelCounts): LineItem[] {
  const items: LineItem[] = [];

  const chips = chipTags(entry.tags);
  if (chips.length > 0) {
    items.push({
      key: "tags",
      label: chips.map((t) => t.name).join(", "),
      n: chips.length,
      node: <TagChips tags={entry.tags} entryId={entry.id} />,
    });
  }

  const subject = subjectOf(counts);
  if (subject) {
    items.push({
      key: "subject",
      label: subject.extra > 0 ? `${subject.name} +${subject.extra}` : subject.name,
      n: 1,
      node: (
        <span className={`${styles.fact} ${subject.isActor ? styles.actor : styles.malware}`} title={subject.title}>
          <b className={styles.name}>{subject.name}</b>
          {subject.extra > 0 && <i>+{subject.extra}</i>}
        </span>
      ),
    });
  }

  if (entry.exposure) {
    const vendor = entry.exposure.asset_name ?? "followed vendor";
    items.push({ key: "watch", label: `watching ${vendor}`, n: 1, node: <WatchedVendor exposure={entry.exposure} /> });
  }

  const pirs = counts?.pir_matches;
  if (pirs?.length) {
    items.push({ key: "pir", label: `${pirs.length} PIR`, n: 1, node: <PirSummary pirs={pirs} plain /> });
  }

  const cves = counts?.cves ?? 0;
  if (cves > 0) {
    const sev = counts?.cve_max_severity;
    const label = `${cves} ${plural(cves, "CVE", "CVEs")}`;
    items.push({
      key: "cve",
      label,
      n: 1,
      node: (
        <span className={`${styles.fact} ${styles.cve}`} title={`${label} referenced${sev ? `. Highest severity: ${sev}.` : ""}`}>
          <b>{cves}</b> {plural(cves, "CVE", "CVEs")}
        </span>
      ),
    });
  }

  const ttps = counts?.ttps ?? 0;
  if (ttps > 0) {
    items.push({
      key: "ttp",
      label: `${ttps} ${plural(ttps, "TTP", "TTPs")}`,
      n: 1,
      node: (
        <span className={`${styles.fact} ${styles.ttp}`} title={`${ttps} MITRE ATT&CK ${plural(ttps, "technique", "techniques")}`}>
          <b>{ttps}</b> {plural(ttps, "TTP", "TTPs")}
        </span>
      ),
    });
  }

  const rules = counts?.rules ?? 0;
  if (rules > 0) {
    items.push({
      key: "rule",
      label: `${rules} ${plural(rules, "rule", "rules")}`,
      n: 1,
      node: (
        <span className={`${styles.fact} ${styles.rule}`} title={`${rules} detection ${plural(rules, "rule", "rules")}`}>
          <b>{rules}</b> {plural(rules, "rule", "rules")}
        </span>
      ),
    });
  }

  return items;
}

/** Whether an entry has anything to put on its signal line. The list uses it to estimate row heights without rendering the line. */
export function entryHasSignalLine(entry: Entry, counts?: EntryIntelCounts): boolean {
  if (entry.priority_score != null || entry.exposure) return true;
  if (chipTags(entry.tags).length > 0) return true;
  if (!counts) return false;
  return (
    !!counts.pir_matches?.length ||
    counts.cves > 0 ||
    counts.ttps > 0 ||
    counts.rules > 0 ||
    !!counts.actors?.length ||
    !!counts.malware?.length ||
    actionFlag(counts) != null
  );
}

/** The full intel line: every item after the score and flag, folding what doesn't fit into a "+N". */
function FullLine({ items }: { items: LineItem[] }) {
  const ref = useRef<HTMLDivElement>(null);
  useFitLine(ref, items.map((i) => i.label).join("|"));
  return (
    <div ref={ref} className={`${styles.line} ${styles.full}`}>
      {items.map((item) => (
        <span key={item.key} className={styles.fit} data-fit="" data-fit-label={item.label} data-fit-n={item.n}>
          {item.node}
        </span>
      ))}
      <span className={styles.overflow} data-more="" data-count={0} />
    </div>
  );
}

/**
 * An article's resting line: one short reason, then "+N" for what only the full line shows. The reason is all or nothing: when the whole phrase doesn't fit it is hidden, never cut, and if it stood for an item of the full line that item joins the count.
 */
function RestLine({
  reason,
  title,
  reasonCounts,
  others,
  className,
}: {
  reason: string | null;
  /** The reason in full, as its tooltip. */
  title?: string;
  /** How many full-line items the reason stands for (0 for a ranking explanation, which is not one of them). */
  reasonCounts: number;
  /** Full-line items the resting line doesn't show. */
  others: number;
  className: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useFitLine(ref, `${reason ?? ""}|${reasonCounts}|${others}`);
  return (
    <div ref={ref} className={`${styles.line} ${className}`}>
      {reason && (
        <span className={styles.why} title={title} data-fit="" data-fit-n={reasonCounts}>
          {reason}
        </span>
      )}
      <span
        className={styles.overflow}
        data-more=""
        data-base={others}
        data-count={others}
        data-on={others > 0 ? "" : undefined}
      />
    </div>
  );
}

/** Score and flag stay put in both states; only the cell after them swaps between the resting and the full line. */
function SignalFrame({
  score,
  flag,
  rest,
  full,
  inline,
}: {
  score: ReactNode;
  flag?: ReactNode;
  /** The line sits right after a one-line row's title: it is as wide as its content (never wider than the row's cell lets it be) instead of filling the row. */
  inline?: boolean;
  /** Given the class that places it (stacked under the full line, or standing alone). */
  rest: ((className: string) => ReactNode) | null;
  full: ReactNode;
}) {
  return (
    <div className={inline ? `${styles.signal} ${styles.inline}` : styles.signal}>
      {score}
      {flag}
      {full ? (
        <div className={styles.swap}>
          {rest?.(styles.rest)}
          {full}
        </div>
      ) : (
        rest?.(styles.static)
      )}
    </div>
  );
}

/**
 * An article's signal line: at rest the score, one reason and a "+N" for everything else; revealed, the full intel line.
 *
 * The resting order is score, the action flag if there is one, one short reason, "+N". The reason is the top ranking explanation in its short form (utils/signalReason); without one, and without a flag, it is the named subject or the first item of the full line.
 */
export const EntrySignalLine = memo(function EntrySignalLine({
  entry,
  counts,
  inline,
}: {
  entry: Entry;
  counts?: EntryIntelCounts;
  /** One-line rows: the line follows the title and takes only the width it needs. */
  inline?: boolean;
}) {
  const flag = actionFlag(counts);
  const items = entryItems(entry, counts);
  const score = entry.priority_score;
  if (score == null && !flag && items.length === 0) return null;

  // Everything the full line has that the resting line doesn't. The flag shows in both, so it isn't counted.
  let others = items.reduce((sum, item) => sum + item.n, 0);
  const top = entry.top_signals?.[0];
  let reason: string | null = null;
  let reasonTitle: string | undefined;
  let reasonCounts = 0;
  if (top?.explanation) {
    reason = signalReason(top);
    reasonTitle = top.explanation;
  } else if (!flag) {
    // With no explanation and no flag, lead with the named subject, else with whatever the full line would start with ("1 PIR", "3 CVEs"), as plain grey text.
    const lead = items.find((i) => i.key === "subject") ?? items[0];
    if (lead) {
      reason = lead.label;
      reasonCounts = lead.n;
      others -= lead.n;
    }
  }

  return (
    <SignalFrame
      inline={inline}
      score={score != null ? <ScoreMark score={score} signals={entry.top_signals} /> : null}
      flag={flag ? <FlagChip flag={flag} /> : null}
      rest={
        reason || others > 0
          ? (className) => (
              <RestLine
                reason={reason}
                title={reasonTitle}
                reasonCounts={reasonCounts}
                others={others}
                className={className}
              />
            )
          : null
      }
      full={items.length > 0 ? <FullLine items={items} /> : null}
    />
  );
});

/** A story's signal line: at rest the score (when it has one) and what is new, naming the strongest unread article with its own score; revealed, the outlet, article, new and grouped counts. "New" is the unread articles that are not re-reports of another. */
export const ThreadSignalLine = memo(function ThreadSignalLine({
  thread,
  score,
  inline,
}: {
  thread: Pick<StoryThread, "source_count" | "entry_count" | "unread_beats" | "echo_count" | "top_unread">;
  score: number | null;
  /** One-line rows: the line follows the title and takes only the width it needs. */
  inline?: boolean;
}) {
  const outlets = thread.source_count;
  const articles = thread.entry_count;
  const fresh = thread.unread_beats ?? 0;
  const grouped = thread.echo_count;

  const count = (key: string, n: number, word: string, cls = styles.story): LineItem => ({
    key,
    label: `${n} ${word}`,
    n: 1,
    node: (
      <span className={`${styles.fact} ${cls}`}>
        <b>{n}</b> {word}
      </span>
    ),
  });
  const items = [
    count("outlets", outlets, plural(outlets, "outlet", "outlets")),
    count("articles", articles, plural(articles, "article", "articles")),
  ];
  if (fresh > 0) items.push(count("new", fresh, "new", styles.fresh));
  if (grouped > 0) items.push(count("grouped", grouped, "grouped"));

  // With something unread, the line names the strongest unread article and shows that article's own score: the row's score is the story's best article, which may be one already read.
  const top = fresh > 0 ? thread.top_unread : null;
  const rest = top ? (
    <>
      <span className={styles.newCount}>{fresh} new</span>
      {top.score ? <> · {top.score.toFixed(1)}</> : null} · {top.title}
      {top.source ? ` · ${top.source}` : ""}
    </>
  ) : fresh > 0 ? (
    `${fresh} new ${plural(fresh, "article", "articles")} from ${outlets} ${plural(outlets, "outlet", "outlets")}`
  ) : (
    `${articles} ${plural(articles, "article", "articles")} from ${outlets} ${plural(outlets, "outlet", "outlets")}`
  );

  return (
    <SignalFrame
      inline={inline}
      score={score != null ? <ScoreMark score={score} /> : null}
      rest={(className) => (
        <div className={`${styles.line} ${className}`}>
          <span className={`${styles.why} ${styles.flexible}`}>{rest}</span>
        </div>
      )}
      full={<FullLine items={items} />}
    />
  );
});
