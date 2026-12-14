import { IconArrowRight, IconBookmarkFilled, IconChevronDown, IconFileFilled, IconFilesFilled, IconStarFilled } from "@tabler/icons-react";
import { useState, useRef, useEffect, useCallback } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import type { EntryTag } from "@/api/types";
import type { EntryIntelCounts, PIRMatch } from "@/hooks/useEntryIntelBadges";
import { TagChips, chipTags } from "@/components/TagChips";
import { useUIStore } from "@/stores/uiStore";
import { Hint } from "@/components/primitives";
import styles from "./EntryIntelBadges.module.css";

interface EntryIntelBadgesProps {
  counts?: EntryIntelCounts;
  /** Personal state: the analyst starred this entry */
  starred?: boolean;
  /** Personal state: the analyst bookmarked this entry */
  bookmarked?: boolean;
  /** Signal engine: this entry is a near-duplicate (echo) of earlier coverage */
  echo?: boolean;
  /** The entry's tags; those promoted to chips lead the row. */
  tags?: EntryTag[];
  /** Lets a chip's × take its tag off this entry. */
  entryId?: string;
  /** Leave out the analyst-note marker (the reader has a Notes tab for that). */
  hideNotes?: boolean;
}

const CATEGORY_ORDER = ["tactical", "operational", "technical", "strategic"] as const;

const StarIcon = () => (
  <IconStarFilled aria-hidden />
);

const BookmarkIcon = () => (
  <IconBookmarkFilled aria-hidden />
);

const NoteIcon = () => (
  <IconFileFilled aria-hidden />
);

const EchoIcon = () => (
  <IconFilesFilled aria-hidden />
);

/** The PIR count with its category bar; clicking opens the list of matched requirements. `plain` draws it as text for the entry list's one-line intel line instead of as a boxed chip. */
export function PirSummary({ pirs, plain = false }: { pirs: PIRMatch[]; plain?: boolean }) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLSpanElement>(null);
  const popoverRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ top: number; left: number }>({ top: 0, left: 0 });
  const setHeaderSearchQuery = useUIStore((s) => s.setHeaderSearchQuery);
  const navigate = useNavigate();

  const updatePosition = useCallback(() => {
    if (!triggerRef.current) return;
    const rect = triggerRef.current.getBoundingClientRect();
    setPos({ top: rect.bottom + 4, left: rect.left });
  }, []);

  // Position popover and handle outside clicks
  useEffect(() => {
    if (!open) return;
    updatePosition();
    const handleClick = (e: MouseEvent) => {
      if (
        triggerRef.current?.contains(e.target as Node) ||
        popoverRef.current?.contains(e.target as Node)
      ) return;
      setOpen(false);
    };
    const handleScroll = () => setOpen(false);
    document.addEventListener("mousedown", handleClick);
    // Close on scroll in any ancestor
    window.addEventListener("scroll", handleScroll, true);
    return () => {
      document.removeEventListener("mousedown", handleClick);
      window.removeEventListener("scroll", handleScroll, true);
    };
  }, [open, updatePosition]);

  const handlePirClick = (e: React.MouseEvent, pirTitle: string) => {
    e.stopPropagation();
    setHeaderSearchQuery(`pir:"${pirTitle}"`);
    navigate("/search");
    setOpen(false);
  };

  // Group matches by category
  const byCat: Record<string, PIRMatch[]> = {};
  for (const pir of pirs) {
    (byCat[pir.category] ??= []).push(pir);
  }

  return (
    <>
      <span className={styles.pirSummaryWrap} ref={triggerRef}>
        <span
          className={plain ? styles.pirPlain : `${styles.chip} ${styles.pirChip}`}
          onClick={(e) => { e.stopPropagation(); setOpen(!open); }}
          role="button"
          tabIndex={0}
          aria-haspopup="true"
          aria-expanded={open}
          title={`Matches ${pirs.length} of your intelligence requirements (PIRs). Click for detail.`}
          onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.stopPropagation(); setOpen(!open); } }}
        >
          <span className={styles.chipNum}>{pirs.length}</span>
          <span className={styles.chipLabel}>PIR</span>
          <span className={styles.pirBar} aria-hidden="true">
            {CATEGORY_ORDER.map((cat) => {
              const count = byCat[cat]?.length;
              if (!count) return null;
              return (
                <i
                  key={cat}
                  className={styles.pirBarSeg}
                  data-category={cat}
                  style={{ flexGrow: count }}
                />
              );
            })}
          </span>
          {!plain && <span className={styles.caret} aria-hidden="true"><IconChevronDown size={14} stroke={1.75} aria-hidden /></span>}
        </span>
      </span>
      {open && createPortal(
        <div
          ref={popoverRef}
          className={styles.pirPopover}
          style={{ top: pos.top, left: pos.left }}
        >
          <div className={styles.pirPopoverIntro}>
            Matches {pirs.length} of your standing intelligence requirements
          </div>
          {CATEGORY_ORDER.map((cat) => {
            const items = byCat[cat];
            if (!items?.length) return null;
            return (
              <div key={cat} className={styles.pirPopoverGroup}>
                <span className={styles.pirPopoverCat} data-category={cat}>{cat}</span>
                {items.map((pir) => (
                  <span
                    key={pir.id}
                    className={styles.pirPopoverItem}
                    data-priority={pir.priority}
                    onClick={(e) => handlePirClick(e, pir.title)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") handlePirClick(e as unknown as React.MouseEvent, pir.title); }}
                  >
                    {pir.title}
                    {pir.matched_on && (
                      <span className={styles.pirPopoverWhy}>
                        {pir.match_type === "entity" ? "entity" : pir.match_type === "manual" ? "manual" : "keyword"}
                        {": "}
                        {pir.matched_on}
                        {pir.relevance && (
                          <span className={styles.pirPopoverRelevance} data-relevance={pir.relevance}>
                            {pir.relevance}
                          </span>
                        )}
                      </span>
                    )}
                  </span>
                ))}
              </div>
            );
          })}
          <span
            className={styles.pirPopoverEdit}
            role="button"
            tabIndex={0}
            onClick={(e) => {
              e.stopPropagation();
              navigate("/workbench/explore?section=requirements");
              setOpen(false);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.stopPropagation();
                navigate("/workbench/explore?section=requirements");
                setOpen(false);
              }
            }}
          >
            Edit requirements <IconArrowRight size={12} stroke={2} aria-hidden />
          </span>
        </div>,
        document.body
      )}
    </>
  );
}

export function EntryIntelBadges({ counts, starred, bookmarked, echo, tags, entryId, hideNotes }: EntryIntelBadgesProps) {
  const pirMatches = counts?.pir_matches;
  const hasPirs = !!pirMatches && pirMatches.length > 0;
  const noteCount = hideNotes ? 0 : (counts?.notes ?? 0);

  // Personal state markers ("I flagged this"). Note presence comes from the intel note count, so it shows here as a marker rather than as an evidence chip.
  const hasState = !!echo || !!starred || !!bookmarked || noteCount > 0;

  // Named subject: who or what the entry is about. Actors take precedence over malware; a single chip names the primary entity with a +N overflow.
  const actors = counts?.actors ?? [];
  const malware = counts?.malware ?? [];
  const subjectName = actors[0] ?? malware[0];
  const subjectIsActor = actors.length > 0;
  const namedTotal = (counts?.actor_count ?? actors.length) + (counts?.malware_count ?? malware.length);
  const subjectExtra = subjectName ? namedTotal - 1 : 0;
  const hasSubject = !!subjectName;

  const hasIntel = hasPirs || hasSubject || (counts?.total ?? 0) > 0 || (counts?.rules ?? 0) > 0;

  // Tag chips (tags promoted to chips) lead the row, ahead of the personal markers.
  const hasChips = chipTags(tags).length > 0;

  if (!hasIntel && !hasState && !hasChips) return null;

  // Telemetry-aware opportunity tier; fall back to the legacy has_detection_gap flag when the API payload has no detection_opportunity field.
  const opportunity =
    counts?.detection_opportunity !== undefined
      ? counts.detection_opportunity
      : counts?.has_detection_gap
        ? "actionable_gap"
        : null;
  // A detection gap with a KEV or high-risk CVE takes precedence over the tier display
  const hotOpportunity = !!counts?.has_detection_gap && !!counts?.has_high_risk_cve;
  const showOpportunity = hotOpportunity || opportunity != null;

  // Build intel evidence chips — fixed order so position is predictable across cards.
  const stats: { key: string; label: string; value: number; className: string; tooltip: string }[] = [];
  if ((counts?.ttps ?? 0) > 0) stats.push({ key: "ttp", label: counts!.ttps !== 1 ? "TTPs" : "TTP", value: counts!.ttps, className: styles.ttp, tooltip: `${counts!.ttps} MITRE ATT&CK technique${counts!.ttps !== 1 ? "s" : ""}` });
  if ((counts?.cves ?? 0) > 0) {
    const sev = counts?.cve_max_severity;
    const sevClass = sev === "critical" ? ` ${styles.cveCritical}` : sev === "high" ? ` ${styles.cveHigh}` : "";
    stats.push({ key: "cve", label: counts!.cves !== 1 ? "CVEs" : "CVE", value: counts!.cves, className: `${styles.cve}${sevClass}`, tooltip: `${counts!.cves} CVE${counts!.cves !== 1 ? "s" : ""} referenced${sev ? `. Highest severity: ${sev}.` : ""}` });
  }
  if ((counts?.rules ?? 0) > 0) stats.push({ key: "rule", label: counts!.rules !== 1 ? "Rules" : "Rule", value: counts!.rules, className: styles.rule, tooltip: `${counts!.rules} detection rule${counts!.rules !== 1 ? "s" : ""}` });

  const hasEvidence = stats.length > 0 || showOpportunity;

  return (
    <span className={styles.intelLine}>
      {hasChips && <TagChips tags={tags} entryId={entryId} />}
      {hasChips && (hasState || hasIntel) && <span className={styles.divider} aria-hidden="true" />}
      {/* Personal state markers — icon chips */}
      {echo && (
        <Hint title="Echo" body="A near-duplicate of an earlier article: the same story, reposted or lightly rewritten.">
          <span
            className={`${styles.chip} ${styles.stateChip} ${styles.echo}`}
            aria-label="Echo: near-duplicate of an earlier article"
          >
            <EchoIcon />
          </span>
        </Hint>
      )}
      {starred && (
        <Hint title="Starred">
          <span className={`${styles.chip} ${styles.stateChip} ${styles.starred}`} aria-label="Starred">
            <StarIcon />
          </span>
        </Hint>
      )}
      {bookmarked && (
        <Hint title="Bookmarked">
          <span className={`${styles.chip} ${styles.stateChip} ${styles.bookmarked}`} aria-label="Bookmarked">
            <BookmarkIcon />
          </span>
        </Hint>
      )}
      {noteCount > 0 && (
        <span
          className={`${styles.chip} ${styles.stateChip} ${styles.noted}`}
          title={`${noteCount} analyst note${noteCount !== 1 ? "s" : ""}`}
          aria-label={`${noteCount} analyst note${noteCount !== 1 ? "s" : ""}`}
        >
          <NoteIcon />
          {noteCount > 1 && <span className={styles.chipNum}>{noteCount}</span>}
        </span>
      )}
      {/* Divider between personal markers and the intel signals */}
      {hasState && (hasSubject || hasPirs || hasEvidence) && (
        <span className={styles.divider} aria-hidden="true" />
      )}
      {/* Named subject — the "who / what" this entry is about */}
      {hasSubject && (
        <span
          className={`${styles.chip} ${styles.subject} ${subjectIsActor ? styles.actor : styles.malware}`}
          title={`${subjectIsActor ? "Threat actor" : "Malware"}: ${[...actors, ...malware].join(", ")}`}
        >
          <span className={styles.chipName}>{subjectName}</span>
          {subjectExtra > 0 && <span className={styles.chipExtra}>+{subjectExtra}</span>}
        </span>
      )}
      {/* PIR summary chip with popover */}
      {hasPirs && <PirSummary pirs={pirMatches} />}
      {/* Divider between the who/what + requirements and the evidence counts */}
      {(hasSubject || hasPirs) && hasEvidence && (
        <span className={styles.divider} aria-hidden="true" />
      )}
      {/* Intel evidence chips */}
      {stats.map((s) => (
        <span key={s.key} className={`${styles.chip} ${s.className}`} title={s.tooltip}>
          <span className={styles.chipNum}>{s.value}</span>
          <span className={styles.chipLabel}>{s.label}</span>
        </span>
      ))}
      {/* Detection opportunity chip, always last in the row */}
      {hotOpportunity ? (
        <Hint
          title={counts?.has_kev_cve ? "KEV opportunity" : "High-risk opportunity"}
          body={
            counts?.has_kev_cve
              ? "A CVE in this article is on the CISA KEV list (actively exploited) and no detection rule covers it."
              : "A high-risk CVE in this article (high EPSS score or a public exploit) has no detection rule."
          }
        >
          <span className={`${styles.chip} ${counts?.has_kev_cve ? styles.kev : styles.hot}`}>
            {counts?.has_kev_cve ? "KEV opportunity" : "high-risk opportunity"}
          </span>
        </Hint>
      ) : opportunity === "actionable_gap" ? (
        <Hint title="Detection opportunity" body="No detection rule covers the techniques or CVEs in this article.">
          <span className={`${styles.chip} ${styles.gap}`}>detection opportunity</span>
        </Hint>
      ) : opportunity === "telemetry_gap" ? (
        <Hint
          title="Telemetry gap"
          body="Library rules exist for the techniques in this article, but the data sources they need aren't in your telemetry list."
        >
          <span className={`${styles.chip} ${styles.tel}`}>telemetry gap</span>
        </Hint>
      ) : null}
    </span>
  );
}
