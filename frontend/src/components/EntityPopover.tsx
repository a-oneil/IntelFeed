import { IconChevronDown, IconChevronRight } from "@tabler/icons-react";
import { useEffect, useRef, useState, useLayoutEffect } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import type { HighlightEntity } from "./InlineEntityHighlighter";
import { getPivotLinks } from "@/utils/pivotLinks";
import { getEntityColor, getEntityLabel } from "@/utils/entityTheme";
import { getSeverityColor } from "@/utils/colorSchemes";
import { Chip, Spinner } from "./primitives";
import { useEnrichEntity } from "@/hooks/useEnrichment";
import { useEntityGlance, type GlanceItem } from "@/hooks/useEntityGlance";
import { useReportFalsePositive, type FalsePositiveScope } from "@/hooks/useFalsePositives";
import {
  useConvertEntity,
  useDeleteEntity,
  useEntityRecentEntries,
  useUnlinkAllEntries,
  MERGEABLE_ENTITY_TYPES,
} from "@/hooks/useEntityProfile";
import { useUndoableDelete } from "@/hooks/useUndoableDelete";
import { EntityMergeIntoModal } from "./EntityMergeIntoModal";
import { keyLink } from "./entityProfile/ContextPanel";
import { useDenyObservable, useUnlinkEntity } from "@/hooks/useIntelligence";
import { convertTargetsFor, runEntityConvert } from "@/utils/entityConvert";
import { useAuthStore, useIsVisitor } from "@/stores/authStore";
import { useUIStore } from "@/stores/uiStore";
import { formatDate } from "@/utils/formatDate";
import { useOpenLinkedEntry } from "@/utils/openEntry";
import styles from "./EntityPopover.module.css";
import { confirmDialog } from "@/utils/dialog";

function truncate(text: string, max: number): string {
  return text.length > max ? text.slice(0, max).trimEnd() + "…" : text;
}

/** A description cut at `max` characters, with Show more / Show less for the rest. */
function Description({ text, max = 220 }: { text: string; max?: number }) {
  const [open, setOpen] = useState(false);
  const long = text.length > max;
  return (
    <span className={`${styles.metaDesc} ${open ? styles.metaDescOpen : ""}`}>
      {open || !long ? text : truncate(text, max)}
      {long && (
        <>
          {" "}
          <button type="button" className={styles.moreBtn} onClick={() => setOpen(!open)} aria-expanded={open}>
            {open ? "Show less" : "Show more"}
          </button>
        </>
      )}
    </span>
  );
}

/** Types the shared delete handles (useDeleteEntity); others have no delete here. */
const DELETABLE_TYPES = new Set(["threat_actor", "malware", "cve", "ttp", "country", "tool", "mitigation", "vendor", "product", "observable"]);

interface LookupNote {
  source_type: string;
  text: string;
  retry: boolean;
}

/** A source's answer to Look up, in words; null when there is nothing to say. */
function lookupNote(status: string, sourceType: string, label: string): LookupNote | null {
  const say = (text: string, retry = false) => ({ source_type: sourceType, text: `${label} ${text}`, retry });
  switch (status) {
    case "success":
    case "cached":
    case "skipped_low_confidence":
      return null;
    case "budget_exhausted":
    case "backfill_share":
      return say("is at its daily cap. It will be retried tomorrow.");
    case "rate_limited":
    case "breaker_open":
      return say("is rate limited. It will be retried shortly.");
    case "paused":
      return say("is paused because enrichment is paused.");
    case "auth_failed":
      return say("rejected its API key.");
    default:
      return say("did not answer.", true);
  }
}

/** "GreyNoise Community · Oct 28" for a chip's or fact's tooltip. */
function sourceTitle(item: GlanceItem): string | undefined {
  const when = item.observed_at ? new Date(item.observed_at).toLocaleDateString(undefined, { month: "short", day: "numeric" }) : null;
  return [item.source, when].filter(Boolean).join(" · ") || undefined;
}

interface EntityPopoverProps {
  entity: HighlightEntity;
  x: number;
  y: number;
  onClose: () => void;
  /** Open the entity's profile. Receives the click, so ⌘/Ctrl-click can open the full page in a new tab. */
  onNavigate: (e?: React.MouseEvent) => void;
  readOnly?: boolean;
  entryId?: string;
  /** The mention the card was opened by hovering. When set, the card closes shortly after the pointer leaves both the mention and the card, as the glossary card does, until the user clicks inside the card. Leave unset for a card opened by a click. */
  hoverAnchor?: HTMLElement | null;
}

/** Grace period before a hover-opened card closes, long enough to cross the gap between the mention and the card. */
const HOVER_CLOSE_DELAY_MS = 250;

/** Clamp popover position so it stays within the viewport */
function useClampPosition(
  ref: React.RefObject<HTMLDivElement | null>,
  x: number,
  y: number,
) {
  const [pos, setPos] = useState({ left: x, top: y });

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) {
      setPos({ left: x, top: y });
      return;
    }

    const clamp = () => {
      const rect = el.getBoundingClientRect();
      const pad = 8;
      let left = x;
      let top = y;

      // Horizontal: the popover is centered via translateX(-50%), so check half-widths
      const halfW = rect.width / 2;
      if (left - halfW < pad) left = halfW + pad;
      if (left + halfW > window.innerWidth - pad) left = window.innerWidth - halfW - pad;

      // Vertical: if it overflows bottom, flip above the target
      if (top + rect.height > window.innerHeight - pad) {
        // Place above: y was bottom+4 of target, so target bottom ≈ y-4
        top = y - 4 - rect.height - 4;
        if (top < pad) top = pad;
      }

      setPos({ left, top });
    };

    // Re-clamp whenever the popover's size changes: its content loads asynchronously (entity metadata: aliases, article counts) and can push the card off-screen after the initial measure. The Wrong? dropdowns deliberately don't count here: they're absolutely positioned, so opening one leaves the card's box (and therefore its position) unchanged instead of flipping it up the page. Repositioning only changes top/left, not size, so this can't feed back into the observer.
    clamp();
    const ro = new ResizeObserver(clamp);
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref, x, y]);

  return pos;
}

export function EntityPopover({
  entity,
  x,
  y,
  onClose,
  onNavigate,
  readOnly,
  entryId,
  hoverAnchor,
}: EntityPopoverProps) {
  // Public read-only mode: visitors get Profile and Copy only. Search is hidden from them, and Look up and Wrong? are hidden because they write.
  const isVisitor = useIsVisitor();
  const ref = useRef<HTMLDivElement>(null);
  const pos = useClampPosition(ref, x, y);
  const navigate = useNavigate();
  // A recent article opens beside the one being read (docked on the right in the feed, in the workbench reader under /workbench).
  const openLinkedEntry = useOpenLinkedEntry();
  const setHeaderSearchQuery = useUIStore((s) => s.setHeaderSearchQuery);
  const [showFpMenu, setShowFpMenu] = useState(false);
  // Which way the dropdowns open. Decided when one is opened, from the space left under the card; the card itself does not move to make room.
  const [menuUp, setMenuUp] = useState(false);
  const [showConvertMenu, setShowConvertMenu] = useState(false);
  const [mergeOpen, setMergeOpen] = useState(false);
  // Notes from the last Look up: sources that were deferred or failed.
  const [lookupNotes, setLookupNotes] = useState<LookupNote[]>([]);
  const enrichEntity = useEnrichEntity();
  // Enrichment's short summary of this entity; undefined until it loads, and if it never does.
  const { data: glance } = useEntityGlance(entity.type, entity.id || undefined);
  // The entity's latest articles, minus the one being read. Visitors get only articles from feeds shown to them (the server applies the visitor filter).
  const { data: recentEntries } = useEntityRecentEntries(entity.type, entity.id || undefined, {
    enabled: !readOnly,
  });
  const recent = (recentEntries ?? []).filter((e) => e.entry_id !== entryId).slice(0, 3);
  const reportFalsePositive = useReportFalsePositive();
  const convertEntity = useConvertEntity();
  const unlinkAll = useUnlinkAllEntries();
  const deleteEntity = useDeleteEntity();
  const undoableDelete = useUndoableDelete();

  // Convert, merge, and unlink-all are admin-only endpoints; the false-positive scopes stay open to every analyst.
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");

  // The entity's canonical name; `entity.value` is whatever surface form matched in this article, which is often an alias.
  const canonicalName = entity.name ?? entity.value;
  const isAliasable = (MERGEABLE_ENTITY_TYPES as readonly string[]).includes(entity.type);
  const isAliasMatch = canonicalName.trim().toLowerCase() !== entity.value.trim().toLowerCase();

  /** Roughly how tall the taller of the two menus gets. Only the choice of direction depends on it, and the menu scrolls past this height anyway. */
  const MENU_HEIGHT = 250;

  const toggleFpMenu = () => {
    const rect = ref.current?.getBoundingClientRect();
    if (rect) {
      const below = window.innerHeight - rect.bottom;
      setMenuUp(below < MENU_HEIGHT && rect.top > below);
    }
    setShowFpMenu((o) => !o);
    setShowConvertMenu(false);
  };

  /** Look up (or refresh) at every source that applies. The enrichment summary updates in place, and any source that was deferred or failed gets a note under the buttons. */
  const lookUp = (sourceTypes: string[]) => {
    const labels = new Map((glance?.lookup_sources ?? []).map((s) => [s.source_type, s.label]));
    setLookupNotes((prev) => prev.filter((n) => !sourceTypes.includes(n.source_type)));
    enrichEntity.mutate(
      { entityType: entity.type, entityId: entity.id, sourceTypes, refresh: !!glance?.looked_up },
      {
        onSuccess: (data) =>
          setLookupNotes(
            (data.results ?? [])
              .map((r) => lookupNote(r.status, r.source_type, labels.get(r.source_type) ?? r.source_type))
              .filter((n): n is LookupNote => n !== null),
          ),
        onError: (e) => toast.error(`Look up failed: ${(e as Error).message}`),
      },
    );
  };

  const handleReportFalsePositive = async (scope: FalsePositiveScope) => {
    setShowFpMenu(false);
    if (scope === "global") {
      const ok = await confirmDialog({
        title: "Stop matching this name",
        message:
          `Stop matching "${entity.value}" for every entity, everywhere?\n\n` +
          "Existing links stay. Use \u201cUnlink from every article\u201d to clear those.",
        confirmLabel: "Stop matching",
        destructive: true,
      });
      if (!ok) return;
    }
    reportFalsePositive.mutate(
      {
        entity_type: entity.type,
        entity_id: entity.id,
        entity_value: entity.value,
        source_entry_id: entryId,
        scope,
      },
      {
        onSuccess: (result) => {
          if (scope === "global") {
            toast.success(`"${entity.value}" will not be matched again. Autolinker vocabulary updated.`);
          } else if (scope === "alias") {
            const also = result.links_removed
              ? ` Unlinked ${result.links_removed} article${result.links_removed === 1 ? "" : "s"} that matched only that name.`
              : "";
            toast.success(`"${entity.value}" is no longer a name for ${canonicalName}.${also}`);
          } else {
            toast.success(`Unlinked "${entity.value}" from this article`);
          }
          if (scope !== "global" && !result.unlinked_from_entry && entryId) {
            toast.message("No link existed for this article. Recorded for review only.");
          }
        },
        onError: (err: unknown) => {
          const data = (err as { response?: { data?: { error?: { message?: string }; detail?: string } } })?.response
            ?.data;
          toast.error(data?.error?.message || data?.detail || "Failed to report false positive");
        },
      },
    );
    onClose();
  };

  // Observables live in the IOC ledger, not the autolinker. Their wrong-match options are unlinking the sighting (this article only) and the deny tombstone (global); the false-positive vocabulary path can't touch them.
  const unlinkObservableSighting = useUnlinkEntity();
  const denyObservable = useDenyObservable();

  const handleObservableWrongHere = () => {
    setShowFpMenu(false);
    if (!entryId) return;
    unlinkObservableSighting.mutate(
      { entryId, entityId: entity.id, entityType: "observable" },
      {
        onSuccess: () => toast.success(`Removed this article's sighting of ${entity.value}`),
        onError: () => toast.error("Failed to remove the sighting"),
      },
    );
    onClose();
  };

  const handleObservableNeverCapture = async () => {
    setShowFpMenu(false);
    const ok = await confirmDialog({
      title: "Never capture this value",
      message:
        `Never capture "${entity.value}" again?\n\n` +
        "The value is denied everywhere: no source can capture it again and it is removed from outbound feeds. Sightings are kept as history.",
      confirmLabel: "Never capture",
      destructive: true,
    });
    if (!ok) return;
    denyObservable.mutate(entity.id, {
      onSuccess: () => toast.success(`"${entity.value}" will not be captured again.`),
      onError: () => toast.error(`Could not deny "${entity.value}"`),
    });
    onClose();
  };

  /** For an entity that shouldn't exist at all: delete it (with its article links and relationships) after a confirm and a 5-second undo. */
  const handleDelete = async () => {
    setShowFpMenu(false);
    const ok = await confirmDialog({
      title: `Delete ${getEntityLabel(entity.type).toLowerCase()}`,
      message:
        `Delete ${canonicalName}?\n\n` +
        "Its article links and relationships go with it. Extraction can create it again from a new article; " +
        "use \u201cNever match\u201d to stop that.",
      confirmLabel: "Delete",
      destructive: true,
    });
    if (!ok) return;
    undoableDelete({
      label: `${getEntityLabel(entity.type).toLowerCase()} "${canonicalName}"`,
      key: `entity-${entity.type}-${entity.id}`,
      onInitiate: onClose,
      onDelete: () => {
        deleteEntity(entity.type, entity.id).catch(() => toast.error(`Couldn't delete ${canonicalName}`));
      },
    });
  };

  const handleUnlinkAll = async () => {
    setShowFpMenu(false);
    if (
      !(await confirmDialog({
        title: "Unlink from every article",
        message:
          `Unlink ${canonicalName} from every article it's linked to?\n\n` +
          "The entity and its relationships stay; only the article links go. This cannot be undone.",
        confirmLabel: "Unlink all",
        destructive: true,
      }))
    )
      return;
    unlinkAll.mutate(
      { entityType: entity.type, entityId: entity.id },
      {
        onSuccess: (result) => toast.success(`Unlinked ${canonicalName} from ${result.unlinked} articles`),
        onError: () => toast.error("Failed to unlink"),
      },
    );
    onClose();
  };

  // A click inside the card pins it for the mention it was opened from: the user is working with it, so moving the pointer away no longer closes it. Hovering another mention opens a fresh, unpinned card.
  const [pinnedFor, setPinnedFor] = useState<HTMLElement | null>(null);
  const hoverClose = !!hoverAnchor && pinnedFor !== hoverAnchor && !mergeOpen;
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!hoverClose || !hoverAnchor) return;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const handleMove = (e: PointerEvent) => {
      const target = e.target as Node;
      const inside = hoverAnchor.contains(target) || !!ref.current?.contains(target);
      if (inside) {
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
      } else if (!timer) {
        timer = setTimeout(() => onCloseRef.current(), HOVER_CLOSE_DELAY_MS);
      }
    };
    document.addEventListener("pointermove", handleMove);
    return () => {
      document.removeEventListener("pointermove", handleMove);
      if (timer) clearTimeout(timer);
    };
  }, [hoverClose, hoverAnchor]);

  useEffect(() => {
    const handleClick = (e: MouseEvent) => {
      // The merge modal is portaled to <body>, so clicks inside it count as "outside the popover"; closing here would unmount the modal mid-task.
      if (mergeOpen) return;
      if (ref.current && !ref.current.contains(e.target as Node)) {
        onClose();
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (mergeOpen) {
          setMergeOpen(false);
          return;
        }
        onClose();
      }
    };
    document.addEventListener("mousedown", handleClick);
    document.addEventListener("keydown", handleKey);
    return () => {
      document.removeEventListener("mousedown", handleClick);
      document.removeEventListener("keydown", handleKey);
    };
  }, [onClose, mergeOpen]);

  const handleCopy = () => {
    navigator.clipboard.writeText(entity.value);
    onClose();
  };

  // Pivot the global search field to this entity and open the results page.
  const handleSearch = () => {
    setHeaderSearchQuery(`"${entity.value}"`);
    navigate("/search");
    onClose();
  };

  const cveMeta = entity.cveMeta;
  const ttpMeta = entity.ttpMeta;
  const meta = entity.meta;
  const isCVE = entity.type === "cve" && cveMeta;
  const isTTP = entity.type === "ttp" && ttpMeta;
  const facts = meta?.facts ?? [];
  const aliases = (meta?.aliases ?? []).filter(
    (a) => a.toLowerCase() !== entity.value.toLowerCase(),
  );
  const hasGenericGrid = !!meta && (facts.length > 0 || !!meta.description || aliases.length > 0 || meta.article_count != null);
  // The Context row: enrichment's short facts, last in the grid. Omitted when there are none, so the popover looks the same as it would without enrichment.
  const glanceFacts = glance?.facts.length ? (
    <div className={`${styles.metaItem} ${styles.metaFull}`}>
      <span className={styles.metaLabel}>Context</span>
      <span className={`${styles.metaValue} ${styles.glanceFacts}`}>
        {glance.facts.map((f) => (
          <span key={f.text} title={sourceTitle(f)} className={f.tone === "bad" ? styles.factBad : f.tone === "warn" ? styles.factWarn : undefined}>
            {f.text}
          </span>
        ))}
      </span>
    </div>
  ) : null;
  const sources = glance?.lookup_sources ?? [];

  // Portal to <body>: the popover is `position: fixed`, but when rendered inside the AI-summary day divider it lives within the virtualized entry list, whose rows carry `transform: translateY(...)`. A transformed ancestor makes `fixed` resolve against that ancestor instead of the viewport, so the viewport-based coordinates and clamp are wrong and the popover ends up clipped or off-screen. Rendering into <body> restores viewport positioning, and works everywhere the popover is used, including the non-transformed reader body.
  return createPortal(
    <div
      ref={ref}
      className={styles.popover}
      style={pos}
      onMouseDown={() => setPinnedFor(hoverAnchor ?? null)}
      role="dialog"
      aria-label={`${getEntityLabel(entity.type)}: ${entity.value}`}
    >
      <div className={styles.header}>
        <Chip
          tone="solid"
          tint={getEntityColor(entity.type)}
          className={styles.badge}
        >
          {getEntityLabel(entity.type)}
        </Chip>
        {isCVE && cveMeta.is_kev && (
          <Chip
            tone="solid"
            tint="var(--danger)"
            className={styles.kevBadge}
            title="CISA Known Exploited Vulnerability"
          >
            KEV
          </Chip>
        )}
        {isCVE && cveMeta.severity && (
          <Chip
            tone="toned"
            tint={getSeverityColor(cveMeta.severity)}
            className={styles.severityBadge}
          >
            {cveMeta.severity}
          </Chip>
        )}
        {glance?.chips.map((c) => (
          <Chip key={`${c.source ?? ""}:${c.text}`} tone="toned" tint={c.tone === "bad" ? "var(--danger)" : "var(--warning)"} className={styles.verdict} title={sourceTitle(c)}>
            {c.text}
          </Chip>
        ))}
      </div>
      <div className={styles.valueRow}>
        {meta?.image_url && (
          <img
            className={styles.thumb}
            src={meta.image_url}
            alt=""
            loading="lazy"
            onError={(e) => { (e.currentTarget as HTMLImageElement).style.display = "none"; }}
          />
        )}
        <span className={styles.value}>{entity.value}</span>
      </div>

      {/* CVE metadata */}
      {isCVE && (
        <div className={styles.metaGrid}>
          {cveMeta.cvss_score != null && (
            <div className={styles.metaItem}>
              <span className={styles.metaLabel}>CVSS</span>
              <span className={styles.metaValue}>{cveMeta.cvss_score}</span>
            </div>
          )}
          {cveMeta.epss_score != null && (
            <div className={styles.metaItem}>
              <span className={styles.metaLabel}>EPSS</span>
              <span className={styles.metaValue}>{(Number(cveMeta.epss_score) * 100).toFixed(cveMeta.epss_score < 0.1 ? 1 : 0)}%</span>
            </div>
          )}
          {(cveMeta.github_poc_count || cveMeta.metasploit_module) && (
            <div className={styles.metaItem}>
              <span className={styles.metaLabel}>PoC</span>
              <span className={styles.metaValue}>
                {[
                  cveMeta.github_poc_count ? `${cveMeta.github_poc_count} GitHub` : null,
                  cveMeta.metasploit_module ? "Metasploit" : null,
                ].filter(Boolean).join(" · ")}
              </span>
            </div>
          )}
          {cveMeta.exploit_status && (
            <div className={styles.metaItem}>
              <span className={styles.metaLabel}>Exploit</span>
              <span className={`${styles.metaValue} ${styles.exploitValue}`}>{cveMeta.exploit_status}</span>
            </div>
          )}
          <div className={styles.metaItem}>
            <span className={styles.metaLabel}>First seen</span>
            <span className={styles.metaValue}>{formatDate(cveMeta.first_seen_at)}</span>
          </div>
          {cveMeta.article_count != null && (
            <div className={styles.metaItem}>
              <span className={styles.metaLabel}>Articles</span>
              <span className={styles.metaValue}>{cveMeta.article_count}</span>
            </div>
          )}
          {cveMeta.description && (
            <div className={`${styles.metaItem} ${styles.metaFull}`}>
              <span className={styles.metaLabel}>Description</span>
              <Description text={cveMeta.description} max={120} />
            </div>
          )}
          {glanceFacts}
        </div>
      )}

      {/* TTP metadata */}
      {isTTP && (
        <div className={styles.metaGrid}>
          <div className={styles.metaItem}>
            <span className={styles.metaLabel}>Technique</span>
            <span className={styles.metaValue}>{ttpMeta.technique_id}</span>
          </div>
          {ttpMeta.tactic && (
            <div className={styles.metaItem}>
              <span className={styles.metaLabel}>Tactic</span>
              <span className={styles.metaValue}>{ttpMeta.tactic}</span>
            </div>
          )}
          <div className={styles.metaItem}>
            <span className={styles.metaLabel}>First seen</span>
            <span className={styles.metaValue}>{formatDate(ttpMeta.first_seen_at)}</span>
          </div>
          <div className={styles.metaItem}>
            <span className={styles.metaLabel}>Articles</span>
            <span className={styles.metaValue}>{ttpMeta.article_count}</span>
          </div>
          {ttpMeta.description && (
            <div className={`${styles.metaItem} ${styles.metaFull}`}>
              <span className={styles.metaLabel}>Description</span>
              <Description text={ttpMeta.description} />
            </div>
          )}
          {glanceFacts}
        </div>
      )}

      {/* Generic metadata (threat actors, malware, vendors, products, tools, etc.) */}
      {!isCVE && !isTTP && hasGenericGrid && (
        <div className={styles.metaGrid}>
          {facts.map((f) => (
            <div key={f.label} className={styles.metaItem}>
              <span className={styles.metaLabel}>{f.label}</span>
              <span className={styles.metaValue}>{f.value}</span>
            </div>
          ))}
          {meta.article_count != null && (
            <div className={styles.metaItem}>
              <span className={styles.metaLabel}>Articles</span>
              <span className={styles.metaValue}>{meta.article_count}</span>
            </div>
          )}
          {meta.first_seen_at && (
            <div className={styles.metaItem}>
              <span className={styles.metaLabel}>First seen</span>
              <span className={styles.metaValue}>{formatDate(meta.first_seen_at)}</span>
            </div>
          )}
          {aliases.length > 0 && (
            <div className={`${styles.metaItem} ${styles.metaFull}`}>
              <span className={styles.metaLabel}>Also known as</span>
              <span className={styles.metaValue}>{aliases.slice(0, 6).join(", ")}</span>
            </div>
          )}
          {meta.description && (
            <div className={`${styles.metaItem} ${styles.metaFull}`}>
              <span className={styles.metaLabel}>Description</span>
              <Description text={meta.description} />
            </div>
          )}
          {glanceFacts}
        </div>
      )}
      {/* No grid above (an entity with no metadata yet): the Context row stands alone. */}
      {!isCVE && !isTTP && !hasGenericGrid && glanceFacts && <div className={styles.metaGrid}>{glanceFacts}</div>}

      {/* Detection artifacts (offensive tools) */}
      {meta?.artifacts && meta.artifacts.length > 0 && (
        <div className={styles.artifacts}>
          <div className={styles.artifactsLabel}>Detection artifacts</div>
          {meta.artifacts.slice(0, 4).map((a) => (
            <div key={a.label} className={styles.artifactItem}>
              <span className={styles.artifactKey}>{a.label}</span>
              <span className={styles.artifactVal}>{truncate(a.value, 90)}</span>
            </div>
          ))}
        </div>
      )}

      {recent.length > 0 && (
        <div className={styles.recent}>
          <div className={styles.artifactsLabel}>Recent articles</div>
          {recent.map((e) => (
            <button
              key={e.entry_id}
              type="button"
              className={styles.recentItem}
              title={e.title}
              onClick={() => {
                onClose();
                openLinkedEntry(e.entry_id);
              }}
            >
              <span className={styles.recentTitle}>{e.title || "Untitled"}</span>
              <span className={styles.recentMeta}>
                {[e.feed_title, e.published_at ? formatDate(e.published_at) : null].filter(Boolean).join(" · ")}
              </span>
            </button>
          ))}
        </div>
      )}

      {/* Pivot / reference links (CVE databases, MITRE, Malpedia, vendor sites) */}
      {(() => {
        const pivotType = entity.type === "cve" ? "cve" : "";
        const pivotLinks = (pivotType ? getPivotLinks(pivotType, entity.value) : []).map(
          (l) => ({ label: l.platform, url: l.url }),
        );
        const links = [...pivotLinks, ...(meta?.links ?? [])];
        return links.length > 0 ? (
          <div className={styles.pivotLinks}>
            {links.slice(0, 4).map((link) => (
              <a
                key={link.label}
                href={link.url}
                target="_blank"
                rel="noopener noreferrer"
                className={styles.pivotLink}
              >
                {link.label}
              </a>
            ))}
          </div>
        ) : null;
      })()}

      {/* Primary actions, hidden entirely on public shared pages. The wrapper is the positioning context for the two dropdowns below it. */}
      <div className={styles.actionsWrap}>
      {!readOnly && (
        <div className={styles.actions}>
          <button className={styles.actionBtn} onClick={(e) => onNavigate(e)}>
            Profile
          </button>
          {!isVisitor && (
          <button className={styles.actionBtn} onClick={handleSearch} title="Search the feed for this entity">
            Search
          </button>
          )}
          <button className={styles.actionBtn} onClick={handleCopy}>
            Copy
          </button>
          {!isVisitor && (<>
          <button
            className={styles.actionBtn}
            onClick={() => lookUp(sources.map((s) => s.source_type))}
            disabled={enrichEntity.isPending || sources.length === 0}
            aria-label={enrichEntity.isPending ? "Looking up" : undefined}
            title={
              sources.length
                ? `Ask ${sources.map((s) => s.label).join(", ")}`
                : glance?.needs_key.length
                  ? "The sources for this need a key first"
                  : "No enrichment source looks this up"
            }
          >
            {enrichEntity.isPending ? <Spinner size="sm" /> : glance?.looked_up ? "Refresh" : "Look up"}
          </button>
          <button
            className={styles.actionBtn}
            onClick={toggleFpMenu}
            disabled={reportFalsePositive.isPending}
            title="Report this as a wrong entity match"
          >
            {reportFalsePositive.isPending ? "..." : "Wrong?"}
          </button>
          </>)}
        </div>
      )}

      {/* Observables get their own two options: unlink the sighting here, or deny the value globally (admin only). The autolinker false-positive path below can't touch ledger rows. */}
      {!readOnly && !isVisitor && showFpMenu && entity.type === "observable" && (
        <div className={`${styles.enrichMenu} ${menuUp ? styles.menuUp : ""}`}>
          {entryId && (
            <button
              className={styles.enrichMenuItem}
              onClick={handleObservableWrongHere}
              disabled={unlinkObservableSighting.isPending}
            >
              Wrong for this article: remove sighting
            </button>
          )}
          {isAdmin ? (
            <button
              className={styles.enrichMenuItem}
              onClick={handleObservableNeverCapture}
              disabled={denyObservable.isPending}
            >
              Never capture "{truncate(entity.value, 40)}"
            </button>
          ) : (
            <div className={styles.enrichMenuItem} style={{ opacity: 0.6, cursor: "default" }}>
              Only an admin can deny this value
            </div>
          )}
          <div className={styles.menuDivider} />
          <button className={`${styles.enrichMenuItem} ${styles.danger}`} onClick={handleDelete}>
            Delete this observable…
          </button>
        </div>
      )}

      {/* Wrong-match menu, narrowest fix first: this article → this name → this entity (type/duplicate) → this word everywhere. */}
      {!readOnly && !isVisitor && showFpMenu && entity.type !== "observable" && (
        <div className={`${styles.enrichMenu} ${menuUp ? styles.menuUp : ""}`}>
          {entryId && (
            <button className={styles.enrichMenuItem} onClick={() => handleReportFalsePositive("entry")}>
              Wrong for this article
            </button>
          )}
          {isAliasable && isAliasMatch && (
            <button
              className={styles.enrichMenuItem}
              onClick={() => handleReportFalsePositive("alias")}
              title={`Drop "${entity.value}" as a name for ${canonicalName} and unlink articles that matched only via it`}
            >
              Not a name for {canonicalName}
            </button>
          )}
          {isAdmin && (
            <button className={styles.enrichMenuItem} onClick={() => setShowConvertMenu((o) => !o)}>
              Wrong type: convert <span className="caret-glyph">{showConvertMenu ? <IconChevronDown size={14} stroke={1.75} aria-hidden /> : <IconChevronRight size={14} stroke={1.75} aria-hidden />}</span>
            </button>
          )}
          {isAdmin && showConvertMenu && (
            <div className={styles.submenu}>
              {convertTargetsFor(entity.type).map((target) => (
                <button
                  key={target.key}
                  className={styles.enrichMenuItem}
                  onClick={async () => {
                    setShowConvertMenu(false);
                    setShowFpMenu(false);
                    await runEntityConvert({
                      entityType: entity.type,
                      entityId: entity.id,
                      target,
                      convert: convertEntity,
                    });
                    onClose();
                  }}
                >
                  {target.label}
                </button>
              ))}
            </div>
          )}
          {isAdmin && isAliasable && (
            <button className={styles.enrichMenuItem} onClick={() => setMergeOpen(true)}>
              Duplicate: merge into…
            </button>
          )}
          <div className={styles.menuDivider} />
          {isAdmin && (
            <button className={styles.enrichMenuItem} onClick={handleUnlinkAll} disabled={unlinkAll.isPending}>
              Unlink from every article
            </button>
          )}
          <button className={styles.enrichMenuItem} onClick={() => handleReportFalsePositive("global")}>
            Never match "{entity.value}" anywhere
          </button>
          {DELETABLE_TYPES.has(entity.type) && (
            <button className={`${styles.enrichMenuItem} ${styles.danger}`} onClick={handleDelete}>
              Delete {canonicalName}…
            </button>
          )}
        </div>
      )}

      {mergeOpen &&
        createPortal(
          <EntityMergeIntoModal
            entityType={entity.type}
            keeperId={entity.id}
            keeperName={canonicalName}
            onClose={() => setMergeOpen(false)}
            onMerged={onClose}
          />,
          document.body,
        )}
      </div>

      {/* Notes from the last Look up. The note about missing API keys is shown to admins only. */}
      {!readOnly && !isVisitor && (lookupNotes.length > 0 || (isAdmin && (glance?.needs_key.length ?? 0) > 0)) && (
        <div className={styles.lookupNotes} role="status">
          {lookupNotes.map((n) => (
            <div key={n.source_type}>
              {n.text}
              {n.retry && (
                <>
                  {" · "}
                  <button type="button" className={styles.noteLink} onClick={() => lookUp([n.source_type])}>
                    Retry
                  </button>
                </>
              )}
            </div>
          ))}
          {isAdmin &&
            glance?.needs_key.map((k) => (
              <div key={k.source_type}>
                {k.label} needs a key ·{" "}
                <button
                  type="button"
                  className={styles.noteLink}
                  onClick={() => navigate(keyLink(k.source_type))}
                >
                  Add key
                </button>
              </div>
            ))}
        </div>
      )}

    </div>,
    document.body,
  );
}
