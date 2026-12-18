import { IconArrowDown, IconArrowForwardUp, IconArrowRight, IconArrowsExchange, IconBan, IconCheck, IconChevronDown, IconChevronRight, IconDiamondFilled, IconExternalLink, IconHourglass, IconLink, IconScissors, IconSearch, IconTarget, IconX } from "@tabler/icons-react";
import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import api from "@/api/client";
import { useFeedHealth } from "@/hooks/useAnalytics";
import { useEntityLinkStats } from "@/hooks/useAutolinking";
import {
  ENGINE_WINDOWS,
  type EngineWindow,
  engineWindowHours,
  type ProcessingEntry,
  type ProcessingOutputs,
  type ProcessingStageCell,
  useEngineHealth,
  useEngineProcessing,
  useRetryPipelineErrors,
  usePipelineOverview,
  usePipelinePlans,
  useUpsertPlan,
} from "@/hooks/useEngine";
import { useExtractionStats } from "@/hooks/useExtraction";
import { useHygieneStats } from "@/hooks/useHygiene";
import { Chip } from "@/components/primitives/Chip";
import { Hint, Select, Spinner, useAnchoredPosition, useDismiss } from "@/components/primitives";
import { useFeeds } from "@/hooks/useFeeds";
import { useUIStore } from "@/stores/uiStore";

import { FeedHealthView } from "@/components/FeedHealthView";
import SystemSettings from "@/components/SystemSettings";

import { AutolinkingSection } from "./AutolinkingSection";
import { EngineSettingsSearch } from "./EngineSettingsSearch";
import { CheckEngineBanner, ClearCheckEngine, EngineSwitch } from "./EngineSwitch";
import { EntryOutputs } from "./EntryOutputs";
import { AdjudicatorMenu } from "./AdjudicatorMenu";
import { ExtractionTab, type ReviewEntityStatus } from "./ExtractionTab";
import { ProposalsQueue } from "./ProposalsQueue";
import { StagePanel } from "./StagePanel";
import { skipReason, waitingOn } from "./adjudicationCopy";
import type { EngineDest } from "./engineSettingsIndex";
import m from "./EngineMatrix.module.css";
import styles from "./ProcessingTab.module.css";
import { confirmDialog } from "@/utils/dialog";

export type BrowseView = "jobs" | "plans" | "enrichment" | "maintenance" | "publishing";
/** The card's data views. All engine data is shown in the one table card. */
export const MATRIX_VIEWS = ["entries", "entities", "links", "relationships", "review", "feeds"] as const;
export type MatrixView = (typeof MATRIX_VIEWS)[number];
/** The Review tab's lenses: the proposals queue, the AI-created entities waiting on a person (unconfirmed, duplicates and orphans, as a status switch inside the lens), the machine-made edges nobody has judged, and the history of applied changes. */
export const REVIEW_LENSES = ["queue", "entities", "relationships", "history"] as const;
export type ReviewLens = (typeof REVIEW_LENSES)[number];
/** Old lens links (?lens=duplicates) land on the Entities lens at that status. */
export const LEGACY_ENTITY_LENS: Record<string, ReviewEntityStatus> = {
  unconfirmed: "review",
  duplicates: "dupe",
  orphans: "orphan",
};
const REVIEW_LENS_LABELS: Record<ReviewLens, string> = {
  queue: "Queue",
  entities: "Entities",
  relationships: "Relationships",
  history: "History",
};
// Text for each lens button's hover card.
const REVIEW_LENS_HINTS: Record<ReviewLens, { body: string; aside?: string }> = {
  queue: {
    body: "This list holds everything the adjudicator, the duplicate review and the scans want changed, one row per entity. A row's buttons act on every article's proposal at once.",
    aside: "Every apply can be undone from History.",
  },
  entities: {
    body: "This list holds AI-created entities waiting on a person: unconfirmed ones, likely duplicates of another entity of the same type, and orphans whose every article link was removed.",
    aside: "Confirm keeps the entity. Merge, Convert and Delete resolve the others.",
  },
  relationships: {
    body: "This list holds relationships created by the analysis or co-occurrence that no analyst or adjudicator has judged. Confirm or Reject them here.",
    aside: "The adjudicator reviews the remaining ones as new articles arrive.",
  },
  history: {
    body: "This list holds every change that was applied, by a person or by the adjudicator in Applied mode.",
    aside: "Restore puts one change back. There is no bulk restore.",
  },
};

// Tabs that show a snapshot rather than a window of activity: the picker hides on them.
const NO_WINDOW_VIEWS = new Set<MatrixView>(["review", "feeds"]);

// Stages whose enabled flag a pipeline plan can override.
const TOGGLEABLE_STAGES = new Set([
  "autolink",
  "observables",
  "telegram_links",
  "extract",
  "cooccurrence",
  "correlation",
  "requirements",
  "score",
  "adjudicate",
]);

// Stage → column group. Order matches the backend's PROCESSING_STAGE_ORDER, so consecutive stages sharing a group key collapse into one header span.
const STAGE_GROUP: Record<string, { key: string; label: string; cls: string }> = {
  translate: { key: "pre", label: "pre", cls: styles.gpre },
  autolink: { key: "par", label: "parallel", cls: styles.gpar },
  observables: { key: "par", label: "parallel", cls: styles.gpar },
  telegram_links: { key: "par", label: "parallel", cls: styles.gpar },
  extract: { key: "par", label: "parallel", cls: styles.gpar },
  cooccurrence: { key: "post", label: "post", cls: styles.gpost },
  correlation: { key: "post", label: "post", cls: styles.gpost },
  requirements: { key: "post", label: "post", cls: styles.gpost },
  score: { key: "final", label: "final", cls: styles.gfinal },
  analyze: { key: "ai", label: "ai", cls: styles.greview },
  adjudicate: { key: "ai", label: "ai", cls: styles.greview },
  automate: { key: "side", label: "post-score", cls: styles.gside },
};

const SHORT_LABEL: Record<string, string> = {
  observables: "observ.",
  telegram_links: "telegram",
  cooccurrence: "co-occ",
  correlation: "correlate",
  requirements: "reqs",
};

function fmtMs(ms: number | null | undefined): string {
  if (ms == null) return "";
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
  return `${(ms / 60_000).toFixed(1)}m`;
}

function relTime(iso: string | null): string {
  if (!iso) return "";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86_400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86_400)}d ago`;
}

// Radar score is 0–10 by rank (signals.py): 9+ is the top ~5%, 7+ the top ~18%.
function scoreCls(v: number | null): string {
  if (v == null) return styles.scoreLo;
  if (v >= 9) return styles.scoreHi;
  if (v >= 7) return styles.scoreMid;
  return styles.scoreLo;
}

function Sparkline({ series, className }: { series: number[]; className?: string }) {
  if (!series?.length) return null;
  const max = Math.max(1, ...series);
  const n = series.length;
  const pts = series.map((v, i) => `${(i / (n - 1)) * 78},${24 - (v / max) * 22}`).join(" ");
  const [lx, ly] = pts.split(" ").slice(-1)[0].split(",");
  return (
    <svg
      className={className ?? styles.spark}
      viewBox="0 0 78 24"
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      <polyline fill="none" stroke="var(--accent)" strokeWidth="1.5" points={pts} />
      <circle cx={lx} cy={ly} r="2" fill="var(--accent)" />
    </svg>
  );
}

/** Hover cards for the stages that are most often misunderstood. The other stages keep their native tooltip, because a hover card on every column would be too much text. */
const STAGE_HINTS: Record<string, { title: string; body: string; aside?: string }> = {
  extract: {
    title: "Extract",
    body: "The extract stage uses pattern matching, not AI. It pulls CVE, technique and mitigation IDs (and detection rules, where the feed asks for them) out of the text.",
    aside: "Runs on ingest. The AI reads the article later, in the analysis column.",
  },
  analyze: {
    title: "AI analysis",
    body: "The one-pass AI read of the article extracts entities, techniques, relationships and observables. It is requested once scoring finishes, then waits its turn on the AI worker.",
    aside: "Skipped when it is switched off globally, when the feed turns AI off or extracts nothing, or when the article is not security content. Near-duplicates copy an earlier analysis.",
  },
  adjudicate: {
    title: "AI review",
    body: "A second, smaller AI call re-reads the article alongside everything the analysis wrote to it (links, new entities, relationships, observables) and says keep, remove, merge, demote or drop for each item.",
    aside: "Off by default. Shadow files verdicts as proposals. Apply applies high-confidence verdicts at ingest.",
  },
};

/** A synthetic or real cell's skip code, if any: a `status: "skipped"` cell carries it in `detail.skipped`; a success run that exited early carries the same key. */
function cellSkipCode(cell: ProcessingStageCell | undefined): string | null {
  if (!cell || cell.status === "error" || cell.status === "retry" || cell.status === "queued") return null;
  const code = (cell.detail as { skipped?: unknown } | null | undefined)?.skipped;
  if (typeof code === "string" && code) return code;
  return cell.status === "skipped" ? "skipped" : null;
}

/** Verdict glyphs for the adjudicate stage's Output cell. Keys match the `detail.verdicts` counters the task returns (see pipeline_logging). */
const VERDICT_GLYPHS: { key: string; glyph: ReactNode; title: string }[] = [
  { key: "remove", glyph: <IconScissors size={12} stroke={2} aria-hidden />, title: "links removed" },
  { key: "reclassify", glyph: <IconArrowForwardUp size={12} stroke={2} aria-hidden />, title: "links flagged for reclassification" },
  { key: "veto", glyph: <IconBan size={12} stroke={2} aria-hidden />, title: "new entities vetoed" },
  { key: "merge", glyph: <IconArrowsExchange size={12} stroke={2} aria-hidden />, title: "new entities merged into existing ones" },
  { key: "demote", glyph: <IconArrowDown size={12} stroke={2} aria-hidden />, title: "relationship edges demoted" },
  { key: "drop", glyph: <IconX size={12} stroke={2} aria-hidden />, title: "observables dropped" },
];

/** Output-lens cell for the adjudicate stage: what the review decided. Reads the run's detail (verdict counters, mode, skip reason). */
function AdjudicateOutputCell({ cell }: { cell: ProcessingStageCell | undefined }) {
  const detail = cell?.detail as
    | { mode?: string; items?: number; verdicts?: Record<string, number>; skipped?: string; breaker?: boolean }
    | null
    | undefined;
  if (!cell) return <span className={`${m.outCell} ${m.outZero}`}>·</span>;
  if (cell.status === "queued") {
    return (
      <Hint title={`queued: ${waitingOn(cell)}`}>
        <span className={`${m.outCell} ${m.outQueued}`} aria-label={`queued: ${waitingOn(cell)}`} role="img">
          <IconHourglass size={12} stroke={2} aria-hidden />
        </span>
      </Hint>
    );
  }
  const skip = cellSkipCode(cell);
  if (skip) {
    return (
      <span className={`${m.outCell} ${m.outZero}`} title={`skipped: ${skipReason(skip)}`}>
        —
      </span>
    );
  }
  if (cell.status !== "success" || !detail) return <span className={`${m.outCell} ${m.outZero}`}>·</span>;
  const verdicts = detail.verdicts ?? {};
  const shown = VERDICT_GLYPHS.filter((v) => (verdicts[v.key] ?? 0) > 0);
  const shadow = detail.mode !== "apply";
  const cls = `${m.outCell} ${shadow ? m.outShadow : ""}`;
  if (!shown.length) {
    return (
      <span className={`${m.outCell} ${m.outKept}`} title={`all ${detail.items ?? 0} items kept`}>
        <IconCheck size={12} stroke={2} aria-hidden /> {detail.items ?? 0}
      </span>
    );
  }
  const title =
    shown.map((v) => `${verdicts[v.key]} ${v.title}`).join(" · ") +
    (shadow ? " · shadow: proposals only" : " · applied") +
    (detail.breaker ? " · circuit breaker tripped, downgraded to proposals" : "");
  return (
    <span className={cls} title={title}>
      {shown.map((v) => (
        <span key={v.key} className={m.outRels}>
          {verdicts[v.key]}
          {v.glyph}
        </span>
      ))}
    </span>
  );
}

/** Output-lens cell: what the stage produced for this entry. Only the stages with per-entry output metrics render counts; the rest show a dot. */
function OutputCell({ stage, outputs }: { stage: string; outputs: ProcessingOutputs | undefined }) {
  if (!outputs) return <span className={`${m.outCell} ${m.outZero}`}>·</span>;
  let parts: { n: number; cls: string; glyph: ReactNode; title: string }[] = [];
  if (stage === "autolink") {
    parts = [
      {
        n: outputs.links_auto + outputs.links_other,
        cls: m.outLinks,
        glyph: <IconLink size={12} stroke={2} aria-hidden />,
        title: "entity links (dictionary + unattributed CVE/TTP links)",
      },
    ];
  } else if (stage === "analyze") {
    parts = [
      { n: outputs.entities_created, cls: m.outEnts, glyph: <IconDiamondFilled size={12} aria-hidden />, title: "entities created by AI" },
      { n: outputs.links_ai, cls: m.outLinks, glyph: <IconLink size={12} stroke={2} aria-hidden />, title: "AI-validated links" },
    ];
  } else if (stage === "observables") {
    // Per entry: judged sightings recorded, and candidates staged but not yet judged.
    parts = [
      { n: outputs.observables ?? 0, cls: m.outEnts, glyph: <IconTarget size={12} stroke={2} aria-hidden />, title: "observable sightings recorded" },
      { n: outputs.observable_candidates ?? 0, cls: m.outLinks, glyph: "cand", title: "candidates staged (not yet judged)" },
    ];
  } else if (stage === "cooccurrence") {
    parts = [{ n: outputs.rels_cooc, cls: m.outRels, glyph: <IconArrowsExchange size={12} stroke={2} aria-hidden />, title: "co-occurrence relationship edges" }];
  } else if (stage === "score") {
    parts = [{ n: outputs.signals, cls: m.outSigs, glyph: "sig", title: "signals fired" }];
  } else {
    return <span className={`${m.outCell} ${m.outZero}`}>·</span>;
  }
  const shown = parts.filter((pp) => pp.n > 0);
  if (!shown.length) return <span className={`${m.outCell} ${m.outZero}`}>0</span>;
  return (
    <span className={m.outCell} title={shown.map((pp) => `${pp.n} ${pp.title}`).join(" · ")}>
      {shown.map((pp) => (
        <span key={pp.title} className={pp.cls}>
          {pp.n}
          {pp.glyph}
        </span>
      ))}
    </span>
  );
}

/** The Engine console matrix: health line, attention chips, live stage headers with peek popovers, and the per-entry pipeline table with Timing/Output lenses and an output-management drawer. */
export function EngineMatrix({
  initialStage,
  initialStatus,
  initialView,
  initialLens,
  initialEntityStatus,
  initialOpenStage,
  onBrowse,
  onHighlightSetting,
}: {
  initialStage?: string;
  initialStatus?: string;
  initialView?: MatrixView;
  /** The Review tab's lens to open on (?lens=entities, ?lens=history, …). */
  initialLens?: ReviewLens;
  /** The Entities lens's status to open on (?show=dupe). */
  initialEntityStatus?: ReviewEntityStatus;
  initialOpenStage?: string | null;
  onBrowse: (view: BrowseView) => void;
  /** Highlight a setting once the panel or screen that holds it is open. */
  onHighlightSetting: (key: string) => void;
}) {
  const [window_, setWindow] = useState<EngineWindow>("24h");
  const windowHours = engineWindowHours(window_);
  const windowLabel = window_ === "all" ? "any time" : `the last ${window_}`;
  const [view, setView] = useState<MatrixView>(initialView ?? "entries");
  const [openStage, setOpenStage] = useState<string | null>(initialOpenStage ?? null);
  const [lens, setLens] = useState<"timing" | "output">("timing");
  // Review tab: which lens is showing, and which status its Entities lens shows.
  const [reviewLens, setReviewLens] = useState<ReviewLens>(initialLens ?? "queue");
  const [entityStatus, setEntityStatus] = useState<ReviewEntityStatus>(initialEntityStatus ?? "review");
  const [status, setStatus] = useState<string | undefined>(initialStatus);
  const [stage, setStage] = useState<string | undefined>(initialStage);
  const [feedId, setFeedId] = useState<string | undefined>(undefined);
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [openId, setOpenId] = useState<string | null>(null);
  const [peek, setPeek] = useState<{ stage: string } | null>(null);
  // Portaled so the scrolling console pane doesn't cut it off.
  const peekAnchorRef = useRef<HTMLElement | null>(null);
  const peekRef = useRef<HTMLDivElement>(null);
  const peekStyle = useAnchoredPosition(!!peek, peekAnchorRef, peekRef, { gap: 8 });
  useDismiss(!!peek, [peekAnchorRef, peekRef], () => setPeek(null));

  // The open tab is kept in the URL (?view=, and ?lens= on Review), so Back from a page the console links to returns to the same tab. It is written with history.replaceState, outside the router: the console already shows the tab, and a router navigation would remount the console for no reason.
  useEffect(() => {
    const url = new URL(window.location.href);
    if (url.searchParams.get("section") !== "engine") return;
    url.searchParams.set("view", view);
    if (view === "review" && reviewLens !== "queue") url.searchParams.set("lens", reviewLens);
    else url.searchParams.delete("lens");
    if (view === "review" && reviewLens === "entities" && entityStatus !== "review") url.searchParams.set("show", entityStatus);
    else url.searchParams.delete("show");
    for (const legacy of ["tab", "stage", "status"]) url.searchParams.delete(legacy);
    if (url.href !== window.location.href) window.history.replaceState(window.history.state, "", url);
  }, [view, reviewLens, entityStatus]);

  // Panels belong to the tab they were opened on.
  const closePanels = () => {
    setOpenStage(null);
    setOpenId(null);
    setPeek(null);
  };
  // An explicit helper rather than an effect on `view`, so an attention chip can switch the view and open a lens in one click without the lens reset overriding it.
  const switchView = (v: MatrixView) => {
    if (v !== view) closePanels();
    setView(v);
    if (v !== "review") {
      setReviewLens("queue");
      setEntityStatus("review");
    }
  };

  // "Find a setting" result → open the panel or screen that holds it, then highlight the row. Browse views are rendered one level up, so those are handed to EngineSection.
  const gotoSetting = (dest: EngineDest, key: string) => {
    // No highlight for the few settings outside the console: this page unmounts on the way there, so the highlight would only show on return.
    if (key && dest.kind !== "settings") onHighlightSetting(key);
    switch (dest.kind) {
      case "stage":
        switchView("entries");
        setOpenStage(dest.stage);
        break;
      case "view":
        switchView(dest.view);
        setOpenStage(null);
        break;
      case "browse":
        onBrowse(dest.browse);
        break;
      case "settings":
        navigate(`/settings?section=${dest.section}${dest.tab ? `&tab=${dest.tab}` : ""}`);
        break;
    }
  };

  useEffect(() => {
    const t = setTimeout(() => setSearch(searchInput.trim()), 300);
    return () => clearTimeout(t);
  }, [searchInput]);

  const query = useEngineProcessing({ window: window_, status, stage, feedId, search });
  const { data: overview } = usePipelineOverview();
  const { data: plans } = usePipelinePlans();
  // Every count the console shows from it is all-time, and "all" is the key Review's entity lenses request too, so they share one request.
  const { data: extractionStats } = useExtractionStats("all");
  const { data: linkStats } = useEntityLinkStats();
  const { data: hygieneStats } = useHygieneStats();
  const { data: feedHealth } = useFeedHealth();
  const { data: feeds } = useFeeds();
  const upsertPlan = useUpsertPlan();
  const retryErrors = useRetryPipelineErrors();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const setSelectedEntry = useUIStore((s) => s.setSelectedEntry);

  const openInReader = (entryId: string) => {
    setSelectedEntry(entryId);
    navigate("/");
  };

  const pages = query.data?.pages;
  const entries = useMemo(() => (pages ?? []).flatMap((p) => p.entries), [pages]);
  const stages = useMemo(() => pages?.[0]?.stages ?? [], [pages]);
  const stats = pages?.[0]?.stats;
  const labelByStage = useMemo(() => Object.fromEntries(stages.map((s) => [s.name, s.label])), [stages]);
  const overviewByStage = useMemo(
    () => Object.fromEntries((overview?.stages ?? []).map((s) => [s.name, s])),
    [overview],
  );
  const globalPlan = useMemo(() => plans?.find((p) => p.scope_type === "global"), [plans]);
  const sortedFeeds = useMemo(
    () =>
      [...(feeds?.items ?? [])].sort((a, b) =>
        (a.custom_title || a.title).localeCompare(b.custom_title || b.title, undefined, { sensitivity: "base" }),
      ),
    [feeds],
  );

  // group-header spans + which stage columns start a group (for left dividers)
  const groups = useMemo(() => {
    const out: { label: string; cls: string; span: number; firstStage: string }[] = [];
    for (const s of stages) {
      const g = STAGE_GROUP[s.name];
      const last = out[out.length - 1];
      if (last && STAGE_GROUP[last.firstStage]?.key === g?.key && last.label === g?.label) {
        last.span += 1;
      } else {
        out.push({ label: g?.label ?? s.name, cls: g?.cls ?? "", span: 1, firstStage: s.name });
      }
    }
    return out;
  }, [stages]);
  const groupStartStages = useMemo(() => new Set(groups.map((g) => g.firstStage)), [groups]);

  const retry = async (entryId: string, st: string) => {
    try {
      await api.post(`/engine/entries/${entryId}/stages/${st}/retry`);
      toast.success(`${st} re-dispatched`);
      setTimeout(() => qc.invalidateQueries({ queryKey: ["engine", "processing"] }), 3000);
    } catch {
      toast.error("Retry failed");
    }
  };

  // ---- stage enablement via the global plan ------
  const planState = (st: string): boolean | undefined => globalPlan?.stages[st]?.enabled;
  // The "inherit (on/off)" state shown in the stage popover. While pipeline plans are inactive the per-feed toggles decide what runs, so this reflects observed activity instead of the inactive plan (extract's plan default is off, yet it runs via feed flags; showing "off" over hundreds of successful runs would be wrong).
  const effectiveOn = (st: string): boolean => {
    if (overview?.pipeline_engine_enabled) return planState(st) ?? overviewByStage[st]?.default_enabled ?? true;
    const runs = overviewByStage[st]?.runs_24h;
    return runs ? runs.success + runs.error + runs.retry > 0 : true;
  };

  // The header dot reports stage health in the window, never configuration. Whether a stage can be toggled says nothing about whether it is working: automate is not plan-gated yet runs on every entry, so basing the dot on toggleability would draw a healthy stage the same as a dead one.
  const dotHealth = (st: string): "ok" | "warn" | "err" | "idle" => {
    const r = overviewByStage[st]?.runs_24h;
    if (!r) return "idle";
    if (r.error > 0) return "err";
    if (r.success + r.retry === 0) return "idle";
    // Amber only while entries still wait on a retry: one that went on to succeed is no longer a problem.
    return (r.retrying ?? 0) > 0 ? "warn" : "ok";
  };

  const dotLabel = (st: string): string => {
    const r = overviewByStage[st]?.runs_24h;
    switch (dotHealth(st)) {
      case "err":
        return `failing: ${r?.error.toLocaleString()} errored in this window`;
      case "warn":
        return `degraded: ${(r?.retrying ?? 0).toLocaleString()} waiting on a retry`;
      case "ok":
        return `healthy: ${r?.success.toLocaleString()} clean runs in this window`;
      default:
        return "idle: no runs in this window";
    }
  };

  // Cycle inherit -> forced off -> forced on -> inherit, at global scope, after a confirm dialog that states how many entries the stage ran on.
  const cycleStage = async (st: string) => {
    const current = planState(st);
    const next: boolean | undefined = current === undefined ? false : current === false ? true : undefined;
    const nextLabel = next === undefined ? "inherit (default on)" : next ? "forced ON" : "forced OFF";
    const runs = overviewByStage[st]?.runs_24h;
    const impact = runs ? `${st} ran on ${runs.success + runs.error} entries in the last 24h. ` : "";
    if (
      !(await confirmDialog({
        title: `Set ${st} globally`,
        message:
          `${impact}Set ${st} to ${nextLabel} at GLOBAL scope?\n\nThis is a live ingestion control` +
          (overview?.pipeline_engine_enabled
            ? "."
            : " (not active yet: the Pipeline Plans flag is off, so the per-feed toggles still control which stages run)."),
        confirmLabel: `Set ${nextLabel}`,
        destructive: true,
      }))
    )
      return;
    const stagesNext = { ...(globalPlan?.stages ?? {}) };
    if (next === undefined) {
      const rest = { ...(stagesNext[st] ?? {}) };
      delete rest.enabled;
      if (Object.keys(rest.config ?? {}).length > 0) stagesNext[st] = rest;
      else delete stagesNext[st];
    } else {
      stagesNext[st] = { ...(stagesNext[st] ?? {}), enabled: next };
    }
    upsertPlan.mutate(
      {
        name: globalPlan?.name ?? "Global default",
        scope_type: "global",
        scope_id: globalPlan?.scope_id ?? null,
        stages: stagesNext,
        is_active: globalPlan?.is_active ?? true,
      },
      {
        onSuccess: () => toast.success(`${st}: ${nextLabel}`),
        onError: () => toast.error("Failed to update stage"),
      },
    );
  };

  const overrideCount = (st: string) =>
    (plans ?? []).filter((p) => p.scope_type !== "global" && p.stages[st]?.enabled !== undefined).length;

  const openPeek = (st: string, target: HTMLElement) => {
    if (peek?.stage === st) {
      setPeek(null);
      return;
    }
    peekAnchorRef.current = target;
    setPeek({ stage: st });
  };

  // The entries table's own filter, in words, for the "showing …" readout. A stage alone means "errored at that stage" (the API's default).
  const entriesFilter = ((): string | undefined => {
    if (!status && !stage) return undefined;
    if (status === "in_flight") return "in flight";
    if (status === "complete") return "complete";
    const at = stage ? ` at ${labelByStage[stage] ?? stage}` : "";
    return status === "retrying" ? `waiting on a retry${at}` : `errored${at}`;
  })();

  // Lists the entries behind the check-engine light (banner, peek popover). The light counts the last 24h, so the table switches to that window too.
  const showCheckEngineEntries = (st: "error" | "retrying", atStage?: string) => {
    switchView("entries");
    setStatus(st);
    setStage(atStage);
    setWindow("24h");
  };
  const clearEntriesFilter = () => {
    setStatus(undefined);
    setStage(undefined);
  };

  // Retries the whole error column (or every column) in one click: the same re-dispatch the per-cell retry does, for every entry still failing.
  const retryAllErrors = async () => {
    const where = stage ? `at ${labelByStage[stage] ?? stage}` : "at any stage";
    if (
      !(await confirmDialog({
        title: "Retry every error",
        message: `Re-run every stage still stuck on an error ${where}, for entries ingested in ${windowLabel}? Each is re-dispatched the same way as the per-cell retry. Entries that already succeeded are left alone.`,
        confirmLabel: "Retry all",
      }))
    )
      return;
    try {
      const r = await retryErrors.mutateAsync({ stage, window: window_ });
      const parts = [`${r.dispatched.toLocaleString()} re-dispatched`];
      if (r.skipped) parts.push(`${r.skipped} not retryable`);
      if (r.remaining) parts.push(`${r.remaining.toLocaleString()} more, run again`);
      toast.success(parts.join(" · "), {
        description: Object.entries(r.by_stage)
          .map(([st, n]) => `${labelByStage[st] ?? st}: ${n}`)
          .join(", "),
      });
    } catch (e) {
      toast.error(`Retry failed: ${(e as Error).message}`);
    }
  };

  const failingFeeds = feedHealth?.erroring_feeds?.length ?? 0;

  // What each Review lens is waiting on. The tab's badge and the "to review" chip count the queue, the duplicates and the orphans; unconfirmed entities and unjudged edges are counted on their lens only, because they are backlogs to browse, not a queue that has to reach zero.
  const byStatus = extractionStats?.by_status ?? {};
  const entityCounts: Partial<Record<ReviewEntityStatus, number>> = {
    review: byStatus.review,
    dupe: byStatus.dupe,
    orphan: byStatus.orphan,
  };
  const reviewLensCount = (l: ReviewLens): number | undefined =>
    l === "queue"
      ? hygieneStats?.pending_total
      : l === "relationships"
        ? linkStats?.relationships_unreviewed
        : l === "entities"
          ? extractionStats
            ? (byStatus.review ?? 0) + (byStatus.dupe ?? 0) + (byStatus.orphan ?? 0)
            : undefined
          : undefined;
  const reviewTotal = (hygieneStats?.pending_total ?? 0) + (byStatus.dupe ?? 0) + (byStatus.orphan ?? 0);

  // The queues that need a person. Each chip is a filter on the table: the ones with `active` are highlighted while their view and filter are showing and clear it on a second click; the rest switch to another view (`away` leaves the console).
  const attention: {
    key: string;
    n: number | undefined;
    label: string;
    cls: string;
    onClick: () => void;
    active?: boolean;
    clear?: () => void;
    away?: boolean;
    hint?: { title: string; body: string; aside?: string };
  }[] = [
    {
      key: "errors",
      n: stats?.errored,
      label: "stage errors",
      cls: m.aErr,
      active: view === "entries" && status === "error",
      clear: clearEntriesFilter,
      onClick: () => {
        switchView("entries");
        setStatus("error");
        setStage(undefined);
      },
    },
    {
      key: "retrying",
      n: stats?.retrying,
      label: stats?.retrying === 1 ? "entry retrying" : "entries retrying",
      cls: m.aWarn,
      active: view === "entries" && status === "retrying",
      clear: clearEntriesFilter,
      onClick: () => {
        switchView("entries");
        setStatus("retrying");
        setStage(undefined);
      },
      hint: {
        title: "Retrying",
        body: "These entries hit a temporary failure at a stage (a timeout, a locked row, a busy service) and are waiting for Celery to run that stage again. Each row's stage timeline gives the reason.",
        aside: "A retry that succeeds drops off this list. One that runs out of attempts becomes a stage error.",
      },
    },
    {
      key: "review",
      n: reviewTotal,
      label: "to review",
      cls: m.aWarn,
      onClick: () => {
        switchView("review");
        // The first list with something in it, so the click never lands on an empty one.
        if (hygieneStats?.pending_total) setReviewLens("queue");
        else {
          setReviewLens("entities");
          setEntityStatus(byStatus.dupe ? "dupe" : byStatus.orphan ? "orphan" : "review");
        }
      },
      hint: {
        title: "To review",
        body: "This count covers the adjudicator's and the scans' proposals, and duplicate and orphaned AI-created entities. Unconfirmed entities and unjudged relationships are listed under Review but not counted here.",
        aside: "The same count as the Review tab.",
      },
    },
    {
      key: "feeds",
      n: failingFeeds,
      label: failingFeeds === 1 ? "feed erroring" : "feeds erroring",
      cls: m.aInfo,
      onClick: () => switchView("feeds"),
    },
  ];
  const activeAttention = attention.filter((a) => (a.n ?? 0) > 0);
  // The adjudicate stage's rolling circuit breaker. It is a state, not a count: dispatch is paused until the timestamp passes.
  const breakerUntil = hygieneStats?.adjudication_breaker_until
    ? new Date(hygieneStats.adjudication_breaker_until)
    : null;
  const breakerActive = !!breakerUntil && !Number.isNaN(breakerUntil.getTime()) && breakerUntil.getTime() > Date.now();

  const peekInfo = peek ? overviewByStage[peek.stage] : undefined;
  // The top-bar dot mirrors the header's check-engine light: same level, same labels.
  const health = useEngineHealth(true);
  const dotCls = { err: m.hdotErr, warn: m.hdotWarn, stopped: m.hdotStopped, ok: "" }[health?.level ?? "ok"];
  const lightLabel = {
    err: "Check engine: entries failing",
    warn: "Check engine: runs retrying",
    stopped: "Engine stopped",
    ok: "Engine healthy",
  }[health?.level ?? "ok"];

  return (
    <div className={styles.wrap}>
      {/* top bar: the status dot and ingest sparkline (is anything stuck, is ingest flowing), the browse views, the time window and the setting finder. The counts are on the table card, next to what they count. */}
      <div className={m.topbar}>
        <Hint title={lightLabel}>
          <span
            className={`${m.hdot} ${dotCls}`}
            role="img"
            aria-label={lightLabel}
          />
        </Hint>
        {stats?.ingest_series && <Sparkline series={stats.ingest_series} className={m.hspark} />}
        <div className={m.attnTools}>
          <button type="button" className={m.browseBtn} onClick={() => onBrowse("jobs")}>
            Jobs
          </button>
          <button type="button" className={m.browseBtn} onClick={() => onBrowse("plans")}>
            Plans
          </button>
          <button type="button" className={m.browseBtn} onClick={() => onBrowse("enrichment")}>
            Enrichment
          </button>
          <button type="button" className={m.browseBtn} onClick={() => onBrowse("publishing")}>
            Publishing
          </button>
          <button type="button" className={m.browseBtn} onClick={() => onBrowse("maintenance")}>
            Maintenance
          </button>
        </div>
        <span className={m.topGrow} />
        {!NO_WINDOW_VIEWS.has(view) && (
          <div className={m.hwin}>
            {ENGINE_WINDOWS.map((w) => (
              <button key={w} className={window_ === w ? m.hwinOn : ""} onClick={() => setWindow(w)}>
                {w === "all" ? "All" : w}
              </button>
            ))}
          </div>
        )}
        <EngineSettingsSearch onPick={gotoSetting} className={m.attnSearch} />
        <ClearCheckEngine />
        <EngineSwitch />
      </div>

      <CheckEngineBanner onShow={showCheckEngineEntries} />

      {/* matrix */}
      <div className={m.popWrap}>
        {peek && createPortal(
          <div
            ref={peekRef}
            className={m.pop}
            style={peekStyle}
          >
            <div className={m.popHead}>
              <h4 className={m.popName}>{peek.stage.replace(/_/g, " ")}</h4>
              <span className={m.popKind}>{(peekInfo?.kind ?? "").replace(/_/g, " ")}</span>
              <Hint title="Close">
                <button type="button" className={m.popClose} onClick={() => setPeek(null)} aria-label="Close">
                  <IconX size={14} stroke={1.75} aria-hidden />
                </button>
              </Hint>
            </div>
            <div className={m.popBody}>
              <p className={m.popDesc}>{peekInfo?.description}</p>
              <div className={m.popRow}>
                <span className={m.popStat}>
                  24h: <b>{peekInfo?.runs_24h.success.toLocaleString() ?? "n/a"}</b> <IconCheck size={12} stroke={2} aria-hidden />
                </span>
                {(peekInfo?.runs_24h.error ?? 0) > 0 && (
                  <span className={`${m.popStat} ${m.popErrStat}`}>{peekInfo?.runs_24h.error} <IconX size={14} stroke={1.75} aria-hidden /></span>
                )}
                {(peekInfo?.runs_24h.retrying ?? 0) > 0 && (
                  <button
                    type="button"
                    className={`${m.popStat} ${m.popStatLink}`}
                    title="List the entries still waiting on a retry at this stage"
                    onClick={() => {
                      setPeek(null);
                      showCheckEngineEntries("retrying", peek.stage);
                    }}
                  >
                    {peekInfo?.runs_24h.retrying} retrying
                  </button>
                )}
                {(peekInfo?.runs_24h.retry ?? 0) > 0 && (
                  <span className={m.popStat} title="Retry runs in the last 24h, including ones that went on to succeed">
                    {peekInfo?.runs_24h.retry} retries
                  </span>
                )}
                {(peekInfo?.runs_24h.queued ?? 0) > 0 && (
                  <span className={m.popStat}>{peekInfo?.runs_24h.queued} queued</span>
                )}
              </div>
              <div className={m.popRow}>
                {TOGGLEABLE_STAGES.has(peek.stage) ? (
                  <>
                    <Chip
                      tone="outline"
                      className={m.scopePill}
                      tint={
                        planState(peek.stage) === undefined
                          ? "var(--border)"
                          : planState(peek.stage)
                            ? "var(--success)"
                            : "var(--danger)"
                      }
                      fg={
                        planState(peek.stage) === undefined
                          ? "var(--text-secondary)"
                          : undefined
                      }
                    >
                      global:{" "}
                      {planState(peek.stage) === undefined
                        ? `inherit (${effectiveOn(peek.stage) ? "on" : "off"})`
                        : planState(peek.stage)
                          ? "forced on"
                          : "forced off"}
                    </Chip>
                    {overrideCount(peek.stage) > 0 && (
                      <Chip
                        tone="outline"
                        className={m.scopePill}
                        tint="var(--border)"
                        fg="var(--text-secondary)"
                      >
                        {overrideCount(peek.stage)} scope overrides
                      </Chip>
                    )}
                    <button
                      type="button"
                      className={m.toggleBtn}
                      disabled={upsertPlan.isPending}
                      onClick={() => cycleStage(peek.stage)}
                    >
                      Cycle: inherit → off → on
                    </button>
                  </>
                ) : (
                  <span className={m.popMuted}>
                    {peek.stage === "translate"
                      ? "Runs for feeds with translation enabled. Not controlled by plans."
                      : peek.stage === "analyze"
                        ? "Not controlled by plans: the global switch, each feed's AI analysis toggle and the junk gate decide."
                        : "Always on. Not controlled by plans."}
                  </span>
                )}
              </div>
              {!overview?.pipeline_engine_enabled && TOGGLEABLE_STAGES.has(peek.stage) && (
                <p className={m.popWarn}>
                  Pipeline plans are configured but inactive. Enable "Pipeline Plans" in the Plans view
                  (top-right) to apply them. Until then the per-feed extraction toggles control which
                  stages run.
                </p>
              )}
            </div>
            <div className={m.popFoot}>
              <button
                type="button"
                className={m.popLink}
                onClick={() => {
                  setPeek(null);
                  // Enrich has no stage panel: its settings are the Enrichment page.
                  if (peek.stage === "enrich") onBrowse("enrichment");
                  else setOpenStage(peek.stage);
                }}
              >
                {peek.stage === "enrich" ? <>{"Open Enrichment "}<IconArrowRight size={12} stroke={2} aria-hidden /></> : <>{"Full stage settings "}<IconArrowRight size={12} stroke={2} aria-hidden /></>}
              </button>
              <button
                type="button"
                className={`${m.popLink} ${m.popMuted}`}
                onClick={() => {
                  setPeek(null);
                  onBrowse("plans");
                }}
              >
                Manage plans
              </button>
            </div>
          </div>,
          document.body,
        )}

        <div className={`${styles.tablecard} ${m.card}`}>
          {/* toolbar, inside the card */}
          <div className={m.mhead}>
            <div className={m.viewSeg}>
              <button className={view === "feeds" ? m.viewOn : ""} onClick={() => switchView("feeds")}>
                Feeds
                {feedHealth ? <span className={m.viewCnt}>{feedHealth.summary.total.toLocaleString()}</span> : null}
              </button>
              <button className={view === "entries" ? m.viewOn : ""} onClick={() => switchView("entries")}>
                Entries{stats ? <span className={m.viewCnt}>{stats.ingested.toLocaleString()}</span> : null}
              </button>
              <button
                className={view === "entities" ? m.viewOn : ""}
                onClick={() => switchView("entities")}
                title="Entities the analysis created: confirm, merge, convert or delete them"
              >
                Entities
                {extractionStats ? <span className={m.viewCnt}>{extractionStats.total_created.toLocaleString()}</span> : null}
              </button>
              <button className={view === "links" ? m.viewOn : ""} onClick={() => switchView("links")}>
                Links{linkStats ? <span className={m.viewCnt}>{linkStats.total.toLocaleString()}</span> : null}
              </button>
              <button
                className={view === "relationships" ? m.viewOn : ""}
                onClick={() => switchView("relationships")}
              >
                Relationships
                {linkStats ? <span className={m.viewCnt}>{linkStats.relationships_total.toLocaleString()}</span> : null}
              </button>
              <button
                className={view === "review" ? m.viewOn : ""}
                onClick={() => switchView("review")}
                title="Everything the AI wants a person to approve, and the history of what was applied"
              >
                Review
                {reviewTotal ? <span className={m.viewBadge}>{reviewTotal.toLocaleString()}</span> : null}
              </button>
            </div>
            {view === "entries" && (
              <>
                <div className={m.lens}>
                  <button
                    className={lens === "timing" ? m.lensOn : ""}
                    onClick={() => setLens("timing")}
                    title="Cells show stage durations"
                  >
                    Timing
                  </button>
                  <button
                    className={lens === "output" ? m.lensOn : ""}
                    onClick={() => setLens("output")}
                    title="Cells show what each stage produced"
                  >
                    Output
                  </button>
                </div>
                <Select
                  size="sm"
                  value={feedId ?? ""}
                  onChange={(v) => setFeedId(v || undefined)}
                  title="Filter to one feed"
                >
                  <option value="">Feed: all</option>
                  {sortedFeeds.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.custom_title || f.title}
                    </option>
                  ))}
                </Select>
                <div className={`${styles.search} ${m.msearch}`}>
                  <IconSearch size={14} stroke={1.75} aria-hidden />
                  <input
                    placeholder="Search title…"
                    value={searchInput}
                    onChange={(e) => setSearchInput(e.target.value)}
                  />
                </div>
                {/* the engine's counts for the window — a readout, not a filter */}
                <div className={m.counts}>
                  {entriesFilter && (
                    <span className={m.showing}>
                      showing {entries.length.toLocaleString()}
                      {query.hasNextPage ? "+" : ""} · {entriesFilter} ·{" "}
                      <button type="button" className={m.clearBtn} onClick={clearEntriesFilter}>
                        clear
                      </button>
                      {status === "error" && (
                        <>
                          {" · "}
                          <button
                            type="button"
                            className={m.retryAllBtn}
                            disabled={retryErrors.isPending}
                            title={`Re-run every stage still stuck on an error${stage ? ` at ${labelByStage[stage] ?? stage}` : ""} in this window`}
                            onClick={retryAllErrors}
                          >
                            {retryErrors.isPending ? "retrying…" : "retry all"}
                          </button>
                        </>
                      )}
                    </span>
                  )}
                  <span>
                    <b>{stats?.ingested?.toLocaleString() ?? <Spinner size="sm" />}</b> entries
                  </span>
                  <span>
                    <b>{stats?.complete?.toLocaleString() ?? <Spinner size="sm" />}</b> complete
                  </span>
                  <span>
                    <b className={stats?.errored ? m.cErr : ""}>{stats?.errored?.toLocaleString() ?? <Spinner size="sm" />}</b> errored
                  </span>
                  <span>
                    <b className={stats?.processing ? m.cProc : ""}>{stats?.processing?.toLocaleString() ?? <Spinner size="sm" />}</b>{" "}
                    in flight
                  </span>
                </div>
              </>
            )}
          </div>

          {/* needs-you — the queues that want a person, as filters on this card */}
          <div className={m.needs}>
            <span className={m.attnCap}>Needs you</span>
            {activeAttention.map((a) => (
              <Hint
                key={a.key}
                title={a.hint?.title ?? a.label}
                body={a.hint?.body ?? ""}
                aside={a.hint?.aside}
                disabled={!a.hint}
              >
                <button
                  type="button"
                  className={`${m.achip} ${a.cls} ${a.active ? m.achipOn : ""}`}
                  aria-pressed={a.clear ? !!a.active : undefined}
                  title={a.active ? "Clear this filter" : undefined}
                  onClick={a.active && a.clear ? a.clear : a.onClick}
                >
                  <span className={m.achipDot} />
                  <span className={m.achipN}>{a.n?.toLocaleString()}</span> {a.label}
                  {a.away && (
                    <span className={m.achipAway} aria-hidden="true">
                      <IconExternalLink size={14} stroke={1.75} aria-hidden />
                    </span>
                  )}
                  {a.active && (
                    <span className={m.achipX} aria-hidden="true">
                      <IconX size={12} stroke={2} aria-hidden />
                    </span>
                  )}
                </button>
              </Hint>
            ))}
            {breakerActive && breakerUntil && (
              <button
                type="button"
                className={`${m.achip} ${m.aWarn}`}
                title={`Circuit breaker tripped. Dispatch resumes at ${breakerUntil.toLocaleTimeString()}.`}
                onClick={() => {
                  switchView("entries");
                  setOpenStage("adjudicate");
                }}
              >
                <span className={m.achipDot} />
                adjudication paused (breaker)
              </button>
            )}
            {activeAttention.length === 0 && !breakerActive && (
              <span className={m.attnClear}>All clear. No queues need review.</span>
            )}
          </div>

          {/* full stage settings — expands inside the card, above the table */}
          {openStage && (
            <StagePanel
              stage={openStage}
              onClose={() => setOpenStage(null)}
              onViewErrored={(st) => {
                setOpenStage(null);
                switchView("entries");
                setStatus("error");
                setStage(st);
              }}
            />
          )}

          {view !== "entries" && (
            <div className={m.subView}>
              {view === "review" && (
                <div className={m.subLens}>
                  <div className={m.lens} aria-label="Review lenses">
                    {REVIEW_LENSES.map((l) => {
                      const n = reviewLensCount(l);
                      const hint = REVIEW_LENS_HINTS[l];
                      return (
                        <Hint key={l} title={REVIEW_LENS_LABELS[l]} body={hint.body} aside={hint.aside} width={300}>
                          <button className={reviewLens === l ? m.lensOn : ""} onClick={() => setReviewLens(l)}>
                            {REVIEW_LENS_LABELS[l]}
                            {n ? <span className={m.viewCnt}>{n.toLocaleString()}</span> : null}
                          </button>
                        </Hint>
                      );
                    })}
                  </div>
                  <span className={m.subLensGrow} />
                  <AdjudicatorMenu
                    settingsOpen={openStage === "adjudicate"}
                    onToggleSettings={() => setOpenStage(openStage === "adjudicate" ? null : "adjudicate")}
                  />
                </div>
              )}
              {view === "links" && <AutolinkingSection embedded view="links" hours={windowHours} />}
              {view === "relationships" && <AutolinkingSection embedded view="relationships" hours={windowHours} />}
              {view === "review" && reviewLens === "queue" && <ProposalsQueue lens="queue" key="queue" />}
              {view === "review" && reviewLens === "entities" && (
                // The counts are across all time, so the lists are too.
                <ExtractionTab
                  key={entityStatus}
                  status={entityStatus}
                  window="all"
                  statusSwitch={{ onChange: setEntityStatus, counts: entityCounts }}
                />
              )}
              {view === "review" && reviewLens === "relationships" && (
                <AutolinkingSection embedded view="relationships" unreviewed />
              )}
              {view === "review" && reviewLens === "history" && <ProposalsQueue lens="history" key="hist" />}
              {view === "entities" && (
                <ExtractionTab window={window_} />
              )}
              {view === "feeds" && (
                <>
                  <FeedHealthView embedded />
                  <p className={m.subCap}>Fetch settings</p>
                  <SystemSettings filterGroups={["feeds", "rate_limiting", "image_proxy"]} flat />
                  <p className={m.subCap}>Intel-value weighting</p>
                  <SystemSettings filterGroups={["feed_value"]} flat hideGroupTitle />
                </>
              )}
            </div>
          )}

          {view === "entries" && (
          <>
          <div className={styles.tscroll}>
            <table className={styles.matrix}>
              <thead>
                <tr className={styles.grp}>
                  <th />
                  {groups.map((g, i) => (
                    <th key={i} className={`${g.cls} ${styles.gdiv}`} colSpan={g.span}>
                      {g.label}
                    </th>
                  ))}
                  <th className={styles.gdiv} colSpan={3} />
                </tr>
                <tr className={styles.colhead}>
                  <th className={styles.lft}>Entry</th>
                  {stages.map((s) => {
                    const info = overviewByStage[s.name];
                    const health = dotHealth(s.name);
                    return (
                      <th key={s.name} className={groupStartStages.has(s.name) ? styles.gdiv : ""}>
                        <Hint
                          title={STAGE_HINTS[s.name]?.title ?? s.label}
                          body={STAGE_HINTS[s.name]?.body ?? ""}
                          aside={STAGE_HINTS[s.name]?.aside}
                          disabled={!STAGE_HINTS[s.name] || peek?.stage === s.name}
                          align="center"
                        >
                        <button
                          type="button"
                          className={`${m.sth} ${peek?.stage === s.name ? m.sthOn : ""}`}
                          onClick={(e) => openPeek(s.name, e.currentTarget)}
                          title={
                            STAGE_HINTS[s.name]
                              ? undefined
                              : `${info?.description ?? s.label}. ${dotLabel(s.name)}. Click for status and settings.`
                          }
                        >
                          <span className={m.sthName}>
                            <span
                              className={`${m.sw} ${
                                health === "err"
                                  ? m.swErr
                                  : health === "warn"
                                    ? m.swWarn
                                    : health === "idle"
                                      ? m.swIdle
                                      : ""
                              }`}
                            />
                            {SHORT_LABEL[s.name] ?? s.name}
                          </span>
                          <span className={m.sthCounts}>
                            {info && (
                              <>
                                {info.runs_24h.success.toLocaleString()}
                                <IconCheck size={12} stroke={2} aria-hidden />
                              </>
                            )}
                            {info && info.runs_24h.error > 0 && (
                              <span className={m.sthErr}> {info.runs_24h.error}<IconX size={12} stroke={2} aria-hidden /></span>
                            )}
                          </span>
                        </button>
                        </Hint>
                      </th>
                    );
                  })}
                  <th className={styles.gdiv}>Radar</th>
                  <th>Latency</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <Row
                    key={e.id}
                    entry={e}
                    stages={stages.map((s) => s.name)}
                    groupStartStages={groupStartStages}
                    lens={lens}
                    open={openId === e.id}
                    onToggle={() => setOpenId(openId === e.id ? null : e.id)}
                    labelByStage={labelByStage}
                    onRetry={retry}
                    onOpenReader={openInReader}
                  />
                ))}
                {!entries.length && !query.isLoading && (
                  <tr>
                    <td colSpan={stages.length + 4} className={styles.empty}>
                      No entries match these filters in {windowLabel}.
                    </td>
                  </tr>
                )}
                {query.isLoading && (
                  <tr>
                    <td colSpan={stages.length + 4} className={styles.empty}>
                      Loading…
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className={styles.legend}>
            {lens === "timing" ? (
              <>
                <span className={styles.li}>
                  <span className={`${styles.pip} ${styles.ok}`}>31ms</span> completed (cell shows duration)
                </span>
                <span className={styles.li}>
                  <span className={`${styles.pip} ${styles.err}`}>error</span> failed
                </span>
                <span className={styles.li}>
                  <span className={`${styles.pip} ${styles.retry}`}>retry</span> retrying
                </span>
                <span className={styles.li}>
                  <span className={`${styles.pip} ${styles.pend}`}>queued</span> processing
                </span>
                <span className={styles.li}>
                  <span className={`${styles.pip} ${styles.skip}`}>—</span> skipped / n/a
                </span>
              </>
            ) : (
              <>
                <span className={styles.li}>
                  <span className={m.outCell}>
                    <span className={m.outLinks}>3<IconLink size={12} stroke={2} aria-hidden /></span>
                  </span>{" "}
                  entity links created
                </span>
                <span className={styles.li}>
                  <span className={m.outCell}>
                    <span className={m.outEnts}>1<IconDiamondFilled size={12} aria-hidden /></span>
                  </span>{" "}
                  entities created
                </span>
                <span className={styles.li}>
                  <span className={m.outCell}>
                    <span className={m.outRels}>2<IconArrowsExchange size={12} stroke={2} aria-hidden /></span>
                  </span>{" "}
                  relationship edges
                </span>
                <span className={styles.li}>
                  <span className={m.outCell}>
                    <span className={m.outSigs}>2sig</span>
                  </span>{" "}
                  signals fired
                </span>
              </>
            )}
            <span className={styles.legendNote}>
              Inline stages (sanitize, dedup, relevance, index) run during fetch and are not dispatched, so
              they do not appear as columns.
            </span>
          </div>

          <div className={styles.tfoot}>
            <span>
              Showing {entries.length}
              {stats ? ` of ${stats.ingested.toLocaleString()}` : ""} entries · newest first
              {query.hasNextPage && (
                <>
                  {" · "}
                  <button
                    className={styles.moreBtn}
                    disabled={query.isFetchingNextPage}
                    onClick={() => query.fetchNextPage()}
                  >
                    {query.isFetchingNextPage ? "Loading…" : "Load more"}
                  </button>
                </>
              )}
            </span>
          </div>
          </>
          )}
        </div>
      </div>

    </div>
  );
}

function StatusCell({
  cell,
  pending,
  title,
}: {
  cell: ProcessingStageCell | undefined;
  pending: boolean;
  title: string;
}) {
  if (!cell) {
    if (pending)
      return (
        <span className={`${styles.pip} ${styles.pend}`} title={`${title} · queued`}>
          queued
        </span>
      );
    return (
      <span className={`${styles.pip} ${styles.skip}`} title={`${title} · not run`}>
        —
      </span>
    );
  }
  if (cell.status === "error")
    return (
      <span className={`${styles.pip} ${styles.err}`} title={`${title} · error: ${cell.error ?? ""}`}>
        error
      </span>
    );
  if (cell.status === "retry")
    return (
      <span
        className={`${styles.pip} ${styles.retry}`}
        title={`${title} · waiting on a retry${cell.error ? `: ${cell.error}` : ""}`}
      >
        retry
      </span>
    );
  if (cell.status === "queued")
    return (
      <span className={`${styles.pip} ${styles.pend}`} title={`${title} · queued: ${waitingOn(cell)}`}>
        {cell.detail?.waiting_on === "analysis" ? "waits" : "queued"}
      </span>
    );
  if (cell.status === "success" && cell.detail?.reused_from)
    return (
      <span className={`${styles.pip} ${styles.ok}`} title={`${title} · copied from a near-duplicate article`}>
        copy
      </span>
    );
  // A gate skipped the stage, or the run exited before reviewing anything. Never shown as a green "ok"; the reason is in the tooltip.
  const skip = cellSkipCode(cell);
  if (skip)
    return (
      <span className={`${styles.pip} ${styles.skip}`} title={`${title} · skipped: ${skipReason(skip)}`}>
        —
      </span>
    );
  return (
    <span className={`${styles.pip} ${styles.ok}`} title={`${title} · success`}>
      {fmtMs(cell.duration_ms) || "ok"}
    </span>
  );
}

function Row({
  entry,
  stages,
  groupStartStages,
  lens,
  open,
  onToggle,
  labelByStage,
  onRetry,
  onOpenReader,
}: {
  entry: ProcessingEntry;
  stages: string[];
  groupStartStages: Set<string>;
  lens: "timing" | "output";
  open: boolean;
  onToggle: () => void;
  labelByStage: Record<string, string>;
  onRetry: (entryId: string, stage: string) => void;
  onOpenReader: (entryId: string) => void;
}) {
  const lastRunIdx = stages.reduce((acc, s, i) => (entry.stages[s] ? i : acc), -1);
  const latencySlow = (entry.latency_ms ?? 0) > 10_000;

  return (
    <>
      <tr className={open ? styles.rowOpen : ""}>
        <td className={styles.ecell}>
          <button className={styles.etitle} onClick={onToggle} title={entry.title}>
            {entry.title}
          </button>
          <span className={styles.emeta}>
            <span className={styles.feedtag}>{entry.feed ?? "no feed"}</span> ·{" "}
            <span className={styles.disc}>{relTime(entry.created_at)}</span>
          </span>
        </td>
        {stages.map((s, i) => (
          <td key={s} className={groupStartStages.has(s) ? styles.gdiv : ""}>
            {lens === "output" ? (
              s === "adjudicate" ? (
                <AdjudicateOutputCell cell={entry.stages[s]} />
              ) : (
                <OutputCell stage={s} outputs={entry.outputs} />
              )
            ) : (
              <StatusCell
                cell={entry.stages[s]}
                pending={entry.status === "in_flight" && i > lastRunIdx}
                title={labelByStage[s] ?? s}
              />
            )}
          </td>
        ))}
        <td className={styles.gdiv}>
          <span className={`${styles.score} ${scoreCls(entry.radar_score)}`}>
            {entry.radar_score != null ? entry.radar_score.toFixed(1) : "—"}
            <span className={styles.scoreUnit}>rdr</span>
          </span>
        </td>
        <td>
          <span className={`${styles.lat} ${latencySlow ? styles.latSlow : ""}`}>
            {entry.latency_ms != null ? fmtMs(entry.latency_ms) : "—"}
          </span>
        </td>
        <td>
          <button className={styles.expander} onClick={onToggle}>
            <span className="caret-glyph">{open ? <IconChevronDown size={14} stroke={1.75} aria-hidden /> : <IconChevronRight size={14} stroke={1.75} aria-hidden />}</span>
          </button>
        </td>
      </tr>
      {open && (
        <tr className={styles.drawer}>
          <td colSpan={stages.length + 4}>
            <div className={m.drawerGrid}>
              <div>
                <p className={styles.drawH}>Stage timeline</p>
                <div className={styles.stagelist}>
                  {stages
                    .filter((s) => entry.stages[s])
                    .map((s) => {
                      const c = entry.stages[s];
                      const isErr = c.status === "error";
                      const skip = cellSkipCode(c);
                      const dotCls = isErr
                        ? styles.sdotErr
                        : c.status === "retry" || c.status === "queued"
                          ? styles.sdotRetry
                          : skip
                            ? styles.sdotSkip
                            : styles.sdotOk;
                      return (
                        <div key={s} className={`${styles.srow} ${isErr ? styles.srowErr : ""}`}>
                          <span className={`${styles.sdot} ${dotCls}`} />
                          <span className={styles.sname}>{labelByStage[s] ?? s}</span>
                          <span className={styles.sdetail}>
                            {isErr
                              ? c.error
                              : c.status === "retry"
                                ? `retrying${c.error ? `: ${c.error}` : ""}${c.created_at ? ` (${relTime(c.created_at)})` : ""}`
                                : c.status === "queued"
                                  ? "queued: waiting on the AI worker"
                                  : skip
                                    ? `skipped: ${skipReason(skip)}`
                                    : ""}
                          </span>
                          {isErr && c.retryable ? (
                            <button className={styles.retrybtn} onClick={() => onRetry(entry.id, s)}>
                              Retry stage
                            </button>
                          ) : (
                            <span className={styles.sdur}>{fmtMs(c.duration_ms)}</span>
                          )}
                        </div>
                      );
                    })}
                </div>
              </div>
              <div>
                <p className={styles.drawH}>Engine output for this entry</p>
                <EntryOutputs entryId={entry.id} />
              </div>
              <div>
                <p className={styles.drawH}>Entry context</p>
                <dl className={styles.kv}>
                  <dt>Entry ID</dt>
                  <dd>{entry.id.slice(0, 8)}…</dd>
                  <dt>Feed</dt>
                  <dd>{entry.feed ?? "none"}</dd>
                  <dt>Category</dt>
                  <dd>{entry.category ?? "none"}</dd>
                  <dt>Ingested</dt>
                  <dd>{entry.created_at ? new Date(entry.created_at).toLocaleString() : "unknown"}</dd>
                  <dt>End-to-end</dt>
                  <dd>{entry.latency_ms != null ? fmtMs(entry.latency_ms) : "n/a"}</dd>
                  <dt>Status</dt>
                  <dd>{entry.status === "in_flight" ? "processing" : entry.status}</dd>
                  <dt>Open</dt>
                  <dd>
                    <button className={styles.readerLink} onClick={() => onOpenReader(entry.id)}>
                      Reader <IconExternalLink size={12} stroke={2} aria-hidden />
                    </button>
                  </dd>
                </dl>
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
