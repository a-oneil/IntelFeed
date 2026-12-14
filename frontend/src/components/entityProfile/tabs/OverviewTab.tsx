/**
 * OverviewTab — the entity's dossier as one column.
 *
 * Always shown at the top: the since-last-visit ribbon, then the brief, which reads top to bottom like a finished intel report: the assessment; key facts (the activity verdict, SnapshotCard's numbers, and KnownAssociates' claim rows, one per verb); what changed (LatestDevelopments); and next steps (NextActions). Below them, every other part of the profile is a section row (OverviewSection) in the order the type's config gives. A closed row is one line whose digest summarizes the section; an open row renders the section's components beneath it. Which rows are open is remembered per entity type (uiStore), and the tab bar's Brief / Everything switch opens them all.
 *
 * Per-type signal panels (CVE affected products, TTP catalog, CWE family, observable provenance, infrastructure…) render inside the section that hosts them (OVERVIEW_SECTION_PANELS). Relational data lives in the Relationships tab; scalar identity fields live in the header.
 */
import { IconChevronDown, IconChevronUp, IconExternalLink } from "@tabler/icons-react";
import { useEffect, useRef, useState, useMemo, type ReactNode } from "react";
import api from "@/api/client";
import { useAuthStore, useIsVisitor } from "@/stores/authStore";
import { useUIStore } from "@/stores/uiStore";
import { Link } from "react-router-dom";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  useCVE,
  useCVEWeaknesses,
  useCWE,
  useCWEVendors,
  useCWEFamily,
  useEntityWeaknessProfile,
  useDenyObservable,
  useObservable,
  useTTPMitigations,
  useUpdateObservable,
  useTTPRelatedTechniques,
} from "@/hooks/useIntelligence";
import { useAffectedCveCount, useCveAffectedRows, formatVersionRange, type CVEAffectedEntityRow } from "@/hooks/useAffectedCves";
import { useCountryProfile } from "@/hooks/useCountryProfile";
import {
  useActorVictims,
  useActorVictimStats,
  useClearWikipedia,
  useEntityCampaigns,
  useEntityMentionsTimeseries,
  useEntityStoryThreads,
  useEntityTopEntries,
  useFetchWikipedia,
  useGenerateEntitySummary,
  useWikipediaSearch,
} from "@/hooks/useEntityProfile";
import { useEntityContext } from "@/hooks/useEntityContext";
import { useAIResults } from "@/hooks/useAI";
import { useEntityNotes } from "@/hooks/useEntityNotes";
import { useEntityWhatsNew } from "@/hooks/useEngine";
import type { EntityType } from "@/stores/intelStore";
import type { CWEFamilyRef, EntitySearchResult, TimelineEvent, TTPFamilyRef } from "@/api/types";
import { toast } from "sonner";
import { formatDate } from "@/utils/formatDate";
import { EntityNotesSection } from "@/components/EntityNotesSection";
import { ActivityFeed } from "../ActivityFeed";
import { AIAnalysisModule } from "../AIAnalysisModule";
import { ExploitPocCard, Row as FactRow, SnapshotCard } from "../SnapshotCard";
import { activityVerdict } from "../activityVerdict";
import { VictimsStrip } from "../VictimsStrip";
import { ActiveStoryCard } from "../ActiveStoryCard";
import { SourcesCard } from "../SourcesCard";
import { ContextPanel, contextDigest, contextSourcesWithData } from "../ContextPanel";
import { AssessmentBlock, LatestDevelopments } from "../AssessmentBlock";
import { KnownAssociates } from "../KnownAssociates";
import { EssentialReading } from "../EssentialReading";
import { NextActions } from "../NextActions";
import { CampaignIntake } from "../CampaignIntake";
import { OverviewSection } from "../OverviewSection";
import { HuntDraftLinks, HuntRowBody, runsPhrase, shortDate, useHuntDraft } from "@/components/hunt/HuntPackPanel";
import { PROFILE_SCOPE, huntsSupported } from "@/hooks/useHuntPacks";
import { queryLanguageShort } from "@/utils/queryLanguage";
import { useCampaignStats } from "@/hooks/useCampaigns";
import { SinceLastVisitRibbon } from "../SinceLastVisitRibbon";
import type { PivotResponse } from "@/api/types";
import {
  entityDisplayName,
  OVERVIEW_SECTION_LABELS,
  OVERVIEW_SECTION_PANELS,
  orderedOverviewSections,
  resolveOpenSections,
  type EntityProfileConfig,
  type OverviewPanelKey,
  type OverviewSectionKey,
} from "../entityProfileConfig";
import { dedupeProducts, extractNvd, type RefLink } from "../cveRefs";
import {
  capturedByLabel,
  defangObservable,
  networkLabel,
  observableSourcesLabel,
  registeredLabel,
  stixBundle,
  STIX_PATTERNS,
} from "@/utils/observables";
import { Chip } from "@/components/primitives";
import {
  infrastructureCsvUrl,
  useEntityInfrastructure,
  useObservableBacklinks,
  type ClaimedObservable,
  type ReportedObservable,
} from "@/hooks/useInfrastructure";
import styles from "../entityProfile.module.css";
import { confirmDialog } from "@/utils/dialog";
import { EntityLink } from "@/components/sidePanel/entityOpen";


function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className={styles.panel}>
      <div className={styles.panelTitle}>{title}</div>
      {children}
    </div>
  );
}

function Row({ k, v, mono }: { k: string; v: React.ReactNode; mono?: boolean }) {
  return (
    <div className={styles.panelRow}>
      <span className={styles.panelKey}>{k}</span>
      <span className={`${styles.panelVal} ${mono ? styles.mono : ""}`}>{v}</span>
    </div>
  );
}


/** First paragraph of the attached article, with Markdown links and emphasis stripped, capped at 420 characters for the lede. */
function wikiLede(content: string): string {
  const para = content.split(/\n\s*\n/)[0] ?? content;
  const plain = para
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/[*_`#]/g, "")
    .trim();
  return plain.length > 420 ? `${plain.slice(0, 420).trimEnd()}…` : plain;
}

/** A count with its noun, for digests: "3 articles", "1 event". Pass the plural when it is not noun + "s": plural(n, "entity", "entities"). */
const plural = (n: number, noun: string, irregular?: string) =>
  `${n.toLocaleString()} ${n === 1 ? noun : (irregular ?? `${noun}s`)}`;

/** Joins the non-empty parts of a digest with the standard " · " separator. */
const digestOf = (...parts: Array<string | null | undefined | false>) => parts.filter(Boolean).join(" · ");

const ATTACK_VECTOR: Record<string, string> = {
  N: "over the network",
  A: "from the same local network",
  L: "with access to the machine",
  P: "with physical access",
};

/** "attackable over the network without logging in", built from a CVSS vector's attack vector (AV) and privileges required (PR). */
function attackPathOf(vector: string | null | undefined): string | null {
  if (!vector) return null;
  const part = (key: string) => vector.match(new RegExp(`(?:^|/)${key}:([A-Z])`))?.[1];
  const where = ATTACK_VECTOR[part("AV") ?? ""];
  if (!where) return null;
  const pr = part("PR");
  return `attackable ${where}${pr === "N" ? " without logging in" : pr ? ", with an account" : ""}`;
}

/** Scroll a section's child into view once that section has rendered it. */
function scrollOnceRendered(ref: React.RefObject<HTMLElement | null>) {
  // The ref is attached by a render that follows the state change, so the scroll waits one frame rather than reading a node that is not mounted yet.
  requestAnimationFrame(() => ref.current?.scrollIntoView({ behavior: "smooth", block: "start" }));
}

export function OverviewTab({
  entityType,
  entityId,
  entity,
  entityLabel,
  config,
  entries,
  events,
  related,
  activitySince = null,
  onShowRelationships,
  onShowDetectionGaps,
  onUpdateField,
  onOpenArticle,
  onOpenEntity,
  onOpenStory,
  provenance,
  anchor,
}: {
  entityType: EntityType;
  entityId: string;
  entity: EntitySearchResult;
  entityLabel: string;
  config: EntityProfileConfig;
  entries: Array<{ id: string; title: string; published_at: string | null }>;
  events: TimelineEvent[];
  /** Full pivot related set — powers the next-action chips. */
  related?: PivotResponse["related"];
  /** Lower bound from the hero timeline's window picker — scopes the activity feed. */
  activitySince?: Date | null;
  onShowRelationships?: () => void;
  onShowDetectionGaps?: () => void;
  onUpdateField: (field: string, value: string | string[]) => void;
  onOpenArticle: (entryId: string) => void;
  onOpenEntity?: (type: EntityType, id: string, label?: string) => void;
  onOpenStory?: (slug: string) => void;
  /** Field-level claims, shared with the header (same query key). */
  provenance?: import("@/hooks/useEntityProvenance").EntityProvenance;
  /** Deep-link target (?tab=notes): open the workspace and scroll notes into view. */
  anchor?: "notes" | null;
}) {
  // Public read-only mode: saved assessments show; AI, notes, next actions and edits do not.
  const isVisitor = useIsVisitor();
  const hunts = useHuntDraft(
    entityType,
    entityId,
    PROFILE_SCOPE,
    entityDisplayName(entity, entityId),
    !isVisitor && huntsSupported(entityType),
  );
  const huntState = hunts.data;
  const activityRef = useRef<HTMLDivElement>(null);
  const notesRef = useRef<HTMLDivElement>(null);
  const readingRef = useRef<HTMLDivElement>(null);
  const huntsRef = useRef<HTMLDivElement>(null);

  // ── Which sections are open ────────────────────────────────────────────
  const mode = useUIStore((s) => s.profileOverviewMode);
  const stored = useUIStore((s) => s.profileOpenSections[entityType]);
  const setSectionOpen = useUIStore((s) => s.setProfileSectionOpen);
  const sections = useMemo(
    () =>
      orderedOverviewSections(
        isVisitor ? config.overviewSections.filter((k) => k !== "workspace" && k !== "hunts") : config.overviewSections,
      ),
    [config, isVisitor],
  );
  const openKeys = useMemo(
    () => new Set<OverviewSectionKey>(resolveOpenSections(stored, sections, mode).filter((k) => k !== "hunts")),
    [mode, sections, stored],
  );
  // Hunts start closed on every visit (only Everything opens them) and their open state is not remembered: the row is a working tool, not part of the brief.
  const [huntsOpen, setHuntsOpen] = useState(false);
  useEffect(() => setHuntsOpen(false), [entityId]);
  const isOpen = (key: OverviewSectionKey) =>
    key === "hunts" ? huntsOpen || mode === "everything" : openKeys.has(key);
  const toggle = (key: OverviewSectionKey) => {
    if (key === "hunts") setHuntsOpen(!isOpen(key));
    else setSectionOpen(entityType, key, !isOpen(key), [...openKeys]);
  };
  const openAnd = (key: OverviewSectionKey, ref: React.RefObject<HTMLElement | null>) => {
    if (key === "hunts") setHuntsOpen(true);
    else if (!isOpen(key)) setSectionOpen(entityType, key, true, [...openKeys]);
    scrollOnceRendered(ref);
  };

  useEffect(() => {
    if (anchor === "notes") openAnd("workspace", notesRef);
    // Runs on arrival only — re-running on open-state changes would re-scroll.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [anchor]);

  const [wikiOpen, setWikiOpen] = useState(false);
  // Where the Wikipedia search was opened from, so it renders beside that button: the Sources card (no article yet) or the article's "Wrong article?".
  const [wikiSearchAt, setWikiSearchAt] = useState<"sources" | "article" | null>(null);
  const wikiSearchOpen = wikiSearchAt !== null;
  const toggleWikiSearch = (at: "sources" | "article") => {
    setWikiSearchAt((cur) => (cur === at ? null : at));
    if (wikiSearchAt !== at) setWikiQuery(entity.name || entity.cve_id || "");
  };
  const [wikiQuery, setWikiQuery] = useState("");
  const [debouncedWikiQuery, setDebouncedWikiQuery] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedWikiQuery(wikiQuery), 300);
    return () => clearTimeout(t);
  }, [wikiQuery]);
  const fetchWikipedia = useFetchWikipedia();
  const clearWikipedia = useClearWikipedia();
  const { data: wikiResults, isFetching: wikiSearching } = useWikipediaSearch(
    entityType,
    entityId,
    wikiSearchOpen ? debouncedWikiQuery : "",
  );
  const { data: cveDetail } = useCVE(entityType === "cve" ? entityId : undefined);
  // A campaign's scope numbers: /stats returns its entity mix and rule coverage, and the story count comes from the threads on its own articles.
  const { data: campaignStatsData } = useCampaignStats(entityType === "campaign" ? entityId : undefined);
  // The page already merges story threads into the event stream as story rows, so the count comes from there rather than its own request.
  const campaignStoryCount = useMemo(
    () => (events ?? []).filter((e) => e.event_type === "story").length,
    [events],
  );
  const { data: affectedRows } = useCveAffectedRows(entityType === "cve" ? entityId : undefined);
  const { data: ttpMitigations } = useTTPMitigations(entityType === "ttp" ? entityId : undefined);
  const { data: ttpFamily } = useTTPRelatedTechniques(entityType === "ttp" ? entityId : undefined);
  const { data: cweFamily } = useCWEFamily(entityType === "cwe" ? entityId : undefined);
  // The pivot payload has no corpus counts (they need a join), so, as useCVE does for the CVE hero, this fetches the detail record for the key facts.
  const { data: cweDetail } = useCWE(entityType === "cwe" ? entityId : undefined);
  const { data: observableDetail } = useObservable(entityType === "observable" ? entityId : undefined);
  const { data: infrastructure } = useEntityInfrastructure(entityType, entityId);
  const [infraKind, setInfraKind] = useState<string | null>(null);
  const { data: backlinks } = useObservableBacklinks(entityType === "observable" ? entityId : undefined);
  const updateObservable = useUpdateObservable();
  const denyObservable = useDenyObservable();
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");
  const { data: cweVendors } = useCWEVendors(entityType === "cwe" ? entityId : undefined);
  const { data: cveWeaknesses } = useCVEWeaknesses(entityType === "cve" ? entityId : undefined);
  // Same query keys as VictimsStrip / EntityProfilePage, so TanStack Query dedupes the requests.
  const { data: victims } = useActorVictims(entityId, entityType === "threat_actor");
  const { data: victimStats } = useActorVictimStats(entityId, entityType === "threat_actor");
  const { data: affectedForCounts } = useAffectedCveCount(
    entityType === "vendor" || entityType === "product" ? entityType : undefined,
    entityId,
  );
  // Always the 90-day series, whatever window the header's pulse line shows: the verdict compares the last three weeks with the weeks before.
  const { data: series90, isPlaceholderData: series90Stale } = useEntityMentionsTimeseries(entityType, entityId, "90d");
  // The hook keeps the previous series while the next loads, which right after navigating is the previous profile's series, so the verdict waits for this entity's own data rather than stating a wrong fact.
  const verdict = useMemo(
    () => (series90Stale ? null : activityVerdict(series90?.points)),
    [series90, series90Stale],
  );
  const { data: countryProfile } = useCountryProfile(entityType === "country" ? entityId : undefined);
  const { data: weaknessProfile } = useEntityWeaknessProfile(
    entityType === "vendor" || entityType === "product" ? entityType : undefined,
    entityId,
  );
  // Section digests read the same queries their bodies run (same keys, one request each): context sources, open stories, essential reading, AI results and notes.
  const { data: contextData } = useEntityContext(entityType, entityId);
  const { data: openThreads } = useEntityStoryThreads(entityType, entityId, { limit: 2, status: "open" });
  const { data: topEntries } = useEntityTopEntries(entityType, entityId, 30);
  const { data: aiResults } = useAIResults(isVisitor ? undefined : entityType, entityId);
  const { data: notes } = useEntityNotes(entityType, isVisitor ? undefined : entityId);
  const nvd =
    entityType === "cve" ? extractNvd(cveDetail?.nvd_data) : { vector: null, cwe: null, references: [], published: null };
  // CVE reference set for the Sources card: the structured references_ column when present, the NVD blob as fallback.
  const cveRefLinks: RefLink[] =
    entityType === "cve"
      ? Array.isArray(cveDetail?.references_) && cveDetail.references_.length > 0
        ? cveDetail.references_
            .map((r) =>
              typeof r === "string"
                ? { url: r, tags: [] }
                : { url: (r as { url?: string }).url ?? "", tags: (r as { tags?: string[] }).tags ?? [] },
            )
            .filter((r) => r.url)
        : nvd.references
      : [];

  // The chips' "draft with AI" action uses the same endpoint as the assessment refresh.
  const draftAI = useGenerateEntitySummary();
  const draftAssessment = () => {
    draftAI.mutate(
      { entityType, entityId },
      {
        onSuccess: () => toast.success("Assessment drafted from linked reporting"),
        onError: () => toast.error("Could not draft the assessment"),
      },
    );
  };

  const renderPanel = (key: OverviewPanelKey): React.ReactNode => {
    switch (key) {
      case "cve_affected": {
        const products = dedupeProducts(entity.affected_products);
        // Authoritative cve_affected rows grouped by CPE vendor; resolved vendors/products link to their entity profiles.
        const vendorGroups = new Map<string, { vendorId: string | null; vendorName: string | null; rows: CVEAffectedEntityRow[] }>();
        for (const row of affectedRows ?? []) {
          const group = vendorGroups.get(row.cpe_vendor) ?? { vendorId: row.vendor_id, vendorName: row.vendor_name, rows: [] };
          group.vendorId = group.vendorId ?? row.vendor_id;
          group.vendorName = group.vendorName ?? row.vendor_name;
          group.rows.push(row);
          vendorGroups.set(row.cpe_vendor, group);
        }
        if (vendorGroups.size === 0 && products.length === 0) return null;
        return (
          <Panel key={key} title={vendorGroups.size > 0 ? "Affected (from NVD CPE)" : "Affected"}>
            {vendorGroups.size > 0 ? (
              <div className={styles.affGrid}>
              {[...vendorGroups.entries()].map(([cpeVendor, group]) => {
                const resolvedCount = group.rows.filter((r) => r.product_id).length;
                return (
                  <div key={cpeVendor} className={styles.affGroup}>
                    <div className={styles.affGroupHead}>
                      {group.vendorId ? (
                        <EntityLink className={styles.affVendorLink} type={"vendor"} id={group.vendorId}>
                          {group.vendorName}
                        </EntityLink>
                      ) : (
                        <span className={styles.affUnres}>{cpeVendor}</span>
                      )}
                      <span className={styles.metaLabel}>
                        {group.rows.length} product{group.rows.length === 1 ? "" : "s"}
                        {resolvedCount > 0 && ` · ${resolvedCount} resolved`}
                      </span>
                    </div>
                    {group.rows.map((row) => {
                      const version = formatVersionRange(row.version_start, row.version_end);
                      return (
                        <div key={row.cpe_product} className={styles.affRow}>
                          {row.product_id ? (
                            <EntityLink className={styles.affProdLink} type={"product"} id={row.product_id}>
                              {row.product_name}
                            </EntityLink>
                          ) : (
                            <span className={styles.affUnres}>{row.cpe_product}</span>
                          )}
                          {version && <span className={styles.affVer}>{version}</span>}
                        </div>
                      );
                    })}
                  </div>
                );
              })}
              </div>
            ) : products.length > 0 ? (
              <div className={styles.aliases}>
                {products.map((p) => <span key={p} className={styles.alias}>{p}</span>)}
              </div>
            ) : null}
          </Panel>
        );
      }
      case "ttp_mitre":
        if (!entity.platforms?.length && !entity.data_sources?.length && !entity.mitre_url && !entity.detection) return null;
        return (
          <Panel key={key} title="MITRE ATT&CK">
            {entity.mitre_url && (
              <a className={styles.mitreLink} href={entity.mitre_url} target="_blank" rel="noopener noreferrer">View on MITRE <IconExternalLink size={12} stroke={2} aria-hidden /></a>
            )}
            {entity.platforms?.length ? (
              <div className={styles.tagRow}><span className={styles.metaLabel}>Platforms</span>{entity.platforms.map((p) => <span key={p} className={styles.platformTag}>{p}</span>)}</div>
            ) : null}
            {entity.data_sources?.length ? (
              <div className={styles.tagRow}><span className={styles.metaLabel}>Data sources</span>{entity.data_sources.map((d) => <span key={d} className={styles.dataSourceTag}>{d}</span>)}</div>
            ) : null}
            {entity.detection && <div className={styles.description}>{entity.detection}</div>}
          </Panel>
        );
      case "ttp_family": {
        if (!ttpFamily || (!ttpFamily.parent && !ttpFamily.subtechniques.length && !ttpFamily.replacement)) return null;
        const techLink = (t: TTPFamilyRef) => (
          <EntityLink key={t.id} className={styles.familyLink} type={"ttp"} id={t.id}>
            <span className={styles.mono}>{t.technique_id}</span> {t.technique_name}
          </EntityLink>
        );
        return (
          <Panel key={key} title="Technique Family">
            {ttpFamily.replacement && (
              <div className={styles.tagRow}><span className={styles.metaLabel}>Replaced by</span>{techLink(ttpFamily.replacement)}</div>
            )}
            {ttpFamily.parent && (
              <div className={styles.tagRow}><span className={styles.metaLabel}>Parent</span>{techLink(ttpFamily.parent)}</div>
            )}
            {ttpFamily.subtechniques.length > 0 && (
              <div className={styles.tagRow}>
                <span className={styles.metaLabel}>Sub-techniques ({ttpFamily.subtechniques.length})</span>
                {ttpFamily.subtechniques.map(techLink)}
              </div>
            )}
          </Panel>
        );
      }
      case "ttp_mitigations":
        if (!ttpMitigations?.length) return null;
        return (
          <Panel key={key} title={`Mitigations (${ttpMitigations.length})`}>
            <div className={styles.mitiGrid}>
              {ttpMitigations.map((m) => (
                <div key={m.id} className={styles.mitiItem}>
                  <div className={styles.mitiHeader}>
                    {m.mitre_id && <span className={styles.mitiId}>{m.mitre_id}</span>}
                    <span className={styles.mitiName}>{m.name}</span>
                    {m.mitre_url && <a className={styles.mitreLink} href={m.mitre_url} target="_blank" rel="noopener noreferrer">ATT&CK</a>}
                  </div>
                  {m.description && <div className={styles.mitiDesc}>{m.description.length > 200 ? `${m.description.slice(0, 200)}…` : m.description}</div>}
                </div>
              ))}
            </div>
          </Panel>
        );
      case "cwe_family": {
        if (!cweFamily) return null;
        const { lineage, children, siblings, replacement } = cweFamily;
        if (!lineage.length && !children.length && !siblings.length && !replacement) return null;
        const cweLink = (r: CWEFamilyRef) =>
          r.id ? (
            <EntityLink key={r.cwe_id} className={styles.familyLink} type={"cwe"} id={r.id}>
              <span className={styles.mono}>{r.cwe_id}</span> {r.name}
            </EntityLink>
          ) : (
            <span key={r.cwe_id} className={styles.mono}>
              {r.cwe_id}
            </span>
          );
        return (
          <Panel key={key} title="Weakness Family">
            {replacement && (
              <div className={styles.tagRow}>
                <span className={styles.metaLabel}>Replaced by</span>
                {cweLink(replacement)}
              </div>
            )}
            {lineage.length > 0 && (
              <div className={styles.tagRow}>
                {/* Root first, so the row reads pillar → … → parent. The counts are rolled up, because a Pillar's own direct links are near zero. */}
                <span className={styles.metaLabel}>Lineage</span>
                {lineage.map(cweLink)}
              </div>
            )}
            {children.length > 0 && (
              <div className={styles.tagRow}>
                <span className={styles.metaLabel}>Children ({children.length})</span>
                {children.slice(0, 8).map(cweLink)}
              </div>
            )}
            {siblings.length > 0 && (
              <div className={styles.tagRow}>
                <span className={styles.metaLabel}>Siblings ({siblings.length})</span>
                {siblings.slice(0, 8).map(cweLink)}
              </div>
            )}
          </Panel>
        );
      }
      case "infrastructure": {
        const infra = infrastructure;
        if (!infra) return null;
        const claimed = infra.claimed;
        const reported = infra.reported_alongside;
        if (claimed.length === 0 && reported.length === 0) {
          const staged = infra.counts?.staged_candidate_articles ?? 0;
          return (
            <Panel key={key} title="Infrastructure">
              <div className={styles.metaLabel} style={{ textTransform: "none", letterSpacing: 0 }}>
                No infrastructure captured yet. IPs, domains and hashes found in{" "}
                {entityType === "campaign" ? "this campaign's articles" : "articles about it"} appear here: ones
                attributed to it first, then ones reported alongside it.
                {staged > 0 && (
                  <>
                    {" "}
                    {staged === 1 ? "One article has" : `${staged} articles have`} indicators the adjudicator has not
                    judged yet.
                  </>
                )}
              </div>
            </Panel>
          );
        }
        const allValues = [...claimed, ...reported];
        const copyAll = async () => {
          try {
            await navigator.clipboard.writeText(allValues.map((r) => defangObservable(r.kind, r.value)).join("\n"));
            toast.success(`Copied ${allValues.length} defanged values`);
          } catch {
            toast.error("Clipboard unavailable");
          }
        };
        const exportCsv = async () => {
          try {
            const { data } = await api.get(infrastructureCsvUrl(entityType, entityId), { responseType: "blob" });
            const url = URL.createObjectURL(data as Blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `${entityType}-infrastructure.csv`;
            a.click();
            URL.revokeObjectURL(url);
          } catch {
            toast.error("Could not export the CSV");
          }
        };
        const byKind = infra.counts?.by_kind ?? {};
        const kindKeys = Object.keys(byKind).sort((a, b) => byKind[b] - byKind[a]);
        const visibleClaimed = infraKind ? claimed.filter((r) => r.kind === infraKind) : claimed;
        const visibleReported = infraKind ? reported.filter((r) => r.kind === infraKind) : reported;
        const exportStix = () => {
          const items = [...visibleClaimed, ...visibleReported].filter((r) => STIX_PATTERNS[r.kind]);
          const blob = new Blob([stixBundle(items)], { type: "application/json" });
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = `${entityType}-infrastructure.stix.json`;
          a.click();
          URL.revokeObjectURL(a.href);
        };
        const trust = (c: ClaimedObservable) =>
          c.relationship_confidence === "confirmed" ? "corroborated" : c.relationship_confidence === "probable" ? "reported" : "signal";
        const renderRow = (r: ClaimedObservable | ReportedObservable, meta: string) => (
          <div key={r.id} className={styles.affRow}>
            <EntityLink className={styles.affProdLink} type={"observable"} id={r.id} style={{ fontFamily: "var(--font-mono)", fontSize: "var(--fs-base)" }}>
              {defangObservable(r.kind, r.value)}
            </EntityLink>
            <span className={styles.metaLabel}>
              {[r.kind.replace(/_/g, " "), r.role?.replace(/_/g, " "), meta, r.infra_tag ? `${r.infra_tag} · dual-use` : null]
                .filter(Boolean)
                .join(" · ")}
            </span>
          </div>
        );
        return (
          <Panel key={key} title={`Infrastructure · ${allValues.length}`}>
            {kindKeys.length > 1 && (
              <div style={{ display: "flex", gap: 4, flexWrap: "wrap", marginBottom: 8 }}>
                {kindKeys.map((k) => (
                  <Chip
                    key={k}
                    tone={infraKind === k ? "toned" : "default"}
                    tint={infraKind === k ? "var(--entity-observable)" : undefined}
                    aria-pressed={infraKind === k}
                    onClick={() => setInfraKind(infraKind === k ? null : k)}
                  >
                    {k.replace(/_/g, " ")} · {byKind[k]}
                  </Chip>
                ))}
              </div>
            )}
            {claimed.length > 0 && (
              <div className={styles.affGroup}>
                <div className={styles.affGroupHead}>
                  <span>Claimed</span>
                  <span className={styles.metaLabel}>attribution claims backed by evidence</span>
                </div>
                {visibleClaimed.map((c) => renderRow(c, `${c.relationship_type.replace(/_/g, " ")} · ${trust(c)}${c.evidence_count > 1 ? ` ×${c.evidence_count}` : ""}`))}
              </div>
            )}
            {reported.length > 0 && (
              <div className={styles.affGroup}>
                <div className={styles.affGroupHead}>
                  <span>Reported alongside</span>
                  <span className={styles.metaLabel}>same articles, not yet an attribution claim</span>
                </div>
                {visibleReported.map((r) => renderRow(r, `${r.article_count} article${r.article_count === 1 ? "" : "s"}`))}
              </div>
            )}
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 10 }}>
              <button className={styles.railBtn} onClick={copyAll}>Copy all defanged</button>
              <button className={styles.railBtn} onClick={exportCsv}>Export CSV</button>
              <button className={styles.railBtn} onClick={exportStix} title="STIX 2.1 bundle of the patternable values">Export STIX</button>
              <Link
                className={styles.railBtn}
                to={`/workbench/explore?section=observables&linked_entity=${entityType}:${entityId}`}
                title="Open the observables browser filtered to this entity's infrastructure"
              >
                Open in observables browser
              </Link>
            </div>
          </Panel>
        );
      }
      case "observable_backlinks": {
        const b = backlinks;
        if (!b || (b.claimed_by.length === 0 && b.reported_with.length === 0)) return null;
        const row = (x: { entity_type: string; entity_id: string; name: string | null }, meta: string) => (
          <div key={`${x.entity_type}-${x.entity_id}`} className={styles.affRow}>
            <EntityLink className={styles.affProdLink} type={x.entity_type} id={x.entity_id}>
              {x.name ?? x.entity_id}
            </EntityLink>
            <span className={styles.metaLabel}>{meta}</span>
          </div>
        );
        return (
          <Panel key={key} title="Attribution">
            {b.claimed_by.length > 0 && (
              <div className={styles.affGroup}>
                <div className={styles.affGroupHead}>
                  <span>Claimed by</span>
                  <span className={styles.metaLabel}>claims backed by evidence</span>
                </div>
                {b.claimed_by.map((c) =>
                  row(c, `${c.entity_type.replace(/_/g, " ")} · ${(c.relationship_type ?? "").replace(/_/g, " ")} · ${c.relationship_confidence}`),
                )}
              </div>
            )}
            {b.reported_with.length > 0 && (
              <div className={styles.affGroup}>
                <div className={styles.affGroupHead}>
                  <span>Reported with</span>
                  <span className={styles.metaLabel}>named in the same articles</span>
                </div>
                <div className={styles.affGrid}>
                  {b.reported_with.map((r) =>
                    row(r, `${r.entity_type.replace(/_/g, " ")} · ${r.article_count} article${r.article_count === 1 ? "" : "s"}`),
                  )}
                </div>
              </div>
            )}
          </Panel>
        );
      }
      case "observable_provenance": {
        const o = observableDetail;
        if (!o) return null;
        const pct = (v: number) => `${Math.round(v * 100)}%`;
        return (
          <Panel key={key} title="Provenance & confidence">
            {o.created_via && <Row k="Captured by" v={capturedByLabel(o.created_via)} />}
            {o.infra_tag && (
              <Row
                k="Infrastructure"
                v={`${o.infra_tag.replace(/_/g, " ")}: dual-use, excluded from publishing`}
              />
            )}
            {o.role && <Row k="Role" v={o.role} />}
            {o.asn != null && <Row k="Network" v={networkLabel(o)} />}
            {o.registered_at && <Row k="Registered" v={registeredLabel(o.registered_at)} />}
            {o.popularity_rank != null && (
              <Row
                k="Popularity"
                v={`Tranco #${o.popularity_rank.toLocaleString()}${o.popularity_rank <= 10_000 ? " (a top-10k site, often a false positive)" : ""}`}
              />
            )}
            {o.evidence && (
              <Row k="Evidence" v={<span className={styles.metaLabel} style={{ fontStyle: "italic", textTransform: "none", letterSpacing: 0 }}>“{o.evidence}”</span>} />
            )}
            <Row k="Base confidence" v={pct(o.base_confidence)} />
            <Row
              k="Current"
              v={`${pct(o.current_confidence)}${o.status !== "active" ? ` · ${o.status}` : ""}${o.confidence_pinned ? " · pinned" : ""}`}
            />
            <Row
              k="Decay"
              v={
                o.decay_half_life_days
                  ? `${o.decay_half_life_days}d half-life. A new sighting resets decay.`
                  : "never (this kind does not decay)"
              }
            />
            {o.expires_at && !o.confidence_pinned && (
              <Row k="Expires" v={`~${new Date(o.expires_at).toLocaleDateString()} unless re-sighted`} />
            )}
            <Row
              k="Sources"
              v={
                o.report_count || o.feed_source_count
                  ? `${observableSourcesLabel(o)} (${o.sighting_count} raw sightings)`
                  : `${o.sighting_count} raw sightings`
              }
            />
            {!o.report_count && o.feed_source_count > 0 && (
              <Row
                k="Reporting"
                v="None. This value is listed on an indicator feed, but no article has reported it yet, so there is nothing to attribute."
              />
            )}
            {["ipv4", "ipv6", "domain", "url", "email"].includes(o.kind) && (
              <Row k="Defanged" v={<code style={{ fontSize: "var(--fs-sm)" }}>{defangObservable(o.kind, o.value)}</code>} />
            )}
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 10 }}>
              <button className={styles.railBtn} onClick={() => navigator.clipboard.writeText(o.value)}>
                Copy value
              </button>
              <button className={styles.railBtn} onClick={() => navigator.clipboard.writeText(defangObservable(o.kind, o.value))}>
                Copy defanged
              </button>
              <button
                className={styles.railBtn}
                onClick={async () => {
                  try {
                    const resp = await api.get(`/observables/${o.id}/sightings.csv`, { responseType: "blob" });
                    const url = URL.createObjectURL(resp.data as Blob);
                    const a = document.createElement("a");
                    a.href = url;
                    a.download = `sightings-${o.value.slice(0, 40).replace(/[^\w.-]/g, "_")}.csv`;
                    document.body.appendChild(a);
                    a.click();
                    a.remove();
                    setTimeout(() => URL.revokeObjectURL(url), 1000);
                  } catch {
                    toast.error("Could not export sightings");
                  }
                }}
              >
                Export sightings CSV
              </button>
              <button
                className={styles.railBtn}
                disabled={updateObservable.isPending}
                onClick={() => updateObservable.mutate({ observableId: o.id, confidence_pinned: !o.confidence_pinned })}
                title="Pinned confidence never decays"
              >
                {o.confidence_pinned ? "Unpin confidence" : "Pin confidence"}
              </button>
              {isAdmin && !o.is_denied && (
                <button
                  className={styles.railBtn}
                  disabled={denyObservable.isPending}
                  onClick={async () => {
                    if (
                      await confirmDialog({
                        title: "Never capture this value",
                        message: `Never capture or export ${o.value} again?`,
                        confirmLabel: "Never capture",
                        destructive: true,
                      })
                    )
                      denyObservable.mutate(o.id);
                  }}
                  title="Tombstone: never capture or export this value"
                >
                  Never capture
                </button>
              )}
            </div>
            {o.kind === "script" && o.content && (
              <pre style={{ marginTop: 8, maxHeight: 180, overflow: "auto", fontSize: "var(--fs-sm)", fontFamily: "var(--font-mono)" }}>
                {o.content.slice(0, 2000)}
              </pre>
            )}
          </Panel>
        );
      }
      case "cwe_catalog": {
        const consequences = (entity.consequences ?? []).filter((c) => c.scope || c.impacts?.length);
        if (!entity.cwe_url && !consequences.length && !entity.alternate_terms?.length) return null;
        return (
          <Panel key={key} title="MITRE CWE">
            {entity.cwe_url && (
              <a className={styles.mitreLink} href={entity.cwe_url} target="_blank" rel="noopener noreferrer">
                View on cwe.mitre.org <IconExternalLink size={12} stroke={2} aria-hidden />
              </a>
            )}
            {entity.status && <Row k="Status" v={entity.status} />}
            {entity.mapping_usage && (
              <Row
                k="Mapping"
                v={
                  <span title="MITRE guidance on whether a CVE should be tagged with this id">
                    {entity.mapping_usage}
                  </span>
                }
              />
            )}
            {entity.alternate_terms && entity.alternate_terms.length > 0 && (
              <div className={styles.tagRow}>
                <span className={styles.metaLabel}>Also called</span>
                {entity.alternate_terms.map((t) => (
                  <span key={t} className={styles.platformTag}>
                    {t}
                  </span>
                ))}
              </div>
            )}
            {consequences.length > 0 && (
              <div className={styles.tagRow}>
                <span className={styles.metaLabel}>Consequences</span>
                {consequences.map((c, i) => (
                  <span key={`${c.scope}-${i}`} className={styles.dataSourceTag} title={c.impacts?.join(" · ")}>
                    {c.scope}
                  </span>
                ))}
              </div>
            )}
            {entity.capec_ids && entity.capec_ids.length > 0 && (
              <div className={styles.tagRow}>
                <span className={styles.metaLabel}>CAPEC</span>
                {(entity.capec_patterns?.length
                  ? entity.capec_patterns
                  : entity.capec_ids.map((c) => ({ capec_id: c, name: null }))
                )
                  .slice(0, 6)
                  .map((c) => (
                    <span key={c.capec_id} className={styles.platformTag}>
                      {c.name ? `${c.capec_id} ${c.name}` : c.capec_id}
                    </span>
                  ))}
              </div>
            )}
          </Panel>
        );
      }
      case "cwe_mitigations": {
        // Same markup as ttp_mitigations: the catalog's phase takes the place of the M-ID there, and the strategy takes the place of the name.
        const mitigations = entity.mitigations ?? [];
        if (!mitigations.length) return null;
        return (
          <Panel key={key} title={`Mitigations (${mitigations.length})`}>
            <div className={styles.mitiGrid}>
              {mitigations.slice(0, 5).map((m, i) => (
                <div key={`${m.phase}-${i}`} className={styles.mitiItem}>
                  <div className={styles.mitiHeader}>
                    {m.phase && <span className={styles.mitiId}>{m.phase}</span>}
                    {m.strategy && <span className={styles.mitiName}>{m.strategy}</span>}
                  </div>
                  {m.description && (
                    <div className={styles.mitiDesc}>
                      {m.description.length > 200 ? `${m.description.slice(0, 200)}…` : m.description}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </Panel>
        );
      }
      case "cwe_affected_vendors": {
        if (!cweVendors?.length) return null;
        return (
          <Panel key={key} title="Most-affected vendors (from NVD CPE)">
            {cweVendors.map((v) => (
              <div key={v.vendor_id} className={styles.affRow}>
                <EntityLink className={styles.affProdLink} type={"vendor"} id={v.vendor_id}>
                  {v.name}
                </EntityLink>
                <span className={styles.affVer}>
                  {v.cve_count} CVE{v.cve_count === 1 ? "" : "s"}
                  {v.kev_count > 0 ? ` · ${v.kev_count} KEV` : ""}
                </span>
              </div>
            ))}
          </Panel>
        );
      }
      case "cwe_vendors": {
        if (!weaknessProfile?.length) return null;
        return (
          <Panel key={key} title="Weakness profile (from NVD)">
            {weaknessProfile.map((w) => (
              <div key={w.cwe_id} className={styles.affRow}>
                <span className={styles.mono}>{w.cwe_id}</span>
                <span className={styles.affProdLink}>{w.name}</span>
                <span className={styles.affVer}>
                  {w.cve_count} CVE{w.cve_count === 1 ? "" : "s"} · {Math.round(w.share * 100)}%
                </span>
              </div>
            ))}
          </Panel>
        );
      }
      default:
        return null;
    }
  };

  /** The type's signal panels that belong to one section, rendered. */
  const panelsFor = (section: OverviewSectionKey): ReactNode[] =>
    (OVERVIEW_SECTION_PANELS[section] ?? [])
      .filter((p) => config.overviewPanels.includes(p))
      .map(renderPanel)
      .filter(Boolean);

  // scoped=true: the profile's Latest Developments list only shows events about this entity, not first mentions of entities that co-occur with it.
  const { data: whatsNew } = useEntityWhatsNew(entityType, entityId, true, true);
  const { data: campaigns } = useEntityCampaigns(entityType, entityId);

  // ── Section digests ────────────────────────────────────────────────────
  // Each summarizes its section in one line, from data the section's own components already fetch.
  const latestVictim = victims?.items[0];
  const victimWhere = latestVictim
    ? [latestVictim.country_code, latestVictim.sector_label ?? latestVictim.sector].filter(Boolean).join(", ")
    : "";
  const victimsDigest = victimStats && victims && victims.items.length > 0
    ? digestOf(
        `leak site · ${victimStats.last_30d} in the last 30 days`,
        latestVictim &&
          `last ${latestVictim.name} (${victimWhere})${latestVictim.last_seen_at ? ` on ${formatDate(latestVictim.last_seen_at)}` : ""}`,
      )
    : null;

  const catalogDigest =
    entityType === "ttp"
      ? digestOf(
          entity.platforms?.length ? plural(entity.platforms.length, "platform") : null,
          entity.data_sources?.length ? plural(entity.data_sources.length, "data source") : null,
          ttpMitigations?.length ? plural(ttpMitigations.length, "mitigation") : null,
          ttpFamily?.parent ? `under ${ttpFamily.parent.technique_id}` : null,
          ttpFamily?.subtechniques.length ? plural(ttpFamily.subtechniques.length, "sub-technique") : null,
        )
      : entityType === "cwe"
        ? digestOf(
            cweFamily?.lineage.length ? `under ${cweFamily.lineage[cweFamily.lineage.length - 1]?.cwe_id}` : null,
            cweFamily?.children.length ? plural(cweFamily.children.length, "child", "children") : null,
            entity.mitigations?.length ? plural(entity.mitigations.length, "mitigation") : null,
            cweVendors?.length ? `${cweVendors.length} most-affected vendors` : null,
            entity.mapping_usage ? `mapping ${entity.mapping_usage}` : null,
          )
        : null;

  const pocCount = cveDetail?.github_poc_count ?? entity.github_poc_count ?? 0;
  const metasploit = cveDetail?.metasploit_module ?? entity.metasploit_module;
  const exploitDigest = digestOf(
    pocCount > 0 ? `${pocCount} public PoC${pocCount === 1 ? "" : "s"}` : null,
    metasploit ? `Metasploit ${metasploit}` : "no Metasploit module yet",
  );

  const affectedVendors = [...new Set((affectedRows ?? []).map((r) => r.vendor_name ?? r.cpe_vendor))];
  // Key facts: the products a CVE hits and how it is reached, in words.
  const affectedProducts = [
    ...new Map(
      (affectedRows ?? []).map((r) => {
        const name = r.product_name ?? r.cpe_product.replace(/_/g, " ");
        const range = formatVersionRange(r.version_start, r.version_end);
        return [name.toLowerCase(), range ? `${name} ${range}` : name] as const;
      }),
    ).values(),
  ];
  const attackPath = entityType === "cve" ? attackPathOf(nvd.vector) : null;
  const affectedSummary = affectedProducts.length
    ? digestOf(
        affectedProducts.slice(0, 3).join(", ") + (affectedProducts.length > 3 ? ` +${affectedProducts.length - 3}` : ""),
        attackPath,
      )
    : null;

  const affectedDigest = affectedRows?.length
    ? digestOf(
        affectedVendors.slice(0, 2).join(", ") + (affectedVendors.length > 2 ? ` +${affectedVendors.length - 2}` : ""),
        plural(affectedRows.length, "product"),
        `${affectedRows.filter((r) => r.product_id).length} resolved`,
      )
    : dedupeProducts(entity.affected_products).slice(0, 3).join(" · ") || null;

  const weaknessDigest = weaknessProfile?.length
    ? weaknessProfile
        .slice(0, 3)
        .map((w) => `${w.cwe_id} ${Math.round(w.share * 100)}%`)
        .join(" · ") + (weaknessProfile.length > 3 ? ` · +${weaknessProfile.length - 3}` : "")
    : null;

  const infraByKind = infrastructure?.counts?.by_kind ?? {};
  const infraTotal = (infrastructure?.claimed.length ?? 0) + (infrastructure?.reported_alongside.length ?? 0);
  const infraStaged = infrastructure?.counts?.staged_candidate_articles ?? 0;
  const infraDigest = infraTotal > 0
    ? Object.entries(infraByKind)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4)
        .map(([k, n]) => `${k.replace(/_/g, " ")} ${n}`)
        .join(" · ")
    : digestOf("None captured yet", infraStaged > 0 ? `${plural(infraStaged, "article")} with indicators not yet judged` : null);

  const attributionTypes = new Map<string, number>();
  for (const r of backlinks?.reported_with ?? []) attributionTypes.set(r.entity_type, (attributionTypes.get(r.entity_type) ?? 0) + 1);
  const attributionDigest = backlinks && (backlinks.claimed_by.length > 0 || backlinks.reported_with.length > 0)
    ? digestOf(
        backlinks.claimed_by.length > 0 ? `claimed by ${plural(backlinks.claimed_by.length, "entity", "entities")}` : null,
        backlinks.reported_with.length > 0
          ? `reported with ${[...attributionTypes.entries()]
              .sort((a, b) => b[1] - a[1])
              .map(([t, n]) => `${n} ${t.replace(/_/g, " ")}`)
              .join(", ")}`
          : null,
      )
    : null;

  const provenanceDigest = observableDetail
    ? digestOf(
        `${Math.round(observableDetail.current_confidence * 100)}% confidence`,
        observableDetail.decay_half_life_days ? `${observableDetail.decay_half_life_days}d half-life` : "never decays",
        observableDetail.created_via ? `via ${capturedByLabel(observableDetail.created_via)}` : null,
        observableSourcesLabel(observableDetail),
      )
    : null;

  const readingDigest = digestOf(
    openThreads?.length
      ? `${openThreads.length} active · ${openThreads[0].title} (${plural(openThreads[0].entry_count, "article")})`
      : null,
    topEntries?.length ? `${topEntries.length} essential read${topEntries.length === 1 ? "" : "s"}` : null,
    entity.wikipedia_content ? "Wikipedia attached" : null,
  ) || "no stories or ranked reading yet";

  // Enrichment runs are bookkeeping, not news: the digest shows the latest article or story, not "Enriched via nvd (success)".
  const latestActivity = [
    ...events.filter((e) => e.event_type !== "enrichment").map((e) => ({ title: e.title, date: e.date })),
    ...entries.map((e) => ({ title: e.title, date: e.published_at })),
  ]
    .filter((x) => x.date)
    .sort((a, b) => (b.date ?? "").localeCompare(a.date ?? ""))[0];
  const activityDigest = digestOf(
    latestActivity ? `Latest: ${formatDate(latestActivity.date!)} ${latestActivity.title}` : null,
    plural(entries.length, "article"),
    plural(events.length, "event"),
  );

  const workspaceDigest = digestOf(
    `AI analysis: ${aiResults?.length ? `${aiResults.length} on record` : "none on record"}`,
    `Notes: ${notes?.length ? notes.length : "none yet"}`,
  );

  // The Wikipedia search, rendered beside whichever button opened it.
  const wikiSearchPop = (
    <div className={styles.wikiSearchPop}>
      <input
        className={styles.wikiSearchInput}
        value={wikiQuery}
        onChange={(e) => setWikiQuery(e.target.value)}
        placeholder="Search Wikipedia…"
        autoFocus
      />
      {wikiSearching && <div className={styles.wikiSearchStatus}>Searching…</div>}
      {!wikiSearching && wikiResults && wikiResults.length === 0 && (
        <div className={styles.wikiSearchStatus}>No articles found</div>
      )}
      {wikiResults && wikiResults.length > 0 && (
        <div className={styles.wikiSearchResults}>
          {wikiResults.map((r) => (
            <button
              key={r.title}
              className={styles.wikiSearchResult}
              disabled={fetchWikipedia.isPending}
              onClick={() => {
                fetchWikipedia.mutate(
                  { entityType, entityId, title: r.title },
                  {
                    onSuccess: () => {
                      setWikiSearchAt(null);
                      setWikiOpen(true);
                      // The lede renders in Stories & reading: open that section so the user sees the attached article.
                      openAnd("reading", readingRef);
                    },
                  },
                );
              }}
            >
              <span className={styles.wikiSearchResultTitle}>{r.title}</span>
              {r.snippet && <span className={styles.wikiSearchResultSnippet}>{r.snippet}</span>}
            </button>
          ))}
        </div>
      )}
      {fetchWikipedia.isPending && <div className={styles.wikiSearchStatus}>Applying…</div>}
      <button
        className={styles.wikiSearchNone}
        disabled={clearWikipedia.isPending || fetchWikipedia.isPending}
        onClick={() => {
          clearWikipedia.mutate(
            { entityType, entityId },
            { onSuccess: () => { setWikiSearchAt(null); setWikiOpen(false); } },
          );
        }}
      >
        {clearWikipedia.isPending ? "Clearing…" : "None: no Wikipedia article"}
      </button>
    </div>
  );

  // ── Section bodies ─────────────────────────────────────────────────────
  type SectionSpec = { digest: string | null; count?: ReactNode; body: ReactNode; hidden?: boolean; actions?: ReactNode };
  const sectionSpec = (key: OverviewSectionKey): SectionSpec => {
    switch (key) {
      case "hunts": {
        // Shown on every profile that can draft hunts, whether or not any are drafted: the row is where hunts are offered as well as where they are listed.
        const pack = huntState?.pack ?? null;
        const dialect = queryLanguageShort(huntState?.language);
        const digest = hunts.drafting
          ? `drafting in ${dialect}…`
          : pack
            ? [dialect, "all reporting", runsPhrase(pack), pack.generated_at ? `drafted ${shortDate(pack.generated_at)}` : null]
                .filter(Boolean)
                .join(" · ")
            : huntState?.status === "failed"
              ? "the last draft failed"
              : "none yet";
        return {
          digest,
          count: pack?.hypotheses.length,
          hidden: !huntState,
          actions: pack ? <HuntDraftLinks drafting={hunts.drafting} onRun={hunts.run} /> : undefined,
          body: (
            <div ref={huntsRef}>
              <HuntRowBody
                draftState={hunts}
                entityType={entityType}
                entityKey={entityId}
                label={entityDisplayName(entity, entityId)}
              />
            </div>
          ),
        };
      }
      case "victims":
        return { digest: victimsDigest, count: victims?.total, body: <VictimsStrip entityId={entityId} />, hidden: !victimsDigest };
      case "catalog": {
        const panels = panelsFor(key);
        return { digest: catalogDigest, body: panels, hidden: panels.length === 0 };
      }
      case "context": {
        const digest = contextDigest(contextData);
        return {
          digest,
          // Counts the sources that answered, not every source that applies.
          count: contextSourcesWithData(contextData).length ? plural(contextSourcesWithData(contextData).length, "source") : undefined,
          hidden: digest === null,
          body: (
            <>
              <ContextPanel entityType={entityType} entityId={entityId} />
              <SourcesCard
                entity={entity}
                config={config}
                cveReferences={entityType === "cve" ? cveRefLinks : undefined}
                // Gated on the config's own declaration rather than "has no wiki content yet": a campaign is an internal object with nothing to look up, and offering the search returned an error on click.
                onFindWikipedia={
                  entity.wikipedia_content || !config.actions.includes("fetch_wikipedia")
                    ? undefined
                    : () => toggleWikiSearch("sources")
                }
              />
              {wikiSearchAt === "sources" && wikiSearchPop}
            </>
          ),
        };
      }
      case "exploit":
        return {
          digest: exploitDigest,
          count: pocCount > 0 ? pocCount : undefined,
          body: <ExploitPocCard entity={entity} cveDetail={cveDetail} />,
          hidden: pocCount === 0 && !metasploit && !(cveDetail?.github_poc_urls ?? entity.github_poc_urls ?? []).length,
        };
      case "affected": {
        const panels = panelsFor(key);
        return { digest: affectedDigest, body: panels, hidden: panels.length === 0 };
      }
      case "weakness_profile": {
        const panels = panelsFor(key);
        return { digest: weaknessDigest, body: panels, hidden: panels.length === 0 };
      }
      case "infrastructure": {
        const panels = panelsFor(key);
        return { digest: infraDigest, count: infraTotal || undefined, body: panels, hidden: panels.length === 0 };
      }
      case "attribution": {
        const panels = panelsFor(key);
        return {
          digest: attributionDigest,
          count: backlinks ? backlinks.claimed_by.length + backlinks.reported_with.length || undefined : undefined,
          body: panels,
          hidden: panels.length === 0,
        };
      }
      case "provenance": {
        const panels = panelsFor(key);
        return { digest: provenanceDigest, body: panels, hidden: panels.length === 0 };
      }
      case "reading":
        return {
          digest: readingDigest,
          body: (
            <div className={styles.readingGrid} ref={readingRef}>
              <div className={styles.readingStories}>
                <ActiveStoryCard entityType={entityType} entityId={entityId} />
              </div>
              <div>
                <EssentialReading entityType={entityType} entityId={entityId} onOpenArticle={onOpenArticle} />
                {/* Wikipedia renders only when an article is attached, collapsed to its lede; the attach flow starts from the Sources card. */}
                {entity.wikipedia_content && (
                  <div className={styles.wikiSection}>
                    <div className={styles.wikiHeader}>
                      <span className={styles.wikiTitleLabel}>Wikipedia</span>
                      {entity.wikipedia_url && (
                        <a className={styles.wikiLink} href={entity.wikipedia_url} target="_blank" rel="noopener noreferrer">
                          View article <IconExternalLink size={12} stroke={2} aria-hidden />
                        </a>
                      )}
                      {!isVisitor && (
                        <button
                          className={styles.wikiSearchBtn}
                          onClick={() => toggleWikiSearch("article")}
                        >
                          Change article
                        </button>
                      )}
                    </div>
                    {wikiSearchAt === "article" && wikiSearchPop}
                    {wikiOpen ? (
                      <div className={styles.wikiContent}>
                        <Markdown remarkPlugins={[remarkGfm]}>{entity.wikipedia_content}</Markdown>
                        <button className={styles.wikiLedeMore} onClick={() => setWikiOpen(false)}>
                          show less <span className="caret-glyph"><IconChevronUp size={14} stroke={1.75} aria-hidden /></span>
                        </button>
                      </div>
                    ) : (
                      <div className={styles.wikiLede}>
                        {wikiLede(entity.wikipedia_content)}{" "}
                        <button className={styles.wikiLedeMore} onClick={() => setWikiOpen(true)}>
                          read more <span className="caret-glyph"><IconChevronDown size={14} stroke={1.75} aria-hidden /></span>
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          ),
        };
      case "activity":
        return {
          digest: activityDigest,
          count: entries.length + events.length || undefined,
          body: (
            <div ref={activityRef}>
              {entityType === "campaign" && (
                <CampaignIntake campaignId={entityId} onOpenArticle={onOpenArticle} />
              )}
              <ActivityFeed
                entityType={entityType}
                entityId={entityId}
                entries={entries}
                events={events}
                since={activitySince}
                onOpenArticle={onOpenArticle}
                onOpenStory={onOpenStory}
              />
            </div>
          ),
        };
      case "workspace":
        return {
          digest: workspaceDigest,
          body: (
            <div className={styles.workspaceGrid}>
              <AIAnalysisModule entityType={entityType} entityId={entityId} />
              {/* Analyst notes; a ?tab=notes link opens this row and scrolls here. */}
              <div ref={notesRef}>
                <EntityNotesSection entityType={entityType} entityId={entityId} />
              </div>
            </div>
          ),
        };
    }
  };

  return (
    <div className={styles.tabPanel}>
      <SinceLastVisitRibbon
        key={entityId}
        entityId={entityId}
        entries={entries}
        events={events}
        kevAddedAt={entityType === "cve" ? (cveDetail?.kev_date_added ?? entity.kev_date_added) : undefined}
        victimDates={entityType === "threat_actor" ? (victims?.items ?? []).map((v) => v.last_seen_at) : undefined}
        onCatchUp={() => openAnd("activity", activityRef)}
      />
      {/* Catalog-keyed types retire entries, and CWE also publishes categories that are never valid mapping targets. A Draft-status category is not "deprecated" but gets the same warning, so the CWE branch checks kind as well. */}
      {((entityType === "ttp" && entity.is_deprecated) ||
        (entityType === "cwe" && (entity.is_deprecated || entity.kind === "category"))) && (
        <div className={styles.deprecationNotice}>
          {entityType === "cwe" ? (
            entity.kind === "category" ? (
              <>
                This is a MITRE <em>category</em>, not a weakness. Categories group weaknesses
                sideways and every one is marked <span className={styles.mono}>Prohibited</span> for
                mapping, so a CVE should not carry this id. The ones that do were tagged when NVD still
                mapped against categories.
              </>
            ) : entity.superseded_by ? (
              <>
                This weakness was retired from the CWE catalog and replaced by{" "}
                {cweFamily?.replacement?.id ? (
                  <EntityLink className={styles.familyLink} type={"cwe"} id={cweFamily.replacement.id}>
                    <span className={styles.mono}>{cweFamily.replacement.cwe_id}</span> {cweFamily.replacement.name}
                  </EntityLink>
                ) : (
                  <span className={styles.mono}>{entity.superseded_by}</span>
                )}
                . CVEs already tagged with the old id keep it. NVD does not update old records.
              </>
            ) : (
              <>This entry is retired from the CWE catalog and no longer maintained.</>
            )
          ) : entity.superseded_by ? (
            <>
              This technique was revoked by MITRE and replaced by{" "}
              {ttpFamily?.replacement ? (
                <EntityLink className={styles.familyLink} type={"ttp"} id={ttpFamily.replacement.id}>
                  <span className={styles.mono}>{ttpFamily.replacement.technique_id}</span> {ttpFamily.replacement.technique_name}
                </EntityLink>
              ) : (
                <span className={styles.mono}>{entity.superseded_by}</span>
              )}
              . New extractions map to the replacement automatically.
            </>
          ) : (
            <>This technique is deprecated in the MITRE ATT&CK catalog and no longer maintained.</>
          )}
        </div>
      )}

      {/* The brief: the assessment, the facts behind it with their sources, what changed, then what to do about it. */}
      <div className={styles.brief}>
        {config.hasDescription && (
          <AssessmentBlock
            entityType={entityType}
            entityId={entityId}
            entity={entity}
            editable={entityType !== "mitigation" && !isVisitor}
            onUpdateField={onUpdateField}
            onOpenArticle={onOpenArticle}
          />
        )}

        <div className={styles.keyFacts} aria-label="Key facts">
          <span className={styles.sectionLabel}>Key facts</span>
          <div className={styles.keyFactRows}>
            <SnapshotCard
              leading={
                <>
                  {verdict && (
                    <FactRow
                      k="Reporting"
                      v={<span className={`${styles.verdict} ${styles[`verdict_${verdict.tone}`] ?? ""}`}>{verdict.label}</span>}
                      sub={verdict.detail}
                    />
                  )}
                  {affectedSummary && <FactRow k="Affected" v={affectedSummary} evidence="NVD" />}
                </>
              }
              entityType={entityType}
              entity={entity}
              cveDetail={cveDetail}
              cweDetail={cweDetail}
              cveWeaknesses={cveWeaknesses}
              cvssVector={nvd.vector}
              campaigns={campaigns}
              provenance={provenance}
              victimStats={victimStats}
              affected={affectedForCounts}
              campaignStats={
                campaignStatsData
                  ? {
                      entries: campaignStatsData.entry_count,
                      stories: campaignStoryCount,
                      actors: campaignStatsData.entity_counts?.threat_actor ?? 0,
                      malware: campaignStatsData.entity_counts?.malware ?? 0,
                      cves: campaignStatsData.entity_counts?.cve ?? 0,
                      techniques: campaignStatsData.entity_counts?.ttp ?? 0,
                      coveragePct: campaignStatsData.detection_coverage_pct ?? null,
                    }
                  : null
              }
              countryStats={
                countryProfile
                  ? {
                      origins: countryProfile.origin_actors.length,
                      targeting: countryProfile.targeting_actors.length,
                      roles: countryProfile.role_breakdown ?? {},
                    }
                  : null
              }
              onOpenArticle={onOpenArticle}
            />
            {related && onOpenEntity && onShowRelationships && (
              <KnownAssociates
                entityType={entityType}
                entityLabel={entityLabel}
                related={related}
                onOpenEntity={onOpenEntity}
                onShowRelationships={onShowRelationships}
              />
            )}
          </div>
        </div>

        <LatestDevelopments
          whatsNew={whatsNew ?? []}
          notes={
            latestVictim
              ? [
                  {
                    key: "victim",
                    date: latestVictim.last_seen_at,
                    text: `Last leak-site victim: ${latestVictim.name}${victimWhere ? ` (${victimWhere})` : ""}`,
                    tag: "victim",
                  },
                ]
              : []
          }
          onOpenArticle={onOpenArticle}
        />

        {related && onShowRelationships && !isVisitor && (
          <NextActions
            entityType={entityType}
            entityId={entityId}
            entity={entity}
            displayName={entityDisplayName(entity, entityId)}
            related={related}
            entries={entries}
            onShowRelationships={onShowRelationships}
            onShowDetectionGaps={onShowDetectionGaps ?? onShowRelationships}
            onDraftAssessment={draftAssessment}
            draftPending={draftAI.isPending}
            onShowHunts={() => openAnd("hunts", huntsRef)}
          />
        )}
      </div>

      {/* Everything else: one row per section, in the type's order. */}
      <div className={styles.overviewRows}>
        {sections.map((key) => {
          const spec = sectionSpec(key);
          if (spec.hidden) return null;
          return (
            <OverviewSection
              key={key}
              id={key}
              title={OVERVIEW_SECTION_LABELS[key]}
              count={spec.count}
              digest={spec.digest}
              actions={spec.actions}
              open={isOpen(key)}
              onToggle={() => toggle(key)}
            >
              {spec.body}
            </OverviewSection>
          );
        })}
      </div>
    </div>
  );
}
