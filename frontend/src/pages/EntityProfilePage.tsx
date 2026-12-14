/** EntityProfilePage: the full-width, config-driven entity profile, and EntityProfileView, its body, which also renders panel-sized in a side panel (variant "panel"). One shell renders every entity type via entityProfileConfig, campaigns included: a campaign is not extracted from articles, but its articles can be pivoted on like any other entity's, so it renders here rather than on a page of its own. */
import { useEffect, useMemo, useState, useCallback, type ReactNode } from "react";
import { useParams, useNavigate, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import api from "@/api/client";
import { useIntelStore, type EntityType } from "@/stores/intelStore";
import { usePivot, useEntityGraph, useEntityTimeline } from "@/hooks/useCorrelation";
import { useEntityStoryThreads, useUpdateEntity } from "@/hooks/useEntityProfile";
import { useEntityProvenance } from "@/hooks/useEntityProvenance";
import {
  getEntityProfileConfig,
  entityDisplayName,
  type TabKey,
} from "@/components/entityProfile/entityProfileConfig";
import { MentionsTimeline, windowCutoff } from "@/components/entityProfile/MentionsTimeline";
import type { MentionsWindow } from "@/hooks/useEntityProfile";
import type { TimelineEvent } from "@/api/types";
import { useOpenThread } from "@/utils/openEntry";
import { PulseLine } from "@/components/entityProfile/PulseLine";
import { ProfileHeader } from "@/components/entityProfile/ProfileHeader";

import { ProfileTabs } from "@/components/entityProfile/ProfileTabs";
import { OverviewDensityToggle } from "@/components/entityProfile/OverviewSection";
import { OverviewTab } from "@/components/entityProfile/tabs/OverviewTab";
import { RelationshipsTab } from "@/components/entityProfile/tabs/RelationshipsTab";
import { VulnerabilitiesTab } from "@/components/entityProfile/tabs/VulnerabilitiesTab";
import { WeaknessesTab } from "@/components/entityProfile/tabs/WeaknessesTab";
import { useAffectedCveCount } from "@/hooks/useAffectedCves";
import { useCVE, useCVEWeaknesses, useObservable } from "@/hooks/useIntelligence";
import { CveLifecycleStrip } from "@/components/entityProfile/CveLifecycleStrip";
import { ObservableLifecycleStrip } from "@/components/entityProfile/ObservableLifecycleStrip";
import { DetectionTab } from "@/components/entityProfile/tabs/DetectionTab";
import { GeographyTab } from "@/components/entityProfile/tabs/GeographyTab";
import { VictimologyTab } from "@/components/entityProfile/tabs/VictimologyTab";
import { flattenRelated } from "@/utils/relationshipBrowser";
import { DetectionGapsTab } from "@/components/entityProfile/tabs/DetectionGapsTab";
import styles from "@/components/entityProfile/entityProfile.module.css";
import { useIsVisitor } from "@/stores/authStore";
import { useOpenEntity } from "@/components/sidePanel/entityOpen";
import { useOpenPanelArticle } from "@/components/sidePanel/panelArticle";
import { PanelNavControls } from "@/components/sidePanel/PanelNavControls";

/** Profile tabs about rules and coverage — not part of the public read-only view. */
const VISITOR_HIDDEN_TABS = new Set<TabKey>(["detection", "detection_gaps"]);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RESOLVE_ENDPOINTS: Record<string, (id: string) => string> = {
  ttp: (id) => `/ttps/by-technique/${id}`,
  cve: (id) => `/cves/${id}`,
  // /cwes/{id} takes a UUID or a catalog id, so the same route resolves both.
  cwe: (id) => `/cwes/${id}`,
  // /sectors/{ref} takes a UUID or the canonical slug (healthcare).
  sector: (id) => `/sectors/${id}`,
};

export function EntityProfilePage({ slug }: { slug: string }) {
  const { id } = useParams<{ id: string }>();
  return <EntityProfileView type={slug} id={id ?? ""} variant="page" />;
}

/**
 * The profile body, shared by the full page (`variant="page"`) and a side panel (`variant="panel"`). Both render the same profile; the layout narrows through the profile's own container queries. A panel differs only in behavior: it reads its id from props rather than the URL (and ignores `?tab=`), opens entities and articles beside the page, shows the panel's close controls, and never records a visit, so it doesn't reset "since your last visit".
 */
export function EntityProfileView({
  type: slug,
  id,
  variant = "page",
  onClose,
  headerExtra,
  leading,
}: {
  type: string;
  id: string;
  variant?: "page" | "panel";
  /** Panel only: called when the entity goes away (deleted or merged) so the panel can close. */
  onClose?: () => void;
  /** Panel only: extra controls for the header's action row (e.g. "Open full profile"). */
  headerExtra?: ReactNode;
  /** Panel only: the panel's close X and Back, for the profile's top bar. */
  leading?: ReactNode;
}) {
  const isPanel = variant === "panel";
  const isVisitor = useIsVisitor();
  const navigate = useNavigate();
  const entityType = slug as EntityType;
  const addToRecentPivots = useIntelStore((s) => s.addToRecentPivots);

  // Resolve human-readable IDs (e.g. CVE-2024-1234, T1059) to UUIDs.
  const isUUID = id ? UUID_RE.test(id) : false;
  const needsResolve = !!id && !isUUID && !!RESOLVE_ENDPOINTS[slug];
  const { data: resolved } = useQuery({
    queryKey: ["resolve-entity", slug, id],
    queryFn: async () => {
      const { data } = await api.get<{ id: string }>(RESOLVE_ENDPOINTS[slug]!(id!));
      return data;
    },
    enabled: needsResolve,
    retry: false,
  });
  useEffect(() => {
    // The page swaps the URL to the UUID form; a panel just reads the resolved id.
    if (!isPanel && resolved?.id && needsResolve) navigate(`/workbench/${slug}/${resolved.id}`, { replace: true });
  }, [resolved, needsResolve, slug, navigate, isPanel]);
  const panelResolved = isPanel && needsResolve && !!resolved?.id;

  const entityId = panelResolved ? resolved!.id : id || "";
  const waitingForResolve = needsResolve && !panelResolved;
  const config = entityType ? getEntityProfileConfig(entityType) : undefined;

  const { data: pivot, isLoading } = usePivot(entityType, waitingForResolve ? undefined : entityId);
  // Types with an authoritative NVD-derived CVE list: vendor/product via CPE, weakness via the NVD weakness block.
  const affectedKind =
    entityType === "vendor" || entityType === "product" || entityType === "cwe" ? entityType : undefined;
  const { data: affectedCount } = useAffectedCveCount(affectedKind, waitingForResolve ? undefined : entityId);
  const { data: cveWeaknesses } = useCVEWeaknesses(
    entityType === "cve" && !waitingForResolve ? entityId : undefined,
  );
  const cveWeaknessCount = cveWeaknesses?.length ?? 0;
  const { data: graphData } = useEntityGraph(entityType, waitingForResolve ? undefined : entityId, 1);
  const { data: timeline } = useEntityTimeline(entityType, waitingForResolve ? undefined : entityId);
  // Story threads are added to the event stream as their own rows: a blue marker on the chart and a STORY row in the feed, each placed at the story's first coverage.
  const { data: storyThreads } = useEntityStoryThreads(
    entityType,
    waitingForResolve ? undefined : entityId,
    { limit: 10, status: "any" },
  );
  const events = useMemo<TimelineEvent[]>(() => {
    const storyRows: TimelineEvent[] = (storyThreads ?? [])
      .filter((t) => t.first_seen)
      .map((t) => ({
        event_type: "story",
        title: t.title,
        date: t.first_seen,
        entry_id: null,
        url: null,
        thread_slug: t.slug,
      }));
    return [...(timeline?.events ?? []), ...storyRows];
  }, [timeline, storyThreads]);
  // A story opens in the same docked reader an article does; the profile stays on screen as the list either way.
  const openStory = useOpenThread();

  // The CVE lifecycle strip reads the detail record; OverviewTab uses the same query key, so there is no extra request when Overview is mounted too.
  const { data: cveDetail } = useCVE(entityType === "cve" && !waitingForResolve ? entityId : undefined);
  const { data: observableDetail } = useObservable(
    entityType === "observable" && !waitingForResolve ? entityId : undefined,
  );

  const [searchParams, setSearchParams] = useSearchParams();
  const [activeTab, setActiveTab] = useState<TabKey>("overview");
  // ?tab=notes / ?tab=ai land on the Overview module that absorbed those tabs.
  const [overviewAnchor, setOverviewAnchor] = useState<"notes" | null>(null);
  const [timeWindow, setTimeWindow] = useState<MentionsWindow>("90d");
  // The header chart starts collapsed to a sparkline; Expand shows the full MentionsTimeline in place, and the choice is remembered across profiles.
  const [pulseExpanded, setPulseExpanded] = useState(
    () => localStorage.getItem("intelfeed:pulse-expanded") === "1",
  );
  const togglePulse = useCallback((next: boolean) => {
    setPulseExpanded(next);
    localStorage.setItem("intelfeed:pulse-expanded", next ? "1" : "0");
  }, []);

  // Record the visit when leaving the profile, not on render: recording on mount reset the since-last-visit baseline on every tab switch and hid the ribbon for the rest of the session.
  useEffect(() => {
    if (!entityId || isPanel) return;
    return () => {
      useIntelStore.getState().markEntityVisited(entityId);
    };
  }, [entityId, isPanel]);
  useEffect(() => {
    if (isPanel) {
      setActiveTab(config?.tabs[0] ?? "overview");
      return;
    }
    // `?tab=` lets another page open the profile on a specific tab (global search sends an entity note straight to Notes); it is removed on arrival so the user can change tabs afterwards.
    const requested = searchParams.get("tab");
    if (requested === "notes" || requested === "ai") {
      // Notes and AI are sections of the Overview tab, so open Overview and scroll to the section.
      setActiveTab("overview");
      setOverviewAnchor(requested === "notes" ? "notes" : null);
      const next = new URLSearchParams(searchParams);
      next.delete("tab");
      setSearchParams(next, { replace: true });
      return;
    }
    if (requested && config?.tabs.includes(requested as TabKey) && !(isVisitor && VISITOR_HIDDEN_TABS.has(requested as TabKey))) {
      setActiveTab(requested as TabKey);
      const next = new URLSearchParams(searchParams);
      next.delete("tab");
      setSearchParams(next, { replace: true });
      return;
    }
    setActiveTab(config?.tabs[0] ?? "overview");
    // Re-running on every searchParams change would override the user's own tab clicks; only a change of entity or config resets the tab.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entityId, config]);

  const updateEntity = useUpdateEntity();
  const updateField = useCallback(
    (field: string, value: string | string[]) => updateEntity(entityType, entityId, { [field]: value }),
    [updateEntity, entityType, entityId],
  );

  const entity = pivot?.entity;
  const related = pivot?.related;
  const entries = useMemo(() => pivot?.entries ?? [], [pivot]);
  const displayName = entityDisplayName(entity, entityId);

  // Record the current entity in the pivot trail (covers direct URL loads).
  useEffect(() => {
    if (entity && entityType) {
      addToRecentPivots({ type: entityType, id: entityId, label: displayName, timestamp: Date.now() });
    }
  }, [entity, entityType, entityId, displayName, addToRecentPivots]);

  // Field-level provenance for the header's "who says so" markers: one request per profile, shared by every field on it.
  const { data: provenance } = useEntityProvenance(entityType, entityId);

  const openPanelArticle = useOpenPanelArticle();
  const openArticle = useCallback((entryId: string) => {
    // Every entry link on a profile page opens the workbench's docked reader, with the profile staying in place as the list, as elsewhere in the app. In a panel the article opens beside whatever the panel was opened from.
    if (isPanel) openPanelArticle(entryId);
    else useIntelStore.getState().openWorkbenchReader(entryId);
  }, [isPanel, openPanelArticle]);

  // Another entity opens in a side panel: beside this page on the full profile, or in the same panel (Back returns here) when this is one.
  const openInPanel = useOpenEntity();
  const openEntity = useCallback(
    (type: EntityType, eid: string, label?: string) => openInPanel(type, eid, label),
    [openInPanel],
  );

  const relatedCountries = useMemo(
    () => (related?.countrys ?? []).map((c) => ({ id: c.id, name: c.name, region: c.region })),
    [related],
  );

  // The full page closes back to wherever it was opened from (the explore lists when it was opened directly); a panel passes its own controls.
  const bar = isPanel ? (
    leading
  ) : (
    <PanelNavControls
      canGoBack={false}
      onBack={() => {}}
      onClose={() => {
        const idx = (window.history.state as { idx?: number } | null)?.idx ?? 0;
        if (idx > 0) navigate(-1);
        else navigate("/workbench/explore");
      }}
      closeLabel="Close profile"
      escCloses={false}
    />
  );

  if (!entityType || !config) {
    return <ProfileShell bar={bar}><div className={styles.loading}>Unknown entity type.</div></ProfileShell>;
  }
  if (waitingForResolve || isLoading) {
    return <ProfileShell bar={bar}><div className={styles.loading}>Loading profile…</div></ProfileShell>;
  }
  if (!entity || !related) {
    return <ProfileShell bar={bar}><div className={styles.loading}>This entity could not be loaded.</div></ProfileShell>;
  }

  // Related arrays are truncated server-side; related_counts carries the pre-truncation totals.
  const relatedCounts = pivot?.related_counts;
  const countOf = (key: string, arr?: unknown[]) => relatedCounts?.[key] ?? arr?.length ?? 0;
  // The Relationships tab counts relationships (typed claims, and a country's targeting / origin rows), not every entity named in the same articles.
  const relationshipCount = flattenRelated(related, entityType).filter(
    (r) => !!r.item.relationship_id || (entityType === "country" && !!r.item.country_relationship),
  ).length;
  const counts: Partial<Record<TabKey, number>> = {
    relationships: relationshipCount,
    detection: countOf("detection_rules", related.detection_rules),
    vulnerabilities: affectedCount?.total ?? 0,
    weaknesses: cveWeaknessCount,
  };

  const visibleTabs = isVisitor
    ? config.tabs.filter((t) => !VISITOR_HIDDEN_TABS.has(t))
    : activeTab === "detection_gaps"
      ? [...config.tabs, "detection_gaps" as TabKey]
      : config.tabs;

  return (
    <ProfileShell bar={bar}>
    <div className={styles.page}>
      <ProfileHeader
        actionsExtra={headerExtra}
        entityType={entityType}
        entityId={entityId}
        entity={entity}
        config={config}
        entries={entries}
        relatedCountries={relatedCountries}
        provenance={provenance}
        onUpdateField={updateField}
        onOpenEntity={openEntity}
        onOpenArticle={openArticle}
        onNavigateAway={() => (isPanel ? onClose?.() : navigate("/workbench/explore"))}
        aside={
          pulseExpanded ? null : (
            <PulseLine
              entityType={entityType}
              entityId={entityId}
              window={timeWindow}
              onWindowChange={setTimeWindow}
              onExpand={() => togglePulse(true)}
            />
          )
        }
      />

      {/* The expanded timeline and the lifecycle strips render on every tab so the tab bar doesn't jump when switching away from Overview. The collapsed sparkline sits in the header itself. */}
      {(pulseExpanded || entityType === "cve" || entityType === "observable") && (
        <div className={styles.heroExtras}>
          {pulseExpanded && (
            <MentionsTimeline
              entityType={entityType}
              entityId={entityId}
              events={events}
              window={timeWindow}
              onWindowChange={setTimeWindow}
              onOpenArticle={openArticle}
              onOpenEntity={openEntity}
              onOpenStory={openStory}
              onCollapse={() => togglePulse(false)}
            />
          )}
          {entityType === "cve" && <CveLifecycleStrip entity={entity} cveDetail={cveDetail} />}
          {entityType === "observable" && <ObservableLifecycleStrip detail={observableDetail} />}
        </div>
      )}

      {/* detection_gaps is in no config; it is appended while active so the rail's "Review gaps" link gets a highlighted tab and a way back. */}
      <ProfileTabs
        tabs={visibleTabs}
        active={activeTab}
        counts={counts}
        onChange={setActiveTab}
        trailing={activeTab === "overview" ? <OverviewDensityToggle /> : null}
      />

      <div className={styles.body}>
        {activeTab === "overview" && (
          <OverviewTab
            entityType={entityType}
            entityId={entityId}
            entity={entity}
            entityLabel={displayName}
            config={config}
            entries={entries}
            events={events}
            related={related}
            activitySince={windowCutoff(timeWindow)}
            onShowRelationships={() => setActiveTab("relationships")}
            onShowDetectionGaps={() => setActiveTab("detection_gaps")}
            onUpdateField={updateField}
            onOpenArticle={openArticle}
            onOpenEntity={openEntity}
            onOpenStory={openStory}
            provenance={provenance}
            anchor={overviewAnchor}
          />
        )}
        {activeTab === "vulnerabilities" && affectedKind && (
          <VulnerabilitiesTab mode={affectedKind} entityId={entityId} entityName={displayName} />
        )}
        {activeTab === "weaknesses" && entityType === "cve" && <WeaknessesTab entityId={entityId} />}
        {activeTab === "victimology" && entityType === "sector" && (
          <VictimologyTab entityId={entityId} entityLabel={displayName} onOpenEntity={openEntity} onOpenArticle={openArticle} />
        )}
        {activeTab === "relationships" && (
          <RelationshipsTab
            entityType={entityType}
            entityId={entityId}
            entityLabel={displayName}
            related={related}
            relatedCounts={relatedCounts}
            ruleCoverage={pivot?.rule_coverage}
            graphData={graphData}
            onOpenEntity={openEntity}
            onOpenArticle={openArticle}
            onOpenEntry={openArticle}
          />
        )}
        {activeTab === "detection" && !isVisitor && (
          <DetectionTab
            entityType={entityType}
            entityId={entityId}
            entity={entity}
            related={related}
            onNavigateRule={(ruleId) => navigate(`/workbench/rule/${ruleId}`)}
          />
        )}
        {activeTab === "geography" && <GeographyTab entityId={entityId} entityLabel={displayName} onOpenEntity={openEntity} />}
        {activeTab === "detection_gaps" && !isVisitor && (
          <DetectionGapsTab entityType={entityType} entityId={entityId} onOpenEntity={openEntity} />
        )}
      </div>
    </div>
    </ProfileShell>
  );
}

/** The profile's top bar (the close X, and Back in a panel, where the article reader keeps its close button) above the scrolling profile. */
function ProfileShell({ bar, children }: { bar: ReactNode; children: ReactNode }) {
  return (
    <div className={styles.profileShell}>
      <div className={styles.profileBar}>{bar}</div>
      {children}
    </div>
  );
}
