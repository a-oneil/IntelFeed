import { IconCheck, IconChevronDown, IconChevronUp, IconCopy, IconPin, IconTarget } from "@tabler/icons-react";
import { useState, useCallback, useEffect, type CSSProperties } from "react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { Chip, Hint } from "@/components/primitives";
import { severityChipColors } from "@/utils/severity";
import type { TTP, CVE, Country, EntrySector, ThreatActor, MalwareFamily, Mitigation, OffensiveTool, Vendor, Product, DetectionRule, DetectionRuleListItem, ExtractionStatus, GraphNode, GraphEdge, ObservableEntryPayload } from "@/api/types";
import {
  useEntryURLs,
  useEntryTTPs,
  useEntryArticleMetadata,
  useEntryCVEs,
  useEntryCountries,
  useEntrySectors,
  useEntryThreatActors,
  useEntryMalware,
  useEntryMitigations,
  useEntryTools,
  useExtractTTPs,
  useExtractCVEs,
  useExtractThreatActors,
  useExtractMalware,
  useExtractCountries,
  useExtractMitigations,
  useExtractTools,
  useEntryVendors,
  useEntryProducts,
  useEntryObservables,
  useDetectionRules,
  useDetectionRule,
  useUpdateDetectionRule,
  useDeleteDetectionRule,
  useNavigatorLayer,
  useAutolinkEntry,
} from "@/hooks/useIntelligence";
import { useEntryInsights } from "@/hooks/useAnalytics";
import { defangObservable, stixBundle } from "@/utils/observables";
import { toast } from "sonner";
import { useEntryGraph } from "@/hooks/useCorrelation";
import { useDetectGlossaryTerms } from "@/hooks/useGlossary";
import type { GlossaryMatch } from "@/api/types";
import { useIntelStore } from "@/stores/intelStore";
import { ActionableInsights } from "./ActionableInsights";
import { EntityGraph } from "./EntityGraph";
import EntityActionMenu, { type EntityActionTarget } from "./EntityActionMenu";
import { getPivotLinks } from "@/utils/pivotLinks";
import { GlossaryPanel } from "./GlossaryPanel";
import { useUndoableDelete } from "@/hooks/useUndoableDelete";
import api from "@/api/client";
import { useOpenLinkedEntry } from "@/utils/openEntry";
import styles from "./WorkbenchPanel.module.css";
import { useIsVisitor } from "@/stores/authStore";
import { useOpenEntity } from "@/components/sidePanel/entityOpen";

/** Severity chip colors come from the shared `severityChipColors` helper, the one place that pairs each --severity-* fill with a measured foreground color. The chip is filled with the severity color, so its text color comes from the helper instead of being guessed. An unrecognized severity has no fill, so it falls back to the neutral chip instead of rendering white text on no background. */
function severityChipProps(level: string | null | undefined) {
  const colors = severityChipColors(level);
  return { tone: colors.tint ? ("solid" as const) : ("default" as const), ...colors };
}

interface PreloadedData {
  ttps?: TTP[];
  cves?: CVE[];
  actors?: ThreatActor[];
  malware?: MalwareFamily[];
  countries?: Country[];
  sectors?: EntrySector[];
  mitigations?: Mitigation[];
  tools?: OffensiveTool[];
  vendors?: Vendor[];
  products?: Product[];
  rules?: DetectionRule[];
  urls?: { url: string; context: string }[];
}

interface WorkbenchPanelProps {
  entryId: string;
  entryTitle: string;
  /** Read-only mode for shared pages — hides mutation UI, uses preloaded data */
  readOnly?: boolean;
  preloadedData?: PreloadedData;
  /** Search-related-articles handler for glossary terms (from EntryReader). */
  onGlossarySearch?: (term: GlossaryMatch["term"]) => void;
  /** Increment to force the Glossary section open (e.g. from in-article tooltips). */
  expandGlossarySignal?: number;
}

export default function WorkbenchPanel({
  entryId,
  entryTitle: _entryTitle,
  readOnly,
  preloadedData,
  onGlossarySearch,
  expandGlossarySignal,
}: WorkbenchPanelProps) {
  const openEntityPanel = useOpenEntity();
  // An article node in the entity graph docks beside the article being read (in the workbench it replaces the docked reader).
  const openEntry = useOpenLinkedEntry();
  const [expandedSections, setExpandedSections] = useState<Set<string>>(new Set());

  // In readOnly mode, pass empty entryId to hooks so they don't fire (enabled: !!entryId)
  const fetchId = readOnly ? "" : entryId;
  // Public read-only mode: visitors see the extracted intel the way the share page shows it, with no extraction, rules, campaigns, observables or editing.
  const isVisitor = useIsVisitor();
  const editLocked = readOnly || isVisitor;

  const { data: entryUrls } = useEntryURLs(fetchId);
  const { data: hookTTPs, isLoading: ttpsLoading } = useEntryTTPs(fetchId);
  const { data: hookCVEs, isLoading: cvesLoading } = useEntryCVEs(fetchId);
  const { data: hookActors, isLoading: actorsLoading } = useEntryThreatActors(fetchId);
  const { data: hookMalware, isLoading: malwareLoading } = useEntryMalware(fetchId);
  const { data: hookCountries, isLoading: countriesLoading } = useEntryCountries(fetchId);
  const { data: hookSectors, isLoading: sectorsLoading } = useEntrySectors(fetchId);
  const { data: hookMitigations, isLoading: mitigationsLoading } = useEntryMitigations(fetchId);
  const { data: hookTools, isLoading: toolsLoading } = useEntryTools(fetchId);
  const { data: hookVendors, isLoading: vendorsLoading } = useEntryVendors(fetchId);
  const { data: hookProducts, isLoading: productsLoading } = useEntryProducts(fetchId);
  const { data: hookObservables, isLoading: observablesLoading } = useEntryObservables(isVisitor ? "" : fetchId);
  // Rules are signed-in only: a visitor's (or a share page's) panel doesn't ask.
  const { data: rulesData, isLoading: rulesLoading } = useDetectionRules(
    { entry_id: entryId },
    { enabled: !editLocked && !!entryId },
  );
  // Observables are left off the graph unless the toggle is on, because showing every observable as a node clutters the graph.
  const [graphObservables, setGraphObservables] = useState(false);
  const { data: graphData, isLoading: graphLoading } = useEntryGraph(fetchId, graphObservables);
  const { data: glossaryMatches, isLoading: glossaryLoading } = useDetectGlossaryTerms(fetchId);

  // In-article glossary tooltips can request the Glossary section be opened.
  useEffect(() => {
    if (expandGlossarySignal) {
      setExpandedSections((prev) => new Set(prev).add("glossary"));
    }
  }, [expandGlossarySignal]);

  // Use preloaded data when readOnly, otherwise use hook data
  const ttps = readOnly ? (preloadedData?.ttps || []) : hookTTPs;
  const cves = readOnly ? (preloadedData?.cves || []) : hookCVEs;
  const actors = readOnly ? (preloadedData?.actors || []) : hookActors;
  const malware = readOnly ? (preloadedData?.malware || []) : hookMalware;
  const countries = readOnly ? (preloadedData?.countries || []) : hookCountries;
  const sectors = readOnly ? (preloadedData?.sectors || []) : hookSectors;
  const mitigations = readOnly ? (preloadedData?.mitigations || []) : hookMitigations;
  const tools = readOnly ? (preloadedData?.tools || []) : hookTools;
  const vendors = readOnly ? (preloadedData?.vendors || []) : hookVendors;
  const products = readOnly ? (preloadedData?.products || []) : hookProducts;
  const actualUrls = readOnly ? (preloadedData?.urls || []) : entryUrls;
  const observablePayload: ObservableEntryPayload = readOnly ? { items: [] } : (hookObservables ?? { items: [] });

  const extractTTPs = useExtractTTPs();
  const extractCVEs = useExtractCVEs();
  const extractActors = useExtractThreatActors();
  const extractMalware = useExtractMalware();
  const extractCountries = useExtractCountries();
  const extractMitigations = useExtractMitigations();
  const extractTools = useExtractTools();
  const autolinkEntry = useAutolinkEntry();
  const { refetch: fetchNavigator } = useNavigatorLayer(
    ttps?.length ? entryId : undefined
  );

  const [extractionStatus, setExtractionStatus] = useState<Record<string, ExtractionStatus>>({});

  const isExtracting =
    extractTTPs.isPending ||
    extractCVEs.isPending ||
    extractActors.isPending ||
    extractMalware.isPending ||
    extractCountries.isPending ||
    extractMitigations.isPending ||
    extractTools.isPending;

  const handleExtractAll = async () => {
    await autolinkEntry.mutateAsync(entryId).catch(() => {});

    const results = await Promise.allSettled([
      extractTTPs.mutateAsync({ entryId }),
      extractCVEs.mutateAsync({ entryId }),
      extractActors.mutateAsync(entryId),
      extractMalware.mutateAsync(entryId),
      extractCountries.mutateAsync(entryId),
      extractMitigations.mutateAsync({ entryId }),
      extractTools.mutateAsync(entryId),
    ]);

    const statuses: Record<string, ExtractionStatus> = {};
    const keys = ["ttps", "cves", "actors", "malware", "countries", "mitigations", "tools"];
    results.forEach((r, i) => {
      if (r.status === "fulfilled" && r.value && "status" in r.value) {
        statuses[keys[i]] = r.value.status as ExtractionStatus;
      }
    });
    setExtractionStatus(statuses);

    // Auto-expand sections that have data after extraction, after a short delay so the query cache can update.
    setTimeout(() => {
      const sectionsToExpand = new Set<string>();
      if (ttps?.length) sectionsToExpand.add("ttps");
      if (cves?.length) sectionsToExpand.add("cves");
      if (actors?.length) sectionsToExpand.add("actors");
      if (malware?.length) sectionsToExpand.add("malware");
      if (countries?.length) sectionsToExpand.add("countries");
      if (mitigations?.length) sectionsToExpand.add("mitigations");
      if (tools?.length) sectionsToExpand.add("tools");
      if (sectionsToExpand.size > 0) setExpandedSections(sectionsToExpand);
    }, 500);
  };

  const handleDownloadNavigator = async () => {
    const { data } = await fetchNavigator();
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "navigator-layer.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  const rules = readOnly ? (preloadedData?.rules || []) : (rulesData?.items || []);

  const hasAnyEntities = !!(ttps?.length || cves?.length || actors?.length || malware?.length || countries?.length || mitigations?.length || tools?.length || rules.length);
  const hasExtractedThisSession = Object.keys(extractionStatus).length > 0;
  const hasExtracted = hasAnyEntities || hasExtractedThisSession;

  const autoOpenIntelPanel = useIntelStore((s) => s.autoOpenIntelPanel);
  const toggleAutoOpenIntelPanel = useIntelStore((s) => s.toggleAutoOpenIntelPanel);

  const toggleSection = useCallback((section: string) => {
    setExpandedSections((prev) => {
      const next = new Set(prev);
      if (next.has(section)) next.delete(section);
      else next.add(section);
      return next;
    });
  }, []);

  // Entity counts for the summary overview
  const ttpCount = ttps?.length ?? 0;
  const cveCount = cves?.length ?? 0;
  const actorCount = actors?.length ?? 0;
  const malwareCount = malware?.length ?? 0;
  const countryCount = countries?.length ?? 0;
  const sectorCount = sectors?.length ?? 0;
  const mitigationCount = mitigations?.length ?? 0;
  const toolCount = tools?.length ?? 0;
  const vendorCount = vendors?.length ?? 0;
  const productCount = products?.length ?? 0;
  const ruleCount = rules.length;
  const totalEntities = ttpCount + cveCount + actorCount + malwareCount + countryCount + sectorCount + mitigationCount + toolCount + vendorCount + productCount;

  return (
    <div className={styles.panel}>
      {/* Action bar — hidden in readOnly mode and for visitors */}
      {!editLocked && (
        <div className={styles.actionBarPrimary}>
          <button
            className={styles.actionBtnPrimary}
            onClick={handleExtractAll}
            disabled={isExtracting}
          >
            {isExtracting ? "Extracting..." : "Extract All"}
          </button>

          <Hint title={autoOpenIntelPanel ? "Auto-open is on: this panel opens with every article. Click to turn it off." : "Auto-open is off. Click to open this panel with every article."}>
            <button
              className={`${styles.actionBtnAuto} ${autoOpenIntelPanel ? styles.actionBtnAutoActive : ""}`}
              onClick={toggleAutoOpenIntelPanel}
              aria-pressed={autoOpenIntelPanel}
              aria-label="Open this panel with every article"
            >
              <IconPin size={15} stroke={1.75} aria-hidden />
            </button>
          </Hint>
        </div>
      )}

      {/* Scrollable content area */}
      <div className={styles.scrollArea}>
        {/* Extraction status banners — hidden in readOnly */}
        {!readOnly && <ExtractionStatusBanner status={extractionStatus.ttps} label="TTP" />}

        {/* Sections in a fixed, mostly alphabetical order, so they stay in the same place between articles */}
        <AccordionSection
          title="CVEs"
          count={cveCount}
          loading={readOnly ? false : cvesLoading}
          expanded={expandedSections.has("cves")}
          onToggle={() => toggleSection("cves")}
          accentClass={cveCount > 0 ? styles.sectionAccentCVE : undefined}
        >
          <CVEList cves={cves || []} entryId={entryId} hasExtracted={hasExtracted} readOnly={editLocked} />
        </AccordionSection>
        <AccordionSection
          title="Countries"
          count={countryCount}
          loading={readOnly ? false : countriesLoading}
          expanded={expandedSections.has("countries")}
          onToggle={() => toggleSection("countries")}
          accentClass={countryCount > 0 ? styles.sectionAccentCountry : undefined}
        >
          <CountryList countries={countries || []} entryId={entryId} hasExtracted={hasExtracted} readOnly={editLocked} />
        </AccordionSection>
        <AccordionSection
          title="Sectors"
          count={sectorCount}
          loading={readOnly ? false : sectorsLoading}
          expanded={expandedSections.has("sectors")}
          onToggle={() => toggleSection("sectors")}
          accentClass={sectorCount > 0 ? styles.sectionAccentSector : undefined}
        >
          <SectorList sectors={sectors || []} entryId={entryId} hasExtracted={hasExtracted} readOnly={editLocked} />
        </AccordionSection>
        {!isVisitor && (
        <AccordionSection
          title="Detection Rules"
          count={ruleCount}
          loading={readOnly ? false : rulesLoading}
          expanded={expandedSections.has("rules")}
          onToggle={() => toggleSection("rules")}
          accentClass={ruleCount > 0 ? styles.sectionAccentRule : undefined}
        >
          <RuleList rules={rules} hasExtracted={hasExtracted} hasEntities={!!(ttpCount || cveCount)} readOnly={editLocked} />
        </AccordionSection>
        )}
        {/* Entity Graph — hidden in readOnly (requires auth endpoint) */}
        {!readOnly && graphData && graphData.nodes.length >= 2 && (
          <div className={styles.section}>
            <button
              className={styles.sectionHeader}
              onClick={() => toggleSection("graph")}
              style={{ "--section-accent": "var(--accent)" } as CSSProperties}
            >
              <span className={styles.sectionTitle}>Entity Graph</span>
              <span className={styles.sectionCount}>{graphData.nodes.length}</span>
              <span className={styles.sectionArrow}>
                {expandedSections.has("graph") ? <IconChevronUp size={14} stroke={1.75} aria-hidden /> : <IconChevronDown size={14} stroke={1.75} aria-hidden />}
              </span>
            </button>
            {expandedSections.has("graph") && (
              <>
                <div className={styles.graphContainer}>
                  <EntityGraph
                    nodes={graphData.nodes}
                    edges={graphData.edges}
                    height={280}
                    onNodeClick={(nodeId, nodeType) => {
                      const rawId = nodeId.includes("-") ? nodeId.split("-").slice(1).join("-") : nodeId;
                      openEntityPanel(nodeType, rawId);
                    }}
                    // When docked in the workbench, this replaces the docked article instead of sending the analyst back to the feed.
                    onEntryClick={openEntry}
                  />
                </div>
                <EntityRelationshipSummary nodes={graphData.nodes} edges={graphData.edges} />
                <label className={styles.graphObsToggle} title="Show observables as graph nodes. Off by default to keep the graph readable.">
                  <input
                    type="checkbox"
                    checked={graphObservables}
                    onChange={(e) => setGraphObservables(e.target.checked)}
                  />
                  Show observables
                </label>
              </>
            )}
          </div>
        )}
        {!readOnly && graphLoading && totalEntities > 0 && (
          <div className={styles.section}>
            <div className={styles.sectionHeader} style={{ "--section-accent": "var(--accent)" } as CSSProperties}>
              <span className={styles.sectionTitle}>Entity Graph</span>
              <span className={styles.sectionCount}>
                <span className={styles.aiTaskSpinner} />
              </span>
            </div>
          </div>
        )}

        {!readOnly && (
          <AccordionSection
            title="Glossary"
            count={glossaryMatches?.length ?? 0}
            loading={glossaryLoading}
            expanded={expandedSections.has("glossary")}
            onToggle={() => toggleSection("glossary")}
            accentClass={(glossaryMatches?.length ?? 0) > 0 ? styles.sectionAccentGlossary : undefined}
          >
            <GlossaryPanel matches={glossaryMatches ?? []} isLoading={glossaryLoading} onSearchArticles={onGlossarySearch} />
          </AccordionSection>
        )}
        {/* Intelligence Insights (PIR matches live in their own section) */}
        {!editLocked && (
          <InsightsSection entryId={entryId} expanded={expandedSections.has("insights")} onToggle={() => toggleSection("insights")} />
        )}
        <AccordionSection
          title="Malware"
          count={malwareCount}
          loading={readOnly ? false : malwareLoading}
          expanded={expandedSections.has("malware")}
          onToggle={() => toggleSection("malware")}
          accentClass={malwareCount > 0 ? styles.sectionAccentMalware : undefined}
        >
          <MalwareList malware={malware || []} entryId={entryId} hasExtracted={hasExtracted} readOnly={editLocked} />
        </AccordionSection>
        <AccordionSection
          title="Mitigations"
          count={mitigationCount}
          loading={readOnly ? false : mitigationsLoading}
          expanded={expandedSections.has("mitigations")}
          onToggle={() => toggleSection("mitigations")}
          accentClass={mitigationCount > 0 ? styles.sectionAccentMitigation : undefined}
        >
          <MitigationList mitigations={mitigations || []} entryId={entryId} hasExtracted={hasExtracted} readOnly={editLocked} />
        </AccordionSection>
        {observablePayload.items.length > 0 && (
          <AccordionSection
            title="Observables"
            count={observablePayload.items.length}
            loading={readOnly ? false : observablesLoading}
            expanded={expandedSections.has("observables")}
            onToggle={() => toggleSection("observables")}
            accentClass={styles.sectionAccentObservable}
          >
            <ObservableList payload={observablePayload} readOnly={editLocked} />
          </AccordionSection>
        )}
        <AccordionSection
          title="Tools"
          count={toolCount}
          loading={readOnly ? false : toolsLoading}
          expanded={expandedSections.has("tools")}
          onToggle={() => toggleSection("tools")}
          accentClass={toolCount > 0 ? styles.sectionAccentTool : undefined}
        >
          <ToolList tools={tools || []} entryId={entryId} hasExtracted={hasExtracted} readOnly={editLocked} />
        </AccordionSection>
        {!editLocked && (
          <PIRSection entryId={entryId} expanded={expandedSections.has("pir")} onToggle={() => toggleSection("pir")} />
        )}
        <AccordionSection
          title="Products"
          count={productCount}
          loading={readOnly ? false : productsLoading}
          expanded={expandedSections.has("products")}
          onToggle={() => toggleSection("products")}
          accentClass={productCount > 0 ? styles.sectionAccentProduct : undefined}
        >
          <ProductList products={products || []} entryId={entryId} hasExtracted={hasExtracted} readOnly={editLocked} />
        </AccordionSection>
        {(actualUrls?.length ?? 0) > 0 && (
          <AccordionSection
            title="Referenced URLs"
            count={actualUrls?.length ?? 0}
            loading={false}
            expanded={expandedSections.has("urls")}
            onToggle={() => toggleSection("urls")}
            accentClass={(actualUrls?.length ?? 0) > 0 ? styles.sectionAccentURLs : undefined}
          >
            <URLList urls={actualUrls || []} />
          </AccordionSection>
        )}
        <AccordionSection
          title="Threat Actors"
          count={actorCount}
          loading={readOnly ? false : actorsLoading}
          expanded={expandedSections.has("actors")}
          onToggle={() => toggleSection("actors")}
          accentClass={actorCount > 0 ? styles.sectionAccentActor : undefined}
        >
          <ActorList actors={actors || []} entryId={entryId} hasExtracted={hasExtracted} readOnly={editLocked} />
        </AccordionSection>
        <AccordionSection
          title="TTPs (MITRE ATT&CK)"
          count={ttpCount}
          loading={readOnly ? false : ttpsLoading}
          expanded={expandedSections.has("ttps")}
          onToggle={() => toggleSection("ttps")}
          accentClass={ttpCount > 0 ? styles.sectionAccentTTP : undefined}
        >
          <TTPList ttps={ttps || []} entryId={entryId} hasExtracted={hasExtracted} readOnly={editLocked} onDownloadNavigator={handleDownloadNavigator} />
        </AccordionSection>
        <AccordionSection
          title="Vendors"
          count={vendorCount}
          loading={readOnly ? false : vendorsLoading}
          expanded={expandedSections.has("vendors")}
          onToggle={() => toggleSection("vendors")}
          accentClass={vendorCount > 0 ? styles.sectionAccentVendor : undefined}
        >
          <VendorList vendors={vendors || []} entryId={entryId} hasExtracted={hasExtracted} readOnly={editLocked} />
        </AccordionSection>
      </div>
    </div>
  );
}

/* ─── Insights Section ─── */

function InsightsSection({ entryId, expanded, onToggle }: { entryId: string; expanded: boolean; onToggle: () => void }) {
  const { data: insights, isLoading } = useEntryInsights(entryId);

  // PIR matches have their own section — everything else stays here.
  const count = insights?.filter((i) => i.type !== "requirement_match").length ?? 0;
  if (count === 0 && !isLoading) return null;

  return (
    <AccordionSection
      title="Suggested Actions"
      count={count}
      loading={isLoading}
      expanded={expanded}
      onToggle={onToggle}
      accentClass={count > 0 ? styles.sectionAccentInsights : undefined}
    >
      <ActionableInsights entryId={entryId} excludeTypes={["requirement_match"]} />
    </AccordionSection>
  );
}

/* ─── PIR Matches Section ─── */

function PIRSection({ entryId, expanded, onToggle }: { entryId: string; expanded: boolean; onToggle: () => void }) {
  const { data: insights, isLoading: insightsLoading } = useEntryInsights(entryId);
  // PIR matches from intel-counts (always available, unlike analytics insights)
  const { data: pirData, isLoading: pirLoading } = useQuery({
    queryKey: ["entry-intel-counts-single", entryId],
    queryFn: async () => {
      const { data } = await api.post<Record<string, { pir_matches?: Array<{ id: string; title: string; priority: string; category: string }> }>>(
        "/entries/intel-counts",
        [entryId],
      );
      return data[entryId]?.pir_matches || [];
    },
    enabled: !!entryId,
    staleTime: 60_000,
  });

  const requirementCount = insights?.filter((i) => i.type === "requirement_match").length ?? 0;
  const pirCount = pirData?.length ?? 0;
  // Both sources describe the same matches — don't double-count.
  const count = requirementCount > 0 ? requirementCount : pirCount;
  const isLoading = insightsLoading || pirLoading;
  if (count === 0 && !isLoading) return null;

  return (
    <AccordionSection
      title="PIR Matches"
      count={count}
      loading={isLoading}
      expanded={expanded}
      onToggle={onToggle}
      accentClass={count > 0 ? styles.sectionAccentPIR : undefined}
    >
      {requirementCount > 0 && (
        <ActionableInsights entryId={entryId} includeTypes={["requirement_match"]} />
      )}
      {requirementCount === 0 && pirData && pirData.length > 0 && (
        <div className={styles.cardList}>
          {pirData.map((pir) => (
            <div key={pir.id} className={styles.pirInsightCard} data-priority={pir.priority}>
              <IconTarget className={styles.pirInsightIcon} size={16} stroke={2} aria-hidden />
              <span className={styles.pirInsightBody}>
                <span className={styles.pirInsightLabel}>{pir.category}</span>
                <span className={styles.pirInsightTitle}>{pir.title}</span>
              </span>
              <span className={styles.pirInsightPriority}>{pir.priority}</span>
            </div>
          ))}
        </div>
      )}
    </AccordionSection>
  );
}



/* ─── Entity Relationship Summary ─── */

function EntityRelationshipSummary({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  const [showAll, setShowAll] = useState(false);

  if (!edges.length) return null;

  const nodeMap = new Map(nodes.map((n) => [n.id, n.label]));
  const lines = edges
    .sort((a, b) => b.weight - a.weight)
    .map((edge) => ({
      source: nodeMap.get(edge.source) || edge.source,
      label: edge.label || "related to",
      target: nodeMap.get(edge.target) || edge.target,
    }));

  const visible = showAll ? lines : lines.slice(0, 5);

  return (
    <div className={styles.relationshipSummary}>
      {visible.map((line, i) => (
        <div key={i} className={styles.relationshipLine}>
          <span className={styles.relationshipEntity}>{line.source}</span>
          <span className={styles.relationshipArrow}>{"\u2192"}</span>
          <span className={styles.relationshipLabel}>{line.label}</span>
          <span className={styles.relationshipArrow}>{"\u2192"}</span>
          <span className={styles.relationshipEntity}>{line.target}</span>
        </div>
      ))}
      {lines.length > 5 && (
        <button
          className={styles.lowConfidenceToggle}
          onClick={() => setShowAll(!showAll)}
        >
          {showAll ? "Show fewer" : `Show all ${lines.length} relationships`}
        </button>
      )}
    </div>
  );
}

/* ─── Intel Row ─── */

/** "command-and-control" → "Command and control". */
function plainLabel(value: string | null | undefined): string | null {
  if (!value) return null;
  const text = value.replace(/[-_]+/g, " ").trim().toLowerCase();
  return text ? text[0].toUpperCase() + text.slice(1) : null;
}

function akaLine(aliases: string[] | null | undefined): string | null {
  return aliases?.length ? `aka ${aliases.slice(0, 2).join(", ")}` : null;
}

/**
 * One entity linked to the article: name on the first line, one quiet line of
 * facts under it. Every action (profile, search, external lookups, rule,
 * campaign, copy, unlink) lives in the menu at the end of the row.
 */
function IntelRow({
  entryId,
  entityId,
  entityType,
  value,
  to,
  lead,
  name,
  flags,
  meta,
  desc,
  lookups,
  readOnly,
}: {
  entryId: string;
  entityId: string;
  entityType: EntityActionTarget["type"];
  value: string;
  to?: string;
  lead?: React.ReactNode;
  name?: React.ReactNode;
  flags?: React.ReactNode;
  meta?: (string | null | undefined | false)[];
  desc?: string | null;
  lookups?: { platform: string; url: string }[];
  readOnly?: boolean;
}) {
  const navigate = useNavigate();
  const openEntityPanel = useOpenEntity();
  const clickable = !readOnly && !!to;
  // A profile link opens in the reader's own panel (⌘/Ctrl-click: the full page in a new tab); anything else navigates.
  const profile = to?.match(/^\/workbench\/([a-z_]+)\/([^/?#]+)$/);
  const open = (e: React.MouseEvent) => {
    if (profile) openEntityPanel(profile[1], profile[2], value, e);
    else navigate(to!);
  };
  const facts = (meta ?? []).filter(Boolean).join(" · ");

  return (
    <div
      className={`${styles.entityCard} ${clickable ? styles.entityCardClickable : ""}`}
      onClick={clickable ? open : undefined}
    >
      <div className={styles.rowMain}>
        {lead && <span className={styles.rowLead}>{lead}</span>}
        <span className={styles.entityName}>{name}</span>
        {flags}
        {!readOnly && (
          <span className={styles.rowMore} onClick={(e) => e.stopPropagation()}>
            <EntityActionMenu
              entity={{ id: entityId, type: entityType, value, entryId }}
              lookups={lookups ?? getPivotLinks(entityType, value).slice(0, 3)}
            />
          </span>
        )}
      </div>
      {facts && <div className={styles.rowMeta}>{facts}</div>}
      {desc && <div className={styles.rowDesc}>{desc}</div>}
    </div>
  );
}

/* ─── Copy Button ─── */

function CopyButton({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <Hint title={copied ? "Copied!" : `Copy ${value}`}>
      <button
        className={`${styles.copyBtn} ${copied ? styles.copyBtnDone : ""}`}
        onClick={handleCopy}
        aria-label={copied ? "Copied!" : `Copy ${value}`}
      >
        {copied ? <IconCheck size={14} stroke={1.75} aria-hidden /> : (
          <IconCopy size={12} stroke={2} aria-hidden />
        )}
      </button>
    </Hint>
  );
}

/* ─── AI Analysis Section ─── */
// Extracted to AIAnalysisSection.tsx for reuse on shared pages

/* ─── Accordion Section ─── */

function AccordionSection({
  title,
  count,
  loading,
  expanded,
  onToggle,
  accentClass,
  children,
}: {
  title: string;
  count: number;
  loading: boolean;
  expanded: boolean;
  onToggle: () => void;
  accentClass?: string;
  children: React.ReactNode;
}) {
  if (count === 0 && !loading) return null;

  return (
    <div className={`${styles.section} ${accentClass || ""}`}>
      <button className={styles.sectionHeader} onClick={onToggle}>
        <span className={styles.sectionTitle}>{title}</span>
        <span className={styles.sectionCount}>
          {loading ? "..." : count}
        </span>
        <span className={styles.sectionArrow}>{expanded ? <IconChevronUp size={14} stroke={1.75} aria-hidden /> : <IconChevronDown size={14} stroke={1.75} aria-hidden />}</span>
      </button>
      {expanded && (
        <div className={styles.sectionBody}>
          {loading ? (
            <div className={styles.skeletonList}>
              <div className={styles.skeletonCard} />
              <div className={styles.skeletonCard} />
              <div className={styles.skeletonCard} />
            </div>
          ) : children}
        </div>
      )}
    </div>
  );
}

/* ─── Extraction Status ─── */

const STATUS_MESSAGES: Record<string, string> = {
  ai_not_configured: "No AI provider is assigned to this task. Assign one in Settings > AI Configuration.",
  provider_error: "AI extraction failed. Check the provider settings and try again.",
  parse_error: "The AI response was in an unexpected format. Results may be incomplete.",
};

function ExtractionStatusBanner({ status, label }: { status: ExtractionStatus | undefined; label?: string }) {
  if (!status || status === "success") return null;
  return (
    <div className={styles.statusBanner}>
      {label && <strong>{label}: </strong>}
      {STATUS_MESSAGES[status] || "Extraction failed."}
    </div>
  );
}

/* ─── URL List (extracted article URLs for pivoting) ─── */

function URLList({ urls }: { urls: { url: string; context: string }[] }) {
  const [expanded, setExpanded] = useState(false);
  const visible = expanded ? urls : urls.slice(0, 10);

  return (
    <div className={styles.cardList}>
      {visible.map((u, i) => (
        <div key={i} className={styles.entityCard}>
          <div className={styles.entityCardRow}>
            <a
              href={u.url}
              target="_blank"
              rel="noopener noreferrer"
              className={`${styles.entityValue} ${styles.urlLink}`}
              title={u.context}
            >
              {u.url.length > 80 ? u.url.slice(0, 80) + "…" : u.url}
            </a>
          </div>
        </div>
      ))}
      {urls.length > 10 && (
        <button
          className={styles.lowConfidenceToggle}
          onClick={() => setExpanded(!expanded)}
        >
          {expanded ? "Show fewer" : `Show all ${urls.length} URLs`}
        </button>
      )}
    </div>
  );
}

/* ─── Observables (the IOC ledger) ─── */

const OBSERVABLE_KIND_GROUPS: Array<[string, string[]]> = [
  ["IPs", ["ipv4", "ipv6"]],
  ["Domains", ["domain"]],
  ["URLs & paths", ["url", "uri_path"]],
  ["Hashes & fingerprints", ["md5", "sha1", "sha256", "cert_fingerprint", "ja3", "ja4"]],
  ["Commands & host artifacts", ["cmdline", "registry", "path", "mutex", "named_pipe", "service_name", "scheduled_task", "user_agent", "http_header"]],
  ["Scripts", ["script"]],
  ["Emails", ["email"]],
];

function ObservableList({ payload, readOnly }: { payload: ObservableEntryPayload; readOnly?: boolean }) {
  const openEntityPanel = useOpenEntity();
  const [copiedAll, setCopiedAll] = useState<string | null>(null);
  const { items } = payload;

  const grouped = OBSERVABLE_KIND_GROUPS.map(
    ([label, kinds]) => [label, items.filter((i) => kinds.includes(i.kind))] as const,
  );
  // A kind missing from OBSERVABLE_KIND_GROUPS still renders under "Other" instead of disappearing while the header counts it.
  const knownKinds = new Set(OBSERVABLE_KIND_GROUPS.flatMap(([, kinds]) => kinds));
  const groups = [...grouped, ["Other", items.filter((i) => !knownKinds.has(i.kind))] as const].filter(
    ([, rows]) => rows.length > 0,
  );

  const copyAll = async (mode: "plain" | "defanged" | "csv" | "stix") => {
    const text =
      mode === "stix"
        ? stixBundle(items)
        : (mode === "csv"
            ? [
                "kind,value,role,confidence",
                ...items.map(
                  (i) =>
                    `${i.kind},"${i.value.replace(/"/g, '""')}",${i.role ?? ""},${i.current_confidence.toFixed(2)}`,
                ),
              ]
            : items.map((i) => (mode === "defanged" ? defangObservable(i.kind, i.value) : i.value))
          ).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopiedAll(mode);
      setTimeout(() => setCopiedAll(null), 1500);
    } catch {
      toast.error("Could not copy. The clipboard is unavailable.");
    }
  };

  return (
    <div className={styles.cardList}>
      {groups.map(([label, rows]) => (
        <div key={label}>
          <div className={styles.obsKindLabel}>
            {label} · {rows.length}
          </div>
          {rows.map((o) => (
            <div key={o.id} className={styles.entityCardRow}>
              <span
                className={`${styles.entityValue} ${styles.obsValue}`}
                title={[o.label, o.role && `role: ${o.role}`, o.evidence].filter(Boolean).join(" · ") || o.value}
                onClick={readOnly ? undefined : (e) => openEntityPanel("observable", o.id, o.value, e)}
              >
                {o.kind === "script" && o.label ? `“${o.label}” · ${o.value.slice(0, 12)}…` : o.value}
              </span>
              <span className={styles.obsConf} title={`Current confidence${o.status !== "active" ? ` · ${o.status}` : ""}`}>
                {Math.round(o.current_confidence * 100)}%
              </span>
              <span onClick={(e) => e.stopPropagation()}>
                <CopyButton value={o.value} />
              </span>
            </div>
          ))}
        </div>
      ))}
      {items.length > 0 && (
        <div className={styles.obsCopyAllRow}>
          <span className={styles.obsKindLabel}>Copy all {items.length}</span>
          {(["plain", "defanged", "csv", "stix"] as const).map((mode) => (
            <button key={mode} className={styles.obsCopyBtn} onClick={() => copyAll(mode)}>
              {copiedAll === mode ? <IconCheck size={14} stroke={1.75} aria-hidden /> : mode}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/* ─── Article intelligence metadata — plan items 3.9.6–3.9.9 ─── */

const REPORT_TYPE_LABELS: Record<string, string> = {
  news: "News",
  advisory: "Advisory",
  incident_report: "Incident Report",
  malware_analysis: "Malware Analysis",
  research: "Research",
  vendor_marketing: "Vendor Marketing",
  opinion: "Opinion",
};

function ArticleIntelCard({ entryId, readOnly }: { entryId: string; readOnly?: boolean }) {
  const { data: meta } = useEntryArticleMetadata(readOnly ? undefined : entryId);
  if (!meta) return null;
  const { report_type, victim_organizations, timeline, patch } = meta;
  const dates = [
    ["Disclosed", timeline?.disclosure_date],
    ["Compromised", timeline?.compromise_date],
    ["Patched", timeline?.patch_date],
  ].filter(([, v]) => v) as [string, string][];
  const hasPatch = patch && patch.status && patch.status !== "unknown";
  if (!report_type && !victim_organizations?.length && !dates.length && !hasPatch) return null;
  return (
    <div className={styles.articleIntel}>
      {report_type && (
        <span className={styles.articleIntelType} title="Report type">
          {REPORT_TYPE_LABELS[report_type] || report_type}
        </span>
      )}
      {hasPatch && (
        <span className={styles.articleIntelChip} title={patch.reference || undefined}>
          Patch: {patch.status}
        </span>
      )}
      {dates.map(([label, v]) => (
        <span key={label} className={styles.articleIntelChip}>{label}: {v}</span>
      ))}
      {victim_organizations?.length > 0 && (
        <span className={styles.articleIntelChip} title={victim_organizations.join(", ")}>
          Victims: {victim_organizations.slice(0, 2).join(", ")}
          {victim_organizations.length > 2 ? ` +${victim_organizations.length - 2}` : ""}
        </span>
      )}
    </div>
  );
}

/* ─── TTP List (card-based) ─── */

function TTPList({ ttps, entryId, hasExtracted, readOnly, onDownloadNavigator }: { ttps: TTP[]; entryId: string; hasExtracted: boolean; readOnly?: boolean; onDownloadNavigator?: () => void }) {

  if (!ttps.length)
    return (
      <div className={styles.placeholder}>
        <ArticleIntelCard entryId={entryId} readOnly={readOnly} />
        {hasExtracted ? "No TTPs identified." : "No extraction run yet."}
      </div>
    );

  return (
    <div className={styles.cardList}>
      {!readOnly && onDownloadNavigator && (
        <button
          className={styles.listTopBtn}
          onClick={onDownloadNavigator}
          title="Download these techniques as an ATT&CK Navigator layer (JSON)"
        >
          Download ATT&CK Navigator layer
        </button>
      )}
      <ArticleIntelCard entryId={entryId} readOnly={readOnly} />
      {ttps.map((ttp) => (
        <IntelRow
          key={ttp.id}
          entryId={entryId}
          entityId={ttp.id}
          entityType="ttp"
          value={ttp.technique_id}
          to={`/workbench/ttp/${ttp.id}`}
          lead={ttp.technique_id}
          name={ttp.technique_name}
          meta={[plainLabel(ttp.tactic)]}
          readOnly={readOnly}
        />
      ))}
    </div>
  );
}

/* ─── CVE List (card-based) ─── */

function CVEList({ cves, entryId, hasExtracted, readOnly }: { cves: CVE[]; entryId: string; hasExtracted: boolean; readOnly?: boolean }) {

  if (!cves.length)
    return (
      <div className={styles.placeholder}>
        {hasExtracted ? "No CVEs found." : "No extraction run yet."}
      </div>
    );

  return (
    <div className={styles.cardList}>
      {cves.map((cve) => {
        const facts = [
          cve.epss_score != null ? `EPSS ${(Number(cve.epss_score) * 100).toFixed(Number(cve.epss_score) < 0.1 ? 1 : 0)}%` : null,
          cve.github_poc_count || cve.metasploit_module ? "Public exploit code" : null,
          cve.exploit_status && !cve.is_kev ? "Exploited" : null,
        ];
        return (
          <IntelRow
            key={cve.id}
            entryId={entryId}
            entityId={cve.id}
            entityType="cve"
            value={cve.cve_id}
            to={`/workbench/cve/${cve.id}`}
            lead={<span className={styles.cveId}>{cve.cve_id}</span>}
            flags={
              <>
                {cve.is_kev && (
                  <Chip tone="toned" tint="var(--danger)" className={styles.kevTag} title="CISA Known Exploited Vulnerability">
                    KEV
                  </Chip>
                )}
                {(cve.cvss_score != null || cve.severity) && (
                  <Chip
                    {...severityChipProps(cve.severity)}
                    className={styles.severityBadge}
                    title={cve.severity ? `${plainLabel(cve.severity)} severity` : undefined}
                  >
                    {cve.cvss_score ?? cve.severity}
                  </Chip>
                )}
              </>
            }
            meta={facts}
            desc={cve.description}
            readOnly={readOnly}
          />
        );
      })}
    </div>
  );
}

/* ─── Actor List ─── */

function ActorList({ actors, entryId, hasExtracted, readOnly }: { actors: ThreatActor[]; entryId: string; hasExtracted: boolean; readOnly?: boolean }) {
  if (!actors.length)
    return (
      <div className={styles.placeholder}>
        {hasExtracted ? "No threat actors identified." : "No extraction run yet."}
      </div>
    );

  return (
    <div className={styles.cardList}>
      {actors.map((actor) => (
        <IntelRow
          key={actor.id}
          entryId={entryId}
          entityId={actor.id}
          entityType="threat_actor"
          value={actor.name}
          to={`/workbench/threat_actor/${actor.id}`}
          name={actor.name}
          meta={[plainLabel(actor.motivation), actor.country, akaLine(actor.aliases)]}
          readOnly={readOnly}
        />
      ))}
    </div>
  );
}

/* ─── Malware List ─── */

function MalwareList({ malware, entryId, hasExtracted, readOnly }: { malware: MalwareFamily[]; entryId: string; hasExtracted: boolean; readOnly?: boolean }) {
  if (!malware.length)
    return (
      <div className={styles.placeholder}>
        {hasExtracted ? "No malware identified." : "No extraction run yet."}
      </div>
    );

  return (
    <div className={styles.cardList}>
      {malware.map((m) => (
        <IntelRow
          key={m.id}
          entryId={entryId}
          entityId={m.id}
          entityType="malware"
          value={m.name}
          to={`/workbench/malware/${m.id}`}
          name={m.name}
          meta={[plainLabel(m.malware_type), akaLine(m.aliases)]}
          readOnly={readOnly}
        />
      ))}
    </div>
  );
}

/* ─── Sector List ─── */

/** The industries this article describes as targeted. These come from the AI's judgment, never a word match, so there is no "wrong match" control here. */
function SectorList({ sectors, entryId, hasExtracted, readOnly }: { sectors: EntrySector[]; entryId: string; hasExtracted: boolean; readOnly?: boolean }) {
  if (!sectors.length)
    return (
      <div className={styles.placeholder}>
        {hasExtracted ? "No targeted sectors identified." : "No extraction run yet."}
      </div>
    );

  return (
    <div className={styles.cardList}>
      {sectors.map((sector) => (
        <IntelRow
          key={sector.id}
          entryId={entryId}
          entityId={sector.id}
          entityType="sector"
          value={sector.name}
          to={`/workbench/sector/${sector.id}`}
          name={sector.name}
          meta={[sector.confidence ? `${plainLabel(sector.confidence)} confidence` : null]}
          readOnly={readOnly}
        />
      ))}
    </div>
  );
}

/* ─── Country List ─── */

function CountryList({ countries, entryId, hasExtracted, readOnly }: { countries: Country[]; entryId: string; hasExtracted: boolean; readOnly?: boolean }) {
  if (!countries.length)
    return (
      <div className={styles.placeholder}>
        {hasExtracted ? "No countries identified." : "No extraction run yet."}
      </div>
    );

  return (
    <div className={styles.cardList}>
      {countries.map((country) => (
        <IntelRow
          key={country.id}
          entryId={entryId}
          entityId={country.id}
          entityType="country"
          value={country.name}
          to={`/workbench/country/${country.id}`}
          lead={country.iso_code}
          name={country.name}
          meta={[country.region]}
          readOnly={readOnly}
        />
      ))}
    </div>
  );
}

/* ─── Mitigation List ─── */

function MitigationList({ mitigations, entryId, hasExtracted, readOnly }: { mitigations: Mitigation[]; entryId: string; hasExtracted: boolean; readOnly?: boolean }) {
  if (!mitigations.length)
    return (
      <div className={styles.placeholder}>
        {hasExtracted ? "No mitigations identified." : "No extraction run yet."}
      </div>
    );

  return (
    <div className={styles.cardList}>
      {mitigations.map((m) => (
        <IntelRow
          key={m.id}
          entryId={entryId}
          entityId={m.id}
          entityType="mitigation"
          value={m.name}
          lead={m.mitre_id}
          name={m.name}
          meta={[
            m.cis_controls?.length ? `CIS ${m.cis_controls.slice(0, 2).join(", ")}` : null,
            m.nist_controls?.length ? `NIST ${m.nist_controls.slice(0, 2).join(", ")}` : null,
          ]}
          desc={m.detail || m.description}
          lookups={m.mitre_url ? [{ platform: "MITRE ATT&CK", url: m.mitre_url }] : undefined}
          readOnly={readOnly}
        />
      ))}
    </div>
  );
}

/* ─── Tool List ─── */

function ToolList({ tools, entryId, hasExtracted, readOnly }: { tools: OffensiveTool[]; entryId: string; hasExtracted: boolean; readOnly?: boolean }) {
  if (!tools.length)
    return (
      <div className={styles.placeholder}>
        {hasExtracted ? "No tools identified." : "No extraction run yet."}
      </div>
    );

  return (
    <div className={styles.cardList}>
      {tools.map((tool) => (
        <IntelRow
          key={tool.id}
          entryId={entryId}
          entityId={tool.id}
          entityType="tool"
          value={tool.name}
          to={`/workbench/tool/${tool.id}`}
          name={tool.name}
          meta={[plainLabel(tool.tool_type), akaLine(tool.aliases)]}
          readOnly={readOnly}
        />
      ))}
    </div>
  );
}


/* ─── Vendor List ─── */

function VendorList({ vendors, entryId, hasExtracted, readOnly }: { vendors: Vendor[]; entryId: string; hasExtracted: boolean; readOnly?: boolean }) {
  if (!vendors.length)
    return (
      <div className={styles.placeholder}>
        {hasExtracted ? "No vendors identified." : "No extraction run yet."}
      </div>
    );

  return (
    <div className={styles.cardList}>
      {vendors.map((v) => (
        <IntelRow
          key={v.id}
          entryId={entryId}
          entityId={v.id}
          entityType="vendor"
          value={v.name}
          to={`/workbench/vendor/${v.id}`}
          name={v.name}
          meta={[plainLabel(v.vendor_type), akaLine(v.aliases)]}
          readOnly={readOnly}
        />
      ))}
    </div>
  );
}


/* ─── Product List ─── */

function ProductList({ products, entryId, hasExtracted, readOnly }: { products: Product[]; entryId: string; hasExtracted: boolean; readOnly?: boolean }) {
  if (!products.length)
    return (
      <div className={styles.placeholder}>
        {hasExtracted ? "No products identified." : "No extraction run yet."}
      </div>
    );

  return (
    <div className={styles.cardList}>
      {products.map((p) => (
        <IntelRow
          key={p.id}
          entryId={entryId}
          entityId={p.id}
          entityType="product"
          value={p.name}
          to={`/workbench/product/${p.id}`}
          name={p.name}
          meta={[p.vendor_name, plainLabel(p.product_type), akaLine(p.aliases)]}
          readOnly={readOnly}
        />
      ))}
    </div>
  );
}


/* ─── Detection Rules ─── */

export function RuleList({
  rules,
  hasExtracted,
  hasEntities,
  readOnly,
}: {
  rules: (DetectionRule | DetectionRuleListItem)[];
  hasExtracted: boolean;
  hasEntities: boolean;
  readOnly?: boolean;
}) {
  const navigate = useNavigate();
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editContent, setEditContent] = useState("");
  const [editTitle, setEditTitle] = useState("");
  const updateRule = useUpdateDetectionRule();
  const deleteRule = useDeleteDetectionRule();
  const undoableDelete = useUndoableDelete();
  const [copied, setCopied] = useState<string | null>(null);
  // The list rows are lightweight (no rule_content), so the signed-in panel fetches the full rule when a row is expanded. In readOnly mode the preloaded rules already carry rule_content.
  const { data: expandedRule } = useDetectionRule(!readOnly && expandedId ? expandedId : undefined);
  const contentOf = (rule: DetectionRule | DetectionRuleListItem): string =>
    ("rule_content" in rule && rule.rule_content) || (expandedRule?.id === rule.id ? expandedRule.rule_content : "") || "";

  if (!rules.length)
    return (
      <div className={styles.placeholder}>
        {hasEntities
          ? "No detection rules yet. Use \"Generate Rules\" in the AI panel."
          : hasExtracted
            ? "No entities to generate rules from."
            : "Extract intelligence first, then generate detection rules."}
      </div>
    );

  const ruleTypeLabels: Record<string, string> = {
    sigma: "SIGMA", splunk_spl: "Splunk SPL", crowdstrike_ql: "CrowdStrike",
    elastic_ql: "Elastic", kql: "KQL",
  };

  const handleCopy = (ruleId: string, content: string) => {
    navigator.clipboard.writeText(content);
    setCopied(ruleId);
    setTimeout(() => setCopied(null), 2000);
  };

  const handleEdit = (rule: DetectionRule | DetectionRuleListItem) => {
    setEditingId(rule.id);
    setEditContent(contentOf(rule));
    setEditTitle(rule.title);
    setExpandedId(rule.id);
  };

  const handleSave = (ruleId: string) => {
    updateRule.mutate(
      { id: ruleId, rule_content: editContent, title: editTitle },
      { onSuccess: () => setEditingId(null) }
    );
  };

  const handleDelete = (ruleId: string) => {
    undoableDelete({
      label: "Detection rule",
      key: `rule-${ruleId}`,
      onDelete: () => deleteRule.mutate(ruleId),
    });
  };

  return (
    <div className={styles.ruleList}>
      {rules.map((rule) => (
        <div key={rule.id} className={styles.ruleItem}>
          <div
            className={styles.ruleHeader}
            onClick={() => setExpandedId(expandedId === rule.id ? null : rule.id)}
          >
            <Chip tone="solid" tint="var(--accent)" className={styles.ruleTypeBadge}>
              {ruleTypeLabels[rule.rule_type] || rule.rule_type}
            </Chip>
            {editingId === rule.id ? (
              <input
                className={styles.ruleTitleInput}
                value={editTitle}
                onChange={(e) => setEditTitle(e.target.value)}
                onClick={(e) => e.stopPropagation()}
              />
            ) : (
              <span className={styles.ruleTitle}>{rule.title}</span>
            )}
            {rule.severity && (
              <Chip {...severityChipProps(rule.severity)} className={styles.severityBadge}>
                {rule.severity}
              </Chip>
            )}
            <span className={styles.sectionArrow}>
              {expandedId === rule.id ? <IconChevronUp size={14} stroke={1.75} aria-hidden /> : <IconChevronDown size={14} stroke={1.75} aria-hidden />}
            </span>
          </div>

          {expandedId === rule.id && (
            <div className={styles.ruleBody}>
              {editingId === rule.id ? (
                <textarea
                  className={styles.ruleEditor}
                  value={editContent}
                  onChange={(e) => setEditContent(e.target.value)}
                  rows={15}
                  spellCheck={false}
                />
              ) : (
                <pre className={styles.ruleCode}>{contentOf(rule)}</pre>
              )}
              <div className={styles.ruleActions}>
                {editingId === rule.id ? (
                  <>
                    <button
                      className={styles.saveBtn}
                      onClick={() => handleSave(rule.id)}
                      disabled={updateRule.isPending}
                    >
                      {updateRule.isPending ? "Saving..." : "Save"}
                    </button>
                    <button className={styles.cancelBtn} onClick={() => setEditingId(null)}>
                      Cancel
                    </button>
                  </>
                ) : (
                  <>
                    {!readOnly && (
                      <button className={styles.ruleActionBtn} onClick={() => navigate(`/workbench/rule/${rule.id}`)}>
                        View
                      </button>
                    )}
                    <button className={styles.ruleActionBtn} onClick={() => handleCopy(rule.id, contentOf(rule))}>
                      {copied === rule.id ? "Copied!" : "Copy"}
                    </button>
                    {!readOnly && (
                      <button className={styles.ruleActionBtn} onClick={() => handleEdit(rule)}>
                        Edit
                      </button>
                    )}
                    {!readOnly && (
                      <button className={styles.ruleDeleteBtn} onClick={() => handleDelete(rule.id)}>
                        Delete
                      </button>
                    )}
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
