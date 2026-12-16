import { useMemo } from "react";
import { useLocation, useParams } from "react-router-dom";
import { useUIStore } from "@/stores/uiStore";
import { useIntelStore } from "@/stores/intelStore";
import type { CopilotContext } from "@/hooks/useAI";

/** Route slugs are the canonical entity_type since the 2026-08 vocabulary unification, so no translation table is needed. */

/** Extracts an entity slug + id from a workbench-style pathname. Handles routes like `/workbench/threat_actor/<id>` and `/intelligence/malware/<id>`. Returns null for the campaign slug (handled separately as campaign_id) and non-entity paths. */
export function parseEntityFromPath(pathname: string): { slug: string; id: string } | null {
  const match = pathname.match(
    /\/(actor|threat_actor|malware|cve|ttp|country|sector|tool|mitigation|vendor|product)\/([^/?#]+)/,
  );
  if (!match) return null;
  return { slug: match[1], id: decodeURIComponent(match[2]) };
}

export function parseCampaignFromPath(pathname: string): string | null {
  const match = pathname.match(/\/campaign\/([^/?#]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

/**
 * Assembles the ambient `context` object for a copilot request from the current route + UI/intel store state. Sources, in priority order per field:
 *   - entry_id: uiStore.selectedEntryId
 *   - entity_type/entity_id: the URL entity slug (preferred, always fresh on navigation), falling back to intelStore.selectedEntityType/Id
 *   - campaign_id: the URL campaign slug
 *   - search_query: uiStore.headerSearchQuery / intelStore.workspaceSearchQuery
 *   - route: the current pathname
 *
 * Returns null when no context is available so the request body sends an explicit null (per the frozen contract).
 */
export function useCopilotContext(): CopilotContext | null {
  const location = useLocation();
  const params = useParams();

  const selectedEntryId = useUIStore((s) => s.selectedEntryId);
  const headerSearchQuery = useUIStore((s) => s.headerSearchQuery);
  const selectedEntityType = useIntelStore((s) => s.selectedEntityType);
  const selectedEntityId = useIntelStore((s) => s.selectedEntityId);
  const workspaceSearchQuery = useIntelStore((s) => s.workspaceSearchQuery);
  // What's open on the right: a profile in the side panel, an article docked beside a workbench page, or a second article docked beside the one open in the feed reader. They are part of what the user is looking at, so they are part of the context.
  const panelTop = useUIStore((s) => s.sidePanelStack[s.sidePanelStack.length - 1]);
  // Profiles shown in an article reader's own Intel tab (the reader keeps its own panel rather than the app's).
  const readerPanelEntities = useUIStore((s) => s.readerPanelEntities);
  const storyDockEntryId = useUIStore((s) => s.storyDockEntryId);
  const workbenchReaderEntryId = useIntelStore((s) => s.workbenchReaderEntryId);

  const pathname = location.pathname;
  const routeId = params.id;

  return useMemo(() => {
    const context: CopilotContext = {};

    const entries = [
      selectedEntryId,
      storyDockEntryId,
      pathname.startsWith("/workbench") ? workbenchReaderEntryId : null,
    ].filter((id, i, all): id is string => !!id && all.indexOf(id) === i);
    if (entries.length === 1) context.entry_id = entries[0];
    else if (entries.length > 1) context.entry_ids = entries;

    // Prefer the entity encoded in the URL, since it always reflects the page the user is actually on. Fall back to the intel store's selected entity.
    const fromPath = parseEntityFromPath(pathname);
    if (fromPath) {
      const entityType = fromPath.slug;
      if (entityType) {
        context.entity_type = entityType;
        context.entity_id = routeId ?? fromPath.id;
      }
    } else if (selectedEntityType && selectedEntityId) {
      context.entity_type = selectedEntityType;
      context.entity_id = selectedEntityId;
    }

    const panelEntities = [
      ...(panelTop?.kind === "entity" ? [{ entity_type: panelTop.type as string, entity_id: panelTop.id }] : []),
      ...Object.values(readerPanelEntities).map((e) => ({ entity_type: e.type, entity_id: e.id })),
    ];
    for (const e of panelEntities) {
      const same = (o: { entity_type?: string; entity_id?: string }) => o.entity_type === e.entity_type && o.entity_id === e.entity_id;
      if (!context.entity_id) {
        context.entity_type = e.entity_type;
        context.entity_id = e.entity_id;
      } else if (!same(context) && !(context.extra_entities ?? []).some(same)) {
        context.extra_entities = [...(context.extra_entities ?? []), e];
      }
    }

    const campaignId = parseCampaignFromPath(pathname);
    if (campaignId) context.campaign_id = campaignId;

    const searchQuery = (headerSearchQuery || workspaceSearchQuery || "").trim();
    if (searchQuery) context.search_query = searchQuery;

    if (pathname) context.route = pathname;

    return Object.keys(context).length > 0 ? context : null;
  }, [
    pathname,
    routeId,
    selectedEntryId,
    headerSearchQuery,
    selectedEntityType,
    selectedEntityId,
    workspaceSearchQuery,
    panelTop,
    readerPanelEntities,
    storyDockEntryId,
    workbenchReaderEntryId,
  ]);
}
