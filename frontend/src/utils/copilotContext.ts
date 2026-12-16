import type { CopilotContext } from "@/hooks/useAI";

/** The kinds of item the copilot's context bar shows. */
export type CopilotContextKind = "entity" | "campaign" | "entry" | "search";

/** One item in the copilot's context: an article, entity, campaign or search. A context can hold several articles, entities and campaigns ("Add this page" adds the page to what is there) but one search. */
export interface ContextItem {
  kind: CopilotContextKind;
  /** Stable per item, so removing it hides that item only, not the next article or entity the user opens. */
  key: string;
  /** The article / campaign id, or the search text. */
  id: string;
  entityType?: string;
}

/** The items in a context, in the order the bar shows them: entities, campaigns, articles, search. */
export function contextItems(context: CopilotContext | null): ContextItem[] {
  if (!context) return [];
  const items: ContextItem[] = [];
  const entities = [
    ...(context.entity_type && context.entity_id ? [{ entity_type: context.entity_type, entity_id: context.entity_id }] : []),
    ...(context.extra_entities ?? []),
  ];
  for (const e of entities) {
    items.push({ kind: "entity", key: `entity|${e.entity_type}:${e.entity_id}`, id: e.entity_id, entityType: e.entity_type });
  }
  for (const id of [...(context.campaign_id ? [context.campaign_id] : []), ...(context.extra_campaign_ids ?? [])]) {
    items.push({ kind: "campaign", key: `campaign|${id}`, id });
  }
  for (const id of context.entry_id ? [context.entry_id] : (context.entry_ids ?? [])) {
    items.push({ kind: "entry", key: `entry|${id}`, id });
  }
  if (context.search_query) items.push({ kind: "search", key: `search|${context.search_query}`, id: context.search_query });
  // A context assembled by hand could repeat an item; show and send it once.
  return items.filter((it, i) => items.findIndex((o) => o.key === it.key) === i);
}

/** Rebuild a context from items, keeping `rest` (route, doc_slug, read_only). One article goes out as `entry_id`, several as `entry_ids`; the first entity and campaign use the single fields and the rest the `extra_` lists, which the backend reads the same way. */
function withItems(rest: CopilotContext, items: ContextItem[]): CopilotContext | null {
  const next: CopilotContext = { ...rest };
  for (const k of ["entry_id", "entry_ids", "entity_type", "entity_id", "extra_entities", "campaign_id", "extra_campaign_ids", "search_query"] as const) {
    delete next[k];
  }
  const entities = items.filter((i) => i.kind === "entity");
  if (entities.length) {
    next.entity_type = entities[0].entityType;
    next.entity_id = entities[0].id;
    if (entities.length > 1) next.extra_entities = entities.slice(1).map((e) => ({ entity_type: e.entityType!, entity_id: e.id }));
  }
  const campaigns = items.filter((i) => i.kind === "campaign");
  if (campaigns.length) {
    next.campaign_id = campaigns[0].id;
    if (campaigns.length > 1) next.extra_campaign_ids = campaigns.slice(1).map((c) => c.id);
  }
  const entries = items.filter((i) => i.kind === "entry");
  if (entries.length === 1) next.entry_id = entries[0].id;
  else if (entries.length > 1) next.entry_ids = entries.map((e) => e.id);
  const search = items.find((i) => i.kind === "search");
  if (search) next.search_query = search.id;
  return Object.keys(next).length > 0 ? next : null;
}

/** The context with the items the user removed (by `ContextItem.key`) taken out. `route` stays: it is never shown as an item. */
export function withoutContextItems(context: CopilotContext | null, removed: ReadonlySet<string>): CopilotContext | null {
  if (!context || removed.size === 0) return context;
  const items = contextItems(context);
  const kept = items.filter((i) => !removed.has(i.key));
  if (kept.length === items.length) return context;
  return withItems(context, kept);
}

/** Items on `page` that `context` doesn't have. "Add this page" is offered when there are any. */
export function itemsMissingFrom(context: CopilotContext | null, page: CopilotContext | null): ContextItem[] {
  const have = new Set(contextItems(context).map((i) => i.key));
  return contextItems(page).filter((i) => !have.has(i.key));
}

/** `base` with the page's items added (not swapped): the page's articles, entities and campaigns join the ones already there. A search is one at a time, so the page's search replaces the old one. The route becomes the page's. */
export function mergePageContext(base: CopilotContext, page: CopilotContext): CopilotContext {
  const pageItems = contextItems(page);
  const pageHasSearch = pageItems.some((i) => i.kind === "search");
  const kept = contextItems(base).filter((i) => !(pageHasSearch && i.kind === "search"));
  const keptKeys = new Set(kept.map((i) => i.key));
  const added = pageItems.filter((i) => !keptKeys.has(i.key));
  const merged = withItems({ ...base, ...(page.route ? { route: page.route } : {}) }, [...kept, ...added]);
  return merged ?? { ...base };
}
