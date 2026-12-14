import type { CopilotContext } from "@/hooks/useAI";

/** One removable item in the copilot's context bar. */
export type CopilotContextKey = "entity" | "campaign" | "entry" | "search";

/** What identifies the item under `key` in this context (so a removal applies to that item only, not to the next article or entity the user opens). Undefined when the context has no such item. */
export function contextItemId(context: CopilotContext | null, key: CopilotContextKey): string | undefined {
  if (!context) return undefined;
  switch (key) {
    case "entity":
      return context.entity_type && context.entity_id ? `${context.entity_type}:${context.entity_id}` : undefined;
    case "campaign":
      return context.campaign_id;
    case "entry":
      return context.entry_id ?? (context.entry_ids?.length ? context.entry_ids.join(",") : undefined);
    case "search":
      return context.search_query;
  }
}

/** The context with the items the user removed taken out. `route` stays: it is never shown as an item. */
export function withoutContextItems(
  context: CopilotContext | null,
  removed: ReadonlySet<string>,
): CopilotContext | null {
  if (!context || removed.size === 0) return context;
  const gone = (key: CopilotContextKey) => {
    const id = contextItemId(context, key);
    return id !== undefined && removed.has(`${key}|${id}`);
  };
  const next: CopilotContext = { ...context };
  if (gone("entity")) {
    delete next.entity_type;
    delete next.entity_id;
  }
  if (gone("campaign")) delete next.campaign_id;
  if (gone("entry")) {
    delete next.entry_id;
    delete next.entry_ids;
  }
  if (gone("search")) delete next.search_query;
  return Object.keys(next).length > 0 ? next : null;
}

/** The entry to add to the removed set for `key` in this context. */
export function removedItemKey(context: CopilotContext | null, key: CopilotContextKey): string | undefined {
  const id = contextItemId(context, key);
  return id === undefined ? undefined : `${key}|${id}`;
}
