import { IconX } from "@tabler/icons-react";
import { Chip, Hint } from "@/components/primitives";
import { getEntityCssVar, getEntityLabel } from "@/utils/entityTheme";
import type { CopilotContext } from "@/hooks/useAI";
import type { EntitySearchResult } from "@/api/types";
import { usePivot } from "@/hooks/useCorrelation";
import { useEntry } from "@/hooks/useEntries";
import { useCampaign } from "@/hooks/useCampaigns";
import type { CopilotContextKey } from "@/utils/copilotContext";
import styles from "./ContextPill.module.css";

interface ContextPillProps {
  context: CopilotContext;
  /** Names already known (from an "Ask Copilot" seed), keyed by the item they describe. Items without one are looked up. */
  labels?: { entry?: string; entity?: string; campaign?: string };
  /** Remove one item from the context. */
  onRemove: (key: CopilotContextKey) => void;
  /** Remove all of it for this thread. */
  onDismiss: () => void;
}

interface Pill {
  key: CopilotContextKey;
  label: string;
  value: string;
  color?: string;
}

/** Display name for a pivot entity, across types. */
function entityName(e: EntitySearchResult | undefined): string | undefined {
  if (!e) return undefined;
  if (e.cwe_id) return e.name && e.name !== e.cwe_id ? `${e.cwe_id} ${e.name}` : e.cwe_id;
  if (e.technique_id) {
    return e.technique_name && e.technique_name !== e.technique_id
      ? `${e.technique_id} ${e.technique_name}`
      : e.technique_id;
  }
  return e.name || e.cve_id || e.value || undefined;
}

/** The name to show while a lookup runs, once it is done, or (only if it failed) the id. */
function shown(name: string | undefined, loading: boolean, id: string): string {
  if (name) return name;
  return loading ? "Loading…" : id;
}

/** Renders the current context as removable pills, by name, so the user can see (and drop) what the copilot is grounded on. */
export function ContextPill({ context, labels, onRemove, onDismiss }: ContextPillProps) {
  const entityType = context.entity_id ? context.entity_type : undefined;
  const entityId = entityType && !labels?.entity ? context.entity_id : undefined;
  const entryId = context.entry_id && !labels?.entry ? context.entry_id : null;
  const campaignId = context.campaign_id && !labels?.campaign ? context.campaign_id : undefined;

  // The same query keys the profile page, reader and campaign page use, so on those pages the names come from cache.
  const pivot = usePivot(entityType, entityId);
  const entry = useEntry(entryId);
  const campaign = useCampaign(campaignId);

  const pills: Pill[] = [];

  if (context.entity_type && context.entity_id) {
    pills.push({
      key: "entity",
      label: getEntityLabel(context.entity_type),
      value: shown(labels?.entity || entityName(pivot.data?.entity), pivot.isLoading, context.entity_id),
      color: getEntityCssVar(context.entity_type),
    });
  }
  if (context.campaign_id) {
    pills.push({
      key: "campaign",
      label: "Campaign",
      value: shown(labels?.campaign || campaign.data?.name, campaign.isLoading, context.campaign_id),
      color: "var(--entity-campaign)",
    });
  }
  if (context.entry_id) {
    pills.push({
      key: "entry",
      label: "Entry",
      value: shown(labels?.entry || entry.data?.title, entry.isLoading, context.entry_id),
    });
  } else if (context.entry_ids?.length) {
    const n = context.entry_ids.length;
    pills.push({ key: "entry", label: "Entries", value: `${n} selected` });
  }
  if (context.search_query) {
    pills.push({ key: "search", label: "Search", value: context.search_query });
  }

  if (pills.length === 0) return null;

  return (
    <div className={styles.bar}>
      <span className={styles.prefix}>Context</span>
      {pills.map((p) => (
        <Chip
          key={p.key}
          pill
          tone={p.color ? "toned" : "default"}
          tint={p.color}
          title={`${p.label}: ${p.value}`}
        >
          {p.color && (
            <span className={styles.dot} style={{ backgroundColor: p.color }} />
          )}
          <span className={styles.pillLabel}>{p.label}:</span>
          <span className={styles.pillValue}>{p.value}</span>
          <Hint title={`Remove ${p.label.toLowerCase()}`}>
            <button
              type="button"
              className={styles.remove}
              onClick={() => onRemove(p.key)}
              aria-label={`Remove ${p.label.toLowerCase()} from context`}
            >
              <IconX size={12} stroke={2} aria-hidden />
            </button>
          </Hint>
        </Chip>
      ))}
      <Hint title="Ignore context for this thread"><button
        className={styles.dismiss}
        onClick={onDismiss}

        aria-label="Dismiss context"
      >
        <IconX size={16} stroke={1.75} aria-hidden />
      </button></Hint>
    </div>
  );
}
