import { IconPlus, IconX } from "@tabler/icons-react";
import { Chip, Hint } from "@/components/primitives";
import { getEntityCssVar, getEntityLabel } from "@/utils/entityTheme";
import type { CopilotContext } from "@/hooks/useAI";
import type { EntitySearchResult } from "@/api/types";
import { usePivot } from "@/hooks/useCorrelation";
import { useEntry } from "@/hooks/useEntries";
import { useCampaign } from "@/hooks/useCampaigns";
import { contextItems, type ContextItem } from "@/utils/copilotContext";
import styles from "./ContextPill.module.css";

interface ContextPillProps {
  context: CopilotContext;
  /** Names already known (from an "Ask Copilot" seed) for the first item of each kind. Items without one are looked up. */
  labels?: { entry?: string; entity?: string; campaign?: string };
  /** Remove one item (by `ContextItem.key`). */
  onRemove: (itemKey: string) => void;
  /** Remove all of it for this thread. */
  onDismiss: () => void;
  /** Add what the user is looking at (the page and its side panel) to the context. Passed only when that adds something. */
  onAddPage?: () => void;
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

/** One item's chip. Each looks up its own name (the same query keys the profile page, reader and campaign page use, so on those pages it comes from cache), which lets the bar show any number of articles, entities and campaigns by name. */
function ContextChip({ item, known, onRemove }: { item: ContextItem; known?: string; onRemove: (key: string) => void }) {
  const lookup = !known;
  const pivot = usePivot(item.kind === "entity" && lookup ? item.entityType : undefined, item.kind === "entity" && lookup ? item.id : undefined);
  const entry = useEntry(item.kind === "entry" && lookup ? item.id : null);
  const campaign = useCampaign(item.kind === "campaign" && lookup ? item.id : undefined);

  let label: string;
  let value: string;
  let color: string | undefined;
  switch (item.kind) {
    case "entity":
      label = getEntityLabel(item.entityType ?? "");
      value = shown(known || entityName(pivot.data?.entity), pivot.isLoading, item.id);
      color = getEntityCssVar(item.entityType ?? "");
      break;
    case "campaign":
      label = "Campaign";
      value = shown(known || campaign.data?.name, campaign.isLoading, item.id);
      color = "var(--entity-campaign)";
      break;
    case "entry":
      label = "Article";
      value = shown(known || entry.data?.title, entry.isLoading, item.id);
      break;
    default:
      label = "Search";
      value = item.id;
  }

  return (
    <Chip className={styles.pill} pill tone={color ? "toned" : "default"} tint={color}>
      {color && <span className={styles.dot} style={{ backgroundColor: color }} />}
      <span className={styles.pillLabel}>{label}:</span>
      <span className={styles.pillValue} title={`${label}: ${value}`}>
        {value}
      </span>
      <Hint title={`Remove ${label.toLowerCase()}`}>
        <button
          type="button"
          className={styles.remove}
          onClick={() => onRemove(item.key)}
          aria-label={`Remove ${label.toLowerCase()} ${value} from context`}
        >
          <IconX size={12} stroke={2} aria-hidden />
        </button>
      </Hint>
    </Chip>
  );
}

/** Renders the current context as removable chips, by name, so the user can see (and drop) what the copilot is grounded on. */
export function ContextPill({ context, labels, onRemove, onDismiss, onAddPage }: ContextPillProps) {
  const items = contextItems(context);
  if (items.length === 0 && !onAddPage) return null;
  // A seed's label names the first item of its kind only.
  const knownFor = (item: ContextItem, index: number) => {
    const firstOfKind = items.findIndex((i) => i.kind === item.kind) === index;
    if (!firstOfKind) return undefined;
    return item.kind === "entity" ? labels?.entity : item.kind === "entry" ? labels?.entry : item.kind === "campaign" ? labels?.campaign : undefined;
  };

  return (
    <div className={styles.bar}>
      <span className={styles.prefix}>Context</span>
      {/* Chips wrap inside their own column, so a second line lines up with the first chip rather than under the label. */}
      <div className={styles.chips}>
        {items.map((item, i) => (
          <ContextChip key={item.key} item={item} known={knownFor(item, i)} onRemove={onRemove} />
        ))}
        {items.length === 0 && <span className={styles.none}>None</span>}
      </div>
      <div className={styles.actions}>
        {onAddPage && (
          <Hint title="Add this page" body="Adds what you have open, including the side panel, to what the copilot already uses.">
            <button type="button" className={styles.action} onClick={onAddPage}>
              <IconPlus size={12} stroke={2} aria-hidden />
              Add this page
            </button>
          </Hint>
        )}
        {/* A text button, not another ✕: under the panel's close button a third ✕ read as "close". */}
        {items.length > 0 && (
          <Hint title="Ignore context" body="The copilot stops using the page you're on for the rest of this conversation.">
            <button type="button" className={styles.action} onClick={onDismiss}>
              Ignore
            </button>
          </Hint>
        )}
      </div>
    </div>
  );
}
