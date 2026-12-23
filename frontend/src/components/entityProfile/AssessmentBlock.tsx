/** AssessmentBlock — the entity description shown as a prominent, analyst-editable narrative with an AI refresh. The Overview's opening module; the key facts follow it, then LatestDevelopments (dated items from the What's-New engine, exported below). */
import { IconChevronDown, IconChevronUp, IconPlayerPlayFilled, IconRefresh } from "@tabler/icons-react";
import { useState } from "react";
import { toast } from "sonner";
import { InlineEditField } from "@/components/InlineEditField";
import { useGenerateEntitySummary } from "@/hooks/useEntityProfile";
import { useEntityProvenance } from "@/hooks/useEntityProvenance";
import { useTts } from "@/hooks/useTts";
import type { WhatsNewItem } from "@/hooks/useEngine";
import { formatDate } from "@/utils/formatDate";
import type { EntityType } from "@/stores/intelStore";
import type { EntitySearchResult } from "@/api/types";
import { FieldProvenance } from "./FieldProvenance";
import styles from "./entityProfile.module.css";
import { useIsVisitor } from "@/stores/authStore";
import { EntityLink } from "@/components/sidePanel/entityOpen";

const DEVELOPMENTS_LIMIT = 4;
/** Past this, the prose starts folded to its opening lines with a toggle: the first few sentences are the bottom line, and the history behind them should not push the facts and lenses off the first screen. */
const FOLD_AT_CHARS = 480;

const SIGNAL_LABELS: Record<string, string> = {
  novel_entity: "new",
  new_cve: "new",
  entity_resurgence: "resurfaced",
  new_pairing: "new pairing",
  scoop: "scoop",
  kev_added: "KEV",
  epss_jump: "EPSS jump",
  epss_high: "high EPSS",
  weaponized_poc: "weaponized PoC",
  under_reported: "under-reported",
};

export function AssessmentBlock({
  entityType,
  entityId,
  entity,
  editable,
  onUpdateField,
  onOpenArticle,
}: {
  entityType: EntityType;
  entityId: string;
  entity: EntitySearchResult;
  editable: boolean;
  onUpdateField: (field: string, value: string | string[]) => void;
  onOpenArticle: (entryId: string) => void;
}) {
  // Visitors read the saved assessment; read-aloud for it would have to make new audio.
  const isVisitor = useIsVisitor();
  const runAI = useGenerateEntitySummary();
  const { start: startTts, isPreparing: ttsPreparing } = useTts();
  // Shares the profile header's request — TanStack dedupes on the query key.
  const { data: provenance } = useEntityProvenance(entityType, entityId);

  const displayName = entity.name || entity.cve_id || entity.technique_name || "assessment";
  const listen = () => {
    startTts({
      source: "entity",
      id: entityId,
      entityType,
      track: { entryId: "", title: `${displayName}: assessment`, feedTitle: "IntelFeed briefing" },
    });
  };

  const refresh = () => {
    runAI.mutate(
      { entityType, entityId },
      {
        onSuccess: () => toast.success("Assessment refreshed from recent reporting"),
        onError: (err: unknown) =>
          toast.error(
            (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
              "Could not refresh the assessment",
          ),
      },
    );
  };

  const foldable = (entity.description?.length ?? 0) > FOLD_AT_CHARS;
  const [unfolded, setUnfolded] = useState(false);
  const folded = foldable && !unfolded;

  return (
    <div className={styles.assessment}>
      <div className={styles.assessmentHead}>
        <span className={styles.assessmentTitle}>Assessment</span>
        {provenance && (
          <FieldProvenance
            label="Assessment"
            bucket={provenance.fields.description}
            unsourced={provenance.unsourced_fields.includes("description")}
            onOpenArticle={onOpenArticle}
          />
        )}
        {entity.description && !isVisitor && (
          <button
            className={styles.assessmentListen}
            onClick={listen}
            disabled={ttsPreparing}
            title="Read this assessment aloud"
          >
            {ttsPreparing ? "Preparing…" : <><IconPlayerPlayFilled size={12} aria-hidden />{" Listen"}</>}
          </button>
        )}
        {editable && (
          <button
            className={styles.assessmentRefresh}
            onClick={refresh}
            disabled={runAI.isPending}
            title="Regenerate from linked articles and relationships with your assigned AI model. The result is saved as the description."
          >
            {runAI.isPending ? "Refreshing…" : <><IconRefresh size={12} stroke={2} aria-hidden />{" AI refresh"}</>}
          </button>
        )}
      </div>

      {/* The fold clips the body, so it opens when focus lands inside: the textarea InlineEditField focuses when editing begins, or a link an analyst tabs to — nothing stays hidden under the mask. */}
      <div
        className={`${styles.assessmentBody} ${folded ? styles.assessmentFolded : ""}`}
        onFocusCapture={() => {
          if (folded) setUnfolded(true);
        }}
      >
        <InlineEditField
          value={entity.description || ""}
          placeholder={editable ? "No assessment yet. Write one, or use AI refresh to draft one from recent reporting." : "No assessment yet"}
          multiline
          renderMarkdown
          linkEntities
          excludeEntityId={entity.id}
          onSave={(v) => onUpdateField("description", v)}
        />
      </div>
      {foldable && (
        <button
          type="button"
          className={styles.assessmentFoldToggle}
          onClick={() => setUnfolded((u) => !u)}
          aria-expanded={unfolded}
        >
          {unfolded ? "Show less" : "Read the full assessment"}{" "}
          <span className="caret-glyph">{unfolded ? <IconChevronUp size={14} stroke={1.75} aria-hidden /> : <IconChevronDown size={14} stroke={1.75} aria-hidden />}</span>
        </button>
      )}

      {(() => {
        // Plain-language provenance under the prose: when the assessment was drafted and from how many sources — the popover lists the sources.
        const bucket = provenance?.fields?.description;
        if (!entity.description || !bucket?.claims?.length) return null;
        const ai = bucket.claims.filter((c) => c.source_kind === "ai_assessment" || c.source_kind === "ai_extraction");
        const latest = [...(ai.length ? ai : bucket.claims)].sort(
          (x, y) => new Date(y.last_asserted_at ?? 0).getTime() - new Date(x.last_asserted_at ?? 0).getTime(),
        )[0];
        const when = latest?.last_asserted_at ? formatDate(latest.last_asserted_at) : null;
        const n = bucket.claims.length;
        return (
          <div className={styles.assessmentProvLine}>
            {ai.length ? "Written by AI" : "Last updated"}
            {when ? ` on ${when}` : ""} from {n} source{n === 1 ? "" : "s"}
          </div>
        );
      })()}

    </div>
  );
}

/** A dated line under What changed that is not a What's-New signal (an actor's latest leak-site victim). */
export interface DevelopmentNote {
  key: string;
  date: string | null;
  text: string;
  tag: string;
}

/** What changed: dated What's-New items, each opening its article, merged with any `notes` by date, newest first. */
export function LatestDevelopments({
  whatsNew,
  notes = [],
  onOpenArticle,
}: {
  whatsNew: WhatsNewItem[];
  notes?: DevelopmentNote[];
  onOpenArticle: (entryId: string) => void;
}) {
  const rows = [
    ...whatsNew.slice(0, DEVELOPMENTS_LIMIT).map((item, i) => ({ key: `${item.signal_type}:${i}`, date: item.published_at, item })),
    ...notes.map((note) => ({ key: note.key, date: note.date, note })),
  ].sort((a, b) => (b.date ?? "").localeCompare(a.date ?? ""));
  if (rows.length === 0) return null;
  return (
    <div className={styles.developments}>
      <span className={styles.sectionLabel}>What changed</span>
      {rows.map((row) => (
        <div key={row.key} className={styles.development}>
          <span className={styles.developmentDate}>{row.date ? formatDate(row.date) : "—"}</span>
          {"item" in row ? (
            <span className={styles.developmentText}>
              <button className={styles.developmentLink} onClick={() => onOpenArticle(row.item.entry_id)}>
                {row.item.explanation || row.item.entry_title}
              </button>
              {row.item.subject?.id && (
                <EntityLink
                  className={styles.developmentSubject}
                  type={row.item.subject.type} id={row.item.subject.id}
                >
                  {row.item.subject.name}
                </EntityLink>
              )}
              <span className={styles.developmentTag}>
                {SIGNAL_LABELS[row.item.signal_type] || row.item.signal_type.replace(/_/g, " ")}
              </span>
            </span>
          ) : (
            <span className={styles.developmentText}>
              {row.note.text}
              <span className={styles.developmentTag}>{row.note.tag}</span>
            </span>
          )}
        </div>
      ))}
    </div>
  );
}
