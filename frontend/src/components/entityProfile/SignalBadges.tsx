/** SignalBadges: the per-type signal chips in the profile header. Badges with an `editKey` can be clicked to edit in place (an empty value renders a ghost chip with the placeholder). Country badges link to the country profile when the country id can be resolved, with a pencil beside the link that opens the editor; targeted-sector badges link to the sector profile. */
import { useState } from "react";
import type { EntitySearchResult } from "@/api/types";
import type { EntityType } from "@/stores/intelStore";
import { InlineEditField } from "@/components/InlineEditField";
import type { EntityProvenance } from "@/hooks/useEntityProvenance";
import type { BadgeSpec, BadgeTone } from "./entityProfileConfig";
import { FieldProvenance } from "./FieldProvenance";
import styles from "./entityProfile.module.css";

const TONE_CLASS: Record<BadgeTone, string> = {
  critical: styles.toneCritical,
  high: styles.toneHigh,
  medium: styles.toneMedium,
  low: styles.toneLow,
  info: styles.toneInfo,
  neutral: styles.toneNeutral,
  success: styles.toneSuccess,
  danger: styles.toneDanger,
};

interface RelatedCountry {
  id: string;
  name?: string;
}

export function SignalBadges({
  badges,
  entity,
  relatedCountries = [],
  provenance,
  onUpdateField,
  onOpenEntity,
  onOpenArticle,
}: {
  badges: BadgeSpec[];
  entity?: EntitySearchResult;
  relatedCountries?: RelatedCountry[];
  /** Field-level provenance for this entity; adds a "who says so" marker to every badge that represents a field. */
  provenance?: EntityProvenance;
  onUpdateField?: (field: string, value: string | string[]) => void;
  onOpenEntity?: (type: EntityType, id: string, label?: string) => void;
  onOpenArticle?: (entryId: string) => void;
}) {
  // Key of the linked country badge currently swapped for its editor.
  const [editingKey, setEditingKey] = useState<string | null>(null);
  const visible = badges.filter((b) => b.label || (b.editKey && onUpdateField));
  if (!visible.length) return null;

  /** Marker for a badge that stands for a field, or nothing when it doesn't. */
  const sources = (b: BadgeSpec) => {
    const key = b.provenanceKey ?? b.editKey;
    if (!key || !provenance) return null;
    return (
      <FieldProvenance
        label={b.provenanceLabel || b.title || key}
        bucket={provenance.fields[key]}
        unsourced={provenance.unsourced_fields.includes(key)}
        onOpenArticle={onOpenArticle}
      />
    );
  };

  return (
    <span className={styles.badges}>
      {visible.map((b, i) => {
        const key = `${b.editKey || b.label}-${i}`;
        const cls = `${styles.signalBadge} ${TONE_CLASS[b.tone]}${b.label ? "" : ` ${styles.signalBadgeGhost}`}`;

        // Country badges become a link to the country profile when the country id can be resolved, with a pencil that swaps in the inline editor; otherwise fall through to the editor so the value can still be set.
        if (b.editKind === "country" && b.label && entity && onOpenEntity && editingKey !== key) {
          const countryId =
            entity.origin_country_id ??
            entity.country_id ??
            relatedCountries.find((c) => c.name?.toLowerCase() === entity.country?.toLowerCase())?.id ??
            null;
          if (countryId) {
            return (
              <span key={key} className={styles.badgeWithSources}>
                <button
                  className={`${cls} ${styles.signalBadgeLink}`}
                  title={`${b.title || "Country"}: open profile`}
                  onClick={() => onOpenEntity("country", countryId, b.label)}
                >
                  {b.label}
                </button>
                {b.editKey && onUpdateField && (
                  <button
                    type="button"
                    className={styles.badgeEditButton}
                    title={`Edit ${(b.title || "country").toLowerCase()}`}
                    aria-label={`Edit ${(b.title || "country").toLowerCase()}`}
                    onClick={() => setEditingKey(key)}
                  >
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z" />
                    </svg>
                  </button>
                )}
                {sources(b)}
              </span>
            );
          }
        }

        // Targeted-sector chips open the sector profile. The route resolves the display label ("Financial Services") to the entity, so no id lookup is needed here; a legacy free-text value that is not a sector shows a 404 on the profile instead of rendering as a chip that does nothing.
        if (b.editKind === "sector" && b.label && onOpenEntity) {
          return (
            <span key={key} className={styles.badgeWithSources}>
              <button
                className={`${cls} ${styles.signalBadgeLink}`}
                title={`${b.title || "Targeted sector"}: open profile`}
                onClick={() => onOpenEntity("sector", b.label, b.label)}
              >
                {b.label}
              </button>
              {sources(b)}
            </span>
          );
        }

        if (b.editKey && onUpdateField) {
          return (
            <span key={key} className={styles.badgeWithSources}>
              <span className={`${cls} ${styles.signalBadgeEditable}`} title={b.title}>
                <InlineEditField
                  value={b.editValue ?? b.label}
                  displayValue={b.label}
                  placeholder={b.placeholder || `set ${(b.title || b.editKey).toLowerCase()}`}
                  onSave={(v) => onUpdateField(b.editKey!, v)}
                  startEditing={editingKey === key}
                  onDone={editingKey === key ? () => setEditingKey(null) : undefined}
                />
              </span>
              {sources(b)}
            </span>
          );
        }

        return (
          <span key={key} className={styles.badgeWithSources}>
            <span className={cls} title={b.title}>
              {b.label}
            </span>
            {sources(b)}
          </span>
        );
      })}
    </span>
  );
}
