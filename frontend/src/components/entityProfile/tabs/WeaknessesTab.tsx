import { IconChevronRight } from "@tabler/icons-react";
/**
 * WeaknessesTab — how NVD classified this CVE, and how good that classification is.
 *
 * One section per weakness assignment, with only three things in it: the weakness itself (the heading, linked), what it means (its description), and where it sits in the abstraction hierarchy (one breadcrumb line).
 *
 * Everything else is metadata on the heading line. MITRE's mapping guidance is a chip there rather than a full-width banner, because a banner reads as an alert and the guidance is a qualifier on the classification. Sibling weaknesses and an "open the profile" row are left out: the heading is already the link, and neighboring weaknesses are a question for the CWE profile, not for a reader of a single CVE.
 */
import { Chip } from "@/components/primitives";
import { useCVEWeaknesses, useCWEFamily } from "@/hooks/useIntelligence";
import type { CVEWeaknessRow } from "@/api/types";
import { AsyncStateLoading } from "@/components/AsyncState";
import styles from "../entityProfile.module.css";
import { EntityLink } from "@/components/sidePanel/entityOpen";

/** Why MITRE's guidance matters for an assignment that isn't plain "Allowed". */
const MAPPING_NOTES: Record<string, string> = {
  Prohibited:
    "MITRE marks this a prohibited mapping target. Categories and retired entries are not meant to be assigned to a CVE.",
  Discouraged:
    "MITRE discourages this id: it sits high in the abstraction hierarchy, so the classification is imprecise rather than wrong.",
  "Allowed-with-Review":
    "MITRE allows this id but asks for review. A more specific weakness may fit better.",
};

function WeaknessSection({ row }: { row: CVEWeaknessRow }) {
  // Only fetch a family for refs that resolved — the sentinels have none.
  const { data: family } = useCWEFamily(row.cwe_id ?? undefined);
  const note = row.mapping_usage ? MAPPING_NOTES[row.mapping_usage] : undefined;

  if (!row.cwe_id) {
    return (
      <div className={styles.section}>
        <div className={styles.sectionHeader}>
          {row.cwe_ref === "NVD-CWE-noinfo" ? "Unclassified by NVD" : "Classified as Other by NVD"}
        </div>
        <div className={styles.description}>
          NVD recorded <span className={styles.mono}>{row.cwe_ref}</span> instead of a weakness. The
          vulnerability is real; the classification is missing.
        </div>
      </div>
    );
  }

  return (
    <div className={styles.section}>
      <div className={styles.sectionHeader}>
        <EntityLink className={styles.familyLink} type={"cwe"} id={row.cwe_id}>
          <span className={styles.mono}>{row.cwe_ref}</span> {row.name}
        </EntityLink>
        <span
          className={styles.sectionCount}
          title={row.assigner ? `Assigned by ${row.assigner}` : undefined}
        >
          {[row.is_primary ? "primary" : "secondary", row.abstraction, row.kind === "category" ? "category" : null]
            .filter(Boolean)
            .join(" · ")}
        </span>
        {note && (
          <Chip tone="toned" tint="var(--warning)" title={note}>
            {row.mapping_usage}
          </Chip>
        )}
      </div>

      {row.description && <div className={styles.description}>{row.description}</div>}

      {family && family.lineage.length > 0 && (
        <div className={styles.tagRow}>
          {/* The hierarchy renders as one path rather than rows: root first, ending on this weakness, which is the one the reader is looking at. */}
          <span className={styles.metaLabel}>Hierarchy</span>
          {family.lineage.map((a) => (
            <span key={a.cwe_id}>
              {a.id ? (
                <EntityLink className={styles.familyLink} type="cwe" id={a.id} label={a.cwe_id} title={a.name}>
                  <span className={styles.mono}>{a.cwe_id}</span>
                </EntityLink>
              ) : (
                <span className={`${styles.familyLink} ${styles.mono}`} title={a.name}>{a.cwe_id}</span>
              )}
              <IconChevronRight className={styles.metaLabel} size={12} stroke={2} aria-hidden />
            </span>
          ))}
          <span className={styles.mono}>{row.cwe_ref}</span>
        </div>
      )}

    </div>
  );
}

export function WeaknessesTab({ entityId }: { entityId: string }) {
  const { data: rows, isLoading } = useCVEWeaknesses(entityId);

  if (isLoading) {
    return (
      <div className={styles.tabPanel}>
        <AsyncStateLoading label="Loading weaknesses…" />
      </div>
    );
  }

  if (!rows || rows.length === 0) {
    return (
      <div className={styles.tabPanel}>
        <div className={styles.section}>
          <div className={styles.sectionHeader}>Weaknesses</div>
          <div className={styles.emptySection}>
            NVD has published no weakness data for this CVE. It arrives with the NVD enrichment pass, so a
            very new CVE is often blank here for a day or two.
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className={styles.tabPanel}>
      {rows.map((r) => (
        <WeaknessSection key={r.cwe_ref} row={r} />
      ))}
    </div>
  );
}
