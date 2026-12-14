/**
 * OverviewSection — one row of the Overview's single column. Closed, it is a 46px line: caret, name, count, and a digest that answers the usual question (how many, which top ones, how fresh) without opening anything. Open, the section's own components render beneath it, unchanged.
 *
 * Which rows are open is the analyst's choice, remembered per entity type in uiStore; the Brief / Everything switch in the tab bar opens them all at once.
 */
import { IconChevronRight } from "@tabler/icons-react";
import type { ReactNode } from "react";
import { Segmented } from "@/components/primitives";
import { useUIStore } from "@/stores/uiStore";
import styles from "./entityProfile.module.css";

export function OverviewSection({
  id,
  title,
  count,
  digest,
  open,
  onToggle,
  actions,
  children,
}: {
  id: string;
  title: string;
  /** Shown beside the name in mono, muted: "11", "5 sources". */
  count?: ReactNode;
  /** One line, truncated; null when the section has nothing to summarize. */
  digest?: ReactNode;
  open: boolean;
  onToggle: () => void;
  /** Controls at the right of the row's line while it is open (a section's own verbs). */
  actions?: ReactNode;
  children: ReactNode;
}) {
  const nameId = `overview-${id}`;
  const bodyId = `overview-${id}-body`;
  return (
    <section className={styles.overviewRow} aria-labelledby={nameId}>
      <div className={styles.overviewRowHead}>
        <button
          type="button"
          className={styles.overviewRowToggle}
          aria-expanded={open}
          aria-controls={bodyId}
          onClick={onToggle}
        >
          <IconChevronRight stroke={1.75} className={`${styles.overviewRowCaret} ${open ? styles.overviewRowCaretOpen : ""}`} aria-hidden />
          <span id={nameId} className={styles.overviewRowName}>
            {title}
            {count != null && count !== "" && <span className={styles.overviewRowCount}>{count}</span>}
          </span>
          {digest && <span className={styles.overviewRowDigest}>{digest}</span>}
        </button>
        {open && actions && <span className={styles.overviewRowActions}>{actions}</span>}
      </div>
      {open && (
        <div id={bodyId} className={styles.overviewRowBody}>
          {children}
        </div>
      )}
    </section>
  );
}

const DENSITY_OPTIONS = [
  { value: "brief" as const, label: "Brief", title: "Brief", hint: { body: "Only the sections you keep open." } },
  { value: "everything" as const, label: "Everything", title: "Everything", hint: { body: "Every section open." } },
];

/** The tab bar's switch for how much of the Overview is open. */
export function OverviewDensityToggle() {
  const mode = useUIStore((s) => s.profileOverviewMode);
  const setMode = useUIStore((s) => s.setProfileOverviewMode);
  return (
    <Segmented
      size="sm"
      label="How much of the Overview is open"
      options={DENSITY_OPTIONS}
      value={mode}
      onChange={setMode}
    />
  );
}
