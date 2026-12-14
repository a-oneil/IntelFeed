import { IconChevronLeft, IconChevronRight } from "@tabler/icons-react";
import styles from "./ReaderNav.module.css";

import { Hint } from "@/components/primitives";
interface ReaderNavProps {
  /** 0-based place in the list, or -1 when what's open isn't in it (docked in the workbench, or dropped from a Hide Read list). */
  index: number;
  total: number;
  hasPrev: boolean;
  hasNext: boolean;
  onPrev: () => void;
  onNext: () => void;
  /** What is being counted when it isn't the list, e.g. "unread": shown after the total, and the hints then name it instead of the list's j / k keys. */
  unit?: string;
}

/** The reader bar's ‹ 7 / 100 › control, shared by the article reader and the story reader so both step through the same list the same way. */
export function ReaderNav({ index, total, hasPrev, hasNext, onPrev, onNext, unit }: ReaderNavProps) {
  const prevTitle = unit ? `Previous ${unit} article in this story` : "Previous";
  const nextTitle = unit ? `Next ${unit} article in this story` : "Next";
  return (
    <div className={styles.nav}>
      <Hint title={prevTitle} aside={unit ? undefined : <kbd>k</kbd>}>
        <button className={styles.navBtn} onClick={onPrev} disabled={!hasPrev} aria-label={prevTitle}>
          <IconChevronLeft size={16} stroke={1.75} aria-hidden />
        </button>
      </Hint>
      {/* Opened from outside the list (a link, a search, docked in the workbench), the article has no place in it, so no counter. */}
      {index >= 0 && (
        <span className={styles.position}>
          {index + 1} of {total}
          {unit ? ` ${unit}` : ""}
        </span>
      )}
      <Hint title={nextTitle} aside={unit ? undefined : <kbd>j</kbd>}>
        <button className={styles.navBtn} onClick={onNext} disabled={!hasNext} aria-label={nextTitle}>
          <IconChevronRight size={16} stroke={1.75} aria-hidden />
        </button>
      </Hint>
    </div>
  );
}
