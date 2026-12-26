import { IconStack2 } from "@tabler/icons-react";
import { Hint } from "@/components/primitives";
import type { StoryThread } from "@/api/types";
import { storyUnread } from "@/utils/threads";
import { formatAge, formatDate } from "@/utils/formatDate";
import { useIsVisitor } from "@/stores/authStore";
import { ThreadSignalLine } from "./EntryIntelLine";
import { ThreadStateMarks } from "./ThreadStateMarks";
import entryStyles from "./EntryList.module.css";
import styles from "./ThreadRow.module.css";

interface ThreadRowProps {
  thread: StoryThread;
  score: number | null;
  onOpenThread: () => void;
  /** The story is the one open in the reader. */
  isSelected?: boolean;
  /** Every member article of this story is in the bulk selection. */
  isChecked?: boolean;
  /** Some, but not all, member articles of this story are in the bulk selection. */
  isIndeterminate?: boolean;
  /** Bulk selection mode is active on the list, keeping every row's checkbox visible. */
  bulkMode?: boolean;
  /** Toggle this story in the bulk selection. */
  onCheck?: (e: React.MouseEvent) => void;
  /** The list view the row sits in; it lays out the way an article row does there. */
  viewMode?: "compact" | "expanded";
  /** Show the story's summary under the name, as article rows do in the expanded view. */
  showSummary?: boolean;
}

/**
 * One unfolding story as a single row in the entry list.
 *
 * It stands in for the story's articles and is built from the same parts as an article row (EntryRow), in the same places: "Story" in the source column, when it was last updated on the age's tooltip, the outlet and article counts on the signal line. It does not expand in place; clicking it opens the story in the reader, which shows the timeline.
 */
export function ThreadRow({
  thread,
  score,
  onOpenThread,
  isSelected = false,
  isChecked = false,
  isIndeterminate = false,
  bulkMode = false,
  onCheck,
  viewMode = "expanded",
  showSummary = false,
}: ThreadRowProps) {
  const isVisitor = useIsVisitor();
  const compact = viewMode === "compact";
  const read = storyUnread(thread) === 0 || isVisitor;
  const updated = formatDate(thread.last_seen, "");
  const hasCheck = isChecked || isIndeterminate;

  return (
    <div
      className={`${entryStyles.entryItem} ${entryStyles[viewMode]} ${
        read ? entryStyles.read : ""
      } ${isVisitor ? entryStyles.undimRead : ""} ${isSelected ? entryStyles.selected : ""} ${
        hasCheck ? entryStyles.checked : ""
      } ${bulkMode ? entryStyles.bulkMode : ""}`}
      data-reveal=""
      data-selected={isSelected ? "true" : undefined}
      onClick={onOpenThread}
    >
      {!isVisitor && onCheck && (
        <div
          className={entryStyles.checkboxWrapper}
          onClick={(e) => {
            e.stopPropagation();
            onCheck(e);
          }}
        >
          <input
            type="checkbox"
            className={entryStyles.checkbox}
            aria-label={`Select ${thread.title}`}
            checked={isChecked}
            ref={(el) => {
              if (el) el.indeterminate = isIndeterminate;
            }}
            onChange={() => {}}
            tabIndex={-1}
          />
        </div>
      )}
      <button type="button" className={styles.header}>
        <span className={entryStyles.entryContent}>
          <span className={entryStyles.l1}>
            <span className={entryStyles.lead}>
              <span className={entryStyles.entryTitle}>{thread.title}</span>
              {compact && (
                <span className={entryStyles.inlineSignal}>
                  <ThreadSignalLine thread={thread} score={score} inline />
                </span>
              )}
            </span>
            <span className={entryStyles.marksCell}>
              <ThreadStateMarks thread={thread} />
            </span>
            <Hint
              title="Story thread"
              body="Articles about the same event, grouped into one row with a timeline."
              aside="Open it to see the timeline of what changed."
            >
              <span className={`${entryStyles.source} ${styles.story}`}>
                <IconStack2 size={13} stroke={1.75} aria-hidden />
                <span className={entryStyles.feedName}>Story</span>
              </span>
            </Hint>
            <span className={entryStyles.age} title={updated ? `updated ${updated}` : undefined}>
              {formatAge(thread.last_seen)}
            </span>
          </span>
          {!compact && showSummary && thread.summary && (
            <span className={entryStyles.summary}>{thread.summary}</span>
          )}
          {!compact && (
            <span className={entryStyles.l3}>
              <span className={entryStyles.signalCell}>
                <ThreadSignalLine thread={thread} score={score} />
              </span>
            </span>
          )}
        </span>
      </button>
    </div>
  );
}
