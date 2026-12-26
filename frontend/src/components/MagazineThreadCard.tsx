import { IconStack2 } from "@tabler/icons-react";
import { Hint } from "@/components/primitives";
import type { StoryThread } from "@/api/types";
import { useIsVisitor } from "@/stores/authStore";
import { storyUnread } from "@/utils/threads";
import { RowDate, ThreadSignalLine } from "./EntryIntelLine";
import { ThreadStateMarks } from "./ThreadStateMarks";
import entryStyles from "./EntryList.module.css";
import styles from "./MagazineThreadCard.module.css";

interface MagazineThreadCardProps {
  thread: StoryThread;
  /** The queue's score for this row — the same number ThreadRow shows. */
  score: number | null;
  onOpen: () => void;
  /** The story is the one open in the reader. */
  isSelected?: boolean;
  /** Every member article of this story is in the bulk selection. */
  isChecked?: boolean;
  /** Some, but not all, member articles of this story are in the bulk selection. */
  isIndeterminate?: boolean;
  /** Bulk selection mode is active on the grid, keeping every card's checkbox visible. */
  bulkMode?: boolean;
  /** Toggle this story in the bulk selection. */
  onCheck?: (e: React.MouseEvent) => void;
}

/**
 * One story thread as a card in the magazine grid.
 *
 * It is a separate card next to the article cards, not a decoration on one: in the Priority Queue the articles a story absorbed are not shown in the grid, so this card is the only place that coverage appears.
 *
 * It is built from the same parts as an article card (MagazineCard in EntryList.tsx), in the same places: "Story" where the feed name goes, when it was last updated where the date goes, the outlet and article counts on the signal line. It has no image on purpose — the lead article's image would cost a request per card and make a story look like an article — so, like any card without one, it shows its summary there. The stacked edge marks it as several articles in one.
 *
 * Opening it shows the story in the reader. There is no expand-in-place: the thread's spine (its timeline) is a vertical list, which fits a row, not a card.
 */
export function MagazineThreadCard({
  thread,
  score,
  onOpen,
  isSelected = false,
  isChecked = false,
  isIndeterminate = false,
  bulkMode = false,
  onCheck,
}: MagazineThreadCardProps) {
  const isVisitor = useIsVisitor();
  const hasCheck = isChecked || isIndeterminate;

  return (
    <div
      className={`${entryStyles.magazineCard} ${styles.story} ${
        storyUnread(thread) === 0 ? entryStyles.magazineCardRead : ""
      } ${isSelected ? styles.selected : ""} ${
        hasCheck ? `${entryStyles.magazineCardChecked} ${styles.checked}` : ""
      } ${bulkMode ? entryStyles.magazineBulkMode : ""}`}
      role="button"
      tabIndex={0}
      data-reveal=""
      data-selected={isSelected ? "true" : undefined}
      onClick={onOpen}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget) return;
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onOpen();
        }
      }}
    >
      {!isVisitor && onCheck && (
        <div
          className={entryStyles.magazineCheckbox}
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
      <div className={entryStyles.magazineBody}>
        <div className={entryStyles.magazineSource}>
          <Hint
            title="Story thread"
            body="Articles about the same event, grouped into one card."
            aside="Open it to see the timeline of what changed."
          >
            <span className={`${entryStyles.source} ${styles.kicker}`}>
              <IconStack2 size={13} stroke={1.75} aria-hidden />
              <span className={entryStyles.feedName}>Story</span>
            </span>
          </Hint>
          <span className={entryStyles.spacer} />
          <RowDate value={thread.last_seen} prefix="updated" />
        </div>

        <h3 className={entryStyles.magazineTitle}>{thread.title}</h3>
        {thread.summary && <p className={entryStyles.magazineSummary}>{thread.summary}</p>}

        <div className={entryStyles.magazineFoot}>
          <div className={entryStyles.magazineSignal}>
            <ThreadSignalLine thread={thread} score={score} />
          </div>
          <ThreadStateMarks thread={thread} />
        </div>
      </div>
    </div>
  );
}
