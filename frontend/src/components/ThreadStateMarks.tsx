import { IconBookmarkFilled, IconStarFilled } from "@tabler/icons-react";
import type { StoryThread } from "@/api/types";
import styles from "./ThreadStateMarks.module.css";

import { Hint } from "@/components/primitives";
/** A story's starred and bookmarked marks, drawn like the ones on an article row (EntryStateMarks). Renders nothing when the story is neither. */
export function ThreadStateMarks({ thread }: { thread: Pick<StoryThread, "is_starred" | "is_bookmarked"> }) {
  if (!thread.is_starred && !thread.is_bookmarked) return null;
  return (
    <span className={styles.marks}>
      {thread.is_starred && (
        <Hint title="Starred">
          <span className={`${styles.mark} ${styles.starred}`} role="img" aria-label="Starred">
            <IconStarFilled size={13} aria-hidden />
          </span>
        </Hint>
      )}
      {thread.is_bookmarked && (
        <Hint title="Bookmarked">
          <span className={`${styles.mark} ${styles.bookmarked}`} role="img" aria-label="Bookmarked">
            <IconBookmarkFilled size={13} aria-hidden />
          </span>
        </Hint>
      )}
    </span>
  );
}
