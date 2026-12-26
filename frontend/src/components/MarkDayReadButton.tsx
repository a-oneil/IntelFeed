import { useMemo } from "react";
import { IconMailOpened } from "@tabler/icons-react";
import { useEntriesCount, useMarkAllRead, useUnreadRows } from "@/hooks/useEntries";
import styles from "./MarkDayReadButton.module.css";

import { Hint } from "@/components/primitives";
interface Props {
  dayKey: string;
  dayCount: number;
  feedId?: string;
  categoryId?: string;
}

export function dayWindowIso(dayKey: string): { since: string; before: string } | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dayKey);
  if (!m) return null;
  const [, y, mo, d] = m;
  const start = new Date(Number(y), Number(mo) - 1, Number(d), 0, 0, 0, 0);
  const end = new Date(Number(y), Number(mo) - 1, Number(d), 23, 59, 59, 999);
  return { since: start.toISOString(), before: end.toISOString() };
}

/** The day's window for counting and marking. Today has no end: a future-dated article is listed under today. */
function markWindow(dayKey: string): { since: string; before?: string } | null {
  const w = dayWindowIso(dayKey);
  if (!w) return null;
  return new Date(w.before) >= new Date() ? { since: w.since } : w;
}

/**
 * One button: the day's unread count, and a click marks that day read.
 *
 * The count is of rows, like the day's total beside it: a story is one, under the day of its newest article even when its unread article is older. The click marks the articles published that day and every article of the stories listed under it. A feed or category lists plain articles, so there both go by publish day alone.
 */
export function MarkDayReadButton({ dayKey, dayCount, feedId, categoryId }: Props) {
  const markAllRead = useMarkAllRead();
  const win = useMemo(() => markWindow(dayKey), [dayKey]);
  const scoped = !!feedId || !!categoryId;
  const wanted = win !== null && dayCount >= 1;
  const { data: rows } = useUnreadRows(wanted && !scoped);
  const { data: articles } = useEntriesCount(
    { feed_id: feedId, category_id: categoryId, is_read: false, dedup: true, ...win },
    wanted && scoped,
  );
  const unread = scoped ? articles : rows && (rows.days[dayKey] ?? 0);
  if (dayCount < 1) return null;

  const busy = markAllRead.isPending;
  const entries = `${dayCount.toLocaleString()} ${dayCount === 1 ? "entry" : "entries"}`;
  const label = busy ? "Marking…" : unread == null ? entries : `${entries} · ${unread.toLocaleString()} unread`;

  return (
    <Hint title="Mark all entries for this day as read">
      <button
        type="button"
        className={styles.btn}
        disabled={busy || unread === 0}
        onClick={(e) => {
          e.stopPropagation();
          const w = markWindow(dayKey);
          if (!w) return;
          markAllRead.mutate({
            feed_id: feedId,
            category_id: categoryId,
            ...w,
            include_stories: !scoped,
          });
        }}
        aria-label={`Mark all entries for this day as read${unread != null ? `, ${unread} unread` : ""}`}
      >
        {busy ? <span className={styles.spinner} aria-hidden /> : <IconMailOpened stroke={1.75} aria-hidden />}
        <span className={styles.label}>{label}</span>
      </button>
    </Hint>
  );
}
