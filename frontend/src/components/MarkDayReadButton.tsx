import { useMemo } from "react";
import { IconMailOpened } from "@tabler/icons-react";
import { useEntriesCount, useMarkAllRead } from "@/hooks/useEntries";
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

/** One button: the day's unread count, and a click marks that day read. The count uses the same window and feed/category scope the mark-read sends, so it is what the click would mark. */
export function MarkDayReadButton({ dayKey, dayCount, feedId, categoryId }: Props) {
  const markAllRead = useMarkAllRead();
  const win = useMemo(() => dayWindowIso(dayKey), [dayKey]);
  const { data: unread } = useEntriesCount(
    {
      feed_id: feedId,
      category_id: categoryId,
      is_read: false,
      include_stale: true,
      dedup: false,
      since: win?.since,
      before: win?.before,
    },
    win !== null && dayCount >= 1,
  );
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
          const w = dayWindowIso(dayKey);
          if (!w) return;
          markAllRead.mutate({
            feed_id: feedId,
            category_id: categoryId,
            since: w.since,
            before: w.before,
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
