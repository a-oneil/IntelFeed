/** PulseLine — the header's collapsed activity readout: a bare sparkline on the right of the identity block, with the window picker and an Expand control that unfolds the full MentionsTimeline under the header. No numbers: the Overview's Reporting fact says what the curve means. */
import { IconArrowsMaximize } from "@tabler/icons-react";
import { useMemo } from "react";
import {
  MENTIONS_WINDOWS,
  useEntityMentionsTimeseries,
  type MentionsWindow,
} from "@/hooks/useEntityProfile";
import { getEntityColor } from "@/utils/entityTheme";
import { Select } from "@/components/primitives";
import type { EntityType } from "@/stores/intelStore";
import styles from "./entityProfile.module.css";

const WINDOW_LABELS: Record<MentionsWindow, string> = {
  "24h": "24H",
  "7d": "7D",
  "30d": "30D",
  "60d": "60D",
  "90d": "90D",
  all: "ALL",
};

const SPARK_W = 300;
const SPARK_H = 44;

export function PulseLine({
  entityType,
  entityId,
  window,
  onWindowChange,
  onExpand,
}: {
  entityType: EntityType;
  entityId: string;
  window: MentionsWindow;
  onWindowChange: (w: MentionsWindow) => void;
  onExpand: () => void;
}) {
  const { data } = useEntityMentionsTimeseries(entityType, entityId, window);
  const accent = getEntityColor(entityType);

  const points = useMemo(() => data?.points ?? [], [data]);
  const counts = points.map((p) => p.count);
  const total = counts.reduce((a, b) => a + b, 0);
  const max = Math.max(...counts, 1);
  const n = points.length;

  const barW = n > 0 ? Math.max((SPARK_W / n) * 0.62, 1.2) : 2;

  return (
    <div className={styles.pulseLine}>
      <svg
        className={styles.pulseSpark}
        width={SPARK_W}
        height={SPARK_H}
        viewBox={`0 0 ${SPARK_W} ${SPARK_H}`}
        role="img"
        aria-label={`Mentions sparkline, last ${WINDOW_LABELS[window]}: ${total} articles`}
        onClick={onExpand}
      >
        <line x1={0} y1={SPARK_H - 0.5} x2={SPARK_W} y2={SPARK_H - 0.5} className={styles.pulseSparkBase} />
        {counts.map((c, i) =>
          c > 0 ? (
            <rect
              key={i}
              x={n > 1 ? (i / (n - 1)) * (SPARK_W - barW) : 0}
              y={SPARK_H - (c / max) * (SPARK_H - 2)}
              width={barW}
              height={(c / max) * (SPARK_H - 2)}
              rx={1}
              fill={accent}
              opacity={0.5 + 0.5 * (n > 1 ? i / (n - 1) : 1)}
            />
          ) : null,
        )}
      </svg>

      {total === 0 && <span className={styles.pulseEmpty}>No articles in this window</span>}

      <span className={styles.pulseCtls}>
        <Select
          variant="ghost"
          size="sm"
          className={styles.pulseSelect}
          value={window}
          onChange={(v) => onWindowChange(v as MentionsWindow)}
          aria-label="Mentions window"
        >
          {MENTIONS_WINDOWS.map((w) => (
            <option key={w} value={w}>
              {WINDOW_LABELS[w]}
            </option>
          ))}
        </Select>
        <button className={styles.pulseCtl} onClick={onExpand} title="Expand the full timeline">
          <IconArrowsMaximize size={9} stroke={2} aria-hidden />
          Expand
        </button>
      </span>
    </div>
  );
}
