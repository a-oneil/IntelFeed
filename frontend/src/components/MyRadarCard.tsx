/**
 * "Your Radar": the per-analyst view of the signal weights learned from that analyst's own Priority Queue thumbs-up and thumbs-down votes.
 *
 * The engine's priority score is global: one number per entry, shared by everyone. These weights are applied on top of it at read time, so they only reorder this analyst's queue; they never change what the queue contains and never write to a stored score. Turning them off takes one click either way: the toggle restores the default ranking immediately, and the reset discards the learned weights so the nightly job starts over.
 */
import { IconCaretDownFilled, IconCaretUpFilled } from "@tabler/icons-react";
import { useMemo } from "react";
import { toast } from "sonner";

import {
  useMyRadar,
  useResetMyRadarWeights,
  useSetMyRadarPersonalized,
  type MyRadarFamily,
} from "@/hooks/useEngine";

import styles from "./MyRadarCard.module.css";

const FAMILY_LABEL: Record<string, string> = {
  novelty: "Novelty",
  coverage: "Coverage",
  severity: "Severity",
  interest: "Declared interest",
  content: "Content value",
};

const FAMILY_HINT: Record<string, string> = {
  novelty: "New entities, first pairings, scoops",
  coverage: "Cross-source convergence, under-reported, echo",
  severity: "KEV, EPSS, public exploits, CVSS",
  interest: "Your PIRs and correlation events",
  content: "Extractable detection rules, deep research",
};

/** Percent change from the house weight, as a signed display string. */
function pct(weight: number): string {
  const delta = Math.round((weight - 1) * 100);
  return `${delta > 0 ? "+" : ""}${delta}%`;
}

/** Explains a family's vote count: each vote counts toward one family only, the one that contributed most to that entry's score. */
function votesHint(row: MyRadarFamily, minSamples: number): string {
  if (row.learned) return `${row.sample_count} votes decided by this family`;
  if (row.sample_count > 0) {
    return `${row.sample_count} of ${minSamples} votes needed. Each vote counts toward one family only.`;
  }
  if (row.votes_seen > 0) {
    return `Present on ${row.votes_seen} voted entries, but another signal always contributed more to the score.`;
  }
  return "No votes yet on entries with this signal family.";
}

function FamilyRow({ row, minSamples }: { row: MyRadarFamily; minSamples: number }) {
  const delta = row.weight - 1;
  // One bar, centered on the house weight: left of center is lowered, right is raised. The bar's end is the ±35% limit the learned weight is clamped to.
  const magnitude = Math.min(100, Math.round((Math.abs(delta) / 0.35) * 100));
  const direction = delta > 0.001 ? "up" : delta < -0.001 ? "down" : "flat";

  return (
    <div className={styles.row}>
      <div className={styles.rowHead}>
        <span className={styles.famName}>{FAMILY_LABEL[row.family] ?? row.family}</span>
        <span className={`${styles.famDelta} ${styles[direction]}`}>
          {direction === "flat" ? "default weight" : pct(row.weight)}
        </span>
      </div>
      <div className={styles.track}>
        <span className={styles.center} aria-hidden="true" />
        <span
          className={`${styles.fill} ${styles[direction]}`}
          style={{ width: `${magnitude / 2}%`, [direction === "down" ? "right" : "left"]: "50%" }}
        />
      </div>
      <div className={styles.rowFoot}>
        <span className={styles.famHint}>{FAMILY_HINT[row.family] ?? ""}</span>
        <span className={styles.famVotes}>
          {row.learned ? (
            <>
              {row.up_votes > 0 && <span className={styles.up}><IconCaretUpFilled size={14} aria-hidden />{row.up_votes}</span>}
              {row.down_votes > 0 && <span className={styles.down}><IconCaretDownFilled size={14} aria-hidden />{row.down_votes}</span>}
              <span className={styles.dim}>{row.sample_count} votes</span>
            </>
          ) : (
            <span className={styles.dim} title={votesHint(row, minSamples)}>
              {row.sample_count > 0
                ? `${row.sample_count}/${minSamples} votes`
                : row.votes_seen > 0
                  ? "never the deciding signal"
                  : "no votes yet"}
            </span>
          )}
        </span>
      </div>
    </div>
  );
}

export function MyRadarCard() {
  const { data, isLoading } = useMyRadar();
  const setPersonalized = useSetMyRadarPersonalized();
  const reset = useResetMyRadarWeights();

  const learnedCount = useMemo(() => data?.families.filter((f) => f.learned).length ?? 0, [data]);

  if (isLoading || !data) return null;
  // Nothing to configure until an admin turns personalization on instance-wide.
  if (!data.enabled) return null;

  return (
    <div className={styles.card}>
      <div className={styles.head}>
        <h3 className={styles.title}>Your Radar</h3>
        <label className={styles.toggle}>
          <input
            type="checkbox"
            checked={data.personalized}
            onChange={(e) =>
              setPersonalized.mutate(e.target.checked, {
                onError: () => toast.error("Could not change your Radar ranking"),
              })
            }
          />
          <span className={styles.toggleSlider} />
        </label>
      </div>

      <p className={styles.lede}>
        Your up and down votes on ranked articles set a weight per signal family, applied to your
        ordering only. The shared score does not change. Personalizing changes the order you
        see under the Priority sort, not which articles are ranked.
      </p>

      {learnedCount === 0 ? (
        <div className={styles.empty}>
          <b>Nothing learned yet.</b> Vote ranked articles up or down. A family starts
          changing your order once it has {data.min_samples} votes in the last {data.window_days}{" "}
          days. {data.total_votes === 0 ? "You have none so far." : `You have ${data.total_votes} so far.`}
        </div>
      ) : (
        <>
          <div className={`${styles.rows} ${data.personalized ? "" : styles.inactive}`}>
            {data.families.map((f) => (
              <FamilyRow key={f.family} row={f} minSamples={data.min_samples} />
            ))}
          </div>
          <div className={styles.foot}>
            <span className={styles.dim}>
              {data.personalized
                ? `Fitted from ${data.total_votes} votes in the last ${data.window_days} days · refits nightly`
                : "Paused. You are seeing the shared ranking."}
            </span>
            <button
              className={styles.reset}
              disabled={reset.isPending}
              onClick={() =>
                reset.mutate(undefined, {
                  onSuccess: (r) => toast.success(`Cleared ${r.cleared} learned weights`),
                  onError: () => toast.error("Could not clear your learned weights"),
                })
              }
            >
              Reset learned weights
            </button>
          </div>
        </>
      )}
    </div>
  );
}
