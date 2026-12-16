import { Link } from "react-router-dom";

import { useExtractionStatus } from "@/hooks/useEngine";

import { DenylistPanel } from "./DenylistPanel";

import styles from "./AnalyzeStageConfig.module.css";

/** Analyze stage panel: one-pass AI analysis status and queue, plus the do-not-recreate list its output is checked against. (The extract stage is pattern matching. The model and policy settings live on the task page in AI Configuration → Prompts.) */
export function AnalyzeStageConfig() {
  const { data: status } = useExtractionStatus();

  return (
    <div className={styles.wrap}>
      <h4 className={styles.heading}>One-pass AI analysis</h4>
      {status && (
        <div className={styles.statusGrid}>
          <div className={styles.stat}>
            <span className={styles.statLabel}>Status</span>
            <span className={status.enabled ? styles.on : styles.off}>{status.enabled ? "enabled" : "off"}</span>
          </div>
          <div className={styles.stat}>
            <span className={styles.statLabel}>Spend today</span>
            <span>
              ${status.spent_today_usd.toFixed(2)} / ${status.daily_budget_usd.toFixed(2)}
            </span>
          </div>
          {Object.entries(status.queue).map(([state, count]) => (
            <div key={state} className={styles.stat}>
              <span className={styles.statLabel}>{state.replace(/_/g, " ")}</span>
              <span>{count}</span>
            </div>
          ))}
          {status.last_batch && (
            <div className={styles.stat}>
              <span className={styles.statLabel}>Last batch</span>
              <span>
                {status.last_batch.status} · {status.last_batch.succeeded}/{status.last_batch.request_count} ok
              </span>
            </div>
          )}
        </div>
      )}
      <div className={styles.modelHint}>
        The analysis model, token limit, daily budget, batching and evidence checks are set on the{" "}
        <Link to="/settings?section=ai&tab=prompts&task=entry_analysis">
          AI Configuration → Prompts → One-Pass Entry Analysis
        </Link>{" "}
        prompt&apos;s Settings tab.
      </div>
      <DenylistPanel />
    </div>
  );
}
