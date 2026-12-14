import { useAIResults } from "@/hooks/useAI";
import styles from "./ArticleSummaryCard.module.css";

function relativeTime(dateStr: string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 60) return `${Math.max(mins, 0)}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return `${Math.floor(days / 30)}mo ago`;
}

export interface ArticleSummary {
  text: string;
  model: string | null;
  createdAt: string;
}

/** The entry's current entry_analysis summary, or null when the analysis has none (it never ran, failed, or returned an empty summary). */
export function useArticleSummary(entryId: string, enabled = true): ArticleSummary | null {
  const { data: results } = useAIResults("entry", enabled ? entryId : "");
  const analysis = results?.find(
    (r) => r.is_current && r.task_name === "entry_analysis" && typeof r.parsed_result?.summary === "string" && (r.parsed_result.summary as string).trim() !== "",
  );
  if (!analysis) return null;
  return { text: analysis.parsed_result?.summary as string, model: analysis.model_name, createdAt: analysis.created_at };
}

/** The top half of the reader's summary card: the AI summary under a small-caps label line naming the model and its age. */
export function ArticleSummaryCard({ summary }: { summary: ArticleSummary }) {
  return (
    <section className={styles.summary} aria-label="AI summary">
      <div className={styles.label}>
        AI summary
        <span className={styles.meta}>
          {summary.model ? ` · ${summary.model}` : " · entry analysis"} · {relativeTime(summary.createdAt)}
        </span>
      </div>
      <p className={styles.text}>{summary.text}</p>
    </section>
  );
}
