import { toast } from "sonner";
import { RuleList } from "@/components/WorkbenchPanel";
import { useDetectionRules, useGenerateDetectionRules } from "@/hooks/useIntelligence";
import { currentReadingPrefs } from "@/hooks/useReadingPrefs";
import { defaultRuleTypes } from "@/utils/queryLanguage";
import styles from "./ReaderRulesPanel.module.css";

interface ReaderRulesPanelProps {
  entryId: string;
  ttpCount: number;
  cveCount: number;
}

/** The reader's Rules tab: the detection rules extracted from or generated for this article, or, when there are none, what the article mentions and a Generate rules button. */
export function ReaderRulesPanel({ entryId, ttpCount, cveCount }: ReaderRulesPanelProps) {
  const { data, isLoading } = useDetectionRules({ entry_id: entryId });
  const generate = useGenerateDetectionRules();
  const rules = data?.items ?? [];

  const handleGenerate = () =>
    generate.mutate(
      { entryId, ruleTypes: defaultRuleTypes(currentReadingPrefs().query_language) },
      {
        onSuccess: (made) => toast.success(made.length ? `Generated ${made.length} rule${made.length === 1 ? "" : "s"}` : "No rules could be generated from this article"),
        onError: () => toast.error("Rule generation failed"),
      },
    );

  const generateBtn = (
    <button className={styles.primaryBtn} onClick={handleGenerate} disabled={generate.isPending}>
      {generate.isPending ? "Generating…" : "Generate rules"}
    </button>
  );

  if (isLoading) return <div className={styles.empty}>Loading rules…</div>;

  if (rules.length === 0) {
    const mentions = [
      ttpCount > 0 ? `${ttpCount} technique${ttpCount === 1 ? "" : "s"}` : null,
      cveCount > 0 ? `${cveCount} CVE${cveCount === 1 ? "" : "s"}` : null,
    ].filter(Boolean);
    return (
      <div className={styles.emptyState}>
        <p className={styles.lead}>No detection rules came from this article.</p>
        <p className={styles.detail}>
          {mentions.length
            ? `It mentions ${mentions.join(" and ")}. Rules can be generated from them.`
            : "It mentions no techniques or CVEs yet, so generation has little to work from."}
        </p>
        <div className={styles.actions}>{generateBtn}</div>
      </div>
    );
  }

  return (
    <div className={styles.panel}>
      <RuleList rules={rules} hasExtracted hasEntities={ttpCount + cveCount > 0} />
      <div className={styles.footer}>{generateBtn}</div>
    </div>
  );
}
