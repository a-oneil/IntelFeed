import { IconX } from "@tabler/icons-react";
import { useEffect, useRef } from "react";
import { useBulkSummarize } from "@/hooks/useAI";
import styles from "./BulkSummaryModal.module.css";

import { Hint } from "@/components/primitives";
interface Props {
  entryIds: string[];
  onClose: () => void;
}

export function BulkSummaryModal({ entryIds, onClose }: Props) {
  const summarize = useBulkSummarize();
  const triggered = useRef(false);

  useEffect(() => {
    if (!triggered.current && entryIds.length > 0) {
      triggered.current = true;
      summarize.mutate(entryIds);
    }
  }, [entryIds, summarize]);

  return (
    <div className={styles.overlay} onClick={onClose}>
      <div className={styles.modal} onClick={(e) => e.stopPropagation()}>
        <div className={styles.header}>
          <span className={styles.title}>
            Summary of {entryIds.length} articles
          </span>
          <Hint title="Close"><button aria-label="Close" className={styles.closeBtn} onClick={onClose}>
            <IconX size={16} stroke={1.75} aria-hidden />
          </button></Hint>
        </div>

        <div className={styles.body}>
          {summarize.isPending && (
            <div className={styles.loading}>
              <div className={styles.spinner} />
              <span>Summarizing {entryIds.length} articles...</span>
            </div>
          )}

          {summarize.isError && (
            <div className={styles.error}>
              {(summarize.error as Error)?.message || "Failed to generate summary"}
            </div>
          )}

          {summarize.isSuccess && (
            <div className={styles.summary}>
              {summarize.data.summary}
            </div>
          )}
        </div>

        {summarize.isSuccess && (
          <div className={styles.footer}>
            <button
              className={styles.copyBtn}
              onClick={() => {
                navigator.clipboard.writeText(summarize.data.summary);
              }}
            >
              Copy
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
