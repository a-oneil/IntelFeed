import { useNavigate } from "react-router-dom";
import { useAutomationActivityWidget } from "@/hooks/useWidgetData";
import { WidgetListSkeleton } from "@/components/Skeleton";
import { Chip } from "@/components/primitives";
import { useEditorRuntimeConfig } from "@/hooks/useAutomationPlatform";
import { activityKindLabel, EDITOR_ACCESS_HELP, EDITOR_ACCESS_TITLE, isForbidden } from "@/utils/automation";
import { formatAge } from "@/utils/formatDate";
import styles from "./widgets.module.css";

interface Props {
  config: Record<string, unknown>;
}

const STATUS: Record<string, { label: string; color: string }> = {
  success: { label: "Success", color: "var(--success)" },
  error: { label: "Error", color: "var(--danger)" },
};

export default function AutomationActivityWidget({ config }: Props) {
  const limit = (config.limit as number) || 15;
  // An account without flow editor access is told so once; the widget then fetches nothing and does not poll.
  const { data: access, isLoading: accessLoading } = useEditorRuntimeConfig();
  const mayOpen = access?.may_open ?? false;
  const { data, isLoading, error, refetch } = useAutomationActivityWidget({ limit }, mayOpen);
  const navigate = useNavigate();

  if (accessLoading || (mayOpen && isLoading)) return <WidgetListSkeleton />;
  if ((access && !mayOpen) || (error && isForbidden(error))) {
    return (
      <div className={styles.noData}>
        {EDITOR_ACCESS_TITLE}. {EDITOR_ACCESS_HELP}
      </div>
    );
  }
  if (!data) {
    return (
      <div className={styles.noData}>
        Could not load automation activity.{" "}
        <button type="button" className={styles.retryLink} onClick={() => refetch()}>
          Retry
        </button>
      </div>
    );
  }

  const { summary, logs } = data;

  return (
    <div className={styles.automationActivityWidget}>
      <div className={styles.automationSummary}>
        <div className={styles.automationSummaryItem}>
          <span className={styles.automationSummaryValue} style={{ color: "var(--success)" }}>
            {summary.success}
          </span>
          <span className={styles.automationSummaryLabel}>Success</span>
        </div>
        <div className={styles.automationSummaryItem}>
          <span className={styles.automationSummaryValue} style={{ color: "var(--danger)" }}>
            {summary.error}
          </span>
          <span className={styles.automationSummaryLabel}>Errors</span>
        </div>
        <div className={styles.automationSummaryItem}>
          <span className={styles.automationSummaryValue}>{summary.total_24h}</span>
          <span className={styles.automationSummaryLabel}>Last 24 hours</span>
        </div>
      </div>

      {logs.length === 0 ? (
        <div className={styles.noData}>No automation activity yet</div>
      ) : (
        <div className={styles.list}>
          {logs.map((log) => {
            const status = STATUS[log.status];
            return (
              <button key={log.id} className={styles.listItemClickable} onClick={() => navigate("/automation")}>
                <div className={styles.listItemMain}>
                  <span
                    className={styles.statusDot}
                    style={{ background: status?.color ?? "var(--text-muted)" }}
                    role="img"
                    aria-label={status?.label ?? log.status}
                  />
                  <span className={styles.automationName}>{log.name}</span>
                  <Chip className={styles.automationKind}>{activityKindLabel(log.kind)}</Chip>
                </div>
                <div className={styles.listItemMeta}>
                  {formatAge(log.created_at)}
                  {log.error && <span className={styles.errorText}> &middot; {log.error}</span>}
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
