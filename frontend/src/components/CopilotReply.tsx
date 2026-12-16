import { IconAlertTriangle, IconChevronRight, IconPlayerStopFilled } from "@tabler/icons-react";
import { useEffect, useState, type ReactNode } from "react";
import {
  duration,
  effectiveTool,
  groupRuns,
  liveActivity,
  splitReply,
  stepDetail,
  stepName,
  workSummary,
  type ToolTrace,
  type WorkItem,
} from "@/utils/copilotWork";
import styles from "./CopilotReply.module.css";

interface CopilotReplyProps {
  content: string;
  traces: ToolTrace[];
  /** The reply is still streaming. */
  live: boolean;
  /** When the reply started (ms since epoch), for the live clock. */
  startedAt?: number;
  /** How long a finished reply ran. */
  ms?: number;
  stopped?: boolean;
  /** Changes this reply proposed (confirm cards). */
  proposed?: number;
  renderMarkdown: (text: string) => ReactNode;
  onStop?: () => void;
}

/**
 * One copilot reply, drawn the way ai-room draws one: while it runs, a single
 * line says what it is doing now ("Searching entries · APT29", with a clock),
 * and its steps stay out of the way unless asked for. When it ends, the steps
 * and the text written between them fold under one line ("Worked 14s ·
 * 6 steps"), and the answer leads.
 */
export function CopilotReply({ content, traces, live, startedAt, ms, stopped, proposed = 0, renderMarkdown, onStop }: CopilotReplyProps) {
  const [showSteps, setShowSteps] = useState(false);
  const { items, answer } = splitReply(content, traces, live);
  const steps = traces.filter((t) => t.name !== "find_tools").length;

  if (live) {
    // Text written so far stays readable; the steps appear only on request.
    const shown = showSteps ? groupRuns(items) : items.filter((item) => item.kind === "text");
    return (
      <>
        {shown.length > 0 && (
          <div className={styles.liveWork}>
            {shown.map((item, i) => (
              <WorkRow key={i} item={item} renderMarkdown={renderMarkdown} />
            ))}
          </div>
        )}
        {answer && renderMarkdown(answer)}
        <LiveLine
          content={content}
          traces={traces}
          startedAt={startedAt}
          steps={steps}
          showSteps={showSteps}
          onToggleSteps={() => setShowSteps((v) => !v)}
          onStop={onStop}
        />
      </>
    );
  }

  const rows = groupRuns(items);
  const summary = workSummary(traces, { ms, stopped, proposed });
  return (
    <>
      {rows.length > 0 && (
        <details className={styles.work}>
          <summary className={styles.workSummary}>
            <IconChevronRight size={14} stroke={1.75} className={styles.chevron} aria-hidden />
            <span className={styles.workLabel}>{summary.label}</span>
            {summary.bits.map((bit) => (
              <span key={bit.text} className={bit.bad ? `${styles.workBit} ${styles.bad}` : styles.workBit}>
                {bit.text}
              </span>
            ))}
          </summary>
          <div className={styles.workBody}>
            {rows.map((item, i) => (
              <WorkRow key={i} item={item} renderMarkdown={renderMarkdown} />
            ))}
          </div>
        </details>
      )}
      {answer ? renderMarkdown(answer) : stopped ? <p className={styles.quiet}>Stopped before an answer.</p> : null}
    </>
  );
}

function LiveLine({
  content,
  traces,
  startedAt,
  steps,
  showSteps,
  onToggleSteps,
  onStop,
}: {
  content: string;
  traces: ToolTrace[];
  startedAt?: number;
  steps: number;
  showSteps: boolean;
  onToggleSteps: () => void;
  onStop?: () => void;
}) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  const { what, detail } = liveActivity(content, traces);

  return (
    <div className={styles.liveLine} role="status" aria-live="polite">
      <span className={styles.pulse} aria-hidden />
      <span className={styles.liveWhat}>{[what, detail].filter(Boolean).join(" · ")}</span>
      {startedAt !== undefined && <span className={styles.clock}>{duration(now - startedAt)}</span>}
      {steps > 0 && (
        <button type="button" className={styles.ghostBtn} onClick={onToggleSteps} aria-expanded={showSteps}>
          {showSteps ? "Hide steps" : `Show ${steps} ${steps === 1 ? "step" : "steps"}`}
        </button>
      )}
      {onStop && (
        <button type="button" className={styles.stopBtn} onClick={onStop}>
          <IconPlayerStopFilled size={12} stroke={2} aria-hidden /> Stop
        </button>
      )}
    </div>
  );
}

function WorkRow({ item, renderMarkdown }: { item: WorkItem; renderMarkdown: (text: string) => ReactNode }) {
  if (item.kind === "text") return <div className={styles.workText}>{renderMarkdown(item.text)}</div>;
  if (item.kind === "step") return <StepRow trace={item.trace} />;
  return (
    <details className={styles.run}>
      <summary className={styles.rowSummary}>
        <span className={styles.dot} data-status="success" aria-hidden />
        <span className={styles.stepName}>{item.label}</span>
        {item.names.length > 0 && <span className={styles.stepArg}>{item.names.join(", ")}</span>}
      </summary>
      <div className={styles.runBody}>
        {item.traces.map((trace) => (
          <StepRow key={trace.id} trace={trace} />
        ))}
      </div>
    </details>
  );
}

function StepRow({ trace }: { trace: ToolTrace }) {
  const detail = stepDetail(trace);
  const { name, args } = effectiveTool(trace);
  const state = trace.status === "pending" ? "running" : trace.status === "error" ? trace.summary || "failed" : trace.summary;
  return (
    <details className={styles.step}>
      <summary className={styles.rowSummary}>
        <span className={styles.dot} data-status={trace.status} aria-hidden />
        <span className={styles.stepName}>{stepName(trace)}</span>
        {detail && <span className={styles.stepArg}>{detail}</span>}
        {state && <span className={trace.status === "error" ? `${styles.stepState} ${styles.bad}` : styles.stepState}>{oneLine(state)}</span>}
      </summary>
      <div className={styles.stepBody}>
        <div className={styles.stepLabel}>Tool</div>
        <code className={styles.stepCode}>{name}</code>
        {Object.keys(args).length > 0 && (
          <>
            <div className={styles.stepLabel}>Arguments</div>
            <pre className={styles.stepPre}>{JSON.stringify(args, null, 2)}</pre>
          </>
        )}
        {trace.summary && (
          <>
            <div className={styles.stepLabel}>Result</div>
            <pre className={styles.stepPre}>{trace.summary}</pre>
          </>
        )}
      </div>
    </details>
  );
}

const oneLine = (text: string) => text.replace(/\s+/g, " ").trim();

/** A reply that ended in an error: the provider's message as a sentence, and what to do about it. */
export function CopilotReplyError({
  message,
  onRetry,
  onSignIn,
}: {
  message: string;
  onRetry?: () => void;
  onSignIn?: () => void;
}) {
  return (
    <div className={styles.error} role="alert">
      <IconAlertTriangle size={14} stroke={1.75} className={styles.errorIcon} aria-hidden />
      <span className={styles.errorText}>{message}</span>
      {(onSignIn || onRetry) && (
        <span className={styles.errorActions}>
          {onSignIn && (
            <button type="button" className={styles.errorBtn} onClick={onSignIn}>
              Sign in
            </button>
          )}
          {onRetry && (
            <button type="button" className={styles.errorBtn} onClick={onRetry}>
              Send again
            </button>
          )}
        </span>
      )}
    </div>
  );
}
