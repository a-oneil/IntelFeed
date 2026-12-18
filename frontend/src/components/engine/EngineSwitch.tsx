import { IconPlayerPlayFilled, IconPlayerStopFilled } from "@tabler/icons-react";
import { toast } from "sonner";

import {
  type EngineState,
  stageBreakdown,
  useClearEngineHealth,
  useEngineHealth,
  useEngineState,
  useRetryPipelineErrors,
  useSetEngineStopped,
} from "@/hooks/useEngine";
import { confirmDialog } from "@/utils/dialog";

import styles from "./EngineSwitch.module.css";

/** Tasks waiting across every queue, or null when Redis couldn't be asked. */
function queuedCount(state: EngineState): number | null {
  const counts = Object.values(state.queued);
  if (counts.some((n) => n === null)) return null;
  return counts.reduce<number>((a, b) => a + (b ?? 0), 0);
}

function queuedNote(queued: number | null): string {
  if (queued === null) return "The number of waiting tasks is unknown: Redis could not be reached.";
  return queued ? `${queued} queued tasks are waiting.` : "";
}

/** Stops or starts all background work. Sits in the Engine top bar. */
export function EngineSwitch() {
  const { data } = useEngineState();
  const setStopped = useSetEngineStopped();
  if (!data) return null;
  const { stopped } = data;
  const queued = queuedCount(data);

  const toggle = async () => {
    const next = !stopped;
    const confirmed = await confirmDialog({
      title: next ? "Stop the engine?" : "Start the engine?",
      message: next
        ? "Feed polling, AI analysis, enrichment, automations and scheduled jobs all stop. " +
          "Anything already queued waits until you start the engine again.\n\n" +
          "Reading, search, editing and AI you run yourself keep working."
        : queued
          ? `Everything picks up where it stopped, starting with the ${queued} queued tasks.`
          : "Everything picks up where it stopped.",
      confirmLabel: next ? "Stop engine" : "Start engine",
      destructive: next,
    });
    if (!confirmed) return;
    setStopped.mutate(next, {
      onSuccess: (s) => toast.success(s.stopped ? "Engine stopped" : "Engine started"),
      onError: () => toast.error(next ? "Could not stop the engine" : "Could not start the engine"),
    });
  };

  return (
    <button
      type="button"
      className={`${styles.btn} ${stopped ? styles.stopped : ""}`}
      onClick={toggle}
      disabled={setStopped.isPending}
      title={stopped ? "Start all background work again" : "Stop all background work"}
    >
      <span className={styles.icon} aria-hidden>
        {stopped ? <IconPlayerPlayFilled size={14} aria-hidden /> : <IconPlayerStopFilled size={14} aria-hidden />}
      </span>
      {stopped ? "Start engine" : "Stop engine"}
    </button>
  );
}

/** Turns the header's check-engine light green until a new error or retry comes in. It is for failures the admin knows about and has chosen to leave (a feed worth keeping, an entry that can't be retried). Disabled while there is nothing to clear. */
export function ClearCheckEngine() {
  const health = useEngineHealth(true);
  const clear = useClearEngineHealth();
  if (!health) return null;
  const lit = health.level === "err" || health.level === "warn";

  return (
    <button
      type="button"
      className={`${styles.btn} ${styles.secondary}`}
      onClick={() =>
        clear.mutate(undefined, {
          onSuccess: () => toast.success("Check engine cleared until the next error"),
          onError: () => toast.error("Could not clear the check-engine light"),
        })
      }
      disabled={!lit || clear.isPending}
      title={
        lit
          ? "Turn the header light green until a new error or retry comes in. The errors stay in the console."
          : health.level === "stopped"
            ? "The light shows the engine is stopped until you start it again."
            : "No new errors or retries to clear."
      }
    >
      Clear check engine
    </button>
  );
}

/** Shown at the top of the Engine pages while the engine is stopped. */
export function EngineStoppedBanner() {
  const { data } = useEngineState();
  if (!data?.stopped) return null;
  const queued = queuedCount(data);
  return (
    <div className={styles.banner} role="status">
      <strong>Engine stopped.</strong> No feeds are polled and no automations or
      scheduled jobs will run while the engine is stopped. {queuedNote(queued)}
    </div>
  );
}

/** Says why the header's check-engine light is on, and at which stages, under the Engine top bar. "Show them" filters the Entries table to what lit it. Hidden while the light is green (or cleared), and while the engine is stopped, since the stopped banner covers that case. */
export function CheckEngineBanner({ onShow }: { onShow?: (status: "error" | "retrying") => void }) {
  const health = useEngineHealth(true);
  const retryErrors = useRetryPipelineErrors();
  if (!health || (health.level !== "err" && health.level !== "warn")) return null;
  const err = health.level === "err";
  const rows = err ? health.failing : health.retryingStages;
  const total = rows.reduce((n, r) => n + r.count, 0);
  const show = onShow && (
    <button type="button" className={styles.bannerLink} onClick={() => onShow(err ? "error" : "retrying")}>
      Show them
    </button>
  );

  const retry = () =>
    retryErrors.mutate(
      {},
      {
        onSuccess: (r) =>
          toast.success(
            `Retrying ${r.dispatched.toLocaleString()} ${r.dispatched === 1 ? "entry" : "entries"}` +
              (r.remaining ? ` (${r.remaining.toLocaleString()} more left, retry again)` : ""),
          ),
        onError: () => toast.error("Retry failed"),
      },
    );

  return (
    <div className={`${styles.banner} ${err ? "" : styles.bannerWarn}`} role="status">
      <strong>Check engine:</strong>{" "}
      {err ? (
        <>
          {total.toLocaleString()} {total === 1 ? "entry is" : "entries are"} failing at {stageBreakdown(rows)}.{" "}
          {show}
          {show && " · "}
          <button type="button" className={styles.bannerLink} onClick={retry} disabled={retryErrors.isPending}>
            {retryErrors.isPending ? "Retrying…" : "Retry"}
          </button>
        </>
      ) : (
        <>
          {total.toLocaleString()} {total === 1 ? "entry is" : "entries are"} waiting on a retry at{" "}
          {stageBreakdown(rows)}. The light goes out once the retries succeed.{show && " "}
          {show}
        </>
      )}
    </div>
  );
}
