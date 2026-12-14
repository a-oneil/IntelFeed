import { useEffect, useState, useSyncExternalStore } from "react";
import { useIsFetching } from "@tanstack/react-query";

/**
 * Drives the loading bar along the bottom edge of the app header.
 *
 * Two things count as "the page is loading":
 *   - a lazy route chunk is being fetched (a `RouteFallback` is mounted — every Suspense boundary renders one), and
 *   - a query is fetching that has no data yet. Background refetches of a query that already has data (polls, invalidations) don't count, so the bar doesn't flicker on every `refetchInterval`.
 *
 * Neither source reports real progress, so the bar crawls toward 85% while busy and jumps to 100% when both settle.
 */

// ── Pending route chunks: a mount counter fed by RouteFallback ────────────────
let pendingFallbacks = 0;
const listeners = new Set<() => void>();

function emit() {
  for (const l of listeners) l();
}

/** Called by RouteFallback on mount; returns the unmount cleanup. */
export function trackRouteFallback(): () => void {
  pendingFallbacks += 1;
  emit();
  return () => {
    pendingFallbacks -= 1;
    emit();
  };
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

const getPendingFallbacks = () => pendingFallbacks;

// ── State machine ────────────────────────────────────────────────────────────
export type LoadingBarState = "idle" | "loading" | "done";

/** Don't show the bar for loads that finish faster than this. */
const SHOW_DELAY_MS = 150;
/** Once shown, keep it up at least this long so it doesn't blink. */
const MIN_VISIBLE_MS = 300;
/** How long the bar holds at 100% before handing back to the plain border; covers the 0.2s CSS width transition. */
const DONE_MS = 250;

export function useLoadingBar(): LoadingBarState {
  const fallbacks = useSyncExternalStore(subscribe, getPendingFallbacks, getPendingFallbacks);
  const firstLoads = useIsFetching({ predicate: (q) => q.state.data === undefined });
  const busy = fallbacks > 0 || firstLoads > 0;

  const [state, setState] = useState<LoadingBarState>("idle");
  const [shownAt, setShownAt] = useState(0);

  useEffect(() => {
    if (state === "idle" && busy) {
      const t = setTimeout(() => {
        setShownAt(Date.now());
        setState("loading");
      }, SHOW_DELAY_MS);
      return () => clearTimeout(t);
    }
    if (state === "loading" && !busy) {
      const wait = Math.max(0, shownAt + MIN_VISIBLE_MS - Date.now());
      const t = setTimeout(() => setState("done"), wait);
      return () => clearTimeout(t);
    }
    if (state === "done") {
      // A new load during the exit restarts from zero (via idle) rather than animating the bar backwards from 100%.
      if (busy) {
        setState("idle");
        return;
      }
      const t = setTimeout(() => setState("idle"), DONE_MS);
      return () => clearTimeout(t);
    }
  }, [busy, state, shownAt]);

  return state;
}
