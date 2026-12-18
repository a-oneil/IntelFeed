import { useEffect, useRef } from "react";
import { RAIL_NUDGE_PX, RESIZE_HANDLE_PX } from "@/hooks/usePaneMotion";
import styles from "./RailToggle.module.css";

/** How long the pointer must rest on the rail before its pane nudges, so a pointer passing over it (on the way to the resize handle beside it, say) moves nothing. */
const NUDGE_DELAY_MS = 120;
/** Once nudged, the pane eases back only when the pointer is this far outside the rail on either side. It covers the nudge plus the resize handle (and a pixel to spare), so neither the rail moving under the pointer nor reaching for the handle undoes the nudge. */
const LEAVE_SLACK_PX = RAIL_NUDGE_PX + RESIZE_HANDLE_PX + 1;

interface RailToggleProps {
  /** Which pane the rail collapses — decides the chevron direction and borders. */
  side: "left" | "right" | "both";
  collapsed: boolean;
  onToggle: () => void;
  /** Noun for the pane, e.g. "menu" → "Open menu" / "Close menu". */
  label: string;
  /** Override the default Open/Close verbs (the copilot rail says Expand/Collapse). */
  verbs?: [expand: string, collapse: string];
  className?: string;
  /** Hover handlers, for a layout that nudges the rail's pane while it is hovered (usePaneMotion). */
  onMouseEnter?: () => void;
  onMouseLeave?: () => void;
}

/** The 16px collapse rail used between layout panes. Chevron points toward the direction the click moves the pane: collapsed → points away from the pane's edge (expand), expanded → points back at it (collapse). */
export function RailToggle({ side, collapsed, onToggle, label, verbs, className, onMouseEnter, onMouseLeave }: RailToggleProps) {
  const [expandVerb, collapseVerb] = verbs ?? ["Open", "Close"];
  const text = collapsed ? `${expandVerb} ${label}` : `${collapseVerb} ${label}`;
  // A rail on the right of the viewport mirrors: its pane lives to the right, so "expand" points left rather than right.
  const pointsRight = side === "right" ? !collapsed : collapsed;
  const hover = useRailHover(onMouseEnter, onMouseLeave);
  return (
    // No hint card: the chevron says what a click does, and the aria-label names it for screen readers.
    <button
      type="button"
      className={`${styles.rail} ${styles[side]} ${className || ""}`}
      onClick={onToggle}
      ref={hover.ref}
      onMouseEnter={hover.onEnter}
      onMouseLeave={hover.onLeave}
      aria-label={text}
      aria-expanded={!collapsed}
    >
      <svg className={styles.chevron} viewBox="0 0 10 10" fill="none" aria-hidden="true">
        {pointsRight ? (
          <path d="M3 1L8 5L3 9" stroke="currentColor" strokeWidth="1.5" />
        ) : (
          <path d="M7 1L2 5L7 9" stroke="currentColor" strokeWidth="1.5" />
        )}
      </svg>
    </button>
  );
}

/**
 * The rail's hover, debounced and with a wider exit than the rail itself. A layout nudges the rail's pane while it is hovered, which moves the rail (and the resize handle beside it) under a resting pointer; with plain mouseenter / mouseleave that flips the hover on and off and the pane bounces.
 */
function useRailHover(onEnter?: () => void, onLeave?: () => void) {
  const ref = useRef<HTMLButtonElement>(null);
  const timer = useRef<number | null>(null);
  const active = useRef(false);
  const stopTracking = useRef<(() => void) | null>(null);
  const handlers = useRef({ onEnter, onLeave });
  handlers.current = { onEnter, onLeave };

  const inZone = (x: number, y: number) => {
    const r = ref.current?.getBoundingClientRect();
    if (!r) return false;
    return x >= r.left - LEAVE_SLACK_PX && x <= r.right + LEAVE_SLACK_PX && y >= r.top && y <= r.bottom;
  };

  const end = () => {
    stopTracking.current?.();
    stopTracking.current = null;
    if (!active.current) return;
    active.current = false;
    handlers.current.onLeave?.();
  };

  useEffect(
    () => () => {
      if (timer.current !== null) window.clearTimeout(timer.current);
      stopTracking.current?.();
    },
    [],
  );

  if (!onEnter && !onLeave) return { ref, onEnter: undefined, onLeave: undefined };

  return {
    ref,
    onEnter: () => {
      // Back on the rail while the exit was being watched: stay nudged.
      stopTracking.current?.();
      stopTracking.current = null;
      if (active.current || timer.current !== null) return;
      timer.current = window.setTimeout(() => {
        timer.current = null;
        active.current = true;
        handlers.current.onEnter?.();
      }, NUDGE_DELAY_MS);
    },
    onLeave: (e: React.MouseEvent) => {
      if (timer.current !== null) {
        window.clearTimeout(timer.current);
        timer.current = null;
      }
      if (!active.current) return;
      if (!inZone(e.clientX, e.clientY)) return end();
      // Still near the rail: ease back only once the pointer clears the wider zone (or leaves the window).
      if (stopTracking.current) return;
      const move = (ev: PointerEvent) => {
        if (!inZone(ev.clientX, ev.clientY)) end();
      };
      const out = () => end();
      document.addEventListener("pointermove", move);
      document.documentElement.addEventListener("mouseleave", out);
      stopTracking.current = () => {
        document.removeEventListener("pointermove", move);
        document.documentElement.removeEventListener("mouseleave", out);
      };
    },
  };
}
