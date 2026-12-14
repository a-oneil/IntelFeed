import { IconAdjustmentsHorizontal } from "@tabler/icons-react";
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties } from "react";
import { createPortal } from "react-dom";
import { usePriorityUnreadCount } from "@/hooks/useEntries";
import { Hint } from "@/components/primitives";
import styles from "./PriorityFloorControl.module.css";

/** Where the slider starts when the reader moves off Automatic with no automatic value to start from. */
const FALLBACK_START = 5;

/** A cut-off as the toolbar shows it: one decimal, so the system's 8.59 reads 8.6. */
export function formatFloor(value: number): string {
  return value.toFixed(1);
}

/** What the control is set to, in words: the reader's own number, or Automatic. */
export function floorLabel(value: number | null): string {
  return value == null ? "Priority: Auto" : `Priority ≥ ${formatFloor(value)}`;
}

interface PanelProps {
  /** The reader's own cut-off, or null for Automatic. */
  value: number | null;
  /** The system's threshold, which Automatic follows. */
  automatic: number;
  /** Called once per change, when the slider is let go (or a key is released), not on every step of a drag. */
  onCommit: (value: number | null) => void;
}

/**
 * The slider itself: where priority starts in this reader's list, from 0 to 10.
 *
 * Dragging only moves the number shown; the list is asked for again when the slider is let go, so a drag is one request, not twenty. The count underneath follows the number shown after a short pause.
 */
export function PriorityFloorPanel({ value, automatic, onCommit }: PanelProps) {
  const sliderId = useId();
  const shown = value ?? automatic ?? FALLBACK_START;
  const [draft, setDraft] = useState(shown);
  // Follow a change made elsewhere (another device, Reset).
  useEffect(() => setDraft(shown), [shown]);

  // The count waits for the slider to rest, so a drag doesn't ask for every step.
  const [counted, setCounted] = useState(draft);
  useEffect(() => {
    const timer = setTimeout(() => setCounted(draft), 300);
    return () => clearTimeout(timer);
  }, [draft]);
  const { data: clearing } = usePriorityUnreadCount(counted);

  // A release with the slider where it already was changes nothing.
  const commitIfMoved = useCallback(() => {
    if (draft !== shown) onCommit(draft);
  }, [draft, shown, onCommit]);

  return (
    // The "⋯" menu closes on a click inside it; working the slider is not choosing a menu item.
    <div className={styles.panel} onClick={(e) => e.stopPropagation()}>
      <div className={styles.head}>
        <label htmlFor={sliderId} className={styles.label}>
          Priority starts at
        </label>
        <output htmlFor={sliderId} className={styles.value}>
          {formatFloor(draft)}
        </output>
      </div>
      <input
        id={sliderId}
        type="range"
        className={styles.slider}
        min={0}
        max={10}
        step={0.5}
        value={draft}
        aria-valuetext={`${formatFloor(draft)} out of 10`}
        onChange={(e) => setDraft(Number(e.target.value))}
        onPointerUp={commitIfMoved}
        onKeyUp={commitIfMoved}
        onBlur={commitIfMoved}
      />
      <div className={styles.scale} aria-hidden="true">
        <span>0</span>
        <span>5</span>
        <span>10</span>
      </div>
      <p className={styles.note}>
        {clearing == null
          ? "Rows scoring this or higher are priority."
          : `${clearing.toLocaleString()} unread ${clearing === 1 ? "row scores" : "rows score"} this or higher.`}
      </p>
      <div className={styles.actions}>
        {value == null ? (
          <span className={styles.auto}>Automatic, currently {formatFloor(automatic)}</span>
        ) : (
          <button type="button" className={styles.linkBtn} onClick={() => onCommit(null)}>
            Reset to automatic ({formatFloor(automatic)})
          </button>
        )}
      </div>
    </div>
  );
}

interface ControlProps extends PanelProps {
  /** The toolbar's button class, so the control matches the switches beside it. */
  buttonClassName: string;
}

/**
 * The toolbar button that shows this reader's priority cut-off and opens the slider.
 *
 * The cut-off only changes what this reader's list calls priority: which rows show a score, which rank under the Priority sort, which keep the full row under Focus. Scores, the engine's threshold and everyone else's lists stay as they are. The popover renders in a portal because the toolbar clips its overflow.
 */
export function PriorityFloorControl({ value, automatic, onCommit, buttonClassName }: ControlProps) {
  const [open, setOpen] = useState(false);
  const anchorRef = useRef<HTMLButtonElement>(null);
  const popoverRef = useRef<HTMLDivElement>(null);
  const [style, setStyle] = useState<CSSProperties>({});

  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      const rect = anchorRef.current?.getBoundingClientRect();
      if (!rect) return;
      // Right-aligned to the button, kept on screen.
      setStyle({ position: "fixed", top: rect.bottom + 4, right: Math.max(8, window.innerWidth - rect.right) });
    };
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (anchorRef.current?.contains(target) || popoverRef.current?.contains(target)) return;
      setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      setOpen(false);
      anchorRef.current?.focus();
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <>
      <Hint
        title="Priority cut-off"
        body="Where priority starts in your list. A row scoring this or higher shows its score and counts as priority; the rest are lower priority."
        aside="Only your view changes. Scores, and everyone else’s lists, stay as they are."
      >
        <button
          ref={anchorRef}
          type="button"
          className={`${buttonClassName} ${styles.trigger} ${value != null ? styles.custom : ""}`}
          onClick={() => setOpen((o) => !o)}
          aria-haspopup="dialog"
          aria-expanded={open}
        >
          <IconAdjustmentsHorizontal size={14} stroke={1.75} aria-hidden />
          {floorLabel(value)}
        </button>
      </Hint>
      {open &&
        createPortal(
          <div ref={popoverRef} className={styles.popover} role="dialog" aria-label="Priority cut-off" style={style}>
            <PriorityFloorPanel value={value} automatic={automatic} onCommit={onCommit} />
          </div>,
          document.body,
        )}
    </>
  );
}
