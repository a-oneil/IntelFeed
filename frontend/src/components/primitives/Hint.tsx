import {
  cloneElement,
  isValidElement,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ReactElement,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { useHoverCards } from "@/hooks/useMediaQuery";
import styles from "./Hint.module.css";

export type HintPlace = "bottom" | "top" | "right" | "left";
export type HintAlign = "start" | "center" | "end";

interface HintProps {
  /** The control's name, in bold. Not a sentence. */
  title: ReactNode;
  /** One plain line about what the thing does. Leave it out for an icon button whose name is the whole explanation: the card then shows just the name, compact. */
  body?: ReactNode;
  /** Optional muted third line — the caveat, the shortcut, the thing people get wrong. */
  aside?: ReactNode;
  place?: HintPlace;
  /** Defaults to `center` for a name-only card, `start` otherwise. */
  align?: HintAlign;
  /** 240 suits three lines of `--fs-sm`; widen only for genuinely longer copy. */
  width?: number;
  /** Skip the hint entirely — for call sites that only sometimes want one. */
  disabled?: boolean;
  delay?: number;
  /** A single element that takes a ref: the control being explained. */
  children: ReactElement;
}

const GAP = 9;
const EDGE = 8;

type Handler = ((e: unknown) => void) | undefined;

const compose = (theirs: Handler, ours: (e: unknown) => void) => (e: unknown) => {
  theirs?.(e);
  ours(e);
};

/**
 * A hover card that explains a control.
 *
 * Wraps the control rather than replacing it — `cloneElement` attaches the handlers and `aria-describedby` to the child, so the DOM keeps exactly the shape the surrounding flex/grid layout already expects.
 *
 * Every icon-only control names itself with a Hint, never a native `title`: give it `title` alone for a plain label ("New category"), or add `body` when the name doesn't tell you what happens. Keep an `aria-label` on the control, since the card only appears on hover and keyboard focus.
 */
export function Hint({
  title,
  body,
  aside,
  place = "bottom",
  align,
  width = 240,
  disabled = false,
  delay = 400,
  children,
}: HintProps) {
  const id = useId();
  // A name-only card sits centred under its (usually small, square) icon; a full card lines up with the control's edge.
  const side: HintAlign = align ?? (body === undefined ? "center" : "start");
  const hoverCards = useHoverCards();
  const [anchor, setAnchor] = useState<DOMRect | null>(null);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  const triggerRef = useRef<HTMLElement | null>(null);
  const cardRef = useRef<HTMLDivElement>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const clearTimer = () => {
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = null;
  };

  const close = useCallback(() => {
    clearTimer();
    setAnchor(null);
    setPos(null);
  }, []);

  const openAfter = useCallback(
    (wait: number) => {
      if (disabled) return;
      clearTimer();
      timerRef.current = setTimeout(() => {
        const el = triggerRef.current;
        if (el) setAnchor(el.getBoundingClientRect());
      }, wait);
    },
    [disabled],
  );

  // Set by a press on the control and cleared when the pointer leaves it: once someone has clicked the control they're using it, not asking what it does, so the card stays shut until the next fresh hover.
  const pressedRef = useRef(false);

  // Hover opens the card after a delay, because cards that appear instantly on controls the pointer passes over all day are distracting. Keyboard focus is deliberate, so it opens the card without waiting.
  const onEnter = useCallback(() => {
    if (!pressedRef.current) openAfter(delay);
  }, [openAfter, delay]);
  // Only keyboard focus opens the card. A click focuses the control too, and opening on that put the card behind the menu the click opened (a native <select>'s list, a dropdown).
  const onFocus = useCallback(
    (e: unknown) => {
      const el = (e as { currentTarget?: Element } | undefined)?.currentTarget;
      let keyboard = false;
      try {
        keyboard = !!el?.matches(":focus-visible");
      } catch {
        keyboard = false;
      }
      if (keyboard && !pressedRef.current) openAfter(0);
    },
    [openAfter],
  );
  const onPress = useCallback(() => {
    pressedRef.current = true;
    close();
  }, [close]);
  const onLeave = useCallback(() => {
    pressedRef.current = false;
    close();
  }, [close]);

  useEffect(() => clearTimer, []);

  // A call site that disables the hint mid-hover (the matrix header does, once its peek popover owns the explanation) hands back the bare child with no leave handler, so the open anchor would otherwise survive and bring the card back the moment the hint re-enables.
  useEffect(() => {
    if (disabled) close();
  }, [disabled, close]);

  // A fixed-position card can't follow a scrolling container, so scrolling or resizing closes it rather than leaving it away from the control it describes.
  useEffect(() => {
    if (!anchor) return;
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    return () => {
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
    };
  }, [anchor, close]);

  useLayoutEffect(() => {
    if (!anchor || !cardRef.current) return;
    const card = cardRef.current.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    let top: number;
    let left: number;

    if (place === "right" || place === "left") {
      left = place === "right" ? anchor.right + GAP : anchor.left - GAP - card.width;
      top =
        side === "center"
          ? anchor.top + anchor.height / 2 - card.height / 2
          : side === "end"
            ? anchor.bottom - card.height
            : anchor.top;
      if (place === "right" && left + card.width > vw - EDGE) left = anchor.left - GAP - card.width;
      if (place === "left" && left < EDGE) left = anchor.right + GAP;
    } else {
      top = place === "bottom" ? anchor.bottom + GAP : anchor.top - GAP - card.height;
      left =
        side === "center"
          ? anchor.left + anchor.width / 2 - card.width / 2
          : side === "end"
            ? anchor.right - card.width
            : anchor.left;
      if (place === "bottom" && top + card.height > vh - EDGE) top = anchor.top - GAP - card.height;
      if (place === "top" && top < EDGE) top = anchor.bottom + GAP;
    }

    setPos({
      top: Math.min(Math.max(EDGE, top), Math.max(EDGE, vh - card.height - EDGE)),
      left: Math.min(Math.max(EDGE, left), Math.max(EDGE, vw - card.width - EDGE)),
    });
  }, [anchor, place, side]);

  const attachRef = useCallback(
    (node: HTMLElement | null) => {
      triggerRef.current = node;
      // Keep updating any ref the call site already put on the control.
      const theirs = (children as unknown as { ref?: unknown }).ref;
      if (typeof theirs === "function") (theirs as (n: HTMLElement | null) => void)(node);
      else if (theirs && typeof theirs === "object") {
        (theirs as { current: HTMLElement | null }).current = node;
      }
    },
    [children],
  );

  if (!isValidElement(children)) return children;
  // Touch has no hover: the card would open on the tap that activates the control and then need a second tap elsewhere to dismiss it.
  if (disabled || !hoverCards) return children;
  // A conditional label (`title={x ? "…" : undefined}`) with nothing else to say means no card.
  if (!title && body === undefined && aside === undefined) return children;
  const labelOnly = body === undefined;

  const props = children.props as Record<string, unknown>;
  const trigger = cloneElement(children as ReactElement<Record<string, unknown>>, {
    ref: attachRef,
    "aria-describedby": anchor ? id : props["aria-describedby"],
    onMouseEnter: compose(props.onMouseEnter as Handler, onEnter),
    onMouseLeave: compose(props.onMouseLeave as Handler, onLeave),
    // Pressing the control closes the card and keeps it shut until the pointer leaves. Pointer-down rather than click, because a native <select> opens its list on press and the click arrives only after a choice is made.
    onPointerDown: compose(props.onPointerDown as Handler, onPress),
    onClick: compose(props.onClick as Handler, close),
    onFocus: compose(props.onFocus as Handler, onFocus),
    onBlur: compose(props.onBlur as Handler, close),
  } as Record<string, unknown>);

  return (
    <>
      {trigger}
      {anchor &&
        createPortal(
          <div
            ref={cardRef}
            id={id}
            role="tooltip"
            className={`${styles.card} ${labelOnly ? styles.label : ""} ${pos ? styles.visible : ""}`}
            style={{ width: labelOnly ? undefined : width, top: pos?.top ?? 0, left: pos?.left ?? 0 }}
          >
            <strong className={styles.title}>{title}</strong>
            {!labelOnly && <span>{body}</span>}
            {aside !== undefined && <span className={styles.aside}>{aside}</span>}
          </div>,
          document.body,
        )}
    </>
  );
}
