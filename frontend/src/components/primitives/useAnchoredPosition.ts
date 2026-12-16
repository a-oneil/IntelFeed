import { useLayoutEffect, useState, type CSSProperties, type RefObject } from "react";

export interface AnchoredOptions {
  /** Which edge of the anchor the overlay lines up with. "start" (default) left-aligns, "end" right-aligns. Either flips when it would leave the window. */
  align?: "start" | "end";
  /** Gap between the anchor and the overlay, in px. */
  gap?: number;
  /** Make the overlay at least as wide as the anchor (dropdown lists under an input). */
  matchWidth?: boolean;
  /** Prefer opening above the anchor (inputs at the bottom of a panel, the copilot composer). Still flips when there is more room the other way. */
  preferUp?: boolean;
  /** Pull the aligned edges in by this many px on each side, for an overlay that sits inset from its anchor. Applies to `matchWidth` too. */
  inset?: number;
  /** The tallest the overlay may be, in px, even when the window has more room. */
  maxHeight?: number;
}

const EDGE = 8;

const HIDDEN: CSSProperties = { position: "fixed", top: 0, left: 0, visibility: "hidden" };

/**
 * Position a portaled overlay (menu, dropdown list, popover) next to its anchor so it is never cut off.
 *
 * An overlay rendered inside its component is clipped by any ancestor with `overflow: hidden/auto` (cards, tables, modal bodies, scrolling panes) and misplaced by a `transform` ancestor. Render it with `createPortal(…, document.body)` instead, put `floatRef` on it, and spread the returned style onto it.
 *
 * Placement: measures the overlay itself (not the anchor), opens below unless there is more room above (or above when `preferUp`, unless there is more room below), aligns to the anchor's start or end edge and flips that when it would cross the window edge, clamps 8px inside the window, and caps the height to the space it has so a long list scrolls. It follows the anchor on scroll (any scroller) and resize, and re-measures when the overlay's own content changes size.
 *
 * The returned style sets every side and resets `transform`/`margin`, so absolute-position rules in the CSS module don't fight it. Outside-click handlers must treat clicks inside `floatRef` as inside, because the overlay is portaled (see `useDismiss`).
 */
export function useAnchoredPosition(
  open: boolean,
  anchorRef: RefObject<HTMLElement | null>,
  floatRef: RefObject<HTMLElement | null>,
  { align = "start", gap = 4, matchWidth = false, preferUp = false, inset = 0, maxHeight: cap = Infinity }: AnchoredOptions = {},
): CSSProperties {
  const [style, setStyle] = useState<CSSProperties>(HIDDEN);

  useLayoutEffect(() => {
    if (!open) {
      setStyle(HIDDEN);
      return;
    }
    const place = () => {
      const anchor = anchorRef.current;
      const float = floatRef.current;
      if (!anchor || !float) return;
      const r = anchor.getBoundingClientRect();
      const a = { top: r.top, bottom: r.bottom, left: r.left + inset, right: r.right - inset, width: Math.max(0, r.width - inset * 2) };
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const width = Math.max(float.offsetWidth, matchWidth ? a.width : 0);
      const height = float.scrollHeight;

      const below = vh - a.bottom - gap - EDGE;
      const above = a.top - gap - EDGE;
      const up = preferUp ? !(height > above && below > above) : height > below && above > below;

      let left = align === "end" ? a.right - width : a.left;
      if (align === "start" && left + width > vw - EDGE) left = a.right - width;
      if (align === "end" && left < EDGE) left = a.left;
      left = Math.max(EDGE, Math.min(left, vw - width - EDGE));

      setStyle({
        position: "fixed",
        left,
        right: "auto",
        ...(up ? { top: "auto", bottom: vh - a.top + gap } : { top: a.bottom + gap, bottom: "auto" }),
        maxHeight: Math.min(cap, Math.max(120, up ? above : below)),
        maxWidth: vw - EDGE * 2,
        overflowY: "auto",
        transform: "none",
        margin: 0,
        // Above modals (1000) and entity popovers, which these can open from; below Hint cards (1300).
        zIndex: 1100,
        ...(matchWidth ? { minWidth: a.width } : {}),
      });
    };

    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(place) : null;
    if (ro && floatRef.current) ro.observe(floatRef.current);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
      ro?.disconnect();
    };
  }, [open, anchorRef, floatRef, align, gap, matchWidth, preferUp, inset, cap]);

  return style;
}
