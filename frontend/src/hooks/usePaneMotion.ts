import { type RefObject, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";

/**
 * Animated resizing for a collapsible pane (sidebar, entry list, reader side panel, entity panel, docked article), driven by its RailToggle.
 *
 * The pane's real width eases to its new value, so its edge moves and the panes beside it give way. While it moves, the reading text on the page keeps the width it had (see `data-text-pane`) and re-wraps once when the motion ends, instead of on every frame. Dragging a resize handle is untouched: these run only on rail hovers and clicks.
 *
 * - `change(apply)`: make a state change, then ease the pane from its old width to its new one. For a pane that opens, grows or shrinks but stays on screen.
 * - `changeAfter(toWidth, apply)`: ease the pane to `toWidth` first, then make the change. For a pane that disappears (collapses to nothing, unmounts) or grows over something the change hides. With `reflow`, the reading text is not held: for a reader that has just opened beside the collapsing pane. Held, it was laid out at its narrow first width and re-wrapped in one jump when the pane stopped; its final width can't be known up front, since the article is still rendering.
 * - `hover(on, apply)`: the rail is hovered or left, and `apply` sets or clears the nudge. Hovered, the text stays held until the pointer leaves, so the nudge and a click on the rail re-wrap it only once. `useRailNudge` wires this to a RailToggle.
 * - `enter(apply)` / `exit(apply)`: a pane opening from nothing or closing to nothing (a reader side panel, the profile panel). Like `change` / `changeAfter`, but the pane's own content is also held at its full width and clipped, so it slides in and out instead of re-wrapping on every frame. `usePanePresence` drives these from a pane's open state.
 * - `stop()`: cut a running open or close short where it is (the pane was reopened while closing) and let everything go.
 */

/** How far a pane's edge moves while its collapse rail is hovered, previewing what a click does. The collapsed slivers in MainLayout.module.css and SidebarLayout.module.css (`.sidebarHintOpen`, `.listSliverShown`) are this width too. */
export const RAIL_NUDGE_PX = 6;
/** A RailToggle's width (RailToggle.module.css). */
export const RAIL_PX = 16;
/** A ResizeHandle's width (ResizeHandle.module.css). */
export const RESIZE_HANDLE_PX = 5;

const CLICK_MS = 200;
const NUDGE_MS = 150;

/** A layout's reading panes mark themselves with this attribute; their direct children are held at a fixed width while a pane moves. */
const TEXT_PANE_SELECTOR = "[data-text-pane] > *";

/**
 * Every pinned element on the page, shared by all the panes' motions: opening a reader panel moves three panes at once (the panel, the entry list, the menu), and each holds the same text. An element is pinned by its first holder and let go by its last, so one motion ending early can't release text another is still moving past, and none of them mistakes another's pin for the element's own width.
 */
const pins = new Map<HTMLElement, { count: number; width: string; minWidth: string; maxWidth: string; flex: string }>();

/** Pin each reading pane's content to its current width. Only the innermost panes: a pane that holds another (the reader around the article) is left to flex, so a panel inside it can still slide in at its edge. Hidden ones (width 0) are skipped. Returns the elements newly held. */
function holdText(already: HTMLElement[]): HTMLElement[] {
  const els = Array.from(document.querySelectorAll<HTMLElement>(TEXT_PANE_SELECTOR)).filter(
    (el) => !el.parentElement?.querySelector("[data-text-pane]"),
  );
  return holdEls(els, already);
}

/** Pin these elements to their current widths, skipping hidden ones and those this caller already holds. */
function holdEls(els: Iterable<HTMLElement>, already: HTMLElement[]): HTMLElement[] {
  const added: HTMLElement[] = [];
  Array.from(els).forEach((el) => {
    if (already.includes(el)) return;
    const pin = pins.get(el);
    if (pin) {
      pin.count += 1;
      added.push(el);
      return;
    }
    const w = el.getBoundingClientRect().width;
    if (w < 1) return;
    pins.set(el, { count: 1, width: el.style.width, minWidth: el.style.minWidth, maxWidth: el.style.maxWidth, flex: el.style.flex });
    el.style.width = `${w}px`;
    el.style.minWidth = `${w}px`;
    el.style.maxWidth = `${w}px`;
    el.style.flex = "none";
    added.push(el);
  });
  return added;
}

function releaseText(held: HTMLElement[]) {
  for (const el of held) {
    const pin = pins.get(el);
    if (!pin) continue;
    pin.count -= 1;
    if (pin.count > 0) continue;
    pins.delete(el);
    el.style.width = pin.width;
    el.style.minWidth = pin.minWidth;
    el.style.maxWidth = pin.maxWidth;
    el.style.flex = pin.flex;
  }
}

function reducedMotion(): boolean {
  return !!window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
}

function canAnimate(el: HTMLElement | null): el is HTMLElement {
  return !!el && typeof el.animate === "function" && !reducedMotion();
}

const widthFrame = (px: number): Keyframe => ({ width: `${px}px`, minWidth: `${px}px`, maxWidth: `${px}px`, flex: "none" });

export function usePaneMotion(ref: RefObject<HTMLElement | null>) {
  const held = useRef<HTMLElement[]>([]);
  const hovered = useRef(false);
  // The ease after a change (`change`, hover nudges) and the ease before one (`changeAfter`) are tracked apart: a hover's nudge settling must not cancel a click's collapse that started meanwhile.
  const easing = useRef<Animation | null>(null);
  const leading = useRef<Animation | null>(null);
  const pending = useRef<{ from: number; ms: number; inner?: boolean; reflow?: boolean } | null>(null);
  // A pane whose own content is held while it opens or closes clips it meanwhile; the overflow it had comes back on release.
  const clipped = useRef<{ el: HTMLElement; overflow: string } | null>(null);
  const [tick, setTick] = useState(0);
  const landed = useRef<Animation | null>(null);

  const release = useCallback(() => {
    if (hovered.current || easing.current || leading.current) return;
    releaseText(held.current);
    held.current = [];
    unclip(clipped);
  }, []);

  // An opening or closing pane: its content keeps its full width and the pane clips it, so it slides rather than re-wraps.
  const holdInner = useCallback((el: HTMLElement) => {
    held.current.push(...holdEls(el.children as HTMLCollectionOf<HTMLElement>, held.current));
    if (!clipped.current) {
      clipped.current = { el, overflow: el.style.overflow };
      el.style.overflow = "hidden";
    }
  }, []);

  const finish = useCallback(
    (animation: Animation) => {
      if (easing.current === animation) easing.current = null;
      release();
    },
    [release],
  );

  useEffect(
    () => () => {
      easing.current?.cancel();
      leading.current?.cancel();
      releaseText(held.current);
      held.current = [];
      unclip(clipped);
    },
    [],
  );

  // The commit that applies a changeAfter() change: drop its held end width and let the text go, before paint.
  useLayoutEffect(() => {
    const animation = landed.current;
    if (!animation) return;
    landed.current = null;
    if (leading.current === animation) leading.current = null;
    animation.cancel();
    release();
  });

  // After a change: hold any reading pane the change just revealed at its new width, then ease the pane from its old width.
  useLayoutEffect(() => {
    if (!tick) return;
    const job = pending.current;
    pending.current = null;
    const el = ref.current;
    if (!job || !canAnimate(el)) {
      release();
      return;
    }
    if (!job.reflow) held.current.push(...holdText(held.current));
    if (job.inner) holdInner(el);
    // An ease still running (a click's open, then the rail's hover ending as the rail moves out from under the pointer): start from where it is now, since it kept moving after `change` measured, and drop it before measuring, or its mid-flight width is taken for the end width (the pane eases there, then snaps the rest of the way).
    let from = job.from;
    if (easing.current) {
      from = el.getBoundingClientRect().width;
      easing.current.cancel();
      easing.current = null;
    }
    const to = el.getBoundingClientRect().width;
    if (Math.abs(to - from) < 1) {
      // Nothing this hook can animate, but a CSS transition may be moving something (the collapsed list's sliver): let the text go once it has had time to finish.
      const t = window.setTimeout(release, job.ms);
      return () => window.clearTimeout(t);
    }
    const animation = el.animate([widthFrame(from), widthFrame(to)], { duration: job.ms, easing: "ease-out" });
    easing.current = animation;
    animation.onfinish = () => finish(animation);
    animation.oncancel = () => finish(animation);
  }, [tick, ref, release, finish, holdInner]);

  const change = useCallback(
    (apply: () => void, ms = CLICK_MS, opts: { inner?: boolean; reflow?: boolean } = {}) => {
      const el = ref.current;
      // A pane that isn't mounted yet (the collapsed entry list) opens from zero.
      // Easing shut (changeAfter): its animation decides the width until it lands, so a change meanwhile (the hover ending as the rail slides out from under the pointer) has nothing to ease. Animating it anyway overrode the collapse for a few frames, and the pane jumped back.
      if ((el ? !canAnimate(el) : reducedMotion()) || leading.current) {
        apply();
        return;
      }
      if (!opts.reflow) held.current.push(...holdText(held.current));
      pending.current = { from: el ? el.getBoundingClientRect().width : 0, ms, ...opts };
      apply();
      setTick((t) => t + 1);
    },
    [ref],
  );

  const changeAfter = useCallback(
    (toWidth: number, apply: () => void, inner = false, reflow = false) => {
      const el = ref.current;
      if (leading.current) return;
      if (!canAnimate(el)) {
        apply();
        return;
      }
      const from = el.getBoundingClientRect().width;
      const target = Math.max(0, toWidth);
      if (!reflow) held.current.push(...holdText(held.current));
      if (inner) holdInner(el);
      easing.current?.cancel();
      easing.current = null;
      const animation = el.animate([widthFrame(from), widthFrame(target)], {
        duration: CLICK_MS,
        easing: "ease-in",
        fill: "forwards",
      });
      leading.current = animation;
      animation.onfinish = () => {
        // The pane keeps its end width (fill) until the change is in; the commit effect below lets it go and releases the text.
        landed.current = animation;
        apply();
      };
    },
    [ref, holdInner],
  );

  const hover = useCallback(
    (on: boolean, apply: () => void) => {
      hovered.current = on;
      // Leaving: the nudge eases back, and its end (or the layout effect, when nothing moves) lets the text go.
      change(apply, NUDGE_MS);
    },
    [change],
  );

  const enter = useCallback((apply: () => void) => change(apply, CLICK_MS, { inner: true }), [change]);

  /** Stop a running open / close where it is (the pane was reopened while closing) and let everything go. */
  const stop = useCallback(() => {
    const animations = [easing.current, leading.current];
    easing.current = null;
    leading.current = null;
    for (const a of animations) {
      if (!a) continue;
      a.onfinish = null;
      a.cancel();
    }
    release();
  }, [release]);

  // A close cuts short whatever the pane was doing (an Expand still easing), so the pane always reaches zero and goes.
  const exit = useCallback(
    (apply: () => void) => {
      stop();
      changeAfter(0, apply, true);
    },
    [stop, changeAfter],
  );

  // Stable, so effects that depend on it (usePanePresence) run only when their own state changes.
  return useMemo(() => ({ change, changeAfter, hover, enter, exit, stop }), [change, changeAfter, hover, enter, exit, stop]);
}

export type PaneMotion = ReturnType<typeof usePaneMotion>;

/**
 * The hover nudge for a pane's collapse rail: `nudged` is true while the rail is hovered, and `railHover` holds the handlers to spread onto the RailToggle. The layout widens or narrows the pane by RAIL_NUDGE_PX while `nudged`.
 */
export function useRailNudge(motion: PaneMotion) {
  const [nudged, setNudged] = useState(false);
  const railHover = useMemo(
    () => ({
      onMouseEnter: () => motion.hover(true, () => setNudged(true)),
      onMouseLeave: () => motion.hover(false, () => setNudged(false)),
    }),
    [motion],
  );
  return { nudged, railHover };
}

function unclip(clipped: { current: { el: HTMLElement; overflow: string } | null }) {
  if (!clipped.current) return;
  clipped.current.el.style.overflow = clipped.current.overflow;
  clipped.current = null;
}

/**
 * Open and close a pane with motion. `value` is what the pane shows, null when it is closed. Returns `shown`, what to render: `value`, or while the pane eases shut the last thing it showed. `opening` is true for the one commit before the pane eases open: render it at width 0 then. With `animate` false (phones, reduced motion is handled inside), it opens and closes at once.
 */
export function usePanePresence<T>(value: T | null | undefined, motion: PaneMotion, animate: boolean): { shown: T | null; opening: boolean } {
  const current = value ?? null;
  const [last, setLast] = useState<T | null>(current);
  const [opening, setOpening] = useState(false);
  const [closing, setClosing] = useState(false);

  // Adjust during render (React's "storing information from previous renders"): remember what is open; on a fresh open, start at width 0.
  if (current !== null && current !== last) {
    setLast(current);
    if (last === null && animate) setOpening(true);
  }
  if (current === null && last !== null && !closing) {
    if (animate) setClosing(true);
    else setLast(null);
  }
  if (current !== null && closing) setClosing(false);

  useLayoutEffect(() => {
    if (opening) motion.enter(() => setOpening(false));
  }, [opening, motion]);

  useLayoutEffect(() => {
    if (!closing) return;
    motion.exit(() => {
      setClosing(false);
      setLast(null);
    });
    // Reopened before it finished closing: stop the close where it is.
    return () => motion.stop();
  }, [closing, motion]);

  return { shown: current ?? last, opening };
}

/** How long after the reader or page beside a pane changes that the pane's motion lets its text flow rather than holding it. Some panes collapse in the same commit as the change (the menu when an article opens), others an effect later (Search's filters, the workbench menu on a detail route). */
const READER_SETTLE_MS = 500;

/**
 * A pane that collapses to nothing (the menu, the entry list, a page's filter or contents rail, the copilot), eased whoever collapses it: its rail, a shortcut, or the store collapsing it to make room for a reader or panel. Returns the collapsed state to render, which trails `collapsed` while the pane eases: it stays open until it has eased shut, and opens before it eases out. The pane may unmount while collapsed.
 *
 * The pane's own content keeps its full width and is clipped while it moves, so it slides rather than re-wraps. `readerKey` names what the reader or page beside the pane shows: when it has just changed, that reader's text flows with the pane instead of being held, since it was laid out at a width that is about to change and its final width isn't known yet (the article may still be rendering). Held, it re-wrapped in one jump when the pane stopped.
 */
export function useEasedCollapse(collapsed: boolean, motion: PaneMotion, animate: boolean, readerKey?: string): boolean {
  const [shown, setShown] = useState(collapsed);
  const snapped = useRef(false);
  const lastReaderKey = useRef(readerKey);
  const readerChangedAt = useRef(Number.NEGATIVE_INFINITY);
  if (!animate && shown !== collapsed) {
    setShown(collapsed);
    snapped.current = true;
  }
  // Declared before the motion effect below, so a change in the same commit is seen by it.
  useLayoutEffect(() => {
    if (readerKey === lastReaderKey.current) return;
    lastReaderKey.current = readerKey;
    readerChangedAt.current = performance.now();
  }, [readerKey]);
  useLayoutEffect(() => {
    // A snap cuts short an ease still running, so it can't land later and undo the snap.
    if (snapped.current) {
      snapped.current = false;
      motion.stop();
    }
    if (!animate || shown === collapsed) return;
    const reflow = performance.now() - readerChangedAt.current < READER_SETTLE_MS;
    if (collapsed) motion.changeAfter(0, () => setShown(true), true, reflow);
    else motion.change(() => setShown(false), CLICK_MS, { inner: true, reflow });
  }, [collapsed, shown, animate, motion]);
  return animate ? shown : collapsed;
}

/**
 * A collapsible pane and its RailToggle, wired the same way everywhere: give `ref` to the pane, render it with `collapsed` (which trails the store while it eases, see useEasedCollapse), size it with `nudgeWidth(width)` while open, and spread `railHover` onto the RailToggle so hovering the rail narrows the pane by RAIL_NUDGE_PX, previewing the click.
 */
export function useCollapsiblePane<E extends HTMLElement = HTMLElement>(collapsedState: boolean, animate: boolean, readerKey?: string) {
  const ref = useRef<E>(null);
  const motion = usePaneMotion(ref);
  const { nudged, railHover } = useRailNudge(motion);
  const collapsed = useEasedCollapse(collapsedState, motion, animate, readerKey);
  const nudgeWidth = useCallback((width: number) => width - (nudged ? RAIL_NUDGE_PX : 0), [nudged]);
  return { ref, motion, collapsed, nudged, railHover, nudgeWidth };
}
