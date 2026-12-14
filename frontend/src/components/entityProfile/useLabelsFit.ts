import { useLayoutEffect, useState, type RefObject } from "react";

/** Where a rail label sits: "left" labels start at frac·W + nudge, "right" labels end there. */
export interface LabelPlacement {
  align: "left" | "right";
  frac: number;
  nudge: number;
}

/**
 * Whether a row of absolutely placed rail labels fits its container without overlapping. Each child of
 * `ref` is one label; its width is the wider of its first two children (name and date), which are
 * `max-content`, so the measurement holds whether the labels are laid out on the rail or stacked.
 */
export function useLabelsFit(ref: RefObject<HTMLElement | null>, placements: LabelPlacement[], gap = 12): boolean {
  const [fits, setFits] = useState(true);
  const key = JSON.stringify(placements);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => {
      const width = el.clientWidth;
      const kids = Array.from(el.children) as HTMLElement[];
      const spans = placements.map((p, i) => {
        const parts = Array.from(kids[i]?.children ?? []) as HTMLElement[];
        const w = Math.max(0, ...parts.slice(0, 2).map((c) => c.offsetWidth));
        const anchor = p.frac * width + p.nudge;
        return p.align === "left" ? [anchor, anchor + w] : [anchor - w, anchor];
      });
      let ok = spans.every(([a, b]) => a >= -1 && b <= width + 1);
      for (let i = 1; ok && i < spans.length; i++) {
        if (spans[i][0] < spans[i - 1][1] + gap) ok = false;
      }
      setFits(ok);
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
    // `key` stands in for `placements`, which is a fresh array every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ref, key, gap]);

  return fits;
}
