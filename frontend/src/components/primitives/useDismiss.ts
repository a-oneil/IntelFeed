import { useEffect, type RefObject } from "react";

/**
 * Close an open popover on Escape or on a mouse press outside it. `refs` are the
 * parts that count as inside: the trigger and the portaled overlay.
 */
export function useDismiss(open: boolean, refs: RefObject<HTMLElement | null>[], onClose: () => void) {
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!refs.some((r) => r.current?.contains(t))) onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
    // refs are stable ref objects; onClose may change identity each render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
}
