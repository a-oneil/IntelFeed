/**
 * Carries an article's reading position across a remount.
 *
 * Closing the left reader makes the docked article the main one. React mounts it afresh in the main slot, which is also wider, so the text reflows: a pixel offset would land on a different paragraph. The position is kept as "this block was at the top of the view, this far down" and the same block is brought back to the same place.
 */

const BLOCKS = "h1, h2, h3, h4, h5, h6, p, li, pre, blockquote, figure, table, img";

/** Each mounted reader's scroll area, by entry id. */
const scrollAreas = new Map<string, HTMLElement>();

interface Anchor {
  /** Index of the top block among the scroll area's blocks. */
  index: number;
  /** Its top edge relative to the scroll area's top edge, in px (negative when it starts above the view). */
  offset: number;
  /** Fallback for an article with no blocks: the share of the way down. */
  ratio: number;
}

/** Positions waiting for the next reader of that entry to mount. */
const pending = new Map<string, Anchor>();

export function registerReaderScroll(entryId: string, el: HTMLElement | null): () => void {
  if (!el) return () => {};
  scrollAreas.set(entryId, el);
  return () => {
    if (scrollAreas.get(entryId) === el) scrollAreas.delete(entryId);
  };
}

/** Call just before the reader for `entryId` is replaced by a new one: the block at the top of its view is kept for the next mount. */
export function keepReaderScroll(entryId: string): void {
  const el = scrollAreas.get(entryId);
  if (!el) return;
  const viewTop = el.getBoundingClientRect().top;
  const blocks = Array.from(el.querySelectorAll<HTMLElement>(BLOCKS));
  const index = blocks.findIndex((b) => b.getBoundingClientRect().bottom > viewTop + 1);
  const max = el.scrollHeight - el.clientHeight;
  pending.set(entryId, {
    index,
    offset: index >= 0 ? blocks[index].getBoundingClientRect().top - viewTop : 0,
    ratio: max > 0 ? el.scrollTop / max : 0,
  });
}

/** On mount: bring the kept block back to the same place, retrying for a moment while the article's content lays out. */
export function restoreReaderScroll(entryId: string, el: HTMLElement): void {
  const anchor = pending.get(entryId);
  if (!anchor) return;
  pending.delete(entryId);
  let tries = 0;
  let settled = 0;
  const apply = () => {
    const blocks = el.querySelectorAll<HTMLElement>(BLOCKS);
    const block = anchor.index >= 0 ? blocks[anchor.index] : undefined;
    if (block) {
      const delta = block.getBoundingClientRect().top - el.getBoundingClientRect().top - anchor.offset;
      el.scrollTop += delta;
      settled = Math.abs(delta) <= 2 ? settled + 1 : 0;
    } else {
      el.scrollTop = anchor.ratio * (el.scrollHeight - el.clientHeight);
    }
    // Images, highlights and the entity underlines can still be shifting the layout: keep correcting until the block holds still for a few frames, or a second has passed.
    if (settled < 5 && tries++ < 60) requestAnimationFrame(apply);
  };
  apply();
}
