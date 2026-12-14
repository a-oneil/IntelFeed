import { useEffect, useState, useCallback } from "react";
import styles from "./ReaderTOC.module.css";

/** The Contents tab shows whenever the article has section headings; one heading is no jump list, so it needs two. */
const MIN_CHARS = 0;
const MIN_HEADINGS = 2;

interface TOCEntry {
  id: string;
  text: string;
  level: number;
}

function slugify(text: string, seen: Set<string>): string {
  const base = "toc-" + text.toLowerCase().trim().replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "").slice(0, 60) || "section";
  let slug = base;
  let i = 2;
  while (seen.has(slug)) slug = `${base}-${i++}`;
  seen.add(slug);
  return slug;
}

/** The article's headings as a jump list. `entries` stays empty when the article has fewer than two headings, and the reader then offers no Contents tab.

    `resetKey` should change whenever the article content node may have been replaced (a new entry, or the reader leaving its loading state), so the scan re-attaches to the live node. */
export function useReaderTOC(
  containerRef: React.RefObject<HTMLDivElement | null>,
  contentLength: number,
  resetKey: string,
) {
  const [entries, setEntries] = useState<TOCEntry[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);

  const eligible = contentLength >= MIN_CHARS;

  useEffect(() => {
    if (!eligible) {
      setEntries([]);
      return;
    }
    const container = containerRef.current;
    if (!container) return;

    // Article HTML is injected via SafeHTML after this effect's first run, so observe for headings to appear and for later swaps (translation toggle).
    let canceled = false;

    const scan = () => {
      if (canceled) return;
      const headingEls = Array.from(container.querySelectorAll<HTMLElement>("h1, h2, h3"));
      if (headingEls.length < MIN_HEADINGS) {
        setEntries([]);
        return;
      }
      const seen = new Set<string>();
      const next: TOCEntry[] = headingEls.map((el) => {
        if (!el.id) el.id = slugify(el.textContent || "", seen);
        else seen.add(el.id);
        return { id: el.id, text: el.textContent || "", level: Number(el.tagName[1]) };
      });
      setEntries(next);
    };

    scan();
    const observer = new MutationObserver(() => scan());
    observer.observe(container, { childList: true, subtree: true });

    return () => {
      canceled = true;
      observer.disconnect();
    };
  }, [containerRef, eligible, resetKey]);

  // Scrollspy: highlight whichever heading is nearest the top of the viewport.
  useEffect(() => {
    if (entries.length === 0) return;
    const els = entries.map((e) => document.getElementById(e.id)).filter(Boolean) as HTMLElement[];
    if (els.length === 0) return;

    const io = new IntersectionObserver(
      (observed) => {
        const visible = observed.filter((o) => o.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible[0]) setActiveId(visible[0].target.id);
      },
      { rootMargin: "-64px 0px -70% 0px" },
    );
    els.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, [entries]);

  return { entries: eligible ? entries : [], activeId };
}

/** The contents list shown in the reader's side panel. */
export function ReaderTOCList({
  entries,
  activeId,
  onJump,
}: {
  entries: TOCEntry[];
  activeId: string | null;
  onJump?: (id: string) => void;
}) {
  const handleJump = useCallback(
    (id: string) => {
      document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
      onJump?.(id);
    },
    [onJump],
  );

  if (entries.length === 0) {
    return <p className={styles.tocEmpty}>This article has no sections to list.</p>;
  }

  return (
    <ul className={styles.tocList}>
      {entries.map((e) => (
        <li key={e.id} className={styles.tocItem} style={{ paddingLeft: `${(e.level - 1) * 12}px` }}>
          <button
            className={`${styles.tocLink} ${activeId === e.id ? styles.tocLinkActive : ""}`}
            onClick={() => handleJump(e.id)}
            title={e.text}
          >
            {e.text}
          </button>
        </li>
      ))}
    </ul>
  );
}
