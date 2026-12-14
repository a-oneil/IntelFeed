import { useEffect, useRef } from "react";
import { IconArrowBackUp, IconHistory } from "@tabler/icons-react";
import type { CommandResult } from "./useCommandResults";
import styles from "./CommandMenu.module.css";

interface Props {
  id: string;
  results: CommandResult[];
  activeIndex: number;
  onActivate: (index: number) => void;
  /** Whether anything after the `>` has been typed, for the empty message. */
  filtering: boolean;
  isMac: boolean;
}

/**
 * The command list under the header search field while it is in command mode. It only draws; the field owns the query, the selection and the keys.
 */
export function CommandMenu({ id, results, activeIndex, onActivate, filtering, isMac }: Props) {
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = listRef.current?.querySelector<HTMLElement>(`[data-index="${activeIndex}"]`);
    // Optional call: jsdom does not implement scrollIntoView.
    el?.scrollIntoView?.({ block: "nearest" });
  }, [activeIndex]);

  let lastSection = "";

  return (
    <div className={styles.menu} id={id} role="listbox" aria-label="Commands">
      <div className={styles.results} ref={listRef}>
        {results.length === 0 && (
          <div className={styles.empty}>
            {filtering
              ? "No command matches. Press Esc to search articles and entities instead."
              : "No commands available."}
          </div>
        )}
        {results.map((item, idx) => {
          const header = item.section !== lastSection ? item.sectionLabel : null;
          lastSection = item.section;
          return (
            <div key={item.key}>
              {header && <div className={styles.sectionHeader}>{header}</div>}
              <button
                type="button"
                id={`${id}-${idx}`}
                role="option"
                aria-selected={idx === activeIndex}
                data-index={idx}
                className={`${styles.item} ${idx === activeIndex ? styles.selected : ""}`}
                // Keep focus in the field, so the selection and the caret survive the click.
                onMouseDown={(e) => e.preventDefault()}
                onClick={item.onSelect}
                onMouseEnter={() => onActivate(idx)}
              >
                {item.color && <span className={styles.dot} style={{ backgroundColor: item.color }} />}
                {item.kind === "recent-entity" && !item.color && (
                  <IconArrowBackUp className={styles.icon} stroke={1.75} aria-hidden />
                )}
                {item.kind === "recent" && <IconHistory className={styles.icon} stroke={1.75} aria-hidden />}
                {item.icon && <item.icon className={styles.icon} stroke={1.75} aria-hidden />}
                <span className={styles.label}>{item.label}</span>
                {item.sublabel && <span className={styles.sublabel}>{item.sublabel}</span>}
                {item.shortcut && <kbd className={styles.shortcut}>{item.shortcut}</kbd>}
              </button>
            </div>
          );
        })}
      </div>
      <div className={styles.footer}>
        <span><kbd className={styles.kbd}>↑↓</kbd> move</span>
        <span><kbd className={styles.kbd}>↵</kbd> run</span>
        <span><kbd className={styles.kbd}>esc</kbd> back to search</span>
        <span className={styles.footerEnd}><kbd className={styles.kbd}>{isMac ? "⌘K" : "Ctrl K"}</kbd> from anywhere</span>
      </div>
    </div>
  );
}
