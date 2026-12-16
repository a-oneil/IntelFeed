import { useEffect, useRef, type RefObject } from "react";
import { createPortal } from "react-dom";
import { useAnchoredPosition } from "@/components/primitives";
import { getEntityCssVar } from "@/utils/entityTheme";
import styles from "./MentionMenu.module.css";

/** One row of the @ menu: a record the question can name. */
export interface MentionOption {
  type: string;
  id: string;
  /** Inserted after the @ and shown in the row. */
  name: string;
  /** The record's type in words ("Threat Actor", "Article"). */
  typeLabel: string;
  /** A second line, such as "The article you're reading". */
  hint?: string | null;
}

interface MentionMenuProps {
  options: MentionOption[];
  activeIndex: number;
  onSelect: (option: MentionOption) => void;
  onHover: (index: number) => void;
  /** Shown instead of rows while the first results load, or when nothing matches. */
  status?: string | null;
  anchorRef: RefObject<HTMLElement | null>;
}

/** The menu that opens above the copilot input when an @ is typed. Like SlashCommandMenu, it only draws rows: the input's key handler drives it. */
export function MentionMenu({ options, activeIndex, onSelect, onHover, status, anchorRef }: MentionMenuProps) {
  const listRef = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const open = options.length > 0 || !!status;
  // Portaled: the copilot dock would clip a menu drawn inside it.
  const menuStyle = useAnchoredPosition(open, anchorRef, menuRef, { preferUp: true, matchWidth: true, gap: 6, inset: 12 });

  useEffect(() => {
    listRef.current?.querySelector<HTMLElement>(`[data-index="${activeIndex}"]`)?.scrollIntoView({ block: "nearest" });
  }, [activeIndex]);

  if (!open) return null;

  return createPortal(
    <div
      ref={menuRef}
      className={styles.menu}
      style={menuStyle}
      role="listbox"
      aria-label="Mention a record"
      onMouseDown={(e) => e.preventDefault()}
    >
      <div className={styles.list} ref={listRef}>
        {options.length === 0 && status && <div className={styles.status}>{status}</div>}
        {options.map((option, i) => (
          <button
            key={`${option.type}:${option.id}`}
            type="button"
            data-index={i}
            role="option"
            aria-selected={i === activeIndex}
            className={`${styles.row} ${i === activeIndex ? styles.rowActive : ""}`}
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => onSelect(option)}
            onMouseEnter={() => onHover(i)}
          >
            <span className={styles.dot} style={{ background: getEntityCssVar(option.type) }} aria-hidden />
            <span className={styles.text}>
              <span className={styles.name}>{option.name}</span>
              {option.hint && <span className={styles.hint}>{option.hint}</span>}
            </span>
            <span className={styles.type}>{option.typeLabel}</span>
          </button>
        ))}
      </div>
    </div>,
    document.body,
  );
}
