import { useEffect, useRef, type RefObject } from "react";
import { createPortal } from "react-dom";
import { useAnchoredPosition } from "@/components/primitives";
import type { CopilotCommand } from "@/components/copilotCommands";
import styles from "./SlashCommandMenu.module.css";

interface SlashCommandMenuProps {
  /** Filtered commands to display (already matched against the typed query). */
  commands: CopilotCommand[];
  /** Index of the currently highlighted command (arrow-key navigation). */
  activeIndex: number;
  /** Select a command (Enter/click) — parent fills the input with its prompt. */
  onSelect: (command: CopilotCommand) => void;
  /** Hover/keyboard move updates the active index. */
  onHover: (index: number) => void;
  /** The composer the menu opens above (portaled to the body, positioned against this). */
  anchorRef: RefObject<HTMLElement | null>;
}

/** Floating menu of preset copilot slash commands, rendered above the input when the user types "/" at the start of an empty input. Purely presentational: keyboard handling (arrows/Enter/Esc) lives in the parent's key handler; this component only renders rows and reports hover/click. */
export function SlashCommandMenu({
  commands,
  activeIndex,
  onSelect,
  onHover,
  anchorRef,
}: SlashCommandMenuProps) {
  const listRef = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  // Portaled so the copilot dock doesn't clip the menu above the composer.
  const menuStyle = useAnchoredPosition(commands.length > 0, anchorRef, menuRef, {
    preferUp: true,
    matchWidth: true,
    gap: 6,
    inset: 12,
  });

  // Keep the highlighted row scrolled into view as the user arrows through.
  useEffect(() => {
    const active = listRef.current?.querySelector<HTMLElement>(
      `[data-index="${activeIndex}"]`,
    );
    active?.scrollIntoView({ block: "nearest" });
  }, [activeIndex]);

  if (commands.length === 0) return null;

  return createPortal(
    <div
      ref={menuRef}
      className={styles.menu}
      style={menuStyle}
      role="listbox"
      aria-label="Slash commands"
      // Focus stays in the textarea, which drives arrow/Enter/Tab selection.
      onMouseDown={(e) => e.preventDefault()}
    >
      <div className={styles.list} ref={listRef}>
        {commands.map((command, i) => (
          <button
            key={command.id}
            type="button"
            data-index={i}
            role="option"
            aria-selected={i === activeIndex}
            className={`${styles.row} ${i === activeIndex ? styles.rowActive : ""}`}
            // Prevent the textarea from blurring before the click registers.
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => onSelect(command)}
            onMouseEnter={() => onHover(i)}
          >
            <span className={styles.label}>{command.label}</span>
            <span className={styles.hint}>{command.hint}</span>
          </button>
        ))}
      </div>
    </div>,
    document.body,
  );
}
