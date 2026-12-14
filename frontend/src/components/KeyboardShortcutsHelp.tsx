import { IconX } from "@tabler/icons-react";
import { useFocusTrap } from "@/hooks/useFocusTrap";
import { useIsVisitor } from "@/stores/authStore";
import styles from "./KeyboardShortcutsHelp.module.css";

import { Hint } from "@/components/primitives";
interface KeyboardShortcutsHelpProps {
  onClose: () => void;
}

const SHORTCUTS = [
  { section: "Navigation", items: [
    { key: "j / \u2193", action: "Next article or story" },
    { key: "k / \u2191", action: "Previous article or story" },
    { key: "o / Enter", action: "Open original article" },
  ]},
  { section: "Actions", items: [
    { key: "s", action: "Star / unstar" },
    { key: "b", action: "Bookmark / unbookmark" },
    { key: "m", action: "Toggle read / unread" },
    { key: "Shift+M", action: "Mark all above as read" },
    { key: "x", action: "Select / deselect for bulk actions" },
    { key: "t", action: "Toggle tags panel" },
    { key: "e", action: "Export current entry as markdown" },
  ]},
  { section: "Panels", items: [
    { key: "w", action: "Toggle intel panel" },
    { key: "a", action: "Toggle AI panel" },
    { key: "n", action: "Toggle notes panel" },
    { key: "Ctrl+K / \u2318+K", action: "Commands (or type > in search)" },
    { key: "/", action: "Open search" },
    { key: "Escape", action: "Close reader / search / panel" },
    { key: "?", action: "Show this help" },
  ]},
  { section: "Note Editor", items: [
    { key: "Ctrl+S / \u2318+S", action: "Save note" },
    { key: "Ctrl+B / \u2318+B", action: "Bold" },
    { key: "Ctrl+I / \u2318+I", action: "Italic" },
    { key: "Escape", action: "Close editor" },
  ]},
];

/** The keys a visitor can use: moving through articles and the intel panel. Read state, stars, tags, export, AI, notes, bulk selection, search and commands are signed-in only. */
const VISITOR_KEYS = new Set(["j / \u2193", "k / \u2191", "o / Enter", "w", "Escape", "?"]);
const VISITOR_SHORTCUTS = SHORTCUTS.map((section) => ({
  ...section,
  items: section.items.filter((item) => VISITOR_KEYS.has(item.key)),
})).filter((section) => section.items.length > 0);

export function KeyboardShortcutsHelp({ onClose }: KeyboardShortcutsHelpProps) {
  const shortcuts = useIsVisitor() ? VISITOR_SHORTCUTS : SHORTCUTS;
  const trapRef = useFocusTrap<HTMLDivElement>();

  return (
    <div className={styles.overlay} onClick={onClose}>
      <div className={styles.modal} onClick={(e) => e.stopPropagation()} ref={trapRef} role="dialog" aria-modal="true" aria-label="Keyboard shortcuts">
        <div className={styles.header}>
          <h2>Keyboard Shortcuts</h2>
          <Hint title="Close"><button className={styles.closeBtn} onClick={onClose} aria-label="Close"><IconX size={16} stroke={1.75} aria-hidden /></button></Hint>
        </div>
        <div className={styles.body}>
          {shortcuts.map((section) => (
            <div key={section.section} className={styles.section}>
              <h3 className={styles.sectionTitle}>{section.section}</h3>
              <div className={styles.shortcutList}>
                {section.items.map((item) => (
                  <div key={item.key} className={styles.shortcutRow}>
                    <kbd className={styles.key}>{item.key}</kbd>
                    <span className={styles.action}>{item.action}</span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
