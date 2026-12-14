import { IconChevronLeft, IconX } from "@tabler/icons-react";
import { type ReactNode, type RefObject } from "react";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useUIStore } from "@/stores/uiStore";
import { ResizeHandle } from "@/components/ResizeHandle";
import { Hint, RailToggle } from "@/components/primitives";
import styles from "./EntryReader.module.css";

interface ReaderSidePanelProps {
  title: ReactNode;
  /** The reader's outer box, which bounds how wide the panel can be dragged. */
  containerRef: RefObject<HTMLElement | null>;
  onClose: () => void;
  children: ReactNode;
  /** Desktop: offer the Expand / Restore rail on the panel's edge (as the docked readers have). The host hides the article while `expanded`. */
  expandable?: boolean;
  expanded?: boolean;
  onToggleExpanded?: () => void;
  /** Leave out the header: the content has a top bar of its own (an entity profile, with its close X). */
  hideHeader?: boolean;
}

/**
 * The reader's right-hand panel (Contents, Intel, AI, Notes, Tags…): full height beside the text, with a resize handle on its edge. Shared by the article reader and the story reader so both panels look and behave the same.
 */
export function ReaderSidePanel({
  title,
  containerRef,
  onClose,
  children,
  expandable = false,
  expanded = false,
  onToggleExpanded,
  hideHeader = false,
}: ReaderSidePanelProps) {
  const closeButton = (
    <Hint title="Close panel" aside={<kbd>Esc</kbd>} align="end">
      <button className={styles.sidePanelClose} onClick={onClose} aria-label="Close panel">
        <IconX size={15} stroke={1.75} aria-hidden />
      </button>
    </Hint>
  );
  const isMobile = useIsMobile();
  const sidePanelWidth = useUIStore((s) => s.sidePanelWidth);
  const setSidePanelWidth = useUIStore((s) => s.setSidePanelWidth);

  return (
    <>
      {/* The panel's left edge: the resize handle, whose hairline is the divider. The × in the header and the open tab close the panel. */}
      {!isMobile && expandable && (
        <RailToggle
          side="right"
          collapsed={!expanded}
          onToggle={() => onToggleExpanded?.()}
          label="panel"
          verbs={["Expand", "Restore"]}
          // Expanded, the resize handle (whose hairline is the rail's right edge) is gone, so the rail draws that edge itself.
          className={expanded ? styles.railEdgeRight : undefined}
        />
      )}
      {!isMobile && !expanded && (
        <>
          <ResizeHandle
            label="panel"
            onResize={(delta) => {
              const container = containerRef.current;
              const maxWidth = container ? container.clientWidth - 100 : 2400;
              setSidePanelWidth(Math.min(sidePanelWidth - delta, maxWidth));
            }}
          />
        </>
      )}
      <aside
        className={styles.sidePanel}
        style={isMobile ? undefined : expanded ? { flex: 1, minWidth: 0 } : { width: sidePanelWidth }}
      >
        {!hideHeader && (
          <div className={styles.sidePanelHeader}>
            <span className={styles.sidePanelTitle}>{title}</span>
            <div className={styles.sidePanelHeaderActions}>{closeButton}</div>
          </div>
        )}
        <div className={styles.sidePanelContent}>{children}</div>
      </aside>
    </>
  );
}

/** The reader bar's first control: an X on desktop, "‹ Back" on a phone. */
export function ReaderCloseButton({ onClick, label }: { onClick: () => void; label: "Close article" | "Close story" }) {
  const isMobile = useIsMobile();
  if (isMobile) {
    return (
      <button className={styles.closeBtn} onClick={onClick}>
        <IconChevronLeft size={16} stroke={1.75} aria-hidden />
        Back
      </button>
    );
  }
  return (
    <Hint title={label} aside={<kbd>Esc</kbd>}>
      <button className={`${styles.iconBtn} ${styles.closeIconBtn}`} onClick={onClick} aria-label={label}>
        <IconX size={16} stroke={1.75} aria-hidden />
      </button>
    </Hint>
  );
}
