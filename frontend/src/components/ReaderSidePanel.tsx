import { IconChevronLeft, IconX } from "@tabler/icons-react";
import { type CSSProperties, type ReactNode, type RefObject, useRef } from "react";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useUIStore } from "@/stores/uiStore";
import { ResizeHandle } from "@/components/ResizeHandle";
import { Hint, RailToggle } from "@/components/primitives";
import { RAIL_NUDGE_PX, RAIL_PX, usePaneMotion, usePanePresence, useRailNudge } from "@/hooks/usePaneMotion";
import styles from "./EntryReader.module.css";

interface ReaderSidePanelProps {
  /** Whether the panel is open. The host keeps rendering it closed, so it can ease shut showing what it last showed. */
  open: boolean;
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
  open,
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
  // Expand / Restore animates the panel's width while the article's text holds still (usePaneMotion), and hovering the rail nudges the panel's edge the way a click would move it.
  const panelRef = useRef<HTMLElement>(null);
  const panelMotion = usePaneMotion(panelRef);
  const nudge = useRailNudge(panelMotion);

  // Opening eases the panel in from the reader's edge. Closing eases it out while it still shows what it showed when open: the host has already moved on, so `shown` keeps the props from the last open render.
  const presence = usePanePresence(open ? true : null, panelMotion, !isMobile);
  const lastOpen = useRef({ title, children, expandable, expanded, hideHeader });
  if (open) lastOpen.current = { title, children, expandable, expanded, hideHeader };
  const shown = lastOpen.current;

  const toggleExpanded = () => {
    if (!onToggleExpanded) return;
    const panel = panelRef.current;
    if (!panel) {
      onToggleExpanded();
    } else if (shown.expanded) {
      panelMotion.change(onToggleExpanded);
    } else {
      // Expanding: grow over the article first (the change then hides it), leaving the rail beside the panel.
      const rowWidth = panel.parentElement?.clientWidth ?? panel.getBoundingClientRect().width;
      panelMotion.changeAfter(rowWidth - RAIL_PX, onToggleExpanded);
    }
  };

  const panelStyle = (): CSSProperties | undefined => {
    if (isMobile) return undefined;
    // The first render of an opening panel is at zero width; usePanePresence then eases it out to its own.
    if (presence.opening) return { width: 0, minWidth: 0 };
    // The hover nudge previews the click: the panel narrows before Restore and widens before Expand.
    const nudgePx = nudge.nudged ? RAIL_NUDGE_PX : 0;
    if (shown.expanded) return { flex: 1, minWidth: 0, marginLeft: nudgePx };
    return { width: sidePanelWidth + nudgePx };
  };

  if (!presence.shown) return null;

  return (
    <>
      {/* The panel's left edge: the resize handle, whose hairline is the divider. The × in the header and the open tab close the panel. */}
      {!isMobile && shown.expandable && (
        <RailToggle
          side="right"
          collapsed={!shown.expanded}
          onToggle={toggleExpanded}
          label="panel"
          verbs={["Expand", "Restore"]}
          {...nudge.railHover}
          // Expanded, the resize handle (whose hairline is the rail's right edge) is gone, so the rail draws that edge itself.
          className={shown.expanded ? styles.railEdgeRight : undefined}
        />
      )}
      {!isMobile && !shown.expanded && (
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
      <aside ref={panelRef} className={styles.sidePanel} style={panelStyle()}>
        {!shown.hideHeader && (
          <div className={styles.sidePanelHeader}>
            <span className={styles.sidePanelTitle}>{shown.title}</span>
            <div className={styles.sidePanelHeaderActions}>{closeButton}</div>
          </div>
        )}
        <div className={styles.sidePanelContent}>{shown.children}</div>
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
