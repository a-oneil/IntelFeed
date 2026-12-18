/**
 * AppSidePanel — the app's shared right-hand panel, rendered by MainLayout and SidebarLayout beside their content.
 *
 * It shows the top of `uiStore.sidePanelStack`: an entity profile opened from a link anywhere in the app (`openEntityInPanel` / `EntityLink`), rendered by the same profile code as the full page. Back walks down the stack (actor → malware → CVE and back again); × and Escape close it.
 *
 * On desktop it docks the way the entity page docks its reader: the stock RailToggle (Expand / Restore) and ResizeHandle on its left edge and a persisted rail width. Expanded, the layout hides its page content and the panel takes the room, with the sidebar and its rails left in place. It has no header: the close X (and Back, when there is somewhere to go back to) sit at the top left, where the article reader keeps its close button. On a phone it is a full-screen sheet whose "‹ Back" closes it from the first page.
 */
import { type CSSProperties, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useLocation } from "react-router-dom";
import { useUIStore, type SidePanelItem } from "@/stores/uiStore";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useRailWidth } from "@/hooks/useRailWidth";
import { ResizeHandle } from "@/components/ResizeHandle";
import { RailToggle } from "@/components/primitives";
import { RAIL_NUDGE_PX, RAIL_PX, usePaneMotion, usePanePresence, useRailNudge } from "@/hooks/usePaneMotion";
import { getEntityLabel } from "@/utils/entityTheme";
import { PanelProfile } from "./PanelProfile";
import { PanelNavControls } from "./PanelNavControls";
import styles from "./AppSidePanel.module.css";

/** The path the panel was last shown on, shared by every mounted panel. */
let lastPanelPath: string | null = null;

function itemKey(item: SidePanelItem): string {
  return `${item.type}:${item.id}`;
}

function itemName(item: SidePanelItem | undefined): string {
  if (!item) return "";
  return item.label || getEntityLabel(item.type);
}

/** `asReader`: the feed has no article open, so the panel fills the reader's place beside the entry list (whose rails sit before it) instead of docking with rails of its own. */
export function AppSidePanel({ asReader = false }: { asReader?: boolean } = {}) {
  const stack = useUIStore((s) => s.sidePanelStack);
  const back = useUIStore((s) => s.sidePanelBack);
  const close = useUIStore((s) => s.closeSidePanel);
  const expanded = useUIStore((s) => s.sidePanelExpanded);
  const setExpanded = useUIStore((s) => s.setSidePanelExpanded);
  const isMobile = useIsMobile();
  const location = useLocation();
  // Same rail as the entity page's docked reader: a persisted width, double-click to reset.
  const rail = useRailWidth("side-panel", { default: 460, min: 360, max: 1100 });
  const top = stack[stack.length - 1];
  const prev = stack.length > 1 ? stack[stack.length - 2] : undefined;
  const open = stack.length > 0;

  // Expanded, the panel covers the page content (the element just before it in the layout row) and nothing to its left: the page stays laid out underneath, untouched, so closing or restoring lands exactly where you were, and the sidebar and its rails stay on screen.
  const markerRef = useRef<HTMLSpanElement>(null);
  // Expand / Restore animates the panel's width while the page's text holds still (usePaneMotion), and hovering the rail nudges the panel's edge the way a click would move it.
  const panelRef = useRef<HTMLElement>(null);
  const panelMotion = usePaneMotion(panelRef);
  const nudge = useRailNudge(panelMotion);
  const toggleExpanded = () => {
    const panel = panelRef.current;
    if (!panel) {
      setExpanded(!expanded);
    } else if (expanded) {
      panelMotion.change(() => setExpanded(false));
    } else {
      // Expanding: grow over the page content first (the change then covers it), leaving the rail beside the panel.
      const page = markerRef.current?.previousElementSibling;
      const pageLeft = page ? page.getBoundingClientRect().left : 0;
      panelMotion.changeAfter(panel.getBoundingClientRect().right - pageLeft - RAIL_PX, () => setExpanded(true));
    }
  };
  const [coverLeft, setCoverLeft] = useState(0);
  useLayoutEffect(() => {
    if (!expanded) return;
    const measure = () => {
      const page = markerRef.current?.previousElementSibling as HTMLElement | null;
      if (page) setCoverLeft(page.offsetLeft);
    };
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [expanded, isMobile]);

  // The panel belongs to the page it was opened on: changing page closes it. The last path is
  // kept at module level, because each layout mounts its own panel: a move from the reader to a
  // Workbench page starts a new instance that would otherwise never see the change.
  useEffect(() => {
    if (lastPanelPath !== null && lastPanelPath !== location.pathname) {
      useUIStore.getState().closeSidePanel();
    }
    lastPanelPath = location.pathname;
  }, [location.pathname]);

  // Escape closes the panel before anything else on the page does (the reader's own panel, the article). Capture phase, so the layouts' own Escape handlers never see it.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      // A dialog open over the page handles its own Escape.
      if (document.querySelector('[role="dialog"][aria-modal="true"]')) return;
      // So does an open menu or list (a Select, a completion list), or an expanded control inside
      // the panel: Escape closes that first.
      const target = e.target as Element | null;
      if (target?.closest?.('[role="listbox"], [role="menu"]')) return;
      if (target?.closest?.('[aria-expanded="true"]')?.closest("[data-side-panel]")) return;
      e.stopPropagation();
      close();
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open, close]);

  // Docked beside the page, the panel eases in when it opens and out when it closes, still showing the last profile while it goes. In the reader's place or on a phone it just appears.
  const presence = usePanePresence(top ?? null, panelMotion, !isMobile && !asReader);
  const shown = presence.shown;
  if (!shown) return null;

  const controls = <PanelNavControls canGoBack={!!prev} backTo={itemName(prev)} onBack={back} onClose={close} />;
  const body = <PanelProfile type={shown.type} id={shown.id} onClose={close} leading={controls} />;
  const label = `${getEntityLabel(shown.type)} profile`;

  const panelStyle = (): CSSProperties | undefined => {
    // The first render of an opening panel is at zero width; usePanePresence then eases it out to its own.
    if (presence.opening) return { width: 0, minWidth: 0 };
    // The hover nudge previews the click: the panel narrows before Restore and widens before Expand.
    const nudgePx = nudge.nudged ? RAIL_NUDGE_PX : 0;
    // Expanded, the panelExpanded class sizes the panel.
    if (expanded) return nudgePx ? { marginLeft: nudgePx } : undefined;
    return { ...rail.style, width: rail.width + nudgePx, minWidth: rail.width + nudgePx };
  };

  if (asReader && !isMobile) {
    return (
      <aside data-side-panel="" className={`${styles.panel} ${styles.panelExpanded}`} aria-label={label}>
        <div className={styles.content} key={itemKey(shown)}>
          {body}
        </div>
      </aside>
    );
  }

  if (isMobile) {
    return (
      <aside data-side-panel="" className={styles.sheet} aria-label={label}>
        <div className={styles.content} key={itemKey(shown)}>
          {body}
        </div>
      </aside>
    );
  }

  return (
    <>
      <span ref={markerRef} className={styles.marker} aria-hidden />
      <div className={expanded ? styles.cover : styles.dock} style={expanded ? { left: coverLeft } : undefined}>
      <RailToggle
        side="right"
        collapsed={!expanded}
        onToggle={toggleExpanded}
        label="panel"
        verbs={["Expand", "Restore"]}
        {...nudge.railHover}
        // Expanded, the resize handle (whose hairline is the rail's right edge) is gone, so the rail draws that edge itself.
        className={expanded ? styles.railEdgeRight : undefined}
      />
      {!expanded && (
        <ResizeHandle
          label="panel"
          onResize={(delta) => rail.handleProps.onResize(-delta)}
          onResizeStart={rail.handleProps.onResizeStart}
          onResizeEnd={rail.handleProps.onResizeEnd}
          onReset={rail.handleProps.onReset}
        />
      )}
      <aside
        ref={panelRef}
        data-side-panel=""
        className={`${styles.panel} ${expanded ? styles.panelExpanded : ""}`}
        style={panelStyle()}
        aria-label={label}
      >
        <div className={styles.content} key={itemKey(shown)}>
          {body}
        </div>
      </aside>
      </div>
    </>
  );
}
