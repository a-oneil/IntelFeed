import { Suspense, useEffect, useRef } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { useUIStore } from "@/stores/uiStore";
import { usePlayerStore } from "@/stores/playerStore";
import { useIntelStore } from "@/stores/intelStore";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useSwipe } from "@/hooks/useSwipe";
import { Sidebar } from "@/components/Sidebar";
import { AppHeader } from "@/components/AppHeader";
import { ResizeHandle } from "@/components/ResizeHandle";
import { RailToggle } from "@/components/primitives";
import { RAIL_NUDGE_PX, useEasedCollapse, usePaneMotion, useRailNudge } from "@/hooks/usePaneMotion";
import { RouteFallback } from "@/components/RouteFallback";
import { AppSidePanel } from "@/components/sidePanel/AppSidePanel";
import styles from "./SidebarLayout.module.css";
import { isVisitorNow } from "@/stores/authStore";

export function SidebarLayout() {
  const sidebarCollapsedState = useUIStore((s) => s.sidebarCollapsed);
  const toggleSidebar = useUIStore((s) => s.toggleSidebar);
  const sidebarWidth = useUIStore((s) => s.sidebarWidth);
  const setSidebarWidth = useUIStore((s) => s.setSidebarWidth);
  const hasActiveTrack = usePlayerStore((s) => !!s.currentTrack || (s.mode === "speech" && !!s.speechTrack && s.isPlaying));
  const isMobile = useIsMobile();
  // The rail animates the sidebar's width, holding the page's text still until it stops (usePaneMotion). Hovering it nudges the sidebar's edge the way a click would move it (useRailNudge).
  const sidebarRef = useRef<HTMLDivElement>(null);
  const sidebarMotion = usePaneMotion(sidebarRef);
  const sidebarNudge = useRailNudge(sidebarMotion);
  // Eased open and shut whatever changes it (the rail, a shortcut, the store); what renders trails the store while it eases. A new page, or the workbench's docked reader opening, is laid out as the sidebar moves: its text flows with it (useEasedCollapse's readerKey).
  const { pathname } = useLocation();
  const workbenchReader = useIntelStore((s) => s.workbenchReaderEntryId ?? s.workbenchReaderThreadSlug ?? "");
  const sidebarCollapsed = useEasedCollapse(sidebarCollapsedState, sidebarMotion, !isMobile, `${pathname}|${workbenchReader}`);
  // Hovering the rail narrows the open sidebar, previewing the collapse.
  const sidebarPx = sidebarWidth - (sidebarNudge.nudged ? RAIL_NUDGE_PX : 0);

  const sidebarSwipeRef = useSwipe<HTMLDivElement>({
    onSwipeLeft: () => useUIStore.getState().setSidebarCollapsed(true),
    threshold: 50,
    enabled: isMobile && !sidebarCollapsed,
  });

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (!isVisitorNow() && (e.metaKey || e.ctrlKey) && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        useUIStore.getState().requestCommandMode();
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);

  return (
    <div className={`${styles.outerLayout} ${hasActiveTrack ? styles.withPlayer : ""}`}>
      <AppHeader onShowShortcuts={useUIStore.getState().openShortcutsHelp} />
      <div className={styles.layout}>
        <div
          ref={(el) => {
            sidebarSwipeRef.current = el;
            sidebarRef.current = el;
          }}
          className={`${styles.sidebar} ${sidebarCollapsed ? styles.collapsed : ""} ${sidebarCollapsed && sidebarNudge.nudged ? styles.sidebarHintOpen : ""}`}
          style={!sidebarCollapsed && !isMobile ? { width: sidebarPx, minWidth: sidebarPx } : undefined}
        >
          <Sidebar />
        </div>
        {isMobile && !sidebarCollapsed && (
          <div className={styles.backdrop} onClick={toggleSidebar} />
        )}
        {!sidebarCollapsed && !isMobile && (
          <ResizeHandle
            onResize={(delta) => setSidebarWidth(sidebarWidth + delta)}
          />
        )}
        {!isMobile && (
          <RailToggle
            side="left"
            collapsed={sidebarCollapsed}
            onToggle={toggleSidebar}
            label="menu"
            {...sidebarNudge.railHover}
          />
        )}
        <div className={styles.content} data-text-pane="">
          {/* The Suspense boundary is here, not at the app root, so a suspending lazy page replaces only this pane and the header, sidebar and copilot dock stay mounted. */}
          <Suspense fallback={<RouteFallback />}>
            <Outlet />
          </Suspense>
        </div>
        {/* Entity profiles (and articles opened from them) open here, beside the page, from a link anywhere on it. */}
        <AppSidePanel />
      </div>
    </div>
  );
}
