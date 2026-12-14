import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMarkRead, consumeKeptUnread, clearKeptUnread } from "@/hooks/useEntries";
import { useUIStore } from "@/stores/uiStore";
import { usePlayerStore } from "@/stores/playerStore";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useSwipe } from "@/hooks/useSwipe";
import { exportEntry } from "@/hooks/useExport";
import { Sidebar } from "@/components/Sidebar";
import { EntryList } from "@/components/EntryList";
import { ThreadReader } from "@/components/ThreadReader";
import { EntryReader } from "@/components/EntryReader";
import { AppHeader } from "@/components/AppHeader";
import { ResizeHandle } from "@/components/ResizeHandle";
import { useRailWidth } from "@/hooks/useRailWidth";
import { RailToggle } from "@/components/primitives";
import { AppSidePanel } from "@/components/sidePanel/AppSidePanel";
import styles from "./MainLayout.module.css";
import { isVisitorNow } from "@/stores/authStore";

export function MainLayout() {
  const sidebarCollapsed = useUIStore((s) => s.sidebarCollapsed);
  const toggleSidebar = useUIStore((s) => s.toggleSidebar);
  const sidebarWidth = useUIStore((s) => s.sidebarWidth);
  const setSidebarWidth = useUIStore((s) => s.setSidebarWidth);
  const readerOpen = useUIStore((s) => s.readerOpen);
  const selectedEntryId = useUIStore((s) => s.selectedEntryId);
  const selectedThreadSlug = useUIStore((s) => s.selectedThreadSlug);
  // An article opened from the story page docks beside it.
  const storyDockEntryId = useUIStore((s) => s.storyDockEntryId);
  const storyDockRail = useRailWidth("story-article", { default: 640, min: 420, max: 1100 });
  // As in the workbench's docked reader: the rail beside the docked article expands it over the story, and restores it.
  const [storyDockFullscreen, setStoryDockFullscreen] = useState(false);
  useEffect(() => {
    if (!storyDockEntryId) setStoryDockFullscreen(false);
  }, [storyDockEntryId]);
  const setSelectedThread = useUIStore((s) => s.setSelectedThread);
  const hasActiveTrack = usePlayerStore((s) => !!s.currentTrack || (s.mode === "speech" && !!s.speechTrack && s.isPlaying));
  const setSelectedEntry = useUIStore((s) => s.setSelectedEntry);
  const entryListWidth = useUIStore((s) => s.entryListWidth);
  const setEntryListWidth = useUIStore((s) => s.setEntryListWidth);
  const entryListCollapsed = useUIStore((s) => s.entryListCollapsed);
  const setEntryListCollapsed = useUIStore((s) => s.setEntryListCollapsed);
  const markReadOnScroll = useUIStore((s) => s.markReadOnScroll);
  const markRead = useMarkRead();

  // Auto-read (when markReadOnScroll is on): mark the previous entry read when the selection moves on. This lives in MainLayout (always mounted while reading) rather than in EntryList, because collapsing the entry list unmounts EntryList, and reader navigation (Next/Prev, j/k) would then change the selection with no mounted effect to catch it, leaving articles unread. Covers every navigation path: list clicks, reader nav, and closing the reader / switching scope (→ null). An article marked unread by hand while open is skipped (see consumeKeptUnread).
  const prevEntryIdRef = useRef<string | null>(null);
  // The article being read is the one docked beside a story, when there is one.
  const readingEntryId = storyDockEntryId ?? selectedEntryId;
  useEffect(() => {
    const prev = prevEntryIdRef.current;
    if (prev && prev !== readingEntryId) {
      // An article the reader marked unread while it was open stays unread.
      const keptUnread = consumeKeptUnread(prev);
      if (markReadOnScroll && !keptUnread) markRead.mutate(prev);
    }
    // A mark-unread made before this article was opened (e.g. from the list) doesn't exempt this visit.
    if (readingEntryId && readingEntryId !== prev) clearKeptUnread(readingEntryId);
    prevEntryIdRef.current = readingEntryId;
  }, [readingEntryId, markReadOnScroll, markRead]);

  const isMobile = useIsMobile();
  // With no article or story open, an entity in the side panel takes the reader's place beside the list (and its rails), as a docked article does when the article beside it closes.
  const sidePanelOpen = useUIStore((s) => s.sidePanelStack.length > 0);
  const panelAsReader = !readerOpen && sidePanelOpen && !isMobile;
  const listBeside = readerOpen || panelAsReader;
  const [searchParams, setSearchParams] = useSearchParams();

  // On mobile, ensure sidebar starts collapsed and stays collapsed on navigation
  useEffect(() => {
    if (isMobile) {
      useUIStore.getState().setSidebarCollapsed(true);
    }
  }, [isMobile, readerOpen, selectedEntryId]);

  // Open entry from ?entry= query parameter (used by triage, dashboards, etc.)
  useEffect(() => {
    const entryParam = searchParams.get("entry");
    if (entryParam) {
      setSelectedEntry(entryParam);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSelectedEntry, setSearchParams]);

  // Open a story thread from ?thread=<slug>. Threads have no page of their own (they are read in this reader), so this is how one is linked to or bookmarked.
  useEffect(() => {
    const threadParam = searchParams.get("thread");
    if (threadParam) {
      setSelectedThread(threadParam);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSelectedThread, setSearchParams]);

  // Global keyboard shortcuts
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      // A visitor has no commands, AI, notes, tags or export: those keys do nothing for them (the help lists only what works).
      const visitor = isVisitorNow();
      // Cmd+K / Ctrl+K: command mode in the header search field (Shift is reserved for the copilot)
      if (!visitor && (e.metaKey || e.ctrlKey) && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        useUIStore.getState().requestCommandMode();
        return;
      }

      const target = e.target as HTMLElement;
      const isInput =
        target.tagName === "INPUT" ||
        target.tagName === "TEXTAREA" ||
        target.tagName === "SELECT" ||
        !!target.closest?.("[data-select]") ||
        target.isContentEditable;
      // A modified key (⌘A, Ctrl+N) belongs to the browser, not to a panel shortcut.
      const modified = e.metaKey || e.ctrlKey || e.altKey;

      if (e.key === "Escape") {
        if (useUIStore.getState().shortcutsHelpOpen) {
          useUIStore.getState().closeShortcutsHelp();
          return;
        }
        // An open side panel closes first; then the article docked beside a story; then the story or article.
        if (readerOpen && useUIStore.getState().activeReaderPanel) useUIStore.getState().setActiveReaderPanel(null);
        else if (useUIStore.getState().storyDockEntryId) useUIStore.getState().closeStoryDock();
        else if (readerOpen) useUIStore.getState().setSelectedEntry(null);
      }

      // Panel shortcuts work the same with an article or a story open (not while typing).
      if (!isInput && !modified && readerOpen && (selectedEntryId || selectedThreadSlug)) {
        const currentPanel = useUIStore.getState().activeReaderPanel;
        if (e.key === "w") {
          e.preventDefault();
          useUIStore.getState().setActiveReaderPanel(currentPanel === "intel" ? null : "intel");
        } else if (visitor) {
          // The panels below are signed-in only.
        } else if (e.key === "a") {
          e.preventDefault();
          useUIStore.getState().setActiveReaderPanel(currentPanel === "ai" ? null : "ai");
        } else if (e.key === "n") {
          e.preventDefault();
          useUIStore.getState().setActiveReaderPanel(currentPanel === "notes" ? null : "notes");
        } else if (e.key === "t") {
          e.preventDefault();
          useUIStore.getState().setActiveReaderPanel(currentPanel === "tag" ? null : "tag");
        } else if (e.key === "e" && selectedEntryId) {
          e.preventDefault();
          exportEntry(selectedEntryId);
        }
      }

      if (e.key === "?" && !isInput) {
        e.preventDefault();
        useUIStore.getState().toggleShortcutsHelp();
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [readerOpen, selectedEntryId, selectedThreadSlug]);

  // An article docks on the right of whatever the reader pane shows, a story or an article, but never of itself.
  const showDock = readerOpen && !!storyDockEntryId && (!!selectedThreadSlug || (!!selectedEntryId && selectedEntryId !== storyDockEntryId));
  const storyDockExpanded = showDock && storyDockFullscreen && !isMobile;

  const renderEntryListAndReader = (listContent: React.ReactNode) => (
    <>
      {!entryListCollapsed && (
        <div
          className={`${styles.entryList} ${listBeside ? styles.withReader : ""}`}
          style={listBeside && !isMobile ? { width: entryListWidth, flex: "none" } : undefined}
        >
          {listContent}
        </div>
      )}
      {listBeside && !entryListCollapsed && !isMobile && (
        <ResizeHandle
          onResize={(delta) => setEntryListWidth(entryListWidth + delta)}
        />
      )}
      {listBeside && !isMobile && (
        <RailToggle
          // With the list open, the resize handle just before this already draws the line on its left; a second one beside it reads as a double border.
          side={entryListCollapsed ? "both" : "left"}
          collapsed={entryListCollapsed}
          onToggle={() => setEntryListCollapsed(!entryListCollapsed)}
          label="entry list"
          verbs={["Show", "Hide"]}
        />
      )}
      {panelAsReader && <AppSidePanel asReader />}
      {readerOpen && selectedThreadSlug && (
        <div className={`${styles.reader} ${storyDockExpanded ? styles.readerHidden : ""}`}>
          <ThreadReader slug={selectedThreadSlug} />
        </div>
      )}
      {readerOpen && !selectedThreadSlug && selectedEntryId && (
        <div className={`${styles.reader} ${storyDockExpanded ? styles.readerHidden : ""}`}>
          <EntryReader entryId={selectedEntryId} />
        </div>
      )}
      {/* The docked article: opened from a story or from a link inside an open article, it reads on the right while the story or article stays on the left, with the workbench reader's expand rail and resize handle. */}
      {showDock && !isMobile && (
        <RailToggle
          side="right"
          collapsed={!storyDockFullscreen}
          onToggle={() => setStoryDockFullscreen((v) => !v)}
          label="article"
          verbs={["Expand", "Restore"]}
        />
      )}
      {showDock && !isMobile && !storyDockExpanded && (
        <ResizeHandle
          label="article"
          onResize={(delta) => storyDockRail.handleProps.onResize(-delta)}
          onResizeStart={storyDockRail.handleProps.onResizeStart}
          onResizeEnd={storyDockRail.handleProps.onResizeEnd}
          onReset={storyDockRail.handleProps.onReset}
        />
      )}
      {showDock && (
        <aside
          className={`${styles.storyDock} ${storyDockExpanded ? styles.storyDockExpanded : ""}`}
          style={isMobile || storyDockExpanded ? undefined : storyDockRail.style}
        >
          <EntryReader entryId={storyDockEntryId!} />
        </aside>
      )}
    </>
  );

  const mainSwipeRef = useSwipe<HTMLElement>({
    onSwipeRight: () => {
      if (sidebarCollapsed && isMobile) toggleSidebar();
    },
    edgeOnly: true,
    edgeWidth: 25,
    threshold: 50,
    enabled: isMobile,
  });

  const sidebarSwipeRef = useSwipe<HTMLDivElement>({
    onSwipeLeft: () => useUIStore.getState().setSidebarCollapsed(true),
    threshold: 50,
    enabled: isMobile && !sidebarCollapsed,
  });

  return (
    <div className={`${styles.outerLayout} ${hasActiveTrack ? styles.withPlayer : ""}`}>
      <a href="#main-content" className={styles.skipLink}>Skip to content</a>
      <AppHeader onShowShortcuts={useUIStore.getState().openShortcutsHelp} />
      {/* Body: sidebar + main */}
      <div className={styles.layout}>
        <div
          ref={sidebarSwipeRef}
          className={`${styles.sidebar} ${sidebarCollapsed ? styles.collapsed : ""}`}
          style={!sidebarCollapsed && !isMobile ? { width: sidebarWidth, minWidth: sidebarWidth } : undefined}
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
          />
        )}
        <main id="main-content" className={styles.main} role="main" ref={mainSwipeRef}>
          {renderEntryListAndReader(<EntryList />)}
        </main>
        {/* Entity profiles (and articles opened from them) open here, beside the reader, from a link anywhere on the page. With no reader open it takes the reader's place inside the list pane instead. */}
        {!panelAsReader && <AppSidePanel />}
      </div>
      <div aria-live="polite" aria-atomic="true" className={styles.srOnly} />
    </div>
  );
}
