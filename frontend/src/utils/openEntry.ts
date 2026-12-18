import { useCallback } from "react";
import { useLocation, useNavigate, type NavigateFunction } from "react-router-dom";
import { useIntelStore } from "@/stores/intelStore";
import { useUIStore } from "@/stores/uiStore";

/**
 * The one answer to "where does clicking an entry open it?".
 *
 * Under `/workbench` — entity profiles included — the docked reader on the right is the reader: the surface you clicked from stays in place and acts as the list. Writing `uiStore.setSelectedEntry` there does nothing visible, because the dock reads `intelStore.workbenchReaderEntryId` and nothing on screen is bound to the feed's selection.
 *
 * Everywhere else the feed reader owns the entry, so the selection goes to `uiStore` and the caller lands on a route that renders it.
 */

/** Routes that render `uiStore.selectedEntryId` themselves — the feed shell (`MainLayout`, including its feeds mount) and the search page. Clicking an entry there moves that surface's own selection; it must not bounce the analyst to the feed root. */
const SELECTION_READER_PATHS = new Set(["/", "/feeds", "/search"]);

export function openEntryAt(pathname: string, entryId: string, navigate?: NavigateFunction) {
  if (pathname.startsWith("/workbench")) {
    useIntelStore.getState().openWorkbenchReader(entryId);
    return;
  }
  useUIStore.getState().setSelectedEntry(entryId);
  if (!SELECTION_READER_PATHS.has(pathname)) navigate?.("/");
}

/** Routes whose main layout can dock a second article beside the one being read (the feed shell). The search page has a reader of its own with no dock. */
const DOCK_READER_PATHS = new Set(["/", "/feeds"]);

/**
 * Opening an article from inside one already open (a "More like this" row, an echo, an entity's recent articles, a copilot citation).
 *
 * In the feed, with an article or a story open, the linked article docks on the right and the one you came from stays on the left, as a story docks its articles. Under `/workbench` it replaces the workbench's docked reader, and anywhere else it opens as `openEntryAt` would.
 */
export function openLinkedEntryAt(pathname: string, entryId: string, navigate?: NavigateFunction) {
  if (pathname.startsWith("/workbench")) {
    useIntelStore.getState().openWorkbenchReader(entryId);
    return;
  }
  const ui = useUIStore.getState();
  const readerShowing = ui.readerOpen && (!!ui.selectedEntryId || !!ui.selectedThreadSlug);
  if (DOCK_READER_PATHS.has(pathname) && readerShowing && entryId !== ui.selectedEntryId) {
    ui.openStoryDock(entryId);
    return;
  }
  openEntryAt(pathname, entryId, navigate);
}

/** Hook form of `openLinkedEntryAt`. */
export function useOpenLinkedEntry() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  return useCallback((entryId: string) => openLinkedEntryAt(pathname, entryId, navigate), [pathname, navigate]);
}

/** Hook form: `const openEntry = useOpenEntry()` then `openEntry(id)`. */
export function useOpenEntry() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  return useCallback((entryId: string) => openEntryAt(pathname, entryId, navigate), [pathname, navigate]);
}

/** Routes that render `uiStore.selectedThreadSlug` in their own reader pane: the feed root and the search page. */
const THREAD_READER_PATHS = new Set(["/", "/search"]);

/** Same rule for the story a set of articles belongs to: under `/workbench` the thread opens in the workbench dock, and on the search page in that page's reader, rather than sending the analyst to the feed. */
export function useOpenThread() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  return useCallback(
    (slug: string) => {
      if (pathname.startsWith("/workbench")) {
        useIntelStore.getState().openWorkbenchThread(slug);
        return;
      }
      useUIStore.getState().setSelectedThread(slug);
      if (!THREAD_READER_PATHS.has(pathname)) navigate("/");
    },
    [pathname, navigate],
  );
}
