import { IconBolt, IconChevronRight, IconFileText, IconFoldDown, IconFoldUp, IconFolderPlus, IconInbox, IconPlus, IconRefresh, IconSearch, IconShield, IconUpload, IconX } from "@tabler/icons-react";
import { useState, useRef, useEffect, useLayoutEffect, useCallback, type ReactNode } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import { useCategories, useFeeds, useDeleteFeed, useRefreshFeed, useUpdateFeed, useCreateCategory, useUpdateCategory, useDeleteCategory } from "@/hooks/useFeeds";
import { useMarkAllRead, useUnreadRows, useVisitorArticleCount } from "@/hooks/useEntries";
import { useBulkExtract, useBulkTranslate } from "@/hooks/useIntelligence";
import { useSavedSearches, useDeleteSavedSearch, useUpdateSavedSearch } from "@/hooks/useSearch";
import { logoutDestination, useAuthStore, useIsVisitor } from "@/stores/authStore";
import { useMayOpenEditor } from "@/hooks/useAutomationPlatform";
import { useUIStore } from "@/stores/uiStore";
import { useOpenSavedSearch } from "@/hooks/useOpenSavedSearch";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useLongPress } from "@/hooks/useLongPress";
import { useUndoableDelete } from "@/hooks/useUndoableDelete";
import { useStaleBundle } from "@/hooks/useBuildVersion";
import { WorkbenchNav } from "./WorkbenchNav";
import { EngineStatusBar } from "./EngineStatusButton";
import { IngestModal } from "./IngestModal";
import { EditFeedModal } from "./feedModal/EditFeedModal";
import { EditCategoryModal } from "./EditCategoryModal";
import { Tooltip } from "./Tooltip";
import { Hint } from "./primitives";
import { FeedTypeIcon } from "./FeedTypeIcon";
import { deriveIntelLevel } from "./IntelLevelBadge";
import type { Category, Feed } from "@/api/types";
import { BrandButton } from "./BrandButton";
import styles from "./Sidebar.module.css";
import { promptDialog } from "@/utils/dialog";
import { describeHealthWarning, describePauseReason } from "@/utils/feedHealth";

/** Where the footer link points. Hard-coded to the upstream repo; a fork changes this one line. */
const REPO_URL = "https://github.com/a-oneil/IntelFeed";

/** Hover text for the footer's version: the commit and when it was built. */
function buildStampTitle(): string {
  const parts = [`Version ${__APP_VERSION__}`];
  if (__GIT_SHA__) parts.push(`commit ${__GIT_SHA__}`);
  if (__BUILD_TIME__) {
    const built = new Date(__BUILD_TIME__);
    if (!Number.isNaN(built.getTime())) parts.push(`built ${built.toLocaleString()}`);
  }
  if (__GIT_SHA__) parts.push("open on GitHub");
  return parts.join(" · ");
}

/** Format large counts to fit in a fixed-width badge (e.g. 13272 → "13.3k") */
function useClampedContextMenu() {
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number } | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!contextMenu) return;
    const handler = () => setContextMenu(null);
    window.addEventListener("click", handler);
    return () => window.removeEventListener("click", handler);
  }, [contextMenu]);

  useLayoutEffect(() => {
    if (!contextMenu || !menuRef.current) return;
    const rect = menuRef.current.getBoundingClientRect();
    const PAD = 8;
    let x = contextMenu.x;
    let y = contextMenu.y;
    if (rect.right > window.innerWidth - PAD) {
      x = Math.max(PAD, window.innerWidth - rect.width - PAD);
    }
    if (rect.bottom > window.innerHeight - PAD) {
      y = Math.max(PAD, window.innerHeight - rect.height - PAD);
    }
    if (x !== contextMenu.x || y !== contextMenu.y) {
      setContextMenu({ x, y });
    }
  }, [contextMenu]);

  return { contextMenu, setContextMenu, menuRef };
}

function formatCount(n: number): string {
  if (n < 10000) return String(n);
  if (n < 1000000) return (n / 1000).toFixed(n < 100000 ? 1 : 0) + "k";
  return (n / 1000000).toFixed(1) + "M";
}

/** The personal virtual folders, listed under "Saved". Each lists every matching article, read or not, so the rows carry no count. Visitors have none of these. */
const QUICK_VIEWS: { folder: "watched" | "bookmarked" | "starred"; label: string }[] = [
  { folder: "bookmarked", label: "Bookmarked" },
  { folder: "starred", label: "Starred" },
  { folder: "watched", label: "Watched" },
];

/** Stroke icons (24-unit box) for the Saved rows. */
const QUICK_VIEW_ICONS: Record<(typeof QUICK_VIEWS)[number]["folder"], ReactNode> = {
  watched: (
    <>
      <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" />
      <circle cx="12" cy="12" r="3" />
    </>
  ),
  bookmarked: <path d="M19 21l-7-5-7 5V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2z" />,
  starred: <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />,
};

export function Sidebar() {
  const { data: feedsData } = useFeeds();
  const { data: categories } = useCategories();
  const navigate = useNavigate();
  const location = useLocation();
  const logout = useAuthStore((s) => s.logout);
  // Public read-only mode: no personal views, no tools, nothing that writes.
  const isVisitor = useIsVisitor();
  const mayOpenEditor = useMayOpenEditor();

  // Navigate to main feed view if not already there
  const goHome = useCallback(() => {
    if (location.pathname !== "/") navigate("/");
  }, [location.pathname, navigate]);
  const setSelectedFeed = useUIStore((s) => s.setSelectedFeed);
  const setSelectedCategory = useUIStore((s) => s.setSelectedCategory);
  const selectedFeedId = useUIStore((s) => s.selectedFeedId);
  const selectedCategoryId = useUIStore((s) => s.selectedCategoryId);
  const virtualFolder = useUIStore((s) => s.virtualFolder);
  const setVirtualFolder = useUIStore((s) => s.setVirtualFolder);
  const visitorCount = useVisitorArticleCount(isVisitor);

  const openSavedSearch = useOpenSavedSearch();
  const sidebarCollapsed = useUIStore((s) => s.sidebarCollapsed);
  // Add-feed dialog is app-level (rendered by GlobalModals) so ⌘K commands can open it and a collapsed sidebar can't hide it.
  const openAddFeed = useUIStore((s) => s.openAddFeed);
  const toggleSidebar = useUIStore((s) => s.toggleSidebar);
  const { data: savedSearches } = useSavedSearches();
  const deleteSavedSearch = useDeleteSavedSearch();
  const undoableDeleteSearch = useUndoableDelete();
  const updateSavedSearch = useUpdateSavedSearch();
  const isMobile = useIsMobile();

  const closeSidebarIfMobile = useCallback(() => {
    if (isMobile && !sidebarCollapsed) {
      toggleSidebar();
    }
  }, [isMobile, sidebarCollapsed, toggleSidebar]);

  // The sidebar shows one half of the app at a time — the feed tree, or the workbench's sections. The switch at the top is the only always-visible sign that this app is more than a reader.
  const sidebarMode = useUIStore((s) => s.sidebarMode);
  const setSidebarMode = useUIStore((s) => s.setSidebarMode);

  // Routes drive the mode, not just the switch: a deep link, a back button, or a copilot hand-off into an entity profile must land with the workbench nav already showing. setState rather than setSidebarMode — the action also expands the sidebar, which would fight the detail-route auto-collapse. Settings and search belong to neither half, so they leave the mode alone.
  useEffect(() => {
    const path = location.pathname;
    if (path.startsWith("/workbench")) {
      useUIStore.setState({ sidebarMode: "workbench" });
    } else if (path === "/" || path === "/automation") {
      useUIStore.setState({ sidebarMode: "reading" });
    }
  }, [location.pathname]);

  // One-time nudge on the Workbench half of the switch: a small pulsing dot until the user has visited Workbench once (on this browser).
  const [workbenchSeen, setWorkbenchSeen] = useState(
    () => localStorage.getItem("intelfeed-workbench-seen") === "1",
  );
  useEffect(() => {
    if (sidebarMode === "workbench" && !workbenchSeen) {
      localStorage.setItem("intelfeed-workbench-seen", "1");
      setWorkbenchSeen(true);
    }
  }, [sidebarMode, workbenchSeen]);

  const switchMode = useCallback(
    (mode: "reading" | "workbench") => {
      setSidebarMode(mode);
      const inWorkbench = location.pathname.startsWith("/workbench");
      if (mode === "workbench" && !inWorkbench) navigate("/workbench");
      if (mode === "reading" && inWorkbench) navigate("/");
    },
    [setSidebarMode, location.pathname, navigate],
  );

  const renderQuickChip = (qv: (typeof QUICK_VIEWS)[number]) => (
    <button
      key={qv.folder}
      className={`${styles.navItem} ${styles.viewRow} ${location.pathname === "/" && virtualFolder === qv.folder ? styles.active : ""}`}
      onClick={() => { setVirtualFolder(qv.folder); goHome(); closeSidebarIfMobile(); }}
    >
      <svg className={styles.viewIcon} width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        {QUICK_VIEW_ICONS[qv.folder]}
      </svg>
      <span className={styles.navLabel}>{qv.label}</span>
    </button>
  );

  const [showIngestModal, setShowIngestModal] = useState(false);
  const [showNewCategory, setShowNewCategory] = useState(false);
  const [newCategoryName, setNewCategoryName] = useState("");
  const [feedSearchActive, setFeedSearchActive] = useState(false);
  const [feedSearchQuery, setFeedSearchQuery] = useState("");
  const feedSearchInputRef = useRef<HTMLInputElement>(null);
  const feedsSectionCollapsed = useUIStore((s) => s.feedsSectionCollapsed);
  const setFeedsSectionCollapsed = useUIStore((s) => s.setFeedsSectionCollapsed);
  const savedSearchesSectionCollapsed = useUIStore((s) => s.savedSearchesSectionCollapsed);
  const setSavedSearchesSectionCollapsed = useUIStore((s) => s.setSavedSearchesSectionCollapsed);
  const [collapsedCategories, setCollapsedCategories] = useState<Set<string> | null>(null);
  const createCategory = useCreateCategory();

  // Only ever true for a stamped image build; see useStaleBundle.
  const { stale: bundleStale, serverVersion } = useStaleBundle();

  // Default all categories to collapsed on first load
  useEffect(() => {
    if (collapsedCategories === null && categories && categories.length > 0) {
      setCollapsedCategories(new Set(categories.map((c) => c.id)));
    }
  }, [categories, collapsedCategories]);

  const feeds = feedsData?.items || [];
  // Rows of the main list, not a sum over feeds: a story is one row, and a copy of an article already read elsewhere is none.
  const totalUnread = useUnreadRows().data?.total ?? 0;

  // Group feeds by category
  const sortByTitle = (a: Feed, b: Feed) =>
    (a.custom_title || a.title).localeCompare(b.custom_title || b.title, undefined, { sensitivity: "base" });
  // Manual Uploads is a system feed, not a subscription: it has no category by design and sits above the tree as its own row rather than under an "Uncategorized" label. Filing it in a category moves it into that node.
  const manualFeed = feeds.find((s) => s.feed_type === "manual" && !s.is_muted && !s.category_id) ?? null;
  const uncategorized = feeds
    .filter((s) => !s.category_id && !s.is_muted && s.id !== manualFeed?.id)
    .sort(sortByTitle);
  const categorizedFeeds = (catId: string) => feeds.filter((s) => s.category_id === catId && !s.is_muted).sort(sortByTitle);
  // Feeds "by unread": categories rank by active (non-muted) unread total, muted feeds are pulled out of the tree into the bottom fold, and each header gets a volume bar scaled to the busiest category.
  const categoryUnread = (catId: string) =>
    feeds.reduce((sum, s) => (s.category_id === catId && !s.is_muted ? sum + s.unread_count : sum), 0);
  const mutedFeeds = feeds.filter((s) => s.is_muted).sort(sortByTitle);

  const toggleCategory = useCallback((catId: string) => {
    setCollapsedCategories((prev) => {
      const next = new Set(prev);
      if (next.has(catId)) {
        next.delete(catId);
      } else {
        next.add(catId);
      }
      return next;
    });
  }, []);

  const collapseAll = useCallback(() => {
    if (categories) {
      setCollapsedCategories(new Set(categories.map((c) => c.id)));
    }
  }, [categories]);

  const expandAll = useCallback(() => {
    setCollapsedCategories(new Set());
  }, []);

  const collapsed = collapsedCategories ?? new Set<string>();
  const allCollapsed = categories ? categories.length > 0 && collapsed.size >= categories.length : false;

  // Reading-mode sections, rendered top to bottom in this fixed order.
  const sectionRenderers: Record<"nav" | "saved_searches" | "feeds", () => ReactNode> = {
    nav: () => {
      const allItemsActive = location.pathname === "/" && !selectedFeedId && !selectedCategoryId && !virtualFolder;
      return (
        <div className={styles.section}>
          {/* Grouped like the Feeds list below: lists to read, things you saved, tools. The headings use the same style as Feeds so the sidebar reads as one outline. */}
          <div className={`${styles.sectionHeader} ${styles.plainSectionHeader}`}>Read</div>
          <button
            className={`${styles.navItem} ${styles.viewRow} ${allItemsActive ? styles.active : ""}`}
            onClick={() => { setSelectedFeed(null); setSelectedCategory(null); setVirtualFolder(null); goHome(); closeSidebarIfMobile(); }}
          >
            <IconInbox size={15} stroke={1.75} className={styles.viewIcon} aria-hidden />
            {/* A visitor has read nothing, so "unread" would be everything. */}
            <span className={styles.navLabel}>{isVisitor ? "Articles · last 24h" : "Unread"}</span>
            <span className={styles.feedCount}>{formatCount(isVisitor ? visitorCount ?? 0 : totalUnread)}</span>
          </button>
          {!isVisitor && (
            <>
              <div className={`${styles.sectionHeader} ${styles.plainSectionHeader} ${styles.viewGroupHeader}`}>Saved</div>
              {QUICK_VIEWS.map(renderQuickChip)}
              {/* Automation is the only tool, so the heading goes with it for an account without flow editor access. */}
              {mayOpenEditor && (
                <>
                  <div className={`${styles.sectionHeader} ${styles.plainSectionHeader} ${styles.viewGroupHeader}`}>Tools</div>
                  <Hint
                    title="Automation"
                    body="Node-RED flows that react to IntelFeed events, such as a new article, and act on them."
                  >
                    <button
                      className={`${styles.navItem} ${styles.viewRow} ${location.pathname === "/automation" ? styles.active : ""}`}
                      onClick={() => { navigate("/automation"); closeSidebarIfMobile(); }}
                    >
                      <IconBolt size={15} stroke={1.75} className={styles.viewIcon} aria-hidden />
                      <span className={styles.navLabel}>Automation</span>
                    </button>
                  </Hint>
                </>
              )}
            </>
          )}
        </div>
      );
    },

    saved_searches: () => {
      if (isVisitor || !savedSearches || savedSearches.length === 0) return null;
      return (
        <div className={styles.section}>
          <div className={styles.sectionHeader}>
            <Hint
              title="Saved Searches"
              body="Searches you saved. Click one to run it again."
              aside="Run a search, then click Save on the search bar."
            >
              <span className={styles.sectionLabel} onClick={() => setSavedSearchesSectionCollapsed(!savedSearchesSectionCollapsed)} role="button" tabIndex={0}>
                <IconChevronRight stroke={2} className={savedSearchesSectionCollapsed ? styles.chevronCollapsed : styles.chevronExpanded} aria-hidden />
                Saved Searches
              </span>
            </Hint>
          </div>
          {!savedSearchesSectionCollapsed && [...savedSearches].sort((a, b) => (a.display_name || a.name).localeCompare(b.display_name || b.name)).map((s) => (
            <div key={s.id} className={styles.savedSearchRow}>
              <button
                className={styles.navItem}
                onClick={() => { openSavedSearch(s); closeSidebarIfMobile(); }}
                onDoubleClick={async (e) => {
                  e.stopPropagation();
                  // An empty answer is meaningful here — it clears the display name back to the raw query — so it must stay submittable.
                  const newName = await promptDialog({
                    title: "Set display name",
                    message: "Set display name:",
                    defaultValue: s.display_name || s.name,
                    required: false,
                    confirmLabel: "Save",
                  });
                  if (newName !== null) {
                    updateSavedSearch.mutate({ id: s.id, data: { display_name: newName || null } });
                  }
                }}
                title={s.name}
              >
                <span className={styles.navLabel}>{s.display_name || s.name}</span>
                {(s.total_count > 0 || s.unread_count > 0) && (
                  <span className={styles.savedSearchRatio}>
                    <b>{s.unread_count}</b>/{s.total_count}
                  </span>
                )}
              </button>
              <Hint title="Create AI report from this saved search">
                <button
                  className={styles.savedSearchReportBtn}
                  onClick={() => {
                    useUIStore.getState().openReportWizard({
                      sourceType: "saved_search",
                      savedSearchId: s.id,
                      savedSearchName: s.display_name || s.name,
                    });
                  }}
                  aria-label="Create AI report from this saved search"
                >
                  <IconFileText size={12} stroke={2} aria-hidden />
                </button>
              </Hint>
              <Hint title="Delete saved search"><button
                className={styles.savedSearchDeleteBtn}
                onClick={() => undoableDeleteSearch({
                  label: `Saved search "${s.name}"`,
                  key: `saved-search-${s.id}`,
                  onDelete: () => deleteSavedSearch.mutate(s.id),
                })}
                aria-label="Delete saved search"
              >
                <IconX size={14} stroke={1.75} aria-hidden />
              </button></Hint>
            </div>
          ))}
        </div>
      );
    },

    feeds: () => (
      <div className={styles.section}>
        <div className={styles.sectionHeader}>
          <span className={styles.sectionLabel} onClick={() => setFeedsSectionCollapsed(!feedsSectionCollapsed)} role="button" tabIndex={0}>
            <IconChevronRight stroke={2} className={feedsSectionCollapsed ? styles.chevronCollapsed : styles.chevronExpanded} aria-hidden />
            Feeds
          </span>
          <div className={styles.sectionActions}>
            {!isVisitor && (
            <Hint title="Search feeds">
              <button
                className={`${styles.collapseToggleBtn} ${feedSearchActive ? styles.searchActiveBtn : ""}`}
                onClick={() => {
                  const next = !feedSearchActive;
                  setFeedSearchActive(next);
                  if (!next) setFeedSearchQuery("");
                  if (next) setTimeout(() => feedSearchInputRef.current?.focus(), 0);
                }}
                aria-label="Search feeds"
              >
                <IconSearch size={15} stroke={1.75} aria-hidden />
              </button>
            </Hint>
            )}
            <Hint title={allCollapsed ? "Expand all categories" : "Collapse all categories"}>
              <button
                className={styles.collapseToggleBtn}
                onClick={allCollapsed ? expandAll : collapseAll}
                aria-label={allCollapsed ? "Expand all categories" : "Collapse all categories"}
              >
                {allCollapsed ? (
                  <IconFoldDown size={15} stroke={1.75} aria-hidden />
                ) : (
                  <IconFoldUp size={15} stroke={1.75} aria-hidden />
                )}
              </button>
            </Hint>
            {!isVisitor && (<>
            <Hint title="New category">
              <button
                className={styles.collapseToggleBtn}
                onClick={() => setShowNewCategory((v) => !v)}
                aria-label="New category"
              >
                <IconFolderPlus size={15} stroke={1.75} aria-hidden />
              </button>
            </Hint>
            <Hint
              title="Ingest"
              body="Upload files, paste links or text, or add a GitHub repository. Each item becomes an entry under Manual Uploads and goes through the pipeline like a feed article."
              aside="Originals are kept and downloadable from the entry."
              align="end"
            >
              <button
                className={styles.addBtn}
                onClick={() => setShowIngestModal(true)}
                aria-label="Ingest files, URLs or text"
              >
                <IconUpload size={15} stroke={1.75} aria-hidden />
              </button>
            </Hint>
            {/* Accent-tinted on purpose so the row's primary action (adding content) stands out from the gray icon strip. */}
            <Hint title="Add feed">
              <button className={styles.newFeedBtn} onClick={openAddFeed} aria-label="Add feed"><IconPlus size={14} stroke={2} aria-hidden /></button>
            </Hint>
            </>)}
          </div>
        </div>

        {feedSearchActive && !feedsSectionCollapsed && (
          <div className={styles.feedSearchRow}>
            <input
              ref={feedSearchInputRef}
              type="text"
              value={feedSearchQuery}
              onChange={(e) => setFeedSearchQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  setFeedSearchQuery("");
                  setFeedSearchActive(false);
                }
              }}
              placeholder="Filter feeds..."
              className={styles.feedSearchInput}
              autoFocus
            />
            {feedSearchQuery && (
              <Hint title="Clear search"><button
                className={styles.feedSearchClear}
                onClick={() => { setFeedSearchQuery(""); feedSearchInputRef.current?.focus(); }}
                aria-label="Clear search"
              >
                <IconX size={14} stroke={1.75} aria-hidden />
              </button></Hint>
            )}
          </div>
        )}

        {!feedsSectionCollapsed && feedSearchQuery.trim() && feedSearchActive ? (
          <div className={styles.feedSearchResults}>
            {(() => {
              const filtered = feeds
                .filter((sub) => {
                  const q = feedSearchQuery.toLowerCase();
                  const title = (sub.custom_title || sub.title).toLowerCase();
                  const url = (sub.url || "").toLowerCase();
                  return title.includes(q) || url.includes(q);
                })
                .sort(sortByTitle);
              return filtered.length > 0 ? (
                filtered.map((sub) => (
                  <FeedItem
                    key={sub.id}
                    subscription={sub}
                    categories={categories || []}
                    isSelected={location.pathname === "/" && selectedFeedId === sub.id}
                    onSelect={() => { setSelectedFeed(sub.id); goHome(); closeSidebarIfMobile(); }}
                    categoryLabel={categories?.find((c) => c.id === sub.category_id)?.name}
                  />
                ))
              ) : (
                <div className={styles.feedSearchEmpty}>No feeds found</div>
              );
            })()}
          </div>
        ) : !feedsSectionCollapsed ? (
          <>
            {showNewCategory && (
              <div className={styles.newCategoryRow}>
                <input
                  type="text"
                  value={newCategoryName}
                  onChange={(e) => setNewCategoryName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && newCategoryName.trim()) {
                      createCategory.mutate({ name: newCategoryName.trim() });
                      setNewCategoryName("");
                      setShowNewCategory(false);
                    }
                    if (e.key === "Escape") {
                      setNewCategoryName("");
                      setShowNewCategory(false);
                    }
                  }}
                  placeholder="Category name..."
                  className={styles.newCategoryInput}
                  autoFocus
                />
                <button
                  className={styles.newCategoryCancelBtn}
                  onClick={() => { setNewCategoryName(""); setShowNewCategory(false); }}
                >
                  Cancel
                </button>
              </div>
            )}

            {manualFeed && (
              <div className={styles.pinnedFeed} data-testid="manual-uploads-row">
                <FeedItem
                  subscription={manualFeed}
                  categories={categories || []}
                  isSelected={location.pathname === "/" && selectedFeedId === manualFeed.id}
                  onSelect={() => { setSelectedFeed(manualFeed.id); goHome(); closeSidebarIfMobile(); }}
                />
              </div>
            )}

            {categories?.slice().sort((a, b) =>
              categoryUnread(b.id) - categoryUnread(a.id) ||
              a.name.localeCompare(b.name, undefined, { sensitivity: "base" })
            ).map((cat) => (
              <CategoryNode
                key={cat.id}
                category={cat}
                feeds={categorizedFeeds(cat.id)}
                categories={categories}
                selectedFeedId={selectedFeedId}
                selectedCategoryId={selectedCategoryId}
                isOnHomePage={location.pathname === "/"}
                onSelectCategory={(id) => { setSelectedCategory(id); goHome(); closeSidebarIfMobile(); }}
                onSelectFeed={(id) => { setSelectedFeed(id); goHome(); closeSidebarIfMobile(); }}
                isCollapsed={collapsedCategories === null || collapsed.has(cat.id)}
                onToggleCollapse={() => toggleCategory(cat.id)}
              />
            ))}

            {uncategorized.length > 0 && (
              <div className={styles.uncategorizedSection}>
                {categories && categories.length > 0 && (
                  <div className={styles.uncategorizedLabel}>Uncategorized</div>
                )}
                {uncategorized.map((sub) => (
                  <FeedItem
                    key={sub.id}
                    subscription={sub}
                    categories={categories || []}
                    isSelected={location.pathname === "/" && selectedFeedId === sub.id}
                    onSelect={() => { setSelectedFeed(sub.id); goHome(); closeSidebarIfMobile(); }}
                  />
                ))}
              </div>
            )}

            {mutedFeeds.length > 0 && (
              <MutedFeedsFold
                feeds={mutedFeeds}
                categories={categories || []}
                selectedFeedId={selectedFeedId}
                isOnHomePage={location.pathname === "/"}
                onSelectFeed={(id) => { setSelectedFeed(id); goHome(); closeSidebarIfMobile(); }}
              />
            )}
          </>
        ) : null}
      </div>
    ),
  };

  return (
    <nav className={styles.sidebar} aria-label="Feed navigation">
      {/* Brand + user actions */}
      <div className={styles.brandSection}>
        <BrandButton className={styles.brandName} />
        <div className={styles.userActions}>
          {/* The header's Settings and Documentation buttons are desktop-only — on a phone the header is a hamburger and a search box, so this row is the only way to reach either. */}
          <button onClick={() => { navigate("/documentation"); closeSidebarIfMobile(); }} className={styles.iconBtn} title="Documentation">
            Docs
          </button>
          {!isVisitor && (<>
          <button onClick={() => { navigate("/settings"); closeSidebarIfMobile(); }} className={styles.iconBtn} title="Settings">
            Settings
          </button>
          <button onClick={() => { const destination = logoutDestination(); logout(); window.location.assign(destination); }} className={styles.iconBtn} title="Logout">
            Logout
          </button>
          </>)}
        </div>
      </div>

      {/* Reading/Workbench mode switch, first in the column so both halves of the app are visible. */}
      <div className={styles.modeSwitch} role="group" aria-label="Workspace mode">
        <div className={styles.modeCell}>
          <button
            className={`${styles.modeBtn} ${sidebarMode === "reading" ? styles.modeBtnActive : ""}`}
            aria-pressed={sidebarMode === "reading"}
            aria-describedby="mode-hint-reading"
            onClick={() => switchMode("reading")}
          >
            <IconInbox size={15} stroke={1.75} className={styles.modeIcon} aria-hidden />
            Reading
          </button>
          <div className={styles.modeHint} role="tooltip" id="mode-hint-reading">
            <strong>Reading</strong>
            <span>
              {isVisitor
                ? "Read the news: feeds and filters, by date or by priority."
                : "Triage the news: your feeds, filters and saved searches, by date or by priority."}
            </span>
          </div>
        </div>
        <div className={styles.modeCell}>
          <button
            className={`${styles.modeBtn} ${sidebarMode === "workbench" ? styles.modeBtnActive : ""} ${workbenchSeen ? "" : styles.modeBtnNudge}`}
            aria-pressed={sidebarMode === "workbench"}
            aria-describedby="mode-hint-workbench"
            onClick={() => switchMode("workbench")}
          >
            <IconShield size={15} stroke={1.75} className={styles.modeIcon} aria-hidden />
            Workbench
          </button>
          <div className={styles.modeHint} role="tooltip" id="mode-hint-workbench">
            <strong>Workbench</strong>
            {isVisitor ? (
              <span>Explore what has been reported: threat dossiers, CVEs and the ATT&amp;CK matrix.</span>
            ) : (
              <>
                <span>Investigate what you&rsquo;ve read: threat dossiers, CVEs, ATT&amp;CK coverage and your detection rule library.</span>
                <em>Intelligence extracted from articles is listed here.</em>
              </>
            )}
          </div>
        </div>
      </div>

      {sidebarMode === "workbench" && <WorkbenchNav onNavigate={closeSidebarIfMobile} />}

      {sidebarMode === "reading" && (
        <>
          {sectionRenderers.nav()}
          {sectionRenderers.saved_searches()}
          {sectionRenderers.feeds()}
        </>
      )}

      {/* Pinned to the bottom of the column: the engine status (admins only), then the repo link and build stamp. */}
      <div className={styles.sidebarBottom}>
      {!isVisitor && <EngineStatusBar onNavigate={closeSidebarIfMobile} />}
      {/* Link to the source repo. It is page chrome rather than navigation, so it stays muted until hovered and sits below both modes' sections. */}
      <div className={styles.sidebarFooter}>
        <Hint title="IntelFeed on GitHub">
          <a
            className={styles.repoLink}
            href={REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            aria-label="IntelFeed on GitHub"
          >
            <svg className={styles.repoIcon} width="15" height="15" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
              <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.65 7.65 0 0 1 4 0c1.53-1.03 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.28.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.74.54 1.49 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
            </svg>
            <span className={styles.repoLabel}>GitHub</span>
          </a>
        </Hint>
        {bundleStale && (
          <button
            type="button"
            className={styles.stale}
            onClick={() => window.location.reload()}
            title={`This tab is running ${__APP_VERSION__}. The server is on ${serverVersion}. Reload to update.`}
          >
            <IconRefresh size={12} stroke={2} aria-hidden />
            Reload
          </button>
        )}

        {/* The build that is running: a short SHA, or a tag once the repo has tags (see scripts/ops/version.sh). It links to the commit itself, so a SHA that only exists on a branch opens directly instead of needing a search through main's history. An unstamped build shows plain text, since there is no commit to link to. */}
        {__GIT_SHA__ ? (
          <a
            className={styles.version}
            href={`${REPO_URL}/commit/${__GIT_SHA__}`}
            target="_blank"
            rel="noopener noreferrer"
            title={buildStampTitle()}
          >
            {__APP_VERSION__}
          </a>
        ) : (
          <span className={styles.version} title={buildStampTitle()}>
            {__APP_VERSION__}
          </span>
        )}
      </div>
      </div>

      {showIngestModal && <IngestModal onClose={() => setShowIngestModal(false)} />}
    </nav>
  );
}

/* ===== Category node ===== */

function CategoryNode({
  category,
  feeds,
  categories,
  selectedFeedId,
  selectedCategoryId,
  isOnHomePage,
  onSelectCategory,
  onSelectFeed,
  isCollapsed,
  onToggleCollapse,
}: {
  category: Category;
  feeds: Feed[];
  categories: Category[];
  selectedFeedId: string | null;
  selectedCategoryId: string | null;
  isOnHomePage: boolean;
  onSelectCategory: (id: string) => void;
  onSelectFeed: (id: string) => void;
  isCollapsed: boolean;
  onToggleCollapse: () => void;
}) {
  const { contextMenu, setContextMenu, menuRef } = useClampedContextMenu();
  const [isRenaming, setIsRenaming] = useState(false);
  const [renameValue, setRenameValue] = useState(category.name);
  const markAllRead = useMarkAllRead();
  const updateCategory = useUpdateCategory();
  const deleteCategory = useDeleteCategory();
  const undoableDelete = useUndoableDelete();
  const bulkExtract = useBulkExtract();
  const [editModal, setEditModal] = useState(false);
  // Category bulk-edit and delete are admin-only endpoints; rename stays open.
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");
  const totalUnread = feeds.reduce((sum, s) => s.is_muted ? sum : sum + s.unread_count, 0);

  const isVisitor = useIsVisitor();
  const longPressHandlers = useLongPress({
    onLongPress: (pos) => { if (!isVisitor) setContextMenu(pos); },
    onContextMenu: (e) => {
      if (isVisitor) return;
      e.preventDefault();
      setContextMenu({ x: e.clientX, y: e.clientY });
    },
  });

  const tooltipContent = (() => {
    const lines: string[] = [];
    lines.push(`${feeds.length} feed${feeds.length !== 1 ? "s" : ""}`);
    if (totalUnread > 0) lines.push(`${totalUnread} unread`);
    const mutedCount = feeds.filter((s) => s.is_muted).length;
    if (mutedCount > 0) lines.push(`${mutedCount} muted`);
    const errorCount = feeds.filter((s) => s.error_count > 0).length;
    if (errorCount > 0) lines.push(`${errorCount} feed${errorCount !== 1 ? "s" : ""} erroring`);
    // Feed type breakdown
    const types: Record<string, number> = {};
    feeds.forEach((s) => {
      const t = s.feed_type || "rss";
      types[t] = (types[t] || 0) + 1;
    });
    if (Object.keys(types).length > 1) {
      lines.push(Object.entries(types).map(([t, n]) => `${n} ${t.toUpperCase()}`).join(", "));
    }
    // Last fetched
    const fetchTimes = feeds
      .map((s) => s.last_fetched_at)
      .filter(Boolean) as string[];
    if (fetchTimes.length > 0) {
      const latest = new Date(fetchTimes.sort().reverse()[0]);
      const ago = Math.round((Date.now() - latest.getTime()) / 60000);
      if (ago < 1) lines.push("Fetched just now");
      else if (ago < 60) lines.push(`Fetched ${ago}m ago`);
      else if (ago < 1440) lines.push(`Fetched ${Math.round(ago / 60)}h ago`);
      else lines.push(`Fetched ${Math.round(ago / 1440)}d ago`);
    }
    return lines;
  })();

  return (
    <div>
      <button
        className={`${styles.categoryHeader} ${isOnHomePage && selectedCategoryId === category.id ? styles.active : ""}`}
        onClick={() => onSelectCategory(category.id)}
        {...longPressHandlers}
      >
        <span
          className={styles.expandIcon}
          onClick={(e) => { e.stopPropagation(); onToggleCollapse(); }}
          role="button"
          tabIndex={-1}
        >
          <IconChevronRight stroke={2} className={isCollapsed ? styles.chevronCollapsed : styles.chevronExpanded} aria-hidden />
        </span>
        {isRenaming ? (
          <input
            type="text"
            value={renameValue}
            onChange={(e) => setRenameValue(e.target.value)}
            onKeyDown={(e) => {
              e.stopPropagation();
              if (e.key === "Enter" && renameValue.trim()) {
                updateCategory.mutate({ categoryId: category.id, data: { name: renameValue.trim() } });
                setIsRenaming(false);
              }
              if (e.key === "Escape") {
                setRenameValue(category.name);
                setIsRenaming(false);
              }
            }}
            onBlur={() => {
              if (renameValue.trim() && renameValue.trim() !== category.name) {
                updateCategory.mutate({ categoryId: category.id, data: { name: renameValue.trim() } });
              }
              setIsRenaming(false);
            }}
            onClick={(e) => e.stopPropagation()}
            className={styles.renameInput}
            autoFocus
          />
        ) : (
          <Tooltip
            content={
              <div className={styles.categoryTooltipContent}>
                {tooltipContent.map((line, i) => (
                  <div key={i}>{line}</div>
                ))}
              </div>
            }
            position="bottom"
            className={styles.categoryTooltip}
          >
            <span className={styles.categoryName}>{category.name}</span>
          </Tooltip>
        )}
        {totalUnread > 0 && (
          <span className={styles.categoryCount}>{formatCount(totalUnread)}</span>
        )}

      </button>

      {contextMenu && (
        <div
          ref={menuRef}
          className={styles.contextMenu}
          style={{ top: contextMenu.y, left: contextMenu.x }}
        >
          <button
            className={styles.contextMenuItem}
            onClick={() => {
              markAllRead.mutate({ category_id: category.id });
              setContextMenu(null);
            }}
          >
            Mark All Read
          </button>
          <button
            className={styles.contextMenuItem}
            onClick={() => {
              onToggleCollapse();
              setContextMenu(null);
            }}
          >
            {isCollapsed ? "Expand" : "Collapse"}
          </button>
          <button
            className={styles.contextMenuItem}
            onClick={() => {
              bulkExtract.mutate({
                category_id: category.id,
                extract_types: ["ttps", "cves", "threat_actors", "malware", "sectors", "article_metadata", "detection_rules"],
                use_ai: true,
              });
              setContextMenu(null);
            }}
            disabled={bulkExtract.isPending || feeds.length === 0}
          >
            {bulkExtract.isPending ? "Extracting..." : `Extract Intelligence (${feeds.length} feeds)`}
          </button>
          <div className={styles.contextMenuDivider} />
          {isAdmin && (
            <button
              className={styles.contextMenuItem}
              onClick={() => {
                setEditModal(true);
                setContextMenu(null);
              }}
            >
              Edit Category...
            </button>
          )}
          <button
            className={styles.contextMenuItem}
            onClick={() => {
              setIsRenaming(true);
              setRenameValue(category.name);
              setContextMenu(null);
            }}
          >
            Rename...
          </button>
          {isAdmin && (
            <button
              className={`${styles.contextMenuItem} ${styles.contextMenuDanger}`}
              onClick={() => {
                setContextMenu(null);
                undoableDelete({
                  label: `Category "${category.name}"`,
                  key: `category-${category.id}`,
                  onDelete: () => deleteCategory.mutate(category.id),
                });
              }}
            >
              Delete Category
            </button>
          )}
        </div>
      )}

      {!isCollapsed && (
        <div className={styles.categoryFeeds}>
          {feeds.map((sub) => (
            <FeedItem
              key={sub.id}
              subscription={sub}
              categories={categories}
              isSelected={isOnHomePage && selectedFeedId === sub.id}
              onSelect={() => onSelectFeed(sub.id)}
            />
          ))}
        </div>
      )}

      {editModal && (
        <EditCategoryModal
          category={category}
          feeds={feeds}
          onClose={() => setEditModal(false)}
        />
      )}
    </div>
  );
}

/* ===== Feed item ===== */

function FeedItem({
  subscription,
  categories,
  isSelected,
  onSelect,
  categoryLabel,
}: {
  subscription: Feed;
  categories: Category[];
  isSelected: boolean;
  onSelect: () => void;
  categoryLabel?: string;
}) {
  const { contextMenu, setContextMenu, menuRef } = useClampedContextMenu();
  const [editModal, setEditModal] = useState(false);
  // With per-user subscriptions on (feed.per_user), unsubscribing only affects the caller. Otherwise removal deletes the feed for everyone — admin-only.
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");
  const canUnsubscribe = isAdmin || Boolean(subscription.per_user);
  const deleteFeed = useDeleteFeed();
  const refreshFeed = useRefreshFeed();
  const updateFeed = useUpdateFeed();
  const markAllRead = useMarkAllRead();
  const bulkExtract = useBulkExtract();
  const bulkTranslate = useBulkTranslate();

  const isVisitor = useIsVisitor();
  const feedLongPressHandlers = useLongPress({
    onLongPress: (pos) => { if (!isVisitor) setContextMenu(pos); },
    onContextMenu: (e) => {
      if (isVisitor) return;
      e.preventDefault();
      setContextMenu({ x: e.clientX, y: e.clientY });
    },
  });

  const title = subscription.custom_title || subscription.title;
  const feedType = subscription.feed_type?.toLowerCase() || "rss";
  // The Manual Uploads pseudo-feed is created inactive so the poller skips it; that is its nature, not a pause, so it gets neither the dimming nor the badge.
  const isManual = feedType === "manual";
  const isPaused = !subscription.is_active && !isManual;

  const tooltipContent = (() => {
    const lines: string[] = [];
    lines.push(title);
    if (subscription.unread_count > 0) {
      lines.push(`${subscription.unread_count} unread`);
    }
    lines.push(`${feedType.toUpperCase()} feed`);
    if (isManual) {
      lines.push("Files, links and pasted text you ingest by hand");
    } else if (subscription.last_fetched_at) {
      const ago = Math.round((Date.now() - new Date(subscription.last_fetched_at).getTime()) / 60000);
      if (ago < 1) lines.push("Fetched just now");
      else if (ago < 60) lines.push(`Fetched ${ago}m ago`);
      else if (ago < 1440) lines.push(`Fetched ${Math.round(ago / 60)}h ago`);
      else lines.push(`Fetched ${Math.round(ago / 1440)}d ago`);
    } else {
      lines.push("Never fetched");
    }
    if (subscription.fetch_interval_minutes && !isManual) {
      const m = subscription.fetch_interval_minutes;
      lines.push(`Every ${m < 60 ? `${m}m` : m % 60 === 0 ? `${m / 60}h` : `${Math.round((m / 60) * 10) / 10}h`}`);
    }
    if (subscription.language) lines.push(`Language: ${subscription.language}`);
    if (isPaused) {
      lines.push(subscription.pause_reason ? describePauseReason(subscription.pause_reason) : "Paused");
    } else if (subscription.health_warning && !isManual) {
      lines.push(describeHealthWarning(subscription.health_warning));
    }
    if (subscription.is_muted) lines.push("Muted");
    if (subscription.error_count > 0) {
      lines.push(`${subscription.error_count} recent error${subscription.error_count !== 1 ? "s" : ""}`);
      if (subscription.last_error) lines.push(subscription.last_error);
    }
    return lines;
  })();

  return (
    <>
      <button
        className={`${styles.feedItem} ${isSelected ? styles.active : ""} ${subscription.is_muted ? styles.muted : ""} ${isPaused ? styles.paused : ""}`}
        onClick={onSelect}
        {...feedLongPressHandlers}
      >
        {!isManual && (() => {
          const { fill, label } = deriveIntelLevel({
            mode: subscription.intel_extraction_mode || "selective",
            aiAnalysis: subscription.ai_analysis_enabled ?? true,
            autoExtract: subscription.auto_extract_on_ingest ?? false,
          });
          if (fill < 0) return null;
          return (
            <span
              className={`${styles.levelRail} ${fill === 1 ? styles.levelRailFull : ""} ${fill === 0 ? styles.levelRailEmpty : ""}`}
              title={label}
              aria-label={label}
            >
              {fill > 0 && <span className={styles.levelRailFill} style={{ height: `${fill * 100}%` }} />}
            </span>
          );
        })()}
        <FeedTypeIcon type={feedType} />
        <Tooltip
          content={
            <div className={styles.categoryTooltipContent}>
              {tooltipContent.map((line, i) => (
                <div key={i}>{line}</div>
              ))}
            </div>
          }
          position="bottom"
          className={styles.feedTitleTooltip}
        >
          <span className={styles.feedTitle}>{title}</span>
        </Tooltip>
        {categoryLabel && <span className={styles.feedSearchCategory}>{categoryLabel}</span>}
        {isPaused && <span className={styles.pausedBadge}>||</span>}
        {subscription.error_count > 0 && <span className={styles.errorBadge}>!</span>}
        {subscription.unread_count > 0 && (
          <span className={styles.feedCount}>{formatCount(subscription.unread_count)}</span>
        )}
      </button>
      {contextMenu && (
        <div
          ref={menuRef}
          className={styles.contextMenu}
          style={{ top: contextMenu.y, left: contextMenu.x }}
        >
          <button
            className={styles.contextMenuItem}
            onClick={() => {
              setEditModal(true);
              setContextMenu(null);
            }}
          >
            Edit Feed...
          </button>
          <button
            className={styles.contextMenuItem}
            onClick={() => {
              markAllRead.mutate({ feed_id: subscription.id });
              setContextMenu(null);
            }}
          >
            Mark All Read
          </button>
          <button
            className={styles.contextMenuItem}
            onClick={() => {
              refreshFeed.mutate(subscription.id);
              setContextMenu(null);
            }}
          >
            Refresh
          </button>
          <button
            className={styles.contextMenuItem}
            onClick={() => {
              updateFeed.mutate({
                feedId: subscription.id,
                data: { is_muted: !subscription.is_muted },
              });
              setContextMenu(null);
            }}
          >
            {subscription.is_muted ? "Unmute" : "Mute"}
          </button>
          <button
            className={styles.contextMenuItem}
            onClick={() => {
              bulkExtract.mutate({ feed_id: subscription.id, extract_types: ["ttps", "cves", "threat_actors", "malware", "sectors", "article_metadata", "detection_rules"], use_ai: true });
              setContextMenu(null);
            }}
            disabled={bulkExtract.isPending}
          >
            {bulkExtract.isPending ? "Extracting..." : "Extract Intelligence"}
          </button>
          <button
            className={styles.contextMenuItem}
            onClick={() => {
              bulkTranslate.mutate({ feed_id: subscription.id });
              setContextMenu(null);
            }}
            disabled={bulkTranslate.isPending}
          >
            {bulkTranslate.isPending ? "Translating..." : "Translate Articles"}
          </button>

          {/* Move to category submenu */}
          {categories.length > 0 && (
            <>
              <div className={styles.contextMenuDivider} />
              <div className={styles.contextMenuLabel}>Move to...</div>
              {subscription.category_id && (
                <button
                  className={styles.contextMenuItem}
                  onClick={() => {
                    updateFeed.mutate({ feedId: subscription.id, data: { category_id: null } });
                    setContextMenu(null);
                  }}
                >
                  Uncategorized
                </button>
              )}
              {categories
                .filter((c) => c.id !== subscription.category_id)
                .map((cat) => (
                  <button
                    key={cat.id}
                    className={styles.contextMenuItem}
                    onClick={() => {
                      updateFeed.mutate({ feedId: subscription.id, data: { category_id: cat.id } });
                      setContextMenu(null);
                    }}
                  >
                    {cat.name}
                  </button>
                ))}
            </>
          )}

          {canUnsubscribe && (
            <>
              <div className={styles.contextMenuDivider} />
              <button
                className={`${styles.contextMenuItem} ${styles.contextMenuDanger}`}
                onClick={() => {
                  setContextMenu(null);
                  deleteFeed.mutate(subscription.id);
                }}
              >
                Unsubscribe
              </button>
            </>
          )}
        </div>
      )}
      {editModal && (
        <EditFeedModal subscription={subscription} onClose={() => setEditModal(false)} />
      )}
    </>
  );
}

/* ===== Muted feeds fold ===== */

function MutedFeedsFold({
  feeds,
  categories,
  selectedFeedId,
  isOnHomePage,
  onSelectFeed,
}: {
  feeds: Feed[];
  categories: Category[];
  selectedFeedId: string | null;
  isOnHomePage: boolean;
  onSelectFeed: (id: string) => void;
}) {
  const [expanded, setExpanded] = useState(false);
  return (
    <div className={styles.uncategorizedSection}>
      <button className={styles.mutedFoldHeader} onClick={() => setExpanded((v) => !v)}>
        <span className={styles.expandIcon}>
          <IconChevronRight stroke={2} className={expanded ? styles.chevronExpanded : styles.chevronCollapsed} aria-hidden />
        </span>
        Muted <span className={styles.mutedFoldCount}>· {feeds.length} feeds</span>
      </button>
      {expanded && (
        <div className={`${styles.categoryFeeds} ${styles.mutedFoldFeeds}`}>
          {feeds.map((sub) => (
            <FeedItem
              key={sub.id}
              subscription={sub}
              categories={categories}
              isSelected={isOnHomePage && selectedFeedId === sub.id}
              onSelect={() => onSelectFeed(sub.id)}
              categoryLabel={categories.find((c) => c.id === sub.category_id)?.name}
            />
          ))}
        </div>
      )}
    </div>
  );
}
