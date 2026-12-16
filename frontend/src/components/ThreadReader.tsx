import { IconCopy, IconDots, IconExternalLink, IconEyeOff, IconFilePlus, IconLink, IconLinkOff, IconListDetails, IconNotes, IconShare, IconSparkles, IconTag, IconAffiliateFilled } from "@tabler/icons-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import { toast } from "sonner";
import { useIsMobile } from "@/hooks/useMediaQuery";
import {
  useMarkThreadRead,
  useOpenThreadMutation,
  useThread,
  useToggleThreadBookmark,
  useToggleThreadStar,
} from "@/hooks/useThreads";
import { useIsVisitor } from "@/stores/authStore";
import { useCreateThreadShareLink, useRevokeThreadShareLink, useThreadShareLink } from "@/hooks/useThreadShares";
import { useIntelStore } from "@/stores/intelStore";
import { useUIStore } from "@/stores/uiStore";
import { useOpenEntry, useOpenThread } from "@/utils/openEntry";
import { entityDestination } from "@/utils/entityDestination";
import { formatDate } from "@/utils/formatDate";
import { parseNavKey, threadNavKey } from "@/utils/entryNavigation";
import { byStrength, orderedChips } from "@/utils/storyReader";
import { keepReaderScroll } from "@/utils/readerScroll";
import { ToolbarDropdown, DropdownItem } from "@/components/ToolbarDropdown";
import { ReaderTOCList } from "@/components/ReaderTOC";
import { TagInput } from "@/components/TagInput";
import { ReaderNav } from "./ReaderNav";
import { ReaderCloseButton, ReaderSidePanel } from "./ReaderSidePanel";
import { readerPanelMode, ReaderStateToggles, ReaderTabStrip, ReaderToolbarPanels, type ReaderTab } from "./ReaderChrome";
import { ThreadAIPanel, ThreadIntelPanel, ThreadNotePanel } from "./ThreadReaderPanels";
import { StoryCoverage, StoryNewForYou, StoryRelated, StoryTimeline } from "./ThreadReaderSections";
import readerStyles from "./EntryReader.module.css";
import styles from "./ThreadReader.module.css";

interface ThreadReaderProps {
  slug: string;
}

const STATUS_LABEL: Record<string, string> = { open: "Active", dormant: "Quiet", closed: "Closed" };

// Entity chips under the title; the rest are in the Intel panel.
const HEADER_CHIPS = 6;

type StoryPanel = "contents" | "intel" | "ai" | "notes" | "tag";

const PANEL_TITLE: Record<StoryPanel, string> = {
  contents: "Contents",
  intel: "Intel",
  ai: "AI",
  notes: "Notes",
  tag: "Tags",
};

function isStoryPanel(panel: string | null): panel is StoryPanel {
  return !!panel && panel in PANEL_TITLE;
}

/** True when a keystroke is going into a field rather than to the reader. */
function isTyping(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null;
  return (
    el instanceof HTMLInputElement ||
    el instanceof HTMLTextAreaElement ||
    el instanceof HTMLSelectElement ||
    !!el?.closest?.("[data-select]") ||
    !!el?.isContentEditable
  );
}

/**
 * A story thread in the reader pane. A story acts like one article made of many: the same bar as the article reader (bookmark, star, read, more), the same tab strip and side panel, and the same keys.
 *
 * The page leads with the spine: a dated list of the waves of coverage and what each one added, with repeat reports counted rather than listed. The member article list below it is there for when an analyst needs the sources.
 */
export function ThreadReader({ slug }: ThreadReaderProps) {
  const { data: thread, isLoading } = useThread(slug);
  // Docked in the workbench, this reader fills the dock rather than following the feed's selection: opening an article replaces it in the dock, and Close clears the dock.
  const openEntry = useOpenEntry();
  const openThread = useOpenThread();
  const { pathname } = useLocation();
  const isFeedSelection = useUIStore((s) => s.selectedThreadSlug === slug);
  const inFeedReader = isFeedSelection && !pathname.startsWith("/workbench");
  const setSelectedThread = useUIStore((s) => s.setSelectedThread);
  const closeReader = () => {
    // With an article docked beside the story in the feed, closing the story makes that article the main reader (it keeps the way back to the story).
    const dockedId = useUIStore.getState().storyDockEntryId;
    if (inFeedReader && dockedId) {
      keepReaderScroll(dockedId);
      useUIStore.getState().setSelectedEntry(dockedId);
      return;
    }
    setSelectedThread(null);
    useIntelStore.getState().closeWorkbenchReader();
  };
  const isMobile = useIsMobile();
  const containerRef = useRef<HTMLDivElement>(null);
  // ‹ › walk the same list the article reader does, where a story is a row of its own.
  const readerNavKeys = useUIStore((s) => s.readerNavKeys);
  const setSelectedEntry = useUIStore((s) => s.setSelectedEntry);
  const navPosition = readerNavKeys.indexOf(threadNavKey(slug));
  const neighborKey = (direction: "prev" | "next") =>
    navPosition < 0 ? undefined : readerNavKeys[direction === "next" ? navPosition + 1 : navPosition - 1];
  const step = (direction: "prev" | "next") => {
    const key = neighborKey(direction);
    if (!key) return;
    const target = parseNavKey(key);
    if (target.kind === "thread") setSelectedThread(target.slug);
    else setSelectedEntry(target.id);
  };
  const markOpened = useOpenThreadMutation();
  const toggleStar = useToggleThreadStar();
  const toggleBookmark = useToggleThreadBookmark();
  const markRead = useMarkThreadRead();
  const isVisitor = useIsVisitor();
  const { data: shareLink } = useThreadShareLink(thread?.id, !isVisitor);
  const createShare = useCreateThreadShareLink();
  const revokeShare = useRevokeThreadShareLink();
  const dismissThread = useUIStore((s) => s.dismissThread);
  const activeReaderPanel = useUIStore((s) => s.activeReaderPanel);
  const setActiveReaderPanel = useUIStore((s) => s.setActiveReaderPanel);
  // With an article docked beside the story, the shared side panel, its keys and s / b / m belong to the article. The story then keeps a panel of its own, opened from its own tabs, beside the story on the left, so both stay open.
  const articleDocked = useUIStore((s) => !!s.storyDockEntryId);
  const [dockedStoryPanel, setDockedStoryPanel] = useState<StoryPanel | null>(null);
  useEffect(() => {
    if (!articleDocked) setDockedStoryPanel(null);
  }, [articleDocked]);
  const panel = articleDocked ? dockedStoryPanel : isStoryPanel(activeReaderPanel) ? activeReaderPanel : null;
  const closePanel = () => (articleDocked ? setDockedStoryPanel(null) : setActiveReaderPanel(null));
  const togglePanel = (p: StoryPanel) => {
    if (articleDocked) setDockedStoryPanel(panel === p ? null : p);
    else setActiveReaderPanel(panel === p ? null : p);
  };

  // As in the article reader, Intel is the only panel a visitor gets: the others write or show private work.
  useEffect(() => {
    if (isVisitor && activeReaderPanel && activeReaderPanel !== "intel") setActiveReaderPanel(null);
  }, [isVisitor, activeReaderPanel, setActiveReaderPanel]);

  // Marks the thread opened; the "N new" count is measured from this point.
  const threadId = thread?.id;
  const markOpenedMutate = markOpened.mutate;
  useEffect(() => {
    if (threadId) markOpenedMutate(threadId);
  }, [threadId, markOpenedMutate]);

  const isRead = !!thread && thread.unread_count === 0;
  const ref = thread ? { id: thread.id, slug: thread.slug } : null;
  const onStar = () => ref && toggleStar.mutate(ref);
  const onBookmark = () => ref && toggleBookmark.mutate(ref);
  const onRead = () => thread && markRead.mutate({ thread, read: !isRead });

  // The article reader's s / b / m, for the story. The list's own key handler only acts on an open article, so these never fire twice. t, n, w and a (the panels) are handled in MainLayout for both readers.
  const keyActions = useRef({ onStar, onBookmark, onRead });
  keyActions.current = { onStar, onBookmark, onRead };
  useEffect(() => {
    if (isVisitor) return;
    const handler = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || isTyping(e.target)) return;
      if (useUIStore.getState().storyDockEntryId) return;
      const action =
        e.key === "s" ? keyActions.current.onStar : e.key === "b" ? keyActions.current.onBookmark : e.key === "m" ? keyActions.current.onRead : null;
      if (!action) return;
      e.preventDefault();
      action();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [isVisitor]);

  const copyLink = async () => {
    try {
      await navigator.clipboard.writeText(`${window.location.origin}/?thread=${encodeURIComponent(slug)}`);
      toast.success("Link to story copied");
    } catch {
      toast.error("Couldn’t copy the link");
    }
  };

  // Same as the article reader's Share: make (or reuse) a public link and copy it; once it exists the menu offers copy, open and stop sharing. The link opens the story and every article in it, with no sign-in.
  const shareUrl = shareLink ? `${window.location.origin}${shareLink.url}` : null;
  const copyShareUrl = async (url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      toast.success("Share link copied to clipboard");
    } catch {
      toast.message(url);
    }
  };
  const shareStory = () => {
    if (!thread) return;
    createShare.mutate(thread.id, {
      onSuccess: (link) => void copyShareUrl(`${window.location.origin}${link.url}`),
      onError: () => toast.error("Failed to create share link"),
    });
  };
  const stopSharing = () => {
    if (!thread) return;
    revokeShare.mutate(thread.id, {
      onSuccess: () => toast.success("Share link removed. The public page no longer opens."),
      onError: () => toast.error("Failed to remove share link"),
    });
  };

  const contents = thread
    ? [
        { id: "story-summary", text: "Summary", level: 1 },
        ...(!isVisitor && thread.members.some((m) => m.role !== "echo" && !m.is_read)
          ? [{ id: "story-new", text: "New for you", level: 1 }]
          : []),
        { id: "story-timeline", text: "Timeline", level: 1 },
        { id: "story-coverage", text: "Coverage", level: 1 },
        ...(thread.nearest.length > 0 ? [{ id: "story-nearest", text: "Related stories", level: 1 }] : []),
      ]
    : [];

  const panelMode = readerPanelMode(isMobile);
  // With an article docked beside the story, the panels belong to the article, so the story shows no strip.
  const showStrip = panelMode === "strip";
  const tabs: ReaderTab<StoryPanel>[] = [
    !isVisitor && { id: "ai", label: "AI", icon: IconSparkles, hint: "The story’s summary and timeline, then the saved AI analysis of each of its articles.", shortcut: "a" },
    { id: "contents", label: "Contents", icon: IconListDetails, hint: "Jump to a section of this story." },
    {
      id: "intel",
      label: "Intel",
      icon: IconAffiliateFilled,
      hint: "Every entity named across this story’s articles, with how many of them name it.",
      shortcut: "w",
      badge: thread?.key_entities.length,
    },
    !isVisitor && { id: "notes", label: "Notes", icon: IconNotes, hint: "Notes on this story, and notes on its articles.", shortcut: "n" },
    !isVisitor && { id: "tag", label: "Tags", icon: IconTag, hint: "Tag this story.", shortcut: "t" },
  ].filter(Boolean) as ReaderTab<StoryPanel>[];

  const topBar = (
    <div className={readerStyles.topBar}>
      <ReaderCloseButton label="Close story" onClick={closeReader} />
      <ReaderNav
        index={isMobile ? -1 : navPosition}
        total={readerNavKeys.length}
        hasPrev={!!neighborKey("prev")}
        hasNext={!!neighborKey("next")}
        onPrev={() => step("prev")}
        onNext={() => step("next")}
      />
      <div className={readerStyles.topBarSpacer} />
      {thread && (
        <>
          {!isVisitor && (
            <>
              <ReaderStateToggles
                noun="story"
                bookmarked={thread.is_bookmarked}
                starred={thread.is_starred}
                unread={!isRead}
                onBookmark={onBookmark}
                onStar={onStar}
                onToggleRead={onRead}
              />
              <div className={readerStyles.topBarDivider} />
            </>
          )}
          <ReaderToolbarPanels tabs={tabs} active={panel} onToggle={togglePanel} mode={panelMode} />
          <ToolbarDropdown
            label="More actions"
            hint={{ title: "More", body: "Share, add to a report, copy the link, or hide this story." }}
            triggerClassName={readerStyles.iconBtn}
            hideChevron
            trigger={<IconDots size={17} stroke={1.75} aria-hidden />}
          >
            {!isVisitor &&
              (shareUrl ? (
                <>
                  <DropdownItem
                    icon={<IconCopy size={14} stroke={1.75} aria-hidden />}
                    label="Copy share link"
                    onClick={() => void copyShareUrl(shareUrl)}
                  />
                  <DropdownItem
                    icon={<IconExternalLink size={14} stroke={1.75} aria-hidden />}
                    label="Open public page"
                    href={shareUrl}
                  />
                  <DropdownItem
                    icon={<IconLinkOff size={14} stroke={1.75} aria-hidden />}
                    label="Stop sharing"
                    onClick={stopSharing}
                  />
                </>
              ) : (
                <DropdownItem
                  icon={<IconShare size={14} stroke={1.75} aria-hidden />}
                  label="Share"
                  title="Copy a public link to this story. Anyone with the link can read the story and its articles without signing in."
                  onClick={shareStory}
                />
              ))}
            {!isVisitor && (
              <DropdownItem
                icon={
                  <IconFilePlus size={14} stroke={1.75} aria-hidden />
                }
                label="Add to report…"
                title="Add every article in this story to a report draft, or start a new report"
                onClick={() =>
                  useUIStore.getState().openSendToReport({
                    entryIds: thread.entry_ids,
                    label: thread.title,
                    wizardState: { sourceType: "entries", entryIds: thread.entry_ids },
                  })
                }
              />
            )}
            <DropdownItem
              icon={
                <IconLink size={14} stroke={1.75} aria-hidden />
              }
              label="Copy link to story"
              onClick={copyLink}
            />
            <DropdownItem
              icon={
                <IconEyeOff size={14} stroke={1.75} aria-hidden />
              }
              label="Hide this story"
              title="Take this story out of your lists for now; its articles show on their own instead"
              onClick={() => {
                dismissThread(thread.id);
                closeReader();
              }}
            />
          </ToolbarDropdown>
        </>
      )}
    </div>
  );

  if (isLoading || !thread) {
    return (
      <div className={readerStyles.readerContainer}>
        <div className={readerStyles.entryPane}>
          {topBar}
          <div className={styles.loading}>{isLoading ? "Loading story…" : "Story not found."}</div>
        </div>
      </div>
    );
  }

  const spineMembers = thread.members.filter((m) => m.role !== "echo");
  // An article opened from here remembers the story, so its reader can step through what is still unread (and, where it replaces the story, offer the way back).
  const openFromStory = (entryId: string) => {
    useUIStore.getState().setStoryReturn({
      slug: thread.slug,
      title: thread.title,
      entryIds: thread.entry_ids,
      unreadIds: byStrength(spineMembers.filter((m) => !m.is_read)).map((m) => m.entry_id),
    });
    // In the feed the article docks beside the story, which stays open as its list. In the workbench the dock holds one thing, so the article takes the story's place there.
    if (inFeedReader) useUIStore.getState().openStoryDock(entryId);
    else openEntry(entryId);
  };

  let panelBody: ReactNode = null;
  if (panel === "contents") {
    panelBody = (
      <ReaderTOCList
        entries={contents}
        activeId={null}
        // On a phone the panel covers the story, so close it to show the section.
        onJump={isMobile ? closePanel : undefined}
      />
    );
  } else if (panel === "intel") {
    panelBody = <ThreadIntelPanel thread={thread} />;
  } else if (panel === "ai") {
    panelBody = <ThreadAIPanel thread={thread} onOpenArticle={openFromStory} />;
  } else if (panel === "notes") {
    panelBody = <ThreadNotePanel threadId={thread.id} onOpenArticle={openFromStory} />;
  } else if (panel === "tag") {
    panelBody = <TagInput threadId={thread.id} onClose={closePanel} hideHeader />;
  }

  const firstMember = spineMembers[0];
  const chips = orderedChips(thread.key_entities);


  return (
    <div className={readerStyles.readerContainer} ref={containerRef}>
      <div className={readerStyles.entryPane}>
        {topBar}
      <div className={readerStyles.articleScroll}>
      <article className={styles.reader}>
        <header className={styles.header} id="story-summary">
        <div className={styles.kicker}>
          <span className={styles.status}>{STATUS_LABEL[thread.status] ?? thread.status}</span>
          <span>
            {formatDate(thread.first_seen)} to {formatDate(thread.last_seen)}
          </span>
          {firstMember?.source && <span>first reported by {firstMember.source}</span>}
        </div>
        <h1 className={styles.title}>{thread.title}</h1>
        {thread.summary && <p className={styles.summary}>{thread.summary}</p>}

        <div className={styles.stats}>
          <span>
            <b>{thread.entry_count}</b> articles
          </span>
          <span>
            <b>{thread.source_count}</b> outlets
          </span>
          {thread.thread_yield.techniques > 0 && (
            <span>
              <b>{thread.thread_yield.techniques}</b> techniques
            </span>
          )}
          {thread.thread_yield.cves > 0 && (
            <span>
              <b>{thread.thread_yield.cves}</b> CVEs
            </span>
          )}
          {thread.thread_yield.rules > 0 && (
            <span>
              <b>{thread.thread_yield.rules}</b> rules
            </span>
          )}
          {thread.thread_yield.echoes_folded > 0 && (
            <span>
              <b>{thread.thread_yield.echoes_folded}</b> re-reports grouped
            </span>
          )}
        </div>

        {chips.length > 0 && (
          <div className={styles.entities}>
            {chips.slice(0, HEADER_CHIPS).map((e) => {
              const dest = entityDestination(e.entity_type, e.entity_id);
              return (
                <Link
                  key={`${e.entity_type}-${e.entity_id}`}
                  to={dest.path}
                  onClick={dest.before}
                  className={styles.entityChip}
                >
                  {e.label}
                  <span className={styles.entityCount}>{e.count}</span>
                </Link>
              );
            })}
            {chips.length > HEADER_CHIPS && (
              <button className={styles.moreChips} onClick={() => (articleDocked ? setDockedStoryPanel("intel") : setActiveReaderPanel("intel"))}>
                +{chips.length - HEADER_CHIPS} more in Intel
              </button>
            )}
          </div>
        )}
      </header>

      {!isVisitor && <StoryNewForYou thread={thread} onOpen={openFromStory} />}
      <StoryTimeline thread={thread} onOpen={openFromStory} showUnread={!isVisitor} />
      <StoryCoverage thread={thread} onOpen={openFromStory} showUnread={!isVisitor} />
      <StoryRelated thread={thread} onOpenThread={openThread} />
      </article>
      </div>
      </div>
      {panel && (
        <ReaderSidePanel title={PANEL_TITLE[panel]} containerRef={containerRef} onClose={closePanel}>
          {panelBody}
        </ReaderSidePanel>
      )}
      {showStrip && <ReaderTabStrip tabs={tabs} active={panel} onToggle={togglePanel} label="Story panels" />}
    </div>
  );
}
