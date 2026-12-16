import {
  IconArrowBackUp,
  IconArrowRight,
  IconDots,
  IconDownload,
  IconExternalLink,
  IconFilePlus,
  IconFolder,
  IconLanguage,
  IconListDetails,
  IconNotes,
  IconPlayerPlayFilled,
  IconRoute,
  IconSearch,
  IconShare,
  IconCopy,
  IconLinkOff,
  IconShieldCheck,
  IconSparkles,
  IconTag,
  IconAffiliateFilled,
  IconTypography,
  IconVolume,
  type IconProps,
} from "@tabler/icons-react";
import { useState, useMemo, useRef, useEffect, useCallback, useId, type ComponentType } from "react";
import { toast } from "sonner";
import { useEntry, useToggleStar, useToggleBookmark, useMarkRead, useMarkUnread, useSimilarEntries, useTranslateEntry } from "@/hooks/useEntries";
import { useFeeds } from "@/hooks/useFeeds";
import { exportEntry } from "@/hooks/useExport";
import { useUIStore, type ReaderPanel } from "@/stores/uiStore";
import { adjacentEntryId, parseNavKey } from "@/utils/entryNavigation";
import { useOpenSavedSearch } from "@/hooks/useOpenSavedSearch";
import { usePlayerStore } from "@/stores/playerStore";
import { useExistingTts, useTts } from "@/hooks/useTts";
import { useAuthStore, useIsVisitor } from "@/stores/authStore";
import { useReadingPrefs } from "@/hooks/useReadingPrefs";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useSwipe } from "@/hooks/useSwipe";
import { SafeHTML } from "@/components/SafeHTML";
import { useDetectGlossaryTerms } from "@/hooks/useGlossary";
import { formatDateTime } from "@/utils/formatDate";
import { extractSpeechParagraphs } from "@/utils/speechPreprocess";
import { YouTubePlayer } from "@/components/YouTubePlayer";
import { EntryNotePanel } from "@/components/EntryNotePanel";
import { TagInput } from "@/components/TagInput";
import { ToolbarDropdown, DropdownItem } from "@/components/ToolbarDropdown";
import { useCreateEntryShareLink, useEntryShareLink, useRevokeEntryShareLink } from "@/hooks/useEntryShares";
import { ReaderSidePanel, ReaderCloseButton } from "@/components/ReaderSidePanel";
import { readerPanelMode, ReaderStateToggles, ReaderTabStrip, ReaderToolbarPanels, type ReaderTab } from "@/components/ReaderChrome";
import { FeedNameMenuButton } from "@/components/FeedNameMenuButton";
import { EntryPipelineStatus, PipelineStageList, useEntryRuns } from "@/components/EntryPipelineStatus";
import { SignalChip } from "@/components/SignalChip";
import WorkbenchPanel from "@/components/WorkbenchPanel";
import EntryAIPanel from "@/components/EntryAIPanel";
import { GlossaryTooltip } from "@/components/GlossaryTooltip";
import { useReaderTOC, ReaderTOCList } from "@/components/ReaderTOC";
import { AddToCampaignPanel } from "@/components/AddToCampaignPanel";
import { ArticleSummaryCard, useArticleSummary } from "@/components/ArticleSummaryCard";
import { ReaderRulesPanel } from "@/components/ReaderRulesPanel";
import { WhyRankedCard } from "@/components/WhyRankedCard";
import { InlineEntityHighlighter, type HighlightEntity, type HighlightEntityMeta } from "@/components/InlineEntityHighlighter";
import { actorMeta, malwareMeta, vendorMeta, productMeta, toolMeta, countryMeta, mitigationMeta, cweMeta, observableMeta } from "@/utils/entityPopoverMeta";
import { RuleEntryCard } from "@/components/RuleEntryCard";
import { IntelLevelBadge } from "@/components/IntelLevelBadge";
import { InfoGradeChip } from "@/components/InfoGradeChip";
import { EntryIntelBadges } from "@/components/EntryIntelBadges";
import { ReaderNav } from "@/components/ReaderNav";
import { SelectionContextMenu } from "@/components/SelectionContextMenu";
import { CreateEntityPanel } from "@/components/CreateEntityPanel";
import { AddAliasPanel } from "@/components/AddAliasPanel";
import { LinkEntityPanel } from "@/components/LinkEntityPanel";
import { FindInArticle } from "@/components/FindInArticle";
import { ReaderTypography } from "@/components/ReaderTypography";
import { SpeechHighlighter } from "@/components/SpeechHighlighter";
import { useDetectionRules, useEntryCVEs, useEntryTTPs, useEntryThreatActors, useEntryMalware, useEntryCountries, useEntryVendors, useEntryProducts, useEntryTools, useEntryMitigations, useEntryCWEs, useEntryObservables } from "@/hooks/useIntelligence";
import { useEntryIntelBadges } from "@/hooks/useEntryIntelBadges";
import { useIntelStore } from "@/stores/intelStore";
import { useOpenEntry, useOpenLinkedEntry, useOpenThread } from "@/utils/openEntry";
import { keepReaderScroll, registerReaderScroll, restoreReaderScroll } from "@/utils/readerScroll";
import styles from "./EntryReader.module.css";
import { SendToReportOptions } from "@/components/SendToReportModal";
import { EntityOpenProvider } from "@/components/sidePanel/entityOpen";
import { PanelProfile } from "@/components/sidePanel/PanelProfile";
import { PanelNavControls } from "@/components/sidePanel/PanelNavControls";
import type { EntityType } from "@/stores/intelStore";
import { AsyncStateLoading } from "@/components/AsyncState";
import { UploadByline, UploadDownloadItem } from "@/components/EntryUploadInfo";

interface EntryReaderProps {
  entryId: string;
}

type PanelTab = "ai" | "contents" | "intel" | "rules" | "notes" | "tag" | "report" | "campaign" | "pipeline";

/** Panels a visitor (public read-only mode) may open: neither writes nor shows private work. */
const VISITOR_PANELS = new Set<string>(["intel", "contents"]);

const PANEL_TITLES: Record<string, string> = {
  ai: "AI",
  contents: "Contents",
  intel: "Intel",
  rules: "Detection rules",
  notes: "Notes",
  tag: "Tags",
  campaign: "Add to campaign",
  report: "Add to report",
  pipeline: "Pipeline",
  create_entity: "Create entity",
  add_alias: "Add alias",
  link_entity: "Link entity",
};

type TabDef = ReaderTab<PanelTab>;

function formatDuration(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  if (h > 0) return `${h}:${m.toString().padStart(2, "0")}:${s.toString().padStart(2, "0")}`;
  return `${m}:${s.toString().padStart(2, "0")}`;
}

function formatYouTubeDescription(html: string): string {
  if (/<br\s*\/?>/i.test(html)) return html;
  const text = html.replace(/<[^>]+>/g, "").trim();
  if (!text) return "";
  // No target here: SafeHTML applies the reader's open-in-new-tab preference.
  const linked = text.replace(
    /(https?:\/\/[^\s<>"')\]]+)/g,
    '<a href="$1" rel="noopener noreferrer">$1</a>',
  );
  const formatted = linked.replace(/\n/g, "<br>\n");
  return `<div>${formatted}</div>`;
}

function formatViewCount(count: number): string {
  if (count >= 1_000_000) return `${(count / 1_000_000).toFixed(1)}M views`;
  if (count >= 1_000) return `${(count / 1_000).toFixed(1)}K views`;
  return `${count} views`;
}

/** An entity open in the Intel tab. */
interface IntelEntity {
  type: EntityType;
  id: string;
  label?: string;
}

/** Article-pane width (px) below which the Aa view settings move into the More menu. The toolbar needs about 400px with the list counter, and more with a long "Story: …" back button, so a narrower pane (such as a reader docked beside a story) uses the menu. */
const TYPOGRAPHY_IN_MENU_BELOW = 640;

export function EntryReader({ entryId }: EntryReaderProps) {
  const { data: entry, isLoading, error: entryError } = useEntry(entryId);
  const toggleStar = useToggleStar();
  const toggleBookmark = useToggleBookmark();
  const markRead = useMarkRead();
  const markUnread = useMarkUnread();
  const translateEntry = useTranslateEntry();
  const [showTranslated, setShowTranslated] = useState(false);
  const setSelectedEntry = useUIStore((s) => s.setSelectedEntry);
  // Every "open that other article" link in the reader routes through this: docked in the workbench it swaps the dock's entry, in the feed it moves the list selection. Writing the feed selection while docked would have no visible effect.
  const openEntry = useOpenEntry();
  const openThread = useOpenThread();
  // A link inside the article (an echo, "More like this") docks the linked article on the right and keeps this one open.
  const openLinkedEntry = useOpenLinkedEntry();
  const playTrack = usePlayerStore((s) => s.play);
  // Settings → Reading → "Open links in new tab" (article-body links are handled inside SafeHTML).
  const openLinksNewTab = useReadingPrefs().open_links_new_tab;
  const currentTrack = usePlayerStore((s) => s.currentTrack);
  const globalReaderPanel = useUIStore((s) => s.activeReaderPanel);
  const setGlobalReaderPanel = useUIStore((s) => s.setActiveReaderPanel);
  // With an article docked beside this one, the shared panel setting belongs to the docked article; this reader keeps a panel of its own so the two never open the same one.
  const hasDockBeside = useUIStore((s) => !!s.storyDockEntryId && s.storyDockEntryId !== entryId && s.selectedEntryId === entryId);
  const [ownReaderPanel, setOwnReaderPanel] = useState<ReaderPanel>(null);
  useEffect(() => {
    if (!hasDockBeside) setOwnReaderPanel(null);
  }, [hasDockBeside]);
  const activeReaderPanel = hasDockBeside ? ownReaderPanel : globalReaderPanel;
  const setActiveReaderPanel = hasDockBeside ? setOwnReaderPanel : setGlobalReaderPanel;
  // An entity opened from this article (its hover card, the Intel list) shows in the Intel tab, on top of the list; Back walks down to the list. On a phone the app's full-screen panel shows it instead.
  const [intelEntityStack, setIntelEntityStack] = useState<IntelEntity[]>([]);
  useEffect(() => {
    setIntelEntityStack([]);
  }, [entryId]);
  useEffect(() => {
    if (activeReaderPanel !== "intel") setIntelEntityStack([]);
  }, [activeReaderPanel]);
  const openEntityInIntel = useCallback(
    (type: EntityType, id: string, label?: string) => {
      setIntelEntityStack((s) => [...s.filter((e) => !(e.type === type && e.id === id)), { type, id, label }]);
      setActiveReaderPanel("intel");
    },
    [setActiveReaderPanel],
  );
  const intelEntity = intelEntityStack[intelEntityStack.length - 1];
  // Tell the copilot which profile this reader's Intel tab is showing, so "Add this page" can include it.
  const readerInstanceId = useId();
  const setReaderPanelEntity = useUIStore((s) => s.setReaderPanelEntity);
  const shownIntelEntity = activeReaderPanel === "intel" ? intelEntity : undefined;
  useEffect(() => {
    setReaderPanelEntity?.(readerInstanceId, shownIntelEntity ? { type: shownIntelEntity.type, id: shownIntelEntity.id } : null);
  }, [setReaderPanelEntity, readerInstanceId, shownIntelEntity]);
  useEffect(() => () => setReaderPanelEntity?.(readerInstanceId, null), [setReaderPanelEntity, readerInstanceId]);
  // The panel's Expand rail (offered while an entity is open in it) covers the article; it restores when the entity view goes.
  const [panelExpanded, setPanelExpanded] = useState(false);
  useEffect(() => {
    if (!intelEntity || activeReaderPanel !== "intel") setPanelExpanded(false);
  }, [intelEntity, activeReaderPanel]);
  const { reader_font_size: readerFontSize, reader_line_height: readerLineHeight, reader_max_width: readerMaxWidth } = useReadingPrefs();
  const readerHighlightEntities = useUIStore((s) => s.readerHighlightEntities);
  const readerEntityUnderline = useUIStore((s) => s.readerEntityUnderline);
  const openSavedSearch = useOpenSavedSearch();
  const navIds = useUIStore((s) => s.entryNavigationIds);
  const navigateEntry = useUIStore((s) => s.navigateEntry);
  const navTrail = useUIStore((s) => s.entryNavTrail);
  const navTrailIndex = useUIStore((s) => s.entryNavTrailIndex);
  const readerNavKeys = useUIStore((s) => s.readerNavKeys);
  const setSelectedThread = useUIStore((s) => s.setSelectedThread);
  const navPosition = readerNavKeys.indexOf(entryId);
  // A story can sit next to this article in the list; ‹ › open it rather than skip over it.
  const threadNeighbor = (direction: "prev" | "next") => {
    if (navPosition < 0) return null;
    const key = readerNavKeys[direction === "next" ? navPosition + 1 : navPosition - 1];
    const target = key ? parseNavKey(key) : null;
    return target?.kind === "thread" ? target.slug : null;
  };
  // Otherwise Prev/Next follow the same list-then-trail rule as j/k, so they stay enabled on an article that dropped out of the list after being auto-marked read, instead of becoming disabled.
  const hasPrev = !!threadNeighbor("prev") || !!adjacentEntryId("prev", entryId, navIds, navTrail, navTrailIndex);
  const hasNext = !!threadNeighbor("next") || !!adjacentEntryId("next", entryId, navIds, navTrail, navTrailIndex);
  const stepReader = (direction: "prev" | "next") => {
    const slug = threadNeighbor(direction);
    if (slug) setSelectedThread(slug);
    else navigateEntry(direction);
  };
  // Opened from a story: the bar leads back to it, and ‹ › step through that story's unread articles (strongest first) instead of the list.
  const storyReturn = useUIStore((s) => s.storyReturn);
  const story = storyReturn?.entryIds.includes(entryId) ? storyReturn : null;
  // Docked on the right in the feed (beside a story, or beside the article it was linked from): the left side is still on screen, so the bar keeps Close (which closes only this article) and stepping stays in the dock.
  const dockedByStory = useUIStore((s) => s.storyDockEntryId === entryId);
  // The article docked beside this one, if any: closing this reader hands the main reader to it.
  const dockBesideId = useUIStore((s) => (s.selectedEntryId === entryId ? s.storyDockEntryId : null));
  const openStoryArticle = (id: string) =>
    dockedByStory ? useUIStore.getState().openStoryDock(id) : openEntry(id);
  const storyPosition = story ? story.unreadIds.indexOf(entryId) : -1;
  const storyNeighbor = (direction: "prev" | "next") => {
    if (!story) return undefined;
    if (direction === "prev") return storyPosition > 0 ? story.unreadIds[storyPosition - 1] : undefined;
    // From an article that was already read, "next" starts at the strongest unread one.
    return story.unreadIds[storyPosition + 1];
  };
  const { data: feedsData } = useFeeds();
  const { data: glossaryMatches } = useDetectGlossaryTerms(entryId);
  const articleContentRef = useRef<HTMLDivElement>(null);
  const articleHeaderRef = useRef<HTMLElement>(null);
  const autoOpenIntelPanel = useIntelStore((s) => s.autoOpenIntelPanel);
  const isMobile = useIsMobile();
  // The reader is resizable and sits beside the entry list and the side panel, so the toolbar
  // goes by the article pane's own width, not the window's. Below the threshold the Aa
  // button moves into the More menu.
  const [entryPaneEl, setEntryPaneEl] = useState<HTMLDivElement | null>(null);
  const [entryPaneWidth, setEntryPaneWidth] = useState(0);
  useEffect(() => {
    if (!entryPaneEl || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => setEntryPaneWidth(e.contentRect.width));
    ro.observe(entryPaneEl);
    return () => ro.disconnect();
  }, [entryPaneEl]);
  const typographyInMenu = entryPaneWidth > 0 && entryPaneWidth < TYPOGRAPHY_IN_MENU_BELOW;
  // The article's scroll area is registered so a promotion (the docked article becoming the main one) can carry the reading position across the remount.
  const [scrollEl, setScrollEl] = useState<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!scrollEl) return;
    restoreReaderScroll(entryId, scrollEl);
    return registerReaderScroll(entryId, scrollEl);
  }, [scrollEl, entryId]);
  const moreAnchorRef = useRef<HTMLDivElement>(null);
  const [typographyOpen, setTypographyOpen] = useState(false);
  useEffect(() => {
    if (!typographyInMenu) setTypographyOpen(false);
  }, [typographyInMenu]);
  const [noteInitialContent, setNoteInitialContent] = useState<string | undefined>(undefined);
  const [noteKey, setNoteKey] = useState(0);
  const [entityInitialText, setEntityInitialText] = useState<string | undefined>(undefined);
  const [entityKey, setEntityKey] = useState(0);
  const [aliasText, setAliasText] = useState<string | undefined>(undefined);
  const [aliasKey, setAliasKey] = useState(0);
  const [linkEntitySearch, setLinkEntitySearch] = useState<string | undefined>(undefined);
  const [linkEntityKey, setLinkEntityKey] = useState(0);
  const [showFind, setShowFind] = useState(false);
  // Bumped when an in-article glossary tooltip asks the Intel tab to open its Glossary section.
  const [glossaryExpandSignal, setGlossaryExpandSignal] = useState(0);
  const playSpeech = usePlayerStore((s) => s.playSpeech);
  const stopSpeech = usePlayerStore((s) => s.stopSpeech);
  const speechTrack = usePlayerStore((s) => s.speechTrack);
  const playerMode = usePlayerStore((s) => s.mode);
  const playerIsPlaying = usePlayerStore((s) => s.isPlaying);
  const requestSpeechSkip = usePlayerStore((s) => s.requestSpeechSkip);
  const isSpeechActive = playerMode === "speech" && !!speechTrack && playerIsPlaying;
  const isSpeechForThisEntry = isSpeechActive && speechTrack?.entryId === entryId;
  const stopAudio = usePlayerStore((s) => s.stop);
  const readAloudEngine = useUIStore((s) => s.readAloudEngine);
  const tts = useTts();
  // Public read-only mode: a visitor can only read. No personal state, no AI, nothing that writes or makes the server do work.
  const isVisitor = useIsVisitor();
  const existingAudio = useExistingTts(entryId, isVisitor);
  // Intel and Contents are the only panels a visitor gets (AI, notes, tags, rules, campaigns, the pipeline and the entity tools all write or show private work); a shortcut or a persisted choice from a signed-in session must not open another.
  useEffect(() => {
    if (isVisitor && activeReaderPanel && !VISITOR_PANELS.has(activeReaderPanel)) setActiveReaderPanel(null);
  }, [isVisitor, activeReaderPanel, setActiveReaderPanel]);
  const isTtsForThisEntry =
    playerMode === "audio" && currentTrack?.kind === "tts" && currentTrack?.entryId === entryId;
  const isReadingThisEntry = isSpeechForThisEntry || isTtsForThisEntry;

  // The public link: Share makes it and copies it; once it exists the menu offers copy, open and stop sharing, as on a note.
  const { data: shareLink } = useEntryShareLink(entryId, !isVisitor);
  const createShare = useCreateEntryShareLink();
  const revokeShare = useRevokeEntryShareLink();
  const shareUrl = shareLink ? `${window.location.origin}${shareLink.url}` : null;
  const copyShareUrl = useCallback(async (url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      toast.success("Share link copied to clipboard");
    } catch {
      toast.message(url);
    }
  }, []);
  const handleShare = useCallback(() => {
    createShare.mutate(entryId, {
      onSuccess: (link) => void copyShareUrl(`${window.location.origin}${link.url}`),
      onError: () => toast.error("Failed to create share link"),
    });
  }, [createShare, entryId, copyShareUrl]);
  const handleStopSharing = useCallback(() => {
    revokeShare.mutate(entryId, {
      onSuccess: () => toast.success("Share link removed. The public page no longer opens."),
      onError: () => toast.error("Failed to remove share link"),
    });
  }, [revokeShare, entryId]);

  // Reset find when the entry changes (speech keeps playing in the bottom bar)
  useEffect(() => {
    setShowFind(false);
    setShowTranslated(!!entry?.translated_html);
  }, [entryId, entry?.translated_html]);

  const handleTranslate = useCallback(() => {
    if (!entry) return;
    if (entry.translated_html) {
      setShowTranslated((v) => !v);
      return;
    }
    translateEntry.mutate(
      { entryId },
      {
        onSuccess: () => {
          setShowTranslated(true);
          toast.success("Translated");
        },
        onError: (err: unknown) => {
          const detail = (err as { response?: { data?: { detail?: { message?: string }; message?: string } } })?.response?.data;
          const message = detail?.detail?.message || detail?.message || "Translation failed";
          toast.error(message);
        },
      },
    );
  }, [entry, entryId, translateEntry]);

  // Ctrl+F to open find in article
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "f") {
        // Only intercept if the reader is visible
        if (swipeRef.current) {
          e.preventDefault();
          setShowFind(true);
        }
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Intel badges (used in header + auto-open logic)
  const { data: intelBadges } = useEntryIntelBadges([entryId]);

  // Auto-open workbench panel when setting is enabled
  const lastAutoOpenedRef = useRef<string | null>(null);
  useEffect(() => {
    if (
      autoOpenIntelPanel &&
      !activeReaderPanel &&
      lastAutoOpenedRef.current !== entryId
    ) {
      lastAutoOpenedRef.current = entryId;
      setActiveReaderPanel("intel");
    }
  }, [entryId, autoOpenIntelPanel, activeReaderPanel, setActiveReaderPanel]);

  // Entity highlighting data — always enabled
  const { data: entryCVEs } = useEntryCVEs(entryId);
  const { data: entryTTPs } = useEntryTTPs(entryId);
  const { data: entryCWEs } = useEntryCWEs(entryId);
  const { data: entryObservables } = useEntryObservables(entryId);
  const { data: entryActors } = useEntryThreatActors(entryId);
  const { data: entryMalware } = useEntryMalware(entryId);
  const { data: entryCountries } = useEntryCountries(entryId);
  const { data: entryVendors } = useEntryVendors(entryId);
  const { data: entryProducts } = useEntryProducts(entryId);
  const { data: entryTools } = useEntryTools(entryId);
  const { data: entryMitigations } = useEntryMitigations(entryId);
  // "More like this" loads with the article, so the footer shows real neighbours without a click.
  const { data: similarData, isLoading: similarLoading } = useSimilarEntries(entryId, !!entry);
  // Tab-strip badges. Both queries share their cache with the panels they label (Rules, Pipeline).
  const { data: entryRulesData } = useDetectionRules({ entry_id: entryId }, { enabled: !isVisitor && !!entryId });
  const { data: entryRuns } = useEntryRuns(entryId, !isVisitor);
  const summary = useArticleSummary(entryId, !isVisitor);


  const highlightEntities = useMemo<HighlightEntity[]>(() => {
    const entities: HighlightEntity[] = [];
    if (entryCVEs) {
      for (const cve of entryCVEs) {
        entities.push({
          id: cve.id,
          type: "cve",
          value: cve.cve_id,
          cveMeta: {
            cvss_score: cve.cvss_score,
            severity: cve.severity,
            description: cve.description,
            exploit_status: cve.exploit_status,
            first_seen_at: cve.first_seen_at,
            article_count: cve.article_count,
            epss_score: cve.epss_score,
            is_kev: cve.is_kev,
            github_poc_count: cve.github_poc_count,
            metasploit_module: cve.metasploit_module,
            risk_tier: cve.risk_tier,
          },
        });
      }
    }
    if (entryTTPs) {
      for (const ttp of entryTTPs) {
        const ttpMeta = {
          technique_id: ttp.technique_id,
          technique_name: ttp.technique_name,
          tactic: ttp.tactic,
          description: ttp.description,
          article_count: ttp.article_count,
          first_seen_at: ttp.first_seen_at,
        };
        if (ttp.technique_id) {
          entities.push({ id: ttp.id, type: "ttp", value: ttp.technique_id, ttpMeta });
        }
        if (ttp.technique_name) {
          entities.push({ id: ttp.id, type: "ttp", value: ttp.technique_name, ttpMeta });
        }
      }
    }
    // Prefer matched_names (the exact surface forms the backend detected with word-boundary checks). Fall back to name + aliases only when no matched_names are recorded, e.g. AI-extracted entities or pre-migration rows.
    const pushFor = <T extends { id: string; name: string; aliases?: string[] | null; matched_names?: string[] | null }>(
      type: HighlightEntity["type"],
      item: T,
      meta?: HighlightEntityMeta,
    ) => {
      if (item.matched_names && item.matched_names.length > 0) {
        for (const value of item.matched_names) {
          entities.push({ id: item.id, type, value, name: item.name, meta });
        }
        return;
      }
      entities.push({ id: item.id, type, value: item.name, name: item.name, meta });
      for (const alias of item.aliases ?? []) {
        entities.push({ id: item.id, type, value: alias, name: item.name, meta });
      }
    };
    if (entryActors) for (const actor of entryActors) pushFor("threat_actor", actor, actorMeta(actor));
    if (entryMalware) for (const malware of entryMalware) pushFor("malware", malware, malwareMeta(malware));
    if (entryCountries) for (const country of entryCountries) pushFor("country", country, countryMeta(country));
    if (entryVendors) for (const vendor of entryVendors) pushFor("vendor", vendor, vendorMeta(vendor));
    if (entryProducts) for (const product of entryProducts) pushFor("product", product, productMeta(product));
    if (entryTools) for (const tool of entryTools) pushFor("tool", tool, toolMeta(tool));
    if (entryCWEs) {
      for (const c of entryCWEs) {
        // Id only. Highlighting the catalog's alternate terms ("Use After Free", "SQL Injection") in article prose would match ordinary words, the same dictionary-word problem the autolinker avoids by refusing those matches.
        entities.push({ id: c.id, type: "cwe", value: c.cwe_id, meta: cweMeta(c) });
      }
    }
    if (entryMitigations) {
      for (const m of entryMitigations) {
        const meta = mitigationMeta(m);
        if (m.name) entities.push({ id: m.id, type: "mitigation", value: m.name, meta });
        if (m.mitre_id) entities.push({ id: m.id, type: "mitigation", value: m.mitre_id, meta });
      }
    }
    // Confirmed observables only; candidates never highlight. The article usually prints the defanged surface form, so match on that AND the canonical value; both map to the same ledger row.
    // An ioc_list entry carries hundreds of sightings, and a 10,000-branch alternation regex freezes the tab, so observables highlight only when the entry has 200 or fewer. The panel still lists them all.
    const observableItems = (entryObservables?.items?.length ?? 0) <= 200 ? (entryObservables?.items ?? []) : [];
    for (const o of observableItems) {
      const meta = observableMeta(o);
      entities.push({ id: o.id, type: "observable", value: o.value, name: o.value, meta });
      if (o.surface_form && o.surface_form.toLowerCase() !== o.value.toLowerCase()) {
        entities.push({ id: o.id, type: "observable", value: o.surface_form, name: o.value, meta });
      }
    }
    return entities;
  }, [entryCVEs, entryTTPs, entryActors, entryMalware, entryCountries, entryVendors, entryProducts, entryTools, entryMitigations, entryCWEs, entryObservables]);

  const articleBodyStyle = useMemo<React.CSSProperties>(() => ({
    fontSize: `${readerFontSize}px`,
    lineHeight: readerLineHeight,
    maxWidth: readerMaxWidth === 0 ? "none" : `${readerMaxWidth}px`,
  }), [readerFontSize, readerLineHeight, readerMaxWidth]);

  const articlePaneStyle = useMemo<React.CSSProperties>(() => ({
    ["--reader-col-width" as string]: readerMaxWidth === 0 ? "none" : `${readerMaxWidth + 64}px`,
    ["--reader-col-inner" as string]: readerMaxWidth === 0 ? "none" : `${readerMaxWidth}px`,
  }), [readerMaxWidth]);

  const glossaryTermsForHighlight = useMemo(
    () =>
      glossaryMatches?.map((m) => ({
        id: m.term.id,
        name: m.term.name,
        category: m.term.category,
        search_terms: m.term.search_terms,
      })) ?? [],
    [glossaryMatches],
  );

  const handleGlossarySearch = useCallback(
    (term: { name: string; search_terms?: string[] }) => {
      const allNames = [term.name, ...(term.search_terms || [])];
      const query = allNames.map((n) => `"${n}"`).join(" OR ");
      openSavedSearch({
        id: "glossary-search",
        name: "glossary-search",
        display_name: null,
        query,
        filters: {},
        unread_count: 0,
        total_count: 0,
        created_at: new Date().toISOString(),
      });
    },
    [openSavedSearch],
  );

  const swipeRef = useSwipe<HTMLDivElement>({
    onSwipeRight: () => setSelectedEntry(null),
    edgeOnly: true,
    edgeWidth: 30,
    threshold: 60,
    enabled: isMobile,
  });


  const getArticleParagraphs = useCallback((): string[] => {
    return extractSpeechParagraphs(articleContentRef.current, entry?.title);
  }, [entry?.title]);

  const handleContentClick = useCallback((e: React.MouseEvent) => {
    if (!isSpeechForThisEntry) return;
    // Don't hijack link clicks
    if ((e.target as HTMLElement).closest("a")) return;

    const container = articleContentRef.current;
    if (!container) return;

    const blockSelector = "p, h1, h2, h3, h4, h5, h6, li, blockquote, td, pre";
    const clickedBlock = (e.target as HTMLElement).closest(blockSelector);
    if (!clickedBlock || !container.contains(clickedBlock)) return;

    const blocks = container.querySelectorAll(blockSelector);
    let nonEmptyIndex = 0;
    for (let i = 0; i < blocks.length; i++) {
      const text = (blocks[i].textContent || "").trim();
      if (!text) continue;
      if (blocks[i] === clickedBlock || clickedBlock.contains(blocks[i]) || blocks[i].contains(clickedBlock)) {
        // +1 offset if title is paragraph 0
        const paragraphIndex = entry?.title ? nonEmptyIndex + 1 : nonEmptyIndex;
        requestSpeechSkip(paragraphIndex);
        return;
      }
      nonEmptyIndex++;
    }
  }, [isSpeechForThisEntry, entry?.title, requestSpeechSkip]);

  // Headings for the Contents panel. Called before the loading returns below so the hook order never changes.
  const toc = useReaderTOC(
    articleContentRef,
    (entry?.content_text || entry?.content_html || "").length,
    `${entryId}:${isLoading ? "loading" : "ready"}`,
  );

  if (isLoading) {
    return <AsyncStateLoading label="Loading article…" />;
  }

  if (!entry) {
    const rateLimited = (entryError as { response?: { status?: number } } | null)?.response?.status === 429;
    return (
      <div className={styles.loading}>
        {rateLimited ? "Too many articles opened in a short time. Wait a minute and try again." : "Entry not found"}
      </div>
    );
  }

  const readTime = entry.word_count ? Math.ceil(entry.word_count / 200) : null;
  const isYouTube = entry.feed_type === "youtube";
  const isPodcast = entry.feed_type === "podcast";
  const videoId = (entry.metadata?.video_id as string | undefined)
    || (isYouTube && entry.url
      ? (() => {
          try {
            return new URL(entry.url).searchParams.get("v") ?? undefined;
          } catch {
            return undefined;
          }
        })()
      : undefined);
  const audioMedia = entry.media?.find((m) => m.media_type === "audio");

  const handlePlayEpisode = () => {
    if (!audioMedia) return;
    playTrack({
      mediaId: audioMedia.id,
      entryId: entry.id,
      title: entry.title,
      feedTitle: entry.feed_title || "",
      audioUrl: audioMedia.url,
      thumbnailUrl: audioMedia.thumbnail_url,
      durationSeconds: audioMedia.duration_seconds,
    });
  };

  const isCurrentlyPlaying = currentTrack?.mediaId === audioMedia?.id;

  const togglePanel = (panel: PanelTab) => {
    setActiveReaderPanel(activeReaderPanel === panel ? null : panel);
  };

  const panelMode = readerPanelMode(isMobile);
  const showStrip = panelMode === "strip";

  const intelCount =
    (entryCVEs?.length ?? 0) +
    (entryTTPs?.length ?? 0) +
    (entryCWEs?.length ?? 0) +
    (entryActors?.length ?? 0) +
    (entryMalware?.length ?? 0) +
    (entryCountries?.length ?? 0) +
    (entryVendors?.length ?? 0) +
    (entryProducts?.length ?? 0) +
    (entryTools?.length ?? 0) +
    (entryMitigations?.length ?? 0) +
    (entryObservables?.items?.length ?? 0);
  const ruleCount = entryRulesData?.items?.length ?? 0;
  const failedStages = entryRuns?.runs.filter((r) => r.status === "error").length ?? 0;

  const tabs: TabDef[] = (
    [
    !isVisitor && { id: "ai", label: "AI", icon: IconSparkles, hint: "AI summary, analysis and suggested next steps for this article.", shortcut: "a" },
    toc.entries.length > 0 && { id: "contents", label: "Contents", icon: IconListDetails, hint: "Jump to a section of the article." },
    { id: "intel", label: "Intel", icon: IconAffiliateFilled, hint: "Every entity, technique, CVE and indicator this article mentions.", shortcut: "w", badge: intelCount },
    !isVisitor && { id: "rules", label: "Rules", icon: IconShieldCheck, hint: "Detection rules extracted from or generated for this article.", badge: ruleCount },
    !isVisitor && { id: "notes", label: "Notes", icon: IconNotes, hint: "Your notes on this article.", shortcut: "n" },
    !isVisitor && { id: "tag", label: "Tags", icon: IconTag, hint: "Tag this article.", shortcut: "t" },
    !isVisitor && { id: "report", label: "Report", icon: IconFilePlus, hint: "Add this article to a report draft, or start a new report." },
    !isVisitor && { id: "campaign", label: "Campaign", icon: IconFolder, hint: "Add this article to a campaign." },
    !isVisitor && {
      id: "pipeline",
      label: "Pipeline",
      icon: IconRoute,
      hint: "What each processing stage did with this article.",
      alert: failedStages > 0 ? `${failedStages} stage${failedStages === 1 ? "" : "s"} failed` : undefined,
      trailing: true,
    },
    ] as (TabDef | false)[]
  )
    .filter((t): t is TabDef => !!t)
    // Alphabetical by label; the trailing tabs (Pipeline) stay after the divider.
    .sort((a, b) => Number(!!a.trailing) - Number(!!b.trailing) || a.label.localeCompare(b.label));

  const feedSub = feedsData?.items.find((s) => s.id === entry.feed_id);
  const hasRank = (entry.priority_score != null && (entry.priority_signals?.length ?? 0) > 0) || !!entry.exposure;
  const hasChips = !!intelBadges?.[entryId] || (!!entry.is_echo && !entry.echo_of) || !!entry.tags?.some((t) => t.display_as_chip);
  const chips = hasChips ? (
    <EntryIntelBadges
      counts={intelBadges?.[entryId]}
      // The echo note under the title already says this when it can name the earlier article.
      echo={entry.is_echo && !entry.echo_of}
      tags={entry.tags}
      entryId={entryId}
      hideNotes
    />
  ) : null;

  // The story the neighbours share, when two or more of them belong to the same one.
  const sharedThread = (() => {
    const counts = new Map<string, { title: string; n: number }>();
    for (const item of similarData?.items ?? []) {
      if (!item.thread_slug) continue;
      const c = counts.get(item.thread_slug) ?? { title: item.thread_title ?? "", n: 0 };
      c.n += 1;
      counts.set(item.thread_slug, c);
    }
    let best: { slug: string; title: string; n: number } | null = null;
    for (const [slug, c] of counts) if (!best || c.n > best.n) best = { slug, ...c };
    return best && best.n >= 2 ? best : null;
  })();

  const readAloudAvailable = isVisitor
    ? existingAudio.data?.status === "ready"
    : readAloudEngine === "server" || "speechSynthesis" in window;
  const handleReadAloud = async () => {
    if (isReadingThisEntry) {
      if (isTtsForThisEntry) stopAudio();
      else stopSpeech();
      return;
    }
    const speakViaBrowser = () =>
      playSpeech({
        entryId: entry.id,
        title: entry.title,
        feedTitle: entry.feed_title || "",
        paragraphs: getArticleParagraphs(),
      });
    if (readAloudEngine === "server" || isVisitor) {
      const ok = await tts.start({
        source: "entry",
        id: entry.id,
        track: {
          entryId: entry.id,
          title: entry.title,
          feedTitle: entry.feed_title || "",
          thumbnailUrl: entry.image_url ?? null,
        },
      });
      if (ok !== false || isVisitor) return;
      // Server read-aloud unavailable/failed — fall back to the browser voice.
      if ("speechSynthesis" in window) speakViaBrowser();
      else toast.error("Read-aloud audio is unavailable right now.");
      return;
    }
    speakViaBrowser();
  };

  const menuIcon = (Icon: ComponentType<IconProps>) => <Icon size={14} stroke={1.75} aria-hidden="true" />;


  const panelContent = (() => {
    switch (activeReaderPanel) {
      case "notes":
        return (
          <EntryNotePanel
            key={noteKey}
            entryId={entryId}
            initialContent={noteInitialContent}
            onClose={() => setNoteInitialContent(undefined)}
          />
        );
      case "tag":
        return <TagInput entryId={entryId} onClose={() => setActiveReaderPanel(null)} hideHeader />;
      case "intel":
        if (intelEntity) {
          return (
            <PanelProfile
              type={intelEntity.type}
              id={intelEntity.id}
              onClose={() => setIntelEntityStack([])}
              leading={
                <PanelNavControls
                  canGoBack={intelEntityStack.length > 1}
                  backTo={intelEntityStack[intelEntityStack.length - 2]?.label}
                  onBack={() => setIntelEntityStack((st) => st.slice(0, -1))}
                  onClose={() => setActiveReaderPanel(null)}
                />
              }
            />
          );
        }
        return (
          <WorkbenchPanel
            entryId={entryId}
            entryTitle={entry.title}
            onGlossarySearch={isVisitor ? undefined : handleGlossarySearch}
            expandGlossarySignal={glossaryExpandSignal}
          />
        );
      case "ai":
        // Keyed so a steer, a run in progress or a "done" check never carries over to the next article.
        return <EntryAIPanel key={entryId} entryId={entryId} entryTitle={entry.title} />;
      case "contents":
        return (
          <ReaderTOCList
            entries={toc.entries}
            activeId={toc.activeId}
            // On a phone the panel covers the article, so close it to show the section.
            onJump={isMobile ? () => setActiveReaderPanel(null) : undefined}
          />
        );
      case "rules":
        return <ReaderRulesPanel entryId={entryId} ttpCount={entryTTPs?.length ?? 0} cveCount={entryCVEs?.length ?? 0} />;
      case "campaign":
        return <AddToCampaignPanel entryId={entryId} />;
      case "report":
        return (
          <SendToReportOptions
            payload={{
              entryIds: [entryId],
              label: entry.title,
              wizardState: { sourceType: "entry", entryId, entryTitle: entry.title },
            }}
            onDone={() => setActiveReaderPanel(null)}
          />
        );
      case "pipeline":
        return (
          <div className={styles.pipelinePanel}>
            <PipelineStageList entryId={entryId} data={entryRuns} />
          </div>
        );
      case "create_entity":
        return (
          <CreateEntityPanel
            key={entityKey}
            entryId={entryId}
            initialText={entityInitialText}
            onClose={() => { setActiveReaderPanel(null); setEntityInitialText(undefined); }}
          />
        );
      case "add_alias":
        return aliasText ? (
          <AddAliasPanel
            key={aliasKey}
            aliasText={aliasText}
            onClose={() => { setActiveReaderPanel(null); setAliasText(undefined); }}
          />
        ) : null;
      case "link_entity":
        return (
          <LinkEntityPanel
            key={linkEntityKey}
            entryId={entryId}
            initialSearch={linkEntitySearch}
            onClose={() => { setActiveReaderPanel(null); setLinkEntitySearch(undefined); }}
          />
        );
      default:
        return null;
    }
  })();

  const visualMedia =
    entry.media
      ?.filter((m) => {
        if (m.media_type === "photo" || m.media_type === "image") return true;
        // A "video" record pointing at a watch/embed page (e.g. a YouTube watch URL) can't be played by a <video> tag; it renders a "No video with supported format and MIME type found" error. These already play via the iframe above, so drop them from the gallery.
        if (m.media_type === "video") return !/(?:youtube\.com|youtu\.be)/i.test(m.url);
        return false;
      })
      // Telegram media is login-only: a visitor gets the post text, not a broken image.
      .filter((m) => !isVisitor || !m.url.startsWith("/api/telegram-media/")) ?? [];
  // /api/telegram-media is auth-gated; img/video tags can't send the bearer header, so encode the access token in the query string for media URLs.
  const signMediaUrl = (u: string): string => {
    const accessToken = useAuthStore.getState().accessToken;
    if (!accessToken || !u.startsWith("/api/telegram-media/")) return u;
    return u.includes("?") ? `${u}&token=${encodeURIComponent(accessToken)}` : `${u}?token=${encodeURIComponent(accessToken)}`;
  };

  const displayHtml = showTranslated && entry.translated_html ? entry.translated_html : entry.content_html;
  const translatedFrom =
    entry.translation_source_language && entry.translation_source_language !== "auto"
      ? ` from ${entry.translation_source_language.toUpperCase()}`
      : "";
  const translatedTo = entry.translation_target_language ? ` to ${entry.translation_target_language.toUpperCase()}` : "";

  return (
    <EntityOpenProvider value={isMobile ? null : openEntityInIntel}>
    <div
      className={styles.readerContainer}
      ref={swipeRef}
      style={articlePaneStyle}
    >
      <div className={`${styles.entryPane} ${panelExpanded ? styles.entryPaneHidden : ""}`} ref={setEntryPaneEl}>
        <div className={styles.topBar}>
          {dockedByStory ? (
            <ReaderCloseButton label="Close article" onClick={() => useUIStore.getState().closeStoryDock()} />
          ) : story && isMobile ? (
            // On a phone the bar's first control is Back, and back from a story's article is the story.
            <ReaderCloseButton label="Close article" onClick={() => openThread(story.slug)} />
          ) : (
            <ReaderCloseButton
              label="Close article"
              onClick={() => {
                // With an article docked on the right, closing this one makes the docked article the main reader.
                if (dockBesideId && dockBesideId !== entryId) {
                  keepReaderScroll(dockBesideId);
                  setSelectedEntry(dockBesideId);
                  return;
                }
                // A profile open in the Intel tab outlives the article: it moves to the app's side panel, which takes the reader's place.
                if (intelEntity && activeReaderPanel === "intel") {
                  useUIStore.getState().openSidePanel({ kind: "entity", ...intelEntity });
                }
                // The reader also lives docked in the workbench, where Close must clear that dock's entry rather than the main list selection.
                setSelectedEntry(null);
                useIntelStore.getState().closeWorkbenchReader();
              }}
            />
          )}
          {story ? (
            <ReaderNav
              index={storyPosition}
              total={story.unreadIds.length}
              hasPrev={!!storyNeighbor("prev")}
              hasNext={!!storyNeighbor("next")}
              onPrev={() => openStoryArticle(storyNeighbor("prev")!)}
              onNext={() => openStoryArticle(storyNeighbor("next")!)}
              unit="unread"
            />
          ) : dockedByStory ? null : (
            // A dock opened from a link has no list of its own: stepping the list would move the article on the left, so it shows no arrows.
            <ReaderNav
              index={isMobile ? -1 : navPosition}
              total={readerNavKeys.length}
              hasPrev={hasPrev}
              hasNext={hasNext}
              onPrev={() => stepReader("prev")}
              onNext={() => stepReader("next")}
            />
          )}
          <div className={styles.topBarSpacer} />
          {!isVisitor && (
            <>
              <ReaderStateToggles
                bookmarked={!!entry.is_bookmarked}
                starred={!!entry.is_starred}
                unread={!entry.is_read}
                onBookmark={() => toggleBookmark.mutate(entryId)}
                onStar={() => toggleStar.mutate(entryId)}
                onToggleRead={() => (entry.is_read ? markUnread.mutate(entryId) : markRead.mutate(entryId))}
              />
              <div className={styles.topBarDivider} />
            </>
          )}
          <ReaderToolbarPanels
            tabs={tabs}
            active={activeReaderPanel}
            onToggle={togglePanel}
            mode={panelMode}
          />
          {/* Reader settings are saved to the account, so a visitor gets no Aa menu. */}
          {isVisitor ? null : typographyInMenu ? (
            <ReaderTypography anchorRef={moreAnchorRef} open={typographyOpen} onOpenChange={setTypographyOpen} />
          ) : (
            <ReaderTypography />
          )}
          <div className={styles.moreAnchor} ref={moreAnchorRef}>
          <ToolbarDropdown
            label="More actions"
            hint={{ title: "More", body: "Export, share, find, read aloud, translate, open the original." }}
            triggerClassName={styles.iconBtn}
            hideChevron
            trigger={<IconDots size={17} stroke={1.75} aria-hidden />}
          >
            {!isVisitor && (
              <>
                <DropdownItem icon={menuIcon(IconDownload)} label="Export" shortcut="e" onClick={() => exportEntry(entryId)} />
                {shareUrl ? (
                  <>
                    <DropdownItem icon={menuIcon(IconCopy)} label="Copy share link" onClick={() => void copyShareUrl(shareUrl)} />
                    <DropdownItem icon={menuIcon(IconExternalLink)} label="Open public page" href={shareUrl} />
                    <DropdownItem icon={menuIcon(IconLinkOff)} label="Stop sharing" onClick={handleStopSharing} />
                  </>
                ) : (
                  <DropdownItem icon={menuIcon(IconShare)} label="Share" onClick={handleShare} />
                )}
              </>
            )}
            <DropdownItem
              icon={menuIcon(IconSearch)}
              label="Find in article"
              shortcut="⌘F"
              active={showFind}
              onClick={() => setShowFind((v) => !v)}
            />
            {readAloudAvailable && (
              <DropdownItem
                icon={menuIcon(IconVolume)}
                label={isReadingThisEntry ? "Stop reading" : tts.isPreparing ? "Generating audio…" : "Read aloud"}
                active={isReadingThisEntry}
                onClick={handleReadAloud}
              />
            )}
            {!isVisitor && (
              <DropdownItem
                icon={menuIcon(IconLanguage)}
                label={
                  translateEntry.isPending
                    ? "Translating…"
                    : entry.translated_html
                      ? showTranslated
                        ? "Show original"
                        : "Show translation"
                      : "Translate to English"
                }
                active={showTranslated}
                onClick={handleTranslate}
              />
            )}
            {entry.url && (
              <DropdownItem icon={menuIcon(IconExternalLink)} label="Open original" href={entry.url} newTab={openLinksNewTab} />
            )}
            <UploadDownloadItem metadata={entry.metadata} />
            {typographyInMenu && !isVisitor && (
              <DropdownItem
                icon={menuIcon(IconTypography)}
                label="View settings"
                active={typographyOpen}
                onClick={() => setTypographyOpen(true)}
              />
            )}
          </ToolbarDropdown>
          </div>
        </div>

        <div className={styles.articleScroll} ref={setScrollEl}>
          {showFind && <FindInArticle containerRef={articleContentRef} onClose={() => setShowFind(false)} />}

          <article className={styles.column}>
            <header className={styles.articleHeader} ref={articleHeaderRef}>
              <div className={styles.articleMeta}>
                <FeedNameMenuButton feedId={entry.feed_id} className={styles.feedNameBtn}>
                  {feedSub && (
                    <IntelLevelBadge
                      mode={feedSub.intel_extraction_mode || "selective"}
                      aiAnalysis={feedSub.ai_analysis_enabled ?? true}
                      autoExtract={feedSub.auto_extract_on_ingest ?? false}
                      size="md"
                    />
                  )}
                  {entry.feed_title}
                </FeedNameMenuButton>
                {/* The feed's reliability letter is part of the grade (B2), so the feed name carries no separate badge. */}
                <InfoGradeChip
                  entryId={entry.id}
                  reliability={feedSub?.reliability_rating}
                  rating={entry.info_rating}
                  ratingBy={entry.info_rating_by}
                  aiRating={entry.info_rating_ai}
                  access={entry.info_rating_access}
                  note={entry.info_rating_note}
                  readOnly={isVisitor}
                />
                {/* The timestamp also opens the pipeline status popover (signed-in only: a visitor gets the date). */}
                {isVisitor ? (
                  entry.published_at && <span className={`${styles.metaDetail} ${styles.date}`}>{formatDateTime(entry.published_at)}</span>
                ) : (
                  <span className={styles.metaDetail}>
                    <EntryPipelineStatus entryId={entry.id} className={styles.date}>
                      {entry.published_at ? formatDateTime(entry.published_at) : "Pipeline"}
                    </EntryPipelineStatus>
                  </span>
                )}
                {entry.author && <span className={styles.metaDetail}>{entry.author}</span>}
                {readTime && !isYouTube && !isPodcast && <span className={styles.metaDetail}>{readTime} min read</span>}
                {isYouTube && !!entry.metadata?.view_count && (
                  <span className={styles.metaDetail}>{formatViewCount(Number(entry.metadata.view_count))}</span>
                )}
                <UploadByline metadata={entry.metadata} feedId={entry.feed_id} />
                {/* The score lives in the ranking row; this chip only stands in when there is a score but no signals to explain it. */}
                {entry.priority_score != null && !hasRank && (
                  <SignalChip score={entry.priority_score} signals={entry.top_signals ?? []} />
                )}
              </div>

              <h1 className={styles.articleTitle}>
                {showTranslated && entry.translated_title ? entry.translated_title : entry.title}
              </h1>

              {(audioMedia || entry.echo_of || entry.translated_html) && (
                <div className={styles.notes}>
                  {audioMedia && (
                    <div className={styles.note}>
                      <button
                        className={`${styles.playBtn} ${isCurrentlyPlaying ? styles.playing : ""}`}
                        onClick={handlePlayEpisode}
                      >
                        <IconPlayerPlayFilled size={12} aria-hidden="true" />
                        {isCurrentlyPlaying ? "Now playing" : isPodcast ? "Play episode" : "Play audio"}
                      </button>
                      {audioMedia.duration_seconds && (
                        <span className={styles.duration}>{formatDuration(audioMedia.duration_seconds)}</span>
                      )}
                    </div>
                  )}
                  {entry.echo_of && (
                    <div className={styles.note}>
                      <IconArrowBackUp size={14} stroke={1.75} aria-hidden="true" />
                      <span>
                        Echo of{" "}
                        <button className={styles.noteLink} onClick={() => entry.echo_of && openLinkedEntry(entry.echo_of.entry_id)}>
                          {entry.echo_of.title}
                        </button>
                        {entry.echo_of.feed_title ? ` · ${entry.echo_of.feed_title}` : ""}
                        {entry.echo_of.shared != null && entry.echo_of.total != null &&
                          ` · ${entry.echo_of.shared}/${entry.echo_of.total} shared entities`}
                      </span>
                    </div>
                  )}
                  {entry.translated_html && (
                    <div className={styles.note}>
                      <IconLanguage size={14} stroke={1.75} aria-hidden="true" />
                      {showTranslated ? (
                        <span>
                          Translated{translatedFrom}{translatedTo} ·{" "}
                          <button className={styles.noteAction} onClick={() => setShowTranslated(false)}>
                            Show original
                          </button>
                        </span>
                      ) : (
                        <span>
                          A translation{translatedTo} is available ·{" "}
                          <button className={styles.noteAction} onClick={() => setShowTranslated(true)}>
                            Show translation
                          </button>
                        </span>
                      )}
                    </div>
                  )}
                </div>
              )}

              {(summary || hasRank || chips) && (
                <div className={styles.briefCard}>
                  {summary && <ArticleSummaryCard summary={summary} />}
                  {summary && (hasRank || chips) && <div className={styles.briefDivider} />}
                  {hasRank ? (
                    <WhyRankedCard
                      // Remount per entry so the card returns to its collapsed summary when the reader moves on.
                      key={entryId}
                      score={entry.priority_score ?? 0}
                      raw={entry.priority_raw}
                      signals={entry.priority_signals ?? []}
                      exposure={entry.exposure}
                      personal={entry.personal}
                      // Without an entryId the card has no votes: a visitor's ranking is the system score alone.
                      entryId={isVisitor ? undefined : entryId}
                      chips={chips}
                    />
                  ) : (
                    chips && <div className={styles.chipsOnly}>{chips}</div>
                  )}
                </div>
              )}

              {entry.metadata?.source === "github_repo" && <RuleEntryCard metadata={entry.metadata} />}
            </header>

            {isYouTube && videoId && (
              <div className={styles.media}>
                <YouTubePlayer videoId={videoId} title={entry.title} />
              </div>
            )}

            {visualMedia.length > 0 && (
              <div className={styles.mediaGallery}>
                {visualMedia.map((m) => {
                  const src = signMediaUrl(m.url);
                  const poster = m.thumbnail_url ? signMediaUrl(m.thumbnail_url) : undefined;
                  if (m.media_type === "video") {
                    return <video key={m.id} src={src} poster={poster} controls preload="metadata" />;
                  }
                  return (
                    <a key={m.id} href={src} target="_blank" rel="noopener noreferrer">
                      <img src={src} alt="" loading="lazy" />
                    </a>
                  );
                })}
              </div>
            )}

            <div
              className={`${styles.articleContent} ${isSpeechForThisEntry ? styles.speechActive : ""}`}
              ref={articleContentRef}
              onClick={handleContentClick}
            >
              {displayHtml ? (
                <SafeHTML
                  html={isYouTube ? formatYouTubeDescription(displayHtml) : displayHtml}
                  className={styles.articleBody}
                  style={articleBodyStyle}
                  glossaryTerms={glossaryTermsForHighlight}
                />
              ) : entry.summary ? (
                <SafeHTML
                  html={isYouTube ? formatYouTubeDescription(`<p>${entry.summary}</p>`) : `<p>${entry.summary}</p>`}
                  className={styles.articleBody}
                  style={articleBodyStyle}
                  glossaryTerms={glossaryTermsForHighlight}
                />
              ) : (
                <p className={styles.noContent}>
                  No content available.{" "}
                  <a href={entry.url || "#"} target={openLinksNewTab ? "_blank" : undefined} rel="noopener noreferrer">
                    Open original article
                  </a>
                </p>
              )}
              {glossaryMatches && glossaryMatches.length > 0 && (
                <GlossaryTooltip
                  containerRef={articleContentRef}
                  matches={glossaryMatches}
                  onOpenPanel={() => {
                    setActiveReaderPanel("intel");
                    setGlossaryExpandSignal((s) => s + 1);
                  }}
                  onSearchArticles={isVisitor ? undefined : handleGlossarySearch}
                />
              )}
              <InlineEntityHighlighter
                containerRef={articleContentRef}
                entities={highlightEntities}
                enabled={readerHighlightEntities}
                underline={readerEntityUnderline}
                entryId={entryId}
              />
              <SpeechHighlighter
                entryId={entryId}
                hasTitle={!!entry.title}
                headerRef={articleHeaderRef}
                contentRef={articleContentRef}
              />
              {!isVisitor && (
                <SelectionContextMenu
                  containerRef={[articleContentRef, articleHeaderRef]}
                  entryId={entryId}
                  onCreateEntity={(text) => {
                    setEntityInitialText(text);
                    setEntityKey((k) => k + 1);
                    setActiveReaderPanel("create_entity");
                  }}
                  onCreateNote={(text) => {
                    setNoteInitialContent(`> ${text.replace(/\r?\n/g, "\n> ")}\n\n`);
                    setNoteKey((k) => k + 1);
                    setActiveReaderPanel("notes");
                  }}
                  onAddAlias={(text) => {
                    setAliasText(text);
                    setAliasKey((k) => k + 1);
                    setActiveReaderPanel("add_alias");
                  }}
                  onLinkEntity={(text) => {
                    setLinkEntitySearch(text);
                    setLinkEntityKey((k) => k + 1);
                    setActiveReaderPanel("link_entity");
                  }}
                />
              )}
            </div>

            <footer className={styles.similarSection}>
              <h3 className={styles.similarTitle}>More like this</h3>
              {similarLoading ? (
                <div className={styles.similarEmpty}>Finding similar articles…</div>
              ) : similarData && similarData.items.length > 0 ? (
                <>
                  <ul className={styles.similarList}>
                    {similarData.items.map((item) => (
                      <li key={item.id}>
                        <button className={styles.similarItem} onClick={() => openLinkedEntry(item.id)}>
                          <span className={styles.similarItemTitle}>{item.title || "Untitled"}</span>
                          <span className={styles.similarItemMeta}>
                            {item.feed_title}
                            {item.published_at ? ` · ${new Date(item.published_at * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" })}` : ""}
                          </span>
                          <span className={styles.similarMatch}>
                            {item.similarity != null ? `${Math.round(item.similarity * 100)}%` : ""}
                          </span>
                        </button>
                      </li>
                    ))}
                  </ul>
                  {sharedThread && (
                    <button className={styles.similarThread} onClick={() => openThread(sharedThread.slug)}>
                      {sharedThread.n} of these are in the story “{sharedThread.title || "Untitled story"}”
                      <IconArrowRight size={13} stroke={1.75} aria-hidden="true" />
                    </button>
                  )}
                </>
              ) : (
                <div className={styles.similarEmpty}>No similar articles found.</div>
              )}
            </footer>
          </article>
        </div>
      </div>

      {activeReaderPanel && (
        <ReaderSidePanel
          containerRef={swipeRef}
          onClose={() => setActiveReaderPanel(null)}
          expandable={activeReaderPanel === "intel" && !!intelEntity}
          expanded={panelExpanded}
          onToggleExpanded={() => setPanelExpanded((v) => !v)}
          // An entity open in the Intel tab is a profile with its own top bar (close X, Back), so the panel drops its header.
          hideHeader={activeReaderPanel === "intel" && !!intelEntity}
          title={PANEL_TITLES[activeReaderPanel] ?? ""}
        >
          {panelContent}
        </ReaderSidePanel>
      )}

      {showStrip && <ReaderTabStrip tabs={tabs} active={activeReaderPanel} onToggle={togglePanel} label="Article panels" />}
    </div>
    </EntityOpenProvider>
  );
}
