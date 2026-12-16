import {
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
} from "react";
import { createPortal } from "react-dom";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import type { StoryThread } from "@/api/types";
import { useBulkAction } from "@/hooks/useEntries";
import { useTags, useBulkTag, useBulkUntag } from "@/hooks/useTags";
import { useBulkExtract } from "@/hooks/useIntelligence";
import { useUIStore } from "@/stores/uiStore";
import { BulkSummaryModal } from "./BulkSummaryModal";
import api from "@/api/client";
import { Hint } from "@/components/primitives";
import styles from "./BulkActionsToolbar.module.css";

const NO_THREADS: StoryThread[] = [];

interface BulkActionsToolbarProps {
  selectedIds: Set<string>;
  /** Selected story threads, so story-level actions (star, bookmark, tag, hide) act on the story itself instead of each member article. */
  selectedThreads?: StoryThread[];
  totalCount: number;
  onSelectAll: () => void;
  onClearSelection: () => void;
}

export const BulkActionsToolbar = memo(function BulkActionsToolbar({
  selectedIds,
  selectedThreads = NO_THREADS,
  totalCount,
  onSelectAll,
  onClearSelection,
}: BulkActionsToolbarProps) {
  const queryClient = useQueryClient();
  const bulkAction = useBulkAction();
  const bulkTag = useBulkTag();
  const bulkUntag = useBulkUntag();
  const bulkExtract = useBulkExtract();
  const { data: tags } = useTags();

  const [showTagDropdown, setShowTagDropdown] = useState(false);
  const [tagMode, setTagMode] = useState<"add" | "remove">("add");
  const [tagSearch, setTagSearch] = useState("");
  const [showExtractMenu, setShowExtractMenu] = useState(false);
  const [showSummary, setShowSummary] = useState(false);
  const tagRef = useRef<HTMLDivElement>(null);
  const extractRef = useRef<HTMLDivElement>(null);
  const tagPanelRef = useRef<HTMLDivElement>(null);
  const extractPanelRef = useRef<HTMLDivElement>(null);
  const tagSearchRef = useRef<HTMLInputElement>(null);
  const [tagPanelStyle, setTagPanelStyle] = useState<CSSProperties>({});
  const [extractPanelStyle, setExtractPanelStyle] = useState<CSSProperties>({});

  const count = selectedIds.size;
  const ids = useMemo(() => Array.from(selectedIds), [selectedIds]);
  const standaloneIds = useMemo(() => {
    if (selectedThreads.length === 0) return ids;
    const memberIds = new Set(selectedThreads.flatMap((t) => t.entry_ids));
    return ids.filter((id) => !memberIds.has(id));
  }, [ids, selectedThreads]);
  // A story counts as one selected row, matching the list's own counts.
  const selectedRowCount =
    selectedThreads.length > 0 ? standaloneIds.length + selectedThreads.length : count;
  const selectionLabel = useMemo(() => {
    if (selectedThreads.length === 0) return `${count} entries`;
    const storyPart = `${selectedThreads.length} ${selectedThreads.length === 1 ? "story" : "stories"}`;
    if (standaloneIds.length === 0) return storyPart;
    const articlePart = `${standaloneIds.length} ${standaloneIds.length === 1 ? "article" : "articles"}`;
    return `${articlePart} and ${storyPart}`;
  }, [count, selectedThreads.length, standaloneIds.length]);
  const contextLabel =
    selectedThreads.length === 1 && standaloneIds.length === 0
      ? selectedThreads[0].title
      : selectedThreads.length > 0
        ? `${selectedRowCount} selected items`
        : `${ids.length} selected articles`;
  const allSelected = totalCount > 0 && count >= totalCount;
  const someSelected = count > 0 && !allSelected;

  // Close dropdowns on outside click (panels are portaled, so check them too)
  useEffect(() => {
    const handler = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        !tagRef.current?.contains(target) &&
        !tagPanelRef.current?.contains(target)
      ) {
        setShowTagDropdown(false);
      }
      if (
        !extractRef.current?.contains(target) &&
        !extractPanelRef.current?.contains(target)
      ) {
        setShowExtractMenu(false);
      }
    };
    document.addEventListener("mousedown", handler);
    return () => document.removeEventListener("mousedown", handler);
  }, []);

  // The toolbar scrolls horizontally, so dropdown panels render in a portal with fixed positioning anchored to their trigger button.
  useLayoutEffect(() => {
    if (!showTagDropdown && !showExtractMenu) return;
    const update = () => {
      const pin = (
        anchor: HTMLDivElement | null,
        set: (s: CSSProperties) => void
      ) => {
        if (!anchor) return;
        const rect = anchor.getBoundingClientRect();
        set({
          position: "fixed",
          top: rect.bottom + 4,
          right: Math.max(8, window.innerWidth - rect.right),
        });
      };
      if (showTagDropdown) pin(tagRef.current, setTagPanelStyle);
      if (showExtractMenu) pin(extractRef.current, setExtractPanelStyle);
    };
    update();
    window.addEventListener("resize", update);
    window.addEventListener("scroll", update, true);
    return () => {
      window.removeEventListener("resize", update);
      window.removeEventListener("scroll", update, true);
    };
  }, [showTagDropdown, showExtractMenu]);

  // Focus search when tag dropdown opens
  useEffect(() => {
    if (showTagDropdown) {
      setTimeout(() => tagSearchRef.current?.focus(), 50);
    } else {
      setTagSearch("");
    }
  }, [showTagDropdown]);

  const handleAction = useCallback(
    (action: string, label: string) => {
      if ((action === "star" || action === "bookmark") && selectedThreads.length > 0) {
        const flag = action === "star" ? "is_starred" : "is_bookmarked";
        const threadsToSet = selectedThreads.filter((t) => !t[flag]);
        const requests: Promise<unknown>[] = [];
        if (standaloneIds.length > 0) {
          requests.push(api.post("/entries/bulk-action", { entry_ids: standaloneIds, action }));
        }
        for (const t of threadsToSet) {
          requests.push(api.put(`/threads/${t.id}/${action}`));
        }
        Promise.all(requests)
          .then(() => {
            queryClient.invalidateQueries({ queryKey: ["entries"] });
            queryClient.invalidateQueries({ queryKey: ["entries-count"] });
            queryClient.invalidateQueries({ queryKey: ["threads"] });
            queryClient.invalidateQueries({ queryKey: ["thread"] });
            toast.success(`${label}: ${selectionLabel}`);
            onClearSelection();
          })
          .catch(() => toast.error(`Failed to ${label.toLowerCase()}`));
        return;
      }

      bulkAction.mutate(
        { entry_ids: ids, action },
        {
          onSuccess: () => {
            if (action === "hide" && selectedThreads.length > 0) {
              const dismissThread = useUIStore.getState().dismissThread;
              for (const t of selectedThreads) dismissThread(t.id);
            }
            toast.success(`${label}: ${selectionLabel}`);
            onClearSelection();
          },
          onError: () => toast.error(`Failed to ${label.toLowerCase()}`),
        }
      );
    },
    [
      ids,
      standaloneIds,
      selectedThreads,
      selectionLabel,
      queryClient,
      bulkAction,
      onClearSelection,
    ]
  );

  const handleTag = useCallback(
    (tagId: string, tagName: string) => {
      if (selectedThreads.length > 0) {
        const requests: Promise<unknown>[] = [];
        if (tagMode === "add") {
          if (standaloneIds.length > 0) {
            requests.push(
              api.post("/tags/entries/bulk-tag", { entry_ids: standaloneIds, tag_ids: [tagId] }),
            );
          }
          for (const t of selectedThreads) {
            requests.push(api.post(`/tags/threads/${t.id}`, { tag_ids: [tagId] }));
          }
        } else {
          if (standaloneIds.length > 0) {
            requests.push(
              api.post("/tags/entries/bulk-untag", { entry_ids: standaloneIds, tag_ids: [tagId] }),
            );
          }
          for (const t of selectedThreads) {
            requests.push(
              api.delete(`/tags/threads/${t.id}/${tagId}`).catch((err: { response?: { status?: number } }) => {
                if (err?.response?.status !== 404) throw err;
              }),
            );
          }
        }
        Promise.all(requests)
          .then(() => {
            queryClient.invalidateQueries({ queryKey: ["tags"] });
            queryClient.invalidateQueries({ queryKey: ["entries"] });
            queryClient.invalidateQueries({ queryKey: ["entry-tags"] });
            queryClient.invalidateQueries({ queryKey: ["thread-tags"] });
            queryClient.invalidateQueries({ queryKey: ["threads"] });
            queryClient.invalidateQueries({ queryKey: ["thread"] });
            toast.success(
              tagMode === "add"
                ? `Tagged ${selectionLabel} with "${tagName}"`
                : `Removed "${tagName}" from ${selectionLabel}`,
            );
            setShowTagDropdown(false);
          })
          .catch(() =>
            toast.error(tagMode === "add" ? "Failed to tag entries" : "Failed to remove tag"),
          );
        return;
      }

      const mutation = tagMode === "add" ? bulkTag : bulkUntag;
      mutation.mutate(
        { entryIds: ids, tagIds: [tagId] },
        {
          onSuccess: () => {
            toast.success(
              tagMode === "add"
                ? `Tagged ${count} entries with "${tagName}"`
                : `Removed "${tagName}" from ${count} entries`,
            );
            setShowTagDropdown(false);
          },
          onError: () =>
            toast.error(tagMode === "add" ? "Failed to tag entries" : "Failed to remove tag"),
        }
      );
    },
    [ids, standaloneIds, selectedThreads, selectionLabel, count, queryClient, bulkTag, bulkUntag, tagMode]
  );

  const handleExtract = useCallback(
    (extractTypes: string[], label: string) => {
      bulkExtract.mutate(
        { entry_ids: ids, extract_types: extractTypes, use_ai: false },
        {
          onSuccess: (data) => {
            toast.success(`${label} queued for ${data.entry_count} entries`);
            setShowExtractMenu(false);
          },
          onError: () => toast.error("Failed to start extraction"),
        }
      );
    },
    [ids, bulkExtract]
  );

  const handleExport = useCallback(async () => {
    try {
      const response = await api.post(
        "/export/bulk",
        { entry_ids: ids },
        { responseType: "blob" }
      );
      const blob = new Blob([response.data], { type: "application/zip" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "intelfeed-export.zip";
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`Exported ${count} entries`);
    } catch {
      toast.error("Failed to export entries");
    }
  }, [ids, count]);

  const handleExportBundle = useCallback(async () => {
    try {
      const response = await api.post(
        "/export/research-bundle",
        { entry_ids: ids, name: `IntelFeed Research Bundle (${count} entries)` },
        { responseType: "blob" }
      );
      const blob = new Blob([response.data], { type: "application/zip" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "intelfeed-research-bundle.zip";
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`Exported research bundle: ${count} entries`);
    } catch {
      toast.error("Failed to export research bundle");
    }
  }, [ids, count]);

  const handleReport = useCallback(() => {
    useUIStore.getState().openSendToReport({
      entryIds: ids,
      label: contextLabel,
      wizardState: { sourceType: "entries", entryIds: ids },
    });
  }, [ids, contextLabel]);

  const filteredTags = (tags ?? []).filter((t) =>
    t.name.toLowerCase().includes(tagSearch.toLowerCase())
  );

  return (
    <div className={styles.toolbar}>
      <div className={styles.left}>
        <input
          type="checkbox"
          className={styles.selectAllCheckbox}
          aria-label="Select all"
          checked={allSelected}
          ref={(el) => {
            if (el) el.indeterminate = someSelected;
          }}
          onChange={onSelectAll}
        />
        <span className={styles.selectedCount}>{selectedRowCount} selected</span>
      </div>

      <div className={styles.right}>
        {/* State actions */}
        <button
          className={styles.btn}
          onClick={() => handleAction("read", "Marked read")}
          title="Mark selected as read"
        >
          Mark Read
        </button>
        <button
          className={styles.btn}
          onClick={() => handleAction("unread", "Marked unread")}
          title="Mark selected as unread"
        >
          Mark Unread
        </button>
        <button
          className={styles.btn}
          onClick={() => handleAction("star", "Starred")}
          title="Star selected"
        >
          Star
        </button>
        <button
          className={styles.btn}
          onClick={() => handleAction("bookmark", "Bookmarked")}
          title="Bookmark selected"
        >
          Bookmark
        </button>

        <span className={styles.divider} />

        {/* Tag */}
        <div className={styles.tagDropdownWrapper} ref={tagRef}>
          <button
            className={styles.btn}
            onClick={() => setShowTagDropdown((v) => !v)}
            title="Tag selected entries"
          >
            Tag
          </button>
          {showTagDropdown && createPortal(
            <div
              ref={tagPanelRef}
              className={styles.tagDropdown}
              style={tagPanelStyle}
            >
              <div className={styles.tagModeToggle}>
                <button
                  className={tagMode === "add" ? styles.tagModeActive : styles.tagModeBtn}
                  onClick={() => setTagMode("add")}
                >
                  Add
                </button>
                <button
                  className={tagMode === "remove" ? styles.tagModeActive : styles.tagModeBtn}
                  onClick={() => setTagMode("remove")}
                >
                  Remove
                </button>
              </div>
              <input
                ref={tagSearchRef}
                className={styles.tagSearchInput}
                placeholder={tagMode === "add" ? "Add tag…" : "Remove tag…"}
                value={tagSearch}
                onChange={(e) => setTagSearch(e.target.value)}
              />
              <div className={styles.tagList}>
                {filteredTags.length === 0 ? (
                  <div className={styles.tagEmpty}>
                    {tags?.length === 0
                      ? "No tags created yet"
                      : "No matching tags"}
                  </div>
                ) : (
                  filteredTags.map((tag) => (
                    <button
                      key={tag.id}
                      className={styles.tagItem}
                      onClick={() => handleTag(tag.id, tag.name)}
                    >
                      <span
                        className={styles.tagDot}
                        style={{ background: tag.color || "var(--text-muted)" }}
                      />
                      {tag.name}
                    </button>
                  ))
                )}
              </div>
            </div>,
            document.body,
          )}
        </div>

        {/* Extract Intelligence */}
        <div className={styles.tagDropdownWrapper} ref={extractRef}>
          <button
            className={styles.btn}
            onClick={() => setShowExtractMenu((v) => !v)}
            title="Extract intelligence from selected entries"
          >
            Extract Intel
          </button>
          {showExtractMenu && createPortal(
            <div
              ref={extractPanelRef}
              className={styles.extractDropdown}
              style={extractPanelStyle}
            >
              <button
                className={styles.extractItem}
                onClick={() =>
                  handleExtract(
                    ["ttps", "cves", "actors", "malware"],
                    "Full extraction"
                  )
                }
              >
                Full Extraction
              </button>
              <button
                className={styles.extractItem}
                onClick={() => handleExtract(["ttps"], "TTP extraction")}
              >
                TTPs Only
              </button>
              <button
                className={styles.extractItem}
                onClick={() => handleExtract(["cves"], "CVE extraction")}
              >
                CVEs Only
              </button>
              <button
                className={styles.extractItem}
                onClick={() =>
                  handleExtract(["actors", "malware"], "Actor/Malware extraction")
                }
              >
                Actors & Malware
              </button>
            </div>,
            document.body,
          )}
        </div>

        <span className={styles.divider} />

        {/* Export, Summarize & Report */}
        <Hint title="Export" body="A ZIP with one Markdown file per selected article.">
          <button className={styles.btn} onClick={handleExport}>
            Export
          </button>
        </Hint>
        <Hint
          title="Export Bundle"
          body="A ZIP for research: the articles as Markdown, an appendix of their entities, an indicator CSV and an ATT&CK Navigator layer."
          width={280}
        >
          <button className={styles.btn} onClick={handleExportBundle}>
            Export Bundle
          </button>
        </Hint>
        <button
          className={styles.btn}
          onClick={() => setShowSummary(true)}
          title="Summarize selected entries with AI"
        >
          Summarize
        </button>
        <button
          className={styles.btn}
          onClick={() =>
            // Pin the selection in the global copilot (the server adds the article contents, capped) and let the analyst ask.
            useUIStore.getState().openCopilotWith({
              context: { entry_ids: ids, label: contextLabel },
              lockContext: true,
            })
          }
          title="Ask the copilot about selected entries"
        >
          Ask Copilot
        </button>
        <button
          className={styles.btn}
          onClick={handleReport}
          title="Add selected entries to a report draft or start a new report"
        >
          Report
        </button>

        <span className={styles.divider} />

        {/* Danger + Cancel */}
        <button
          className={`${styles.btn} ${styles.btnDanger}`}
          onClick={() => handleAction("hide", "Hidden")}
          title="Hide selected entries"
        >
          Hide
        </button>
        <button
          className={styles.cancelBtn}
          onClick={onClearSelection}
          title="Clear selection (Esc)"
        >
          Cancel
        </button>
      </div>

      {showSummary && (
        <BulkSummaryModal
          entryIds={ids}
          onClose={() => setShowSummary(false)}
        />
      )}

    </div>
  );
});
