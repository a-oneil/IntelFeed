import { IconCheck, IconPlus, IconSearch, IconUsers, IconX } from "@tabler/icons-react";
import { useState, useMemo, useRef, useEffect } from "react";
import {
  useTags,
  useEntryTags,
  useThreadTags,
  useCreateTag,
  useAddTagsToEntry,
  useRemoveTagFromEntry,
  useAddTagsToThread,
  useRemoveTagFromThread,
} from "@/hooks/useTags";
import type { Tag } from "@/api/types";
import { Hint } from "@/components/primitives";
import styles from "./TagInput.module.css";

/** What gets tagged: an article, or a story (story thread) as a whole. */
type TagInputProps = ({ entryId: string; threadId?: never } | { threadId: string; entryId?: never }) & {
  onClose?: () => void;
  /** Leave out the "Tags" header row, for hosts (the reader's side panel) that already title the panel. */
  hideHeader?: boolean;
};

/** Colours offered for a new tag; the last swatch opens the system colour picker for anything else. */
const SWATCHES = ["#6B7280", "#EF4444", "#F97316", "#EAB308", "#22C55E", "#14B8A6", "#3B82F6", "#8B5CF6", "#EC4899"];

/**
 * The tag picker: one list of every tag, the ones on this article (or story) checked and listed first. Type to filter; when nothing matches exactly, the first row creates the tag. Arrow keys move through the rows, Enter toggles the highlighted one.
 */
export function TagInput({ entryId, threadId, onClose, hideHeader }: TagInputProps) {
  const [query, setQuery] = useState("");
  const [newTagColor, setNewTagColor] = useState(SWATCHES[0]);
  const [highlight, setHighlight] = useState(-1);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const { data: allTags } = useTags();
  const { data: currentEntryTags } = useEntryTags(entryId ?? null);
  const { data: currentThreadTags } = useThreadTags(threadId ?? null);
  const createTag = useCreateTag();
  const addEntryTags = useAddTagsToEntry();
  const removeEntryTag = useRemoveTagFromEntry();
  const addThreadTags = useAddTagsToThread();
  const removeThreadTag = useRemoveTagFromThread();
  const currentTags = threadId ? currentThreadTags : currentEntryTags;
  const target = threadId ? "story" : "article";
  const addTagIds = (tagIds: string[]) => {
    if (threadId) addThreadTags.mutate({ threadId, tagIds });
    else if (entryId) addEntryTags.mutate({ entryId, tagIds });
  };
  const removeTagId = (tagId: string) => {
    if (threadId) removeThreadTag.mutate({ threadId, tagId });
    else if (entryId) removeEntryTag.mutate({ entryId, tagId });
  };

  const activeTagIds = useMemo(() => new Set((currentTags || []).map((t) => t.id)), [currentTags]);
  const trimmedQuery = query.trim().toLowerCase();

  // Applied tags first, then the most used; while filtering, names that start with the query come before names that only contain it.
  const visibleTags = useMemo(() => {
    const tags = (allTags || []).filter((t) => !trimmedQuery || t.name.toLowerCase().includes(trimmedQuery));
    const rank = (t: Tag) => (trimmedQuery && !t.name.toLowerCase().startsWith(trimmedQuery) ? 1 : 0);
    return [...tags].sort(
      (a, b) =>
        Number(activeTagIds.has(b.id)) - Number(activeTagIds.has(a.id)) ||
        rank(a) - rank(b) ||
        b.entry_count - a.entry_count ||
        a.name.localeCompare(b.name),
    );
  }, [allTags, trimmedQuery, activeTagIds]);

  const exactMatch = useMemo(
    () => (allTags || []).some((t) => t.name.toLowerCase() === trimmedQuery),
    [allTags, trimmedQuery],
  );
  const canCreate = !!trimmedQuery && !exactMatch;
  // Row 0 is the create row when it shows; tag rows follow.
  const rowCount = visibleTags.length + (canCreate ? 1 : 0);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  // Typing puts the highlight on the best match, so Enter does the obvious thing.
  useEffect(() => {
    setHighlight(trimmedQuery ? 0 : -1);
  }, [trimmedQuery]);

  useEffect(() => {
    if (highlight < 0) return;
    listRef.current?.querySelector<HTMLElement>(`[data-row="${highlight}"]`)?.scrollIntoView?.({ block: "nearest" });
  }, [highlight]);

  const handleCreateAndAdd = async () => {
    if (!canCreate) return;
    const tag = await createTag.mutateAsync({ name: query.trim(), color: newTagColor });
    addTagIds([tag.id]);
    setQuery("");
  };

  const handleToggleTag = (tag: Tag) => {
    if (activeTagIds.has(tag.id)) removeTagId(tag.id);
    else addTagIds([tag.id]);
  };

  const activateRow = (row: number) => {
    if (canCreate && row === 0) {
      void handleCreateAndAdd();
      return;
    }
    const tag = visibleTags[row - (canCreate ? 1 : 0)];
    if (tag) {
      handleToggleTag(tag);
      setQuery("");
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown" && rowCount > 0) {
      e.preventDefault();
      setHighlight((h) => (h + 1) % rowCount);
    } else if (e.key === "ArrowUp" && rowCount > 0) {
      e.preventDefault();
      setHighlight((h) => (h <= 0 ? rowCount - 1 : h - 1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (highlight >= 0) activateRow(highlight);
    } else if (e.key === "Escape") {
      if (query) {
        e.stopPropagation();
        setQuery("");
      } else {
        onClose?.();
      }
    }
  };

  const appliedCount = activeTagIds.size;

  return (
    <div className={styles.tagInput}>
      {!hideHeader && (
        <div className={styles.header}>
          <span className={styles.label}>Tags</span>
          {onClose && (
            <Hint title="Close">
              <button aria-label="Close" className={styles.closeBtn} onClick={onClose}>
                <IconX size={16} stroke={1.75} aria-hidden />
              </button>
            </Hint>
          )}
        </div>
      )}

      <div className={styles.searchBox}>
        <IconSearch size={14} stroke={1.75} className={styles.searchIcon} aria-hidden />
        <input
          ref={inputRef}
          type="text"
          className={styles.searchInput}
          placeholder="Find or create a tag"
          aria-label="Find or create a tag"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={handleKeyDown}
        />
      </div>

      <div className={styles.summary}>
        {appliedCount === 0
          ? `No tags on this ${target} yet`
          : `${appliedCount} ${appliedCount === 1 ? "tag" : "tags"} on this ${target}`}
      </div>

      <div className={styles.tagList} ref={listRef} role="group" aria-label="Tags">
        {canCreate && (
          <div className={`${styles.createRow} ${highlight === 0 ? styles.highlighted : ""}`} data-row={0}>
            <button type="button" className={styles.createBtn} onClick={handleCreateAndAdd} onMouseEnter={() => setHighlight(0)}>
              <IconPlus size={14} stroke={2} aria-hidden />
              <span className={styles.createLabel}>
                Create <strong>{query.trim()}</strong>
              </span>
            </button>
            <div className={styles.swatches} role="radiogroup" aria-label="Colour for the new tag">
              {SWATCHES.map((c) => (
                <button
                  key={c}
                  type="button"
                  role="radio"
                  aria-checked={newTagColor === c}
                  aria-label={`Colour ${c}`}
                  className={`${styles.swatch} ${newTagColor === c ? styles.swatchOn : ""}`}
                  style={{ background: c }}
                  onClick={() => setNewTagColor(c)}
                />
              ))}
              <Hint title="Other colour">
                <label className={`${styles.swatch} ${styles.swatchCustom} ${!SWATCHES.includes(newTagColor) ? styles.swatchOn : ""}`}>
                  <input
                    type="color"
                    className={styles.colorPicker}
                    value={newTagColor}
                    onChange={(e) => setNewTagColor(e.target.value)}
                    aria-label="Other colour"
                  />
                  <span style={{ background: SWATCHES.includes(newTagColor) ? undefined : newTagColor }} className={styles.swatchCustomFill} />
                </label>
              </Hint>
            </div>
          </div>
        )}

        {visibleTags.length === 0 && !trimmedQuery && (
          <p className={styles.empty}>No tags yet. Type a name above to create the first one.</p>
        )}

        {visibleTags.map((tag, i) => {
          const row = i + (canCreate ? 1 : 0);
          const active = activeTagIds.has(tag.id);
          return (
            <button
              key={tag.id}
              type="button"
              data-row={row}
              className={`${styles.tag} ${active ? styles.active : ""} ${highlight === row ? styles.highlighted : ""}`}
              onClick={() => handleToggleTag(tag)}
              onMouseEnter={() => setHighlight(row)}
              aria-pressed={active}
            >
              <span className={styles.check} aria-hidden>
                {active && <IconCheck size={12} stroke={2.5} />}
              </span>
              <span className={styles.dot} style={{ background: tag.color }} aria-hidden />
              <span className={styles.name}>{tag.name}</span>
              {tag.is_global && (
                <Hint title="Shared tag" body="Everyone sees where this tag is applied.">
                  <span className={styles.shared} aria-label="Shared tag" role="img">
                    <IconUsers size={13} stroke={1.75} aria-hidden />
                  </span>
                </Hint>
              )}
              <span className={styles.count}>{tag.entry_count.toLocaleString()}</span>
            </button>
          );
        })}
      </div>

      <p className={styles.keys}>
        Arrow keys to move, <kbd>Enter</kbd> to apply or remove
      </p>
    </div>
  );
}
