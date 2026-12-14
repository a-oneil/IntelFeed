import { IconDownload, IconPencil, IconPin, IconTrash } from "@tabler/icons-react";
/**
 * NoteCard: the one note card used in the sidebar, entry panel and entity profiles. The read state renders the note's saved content as formatted text (via <NoteBody>) with an optional title, author/time and hover actions. Clicking Edit switches the card to the shared markdown editor.
 *
 * Works with any note type: callers pass the display fields plus an `onSave` that saves to whichever table the note lives in (Note, EntityNote, or a telemetry source note).
 */
import { useEffect, useRef, useState } from "react";
import { InlineNoteEditor, type InlineNoteSubmit } from "./InlineNoteEditor";
import { NoteBody } from "./NoteBody";
import { isRichHtml, toMarkdownSource } from "@/utils/noteContent";
import { exportMarkdownNote } from "@/hooks/useExport";
import styles from "./NoteCard.module.css";

import { Hint } from "@/components/primitives";
interface NoteCardProps {
  title?: string | null;
  /** Raw stored content shown in the read view. */
  content: string;
  /** How to render `content`; defaults to auto-detecting HTML vs markdown. */
  bodyFormat?: "auto" | "html" | "markdown";
  /** Markdown source loaded into the editor (defaults to `content`). */
  editorMarkdown?: string;
  /** Entity whose profile is shown — never links a note to its own entity. */
  excludeEntityId?: string;
  author?: string | null;
  /** Pre-formatted timestamp string (e.g. "2h ago"). */
  time?: string;
  isPinned?: boolean;
  showTitle?: boolean;
  showPin?: boolean;
  editable?: boolean;
  /** Extra meta shown inline — e.g. a "linked entry" button. */
  linkedLabel?: string;
  onOpenLinked?: () => void;
  onSave: (data: InlineNoteSubmit) => Promise<unknown> | void;
  onDelete?: () => void;
  onExport?: () => void;
  submitLabel?: string;
  /** Render straight into the editor (create flow). */
  startInEdit?: boolean;
  onExitCreate?: () => void;
  /** Sit flush in a side panel: no card border or fill, icon-only actions, and an editor without split view. */
  flush?: boolean;
}

export function NoteCard({
  title,
  content,
  bodyFormat = "auto",
  editorMarkdown,
  excludeEntityId,
  author,
  time,
  isPinned = false,
  showTitle = true,
  showPin = false,
  editable = true,
  linkedLabel,
  onOpenLinked,
  onSave,
  onDelete,
  onExport,
  submitLabel = "Save",
  startInEdit = false,
  onExitCreate,
  flush = false,
}: NoteCardProps) {
  const [editing, setEditing] = useState(startInEdit);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Collapse long notes to a fixed height with a "Show more" toggle.
  const bodyRef = useRef<HTMLDivElement>(null);
  const [expanded, setExpanded] = useState(false);
  const [clampable, setClampable] = useState(false);
  useEffect(() => {
    const el = bodyRef.current;
    if (editing || !el) return;
    const measure = () => setClampable(el.scrollHeight > 260);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [content, editing]);

  const handleSubmit = async (data: InlineNoteSubmit) => {
    setSaving(true);
    setError(null);
    try {
      await onSave(data);
      if (startInEdit) onExitCreate?.();
      else setEditing(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to save note");
    } finally {
      setSaving(false);
    }
  };

  const handleCancel = () => {
    if (startInEdit) onExitCreate?.();
    else setEditing(false);
  };

  // Clean markdown source, reused by both the editor and export.
  const rawSource = editorMarkdown ?? content;
  const markdownSource = isRichHtml(rawSource) ? rawSource : toMarkdownSource(rawSource);
  const handleExport = onExport ?? (() => exportMarkdownNote(title || "Note", markdownSource));

  if (editing) {
    return (
      <InlineNoteEditor
        initialTitle={title || ""}
        initialMarkdown={markdownSource}
        initialPinned={isPinned}
        showTitle={showTitle}
        showPin={showPin}
        submitLabel={submitLabel}
        saving={saving}
        error={error}
        onSubmit={handleSubmit}
        onCancel={handleCancel}
        flush={flush}
      />
    );
  }

  return (
    <div className={`${styles.card} ${flush ? styles.flush : ""}`}>
      <div className={styles.top}>
        {isPinned && (
          <Hint title="Pinned">
            <span className={styles.pinIcon} aria-label="Pinned" role="img">
              <IconPin size={12} stroke={2} aria-hidden />
            </span>
          </Hint>
        )}
        {showTitle && title && <span className={styles.title}>{title}</span>}
        <div className={styles.meta}>
          {author && <span className={styles.author}>{author}</span>}
          {author && time && <span className={styles.metaSep}>·</span>}
          {time && <span className={styles.time}>{time}</span>}
        </div>
        {flush ? (
          <div className={styles.actions}>
            {editable && (
              <Hint title="Edit note">
                <button className={styles.flushBtn} onClick={() => setEditing(true)} aria-label="Edit note">
                  <IconPencil size={14} stroke={1.75} aria-hidden />
                </button>
              </Hint>
            )}
            <Hint title="Export as Markdown">
              <button className={styles.flushBtn} onClick={handleExport} aria-label="Export as Markdown">
                <IconDownload size={14} stroke={1.75} aria-hidden />
              </button>
            </Hint>
            {onDelete && (
              <Hint title="Delete note">
                <button className={`${styles.flushBtn} ${styles.danger}`} onClick={onDelete} aria-label="Delete note">
                  <IconTrash size={14} stroke={1.75} aria-hidden />
                </button>
              </Hint>
            )}
          </div>
        ) : (
        <div className={styles.actions}>
          {editable && (
            <button className={styles.iconBtn} onClick={() => setEditing(true)}>
              <IconPencil size={14} stroke={1.75} aria-hidden /> Edit
            </button>
          )}
          <button className={styles.iconBtn} onClick={handleExport} title="Export as markdown">
            Export
          </button>
          {onDelete && (
            <button className={`${styles.iconBtn} ${styles.danger}`} onClick={onDelete} title="Delete note">
              Delete
            </button>
          )}
        </div>
        )}
      </div>

      {linkedLabel && (
        <div className={styles.meta} style={{ marginBottom: 8 }}>
          {onOpenLinked ? (
            <button className={styles.linked} onClick={onOpenLinked}>
              {linkedLabel}
            </button>
          ) : (
            <span className={styles.linked}>{linkedLabel}</span>
          )}
        </div>
      )}

      <div className={`${styles.bodyClamp} ${clampable && !expanded ? styles.clamped : ""}`}>
        <div ref={bodyRef}>
          <NoteBody content={content} format={bodyFormat} excludeEntityId={excludeEntityId} />
        </div>
      </div>
      {clampable && (
        <button className={styles.expandBtn} onClick={() => setExpanded((v) => !v)}>
          {expanded ? "Show less" : "Show more"}
        </button>
      )}
    </div>
  );
}
