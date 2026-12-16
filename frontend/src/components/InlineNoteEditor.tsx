/**
 * InlineNoteEditor: the single note editor used everywhere (sidebar, entry panel, entity profiles). Edits markdown source with a live rendered preview, matching how notes are stored and read. Backend-agnostic: the parent supplies the initial values and an onSubmit callback, so the same editor drives both `Note` (entry/sidebar) and `EntityNote` (profile) content.
 *
 * Rendered inline inside a NoteCard. The preview reuses <NoteBody> so it matches the saved read view exactly (entity scanning is disabled while typing).
 */
import { IconBold, IconCode, IconHeading, IconItalic, IconLink, IconList, IconQuote, IconSourceCode } from "@tabler/icons-react";
import { useRef, useState } from "react";
import { NoteBody } from "./NoteBody";
import styles from "./InlineNoteEditor.module.css";
import { promptDialog } from "@/utils/dialog";

import { Hint } from "@/components/primitives";
export interface InlineNoteSubmit {
  title: string;
  markdown: string;
  isPinned: boolean;
}

interface InlineNoteEditorProps {
  initialTitle?: string;
  initialMarkdown?: string;
  initialPinned?: boolean;
  showTitle?: boolean;
  showPin?: boolean;
  submitLabel?: string;
  saving?: boolean;
  error?: string | null;
  autoFocus?: boolean;
  onSubmit: (data: InlineNoteSubmit) => void;
  onCancel: () => void;
  /** Sit flush in a side panel: no box of its own, and Write / Preview only, since a narrow panel has no room to split. */
  flush?: boolean;
  /** Fill the space it is given (the full-screen note view): no height cap on the panes, and the text set in the reader's typography (font, size, line height, column width) from the --note-* variables the parent sets. */
  fill?: boolean;
  /** Extra field at the start of the top bar, where the title goes (a telemetry note's link). */
  topbarField?: React.ReactNode;
}

type ViewMode = "write" | "split" | "preview";

export function InlineNoteEditor({
  initialTitle = "",
  initialMarkdown = "",
  initialPinned = false,
  showTitle = true,
  showPin = false,
  submitLabel = "Save",
  saving = false,
  error = null,
  autoFocus = true,
  onSubmit,
  onCancel,
  flush = false,
  fill = false,
  topbarField,
}: InlineNoteEditorProps) {
  const [title, setTitle] = useState(initialTitle);
  const [markdown, setMarkdown] = useState(initialMarkdown);
  const [isPinned, setIsPinned] = useState(initialPinned);
  const [viewMode, setViewMode] = useState<ViewMode>(flush ? "write" : "split");
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  const submit = () => {
    if (saving) return;
    onSubmit({ title: title.trim(), markdown, isPinned });
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      submit();
    }
    if (e.key === "Escape") {
      e.preventDefault();
      onCancel();
    }
  };

  /** Wrap the current selection with `before`/`after` markers. */
  const wrap = (before: string, after: string = before) => {
    const ta = textareaRef.current;
    if (!ta) return;
    const start = ta.selectionStart;
    const end = ta.selectionEnd;
    const selected = markdown.slice(start, end) || "text";
    const next = markdown.slice(0, start) + before + selected + after + markdown.slice(end);
    setMarkdown(next);
    requestAnimationFrame(() => {
      ta.focus();
      ta.selectionStart = start + before.length;
      ta.selectionEnd = start + before.length + selected.length;
    });
  };

  /** Prefix the start of each selected line (e.g. `## `, `- `). */
  const prefixLines = (prefix: string) => {
    const ta = textareaRef.current;
    if (!ta) return;
    const start = ta.selectionStart;
    const end = ta.selectionEnd;
    const lineStart = markdown.lastIndexOf("\n", start - 1) + 1;
    const block = markdown.slice(lineStart, end);
    const prefixed = block
      .split("\n")
      .map((l) => (l.startsWith(prefix) ? l : prefix + l))
      .join("\n");
    const next = markdown.slice(0, lineStart) + prefixed + markdown.slice(end);
    setMarkdown(next);
    requestAnimationFrame(() => {
      ta.focus();
      ta.selectionStart = lineStart;
      ta.selectionEnd = lineStart + prefixed.length;
    });
  };

  const addLink = async () => {
    const url = await promptDialog({
      title: "Add link",
      message: "Enter URL:",
      placeholder: "https://example.com",
      confirmLabel: "Add link",
    });
    if (url) wrap("[", `](${url})`);
  };

  return (
    <div className={`${styles.editor} ${flush ? styles.flush : ""} ${fill ? styles.fill : ""}`} onKeyDown={handleKeyDown}>
      <div className={styles.topbar}>
        {topbarField}
        {showTitle && (
          <input
            type="text"
            className={styles.titleInput}
            placeholder="Title (optional)"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            autoFocus={autoFocus}
          />
        )}
        {showPin && (
          <label className={styles.pinLabel}>
            <input type="checkbox" checked={isPinned} onChange={(e) => setIsPinned(e.target.checked)} />
            Pin
          </label>
        )}
        <div className={styles.viewModeGroup}>
          {(flush ? (["write", "preview"] as const) : (["write", "split", "preview"] as const)).map((mode) => (
            <button
              key={mode}
              type="button"
              className={`${styles.viewModeBtn} ${viewMode === mode ? styles.active : ""}`}
              onClick={() => setViewMode(mode)}
            >
              {mode === "write" ? "Write" : mode === "split" ? "Split" : "Preview"}
            </button>
          ))}
        </div>
      </div>

      {viewMode !== "preview" && (
        <div className={styles.mdToolbar}>
          <Hint title="Bold">
            <button className={styles.mdBtn} onClick={() => wrap("**")} aria-label="Bold">
              <IconBold size={14} stroke={2} aria-hidden />
            </button>
          </Hint>
          <Hint title="Italic">
            <button className={styles.mdBtn} onClick={() => wrap("*")} aria-label="Italic">
              <IconItalic size={14} stroke={2} aria-hidden />
            </button>
          </Hint>
          <span className={styles.mdSep} />
          <Hint title="Heading">
            <button className={styles.mdBtn} onClick={() => prefixLines("## ")} aria-label="Heading">
              <IconHeading size={14} stroke={2} aria-hidden />
            </button>
          </Hint>
          <Hint title="Bullet list">
            <button className={styles.mdBtn} onClick={() => prefixLines("- ")} aria-label="Bullet list">
              <IconList size={14} stroke={2} aria-hidden />
            </button>
          </Hint>
          <Hint title="Quote">
            <button className={styles.mdBtn} onClick={() => prefixLines("> ")} aria-label="Quote">
              <IconQuote size={14} stroke={2} aria-hidden />
            </button>
          </Hint>
          <span className={styles.mdSep} />
          <Hint title="Inline code">
            <button className={styles.mdBtn} onClick={() => wrap("`")} aria-label="Inline code">
              <IconCode size={14} stroke={2} aria-hidden />
            </button>
          </Hint>
          <Hint title="Code block">
            <button className={styles.mdBtn} onClick={() => wrap("\n```\n", "\n```\n")} aria-label="Code block">
              <IconSourceCode size={14} stroke={2} aria-hidden />
            </button>
          </Hint>
          <Hint title="Link">
            <button className={styles.mdBtn} onClick={addLink} aria-label="Link">
              <IconLink size={14} stroke={2} aria-hidden />
            </button>
          </Hint>
        </div>
      )}

      {error && <div className={styles.errorBar}>{error}</div>}

      <div className={`${styles.body} ${styles[`view_${viewMode}`]}`}>
        {viewMode !== "preview" && (
          <div className={styles.pane}>
            <textarea
              ref={textareaRef}
              className={styles.textarea}
              placeholder="Write your note in markdown…"
              value={markdown}
              onChange={(e) => setMarkdown(e.target.value)}
              autoFocus={autoFocus && !showTitle}
            />
          </div>
        )}
        {viewMode !== "write" && (
          <div className={`${styles.pane} ${styles.previewPane}`}>
            {markdown.trim() ? (
              <NoteBody content={markdown} format="markdown" scanEntities={false} readerType={fill} />
            ) : (
              <div className={styles.previewEmpty}>Nothing to preview yet.</div>
            )}
          </div>
        )}
      </div>

      <div className={styles.actions}>
        <button className={styles.save} onClick={submit} disabled={saving}>
          {saving ? "Saving…" : submitLabel}
        </button>
        <button className={styles.cancel} onClick={onCancel}>
          Cancel
        </button>
        <span className={styles.hint}><kbd>Ctrl</kbd>/<kbd>Cmd</kbd>+<kbd>Enter</kbd> saves, <kbd>Esc</kbd> cancels</span>
      </div>
    </div>
  );
}
