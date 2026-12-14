import { IconEdit } from "@tabler/icons-react";
import { useState, useRef, useEffect } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { remarkSoftBreaks } from "@/utils/remarkSoftBreaks";
import { EntityLinkedMarkdown } from "./EntityLinkedMarkdown";
import { useIsVisitor } from "@/stores/authStore";
import styles from "./InlineEditField.module.css";

interface InlineEditFieldProps {
  value: string;
  /** Shown when not editing, if it differs from the stored `value` (e.g. a display label for an enum). Editing always operates on `value`. */
  displayValue?: string;
  onSave: (newValue: string) => Promise<void> | void;
  multiline?: boolean;
  placeholder?: string;
  /** Render value as markdown when not editing */
  renderMarkdown?: boolean;
  /** When rendering markdown, highlight + link known intelligence entities. */
  linkEntities?: boolean;
  /** Entity whose profile is shown — excluded from self-linking. */
  excludeEntityId?: string;
  /** Open already in edit mode (for a caller that shows its own edit button). */
  startEditing?: boolean;
  /** Called when editing ends, whether saved or cancelled. */
  onDone?: () => void;
}

export function InlineEditField({ value, displayValue, onSave, multiline, placeholder, renderMarkdown, linkEntities, excludeEntityId, startEditing, onDone }: InlineEditFieldProps) {
  // Public read-only mode: every inline field in the app displays, none edits.
  const isVisitor = useIsVisitor();
  const [editing, setEditingState] = useState(!!startEditing && !isVisitor);
  const setEditing = (on: boolean) => {
    setEditingState(on && !isVisitor);
    if (!on) onDone?.();
  };
  const [draft, setDraft] = useState(value);
  const [saving, setSaving] = useState(false);
  const inputRef = useRef<HTMLInputElement | HTMLTextAreaElement>(null);

  useEffect(() => {
    if (editing && inputRef.current) {
      inputRef.current.focus();
      inputRef.current.select();
    }
  }, [editing]);

  useEffect(() => {
    setDraft(value);
  }, [value]);

  const handleSave = async () => {
    const trimmed = draft.trim();
    if (trimmed === value) {
      setEditing(false);
      return;
    }
    setSaving(true);
    try {
      await onSave(trimmed);
      setEditing(false);
    } finally {
      setSaving(false);
    }
  };

  const handleCancel = () => {
    setDraft(value);
    setEditing(false);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      handleCancel();
    } else if (e.key === "Enter" && !multiline) {
      e.preventDefault();
      handleSave();
    } else if (e.key === "Enter" && e.metaKey && multiline) {
      e.preventDefault();
      handleSave();
    }
  };

  if (editing) {
    const className = `${multiline ? styles.textarea : styles.input} ${saving ? styles.saving : ""}`;
    if (multiline) {
      return (
        <textarea
          ref={inputRef as React.RefObject<HTMLTextAreaElement>}
          className={className}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={handleSave}
          onKeyDown={handleKeyDown}
          placeholder={placeholder}
        />
      );
    }
    return (
      <input
        ref={inputRef as React.RefObject<HTMLInputElement>}
        className={className}
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={handleSave}
        onKeyDown={handleKeyDown}
        placeholder={placeholder}
      />
    );
  }

  // A visitor only reads the value: no pencil, no "click to edit", no "Set …" placeholder offering an edit they can't make.
  if (isVisitor) {
    if (renderMarkdown && value) {
      return (
        <div className={styles.markdownDisplay}>
          {linkEntities ? (
            <EntityLinkedMarkdown text={value} excludeEntityId={excludeEntityId} enabled />
          ) : (
            <Markdown remarkPlugins={[remarkGfm, remarkSoftBreaks]}>{value}</Markdown>
          )}
        </div>
      );
    }
    return <span>{displayValue || value || <span style={{ color: "var(--text-muted)" }}>—</span>}</span>;
  }

  if (renderMarkdown && value) {
    return (
      <div className={styles.markdownDisplay} onClick={() => setEditing(true)} title="Click to edit">
        {linkEntities ? (
          <EntityLinkedMarkdown text={value} excludeEntityId={excludeEntityId} enabled={!editing} />
        ) : (
          <Markdown remarkPlugins={[remarkGfm, remarkSoftBreaks]}>{value}</Markdown>
        )}
        <IconEdit stroke={1.75} className={styles.pencil} aria-hidden />
      </div>
    );
  }

  return (
    <span className={styles.display} onClick={() => setEditing(true)} title="Click to edit">
      {displayValue || value || <span style={{ color: "var(--text-muted)" }}>{placeholder || "Click to edit"}</span>}
      <IconEdit stroke={1.75} className={styles.pencil} aria-hidden />
    </span>
  );
}
