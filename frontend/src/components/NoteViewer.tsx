/**
 * NoteViewer: one note's page inside Workbench > Notes, shown in place of the table, the way a prompt opens in Settings > AI Configuration > Prompts. An "All notes" link goes back; the note sits in a card that fills the page, read in the analyst's reader typography (Settings > Reading), and Edit swaps the body for the shared markdown editor at the same size. Works with any note type: the caller passes display fields and an `onSave` that writes to the note's own table, the same contract as NoteCard.
 */
import {
  IconArrowLeft,
  IconCopy,
  IconDots,
  IconDownload,
  IconExternalLink,
  IconLinkOff,
  IconPencil,
  IconPin,
  IconShare,
  IconTrash,
} from "@tabler/icons-react";
import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { InlineNoteEditor, type InlineNoteSubmit } from "./InlineNoteEditor";
import { NoteBody } from "./NoteBody";
import { Hint } from "@/components/primitives";
import { DropdownItem, ToolbarDropdown } from "./ToolbarDropdown";
import { ReaderTypography } from "./ReaderTypography";
import reader from "./EntryReader.module.css";
import { useReadingPrefs } from "@/hooks/useReadingPrefs";
import {
  shareUrlOf,
  useCreateNoteShareLink,
  useNoteShareLink,
  useRevokeNoteShareLink,
  type NoteShareKind,
} from "@/hooks/useNoteShares";
import { formatDateTime } from "@/utils/formatDate";
import styles from "./NoteViewer.module.css";

export interface NoteViewerProps {
  title: string;
  /** Title loaded into the editor, when the shown title is a stand-in (an entity note's first line). Defaults to `title`. */
  editorTitle?: string;
  /** Raw stored content shown in the read view. */
  content: string;
  bodyFormat?: "auto" | "html" | "markdown";
  /** Markdown source loaded into the editor (defaults to `content`). */
  editorMarkdown?: string;
  /** What the note is attached to, with its type color when it is an entity. */
  linkedLabel?: string;
  linkedTint?: string;
  onOpenLinked?: () => void;
  excludeEntityId?: string;
  author?: string | null;
  createdAt?: string;
  updatedAt?: string;
  isPinned?: boolean;
  showPin?: boolean;
  /** Notes with no title of their own (telemetry source notes) edit their text only. */
  showTitle?: boolean;
  editable?: boolean;
  /** Open straight into the editor: the new-note flow. Cancel then goes back to the list. */
  startInEdit?: boolean;
  /** Open an existing note in the editor (the table row menu's Edit). Cancel and Save return to the read view. */
  startEditing?: boolean;
  submitLabel?: string;
  onSave: (data: InlineNoteSubmit) => Promise<unknown> | void;
  onDelete?: () => void;
  onExport?: () => void;
  /** Which note this is, for its public share link. Only notes the user can edit can be shared. */
  share?: { kind: NoteShareKind; id: string };
  onClose: () => void;
}

export function NoteViewer({
  title,
  editorTitle,
  content,
  bodyFormat = "auto",
  editorMarkdown,
  linkedLabel,
  linkedTint,
  onOpenLinked,
  excludeEntityId,
  author,
  createdAt,
  updatedAt,
  isPinned = false,
  showPin = false,
  showTitle = true,
  editable = true,
  startInEdit = false,
  startEditing = false,
  submitLabel = "Save",
  onSave,
  onDelete,
  onExport,
  share,
  onClose,
}: NoteViewerProps) {
  const [editing, setEditing] = useState(startInEdit || startEditing);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { reader_font_size: fontSize, reader_line_height: lineHeight, reader_max_width: maxWidth } = useReadingPrefs();

  // The reader's typography, handed to NoteBody and the editor as variables so both set the text the same way.
  const typeStyle = useMemo<React.CSSProperties>(
    () => ({
      ["--note-font-size" as string]: `${fontSize}px`,
      ["--note-line-height" as string]: String(lineHeight),
      ["--note-col-width" as string]: maxWidth === 0 ? "100%" : `${maxWidth}px`,
    }),
    [fontSize, lineHeight, maxWidth],
  );

  // Escape goes back to the list from the read view; while editing, the editor's own Escape cancels the edit first.
  useEffect(() => {
    if (editing) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      const t = e.target;
      if (t instanceof Element && t.closest("input, textarea, select, [contenteditable=true], [role=dialog], [role=menu], [role=listbox]")) return;
      // An open menu keeps focus on its trigger, so check for one: its own Escape closes it, not this view.
      if (document.querySelector("[role=menu], [role=listbox]")) return;
      onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [editing, onClose]);

  const handleSubmit = async (data: InlineNoteSubmit) => {
    setSaving(true);
    setError(null);
    try {
      await onSave(data);
      if (startInEdit) onClose();
      else setEditing(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to save note");
    } finally {
      setSaving(false);
    }
  };

  // A public, read-only link, like a shared report or article. Only notes the user can edit can be shared.
  const canShare = !!share && editable && !startInEdit;
  const { data: shareLink } = useNoteShareLink(canShare ? share?.kind : undefined, share?.id);
  const createShare = useCreateNoteShareLink();
  const revokeShare = useRevokeNoteShareLink();

  const copyLink = async (url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      toast.success("Share link copied to clipboard");
    } catch {
      toast.message(url);
    }
  };
  const startSharing = () => {
    if (!share) return;
    createShare.mutate(share, {
      onSuccess: (link) => void copyLink(shareUrlOf(link)),
      onError: () => toast.error("Failed to create share link"),
    });
  };
  const stopSharing = () => {
    if (!share) return;
    revokeShare.mutate(share, {
      onSuccess: () => toast.success("Share link removed. The public page no longer opens."),
      onError: () => toast.error("Failed to remove share link"),
    });
  };

  const handleCancel = () => {
    setError(null);
    if (startInEdit) onClose();
    else setEditing(false);
  };

  const heading = startInEdit ? "New note" : title || "Untitled note";

  const menuIcon = (Icon: typeof IconDownload) => <Icon size={14} stroke={1.75} aria-hidden />;

  return (
    <div className={styles.page} style={typeStyle}>
      <button type="button" className={styles.back} onClick={onClose}>
        <IconArrowLeft size={16} stroke={1.75} aria-hidden /> All notes
      </button>

      <section className={styles.work} aria-label={heading}>
        {editing ? (
          // While editing, the editor's own top bar (title, Pin, Write / Split / Preview) heads the card.
          <InlineNoteEditor
            initialTitle={startInEdit ? "" : (editorTitle ?? title)}
            initialMarkdown={editorMarkdown ?? content}
            initialPinned={isPinned}
            showTitle={showTitle}
            showPin={showPin}
            submitLabel={submitLabel}
            saving={saving}
            error={error}
            onSubmit={handleSubmit}
            onCancel={handleCancel}
            fill
          />
        ) : (
          <>
            {/* The article reader's top bar: what the note is about on the left, actions on the right. */}
            <div className={`${reader.topBar} ${styles.topBar}`}>
              {linkedLabel &&
                (onOpenLinked ? (
                  <button type="button" className={`${reader.labelBtn} ${styles.linked}`} onClick={onOpenLinked}>
                    {linkedTint && <span className={styles.dot} style={{ background: linkedTint }} aria-hidden />}
                    <span className={styles.linkedText}>{linkedLabel}</span>
                  </button>
                ) : (
                  <span className={`${styles.linked} ${styles.linkedStatic}`}>
                    <span className={styles.linkedText}>{linkedLabel}</span>
                  </span>
                ))}
              <div className={reader.topBarSpacer} />
              {editable && (
                <button type="button" className={reader.labelBtn} onClick={() => setEditing(true)}>
                  <IconPencil size={14} stroke={1.75} aria-hidden className={styles.btnIcon} />
                  Edit
                </button>
              )}
              {canShare &&
                (shareLink ? (
                  <ToolbarDropdown
                    label="Shared"
                    hint={{ title: "Shared", body: "Anyone with the link can read this note." }}
                    triggerClassName={`${reader.iconBtn} ${reader.iconBtnOn}`}
                    hideChevron
                    trigger={<IconShare size={17} stroke={1.75} aria-hidden />}
                  >
                    <DropdownItem
                      icon={menuIcon(IconCopy)}
                      label="Copy share link"
                      onClick={() => void copyLink(shareUrlOf(shareLink))}
                    />
                    <DropdownItem
                      icon={menuIcon(IconExternalLink)}
                      label="Open public page"
                      href={shareUrlOf(shareLink)}
                    />
                    <DropdownItem icon={menuIcon(IconLinkOff)} label="Stop sharing" onClick={stopSharing} />
                  </ToolbarDropdown>
                ) : (
                  <Hint title="Share" body="Make a public, read-only link and copy it.">
                    <button
                      type="button"
                      className={reader.iconBtn}
                      onClick={startSharing}
                      disabled={createShare.isPending}
                      aria-label="Share"
                    >
                      <IconShare size={17} stroke={1.75} aria-hidden />
                    </button>
                  </Hint>
                ))}
              <ReaderTypography />
              {(onExport || (editable && onDelete)) && (
                <>
                  <div className={reader.topBarDivider} />
                  <ToolbarDropdown
                    label="More actions"
                    hint={{ title: "More actions", body: "Export or delete the note." }}
                    triggerClassName={reader.iconBtn}
                    hideChevron
                    trigger={<IconDots size={17} stroke={1.75} aria-hidden />}
                  >
                    {onExport && (
                      <DropdownItem icon={menuIcon(IconDownload)} label="Export as Markdown" onClick={onExport} />
                    )}
                    {editable && onDelete && (
                      <DropdownItem icon={menuIcon(IconTrash)} label="Delete" onClick={onDelete} />
                    )}
                  </ToolbarDropdown>
                </>
              )}
            </div>

            <div className={styles.scroll}>
              {/* The article header: pinned, title, byline. Shared shows on the bar's Share icon. */}
              <header className={styles.column}>
                {isPinned && (
                  <div className={styles.meta}>
                    <span className={styles.state}>
                      <IconPin size={12} stroke={2} aria-hidden /> Pinned
                    </span>
                  </div>
                )}
                <h1 className={styles.title}>{heading}</h1>
                <div className={styles.byline}>
                  {author && <span>{author}</span>}
                  {createdAt && <span>Created {formatDateTime(createdAt)}</span>}
                  {updatedAt && updatedAt !== createdAt && <span>Updated {formatDateTime(updatedAt)}</span>}
                </div>
              </header>
              <div className={`${styles.column} ${styles.body}`}>
                {content.trim() ? (
                  <NoteBody content={content} format={bodyFormat} excludeEntityId={excludeEntityId} readerType />
                ) : (
                  <p className={styles.empty}>This note has no text.</p>
                )}
              </div>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
