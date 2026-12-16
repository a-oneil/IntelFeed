import { IconArrowLeft, IconPlus, IconX } from "@tabler/icons-react";
import { useEffect, useMemo, useState, type CSSProperties, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { toast } from "sonner";
import type { TelemetrySourceNote } from "@/api/types";
import { InlineNoteEditor, type InlineNoteSubmit } from "@/components/InlineNoteEditor";
import { NoteCard } from "@/components/NoteCard";
import { Chip, Hint, Spinner } from "@/components/primitives";
import { ReaderTypography } from "@/components/ReaderTypography";
import { useReadingPrefs } from "@/hooks/useReadingPrefs";
import {
  useCreateTelemetryNote,
  useDeleteTelemetryNote,
  useTelemetryNotes,
  useUpdateTelemetryNote,
} from "@/hooks/useTelemetrySources";
import { useAuthStore } from "@/stores/authStore";
import { useFocusTrap } from "@/hooks/useFocusTrap";
import { confirmDialog } from "@/utils/dialog";
import { formatDate } from "@/utils/formatDate";
import reader from "@/components/EntryReader.module.css";
import noteStyles from "@/components/NoteViewer.module.css";
import styles from "./TelemetrySourcePage.module.css";

export interface TelemetrySourceInfo {
  name: string;
  category?: string;
  vendor?: string | null;
  product?: string | null;
  log_types?: string[];
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return url;
  }
}

/** Only http(s) links are ever rendered as links. */
function safeHref(url: string | null): string | null {
  return url && /^https?:\/\//i.test(url) ? url : null;
}

function errorMessage(err: unknown): string {
  const e = err as { response?: { data?: { error?: { message?: string } } }; message?: string };
  return e.response?.data?.error?.message || e.message || "Something went wrong";
}

/**
 * One telemetry source's notes and saved links, laid out like an open note (NoteViewer): a card with the reader's top bar, an article-style header (vendor, name, log types), then the links and notes. Add note turns the card into the full-height note editor, with a link field above it.
 *
 * On the Telemetry page it replaces the source list (`variant="page"`, with an "All telemetry sources" link back). In the rule editor's rail it opens as a centered dialog (`variant="dialog"`), so opening it doesn't leave a rule with unsaved edits. Anyone can add a note; only the author or an admin can edit or delete one.
 */
export function TelemetrySourcePage({
  source,
  onClose,
  variant = "page",
}: {
  source: TelemetrySourceInfo;
  onClose: () => void;
  variant?: "page" | "dialog";
}) {
  const { data, isLoading } = useTelemetryNotes(source.name);
  const create = useCreateTelemetryNote();
  const [composing, setComposing] = useState(false);
  const [url, setUrl] = useState("");
  const { reader_font_size: fontSize, reader_line_height: lineHeight, reader_max_width: maxWidth } = useReadingPrefs();
  const typeStyle = useMemo<React.CSSProperties>(
    () => ({
      ["--note-font-size" as string]: `${fontSize}px`,
      ["--note-line-height" as string]: String(lineHeight),
      ["--note-col-width" as string]: maxWidth === 0 ? "100%" : `${maxWidth}px`,
    }),
    [fontSize, lineHeight, maxWidth],
  );

  // Escape closes the view, unless the editor (which handles its own Escape) or a text field has the key.
  useEffect(() => {
    if (composing) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      const t = e.target;
      if (t instanceof Element && t.closest("input, textarea, [role=menu], [role=listbox]")) return;
      // An open menu keeps focus on its trigger, so check for one: its own Escape closes it, not this view.
      if (document.querySelector("[role=menu], [role=listbox]")) return;
      onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [composing, onClose]);

  const notes = data?.items ?? [];
  const links = notes.filter((n) => n.url);
  const plain = notes.filter((n) => !n.url);

  const stopComposing = () => {
    setUrl("");
    setComposing(false);
  };

  const add = ({ markdown }: InlineNoteSubmit) => {
    const content = markdown.trim();
    if (!url.trim() && !content) {
      toast.error("Add a link, a note, or both.");
      return;
    }
    create.mutate(
      { source_name: source.name, url: url.trim() || null, content: content || null },
      { onSuccess: stopComposing, onError: (err) => toast.error(errorMessage(err)) },
    );
  };

  const meta = [source.vendor, source.product && source.product !== source.vendor ? source.product : null]
    .filter(Boolean)
    .join(" / ");

  const card = (
    <section className={noteStyles.work} aria-label={`${source.name} notes`}>
      {composing ? (
        <>
          <InlineNoteEditor
            showTitle={false}
            submitLabel={url.trim() ? "Save link" : "Save note"}
            saving={create.isPending}
            onSubmit={add}
            onCancel={stopComposing}
            fill
            topbarField={
              <div className={styles.linkField}>
                <label className={styles.linkLabel} htmlFor="telemetry-note-link">
                  Link
                </label>
                <input
                  id="telemetry-note-link"
                  className={styles.input}
                  type="url"
                  placeholder="A page about this source (optional)"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  autoFocus
                />
              </div>
            }
          />
        </>
      ) : (
        <>
          <div className={`${reader.topBar} ${noteStyles.topBar}`}>
            {source.category && <span className={styles.category}>{source.category}</span>}
            <div className={reader.topBarSpacer} />
            <button type="button" className={reader.labelBtn} onClick={() => setComposing(true)}>
              <IconPlus size={14} stroke={1.75} aria-hidden className={noteStyles.btnIcon} />
              Add note
            </button>
            <ReaderTypography />
            {variant === "dialog" && (
              <>
                <div className={reader.topBarDivider} />
                <Hint title="Close" aside={<kbd>Esc</kbd>}>
                  <button type="button" className={reader.iconBtn} onClick={onClose} aria-label="Close">
                    <IconX size={17} stroke={1.75} aria-hidden />
                  </button>
                </Hint>
              </>
            )}
          </div>

          <div className={noteStyles.scroll}>
            <header className={noteStyles.column}>
              {meta && (
                <div className={noteStyles.meta}>
                  <span className={reader.feedName}>{meta}</span>
                </div>
              )}
              <h1 className={noteStyles.title}>{source.name}</h1>
              {source.log_types && source.log_types.length > 0 && (
                <div className={styles.logTypes}>
                  <span className={styles.logTypesLabel}>Log types</span>
                  <div className={styles.logTypeChips}>
                    {source.log_types.map((lt) => (
                      <Chip key={lt} size="md">
                        {lt.replace(/_/g, " ")}
                      </Chip>
                    ))}
                  </div>
                </div>
              )}
            </header>
            <div className={`${noteStyles.column} ${noteStyles.body}`}>
              {isLoading ? (
                <div className={styles.empty}>
                  <Spinner /> Loading…
                </div>
              ) : notes.length === 0 ? (
                <div className={styles.empty}>No notes or links yet. Use Add note to write the first one.</div>
              ) : (
                <>
                  {links.length > 0 && (
                    <section className={styles.group}>
                      {plain.length > 0 && <h3 className={styles.section}>Links</h3>}
                      {links.map((n) => (
                        <NoteRow key={n.id} note={n} />
                      ))}
                    </section>
                  )}
                  {plain.length > 0 && (
                    <section className={styles.group}>
                      {links.length > 0 && <h3 className={styles.section}>Notes</h3>}
                      {plain.map((n) => (
                        <NoteRow key={n.id} note={n} />
                      ))}
                    </section>
                  )}
                </>
              )}
            </div>
          </div>
        </>
      )}
    </section>
  );

  if (variant === "dialog") {
    return (
      <SourceDialog label={`${source.name} notes`} style={typeStyle} onClose={onClose}>
        {card}
      </SourceDialog>
    );
  }

  return (
    <div className={noteStyles.page} style={typeStyle}>
      <button type="button" className={noteStyles.back} onClick={onClose}>
        <IconArrowLeft size={16} stroke={1.75} aria-hidden /> All telemetry sources
      </button>
      {card}
    </div>
  );
}

/** The rule editor's dialog frame: portaled, focus trapped, and keys kept away from the editor behind it. */
function SourceDialog({ label, style, onClose, children }: { label: string; style: CSSProperties; onClose: () => void; children: ReactNode }) {
  const trapRef = useFocusTrap<HTMLDivElement>();
  return createPortal(
    <div className={styles.overlay} onClick={onClose}>
      <div
        ref={trapRef}
        className={styles.dialog}
        style={style}
        role="dialog"
        aria-modal="true"
        aria-label={label}
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          e.stopPropagation();
          if (e.key === "Escape" && !document.querySelector("[role=menu], [role=listbox]")) onClose();
        }}
      >
        {children}
      </div>
    </div>,
    document.body,
  );
}

function NoteRow({ note }: { note: TelemetrySourceNote }) {
  const me = useAuthStore((s) => s.user);
  const canEdit = !!me && (me.role === "admin" || me.id === note.user_id);
  const update = useUpdateTelemetryNote();
  const remove = useDeleteTelemetryNote();
  const href = safeHref(note.url);

  const del = async () => {
    const ok = await confirmDialog({
      title: note.url ? "Delete this link?" : "Delete this note?",
      message: "Notes are shared, so this removes it for everyone.",
      confirmLabel: "Delete",
      destructive: true,
    });
    if (ok) remove.mutate(note.id, { onError: (err) => toast.error(errorMessage(err)) });
  };

  return (
    <div className={styles.note}>
      {href && (
        <a className={styles.linkTitle} href={href} target="_blank" rel="noopener noreferrer">
          {note.page_title || href}
          <span className={styles.host}>{hostOf(href)}</span>
        </a>
      )}
      {note.quote && <blockquote className={styles.quote}>{note.quote}</blockquote>}
      <NoteCard
        content={note.content || ""}
        bodyFormat="markdown"
        author={note.username ?? "Unknown"}
        time={formatDate(note.updated_at)}
        showTitle={false}
        editable={canEdit}
        onSave={(d) =>
          // The link and quote stay as saved; the editor only edits the note text. NoteCard shows the error, so pass it the server's message.
          update.mutateAsync({ id: note.id, content: d.markdown.trim() }).catch((err) => {
            throw new Error(errorMessage(err));
          })
        }
        onDelete={canEdit ? del : undefined}
      />
    </div>
  );
}
