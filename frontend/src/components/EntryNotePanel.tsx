import { IconPlus } from "@tabler/icons-react";
import { useState } from "react";
import { useUndoableDelete } from "@/hooks/useUndoableDelete";
import { useAuthStore } from "@/stores/authStore";
import {
  useEntryNotes,
  useDeleteNote,
  useUpdateNote,
  useCreateEntryNote,
} from "@/hooks/useNotes";
import type { Note } from "@/api/types";
import { NoteCard } from "./NoteCard";
import type { InlineNoteSubmit } from "./InlineNoteEditor";
import { formatDate } from "@/utils/formatDate";
import styles from "./EntryNotePanel.module.css";

interface EntryNotePanelProps {
  entryId: string;
  onClose: () => void;
  /** Pre-fill content when creating a new note (e.g. from text selection). */
  initialContent?: string;
}

export function EntryNotePanel({ entryId, onClose: _onClose, initialContent }: EntryNotePanelProps) {
  const { data: notes, isLoading } = useEntryNotes(entryId);
  const createEntryNote = useCreateEntryNote();

  return (
    <div className={styles.panel}>
      <NotesEditor
        notes={notes}
        isLoading={isLoading}
        initialContent={initialContent}
        onCreate={(data) => createEntryNote.mutateAsync({ entryId, data })}
      />
    </div>
  );
}

interface NotesEditorProps {
  notes: Note[] | undefined;
  isLoading: boolean;
  onCreate: (data: { title: string; content_markdown: string; is_pinned: boolean }) => Promise<unknown>;
  initialContent?: string;
}

/**
 * A list of the user's notes on one thing, with "+ New Note", editing and undoable delete. Shared by the article reader (notes on an article) and the story reader (notes on a story); only where a new note is saved differs.
 */
export function NotesEditor({ notes, isLoading, onCreate, initialContent }: NotesEditorProps) {
  const deleteNote = useDeleteNote();
  const updateNote = useUpdateNote();
  const undoableDelete = useUndoableDelete();
  // The API only lets the author (or an admin) modify a note
  const currentUser = useAuthStore((s) => s.user);
  const canEdit = (authorId?: string | null) =>
    currentUser?.role === "admin" || (!!authorId && authorId === currentUser?.id);
  const [creating, setCreating] = useState(!!initialContent);

  const hasNotes = !!notes && notes.length > 0;
  // Open straight into the editor when there are no notes yet.
  const showCreate = creating || (!isLoading && !hasNotes);

  const handleCreate = async (data: InlineNoteSubmit) => {
    await onCreate({
      title: data.title || "Untitled note",
      content_markdown: data.markdown || " ",
      is_pinned: data.isPinned,
    });
  };

  return (
    <>
      {hasNotes && (
        <div className={styles.bar}>
          <span className={styles.count}>
            {notes.length} {notes.length === 1 ? "note" : "notes"}
          </span>
          {!creating && (
            <button className={styles.newBtn} onClick={() => setCreating(true)}>
              <IconPlus size={14} stroke={2} aria-hidden /> New note
            </button>
          )}
        </div>
      )}

      {isLoading && <div className={styles.loading}>Loading…</div>}

      {showCreate && (
        <NoteCard
          content=""
          bodyFormat="html"
          editorMarkdown={initialContent}
          showPin
          startInEdit
          submitLabel="Save note"
          onSave={handleCreate}
          onExitCreate={() => setCreating(false)}
          flush
        />
      )}

      {notes &&
        notes.map((note) => (
          <NoteCard
            key={note.id}
            title={note.title}
            content={note.content_html || note.content_markdown || ""}
            editorMarkdown={note.content_markdown || ""}
            author={note.creator_username}
            time={formatDate(note.updated_at)}
            isPinned={note.is_pinned}
            showPin
            flush
            editable={canEdit(note.created_by)}
            onSave={(data) =>
              updateNote.mutateAsync({
                noteId: note.id,
                data: {
                  title: data.title || "Untitled note",
                  content_markdown: data.markdown || " ",
                  is_pinned: data.isPinned,
                },
              })
            }
            onDelete={
              canEdit(note.created_by)
                ? () =>
                    undoableDelete({
                      label: `Note "${note.title}"`,
                      key: `note-${note.id}`,
                      onDelete: () => deleteNote.mutate(note.id),
                    })
                : undefined
            }
          />
        ))}
    </>
  );
}
