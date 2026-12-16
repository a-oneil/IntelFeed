/**
 * NoteBrowser: Workbench > Notes. Every note the user can see (article and story notes, standalone notes, entity notes, telemetry source notes) in one DataTable. Clicking a row opens the note full screen in NoteViewer, which reads in the reader's typography and edits in place. The open note is kept in `?note=<kind>:<id>` so the back button closes it and a link can open it.
 */
import {
  IconDots,
  IconDownload,
  IconExternalLink,
  IconPencil,
  IconPin,
  IconPlus,
  IconShare,
  IconTrash,
} from "@tabler/icons-react";
import { toast } from "sonner";
import { useState, useMemo, useCallback, useEffect, useRef } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useNotes, useDeleteNote, useUpdateNote, useCreateNote } from "@/hooks/useNotes";
import { useAllEntityNotes, useDeleteEntityNote, useUpdateEntityNote } from "@/hooks/useEntityNotes";
import {
  useAllTelemetryNotes,
  useDeleteTelemetryNote,
  useUpdateTelemetryNote,
} from "@/hooks/useTelemetrySources";
import { useUIStore } from "@/stores/uiStore";
import { useIntelStore } from "@/stores/intelStore";
import { useAuthStore } from "@/stores/authStore";
import { NoteViewer, type NoteViewerProps } from "./NoteViewer";
import type { Note, EntityNote, TelemetrySourceNote } from "@/api/types";
import type { InlineNoteSubmit } from "./InlineNoteEditor";
import { useUndoableDelete } from "@/hooks/useUndoableDelete";
import { shareUrlOf, useCreateNoteShareLink, useSharedNoteIds } from "@/hooks/useNoteShares";
import { exportMarkdownNote } from "@/hooks/useExport";
import { isRichHtml, toMarkdownSource } from "@/utils/noteContent";
import { getEntityCssVar, getEntityLabel } from "@/utils/entityTheme";
import { DataTable, type DataTableColumn } from "./table/DataTable";
import { ActionsCell, DateCell, MetaCell, NameCell } from "./table/cells";
import { DropdownItem, ToolbarDropdown } from "./ToolbarDropdown";
import { confirmDialog } from "@/utils/dialog";
import table from "./table/DataTable.module.css";
import styles from "./NoteBrowser.module.css";
import workbench from "@/pages/WorkbenchPage.module.css";
import { Chip, PageHeader } from "./primitives";

type UnifiedNote =
  | { kind: "note"; data: Note }
  | { kind: "entity"; data: EntityNote }
  | { kind: "telemetry"; data: TelemetrySourceNote };

/** One table row: the columns' values, worked out once, plus the note itself for the viewer. */
interface NoteRow {
  key: string;
  item: UnifiedNote;
  title: string;
  /** What the note is attached to: Article, Story, Entity, Telemetry source, or nothing (Standalone). */
  attachedTo: string;
  /** The article, entity or source the note is about. */
  linked: string;
  entityType: string | null;
  author: string;
  authorId: string | null;
  createdAt: string;
  updatedAt: string;
  pinned: boolean;
  /** Has an active public link. */
  shared: boolean;
}

/** A telemetry note's read view: the saved link, the quote, then the note. */
function telemetryMarkdown(n: TelemetrySourceNote): string {
  const parts: string[] = [];
  if (n.url && /^https?:\/\//i.test(n.url)) {
    const href = n.url.replace(/[()\s<>]/g, (c) => encodeURIComponent(c));
    parts.push(`[${(n.page_title || n.url).replace(/[[\]]/g, "")}](${href})`);
  }
  if (n.quote) parts.push(n.quote.split("\n").map((line) => `> ${line}`).join("\n"));
  if (n.content) parts.push(n.content);
  return parts.join("\n\n");
}

/** First line of a note's text, without markdown markers, for notes that have no title of their own. */
function firstLine(text: string | null | undefined, max = 120): string {
  const line = (text ?? "")
    .split("\n")
    .map((l) => l.replace(/^[#>\-*\s]+/, "").replace(/[*_`]/g, "").trim())
    .find(Boolean);
  if (!line) return "";
  return line.length > max ? `${line.slice(0, max)}…` : line;
}

function toRow(item: UnifiedNote): Omit<NoteRow, "shared"> {
  if (item.kind === "note") {
    const n = item.data;
    return {
      key: `note:${n.id}`,
      item,
      title: n.title || "Untitled note",
      attachedTo: n.entry_id ? "Article" : n.thread_id ? "Story" : "Standalone",
      linked: n.entry_title ?? "",
      entityType: null,
      author: n.creator_username ?? "",
      authorId: n.created_by,
      createdAt: n.created_at,
      updatedAt: n.updated_at,
      pinned: n.is_pinned,
    };
  }
  if (item.kind === "entity") {
    const n = item.data;
    return {
      key: `entity:${n.id}`,
      item,
      title: n.title || firstLine(n.content) || "Untitled note",
      attachedTo: "Entity",
      linked: n.entity_name ?? "",
      entityType: n.entity_type,
      author: n.username ?? "",
      authorId: n.user_id,
      createdAt: n.created_at,
      updatedAt: n.updated_at,
      pinned: false,
    };
  }
  const n = item.data;
  return {
    key: `telemetry:${n.id}`,
    item,
    title: n.page_title || firstLine(n.content) || firstLine(n.quote) || "Untitled note",
    attachedTo: "Telemetry source",
    linked: n.source_name,
    entityType: null,
    author: n.username ?? "",
    authorId: n.user_id,
    createdAt: n.created_at,
    updatedAt: n.updated_at,
    pinned: false,
  };
}

/** A note's markdown source, for export. */
function markdownOf(item: UnifiedNote): string {
  if (item.kind === "note") {
    const raw = item.data.content_markdown || item.data.content_html || "";
    return isRichHtml(raw) ? raw : toMarkdownSource(raw);
  }
  return item.kind === "entity" ? item.data.content : telemetryMarkdown(item.data);
}


const ATTACHED_CHOICES = ["Article", "Story", "Standalone", "Entity", "Telemetry source"];

export function NoteBrowser() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  // The note the row menu's Edit opened, so it opens straight into the editor.
  const [editKey, setEditKey] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  // DataTable portals its Clear filters / Columns buttons here, beside New.
  const [tableControlsSlot, setTableControlsSlot] = useState<HTMLSpanElement | null>(null);

  // ?create=true (the "Create note" command) opens the new-note editor, then the param is removed so a reload doesn't reopen it.
  useEffect(() => {
    if (searchParams.get("create") !== "true") return;
    setCreating(true);
    const next = new URLSearchParams(searchParams);
    next.delete("create");
    setSearchParams(next, { replace: true });
  }, [searchParams, setSearchParams]);

  // Search runs on the server (it matches note text, not only titles), 300ms after typing stops.
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const handleSearchChange = useCallback((value: string) => {
    setSearch(value);
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => setDebouncedSearch(value.trim()), 300);
  }, []);
  useEffect(() => {
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current);
    };
  }, []);

  // A note opened from global search lands here with its title as the search.
  const pendingNoteSearch = useUIStore((s) => s.pendingNoteSearch);
  const clearPendingNoteSearch = useUIStore((s) => s.clearPendingNoteSearch);
  useEffect(() => {
    if (pendingNoteSearch == null) return;
    setSearch(pendingNoteSearch);
    setDebouncedSearch(pendingNoteSearch);
    clearPendingNoteSearch();
  }, [pendingNoteSearch, clearPendingNoteSearch]);

  const q = debouncedSearch || undefined;
  const { data, isLoading } = useNotes({ q, limit: 200 });
  const { data: entityNotesData, isLoading: entityNotesLoading } = useAllEntityNotes({ q, limit: 200 });
  const { data: telemetryNotesData, isLoading: telemetryNotesLoading } = useAllTelemetryNotes({ q, limit: 200 });

  const deleteNote = useDeleteNote();
  const updateNote = useUpdateNote();
  const createNote = useCreateNote();
  const deleteEntityNote = useDeleteEntityNote();
  const updateEntityNote = useUpdateEntityNote();
  const deleteTelemetryNote = useDeleteTelemetryNote();
  const updateTelemetryNote = useUpdateTelemetryNote();
  const undoableDelete = useUndoableDelete();
  // The API only lets the author (or an admin) modify a note.
  const currentUser = useAuthStore((s) => s.user);
  const canEdit = useCallback(
    (authorId?: string | null) => currentUser?.role === "admin" || (!!authorId && authorId === currentUser?.id),
    [currentUser],
  );
  const setActiveReaderPanel = useUIStore((s) => s.setActiveReaderPanel);

  const { data: sharedIds } = useSharedNoteIds();

  // Newest change first; the table's own sort overrides it once a column is sorted.
  const rows = useMemo<NoteRow[]>(() => {
    const items: UnifiedNote[] = [
      ...(data?.items ?? []).map((n) => ({ kind: "note" as const, data: n })),
      ...(entityNotesData?.items ?? []).map((n) => ({ kind: "entity" as const, data: n })),
      ...(telemetryNotesData?.items ?? []).map((n) => ({ kind: "telemetry" as const, data: n })),
    ];
    const shared = {
      note: new Set(sharedIds?.note ?? []),
      entity: new Set(sharedIds?.entity ?? []),
      telemetry: new Set(sharedIds?.telemetry ?? []),
    };
    return items
      .map((item) => ({ ...toRow(item), shared: shared[item.kind].has(item.data.id) }))
      .sort((a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());
  }, [data, entityNotesData, telemetryNotesData, sharedIds]);

  // --- The open note, kept in the URL ---
  const openKey = searchParams.get("note");
  const openRow = useMemo(() => (openKey ? rows.find((r) => r.key === openKey) : undefined), [openKey, rows]);
  // A link to a note that isn't in the loaded list (deleted, hidden by the search, or past the first 200).
  const listsLoaded = !isLoading && !entityNotesLoading && !telemetryNotesLoading;
  useEffect(() => {
    if (!openKey || openRow || !listsLoaded) return;
    toast.error(q ? "That note isn't in the search results. Clear the search to open it." : "Note not found.");
    const next = new URLSearchParams(searchParams);
    next.delete("note");
    setSearchParams(next, { replace: true });
  }, [openKey, openRow, listsLoaded, q, searchParams, setSearchParams]);

  const openNote = useCallback(
    (row: NoteRow, edit = false) => {
      setEditKey(edit ? row.key : null);
      const next = new URLSearchParams(searchParams);
      next.set("note", row.key);
      setSearchParams(next);
    },
    [searchParams, setSearchParams],
  );
  const closeNote = useCallback(() => {
    const next = new URLSearchParams(searchParams);
    next.delete("note");
    setEditKey(null);
    setSearchParams(next);
  }, [searchParams, setSearchParams]);

  // An article note opens its article in the workbench's docked reader with the Notes panel showing.
  const openEntry = useCallback(
    (entryId: string) => {
      setActiveReaderPanel?.("notes");
      useIntelStore.getState().openWorkbenchReader(entryId);
    },
    [setActiveReaderPanel],
  );

  const exportRow = useCallback((row: NoteRow) => exportMarkdownNote(row.title, markdownOf(row.item)), []);

  const deleteRow = useCallback(
    (row: NoteRow, onInitiate?: () => void) => {
      const { item } = row;
      const run =
        item.kind === "note"
          ? () => deleteNote.mutate(item.data.id)
          : item.kind === "entity"
            ? () => deleteEntityNote.mutate(item.data.id)
            : () => deleteTelemetryNote.mutate(item.data.id);
      undoableDelete({ label: `Note "${row.title}"`, key: row.key, onDelete: run, onInitiate });
    },
    [deleteNote, deleteEntityNote, deleteTelemetryNote, undoableDelete],
  );

  // The row menu's Share: make (or reuse) the note's public link and copy it, as the reader's Share does for an article.
  const createShare = useCreateNoteShareLink();
  const shareRow = useCallback(
    (row: NoteRow) =>
      createShare.mutate(
        { kind: row.item.kind, id: row.item.data.id },
        {
          onSuccess: async (link) => {
            try {
              await navigator.clipboard.writeText(shareUrlOf(link));
              toast.success("Share link copied to clipboard");
            } catch {
              toast.message(shareUrlOf(link));
            }
          },
          onError: () => toast.error("Failed to create share link"),
        },
      ),
    [createShare],
  );

  const selectedRows = useMemo(() => rows.filter((r) => selectedIds.has(r.key)), [rows, selectedIds]);

  /** One Markdown file holding every selected note, each under its own heading. */
  const exportSelected = () => {
    const md = selectedRows.map((r) => `# ${r.title}\n\n${markdownOf(r.item)}`).join("\n\n---\n\n");
    exportMarkdownNote(`${selectedRows.length} notes`, md);
  };

  /** Deletes the selected notes the user may delete (their own, or any for an admin), after one confirmation and with one undo. */
  const deleteSelected = async () => {
    const mine = selectedRows.filter((r) => canEdit(r.authorId));
    if (mine.length === 0) return;
    const skipped = selectedRows.length - mine.length;
    const ok = await confirmDialog({
      title: mine.length === 1 ? "Delete note" : `Delete ${mine.length} notes`,
      message:
        skipped > 0
          ? `Delete the ${mine.length} selected notes you wrote? The other ${skipped} belong to someone else and stay.`
          : `Delete the ${mine.length} selected ${mine.length === 1 ? "note" : "notes"}?`,
      confirmLabel: "Delete",
      destructive: true,
    });
    if (!ok) return;
    undoableDelete({
      label: mine.length === 1 ? `Note "${mine[0].title}"` : `${mine.length} notes`,
      key: `notes-bulk-${mine.map((r) => r.key).join(",")}`,
      onInitiate: () => setSelectedIds(new Set()),
      onDelete: () => {
        for (const { item } of mine) {
          if (item.kind === "note") deleteNote.mutate(item.data.id);
          else if (item.kind === "entity") deleteEntityNote.mutate(item.data.id);
          else deleteTelemetryNote.mutate(item.data.id);
        }
      },
    });
  };
  const canDeleteSelected = selectedRows.some((r) => canEdit(r.authorId));

  /** The viewer's props for a row: its content, where it links, and how to save it back to its own table. */
  const viewerProps = (row: NoteRow): Omit<NoteViewerProps, "onClose"> => {
    const { item } = row;
    const editable = canEdit(row.authorId);
    const common = {
      title: row.title,
      author: row.author || null,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
      editable,
      onExport: () => exportRow(row),
      share: { kind: item.kind, id: item.data.id },
      onDelete: editable ? () => deleteRow(row, closeNote) : undefined,
    };
    if (item.kind === "note") {
      const n = item.data;
      return {
        ...common,
        content: n.content_html || n.content_markdown || "",
        editorMarkdown: n.content_markdown || "",
        isPinned: n.is_pinned,
        showPin: true,
        linkedLabel: n.entry_title ? `${n.feed_title ? `${n.feed_title} › ` : ""}${n.entry_title}` : undefined,
        onOpenLinked: n.entry_id ? () => openEntry(n.entry_id as string) : undefined,
        onSave: (d: InlineNoteSubmit) =>
          updateNote.mutateAsync({
            noteId: n.id,
            data: { title: d.title || "Untitled note", content_markdown: d.markdown || " ", is_pinned: d.isPinned },
          }),
      };
    }
    if (item.kind === "entity") {
      const n = item.data;
      return {
        ...common,
        // A note with no title of its own shows its first line; the editor starts with that whole line, not the 120-character table title.
        editorTitle: n.title || firstLine(n.content, Infinity),
        content: n.content,
        bodyFormat: "markdown",
        excludeEntityId: n.entity_id,
        linkedLabel: `${getEntityLabel(n.entity_type)}${n.entity_name ? `: ${n.entity_name}` : ""}`,
        linkedTint: getEntityCssVar(n.entity_type),
        onOpenLinked: () => navigate(`/workbench/${n.entity_type}/${n.entity_id}`),
        onSave: (d: InlineNoteSubmit) =>
          updateEntityNote.mutateAsync({ id: n.id, title: d.title || null, content: d.markdown }),
      };
    }
    const n = item.data;
    return {
      ...common,
      content: telemetryMarkdown(n),
      bodyFormat: "markdown",
      // The editor holds the note text; the link and quote stay as saved.
      editorMarkdown: n.content || "",
      showTitle: false,
      linkedLabel: `Telemetry source: ${n.source_name}`,
      onOpenLinked: () =>
        navigate(`/workbench/explore?section=telemetry&source=${encodeURIComponent(n.source_name)}`),
      onSave: (d: InlineNoteSubmit) => updateTelemetryNote.mutateAsync({ id: n.id, content: d.markdown.trim() }),
    };
  };

  const handleCreate = async (d: InlineNoteSubmit) => {
    await createNote.mutateAsync({
      title: d.title || "Untitled note",
      content_markdown: d.markdown || " ",
      is_pinned: d.isPinned,
    });
  };

  const entityTypeChoices = useMemo(() => {
    const types = [...new Set(rows.map((r) => r.entityType).filter((t): t is string => !!t))].sort();
    return [{ value: "all", label: "All" }, ...types.map((t) => ({ value: t, label: getEntityLabel(t) }))];
  }, [rows]);

  const columns = useMemo<DataTableColumn<NoteRow>[]>(
    () => [
      {
        key: "title",
        label: "Title",
        width: 280,
        minWidth: 160,
        flex: true,
        textValue: (r) => r.title,
        sortValue: (r) => r.title.toLowerCase(),
        render: (r) => <NameCell value={r.title} />,
      },
      {
        key: "attached",
        label: "Attached to",
        width: 120,
        hideable: true,
        sortValue: (r) => r.attachedTo,
        choices: [{ value: "all", label: "All" }, ...ATTACHED_CHOICES.map((c) => ({ value: c, label: c }))],
        choiceMatch: (r, v) => r.attachedTo === v,
        render: (r) => <MetaCell value={r.attachedTo} />,
      },
      {
        key: "linked",
        label: "Linked to",
        width: 220,
        hideable: true,
        textValue: (r) => r.linked,
        sortValue: (r) => r.linked.toLowerCase(),
        render: (r) => <MetaCell value={r.linked} />,
      },
      {
        key: "entityType",
        label: "Entity type",
        width: 120,
        hideable: true,
        sortValue: (r) => (r.entityType ? getEntityLabel(r.entityType) : ""),
        choices: entityTypeChoices,
        choiceMatch: (r, v) => r.entityType === v,
        render: (r) =>
          r.entityType ? (
            <Chip size="sm" marker tint={getEntityCssVar(r.entityType)}>
              {getEntityLabel(r.entityType)}
            </Chip>
          ) : (
            <span className={table.zero}>·</span>
          ),
      },
      {
        key: "author",
        label: "Author",
        width: 100,
        hideable: true,
        textValue: (r) => r.author,
        sortValue: (r) => r.author.toLowerCase(),
        render: (r) => <MetaCell value={r.author} />,
      },
      {
        key: "shared",
        label: "Shared",
        width: 80,
        hideable: true,
        hint: { title: "Shared", body: "The note has a public, read-only link." },
        sortValue: (r) => (r.shared ? 1 : 0),
        choices: [
          { value: "all", label: "All" },
          { value: "yes", label: "Shared" },
          { value: "no", label: "Not shared" },
        ],
        choiceMatch: (r, v) => r.shared === (v === "yes"),
        render: (r) =>
          r.shared ? (
            <IconShare size={12} stroke={2} className={styles.pin} aria-label="Shared" role="img" />
          ) : (
            <span className={table.zero}>·</span>
          ),
      },
      {
        key: "pinned",
        label: "Pinned",
        width: 80,
        hideable: true,
        defaultHidden: true,
        sortValue: (r) => (r.pinned ? 1 : 0),
        choices: [
          { value: "all", label: "All" },
          { value: "yes", label: "Pinned" },
          { value: "no", label: "Not pinned" },
        ],
        choiceMatch: (r, v) => r.pinned === (v === "yes"),
        render: (r) =>
          r.pinned ? (
            <IconPin size={12} stroke={2} className={styles.pin} aria-label="Pinned" role="img" />
          ) : (
            <span className={table.zero}>·</span>
          ),
      },
      {
        key: "created",
        label: "Created",
        width: 150,
        hideable: true,
        sortValue: (r) => new Date(r.createdAt).getTime(),
        render: (r) => <DateCell value={r.createdAt} />,
      },
      {
        key: "updated",
        label: "Updated",
        width: 150,
        defaultHidden: true,
        hideable: true,
        sortValue: (r) => new Date(r.updatedAt).getTime(),
        render: (r) => <DateCell value={r.updatedAt} />,
      },
      {
        // Per-row menu, as on the entity tables: open, edit, export, delete.
        key: "actions",
        label: "",
        width: 40,
        minWidth: 36,
        sticky: "right",
        render: (r) => (
          <ActionsCell>
            <ToolbarDropdown
              label={`Actions for ${r.title}`}
              trigger={<IconDots size={14} stroke={1.75} aria-hidden />}
              hideChevron
              hint={{ title: "Actions" }}
              triggerClassName={styles.rowMenuBtn}
            >
              <DropdownItem icon={<IconExternalLink size={14} stroke={1.75} aria-hidden />} label="Open" onClick={() => openNote(r)} />
              {canEdit(r.authorId) && (
                <DropdownItem icon={<IconPencil size={14} stroke={1.75} aria-hidden />} label="Edit" onClick={() => openNote(r, true)} />
              )}
              <DropdownItem
                icon={<IconDownload size={14} stroke={1.75} aria-hidden />}
                label="Export as Markdown"
                onClick={() => exportRow(r)}
              />
              {canEdit(r.authorId) && (
                <DropdownItem
                  icon={<IconShare size={14} stroke={1.75} aria-hidden />}
                  label="Share"
                  onClick={() => shareRow(r)}
                />
              )}
              {canEdit(r.authorId) && (
                <DropdownItem icon={<IconTrash size={14} stroke={1.75} aria-hidden />} label="Delete" onClick={() => deleteRow(r)} />
              )}
            </ToolbarDropdown>
          </ActionsCell>
        ),
      },
    ],
    [entityTypeChoices, canEdit, openNote, exportRow, deleteRow, shareRow],
  );

  const allLoading = isLoading || entityNotesLoading || telemetryNotesLoading;

  // A note, or the new-note editor, takes the place of the list, as a prompt does in Settings > AI Configuration.
  if (creating) {
    return (
      <div className={styles.browser}>
        <NoteViewer
          title=""
          content=""
          showPin
          startInEdit
          submitLabel="Create"
          onSave={handleCreate}
          onClose={() => setCreating(false)}
        />
      </div>
    );
  }
  if (openRow) {
    return (
      <div className={styles.browser}>
        <NoteViewer key={openRow.key} {...viewerProps(openRow)} startEditing={editKey === openRow.key} onClose={closeNote} />
      </div>
    );
  }

  return (
    <div className={styles.browser}>
      <PageHeader
        title="Notes"
        count={
          selectedIds.size > 0
            ? `${selectedIds.size.toLocaleString()} selected`
            : allLoading
              ? undefined
              : `${rows.length.toLocaleString()} ${rows.length === 1 ? "note" : "notes"}`
        }
        actions={
          <>
            <span ref={setTableControlsSlot} className={workbench.tableControlsSlot} />
            {selectedIds.size > 0 && (
              <>
                <button className={workbench.btn} onClick={exportSelected}>
                  Export selected
                </button>
                {canDeleteSelected && (
                  <button className={`${workbench.btn} ${workbench.btnDanger}`} onClick={() => void deleteSelected()}>
                    Delete selected
                  </button>
                )}
              </>
            )}
            <button className={`${workbench.btn} ${workbench.btnPrimary}`} onClick={() => setCreating(true)}>
              <IconPlus size={14} stroke={2} aria-hidden /> New
            </button>
          </>
        }
        controls={
          <input
            className={workbench.searchInput}
            type="text"
            placeholder="Search notes…"
            aria-label="Search notes"
            value={search}
            onChange={(e) => handleSearchChange(e.target.value)}
          />
        }
      />

      <div className={styles.tablePane}>
        <DataTable<NoteRow>
          tableId="notes"
          columns={columns}
          rows={rows}
          getRowId={(r) => r.key}
          onRowClick={(r) => openNote(r)}
          selectable
          selectedIds={selectedIds}
          onSelectionChange={(ids) => setSelectedIds(new Set(ids))}
          activeRowId={openKey}
          isLoading={allLoading}
          noun="note"
          barSlot={tableControlsSlot}
          barButtonClassName={workbench.btn}
          topBorder
          emptyMessage="No notes match these filters."
          emptyState={
            <div className={styles.empty}>
              {debouncedSearch ? "No notes match your search." : "No notes yet. Use New to write one."}
            </div>
          }
        />
      </div>

    </div>
  );
}
