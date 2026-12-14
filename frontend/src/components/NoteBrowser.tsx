import { IconPlus } from "@tabler/icons-react";
import { useState, useMemo, useCallback, useEffect, useRef } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  useNotes,
  useDeleteNote,
  useUpdateNote,
  useCreateNote,
} from "@/hooks/useNotes";
import {
  useAllEntityNotes,
  useDeleteEntityNote,
  useUpdateEntityNote,
} from "@/hooks/useEntityNotes";
import {
  useAllTelemetryNotes,
  useDeleteTelemetryNote,
  useUpdateTelemetryNote,
} from "@/hooks/useTelemetrySources";
import { useUIStore } from "@/stores/uiStore";
import { useIntelStore } from "@/stores/intelStore";
import { useAuthStore } from "@/stores/authStore";
import { NoteCard } from "./NoteCard";
import type { Note, EntityNote, TelemetrySourceNote } from "@/api/types";
import type { InlineNoteSubmit } from "./InlineNoteEditor";
import { useUndoableDelete } from "@/hooks/useUndoableDelete";
import { formatDate } from "@/utils/formatDate";
import styles from "./NoteBrowser.module.css";
import workbench from "@/pages/WorkbenchPage.module.css";
import { PageHeader, Select } from "./primitives";
import { AsyncStateLoading } from "@/components/AsyncState";

type UnifiedNote =
  | { kind: "note"; data: Note }
  | { kind: "entity"; data: EntityNote }
  | { kind: "telemetry"; data: TelemetrySourceNote };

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

const ENTITY_TYPE_LABELS: Record<string, string> = {
  threat_actor: "Threat Actor",
  malware: "Malware",
  cve: "CVE",
  ttp: "TTP",
  campaign: "Campaign",
  vendor: "Vendor",
  product: "Product",
};

const ENTITY_PROFILE_ROUTES: Record<string, string> = {
  threat_actor: "/workbench/threat_actor",
  malware: "/workbench/malware",
  cve: "/workbench/cve",
  ttp: "/workbench/ttp",
  campaign: "/workbench/campaign",
  vendor: "/workbench/vendor",
  product: "/workbench/product",
};

type SourceFilter = "all" | "notes_only" | "entity_only" | "telemetry_only" | "pinned";

export function NoteBrowser() {
  const [creating, setCreating] = useState(false);
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  // ?create=true (the "Create note" command) opens the new-note editor, then the param is removed so a reload doesn't reopen it.
  useEffect(() => {
    if (searchParams.get("create") !== "true") return;
    setCreating(true);
    const next = new URLSearchParams(searchParams);
    next.delete("create");
    setSearchParams(next, { replace: true });
  }, [searchParams, setSearchParams]);

  // Filter state
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>("all");
  const [entityTypeFilter, setEntityTypeFilter] = useState("");

  // Debounce search — send to server after 300ms of inactivity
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

  // A note opened from global search lands here with its title as the filter,
  // since the browser has no per-note route to deep-link to.
  const pendingNoteSearch = useUIStore((s) => s.pendingNoteSearch);
  const clearPendingNoteSearch = useUIStore((s) => s.clearPendingNoteSearch);
  useEffect(() => {
    if (pendingNoteSearch == null) return;
    setSearch(pendingNoteSearch);
    setDebouncedSearch(pendingNoteSearch);
    setSourceFilter("all");
    setEntityTypeFilter("");
    clearPendingNoteSearch();
  }, [pendingNoteSearch, clearPendingNoteSearch]);

  const showNotes = sourceFilter === "all" || sourceFilter === "notes_only" || sourceFilter === "pinned";
  const showEntity = sourceFilter === "all" || sourceFilter === "entity_only";
  // Telemetry notes have no entity type, so an entity-type filter leaves them out.
  const showTelemetry = (sourceFilter === "all" && !entityTypeFilter) || sourceFilter === "telemetry_only";

  // Fetch regular notes (server-side search)
  const { data, isLoading } = useNotes(
    showNotes
      ? {
          is_pinned: sourceFilter === "pinned" ? true : undefined,
          q: debouncedSearch || undefined,
          limit: 200,
        }
      : { limit: 0 },
  );

  // Fetch entity notes (server-side search + filters)
  const { data: entityNotesData, isLoading: entityNotesLoading } =
    useAllEntityNotes(
      showEntity
        ? {
            q: debouncedSearch || undefined,
            entity_type: entityTypeFilter || undefined,
            limit: 200,
          }
        : { limit: 0 },
    );

  // Notes and saved links about telemetry sources (shared, like entity notes)
  const { data: telemetryNotesData, isLoading: telemetryNotesLoading } = useAllTelemetryNotes({
    q: debouncedSearch || undefined,
    limit: showTelemetry ? 200 : 0,
  });

  const deleteNote = useDeleteNote();
  const updateNote = useUpdateNote();
  const createNote = useCreateNote();
  const deleteEntityNote = useDeleteEntityNote();
  const updateEntityNote = useUpdateEntityNote();
  const deleteTelemetryNote = useDeleteTelemetryNote();
  const updateTelemetryNote = useUpdateTelemetryNote();
  const undoableDelete = useUndoableDelete();
  // The API only lets the author (or an admin) modify a note
  const currentUser = useAuthStore((s) => s.user);
  const canEdit = (authorId?: string | null) =>
    currentUser?.role === "admin" || (!!authorId && authorId === currentUser?.id);
  const setActiveReaderPanel = useUIStore((s) => s.setActiveReaderPanel);

  // Build unified list
  const unified = useMemo<UnifiedNote[]>(() => {
    const notes = data?.items || [];
    const entityNotes = entityNotesData?.items || [];
    const telemetryNotes = telemetryNotesData?.items || [];
    const noteItems: UnifiedNote[] = showNotes
      ? notes.map((n) => ({ kind: "note" as const, data: n }))
      : [];
    const entityItems: UnifiedNote[] = showEntity
      ? entityNotes.map((en) => ({ kind: "entity" as const, data: en }))
      : [];

    const telemetryItems: UnifiedNote[] = showTelemetry
      ? telemetryNotes.map((tn) => ({ kind: "telemetry" as const, data: tn }))
      : [];

    return [...noteItems, ...entityItems, ...telemetryItems].sort(
      (a, b) =>
        new Date(b.data.updated_at).getTime() -
        new Date(a.data.updated_at).getTime(),
    );
  }, [data, entityNotesData, telemetryNotesData, showNotes, showEntity, showTelemetry]);

  const hasActiveFilters =
    !!debouncedSearch || sourceFilter !== "all" || !!entityTypeFilter;

  const clearFilters = () => {
    setSearch("");
    setDebouncedSearch("");
    setSourceFilter("all");
    setEntityTypeFilter("");
  };

  // The note browser is a workbench page, so an article opens in the workbench's docked reader with its Notes panel showing.
  const openEntry = (entryId: string) => {
    setActiveReaderPanel?.("notes");
    useIntelStore.getState().openWorkbenchReader(entryId);
  };

  const handleCreate = async (d: InlineNoteSubmit) => {
    await createNote.mutateAsync({
      title: d.title || "Untitled Note",
      content_markdown: d.markdown || " ",
      is_pinned: d.isPinned,
    });
  };

  const allLoading = isLoading || entityNotesLoading || (showTelemetry && telemetryNotesLoading);

  return (
    <div className={styles.browser}>
      <PageHeader
        title="Notes"
        count={allLoading ? undefined : unified.length}
        actions={
          <button className={`${workbench.btn} ${workbench.btnPrimary}`} onClick={() => setCreating(true)}>
            <IconPlus size={14} stroke={2} aria-hidden /> New
          </button>
        }
        controls={
          <>
            <input
              className={workbench.searchInput}
              type="text"
              placeholder="Search notes…"
              value={search}
              onChange={(e) => handleSearchChange(e.target.value)}
            />
            <Select
              className={styles.filterSelect}
              value={sourceFilter}
              onChange={(v) => setSourceFilter(v as SourceFilter)}
              aria-label="Note source"
            >
              <option value="all">All notes</option>
              <option value="notes_only">Article notes</option>
              <option value="entity_only">Entity notes</option>
              <option value="telemetry_only">Telemetry source notes</option>
              <option value="pinned">Pinned</option>
            </Select>
            {showEntity && (
              <Select
                className={styles.filterSelect}
                value={entityTypeFilter}
                onChange={setEntityTypeFilter}
                aria-label="Entity type"
              >
                <option value="">All entity types</option>
                {Object.entries(ENTITY_TYPE_LABELS).map(([val, label]) => (
                  <option key={val} value={val}>
                    {label}
                  </option>
                ))}
              </Select>
            )}
            {hasActiveFilters && (
              <button className={workbench.btn} onClick={clearFilters}>
                Clear
              </button>
            )}
          </>
        }
      />

      {allLoading ? (
        <AsyncStateLoading label="Loading notes…" />
      ) : unified.length === 0 && !creating ? (
        <div className={styles.empty}>
          {hasActiveFilters
            ? "No notes match your search."
            : "No notes yet. Use New Note to create one."}
        </div>
      ) : (
        <div className={styles.notesList}>
          {creating && (
            <NoteCard
              content=""
              bodyFormat="html"
              showPin
              startInEdit
              submitLabel="Create"
              onSave={handleCreate}
              onExitCreate={() => setCreating(false)}
            />
          )}

          {unified.map((item) =>
            item.kind === "telemetry" ? (
              <NoteCard
                key={`telemetry-${item.data.id}`}
                title={null}
                content={telemetryMarkdown(item.data)}
                bodyFormat="markdown"
                editorMarkdown={item.data.content || ""}
                author={item.data.username}
                time={formatDate(item.data.updated_at)}
                linkedLabel={`Telemetry source: ${item.data.source_name}`}
                onOpenLinked={() =>
                  navigate(
                    `/workbench/explore?section=telemetry&source=${encodeURIComponent(item.data.source_name)}`,
                  )
                }
                onSave={(d) =>
                  // The editor holds the note text; the link and quote stay as saved.
                  updateTelemetryNote.mutateAsync({ id: item.data.id, content: d.markdown.trim() })
                }
                editable={canEdit(item.data.user_id)}
                onDelete={
                  canEdit(item.data.user_id)
                    ? () =>
                        undoableDelete({
                          label: "Telemetry source note",
                          key: `telemetry-note-${item.data.id}`,
                          onDelete: () => deleteTelemetryNote.mutate(item.data.id),
                        })
                    : undefined
                }
              />
            ) : item.kind === "note" ? (
              <NoteCard
                key={`note-${item.data.id}`}
                title={item.data.title}
                content={item.data.content_html || item.data.content_markdown || ""}
                editorMarkdown={item.data.content_markdown || ""}
                author={item.data.creator_username}
                time={formatDate(item.data.updated_at)}
                isPinned={item.data.is_pinned}
                showPin
                linkedLabel={
                  item.data.entry_title
                    ? `${item.data.feed_title} › ${item.data.entry_title}`
                    : undefined
                }
                onOpenLinked={
                  item.data.entry_id
                    ? () => openEntry(item.data.entry_id as string)
                    : undefined
                }
                onSave={(d) =>
                  updateNote.mutateAsync({
                    noteId: item.data.id,
                    data: {
                      title: d.title || "Untitled Note",
                      content_markdown: d.markdown || " ",
                      is_pinned: d.isPinned,
                    },
                  })
                }
                editable={canEdit(item.data.created_by)}
                onDelete={
                  canEdit(item.data.created_by)
                    ? () =>
                        undoableDelete({
                          label: `Note "${item.data.title}"`,
                          key: `note-${item.data.id}`,
                          onDelete: () => deleteNote.mutate(item.data.id),
                        })
                    : undefined
                }
              />
            ) : (
              <NoteCard
                key={`entity-${item.data.id}`}
                title={item.data.title}
                content={item.data.content}
                bodyFormat="markdown"
                excludeEntityId={item.data.entity_id}
                author={item.data.username}
                time={formatDate(item.data.updated_at)}
                linkedLabel={`${ENTITY_TYPE_LABELS[item.data.entity_type] || item.data.entity_type}${
                  item.data.entity_name ? `: ${item.data.entity_name}` : ""
                }`}
                onOpenLinked={() => {
                  const route = ENTITY_PROFILE_ROUTES[item.data.entity_type];
                  if (route) navigate(`${route}/${item.data.entity_id}`);
                }}
                onSave={(d) =>
                  updateEntityNote.mutateAsync({
                    id: item.data.id,
                    title: d.title || null,
                    content: d.markdown,
                  })
                }
                editable={canEdit(item.data.user_id)}
                onDelete={
                  canEdit(item.data.user_id)
                    ? () =>
                        undoableDelete({
                          label: "Entity note",
                          key: `entity-note-${item.data.id}`,
                          onDelete: () => deleteEntityNote.mutate(item.data.id),
                        })
                    : undefined
                }
              />
            ),
          )}
        </div>
      )}
    </div>
  );
}
