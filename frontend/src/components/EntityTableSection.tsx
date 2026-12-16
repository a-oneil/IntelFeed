import { IconArrowLeft, IconArrowRight, IconCheck, IconDots, IconPlus } from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { toast } from "sonner";
import { useIntelStore, type EntityType } from "@/stores/intelStore";
import { useAuthStore, useIsVisitor } from "@/stores/authStore";
import api from "@/api/client";
import type { EntitySearchResult, PaginatedResponse } from "@/api/types";
import { bulkExportEntityProfiles } from "@/hooks/useExport";
import { useRelationshipSignals, type RelationshipSignals, type RelationshipSignalTop } from "@/hooks/useRelationships";
import { useContextColumns, useContextValues, type ContextColumn } from "@/hooks/useEntityContext";
import { useDeleteEntity, MERGEABLE_ENTITY_TYPES } from "@/hooks/useEntityProfile";
import { useDenyObservable } from "@/hooks/useIntelligence";
import { EntityMergeSelectionModal, type MergeSelectionEntity } from "@/components/EntityMergeSelectionModal";
import { isCreatableEntityType } from "@/components/CreateEntityPanel";
import { EntityRowActionsCell } from "@/components/entityProfile/EntityActionsMenu";
import { useTechniqueCoverage } from "@/hooks/useDetectionRules";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { DataTable, type DataTableColumn, type SortDir } from "@/components/table/DataTable";
import { PageHeader } from "@/components/primitives";
import table from "@/components/table/DataTable.module.css";
import styles from "@/pages/WorkbenchPage.module.css";
import { confirmDialog } from "@/utils/dialog";

// Re-exported so entity column definitions can live next to the sections that use them without importing the table module directly.
export type { DataTableColumn as ColumnDef, SortDir };

const relLabel = (t: RelationshipSignalTop) =>
  `${t.direction === "outbound" ? "→" : "←"} ${t.verb.replace(/_/g, " ")} ${t.other_label ?? t.other_type}` +
  (t.confidence === "confirmed" ? " (confirmed)" : "");

/** The top relationship as shown in its cell: direction and confirmed status as icons, ahead of the text. The tooltip and the CSV export use relLabel's text. */
function RelCell({ top }: { top: RelationshipSignalTop }) {
  const Direction = top.direction === "outbound" ? IconArrowRight : IconArrowLeft;
  return (
    <>
      <Direction size={12} stroke={2} role="img" aria-label={top.direction === "outbound" ? "outgoing" : "incoming"} />
      {/* Before the text, so the column's ellipsis never cuts it off. */}
      {top.confidence === "confirmed" && <IconCheck size={12} stroke={2} role="img" aria-label="confirmed" />}{" "}
      {top.verb.replace(/_/g, " ")} {top.other_label ?? top.other_type}
    </>
  );
}

function linkedCellTitle(sig: RelationshipSignals): string {
  return sig.top.map(relLabel).join("\n");
}

/** Gaps sort to the top: no rule > library only > covered. */
const COVERAGE_RANK: Record<string, number> = { no_rule: 3, library_only: 2, covered: 1 };
const COVERAGE_LABEL: Record<string, string> = {
  no_rule: "no rule",
  library_only: "library",
  covered: "covered",
};
const COVERAGE_TIP: Record<string, string> = {
  no_rule: "No detection rule references this technique",
  library_only: "Rules exist, but their required data sources are not in your telemetry inventory",
  covered: "A non-draft rule covers this technique and its data sources are satisfiable",
};

const PAGE_SIZE = 100;

const CONTEXT_FILTER_HELP =
  "Filter: text matches anywhere (any item of a list). >N, <N, =N compare numbers, or list length; " +
  "other values compare as text, so >2025-06 works on dates. * has a value, ! has none. " +
  "Sorting puts blanks last.";

function contextCell(value: unknown, display: ContextColumn["display"]): ReactNode {
  if (value === undefined || value === null || (Array.isArray(value) && value.length === 0)) {
    return <span className={table.zero}>·</span>;
  }
  if (typeof value === "number") return <span className={table.count}>{value.toLocaleString()}</span>;
  const text = Array.isArray(value)
    ? value.join(", ")
    : typeof value === "boolean"
      ? value ? "yes" : "no"
      : String(value);
  if (display === "badge") return <span className={table.chip} title={text}>{text}</span>;
  return <span className={`${styles.entityMeta} ${table.ellipsis}`} title={text}>{text}</span>;
}

interface EntityTableSectionProps<T> {
  title: string;
  entityType: EntityType;
  columns: DataTableColumn<T>[];
  queryKey: string;
  endpoint: string;
  /** Must name a column the endpoint accepts as `sort_by` */
  defaultSort: { key: string; dir: SortDir };
  emptyTitle: string;
  emptyDesc: string;
  getId: (item: T) => string;
  getLabel?: (item: T) => string;
  /** Extra header controls (e.g. Find Duplicates) */
  filters?: ReactNode;
  extraQueryParams?: Record<string, unknown>;
  noun: string;
  nounPlural?: string;
}

export function EntityTableSection<T>({
  title,
  entityType,
  columns,
  queryKey,
  endpoint,
  defaultSort,
  emptyTitle,
  emptyDesc,
  getId,
  getLabel,
  filters,
  extraQueryParams,
  noun,
  nounPlural,
}: EntityTableSectionProps<T>) {
  const [sort, setSort] = useState<{ key: string; dir: SortDir }>(defaultSort);
  const [serverFilters, setServerFilters] = useState<Record<string, string>>({});
  const selectEntity = useIntelStore((s) => s.selectEntity);
  // Gated because CreateEntityPanel does not cover every EntityType (observables are promoted from articles, CWEs come from the catalog); without the gate the button opened a Threat Actor form for those types.
  const openCreateEntity = useIntelStore((s) => s.openCreateEntity);
  const canCreate = isCreatableEntityType(entityType);
  const isMobile = useIsMobile();
  // Mobile: header actions (export, filters) go behind a ⋯ menu so the section header stays a single pinned row.
  const [actionsOpen, setActionsOpen] = useState(false);
  // DataTable portals its Clear filters / Columns buttons here, so the table has no bar of its own above the column headers.
  const [tableControlsSlot, setTableControlsSlot] = useState<HTMLSpanElement | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const scrollRestoredRef = useRef(false);

  // Callers pass these as inline arrows, so keep a stable identity: they feed memoized columns and the batched relationship-signals request.
  const accessorsRef = useRef({ getId, getLabel });
  accessorsRef.current = { getId, getLabel };
  const rowId = useCallback((item: T) => accessorsRef.current.getId(item), []);

  const scrollKey = `${entityType}:${sort.key}:${sort.dir}:${JSON.stringify(extraQueryParams ?? {})}`;

  const { data, isLoading, isError, error, fetchNextPage, hasNextPage, isFetchingNextPage } = useInfiniteQuery({
    queryKey: [queryKey, sort, serverFilters, extraQueryParams],
    queryFn: async ({ pageParam = 0 }) => {
      const { data } = await api.get<PaginatedResponse<T>>(endpoint, {
        params: {
          limit: PAGE_SIZE,
          offset: pageParam,
          sort_by: sort.key,
          sort_order: sort.dir,
          ...serverFilters,
          ...extraQueryParams,
        },
      });
      return data;
    },
    initialPageParam: 0,
    getNextPageParam: (lastPage) =>
      lastPage.has_more ? lastPage.offset + lastPage.limit : undefined,
  });

  const items = useMemo(() => data?.pages.flatMap((p) => p.items) ?? [], [data]);
  const total = data?.pages[0]?.total ?? 0;
  // Per page, for the batched per-row lookups: each page is requested once.
  const pageIds = useMemo(() => data?.pages.map((p) => p.items.map(rowId)) ?? [], [data, rowId]);

  // --- Markdown export (selected rows or all-of-type) ---
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [exportingAll, setExportingAll] = useState(false);
  const [exportingSelected, setExportingSelected] = useState(false);

  const handleExportAll = async () => {
    setExportingAll(true);
    try {
      await bulkExportEntityProfiles({ entityType, all: true });
      toast.success(`Exported ${title} profiles`);
    } catch {
      toast.error("Export failed");
    } finally {
      setExportingAll(false);
    }
  };

  const deleteEntity = useDeleteEntity();
  const [deletingSelected, setDeletingSelected] = useState(false);
  const [tombstoningSelected, setTombstoningSelected] = useState(false);
  const denyObservable = useDenyObservable();
  const [mergeSelectionOpen, setMergeSelectionOpen] = useState(false);

  // Merging combines N profiles into one, so it needs two or more checked rows of a type the merge engine supports, and merge is an admin-only endpoint.
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");
  // A visitor can only browse: no create/export/delete, no selection, and no rule coverage (detection is signed-in only).
  const isVisitor = useIsVisitor();
  const canMergeSelection =
    isAdmin &&
    MERGEABLE_ENTITY_TYPES.includes(entityType as (typeof MERGEABLE_ENTITY_TYPES)[number]) &&
    selectedIds.size >= 2;

  // Observables get a "Never capture" (tombstone) action beside delete; denying is an admin endpoint.
  const canTombstone = isAdmin && entityType === "observable" && selectedIds.size > 0;

  // The checked rows as merge candidates, in table order. Selection only ever holds loaded rows, so every id resolves.
  const selectedForMerge = useMemo<MergeSelectionEntity[]>(
    () =>
      items
        .filter((item) => selectedIds.has(rowId(item)))
        .map((item) => {
          const row = item as { aliases?: string[] | null; article_count?: number | null };
          return {
            id: rowId(item),
            name: accessorsRef.current.getLabel?.(item) ?? rowId(item),
            aliases: row.aliases,
            article_count: row.article_count,
          };
        }),
    [items, selectedIds, rowId]
  );

  // Runs five at a time so a large selection doesn't open a hundred simultaneous requests.
  const runOnSelection = async (ids: string[], run: (id: string) => Promise<unknown>) => {
    let failed = 0;
    for (let i = 0; i < ids.length; i += 5) {
      const results = await Promise.allSettled(ids.slice(i, i + 5).map(run));
      failed += results.filter((r) => r.status === "rejected").length;
    }
    return failed;
  };

  const reportBulk = (verb: string, ids: string[], failed: number, word: string) => {
    setSelectedIds(new Set());
    if (failed === 0) toast.success(`${verb} ${ids.length} ${word}`);
    else if (failed === ids.length) toast.error(`Couldn't ${verb.toLowerCase()} ${failed} ${word}`);
    else toast.warning(`${verb} ${ids.length - failed} of ${ids.length}. ${failed} failed.`);
  };

  // Bulk delete skips the single-row undo window — a confirm is the guard.
  const handleDeleteSelected = async () => {
    const ids = [...selectedIds];
    if (ids.length === 0) return;
    const word = ids.length === 1 ? noun : (nounPlural ?? `${noun}s`);
    const message =
      entityType === "observable"
        ? `Delete ${ids.length} ${word}? Their sightings and relationships are deleted with them. A future article can capture the values again; use "Never capture" to stop that. This cannot be undone.`
        : `Delete ${ids.length} ${word}? Their entry links and relationships are deleted with them. This cannot be undone.`;
    if (!(await confirmDialog({ title: `Delete ${word}`, message, confirmLabel: "Delete", destructive: true }))) return;
    setDeletingSelected(true);
    const failed = await runOnSelection(ids, (id) => deleteEntity(entityType, id));
    setDeletingSelected(false);
    reportBulk("Deleted", ids, failed, word);
  };

  // Observables only: tombstone the selection. Keeps every row but stops its value from being captured again, which a delete deliberately does not do.
  const handleTombstoneSelected = async () => {
    const ids = [...selectedIds];
    if (ids.length === 0) return;
    const word = ids.length === 1 ? noun : (nounPlural ?? `${noun}s`);
    if (
      !(await confirmDialog({
        title: "Never capture these values",
        message: `Never capture ${ids.length} ${word}? The values will not be captured again and are removed from outbound feeds. The rows and their sightings are kept as history.`,
        confirmLabel: "Never capture",
        destructive: true,
      }))
    )
      return;
    setTombstoningSelected(true);
    const failed = await runOnSelection(ids, (id) => denyObservable.mutateAsync(id));
    setTombstoningSelected(false);
    reportBulk("Tombstoned", ids, failed, word);
  };

  const handleExportSelected = async () => {
    if (selectedIds.size === 0) return;
    setExportingSelected(true);
    try {
      await bulkExportEntityProfiles({ entityType, entityIds: [...selectedIds] });
      toast.success(`Exported ${selectedIds.size} profile${selectedIds.size === 1 ? "" : "s"}`);
      setSelectedIds(new Set());
    } catch {
      toast.error("Export failed");
    } finally {
      setExportingSelected(false);
    }
  };

  // Batched relationship signals for the "Linked" / "Top link" columns (one request per loaded page of rows, cached a minute).
  const signals = useRelationshipSignals(entityType, pageIds);

  // Telemetry-aware rule coverage, batched the same way. Only TTP rows carry technique IDs, so every other table passes an empty list and the query stays disabled; the hook must still be called unconditionally.
  const techniqueIds = useMemo(
    () =>
      entityType === "ttp" && !isVisitor
        ? items.map((i) => (i as { technique_id?: string }).technique_id ?? "").filter(Boolean)
        : [],
    [entityType, items, isVisitor]
  );
  const { data: coverage } = useTechniqueCoverage(techniqueIds);
  const coverageOf = useCallback(
    (item: T) => coverage?.techniques?.[(item as { technique_id?: string }).technique_id ?? ""],
    [coverage]
  );

  // Enrichment values as columns, one per source output the type has (hidden until picked in the Columns menu). Sorted and filtered on the server.
  const { data: contextColumns } = useContextColumns(entityType);
  const contextValues = useContextValues(entityType, pageIds, !!contextColumns?.length);
  const contextDefs = useMemo<DataTableColumn<T>[]>(() => {
    const cols = contextColumns ?? [];
    const labelCount = new Map<string, number>();
    for (const c of cols) labelCount.set(c.label, (labelCount.get(c.label) ?? 0) + 1);
    return cols.map((c) => ({
      key: c.id,
      // Two sources can both say "Country": name the source when they collide.
      label: (labelCount.get(c.label) ?? 0) > 1 ? `${c.label} (${c.source_label})` : c.label,
      width: c.display === "chips" ? 180 : 120,
      minWidth: 70,
      hideable: true,
      defaultHidden: true,
      serverSort: true,
      serverText: true,
      hint: { title: c.label, body: `From ${c.source_label}.`, aside: CONTEXT_FILTER_HELP },
      render: (item: T) => contextCell(contextValues?.[rowId(item)]?.[c.id], c.display),
    }));
  }, [contextColumns, contextValues, rowId]);

  // These columns are appended rather than declared per entity type: every entity has relationships, and coverage comes from one shared batched hook.
  const allColumns = useMemo<DataTableColumn<T>[]>(
    () => [
      ...columns,
      ...contextDefs,
      ...(entityType === "ttp" && !isVisitor
        ? ([
            {
              key: "coverage",
              label: "Coverage",
              width: 100,
              minWidth: 80,
              hideable: true,
              sortValue: (item: T) => COVERAGE_RANK[coverageOf(item)?.status ?? ""] ?? 0,
              choices: [
                { value: "all", label: "Any" },
                { value: "no_rule", label: "No rule" },
                { value: "library_only", label: "Library only" },
                { value: "covered", label: "Covered" },
              ],
              choiceMatch: (item: T, v: string) => coverageOf(item)?.status === v,
              render: (item: T) => {
                const info = coverageOf(item);
                if (!info) return <span className={table.zero}>·</span>;
                const cls =
                  info.status === "no_rule"
                    ? table.chipCritical
                    : info.status === "library_only"
                      ? table.chipMedium
                      : table.chipLow;
                const missing = info.missing_data_sources?.length
                  ? `\nMissing: ${info.missing_data_sources.join(", ")}`
                  : "";
                return (
                  <span
                    className={`${table.chip} ${cls}`}
                    title={`${COVERAGE_TIP[info.status] ?? ""}${missing}`}
                  >
                    {COVERAGE_LABEL[info.status] ?? info.status}
                  </span>
                );
              },
            },
            {
              key: "rule_count",
              label: "Rules",
              width: 70,
              minWidth: 56,
              hideable: true,
              defaultHidden: true,
              numValue: (item: T) => coverageOf(item)?.rule_count ?? 0,
              render: (item: T) => {
                const info = coverageOf(item);
                if (!info?.rule_count) return <span className={table.zero}>·</span>;
                return (
                  <span
                    className={`${table.count} ${table.rule}`}
                    title={`${info.rule_count} rule${info.rule_count === 1 ? "" : "s"} reference this technique. ${info.satisfiable_rule_count} can be satisfied by your telemetry.`}
                  >
                    {info.rule_count}
                    {info.satisfiable_rule_count !== info.rule_count && (
                      <span className={table.muted}> / {info.satisfiable_rule_count}</span>
                    )}
                  </span>
                );
              },
            },
          ] as DataTableColumn<T>[])
        : []),
      {
        key: "linked_count",
        label: "Linked",
        width: 70,
        minWidth: 56,
        hideable: true,
        serverSort: true,
        render: (item: T) => {
          const sig = signals?.[rowId(item)];
          return sig?.count ? (
            <span className={table.count} title={linkedCellTitle(sig)}>{sig.count}</span>
          ) : (
            <span className={table.zero}>·</span>
          );
        },
      },
      {
        key: "top_link",
        label: "Top link",
        width: 200,
        minWidth: 110,
        hideable: true,
        defaultHidden: true,
        textValue: (item: T) => (signals?.[rowId(item)]?.top ?? []).map(relLabel).join(", "),
        render: (item: T) => {
          const sig = signals?.[rowId(item)];
          const top = sig?.top?.[0];
          if (!top) return <span className={table.zero}>·</span>;
          return (
            <span className={`${styles.entityMeta} ${table.ellipsis}`} title={linkedCellTitle(sig!)}>
              <RelCell top={top} />
            </span>
          );
        },
      },
      {
        // The profile's ⋯ menu, per row: edit, convert, merge, watch, delete.
        key: "actions",
        label: "",
        width: 40,
        minWidth: 36,
        sticky: "right",
        render: (item: T) => (
          <EntityRowActionsCell
            entityType={entityType}
            entityId={rowId(item)}
            displayName={accessorsRef.current.getLabel?.(item) ?? rowId(item)}
            entity={item as unknown as EntitySearchResult}
          />
        ),
      },
    ],
    [columns, contextDefs, signals, rowId, entityType, coverageOf, isVisitor]
  );

  const onSelectionChange = useCallback((next: string[]) => setSelectedIds(new Set(next)), []);
  const onServerFiltersChange = useCallback((f: Record<string, string>) => setServerFilters(f), []);
  const onRowClick = useCallback(
    (item: T) => {
      const { getId: id, getLabel: label } = accessorsRef.current;
      selectEntity(entityType, id(item), label?.(item));
    },
    [selectEntity, entityType]
  );

  // Save scroll position (throttled via rAF) and restore it once per sort/filter combination, so returning from an entity profile lands where you left off.
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    let rafId: number | null = null;
    const save = () => {
      if (el.scrollTop > 0) useIntelStore.getState().setTableScrollPosition(scrollKey, el.scrollTop);
    };
    const onScroll = () => {
      if (rafId !== null) return;
      rafId = requestAnimationFrame(() => {
        rafId = null;
        save();
      });
    };
    el.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      el.removeEventListener("scroll", onScroll);
      // Flush any pending rAF synchronously before the DOM is torn down so the last scroll position survives the unmount (e.g. user scrolls then immediately clicks a row).
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        save();
      }
    };
  }, [scrollKey]);

  useEffect(() => {
    if (scrollRestoredRef.current || isLoading || items.length === 0) return;
    const el = scrollRef.current;
    if (!el) return;
    const saved = useIntelStore.getState().tableScrollPositions[scrollKey] ?? 0;
    if (saved > 0) el.scrollTop = saved;
    scrollRestoredRef.current = true;
  }, [isLoading, items.length, scrollKey]);

  return (
    <>
      <PageHeader
        title={title}
        count={
          selectedIds.size > 0
            ? `${selectedIds.size.toLocaleString()} selected`
            : isLoading || isError
              ? undefined
              : `${total.toLocaleString()} ${total === 1 ? noun : (nounPlural ?? `${noun}s`)}`
        }
        actions={
          <>
          <span ref={setTableControlsSlot} className={styles.tableControlsSlot} />
          {isVisitor ? null : isMobile ? (
            <>
              <button
                className={styles.headerActionsBtn}
                onClick={() => setActionsOpen((v) => !v)}
                aria-label={`${title} actions`}
                aria-expanded={actionsOpen}
              >
                <IconDots size={14} stroke={1.75} aria-hidden />
              </button>
              {actionsOpen && (
                <>
                  <div className={styles.headerActionsBackdrop} onClick={() => setActionsOpen(false)} />
                  <div className={styles.headerActionsMenu}>
                    {selectedIds.size > 0 && (
                      <>
                        <button className={styles.btn} disabled={exportingSelected} onClick={handleExportSelected}>
                          {exportingSelected ? "Exporting…" : `Export selected (${selectedIds.size})`}
                        </button>
                        {canMergeSelection && (
                          <button
                            className={styles.btn}
                            onClick={() => {
                              setActionsOpen(false);
                              setMergeSelectionOpen(true);
                            }}
                          >
                            {`Merge selected (${selectedIds.size})`}
                          </button>
                        )}
                        {canTombstone && (
                          <button
                            className={styles.btn}
                            disabled={tombstoningSelected}
                            onClick={handleTombstoneSelected}
                            title="Never capture or export these values again."
                          >
                            {tombstoningSelected ? "Tombstoning…" : `Never capture (${selectedIds.size})`}
                          </button>
                        )}
                        <button
                          className={`${styles.btn} ${styles.btnDanger}`}
                          disabled={deletingSelected}
                          onClick={handleDeleteSelected}
                        >
                          {deletingSelected ? "Deleting…" : `Delete selected (${selectedIds.size})`}
                        </button>
                        <button className={styles.btn} onClick={() => setSelectedIds(new Set())}>
                          Clear selection
                        </button>
                      </>
                    )}
                    <button
                      className={styles.btn}
                      disabled={exportingAll}
                      onClick={handleExportAll}
                      title="Export every profile of this type as Markdown"
                    >
                      {exportingAll ? "Exporting…" : "Export all"}
                    </button>
                    {filters}
                    <button
                      className={`${styles.btn} ${styles.btnPrimary}`}
                      onClick={() => { setActionsOpen(false); openCreateEntity(entityType); }}
                    >
                      <IconPlus size={14} stroke={2} aria-hidden /> Create Entity
                    </button>
                  </div>
                </>
              )}
            </>
          ) : (
            <>
              {selectedIds.size > 0 && (
                <>
                  <button className={styles.btn} disabled={exportingSelected} onClick={handleExportSelected}>
                    {exportingSelected ? "Exporting…" : "Export selected"}
                  </button>
                  {canMergeSelection && (
                    <button className={styles.btn} onClick={() => setMergeSelectionOpen(true)}>
                      Merge selected
                    </button>
                  )}
                  {canTombstone && (
                    <button
                      className={styles.btn}
                      disabled={tombstoningSelected}
                      onClick={handleTombstoneSelected}
                      title="Never capture or export these values again."
                    >
                      {tombstoningSelected ? "Tombstoning…" : "Never capture"}
                    </button>
                  )}
                  <button
                    className={`${styles.btn} ${styles.btnDanger}`}
                    disabled={deletingSelected}
                    onClick={handleDeleteSelected}
                  >
                    {deletingSelected ? "Deleting…" : "Delete selected"}
                  </button>
                  <button className={styles.btn} onClick={() => setSelectedIds(new Set())}>
                    Clear
                  </button>
                </>
              )}
              <button
                className={styles.btn}
                disabled={exportingAll}
                onClick={handleExportAll}
                title="Export every profile of this type as Markdown"
              >
                {exportingAll ? "Exporting…" : "Export all"}
              </button>
              {filters}
              {canCreate && (
                <button
                  className={`${styles.btn} ${styles.btnPrimary}`}
                  onClick={() => openCreateEntity(entityType)}
                  title={`Create a new ${noun ?? "entity"}`}
                >
                  <IconPlus size={14} stroke={2} aria-hidden /> Create Entity
                </button>
              )}
            </>
          )}
          </>
        }
      />
      {mergeSelectionOpen && selectedForMerge.length >= 2 && (
        <EntityMergeSelectionModal
          entityType={entityType}
          entities={selectedForMerge}
          onClose={() => setMergeSelectionOpen(false)}
          onMerged={() => setSelectedIds(new Set())}
        />
      )}
      <DataTable<T>
        tableId={`entity:${entityType}`}
        columns={allColumns}
        rows={items}
        getRowId={rowId}
        onRowClick={onRowClick}
        selectable={!isVisitor}
        selectedIds={selectedIds}
        onSelectionChange={onSelectionChange}
        sort={sort}
        onSortChange={setSort}
        onServerFiltersChange={onServerFiltersChange}
        isLoading={isLoading}
        hasNextPage={hasNextPage}
        isFetchingNextPage={isFetchingNextPage}
        fetchNextPage={fetchNextPage}
        totalCount={total}
        noun={noun}
        nounPlural={nounPlural}
        scrollRef={scrollRef}
        barSlot={tableControlsSlot}
        barButtonClassName={styles.btn}
        topBorder
        emptyState={
          isError ? (
            // A failed request is not an empty table: showing "No X yet" on a 4xx made an unsupported sort key look like missing data.
            <div className={styles.emptyState}>
              <div className={styles.emptyTitle}>Couldn't load {nounPlural ?? `${noun}s`}</div>
              <div className={styles.emptyDesc}>
                {(error as { response?: { data?: { error?: { message?: string }; detail?: string } } })?.response
                  ?.data?.error?.message ??
                  (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
                  (error instanceof Error ? error.message : "Request failed")}
              </div>
            </div>
          ) : (
            <div className={styles.emptyState}>
              <div className={styles.emptyTitle}>{emptyTitle}</div>
              <div className={styles.emptyDesc}>{emptyDesc}</div>
            </div>
          )
        }
      />
    </>
  );
}
