import { useInfiniteQuery, useMutation, useQueryClient, keepPreviousData, type QueryClient } from "@tanstack/react-query";
import { currentReadingPrefs, useReadingPrefs } from "@/hooks/useReadingPrefs";
import { useCallback, useMemo } from "react";
import api from "@/api/client";
import { isVisitorNow, useIsVisitor } from "@/stores/authStore";
import { useUIStore } from "@/stores/uiStore";
import type {
  CursorPaginatedResponse,
  Entry,
  EntryDetail,
  ReadingListResponse,
  TranslateEntryResponse,
  UnifiedSearchResponse,
} from "@/api/types";
import { useQuery } from "@tanstack/react-query";
import { toast } from "sonner";

/** Caches built from read state outside the ["entries"] lists: the priority unread badge, the thread lists with their unread counts, and the open story page. Anything that changes read state must refresh these too, or a marked story keeps its unread count. */
function invalidateQueueCaches(queryClient: QueryClient) {
  queryClient.invalidateQueries({ queryKey: ["priority-unread-count"] });
  queryClient.invalidateQueries({ queryKey: ["threads"] });
  // The open story page lists its unread articles, so it has to follow read state too, or it disagrees with its own row until its cache ages out.
  queryClient.invalidateQueries({ queryKey: ["thread"] });
}

/**
 * Debounced read-state reconcile. Mark-read/unread fires on every article opened (and on scroll with markReadOnScroll), and the optimistic update has already put the new state on screen, so the refetch that reconciles with the server waits until the clicking stops. Otherwise each click refetches every loaded list page, the sidebar's five counts, the list's total count and the feeds, and quickly clicking through a dozen articles queues hundreds of requests on the API.
 *
 * The timer is module-level: every component that marks entries read shares one reconcile.
 */
let reconcileTimer: ReturnType<typeof setTimeout> | undefined;

function useDebouncedReadReconcile(delayMs = 1500) {
  const queryClient = useQueryClient();
  return useCallback(() => {
    clearTimeout(reconcileTimer);
    reconcileTimer = setTimeout(() => {
      queryClient.invalidateQueries({ queryKey: ["entries"] });
      queryClient.invalidateQueries({ queryKey: ["entries-count"] });
      queryClient.invalidateQueries({ queryKey: ["entry"] });
      queryClient.invalidateQueries({ queryKey: ["feeds"] });
      invalidateQueueCaches(queryClient);
    }, delayMs);
  }, [queryClient, delayMs]);
}

interface EntryFilters {
  feed_id?: string;
  category_id?: string;
  is_read?: boolean;
  include_stale?: boolean;
  is_starred?: boolean;
  is_bookmarked?: boolean;
  watched?: boolean;
  content_type?: string;
  change_type?: string;
  since?: string;
  before?: string;
  country_id?: string;
  country_role?: string;
  saved_search_id?: string;
  campaign_id?: string;
  /** Only entries mentioning a CVE in CISA KEV or under active exploitation. */
  exploited_cves?: boolean;
  /** With entity_id: keep only entries linked to that entity. */
  entity_type?: string;
  entity_id?: string;
  /** Only entries whose targeted sector matches this slug. */
  sector?: string;
  sort?: string;
  dedup?: boolean;
}

export function useEntries(filters: EntryFilters, { enabled = true }: { enabled?: boolean } = {}) {
  return useInfiniteQuery({
    enabled,
    queryKey: ["entries", filters],
    queryFn: async ({ pageParam }) => {
      const params: Record<string, string | boolean | undefined> = {
        ...filters,
        limit: String(currentReadingPrefs().entries_per_page),
      };
      if (pageParam) {
        params.cursor = pageParam;
      }
      const res = await api.get<CursorPaginatedResponse<Entry>>("/entries", { params });
      return res.data;
    },
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (lastPage) => lastPage.next_cursor ?? undefined,
  });
}

/** Second element of the reading list's query key, under `["entries"]`. Its pages hold rows (an article or a story), not bare articles. */
const READING_LIST_KEY = "reading-list";

/**
 * The reader's main list: every feed's articles with open stories among them, assembled by the server. A story is one row and its articles are withheld on every page, so nothing here folds or filters.
 *
 * `sort` is by date, title or read time (a story sorts by its newest article, its own title, or the read time of all its articles), or "priority": the ranked queue first (section "ranked", grouped by local day), then every article the queue does not hold, newest first (section "rest"). The first page carries the list's row count (`total`, date sorts) or, under priority, each day's counts (`days`).
 */
export function useReadingList({
  enabled = true,
  sort,
  unreadOnly,
  excludeThreadIds = [],
  priorityFloor = null,
}: {
  /** The reader's own cut-off for what counts as priority (0–10), in place of the system threshold. Null follows the system. */
  priorityFloor?: number | null;
  enabled?: boolean;
  sort: "newest" | "oldest" | "title_asc" | "title_desc" | "shortest" | "longest" | "priority";
  unreadOnly: boolean;
  excludeThreadIds?: string[];
}) {
  const excluded = [...excludeThreadIds].sort();
  return useInfiniteQuery({
    // Under the entries key, so everything that refreshes or patches the article lists (read state, stars, new articles) reaches this one too.
    queryKey: ["entries", READING_LIST_KEY, { sort, unreadOnly, excluded, priorityFloor }],
    queryFn: async ({ pageParam }) => {
      const params = new URLSearchParams({
        sort,
        limit: String(currentReadingPrefs().entries_per_page),
        unread_only: String(unreadOnly),
        tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
      });
      for (const id of excluded) params.append("exclude_thread_ids", id);
      if (priorityFloor != null) params.set("priority_floor", String(priorityFloor));
      if (pageParam) params.set("cursor", pageParam);
      const res = await api.get<ReadingListResponse>(`/entries/reading-list?${params}`);
      return res.data;
    },
    enabled,
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (lastPage) => lastPage.next_cursor ?? undefined,
  });
}

export function useEntriesCount(filters: EntryFilters, enabled = true) {
  return useQuery({
    queryKey: ["entries-count", filters],
    enabled,
    queryFn: async () => {
      // A count has no order, so the sort is left off the request.
      const rest: EntryFilters = { ...filters };
      delete rest.sort;
      const res = await api.get<{ total: number }>("/entries/count", { params: rest });
      return res.data.total;
    },
    staleTime: 30_000,
    // Keep the last count on screen while a refetch runs (e.g. filter/window change) instead of flashing to undefined.
    placeholderData: keepPreviousData,
  });
}

/** Unread rows of the main list, in all and per local day (YYYY-MM-DD; a day with none is absent). A story is one row, under the day of its newest article. Counted by the server with the same rules as the Hide Read list, so it is zero exactly when that list is empty. */
export function useUnreadRows(enabled = true) {
  const dismissed = useUIStore((s) => s.dismissedThreadIds);
  const isVisitor = useIsVisitor();
  const excluded = [...(dismissed ?? [])].sort();
  return useQuery({
    // Under the entries-count key, so everything that refreshes the counts reaches this one too.
    queryKey: ["entries-count", "unread-rows", excluded],
    enabled: enabled && !isVisitor,
    queryFn: async () => {
      const params = new URLSearchParams({ tz: Intl.DateTimeFormat().resolvedOptions().timeZone });
      for (const id of excluded) params.append("exclude_thread_ids", id);
      const res = await api.get<{ total: number; days: Record<string, number> }>(`/entries/unread-rows?${params}`);
      return res.data;
    },
    staleTime: 30_000,
    placeholderData: keepPreviousData,
  });
}

/** Article count for the last 24 hours, shown to visitors in the sidebar hero in place of an unread total (a visitor has read nothing). The anchor is rounded to the hour so the query key stays stable across sidebar remounts. */
export function useVisitorArticleCount(enabled: boolean) {
  const hourStart = Math.floor(Date.now() / 3_600_000) * 3_600_000;
  const since24h = useMemo(() => new Date(hourStart - 24 * 60 * 60 * 1000).toISOString(), [hourStart]);
  return useEntriesCount({ since: since24h, dedup: true }, enabled).data;
}

/** How many unread rows clear the priority threshold: articles at or above it, and stories whose best article is (a story's articles are not counted on their own). The number beside "Priority" in the list's sort menu. 0 when signal surfacing is off. */
export function usePriorityUnreadCount(priorityFloor: number | null = null) {
  // A visitor has read nothing, so the number would mean nothing.
  const isVisitor = useIsVisitor();
  return useQuery({
    queryKey: ["priority-unread-count", priorityFloor],
    enabled: !isVisitor,
    queryFn: async () => {
      const res = await api.get<{ unread_count: number }>("/entries/priority-unread-count", {
        // `priority_floor` is the reader's own cut-off; without it the count follows the system threshold.
        params: { ranked_only: true, ...(priorityFloor != null ? { priority_floor: priorityFloor } : {}) },
      });
      return res.data.unread_count;
    },
    staleTime: 30_000,
    placeholderData: keepPreviousData,
  });
}

export function usePriorityQueueCount(priorityFloor: number | null = null) {
  const { data: radarUnread } = usePriorityUnreadCount(priorityFloor);
  return radarUnread ?? 0;
}

/** The signed-in reader's own priority cut-off (0–10), or null on Automatic. A visitor has no account, so none. */
function currentPriorityFloor(): number | null {
  return isVisitorNow() ? null : currentReadingPrefs().priority_floor;
}

/**
 * Query key of one article's detail. The article's score, chips and "why ranked" signals depend on the reader's priority cut-off, so a cut-off of their own is part of the key: moving the slider gives the open reader a new key and it reloads. On Automatic the key is the plain one.
 */
export function entryDetailKey(entryId: string | null, priorityFloor: number | null = currentPriorityFloor()) {
  return priorityFloor == null ? ["entry", entryId] : ["entry", entryId, { priority_floor: priorityFloor }];
}

export function useEntry(entryId: string | null) {
  const isVisitor = useIsVisitor();
  const prefFloor = useReadingPrefs().priority_floor;
  const priorityFloor = isVisitor ? null : prefFloor;
  return useQuery({
    queryKey: entryDetailKey(entryId, priorityFloor),
    queryFn: async () => {
      // Sent only when the reader has a cut-off of their own, so the article shows the score its row showed in their list. On Automatic the request is the plain one.
      const res = await api.get<EntryDetail>(`/entries/${entryId}`, {
        params: priorityFloor != null ? { priority_floor: priorityFloor } : undefined,
      });
      return res.data;
    },
    enabled: !!entryId,
    // Keep the same article on screen while it reloads for a new cut-off. A different article still starts empty.
    placeholderData: (previous: EntryDetail | undefined) => (previous?.id === entryId ? previous : undefined),
  });
}

/**
 * Articles marked unread by hand since they were last opened. Auto-read marks an article read when the selection leaves it; an article in this set is spared that once, so "Unread" in the reader header sticks when the reader is closed or the next article is opened. Marking it read again (by hand) takes it out of the set.
 */
const keptUnread = new Set<string>();

/** True if the article was marked unread by hand since it was opened; clears the mark. */
export function consumeKeptUnread(entryId: string): boolean {
  return keptUnread.delete(entryId);
}

/** Forget a stale "kept unread" mark, e.g. when the article is opened again. */
export function clearKeptUnread(entryId: string): void {
  keptUnread.delete(entryId);
}

/**
 * Shared read/unread mutation with optimistic cache updates.
 *
 * The list (`["entries"]` infinite queries) and the open reader (`["entry", id]`) read their read state from separate caches. Relying on invalidate → refetch alone leaves a visible gap, as long as the server round-trip, where one cache has changed and the other hasn't, so a just-read article stays in the list (dimmed) while the reader shows it unread, or the reverse. Under rapid auto-read navigation these gaps overlap and the mismatch looks permanent. Both caches are updated synchronously in `onMutate` (rolled back on error) so they never disagree, either by flipping the flag in place or by dropping the entry from any list whose read-state filter it no longer matches (the Hide-Read list). The debounced reconcile with the server runs from `onSettled`.
 */
function useReadStateMutation(read: boolean) {
  const queryClient = useQueryClient();
  const reconcile = useDebouncedReadReconcile();
  return useMutation({
    mutationFn: async (entryId: string) => {
      // A visitor has no read state: opening and scrolling articles must not try to record one (the server would refuse it anyway).
      if (isVisitorNow()) return;
      await api.put(`/entries/${entryId}/${read ? "read" : "unread"}`);
    },
    onMutate: async (entryId: string) => {
      if (isVisitorNow()) return undefined;
      if (read) keptUnread.delete(entryId);
      else keptUnread.add(entryId);
      // Stop in-flight refetches from overwriting the optimistic write.
      await queryClient.cancelQueries({ queryKey: ["entries"] });
      await queryClient.cancelQueries({ queryKey: ["entry", entryId] });

      const prevEntries = queryClient.getQueriesData<{
        pages?: CursorPaginatedResponse<Entry>[];
      }>({ queryKey: ["entries"] });
      const prevDetail = queryClient.getQueryData<EntryDetail>(entryDetailKey(entryId));

      // Update every cached entries list, reading each query's own filter to decide what to do. A list scoped to a single read state (the Hide-Read list keys on `is_read: false`) must DROP the entry once its new state no longer matches the filter; otherwise a just-read article stays as a dimmed row instead of disappearing. Lists with no read filter flip the flag in place. Removing optimistically (rather than relying on the onSettled refetch) is essential under rapid auto-read navigation, where each onMutate's cancelQueries would otherwise cancel the previous mutation's reconciling refetch and let read rows pile up.
      for (const [key] of prevEntries) {
        if (key[1] === READING_LIST_KEY) {
          // The reading list's pages hold rows. An unread-only list drops the article's row once it is read; any other flips the flag in place. Story rows are left for the reconcile: whether a story still has something new is the server's count.
          const unreadOnly = !!(key[2] as { unreadOnly?: boolean } | undefined)?.unreadOnly;
          queryClient.setQueryData<{ pages?: ReadingListResponse[] } | undefined>(key, (old) => {
            if (!old?.pages) return old;
            return {
              ...old,
              pages: old.pages.map((p) => ({
                ...p,
                items:
                  unreadOnly && read
                    ? p.items.filter((row) => row.entry?.id !== entryId)
                    : p.items.map((row) =>
                        row.entry?.id === entryId ? { ...row, entry: { ...row.entry, is_read: read } } : row,
                      ),
              })),
            };
          });
          continue;
        }
        const filterIsRead = (key[1] as EntryFilters | undefined)?.is_read;
        const drops = filterIsRead !== undefined && filterIsRead !== read;
        queryClient.setQueryData<{ pages?: CursorPaginatedResponse<Entry>[] } | undefined>(
          key,
          (old) => {
            if (!old?.pages) return old;
            return {
              ...old,
              pages: old.pages.map((p) => ({
                ...p,
                items: drops
                  ? p.items.filter((it) => it.id !== entryId)
                  : p.items.map((it) =>
                      it.id === entryId ? { ...it, is_read: read } : it,
                    ),
              })),
            };
          },
        );
      }
      queryClient.setQueryData<EntryDetail>(entryDetailKey(entryId), (old) =>
        old ? { ...old, is_read: read } : old,
      );

      // The search page lists hits from its own cache; flip the flag there too so its rows follow the reader. A Hide-read search filters on the flag client-side, so a hit marked unread comes back.
      const prevSearch = queryClient.getQueriesData<UnifiedSearchResponse>({ queryKey: ["unified-search"] });
      for (const [key] of prevSearch) {
        queryClient.setQueryData<UnifiedSearchResponse | undefined>(key, (old) =>
          old?.entries
            ? {
                ...old,
                entries: {
                  ...old.entries,
                  hits: old.entries.hits.map((h) => (h.id === entryId ? { ...h, is_read: read } : h)),
                },
              }
            : old,
        );
      }

      return { prevEntries, prevDetail, prevSearch, entryId };
    },
    onError: (_err, _entryId, ctx) => {
      if (!ctx) return;
      for (const [key, data] of ctx.prevEntries) {
        queryClient.setQueryData(key, data);
      }
      queryClient.setQueryData(entryDetailKey(ctx.entryId), ctx.prevDetail);
      for (const [key, data] of ctx.prevSearch) {
        queryClient.setQueryData(key, data);
      }
    },
    onSettled: () => {
      // Nothing changed for a visitor, and refetching would only use up their rate-limit budget.
      if (isVisitorNow()) return;
      reconcile();
    },
  });
}

export function useMarkRead() {
  return useReadStateMutation(true);
}

export function useMarkUnread() {
  return useReadStateMutation(false);
}

export function useToggleStar() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (entryId: string) => {
      if (isVisitorNow()) return null;
      const res = await api.put(`/entries/${entryId}/star`);
      return res.data;
    },
    onSuccess: (_data, entryId) => {
      if (isVisitorNow()) return;
      queryClient.invalidateQueries({ queryKey: ["entries"] });
      queryClient.invalidateQueries({ queryKey: ["entries-count"] });
      queryClient.invalidateQueries({ queryKey: ["entry", entryId] });
    },
  });
}

/** Set an article's 1–6 credibility by hand, or `null` to go back to the AI's. */
export function useSetInfoRating() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({ entryId, rating }: { entryId: string; rating: number | null }) => {
      const res = await api.put(`/entries/${entryId}/info-rating`, { rating });
      return res.data;
    },
    onSuccess: (_data, { entryId }) => {
      queryClient.invalidateQueries({ queryKey: ["entries"] });
      queryClient.invalidateQueries({ queryKey: ["entry", entryId] });
    },
  });
}

export function useToggleBookmark() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (entryId: string) => {
      if (isVisitorNow()) return null;
      const res = await api.put(`/entries/${entryId}/bookmark`);
      return res.data;
    },
    onSuccess: (_data, entryId) => {
      if (isVisitorNow()) return;
      queryClient.invalidateQueries({ queryKey: ["entries"] });
      queryClient.invalidateQueries({ queryKey: ["entries-count"] });
      queryClient.invalidateQueries({ queryKey: ["entry", entryId] });
    },
  });
}

/** The scope of a bulk mark-read: what the current view lists. */
export interface MarkAllReadScope {
  feed_id?: string;
  category_id?: string;
  since?: string;
  before?: string;
  radar_only?: boolean;
  is_starred?: boolean;
  is_bookmarked?: boolean;
  watched?: boolean;
  change_type?: string;
  /** With since/before: also every article of the stories listed in that window. */
  include_stories?: boolean;
}

function invalidateReadCaches(queryClient: QueryClient) {
  queryClient.invalidateQueries({ queryKey: ["entries"] });
  queryClient.invalidateQueries({ queryKey: ["entries-count"] });
  queryClient.invalidateQueries({ queryKey: ["feeds"] });
  invalidateQueueCaches(queryClient);
}

/** "Marked N entries read" with an Undo button. `undo` resolves once the entries are unread again. */
export function toastMarkedRead(count: number, undo?: () => Promise<unknown>) {
  if (count <= 0) return;
  toast(`Marked ${count.toLocaleString()} ${count === 1 ? "entry" : "entries"} read`, {
    duration: 10_000,
    action: undo
      ? {
          label: "Undo",
          onClick: () => {
            undo().then(
              () => toast(`${count === 1 ? "Entry is" : "Entries are"} unread again`),
              () => toast.error("Couldn’t undo. It may have expired."),
            );
          },
        }
      : undefined,
  });
}

export function useMarkAllRead() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (data: MarkAllReadScope) => {
      const res = await api.post<{ marked: number; undo_token?: string | null }>("/entries/mark-all-read", data);
      return res.data;
    },
    onSuccess: (data) => {
      invalidateReadCaches(queryClient);
      const token = data?.undo_token;
      toastMarkedRead(
        data?.marked ?? 0,
        token
          ? async () => {
              await api.post("/entries/mark-all-read/undo", { undo_token: token });
              invalidateReadCaches(queryClient);
            }
          : undefined,
      );
    },
  });
}

export function useBulkAction() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (data: { entry_ids: string[]; action: string }) => {
      // Bulk actions change read state, stars, tags and similar per-user data, which a visitor doesn't have (Shift+M and a thread's "mark read" call this too).
      if (isVisitorNow()) return null;
      const res = await api.post("/entries/bulk-action", data);
      return res.data;
    },
    onSuccess: () => {
      if (isVisitorNow()) return;
      queryClient.invalidateQueries({ queryKey: ["entries"] });
      queryClient.invalidateQueries({ queryKey: ["entries-count"] });
      queryClient.invalidateQueries({ queryKey: ["feeds"] });
      invalidateQueueCaches(queryClient);
    },
  });
}

export interface SimilarEntry {
  id: string;
  title: string;
  feed_title: string;
  feed_id?: string;
  feed_type?: string;
  published_at: number | null;
  summary?: string;
  author?: string;
  url?: string;
  image_url?: string | null;
  word_count?: number | null;
  /** Cosine similarity 0-1. Only present on embedding-backed results. */
  similarity?: number;
  /** Set when the neighbor already belongs to a story thread. */
  thread_slug?: string | null;
  thread_title?: string | null;
}

export interface SimilarEntriesResponse {
  items: SimilarEntry[];
  total: number;
  query_keywords: string[];
  /** "embedding" when vectors answered, "keyword" on the Meilisearch fallback. */
  method?: "embedding" | "keyword";
}

export function useSimilarEntries(entryId: string | null, enabled = true) {
  return useQuery({
    queryKey: ["similar-entries", entryId],
    queryFn: async () => {
      const res = await api.get<SimilarEntriesResponse>(
        `/entries/${entryId}/similar`,
        { params: { limit: 8 } }
      );
      return res.data;
    },
    enabled: !!entryId && enabled,
    staleTime: 5 * 60_000,
  });
}

export function useTranslateEntry() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({ entryId, target }: { entryId: string; target?: string }) => {
      const res = await api.post<TranslateEntryResponse>(
        `/entries/${entryId}/translate`,
        null,
        { params: target ? { target } : {} },
      );
      return res.data;
    },
    onSuccess: (data, { entryId }) => {
      queryClient.setQueryData<EntryDetail>(entryDetailKey(entryId), (prev) =>
        prev
          ? {
              ...prev,
              translated_html: data.translated_html,
              translated_title: data.translated_title ?? prev.translated_title,
              translation_source_language: data.source_language,
              translation_target_language: data.target_language,
              translated_at: data.translated_at,
            }
          : prev,
      );
    },
  });
}

export function useEntryNames(ids: string[]) {
  return useQuery({
    queryKey: ["entry-names", ids],
    queryFn: async () => {
      const { data } = await api.post<Array<{ id: string; title: string; feed_title: string }>>(
        "/entries/resolve-names",
        { ids }
      );
      return data;
    },
    enabled: ids.length > 0,
    staleTime: 60_000,
  });
}
