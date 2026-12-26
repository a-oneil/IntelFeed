import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import api from "@/api/client";
import type { ReadingListResponse, StoryThread, StoryThreadDetail, ThreadEntity, ThreadListResponse } from "@/api/types";
import { isVisitorNow, useIsVisitor } from "@/stores/authStore";

/** Threads whose title matches, for a picker that needs one specific story by name rather than the recent ones. Status is "any" on purpose: a dormant story is the kind people look up by name, and a dormant thread followed onto a campaign still picks up its later coverage if it becomes active again. */
export function useThreadSearch(q: string, limit = 20) {
  const term = q.trim();
  return useQuery({
    queryKey: ["threads", "search", term, limit],
    queryFn: async () => {
      const res = await api.get<ThreadListResponse>("/threads", {
        params: { status: "any", q: term, limit },
      });
      return res.data;
    },
    enabled: term.length > 0,
    staleTime: 30_000,
  });
}

export function useThread(slug: string | null) {
  return useQuery({
    queryKey: ["thread", slug],
    queryFn: async () => {
      const res = await api.get<StoryThreadDetail>(`/threads/${slug}`);
      return res.data;
    },
    enabled: !!slug,
    staleTime: 60_000,
  });
}

/** Stamps the thread as seen, which is what "N new" is measured from. */
export function useOpenThreadMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (threadId: string) => {
      // Visitors have no "opened" state to record.
      if (isVisitorNow()) return;
      await api.post(`/threads/${threadId}/open`);
    },
    onSuccess: () => {
      if (isVisitorNow()) return;
      queryClient.invalidateQueries({ queryKey: ["threads"] });
    },
  });
}

/** A story's saved collections: the Starred / Bookmarked folders and a tag filter list the stories that carry the flag or tag, beside the articles. */
export interface ThreadListFilters {
  starred?: boolean;
  bookmarked?: boolean;
  tag_id?: string;
}

/** Stories this user starred, bookmarked or tagged. The server answers these filters for any status, and gives a visitor an empty list, so the query doesn't run for one. */
export function useThreadList(filters: ThreadListFilters, { enabled = true, limit = 100 }: { enabled?: boolean; limit?: number } = {}) {
  const isVisitor = useIsVisitor();
  const active = !!(filters.starred || filters.bookmarked || filters.tag_id);
  return useQuery({
    queryKey: ["threads", "list", filters, limit],
    queryFn: async () => {
      const res = await api.get<ThreadListResponse>("/threads", { params: { ...filters, limit } });
      return res.data;
    },
    enabled: enabled && active && !isVisitor,
    staleTime: 30_000,
  });
}

/** Every entity across the story's articles, with how many of them mention it, most-mentioned first. */
export function useThreadEntities(threadId: string | null | undefined) {
  return useQuery({
    queryKey: ["thread-entities", threadId],
    queryFn: async () => {
      const res = await api.get<ThreadEntity[]>(`/threads/${threadId}/entities`);
      return res.data;
    },
    enabled: !!threadId,
    staleTime: 60_000,
  });
}

/** What a star/bookmark/read change needs to find the story in the cache: the routes take the id, the detail query is keyed by slug. */
export interface ThreadRef {
  id: string;
  slug: string;
}

type ThreadPatch = Partial<Pick<StoryThreadDetail, "is_starred" | "is_bookmarked" | "unread_count" | "unread_beats">>;

/** Patch the story's detail, every cached thread list and its rows in the main reading list in place, returning a function that puts the old values back. */
function patchThreadCaches(queryClient: QueryClient, ref: ThreadRef, patch: (t: StoryThread) => ThreadPatch) {
  const detailKey = ["thread", ref.slug];
  const prevDetail = queryClient.getQueryData<StoryThreadDetail>(detailKey);
  if (prevDetail) queryClient.setQueryData<StoryThreadDetail>(detailKey, { ...prevDetail, ...patch(prevDetail) });
  const prevLists = queryClient.getQueriesData<ThreadListResponse>({ queryKey: ["threads"] });
  for (const [key, data] of prevLists) {
    if (!data?.threads) continue;
    queryClient.setQueryData<ThreadListResponse>(key, {
      ...data,
      threads: data.threads.map((t) => (t.id === ref.id ? { ...t, ...patch(t) } : t)),
    });
  }
  const prevReading = queryClient.getQueriesData<{ pages?: ReadingListResponse[] }>({ queryKey: ["entries", "reading-list"] });
  for (const [key, data] of prevReading) {
    if (!data?.pages) continue;
    queryClient.setQueryData(key, {
      ...data,
      pages: data.pages.map((p) => ({
        ...p,
        items: p.items.map((row) =>
          row.thread?.id === ref.id ? { ...row, thread: { ...row.thread, ...patch(row.thread) } } : row,
        ),
      })),
    });
  }
  return () => {
    if (prevDetail) queryClient.setQueryData(detailKey, prevDetail);
    for (const [key, data] of prevLists) queryClient.setQueryData(key, data);
    for (const [key, data] of prevReading) queryClient.setQueryData(key, data);
  };
}

function invalidateThreadCaches(queryClient: QueryClient, ref: ThreadRef) {
  queryClient.invalidateQueries({ queryKey: ["thread", ref.slug] });
  queryClient.invalidateQueries({ queryKey: ["threads"] });
}

function useThreadFlagToggle(flag: "star" | "bookmark") {
  const queryClient = useQueryClient();
  const field = flag === "star" ? "is_starred" : "is_bookmarked";
  return useMutation({
    mutationFn: async (ref: ThreadRef) => {
      if (isVisitorNow()) return null;
      const res = await api.put<Record<string, boolean>>(`/threads/${ref.id}/${flag}`);
      return res.data;
    },
    onMutate: async (ref: ThreadRef) => {
      if (isVisitorNow()) return undefined;
      await queryClient.cancelQueries({ queryKey: ["thread", ref.slug] });
      return {
        restore: patchThreadCaches(queryClient, ref, (t) =>
          field === "is_starred" ? { is_starred: !t.is_starred } : { is_bookmarked: !t.is_bookmarked },
        ),
      };
    },
    onError: (_err, _ref, ctx) => ctx?.restore(),
    onSettled: (_data, _err, ref) => {
      if (isVisitorNow()) return;
      invalidateThreadCaches(queryClient, ref);
    },
  });
}

/** Star or unstar the story itself; its articles keep their own stars. */
export function useToggleThreadStar() {
  return useThreadFlagToggle("star");
}

/** Bookmark or unbookmark the story itself. */
export function useToggleThreadBookmark() {
  return useThreadFlagToggle("bookmark");
}

/**
 * Read or unread a whole story. A story counts as read once none of its articles are unread, so this marks every member article (the same bulk action the list uses) and shows the new state straight away.
 */
export function useMarkThreadRead() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({ thread, read }: { thread: ThreadRef & { entry_ids: string[] }; read: boolean }) => {
      if (isVisitorNow() || thread.entry_ids.length === 0) return null;
      const res = await api.post("/entries/bulk-action", { entry_ids: thread.entry_ids, action: read ? "read" : "unread" });
      return res.data;
    },
    onMutate: async ({ thread, read }) => {
      if (isVisitorNow()) return undefined;
      await queryClient.cancelQueries({ queryKey: ["thread", thread.slug] });
      const restore = patchThreadCaches(queryClient, thread, (t) => ({
        unread_count: read ? 0 : thread.entry_ids.length,
        unread_beats: read ? 0 : Math.max(1, thread.entry_ids.length - t.echo_count),
      }));
      const detailKey = ["thread", thread.slug];
      const detail = queryClient.getQueryData<StoryThreadDetail>(detailKey);
      if (detail) {
        queryClient.setQueryData<StoryThreadDetail>(detailKey, {
          ...detail,
          members: detail.members.map((m) => ({ ...m, is_read: read })),
        });
      }
      return { restore };
    },
    onError: (_err, _vars, ctx) => ctx?.restore(),
    onSettled: (_data, _err, { thread }) => {
      if (isVisitorNow()) return;
      invalidateThreadCaches(queryClient, thread);
      queryClient.invalidateQueries({ queryKey: ["priority-unread-count"] });
      queryClient.invalidateQueries({ queryKey: ["entries"] });
      queryClient.invalidateQueries({ queryKey: ["entries-count"] });
      queryClient.invalidateQueries({ queryKey: ["entry"] });
      queryClient.invalidateQueries({ queryKey: ["feeds"] });
    },
  });
}

export type { StoryThread, StoryThreadDetail };
