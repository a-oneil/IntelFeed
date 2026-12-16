/** Public share links for stories: the caller's link for one story, making and removing it, and which stories have a link at all (the article table's State column, on story rows). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import api from "@/api/client";
import type { ShareLink } from "@/api/types";

const SHARED_IDS_KEY = ["thread-shares", "ids"];
const linkKey = (id: string) => ["thread-share", id];

/** IDs of every story with an active public link, whoever made it. */
export function useSharedThreadIds(enabled = true) {
  return useQuery({
    queryKey: SHARED_IDS_KEY,
    queryFn: async () => {
      const { data } = await api.get<string[]>("/thread-shares");
      return data;
    },
    enabled,
  });
}

/** The caller's active link for this story, or null. */
export function useThreadShareLink(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: linkKey(id ?? ""),
    queryFn: async () => {
      const { data } = await api.get<ShareLink | null>(`/threads/${id}/share`);
      return data;
    },
    enabled: enabled && !!id,
  });
}

/** Makes the link, or returns the existing one. */
export function useCreateThreadShareLink() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      const { data } = await api.post<ShareLink>(`/threads/${id}/share`);
      return data;
    },
    onSuccess: (link, id) => {
      qc.setQueryData(linkKey(id), link);
      qc.invalidateQueries({ queryKey: SHARED_IDS_KEY });
    },
  });
}

export function useRevokeThreadShareLink() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await api.delete(`/threads/${id}/share`);
    },
    onSuccess: (_, id) => {
      qc.setQueryData(linkKey(id), null);
      qc.invalidateQueries({ queryKey: SHARED_IDS_KEY });
    },
  });
}
