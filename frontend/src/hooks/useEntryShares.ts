/** Public share links for articles: the caller's link for one article, making and removing it, and which articles have a link at all (the article table's State column). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import api from "@/api/client";
import type { ShareLink } from "@/api/types";

const SHARED_IDS_KEY = ["entry-shares", "ids"];
const linkKey = (id: string) => ["entry-share", id];

/** IDs of every article with an active public link, whoever made it. */
export function useSharedEntryIds(enabled = true) {
  return useQuery({
    queryKey: SHARED_IDS_KEY,
    queryFn: async () => {
      const { data } = await api.get<string[]>("/entry-shares");
      return data;
    },
    enabled,
  });
}

/** The caller's active link for this article, or null. */
export function useEntryShareLink(id: string | undefined, enabled = true) {
  return useQuery({
    queryKey: linkKey(id ?? ""),
    queryFn: async () => {
      const { data } = await api.get<ShareLink | null>(`/entries/${id}/share`);
      return data;
    },
    enabled: enabled && !!id,
  });
}

/** Makes the link, or returns the existing one. */
export function useCreateEntryShareLink() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      const { data } = await api.post<ShareLink>(`/entries/${id}/share`);
      return data;
    },
    onSuccess: (link, id) => {
      qc.setQueryData(linkKey(id), link);
      qc.invalidateQueries({ queryKey: SHARED_IDS_KEY });
    },
  });
}

export function useRevokeEntryShareLink() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await api.delete(`/entries/${id}/share`);
    },
    onSuccess: (_, id) => {
      qc.setQueryData(linkKey(id), null);
      qc.invalidateQueries({ queryKey: SHARED_IDS_KEY });
    },
  });
}
