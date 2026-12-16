/** One set of share-link hooks per kind of item (article, story, note, report): which items have a link, the link the caller sees for one item, and making and removing it. */
import { useMutation, useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { toast } from "sonner";
import api from "@/api/client";
import type { ShareLink } from "@/api/types";

interface ShareHookOptions<K> {
  /** Cache key for the list of shared ids. */
  idsKey: QueryKey;
  /** Endpoint that lists the shared ids. */
  idsUrl: string;
  /** Cache key for one item's link. */
  linkKey: (item: K) => QueryKey;
  /** Endpoint for one item's link (GET, POST and DELETE). */
  linkUrl: (item: K) => string;
}

export function makeShareHooks<K, Ids = string[]>({ idsKey, idsUrl, linkKey, linkUrl }: ShareHookOptions<K>) {
  /** IDs of every item with a live public link, whoever made it. */
  function useSharedIds(enabled = true) {
    return useQuery({
      queryKey: idsKey,
      queryFn: async () => (await api.get<Ids>(idsUrl)).data,
      enabled,
    });
  }

  /** The live link the caller sees for this item (their own, or for an admin anyone's), or null. */
  function useShareLink(item: K | undefined, enabled = true) {
    return useQuery({
      queryKey: item === undefined ? [...idsKey, "none"] : linkKey(item),
      queryFn: async () => (await api.get<ShareLink | null>(linkUrl(item as K))).data,
      enabled: enabled && item !== undefined,
    });
  }

  /** Makes the link, or returns the existing one. */
  function useCreateShareLink() {
    const qc = useQueryClient();
    return useMutation({
      mutationFn: async (item: K) => (await api.post<ShareLink>(linkUrl(item))).data,
      onSuccess: (link, item) => {
        qc.setQueryData(linkKey(item), link);
        qc.invalidateQueries({ queryKey: idsKey });
      },
    });
  }

  function useRevokeShareLink() {
    const qc = useQueryClient();
    return useMutation({
      mutationFn: async (item: K) => {
        await api.delete(linkUrl(item));
      },
      onSuccess: (_, item) => {
        qc.setQueryData(linkKey(item), null);
        qc.invalidateQueries({ queryKey: idsKey });
      },
    });
  }

  return { useSharedIds, useShareLink, useCreateShareLink, useRevokeShareLink };
}

/** The full URL a share link opens at. */
export function shareUrlOf(link: ShareLink): string {
  return `${window.location.origin}${link.url}`;
}

/** Copy a share link's URL, or show it when the clipboard is unavailable. */
export async function copyShareLink(link: ShareLink): Promise<void> {
  const url = shareUrlOf(link);
  try {
    await navigator.clipboard.writeText(url);
    toast.success("Share link copied to clipboard");
  } catch {
    toast.message(url);
  }
}
