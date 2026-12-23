import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import api from "@/api/client";
import type { PlaybackInProgressItem, PlaybackProgress, PodcastShow } from "@/api/types";
import { isVisitorNow } from "@/stores/authStore";

export function usePodcasts() {
  return useQuery({
    queryKey: ["podcasts"],
    queryFn: async () => {
      const res = await api.get<PodcastShow[]>("/podcasts");
      return res.data;
    },
  });
}

export function usePodcast(feedId: string | null) {
  return useQuery({
    queryKey: ["podcast", feedId],
    queryFn: async () => {
      const res = await api.get<PodcastShow>(`/podcasts/${feedId}`);
      return res.data;
    },
    enabled: !!feedId,
  });
}

export function usePlaybackProgress(mediaId: string | null) {
  return useQuery({
    queryKey: ["playback", mediaId],
    queryFn: async () => {
      const res = await api.get<PlaybackProgress | null>(`/playback/${mediaId}/progress`);
      return res.data;
    },
    enabled: !!mediaId && !isVisitorNow(),
  });
}

/**
 * The saved position for one media item, fetched outside the query cache so the player always gets the server's current value. Resolves null when nothing is saved or for a visitor. Rejects on an error or when the server has not answered within `timeoutMs`, so the player can start from the beginning instead of waiting.
 */
export async function fetchPlaybackProgress(mediaId: string, timeoutMs: number): Promise<PlaybackProgress | null> {
  if (isVisitorNow()) return null;
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  // The timer also covers a token refresh that runs before the request is sent, which the abort signal alone does not interrupt.
  const timedOut = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error("Playback progress lookup timed out"));
    }, timeoutMs);
  });
  try {
    const request = api
      .get<PlaybackProgress | null>(`/playback/${mediaId}/progress`, { signal: controller.signal })
      .then((res) => res.data ?? null);
    return await Promise.race([request, timedOut]);
  } finally {
    clearTimeout(timer);
  }
}

export function useUpdatePlayback() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({ mediaId, position }: { mediaId: string; position: number }) => {
      // Playback progress is personal; a visitor has none to save.
      if (isVisitorNow()) return null;
      const res = await api.put<PlaybackProgress>(`/playback/${mediaId}/progress`, {
        position_seconds: position,
      });
      return res.data;
    },
    onSuccess: (_data, variables) => {
      queryClient.invalidateQueries({ queryKey: ["playback", variables.mediaId] });
    },
  });
}

export function useMarkPlaybackComplete() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (mediaId: string) => {
      if (isVisitorNow()) return null;
      const res = await api.put<PlaybackProgress>(`/playback/${mediaId}/complete`);
      return res.data;
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["playback"] });
    },
  });
}

export function useInProgressMedia() {
  return useQuery({
    queryKey: ["playback", "in-progress"],
    queryFn: async () => {
      const res = await api.get<PlaybackInProgressItem[]>("/playback/in-progress");
      return res.data;
    },
  });
}
