import { useCallback, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import axios from "axios";
import { toast } from "sonner";
import api from "@/api/client";
import { selectIsVisitor, useAuthStore } from "@/stores/authStore";
import { usePlayerStore, type QueueItem } from "@/stores/playerStore";

/**
 * Server-side read-aloud (the engine an admin picks under Settings > Text to speech: Google Gemini or Kokoro). Enqueues synthesis, polls until the first part of the MP3 is made, then plays it through the shared audio player while the rest is made: the server makes the audio in reading order, and a pending status with a duration says how much of it can be played. Polling continues in the background and hands the player each longer version. Returns false on any failure so callers can fall back to the browser Web Speech voice. Cancellation returns null: callers must not start fallback speech in that case.
 *
 * Works both authenticated (default) and on the public share page: pass the share token to route through the token-gated public endpoints (no JWT).
 */

interface TrackMeta {
  entryId: string;
  title: string;
  feedTitle: string;
  thumbnailUrl?: string | null;
}

interface StartArgs {
  source: "entry" | "summary" | "entity";
  id: string;
  // For source="summary": filter context so the server resolves the same cached summary (and thus the same pre-generated audio). Ignored for entries.
  filters?: Record<string, unknown>;
  // For source="entity": which workbench entity type the id refers to.
  entityType?: string;
  track: TrackMeta;
}

interface PrepareResponse {
  cache_key: string | null;
  status: "pending" | "ready" | "error";
  duration?: number | null;
  error?: string | null;
}

const POLL_INTERVAL_MS = 1500;
const POLL_TIMEOUT_MS = 180_000;
// After playback starts: how often to ask for more, and for how long at most (the worker's own time limit is 46 minutes on Kokoro, which runs on the server's CPU).
const GROW_POLL_INTERVAL_MS = 3000;
const GROW_TIMEOUT_MS = 47 * 60_000;

/** Some audio exists: finished, or the first part of audio still being made. */
function playable(resp: PrepareResponse): boolean {
  return !!resp.cache_key && (resp.status === "ready" || (resp.status === "pending" && (resp.duration ?? 0) > 0));
}

// Unauthenticated axios for the public share page (mirrors SharedEntryPage).
const publicApi = axios.create({ baseURL: "/api", timeout: 20_000 });

/** `part` names a part-made version (its playable seconds), so the browser fetches the longer file instead of reusing the shorter one. */
function buildFileUrl(cacheKey: string, shareBase?: string, part?: number): string {
  const params = new URLSearchParams();
  if (part !== undefined) params.set("part", String(part));
  if (!shareBase) {
    // A plain <audio> element can't send a bearer header, so put the token in the URL as Telegram media does.
    const token = useAuthStore.getState().accessToken;
    if (token) params.set("token", token);
  }
  const base = shareBase ? `/api${shareBase}/tts/file/${cacheKey}.mp3` : `/api/tts/file/${cacheKey}.mp3`;
  const query = params.toString();
  return query ? `${base}?${query}` : base;
}

/**
 * `shareToken` reads aloud the article of an article share link. `shareBase` is the API path of any other public article a share link opens (a story's member article: `/shared/story/<token>/entries/<id>`); its read-aloud routes are `<shareBase>/tts/prepare` and `<shareBase>/tts/file/<key>.mp3`.
 */
/** Poll a playing track's audio while it is still being made and hand the player each longer version. Stops when the audio is finished, fails, or the listener moves to other audio. */
async function followGrowingAudio(
  mediaId: string,
  cacheKey: string,
  seconds: number,
  post: () => Promise<PrepareResponse>,
  shareBase?: string,
): Promise<void> {
  const { extendTrack } = usePlayerStore.getState();
  const stillPlaying = () => usePlayerStore.getState().currentTrack?.mediaId === mediaId;
  const startedAt = Date.now();
  let known = seconds;
  while (Date.now() - startedAt < GROW_TIMEOUT_MS) {
    await new Promise((r) => setTimeout(r, GROW_POLL_INTERVAL_MS));
    if (!stillPlaying()) return;
    let resp: PrepareResponse;
    try {
      resp = await post();
    } catch {
      continue; // A failed poll is retried; the player keeps what it has.
    }
    if (!stillPlaying()) return;
    if (resp.status === "ready") {
      extendTrack(mediaId, {
        audioUrl: buildFileUrl(cacheKey, shareBase),
        durationSeconds: resp.duration ?? null,
        growing: false,
      });
      return;
    }
    if (resp.status === "error") {
      // The rest could not be made: play what exists, then stop.
      extendTrack(mediaId, { audioUrl: usePlayerStore.getState().currentTrack!.audioUrl, durationSeconds: known, growing: false });
      if (resp.error) toast.info("Read-aloud stopped early", { id: "tts-error", description: resp.error });
      return;
    }
    const now = resp.duration ?? 0;
    if (now > known) {
      known = now;
      extendTrack(mediaId, { audioUrl: buildFileUrl(cacheKey, shareBase, now), durationSeconds: now, growing: true });
    }
  }
  if (stillPlaying()) {
    extendTrack(mediaId, { audioUrl: usePlayerStore.getState().currentTrack!.audioUrl, durationSeconds: known, growing: false });
  }
}

export function useTts(opts?: { shareToken?: string; shareBase?: string }) {
  const shareBase = opts?.shareBase ?? (opts?.shareToken ? `/shared/${opts.shareToken}` : undefined);
  const play = usePlayerStore((s) => s.play);
  const [isPreparing, setIsPreparing] = useState(false);
  // The in-flight request; cancel() or a newer start() replaces it. Unmounting deliberately does not cancel: the player is global, so audio requested from a day divider or the reader still plays after that view scrolls away or closes.
  const requestRef = useRef<symbol | null>(null);

  const start = useCallback(
    async (args: StartArgs): Promise<boolean | null> => {
      const request = Symbol();
      requestRef.current = request;
      const canceled = () => requestRef.current !== request;
      setIsPreparing(true);
      let toastId: string | number | undefined;
      try {
        const url = shareBase ? `${shareBase}/tts/prepare` : `/tts/prepare`;
        // The public route resolves the text from the share; the authenticated route sends source/id/filters/entity_type.
        const body = shareBase
          ? {}
          : { source: args.source, id: args.id, filters: args.filters, entity_type: args.entityType };
        // Generous per-request timeout: the summary prepare renders markdown server-side and the server can be briefly loaded, so the 15s client default is too tight and shows up as a spurious "timeout exceeded".
        const cfg = { timeout: 45_000 };
        // Every call after the first checks on audio already asked for: the server then reports a failed try instead of starting another one.
        const pollCfg = { ...cfg, params: { poll: true } };
        let asked = false;
        // A visitor (public read-only mode) only plays audio that already exists: GET /tts/existing never synthesizes, and returns 404 on a miss.
        const visitor = !shareBase && selectIsVisitor(useAuthStore.getState());
        const post = () => {
          const reqCfg = asked ? pollCfg : cfg;
          asked = true;
          return (
            visitor
              ? api.get<PrepareResponse>("/tts/existing", {
                  params: { source: args.source, id: args.id, entity_type: args.entityType },
                })
              : shareBase
                ? publicApi.post<PrepareResponse>(url, body, reqCfg)
                : api.post<PrepareResponse>(url, body, reqCfg)
          ).then((r) => r.data);
        };

        let resp = await post();
        if (canceled()) return null;
        // Only toast when there is a wait; a cache hit plays instantly.
        if (resp.status === "pending") {
          toastId = toast.loading("Generating audio…", {
            description: "Audio for this article is being generated.",
          });
        }
        const startedAt = Date.now();
        while (resp.status === "pending" && !playable(resp) && Date.now() - startedAt < POLL_TIMEOUT_MS) {
          if (canceled()) return null;
          await new Promise((r) => setTimeout(r, POLL_INTERVAL_MS));
          if (canceled()) return null;
          resp = await post(); // a re-POST with poll=true returns the current status
        }

        if (canceled()) return null;
        if (!playable(resp) || !resp.cache_key) {
          if (resp.status === "error" && resp.error) {
            toast.info("Using the browser voice", { id: "tts-error", description: resp.error });
          }
          return false;
        }

        const cacheKey = resp.cache_key;
        const growing = resp.status !== "ready";
        const item: QueueItem = {
          mediaId: `tts:${cacheKey}`,
          entryId: args.track.entryId,
          title: args.track.title,
          feedTitle: args.track.feedTitle,
          audioUrl: buildFileUrl(cacheKey, shareBase, growing ? (resp.duration ?? 0) : undefined),
          thumbnailUrl: args.track.thumbnailUrl ?? null,
          durationSeconds: resp.duration ?? null,
          kind: "tts",
          growing,
        };
        play(item);
        if (growing) void followGrowingAudio(item.mediaId, cacheKey, resp.duration ?? 0, post, shareBase);
        if (toastId !== undefined) {
          toast.success("Playing audio", { id: toastId, duration: 2000 });
          toastId = undefined;
        }
        return true;
      } catch (err) {
        if (canceled()) return null;
        // A stopped engine means no worker will make the audio; the server says so at once (also mid-poll, if the engine is stopped while waiting). Tell the listener why before the caller falls back to the browser voice.
        const error = (err as { response?: { data?: { error?: { code?: string; message?: string } } } })?.response?.data
          ?.error;
        if (error?.code === "tts_engine_stopped") {
          toast.info("Using the browser voice", { id: "tts-engine-stopped", description: error.message });
        }
        return false;
      } finally {
        if (toastId !== undefined) toast.dismiss(toastId);
        if (!canceled()) {
          requestRef.current = null;
          setIsPreparing(false);
        }
      }
    },
    [shareBase, play],
  );

  const cancel = useCallback(() => {
    requestRef.current = null;
    setIsPreparing(false);
  }, []);

  return { start, cancel, isPreparing };
}

/** Whether read-aloud audio already exists for an entry. For visitors only, who can play existing audio but never generate new audio; signed-in readers don't call it. */
export function useExistingTts(entryId: string | undefined, enabled: boolean) {
  return useQuery({
    queryKey: ["tts-existing", "entry", entryId],
    queryFn: async () =>
      (await api.get<PrepareResponse>("/tts/existing", { params: { source: "entry", id: entryId } })).data,
    enabled: enabled && !!entryId,
    retry: false,
    staleTime: 5 * 60_000,
    meta: { silenceToast: true },
  });
}

export interface TtsStatus {
  engine: "off" | "gemini" | "kokoro";
  available: boolean;
}

/** Which read-aloud engine an admin picked, and whether it can run. Signed-in users only; visitors play existing audio and never ask. */
export function useTtsStatus() {
  const visitor = useAuthStore(selectIsVisitor);
  return useQuery({
    queryKey: ["tts", "status"],
    queryFn: async () => (await api.get<TtsStatus>("/tts/status")).data,
    enabled: !visitor,
    staleTime: 60_000,
    meta: { silenceToast: true },
  });
}
