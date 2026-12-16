/** Public share links for notes (the note counterpart of a report's share link). A note is one of three kinds, each in its own table, so a link is keyed by kind and id. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import api from "@/api/client";
import type { ShareLink } from "@/api/types";

export type NoteShareKind = "note" | "entity" | "telemetry";

const key = (kind: NoteShareKind, id: string) => ["note-share", kind, id];
const SHARED_IDS_KEY = ["note-shares", "ids"];

/** IDs of every note with an active public link, by kind: the Notes table's Shared column. */
export function useSharedNoteIds() {
  return useQuery({
    queryKey: SHARED_IDS_KEY,
    queryFn: async () => {
      const { data } = await api.get<Record<NoteShareKind, string[]>>("/note-shares");
      return data;
    },
  });
}

/** The caller's active link for this note, or null. */
export function useNoteShareLink(kind: NoteShareKind | undefined, id: string | undefined) {
  return useQuery({
    queryKey: key(kind ?? "note", id ?? ""),
    queryFn: async () => {
      const { data } = await api.get<ShareLink | null>(`/note-shares/${kind}/${id}`);
      return data;
    },
    enabled: !!kind && !!id,
  });
}

/** Creates the link, or returns the existing one. */
export function useCreateNoteShareLink() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ kind, id }: { kind: NoteShareKind; id: string }) => {
      const { data } = await api.post<ShareLink>(`/note-shares/${kind}/${id}`);
      return data;
    },
    onSuccess: (link, { kind, id }) => {
      qc.setQueryData(key(kind, id), link);
      qc.invalidateQueries({ queryKey: SHARED_IDS_KEY });
    },
  });
}

export function useRevokeNoteShareLink() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ kind, id }: { kind: NoteShareKind; id: string }) => {
      await api.delete(`/note-shares/${kind}/${id}`);
    },
    onSuccess: (_, { kind, id }) => {
      qc.setQueryData(key(kind, id), null);
      qc.invalidateQueries({ queryKey: SHARED_IDS_KEY });
    },
  });
}

/** The full URL a share link opens at. */
export function shareUrlOf(link: ShareLink): string {
  return `${window.location.origin}${link.url}`;
}
