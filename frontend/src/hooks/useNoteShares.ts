/** Public share links for notes; see shareLinks.ts. A note is one of three kinds, each in its own table, so a link is keyed by kind and id. */
import { makeShareHooks } from "./shareLinks";

export { shareUrlOf } from "./shareLinks";

export type NoteShareKind = "note" | "entity" | "telemetry";
type NoteRef = { kind: NoteShareKind; id: string };

const hooks = makeShareHooks<NoteRef, Record<NoteShareKind, string[]>>({
  idsKey: ["note-shares", "ids"],
  idsUrl: "/note-shares",
  linkKey: ({ kind, id }) => ["note-share", kind, id],
  linkUrl: ({ kind, id }) => `/note-shares/${kind}/${id}`,
});

/** IDs of every note with a live public link, by kind: the Notes table's Shared column. */
export const useSharedNoteIds = hooks.useSharedIds;
export const useCreateNoteShareLink = hooks.useCreateShareLink;
export const useRevokeNoteShareLink = hooks.useRevokeShareLink;

/** The live link the caller sees for this note, or null. */
export function useNoteShareLink(kind: NoteShareKind | undefined, id: string | undefined) {
  return hooks.useShareLink(kind && id ? { kind, id } : undefined);
}
