/** Public share links for articles; see shareLinks.ts. */
import { makeShareHooks } from "./shareLinks";

const hooks = makeShareHooks<string>({
  idsKey: ["entry-shares", "ids"],
  idsUrl: "/entry-shares",
  linkKey: (id) => ["entry-share", id],
  linkUrl: (id) => `/entries/${id}/share`,
});

export const useSharedEntryIds = hooks.useSharedIds;
export const useEntryShareLink = hooks.useShareLink;
export const useCreateEntryShareLink = hooks.useCreateShareLink;
export const useRevokeEntryShareLink = hooks.useRevokeShareLink;
