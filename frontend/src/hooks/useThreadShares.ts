/** Public share links for stories; see shareLinks.ts. */
import { makeShareHooks } from "./shareLinks";

const hooks = makeShareHooks<string>({
  idsKey: ["thread-shares", "ids"],
  idsUrl: "/thread-shares",
  linkKey: (id) => ["thread-share", id],
  linkUrl: (id) => `/threads/${id}/share`,
});

export const useSharedThreadIds = hooks.useSharedIds;
export const useThreadShareLink = hooks.useShareLink;
export const useCreateThreadShareLink = hooks.useCreateShareLink;
export const useRevokeThreadShareLink = hooks.useRevokeShareLink;
