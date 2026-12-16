/** The share actions every shareable item has (article, story, note): make and copy a link, copy or open it, stop sharing. */
import { IconCopy, IconExternalLink, IconLinkOff } from "@tabler/icons-react";
import type { UseMutationResult } from "@tanstack/react-query";
import { toast } from "sonner";
import type { ShareLink } from "@/api/types";
import { copyShareLink, shareUrlOf } from "@/hooks/shareLinks";
import { DropdownItem } from "./ToolbarDropdown";

/** Share (make or reuse the link, then copy it) and Stop sharing for one item. */
export function useShareActions<K>(
  item: K | undefined,
  create: UseMutationResult<ShareLink, unknown, K>,
  revoke: UseMutationResult<void, unknown, K>,
) {
  const share = () => {
    if (item === undefined) return;
    create.mutate(item, {
      onSuccess: (link) => void copyShareLink(link),
      onError: () => toast.error("Failed to create share link"),
    });
  };
  const stopSharing = () => {
    if (item === undefined) return;
    revoke.mutate(item, {
      onSuccess: () => toast.success("Share link removed. The public page no longer opens."),
      onError: () => toast.error("Failed to remove share link"),
    });
  };
  return { share, stopSharing };
}

/** The menu items for an item that already has a link: copy it, open the public page, stop sharing. */
export function ShareLinkItems({ link, onStop }: { link: ShareLink; onStop: () => void }) {
  return (
    <>
      <DropdownItem
        icon={<IconCopy size={14} stroke={1.75} aria-hidden />}
        label="Copy share link"
        onClick={() => void copyShareLink(link)}
      />
      <DropdownItem icon={<IconExternalLink size={14} stroke={1.75} aria-hidden />} label="Open public page" href={shareUrlOf(link)} />
      <DropdownItem icon={<IconLinkOff size={14} stroke={1.75} aria-hidden />} label="Stop sharing" onClick={onStop} />
    </>
  );
}
