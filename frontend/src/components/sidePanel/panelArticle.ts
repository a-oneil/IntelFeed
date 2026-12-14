import { useCallback } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { openLinkedEntryAt } from "@/utils/openEntry";

/**
 * Opening an article from a profile shown in a side panel: the app's existing reader takes it, as for any link inside an article (docked beside the open article in the feed, the docked reader under /workbench, the feed reader elsewhere). The panel never renders an article of its own.
 */
export function useOpenPanelArticle() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  return useCallback((entryId: string) => openLinkedEntryAt(pathname, entryId, navigate), [pathname, navigate]);
}
