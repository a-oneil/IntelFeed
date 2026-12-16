import { useCallback } from "react";
import { useLocation } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { useUIStore, copilotSubjectKey, type CopilotSeed } from "@/stores/uiStore";
import { useIntelStore } from "@/stores/intelStore";
import { parseCampaignFromPath, parseEntityFromPath } from "@/hooks/useCopilotContext";
import type { EntryDetail } from "@/api/types";
import { entryDetailKey } from "@/hooks/useEntries";

/** The one thing on screen the copilot should be about: the open article, else the entity profile, else the campaign. Null on pages with no single subject (lists, settings, search). */
function usePageSubject(): () => NonNullable<CopilotSeed["context"]> | null {
  const location = useLocation();
  const queryClient = useQueryClient();

  return useCallback(() => {
    const ui = useUIStore.getState();
    const intel = useIntelStore.getState();
    const pathname = location.pathname;

    // The workbench docks its own reader; elsewhere the main reader is open when readerOpen is set.
    const entryId = pathname.startsWith("/workbench")
      ? intel.workbenchReaderEntryId
      : ui.readerOpen
        ? ui.selectedEntryId
        : null;
    if (entryId) {
      const title = queryClient.getQueryData<EntryDetail>(entryDetailKey(entryId))?.title;
      return { entry_id: entryId, label: title };
    }

    const entity = parseEntityFromPath(pathname);
    if (entity) return { entity_type: entity.slug, entity_id: entity.id };

    const campaignId = parseCampaignFromPath(pathname);
    if (campaignId) return { campaign_id: campaignId };

    return null;
  }, [location.pathname, queryClient]);
}

/** The header Copilot button and ⌘⇧K. Opening the copilot on a page with a subject (an open article, an entity profile, a campaign) starts a thread pinned to that subject. If the open thread is already pinned to it, the thread is kept. Pages with no subject, and closing or collapsing the dock, behave as a plain toggle. */
export function useOpenCopilotForPage(isMobile: boolean) {
  const getSubject = usePageSubject();

  return useCallback(() => {
    const ui = useUIStore.getState();
    const opening = !ui.copilotOpen || (!isMobile && ui.copilotCollapsed);
    const subject = opening ? getSubject() : null;
    const key = copilotSubjectKey(subject);

    // A conversation already under way stays as it is: changing pages never swaps its context (the panel offers "Add this page" instead). Only a copilot with nothing asked yet starts on the page in front of the user.
    if (subject && key !== ui.copilotPinnedKey && !ui.copilotActiveConversationId) {
      ui.openCopilotWith({ context: subject, lockContext: true });
      return;
    }
    if (isMobile) ui.toggleCopilot();
    else ui.toggleCopilotPanel();
  }, [getSubject, isMobile]);
}
