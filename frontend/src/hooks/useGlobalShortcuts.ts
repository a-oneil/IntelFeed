import { useEffect } from "react";
import { isVisitorNow } from "@/stores/authStore";
import { useOpenCopilotForPage } from "@/hooks/useOpenCopilotForPage";
import { useIsMobile } from "@/hooks/useMediaQuery";

/**
 * Registers app-wide keyboard shortcuts that must work under every layout. Currently: ⌘⇧K / Ctrl+Shift+K opens the global copilot dock the same way the header Copilot button does (pinned to the open article, entity or campaign). The Shift modifier keeps this from colliding with ⌘K (command mode in the header search field), which the layouts guard with `!e.shiftKey`.
 *
 * Mounted once in App.tsx so it works under both MainLayout and SidebarLayout.
 */
export function useGlobalShortcuts() {
  const isMobile = useIsMobile();
  const openCopilot = useOpenCopilotForPage(isMobile);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      // A visitor has no copilot; toggling it would only leave it open for whoever signs in next in this tab.
      if (!isVisitorNow() && (e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        openCopilot();
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [openCopilot]);
}
