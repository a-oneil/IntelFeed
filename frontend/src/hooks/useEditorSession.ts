import { useEffect, useState } from "react";
import { toast } from "sonner";
import { useOpenEditorSession } from "@/hooks/useAutomationPlatform";

/** How long to wait before trying again when renewing the session fails. */
const RETRY_MS = 60 * 1000;
/** Warn once the session has less than this left and still cannot be renewed. */
const WARN_MS = 10 * 60 * 1000;

export type EditorSessionState = "opening" | "ready" | "unreachable";

/**
 * Opens an editor session and keeps it alive while the caller is mounted.
 *
 * The session is renewed halfway through its life, so the editor keeps
 * working in a tab left open longer than one session lasts. A renewal that
 * fails is retried every minute and the state stays "ready": replacing the
 * editor would discard changes that are not deployed yet. "unreachable"
 * is only for a failure before the editor first opens.
 */
export function useEditorSession(): EditorSessionState {
  const { mutateAsync: openSession } = useOpenEditorSession();
  const [state, setState] = useState<EditorSessionState>("opening");

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let open = false;
    let expiresAt = 0;
    let warned = false;

    const renew = async () => {
      try {
        const { expires_in } = await openSession();
        if (cancelled) return;
        expiresAt = Date.now() + expires_in * 1000;
        warned = false;
        if (!open) {
          // The session can open while the Node-RED container is off, so
          // check the editor itself before showing a blank frame.
          const res = await fetch("/automation/", { method: "HEAD" });
          if (cancelled) return;
          if (!res.ok) {
            setState("unreachable");
            return;
          }
          open = true;
          setState("ready");
        }
        timer = setTimeout(renew, (expires_in * 1000) / 2);
      } catch {
        if (cancelled) return;
        if (!open) {
          setState("unreachable");
          return;
        }
        if (!warned && expiresAt - Date.now() < WARN_MS) {
          warned = true;
          toast.error("The editor session could not be renewed. Deploy your changes, then reload the page.");
        }
        timer = setTimeout(renew, RETRY_MS);
      }
    };
    renew();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [openSession]);

  return state;
}
