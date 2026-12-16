import { createPortal } from "react-dom";
import { IconExternalLink } from "@tabler/icons-react";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";

import { useFocusTrap } from "@/hooks/useFocusTrap";
import {
  useCancelCliSignIn,
  useCliSignInSession,
  useCliSignInText,
  useStartCliSignIn,
  useSubmitCliSignInCode,
  type CliType,
} from "@/hooks/useCliSignIn";

import styles from "./CliSignInModal.module.css";

interface Props {
  open: boolean;
  onClose: () => void;
  onSuccess?: () => void;
  /** The CLI to sign in to. */
  cli: CliType;
}

/** A CLI sign-in in a dialog, started when it opens: shows the sign-in link, takes the pasted code and reports the result. The copilot dock opens it when its CLI is signed out; the settings card runs the same flow inline. */
export default function CliSignInModal({ open, onClose, onSuccess, cli }: Props) {
  const text = useCliSignInText(cli);
  const trapRef = useFocusTrap<HTMLDivElement>();
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const startedRef = useRef(false);

  const start = useStartCliSignIn(cli);
  const submitCode = useSubmitCliSignInCode();
  const cancel = useCancelCliSignIn();
  const { data: session } = useCliSignInSession(sessionId);

  const begin = () => {
    setCode("");
    start
      .mutateAsync()
      .then(({ session_id }) => setSessionId(session_id))
      .catch((err) => {
        const msg =
          (err as { response?: { data?: { message?: string } } })?.response?.data?.message ||
          "Could not start the sign-in";
        toast.error(msg);
        onClose();
      });
  };

  // Auto-start once per open; reset when closed.
  useEffect(() => {
    if (!open) {
      startedRef.current = false;
      setSessionId(null);
      setCode("");
      return;
    }
    if (startedRef.current) return;
    startedRef.current = true;
    begin();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  // React to terminal states.
  useEffect(() => {
    if (!session) return;
    if (session.state === "success") {
      toast.success(text.signedIn);
      onSuccess?.();
      onClose();
    } else if (session.state === "cancelled") {
      onClose();
    }
    // error / timeout / expired stay visible with a retry button.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session?.state]);

  const handleSubmit = async () => {
    if (!sessionId || !code.trim()) return;
    try {
      await submitCode.mutateAsync({ sessionId, code: code.trim() });
    } catch {
      toast.error("Could not submit the code");
    }
  };

  const handleClose = async () => {
    if (sessionId) {
      try {
        await cancel.mutateAsync(sessionId);
      } catch {
        /* best effort */
      }
    }
    onClose();
  };

  const retry = () => {
    setSessionId(null);
    startedRef.current = true;
    begin();
  };

  if (!open) return null;

  const flowState = session?.state ?? "starting";
  const failed = ["error", "timeout", "expired"].includes(flowState);

  return createPortal(
    <div className={styles.overlay} onClick={handleClose}>
      <div
        className={styles.modal}
        ref={trapRef}
        role="dialog"
        aria-modal="true"
        aria-label={text.title}
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          // Keys stay in the dialog: Escape closes it, and j/k/Enter don't reach the list behind.
          e.stopPropagation();
          if (e.key === "Escape") handleClose();
        }}
      >
        <h3 className={styles.title}>{text.title}</h3>

        {flowState === "starting" && (
          <p className={styles.note}>{text.starting}</p>
        )}

        {flowState === "awaiting_code" && session?.url && (
          <>
            <ol className={styles.steps}>
              <li>
                <a className={styles.link} href={session.url} target="_blank" rel="noreferrer">
                  {text.link} <IconExternalLink size={12} stroke={2} aria-hidden />
                </a>{" "}
                {text.account}
              </li>
              <li>Copy the code it gives you and paste it below.</li>
            </ol>
            <div className={styles.codeRow}>
              <input
                className={styles.codeInput}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && handleSubmit()}
                placeholder="Paste authorization code"
                autoFocus
                spellCheck={false}
              />
              <button
                className={styles.primaryBtn}
                onClick={handleSubmit}
                disabled={!code.trim() || submitCode.isPending}
              >
                {submitCode.isPending ? "Submitting…" : "Submit"}
              </button>
            </div>
          </>
        )}

        {flowState === "exchanging" && <p className={styles.note}>Completing sign-in…</p>}

        {failed && <p className={styles.error}>{session?.message || "Sign-in failed."}</p>}

        <div className={styles.actions}>
          <button className={styles.cancelBtn} onClick={handleClose}>
            Cancel
          </button>
          {failed && (
            <button className={styles.primaryBtn} onClick={retry}>
              Try again
            </button>
          )}
        </div>
      </div>
    </div>,
    document.body,
  );
}
