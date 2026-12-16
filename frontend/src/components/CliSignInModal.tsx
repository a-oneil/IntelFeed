import { createPortal } from "react-dom";
import { useEffect, useRef } from "react";
import { toast } from "sonner";

import { useFocusTrap } from "@/hooks/useFocusTrap";
import { useCliSignInText, type CliType } from "@/hooks/useCliSignIn";
import { CliSignInSteps, FAILED_STATES, useCliSignInFlow } from "./CliSignInSteps";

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
  const flow = useCliSignInFlow(cli);
  const startedRef = useRef(false);

  const begin = () => {
    void flow.begin().then((ok) => {
      if (!ok) onClose();
    });
  };

  // Start once per open; clear when closed.
  useEffect(() => {
    if (!open) {
      startedRef.current = false;
      flow.reset();
      return;
    }
    if (startedRef.current) return;
    startedRef.current = true;
    begin();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  // Close on success or cancel; a failure stays visible with Try again.
  useEffect(() => {
    if (flow.session?.state === "success") {
      toast.success(text.signedIn);
      onSuccess?.();
      onClose();
    } else if (flow.session?.state === "cancelled") {
      onClose();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [flow.session?.state]);

  const handleClose = async () => {
    await flow.cancel();
    onClose();
  };

  if (!open) return null;

  const state = flow.session?.state ?? "starting";
  const failed = FAILED_STATES.includes(state);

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

        <CliSignInSteps
          cli={cli}
          state={state}
          session={flow.session}
          code={flow.code}
          onCode={flow.setCode}
          onSubmit={flow.submit}
          submitting={flow.submitting}
          classes={{
            note: styles.note,
            steps: styles.steps,
            link: styles.link,
            codeRow: styles.codeRow,
            codeInput: styles.codeInput,
            primaryBtn: styles.primaryBtn,
          }}
        />

        {failed && <p className={styles.error}>{flow.session?.message || "Sign-in failed."}</p>}

        <div className={styles.actions}>
          <button className={styles.cancelBtn} onClick={handleClose}>
            Cancel
          </button>
          {failed && (
            <button className={styles.primaryBtn} onClick={begin}>
              Try again
            </button>
          )}
        </div>
      </div>
    </div>,
    document.body,
  );
}
