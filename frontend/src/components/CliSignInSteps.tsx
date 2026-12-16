/** The CLI sign-in flow shared by the settings card and the copilot's sign-in dialog: start, paste the code, cancel. */
import { IconExternalLink } from "@tabler/icons-react";
import { useState } from "react";
import { toast } from "sonner";
import {
  type CliSignInSession,
  type CliType,
  useCancelCliSignIn,
  useCliSignInSession,
  useCliSignInText,
  useStartCliSignIn,
  useSubmitCliSignInCode,
} from "@/hooks/useCliSignIn";

/** States a sign-in can fail in; the user can start again from any of them. */
export const FAILED_STATES = ["error", "timeout", "expired"];

/** One sign-in attempt: its session, the pasted code, and the actions on it. */
export function useCliSignInFlow(cli: CliType) {
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const start = useStartCliSignIn(cli);
  const submitCode = useSubmitCliSignInCode();
  const cancelSignIn = useCancelCliSignIn();
  const { data: session } = useCliSignInSession(sessionId);

  /** Start a sign-in. Returns false, after a toast, when it could not start. */
  const begin = async (): Promise<boolean> => {
    setCode("");
    setSessionId(null);
    try {
      const { session_id } = await start.mutateAsync();
      setSessionId(session_id);
      return true;
    } catch (err) {
      const msg = (err as { response?: { data?: { message?: string } } })?.response?.data?.message;
      toast.error(msg || "Could not start the sign-in");
      return false;
    }
  };

  const submit = async () => {
    if (!sessionId || !code.trim()) return;
    try {
      await submitCode.mutateAsync({ sessionId, code: code.trim() });
    } catch {
      toast.error("Could not submit the code");
    }
  };

  /** Stop the running sign-in, if any, and clear it. */
  const cancel = async () => {
    if (sessionId) {
      try {
        await cancelSignIn.mutateAsync(sessionId);
      } catch {
        /* best effort */
      }
    }
    reset();
  };

  const reset = () => {
    setSessionId(null);
    setCode("");
  };

  return {
    sessionId,
    session,
    code,
    setCode,
    begin,
    submit,
    cancel,
    reset,
    starting: start.isPending,
    submitting: submitCode.isPending,
  };
}

interface StepClasses {
  note: string;
  steps: string;
  link: string;
  codeRow: string;
  codeInput: string;
  primaryBtn: string;
}

/** What the user does at each step: wait, open the link and paste the code, wait again. */
export function CliSignInSteps({
  cli,
  state,
  session,
  code,
  onCode,
  onSubmit,
  submitting,
  classes,
}: {
  cli: CliType;
  state: string;
  session: CliSignInSession | undefined;
  code: string;
  onCode: (code: string) => void;
  onSubmit: () => void;
  submitting: boolean;
  classes: StepClasses;
}) {
  const text = useCliSignInText(cli);
  return (
    <>
      {state === "starting" && <p className={classes.note}>{text.starting}</p>}

      {state === "awaiting_code" && session?.url && (
        <>
          <ol className={classes.steps}>
            <li>
              <a className={classes.link} href={session.url} target="_blank" rel="noreferrer">
                {text.link} <IconExternalLink size={12} stroke={2} aria-hidden />
              </a>{" "}
              {text.account}
            </li>
            <li>Copy the code it gives you and paste it below.</li>
          </ol>
          <div className={classes.codeRow}>
            <input
              className={classes.codeInput}
              value={code}
              onChange={(e) => onCode(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && onSubmit()}
              placeholder="Paste authorization code"
              aria-label="Authorization code"
              autoFocus
              spellCheck={false}
            />
            <button className={classes.primaryBtn} onClick={onSubmit} disabled={!code.trim() || submitting}>
              {submitting ? "Submitting…" : "Submit"}
            </button>
          </div>
        </>
      )}

      {state === "exchanging" && <p className={classes.note}>Completing sign-in…</p>}
    </>
  );
}
