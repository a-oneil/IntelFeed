import { IconExternalLink } from "@tabler/icons-react";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { toast } from "sonner";

import {
  useCancelCliSignIn,
  useCliSignInSession,
  useCliSignInStatus,
  useCliSignInText,
  useStartCliSignIn,
  useSubmitCliSignInCode,
  type CliType,
  type CliSignInStatus,
} from "@/hooks/useCliSignIn";

import { Chip } from "./primitives";
import styles from "./CliSignInCard.module.css";

type Health = "authenticated" | "expiring" | "expired" | "unknown";

function classifyHealth(status: CliSignInStatus | undefined): { health: Health; label: string } {
  if (status?.state === "disabled") return { health: "unknown", label: "Turned off (AI_CLI_PROVIDERS)" };
  if (!status) return { health: "unknown", label: "Checking…" };
  if (status.state === "unknown") return { health: "unknown", label: "Sign-in status unknown" };
  if (status.installed === false) return { health: "expired", label: "Not installed yet. Sign in to install it." };
  if (!status.exists) return { health: "expired", label: "Not signed in" };
  if (!status.valid) return { health: "expired", label: "Signed out. Sign in again." };

  if (status.expires_at) {
    const msLeft = status.expires_at - Date.now();
    const days = Math.floor(msLeft / 86_400_000);
    const hours = Math.floor(msLeft / 3_600_000);
    const left = days >= 1 ? `${days} day${days === 1 ? "" : "s"}` : `${Math.max(hours, 0)}h`;
    return { health: hours < 48 ? "expiring" : "authenticated", label: `Signed in · expires in ${left}` };
  }
  return { health: "authenticated", label: "Signed in" };
}

export default function CliSignInCard({ embedded = false, cli }: { embedded?: boolean; cli: CliType }) {
  const qc = useQueryClient();
  const text = useCliSignInText(cli);
  const { data: status, isLoading } = useCliSignInStatus({ cli });

  const [sessionId, setSessionId] = useState<string | null>(null);
  const [code, setCode] = useState("");

  const start = useStartCliSignIn(cli);
  const submitCode = useSubmitCliSignInCode();
  const cancel = useCancelCliSignIn();
  const { data: session } = useCliSignInSession(sessionId);

  const flowState = session?.state ?? (sessionId ? "starting" : null);

  // React to terminal states.
  useEffect(() => {
    if (!session) return;
    if (session.state === "success") {
      toast.success(text.signedIn);
      qc.invalidateQueries({ queryKey: ["cli-sign-in-status", cli] });
      setSessionId(null);
      setCode("");
    } else if (["error", "timeout", "expired"].includes(session.state)) {
      toast.error(session.message || "Sign-in failed");
    } else if (session.state === "cancelled") {
      setSessionId(null);
      setCode("");
    }
  }, [session, qc, cli, text.signedIn]);

  const { health, label } = classifyHealth(status);

  const beginReauth = async () => {
    setCode("");
    try {
      const { session_id } = await start.mutateAsync();
      setSessionId(session_id);
    } catch (err) {
      const msg =
        (err as { response?: { data?: { message?: string } } })?.response?.data?.message ||
        "Could not start the sign-in";
      toast.error(msg);
    }
  };

  const handleSubmitCode = async () => {
    if (!sessionId || !code.trim()) return;
    try {
      await submitCode.mutateAsync({ sessionId, code: code.trim() });
    } catch {
      toast.error("Could not submit the code");
    }
  };

  const handleCancel = async () => {
    if (sessionId) {
      try {
        await cancel.mutateAsync(sessionId);
      } catch {
        /* best effort */
      }
    }
    setSessionId(null);
    setCode("");
  };

  const active = sessionId !== null && !["success", "cancelled"].includes(session?.state ?? "");

  return (
    <div className={`${styles.card} ${embedded ? styles.embedded : ""}`}>
      <div className={styles.header}>
        <div>
          <h3 className={styles.title}>{text.title}</h3>
          <p className={styles.subtitle}>{text.subtitle}</p>
        </div>
        {!active && status?.state !== "disabled" && (
          <button className={styles.primaryBtn} onClick={beginReauth} disabled={start.isPending || isLoading}>
            {start.isPending ? "Starting…" : health === "authenticated" ? "Sign in again" : "Sign in"}
          </button>
        )}
      </div>

      <div className={styles.statusRow}>
        <span className={`${styles.dot} ${styles[health]}`} />
        <span className={styles.statusLabel}>{label}</span>
        {status?.subscription_type && (
          <Chip tone="toned" tint="var(--accent)" className={styles.pill}>
            {status.subscription_type}
          </Chip>
        )}
      </div>

      {active && (
        <div className={styles.flow}>
          {(flowState === "starting" || flowState === undefined) && (
            <p className={styles.flowNote}>{text.starting}</p>
          )}

          {flowState === "awaiting_code" && session?.url && (
            <>
              <ol className={styles.steps}>
                <li>
                  <a className={styles.authLink} href={session.url} target="_blank" rel="noreferrer">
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
                  onKeyDown={(e) => e.key === "Enter" && handleSubmitCode()}
                  placeholder="Paste authorization code"
                  autoFocus
                  spellCheck={false}
                />
                <button
                  className={styles.primaryBtn}
                  onClick={handleSubmitCode}
                  disabled={!code.trim() || submitCode.isPending}
                >
                  {submitCode.isPending ? "Submitting…" : "Submit"}
                </button>
              </div>
            </>
          )}

          {flowState === "exchanging" && <p className={styles.flowNote}>Completing sign-in…</p>}

          {["error", "timeout", "expired"].includes(flowState ?? "") && (
            <p className={styles.flowError}>{session?.message || "Sign-in failed."}</p>
          )}

          <button className={styles.cancelBtn} onClick={handleCancel}>
            Cancel
          </button>
        </div>
      )}
    </div>
  );
}
