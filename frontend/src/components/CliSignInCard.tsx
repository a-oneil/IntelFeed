import { useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { toast } from "sonner";

import { useCliSignInStatus, useCliSignInText, type CliType, type CliSignInStatus } from "@/hooks/useCliSignIn";
import { CliSignInSteps, FAILED_STATES, useCliSignInFlow } from "./CliSignInSteps";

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

  const flow = useCliSignInFlow(cli);
  const { sessionId, session } = flow;
  const flowState = session?.state ?? (sessionId ? "starting" : null);

  // React to terminal states.
  useEffect(() => {
    if (!session) return;
    if (session.state === "success") {
      toast.success(text.signedIn);
      qc.invalidateQueries({ queryKey: ["cli-sign-in-status", cli] });
      flow.reset();
    } else if (FAILED_STATES.includes(session.state)) {
      toast.error(session.message || "Sign-in failed");
    } else if (session.state === "cancelled") {
      flow.reset();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session, qc, cli, text.signedIn]);

  const { health, label } = classifyHealth(status);

  const active = sessionId !== null && !["success", "cancelled"].includes(session?.state ?? "");

  return (
    <div className={`${styles.card} ${embedded ? styles.embedded : ""}`}>
      <div className={styles.header}>
        <div>
          <h3 className={styles.title}>{text.title}</h3>
          <p className={styles.subtitle}>{text.subtitle}</p>
        </div>
        {!active && status?.state !== "disabled" && (
          <button className={styles.primaryBtn} onClick={() => void flow.begin()} disabled={flow.starting || isLoading}>
            {flow.starting ? "Starting…" : health === "authenticated" ? "Sign in again" : "Sign in"}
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
          <CliSignInSteps
            cli={cli}
            state={flowState ?? ""}
            session={session}
            code={flow.code}
            onCode={flow.setCode}
            onSubmit={flow.submit}
            submitting={flow.submitting}
            classes={{
              note: styles.flowNote,
              steps: styles.steps,
              link: styles.authLink,
              codeRow: styles.codeRow,
              codeInput: styles.codeInput,
              primaryBtn: styles.primaryBtn,
            }}
          />

          {FAILED_STATES.includes(flowState ?? "") && (
            <p className={styles.flowError}>{session?.message || "Sign-in failed."}</p>
          )}

          <button className={styles.cancelBtn} onClick={() => void flow.cancel()}>
            Cancel
          </button>
        </div>
      )}
    </div>
  );
}
