import { useEffect, useState } from "react";
import { IconUserShare } from "@tabler/icons-react";
import { useAuthStore } from "@/stores/authStore";
import styles from "./ImpersonationBanner.module.css";

function minutesLeft(expiresAt: string): number {
  return Math.max(0, Math.ceil((new Date(expiresAt).getTime() - Date.now()) / 60_000));
}

/**
 * Shown while an admin acts as another account (Settings → Users → Act as): a frame around the window and a tab at the top naming the account, with the way back.
 * Everything done meanwhile is saved as that user; the audit log also records the admin.
 */
export function ImpersonationBanner() {
  const impersonation = useAuthStore((s) => s.impersonation);
  const username = useAuthStore((s) => s.user?.username);
  const [left, setLeft] = useState(() => (impersonation ? minutesLeft(impersonation.expiresAt) : 0));

  useEffect(() => {
    if (!impersonation) return;
    setLeft(minutesLeft(impersonation.expiresAt));
    const id = setInterval(() => setLeft(minutesLeft(impersonation.expiresAt)), 30_000);
    return () => clearInterval(id);
  }, [impersonation]);

  if (!impersonation) return null;

  const returnToAdmin = () => {
    useAuthStore.getState().endImpersonation();
    // A full load, as after logout, so no state from the user's session is kept in memory.
    window.location.assign("/settings?section=users");
  };

  return (
    <>
      <div className={styles.frame} aria-hidden />
      <div className={styles.tab} role="status">
        <IconUserShare size={14} stroke={1.75} aria-hidden />
        <span>
          Acting as <strong>{username}</strong>
        </span>
        <span className={styles.meta}>{left} min left</span>
        <button type="button" className={styles.back} onClick={returnToAdmin}>
          Return to {impersonation.admin.user?.username ?? "your account"}
        </button>
      </div>
    </>
  );
}
