import axios from "axios";
import styles from "./SharedEntryPage.module.css";

/** What a share page shows when its link does not resolve: expired (410), revoked or unknown (404), or any other failure. */
export function SharedLinkError({ error, fallback }: { error: unknown; fallback: string }) {
  const status = axios.isAxiosError(error) ? error.response?.status : undefined;
  const is404 = status === 404;
  const is410 = status === 410;
  return (
    <div className={styles.errorContainer}>
      <div className={styles.errorTitle}>{is410 ? "Link expired" : is404 ? "Not found" : "Error"}</div>
      <div className={styles.errorMessage}>
        {is410 ? "This share link has expired." : is404 ? "This share link does not exist or has been revoked." : fallback}
      </div>
    </div>
  );
}
