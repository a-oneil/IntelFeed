import { useState } from "react";
import { toast } from "sonner";
import api from "@/api/client";
import { usePlayerStore } from "@/stores/playerStore";
import styles from "./SystemSettings.module.css";

/** With responseType "blob" an error body arrives as a Blob too, so the API's `{error: {message}}` has to be read out of it. */
async function errorMessage(err: unknown): Promise<string | undefined> {
  const data = (err as { response?: { data?: unknown } })?.response?.data;
  try {
    const parsed = data instanceof Blob ? JSON.parse(await data.text()) : data;
    return (parsed as { error?: { message?: string } })?.error?.message;
  } catch {
    return undefined;
  }
}

export const GEMINI_API_KEYS_URL = "https://aistudio.google.com/api-keys";

/** Where an admin gets the key for the field above. Rendered inside the Read Aloud group as one more setting row. */
export function GeminiKeyLinkRow() {
  return (
    <div className={styles.settingRow}>
      <div className={styles.settingInfo}>
        <span className={styles.settingLabel}>Get an API Key</span>
        <span className={styles.settingHint}>Create or copy a Gemini API key in Google AI Studio</span>
      </div>
      <div className={styles.settingControl}>
        <a className={styles.inlineBtn} href={GEMINI_API_KEYS_URL} target="_blank" rel="noopener noreferrer">
          Open AI Studio
        </a>
      </div>
    </div>
  );
}

/** Speaks one sentence through the *saved* read-aloud settings, so a wrong key, model or voice shows up here instead of on a reader's Listen. Rendered inside the Read Aloud group as one more setting row. */
export function TestVoiceRow() {
  const [busy, setBusy] = useState(false);
  const playTrack = usePlayerStore((st) => st.play);

  const play = async () => {
    setBusy(true);
    try {
      // Synthesis is a live call to Google; give it longer than the client's default timeout.
      const resp = await api.post<Blob>("/system-settings/read-aloud/test", null, {
        responseType: "blob",
        timeout: 60_000,
      });
      // Through the shared media bar, like a reader's Listen, so the sample is heard the way readers will hear it. The clip is a few KB and lives only in this tab, so its object URL is left for the page to release.
      playTrack({
        mediaId: `tts:sample:${Date.now()}`,
        entryId: "",
        title: "Read-aloud voice sample",
        feedTitle: "IntelFeed",
        audioUrl: URL.createObjectURL(resp.data),
        thumbnailUrl: null,
        durationSeconds: null,
        kind: "tts",
      });
    } catch (err) {
      toast.error((await errorMessage(err)) ?? "Voice test failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={styles.settingRow}>
      <div className={styles.settingInfo}>
        <span className={styles.settingLabel}>Test Voice</span>
        <span className={styles.settingHint}>
          Plays one sentence with the saved settings, so save your changes first
        </span>
      </div>
      <div className={styles.settingControl}>
        <button type="button" disabled={busy} className={styles.inlineBtn} onClick={() => void play()}>
          {busy ? "Generating…" : "Play sample"}
        </button>
      </div>
    </div>
  );
}
