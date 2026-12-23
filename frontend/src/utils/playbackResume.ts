/** An episode with less than this left is treated as finished and starts over. */
export const RESUME_END_MARGIN_SECONDS = 10;

interface SavedProgress {
  position_seconds: number;
  is_completed: boolean;
}

/**
 * Where a podcast episode starts playing, in seconds, given the position saved on the server.
 *
 * Returns 0 (start from the beginning) when nothing is saved, when the episode was marked complete, or when the saved position is within the last few seconds of the episode. `durationSeconds` may be unknown (null, NaN or Infinity) before the audio's metadata has loaded; the saved position is then used as it is and checked again once the real duration is known.
 */
export function resumeStartSeconds(
  progress: SavedProgress | null | undefined,
  durationSeconds: number | null | undefined,
): number {
  if (!progress || progress.is_completed) return 0;
  const position = progress.position_seconds;
  if (!Number.isFinite(position) || position <= 0) return 0;
  const durationKnown = typeof durationSeconds === "number" && Number.isFinite(durationSeconds) && durationSeconds > 0;
  if (durationKnown && position >= durationSeconds - RESUME_END_MARGIN_SECONDS) return 0;
  return position;
}
