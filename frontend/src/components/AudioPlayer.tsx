import { IconPlayerPauseFilled, IconPlayerPlayFilled, IconPlayerSkipBackFilled, IconPlayerSkipForwardFilled, IconRewindBackward15, IconRewindForward30, IconVolume, IconX } from "@tabler/icons-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Chip, Select, Hint } from "@/components/primitives";
import { useUIStore } from "@/stores/uiStore";
import { toast } from "sonner";
import { usePlayerStore, type QueueItem } from "@/stores/playerStore";
import { fetchPlaybackProgress, useUpdatePlayback, useMarkPlaybackComplete } from "@/hooks/usePlayback";
import { resumeStartSeconds } from "@/utils/playbackResume";
import styles from "./AudioPlayer.module.css";

const PLAYBACK_RATES = [0.5, 0.75, 1, 1.25, 1.5, 2];
const SAVE_INTERVAL = 30_000; // Save progress every 30s
// How long a podcast episode waits for its saved position. Past this, it keeps playing from the start.
const RESUME_LOOKUP_TIMEOUT_MS = 3_000;

const VOICE_STORAGE_KEY = "intelfeed:readAloud:voice";
const SPEECH_PROGRESS_KEY = "intelfeed:readAloud:progress";
const SPEECH_PROGRESS_MAX_ENTRIES = 50;
// Chrome / Edge cut off utterances after ~15 seconds. Calling pause/resume every 10s while speaking keeps the queue alive on long paragraphs.
const KEEP_ALIVE_INTERVAL = 10_000;
// Watchdog: if speechSynthesis hasn't been speaking for this long while we still think we're reading, assume it stalled and recover.
const STALL_RECOVERY_MS = 3_000;

/** Detect any mobile device. The pause()/resume() keep-alive is a desktop Chromium workaround for the 15s utterance cutoff, and on mobile it makes things worse: iOS Safari permanently stalls on pause(), and on Android Chrome pause/resume can cause silent dropouts. The stall watchdog handles cutoffs on mobile instead. */
function isMobileDevice(): boolean {
  if (typeof navigator === "undefined") return false;
  const ua = navigator.userAgent;
  if (/Mobi|Android|iPad|iPhone|iPod/i.test(ua)) return true;
  // iPadOS reports as Mac — distinguish via touch support.
  return ua.includes("Mac") && typeof document !== "undefined" && "ontouchend" in document;
}

interface SavedSpeechProgress {
  i: number; // paragraph index
  t: number; // last-updated timestamp (ms)
}

function readSpeechProgress(entryId: string): number {
  try {
    const raw = localStorage.getItem(SPEECH_PROGRESS_KEY);
    if (!raw) return 0;
    const data = JSON.parse(raw) as Record<string, SavedSpeechProgress>;
    return data[entryId]?.i ?? 0;
  } catch {
    return 0;
  }
}

function writeSpeechProgress(entryId: string, index: number) {
  try {
    const raw = localStorage.getItem(SPEECH_PROGRESS_KEY);
    const data: Record<string, SavedSpeechProgress> = raw ? JSON.parse(raw) : {};
    data[entryId] = { i: index, t: Date.now() };
    // Keep only the most recent N so localStorage doesn't grow unboundedly.
    const trimmed = Object.entries(data)
      .sort(([, a], [, b]) => b.t - a.t)
      .slice(0, SPEECH_PROGRESS_MAX_ENTRIES);
    localStorage.setItem(SPEECH_PROGRESS_KEY, JSON.stringify(Object.fromEntries(trimmed)));
  } catch {
    // ignore quota or parse errors
  }
}

function clearSpeechProgress(entryId: string) {
  try {
    const raw = localStorage.getItem(SPEECH_PROGRESS_KEY);
    if (!raw) return;
    const data = JSON.parse(raw) as Record<string, SavedSpeechProgress>;
    if (data[entryId]) {
      delete data[entryId];
      localStorage.setItem(SPEECH_PROGRESS_KEY, JSON.stringify(data));
    }
  } catch {
    // ignore
  }
}

function formatTime(seconds: number): string {
  if (!seconds || !isFinite(seconds)) return "0:00";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  if (h > 0) {
    return `${h}:${m.toString().padStart(2, "0")}:${s.toString().padStart(2, "0")}`;
  }
  return `${m}:${s.toString().padStart(2, "0")}`;
}

/** Ref for the bar's root: publishes its height as --player-h on <html>, so the app shell and the layouts end above the bar instead of under it. Measured, because the bar wraps to more than one row on a phone. */
function usePlayerHeightRef() {
  return useCallback((el: HTMLDivElement | null) => {
    if (!el) return;
    const root = document.documentElement;
    const publish = () => root.style.setProperty("--player-h", `${el.offsetHeight}px`);
    publish();
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(publish);
    observer?.observe(el);
    return () => {
      observer?.disconnect();
      root.style.removeProperty("--player-h");
    };
  }, []);
}

function AudioMode() {
  const playerRef = usePlayerHeightRef();
  const audioRef = useRef<HTMLAudioElement>(null);
  const lastSavedRef = useRef<number>(0);
  // Podcast resume. The lookup counter goes up on every track change and when the listener moves the position themselves, so a late answer for an older lookup is dropped. While `resumePendingRef` is set the saved position has not been applied yet, and nothing is saved: a save now would write the start of the episode over it.
  const resumeLookupRef = useRef(0);
  const resumePendingRef = useRef(false);
  // Read-aloud still being made (track.growing): the URL on the <audio>, where to carry on after loading a longer version, whether to play once it loads, and whether playback reached the end of what exists and is waiting for more.
  const loadedUrlRef = useRef<string | null>(null);
  const resumeAtRef = useRef<number | null>(null);
  const playOnLoadRef = useRef(false);
  const waitingForMoreRef = useRef(false);
  const setSelectedEntry = useUIStore((s) => s.setSelectedEntry);

  const {
    currentTrack,
    isPlaying,
    currentTime,
    duration,
    playbackRate,
    volume,
    pause,
    resume,
    setCurrentTime,
    setDuration,
    setPlaybackRate,
    setVolume,
    playNext,
    stop,
    queue,
  } = usePlayerStore();

  const updatePlayback = useUpdatePlayback();
  const markComplete = useMarkPlaybackComplete();

  /** Start the audio element. A refusal under the browser's autoplay policy is not an error: the player just shows as paused. */
  const playAudio = useCallback(() => {
    const audio = audioRef.current;
    if (!audio) return;
    audio.play().catch((err: unknown) => {
      const name = err instanceof Error ? err.name : "";
      // AbortError: a pause or a new source interrupted the start. NotSupportedError: the source failed, which the element's error event reports.
      if (name === "AbortError" || name === "NotSupportedError") return;
      usePlayerStore.getState().pause();
      if (name === "NotAllowedError") return;
      toast.error("Playback could not start.", { id: "audio-play-failed" });
    });
  }, []);

  /** Save where a podcast episode is. Skipped for read-aloud, before the saved position has been applied, at the very start and at the end. */
  const savePosition = (track: QueueItem | null) => {
    const audio = audioRef.current;
    if (!audio || !track || track.kind === "tts" || resumePendingRef.current || audio.ended) return;
    const position = Math.floor(audio.currentTime);
    if (position < 1) return;
    lastSavedRef.current = audio.currentTime;
    updatePlayback.mutate({ mediaId: track.mediaId, position });
  };

  /** The listener moved the position themselves, so the saved one no longer applies. */
  const cancelResume = () => {
    if (!resumePendingRef.current) return;
    resumeLookupRef.current++;
    resumeAtRef.current = null;
    resumePendingRef.current = false;
  };

  useEffect(() => {
    const audio = audioRef.current;
    if (!audio || !currentTrack) return;
    audio.src = currentTrack.audioUrl;
    loadedUrlRef.current = currentTrack.audioUrl;
    resumeAtRef.current = null;
    playOnLoadRef.current = false;
    waitingForMoreRef.current = false;
    lastSavedRef.current = 0;
    resumePendingRef.current = false;
    const lookup = ++resumeLookupRef.current;
    audio.defaultPlaybackRate = playbackRate;
    audio.playbackRate = playbackRate;
    audio.volume = volume;
    if (isPlaying) playAudio();

    // Read-aloud has its own resume (loadLonger); only podcast episodes have a saved position on the server.
    if (currentTrack.kind !== "tts") {
      const knownDuration = currentTrack.durationSeconds;
      resumePendingRef.current = true;
      // Playback has already started, so a slow or failed lookup costs nothing: the episode plays from the start.
      fetchPlaybackProgress(currentTrack.mediaId, RESUME_LOOKUP_TIMEOUT_MS)
        .catch(() => null)
        .then((progress) => {
          if (lookup !== resumeLookupRef.current) return;
          const el = audioRef.current;
          const hasMetadata = !!el && el.readyState >= 1;
          const start = resumeStartSeconds(progress, hasMetadata ? el.duration : knownDuration);
          if (!el || start <= 0) {
            resumePendingRef.current = false;
          } else if (hasMetadata) {
            el.currentTime = start;
            setCurrentTime(start);
            lastSavedRef.current = start;
            resumePendingRef.current = false;
          } else {
            // handleLoadedMetadata seeks once the audio can be positioned.
            resumeAtRef.current = start;
          }
        });
    }
  }, [currentTrack?.mediaId]); // eslint-disable-line react-hooks/exhaustive-deps

  /** Swap in the longer version of the same read-aloud audio and carry on from where playback is. */
  const loadLonger = useCallback(() => {
    const audio = audioRef.current;
    const track = usePlayerStore.getState().currentTrack;
    if (!audio || !track) return;
    resumeAtRef.current = audio.currentTime;
    playOnLoadRef.current = usePlayerStore.getState().isPlaying;
    waitingForMoreRef.current = false;
    loadedUrlRef.current = track.audioUrl;
    audio.src = track.audioUrl;
    // Loading a new source puts the element back to its default rate; keep the listener's speed.
    audio.playbackRate = usePlayerStore.getState().playbackRate;
  }, []);

  // A longer version arrived, or the audio was finished, while playback sat at the end of what it had.
  useEffect(() => {
    if (!currentTrack || currentTrack.kind !== "tts" || !waitingForMoreRef.current) return;
    if (currentTrack.audioUrl !== loadedUrlRef.current) {
      loadLonger();
    } else if (!currentTrack.growing) {
      waitingForMoreRef.current = false;
      playNext();
    }
  }, [currentTrack?.audioUrl, currentTrack?.growing]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const audio = audioRef.current;
    if (!audio) return;
    if (isPlaying) {
      // At the end of what exists, play() would start over; the longer version resumes instead.
      if (waitingForMoreRef.current) return;
      playAudio();
    } else {
      audio.pause();
    }
  }, [isPlaying, playAudio]);

  useEffect(() => {
    const audio = audioRef.current;
    if (!audio) return;
    // The default too, so a source loaded later (the next part of read-aloud audio) starts at this speed.
    audio.defaultPlaybackRate = playbackRate;
    audio.playbackRate = playbackRate;
  }, [playbackRate]);

  useEffect(() => {
    const audio = audioRef.current;
    if (audio) audio.volume = volume;
  }, [volume]);

  useEffect(() => {
    // Generated TTS tracks have a synthetic mediaId with no backend playback row.
    if (!currentTrack || !isPlaying || currentTrack.kind === "tts") return;
    const track = currentTrack;

    const timer = setInterval(() => {
      const audio = audioRef.current;
      if (audio && Math.abs(audio.currentTime - lastSavedRef.current) > 5) savePosition(track);
    }, SAVE_INTERVAL);

    return () => {
      clearInterval(timer);
      // On pause, and when another track takes over, so a reload resumes from here and not from the last 30-second save.
      savePosition(track);
    };
  }, [currentTrack?.mediaId, isPlaying]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleTimeUpdate = () => {
    const audio = audioRef.current;
    if (audio) setCurrentTime(audio.currentTime);
  };

  const handleLoadedMetadata = () => {
    const audio = audioRef.current;
    if (!audio) return;
    setDuration(audio.duration);
    if (resumeAtRef.current !== null) {
      let at = Math.min(resumeAtRef.current, audio.duration || resumeAtRef.current);
      if (resumePendingRef.current) {
        // A podcast's saved position, checked again now that the real duration is known.
        at = resumeStartSeconds({ position_seconds: resumeAtRef.current, is_completed: false }, audio.duration);
        lastSavedRef.current = at;
        resumePendingRef.current = false;
      }
      audio.currentTime = at;
      setCurrentTime(at);
      resumeAtRef.current = null;
      if (playOnLoadRef.current) playAudio();
      playOnLoadRef.current = false;
    }
  };

  /** The source could not be loaded or decoded (a dead enclosure URL, a dropped connection). Without this the player sits at 0:00. */
  const handleError = () => {
    const audio = audioRef.current;
    const track = usePlayerStore.getState().currentTrack;
    if (!audio || !track) return;
    // 1 is MEDIA_ERR_ABORTED: the load was replaced or canceled, not a failure.
    if (audio.error?.code === 1) return;
    // Keep the place when a long episode fails part-way through.
    savePosition(track);
    toast.error(
      track.kind === "tts" ? "The read-aloud audio could not be loaded." : "This episode's audio could not be loaded.",
      { id: "audio-load-failed" },
    );
    stop();
  };

  const handleEnded = () => {
    if (currentTrack?.kind === "tts") {
      // The end of the part made so far, not of the audio.
      if (currentTrack.audioUrl !== loadedUrlRef.current) {
        loadLonger();
        return;
      }
      if (currentTrack.growing) {
        waitingForMoreRef.current = true;
        return;
      }
    }
    if (currentTrack && currentTrack.kind !== "tts") {
      markComplete.mutate(currentTrack.mediaId);
    }
    playNext();
  };

  const handleSeek = (e: React.ChangeEvent<HTMLInputElement>) => {
    const time = Number(e.target.value);
    const audio = audioRef.current;
    if (audio) {
      cancelResume();
      audio.currentTime = time;
      setCurrentTime(time);
    }
  };

  const skipForward = () => {
    const audio = audioRef.current;
    if (audio) {
      cancelResume();
      audio.currentTime = Math.min(audio.currentTime + 30, audio.duration);
      setCurrentTime(audio.currentTime);
    }
  };

  const skipBack = () => {
    const audio = audioRef.current;
    if (audio) {
      cancelResume();
      audio.currentTime = Math.max(audio.currentTime - 15, 0);
      setCurrentTime(audio.currentTime);
    }
  };

  if (!currentTrack) return null;

  const progress = duration > 0 ? (currentTime / duration) * 100 : 0;

  return (
    <div ref={playerRef} className={styles.player} role="region" aria-label="Audio player">
      <audio
        ref={audioRef}
        onTimeUpdate={handleTimeUpdate}
        onLoadedMetadata={handleLoadedMetadata}
        onEnded={handleEnded}
        onError={handleError}
      />

      <button
        className={styles.trackInfo}
        onClick={() => currentTrack.entryId && setSelectedEntry(currentTrack.entryId)}
        title={currentTrack.entryId ? "Open article" : undefined}
      >
        {currentTrack.thumbnailUrl && (
          <img
            src={currentTrack.thumbnailUrl}
            alt=""
            className={styles.thumbnail}
          />
        )}
        <div className={styles.trackText}>
          <span className={styles.trackTitle}>{currentTrack.title}</span>
          <span className={styles.trackFeed}>{currentTrack.feedTitle}</span>
        </div>
      </button>

      <div className={styles.controls}>
        <Hint title="Back 15s">
          <button className={styles.controlBtn} onClick={skipBack} aria-label="Skip back 15 seconds">
            <IconRewindBackward15 size={20} stroke={1.75} aria-hidden />
          </button>
        </Hint>
        <button
          className={`${styles.controlBtn} ${styles.playBtn}`}
          onClick={() => (isPlaying ? pause() : resume())}
          aria-label={isPlaying ? "Pause" : "Play"}
        >
          {isPlaying ? <IconPlayerPauseFilled size={14} aria-hidden /> : <IconPlayerPlayFilled size={14} aria-hidden />}
        </button>
        <Hint title="Forward 30s">
          <button className={styles.controlBtn} onClick={skipForward} aria-label="Skip forward 30 seconds">
            <IconRewindForward30 size={20} stroke={1.75} aria-hidden />
          </button>
        </Hint>
      </div>

      <div className={styles.progressSection}>
        <span className={styles.time}>{formatTime(currentTime)}</span>
        <input
          type="range"
          min={0}
          max={duration || 0}
          value={currentTime}
          onChange={handleSeek}
          className={styles.progressBar}
          style={{ "--progress": `${progress}%` } as React.CSSProperties}
          aria-label="Playback progress"
        />
        <span className={styles.time}>{formatTime(duration)}</span>
      </div>

      <div className={styles.extras}>
        <Select
          variant="ghost"
          size="sm"
          value={playbackRate}
          onChange={(v) => setPlaybackRate(Number(v))}
          className={styles.rateSelect}
          aria-label="Playback speed"
        >
          {PLAYBACK_RATES.map((r) => (
            <option key={r} value={r}>
              {r}x
            </option>
          ))}
        </Select>

        <input
          type="range"
          min={0}
          max={1}
          step={0.05}
          value={volume}
          onChange={(e) => setVolume(Number(e.target.value))}
          className={styles.volumeSlider}
          title={`Volume: ${Math.round(volume * 100)}%`}
          aria-label={`Volume: ${Math.round(volume * 100)}%`}
        />

        {queue.length > 0 && <Chip pill>{queue.length} in queue</Chip>}

        <Hint title="Close player">
          <button
            className={`${styles.controlBtn} ${styles.closeBtn}`}
            onClick={() => {
              savePosition(currentTrack);
              stop();
            }}
            aria-label="Close player"
          >
            <IconX size={16} stroke={1.75} aria-hidden />
          </button>
        </Hint>
      </div>
    </div>
  );
}

function SpeechMode() {
  const playerRef = usePlayerHeightRef();
  const setSelectedEntry = useUIStore((s) => s.setSelectedEntry);
  const {
    speechTrack,
    speechIndex,
    speechTotal,
    speechPaused,
    playbackRate,
    isPlaying,
    setSpeechIndex,
    setSpeechPaused,
    setSpeechWord,
    speechSkipRequest,
    requestSpeechSkip,
    setPlaybackRate,
    stopSpeech,
  } = usePlayerStore();

  const [voices, setVoices] = useState<SpeechSynthesisVoice[]>([]);
  const [selectedVoiceURI, setSelectedVoiceURI] = useState<string | null>(
    () => localStorage.getItem(VOICE_STORAGE_KEY),
  );
  const selectedVoiceURIRef = useRef(selectedVoiceURI);
  const isReadingRef = useRef(false);
  const currentIndexRef = useRef(0);
  const paragraphsRef = useRef<string[]>([]);
  const playbackRateRef = useRef(playbackRate);
  const skipTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  // Generation token: bumped on every speakParagraph() / cancel so stale onend/onerror callbacks from canceled utterances are ignored. Without this, cancel() can fire onend for the previous utterance after the next one is already queued, and the same paragraph is read twice.
  const generationRef = useRef(0);
  const isSupported = typeof window !== "undefined" && "speechSynthesis" in window;

  // Keep refs in sync
  useEffect(() => { selectedVoiceURIRef.current = selectedVoiceURI; }, [selectedVoiceURI]);
  useEffect(() => { playbackRateRef.current = playbackRate; }, [playbackRate]);

  // Load voices
  useEffect(() => {
    if (!isSupported) return;
    const loadVoices = () => {
      const v = window.speechSynthesis.getVoices();
      if (v.length > 0) setVoices(v);
    };
    loadVoices();
    window.speechSynthesis.addEventListener("voiceschanged", loadVoices);
    return () => window.speechSynthesis.removeEventListener("voiceschanged", loadVoices);
  }, [isSupported]);

  // Clean up on unmount
  useEffect(() => {
    const genRef = generationRef;
    const skipRef = skipTimerRef;
    return () => {
      if (skipRef.current) {
        clearTimeout(skipRef.current);
        skipRef.current = null;
      }
      if (isSupported) {
        genRef.current++;
        window.speechSynthesis.cancel();
      }
    };
  }, [isSupported]);

  /** The voice the listener picked in the Voice menu, read fresh from the API to avoid stale closures. Null for "System voice": the utterance then has no voice set, and the browser speaks with the voice chosen in the operating system's settings (macOS Spoken Content, Windows Speech, Android text-to-speech). */
  const getVoice = useCallback((): SpeechSynthesisVoice | null => {
    const uri = selectedVoiceURIRef.current;
    if (!uri) return null;
    return window.speechSynthesis.getVoices().find((v) => v.voiceURI === uri) ?? null;
  }, []);

  const speakParagraph = useCallback(
    (index: number) => {
      if (!isSupported) return;
      const paragraphs = paragraphsRef.current;
      if (index < 0 || index >= paragraphs.length) {
        generationRef.current++;
        window.speechSynthesis.cancel();
        isReadingRef.current = false;
        // Reached the end — clear saved progress so the next play starts fresh.
        if (speechTrack) clearSpeechProgress(speechTrack.entryId);
        stopSpeech();
        return;
      }

      // Bump the generation token before cancel() so any onend/onerror that fires for the previous (just canceled) utterance is ignored.
      const myGen = ++generationRef.current;
      window.speechSynthesis.cancel();

      const text = paragraphs[index];
      if (!text.trim()) {
        currentIndexRef.current = index + 1;
        setSpeechIndex(index + 1);
        speakParagraph(index + 1);
        return;
      }

      const utterance = new SpeechSynthesisUtterance(text);
      const utteranceRate = playbackRateRef.current;
      utterance.rate = utteranceRate;
      utterance.pitch = 1.0;

      const voice = getVoice();
      if (voice) utterance.voice = voice;

      // Word-position table for the timer-based highlight fallback. Mobile browsers (Android Chrome especially) don't fire onboundary events for most voices, so without this the highlight stays frozen on mobile.
      const wordPositions: Array<{ start: number; len: number; t: number }> = [];
      // Approximate speech rate: ~15 chars/sec at rate 1.0 (~150 wpm with avg 6-char words). Scaled by the utterance rate.
      const charsPerSec = 15 * Math.max(0.1, utteranceRate);
      const wordRe = /\S+/g;
      let wm: RegExpExecArray | null;
      while ((wm = wordRe.exec(text)) !== null) {
        wordPositions.push({
          start: wm.index,
          len: wm[0].length,
          t: (wm.index / charsPerSec) * 1000,
        });
      }

      let boundaryFired = false;
      let fallbackInterval: ReturnType<typeof setInterval> | null = null;
      let fallbackStartTimer: ReturnType<typeof setTimeout> | null = null;
      let fallbackStartTime = 0;
      let fallbackPausedAt: number | null = null;
      let fallbackPausedDuration = 0;
      let fallbackWordIdx = -1;

      const stopFallback = () => {
        if (fallbackStartTimer) {
          clearTimeout(fallbackStartTimer);
          fallbackStartTimer = null;
        }
        if (fallbackInterval) {
          clearInterval(fallbackInterval);
          fallbackInterval = null;
        }
      };

      const startFallbackHighlight = () => {
        if (fallbackInterval || boundaryFired) return;
        if (wordPositions.length === 0) return;
        fallbackStartTime = Date.now();
        fallbackInterval = setInterval(() => {
          if (myGen !== generationRef.current || boundaryFired) {
            stopFallback();
            return;
          }
          const synth = window.speechSynthesis;
          if (synth.paused) {
            if (fallbackPausedAt === null) fallbackPausedAt = Date.now();
            return;
          }
          if (fallbackPausedAt !== null) {
            fallbackPausedDuration += Date.now() - fallbackPausedAt;
            fallbackPausedAt = null;
          }
          const elapsed = Date.now() - fallbackStartTime - fallbackPausedDuration;
          // Find the latest word whose start time has been reached.
          let idx = fallbackWordIdx;
          while (idx + 1 < wordPositions.length && wordPositions[idx + 1].t <= elapsed) {
            idx++;
          }
          if (idx !== fallbackWordIdx && idx >= 0) {
            fallbackWordIdx = idx;
            const w = wordPositions[idx];
            setSpeechWord(w.start, w.len);
          }
        }, 100);
      };

      utterance.onstart = () => {
        if (myGen !== generationRef.current) return;
        isReadingRef.current = true;
        setSpeechIndex(index);
        setSpeechWord(-1, 0);
        currentIndexRef.current = index;
        if (speechTrack) writeSpeechProgress(speechTrack.entryId, index);
        // Wait 350ms to see if the browser delivers real onboundary events. If not (mobile), start the timer-based estimator.
        fallbackStartTimer = setTimeout(() => {
          fallbackStartTimer = null;
          if (!boundaryFired) startFallbackHighlight();
        }, 350);
      };

      utterance.onboundary = (e) => {
        if (myGen !== generationRef.current) return;
        if (e.name === "word") {
          if (!boundaryFired) {
            boundaryFired = true;
            stopFallback();
          }
          const len = e.charLength ?? text.slice(e.charIndex).match(/^\S+/)?.[0]?.length ?? 0;
          setSpeechWord(e.charIndex, len);
        }
      };

      utterance.onend = () => {
        stopFallback();
        if (myGen !== generationRef.current) return;
        if (!isReadingRef.current) return;
        const nextIdx = index + 1;
        currentIndexRef.current = nextIdx;
        setSpeechIndex(nextIdx);
        speakParagraph(nextIdx);
      };

      utterance.onerror = (e) => {
        stopFallback();
        if (myGen !== generationRef.current) return;
        if (e.error !== "interrupted" && e.error !== "canceled") {
          if (import.meta.env.DEV) console.warn("Speech synthesis error:", e.error);
          if (isReadingRef.current) {
            const nextIdx = index + 1;
            currentIndexRef.current = nextIdx;
            setSpeechIndex(nextIdx);
            speakParagraph(nextIdx);
            return;
          }
        }
      };

      window.speechSynthesis.speak(utterance);
    },
    [isSupported, getVoice, setSpeechIndex, setSpeechWord, stopSpeech, speechTrack],
  );

  // Start speaking when speechTrack changes. Wait for the voices list to be populated first, otherwise getVoice() returns null and the first paragraph is read with the system default voice instead of the user's selection.
  useEffect(() => {
    if (!speechTrack || !isSupported) return;
    paragraphsRef.current = speechTrack.paragraphs;
    // Resume from where the user left off last time on this entry. If the saved index is past the end (entry was finished), start from the top.
    const saved = readSpeechProgress(speechTrack.entryId);
    const startIndex = saved > 0 && saved < speechTrack.paragraphs.length ? saved : 0;
    currentIndexRef.current = startIndex;
    if (startIndex !== 0) setSpeechIndex(startIndex);
    isReadingRef.current = true;

    let canceled = false;
    let startTimer: ReturnType<typeof setTimeout> | null = null;
    let fallbackTimer: ReturnType<typeof setTimeout> | null = null;

    const begin = () => {
      if (canceled) return;
      window.speechSynthesis.removeEventListener("voiceschanged", onVoicesReady);
      if (fallbackTimer) {
        clearTimeout(fallbackTimer);
        fallbackTimer = null;
      }
      // Small delay so any previous cancel() can settle first.
      startTimer = setTimeout(() => {
        if (!canceled) speakParagraph(startIndex);
      }, 50);
    };

    const onVoicesReady = () => {
      if (window.speechSynthesis.getVoices().length > 0) begin();
    };

    if (window.speechSynthesis.getVoices().length > 0) {
      begin();
    } else {
      window.speechSynthesis.addEventListener("voiceschanged", onVoicesReady);
      // Some browsers never fire voiceschanged — start anyway after 1s.
      fallbackTimer = setTimeout(begin, 1000);
    }

    return () => {
      canceled = true;
      window.speechSynthesis.removeEventListener("voiceschanged", onVoicesReady);
      if (startTimer) clearTimeout(startTimer);
      if (fallbackTimer) clearTimeout(fallbackTimer);
    };
  }, [speechTrack]); // eslint-disable-line react-hooks/exhaustive-deps

  // Handle stop from outside (e.g. entry change)
  useEffect(() => {
    if (!speechTrack && isReadingRef.current) {
      generationRef.current++;
      isReadingRef.current = false;
      window.speechSynthesis.cancel();
    }
  }, [speechTrack]);

  const handlePause = () => {
    window.speechSynthesis.pause();
    setSpeechPaused(true);
  };

  const handleResume = () => {
    window.speechSynthesis.resume();
    setSpeechPaused(false);
  };

  const skipTo = (index: number) => {
    if (skipTimerRef.current) {
      clearTimeout(skipTimerRef.current);
      skipTimerRef.current = null;
    }
    generationRef.current++;
    isReadingRef.current = false;
    window.speechSynthesis.cancel();
    currentIndexRef.current = index;
    setSpeechIndex(index);
    setSpeechPaused(false);
    skipTimerRef.current = setTimeout(() => {
      skipTimerRef.current = null;
      isReadingRef.current = true;
      speakParagraph(index);
    }, 50);
  };

  // Handle external skip requests (e.g. clicking a paragraph in the article)
  useEffect(() => {
    if (speechSkipRequest >= 0) {
      skipTo(speechSkipRequest);
      requestSpeechSkip(-1);
    }
  }, [speechSkipRequest]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleNext = () => {
    const nextIdx = Math.min(currentIndexRef.current + 1, paragraphsRef.current.length - 1);
    skipTo(nextIdx);
  };

  const handlePrev = () => {
    const prevIdx = Math.max(currentIndexRef.current - 1, 0);
    skipTo(prevIdx);
  };

  const handleStop = () => {
    if (skipTimerRef.current) {
      clearTimeout(skipTimerRef.current);
      skipTimerRef.current = null;
    }
    generationRef.current++;
    isReadingRef.current = false;
    window.speechSynthesis.cancel();
    paragraphsRef.current = [];
    stopSpeech();
  };

  // Refs for the latest handler closures so the Media Session and watchdog effects can call them without being re-registered on every render.
  const skipToRef = useRef(skipTo);
  const handleStopRef = useRef(handleStop);
  skipToRef.current = skipTo;
  handleStopRef.current = handleStop;

  // Chrome / Edge cut off speechSynthesis utterances at ~15s. Call pause()/resume() every 10s while speaking to keep the queue alive on long paragraphs. Skipped on mobile, where pause/resume is unreliable (iOS permanently stalls; Android Chrome silently drops speech); there the stall watchdog below recovers from cutoffs.
  useEffect(() => {
    if (!isSupported || !speechTrack || !isPlaying || speechPaused) return;
    if (isMobileDevice()) return;
    const interval = setInterval(() => {
      if (window.speechSynthesis.speaking && !window.speechSynthesis.paused) {
        window.speechSynthesis.pause();
        window.speechSynthesis.resume();
      }
    }, KEEP_ALIVE_INTERVAL);
    return () => clearInterval(interval);
  }, [isSupported, speechTrack, isPlaying, speechPaused]);

  // Stall watchdog. Mobile browsers stop speaking without firing onend or onerror in several cases (Android Chrome cutoff, app backgrounding, audio focus loss). If speechSynthesis.speaking has been false for STALL_RECOVERY_MS (3s) while we're still supposed to be reading, advance to the next paragraph, or stop if this was the last one.
  useEffect(() => {
    if (!isSupported || !speechTrack || !isPlaying || speechPaused) return;
    let lastSpeakingAt = Date.now();
    let hasEverSpoken = false;
    const watchdog = setInterval(() => {
      const synth = window.speechSynthesis;
      if (synth.speaking) {
        lastSpeakingAt = Date.now();
        hasEverSpoken = true;
        return;
      }
      // Don't recover while user-paused, before reading has started, or while waiting for the first utterance to begin (voice loading, slow synth startup, etc.).
      if (synth.paused || !isReadingRef.current || !hasEverSpoken) return;
      if (Date.now() - lastSpeakingAt < STALL_RECOVERY_MS) return;

      lastSpeakingAt = Date.now(); // debounce so we don't fire repeatedly
      const next = currentIndexRef.current + 1;
      if (next < paragraphsRef.current.length) {
        if (import.meta.env.DEV) {
          console.warn("[read-aloud] watchdog: speech stalled, advancing");
        }
        skipToRef.current(next);
      } else {
        // Already at the last paragraph, so stop.
        handleStopRef.current();
      }
    }, 1000);
    return () => clearInterval(watchdog);
  }, [isSupported, speechTrack, isPlaying, speechPaused]);

  // Media Session API: shows the player with native play/pause/skip controls in the OS media controls.
  // Skipped on mobile. Speech Synthesis doesn't route through the browser's media pipeline, so Android's audio focus manager tears down the session a few seconds after we declare playbackState = "playing" (no actual audio output backing it), which kills speech mid-paragraph. Re-enable once a silent audio loop plays alongside speech.
  useEffect(() => {
    if (!speechTrack) return;
    if (typeof navigator === "undefined" || !("mediaSession" in navigator)) return;
    if (isMobileDevice()) return;

    const ms = navigator.mediaSession;
    ms.metadata = new MediaMetadata({
      title: speechTrack.title,
      artist: speechTrack.feedTitle || "IntelFeed",
      album: "IntelFeed",
    });
    ms.playbackState = speechPaused ? "paused" : "playing";

    ms.setActionHandler("play", () => {
      window.speechSynthesis.resume();
      setSpeechPaused(false);
    });
    ms.setActionHandler("pause", () => {
      window.speechSynthesis.pause();
      setSpeechPaused(true);
    });
    ms.setActionHandler("nexttrack", () => {
      const next = Math.min(
        currentIndexRef.current + 1,
        paragraphsRef.current.length - 1,
      );
      skipToRef.current(next);
    });
    ms.setActionHandler("previoustrack", () => {
      const prev = Math.max(currentIndexRef.current - 1, 0);
      skipToRef.current(prev);
    });
    ms.setActionHandler("stop", () => handleStopRef.current());

    return () => {
      ms.setActionHandler("play", null);
      ms.setActionHandler("pause", null);
      ms.setActionHandler("nexttrack", null);
      ms.setActionHandler("previoustrack", null);
      ms.setActionHandler("stop", null);
      ms.metadata = null;
      ms.playbackState = "none";
    };
  }, [speechTrack, speechPaused, setSpeechPaused]);

  const handleVoiceChange = (uri: string) => {
    setSelectedVoiceURI(uri);
    localStorage.setItem(VOICE_STORAGE_KEY, uri);
  };

  if (!speechTrack || !isPlaying) return null;

  const progress = speechTotal > 0 ? ((speechIndex + 1) / speechTotal) * 100 : 0;

  return (
    <div ref={playerRef} className={styles.player} role="region" aria-label="Read aloud player">
      <button
        className={styles.trackInfo}
        onClick={() => setSelectedEntry(speechTrack.entryId)}
        title="Open article"
      >
        <div className={styles.speechIcon} aria-hidden="true">
          <IconVolume size={20} stroke={1.75} aria-hidden />
        </div>
        <div className={styles.trackText}>
          <span className={styles.trackTitle}>{speechTrack.title}</span>
          <span className={styles.trackFeed}>{speechTrack.feedTitle}</span>
        </div>
      </button>

      <div className={styles.controls}>
        <Hint title="Previous paragraph">
          <button className={styles.controlBtn} onClick={handlePrev} aria-label="Previous paragraph">
            <IconPlayerSkipBackFilled size={14} aria-hidden />
          </button>
        </Hint>
        <button
          className={`${styles.controlBtn} ${styles.playBtn}`}
          onClick={() => (speechPaused ? handleResume() : handlePause())}
          aria-label={speechPaused ? "Resume" : "Pause"}
        >
          {speechPaused ? <IconPlayerPlayFilled size={14} aria-hidden /> : <IconPlayerPauseFilled size={14} aria-hidden />}
        </button>
        <Hint title="Next paragraph">
          <button className={styles.controlBtn} onClick={handleNext} aria-label="Next paragraph">
            <IconPlayerSkipForwardFilled size={14} aria-hidden />
          </button>
        </Hint>
      </div>

      <div className={styles.progressSection}>
        <span className={styles.time}>{speechIndex + 1} / {speechTotal}</span>
        <input
          type="range"
          min={0}
          max={speechTotal - 1}
          value={speechIndex}
          onChange={(e) => skipTo(Number(e.target.value))}
          className={styles.progressBar}
          style={{ "--progress": `${progress}%` } as React.CSSProperties}
          aria-label="Reading progress"
        />
      </div>

      <div className={styles.extras}>
        <Select
          variant="ghost"
          size="sm"
          value={playbackRate}
          onChange={(v) => setPlaybackRate(Number(v))}
          className={styles.rateSelect}
          aria-label="Speech speed"
        >
          {PLAYBACK_RATES.map((r) => (
            <option key={r} value={r}>
              {r}x
            </option>
          ))}
        </Select>

        <Select
          variant="ghost"
          size="sm"
          className={`${styles.rateSelect} ${styles.voiceSelect}`}
          value={selectedVoiceURI || ""}
          onChange={handleVoiceChange}
          aria-label="Voice"
          title="Voice"
        >
          <option value="">System voice</option>
          {voices
            .filter((v) => v.lang.startsWith("en"))
            .map((v) => (
              <option key={v.voiceURI} value={v.voiceURI}>
                {v.name.replace(/\s*\(.*?\)\s*/g, "")}
              </option>
            ))}
          {voices.filter((v) => !v.lang.startsWith("en")).length > 0 && (
            <optgroup label="Other languages">
              {voices
                .filter((v) => !v.lang.startsWith("en"))
                .map((v) => (
                  <option key={v.voiceURI} value={v.voiceURI}>
                    {v.name.replace(/\s*\(.*?\)\s*/g, "")} ({v.lang})
                  </option>
                ))}
            </optgroup>
          )}
        </Select>

        <Hint title="Close player">
          <button
            className={`${styles.controlBtn} ${styles.closeBtn}`}
            onClick={handleStop}
            aria-label="Close player"
          >
            <IconX size={16} stroke={1.75} aria-hidden />
          </button>
        </Hint>
      </div>
    </div>
  );
}

export function AudioPlayer() {
  const mode = usePlayerStore((s) => s.mode);
  const hasAudio = usePlayerStore((s) => !!s.currentTrack);
  const hasSpeech = usePlayerStore((s) => !!s.speechTrack && s.isPlaying);

  if (mode === "speech" && hasSpeech) return <SpeechMode />;
  if (hasAudio) return <AudioMode />;
  return null;
}
