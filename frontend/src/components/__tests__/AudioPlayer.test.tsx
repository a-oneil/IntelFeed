import { act, fireEvent, render, screen } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { usePlayerStore } from "@/stores/playerStore";

// Mock playback hooks
vi.mock("@/hooks/usePlayback", () => ({
  useUpdatePlayback: vi.fn(() => ({ mutate: vi.fn() })),
  useMarkPlaybackComplete: vi.fn(() => ({ mutate: vi.fn() })),
  fetchPlaybackProgress: vi.fn(() => Promise.resolve(null)),
}));

vi.mock("@/stores/uiStore", () => ({
  useUIStore: vi.fn((selector: (s: Record<string, unknown>) => unknown) =>
    selector({
      setSelectedEntry: vi.fn(),
    })
  ),
}));

import { AudioPlayer } from "@/components/AudioPlayer";
import { fetchPlaybackProgress } from "@/hooks/usePlayback";
import { optionValues } from "@/test/select";

function createQueryClient() {
  return new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
}

function renderAudioPlayer() {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <AudioPlayer />
    </QueryClientProvider>
  );
}

describe("AudioPlayer", () => {
  beforeEach(() => {
    // Reset store state
    usePlayerStore.setState({
      mode: "audio",
      currentTrack: null,
      isPlaying: false,
      currentTime: 0,
      duration: 0,
      playbackRate: 1,
      volume: 1,
      queue: [],
      speechTrack: null,
      speechIndex: 0,
      speechTotal: 0,
      speechPaused: false,
    });
  });

  it("renders nothing when no track is playing", () => {
    const { container } = renderAudioPlayer();
    expect(container.innerHTML).toBe("");
  });

  it("renders player when track is set", () => {
    usePlayerStore.setState({
      currentTrack: {
        mediaId: "m1",
        entryId: "e1",
        title: "Test Episode",
        feedTitle: "Test Podcast",
        audioUrl: "https://example.com/ep.mp3",
        thumbnailUrl: null,
        durationSeconds: 3600,
      },
      isPlaying: true,
    });
    renderAudioPlayer();
    expect(screen.getByText("Test Episode")).toBeTruthy();
    expect(screen.getByText("Test Podcast")).toBeTruthy();
  });

  it("shows play button when paused", () => {
    usePlayerStore.setState({
      currentTrack: {
        mediaId: "m1",
        entryId: "e1",
        title: "Episode",
        feedTitle: "Show",
        audioUrl: "https://example.com/ep.mp3",
        thumbnailUrl: null,
        durationSeconds: 1800,
      },
      isPlaying: false,
    });
    renderAudioPlayer();
    expect(screen.getByRole("button", { name: "Play" })).toBeTruthy();
  });

  it("shows pause indicator when playing", () => {
    usePlayerStore.setState({
      currentTrack: {
        mediaId: "m1",
        entryId: "e1",
        title: "Episode",
        feedTitle: "Show",
        audioUrl: "https://example.com/ep.mp3",
        thumbnailUrl: null,
        durationSeconds: 1800,
      },
      isPlaying: true,
    });
    renderAudioPlayer();
    expect(screen.getByRole("button", { name: "Pause" })).toBeTruthy();
  });

  it("renders playback rate selector", () => {
    usePlayerStore.setState({
      currentTrack: {
        mediaId: "m1",
        entryId: "e1",
        title: "Episode",
        feedTitle: "Show",
        audioUrl: "https://example.com/ep.mp3",
        thumbnailUrl: null,
        durationSeconds: 1800,
      },
    });
    renderAudioPlayer();
    const rate = screen.getByRole("combobox", { name: "Playback speed" });
    expect(rate).toHaveTextContent("1x");
    expect(optionValues(rate)).toEqual(expect.arrayContaining(["1", "1.5", "2"]));
  });

  it("shows skip buttons", () => {
    usePlayerStore.setState({
      currentTrack: {
        mediaId: "m1",
        entryId: "e1",
        title: "Episode",
        feedTitle: "Show",
        audioUrl: "https://example.com/ep.mp3",
        thumbnailUrl: null,
        durationSeconds: 1800,
      },
    });
    renderAudioPlayer();
    expect(screen.getByRole("button", { name: "Skip back 15 seconds" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Skip forward 30 seconds" })).toBeTruthy();
  });

  it("shows queue badge when items in queue", () => {
    usePlayerStore.setState({
      currentTrack: {
        mediaId: "m1",
        entryId: "e1",
        title: "Episode 1",
        feedTitle: "Show",
        audioUrl: "https://example.com/ep1.mp3",
        thumbnailUrl: null,
        durationSeconds: 1800,
      },
      queue: [
        {
          mediaId: "m2",
          entryId: "e2",
          title: "Episode 2",
          feedTitle: "Show",
          audioUrl: "https://example.com/ep2.mp3",
          thumbnailUrl: null,
          durationSeconds: 2400,
        },
      ],
    });
    renderAudioPlayer();
    expect(screen.getByText("1 in queue")).toBeTruthy();
  });

  describe("read-aloud still being made", () => {
    const next = { mediaId: "podcast:next", entryId: "e2", title: "Next", feedTitle: "F", audioUrl: "/next.mp3", thumbnailUrl: null, durationSeconds: 60 };
    const growing = {
      mediaId: "tts:abc",
      entryId: "e1",
      title: "Article",
      feedTitle: "Feed",
      audioUrl: "/api/tts/file/abc.mp3?part=28",
      thumbnailUrl: null,
      durationSeconds: 28,
      kind: "tts" as const,
      growing: true,
    };

    beforeEach(() => {
      vi.spyOn(HTMLMediaElement.prototype, "play").mockResolvedValue(undefined);
      vi.spyOn(HTMLMediaElement.prototype, "pause").mockImplementation(() => {});
    });

    it("waits at the end of the part made so far, then carries on from there", () => {
      usePlayerStore.setState({ currentTrack: growing, isPlaying: true, queue: [next] });
      const { container } = renderAudioPlayer();
      const audio = container.querySelector("audio")!;
      expect(audio.getAttribute("src") ?? audio.src).toContain("part=28");

      // The end of the first part is not the end of the track: the queue does not move on.
      Object.defineProperty(audio, "currentTime", { configurable: true, writable: true, value: 28 });
      fireEvent.ended(audio);
      expect(usePlayerStore.getState().currentTrack?.mediaId).toBe("tts:abc");

      act(() => {
        usePlayerStore.getState().extendTrack("tts:abc", { audioUrl: "/api/tts/file/abc.mp3?part=270", durationSeconds: 270, growing: true });
      });
      expect(audio.src).toContain("part=270");
      Object.defineProperty(audio, "duration", { configurable: true, value: 270 });
      fireEvent.loadedMetadata(audio);
      expect(audio.currentTime).toBe(28);
    });

    it("keeps the chosen speed when the next part is loaded", () => {
      usePlayerStore.setState({ currentTrack: growing, isPlaying: true, queue: [], playbackRate: 1.5 });
      const { container } = renderAudioPlayer();
      const audio = container.querySelector("audio")!;
      expect(audio.playbackRate).toBe(1.5);

      // A browser resets the rate to the element's default whenever a new source is loaded; jsdom does not.
      const proto = Object.getOwnPropertyDescriptor(HTMLMediaElement.prototype, "src")!;
      Object.defineProperty(audio, "src", {
        configurable: true,
        get: () => proto.get!.call(audio),
        set: (value: string) => {
          proto.set!.call(audio, value);
          audio.playbackRate = audio.defaultPlaybackRate;
        },
      });

      Object.defineProperty(audio, "currentTime", { configurable: true, writable: true, value: 28 });
      fireEvent.ended(audio);
      act(() => {
        usePlayerStore.getState().extendTrack("tts:abc", { audioUrl: "/api/tts/file/abc.mp3?part=270", durationSeconds: 270, growing: true });
      });
      expect(audio.src).toContain("part=270");
      expect(audio.playbackRate).toBe(1.5);
    });

    it("moves on once the finished audio has played to its end", () => {
      usePlayerStore.setState({ currentTrack: growing, isPlaying: true, queue: [next] });
      const { container } = renderAudioPlayer();
      const audio = container.querySelector("audio")!;
      act(() => {
        usePlayerStore.getState().extendTrack("tts:abc", { audioUrl: "/api/tts/file/abc.mp3", durationSeconds: 300, growing: false });
      });
      // Still playing the first part: the finished file is loaded when that part ends.
      expect(audio.src).toContain("part=28");
      fireEvent.ended(audio);
      expect(audio.src).not.toContain("part=");
      fireEvent.ended(audio);
      expect(usePlayerStore.getState().currentTrack?.mediaId).toBe("podcast:next");
    });
  });
  describe("podcast resume", () => {
    const episode = {
      mediaId: "m1",
      entryId: "e1",
      title: "Episode",
      feedTitle: "Show",
      audioUrl: "https://example.com/ep.mp3",
      thumbnailUrl: null,
      durationSeconds: null,
      kind: "podcast" as const,
    };
    const lookup = vi.mocked(fetchPlaybackProgress);
    const saved = (position_seconds: number, is_completed = false) => ({
      id: "p1",
      entry_media_id: "m1",
      position_seconds,
      is_completed,
      updated_at: "2026-12-01T00:00:00Z",
    });
    /** Let the mocked lookup's promise chain settle. */
    const settle = () => act(async () => { await Promise.resolve(); await Promise.resolve(); });

    beforeEach(() => {
      lookup.mockReset();
      lookup.mockResolvedValue(null);
    });

    function start() {
      usePlayerStore.setState({ currentTrack: episode, isPlaying: true });
      const { container } = renderAudioPlayer();
      const audio = container.querySelector("audio")!;
      Object.defineProperty(audio, "currentTime", { configurable: true, writable: true, value: 0 });
      return audio;
    }

    it("seeks to the saved position once the audio can be positioned", async () => {
      lookup.mockResolvedValue(saved(1250));
      const audio = start();
      await settle();
      Object.defineProperty(audio, "duration", { configurable: true, value: 3600 });
      fireEvent.loadedMetadata(audio);
      expect(audio.currentTime).toBe(1250);
      expect(usePlayerStore.getState().currentTime).toBe(1250);
    });

    it("seeks at once when the answer arrives after the metadata", async () => {
      let answer: (p: ReturnType<typeof saved>) => void = () => {};
      lookup.mockReturnValue(new Promise((resolve) => { answer = resolve; }));
      const audio = start();
      Object.defineProperty(audio, "duration", { configurable: true, value: 3600 });
      Object.defineProperty(audio, "readyState", { configurable: true, value: 1 });
      fireEvent.loadedMetadata(audio);
      expect(audio.currentTime).toBe(0);
      answer(saved(1250));
      await settle();
      expect(audio.currentTime).toBe(1250);
    });

    it("starts a completed episode from the beginning", async () => {
      lookup.mockResolvedValue(saved(1250, true));
      const audio = start();
      await settle();
      Object.defineProperty(audio, "duration", { configurable: true, value: 3600 });
      fireEvent.loadedMetadata(audio);
      expect(audio.currentTime).toBe(0);
    });

    it("starts from the beginning when the saved position is at the end of the real duration", async () => {
      lookup.mockResolvedValue(saved(3595));
      const audio = start();
      await settle();
      Object.defineProperty(audio, "duration", { configurable: true, value: 3600 });
      fireEvent.loadedMetadata(audio);
      expect(audio.currentTime).toBe(0);
    });

    it("plays from the beginning when the lookup fails", async () => {
      lookup.mockRejectedValue(new Error("offline"));
      const audio = start();
      await settle();
      Object.defineProperty(audio, "duration", { configurable: true, value: 3600 });
      fireEvent.loadedMetadata(audio);
      expect(audio.currentTime).toBe(0);
      expect(usePlayerStore.getState().isPlaying).toBe(true);
    });

    it("drops the saved position when the listener seeks first", async () => {
      let answer: (p: ReturnType<typeof saved>) => void = () => {};
      lookup.mockReturnValue(new Promise((resolve) => { answer = resolve; }));
      const audio = start();
      Object.defineProperty(audio, "duration", { configurable: true, value: 3600 });
      Object.defineProperty(audio, "readyState", { configurable: true, value: 1 });
      fireEvent.loadedMetadata(audio);
      fireEvent.change(screen.getByLabelText("Playback progress"), { target: { value: "300" } });
      answer(saved(1250));
      await settle();
      expect(audio.currentTime).toBe(300);
    });

    it("does not look up a position for read-aloud", () => {
      usePlayerStore.setState({ currentTrack: { ...episode, mediaId: "tts:abc", kind: "tts" }, isPlaying: true });
      renderAudioPlayer();
      expect(lookup).not.toHaveBeenCalled();
    });

    it("does not save while the saved position has not been applied", async () => {
      const mutate = vi.fn();
      const { useUpdatePlayback } = await import("@/hooks/usePlayback");
      vi.mocked(useUpdatePlayback).mockReturnValue({ mutate } as unknown as ReturnType<typeof useUpdatePlayback>);
      lookup.mockReturnValue(new Promise(() => {}));
      const audio = start();
      audio.currentTime = 2;
      act(() => usePlayerStore.getState().pause());
      expect(mutate).not.toHaveBeenCalled();
    });

    it("saves the position on pause", async () => {
      const mutate = vi.fn();
      const { useUpdatePlayback } = await import("@/hooks/usePlayback");
      vi.mocked(useUpdatePlayback).mockReturnValue({ mutate } as unknown as ReturnType<typeof useUpdatePlayback>);
      const audio = start();
      await settle();
      audio.currentTime = 754.6;
      act(() => usePlayerStore.getState().pause());
      expect(mutate).toHaveBeenCalledWith({ mediaId: "m1", position: 754 });
    });

    it("stops the track when the audio cannot be loaded", async () => {
      const audio = start();
      await settle();
      Object.defineProperty(audio, "error", { configurable: true, value: { code: 4 } });
      fireEvent.error(audio);
      expect(usePlayerStore.getState().currentTrack).toBeNull();
      expect(usePlayerStore.getState().isPlaying).toBe(false);
    });
  });
});
