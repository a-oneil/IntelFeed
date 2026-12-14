import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useTts } from "../useTts";

const mocks = vi.hoisted(() => ({
  info: vi.fn(),
  post: vi.fn(),
  play: vi.fn(),
  loading: vi.fn(),
  dismiss: vi.fn(),
  success: vi.fn(),
  extendTrack: vi.fn(),
  player: { currentTrack: null as null | { mediaId: string; audioUrl: string } },
}));

vi.mock("@/api/client", () => ({ default: { post: mocks.post } }));
vi.mock("@/stores/authStore", () => ({
  selectIsVisitor: () => false,
  useAuthStore: { getState: () => ({ accessToken: "test-token" }) },
}));
vi.mock("@/stores/playerStore", () => ({
  usePlayerStore: Object.assign(
    (select: (state: { play: typeof mocks.play }) => unknown) => select({ play: mocks.play }),
    { getState: () => ({ currentTrack: mocks.player.currentTrack, extendTrack: mocks.extendTrack }) },
  ),
}));
vi.mock("sonner", () => ({ toast: { loading: mocks.loading, dismiss: mocks.dismiss, success: mocks.success, info: mocks.info } }));

const args = { source: "entry" as const, id: "entry-1", track: { entryId: "entry-1", title: "Article", feedTitle: "Feed" } };
const ready = { data: { status: "ready", cache_key: "audio-1" } };

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => { resolve = r; });
  return { promise, resolve };
}

describe("useTts cancellation", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("still plays through the global player after the caller unmounts", async () => {
    // A day divider scrolled out of the virtual list, or a closed reader, must not drop the audio the user asked for.
    const response = deferred<typeof ready>();
    mocks.post.mockReturnValueOnce(response.promise);
    const { result, unmount } = renderHook(() => useTts());
    let pending!: ReturnType<typeof result.current.start>;
    act(() => { pending = result.current.start(args); });
    unmount();
    response.resolve(ready);
    expect(await pending).toBe(true);
    expect(mocks.play).toHaveBeenCalledTimes(1);
  });

  it("stops polling when canceled and clears preparing state", async () => {
    vi.useFakeTimers();
    mocks.post.mockResolvedValue({ data: { status: "pending", cache_key: "audio-1" } });
    const { result } = renderHook(() => useTts());
    let pending!: ReturnType<typeof result.current.start>;
    await act(async () => { pending = result.current.start(args); });
    expect(result.current.isPreparing).toBe(true);
    act(() => { result.current.cancel(); });
    await act(async () => { await vi.advanceTimersByTimeAsync(1500); });
    expect(await pending).toBeNull();
    expect(result.current.isPreparing).toBe(false);
    expect(mocks.post).toHaveBeenCalledTimes(1);
    expect(mocks.play).not.toHaveBeenCalled();
  });

  it("keeps a superseded request canceled when a new request starts", async () => {
    const oldResponse = deferred<typeof ready>();
    const newResponse = deferred<typeof ready>();
    mocks.post.mockReturnValueOnce(oldResponse.promise).mockReturnValueOnce(newResponse.promise);
    const { result } = renderHook(() => useTts());
    let oldRequest!: ReturnType<typeof result.current.start>;
    let newRequest!: ReturnType<typeof result.current.start>;
    act(() => { oldRequest = result.current.start(args); });
    act(() => { newRequest = result.current.start(args); });
    await act(async () => { oldResponse.resolve(ready); await oldRequest; });
    expect(await oldRequest).toBeNull();
    expect(result.current.isPreparing).toBe(true);
    expect(mocks.play).not.toHaveBeenCalled();
    await act(async () => { newResponse.resolve(ready); await newRequest; });
    expect(await newRequest).toBe(true);
    expect(result.current.isPreparing).toBe(false);
    expect(mocks.play).toHaveBeenCalledTimes(1);
  });

  it("still requests browser fallback on a real preparation failure", async () => {
    mocks.post.mockRejectedValueOnce(new Error("Read-aloud unavailable"));
    const { result } = renderHook(() => useTts());
    await act(async () => { expect(await result.current.start(args)).toBe(false); });
    expect(result.current.isPreparing).toBe(false);
    expect(mocks.play).not.toHaveBeenCalled();
    expect(mocks.info).not.toHaveBeenCalled();
  });

  it("says why the server voice failed, then requests browser fallback", async () => {
    mocks.post.mockResolvedValueOnce({ data: { status: "error", cache_key: "audio-1", error: "Quota used up." } });
    const { result } = renderHook(() => useTts());
    await act(async () => { expect(await result.current.start(args)).toBe(false); });
    expect(mocks.info).toHaveBeenCalledWith("Using the browser voice", expect.objectContaining({ description: "Quota used up." }));
    expect(mocks.play).not.toHaveBeenCalled();
  });

  it("says why when the engine is stopped, then requests browser fallback", async () => {
    mocks.post.mockRejectedValueOnce({
      response: { data: { error: { code: "tts_engine_stopped", message: "Engine is stopped." } } },
    });
    const { result } = renderHook(() => useTts());
    await act(async () => { expect(await result.current.start(args)).toBe(false); });
    expect(mocks.info).toHaveBeenCalledWith("Using the browser voice", expect.objectContaining({ description: "Engine is stopped." }));
    expect(mocks.play).not.toHaveBeenCalled();
  });
});

describe("useTts on audio still being made", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.player.currentTrack = null;
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("plays the first part at once, then hands the player each longer version", async () => {
    vi.useFakeTimers();
    mocks.post
      .mockResolvedValueOnce({ data: { status: "pending", cache_key: "audio-1", duration: null } })
      .mockResolvedValueOnce({ data: { status: "pending", cache_key: "audio-1", duration: 28.4 } })
      .mockResolvedValueOnce({ data: { status: "pending", cache_key: "audio-1", duration: 270.1 } })
      .mockResolvedValueOnce({ data: { status: "ready", cache_key: "audio-1", duration: 1645.4 } });
    mocks.play.mockImplementation((item: { mediaId: string; audioUrl: string }) => {
      mocks.player.currentTrack = item;
    });
    const { result } = renderHook(() => useTts());
    let pending!: ReturnType<typeof result.current.start>;
    await act(async () => { pending = result.current.start(args); });
    await act(async () => { await vi.advanceTimersByTimeAsync(1500); });
    expect(await pending).toBe(true);

    // Started on the first 28 s, before the audio was finished.
    const item = mocks.play.mock.calls[0][0];
    expect(item.growing).toBe(true);
    expect(item.durationSeconds).toBe(28.4);
    expect(item.audioUrl).toContain("part=28.4");
    // Only the first call may start a new try; every later one is a poll.
    expect(mocks.post.mock.calls[0][2]?.params).toBeUndefined();
    expect(mocks.post.mock.calls[1][2]?.params).toEqual({ poll: true });

    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    expect(mocks.extendTrack).toHaveBeenLastCalledWith(
      "tts:audio-1",
      expect.objectContaining({ durationSeconds: 270.1, growing: true, audioUrl: expect.stringContaining("part=270.1") }),
    );
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    expect(mocks.extendTrack).toHaveBeenLastCalledWith(
      "tts:audio-1",
      expect.objectContaining({ durationSeconds: 1645.4, growing: false, audioUrl: expect.not.stringContaining("part=") }),
    );
    expect(mocks.post).toHaveBeenCalledTimes(4);
    expect(mocks.post.mock.calls[3][2]?.params).toEqual({ poll: true });
  });

  it("stops following once the listener moves to other audio", async () => {
    vi.useFakeTimers();
    mocks.post.mockResolvedValue({ data: { status: "pending", cache_key: "audio-1", duration: 30 } });
    mocks.play.mockImplementation((item: { mediaId: string; audioUrl: string }) => {
      mocks.player.currentTrack = item;
    });
    const { result } = renderHook(() => useTts());
    await act(async () => { expect(await result.current.start(args)).toBe(true); });
    mocks.player.currentTrack = { mediaId: "podcast:other", audioUrl: "/x.mp3" };
    await act(async () => { await vi.advanceTimersByTimeAsync(9000); });
    expect(mocks.post).toHaveBeenCalledTimes(1);
    expect(mocks.extendTrack).not.toHaveBeenCalled();
  });
});
