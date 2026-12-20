import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const openSession = vi.fn();
vi.mock("@/hooks/useAutomationPlatform", () => ({
  useOpenEditorSession: () => ({ mutateAsync: openSession }),
}));

const toastError = vi.fn();
vi.mock("sonner", () => ({ toast: { error: (...args: unknown[]) => toastError(...args) } }));

import { useEditorSession } from "../useEditorSession";

const HOUR = 3600 * 1000;
const SESSION = { expires_in: 12 * 3600 };

/** Let the pending promise chain settle without moving the clock. */
const settle = () => act(() => vi.advanceTimersByTimeAsync(0));

describe("useEditorSession", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    openSession.mockReset();
    toastError.mockReset();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true }));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("is ready once the session opens and the editor answers", async () => {
    openSession.mockResolvedValue(SESSION);
    const { result } = renderHook(() => useEditorSession());
    expect(result.current).toBe("opening");
    await settle();
    expect(result.current).toBe("ready");
  });

  it("is unreachable when the session cannot be opened", async () => {
    openSession.mockRejectedValue(new Error("403"));
    const { result } = renderHook(() => useEditorSession());
    await settle();
    expect(result.current).toBe("unreachable");
  });

  it("is unreachable when the session opens but the editor does not answer", async () => {
    openSession.mockResolvedValue(SESSION);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false }));
    const { result } = renderHook(() => useEditorSession());
    await settle();
    expect(result.current).toBe("unreachable");
  });

  it("renews halfway through the session, not before", async () => {
    openSession.mockResolvedValue(SESSION);
    renderHook(() => useEditorSession());
    await settle();
    expect(openSession).toHaveBeenCalledTimes(1);
    await act(() => vi.advanceTimersByTimeAsync(6 * HOUR - 1000));
    expect(openSession).toHaveBeenCalledTimes(1);
    await act(() => vi.advanceTimersByTimeAsync(1000));
    expect(openSession).toHaveBeenCalledTimes(2);
  });

  it("keeps the editor open and retries when a renewal fails", async () => {
    openSession.mockResolvedValueOnce(SESSION).mockRejectedValue(new Error("network"));
    const { result } = renderHook(() => useEditorSession());
    await settle();
    await act(() => vi.advanceTimersByTimeAsync(6 * HOUR));
    expect(openSession).toHaveBeenCalledTimes(2);
    expect(result.current).toBe("ready");
    // Six hours of the session remain, so nothing is reported yet.
    expect(toastError).not.toHaveBeenCalled();
    await act(() => vi.advanceTimersByTimeAsync(60 * 1000));
    expect(openSession).toHaveBeenCalledTimes(3);
    expect(result.current).toBe("ready");
  });

  it("warns once when the session is about to end and still cannot be renewed", async () => {
    openSession.mockResolvedValueOnce(SESSION).mockRejectedValue(new Error("network"));
    const { result } = renderHook(() => useEditorSession());
    await settle();
    await act(() => vi.advanceTimersByTimeAsync(12 * HOUR));
    expect(result.current).toBe("ready");
    expect(toastError).toHaveBeenCalledTimes(1);
  });

  it("stops renewing after unmount", async () => {
    openSession.mockResolvedValue(SESSION);
    const { unmount } = renderHook(() => useEditorSession());
    await settle();
    unmount();
    await act(() => vi.advanceTimersByTimeAsync(12 * HOUR));
    expect(openSession).toHaveBeenCalledTimes(1);
  });
});
