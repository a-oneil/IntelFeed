import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement } from "react";
import type { ReactNode } from "react";

vi.mock("@/api/client", () => ({
  default: { get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), delete: vi.fn() },
}));

import api from "@/api/client";
import { useAuthStore } from "@/stores/authStore";
import type { User } from "@/api/types";
import { entryDetailKey, useEntry } from "../useEntries";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const mockedApi = api as any;

function signIn(settings: Record<string, unknown>) {
  useAuthStore.setState({
    accessToken: "token",
    refreshToken: "refresh",
    user: { id: "u1", username: "analyst", settings } as unknown as User,
  });
}

function wrapper() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return function Wrapper({ children }: { children: ReactNode }) {
    return createElement(QueryClientProvider, { client: queryClient }, children);
  };
}

/* The reader follows the reader's own priority cut-off: the article is asked for with it, so it shows the score its row showed in the list. */
describe("useEntry and the priority cut-off", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockedApi.get.mockImplementation(async (_url: string, config?: { params?: { priority_floor?: number } }) => ({
      // The server gives the score only at or above the cut-off it was asked with (8.6 when asked with none).
      data: { id: "e1", title: "Article", priority_score: 6 >= (config?.params?.priority_floor ?? 8.6) ? 6 : null },
    }));
  });

  afterEach(() => {
    useAuthStore.setState({ accessToken: null, refreshToken: null, user: null });
  });

  it("on Automatic asks for the article exactly as before", async () => {
    signIn({});
    const { result } = renderHook(() => useEntry("e1"), { wrapper: wrapper() });
    await waitFor(() => expect(result.current.data).toBeDefined());

    expect(mockedApi.get).toHaveBeenCalledWith("/entries/e1", { params: undefined });
    expect(entryDetailKey("e1")).toEqual(["entry", "e1"]);
    expect(result.current.data?.priority_score).toBeNull();
  });

  it("sends the reader's cut-off, and keys the article by it", async () => {
    signIn({ priority_floor: 5 });
    const { result } = renderHook(() => useEntry("e1"), { wrapper: wrapper() });
    await waitFor(() => expect(result.current.data).toBeDefined());

    expect(mockedApi.get).toHaveBeenCalledWith("/entries/e1", { params: { priority_floor: 5 } });
    expect(entryDetailKey("e1")).toEqual(["entry", "e1", { priority_floor: 5 }]);
    expect(result.current.data?.priority_score).toBe(6);
  });

  it("reloads the open article when the cut-off changes", async () => {
    signIn({ priority_floor: 5 });
    const { result } = renderHook(() => useEntry("e1"), { wrapper: wrapper() });
    await waitFor(() => expect(result.current.data?.priority_score).toBe(6));

    // Back to Automatic: the article loses the score its row lost.
    act(() => signIn({ priority_floor: null }));
    await waitFor(() => expect(result.current.data?.priority_score).toBeNull());
    expect(mockedApi.get).toHaveBeenLastCalledWith("/entries/e1", { params: undefined });
    // The article stayed on screen while it reloaded.
    expect(result.current.data?.title).toBe("Article");
  });

  it("a visitor's article is asked for with no cut-off", async () => {
    const { result } = renderHook(() => useEntry("e1"), { wrapper: wrapper() });
    await waitFor(() => expect(result.current.data).toBeDefined());
    expect(mockedApi.get).toHaveBeenCalledWith("/entries/e1", { params: undefined });
  });
});
