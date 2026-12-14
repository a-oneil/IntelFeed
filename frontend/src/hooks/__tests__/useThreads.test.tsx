import { act, renderHook, waitFor } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import type { StoryThreadDetail, ThreadListResponse } from "@/api/types";

vi.mock("@/api/client", () => ({
  default: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}));

const visitor = { current: false };
vi.mock("@/stores/authStore", () => ({
  isVisitorNow: () => visitor.current,
  useIsVisitor: () => visitor.current,
}));

import api from "@/api/client";
import { useMarkThreadRead, useThreadList, useToggleThreadBookmark, useToggleThreadStar } from "../useThreads";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const mockedApi = api as any;

const detail = {
  id: "t1",
  slug: "story",
  title: "A story",
  unread_count: 2,
  entry_count: 2,
  entry_ids: ["a", "b"],
  is_starred: false,
  is_bookmarked: false,
  tags: [],
  members: [
    { entry_id: "a", is_read: false },
    { entry_id: "b", is_read: false },
  ],
} as unknown as StoryThreadDetail;

function setup() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  queryClient.setQueryData(["thread", "story"], detail);
  queryClient.setQueryData<ThreadListResponse>(["threads", "open", 40], { threads: [detail], total: 1 });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );
  return { queryClient, wrapper };
}

describe("story star / bookmark / read hooks", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    visitor.current = false;
  });

  it("stars the story itself and shows it starred before the server answers", async () => {
    let resolve: (v: unknown) => void = () => {};
    mockedApi.put.mockReturnValue(new Promise((r) => (resolve = r)));
    const { queryClient, wrapper } = setup();
    const { result } = renderHook(() => useToggleThreadStar(), { wrapper });

    act(() => result.current.mutate({ id: "t1", slug: "story" }));
    await waitFor(() => expect(queryClient.getQueryData<StoryThreadDetail>(["thread", "story"])?.is_starred).toBe(true));
    expect(queryClient.getQueryData<ThreadListResponse>(["threads", "open", 40])?.threads[0].is_starred).toBe(true);
    expect(mockedApi.put).toHaveBeenCalledWith("/threads/t1/star");

    resolve({ data: { is_starred: true } });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
  });

  it("puts the bookmark back when the server refuses", async () => {
    mockedApi.put.mockRejectedValue(new Error("nope"));
    const { queryClient, wrapper } = setup();
    const { result } = renderHook(() => useToggleThreadBookmark(), { wrapper });

    act(() => result.current.mutate({ id: "t1", slug: "story" }));
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(mockedApi.put).toHaveBeenCalledWith("/threads/t1/bookmark");
    expect(queryClient.getQueryData<StoryThreadDetail>(["thread", "story"])?.is_bookmarked).toBe(false);
  });

  it("marks every article read and shows the story read", async () => {
    mockedApi.post.mockResolvedValue({ data: {} });
    const { queryClient, wrapper } = setup();
    const { result } = renderHook(() => useMarkThreadRead(), { wrapper });

    act(() => result.current.mutate({ thread: detail, read: true }));
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(mockedApi.post).toHaveBeenCalledWith("/entries/bulk-action", { entry_ids: ["a", "b"], action: "read" });
    const after = queryClient.getQueryData<StoryThreadDetail>(["thread", "story"]);
    expect(after?.unread_count).toBe(0);
    expect(after?.members.every((m) => m.is_read)).toBe(true);
  });

  it("marks every article unread", async () => {
    mockedApi.post.mockResolvedValue({ data: {} });
    const { wrapper } = setup();
    const { result } = renderHook(() => useMarkThreadRead(), { wrapper });

    act(() => result.current.mutate({ thread: detail, read: false }));
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(mockedApi.post).toHaveBeenCalledWith("/entries/bulk-action", { entry_ids: ["a", "b"], action: "unread" });
  });

  it("sends nothing for a visitor", async () => {
    visitor.current = true;
    const { wrapper } = setup();
    const { result } = renderHook(() => useToggleThreadStar(), { wrapper });
    act(() => result.current.mutate({ id: "t1", slug: "story" }));
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(mockedApi.put).not.toHaveBeenCalled();
  });
});

describe("useThreadList", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    visitor.current = false;
  });

  it("asks for the user's starred stories", async () => {
    mockedApi.get.mockResolvedValue({ data: { threads: [], total: 0 } });
    const { wrapper } = setup();
    const { result } = renderHook(() => useThreadList({ starred: true }), { wrapper });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(mockedApi.get).toHaveBeenCalledWith("/threads", { params: { starred: true, limit: 100 } });
  });

  it("doesn't run without a filter, or for a visitor", () => {
    const { wrapper } = setup();
    renderHook(() => useThreadList({}), { wrapper });
    visitor.current = true;
    renderHook(() => useThreadList({ bookmarked: true }), { wrapper });
    expect(mockedApi.get).not.toHaveBeenCalled();
  });
});
