import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { StoryThread } from "@/api/types";

vi.mock("@/api/client", () => ({
  default: {
    post: vi.fn(() => Promise.resolve({ data: {} })),
    put: vi.fn(() => Promise.resolve({ data: {} })),
    delete: vi.fn(() => Promise.resolve({ data: {} })),
    get: vi.fn(() => Promise.resolve({ data: [] })),
  },
}));

vi.mock("@/hooks/useEntries", () => ({
  useBulkAction: vi.fn(),
}));

vi.mock("@/hooks/useTags", () => ({
  useTags: vi.fn(() => ({
    data: [{ id: "tag-1", name: "Incident", color: "#ef4444", entry_count: 3, is_global: true }],
  })),
  useBulkTag: vi.fn(() => ({ mutate: vi.fn() })),
  useBulkUntag: vi.fn(() => ({ mutate: vi.fn() })),
}));

vi.mock("@/hooks/useIntelligence", () => ({
  useBulkExtract: vi.fn(() => ({ mutate: vi.fn() })),
}));

import api from "@/api/client";
import { useBulkAction } from "@/hooks/useEntries";
import { useUIStore } from "@/stores/uiStore";
import { BulkActionsToolbar } from "../BulkActionsToolbar";

function makeStory(overrides: Partial<StoryThread> = {}): StoryThread {
  return {
    id: "thread-1",
    slug: "bluemoon-exploit-kit",
    title: "BlueMoon exploit kit",
    summary: null,
    status: "open",
    entry_count: 3,
    source_count: 2,
    echo_count: 0,
    first_seen: null,
    last_seen: null,
    peak_at: null,
    key_entities: [],
    unread_count: 3,
    new_since_opened: 3,
    unread_beats: 3,
    top_score: 7.4,
    top_entry_id: "e1",
    entry_ids: ["e1", "e2", "e3"],
    narrated_at: null,
    is_starred: false,
    is_bookmarked: false,
    tags: [],
    ...overrides,
  };
}

function renderToolbar(props: {
  selectedIds: Set<string>;
  selectedThreads?: StoryThread[];
  totalCount?: number;
  onSelectAll?: () => void;
  onClearSelection?: () => void;
}) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const onClearSelection = props.onClearSelection ?? vi.fn();
  const onSelectAll = props.onSelectAll ?? vi.fn();
  render(
    <QueryClientProvider client={queryClient}>
      <BulkActionsToolbar
        selectedIds={props.selectedIds}
        selectedThreads={props.selectedThreads}
        totalCount={props.totalCount ?? props.selectedIds.size}
        onSelectAll={onSelectAll}
        onClearSelection={onClearSelection}
      />
    </QueryClientProvider>,
  );
  return { onClearSelection, onSelectAll };
}

describe("BulkActionsToolbar with selected stories", () => {
  const bulkMutate = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
    useUIStore.setState({ dismissedThreadIds: [] });
    bulkMutate.mockImplementation((_payload: unknown, opts?: { onSuccess?: () => void }) => {
      opts?.onSuccess?.();
    });
    vi.mocked(useBulkAction).mockReturnValue({
      mutate: bulkMutate,
    } as unknown as ReturnType<typeof useBulkAction>);
  });

  it("counts each selected story once alongside standalone articles", () => {
    const story = makeStory();
    renderToolbar({
      selectedIds: new Set(["e1", "e2", "e3", "standalone-1"]),
      selectedThreads: [story],
      totalCount: 10,
    });

    expect(screen.getByText("2 selected")).toBeInTheDocument();
  });

  it("Star stars the story itself and only bulk-stars standalone articles", async () => {
    const story = makeStory({ is_starred: false });
    const { onClearSelection } = renderToolbar({
      selectedIds: new Set(["e1", "e2", "e3", "standalone-1"]),
      selectedThreads: [story],
    });

    fireEvent.click(screen.getByRole("button", { name: "Star" }));

    await waitFor(() => expect(onClearSelection).toHaveBeenCalledTimes(1));
    expect(api.put).toHaveBeenCalledWith("/threads/thread-1/star");
    expect(api.post).toHaveBeenCalledWith("/entries/bulk-action", {
      entry_ids: ["standalone-1"],
      action: "star",
    });
  });

  it("Bookmark skips toggling a story that is already bookmarked", async () => {
    const alreadyBookmarked = makeStory({ is_bookmarked: true });
    const { onClearSelection } = renderToolbar({
      selectedIds: new Set(["e1", "e2", "e3"]),
      selectedThreads: [alreadyBookmarked],
    });

    fireEvent.click(screen.getByRole("button", { name: "Bookmark" }));

    await waitFor(() => expect(onClearSelection).toHaveBeenCalledTimes(1));
    expect(api.put).not.toHaveBeenCalled();
  });

  it("Tag attaches and removes tags on the story itself alongside standalone articles", async () => {
    const story = makeStory();
    renderToolbar({
      selectedIds: new Set(["e1", "e2", "e3", "standalone-1"]),
      selectedThreads: [story],
    });

    fireEvent.click(screen.getByRole("button", { name: "Tag" }));
    fireEvent.click(screen.getByRole("button", { name: "Incident" }));

    await waitFor(() => {
      expect(api.post).toHaveBeenCalledWith("/tags/threads/thread-1", { tag_ids: ["tag-1"] });
      expect(api.post).toHaveBeenCalledWith("/tags/entries/bulk-tag", {
        entry_ids: ["standalone-1"],
        tag_ids: ["tag-1"],
      });
    });
  });

  it("Hide hides every member article and dismisses the story row", () => {
    const story = makeStory();
    const { onClearSelection } = renderToolbar({
      selectedIds: new Set(["e1", "e2", "e3"]),
      selectedThreads: [story],
    });

    fireEvent.click(screen.getByRole("button", { name: "Hide" }));

    expect(bulkMutate).toHaveBeenCalledWith(
      { entry_ids: ["e1", "e2", "e3"], action: "hide" },
      expect.any(Object),
    );
    expect(useUIStore.getState().dismissedThreadIds).toContain("thread-1");
    expect(onClearSelection).toHaveBeenCalledTimes(1);
  });
});
