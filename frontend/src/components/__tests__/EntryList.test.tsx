import { render, screen, fireEvent, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { Entry, CursorPaginatedResponse } from "@/api/types";

// Mock the hooks
vi.mock("@/hooks/useEntries", () => ({
  useEntries: vi.fn(),
  useReadingList: vi.fn(),
  useEntriesCount: vi.fn(() => ({ data: undefined })),
  useUnreadRows: vi.fn(() => ({ data: undefined })),
  useMarkRead: vi.fn(() => ({ mutate: vi.fn() })),
  useMarkAllRead: vi.fn(() => ({ mutate: vi.fn() })),
  useToggleStar: vi.fn(() => ({ mutate: vi.fn() })),
  useToggleBookmark: vi.fn(() => ({ mutate: vi.fn() })),
  useBulkAction: vi.fn(() => ({ mutate: vi.fn() })),
  usePriorityQueueCount: vi.fn(() => 0),
  usePriorityUnreadCount: vi.fn(() => ({ data: 0 })),
  toastMarkedRead: vi.fn(),
}));

// Stories the user starred or bookmarked, listed beside the articles in those folders.
const mockThreadList: { current: { threads: StoryThread[]; total: number } | undefined } = { current: undefined };
vi.mock("@/hooks/useThreads", () => ({
  useThreadList: vi.fn((_filters: unknown, opts: { enabled?: boolean } = {}) => ({
    data: opts.enabled === false ? undefined : mockThreadList.current,
  })),
  useThread: vi.fn(() => ({ data: undefined, isLoading: false })),
}));

vi.mock("@/hooks/useFeeds", () => ({
  useFeeds: vi.fn(() => ({ data: { items: [] } })),
}));


vi.mock("@/hooks/useEntryIntelBadges", () => ({
  useEntryIntelBadges: vi.fn(() => new Map()),
}));

vi.mock("@/hooks/usePullToRefresh", () => ({
  usePullToRefresh: vi.fn(() => ({ ref: { current: null }, isPulling: false, pullDistance: 0 })),
}));

vi.mock("@/components/SwipeableEntryRow", () => ({
  SwipeableEntryRow: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));

vi.mock("@/components/CVEGroupRow", () => ({
  CVEGroupRow: () => null,
}));

vi.mock("@/components/EntryIntelBadges", () => ({
  EntryIntelBadges: () => null,
}));

vi.mock("@/components/IntelLevelBadge", () => ({
  IntelLevelBadge: () => null,
}));

vi.mock("@/components/feedModal/EditFeedModal", () => ({
  EditFeedModal: () => null,
}));

vi.mock("dompurify", () => ({
  default: { sanitize: (html: string) => html },
}));

let renderVirtualRows = false;
vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({
    count,
    getItemKey,
  }: {
    count: number;
    getItemKey: (i: number) => string;
  }) => ({
    getVirtualItems: () =>
      renderVirtualRows
        ? Array.from({ length: count }, (_, index) => ({
            index,
            key: getItemKey(index),
            start: index * 40,
            size: 40,
          }))
        : [],
    getTotalSize: () => (renderVirtualRows ? count * 40 : 0),
    scrollToIndex: vi.fn(),
    measureElement: vi.fn(),
    measure: vi.fn(),
  }),
}));

// Mock the UI store
const mockUiState: Record<string, unknown> = {};

vi.mock("@/stores/uiStore", () => ({
  EMPTY_TABLE_LAYOUT: {
    columnVisibility: {},
    columnWidths: {},
    columnOrder: [],
    textFilters: {},
    hasFilters: {},
    choiceFilters: {},
    clientSort: null,
  },
  useUIStore: vi.fn((selector: (s: Record<string, unknown>) => unknown) =>
    selector(Object.assign({
      selectedFeedId: null,
      selectedCategoryId: null,
      showUnreadOnly: false,
      unreadFallbackActive: false,
      setUnreadFallbackActive: vi.fn(),
      toggleUnreadOnly: vi.fn(),
      setShowUnreadOnly: vi.fn(),
      setSelectedEntry: vi.fn(),
      selectedEntryId: null,
      viewMode: "expanded",
      setViewMode: vi.fn(),
      virtualFolder: null,
      markReadOnScroll: false,
      toggleMarkReadOnScroll: vi.fn(),
      readerOpen: false,
      sortOrder: "newest",
      setSortOrder: vi.fn(),
      groupByFeed: false,
      groupByCVE: false,
      tables: {},
      selectedEntryIds: new Set(),
      lastSelectedIndex: null,
      toggleEntrySelection: vi.fn(),
      setEntrySelection: vi.fn(),
      clearEntrySelection: vi.fn(),
      setLastSelectedIndex: vi.fn(),
      selectAllEntries: vi.fn(),
      setEntryNavigationIds: vi.fn(),
      setReaderNavKeys: vi.fn(),
      readerNavKeys: [],
      selectedThreadSlug: null,
      dismissedThreadIds: [],
      entryNavigationIds: [],
      entryNavTrail: [],
      entryNavTrailIndex: -1,
    }, mockUiState))
  ),
}));

import { useEntries, useReadingList, useMarkAllRead } from "@/hooks/useEntries";
import { EntryList } from "@/components/EntryList";
import type { ReadingListRow, StoryThread } from "@/api/types";

const mockUseEntries = vi.mocked(useEntries);
const mockUseReadingList = vi.mocked(useReadingList);

/** The main list (every feed, sorted by date or priority) is served assembled, as rows. A test sets the rows it wants; left alone, the list is the articles the test gave `useEntries`, one row each, so a test about articles need not know which request carried them. */
type DayTotals = { day: string | null; ranked: number; lower: number; total: number };
const mockReadingList: {
  rows: ReadingListRow[] | null;
  total: number | null;
  days: DayTotals[] | null;
  threshold: number | null;
} = {
  rows: null,
  total: null,
  days: null,
  threshold: null,
};
const articleRow = (entry: Entry, section: ReadingListRow["section"] = null): ReadingListRow => ({
  kind: "entry",
  section,
  score: entry.priority_score ?? null,
  entry,
  thread: null,
  absorbed_entry_ids: [],
});
const storyRow = (thread: StoryThread, score: number | null, section: ReadingListRow["section"] = null): ReadingListRow => ({
  kind: "thread",
  section,
  score,
  entry: null,
  thread,
  absorbed_entry_ids: thread.entry_ids,
});
mockUseReadingList.mockImplementation((() => {
  const articles = (mockUseEntries as unknown as () => ReturnType<typeof useEntries> | undefined)();
  const rows =
    mockReadingList.rows ?? (articles?.data?.pages.flatMap((p) => p.items) ?? []).map((entry) => articleRow(entry));
  return {
    ...articles,
    data:
      mockReadingList.rows || articles?.data
        ? {
            pages: [
              {
                items: rows,
                next_cursor: null,
                has_more: false,
                radar_threshold: mockReadingList.threshold,
                total: mockReadingList.total,
                days: mockReadingList.days,
              },
            ],
            pageParams: [undefined],
          }
        : undefined,
    isLoading: mockReadingList.rows ? false : (articles?.isLoading ?? false),
    fetchNextPage: vi.fn(),
    hasNextPage: false,
    isFetchingNextPage: false,
  };
}) as unknown as typeof useReadingList);
afterEach(() => {
  mockReadingList.rows = null;
  mockReadingList.total = null;
  mockReadingList.days = null;
  mockReadingList.threshold = null;
});

function createQueryClient() {
  return new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
}

function renderEntryList() {
  const queryClient = createQueryClient();
  return render(
    <MemoryRouter>
      <QueryClientProvider client={queryClient}>
        <EntryList />
      </QueryClientProvider>
    </MemoryRouter>
  );
}

const mockEntries: Entry[] = [
  {
    id: "entry-1",
    feed_id: "feed-1",
    guid: "guid-1",
    url: "https://example.com/article-1",
    title: "Critical CVE-2026-1234 in OpenSSL",
    translated_title: null,
    author: "John Doe",
    summary: "A critical vulnerability has been discovered in OpenSSL affecting all versions.",
    published_at: "2026-03-01T12:00:00Z",
    fetched_at: "2026-03-01T12:05:00Z",
    word_count: 800,
    content_hash: null,
    feed_title: "Krebs on Security",
    is_read: false,
    is_starred: true,
    is_bookmarked: false,
    tags: [],
    image_url: null,
    feed_type: "rss",
    metadata: {},
    media: [],
  },
  {
    id: "entry-2",
    feed_id: "feed-2",
    guid: "guid-2",
    url: "https://example.com/article-2",
    title: "New Ransomware Campaign Targets Healthcare",
    translated_title: null,
    author: "Jane Smith",
    summary: "A sophisticated ransomware group has shifted its focus to healthcare organizations.",
    published_at: "2026-03-02T10:00:00Z",
    fetched_at: "2026-03-02T10:05:00Z",
    word_count: 1200,
    content_hash: null,
    feed_title: "The Hacker News",
    is_read: true,
    is_starred: false,
    is_bookmarked: false,
    tags: [],
    image_url: null,
    feed_type: "rss",
    metadata: {},
    media: [],
  },
];

function makeInfiniteData(entries: Entry[]) {
  return {
    pages: [
      {
        items: entries,
        next_cursor: null,
        has_more: false,
      } as CursorPaginatedResponse<Entry>,
    ],
    pageParams: [undefined],
  };
}

describe("EntryList", () => {
  it("renders loading skeleton when loading", () => {
    mockUseEntries.mockReturnValue({
      data: undefined,
      isLoading: true,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);

    const { container } = renderEntryList();
    // Loading state shows skeleton elements
    const skeleton = container.querySelector("[class*='skeleton'], [class*='Skeleton']");
    expect(skeleton || container.querySelector("[class*='entryList']")).toBeTruthy();
  });

  it("renders empty state when no entries exist", () => {
    mockUseEntries.mockReturnValue({
      data: makeInfiniteData([]),
      isLoading: false,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);

    renderEntryList();
    expect(screen.getByText("No entries to display")).toBeInTheDocument();
  });

  it("lets Enter follow a focused OUTSIDE link, but leaves links within the app exactly as before", () => {
    mockUseEntries.mockReturnValue({
      data: makeInfiniteData([]),
      isLoading: false,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);

    renderEntryList();
    const outside = document.createElement("a");
    outside.href = "https://evil.example/x";
    const inside = document.createElement("a");
    inside.href = "/settings";
    document.body.append(outside, inside);
    try {
      // fireEvent returns false when the keypress was default-prevented (i.e. the list's Enter shortcut took it). The outside link is exempt; the inside link is still handled by the shortcut.
      expect(fireEvent.keyDown(outside, { key: "Enter" })).toBe(true);
      expect(fireEvent.keyDown(inside, { key: "Enter" })).toBe(false);
    } finally {
      outside.remove();
      inside.remove();
    }
  });

  it("teaches how a zero-count folder earns a count instead of saying nothing", () => {
    mockUseEntries.mockReturnValue({
      data: makeInfiniteData([]),
      isLoading: false,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);

    mockUiState.virtualFolder = "watched";
    renderEntryList();
    expect(screen.getByText("Nothing watched yet.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Browse entities to watch" })).toBeInTheDocument();
    delete mockUiState.virtualFolder;
  });

  it("explains why read entries are showing when Hide Read runs out of unread", async () => {
    mockUseEntries.mockReturnValue({
      data: makeInfiniteData(mockEntries),
      isLoading: false,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);

    const setShowUnreadOnly = vi.fn();
    mockUiState.showUnreadOnly = true;
    mockUiState.unreadFallbackActive = true;
    mockUiState.setShowUnreadOnly = setShowUnreadOnly;
    renderEntryList();

    // The explanation lives on the toggle's hint, not in a banner over the list.
    expect(screen.queryByRole("button", { name: "Turn off Hide read" })).not.toBeInTheDocument();
    const paused = screen.getByRole("button", { name: "Hide read (paused)" });
    // The card opens after the hover delay.
    fireEvent.mouseEnter(paused);
    expect(await screen.findByText(/Hide read is paused and every entry is showing/)).toBeInTheDocument();

    // A click while paused turns Hide read off; the plain toggle would turn filtering back on over an empty scope.
    fireEvent.click(paused);
    expect(setShowUnreadOnly).toHaveBeenCalledWith(false);

    delete mockUiState.setShowUnreadOnly;

    delete mockUiState.showUnreadOnly;
    delete mockUiState.unreadFallbackActive;
  });

  it("stays quiet when Hide Read is actually filtering", () => {
    mockUseEntries.mockReturnValue({
      data: makeInfiniteData(mockEntries),
      isLoading: false,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);

    mockUiState.showUnreadOnly = true;
    renderEntryList();

    expect(screen.queryByRole("button", { name: "Hide read (paused)" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Hide read" })).toBeInTheDocument();

    delete mockUiState.showUnreadOnly;
  });

  it("marks only the starred entries from Starred, and says how many", () => {
    mockUseEntries.mockReturnValue({
      data: makeInfiniteData(mockEntries),
      isLoading: false,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);
    const mutate = vi.fn();
    vi.mocked(useMarkAllRead).mockReturnValue({ mutate } as unknown as ReturnType<typeof useMarkAllRead>);
    mockUiState.virtualFolder = "starred";
    renderEntryList();

    fireEvent.click(screen.getByRole("button", { name: /Mark read/ }));
    fireEvent.click(screen.getByRole("menuitem", { name: /All in this view/ }));

    expect(mutate).toHaveBeenCalledWith(expect.objectContaining({ is_starred: true }));
    expect(mutate.mock.calls[0][0]).not.toHaveProperty("radar_only");

    delete mockUiState.virtualFolder;
  });

  it("renders magazine cards for the entries it is given", () => {
    mockUseEntries.mockReturnValue({
      data: makeInfiniteData(mockEntries),
      isLoading: false,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);

    mockUiState.viewMode = "magazine";
    renderEntryList();

    expect(screen.getByText("Critical CVE-2026-1234 in OpenSSL")).toBeInTheDocument();
    delete mockUiState.viewMode;
  });

  it("prepares entries for virtualized rendering", () => {
    mockUseEntries.mockReturnValue({
      data: makeInfiniteData(mockEntries),
      isLoading: false,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);

    // Entries are virtualized, so only virtual items appear in the DOM; this test checks that the component mounts without errors when entries are provided.
    const { container } = renderEntryList();
    expect(container.firstChild).toBeTruthy();
  });
});

/* Focus: an entry with a priority score keeps its card or full row; every other entry is one line. */
describe("EntryList, Focus", () => {
  // Same day, so the grid has one day divider: one scored article and one without a score.
  const sameDay = [
    { ...mockEntries[0], priority_score: 7.2 },
    { ...mockEntries[1], published_at: "2026-03-01T09:00:00Z" },
  ] as Entry[];

  function listOf(entries: Entry[]) {
    mockUseEntries.mockReturnValue({
      data: makeInfiniteData(entries),
      isLoading: false,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);
  }

  afterEach(() => {
    delete mockUiState.viewMode;
    delete mockUiState.focusMode;
    delete mockUiState.toggleFocusMode;
  });

  it("magazine: the scored article is a card, the other is a one-line row under a label", () => {
    listOf(sameDay);
    mockUiState.viewMode = "magazine";
    mockUiState.focusMode = true;
    const { container } = renderEntryList();

    expect(screen.getByText("Lower priority · 1")).toBeInTheDocument();
    expect(container.querySelectorAll("[class*='magazineCard']")).toHaveLength(1);
    const brief = screen.getByText("New Ransomware Campaign Targets Healthcare").closest("[data-reveal]");
    expect(brief?.className).toContain("compact");
    expect(brief?.closest("[class*='magazineBriefList']")).not.toBeNull();
  });

  it("magazine: no label when the day has no cards to tell the rows apart from", () => {
    listOf([mockEntries[1]]);
    mockUiState.viewMode = "magazine";
    mockUiState.focusMode = true;
    renderEntryList();

    expect(screen.getByText("New Ransomware Campaign Targets Healthcare")).toBeInTheDocument();
    expect(screen.queryByText(/Lower priority/)).toBeNull();
  });

  it("magazine: every entry is a card when Focus is off", () => {
    listOf(sameDay);
    mockUiState.viewMode = "magazine";
    mockUiState.focusMode = false;
    const { container } = renderEntryList();

    expect(container.querySelectorAll("[class*='magazineCard']")).toHaveLength(2);
    expect(screen.queryByText(/Lower priority/)).toBeNull();
  });

  it("the toolbar switch shows its state and toggles", () => {
    listOf(sameDay);
    const toggleFocusMode = vi.fn();
    mockUiState.viewMode = "expanded";
    mockUiState.focusMode = true;
    mockUiState.toggleFocusMode = toggleFocusMode;
    renderEntryList();

    const button = screen.getByRole("button", { name: "Focus" });
    expect(button).toHaveAttribute("aria-pressed", "true");
    expect(button).not.toHaveAttribute("aria-disabled");
    fireEvent.click(button);
    expect(toggleFocusMode).toHaveBeenCalledTimes(1);
  });

  it("the switch is off limits in Compact, where every row is already one line", () => {
    listOf(sameDay);
    const toggleFocusMode = vi.fn();
    mockUiState.viewMode = "compact";
    mockUiState.focusMode = true;
    mockUiState.toggleFocusMode = toggleFocusMode;
    renderEntryList();

    const button = screen.getByRole("button", { name: "Focus" });
    expect(button).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(button);
    expect(toggleFocusMode).not.toHaveBeenCalled();
  });
});

function listOfEntries(entries: Entry[], hasNextPage = false) {
  mockUseEntries.mockReturnValue({
    data: makeInfiniteData(entries),
    isLoading: false,
    fetchNextPage: vi.fn(),
    hasNextPage,
    isFetchingNextPage: false,
  } as unknown as ReturnType<typeof useEntries>);
}

function storyThread(overrides: Partial<StoryThread> = {}): StoryThread {
  return {
    id: "t1",
    slug: "bluemoon-exploit-kit",
    title: "BlueMoon exploit kit",
    summary: null,
    status: "open",
    entry_count: 23,
    source_count: 11,
    echo_count: 0,
    first_seen: null,
    last_seen: null,
    peak_at: null,
    key_entities: [],
    unread_count: 6,
    new_since_opened: 6,
    unread_beats: 6,
    top_score: 7.4,
    top_entry_id: "entry-1",
    entry_ids: ["entry-9"],
    narrated_at: null,
    is_starred: false,
    is_bookmarked: false,
    tags: [],
    ...overrides,
  };
}

/** The main list as the server assembled it. */
function mockQueue(rows: ReadingListRow[]) {
  mockReadingList.rows = rows;
}

/* The Priority Queue leaves out every article a thread absorbed, so a magazine grid built from the entry rows alone would drop both the story and its articles: a 23-article thread would not appear at all, and nothing would show that it is missing. */
describe("EntryList magazine view, Priority sort", () => {
  beforeEach(() => {
    mockUiState.sortOrder = "radar";
    // Nothing follows the queue unless a test says so.
    listOfEntries([]);
  });

  afterEach(() => {
    delete mockUiState.sortOrder;
    delete mockUiState.showUnreadOnly;
    delete mockUiState.viewMode;
    delete mockUiState.setSelectedThread;
  });

  it("gives a story thread a card of its own beside the article cards", () => {
    mockQueue([
      storyRow(storyThread(), 7.4, "ranked"),
      articleRow({ ...mockEntries[0], priority_score: 6 }, "ranked"),
    ]);
    mockUiState.viewMode = "magazine";

    renderEntryList();

    expect(screen.getByText("BlueMoon exploit kit")).toBeInTheDocument();
    expect(screen.getByText("6 new articles from 11 outlets")).toBeInTheDocument();
    expect(screen.getByText("7.4")).toBeInTheDocument();
    expect(screen.getByText("Critical CVE-2026-1234 in OpenSSL")).toBeInTheDocument();
  });

  it("opens the story when the card is clicked", () => {
    const setSelectedThread = vi.fn();
    mockQueue([
      storyRow(storyThread(), 7.4, "ranked"),
    ]);
    mockUiState.viewMode = "magazine";
    mockUiState.setSelectedThread = setSelectedThread;

    renderEntryList();
    fireEvent.click(screen.getByText("BlueMoon exploit kit"));

    expect(setSelectedThread).toHaveBeenCalledWith("bluemoon-exploit-kit");
  });

  it("does not claim to be empty when the queue is all threads", () => {
    mockQueue([
      storyRow(storyThread(), 7.4, "ranked"),
    ]);
    mockUiState.viewMode = "magazine";

    renderEntryList();

    expect(screen.queryByText("No entries to display")).not.toBeInTheDocument();
  });

  /* Threads are rows but not entries, so counting entries alone saw an all-thread queue as empty, paused Hide read, and showed "You're all caught up" over unread stories. */
  it("keeps Hide read on when the only unread rows are story threads", () => {
    const setUnreadFallbackActive = vi.fn();
    mockQueue([
      storyRow(storyThread(), 7.4, "ranked"),
    ]);
    mockUiState.setUnreadFallbackActive = setUnreadFallbackActive;
    mockUiState.showUnreadOnly = true;

    renderEntryList();

    expect(setUnreadFallbackActive).not.toHaveBeenCalledWith(true);
    delete mockUiState.setUnreadFallbackActive;
  });

  /* Opening the queue with an empty, already-cached unread result runs the scope reset and the fallback check in the same commit. The reset ran second and cancelled the fallback, the store value never changed, nothing re-rendered, and the queue stayed blank until Hide read was clicked. */
  it("falls back to showing read rows when the queue opens with nothing unread", () => {
    const setUnreadFallbackActive = vi.fn();
    mockQueue([]);
    mockUiState.setUnreadFallbackActive = setUnreadFallbackActive;
    mockUiState.showUnreadOnly = true;

    renderEntryList();

    expect(setUnreadFallbackActive).toHaveBeenLastCalledWith(true);
    delete mockUiState.setUnreadFallbackActive;
  });
});

/* A story acts like an article: the Starred and Bookmarked folders list the stories the user starred or bookmarked, placed among the articles by date, and j/k and ‹ › step onto them. */
describe("EntryList, starred stories", () => {
  afterEach(() => {
    delete mockUiState.virtualFolder;
    delete mockUiState.viewMode;
    delete mockUiState.setReaderNavKeys;
    delete mockUiState.setSelectedThread;
    delete mockUiState.readerNavKeys;
    delete mockUiState.selectedEntryId;
    mockThreadList.current = undefined;
  });

  function withStarredStory() {
    mockUseEntries.mockReturnValue({
      // Newest first, as the server sends them.
      data: makeInfiniteData([...mockEntries].reverse()),
      isLoading: false,
      fetchNextPage: vi.fn(),
      hasNextPage: false,
      isFetchingNextPage: false,
    } as unknown as ReturnType<typeof useEntries>);
    // entry-1 is 1 March, entry-2 is 2 March (newest first: entry-2, entry-1); the story's newest article falls between them.
    mockThreadList.current = {
      threads: [storyThread({ is_starred: true, last_seen: "2026-03-01T18:00:00Z" })],
      total: 1,
    };
    mockUiState.virtualFolder = "starred";
  }

  it("puts the story in the reader's step order where its date falls", () => {
    withStarredStory();
    const setReaderNavKeys = vi.fn();
    mockUiState.setReaderNavKeys = setReaderNavKeys;
    renderEntryList();
    const keys = setReaderNavKeys.mock.calls.at(-1)?.[0];
    expect(keys).toEqual(["entry-2", "thread:bluemoon-exploit-kit", "entry-1"]);
  });

  it("shows the story as a card in the magazine grid and opens it", () => {
    withStarredStory();
    mockUiState.viewMode = "magazine";
    const setSelectedThread = vi.fn();
    mockUiState.setSelectedThread = setSelectedThread;
    renderEntryList();
    fireEvent.click(screen.getByText("BlueMoon exploit kit"));
    expect(setSelectedThread).toHaveBeenCalledWith("bluemoon-exploit-kit");
    // A starred article's card carries the same mark, so look inside the story's card.
    const storyCard = screen.getByText("BlueMoon exploit kit").closest<HTMLElement>("[data-reveal]")!;
    expect(within(storyCard).getByLabelText("Starred")).toBeInTheDocument();
  });

  it("lists no stories outside the saved folders", () => {
    withStarredStory();
    mockUiState.virtualFolder = null;
    const setReaderNavKeys = vi.fn();
    mockUiState.setReaderNavKeys = setReaderNavKeys;
    renderEntryList();
    expect(setReaderNavKeys.mock.calls.at(-1)?.[0]).toEqual(["entry-2", "entry-1"]);
  });

  it("j steps from an article onto the story row", () => {
    withStarredStory();
    const setSelectedThread = vi.fn();
    mockUiState.setSelectedThread = setSelectedThread;
    mockUiState.selectedEntryId = "entry-2";
    mockUiState.readerNavKeys = ["entry-2", "thread:bluemoon-exploit-kit", "entry-1"];
    renderEntryList();
    fireEvent.keyDown(window, { key: "j" });
    expect(setSelectedThread).toHaveBeenCalledWith("bluemoon-exploit-kit");
  });
});

/* The main list (every feed, no folder) comes assembled from the server: stories placed among the articles, their own articles withheld. Nothing is folded or filtered here. */
describe("EntryList, stories in the main list", () => {
  const story = storyThread({ last_seen: "2026-03-01T18:00:00Z", entry_ids: ["entry-1", "entry-77"] });

  afterEach(() => {
    delete mockUiState.setReaderNavKeys;
    delete mockUiState.selectedFeedId;
    delete mockUiState.sortOrder;
    delete mockUiState.viewMode;
    delete mockUiState.focusMode;
  });

  it("lists the rows in the server's order, a story as a step of its own", () => {
    mockReadingList.rows = [articleRow(mockEntries[1]), storyRow(story, null), articleRow(mockEntries[0])];
    const setReaderNavKeys = vi.fn();
    mockUiState.setReaderNavKeys = setReaderNavKeys;
    renderEntryList();
    expect(setReaderNavKeys.mock.calls.at(-1)?.[0]).toEqual(["entry-2", "thread:bluemoon-exploit-kit", "entry-1"]);
  });

  it("asks the server for the list by date, with the reader's Hide read setting", () => {
    mockReadingList.rows = [];
    renderEntryList();
    expect(mockUseReadingList).toHaveBeenLastCalledWith(
      expect.objectContaining({ enabled: true, sort: "newest", unreadOnly: false }),
    );
  });

  it("a feed reads the plain article list; every sort of the main list reads the assembled one", () => {
    listOfEntries([mockEntries[1], mockEntries[0]]);
    mockReadingList.rows = [storyRow(story, null)];
    const setReaderNavKeys = vi.fn();
    mockUiState.setReaderNavKeys = setReaderNavKeys;

    mockUiState.selectedFeedId = "feed-1";
    const inFeed = renderEntryList();
    expect(mockUseReadingList).toHaveBeenLastCalledWith(expect.objectContaining({ enabled: false }));
    expect(setReaderNavKeys.mock.calls.at(-1)?.[0]).toEqual(["entry-2", "entry-1"]);
    inFeed.unmount();
    delete mockUiState.selectedFeedId;

    for (const sort of ["oldest", "title_asc", "title_desc", "shortest", "longest"]) {
      mockUiState.sortOrder = sort;
      const view = renderEntryList();
      expect(mockUseReadingList).toHaveBeenLastCalledWith(expect.objectContaining({ enabled: true, sort }));
      expect(setReaderNavKeys.mock.calls.at(-1)?.[0]).toEqual(["thread:bluemoon-exploit-kit"]);
      view.unmount();
    }
  });

  it("Focus: a story under the threshold is a one-line row under the day's cards; one that clears it is a card", () => {
    const day = "2026-03-01T10:00:00Z";
    mockReadingList.rows = [
      storyRow(storyThread({ last_seen: day }), 7.4),
      storyRow(storyThread({ id: "t9", slug: "quiet-story", title: "Quiet story", last_seen: day, summary: "Not shown on one line." }), null),
    ];
    mockUiState.viewMode = "magazine";
    mockUiState.focusMode = true;
    const setSelectedThread = vi.fn();
    mockUiState.setSelectedThread = setSelectedThread;
    renderEntryList();

    expect(screen.getByText("BlueMoon exploit kit").closest("[class*='magazineCard']")).not.toBeNull();
    const quiet = screen.getByText("Quiet story").closest<HTMLElement>("[data-reveal]")!;
    expect(quiet.closest("[class*='magazineBriefList']")).not.toBeNull();
    expect(screen.getByText("Lower priority · 1")).toBeInTheDocument();
    expect(screen.queryByText("Not shown on one line.")).toBeNull();
    fireEvent.click(screen.getByText("Quiet story"));
    expect(setSelectedThread).toHaveBeenCalledWith("quiet-story");
    delete mockUiState.setSelectedThread;
  });

  it("a story with no score shows no score mark, and says how many articles when none are new", () => {
    mockReadingList.rows = [
      storyRow(storyThread({ entry_count: 3, source_count: 2, unread_beats: 0, new_since_opened: 3, top_score: 0 }), null),
    ];
    mockUiState.viewMode = "magazine";
    renderEntryList();
    expect(screen.getByText("3 articles from 2 outlets")).toBeInTheDocument();
    expect(screen.queryByText("0.0")).toBeNull();
    expect(screen.queryByText(/new article/)).toBeNull();
  });
});

/* Priority sort: a day at a time. Under each day's divider the rows that cleared the threshold, a heading, then the day's lower-priority rows. The server orders and counts; the list only draws the heading. */
describe("EntryList, Priority sort", () => {
  // All on 1 March, so they share one day divider.
  const rest: Entry = { ...mockEntries[1], id: "entry-3", title: "Lower article", published_at: "2026-03-01T09:00:00Z" };
  const lowerStory = storyThread({
    id: "t9",
    slug: "quiet-story",
    title: "Quiet story",
    entry_count: 3,
    source_count: 2,
    unread_beats: 0,
    last_seen: "2026-03-01T08:00:00Z",
  });

  beforeEach(() => {
    mockUiState.sortOrder = "radar";
    mockUiState.viewMode = "magazine";
    mockReadingList.rows = [
      storyRow(storyThread({ unread_beats: 6, last_seen: "2026-03-01T18:00:00Z" }), 7.4, "ranked"),
      articleRow({ ...mockEntries[0], priority_score: 6 }, "ranked"),
      articleRow(rest, "rest"),
      storyRow(lowerStory, null, "rest"),
    ];
    // The day holds more lower-priority rows than have loaded.
    mockReadingList.days = [{ day: "2026-03-01", ranked: 2, lower: 1234, total: 1236 }];
  });

  afterEach(() => {
    delete mockUiState.sortOrder;
    delete mockUiState.viewMode;
    delete mockUiState.focusMode;
    delete mockUiState.setReaderNavKeys;
    delete mockUiState.selectedFeedId;
  });

  it("asks the server for the priority sort and steps through its rows in the order listed", () => {
    const setReaderNavKeys = vi.fn();
    mockUiState.setReaderNavKeys = setReaderNavKeys;
    renderEntryList();
    expect(mockUseReadingList).toHaveBeenLastCalledWith(expect.objectContaining({ enabled: true, sort: "priority" }));
    expect(setReaderNavKeys.mock.calls.at(-1)?.[0]).toEqual([
      "thread:bluemoon-exploit-kit",
      "entry-1",
      "entry-3",
      "thread:quiet-story",
    ]);
  });

  it("Focus: the day's lower rows are one-line rows under a heading with the server's count for the day", () => {
    mockUiState.focusMode = true;
    renderEntryList();
    expect(screen.getByText("Lower priority · 1,234")).toBeInTheDocument();
    expect(screen.getByText("Lower article").closest("[class*='magazineBriefList']")).not.toBeNull();
    // A story under the threshold is one of them, still labelled a story.
    const row = screen.getByText("Quiet story").closest<HTMLElement>("[data-reveal]")!;
    expect(row.closest("[class*='magazineBriefList']")).not.toBeNull();
    expect(row.className).toContain("compact");
    expect(within(row).getByText("Story")).toBeInTheDocument();
    expect(within(row).getByText("3 articles from 2 outlets")).toBeInTheDocument();
    // The ranked rows are cards, and the divider counts the whole day (the count sits in the day's mark-read button).
    expect(screen.getByText("BlueMoon exploit kit").closest("[class*='magazineCard']")).not.toBeNull();
    expect(screen.getByText("1,236 entries")).toBeInTheDocument();
  });

  it("Focus off: the lower rows are cards under the same heading", () => {
    mockUiState.focusMode = false;
    renderEntryList();
    expect(screen.getByText("Lower priority · 1,234")).toBeInTheDocument();
    expect(screen.getByText("Lower article").closest("[class*='magazineCard']")).not.toBeNull();
    expect(screen.getByText("Quiet story").closest("[class*='magazineCard']")).not.toBeNull();
  });

  it("a day with no ranked rows gets no heading", () => {
    mockReadingList.rows = [articleRow(rest, "rest"), storyRow(lowerStory, null, "rest")];
    mockReadingList.days = [{ day: "2026-03-01", ranked: 0, lower: 2, total: 2 }];
    for (const focus of [true, false]) {
      mockUiState.focusMode = focus;
      const view = renderEntryList();
      expect(screen.getByText("Lower article")).toBeInTheDocument();
      expect(screen.queryByText(/Lower priority/)).toBeNull();
      view.unmount();
    }
  });

  it("a day with no lower rows gets no heading", () => {
    mockReadingList.rows = (mockReadingList.rows ?? []).slice(0, 2);
    mockReadingList.days = [{ day: "2026-03-01", ranked: 2, lower: 0, total: 2 }];
    mockUiState.focusMode = true;
    renderEntryList();
    expect(screen.queryByText(/Lower priority/)).toBeNull();
  });

  it("is the main list's sort only: a feed lists its articles newest first", () => {
    listOfEntries([mockEntries[1], mockEntries[0]]);
    mockUiState.selectedFeedId = "feed-1";
    const setReaderNavKeys = vi.fn();
    mockUiState.setReaderNavKeys = setReaderNavKeys;
    renderEntryList();
    expect(setReaderNavKeys.mock.calls.at(-1)?.[0]).toEqual(["entry-2", "entry-1"]);
  });
});

/* The reader's own cut-off for what counts as priority: a toolbar control on the main list, sent with the list request. */
describe("EntryList, priority cut-off", () => {
  afterEach(() => {
    delete mockUiState.selectedFeedId;
  });

  it("shows the control on the main list when the engine reports a threshold, and asks for the list on Automatic", () => {
    mockReadingList.rows = [articleRow(mockEntries[0])];
    mockReadingList.threshold = 8.59;
    renderEntryList();
    expect(screen.getByRole("button", { name: "Priority: Auto" })).toBeInTheDocument();
    expect(mockUseReadingList).toHaveBeenLastCalledWith(expect.objectContaining({ priorityFloor: null }));
  });

  it("has no control when nothing is scored, or in a feed", () => {
    mockReadingList.rows = [articleRow(mockEntries[0])];
    const unscored = renderEntryList();
    expect(screen.queryByRole("button", { name: /^Priority/ })).toBeNull();
    unscored.unmount();

    mockReadingList.threshold = 8.59;
    listOfEntries([mockEntries[0]]);
    mockUiState.selectedFeedId = "feed-1";
    renderEntryList();
    expect(screen.queryByRole("button", { name: /^Priority/ })).toBeNull();
  });
});

describe("EntryList, story multi-select across views", () => {
  const storyA = storyThread({
    id: "t-a",
    slug: "story-alpha",
    title: "Story Alpha",
    last_seen: "2026-03-02T12:00:00Z",
    entry_ids: ["s1", "s2"],
  });
  const storyB = storyThread({
    id: "t-b",
    slug: "story-beta",
    title: "Story Beta",
    last_seen: "2026-03-01T08:00:00Z",
    entry_ids: ["s3", "s4"],
  });

  beforeEach(() => {
    renderVirtualRows = true;
  });

  afterEach(() => {
    renderVirtualRows = false;
    delete mockUiState.viewMode;
    delete mockUiState.focusMode;
    delete mockUiState.readerOpen;
    delete mockUiState.entryListCollapsed;
    delete mockUiState.entryListWidth;
    delete mockUiState.selectedEntryIds;
    delete mockUiState.lastSelectedIndex;
    delete mockUiState.setEntrySelection;
    delete mockUiState.setLastSelectedIndex;
    delete mockUiState.clearEntrySelection;
    delete mockUiState.selectedThreadSlug;
    delete mockUiState.virtualFolder;
    mockThreadList.current = undefined;
  });

  it("offers a checkbox on story rows in Expanded, Compact, and the narrow-pane Table fallback", () => {
    mockReadingList.rows = [storyRow(storyA, 7.4), articleRow(mockEntries[0])];
    const setEntrySelection = vi.fn();
    mockUiState.setEntrySelection = setEntrySelection;

    for (const mode of ["expanded", "compact"] as const) {
      mockUiState.viewMode = mode;
      const view = renderEntryList();
      fireEvent.click(screen.getByRole("checkbox", { name: "Select Story Alpha" }));
      expect(setEntrySelection).toHaveBeenLastCalledWith(["s1", "s2"]);
      view.unmount();
    }

    // Narrow-pane Table fallback (reader open at 300px < 520px) renders compact rows and keeps the checkbox on stories.
    mockUiState.viewMode = "table";
    mockUiState.readerOpen = true;
    mockUiState.entryListCollapsed = false;
    mockUiState.entryListWidth = 300;
    renderEntryList();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select Story Alpha" }));
    expect(setEntrySelection).toHaveBeenLastCalledWith(["s1", "s2"]);
  });

  it("offers a checkbox on story cards and Focus brief story rows in Magazine view", () => {
    const day = "2026-03-01T10:00:00Z";
    mockReadingList.rows = [
      storyRow({ ...storyA, last_seen: day }, 7.4),
      storyRow({ ...storyB, last_seen: day }, null),
    ];
    const setEntrySelection = vi.fn();
    mockUiState.setEntrySelection = setEntrySelection;
    mockUiState.viewMode = "magazine";
    mockUiState.focusMode = true;

    renderEntryList();

    fireEvent.click(screen.getByRole("checkbox", { name: "Select Story Alpha" }));
    expect(setEntrySelection).toHaveBeenLastCalledWith(["s1", "s2"]);

    fireEvent.click(screen.getByRole("checkbox", { name: "Select Story Beta" }));
    expect(setEntrySelection).toHaveBeenLastCalledWith(["s3", "s4"]);
  });

  it("Shift+click range selection spans stories and articles in visual order", () => {
    mockReadingList.rows = [
      storyRow(storyA, 7.4),
      articleRow(mockEntries[0]),
      storyRow(storyB, 6.1),
    ];
    const setEntrySelection = vi.fn();
    mockUiState.setEntrySelection = setEntrySelection;
    mockUiState.selectedEntryIds = new Set(["s1", "s2"]);
    mockUiState.lastSelectedIndex = 0;
    mockUiState.viewMode = "expanded";

    renderEntryList();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select Story Beta" }), { shiftKey: true });

    expect(setEntrySelection).toHaveBeenCalledWith(["s1", "s2", "entry-1", "s3", "s4"]);
  });

  it("pressing x while a story is selected toggles that story in the bulk selection", () => {
    mockReadingList.rows = [storyRow(storyA, 7.4), articleRow(mockEntries[0])];
    const setEntrySelection = vi.fn();
    mockUiState.setEntrySelection = setEntrySelection;
    mockUiState.selectedThreadSlug = "story-alpha";

    renderEntryList();
    fireEvent.keyDown(window, { key: "x" });

    expect(setEntrySelection).toHaveBeenCalledWith(["s1", "s2"]);
  });

  it("Select all in the bulk toolbar includes stories alongside standalone articles", () => {
    mockReadingList.rows = [storyRow(storyA, 7.4), articleRow(mockEntries[0])];
    const setEntrySelection = vi.fn();
    const clearEntrySelection = vi.fn();
    mockUiState.setEntrySelection = setEntrySelection;
    mockUiState.clearEntrySelection = clearEntrySelection;
    mockUiState.selectedEntryIds = new Set(["s1", "s2"]);

    const first = renderEntryList();
    expect(screen.getByText("1 selected")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all" }));
    expect(setEntrySelection).toHaveBeenCalledWith(["s1", "s2", "entry-1"]);
    first.unmount();

    mockUiState.selectedEntryIds = new Set(["s1", "s2", "entry-1"]);
    renderEntryList();
    clearEntrySelection.mockClear();
    expect(screen.getByText("2 selected")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all" }));
    expect(clearEntrySelection).toHaveBeenCalledTimes(1);
  });

  it("lists and selects starred stories in Table view inside the Starred folder", () => {
    listOfEntries([mockEntries[0]]);
    mockThreadList.current = {
      threads: [{ ...storyA, is_starred: true }],
      total: 1,
    };
    mockUiState.virtualFolder = "starred";
    mockUiState.viewMode = "table";
    mockUiState.readerOpen = false;

    renderEntryList();
    expect(screen.getByText("Story Alpha")).toBeInTheDocument();
  });
});
