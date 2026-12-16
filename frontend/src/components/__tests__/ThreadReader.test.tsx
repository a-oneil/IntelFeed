import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";
import type { StoryThreadDetail } from "@/api/types";

const thread = { current: null as StoryThreadDetail | null };
const toggleStar = vi.fn();
const toggleBookmark = vi.fn();
const markRead = vi.fn();

vi.mock("@/hooks/useThreads", () => ({
  useThread: () => ({ data: thread.current, isLoading: false }),
  useOpenThreadMutation: () => ({ mutate: vi.fn() }),
  useToggleThreadStar: () => ({ mutate: toggleStar }),
  useToggleThreadBookmark: () => ({ mutate: toggleBookmark }),
  useMarkThreadRead: () => ({ mutate: markRead }),
}));

const { apiPost, toastSuccess } = vi.hoisted(() => ({ apiPost: vi.fn(), toastSuccess: vi.fn() }));
vi.mock("@/api/client", () => ({ default: { post: apiPost } }));
vi.mock("sonner", () => ({ toast: { success: toastSuccess, error: vi.fn() } }));

const visitor = { current: false };
vi.mock("@/stores/authStore", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/stores/authStore")>()),
  useIsVisitor: () => visitor.current,
  isVisitorNow: () => visitor.current,
}));

vi.mock("@/hooks/useMediaQuery", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/useMediaQuery")>()),
  useIsMobile: () => false,
}));

vi.mock("@/components/ThreadReaderPanels", () => ({
  ThreadIntelPanel: () => <div data-testid="intel-panel" />,
  ThreadAIPanel: () => <div data-testid="ai-panel" />,
  ThreadNotePanel: () => <div data-testid="notes-panel" />,
}));
vi.mock("@/components/TagInput", () => ({
  TagInput: ({ threadId }: { threadId: string }) => <div data-testid="tag-panel">{threadId}</div>,
}));
vi.mock("@/components/ResizeHandle", () => ({ ResizeHandle: () => null }));
// The ⋯ menu renders its items inline so they can be clicked.
vi.mock("@/components/ToolbarDropdown", () => ({
  ToolbarDropdown: ({ children }: { children: ReactNode }) => <div data-testid="more-menu">{children}</div>,
  DropdownItem: ({ label, onClick }: { label: string; onClick?: () => void }) => (
    <button onClick={onClick}>{label}</button>
  ),
}));

// The story's own share link. Create posts through the mocked api client, so the copy-and-toast path runs for real.
const shareLink = { current: null as { token: string; url: string } | null };
const revokeShare = vi.fn();
vi.mock("@/hooks/useThreadShares", () => ({
  useThreadShareLink: () => ({ data: shareLink.current }),
  useCreateThreadShareLink: () => ({
    mutate: (id: string, opts: { onSuccess: (l: { url: string }) => void }) =>
      apiPost(`/threads/${id}/share`).then((r: { data: { url: string } }) => opts.onSuccess(r.data)),
  }),
  useRevokeThreadShareLink: () => ({ mutate: revokeShare }),
}));

import { useUIStore } from "@/stores/uiStore";
import { ThreadReader } from "../ThreadReader";

function makeThread(overrides: Partial<StoryThreadDetail> = {}): StoryThreadDetail {
  return {
    id: "t1",
    slug: "story",
    title: "BlueMoon exploit kit",
    summary: "A kit spreading through ad networks.",
    status: "open",
    entry_count: 2,
    source_count: 2,
    echo_count: 0,
    first_seen: "2026-12-01T00:00:00Z",
    last_seen: "2026-12-02T00:00:00Z",
    peak_at: null,
    key_entities: [],
    unread_count: 2,
    new_since_opened: 0,
    top_score: 6,
    top_entry_id: "a",
    entry_ids: ["a", "b"],
    narrated_at: "2026-12-02T00:00:00Z",
    is_starred: false,
    is_bookmarked: false,
    tags: [],
    beats: [],
    members: [],
    thread_yield: { techniques: 0, cves: 0, rules: 0, echoes_folded: 0 },
    nearest: [],
    ...overrides,
  } as StoryThreadDetail;
}

function renderReader() {
  return render(
    <MemoryRouter>
      <ThreadReader slug="story" />
    </MemoryRouter>,
  );
}

describe("ThreadReader", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    visitor.current = false;
    thread.current = makeThread();
    useUIStore.setState({
      selectedThreadSlug: "story",
      readerOpen: true,
      activeReaderPanel: null,
      readerNavKeys: ["a0", "thread:story", "b0"],
      dismissedThreadIds: [],
      // A docked article owns the panels, so no test may inherit one from the test before it.
      storyDockEntryId: null,
    });
  });

  it("has the article reader's bar, in the same order", () => {
    renderReader();
    // Toggles are icon buttons named by their action; the panel tabs carry a count badge after the label.
    const labels = screen
      .getAllByRole("button")
      .map((b) => (b.getAttribute("aria-label") ?? b.textContent ?? "").replace(/\d+$/, "").trim())
      .filter((t) => ["Close story", "Star", "Mark read", "Bookmark", "Tags", "Contents", "Intel", "AI", "Notes"].includes(t));
    expect(labels).toEqual(["Close story", "Bookmark", "Star", "Mark read", "AI", "Contents", "Intel", "Notes", "Tags"]);
    expect(screen.getByText("2 of 3")).toBeInTheDocument();
  });

  it("stars, bookmarks and reads the story from the bar", () => {
    renderReader();
    fireEvent.click(screen.getByRole("button", { name: "Star" }));
    expect(toggleStar).toHaveBeenCalledWith({ id: "t1", slug: "story" });
    fireEvent.click(screen.getByRole("button", { name: "Bookmark" }));
    expect(toggleBookmark).toHaveBeenCalledWith({ id: "t1", slug: "story" });
    fireEvent.click(screen.getByRole("button", { name: "Mark read" }));
    expect(markRead).toHaveBeenCalledWith({ thread: thread.current, read: true });
  });

  it("lights the toggles and offers Mark unread once the story is read, starred and bookmarked", () => {
    thread.current = makeThread({ unread_count: 0, is_starred: true, is_bookmarked: true });
    renderReader();
    fireEvent.click(screen.getByRole("button", { name: "Mark unread" }));
    expect(markRead).toHaveBeenCalledWith({ thread: thread.current, read: false });
    expect(screen.getByRole("button", { name: "Unstar" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("button", { name: "Remove bookmark" })).toHaveAttribute("aria-pressed", "true");
  });

  it("answers the article reader's s, b and m keys", () => {
    renderReader();
    fireEvent.keyDown(window, { key: "s" });
    fireEvent.keyDown(window, { key: "b" });
    fireEvent.keyDown(window, { key: "m" });
    expect(toggleStar).toHaveBeenCalledTimes(1);
    expect(toggleBookmark).toHaveBeenCalledTimes(1);
    expect(markRead).toHaveBeenCalledTimes(1);
  });

  it("opens each panel in the shared side panel", () => {
    renderReader();
    fireEvent.click(screen.getByRole("button", { name: "Tags" }));
    expect(screen.getByTestId("tag-panel")).toHaveTextContent("t1");
    fireEvent.click(screen.getByRole("button", { name: "Intel" }));
    expect(screen.getByTestId("intel-panel")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "AI" }));
    expect(screen.getByTestId("ai-panel")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Notes" }));
    expect(screen.getByTestId("notes-panel")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Contents" }));
    for (const label of ["Summary", "Timeline", "Coverage"]) {
      expect(screen.getAllByRole("button", { name: label }).length).toBeGreaterThan(0);
    }
    expect(document.getElementById("story-timeline")).not.toBeNull();
  });

  it("sends every article to a report, and hides the story", () => {
    const openSendToReport = vi.fn();
    useUIStore.setState({ openSendToReport });
    renderReader();
    fireEvent.click(screen.getByRole("button", { name: "Add to report…" }));
    expect(openSendToReport).toHaveBeenCalledWith(
      expect.objectContaining({ entryIds: ["a", "b"], wizardState: { sourceType: "entries", entryIds: ["a", "b"] } }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Hide this story" }));
    expect(useUIStore.getState().dismissedThreadIds).toContain("t1");
    expect(useUIStore.getState().selectedThreadSlug).toBeNull();
  });

  it("Share copies a public link to the story, like an article's Share", async () => {
    apiPost.mockResolvedValue({ data: { token: "tok", url: "/shared/story/tok" } });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    renderReader();
    fireEvent.click(screen.getByRole("button", { name: "Share" }));
    await waitFor(() => expect(toastSuccess).toHaveBeenCalledWith("Share link copied to clipboard"));
    expect(apiPost).toHaveBeenCalledWith("/threads/t1/share");
    expect(writeText).toHaveBeenCalledWith(`${window.location.origin}/shared/story/tok`);
  });

  it("offers Copy share link and Stop sharing once the story is shared", () => {
    shareLink.current = { token: "tok", url: "/shared/story/tok" };
    renderReader();
    expect(screen.queryByRole("button", { name: "Share" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy share link" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Stop sharing" }));
    expect(revokeShare).toHaveBeenCalledWith("t1", expect.anything());
    shareLink.current = null;
  });

  it("steps to the neighbouring rows with ‹ ›", () => {
    renderReader();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(useUIStore.getState().selectedEntryId).toBe("b0");
  });

  describe("the story's articles", () => {
    const m = (entry_id: string, over: Record<string, unknown> = {}) => ({
      entry_id,
      title: `Article ${entry_id}`,
      url: null,
      published_at: "2026-12-09T12:00:00Z",
      priority_score: 5,
      feed_title: "Feed",
      source: "outlet.example",
      role: "beat",
      similarity: 0.9,
      duplicate_of_entry_id: null,
      is_read: true,
      added_at: "2026-12-01T00:00:00Z",
      ...over,
    });
    const story = () =>
      makeThread({
        entry_count: 5,
        entry_ids: ["old", "weak", "strong", "echo", "read"],
        members: [
          m("old", { published_at: "2026-11-24T00:00:00Z", role: "origin" }),
          m("weak", { is_read: false, priority_score: 6, published_at: "2026-12-08T00:00:00Z" }),
          m("strong", { is_read: false, priority_score: 9.8, added_at: "2026-12-12T00:00:00Z" }),
          m("echo", { role: "echo", duplicate_of_entry_id: "read" }),
          m("read", { published_at: "2026-12-10T00:00:00Z" }),
        ],
      } as Partial<StoryThreadDetail>);

    it("leads with the unread articles, strongest first, and says which joined after the timeline", () => {
      thread.current = story();
      renderReader();
      const fresh = document.getElementById("story-new")!;
      expect(fresh).toHaveTextContent("2 unread of 4 articles");
      const titles = Array.from(fresh.querySelectorAll("li")).map((li) => li.textContent);
      expect(titles[0]).toContain("Article strong");
      expect(titles[0]).toContain("9.8");
      expect(titles[0]).toContain("joined after the timeline was written");
      expect(titles[1]).toContain("Article weak");
      expect(titles[1]).not.toContain("joined after");
    });

    it("shows no New for you block once everything is read, or to a visitor", () => {
      thread.current = makeThread({ members: [m("a"), m("b")] } as Partial<StoryThreadDetail>);
      renderReader();
      expect(document.getElementById("story-new")).toBeNull();
    });

    it("lists coverage newest first by week, every week closed, re-reports under their original", () => {
      thread.current = story();
      renderReader();
      const coverage = document.getElementById("story-coverage")!;
      expect(coverage.querySelectorAll("li")).toHaveLength(0);
      fireEvent.click(screen.getByRole("button", { name: /Week of Dec 7/ }));
      const rows = Array.from(coverage.querySelectorAll("li")).map((li) => li.textContent ?? "");
      expect(rows.map((r) => r.match(/Article (read|strong|weak|old|echo)/)?.[0])).toEqual(["Article read", "Article strong", "Article weak"]);
      expect(rows[0]).toContain("+1 re-report");
      expect(coverage).not.toHaveTextContent("Article old");
      fireEvent.click(screen.getByRole("button", { name: /Week of Nov 23/ }));
      expect(coverage).toHaveTextContent("Article old");
      fireEvent.click(screen.getByRole("button", { name: "+1 re-report" }));
      expect(coverage).toHaveTextContent("Article echo");
    });

    it("sorts by strength and filters to unread", () => {
      thread.current = story();
      renderReader();
      const coverage = document.getElementById("story-coverage")!;
      fireEvent.click(screen.getByRole("button", { name: "Strongest" }));
      expect(coverage.querySelector("li")).toHaveTextContent("Article strong");
      fireEvent.click(screen.getByRole("button", { name: "Unread only · 2" }));
      expect(coverage.querySelectorAll("li")).toHaveLength(2);
    });

    it("docks an article beside the story and remembers the story", () => {
      thread.current = story();
      renderReader();
      fireEvent.click(within(document.getElementById("story-new")!).getByText("Article weak"));
      const state = useUIStore.getState();
      // The article docks beside the story, which stays open.
      expect(state.storyDockEntryId).toBe("weak");
      expect(state.selectedThreadSlug).toBe("story");
      expect(state.storyReturn).toEqual({
        slug: "story",
        title: "BlueMoon exploit kit",
        entryIds: ["old", "weak", "strong", "echo", "read"],
        unreadIds: ["strong", "weak"],
      });
    });

    it("lists a timeline entry's other articles behind a count", () => {
      thread.current = {
        ...story(),
        beats: [
          {
            id: "b1",
            position: 0,
            occurred_at: "2026-12-08T00:00:00Z",
            kind: "update",
            headline: "A wave",
            body: null,
            lead_entry_id: "strong",
            entry_ids: ["strong", "weak", "read"],
            collapsed_count: 1,
            is_ai: true,
          },
        ],
      } as StoryThreadDetail;
      renderReader();
      const timeline = document.getElementById("story-timeline")!;
      expect(timeline).toHaveTextContent("2 more articles · 1 re-report grouped");
      expect(timeline.querySelectorAll("li")).toHaveLength(0);
      fireEvent.click(within(timeline).getByRole("button", { name: "2 more articles" }));
      const rows = Array.from(timeline.querySelectorAll("li")).map((li) => li.textContent ?? "");
      expect(rows[0]).toContain("Article weak");
      expect(rows[1]).toContain("Article read");
    });

    it("shows no status note about the timeline", () => {
      thread.current = makeThread({ narrated_at: null, summary: "A summary." });
      renderReader();
      expect(screen.queryByText(/not written yet|Written /)).toBeNull();
    });
  });

  it("gives a visitor no write buttons and no write keys", () => {
    visitor.current = true;
    renderReader();
    for (const name of ["Star", "Mark read", "Bookmark", /^Tags/, /^AI/, /^Notes/, "Add to report…", "Share"]) {
      expect(screen.queryByRole("button", { name })).toBeNull();
    }
    expect(screen.getByRole("button", { name: /^Intel/ })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy link to story" })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "s" });
    expect(toggleStar).not.toHaveBeenCalled();
  });
});
