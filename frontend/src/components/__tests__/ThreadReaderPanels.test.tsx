import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import type { StoryThreadDetail } from "@/api/types";

const entities = { current: [] as unknown[] };
vi.mock("@/hooks/useThreads", () => ({
  useThreadEntities: () => ({ data: entities.current, isLoading: false }),
}));

const notes = { current: { story: [] as unknown[], articles: [] as unknown[] } };
const createNote = vi.fn();
vi.mock("@/hooks/useNotes", () => ({
  useThreadNotes: () => ({ data: notes.current, isLoading: false }),
  useCreateThreadNote: () => ({ mutateAsync: createNote }),
  useUpdateNote: () => ({ mutateAsync: vi.fn() }),
  useDeleteNote: () => ({ mutate: vi.fn() }),
}));

const aiResults = vi.fn((_type: string, _id: string) => ({ data: [], isLoading: false }));
vi.mock("@/hooks/useAI", () => ({
  useAIResults: (type: string, id: string) => aiResults(type, id),
}));
vi.mock("@/components/AIResultsDisplay", () => ({
  AIResultsDisplay: ({ targetId }: { targetId: string }) => <div data-testid={`ai-${targetId}`} />,
}));

const openEntry = vi.fn();
vi.mock("@/utils/openEntry", () => ({ useOpenEntry: () => openEntry }));

vi.mock("@/components/NoteCard", () => ({
  NoteCard: ({ title, linkedLabel, onOpenLinked }: { title?: string; linkedLabel?: string; onOpenLinked?: () => void }) => (
    <div>
      <span>{title}</span>
      {linkedLabel && <button onClick={onOpenLinked}>{linkedLabel}</button>}
    </div>
  ),
}));

import { ThreadAIPanel, ThreadIntelPanel, ThreadNotePanel } from "../ThreadReaderPanels";

const thread = {
  id: "t1",
  slug: "story",
  title: "Story",
  summary: "What happened.",
  entry_count: 4,
  narrated_at: "2026-12-02T00:00:00Z",
  beats: [{ id: "b1", occurred_at: "2026-12-01T00:00:00Z", headline: "First report", body: null }],
  members: [
    { entry_id: "a", title: "First article", role: "origin", published_at: null, source: "Outlet", feed_title: "Feed" },
    { entry_id: "e", title: "Echo", role: "echo", published_at: null, source: "Outlet", feed_title: "Feed" },
  ],
} as unknown as StoryThreadDetail;

describe("ThreadIntelPanel", () => {
  it("groups entities by type, actors first, each with its share of the articles", () => {
    entities.current = [
      { entity_type: "cve", entity_id: "c1", label: "CVE-2026-1", count: 2 },
      { entity_type: "threat_actor", entity_id: "x1", label: "APT99", count: 3 },
    ];
    render(
      <MemoryRouter>
        <ThreadIntelPanel thread={thread} />
      </MemoryRouter>,
    );
    const headings = screen.getAllByRole("heading").map((h) => h.textContent);
    expect(headings[0]).toContain("Threat Actors");
    expect(headings[1]).toContain("CVEs");
    expect(screen.getByRole("link", { name: /APT99/ })).toHaveAttribute("href", expect.stringContaining("x1"));
    expect(screen.getByText("3 of 4")).toBeInTheDocument();
  });
});

describe("ThreadNotePanel", () => {
  beforeEach(() => vi.clearAllMocks());

  it("lists notes on the story's articles under their titles, opening the article on click", () => {
    notes.current = {
      story: [{ id: "n1", title: "My story note", created_by: "u1", content_markdown: "x", updated_at: "2026-12-01" }],
      articles: [{ id: "n2", title: "Article note", entry_id: "a", entry_title: "First article", updated_at: "2026-12-01" }],
    };
    render(<ThreadNotePanel threadId="t1" />);
    expect(screen.getByText("My story note")).toBeInTheDocument();
    expect(screen.getByText("Notes on this story’s articles")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "First article" }));
    expect(openEntry).toHaveBeenCalledWith("a");
  });
});

describe("ThreadAIPanel", () => {
  beforeEach(() => vi.clearAllMocks());

  it("shows the story summary, and loads an article's analysis only when its row is opened", () => {
    render(<ThreadAIPanel thread={thread} />);
    expect(screen.getByText("What happened.")).toBeInTheDocument();
    expect(screen.getByText("First report")).toBeInTheDocument();
    // Echo re-reports aren't listed.
    expect(screen.queryByText("Echo")).toBeNull();
    expect(aiResults).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: /First article/ }));
    expect(aiResults).toHaveBeenCalledWith("entry", "a");
    expect(screen.getByText("No AI analysis saved for this article.")).toBeInTheDocument();
  });
});
