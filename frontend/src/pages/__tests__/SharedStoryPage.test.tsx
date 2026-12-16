import { fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AxiosError, AxiosHeaders } from "axios";
import { publicApi, type SharedStoryData } from "@/hooks/useShared";
import { SharedStoryArticlePage, SharedStoryPage } from "../SharedStoryPage";

// The article view's side panels fetch nothing on a share page; keep them out of this test.
vi.mock("@/components/WorkbenchPanel", () => ({ default: () => null }));
vi.mock("@/components/EntryAIPanel", () => ({ default: () => null }));

const STORY: SharedStoryData = {
  id: "t1",
  title: "BlueMoon exploit kit",
  summary: "A kit spreading through ad networks.",
  status: "open",
  entry_count: 3,
  source_count: 2,
  echo_count: 1,
  first_seen: "2026-12-01T00:00:00Z",
  last_seen: "2026-12-02T00:00:00Z",
  peak_at: null,
  narrated_at: "2026-12-02T00:00:00Z",
  key_entities: [{ entity_type: "malware", entity_id: "m1", label: "BlueMoon", count: 3 }],
  beats: [
    {
      id: "b1",
      position: 0,
      occurred_at: "2026-12-01T00:00:00Z",
      kind: "first_disclosure",
      headline: "Researchers find BlueMoon",
      body: "First report.",
      lead_entry_id: "a",
      entry_ids: ["a"],
      collapsed_count: 0,
      is_ai: true,
    },
  ],
  members: [
    { entry_id: "a", title: "First article", url: null, published_at: "2026-12-01T00:00:00Z", feed_title: "Feed A", source: "a.example", role: "origin", duplicate_of_entry_id: null, readable: true },
    { entry_id: "b", title: "Second article", url: null, published_at: "2026-12-02T00:00:00Z", feed_title: "Feed B", source: "b.example", role: "beat", duplicate_of_entry_id: null, readable: true },
    { entry_id: "c", title: "Echo article", url: null, published_at: "2026-12-02T00:00:00Z", feed_title: "Feed C", source: null, role: "echo", duplicate_of_entry_id: "b", readable: true },
  ],
  thread_yield: { techniques: 2, cves: 0, products: 0, rules: 0, echoes_folded: 1 },
  shared_at: "2026-12-03T00:00:00Z",
};

const ARTICLE = {
  id: "b",
  title: "Second article",
  author: null,
  url: "https://b.example/post",
  content_html: "<p>Body of the second article.</p>",
  content_text: "Body of the second article.",
  summary: null,
  published_at: "2026-12-02T00:00:00Z",
  fetched_at: "2026-12-02T00:00:00Z",
  word_count: 5,
  image_url: null,
  feed_title: "Feed B",
  feed_type: "rss",
  metadata: null,
  media: [],
  ttps: [],
  cves: [],
  cwes: [],
  threat_actors: [],
  malware: [],
  countries: [],
  mitigations: [],
  tools: [],
  vendors: [],
  products: [],
  detection_rules: [],
  notes: [],
  glossary_matches: [],
  referenced_urls: [],
  ai_results: [],
  ai_tasks: [],
  shared_at: "2026-12-03T00:00:00Z",
};

function notFound() {
  return new AxiosError("Not found", "ERR_BAD_REQUEST", undefined, undefined, {
    status: 404,
    statusText: "Not found",
    data: {},
    headers: {},
    config: { headers: new AxiosHeaders() },
  });
}

function renderAt(path: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/shared/story/:token" element={<SharedStoryPage />} />
          <Route path="/shared/story/:token/a/:entryId" element={<SharedStoryArticlePage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("SharedStoryPage", () => {
  afterEach(() => vi.restoreAllMocks());

  it("shows the story's summary, timeline and coverage", async () => {
    const get = vi.spyOn(publicApi, "get").mockResolvedValue({ data: STORY });
    renderAt("/shared/story/tok");
    expect(await screen.findByRole("heading", { name: "BlueMoon exploit kit" })).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith("/shared/story/tok");
    expect(screen.getByText("A kit spreading through ad networks.")).toBeInTheDocument();
    expect(screen.getByText("Shared Story")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Researchers find BlueMoon" })).toHaveAttribute("href", "/shared/story/tok/a/a");
    expect(screen.getByRole("link", { name: /Second article/ })).toHaveAttribute("href", "/shared/story/tok/a/b");
    // Re-reports are grouped under their own heading.
    expect(screen.getByText("1 re-report grouped")).toBeInTheDocument();
    // An entity is a label here, not a link into the signed-in app.
    expect(screen.queryByRole("link", { name: /BlueMoon3/ })).toBeNull();
  });

  it("opens a member article inside the share, with a way back", async () => {
    const get = vi.spyOn(publicApi, "get").mockImplementation(async (url: string) => ({
      data: url === "/shared/story/tok" ? STORY : ARTICLE,
    }));
    renderAt("/shared/story/tok");
    fireEvent.click(await screen.findByRole("link", { name: /Second article/ }));
    expect(await screen.findByRole("heading", { name: "Second article" })).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith("/shared/story/tok/entries/b");
    expect(screen.getByText("Body of the second article.")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: /Back to the story/ }));
    expect(await screen.findByRole("heading", { name: "BlueMoon exploit kit" })).toBeInTheDocument();
  });

  it("says when the link is revoked or unknown", async () => {
    vi.spyOn(publicApi, "get").mockRejectedValue(notFound());
    renderAt("/shared/story/gone");
    expect(await screen.findByText("This share link does not exist or has been revoked.")).toBeInTheDocument();
  });

  it("says when an article is not in the story", async () => {
    vi.spyOn(publicApi, "get").mockRejectedValue(notFound());
    renderAt("/shared/story/tok/a/elsewhere");
    expect(await screen.findByText("Not found")).toBeInTheDocument();
  });
});
