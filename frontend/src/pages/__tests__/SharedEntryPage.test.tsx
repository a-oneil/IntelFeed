import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { publicApi } from "@/hooks/useShared";
import { useAuthStore } from "@/stores/authStore";
import { SharedEntryPage } from "../SharedEntryPage";

vi.mock("@/components/WorkbenchPanel", () => ({ default: () => null }));
vi.mock("@/components/EntryAIPanel", () => ({ default: () => null }));

const ARTICLE = {
  id: "e1", title: "A shared article", author: "Jane", url: null,
  content_html: "<p>Shared body.</p>", content_text: "Shared body.", summary: null,
  published_at: "2026-12-02T00:00:00Z", fetched_at: "2026-12-02T00:00:00Z", word_count: 2,
  image_url: null, feed_title: "Feed", feed_type: "rss", metadata: null, media: [],
  ttps: [], cves: [], cwes: [], threat_actors: [], malware: [], countries: [], mitigations: [],
  tools: [], vendors: [], products: [], detection_rules: [], notes: [], glossary_matches: [],
  referenced_urls: [], ai_results: [], ai_tasks: [], shared_at: "2026-12-03T00:00:00Z",
};

function renderPage() {
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={["/shared/tok"]}>
        <Routes>
          <Route path="/shared/:token" element={<SharedEntryPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("SharedEntryPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    useAuthStore.setState({ user: null });
  });

  it("renders the article behind an article share link", async () => {
    const get = vi.spyOn(publicApi, "get").mockResolvedValue({ data: ARTICLE });
    renderPage();
    expect(await screen.findByRole("heading", { name: "A shared article" })).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith("/shared/tok");
    expect(screen.getByText("Shared Article")).toBeInTheDocument();
    expect(screen.getByText("Shared body.")).toBeInTheDocument();
    expect(screen.queryByText(/Back to the story/)).toBeNull();
  });

  it("hides the Aa menu from a visitor, whose settings have nowhere to be saved", async () => {
    vi.spyOn(publicApi, "get").mockResolvedValue({ data: ARTICLE });
    renderPage();
    await screen.findByRole("heading", { name: "A shared article" });
    expect(screen.queryByLabelText("Typography settings")).toBeNull();
  });

  it("shows the Aa menu to a signed-in analyst", async () => {
    useAuthStore.setState({ user: { id: "u1", username: "a", settings: {} } as never });
    vi.spyOn(publicApi, "get").mockResolvedValue({ data: ARTICLE });
    renderPage();
    await screen.findByRole("heading", { name: "A shared article" });
    expect(screen.getByLabelText("Typography settings")).toBeInTheDocument();
  });
});
