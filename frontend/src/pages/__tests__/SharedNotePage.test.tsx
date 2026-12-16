import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AxiosError, AxiosHeaders } from "axios";
import type { SharedNote } from "@/api/types";
import { publicApi } from "@/hooks/useShared";
import { SharedNotePage } from "../SharedNotePage";

const NOTE: SharedNote = {
  title: "Triage notes",
  kind: "entity",
  attached_to: "Entity",
  linked_label: "Malware: BlueMoon",
  entity_type: "malware",
  content: "Seen in **three** campaigns.",
  format: "markdown",
  entities: [],
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-02T00:00:00Z",
  shared_at: "2026-12-03T00:00:00Z",
};

function httpError(status: number) {
  return new AxiosError("failed", "ERR_BAD_REQUEST", undefined, undefined, {
    status,
    statusText: String(status),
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
          <Route path="/shared/note/:token" element={<SharedNotePage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("SharedNotePage", () => {
  afterEach(() => vi.restoreAllMocks());

  it("shows the note's title, what it is attached to and its text, without the author", async () => {
    vi.spyOn(publicApi, "get").mockResolvedValue({ data: NOTE });
    renderAt("/shared/note/tok");
    expect(await screen.findByRole("heading", { name: "Triage notes" })).toBeInTheDocument();
    expect(screen.getByText("Malware: BlueMoon")).toBeInTheDocument();
    expect(screen.getByText("three")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export/ })).toBeInTheDocument();
  });

  it("offers no Markdown export for a note saved only as HTML", async () => {
    vi.spyOn(publicApi, "get").mockResolvedValue({ data: { ...NOTE, format: "html", content: "<p>Old note</p>" } });
    renderAt("/shared/note/tok");
    expect(await screen.findByText("Old note")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Export/ })).not.toBeInTheDocument();
  });

  it("says when the link does not exist or was revoked", async () => {
    vi.spyOn(publicApi, "get").mockRejectedValue(httpError(404));
    renderAt("/shared/note/gone");
    expect(await screen.findByText("Not found")).toBeInTheDocument();
    expect(screen.getByText("This share link does not exist or has been revoked.")).toBeInTheDocument();
  });

  it("says when the link has expired", async () => {
    vi.spyOn(publicApi, "get").mockRejectedValue(httpError(410));
    renderAt("/shared/note/old");
    expect(await screen.findByText("Link expired")).toBeInTheDocument();
  });
});
