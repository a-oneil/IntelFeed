import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const authState = { user: { id: "me", username: "analyst", role: "user" } };
vi.mock("@/stores/authStore", () => {
  const useAuthStore = (selector: (s: typeof authState) => unknown) => selector(authState);
  useAuthStore.getState = () => authState;
  return { useAuthStore };
});

const get = vi.fn();
const post = vi.fn();
vi.mock("@/api/client", () => ({
  default: {
    get: (...args: unknown[]) => get(...args),
    post: (...args: unknown[]) => post(...args),
    put: vi.fn(),
    delete: vi.fn(),
  },
}));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

import { TelemetrySourcePage } from "../TelemetrySourcePage";

const note = (over: Record<string, unknown>) => ({
  id: "n1",
  source_name: "AWS GuardDuty",
  user_id: "me",
  username: "analyst",
  url: null,
  page_title: null,
  quote: null,
  content: null,
  created_at: "2026-11-24T10:00:00Z",
  updated_at: "2026-11-24T10:00:00Z",
  ...over,
});

function renderIt(variant: "page" | "dialog" = "page", onClose: () => void = () => {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
      <TelemetrySourcePage
        variant={variant}
        source={{ name: "AWS GuardDuty", vendor: "Amazon", product: "GuardDuty", log_types: ["malware_finding"] }}
        onClose={onClose}
      />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("TelemetrySourcePage", () => {
  beforeEach(() => {
    get.mockReset();
    post.mockReset();
  });

  it("headings the links and the notes only when a source has both", async () => {
    get.mockResolvedValue({ data: { items: [note({ id: "b", content: "Only a note" })], total: 1 } });
    renderIt();
    await screen.findByText("Only a note");
    expect(screen.queryByText("Notes", { selector: "h3" })).toBeNull();
  });

  it("splits links from notes, renders markdown, and offers edit only on your own", async () => {
    get.mockResolvedValue({
      data: {
        items: [
          note({ id: "a", url: "https://docs.aws.amazon.com/guardduty/x", page_title: "Finding types", quote: "Needs the agent" }),
          note({ id: "b", content: "**EC2** fleet has no agent", user_id: "someone-else", username: "lee" }),
        ],
        total: 2,
      },
    });
    renderIt();

    const link = await screen.findByRole("link", { name: /Finding types/ });
    expect(link).toHaveAttribute("href", "https://docs.aws.amazon.com/guardduty/x");
    expect(screen.getByText("Needs the agent")).toBeInTheDocument();
    // Rendered as markdown, like every other note.
    expect(screen.getByText("EC2").tagName).toBe("STRONG");
    // One Edit and one Delete, on the current user's note only; lee's note has neither.
    expect(screen.getAllByRole("button", { name: /Edit/ })).toHaveLength(1);
    expect(screen.getAllByTitle("Delete note")).toHaveLength(1);
  });

  it("never renders a non-http link", async () => {
    get.mockResolvedValue({ data: { items: [note({ url: "javascript:alert(1)", page_title: "x" })], total: 1 } });
    renderIt();
    await screen.findByText("analyst");
    expect(screen.queryByRole("link")).toBeNull();
  });

  it("saves a link with the source name", async () => {
    get.mockResolvedValue({ data: { items: [], total: 0 } });
    post.mockResolvedValue({ data: note({}) });
    renderIt();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /Add note/ }));
    await user.type(screen.getByRole("textbox", { name: "Link" }), "https://docs.aws.amazon.com/guardduty/");
    await user.click(screen.getByRole("button", { name: /Save link/ }));
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith("/telemetry-sources/notes", {
        source_name: "AWS GuardDuty",
        url: "https://docs.aws.amazon.com/guardduty/",
        content: null,
      }),
    );
  });

  it("shows the source like an open note, with a way back to the list", async () => {
    get.mockResolvedValue({ data: { items: [], total: 0 } });
    const onClose = vi.fn();
    renderIt("page", onClose);
    expect(screen.getByRole("heading", { name: "AWS GuardDuty" })).toBeInTheDocument();
    expect(screen.getByText("Amazon / GuardDuty")).toBeInTheDocument();
    // Log types read as words, under their own label.
    expect(screen.getByText("Log types")).toBeInTheDocument();
    expect(screen.getByText("malware finding")).toBeInTheDocument();
    expect(await screen.findByText(/No notes or links yet/)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: /All telemetry sources/ }));
    expect(onClose).toHaveBeenCalled();
  });

  it("opens as a centered dialog from the rule editor, with Close", async () => {
    get.mockResolvedValue({ data: { items: [], total: 0 } });
    const onClose = vi.fn();
    renderIt("dialog", onClose);
    expect(screen.getByRole("dialog", { name: "AWS GuardDuty notes" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /All telemetry sources/ })).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: "Close" }));
    expect(onClose).toHaveBeenCalled();
  });
});
