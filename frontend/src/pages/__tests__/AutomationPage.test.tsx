import type { ReactNode } from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

const get = vi.fn();
vi.mock("@/api/client", () => ({
  default: { get: (...args: unknown[]) => get(...args), post: vi.fn(), patch: vi.fn(), delete: vi.fn() },
}));
vi.mock("@/hooks/useEditorSession", () => ({ useEditorSession: () => "ready" }));
vi.mock("@/hooks/useMediaQuery", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/useMediaQuery")>()),
  useIsMobile: () => false,
}));
vi.mock("@/hooks/useAppSidebarAutoCollapse", () => ({ useAppSidebarAutoCollapse: () => {} }));

// jsdom has none; the editor tab watches its wrapper's size.
vi.stubGlobal(
  "ResizeObserver",
  class {
    observe() {}
    unobserve() {}
    disconnect() {}
  },
);

import { AutomationPage } from "../AutomationPage";

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return (
    <QueryClientProvider client={client}>
      <MemoryRouter>{children}</MemoryRouter>
    </QueryClientProvider>
  );
}

describe("AutomationPage", () => {
  beforeEach(() => {
    get.mockReset();
    get.mockImplementation((url: string) =>
      Promise.resolve({
        data: url.includes("runtime-config")
          ? { mode: "admins", may_open: true, may_create_public_links: false, public_link_max_days: 30 }
          : [],
      }),
    );
  });

  it("keeps the editor frame in the page when another section is shown", async () => {
    render(<AutomationPage />, { wrapper });
    const frame = await screen.findByTitle("Flow editor");
    expect(frame.getAttribute("src")).toBe("/automation/");

    // Leaving the editor must not take the frame out: that reloads Node-RED
    // and discards every change that is not deployed.
    fireEvent.click(screen.getByRole("button", { name: "Activity" }));
    await waitFor(() => expect(frame.parentElement?.style.display).toBe("none"));
    expect(screen.getByTitle("Flow editor")).toBe(frame);

    fireEvent.click(screen.getByRole("button", { name: "Editor" }));
    await waitFor(() => expect(frame.parentElement?.style.display).toBe(""));
    expect(screen.getByTitle("Flow editor")).toBe(frame);
    expect(frame.getAttribute("src")).toBe("/automation/");
  });
});
