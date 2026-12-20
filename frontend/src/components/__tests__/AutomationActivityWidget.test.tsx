import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, it, expect, vi } from "vitest";

import AutomationActivityWidget from "../widgets/AutomationActivityWidget";

const useLogsMock = vi.fn();
vi.mock("@/hooks/useWidgetData", () => ({
  useAutomationActivityWidget: (_params: unknown, enabled: boolean) => useLogsMock(enabled),
}));
let mayOpen = true;
vi.mock("@/hooks/useAutomationPlatform", () => ({
  useEditorRuntimeConfig: () => ({ data: { mode: "admins", may_open: mayOpen }, isLoading: false }),
}));

function mount(data: unknown) {
  useLogsMock.mockReturnValue({ data, isLoading: false, refetch: vi.fn() });
  render(<AutomationActivityWidget config={{}} />, { wrapper: MemoryRouter });
}

describe("AutomationActivityWidget", () => {
  it("shows the 24-hour counts and each call with its kind and error", () => {
    mount({
      summary: { success: 7, error: 1, total_24h: 8 },
      logs: [
        {
          id: "a1",
          flow_id: "tab1",
          name: "star_entry",
          kind: "tool",
          status: "error",
          error: "Entry not found",
          created_at: new Date().toISOString(),
        },
        { id: "a2", flow_id: "tab1", name: "daily_summary", kind: "ai_run", status: "success", error: null, created_at: null },
      ],
    });
    expect(screen.getByText("7")).toBeDefined();
    expect(screen.getByText("8")).toBeDefined();
    expect(screen.getByText("star_entry")).toBeDefined();
    expect(screen.getByText("Tool call")).toBeDefined();
    expect(screen.getByText("AI run")).toBeDefined();
    expect(screen.getByText(/Entry not found/)).toBeDefined();
    expect(screen.getByLabelText("Error")).toBeDefined();
  });

  it("says so when no flow has made a call", () => {
    mount({ summary: { success: 0, error: 0, total_24h: 0 }, logs: [] });
    expect(screen.getByText("No automation activity yet")).toBeDefined();
  });

  it("tells an account without editor access so, and does not fetch", () => {
    mayOpen = false;
    mount(undefined);
    mayOpen = true;
    expect(screen.getByText(/The flow editor is admin-only on this instance/)).toBeDefined();
    expect(useLogsMock).toHaveBeenLastCalledWith(false);
  });

  it("offers a retry when the activity fails to load", () => {
    mount(undefined);
    expect(screen.getByRole("button", { name: "Retry" })).toBeDefined();
  });
});
