import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

const mutate = vi.fn();
const useEntriesCount = vi.fn();
const useUnreadRows = vi.fn();
vi.mock("@/hooks/useEntries", () => ({
  useMarkAllRead: () => ({ mutate, isPending: false }),
  useEntriesCount: (...args: unknown[]) => useEntriesCount(...args),
  useUnreadRows: (...args: unknown[]) => useUnreadRows(...args),
}));

import { MarkDayReadButton } from "@/components/MarkDayReadButton";

describe("MarkDayReadButton", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(2026, 2, 10, 12));
    mutate.mockReset();
    useEntriesCount.mockReturnValue({ data: undefined });
    useUnreadRows.mockReturnValue({ data: { total: 5, days: { "2026-03-09": 2 } } });
  });
  afterEach(() => vi.useRealTimers());

  it("shows the day's unread rows and marks the day's stories with it", () => {
    render(<MarkDayReadButton dayKey="2026-03-09" dayCount={29} />);
    expect(screen.getByText("29 entries · 2 unread")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button"));
    expect(mutate).toHaveBeenCalledWith(
      expect.objectContaining({
        since: new Date(2026, 2, 9).toISOString(),
        before: new Date(2026, 2, 9, 23, 59, 59, 999).toISOString(),
        include_stories: true,
      }),
    );
  });

  it("reads 0 for a day the server lists no unread rows for", () => {
    render(<MarkDayReadButton dayKey="2026-03-08" dayCount={3} />);
    expect(screen.getByText("3 entries · 0 unread")).toBeInTheDocument();
    expect(screen.getByRole("button")).toBeDisabled();
  });

  it("counts plain articles in a feed", () => {
    useEntriesCount.mockReturnValue({ data: 4 });
    render(<MarkDayReadButton dayKey="2026-03-09" dayCount={6} feedId="f1" />);
    expect(screen.getByText("6 entries · 4 unread")).toBeInTheDocument();
    expect(useUnreadRows).toHaveBeenLastCalledWith(false);
    fireEvent.click(screen.getByRole("button"));
    expect(mutate).toHaveBeenCalledWith(expect.objectContaining({ feed_id: "f1", include_stories: false }));
  });

  it("gives today no end, so future-dated articles listed under it are marked too", () => {
    useUnreadRows.mockReturnValue({ data: { total: 1, days: { "2026-03-10": 1 } } });
    render(<MarkDayReadButton dayKey="2026-03-10" dayCount={1} />);
    fireEvent.click(screen.getByRole("button"));
    expect(mutate.mock.calls[0][0].before).toBeUndefined();
  });
});
