import { render, screen, fireEvent } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { ThreadRow } from "../ThreadRow";
import type { StoryThread } from "@/api/types";

function thread(overrides: Partial<StoryThread> = {}): StoryThread {
  return {
    id: "t1",
    slug: "bluemoon-exploit-kit",
    title: "BlueMoon exploit kit",
    summary: null,
    status: "open",
    entry_count: 11,
    source_count: 7,
    echo_count: 2,
    first_seen: null,
    last_seen: null,
    peak_at: null,
    key_entities: [{ entity_type: "product", entity_id: "p1", label: "Chrome", count: 7 }],
    unread_count: 11,
    new_since_opened: 4,
    unread_beats: 4,
    top_score: 6,
    top_entry_id: "e1",
    entry_ids: ["e1", "e2"],
    narrated_at: null,
    is_starred: false,
    is_bookmarked: false,
    tags: [],
    ...overrides,
  };
}

function renderRow(props: Partial<Parameters<typeof ThreadRow>[0]> = {}) {
  const onOpenThread = vi.fn();
  render(
    <ThreadRow
      thread={thread()}
      score={9.2}
      onOpenThread={onOpenThread}
      {...props}
    />,
  );
  return { onOpenThread };
}

describe("ThreadRow", () => {
  it("names the strongest unread article and its own score", () => {
    render(
      <ThreadRow
        thread={thread({
          unread_beats: 1,
          top_unread: { entry_id: "e9", title: "Post-quantum readiness", source: "rapid7.com", score: 6 },
        })}
        score={10}
        onOpenThread={vi.fn()}
      />,
    );
    expect(screen.getByText("1 new")).toBeInTheDocument();
    expect(screen.getByText(/6\.0 · Post-quantum readiness · rapid7\.com/)).toBeInTheDocument();
  });

  it("is built like an article row: Story for the source, score, name, and the counts on the signal line", () => {
    const { container } = render(<ThreadRow thread={thread()} score={9.2} onOpenThread={vi.fn()} />);

    expect(screen.getByText("Story")).toBeInTheDocument();
    expect(screen.getByText("BlueMoon exploit kit")).toBeInTheDocument();
    expect(screen.getByText("9.2")).toBeInTheDocument();
    expect(screen.getByText("4 new articles from 7 outlets")).toBeInTheDocument();
    const full = Array.from(container.querySelectorAll("[data-fit]")).map((el) => el.textContent);
    expect(full).toEqual(["7 outlets", "11 articles", "4 new", "2 grouped"]);
    expect(screen.queryByText("Chrome")).not.toBeInTheDocument();
  });

  it("says how much coverage there is when nothing is new", () => {
    // Never opened, so everything counts as added since; nothing unread that is not a re-report, so nothing is new.
    renderRow({ thread: thread({ unread_beats: 0, echo_count: 0 }) });
    expect(screen.getByText("11 articles from 7 outlets")).toBeInTheDocument();
  });

  it("shows the story's summary under the name only when asked to", () => {
    const withSummary = thread({ summary: "A kit chaining two Chrome bugs." });
    const { unmount } = render(
      <ThreadRow
        thread={withSummary}
        score={9.2}
        onOpenThread={vi.fn()}
      />,
    );
    expect(screen.queryByText("A kit chaining two Chrome bugs.")).not.toBeInTheDocument();
    unmount();

    renderRow({ thread: withSummary, showSummary: true });
    expect(screen.getByText("A kit chaining two Chrome bugs.")).toBeInTheDocument();
  });

  it("shows no score mark for a story with no score", () => {
    renderRow({ score: null });
    expect(screen.queryByText("0.0")).toBeNull();
    expect(screen.getByText("4 new articles from 7 outlets")).toBeInTheDocument();
  });

  it("opens the story on click and has no expand control", () => {
    const { onOpenThread } = renderRow();

    expect(screen.queryByRole("button", { name: /expand thread/i })).toBeNull();
    fireEvent.click(screen.getByText("BlueMoon exploit kit"));
    expect(onOpenThread).toHaveBeenCalled();
  });

  it("marks a starred and bookmarked story the way an article row is marked", () => {
    renderRow({ thread: thread({ is_starred: true, is_bookmarked: true }) });
    expect(screen.getByLabelText("Starred")).toBeInTheDocument();
    expect(screen.getByLabelText("Bookmarked")).toBeInTheDocument();
  });

  it("shows no marks on a story that is neither", () => {
    renderRow();
    expect(screen.queryByLabelText("Starred")).toBeNull();
    expect(screen.queryByLabelText("Bookmarked")).toBeNull();
  });

  it("renders a selection checkbox that toggles without opening the story", () => {
    const onCheck = vi.fn();
    const { onOpenThread } = renderRow({ onCheck, isChecked: true, bulkMode: true });

    const checkbox = screen.getByRole("checkbox", { name: "Select BlueMoon exploit kit" });
    expect(checkbox).toBeChecked();
    fireEvent.click(checkbox);
    expect(onCheck).toHaveBeenCalledTimes(1);
    expect(onOpenThread).not.toHaveBeenCalled();
  });

  it("marks the checkbox indeterminate when only some member articles are selected", () => {
    renderRow({ onCheck: vi.fn(), isIndeterminate: true });
    const checkbox = screen.getByRole<HTMLInputElement>("checkbox", {
      name: "Select BlueMoon exploit kit",
    });
    expect(checkbox.indeterminate).toBe(true);
  });
});
