import { render, screen, fireEvent, act } from "@testing-library/react";
import { describe, it, expect, vi, afterEach } from "vitest";
import { Segmented } from "../primitives/Segmented";

afterEach(() => vi.useRealTimers());

describe("Segmented", () => {
  it("uses a native tooltip for a segment with only a title", () => {
    render(
      <Segmented label="View" value="a" onChange={() => {}} options={[{ value: "a", label: "A", title: "Alpha" }]} />,
    );
    expect(screen.getByRole("button")).toHaveAttribute("title", "Alpha");
  });

  it("swaps the native tooltip for a hover card when the segment has a hint", () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    render(
      <Segmented
        label="View"
        value="a"
        onChange={() => {}}
        options={[{ value: "a", label: <svg />, title: "Magazine", hint: { body: "Articles as cards." } }]}
      />,
    );
    // The title still names the icon-only button, just not as a native tooltip.
    const btn = screen.getByRole("button", { name: "Magazine" });
    expect(btn).not.toHaveAttribute("title");

    fireEvent.mouseEnter(btn);
    act(() => void vi.advanceTimersByTime(500));
    const card = screen.getByRole("tooltip");
    expect(card).toHaveTextContent("Magazine");
    expect(card).toHaveTextContent("Articles as cards.");
  });
});
