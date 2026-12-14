import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/hooks/useEntries", () => ({
  usePriorityUnreadCount: vi.fn((floor: number | null) => ({ data: floor != null && floor <= 5 ? 12 : 3 })),
}));

import { PriorityFloorControl, floorLabel } from "../PriorityFloorControl";

function renderControl(value: number | null, onCommit = vi.fn()) {
  render(<PriorityFloorControl value={value} automatic={8.59} onCommit={onCommit} buttonClassName="btn" />);
  return onCommit;
}

describe("PriorityFloorControl", () => {
  it("says what the cut-off is set to", () => {
    expect(floorLabel(null)).toBe("Priority: Auto");
    expect(floorLabel(5)).toBe("Priority ≥ 5.0");
    renderControl(null);
    expect(screen.getByRole("button", { name: "Priority: Auto" })).toHaveAttribute("aria-expanded", "false");
  });

  it("opens a labelled 0 to 10 slider, starting from the automatic value", () => {
    renderControl(null);
    fireEvent.click(screen.getByRole("button", { name: "Priority: Auto" }));

    const slider = screen.getByRole("slider", { name: "Priority starts at" });
    expect(slider).toHaveAttribute("min", "0");
    expect(slider).toHaveAttribute("max", "10");
    expect(slider).toHaveAttribute("step", "0.5");
    expect(screen.getByText("Automatic, currently 8.6")).toBeInTheDocument();
    // On Automatic there is nothing to reset.
    expect(screen.queryByRole("button", { name: /Reset to automatic/ })).toBeNull();
  });

  it("shows the value while dragging and saves it once, on release", () => {
    const onCommit = renderControl(null);
    fireEvent.click(screen.getByRole("button", { name: "Priority: Auto" }));
    const slider = screen.getByRole("slider", { name: "Priority starts at" });

    fireEvent.change(slider, { target: { value: "6" } });
    fireEvent.change(slider, { target: { value: "5.5" } });
    fireEvent.change(slider, { target: { value: "5" } });
    expect(screen.getByText("5.0")).toBeInTheDocument();
    expect(onCommit).not.toHaveBeenCalled();

    fireEvent.pointerUp(slider);
    expect(onCommit).toHaveBeenCalledTimes(1);
    expect(onCommit).toHaveBeenCalledWith(5);
  });

  it("saves a change made with the keyboard when the key is released", () => {
    const onCommit = renderControl(7);
    fireEvent.click(screen.getByRole("button", { name: "Priority ≥ 7.0" }));
    const slider = screen.getByRole("slider", { name: "Priority starts at" });

    fireEvent.change(slider, { target: { value: "7.5" } });
    fireEvent.keyUp(slider, { key: "ArrowRight" });
    expect(onCommit).toHaveBeenCalledWith(7.5);
  });

  it("does not save when the slider is let go where it was", () => {
    const onCommit = renderControl(7);
    fireEvent.click(screen.getByRole("button", { name: "Priority ≥ 7.0" }));
    fireEvent.pointerUp(screen.getByRole("slider", { name: "Priority starts at" }));
    expect(onCommit).not.toHaveBeenCalled();
  });

  it("resets to automatic, naming the automatic value", () => {
    const onCommit = renderControl(2);
    fireEvent.click(screen.getByRole("button", { name: "Priority ≥ 2.0" }));
    fireEvent.click(screen.getByRole("button", { name: "Reset to automatic (8.6)" }));
    expect(onCommit).toHaveBeenCalledWith(null);
  });

  it("says how many unread rows clear the value shown", () => {
    renderControl(2);
    fireEvent.click(screen.getByRole("button", { name: "Priority ≥ 2.0" }));
    expect(screen.getByText("12 unread rows score this or higher.")).toBeInTheDocument();
  });

  it("closes on Escape", () => {
    renderControl(null);
    fireEvent.click(screen.getByRole("button", { name: "Priority: Auto" }));
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("slider")).toBeNull();
  });
});
