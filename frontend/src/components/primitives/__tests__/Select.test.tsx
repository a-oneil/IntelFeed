import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { Select } from "../Select";
import { chooseOption, optionValues, selectValue } from "@/test/select";

function Harness({ initial = "b", onChange }: { initial?: string; onChange?: (v: string) => void }) {
  const [v, setV] = useState(initial);
  return (
    <>
      <label htmlFor="s">Pick</label>
      <Select
        id="s"
        value={v}
        onChange={(next) => {
          setV(next);
          onChange?.(next);
        }}
      >
        <option value="a">Alpha</option>
        <option value="b">Bravo</option>
        {false && <option value="x">Hidden</option>}
        <optgroup label="More">
          <option value="c">Charlie</option>
          <option value="d" disabled>
            Delta
          </option>
        </optgroup>
        <option>Echo</option>
      </Select>
    </>
  );
}

describe("Select", () => {
  it("is named by its label and shows the selected option", () => {
    render(<Harness />);
    const trigger = screen.getByLabelText("Pick");
    expect(trigger).toHaveAttribute("role", "combobox");
    expect(trigger).toHaveTextContent("Bravo");
    expect(selectValue(trigger)).toBe("b");
  });

  it("flattens conditionals and optgroups, and uses the label when value is missing", () => {
    render(<Harness />);
    expect(optionValues(screen.getByRole("combobox"))).toEqual(["a", "b", "c", "d", "Echo"]);
  });

  it("picks an option with the mouse and closes", () => {
    const onChange = vi.fn();
    render(<Harness onChange={onChange} />);
    const trigger = screen.getByRole("combobox");
    chooseOption(trigger, "Charlie");
    expect(onChange).toHaveBeenCalledWith("c");
    expect(trigger).toHaveTextContent("Charlie");
    expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
  });

  it("ignores disabled options", () => {
    const onChange = vi.fn();
    render(<Harness onChange={onChange} />);
    fireEvent.click(screen.getByRole("combobox"));
    fireEvent.click(screen.getByRole("option", { name: "Delta" }));
    expect(onChange).not.toHaveBeenCalled();
  });

  it("works from the keyboard, skipping disabled options", () => {
    const onChange = vi.fn();
    render(<Harness onChange={onChange} />);
    const trigger = screen.getByRole("combobox");
    fireEvent.keyDown(trigger, { key: "ArrowDown" });
    const list = screen.getByRole("listbox");
    fireEvent.keyDown(list, { key: "ArrowDown" }); // Charlie
    fireEvent.keyDown(list, { key: "ArrowDown" }); // skips Delta → Echo
    fireEvent.keyDown(list, { key: "Enter" });
    expect(onChange).toHaveBeenCalledWith("Echo");
  });

  it("closes on Escape without changing, and keeps Escape from reaching document listeners", () => {
    const onChange = vi.fn();
    const docKey = vi.fn();
    document.addEventListener("keydown", docKey);
    render(<Harness onChange={onChange} />);
    fireEvent.click(screen.getByRole("combobox"));
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
    expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
    expect(onChange).not.toHaveBeenCalled();
    expect(docKey).not.toHaveBeenCalled();
    document.removeEventListener("keydown", docKey);
  });

  it("jumps by typed letters", () => {
    const onChange = vi.fn();
    render(<Harness onChange={onChange} />);
    fireEvent.click(screen.getByRole("combobox"));
    const list = screen.getByRole("listbox");
    fireEvent.keyDown(list, { key: "e" });
    fireEvent.keyDown(list, { key: "Enter" });
    expect(onChange).toHaveBeenCalledWith("Echo");
  });

  it("shows the first option when the value matches none, like a native select", () => {
    render(<Harness initial="zzz" />);
    expect(screen.getByRole("combobox")).toHaveTextContent("Alpha");
  });

  it("closes on an outside mousedown", () => {
    render(<Harness />);
    fireEvent.click(screen.getByRole("combobox"));
    fireEvent.mouseDown(document.body);
    expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
  });

  it("searchable: the filter box narrows the options, skips disabled ones and picks with Enter", () => {
    const onChange = vi.fn();
    render(
      <Select value="" onChange={onChange} searchable searchPlaceholder="Filter models" aria-label="Model">
        <option value="">Not set</option>
        <option value="openai/gpt-4o">openai/gpt-4o</option>
        <option value="openai/o3" disabled>
          openai/o3
        </option>
        <option value="openai/gpt-5">openai/gpt-5</option>
        <option value="qwen/qwen3 8b">qwen/qwen3 8b</option>
      </Select>,
    );
    fireEvent.click(screen.getByRole("combobox"));
    const box = screen.getByRole("searchbox", { name: "Filter models" });
    expect(box).toHaveFocus();

    fireEvent.change(box, { target: { value: "GPT" } });
    expect(screen.getAllByRole("option").map((o) => o.getAttribute("data-value"))).toEqual([
      "openai/gpt-4o",
      "openai/gpt-5",
    ]);
    fireEvent.keyDown(box, { key: "ArrowDown" });
    fireEvent.keyDown(box, { key: "Enter" });
    expect(onChange).toHaveBeenCalledWith("openai/gpt-5");
    expect(screen.queryByRole("listbox")).not.toBeInTheDocument();

    // A space is typed into the box, not taken as a pick.
    fireEvent.click(screen.getByRole("combobox"));
    const again = screen.getByRole("searchbox");
    expect(again).toHaveValue("");
    fireEvent.keyDown(again, { key: " " });
    expect(screen.getByRole("listbox")).toBeInTheDocument();
    fireEvent.change(again, { target: { value: "nothing like this" } });
    expect(screen.queryAllByRole("option")).toHaveLength(0);
    expect(screen.getByText("No matches")).toBeInTheDocument();
  });
});
