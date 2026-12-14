import { fireEvent, screen, within } from "@testing-library/react";

/**
 * Test helpers for the themed `<Select>` (components/primitives/Select), standing in for `user.selectOptions` / `fireEvent.change` on a native select.
 *
 * `trigger` is the combobox button (`getByRole("combobox", { name })` or `getByLabelText(...)`). `option` matches an option's value first, then its visible label.
 */
export function chooseOption(trigger: HTMLElement, option: string) {
  if (trigger.getAttribute("aria-expanded") !== "true") fireEvent.click(trigger);
  const listbox = screen.getByRole("listbox");
  const opts = within(listbox).getAllByRole("option");
  const match =
    opts.find((o) => o.getAttribute("data-value") === option) ??
    opts.find((o) => o.textContent?.trim() === option);
  if (!match) {
    throw new Error(
      `chooseOption: no option "${option}" in [${opts.map((o) => `${o.getAttribute("data-value")}=${o.textContent}`).join(", ")}]`,
    );
  }
  fireEvent.click(match);
}

/** The value the Select currently holds (what `select.value` was). */
export function selectValue(trigger: HTMLElement): string {
  return trigger.getAttribute("data-value") ?? "";
}

/** The option values a Select offers, in order (opens and closes the menu). */
export function optionValues(trigger: HTMLElement): string[] {
  fireEvent.click(trigger);
  const values = within(screen.getByRole("listbox"))
    .getAllByRole("option")
    .map((o) => o.getAttribute("data-value") ?? "");
  fireEvent.click(trigger);
  return values;
}
