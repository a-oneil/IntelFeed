/**
 * Themed up/down steppers for every `<input type="number">` in the app.
 *
 * Browsers draw their own spinner, and Firefox's can't be restyled at all, so index.css hides the native one and paints a chevron pair as a background image at the input's right edge. This module makes that painted area work: one document-level listener steps the value when the pointer goes down on the upper or lower half of it, repeating while held. Because it listens on the document, every number input gets it with no per-component code, including ones added later.
 *
 * React's onChange still fires: stepUp()/stepDown() change the DOM value without going through React's value tracker, so the dispatched `input` event sees a changed value.
 */

/** Width in px, measured in from the right border, that counts as the stepper. Matches the padding-right index.css reserves. */
const HIT_WIDTH = 22;
const REPEAT_DELAY_MS = 400;
const REPEAT_INTERVAL_MS = 60;

/** The chevron pair as a CSS url(), drawn in `color`. applyTheme() builds the two theme variables from this. */
export function stepperIcon(color: string): string {
  const svg = `<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 8 14'><path d='M1 5.5 4 2.5 7 5.5M1 8.5 4 11.5 7 8.5' fill='none' stroke='${color}' stroke-width='1.5' stroke-linecap='round' stroke-linejoin='round'/></svg>`;
  return `url("data:image/svg+xml,${encodeURIComponent(svg)}")`;
}

function stepperTarget(e: PointerEvent): { input: HTMLInputElement; up: boolean } | null {
  const el = e.target;
  if (!(el instanceof HTMLInputElement) || el.type !== "number") return null;
  if (el.disabled || el.readOnly) return null;
  const rect = el.getBoundingClientRect();
  const borderRight = parseFloat(getComputedStyle(el).borderRightWidth) || 0;
  if (e.clientX < rect.right - borderRight - HIT_WIDTH) return null;
  return { input: el, up: e.clientY < rect.top + rect.height / 2 };
}

function step(input: HTMLInputElement, up: boolean) {
  try {
    if (up) input.stepUp();
    else input.stepDown();
  } catch {
    // step="any" makes stepUp() throw; step by 1 instead, inside min/max. The native setter is used so React's
    // value tracker still sees the old value and the `input` event below reaches onChange.
    const n = Number(input.value) || 0;
    let next = up ? n + 1 : n - 1;
    if (input.min !== "" && next < Number(input.min)) next = Number(input.min);
    if (input.max !== "" && next > Number(input.max)) next = Number(input.max);
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(input, String(next));
  }
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

let installed = false;

export function installNumberSteppers() {
  if (installed || typeof document === "undefined") return;
  installed = true;

  let timer: ReturnType<typeof setTimeout> | undefined;
  let active: HTMLInputElement | null = null;

  const stop = () => {
    clearTimeout(timer);
    timer = undefined;
    if (active) active.dispatchEvent(new Event("change", { bubbles: true }));
    active = null;
  };

  document.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    const hit = stepperTarget(e);
    if (!hit) return;
    // Keep the caret from jumping to the click point, but still focus the field so the keyboard arrows work next.
    e.preventDefault();
    hit.input.focus();
    active = hit.input;
    step(hit.input, hit.up);
    const repeat = () => {
      step(hit.input, hit.up);
      timer = setTimeout(repeat, REPEAT_INTERVAL_MS);
    };
    timer = setTimeout(repeat, REPEAT_DELAY_MS);
  });
  document.addEventListener("pointerup", stop);
  document.addEventListener("pointercancel", stop);
  window.addEventListener("blur", stop);

  // A pointer cursor and the brighter icon only over the stepper area, not the whole field.
  let hovered: HTMLInputElement | null = null;
  document.addEventListener("pointermove", (e) => {
    const hit = stepperTarget(e);
    const next = hit?.input ?? null;
    if (next === hovered) return;
    hovered?.removeAttribute("data-stepper-hover");
    next?.setAttribute("data-stepper-hover", "");
    hovered = next;
  });
}
