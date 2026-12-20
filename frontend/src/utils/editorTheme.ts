/**
 * The app theme, saved where the flow editor can read it. The editor is a
 * separate page on the same origin (embedded on the Automation page, or
 * in its own tab), and its theme script
 * (node-red/packages/node-red-intelfeed/theme/intelfeed-theme.js) reads
 * this value on load and again each time it changes.
 */

/** Keep in step with STORAGE_KEY in intelfeed-theme.js. */
export const EDITOR_THEME_KEY = "intelfeed-editor-theme";

/** The theme tokens the editor stylesheet uses, as --if-<name>. */
const EDITOR_TOKENS = [
  "bg-primary",
  "bg-secondary",
  "bg-tertiary",
  "bg-hover",
  "border",
  "text-primary",
  "text-secondary",
  "text-muted",
  "accent",
  "accent-hover",
  "accent-text",
  "danger",
  "success",
  "warning",
  "font-ui",
  "font-mono",
] as const;

/** Save the active theme's tokens and whether it is light or dark. */
export function saveEditorTheme(): void {
  const styles = getComputedStyle(document.documentElement);
  const tokens: Record<string, string> = {};
  for (const name of EDITOR_TOKENS) {
    const value = styles.getPropertyValue(`--${name}`).trim();
    if (value) tokens[name] = value;
  }
  // applyTheme() derives --color-scheme from the theme's background.
  const scheme = styles.getPropertyValue("--color-scheme").trim() === "light" ? "light" : "dark";
  try {
    localStorage.setItem(EDITOR_THEME_KEY, JSON.stringify({ scheme, tokens }));
  } catch {
    // Storage is full or blocked: the editor keeps the theme it has.
  }
}
