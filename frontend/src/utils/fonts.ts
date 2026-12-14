/**
 * The app's four font roles and the fonts each one can use.
 *
 * Every `font-family` in the app reads one of four CSS variables, chosen by what the text is:
 *
 * - `--font-ui`: the interface. Lists, menus, buttons, forms, settings, prose, page titles, and every small uppercase label (sidebar groups, table headers, section labels, tags).
 * - `--font-heading`: card and panel titles (JetBrains Mono by default, the app's house style). Page and settings titles, and small uppercase labels, use `--font-ui`.
 * - `--font-reader`: the article body in the reader and on shared article pages.
 * - `--font-mono`: data and code. IDs, hashes, URLs, counts, dates, queries, rules, keyboard keys.
 *
 * Each analyst picks a font per role in Settings → Reading (saved on the account, see hooks/useReadingPrefs). `index.css` sets the defaults, so the page renders correctly before any of this runs.
 *
 * The font files ship with the frontend (`@fontsource*` packages, registered in `main.tsx`), so nothing loads from a third-party server. Registering a font costs only its `@font-face` rules: the browser downloads a font file the first time text on screen uses it.
 */

export type FontRole = "interface" | "heading" | "reader" | "mono";

/** Follow the interface font. Only the heading and reader roles offer it. */
export const SAME_AS_INTERFACE = "interface";

export const SYSTEM_SANS =
  '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif';
export const SYSTEM_SERIF = 'Georgia, "Times New Roman", serif';
export const SYSTEM_MONO =
  'ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace';

export interface FontOption {
  id: string;
  label: string;
  /** The full `font-family` value, with system fallbacks. */
  stack: string;
}

export const FONTS: Record<string, FontOption> = {
  system: { id: "system", label: "System", stack: SYSTEM_SANS },
  inter: {
    id: "inter",
    label: "Inter",
    stack: `"Inter Variable", ${SYSTEM_SANS}`,
  },
  "ibm-plex-sans": {
    id: "ibm-plex-sans",
    label: "IBM Plex Sans",
    stack: `"IBM Plex Sans Variable", ${SYSTEM_SANS}`,
  },
  atkinson: {
    id: "atkinson",
    label: "Atkinson Hyperlegible",
    stack: `"Atkinson Hyperlegible Next Variable", ${SYSTEM_SANS}`,
  },
  "source-serif": {
    id: "source-serif",
    label: "Source Serif",
    stack: `"Source Serif 4 Variable", ${SYSTEM_SERIF}`,
  },
  literata: {
    id: "literata",
    label: "Literata",
    stack: `"Literata Variable", ${SYSTEM_SERIF}`,
  },
  "jetbrains-mono": {
    id: "jetbrains-mono",
    label: "JetBrains Mono",
    stack: `"JetBrains Mono Variable", ${SYSTEM_MONO}`,
  },
  "ibm-plex-mono": {
    id: "ibm-plex-mono",
    label: "IBM Plex Mono",
    stack: `"IBM Plex Mono", ${SYSTEM_MONO}`,
  },
  "fira-code": {
    id: "fira-code",
    label: "Fira Code",
    stack: `"Fira Code Variable", ${SYSTEM_MONO}`,
  },
  "system-mono": { id: "system-mono", label: "System monospace", stack: SYSTEM_MONO },
};

const SANS = ["system", "inter", "ibm-plex-sans", "atkinson"];
const SERIF = ["source-serif", "literata"];
const MONO = ["jetbrains-mono", "ibm-plex-mono", "fira-code", "system-mono"];

/** The fonts each role offers, in menu order. */
export const ROLE_FONTS: Record<FontRole, string[]> = {
  interface: SANS,
  heading: ["jetbrains-mono", SAME_AS_INTERFACE, ...SANS.slice(1), ...SERIF],
  reader: [SAME_AS_INTERFACE, ...SANS.slice(1), ...SERIF],
  mono: MONO,
};

export const FONT_DEFAULTS: Record<FontRole, string> = {
  interface: "system",
  heading: "jetbrains-mono",
  reader: SAME_AS_INTERFACE,
  mono: "jetbrains-mono",
};

const ROLE_VAR: Record<FontRole, string> = {
  interface: "--font-ui",
  heading: "--font-heading",
  reader: "--font-reader",
  mono: "--font-mono",
};

export function isRoleFont(role: FontRole, id: unknown): id is string {
  return typeof id === "string" && ROLE_FONTS[role].includes(id);
}

/** Menu label for a role's choice. */
export function fontLabel(id: string): string {
  return id === SAME_AS_INTERFACE ? "Same as interface" : (FONTS[id]?.label ?? id);
}

/** The `font-family` value for a role's choice; "same as interface" points at the interface variable. */
export function fontStack(id: string): string {
  if (id === SAME_AS_INTERFACE) return "var(--font-ui)";
  return FONTS[id]?.stack ?? SYSTEM_SANS;
}

/** Point the four role variables at the chosen fonts. */
export function applyFonts(choice: Record<FontRole, string>, root: HTMLElement = document.documentElement): void {
  for (const role of Object.keys(ROLE_VAR) as FontRole[]) {
    root.style.setProperty(ROLE_VAR[role], fontStack(choice[role]));
  }
}
