import { afterEach, describe, expect, it } from "vitest";
import { EDITOR_THEME_KEY, saveEditorTheme } from "../editorTheme";

const root = document.documentElement;

function saved(): { scheme: string; tokens: Record<string, string> } {
  return JSON.parse(localStorage.getItem(EDITOR_THEME_KEY) ?? "null");
}

describe("saveEditorTheme", () => {
  afterEach(() => {
    root.removeAttribute("style");
    localStorage.clear();
  });

  it("saves the theme tokens the editor stylesheet reads", () => {
    root.style.setProperty("--bg-primary", "#ffffff");
    root.style.setProperty("--accent", "#0969da");
    saveEditorTheme();
    expect(saved().tokens).toMatchObject({ "bg-primary": "#ffffff", accent: "#0969da" });
  });

  it("leaves out a token the theme does not set", () => {
    root.style.setProperty("--accent", "#0969da");
    saveEditorTheme();
    expect(saved().tokens).not.toHaveProperty("bg-primary");
  });

  it("saves the scheme applyTheme() derived for a light theme", () => {
    root.style.setProperty("--color-scheme", "light");
    saveEditorTheme();
    expect(saved().scheme).toBe("light");
  });

  it("saves dark when the theme sets no scheme", () => {
    saveEditorTheme();
    expect(saved().scheme).toBe("dark");
  });
});
