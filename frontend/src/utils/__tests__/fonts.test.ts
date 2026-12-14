import { describe, expect, it } from "vitest";
import { FONT_DEFAULTS, ROLE_FONTS, FONTS, SAME_AS_INTERFACE, applyFonts, fontStack } from "@/utils/fonts";

describe("fonts", () => {
  it("every role's menu names real fonts, and its default is on the menu", () => {
    for (const [role, ids] of Object.entries(ROLE_FONTS)) {
      for (const id of ids) expect(id === SAME_AS_INTERFACE || id in FONTS).toBe(true);
      expect(ids).toContain(FONT_DEFAULTS[role as keyof typeof FONT_DEFAULTS]);
    }
  });

  it("data fonts are all monospace and the interface offers none", () => {
    for (const id of ROLE_FONTS.mono) expect(FONTS[id].stack).toMatch(/monospace$/);
    for (const id of ROLE_FONTS.interface) expect(FONTS[id].stack).toMatch(/sans-serif$/);
  });

  it("'same as interface' follows the interface variable", () => {
    expect(fontStack(SAME_AS_INTERFACE)).toBe("var(--font-ui)");
  });

  it("applyFonts sets the four role variables", () => {
    const el = document.createElement("div");
    applyFonts({ interface: "inter", heading: SAME_AS_INTERFACE, reader: "literata", mono: "fira-code" }, el);
    expect(el.style.getPropertyValue("--font-ui")).toContain("Inter Variable");
    expect(el.style.getPropertyValue("--font-heading")).toBe("var(--font-ui)");
    expect(el.style.getPropertyValue("--font-reader")).toContain("Literata Variable");
    expect(el.style.getPropertyValue("--font-mono")).toContain("Fira Code Variable");
  });
});
