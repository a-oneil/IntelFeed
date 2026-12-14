import { describe, expect, it } from "vitest";
import { useUIStore } from "@/stores/uiStore";

const migrate = useUIStore.persist.getOptions().migrate!;

describe("uiStore v7 migration", () => {
  it("parks a browser's reader size, spacing and width for the one-time account upload", () => {
    const out = migrate({ readerFontSize: 18, readerLineHeight: 1.8, readerMaxWidth: 720, viewMode: "magazine" }, 6) as Record<string, unknown>;
    expect(out.legacyReaderTypography).toEqual({ fontSize: 18, lineHeight: 1.8, maxWidth: 720 });
    expect(out).not.toHaveProperty("readerFontSize");
    expect(out.viewMode).toBe("magazine");
  });

  it("parks nothing when the browser never saved them", () => {
    const out = migrate({ viewMode: "magazine" }, 6) as Record<string, unknown>;
    expect(out.legacyReaderTypography).toBeNull();
  });
});
