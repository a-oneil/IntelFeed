import { describe, expect, it } from "vitest";
import { compactCount, formatBytes } from "@/utils/format";

describe("formatBytes", () => {
  it("picks the unit by size", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(45_056)).toBe("44 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
    expect(formatBytes(12 * 1024 * 1024)).toBe("12 MB");
    expect(formatBytes(3 * 1024 * 1024 * 1024)).toBe("3.0 GB");
  });

  it("returns nothing for a missing size", () => {
    expect(formatBytes(null)).toBe("");
    expect(formatBytes(undefined)).toBe("");
  });
});

describe("compactCount", () => {
  it("keeps small counts exact and shortens large ones", () => {
    expect(compactCount(950)).toBe("950");
    expect(compactCount(48_200)).toBe("48.2K");
    expect(compactCount(70_413_600)).toBe("70.4M");
  });
});
