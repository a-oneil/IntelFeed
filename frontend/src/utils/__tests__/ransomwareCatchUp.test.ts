import { describe, expect, it } from "vitest";
import {
  CATCH_UP_MAX_DAYS,
  catchUpSince,
  disclosureToastText,
  laterOf,
  planCatchUp,
  type CatchUpDisclosure,
} from "../ransomwareCatchUp";

const NOW = new Date("2026-12-23T12:00:00.000Z");

function disclosure(n: number, createdAt: string): CatchUpDisclosure {
  return { id: `d${n}`, victim_name: `Victim ${n}`, group_name: "Qilin", watch_reason: "watched group", created_at: createdAt };
}

describe("catchUpSince", () => {
  it("is null with no marker, so a first run replays nothing", () => {
    expect(catchUpSince(undefined, NOW)).toBeNull();
    expect(catchUpSince(null, NOW)).toBeNull();
    expect(catchUpSince("not a date", NOW)).toBeNull();
    expect(catchUpSince(1234, NOW)).toBeNull();
  });

  it("uses a recent marker as it is", () => {
    expect(catchUpSince("2026-12-22T08:30:00.000Z", NOW)).toBe("2026-12-22T08:30:00.000Z");
  });

  it("caps an old marker to the last few days", () => {
    const floor = new Date(NOW.getTime() - CATCH_UP_MAX_DAYS * 86_400_000).toISOString();
    expect(catchUpSince("2026-06-01T00:00:00.000Z", NOW)).toBe(floor);
  });
});

describe("laterOf", () => {
  it("picks the later time and ignores what it cannot read", () => {
    expect(laterOf("2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z")).toBe("2026-12-02T00:00:00Z");
    expect(laterOf("2026-12-03T00:00:00Z", "2026-12-02T00:00:00Z")).toBe("2026-12-03T00:00:00Z");
    expect(laterOf(null, "2026-12-02T00:00:00Z")).toBe("2026-12-02T00:00:00Z");
    expect(laterOf("2026-12-02T00:00:00Z", undefined)).toBe("2026-12-02T00:00:00Z");
    expect(laterOf(null, "nope")).toBeNull();
  });
});

describe("planCatchUp", () => {
  const marker = "2026-12-20T00:00:00.000Z";

  it("shows nothing and keeps the marker when nothing is new", () => {
    expect(planCatchUp([], 0, marker)).toEqual({ toasts: [], more: 0, seenAt: marker });
  });

  it("gives each disclosure its own toast up to the limit", () => {
    const items = [disclosure(2, "2026-12-22T10:00:00Z"), disclosure(1, "2026-12-21T10:00:00Z")];
    const plan = planCatchUp(items, 2, marker);
    expect(plan.toasts.map((d) => d.id)).toEqual(["d2", "d1"]);
    expect(plan.more).toBe(0);
    expect(plan.seenAt).toBe("2026-12-22T10:00:00Z");
  });

  it("folds the rest into one count, using the server's total when the list is a page of it", () => {
    const items = [5, 4, 3, 2, 1].map((n) => disclosure(n, `2026-12-2${n}T10:00:00Z`));
    const plan = planCatchUp(items, 40, marker);
    expect(plan.toasts.map((d) => d.id)).toEqual(["d5", "d4", "d3"]);
    expect(plan.more).toBe(37);
    expect(plan.seenAt).toBe("2026-12-25T10:00:00Z");
  });

  it("counts a repeated row once", () => {
    const row = disclosure(1, "2026-12-21T10:00:00Z");
    const plan = planCatchUp([row, row], 1, marker);
    expect(plan.toasts).toHaveLength(1);
    expect(plan.more).toBe(0);
  });

  it("never moves the marker backwards", () => {
    const plan = planCatchUp([disclosure(1, "2026-12-19T10:00:00Z")], 1, marker);
    expect(plan.seenAt).toBe(marker);
  });
});

describe("disclosureToastText", () => {
  it("reads the same for a live alert and a caught-up one", () => {
    expect(disclosureToastText({ victim_name: "Acme", group_name: "Qilin" })).toBe("Leak-site hit: Acme posted by Qilin");
    expect(disclosureToastText({ victim_name: null, group_name: null })).toBe("Leak-site hit: An organization posted");
  });
});
