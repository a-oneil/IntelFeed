import { describe, expect, it } from "vitest";
import type { ThreadBeat, ThreadEntity, ThreadMember } from "@/api/types";
import {
  byStrength,
  coverageWeeks,
  echoesByOriginal,
  joinedSince,
  membersByWeek,
  orderedChips,
  weekStart,
} from "../storyReader";

function member(id: string, over: Partial<ThreadMember> = {}): ThreadMember {
  return {
    entry_id: id,
    title: id,
    url: null,
    published_at: "2026-12-09T12:00:00Z",
    priority_score: 5,
    feed_title: "Feed",
    source: "outlet.example",
    role: "beat",
    similarity: 0.9,
    duplicate_of_entry_id: null,
    is_read: true,
    ...over,
  };
}

const beat = (occurred_at: string): ThreadBeat =>
  ({ id: occurred_at, position: 0, occurred_at, kind: "update", headline: "h", body: null, lead_entry_id: null, entry_ids: [], collapsed_count: 0, is_ai: true }) as ThreadBeat;

describe("weekStart", () => {
  it("is the Monday of the week, in UTC", () => {
    // 2026-12-09 is a Wednesday; 2026-12-13 a Sunday of the same week.
    expect(weekStart("2026-12-09T12:00:00Z")).toBe(Date.UTC(2026, 11, 7));
    expect(weekStart("2026-12-13T23:59:00Z")).toBe(Date.UTC(2026, 11, 7));
    expect(weekStart(null)).toBeNull();
  });
});

describe("coverageWeeks", () => {
  it("counts articles per week, keeps empty weeks and marks the ones the timeline covers", () => {
    const weeks = coverageWeeks(
      [member("a", { published_at: "2026-11-24T00:00:00Z" }), member("b"), member("c")],
      [beat("2026-11-25T00:00:00Z")],
    );
    expect(weeks.map((w) => w.count)).toEqual([1, 0, 2]);
    expect(weeks.map((w) => w.hasEntry)).toEqual([true, false, false]);
  });
});

describe("membersByWeek", () => {
  it("lists the newest week first, newest article first, undated last", () => {
    const weeks = membersByWeek([
      member("old", { published_at: "2026-11-24T00:00:00Z" }),
      member("undated", { published_at: null }),
      member("early", { published_at: "2026-12-08T00:00:00Z", is_read: false }),
      member("late", { published_at: "2026-12-10T00:00:00Z" }),
    ]);
    expect(weeks.map((w) => w.members.map((m) => m.entry_id))).toEqual([["late", "early"], ["old"], ["undated"]]);
    expect(weeks[0].unread).toBe(1);
  });
});

describe("byStrength", () => {
  it("puts the strongest first and unscored last", () => {
    const sorted = byStrength([member("none", { priority_score: null }), member("six", { priority_score: 6 }), member("ten", { priority_score: 10 })]);
    expect(sorted.map((m) => m.entry_id)).toEqual(["ten", "six", "none"]);
  });
});

describe("echoesByOriginal", () => {
  it("keys re-reports by the article they repeat", () => {
    const map = echoesByOriginal([member("a"), member("e1", { role: "echo", duplicate_of_entry_id: "a" }), member("e2", { role: "echo", duplicate_of_entry_id: "a" })]);
    expect(map.get("a")?.map((m) => m.entry_id)).toEqual(["e1", "e2"]);
  });
});

describe("orderedChips", () => {
  it("leads with actors, malware, CVEs and tools, keeping the server's order within a type", () => {
    const e = (entity_type: string, label: string): ThreadEntity => ({ entity_type, entity_id: label, label, count: 1 });
    const chips = orderedChips([e("product", "Linux"), e("tool", "ARTEX"), e("threat_actor", "Storm-0940"), e("tool", "Cairn")]);
    expect(chips.map((c) => c.label)).toEqual(["Storm-0940", "ARTEX", "Cairn", "Linux"]);
  });
});

describe("joinedSince", () => {
  it("counts articles that joined after the timeline was written, not re-reports", () => {
    const members = [
      member("before", { added_at: "2026-12-01T00:00:00Z" }),
      member("after", { added_at: "2026-12-12T00:00:00Z" }),
      member("echo", { added_at: "2026-12-12T00:00:00Z", role: "echo" }),
    ];
    expect(joinedSince(members, "2026-12-10T00:00:00Z").map((m) => m.entry_id)).toEqual(["after"]);
    expect(joinedSince(members, null)).toEqual([]);
  });
});
