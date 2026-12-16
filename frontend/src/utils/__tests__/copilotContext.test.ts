import { describe, expect, it } from "vitest";
import { contextItems, itemsMissingFrom, mergePageContext, withoutContextItems } from "@/utils/copilotContext";

const ctx = {
  entity_type: "country",
  entity_id: "c1",
  entry_id: "e1",
  route: "/workbench/country/c1",
};

describe("withoutContextItems", () => {
  it("drops only the removed item", () => {
    expect(withoutContextItems(ctx, new Set(["entity|country:c1"]))).toEqual({ entry_id: "e1", route: ctx.route });
  });

  it("does not hide a different item of the same kind", () => {
    const next = { ...ctx, entry_id: "e2" };
    expect(withoutContextItems(next, new Set(["entry|e1"]))).toEqual(next);
  });

  it("returns the context unchanged when nothing was removed", () => {
    expect(withoutContextItems(ctx, new Set())).toBe(ctx);
  });

  it("removes one article of several, and one extra entity", () => {
    const many = { entry_ids: ["e1", "e2", "e3"], entity_type: "malware", entity_id: "m1", extra_entities: [{ entity_type: "cve", entity_id: "v1" }] };
    expect(withoutContextItems(many, new Set(["entry|e2", "entity|malware:m1"]))).toEqual({
      entry_ids: ["e1", "e3"],
      entity_type: "cve",
      entity_id: "v1",
    });
  });
});

describe("mergePageContext", () => {
  it("adds the page's article next to the pinned one instead of swapping it", () => {
    expect(mergePageContext({ entry_id: "e1", route: "/a" }, { entry_id: "e2", route: "/b" })).toEqual({ entry_ids: ["e1", "e2"], route: "/b" });
  });

  it("keeps several entities and campaigns", () => {
    const merged = mergePageContext(
      { entity_type: "threat_actor", entity_id: "a1", campaign_id: "k1" },
      { entity_type: "malware", entity_id: "m1", campaign_id: "k2" },
    );
    expect(merged).toEqual({
      entity_type: "threat_actor",
      entity_id: "a1",
      extra_entities: [{ entity_type: "malware", entity_id: "m1" }],
      campaign_id: "k1",
      extra_campaign_ids: ["k2"],
    });
  });

  it("does not repeat an item that is already there", () => {
    expect(mergePageContext({ entry_ids: ["e1", "e2"] }, { entry_id: "e2" })).toEqual({ entry_ids: ["e1", "e2"] });
  });

  it("replaces the search, which is one at a time, and keeps it when it is the same", () => {
    expect(mergePageContext({ search_query: "old", entry_id: "e1" }, { search_query: "new" })).toEqual({ entry_id: "e1", search_query: "new" });
    expect(mergePageContext({ search_query: "same" }, { search_query: "same" })).toEqual({ search_query: "same" });
  });
});

describe("itemsMissingFrom", () => {
  it("lists what the page (with its side panel) would add", () => {
    const page = { entity_type: "cve", entity_id: "v1", extra_entities: [{ entity_type: "malware", entity_id: "m1" }], entry_id: "e9" };
    expect(itemsMissingFrom({ entity_type: "cve", entity_id: "v1" }, page).map((i) => i.key)).toEqual(["entity|malware:m1", "entry|e9"]);
    expect(itemsMissingFrom(page, page)).toEqual([]);
  });

  it("orders items entities, campaigns, articles, search", () => {
    expect(contextItems({ search_query: "q", entry_id: "e", campaign_id: "k", entity_type: "tool", entity_id: "t" }).map((i) => i.kind)).toEqual([
      "entity",
      "campaign",
      "entry",
      "search",
    ]);
  });
});
