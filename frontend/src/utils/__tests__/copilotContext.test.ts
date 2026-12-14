import { describe, expect, it } from "vitest";
import { removedItemKey, withoutContextItems } from "@/utils/copilotContext";

const ctx = {
  entity_type: "country",
  entity_id: "c1",
  entry_id: "e1",
  route: "/workbench/country/c1",
};

describe("withoutContextItems", () => {
  it("drops only the removed item", () => {
    const removed = new Set([removedItemKey(ctx, "entity")!]);
    expect(withoutContextItems(ctx, removed)).toEqual({ entry_id: "e1", route: ctx.route });
  });

  it("does not hide a different item of the same kind", () => {
    const removed = new Set([removedItemKey(ctx, "entry")!]);
    const next = { ...ctx, entry_id: "e2" };
    expect(withoutContextItems(next, removed)).toEqual(next);
  });

  it("returns the context unchanged when nothing was removed", () => {
    expect(withoutContextItems(ctx, new Set())).toBe(ctx);
  });
});
