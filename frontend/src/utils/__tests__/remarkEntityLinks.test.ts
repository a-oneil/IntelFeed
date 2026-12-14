import { describe, expect, it } from "vitest";
import type { Link, Root } from "mdast";

import { countEntityMentions, remarkEntityLinks, type RemarkEntityLink } from "../remarkEntityLinks";

const ENTITIES: RemarkEntityLink[] = [
  { type: "threat_actor", value: "APT29", href: "/workbench/threat_actor/a1" },
  { type: "threat_actor", value: "Cozy Bear", href: "/workbench/threat_actor/a1" },
  { type: "country", value: "Russia", href: "/workbench/country/k1" },
];

/** A paragraph per blank-line-separated block — all the plugin needs (it only rewrites text nodes). */
function tree(markdown: string): Root {
  return {
    type: "root",
    children: markdown.split(/\n\n/).map((p) => ({
      type: "paragraph",
      children: [{ type: "text", value: p }],
    })),
  } as Root;
}

function links(markdown: string, options?: Parameters<typeof remarkEntityLinks>[1]): string[] {
  const root = tree(markdown);
  remarkEntityLinks(ENTITIES, options)(root);
  const out: string[] = [];
  const walk = (n: { type: string; children?: unknown[] }) => {
    if (n.type === "link") out.push(((n as Link).children[0] as { value: string }).value);
    (n.children as { type: string }[] | undefined)?.forEach(walk);
  };
  walk(root);
  return out;
}

const TEXT = "APT29 (Cozy Bear) hit Russia.\n\nLater, APT29 and Russia again.";

describe("remarkEntityLinks", () => {
  it("links every mention by default", () => {
    expect(links(TEXT)).toEqual(["APT29", "Cozy Bear", "Russia", "APT29", "Russia"]);
  });

  it("links only the first mention of each entity, across aliases and paragraphs", () => {
    expect(links(TEXT, { firstMentionOnly: true })).toEqual(["APT29", "Russia"]);
  });

  it("never links skipped types", () => {
    expect(links(TEXT, { firstMentionOnly: true, skipTypes: ["country"] })).toEqual(["APT29"]);
  });
});

describe("countEntityMentions", () => {
  it("counts mentions per entity, aliases included, ignoring link text and code", () => {
    const md = `${TEXT}\n\n[APT29 report](https://example.com) and \`APT29\` in code.`;
    const counts = countEntityMentions(md, ENTITIES);
    expect(counts.get("/workbench/threat_actor/a1")).toBe(3);
    expect(counts.get("/workbench/country/k1")).toBe(2);
  });
});
