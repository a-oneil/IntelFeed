import { describe, expect, it } from "vitest";
import { replyChoices } from "../copilotChoices";

describe("replyChoices", () => {
  it("reads a question followed by options", () => {
    const text = "I found two actors named Lazarus.\n\nWhich one do you mean?\n\n1. **Lazarus Group** — North Korean, financially motivated\n2. Lazarus (ransomware): a 2023 strain";
    expect(replyChoices(text)).toEqual(["Lazarus Group", "Lazarus (ransomware)"]);
  });

  it("reads options followed by the question", () => {
    expect(replyChoices("- Write a Sigma rule\n- Write a KQL query\n\nWhich would you like?")).toEqual([
      "Write a Sigma rule",
      "Write a KQL query",
    ]);
  });

  it("reads 'Should I:' with lettered options ending in a question", () => {
    expect(replyChoices("Should I:\nA) Create the campaign\nB) Add it to Lantern?")).toEqual([
      "Create the campaign",
      "Add it to Lantern",
    ]);
  });

  it("ignores a list that isn't a choice, code, quotes and long or single options", () => {
    expect(replyChoices("Key findings:\n- APT29 is active\n- New loader seen")).toEqual([]);
    expect(replyChoices("Which?\n```\n- a\n- b\n```")).toEqual([]);
    expect(replyChoices("> Which one?\n> - a\n> - b")).toEqual([]);
    expect(replyChoices("Which one?\n- only this")).toEqual([]);
    expect(replyChoices(`Which one?\n- ${"x".repeat(130)}\n- short`)).toEqual([]);
    expect(replyChoices("Which one?\n- same\n- same")).toEqual([]);
  });

  it("only looks at the end of the reply", () => {
    expect(replyChoices("Which one?\n- a\n- b\n\nI'll go with a, since it is newer.")).toEqual([]);
  });
});
