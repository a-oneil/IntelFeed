import { describe, expect, it } from "vitest";
import { activeMention, insertMention, mentionsInText } from "../copilotMentions";

describe("activeMention", () => {
  it("finds the @query at the cursor", () => {
    expect(activeMention("who is @APT", 11)).toEqual({ start: 7, query: "APT" });
    expect(activeMention("@", 1)).toEqual({ start: 0, query: "" });
    expect(activeMention("@Cozy Bear", 10)).toEqual({ start: 0, query: "Cozy Bear" });
  });

  it("ignores an @ inside a word and a finished mention", () => {
    expect(activeMention("mail bob@example.com", 20)).toBeNull();
    expect(activeMention("@APT29  and then", 16)).toBeNull();
    expect(activeMention("@ x", 3)).toBeNull();
  });
});

describe("insertMention", () => {
  it("replaces the query with the name and moves the cursor past it", () => {
    expect(insertMention("who is @apt and why", 7, 11, "APT29")).toEqual({ text: "who is @APT29 and why", caret: 14 });
  });
});

describe("mentionsInText", () => {
  it("keeps the picks still in the question, once each", () => {
    const picked = [
      { type: "threat_actor", id: "1", name: "APT29" },
      { type: "malware", id: "2", name: "WellMess" },
      { type: "threat_actor", id: "1", name: "APT29" },
    ];
    expect(mentionsInText(picked, "does @APT29 still use it?")).toEqual([picked[0]]);
  });
});


describe("a picked mention is finished", () => {
  it("doesn't search the words typed after a picked name", () => {
    const text = "@Scattered Spider What is scattered spid";
    expect(activeMention(text, text.length, ["Scattered Spider"])).toBeNull();
  });

  it("still searches a name that wasn't picked", () => {
    expect(activeMention("@Scattered Sp", 13, ["APT29"])).toEqual({ start: 0, query: "Scattered Sp" });
  });

  it("opens a new @ after a picked one", () => {
    const text = "@Scattered Spider and @APT";
    expect(activeMention(text, text.length, ["Scattered Spider"])).toEqual({ start: 22, query: "APT" });
  });
});
