import { describe, expect, it } from "vitest";
import {
  duration,
  groupRuns,
  isSignInError,
  liveActivity,
  plainError,
  splitReply,
  stepActivity,
  stepDetail,
  stepName,
  tracesFromEvents,
  workItems,
  workSummary,
  type ToolTrace,
} from "../copilotWork";

const trace = (over: Partial<ToolTrace> & { name: string }): ToolTrace => ({
  id: over.name,
  args: {},
  status: "success",
  ...over,
});

describe("step labels", () => {
  it("names the tool call_tool ran, not call_tool", () => {
    const t = trace({ name: "call_tool", args: { tool: "get_entity", args: { name: "APT29" } } });
    expect(stepName(t)).toBe("Get entity");
    expect(stepDetail(t)).toBe("APT29");
    expect(stepActivity(t)).toBe("Reading entity");
  });

  it("says what a running call is doing", () => {
    expect(stepActivity(trace({ name: "search_entries" }))).toBe("Searching entries");
    expect(stepActivity(trace({ name: "create_campaign" }))).toBe("Proposing a change: Create campaign");
    expect(stepActivity(trace({ name: "frobnicate_widgets" }))).toBe("Running Frobnicate widgets");
    expect(stepActivity(trace({ name: "find_tools" }))).toBe("Looking for the right tool");
  });

  it("shortens long details", () => {
    expect(stepDetail(trace({ name: "search_entries", args: { query: "x".repeat(100) } }))).toHaveLength(60);
  });
});

describe("splitting a reply into work and answer", () => {
  const content = "Let me look. Found two. The answer is APT29.";
  const traces = [
    trace({ id: "a", name: "search_entries", at: "Let me look. ".length }),
    trace({ id: "b", name: "get_entity", at: "Let me look. Found two. ".length }),
  ];

  it("folds the text written between steps and keeps the rest as the answer", () => {
    const { items, answer } = splitReply(content, traces);
    expect(answer).toBe("The answer is APT29.");
    expect(items.map((i) => (i.kind === "text" ? i.text : i.kind === "step" ? i.trace.id : "run"))).toEqual([
      "Let me look.",
      "a",
      "Found two.",
      "b",
    ]);
  });

  it("shows the last text of a finished reply that ended on a step", () => {
    const ending = [trace({ id: "w", name: "create_campaign", at: "I'll propose it.".length })];
    const done = splitReply("I'll propose it.", ending);
    expect(done.answer).toBe("I'll propose it.");
    expect(done.items.map((i) => i.kind)).toEqual(["step"]);
    // While it runs, nothing after the newest call is an answer yet.
    expect(splitReply("I'll propose it.", ending, true).answer).toBe("");
  });

  it("treats a saved reply with no offsets as all answer, steps folded", () => {
    const old = [trace({ id: "x", name: "search_entries" })];
    const { items, answer } = splitReply("Old answer.", old);
    expect(answer).toBe("Old answer.");
    expect(items).toEqual([{ kind: "step", trace: old[0] }]);
  });
});

describe("grouping runs", () => {
  it("folds consecutive finished searches and lookups into one row", () => {
    const items = workItems("", [
      trace({ id: "1", name: "search_entries", args: { query: "Qilin" }, at: 0 }),
      trace({ id: "2", name: "get_entity", args: { name: "Qilin" }, at: 0 }),
      trace({ id: "3", name: "get_entity", args: { name: "Agenda" }, at: 0 }),
      trace({ id: "4", name: "create_campaign", at: 0 }),
      trace({ id: "5", name: "find_tools", at: 0 }),
      trace({ id: "6", name: "search_entries", status: "error", at: 0 }),
    ]);
    const rows = groupRuns(items);
    expect(rows.map((r) => r.kind)).toEqual(["run", "step", "step"]);
    const run = rows[0] as Extract<(typeof rows)[number], { kind: "run" }>;
    expect(run.label).toBe("Searched 1 time, looked up 2 records");
    expect(run.names).toEqual(["Qilin", "Agenda"]);
  });
});

describe("the folded line", () => {
  it("counts steps, failures and proposed changes, not upkeep", () => {
    const s = workSummary(
      [trace({ name: "find_tools" }), trace({ name: "search_entries" }), trace({ name: "get_entity", status: "error" })],
      { ms: 184_000, proposed: 1 },
    );
    expect(s.label).toBe("Worked 3m 04s");
    expect(s.bits).toEqual([{ text: "2 steps" }, { text: "1 failed", bad: true }, { text: "1 change proposed" }]);
    expect(workSummary([], { ms: 9_000, stopped: true }).label).toBe("Stopped after 9s");
  });

  it("formats durations", () => {
    expect(duration(9_400)).toBe("9s");
    expect(duration(3_723_000)).toBe("1h 02m");
  });
});

describe("the live line", () => {
  it("follows the newest event", () => {
    expect(liveActivity("", [])).toEqual({ what: "Starting", detail: "" });
    const pending = trace({ name: "search_entries", status: "pending", args: { query: "APT29" }, at: 0 });
    expect(liveActivity("", [pending])).toEqual({ what: "Searching entries", detail: "APT29" });
    const done = { ...pending, status: "success" as const };
    expect(liveActivity("", [done]).what).toBe("Thinking");
    expect(liveActivity("Here is", [done]).what).toBe("Writing the answer");
  });
});

describe("restoring a saved reply", () => {
  it("pairs calls with results and keeps offsets", () => {
    const traces = tracesFromEvents([
      { type: "tool_call", id: "a", name: "search_entries", args: { query: "q" }, at: 4 },
      { type: "tool_result", id: "a", status: "success", summary: "3 hits" },
      { type: "tool_call", id: "b", name: "get_entity", args: {} },
    ]);
    expect(traces).toEqual([
      { id: "a", name: "search_entries", args: { query: "q" }, status: "success", summary: "3 hits", at: 4 },
      // No result saved: the reply ended during it.
      { id: "b", name: "get_entity", args: {}, status: "error", at: undefined },
    ]);
  });
});

describe("errors", () => {
  it("unwraps provider JSON into a sentence", () => {
    expect(plainError('{"_error": "agy is not signed in."}')).toBe("agy is not signed in.");
    expect(plainError("plain text")).toBe("plain text");
    expect(isSignInError("agy is not signed in. Sign in from Settings")).toBe(true);
    expect(isSignInError("rate limited")).toBe(false);
  });
});
