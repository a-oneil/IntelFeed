/**
 * What a copilot reply did, worked out from its tool traces and text, for the
 * dock to draw: the line that says what it is doing while it runs, and the
 * folded "Worked 14s · 6 steps" summary once it ends.
 *
 * Each tool call carries `at`, how many characters of reply text had streamed
 * when it was made (the backend's `tool_call` frame). Text before the last
 * call is the model talking to itself between steps and folds with them; the
 * text after it is the answer. A reply saved before `at` existed folds only
 * its steps.
 */

export interface ToolTrace {
  id: string;
  name: string;
  args: Record<string, unknown>;
  status: "pending" | "success" | "error";
  summary?: string;
  /** Characters of reply text streamed before this call. */
  at?: number;
}

/** One row of folded work, in the order it happened. */
export type WorkItem =
  | { kind: "text"; text: string }
  | { kind: "step"; trace: ToolTrace }
  | { kind: "run"; traces: ToolTrace[]; label: string; names: string[] };

// The meta tools the copilot uses to reach the rest of the registry.
const FIND_TOOLS = "find_tools";
const CALL_TOOL = "call_tool";

/** The tool a trace really ran: `call_tool` names it in its arguments. */
export function effectiveTool(trace: Pick<ToolTrace, "name" | "args">): { name: string; args: Record<string, unknown> } {
  if (trace.name === CALL_TOOL && typeof trace.args?.tool === "string") {
    const inner = trace.args.args;
    return { name: trace.args.tool, args: inner && typeof inner === "object" ? (inner as Record<string, unknown>) : {} };
  }
  return { name: trace.name, args: trace.args ?? {} };
}

/** Looking up which tools exist is not work the analyst asked for, so it isn't counted as a step. */
export const isUpkeep = (trace: ToolTrace) => trace.name === FIND_TOOLS;

/** "search_entries" → "Search entries". */
export function humanizeTool(name: string): string {
  const words = name.replace(/[_-]+/g, " ").trim();
  return words ? words[0].toUpperCase() + words.slice(1) : "Tool";
}

type StepKind = "search" | "lookup" | "write" | "other";

const SEARCH_VERBS = new Set(["search", "find", "query", "hunt"]);
const LOOKUP_VERBS = new Set(["get", "list", "pivot", "lookup", "read", "show", "count", "describe", "explain", "check", "compare", "summarize", "resolve"]);
const WRITE_VERBS = new Set([
  "create", "update", "delete", "add", "remove", "merge", "set", "link", "unlink", "tag", "untag", "archive",
  "mark", "assign", "rename", "promote", "dismiss", "apply", "convert", "subscribe", "unsubscribe", "import",
  "save", "edit", "move", "pin", "unpin", "approve", "reject", "trigger", "enable", "disable", "purge", "reclassify",
]);

const verbOf = (name: string) => name.split(/[_-]/)[0]?.toLowerCase() ?? "";

export function stepKind(trace: ToolTrace): StepKind {
  const verb = verbOf(effectiveTool(trace).name);
  if (SEARCH_VERBS.has(verb)) return "search";
  if (LOOKUP_VERBS.has(verb)) return "lookup";
  if (WRITE_VERBS.has(verb)) return "write";
  return "other";
}

/** The argument that says what a call was about (a query, a name, an id), shortened, or "". */
export function stepDetail(trace: Pick<ToolTrace, "name" | "args">): string {
  const { args } = effectiveTool(trace);
  const primary =
    args.query ?? args.q ?? args.name ?? args.cve_id ?? args.technique_id ?? args.title ?? args.slug ?? args.entity_name ?? args.value ?? args.id ?? args.entry_id ?? args.entity_id;
  if (typeof primary === "string" && primary.trim()) {
    const text = primary.trim().replace(/\s+/g, " ");
    return text.length > 60 ? `${text.slice(0, 59)}…` : text;
  }
  return "";
}

/** The row label: the tool's name in words. */
export const stepName = (trace: ToolTrace) => humanizeTool(effectiveTool(trace).name);

// The -ing form of a tool's leading verb, for the live line ("Searching entries").
const GERUNDS: Record<string, string> = {
  search: "Searching", find: "Finding", query: "Querying", hunt: "Hunting", get: "Reading", list: "Listing",
  pivot: "Pivoting", lookup: "Looking up", read: "Reading", show: "Reading", count: "Counting",
  describe: "Describing", explain: "Explaining", check: "Checking", compare: "Comparing", summarize: "Summarizing",
  resolve: "Resolving", generate: "Generating", draft: "Drafting", extract: "Extracting", validate: "Validating",
  export: "Exporting", translate: "Translating", analyze: "Analyzing", score: "Scoring", suggest: "Suggesting",
};

/** What a running call is doing, in words: "Searching entries", "Proposing a change: Create campaign". */
export function stepActivity(trace: ToolTrace): string {
  if (isUpkeep(trace)) return "Looking for the right tool";
  const name = effectiveTool(trace).name;
  if (stepKind(trace) === "write") return `Proposing a change: ${humanizeTool(name)}`;
  const [verb, ...rest] = name.split(/[_-]+/);
  const gerund = GERUNDS[verb?.toLowerCase() ?? ""];
  return gerund ? [gerund, ...rest].join(" ") : `Running ${humanizeTool(name)}`;
}

/** 9s, 3m 04s, 1h 02m. */
export function duration(ms: number): string {
  const seconds = Math.max(0, Math.round((Number(ms) || 0) / 1000));
  const pad = (n: number) => String(n).padStart(2, "0");
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${pad(seconds % 60)}s`;
  return `${Math.floor(seconds / 3600)}h ${pad(Math.floor((seconds % 3600) / 60))}m`;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

/** Where the work ends and the answer starts in the reply text. 0 when nothing ran, or when no call recorded its offset. */
export function workEnd(content: string, traces: ToolTrace[]): number {
  const offsets = traces.map((t) => t.at).filter((at): at is number => typeof at === "number");
  return offsets.length ? Math.min(Math.max(...offsets), content.length) : 0;
}

/** The reply's work in the order it happened: text written between steps, and the steps. */
export function workItems(content: string, traces: ToolTrace[]): WorkItem[] {
  const items: WorkItem[] = [];
  const end = workEnd(content, traces);
  let from = 0;
  for (const trace of traces) {
    const at = typeof trace.at === "number" ? Math.min(Math.max(trace.at, from), end) : from;
    const text = content.slice(from, at).trim();
    if (text) items.push({ kind: "text", text });
    items.push({ kind: "step", trace });
    from = at;
  }
  const tail = content.slice(from, end).trim();
  if (tail) items.push({ kind: "text", text: tail });
  return items;
}

/**
 * A reply split into its work (folded) and its answer (always shown): the
 * answer is the text after the last tool call. A finished reply that ended
 * on a step ("I'll propose the campaign." then the write) shows its last
 * text as the answer rather than nothing. While the reply runs, the answer
 * is only what follows the newest call.
 */
export function splitReply(content: string, traces: ToolTrace[], live = false): { items: WorkItem[]; answer: string } {
  const items = workItems(content, traces);
  const answer = content.slice(workEnd(content, traces)).trim();
  if (answer || live) return { items, answer };
  let lastText = -1;
  items.forEach((item, i) => {
    if (item.kind === "text") lastText = i;
  });
  if (lastText < 0) return { items, answer: "" };
  const last = items[lastText] as { kind: "text"; text: string };
  return { items: items.filter((_, i) => i !== lastText), answer: last.text };
}

/** Folds runs of two or more finished searches and lookups in a row into one row each. Anything else between them ends a run. */
export function groupRuns(items: WorkItem[]): WorkItem[] {
  const out: WorkItem[] = [];
  let run: ToolTrace[] = [];
  const close = () => {
    if (run.length > 1) {
      const searches = run.filter((t) => stepKind(t) === "search").length;
      const lookups = run.length - searches;
      const label = [
        searches ? `Searched ${plural(searches, "time")}` : "",
        lookups ? `${searches ? "looked" : "Looked"} up ${plural(lookups, "record")}` : "",
      ]
        .filter(Boolean)
        .join(", ");
      const names = [...new Set(run.map(stepDetail).filter(Boolean))];
      out.push({ kind: "run", traces: run, label, names });
    } else if (run.length === 1) {
      out.push({ kind: "step", trace: run[0] });
    }
    run = [];
  };
  for (const item of items) {
    const kind = item.kind === "step" ? stepKind(item.trace) : null;
    if (item.kind === "step" && item.trace.status === "success" && !isUpkeep(item.trace) && (kind === "search" || kind === "lookup")) {
      run.push(item.trace);
      continue;
    }
    close();
    // Upkeep calls stay out of the folded list: they are not steps.
    if (item.kind === "step" && isUpkeep(item.trace)) continue;
    out.push(item);
  }
  close();
  return out;
}

export interface WorkSummary {
  label: string;
  bits: { text: string; bad?: boolean }[];
}

/** The folded line: "Worked 14s · 6 steps · 1 failed · 1 change proposed". */
export function workSummary(
  traces: ToolTrace[],
  { ms, stopped = false, proposed = 0 }: { ms?: number; stopped?: boolean; proposed?: number } = {},
): WorkSummary {
  const steps = traces.filter((t) => !isUpkeep(t));
  const timed = typeof ms === "number" && Number.isFinite(ms) && ms >= 0;
  const label = stopped ? (timed ? `Stopped after ${duration(ms)}` : "Stopped") : timed ? `Worked ${duration(ms)}` : "Worked";
  const bits: WorkSummary["bits"] = [{ text: plural(steps.length, "step") }];
  const failed = steps.filter((t) => t.status === "error").length;
  if (failed) bits.push({ text: `${failed.toLocaleString("en-US")} failed`, bad: true });
  if (proposed) bits.push({ text: `${plural(proposed, "change")} proposed` });
  return { label, bits };
}

/** What a running reply is doing right now, from its newest event. */
export function liveActivity(content: string, traces: ToolTrace[]): { what: string; detail: string } {
  const last = traces[traces.length - 1];
  if (last?.status === "pending") return { what: stepActivity(last), detail: isUpkeep(last) ? "" : stepDetail(last) };
  if (content.length > workEnd(content, traces) && content.slice(workEnd(content, traces)).trim()) {
    return { what: "Writing the answer", detail: "" };
  }
  if (last) return { what: "Thinking", detail: "" };
  return { what: "Starting", detail: "" };
}

/** Rebuilds a saved reply's traces from its `meta.tool_events` (tool_call and tool_result frames, as streamed). */
export function tracesFromEvents(events: unknown): ToolTrace[] {
  if (!Array.isArray(events)) return [];
  const traces: ToolTrace[] = [];
  const byId = new Map<string, ToolTrace>();
  for (const raw of events) {
    if (!raw || typeof raw !== "object") continue;
    const ev = raw as Record<string, unknown>;
    const id = String(ev.id ?? "");
    if (ev.type === "tool_call") {
      const trace: ToolTrace = {
        id,
        name: String(ev.name ?? "tool"),
        args: ev.args && typeof ev.args === "object" ? (ev.args as Record<string, unknown>) : {},
        // A saved call with no result never finished: the reply stopped or failed during it.
        status: "error",
        at: typeof ev.at === "number" ? ev.at : undefined,
      };
      traces.push(trace);
      byId.set(id, trace);
    } else if (ev.type === "tool_result") {
      const trace = byId.get(id);
      if (trace) {
        trace.status = ev.status === "error" ? "error" : "success";
        trace.summary = typeof ev.summary === "string" ? ev.summary : undefined;
      }
    }
  }
  return traces;
}

/** A provider error as a sentence: unwraps `{"_error": "..."}`-style JSON, which some paths pass through verbatim. */
export function plainError(message: string): string {
  const text = String(message ?? "").trim();
  if (text.startsWith("{")) {
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const inner = parsed._error ?? parsed.error ?? parsed.message ?? parsed.detail;
      if (typeof inner === "string" && inner.trim()) return inner.trim();
    } catch {
      // not JSON: keep the text as it is
    }
  }
  return text || "The copilot stopped with an error.";
}

/** Whether an error says the provider's sign-in has lapsed, so the dock can offer Sign in. */
export const isSignInError = (message: string) =>
  /not signed in|sign[- ]?in|signed out|authenticat|oauth|log ?in|credentials/i.test(message);
