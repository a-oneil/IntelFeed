/**
 * The choices a copilot reply ends on, so the dock can offer them as buttons
 * instead of leaving the analyst to type one back. Ported from ai-room
 * (public/reply-choices.mjs). Only a clear shape counts: a question with a
 * short list of options right after it, or right before it, at the very end
 * of the reply. The text decides, so it works the same for every provider.
 */

const ITEM = /^\s*(?:[-*+•]|\d+[.)]|[A-Za-z][.)])\s+(.*)$/;
const MAX_CHOICES = 6;
const MAX_CHOICE_CHARS = 120;

const plain = (line: string) => line.replace(/[*_`]/g, "").trim();
const asks = (line: string) => /\?["”')\]]*:?$/.test(plain(line)) && !/^#/.test(line.trim());

/** The options a reply ends on, each as the text to send back, or [] when it doesn't end on a choice. */
export function replyChoices(text: string): string[] {
  // Code and quoted text can hold a list or a ? that offers nothing.
  const lines = String(text || "")
    .slice(-4000)
    .replace(/```[\s\S]*?(?:```|$)/g, "")
    .split("\n")
    .filter((line) => !/^\s*>/.test(line))
    .map((line) => line.trimEnd());
  while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
  if (!lines.length) return [];

  // The run of list items ending at `end`, skipping blank lines between them.
  const itemsBefore = (end: number) => {
    const items: string[] = [];
    let at = end;
    for (; at >= 0; at -= 1) {
      if (!lines[at].trim()) continue;
      const item = ITEM.exec(lines[at]);
      if (!item) break;
      items.unshift(item[1]);
    }
    return { items, above: at };
  };

  let items: string[] = [];
  const last = lines[lines.length - 1];
  if (!ITEM.test(last) && asks(last)) {
    // "… 1. This  2. That  Which one?"
    items = itemsBefore(lines.length - 2).items;
  } else {
    // "Which one?  1. This  2. That", or "Should I:  A) This  B) That?"
    const run = itemsBefore(lines.length - 1);
    const lead = run.above >= 0 ? lines[run.above] : "";
    if (lead && (asks(lead) || (/:$/.test(plain(lead)) && asks(last)))) items = run.items;
  }

  // A choice is its own first clause: "Rename it: safer, but touches 40 files" offers "Rename it".
  const choices = items.map((item) =>
    plain(item)
      .split(/\s+[—–-]\s+|:\s+|\.\s+(?=[A-Z])/)[0]
      .replace(/[.;,?]+$/, "")
      .trim(),
  );
  if (
    choices.length < 2 ||
    choices.length > MAX_CHOICES ||
    choices.some((choice) => !choice || choice.length > MAX_CHOICE_CHARS) ||
    new Set(choices).size !== choices.length
  ) {
    return [];
  }
  return choices;
}
