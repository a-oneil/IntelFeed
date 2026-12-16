/**
 * @mentions in the copilot composer: finding the "@query" being typed at the
 * cursor, replacing it with the picked record's name, and working out which
 * picked records are still in the question when it is sent.
 */

/** A record picked from the @ menu. `type` is an entity type, or "entry" for an article. */
export interface PickedMention {
  type: string;
  id: string;
  /** The name inserted after the @, which is how the question refers to it. */
  name: string;
}

const MAX_QUERY = 40;

/**
 * The "@query" that ends at the cursor, or null. An @ counts only at the start or after a space, so an email address doesn't open the menu.
 * `pickedNames` are the names already chosen from the menu: an @ followed by one of them is finished, so what the analyst types after it isn't searched.
 */
export function activeMention(
  text: string,
  caret: number,
  pickedNames: string[] = [],
): { start: number; query: string } | null {
  const before = text.slice(0, caret);
  const at = before.lastIndexOf("@");
  if (at < 0) return null;
  if (at > 0 && !/\s/.test(before[at - 1])) return null;
  const query = before.slice(at + 1);
  if (pickedNames.some((name) => query.startsWith(`${name} `))) return null;
  if (query.length > MAX_QUERY || /[\n@]/.test(query)) return null;
  // Two spaces in a row, or a space before anything was typed, means the analyst moved on.
  if (/^\s|\s\s/.test(query)) return null;
  return { start: at, query };
}

/** The text with the "@query" at `start..caret` replaced by "@name ", and where the cursor goes after it. */
export function insertMention(text: string, start: number, caret: number, name: string): { text: string; caret: number } {
  const inserted = `@${name} `;
  const after = text.slice(caret).replace(/^ /, "");
  return { text: text.slice(0, start) + inserted + after, caret: start + inserted.length };
}

/** The picked records still named in the question, once each: one the analyst deleted from the text is dropped. */
export function mentionsInText(picked: PickedMention[], text: string): PickedMention[] {
  const seen = new Set<string>();
  return picked.filter((m) => {
    const key = `${m.type}:${m.id}`;
    if (seen.has(key) || !text.includes(`@${m.name}`)) return false;
    seen.add(key);
    return true;
  });
}
