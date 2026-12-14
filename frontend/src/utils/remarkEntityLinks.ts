import type { Root, RootContent, Text, Link, Parent } from "mdast";

export interface RemarkEntityLink {
  type: string;
  value: string;
  href: string;
}

export interface RemarkEntityLinkOptions {
  /** Link only the first mention of each entity (by href, in document order); later mentions stay plain text. */
  firstMentionOnly?: boolean;
  /** Entity types never linked inline (e.g. countries, which are mentioned constantly and carry little). */
  skipTypes?: string[];
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Remark plugin: replace literal entity names in text nodes with link nodes pointing at the entity profile.
 *
 * Hand-rolled recursive walker (no unist-util-visit). Each `walk(parent)` call reads `parent.children` into a fresh array and reassigns once at the end of that call, so there is no third-party traversal state to get out of sync.
 *
 * Skipped:
 * - text inside an existing `link` or `linkReference` ancestor (keeps the AI's `[Article Title](URL)` references intact, and linking inside them would produce invalid nested anchors)
 * - text inside `code` / `inlineCode` (CVE-2024-1234 inside a fenced block shouldn't be re-styled)
 */
export function remarkEntityLinks(
  entities: RemarkEntityLink[],
  options: RemarkEntityLinkOptions = {},
) {
  const skip = new Set(options.skipTypes ?? []);
  return (tree: Root) => {
    const linked = new Set<string>();
    const valid = (entities ?? []).filter(
      (e) => e && typeof e.value === "string" && e.value.length > 0,
    );
    if (valid.length === 0) return;

    const sorted = [...valid].sort((a, b) => b.value.length - a.value.length);
    const entityMap = new Map<string, RemarkEntityLink>();
    for (const e of sorted) entityMap.set(e.value.toLowerCase(), e);

    const pattern = sorted
      .map((e) => `(?<!\\w)${escapeRegExp(e.value)}(?!\\w)`)
      .join("|");
    if (!pattern) return;

    const wrapText = (text: string): RootContent[] | null => {
      const regex = new RegExp(pattern, "gi");
      const out: RootContent[] = [];
      let lastIndex = 0;
      let m: RegExpExecArray | null;
      let any = false;

      while ((m = regex.exec(text)) !== null) {
        any = true;
        if (m.index > lastIndex) {
          out.push({ type: "text", value: text.slice(lastIndex, m.index) } as Text);
        }
        const ent = entityMap.get(m[0].toLowerCase());
        const suppressed =
          !!ent && (skip.has(ent.type) || (!!options.firstMentionOnly && linked.has(ent.href)));
        if (ent && !suppressed) {
          linked.add(ent.href);
          const link: Link = {
            type: "link",
            url: ent.href,
            children: [{ type: "text", value: m[0] } as Text],
          };
          out.push(link);
        } else {
          out.push({ type: "text", value: m[0] } as Text);
        }
        lastIndex = regex.lastIndex;
      }

      if (!any) return null;
      if (lastIndex < text.length) {
        out.push({ type: "text", value: text.slice(lastIndex) } as Text);
      }
      return out;
    };

    const walk = (parent: Parent): void => {
      if (!parent || !Array.isArray(parent.children)) return;
      const next: RootContent[] = [];
      for (const child of parent.children) {
        if (!child || typeof child !== "object") {
          next.push(child);
          continue;
        }
        if (child.type === "text") {
          const replacements = wrapText((child as Text).value || "");
          if (replacements) {
            next.push(...replacements);
          } else {
            next.push(child);
          }
          continue;
        }
        if (
          child.type === "link" ||
          child.type === "linkReference" ||
          child.type === "code" ||
          child.type === "inlineCode"
        ) {
          next.push(child);
          continue;
        }
        if ("children" in child && Array.isArray((child as Parent).children)) {
          walk(child as Parent);
        }
        next.push(child);
      }
      parent.children = next as Parent["children"];
    };

    try {
      walk(tree);
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn("[entity-links] walker threw:", err);
    }
  };
}

/**
 * Count how often each entity (by href) is mentioned in a markdown string, using the same matching rules as the plugin: longest surface form first, whole words, case-insensitive, and nothing inside markdown links or code. Pure, so a list of "entities in this summary" can be built without walking the rendered tree.
 */
export function countEntityMentions(
  markdown: string,
  entities: RemarkEntityLink[],
): Map<string, number> {
  const counts = new Map<string, number>();
  const valid = (entities ?? []).filter(
    (e) => e && typeof e.value === "string" && e.value.length > 0,
  );
  if (!markdown || valid.length === 0) return counts;
  const sorted = [...valid].sort((a, b) => b.value.length - a.value.length);
  const byValue = new Map<string, RemarkEntityLink>();
  for (const e of sorted) byValue.set(e.value.toLowerCase(), e);
  const pattern = sorted.map((e) => `(?<!\\w)${escapeRegExp(e.value)}(?!\\w)`).join("|");
  const text = markdown
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/`[^`]*`/g, " ")
    .replace(/!?\[[^\]]*\]\([^)]*\)/g, " ");
  const regex = new RegExp(pattern, "gi");
  let m: RegExpExecArray | null;
  while ((m = regex.exec(text)) !== null) {
    const ent = byValue.get(m[0].toLowerCase());
    if (ent) counts.set(ent.href, (counts.get(ent.href) ?? 0) + 1);
  }
  return counts;
}
