/**
 * NoteBody: renders a note's saved content as formatted text.
 *
 * Note content comes in different shapes depending on how the note was written:
 *  - plain markdown source (entity notes, CLI notes)
 *  - real rendered HTML (`content_html`, legacy WYSIWYG notes)
 *  - markdown blocks each wrapped in <p>…</p> (AI copilot output): the markdown syntax (#, **, |, ---) is intact but sits inside HTML block tags, which neither a markdown parser nor an HTML renderer formats on its own.
 *
 * So the component looks for rich HTML tags (headings, strong, tables, lists, links…):
 *  - present → real rendered HTML → sanitize and show via SafeHTML.
 *  - absent → treat as markdown: first unwrap any <p>/<br> block wrappers back into plain markdown, then render via EntityLinkedMarkdown, which formats it and also links known intelligence entities.
 * Shared by the read view and the editor's live preview.
 */
import { useMemo } from "react";
import type { EntityScanMatch } from "@/api/types";
import { SafeHTML } from "./SafeHTML";
import { EntityLinkedMarkdown } from "./EntityLinkedMarkdown";
import { isRichHtml, toMarkdownSource } from "@/utils/noteContent";
import styles from "./NoteBody.module.css";

interface NoteBodyProps {
  content: string;
  /** Force a renderer; defaults to auto-detecting HTML vs markdown. */
  format?: "auto" | "html" | "markdown";
  /** Entity whose profile is shown — never links a note to its own entity. */
  excludeEntityId?: string;
  /** Scan + link entities in markdown (off for the editor preview). */
  scanEntities?: boolean;
  className?: string;
  /** Set the text in the reader's typography (font, size, line height) from the --note-* variables a parent sets, for the full-screen note view. Headings and code scale with it. */
  readerType?: boolean;
  /** Entity matches computed on the server, for the public share page, which has no session to scan with. Mentions are highlighted from these and open a read-only card. */
  matches?: EntityScanMatch[];
}

export function NoteBody({
  content,
  format = "auto",
  excludeEntityId,
  scanEntities = true,
  className,
  readerType = false,
  matches,
}: NoteBodyProps) {
  const cls = [styles.body, readerType ? styles.readerType : "", className ?? ""].filter(Boolean).join(" ");

  const asHtml = format === "html" || (format === "auto" && isRichHtml(content));

  const markdown = useMemo(
    () => (asHtml ? "" : toMarkdownSource(content)),
    [asHtml, content],
  );

  if (asHtml) {
    return <SafeHTML html={content} className={cls} />;
  }

  return (
    <div className={cls}>
      <EntityLinkedMarkdown
        text={markdown}
        excludeEntityId={excludeEntityId}
        enabled={scanEntities}
        matches={matches}
        readOnly={!!matches}
      />
    </div>
  );
}
