import { useMemo, type CSSProperties } from "react";
import { useReadingPrefs } from "@/hooks/useReadingPrefs";

/** CSS variables that set a note's text in the user's reader font size, line height and column width. */
export function useNoteTypeStyle(): CSSProperties {
  const { reader_font_size: fontSize, reader_line_height: lineHeight, reader_max_width: maxWidth } = useReadingPrefs();
  return useMemo<CSSProperties>(
    () => ({
      ["--note-font-size" as string]: `${fontSize}px`,
      ["--note-line-height" as string]: String(lineHeight),
      ["--note-col-width" as string]: maxWidth === 0 ? "100%" : `${maxWidth}px`,
    }),
    [fontSize, lineHeight, maxWidth],
  );
}
