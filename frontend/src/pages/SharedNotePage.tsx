import { IconDownload } from "@tabler/icons-react";
import { useMemo } from "react";
import { useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import axios from "axios";
import { IntelFeedLogo } from "@/components/IntelFeedLogo";
import { RouteFallback } from "@/components/RouteFallback";
import { NoteBody } from "@/components/NoteBody";
import { ToolbarDropdown, DropdownItem } from "@/components/ToolbarDropdown";
import { Chip } from "@/components/primitives/Chip";
import { useReadingPrefs } from "@/hooks/useReadingPrefs";
import { exportMarkdownNote } from "@/hooks/useExport";
import { getEntityCssVar } from "@/utils/entityTheme";
import { formatDateTime } from "@/utils/formatDate";
import type { SharedNote } from "@/api/types";
import readerStyles from "@/components/EntryReader.module.css";
import sharedStyles from "./SharedEntryPage.module.css";
import reportStyles from "./SharedReportPage.module.css";
import styles from "./SharedNotePage.module.css";

const publicApi = axios.create({ baseURL: "/api", timeout: 15000 });

function useSharedNote(token: string | undefined) {
  return useQuery({
    queryKey: ["shared-note", token],
    queryFn: async () => {
      const { data } = await publicApi.get<SharedNote>(`/shared/note/${token}`);
      return data;
    },
    enabled: !!token,
    retry: false,
  });
}

/** Public, read-only view of a shared note. No auth. The same IntelFeed top bar and reader column as a shared article or report, with the note set in the reader's typography. */
export function SharedNotePage() {
  const { token } = useParams<{ token: string }>();
  const { data: note, isLoading, error } = useSharedNote(token);
  const { reader_font_size: fontSize, reader_line_height: lineHeight, reader_max_width: readerMaxWidth } =
    useReadingPrefs();
  const paneStyle = useMemo<React.CSSProperties>(
    () => ({
      ["--reader-col-width" as string]: readerMaxWidth === 0 ? "none" : `${readerMaxWidth + 64}px`,
      ["--reader-col-inner" as string]: readerMaxWidth === 0 ? "none" : `${readerMaxWidth}px`,
      ["--note-font-size" as string]: `${fontSize}px`,
      ["--note-line-height" as string]: String(lineHeight),
    }),
    [readerMaxWidth, fontSize, lineHeight],
  );

  if (isLoading) return <RouteFallback />;

  if (error || !note || !token) {
    const is404 = axios.isAxiosError(error) && error.response?.status === 404;
    const is410 = axios.isAxiosError(error) && error.response?.status === 410;
    return (
      <div className={sharedStyles.errorContainer}>
        <div className={sharedStyles.errorTitle}>{is410 ? "Link expired" : is404 ? "Not found" : "Error"}</div>
        <div className={sharedStyles.errorMessage}>
          {is410
            ? "This share link has expired."
            : is404
              ? "This share link does not exist or has been revoked."
              : "Could not load this note."}
        </div>
      </div>
    );
  }

  return (
    <div className={sharedStyles.page}>
      <div className={readerStyles.readerContainer}>
        <article className={readerStyles.articlePane} style={paneStyle}>
          {/* Top bar: the same as a shared article or report */}
          <div className={`${readerStyles.topBar} ${sharedStyles.topBar}`}>
            <a className={sharedStyles.brand} href="/" title="Go to IntelFeed" aria-label="Go to IntelFeed">
              <IntelFeedLogo size={18} className={sharedStyles.brandLogo} />
              <span>
                Intel<span className={sharedStyles.brandAccent}>Feed</span>
              </span>
            </a>
            <Chip className={sharedStyles.sharedBadge}>Shared note</Chip>
            <div className={readerStyles.topBarActions}>
              {note.format === "markdown" && (
                <ToolbarDropdown label="Export" icon={<IconDownload size={14} stroke={1.75} aria-hidden />}>
                  <DropdownItem
                    icon={<IconDownload size={14} stroke={1.75} aria-hidden />}
                    label="Download Markdown"
                    onClick={() => exportMarkdownNote(note.title, note.content)}
                  />
                </ToolbarDropdown>
              )}
              <div className={readerStyles.topBarDivider} />
              <a className={readerStyles.labelBtn} href="/" title="Open IntelFeed">
                Open IntelFeed
              </a>
            </div>
          </div>

          <header className={readerStyles.header}>
            {note.linked_label && (
              <div className={`${readerStyles.meta} ${reportStyles.meta}`}>
                <span className={styles.linked}>
                  {note.entity_type && (
                    <span className={styles.dot} style={{ background: getEntityCssVar(note.entity_type) }} aria-hidden />
                  )}
                  {note.linked_label}
                </span>
              </div>
            )}
            <h1 className={readerStyles.title}>{note.title}</h1>
            <div className={readerStyles.byline}>
              <span>Updated {formatDateTime(note.updated_at)}</span>
              <span>Shared {formatDateTime(note.shared_at)}</span>
            </div>
          </header>

          <div className={`${readerStyles.content} ${reportStyles.content}`}>
            {note.content.trim() ? (
              <div data-untrusted-content="">
                <NoteBody
                  content={note.content}
                  format={note.format}
                  readerType
                  scanEntities={false}
                  matches={note.format === "markdown" ? note.entities : undefined}
                />
              </div>
            ) : (
              <p className={reportStyles.empty}>This note has no text.</p>
            )}

            <footer className={reportStyles.footer}>
              Shared from <a href="/">IntelFeed</a>
            </footer>
          </div>
        </article>
      </div>
    </div>
  );
}
