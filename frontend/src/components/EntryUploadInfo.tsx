import { IconDownload } from "@tabler/icons-react";
import { Chip } from "@/components/primitives";
import { DropdownItem } from "@/components/ToolbarDropdown";
import { useUIStore } from "@/stores/uiStore";
import { fileTypeLabel, ingestFileUrl, isFileUpload, originalState, uploadMeta } from "@/utils/ingest";
import { formatBytes } from "@/utils/format";
import styles from "./EntryUploadInfo.module.css";

/** The upload facts an entry carries, shown in the reader's byline: the original file (filename, type, size, Download) and the batch it arrived in. The file has three states: downloadable, removed by the retention sweep, or ingested before originals were kept; each says so rather than offering a dead link. Nothing renders for an ordinary polled entry. */
export function UploadByline({
  metadata,
  feedId,
}: {
  metadata: Record<string, unknown> | null | undefined;
  feedId: string;
}) {
  const setSelectedFeed = useUIStore((s) => s.setSelectedFeed);
  const setViewMode = useUIStore((s) => s.setViewMode);
  const meta = uploadMeta(metadata);
  if (!meta) return null;
  const state = originalState(meta);
  const fileish = isFileUpload(meta);

  return (
    <>
      {fileish && (
        <span className={styles.original} data-testid="upload-original">
          Original:{" "}
          {meta.filename && <span className={styles.filename}>{meta.filename}</span>}
          {meta.filename && (meta.file_content_type || meta.filename) && (
            <> · {fileTypeLabel(meta.file_content_type, meta.filename)}</>
          )}
          {meta.size_bytes != null && <> · {formatBytes(meta.size_bytes)}</>}
          {state === "available" && meta.ingest_file_id && (
            <>
              {" · "}
              <a className={styles.link} href={ingestFileUrl(meta.ingest_file_id)} download={meta.filename ?? true}>
                Download
              </a>
            </>
          )}
          {state === "evicted" && <> · <span className={styles.dim}>removed by retention</span></>}
          {state === "not_kept" && <> · <span className={styles.dim}>not kept</span></>}
        </span>
      )}
      {meta.batch_id && (
        <Chip
          pill
          title="Open the Manual Uploads feed as a file table"
          onClick={() => {
            setSelectedFeed(feedId);
            setViewMode("table");
          }}
        >
          Batch · manual upload
        </Chip>
      )}
    </>
  );
}

/** "Download original" in the reader toolbar's overflow menu, when there is a file to download. */
export function UploadDownloadItem({ metadata }: { metadata: Record<string, unknown> | null | undefined }) {
  const meta = uploadMeta(metadata);
  if (!meta || originalState(meta) !== "available" || !meta.ingest_file_id) return null;
  return (
    <DropdownItem
      icon={
        <IconDownload size={14} stroke={1.75} aria-hidden />
      }
      label="Download original"
      href={ingestFileUrl(meta.ingest_file_id)}
      newTab
    />
  );
}
