import { useState } from "react";
import { IconCopy } from "@tabler/icons-react";
import { toast } from "sonner";
import { Hint, Select } from "@/components/primitives";
import { confirmDialog } from "@/utils/dialog";
import { formatShortDateTime } from "@/utils/formatDate";
import { apiErrorInfo, hasErrorEnvelope } from "@/api/errors";
import { AutomationModal, modalStyles } from "./AutomationModal";
import {
  publicLinkUrl,
  useCreateFileLink,
  useEditorRuntimeConfig,
  useRevokeFileLink,
  type AutomationFileLink,
  type AutomationFileRow,
} from "@/hooks/useAutomationPlatform";
import styles from "./PublicFileLinksModal.module.css";

interface Props {
  file: AutomationFileRow;
  onClose: () => void;
}

const NEVER = "0";
const EXPIRY_OPTIONS = [
  { value: "1", label: "1 day" },
  { value: "7", label: "7 days" },
  { value: "30", label: "30 days" },
  { value: NEVER, label: "Never" },
];

/** The expiry choices the server accepts: none longer than maxDays, and "Never" only when there is no limit (0). */
function allowedExpiry(maxDays: number) {
  if (maxDays <= 0) return EXPIRY_OPTIONS;
  const within = EXPIRY_OPTIONS.filter((o) => o.value !== NEVER && Number(o.value) <= maxDays);
  // A limit below every preset still needs one choice: the limit itself.
  return within.length ? within : [{ value: String(maxDays), label: `${maxDays} ${maxDays === 1 ? "day" : "days"}` }];
}

function linkMeta(link: AutomationFileLink): string {
  const parts = [link.kind === "slot" ? "Newest file from this flow node" : "This file"];
  parts.push(link.expires_at ? `expires ${formatShortDateTime(link.expires_at)}` : "never expires");
  parts.push(`${link.download_count} ${link.download_count === 1 ? "download" : "downloads"}`);
  if (link.max_downloads) parts.push(`limit ${link.max_downloads}`);
  if (link.allowed_cidrs.length) parts.push(link.allowed_cidrs.join(", "));
  return parts.join(" · ");
}

/** Create, copy and revoke the public links of one automation file. */
export function PublicFileLinksModal({ file, onClose }: Props) {
  const createLink = useCreateFileLink();
  const revokeLink = useRevokeFileLink();
  const canSlot = Boolean(file.flow_id && file.node_id);
  const [target, setTarget] = useState<"file" | "slot">("file");
  const [chosenDays, setDays] = useState("7");
  const [cidrs, setCidrs] = useState("");
  // The server's reason when it refuses a link, such as an IP range it cannot read.
  const [refusal, setRefusal] = useState<string | null>(null);
  const { data: config } = useEditorRuntimeConfig();
  // Until the config loads the form shows as usual; the server still refuses what it does not allow.
  const mayCreate = config?.may_create_public_links ?? true;
  const expiryOptions = allowedExpiry(config?.public_link_max_days ?? 0);
  // The chosen expiry, or the longest allowed one when the choice is over the limit.
  const days = expiryOptions.some((o) => o.value === chosenDays)
    ? chosenDays
    : expiryOptions[expiryOptions.length - 1].value;

  const copy = async (link: AutomationFileLink) => {
    try {
      await navigator.clipboard.writeText(publicLinkUrl(link));
      toast.success("Link copied");
    } catch {
      toast.error("Could not copy the link");
    }
  };

  const create = async () => {
    const ranges = cidrs
      .split(/[\s,]+/)
      .map((c) => c.trim())
      .filter(Boolean);
    setRefusal(null);
    let link: AutomationFileLink;
    try {
      link = await createLink.mutateAsync({
        ...(target === "slot" ? { flow_id: file.flow_id!, node_id: file.node_id! } : { file_id: file.id }),
        expires_in_days: Number(days),
        ...(ranges.length ? { allowed_cidrs: ranges } : {}),
      });
    } catch (err) {
      setRefusal(hasErrorEnvelope(err) ? apiErrorInfo(err).message : "Could not create the link");
      return;
    }
    setCidrs("");
    await copy(link);
  };

  const revoke = async (link: AutomationFileLink) => {
    const ok = await confirmDialog({
      title: "Revoke public link",
      message: "Anyone using this link will get a not found error. This can't be undone.",
      confirmLabel: "Revoke",
      destructive: true,
    });
    if (ok) {
      revokeLink.mutate(link.id);
    }
  };

  return (
    <AutomationModal titleId="public-links-title" title="Public links" subtitle={file.filename} onClose={onClose}>
      {file.links.length === 0 ? (
        <p className={styles.empty}>No public links yet.</p>
      ) : (
        <ul className={styles.links}>
          {file.links.map((link) => (
            <li key={link.id} className={styles.link}>
              <div className={styles.linkMain}>
                <span className={styles.url} title={publicLinkUrl(link)}>
                  {publicLinkUrl(link)}
                </span>
                <span className={styles.meta}>{linkMeta(link)}</span>
              </div>
              <Hint title="Copy link">
                <button type="button" className={modalStyles.iconBtn} aria-label="Copy link" onClick={() => copy(link)}>
                  <IconCopy size={14} stroke={1.75} aria-hidden />
                </button>
              </Hint>
              <button type="button" className={styles.textBtn} onClick={() => revoke(link)}>
                Revoke
              </button>
            </li>
          ))}
        </ul>
      )}

      {!mayCreate ? (
        <p className={styles.off}>
          Public file links are turned off for your account. An admin can turn them on under Settings &gt; Users &gt;
          Public File Links.
        </p>
      ) : (
        <div className={styles.form}>
          <p className={styles.note}>Anyone with a link can download the file without signing in.</p>
          {canSlot && (
            <label className={modalStyles.label}>
              Serves
              <Select className={modalStyles.select} fullWidth value={target} onChange={(v) => setTarget(v as "file" | "slot")}>
                <option value="file">This file</option>
                <option value="slot">The newest file from this flow node</option>
              </Select>
            </label>
          )}
          <label className={modalStyles.label}>
            Expires
            <Select className={modalStyles.select} fullWidth value={days} onChange={setDays}>
              {expiryOptions.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </Select>
          </label>
          <label className={modalStyles.label}>
            Allowed IP ranges (optional)
            <input
              className={modalStyles.input}
              value={cidrs}
              onChange={(e) => setCidrs(e.target.value)}
              placeholder="203.0.113.0/24, 198.51.100.7"
            />
          </label>
        </div>
      )}

      {refusal && (
        <p className={styles.refusal} role="alert">
          {refusal}
        </p>
      )}

      <div className={modalStyles.actions}>
        <button type="button" className={modalStyles.cancelBtn} onClick={onClose}>
          Close
        </button>
        {mayCreate && (
          <button type="button" className={modalStyles.primaryBtn} disabled={createLink.isPending} onClick={create}>
            Create and copy link
          </button>
        )}
      </div>
    </AutomationModal>
  );
}
