import { useState, type FormEvent } from "react";
import { IconCopy } from "@tabler/icons-react";
import { toast } from "sonner";
import { Hint, Select } from "@/components/primitives";
import {
  useCreateInboundWebhook,
  webhookUrl,
  type InboundWebhookWithSecret,
  type WebhookAuthMode,
} from "@/hooks/useInboundWebhooks";
import { AutomationModal, modalStyles } from "./AutomationModal";
import styles from "./CreateWebhookModal.module.css";

export const AUTH_MODE_LABELS: Record<WebhookAuthMode, string> = {
  secret: "Secret header",
  hmac: "HMAC signature",
  slack: "Slack signing",
  url: "URL only",
};

const AUTH_MODE_HELP: Record<WebhookAuthMode, string> = {
  secret: "The sender puts the secret in the X-Webhook-Secret header, or sends Authorization: Bearer with the secret.",
  hmac: "The sender signs the raw request body with HMAC-SHA256 using the secret and sends the hex digest in the signature header. GitHub webhooks sign this way.",
  slack: "IntelFeed checks the signature Slack adds to each request. Paste the Signing Secret from the Slack app's Basic Information page.",
  url: "No secret is checked. Anyone who has the URL can post to it. Use this only for senders that cannot set headers.",
};

const DEFAULT_SIGNATURE_HEADER = "X-Hub-Signature-256";
/** The server refuses a shorter Slack signing secret. */
const MIN_SLACK_SECRET = 16;

interface CreateProps {
  onClose: () => void;
  /** Called with the new webhook, whose secret is in this response only. */
  onCreated: (webhook: InboundWebhookWithSecret) => void;
}

/** The form for a new inbound webhook. */
export function CreateWebhookModal({ onClose, onCreated }: CreateProps) {
  const createWebhook = useCreateInboundWebhook();
  const [name, setName] = useState("");
  const [mode, setMode] = useState<WebhookAuthMode>("secret");
  const [signatureHeader, setSignatureHeader] = useState(DEFAULT_SIGNATURE_HEADER);
  const [slackSecret, setSlackSecret] = useState("");

  const valid =
    name.trim().length > 0 &&
    (mode !== "hmac" || signatureHeader.trim().length > 0) &&
    (mode !== "slack" || slackSecret.trim().length >= MIN_SLACK_SECRET);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid || createWebhook.isPending) return;
    try {
      const created = await createWebhook.mutateAsync({
        name: name.trim(),
        auth_mode: mode,
        ...(mode === "hmac" ? { signature_header: signatureHeader.trim() } : {}),
        ...(mode === "slack" ? { secret: slackSecret.trim() } : {}),
      });
      onCreated(created);
    } catch {
      // The app's error toast reports the refusal; the form stays open.
    }
  };

  return (
    <AutomationModal titleId="create-webhook-title" title="New webhook" onClose={onClose}>
      <form onSubmit={submit}>
        <label className={modalStyles.label}>
          Name
          <input
            className={modalStyles.input}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="slack-rfi"
            maxLength={120}
            autoFocus
          />
        </label>
        <label className={modalStyles.label}>
          Verification
          <Select className={modalStyles.select} fullWidth value={mode} onChange={(v) => setMode(v as WebhookAuthMode)}>
            {(Object.keys(AUTH_MODE_LABELS) as WebhookAuthMode[]).map((m) => (
              <option key={m} value={m}>
                {AUTH_MODE_LABELS[m]}
              </option>
            ))}
          </Select>
        </label>
        <p className={styles.help}>{AUTH_MODE_HELP[mode]}</p>
        {mode === "hmac" && (
          <label className={modalStyles.label}>
            Signature header
            <input
              className={`${modalStyles.input} ${styles.mono}`}
              value={signatureHeader}
              onChange={(e) => setSignatureHeader(e.target.value)}
              spellCheck={false}
            />
          </label>
        )}
        {mode === "slack" && (
          <label className={modalStyles.label}>
            Signing secret
            <input
              className={`${modalStyles.input} ${styles.mono}`}
              type="password"
              value={slackSecret}
              onChange={(e) => setSlackSecret(e.target.value)}
              autoComplete="off"
              spellCheck={false}
            />
          </label>
        )}
        <div className={modalStyles.actions}>
          <button type="button" className={modalStyles.cancelBtn} onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className={modalStyles.primaryBtn} disabled={!valid || createWebhook.isPending}>
            Create webhook
          </button>
        </div>
      </form>
    </AutomationModal>
  );
}

/** `noun` is the label as it reads inside a sentence: "URL", "secret". */
function CopyRow({ label, noun, value }: { label: string; noun: string; value: string }) {
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      toast.success(`${label} copied`);
    } catch {
      toast.error(`Could not copy the ${noun}`);
    }
  };
  return (
    <div className={styles.field}>
      <span className={styles.fieldLabel}>{label}</span>
      <div className={styles.copyRow}>
        <code className={styles.value}>{value}</code>
        <Hint title={`Copy ${noun}`}>
          <button type="button" className={modalStyles.iconBtn} aria-label={`Copy ${noun}`} onClick={copy}>
            <IconCopy size={14} stroke={1.75} aria-hidden />
          </button>
        </Hint>
      </div>
    </div>
  );
}

interface SecretProps {
  title: string;
  webhook: InboundWebhookWithSecret;
  onClose: () => void;
}

/** A webhook's URL and, when the server returned one, its secret. Shown after create and after rotate. The secret can't be shown again, so only Done closes the dialog. */
export function WebhookSecretModal({ title, webhook, onClose }: SecretProps) {
  return (
    <AutomationModal
      titleId="webhook-secret-title"
      title={title}
      subtitle={webhook.name}
      onClose={onClose}
      dismissible={!webhook.secret}
    >
      <CopyRow label="URL" noun="URL" value={webhookUrl(webhook)} />
      {webhook.secret && (
        <>
          <CopyRow label="Secret" noun="secret" value={webhook.secret} />
          <p className={styles.help}>This secret is shown once.</p>
        </>
      )}
      <div className={modalStyles.actions}>
        <button type="button" className={modalStyles.primaryBtn} onClick={onClose}>
          Done
        </button>
      </div>
    </AutomationModal>
  );
}
