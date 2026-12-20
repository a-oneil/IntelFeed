import { useMemo, useState } from "react";
import { IconCopy, IconPlus } from "@tabler/icons-react";
import { toast } from "sonner";
import { Chip, Hint } from "@/components/primitives";
import { DataTable, type DataTableColumn } from "@/components/table/DataTable";
import { ActionsCell, DateCell, MetaCell, NameCell, NumCell, RowActionButton } from "@/components/table/cells";
import { confirmDialog } from "@/utils/dialog";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { AutomationPaneError } from "./PaneError";
import {
  useDeleteInboundWebhook,
  useInboundWebhooks,
  useRotateInboundWebhookSecret,
  useUpdateInboundWebhook,
  webhookUrl,
  type InboundWebhook,
  type InboundWebhookWithSecret,
} from "@/hooks/useInboundWebhooks";
import { AUTH_MODE_LABELS, CreateWebhookModal, WebhookSecretModal } from "./CreateWebhookModal";
import styles from "./WebhooksTab.module.css";

/** Slack's signing secret belongs to the Slack app, and URL-only webhooks have none: neither can be rotated here. */
function canRotate(w: InboundWebhook): boolean {
  return w.auth_mode === "secret" || w.auth_mode === "hmac";
}

async function copyUrl(w: InboundWebhook) {
  try {
    await navigator.clipboard.writeText(webhookUrl(w));
    toast.success("URL copied");
  } catch {
    toast.error("Could not copy the URL");
  }
}

/** The Automation page's Webhooks section (the page mounts it only for an account with flow editor access): the addresses outside systems post to, each one a source of webhook.received events. */
export function WebhooksTab() {
  const { data, isLoading, isError, error, refetch } = useInboundWebhooks();
  // A pinned 250px action column covers most of a phone-width table, so it scrolls with the rest there.
  const isMobile = useIsMobile();
  const updateWebhook = useUpdateInboundWebhook();
  const rotateSecret = useRotateInboundWebhookSecret();
  const deleteWebhook = useDeleteInboundWebhook();
  const [creating, setCreating] = useState(false);
  // The create or rotate response on screen; it holds the only copy of the secret.
  const [revealed, setRevealed] = useState<{ title: string; webhook: InboundWebhookWithSecret } | null>(null);

  const columns: DataTableColumn<InboundWebhook>[] = useMemo(
    () => [
      {
        key: "name",
        label: "Name",
        width: 130,
        minWidth: 120,
        textValue: (w) => w.name,
        sortValue: (w) => w.name.toLowerCase(),
        render: (w) => <NameCell value={w.name} />,
      },
      {
        key: "url",
        label: "URL",
        width: 200,
        minWidth: 180,
        flex: true,
        textValue: (w) => webhookUrl(w),
        render: (w) => (
          <span className={styles.urlCell} onClick={(e) => e.stopPropagation()}>
            <span className={styles.url} title={webhookUrl(w)}>
              {webhookUrl(w)}
            </span>
            <Hint title="Copy URL">
              <button type="button" className={styles.copyBtn} aria-label={`Copy URL of ${w.name}`} onClick={() => copyUrl(w)}>
                <IconCopy size={12} stroke={2} aria-hidden />
              </button>
            </Hint>
          </span>
        ),
      },
      {
        key: "auth",
        label: "Verification",
        width: 125,
        choices: [
          { value: "all", label: "Any verification" },
          ...Object.entries(AUTH_MODE_LABELS).map(([value, label]) => ({ value, label })),
        ],
        choiceMatch: (w, v) => w.auth_mode === v,
        sortValue: (w) => AUTH_MODE_LABELS[w.auth_mode] ?? w.auth_mode,
        render: (w) => <MetaCell value={AUTH_MODE_LABELS[w.auth_mode] ?? w.auth_mode} />,
      },
      {
        key: "state",
        label: "State",
        width: 90,
        sortValue: (w) => String(!w.enabled),
        render: (w) => (w.enabled ? <Chip>Enabled</Chip> : <Chip tone="quiet">Disabled</Chip>),
      },
      {
        key: "received",
        label: "Received",
        width: 80,
        sortValue: (w) => w.received_count,
        render: (w) => <NumCell value={w.received_count} />,
      },
      {
        key: "last",
        label: "Last received",
        width: 165,
        sortValue: (w) => w.last_received_at ?? "",
        render: (w) => <DateCell value={w.last_received_at} />,
      },
      {
        key: "actions",
        label: "",
        width: 250,
        hideable: false,
        sticky: isMobile ? undefined : "right",
        render: (w) => (
          <ActionsCell>
            <RowActionButton
              onClick={() =>
                updateWebhook.mutate({ id: w.id, enabled: !w.enabled })
              }
            >
              {w.enabled ? "Disable" : "Enable"}
            </RowActionButton>
            {canRotate(w) && (
              <RowActionButton
                onClick={async () => {
                  const ok = await confirmDialog({
                    title: "Rotate secret",
                    message: `Create a new secret for ${w.name}? Requests that use the current secret are refused from then on.`,
                    confirmLabel: "Rotate",
                    destructive: true,
                  });
                  if (!ok) return;
                  rotateSecret.mutate(w.id, {
                    onSuccess: (rotated) => {
                      setRevealed({ title: "Secret rotated", webhook: rotated });
                      // The secret lives in this dialog's state only, not in the mutation result.
                      rotateSecret.reset();
                    },
                  });
                }}
              >
                Rotate secret
              </RowActionButton>
            )}
            <RowActionButton
              danger
              onClick={async () => {
                const ok = await confirmDialog({
                  title: "Delete webhook",
                  message: `Delete ${w.name}? Its URL stops accepting requests. This can't be undone.`,
                  confirmLabel: "Delete",
                  destructive: true,
                });
                if (!ok) return;
                deleteWebhook.mutate(w.id, {
                  onSuccess: () => toast.success("Webhook deleted"),
                });
              }}
            >
              Delete
            </RowActionButton>
          </ActionsCell>
        ),
      },
    ],
    [updateWebhook, rotateSecret, deleteWebhook, isMobile]
  );

  if (isError) return <AutomationPaneError error={error} what="webhooks" onRetry={refetch} />;

  const newButton = (
    <button type="button" className={styles.newBtn} onClick={() => setCreating(true)}>
      <IconPlus size={14} stroke={1.75} aria-hidden />
      New webhook
    </button>
  );

  return (
    <div className={styles.tablePane}>
      <DataTable<InboundWebhook>
        tableId="automation-webhooks"
        columns={columns}
        rows={data ?? []}
        getRowId={(w) => w.id}
        isLoading={isLoading}
        noun="webhook"
        toolbar={newButton}
        emptyMessage="No webhooks yet. Create one to give an outside system a URL to post to. A flow receives the requests with the intelfeed webhook in node."
      />
      {creating && (
        <CreateWebhookModal
          onClose={() => setCreating(false)}
          onCreated={(webhook) => {
            setCreating(false);
            setRevealed({ title: "Webhook created", webhook });
          }}
        />
      )}
      {revealed && (
        <WebhookSecretModal title={revealed.title} webhook={revealed.webhook} onClose={() => setRevealed(null)} />
      )}
    </div>
  );
}
