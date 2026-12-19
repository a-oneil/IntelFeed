import { useEffect, useMemo, useRef, useState } from "react";
import { IconExternalLink } from "@tabler/icons-react";
import { PageHeader, Segmented, Chip, Hint } from "@/components/primitives";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { DataTable, type DataTableColumn } from "@/components/table/DataTable";
import { NameCell, MetaCell, DateCell, ActionsCell, RowActionButton } from "@/components/table/cells";
import { AsyncStateLoading, AsyncStateEmpty } from "@/components/AsyncState";
import { confirmDialog } from "@/utils/dialog";
import { formatRelative } from "@/utils/formatDate";
import { compactCount } from "@/utils/format";
import {
  useAutomationActivity,
  useAutomationFiles,
  useAutomationFlows,
  useDeleteAutomationFile,
  useEditorRuntimeConfig,
  useOpenEditorSession,
  useShareAutomationFile,
  type AutomationActivityRow,
  type AutomationFileRow,
  type AutomationFlowRow,
} from "@/hooks/useAutomationPlatform";
import styles from "./AutomationPage.module.css";

type Tab = "editor" | "flows" | "activity" | "files";

// The editor session outlives the iframe, but refreshing it while the page
// is open keeps the cookie from expiring under a long editing session.
const SESSION_REFRESH_MS = 10 * 60 * 1000;

export function AutomationPage() {
  // The editor needs a desktop-sized canvas; phones get the three tables.
  const isMobile = useIsMobile();
  const [tab, setTab] = useState<Tab>(isMobile ? "flows" : "editor");
  const { data: config, isLoading: configLoading } = useEditorRuntimeConfig();

  // A resize below the breakpoint hides the editor option; move off it.
  useEffect(() => {
    if (isMobile && tab === "editor") setTab("flows");
  }, [isMobile, tab]);

  return (
    <div className={styles.page}>
      <PageHeader
        title="Automation"
        subtitle="Flows run in the embedded editor and act on IntelFeed through its API."
        controls={
          <Segmented
            role="tablist"
            label="Automation view"
            value={tab}
            onChange={(v) => setTab(v as Tab)}
            options={[
              ...(isMobile ? [] : [{ value: "editor", label: "Editor" }]),
              { value: "flows", label: "Flows" },
              { value: "activity", label: "Activity" },
              { value: "files", label: "Files" },
            ]}
          />
        }
      />
      {tab === "editor" && !isMobile &&
        (configLoading ? (
          <AsyncStateLoading label="Checking editor access" />
        ) : config?.may_open ? (
          <EditorTab />
        ) : (
          <AsyncStateEmpty
            title="The flow editor is admin-only on this instance"
            description="An admin can open it to every account under Settings > Users > Flow Editor Access."
          />
        ))}
      {tab === "flows" && <FlowsTab />}
      {tab === "activity" && <ActivityTab />}
      {tab === "files" && <FilesTab />}
    </div>
  );
}

function EditorTab() {
  const openSession = useOpenEditorSession();
  const [ready, setReady] = useState(false);
  const [failed, setFailed] = useState(false);
  const mintedOnce = useRef(false);

  useEffect(() => {
    let timer: ReturnType<typeof setInterval> | undefined;
    const mint = () =>
      openSession
        .mutateAsync()
        // The session can mint while the Node-RED container is off, so probe
        // the editor path itself before showing a blank iframe.
        .then(() => fetch("/automation/", { method: "HEAD" }))
        .then((res) => (res.ok ? setReady(true) : setFailed(true)))
        .catch(() => setFailed(true));
    if (!mintedOnce.current) {
      mintedOnce.current = true;
      mint();
      timer = setInterval(mint, SESSION_REFRESH_MS);
    }
    return () => {
      if (timer) clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (failed) {
    return (
      <AsyncStateEmpty
        title="The editor is not reachable"
        description="The Node-RED service may be off. It ships as the compose profile named automation; docs/automation.md covers enabling it."
      />
    );
  }
  if (!ready) return <AsyncStateLoading label="Opening the editor" />;
  return (
    <div className={styles.editorWrap}>
      <div className={styles.editorBar}>
        <Hint title="Open in a new tab">
          <a className={styles.popOut} href="/automation/" target="_blank" rel="noreferrer" aria-label="Open the editor in a new tab">
            <IconExternalLink size={14} stroke={1.75} aria-hidden />
            Pop out
          </a>
        </Hint>
      </div>
      <iframe className={styles.editorFrame} src="/automation/" title="Flow editor" />
    </div>
  );
}

function FlowsTab() {
  const { data, isLoading } = useAutomationFlows();
  const columns: DataTableColumn<AutomationFlowRow>[] = useMemo(
    () => [
      {
        key: "label",
        label: "Flow",
        width: 280,
        minWidth: 160,
        flex: true,
        textValue: (f) => f.label,
        sortValue: (f) => f.label.toLowerCase(),
        render: (f) => <NameCell value={f.label || f.tab_id} />,
      },
      {
        key: "state",
        label: "State",
        width: 110,
        sortValue: (f) => String(f.disabled),
        render: (f) => <MetaCell value={f.disabled ? "disabled" : "enabled"} />,
      },
      {
        key: "owner",
        label: "Owner",
        width: 160,
        hint: {
          title: "Owner",
          body: "The last person who deployed a change to this tab. Its IntelFeed calls run with their rights.",
        },
        sortValue: (f) => f.owner ?? "",
        render: (f) => <MetaCell value={f.owner ?? "—"} />,
      },
      {
        key: "updated",
        label: "Changed",
        width: 140,
        sortValue: (f) => f.updated_at ?? "",
        render: (f) => <DateCell value={f.updated_at} />,
      },
    ],
    []
  );
  return (
    <div className={styles.tablePane}>
      <DataTable<AutomationFlowRow>
        tableId="automation-flows"
        columns={columns}
        rows={data ?? []}
        getRowId={(f) => f.tab_id}
        isLoading={isLoading}
        noun="flow"
        topBorder
        emptyMessage="No flows yet. Build one in the editor; deployed tabs are listed here."
      />
    </div>
  );
}

function ActivityTab() {
  const { data, isLoading } = useAutomationActivity();
  const columns: DataTableColumn<AutomationActivityRow>[] = useMemo(
    () => [
      {
        key: "when",
        label: "When",
        width: 140,
        sortValue: (a) => a.created_at ?? "",
        render: (a) => <MetaCell value={a.created_at ? formatRelative(a.created_at) : "—"} />,
      },
      {
        key: "name",
        label: "Action",
        width: 240,
        minWidth: 140,
        flex: true,
        textValue: (a) => a.name,
        render: (a) => <NameCell value={a.name} />,
      },
      {
        key: "kind",
        label: "Kind",
        width: 100,
        choices: [
          { value: "all", label: "Any kind" },
          ...["tool", "ai_run", "webhook", "email", "file"].map((k) => ({ value: k, label: k })),
        ],
        choiceMatch: (a, v) => a.kind === v,
        render: (a) => <MetaCell value={a.kind} />,
      },
      {
        key: "flow",
        label: "Flow",
        width: 140,
        textValue: (a) => a.flow_id,
        render: (a) => <MetaCell value={a.flow_id} />,
      },
      {
        key: "status",
        label: "Status",
        width: 110,
        choices: [
          { value: "all", label: "Any status" },
          { value: "success", label: "success" },
          { value: "error", label: "error" },
        ],
        choiceMatch: (a, v) => a.status === v,
        render: (a) =>
          a.status === "error" ? (
            <span className={styles.errorText} title={a.error ?? undefined}>
              error
            </span>
          ) : (
            <MetaCell value={a.status} />
          ),
      },
      {
        key: "duration",
        label: "Took",
        width: 90,
        sortValue: (a) => a.duration_ms ?? 0,
        render: (a) => <MetaCell value={a.duration_ms != null ? `${a.duration_ms} ms` : "—"} />,
      },
    ],
    []
  );
  return (
    <div className={styles.tablePane}>
      <DataTable<AutomationActivityRow>
        tableId="automation-activity"
        columns={columns}
        rows={data ?? []}
        getRowId={(a) => a.id}
        isLoading={isLoading}
        noun="action"
        topBorder
        emptyMessage="Nothing yet. Every IntelFeed call a flow makes lands here."
      />
    </div>
  );
}

function FilesTab() {
  const { data, isLoading } = useAutomationFiles();
  const deleteFile = useDeleteAutomationFile();
  const shareFile = useShareAutomationFile();

  const columns: DataTableColumn<AutomationFileRow>[] = useMemo(
    () => [
      {
        key: "filename",
        label: "File",
        width: 260,
        minWidth: 160,
        flex: true,
        textValue: (f) => f.filename,
        render: (f) => <NameCell value={f.filename} />,
      },
      {
        key: "flow",
        label: "Flow",
        width: 130,
        render: (f) => <MetaCell value={f.flow_id ?? "—"} />,
      },
      {
        key: "size",
        label: "Size",
        width: 90,
        sortValue: (f) => f.size,
        render: (f) => <MetaCell value={compactCount(f.size)} />,
      },
      {
        key: "visibility",
        label: "Shared",
        width: 100,
        render: (f) => (f.visibility === "all" ? <Chip tone="quiet">all users</Chip> : <MetaCell value="owner" />),
      },
      {
        key: "created",
        label: "Created",
        width: 130,
        sortValue: (f) => f.created_at ?? "",
        render: (f) => <DateCell value={f.created_at} />,
      },
      {
        key: "expires",
        label: "Expires",
        width: 130,
        sortValue: (f) => f.expires_at ?? "",
        render: (f) => <MetaCell value={f.pinned ? "kept" : f.expires_at ? formatRelative(f.expires_at) : "—"} />,
      },
      {
        key: "actions",
        label: "",
        width: 190,
        hideable: false,
        render: (f) => (
          <ActionsCell>
            <RowActionButton onClick={() => window.open(`/api/automation/files/${f.id}`, "_blank")}>
              Download
            </RowActionButton>
            {f.visibility !== "all" && (
              <RowActionButton onClick={() => shareFile.mutate({ fileId: f.id, visibility: "all" })}>
                Share
              </RowActionButton>
            )}
            <RowActionButton
              onClick={async () => {
                if (await confirmDialog({ title: "Delete file", message: `Delete ${f.filename}?`, confirmLabel: "Delete" })) {
                  deleteFile.mutate(f.id);
                }
              }}
            >
              Delete
            </RowActionButton>
          </ActionsCell>
        ),
      },
    ],
    [deleteFile, shareFile]
  );
  return (
    <div className={styles.tablePane}>
      <DataTable<AutomationFileRow>
        tableId="automation-files"
        columns={columns}
        rows={data ?? []}
        getRowId={(f) => f.id}
        isLoading={isLoading}
        noun="file"
        topBorder
        emptyMessage="No files yet. A flow's intelfeed file node saves its output here."
      />
    </div>
  );
}
