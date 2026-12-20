import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import api from "@/api/client";
import {
  IconActivity,
  IconApi,
  IconBook,
  IconBroadcast,
  IconExternalLink,
  IconFolder,
  IconList,
  IconSitemap,
  IconTemplate,
  IconWebhook,
} from "@tabler/icons-react";
import { toast } from "sonner";
import { Chip, Hint, MobileNavSheet, RailToggle } from "@/components/primitives";
import { ResizeHandle } from "@/components/ResizeHandle";
import { useAppSidebarAutoCollapse } from "@/hooks/useAppSidebarAutoCollapse";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useRailWidth } from "@/hooks/useRailWidth";
import { useCollapsiblePane } from "@/hooks/usePaneMotion";
import { useEditorSession } from "@/hooks/useEditorSession";
import { useUIStore } from "@/stores/uiStore";
import { DataTable, type DataTableColumn } from "@/components/table/DataTable";
import { NameCell, MetaCell, DateCell, ActionsCell, RowActionButton } from "@/components/table/cells";
import { AsyncStateLoading, AsyncStateEmpty } from "@/components/AsyncState";
import { confirmDialog } from "@/utils/dialog";
import { formatDateTime, formatShortDateTime } from "@/utils/formatDate";
import { formatBytes } from "@/utils/format";
import { ACTIVITY_KIND_LABELS, activityKindLabel } from "@/utils/automation";
import { saveEditorTheme } from "@/utils/editorTheme";
import {
  useAutomationActivity,
  useAutomationEvents,
  useAutomationFiles,
  useAutomationFlows,
  useAutomationTemplates,
  useDeleteAutomationFile,
  useEditorRuntimeConfig,
  useImportAutomationTemplate,
  useOpenEditorSession,
  useShareAutomationFile,
  type AutomationActivityRow,
  type AutomationEventRow,
  type AutomationFileRow,
  type AutomationFlowRow,
  type AutomationTemplateRow,
} from "@/hooks/useAutomationPlatform";
import { PublicFileLinksModal } from "@/components/automation/PublicFileLinksModal";
import { WebhooksTab } from "@/components/automation/WebhooksTab";
import { AutomationPaneError, EditorAccessRequired } from "@/components/automation/PaneError";
import styles from "./AutomationPage.module.css";

type Tab = "editor" | "templates" | "flows" | "activity" | "events" | "webhooks" | "files";

const AUDIENCE_LABELS: Record<string, string> = {
  all: "All users",
  feed: "Feed readers",
  owner: "Owner",
  admin: "Admins",
};

/** A template category as a label: "ai" reads "AI", the rest get a capital. */
function categoryLabel(category: string): string {
  return category === "ai" ? "AI" : category.charAt(0).toUpperCase() + category.slice(1);
}

/** Setup help for the two panes that need the node-red service. */
const SERVICE_DOWN_HELP = (
  <>
    The node-red service may be stopped, or its access token may not be set up. See{" "}
    <Link to="/documentation/automation">Automation</Link> in the documentation.
  </>
);

/** The JWT lives in the client, not a cookie, so a plain link to the
 * download route gets a 401: fetch with auth and save the blob. */
async function downloadFile(f: AutomationFileRow) {
  try {
    const res = await api.get(`/automation/files/${f.id}`, { responseType: "blob" });
    const url = URL.createObjectURL(res.data as Blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = f.filename;
    a.click();
    URL.revokeObjectURL(url);
  } catch {
    toast.error("Download failed");
  }
}

const NAV: { key: Tab; label: string; icon: typeof IconSitemap }[] = [
  { key: "activity", label: "Activity", icon: IconActivity },
  { key: "editor", label: "Editor", icon: IconSitemap },
  { key: "events", label: "Events", icon: IconBroadcast },
  { key: "files", label: "Files", icon: IconFolder },
  { key: "flows", label: "Flows", icon: IconList },
  { key: "templates", label: "Templates", icon: IconTemplate },
  { key: "webhooks", label: "Webhooks", icon: IconWebhook },
];

export function AutomationPage() {
  // Like Settings and Documentation: the app sidebar collapses so the automation rail and editor get the width.
  useAppSidebarAutoCollapse();
  // The editor needs a desktop-sized canvas; phones get the other tabs.
  const isMobile = useIsMobile();
  const [tab, setTab] = useState<Tab>(isMobile ? "flows" : "editor");
  // The tab the editor opens on, when a row in the Flows list was clicked.
  // ``n`` counts the clicks, so opening the same flow twice shows it again.
  const [openRequest, setOpenRequest] = useState<{ id: string; n: number } | null>(null);
  const openFlow = (tabId: string) => {
    setOpenRequest((prev) => ({ id: tabId, n: (prev?.n ?? 0) + 1 }));
    setTab("editor");
  };
  const { data: config, isLoading: configLoading } = useEditorRuntimeConfig();
  // Once shown, the editor stays mounted behind the other sections: taking
  // its iframe out of the page reloads Node-RED and discards every change
  // that is not deployed yet, with no warning.
  const [editorOpened, setEditorOpened] = useState(tab === "editor");
  useEffect(() => {
    if (tab === "editor") setEditorOpened(true);
  }, [tab]);

  // The editor (embedded or popped out) takes its colours from the saved
  // app theme: save it now and again whenever applyTheme() rewrites the
  // root variables.
  useEffect(() => {
    saveEditorTheme();
    const observer = new MutationObserver(saveEditorTheme);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["style"] });
    return () => observer.disconnect();
  }, []);

  // The same collapse-and-resize rail as the Settings and Documentation
  // menus: eased by useCollapsiblePane, width persisted by useRailWidth.
  const navCollapsedState = useUIStore((s) => s.automationNavCollapsed);
  const toggleAutomationNav = useUIStore((s) => s.toggleAutomationNav);
  const navRail = useRailWidth("automation-nav", { default: 200, min: 160, max: 360 });
  const navPane = useCollapsiblePane<HTMLElement>(navCollapsedState, !isMobile);
  const navCollapsed = navPane.collapsed;
  const navPx = navPane.nudgeWidth(navRail.width);

  // A resize below the breakpoint hides the editor entry; move off it.
  useEffect(() => {
    if (isMobile && tab === "editor") setTab("flows");
  }, [isMobile, tab]);

  const items = isMobile ? NAV.filter((n) => n.key !== "editor") : NAV;

  // The mobile sheet has its own "Automation" heading.
  const navContent = (
    <>
      {!isMobile && <h1 className={styles.navTitle}>Automation</h1>}
      <ul className={styles.navList}>
        {items.map(({ key, label, icon: Icon }) => (
          <li key={key}>
            <button
              className={tab === key ? styles.navItemActive : styles.navItem}
              onClick={() => setTab(key)}
            >
              <Icon size={14} stroke={1.75} className={styles.navIcon} aria-hidden />
              <span>{label}</span>
            </button>
          </li>
        ))}
      </ul>
      {!isMobile && (
        <div className={styles.navFooter}>
          <Hint title="API docs" body="Opens the API reference (Swagger UI) in a new tab.">
            <a className={styles.popOut} href="/docs" target="_blank" rel="noreferrer">
              <IconApi size={14} stroke={1.75} aria-hidden />
              API docs
            </a>
          </Hint>
          <Hint title="Automation docs" body="Opens the automation documentation in a new tab.">
            <a className={styles.popOut} href="/documentation/automation" target="_blank" rel="noreferrer">
              <IconBook size={14} stroke={1.75} aria-hidden />
              Automation docs
            </a>
          </Hint>
          <Hint title="Pop out" body="Opens the editor in a new tab.">
            <a className={styles.popOut} href="/automation/" target="_blank" rel="noreferrer">
              <IconExternalLink size={14} stroke={1.75} aria-hidden />
              Pop out
            </a>
          </Hint>
        </div>
      )}
    </>
  );

  // Events is open to every account. Each other section needs flow editor
  // access, so it is not mounted, and fetches nothing, until the check passes.
  const gated = (pane: ReactNode) =>
    configLoading ? <AsyncStateLoading label="Checking editor access" /> : config?.may_open ? pane : <EditorAccessRequired />;

  const content = (
    <>
      {tab === "editor" && !config?.may_open && gated(null)}
      {editorOpened && config?.may_open && <EditorTab flowId={openRequest?.id ?? null} request={openRequest?.n ?? 0} hidden={tab !== "editor"} />}
      {tab === "templates" && gated(<TemplatesTab />)}
      {/* Flow rows open the editor, which phones do not have. */}
      {tab === "flows" && gated(<FlowsTab onOpen={isMobile ? undefined : openFlow} />)}
      {tab === "activity" && gated(<ActivityTab />)}
      {tab === "events" && <EventsTab />}
      {tab === "webhooks" && gated(<WebhooksTab />)}
      {tab === "files" && gated(<FilesTab />)}
    </>
  );

  if (isMobile) {
    return (
      <div className={styles.layout}>
        <MobileNavSheet title="Automation" current={items.find((n) => n.key === tab)?.label ?? ""}>
          {navContent}
        </MobileNavSheet>
        <main className={styles.content}>{content}</main>
      </div>
    );
  }

  return (
    <div className={styles.layout}>
      <nav
        ref={navPane.ref}
        className={`${styles.nav} ${navCollapsed ? styles.navCollapsed : ""}`}
        style={navCollapsed ? undefined : { ...navRail.style, width: navPx, minWidth: navPx }}
      >
        {navContent}
      </nav>
      {!navCollapsed && <ResizeHandle label="automation menu" {...navRail.handleProps} />}
      <RailToggle
        side="left"
        collapsed={navCollapsed}
        onToggle={toggleAutomationNav}
        label="automation menu"
        {...navPane.railHover}
      />
      <main className={styles.content}>{content}</main>
    </div>
  );
}

function EditorTab({ flowId, request, hidden }: { flowId: string | null; request: number; hidden: boolean }) {
  const session = useEditorSession();
  const ready = session === "ready";
  const frameRef = useRef<HTMLIFrameElement | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  // The address the editor loads once. A flow opened from the Flows list
  // later is shown by changing the fragment inside the frame: a new src
  // would load the editor again and lose what is not deployed.
  const [initialSrc] = useState(() => (flowId ? `/automation/#flow/${encodeURIComponent(flowId)}` : "/automation/"));
  const shownRequest = useRef(request);
  useEffect(() => {
    if (!ready || !flowId || request === shownRequest.current) return;
    shownRequest.current = request;
    try {
      const frameWindow = frameRef.current?.contentWindow;
      if (frameWindow) frameWindow.location.hash = `flow/${encodeURIComponent(flowId)}`;
    } catch {
      // cross-origin frame: it keeps the tab it has
    }
  }, [ready, flowId, request]);

  // The editor lays itself out on window resize; a pane collapse resizes
  // only the iframe element, so poke its window when the wrapper changes.
  useEffect(() => {
    if (!ready || !wrapRef.current) return;
    const observer = new ResizeObserver(() => {
      try {
        frameRef.current?.contentWindow?.dispatchEvent(new Event("resize"));
      } catch {
        // cross-origin frame: nothing to poke
      }
    });
    observer.observe(wrapRef.current);
    return () => observer.disconnect();
  }, [ready]);

  if (session === "unreachable") {
    if (hidden) return null;
    return (
      <AsyncStateEmpty title="The editor is not reachable" description={SERVICE_DOWN_HELP} />
    );
  }
  if (!ready) return hidden ? null : <AsyncStateLoading label="Opening the editor" />;
  return (
    <div ref={wrapRef} className={styles.editorWrap} style={hidden ? { display: "none" } : undefined}>
      <iframe ref={frameRef} className={styles.editorFrame} src={initialSrc} title="Flow editor" />
    </div>
  );
}

function TemplatesTab() {
  // Imports post to the Node-RED admin API with the editor-session
  // cookie, so mint it before listing.
  const openSession = useOpenEditorSession();
  const [sessionReady, setSessionReady] = useState(false);
  const mintedOnce = useRef(false);
  useEffect(() => {
    if (mintedOnce.current) return;
    mintedOnce.current = true;
    openSession.mutateAsync().then(() => setSessionReady(true)).catch(() => setSessionReady(true));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const { data, isLoading, isError } = useAutomationTemplates(sessionReady);
  const importTemplate = useImportAutomationTemplate();
  const categories = useMemo(() => [...new Set((data ?? []).map((t) => t.category))].sort(), [data]);

  const columns: DataTableColumn<AutomationTemplateRow>[] = useMemo(
    () => [
      {
        key: "name",
        label: "Template",
        width: 180,
        minWidth: 160,
        textValue: (t) => t.name,
        sortValue: (t) => t.name.toLowerCase(),
        render: (t) => <NameCell value={t.name} />,
      },
      {
        key: "category",
        label: "Category",
        width: 110,
        choices: [
          { value: "all", label: "Any category" },
          ...categories.map((c) => ({ value: c, label: categoryLabel(c) })),
        ],
        choiceMatch: (t, v) => t.category === v,
        sortValue: (t) => t.category,
        render: (t) => <MetaCell value={categoryLabel(t.category)} />,
      },
      {
        key: "info",
        label: "What it does",
        width: 180,
        minWidth: 180,
        flex: true,
        textValue: (t) => t.info,
        render: (t) =>
          t.info ? (
            <span className={styles.templateInfo} title={t.info}>
              {t.info}
            </span>
          ) : (
            <MetaCell value={null} />
          ),
      },
      {
        key: "nodes",
        label: "Nodes",
        width: 70,
        sortValue: (t) => t.node_count,
        render: (t) => <MetaCell value={String(t.node_count)} />,
      },
      {
        key: "actions",
        label: "",
        width: 80,
        hideable: false,
        sticky: "right",
        render: (t) =>
          t.installed ? (
            <MetaCell value="Installed" />
          ) : (
            <ActionsCell>
              <RowActionButton
                onClick={() =>
                  importTemplate.mutate(t.id, {
                    onSuccess: (name) => toast.success(`Added "${name}" as a disabled flow. Enable it in the editor.`),
                  })
                }
              >
                Add
              </RowActionButton>
            </ActionsCell>
          ),
      },
    ],
    [importTemplate, categories]
  );

  if (sessionReady && isError) {
    return (
      <AsyncStateEmpty title="Templates are not reachable" description={SERVICE_DOWN_HELP} />
    );
  }
  return (
    <div className={styles.tablePane}>
      <DataTable<AutomationTemplateRow>
        tableId="automation-templates"
        columns={columns}
        rows={data ?? []}
        getRowId={(t) => t.id}
        isLoading={!sessionReady || isLoading}
        noun="template"
        topBorder
        emptyMessage="No templates found in this build."
      />
    </div>
  );
}

function FlowsTab({ onOpen }: { onOpen?: (tabId: string) => void }) {
  const { data, isLoading, isError, error, refetch } = useAutomationFlows();
  const columns: DataTableColumn<AutomationFlowRow>[] = useMemo(
    () => [
      {
        key: "label",
        label: "Flow",
        width: 160,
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
        render: (f) => (f.disabled ? <Chip tone="quiet">Disabled</Chip> : <Chip>Enabled</Chip>),
      },
      {
        key: "owner",
        label: "Acts for",
        width: 160,
        hint: {
          title: "Acts for",
          body: "The last person who deployed a change to this flow. Its actions use that person's tags, read state and AI allowance.",
          aside: "Every flow runs with the node-red service account's admin rights.",
        },
        sortValue: (f) => f.owner ?? "",
        render: (f) => <MetaCell value={f.owner} />,
      },
      {
        key: "updated",
        label: "Changed",
        width: 170,
        sortValue: (f) => f.updated_at ?? "",
        render: (f) => <DateCell value={f.updated_at} />,
      },
    ],
    []
  );
  if (isError) return <AutomationPaneError error={error} what="flows" onRetry={refetch} />;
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
        onRowClick={onOpen ? (f) => onOpen(f.tab_id) : undefined}
        emptyMessage="No flows yet. Flows deployed from the editor are listed here."
      />
    </div>
  );
}

/** Flow labels by tab id, for the tables that only carry the id. */
function useFlowLabels(): Map<string, string> {
  const { data } = useAutomationFlows();
  return useMemo(() => new Map((data ?? []).map((f) => [f.tab_id, f.label || f.tab_id])), [data]);
}

/** A flow by its label; an id with no flow in the list (deleted since) shows as the id, in mono. */
function FlowCell({ flowId, labels }: { flowId: string | null; labels: Map<string, string> }) {
  if (!flowId) return <MetaCell value={null} />;
  const label = labels.get(flowId);
  if (label) return <MetaCell value={label} />;
  return (
    <span className={styles.flowId} title={flowId}>
      {flowId}
    </span>
  );
}

function ActivityTab() {
  const { data, isLoading, isError, error, refetch } = useAutomationActivity();
  const flowLabels = useFlowLabels();
  const columns: DataTableColumn<AutomationActivityRow>[] = useMemo(
    () => [
      {
        key: "when",
        label: "When",
        width: 170,
        sortValue: (a) => a.created_at ?? "",
        render: (a) => <DateCell value={a.created_at} />,
      },
      {
        key: "name",
        label: "Action",
        width: 160,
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
          ...Object.entries(ACTIVITY_KIND_LABELS).map(([value, label]) => ({ value, label })),
        ],
        choiceMatch: (a, v) => a.kind === v,
        render: (a) => <MetaCell value={activityKindLabel(a.kind)} />,
      },
      {
        key: "flow",
        label: "Flow",
        width: 140,
        textValue: (a) => flowLabels.get(a.flow_id) ?? a.flow_id,
        render: (a) => <FlowCell flowId={a.flow_id} labels={flowLabels} />,
      },
      {
        key: "status",
        label: "Status",
        width: 110,
        choices: [
          { value: "all", label: "Any status" },
          { value: "success", label: "Success" },
          { value: "error", label: "Error" },
        ],
        choiceMatch: (a, v) => a.status === v,
        render: (a) =>
          a.status === "error" ? (
            <Chip tone="toned" tint="var(--danger)">
              Error
            </Chip>
          ) : (
            <Chip>{a.status === "success" ? "Success" : a.status}</Chip>
          ),
      },
      {
        key: "error",
        label: "Error",
        width: 240,
        textValue: (a) => a.error ?? "",
        render: (a) =>
          a.error ? (
            <span className={styles.errorCell} title={a.error}>
              {a.error}
            </span>
          ) : (
            <MetaCell value={null} />
          ),
      },
      {
        key: "duration",
        label: "Duration",
        width: 90,
        sortValue: (a) => a.duration_ms ?? 0,
        render: (a) => <MetaCell value={a.duration_ms != null ? `${a.duration_ms} ms` : null} />,
      },
    ],
    [flowLabels]
  );
  if (isError) return <AutomationPaneError error={error} what="activity" onRetry={refetch} />;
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
        emptyMessage="Nothing yet. Each IntelFeed call a flow makes is listed here."
      />
    </div>
  );
}

/** The payload as one line: short enough for a cell, whole in the cell's title. */
function payloadLine(payload: Record<string, unknown>): string {
  const text = JSON.stringify(payload ?? {});
  return text === "{}" ? "—" : text;
}

function EventsTab() {
  const { data, isLoading, isError, error, refetch } = useAutomationEvents();
  const columns: DataTableColumn<AutomationEventRow>[] = useMemo(
    () => [
      {
        key: "when",
        label: "When",
        width: 170,
        sortValue: (e) => e.id,
        render: (e) => <DateCell value={e.occurred_at} />,
      },
      {
        key: "type",
        label: "Event",
        width: 200,
        minWidth: 160,
        textValue: (e) => e.type,
        render: (e) => <NameCell value={e.type} />,
      },
      {
        key: "subject",
        label: "Subject",
        width: 160,
        textValue: (e) => `${e.subject_type ?? ""} ${e.subject_id ?? ""}`,
        render: (e) => <MetaCell value={e.subject_id ? `${e.subject_type ?? ""} ${e.subject_id}`.trim() : null} />,
      },
      {
        key: "audience",
        label: "Audience",
        width: 120,
        choices: [
          { value: "all", label: "Any audience" },
          // "all" is also an audience, so the values carry a prefix.
          ...Object.entries(AUDIENCE_LABELS).map(([a, label]) => ({ value: `aud:${a}`, label })),
        ],
        choiceMatch: (e, v) => `aud:${e.audience}` === v,
        render: (e) => <MetaCell value={AUDIENCE_LABELS[e.audience] ?? e.audience} />,
      },
      {
        key: "payload",
        label: "Payload",
        width: 280,
        flex: true,
        textValue: (e) => payloadLine(e.payload),
        render: (e) => {
          const line = payloadLine(e.payload);
          return (
            <span className={styles.payloadCell} title={line}>
              {line}
            </span>
          );
        },
      },
    ],
    []
  );
  if (isError) return <AutomationPaneError error={error} what="events" onRetry={refetch} />;
  return (
    <div className={styles.tablePane}>
      <DataTable<AutomationEventRow>
        tableId="automation-events"
        columns={columns}
        rows={data ?? []}
        getRowId={(e) => String(e.id)}
        isLoading={isLoading}
        noun="event"
        topBorder
        emptyMessage="No events yet. Events IntelFeed announces (new articles, finished jobs, alerts) appear here as they happen."
      />
    </div>
  );
}

function FilesTab() {
  const { data, isLoading, isError, error, refetch } = useAutomationFiles();
  // A pinned 290px action column covers most of a phone-width table, so it scrolls with the rest there.
  const isMobile = useIsMobile();
  const deleteFile = useDeleteAutomationFile();
  const shareFile = useShareAutomationFile();
  const flowLabels = useFlowLabels();
  const [linksFor, setLinksFor] = useState<string | null>(null);
  // Read the row from the query so the dialog shows links as they change.
  const linksFile = linksFor ? (data ?? []).find((f) => f.id === linksFor) : undefined;

  const columns: DataTableColumn<AutomationFileRow>[] = useMemo(
    () => [
      {
        key: "filename",
        label: "File",
        width: 140,
        minWidth: 140,
        flex: true,
        textValue: (f) => f.filename,
        render: (f) => <NameCell value={f.filename} />,
      },
      {
        key: "flow",
        label: "Flow",
        width: 110,
        textValue: (f) => (f.flow_id ? flowLabels.get(f.flow_id) ?? f.flow_id : ""),
        render: (f) => <FlowCell flowId={f.flow_id} labels={flowLabels} />,
      },
      {
        key: "size",
        label: "Size",
        width: 60,
        sortValue: (f) => f.size,
        render: (f) => <MetaCell value={formatBytes(f.size)} />,
      },
      {
        key: "visibility",
        label: "Shared",
        width: 85,
        render: (f) => <MetaCell value={f.visibility === "all" ? "All users" : "Owner only"} />,
      },
      {
        key: "public",
        label: "Public",
        width: 65,
        hint: { title: "Public", body: "Live public links. Anyone with one can download the file without signing in." },
        sortValue: (f) => f.links.length,
        render: (f) => <MetaCell value={f.links.length ? `${f.links.length} ${f.links.length === 1 ? "link" : "links"}` : "—"} />,
      },
      {
        key: "created",
        label: "Created",
        width: 160,
        sortValue: (f) => f.created_at ?? "",
        render: (f) => <DateCell value={f.created_at} />,
      },
      {
        key: "expires",
        label: "Expires",
        width: 120,
        sortValue: (f) => f.expires_at ?? "",
        render: (f) =>
          f.pinned || !f.expires_at ? (
            <MetaCell value={f.pinned ? "Kept" : null} />
          ) : (
            <span className={styles.expiresCell} title={formatDateTime(f.expires_at)}>
              {formatShortDateTime(f.expires_at)}
            </span>
          ),
      },
      {
        key: "actions",
        label: "",
        width: 290,
        hideable: false,
        sticky: isMobile ? undefined : "right",
        render: (f) => (
          <ActionsCell>
            <RowActionButton onClick={() => downloadFile(f)}>Download</RowActionButton>
            <RowActionButton onClick={() => setLinksFor(f.id)}>Public link</RowActionButton>
            {f.visibility !== "all" && (
              <RowActionButton
                onClick={() =>
                  shareFile.mutate({ fileId: f.id, visibility: "all" })
                }
              >
                Share
              </RowActionButton>
            )}
            <RowActionButton
              danger
              onClick={async () => {
                if (
                  await confirmDialog({
                    title: "Delete file",
                    message: `Delete ${f.filename}?`,
                    confirmLabel: "Delete",
                    destructive: true,
                  })
                ) {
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
    [deleteFile, shareFile, flowLabels, isMobile]
  );
  if (isError) return <AutomationPaneError error={error} what="files" onRetry={refetch} />;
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
      {linksFile && <PublicFileLinksModal file={linksFile} onClose={() => setLinksFor(null)} />}
    </div>
  );
}
