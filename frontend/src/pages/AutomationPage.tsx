import { useEffect, useMemo, useRef, useState } from "react";
import api from "@/api/client";
import { IconActivity, IconExternalLink, IconFolder, IconList, IconSitemap, IconTemplate } from "@tabler/icons-react";
import { toast } from "sonner";
import { Chip, Hint, MobileNavSheet, RailToggle } from "@/components/primitives";
import { ResizeHandle } from "@/components/ResizeHandle";
import { useAppSidebarAutoCollapse } from "@/hooks/useAppSidebarAutoCollapse";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useRailWidth } from "@/hooks/useRailWidth";
import { useCollapsiblePane } from "@/hooks/usePaneMotion";
import { useUIStore } from "@/stores/uiStore";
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
  useAutomationTemplates,
  useDeleteAutomationFile,
  useEditorRuntimeConfig,
  useImportAutomationTemplate,
  useOpenEditorSession,
  useShareAutomationFile,
  type AutomationActivityRow,
  type AutomationFileRow,
  type AutomationFlowRow,
  type AutomationTemplateRow,
} from "@/hooks/useAutomationPlatform";
import styles from "./AutomationPage.module.css";

type Tab = "editor" | "templates" | "flows" | "activity" | "files";

// The editor session outlives the iframe, but refreshing it while the page
// is open keeps the cookie from expiring under a long editing session.
const SESSION_REFRESH_MS = 10 * 60 * 1000;

// The app theme tokens pushed into the editor iframe as --if-* variables;
// the editor theme CSS (node-red/packages/node-red-intelfeed/theme/) reads
// them, so the embedded editor follows the user's actual theme.
const THEME_TOKENS = [
  "bg-primary",
  "bg-secondary",
  "bg-tertiary",
  "bg-hover",
  "border",
  "text-primary",
  "text-secondary",
  "text-muted",
  "accent",
  "accent-hover",
  "accent-text",
] as const;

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

function pushThemeIntoEditor(frame: HTMLIFrameElement) {
  // Same origin (the dev proxy / prod nginx serve /automation/ on the
  // site's own origin), so the document is reachable; a cross-origin
  // frame would just return null and keep the CSS fallbacks.
  let doc: Document | null = null;
  try {
    doc = frame.contentDocument;
  } catch {
    return;
  }
  if (!doc?.documentElement) return;
  const tokens = getComputedStyle(document.documentElement);
  for (const name of THEME_TOKENS) {
    const value = tokens.getPropertyValue(`--${name}`).trim();
    if (value) doc.documentElement.style.setProperty(`--if-${name}`, value);
  }
  // The IntelFeed node icon is a white SVG drawn as an <image>, so CSS
  // can't fill it. The app's own mark is accent-colored (BrandButton's
  // brandLogo), so an feColorMatrix filter injected into the editor
  // document floods the mark's opaque pixels with the accent.
  const accent = parseColor(tokens.getPropertyValue("--accent").trim());
  if (accent && doc.body) {
    const svgNS = "http://www.w3.org/2000/svg";
    let matrix = doc.querySelector("#if-icon-tint feColorMatrix");
    if (!matrix) {
      const svg = doc.createElementNS(svgNS, "svg");
      svg.setAttribute("width", "0");
      svg.setAttribute("height", "0");
      svg.setAttribute("aria-hidden", "true");
      svg.style.position = "absolute";
      const filter = doc.createElementNS(svgNS, "filter");
      filter.id = "if-icon-tint";
      // Filters default to linearRGB, which gamma-shifts the constants
      // below off the real accent.
      filter.setAttribute("color-interpolation-filters", "sRGB");
      matrix = doc.createElementNS(svgNS, "feColorMatrix");
      filter.appendChild(matrix);
      svg.appendChild(filter);
      doc.body.appendChild(svg);
    }
    const [r, g, b] = accent;
    matrix.setAttribute("type", "matrix");
    matrix.setAttribute(
      "values",
      `0 0 0 0 ${r} 0 0 0 0 ${g} 0 0 0 0 ${b} 0 0 0 1 0`
    );
    doc.documentElement.style.setProperty("--if-node-icon-filter", "url(#if-icon-tint)");
  }
}

/** Resolve any CSS color to 0-1 rgb via the browser. */
function parseColor(color: string): [number, number, number] | null {
  const probe = document.createElement("span");
  probe.style.color = color;
  document.body.appendChild(probe);
  const m = getComputedStyle(probe).color.match(/\d+(\.\d+)?/g);
  probe.remove();
  if (!m || m.length < 3) return null;
  return [Number(m[0]) / 255, Number(m[1]) / 255, Number(m[2]) / 255];
}

const NAV: { key: Tab; label: string; icon: typeof IconSitemap }[] = [
  { key: "editor", label: "Editor", icon: IconSitemap },
  { key: "templates", label: "Templates", icon: IconTemplate },
  { key: "flows", label: "Flows", icon: IconList },
  { key: "activity", label: "Activity", icon: IconActivity },
  { key: "files", label: "Files", icon: IconFolder },
];

export function AutomationPage() {
  // Like Settings and Documentation: the app sidebar collapses so the automation rail and editor get the width.
  useAppSidebarAutoCollapse();
  // The editor needs a desktop-sized canvas; phones get the three tables.
  const isMobile = useIsMobile();
  const [tab, setTab] = useState<Tab>(isMobile ? "flows" : "editor");
  // The tab the editor opens on, when a row in the Flows list was clicked.
  const [openFlowId, setOpenFlowId] = useState<string | null>(null);
  const openFlow = (tabId: string) => {
    if (isMobile) {
      window.open(`/automation/#flow/${encodeURIComponent(tabId)}`, "_blank", "noreferrer");
      return;
    }
    setOpenFlowId(tabId);
    setTab("editor");
  };
  const { data: config, isLoading: configLoading } = useEditorRuntimeConfig();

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

  const navContent = (
    <>
      <h1 className={styles.navTitle}>Automation</h1>
      <ul className={styles.navList}>
        {items.map(({ key, label, icon: Icon }) => (
          <li key={key}>
            <button
              className={tab === key ? styles.navItemActive : styles.navItem}
              onClick={() => {
                if (key === "editor") setOpenFlowId(null);
                setTab(key);
              }}
            >
              <Icon size={14} stroke={1.75} className={styles.navIcon} aria-hidden />
              <span>{label}</span>
            </button>
          </li>
        ))}
      </ul>
      {!isMobile && (
        <div className={styles.navFooter}>
          <Hint title="Open the editor in a new tab">
            <a className={styles.popOut} href="/automation/" target="_blank" rel="noreferrer">
              <IconExternalLink size={14} stroke={1.75} aria-hidden />
              Pop out
            </a>
          </Hint>
        </div>
      )}
    </>
  );

  const content = (
    <>
      {tab === "editor" && !isMobile &&
        (configLoading ? (
          <AsyncStateLoading label="Checking editor access" />
        ) : config?.may_open ? (
          <EditorTab flowId={openFlowId} />
        ) : (
          <AsyncStateEmpty
            title="The flow editor is admin-only on this instance"
            description="An admin can open it to every account under Settings > Users > Flow Editor Access."
          />
        ))}
      {tab === "templates" &&
        (configLoading ? (
          <AsyncStateLoading label="Checking editor access" />
        ) : config?.may_open ? (
          <TemplatesTab />
        ) : (
          <AsyncStateEmpty
            title="The flow editor is admin-only on this instance"
            description="Adding a template deploys a flow, so it needs editor access. An admin can open it to every account under Settings > Users > Flow Editor Access."
          />
        ))}
      {tab === "flows" && <FlowsTab onOpen={openFlow} />}
      {tab === "activity" && <ActivityTab />}
      {tab === "files" && <FilesTab />}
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

function EditorTab({ flowId }: { flowId: string | null }) {
  const openSession = useOpenEditorSession();
  const [ready, setReady] = useState(false);
  const [failed, setFailed] = useState(false);
  const mintedOnce = useRef(false);
  const frameRef = useRef<HTMLIFrameElement | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);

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

  // Keep the editor on the app theme: push the tokens in when the frame
  // loads and again whenever applyTheme() rewrites the root variables.
  useEffect(() => {
    if (!ready) return;
    const push = () => frameRef.current && pushThemeIntoEditor(frameRef.current);
    const observer = new MutationObserver(push);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["style"] });
    return () => observer.disconnect();
  }, [ready]);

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

  if (failed) {
    return (
      <AsyncStateEmpty
        title="The editor is not reachable"
        description="The node-red service may be down, or its token not set up yet. docs/automation.md covers setting it up."
      />
    );
  }
  if (!ready) return <AsyncStateLoading label="Opening the editor" />;
  return (
    <div ref={wrapRef} className={styles.editorWrap}>
      <iframe
        ref={frameRef}
        className={styles.editorFrame}
        src={flowId ? `/automation/#flow/${encodeURIComponent(flowId)}` : "/automation/"}
        title="Flow editor"
        onLoad={() => frameRef.current && pushThemeIntoEditor(frameRef.current)}
      />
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
          ...["ai", "alerting", "detection", "enrichment", "integration", "intelligence", "noise", "ops", "reporting", "signals", "system", "triage", "workflow"].map(
            (c) => ({ value: c, label: c })
          ),
        ],
        choiceMatch: (t, v) => t.category === v,
        sortValue: (t) => t.category,
        render: (t) => <MetaCell value={t.category} />,
      },
      {
        key: "info",
        label: "What it does",
        width: 180,
        minWidth: 180,
        flex: true,
        textValue: (t) => t.info,
        render: (t) => (
          <span className={styles.templateInfo} title={t.info}>
            {t.info || "—"}
          </span>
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
        render: (t) => (
          <ActionsCell>
            <RowActionButton
              onClick={() =>
                importTemplate.mutate(t.id, {
                  onSuccess: (name) => toast.success(`Added "${name}" as a disabled flow. Enable it in the editor.`),
                  onError: (err) => toast.error(err instanceof Error ? err.message : "Import failed"),
                })
              }
            >
              Add
            </RowActionButton>
          </ActionsCell>
        ),
      },
    ],
    [importTemplate]
  );

  if (sessionReady && isError) {
    return (
      <AsyncStateEmpty
        title="Templates are not reachable"
        description="The node-red service may be down, or its token not set up yet. docs/automation.md covers setting it up."
      />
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

function FlowsTab({ onOpen }: { onOpen: (tabId: string) => void }) {
  const { data, isLoading } = useAutomationFlows();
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
        onRowClick={(f) => onOpen(f.tab_id)}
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
        width: 110,
        sortValue: (a) => a.created_at ?? "",
        render: (a) => <MetaCell value={a.created_at ? formatRelative(a.created_at) : "—"} />,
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
          ...["tool", "ai_run", "webhook", "email", "file"].map((k) => ({ value: k, label: k })),
        ],
        choiceMatch: (a, v) => a.kind === v,
        render: (a) => <MetaCell value={a.kind} />,
      },
      {
        key: "flow",
        label: "Flow",
        width: 120,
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
        width: 160,
        minWidth: 160,
        flex: true,
        textValue: (f) => f.filename,
        render: (f) => <NameCell value={f.filename} />,
      },
      {
        key: "flow",
        label: "Flow",
        width: 100,
        render: (f) => <MetaCell value={f.flow_id ?? "—"} />,
      },
      {
        key: "size",
        label: "Size",
        width: 70,
        sortValue: (f) => f.size,
        render: (f) => <MetaCell value={compactCount(f.size)} />,
      },
      {
        key: "visibility",
        label: "Shared",
        width: 90,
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
        width: 100,
        sortValue: (f) => f.expires_at ?? "",
        render: (f) => <MetaCell value={f.pinned ? "kept" : f.expires_at ? formatRelative(f.expires_at) : "—"} />,
      },
      {
        key: "actions",
        label: "",
        width: 220,
        hideable: false,
        sticky: "right",
        render: (f) => (
          <ActionsCell>
            <RowActionButton onClick={() => downloadFile(f)}>Download</RowActionButton>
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
