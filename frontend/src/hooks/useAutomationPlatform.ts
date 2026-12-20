import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import api from "@/api/client";
import { useAuthStore, useIsVisitor } from "@/stores/authStore";

export interface AutomationFlowRow {
  tab_id: string;
  label: string;
  disabled: boolean;
  owner: string | null;
  updated_at: string | null;
}

export interface AutomationActivityRow {
  id: string;
  flow_id: string;
  node_id: string | null;
  kind: string;
  name: string;
  status: string;
  error: string | null;
  duration_ms: number | null;
  entry_id: string | null;
  created_at: string | null;
}

export interface AutomationFileLink {
  id: string;
  file_id: string | null;
  flow_id: string | null;
  node_id: string | null;
  /** "file": serves this one file. "slot": serves the newest file its flow node saved. */
  kind: "file" | "slot";
  /** Path on this server, e.g. /api/public/files/<token>; downloadable without signing in. */
  url: string;
  created_at: string | null;
  expires_at: string | null;
  max_downloads: number | null;
  allowed_cidrs: string[];
  download_count: number;
  last_downloaded_at: string | null;
  live: boolean;
}

export interface AutomationFileRow {
  id: string;
  flow_id: string | null;
  node_id: string | null;
  filename: string;
  content_type: string;
  size: number;
  sha256: string;
  visibility: string;
  pinned: boolean;
  owner_user_id: string | null;
  created_at: string | null;
  expires_at: string | null;
  /** Live public links that serve this file now (slot links appear on their node's newest file). */
  links: AutomationFileLink[];
}

export interface EditorRuntimeConfig {
  mode: "admins" | "all_users";
  may_open: boolean;
  /** Whether the caller may create public file links: links are on and open to this account. */
  may_create_public_links: boolean;
  /** The longest a public link may live, in days. 0 means no limit, so a link may never expire. */
  public_link_max_days: number;
}

// Every list on the Automation page shows its own error state, so a failed load raises no toast.
export function useEditorRuntimeConfig(enabled = true) {
  return useQuery({
    queryKey: ["automation", "runtime-config"],
    queryFn: async () => (await api.get<EditorRuntimeConfig>("/automation/editor/runtime-config")).data,
    meta: { silenceToast: true },
    enabled,
  });
}

/** Whether this account may open the flow editor. Links to the Automation page are shown only when it may. An admin always may, so only other signed-in accounts ask the server; for them it is false until the answer arrives. */
export function useMayOpenEditor(): boolean {
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");
  const isVisitor = useIsVisitor();
  const { data } = useEditorRuntimeConfig(!isAdmin && !isVisitor);
  return isAdmin || Boolean(data?.may_open);
}

/** Open an editor session: sets the session cookie the editor needs. Call before showing the editor; calling again replaces the session. Callers show their own error state, so a failure raises no toast. */
export function useOpenEditorSession() {
  return useMutation({
    mutationFn: async () => (await api.post<{ expires_in: number }>("/automation/editor/session")).data,
    meta: { silenceToast: true },
  });
}

export function useAutomationFlows() {
  return useQuery({
    queryKey: ["automation", "flows"],
    queryFn: async () => (await api.get<AutomationFlowRow[]>("/automation/editor/flows")).data,
    meta: { silenceToast: true },
  });
}

export function useAutomationActivity() {
  return useQuery({
    queryKey: ["automation", "activity"],
    queryFn: async () => (await api.get<AutomationActivityRow[]>("/automation/activity")).data,
    meta: { silenceToast: true },
    refetchInterval: 30_000,
  });
}

/** One outbox event, as GET /api/events/recent returns it. */
export interface AutomationEventRow {
  id: number;
  type: string;
  occurred_at: string | null;
  entry_id: string | null;
  feed_id: string | null;
  subject_type: string | null;
  subject_id: string | null;
  audience: string;
  payload: Record<string, unknown>;
}

/** The newest events IntelFeed announced, polled every few seconds for the Events tab. */
export function useAutomationEvents() {
  return useQuery({
    queryKey: ["automation", "events"],
    queryFn: async () => (await api.get<AutomationEventRow[]>("/events/recent", { params: { limit: 300 } })).data,
    meta: { silenceToast: true },
    refetchInterval: 5_000,
  });
}

export function useAutomationFiles() {
  return useQuery({
    queryKey: ["automation", "files"],
    queryFn: async () => (await api.get<AutomationFileRow[]>("/automation/files")).data,
    meta: { silenceToast: true },
  });
}

export function useDeleteAutomationFile() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (fileId: string) => {
      await api.delete(`/automation/files/${fileId}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["automation", "files"] }),
  });
}

export interface AutomationTemplateRow {
  id: string;
  name: string;
  category: string;
  info: string;
  node_count: number;
  /** True for a system flow that is already installed. */
  installed?: boolean;
}

// The templates and the import go straight to the Node-RED admin API on
// this origin, authenticated by the if_nr editor-session cookie (not the
// JWT), so these use fetch instead of the axios client. Mint the session
// first (useOpenEditorSession).

export function useAutomationTemplates(enabled: boolean) {
  return useQuery({
    queryKey: ["automation", "templates"],
    enabled,
    queryFn: async () => {
      const res = await fetch("/automation/intelfeed-examples");
      if (!res.ok) throw new Error(`Templates unavailable (${res.status})`);
      return (await res.json()) as AutomationTemplateRow[];
    },
  });
}

/** Add a template as a new, disabled flow tab owned by the current user. */
export function useImportAutomationTemplate() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (templateId: string) => {
      const res = await fetch(`/automation/intelfeed-examples/flow?id=${encodeURIComponent(templateId)}`);
      if (!res.ok) throw new Error(`Template unavailable (${res.status})`);
      const tpl = (await res.json()) as { name: string; info: string; nodes: unknown[]; env?: unknown[] };
      const posted = await fetch("/automation/flow", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Node-RED-API-Version": "v2" },
        // env carries the template's flow variables (API keys the user fills in).
        body: JSON.stringify({ label: tpl.name, info: tpl.info, disabled: true, nodes: tpl.nodes, env: tpl.env ?? [] }),
      });
      if (!posted.ok) throw new Error(`Import failed (${posted.status})`);
      return tpl.name;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["automation", "flows"] }),
  });
}

export function useShareAutomationFile() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ fileId, visibility }: { fileId: string; visibility: string }) => {
      await api.patch(`/automation/files/${fileId}`, { visibility });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["automation", "files"] }),
  });
}

export interface CreateFileLinkInput {
  file_id?: string;
  flow_id?: string;
  node_id?: string;
  /** Days until it stops working; 0 = never (only when the server allows it). */
  expires_in_days?: number;
  max_downloads?: number;
  allowed_cidrs?: string[];
}

export function useCreateFileLink() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: CreateFileLinkInput) =>
      (await api.post<AutomationFileLink>("/automation/links", body)).data,
    // The links dialog shows the refusal beside its form.
    meta: { silenceToast: true },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["automation", "files"] }),
  });
}

export function useRevokeFileLink() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (linkId: string) => {
      await api.delete(`/automation/links/${linkId}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["automation", "files"] }),
  });
}

/** The full address of a public link, for copying. */
export function publicLinkUrl(link: AutomationFileLink): string {
  return `${window.location.origin}${link.url}`;
}
