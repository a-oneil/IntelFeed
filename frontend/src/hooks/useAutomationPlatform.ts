import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import api from "@/api/client";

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

export interface AutomationFileRow {
  id: string;
  flow_id: string | null;
  filename: string;
  content_type: string;
  size: number;
  sha256: string;
  visibility: string;
  pinned: boolean;
  owner_user_id: string | null;
  created_at: string | null;
  expires_at: string | null;
}

export interface EditorRuntimeConfig {
  mode: "admins" | "all_users";
  may_open: boolean;
}

export function useEditorRuntimeConfig() {
  return useQuery({
    queryKey: ["automation", "runtime-config"],
    queryFn: async () => (await api.get<EditorRuntimeConfig>("/automation/editor/runtime-config")).data,
  });
}

/** Mint (or refresh) the editor session cookie; call before showing the iframe. */
export function useOpenEditorSession() {
  return useMutation({
    mutationFn: async () => (await api.post<{ expires_in: number }>("/automation/editor/session")).data,
  });
}

export function useAutomationFlows() {
  return useQuery({
    queryKey: ["automation", "flows"],
    queryFn: async () => (await api.get<AutomationFlowRow[]>("/automation/editor/flows")).data,
  });
}

export function useAutomationActivity() {
  return useQuery({
    queryKey: ["automation", "activity"],
    queryFn: async () => (await api.get<AutomationActivityRow[]>("/automation/activity")).data,
    refetchInterval: 30_000,
  });
}

export function useAutomationFiles() {
  return useQuery({
    queryKey: ["automation", "files"],
    queryFn: async () => (await api.get<AutomationFileRow[]>("/automation/files")).data,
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
      const tpl = (await res.json()) as { name: string; info: string; nodes: unknown[] };
      const posted = await fetch("/automation/flow", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Node-RED-API-Version": "v2" },
        body: JSON.stringify({ label: tpl.name, info: tpl.info, disabled: true, nodes: tpl.nodes }),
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
