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

export function useShareAutomationFile() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ fileId, visibility }: { fileId: string; visibility: string }) => {
      await api.patch(`/automation/files/${fileId}`, { visibility });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["automation", "files"] }),
  });
}
