import { useMutation, useQuery } from "@tanstack/react-query";

import api from "@/api/client";

/** A CLI provider type, such as "claude_code". The backend's registry (app/ai/cli_registry.py) lists them. */
export type CliType = string;

/** One setting on a CLI's Configure panel, stored in the provider's config under `key`. */
export interface CliSettingField {
  key: string;
  label: string;
  help: string;
  placeholder: string;
  kind: "int" | "float" | "text";
}

/** One CLI IntelFeed can run, from GET /ai/cli-sign-in/clis. */
export interface CliInfo {
  type: CliType;
  label: string;
  /** The name a newly added provider row gets. */
  provider_name: string;
  description: string;
  /** Whether AI_CLI_PROVIDERS turns it on: only then can it be added and signed in to. */
  enabled: boolean;
  settings: CliSettingField[];
  sign_in: { subtitle: string; link: string; account: string; starting: string } | null;
}

/** Every CLI IntelFeed can run (admins only). */
export function useClis() {
  return useQuery({
    queryKey: ["cli-sign-in-clis"],
    queryFn: async () => {
      const { data } = await api.get<CliInfo[]>("/ai/cli-sign-in/clis");
      return data;
    },
    staleTime: 5 * 60 * 1000,
  });
}

/** The words on a CLI's sign-in card and dialog. */
export function useCliSignInText(cli: CliType) {
  const { data: clis } = useClis();
  const info = clis?.find((c) => c.type === cli);
  const label = info?.label ?? "CLI";
  return {
    title: `${label} sign-in`,
    signedIn: `${label} signed in`,
    subtitle: info?.sign_in?.subtitle ?? "",
    link: info?.sign_in?.link ?? "Open the sign-in page",
    account: info?.sign_in?.account ?? "and sign in.",
    starting: info?.sign_in?.starting ?? "Contacting the AI worker…",
  };
}

/** A CLI's sign-in status (GET /ai/cli-sign-in/status). */
export interface CliSignInStatus {
  /** "disabled" when AI_CLI_PROVIDERS doesn't turn this CLI on. */
  state?: "known" | "unknown" | "disabled";
  /** agy only: whether the binary is in its volume yet (it installs on first sign-in or use). */
  installed?: boolean;
  exists?: boolean;
  valid?: boolean;
  /** When the login lapses (the refresh token's expiry, ms), about a month out. */
  expires_at?: number | null;
  expires_at_iso?: string | null;
  /** The access token's expiry (ms). The CLI renews it on its next run, so it needs no sign-in. */
  access_token_expires_at?: number | null;
  subscription_type?: string | null;
  scopes?: string[] | null;
  checked_at?: string | null;
  message?: string;
}

/** A sign-in in progress (GET /ai/cli-sign-in/session/{id}). */
export interface CliSignInSession {
  state:
    | "starting"
    | "awaiting_code"
    | "exchanging"
    | "success"
    | "error"
    | "timeout"
    | "cancelled"
    | "expired";
  url?: string;
  message?: string;
  expires_at_iso?: string;
  subscription_type?: string;
  transcript_tail?: string;
}

const TERMINAL_STATES = ["success", "error", "timeout", "cancelled", "expired"];

export function isTerminalSignInState(state: string | undefined): boolean {
  return !!state && TERMINAL_STATES.includes(state);
}

export function useCliSignInStatus(opts: { enabled?: boolean; cli: CliType }) {
  const cli = opts.cli;
  return useQuery({
    queryKey: ["cli-sign-in-status", cli],
    queryFn: async () => {
      const { data } = await api.get<CliSignInStatus>("/ai/cli-sign-in/status", { params: { cli } });
      return data;
    },
    staleTime: 60 * 1000,
    enabled: opts.enabled ?? true,
  });
}

export function useStartCliSignIn(cli: CliType) {
  return useMutation({
    mutationFn: async () => {
      const { data } = await api.post<{ session_id: string }>("/ai/cli-sign-in/start", null, { params: { cli } });
      return data;
    },
  });
}

/** Polls a sign-in until it finishes. */
export function useCliSignInSession(sessionId: string | null) {
  return useQuery({
    queryKey: ["cli-sign-in-session", sessionId],
    enabled: !!sessionId,
    queryFn: async () => {
      const { data } = await api.get<CliSignInSession>(`/ai/cli-sign-in/session/${sessionId}`);
      return data;
    },
    refetchInterval: (query) => (isTerminalSignInState(query.state.data?.state) ? false : 2500),
    retry: false,
  });
}

export function useSubmitCliSignInCode() {
  return useMutation({
    mutationFn: async ({ sessionId, code }: { sessionId: string; code: string }) => {
      await api.post(`/ai/cli-sign-in/session/${sessionId}/code`, { code });
    },
  });
}

export function useCancelCliSignIn() {
  return useMutation({
    mutationFn: async (sessionId: string) => {
      await api.post(`/ai/cli-sign-in/session/${sessionId}/cancel`);
    },
  });
}
