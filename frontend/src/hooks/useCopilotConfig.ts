import { useQuery } from "@tanstack/react-query";

import api from "@/api/client";

/** Which provider the copilot task is assigned to (from GET /copilot/config). */
export interface CopilotConfig {
  configured: boolean;
  provider_type: string | null;
  provider_name: string | null;
  /** A CLI provider: the dock shows its sign-in banner when it is signed out. */
  runs_cli?: boolean;
  /** Tools shown directly when the assignment sets no agent_tools; the rest stay reachable via find_tools/call_tool. */
  default_tools?: string[];
  /** Writes the "Skip Confirm for" setting may name: never admin-only tools or deletes. */
  auto_approvable_tools?: string[];
  /** The assignment's effective tool allowlist (override or default), or null when the provider is unrestricted. Used to hide "/" commands in the dock whose backing tool isn't currently enabled. */
  enabled_tools?: string[] | null;
  /** Whose provider answers: a personal key ("user") or the instance's ("site"). */
  source?: "site" | "user" | null;
  model?: string | null;
  /** False on a provider with tool calling turned off. */
  supports_tools?: boolean;
  /** Set when the person has a key that can't answer and the instance's provider took over. */
  fallback_reason?: string | null;
  /** Set when the policy refuses the turn; the dock shows what to fix. */
  refused?: { reason: string; message: string } | null;
}

/** Which provider answers the copilot, so the dock knows whether a CLI sign-in banner is relevant. */
export function useCopilotConfig() {
  return useQuery({
    queryKey: ["copilot-config"],
    queryFn: async () => {
      const { data } = await api.get<CopilotConfig>("/ai/copilot/config");
      return data;
    },
    staleTime: 5 * 60 * 1000,
  });
}
