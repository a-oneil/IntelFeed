import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import api from "@/api/client";

/** How IntelFeed verifies a request to an inbound webhook. */
export type WebhookAuthMode = "secret" | "hmac" | "slack" | "url";

export interface InboundWebhook {
  id: string;
  name: string;
  public_id: string;
  /** Path on this server, e.g. /api/hooks/<public_id>; the sender posts here without signing in. */
  path: string;
  auth_mode: WebhookAuthMode;
  /** The header that carries the signature in hmac mode. */
  signature_header: string | null;
  enabled: boolean;
  created_by: string | null;
  created_at: string | null;
  last_received_at: string | null;
  received_count: number;
}

/** A webhook as create and rotate return it: the secret is in this one response and nowhere else. */
export interface InboundWebhookWithSecret extends InboundWebhook {
  secret: string | null;
}

export interface CreateInboundWebhookInput {
  name: string;
  auth_mode: WebhookAuthMode;
  signature_header?: string;
  /** Slack mode only: the Slack app's Signing Secret. */
  secret?: string;
}

const KEY = ["automation", "webhooks"];

export function useInboundWebhooks(enabled = true) {
  return useQuery({
    queryKey: KEY,
    enabled,
    queryFn: async () => (await api.get<InboundWebhook[]>("/automation/webhooks")).data,
    meta: { silenceToast: true },
    // The received count and last-received time change as senders post.
    refetchInterval: 30_000,
  });
}

export function useCreateInboundWebhook() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: CreateInboundWebhookInput) =>
      (await api.post<InboundWebhookWithSecret>("/automation/webhooks", body)).data,
    // The response holds the secret: drop it from the cache as soon as nothing observes it.
    gcTime: 0,
    onSuccess: () => qc.invalidateQueries({ queryKey: KEY }),
  });
}

export function useUpdateInboundWebhook() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ id, ...body }: { id: string; name?: string; enabled?: boolean }) =>
      (await api.patch<InboundWebhook>(`/automation/webhooks/${id}`, body)).data,
    onSuccess: () => qc.invalidateQueries({ queryKey: KEY }),
  });
}

export function useRotateInboundWebhookSecret() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) =>
      (await api.post<InboundWebhookWithSecret>(`/automation/webhooks/${id}/rotate`)).data,
    gcTime: 0,
    onSuccess: () => qc.invalidateQueries({ queryKey: KEY }),
  });
}

export function useDeleteInboundWebhook() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await api.delete(`/automation/webhooks/${id}`);
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: KEY }),
  });
}

/** The full address a sender posts to, for copying. */
export function webhookUrl(webhook: Pick<InboundWebhook, "path">): string {
  return `${window.location.origin}${webhook.path}`;
}
