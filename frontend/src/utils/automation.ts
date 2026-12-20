/** What a flow did in one activity row, by the row's `kind`. */
export const ACTIVITY_KIND_LABELS: Record<string, string> = {
  tool: "Tool call",
  ai_run: "AI run",
  webhook: "Webhook",
  email: "Email",
  file: "File",
};

export function activityKindLabel(kind: string): string {
  return ACTIVITY_KIND_LABELS[kind] ?? kind;
}

/** One wording for an account without flow editor access, shared by every Automation pane and the dashboard widget. */
export const EDITOR_ACCESS_TITLE = "The flow editor is admin-only on this instance";
export const EDITOR_ACCESS_HELP = "An admin can open it to every account under Settings > Users > Flow Editor Access.";

/** True when the server refused the request for lack of access (HTTP 403). */
export function isForbidden(err: unknown): boolean {
  return (err as { response?: { status?: number } } | null)?.response?.status === 403;
}
