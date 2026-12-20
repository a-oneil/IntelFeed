import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { useUIStore } from "@/stores/uiStore";
import { chooseOption } from "@/test/select";
import type { InboundWebhook } from "@/hooks/useInboundWebhooks";

// jsdom gives the scroller no height, so the real virtualizer renders no rows. Hand back every row.
vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({ count, getItemKey }: { count: number; getItemKey: (i: number) => string }) => ({
    getVirtualItems: () =>
      Array.from({ length: count }, (_, index) => ({ index, key: getItemKey(index), start: index * 34, size: 34 })),
    getTotalSize: () => count * 34,
    scrollToIndex: vi.fn(),
    measureElement: vi.fn(),
    measure: vi.fn(),
  }),
}));

vi.mock("@/hooks/useMediaQuery", () => ({
  useIsMobile: () => false,
  useIsTablet: () => false,
  useHoverCards: () => false,
  useMediaQuery: () => false,
}));

vi.mock("@/hooks/useFocusTrap", () => ({ useFocusTrap: () => ({ current: null }) }));

let rows: InboundWebhook[] = [];
// The list request's failure, when a test sets one.
let listError: unknown = null;
const createWebhook = vi.fn();
const updateWebhook = vi.fn();
const rotateSecret = vi.fn();
const deleteWebhook = vi.fn();

vi.mock("@/hooks/useInboundWebhooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/useInboundWebhooks")>()),
  useInboundWebhooks: () => ({ data: listError ? undefined : rows, isLoading: false, isError: !!listError, error: listError }),
  useCreateInboundWebhook: () => ({ mutateAsync: createWebhook, isPending: false }),
  useUpdateInboundWebhook: () => ({ mutate: updateWebhook }),
  useRotateInboundWebhookSecret: () => ({ mutate: rotateSecret, reset: vi.fn() }),
  useDeleteInboundWebhook: () => ({ mutate: deleteWebhook }),
}));

import { WebhooksTab } from "../WebhooksTab";

function webhook(overrides: Partial<InboundWebhook> = {}): InboundWebhook {
  return {
    id: "w1",
    name: "github-push",
    public_id: "abc123",
    path: "/api/hooks/abc123",
    auth_mode: "hmac",
    signature_header: "X-Hub-Signature-256",
    enabled: true,
    created_by: "admin",
    created_at: "2026-12-01T10:00:00Z",
    last_received_at: null,
    received_count: 7,
    ...overrides,
  };
}

describe("WebhooksTab", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useUIStore.setState({ tables: {} });
    rows = [];
    listError = null;
  });

  it("lists webhooks with their full URL, verification and state", () => {
    rows = [
      webhook(),
      webhook({ id: "w2", name: "slack-rfi", public_id: "def456", path: "/api/hooks/def456", auth_mode: "slack", enabled: false }),
    ];
    render(<WebhooksTab />);

    expect(screen.getByText("github-push")).toBeInTheDocument();
    expect(screen.getByText(`${window.location.origin}/api/hooks/abc123`)).toBeInTheDocument();
    expect(screen.getByText("HMAC signature")).toBeInTheDocument();
    expect(screen.getByText("Slack signing")).toBeInTheDocument();
    expect(screen.getByText("Enabled")).toBeInTheDocument();
    expect(screen.getByText("Disabled")).toBeInTheDocument();
    expect(screen.getByLabelText("Copy URL of github-push")).toBeInTheDocument();
    // A Slack signing secret belongs to the Slack app, so only the HMAC row can rotate.
    expect(screen.getAllByRole("button", { name: "Rotate secret" })).toHaveLength(1);
  });

  it("toggles a webhook from its row", async () => {
    rows = [webhook()];
    render(<WebhooksTab />);
    await userEvent.click(screen.getByRole("button", { name: "Disable" }));
    expect(updateWebhook).toHaveBeenCalledWith({ id: "w1", enabled: false });
  });

  it("shows the empty state when there are no webhooks", () => {
    render(<WebhooksTab />);
    expect(screen.getByText(/No webhooks yet/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "New webhook" })).toBeInTheDocument();
  });

  it("explains the block when the server refuses the list for lack of editor access", () => {
    listError = { response: { status: 403 } };
    render(<WebhooksTab />);
    expect(screen.getByText("The flow editor is admin-only on this instance")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New webhook" })).not.toBeInTheDocument();
  });

  it("creates a webhook and shows its secret once", async () => {
    const user = userEvent.setup();
    createWebhook.mockResolvedValue({ ...webhook({ id: "w9", name: "siem", auth_mode: "secret", signature_header: null }), secret: "s3cr3t-value" });
    render(<WebhooksTab />);

    await user.click(screen.getByRole("button", { name: "New webhook" }));
    const form = screen.getByRole("dialog");
    await user.type(within(form).getByLabelText("Name"), "siem");
    await user.click(within(form).getByRole("button", { name: "Create webhook" }));

    await waitFor(() => expect(createWebhook).toHaveBeenCalledWith({ name: "siem", auth_mode: "secret" }));
    const reveal = await screen.findByRole("dialog", { name: "Webhook created" });
    expect(within(reveal).getByText("s3cr3t-value")).toBeInTheDocument();
    expect(within(reveal).getByText(`${window.location.origin}/api/hooks/abc123`)).toBeInTheDocument();
    expect(within(reveal).getByText("This secret is shown once.")).toBeInTheDocument();

    // The secret can't be shown again, so Escape does not close the dialog.
    await user.keyboard("{Escape}");
    expect(within(reveal).getByText("s3cr3t-value")).toBeInTheDocument();

    await user.click(within(reveal).getByRole("button", { name: "Done" }));
    expect(screen.queryByText("s3cr3t-value")).not.toBeInTheDocument();
  });

  it("sends the signature header for HMAC and the pasted secret for Slack", async () => {
    const user = userEvent.setup();
    createWebhook.mockResolvedValue({ ...webhook({ auth_mode: "slack" }), secret: null });
    render(<WebhooksTab />);

    await user.click(screen.getByRole("button", { name: "New webhook" }));
    const form = screen.getByRole("dialog");
    await user.type(within(form).getByLabelText("Name"), "slack-rfi");

    chooseOption(within(form).getByRole("combobox"), "hmac");
    expect(within(form).getByLabelText("Signature header")).toHaveValue("X-Hub-Signature-256");

    chooseOption(within(form).getByRole("combobox"), "slack");
    const create = within(form).getByRole("button", { name: "Create webhook" });
    expect(create).toBeDisabled();
    fireEvent.change(within(form).getByLabelText("Signing secret"), { target: { value: "slack-signing-secret" } });
    await user.click(create);

    await waitFor(() =>
      expect(createWebhook).toHaveBeenCalledWith({ name: "slack-rfi", auth_mode: "slack", secret: "slack-signing-secret" })
    );
    // Slack mode returns no secret: the dialog shows the URL only.
    const reveal = await screen.findByRole("dialog", { name: "Webhook created" });
    expect(within(reveal).queryByText("This secret is shown once.")).not.toBeInTheDocument();
  });
});
