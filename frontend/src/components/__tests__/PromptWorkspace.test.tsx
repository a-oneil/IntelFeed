import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import userEvent from "@testing-library/user-event";
import { chooseOption } from "@/test/select";

const mockUpdateTaskMutate = vi.fn();
const mockUpsertAssignmentMutate = vi.fn();
const mockUpsertAssignmentAsync = vi.fn(() => Promise.resolve({}));
const mockUpdateJob = vi.fn(() => Promise.resolve({}));
const mockBulk = vi.fn((items: { task_id: string; is_enabled?: boolean }[]) =>
  Promise.resolve({ updated: items.map((i) => ({ task_id: i.task_id, is_enabled: i.is_enabled ?? true })), skipped: [] }),
);

const tasks = [
  {
    id: "t-analysis",
    name: "threat_assessment",
    display_name: "Threat Assessment",
    description: "Assess threat level for a single article.",
    category: "analysis",
    is_system: true,
    requires_tools: false,
    is_deprecated: false,
    show_in_entry_actions: true,
    show_in_entity_actions: true,
    entry_action_order: 0,
    variables: [],
    output_schema: { type: "object", properties: { rating: { type: "string" } } },
    output_schema_override: null,
    created_at: "2026-01-01",
  },
  {
    id: "t-generation",
    name: "detection_rules",
    display_name: "Detection Rules",
    description: "Generate detection rules.",
    category: "generation",
    is_system: true,
    requires_tools: false,
    is_deprecated: false,
    show_in_entry_actions: false,
    show_in_entity_actions: false,
    entry_action_order: null,
    variables: [],
    output_schema: { type: "object", properties: { rules: { type: "array" } } },
    output_schema_override: null,
    created_at: "2026-01-01",
  },
  {
    id: "t-custom",
    name: "my_custom",
    display_name: "My Custom Task",
    description: null,
    category: "custom",
    is_system: false,
    requires_tools: false,
    is_deprecated: false,
    show_in_entry_actions: true,
    show_in_entity_actions: true,
    entry_action_order: null,
    variables: [],
    output_schema: null,
    output_schema_override: null,
    created_at: "2026-01-01",
  },
];

const providers = [
  {
    id: "prov-1",
    name: "ollama",
    provider_type: "ollama",
    models: ["qwen3:14b"],
    is_active: true,
    supports_tools: false,
    config: { num_ctx_max: 8192 },
  },
];

const activePrompt = {
  id: "p2",
  task_id: "t-analysis",
  created_by: "user-1",
  name: "Threat assessment — sector focus",
  template_text: "Assess {{ entry.title }}\nline two",
  system_text: "You are an analyst.",
  variables: [],
  is_active: true,
  version: 2,
  created_at: "2026-08-10",
};

const historyVersions = [
  activePrompt,
  {
    ...activePrompt,
    id: "p1",
    created_by: null,
    name: "System default",
    template_text: "Assess {{ entry.title }}\nold line",
    is_active: false,
    version: 1,
  },
];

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

vi.mock("@/hooks/useAI", () => ({
  useAITasks: vi.fn(() => ({ data: tasks, isLoading: false })),
  useAIProviders: vi.fn(() => ({ data: providers })),
  useAllTaskAssignments: vi.fn(() => ({
    data: {
      "t-analysis": {
        id: "a1",
        task_id: "t-analysis",
        provider_id: "prov-1",
        model_name: "qwen3:14b",
        is_enabled: true,
        config: {},
        created_by: null,
      },
    },
  })),
  useUpsertTaskAssignment: vi.fn(() => ({ mutate: mockUpsertAssignmentMutate, mutateAsync: mockUpsertAssignmentAsync })),
  useCreateAITask: vi.fn(() => ({ mutateAsync: vi.fn(), isPending: false })),
  useUpdateAITask: vi.fn(() => ({ mutate: mockUpdateTaskMutate, isPending: false })),
  useDeleteAITask: vi.fn(() => ({ mutate: vi.fn() })),
  useActivePrompt: vi.fn(() => ({ data: activePrompt, isLoading: false })),
  useUpdatePrompt: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
  useResetPrompt: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
  usePromptHistory: vi.fn(() => ({ data: historyVersions })),
  usePromptPreview: vi.fn(() => ({ mutate: vi.fn(), isPending: false, data: undefined })),
  useRunAIOnEntry: vi.fn(() => ({ mutateAsync: vi.fn(), isPending: false })),
  usePromptBenchEntries: vi.fn(() => ({
    data: [{ id: "e1", title: "Scattered Spider pivots to ESXi" }],
  })),
  useAgentTools: vi.fn(() => ({ data: [], isLoading: false })),
  useTaskUsage: vi.fn(() => ({
    data: { "t-analysis": { task_id: "t-analysis", runs_30d: 12, failed_30d: 1, cost_30d: 0.42, last_run_at: null, last_failed: false, last_error: null, prompt_version: 2, prompt_custom: true } },
  })),
  useGroupRoutes: vi.fn(() => ({ data: {} })),
  useSetGroupRoute: vi.fn(() => ({ mutateAsync: vi.fn(() => Promise.resolve({})) })),
  useBulkAssignments: vi.fn(() => ({ mutateAsync: mockBulk })),
}));

// AgentToolsRow reads the copilot config; without this mock the real hook runs and throws because there is no QueryClientProvider.
vi.mock("@/hooks/useCopilotConfig", () => ({
  useCopilotConfig: vi.fn(() => ({ data: undefined, isLoading: false })),
}));

vi.mock("@/hooks/useJobSchedules", () => ({
  useJobSchedules: vi.fn(() => ({ data: { jobs: [], categories: {}, category_order: [] } })),
  useUpdateJobSchedule: vi.fn(() => ({ mutateAsync: mockUpdateJob })),
  useRunJobNow: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
  useResetJobSchedule: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
}));

vi.mock("@/hooks/useUndoableDelete", () => ({
  useUndoableDelete: vi.fn(() => vi.fn()),
}));

import PromptWorkspace from "../PromptWorkspace";
import { useUIStore } from "@/stores/uiStore";

beforeEach(() => {
  vi.clearAllMocks();
  // DataTable saves each table's filters and layout; start every test from none.
  useUIStore.setState({ tables: {} });
});

function renderWorkspace() {
  return render(<PromptWorkspace />, { wrapper: MemoryRouter });
}

async function openPrompt(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(screen.getByText(name));
}

describe("PromptWorkspace", () => {
  it("lists every prompt with its group, where it runs and its last 30 days", () => {
    renderWorkspace();
    expect(screen.getAllByText("When someone clicks").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Your prompts").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("Threat Assessment")).toBeDefined();
    expect(screen.getByText("12")).toBeDefined();
    expect(screen.getByText("$0.42")).toBeDefined();
    // Threat Assessment runs on its group's model; the other two have none.
    expect(screen.getAllByText("Group's choice").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Not assigned").length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText(/Article actions #1/).length).toBeGreaterThanOrEqual(1);
  });

  it("opens a prompt in place of the list and goes back", async () => {
    const user = userEvent.setup();
    renderWorkspace();
    await openPrompt(user, "Threat Assessment");
    expect(screen.getByRole("tab", { name: "Prompt" })).toBeDefined();
    expect(screen.getByRole("tab", { name: "Settings" })).toBeDefined();
    expect(screen.getByRole("tab", { name: "Try it" })).toBeDefined();
    expect(screen.queryByText(/prompts loaded/)).toBeNull();
    await user.click(screen.getByRole("button", { name: /All prompts/ }));
    expect(screen.getByText(/3 prompts loaded/)).toBeDefined();
  });

  it("says in a sentence whether the prompt runs, when and on what", async () => {
    const user = userEvent.setup();
    renderWorkspace();
    await openPrompt(user, "Threat Assessment");
    expect(screen.getByText("This prompt is on and runs on ollama / qwen3:14b. When it runs: Article actions #1.")).toBeDefined();
    expect(screen.getByText("Built-in")).toBeDefined();
    expect(screen.getByText(/Custom prompt · v2/)).toBeDefined();
    // No flow runs this prompt, so the Used by line lists article actions alone.
    expect(screen.queryByText("Automation flows")).toBeNull();
  });

  it("links to the Automation page from a prompt that a flow runs", async () => {
    const user = userEvent.setup();
    const task = tasks[0] as { used_by_flows?: boolean };
    task.used_by_flows = true;
    try {
      renderWorkspace();
      await openPrompt(user, "Threat Assessment");
      expect(screen.getByRole("link", { name: "Automation flows" }).getAttribute("href")).toBe("/automation");
    } finally {
      delete task.used_by_flows;
    }
  });

  it("keeps the prompt editor with versioned save", async () => {
    const user = userEvent.setup();
    renderWorkspace();
    await openPrompt(user, "Threat Assessment");
    expect(screen.getByDisplayValue("Threat assessment — sector focus")).toBeDefined();
    expect(screen.getByText("Save as v3")).toBeDefined();
    expect(screen.getByText("Reset to default")).toBeDefined();
  });

  it("filters the table by a column", async () => {
    const user = userEvent.setup();
    renderWorkspace();
    await user.type(screen.getAllByPlaceholderText("Filter…")[0], "detection");
    expect(await screen.findByText("Detection Rules")).toBeDefined();
    expect(screen.queryByText("My Custom Task")).toBeNull();
  });

  it("switches a prompt off from its row", async () => {
    const user = userEvent.setup();
    renderWorkspace();
    await user.click(screen.getByLabelText("Run Threat Assessment"));
    expect(mockUpsertAssignmentAsync).toHaveBeenCalledWith(
      expect.objectContaining({ taskId: "t-analysis", provider_id: "prov-1", model_name: "qwen3:14b", is_enabled: false }),
    );
  });

  it("can't switch on a prompt that has no model", () => {
    renderWorkspace();
    expect(screen.getByLabelText("Run Detection Rules")).toHaveProperty("disabled", true);
  });

  it("toggles article-action visibility from the Settings tab", async () => {
    const user = userEvent.setup();
    renderWorkspace();
    await openPrompt(user, "Threat Assessment");
    await user.click(screen.getByRole("tab", { name: "Settings" }));
    await user.click(screen.getByLabelText("Show in article actions"));
    expect(mockUpdateTaskMutate).toHaveBeenCalledWith({ taskId: "t-analysis", show_in_entry_actions: false });
  });

  it("shows a line diff between versions in the History tab", async () => {
    const user = userEvent.setup();
    renderWorkspace();
    await openPrompt(user, "Threat Assessment");
    await user.click(screen.getByRole("tab", { name: /History/ }));
    await user.click(screen.getByText("System default"));
    expect(screen.getByText(/Comparing/)).toBeDefined();
    expect(screen.getByText(/old line/)).toBeDefined();
    expect(screen.getByText(/line two/)).toBeDefined();
    expect(screen.getByText("Restore v1 as new version")).toBeDefined();
  });

  it("opens New prompt in place of the list", async () => {
    const user = userEvent.setup();
    renderWorkspace();
    await user.click(screen.getByRole("button", { name: /New prompt/ }));
    expect(screen.getByPlaceholderText("e.g. my_custom_analysis")).toBeDefined();
    expect(screen.getByText("Create prompt")).toBeDefined();
  });

  it("turns a whole group off from Quick setup", async () => {
    const user = userEvent.setup();
    renderWorkspace();
    await user.click(screen.getByRole("button", { name: /Quick setup/ }));
    chooseOption(screen.getByRole("combobox", { name: /When someone clicks/ }), "off");
    await user.click(screen.getByRole("button", { name: "Apply" }));
    // One request for the whole group.
    expect(mockBulk).toHaveBeenCalledTimes(1);
    expect(mockBulk).toHaveBeenCalledWith([{ task_id: "t-analysis", is_enabled: false }]);
  });

  it("turns selected prompts off in one request from the bulk bar", async () => {
    const user = userEvent.setup();
    renderWorkspace();
    await user.click(screen.getByLabelText("Select all loaded rows"));
    await user.click(screen.getByRole("button", { name: "Turn off" }));
    // Only the prompt that has a model can be switched; one request carries it.
    expect(mockBulk).toHaveBeenCalledTimes(1);
    expect(mockBulk).toHaveBeenCalledWith([{ task_id: "t-analysis", is_enabled: false }]);
  });

  // Last in the file: it replaces the providers mock for the rest of the run.
  it("says when a prompt's provider is off", async () => {
    const { useAIProviders } = await import("@/hooks/useAI");
    vi.mocked(useAIProviders).mockReturnValue({ data: [{ ...providers[0], cli_disabled: true }] } as never);
    renderWorkspace();
    expect(screen.getAllByText("Provider off · ollama / qwen3:14b").length).toBeGreaterThanOrEqual(1);
  });
});
