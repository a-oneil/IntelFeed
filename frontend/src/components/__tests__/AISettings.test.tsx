import type { ReactNode } from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import userEvent from "@testing-library/user-event";
import { chooseOption, optionValues, selectValue } from "@/test/select";

const mockUseAIProviders = vi.fn(() => ({ data: [] as Record<string, unknown>[], isLoading: false }));
const mockUseAITasks = vi.fn(() => ({ data: [] as Record<string, unknown>[] }));
const mockUpdateProviderMutate = vi.fn();

// The User keys tab has its own test file; here it only needs to be reachable.
vi.mock("../UserKeysSection", () => ({ UserKeysSection: () => <div>User keys section</div> }));
// SystemSettings fetches and edits the rows itself; here it only matters which groups the Embeddings tab asks for, and the custom controls it hands over (drawn with an empty value).
const mockSettingChange = vi.fn();
vi.mock("../SystemSettings", () => ({
  default: ({
    filterGroups,
    customControls,
  }: {
    filterGroups?: string[];
    customControls?: Record<string, (p: { value: unknown; onChange: (v: unknown) => void }) => ReactNode>;
  }) => (
    <div>
      <div>System settings: {filterGroups?.join(",")}</div>
      {Object.entries(customControls ?? {}).map(([key, Control]) => (
        <div key={key}>{Control({ value: "", onChange: (v) => mockSettingChange(key, v) })}</div>
      ))}
    </div>
  ),
}));

// Mock hooks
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

const mockCreateProvider = vi.fn(async (body: { name: string; provider_type: string }) => ({ id: "new-1", ...body }));

const cli = (type: string, provider_name: string, enabled: boolean) => ({
  type,
  label: provider_name,
  provider_name,
  description: `${provider_name} description.`,
  enabled,
  settings: [{ key: "timeout_seconds", label: "Timeout (s)", help: "How long one call may take.", placeholder: "180", kind: "int" }],
  sign_in: null,
});
vi.mock("@/hooks/useCliSignIn", () => ({
  useClis: () => ({ data: [cli("claude_code", "Claude Code CLI", false), cli("agy", "Antigravity CLI", true)] }),
}));
vi.mock("../CliSignInCard", () => ({ default: ({ cli }: { cli: string }) => <div>Sign-in card for {cli}</div> }));

vi.mock("@/hooks/useAI", () => ({
  useAIProviders: (...args: unknown[]) => mockUseAIProviders(...(args as [])),
  useCreateAIProvider: vi.fn(() => ({
    mutateAsync: mockCreateProvider,
    isPending: false,
  })),
  useUpdateAIProvider: vi.fn(() => ({ mutate: mockUpdateProviderMutate, isPending: false })),
  useTestAIProvider: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
  useResumeAIProvider: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
  useDeleteAIProvider: vi.fn(() => ({ mutate: vi.fn() })),
  useAITasks: (...args: unknown[]) => mockUseAITasks(...(args as [])),
  useCreateAITask: vi.fn(() => ({ mutateAsync: vi.fn(), isPending: false })),
  useUpdateAITask: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
  useDeleteAITask: vi.fn(() => ({ mutate: vi.fn() })),
  useUpsertTaskAssignment: vi.fn(() => ({ mutate: vi.fn() })),
  useAllTaskAssignments: vi.fn(() => ({ data: [], isLoading: false })),
  useTaskUsage: vi.fn(() => ({ data: {} })),
  useGroupRoutes: vi.fn(() => ({ data: {} })),
  useSetGroupRoute: vi.fn(() => ({ mutateAsync: vi.fn() })),
  useBulkAssignments: vi.fn(() => ({ mutateAsync: vi.fn() })),
  useAICostSummary: vi.fn(() => ({
    data: {
      total_cost_30d: 12.45,
      total_requests_30d: 342,
      total_tokens_30d: { input: 125000, output: 18000 },
    },
    isLoading: false,
  })),
  useActivePrompt: vi.fn(() => ({
    data: {
      id: "p1",
      task_id: "t1",
      user_id: null,
      name: "Default",
      template_text: "Test prompt",
      variables: ["entry"],
      is_active: true,
      version: 1,
      created_at: "2026-01-01",
    },
    isLoading: false,
  })),
  useUpdatePrompt: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
  useResetPrompt: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
  usePromptHistory: vi.fn(() => ({ data: [] })),
  useAICostBreakdown: vi.fn(() => ({
    data: {
      total_cost_30d: "57.94",
      total_requests_30d: 48200,
      total_tokens_30d: { input: 125000, output: 18000 },
      instance_cost_30d: "38.10",
      user_key_cost_30d: "19.84",
      unpriced_requests_30d: 44000,
      site_allowance_per_user: 150,
      by_task: [],
      by_model: [],
      budgets: [],
      by_caller: [
        { caller_kind: "system", user_id: null, username: null, requests: 43906, tokens_input: 0, tokens_output: 0, instance_cost: "31.72", own_key_cost: "0", own_key_requests: 0, requests_today: 0 },
        { caller_kind: "user", user_id: "u1", username: "kchen", requests: 902, tokens_input: 0, tokens_output: 0, instance_cost: "2.41", own_key_cost: "0", own_key_requests: 0, requests_today: 141 },
        { caller_kind: "user", user_id: "u2", username: "mreyes", requests: 1384, tokens_input: 0, tokens_output: 0, instance_cost: "0.88", own_key_cost: "12.06", own_key_requests: 300, requests_today: 40 },
      ],
    },
    isLoading: false,
  })),
  useUserKeys: vi.fn(() => ({ data: [] })),
  usePromptPreview: vi.fn(() => ({ mutate: vi.fn(), isPending: false, data: undefined })),
  useRunAIOnEntry: vi.fn(() => ({ mutateAsync: vi.fn(), isPending: false })),
  usePromptBenchEntries: vi.fn(() => ({ data: [] })),
}));

vi.mock("@/hooks/useUndoableDelete", () => ({
  useUndoableDelete: vi.fn(() => vi.fn()),
}));

vi.mock("@/hooks/useJobSchedules", () => ({
  useJobSchedules: vi.fn(() => ({ data: { jobs: [], categories: {}, category_order: [] } })),
  useUpdateJobSchedule: vi.fn(() => ({ mutateAsync: vi.fn() })),
  useRunJobNow: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
  useResetJobSchedule: vi.fn(() => ({ mutate: vi.fn(), isPending: false })),
}));

vi.mock("@/hooks/useAutomation", () => ({
  useAutomationRules: vi.fn(() => ({ data: { items: [] } })),
}));

import AISettings from "../AISettings";

beforeEach(() => {
  mockUseAIProviders.mockReturnValue({ data: [], isLoading: false });
  mockUseAITasks.mockReturnValue({ data: [] });
});

describe("AISettings", () => {
  it("renders tab buttons", () => {
    render(<AISettings />, { wrapper: MemoryRouter });
    const buttons = screen.getAllByRole("button");
    const tabTexts = buttons.map((b) => b.textContent?.trim());
    expect(tabTexts).toContain("Providers");
    expect(tabTexts).toContain("Prompts");
    expect(tabTexts).toContain("Cost Dashboard");
  });

  it("renders all tab buttons including Prompts", () => {
    render(<AISettings />, { wrapper: MemoryRouter });
    const buttons = screen.getAllByRole("button");
    const tabTexts = buttons.map((b) => b.textContent?.trim());
    expect(tabTexts).toContain("Providers");
    expect(tabTexts).toContain("Prompts");
    expect(tabTexts).toContain("Cost Dashboard");
  });

  it("has a User keys tab", () => {
    render(<AISettings />, { wrapper: MemoryRouter });
    expect(screen.getByRole("button", { name: "User keys" })).toBeInTheDocument();
  });

  it("opens the tab a settings deep link names", () => {
    render(
      <MemoryRouter initialEntries={["/settings?section=ai&tab=keys"]}>
        <AISettings />
      </MemoryRouter>,
    );
    expect(screen.getByText("User keys section")).toBeInTheDocument();
  });

  it("shows the embeddings settings group on its own tab", async () => {
    const user = userEvent.setup();
    render(<AISettings />, { wrapper: MemoryRouter });
    expect(screen.queryByText(/System settings:/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "Embeddings" }));
    expect(screen.getByText("System settings: embeddings")).toBeInTheDocument();
  });

  it("opens the Embeddings tab from the Score stage's deep link", () => {
    render(
      <MemoryRouter initialEntries={["/settings?section=ai&tab=embeddings"]}>
        <AISettings />
      </MemoryRouter>,
    );
    expect(screen.getByText("System settings: embeddings")).toBeInTheDocument();
  });

  it("offers every instance provider that can embed, not only Ollama", () => {
    const row = (id: string, provider_type: string, user_id: string | null = null) => ({
      id,
      name: id,
      provider_type,
      models: [],
      is_active: true,
      config: {},
      user_id,
      created_at: "2026-01-01",
      updated_at: "2026-01-01",
    });
    mockUseAIProviders.mockReturnValue({
      data: [
        row("Lab Ollama", "ollama"),
        row("OpenRouter", "openai_compatible"),
        row("Claude", "claude"),
        row("My OpenRouter", "openai_compatible", "me"),
      ],
      isLoading: false,
    });
    render(
      <MemoryRouter initialEntries={["/settings?section=ai&tab=embeddings"]}>
        <AISettings />
      </MemoryRouter>,
    );
    const picker = screen.getByRole("combobox", { name: "Embedding provider" });
    expect(optionValues(picker)).toEqual(["", "Lab Ollama", "OpenRouter"]);
    chooseOption(picker, "OpenRouter");
    expect(mockSettingChange).toHaveBeenCalledWith("embedding_provider_id", "OpenRouter");
  });

  it("cost dashboard splits instance from user-key spend and lists who asked", async () => {
    const user = userEvent.setup();
    render(<AISettings />, { wrapper: MemoryRouter });
    await user.click(screen.getByRole("button", { name: "Cost Dashboard" }));
    expect(screen.getByText("$38.10")).toBeInTheDocument();
    expect(screen.getByText("$19.84")).toBeInTheDocument();
    expect(screen.getByText("Pipeline")).toBeInTheDocument();
    expect(screen.getByText("mreyes")).toBeInTheDocument();
    expect(screen.getByText("$12.06")).toBeInTheDocument();
    // A person near the site allowance gets a warning.
    expect(screen.getByText(/has used 141 of 150 instance requests today/)).toBeInTheDocument();
  });

  it("renders add provider button", () => {
    render(<AISettings />, { wrapper: MemoryRouter });
    expect(screen.getByText("Add")).toBeDefined();
  });

  it("add form switches between claude and ollama fields", async () => {
    const user = userEvent.setup();
    render(<AISettings />, { wrapper: MemoryRouter });
    await user.click(screen.getByText("Add"));

    // Claude by default: API key required, no base URL field
    expect(screen.getByPlaceholderText("Anthropic API Key")).toBeDefined();
    expect(screen.queryByPlaceholderText(/Base URL/)).toBeNull();

    chooseOption(screen.getByRole("combobox"), "ollama");
    expect(screen.getByPlaceholderText(/Base URL/)).toBeDefined();
    expect(screen.getByPlaceholderText(/Bearer token \(optional/)).toBeDefined();
  });

  it("adds a turned-on CLI with no key and opens its sign-in", async () => {
    const user = userEvent.setup();
    render(<AISettings />, { wrapper: MemoryRouter });
    await user.click(screen.getByText("Add"));

    // Only the CLI that AI_CLI_PROVIDERS turns on is offered.
    expect(screen.queryByRole("option", { name: /Claude Code CLI/ })).toBeNull();
    chooseOption(screen.getByRole("combobox"), "agy");
    expect(screen.queryByPlaceholderText(/API Key/i)).toBeNull();

    await user.click(screen.getByText("Save"));
    expect(mockCreateProvider).toHaveBeenCalledWith(
      expect.objectContaining({ name: "Antigravity CLI", provider_type: "agy" }),
    );
  });

  it("add form shows an optional-key openai_compatible option with base URL required", async () => {
    const user = userEvent.setup();
    render(<AISettings />, { wrapper: MemoryRouter });
    await user.click(screen.getByText("Add"));

    chooseOption(screen.getByRole("combobox"), "openai_compatible");
    expect(screen.getByPlaceholderText(/Base URL/)).toBeDefined();
    expect(screen.getByPlaceholderText("API key (optional for local servers)")).toBeDefined();

    // Save stays disabled until a base URL is entered — no API key required.
    const saveBtn = screen.getByText("Save");
    expect(saveBtn).toHaveProperty("disabled", true);
    await user.type(screen.getByPlaceholderText(/Base URL/), "http://localhost:1234/v1");
    await user.type(screen.getByPlaceholderText("Name (e.g. LM Studio)"), "LM Studio");
    expect(saveBtn).toHaveProperty("disabled", false);
  });

  it("shows hint text for providers", () => {
    render(<AISettings />, { wrapper: MemoryRouter });
    expect(
      screen.getByText(/Add a provider to enable AI features/)
    ).toBeDefined();
  });

  it("renders providers when data available, leaving personal keys to My AI", () => {
    mockUseAIProviders.mockReturnValue({
      data: [
        {
          id: "1",
          name: "Claude Production",
          provider_type: "claude",
          models: ["claude-sonnet-4-6"],
          is_active: true,
          config: {},
          user_id: null,
          created_at: "2026-01-01",
          updated_at: "2026-01-01",
        },
        {
          id: "2",
          name: "My OpenRouter",
          provider_type: "openai_compatible",
          models: [],
          is_active: true,
          config: {},
          user_id: "me",
          created_at: "2026-01-01",
          updated_at: "2026-01-01",
        },
      ],
      isLoading: false,
    });

    render(<AISettings />, { wrapper: MemoryRouter });
    expect(screen.getByText("Claude Production")).toBeDefined();
    expect(screen.getByText("claude")).toBeDefined();
    expect(screen.queryByText("My OpenRouter")).toBeNull();
  });

  it("ollama provider Configure panel edits per-model overrides", async () => {
    mockUseAIProviders.mockReturnValue({
      data: [
        {
          id: "ol1",
          name: "Ollama Lab",
          provider_type: "ollama",
          base_url: "https://ollama.example.com",
          models: ["llama3.2:latest", "qwen3.5:9b"],
          is_active: true,
          config: { keep_alive: "30m" },
          created_at: "2026-01-01",
          updated_at: "2026-01-01",
        },
      ],
      isLoading: false,
    });

    const user = userEvent.setup();
    render(<AISettings />, { wrapper: MemoryRouter });
    await user.click(screen.getByText("Configure"));

    // Defaults row + one row per model
    expect(screen.getByText("All models")).toBeDefined();
    expect(screen.getByText("qwen3.5:9b")).toBeDefined();
    expect(screen.getByText("Keep alive")).toBeDefined();
    // Existing keep_alive from provider config surfaces in the defaults row
    expect(screen.getByDisplayValue("30m")).toBeDefined();
    // Server tuning guide is present (env vars, not editable controls)
    expect(screen.getByText(/Server-side tuning/)).toBeDefined();

    // Turn thinking on for qwen only, then save
    const thinkSelects = screen.getAllByRole("combobox");
    chooseOption(thinkSelects[2], "on"); // 0=all models, 1=llama, 2=qwen
    await user.click(screen.getByText("Save"));

    expect(mockUpdateProviderMutate).toHaveBeenCalledWith(
      {
        id: "ol1",
        config: {
          keep_alive: "30m", // untouched keys preserved
          model_overrides: { "qwen3.5:9b": { think: true } },
        },
      },
      expect.anything()
    );
  });

  it("openai_compatible Configure panel refuses an Extra body that isn't a JSON object", async () => {
    mockUpdateProviderMutate.mockReset();
    mockUseAIProviders.mockReturnValue({
      data: [
        {
          id: "oa1",
          name: "LM Studio",
          provider_type: "openai_compatible",
          base_url: "http://localhost:1234/v1",
          models: ["qwen3-8b"],
          is_active: true,
          config: { default_model: "qwen3-8b" },
          created_at: "2026-01-01",
          updated_at: "2026-01-01",
        },
      ],
      isLoading: false,
    });

    const user = userEvent.setup();
    render(<AISettings />, { wrapper: MemoryRouter });
    await user.click(screen.getByText("Configure"));
    expect(selectValue(screen.getByRole("combobox", { name: /Default model/ }))).toBe("qwen3-8b");

    // Valid JSON, but the value is merged into every request with dict.update(), so an array would break every call on this provider.
    const extraBody = screen.getByRole("textbox", { name: /Extra body/ });
    await user.click(extraBody);
    await user.paste('[{"chat_template_kwargs": {}}]');
    await user.click(screen.getByText("Save"));

    expect(screen.getByText(/Must be a JSON object/)).toBeDefined();
    expect(mockUpdateProviderMutate).not.toHaveBeenCalled();

    await user.clear(extraBody);
    await user.paste('{"chat_template_kwargs": {"enable_thinking": false}}');
    await user.click(screen.getByText("Save"));
    expect(mockUpdateProviderMutate).toHaveBeenCalledWith(
      {
        id: "oa1",
        config: {
          default_model: "qwen3-8b",
          extra_body: { chat_template_kwargs: { enable_thinking: false } },
        },
      },
      expect.anything()
    );
  });

  it("openai_compatible Configure panel picks the default model from the provider's list, sorted and filterable", async () => {
    mockUpdateProviderMutate.mockReset();
    mockUseAIProviders.mockReturnValue({
      data: [
        {
          id: "or1",
          name: "OpenRouter",
          provider_type: "openai_compatible",
          base_url: "https://openrouter.ai/api/v1",
          models: ["openai/gpt-4o-mini", "anthropic/claude-sonnet-5.5", "Qwen/qwen3-8b", "google/gemini-2.5-flash"],
          is_active: true,
          config: {},
          created_at: "2026-01-01",
          updated_at: "2026-01-01",
        },
      ],
      isLoading: false,
    });

    const user = userEvent.setup();
    render(<AISettings />, { wrapper: MemoryRouter });
    await user.click(screen.getByText("Configure"));
    const picker = screen.getByRole("combobox", { name: /Default model/ });
    expect(optionValues(picker)).toEqual([
      "",
      "anthropic/claude-sonnet-5.5",
      "google/gemini-2.5-flash",
      "openai/gpt-4o-mini",
      "Qwen/qwen3-8b",
    ]);

    await user.click(picker);
    await user.keyboard("gemini");
    const shown = screen.getAllByRole("option").map((o) => o.getAttribute("data-value"));
    expect(shown).toEqual(["google/gemini-2.5-flash"]);
    await user.keyboard("{Enter}");
    expect(selectValue(picker)).toBe("google/gemini-2.5-flash");

    await user.click(screen.getByText("Save"));
    expect(mockUpdateProviderMutate).toHaveBeenCalledWith(
      { id: "or1", config: { default_model: "google/gemini-2.5-flash" } },
      expect.anything()
    );
  });

  it("renders prompts tab content when clicked", async () => {
    mockUseAITasks.mockReturnValue({
      data: [
        {
          id: "task-1",
          name: "ioc_extraction",
          display_name: "IOC Extraction",
          description: "Extract IOCs from text",
          category: "extraction",
          is_system: true,
          created_at: "2026-01-01",
        },
      ],
    });

    render(<AISettings />, { wrapper: MemoryRouter });
    const user = userEvent.setup();
    await user.click(screen.getByText("Prompts"));
    // The prompt table: each prompt is a row that opens its page.
    expect(screen.getByText("IOC Extraction")).toBeDefined();
    await user.click(screen.getByText("IOC Extraction"));
    expect(screen.getByRole("tab", { name: "Prompt" })).toBeDefined();
  });
});
