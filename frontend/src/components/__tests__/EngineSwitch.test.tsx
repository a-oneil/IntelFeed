import { describe, it, expect, vi, beforeEach } from "vitest";
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const get = vi.fn();
const put = vi.fn();
const post = vi.fn();
vi.mock("@/api/client", () => ({
  default: {
    get: (...args: unknown[]) => get(...args),
    put: (...args: unknown[]) => put(...args),
    post: (...args: unknown[]) => post(...args),
  },
}));
const confirm = vi.fn();
vi.mock("@/utils/dialog", () => ({ confirmDialog: (...args: unknown[]) => confirm(...args) }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

import { CheckEngineBanner, EngineStoppedBanner, EngineSwitch } from "../engine/EngineSwitch";

function renderIt() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <EngineStoppedBanner />
      <EngineSwitch />
    </QueryClientProvider>,
  );
}

const state = (stopped: boolean, celery = 0) => ({ data: { stopped, queued: { celery, ai: 0, enrichment: 0 } } });

describe("EngineSwitch", () => {
  beforeEach(() => {
    get.mockReset();
    put.mockReset();
    confirm.mockReset();
  });

  it("stops the engine after the admin confirms, then shows the banner", async () => {
    get.mockResolvedValue(state(false));
    put.mockResolvedValue(state(true, 3));
    confirm.mockResolvedValue(true);
    renderIt();

    await userEvent.click(await screen.findByRole("button", { name: /stop engine/i }));

    expect(put).toHaveBeenCalledWith("/engine/state", { stopped: true });
    expect(await screen.findByRole("button", { name: /start engine/i })).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("3 queued tasks are waiting");
  });

  it("does nothing when the admin cancels", async () => {
    get.mockResolvedValue(state(false));
    confirm.mockResolvedValue(false);
    renderIt();

    await userEvent.click(await screen.findByRole("button", { name: /stop engine/i }));

    expect(put).not.toHaveBeenCalled();
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("starts a stopped engine", async () => {
    get.mockResolvedValue(state(true));
    put.mockResolvedValue(state(false));
    confirm.mockResolvedValue(true);
    renderIt();

    await userEvent.click(await screen.findByRole("button", { name: /start engine/i }));

    expect(put).toHaveBeenCalledWith("/engine/state", { stopped: false });
    expect(await screen.findByRole("button", { name: /stop engine/i })).toBeInTheDocument();
  });
});

describe("CheckEngineBanner", () => {
  // `retrying` entries are still waiting on a retry; `retry` is the run tally, which includes retries that went on to succeed. It defaults to `retrying`.
  const stage = (name: string, error = 0, retrying = 0, { retry = retrying }: { retry?: number } = {}) => ({
    name,
    runs_24h: { success: 5, error, retry, retrying },
  });
  function mockApi(stopped: boolean, stages: ReturnType<typeof stage>[]) {
    get.mockImplementation((url: string) =>
      Promise.resolve({
        data:
          url === "/engine/state"
            ? { stopped, queued: {} }
            : { pipeline_engine_enabled: true, run_logging_enabled: true, stages },
      }),
    );
  }
  function renderBanner(onShow?: (status: "error" | "retrying") => void) {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <CheckEngineBanner onShow={onShow} />
      </QueryClientProvider>,
    );
  }
  beforeEach(() => {
    get.mockReset();
    post.mockReset();
  });

  it("counts the erroring entries and retries them on click", async () => {
    mockApi(false, [stage("extract", 7), stage("enrich", 5)]);
    post.mockResolvedValue({ data: { dispatched: 12, skipped: 0, by_stage: {}, remaining: 0 } });
    renderBanner();
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Check engine: 12 entries are failing at extract (7), enrich (5). Retry",
    );
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(post).toHaveBeenCalledWith("/engine/pipeline/retry-errors", {});
  });

  it("names the stages that are retrying when the light is amber", async () => {
    mockApi(false, [stage("extract", 2, 1), stage("telegram_links", 0, 3)]);
    renderBanner();
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Check engine: 4 entries are waiting on a retry at telegram links (3), extract (1).",
    );
  });

  it("stays out of the way when every retry already succeeded", async () => {
    mockApi(false, [stage("extract", 0, 0, { retry: 6 })]);
    renderBanner();
    await act(() => new Promise((r) => setTimeout(r, 20)));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("filters the console to the retrying entries on Show them", async () => {
    mockApi(false, [stage("extract", 0, 2)]);
    const onShow = vi.fn();
    renderBanner(onShow);
    await userEvent.click(await screen.findByRole("button", { name: "Show them" }));
    expect(onShow).toHaveBeenCalledWith("retrying");
  });

  it("is hidden while the light is green", async () => {
    mockApi(false, [stage("extract", 4)]);
    renderBanner();
    await act(() => new Promise((r) => setTimeout(r, 20)));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("is hidden while the engine is stopped", async () => {
    mockApi(true, [stage("extract", 20)]);
    renderBanner();
    await act(() => new Promise((r) => setTimeout(r, 20)));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });
});
