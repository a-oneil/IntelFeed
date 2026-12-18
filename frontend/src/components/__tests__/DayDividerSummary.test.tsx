import { render, screen, fireEvent } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";

import { DayDividerSummary } from "../DayDividerSummary";

// --- mocks -------------------------------------------------------------------

const { playSpeech, stopSpeech, stopAudio, stateRef } = vi.hoisted(() => ({
  playSpeech: vi.fn(),
  stopSpeech: vi.fn(),
  stopAudio: vi.fn(),
  stateRef: {
    speechTrack: null as null | { entryId: string },
    mode: "audio" as "audio" | "speech",
    currentTrack: null as null | { kind?: string; entryId: string },
    engine: "browser" as "server" | "browser",
  },
}));

// usePlayerStore is a selector hook; feed the selector a fake state slice.
vi.mock("@/stores/playerStore", () => ({
  usePlayerStore: (sel: (s: unknown) => unknown) =>
    sel({
      playSpeech,
      stopSpeech,
      stop: stopAudio,
      speechTrack: stateRef.speechTrack,
      mode: stateRef.mode,
      currentTrack: stateRef.currentTrack,
    }),
}));

vi.mock("@/stores/uiStore", () => ({
  useUIStore: (sel: (s: unknown) => unknown) => sel({ readAloudEngine: stateRef.engine }),
}));

const ttsStart = vi.fn().mockResolvedValue(true);
vi.mock("@/hooks/useTts", () => ({
  useTts: () => ({ start: ttsStart, cancel: vi.fn(), isPreparing: false }),
}));

const useDailySummaryMock = vi.fn();
const generateMock = { mutate: vi.fn(), isPending: false, error: null };
vi.mock("@/hooks/useDailySummary", () => ({
  useDailySummary: () => useDailySummaryMock(),
  useGenerateDailySummary: () => generateMock,
}));

// The summary body hosts a text-selection menu that fetches AI tasks of its own. These tests are about the Listen button, so the menu is stubbed out instead of setting up a QueryClientProvider for it.
vi.mock("@/components/SummarySelectionMenu", () => ({
  SummarySelectionMenu: () => null,
}));

const { dayEntitiesRef } = vi.hoisted(() => ({ dayEntitiesRef: { data: undefined as unknown } }));
vi.mock("@/hooks/useDayEntities", () => ({
  useDayEntities: () => ({ data: dayEntitiesRef.data }),
}));

const SUMMARY = `## TL;DR
Ransomware hit ACME Corp. CVE-2024-1234 was exploited in the wild.

## Details
- APT29 resumed phishing operations.
- A second notable development landed late in the day.`;

/** Renders the summary and opens it: Listen and the ⋯ menu only show with the full summary. */
function renderSummary() {
  useDailySummaryMock.mockReturnValue({
    data: { summary: SUMMARY, cached: true, generated_at: null },
    isLoading: false,
  });
  const result = render(
    <MemoryRouter>
      <DayDividerSummary
        dayKey="2026-07-08"
        dayCount={5}
        filters={{ dedup: true }}
        label="Yesterday"
      />
    </MemoryRouter>,
  );
  fireEvent.click(screen.getByRole("button", { name: /Read the full summary/ }));
  return result;
}

describe("DayDividerSummary — Listen button", () => {
  beforeEach(() => {
    vi.stubGlobal("speechSynthesis", {});
    stateRef.speechTrack = null;
    stateRef.mode = "audio";
    stateRef.currentTrack = null;
    stateRef.engine = "browser";
  });

  afterEach(() => {
    vi.clearAllMocks();
    vi.unstubAllGlobals();
  });

  it("reads the full summary aloud with the browser voice when Listen is clicked", () => {
    renderSummary();
    fireEvent.click(screen.getByRole("button", { name: "Listen" }));

    expect(playSpeech).toHaveBeenCalledTimes(1);
    const arg = playSpeech.mock.calls[0][0];
    expect(arg.entryId).toBe("daily-summary:2026-07-08");
    expect(arg.title).toContain("Yesterday");
    // Extracted from the hidden full-summary render — both sections, not just TL;DR.
    expect(arg.paragraphs.length).toBeGreaterThan(0);
    const joined = arg.paragraphs.join(" ");
    expect(joined).toContain("Ransomware");
    expect(joined).toContain("second notable"); // proves the full body, past the TL;DR, was read
    // cleanForSpeech normalizes CVEs so the synthesizer pronounces them.
    expect(joined).toContain("C V E 2024 1234");
    expect(stopSpeech).not.toHaveBeenCalled();
  });

  it("uses the server engine (not the browser voice) when selected", async () => {
    stateRef.engine = "server";
    renderSummary();
    fireEvent.click(screen.getByRole("button", { name: "Listen" }));

    expect(ttsStart).toHaveBeenCalledTimes(1);
    const arg = ttsStart.mock.calls[0][0];
    expect(arg.source).toBe("summary");
    expect(arg.id).toBe("2026-07-08");
    // Text is resolved server-side; the client passes the filter context.
    expect(arg.filters).toEqual({ dedup: true });
    // Server audio succeeded → no browser fallback.
    await Promise.resolve();
    expect(playSpeech).not.toHaveBeenCalled();
  });

  it("stops reading when already speaking this summary", () => {
    stateRef.speechTrack = { entryId: "daily-summary:2026-07-08" };
    renderSummary();

    const btn = screen.getByRole("button", { name: "Stop" });
    fireEvent.click(btn);
    expect(stopSpeech).toHaveBeenCalledTimes(1);
    expect(playSpeech).not.toHaveBeenCalled();
  });

  it("stops the audio player when the summary is playing via server audio", () => {
    stateRef.mode = "audio";
    stateRef.currentTrack = { kind: "tts", entryId: "daily-summary:2026-07-08" };
    renderSummary();

    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    expect(stopAudio).toHaveBeenCalledTimes(1);
    expect(stopSpeech).not.toHaveBeenCalled();
  });

  it("hides the Listen button only when browser voice is selected and Web Speech is unavailable", () => {
    stateRef.engine = "browser";
    vi.unstubAllGlobals(); // remove speechSynthesis
    renderSummary();
    expect(screen.queryByRole("button", { name: "Listen" })).toBeNull();
  });

  it("still shows Listen with the server engine even when Web Speech is unavailable", () => {
    stateRef.engine = "server";
    vi.unstubAllGlobals();
    renderSummary();
    expect(screen.getByRole("button", { name: "Listen" })).toBeInTheDocument();
  });
});

// --- a summary that failed --------------------------------------------------------

describe("DayDividerSummary — a failed summary", () => {
  afterEach(() => {
    (generateMock as { error: unknown }).error = null;
    vi.clearAllMocks();
  });

  it("shows the API's reason, not axios's status line", () => {
    useDailySummaryMock.mockReturnValue({
      data: { summary: null, cached: false, generated_at: null },
      isLoading: false,
    });
    const reason =
      "claude CLI answered with a note about the task instead of the task's output. The note was not kept as the result; run the task again.";
    (generateMock as { error: unknown }).error = Object.assign(new Error("Request failed with status code 502"), {
      response: { status: 502, data: { error: { code: "ai_error", message: reason, details: [] } } },
    });
    render(
      <MemoryRouter>
        <DayDividerSummary dayKey="2026-12-16" dayCount={19} filters={{ dedup: true }} label="Yesterday" />
      </MemoryRouter>,
    );
    expect(screen.getByText(reason)).toBeInTheDocument();
    expect(screen.queryByText(/status code 502/)).toBeNull();
  });
});

// --- panel layout: entity column, first-mention highlighting, sections ---------

const named = (id: string, name: string) => ({
  id,
  name,
  aliases: [],
  description: null,
  article_count: 3,
  first_seen_at: null,
  wikipedia_url: null,
  wikipedia_image_url: null,
  matched_names: [],
});

const DAY_ENTITIES = {
  cves: [
    {
      id: "c1",
      cve_id: "CVE-2024-1234",
      cvss_score: 9.8,
      severity: "critical",
      description: null,
      exploit_status: null,
      epss_score: null,
      is_kev: true,
      github_poc_count: null,
      metasploit_module: null,
      first_seen_at: null,
    },
  ],
  ttps: [],
  actors: [{ ...named("a1", "APT29"), mitre_id: null, country: null, motivation: null, targeted_sectors: [] }],
  malware: [],
  vendors: [],
  products: [],
  countries: [
    { ...named("k1", "Russia"), region: null },
    { ...named("k2", "Ukraine"), region: null },
  ],
  tools: [],
  mitigations: [],
};

const LONG_SUMMARY = `## TL;DR
APT29 exploited CVE-2024-1234 against targets in Russia and Ukraine.

## Key Developments
### First story
APT29 came back. APT29 again, and Russia once more.

### Second story
Nothing else.

## Notable Individual Items
- One item.
- Two items.
- Three items.`;

function renderLong() {
  useDailySummaryMock.mockReturnValue({
    data: { summary: LONG_SUMMARY, cached: true, generated_at: null },
    isLoading: false,
  });
  return render(
    <MemoryRouter>
      <DayDividerSummary dayKey="2026-07-08" dayCount={5} filters={{ dedup: true }} label="Yesterday" />
    </MemoryRouter>,
  );
}

describe("DayDividerSummary — panel layout", () => {
  beforeEach(() => {
    vi.stubGlobal("speechSynthesis", {});
    dayEntitiesRef.data = DAY_ENTITIES;
  });

  afterEach(() => {
    dayEntitiesRef.data = undefined;
    vi.clearAllMocks();
    vi.unstubAllGlobals();
  });

  // The panel also holds a hidden full copy (the read-aloud source), so text checks look only at the visible body.
  const visibleBody = (c: HTMLElement) => c.querySelector("[data-untrusted-content]") as HTMLElement;

  it("starts collapsed: TL;DR only, no TL;DR heading, and a button that gives the reading time", () => {
    const { container } = renderLong();
    expect(visibleBody(container)).not.toHaveTextContent(/tl;dr/i);
    expect(visibleBody(container)).not.toHaveTextContent("First story");
    expect(screen.queryByRole("complementary", { name: "In this summary" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Listen" })).toBeNull();
    expect(screen.queryByRole("button", { name: "More actions for AI summary" })).toBeNull();
    expect(screen.getByRole("button", { name: /Read the full summary · about \d+ min/ })).toBeInTheDocument();
  });

  it("underlines only the first mention of each entity and never countries", () => {
    const { container } = renderLong();
    fireEvent.click(screen.getByRole("button", { name: /Read the full summary/ }));
    const body = container.querySelector("[data-untrusted-content]")!;
    const linked = Array.from(body.querySelectorAll("a")).map((a) => a.textContent);
    expect(linked.filter((t) => t === "APT29")).toHaveLength(1);
    expect(linked.filter((t) => t === "CVE-2024-1234")).toHaveLength(1);
    expect(linked).not.toContain("Russia");
    expect(linked).not.toContain("Ukraine");
    // Threat actors are entity mentions (profile popover), not source-article links.
    const actor = Array.from(body.querySelectorAll("a")).find((a) => a.textContent === "APT29")!;
    expect(actor.className).toMatch(/entityLink/);
  });

  it("lists every mentioned entity with counts, folds countries, and links the sections", () => {
    renderLong();
    fireEvent.click(screen.getByRole("button", { name: /Read the full summary/ }));
    const rail = screen.getByRole("complementary", { name: "In this summary" });
    expect(rail).toHaveTextContent("Vulnerabilities");
    expect(rail).toHaveTextContent("KEV");
    // APT29: once in the TL;DR, twice in the first story.
    const actor = Array.from(rail.querySelectorAll("a")).find((a) => a.textContent?.startsWith("APT29"));
    expect(actor).toHaveTextContent("APT293");
    // Two countries, three mentions, folded into one row until opened.
    const countries = screen.getByRole("button", { name: /2 countries/ });
    expect(countries).toHaveTextContent("3");
    fireEvent.click(countries);
    expect(rail).toHaveTextContent("Russia");
    expect(rail).toHaveTextContent("Ukraine");
    // Section links count subsections, else list items.
    expect(screen.getByRole("button", { name: "Key Developments · 2" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Notable Individual Items · 3" })).toBeInTheDocument();
  });

  it("puts Close, Listen and the ⋯ menu at the top of the column, and collapses from there", () => {
    const { container } = renderLong();
    fireEvent.click(screen.getByRole("button", { name: /Read the full summary/ }));
    expect(visibleBody(container)).toHaveTextContent("First story");
    const rail = screen.getByRole("complementary", { name: "In this summary" });
    const buttons = Array.from(rail.querySelectorAll("button")).map((b) => b.getAttribute("aria-label") || b.textContent);
    expect(buttons.slice(0, 3)).toEqual(["Close", "Listen", "More actions for AI summary"]);
    // No second collapse button at the bottom, and no "read" button while it is open.
    expect(screen.queryByRole("button", { name: "Collapse summary" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Read the full summary/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(visibleBody(container)).not.toHaveTextContent("First story");
  });
});
