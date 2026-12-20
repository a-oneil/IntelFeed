/**
 * Command mode of the header search field: the scope chip's `commands` stop (also ⌘K), or a query starting with `>`.
 *
 * Commands only: the text after `>` fuzzy-matches the static vocabulary in `components/search/commands.ts`. Nothing is sent to /search, and the store's search query is never touched.
 *
 * Keyboard: the arrow keys stop at 0 and len-1 (no wrap, no deselect), so Enter always runs something; Tab moves the chip on (commands → everything); Escape goes back to search.
 */
import { render, screen, fireEvent, act } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { createRef } from "react";
import type { User } from "@/api/types";
import { useAuthStore } from "@/stores/authStore";
import { useIntelStore } from "@/stores/intelStore";
import { useUIStore } from "@/stores/uiStore";
import { QUICK_ACTIONS } from "@/components/search/commands";
import { RECENT_PAGES_KEY } from "@/components/search/useCommandResults";
import { HeaderSearch } from "@/components/HeaderSearch";

const navigateMock = vi.fn();
vi.mock("react-router-dom", async () => {
  const actual = await vi.importActual<typeof import("react-router-dom")>("react-router-dom");
  return { ...actual, useNavigate: () => navigateMock };
});

const autocompleteMock = vi.fn();
vi.mock("@/hooks/useSearchAutocomplete", () => ({
  useSearchAutocomplete: (...args: unknown[]) => autocompleteMock(...args),
}));

function setRole(role: "admin" | "user") {
  useAuthStore.setState({
    user: {
      id: "u1",
      username: "tester",
      role,
      is_active: true,
      settings: {},
      theme_id: null,
      custom_css: null,
      last_login: null,
      created_at: "2026-01-01T00:00:00Z",
    } satisfies User,
  });
}

function renderField(path = "/feeds") {
  const inputRef = createRef<HTMLInputElement>();
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const utils = render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <HeaderSearch inputRef={inputRef as React.RefObject<HTMLInputElement>} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const input = screen.getByRole("textbox") as HTMLInputElement;
  return { ...utils, input };
}

/** Types `text` into the field, focusing it first like a user would. */
function type(input: HTMLInputElement, text: string) {
  fireEvent.focus(input);
  fireEvent.change(input, { target: { value: text } });
}

function menu() {
  return screen.queryByRole("listbox", { name: "Commands" });
}

function orderOf(container: HTMLElement, texts: string[]): number[] {
  const all = container.textContent ?? "";
  return texts.map((t) => all.indexOf(t));
}

beforeEach(() => {
  navigateMock.mockReset();
  autocompleteMock.mockReset();
  autocompleteMock.mockReturnValue({ data: [] });
  localStorage.clear();
  useIntelStore.setState({ recentPivots: [], recentSearches: [], activeSection: "threat_actors" });
  useUIStore.setState({
    headerSearchQuery: "",
    searchScope: "everything",
    copilotOpen: false,
    addFeedOpen: false,
    ingestOpen: false,
    shortcutsHelpOpen: false,
  });
  setRole("admin");
});

afterEach(() => {
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// Entering and leaving command mode
// ---------------------------------------------------------------------------

describe("entering command mode", () => {
  it("shows the command list when the query starts with >", () => {
    const { input } = renderField();
    expect(menu()).not.toBeInTheDocument();

    type(input, ">");
    expect(menu()).toBeInTheDocument();
    expect(screen.getByText("commands")).toBeInTheDocument();
  });

  it("does not route to /search or write the store's query", () => {
    const { input } = renderField();
    type(input, ">settings");

    expect(navigateMock).not.toHaveBeenCalledWith("/search");
    expect(useUIStore.getState().headerSearchQuery).toBe("");
    expect(input.value).toBe(">settings");
  });

  it("asks the autocomplete endpoint for nothing while in command mode", () => {
    const { input } = renderField();
    type(input, ">rule");

    for (const call of autocompleteMock.mock.calls) expect(call[1]).toBe(false);
  });

  it("goes back to searching when the > is deleted", () => {
    const { input } = renderField();
    type(input, ">apt");
    fireEvent.change(input, { target: { value: "apt" } });

    expect(menu()).not.toBeInTheDocument();
    expect(useUIStore.getState().headerSearchQuery).toBe("apt");
    expect(navigateMock).toHaveBeenCalledWith("/search");
  });

  it("a > inside a field value is still a search", () => {
    const { input } = renderField();
    type(input, "score:>5");

    expect(menu()).not.toBeInTheDocument();
    expect(useUIStore.getState().headerSearchQuery).toBe("score:>5");
  });

  it("⌘K switches the chip to commands and focuses an empty field; a second ⌘K closes it", () => {
    const { input } = renderField();

    act(() => useUIStore.getState().requestCommandMode());
    expect(input.value).toBe("");
    expect(input.placeholder).toBe("Run a command or go to a page");
    expect(screen.getByRole("button", { name: /Search scope: commands/ })).toBeInTheDocument();
    expect(document.activeElement).toBe(input);
    expect(menu()).toBeInTheDocument();

    act(() => useUIStore.getState().requestCommandMode());
    expect(input.value).toBe("");
    expect(menu()).not.toBeInTheDocument();
  });

  it("does not treat a request made before it mounted as a press", () => {
    act(() => useUIStore.getState().requestCommandMode());
    const { input } = renderField();
    expect(input.value).toBe("");
    expect(menu()).not.toBeInTheDocument();
  });

  it("Escape goes back to search in one step and leaves the store query alone", () => {
    useUIStore.setState({ headerSearchQuery: "" });
    const { input } = renderField();
    type(input, ">yara");

    fireEvent.keyDown(input, { key: "Escape" });
    expect(menu()).not.toBeInTheDocument();
    expect(input.value).toBe("");
  });

  it("records the visited page for the recents group", () => {
    renderField("/feeds");
    const stored = JSON.parse(localStorage.getItem(RECENT_PAGES_KEY) || "[]");
    expect(stored[0]).toMatchObject({ path: "/feeds", label: "All Feeds" });
  });
});

// ---------------------------------------------------------------------------
// The chip's commands stop
// ---------------------------------------------------------------------------

describe("commands scope on the chip", () => {
  function chip() {
    return screen.getByRole("button", { name: /^Search scope:/ });
  }

  it("cycles everything → workbench → feeds → commands → everything", () => {
    renderField();
    expect(chip()).toHaveTextContent("everything");
    fireEvent.click(chip());
    expect(chip()).toHaveTextContent("workbench");
    fireEvent.click(chip());
    expect(chip()).toHaveTextContent("feeds");
    fireEvent.click(chip());
    expect(chip()).toHaveTextContent("commands");
    expect(menu()).toBeInTheDocument();
    fireEvent.click(chip());
    expect(chip()).toHaveTextContent("everything");
    expect(menu()).not.toBeInTheDocument();
  });

  it("never stores commands as the search scope", () => {
    useUIStore.setState({ searchScope: "feeds" });
    renderField();
    fireEvent.click(chip());
    expect(chip()).toHaveTextContent("commands");
    expect(useUIStore.getState().searchScope).toBe("feeds");
  });

  it("filters commands by plain text, with no > needed, and stays in command mode when emptied", () => {
    useUIStore.setState({ searchScope: "feeds" });
    const { input } = renderField();
    fireEvent.click(chip());

    fireEvent.change(input, { target: { value: "opml" } });
    expect(screen.getByText("Feeds & export (OPML)")).toBeInTheDocument();
    expect(navigateMock).not.toHaveBeenCalledWith("/search");
    expect(useUIStore.getState().headerSearchQuery).toBe("");

    fireEvent.change(input, { target: { value: "" } });
    expect(chip()).toHaveTextContent("commands");
    expect(menu()).toBeInTheDocument();
  });

  it("shows commands on the chip when entered by typing >", () => {
    const { input } = renderField();
    type(input, ">");
    expect(chip()).toHaveTextContent("commands");
  });
});

// ---------------------------------------------------------------------------
// Result composition
// ---------------------------------------------------------------------------

describe("bare > composition", () => {
  it("orders sections: recent entities, recently visited, then commands by category", () => {
    useIntelStore.setState({
      recentPivots: [{ type: "threat_actor", id: "a1", label: "APT29", timestamp: Date.now() }],
    });
    localStorage.setItem(
      RECENT_PAGES_KEY,
      JSON.stringify([{ path: "/settings", label: "Settings", timestamp: Date.now() }]),
    );

    const { input } = renderField("/");
    type(input, ">");
    const positions = orderOf(menu()!, [
      "RECENT ENTITIES",
      "RECENTLY VISITED",
      "RUN",
      "CREATE",
      "GO TO",
      "WORKBENCH",
      "MANAGE",
    ]);
    expect(positions.every((p) => p >= 0)).toBe(true);
    expect(positions).toEqual([...positions].sort((a, b) => a - b));
  });

  it("filters UUID-labeled recent pivots out of the recent-entities section", () => {
    useIntelStore.setState({
      recentPivots: [
        { type: "malware", id: "m1", label: "123e4567-e89b-12d3-a456-426614174000", timestamp: 1 },
        { type: "malware", id: "m2", label: "Emotet", timestamp: 2 },
      ],
    });
    const { input } = renderField();
    type(input, ">");

    expect(screen.getByText("Emotet")).toBeInTheDocument();
    expect(screen.queryByText("123e4567-e89b-12d3-a456-426614174000")).not.toBeInTheDocument();
  });
});

describe("filtering", () => {
  it("breaks score ties with the category order", () => {
    const { input } = renderField();
    type(input, ">campaign");

    const [create, browse] = orderOf(menu()!, ["Create campaign", "Campaigns"]);
    expect(create).toBeGreaterThanOrEqual(0);
    expect(browse).toBeGreaterThan(create);
  });

  it("drops the recents sections while filtering", () => {
    useIntelStore.setState({
      recentPivots: [{ type: "malware", id: "m2", label: "Emotet", timestamp: 2 }],
    });
    const { input } = renderField();
    type(input, ">rule");

    expect(screen.queryByText("RECENT ENTITIES")).not.toBeInTheDocument();
    expect(screen.queryByText("Emotet")).not.toBeInTheDocument();
    expect(screen.getByText("Create detection rule")).toBeInTheDocument();
  });

  it("matches on keywords the label never mentions", () => {
    const { input } = renderField();
    type(input, ">opml");
    expect(screen.getByText("Feeds & export (OPML)")).toBeInTheDocument();
  });

  it("says how to get back to search when nothing matches", () => {
    const { input } = renderField();
    type(input, ">qzxjv");
    expect(screen.getByText(/No command matches/i)).toBeInTheDocument();
  });
});

describe("admin gating", () => {
  it("hides admin-only commands from ordinary users", () => {
    setRole("user");
    const { input } = renderField();
    type(input, ">");

    expect(screen.queryByText("Engine console")).not.toBeInTheDocument();
    expect(screen.getByText("Appearance & themes")).toBeInTheDocument();
  });

  it("shows them to admins", () => {
    const { input } = renderField();
    type(input, ">");
    expect(screen.getByText("Engine console")).toBeInTheDocument();
  });
});

describe("flow editor access", () => {
  it("hides the Automation commands from an account without flow editor access", () => {
    setRole("user");
    const { input } = renderField();
    type(input, ">");

    expect(screen.queryByText("Automation")).not.toBeInTheDocument();
    expect(screen.queryByText("Open the flow editor")).not.toBeInTheDocument();
  });

  it("shows them to admins", () => {
    const { input } = renderField();
    type(input, ">");
    expect(screen.getByText("Automation")).toBeInTheDocument();
    expect(screen.getByText("Open the flow editor")).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// Keyboard model
// ---------------------------------------------------------------------------

describe("keyboard", () => {
  /** "yara" matches exactly two commands: the create command, then the browse one. */
  function twoResults() {
    const { input } = renderField();
    type(input, ">yara");
    return input;
  }

  it("Enter without arrowing runs the first result", () => {
    const input = twoResults();
    fireEvent.keyDown(input, { key: "Enter" });
    expect(navigateMock).toHaveBeenCalledWith("/workbench/rule/new");
    expect(input.value).toBe("");
  });

  it("ArrowDown clamps at the last result", () => {
    const input = twoResults();
    fireEvent.keyDown(input, { key: "ArrowDown" });
    fireEvent.keyDown(input, { key: "ArrowDown" });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(navigateMock).toHaveBeenCalledWith("/workbench/explore?section=rules");
  });

  it("ArrowUp clamps at 0", () => {
    const input = twoResults();
    fireEvent.keyDown(input, { key: "ArrowDown" });
    fireEvent.keyDown(input, { key: "ArrowUp" });
    fireEvent.keyDown(input, { key: "ArrowUp" });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(navigateMock).toHaveBeenCalledWith("/workbench/rule/new");
  });

  it("Tab leaves command mode for the first search scope without running anything", () => {
    useUIStore.setState({ searchScope: "feeds" });
    const input = twoResults();
    fireEvent.keyDown(input, { key: "Tab" });
    expect(navigateMock).not.toHaveBeenCalled();
    expect(menu()).not.toBeInTheDocument();
    expect(useUIStore.getState().searchScope).toBe("everything");
  });

  it("hovering a row moves the selection", () => {
    const input = twoResults();
    fireEvent.mouseEnter(screen.getByText("Rules library").closest("button")!);
    fireEvent.keyDown(input, { key: "Enter" });
    expect(navigateMock).toHaveBeenCalledWith("/workbench/explore?section=rules");
  });
});

// ---------------------------------------------------------------------------
// Selection -> action
// ---------------------------------------------------------------------------

describe("running a command", () => {
  it("opens a recent entity pivot's profile in the side panel", () => {
    useUIStore.setState({ sidePanelStack: [] });
    useIntelStore.setState({
      recentPivots: [{ type: "country", id: "co1", label: "Iran", timestamp: Date.now() }],
    });
    const { input } = renderField();
    type(input, ">");

    fireEvent.click(screen.getByText("Iran").closest("button")!);
    expect(useUIStore.getState().sidePanelStack).toEqual([{ kind: "entity", type: "country", id: "co1", label: "Iran" }]);
    expect(navigateMock).not.toHaveBeenCalled();
    expect(menu()).not.toBeInTheDocument();
  });

  it("sets the workbench section before navigating for section-scoped commands", () => {
    const { input } = renderField();
    type(input, ">");
    fireEvent.click(screen.getByText("CVEs").closest("button")!);

    expect(useIntelStore.getState().activeSection).toBe("cves");
    expect(navigateMock).toHaveBeenCalledWith("/workbench/explore?section=cves");
  });

  it.each([
    ["Ask Copilot", () => useUIStore.getState().copilotOpen],
    ["Add feed", () => useUIStore.getState().addFeedOpen],
    ["Ingest files, URLs or text", () => useUIStore.getState().ingestOpen],
    ["Keyboard shortcuts", () => useUIStore.getState().shortcutsHelpOpen],
  ])("opens %s as a modal instead of navigating", (label, isOpen) => {
    const { input } = renderField();
    type(input, ">");
    fireEvent.click(screen.getByText(label).closest("button")!);

    expect(isOpen()).toBe(true);
    expect(navigateMock).not.toHaveBeenCalled();
    expect(menu()).not.toBeInTheDocument();
  });

  it("offers the /search route as a command", () => {
    const { input } = renderField();
    type(input, ">search");
    fireEvent.click(screen.getByText("Search").closest("button")!);
    expect(navigateMock).toHaveBeenCalledWith("/search");
  });
});

// ---------------------------------------------------------------------------
// Vocabulary hygiene
// ---------------------------------------------------------------------------

describe("command vocabulary", () => {
  it("gives every command either a route or a special action, never both", () => {
    for (const action of QUICK_ACTIONS) {
      if (action.special) expect(action.path).toBe("");
      else expect(action.path.startsWith("/")).toBe(true);
    }
  });

  it("has no duplicate labels", () => {
    const labels = QUICK_ACTIONS.map((a) => a.label);
    expect(new Set(labels).size).toBe(labels.length);
  });
});
