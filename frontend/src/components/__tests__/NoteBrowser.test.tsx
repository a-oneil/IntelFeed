import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { useUIStore } from "@/stores/uiStore";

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

const mockUndoableDelete = vi.fn();

vi.mock("@/hooks/useNotes", () => ({
  useNotes: () => ({
    data: {
      items: [
        {
          id: "n1",
          created_by: "u1",
          entry_id: null,
          title: "Analysis Report",
          content_markdown: "## Findings\n\nKey takeaways from the analysis...",
          content_html: null,
          tags: ["analysis"],
          is_pinned: true,
          created_at: "2026-03-01T00:00:00Z",
          updated_at: "2026-03-01T00:00:00Z",
          creator_username: "analyst",
          entry_title: null,
          feed_title: null,
        },
        {
          id: "n2",
          created_by: "u2",
          entry_id: "e1",
          title: "Article Notes",
          content_markdown: "Some observations",
          content_html: "<p>Some observations</p>",
          tags: [],
          is_pinned: false,
          created_at: "2026-02-28T00:00:00Z",
          updated_at: "2026-02-28T00:00:00Z",
          creator_username: "someone",
          entry_title: "CVE Article",
          feed_title: "Security Blog",
        },
      ],
      total: 2,
    },
    isLoading: false,
  }),
  useDeleteNote: () => ({ mutate: vi.fn() }),
  useCreateNote: () => ({ mutate: vi.fn(), mutateAsync: vi.fn() }),
  useUpdateNote: () => ({ mutate: vi.fn(), mutateAsync: vi.fn() }),
}));

vi.mock("@/hooks/useExport", () => ({
  exportMarkdownNote: vi.fn(),
}));

vi.mock("@/hooks/useTelemetrySources", () => ({
  useAllTelemetryNotes: () => ({
    data: {
      items: [
        {
          id: "t1",
          source_name: "AWS GuardDuty",
          user_id: "u1",
          username: "analyst",
          url: "https://docs.aws.amazon.com/guardduty/x",
          page_title: "Finding types",
          quote: "Needs the agent",
          content: "**EC2** fleet has no agent",
          created_at: "2026-02-27T00:00:00Z",
          updated_at: "2026-02-27T00:00:00Z",
        },
      ],
      total: 1,
    },
    isLoading: false,
  }),
  useDeleteTelemetryNote: () => ({ mutate: vi.fn() }),
  useUpdateTelemetryNote: () => ({ mutate: vi.fn(), mutateAsync: vi.fn() }),
}));

vi.mock("@/hooks/useEntityNotes", () => ({
  useAllEntityNotes: () => ({
    data: {
      items: [
        {
          id: "en1",
          entity_type: "threat_actor",
          entity_id: "a1",
          user_id: "u1",
          title: null,
          content: "Pivoted to **edge devices** in March",
          note_type: "general",
          tags: [],
          created_at: "2026-02-26T00:00:00Z",
          updated_at: "2026-02-26T00:00:00Z",
          username: "analyst",
          entity_name: "APT29",
        },
      ],
      total: 1,
    },
    isLoading: false,
  }),
  useDeleteEntityNote: () => ({ mutate: vi.fn() }),
  useUpdateEntityNote: () => ({ mutate: vi.fn(), mutateAsync: vi.fn() }),
}));

const mockCreateShare = vi.fn();
const mockRevokeShare = vi.fn();
const shareState: { link: { token: string; url: string; created_at: string; expires_at: null } | null } = { link: null };
vi.mock("@/hooks/useNoteShares", () => ({
  useNoteShareLink: () => ({ data: shareState.link }),
  useSharedNoteIds: () => ({ data: { note: [], entity: ["en1"], telemetry: [] } }),
  useCreateNoteShareLink: () => ({ mutate: mockCreateShare, isPending: false }),
  useRevokeNoteShareLink: () => ({ mutate: mockRevokeShare, isPending: false }),
  shareUrlOf: (l: { url: string }) => `http://localhost${l.url}`,
}));

vi.mock("@/hooks/useUndoableDelete", () => ({
  useUndoableDelete: () => mockUndoableDelete,
}));

// NoteBody renders markdown via EntityLinkedMarkdown, which scans text for entities via react-query; stub it so tests don't need a QueryClient.
vi.mock("@/hooks/useEntityScan", () => ({
  useEntityScan: () => ({ data: [] }),
}));

vi.mock("@/hooks/useReadingPrefs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/hooks/useReadingPrefs")>();
  return {
    ...actual,
    useReadingPrefs: () => ({
      ...actual.currentReadingPrefs(),
      reader_font_size: 18,
      reader_line_height: 1.7,
      reader_max_width: 720,
    }),
  };
});

vi.mock("@/stores/authStore", () => {
  // Signed in as u1: the author of n1, the entity note and the telemetry note, not of n2.
  const state = { user: { id: "u1", role: "user" } };
  const useAuthStore = (selector: (s: typeof state) => unknown) => selector(state);
  useAuthStore.getState = () => state;
  return { useAuthStore };
});

import { NoteBrowser } from "../NoteBrowser";

function renderAt(path = "/workbench/notes") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <NoteBrowser />
    </MemoryRouter>,
  );
}

describe("NoteBrowser", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useUIStore.setState({ pendingNoteSearch: null, tables: {} });
    shareState.link = null;
  });

  it("lists every kind of note as a table row with its title, attachment, entity type and author", () => {
    renderAt();
    expect(screen.getByText("Analysis Report")).toBeInTheDocument();
    expect(screen.getByText("Article Notes")).toBeInTheDocument();
    expect(screen.getByText("CVE Article")).toBeInTheDocument();
    // An entity note with no title is listed by its first line.
    expect(screen.getByText("Pivoted to edge devices in March")).toBeInTheDocument();
    expect(screen.getByText("APT29")).toBeInTheDocument();
    expect(screen.getByText("Threat Actor")).toBeInTheDocument();
    // A telemetry note is listed by its saved page's title.
    expect(screen.getByText("Finding types")).toBeInTheDocument();
    expect(screen.getByText("Telemetry source")).toBeInTheDocument();
    expect(screen.getByText("Standalone")).toBeInTheDocument();
    expect(screen.getAllByText("analyst").length).toBeGreaterThan(0);
  });

  it("marks pinned notes in the Pinned column, not beside the title", () => {
    useUIStore.getState().setTableColumnVisible("notes", "pinned", true);
    renderAt();
    // One pin per pinned note (n1), in its Pinned cell.
    expect(screen.getAllByRole("img", { name: "Pinned" })).toHaveLength(1);
  });

  it("gives every row an actions menu with Open and Export, and Edit and Delete on the user's own notes", () => {
    renderAt();
    fireEvent.click(screen.getByRole("button", { name: "Actions for Analysis Report" }));
    expect(screen.getByRole("menuitem", { name: /Open/ })).toBeInTheDocument();
    expect(screen.getByRole("menuitem", { name: /Edit/ })).toBeInTheDocument();
    expect(screen.getByRole("menuitem", { name: /Export as Markdown/ })).toBeInTheDocument();
    expect(screen.getByRole("menuitem", { name: /Delete/ })).toBeInTheDocument();
  });

  it("leaves Edit and Delete out of the menu on someone else's note", () => {
    renderAt();
    fireEvent.click(screen.getByRole("button", { name: "Actions for Article Notes" }));
    expect(screen.getByRole("menuitem", { name: /Open/ })).toBeInTheDocument();
    expect(screen.queryByRole("menuitem", { name: /Edit/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("menuitem", { name: /Delete/ })).not.toBeInTheDocument();
  });

  it("opens the note in the editor from the menu's Edit", () => {
    renderAt();
    fireEvent.click(screen.getByRole("button", { name: "Actions for Analysis Report" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /Edit/ }));
    expect(screen.getByRole("button", { name: "Save" })).toBeInTheDocument();
  });

  it("selects several rows and offers bulk export and delete", () => {
    renderAt();
    const boxes = screen.getAllByRole("checkbox");
    fireEvent.click(boxes[1]);
    fireEvent.click(boxes[2]);
    expect(screen.getByText("2 selected")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Export selected" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete selected" })).toBeInTheDocument();
  });

  it("puts Export and Delete in the open note's More menu, for the user's own note", () => {
    renderAt("/workbench/notes?note=note:n1");
    const note = screen.getByRole("region", { name: "Analysis Report" });
    fireEvent.click(within(note).getByRole("button", { name: "More actions" }));
    expect(screen.getByRole("menuitem", { name: /Export as Markdown/ })).toBeInTheDocument();
    expect(screen.getByRole("menuitem", { name: /Delete/ })).toBeInTheDocument();
  });

  it("opens a row full screen, rendered as markdown, with Edit", () => {
    renderAt();
    fireEvent.click(screen.getByText("Analysis Report"));
    const note = screen.getByRole("region", { name: "Analysis Report" });
    expect(within(note).getByRole("heading", { name: "Findings" })).toBeInTheDocument();
    expect(within(note).getByText("Pinned")).toBeInTheDocument();
    fireEvent.click(within(note).getByRole("button", { name: /Edit/ }));
    expect(within(note).getByRole("button", { name: "Save" })).toBeInTheDocument();
    expect(within(note).getByDisplayValue("Analysis Report")).toBeInTheDocument();
  });

  it("sets the open note in the reader's typography", () => {
    renderAt("/workbench/notes?note=note:n1");
    const page = screen.getByRole("region", { name: "Analysis Report" }).parentElement as HTMLElement;
    expect(page.style.getPropertyValue("--note-font-size")).toBe("18px");
    expect(page.style.getPropertyValue("--note-line-height")).toBe("1.7");
    expect(page.style.getPropertyValue("--note-col-width")).toBe("720px");
  });

  it("opens a note from the URL and closes it with Escape", () => {
    renderAt("/workbench/notes?note=telemetry:t1");
    const note = screen.getByRole("region", { name: "Finding types" });
    expect(within(note).getByRole("link", { name: "Finding types" })).toHaveAttribute(
      "href",
      "https://docs.aws.amazon.com/guardduty/x",
    );
    expect(within(note).getByText("Needs the agent").closest("blockquote")).not.toBeNull();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("region", { name: "Finding types" })).not.toBeInTheDocument();
    expect(screen.getByText("Analysis Report")).toBeInTheDocument();
  });

  it("hides Edit and Delete on someone else's note", () => {
    renderAt("/workbench/notes?note=note:n2");
    const note = screen.getByRole("region", { name: "Article Notes" });
    expect(within(note).queryByRole("button", { name: /Edit/ })).not.toBeInTheDocument();
    expect(within(note).queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();
  });

  it("opens the new-note editor full screen from ?create=true", () => {
    renderAt("/workbench/notes?create=true");
    expect(screen.getByRole("button", { name: "Create" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "All notes" })).toBeInTheDocument();
  });

  it("opens the new-note editor from New", () => {
    renderAt();
    fireEvent.click(screen.getByRole("button", { name: "New" }));
    expect(screen.getByRole("button", { name: "Create" })).toBeInTheDocument();
  });

  it("shares the user's own note from the open note", () => {
    renderAt("/workbench/notes?note=note:n1");
    const note = screen.getByRole("region", { name: "Analysis Report" });
    fireEvent.click(within(note).getByRole("button", { name: "Share" }));
    expect(mockCreateShare).toHaveBeenCalledWith({ kind: "note", id: "n1" }, expect.anything());
  });

  it("shows a shared note as shared, with Copy share link and Stop sharing in its Share menu", () => {
    shareState.link = { token: "tok", url: "/shared/note/tok", created_at: "2026-03-01T00:00:00Z", expires_at: null };
    renderAt("/workbench/notes?note=entity:en1");
    const note = screen.getByRole("region", { name: "Pivoted to edge devices in March" });
    // Shared shows on the bar's Share icon only, not as a label in the note.
    expect(within(note).queryByText("Shared", { selector: "span" })).not.toBeInTheDocument();
    fireEvent.click(within(note).getByRole("button", { name: "Shared" }));
    expect(screen.getByRole("menuitem", { name: /Copy share link/ })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("menuitem", { name: /Stop sharing/ }));
    expect(mockRevokeShare).toHaveBeenCalledWith({ kind: "entity", id: "en1" }, expect.anything());
  });

  it("starts the editor with the title the note shows, even for a note with no title of its own", () => {
    renderAt("/workbench/notes?note=entity:en1");
    const note = screen.getByRole("region", { name: "Pivoted to edge devices in March" });
    fireEvent.click(within(note).getByRole("button", { name: /Edit/ }));
    expect(screen.getByDisplayValue("Pivoted to edge devices in March")).toBeInTheDocument();
  });

  it("does not show the note's type on the open note", () => {
    renderAt("/workbench/notes?note=entity:en1");
    expect(screen.queryByText("Entity note")).not.toBeInTheDocument();
  });

  it("offers no Share on someone else's note", () => {
    renderAt("/workbench/notes?note=note:n2");
    const note = screen.getByRole("region", { name: "Article Notes" });
    expect(within(note).queryByRole("button", { name: "Share" })).not.toBeInTheDocument();
  });

  it("puts Share in the row menu of the user's own notes", () => {
    renderAt();
    fireEvent.click(screen.getByRole("button", { name: "Actions for Analysis Report" }));
    fireEvent.click(screen.getByRole("menuitem", { name: /Share/ }));
    expect(mockCreateShare).toHaveBeenCalledWith({ kind: "note", id: "n1" }, expect.anything());
  });

  it("marks shared notes in the Shared column", () => {
    renderAt();
    // Only the entity note has a public link in the fixture.
    expect(screen.getAllByRole("img", { name: "Shared" })).toHaveLength(1);
  });

  it("starts the editor with the whole first line for a note with no title of its own", () => {
    renderAt("/workbench/notes?note=entity:en1");
    fireEvent.click(screen.getByRole("button", { name: /Edit/ }));
    expect(screen.getByDisplayValue("Pivoted to edge devices in March")).toBeInTheDocument();
  });
});
