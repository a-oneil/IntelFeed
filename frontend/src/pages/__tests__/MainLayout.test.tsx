import { render, screen } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach } from "vitest";

// Mock react-router-dom
vi.mock("react-router-dom", () => ({
  useSearchParams: () => [new URLSearchParams(), vi.fn()],
}));

// Mock child components
vi.mock("@/components/Sidebar", () => ({
  Sidebar: () => <div data-testid="sidebar">Sidebar</div>,
}));
vi.mock("@/components/EntryList", () => ({
  EntryList: () => <div data-testid="entry-list">EntryList</div>,
}));
vi.mock("@/components/EntryReader", () => ({
  EntryReader: ({ entryId }: { entryId: string }) => (
    <div data-testid="entry-reader">EntryReader: {entryId}</div>
  ),
}));
vi.mock("@/components/AudioPlayer", () => ({
  AudioPlayer: () => <div data-testid="audio-player">AudioPlayer</div>,
}));
vi.mock("@/components/KeyboardShortcutsHelp", () => ({
  KeyboardShortcutsHelp: () => <div data-testid="shortcuts-help">ShortcutsHelp</div>,
}));
vi.mock("@/components/AppHeader", () => ({
  AppHeader: () => <div data-testid="app-header">Header</div>,
}));
vi.mock("@/components/ResizeHandle", () => ({
  ResizeHandle: () => null,
}));
vi.mock("@/components/ThreadReader", () => ({
  ThreadReader: () => <div data-testid="thread-reader">ThreadReader</div>,
}));
vi.mock("@/components/sidePanel/AppSidePanel", () => ({
  AppSidePanel: () => null,
}));

// Mock hooks
vi.mock("@/hooks/useSwipe", () => ({
  useSwipe: () => () => {},
}));

// Mock CSS module
vi.mock("./MainLayout.module.css", () => ({
  default: {
    layout: "layout",
    sidebar: "sidebar",
    collapsed: "collapsed",
    main: "main",
    entryList: "entryList",
    withReader: "withReader",
    reader: "reader",
    fullPanel: "fullPanel",
    withPlayer: "withPlayer",
  },
}));

// Mock hooks and stores
const mockUseSSE = vi.fn();
vi.mock("@/hooks/useSSE", () => ({
  useSSE: () => mockUseSSE(),
}));

vi.mock("@/hooks/useExport", () => ({
  exportEntry: vi.fn(),
}));

const mockMarkRead = vi.fn();
// Stands in for the hook module's "marked unread by hand" set.
const mockKeptUnread = new Set<string>();
vi.mock("@/hooks/useEntries", () => ({
  useMarkRead: () => ({ mutate: mockMarkRead }),
  consumeKeptUnread: (id: string) => mockKeptUnread.delete(id),
  clearKeptUnread: (id: string) => {
    mockKeptUnread.delete(id);
  },
}));

const mockUIState = {
  sidebarCollapsed: false,
  readerOpen: false,
  selectedEntryId: null as string | null,
  setSelectedEntry: vi.fn(),
  setReaderOpen: vi.fn(),
  toggleSidebar: vi.fn(),
  sidebarWidth: 280,
  setSidebarWidth: vi.fn(),
  entryListWidth: 400,
  setEntryListWidth: vi.fn(),
  entryListCollapsed: false,
  setEntryListCollapsed: vi.fn(),
  markReadOnScroll: false,
  setSidebarCollapsed: vi.fn(),
  activeReaderPanel: null as string | null,
  setActiveReaderPanel: vi.fn(),
  railWidths: {} as Record<string, number>,
  setRailWidth: vi.fn(),
  resetRailWidth: vi.fn(),
  selectedThreadSlug: null as string | null,
  setSelectedThread: vi.fn(),
  sidePanelStack: [] as unknown[],
  storyDockEntryId: null as string | null,
  closeStoryDock: vi.fn(),
  shortcutsHelpOpen: false,
  openShortcutsHelp: vi.fn(),
  closeShortcutsHelp: vi.fn(),
  toggleShortcutsHelp: vi.fn(),
  requestCommandMode: vi.fn(),
};

vi.mock("@/stores/uiStore", () => ({
  useUIStore: Object.assign(
    (selector: (s: typeof mockUIState) => unknown) => selector(mockUIState),
    { getState: () => mockUIState }
  ),
}));

vi.mock("@/stores/playerStore", () => ({
  usePlayerStore: (selector: (s: { currentTrack: null; mode: string; speechTrack: null; isPlaying: boolean }) => unknown) =>
    selector({ currentTrack: null, mode: "audio", speechTrack: null, isPlaying: false }),
}));

import { MainLayout } from "../MainLayout";

describe("MainLayout", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockUIState.sidebarCollapsed = false;
    mockUIState.readerOpen = false;
    mockUIState.selectedEntryId = null;
    mockUIState.markReadOnScroll = false;
    mockKeptUnread.clear();
  });

  it("auto-read marks the article read when the reader is closed", () => {
    mockUIState.markReadOnScroll = true;
    mockUIState.readerOpen = true;
    mockUIState.selectedEntryId = "entry-1";
    const { rerender } = render(<MainLayout />);

    mockUIState.readerOpen = false;
    mockUIState.selectedEntryId = null;
    rerender(<MainLayout />);

    expect(mockMarkRead).toHaveBeenCalledWith("entry-1");
  });

  it("auto-read leaves an article marked unread while open unread", () => {
    mockUIState.markReadOnScroll = true;
    mockUIState.readerOpen = true;
    mockUIState.selectedEntryId = "entry-1";
    const { rerender } = render(<MainLayout />);

    // The reader's "Unread" button runs while the article is open.
    mockKeptUnread.add("entry-1");
    mockUIState.readerOpen = false;
    mockUIState.selectedEntryId = null;
    rerender(<MainLayout />);

    expect(mockMarkRead).not.toHaveBeenCalled();
    // Only that one visit is exempt; the next time it is opened and left, it is read.
    mockUIState.selectedEntryId = "entry-1";
    rerender(<MainLayout />);
    mockUIState.selectedEntryId = "entry-2";
    rerender(<MainLayout />);
    expect(mockMarkRead).toHaveBeenCalledWith("entry-1");
  });

  it("a mark-unread made before opening the article doesn't exempt the visit", () => {
    mockUIState.markReadOnScroll = true;
    mockKeptUnread.add("entry-1");
    mockUIState.selectedEntryId = "entry-1";
    const { rerender } = render(<MainLayout />);

    mockUIState.selectedEntryId = "entry-2";
    rerender(<MainLayout />);

    expect(mockMarkRead).toHaveBeenCalledWith("entry-1");
  });

  it("renders sidebar and entry list", () => {
    render(<MainLayout />);

    expect(screen.getByTestId("sidebar")).toBeInTheDocument();
    expect(screen.getByTestId("entry-list")).toBeInTheDocument();
  });

  it("does not own the live-events connection", () => {
    render(<MainLayout />);

    // `useSSE` is mounted in App, not here. Mounted in MainLayout, every trip to a SidebarLayout route (search, settings, workbench) tore the connection down and rebuilt it, and the rebuild races its own unmount, leaking an EventSource stuck in CONNECTING each time until the browser's per-origin connection pool is exhausted and every request in the app hangs.
    expect(mockUseSSE).not.toHaveBeenCalled();
  });

  it("does not show reader when closed", () => {
    mockUIState.readerOpen = false;
    mockUIState.selectedEntryId = null;

    render(<MainLayout />);

    expect(screen.queryByTestId("entry-reader")).not.toBeInTheDocument();
  });

  it("shows reader when open with a selected entry", () => {
    mockUIState.readerOpen = true;
    mockUIState.selectedEntryId = "entry-123";

    render(<MainLayout />);

    const reader = screen.getByTestId("entry-reader");
    expect(reader).toBeInTheDocument();
    expect(reader).toHaveTextContent("EntryReader: entry-123");
  });

  it("does not show reader when readerOpen is true but no entry selected", () => {
    mockUIState.readerOpen = true;
    mockUIState.selectedEntryId = null;

    render(<MainLayout />);

    expect(screen.queryByTestId("entry-reader")).not.toBeInTheDocument();
  });
});
