import { beforeEach, describe, expect, it, vi } from "vitest";
import { openLinkedEntryAt } from "@/utils/openEntry";
import { useUIStore } from "@/stores/uiStore";
import { useIntelStore } from "@/stores/intelStore";

describe("openLinkedEntryAt", () => {
  beforeEach(() => {
    useUIStore.setState({ readerOpen: false, selectedEntryId: null, selectedThreadSlug: null, storyDockEntryId: null });
  });

  it("docks a linked article beside the article being read in the feed", () => {
    useUIStore.setState({ readerOpen: true, selectedEntryId: "a" });
    openLinkedEntryAt("/", "b");
    expect(useUIStore.getState().selectedEntryId).toBe("a");
    expect(useUIStore.getState().storyDockEntryId).toBe("b");
  });

  it("docks beside an open story too", () => {
    useUIStore.setState({ readerOpen: true, selectedThreadSlug: "story" });
    openLinkedEntryAt("/feeds", "b");
    expect(useUIStore.getState().storyDockEntryId).toBe("b");
  });

  it("opens the article in the reader when nothing is open, or it is the one already open", () => {
    openLinkedEntryAt("/", "b");
    expect(useUIStore.getState().selectedEntryId).toBe("b");
    expect(useUIStore.getState().storyDockEntryId).toBeNull();
    openLinkedEntryAt("/", "b");
    expect(useUIStore.getState().storyDockEntryId).toBeNull();
  });

  it("uses the workbench's own docked reader under /workbench", () => {
    const open = vi.spyOn(useIntelStore.getState(), "openWorkbenchReader");
    useUIStore.setState({ readerOpen: true, selectedEntryId: "a" });
    openLinkedEntryAt("/workbench/explore", "b");
    expect(open).toHaveBeenCalledWith("b");
    expect(useUIStore.getState().storyDockEntryId).toBeNull();
    open.mockRestore();
  });

  it("has no dock on the search page, which has a reader of its own", () => {
    useUIStore.setState({ readerOpen: true, selectedEntryId: "a" });
    openLinkedEntryAt("/search", "b");
    expect(useUIStore.getState().selectedEntryId).toBe("b");
    expect(useUIStore.getState().storyDockEntryId).toBeNull();
  });
});
