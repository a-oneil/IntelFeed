import { renderHook, act } from "@testing-library/react";
import { describe, it, expect, beforeEach, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { useUIStore } from "@/stores/uiStore";
import { useIntelStore } from "@/stores/intelStore";
import { useOpenCopilotForPage } from "@/hooks/useOpenCopilotForPage";

let pathname = "/";
vi.mock("react-router-dom", () => ({
  useLocation: () => ({ pathname }),
  useParams: () => ({}),
}));

function setup(isMobile = false) {
  const queryClient = new QueryClient();
  queryClient.setQueryData(["entry", "e1"], { id: "e1", title: "Akira hits a hospital" });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );
  return renderHook(() => useOpenCopilotForPage(isMobile), { wrapper }).result;
}

describe("useOpenCopilotForPage", () => {
  beforeEach(() => {
    pathname = "/";
    useUIStore.setState({
      copilotOpen: false,
      copilotCollapsed: false,
      copilotSeed: null,
      copilotPinnedKey: null,
      copilotActiveConversationId: null,
      readerOpen: false,
      selectedEntryId: null,
    });
    useIntelStore.setState({ workbenchReaderEntryId: null });
  });

  it("pins the open article, with its title, when opening", () => {
    useUIStore.setState({ readerOpen: true, selectedEntryId: "e1" });
    const open = setup();
    act(() => open.current());
    const s = useUIStore.getState();
    expect(s.copilotOpen).toBe(true);
    expect(s.copilotSeed).toEqual({
      context: { entry_id: "e1", label: "Akira hits a hospital" },
      lockContext: true,
    });
    expect(s.copilotPinnedKey).toBe("entry:e1");
  });

  it("pins the entity on an entity profile page", () => {
    pathname = "/workbench/threat_actor/a1";
    const open = setup();
    act(() => open.current());
    expect(useUIStore.getState().copilotSeed?.context).toEqual({ entity_type: "threat_actor", entity_id: "a1" });
  });

  it("reopens a conversation under way as it was, on another page", () => {
    useUIStore.setState({ readerOpen: true, selectedEntryId: "e1", copilotPinnedKey: "entry:e0", copilotActiveConversationId: "c1" });
    const open = setup();
    act(() => open.current());
    const s = useUIStore.getState();
    expect(s.copilotOpen).toBe(true);
    expect(s.copilotSeed).toBeNull();
    expect(s.copilotActiveConversationId).toBe("c1");
  });

  it("keeps the thread when it is already pinned to this page", () => {
    useUIStore.setState({ readerOpen: true, selectedEntryId: "e1", copilotOpen: true, copilotCollapsed: true, copilotPinnedKey: "entry:e1" });
    const open = setup();
    act(() => open.current());
    const s = useUIStore.getState();
    expect(s.copilotSeed).toBeNull();
    expect(s.copilotCollapsed).toBe(false);
  });

  it("just opens on a page with no subject", () => {
    pathname = "/settings";
    const open = setup();
    act(() => open.current());
    const s = useUIStore.getState();
    expect(s.copilotOpen).toBe(true);
    expect(s.copilotSeed).toBeNull();
  });

  it("collapses an expanded dock without re-pinning", () => {
    useUIStore.setState({ readerOpen: true, selectedEntryId: "e1", copilotOpen: true, copilotCollapsed: false });
    const open = setup();
    act(() => open.current());
    const s = useUIStore.getState();
    expect(s.copilotCollapsed).toBe(true);
    expect(s.copilotSeed).toBeNull();
  });
});
