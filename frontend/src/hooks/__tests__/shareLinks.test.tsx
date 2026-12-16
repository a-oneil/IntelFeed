import { act, renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import api from "@/api/client";
import { makeShareHooks } from "../shareLinks";

const hooks = makeShareHooks<string>({
  idsKey: ["thing-shares", "ids"],
  idsUrl: "/thing-shares",
  linkKey: (id) => ["thing-share", id],
  linkUrl: (id) => `/things/${id}/share`,
});

const LINK = { token: "tok", url: "/shared/thing/tok", created_at: "2026-12-01T00:00:00Z", expires_at: null };

function setup() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>;
  return { client, wrapper };
}

describe("makeShareHooks", () => {
  afterEach(() => vi.restoreAllMocks());

  it("reads one item's link from its URL and skips the request without an item", async () => {
    const get = vi.spyOn(api, "get").mockResolvedValue({ data: LINK });
    const { wrapper } = setup();
    const { result } = renderHook(() => hooks.useShareLink("a"), { wrapper });
    await waitFor(() => expect(result.current.data).toEqual(LINK));
    expect(get).toHaveBeenCalledWith("/things/a/share");

    renderHook(() => hooks.useShareLink(undefined), { wrapper });
    expect(get).toHaveBeenCalledTimes(1);
  });

  it("caches a new link and refreshes the shared ids; revoking clears the link", async () => {
    vi.spyOn(api, "post").mockResolvedValue({ data: LINK });
    vi.spyOn(api, "delete").mockResolvedValue({ data: null });
    const { client, wrapper } = setup();
    const invalidate = vi.spyOn(client, "invalidateQueries");

    const create = renderHook(() => hooks.useCreateShareLink(), { wrapper });
    await act(() => create.result.current.mutateAsync("a"));
    expect(client.getQueryData(["thing-share", "a"])).toEqual(LINK);
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ["thing-shares", "ids"] });

    const revoke = renderHook(() => hooks.useRevokeShareLink(), { wrapper });
    await act(() => revoke.result.current.mutateAsync("a"));
    expect(client.getQueryData(["thing-share", "a"])).toBeNull();
  });
});
