import type { ReactNode } from "react";
import { renderHook, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";

const get = vi.fn();
vi.mock("@/api/client", () => ({ default: { get: (...args: unknown[]) => get(...args) } }));

let role: string | undefined = "user";
let visitor = false;
vi.mock("@/stores/authStore", () => ({
  useAuthStore: (selector: (s: { user?: { role?: string } }) => unknown) => selector({ user: role ? { role } : undefined }),
  useIsVisitor: () => visitor,
}));

import { useMayOpenEditor } from "../useAutomationPlatform";

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

describe("useMayOpenEditor", () => {
  beforeEach(() => {
    get.mockReset();
    role = "user";
    visitor = false;
  });

  it("is true for an admin without asking the server", () => {
    role = "admin";
    const { result } = renderHook(() => useMayOpenEditor(), { wrapper });
    expect(result.current).toBe(true);
    expect(get).not.toHaveBeenCalled();
  });

  it("is false for a user while the editor is admin-only", async () => {
    get.mockResolvedValue({ data: { mode: "admins", may_open: false } });
    const { result } = renderHook(() => useMayOpenEditor(), { wrapper });
    await waitFor(() => expect(get).toHaveBeenCalled());
    expect(result.current).toBe(false);
  });

  it("is true for a user once the server says the editor is open to every account", async () => {
    get.mockResolvedValue({ data: { mode: "all_users", may_open: true } });
    const { result } = renderHook(() => useMayOpenEditor(), { wrapper });
    expect(result.current).toBe(false);
    await waitFor(() => expect(result.current).toBe(true));
  });

  it("is false for a visitor without asking the server", () => {
    role = undefined;
    visitor = true;
    const { result } = renderHook(() => useMayOpenEditor(), { wrapper });
    expect(result.current).toBe(false);
    expect(get).not.toHaveBeenCalled();
  });
});
