import { beforeEach, describe, expect, it, vi } from "vitest";

const post = vi.fn(() => Promise.resolve({}));
vi.mock("axios", () => ({ default: { post: (...args: unknown[]) => post(...(args as [])) } }));

import type { User } from "@/api/types";
import { useAuthStore } from "@/stores/authStore";

const user = (id: string, role = "user") => ({ id, username: id, role }) as unknown as User;

describe("impersonation", () => {
  beforeEach(() => {
    post.mockClear();
    localStorage.clear();
    useAuthStore.setState({
      accessToken: "admin-access",
      refreshToken: "admin-refresh",
      user: user("admin", "admin"),
      impersonation: null,
    });
  });

  const start = () =>
    useAuthStore.getState().startImpersonation({
      access_token: "imp-access",
      refresh_token: "imp-refresh",
      expires_at: "2026-12-18T12:00:00Z",
      user: user("alice"),
    });

  it("swaps to the user's session and keeps the admin's", () => {
    localStorage.setItem("intelfeed-ui", "{}");
    start();
    const s = useAuthStore.getState();
    expect(s.accessToken).toBe("imp-access");
    expect(s.user?.username).toBe("alice");
    expect(s.impersonation?.admin.refreshToken).toBe("admin-refresh");
    // The admin's workspace state isn't carried into the user's account.
    expect(localStorage.getItem("intelfeed-ui")).toBeNull();
  });

  it("does not nest a second impersonation", () => {
    start();
    useAuthStore.getState().startImpersonation({
      access_token: "x",
      refresh_token: "y",
      expires_at: "2026-12-18T12:00:00Z",
      user: user("bob"),
    });
    expect(useAuthStore.getState().user?.username).toBe("alice");
    expect(useAuthStore.getState().impersonation?.admin.user?.username).toBe("admin");
  });

  it("ending revokes the user's tokens and restores the admin", () => {
    start();
    useAuthStore.getState().endImpersonation();
    const s = useAuthStore.getState();
    expect(s.impersonation).toBeNull();
    expect(s.accessToken).toBe("admin-access");
    expect(s.user?.username).toBe("admin");
    expect(post).toHaveBeenCalledWith(
      "/api/auth/logout",
      { refresh_token: "imp-refresh" },
      { headers: { Authorization: "Bearer imp-access" } }
    );
  });

  it("signing out while impersonating revokes both sessions", () => {
    start();
    useAuthStore.getState().logout();
    expect(useAuthStore.getState().accessToken).toBeNull();
    expect(useAuthStore.getState().impersonation).toBeNull();
    const revoked = post.mock.calls.map((c) => (c as unknown[])[1]);
    expect(revoked).toEqual([{ refresh_token: "imp-refresh" }, { refresh_token: "admin-refresh" }]);
  });
});
