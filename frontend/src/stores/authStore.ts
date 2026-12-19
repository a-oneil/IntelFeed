import axios from "axios";
import { create } from "zustand";
import { persist } from "zustand/middleware";
import type { User } from "@/api/types";
import { queryClient } from "@/queryClient";
import { clearUserScopedState } from "@/stores/clearUserScopedState";

/** An admin acting as another account (Settings → Users → Act as). The admin's own session waits here until they return to it. */
export interface Impersonation {
  admin: { accessToken: string | null; refreshToken: string | null; user: User | null };
  /** ISO time the server ends the session; it can't be renewed past this. */
  expiresAt: string;
}

interface AuthState {
  accessToken: string | null;
  refreshToken: string | null;
  user: User | null;
  impersonation: Impersonation | null;
  /** Public read-only mode is on (from /auth/registration-status). Not persisted. */
  publicReadOnly: boolean;
  /** registration-status has answered at least once this page load. */
  publicReadOnlyKnown: boolean;
  setPublicReadOnly: (on: boolean) => void;
  setTokens: (access: string, refresh: string) => void;
  setUser: (user: User) => void;
  logout: () => void;
  /** Swap to the session POST /admin/users/{id}/impersonate returned, keeping the admin's to return to. The caller reloads the page. */
  startImpersonation: (session: { access_token: string; refresh_token: string; expires_at: string; user: User }) => void;
  /** Revoke the impersonation tokens and restore the admin's session. The caller reloads the page. */
  endImpersonation: () => void;
  isAuthenticated: () => boolean;
}

function revokeSession(accessToken: string | null, refreshToken: string | null) {
  if (!accessToken) return;
  axios
    .post("/api/auth/logout", { refresh_token: refreshToken }, { headers: { Authorization: `Bearer ${accessToken}` } })
    .catch(() => {});
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set, get) => ({
      accessToken: null,
      refreshToken: null,
      user: null,
      impersonation: null,
      publicReadOnly: false,
      publicReadOnlyKnown: false,
      setPublicReadOnly: (on) => set({ publicReadOnly: on, publicReadOnlyKnown: true }),
      setTokens: (access, refresh) => set({ accessToken: access, refreshToken: refresh }),
      setUser: (user) => set({ user }),
      logout: () => {
        const { accessToken, refreshToken, impersonation } = get();
        // Fire-and-forget server-side revocation. Signing out while acting as someone signs the admin out too.
        revokeSession(accessToken, refreshToken);
        if (impersonation) revokeSession(impersonation.admin.accessToken, impersonation.admin.refreshToken);
        set({ accessToken: null, refreshToken: null, user: null, impersonation: null });
        queryClient.clear();
        // Don't leave this account's workspace state behind for the next login
        clearUserScopedState();
      },
      startImpersonation: (session) => {
        const { accessToken, refreshToken, user, impersonation } = get();
        // Acting as a second account from inside the first would lose the admin's session.
        if (impersonation) return;
        set({
          accessToken: session.access_token,
          refreshToken: session.refresh_token,
          user: session.user,
          impersonation: { admin: { accessToken, refreshToken, user }, expiresAt: session.expires_at },
        });
        queryClient.clear();
        // The admin's workspace state (selected feed, table layouts, reader prefs) must not be uploaded onto the user's account.
        clearUserScopedState();
      },
      endImpersonation: () => {
        const { accessToken, refreshToken, impersonation } = get();
        if (!impersonation) return;
        revokeSession(accessToken, refreshToken);
        set({ ...impersonation.admin, impersonation: null });
        queryClient.clear();
        clearUserScopedState();
      },
      isAuthenticated: () => !!(get().accessToken || get().refreshToken),
    }),
    {
      name: "intelfeed-auth",
      partialize: (state) => ({
        accessToken: state.accessToken,
        refreshToken: state.refreshToken,
        user: state.user,
        impersonation: state.impersonation,
      }),
    }
  )
);

type AuthSnapshot = Pick<AuthState, "accessToken" | "refreshToken" | "user" | "publicReadOnly">;

/** A visitor: nobody signed in, and the instance lets visitors browse read-only. */
export const selectIsVisitor = (s: AuthSnapshot) => !s.accessToken && !s.refreshToken && s.publicReadOnly;
export const selectIsAdmin = (s: AuthSnapshot) => s.user?.role === "admin";
/** Signed in: may see and use controls that change something. */
export const selectCanWrite = (s: AuthSnapshot) => !!(s.accessToken || s.refreshToken);

export const useIsVisitor = () => useAuthStore(selectIsVisitor);
export const useIsAdmin = () => useAuthStore(selectIsAdmin);
export const useCanWrite = () => useAuthStore(selectCanWrite);

/** Where logging out lands: the public view when visitors may browse, else the login page. */
export const logoutDestination = () => (useAuthStore.getState().publicReadOnly ? "/" : "/login");

/** Outside React: is this browser a visitor right now? (Personal-state writes no-op for one.) */
export const isVisitorNow = () => selectIsVisitor(useAuthStore.getState());
