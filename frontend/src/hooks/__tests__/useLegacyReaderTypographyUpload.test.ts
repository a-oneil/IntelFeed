import { renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { useAuthStore } from "@/stores/authStore";
import { useUIStore } from "@/stores/uiStore";
import { useLegacyReaderTypographyUpload } from "../useReadingPrefs";

const { get, patch } = vi.hoisted(() => ({ get: vi.fn(), patch: vi.fn() }));
vi.mock("@/api/client", () => ({ default: { get, patch } }));

const USER = { id: "u1", username: "a", settings: {} };

describe("useLegacyReaderTypographyUpload", () => {
  afterEach(() => {
    vi.clearAllMocks();
    useAuthStore.setState({ user: null });
    useUIStore.setState({ legacyReaderTypography: null });
  });

  it("keeps a size the account already has, even when this browser's copy of the account lacks it", async () => {
    // This browser's stored copy has no reader size; the server's account (set on another device) does.
    useAuthStore.setState({ user: USER as never });
    useUIStore.setState({ legacyReaderTypography: { fontSize: 20 } });
    get.mockResolvedValue({ data: { ...USER, settings: { reader_font_size: 17 } } });

    renderHook(() => useLegacyReaderTypographyUpload());

    await waitFor(() => expect(useUIStore.getState().legacyReaderTypography).toBeNull());
    expect(get).toHaveBeenCalledWith("/auth/me");
    expect(patch).not.toHaveBeenCalled();
  });

  it("saves this browser's size when the account has none", async () => {
    useAuthStore.setState({ user: USER as never });
    useUIStore.setState({ legacyReaderTypography: { fontSize: 20 } });
    get.mockResolvedValue({ data: USER });
    patch.mockResolvedValue({ data: { ...USER, settings: { reader_font_size: 20 } } });

    renderHook(() => useLegacyReaderTypographyUpload());

    await waitFor(() => expect(useUIStore.getState().legacyReaderTypography).toBeNull());
    expect(patch).toHaveBeenCalledWith("/auth/me/settings", { settings: { reader_font_size: 20 } });
  });
});
