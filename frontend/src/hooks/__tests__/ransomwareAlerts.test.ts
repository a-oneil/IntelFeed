import { beforeEach, describe, expect, it, vi } from "vitest";

const setUser = vi.fn();

vi.mock("@/stores/authStore", () => ({
  useAuthStore: { getState: () => ({ setUser }) },
}));

vi.mock("@/api/client", () => ({
  default: { get: vi.fn(), patch: vi.fn() },
}));

vi.mock("sonner", () => ({
  toast: { warning: vi.fn() },
}));

import { toast } from "sonner";
import api from "@/api/client";
import { RANSOMWARE_SEEN_KEY } from "@/utils/ransomwareCatchUp";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const mockedApi = api as any;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const mockedToast = toast as any;

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

function row(n: number, createdAt: string) {
  return { id: `d${n}`, victim_name: `Victim ${n}`, group_name: "Qilin", watch_reason: "watched group", created_at: createdAt };
}

/** A fresh copy of the module per test: it remembers the newest marker it has saved. */
async function load() {
  vi.resetModules();
  return import("../ransomwareAlerts");
}

function serve(settings: Record<string, unknown>, items: unknown[] = [], total = items.length) {
  mockedApi.get.mockImplementation((url: string) =>
    Promise.resolve(url === "/auth/me" ? { data: { settings } } : { data: { items, total } }),
  );
  mockedApi.patch.mockResolvedValue({ data: { settings } });
}

describe("catchUpRansomwareAlerts", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("starts the marker at now on a first run and shows nothing", async () => {
    const { catchUpRansomwareAlerts } = await load();
    serve({});

    await catchUpRansomwareAlerts(vi.fn());

    expect(mockedApi.get).toHaveBeenCalledTimes(1);
    expect(mockedToast.warning).not.toHaveBeenCalled();
    const [url, body] = mockedApi.patch.mock.calls[0];
    expect(url).toBe("/auth/me/settings");
    expect(Math.abs(Date.parse(body.settings[RANSOMWARE_SEEN_KEY]) - Date.now())).toBeLessThan(5000);
  });

  it("shows what arrived after the marker and moves the marker to the newest", async () => {
    const { catchUpRansomwareAlerts } = await load();
    const marker = iso(5 * HOUR);
    const newest = iso(1 * HOUR);
    serve({ [RANSOMWARE_SEEN_KEY]: marker }, [row(2, newest), row(1, iso(2 * HOUR))]);

    await catchUpRansomwareAlerts(vi.fn());

    expect(mockedApi.get).toHaveBeenLastCalledWith("/ransomware/disclosures", {
      params: { watched_only: true, created_after: marker, limit: 50 },
    });
    expect(mockedToast.warning).toHaveBeenCalledTimes(2);
    expect(mockedToast.warning).toHaveBeenCalledWith("Leak-site hit: Victim 2 posted by Qilin", {
      id: "ransomware-disclosure-d2",
      description: "Matched your watched group",
    });
    expect(mockedApi.patch).toHaveBeenCalledWith("/auth/me/settings", { settings: { [RANSOMWARE_SEEN_KEY]: newest } });
    expect(setUser).toHaveBeenCalled();
  });

  it("folds the overflow into one toast that opens the Ransomware page", async () => {
    const { catchUpRansomwareAlerts } = await load();
    const open = vi.fn();
    const items = [1, 2, 3, 4, 5].map((n) => row(n, iso(n * HOUR)));
    serve({ [RANSOMWARE_SEEN_KEY]: iso(24 * HOUR) }, items, 5);

    await catchUpRansomwareAlerts(open);

    expect(mockedToast.warning).toHaveBeenCalledTimes(4);
    const [text, options] = mockedToast.warning.mock.calls[3];
    expect(text).toBe("2 more leak-site hits on your watchlist");
    options.action.onClick();
    expect(open).toHaveBeenCalled();
  });

  it("writes nothing when nothing is new", async () => {
    const { catchUpRansomwareAlerts } = await load();
    serve({ [RANSOMWARE_SEEN_KEY]: iso(HOUR) });

    await catchUpRansomwareAlerts(vi.fn());

    expect(mockedToast.warning).not.toHaveBeenCalled();
    expect(mockedApi.patch).not.toHaveBeenCalled();
  });
});

describe("markRansomwareAlertsSeen", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("never moves the marker back", async () => {
    const { markRansomwareAlertsSeen } = await load();
    mockedApi.patch.mockResolvedValue({ data: { settings: {} } });

    await markRansomwareAlertsSeen("2026-12-20T10:00:00.000Z");
    await markRansomwareAlertsSeen("2026-12-19T10:00:00.000Z");
    await markRansomwareAlertsSeen("2026-12-20T10:00:00.000Z");

    expect(mockedApi.patch).toHaveBeenCalledTimes(1);
  });
});
