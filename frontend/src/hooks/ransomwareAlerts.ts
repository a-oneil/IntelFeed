import { toast } from "sonner";
import api from "@/api/client";
import type { PaginatedResponse, User } from "@/api/types";
import { useAuthStore } from "@/stores/authStore";
import {
  RANSOMWARE_SEEN_KEY,
  catchUpSince,
  disclosureToastId,
  disclosureToastText,
  laterOf,
  planCatchUp,
  type CatchUpDisclosure,
} from "@/utils/ransomwareCatchUp";

/** One page is enough for the toasts; the response's total gives the count for the rest. */
const CATCH_UP_PAGE = 50;

// The newest marker this tab has sent, so a slow catch-up can't store an older time over a live alert's.
let latestSaved: string | null = null;
let catchUpRunning = false;

/** Move the account's "told up to here" marker forward. It never moves back. */
export async function markRansomwareAlertsSeen(at: string): Promise<void> {
  const next = laterOf(latestSaved, at);
  if (next === null || next === latestSaved) return;
  latestSaved = next;
  const res = await api.patch<User>("/auth/me/settings", { settings: { [RANSOMWARE_SEEN_KEY]: next } });
  useAuthStore.getState().setUser(res.data);
}

/**
 * Show the watchlist alerts this account missed while no tab was open.
 *
 * Runs each time the events connection opens. The marker is read from the server, not from the copy of the user in this browser, which can be hours old or not loaded yet: treating a stale copy as "no marker" would discard the alerts instead of showing them.
 */
export async function catchUpRansomwareAlerts(openRansomwarePage: () => void): Promise<void> {
  if (catchUpRunning) return;
  catchUpRunning = true;
  try {
    const me = (await api.get<User>("/auth/me")).data;
    const stored = me.settings?.[RANSOMWARE_SEEN_KEY];
    const marker = laterOf(typeof stored === "string" ? stored : null, latestSaved);
    // What the server already holds needs no second write.
    latestSaved = marker;
    const now = new Date();
    const since = catchUpSince(marker, now);
    if (since === null) {
      // First run on this account: start from now, replay nothing.
      await markRansomwareAlertsSeen(now.toISOString());
      return;
    }

    const { data } = await api.get<PaginatedResponse<CatchUpDisclosure>>("/ransomware/disclosures", {
      params: { watched_only: true, created_after: since, limit: CATCH_UP_PAGE },
    });
    const plan = planCatchUp(data.items, data.total, marker);
    for (const d of plan.toasts) {
      toast.warning(disclosureToastText(d), {
        id: disclosureToastId(d.id),
        description: d.watch_reason ? `Matched your ${d.watch_reason}` : undefined,
      });
    }
    if (plan.more > 0) {
      toast.warning(`${plan.more} more leak-site ${plan.more === 1 ? "hit" : "hits"} on your watchlist`, {
        id: "ransomware-disclosures-more",
        action: { label: "Open", onClick: openRansomwarePage },
      });
    }
    // The list is ordered by posting date, so a partial page may not hold the newest arrival: everything up to now has been counted, so now is the marker.
    const seenAt = data.total > data.items.length ? laterOf(plan.seenAt, now.toISOString()) : plan.seenAt;
    if (seenAt) await markRansomwareAlertsSeen(seenAt);
  } finally {
    catchUpRunning = false;
  }
}
