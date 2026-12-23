import { useEffect, useRef, useCallback } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { useAuthStore } from "@/stores/authStore";
import api from "@/api/client";
import { catchUpRansomwareAlerts, markRansomwareAlertsSeen } from "@/hooks/ransomwareAlerts";
import { RANSOMWARE_PAGE, disclosureToastId, disclosureToastText } from "@/utils/ransomwareCatchUp";

const MAX_RETRIES = 10;
const BASE_DELAY_MS = 1000;
const MAX_DELAY_MS = 30000;
const INVALIDATION_DEBOUNCE_MS = 2000;

export function useSSE() {
  const queryClient = useQueryClient();
  // Keyed on the token itself, not just "signed in": a token rotation re-runs connect(), which is what restarts a stream whose retries ran out during an outage. Rotation is rare (the access token lives for hours), so the reconnect costs little.
  const token = useAuthStore((s) => s.accessToken);
  const eventSourceRef = useRef<EventSource | null>(null);
  const retriesRef = useRef(0);
  const timerRef = useRef<ReturnType<typeof setTimeout>>(undefined);
  const genRef = useRef(0);
  // Held in a ref: navigate changes identity with the location, and connect() must not re-run (and reconnect) on every route change.
  const navigate = useNavigate();
  const navigateRef = useRef(navigate);
  useEffect(() => {
    navigateRef.current = navigate;
  }, [navigate]);

  // Debounce SSE-triggered invalidations to prevent request storms when many feeds are fetched in quick succession
  const pendingInvalidationsRef = useRef(new Set<string>());
  const invalidationTimerRef = useRef<ReturnType<typeof setTimeout>>(undefined);

  const debouncedInvalidate = useCallback(
    (...queryKeys: string[]) => {
      for (const key of queryKeys) {
        pendingInvalidationsRef.current.add(key);
      }
      clearTimeout(invalidationTimerRef.current);
      invalidationTimerRef.current = setTimeout(() => {
        const keys = [...pendingInvalidationsRef.current];
        pendingInvalidationsRef.current.clear();
        for (const key of keys) {
          queryClient.invalidateQueries({ queryKey: [key] });
        }
      }, INVALIDATION_DEBOUNCE_MS);
    },
    [queryClient]
  );

  const connect = useCallback(async () => {
    const gen = ++genRef.current;
    if (!token) return;
    clearTimeout(timerRef.current);
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }

    // Fetch a short-lived, single-use ticket instead of exposing the JWT in the URL
    let ticket: string;
    try {
      const res = await api.post<{ ticket: string }>("/events/ticket");
      ticket = res.data.ticket;
    } catch {
      // If ticket fetch fails, retry with backoff
      if (gen === genRef.current && retriesRef.current < MAX_RETRIES) {
        const delay = Math.min(
          BASE_DELAY_MS * Math.pow(2, retriesRef.current),
          MAX_DELAY_MS,
        );
        retriesRef.current++;
        timerRef.current = setTimeout(connect, delay);
      }
      return;
    }

    // Unmounted or superseded while the ticket was in flight: never open the connection.
    if (gen !== genRef.current) return;

    const url = `/api/events?ticket=${encodeURIComponent(ticket)}`;
    const es = new EventSource(url);
    eventSourceRef.current = es;

    // feed_fetched also carries entry data (coalesced on the backend); entry_new is kept for backward compatibility, and both debounce to the same invalidation
    const onFeedFetched = () => {
      debouncedInvalidate("entries", "feeds");
    };

    const onEntryNew = () => {
      debouncedInvalidate("entries", "feeds");
    };

    const onAiTaskComplete = (e: MessageEvent) => {
      try {
        const data = JSON.parse(e.data);
        queryClient.invalidateQueries({
          queryKey: ["entries", data.entry_id],
        });
        debouncedInvalidate("intelligence");
      } catch {
        // Malformed SSE data — ignore
      }
    };

    const onReportSectionGenerated = (e: MessageEvent) => {
      try {
        const data = JSON.parse(e.data);
        queryClient.invalidateQueries({
          queryKey: ["intel-report", data.report_id],
        });
      } catch {
        // Malformed SSE data — ignore
      }
    };

    const onReportGenerationComplete = (e: MessageEvent) => {
      try {
        const data = JSON.parse(e.data);
        queryClient.invalidateQueries({
          queryKey: ["intel-report", data.report_id],
        });
        queryClient.invalidateQueries({ queryKey: ["intel-reports"] });
        toast.success("Report generation complete");
        window.dispatchEvent(
          new CustomEvent("report-generation-done", { detail: { reportId: data.report_id } })
        );
      } catch {
        // Malformed SSE data — ignore
      }
    };

    const onReportGenerationError = (e: MessageEvent) => {
      try {
        const data = JSON.parse(e.data);
        toast.error(`Report generation failed: ${data.error || "Unknown error"}`);
        window.dispatchEvent(
          new CustomEvent("report-generation-done", { detail: { reportId: data.report_id, error: data.error } })
        );
      } catch {
        // Malformed SSE data — ignore
      }
    };

    const onEntryScored = () => {
      debouncedInvalidate("entries");
    };

    const onIngestItemUpdated = (e: MessageEvent) => {
      try {
        const data = JSON.parse(e.data);
        // The modal's queue list reads this query; refetch it on every change.
        queryClient.invalidateQueries({ queryKey: ["ingest-batch", data.batch_id] });
        if (data.status === "created") {
          // A new entry on the Manual Uploads feed, and on the very first upload the feed itself.
          debouncedInvalidate("entries", "entries-count", "feeds");
        }
      } catch {
        // Malformed SSE data — ignore
      }
    };

    const onRansomwareDisclosure = (e: MessageEvent) => {
      try {
        const data = JSON.parse(e.data);
        debouncedInvalidate("ransomware");
        // The id is shared with the catch-up on reconnect, so a disclosure both paths report shows once.
        toast.warning(disclosureToastText(data), {
          id: data.disclosure_id ? disclosureToastId(data.disclosure_id) : undefined,
          description: data.reason ? `Matched your ${data.reason}` : undefined,
        });
        // Shown here, so the catch-up on other devices and later visits skips it.
        void markRansomwareAlertsSeen(data.alerted_at ?? new Date().toISOString()).catch(() => {});
      } catch {
        // Malformed SSE data — ignore
      }
    };

    es.addEventListener("entry_scored", onEntryScored);
    es.addEventListener("ingest_item_updated", onIngestItemUpdated);
    es.addEventListener("ransomware_disclosure", onRansomwareDisclosure);
    es.addEventListener("feed_fetched", onFeedFetched);
    es.addEventListener("entry_new", onEntryNew);
    es.addEventListener("ai_task_complete", onAiTaskComplete);
    es.addEventListener("report_section_generated", onReportSectionGenerated);
    es.addEventListener("report_generation_complete", onReportGenerationComplete);
    es.addEventListener("report_generation_error", onReportGenerationError);

    es.onopen = () => {
      retriesRef.current = 0;
      // The live alert only reaches an open tab. On every (re)connect, show the watchlist alerts that arrived while this one was closed or disconnected. A failure is silent: the Ransomware page still lists them, and the next connect retries.
      void catchUpRansomwareAlerts(() => navigateRef.current(RANSOMWARE_PAGE)).catch(() => {});
    };

    es.onerror = () => {
      es.removeEventListener("entry_scored", onEntryScored);
      es.removeEventListener("ingest_item_updated", onIngestItemUpdated);
      es.removeEventListener("feed_fetched", onFeedFetched);
      es.removeEventListener("entry_new", onEntryNew);
      es.removeEventListener("ransomware_disclosure", onRansomwareDisclosure);
      es.removeEventListener("ai_task_complete", onAiTaskComplete);
      es.removeEventListener("report_section_generated", onReportSectionGenerated);
      es.removeEventListener("report_generation_complete", onReportGenerationComplete);
      es.removeEventListener("report_generation_error", onReportGenerationError);
      es.close();
      if (eventSourceRef.current === es) {
        eventSourceRef.current = null;
      }
      if (gen === genRef.current && retriesRef.current < MAX_RETRIES) {
        const delay = Math.min(
          BASE_DELAY_MS * Math.pow(2, retriesRef.current),
          MAX_DELAY_MS,
        );
        retriesRef.current++;
        timerRef.current = setTimeout(connect, delay);
      }
    };
  }, [token, queryClient, debouncedInvalidate]);

  useEffect(() => {
    connect();
    const pendingGen = genRef;
    return () => {
      pendingGen.current++;
      clearTimeout(timerRef.current);
      clearTimeout(invalidationTimerRef.current);
      const es = eventSourceRef.current;
      if (es) {
        es.close();
        eventSourceRef.current = null;
      }
    };
  }, [connect]);
}
