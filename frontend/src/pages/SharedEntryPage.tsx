import { useCallback } from "react";
import { useParams } from "react-router-dom";
import { RouteFallback } from "@/components/RouteFallback";
import type { RunTaskResult } from "@/components/AIAnalysisSection";
import { publicApi, useSharedEntry } from "@/hooks/useShared";
import { SharedArticleView, type AskAgentFn } from "./SharedArticleView";
import { SharedLinkError } from "./SharedLinkError";

/** The public page behind an article share link (`/shared/:token`). */
export function SharedEntryPage() {
  const { token } = useParams<{ token: string }>();
  const { data: entry, isLoading, error } = useSharedEntry(token);

  // The public endpoint runs each task at most once per article.
  const aiRunTaskFn = useCallback(async (taskName: string): Promise<RunTaskResult> => {
    const { data } = await publicApi.post<RunTaskResult>(`/shared/${token}/run-ai-task`, { task_name: taskName }, { timeout: 120000 });
    return data;
  }, [token]);

  const aiAskAgentFn = useCallback<AskAgentFn>(async (question, history) => {
    const { data } = await publicApi.post(`/shared/${token}/ask-agent`, { question, history }, { timeout: 120000 });
    return data;
  }, [token]);

  if (isLoading) return <RouteFallback />;
  if (error || !entry) return <SharedLinkError error={error} fallback="Could not load this article." />;

  return (
    <SharedArticleView
      entry={entry}
      badge="Shared Article"
      ttsShareBase={`/shared/${token}`}
      aiRunTaskFn={aiRunTaskFn}
      aiAskAgentFn={aiAskAgentFn}
    />
  );
}
