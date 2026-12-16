import { useCallback } from "react";

import type { AITask, AITaskAssignment } from "@/api/types";
import { useUpsertTaskAssignment } from "@/hooks/useAI";
import { useJobSchedules, useUpdateJobSchedule } from "@/hooks/useJobSchedules";

import { JOB_OF } from "./promptGroups";

/**
 * One switch per prompt. Off sets its assignment's `is_enabled` false (the engine then never calls a model for it) and, when the prompt has a scheduled job, turns that job off too once no prompt it serves is still on. On does the reverse. Returns undefined for a prompt with no model assigned: there is nothing to switch.
 */
export function usePromptSwitch(tasks: AITask[], assignments: Record<string, AITaskAssignment> | undefined) {
  const upsert = useUpsertTaskAssignment();
  const updateJob = useUpdateJobSchedule();
  const { data: schedules } = useJobSchedules();

  return useCallback(
    (task: AITask, on: boolean): Promise<unknown> | undefined => {
      const a = assignments?.[task.id];
      if (!a) return undefined;
      const steps: Promise<unknown>[] = [];
      if (a.is_enabled !== on) {
        steps.push(
          upsert.mutateAsync({ taskId: task.id, provider_id: a.provider_id, model_name: a.model_name, is_enabled: on, config: a.config }),
        );
      }
      const job = JOB_OF[task.name];
      const jobState = schedules?.jobs.find((j) => j.name === job);
      if (job && jobState) {
        const sharers = tasks.filter((t) => t.id !== task.id && JOB_OF[t.name] === job);
        const anotherOn = sharers.some((t) => assignments?.[t.id]?.is_enabled);
        const wantJob = on || anotherOn;
        if (jobState.enabled !== wantJob) steps.push(updateJob.mutateAsync({ name: job, enabled: wantJob }));
      }
      return Promise.all(steps);
    },
    [assignments, schedules, tasks, upsert, updateJob],
  );
}

/**
 * After switching many prompts at once (bulk bar, Quick setup), bring their jobs in line: a job runs when
 * any prompt it serves is on. `onById` is every prompt's on/off state after the change.
 */
export function useSyncPromptJobs(tasks: AITask[]) {
  const updateJob = useUpdateJobSchedule();
  const { data: schedules } = useJobSchedules();

  return useCallback(
    async (onById: Record<string, boolean>) => {
      const wanted = new Map<string, boolean>();
      for (const t of tasks) {
        const job = JOB_OF[t.name];
        if (job) wanted.set(job, (wanted.get(job) ?? false) || !!onById[t.id]);
      }
      for (const [job, want] of wanted) {
        const state = schedules?.jobs.find((j) => j.name === job);
        if (state && state.enabled !== want) await updateJob.mutateAsync({ name: job, enabled: want });
      }
    },
    [tasks, schedules, updateJob],
  );
}
