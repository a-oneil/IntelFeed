import type { AIProvider, AITask, AITaskAssignment, PromptGroupRoute } from "@/api/types";

/** What makes a prompt run. The Prompts tab groups by this, and each group can be pointed at one provider in Quick setup. */
export type RunGroup = "article" | "scheduled" | "click" | "copilot" | "reports" | "extraction" | "custom";

export const RUN_GROUPS: { key: RunGroup; label: string; sub: string }[] = [
  { key: "article", label: "Every new article", sub: "Runs as articles arrive" },
  { key: "scheduled", label: "Scheduled and maintenance", sub: "Background jobs and Engine reviews" },
  { key: "click", label: "When someone clicks", sub: "Article actions, profiles, Ask" },
  { key: "copilot", label: "Copilot", sub: "The chat dock" },
  { key: "reports", label: "Reports and automations", sub: "When a report or rule runs" },
  { key: "extraction", label: "Extraction by type", sub: "One prompt per entity type" },
  { key: "custom", label: "Your prompts", sub: "Prompts made on this instance" },
];

const GROUP_OF: Record<string, RunGroup> = {
  entry_analysis: "article",
  entry_adjudication: "article",
  relationship_review: "scheduled",
  entity_merge_review: "scheduled",
  threat_brief: "scheduled",
  cve_brief: "scheduled",
  daily_summary: "scheduled",
  story_thread_spine: "scheduled",
  reddit_digest: "scheduled",
  actor_profile_refresh: "scheduled",
  entity_name_normalization: "scheduled",
  entity_enrichment_research: "scheduled",
  article_summary: "click",
  threat_assessment: "click",
  detection_rules: "click",
  hunt_pack: "click",
  detection_engineering_summary: "click",
  video_transcript_summary: "click",
  entry_qa: "click",
  copilot: "copilot",
  intelligence_briefing: "reports",
  ttp_mapping: "extraction",
  cve_extraction: "extraction",
  threat_actor_id: "extraction",
  malware_id: "extraction",
  tool_extraction: "extraction",
  mitigation_extraction: "extraction",
  country_id: "extraction",
  sector_id: "extraction",
  article_metadata: "extraction",
};

export function runGroup(task: AITask): RunGroup {
  if (!task.is_system) return "custom";
  if (GROUP_OF[task.name]) return GROUP_OF[task.name];
  if (task.name.startsWith("report_section")) return "reports";
  return "click";
}

/** The scheduled job that runs a prompt. A prompt's switch turns its job on and off as well, so one switch stops it. Two prompts can share one job (both Threat Board summaries). */
export const JOB_OF: Record<string, string> = {
  relationship_review: "review-relationships",
  entity_merge_review: "review-duplicate-entities",
  threat_brief: "generate-threat-briefs",
  cve_brief: "generate-threat-briefs",
  daily_summary: "generate-daily-summaries",
  story_thread_spine: "narrate-story-threads",
  reddit_digest: "generate-reddit-digest",
  actor_profile_refresh: "actor-profile-refresh",
};

/** When a prompt without a job runs, in the table's "When it runs" column. */
const WHEN_OF: Record<string, string> = {
  entry_analysis: "Each new article",
  entry_adjudication: "After each article's analysis",
  entity_name_normalization: "From Engine reviews",
  entity_enrichment_research: "From entity profiles",
  hunt_pack: "Threats page",
  entry_qa: "Reader side panel",
  copilot: "Every message",
  intelligence_briefing: "Automation rules",
};

export function whenItRuns(
  task: AITask,
  jobSchedule: string | undefined,
  actionPosition: number | null,
): string {
  if (JOB_OF[task.name]) return jobSchedule ?? "On a schedule";
  if (WHEN_OF[task.name]) return WHEN_OF[task.name];
  const group = runGroup(task);
  if (group === "reports") return "When a report runs";
  if (actionPosition !== null) return `Article actions #${actionPosition + 1}`;
  if (group === "click" || group === "custom") return "Automation and copilot only";
  return "On demand";
}

export type Target = { providerId: string; model: string };

export const targetKey = (t: Target) => `${t.providerId}|${t.model}`;

/** The provider/model most of a group's prompts run on: the group's choice. A prompt on anything else has its own model. */
export function groupChoice(
  tasks: AITask[],
  assignments: Record<string, AITaskAssignment> | undefined,
): Target | null {
  const counts = new Map<string, number>();
  for (const t of tasks) {
    const a = assignments?.[t.id];
    if (!a) continue;
    const key = `${a.provider_id}|${a.model_name}`;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  let best: string | null = null;
  for (const [key, n] of counts) if (best === null || n > (counts.get(best) ?? 0)) best = key;
  if (!best) return null;
  const [providerId, model] = best.split("|");
  return { providerId, model };
}

/** A group's choice: the one stored from Quick setup, else the model most of its prompts already use. */
export function groupTarget(
  group: RunGroup,
  groupTasks: AITask[],
  assignments: Record<string, AITaskAssignment> | undefined,
  routes: Record<string, PromptGroupRoute> | undefined,
): Target | null {
  const stored = routes?.[group];
  if (stored) return { providerId: stored.provider_id, model: stored.model_name };
  return groupChoice(groupTasks, assignments);
}

export function targetLabel(target: Target | null, providers: AIProvider[] | undefined): string {
  if (!target) return "Not set";
  const p = providers?.find((x) => x.id === target.providerId);
  return `${p ? p.name : "Unknown provider"} / ${target.model}`;
}
