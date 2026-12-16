import { IconArrowRight, IconShieldCheck, IconSparkles } from "@tabler/icons-react";
import { useState } from "react";
import { currentReadingPrefs } from "@/hooks/useReadingPrefs";
import { defaultRuleTypes } from "@/utils/queryLanguage";
import { useUIStore } from "@/stores/uiStore";
import type { TTP, CVE, ThreatActor, AITask, AIResult } from "@/api/types";
import {
  useEntryTTPs,
  useEntryCVEs,
  useEntryThreatActors,
  useGenerateDetectionRules,
  useDetectionRules,
} from "@/hooks/useIntelligence";
import { AskAgentPanel } from "./AskAgentPanel";
import { AIResultsDisplay } from "./AIResultsDisplay";
import { AIAnalysisSection } from "./AIAnalysisSection";
import type { RunTaskResult } from "./AIAnalysisSection";
import styles from "./WorkbenchPanel.module.css";
import aiStyles from "./EntryAIPanel.module.css";

interface EntryAIPanelProps {
  entryId: string;
  entryTitle: string;
  /** Read-only mode for shared pages — hides copilot/report UI, uses overrides */
  readOnly?: boolean;
  /** AI overrides for shared pages */
  aiTasks?: AITask[];
  aiRunTaskFn?: (taskName: string) => Promise<RunTaskResult>;
  aiCompletedTasks?: Set<string>;
  aiStaticResults?: AIResult[];
  /** Shared pages: answers the Ask Agent chat. Without it a read-only panel offers no Ask Agent (a story's share link runs no AI). */
  aiAskAgentFn?: (
    question: string,
    history: Array<{ role: string; content: string }>,
  ) => Promise<{ answer: string; remaining_today?: number | null }>;
}

/** The reader's AI panel: suggested next actions, one-click AI task rows, the Ask Agent chat, and persisted AI results for this entry. */
export default function EntryAIPanel({
  entryId,
  entryTitle,
  readOnly,
  aiTasks,
  aiRunTaskFn,
  aiCompletedTasks,
  aiStaticResults,
  aiAskAgentFn,
}: EntryAIPanelProps) {
  const [newAIResults, setNewAIResults] = useState<AIResult[]>([]);
  // Shared-page (readOnly) only: the simple Ask Agent chat. Authenticated users get the global copilot instead (tool-calling, article pinned as context).
  const [showAskAgent, setShowAskAgent] = useState(false);
  // Shared-page only: how many runs the link has left today. Task runs and Ask Agent questions use the same daily budget, so one count serves both.
  const [remainingToday, setRemainingToday] = useState<number | null>(null);

  // In readOnly mode, pass empty entryId to hooks so they don't fire (enabled: !!entryId)
  const fetchId = readOnly ? "" : entryId;
  const { data: ttps } = useEntryTTPs(fetchId);
  const { data: cves } = useEntryCVEs(fetchId);
  const { data: actors } = useEntryThreatActors(fetchId);
  const { data: rulesData } = useDetectionRules(readOnly ? { entry_id: "" } : { entry_id: entryId });
  const generateRules = useGenerateDetectionRules();

  const ruleCount = rulesData?.items?.length ?? 0;
  const hasDetectionGap = ((ttps?.length ?? 0) > 0 || (cves?.length ?? 0) > 0) && ruleCount === 0;

  const handleGenerateRules = () => {
    generateRules.mutate({ entryId, ruleTypes: defaultRuleTypes(currentReadingPrefs().query_language) });
  };

  return (
    <div className={styles.panel}>
      {(!readOnly || aiAskAgentFn) && (
        <div className={styles.actionBarPrimary}>
          {readOnly ? (
            <button className={styles.actionBtnPrimary} onClick={() => setShowAskAgent((v) => !v)}>
              Ask Agent
            </button>
          ) : (
            <button
              className={styles.actionBtnPrimary}
              onClick={handleGenerateRules}
              disabled={generateRules.isPending}
              title="Write detection rules from this article's techniques, CVEs and indicators"
            >
              {generateRules.isPending ? "Generating..." : "Generate Rules"}
            </button>
          )}
          {!readOnly && (
            <button
              className={styles.actionBtnSecondary}
              onClick={() => useUIStore.getState().openCopilotWith({ context: { entry_id: entryId }, lockContext: true })}
              title="Open the copilot with this article pinned, ready for your question"
            >
              <IconSparkles size={14} stroke={1.75} aria-hidden />
              Open in Copilot
            </button>
          )}
        </div>
      )}

      <div className={styles.scrollArea}>
        {/* Suggested next actions — rule-based, derived from existing signals (no AI call) */}
        {!readOnly && (
          <SuggestedActions
            entryId={entryId}
            entryTitle={entryTitle}
            ttps={ttps || []}
            cves={cves || []}
            actors={actors || []}
            hasDetectionGap={hasDetectionGap}
            onGenerateRules={handleGenerateRules}
            generatingRules={generateRules.isPending}
          />
        )}

        {/* AI task action rows. A read-only page with no way to run a task through its link (a story share) shows saved results only, and skips the section's signed-in lookups. */}
        {(!readOnly || aiRunTaskFn) && (
          <AIAnalysisSection
            entryId={entryId}
            tasks={aiTasks}
            runTaskFn={aiRunTaskFn}
            completedTasks={aiCompletedTasks}
            onTaskComplete={readOnly ? (data) => {
              if (typeof data.remaining_today === "number") setRemainingToday(data.remaining_today);
              setNewAIResults((prev) => [...prev, {
                id: crypto.randomUUID(),
                entry_id: entryId,
                target_type: "entry",
                target_id: entryId,
                is_current: true,
                task_id: "",
                task_name: data.task_name,
                provider_id: null,
                model_name: data.model_name,
                parsed_result: data.result,
                tokens_input: null,
                tokens_output: null,
                cost_estimate: data.cost_estimate,
                processing_time_ms: null,
                // A share-page result: the instance answered, and the API never returns who asked.
                caller_kind: "share",
                user_id: null,
                key_owner_id: null,
                provider_name: null,
                created_at: new Date().toISOString(),
              }]);
            } : undefined}
          />
        )}

        {/* Shared-page Ask Agent chat (unauthenticated — no copilot access) */}
        {readOnly && showAskAgent && (
          <AskAgentPanel
            entryId={entryId}
            onClose={() => setShowAskAgent(false)}
            askFn={aiAskAgentFn}
            remaining={remainingToday}
            onRemaining={setRemainingToday}
          />
        )}

        {/* Persisted AI Results */}
        <AIResultsDisplay
          targetType="entry"
          targetId={readOnly ? "" : entryId}
          staticResults={readOnly ? [...(aiStaticResults || []), ...newAIResults] : undefined}
          onAskFollowUp={readOnly ? undefined : (context) => {
            // Follow up in the copilot: pin the article and open with the result inline so the thread starts from what was generated.
            useUIStore.getState().openCopilotWith({
              context: { entry_id: entryId, label: entryTitle },
              lockContext: true,
              prompt: `${context}\n\n---\nThat is an AI result generated for the pinned article. What stands out, and what should I dig into next?`,
            });
          }}
        />
      </div>
    </div>
  );
}

/* ─── Suggested Actions ─── */

/** Rule-based "next actions" derived from the entry's existing enrichment signals (TTPs, CVEs, actors, linked rules). No per-entry AI call is made to compute these; each suggestion routes to an existing action (rule generation or the copilot). Shows 1–3 suggestions; renders nothing when none apply. */
function SuggestedActions({
  entryId,
  entryTitle,
  ttps,
  cves,
  actors,
  hasDetectionGap,
  onGenerateRules,
  generatingRules,
}: {
  entryId: string;
  entryTitle: string;
  ttps: TTP[];
  cves: CVE[];
  actors: ThreatActor[];
  hasDetectionGap: boolean;
  onGenerateRules: () => void;
  generatingRules: boolean;
}) {
  const openCopilotWith = useUIStore((s) => s.openCopilotWith);

  // Pick the single most notable CVE for a detection question: KEV > highest EPSS > highest CVSS. Only CVEs that are KEV, CVSS >= 7.0, or EPSS >= 0.1 qualify.
  const notableCve = (() => {
    const ranked = [...cves]
      .filter((c) => {
        const cvss = c.cvss_score ?? 0;
        const epss = Number(c.epss_score ?? 0);
        return c.is_kev || cvss >= 7.0 || epss >= 0.1;
      })
      .sort((a, b) => {
        if (!!b.is_kev !== !!a.is_kev) return b.is_kev ? 1 : -1;
        const epssDiff = Number(b.epss_score ?? 0) - Number(a.epss_score ?? 0);
        if (epssDiff !== 0) return epssDiff;
        return (b.cvss_score ?? 0) - (a.cvss_score ?? 0);
      });
    return ranked[0];
  })();

  const notableActor = actors[0];

  interface Suggestion {
    key: string;
    label: string;
    /** Short accent-colored action verb rendered on the right (e.g. "Generate rules"), followed by an arrow unless `busy`. */
    action: string;
    busy?: boolean;
    icon: React.ReactNode;
    onClick: () => void;
    disabled?: boolean;
  }

  const suggestions: Suggestion[] = [];

  // 1. Detection opportunity: has TTPs/CVEs but no linked detection rule.
  if (hasDetectionGap) {
    suggestions.push({
      key: "gen-rules",
      label: ttps.length > 0 ? `${ttps.length} TTP${ttps.length === 1 ? "" : "s"} but no detection rules` : "CVEs but no detection rules",
      action: generatingRules ? "Generating…" : "Generate rules",
      busy: generatingRules,
      icon: ICON_SHIELD,
      onClick: onGenerateRules,
      disabled: generatingRules,
    });
  }

  // 2. High-signal CVE → ask the copilot how to detect exploitation.
  if (notableCve) {
    suggestions.push({
      key: "detect-cve",
      label: `Detect ${notableCve.cve_id} exploitation`,
      action: "Ask",
      icon: ICON_SPARKLE,
      onClick: () =>
        openCopilotWith({
          context: { entry_id: entryId },
          lockContext: true,
          prompt: `How do I detect exploitation of ${notableCve.cve_id}? Suggest log sources and detection logic based on this article.`,
        }),
    });
  }

  // 3. Notable threat actor → ask the copilot for a briefing.
  if (notableActor) {
    suggestions.push({
      key: "brief-actor",
      label: `Brief me on ${notableActor.name}`,
      action: "Ask",
      icon: ICON_SPARKLE,
      onClick: () =>
        openCopilotWith({
          context: { entry_id: entryId },
          lockContext: true,
          prompt: `Give me a concise briefing on ${notableActor.name}: known TTPs, targeting, and what this article adds.`,
        }),
    });
  }

  // 4. Fallback: an article with TTPs or CVEs where none of the suggestions above applied.
  if (suggestions.length === 0 && (ttps.length > 0 || cves.length > 0)) {
    suggestions.push({
      key: "analyze",
      label: "Ask copilot to analyze this",
      action: "Ask",
      icon: ICON_SPARKLE,
      onClick: () =>
        openCopilotWith({
          context: { entry_id: entryId },
          lockContext: true,
          prompt: `Analyze this article ("${entryTitle}") for me: key threats, TTPs, IOCs, and detection opportunities.`,
        }),
    });
  }

  if (suggestions.length === 0) return null;

  // At most three suggestions.
  const shown = suggestions.slice(0, 3);

  return (
    <div className={aiStyles.suggested}>
      <div className={aiStyles.suggestedLabel}>Suggested</div>
      {shown.map((s) => (
        <button
          key={s.key}
          className={aiStyles.suggestedRow}
          onClick={s.onClick}
          disabled={s.disabled}
          title={s.label}
        >
          {s.icon}
          <span className={aiStyles.suggestedText}>{s.label}</span>
          <span className={aiStyles.suggestedGo}>
            {s.action}
            {!s.busy && <IconArrowRight size={12} stroke={2} aria-hidden />}
          </span>
        </button>
      ))}
    </div>
  );
}

const ICON_SPARKLE = (
  <IconSparkles size={12} stroke={2} aria-hidden />
);

const ICON_SHIELD = (
  <IconShieldCheck size={12} stroke={2} aria-hidden />
);
