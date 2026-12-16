import { IconAlertTriangle, IconPlus } from "@tabler/icons-react";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";

import type {
  AIProvider,
  AITask,
  AITaskAssignment,
  AITaskUsage,
  AutomationRule,
  BulkAssignmentItem,
  PromptGroupRoute,
} from "@/api/types";
import { useBulkAssignments } from "@/hooks/useAI";
import { useJobSchedules } from "@/hooks/useJobSchedules";
import { formatUsd } from "@/utils/format";
import { formatRelative } from "@/utils/formatDate";

import AssignmentSelect from "../AssignmentSelect";
import { Chip, Hint } from "../primitives";
import { DataTable, type DataTableColumn } from "../table/DataTable";
import { NumCell } from "../table/cells";
import { JOB_OF, RUN_GROUPS, groupTarget, runGroup, targetKey, whenItRuns, type RunGroup } from "./promptGroups";
import styles from "./PromptsTab.module.css";
import { usePromptSwitch, useSyncPromptJobs } from "./usePromptSwitch";

type RunState = "group" | "own" | "unassigned" | "provider_off";

interface Row {
  task: AITask;
  assignment: AITaskAssignment | undefined;
  usage: AITaskUsage | undefined;
  group: RunGroup;
  groupLabel: string;
  when: string;
  runState: RunState;
  runsOn: string;
  lastRun: string | null;
  lastFailed: boolean;
  lastError: string | null;
  output: "text" | "json" | "json_changed";
  shownIn: string;
  version: string;
  tools: string;
  usedBy: number;
  maxTokens: number | null;
}

const OUTPUT_LABEL = { text: "Text", json: "JSON", json_changed: "JSON (changed)" };
const GROUP_RANK: Record<string, number> = Object.fromEntries(RUN_GROUPS.map((g, i) => [g.key, i]));

/** Sizes the table to the space left below it in the settings page, so its last rows are never below the fold (the table scrolls inside; the page does not). Recomputed when the window resizes or anything above it changes height, such as Quick setup opening. */
function useFillHeight(minHeight = 360) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [height, setHeight] = useState<number | null>(null);
  // The settings page pads its content; the table bleeds into that padding to run edge to edge.
  const [bleed, setBleed] = useState<{ left: number; right: number }>({ left: 0, right: 0 });
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => {
      // The nearest scrolling ancestor is the settings page's content area.
      let scroller: HTMLElement | null = el.parentElement;
      while (scroller && !/(auto|scroll)/.test(getComputedStyle(scroller).overflowY)) scroller = scroller.parentElement;
      const box = (scroller ?? document.documentElement).getBoundingClientRect();
      const scrollerStyle = scroller ? getComputedStyle(scroller) : null;
      const pad = scrollerStyle ? parseFloat(scrollerStyle.paddingBottom) || 0 : 0;
      setBleed({
        left: scrollerStyle ? parseFloat(scrollerStyle.paddingLeft) || 0 : 0,
        right: scrollerStyle ? parseFloat(scrollerStyle.paddingRight) || 0 : 0,
      });
      const top = el.getBoundingClientRect().top + (scroller?.scrollTop ?? 0) - box.top;
      const available = (scroller?.clientHeight ?? window.innerHeight) - top - pad - 4;
      setHeight(Math.max(minHeight, Math.floor(available)));
    };
    measure();
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure);
    if (observer && el.parentElement) observer.observe(el.parentElement);
    window.addEventListener("resize", measure);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, [minHeight]);
  return { ref, height, bleed };
}

/** Every prompt in one table: what makes it run, where it runs, how it has been doing. The switch turns a prompt (and its job) on or off; clicking a row opens the prompt. */
export default function PromptTable({
  tasks,
  providers,
  assignments,
  usage,
  routes,
  rulesUsing,
  actionOrder,
  onOpen,
  onNew,
}: {
  tasks: AITask[];
  providers: AIProvider[] | undefined;
  assignments: Record<string, AITaskAssignment> | undefined;
  usage: Record<string, AITaskUsage> | undefined;
  routes: Record<string, PromptGroupRoute> | undefined;
  /** How many automation rules run a prompt, by task name. */
  rulesUsing: (taskName: string) => AutomationRule[];
  actionOrder: Map<string, number>;
  onOpen: (task: AITask) => void;
  onNew: () => void;
}) {
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const fill = useFillHeight();
  const { data: schedules } = useJobSchedules();
  const bulkAssign = useBulkAssignments();
  const syncJobs = useSyncPromptJobs(tasks);
  const setOn = usePromptSwitch(tasks, assignments);

  const live = useMemo(() => tasks.filter((t) => !t.is_deprecated), [tasks]);

  const rows = useMemo<Row[]>(() => {
    const jobs = new Map((schedules?.jobs ?? []).map((j) => [j.name, j]));
    const targets = new Map(
      RUN_GROUPS.map((g) => [g.key, groupTarget(g.key, live.filter((t) => runGroup(t) === g.key), assignments, routes)]),
    );
    return live.map((t) => {
      const group = runGroup(t);
      const a = assignments?.[t.id];
      const u = usage?.[t.id];
      const job = JOB_OF[t.name] ? jobs.get(JOB_OF[t.name]) : undefined;
      const provider = a ? providers?.find((p) => p.id === a.provider_id) : undefined;
      const label = a ? `${provider?.name ?? "Unknown provider"} / ${a.model_name}` : "";
      const target = targets.get(group);
      let runState: RunState = "unassigned";
      if (a && (!provider || !provider.is_active || provider.cli_disabled)) runState = "provider_off";
      else if (a)
        runState = target && targetKey(target) !== targetKey({ providerId: a.provider_id, model: a.model_name }) ? "own" : "group";
      // A job's own last run counts too: it may have run and found nothing to send a model.
      const lastRun = [u?.last_run_at, job?.last_run_at].filter((x): x is string => !!x).sort().pop() ?? null;
      const jobFailed = !!job && !!lastRun && job.last_run_at === lastRun && job.last_status === "error";
      const allowed = (a?.config?.allowed_tools as string[] | undefined) ?? [];
      const toolNames = [
        ...(t.requires_tools || allowed.some((x) => x !== "WebSearch") ? ["IntelFeed"] : []),
        ...(allowed.includes("WebSearch") ? ["Web search"] : []),
      ];
      const shown: string[] = [];
      if (actionOrder.has(t.id)) shown.push(`Actions #${actionOrder.get(t.id)! + 1}`);
      if (actionOrder.has(t.id) && (t.show_in_entity_actions ?? true)) shown.push("Profiles");
      return {
        task: t,
        assignment: a,
        usage: u,
        group,
        groupLabel: RUN_GROUPS.find((g) => g.key === group)?.label ?? group,
        when: whenItRuns(t, job?.human_schedule, actionOrder.has(t.id) ? actionOrder.get(t.id)! : null),
        runState,
        runsOn: runState === "unassigned" ? "Not assigned" : runState === "group" ? "Group's choice" : label,
        lastRun,
        lastFailed: jobFailed || (!!u?.last_failed && u.last_run_at === lastRun),
        lastError: jobFailed ? (job?.last_error ?? "The job failed") : (u?.last_error ?? null),
        output: t.output_schema == null ? "text" : t.output_schema_override != null ? "json_changed" : "json",
        shownIn: shown.join(", "),
        version: u?.prompt_version ? `${u.prompt_custom ? "Custom" : "Default"} v${u.prompt_version}` : "Default",
        tools: toolNames.join(", "),
        usedBy: rulesUsing(t.name).length,
        maxTokens: (a?.config?.max_tokens as number | undefined) ?? null,
      };
    });
  }, [live, assignments, usage, routes, providers, schedules, actionOrder, rulesUsing]);

  const columns = useMemo<DataTableColumn<Row>[]>(
    () => [
      {
        key: "on",
        label: "On",
        width: 56,
        hideable: false,
        sortValue: (r) => (r.assignment?.is_enabled ? 1 : 0),
        choices: [
          { value: "all", label: "All" },
          { value: "on", label: "On" },
          { value: "off", label: "Off" },
        ],
        choiceMatch: (r, v) => (v === "on" ? !!r.assignment?.is_enabled : !r.assignment?.is_enabled),
        render: (r) => (
          <Hint title={r.assignment ? `Run ${r.task.display_name}` : "Choose a model first"}>
            <label className={styles.switch} onClick={(e) => e.stopPropagation()}>
              <input
                type="checkbox"
                checked={!!r.assignment?.is_enabled}
                disabled={!r.assignment}
                aria-label={`Run ${r.task.display_name}`}
                onChange={(e) => void setOn(r.task, e.target.checked)?.catch(() => toast.error("Could not turn the prompt on or off"))}
              />
              <span className={styles.slider} />
            </label>
          </Hint>
        ),
      },
      {
        key: "name",
        label: "Prompt",
        width: 160,
        flex: true,
        hideable: false,
        sortValue: (r) => r.task.display_name.toLowerCase(),
        textValue: (r) => `${r.task.display_name} ${r.task.name}`,
        render: (r) => (
          <span
            className={`${styles.cellName} ${r.assignment?.is_enabled ? "" : styles.nameOff}`}
            title={r.task.description ?? r.task.display_name}
          >
            {r.task.display_name}
            {!r.task.is_system && (
              <Chip size="sm" className={styles.customTag}>
                Custom
              </Chip>
            )}
          </span>
        ),
      },
      {
        key: "group",
        hideable: true,
        label: "Group",
        width: 130,
        flex: true,
        sortValue: (r) => GROUP_RANK[r.group] ?? 99,
        choices: [{ value: "all", label: "All groups" }, ...RUN_GROUPS.map((g) => ({ value: g.key, label: g.label }))],
        choiceMatch: (r, v) => r.group === v,
        render: (r) => <span className={styles.muted}>{r.groupLabel}</span>,
      },
      {
        key: "when",
        hideable: true,
        label: "When it runs",
        width: 140,
        flex: true,
        textValue: (r) => r.when,
        sortValue: (r) => r.when,
        render: (r) => <span className={`${styles.muted} ${styles.ellipsis}`}>{r.when}</span>,
      },
      {
        key: "runsOn",
        hideable: true,
        label: "Runs on",
        width: 150,
        flex: true,
        textValue: (r) => r.runsOn,
        sortValue: (r) => r.runsOn,
        choices: [
          { value: "all", label: "Anything" },
          { value: "group", label: "Group's choice" },
          { value: "own", label: "Its own model" },
          { value: "unassigned", label: "Not assigned" },
          { value: "provider_off", label: "Provider off" },
        ],
        choiceMatch: (r, v) => r.runState === v,
        hint: {
          title: "Runs on",
          body: "Group's choice means the model chosen for its group in Quick setup. Anything else is shown in full.",
        },
        render: (r) => {
          const cls =
            r.runState === "group" ? styles.muted : r.runState === "own" ? `${styles.mono} ${styles.accent}` : styles.warn;
          return (
            <span className={`${cls} ${styles.ellipsis}`} title={r.runsOn}>
              {r.runState === "provider_off" ? `Provider off · ${r.runsOn}` : r.runsOn}
            </span>
          );
        },
      },
      {
        key: "lastRun",
        hideable: true,
        label: "Last run",
        width: 110,
        sortValue: (r) => (r.lastRun ? new Date(r.lastRun).getTime() : 0),
        choices: [
          { value: "all", label: "Any" },
          { value: "failed", label: "Failed" },
          { value: "never", label: "Not in 90 days" },
        ],
        choiceMatch: (r, v) => (v === "failed" ? r.lastFailed : !r.lastRun),
        render: (r) =>
          !r.lastRun ? (
            <span className={styles.muted}>—</span>
          ) : r.lastFailed ? (
            <Hint title="Last run failed" body={r.lastError ?? "No detail was recorded."}>
              <span className={styles.warn}>
                <IconAlertTriangle size={12} stroke={2} aria-hidden /> {formatRelative(r.lastRun)}
              </span>
            </Hint>
          ) : (
            <span className={styles.muted} title={new Date(r.lastRun).toLocaleString()}>
              {formatRelative(r.lastRun)}
            </span>
          ),
      },
      {
        key: "runs",
        hideable: true,
        label: "Runs · 30d",
        width: 104,
        numValue: (r) => r.usage?.runs_30d ?? 0,
        render: (r) => <NumCell value={r.usage?.runs_30d} />,
      },
      {
        key: "failed",
        hideable: true,
        label: "Failed · 30d",
        defaultHidden: true,
        width: 110,
        numValue: (r) => r.usage?.failed_30d ?? 0,
        render: (r) => <NumCell value={r.usage?.failed_30d} tone={r.usage?.failed_30d ? "warn" : undefined} />,
      },
      {
        key: "spend",
        hideable: true,
        label: "Spend · 30d",
        width: 108,
        numValue: (r) => r.usage?.cost_30d ?? 0,
        hint: {
          title: "Spend · 30d",
          body: "What the last 30 days of runs cost at the provider's prices. A flat-rate sign-in shows what the tokens would cost at API prices.",
        },
        render: (r) =>
          r.usage?.cost_30d ? <span className={styles.mono}>{formatUsd(r.usage.cost_30d)}</span> : <span className={styles.muted}>—</span>,
      },
      {
        key: "output",
        hideable: true,
        label: "Output",
        defaultHidden: true,
        width: 110,
        sortValue: (r) => r.output,
        choices: [
          { value: "all", label: "Any" },
          { value: "text", label: "Text" },
          { value: "json", label: "JSON" },
          { value: "json_changed", label: "JSON (changed)" },
        ],
        choiceMatch: (r, v) => r.output === v,
        render: (r) => <span className={r.output === "json_changed" ? styles.accent : styles.muted}>{OUTPUT_LABEL[r.output]}</span>,
      },
      {
        key: "shownIn",
        hideable: true,
        label: "Shown in",
        defaultHidden: true,
        width: 150,
        textValue: (r) => r.shownIn,
        sortValue: (r) => r.shownIn,
        render: (r) => <span className={styles.muted}>{r.shownIn || "—"}</span>,
      },
      {
        key: "version",
        hideable: true,
        label: "Version",
        defaultHidden: true,
        width: 110,
        sortValue: (r) => r.version,
        choices: [
          { value: "all", label: "Any" },
          { value: "Default", label: "Default" },
          { value: "Custom", label: "Custom" },
        ],
        choiceMatch: (r, v) => r.version.startsWith(v),
        hint: { title: "Prompt", body: "Default is the prompt IntelFeed ships. Custom is one saved here; the number is its version." },
        render: (r) => <span className={r.version.startsWith("Custom") ? styles.accent : styles.muted}>{r.version}</span>,
      },
      {
        key: "tools",
        hideable: true,
        label: "Tools",
        defaultHidden: true,
        width: 140,
        textValue: (r) => r.tools,
        sortValue: (r) => r.tools,
        render: (r) => <span className={styles.muted}>{r.tools || "—"}</span>,
      },
      {
        key: "usedBy",
        hideable: true,
        label: "Used by",
        defaultHidden: true,
        width: 84,
        numValue: (r) => r.usedBy,
        hint: { title: "Used by", body: "How many automation rules run this prompt." },
        render: (r) => <NumCell value={r.usedBy} />,
      },
      {
        key: "maxTokens",
        hideable: true,
        label: "Max tokens",
        width: 100,
        defaultHidden: true,
        numValue: (r) => r.maxTokens ?? 0,
        render: (r) => <NumCell value={r.maxTokens} />,
      },
    ],
    [setOn],
  );

  const selectedTasks = live.filter((t) => selected.has(t.id));

  // Every bulk action is one request; the server skips what it can't apply and says why.
  const runBulk = async (items: BulkAssignmentItem[]) => {
    if (!items.length) {
      toast.info("Nothing to change for the selected prompts");
      return;
    }
    try {
      const result = await bulkAssign.mutateAsync(items);
      const onById: Record<string, boolean> = {};
      for (const t of live) onById[t.id] = !!assignments?.[t.id]?.is_enabled;
      for (const a of result.updated) onById[a.task_id] = a.is_enabled;
      await syncJobs(onById);
      const n = result.updated.length;
      toast.success(
        `${n} prompt${n === 1 ? "" : "s"} updated` +
          (result.skipped.length ? `, ${result.skipped.length} skipped: ${result.skipped[0].reason}` : ""),
      );
      setSelected(new Set());
    } catch {
      toast.error("The prompts could not be updated");
    }
  };
  const bulkRunOn = (providerId: string, model: string) =>
    void runBulk(selectedTasks.map((t) => ({ task_id: t.id, provider_id: providerId, model_name: model })));
  const bulkSwitch = (on: boolean) =>
    void runBulk(selectedTasks.filter((t) => assignments?.[t.id]).map((t) => ({ task_id: t.id, is_enabled: on })));
  const bulkBackToGroup = () =>
    void runBulk(
      selectedTasks.flatMap((t) => {
        const group = runGroup(t);
        const choice = groupTarget(group, live.filter((x) => runGroup(x) === group), assignments, routes);
        return choice ? [{ task_id: t.id, provider_id: choice.providerId, model_name: choice.model }] : [];
      }),
    );

  return (
    <div
      ref={fill.ref}
      className={styles.tableArea}
      style={{
        ...(fill.height ? { height: fill.height } : {}),
        marginLeft: -fill.bleed.left,
        marginRight: -fill.bleed.right,
      }}
    >
      {selectedTasks.length > 0 && (
        <div className={styles.bulkBar} role="region" aria-label="Selected prompts">
          <b>{selectedTasks.length} selected</b>
          <AssignmentSelect providers={providers} value="" placeholder="Run on…" onChange={bulkRunOn} className={styles.bulkPick} />
          <button className={styles.ghostBtn} onClick={() => bulkSwitch(true)}>
            Turn on
          </button>
          <button className={styles.ghostBtn} onClick={() => bulkSwitch(false)}>
            Turn off
          </button>
          <button className={styles.ghostBtn} onClick={bulkBackToGroup}>
            Back to group&apos;s choice
          </button>
          <span className={styles.spacer} />
          <button className={styles.linkBtn} onClick={() => setSelected(new Set())}>
            Clear
          </button>
        </div>
      )}
      <DataTable<Row>
        tableId="prompts"
        columns={columns}
        rows={rows}
        getRowId={(r) => r.task.id}
        onRowClick={(r) => onOpen(r.task)}
        selectable
        selectedIds={selected}
        onSelectionChange={(ids) => setSelected(new Set(ids))}
        noun="prompt"
        emptyMessage="No prompts match these filters."
        toolbar={
          <button className={styles.ghostBtn} onClick={onNew}>
            <IconPlus size={14} stroke={2} aria-hidden /> New prompt
          </button>
        }
      />
    </div>
  );
}
