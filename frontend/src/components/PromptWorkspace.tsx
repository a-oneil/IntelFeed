import { IconArrowLeft, IconArrowRight, IconChevronDown, IconChevronUp, IconPencil, IconPlayerPlayFilled } from "@tabler/icons-react";
import { toast } from "sonner";
import {
  useState,
  useMemo,
  useRef,
  useEffect,
  useCallback,
  forwardRef,
  useImperativeHandle,
} from "react";
import { Link, useSearchParams } from "react-router-dom";
import { EditorView, keymap, placeholder as cmPlaceholder } from "@codemirror/view";
import { EditorState } from "@codemirror/state";
import { StreamLanguage, HighlightStyle, syntaxHighlighting } from "@codemirror/language";
import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import { tags } from "@lezer/highlight";
import type { AITask, AIProvider, AITaskAssignment, AIPromptTemplate, AutomationRule } from "@/api/types";
import {
  useAITasks,
  useAIProviders,
  useAllTaskAssignments,
  useUpsertTaskAssignment,
  useCreateAITask,
  useUpdateAITask,
  useDeleteAITask,
  useActivePrompt,
  useUpdatePrompt,
  useResetPrompt,
  usePromptHistory,
  usePromptPreview,
  useRunAIOnEntry,
  usePromptBenchEntries,
  useAgentTools,
  useTaskUsage,
  useGroupRoutes,
} from "@/hooks/useAI";
import { useCopilotConfig } from "@/hooks/useCopilotConfig";
import { useSystemSettings, useUpdateSystemSettings } from "@/hooks/useSystemSettings";
import { useAutomationRules } from "@/hooks/useAutomation";
import { useUndoableDelete } from "@/hooks/useUndoableDelete";
import { sortedModels } from "@/utils/aiModels";
import { AI_VARIABLE_GROUPS } from "@/utils/aiVariables";
import { formatDate } from "@/utils/formatDate";
import { NON_ENTRY_CATEGORIES } from "./AIAnalysisSection";
import { ResultContent } from "./AIResultsDisplay";
import PromptTable from "./prompts/PromptTable";
import QuickSetup from "./prompts/QuickSetup";
import tab from "./prompts/PromptsTab.module.css";
import { JOB_OF, groupTarget as groupTargetOf, runGroup, targetLabel, whenItRuns } from "./prompts/promptGroups";
import { usePromptSwitch } from "./prompts/usePromptSwitch";
import {
  useJobSchedules,
  useResetJobSchedule,
  useRunJobNow,
  useUpdateJobSchedule,
  type JobSchedule,
} from "@/hooks/useJobSchedules";
import { ScheduleEditor } from "./JobSchedules";
import { Chip, Hint, Select } from "./primitives";
import styles from "./PromptWorkspace.module.css";
import { AsyncStateLoading } from "@/components/AsyncState";
import SystemSettings from "@/components/SystemSettings";
import { COPILOT_AI_SETTING_KEYS, USER_AI_SETTING_KEYS } from "@/components/engine/engineSettingsIndex";
import { confirmDialog } from "@/utils/dialog";

/* ─── Jinja2 syntax highlighting (StreamLanguage, same pattern as
       CodeMirrorEditor's rule modes) ─────────────────────────────── */

const jinja2Mode: Parameters<typeof StreamLanguage.define>[0] = {
  token(stream) {
    if (stream.match(/^\{#.*?#\}/)) return "comment";
    if (stream.match(/^\{\{.*?\}\}/)) return "variableName";
    if (stream.match(/^\{%.*?%\}/)) return "keyword";
    if (stream.match(/^[^{]+/)) return null;
    stream.next();
    return null;
  },
};

const jsonMode: Parameters<typeof StreamLanguage.define>[0] = {
  token(stream) {
    if (stream.match(/^"(?:[^"\\]|\\.)*"(?=\s*:)/)) return "propertyName";
    if (stream.match(/^"(?:[^"\\]|\\.)*"/)) return "string";
    if (stream.match(/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/)) return "number";
    if (stream.match(/^(?:true|false|null)\b/)) return "keyword";
    stream.next();
    return null;
  },
};

const promptHighlight = HighlightStyle.define([
  { tag: tags.variableName, color: "var(--accent)" },
  { tag: tags.keyword, color: "#79c0ff" },
  { tag: tags.comment, color: "var(--text-muted)", fontStyle: "italic" },
  { tag: tags.propertyName, color: "var(--accent)" },
  { tag: tags.string, color: "#a5d6a7" },
  { tag: tags.number, color: "#79c0ff" },
]);

const promptTheme = EditorView.theme(
  {
    "&": { backgroundColor: "transparent", fontSize: "var(--fs-base)" },
    ".cm-content": {
      fontFamily: "var(--font-mono)",
      lineHeight: "1.65",
      padding: "0.6rem 0.85rem",
      caretColor: "var(--text-primary)",
    },
    "&.cm-focused": { outline: "none" },
    ".cm-placeholder": { color: "var(--text-muted)" },
  },
  { dark: true }
);

export interface PromptEditorHandle {
  insert: (text: string) => void;
}

const PromptCodeEditor = forwardRef<
  PromptEditorHandle,
  {
    value: string;
    onChange: (value: string) => void;
    placeholder?: string;
    minHeight?: string;
    language?: "jinja" | "json";
  }
>(function PromptCodeEditor({ value, onChange, placeholder, minHeight = "6rem", language = "jinja" }, ref) {
  const containerRef = useRef<HTMLDivElement>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  useImperativeHandle(ref, () => ({
    insert(text: string) {
      const view = viewRef.current;
      if (!view) return;
      view.dispatch(view.state.replaceSelection(text));
      view.focus();
    },
  }));

  useEffect(() => {
    if (!containerRef.current) return;
    const extensions = [
      history(),
      keymap.of([...defaultKeymap, ...historyKeymap]),
      StreamLanguage.define(language === "json" ? jsonMode : jinja2Mode),
      syntaxHighlighting(promptHighlight),
      promptTheme,
      EditorView.lineWrapping,
      EditorView.updateListener.of((update) => {
        if (update.docChanged) onChangeRef.current(update.state.doc.toString());
      }),
    ];
    if (placeholder) extensions.push(cmPlaceholder(placeholder));
    const view = new EditorView({
      state: EditorState.create({ doc: value, extensions }),
      parent: containerRef.current,
    });
    viewRef.current = view;
    return () => {
      view.destroy();
      viewRef.current = null;
    };
    // Recreate only on mount — value sync below handles external changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (value !== current) {
      view.dispatch({ changes: { from: 0, to: current.length, insert: value } });
    }
  }, [value]);

  return <div ref={containerRef} className={styles.editorShell} style={{ minHeight }} />;
});

/* ─── Helpers ────────────────────────────────────────────────────── */

function apiErrorMessage(err: unknown): string {
  const axiosErr = err as { response?: { data?: { error?: { message?: string } } }; message?: string };
  return axiosErr.response?.data?.error?.message ?? axiosErr.message ?? "Unknown error";
}

/** Chip props for the accent-outlined variants. */
const ACCENT_OUTLINE = {
  tone: "outline",
  tint: "color-mix(in srgb, var(--accent) 45%, transparent)",
  fg: "var(--accent)",
} as const;

/** Chip props for a small plain outlined tag. */
const MUTED_OUTLINE = {
  tone: "outline",
  tint: "var(--border)",
  fg: "var(--text-muted)",
} as const;

const GROUP_LABELS: Record<string, string> = {
  analysis: "Analysis",
  generation: "Generation",
  extraction: "Extraction",
  custom: "Custom",
};
function isActionEligible(task: AITask): boolean {
  return (
    !NON_ENTRY_CATEGORIES.has(task.category ?? "") &&
    task.name !== "entry_qa" &&
    !task.is_deprecated
  );
}

const groupRank = (c: string | null) => (c === "analysis" ? 0 : c === "generation" ? 1 : 2);

/** Eligible reader-panel tasks in display order (same sort the reader uses). */
function orderedActionTasks(tasks: AITask[]): AITask[] {
  return tasks
    .filter(isActionEligible)
    .sort((a, b) => {
      if (groupRank(a.category) !== groupRank(b.category)) {
        return groupRank(a.category) - groupRank(b.category);
      }
      const ao = a.entry_action_order;
      const bo = b.entry_action_order;
      if (ao != null && bo != null && ao !== bo) return ao - bo;
      if (ao != null && bo == null) return -1;
      if (ao == null && bo != null) return 1;
      return a.display_name.localeCompare(b.display_name);
    });
}

function actionUsesTask(action: Record<string, unknown>, taskName: string): boolean {
  if (action.type === "run_ai_task") {
    const cfg = (action.config ?? {}) as Record<string, unknown>;
    if (cfg.task_id === taskName) return true;
  }
  for (const key of ["then_actions", "else_actions"]) {
    const sub = action[key];
    if (Array.isArray(sub) && sub.some((a) => actionUsesTask(a as Record<string, unknown>, taskName))) {
      return true;
    }
  }
  return false;
}

function rulesUsingTask(rules: AutomationRule[] | undefined, taskName: string): AutomationRule[] {
  return (rules ?? []).filter((r) => r.actions.some((a) => actionUsesTask(a, taskName)));
}

type DiffLine = { type: "ctx" | "add" | "del" | "gap"; text: string };

/** Simple LCS line diff — prompts are small, so O(n·m) is fine. */
function diffLines(a: string, b: string): DiffLine[] {
  const A = a.split("\n");
  const B = b.split("\n");
  const m = A.length;
  const n = B.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      dp[i][j] = A[i] === B[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const raw: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (A[i] === B[j]) {
      raw.push({ type: "ctx", text: A[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      raw.push({ type: "del", text: A[i] });
      i++;
    } else {
      raw.push({ type: "add", text: B[j] });
      j++;
    }
  }
  while (i < m) raw.push({ type: "del", text: A[i++] });
  while (j < n) raw.push({ type: "add", text: B[j++] });

  // Collapse long unchanged runs so the changes stay visible.
  const out: DiffLine[] = [];
  let run: DiffLine[] = [];
  const flushRun = (isEdge: boolean) => {
    if (run.length > (isEdge ? 3 : 6)) {
      const head = run.slice(0, isEdge ? 0 : 3);
      const tail = run.slice(run.length - 3);
      out.push(...head, { type: "gap", text: `⋯ ${run.length - head.length - tail.length} unchanged lines` }, ...tail);
    } else {
      out.push(...run);
    }
    run = [];
  };
  for (const line of raw) {
    if (line.type === "ctx") {
      run.push(line);
    } else {
      flushRun(out.length === 0);
      out.push(line);
    }
  }
  flushRun(true);
  return out;
}

/** Rough token estimate (~4 chars/token) for the rendered prompt. */
function estimateTokens(text: string): number {
  return Math.max(1, Math.round(text.length / 4));
}

/** Context window for an assignment when the provider config declares one. */
function contextWindowFor(
  assignment: AITaskAssignment | undefined,
  providers: AIProvider[] | undefined
): number | null {
  if (!assignment) return null;
  const provider = providers?.find((p) => p.id === assignment.provider_id);
  if (!provider || provider.provider_type !== "ollama") return null;
  const cfg = (provider.config ?? {}) as Record<string, unknown>;
  const overrides = ((cfg.model_overrides ?? {}) as Record<string, Record<string, unknown>>)[
    assignment.model_name
  ];
  const ctx = overrides?.num_ctx_max ?? overrides?.num_ctx ?? cfg.num_ctx_max ?? cfg.num_ctx;
  return typeof ctx === "number" ? ctx : null;
}

interface CreateSeed {
  name: string;
  display_name: string;
  description: string;
  category: string;
  template: string;
  system: string;
  output_schema?: Record<string, unknown> | null;
}

const EMPTY_SEED: CreateSeed = {
  name: "",
  display_name: "",
  description: "",
  category: "custom",
  template: "",
  system: "",
  output_schema: null,
};

/* ─── Workspace root: rail + detail ─────────────────────────────── */

export default function PromptWorkspace() {
  const { data: tasks, isLoading } = useAITasks();
  const { data: allProviders } = useAIProviders();
  // Site assignments only ever point at the instance's providers; the caller's personal keys in the same response are not candidates here.
  const providers = useMemo(() => allProviders?.filter((p) => !p.user_id), [allProviders]);
  const { data: assignments } = useAllTaskAssignments();
  const { data: rulesPage } = useAutomationRules();
  const { data: usage } = useTaskUsage();
  const { data: routes } = useGroupRoutes();
  const rulesUsing = useCallback((taskName: string) => rulesUsingTask(rulesPage?.items, taskName), [rulesPage]);

  // null = the list; a task id = that prompt's page, in place of the list.
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [createSeed, setCreateSeed] = useState<CreateSeed | null>(null);
  // `?task=<name>` opens that prompt (the Engine's analyze panel links here).
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedTask = searchParams.get("task");
  useEffect(() => {
    if (!requestedTask || !tasks) return;
    const match = tasks.find((t) => t.name === requestedTask);
    if (match) setSelectedId(match.id);
    // Drop the param once read, so "All prompts" doesn't re-open the prompt.
    setSearchParams(
      (p) => {
        p.delete("task");
        return p;
      },
      { replace: true },
    );
  }, [requestedTask, tasks, setSearchParams]);

  // Each prompt shown in article actions, by position, for the table's "When it runs".
  const actionOrder = useMemo(() => {
    const order = new Map<string, number>();
    orderedActionTasks(tasks ?? [])
      .filter((t) => t.show_in_entry_actions ?? true)
      .forEach((t, i) => order.set(t.id, i));
    return order;
  }, [tasks]);

  const selected = useMemo(() => tasks?.find((t) => t.id === selectedId) ?? null, [tasks, selectedId]);
  const backToList = () => {
    setSelectedId(null);
    setCreateSeed(null);
  };

  if (isLoading) {
    return <AsyncStateLoading label="Loading prompts…" compact />;
  }

  if (createSeed) {
    return (
      <div className={tab.page}>
        <button className={tab.back} onClick={backToList}>
          <IconArrowLeft size={16} stroke={1.75} aria-hidden /> All prompts
        </button>
        <CreateTaskPane
          seed={createSeed}
          allTasks={tasks ?? []}
          providers={providers}
          assignments={assignments}
          onCancel={backToList}
          onCreated={(task) => {
            setCreateSeed(null);
            setSelectedId(task.id);
          }}
        />
      </div>
    );
  }

  if (selected) {
    return (
      <div className={tab.page}>
        <button className={tab.back} onClick={backToList}>
          <IconArrowLeft size={16} stroke={1.75} aria-hidden /> All prompts
        </button>
        <TaskDetail
          key={selected.id}
          task={selected}
          allTasks={tasks ?? []}
          providers={providers}
          assignment={assignments?.[selected.id]}
          assignments={assignments}
          rules={rulesPage?.items}
          onDuplicate={(seed) => setCreateSeed(seed)}
          onDeleted={backToList}
        />
      </div>
    );
  }

  return (
    <div className={tab.page}>
      <QuickSetup tasks={tasks ?? []} providers={providers} assignments={assignments} routes={routes} />
      <PromptTable
        tasks={tasks ?? []}
        providers={providers}
        assignments={assignments}
        usage={usage}
        routes={routes}
        rulesUsing={rulesUsing}
        actionOrder={actionOrder}
        onOpen={(t) => setSelectedId(t.id)}
        onNew={() => setCreateSeed({ ...EMPTY_SEED })}
      />
    </div>
  );
}

/* ─── Create / duplicate pane ───────────────────────────────────── */

type Trigger = "click" | "rule" | "test";

const TRIGGERS: { id: Trigger; title: string; desc: string }[] = [
  { id: "click", title: "When someone clicks", desc: "A button in the reader's AI panel." },
  { id: "rule", title: "From an automation rule", desc: "A rule's Run AI task action calls it." },
  { id: "test", title: "Only when tested", desc: "A draft: it runs from Try it alone." },
];

function CreateTaskPane({
  seed,
  allTasks,
  providers,
  assignments,
  onCancel,
  onCreated,
}: {
  seed: CreateSeed;
  allTasks: AITask[];
  providers: AIProvider[] | undefined;
  assignments: Record<string, AITaskAssignment> | undefined;
  onCancel: () => void;
  onCreated: (task: AITask) => void;
}) {
  const createTask = useCreateAITask();
  const updateTask = useUpdateAITask();
  const upsertAssignment = useUpsertTaskAssignment();
  const { data: routes } = useGroupRoutes();
  const [form, setForm] = useState<CreateSeed>(seed);
  const [copyFrom, setCopyFrom] = useState("");
  const [trigger, setTrigger] = useState<Trigger>("click");
  const [showInProfiles, setShowInProfiles] = useState(false);
  const userEditorRef = useRef<PromptEditorHandle>(null);
  const { data: copied } = useActivePrompt(copyFrom || undefined);

  // Copying a prompt fills in its current text, system prompt and output schema,
  // once per chosen prompt, so a refetch doesn't overwrite the user's edits.
  const appliedCopyRef = useRef<string | null>(null);
  useEffect(() => {
    if (!copyFrom || !copied || appliedCopyRef.current === copyFrom) return;
    appliedCopyRef.current = copyFrom;
    const source = allTasks.find((t) => t.id === copyFrom);
    setForm((f) => ({
      ...f,
      template: copied.template_text,
      system: copied.system_text ?? "",
      output_schema: source?.output_schema ?? null,
    }));
  }, [copyFrom, copied, allTasks]);

  const groupDefault = useMemo(
    () => groupTargetOf("custom", allTasks.filter((t) => !t.is_system), assignments, routes),
    [allTasks, assignments, routes],
  );
  const [runsOn, setRunsOn] = useState("group");

  const handleCreate = async () => {
    const task = await createTask.mutateAsync({
      name: form.name,
      display_name: form.display_name,
      description: form.description || undefined,
      category: form.category,
      default_prompt_template: form.template,
      default_system_template: form.system || undefined,
      output_schema: form.output_schema ?? undefined,
    });
    const target =
      runsOn === "group" && groupDefault ? `${groupDefault.providerId}|${groupDefault.model}` : runsOn === "group" ? "" : runsOn;
    const [providerId, model] = target.split("|");
    try {
      await updateTask.mutateAsync({
        taskId: task.id,
        show_in_entry_actions: trigger === "click",
        show_in_entity_actions: trigger === "click" && showInProfiles,
      });
      if (providerId && model) {
        // A draft gets its model but stays off until someone turns it on.
        await upsertAssignment.mutateAsync({ taskId: task.id, provider_id: providerId, model_name: model, is_enabled: trigger !== "test" });
      }
    } catch {
      toast.error("The prompt was created, but its model or where it shows could not be saved. Set them on its page.");
    }
    onCreated(task);
  };

  return (
    <section className={styles.work}>
      <header className={styles.workHead}>
        <div className={styles.workTitleRow}>
          <span className={styles.workTitle}>New prompt</span>
          <Chip pill className={styles.badge}>
            Custom
          </Chip>
        </div>
      </header>
      <section className={styles.panel}>
        <div className={styles.promptToolbar}>
          <span className={styles.spacer} />
          <button className={styles.ghostBtn} onClick={onCancel}>
            Cancel
          </button>
          <button
            className={styles.saveBtn}
            onClick={handleCreate}
            disabled={!form.name || !form.display_name || !form.template || createTask.isPending}
          >
            {createTask.isPending ? "Creating…" : "Create prompt"}
          </button>
        </div>

        <div className={styles.twoCol}>
          <div>
            <label className={styles.fieldLabel} htmlFor="new-prompt-from">Start from</label>
            <Select id="new-prompt-from" fullWidth value={copyFrom} onChange={setCopyFrom}>
              <option value="">A blank prompt</option>
              {allTasks
                .filter((t) => !t.is_deprecated)
                .sort((a, b) => a.display_name.localeCompare(b.display_name))
                .map((t) => (
                  <option key={t.id} value={t.id}>
                    A copy of {t.display_name}
                  </option>
                ))}
            </Select>
          </div>
          <div>
            <label className={styles.fieldLabel} htmlFor="new-prompt-model">Runs on</label>
            <Select id="new-prompt-model" fullWidth searchable searchPlaceholder="Filter models…" value={runsOn} onChange={setRunsOn}>
              {groupDefault ? (
                <option value="group">Same as Your prompts ({targetLabel(groupDefault, providers)})</option>
              ) : (
                <option value="group">Not yet: choose a model later</option>
              )}
              {providers?.map((p) =>
                sortedModels(p.models).map((m) => (
                  <option key={`${p.id}|${m}`} value={`${p.id}|${m}`}>
                    {p.name} / {m}
                  </option>
                )),
              )}
            </Select>
          </div>
          <div>
            <label className={styles.fieldLabel} htmlFor="new-prompt-name">Machine name</label>
            <input
              id="new-prompt-name"
              className={styles.createInput}
              placeholder="e.g. my_custom_analysis"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value.replace(/[^a-z0-9_]/g, "") })}
            />
          </div>
          <div>
            <label className={styles.fieldLabel} htmlFor="new-prompt-display">Display name</label>
            <input
              id="new-prompt-display"
              className={styles.createInput}
              placeholder="e.g. My Custom Analysis"
              value={form.display_name}
              onChange={(e) => setForm({ ...form, display_name: e.target.value })}
            />
          </div>
          <div className={styles.spanAll}>
            <label className={styles.fieldLabel} htmlFor="new-prompt-desc">Description</label>
            <input
              id="new-prompt-desc"
              className={styles.createInput}
              placeholder="Optional one-line description"
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
            />
          </div>
        </div>

        <div className={styles.fieldLabel}>When it runs</div>
        <div className={styles.triggerGrid} role="group" aria-label="When it runs">
          {TRIGGERS.map((t) => (
            <button
              key={t.id}
              type="button"
              className={`${styles.triggerOpt} ${trigger === t.id ? styles.triggerOn : ""}`}
              aria-pressed={trigger === t.id}
              onClick={() => setTrigger(t.id)}
            >
              <span className={styles.triggerTitle}>{t.title}</span>
              <span className={styles.fieldHint}>{t.desc}</span>
            </button>
          ))}
        </div>
        {trigger === "click" && (
          <label className={`${styles.inlineCheck} ${styles.createCheck}`}>
            <input type="checkbox" checked={showInProfiles} onChange={(e) => setShowInProfiles(e.target.checked)} />
            Also show it on entity profiles
          </label>
        )}

        <div className={`${styles.promptLayout} ${styles.createEditors}`}>
          <div className={styles.promptEditors}>
            <div className={styles.fieldLabel}>
              System prompt <span className={styles.fieldHint}>(optional, sent once per call)</span>
            </div>
            <PromptCodeEditor
              value={form.system}
              onChange={(v) => setForm((f) => ({ ...f, system: v }))}
              placeholder="No system prompt"
              minHeight="9rem"
            />
            <div className={styles.fieldLabel}>
              User prompt <span className={styles.fieldHint}>(Jinja2, rendered per call)</span>
            </div>
            <PromptCodeEditor
              ref={userEditorRef}
              value={form.template}
              onChange={(v) => setForm((f) => ({ ...f, template: v }))}
              placeholder={"Reference variables like {{ entry.title }} or {{ entries }}"}
              minHeight="26rem"
            />
          </div>
          <PromptVariables onInsert={(text) => userEditorRef.current?.insert(text)} />
        </div>
      </section>
    </section>
  );
}

/* ─── Variables sidebar, shared by the edit page and New prompt ───── */

function PromptVariables({ onInsert }: { onInsert: (text: string) => void }) {
  return (
    <aside className={styles.varsBox}>
      <h4>Variables</h4>
      <p className={styles.varsHint}>
        Click to insert at the cursor. Availability depends on how the prompt is run.
        Per-entry contexts expose <code>{"{{ entry.* }}"}</code>. Batch automation
        populates <code>entries</code>, <code>entry_count</code> and <code>entry</code>.
      </p>
      {AI_VARIABLE_GROUPS.map((group) => (
        <div key={group.group}>
          <div className={styles.varGroupLabel}>{group.group}</div>
          <div className={styles.varList}>
            {group.vars.map((v) => (
              <Chip key={v} className={styles.varChip} title={`Insert {{ ${v} }}`} onClick={() => onInsert(`{{ ${v} }}`)}>
                {v}
              </Chip>
            ))}
          </div>
        </div>
      ))}
    </aside>
  );
}

/* ─── Task detail: header + tabs ────────────────────────────────── */

type DetailTab = "prompt" | "test" | "routing" | "history";

function TaskDetail({
  task,
  allTasks,
  providers,
  assignment,
  assignments,
  rules,
  onDuplicate,
  onDeleted,
}: {
  task: AITask;
  allTasks: AITask[];
  providers: AIProvider[] | undefined;
  assignment: AITaskAssignment | undefined;
  assignments: Record<string, AITaskAssignment> | undefined;
  rules: AutomationRule[] | undefined;
  onDuplicate: (seed: CreateSeed) => void;
  onDeleted: () => void;
}) {
  const [activeTab, setActiveTab] = useState<DetailTab>("prompt");
  const setPromptOn = usePromptSwitch(allTasks, assignments);
  const { data: schedules } = useJobSchedules();

  const { data: activePrompt, isLoading: promptLoading } = useActivePrompt(task.id);
  const { data: history } = usePromptHistory(task.id);
  const updatePrompt = useUpdatePrompt();
  const resetPrompt = useResetPrompt();
  const updateTask = useUpdateAITask();
  const deleteTask = useDeleteAITask();
  const undoableDelete = useUndoableDelete();

  const [editText, setEditText] = useState("");
  const [editSystemText, setEditSystemText] = useState("");
  const [editName, setEditName] = useState("");
  const [isDirty, setIsDirty] = useState(false);
  const [saveMessage, setSaveMessage] = useState<{ type: "success" | "error"; text: string } | null>(null);
  const loadedVersionRef = useRef<string | null>(null);
  const userEditorRef = useRef<PromptEditorHandle>(null);

  // Output schema: system tasks keep their shipped default and edit a separate override (the seeder re-syncs the default on deploy); custom tasks own their schema outright and edit it in place.
  const isCustomTask = !task.is_system;
  const effectiveSchemaText = useMemo(() => {
    const schema = task.output_schema_override ?? task.output_schema;
    return schema ? JSON.stringify(schema, null, 2) : "";
  }, [task.output_schema_override, task.output_schema]);
  const [schemaText, setSchemaText] = useState(effectiveSchemaText);
  const [schemaMessage, setSchemaMessage] = useState<{ type: "success" | "error"; text: string } | null>(null);
  const schemaDirty = schemaText !== effectiveSchemaText;
  // Top-level required fields in the shipped default mark tasks whose output is parsed by pipeline code (one-pass extraction, link validation, …).
  const pipelineFields = useMemo(
    () => (Array.isArray(task.output_schema?.required) ? (task.output_schema.required as string[]) : []),
    [task.output_schema]
  );

  useEffect(() => {
    setSchemaText(effectiveSchemaText);
    setSchemaMessage(null);
  }, [task.id, effectiveSchemaText]);

  useEffect(() => {
    if (activePrompt) {
      const versionKey = `${activePrompt.id}-${activePrompt.version}`;
      if (loadedVersionRef.current !== versionKey) {
        loadedVersionRef.current = versionKey;
        setEditText(activePrompt.template_text);
        setEditSystemText(activePrompt.system_text ?? "");
        setEditName(activePrompt.name);
        setIsDirty(false);
        setSaveMessage(null);
      }
    }
  }, [activePrompt]);

  const computeDirty = useCallback(
    (text: string, name: string, systemText: string) =>
      text !== activePrompt?.template_text ||
      name !== activePrompt?.name ||
      systemText !== (activePrompt?.system_text ?? ""),
    [activePrompt]
  );

  const handleTextChange = (text: string) => {
    setEditText(text);
    setIsDirty(computeDirty(text, editName, editSystemText));
    setSaveMessage(null);
  };
  const handleSystemTextChange = (text: string) => {
    setEditSystemText(text);
    setIsDirty(computeDirty(editText, editName, text));
    setSaveMessage(null);
  };
  const handleNameChange = (name: string) => {
    setEditName(name);
    setIsDirty(computeDirty(editText, name, editSystemText));
    setSaveMessage(null);
  };

  const handleSave = () => {
    setSaveMessage(null);
    updatePrompt.mutate(
      { taskId: task.id, template_text: editText, system_text: editSystemText, name: editName },
      {
        onSuccess: () => {
          setIsDirty(false);
          loadedVersionRef.current = null;
          setSaveMessage({ type: "success", text: "Saved as new version" });
          setTimeout(() => setSaveMessage(null), 3000);
        },
        onError: (err) => {
          setSaveMessage({
            type: "error",
            text: `Save failed: ${err instanceof Error ? err.message : "Unknown error"}`,
          });
        },
      }
    );
  };

  const handleReset = async () => {
    if (
      await confirmDialog({
        title: "Reset prompt",
        message: "Reset this prompt to the system default? Your customizations will be deactivated.",
        confirmLabel: "Reset",
        destructive: true,
      })
    ) {
      loadedVersionRef.current = null;
      resetPrompt.mutate(task.id, {
        onSuccess: () => {
          setIsDirty(false);
          setSaveMessage({ type: "success", text: "Reset to system default" });
          setTimeout(() => setSaveMessage(null), 3000);
        },
      });
    }
  };

  const handleSchemaSave = () => {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(schemaText);
    } catch (e) {
      setSchemaMessage({
        type: "error",
        text: `Invalid JSON: ${e instanceof Error ? e.message : "parse error"}`,
      });
      return;
    }
    setSchemaMessage(null);
    updateTask.mutate(
      {
        taskId: task.id,
        ...(isCustomTask ? { output_schema: parsed } : { output_schema_override: parsed }),
      },
      {
        onSuccess: () => {
          setSchemaMessage({
            type: "success",
            text: isCustomTask ? "Schema saved" : "Schema override saved",
          });
          setTimeout(() => setSchemaMessage(null), 3000);
        },
        onError: (err) => setSchemaMessage({ type: "error", text: apiErrorMessage(err) }),
      }
    );
  };

  const handleSchemaReset = async () => {
    const message = isCustomTask
      ? "Remove the output schema? The prompt will return free-form text."
      : "Remove the schema override and return to the shipped default?";
    if (
      !(await confirmDialog({
        title: isCustomTask ? "Remove schema" : "Reset schema override",
        message,
        confirmLabel: "Remove",
        destructive: true,
      }))
    )
      return;
    updateTask.mutate(
      {
        taskId: task.id,
        ...(isCustomTask ? { output_schema: null } : { output_schema_override: null }),
      },
      {
        onSuccess: () => {
          setSchemaMessage({
            type: "success",
            text: isCustomTask ? "Schema removed" : "Reset to default schema",
          });
          setTimeout(() => setSchemaMessage(null), 3000);
        },
        onError: (err) => setSchemaMessage({ type: "error", text: apiErrorMessage(err) }),
      }
    );
  };

  const handleRestoreVersion = (template: AIPromptTemplate) => {
    setEditText(template.template_text);
    setEditSystemText(template.system_text ?? "");
    setEditName(template.name);
    setIsDirty(true);
    setActiveTab("prompt");
  };

  const handleDelete = () => {
    undoableDelete({
      label: `Prompt "${task.display_name}"`,
      key: `ai-task-${task.id}`,
      onDelete: () => {
        deleteTask.mutate(task.id);
        onDeleted();
      },
    });
  };

  const handleDuplicate = () => {
    onDuplicate({
      name: `${task.name}_custom`,
      display_name: `${task.display_name} (Custom)`,
      description: task.description ?? "",
      category: task.category ?? "custom",
      template: editText,
      system: editSystemText,
      output_schema: task.output_schema_override ?? task.output_schema,
    });
  };

  // "Used by" line
  const usedByRules = useMemo(() => rulesUsingTask(rules, task.name), [rules, task.name]);
  const actionTasks = useMemo(() => orderedActionTasks(allTasks), [allTasks]);
  const visibleActionTasks = useMemo(
    () => actionTasks.filter((t) => t.show_in_entry_actions ?? true),
    [actionTasks]
  );
  const actionPosition = visibleActionTasks.findIndex((t) => t.id === task.id);

  const version = activePrompt?.version ?? 0;
  const isCustomPrompt = !!activePrompt?.created_by;
  const jobName = JOB_OF[task.name];
  const jobSchedule = jobName ? schedules?.jobs.find((j) => j.name === jobName) : undefined;
  const when = whenItRuns(task, jobSchedule?.human_schedule, actionPosition >= 0 ? actionPosition : null);
  const runTarget = assignment
    ? `${providers?.find((p) => p.id === assignment.provider_id)?.name ?? "an unknown provider"} / ${assignment.model_name}`
    : null;
  const runProvider = assignment ? providers?.find((p) => p.id === assignment.provider_id) : undefined;
  const providerOff = !!assignment && (!runProvider || !runProvider.is_active || runProvider.cli_disabled);
  const runSentence = !runTarget
    ? "Not assigned, so it doesn't run. Choose a model under Settings."
    : providerOff
      ? `Its provider, ${runProvider?.name ?? "an unknown provider"}, is turned off, so it doesn't run. Turn the provider on, or choose another model under Settings.`
    : assignment?.is_enabled
      ? `This prompt is on and runs on ${runTarget}. When it runs: ${when}.`
      : `This prompt is off, so it doesn't run. When on, it runs on ${runTarget}. When it runs: ${when}.`;

  return (
    <section className={styles.work}>
      <header className={styles.workHead}>
        <div className={styles.workTitleRow}>
          <span className={styles.workTitle}>{task.display_name}</span>
          <Chip pill className={styles.badge}>
            {task.is_system ? "Built-in" : "Custom"}
          </Chip>
          <Chip pill className={styles.badge} {...(isCustomPrompt ? ACCENT_OUTLINE : {})}>
            {isCustomPrompt ? "Custom prompt" : "Default prompt"} · v{version}
          </Chip>
          {task.output_schema_override != null && (
            <Chip pill className={styles.badge} {...ACCENT_OUTLINE}>
              Custom schema
            </Chip>
          )}
          {task.is_deprecated && (
            <Chip pill className={styles.badge}>
              Deprecated
            </Chip>
          )}
          <span className={styles.spacer} />
          <button className={styles.ghostBtn} onClick={handleDuplicate}>
            Duplicate as custom
          </button>
          {!task.is_system && (
            <button className={`${styles.ghostBtn} ${styles.dangerBtn}`} onClick={handleDelete}>
              Delete
            </button>
          )}
          <span className={styles.onLabel}>{assignment?.is_enabled ? "On" : "Off"}</span>
          <Hint title={assignment ? `Run ${task.display_name}` : "Choose a model on the Settings tab first"}>
            <label className={styles.switch}>
              <input
                type="checkbox"
                checked={!!assignment?.is_enabled}
                disabled={!assignment}
                aria-label={`Run ${task.display_name}`}
                onChange={(e) => void setPromptOn(task, e.target.checked)?.catch(() => toast.error("Could not turn the prompt on or off"))}
              />
              <span className={styles.slider} />
            </label>
          </Hint>
        </div>
        <p className={styles.runSentence}>{runSentence}</p>
        {task.description && <div className={styles.workDesc}>{task.description}</div>}
        <div className={styles.usedBy}>
          <b>Used by:</b>{" "}
          {usedByRules.length > 0 ? (
            usedByRules.map((r, i) => (
              <span key={r.id}>
                {i > 0 && ", "}
                <Link to="/automation" className={styles.usedByLink}>
                  {r.name}
                </Link>
              </span>
            ))
          ) : (
            <span>no automation rules</span>
          )}
          {isActionEligible(task) && (
            <span>
              {" · "}
              {actionPosition >= 0
                ? `Article actions #${actionPosition + 1}`
                : "Hidden from article actions"}
            </span>
          )}
          {task.name === "entry_qa" && <span> · Copilot</span>}
        </div>
      </header>

      <nav className={styles.tabBar} role="tablist">
        {(
          [
            ["prompt", "Prompt"],
            ["routing", "Settings"],
            ["test", "Try it"],
            ["history", "History"],
          ] as Array<[DetailTab, string]>
        ).map(([key, label]) => (
          <button
            key={key}
            role="tab"
            aria-selected={activeTab === key}
            className={`${styles.tab} ${activeTab === key ? styles.tabActive : ""}`}
            onClick={() => setActiveTab(key)}
          >
            {label}
            {key === "history" && history && history.length > 0 && (
              <span className={styles.tabCount}>{history.length}</span>
            )}
          </button>
        ))}
      </nav>

      {activeTab === "prompt" && (
        <section className={styles.panel}>
          {promptLoading ? (
            <AsyncStateLoading label="Loading prompt…" compact />
          ) : (
            <>
              <div className={styles.promptToolbar}>
                <input
                  className={styles.promptNameInput}
                  value={editName}
                  onChange={(e) => handleNameChange(e.target.value)}
                  placeholder="Prompt name"
                />
                <span className={styles.verChip}>v{version}</span>
                {isDirty && <span className={styles.unsaved}>● Unsaved</span>}
                {saveMessage && (
                  <span className={saveMessage.type === "success" ? styles.saveBadge : styles.errorBadge}>
                    {saveMessage.text}
                  </span>
                )}
                <span className={styles.spacer} />
                <button
                  className={styles.ghostBtn}
                  onClick={handleReset}
                  disabled={resetPrompt.isPending || !isCustomPrompt}
                  title={isCustomPrompt ? "Reset to system default" : "Already using system default"}
                >
                  {resetPrompt.isPending ? "Resetting…" : "Reset to default"}
                </button>
                <button
                  className={styles.saveBtn}
                  onClick={handleSave}
                  disabled={!isDirty || updatePrompt.isPending}
                >
                  {updatePrompt.isPending ? "Saving…" : `Save as v${version + 1}`}
                </button>
              </div>

              <div className={styles.promptLayout}>
                <div className={styles.promptEditors}>
                  <div className={styles.fieldLabel}>
                    System prompt{" "}
                    <span className={styles.fieldHint}>(sent once per call, cacheable)</span>
                  </div>
                  <PromptCodeEditor
                    value={editSystemText}
                    onChange={handleSystemTextChange}
                    placeholder="No system prompt"
                    minHeight="9rem"
                  />
                  <div className={styles.fieldLabel}>
                    User prompt <span className={styles.fieldHint}>(Jinja2, rendered per call)</span>
                  </div>
                  <PromptCodeEditor
                    ref={userEditorRef}
                    value={editText}
                    onChange={handleTextChange}
                    minHeight="26rem"
                  />
                </div>

                <PromptVariables onInsert={(text) => userEditorRef.current?.insert(text)} />
              </div>

              <div className={styles.schemaSection}>
                <div className={styles.promptToolbar}>
                  <div className={styles.fieldLabel}>
                    Output schema{" "}
                    <span className={styles.fieldHint}>
                      (JSON Schema the model's reply must follow)
                    </span>
                  </div>
                  {schemaDirty && <span className={styles.unsaved}>● Unsaved</span>}
                  {schemaMessage && (
                    <span
                      className={schemaMessage.type === "success" ? styles.saveBadge : styles.errorBadge}
                    >
                      {schemaMessage.text}
                    </span>
                  )}
                  <span className={styles.spacer} />
                  {(isCustomTask || task.output_schema != null) && (
                    <>
                      <button
                        className={styles.ghostBtn}
                        onClick={handleSchemaReset}
                        disabled={
                          updateTask.isPending ||
                          (isCustomTask
                            ? task.output_schema == null
                            : task.output_schema_override == null)
                        }
                        title={
                          isCustomTask
                            ? "Remove the schema. The prompt returns free-form text."
                            : task.output_schema_override != null
                              ? "Remove the override and return to the shipped default"
                              : "Already using the shipped default schema"
                        }
                      >
                        {isCustomTask ? "Remove schema" : "Reset schema to default"}
                      </button>
                      <button
                        className={styles.saveBtn}
                        onClick={handleSchemaSave}
                        disabled={!schemaDirty || !schemaText.trim() || updateTask.isPending}
                      >
                        {updateTask.isPending ? "Saving…" : "Save schema"}
                      </button>
                    </>
                  )}
                </div>
                {!isCustomTask && task.output_schema == null ? (
                  <p className={styles.varsHint}>
                    This prompt returns free-form text. There is no structured output schema.
                  </p>
                ) : (
                  <>
                    {pipelineFields.length > 0 && (
                      <p className={styles.schemaWarning}>
                        This prompt's output is parsed by pipeline code. Keep{" "}
                        {pipelineFields.map((f, i) => (
                          <span key={f}>
                            {i > 0 && ", "}
                            <code>{f}</code>
                          </span>
                        ))}{" "}
                        in <code>required</code>, or the worker that reads it will fail.
                      </p>
                    )}
                    <PromptCodeEditor
                      value={schemaText}
                      onChange={(text) => {
                        setSchemaText(text);
                        setSchemaMessage(null);
                      }}
                      language="json"
                      minHeight="16rem"
                      placeholder={
                        isCustomTask
                          ? 'No schema. The model replies with free-form text. Add one to force JSON, e.g. {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]}'
                          : undefined
                      }
                    />
                  </>
                )}
              </div>
            </>
          )}
        </section>
      )}

      {activeTab === "test" && (
        <TestBench
          task={task}
          assignment={assignment}
          providers={providers}
          systemText={editSystemText}
          templateText={editText}
          isDirty={isDirty}
        />
      )}

      {activeTab === "routing" && (
        <RoutingPanel
          task={task}
          allTasks={allTasks}
          providers={providers}
          assignment={assignment}
          assignments={assignments}
          jobSchedule={jobSchedule}
        />
      )}

      {activeTab === "history" && (
        <HistoryPanel history={history} activePrompt={activePrompt} onRestore={handleRestoreVersion} />
      )}
    </section>
  );
}

/* ─── Preview & Test ────────────────────────────────────────────── */

function TestBench({
  task,
  assignment,
  providers,
  systemText,
  templateText,
  isDirty,
}: {
  task: AITask;
  assignment: AITaskAssignment | undefined;
  providers: AIProvider[] | undefined;
  systemText: string;
  templateText: string;
  isDirty: boolean;
}) {
  const { data: entries } = usePromptBenchEntries(true);
  const preview = usePromptPreview();
  const runOnce = useRunAIOnEntry();
  const [entrySel, setEntrySel] = useState<string>("latest");
  const [runInfo, setRunInfo] = useState<{
    result: Record<string, unknown>;
    model: string | null;
    cost: string | null;
    ms: number;
  } | null>(null);
  const [runError, setRunError] = useState<string | null>(null);

  const runnableEntryId =
    entrySel === "latest" ? entries?.[0]?.id : entrySel !== "sample" ? entrySel : undefined;

  const handleRender = () => {
    preview.mutate({
      taskId: task.id,
      systemText: systemText || undefined,
      templateText: templateText || undefined,
      entryId: entrySel !== "latest" && entrySel !== "sample" ? entrySel : undefined,
      useSample: entrySel === "sample",
    });
  };

  const handleRun = async () => {
    if (!runnableEntryId) return;
    setRunError(null);
    setRunInfo(null);
    const t0 = performance.now();
    try {
      const data = await runOnce.mutateAsync({ entryId: runnableEntryId, taskName: task.name });
      setRunInfo({
        result: data.result,
        model: data.model_name,
        cost: data.cost_estimate,
        ms: performance.now() - t0,
      });
    } catch (err) {
      setRunError(err instanceof Error ? err.message : "Could not run the prompt");
    }
  };

  const rendered = preview.data;
  const renderedText = rendered
    ? `${rendered.rendered_system ?? ""}${rendered.rendered_system ? "\n\n" : ""}${rendered.rendered_user ?? ""}`
    : "";
  const tokenEstimate = rendered && !rendered.error ? estimateTokens(renderedText) : null;
  const ctxWindow = contextWindowFor(assignment, providers);
  const providerName = providers?.find((p) => p.id === assignment?.provider_id)?.name;

  return (
    <section className={styles.panel}>
      <div className={styles.testBar}>
        <label htmlFor="bench-entry">Render against</label>
        <Select
          id="bench-entry"
          className={styles.benchSelect}
          value={entrySel}
          onChange={(v) => setEntrySel(v)}
        >
          <option value="latest">
            {entries?.[0] ? `Latest entry: "${entries[0].title.slice(0, 60)}"` : "Latest entry"}
          </option>
          {(entries ?? []).slice(1).map((entry) => (
            <option key={entry.id} value={entry.id}>
              {entry.title.slice(0, 70)}
            </option>
          ))}
          <option value="sample">Built-in sample entry</option>
        </Select>
        <button className={styles.ghostBtn} onClick={handleRender} disabled={preview.isPending}>
          {preview.isPending ? "Rendering…" : "Render preview"}
        </button>
        <button
          className={styles.runBtn}
          onClick={handleRun}
          disabled={!runnableEntryId || !assignment || runOnce.isPending}
          title={
            !assignment
              ? "Assign a model first"
              : !runnableEntryId
                ? "Pick a real entry to run against"
                : "Run the saved prompt against this entry"
          }
        >
          {runOnce.isPending ? "Running…" : <><IconPlayerPlayFilled size={12} aria-hidden />{" Run once"}</>}
        </button>
        {tokenEstimate != null && (
          <Chip pill className={styles.tokenChip}>
            ~{tokenEstimate.toLocaleString()} tokens
            {ctxWindow != null && (
              <>
                {" · "}
                <b className={tokenEstimate <= ctxWindow ? styles.fits : styles.exceeds}>
                  {tokenEstimate <= ctxWindow ? "fits" : "exceeds"}
                </b>{" "}
                {assignment?.model_name} ctx {ctxWindow.toLocaleString()}
              </>
            )}
          </Chip>
        )}
      </div>
      {isDirty && (
        <div className={styles.benchNote}>
          Render preview uses your unsaved edits. <b>Run once uses the last saved version.</b> Save
          first to test edits end to end.
        </div>
      )}

      <div className={styles.twoCol}>
        <div>
          <p className={styles.paneTitle}>Rendered prompt (exactly what the model receives)</p>
          {rendered?.error ? (
            <div className={styles.renderError}>
              Jinja error{rendered.line != null ? ` on line ${rendered.line}` : ""}: {rendered.error}
            </div>
          ) : rendered ? (
            <>
              {rendered.rendered_system && (
                <>
                  <p className={styles.subPaneTitle}>System</p>
                  <pre className={styles.renderedPre}>{rendered.rendered_system}</pre>
                </>
              )}
              {rendered.rendered_system && <p className={styles.subPaneTitle}>User</p>}
              <pre className={styles.renderedPre}>{rendered.rendered_user ?? ""}</pre>
              <p className={styles.sampleSourceNote}>
                {rendered.sample_source === "entry"
                  ? "Rendered against a real entry."
                  : "Rendered against the built-in sample entry."}
              </p>
            </>
          ) : (
            <div className={styles.benchEmpty}>
              Render the preview to see the exact prompt with variables resolved.
            </div>
          )}
        </div>
        <div>
          <p className={styles.paneTitle}>
            Response{assignment ? `: ${providerName ?? ""} / ${assignment.model_name}` : ""}
          </p>
          {runError ? (
            <div className={styles.renderError}>{runError}</div>
          ) : runInfo ? (
            <>
              <div className={styles.respBody}>
                <ResultContent taskName={task.name} result={runInfo.result} />
              </div>
              <div className={styles.respMeta}>
                <span>latency {(runInfo.ms / 1000).toFixed(1)}s</span>
                {runInfo.model && <span>{runInfo.model}</span>}
                {runInfo.cost && <span>cost {runInfo.cost}</span>}
              </div>
            </>
          ) : (
            <div className={styles.benchEmpty}>
              {assignment
                ? "Run once to see the model's real response to this prompt."
                : "Assign a model in Routing & Visibility to run this task."}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

/* ─── Agent tools ───────────────────────────────────────────────── */

/** Provider types whose tool loop runs in IntelFeed and reads this list. The Claude CLI gets its tools from the MCP server instead. */
const IN_PROCESS_TOOL_TYPES = new Set(["ollama", "claude", "openai_compatible"]);

/**
 * Per-task tool allowlist for agentic tasks on a provider with an in-process tool loop (Ollama, Anthropic API, OpenAI-compatible). Stored as the assignment config's `agent_tools` key.
 * When unset, the copilot is shown a curated set and reaches every other tool the user may run through find_tools/call_tool; a custom list limits it to exactly those tools. Other agentic tasks get every read-only tool. The copilot's write tools always wait for the user's Confirm.
 */
function AgentToolsRow({
  task,
  assignment,
  providers,
}: {
  task: AITask;
  assignment: AITaskAssignment | undefined;
  providers: AIProvider[] | undefined;
}) {
  const upsertAssignment = useUpsertTaskAssignment();
  const provider = providers?.find((p) => p.id === assignment?.provider_id);
  const providerType = provider?.provider_type ?? "";
  const relevant = !!assignment && IN_PROCESS_TOOL_TYPES.has(providerType) && !!task.requires_tools;
  const isCopilot = task.name === "copilot";

  const { data: toolDefs } = useAgentTools({ enabled: relevant });
  const { data: copilotCfg } = useCopilotConfig();

  // The copilot may propose writes (each confirmed by the user); other agentic tasks run unattended, so they are offered reads only.
  const offerable = useMemo(
    () =>
      (toolDefs ?? [])
        .filter((t) => isCopilot || !t.mutating)
        .sort((a, b) => a.name.localeCompare(b.name)),
    [toolDefs, isCopilot]
  );
  const defaultNames = useMemo(() => {
    if (isCopilot) return copilotCfg?.default_tools ?? [];
    return offerable.map((t) => t.name);
  }, [isCopilot, copilotCfg, offerable]);

  const override = assignment?.config?.agent_tools as string[] | undefined;
  const effective = override && override.length > 0 ? override : defaultNames;

  const [expanded, setExpanded] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(() => new Set(effective));
  // Re-sync local selection when the stored config (or default) changes.
  const effectiveKey = effective.join(",");
  useEffect(() => {
    setSelected(new Set(effectiveKey ? effectiveKey.split(",") : []));
  }, [effectiveKey]);

  if (!relevant) return null;

  const isDefault = !override || override.length === 0;
  const summary = isDefault
    ? isCopilot
      ? `Default set (${defaultNames.length}) + find/call for the rest`
      : `All read-only (${defaultNames.length})`
    : `Custom (${override.length})`;

  const saveConfig = (cfg: Record<string, unknown>) => {
    if (!assignment) return;
    upsertAssignment.mutate({
      taskId: task.id,
      provider_id: assignment.provider_id,
      model_name: assignment.model_name,
      is_enabled: assignment.is_enabled,
      config: cfg,
    });
  };

  return (
    <div className={styles.settingRow}>
      <div className={styles.settingInfo}>
        <div className={styles.settingLabel}>Agent tools</div>
        <div className={styles.settingHint}>
          IntelFeed tools this prompt may call. Fewer tools = smaller context and better tool
          selection, especially on local models.
          {isCopilot
            ? " By default the copilot also reaches every other tool the person may use through find_tools/call_tool; a custom list limits it to exactly the tools you pick. Tools marked with a pencil icon change data: the copilot only proposes them, and the person confirms each one. Admin-only tools are never offered to non-admins."
            : " Read-only tools only."}
        </div>
        {expanded && (
          <div className={styles.toolsGrid}>
            {offerable.map((t) => (
              <label key={t.name} className={styles.toolChk} title={t.description}>
                <input
                  type="checkbox"
                  checked={selected.has(t.name)}
                  onChange={(e) => {
                    setSelected((prev) => {
                      const next = new Set(prev);
                      if (e.target.checked) next.add(t.name);
                      else next.delete(t.name);
                      return next;
                    });
                  }}
                />
                <span>
                  {t.name}
                  {t.mutating ? <IconPencil size={14} stroke={1.75} aria-hidden /> : ""}
                </span>
              </label>
            ))}
          </div>
        )}
      </div>
      <div className={styles.settingCtl}>
        <span className={styles.settingHint}>{summary}</span>
        {expanded ? (
          <>
            <button
              className={styles.toolsBtn}
              disabled={selected.size === 0 || upsertAssignment.isPending}
              title={selected.size === 0 ? "Select at least one tool" : undefined}
              onClick={() => {
                const cfg: Record<string, unknown> = { ...assignment!.config, agent_tools: [...selected].sort() };
                saveConfig(cfg);
                setExpanded(false);
              }}
            >
              Save
            </button>
            <button
              className={styles.toolsBtn}
              disabled={upsertAssignment.isPending}
              onClick={() => {
                const cfg: Record<string, unknown> = { ...assignment!.config };
                delete cfg.agent_tools;
                saveConfig(cfg);
                setExpanded(false);
              }}
            >
              Use default
            </button>
            <button className={styles.toolsBtn} onClick={() => setExpanded(false)}>
              Cancel
            </button>
          </>
        ) : (
          <button className={styles.toolsBtn} onClick={() => setExpanded(true)}>
            Edit
          </button>
        )}
      </div>
    </div>
  );
}

/** Pipeline settings for the one-pass analysis task: the on/off switch, daily budget, batching, content cap, relevance gate and the evidence and entity-creation checks (system-setting groups `ai` and `extraction`). The status, queue and do-not-recreate list stay on the Engine's analyze stage panel. */
function AnalysisPolicyRows({
  providers,
  assignment,
}: {
  providers: AIProvider[] | undefined;
  assignment: AITaskAssignment | undefined;
}) {
  const assignedProvider = providers?.find((p) => p.id === assignment?.provider_id);
  return (
    <div className={styles.settingRow}>
      <div className={styles.settingInfo}>
        <div className={styles.settingLabel}>Analysis pipeline settings</div>
        <div className={styles.settingHint}>
          How often this prompt runs and what it may create. Live status, the queue and the
          do-not-recreate list are on{" "}
          <Link to="/settings?section=engine&tab=pipeline&stage=analyze">Engine → analyze stage</Link>.
          Context size and keep-alive for a local model are on the Ollama provider&apos;s Configure panel.
        </div>
        <SystemSettings
          filterGroups={["ai", "extraction"]}
          flat
          excludeKeys={[
            "attack_ics_context_keywords",
            "cve_epss_high_risk_threshold",
            ...USER_AI_SETTING_KEYS,
            ...COPILOT_AI_SETTING_KEYS,
          ]}
          renderAfterKey={{
            ai_use_batches: () =>
              assignedProvider && assignedProvider.provider_type !== "claude" ? (
                <div className={styles.settingHint}>
                  The Batches API applies only to Anthropic API (claude) providers. The current
                  analysis provider ({assignedProvider.name}) runs one call per entry regardless
                  of this toggle.
                </div>
              ) : null,
          }}
        />
      </div>
    </div>
  );
}

/** Copilot writes that run without the user clicking Confirm (the `copilot_auto_approve_tools` system setting, empty by default). Only writes the backend allows to skip the click are listed, never admin-only tools or deletes. Applies whichever provider answers, the Claude CLI included. */
function CopilotAutoApproveRow() {
  const { data: copilotCfg } = useCopilotConfig();
  const { data: settings } = useSystemSettings();
  const updateSettings = useUpdateSystemSettings();
  const candidates = copilotCfg?.auto_approvable_tools ?? [];
  const stored = String(settings?.settings.copilot_auto_approve_tools?.value ?? "");
  const current = useMemo(
    () => new Set(stored.split(",").map((t) => t.trim()).filter(Boolean)),
    [stored]
  );
  const [expanded, setExpanded] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(current);
  useEffect(() => setSelected(current), [current]);

  const chosen = candidates.filter((t) => current.has(t));
  const summary = chosen.length === 0 ? "None: every change asks" : `${chosen.length} skip Confirm`;

  return (
    <div className={styles.settingRow}>
      <div className={styles.settingInfo}>
        <div className={styles.settingLabel}>Skip Confirm for</div>
        <div className={styles.settingHint}>
          Changes the copilot may make without the person clicking Confirm, on every provider. Pick
          only low-risk ones (notes, tags, stars, watches): article text the copilot reads could ask
          for them. Admin-only changes and deletes always ask.
        </div>
        {expanded && (
          <div className={styles.toolsGrid}>
            {candidates.map((name) => (
              <label key={name} className={styles.toolChk}>
                <input
                  type="checkbox"
                  checked={selected.has(name)}
                  onChange={(e) => {
                    setSelected((prev) => {
                      const next = new Set(prev);
                      if (e.target.checked) next.add(name);
                      else next.delete(name);
                      return next;
                    });
                  }}
                />
                <span>{name}</span>
              </label>
            ))}
          </div>
        )}
      </div>
      <div className={styles.settingCtl}>
        <span className={styles.settingHint}>{summary}</span>
        {expanded ? (
          <>
            <button
              className={styles.toolsBtn}
              disabled={updateSettings.isPending}
              onClick={() => {
                updateSettings.mutate({ copilot_auto_approve_tools: [...selected].sort().join(",") });
                setExpanded(false);
              }}
            >
              Save
            </button>
            <button className={styles.toolsBtn} onClick={() => setExpanded(false)}>
              Cancel
            </button>
          </>
        ) : (
          <button className={styles.toolsBtn} onClick={() => setExpanded(true)} disabled={!settings}>
            Edit
          </button>
        )}
      </div>
    </div>
  );
}

/* ─── Routing & Visibility ──────────────────────────────────────── */

function RoutingPanel({
  task,
  allTasks,
  providers,
  assignment,
  assignments,
  jobSchedule,
}: {
  task: AITask;
  allTasks: AITask[];
  providers: AIProvider[] | undefined;
  assignment: AITaskAssignment | undefined;
  assignments: Record<string, AITaskAssignment> | undefined;
  jobSchedule: JobSchedule | undefined;
}) {
  const upsertAssignment = useUpsertTaskAssignment();
  const updateTask = useUpdateAITask();
  const runJobNow = useRunJobNow();
  const updateJob = useUpdateJobSchedule();
  const resetJob = useResetJobSchedule();
  const [editingSchedule, setEditingSchedule] = useState(false);
  // The model most prompts in this prompt's group run on: "Same as its group".
  const group = runGroup(task);
  const { data: routes } = useGroupRoutes();
  const groupTarget = useMemo(
    () =>
      groupTargetOf(
        group,
        allTasks.filter((t) => !t.is_deprecated && runGroup(t) === group && t.id !== task.id),
        assignments,
        routes,
      ),
    [allTasks, assignments, group, task.id, routes],
  );
  const runsOnValue = assignment ? `${assignment.provider_id}|${assignment.model_name}` : "";
  const groupValue = groupTarget ? `${groupTarget.providerId}|${groupTarget.model}` : "";
  const setRunsOn = (value: string) => {
    const [providerId, model] = (value === "group" ? groupValue : value).split("|");
    if (!providerId || !model) return;
    upsertAssignment.mutate({
      taskId: task.id,
      provider_id: providerId,
      model_name: model,
      is_enabled: assignment ? assignment.is_enabled : true,
      config: assignment?.config,
    });
  };

  const eligible = isActionEligible(task);
  const actionTasks = useMemo(() => orderedActionTasks(allTasks), [allTasks]);
  const visibleActionTasks = useMemo(
    () => actionTasks.filter((t) => t.show_in_entry_actions ?? true),
    [actionTasks]
  );
  const visiblePosition = visibleActionTasks.findIndex((t) => t.id === task.id);

  const move = (dir: -1 | 1) => {
    const group = actionTasks.filter((t) => groupRank(t.category) === groupRank(task.category));
    const idx = group.findIndex((t) => t.id === task.id);
    const swapIdx = idx + dir;
    if (idx === -1 || swapIdx < 0 || swapIdx >= group.length) return;
    const reordered = [...group];
    [reordered[idx], reordered[swapIdx]] = [reordered[swapIdx], reordered[idx]];
    // Normalize the whole group to sequential orders so future sorts are stable.
    reordered.forEach((t, i) => {
      if (t.entry_action_order !== i) updateTask.mutate({ taskId: t.id, entry_action_order: i });
    });
  };

  return (
    <section className={styles.panel}>
      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <div className={styles.settingLabel}>Runs on</div>
          <div className={styles.settingHint}>
            The provider and model for every run of this prompt: reader panel, automation, schedule or copilot.
          </div>
        </div>
        <div className={styles.settingCtl}>
          <Select
            className={styles.benchSelect}
            searchable
            searchPlaceholder="Filter models…"
            aria-label="Runs on"
            value={groupValue && runsOnValue === groupValue ? "group" : runsOnValue}
            onChange={setRunsOn}
          >
            {!assignment && <option value="">Not assigned</option>}
            {groupTarget && <option value="group">Same as its group ({targetLabel(groupTarget, providers)})</option>}
            {providers?.map((p) => {
              const incompatible = task.requires_tools && !p.supports_tools;
              return sortedModels(p.models).map((m) => (
                <option key={`${p.id}|${m}`} value={`${p.id}|${m}`} disabled={incompatible}>
                  {p.name} / {m}
                  {incompatible ? " (no tool support)" : ""}
                </option>
              ));
            })}
          </Select>
        </div>
      </div>
      {jobSchedule && (
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <div className={styles.settingLabel}>When it runs</div>
            <div className={styles.settingHint}>
              Runs as the {jobSchedule.name} job. The switch at the top turns the job on and off with the prompt.
              {jobSchedule.is_customized && ` IntelFeed's default is ${jobSchedule.human_default_schedule.toLowerCase()}.`}
            </div>
            {editingSchedule && (
              <ScheduleEditor
                job={jobSchedule}
                saving={updateJob.isPending || resetJob.isPending}
                onCancel={() => setEditingSchedule(false)}
                onSave={(schedule) =>
                  updateJob.mutate(
                    { name: jobSchedule.name, schedule },
                    {
                      onSuccess: () => setEditingSchedule(false),
                      onError: (e) => toast.error(`Could not save the schedule: ${(e as Error).message}`),
                    },
                  )
                }
                onReset={
                  jobSchedule.is_customized
                    ? () => resetJob.mutate(jobSchedule.name, { onSuccess: () => setEditingSchedule(false) })
                    : undefined
                }
              />
            )}
          </div>
          <div className={styles.settingCtl}>
            <span>{jobSchedule.human_schedule}</span>
            {!editingSchedule && (
              <button className={styles.ghostBtn} onClick={() => setEditingSchedule(true)}>
                Change
              </button>
            )}
            <button
              className={styles.ghostBtn}
              disabled={runJobNow.isPending || !assignment?.is_enabled}
              title={assignment?.is_enabled ? undefined : "Turn the prompt on first"}
              onClick={() =>
                runJobNow.mutate(jobSchedule.name, {
                  onSuccess: () => toast.success("Job started"),
                  onError: () => toast.error("Could not start the job"),
                })
              }
            >
              Run now
            </button>
          </div>
        </div>
      )}

      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <div className={styles.settingLabel}>Max output tokens</div>
          <div className={styles.settingHint}>
            Response budget for this prompt&apos;s calls. Too low truncates structured output
            mid-JSON (trailing keys are lost). Blank = provider config, else 4096.
          </div>
        </div>
        <div className={styles.settingCtl}>
          <input
            type="number"
            className={styles.numberInput}
            min={256}
            step={256}
            placeholder="4096"
            disabled={!assignment}
            defaultValue={assignment?.config?.max_tokens as number | undefined}
            key={`${task.id}-${assignment?.config?.max_tokens ?? ""}`}
            aria-label="Max output tokens"
            onBlur={(e) => {
              if (!assignment) return;
              const cfg = { ...assignment.config };
              const raw = e.target.value.trim();
              const parsed = raw === "" ? undefined : Number(raw);
              const current = cfg.max_tokens as number | undefined;
              const next = parsed !== undefined && Number.isFinite(parsed) && parsed > 0 ? Math.round(parsed) : undefined;
              if (next === current) return;
              if (next === undefined) delete cfg.max_tokens;
              else cfg.max_tokens = next;
              upsertAssignment.mutate({
                taskId: task.id,
                provider_id: assignment.provider_id,
                model_name: assignment.model_name,
                is_enabled: assignment.is_enabled,
                config: cfg,
              });
            }}
          />
        </div>
      </div>

      <AgentToolsRow task={task} assignment={assignment} providers={providers} />
      {task.name === "copilot" && <CopilotAutoApproveRow />}
      {task.name === "entry_analysis" && <AnalysisPolicyRows providers={providers} assignment={assignment} />}

      {eligible && (
      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <div className={styles.settingLabel}>Show in article actions</div>
          <div className={styles.settingHint}>
            Renders a button in the reader&apos;s AI panel. Hidden prompts stay runnable from
            automation and the copilot.
          </div>
        </div>
        <div className={styles.settingCtl}>
            <>
              <div className={styles.orderCtl}>
                <button aria-label={`Move ${task.display_name} up`} onClick={() => move(-1)}>
                  <IconChevronUp size={14} stroke={1.75} aria-hidden />
                </button>
                <button aria-label={`Move ${task.display_name} down`} onClick={() => move(1)}>
                  <IconChevronDown size={14} stroke={1.75} aria-hidden />
                </button>
                <span className={styles.orderPos}>
                  {visiblePosition >= 0
                    ? `#${visiblePosition + 1} of ${visibleActionTasks.length}`
                    : "hidden"}
                </span>
              </div>
              <label className={styles.switch}>
                <input
                  type="checkbox"
                  checked={task.show_in_entry_actions ?? true}
                  aria-label="Show in article actions"
                  onChange={(e) =>
                    updateTask.mutate({ taskId: task.id, show_in_entry_actions: e.target.checked })
                  }
                />
                <span className={styles.slider} />
              </label>
            </>
        </div>
      </div>
      )}
      {eligible && (
      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <div className={styles.settingLabel}>Show in entity profiles</div>
          <div className={styles.settingHint}>
            Renders a button on the AI tab of entity profiles (actors, malware, CVEs, …).
            Uses the same order as article actions.
          </div>
        </div>
        <div className={styles.settingCtl}>
            <label className={styles.switch}>
              <input
                type="checkbox"
                checked={task.show_in_entity_actions ?? true}
                aria-label="Show in entity profiles"
                onChange={(e) =>
                  updateTask.mutate({ taskId: task.id, show_in_entity_actions: e.target.checked })
                }
              />
              <span className={styles.slider} />
            </label>
        </div>
      </div>
      )}
      {!task.is_system && (
      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <div className={styles.settingLabel}>Category</div>
          <div className={styles.settingHint}>
            Orders the reader panel (analysis before generation).
          </div>
        </div>
        <div className={styles.settingCtl}>
          {task.is_system ? (
            <span className={styles.settingHint}>
              {GROUP_LABELS[task.category ?? ""] ?? task.category ?? "—"} (fixed for system tasks)
            </span>
          ) : (
            <Select
              className={styles.benchSelect}
              value={task.category ?? "custom"}
              onChange={(v) => updateTask.mutate({ taskId: task.id, category: v })}
            >
              <option value="analysis">Analysis</option>
              <option value="generation">Generation</option>
              <option value="extraction">Extraction</option>
              <option value="custom">Custom</option>
            </Select>
          )}
        </div>
      </div>
      )}
    </section>
  );
}

/* ─── History ───────────────────────────────────────────────────── */

function HistoryPanel({
  history,
  activePrompt,
  onRestore,
}: {
  history: AIPromptTemplate[] | undefined;
  activePrompt: AIPromptTemplate | undefined;
  onRestore: (template: AIPromptTemplate) => void;
}) {
  const [selectedVersionId, setSelectedVersionId] = useState<string | null>(null);
  const selected =
    history?.find((h) => h.id === selectedVersionId) ??
    history?.find((h) => h.is_active) ??
    history?.[0];

  const diff = useMemo(() => {
    if (!selected || !activePrompt || selected.id === activePrompt.id) return null;
    return diffLines(selected.template_text, activePrompt.template_text);
  }, [selected, activePrompt]);

  if (!history || history.length === 0) {
    return (
      <section className={styles.panel}>
        <div className={styles.benchEmpty}>No saved versions yet. Saving an edit creates one.</div>
      </section>
    );
  }

  return (
    <section className={styles.panel}>
      <div className={styles.histLayout}>
        <div>
          {history.map((h) => (
            <div
              key={h.id}
              className={`${styles.histItem} ${selected?.id === h.id ? styles.histItemSel : ""}`}
              role="button"
              tabIndex={0}
              onClick={() => setSelectedVersionId(h.id)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  setSelectedVersionId(h.id);
                }
              }}
            >
              <div className={styles.histItemTop}>
                <span className={styles.histVer}>v{h.version}</span>
                <span className={styles.histDate}>{h.created_by ? formatDate(h.created_at) : "—"}</span>
              </div>
              <div className={styles.histName}>{h.name}</div>
              <div className={styles.histTags}>
                {h.is_active && (
                  <Chip
                    size="sm"
                    className={styles.microTag}
                    tone="outline"
                    tint="color-mix(in srgb, var(--success) 50%, transparent)"
                    fg="var(--success)"
                  >
                    Active
                  </Chip>
                )}
                <Chip size="sm" className={styles.microTag} {...MUTED_OUTLINE}>
                  {h.created_by ? "Custom" : "System"}
                </Chip>
              </div>
            </div>
          ))}
        </div>
        <div>
          {selected && activePrompt && selected.id !== activePrompt.id && diff ? (
            <div className={styles.diffBox}>
              <div className={styles.diffHead}>
                <span>
                  Comparing <b>v{selected.version}</b> <IconArrowRight size={12} stroke={2} role="img" aria-label="to" /> <b>v{activePrompt.version} (active)</b>
                </span>
                <button className={styles.restoreBtn} onClick={() => onRestore(selected)}>
                  Restore v{selected.version} as new version
                </button>
              </div>
              <pre className={styles.diffPre}>
                {diff.map((line, i) => (
                  <span
                    key={i}
                    className={`${styles.diffLine} ${
                      line.type === "add"
                        ? styles.diffAdd
                        : line.type === "del"
                          ? styles.diffDel
                          : line.type === "gap"
                            ? styles.diffGap
                            : styles.diffCtx
                    }`}
                  >
                    {line.type === "add" ? "+ " : line.type === "del" ? "- " : "  "}
                    {line.text}
                  </span>
                ))}
              </pre>
            </div>
          ) : (
            <div className={styles.benchEmpty}>
              {history.length > 1
                ? "This is the active version. Select an older version to compare."
                : "Only one version exists."}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
