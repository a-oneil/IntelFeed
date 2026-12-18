import { IconChevronDown } from "@tabler/icons-react";
import { useMemo, useState } from "react";
import { toast } from "sonner";

import type { AIProvider, AITask, AITaskAssignment, BulkAssignmentItem, PromptGroupRoute } from "@/api/types";
import { useBulkAssignments, useSetGroupRoute } from "@/hooks/useAI";
import { sortedModels } from "@/utils/aiModels";

import AssignmentSelect from "../AssignmentSelect";
import { Select } from "@/components/primitives";
import { RUN_GROUPS, groupTarget, runGroup, targetKey, type RunGroup, type Target } from "./promptGroups";
import styles from "./PromptsTab.module.css";
import { useSyncPromptJobs } from "./usePromptSwitch";

type Preset = "one" | "split" | "click" | "custom";

const PRESETS: { id: Preset; title: string; desc: string }[] = [
  { id: "one", title: "One provider for everything", desc: "Every prompt on one provider." },
  { id: "split", title: "Split by kind of work", desc: "Articles on a cheap model, the rest on a strong one." },
  { id: "click", title: "Only what I click", desc: "Nothing runs per article or on a schedule." },
  { id: "custom", title: "Custom", desc: "Pick a provider for each group." },
];

/** "keep" leaves a group alone; "off" switches its prompts off. */
type GroupPick = Target | "keep" | "off";

const toTarget = (value: string): Target | null => {
  const [providerId, model] = value.split("|");
  return providerId && model ? { providerId, model } : null;
};

/** Quick setup: point whole groups of prompts at a provider in one step. Prompts on a model of their own are left alone unless asked. */
export default function QuickSetup({
  tasks,
  providers,
  assignments,
  routes,
  onApplied,
}: {
  tasks: AITask[];
  providers: AIProvider[] | undefined;
  assignments: Record<string, AITaskAssignment> | undefined;
  /** Each group's stored choice. Apply stores the new ones. */
  routes: Record<string, PromptGroupRoute> | undefined;
  onApplied?: () => void;
}) {
  const bulk = useBulkAssignments();
  const setRoute = useSetGroupRoute();
  const syncJobs = useSyncPromptJobs(tasks);
  const [open, setOpen] = useState(() => !Object.keys(assignments ?? {}).length);
  const [preset, setPreset] = useState<Preset>("custom");
  const [one, setOne] = useState("");
  const [splitArticles, setSplitArticles] = useState("");
  const [splitRest, setSplitRest] = useState("");
  const [custom, setCustom] = useState<Partial<Record<RunGroup, string>>>({});
  const [moveOwn, setMoveOwn] = useState(false);
  const [busy, setBusy] = useState(false);

  const live = useMemo(() => tasks.filter((t) => !t.is_deprecated), [tasks]);
  const byGroup = useMemo(() => {
    const map = new Map<RunGroup, AITask[]>();
    for (const t of live) map.set(runGroup(t), [...(map.get(runGroup(t)) ?? []), t]);
    return map;
  }, [live]);
  const groups = RUN_GROUPS.filter((g) => byGroup.has(g.key));

  const currentChoice = (g: RunGroup) => groupTarget(g, byGroup.get(g) ?? [], assignments, routes);

  const picks = (): Partial<Record<RunGroup, GroupPick>> => {
    const out: Partial<Record<RunGroup, GroupPick>> = {};
    for (const g of groups) {
      if (preset === "one") out[g.key] = toTarget(one) ?? "keep";
      else if (preset === "split")
        out[g.key] = (g.key === "article" || g.key === "extraction" ? toTarget(splitArticles) : toTarget(splitRest)) ?? "keep";
      else if (preset === "click")
        out[g.key] = g.key === "article" || g.key === "scheduled" || g.key === "extraction" ? "off" : (toTarget(one) ?? "keep");
      else {
        const v = custom[g.key] ?? "keep";
        out[g.key] = v === "keep" || v === "off" ? v : (toTarget(v) ?? "keep");
      }
    }
    return out;
  };

  const apply = async () => {
    const plan = picks();
    const items: BulkAssignmentItem[] = [];
    let ownModels = 0;
    setBusy(true);
    try {
      for (const g of groups) {
        const pick = plan[g.key] ?? "keep";
        if (pick === "keep") continue;
        const was = currentChoice(g.key);
        if (pick !== "off") {
          await setRoute.mutateAsync({ group: g.key, route: { provider_id: pick.providerId, model_name: pick.model } });
        }
        for (const t of byGroup.get(g.key) ?? []) {
          const a = assignments?.[t.id];
          if (pick === "off") {
            if (a?.is_enabled) items.push({ task_id: t.id, is_enabled: false });
            continue;
          }
          const ownModel = a && was && targetKey({ providerId: a.provider_id, model: a.model_name }) !== targetKey(was);
          if (ownModel && !moveOwn) {
            ownModels++;
            continue;
          }
          if (a && a.provider_id === pick.providerId && a.model_name === pick.model) continue;
          items.push({ task_id: t.id, provider_id: pick.providerId, model_name: pick.model });
        }
      }
      // One request for every prompt; the server skips what it can't apply (a prompt that needs tools
      // on a provider without them) and says why.
      const result = items.length ? await bulk.mutateAsync(items) : { updated: [], skipped: [] };
      const onById: Record<string, boolean> = {};
      for (const t of live) onById[t.id] = !!assignments?.[t.id]?.is_enabled;
      for (const a of result.updated) onById[a.task_id] = a.is_enabled;
      await syncJobs(onById);
      const changed = result.updated.length;
      const left = ownModels + result.skipped.length;
      toast.success(
        `${changed} prompt${changed === 1 ? "" : "s"} updated` +
          (left ? `, ${left} not changed: they have their own model or need tools the provider lacks` : ""),
      );
      setOpen(false);
      onApplied?.();
    } catch {
      toast.error("Some prompts could not be updated");
    } finally {
      setBusy(false);
    }
  };

  const title = PRESETS.find((p) => p.id === preset)?.title;

  return (
    <section className={styles.setup}>
      <button className={styles.setupHead} aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <span className={styles.setupTitle}>Quick setup</span>
        <span className={styles.muted}>{open ? "Choose how AI runs. Each group of prompts follows its choice." : title}</span>
        <span className={styles.spacer} />
        <IconChevronDown size={16} stroke={1.75} aria-hidden className={open ? styles.chevOpen : undefined} />
      </button>
      {open && (
        <div className={styles.setupBody}>
          <div className={styles.presets} role="group" aria-label="Setup">
            {PRESETS.map((p) => (
              <button
                key={p.id}
                className={`${styles.preset} ${preset === p.id ? styles.presetOn : ""}`}
                aria-pressed={preset === p.id}
                onClick={() => setPreset(p.id)}
              >
                <span className={styles.presetTitle}>{p.title}</span>
                <span className={styles.presetDesc}>{p.desc}</span>
              </button>
            ))}
          </div>

          {(preset === "one" || preset === "click") && (
            <label className={styles.pickRow}>
              <span>{preset === "one" ? "Run every prompt on" : "Run on"}</span>
              <AssignmentSelect providers={providers} value={one} placeholder="Choose a model" onChange={(p, m) => setOne(`${p}|${m}`)} className={styles.pick} />
              {preset === "click" && <span className={styles.muted}>Every-article, scheduled and extraction prompts turn off.</span>}
            </label>
          )}
          {preset === "split" && (
            <div className={styles.pickGrid}>
              <label className={styles.pickCell}>
                <span>Article processing</span>
                <AssignmentSelect providers={providers} value={splitArticles} placeholder="Choose a model" onChange={(p, m) => setSplitArticles(`${p}|${m}`)} className={styles.pick} />
              </label>
              <label className={styles.pickCell}>
                <span>Everything else</span>
                <AssignmentSelect providers={providers} value={splitRest} placeholder="Choose a model" onChange={(p, m) => setSplitRest(`${p}|${m}`)} className={styles.pick} />
              </label>
            </div>
          )}
          {preset === "custom" && (
            <div className={styles.pickGrid}>
              {groups.map((g) => {
                const n = byGroup.get(g.key)?.length ?? 0;
                const now = currentChoice(g.key);
                const value = custom[g.key] ?? (now ? targetKey(now) : "keep");
                return (
                  <label key={g.key} className={styles.pickCell}>
                    <span>
                      <b>{g.label}</b> <span className={styles.muted}>· {n} prompt{n === 1 ? "" : "s"}</span>
                    </span>
                    <Select
                      size="sm"
                      fullWidth
                      className={styles.groupPick}
                      searchable
                      searchPlaceholder="Filter models…"
                      value={value}
                      onChange={(v) => setCustom((c) => ({ ...c, [g.key]: v }))}
                    >
                      <option value="keep">Leave as it is</option>
                      <option value="off">Turn these off</option>
                      {providers?.flatMap((p) =>
                        sortedModels(p.models).map((m) => (
                          <option key={`${p.id}|${m}`} value={`${p.id}|${m}`}>
                            {p.name} / {m}
                          </option>
                        )),
                      )}
                    </Select>
                  </label>
                );
              })}
            </div>
          )}

          <div className={styles.setupFoot}>
            <label className={styles.check}>
              <input type="checkbox" checked={moveOwn} onChange={(e) => setMoveOwn(e.target.checked)} />
              Also move prompts that have their own model
            </label>
            <span className={styles.spacer} />
            <button className={styles.primaryBtn} onClick={() => void apply()} disabled={busy}>
              {busy ? "Applying…" : "Apply"}
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
