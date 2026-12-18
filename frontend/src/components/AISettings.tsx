import { IconAlertTriangle, IconPlus } from "@tabler/icons-react";
import { useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import type { AIProvider } from "@/api/types";
import {
  useAIProviders,
  useCreateAIProvider,
  useUpdateAIProvider,
  useTestAIProvider,
  useResumeAIProvider,
  useDeleteAIProvider,
  useAICostSummary,
  useAICostBreakdown,
  type AICostBreakdownRow,
  type AICallerCostRow,
  type AICostBreakdown,
} from "@/hooks/useAI";
import { formatDate } from "@/utils/formatDate";
import { useUndoableDelete } from "@/hooks/useUndoableDelete";
import CliProviderConfig from "./CliProviderConfig";
import { useClis } from "@/hooks/useCliSignIn";
import PromptWorkspace from "./PromptWorkspace";
import SystemSettings from "./SystemSettings";
import { Chip, Hint, Segmented, Select } from "./primitives";
import { sortedModels } from "@/utils/aiModels";
import { UserKeysSection } from "./UserKeysSection";
import { compactCount, formatUsd } from "@/utils/format";
import styles from "./AISettings.module.css";
import { AsyncStateLoading } from "@/components/AsyncState";

type AISection = "providers" | "prompts" | "embeddings" | "keys" | "cost";
const SECTIONS: readonly AISection[] = ["providers", "prompts", "embeddings", "keys", "cost"];

export default function AISettings() {
  // `?tab=` is how the Engine's settings search deep-links a key that lives here (the personal-key policy on User keys, the embedding settings on Embeddings).
  const [searchParams] = useSearchParams();
  const requested = searchParams.get("tab");
  const [activeSection, setActiveSection] = useState<AISection>(
    SECTIONS.find((s) => s === requested) ?? "providers",
  );

  return (
    <div className={styles.container}>
      <ProviderHealthBanner
        onGoToProviders={
          activeSection === "providers"
            ? undefined
            : () => setActiveSection("providers")
        }
      />
      <div className={styles.tabs}>
        <button
          className={
            activeSection === "providers" ? styles.tabActive : styles.tab
          }
          onClick={() => setActiveSection("providers")}
        >
          Providers
        </button>
        <button
          className={
            activeSection === "prompts" ? styles.tabActive : styles.tab
          }
          onClick={() => setActiveSection("prompts")}
        >
          Prompts
        </button>
        <button
          className={activeSection === "embeddings" ? styles.tabActive : styles.tab}
          onClick={() => setActiveSection("embeddings")}
        >
          Embeddings
        </button>
        <button
          className={activeSection === "keys" ? styles.tabActive : styles.tab}
          onClick={() => setActiveSection("keys")}
        >
          User keys
        </button>
        <button
          className={activeSection === "cost" ? styles.tabActive : styles.tab}
          onClick={() => setActiveSection("cost")}
        >
          Cost Dashboard
        </button>
      </div>

      {activeSection === "providers" && (
        <div className={styles.panelCard}>
          <ProvidersSection />
        </div>
      )}
      {activeSection === "prompts" && <PromptWorkspace />}
      {activeSection === "embeddings" && (
        <div className={styles.panelCard}>
          <EmbeddingsSection />
        </div>
      )}
      {activeSection === "keys" && (
        <div className={styles.panelCard}>
          <UserKeysSection />
        </div>
      )}
      {activeSection === "cost" && (
        <div className={styles.panelCard}>
          <CostSection />
        </div>
      )}
    </div>
  );
}

/** The `embeddings` settings group. Embeddings are not an AI task assignment (the sweeper must keep running when every chat provider is paused), so they are plain system settings, shown here beside the providers they call. Story threads, evidence stories and similar-article lookups read the vectors; their tuning stays on the Engine's Score stage. */
function EmbeddingsSection() {
  return (
    <div className={styles.section}>
      <div className={styles.sectionHeader}>
        <h3>Embeddings</h3>
      </div>
      <p className={styles.hint}>
        Every article is turned into a vector so that articles about the same story can be found. Story threads,
        relationship evidence stories, thread-based signals and similar-article lookups use these vectors. Embedding
        runs on the provider chosen here, separately from the prompt assignments: an Ollama provider, or an
        OpenAI-compatible one such as OpenAI, OpenRouter, LM Studio or vLLM. Changing the model embeds every article
        again, and the story-thread thresholds on the Engine's Score stage are tuned for nomic-embed-text.
      </p>
      <SystemSettings
        filterGroups={["embeddings"]}
        flat
        hideGroupTitle
        customControls={{ embedding_provider_id: EmbeddingProviderPicker }}
      />
    </div>
  );
}

/** Provider types with an embeddings endpoint (backend: `EMBEDDING_PROVIDER_TYPES` in app/services/embeddings.py). */
const EMBEDDING_PROVIDER_TYPES: Record<string, string> = {
  ollama: "Ollama",
  openai_compatible: "OpenAI-compatible",
};

/** `embedding_provider_id` holds a provider row id; this shows it as the provider's name. Only instance-wide providers that can embed are offered. */
function EmbeddingProviderPicker({ value, onChange }: { value: unknown; onChange: (value: unknown) => void }) {
  const { data: allProviders } = useAIProviders();
  const providers = (allProviders ?? []).filter((p) => !p.user_id && p.provider_type in EMBEDDING_PROVIDER_TYPES);
  const current = typeof value === "string" ? value : "";
  const missing = current !== "" && allProviders !== undefined && !providers.some((p) => p.id === current);
  return (
    <Select value={current} onChange={(v) => onChange(v)} aria-label="Embedding provider">
      <option value="">Automatic (first Ollama provider)</option>
      {missing && <option value={current}>Missing provider, choose another</option>}
      {providers.map((p) => (
        <option key={p.id} value={p.id}>
          {`${p.name} (${EMBEDDING_PROVIDER_TYPES[p.provider_type]})`}
        </option>
      ))}
    </Select>
  );
}

/** Cross-tab health banner: a provider auto-paused on quota exhaustion is easy to miss from the Prompts or Cost tab, so paused/unavailable providers are shown at the top of AI Configuration on every tab, with a one-click Resume. */
function ProviderHealthBanner({ onGoToProviders }: { onGoToProviders?: () => void }) {
  const { data: allProviders } = useAIProviders();
  // The admin's own personal key is listed alongside; it is not the instance's.
  const providers = allProviders?.filter((p) => !p.user_id);
  const resumeProvider = useResumeAIProvider();

  if (!providers?.length) return null;

  const now = new Date();
  const paused = providers.filter(
    (p) => !!p.paused_until && new Date(p.paused_until) > now
  );
  const hasUsable = providers.some(
    (p) => p.is_active && !(p.paused_until && new Date(p.paused_until) > now)
  );

  if (!paused.length && hasUsable) return null;

  return (
    <div className={styles.healthBanner} role="alert">
      <div className={styles.healthBannerBody}>
        <span className={styles.healthBannerIcon}><IconAlertTriangle size={16} stroke={1.75} aria-hidden /></span>
        <div className={styles.healthBannerText}>
          {!hasUsable && (
            <strong>No AI provider is currently available.</strong>
          )}
          {paused.length > 0 && (
            <span>
              {paused.length === 1
                ? `${paused[0].name} is auto-paused`
                : `${paused.length} providers are auto-paused`}
              {paused[0]?.paused_reason ? `: ${paused[0].paused_reason}` : ""}
              {paused.length === 1 && paused[0].paused_until
                ? ` (until ${formatDate(paused[0].paused_until)})`
                : ""}
              . Tasks routed here fail until resumed.
            </span>
          )}
          {!hasUsable && !paused.length && (
            <span> Enable a provider under Providers to use AI features.</span>
          )}
        </div>
      </div>
      <div className={styles.healthBannerActions}>
        {onGoToProviders && (
          <button
            className={styles.healthBannerLink}
            onClick={onGoToProviders}
            title="Open the Providers tab"
          >
            Manage providers
          </button>
        )}
        {paused.length === 1 && (
          <button
            className={styles.resumeBtn}
            onClick={() => resumeProvider.mutate(paused[0].id)}
            disabled={resumeProvider.isPending}
            title="Clear the auto-pause and let the engine route tasks here again"
          >
            Resume now
          </button>
        )}
      </div>
    </div>
  );
}

// Per-model settings the Ollama provider reads from config / config.model_overrides. All values are kept as strings while editing; empty string = inherit/unset.
type OllamaKnobs = {
  think: string; // "" inherit | "on" | "off"
  num_ctx_max: string;
  num_ctx: string;
  timeout_seconds: string;
  keep_alive: string; // Ollama duration ("30m", "1h") or seconds; -1 = never unload
};

function knobsFrom(cfg: Record<string, unknown> | undefined): OllamaKnobs {
  const c = cfg || {};
  return {
    think: c.think === undefined ? "" : c.think ? "on" : "off",
    num_ctx_max: c.num_ctx_max != null ? String(c.num_ctx_max) : "",
    num_ctx: c.num_ctx != null ? String(c.num_ctx) : "",
    timeout_seconds: c.timeout_seconds != null ? String(c.timeout_seconds) : "",
    keep_alive: c.keep_alive != null ? String(c.keep_alive) : "",
  };
}

function knobsToConfig(k: OllamaKnobs): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (k.think === "on") out.think = true;
  if (k.think === "off") out.think = false;
  if (k.num_ctx_max.trim()) out.num_ctx_max = parseInt(k.num_ctx_max, 10);
  if (k.num_ctx.trim()) out.num_ctx = parseInt(k.num_ctx, 10);
  if (k.timeout_seconds.trim()) out.timeout_seconds = parseInt(k.timeout_seconds, 10);
  const ka = k.keep_alive.trim();
  if (ka) out.keep_alive = /^-?\d+$/.test(ka) ? parseInt(ka, 10) : ka;
  return out;
}

function OllamaConfigEditor({ provider, onClose }: { provider: AIProvider; onClose: () => void }) {
  const updateProvider = useUpdateAIProvider();
  const cfg = (provider.config || {}) as Record<string, unknown>;
  const savedOverrides = (cfg.model_overrides || {}) as Record<string, Record<string, unknown>>;
  const [defaults, setDefaults] = useState<OllamaKnobs>(() => knobsFrom(cfg));
  const [models, setModels] = useState<Record<string, OllamaKnobs>>(() =>
    Object.fromEntries(provider.models.map((m) => [m, knobsFrom(savedOverrides[m])]))
  );

  const setModelKnob = (model: string, key: keyof OllamaKnobs, value: string) =>
    setModels((prev) => ({ ...prev, [model]: { ...prev[model], [key]: value } }));

  const handleSave = () => {
    const next: Record<string, unknown> = { ...cfg };
    delete next.think;
    delete next.num_ctx;
    delete next.num_ctx_max;
    delete next.timeout_seconds;
    delete next.model_overrides;
    Object.assign(next, knobsToConfig(defaults));
    const overrides: Record<string, unknown> = {};
    for (const [m, k] of Object.entries(models)) {
      const o = knobsToConfig(k);
      if (Object.keys(o).length) overrides[m] = o;
    }
    if (Object.keys(overrides).length) next.model_overrides = overrides;
    updateProvider.mutate({ id: provider.id, config: next }, { onSuccess: onClose });
  };

  const knobRow = (label: string, k: OllamaKnobs, set: (key: keyof OllamaKnobs, v: string) => void, isDefault: boolean) => (
    <tr key={label}>
      <td className={styles.configModelName}>{label}</td>
      <td>
        <Select size="sm" value={k.think} onChange={(v) => set("think", v)}>
          {isDefault ? <option value="">off (default)</option> : <option value="">inherit</option>}
          <option value="on">on</option>
          <option value="off">off</option>
        </Select>
      </td>
      <td>
        <input
          type="number"
          placeholder={isDefault ? "32768" : "inherit"}
          value={k.num_ctx_max}
          onChange={(e) => set("num_ctx_max", e.target.value)}
        />
      </td>
      <td>
        <input
          type="number"
          placeholder={isDefault ? "auto" : "inherit"}
          value={k.num_ctx}
          onChange={(e) => set("num_ctx", e.target.value)}
        />
      </td>
      <td>
        <input
          type="number"
          placeholder={isDefault ? "300" : "inherit"}
          value={k.timeout_seconds}
          onChange={(e) => set("timeout_seconds", e.target.value)}
        />
      </td>
      <td>
        <input
          placeholder={isDefault ? "5m" : "inherit"}
          value={k.keep_alive}
          onChange={(e) => set("keep_alive", e.target.value)}
        />
      </td>
    </tr>
  );

  return (
    <div className={styles.configPanel}>
      <table className={styles.configTable}>
        <thead>
          <tr>
            <th>Model</th>
            <th title="Reasoning models (qwen, deepseek-r1) think before answering. Better judgment, much slower, and the thinking counts against the output budget. Off by default.">
              Thinking
            </th>
            <th title="Upper limit for the auto-sized context window. Prompts are fitted automatically; this bounds how large a window can be requested. Larger windows use more RAM.">
              Context cap
            </th>
            <th title="Pin an exact context window and disable auto-sizing. Usually leave empty.">
              Fixed context
            </th>
            <th title="Per-request timeout in seconds.">Timeout (s)</th>
            <th title="How long the model stays loaded in memory after a request, e.g. 30m, 1h, or -1 to never unload. Avoids a cold load on the first request after idle. Ollama's server default is 5m.">
              Keep alive
            </th>
          </tr>
        </thead>
        <tbody>
          {knobRow("All models", defaults, (key, v) => setDefaults((prev) => ({ ...prev, [key]: v })), true)}
          {provider.models.map((m) =>
            knobRow(m, models[m], (key, v) => setModelKnob(m, key, v), false)
          )}
        </tbody>
      </table>
      {!provider.models.length && (
        <p className={styles.hint}>No models cached yet. Run Test on this provider to load them.</p>
      )}
      <details className={styles.serverTuning}>
        <summary>Server-side tuning (set on the Ollama host, not here)</summary>
        <p>
          These are environment variables on the Ollama server process. IntelFeed cannot set them
          over the API. Add them to the Ollama container or service environment and restart it:
        </p>
        <ul>
          <li>
            <code>OLLAMA_FLASH_ATTENTION=1</code>:enables flash attention; prerequisite for KV cache
            quantization and faster long-context prompts.
          </li>
          <li>
            <code>OLLAMA_KV_CACHE_TYPE=q8_0</code>:halves context-window memory with negligible
            quality loss, so large context caps fit on the GPU instead of spilling to CPU.
          </li>
          <li>
            <code>OLLAMA_KEEP_ALIVE=1h</code>:server-wide default for the Keep alive column (a value
            set here in the panel overrides it per request).
          </li>
          <li>
            <code>OLLAMA_NUM_PARALLEL=1</code>:concurrent requests per model. Leave at 1 on small
            GPUs: each parallel slot multiplies context-window memory.
          </li>
        </ul>
      </details>
      <div className={styles.formActions}>
        <button className={styles.saveBtn} onClick={handleSave} disabled={updateProvider.isPending}>
          {updateProvider.isPending ? "Saving…" : "Save"}
        </button>
        <button className={styles.cancelBtn} onClick={onClose}>
          Cancel
        </button>
      </div>
    </div>
  );
}

type OpenAICompatKnobs = {
  default_model: string;
  structured_output: string; // "" (json_schema default) | json_schema_strict | json_object | prompt
  system_role: string; // "" (system default) | developer
  max_tokens_param: string; // "" (max_tokens default) | max_completion_tokens
  send_temperature: string; // "" (true default) | false
  min_temperature: string;
  timeout_seconds: string;
  input_per_mtok: string;
  output_per_mtok: string;
  report_cost: string; // "" (false default) | true
  extra_body: string;
};

function openAIKnobsFrom(cfg: Record<string, unknown>): OpenAICompatKnobs {
  const pricing = (cfg.pricing || {}) as Record<string, unknown>;
  return {
    default_model: cfg.default_model != null ? String(cfg.default_model) : "",
    structured_output: cfg.structured_output != null ? String(cfg.structured_output) : "",
    system_role: cfg.system_role != null ? String(cfg.system_role) : "",
    max_tokens_param: cfg.max_tokens_param != null ? String(cfg.max_tokens_param) : "",
    send_temperature: cfg.send_temperature === false ? "false" : "",
    min_temperature: cfg.min_temperature != null ? String(cfg.min_temperature) : "",
    timeout_seconds: cfg.timeout_seconds != null ? String(cfg.timeout_seconds) : "",
    input_per_mtok: pricing.input_per_mtok != null ? String(pricing.input_per_mtok) : "",
    output_per_mtok: pricing.output_per_mtok != null ? String(pricing.output_per_mtok) : "",
    report_cost: cfg.report_cost ? "true" : "",
    extra_body: cfg.extra_body != null ? JSON.stringify(cfg.extra_body, null, 2) : "",
  };
}

function openAIKnobsToConfig(k: OpenAICompatKnobs): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (k.default_model.trim()) out.default_model = k.default_model.trim();
  if (k.structured_output) out.structured_output = k.structured_output;
  if (k.system_role) out.system_role = k.system_role;
  if (k.max_tokens_param) out.max_tokens_param = k.max_tokens_param;
  if (k.send_temperature === "false") out.send_temperature = false;
  if (k.min_temperature.trim()) out.min_temperature = parseFloat(k.min_temperature);
  if (k.timeout_seconds.trim()) out.timeout_seconds = parseInt(k.timeout_seconds, 10);
  if (k.input_per_mtok.trim() || k.output_per_mtok.trim()) {
    out.pricing = {
      input_per_mtok: parseFloat(k.input_per_mtok || "0"),
      output_per_mtok: parseFloat(k.output_per_mtok || "0"),
    };
  }
  if (k.report_cost === "true") out.report_cost = true;
  if (k.extra_body.trim()) out.extra_body = parseExtraBody(k.extra_body);
  return out;
}

/** extra_body is merged into every request payload, so anything but a plain object (an array, a string, a number) breaks every call on the provider. */
function parseExtraBody(text: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("Invalid JSON");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Must be a JSON object, e.g. { \"key\": \"value\" }");
  }
  return parsed as Record<string, unknown>;
}

/** One labelled control in a provider's settings grid. The label names the setting; hovering it explains it. */
function ConfigField({
  label,
  hint,
  wide,
  full,
  children,
}: {
  label: string;
  hint: string;
  /** Two columns, for a long value such as a model id. */
  wide?: boolean;
  /** The whole row. */
  full?: boolean;
  children: ReactNode;
}) {
  return (
    <label className={`${styles.configField} ${wide ? styles.configFieldWide : ""} ${full ? styles.configFieldFull : ""}`}>
      <Hint title={label} body={hint} width={300}>
        <span className={styles.configLabel}>{label}</span>
      </Hint>
      {children}
    </label>
  );
}

function OpenAICompatConfigEditor({ provider, onClose }: { provider: AIProvider; onClose: () => void }) {
  const updateProvider = useUpdateAIProvider();
  const cfg = (provider.config || {}) as Record<string, unknown>;
  const [knobs, setKnobs] = useState<OpenAICompatKnobs>(() => openAIKnobsFrom(cfg));
  const [toolsEnabled, setToolsEnabled] = useState(cfg.tools_enabled !== false);
  const [extraBodyError, setExtraBodyError] = useState<string | null>(null);
  const set = (key: keyof OpenAICompatKnobs, value: string) =>
    setKnobs((prev) => ({ ...prev, [key]: value }));

  const handleSave = () => {
    let knobConfig: Record<string, unknown>;
    try {
      knobConfig = openAIKnobsToConfig(knobs);
    } catch (e) {
      setExtraBodyError(e instanceof Error ? e.message : "Invalid JSON");
      return;
    }
    setExtraBodyError(null);
    const next: Record<string, unknown> = { ...cfg };
    delete next.default_model;
    delete next.structured_output;
    delete next.system_role;
    delete next.max_tokens_param;
    delete next.send_temperature;
    delete next.min_temperature;
    delete next.timeout_seconds;
    delete next.pricing;
    delete next.report_cost;
    delete next.extra_body;
    delete next.tools_enabled;
    Object.assign(next, knobConfig);
    if (!toolsEnabled) next.tools_enabled = false;
    updateProvider.mutate({ id: provider.id, config: next }, { onSuccess: onClose });
  };

  const models = sortedModels(provider.models);
  const currentModel = knobs.default_model.trim();

  return (
    <div className={styles.configPanel}>
      <div className={styles.configGrid}>
        <ConfigField
          label="Default model"
          hint="Used when a task assignment does not name a model, and the one onboarding assigns every task to."
          wide
        >
          {models.length > 0 ? (
            <Select
              fullWidth
              searchable
              searchPlaceholder={`Filter ${models.length} models…`}
              className={styles.mono}
              value={knobs.default_model}
              onChange={(v) => set("default_model", v)}
            >
              <option value="">Not set</option>
              {currentModel && !models.includes(currentModel) && (
                <option value={currentModel}>{currentModel} (not listed by the server)</option>
              )}
              {models.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </Select>
          ) : (
            <input
              type="text"
              className={styles.mono}
              placeholder="Run Test to load the model list"
              value={knobs.default_model}
              onChange={(e) => set("default_model", e.target.value)}
            />
          )}
        </ConfigField>
        <ConfigField
          label="Structured output"
          hint="How the output schema is sent. json_schema works on nearly every server. json_schema_strict (OpenAI only) guarantees every field but turns optional fields into null. json_object and prompt are for servers with weaker support."
        >
          <Select fullWidth value={knobs.structured_output} onChange={(v) => set("structured_output", v)}>
            <option value="">json_schema (default)</option>
            <option value="json_schema_strict">json_schema_strict (OpenAI only)</option>
            <option value="json_object">json_object</option>
            <option value="prompt">prompt only</option>
          </Select>
        </ConfigField>
        <ConfigField
          label="System role"
          hint="OpenAI's reasoning models (o1, o3, gpt-5) take the system prompt in the developer role."
        >
          <Select fullWidth value={knobs.system_role} onChange={(v) => set("system_role", v)}>
            <option value="">system (default)</option>
            <option value="developer">developer</option>
          </Select>
        </ConfigField>
        <ConfigField
          label="Max tokens param"
          hint="OpenAI's reasoning models reject max_tokens and require max_completion_tokens."
        >
          <Select fullWidth value={knobs.max_tokens_param} onChange={(v) => set("max_tokens_param", v)}>
            <option value="">max_tokens (default)</option>
            <option value="max_completion_tokens">max_completion_tokens</option>
          </Select>
        </ConfigField>
        <ConfigField label="Send temperature" hint="Reasoning models reject a non-default temperature. Turn this off for them.">
          <Select fullWidth value={knobs.send_temperature} onChange={(v) => set("send_temperature", v)}>
            <option value="">Yes (default)</option>
            <option value="false">No</option>
          </Select>
        </ConfigField>
        <ConfigField
          label="Tool calling"
          hint="Lets the copilot and agentic tasks call IntelFeed tools on this server. Turn it off for a local server that does not support tools."
        >
          <Select fullWidth value={toolsEnabled ? "" : "false"} onChange={(v) => setToolsEnabled(v !== "false")}>
            <option value="">On (default)</option>
            <option value="false">Off</option>
          </Select>
        </ConfigField>
        <ConfigField label="Timeout (s)" hint="Per-request timeout in seconds.">
          <input
            type="number"
            min={1}
            placeholder="300"
            value={knobs.timeout_seconds}
            onChange={(e) => set("timeout_seconds", e.target.value)}
          />
        </ConfigField>
        <ConfigField
          label="Min temperature"
          hint="Floor applied to the engine's temperature. Local grammar-constrained decoding at 0.0 can loop on long extraction prompts; try 0.2 if a task hangs or returns truncated JSON."
        >
          <input
            type="number"
            step="0.1"
            min={0}
            placeholder="0.0"
            value={knobs.min_temperature}
            onChange={(e) => set("min_temperature", e.target.value)}
          />
        </ConfigField>
        <ConfigField
          label="Input $/1M tokens"
          hint="Dollar rate per million input tokens, for the Cost tab. Leave both rates blank for a free or local endpoint."
        >
          <input
            type="number"
            step="0.01"
            min={0}
            placeholder="0.00"
            value={knobs.input_per_mtok}
            onChange={(e) => set("input_per_mtok", e.target.value)}
          />
        </ConfigField>
        <ConfigField label="Output $/1M tokens" hint="Dollar rate per million output tokens.">
          <input
            type="number"
            step="0.01"
            min={0}
            placeholder="0.00"
            value={knobs.output_per_mtok}
            onChange={(e) => set("output_per_mtok", e.target.value)}
          />
        </ConfigField>
        <ConfigField
          label="Provider-reported cost"
          hint="Prefer the cost the provider reports (OpenRouter's usage.cost, or a LiteLLM proxy's response header) over the rates, when it reports one."
          wide
        >
          <Select fullWidth value={knobs.report_cost} onChange={(v) => set("report_cost", v)}>
            <option value="">No, use the rates</option>
            <option value="true">Yes, when available</option>
          </Select>
        </ConfigField>
        <ConfigField
          label="Extra body (JSON)"
          hint="Merged into every request payload last, for vendor options such as chat_template_kwargs or OpenRouter's provider routing block. Must be a JSON object."
          full
        >
          <textarea
            rows={6}
            className={styles.mono}
            placeholder={'{\n  "chat_template_kwargs": { "enable_thinking": false }\n}'}
            value={knobs.extra_body}
            aria-invalid={!!extraBodyError}
            onChange={(e) => {
              setExtraBodyError(null);
              set("extra_body", e.target.value);
            }}
          />
        </ConfigField>
      </div>
      {extraBodyError && <p className={styles.fieldError}>{extraBodyError}</p>}
      <p className={styles.hint}>
        Per-model overrides, extra headers, and a model-id filter can be set via the API's{" "}
        <code>config.model_overrides</code> / <code>config.extra_headers</code> /{" "}
        <code>config.model_filter</code> keys.
      </p>
      <div className={styles.formActions}>
        <button className={styles.saveBtn} onClick={handleSave} disabled={updateProvider.isPending}>
          {updateProvider.isPending ? "Saving…" : "Save"}
        </button>
        <button className={styles.cancelBtn} onClick={onClose}>
          Cancel
        </button>
      </div>
    </div>
  );
}

function ProvidersSection() {
  const { data: allProviders, isLoading } = useAIProviders();
  // GET /ai/providers also returns the caller's personal keys; those are managed on My AI, and the instance's assignments can't point at them.
  const providers = allProviders?.filter((p) => !p.user_id);
  const createProvider = useCreateAIProvider();
  const updateProvider = useUpdateAIProvider();
  const testProvider = useTestAIProvider();
  const resumeProvider = useResumeAIProvider();
  const deleteProvider = useDeleteAIProvider();
  const undoableDeleteProvider = useUndoableDelete();
  const [showAdd, setShowAdd] = useState(false);
  const [configureId, setConfigureId] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{ id: string; success: boolean; message: string } | null>(null);
  const [newProvider, setNewProvider] = useState({
    name: "",
    provider_type: "claude" as string,
    base_url: "",
    api_key: "",
  });
  // A CLI can be added once, and only when AI_CLI_PROVIDERS turns it on.
  const { data: clis } = useClis();
  const addableClis = (clis ?? []).filter((c) => c.enabled && !providers?.some((p) => p.provider_type === c.type));
  const newCli = clis?.find((c) => c.type === newProvider.provider_type);
  const isCli = !!newCli;
  const isOllama = newProvider.provider_type === "ollama";
  const isOpenAICompatible = newProvider.provider_type === "openai_compatible";
  const requiresBaseUrl = isOllama || isOpenAICompatible;
  const canSave =
    isCli || (!!newProvider.name && (requiresBaseUrl ? !!newProvider.base_url : !!newProvider.api_key));

  const baseUrlPlaceholder = isOllama
    ? "Base URL (e.g. https://ollama.example.com)"
    : "Base URL (e.g. http://localhost:1234/v1, https://api.openai.com/v1)";

  const handleAdd = async () => {
    const created = await createProvider.mutateAsync({
      name: newCli ? newCli.provider_name : newProvider.name,
      provider_type: newProvider.provider_type,
      // ClaudeProvider forwards base_url straight to the Anthropic SDK, so a stale value from another type must never reach it.
      base_url: requiresBaseUrl ? newProvider.base_url || undefined : undefined,
      api_key: newProvider.api_key || undefined,
    });
    setShowAdd(false);
    setNewProvider({ name: "", provider_type: "claude", base_url: "", api_key: "" });
    // A CLI needs a sign-in before it can answer: open its panel.
    if (isCli) setConfigureId(created.id);
  };

  if (isLoading) return <AsyncStateLoading label="Loading providers…" />;

  return (
    <div className={styles.section}>
      <div className={styles.sectionHeader}>
        <h3>Providers</h3>
      </div>

      <p className={styles.hint}>
        Add a provider to enable AI features: an API key provider (Claude), a self-hosted
        server (Ollama), any OpenAI-compatible endpoint (OpenAI, LM Studio, vLLM, llama.cpp,
        OpenRouter, LiteLLM, Groq), or a CLI that signs in with an account (Claude Code,
        Antigravity) when AI_CLI_PROVIDERS turns it on.
      </p>

      <div className={styles.sectionHeader} style={{ marginTop: "1rem" }}>
        <button className={styles.addBtn} onClick={() => setShowAdd(!showAdd)}>
          <IconPlus size={14} stroke={2} aria-hidden /> Add
        </button>
      </div>

      {showAdd && (
        <div className={styles.addForm}>
          <Select
            value={newProvider.provider_type}
            onChange={(v) => {
              const nextType = v as typeof newProvider.provider_type;
              setNewProvider({
                ...newProvider,
                provider_type: nextType,
                base_url: nextType === "ollama" || nextType === "openai_compatible" ? newProvider.base_url : "",
              });
            }}
          >
            <option value="claude">Claude (Anthropic API)</option>
            <option value="ollama">Ollama (self-hosted)</option>
            <option value="openai_compatible">
              OpenAI-compatible (OpenAI, LM Studio, vLLM, llama.cpp, OpenRouter, LiteLLM, Groq)
            </option>
            {addableClis.map((c) => (
              <option key={c.type} value={c.type}>
                {c.provider_name} (runs on the AI worker, signs in with an account)
              </option>
            ))}
          </Select>
          {newCli && (
            <p className={styles.hint}>
              {newCli.description} It needs no API key. After you save, sign in from the panel that opens.
            </p>
          )}
          {!isCli && (
          <>
          <input
            placeholder={requiresBaseUrl ? "Name (e.g. LM Studio)" : "Name (e.g. Claude Production)"}
            value={newProvider.name}
            onChange={(e) =>
              setNewProvider({ ...newProvider, name: e.target.value })
            }
          />
          {requiresBaseUrl && (
            <input
              placeholder={baseUrlPlaceholder}
              value={newProvider.base_url}
              onChange={(e) =>
                setNewProvider({ ...newProvider, base_url: e.target.value })
              }
            />
          )}
          <input
            type="password"
            placeholder={
              isOllama
                ? "Bearer token (optional, for proxied instances)"
                : isOpenAICompatible
                  ? "API key (optional for local servers)"
                  : "Anthropic API Key"
            }
            value={newProvider.api_key}
            onChange={(e) =>
              setNewProvider({ ...newProvider, api_key: e.target.value })
            }
          />
          </>
          )}
          <div className={styles.formActions}>
            <button
              className={styles.saveBtn}
              onClick={handleAdd}
              disabled={!canSave || createProvider.isPending}
            >
              Save
            </button>
            <button className={styles.cancelBtn} onClick={() => setShowAdd(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}

      <div className={styles.providerList}>
        {providers?.map((p) => {
          const isPaused = !!p.paused_until && new Date(p.paused_until) > new Date();
          return (
          <div key={p.id}>
          <div
            className={`${styles.providerCard} ${!p.is_active ? styles.providerCardDisabled : ""} ${isPaused ? styles.providerCardPaused : ""}`}
          >
            <div className={styles.providerInfo}>
              <label className={styles.toggleSwitch} title={p.is_active ? "Enabled" : "Disabled"}>
                <input
                  type="checkbox"
                  checked={p.is_active}
                  onChange={() => updateProvider.mutate({ id: p.id, is_active: !p.is_active })}
                />
                <span className={styles.toggleSlider} />
              </label>
              <span className={styles.providerName}>{p.name}</span>
              <Chip className={styles.providerType}>{p.provider_type}</Chip>
              {p.cli_disabled && (
                <Chip pill tone="toned" tint="var(--warning)">
                  Turned off by AI_CLI_PROVIDERS
                </Chip>
              )}
              {p.base_url && (
                <span className={styles.providerUrl}>{p.base_url}</span>
              )}
              {p.models.length > 0 && (
                <span className={styles.modelCount}>
                  {p.models.length} models
                </span>
              )}
              {isPaused && (
                <Chip
                  pill
                  tone="toned"
                  tint="var(--warning)"
                  truncate
                  className={styles.pausedBadge}
                  title={p.paused_reason || undefined}
                >
                  Paused until {formatDate(p.paused_until!)}
                </Chip>
              )}
              {isPaused && p.paused_reason && (
                <span className={styles.pausedReason} title={p.paused_reason}>
                  {p.paused_reason}
                </span>
              )}
              {testResult?.id === p.id && (
                <Chip
                  tone="toned"
                  tint={testResult.success ? "var(--success)" : "var(--danger)"}
                  truncate
                  title={testResult.message}
                >
                  {testResult.message}
                </Chip>
              )}
            </div>
            <div className={styles.providerActions}>
              {(p.provider_type === "ollama" || p.provider_type === "openai_compatible" || p.runs_cli) && (
                <button
                  className={styles.testBtn}
                  onClick={() => setConfigureId(configureId === p.id ? null : p.id)}
                  title={
                    p.provider_type === "ollama"
                      ? "Per-model settings: thinking, context window, timeout"
                      : p.provider_type === "openai_compatible"
                        ? "Structured output mode, token/temperature params, pricing"
                        : "Sign-in and CLI settings"
                  }
                >
                  Configure
                </button>
              )}
              {isPaused && (
                <button
                  className={styles.resumeBtn}
                  onClick={() => resumeProvider.mutate(p.id)}
                  disabled={resumeProvider.isPending}
                  title="Clear the auto-pause and let the engine route tasks here again"
                >
                  Resume now
                </button>
              )}
              <button
                className={styles.testBtn}
                onClick={() => {
                  setTestResult(null);
                  testProvider.mutate(p.id, {
                    onSuccess: (result) => {
                      setTestResult({ id: p.id, success: result.success, message: result.message });
                      setTimeout(() => setTestResult((prev) => prev?.id === p.id ? null : prev), 5000);
                    },
                    onError: (err) => {
                      setTestResult({ id: p.id, success: false, message: err instanceof Error ? err.message : "Connection failed" });
                      setTimeout(() => setTestResult((prev) => prev?.id === p.id ? null : prev), 5000);
                    },
                  });
                }}
                disabled={testProvider.isPending}
              >
                {testProvider.isPending ? "Testing..." : "Test"}
              </button>
              <button
                className={styles.deleteBtn}
                onClick={() => undoableDeleteProvider({
                  label: `AI provider "${p.name}"`,
                  key: `ai-provider-${p.id}`,
                  onDelete: () => deleteProvider.mutate(p.id),
                })}
              >
                Delete
              </button>
            </div>
          </div>
          {configureId === p.id && p.provider_type === "ollama" && (
            <OllamaConfigEditor provider={p} onClose={() => setConfigureId(null)} />
          )}
          {configureId === p.id && p.runs_cli && (
            <CliProviderConfig provider={p} onClose={() => setConfigureId(null)} />
          )}
          {configureId === p.id && p.provider_type === "openai_compatible" && (
            <OpenAICompatConfigEditor provider={p} onClose={() => setConfigureId(null)} />
          )}
          </div>
          );
        })}
        {!providers?.length && (
          <div className={styles.empty}>
            No providers configured. Add one to get started.
          </div>
        )}
      </div>
    </div>
  );
}

function BreakdownTable({ title, rows }: { title: string; rows: AICostBreakdownRow[] }) {
  return (
    <div>
      <h4 style={{ margin: "0 0 8px" }}>{title}</h4>
      <div style={{ overflowX: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "var(--fs-base)" }}>
          <thead>
            <tr style={{ textAlign: "left", color: "var(--text-muted)" }}>
              <th style={{ padding: "4px 8px" }}>Name</th>
              <th style={{ padding: "4px 8px", textAlign: "right" }}>Reqs</th>
              <th style={{ padding: "4px 8px", textAlign: "right" }}>Cost</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.label} style={{ borderTop: "1px solid var(--border)" }}>
                <td style={{ padding: "4px 8px" }}>{r.label}</td>
                <td style={{ padding: "4px 8px", textAlign: "right" }}>{r.requests}</td>
                <td style={{ padding: "4px 8px", textAlign: "right" }}>
                  ${Number(r.cost).toFixed(2)}
                </td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={3} style={{ padding: 8, color: "var(--text-muted)" }}>
                  No spend yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

const CALLER_LABELS: Record<AICallerCostRow["caller_kind"], string> = {
  system: "Pipeline",
  automation: "Automation",
  share: "Share links",
  user: "",
  unattributed: "Unattributed (before Oct 2026)",
};

/** Spend per user, with each person's requests today against the site's per-user allowance. The headline splits instance spend (the admin's) from user-key spend (the users'), because one total would mix money paid by different people. */
function ByUserTable({ breakdown }: { breakdown: AICostBreakdown }) {
  const [filter, setFilter] = useState<"all" | "instance" | "user">("all");
  const allowance = breakdown.site_allowance_per_user;
  // Filter on requests, not dollars: on an Ollama instance almost every call is $0.
  const rows = breakdown.by_caller.filter((r) => {
    if (filter === "instance") return r.caller_kind !== "user" || r.requests - r.own_key_requests > 0;
    if (filter === "user") return r.own_key_requests > 0;
    return true;
  });
  const nearLimit = allowance > 0 ? breakdown.by_caller.filter((r) => r.caller_kind === "user" && r.requests_today >= allowance * 0.9) : [];
  const name = (r: AICallerCostRow) => (r.caller_kind === "user" ? r.username ?? "(deleted user)" : CALLER_LABELS[r.caller_kind]);
  const note = (r: AICallerCostRow) => {
    if (r.caller_kind === "system") return "pipeline work";
    if (r.caller_kind === "automation") return "counted as pipeline";
    if (r.caller_kind === "share") return "always instance";
    if (r.caller_kind === "unattributed") return "caller not recorded";
    return null;
  };

  return (
    <div style={{ marginTop: 20 }}>
      <div className={styles.sectionHeader}>
        <h4 style={{ margin: 0 }}>By user</h4>
        <Segmented<"all" | "instance" | "user">
          label="By user filter"
          size="sm"
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "All" },
            { value: "instance", label: "Instance keys" },
            { value: "user", label: "User keys" },
          ]}
        />
      </div>
      <div style={{ overflowX: "auto" }}>
        <table className={styles.byUserTable}>
          <thead>
            <tr>
              <th>Who</th>
              <th className={styles.num}>Reqs</th>
              <th className={styles.num}>Instance $</th>
              <th className={styles.num}>Own key $</th>
              <th>Today vs allowance</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const pct = allowance > 0 ? Math.min(100, (r.requests_today / allowance) * 100) : 0;
              return (
                <tr key={`${r.caller_kind}-${r.user_id ?? ""}`}>
                  <td>
                    {name(r)}{" "}
                    {r.caller_kind !== "user" && <Chip size="sm" tone="quiet">{r.caller_kind}</Chip>}
                  </td>
                  <td className={styles.num}>{r.requests.toLocaleString()}</td>
                  <td className={styles.num}>{formatUsd(r.instance_cost)}</td>
                  <td className={styles.num}>{Number(r.own_key_cost) > 0 ? formatUsd(r.own_key_cost) : "$0"}</td>
                  <td>
                    {r.caller_kind === "user" ? (
                      allowance > 0 ? (
                        <span className={styles.allowance} title={`${r.requests_today} of ${allowance} today`}>
                          <span className={styles.meter}>
                            <i style={{ width: `${pct}%`, background: pct >= 90 ? "var(--warning)" : "var(--success)" }} />
                          </span>
                          <span className={styles.meterLabel}>
                            {r.requests_today}/{allowance}
                          </span>
                        </span>
                      ) : (
                        <span className={styles.muted}>{r.requests_today} today · no allowance</span>
                      )
                    ) : (
                      <span className={styles.muted}>{note(r)}</span>
                    )}
                  </td>
                </tr>
              );
            })}
            {rows.length === 0 && (
              <tr>
                <td colSpan={5} className={styles.muted} style={{ padding: 8 }}>
                  No spend yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {nearLimit.map((r) => (
        <div key={r.user_id ?? r.caller_kind} className={styles.allowanceNote}>
          <b>{name(r)}</b> has used {r.requests_today} of {allowance} instance requests today. Prompts they run
          themselves will stop at the limit. Pipeline work isn't affected.
        </div>
      ))}
    </div>
  );
}

function CostSection() {
  const { data: cost, isLoading } = useAICostSummary();
  const { data: breakdown } = useAICostBreakdown();

  if (isLoading) return <AsyncStateLoading label="Loading cost data…" compact />;

  const alerts = (breakdown?.budgets ?? []).filter(
    (b) => b.percent_of_budget != null && b.percent_of_budget >= 0.8,
  );
  const byCaller = breakdown?.by_caller ?? [];
  const interactive = byCaller.filter((r) => r.caller_kind === "user").reduce((s, r) => s + Number(r.instance_cost), 0);
  const pipeline = byCaller.filter((r) => r.caller_kind !== "user").reduce((s, r) => s + Number(r.instance_cost), 0);
  const people = byCaller.filter((r) => r.caller_kind === "user" && r.own_key_requests > 0).length;
  const totalReqs = breakdown?.total_requests_30d ?? cost?.total_requests_30d ?? 0;
  const pipelineReqs = byCaller.filter((r) => r.caller_kind !== "user").reduce((s, r) => s + r.requests, 0);

  return (
    <div className={styles.section}>
      <h3>Cost Dashboard (Last 30 Days)</h3>
      {cost && (
        <div className={styles.costGrid}>
          <div className={styles.costCard}>
            <span className={styles.costLabel}>Instance keys</span>
            <span className={styles.costValue}>
              {breakdown ? formatUsd(breakdown.instance_cost_30d) : `$${cost.total_cost_30d.toFixed(2)}`}
            </span>
            {breakdown && (
              <span className={styles.costSub}>
                pipeline {formatUsd(pipeline)} · interactive {formatUsd(interactive)}
              </span>
            )}
          </div>
          <div className={styles.costCard}>
            <span className={styles.costLabel}>User keys</span>
            <span className={styles.costValue}>{breakdown ? formatUsd(breakdown.user_key_cost_30d) : "n/a"}</span>
            <span className={styles.costSub}>
              {people} {people === 1 ? "person" : "people"} · paid by the key owners
            </span>
          </div>
          <div className={styles.costCard}>
            <span className={styles.costLabel}>Total Requests</span>
            <span className={styles.costValue}>{compactCount(totalReqs)}</span>
            <span className={styles.costSub}>
              {totalReqs > 0 ? `${Math.round((pipelineReqs / totalReqs) * 100)}% pipeline` : "no requests yet"} ·{" "}
              {compactCount(cost.total_tokens_30d.input)} tokens in / {compactCount(cost.total_tokens_30d.output)} out
            </span>
          </div>
          <div className={styles.costCard}>
            <span className={styles.costLabel}>Unpriced</span>
            <span className={styles.costValue}>{breakdown ? compactCount(breakdown.unpriced_requests_30d) : "n/a"}</span>
            <span className={styles.costSub}>requests at $0 (Ollama, unpriced models)</span>
          </div>
        </div>
      )}

      {alerts.length > 0 && (
        <div style={{ marginTop: 20 }}>
          <h4 style={{ margin: "0 0 8px" }}>Budget alerts</h4>
          {alerts.map((b) => {
            const pct = Math.round((b.percent_of_budget ?? 0) * 100);
            const over = (b.percent_of_budget ?? 0) >= 1;
            return (
              <div
                key={b.task_id}
                style={{
                  padding: "8px 12px",
                  marginBottom: 6,
                  borderRadius: 6,
                  fontSize: "var(--fs-md)",
                  border: `1px solid ${over ? "var(--danger)" : "var(--warning)"}`,
                  background: "var(--bg-secondary)",
                }}
              >
                <strong>{b.display_name}</strong>: ${Number(b.spend_30d).toFixed(2)}
                {b.max_budget_usd != null && (
                  <> of ${Number(b.max_budget_usd).toFixed(2)} ({pct}%)</>
                )}
                {over && " (over budget)"}
              </div>
            );
          })}
        </div>
      )}

      {breakdown && <ByUserTable breakdown={breakdown} />}

      {breakdown && (
        <div
          style={{
            marginTop: 20,
            display: "grid",
            gridTemplateColumns: "1fr 1fr",
            gap: 20,
          }}
        >
          <BreakdownTable title="By prompt" rows={breakdown.by_task} />
          <BreakdownTable title="By model" rows={breakdown.by_model} />
        </div>
      )}
    </div>
  );
}
