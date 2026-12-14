import { IconArrowLeft, IconChevronDown, IconChevronRight, IconDownload, IconLock } from "@tabler/icons-react";
import { useState, useEffect, useCallback, useRef } from "react";
import { useParams, useNavigate, useSearchParams } from "react-router-dom";
import { useDetectionRule, useUpdateDetectionRule, useDeleteDetectionRule } from "@/hooks/useIntelligence";
import {
  useCreateDetectionRule,
  useDetectionRuleVersions,
  useRollbackVersion,
  useToggleRuleStatus,
  useValidateRule,
  useCheckFeasibility,
  useVersionDiff,
  useExtractRuleMetadata,
  useRuleCommitTimeline,
  useConvertRule,
  useRelatedRules,
  useRuleFreshIntel,
  streamRuleChat,
} from "@/hooks/useDetectionRules";
import type { ChatMessage } from "@/hooks/useDetectionRules";
import { generateRuleContent } from "@/hooks/useCreateRuleFromEntity";
import RuleBuilderShell from "@/components/RuleBuilderShell";
import type { RuleValidationResult, FeasibilityResult } from "@/api/types";
import { useQuery } from "@tanstack/react-query";
import api from "@/api/client";
import { useUndoableDelete } from "@/hooks/useUndoableDelete";
import { useMediaQuery } from "@/hooks/useMediaQuery";
import { Breadcrumb } from "@/components/Breadcrumb";
import { useIntelStore } from "@/stores/intelStore";
import { toast } from "sonner";
import { Select, type SegmentedOption } from "@/components/primitives";
import {
  RuleAIActions,
  RuleChatPanel,
  RuleContextRail,
  RuleConvertPanel,
  RuleDetailsForm,
  RuleHistoryPanel,
  RuleStructureRail,
  scrollEditorToLine,
  type ConvertTarget,
  type RuleConversion,
  type RuleFormValues,
} from "@/components/ruleBench";
import styles from "./RuleDetailPage.module.css";
import { AsyncStateLoading } from "@/components/AsyncState";
import { confirmDialog } from "@/utils/dialog";

const RULE_TYPE_LABELS: Record<string, string> = {
  sigma: "SIGMA",
  splunk_spl: "Splunk SPL",
  kql: "KQL",
  elastic_ql: "Elastic QL",
  crowdstrike_ql: "CrowdStrike QL",
  snort_suricata: "Snort/Suricata",
  yara: "YARA",
  nuclei: "Nuclei",
  panther: "Panther",
  yaral: "YARA-L",
  aql: "AQL",
  sumo: "Sumo Logic",
  sql: "SQL",
};

const SEVERITY_OPTIONS = ["informational", "low", "medium", "high", "critical"];

interface BenchSeed {
  entityType: string;
  entityKey: string;
  label: string;
  window: string;
  techniqueId: string | null;
  techniqueName: string | null;
  suggestedType: string;
  quotes: {
    entry_id: string;
    entry_title: string;
    text: string;
    paragraph_indices: number[];
    observable_type: string | null;
    observable_value: string | null;
  }[];
  entryIds: string[];
}

/** Line-comment prefix per format, for the evidence header a seeded draft opens with. */
const COMMENT_PREFIX: Record<string, string> = {
  sigma: "#",
  yara: "//",
  kql: "//",
  elastic_ql: "//",
  splunk_spl: "```", // SPL has no line comments; backtick block reads as annotation
  crowdstrike_ql: "//",
  nuclei: "#",
  snort_suricata: "#",
  panther: "#",
  yaral: "//",
  aql: "--",
  sumo: "//",
  sql: "--",
};

function seedHeader(seed: BenchSeed, ruleType: string): string {
  const c = COMMENT_PREFIX[ruleType] ?? "#";
  const lines = [
    `${c} Draft for ${seed.techniqueId ?? seed.label}${seed.techniqueName ? `: ${seed.techniqueName}` : ""} (${seed.label})`,
  ];
  for (const q of seed.quotes) {
    lines.push(`${c} evidence: "${q.text.slice(0, 200)}"`);
    lines.push(
      `${c}   source: ${q.entry_title}${q.paragraph_indices?.length ? ` ¶${q.paragraph_indices[0]}` : ""}`
    );
    if (q.observable_value) {
      lines.push(`${c} observable (${q.observable_type ?? "artifact"}): ${q.observable_value}`);
    }
  }
  return lines.join("\n") + "\n\n";
}

/** The drafting prompt: it asks for a rule built only from the evidence, in the named format, returned as a code block that the user applies to the editor buffer (the same accept-the-diff flow as Reduce noise and Evasion check). Nothing is saved without the user. */
function draftWithAiPrompt(seed: BenchSeed, ruleType: string): string {
  const evidence = seed.quotes.length
    ? seed.quotes
        .map((q) => {
          const cite = `${q.entry_title}${q.paragraph_indices?.length ? ` ¶${q.paragraph_indices[0]}` : ""}`;
          const obs = q.observable_value ? `\n  observable (${q.observable_type ?? "artifact"}): ${q.observable_value}` : "";
          return `- "${q.text}" (source: ${cite})${obs}`;
        })
        .join("\n")
    : "- (no verbatim quotes captured this window; draft from the technique's documented behavior)";
  return [
    `Draft a complete ${ruleType} detection rule for ${seed.techniqueId ?? "the behavior"}${seed.techniqueName ? ` (${seed.techniqueName})` : ""} as used by ${seed.label}.`,
    "",
    "Evidence from this window's reporting:",
    evidence,
    "",
    "Requirements: detect the documented behavior, not the threat name; compile any typed observable into a selection clause verbatim; keep the rule specific enough to review. Return ONLY the rule in a single code block.",
  ].join("\n");
}

const RULE_EXT: Record<string, string> = {
  sigma: "yml", yara: "yar", kql: "kql", elastic_ql: "eql", splunk_spl: "spl",
  crowdstrike_ql: "cql", snort_suricata: "rules", nuclei: "yaml", panther: "py",
  yaral: "yaral", aql: "aql", sumo: "sumo", sql: "sql",
};

/** Everything that is not the rule body is a tab in the strip under the editor. Structure and Context are side rails on a wide screen and only become tabs when the screen is too narrow for their rail. */
type Pane = "details" | "ai" | "convert" | "history" | "structure" | "context";

export default function RuleDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const setActiveSection = useIntelStore((s) => s.setActiveSection);
  const isCreateMode = id === "new";
  const fromSet = searchParams.get("from_set") === "1";
  const isExtendMode = searchParams.get("extend") === "1";
  // The coverage workspace stores the behavior's evidence in sessionStorage before navigating here: technique, quotes with typed observables, entity link, format hint. Read once; only used when from_set=1 is in the URL.
  const [benchSeed] = useState<BenchSeed | null>(() => {
    if (typeof sessionStorage === "undefined") return null;
    try {
      const raw = sessionStorage.getItem("intelfeed-bench-seed");
      return raw ? (JSON.parse(raw) as BenchSeed) : null;
    } catch {
      return null;
    }
  });
  const seed = fromSet ? benchSeed : null;
  const { data: rule, isLoading } = useDetectionRule(isCreateMode ? undefined : id);
  // Extend mode: this rule is a derived_from child; show the upstream rule read-only beside the edit so the two can be compared.
  const { data: upstream } = useDetectionRule(
    isExtendMode && rule?.derived_from ? rule.derived_from : undefined
  );
  const [upstreamOpen, setUpstreamOpen] = useState(true);
  // The window's observables as a checklist: ticked items become the version note, so the change record says which evidence the extension covers.
  const [coveredObs, setCoveredObs] = useState<number[]>([]);
  const toggleObs = (i: number, text: string) => {
    setCoveredObs((prev) => {
      const next = prev.includes(i) ? prev.filter((x) => x !== i) : [...prev, i];
      const quotes = seed?.quotes ?? [];
      setChangeDescription(
        next.length
          ? `Covers: ${[...next]
              .sort((a, b) => a - b)
              .map((n) => quotes[n]?.text.slice(0, 60) ?? text)
              .join(" · ")}`
          : ""
      );
      return next;
    });
  };
  const { data: versions } = useDetectionRuleVersions(isCreateMode ? undefined : id);
  const createRule = useCreateDetectionRule();
  const updateRule = useUpdateDetectionRule();
  const deleteRule = useDeleteDetectionRule();
  const undoableDelete = useUndoableDelete();
  const rollbackVersion = useRollbackVersion();
  const toggleStatus = useToggleRuleStatus();
  const validateRule = useValidateRule();
  const checkFeasibility = useCheckFeasibility();
  const extractMetadata = useExtractRuleMetadata();
  const { data: commitTimeline } = useRuleCommitTimeline(isCreateMode ? undefined : id);
  const { data: relatedRules } = useRelatedRules(isCreateMode ? undefined : id);
  const { data: freshIntel } = useRuleFreshIntel(isCreateMode ? undefined : id);
  const convertRule = useConvertRule();
  // Same query key the Convert tab reads, so the tab label counts sibling conversions without a second request.
  const { data: conversionSiblings } = useQuery({
    queryKey: ["rule-conversions", id],
    enabled: !!id && !isCreateMode,
    queryFn: async () => {
      const { data } = await api.get<{ id: string; rule_type: string }[]>(`/detection-rules/${id}/conversions`);
      return data;
    },
  });

  // Three columns need ~1200px. Below that the Context rail moves into the tab strip, and below 900px the Structure rail does too, rather than squeezing the editor.
  const railsCollapsed = useMediaQuery("(max-width: 1199px)");
  const structureCollapsed = useMediaQuery("(max-width: 899px)");

  // AI Chat state
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([]);
  const [chatInput, setChatInput] = useState("");
  const [chatStreaming, setChatStreaming] = useState(false);
  const chatAbortRef = useRef<AbortController | null>(null);

  // Local state for editing
  const [title, setTitle] = useState("");
  const [ruleType, setRuleType] = useState("sigma");
  const [ruleContent, setRuleContent] = useState("");
  const [pane, setPane] = useState<Pane>("details");
  // On a phone the tab strip is wider than the column and scrolls, so a tab selected while off-screen (History, Convert) would activate with no visible change. Scroll the active one into view whenever the pane changes.
  const activeTabRef = useRef<HTMLButtonElement | null>(null);
  useEffect(() => {
    activeTabRef.current?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [pane]);
  const [compareRuleId, setCompareRuleId] = useState<string | null>(null);
  const [activeLine, setActiveLine] = useState<number | null>(null);
  const [copiedRule, setCopiedRule] = useState(false);
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState("");
  const [tags, setTags] = useState<string[]>([]);
  const [mitreTactics, setMitreTactics] = useState<string[]>([]);
  const [dataSources, setDataSources] = useState<string[]>([]);
  const [sourceTtps, setSourceTtps] = useState<string[]>([]);
  const [notes, setNotes] = useState("");
  const [changeDescription, setChangeDescription] = useState("");
  const [validation, setValidation] = useState<RuleValidationResult | null>(null);
  const [feasibility, setFeasibility] = useState<FeasibilityResult | null>(null);
  const [viewingVersion, setViewingVersion] = useState<string | null>(null);
  const [diffVersionNum, setDiffVersionNum] = useState<number | null>(null);
  const [hasChanges, setHasChanges] = useState(false);
  // What the body extractor can read out of the rule text, for Auto-fill. It is never written back as the rule's metadata (see handleSave).
  const [mappedFields, setMappedFields] = useState<Record<string, unknown> | null>(null);

  // Rule conversions: { [ruleType]: { content, converted_at, model } }
  const [conversions, setConversions] = useState<Record<string, RuleConversion>>({});
  // A sibling rule id, or `legacy:<type>` for a blob entry — see RuleConvertPanel.
  const [activeConversionKey, setActiveConversionKey] = useState<string | null>(null);

  const versionDiff = useVersionDiff();
  const editorRef = useRef<HTMLDivElement>(null);
  const validateTimerRef = useRef<ReturnType<typeof setTimeout>>(undefined);
  const metaTimerRef = useRef<ReturnType<typeof setTimeout>>(undefined);
  const initializedCreate = useRef(false);

  // Abort in-flight AI chat stream and clear pending timers on unmount
  useEffect(() => {
    return () => {
      chatAbortRef.current?.abort();
      clearTimeout(validateTimerRef.current);
      clearTimeout(metaTimerRef.current);
    };
  }, []);

  // Pre-fill from query params in create mode
  useEffect(() => {
    if (!isCreateMode) {
      initializedCreate.current = false;
      return;
    }
    if (initializedCreate.current) return;
    initializedCreate.current = true;

    // Seeded from the coverage workspace: technique and quotes as a cited comment header, format from the seed's suggested type. Saving returns to the set.
    if (seed) {
      const type = seed.suggestedType || "sigma";
      setRuleType(type);
      setRuleContent(seedHeader(seed, type));
      if (seed.techniqueId) setTags([`attack.${seed.techniqueId.toLowerCase()}`]);
      setHasChanges(true);
      return;
    }

    const entityType = searchParams.get("entity_type") as "cve" | "ttp" | null;
    const entityValue = searchParams.get("entity_value");
    const entryId = searchParams.get("entry_id") || undefined;

    if (entityType && entityValue) {
      const template = generateRuleContent({ entityType, entityValue, entryId });
      setTitle(template.title);
      setRuleType(template.rule_type);
      setRuleContent(template.rule_content);
      setSeverity(template.severity);
      setTags(template.tags);
    }
    setHasChanges(true);
  }, [isCreateMode, searchParams, seed]);

  // Sync from server data
  useEffect(() => {
    if (rule) {
      setTitle(rule.title);
      setRuleType(rule.rule_type);
      setRuleContent(rule.rule_content);
      setDescription(rule.description || "");
      setSeverity(rule.severity || "");
      setTags(rule.tags);
      setMitreTactics(rule.mitre_tactics);
      setDataSources(rule.data_sources);
      setSourceTtps((rule.source_ttps as string[]) || []);
      setNotes(rule.notes || "");
      // Restore chat history from metadata
      const meta = rule.metadata as Record<string, unknown> | null;
      const savedChat = meta?.ai_chat_history;
      if (Array.isArray(savedChat) && savedChat.length > 0) {
        setChatMessages(savedChat as ChatMessage[]);
      }
      // Restore conversions from metadata
      const savedConversions = meta?.rule_conversions;
      if (savedConversions && typeof savedConversions === "object") {
        setConversions(savedConversions as Record<string, RuleConversion>);
      }
      setHasChanges(false);
    }
  }, [rule]);

  // Debounced validation
  const runValidation = useCallback(
    (content: string, ruleType: string) => {
      if (validateTimerRef.current) clearTimeout(validateTimerRef.current);
      validateTimerRef.current = setTimeout(() => {
        validateRule.mutate({ rule_type: ruleType, rule_content: content }, { onSuccess: setValidation });
      }, 800);
    },
    [validateRule]
  );

  // Debounced metadata extraction
  useEffect(() => {
    if (!ruleContent || ruleContent.length < 10) return;
    if (metaTimerRef.current) clearTimeout(metaTimerRef.current);
    metaTimerRef.current = setTimeout(() => {
      extractMetadata.mutate(
        { rule_type: ruleType, rule_content: ruleContent },
        {
          onSuccess: (result) => {
            if (result.metadata && Object.keys(result.metadata).length > 0) {
              setMappedFields(result.mapped_fields);
              // In create mode, auto-fill empty fields
              if (isCreateMode) {
                autoFillFromMapped(result.mapped_fields);
              }
            }
          },
        }
      );
    }, 1200);
    return () => {
      if (metaTimerRef.current) clearTimeout(metaTimerRef.current);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ruleContent, ruleType]);

  const autoFillFromMapped = (mapped: Record<string, unknown>) => {
    if (!mapped) return;
    if (mapped.severity && !severity) setSeverity(mapped.severity as string);
    if (mapped.description && !description) setDescription(mapped.description as string);
    if (mapped.mitre_tactics && mitreTactics.length === 0) setMitreTactics(mapped.mitre_tactics as string[]);
    if (mapped.tags && tags.length === 0) setTags(mapped.tags as string[]);
    if (mapped.data_sources && dataSources.length === 0) setDataSources(mapped.data_sources as string[]);
    if (mapped.source_ttps && sourceTtps.length === 0) setSourceTtps(mapped.source_ttps as string[]);
  };

  const applyExtractedFields = () => {
    if (!mappedFields) return;
    if (mappedFields.severity) setSeverity(mappedFields.severity as string);
    if (mappedFields.description) setDescription(mappedFields.description as string);
    if (mappedFields.mitre_tactics) setMitreTactics(mappedFields.mitre_tactics as string[]);
    if (mappedFields.tags) setTags([...new Set([...tags, ...(mappedFields.tags as string[])])]);
    if (mappedFields.data_sources) setDataSources(mappedFields.data_sources as string[]);
    if (mappedFields.source_ttps) setSourceTtps(mappedFields.source_ttps as string[]);
    setHasChanges(true);
  };

  // Check feasibility when data sources change
  useEffect(() => {
    if (dataSources.length > 0) {
      checkFeasibility.mutate(dataSources, { onSuccess: setFeasibility });
    } else {
      setFeasibility(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dataSources]);

  const handleContentChange = (content: string) => {
    setRuleContent(content);
    setHasChanges(true);
    if (rule) runValidation(content, ruleType);
  };

  const formValues: RuleFormValues = { severity, description, tags, mitreTactics, dataSources, notes };
  const setters: { [K in keyof RuleFormValues]: (v: RuleFormValues[K]) => void } = {
    severity: setSeverity,
    description: setDescription,
    tags: setTags,
    mitreTactics: setMitreTactics,
    dataSources: setDataSources,
    notes: setNotes,
  };
  const handleFieldChange = <K extends keyof RuleFormValues>(key: K, value: RuleFormValues[K]) => {
    (setters[key] as (v: RuleFormValues[K]) => void)(value);
    setHasChanges(true);
  };

  const handleCopyRule = () => {
    navigator.clipboard.writeText(ruleContent);
    setCopiedRule(true);
    setTimeout(() => setCopiedRule(false), 2000);
  };

  const handleExportRule = () => {
    const blob = new Blob([ruleContent], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${(title || "rule").replace(/[^a-z0-9-_ ]/gi, "").slice(0, 80) || "rule"}.${RULE_EXT[ruleType] || "txt"}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSaveCopy = () => {
    createRule.mutate(
      { rule_type: ruleType, title: `Copy of ${title}`, rule_content: ruleContent, description: description || undefined, is_draft: true },
      { onSuccess: (r: { id: string }) => navigate(`/workbench/rule/${r.id}`) }
    );
  };

  const returnToSet = (created: { id: string; title: string; rule_type: string }, op: "new" | "extend") => {
    if (!seed) return false;
    sessionStorage.setItem(
      "intelfeed-bench-return",
      JSON.stringify({
        entityType: seed.entityType,
        entityKey: seed.entityKey,
        ruleId: created.id,
        title: created.title,
        ruleType: created.rule_type,
        techniqueId: seed.techniqueId,
        op,
      })
    );
    sessionStorage.removeItem("intelfeed-bench-seed");
    navigate(`/workbench/${seed.entityType}/${seed.entityKey}?tab=detection`);
    return true;
  };

  const handleSave = () => {
    if (isCreateMode) {
      createRule.mutate(
        {
          title: title || "Untitled Rule",
          rule_type: ruleType,
          rule_content: ruleContent,
          description: description || undefined,
          is_draft: true,
          ...(seed
            ? {
                tags,
                source_ttps: seed.techniqueId ? [seed.techniqueId] : [],
                source_entries: seed.entryIds ?? [],
                source_actors: seed.entityType === "threat_actor" ? [seed.entityKey] : [],
              }
            : {}),
        },
        {
          onSuccess: (newRule) => {
            // The workspace reads the rule from the intelfeed-bench-return sessionStorage key and adds it to the set; rule_coverage rows are written on create, so it counts on the board as soon as it exists.
            if (!returnToSet(newRule, "new")) {
              navigate(`/workbench/rule/${newRule.id}`, { replace: true });
            }
          },
        }
      );
      return;
    }

    if (!id || !rule) return;
    const updates: Record<string, unknown> = { id };

    if (title !== rule.title) updates.title = title;
    if (ruleType !== rule.rule_type) updates.rule_type = ruleType;
    if (ruleContent !== rule.rule_content) {
      updates.rule_content = ruleContent;
      updates.change_description = changeDescription || undefined;
    }
    if (description !== (rule.description || "")) updates.description = description;
    if (severity !== (rule.severity || "")) updates.severity = severity;
    if (JSON.stringify(tags) !== JSON.stringify(rule.tags)) updates.tags = tags;
    if (JSON.stringify(mitreTactics) !== JSON.stringify(rule.mitre_tactics)) updates.mitre_tactics = mitreTactics;
    if (JSON.stringify(dataSources) !== JSON.stringify(rule.data_sources)) updates.data_sources = dataSources;
    if (JSON.stringify(sourceTtps) !== JSON.stringify(rule.source_ttps || [])) updates.source_ttps = sourceTtps;
    if (notes !== (rule.notes || "")) updates.notes = notes;
    // Metadata goes back as the server gave it, plus the chat history. Never the extractor's output: that lacks the provenance keys (repo, owner, file_path, commit_history), and saving it would turn mirrored rules into "authored here" rules with no history. Conversions are not saved here either; each is a sibling detection_rules row (derived_from).
    const savedChat = (rule.metadata as Record<string, unknown> | null)?.ai_chat_history;
    if (JSON.stringify(savedChat ?? null) !== JSON.stringify(chatMessages.length > 0 ? chatMessages : null)) {
      const metaToSave: Record<string, unknown> = { ...((rule.metadata as Record<string, unknown> | null) || {}) };
      if (chatMessages.length > 0) {
        metaToSave.ai_chat_history = chatMessages;
      } else {
        delete metaToSave.ai_chat_history;
      }
      updates.metadata = metaToSave;
    }

    updateRule.mutate(updates as Parameters<typeof updateRule.mutate>[0], {
      onSuccess: () => {
        setHasChanges(false);
        setChangeDescription("");
      },
    });
  };

  const handleDelete = () => {
    if (!id) return;
    undoableDelete({
      label: "Detection rule",
      key: `rule-${id}`,
      onDelete: () => deleteRule.mutate(id, { onSuccess: () => navigate("/workbench/explore") }),
    });
  };

  const handleToggleStatus = () => {
    if (!id || !rule) return;
    toggleStatus.mutate({ ruleId: id, is_draft: !rule.is_draft });
  };

  const handleRollback = async (versionId: string) => {
    if (!id) return;
    if (
      !(await confirmDialog({
        title: "Roll back",
        message: "Rollback to this version? Current content will be saved as a new version.",
        confirmLabel: "Roll back",
      }))
    )
      return;
    rollbackVersion.mutate({ ruleId: id, versionId }, { onSuccess: () => setViewingVersion(null) });
  };

  const handleConvert = (target: ConvertTarget, notes: string) => {
    if (!id || isCreateMode) return;
    convertRule.mutate(
      { ruleId: id, target_type: target.type, dialect: target.dialect, notes },
      {
        onSuccess: (result) => {
          // The conversion is a sibling rule row; the panel refetches the list when the mutation settles, and this selects the one just written.
          setActiveConversionKey(result.rule_id);
        },
        onError: (err) => {
          const e = err as { code?: string; response?: { data?: { error?: { message?: string } } }; message?: string };
          toast.error(
            e.code === "ECONNABORTED"
              ? "Conversion timed out. The AI provider took too long to respond."
              : e.response?.data?.error?.message ?? e.message ?? "Conversion failed"
          );
        },
      }
    );
  };

  const handleRemoveConversion = (type: string) => {
    setConversions((prev) => {
      const next = { ...prev };
      delete next[type];
      return next;
    });
    if (activeConversionKey === `legacy:${type}`) setActiveConversionKey(null);
    setHasChanges(true);
  };

  const handleUpdateConversionContent = (type: string, content: string) => {
    setConversions((prev) => ({ ...prev, [type]: { ...prev[type], content } }));
    setHasChanges(true);
  };

  // Auto-save chat history to rule metadata (no need to click Save). Conversions are sibling rows, not part of the metadata; see handleSave.
  const autoSaveMeta = useCallback(
    (messages: ChatMessage[], _convs: Record<string, RuleConversion>) => {
      if (isCreateMode || !id) return;
      // Same rule as handleSave: the stored metadata plus the chat, never the extractor's output.
      const meta: Record<string, unknown> = { ...((rule?.metadata as Record<string, unknown> | null) || {}) };
      if (messages.length > 0) {
        meta.ai_chat_history = messages;
      } else {
        delete meta.ai_chat_history;
      }
      updateRule.mutate({ id, metadata: meta } as Parameters<typeof updateRule.mutate>[0]);
    },
    [isCreateMode, id, rule?.metadata, updateRule]
  );

  const sendChat = (text: string) => {
    const message = text.trim();
    if (!message || chatStreaming) return;
    setPane("ai");
    setChatMessages((prev) => [...prev, { role: "user", content: message }]);
    setChatInput("");
    setChatStreaming(true);

    const abortCtrl = new AbortController();
    chatAbortRef.current = abortCtrl;

    // Add a placeholder assistant message that will be streamed into
    setChatMessages((prev) => [...prev, { role: "assistant", content: "" }]);

    streamRuleChat(
      {
        message,
        ruleContent,
        ruleType,
        title,
        severity,
        mitreTactics,
        dataSources,
        history: chatMessages,
        onChunk: (text) => {
          setChatMessages((prev) => {
            const updated = [...prev];
            const last = updated[updated.length - 1];
            if (last?.role === "assistant") {
              updated[updated.length - 1] = { ...last, content: last.content + text };
            }
            return updated;
          });
        },
        onDone: () => {
          setChatStreaming(false);
          chatAbortRef.current = null;
          // Auto-save chat — need latest messages from state
          setChatMessages((msgs) => {
            autoSaveMeta(msgs, conversions);
            return msgs;
          });
        },
        onError: (error) => {
          setChatMessages((prev) => {
            const updated = [...prev];
            const last = updated[updated.length - 1];
            if (last?.role === "assistant" && !last.content) {
              updated[updated.length - 1] = { ...last, content: `Error: ${error}` };
            } else {
              updated.push({ role: "assistant", content: `Error: ${error}` });
            }
            return updated;
          });
          setChatStreaming(false);
          chatAbortRef.current = null;
        },
      },
      abortCtrl.signal
    );
  };

  const handleChatStop = () => {
    chatAbortRef.current?.abort();
    setChatStreaming(false);
    chatAbortRef.current = null;
  };

  const handleOutlineSelect = (line: number) => {
    setActiveLine(line);
    scrollEditorToLine(editorRef.current, line, styles.lineFlash);
  };

  const openCompare = (otherId: string) => {
    setCompareRuleId(otherId);
    setPane("history");
  };

  if (!isCreateMode && isLoading) return <div className={styles.page}><AsyncStateLoading label="Loading rule…" /></div>;
  if (!isCreateMode && !rule) return <div className={styles.page}><div className={styles.loading}>Rule not found</div></div>;

  // Only a mirrored root rule is locked: an extended child carries the parent's repo keys but is the analyst's own rule.
  const renameLocked = !!rule?.source_repo && !rule?.derived_from;
  const conversionCount = (conversionSiblings?.length ?? 0) + Object.keys(conversions).filter(
    (t) => !conversionSiblings?.some((s) => s.rule_type === t)
  ).length;
  const historyCount = (versions?.length ?? 0) + (commitTimeline?.commits.length ?? 0);

  const paneTabs: SegmentedOption<Pane>[] = [
    ...(structureCollapsed ? [{ value: "structure" as Pane, label: "Structure" }] : []),
    ...(railsCollapsed && !isCreateMode ? [{ value: "context" as Pane, label: "Context" }] : []),
    { value: "details", label: "Details" },
    { value: "ai", label: "AI Assist" },
    ...(isCreateMode
      ? []
      : ([
          { value: "convert" as Pane, label: `Convert${conversionCount ? ` (${conversionCount})` : ""}` },
          { value: "history" as Pane, label: `History${historyCount ? ` (${historyCount})` : ""}` },
        ])),
  ];
  // A rail that unfolds again takes its tab with it; fall back to Details.
  const activePane: Pane = paneTabs.some((t) => t.value === pane) ? pane : "details";

  return (
    <div className={styles.page}>
      <div className={styles.shell}>
      <div className={styles.shellMain}>
      <div className={styles.topBar}>
        <Breadcrumb items={[
          { label: "Workbench", to: "/workbench/explore" },
          { label: "Rules", onClick: () => { setActiveSection("rules"); navigate("/workbench/explore"); } },
          ...(isCreateMode ? [{ label: "New Rule" }] : []),
        ]} />
        <div className={styles.topActions}>
          {!isCreateMode && (
            <>
              <button
                className={`${styles.statusBtn} ${rule?.is_draft ? styles.draft : styles.published}`}
                onClick={handleToggleStatus}
              >
                {rule?.is_draft ? "Draft" : "Published"}
              </button>
              <button className={styles.deleteBtn} onClick={handleDelete}>Delete</button>
            </>
          )}
        </div>
      </div>

      <div className={styles.bench}>
        {!structureCollapsed && (
          <aside className={`${styles.rail} ${styles.railLeft}`}>
            <RuleStructureRail
              ruleContent={ruleContent}
              ruleType={ruleType}
              rule={rule}
              commitTimeline={commitTimeline}
              activeLine={activeLine}
              onSelectLine={handleOutlineSelect}
            />
          </aside>
        )}

        <div className={styles.center}>
          {!isCreateMode && (
            <div className={styles.edHeadline}>
              <span className={`${styles.edFmt} ${styles[`edFmt_${ruleType}`] || ""}`}>{RULE_TYPE_LABELS[ruleType] || ruleType}</span>
              <Select
                className={styles.sevSelect}
                value={severity}
                aria-label="Severity"
                onChange={(v) => { setSeverity(v); setHasChanges(true); }}
              >
                <option value="">severity</option>
                {SEVERITY_OPTIONS.map((s) => <option key={s} value={s}>{s}</option>)}
              </Select>
              {renameLocked ? (
                <span
                  className={styles.titleLocked}
                  title={`Imported from ${rule?.source_repo}. The title is how the upstream sync tracks this rule, so it cannot be renamed here. Save a copy to get a rule you can rename.`}
                >
                  <span className={styles.titleText}>{title}</span>
                  <span className={styles.lockHint}>
                    <IconLock size={11} stroke={2} aria-hidden />
                    upstream · rename locked
                  </span>
                </span>
              ) : (
                <input
                  className={styles.titleInput}
                  value={title}
                  aria-label="Rule title"
                  placeholder="Untitled detection rule"
                  onChange={(e) => { setTitle(e.target.value); setHasChanges(true); }}
                />
              )}
              <div className={styles.edHeadlineActions}>
                <button className={styles.metaToggle} onClick={handleCopyRule}>{copiedRule ? "Copied!" : "Copy"}</button>
                <button className={styles.metaToggle} onClick={handleExportRule}>Export <IconDownload size={12} stroke={2} aria-hidden /></button>
                <button className={styles.metaToggle} onClick={handleSaveCopy} disabled={createRule.isPending}>Save a copy</button>
              </div>
            </div>
          )}
          {isCreateMode && (
            <div className={styles.createHeadline}>
              <Select
                className={styles.createType}
                value={ruleType}
                onChange={(v) => { setRuleType(v); setHasChanges(true); }}
              >
                {Object.entries(RULE_TYPE_LABELS).map(([k, v]) => (
                  <option key={k} value={k}>{v}</option>
                ))}
              </Select>
              <input
                className={styles.createTitle}
                placeholder="Untitled detection rule"
                value={title}
                onChange={(e) => { setTitle(e.target.value); setHasChanges(true); }}
              />
            </div>
          )}

          {seed && (
            <div className={styles.seedBanner}>
              <span className={styles.seedFact}>
                set: {seed.label}
                {seed.techniqueId ? ` · ${seed.techniqueId}` : ""}
                {isExtendMode ? " · extending" : " · drafting"}
              </span>
              {isCreateMode && (
                <button
                  className={styles.metaToggle}
                  disabled={chatStreaming}
                  title="Drafts a rule from the evidence. The draft arrives as a code block you apply to the editor; nothing is saved automatically."
                  onClick={() => sendChat(draftWithAiPrompt(seed, ruleType))}
                >
                  Draft with AI
                </button>
              )}
              <button
                className={styles.metaToggle}
                onClick={() => navigate(`/workbench/${seed.entityType}/${seed.entityKey}?tab=detection`)}
              >
                <IconArrowLeft size={14} stroke={2} aria-hidden /> Back to set
              </button>
            </div>
          )}

          {isExtendMode && upstream && (
            <div className={styles.upstreamPane}>
              <button className={styles.upstreamHead} onClick={() => setUpstreamOpen((v) => !v)}>
                UPSTREAM · read-only · {upstream.source_repo ?? "local"}
                {upstream.license ? ` · ${upstream.license}` : ""}{" "}
                <span className="caret-glyph">{upstreamOpen ? <IconChevronDown size={14} stroke={1.75} aria-hidden /> : <IconChevronRight size={14} stroke={1.75} aria-hidden />}</span>
              </button>
              {upstreamOpen && <pre className={styles.upstreamCode}>{upstream.rule_content}</pre>}
            </div>
          )}

          <div className={styles.editorWrap} ref={editorRef}>
            <RuleBuilderShell
              ruleType={ruleType}
              value={viewingVersion ? (versions?.find((v) => v.id === viewingVersion)?.rule_content || "") : ruleContent}
              onChange={viewingVersion ? () => {} : handleContentChange}
              readOnly={!!viewingVersion}
              validationErrors={viewingVersion ? [] : (validation?.errors || [])}
            />
          </div>

          {viewingVersion && (
            <div className={styles.versionViewBar}>
              Viewing version {versions?.find((v) => v.id === viewingVersion)?.version_number} (read-only)
              <button onClick={() => setViewingVersion(null)}>Back to current</button>
              <button onClick={() => handleRollback(viewingVersion)}>Rollback to this version</button>
            </div>
          )}

          {!viewingVersion && (
            <div className={styles.saveBar}>
              {!isCreateMode && hasChanges && ruleContent !== rule?.rule_content && (
                <input
                  className={styles.changeDesc}
                  placeholder="Change description (optional)..."
                  value={changeDescription}
                  onChange={(e) => setChangeDescription(e.target.value)}
                />
              )}
              <button
                className={styles.saveBtn}
                onClick={handleSave}
                disabled={!hasChanges || updateRule.isPending || createRule.isPending}
              >
                {updateRule.isPending || createRule.isPending
                  ? "Saving..."
                  : isCreateMode
                    ? seed
                      ? "Create → back to set"
                      : "Create Rule"
                    : "Save"}
              </button>
            </div>
          )}

          {isExtendMode && seed && seed.quotes.length > 0 && !viewingVersion && (
            <div className={styles.obsChecklist}>
              <div className={styles.obsHead}>Observables from this window. Ticked items become the version note.</div>
              {seed.quotes.map((q, i) => (
                <label key={`${q.entry_id}-${i}`} className={styles.obsRow}>
                  <input
                    type="checkbox"
                    checked={coveredObs.includes(i)}
                    onChange={() => toggleObs(i, q.text)}
                  />
                  <span className={coveredObs.includes(i) ? styles.obsDone : styles.obsText}>
                    {q.observable_value ? `${q.observable_value}: ` : ""}
                    {q.text.slice(0, 120)}
                    <i className={styles.obsCite}>
                      {q.entry_title}
                      {q.paragraph_indices?.length ? ` ¶${q.paragraph_indices[0]}` : ""}
                    </i>
                  </span>
                </label>
              ))}
            </div>
          )}

          <div className={styles.tabStrip} role="tablist" aria-label="Rule panels">
            {paneTabs.map((t) => (
              <button
                key={t.value}
                type="button"
                role="tab"
                aria-selected={activePane === t.value}
                ref={activePane === t.value ? activeTabRef : undefined}
                className={`${styles.shelfTab} ${activePane === t.value ? styles.shelfTabActive : ""}`}
                onClick={() => setPane(t.value)}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className={styles.tabBody}>
            {activePane === "structure" && (
              <RuleStructureRail
                ruleContent={ruleContent}
                ruleType={ruleType}
                rule={rule}
                commitTimeline={commitTimeline}
                activeLine={activeLine}
                onSelectLine={handleOutlineSelect}
              />
            )}
            {activePane === "context" && (
              <RuleContextRail
                rule={rule}
                freshIntel={freshIntel}
                related={relatedRules}
                feasibility={feasibility}
                dataSources={dataSources}
                onDataSourcesChange={(ds) => handleFieldChange("dataSources", ds)}
                onDiff={openCompare}
              />
            )}
            {activePane === "details" && (
              <RuleDetailsForm
                values={formValues}
                onChange={handleFieldChange}
                mappedFields={mappedFields}
                onAutoFill={applyExtractedFields}
              />
            )}
            {activePane === "ai" && (
              <>
                <RuleAIActions onAsk={sendChat} disabled={chatStreaming} />
                <RuleChatPanel
                  embedded
                  messages={chatMessages}
                  input={chatInput}
                  streaming={chatStreaming}
                  onInput={setChatInput}
                  onSend={() => sendChat(chatInput)}
                  onStop={handleChatStop}
                  onClear={() => { setChatMessages([]); autoSaveMeta([], conversions); }}
                  onClose={() => setPane("details")}
                  onApplyCode={(code) => { setRuleContent(code); setHasChanges(true); }}
                />
              </>
            )}
            {activePane === "convert" && !isCreateMode && (
              <RuleConvertPanel
                ruleId={id}
                ruleType={ruleType}
                typeLabels={RULE_TYPE_LABELS}
                conversions={conversions}
                activeKey={activeConversionKey}
                converting={
                  convertRule.isPending
                    ? {
                        type: (convertRule.variables as { target_type?: string } | undefined)?.target_type ?? "",
                        dialect: (convertRule.variables as { dialect?: string | null } | undefined)?.dialect ?? null,
                      }
                    : null
                }
                onSelect={setActiveConversionKey}
                onConvert={handleConvert}
                onRemove={handleRemoveConversion}
                onUpdateContent={handleUpdateConversionContent}
              />
            )}
            {activePane === "history" && !isCreateMode && (
              <RuleHistoryPanel
                rule={rule}
                versions={versions}
                commitTimeline={commitTimeline}
                viewingVersion={viewingVersion}
                diffVersion={diffVersionNum}
                diff={versionDiff.data}
                diffPending={versionDiff.isPending}
                onView={setViewingVersion}
                onDiff={(versionNumber) => {
                  setDiffVersionNum(versionNumber);
                  versionDiff.mutate({ ruleId: id!, v1: versionNumber });
                }}
                onRollback={handleRollback}
                compareRuleId={compareRuleId}
                currentContent={ruleContent}
                onCloseCompare={() => setCompareRuleId(null)}
              />
            )}
          </div>
        </div>

        {!railsCollapsed && !isCreateMode && (
          <aside className={`${styles.rail} ${styles.railRight}`}>
            <RuleContextRail
              rule={rule}
              freshIntel={freshIntel}
              related={relatedRules}
              feasibility={feasibility}
              dataSources={dataSources}
              onDataSourcesChange={(ds) => handleFieldChange("dataSources", ds)}
              onDiff={openCompare}
            />
          </aside>
        )}
      </div>
      </div>
      </div>
    </div>
  );
}
