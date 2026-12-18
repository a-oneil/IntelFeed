import { IconAlertTriangle, IconArrowDown, IconArrowRight, IconPlayerStopFilled, IconPlus, IconSparkles, IconTrash, IconX } from "@tabler/icons-react";
import { useState, useRef, useEffect, useCallback, useMemo } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { openLinkedEntryAt } from "@/utils/openEntry";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import Markdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  streamCopilotChat,
  useConversations,
  useDeleteConversation,
  type AskAgentMessage,
  type CopilotConfirmRequest,
  type CopilotConfirmResponse,
} from "@/hooks/useAI";
import { useCopilotContext } from "@/hooks/useCopilotContext";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useCollapsiblePane } from "@/hooks/usePaneMotion";
import { useCliSignInStatus } from "@/hooks/useCliSignIn";
import { useCopilotConfig } from "@/hooks/useCopilotConfig";
import { useUIStore } from "@/stores/uiStore";
import { useAuthStore } from "@/stores/authStore";
import CliSignInModal from "@/components/CliSignInModal";
import api from "@/api/client";
import { ResizeHandle } from "@/components/ResizeHandle";
import { CopilotReply, CopilotReplyError } from "@/components/CopilotReply";
import { isSignInError, plainError, splitReply, tracesFromEvents, type ToolTrace } from "@/utils/copilotWork";
import { replyChoices } from "@/utils/copilotChoices";
import { formatRelative } from "@/utils/formatDate";
import { getEntityLabel } from "@/utils/entityTheme";
import { ConfirmCard, type ConfirmState } from "@/components/ConfirmCard";
import { ContextPill } from "@/components/ContextPill";
import { contextItems, itemsMissingFrom, mergePageContext, withoutContextItems } from "@/utils/copilotContext";
import { SlashCommandMenu } from "@/components/SlashCommandMenu";
import { MentionMenu, type MentionOption } from "@/components/MentionMenu";
import { activeMention, insertMention, mentionsInText, type PickedMention } from "@/utils/copilotMentions";
import { useEntitySearch } from "@/hooks/useCorrelation";
import { useDebouncedValue } from "@/hooks/useDebouncedValue";
import { getSearchResultName } from "@/components/search/EntityResults";
import {
  filterCopilotCommands,
  type CopilotCommand,
} from "@/components/copilotCommands";
import type { CopilotAnsweredBy, CopilotContext } from "@/hooks/useAI";
import type { AIConversation, AIConversationSummary } from "@/api/types";
import { fallbackFixLabel, fallbackMessage } from "@/utils/aiProvenance";
import { formatUsd } from "@/utils/format";
import styles from "./CopilotDockPanel.module.css";
import { Chip, Hint, RailToggle } from "@/components/primitives";
/** An assistant turn: its streamed text, the tool calls it made, and how it ended. */
interface CopilotMessage extends AskAgentMessage {
  traces?: ToolTrace[];
  /** When the reply started (ms since epoch), for the live clock. */
  startedAt?: number;
  /** How long a finished reply ran. */
  ms?: number;
  /** The analyst stopped it. */
  stopped?: boolean;
  /** The provider's error, when the reply failed (possibly after part of the answer). */
  error?: string;
  /** On a question: the records it picked with @, so Send again asks about the same ones. */
  mentions?: PickedMention[];
  /** Writes proposed in this turn, each awaiting the user's confirmation. */
  confirms?: CopilotConfirmRequest[];
  /** Which provider answered this turn, whose key, and what it cost. */
  answeredBy?: CopilotAnsweredBy;
}

/** The context a saved thread was asked in, so reopening it from History pins the same thing again. */
function contextOfConversation(conv: Pick<AIConversation, "scope_type" | "scope_id" | "entry_ids">): CopilotContext | null {
  if (conv.scope_type === "entry" && conv.scope_id) return { entry_id: conv.scope_id };
  if (conv.scope_type === "multi_entry" && conv.entry_ids?.length) return { entry_ids: conv.entry_ids };
  if (conv.scope_type === "entity" && conv.scope_id?.includes(":")) {
    const [entity_type, entity_id] = conv.scope_id.split(":", 2);
    return { entity_type, entity_id };
  }
  return null;
}

/** What a History row was asked about: "Article", "Threat Actor", or nothing for a general thread. */
function scopeLabel(conv: AIConversationSummary): string {
  if (conv.scope_type === "entry") return "Article";
  if (conv.scope_type === "multi_entry") return "Articles";
  if (conv.scope_type === "entity" && conv.scope_id?.includes(":")) return getEntityLabel(conv.scope_id.split(":")[0]);
  return "";
}

/** A saved message as the dock draws it: steps, timing and errors come back from `meta`. */
function messageFromSaved(m: AIConversation["messages"][number]): CopilotMessage {
  if (m.role !== "assistant") return { role: m.role, content: m.content };
  const meta = (m.meta ?? {}) as Record<string, unknown>;
  const error = typeof meta.error === "string" ? meta.error : undefined;
  return {
    role: "assistant",
    // A reply that failed before any text was saved as "(error: …)"; the error box says it instead.
    content: error && m.content.startsWith("(error:") ? "" : m.content,
    traces: tracesFromEvents(meta.tool_events),
    ms: typeof meta.ms === "number" ? meta.ms : undefined,
    stopped: meta.stopped === true,
    error,
  };
}

const SUGGESTED_PROMPTS = [
  "What's trending in the last 24 hours?",
  "Summarize recent ransomware activity",
  "Which CVEs are being actively exploited?",
  "Draft a Sigma rule for this article",
];

export function CopilotDockPanel() {
  const open = useUIStore((s) => s.copilotOpen);
  const closeCopilot = useUIStore((s) => s.closeCopilot);
  const width = useUIStore((s) => s.copilotWidth);
  const setWidth = useUIStore((s) => s.setCopilotWidth);
  const collapsed = useUIStore((s) => s.copilotCollapsed);
  const setCollapsed = useUIStore((s) => s.setCopilotCollapsed);
  const conversationId = useUIStore((s) => s.copilotActiveConversationId);
  const setConversationId = useUIStore((s) => s.setCopilotActiveConversationId);
  const copilotSeed = useUIStore((s) => s.copilotSeed);
  const copilotSeedNonce = useUIStore((s) => s.copilotSeedNonce);
  const clearCopilotSeed = useUIStore((s) => s.clearCopilotSeed);

  const ambientContext = useCopilotContext();
  const isMobile = useIsMobile();
  const navigate = useNavigate();
  const { pathname } = useLocation();

  // The copilot prompt asks the model to cite IntelFeed objects as relative links (/?entry=…, /workbench/cve/…). Route those through the SPA router so pivoting doesn't reload the app; everything else opens in a new tab.
  const markdownComponents = useMemo<Components>(
    () => ({
      a: ({ href, children, ...props }) => {
        const isInternal = !!href && href.startsWith("/") && !href.startsWith("//");
        if (isInternal) {
          return (
            <a
              {...props}
              href={href}
              onClick={(e) => {
                e.preventDefault();
                // An article citation docks beside what is being read, like any other link from inside an article; other internal links navigate.
                const entryId = /^\/\?entry=([\w-]+)$/.exec(href)?.[1];
                if (entryId) openLinkedEntryAt(pathname, entryId, navigate);
                else navigate(href);
                if (isMobile) closeCopilot();
              }}
            >
              {children}
            </a>
          );
        }
        return (
          <a {...props} href={href} target="_blank" rel="noopener noreferrer">
            {children}
          </a>
        );
      },
    }),
    [navigate, pathname, isMobile, closeCopilot],
  );

  const renderMarkdown = useCallback(
    (text: string) => (
      <Markdown remarkPlugins={[remarkGfm]} components={markdownComponents}>
        {text}
      </Markdown>
    ),
    [markdownComponents],
  );

  const [contextDismissed, setContextDismissed] = useState(false);
  // A context pinned by a seed ("Ask Copilot" buttons). When set, it overrides the route-derived ambient context for the whole seeded thread until the user starts a new thread or dismisses the context pill.
  const [lockedContext, setLockedContext] = useState<CopilotContext | null>(
    null,
  );
  // Human-readable name for the pinned entity/entry/campaign (from the seed), so the ContextPill shows "Threat Actor: Qilin" instead of a raw UUID.
  const [lockedLabel, setLockedLabel] = useState<string | undefined>(undefined);
  // Items the user removed one at a time from the context bar, for this thread.
  const [removedContext, setRemovedContext] = useState<ReadonlySet<string>>(() => new Set());
  // Effective context: the locked (seeded) context wins; otherwise the ambient route context, minus removed items. Null once the user dismisses it for this thread.
  const baseContext = lockedContext ?? ambientContext;
  const context = useMemo(() => {
    if (contextDismissed) return null;
    const items = withoutContextItems(baseContext, removedContext);
    // The items stay pinned; where the user is right now is always current.
    if (ambientContext?.route && items && items.route !== ambientContext.route) return { ...items, route: ambientContext.route };
    return items;
  }, [contextDismissed, baseContext, removedContext, ambientContext?.route]);

  // "Add this page": offered when what the user has open (the page and its side panel) has an item the effective context doesn't hold, e.g. after Ignore, after removing it, or in a thread pinned to another page.
  const pageAddsSomething = useMemo(() => itemsMissingFrom(context, ambientContext).length > 0, [ambientContext, context]);
  const addPageToContext = useCallback(() => {
    if (!ambientContext) return;
    if (contextDismissed) {
      // After Ignore, start over from just this page.
      setContextDismissed(false);
      setRemovedContext(new Set());
      setLockedContext(null);
      setLockedLabel(undefined);
      return;
    }
    // Bring back anything of this page the user removed earlier in the thread.
    setRemovedContext((prev) => {
      const next = new Set(prev);
      for (const item of contextItems(ambientContext)) next.delete(item.key);
      return next;
    });
    // A pinned thread keeps what it was asked about and gains this page's items: it adds, it doesn't swap.
    if (lockedContext) {
      setLockedContext(mergePageContext(lockedContext, ambientContext));
      // The seed's label named the pinned item only; the pill looks names up itself.
      setLockedLabel(undefined);
    }
  }, [ambientContext, contextDismissed, lockedContext]);

  // CLI sign-in: when the copilot's provider is a CLI that isn't signed in, admins (the only ones who can sign in) see a banner. Providers with a key have no sign-in to check.
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");
  const { data: copilotConfig } = useCopilotConfig();
  const copilotCli = copilotConfig?.runs_cli ? copilotConfig.provider_type : null;
  const usesCli = copilotCli !== null;
  const { data: authStatus, refetch: refetchAuthStatus } = useCliSignInStatus({
    enabled: isAdmin && usesCli,
    cli: copilotCli ?? "",
  });
  const needsReauth = isAdmin && usesCli && authStatus?.state === "known" && authStatus.valid === false;
  const [signInOpen, setSignInOpen] = useState(false);

  const [messages, setMessages] = useState<CopilotMessage[]>([]);

  // The context is pinned, never swapped by navigation: it is captured from the page when the copilot opens (or a new or context-less thread starts), and changing pages afterwards only offers "Add this page". An empty capture is `{}`, so a page opened later isn't picked up on its own either.
  const wasOpenRef = useRef(false);
  // The last context captured automatically. A seed, a resumed thread or the user's own edits (Add, remove, Ignore) replace it with something else, and those are never overwritten.
  const autoPinRef = useRef<CopilotContext | null>(null);
  useEffect(() => {
    const justOpened = open && !wasOpenRef.current;
    wasOpenRef.current = open;
    if (!open) return;
    const capture = () => {
      const pin = ambientContext ?? {};
      autoPinRef.current = pin;
      setLockedContext(pin);
    };
    if (lockedContext === null) {
      capture();
      return;
    }
    // Reopened on another page before asking anything, with the context untouched since it was captured: there is nothing to keep, so start from this page.
    if (justOpened && messages.length === 0 && lockedContext === autoPinRef.current && removedContext.size === 0 && !contextDismissed) capture();
  }, [open, lockedContext, ambientContext, messages.length, removedContext, contextDismissed]);
  const [input, setInput] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  // Lifecycle of each proposed write, keyed by action_id.
  const [confirmStates, setConfirmStates] = useState<
    Record<string, ConfirmState>
  >({});
  // @ menu: the "@query" being typed at the cursor, and the records picked so far for the next question.
  const [mention, setMention] = useState<{ start: number; query: string } | null>(null);
  // The @ the analyst closed (Esc, or a search that found nothing): it stays closed while they keep typing after it.
  const closedMentionAt = useRef<number | null>(null);
  const closeMention = useCallback((start: number) => {
    closedMentionAt.current = start;
    setMention(null);
  }, []);
  const [mentionIndex, setMentionIndex] = useState(0);
  const pickedRef = useRef<PickedMention[]>([]);
  // Slash-command menu: open only while the input is a leading-"/" query.
  const [slashOpen, setSlashOpen] = useState(false);
  const [slashIndex, setSlashIndex] = useState(0);

  const messagesRef = useRef<HTMLDivElement>(null);
  // The panel eases open and shut from its rail, like every collapsible pane (useCollapsiblePane); `dockCollapsed` trails the store while it eases.
  const dockPane = useCollapsiblePane<HTMLDivElement>(collapsed, !isMobile);
  const dockRef = dockPane.ref;
  const dockCollapsed = dockPane.collapsed;
  // Follow new output only while the analyst is at the bottom of the thread; scrolling up to read stops it.
  const followRef = useRef(true);
  const [following, setFollowing] = useState(true);
  // Set by Stop, so the turn's end is recorded as stopped rather than finished.
  const stoppedRef = useRef(false);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const inputAreaRef = useRef<HTMLDivElement>(null);
  const abortRef = useRef<AbortController | null>(null);
  // Mirrors `streaming` so the re-entrancy guard reads live state even when called from an effect whose closure predates the latest setStreaming.
  const streamingRef = useRef(false);
  streamingRef.current = streaming;

  const deleteConversation = useDeleteConversation();
  const queryClient = useQueryClient();

  // Every thread, whatever it was asked about: one asked from an article is scoped to it, and still belongs in History.
  const { data: conversationsPage } = useConversations({}, open);
  const conversations = conversationsPage?.items ?? [];

  useEffect(() => {
    if (open && !collapsed) {
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open, collapsed]);

  useEffect(() => {
    const el = messagesRef.current;
    if (el && followRef.current) el.scrollTop = el.scrollHeight;
  }, [messages]);

  const handleMessagesScroll = useCallback(() => {
    const el = messagesRef.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
    followRef.current = atBottom;
    setFollowing(atBottom);
  }, []);

  const jumpToLatest = useCallback(() => {
    const el = messagesRef.current;
    followRef.current = true;
    setFollowing(true);
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
  }, []);

  useEffect(() => {
    // Cancel any in-flight stream on unmount.
    return () => abortRef.current?.abort();
  }, []);

  const submitQuestion = useCallback(
    async (raw: string, contextOverride?: CopilotContext | null, mentionsOverride?: PickedMention[]) => {
      const question = raw.trim();
      if (!question || streamingRef.current) return;
      streamingRef.current = true;
      // Records picked with @ that are still named in the question. They ride along with this question only, and don't become the thread's context.
      const picked = mentionsOverride ?? mentionsInText(pickedRef.current, question);
      pickedRef.current = [];
      setMention(null);
      // A seeded auto-submit passes its context explicitly to avoid racing the still-committing `lockedContext` state; otherwise use effective context.
      const effectiveContext =
        contextOverride !== undefined ? contextOverride : context;

      const userMsg: CopilotMessage = { role: "user", content: question, mentions: picked.length ? picked : undefined };
      const sentContext: CopilotContext | null = picked.length
        ? { ...(effectiveContext ?? {}), mentions: picked.map(({ type, id }) => ({ type, id })) }
        : effectiveContext;
      const startedAt = Date.now();
      setMessages((prev) => [
        ...prev,
        userMsg,
        { role: "assistant", content: "", traces: [], startedAt },
      ]);
      setInput("");
      setStreaming(true);
      stoppedRef.current = false;
      // Sending a question means the analyst wants to see the reply.
      followRef.current = true;
      setFollowing(true);

      const controller = new AbortController();
      abortRef.current = controller;

      let assistantText = "";
      let errored = false;

      // Mutate the trailing assistant message in place for streamed updates.
      const updateAssistant = (mutate: (m: CopilotMessage) => CopilotMessage) => {
        setMessages((prev) => {
          const next = [...prev];
          const last = next[next.length - 1];
          if (last && last.role === "assistant") {
            next[next.length - 1] = mutate(last);
          }
          return next;
        });
      };

      await streamCopilotChat(
        {
          question,
          conversationId,
          context: sentContext,
          onConversation: (id) => setConversationId(id),
          onChunk: (text) => {
            assistantText += text;
            updateAssistant((m) => ({ ...m, content: assistantText }));
          },
          onToolCall: (call) => {
            updateAssistant((m) => ({
              ...m,
              traces: [
                ...(m.traces ?? []),
                { ...call, status: "pending" as const },
              ],
            }));
          },
          onToolResult: (result) => {
            updateAssistant((m) => ({
              ...m,
              traces: (m.traces ?? []).map((t) =>
                t.id === result.id
                  ? { ...t, status: result.status, summary: result.summary }
                  : t,
              ),
            }));
          },
          onConfirmRequest: (req) => {
            // Attach the proposed write to the current assistant turn and seed its lifecycle so a ConfirmCard renders after the message.
            updateAssistant((m) => ({ ...m, confirms: [...(m.confirms ?? []), req] }));
            setConfirmStates((prev) => ({
              ...prev,
              [req.action_id]: { status: "pending" },
            }));
          },
          onError: (message) => {
            errored = true;
            updateAssistant((m) => ({ ...m, error: plainError(message) }));
          },
          onDone: (newConversationId, answeredBy) => {
            // Adopt the backend-authoritative conversation id.
            if (newConversationId) setConversationId(newConversationId);
            if (answeredBy) updateAssistant((m) => ({ ...m, answeredBy }));
          },
        },
        controller.signal,
      );

      // Only this turn's own abort counts as Stop: New, History and a seed also abort, but they replace the thread.
      const stopped = stoppedRef.current && abortRef.current === controller;
      if (abortRef.current === controller) {
        updateAssistant((m) => ({
          ...m,
          ms: Date.now() - startedAt,
          stopped,
          // Steps still running when the reply ended never finished.
          traces: (m.traces ?? []).map((t) => (t.status === "pending" ? { ...t, status: "error" as const } : t)),
        }));
        setStreaming(false);
        abortRef.current = null;
      }
      stoppedRef.current = false;

      // The backend saves every turn, including a stopped or failed one, and owns the conversation id (adopted above). Refresh History so the thread shows up.
      queryClient.invalidateQueries({ queryKey: ["ai-conversations"] });

      // A failed or empty turn is often a lapsed CLI sign-in — re-check the status so the sign-in banner appears right when it's relevant. Only meaningful on a CLI provider.
      if (isAdmin && usesCli && (errored || !assistantText.trim())) {
        refetchAuthStatus();
      }
    },
    [conversationId, context, queryClient, setConversationId, isAdmin, usesCli, refetchAuthStatus],
  );

  // Leaves the turn in flight, if any, without recording it as stopped: the thread it belongs to is being replaced (New, History, a seed).
  const dropTurn = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    streamingRef.current = false;
    setStreaming(false);
  }, []);

  const stopTurn = useCallback(() => {
    if (!streamingRef.current) return;
    stoppedRef.current = true;
    abortRef.current?.abort();
  }, []);

  // Esc stops a running reply. The input is disabled while one runs, so focus is usually on the page itself; Esc meant for anything else (a menu, a dialog, a field elsewhere) is left alone.
  useEffect(() => {
    if (!streaming) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      const active = document.activeElement;
      if (active && active !== document.body && !dockRef.current?.contains(active)) return;
      e.preventDefault();
      stopTurn();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [streaming, stopTurn, dockRef]);

  // Consume a seed from external "Ask Copilot" buttons. Keyed on the nonce so a repeat seed with the same shape still fires; guarded against the initial 0.
  const lastSeedNonce = useRef(0);
  useEffect(() => {
    if (copilotSeedNonce === 0 || copilotSeedNonce === lastSeedNonce.current) {
      return;
    }
    lastSeedNonce.current = copilotSeedNonce;
    const seed = copilotSeed;
    if (!seed) return;

    // Abort any in-flight stream so the seeded turn isn't dropped by the re-entrancy guard in submitQuestion, and reset the local thread view.
    dropTurn();
    // The store already cleared activeConversationId for a fresh thread.
    setMessages([]);
    setConfirmStates({});
    setShowHistory(false);
    setSlashOpen(false);

    // Pin the seeded context for the whole thread (overrides route context). Split the display `label` out of the context object: it's presentation only and must not travel in the CopilotContext sent to the backend.
    let pinned: CopilotContext | null = null;
    if (seed.lockContext && seed.context) {
      const { label, ...rest } = seed.context;
      pinned = rest;
      setLockedContext(pinned);
      setLockedLabel(label);
      setContextDismissed(false);
      setRemovedContext(new Set());
    } else {
      setLockedContext(null);
      setLockedLabel(undefined);
    }

    // Auto-submit the starter prompt as the first message, passing the pinned context explicitly so it doesn't race the just-set `lockedContext` state. Falls back to the current effective context when nothing was pinned. Context-only seeds (the generic "Ask Copilot" buttons) skip this — the context is pinned and the input focused so the analyst asks their own question.
    if (seed.prompt) {
      submitQuestion(seed.prompt, pinned ?? context);
    } else {
      requestAnimationFrame(() => inputRef.current?.focus());
    }

    clearCopilotSeed();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [copilotSeedNonce]);

  const resolveConfirm = useCallback(
    async (req: CopilotConfirmRequest, approved: boolean) => {
      const current = confirmStates[req.action_id];
      // Only act on a still-pending card (avoid double-submits).
      if (current && current.status !== "pending") return;

      setConfirmStates((prev) => ({
        ...prev,
        [req.action_id]: { status: "in_flight", approved },
      }));

      try {
        const { data } = await api.post<CopilotConfirmResponse>(
          "/ai/copilot/confirm",
          { action_id: req.action_id, approved },
        );

        if (data.status === "executed") {
          setConfirmStates((prev) => ({
            ...prev,
            [req.action_id]: {
              status: "executed",
              summary: data.result?.summary ?? "Done.",
            },
          }));
          // Surface the outcome as an assistant message in the thread.
          if (data.result?.summary) {
            const content = data.result.summary;
            setMessages((prev) => [
              ...prev,
              { role: "assistant", content },
            ]);
          }
          // The write can touch anything the registry reaches; refresh every view.
          queryClient.invalidateQueries();
        } else if (data.status === "cancelled") {
          setConfirmStates((prev) => ({
            ...prev,
            [req.action_id]: { status: "cancelled" },
          }));
        } else {
          setConfirmStates((prev) => ({
            ...prev,
            [req.action_id]: {
              status: "error",
              message: data.message ?? "Action failed.",
            },
          }));
        }
      } catch (err) {
        // If the user was canceling, treat a failed POST as canceled locally; otherwise surface the error on the card.
        if (approved) {
          const message =
            err instanceof Error ? err.message : "Failed to apply action";
          setConfirmStates((prev) => ({
            ...prev,
            [req.action_id]: { status: "error", message },
          }));
        } else {
          setConfirmStates((prev) => ({
            ...prev,
            [req.action_id]: { status: "cancelled" },
          }));
        }
      }
    },
    [confirmStates, queryClient],
  );

  // A card is awaiting the user while its action is pending or in flight.
  const hasUnresolvedConfirm = messages.some((m) =>
    (m.confirms ?? []).some((c) => {
      const s = confirmStates[c.action_id];
      return !s || s.status === "pending" || s.status === "in_flight";
    }),
  );

  // Slash commands are gated by the same conditions as the input: never while streaming or with a pending confirm. The menu opens only when the input starts with "/" and is a single line.
  const inputGated = streaming || hasUnresolvedConfirm;
  const isSlashQuery = input.startsWith("/") && !input.includes("\n");
  const slashMatches =
    slashOpen && !inputGated && isSlashQuery
      ? filterCopilotCommands(input.slice(1), copilotConfig?.enabled_tools)
      : [];
  const slashMenuVisible = slashMatches.length > 0;

  // The @ menu: the article being read (when there is one), then entities whose name or alias matches.
  const mentionQuery = useDebouncedValue(mention?.query.trim() ?? "", 200);
  const { data: mentionSearch, isFetching: mentionSearching } = useEntitySearch(mention ? mentionQuery : "", 8);
  const mentionOptions = useMemo<MentionOption[]>(() => {
    if (!mention) return [];
    const out: MentionOption[] = [];
    const q = mention.query.trim().toLowerCase();
    const readingId = ambientContext?.entry_id;
    if (readingId && "this article".startsWith(q)) {
      out.push({ type: "entry", id: readingId, name: "this article", typeLabel: "Article", hint: "The article you're reading" });
    }
    if (q && mentionQuery) {
      for (const r of mentionSearch?.results ?? []) {
        out.push({ type: r.type, id: r.id, name: getSearchResultName(r), typeLabel: getEntityLabel(r.type) });
      }
    }
    return out;
  }, [mention, mentionQuery, mentionSearch, ambientContext?.entry_id]);
  const mentionStatus = !mention
    ? null
    : !mention.query.trim()
      ? "Type a name: an actor, malware, CVE, technique, vendor…"
      : mentionSearching || mentionQuery !== mention.query.trim()
        ? "Searching…"
        : `Nothing matches "${mention.query.trim()}"`;
  // A search with a space in it that finds nothing means the analyst typed a name without picking it and kept writing.
  const mentionGaveUp =
    !!mention &&
    /\s/.test(mention.query.trim()) &&
    mentionQuery === mention.query.trim() &&
    !mentionSearching &&
    mentionOptions.length === 0;
  useEffect(() => {
    if (mentionGaveUp && mention) closeMention(mention.start);
  }, [mentionGaveUp, mention, closeMention]);
  const mentionMenuVisible = !!mention && !mentionGaveUp && !inputGated && !slashMenuVisible;

  const selectMention = useCallback(
    (option: MentionOption) => {
      if (!mention) return;
      const caret = mention.start + 1 + mention.query.length;
      const next = insertMention(input, mention.start, caret, option.name);
      pickedRef.current = [...pickedRef.current, { type: option.type, id: option.id, name: option.name }];
      setInput(next.text);
      setMention(null);
      setMentionIndex(0);
      requestAnimationFrame(() => {
        inputRef.current?.focus();
        inputRef.current?.setSelectionRange(next.caret, next.caret);
      });
    },
    [mention, input],
  );

  const selectCommand = useCallback((command: CopilotCommand) => {
    // Fill the input with the template so the user can tweak before sending — never auto-send.
    setInput(command.prompt);
    setSlashOpen(false);
    setSlashIndex(0);
    inputRef.current?.focus();
  }, []);

  const handleInputChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    const value = e.target.value;
    setInput(value);
    const names = pickedRef.current.map((m) => m.name);
    const open = activeMention(value, e.target.selectionStart ?? value.length, names);
    const found = open && open.start !== closedMentionAt.current ? open : null;
    if (open?.start !== closedMentionAt.current) closedMentionAt.current = null;
    setMention(found);
    if (found?.query !== mention?.query) setMentionIndex(0);
    // Open on a leading "/" (single line); close as soon as it stops being one.
    if (value.startsWith("/") && !value.includes("\n")) {
      setSlashOpen(true);
      setSlashIndex(0);
    } else {
      setSlashOpen(false);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    // While the @ menu has rows, arrows/Enter/Tab/Esc drive it instead of the textarea/submit.
    if (mentionMenuVisible && (mentionOptions.length > 0 || e.key === "Escape")) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setMentionIndex((i) => (i + 1) % mentionOptions.length);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setMentionIndex((i) => (i - 1 + mentionOptions.length) % mentionOptions.length);
        return;
      }
      if ((e.key === "Enter" && !e.shiftKey) || e.key === "Tab") {
        e.preventDefault();
        const chosen = mentionOptions[mentionIndex] ?? mentionOptions[0];
        if (chosen) selectMention(chosen);
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        if (mention) closeMention(mention.start);
        return;
      }
    }
    // While the slash menu is showing, arrows/Enter/Esc drive it instead of the textarea/submit.
    if (slashMenuVisible) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setSlashIndex((i) => (i + 1) % slashMatches.length);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setSlashIndex((i) => (i - 1 + slashMatches.length) % slashMatches.length);
        return;
      }
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        const chosen = slashMatches[slashIndex] ?? slashMatches[0];
        if (chosen) selectCommand(chosen);
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        setSlashOpen(false);
        return;
      }
    }
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      submitQuestion(input);
    }
  };

  const handleShare = useCallback(async () => {
    const id = useUIStore.getState().copilotActiveConversationId;
    if (!id) {
      toast.error("Ask something first. Sharing needs a saved conversation.");
      return;
    }
    try {
      const { data } = await api.post<{ share_token: string; path: string }>(
        `/ai/conversations/${id}/share`,
      );
      await navigator.clipboard.writeText(`${window.location.origin}${data.path}`);
      toast.success("Public read-only link copied to clipboard");
    } catch {
      toast.error("Failed to create share link");
    }
  }, []);

  const startNewThread = useCallback(() => {
    dropTurn();
    setConversationId(null);
    setMessages([]);
    setConfirmStates({});
    setShowHistory(false);
    setInput("");
    setSlashOpen(false);
    setMention(null);
    pickedRef.current = [];
    setContextDismissed(false);
    setRemovedContext(new Set());
    setLockedContext(null);
    setLockedLabel(undefined);
    useUIStore.getState().setCopilotPinnedKey(null);
    inputRef.current?.focus();
  }, [setConversationId, dropTurn]);

  const resumeConversation = useCallback(
    async (id: string) => {
      dropTurn();
      setShowHistory(false);
      try {
        const { data } = await api.get<AIConversation>(`/ai/conversations/${id}`);
        setMessages(data.messages.map(messageFromSaved));
        setConfirmStates({});
        setConversationId(id);
        // Pin what the thread was asked about, so a follow-up goes out with the same context rather than whatever page is open now.
        setLockedContext(contextOfConversation(data));
        setLockedLabel(undefined);
        setContextDismissed(false);
        setRemovedContext(new Set());
        useUIStore.getState().setCopilotPinnedKey(null);
        followRef.current = true;
        setFollowing(true);
      } catch {
        toast.error("Failed to load conversation");
      }
    },
    [setConversationId, dropTurn],
  );

  const handleDelete = useCallback(
    async (id: string, e: React.MouseEvent) => {
      e.stopPropagation();
      try {
        await deleteConversation.mutateAsync(id);
        if (id === conversationId) {
          setConversationId(null);
          setMessages([]);
        }
      } catch {
        toast.error("Failed to delete conversation");
      }
    },
    [deleteConversation, conversationId, setConversationId],
  );

  if (!open) return null;

  return (
    <div className={styles.dockGroup} role="complementary" aria-label="IntelFeed copilot">
      {/* Persistent toggle rail on the panel's left edge — same expand/collapse mechanism as the sidebars: slim strip, chevron flips with state, content shifts because the whole group is in normal flex flow. The × in the header below is the only thing that fully closes the panel. */}
      {!isMobile && (
        <RailToggle
          side="right"
          collapsed={dockCollapsed}
          onToggle={() => setCollapsed(!collapsed)}
          label="copilot"
          verbs={["Expand", "Collapse"]}
          {...dockPane.railHover}
        />
      )}

      {(!dockCollapsed || isMobile) && (
        <div className={styles.dock} style={isMobile ? undefined : { width: dockPane.nudgeWidth(width) }} ref={dockRef}>
          <ResizeHandle
            className={styles.resize}
            // Panel is docked right: dragging left (negative delta) widens it.
            onResize={(delta) => setWidth(width - delta)}
          />
          <div className={styles.header}>
            <span className={styles.headerTitleWrap}>
              <span className={styles.headerTitle}><IconSparkles size={12} stroke={2} aria-hidden /> Copilot</span>
              {copilotConfig?.configured && copilotConfig.provider_name && (
                <Chip
                  size="sm"
                  tone="toned"
                  tint={copilotConfig.source === "user" ? "var(--accent)" : undefined}
                  title={
                    copilotConfig.source === "user"
                      ? `Answers come from your own key (${copilotConfig.model ?? ""})`
                      : `Answers come from this instance's provider (${copilotConfig.model ?? ""})`
                  }
                  truncate
                >
                  via {copilotConfig.provider_name}
                  {copilotConfig.source === "user" ? " · your key" : ""}
                </Chip>
              )}
              {copilotConfig?.configured && copilotConfig.supports_tools === false && (
                <Chip size="sm" tone="toned" tint="var(--warning)" title="Tool calling is turned off for this provider: answers come without live data lookups">
                  no tools
                </Chip>
              )}
            </span>
            <div className={styles.headerActions}>
              <button
                className={styles.headerBtn}
                onClick={startNewThread}
                title="Start a new thread"
              >
                <IconPlus size={14} stroke={2} aria-hidden /> New
              </button>
              <button
                className={`${styles.headerBtn} ${showHistory ? styles.headerBtnActive : ""}`}
                onClick={() => setShowHistory((v) => !v)}
                title="Past conversations"
              >
                History ({conversations.length})
              </button>
              <button
                className={styles.headerBtn}
                onClick={handleShare}
                disabled={!conversationId}
                title={
                  conversationId
                    ? "Copy a public read-only link to this conversation"
                    : "Ask something first to enable sharing"
                }
              >
                Share
              </button>
              <Hint title="Close"><button
                className={styles.iconBtn}
                onClick={closeCopilot}
                aria-label="Close copilot"
              >
                <IconX size={14} stroke={1.75} aria-hidden />
              </button></Hint>
            </div>
          </div>

          {copilotConfig?.refused && (
            <div className={styles.banner}>
              <span className={styles.bannerText}>{copilotConfig.refused.message}</span>
              <Link className={styles.bannerBtn} to="/settings?section=myai">
                {fallbackFixLabel(copilotConfig.refused.reason)}
              </Link>
            </div>
          )}
          {copilotConfig?.fallback_reason && (
            <div className={styles.fallbackBanner}>{fallbackMessage(copilotConfig.fallback_reason)}</div>
          )}

          {needsReauth && (
            <div className={styles.banner}>
              <span className={styles.bannerText}>
                <IconAlertTriangle size={14} stroke={1.75} aria-hidden /> The copilot's provider,{" "}
                {copilotConfig?.provider_name}, isn't signed in. Replies will fail until you sign in.
              </span>
              <button className={styles.bannerBtn} onClick={() => setSignInOpen(true)}>
                Sign in
              </button>
            </div>
          )}

          {copilotCli && signInOpen && (
            <CliSignInModal
              open={signInOpen}
              onClose={() => setSignInOpen(false)}
              onSuccess={() => refetchAuthStatus()}
              cli={copilotCli}
            />
          )}

          {showHistory && (
            <div className={styles.historyDropdown}>
              {conversations.length === 0 ? (
                <div className={styles.historyEmpty}>No past conversations.</div>
              ) : (
                conversations.map((c) => (
                  <div
                    key={c.id}
                    className={`${styles.historyRow} ${c.id === conversationId ? styles.historyRowActive : ""}`}
                    onClick={() => resumeConversation(c.id)}
                  >
                    <span className={styles.historyRowTitle}>
                      {c.title || "Untitled"}
                    </span>
                    <span className={styles.historyRowMeta}>
                      {[scopeLabel(c), formatRelative(c.updated_at)].filter(Boolean).join(" · ")}
                    </span>
                    <Hint title="Delete conversation"><button
                      className={styles.historyDeleteBtn}
                      onClick={(e) => handleDelete(c.id, e)}
                      aria-label="Delete conversation"
                    >
                      <IconTrash size={14} stroke={1.75} aria-hidden />
                    </button></Hint>
                  </div>
                ))
              )}
            </div>
          )}

          {(context || pageAddsSomething) && (
            <ContextPill
              context={context ?? {}}
              // The seed label only describes the locked context; when the effective context is the route-derived ambient one, omit it so the pill falls back to the id/type.
              labels={
                lockedLabel && baseContext === lockedContext
                  ? {
                      entity: context?.entity_id ? lockedLabel : undefined,
                      entry: context?.entry_id ? lockedLabel : undefined,
                      campaign: context?.campaign_id ? lockedLabel : undefined,
                    }
                  : undefined
              }
              onRemove={(itemKey) => setRemovedContext((prev) => new Set(prev).add(itemKey))}
              onDismiss={() => setContextDismissed(true)}
              onAddPage={pageAddsSomething ? addPageToContext : undefined}
            />
          )}

          <div className={styles.messagesWrap}>
          <div className={styles.messages} ref={messagesRef} onScroll={handleMessagesScroll}>
            {messages.length === 0 && (
              <div className={styles.empty}>
                <div className={styles.emptyHint}>
                  Ask about threats, entities, detections, or anything in your feed.
                </div>
                <div className={styles.suggestions}>
                  {SUGGESTED_PROMPTS.map((p) => (
                    <button
                      key={p}
                      className={styles.suggestion}
                      onClick={() => submitQuestion(p)}
                    >
                      {p}
                    </button>
                  ))}
                </div>
              </div>
            )}
            {messages.map((msg, i) => {
              const isLast = i === messages.length - 1;
              const live = isLast && streaming && msg.role === "assistant";
              // "Send again" re-asks the question this failed reply answered, once nothing else is running.
              const question = msg.role === "assistant" && isLast ? messages[i - 1] : undefined;
              const canRetry = !streaming && !hasUnresolvedConfirm && question?.role === "user";
              return (
                <div
                  key={i}
                  className={`${styles.message} ${msg.role === "user" ? styles.messageUser : styles.messageAssistant}`}
                >
                  <div className={styles.messageRole}>
                    {msg.role === "user" ? "You" : "IntelFeed"}
                  </div>
                  <div className={styles.messageContent} data-untrusted-content={msg.role === "assistant" ? "" : undefined}>
                    {msg.role === "assistant" ? (
                      <CopilotReply
                        content={msg.content}
                        traces={msg.traces ?? []}
                        live={live}
                        startedAt={msg.startedAt}
                        ms={msg.ms}
                        stopped={msg.stopped}
                        proposed={msg.confirms?.length ?? 0}
                        renderMarkdown={renderMarkdown}
                        onStop={live ? stopTurn : undefined}
                      />
                    ) : (
                      msg.content
                    )}
                  </div>
                  {msg.role === "assistant" && msg.error && !live && (
                    <CopilotReplyError
                      message={msg.error}
                      onRetry={canRetry ? () => submitQuestion(question.content, undefined, question.mentions ?? []) : undefined}
                      onSignIn={isAdmin && usesCli && isSignInError(msg.error) ? () => setSignInOpen(true) : undefined}
                    />
                  )}
                  {msg.role === "assistant" && isLast && !streaming && !msg.error && !msg.stopped && !hasUnresolvedConfirm && (
                    <ReplyChoices
                      answer={splitReply(msg.content, msg.traces ?? []).answer}
                      onPick={(choice) => {
                        if (input.trim()) {
                          toast("Send or clear the message you're writing first.");
                          return;
                        }
                        submitQuestion(choice);
                      }}
                    />
                  )}
                  {msg.role === "assistant" && msg.answeredBy && (
                    <div className={styles.messageFoot}>
                      {msg.answeredBy.model ?? msg.answeredBy.provider_name}
                      {msg.answeredBy.cost_usd != null && ` · ${formatUsd(msg.answeredBy.cost_usd, 3)}`}
                      {msg.answeredBy.source === "user" && " · your key"}
                      {!msg.answeredBy.supports_tools &&
                        (msg.answeredBy.source === "user" ? " · tools unavailable on this key" : " · no tools")}
                      {msg.answeredBy.fallback_reason && ` · ${fallbackMessage(msg.answeredBy.fallback_reason)}`}
                    </div>
                  )}
                  {(msg.confirms ?? []).map((req) => (
                    <ConfirmCard
                      key={req.action_id}
                      request={req}
                      state={confirmStates[req.action_id] ?? { status: "pending" }}
                      onConfirm={() => resolveConfirm(req, true)}
                      onCancel={() => resolveConfirm(req, false)}
                    />
                  ))}
                </div>
              );
            })}
          </div>
          {!following && messages.length > 0 && (
            <button type="button" className={styles.jumpBtn} onClick={jumpToLatest}>
              <IconArrowDown size={14} stroke={1.75} aria-hidden /> Jump to latest
            </button>
          )}
          </div>

          <div className={styles.inputArea} ref={inputAreaRef}>
            {mentionMenuVisible && (
              <MentionMenu
                anchorRef={inputAreaRef}
                options={mentionOptions}
                activeIndex={mentionIndex}
                status={mentionOptions.length === 0 ? mentionStatus : null}
                onSelect={selectMention}
                onHover={setMentionIndex}
              />
            )}
            {slashMenuVisible && (
              <SlashCommandMenu
                anchorRef={inputAreaRef}
                commands={slashMatches}
                activeIndex={slashIndex}
                onSelect={selectCommand}
                onHover={setSlashIndex}
              />
            )}
            <textarea
              ref={inputRef}
              className={styles.input}
              value={input}
              onChange={handleInputChange}
              onKeyDown={handleKeyDown}
              placeholder={
                hasUnresolvedConfirm
                  ? "Resolve the pending action above to continue…"
                  : "Ask a question… (/ for commands, @ to name a record)"
              }
              rows={1}
              disabled={streaming || hasUnresolvedConfirm}
            />
            {streaming ? (
              <Hint title="Stop" aside={<kbd>Esc</kbd>}><button
                className={`${styles.sendBtn} ${styles.stopBtn}`}
                onClick={stopTurn}
                aria-label="Stop"
              >
                <IconPlayerStopFilled size={14} stroke={1.75} aria-hidden />
              </button></Hint>
            ) : (
              <Hint title="Send"><button
                className={styles.sendBtn}
                onClick={() => submitQuestion(input)}
                disabled={!input.trim() || hasUnresolvedConfirm}
                aria-label="Send"
              >
                <IconArrowRight size={14} stroke={1.75} aria-hidden />
              </button></Hint>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

/** The options a reply ended on, as buttons: one click sends that option as the next question. */
function ReplyChoices({ answer, onPick }: { answer: string; onPick: (choice: string) => void }) {
  const choices = useMemo(() => replyChoices(answer), [answer]);
  if (!choices.length) return null;
  return (
    <div className={styles.choices} role="group" aria-label="Answers to this reply's question">
      {choices.map((choice) => (
        <button key={choice} type="button" className={styles.choiceBtn} onClick={() => onPick(choice)}>
          {choice}
        </button>
      ))}
    </div>
  );
}
