import { useCallback, useEffect, useMemo } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import type { TablerIcon } from "@tabler/icons-react";
import { useAuthStore } from "@/stores/authStore";
import { useMayOpenEditor } from "@/hooks/useAutomationPlatform";
import { useIntelStore } from "@/stores/intelStore";
import { useUIStore } from "@/stores/uiStore";
import { getEntityColor, getEntityCssVar, getEntityLabel } from "@/utils/entityTheme";
import { getRouteLabel } from "@/utils/routeLabels";
import type { EntitySearchResult } from "@/api/types";
import {
  QUICK_ACTIONS,
  ACTION_CATEGORY_LABELS,
  ACTION_CATEGORY_ORDER,
  fuzzyScore,
  type ActionCategory,
  type QuickAction,
} from "./commands";
import { hasPanelProfile, openEntityInPanel } from "@/components/sidePanel/entityOpen";

/**
 * Command mode of the header search field (a query that starts with `>`, or ⌘K).
 *
 * Commands only: this fuzzy-matches the static list in `commands.ts` and never queries the server. Looking up entities, entries and feeds is the job of the /search route, which the "Search" command opens.
 */

// --- Recently visited tracking ---

export const RECENT_PAGES_KEY = "intelfeed-recent-pages";
const MAX_RECENT = 8;

interface RecentPage {
  path: string;
  label: string;
  timestamp: number;
}

function loadRecentPages(): RecentPage[] {
  try {
    const raw = localStorage.getItem(RECENT_PAGES_KEY);
    if (!raw) return [];
    return JSON.parse(raw) as RecentPage[];
  } catch {
    return [];
  }
}

function saveRecentPage(path: string) {
  if (path.startsWith("/shared/")) return; // Public share pages aren't "yours"
  const label = getRouteLabel(path);
  if (!label) return; // Don't track unknown pages (login, etc.)
  try {
    const filtered = loadRecentPages().filter((r) => r.path !== path);
    filtered.unshift({ path, label, timestamp: Date.now() });
    localStorage.setItem(RECENT_PAGES_KEY, JSON.stringify(filtered.slice(0, MAX_RECENT)));
  } catch {
    // Storage can be full or blocked; the recents list is a convenience.
  }
}

/** Records every route change for the "Recently visited" group. Mounted by the header field, which is on every signed-in route. */
export function useTrackRecentPages() {
  const location = useLocation();
  useEffect(() => {
    saveRecentPage(location.pathname + location.search);
  }, [location.pathname, location.search]);
}

export function entityRouteFromPivotType(type: string, id: string): string {
  switch (type) {
    case "threat_actor":
    case "malware":
    case "cve":
    case "ttp":
    case "country":
    case "sector":
    case "tool":
    case "mitigation":
    case "cwe":
    case "vendor":
    case "product":
      return `/workbench/${type}/${id}`;
    default:
      return `/workbench/explore`;
  }
}

function timeAgo(timestamp: number): string {
  const diff = Date.now() - timestamp;
  const minutes = Math.floor(diff / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

// --- Results ---

export type CommandSection = "recent-entity" | "recent" | `action-${ActionCategory}`;

export interface CommandResult {
  key: string;
  section: CommandSection;
  sectionLabel: string;
  kind: "recent" | "recent-entity" | "action";
  label: string;
  sublabel?: string;
  color?: string;
  icon?: TablerIcon;
  shortcut?: string;
  onSelect: () => void;
}

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The commands matching `query` (the text after `>`), in display order. `null` means the field is not in command mode, and returns nothing.
 *
 * An empty query lists recent entities, recently visited pages, then every command grouped by category. A non-empty query fuzzy-matches the commands only. `onDone` runs after any result is selected.
 */
export function useCommandResults(query: string | null, onDone: () => void): CommandResult[] {
  const navigate = useNavigate();
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");
  const recentPivots = useIntelStore((s) => s.recentPivots);
  const setActiveSection = useIntelStore((s) => s.setActiveSection);
  const openCopilot = useUIStore((s) => s.openCopilot);
  const openAddFeed = useUIStore((s) => s.openAddFeed);
  const openIngest = useUIStore((s) => s.openIngest);
  const openShortcutsHelp = useUIStore((s) => s.openShortcutsHelp);

  const mayOpenEditor = useMayOpenEditor();
  const actions = useMemo(
    () => QUICK_ACTIONS.filter((a) => (isAdmin || !a.adminOnly) && (mayOpenEditor || !a.needsEditorAccess)),
    [isAdmin, mayOpenEditor],
  );

  const runAction = useCallback(
    (action: QuickAction) => {
      // Done first: it clears the field and blurs it, and a modal opened after that keeps its focus.
      onDone();
      switch (action.special) {
        case "open-copilot":
          openCopilot();
          return;
        case "open-add-feed":
          openAddFeed();
          return;
        case "open-ingest":
          openIngest();
          return;
        case "show-shortcuts":
          openShortcutsHelp();
          return;
      }
      if (action.workbenchSection) setActiveSection(action.workbenchSection);
      navigate(action.path);
    },
    [navigate, onDone, openAddFeed, openCopilot, openIngest, openShortcutsHelp, setActiveSection],
  );

  const active = query !== null;
  const trimmed = query?.trim() ?? "";

  // `active` is a dependency so the recents (read from localStorage, not React state) are re-read each time command mode opens.
  return useMemo(() => {
    const results: CommandResult[] = [];
    if (!active) return results;
    const pushAction = (action: QuickAction) =>
      results.push({
        key: `action:${action.label}`,
        section: `action-${action.category}`,
        sectionLabel: ACTION_CATEGORY_LABELS[action.category],
        kind: "action",
        label: action.label,
        color: action.entityType && getEntityCssVar(action.entityType),
        icon: action.icon,
        shortcut: action.shortcut,
        onSelect: () => runAction(action),
      });

    if (trimmed) {
      actions
        .map((action) => ({ action, score: fuzzyScore(trimmed, action.label, action.keywords) }))
        .filter(({ score }) => score > 0)
        .sort(
          (a, b) =>
            b.score - a.score ||
            ACTION_CATEGORY_ORDER.indexOf(a.action.category) -
              ACTION_CATEGORY_ORDER.indexOf(b.action.category),
        )
        .forEach(({ action }) => pushAction(action));
      return results;
    }

    // Labels that are only a UUID say nothing, so they are skipped.
    for (const pivot of recentPivots.filter((p) => !UUID_PATTERN.test(p.label)).slice(0, 5)) {
      results.push({
        key: `pivot:${pivot.type}:${pivot.id}`,
        section: "recent-entity",
        sectionLabel: "RECENT ENTITIES",
        kind: "recent-entity",
        label: pivot.label,
        sublabel: getEntityLabel(pivot.type as EntitySearchResult["type"]) || pivot.type.replace(/_/g, " "),
        color: getEntityColor(pivot.type as EntitySearchResult["type"]),
        onSelect: () => {
          onDone();
          // A profile opens in the side panel beside the current page; anything else goes to its route.
          if (hasPanelProfile(pivot.type)) openEntityInPanel(pivot.type, pivot.id, pivot.label);
          else navigate(entityRouteFromPivotType(pivot.type, pivot.id));
        },
      });
    }

    for (const page of loadRecentPages().slice(0, 4)) {
      results.push({
        key: `page:${page.path}`,
        section: "recent",
        sectionLabel: "RECENTLY VISITED",
        kind: "recent",
        label: page.label,
        sublabel: timeAgo(page.timestamp),
        onSelect: () => {
          onDone();
          navigate(page.path);
        },
      });
    }

    for (const cat of ACTION_CATEGORY_ORDER) {
      actions
        .filter((a) => a.category === cat)
        .sort((a, b) => a.label.localeCompare(b.label))
        .forEach(pushAction);
    }
    return results;
  }, [active, trimmed, actions, recentPivots, runAction, onDone, navigate]);
}
