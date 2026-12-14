/**
 * The one answer to "where does clicking an entity open it?".
 *
 * A plain click opens the entity's profile in a right-hand side panel, so the page you clicked from stays where it is. ⌘/Ctrl-click (and middle-click on an `EntityLink`, which renders a real href) opens the full profile page in a new tab.
 *
 * Which panel: by default the app's shared panel (`AppSidePanel`, driven by `uiStore.sidePanelStack`). A surface with a panel of its own — the article reader, whose Intel tab shows the profile — wraps its content in `EntityOpenContext.Provider` and receives the opens instead.
 */
import { createContext, useCallback, useContext, type MouseEvent, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { useIntelStore, type EntityType } from "@/stores/intelStore";
import { useUIStore } from "@/stores/uiStore";
import { entityProfilePath } from "@/components/entityProfile/entityProfileConfig";

export type OpenEntityFn = (type: EntityType, id: string, label?: string) => void;

/** Types whose profile renders in the panel (the `/workbench/<type>/:id` routes in App.tsx). */
const PANEL_TYPES = new Set<string>([
  "threat_actor",
  "malware",
  "cve",
  "cwe",
  "ttp",
  "country",
  "sector",
  "tool",
  "mitigation",
  "observable",
  "vendor",
  "product",
  "campaign",
]);

/** Pre-canonical spellings some older call sites still pass. */
const TYPE_ALIASES: Record<string, EntityType> = { actor: "threat_actor" };

export function canonicalEntityType(type: string): EntityType {
  return (TYPE_ALIASES[type] ?? type) as EntityType;
}

export function hasPanelProfile(type: string): boolean {
  return PANEL_TYPES.has(canonicalEntityType(type));
}

/** Overrides where entity opens go for everything rendered inside it. */
export const EntityOpenContext = createContext<OpenEntityFn | null>(null);

/** `value` null leaves opens going to the app's shared panel. */
export function EntityOpenProvider({ value, children }: { value: OpenEntityFn | null; children: ReactNode }) {
  return <EntityOpenContext.Provider value={value}>{children}</EntityOpenContext.Provider>;
}

/** Open an entity in the app's shared side panel, from anywhere (no hook needed). Records it in the pivot trail, as the workbench always has. */
export function openEntityInPanel(type: EntityType | string, id: string, label?: string) {
  const t = canonicalEntityType(type);
  useIntelStore.getState().addToRecentPivots({ type: t, id, label: label || id, timestamp: Date.now() });
  useUIStore.getState().openSidePanel({ kind: "entity", type: t, id, label });
}

/** True when a click asks for a new tab rather than the panel. */
export function wantsNewTab(e?: Pick<MouseEvent, "metaKey" | "ctrlKey" | "shiftKey" | "button"> | null): boolean {
  return !!e && (e.metaKey || e.ctrlKey || e.shiftKey || e.button === 1);
}

/**
 * Hook form. `open(type, id, label, event?)`: pass the click event so ⌘/Ctrl-click opens the full page in a new tab. Inside a surface with its own panel (EntityOpenContext) the open goes there.
 */
export function useOpenEntity() {
  const ctx = useContext(EntityOpenContext);
  const navigate = useNavigate();
  return useCallback(
    (type: EntityType | string, id: string, label?: string, e?: Pick<MouseEvent, "metaKey" | "ctrlKey" | "shiftKey" | "button"> | null) => {
      const t = canonicalEntityType(type);
      if (wantsNewTab(e) || !hasPanelProfile(t)) {
        if (hasPanelProfile(t)) window.open(entityProfilePath(t, id), "_blank", "noopener");
        else navigate(entityProfilePath(t, id));
        return;
      }
      if (ctx) {
        useIntelStore.getState().addToRecentPivots({ type: t, id, label: label || id, timestamp: Date.now() });
        ctx(t, id, label);
      } else {
        openEntityInPanel(t, id, label);
      }
    },
    [ctx, navigate],
  );
}

/**
 * A link to an entity's profile. A plain click opens the side panel; ⌘/Ctrl/Shift-click and middle-click fall through to the browser, which opens the real href (the full profile page).
 */
export function EntityLink({
  type,
  id,
  label,
  className,
  style,
  children,
  onClick,
  ...rest
}: {
  type: EntityType | string;
  id: string;
  /** The entity's display name, for the pivot trail and the panel title while the profile loads. */
  label?: string;
  className?: string;
  style?: React.CSSProperties;
  children: ReactNode;
  /** Runs before the panel opens (e.g. to close a popover the link sits in). */
  onClick?: (e: MouseEvent<HTMLAnchorElement>) => void;
} & Omit<React.AnchorHTMLAttributes<HTMLAnchorElement>, "href" | "onClick" | "type">) {
  const open = useOpenEntity();
  const t = canonicalEntityType(type);
  return (
    <a
      {...rest}
      href={entityProfilePath(t, id)}
      className={className}
      style={style}
      onClick={(e) => {
        e.stopPropagation();
        if (wantsNewTab(e)) return;
        e.preventDefault();
        onClick?.(e);
        open(t, id, label);
      }}
    >
      {children}
    </a>
  );
}
