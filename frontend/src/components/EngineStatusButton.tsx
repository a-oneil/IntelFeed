import { IconAlertCircle, IconRefresh } from "@tabler/icons-react";
import { useNavigate } from "react-router-dom";

import { stageBreakdown, useEngineHealth, type EngineHealth } from "@/hooks/useEngine";
import { useIsAdmin } from "@/stores/authStore";
import { useUIStore } from "@/stores/uiStore";

import { Hint } from "./primitives";
import styles from "./EngineStatusBar.module.css";

/** Check-engine icon: an engine block with intake, exhaust and mount, drawn in a 24-unit box. Used by the Engine entry in the settings nav. */
export const ENGINE_ICON_PATH = "M7 6h6M10 6v3M5 9h10l2 2h2v-2h2v8h-2v-2h-2v3h-9l-3-3H3v-3h2z";
/** The block only fills the middle of its box; crop the viewBox to it so it renders at the same size as the icons around it. */
export const ENGINE_ICON_VIEWBOX = "2 2 20 20";

const entries = (n: number) => `${n.toLocaleString()} ${n === 1 ? "entry is" : "entries are"} erroring.`;

function describe(h: EngineHealth): { title: string; body: string } {
  const failing = h.failing.reduce((n, f) => n + f.count, 0);
  switch (h.level) {
    case "stopped":
      return { title: "Engine stopped", body: "Nothing runs until you start it." };
    case "err":
      return { title: "Engine errors", body: `${entries(failing)} Stages: ${stageBreakdown(h.failing)}.` };
    case "warn":
      return {
        title: "Engine retrying",
        body:
          `${h.retrying.toLocaleString()} ${h.retrying === 1 ? "entry is" : "entries are"} waiting on a retry: ` +
          `${stageBreakdown(h.retryingStages)}. The light goes out by itself once the retries succeed.`,
      };
    default:
      return { title: "Engine healthy", body: failing ? entries(failing) : "No errors." };
  }
}

/** Where a click lands, and the hover card's line saying so: the Entries table filtered to the entries behind the light, or the console. */
function engineLink(h: EngineHealth): { href: string; aside: string } {
  const base = "/settings?section=engine";
  switch (h.level) {
    case "err":
      return { href: `${base}&view=entries&status=error`, aside: "Click to list the failing entries in the Engine." };
    case "warn":
      return { href: `${base}&view=entries&status=retrying`, aside: "Click to list the retrying entries in the Engine." };
    default:
      return { href: base, aside: "Click to open the Engine." };
  }
}

/** The right-hand detail: the number behind the state, in words. */
function detail(h: EngineHealth): string {
  const failing = h.failing.reduce((n, f) => n + f.count, 0);
  switch (h.level) {
    case "stopped":
      return "Open";
    case "err":
      return `${failing.toLocaleString()} ${failing === 1 ? "entry" : "entries"}`;
    case "warn":
      return `${h.retrying.toLocaleString()} ${h.retrying === 1 ? "entry" : "entries"}`;
    default:
      return failing ? `${failing.toLocaleString()} erroring` : "No errors";
  }
}

/** The state mark before the text: a green dot when healthy, otherwise a small icon, so the state does not rest on colour alone. */
function StateMark({ level }: { level: EngineHealth["level"] }) {
  if (level === "stopped")
    return (
      <svg width="8" height="8" viewBox="0 0 8 8" aria-hidden="true">
        <rect width="8" height="8" rx="1.5" fill="currentColor" />
      </svg>
    );
  if (level === "warn")
    return (
      <IconRefresh size={11} stroke={2} aria-hidden />
    );
  if (level === "err")
    return (
      <IconAlertCircle size={11} stroke={2} aria-hidden />
    );
  return <span className={styles.dot} aria-hidden="true" />;
}

/** Engine status line at the bottom of the sidebar, above the GitHub footer: shown to admins only, opens the Engine console with the settings nav collapsed. Quiet when healthy; the whole strip tints amber when retrying or stopped and red with errors. */
export function EngineStatusBar({ onNavigate }: { onNavigate?: () => void }) {
  const isAdmin = useIsAdmin();
  const health = useEngineHealth(isAdmin);
  const setSettingsNavCollapsed = useUIStore((s) => s.setSettingsNavCollapsed);
  const navigate = useNavigate();
  if (!isAdmin || !health) return null;
  const { title, body } = describe(health);
  const link = engineLink(health);

  return (
    <Hint title={title} body={body} aside={link.aside} place="top" align="start">
      <button
        className={`${styles.bar} ${styles[health.level]}`}
        onClick={() => {
          // The Engine console needs the width, so collapse the settings nav. The nav's own toggle expands it again.
          setSettingsNavCollapsed(true);
          navigate(link.href);
          onNavigate?.();
        }}
        data-level={health.level}
      >
        <span className={styles.mark}>
          <StateMark level={health.level} />
        </span>
        <span className={styles.label}>{title}</span>
        <span className={styles.detail}>{detail(health)}</span>
      </button>
    </Hint>
  );
}
