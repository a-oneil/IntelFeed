/** The panel-sized entity profile, shared by the app's side panel and the article reader's Intel tab. */
import { IconArrowUpRight } from "@tabler/icons-react";
import { lazy, Suspense } from "react";
import type { ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { entityProfilePath } from "@/components/entityProfile/entityProfileConfig";
import type { EntityType } from "@/stores/intelStore";
import { wantsNewTab } from "./entityOpen";
import profileStyles from "@/components/entityProfile/entityProfile.module.css";
import styles from "./AppSidePanel.module.css";

// Loaded on first use, so the profile page and its graph code stay out of the main bundle.
const EntityProfileView = lazy(() =>
  import("@/pages/EntityProfilePage").then((m) => ({ default: m.EntityProfileView })),
);

/** "Open full profile": a real link, so ⌘/Ctrl-click and middle-click open the page in a new tab. A plain click goes to the page and calls `onLeave` (the panel closes). */
export function OpenFullProfileButton({ type, id, onLeave }: { type: EntityType; id: string; onLeave?: () => void }) {
  const navigate = useNavigate();
  const href = entityProfilePath(type, id);
  return (
    <a
      className={`${profileStyles.primaryBtn} ${styles.fullProfileBtn}`}
      href={href}
      onClick={(e) => {
        if (wantsNewTab(e)) return;
        e.preventDefault();
        onLeave?.();
        navigate(href);
      }}
    >
      Open full profile
      <IconArrowUpRight size={13} stroke={1.75} aria-hidden />
    </a>
  );
}

export function PanelProfile({
  type,
  id,
  onClose,
  leading,
}: {
  type: EntityType;
  id: string;
  onClose: () => void;
  /** The panel's own controls (close X, Back), shown at the profile's top left. */
  leading?: ReactNode;
}) {
  return (
    <Suspense fallback={null}>
      <EntityProfileView
        // Keyed so tab and section state never carries from one entity to the next.
        key={`${type}:${id}`}
        type={type}
        id={id}
        variant="panel"
        onClose={onClose}
        leading={leading}
        headerExtra={<OpenFullProfileButton type={type} id={id} onLeave={onClose} />}
      />
    </Suspense>
  );
}
