import { IconBook, IconKeyboard, IconLogin, IconLogout, IconMenu2, IconSettings, IconSparkles } from "@tabler/icons-react";
import { useRef } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useUIStore } from "@/stores/uiStore";
import { useOpenCopilotForPage } from "@/hooks/useOpenCopilotForPage";
import { logoutDestination, useAuthStore, useIsVisitor } from "@/stores/authStore";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useLoadingBar } from "@/hooks/useLoadingBar";
import { HeaderSearch } from "./HeaderSearch";
import { BrandButton } from "./BrandButton";
import { DropdownItem, ToolbarDropdown } from "./ToolbarDropdown";
import { Hint } from "./primitives";
import styles from "./AppHeader.module.css";
import { confirmDialog } from "@/utils/dialog";

const DOCS_ICON = (
  <IconBook size={14} stroke={1.75} aria-hidden />
);

const SHORTCUTS_ICON = (
  <IconKeyboard size={14} stroke={1.75} aria-hidden />
);

const SETTINGS_ICON = (
  <IconSettings size={14} stroke={1.75} aria-hidden />
);

const LOGOUT_ICON = (
  <IconLogout size={14} stroke={1.75} aria-hidden />
);

interface AppHeaderProps {
  onShowShortcuts: () => void;
}

export function AppHeader({ onShowShortcuts }: AppHeaderProps) {
  const isMobile = useIsMobile();
  const sidebarCollapsed = useUIStore((s) => s.sidebarCollapsed);
  const toggleSidebar = useUIStore((s) => s.toggleSidebar);
  const copilotOpen = useUIStore((s) => s.copilotOpen);
  const copilotCollapsed = useUIStore((s) => s.copilotCollapsed);
  const setSettingsNavCollapsed = useUIStore((s) => s.setSettingsNavCollapsed);
  const isMac = typeof navigator !== "undefined" && /Mac|iP(hone|ad|od)/.test(navigator.platform);
  const logout = useAuthStore((s) => s.logout);
  const user = useAuthStore((s) => s.user);
  const initials = (user?.username ?? "?").slice(0, 2).toUpperCase();
  const navigate = useNavigate();
  const location = useLocation();
  const isVisitor = useIsVisitor();
  const searchInputRef = useRef<HTMLInputElement>(null);
  const loadingBar = useLoadingBar();

  // Desktop: once open, this button only expands/collapses the panel and never closes it (the panel's own "×" is the only full close). Mobile has no collapsed rail, so there it is a plain open/close toggle. Opening it with no conversation under way pins the copilot to the article, entity profile or campaign on screen; an ongoing conversation is reopened as it was.
  const handleCopilotClick = useOpenCopilotForPage(isMobile);
  const copilotLabel = isMobile
    ? copilotOpen
      ? "Close copilot"
      : "Open copilot"
    : !copilotOpen
      ? "Open copilot"
      : copilotCollapsed
        ? "Expand copilot"
        : "Collapse copilot";

  return (
    <header className={styles.header} data-loading={loadingBar}>
      {isMobile && (
        <button
          className={styles.mobileMenuBtn}
          onClick={toggleSidebar}
          aria-label={sidebarCollapsed ? "Open menu" : "Close menu"}
        >
          <IconMenu2 size={18} stroke={1.75} aria-hidden />
        </button>
      )}
      {!isMobile && <BrandButton />}
      {/* The app's only search input, on every route and every breakpoint (visitors get a spacer instead). The mobile workbench does not hide it behind a full-screen search overlay of its own, because that overlay ran a second, weaker search engine. */}
      {isVisitor ? <div className={styles.visitorSpacer} /> : <HeaderSearch inputRef={searchInputRef} />}
      <div className={styles.actions}>
        {!isVisitor && (
        <Hint
          title="Copilot"
          body="Ask about whatever is on screen. A new conversation starts with the article, entity or campaign you are on; in one already under way, use Add this page. It can search your feeds, pivot between entities and draft detection rules."
          aside={<><kbd>{isMac ? "⌘⇧K" : "Ctrl ⇧ K"}</kbd></>}
          align="end"
        >
          <button
            className={styles.copilotBtn}
            onClick={handleCopilotClick}
            aria-label={copilotLabel}
          >
            <span className={styles.copilotStar} aria-hidden="true"><IconSparkles size={14} stroke={1.75} aria-hidden /></span>
            {!isMobile && <span className={styles.copilotLabel}>Copilot</span>}
          </button>
        </Hint>
        )}
        {/* Visitors have no account, so they keep Documentation and Shortcuts as plain icons. */}
        {!isMobile && isVisitor && (
          <>
            <Hint
              title="Documentation"
              body="Guides for every part of IntelFeed, with a copilot that answers from them."
              align="end"
            >
              <button className={styles.iconBtn} onClick={() => navigate("/documentation")} aria-label="Documentation">
                {DOCS_ICON}
              </button>
            </Hint>
            <Hint
              title="Keyboard shortcuts"
              body="Every shortcut for reading, triage and navigation."
              aside={<>Press <kbd>?</kbd> from anywhere.</>}
              align="end"
            >
              <button className={styles.iconBtn} onClick={onShowShortcuts} aria-label="Keyboard shortcuts">
                {SHORTCUTS_ICON}
              </button>
            </Hint>
          </>
        )}
        {isVisitor && (
          <button
            className={styles.signInBtn}
            onClick={() => navigate("/login", { state: { from: location.pathname + location.search } })}
          >
            <IconLogin size={13} stroke={1.75} aria-hidden />
            Sign in
          </button>
        )}
        {/* Everything about the account and help lives in one menu, so the bar holds only the controls people click all day. Log out is last, below a divider, and still asks to confirm. Phones reach these from the sidebar instead. */}
        {!isMobile && !isVisitor && (
          <ToolbarDropdown
            label="Account menu"
            triggerClassName={styles.avatarBtn}
            trigger={<span className={styles.avatar} aria-hidden="true">{initials}</span>}
          >
            <div className={styles.menuHeader}>
              <b>{user?.username}</b>
              {user?.role && <span className={styles.menuRole}>{user.role}</span>}
            </div>
            <div className={styles.menuSep} />
            <DropdownItem icon={DOCS_ICON} label="Documentation" onClick={() => navigate("/documentation")} />
            <DropdownItem icon={SHORTCUTS_ICON} label="Keyboard shortcuts" shortcut="?" onClick={onShowShortcuts} />
            <DropdownItem
              icon={SETTINGS_ICON}
              label="Settings"
              onClick={() => {
                // Clicking the sidebar's engine status collapses the settings nav; Settings always expands it again.
                setSettingsNavCollapsed(false);
                navigate("/settings");
              }}
            />
            <div className={styles.menuSep} />
            <DropdownItem
              icon={LOGOUT_ICON}
              label="Log out"
              onClick={async () => {
                // Asks for confirmation not because logging out loses data, but because undoing a stray click means signing in again.
                if (
                  !(await confirmDialog({
                    title: "Log out?",
                    message: "You will need to sign in again.",
                    confirmLabel: "Log out",
                  }))
                )
                  return;
                const destination = logoutDestination();
                logout();
                window.location.assign(destination);
              }}
            />
          </ToolbarDropdown>
        )}
      </div>
    </header>
  );
}
