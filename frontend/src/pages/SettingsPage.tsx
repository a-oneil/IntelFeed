import { IconBook, IconChevronRight } from "@tabler/icons-react";
import { useState, useRef, useCallback, useEffect, useMemo } from "react";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import { useAuthStore } from "@/stores/authStore";
import { useUIStore, type ReadAloudEngine, type ReaderEntityUnderline } from "@/stores/uiStore";
import { useAppSidebarAutoCollapse } from "@/hooks/useAppSidebarAutoCollapse";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { useUpdateProfile, useChangePassword } from "@/hooks/useAuth";
import { QUERY_LANGUAGES } from "@/utils/queryLanguage";
import {
  READING_DEFAULTS,
  readingPrefs,
  saveReadingPrefs,
  useReadingPrefs,
  type ReaderFontSize,
  type ReaderLineHeight,
  type ReaderMaxWidth,
  type ReadingPrefs,
} from "@/hooks/useReadingPrefs";
import { FONT_DEFAULTS, ROLE_FONTS, fontLabel, fontStack, type FontRole } from "@/utils/fonts";
import { useSaveOnboardingProgress } from "@/hooks/useOnboarding";
import { useExternalLinkSettings } from "@/hooks/useExternalLinkSettings";
import { BUILT_IN_TRUSTED_DOMAINS, type ExternalLinkMode } from "@/utils/externalLinks";
import { useUsers, useUpdateUser, useDeleteUser, useImpersonateUser } from "@/hooks/useUsers";
import { useApiTokens, useCreateApiToken, useRevokeApiToken } from "@/hooks/useApiTokens";
import { useAutomationLogs, useClearAutomationLogs } from "@/hooks/useAutomation";
import { formatDate } from "@/utils/formatDate";
import { toast } from "sonner";
import api from "@/api/client";
import AISettings from "@/components/AISettings";
import { ENGINE_ICON_PATH, ENGINE_ICON_VIEWBOX } from "@/components/EngineStatusButton";
import { TagManager } from "@/components/TagManager";
import SystemSettings from "@/components/SystemSettings";
import { TestEmailRow } from "@/components/TestEmailRow";
import { GeminiKeyLinkRow, TestVoiceRow } from "@/components/TestVoiceRow";
import { EngineSection } from "@/components/engine/EngineSection";
import ThemeSwitcher from "@/components/ThemeSwitcher";
import { FeedsImportPanel } from "@/components/FeedsImportPanel";
import { MyRadarCard } from "@/components/MyRadarCard";
import { MyAISection } from "@/components/MyAISection";
import type { JobRunRow } from "@/hooks/useEngine";
import type { ApiToken } from "@/api/types";
import styles from "./SettingsPage.module.css";
import { Chip, MobileNavSheet, RailToggle, Select } from "@/components/primitives";
import { ResizeHandle } from "@/components/ResizeHandle";
import { useRailWidth } from "@/hooks/useRailWidth";
import { useCollapsiblePane } from "@/hooks/usePaneMotion";
import { confirmDialog } from "@/utils/dialog";

/* Chip tints for automation-log statuses. These are status categories, not entity types, so they stay literals (see the --entity-* aliasing rule). */
const AL_STATUS_TINT: Record<string, string | undefined> = {
  success: "#22c55e",
  error: "#ef4444",
};

type SettingsSection =
  | "account"
  | "appearance"
  | "myai"
  | "feeds"
  | "reading"
  | "ai"
  | "engine"
  | "system"
  | "logs"
  | "users"
  | "telegram"
  | "tags"
  | "skill";

type NavItem = { key: SettingsSection; label: string; icon: string; iconViewBox?: string; adminOnly?: boolean; keywords?: string[] };

// Grouped rather than flat: seven of the thirteen sections are admin-only, so a flat list would show non-admins six items with unexplained gaps in the order. With admin work in its own group, the list still reads as deliberate groups when those items are filtered out. Items are alphabetical within each group because there is no meaningful priority order between them.
const NAV_GROUPS: { group: string; items: NavItem[] }[] = [
  {
    group: "You",
    items: [
      { key: "account", keywords: ["password", "username", "profile", "security"],  label: "Account", icon: "M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8z" },
      { key: "appearance", keywords: ["theme", "dark mode", "light mode", "colors", "density", "font"],  label: "Appearance", icon: "M12 2.69l5.66 5.66a8 8 0 1 1-11.31 0L12 2.69z" },
      { key: "myai", keywords: ["api key", "personal key", "own key", "byo", "openrouter", "ollama", "spend", "cap", "fallback", "routes"],  label: "My AI", icon: "M12 2a2 2 0 0 1 2 2c0 .74-.4 1.39-1 1.73V7h1a7 7 0 0 1 7 7h1a1 1 0 0 1 1 1v3a1 1 0 0 1-1 1h-1.07A7 7 0 0 1 14 23h-4a7 7 0 0 1-6.93-4H2a1 1 0 0 1-1-1v-3a1 1 0 0 1 1-1h1a7 7 0 0 1 7-7h1V5.73c-.6-.34-1-.99-1-1.73a2 2 0 0 1 2-2zM9 17a1 1 0 1 0 0-2 1 1 0 0 0 0 2zm6 0a1 1 0 1 0 0-2 1 1 0 0 0 0 2z" },
      { key: "reading", keywords: ["typography", "font", "underline", "highlight", "fonts", "typeface", "monospace", "serif", "font size", "read aloud", "voice", "tts", "auto-read", "mark read", "view mode", "summaries", "translation"],  label: "Reading", icon: "M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2zM22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z" },
      { key: "tags", keywords: ["labels", "organize", "tag colors"],  label: "Tags", icon: "M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82zM7 7h.01" },
    ],
  },
  {
    group: "Connect",
    items: [
      { key: "skill", keywords: ["cli", "api access", "token", "claude"],  label: "Claude Code Skill", icon: "M4 17l6-6-6-6M12 19h8" },
      { key: "feeds", keywords: ["opml", "export", "backup", "add feed", "categories", "fetch", "subscriptions", "ingest"],  label: "Feeds & Export", icon: "M4 11a9 9 0 0 1 9 9M4 4a16 16 0 0 1 16 16M5 20a1 1 0 1 0 0-2 1 1 0 0 0 0 2z", adminOnly: true },
      { key: "telegram", keywords: ["channels", "listener", "session", "api id"],  label: "Telegram", icon: "M21 4L2 11l6 3 2 7 4-5 6 4 1-16z", adminOnly: true },
    ],
  },
  {
    group: "Administration",
    items: [
      { key: "ai", keywords: ["provider", "ollama", "openai", "model", "prompts", "tasks", "copilot", "cost", "budget", "embeddings", "embedding model"],  label: "AI Configuration", icon: "M12 2a2 2 0 0 1 2 2c0 .74-.4 1.39-1 1.73V7h1a7 7 0 0 1 7 7h1a1 1 0 0 1 1 1v3a1 1 0 0 1-1 1h-1.07A7 7 0 0 1 14 23h-4a7 7 0 0 1-6.93-4H2a1 1 0 0 1-1-1v-3a1 1 0 0 1 1-1h1a7 7 0 0 1 7-7h1V5.73c-.6-.34-1-.99-1-1.73a2 2 0 0 1 2-2zM9 17a1 1 0 1 0 0-2 1 1 0 0 0 0 2zm6 0a1 1 0 1 0 0-2 1 1 0 0 0 0 2z", adminOnly: true },
      { key: "engine", keywords: ["pipeline", "ingest", "stages", "autolinking", "extraction", "enrichment", "feed health", "jobs", "schedules", "plans", "maintenance", "console", "thresholds", "api keys", "rate limit", "signal engine", "story threads", "ranking"],  label: "Engine", icon: ENGINE_ICON_PATH, iconViewBox: ENGINE_ICON_VIEWBOX, adminOnly: true },
      { key: "logs", keywords: ["audit", "errors", "activity", "history"],  label: "Logs", icon: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M16 13H8M16 17H8M10 9H8", adminOnly: true },
      { key: "system", keywords: ["email", "smtp", "mail", "monitoring", "sentry", "maintenance", "search index", "reindex"],  label: "System", icon: "M5 12h14M12 5l7 7-7 7", adminOnly: true },
      { key: "users", keywords: ["accounts", "admin", "roles", "invite", "registration", "permissions"],  label: "Users", icon: "M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M9 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75", adminOnly: true },
    ],
  },
];

// Flat view of the same items — used to validate the ?section= deep link.
const NAV_ITEMS: NavItem[] = NAV_GROUPS.flatMap((g) => g.items);

export function SettingsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [activeSection, setActiveSection] = useState<SettingsSection>("account");
  // Each section is its own URL, so Back from a page a section links to returns to that section, and Back steps through the sections visited.
  const openSection = (key: SettingsSection) => {
    setActiveSection(key);
    if (searchParams.get("section") !== key) setSearchParams({ section: key });
  };
  const user = useAuthStore((s) => s.user);
  const isAdmin = user?.role === "admin";
  const navCollapsedState = useUIStore((s) => s.settingsNavCollapsed);
  const toggleSettingsNav = useUIStore((s) => s.toggleSettingsNav);
  const navRail = useRailWidth("settings-nav", { default: 220, min: 170, max: 420 });
  // Settings has its own nav rail; the app sidebar folds away beside it.
  useAppSidebarAutoCollapse();
  const isMobile = useIsMobile();
  // The menu eases open and shut from its rail, like every collapsible pane (useCollapsiblePane).
  const navPane = useCollapsiblePane<HTMLElement>(navCollapsedState, !isMobile);
  const navCollapsed = navPane.collapsed;
  const navPx = navPane.nudgeWidth(navRail.width);

  // location.key changes on every navigation, even to the same URL, so clicking the header gear while already on /settings re-runs this effect.
  const locationKey = useLocation().key;
  useEffect(() => {
    let section = searchParams.get("section");
    // A bare /settings (the header gear) lands on the first section.
    if (!section) {
      setActiveSection("account");
      return;
    }
    // Legacy deep links: these sections are part of Engine. EngineSection maps the old section id onto the matching console state, so the query string is left untouched here.
    if (
      section === "schedules" ||
      section === "enrichment" ||
      section === "feed-health" ||
      section === "workbench"
    ) {
      section = "engine";
    }
    // Validate against the items this user can see, so a deep link to an admin-only section falls back to the default instead of a blank pane.
    const item = section ? NAV_ITEMS.find((n) => n.key === section) : undefined;
    if (item && (!item.adminOnly || isAdmin)) {
      setActiveSection(item.key);
    }
  }, [searchParams, isAdmin, locationKey]);

  // Drop admin-only items, then drop any group left empty by that filter.
  const visibleGroups = NAV_GROUPS
    .map((g) => ({ ...g, items: g.items.filter((i) => !i.adminOnly || isAdmin) }))
    .filter((g) => g.items.length > 0);

  // A setting can live in any of up to thirteen sections, so a filter box (same pattern as the docs sidebar) narrows the nav by section name or by the setting keywords each section covers.
  const [navFilter, setNavFilter] = useState("");
  const q = navFilter.trim().toLowerCase();
  const matchedKeyword = (item: NavItem): string | null => {
    if (!q) return null;
    if (item.label.toLowerCase().includes(q)) return null; // label match needs no hint
    return item.keywords?.find((k) => k.includes(q) || q.includes(k)) ?? null;
  };
  const itemMatches = (item: NavItem) =>
    !q || item.label.toLowerCase().includes(q) || !!matchedKeyword(item);
  const filteredGroups = visibleGroups
    .map((g) => ({ ...g, items: g.items.filter(itemMatches) }))
    .filter((g) => g.items.length > 0);

  // The nav is identical on both breakpoints; only its container differs: a resizable column on desktop, and on mobile a slide-over sheet behind a one-row trigger, because laid out inline it took up the whole viewport.
  const activeLabel =
    visibleGroups.flatMap((g) => g.items).find((i) => i.key === activeSection)?.label ?? "Settings";

  // The nav footer has a single link, to the documentation. The API references (Swagger, ReDoc) are on the documentation landing page, which the header also links to on every route.
  const navSearch = (
    <input
      className={styles.navSearch}
      type="search"
      value={navFilter}
      onChange={(e) => setNavFilter(e.target.value)}
      placeholder="Search settings…"
      aria-label="Search settings"
    />
  );

  const navFooter = (
      <div className={styles.navFooter}>
        <Link to="/documentation" className={styles.navFooterLink}>
          <IconBook stroke={1.75} className={styles.navIcon} aria-hidden />
          <span>Documentation</span>
        </Link>
      </div>
  );

  const navContent = (
    <>
      {navSearch}
      {filteredGroups.map((group) => (
        <div key={group.group} className={styles.navGroup}>
          <h2 className={styles.navGroupLabel}>{group.group}</h2>
          <ul className={styles.navList}>
            {group.items.map((item) => (
              <li key={item.key}>
                <button
                  className={`${styles.navItem} ${activeSection === item.key ? styles.navItemActive : ""}`}
                  onClick={() => openSection(item.key)}
                >
                  <svg className={styles.navIcon} viewBox={item.iconViewBox ?? "0 0 24 24"} fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
                    <path d={item.icon} />
                  </svg>
                  <span>{item.label}</span>
                  {matchedKeyword(item) && (
                    <span className={styles.navMatchHint}>{matchedKeyword(item)}</span>
                  )}
                </button>
              </li>
            ))}
          </ul>
        </div>
      ))}
      {q && filteredGroups.length === 0 && (
        <p className={styles.navNoMatch}>
          No settings match &ldquo;{navFilter.trim()}&rdquo;. The{" "}
          <Link to="/documentation">documentation</Link> may cover it.
        </p>
      )}
      {/* On a phone the sheet is the only place the nav footer appears, so without it the documentation link would be unreachable there. */}
      {navFooter}
    </>
  );

  const sectionContent = (
    <>
      {activeSection === "account" && <AccountSection />}
      {activeSection === "appearance" && <AppearanceSection />}
      {activeSection === "myai" && <MyAISection />}
      {activeSection === "feeds" && isAdmin && <FeedsSection />}
      {activeSection === "reading" && <ReadingSection />}
      {activeSection === "tags" && <TagsSection />}
      {activeSection === "ai" && isAdmin && <AISection />}
      {activeSection === "engine" && isAdmin && <EngineHost />}
      {activeSection === "system" && isAdmin && <SystemSection />}
      {activeSection === "logs" && isAdmin && <LogsSection />}
      {activeSection === "users" && isAdmin && <UsersSection />}
      {activeSection === "telegram" && isAdmin && <TelegramSection />}
      {activeSection === "skill" && <SkillSection />}
    </>
  );

  if (isMobile) {
    return (
      <div className={styles.layout}>
        <MobileNavSheet title="Settings" current={activeLabel}>
          {navContent}
        </MobileNavSheet>
        <main className={`${styles.content} ${styles.contentFluid}`}>{sectionContent}</main>
      </div>
    );
  }

  return (
    <div className={styles.layout}>
      <nav
        ref={navPane.ref}
        className={`${styles.nav} ${navCollapsed ? styles.navCollapsed : ""}`}
        style={navCollapsed ? undefined : { ...navRail.style, width: navPx, minWidth: navPx }}
      >
        {navSearch}
        {filteredGroups.map((group) => (
          <div key={group.group} className={styles.navGroup}>
            <h2 className={styles.navGroupLabel}>{group.group}</h2>
            <ul className={styles.navList}>
              {group.items.map((item) => (
                <li key={item.key}>
                  <button
                    className={`${styles.navItem} ${activeSection === item.key ? styles.navItemActive : ""}`}
                    onClick={() => openSection(item.key)}
                  >
                    <svg className={styles.navIcon} viewBox={item.iconViewBox ?? "0 0 24 24"} fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
                      <path d={item.icon} />
                    </svg>
                    <span>{item.label}</span>
                    {matchedKeyword(item) && (
                      <span className={styles.navMatchHint}>{matchedKeyword(item)}</span>
                    )}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ))}
        {q && filteredGroups.length === 0 && (
          <p className={styles.navNoMatch}>
            No settings match &ldquo;{navFilter.trim()}&rdquo;. The{" "}
            <Link to="/documentation">documentation</Link> may cover it.
          </p>
        )}
        {navFooter}
      </nav>
      {!navCollapsed && (
        <ResizeHandle label="settings menu" {...navRail.handleProps} />
      )}
      <RailToggle
        side="left"
        collapsed={navCollapsed}
        onToggle={toggleSettingsNav}
        label="settings menu"
        {...navPane.railHover}
      />
      <main className={`${styles.content} ${navCollapsed ? styles.contentFluid : ""}`}>
        {sectionContent}
      </main>
    </div>
  );
}

/* ─── Tags ────────────────────────────────────────────── */

function TagsSection() {
  return (
    <div className={styles.sectionContent}>
      <h2 className={styles.sectionTitle}>Tags</h2>
      <p className={styles.sectionDesc}>
        Rename, recolor, merge, or delete tags across every article at once.
      </p>

      <TagManager />
    </div>
  );
}

/* ─── Account ─────────────────────────────────────────── */

function AccountSection() {
  const user = useAuthStore((s) => s.user);
  const replayOnboarding = useSaveOnboardingProgress();
  const tourState = user?.settings as
    | { onboarding_completed?: boolean; onboarding_step?: string | null }
    | undefined;
  const canResumeTour = !tourState?.onboarding_completed && !!tourState?.onboarding_step;
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [passwordMsg, setPasswordMsg] = useState<string | null>(null);
  const changePassword = useChangePassword();

  const handlePasswordChange = async () => {
    if (!currentPassword || !newPassword) return;
    try {
      setPasswordMsg(null);
      await changePassword.mutateAsync({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      setPasswordMsg("Password changed successfully");
    } catch (err) {
      setPasswordMsg(extractErrorMsg(err));
    }
  };

  return (
    <div className={styles.sectionContent}>
      <h2 className={styles.sectionTitle}>Account</h2>
      <p className={styles.sectionDesc}>Your profile details and password.</p>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>Profile</h3>
        <div className={styles.fieldGroup}>
          <div className={styles.field}>
            <label className={styles.label}>Username</label>
            <span className={styles.staticValue}>{user?.username}</span>
          </div>
          <div className={styles.field}>
            <label className={styles.label}>Role</label>
            <span className={styles.staticValue}>
              <Chip className={styles.badge}>{user?.role}</Chip>
            </span>
          </div>
          <div className={styles.field}>
            <label className={styles.label}>Member since</label>
            <span className={styles.staticValue}>
              {user?.created_at
                ? new Date(user.created_at).toLocaleDateString(undefined, {
                    year: "numeric",
                    month: "long",
                    day: "numeric",
                  })
                : "—"}
            </span>
          </div>
        </div>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>Getting started</h3>
        <p className={styles.sectionDesc}>
          {canResumeTour
            ? "You closed the tour partway through. Pick it up where you left off, or start it again from the beginning."
            : "Replay the setup and usage tour from the beginning. It covers the reading loop, the Priority sort, entities and search. Admins also see what this instance still needs."}
        </p>
        <div className={styles.cardActions}>
          {canResumeTour && (
            <button
              // Clearing the deferral reopens the wizard on the saved step; the step itself is left alone. A new run id remounts the wizard in case it is still mounted but dismissed on this page.
              onClick={() =>
                replayOnboarding.mutate({
                  onboarding_deferred_at: null,
                  onboarding_run_id: crypto.randomUUID(),
                })
              }
              disabled={replayOnboarding.isPending}
              className={styles.btnSecondary}
            >
              {replayOnboarding.isPending ? "Opening…" : "Resume the tour"}
            </button>
          )}
          <button
            onClick={() =>
              replayOnboarding.mutate({
                onboarding_completed: false,
                onboarding_step: null,
                onboarding_deferred_at: null,
                onboarding_run_id: crypto.randomUUID(),
              })
            }
            disabled={replayOnboarding.isPending}
            className={styles.btnSecondary}
          >
            {replayOnboarding.isPending ? "Starting…" : "Replay from the start"}
          </button>
        </div>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>Change Password</h3>
        <div className={styles.fieldGroup}>
          <div className={styles.field}>
            <label className={styles.label}>Current Password</label>
            <input
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className={styles.input}
              placeholder="Enter current password"
            />
          </div>
          <div className={styles.field}>
            <label className={styles.label}>New Password</label>
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className={styles.input}
              placeholder="Enter new password"
            />
          </div>
        </div>
        <div className={styles.cardActions}>
          <button
            onClick={handlePasswordChange}
            disabled={changePassword.isPending || !currentPassword || !newPassword}
            className={styles.btnPrimary}
          >
            {changePassword.isPending ? "Changing..." : "Change Password"}
          </button>
          {passwordMsg && (
            <span className={passwordMsg === "Password changed successfully" ? styles.successMsg : styles.confirmText}>
              {passwordMsg}
            </span>
          )}
        </div>
      </div>

      <ApiTokensCard />
    </div>
  );
}

/* ─── API tokens ──────────────────────────────────────── */

const TOKEN_SCOPES: { key: string; label: string; hint: string }[] = [
  { key: "api:read", label: "Read the API", hint: "GET requests on every route your account can read." },
  { key: "api:write", label: "Write to the API", hint: "Requests that create, change or delete data." },
  { key: "events:read", label: "Read the event stream", hint: "The resumable stream at /api/events/stream." },
  { key: "ai:run", label: "Run AI prompts", hint: "Queue prompt runs through /api/ai/runs." },
  {
    key: "tools:execute",
    label: "Run registry tools",
    hint: "Tools at /api/tools/execute. Tools that change data also need the write scope.",
  },
];

function ApiTokensCard() {
  const { data: tokens, isLoading } = useApiTokens();
  const createToken = useCreateApiToken();
  const revokeToken = useRevokeApiToken();
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>(["api:read"]);
  const [minted, setMinted] = useState<{ name: string; token: string } | null>(null);

  const toggleScope = (key: string) =>
    setScopes((prev) => (prev.includes(key) ? prev.filter((s) => s !== key) : [...prev, key]));

  const handleCreate = async () => {
    try {
      const created = await createToken.mutateAsync({ name: name.trim(), scopes });
      setMinted({ name: created.name, token: created.token });
      setName("");
    } catch (err) {
      toast.error(extractErrorMsg(err));
    }
  };

  const handleRevoke = async (token: ApiToken) => {
    const ok = await confirmDialog({
      title: "Revoke token",
      message: `Revoke "${token.name}"? Anything still using it stops working at once.`,
      confirmLabel: "Revoke",
    });
    if (!ok) return;
    try {
      await revokeToken.mutateAsync(token.id);
    } catch (err) {
      toast.error(extractErrorMsg(err));
    }
  };

  const active = (tokens ?? []).filter((t) => !t.revoked_at);

  return (
    <div className={styles.card}>
      <h3 className={styles.cardTitle}>API tokens</h3>
      <p className={styles.sectionDesc}>
        Long-lived keys for scripts and services. A token signs in as your account, limited to the scopes you pick.
      </p>

      {minted && (
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>{minted.name}</span>
            <span className={styles.settingHint}>Copy this token now. It is not shown again.</span>
            <div className={styles.codeBlock}>
              <code>{minted.token}</code>
            </div>
          </div>
          <div className={styles.cardActions}>
            <button
              className={styles.btnSecondary}
              onClick={() => {
                navigator.clipboard.writeText(minted.token);
                toast.success("Token copied");
              }}
            >
              Copy
            </button>
            <button className={styles.btnSecondary} onClick={() => setMinted(null)}>
              Done
            </button>
          </div>
        </div>
      )}

      {!isLoading && active.length > 0 && (
        <div>
          {active.map((t) => (
            <div key={t.id} className={styles.settingRow}>
              <div className={styles.settingInfo}>
                <span className={styles.settingLabel}>
                  {t.name}{" "}
                  {t.scopes.map((s) => (
                    <Chip key={s} size="sm" tone="quiet">
                      {s}
                    </Chip>
                  ))}
                </span>
                <span className={styles.settingHint}>
                  <code>{t.prefix}…</code> · created {formatDate(t.created_at)} · last used{" "}
                  {t.last_used_at ? formatDate(t.last_used_at) : "never"}
                  {t.expires_at ? ` · expires ${formatDate(t.expires_at)}` : ""}
                </span>
              </div>
              <button className={styles.btnDanger} onClick={() => handleRevoke(t)} disabled={revokeToken.isPending}>
                Revoke
              </button>
            </div>
          ))}
        </div>
      )}

      <div className={styles.fieldGroup}>
        <div className={styles.field}>
          <label className={styles.label}>Token name</label>
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className={styles.input}
            placeholder="What will use this token?"
            maxLength={100}
          />
        </div>
      </div>
      {TOKEN_SCOPES.map((s) => (
        <div key={s.key} className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>{s.label}</span>
            <span className={styles.settingHint}>{s.hint}</span>
          </div>
          <label className={styles.toggle}>
            <input type="checkbox" checked={scopes.includes(s.key)} onChange={() => toggleScope(s.key)} />
            <span className={styles.toggleSlider} />
          </label>
        </div>
      ))}
      <div className={styles.cardActions}>
        <button
          className={styles.btnPrimary}
          onClick={handleCreate}
          disabled={createToken.isPending || !name.trim() || scopes.length === 0}
        >
          {createToken.isPending ? "Creating…" : "Create token"}
        </button>
      </div>
    </div>
  );
}

/* ─── Appearance ──────────────────────────────────────── */

function AppearanceSection() {
  return (
    <div className={styles.sectionContent}>
      <h2 className={styles.sectionTitle}>Appearance</h2>
      <p className={styles.sectionDesc}>Choose a theme or edit your own.</p>

      <div className={styles.card}>
        <ThemeSwitcher />
      </div>
    </div>
  );
}

/* ─── Reading Preferences ─────────────────────────────── */

function ReadingSection() {
  const user = useAuthStore((s) => s.user);
  const updateProfile = useUpdateProfile();
  const [saveMsg, setSaveMsg] = useState<string | null>(null);

  // Account preferences layered over the shipped defaults (hooks/useReadingPrefs). useReadingPrefsSync pushes the four list toggles into this browser's UI store once the profile saves.
  const prefs = readingPrefs(user?.settings as Record<string, unknown> | undefined);

  const updateSetting = async (key: keyof ReadingPrefs, value: unknown) => {
    try {
      setSaveMsg(null);
      const newSettings = { ...(user?.settings || {}), [key]: value };
      await updateProfile.mutateAsync({ settings: newSettings });
      setSaveMsg("Saved");
      setTimeout(() => setSaveMsg(null), 2000);
    } catch {
      setSaveMsg("Failed to save");
    }
  };

  return (
    <div className={styles.sectionContent}>
      <h2 className={styles.sectionTitle}>Reading</h2>
      <p className={styles.sectionDesc}>
        Reader typography, view mode, mark-as-read behavior, summaries, translation and read-aloud voice.
        {saveMsg && <span className={styles.autoSaveIndicator}>{saveMsg}</span>}
      </p>

      <MyRadarCard />

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>Display</h3>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>Default view</span>
            <span className={styles.settingHint}>
              What a feed opens on. The list&apos;s Hide-read toggle changes it for this browser.
            </span>
          </div>
          <Select
            className={styles.select}
            value={prefs.default_view}
            onChange={(v) => updateSetting("default_view", v)}
          >
            <option value="all">All entries</option>
            <option value="unread">Unread only</option>
          </Select>
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>Preferred query language</span>
            <span className={styles.settingHint}>
              Used wherever IntelFeed writes queries or detection logic for you: hunt packs, default rule
              formats, the copilot and detection summaries.
            </span>
          </div>
          <Select
            className={styles.select}
            value={prefs.query_language}
            onChange={(v) => updateSetting("query_language", v)}
          >
            {QUERY_LANGUAGES.map((d) => (
              <option key={d.value} value={d.value}>
                {d.label}
              </option>
            ))}
          </Select>
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>Entries per page</span>
            <span className={styles.settingHint}>
              Number of entries to load at a time.
            </span>
          </div>
          <Select
            className={styles.select}
            value={prefs.entries_per_page}
            onChange={(v) => updateSetting("entries_per_page", Number(v))}
          >
            <option value={25}>25</option>
            <option value={50}>50</option>
            <option value={100}>100</option>
          </Select>
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>Default sort order</span>
            <span className={styles.settingHint}>
              Order of the feed list on load. The list&apos;s sort menu changes it for this browser.
            </span>
          </div>
          <Select
            className={styles.select}
            value={prefs.default_sort}
            onChange={(v) => updateSetting("default_sort", v)}
          >
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
          </Select>
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>Date format</span>
            <span className={styles.settingHint}>
              How timestamps are displayed throughout the app.
            </span>
          </div>
          <Select
            className={styles.select}
            value={prefs.date_format}
            onChange={(v) => updateSetting("date_format", v)}
          >
            <option value="relative">Relative (2 hours ago)</option>
            <option value="absolute">Absolute (Mar 11, 2026)</option>
            <option value="both">Both</option>
          </Select>
        </div>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>Behavior</h3>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>Open links in new tab</span>
            <span className={styles.settingHint}>
              Article links open in a new browser tab instead of navigating away.
            </span>
          </div>
          <label className={styles.toggle}>
            <input
              type="checkbox"
              checked={prefs.open_links_new_tab}
              onChange={(e) => updateSetting("open_links_new_tab", e.target.checked)}
            />
            <span className={styles.toggleSlider} />
          </label>
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>Mark read on scroll</span>
            <span className={styles.settingHint}>
              Automatically mark entries as read as you scroll past them.
            </span>
          </div>
          <label className={styles.toggle}>
            <input
              type="checkbox"
              checked={prefs.mark_read_on_scroll}
              onChange={(e) => updateSetting("mark_read_on_scroll", e.target.checked)}
            />
            <span className={styles.toggleSlider} />
          </label>
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>Show entry previews</span>
            <span className={styles.settingHint}>
              Display a content snippet below each entry title in the list.
            </span>
          </div>
          <label className={styles.toggle}>
            <input
              type="checkbox"
              checked={prefs.show_entry_preview}
              onChange={(e) => updateSetting("show_entry_preview", e.target.checked)}
            />
            <span className={styles.toggleSlider} />
          </label>
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>Compact view</span>
            <span className={styles.settingHint}>
              Reduce spacing for a denser entry list.
            </span>
          </div>
          <label className={styles.toggle}>
            <input
              type="checkbox"
              checked={prefs.compact_view}
              onChange={(e) => updateSetting("compact_view", e.target.checked)}
            />
            <span className={styles.toggleSlider} />
          </label>
        </div>

      </div>

      <ExternalLinksCard />

      <FontSettings />

      <ReaderTypographySettings />
    </div>
  );
}

function ExternalLinksCard() {
  const { mode, trustedHosts, saving, setMode, untrustHost } = useExternalLinkSettings();

  const run = async (action: () => Promise<unknown>) => {
    try {
      await action();
    } catch {
      toast.error("Couldn't save that setting");
    }
  };

  return (
    <div className={styles.card}>
      <h3 className={styles.cardTitle}>External links</h3>

      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <span className={styles.settingLabel}>Confirm before leaving IntelFeed</span>
          <span className={styles.settingHint}>
            Shows where a link really goes before you follow it, and warns when the link text
            names a different site. Feed articles and generated summaries can contain
            untrusted links, so they are the default scope.
          </span>
        </div>
        <Select
          className={styles.select}
          value={mode}
          disabled={saving}
          aria-label="Confirm before leaving IntelFeed"
          onChange={(v) => run(() => setMode(v as ExternalLinkMode))}
        >
          <option value="article">Articles and summaries</option>
          <option value="all">All external links</option>
          <option value="off">Off</option>
        </Select>
      </div>

      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <span className={styles.settingLabel}>Trusted sites</span>
          <span className={styles.settingHint}>
            Skipped: {BUILT_IN_TRUSTED_DOMAINS.join(", ")} (and their subdomains) and anything you
            add with &ldquo;Don&apos;t ask again&rdquo;. Every other outside link asks first.
            A link whose text names a different site is always confirmed.
          </span>
        </div>
      </div>

      {trustedHosts.length > 0 ? (
        <ul className={styles.trustedList}>
          {trustedHosts.map((host) => (
            <li key={host} className={styles.trustedItem}>
              <code>{host}</code>
              <button
                type="button"
                className={styles.trustedRemove}
                disabled={saving}
                aria-label={`Stop trusting ${host}`}
                onClick={() => run(() => untrustHost(host))}
              >
                Remove
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <span className={styles.settingHint}>You haven&apos;t added any trusted sites yet.</span>
      )}
    </div>
  );
}

const FONT_ROLE_ROWS: { role: FontRole; key: "font_interface" | "font_heading" | "font_reader" | "font_mono"; label: string; hint: string; sample: string }[] = [
  {
    role: "interface",
    key: "font_interface",
    label: "Interface",
    hint: "Lists, menus, buttons, forms and settings.",
    sample: "Mark all as read · Add feed · Unread only",
  },
  {
    role: "heading",
    key: "font_heading",
    label: "Headings",
    hint: "Card and panel titles. Page titles and small labels use the interface font.",
    sample: "Edge appliance exploitation",
  },
  {
    role: "reader",
    key: "font_reader",
    label: "Article text",
    hint: "The article body in the reader.",
    sample: "The actor chained two flaws to gain a foothold on the VPN gateway.",
  },
  {
    role: "mono",
    key: "font_mono",
    label: "Data and code",
    hint: "IDs, hashes, URLs, counts, dates, queries and rules.",
    sample: "CVE-2024-3400  T1190  9f86d081884c7d65",
  },
];

function FontSettings() {
  const prefs = useReadingPrefs();

  const save = (patch: Partial<ReadingPrefs>) => {
    saveReadingPrefs(patch).catch(() => toast.error("Couldn't save the font setting"));
  };

  return (
    <div className={styles.card}>
      <h3 className={styles.cardTitle}>Fonts</h3>

      {FONT_ROLE_ROWS.map((row) => (
        <div className={styles.settingRow} key={row.role}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>{row.label}</span>
            <span className={styles.settingHint}>{row.hint}</span>
            <span className={styles.fontSample} style={{ fontFamily: fontStack(prefs[row.key]) }}>
              {row.sample}
            </span>
          </div>
          <Select
            className={styles.select}
            value={prefs[row.key]}
            onChange={(v) => save({ [row.key]: v })}
            aria-label={`${row.label} font`}
          >
            {ROLE_FONTS[row.role].map((id) => (
              <option key={id} value={id}>
                {fontLabel(id)}
                {id === FONT_DEFAULTS[row.role] ? " (default)" : ""}
              </option>
            ))}
          </Select>
        </div>
      ))}

      <div className={styles.cardActions}>
        <button
          className={styles.btnSecondary}
          onClick={() =>
            save({
              font_interface: READING_DEFAULTS.font_interface,
              font_heading: READING_DEFAULTS.font_heading,
              font_reader: READING_DEFAULTS.font_reader,
              font_mono: READING_DEFAULTS.font_mono,
            })
          }
        >
          Reset fonts
        </button>
      </div>
    </div>
  );
}

function ReaderTypographySettings() {
  const prefs = useReadingPrefs();
  const highlightEntities = useUIStore((s) => s.readerHighlightEntities);
  const setHighlightEntities = useUIStore((s) => s.setReaderHighlightEntities);
  const entityUnderline = useUIStore((s) => s.readerEntityUnderline);
  const setEntityUnderline = useUIStore((s) => s.setReaderEntityUnderline);
  const readAloudEngine = useUIStore((s) => s.readAloudEngine);
  const setReadAloudEngine = useUIStore((s) => s.setReadAloudEngine);

  const save = (patch: Partial<ReadingPrefs>) => {
    saveReadingPrefs(patch).catch(() => toast.error("Couldn't save the reader setting"));
  };

  return (
    <div className={styles.card}>
      <h3 className={styles.cardTitle}>Reader Typography</h3>

      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <span className={styles.settingLabel}>Font size</span>
          <span className={styles.settingHint}>
            Text size in the article reader panel.
          </span>
        </div>
        <Select
          className={styles.select}
          value={prefs.reader_font_size}
          onChange={(v) => save({ reader_font_size: Number(v) as ReaderFontSize })}
        >
          <option value={13}>13px (small)</option>
          <option value={14}>14px</option>
          <option value={15}>15px (default)</option>
          <option value={16}>16px</option>
          <option value={18}>18px</option>
          <option value={20}>20px (large)</option>
        </Select>
      </div>

      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <span className={styles.settingLabel}>Line spacing</span>
          <span className={styles.settingHint}>
            Space between lines of text in articles.
          </span>
        </div>
        <Select
          className={styles.select}
          value={prefs.reader_line_height}
          onChange={(v) => save({ reader_line_height: Number(v) as ReaderLineHeight })}
        >
          <option value={1.4}>Tight (1.4)</option>
          <option value={1.6}>Normal (1.6)</option>
          <option value={1.7}>Relaxed (1.7, default)</option>
          <option value={1.8}>Loose (1.8)</option>
          <option value={2.0}>Double (2.0)</option>
        </Select>
      </div>

      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <span className={styles.settingLabel}>Content width</span>
          <span className={styles.settingHint}>
            Maximum width of article content for readability.
          </span>
        </div>
        <Select
          className={styles.select}
          value={prefs.reader_max_width}
          onChange={(v) => save({ reader_max_width: Number(v) as ReaderMaxWidth })}
        >
          <option value={600}>Narrow (600px)</option>
          <option value={720}>Medium (720px)</option>
          <option value={860}>Wide (860px)</option>
          <option value={1000}>Extra wide (1000px, default)</option>
          <option value={0}>Full width</option>
        </Select>
      </div>

      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <span className={styles.settingLabel}>Highlight entities</span>
          <span className={styles.settingHint}>
            Color known actors, malware, CVEs and other entities in article text.
          </span>
        </div>
        <label className={styles.toggle}>
          <input
            type="checkbox"
            checked={highlightEntities}
            onChange={(e) => setHighlightEntities(e.target.checked)}
          />
          <span className={styles.toggleSlider} />
        </label>
      </div>

      {highlightEntities && (
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <span className={styles.settingLabel}>Underline mentions</span>
            <span className={styles.settingHint}>
              Which highlighted mentions carry an underline. Hovering a mention shows its underline either way.
            </span>
          </div>
          <Select
            className={styles.select}
            value={entityUnderline}
            onChange={(v) => setEntityUnderline(v as ReaderEntityUnderline)}
            aria-label="Underline mentions"
          >
            <option value="first">First mention of each entity (default)</option>
            <option value="all">Every mention</option>
            <option value="off">None</option>
          </Select>
        </div>
      )}

      <div className={styles.settingRow}>
        <div className={styles.settingInfo}>
          <span className={styles.settingLabel}>Read-aloud voice</span>
          <span className={styles.settingHint}>
            Natural voice is made on the server and sounds the same on every device (first play
            takes a few seconds). It needs an admin to set up read-aloud; until then the browser voice is used.
            Browser voice is instant and works offline, but sounds different on each device.
          </span>
        </div>
        <Select
          className={styles.select}
          value={readAloudEngine}
          onChange={(v) => setReadAloudEngine(v as ReadAloudEngine)}
        >
          <option value="server">Natural voice (server)</option>
          <option value="browser">Browser voice</option>
        </Select>
      </div>

      <div className={styles.cardActions}>
        <button
          className={styles.btnSecondary}
          onClick={() => {
            save({
              reader_font_size: READING_DEFAULTS.reader_font_size,
              reader_line_height: READING_DEFAULTS.reader_line_height,
              reader_max_width: READING_DEFAULTS.reader_max_width,
            });
            setHighlightEntities(true);
            setEntityUnderline("first");
          }}
        >
          Reset typography
        </button>
      </div>
    </div>
  );
}

/* ─── AI ──────────────────────────────────────────────── */

function AISection() {
  return (
    <div className={styles.sectionContent}>
      <h2 className={styles.sectionTitle}>AI Configuration</h2>
      <p className={styles.sectionDesc}>
        Manage AI providers, choose which model runs each prompt, edit prompts, and monitor costs.
      </p>

      <AISettings />
    </div>
  );
}

/* ─── Feeds & Export ─────────────────────────────────── */

function FeedsSection() {
  return <FeedsImportPanel />;
}

/* ─── Engine (absorbs Enrichment + Job Schedules + Feed Health) ── */

function EngineHost() {
  return (
    <div className={styles.sectionContent}>
      <h2 className={styles.sectionTitle}>Engine</h2>
      <p className={styles.sectionDesc}>
        Settings and status for every stage of the ingestion pipeline: feed health, stage settings,
        AI extraction, enrichment, review proposals, scheduled jobs and pipeline plans.
      </p>
      <EngineSection />
    </div>
  );
}

/* ─── System ─────────────────────────────────────────── */

function SystemSection() {
  const user = useAuthStore((s) => s.user);
  const [rebuildStatus, setRebuildStatus] = useState<string | null>(null);
  const [rebuilding, setRebuilding] = useState(false);
  const [entitySyncStatus, setEntitySyncStatus] = useState<string | null>(null);
  const [syncingEntities, setSyncingEntities] = useState(false);
  const [revalidateStatus, setRevalidateStatus] = useState<string | null>(null);
  const [revalidating, setRevalidating] = useState(false);
  const isAdmin = user?.role === "admin";

  const handleRevalidateAutolinks = async () => {
    setRevalidating(true);
    setRevalidateStatus(null);
    try {
      const res = await api.post("/autolink/revalidate");
      setRevalidateStatus(`Queued (task ${res.data.task_id?.slice(0, 8)}…). Stale links are removed in the background.`);
    } catch {
      setRevalidateStatus("Failed to queue revalidation");
    } finally {
      setRevalidating(false);
    }
  };

  const handleRebuildSearch = async () => {
    setRebuilding(true);
    setRebuildStatus(null);
    try {
      const res = await api.post("/search/rebuild");
      setRebuildStatus(`Queued (task ${res.data.task_id?.slice(0, 8)}…). The search index rebuilds in the background.`);
    } catch {
      setRebuildStatus("Failed to queue search index rebuild");
    } finally {
      setRebuilding(false);
    }
  };

  const handleSyncEntities = async () => {
    setSyncingEntities(true);
    setEntitySyncStatus(null);
    try {
      const res = await api.post("/search/entities/sync");
      setEntitySyncStatus(`Queued (task ${res.data.task_id?.slice(0, 8)}…). Entity indexes sync in the background.`);
    } catch {
      setEntitySyncStatus("Failed to queue entity index sync");
    } finally {
      setSyncingEntities(false);
    }
  };

  return (
    <div className={styles.sectionContent}>
      <h2 className={styles.sectionTitle}>System</h2>
      <p className={styles.sectionDesc}>
        Email, read-aloud, monitoring and search index maintenance.
      </p>

      <SystemSettings
        filterGroups={["email", "read_aloud", "monitoring"]}
        renderAfterKey={{
          smtp_max_per_hour: () => <TestEmailRow />,
          gemini_tts_api_key: () => <GeminiKeyLinkRow />,
          gemini_tts_style: () => <TestVoiceRow />,
        }}
      />

      {isAdmin && (
        <>
          <h3 className={styles.cardTitle} style={{ marginTop: "1.5rem" }}>Maintenance</h3>

          <div className={styles.card}>
            <h3 className={styles.cardTitle}>Rebuild Search Index</h3>
            <p className={styles.hint}>
              Clears the search index and re-indexes all entries from the database.
              Use this to fix stale results from deleted feeds or missing entries.
            </p>
            <div className={styles.cardActions}>
              <button
                onClick={handleRebuildSearch}
                disabled={rebuilding}
                className={styles.btnPrimary}
              >
                {rebuilding ? "Rebuilding..." : "Rebuild Entry Index"}
              </button>
              {rebuildStatus && <span className={styles.successMsg}>{rebuildStatus}</span>}
            </div>
          </div>

          <div className={styles.card}>
            <h3 className={styles.cardTitle}>Sync Entity Indexes</h3>
            <p className={styles.hint}>
              Re-syncs all intelligence entities (IOCs, CVEs, TTPs, threat actors, malware,
              countries, mitigations, weaknesses, tools) to the search index.
            </p>
            <div className={styles.cardActions}>
              <button
                onClick={handleSyncEntities}
                disabled={syncingEntities}
                className={styles.btnPrimary}
              >
                {syncingEntities ? "Syncing..." : "Sync Entity Indexes"}
              </button>
              {entitySyncStatus && <span className={styles.successMsg}>{entitySyncStatus}</span>}
            </div>
          </div>

          <div className={styles.card}>
            <h3 className={styles.cardTitle}>Revalidate Autolinks</h3>
            <p className={styles.hint}>
              Scans all auto-linked entries and removes stale links whose entity no longer
              matches the current vocabulary or false-positive rules. Corrects article counts
              on affected entities. Runs as a background Celery task.
            </p>
            <div className={styles.cardActions}>
              <button
                onClick={handleRevalidateAutolinks}
                disabled={revalidating}
                className={styles.btnPrimary}
              >
                {revalidating ? "Queueing..." : "Revalidate Autolinks"}
              </button>
              {revalidateStatus && <span className={styles.successMsg}>{revalidateStatus}</span>}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

/* ─── Logs ───────────────────────────────────────────── */

interface LogFileMeta {
  name: string;
  size: number;
  modified: string;
}

const LOG_FILE_LABELS: Record<string, { label: string; description: string }> = {
  "app.log": { label: "Application", description: "Application logs (worker logs live under Jobs)" },
  "error.log": { label: "Errors", description: "Errors and exceptions" },
  "http.log": { label: "HTTP", description: "API request logs" },
  "jobs.log": { label: "Jobs", description: "Scheduled job run history + raw Celery worker/beat logs" },
  "audit.log": { label: "Audit", description: "Mutating API action trail" },
  "update.log": { label: "Updates", description: "Deployment update history" },
};

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

// Fields to omit from the key=value detail section
const LOG_SKIP_FIELDS = new Set([
  "timestamp", "level", "logger", "event", "exc_info",
  "task_id", "task_name",
]);

const LOG_HTTP_FIELDS = new Set(["method", "path", "status", "duration_ms"]);
const LOG_AUDIT_FIELDS = new Set(["action", "path", "status", "user", "client"]);

// Strip celery task UUIDs from event text
const CELERY_TASK_RE = /\[[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}\]/gi;

type LogLevel = "error" | "warning" | "info" | "debug";

interface ParsedLogLine {
  timestamp: string;
  level: LogLevel;
  event: string;
  details: string;
  // Epoch ms, used to merge DB-backed lines (job runs) into file lines in time order; a continuation line gets the previous line's epoch plus one.
  epoch?: number;
}

function formatLogTs(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    month: "short", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
    hour12: false,
  });
}

const ALL_LEVELS: LogLevel[] = ["error", "warning", "info", "debug"];

const LEVEL_LABELS: Record<LogLevel, string> = {
  error: "ERR", warning: "WRN", info: "INF", debug: "DBG",
};

/* Chip tints for log levels. These are log severity categories of a third-party logger, not the app's entity vocabulary and not the --severity-* ramp (which is theme-managed and reserved for CVE/rule severity), so they stay literals rather than aliasing either. The values match the colors of the earlier .logLvl_* classes. */
const LEVEL_TINT: Record<LogLevel, string> = {
  error: "#ef4444", warning: "#f59e0b", info: "#3b82f6", debug: "#6b7280",
};

function inferLevel(event: string): LogLevel {
  const e = event.toLowerCase();
  if (e.includes("failed") || e.includes("error") || e.includes("exception") || e.includes("rejected") || e.includes("traceback")) return "error";
  if (e.includes("retry") || e.includes("warning") || e.includes("warn")) return "warning";
  if (e.includes("received") || e.includes("scheduler: sending")) return "debug";
  return "info";
}

function parseLogLine(raw: string): ParsedLogLine | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  if (!trimmed.startsWith("{")) {
    return { timestamp: "", level: inferLevel(trimmed), event: trimmed, details: "" };
  }

  try {
    const obj = JSON.parse(trimmed);

    // Filter /api/logs polling noise
    if (typeof obj.path === "string" && obj.path.startsWith("/api/logs")) return null;

    // Drop Celery lifecycle messages (task succeeded, task received, beat sending a due task): the structured views already cover them (job_runs rows in this tab, per-entry stage runs in the reader popover). Failures and job log output are kept.
    const ev = typeof obj.event === "string" ? obj.event : "";
    if (
      (obj.logger === "celery.app.trace" && ev.includes("succeeded in")) ||
      (obj.logger === "celery.worker.strategy" && ev.endsWith("received")) ||
      (obj.logger === "celery.beat" && ev.startsWith("Scheduler: Sending due task"))
    ) {
      return null;
    }

    const ts = obj.timestamp ? formatLogTs(obj.timestamp) : "";
    const epoch = obj.timestamp ? new Date(obj.timestamp).getTime() : undefined;

    const level: LogLevel =
      obj.level === "error" || obj.level === "critical" ? "error" :
      obj.level === "warning" ? "warning" :
      obj.level === "debug" ? "debug" :
      obj.level === "info" ? "info" :
      inferLevel(obj.event || "");

    let event: string;
    let skipFields: Set<string>;

    if (obj.method && obj.path) {
      // HTTP request log
      const dur = obj.duration_ms != null ? ` (${obj.duration_ms}ms)` : "";
      event = `${obj.method} ${obj.path} → ${obj.status || ""}${dur}`;
      skipFields = new Set([...LOG_SKIP_FIELDS, ...LOG_HTTP_FIELDS]);
    } else if (obj.action && obj.path && obj.user) {
      // Audit log
      event = `${obj.action} ${obj.path} → ${obj.status || ""} by ${obj.user}`;
      skipFields = new Set([...LOG_SKIP_FIELDS, ...LOG_AUDIT_FIELDS]);
    } else {
      event = (obj.event || "").replace(CELERY_TASK_RE, "");
      skipFields = LOG_SKIP_FIELDS;
    }

    const details = Object.entries(obj)
      .filter(([k]) => !skipFields.has(k))
      .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
      .join("  ");

    return { timestamp: ts, level, event, details, epoch };
  } catch {
    return { timestamp: "", level: "info", event: trimmed, details: "" };
  }
}

function parseLogContent(raw: string): ParsedLogLine[] {
  if (!raw) return [];
  const lines = raw.split("\n")
    .map(parseLogLine)
    .filter((line): line is ParsedLogLine => line !== null);
  // Continuation lines (tracebacks, non-JSON) get the previous line's epoch plus one, so the time-ordered merge keeps them right after that line.
  let lastEpoch = 0;
  for (const line of lines) {
    if (line.epoch != null) {
      lastEpoch = line.epoch;
    } else {
      lastEpoch += 1;
      line.epoch = lastEpoch;
    }
  }
  return lines;
}

const fmtRunValue = (v: unknown): string =>
  v != null && typeof v === "object" ? JSON.stringify(v) : String(v);

/** One-line "what it ran against / what it did" from JobRun.detail. */
function summarizeRunDetail(detail: JobRunRow["detail"]): string {
  if (!detail) return "";
  const parts: string[] = [];
  if (detail.result != null) {
    if (typeof detail.result === "object" && !Array.isArray(detail.result)) {
      parts.push(
        Object.entries(detail.result as Record<string, unknown>)
          .slice(0, 5)
          .map(([k, v]) => `${k}=${fmtRunValue(v)}`)
          .join(", "),
      );
    } else {
      parts.push(fmtRunValue(detail.result));
    }
  }
  const inputs: string[] = [];
  if (detail.args?.length) inputs.push(detail.args.map(fmtRunValue).join(", "));
  if (detail.kwargs && Object.keys(detail.kwargs).length) {
    inputs.push(
      Object.entries(detail.kwargs)
        .map(([k, v]) => `${k}=${fmtRunValue(v)}`)
        .join(", "),
    );
  }
  if (inputs.length) parts.push(`on ${inputs.join(", ")}`);
  return parts.join(" · ");
}

/** A scheduled-job run (job_runs table) rendered as a log line, in the same shape as the parsed jobs.log lines so it goes through the level and search filters. */
function jobRunToLogLine(run: JobRunRow): ParsedLogLine {
  const dur = run.duration_ms != null ? ` (${run.duration_ms}ms)` : "";
  const details: string[] = [];
  const summary = summarizeRunDetail(run.detail);
  if (summary) details.push(summary);
  if (run.error) details.push(`error=${run.error.slice(0, 200)}`);
  return {
    timestamp: run.finished_at ? formatLogTs(run.finished_at) : "",
    epoch: run.finished_at ? new Date(run.finished_at).getTime() : 0,
    level: run.status === "error" ? "error" : run.status === "retry" ? "warning" : "info",
    event: `job ${run.job_key ?? run.task_name.split(".").pop()} ${run.status}${dur}`,
    details: details.join("  "),
  };
}

/** Highlight all occurrences of `query` in `text` */
function highlightText(text: string, query: string): React.ReactNode {
  if (!query) return text;
  const lower = text.toLowerCase();
  const qLower = query.toLowerCase();
  const parts: React.ReactNode[] = [];
  let last = 0;
  let idx = lower.indexOf(qLower);
  while (idx !== -1) {
    if (idx > last) parts.push(text.slice(last, idx));
    parts.push(<mark key={idx} className={styles.logHighlight}>{text.slice(idx, idx + query.length)}</mark>);
    last = idx + query.length;
    idx = lower.indexOf(qLower, last);
  }
  if (last < text.length) parts.push(text.slice(last));
  return parts.length > 0 ? <>{parts}</> : text;
}

const AUTOMATION_LOG_LIMIT = 500;

type ActionRecord = Record<string, unknown>;

function formatActionType(type: string): string {
  return (type ?? "unknown")
    .replace(/_/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function collapseActions(
  actions: ActionRecord[]
): Array<{ action: ActionRecord; count: number }> {
  const groups: Array<{ action: ActionRecord; count: number }> = [];
  for (const a of actions) {
    const key = `${a.type}|${a.status}`;
    const last = groups[groups.length - 1];
    const lastKey = last ? `${last.action.type}|${last.action.status}` : "";
    if (last && lastKey === key) {
      last.count++;
    } else {
      groups.push({ action: { ...a }, count: 1 });
    }
  }
  return groups;
}

function summarizeActions(actions: ActionRecord[]): string {
  if (actions.length === 0) return "";
  const counts: Record<string, number> = {};
  for (const a of actions) {
    const status = (a.status as string) ?? "unknown";
    counts[status] = (counts[status] ?? 0) + 1;
  }
  return Object.entries(counts)
    .map(([s, n]) => `${n} ${s}`)
    .join(", ");
}

function AutomationActionDetails({ action, count }: { action: ActionRecord; count: number }) {
  const details: string[] = [];
  if (action.task) details.push(`Task: ${action.task}`);
  if (action.entries_processed != null) details.push(`${action.entries_processed} entries processed`);
  if (action.platform) {
    let line = `Platform: ${action.platform}`;
    if (action.channel) line += ` / ${action.channel}`;
    details.push(line);
  }
  if (action.entries_included != null) details.push(`${action.entries_included} entries included`);
  if (action.has_ai_summary || action.included_ai_summary) details.push("Includes AI summary");
  if (Array.isArray(action.tags_added) && (action.tags_added as string[]).length > 0) {
    details.push(`Tags: ${(action.tags_added as string[]).join(", ")}`);
  }
  if (action.priority) details.push(`Priority: ${action.priority}`);
  if (action.http_status != null) details.push(`HTTP ${action.http_status}`);
  if (action.message) details.push(String(action.message));
  if (action.error) details.push(String(action.error));
  if (count > 1) details.push(`(x${count} entries)`);
  if (details.length === 0) return null;
  return (
    <>
      {details.map((d, i) => (
        <span key={i} className={action.error && d === String(action.error) ? styles.alError : styles.alActionDetail}>
          {d}
        </span>
      ))}
    </>
  );
}

function AutomationLogsPanel() {
  const [hideSkipped, setHideSkipped] = useState(true);
  const [expandedLogs, setExpandedLogs] = useState<Set<string>>(new Set());
  const clearLogs = useClearAutomationLogs();

  const excludeStatus = hideSkipped ? "skipped" : undefined;
  const { data: logsData } = useAutomationLogs(undefined, 0, AUTOMATION_LOG_LIMIT, excludeStatus);

  const logs = useMemo(() => [...(logsData?.items ?? [])].reverse(), [logsData]);
  const logsTotal = logsData?.total ?? 0;
  const rowsRef = useRef<HTMLDivElement>(null);

  const toggleLogExpand = useCallback((logId: string) => {
    setExpandedLogs((prev) => {
      const next = new Set(prev);
      if (next.has(logId)) next.delete(logId); else next.add(logId);
      return next;
    });
  }, []);

  // Scroll to bottom on load
  useEffect(() => {
    if (rowsRef.current) rowsRef.current.scrollTop = rowsRef.current.scrollHeight;
  }, [logs]);

  return (
    <div className={styles.logPanel}>
      <div className={styles.logToolbar}>
        <div className={styles.logToolbarLeft}>
          <span className={styles.logFileName}>Automation Execution Logs</span>
          <span className={styles.logFileMeta}>{logsTotal} total</span>
        </div>
        <div className={styles.logToolbarRight}>
          <label className={styles.logAutoRefresh} title="Hide skipped automation runs">
            <input
              type="checkbox"
              checked={hideSkipped}
              onChange={(e) => setHideSkipped(e.target.checked)}
            />
            <span>Hide skipped</span>
          </label>
          {logsTotal > 0 && (
            <button
              className={styles.logToolbarBtn}
              onClick={async () => {
                if (
                  await confirmDialog({
                    title: "Clear execution logs",
                    message: "Clear all execution logs? This cannot be undone.",
                    confirmLabel: "Clear logs",
                    destructive: true,
                  })
                ) {
                  clearLogs.mutate(undefined, {
                    onSuccess: () => {
                      setExpandedLogs(new Set());
                      toast.success("Execution logs cleared");
                    },
                  });
                }
              }}
              disabled={clearLogs.isPending}
            >
              {clearLogs.isPending ? "Clearing..." : "Clear All"}
            </button>
          )}
        </div>
      </div>

      <div ref={rowsRef} className={styles.logRows}>
        {logs.length === 0 && (
          <div className={styles.logEmpty}>No automation activity yet.</div>
        )}
        {logs.map((log) => {
          const isExpanded = expandedLogs.has(log.id);
          const actions = log.actions_executed ?? [];
          const actionSummary = summarizeActions(actions);
          const collapsed = collapseActions(actions);
          return (
            <div key={log.id} className={styles.alItem}>
              <button
                className={styles.alEntry}
                onClick={() => toggleLogExpand(log.id)}
                type="button"
              >
                <span className={styles.alExpandIcon} data-expanded={isExpanded}><IconChevronRight size={14} stroke={1.75} aria-hidden /></span>
                <Chip
                  tone={AL_STATUS_TINT[log.status] ? "toned" : "default"}
                  tint={AL_STATUS_TINT[log.status]}
                >
                  {log.status}
                </Chip>
                <span className={styles.alTime}>{formatDate(log.executed_at, "Never")}</span>
                {log.rule_name && <span className={styles.alRuleName}>{log.rule_name}</span>}
                <span className={styles.alTrigger}>{log.trigger_type}</span>
                {actionSummary && <span className={styles.alSummary}>{actionSummary}</span>}
                {log.error_message && <span className={styles.alError}>{log.error_message}</span>}
              </button>
              {isExpanded && (
                <div className={styles.alDetails}>
                  {actions.length === 0 && <span className={styles.muted}>No actions recorded.</span>}
                  {collapsed.map((group, i) => (
                    <div key={i} className={styles.alAction}>
                      <div className={styles.alActionHeader}>
                        <span className={styles.alActionType}>{formatActionType(group.action.type as string)}</span>
                        <Chip
                          size="sm"
                          tone={AL_STATUS_TINT[group.action.status as string] ? "toned" : "default"}
                          tint={AL_STATUS_TINT[group.action.status as string]}
                        >
                          {group.action.status as string}
                        </Chip>
                        {group.count > 1 && <span className={styles.alActionCount}>x{group.count}</span>}
                      </div>
                      <AutomationActionDetails action={group.action} count={group.count} />
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function LogsSection() {
  const [files, setFiles] = useState<LogFileMeta[]>([]);
  const [activeTab, setActiveTab] = useState<string>("automation");
  const [content, setContent] = useState("");
  const [jobRunLines, setJobRunLines] = useState<ParsedLogLine[]>([]);
  const [loading, setLoading] = useState(false);
  const [lineCount, setLineCount] = useState(500);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [hiddenLevels, setHiddenLevels] = useState<Set<LogLevel>>(new Set());
  const rowsRef = useRef<HTMLDivElement>(null);
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const isFileTab = activeTab !== "automation";
  const activeFile = isFileTab ? activeTab : null;

  const fetchFiles = useCallback(async () => {
    try {
      const res = await api.get<{ files: LogFileMeta[] }>("/logs");
      setFiles(res.data.files);
    } catch {
      /* swallow */
    }
  }, []);

  const fetchContent = useCallback(async (filename: string) => {
    setLoading(true);
    try {
      const res = await api.get(`/logs/${filename}`, {
        params: { lines: lineCount },
        responseType: "text",
        transformResponse: [(data: unknown) => data],
      });
      setContent(typeof res.data === "string" ? res.data : String(res.data ?? ""));
    } catch {
      setContent("Failed to load log file.");
    } finally {
      setLoading(false);
    }
    // The Jobs view interleaves the structured job_runs rows (status, duration, what the run did) with the raw worker log lines.
    if (filename === "jobs.log") {
      try {
        const res = await api.get<{ runs: JobRunRow[] }>("/engine/job-runs");
        setJobRunLines(res.data.runs.map(jobRunToLogLine));
      } catch {
        setJobRunLines([]);
      }
    }
  }, [lineCount]);

  useEffect(() => { fetchFiles(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (activeFile) fetchContent(activeFile);
  }, [activeFile, lineCount, fetchContent]);

  useEffect(() => {
    if (autoRefresh && activeFile) {
      intervalRef.current = setInterval(() => fetchContent(activeFile), 5000);
    }
    return () => { if (intervalRef.current) clearInterval(intervalRef.current); };
  }, [autoRefresh, activeFile, fetchContent]);

  // Scroll to bottom on new content
  useEffect(() => {
    if (rowsRef.current) rowsRef.current.scrollTop = rowsRef.current.scrollHeight;
  }, [content]);

  const parsedLines = useMemo(() => {
    const lines = parseLogContent(content);
    if (activeFile !== "jobs.log" || !jobRunLines.length) return lines;
    // Interleave job-run rows by time, keeping only those inside the window the loaded file lines cover so old DB rows don't fill the top of the view.
    const firstEpoch = lines.find((l) => l.epoch != null)?.epoch ?? 0;
    return [...lines, ...jobRunLines.filter((j) => (j.epoch ?? 0) >= firstEpoch)].sort(
      (a, b) => (a.epoch ?? 0) - (b.epoch ?? 0),
    );
  }, [content, activeFile, jobRunLines]);

  const levelCounts = useMemo(() => {
    const c: Record<LogLevel, number> = { error: 0, warning: 0, info: 0, debug: 0 };
    for (const l of parsedLines) c[l.level]++;
    return c;
  }, [parsedLines]);

  const filteredLines = useMemo(() => {
    let lines = parsedLines;
    if (hiddenLevels.size > 0) lines = lines.filter((l) => !hiddenLevels.has(l.level));
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      lines = lines.filter(
        (l) => l.event.toLowerCase().includes(q) || l.details.toLowerCase().includes(q) || l.timestamp.toLowerCase().includes(q),
      );
    }
    return lines;
  }, [parsedLines, hiddenLevels, searchQuery]);

  const toggleLevel = (level: LogLevel) => {
    setHiddenLevels((prev) => {
      const next = new Set(prev);
      if (next.has(level)) next.delete(level); else next.add(level);
      return next;
    });
  };

  const handleDownload = () => {
    if (!activeFile || !content) return;
    const blob = new Blob([content], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = activeFile;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleClear = async () => {
    if (!activeFile) return;
    try {
      await api.delete(`/logs/${activeFile}`);
      setContent("");
      fetchFiles();
    } catch {
      /* swallow */
    }
  };

  const activeFileMeta = files.find((f) => f.name === activeFile);

  const allTabs = useMemo(() => {
    const tabs: { key: string; label: string; title: string }[] = [
      { key: "automation", label: "Automation", title: "Automation execution logs" },
    ];
    for (const f of files) {
      const info = LOG_FILE_LABELS[f.name] || { label: f.name, description: "" };
      tabs.push({ key: f.name, label: info.label, title: `${info.description} (${formatBytes(f.size)})` });
    }
    tabs.sort((a, b) => a.label.localeCompare(b.label));
    return tabs;
  }, [files]);

  return (
    <div className={styles.logsLayout}>
      <div className={styles.logsHeader}>
        <h2 className={styles.sectionTitle}>Logs</h2>
        <div className={styles.logTabs}>
          {allTabs.map((tab) => (
            <button
              key={tab.key}
              className={`${styles.logTab} ${activeTab === tab.key ? styles.logTabActive : ""}`}
              onClick={() => setActiveTab(tab.key)}
              title={tab.title}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {activeTab === "automation" && <AutomationLogsPanel />}

      {activeFile && (
        <div className={styles.logPanel}>
          <div className={styles.logToolbar}>
            <div className={styles.logToolbarLeft}>
              <span className={styles.logFileName}>{activeFile}</span>
              {activeFileMeta && (
                <span className={styles.logFileMeta}>
                  {formatBytes(activeFileMeta.size)} &middot; {new Date(activeFileMeta.modified).toLocaleString()}
                </span>
              )}
            </div>
            <div className={styles.logToolbarRight}>
              <Select
                className={styles.logSelect}
                size="sm"
                value={lineCount}
                onChange={(v) => setLineCount(Number(v))}
                title="Number of lines to show"
              >
                <option value={100}>100 lines</option>
                <option value={500}>500 lines</option>
                <option value={1000}>1,000 lines</option>
                <option value={5000}>5,000 lines</option>
              </Select>
              <label className={styles.logAutoRefresh} title="Refresh every 5 seconds">
                <input
                  type="checkbox"
                  checked={autoRefresh}
                  onChange={(e) => setAutoRefresh(e.target.checked)}
                />
                <span>Auto</span>
              </label>
              <button
                className={styles.logToolbarBtn}
                onClick={() => activeFile && fetchContent(activeFile)}
                disabled={loading}
                title="Refresh"
              >
                {loading ? "..." : "Refresh"}
              </button>
              <button className={styles.logToolbarBtn} onClick={handleDownload} disabled={!content} title="Download log file">
                Download
              </button>
              <button className={styles.logToolbarBtn} onClick={handleClear} title="Clear log file">
                Clear
              </button>
            </div>
          </div>

          {/* Filter bar: search + level toggles */}
          <div className={styles.logFilterBar}>
            <input
              type="text"
              className={styles.logSearch}
              placeholder="Filter logs..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <div className={styles.logLevelFilters}>
              {ALL_LEVELS.map((lvl) => (
                <Chip
                  key={lvl}
                  tone="toned"
                  tint={LEVEL_TINT[lvl]}
                  className={`${styles.logLevelPill} ${hiddenLevels.has(lvl) ? styles.logLevelPillOff : ""}`}
                  onClick={() => toggleLevel(lvl)}
                  aria-pressed={!hiddenLevels.has(lvl)}
                  title={`${hiddenLevels.has(lvl) ? "Show" : "Hide"} ${lvl} logs`}
                >
                  {lvl.toUpperCase()} <span className={styles.logLevelCount}>{levelCounts[lvl]}</span>
                </Chip>
              ))}
            </div>
            <span className={styles.logLineCount}>
              {filteredLines.length === parsedLines.length
                ? `${parsedLines.length} lines`
                : `${filteredLines.length} / ${parsedLines.length}`}
            </span>
          </div>

          {/* Log rows */}
          <div ref={rowsRef} className={styles.logRows}>
            {filteredLines.length === 0 && (
              <div className={styles.logEmpty}>
                {loading ? "Loading..." : content ? "No matching log lines." : "Empty log file."}
              </div>
            )}
            {filteredLines.map((line, i) => (
              <div key={i} className={styles.logRow}>
                {line.timestamp && (
                  <span className={styles.logTs}>{searchQuery ? highlightText(line.timestamp, searchQuery) : line.timestamp}</span>
                )}
                <Chip tone="toned" tint={LEVEL_TINT[line.level]} className={styles.logBadge}>
                  {LEVEL_LABELS[line.level]}
                </Chip>
                <span className={styles.logMsg}>{searchQuery ? highlightText(line.event, searchQuery) : line.event}</span>
                {line.details && (
                  <span className={styles.logDetails}>{searchQuery ? highlightText(line.details, searchQuery) : line.details}</span>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/* ─── Users (Admin) ──────────────────────────────────── */

function extractErrorMsg(err: unknown): string {
  const resp = (err as { response?: { data?: { error?: { message?: string; details?: { message?: string }[] } } } })?.response?.data?.error;
  if (resp?.details?.length) return resp.details.map((d) => d.message).join("; ");
  return resp?.message || "An error occurred";
}

function UsersSection() {
  const { data: users, isLoading } = useUsers();
  const updateUser = useUpdateUser();
  const deleteUser = useDeleteUser();
  const impersonateUser = useImpersonateUser();
  const currentUser = useAuthStore((s) => s.user);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [linkCopied, setLinkCopied] = useState(false);
  const [editForm, setEditForm] = useState<{
    username: string;
    role: string;
    is_active: boolean;
    password: string;
  }>({ username: "", role: "user", is_active: true, password: "" });
  const [error, setError] = useState<string | null>(null);

  const startEdit = (u: { id: string; username: string; role: string; is_active: boolean }) => {
    setEditingId(u.id);
    setDeletingId(null);
    setEditForm({
      username: u.username,
      role: u.role,
      is_active: u.is_active,
      password: "",
    });
    setError(null);
  };

  const cancelEdit = () => {
    setEditingId(null);
    setDeletingId(null);
    setError(null);
  };

  const saveEdit = async () => {
    if (!editingId) return;
    setError(null);
    const original = users?.find((u) => u.id === editingId);
    if (!original) return;

    const data: Record<string, unknown> = {};
    if (editForm.username !== original.username) data.username = editForm.username;
    if (editForm.role !== original.role) data.role = editForm.role;
    if (editForm.is_active !== original.is_active) data.is_active = editForm.is_active;
    if (editForm.password) data.password = editForm.password;

    if (Object.keys(data).length === 0) {
      setEditingId(null);
      return;
    }

    try {
      await updateUser.mutateAsync({ userId: editingId, data });
      setEditingId(null);
    } catch (err: unknown) {
      setError(extractErrorMsg(err));
    }
  };

  const handleImpersonate = async (u: { id: string; username: string }) => {
    setError(null);
    const ok = await confirmDialog({
      title: `Act as ${u.username}?`,
      message: `You will use IntelFeed as ${u.username} for up to an hour. Changes you make are saved to their account, and the audit log records that you made them. Their password and AI keys can't be changed meanwhile.`,
      confirmLabel: "Act as user",
    });
    if (!ok) return;
    try {
      await impersonateUser.mutateAsync(u.id);
    } catch (err: unknown) {
      setError(extractErrorMsg(err));
    }
  };

  const handleDelete = async (userId: string) => {
    setError(null);
    try {
      await deleteUser.mutateAsync(userId);
      setDeletingId(null);
    } catch (err: unknown) {
      setError(extractErrorMsg(err));
    }
  };

  if (isLoading) {
    return (
      <div className={styles.sectionContent}>
        <h2 className={styles.sectionTitle}>User Management</h2>
        <p className={styles.sectionDesc}>Loading users...</p>
      </div>
    );
  }

  return (
    <div className={styles.sectionContent}>
      <h2 className={styles.sectionTitle}>User Management</h2>
      <p className={styles.sectionDesc}>
        User accounts, roles, invites and registration.
      </p>

      <SystemSettings
        filterGroups={["security"]}
        renderAfterKey={{
          registration_invite_code: (_pendingValue, meta) => {
            if (!meta.is_set) return null;
            return (
              <div style={{ padding: "0 0 0.75rem", display: "flex", alignItems: "center", gap: "0.5rem" }}>
                <button
                  className={styles.btnSmall}
                  onClick={async () => {
                    try {
                      const res = await api.get<{ invite_code: string | null }>("/auth/invite-code");
                      const code = res.data.invite_code;
                      if (!code) return;
                      const link = `${window.location.origin}/register?invite=${encodeURIComponent(code)}`;
                      await navigator.clipboard.writeText(link);
                      setLinkCopied(true);
                      setTimeout(() => setLinkCopied(false), 2000);
                    } catch { /* ignore */ }
                  }}
                >
                  {linkCopied ? "Copied!" : "Copy Invite Link"}
                </button>
                {linkCopied && (
                  <span style={{ fontSize: "var(--fs-base)", color: "var(--text-muted)" }}>
                    Link copied to clipboard
                  </span>
                )}
              </div>
            );
          },
        }}
      />

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>Users ({users?.length || 0})</h3>

        <table className={styles.usersTable}>
          <thead>
            <tr>
              <th>Username</th>
              <th>Role</th>
              <th>Status</th>
              <th title="Feeds this account subscribes to, out of the shared pool">Feeds</th>
              <th>Last Login</th>
              <th>Created</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {users?.map((u) => (
              editingId === u.id ? (
                <tr key={u.id} className={styles.editingRow}>
                  <td>
                    <input
                      className={styles.inputSmall}
                      value={editForm.username}
                      onChange={(e) => setEditForm({ ...editForm, username: e.target.value })}
                    />
                  </td>
                  <td>
                    <Select
                      className={styles.selectSmall}
                      size="sm"
                      value={editForm.role}
                      onChange={(v) => setEditForm({ ...editForm, role: v })}
                      disabled={u.id === currentUser?.id}
                    >
                      <option value="user">user</option>
                      <option value="admin">admin</option>
                    </Select>
                  </td>
                  <td>
                    <label className={styles.toggle}>
                      <input
                        type="checkbox"
                        checked={editForm.is_active}
                        onChange={(e) => setEditForm({ ...editForm, is_active: e.target.checked })}
                        disabled={u.id === currentUser?.id}
                      />
                      <span className={styles.toggleSlider} />
                    </label>
                  </td>
                  <td colSpan={4}>
                    <input
                      className={styles.inputSmall}
                      type="password"
                      value={editForm.password}
                      onChange={(e) => setEditForm({ ...editForm, password: e.target.value })}
                      placeholder="New password (leave blank to keep)"
                    />
                  </td>
                </tr>
              ) : (
                <tr key={u.id}>
                  <td>
                    <span className={styles.userCell}>
                      {u.username}
                      {u.id === currentUser?.id && (
                        <Chip tone="toned" tint="var(--accent)" className={styles.youBadge}>you</Chip>
                      )}
                    </span>
                  </td>
                  <td>
                    <Chip
                      className={styles.roleBadge}
                      tone={u.role === "admin" ? "toned" : "default"}
                      tint={u.role === "admin" ? "#8b5cf6" : undefined}
                    >
                      {u.role}
                    </Chip>
                  </td>
                  <td>
                    <Chip tone="toned" tint={u.is_active ? "#22c55e" : "#ef4444"} className={styles.statusBadge}>
                      {u.is_active ? "Active" : "Inactive"}
                    </Chip>
                  </td>
                  <td className={styles.muted}>
                    {u.feed_count ?? 0}
                    {(u.muted_feed_count ?? 0) > 0 && (
                      <span title={`${u.muted_feed_count} muted`}> ({u.muted_feed_count} muted)</span>
                    )}
                  </td>
                  <td className={styles.muted}>{u.last_login ? new Date(u.last_login).toLocaleDateString() : "Never"}</td>
                  <td className={styles.muted}>{new Date(u.created_at).toLocaleDateString()}</td>
                  <td>
                    <span className={styles.actionButtons}>
                      <button className={styles.btnSmall} onClick={() => startEdit(u)}>Edit</button>
                      {u.id !== currentUser?.id && u.role === "user" && u.is_active && (
                        <button
                          className={styles.btnSmall}
                          onClick={() => handleImpersonate(u)}
                          disabled={impersonateUser.isPending}
                        >
                          Act as
                        </button>
                      )}
                      {u.id !== currentUser?.id && (
                        deletingId === u.id ? (
                          <>
                            <button
                              className={styles.btnDangerSmall}
                              onClick={() => handleDelete(u.id)}
                              disabled={deleteUser.isPending}
                            >
                              {deleteUser.isPending ? "..." : "Confirm"}
                            </button>
                            <button className={styles.btnSmall} onClick={() => setDeletingId(null)}>Cancel</button>
                          </>
                        ) : (
                          <button className={styles.btnDangerSmall} onClick={() => setDeletingId(u.id)}>Delete</button>
                        )
                      )}
                    </span>
                  </td>
                </tr>
              )
            ))}
          </tbody>
        </table>

        {error && <p className={styles.confirmText} style={{ padding: "0.5rem 0" }}>{error}</p>}

        {editingId && (
          <div className={styles.cardActions}>
            <button
              className={styles.btnPrimary}
              onClick={saveEdit}
              disabled={updateUser.isPending}
            >
              {updateUser.isPending ? "Saving..." : "Save Changes"}
            </button>
            <button className={styles.btnSecondary} onClick={cancelEdit}>
              Cancel
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

/* ─── Telegram + Claude Code Skill ───────────────────── */

function TelegramSection() {
  return (
    <div className={styles.sectionContent}>
      <h2 className={styles.sectionTitle}>Telegram Setup</h2>
      <p className={styles.sectionDesc}>
        Ransomware leak sites, hacktivist channels and eCrime brokers publish on Telegram. Setup is
        done once per IntelFeed instance, because Telegram requires an interactive login.
      </p>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>Before you start</h3>
        <p className={styles.cardDesc}>
          Telegram ingestion requires a real <strong>user</strong> account (bots cannot read
          channels they aren't admin of). Aggressive use can permanently ban the account, and the
          resulting session file is a credential equivalent to the account password. Use a
          dedicated burner SIM / Telegram identity, not your personal account. Monitoring channels
          banned in your jurisdiction may have legal implications. That is the operator's responsibility.
        </p>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>1. Create a Telegram API application</h3>
        <p className={styles.cardDesc}>
          Sign in at <a href="https://my.telegram.org" target="_blank" rel="noopener noreferrer">my.telegram.org</a>, open{" "}
          <strong>API development tools</strong> and create an application. Save the
          <code className={styles.inlineCode}>api_id</code> and{" "}
          <code className={styles.inlineCode}>api_hash</code>.
        </p>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>2. Add credentials to .env and rebuild</h3>
        <p className={styles.cardDesc}>
          Set the values in your <code className={styles.inlineCode}>.env</code> on the host:
        </p>
        <pre className={styles.codeBlock}>
          <code>{`TELEGRAM_API_ID=12345
TELEGRAM_API_HASH=abc123...`}</code>
        </pre>
        <p className={styles.cardDesc}>
          Then restart the api + celery-worker services so they pick up the new env vars
          (substitute <code className={styles.inlineCode}>docker-compose.dev.yml</code> for dev):
        </p>
        <pre className={styles.codeBlock}>
          <code>docker compose -f docker-compose.prod.yml up -d --build api celery-worker</code>
        </pre>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>3. Run the interactive bootstrap script</h3>
        <p className={styles.cardDesc}>
          The <code className={styles.inlineCode}>-it</code> flags are required. Telethon prompts
          on stdin for your phone number, the SMS code Telegram sends, and (if enabled) your 2FA
          password.
        </p>
        <pre className={styles.codeBlock}>
          <code>docker compose -f docker-compose.prod.yml exec -it api python scripts/telegram/telegram_login.py</code>
        </pre>
        <p className={styles.cardDesc}>
          On success the script prints{" "}
          <code className={styles.inlineCode}>Logged in as &lt;name&gt; @&lt;username&gt;, id &lt;id&gt;</code>{" "}
          and exits.
        </p>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>4. Secure and back up the session file</h3>
        <p className={styles.cardDesc}>
          The session file lives at{" "}
          <code className={styles.inlineCode}>./telegram_data/telegram.session</code> on the host.
          Treat it as a credential. Back it up alongside the database and lock down its
          permissions:
        </p>
        <pre className={styles.codeBlock}>
          <code>chmod 600 ./telegram_data/telegram.session</code>
        </pre>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>5. Add channels via the Add Feed modal</h3>
        <p className={styles.cardDesc}>
          From the feeds page, the <strong>Add Feed</strong> modal exposes a{" "}
          <em>"Discover from my Telegram account"</em> button that lists every channel the
          bootstrap account is joined to and flags which ones are already wired up. For private
          channels, either join through the Telegram client app or run:
        </p>
        <pre className={styles.codeBlock}>
          <code>docker compose -f docker-compose.prod.yml exec api python scripts/telegram/telegram_join.py "https://t.me/+HASH"</code>
        </pre>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>Operational notes</h3>
        <ul className={styles.skillExamples}>
          <li>
            Default poll interval is <strong>30 minutes per channel</strong>. Lower intervals risk
            flood waits and account bans.
          </li>
          <li>
            If the account is logged out from another device or banned, fetches fail with{" "}
            <code className={styles.inlineCode}>Telegram session revoked</code> until you re-run the
            bootstrap script.
          </li>
          <li>
            Media (photos, videos, voice notes, documents) downloads to{" "}
            <code className={styles.inlineCode}>./telegram_media/</code> and serves from{" "}
            <code className={styles.inlineCode}>/api/telegram-media/...</code> (auth required).
            Default cap is 25 MB; set{" "}
            <code className={styles.inlineCode}>TELEGRAM_MAX_MEDIA_SIZE_MB</code> to change it.
          </li>
          <li>
            Multi-session: pass{" "}
            <code className={styles.inlineCode}>--session NAME</code> to{" "}
            <code className={styles.inlineCode}>telegram_login.py</code> to bootstrap a second
            identity, then reference the same{" "}
            <code className={styles.inlineCode}>session_name</code> in each feed's{" "}
            <code className={styles.inlineCode}>adapter_config</code>.
          </li>
          <li>
            <strong>Realtime ingest</strong> (optional): the{" "}
            <code className={styles.inlineCode}>telegram-listener</code> container holds a
            long-lived MTProto connection and pushes new messages as they arrive. Opt in per-feed
            via the "Realtime ingest" checkbox in Edit Feed (or{" "}
            <code className={styles.inlineCode}>adapter_config.realtime: true</code>). Polling
            stays as a safety net.
          </li>
          <li>
            Keep the host clock in sync (<code className={styles.inlineCode}>chronyd</code> /{" "}
            <code className={styles.inlineCode}>systemd-timesyncd</code>). MTProto rejects
            requests that drift more than ~5 minutes.
          </li>
        </ul>
      </div>
    </div>
  );
}

function SkillSection() {
  const user = useAuthStore((s) => s.user);
  return (
    <div className={styles.sectionContent}>
      <h2 className={styles.sectionTitle}>Claude Code Skill</h2>
      <p className={styles.sectionDesc}>
        Use IntelFeed from Claude Code with the IntelFeed skill: search entries, look up entities
        and generate detection rules.
      </p>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>1. Install the Skill</h3>
        <p className={styles.cardDesc}>
          The skills ship in the IntelFeed repository under <code className={styles.inlineCode}>claude/skills/</code>. Clone it (or use your existing checkout):
        </p>
        <pre className={styles.codeBlock}>
          <code>git clone https://github.com/a-oneil/IntelFeed ~/Downloads/intelfeed</code>
        </pre>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>1a. Select the skill you want to use</h3>
        <p className={styles.cardDesc}>
          Set up the lite skill if the agent only needs to search and read IntelFeed.
        </p>
        <pre className={styles.codeBlock}>
          <code>cp -r ~/Downloads/intelfeed/claude/skills/intelfeed-lite ~/.claude/skills/intelfeed-lite</code>
        </pre>
        <p className={styles.cardDesc}>
          Set up the full skill if the agent needs to change IntelFeed configuration.
        </p>
        <pre className={styles.codeBlock}>
          <code>cp -r ~/Downloads/intelfeed/claude/skills/intelfeed ~/.claude/skills/intelfeed</code>
        </pre>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>2. Set Environment Variables</h3>
        <p className={styles.cardDesc}>
          Add these to your shell profile (<code className={styles.inlineCode}>.bashrc</code>, <code className={styles.inlineCode}>.zshrc</code>, etc.) so the skill can authenticate with your IntelFeed instance:
        </p>
        <pre className={styles.codeBlock}>
          <code>{`export INTELFEED_API_URL=${window.location.origin}
export INTELFEED_USERNAME=${user?.username || "your_username"}
export INTELFEED_PASSWORD=your_password`}</code>
        </pre>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>3. Reload Your Shell</h3>
        <p className={styles.cardDesc}>
          After saving the environment variables, reload your shell profile so they take effect:
        </p>
        <pre className={styles.codeBlock}>
          <code>source ~/.zshrc  # or source ~/.bashrc</code>
        </pre>
      </div>

      <div className={styles.card}>
        <h3 className={styles.cardTitle}>4. Start Using It</h3>
        <p className={styles.cardDesc}>
          Once installed, ask Claude Code things like:
        </p>
        <ul className={styles.skillExamples}>
          <li>"Search for recent ransomware articles"</li>
          <li>"What TTPs are associated with APT29?"</li>
          <li>"Generate a Sigma rule for the latest CVE"</li>
          <li>"Show me the threat actor profile for Lazarus Group"</li>
          <li>"What campaigns are linked to Cobalt Strike?"</li>
        </ul>
      </div>
    </div>
  );
}
