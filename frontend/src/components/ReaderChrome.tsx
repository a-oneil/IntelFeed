import {
  IconBookmark,
  IconBookmarkFilled,
  IconMailOpened,
  IconMailFilled,
  IconStar,
  IconStarFilled,
  type IconProps,
} from "@tabler/icons-react";
import { type ComponentType } from "react";
import { Hint } from "@/components/primitives";
import { DropdownItem, ToolbarDropdown } from "@/components/ToolbarDropdown";
import styles from "./EntryReader.module.css";

/** Toolbar and tab-strip pieces shared by the article reader and the story reader, so both look and behave the same. */

/** Where the panel buttons go: the tab strip on any desktop reader, however narrow (it is 64px, so it fits a reader docked beside a story or in the workbench), and a "Panels" menu in the toolbar on a phone. */
export function readerPanelMode(isMobile: boolean): "strip" | "menu" {
  return isMobile ? "menu" : "strip";
}

export interface ReaderTab<Id extends string = string> {
  id: Id;
  label: string;
  icon: ComponentType<IconProps>;
  /** One plain line for the tab's hover card. */
  hint: string;
  shortcut?: string;
  badge?: number;
  /** When set, the tab carries a red dot and this text names why (e.g. "1 stage failed"). */
  alert?: string;
  /** Drawn after a divider, apart from the reading tabs. */
  trailing?: boolean;
}

/** Bookmark, Star and Mark unread as icon toggles that fill when on. */
export function ReaderStateToggles({
  bookmarked,
  starred,
  unread,
  onBookmark,
  onStar,
  onToggleRead,
  noun = "article",
}: {
  bookmarked: boolean;
  starred: boolean;
  unread: boolean;
  onBookmark: () => void;
  onStar: () => void;
  onToggleRead: () => void;
  /** "article" or "story", for the hover text. */
  noun?: string;
}) {
  const readTitle = unread ? "Mark read" : "Mark unread";
  return (
    <>
      <Hint
        title={bookmarked ? "Remove bookmark" : "Bookmark"}
        body={bookmarked ? `Take this ${noun} off your reading list.` : `Save this ${noun} to read later.`}
        aside={<kbd>b</kbd>}
        align="end"
      >
        <button
          className={`${styles.iconBtn} ${bookmarked ? styles.iconBtnOn : ""}`}
          onClick={onBookmark}
          aria-label={bookmarked ? "Remove bookmark" : "Bookmark"}
          aria-pressed={bookmarked}
        >
          {bookmarked ? <IconBookmarkFilled size={17} aria-hidden /> : <IconBookmark size={17} stroke={1.75} aria-hidden />}
        </button>
      </Hint>
      <Hint
        title={starred ? "Unstar" : "Star"}
        body={starred ? `Remove the star from this ${noun}.` : `Mark this ${noun} as important.`}
        aside={<kbd>s</kbd>}
        align="end"
      >
        <button
          className={`${styles.iconBtn} ${starred ? styles.iconBtnOn : ""}`}
          onClick={onStar}
          aria-label={starred ? "Unstar" : "Star"}
          aria-pressed={starred}
        >
          {starred ? <IconStarFilled size={17} aria-hidden /> : <IconStar size={17} stroke={1.75} aria-hidden />}
        </button>
      </Hint>
      <Hint
        title={readTitle}
        body={unread ? `This ${noun} is unread. Mark it read.` : `Put this ${noun} back in your unread list.`}
        aside={<kbd>m</kbd>}
        align="end"
      >
        <button
          className={`${styles.iconBtn} ${unread ? styles.iconBtnOn : ""}`}
          onClick={onToggleRead}
          aria-label={readTitle}
          aria-pressed={unread}
        >
          {unread ? <IconMailFilled size={17} aria-hidden /> : <IconMailOpened size={17} stroke={1.75} aria-hidden />}
        </button>
      </Hint>
    </>
  );
}

/** The "Panels" menu in a phone's toolbar. Renders nothing on desktop, where the tab strip carries the panels. */
export function ReaderToolbarPanels<Id extends string>({
  tabs,
  active,
  onToggle,
  mode,
}: {
  tabs: ReaderTab<Id>[];
  active: string | null;
  onToggle: (id: Id) => void;
  mode: "strip" | "menu";
}) {
  if (mode === "strip" || tabs.length === 0) return null;
  return (
    <>
      <ToolbarDropdown label="Panels">
        {tabs.map((t) => {
          const Icon = t.icon;
          return (
            <DropdownItem
              key={t.id}
              icon={<Icon size={14} stroke={1.75} aria-hidden />}
              label={t.alert ? `${t.label} (${t.alert})` : t.badge ? `${t.label} (${t.badge})` : t.label}
              active={active === t.id}
              onClick={() => onToggle(t.id)}
            />
          );
        })}
      </ToolbarDropdown>
      <div className={styles.topBarDivider} />
    </>
  );
}

/** The vertical tab strip docked at the reader's right edge, full height: an icon over a label per panel, the open one lit. Clicking the open tab closes it. */
export function ReaderTabStrip<Id extends string>({
  tabs,
  active,
  onToggle,
  label,
}: {
  tabs: ReaderTab<Id>[];
  active: string | null;
  onToggle: (id: Id) => void;
  label: string;
}) {
  return (
    <nav className={styles.tabStrip} aria-label={label}>
      {tabs.map((t) => {
        const on = active === t.id;
        const Icon = t.icon;
        return (
          <div key={t.id} className={styles.tabSlot}>
            {t.trailing && <div className={styles.tabDivider} />}
            <Hint
              title={t.label}
              body={t.hint}
              aside={t.alert ?? (t.shortcut ? <kbd>{t.shortcut}</kbd> : undefined)}
              place="left"
              align="center"
            >
              <button className={`${styles.tab} ${on ? styles.tabOn : ""}`} onClick={() => onToggle(t.id)} aria-pressed={on}>
                <Icon size={19} stroke={1.75} aria-hidden />
                <span className={styles.tabLabel}>{t.label}</span>
                {!!t.badge && <span className={styles.tabBadge}>{t.badge > 999 ? "999+" : t.badge}</span>}
                {t.alert && <span className={styles.tabAlert} role="img" aria-label={t.alert} />}
              </button>
            </Hint>
          </div>
        );
      })}
    </nav>
  );
}
