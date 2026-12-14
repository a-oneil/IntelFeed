/**
 * Shared cell components for every DataTable in the app.
 *
 * When these were private helpers inside WorkbenchPage, tables elsewhere (campaigns, glossary, watchlist) wrote their own markup for muted text, dates and counts, and drifted from the common style. Import from here instead.
 */
import { IconExternalLink } from "@tabler/icons-react";
import { formatDate } from "@/utils/formatDate";
import table from "./DataTable.module.css";
import styles from "./cells.module.css";
import { Hint } from "@/components/primitives";

/** Muted text truncated with an ellipsis; the default for secondary fields. */
export function MetaCell({ value }: { value: string | null | undefined }) {
  if (!value) return <span className={table.zero}>·</span>;
  return <span className={`${styles.meta} ${table.ellipsis}`} title={value}>{value}</span>;
}

/** Primary label of a row: the column you'd click to open the item. */
export function NameCell({ value, title }: { value: string; title?: string }) {
  return <span className={`${styles.name} ${table.ellipsis}`} title={title ?? value}>{value}</span>;
}

export function DateCell({ value }: { value: string | null | undefined }) {
  if (!value) return <span className={table.zero}>·</span>;
  return (
    <span className={table.dateCell} title={new Date(value).toLocaleString()}>
      {formatDate(value)}
    </span>
  );
}

export function NumCell({ value, tone }: { value: number | null | undefined; tone?: string }) {
  if (!value) return <span className={table.zero}>·</span>;
  return <span className={`${table.count} ${tone ? table[tone] : ""}`}>{value}</span>;
}

/** External link cell; stops propagation so a click doesn't also open the row. */
export function LinkCell({ href, label }: { href: string | null | undefined; label?: string }) {
  if (!href) return <span className={table.zero}>·</span>;
  let text = label;
  if (!text) {
    try {
      text = new URL(href).hostname.replace(/^www\./, "");
    } catch {
      text = href;
    }
  }
  return (
    <a
      className={`${styles.link} ${table.ellipsis}`}
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      title={href}
      onClick={(e) => e.stopPropagation()}
    >
      {text} <IconExternalLink size={14} stroke={1.75} aria-hidden />
    </a>
  );
}

/** Row actions pinned to a `sticky: "right"` column. Clicks never reach the row, so an action can't also trigger the row's navigation. */
export function ActionsCell({ children }: { children: React.ReactNode }) {
  return (
    <span className={styles.actions} onClick={(e) => e.stopPropagation()}>
      {children}
    </span>
  );
}

/** The shared row-action button. Muted until hovered. */
export function RowActionButton({
  children,
  onClick,
  title,
  danger = false,
  disabled = false,
}: {
  children: React.ReactNode;
  onClick: () => void;
  title?: string;
  danger?: boolean;
  disabled?: boolean;
}) {
  return (
    <Hint title={title}>
      <button
        type="button"
        className={`${styles.rowAction} ${danger ? styles.rowActionDanger : ""}`}
        onClick={onClick}
        aria-label={title}
        disabled={disabled}
      >
        {children}
      </button>
    </Hint>
  );
}
