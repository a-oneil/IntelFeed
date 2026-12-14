import { Hint } from "./Hint";
import styles from "./Segmented.module.css";

export interface SegmentedOption<T extends string> {
  value: T;
  label: React.ReactNode;
  /** The segment's name. A native tooltip on its own; with `hint`, the card's bold title and the button's accessible name instead. */
  title?: string;
  /** Explain the segment with a hover card rather than a native tooltip — use it when the name alone doesn't say what the mode does. */
  hint?: { body: React.ReactNode; aside?: React.ReactNode };
  disabled?: boolean;
  /** Tab wiring: the tab's own id and the id of the panel it controls. */
  id?: string;
  controls?: string;
}

interface SegmentedProps<T extends string> {
  options: SegmentedOption<T>[];
  value: T;
  onChange: (value: T) => void;
  /** Names the group for screen readers, e.g. "Matrix domain". */
  label: string;
  /** "tablist" when the segments swap the whole view below (Ransomware, Vendor Watch), "group" when they only reshape it (matrix window, rule lens). */
  role?: "tablist" | "group";
  size?: "md" | "sm";
  className?: string;
}

/** The app's one segmented switch. It replaces four near-identical copies (ExposurePage `.seg`, AttackMatrixSection `.segmented`, RuleLibrary `.lens`, RansomwareSection `.tabs`) that used three different paddings and two radii in neighboring page headers. */
export function Segmented<T extends string>({
  options,
  value,
  onChange,
  label,
  role = "group",
  size = "md",
  className,
}: SegmentedProps<T>) {
  const isTabs = role === "tablist";
  return (
    <div
      className={[styles.track, size === "sm" ? styles.sm : "", className || ""]
        .filter(Boolean)
        .join(" ")}
      role={role}
      aria-label={label}
    >
      {options.map((opt) => {
        const selected = opt.value === value;
        const button = (
          <button
            key={opt.value}
            type="button"
            className={styles.segment}
            id={opt.id}
            role={isTabs ? "tab" : undefined}
            aria-selected={isTabs ? selected : undefined}
            aria-controls={isTabs ? opt.controls : undefined}
            aria-pressed={isTabs ? undefined : selected}
            title={opt.hint ? undefined : opt.title}
            aria-label={opt.hint ? opt.title : undefined}
            disabled={opt.disabled}
            onClick={() => onChange(opt.value)}
          >
            {opt.label}
          </button>
        );
        if (!opt.hint) return button;
        return (
          <Hint key={opt.value} title={opt.title ?? opt.label} body={opt.hint.body} aside={opt.hint.aside}>
            {button}
          </Hint>
        );
      })}
    </div>
  );
}
