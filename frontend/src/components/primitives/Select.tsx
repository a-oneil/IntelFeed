import { IconCheck, IconChevronDown } from "@tabler/icons-react";
import {
  Children,
  Fragment,
  isValidElement,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type ReactElement,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import styles from "./Select.module.css";

/**
 * The app's dropdown: a themed replacement for a native `<select>`.
 *
 * Takes the same `<option>` / `<optgroup>` children a native select does (fragments, arrays and conditionals are flattened), so a call site keeps its option markup. `onChange` receives the chosen option's value as a string.
 *
 * The trigger is a `<button role="combobox">`, so `<label htmlFor>` and `aria-label` name it the way they name a select. The menu renders in a portal (it escapes the overflow clipping of toolbars, tables and modals) and swallows its own mousedown / Escape, so a popover or modal that closes on an outside click stays open while the menu is used.
 *
 * Keyboard: ↓ / ↑ / Enter / Space open it; in the menu ↑ ↓ Home End move, Enter / Space pick, Escape / Tab close, and typing jumps to the next label starting with those letters.
 */

export interface SelectProps {
  value: string | number | null | undefined;
  onChange: (value: string) => void;
  children: ReactNode;
  /** "field" is a bordered form control; "ghost" is borderless text with a chevron, for toolbars. */
  variant?: "field" | "ghost";
  size?: "sm" | "md";
  /** Added to the trigger, after the variant's own classes, so a call site can size or restyle it. */
  className?: string;
  /** Added to the menu panel. */
  menuClassName?: string;
  id?: string;
  disabled?: boolean;
  title?: string;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "aria-describedby"?: string;
  "aria-invalid"?: boolean;
  /** Stretch the trigger to its container's width. */
  fullWidth?: boolean;
  /** Put a filter box at the top of the menu, for long lists such as a hosted API's hundreds of models. Typing narrows the options by substring; ↑ ↓ Enter still work from the box. */
  searchable?: boolean;
  /** Placeholder for the filter box. */
  searchPlaceholder?: string;
}

interface Opt {
  value: string;
  label: string;
  disabled: boolean;
  group?: string;
  /** A muted number at the right of the option's row in the menu, from the option's `data-count`. The trigger never shows it. */
  count?: string;
}

function textOf(node: ReactNode): string {
  if (node == null || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (isValidElement(node)) return textOf((node.props as { children?: ReactNode }).children);
  return "";
}

function collect(children: ReactNode, out: Opt[], group?: string) {
  Children.forEach(children, (child) => {
    if (!isValidElement(child)) return;
    const el = child as ReactElement<Record<string, unknown>>;
    if (el.type === Fragment) {
      collect(el.props.children as ReactNode, out, group);
    } else if (el.type === "optgroup") {
      collect(el.props.children as ReactNode, out, String(el.props.label ?? ""));
    } else if (el.type === "option") {
      const label = textOf(el.props.children as ReactNode);
      const v = el.props.value;
      out.push({
        value: v === undefined || v === null ? label : String(v),
        label,
        disabled: !!el.props.disabled,
        group,
        count: el.props["data-count"] == null ? undefined : String(el.props["data-count"]),
      });
    }
  });
}

/** Which options a filter lets through, by substring of the label or value, ignoring case. An empty filter lets every option through. */
function filterOptions(options: Opt[], query: string): boolean[] {
  const q = query.trim().toLowerCase();
  return options.map((o) => !q || o.label.toLowerCase().includes(q) || o.value.toLowerCase().includes(q));
}

const MENU_GAP = 4;
const MENU_MAX_HEIGHT = 320;

export function Select({
  value,
  onChange,
  children,
  variant = "field",
  size = "md",
  className,
  menuClassName,
  id,
  disabled,
  title,
  fullWidth,
  searchable = false,
  searchPlaceholder = "Filter…",
  ...aria
}: SelectProps) {
  const options = useMemo(() => {
    const out: Opt[] = [];
    collect(children, out);
    return out;
  }, [children]);

  const current = value == null ? "" : String(value);
  // A native select whose value matches no option shows its first option; do the same.
  const selectedIndex = useMemo(() => {
    const i = options.findIndex((o) => o.value === current);
    return i >= 0 ? i : options.length ? 0 : -1;
  }, [options, current]);
  const selected = selectedIndex >= 0 ? options[selectedIndex] : undefined;

  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const [query, setQuery] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  const shown = useMemo(() => filterOptions(options, searchable ? query : ""), [options, query, searchable]);
  const [menuStyle, setMenuStyle] = useState<CSSProperties>({});
  const triggerRef = useRef<HTMLButtonElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const typeahead = useRef({ text: "", at: 0 });
  const autoId = useId();
  const listId = `${autoId}-list`;
  const optId = (i: number) => `${autoId}-opt-${i}`;

  const firstEnabled = useCallback(
    (from: number, step: 1 | -1) => {
      for (let i = from; i >= 0 && i < options.length; i += step) if (!options[i].disabled && shown[i]) return i;
      return -1;
    },
    [options, shown],
  );

  const openMenu = useCallback(() => {
    if (disabled || !options.length) return;
    setQuery("");
    setActive(selectedIndex >= 0 && !options[selectedIndex]?.disabled ? selectedIndex : firstEnabled(0, 1));
    setOpen(true);
  }, [disabled, options, selectedIndex, firstEnabled]);

  const close = useCallback((refocus = true) => {
    setOpen(false);
    if (refocus) triggerRef.current?.focus();
  }, []);

  const pick = useCallback(
    (i: number) => {
      const o = options[i];
      if (!o || o.disabled) return;
      close();
      if (o.value !== current) onChange(o.value);
    },
    [options, current, onChange, close],
  );

  // Place the menu under the trigger (or above it when there's no room below), at least as wide as the trigger.
  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      const t = triggerRef.current;
      if (!t) return;
      const r = t.getBoundingClientRect();
      const below = window.innerHeight - r.bottom - MENU_GAP - 8;
      const above = r.top - MENU_GAP - 8;
      const up = below < Math.min(MENU_MAX_HEIGHT, 160) && above > below;
      const maxHeight = Math.max(120, Math.min(MENU_MAX_HEIGHT, up ? above : below));
      const minWidth = r.width;
      // Clamp with the menu's measured width, which grows to its longest option; right-align it to the trigger when it would overflow.
      const width = Math.max(listRef.current?.offsetWidth ?? 0, minWidth, 160);
      const vw = window.innerWidth;
      const preferred = r.left + width > vw - 8 ? r.right - width : r.left;
      const left = Math.max(8, Math.min(preferred, vw - width - 8));
      setMenuStyle(
        up
          ? { left, bottom: window.innerHeight - r.top + MENU_GAP, minWidth, maxHeight }
          : { left, top: r.bottom + MENU_GAP, minWidth, maxHeight },
      );
    };
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [open]);

  // Focus the list (or its filter box) on open so keys land there.
  useEffect(() => {
    if (open) (searchRef.current ?? listRef.current)?.focus({ preventScroll: true });
  }, [open]);

  // Keep the active option in view.
  useEffect(() => {
    if (!open || active < 0) return;
    document.getElementById(optId(active))?.scrollIntoView?.({ block: "nearest" });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, active]);

  // Close on a mousedown anywhere outside the trigger and the menu.
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node;
      if (triggerRef.current?.contains(t) || listRef.current?.contains(t)) return;
      close(false);
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open, close]);

  const onTriggerKey = (e: KeyboardEvent<HTMLButtonElement>) => {
    if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) {
      // Stopped as well as prevented: page-level shortcut handlers (j/k/Enter in the entry list) would otherwise act on the same key.
      e.preventDefault();
      e.stopPropagation();
      openMenu();
    }
  };

  const onListKey = (e: KeyboardEvent<HTMLDivElement>) => {
    // Keep the key from reaching a surrounding popover's or modal's document listener (Escape would close it too).
    e.stopPropagation();
    switch (e.key) {
      case "ArrowDown": {
        e.preventDefault();
        const n = firstEnabled(active + 1, 1);
        if (n >= 0) setActive(n);
        break;
      }
      case "ArrowUp": {
        e.preventDefault();
        const n = firstEnabled(active - 1, -1);
        if (n >= 0) setActive(n);
        break;
      }
      case "Home":
        if (searchable) break; // moves the caret in the filter box
        e.preventDefault();
        setActive(firstEnabled(0, 1));
        break;
      case "End":
        if (searchable) break;
        e.preventDefault();
        setActive(firstEnabled(options.length - 1, -1));
        break;
      case " ":
        if (searchable) break; // a space typed into the filter box
        e.preventDefault();
        pick(active);
        break;
      case "Enter":
        e.preventDefault();
        pick(active);
        break;
      case "Escape":
        e.preventDefault();
        close();
        break;
      case "Tab":
        close();
        break;
      default:
        if (!searchable && e.key.length === 1 && !e.metaKey && !e.ctrlKey && !e.altKey) {
          const now = Date.now();
          const ta = typeahead.current;
          ta.text = now - ta.at > 700 ? e.key.toLowerCase() : ta.text + e.key.toLowerCase();
          ta.at = now;
          const start = ta.text.length === 1 ? active + 1 : active;
          for (let k = 0; k < options.length; k++) {
            const i = (start + k + options.length) % options.length;
            if (!options[i].disabled && options[i].label.toLowerCase().startsWith(ta.text)) {
              setActive(i);
              break;
            }
          }
        }
    }
  };

  const triggerClass = [
    styles.trigger,
    variant === "ghost" ? styles.ghost : styles.field,
    size === "sm" ? styles.sm : "",
    fullWidth ? styles.fullWidth : "",
    open ? styles.open : "",
    className ?? "",
  ]
    .filter(Boolean)
    .join(" ");

  // The options the filter lets through, each under its group's header.
  const optionNodes = () => {
    let lastGroup: string | undefined;
    return options.map((o, i) => {
      if (!shown[i]) return null;
      const header =
        o.group !== undefined && o.group !== lastGroup ? (
          <div key={`g-${i}`} className={styles.groupLabel} role="presentation">
            {o.group}
          </div>
        ) : null;
      lastGroup = o.group;
      return (
        <Fragment key={`${o.value}-${i}`}>
          {header}
          <div
            id={optId(i)}
            role="option"
            aria-selected={i === selectedIndex}
            aria-disabled={o.disabled || undefined}
            data-value={o.value}
            className={[
              styles.option,
              o.group !== undefined ? styles.inGroup : "",
              i === active ? styles.active : "",
              i === selectedIndex ? styles.selected : "",
              o.disabled ? styles.disabled : "",
            ]
              .filter(Boolean)
              .join(" ")}
            onMouseEnter={() => !o.disabled && setActive(i)}
            onClick={() => pick(i)}
          >
            <span className={styles.optionLabel}>{o.label}</span>
            {o.count !== undefined && <span className={styles.optionCount}>{o.count}</span>}
            {i === selectedIndex && <IconCheck size={14} stroke={1.75} className={styles.check} aria-hidden />}
          </div>
        </Fragment>
      );
    });
  };

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        id={id}
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        aria-activedescendant={open && active >= 0 ? optId(active) : undefined}
        data-select=""
        data-value={current}
        className={triggerClass}
        disabled={disabled}
        title={title}
        onClick={() => (open ? close() : openMenu())}
        onKeyDown={onTriggerKey}
        {...aria}
      >
        <span className={`${styles.label} ${selected?.disabled ? styles.placeholder : ""}`}>{selected?.label ?? ""}</span>
        <IconChevronDown stroke={1.75} className={styles.chevron} aria-hidden />
      </button>
      {open &&
        createPortal(
          // A plain menu is itself the listbox. A searchable one is a container: the filter box sits above an inner listbox, because a text box can't be inside a listbox.
          <div
            ref={listRef}
            id={searchable ? undefined : listId}
            role={searchable ? undefined : "listbox"}
            tabIndex={-1}
            aria-label={searchable ? undefined : aria["aria-label"]}
            aria-labelledby={searchable || aria["aria-label"] ? undefined : id}
            aria-activedescendant={!searchable && active >= 0 ? optId(active) : undefined}
            className={`${styles.menu} ${menuClassName ?? ""}`}
            style={menuStyle}
            onKeyDown={onListKey}
            // Swallowed so an enclosing popover's outside-click listener doesn't see a click on this (portaled) menu.
            onMouseDown={(e) => e.stopPropagation()}
            onClick={(e) => e.stopPropagation()}
          >
            {searchable ? (
              <>
                <input
                  ref={searchRef}
                  type="text"
                  role="searchbox"
                  className={styles.search}
                  placeholder={searchPlaceholder}
                  aria-label={searchPlaceholder}
                  aria-controls={listId}
                  aria-activedescendant={active >= 0 ? optId(active) : undefined}
                  value={query}
                  onChange={(e) => {
                    setQuery(e.target.value);
                    // A new filter moves the active option to the first enabled match.
                    const next = filterOptions(options, e.target.value);
                    setActive(options.findIndex((o, i) => next[i] && !o.disabled));
                  }}
                  autoComplete="off"
                  spellCheck={false}
                />
                <div
                  id={listId}
                  role="listbox"
                  aria-label={aria["aria-label"]}
                  aria-labelledby={aria["aria-label"] ? undefined : id}
                  className={styles.searchList}
                >
                  {optionNodes()}
                  {!shown.some(Boolean) && <div className={styles.noMatch}>No matches</div>}
                </div>
              </>
            ) : (
              optionNodes()
            )}
          </div>,
          document.body,
        )}
    </>
  );
}
