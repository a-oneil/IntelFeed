import { IconChevronDown } from "@tabler/icons-react";
import { useState, useRef, useEffect, useLayoutEffect, type ReactNode, type CSSProperties } from "react";
import { createPortal } from "react-dom";
import { Hint } from "@/components/primitives";
import styles from "./ToolbarDropdown.module.css";

interface ToolbarDropdownProps {
  label: string;
  icon?: ReactNode;
  children: ReactNode;
  /** Replaces the trigger's own look, to match the buttons beside it. */
  triggerClassName?: string;
  title?: string;
  /** Replaces the trigger's icon and visible label (the label stays as its accessible name), e.g. an avatar. */
  trigger?: ReactNode;
  /** Leaves out the chevron, for a bare icon trigger such as "···". */
  hideChevron?: boolean;
  /** Hover card for the trigger, used in place of the native `title` (an icon-only trigger needs one). */
  hint?: { title: string; body?: string };
}

export function ToolbarDropdown({ label, icon, children, triggerClassName, title, trigger, hideChevron, hint }: ToolbarDropdownProps) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const [panelStyle, setPanelStyle] = useState<CSSProperties>({});

  useLayoutEffect(() => {
    if (!open || !triggerRef.current) return;
    const isMobile = window.matchMedia("(max-width: 767px)").matches;
    if (isMobile) {
      setPanelStyle({});
      return;
    }
    const update = () => {
      if (!triggerRef.current) return;
      const rect = triggerRef.current.getBoundingClientRect();
      setPanelStyle({
        position: "fixed",
        top: rect.bottom + 4,
        right: window.innerWidth - rect.right,
      });
    };
    update();
    window.addEventListener("resize", update);
    window.addEventListener("scroll", update, true);
    return () => {
      window.removeEventListener("resize", update);
      window.removeEventListener("scroll", update, true);
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;

    function handleClickOutside(e: MouseEvent) {
      const target = e.target as Node;
      if (containerRef.current?.contains(target)) return;
      if (panelRef.current?.contains(target)) return;
      setOpen(false);
    }

    function handleEscape(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setOpen(false);
      }
    }

    document.addEventListener("mousedown", handleClickOutside);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
      document.removeEventListener("keydown", handleEscape);
    };
  }, [open]);

  const button = (
    <button
      ref={triggerRef}
      className={triggerClassName ? `${triggerClassName} ${styles.triggerCustom}` : `${styles.trigger} ${open ? styles.triggerOpen : ""}`}
      onClick={() => setOpen(!open)}
      title={hint ? undefined : title}
      aria-expanded={open}
      aria-haspopup="true"
      aria-label={label}
    >
      {trigger ?? (
        <>
          {icon && <span className={styles.triggerIcon}>{icon}</span>}
          <span className={styles.triggerLabel}>{label}</span>
        </>
      )}
      {!hideChevron && (
        <IconChevronDown size={10} stroke={2} className={styles.chevron} aria-hidden />
      )}
    </button>
  );

  return (
    <div className={styles.container} ref={containerRef}>
      {hint ? (
        <Hint title={hint.title} body={hint.body} align="end" disabled={open}>
          {button}
        </Hint>
      ) : (
        button
      )}

      {open && createPortal(
        <div
          ref={panelRef}
          className={styles.panel}
          role="menu"
          style={panelStyle}
          onClick={() => setOpen(false)}
        >
          {children}
        </div>,
        document.body,
      )}
    </div>
  );
}

interface DropdownItemProps {
  icon?: ReactNode;
  label: string;
  onClick?: () => void;
  href?: string;
  /** Link items open a new tab unless told otherwise (Settings → Reading). */
  newTab?: boolean;
  active?: boolean;
  shortcut?: string;
  title?: string;
  disabled?: boolean;
}

export function DropdownItem({
  icon,
  label,
  onClick,
  href,
  newTab = true,
  active,
  shortcut,
  title,
  disabled,
}: DropdownItemProps) {
  const className = `${styles.item} ${active ? styles.itemActive : ""}`;

  if (href) {
    return (
      <a
        className={className}
        href={href}
        target={newTab ? "_blank" : undefined}
        rel="noopener noreferrer"
        role="menuitem"
      >
        {icon && <span className={styles.itemIcon}>{icon}</span>}
        <span className={styles.itemLabel}>{label}</span>
        {shortcut && <span className={styles.itemShortcut}>{shortcut}</span>}
      </a>
    );
  }

  return (
    <button className={className} onClick={onClick} role="menuitem" title={title} disabled={disabled}>
      {icon && <span className={styles.itemIcon}>{icon}</span>}
      <span className={styles.itemLabel}>{label}</span>
      {shortcut && <span className={styles.itemShortcut}>{shortcut}</span>}
    </button>
  );
}

interface DropdownSubMenuProps {
  label: string;
  icon?: ReactNode;
  children: ReactNode;
}

export function DropdownSubMenu({ label, icon, children }: DropdownSubMenuProps) {
  return (
    <div className={styles.subMenu}>
      <div className={styles.subMenuLabel}>
        {icon && <span className={styles.itemIcon}>{icon}</span>}
        {label}
      </div>
      <div className={styles.subMenuContent}>{children}</div>
    </div>
  );
}
