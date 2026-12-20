import type { KeyboardEvent, ReactNode } from "react";
import { useFocusTrap } from "@/hooks/useFocusTrap";
import styles from "./AutomationModal.module.css";

interface Props {
  /** The id of the title element, for aria-labelledby. */
  titleId: string;
  title: string;
  /** One line under the title, such as the name of the file or webhook the dialog is about. */
  subtitle?: string;
  onClose: () => void;
  /** When false, only the dialog's own buttons close it: not Escape, not a click outside. */
  dismissible?: boolean;
  children: ReactNode;
}

/** The dialog shell of the Automation page's modals: overlay, focus trap, title and Escape handling. */
export function AutomationModal({ titleId, title, subtitle, onClose, dismissible = true, children }: Props) {
  const trapRef = useFocusTrap<HTMLDivElement>();
  return (
    <div className={styles.overlay} onClick={dismissible ? onClose : undefined}>
      <div
        ref={trapRef}
        className={styles.modal}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e: KeyboardEvent) => {
          if (e.key === "Escape" && dismissible) onClose();
          // Keep list shortcuts (j/k/Enter) from reaching the table behind the dialog.
          e.stopPropagation();
        }}
      >
        <h3 id={titleId} className={subtitle ? styles.titleWithSubtitle : styles.title}>
          {title}
        </h3>
        {subtitle && <p className={styles.subtitle}>{subtitle}</p>}
        {children}
      </div>
    </div>
  );
}

/** The shared classes for controls inside an AutomationModal. */
export { styles as modalStyles };
