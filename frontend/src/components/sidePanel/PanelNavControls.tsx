/** The close X and Back at the start of a profile's top bar, where the article reader keeps its close button. Shared by the full profile page and the side panels. */
import { IconArrowLeft, IconChevronLeft, IconX } from "@tabler/icons-react";
import { useIsMobile } from "@/hooks/useMediaQuery";
import { Hint } from "@/components/primitives";
import styles from "./AppSidePanel.module.css";

/** Back to the previous page of a panel (an entity that led to this one). Shared with the article reader's Intel tab. */
export function PanelBackButton({ backTo, onBack }: { backTo?: string; onBack: () => void }) {
  return (
    <Hint title={`Back to ${backTo || "the previous page"}`}>
      <button className={styles.iconBtn} onClick={onBack} aria-label="Back">
        <IconArrowLeft size={16} stroke={1.75} aria-hidden />
      </button>
    </Hint>
  );
}

/** On desktop the close X (as the article reader has) and Back; on a phone "‹ Back", which closes from the first page. */
export function PanelNavControls({
  canGoBack,
  backTo,
  onBack,
  onClose,
  closeLabel = "Close panel",
  escCloses = true,
}: {
  canGoBack: boolean;
  /** Name of the page Back returns to. */
  backTo?: string;
  onBack: () => void;
  onClose: () => void;
  /** What the X says it closes. */
  closeLabel?: string;
  /** Whether Escape also closes it (named in the X's hint). */
  escCloses?: boolean;
}) {
  const isMobile = useIsMobile();
  if (isMobile) {
    return (
      <button className={styles.backText} onClick={canGoBack ? onBack : onClose}>
        <IconChevronLeft size={16} stroke={1.75} aria-hidden />
        Back
      </button>
    );
  }
  return (
    <>
      <Hint title={closeLabel} aside={escCloses ? <kbd>Esc</kbd> : undefined}>
        <button className={styles.iconBtn} onClick={onClose} aria-label={closeLabel}>
          <IconX size={16} stroke={1.75} aria-hidden />
        </button>
      </Hint>
      {canGoBack && <PanelBackButton backTo={backTo} onBack={onBack} />}
    </>
  );
}

