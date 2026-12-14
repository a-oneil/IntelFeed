import { IconX } from "@tabler/icons-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import type { EntryTag } from "@/api/types";
import { Chip } from "@/components/primitives/Chip";
import { useRemoveTagFromEntry } from "@/hooks/useTags";
import { useIsVisitor } from "@/stores/authStore";
import { useUIStore } from "@/stores/uiStore";
import styles from "./TagChips.module.css";

import { Hint } from "@/components/primitives";
/** Chips shown inline before the rest fold into `+N`. */
export const TAG_CHIP_CAP = 3;

/** Tags promoted to chips, in the order the entry carries them. */
export function chipTags(tags: EntryTag[] | undefined): EntryTag[] {
  return (tags ?? []).filter((t) => t.display_as_chip);
}

function chipTitle(tag: EntryTag): string {
  const lines = [tag.description || tag.name];
  lines.push(tag.personal ? "Only you see this tag" : "Everyone sees this tag");
  lines.push(`Click to see everything tagged "${tag.name}"`);
  return lines.join("\n");
}

const UNTINTED = "#6B7280";

interface ChipItemProps {
  tag: EntryTag;
  entryId?: string;
  /** Absent for a visitor: the pivot opens Search, which is signed-in only. */
  onPivot?: (name: string) => void;
}

/** One analyst-authored chip: a solid Chip in the tag's own color (foreground derived from that color, so no choice of tint is unreadable), plus a hover/focus × that takes the tag off this entry. */
function TagChipItem({ tag, entryId, onPivot }: ChipItemProps) {
  const remove = useRemoveTagFromEntry();
  // A global tag's row is everyone's; taking it off the entry from a one-click × on a card is too easy a way to remove it for the whole team. That stays in the reader's Tags panel, which is a deliberate action.
  const canRemove = !!entryId && !!tag.id && !tag.is_global;

  return (
    <span className={styles.item}>
      <Chip
        tone="solid"
        tint={tag.color || UNTINTED}
        size="sm"
        className={styles.chip}
        title={chipTitle(tag)}
        onClick={onPivot ? () => onPivot(tag.name) : undefined}
      >
        <span className={styles.label}>{tag.name}</span>
      </Chip>
      {canRemove && (
        <Hint title={`Remove "${tag.name}" from this entry`}>
          <button
            type="button"
            className={styles.remove}
            aria-label={`Remove "${tag.name}" from this entry`}
            disabled={remove.isPending}
            onClick={(e) => {
              e.stopPropagation();
              remove.mutate(
                { entryId: entryId!, tagId: tag.id! },
                { onError: () => toast.error(`Couldn't remove "${tag.name}"`) },
              );
            }}
          >
            <IconX size={12} stroke={2} aria-hidden />
          </button>
        </Hint>
      )}
    </span>
  );
}

interface TagChipsProps {
  /** The entry's tags; only the ones promoted to chips render. */
  tags?: EntryTag[];
  /** Needed for the × to remove a chip; without it chips are read-only. */
  entryId?: string;
}

/** The analyst-authored lead of the badge row: tags promoted to chips. Capped at TAG_CHIP_CAP with a `+N` popover for the rest, mirroring the PIR chip, so an entry carrying many tags can't wrap the badge row onto a second line. */
export function TagChips({ tags, entryId }: TagChipsProps) {
  const chips = chipTags(tags);
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const popoverRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ top: 0, left: 0 });
  const setHeaderSearchQuery = useUIStore((s) => s.setHeaderSearchQuery);
  const navigate = useNavigate();
  // A visitor's chips are labels: no pivot into Search, no × to untag.
  const isVisitor = useIsVisitor();

  const pivot = useCallback(
    (name: string) => {
      setHeaderSearchQuery(`tag:"${name.replace(/"/g, '\\"')}"`);
      navigate("/search");
      setOpen(false);
    },
    [setHeaderSearchQuery, navigate],
  );
  const chipProps = isVisitor ? { entryId: undefined, onPivot: undefined } : { entryId, onPivot: pivot };

  useEffect(() => {
    if (!open) return;
    if (triggerRef.current) {
      const rect = triggerRef.current.getBoundingClientRect();
      setPos({ top: rect.bottom + 4, left: rect.left });
    }
    const handleClick = (e: MouseEvent) => {
      if (triggerRef.current?.contains(e.target as Node) || popoverRef.current?.contains(e.target as Node)) return;
      setOpen(false);
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    const handleScroll = () => setOpen(false);
    document.addEventListener("mousedown", handleClick);
    document.addEventListener("keydown", handleKey);
    window.addEventListener("scroll", handleScroll, true);
    return () => {
      document.removeEventListener("mousedown", handleClick);
      document.removeEventListener("keydown", handleKey);
      window.removeEventListener("scroll", handleScroll, true);
    };
  }, [open]);

  if (chips.length === 0) return null;

  const shown = chips.slice(0, TAG_CHIP_CAP);
  const rest = chips.slice(TAG_CHIP_CAP);

  return (
    // Clicks inside the chip group must not also open the entry card.
    <span className={styles.group} onClick={(e) => e.stopPropagation()}>
      {shown.map((tag) => (
        <TagChipItem key={tag.id ?? tag.name} tag={tag} {...chipProps} />
      ))}
      {rest.length > 0 && (
        <button
          ref={triggerRef}
          type="button"
          className={styles.more}
          aria-haspopup="true"
          aria-expanded={open}
          title={rest.map((t) => t.name).join(", ")}
          onClick={() => setOpen((o) => !o)}
        >
          +{rest.length}
        </button>
      )}
      {open &&
        createPortal(
          <div
            ref={popoverRef}
            className={styles.popover}
            style={{ top: pos.top, left: pos.left }}
            onClick={(e) => e.stopPropagation()}
          >
            {rest.map((tag) => (
              <TagChipItem key={tag.id ?? tag.name} tag={tag} {...chipProps} />
            ))}
          </div>,
          document.body,
        )}
    </span>
  );
}
