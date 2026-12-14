import { IconTypography } from "@tabler/icons-react";
import { useCallback, useState, useRef, useEffect, useLayoutEffect, type CSSProperties, type RefObject } from "react";
import { createPortal } from "react-dom";
import { toast } from "sonner";
import { useUIStore, type ReaderEntityUnderline } from "@/stores/uiStore";
import {
  READING_DEFAULTS,
  saveReadingPrefs,
  useReadingPrefs,
  type ReaderFontSize,
  type ReaderLineHeight,
  type ReaderMaxWidth,
  type ReadingPrefs,
} from "@/hooks/useReadingPrefs";
import { ROLE_FONTS, fontLabel } from "@/utils/fonts";
import styles from "./ReaderTypography.module.css";

import { Hint, Select } from "@/components/primitives";
const FONT_SIZES: { value: ReaderFontSize; label: string }[] = [
  { value: 13, label: "13" },
  { value: 14, label: "14" },
  { value: 15, label: "15" },
  { value: 16, label: "16" },
  { value: 18, label: "18" },
  { value: 20, label: "20" },
];

const LINE_HEIGHTS: { value: ReaderLineHeight; label: string }[] = [
  { value: 1.4, label: "Tight" },
  { value: 1.6, label: "Normal" },
  { value: 1.7, label: "Relaxed" },
  { value: 1.8, label: "Loose" },
  { value: 2.0, label: "Double" },
];

const MAX_WIDTHS: { value: ReaderMaxWidth; label: string }[] = [
  { value: 600, label: "Narrow" },
  { value: 720, label: "Medium" },
  { value: 860, label: "Wide" },
  { value: 1000, label: "Extra wide" },
  { value: 0, label: "Full" },
];

const UNDERLINES: { value: ReaderEntityUnderline; label: string }[] = [
  { value: "first", label: "First mention" },
  { value: "all", label: "Every mention" },
  { value: "off", label: "None" },
];

interface ReaderTypographyProps {
  /**
   * Opened from somewhere else (the reader's More menu, when the reader is narrow):
   * no Aa button is drawn, and the popover hangs under this element instead.
   */
  anchorRef?: RefObject<HTMLElement | null>;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
}

export function ReaderTypography({ anchorRef, open: openProp, onOpenChange }: ReaderTypographyProps = {}) {
  const [openState, setOpenState] = useState(false);
  const controlled = openProp !== undefined;
  const open = controlled ? openProp : openState;
  const setOpen = useCallback(
    (next: boolean) => {
      if (!controlled) setOpenState(next);
      onOpenChange?.(next);
    },
    [controlled, onOpenChange],
  );
  const containerRef = useRef<HTMLDivElement>(null);
  const ownTriggerRef = useRef<HTMLButtonElement>(null);
  const triggerRef = anchorRef ?? ownTriggerRef;
  const panelRef = useRef<HTMLDivElement>(null);
  const [panelStyle, setPanelStyle] = useState<CSSProperties>({});
  const prefs = useReadingPrefs();
  const fontSize = prefs.reader_font_size;
  const lineHeight = prefs.reader_line_height;
  const maxWidth = prefs.reader_max_width;
  const readerFont = prefs.font_reader;
  // Saved on the account (Settings → Reading), so the reader looks the same on every device.
  const save = (patch: Partial<ReadingPrefs>) => {
    saveReadingPrefs(patch).catch(() => toast.error("Couldn't save the reader setting"));
  };
  const setFontSize = (v: ReaderFontSize) => save({ reader_font_size: v });
  const setLineHeight = (v: ReaderLineHeight) => save({ reader_line_height: v });
  const setMaxWidth = (v: ReaderMaxWidth) => save({ reader_max_width: v });
  const highlightEntities = useUIStore((s) => s.readerHighlightEntities);
  const setHighlightEntities = useUIStore((s) => s.setReaderHighlightEntities);
  const entityUnderline = useUIStore((s) => s.readerEntityUnderline);
  const setEntityUnderline = useUIStore((s) => s.setReaderEntityUnderline);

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
  }, [open, triggerRef]);

  useEffect(() => {
    if (!open) return;
    function handleClickOutside(e: MouseEvent) {
      const target = e.target as Node;
      if (containerRef.current?.contains(target)) return;
      if (panelRef.current?.contains(target)) return;
      setOpen(false);
    }
    function handleEscape(e: KeyboardEvent) {
      if (e.key !== "Escape") return;
      // Escape closes this popover only, not the side panel or the article behind it.
      e.stopPropagation();
      setOpen(false);
    }
    document.addEventListener("mousedown", handleClickOutside);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
      document.removeEventListener("keydown", handleEscape);
    };
  }, [open, setOpen]);

  return (
    <div className={styles.container} ref={containerRef}>
      {!anchorRef && (
      <Hint title="Reader typography">
        <button
          ref={ownTriggerRef}
          className={`${styles.trigger} ${open ? styles.triggerOpen : ""}`}
          onClick={() => setOpen(!open)}
          aria-expanded={open}
          aria-haspopup="true"
          aria-label="Typography settings"
        >
          <IconTypography size={16} stroke={1.75} aria-hidden />
        </button>
      </Hint>
      )}

      {open && createPortal(
        <div ref={panelRef} className={styles.panel} style={panelStyle}>
          <div className={styles.group}>
            <label className={styles.label} htmlFor="reader-font">Font</label>
            <Select
              id="reader-font"
              size="sm"
              fullWidth
              value={readerFont}
              onChange={(v) => save({ font_reader: v })}
            >
              {ROLE_FONTS.reader.map((id) => (
                <option key={id} value={id}>
                  {fontLabel(id)}
                </option>
              ))}
            </Select>
          </div>

          <div className={styles.group}>
            <label className={styles.label}>Font size</label>
            <div className={styles.options}>
              {FONT_SIZES.map((s) => (
                <button
                  key={s.value}
                  className={`${styles.option} ${fontSize === s.value ? styles.optionActive : ""}`}
                  onClick={() => setFontSize(s.value)}
                >
                  {s.label}
                </button>
              ))}
            </div>
          </div>

          <div className={styles.group}>
            <label className={styles.label}>Line spacing</label>
            <div className={styles.options}>
              {LINE_HEIGHTS.map((h) => (
                <button
                  key={h.value}
                  className={`${styles.option} ${lineHeight === h.value ? styles.optionActive : ""}`}
                  onClick={() => setLineHeight(h.value)}
                >
                  {h.label}
                </button>
              ))}
            </div>
          </div>

          <div className={styles.group}>
            <label className={styles.label}>Content width</label>
            <div className={styles.options}>
              {MAX_WIDTHS.map((w) => (
                <button
                  key={w.value}
                  className={`${styles.option} ${maxWidth === w.value ? styles.optionActive : ""}`}
                  onClick={() => setMaxWidth(w.value)}
                >
                  {w.label}
                </button>
              ))}
            </div>
          </div>

          <div className={styles.group}>
            <label className={styles.label}>Highlight entities</label>
            <div className={styles.options}>
              <button
                className={`${styles.option} ${highlightEntities ? styles.optionActive : ""}`}
                onClick={() => setHighlightEntities(true)}
              >
                On
              </button>
              <button
                className={`${styles.option} ${!highlightEntities ? styles.optionActive : ""}`}
                onClick={() => setHighlightEntities(false)}
              >
                Off
              </button>
            </div>
          </div>

          {highlightEntities && (
            <div className={styles.group}>
              <label className={styles.label}>Underline mentions</label>
              <div className={styles.options}>
                {UNDERLINES.map((u) => (
                  <button
                    key={u.value}
                    className={`${styles.option} ${entityUnderline === u.value ? styles.optionActive : ""}`}
                    onClick={() => setEntityUnderline(u.value)}
                  >
                    {u.label}
                  </button>
                ))}
              </div>
            </div>
          )}

          <button
            className={styles.reset}
            onClick={() => {
              save({
                font_reader: READING_DEFAULTS.font_reader,
                reader_font_size: READING_DEFAULTS.reader_font_size,
                reader_line_height: READING_DEFAULTS.reader_line_height,
                reader_max_width: READING_DEFAULTS.reader_max_width,
              });
              setHighlightEntities(true);
              setEntityUnderline("first");
            }}
          >
            Reset defaults
          </button>
        </div>,
        document.body,
      )}
    </div>
  );
}
