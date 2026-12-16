import { IconCheck, IconPlus, IconX } from "@tabler/icons-react";
import { useState, useRef, useEffect } from "react";
import { createPortal } from "react-dom";
import { useDataSourceTaxonomy } from "@/hooks/useDetectionRules";
import { Chip } from "./primitives";
import styles from "./DataSourcePicker.module.css";

import { Hint, useAnchoredPosition } from "@/components/primitives";
interface DataSourcePickerProps {
  value: string[];
  onChange: (value: string[]) => void;
}

export default function DataSourcePicker({
  value,
  onChange,
}: DataSourcePickerProps) {
  const { data: taxonomy } = useDataSourceTaxonomy();
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const ref = useRef<HTMLDivElement>(null);
  const dropdownRef = useRef<HTMLDivElement>(null);
  // Portaled so the rule bench's scrolling side rail doesn't clip the list.
  const dropdownStyle = useAnchoredPosition(open, ref, dropdownRef, { matchWidth: true });

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (dropdownRef.current?.contains(target)) return;
      if (ref.current && !ref.current.contains(target)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  const toggle = (ds: string) => {
    if (value.includes(ds)) {
      onChange(value.filter((v) => v !== ds));
    } else {
      onChange([...value, ds]);
    }
  };

  const remove = (ds: string) => {
    onChange(value.filter((v) => v !== ds));
  };

  const filtered = taxonomy
    ? Object.entries(taxonomy).reduce<Record<string, string[]>>(
        (acc, [cat, sources]) => {
          const matching = sources.filter((s) =>
            s.toLowerCase().includes(search.toLowerCase())
          );
          if (matching.length > 0) acc[cat] = matching;
          return acc;
        },
        {}
      )
    : {};

  return (
    <div className={styles.container} ref={ref}>
      <div className={styles.chips}>
        {value.map((ds) => (
          <Chip key={ds} className={styles.chip}>
            {ds.replace(/_/g, " ")}
            <Hint title="Remove"><button aria-label="Remove"
              className={styles.chipRemove}
              onClick={() => remove(ds)}
              type="button"
            >
              <IconX size={12} stroke={2} aria-hidden />
            </button></Hint>
          </Chip>
        ))}
        <button
          className={styles.addBtn}
          onClick={() => setOpen(!open)}
          type="button"
        >
          <IconPlus size={14} stroke={2} aria-hidden /> Add
        </button>
      </div>

      {open && createPortal(
        <div
          ref={dropdownRef}
          className={styles.dropdown}
          // The group list scrolls inside; the search box stays put.
          style={{ ...dropdownStyle, maxHeight: Math.min(300, (dropdownStyle.maxHeight as number) ?? 300), overflowY: "hidden" }}
        >
          <input
            className={styles.search}
            placeholder="Search data sources..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            autoFocus
          />
          <div className={styles.groups}>
            {Object.entries(filtered).map(([category, sources]) => (
              <div key={category} className={styles.group}>
                <div className={styles.groupLabel}>{category}</div>
                {sources.map((ds) => (
                  <button
                    key={ds}
                    className={`${styles.option} ${value.includes(ds) ? styles.selected : ""}`}
                    onClick={() => toggle(ds)}
                    type="button"
                  >
                    <span className={styles.checkbox}>
                      {value.includes(ds) ? <IconCheck size={14} stroke={1.75} aria-hidden /> : ""}
                    </span>
                    {ds.replace(/_/g, " ")}
                  </button>
                ))}
              </div>
            ))}
          </div>
        </div>,
        document.body,
      )}
    </div>
  );
}
