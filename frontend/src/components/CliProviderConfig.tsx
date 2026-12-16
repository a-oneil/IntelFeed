import { useState } from "react";

import type { AIProvider } from "@/api/types";
import { useClis, type CliSettingField } from "@/hooks/useCliSignIn";
import { useUpdateAIProvider } from "@/hooks/useAI";

import CliSignInCard from "./CliSignInCard";
import styles from "./AISettings.module.css";

function parse(field: CliSettingField, raw: string): string | number {
  if (field.kind === "int") return parseInt(raw, 10);
  if (field.kind === "float") return parseFloat(raw);
  return raw;
}

/** A CLI provider's Configure panel: its sign-in, then its settings (from the CLI's registry entry). Empty fields use the CLI's defaults. */
export default function CliProviderConfig({ provider, onClose }: { provider: AIProvider; onClose: () => void }) {
  const cli = provider.provider_type;
  const { data: clis } = useClis();
  const fields = clis?.find((c) => c.type === cli)?.settings ?? [];
  if (!clis) return null;
  return <CliSettingsForm provider={provider} fields={fields} onClose={onClose} />;
}

/** The form itself, once the CLI's settings fields are known. */
function CliSettingsForm({
  provider,
  fields,
  onClose,
}: {
  provider: AIProvider;
  fields: CliSettingField[];
  onClose: () => void;
}) {
  const cli = provider.provider_type;
  const updateProvider = useUpdateAIProvider();
  const cfg = (provider.config || {}) as Record<string, unknown>;
  const [values, setValues] = useState<Record<string, string>>(() =>
    Object.fromEntries(fields.map((f) => [f.key, cfg[f.key] != null ? String(cfg[f.key]) : ""])),
  );

  const save = () => {
    const next: Record<string, unknown> = { ...cfg };
    for (const f of fields) {
      const raw = values[f.key].trim();
      if (raw) next[f.key] = parse(f, raw);
      else delete next[f.key];
    }
    updateProvider.mutate({ id: provider.id, config: next }, { onSuccess: onClose });
  };

  return (
    <div className={styles.configPanel}>
      <CliSignInCard embedded cli={cli} />
      <table className={styles.configTable}>
        <thead>
          <tr>
            {fields.map((f) => (
              <th key={f.key}>{f.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          <tr>
            {fields.map((f) => (
              <td key={f.key}>
                <input
                  aria-label={f.label}
                  type={f.kind === "text" ? "text" : "number"}
                  step={f.kind === "float" ? "0.1" : undefined}
                  placeholder={f.placeholder}
                  value={values[f.key]}
                  onChange={(e) => setValues((prev) => ({ ...prev, [f.key]: e.target.value }))}
                />
              </td>
            ))}
          </tr>
        </tbody>
      </table>
      <ul className={styles.hint}>
        {fields.map((f) => (
          <li key={f.key}>
            <strong>{f.label}:</strong> {f.help}
          </li>
        ))}
      </ul>
      <div className={styles.formActions}>
        <button className={styles.saveBtn} onClick={save} disabled={updateProvider.isPending}>
          {updateProvider.isPending ? "Saving..." : "Save"}
        </button>
        <button className={styles.cancelBtn} onClick={onClose}>
          Cancel
        </button>
      </div>
    </div>
  );
}
