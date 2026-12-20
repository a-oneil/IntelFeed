/** Dollars as the AI cards print them: cents normally, a third place for sub-cent figures. */
export function formatUsd(value: string | number | null | undefined, digits: 2 | 3 | 4 = 2): string {
  const n = Number(value ?? 0);
  if (!Number.isFinite(n)) return "$0.00";
  if (n > 0 && n < 0.01 && digits === 2) return `$${n.toFixed(3)}`;
  return `$${n.toFixed(digits)}`;
}

/** A dollar cap as an input shows it: "10.0000" from the API becomes "10.00"; nothing stays "". */
export function formatCapInput(value: string | number | null | undefined): string {
  if (value === null || value === undefined || value === "") return "";
  const n = Number(value);
  return Number.isFinite(n) ? n.toFixed(2) : String(value);
}

/** 48,200 → "48.2K", 70,413,600 → "70.4M"; small counts stay exact. */
export function compactCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  return n >= 10_000 ? `${(n / 1000).toFixed(1)}K` : n.toLocaleString();
}

/** A file size: 512 → "512 B", 45,056 → "44 KB", 12 MiB → "12 MB". Nothing stays "". */
export function formatBytes(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(n < 10 * 1024 * 1024 ? 1 : 0)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}
