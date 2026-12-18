/** A provider's model ids in alphabetical order, case-insensitive. Servers list them in their own order (OpenRouter by date added), which is no use for finding one by name. */
export function sortedModels(models: readonly string[]): string[] {
  return [...models].sort((a, b) =>
    a.localeCompare(b, undefined, { sensitivity: "base", numeric: true }),
  );
}
