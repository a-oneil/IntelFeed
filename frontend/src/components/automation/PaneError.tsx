import { AsyncStateEmpty, AsyncStateError } from "@/components/AsyncState";
import { EDITOR_ACCESS_HELP, EDITOR_ACCESS_TITLE, isForbidden } from "@/utils/automation";

/** Shown in place of an Automation pane the account may not use. */
export function EditorAccessRequired() {
  return <AsyncStateEmpty title={EDITOR_ACCESS_TITLE} description={EDITOR_ACCESS_HELP} />;
}

interface Props {
  error: unknown;
  /** What failed to load, lower case: "flows", "activity". */
  what: string;
  onRetry?: () => void;
}

/** A failed Automation list: a refusal says the account lacks access, anything else is a load error with a retry. */
export function AutomationPaneError({ error, what, onRetry }: Props) {
  if (isForbidden(error)) return <EditorAccessRequired />;
  return <AsyncStateError title={`Could not load ${what}`} onRetry={onRetry} />;
}
