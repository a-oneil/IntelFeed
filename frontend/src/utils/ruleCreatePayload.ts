/** The body of POST /detection-rules (DetectionRuleCreate in backend/app/schemas/intelligence.py). */
export interface DetectionRuleCreateBody {
  title: string;
  rule_type: string;
  rule_content: string;
  description?: string;
  is_draft?: boolean;
  entry_id?: string;
  severity?: string;
  tags?: string[];
  mitre_tactics?: string[];
  data_sources?: string[];
  notes?: string;
  source_ttps?: string[];
  source_cves?: string[];
  source_entries?: string[];
  source_actors?: string[];
  source_campaigns?: string[];
  log_sources?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}

/** What the rule editor holds in create mode. */
export interface RuleCreateForm {
  title: string;
  ruleType: string;
  ruleContent: string;
  description: string;
  severity: string;
  tags: string[];
  mitreTactics: string[];
  dataSources: string[];
  sourceTtps: string[];
  notes: string;
}

/** The coverage-set seed fields that become the rule's sources. */
export interface RuleCreateSeed {
  entityType: string;
  entityKey: string;
  techniqueId?: string | null;
  entryIds?: string[];
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/** Trimmed, non-empty, first occurrence kept. Compared case-insensitively, so a technique id typed in either case is one value. */
function unique(values: (string | null | undefined)[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of values) {
    const value = (raw ?? "").trim();
    if (!value || seen.has(value.toLowerCase())) continue;
    seen.add(value.toLowerCase());
    out.push(value);
  }
  return out;
}

/**
 * Build the create request from the whole form.
 *
 * An empty field is left out, never sent as "" or []: the server fills any field the request does not set from the rule body (extract_and_apply), and treats a field that is present as the analyst's choice, even when it is empty. A field the analyst filled in is therefore kept as typed, and one left blank still gets the value written in the rule.
 */
export function buildRuleCreateBody(
  form: RuleCreateForm,
  opts: { seed?: RuleCreateSeed | null; entryId?: string | null } = {},
): DetectionRuleCreateBody {
  const { seed, entryId } = opts;
  const body: DetectionRuleCreateBody = {
    title: form.title.trim() || "Untitled Rule",
    rule_type: form.ruleType,
    rule_content: form.ruleContent,
    is_draft: true,
  };

  if (form.description.trim()) body.description = form.description;
  if (form.severity) body.severity = form.severity;
  if (form.notes.trim()) body.notes = form.notes;

  const tags = unique(form.tags);
  if (tags.length) body.tags = tags;
  const tactics = unique(form.mitreTactics);
  if (tactics.length) body.mitre_tactics = tactics;
  const dataSources = unique(form.dataSources);
  if (dataSources.length) body.data_sources = dataSources;

  const ttps = unique([seed?.techniqueId, ...form.sourceTtps]);
  if (ttps.length) body.source_ttps = ttps;

  if (entryId && UUID_RE.test(entryId)) body.entry_id = entryId;

  if (seed) {
    const entries = unique(seed.entryIds ?? []);
    if (entries.length) body.source_entries = entries;
    if (seed.entityType === "threat_actor" && seed.entityKey) body.source_actors = [seed.entityKey];
  }

  return body;
}

/** The saved rule's fields the editor form does not hold, carried onto a copy. */
export interface RuleCopySource {
  entry_id: string | null;
  source_cves: unknown[];
  source_entries: string[];
  source_actors: string[];
  source_campaigns: string[];
  log_sources: Record<string, unknown> | null;
}

/**
 * Build the create request for "Save a copy".
 *
 * The form supplies what the analyst sees and may have edited (unsaved edits go into the copy); the saved rule supplies its source article and its linked CVEs, articles, actors and campaigns. Upstream provenance (repository, author, licence, metadata) stays with the original: the copy is a new local draft.
 */
export function buildRuleCopyBody(form: RuleCreateForm, rule: RuleCopySource | null | undefined): DetectionRuleCreateBody {
  const body = buildRuleCreateBody(
    { ...form, title: `Copy of ${form.title.trim() || "Untitled Rule"}` },
    { entryId: rule?.entry_id },
  );
  if (!rule) return body;

  const cves = unique(rule.source_cves.filter((v): v is string => typeof v === "string"));
  if (cves.length) body.source_cves = cves;
  const entries = unique(rule.source_entries);
  if (entries.length) body.source_entries = entries;
  const actors = unique(rule.source_actors);
  if (actors.length) body.source_actors = actors;
  const campaigns = unique(rule.source_campaigns);
  if (campaigns.length) body.source_campaigns = campaigns;
  if (rule.log_sources && Object.keys(rule.log_sources).length) body.log_sources = rule.log_sources;

  return body;
}
