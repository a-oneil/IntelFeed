import { describe, expect, it } from "vitest";
import { buildRuleCopyBody, buildRuleCreateBody, type RuleCreateForm } from "@/utils/ruleCreatePayload";

const ENTRY = "3f2b8c1e-5a4d-4e6f-8a9b-0c1d2e3f4a5b";
const ACTOR = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

const form = (over: Partial<RuleCreateForm> = {}): RuleCreateForm => ({
  title: "Shadow copy deletion",
  ruleType: "sigma",
  ruleContent: "title: x\ndetection:\n  condition: selection",
  description: "",
  severity: "",
  tags: [],
  mitreTactics: [],
  dataSources: [],
  sourceTtps: [],
  notes: "",
  ...over,
});

describe("buildRuleCreateBody", () => {
  it("sends every field the form holds, and the source article", () => {
    const body = buildRuleCreateBody(
      form({
        description: "Detects vssadmin delete",
        severity: "high",
        tags: ["attack.t1490", "ransomware"],
        mitreTactics: ["impact"],
        dataSources: ["WinEventLog:Sysmon"],
        sourceTtps: ["T1490"],
        notes: "Tune for backup software",
      }),
      { entryId: ENTRY },
    );
    expect(body).toEqual({
      title: "Shadow copy deletion",
      rule_type: "sigma",
      rule_content: "title: x\ndetection:\n  condition: selection",
      is_draft: true,
      description: "Detects vssadmin delete",
      severity: "high",
      tags: ["attack.t1490", "ransomware"],
      mitre_tactics: ["impact"],
      data_sources: ["WinEventLog:Sysmon"],
      source_ttps: ["T1490"],
      notes: "Tune for backup software",
      entry_id: ENTRY,
    });
  });

  it("leaves empty fields out, so the server can fill them from the rule body", () => {
    const body = buildRuleCreateBody(form({ title: "  ", notes: "  " }));
    expect(body).toEqual({
      title: "Untitled Rule",
      rule_type: "sigma",
      rule_content: "title: x\ndetection:\n  condition: selection",
      is_draft: true,
    });
  });

  it("drops an entry_id that is not a UUID", () => {
    expect(buildRuleCreateBody(form(), { entryId: "not-a-uuid" })).not.toHaveProperty("entry_id");
    expect(buildRuleCreateBody(form(), { entryId: null })).not.toHaveProperty("entry_id");
  });

  it("merges a coverage-set seed with the form without duplicates", () => {
    const body = buildRuleCreateBody(
      form({ tags: ["attack.t1490", "ransomware", "Ransomware"], sourceTtps: ["t1490", "T1486"] }),
      { seed: { entityType: "threat_actor", entityKey: ACTOR, techniqueId: "T1490", entryIds: [ENTRY, ENTRY] } },
    );
    expect(body.tags).toEqual(["attack.t1490", "ransomware"]);
    expect(body.source_ttps).toEqual(["T1490", "T1486"]);
    expect(body.source_entries).toEqual([ENTRY]);
    expect(body.source_actors).toEqual([ACTOR]);
  });

  it("names no actor for a seed from another entity type", () => {
    const body = buildRuleCreateBody(form(), {
      seed: { entityType: "malware", entityKey: ACTOR, techniqueId: null, entryIds: [] },
    });
    expect(body).not.toHaveProperty("source_actors");
    expect(body).not.toHaveProperty("source_entries");
    expect(body).not.toHaveProperty("source_ttps");
  });
});

describe("buildRuleCopyBody", () => {
  const CAMPAIGN = "1b4e28ba-2fa1-41d2-883f-0016d3cca427";
  const saved = {
    entry_id: ENTRY,
    source_cves: ["CVE-2026-1111", { id: "not-a-string" }],
    source_entries: [ENTRY],
    source_actors: [ACTOR],
    source_campaigns: [CAMPAIGN],
    log_sources: { product: "windows" },
  };

  it("carries the Details fields and the saved rule's sources onto the copy", () => {
    const body = buildRuleCopyBody(
      form({
        description: "Deletes shadow copies",
        severity: "high",
        tags: ["ransomware"],
        mitreTactics: ["impact"],
        dataSources: ["process_creation"],
        sourceTtps: ["T1490"],
        notes: "Tune for backup software",
      }),
      saved,
    );
    expect(body).toEqual({
      title: "Copy of Shadow copy deletion",
      rule_type: "sigma",
      rule_content: "title: x\ndetection:\n  condition: selection",
      is_draft: true,
      description: "Deletes shadow copies",
      severity: "high",
      notes: "Tune for backup software",
      tags: ["ransomware"],
      mitre_tactics: ["impact"],
      data_sources: ["process_creation"],
      source_ttps: ["T1490"],
      entry_id: ENTRY,
      source_cves: ["CVE-2026-1111"],
      source_entries: [ENTRY],
      source_actors: [ACTOR],
      source_campaigns: [CAMPAIGN],
      log_sources: { product: "windows" },
    });
  });

  it("leaves out sources the saved rule does not have", () => {
    const body = buildRuleCopyBody(form(), {
      entry_id: null,
      source_cves: [],
      source_entries: [],
      source_actors: [],
      source_campaigns: [],
      log_sources: null,
    });
    expect(body).toEqual({
      title: "Copy of Shadow copy deletion",
      rule_type: "sigma",
      rule_content: "title: x\ndetection:\n  condition: selection",
      is_draft: true,
    });
  });

  it("still builds a copy before the rule has loaded", () => {
    expect(buildRuleCopyBody(form({ title: " " }), undefined).title).toBe("Copy of Untitled Rule");
  });
});
