import { describe, expect, it } from "vitest";

import { SIGNAL_REASON_MAX, signalReason } from "../signalReason";

// Explanation strings as backend/app/intelligence/signals.py writes them, with the short form the entry list shows.
const CASES: [type: string, explanation: string, short: string][] = [
  ["novel_entity", "First mention of tool 'Z3' (+2 more new entities)", "First mention: Z3"],
  ["novel_entity", "First mention of threat actor 'Storm-0940'", "First mention: Storm-0940"],
  ["novel_entity", "Early coverage of CVE 'CVE-2026-1' (3 prior articles)", "Early coverage: CVE-2026-1"],
  ["novel_entity", "Early coverage of malware 'Havoc' (1 prior article) (+4 more new entities)", "Early coverage: Havoc"],
  ["new_cve", "New CVE CVE-2026-1234", "New CVE: CVE-2026-1234"],
  ["new_cve", "New CVE CVE-2026-1234 (+3 more)", "New CVE: CVE-2026-1234"],
  ["weaponized_poc", "Public exploit code available for CVE-2026-1234", "Public exploit: CVE-2026-1234"],
  ["correlation_event", "Correlation: Play ↔ Akira (+28 more, max severity high)", "Linked: Play ↔ Akira"],
  ["correlation_event", "Correlation: Play ↔ Akira (severity medium)", "Linked: Play ↔ Akira"],
  ["pir_match", "Matches intelligence requirements: 'A', 'B' (+3 more)", "Matches 5 requirements"],
  ["pir_match", "Matches intelligence requirements: 'A', 'B'", "Matches 2 requirements"],
  ["pir_match", "Matches intelligence requirement: 'Cloud & Identity-Based Attacks'", "Matches 1 requirement"],
  ["critical_cvss", "CVE-2026-7861 is CVSS 9.8", "CVSS 9.8: CVE-2026-7861"],
  ["source_convergence", "18 independent outlets are covering this story", "18 outlets on this story"],
  ["source_convergence", "Covered by 4 independent sources within 24h", "4 sources within 24h"],
  [
    "under_reported",
    "CVE-2018-1000130 is high exploitation probability but only 2 sources covering it",
    "Under-reported: CVE-2018-1000130",
  ],
  ["feed_echo", 'Re-reports "HashiCorp GitHub breach" — 11 outlets on that story', "Repeats earlier coverage"],
  ["feed_echo", "Echoes earlier coverage (3/3 shared entities)", "Repeats earlier coverage"],
  ["epss_high", "CVE-2018-1000130 in the top 1% of EPSS exploitation probability", "EPSS top 1%: CVE-2018-1000130"],
  ["detection_content", "Contains 497 detection rules", "497 detection rules"],
  ["detection_content", "Contains 1 detection rule", "1 detection rule"],
  ["kev_added", "CVE-2026-123158 added to CISA KEV this week", "Added to KEV: CVE-2026-123158"],
  ["new_pairing", "First-ever observed pairing: RTM ↔ Net (uses)", "New pairing: RTM ↔ Net"],
  ["epss_jump", "CVE-2025-6558 EPSS exploitation probability jumped from 2% to 18%", "EPSS 2% → 18%: CVE-2025-6558"],
  ["research_depth", "Long-form analysis (1722 words, 5 techniques)", "Long-form analysis"],
  ["scoop", "Original reporting from a reliability-B source on new entities", "Original reporting"],
  ["entity_resurgence", "Tool 'Blink' resurfaced after 109 days of silence", "Back after 109 days: Blink"],
  ["weaponized_poc", "Public exploit code available for CVE-2020-1337 (1 repos)", "Public exploit: CVE-2020-1337"],
];

describe("signalReason", () => {
  it.each(CASES)("%s: %s", (type, explanation, short) => {
    expect(signalReason({ type, explanation })).toBe(short);
    expect(short.length).toBeLessThanOrEqual(SIGNAL_REASON_MAX);
  });

  it("shortens a long name at a word boundary to stay within the limit", () => {
    const short = signalReason({
      type: "novel_entity",
      explanation: "First mention of malware 'Shadow Wraith Loader Second Stage Dropper'",
    });
    expect(short).toBe("First mention: Shadow Wraith…");
    expect(short.length).toBeLessThanOrEqual(SIGNAL_REASON_MAX);
  });

  it("does not leave a pairing's arrow hanging before the ellipsis", () => {
    expect(
      signalReason({ type: "correlation_event", explanation: "Correlation: Lazarus Group ↔ BlueNoroff Subgroup (severity high)" }),
    ).toBe("Linked: Lazarus Group…");
  });

  it("drops a one-word name that cannot fit rather than cut it", () => {
    expect(
      signalReason({ type: "weaponized_poc", explanation: "Public exploit code available for CVE-2026-123456789012345 (2 repos)" }),
    ).toBe("Public exploit");
  });

  it("falls back to the explanation, cut at a word boundary, for an unknown type", () => {
    expect(signalReason({ type: "brand_new", explanation: "Short and plain" })).toBe("Short and plain");
    const short = signalReason({
      type: "brand_new",
      explanation: "Something the list has never seen before happened here",
    });
    expect(short).toBe("Something the list has never…");
    expect(short.length).toBeLessThanOrEqual(SIGNAL_REASON_MAX);
  });

  it("falls back the same way when a known type's wording doesn't parse", () => {
    expect(signalReason({ type: "kev_added", explanation: "Listed in the KEV catalog" })).toBe("Listed in the KEV catalog");
  });
});
