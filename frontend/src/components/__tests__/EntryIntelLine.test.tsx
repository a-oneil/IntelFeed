import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";

import { EntrySignalLine, EntryStateMarks, RowDate, entryHasSignalLine } from "../EntryIntelLine";
import type { Entry } from "@/api/types";
import type { EntryIntelCounts } from "@/hooks/useEntryIntelBadges";

const baseCounts: EntryIntelCounts = {
  ttps: 0,
  cves: 0,
  rules: 0,
  notes: 0,
  ai_results: 0,
  total: 0,
  has_detection_gap: false,
  high_value: false,
};

function entry(overrides: Partial<Entry> = {}): Entry {
  return { id: "e1", feed_id: "f1", title: "An article", tags: [], ...overrides } as Entry;
}

function renderLine(e: Entry, counts?: EntryIntelCounts) {
  return render(
    <MemoryRouter>
      <EntrySignalLine entry={e} counts={counts} />
    </MemoryRouter>,
  );
}

/** The resting line as read: its reason text, then the "+N" the token draws from data-count (when it is on). */
function rest(container: HTMLElement) {
  const line = container.querySelector(".rest, .static");
  if (!line) return null;
  const token = line.querySelector<HTMLElement>("[data-more]");
  const count = token?.hasAttribute("data-on") ? `+${token.dataset.count}` : "";
  return `${line.querySelector(".why")?.textContent ?? ""}${count}`;
}
const fullItems = (container: HTMLElement) =>
  Array.from(container.querySelectorAll(".full [data-fit]")).map((el) => el.textContent);

describe("EntrySignalLine at rest", () => {
  it("shows the score, the flag, the short reason and a count of everything else", () => {
    const { container } = renderLine(
      entry({
        priority_score: 9.6,
        top_signals: [
          { type: "kev_added", explanation: "CVE-2026-1 added to CISA KEV this week" },
          { type: "pir_match", explanation: "Matches intelligence requirement: 'Edge'" },
        ],
      }),
      { ...baseCounts, cves: 3, ttps: 2, actors: ["APT41"], actor_count: 1, has_detection_gap: true },
    );

    expect(screen.getByText("9.6")).toBeInTheDocument();
    // The flag is shown at rest, so it is not one of the three counted.
    expect(rest(container)).toBe("Added to KEV: CVE-2026-1+3");
    expect(screen.getByTitle("CVE-2026-1 added to CISA KEV this week")).toHaveTextContent("Added to KEV: CVE-2026-1");
  });

  it("keeps the score and the flag outside the part that swaps, so they don't move", () => {
    const { container } = renderLine(entry({ priority_score: 10 }), {
      ...baseCounts,
      cves: 5,
      has_detection_gap: true,
      has_high_risk_cve: true,
      has_kev_cve: true,
    });

    const signal = container.querySelector(".signal")!;
    expect(Array.from(signal.children).map((c) => c.className)).toEqual(["score high", "flag kev", "swap"]);
    expect(screen.getAllByText("KEV opportunity")).toHaveLength(1);
    expect(rest(container)).toBe("+1");
  });

  it("leads with the named subject when there is no reason and no flag", () => {
    const { container } = renderLine(entry(), {
      ...baseCounts,
      ttps: 4,
      malware: ["Havoc"],
      malware_count: 3,
      detection_opportunity: null,
    });

    expect(rest(container)).toBe("Havoc +2+1");
  });

  it("leads with the first intel item as plain text when there is nothing else to say, with no bare +N", () => {
    const pir = { id: "p1", title: "Edge devices", priority: "high" as const, category: "tactical" as const };
    const onePir = renderLine(entry(), { ...baseCounts, pir_matches: [pir], detection_opportunity: null });
    expect(rest(onePir.container)).toBe("1 PIR");
    onePir.unmount();

    const counts = renderLine(entry(), { ...baseCounts, cves: 3, ttps: 2, detection_opportunity: null });
    expect(rest(counts.container)).toBe("3 CVEs+1");
  });

  it("renders nothing for an entry with no score and no intel", () => {
    const { container } = renderLine(entry(), baseCounts);
    expect(container).toBeEmptyDOMElement();
    expect(entryHasSignalLine(entry(), baseCounts)).toBe(false);
  });
});

describe("EntrySignalLine in full", () => {
  it("keeps one order after the flag: subject, watched vendor, PIR, CVEs, TTPs, rules", () => {
    const { container } = renderLine(
      entry({
        exposure: { asset_name: "Citrix", cve_ids: ["CVE-2026-2"], posture: "no_rule" } as Entry["exposure"],
      }),
      {
        ...baseCounts,
        cves: 1,
        ttps: 9,
        rules: 2,
        actors: ["APT41"],
        actor_count: 6,
        detection_opportunity: "telemetry_gap",
        pir_matches: [{ id: "p1", title: "Edge devices", priority: "high", category: "tactical" }],
      },
    );

    expect(container.querySelector(".signal > .flag")?.textContent).toBe("telemetry gap");
    expect(fullItems(container)).toEqual(["APT41+5", "Citrixno detection", "1PIR", "1 CVE", "9 TTPs", "2 rules"]);
  });

  it("keeps the worst CVE severity in the count's tooltip", () => {
    renderLine(entry(), { ...baseCounts, cves: 6, cve_max_severity: "critical", detection_opportunity: null });
    expect(screen.getByTitle("6 CVEs referenced. Highest severity: critical.")).toBeInTheDocument();
  });
});

describe("EntryStateMarks", () => {
  it("marks echo, starred, bookmarked and notes, with the note count past one", () => {
    render(<EntryStateMarks echo starred bookmarked notes={2} />);
    expect(screen.getByLabelText(/Echo/)).toBeInTheDocument();
    expect(screen.getByLabelText("Starred")).toBeInTheDocument();
    expect(screen.getByLabelText("Bookmarked")).toBeInTheDocument();
    expect(screen.getByLabelText("2 analyst notes")).toHaveTextContent("2");
  });

  it("renders nothing when the entry has none", () => {
    const { container } = render(<EntryStateMarks notes={0} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("RowDate", () => {
  it("renders the full date and the short age together, with the full date as the tooltip", () => {
    const twoDaysAgo = new Date(Date.now() - 2 * 86400000 - 60000).toISOString();
    const { container } = render(<RowDate value={twoDaysAgo} prefix="updated" />);
    const when = container.firstElementChild as HTMLElement;
    expect(when.querySelector(".whenShort")?.textContent).toBe("2d");
    expect(when.querySelector(".whenFull")?.textContent).toBeTruthy();
    expect(when.title).toBe(`updated ${when.querySelector(".whenFull")?.textContent}`);
  });

  it("renders nothing without a date", () => {
    const { container } = render(<RowDate value={null} />);
    expect(container).toBeEmptyDOMElement();
  });
});
