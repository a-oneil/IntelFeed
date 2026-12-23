// Turns a ranking signal's full explanation into the short phrase the entry list shows at rest. The full sentence stays in the score's tooltip; this is only the few words that fit beside it.
//
// The explanation strings are written by backend/app/intelligence/signals.py, one template per signal type. Each case below reads the template for its type; a string that doesn't match (a new type, a reworded template) falls back to the explanation itself, cut at a word boundary.

export interface SignalLike {
  type: string;
  explanation: string;
}

/** Longest phrase the resting line is asked to show. */
export const SIGNAL_REASON_MAX = 32;

/** `text` cut to `max` characters at a word boundary, with an ellipsis. Empty when not even the first word fits. */
function cutAtWord(text: string, max: number): string {
  const clean = text.trim();
  if (clean.length <= max) return clean;
  // One character is kept for the ellipsis.
  const head = clean.slice(0, max);
  const lastSpace = head.lastIndexOf(" ");
  if (lastSpace <= 0) return "";
  // Don't leave a connector or punctuation hanging before the ellipsis.
  const kept = head.slice(0, lastSpace).replace(/[\s,;:(↔—–-]+$/u, "");
  return kept ? `${kept}…` : "";
}

/** "Label: name", shortening the name at a word boundary to stay within the limit. A one-word name that cannot fit is dropped, leaving the label. */
function labelled(label: string, name: string): string {
  const full = `${label}: ${name}`;
  if (full.length <= SIGNAL_REASON_MAX) return full;
  const short = cutAtWord(name, SIGNAL_REASON_MAX - label.length - 2);
  return short ? `${label}: ${short}` : label;
}

function count(n: string | number, one: string, many: string): string {
  return `${n} ${Number(n) === 1 ? one : many}`;
}

function fallback(explanation: string): string {
  const clean = explanation.trim();
  if (clean.length <= SIGNAL_REASON_MAX) return clean;
  // If the very first word is longer than the limit, show that word whole rather than cut it.
  return cutAtWord(clean, SIGNAL_REASON_MAX) || clean.split(/\s+/)[0];
}

function parse(type: string, text: string): string | null {
  let m: RegExpMatchArray | null;
  switch (type) {
    case "novel_entity":
      if ((m = text.match(/^First mention of [^']*'(.+?)'(?: \(\+\d+ more new entit(?:y|ies)\))?$/))) {
        return labelled("First mention", m[1]);
      }
      if ((m = text.match(/^Early coverage of [^']*'(.+?)'(?: \(\d+ prior articles?\))?(?: \(\+\d+ more new entit(?:y|ies)\))?$/))) {
        return labelled("Early coverage", m[1]);
      }
      return null;
    case "new_cve":
      m = text.match(/^New CVE (\S+)/);
      return m ? labelled("New CVE", m[1]) : null;
    case "correlation_event":
      m = text.match(/^Correlation: (.+?)(?: \((?:\+\d+ more, max )?severity [^()]*\))?$/);
      return m ? labelled("Linked", m[1]) : null;
    case "pir_match": {
      m = text.match(/^Matches intelligence requirements?: (.+?)(?: \(\+(\d+) more\))?$/);
      if (!m) return null;
      const named = m[1].split("', '").length;
      return `Matches ${count(named + Number(m[2] ?? 0), "requirement", "requirements")}`;
    }
    case "critical_cvss":
      m = text.match(/^(\S+) is CVSS ([\d.]+)$/);
      return m ? labelled(`CVSS ${m[2]}`, m[1]) : null;
    case "source_convergence":
      if ((m = text.match(/^(\d+) independent outlets? (?:are|is) covering this story$/))) {
        return `${count(m[1], "outlet", "outlets")} on this story`;
      }
      if ((m = text.match(/^Covered by (\d+) independent sources? within (\S+)$/))) {
        return `${count(m[1], "source", "sources")} within ${m[2]}`;
      }
      return null;
    case "under_reported":
      m = text.match(/^(\S+) is .+ but only /);
      return m ? labelled("Under-reported", m[1]) : null;
    case "feed_echo":
      return "Repeats earlier coverage";
    case "epss_high":
      m = text.match(/^(\S+) in the top (\d+)% /);
      return m ? labelled(`EPSS top ${m[2]}%`, m[1]) : null;
    case "detection_content":
      m = text.match(/^Contains (\d+) detection rules?$/);
      return m ? count(m[1], "detection rule", "detection rules") : null;
    case "kev_added":
      m = text.match(/^(\S+) added to CISA KEV/);
      return m ? labelled("Added to KEV", m[1]) : null;
    case "new_pairing":
      m = text.match(/^First-ever observed pairing: (.+?)(?: \([^()]*\))?$/);
      return m ? labelled("New pairing", m[1]) : null;
    case "epss_jump":
      m = text.match(/^(\S+) EPSS exploitation probability jumped from (\d+)% to (\d+)%$/);
      return m ? labelled(`EPSS ${m[2]}% → ${m[3]}%`, m[1]) : null;
    case "research_depth":
      return "Long-form analysis";
    case "scoop":
      return "Original reporting";
    case "entity_resurgence":
      m = text.match(/^[^']*'(.+)' resurfaced after (\d+) days? of silence$/);
      return m ? labelled(`Back after ${count(m[2], "day", "days")}`, m[1]) : null;
    case "weaponized_poc":
      m = text.match(/^Public exploit code available for (\S+)/);
      return m ? labelled("Public exploit", m[1]) : null;
    default:
      return null;
  }
}

/** The short phrase for a ranking signal: at most SIGNAL_REASON_MAX characters where the wording allows, and never cut mid-word. */
export function signalReason(signal: SignalLike): string {
  const text = (signal.explanation ?? "").trim();
  return parse(signal.type, text) ?? fallback(text);
}
