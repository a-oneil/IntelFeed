"""CVE id spelling: one canonical form, whatever the source wrote.

Pure string work with no imports from the app, so the relevance scorer, the
autolinker and every path that creates a CVE row can share it.
"""

import re

# The ways an id is written that are not ``CVE-YYYY-NNNN``: a typographic dash
# pasted in by a CMS ("CVE-2026–142748"), lower case in a slug or a rule file
# name ("cve-2026-1234.yaml"), spaces or underscores in place of the hyphens
# ("CVE 2026 1234", "cve_2026_1234"), and the SANS ISC diary macro
# ("%%cve:2026-1234%%"). Every one is rewritten to the canonical form before
# anything matches, so an id is stored and linked under one spelling only.
_DASHES = "-\u2010\u2011\u2012\u2013\u2014\u2212"
_CVE_LOOSE_RE = re.compile(
    rf"(?<![A-Za-z0-9])(?:%%)?cve(?:[{_DASHES}_ ]|: ?)((?:19|20)\d{{2}})"
    # Space-separated digits need five of them: "CVE 2025 2026 trends" is two years.
    rf"(?:[{_DASHES}_](\d{{4,}})| (\d{{5,}}))(?:%%)?",
    re.IGNORECASE,
)

# Real sequence numbers run to six digits, seven in the 1000000+ block the
# DWF and a few CNAs issue. Eight or more is two numbers glued together.
CVE_MAX_SEQUENCE_DIGITS = 7


def canonicalize_cve_text(text: str) -> str:
    """``text`` with every CVE id rewritten as ``CVE-YYYY-NNNN``."""
    if not text or "cve" not in text.lower():
        return text
    return _CVE_LOOSE_RE.sub(lambda m: f"CVE-{m.group(1)}-{m.group(2) or m.group(3)}", text)


def normalize_cve_id(raw: str | None) -> str | None:
    """The canonical id for a string that is one CVE id in any spelling, or
    None when it isn't a plausible id. Every path that creates a CVE row from
    an id it was handed (API, KEV sync, rule import) stores this."""
    cleaned = canonicalize_cve_text((raw or "").strip())
    return cleaned if is_plausible_cve_id(cleaned) else None


def is_plausible_cve_id(cve_id: str) -> bool:
    """Whether a ``CVE-YYYY-N`` string can be a real id.

    Rejects sequences longer than seven digits and five-plus-digit sequences
    with a leading zero (the CVE syntax only zero-pads to four)."""
    m = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", cve_id or "")
    if not m:
        return False
    seq = m.group(2)
    if len(seq) > CVE_MAX_SEQUENCE_DIGITS:
        return False
    return not (len(seq) > 4 and seq.startswith("0"))
