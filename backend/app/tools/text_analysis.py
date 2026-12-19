"""Stateless analysis tools: IntelFeed's engine pieces over supplied text.

These run on data that is not (and need not be) in IntelFeed — a pasted
advisory, a vendor bulletin a flow pulled from somewhere else, a file —
and store nothing. A flow brings its own data, borrows the engine's
judgment, and decides what to do with the answer; anything that should
persist still goes through ingest, where the full pipeline owns it.
"""

import asyncio
import uuid

from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.tools import _tool

# Pure-CPU scans run off the event loop; this caps what one call chews on.
MAX_TEXT_CHARS = 400_000


def _clip(text: str) -> str:
    return (text or "")[:MAX_TEXT_CHARS]


@_tool(
    name="scan_text_for_entities",
    description=(
        "Run the autolinker's dictionary (every tracked actor, malware, CVE, TTP, vendor, product, "
        "country and alias) over supplied text and return the known entities it mentions, with "
        "canonical names, ids and confidence. Nothing is stored and no entry is needed: use it to "
        "check outside material against what IntelFeed tracks."
    ),
    input_schema={
        "properties": {
            "text": {"type": "string", "description": "The text to scan (plain text; up to ~400k characters)"},
        },
        "required": ["text"],
    },
    mutating=False,
)
async def _scan_text_for_entities(db: AsyncSession, user_id: uuid.UUID, text: str) -> dict:
    from app.api.intelligence import scan_text_matches

    matches = await scan_text_matches(db, _clip(text))
    return {"matches": matches, "match_count": len(matches)}


@_tool(
    name="extract_iocs_from_text",
    description=(
        "Run the IOC pattern scanner over supplied text and return the indicator candidates it "
        "nominates (hashes and public IPs, plus defanged domains, URLs and emails), each marked "
        "known=true when IntelFeed's observables ledger already tracks that exact value. Nothing is "
        "stored: by design a pattern match never creates an observable. To persist indicators, "
        "ingest the source material or promote values by hand."
    ),
    input_schema={
        "properties": {
            "text": {"type": "string", "description": "The text to scan (up to ~400k characters)"},
            "plain_hashes": {
                "type": "boolean",
                "default": True,
                "description": "Also nominate un-defanged hashes (turn off for advisories full of package checksums)",
            },
            "plain_ips": {
                "type": "boolean",
                "default": True,
                "description": "Also nominate un-defanged public IPs",
            },
        },
        "required": ["text"],
    },
    mutating=False,
)
async def _extract_iocs_from_text(
    db: AsyncSession, user_id: uuid.UUID, text: str, plain_hashes: bool = True, plain_ips: bool = True
) -> dict:
    from app.intelligence.observables import scan_candidates
    from app.models.observable import Observable

    candidates = await asyncio.to_thread(scan_candidates, _clip(text), plain_hashes=plain_hashes, plain_ips=plain_ips)
    known: set[tuple[str, str]] = set()
    if candidates:
        pairs = [(c.kind, c.value) for c in candidates]
        rows = await db.execute(
            select(Observable.kind, Observable.value).where(tuple_(Observable.kind, Observable.value).in_(pairs))
        )
        known = {(k, v) for k, v in rows.all()}
    return {
        "candidates": [
            {
                "kind": c.kind,
                "value": c.value,
                "surface_form": c.surface_form,
                "was_defanged": c.was_defanged,
                "known": (c.kind, c.value) in known,
            }
            for c in candidates
        ],
        "candidate_count": len(candidates),
        "known_count": sum(1 for c in candidates if (c.kind, c.value) in known),
    }


@_tool(
    name="extract_detection_rules_from_text",
    description=(
        "Run the detection-rule extractors (Sigma, YARA, Snort/Suricata, Elastic TOML, and the "
        "code-block query formats: SPL, KQL, EQL, ES|QL) over supplied text and return every rule "
        "that passes syntax validation, with type, title, severity, tags and MITRE tactics. Nothing "
        "is stored: pass html when the source is a web page so code blocks survive, and a title so "
        "extracted queries are named after it."
    ),
    input_schema={
        "properties": {
            "text": {"type": "string", "description": "Plain text of the material (up to ~400k characters)"},
            "html": {
                "type": "string",
                "description": "Sanitized HTML of the same material, when there is one (code blocks are read from it)",
            },
            "title": {"type": "string", "description": 'Names extracted queries, e.g. "<title> — KQL query 2"'},
            "source_url": {"type": "string", "description": "Recorded on each rule as its source"},
        },
        "required": ["text"],
    },
    mutating=False,
)
async def _extract_detection_rules_from_text(
    db: AsyncSession,
    user_id: uuid.UUID,
    text: str,
    html: str | None = None,
    title: str | None = None,
    source_url: str | None = None,
) -> dict:
    from app.intelligence.rule_extraction import extract_rules_from_content

    rules = await asyncio.to_thread(
        extract_rules_from_content,
        _clip(text),
        source_url,
        html=_clip(html) if html else None,
        article_title=title,
    )
    return {"rules": rules, "rule_count": len(rules)}
