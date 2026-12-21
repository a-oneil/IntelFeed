"""Names for extracted hunting queries, written by the one-pass entry analysis.

Extraction names a query from the text around it (``rule_extraction``), which
only makes sense next to the article: "Finds the scheduled task". The entry's
one-pass AI analysis already reads the whole article, so it gets the entry's
extracted queries too and returns a ``rule_names`` list naming each one after
the threat and the behavior it matches. No extra AI call.

The analysis lands minutes to hours after extraction, so a rule is first
stored with its extracted name and renamed here in place. A rule an analyst
has renamed since is left alone: ``metadata.auto_title`` holds the last name
IntelFeed gave it, and only a rule whose title still equals that (or the old
"<article> — KQL query N" form, from before ``auto_title`` existed) is renamed.
"""

import logging
import re
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.detection_rule import DetectionRule

logger = logging.getLogger(__name__)

# The query languages extraction names from context. Sigma, YARA, Snort and
# Elastic TOML rules carry their own names.
NAMED_QUERY_TYPES = ("kql", "splunk_spl", "elastic_ql")
_LANGUAGE = {"kql": "KQL", "splunk_spl": "SPL", "elastic_ql": "Elastic EQL / ES|QL"}

# Bounds the prompt: an article with dozens of queries gets the first ten named.
MAX_NAMED_QUERIES = 10
_QUERY_EXCERPT_CHARS = 300
_ID_CHARS = 8
_NAME_MAX = 150

# Extraction's fallback title, the only form stored before auto_title existed.
NUMBERED_TITLE_RE = re.compile(r"(?:^| — )(?:KQL|SPL|EQL|ES\|QL) query \d+$")

AUTO_TITLE_KEY = "auto_title"
# The name extraction gave the rule, kept through renames: re-extracting the
# article finds the rule by it (store_extracted_rules' update-in-place path).
EXTRACTED_TITLE_KEY = "extracted_title"


def _rule_key(rule: DetectionRule) -> str:
    """A short id the model copies back: the rule's UUID prefix."""
    return str(rule.id).replace("-", "")[:_ID_CHARS]


def is_auto_named(rule: DetectionRule) -> bool:
    """True while the rule still carries the name IntelFeed gave it."""
    auto = (rule.metadata_ or {}).get(AUTO_TITLE_KEY)
    if auto is not None:
        return rule.title == auto
    return bool(NUMBERED_TITLE_RE.search(rule.title or ""))


async def query_rules_to_name(db: AsyncSession, entry_id: uuid.UUID) -> list[DetectionRule]:
    """The entry's extracted queries that still carry an automatic name, in article order."""
    rows = (
        (
            await db.execute(
                select(DetectionRule).where(
                    DetectionRule.entry_id == entry_id,
                    DetectionRule.rule_type.in_(NAMED_QUERY_TYPES),
                    DetectionRule.tags.contains(["auto-extracted"]),
                )
            )
        )
        .scalars()
        .all()
    )
    # Article order: rules stored together share created_at, so their place
    # in the article comes from metadata.position.
    rows = sorted(rows, key=lambda r: (r.created_at, (r.metadata_ or {}).get("position", 0), str(r.id)))
    return [r for r in rows if is_auto_named(r)][:MAX_NAMED_QUERIES]


def naming_hints(rules: list[DetectionRule]) -> list[dict]:
    """The ``extracted_queries`` prompt variable."""
    hints = []
    for rule in rules:
        query = re.sub(r"[ \t]+", " ", rule.rule_content or "").strip()
        if len(query) > _QUERY_EXCERPT_CHARS:
            query = query[:_QUERY_EXCERPT_CHARS].rstrip() + " …"
        hints.append(
            {
                "id": _rule_key(rule),
                "language": _LANGUAGE.get(rule.rule_type, rule.rule_type),
                "name": rule.title,
                "query": query,
            }
        )
    return hints


async def extracted_query_hints(db: AsyncSession, entry_id: uuid.UUID) -> list[dict]:
    return naming_hints(await query_rules_to_name(db, entry_id))


def clean_ai_rule_name(raw: object, article_title: str | None = None) -> str:
    """The model's name, or "" when it is generic, numbered, or just the article title."""
    from app.intelligence.detection import _GENERIC_AI_TITLE_RE
    from app.intelligence.rule_extraction import _clean_name

    if not isinstance(raw, str):
        return ""
    name = re.sub(r"\s+", " ", raw).strip().strip("\"'")
    if not name or len(name) > _NAME_MAX or NUMBERED_TITLE_RE.search(name) or _GENERIC_AI_TITLE_RE.match(name):
        return ""
    if article_title and name.casefold() == re.sub(r"\s+", " ", article_title).strip().casefold():
        return ""
    return _clean_name(name)


async def apply_ai_rule_names(db: AsyncSession, entry_id: uuid.UUID, rule_names: list) -> int:
    """Rename the entry's auto-named queries from the analysis ``rule_names`` list. Returns the count."""
    from app.models.entry import Entry
    from app.services.entity_indexer import index_rules

    if not isinstance(rule_names, list) or not rule_names:
        return 0
    rules = await query_rules_to_name(db, entry_id)
    if not rules:
        return 0
    by_key = {_rule_key(r): r for r in rules}
    entry = await db.get(Entry, entry_id)
    article_title = entry.title if entry is not None else None

    # The model's valid name per rule (first answer wins).
    proposed: dict[uuid.UUID, str] = {}
    for item in rule_names:
        if not isinstance(item, dict):
            continue
        rule = by_key.get(str(item.get("id") or "").strip().strip("[]").lower())
        if rule is None or rule.id in proposed:
            continue
        if name := clean_ai_rule_name(item.get("name"), article_title):
            proposed[rule.id] = name

    # Every other rule of the entry keeps its title, so a new name must not
    # collide with it: store_extracted_rules matches on entry + type + title.
    others = await db.execute(
        select(DetectionRule.id, DetectionRule.rule_type, DetectionRule.title).where(DetectionRule.entry_id == entry_id)
    )
    taken = {(rt, t.casefold()) for rid, rt, t in others.all() if rid not in proposed}

    renamed: list[DetectionRule] = []
    for rule in rules:
        name = proposed.get(rule.id)
        if not name:
            continue
        candidate, n = name, 1
        while (rule.rule_type, candidate.casefold()) in taken:
            n += 1
            candidate = f"{name} ({n})"
        taken.add((rule.rule_type, candidate.casefold()))
        if candidate != rule.title:
            rule.title = candidate[:500]
            rule.metadata_ = {**(rule.metadata_ or {}), AUTO_TITLE_KEY: rule.title, "named_by": "entry_analysis"}
            renamed.append(rule)

    if renamed:
        await db.flush()
        try:
            await index_rules(db, renamed)
        except Exception:
            logger.warning("Search reindex of renamed rules failed for entry %s", entry_id, exc_info=True)
    return len(renamed)
