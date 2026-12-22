"""The ``include`` parameter of the get_* entity tools.

A get_* tool returns the entity's own record. ``include`` adds sections that
otherwise each take a call of their own (relationships, articles,
infrastructure, ...), so a flow or a script reads one entity in one call.
Nothing is added unless asked for: the AI providers call these tools on every
lookup, and a busy actor's full record is far larger than its profile.

Each section is capped and says how many rows exist in all. A section that
does not apply to the entity's type is left out of ``include: "all"`` and
reported as an error when named. A section that fails reports its error and
the rest of the answer still comes back.
"""

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

ARTICLE_LIMIT = 25
RELATIONSHIP_LIMIT = 50
INFRASTRUCTURE_LIMIT = 50
TECHNIQUE_LIMIT = 50
THREAD_LIMIT = 5
WHATS_NEW_DAYS = 14

SECTIONS = ("relationships", "articles", "infrastructure", "whats_new", "threads", "techniques", "detection_gaps")

INCLUDE_SCHEMA = {
    "description": (
        "Extra sections to return with the record, each under its own key: relationships (typed links to other "
        f"entities, up to {RELATIONSHIP_LIMIT}), articles (the {ARTICLE_LIMIT} most recent, with the total), "
        f"infrastructure (observables, {INFRASTRUCTURE_LIMIT} per tier; actors, malware, tools and campaigns), "
        f"whats_new (developments in the last {WHATS_NEW_DAYS} days), threads (story threads, up to {THREAD_LIMIT}), "
        "techniques and detection_gaps (ATT&CK techniques and their rule coverage; actors, malware and campaigns). "
        'A list of names, or ["all"] for every section the entity type has. Omit for the record alone.'
    ),
    "type": "array",
    "items": {"type": "string", "enum": [*SECTIONS, "all"]},
}


def _wanted(include) -> tuple[list[str], list[str], bool]:
    """(known sections asked for, unknown names, whether "all" was asked)."""
    if not include:
        return [], [], False
    names = [p.strip() for p in include.split(",")] if isinstance(include, str) else [str(p).strip() for p in include]
    names = [n for n in names if n]
    if "all" in names:
        return list(SECTIONS), [], True
    known = [s for s in SECTIONS if s in names]
    return known, [n for n in names if n not in SECTIONS], False


def _applies(section: str, entity_type: str) -> bool:
    from app.api.entity_profiles import DETECTION_GAPS_JUNCTION_MAP
    from app.intelligence.correlation import PIVOT_SOURCE_TYPES
    from app.intelligence.infrastructure import INFRASTRUCTURE_ENTITY_TYPES

    if section == "infrastructure":
        return entity_type in INFRASTRUCTURE_ENTITY_TYPES
    if section in ("techniques", "detection_gaps"):
        return entity_type in DETECTION_GAPS_JUNCTION_MAP
    return entity_type in PIVOT_SOURCE_TYPES


async def _relationships(db: AsyncSession, user_id: uuid.UUID, entity_type: str, entity_id: uuid.UUID) -> dict:
    from app.intelligence.correlation import build_entity_graph

    graph = await build_entity_graph(db, entity_type, entity_id, depth=1)
    center = f"{entity_type}-{entity_id}"
    nodes = {n["id"]: n for n in graph.get("nodes", [])}
    items = []
    for edge in graph.get("edges", []):
        outbound = edge.get("source") == center
        other = nodes.get(edge.get("target") if outbound else edge.get("source"))
        if other is None or other["id"] == center:
            continue
        items.append(
            {
                "entity_type": other["type"],
                "entity_id": other["id"][len(other["type"]) + 1 :],
                "name": other["label"],
                "relationship": edge.get("label"),
                "direction": "outbound" if outbound else "inbound",
                "confidence": edge.get("confidence"),
                "provenance": edge.get("provenance"),
                "evidence_articles": len(edge.get("entries") or []),
            }
        )
    return {"total": len(items), "items": items[:RELATIONSHIP_LIMIT]}


async def _articles(db: AsyncSession, user_id: uuid.UUID, entity_type: str, entity_id: uuid.UUID) -> dict:
    from app.intelligence.correlation import entry_scope_junction
    from app.models.entry import Entry

    junction, fk_col = entry_scope_junction(entity_type)
    total = (await db.execute(select(func.count(func.distinct(junction.entry_id))).where(fk_col == entity_id))).scalar()
    rows = await db.execute(
        select(Entry.id, Entry.title, Entry.url, Entry.published_at)
        .where(Entry.id.in_(select(junction.entry_id).where(fk_col == entity_id)))
        .order_by(Entry.published_at.desc().nulls_last())
        .limit(ARTICLE_LIMIT)
    )
    return {
        "total": total or 0,
        "items": [
            {
                "entry_id": str(r.id),
                "title": r.title,
                "url": r.url,
                "published_at": r.published_at.isoformat() if r.published_at else None,
            }
            for r in rows
        ],
    }


async def _infrastructure(db: AsyncSession, user_id: uuid.UUID, entity_type: str, entity_id: uuid.UUID) -> dict:
    from app.intelligence.infrastructure import get_entity_infrastructure

    return await get_entity_infrastructure(db, entity_type, entity_id, limit=INFRASTRUCTURE_LIMIT)


async def _whats_new(db: AsyncSession, user_id: uuid.UUID, entity_type: str, entity_id: uuid.UUID):
    from app.api.engine import entity_whats_new
    from app.tools.boards import _call

    return await _call(
        db,
        user_id,
        entity_whats_new,
        entity_type=entity_type,
        entity_id=str(entity_id),
        days=WHATS_NEW_DAYS,
        scoped=True,
    )


async def _threads(db: AsyncSession, user_id: uuid.UUID, entity_type: str, entity_id: uuid.UUID):
    from app.api.entity_profiles import get_entity_story_threads
    from app.tools.boards import _call

    return await _call(
        db,
        user_id,
        get_entity_story_threads,
        entity_type=entity_type,
        entity_id=entity_id,
        limit=THREAD_LIMIT,
        status="any",
    )


async def _techniques(db: AsyncSession, user_id: uuid.UUID, entity_type: str, entity_id: uuid.UUID):
    from app.api.entity_profiles import get_entity_attack_techniques
    from app.tools.boards import _call

    result = await _call(db, user_id, get_entity_attack_techniques, entity_type=entity_type, entity_id=entity_id)
    # The endpoint returns every technique; keep the best-evidenced ones.
    if isinstance(result, list):
        return {"total": len(result), "items": result[:TECHNIQUE_LIMIT]}
    for key in ("items", "techniques"):
        if isinstance(result, dict) and isinstance(result.get(key), list):
            rows = result[key]
            return {**result, "total": result.get("total", len(rows)), key: rows[:TECHNIQUE_LIMIT]}
    return result


async def _detection_gaps(db: AsyncSession, user_id: uuid.UUID, entity_type: str, entity_id: uuid.UUID):
    from app.api.entity_profiles import get_entity_detection_gaps
    from app.tools.boards import _call

    return await _call(db, user_id, get_entity_detection_gaps, entity_type=entity_type, entity_id=entity_id)


_BUILDERS = {
    "relationships": _relationships,
    "articles": _articles,
    "infrastructure": _infrastructure,
    "whats_new": _whats_new,
    "threads": _threads,
    "techniques": _techniques,
    "detection_gaps": _detection_gaps,
}


async def add_sections(
    db: AsyncSession, user_id: uuid.UUID, entity_type: str, entity_id: uuid.UUID | str, record: dict, include
) -> dict:
    """``record`` with each asked-for section added under its own key."""
    wanted, unknown, everything = _wanted(include)
    if not wanted and not unknown:
        return record
    if "error" in record:
        return record
    entity_id = uuid.UUID(str(entity_id))
    out = dict(record)
    for name in unknown:
        out[name] = {"error": f"Unknown section. Sections: {', '.join(SECTIONS)}"}
    for name in wanted:
        if not _applies(name, entity_type):
            if not everything:
                out[name] = {"error": f"{name} is not available for {entity_type}"}
            continue
        try:
            # A savepoint, so one section's failed query does not abort the
            # transaction the remaining sections read through.
            async with db.begin_nested():
                out[name] = await _BUILDERS[name](db, user_id, entity_type, entity_id)
        except Exception as exc:
            out[name] = {"error": f"{name} could not be read: {exc}"}
    return out
