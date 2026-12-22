"""Facts for automation flows: everything a filter node needs about an entry.

One call returns the entry's shared facts (feed, score, signals, CVEs,
observables, entities) and the caller's own (tags, read/star/bookmark,
watched entities), so a Node-RED filter node can test its conditions in
JavaScript without a dozen API round trips. Errors are never reported as
"no match": a missing entry is a 404.
"""

import uuid
from collections import defaultdict

from fastapi import APIRouter, Depends, Header, Query
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.core.security import get_current_user
from app.database import get_db
from app.models.entry import Entry
from app.models.entry_signal import EntrySignal
from app.models.entry_state import UserEntryState
from app.models.note import Note
from app.models.tag import EntryTag, Tag
from app.models.user import User
from app.models.user_entity_watch import UserEntityWatch
from app.services.ai_runs import entry_app_url
from app.services.entry_tags import visible_to

router = APIRouter()

MAX_BATCH = 200
CONTENT_CAP = 20_000

# (entity_type, junction table, entity id column, entity table, label column)
_JUNCTIONS: list[tuple[str, str, str, str, str]] = [
    ("threat_actor", "entry_threat_actors", "threat_actor_id", "threat_actors", "name"),
    ("malware", "entry_malware", "malware_family_id", "malware_families", "name"),
    ("tool", "entry_tools", "tool_id", "tools", "name"),
    ("cve", "entry_cves", "cve_id", "cves", "cve_id"),
    ("product", "entry_products", "product_id", "products", "name"),
    ("ttp", "entry_ttps", "ttp_id", "ttps", "technique_id"),
]


class FactsBatchRequest(BaseModel):
    entry_ids: list[uuid.UUID] = Field(min_length=1, max_length=MAX_BATCH)
    include_content: bool = False


async def _facts(db: AsyncSession, user: User, entry_ids: list[uuid.UUID], *, include_content: bool) -> dict[str, dict]:
    rows = (await db.execute(select(Entry).where(Entry.id.in_(entry_ids)))).scalars().all()
    by_id: dict[uuid.UUID, dict] = {}
    for e in rows:
        by_id[e.id] = {
            "entry_id": str(e.id),
            "feed": None,
            "author": e.author,
            "title": e.title,
            "summary": e.summary,
            "url": e.url,
            # The article's page in this IntelFeed, for links in notifications.
            "app_url": entry_app_url(e.id),
            "published_at": e.published_at.isoformat() if e.published_at else None,
            "priority_score": e.priority_score,
            "has_note": False,
            "signals": [],
            "cves": [],
            "observables": [],
            "entities": defaultdict(list),
            "tags": [],
            "is_read": False,
            "is_starred": False,
            "is_bookmarked": False,
            "watched_entities": [],
        }
        if include_content:
            by_id[e.id]["content_text"] = (e.content_text or "")[:CONTENT_CAP]
    if not by_id:
        return {}
    ids = list(by_id.keys())

    feeds = await db.execute(
        text(
            "SELECT e.id AS entry_id, f.id, f.category_id, f.feed_type, f.title "
            "FROM entries e JOIN feeds f ON f.id = e.feed_id WHERE e.id = ANY(:ids)"
        ),
        {"ids": ids},
    )
    for r in feeds:
        by_id[r.entry_id]["feed"] = {
            "id": str(r.id),
            "category_id": str(r.category_id) if r.category_id else None,
            "type": r.feed_type,
            "title": r.title,
        }

    for sig in (await db.execute(select(EntrySignal).where(EntrySignal.entry_id.in_(ids)))).scalars():
        by_id[sig.entry_id]["signals"].append({"type": sig.signal_type, "score": sig.score})

    cves = await db.execute(
        text(
            "SELECT ec.entry_id, c.cve_id, c.cvss_score, c.is_kev, c.epss_score "
            "FROM entry_cves ec JOIN cves c ON c.id = ec.cve_id WHERE ec.entry_id = ANY(:ids)"
        ),
        {"ids": ids},
    )
    for r in cves:
        by_id[r.entry_id]["cves"].append(
            {
                "id": r.cve_id,
                "cvss": float(r.cvss_score) if r.cvss_score is not None else None,
                "kev": bool(r.is_kev),
                "epss": r.epss_score,
            }
        )

    observables = await db.execute(
        text(
            "SELECT eo.entry_id, o.kind, o.value, o.role, eo.source, o.created_via, o.current_confidence, o.status, "
            "o.infra_tag, o.is_denied, eo.extracted_at "
            "FROM entry_observables eo JOIN observables o ON o.id = eo.observable_id WHERE eo.entry_id = ANY(:ids)"
        ),
        {"ids": ids},
    )
    for r in observables:
        by_id[r.entry_id]["observables"].append(
            {
                "kind": r.kind,
                "value": r.value,
                "role": r.role,
                # How this article came to carry the observable: ai, ttp,
                # manual, publisher or sighting. The filter node's
                # has_observable condition matches on it.
                "source": r.source,
                # How the observable itself was first created.
                "created_via": r.created_via,
                "confidence": r.current_confidence,
                "status": r.status,
                "infra_tag": r.infra_tag,
                "denied": bool(r.is_denied),
                # When this article gained the observable. An
                # observable.captured event is about the rows added after
                # its payload's `since`.
                "added_at": r.extracted_at.isoformat() if r.extracted_at else None,
            }
        )

    entity_pairs: set[tuple[str, str]] = set()
    for etype, table, column, entity_table, label in _JUNCTIONS:
        rows_j = await db.execute(
            text(
                f"SELECT j.entry_id, t.id, t.{label} AS label "  # noqa: S608 — table names from the fixed list above
                f"FROM {table} j JOIN {entity_table} t ON t.id = j.{column} WHERE j.entry_id = ANY(:ids)"
            ),
            {"ids": ids},
        )
        for r in rows_j:
            by_id[r.entry_id]["entities"][etype].append({"id": str(r.id), "name": r.label})
            entity_pairs.add((etype, str(r.id)))

    # has_note is a shared fact: true when any user has a note on the entry.
    notes = await db.execute(select(Note.entry_id).where(Note.entry_id.in_(ids)))
    for (entry_id,) in notes:
        by_id[entry_id]["has_note"] = True

    # ── The caller's own facts ───────────────────────────────────────
    states = await db.execute(
        select(UserEntryState).where(UserEntryState.user_id == user.id, UserEntryState.entry_id.in_(ids))
    )
    for s in states.scalars():
        f = by_id[s.entry_id]
        f["is_read"], f["is_starred"], f["is_bookmarked"] = s.is_read, s.is_starred, s.is_bookmarked

    tags = await db.execute(
        select(EntryTag.entry_id, Tag.name)
        .join(Tag, Tag.id == EntryTag.tag_id)
        .where(EntryTag.entry_id.in_(ids), visible_to(user.id))
    )
    for entry_id, tag_name in tags:
        by_id[entry_id]["tags"].append(tag_name)

    if entity_pairs:
        watches = await db.execute(
            select(UserEntityWatch.entity_type, UserEntityWatch.entity_id).where(
                UserEntityWatch.created_by == user.id, UserEntityWatch.mode == "watch"
            )
        )
        watched = {(t, str(i)) for t, i in watches}
        hit = entity_pairs & watched
        if hit:
            for f in by_id.values():
                f["watched_entities"] = sorted(
                    {eid for etype, eid in hit if any(x["id"] == eid for x in f["entities"].get(etype, []))}
                )

    for f in by_id.values():
        f["entities"] = dict(f["entities"])
    return {str(k): v for k, v in by_id.items()}


@router.get("/entries/{entry_id}/facts")
async def entry_facts(
    entry_id: uuid.UUID,
    include_content: bool = Query(False, description="Include content_text, capped at 20k characters"),
    flow_id: str | None = Header(None, alias="X-IntelFeed-Flow"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Everything a flow's filter needs about one entry.

    The per-user facts (tags, read state, watches) are the tab owner's
    when the Node-RED runtime sends X-IntelFeed-Flow, else the caller's.
    """
    from app.services.automation_identity import flow_acting_user

    acting, _, _ = await flow_acting_user(db, flow_id, user)
    facts = await _facts(db, acting, [entry_id], include_content=include_content)
    if not facts:
        raise AppError(code="not_found", message="Entry not found", status_code=404)
    return facts[str(entry_id)]


@router.post("/facts/batch")
async def entry_facts_batch(
    body: FactsBatchRequest,
    flow_id: str | None = Header(None, alias="X-IntelFeed-Flow"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Facts for up to 200 entries at once, keyed by entry id. Unknown ids are left out."""
    from app.services.automation_identity import flow_acting_user

    acting, _, _ = await flow_acting_user(db, flow_id, user)
    return await _facts(db, acting, body.entry_ids, include_content=body.include_content)
