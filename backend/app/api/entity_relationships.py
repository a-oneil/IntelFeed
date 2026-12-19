import uuid
from typing import Literal

from fastapi import APIRouter, Body, Depends, Path, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.core.pagination import PaginatedResponse
from app.core.public_access import viewer_is_anonymous
from app.core.security import get_admin_user, get_current_user, get_viewer
from app.database import get_db
from app.intelligence.relationship_matrix import (
    allowed_verbs_for_pair,
    hidden_relationship_confidences,
    is_allowed_relationship,
    orient_relationship,
    shown_relationship_condition,
)
from app.models.entity_relationship import EntityRelationship
from app.models.entry import Entry
from app.models.user import User
from app.schemas.entity_relationship import (
    EntityRelationshipCreate,
    EntityRelationshipResponse,
    EntityRelationshipUpdate,
    RelationClaimsResponse,
    RelationshipEvidenceArticle,
    RelationshipEvidenceResponse,
    RelationshipReviewOut,
)
from app.services import edge_settlement as es

router = APIRouter()


def unreviewed_relationship_condition():
    """Edges from an automated source (auto_extracted, co_occurrence) with no final verdict yet.
    An analyst confirming or rejecting an edge changes its source, and the reviewers set its
    verdict; either takes it out of this set. A disputed edge (one article keeps it, another
    demotes it) has an open verdict and stays in."""
    from app.services.edge_settlement import OPEN_VERDICTS
    from app.services.entry_adjudication import REVIEWABLE_EDGE_SOURCES

    return EntityRelationship.source.in_(REVIEWABLE_EDGE_SOURCES) & (
        EntityRelationship.adjudication_verdict.is_(None) | EntityRelationship.adjudication_verdict.in_(OPEN_VERDICTS)
    )


async def _invalidate_rel_caches(rel: EntityRelationship) -> None:
    """Drop cached pivots/graphs for both endpoints — they embed the
    relationship's verb, confidence and provenance."""
    from app.intelligence.correlation_cache import invalidate_entity_cache

    await invalidate_entity_cache(rel.source_type, str(rel.source_id))
    await invalidate_entity_cache(rel.target_type, str(rel.target_id))


def _name_models() -> dict[str, tuple]:
    from app.models.campaign import Campaign
    from app.models.country import Country
    from app.models.cve import CVE
    from app.models.malware_family import MalwareFamily
    from app.models.mitigation import Mitigation
    from app.models.product import Product
    from app.models.sector import Sector
    from app.models.threat_actor import ThreatActor
    from app.models.tool import Tool
    from app.models.ttp import TTP
    from app.models.vendor import Vendor

    return {
        "ttp": (TTP, TTP.technique_name),
        "cve": (CVE, CVE.cve_id),
        "threat_actor": (ThreatActor, ThreatActor.name),
        "malware": (MalwareFamily, MalwareFamily.name),
        "campaign": (Campaign, Campaign.name),
        "country": (Country, Country.name),
        "sector": (Sector, Sector.name),
        "mitigation": (Mitigation, Mitigation.name),
        "tool": (Tool, Tool.name),
        "vendor": (Vendor, Vendor.name),
        "product": (Product, Product.name),
    }


def _name_match_condition(needle: str):
    """Edges with an entity at either end whose name contains ``needle``."""
    like = f"%{needle}%"
    conds = []
    for etype, (model, name_col) in _name_models().items():
        ids = select(model.id).where(name_col.ilike(like))
        conds.append((EntityRelationship.source_type == etype) & EntityRelationship.source_id.in_(ids))
        conds.append((EntityRelationship.target_type == etype) & EntityRelationship.target_id.in_(ids))
    return or_(*conds)


async def _enrich_names(db: AsyncSession, relationships: list[EntityRelationship]) -> list[EntityRelationshipResponse]:
    """Populate source_name and target_name on relationship responses."""
    from app.models.campaign import Campaign
    from app.models.country import Country
    from app.models.cve import CVE
    from app.models.malware_family import MalwareFamily
    from app.models.mitigation import Mitigation
    from app.models.product import Product
    from app.models.sector import Sector
    from app.models.threat_actor import ThreatActor
    from app.models.tool import Tool
    from app.models.ttp import TTP
    from app.models.vendor import Vendor

    _configs: dict[str, tuple] = {
        "ttp": (TTP, TTP.technique_name),
        "cve": (CVE, CVE.cve_id),
        "threat_actor": (ThreatActor, ThreatActor.name),
        "malware": (MalwareFamily, MalwareFamily.name),
        "campaign": (Campaign, Campaign.name),
        "country": (Country, Country.name),
        "sector": (Sector, Sector.name),
        "mitigation": (Mitigation, Mitigation.name),
        "tool": (Tool, Tool.name),
        "vendor": (Vendor, Vendor.name),
        "product": (Product, Product.name),
    }

    # Collect unique (type, id) pairs
    by_type: dict[str, list[uuid.UUID]] = {}
    for rel in relationships:
        by_type.setdefault(rel.source_type, []).append(rel.source_id)
        by_type.setdefault(rel.target_type, []).append(rel.target_id)

    name_map: dict[tuple[str, uuid.UUID], str | None] = {}
    for etype, ids in by_type.items():
        if etype not in _configs:
            continue
        model, name_col = _configs[etype]
        result = await db.execute(select(model.id, name_col).where(model.id.in_(ids)))
        for row in result.all():
            name_map[(etype, row[0])] = row[1]

    visitor = viewer_is_anonymous()
    shown_evidence: set[uuid.UUID] = set()
    if visitor:
        # The name lookups above went through the visitor filter, so an
        # endpoint the visitor can't see has no name; evidence likewise.
        evidence = {eid for rel in relationships for eid in (rel.evidence_entry_ids or [])}
        if evidence:
            shown_evidence = set((await db.execute(select(Entry.id).where(Entry.id.in_(evidence)))).scalars())

    items = []
    for rel in relationships:
        resp = EntityRelationshipResponse.model_validate(rel)
        resp.source_name = name_map.get((rel.source_type, rel.source_id))
        resp.target_name = name_map.get((rel.target_type, rel.target_id))
        if visitor:
            # Both ends must be entities a visitor sees, and an edge drawn
            # only from hidden articles goes with them. Descriptions are
            # analyst or AI text; the creator is a person on this instance.
            if any(t not in _configs or t == "campaign" for t in (rel.source_type, rel.target_type)):
                continue
            if resp.source_name is None or resp.target_name is None:
                continue
            kept = [eid for eid in (rel.evidence_entry_ids or []) if eid in shown_evidence]
            if rel.evidence_entry_ids and not kept:
                continue
            resp.evidence_entry_ids = kept
            resp.description = None
            resp.created_by = None
        items.append(resp)
    return items


@router.get("", response_model=PaginatedResponse[EntityRelationshipResponse])
async def list_entity_relationships(
    entity_type: str | None = Query(
        None,
        description="Only relationships with an entity of this type at either end; with entity_id, only that "
        "entity's relationships.",
    ),
    entity_id: uuid.UUID | None = Query(None, description="Entity UUID to filter by (used together with entity_type)."),
    relationship_type: str | None = Query(
        None,
        description="Filter by verb (uses, exploits, targets, attributed_to, variant_of, "
        "communicates_with, delivers, drops, hosts, related_to).",
    ),
    evidence_entry_id: uuid.UUID | None = Query(None, description="Only relationships citing this entry as evidence."),
    hours: int | None = Query(None, ge=1, le=87_600, description="Only relationships created within the last N hours."),
    include_rejected: bool = Query(False, description="Include analyst-rejected relationships (hidden by default)."),
    all_confidence: bool = Query(
        False, description="Ignore the min-confidence display setting and return every stored edge."
    ),
    unreviewed: bool = Query(
        False,
        description="Only machine-made edges (auto_extracted, co_occurrence) that neither an analyst nor the "
        "adjudicator has judged yet.",
    ),
    q: str | None = Query(None, description="Only edges with an entity at either end whose name contains this."),
    limit: int = Query(50, ge=1, le=500, description="Maximum relationships per page."),
    offset: int = Query(0, ge=0, description="Number of relationships to skip for pagination."),
    user: User = Depends(get_viewer),
    db: AsyncSession = Depends(get_db),
):
    """Paginated entity↔entity relationships, newest first, with endpoint display names resolved.

    Analyst-rejected edges and edges below the configured min-confidence are hidden
    unless ``include_rejected`` / ``all_confidence`` are set.
    """
    base = select(EntityRelationship)
    count_base = select(func.count()).select_from(EntityRelationship)

    if q and q.strip():
        condition = _name_match_condition(q.strip())
        base = base.where(condition)
        count_base = count_base.where(condition)

    # A rejection is an analyst's call on this instance: visitors don't see them.
    if not include_rejected or user.is_anonymous:
        base = base.where(shown_relationship_condition())
        count_base = count_base.where(shown_relationship_condition())

    # Display surfaces respect the min-confidence setting; management views
    # (engine Links tab) pass all_confidence=true to see every stored edge.
    hidden = hidden_relationship_confidences()
    if hidden and not all_confidence:
        base = base.where(EntityRelationship.confidence.notin_(hidden))
        count_base = count_base.where(EntityRelationship.confidence.notin_(hidden))

    if entity_type and entity_id:
        condition = or_(
            (EntityRelationship.source_type == entity_type) & (EntityRelationship.source_id == entity_id),
            (EntityRelationship.target_type == entity_type) & (EntityRelationship.target_id == entity_id),
        )
        base = base.where(condition)
        count_base = count_base.where(condition)
    elif entity_type:
        condition = or_(EntityRelationship.source_type == entity_type, EntityRelationship.target_type == entity_type)
        base = base.where(condition)
        count_base = count_base.where(condition)

    if relationship_type:
        base = base.where(EntityRelationship.relationship_type == relationship_type)
        count_base = count_base.where(EntityRelationship.relationship_type == relationship_type)

    if hours:
        from datetime import UTC, datetime, timedelta

        condition = EntityRelationship.created_at >= datetime.now(UTC) - timedelta(hours=hours)
        base = base.where(condition)
        count_base = count_base.where(condition)

    if evidence_entry_id is not None:
        condition = EntityRelationship.evidence_entry_ids.any(evidence_entry_id)
        base = base.where(condition)
        count_base = count_base.where(condition)

    if unreviewed:
        condition = unreviewed_relationship_condition()
        base = base.where(condition)
        count_base = count_base.where(condition)

    total = (await db.execute(count_base)).scalar() or 0

    query = base.order_by(EntityRelationship.created_at.desc()).limit(limit).offset(offset)
    result = await db.execute(query)
    relationships = result.scalars().all()

    items = await _enrich_names(db, list(relationships))
    if user.is_anonymous:
        # The count above includes edges the visitor filter just dropped.
        has_more = len(relationships) == limit
        total = offset + len(items) + (1 if has_more else 0)
        return PaginatedResponse(items=items, total=total, limit=limit, offset=offset, has_more=has_more)
    return PaginatedResponse(items=items, total=total, limit=limit, offset=offset, has_more=(offset + limit) < total)


@router.post("/signals/{entity_type}")
async def relationship_signals(
    entity_type: str = Path(..., description="Entity type of every id in the request body."),
    ids: list[str] = Body(
        ...,
        embed=True,
        description="Entity IDs (max 1000)",
        examples=[["d5b2c8f0-3e4a-4b6c-9d1e-7f8a9b0c1d2e", "3f9d2a1b-8c7e-4f6a-b5d4-0e1c2a3b4d5f"]],
    ),
    user: User = Depends(get_viewer),
    db: AsyncSession = Depends(get_db),
):
    """Batched relationship signals for table columns.

    POST because the table sends every loaded row's id — as a GET query string
    this overflowed gunicorn's 4094-byte request line (414) after a few pages.

    Per entity id: the count of (non-rejected) typed relationships and the top
    3 by confidence + evidence volume, with verb / direction / counterpart.
    """
    try:
        id_list = [uuid.UUID(x) for x in ids if x.strip()][:1000]
    except ValueError:
        raise AppError(code="invalid", message="ids must be UUIDs", status_code=400)
    if not id_list:
        return {}
    id_set = set(id_list)

    signals_query = select(EntityRelationship).where(
        shown_relationship_condition(),
        or_(
            (EntityRelationship.source_type == entity_type) & (EntityRelationship.source_id.in_(id_list)),
            (EntityRelationship.target_type == entity_type) & (EntityRelationship.target_id.in_(id_list)),
        ),
    )
    hidden = hidden_relationship_confidences()
    if hidden:
        signals_query = signals_query.where(EntityRelationship.confidence.notin_(hidden))
    result = await db.execute(signals_query)
    rels = list(result.scalars().all())
    enriched = await _enrich_names(db, rels)
    if user.is_anonymous:
        # The visitor filter may drop edges; pair the survivors by id.
        by_id = {resp.id: resp for resp in enriched}
        rels = [rel for rel in rels if rel.id in by_id]
        enriched = [by_id[rel.id] for rel in rels]

    conf_rank = {"confirmed": 2, "probable": 1, "possible": 0}
    per_entity: dict[str, list[tuple[EntityRelationship, EntityRelationshipResponse, bool]]] = {}
    for rel, resp in zip(rels, enriched):
        if rel.source_type == entity_type and rel.source_id in id_set:
            per_entity.setdefault(str(rel.source_id), []).append((rel, resp, True))
        if rel.target_type == entity_type and rel.target_id in id_set:
            per_entity.setdefault(str(rel.target_id), []).append((rel, resp, False))

    out: dict[str, dict] = {}
    for eid, entries in per_entity.items():
        entries.sort(
            key=lambda t: (conf_rank.get(t[0].confidence, 0), len(t[0].evidence_entry_ids or [])),
            reverse=True,
        )
        out[eid] = {
            "count": len(entries),
            "top": [
                {
                    "verb": rel.relationship_type,
                    "direction": "outbound" if is_src else "inbound",
                    "other_type": rel.target_type if is_src else rel.source_type,
                    "other_label": resp.target_name if is_src else resp.source_name,
                    "confidence": rel.confidence,
                }
                for rel, resp, is_src in entries[:3]
            ],
        }
    return out


@router.get("/by-entity/{entity_type}/{entity_id}", response_model=list[EntityRelationshipResponse])
async def get_entity_relationships(
    entity_type: str = Path(..., description="Entity type of the pivot entity."),
    entity_id: uuid.UUID = Path(..., description="UUID of the pivot entity."),
    relationship_type: str | None = Query(None, description="Filter by verb (e.g. uses, targets, attributed_to)."),
    include_rejected: bool = Query(False, description="Include analyst-rejected relationships (hidden by default)."),
    user: User = Depends(get_viewer),
    db: AsyncSession = Depends(get_db),
):
    """Get all relationships for a specific entity (as source or target)."""
    condition = or_(
        (EntityRelationship.source_type == entity_type) & (EntityRelationship.source_id == entity_id),
        (EntityRelationship.target_type == entity_type) & (EntityRelationship.target_id == entity_id),
    )
    query = select(EntityRelationship).where(condition)
    if not include_rejected or user.is_anonymous:
        query = query.where(shown_relationship_condition())
    hidden = hidden_relationship_confidences()
    if hidden:
        query = query.where(EntityRelationship.confidence.notin_(hidden))
    if relationship_type:
        query = query.where(EntityRelationship.relationship_type == relationship_type)
    query = query.order_by(EntityRelationship.created_at.desc())
    result = await db.execute(query)
    return await _enrich_names(db, list(result.scalars().all()))


@router.get("/claims/{entity_type}/{entity_id}", response_model=RelationClaimsResponse)
async def get_entity_relation_claims(
    entity_type: str = Path(..., description="Entity type of the profile, e.g. threat_actor."),
    entity_id: uuid.UUID = Path(..., description="UUID of the profile entity."),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Which enrichment sources claim this entity's connections, for the
    profile's Relationships tab.

    ``by_target`` maps ``<type>-<id>`` of each connected entity to the sources
    whose claim names it, from either end (a claim runs from the entity the
    source answered for, so an observable's claim about a malware family tags
    the row on both profiles). ``sources`` counts linked claims per source.
    ``held`` lists the names this entity's sources gave that matched no entity,
    or more than one (``held_reason`` ``unknown`` / ``ambiguous``), for review.
    Signed-in only: held names can come from sources a visitor doesn't see."""
    from app.enrichment.registry import SOURCE_REGISTRY
    from app.models.enrichment import EntityRelationClaim

    def label(source_type: str) -> str:
        cls = SOURCE_REGISTRY.get(source_type)
        return cls.display_name if cls else source_type

    C = EntityRelationClaim
    forward = (
        await db.execute(
            select(C.source_type, C.relation, C.target_type, C.target_id, C.target_name, C.held_reason, C.evidence)
            .where(C.entity_type == entity_type, C.entity_id == entity_id)
            .order_by(C.source_type, C.target_name)
        )
    ).all()
    reverse = (
        await db.execute(
            select(C.source_type, C.entity_type, C.entity_id).where(
                C.target_type == entity_type, C.target_id == entity_id
            )
        )
    ).all()

    by_target: dict[str, list[str]] = {}
    linked: dict[str, int] = {}

    def tag(key: str, source_type: str) -> None:
        bucket = by_target.setdefault(key, [])
        if source_type not in bucket:
            bucket.append(source_type)
            linked[source_type] = linked.get(source_type, 0) + 1

    held = []
    for source_type, relation, target_type, target_id, target_name, held_reason, evidence in forward:
        if target_id is None:
            held.append(
                {
                    "source_type": source_type,
                    "source_label": label(source_type),
                    "relation": relation,
                    "target_name": target_name,
                    "target_type": target_type,
                    "held_reason": held_reason,
                    "evidence": evidence,
                }
            )
        elif target_type:
            tag(f"{target_type}-{target_id}", source_type)
    for source_type, other_type, other_id in reverse:
        tag(f"{other_type}-{other_id}", source_type)

    return {
        "entity_type": entity_type,
        "entity_id": str(entity_id),
        "sources": [
            {"source_type": st, "label": label(st), "linked": n}
            for st, n in sorted(linked.items(), key=lambda kv: (-kv[1], label(kv[0]).lower()))
        ],
        "by_target": by_target,
        "held": held,
        "held_count": len(held),
    }


_EVIDENCE_ARTICLES = 10


@router.get("/{relationship_id}/evidence", response_model=RelationshipEvidenceResponse)
async def get_relationship_evidence(
    relationship_id: uuid.UUID = Path(..., description="UUID of the relationship."),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """What a reviewer needs to judge an edge: each evidence article with the
    sentence behind the claim (the analysis's own, or the passages naming both
    ends, found the same way the reviewers find them), and every review the
    edge has had.

    Any signed-in user: the profile's Relationships tab shows it beside each
    relationship. The articles are the same instance-wide evidence the pivot
    already lists; anonymous visitors don't get it."""
    rel = await db.get(EntityRelationship, relationship_id)
    if rel is None:
        raise AppError(code="not_found", message="Relationship not found", status_code=404)
    return await relationship_evidence(db, rel)


async def relationship_evidence(db: AsyncSession, rel: EntityRelationship) -> RelationshipEvidenceResponse:
    """Each evidence article with its sentence, and the edge's reviews (the
    Relationships lens and the Review tab's edge rows both show it)."""
    from app.models.entity_relationship import RelationshipReview
    from app.services.relationship_sweep import build_case

    case = await build_case(db, rel, max_articles=_EVIDENCE_ARTICLES)
    articles = [
        RelationshipEvidenceArticle(
            entry_id=p.entry_id,
            title=p.title,
            feed_title=p.feed_title,
            published_at=p.published_at,
            analysis_verb=p.asserted[0] if p.asserted else None,
            analysis_sentence=p.asserted[1] if p.asserted else None,
            passages=p.both,
            source_only=p.source_only,
            target_only=p.target_only,
        )
        for p in (case.passages if case else [])
    ]
    reviews = (
        (
            await db.execute(
                select(RelationshipReview)
                .where(RelationshipReview.relationship_id == rel.id)
                .order_by(RelationshipReview.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    titles = dict(
        (
            await db.execute(
                select(Entry.id, func.coalesce(Entry.translated_title, Entry.title)).where(
                    Entry.id.in_({r.entry_id for r in reviews if r.entry_id})
                )
            )
        ).all()
    )
    return RelationshipEvidenceResponse(
        relationship_id=rel.id,
        adjudication_verdict=rel.adjudication_verdict,
        article_count=len(set(rel.evidence_entry_ids or [])),
        articles=articles,
        reviews=[
            RelationshipReviewOut.model_validate(r).model_copy(update={"entry_title": titles.get(r.entry_id)})
            for r in reviews
        ],
    )


@router.post("", response_model=EntityRelationshipResponse, status_code=201)
async def create_entity_relationship(
    body: EntityRelationshipCreate,
    response: Response,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Create an analyst relationship between two entities.

    The (source, verb, target) triple is validated against the semantic allowlist and
    stored in its canonical orientation. Re-creating an existing triple merges evidence
    into the stored row and returns 200 instead of 201.
    """
    # Enforce the semantic matrix; a reversed triple is stored in its allowed
    # orientation so mirrored duplicates can't exist.
    oriented = orient_relationship(body.source_type, body.relationship_type, body.target_type)
    if oriented is None:
        verbs = allowed_verbs_for_pair(body.source_type, body.target_type) or allowed_verbs_for_pair(
            body.target_type, body.source_type
        )
        raise AppError(
            code="invalid_relationship",
            message=f"'{body.source_type} {body.relationship_type} {body.target_type}' is not a tracked combination",
            details={"allowed_verbs_for_pair": verbs},
            status_code=400,
        )
    src_type, tgt_type = oriented[0], oriented[2]
    src_id, tgt_id = body.source_id, body.target_id
    if src_type != body.source_type:
        src_id, tgt_id = tgt_id, src_id

    # Upsert on the (source, target, type) unique constraint: re-creating an
    # existing relationship merges evidence instead of erroring, and explicitly
    # re-creating a rejected one resurrects it (that's a deliberate analyst act).
    existing = (
        await db.execute(
            select(EntityRelationship).where(
                EntityRelationship.source_type == src_type,
                EntityRelationship.source_id == src_id,
                EntityRelationship.target_type == tgt_type,
                EntityRelationship.target_id == tgt_id,
                EntityRelationship.relationship_type == body.relationship_type,
            )
        )
    ).scalar_one_or_none()

    if existing is not None:
        merged = list(existing.evidence_entry_ids or [])
        merged += [e for e in body.evidence_entry_ids if e not in merged]
        existing.evidence_entry_ids = merged
        existing.confidence = body.confidence
        if body.description is not None:
            existing.description = body.description
        existing.source = "analyst_created"
        db.add(existing)
        await db.flush()
        await db.refresh(existing)
        await _invalidate_rel_caches(existing)
        response.status_code = 200
        return EntityRelationshipResponse.model_validate(existing)

    rel = EntityRelationship(
        source_type=src_type,
        source_id=src_id,
        target_type=tgt_type,
        target_id=tgt_id,
        relationship_type=body.relationship_type,
        confidence=body.confidence,
        source="analyst_created",
        description=body.description,
        evidence_entry_ids=body.evidence_entry_ids,
        created_by=user.id,
    )
    db.add(rel)
    await db.flush()
    from app.services.outbox import emit_event

    await emit_event(
        db,
        "relationship.created",
        subject_type=src_type,
        subject_id=src_id,
        audience="all",
        payload={
            "relationship_id": str(rel.id),
            "type": body.relationship_type,
            "target_type": tgt_type,
            "target_id": str(tgt_id),
            "origin": "manual",
        },
    )
    await db.refresh(rel)
    await _invalidate_rel_caches(rel)
    return EntityRelationshipResponse.model_validate(rel)


@router.put("/{relationship_id}", response_model=EntityRelationshipResponse)
async def update_entity_relationship(
    relationship_id: uuid.UUID = Path(..., description="UUID of the relationship to update."),
    body: EntityRelationshipUpdate = Body(...),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Update the verb, confidence, description, or evidence entries of a relationship.

    A new verb must still be an allowed combination for the relationship's endpoint types.
    """
    result = await db.execute(select(EntityRelationship).where(EntityRelationship.id == relationship_id))
    rel = result.scalar_one_or_none()
    if not rel:
        raise AppError(code="not_found", message="Relationship not found", status_code=404)

    if body.relationship_type is not None and not is_allowed_relationship(
        rel.source_type, body.relationship_type, rel.target_type
    ):
        raise AppError(
            code="invalid_relationship",
            message=f"'{rel.source_type} {body.relationship_type} {rel.target_type}' is not a tracked combination",
            details={"allowed_verbs_for_pair": allowed_verbs_for_pair(rel.source_type, rel.target_type)},
            status_code=400,
        )

    if body.relationship_type is not None and body.relationship_type != rel.relationship_type:
        clash = await db.scalar(
            select(EntityRelationship.id).where(
                EntityRelationship.source_type == rel.source_type,
                EntityRelationship.source_id == rel.source_id,
                EntityRelationship.target_type == rel.target_type,
                EntityRelationship.target_id == rel.target_id,
                EntityRelationship.relationship_type == body.relationship_type,
            )
        )
        if clash is not None:
            raise AppError(
                code="duplicate_relationship",
                message=f"These two entities already have a '{body.relationship_type}' relationship",
                details={"existing_relationship_id": str(clash)},
                status_code=409,
            )

    for field in ["relationship_type", "confidence", "description", "evidence_entry_ids"]:
        value = getattr(body, field, None)
        if value is not None:
            setattr(rel, field, value)

    db.add(rel)
    await db.flush()
    await db.refresh(rel)
    await _invalidate_rel_caches(rel)
    return EntityRelationshipResponse.model_validate(rel)


@router.post("/{relationship_id}/confirm", response_model=EntityRelationshipResponse)
async def confirm_entity_relationship(
    relationship_id: uuid.UUID = Path(..., description="UUID of the relationship to confirm."),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Upgrade an auto-extracted relationship to analyst_confirmed."""
    result = await db.execute(select(EntityRelationship).where(EntityRelationship.id == relationship_id))
    rel = result.scalar_one_or_none()
    if not rel:
        raise AppError(code="not_found", message="Relationship not found", status_code=404)
    rel.source = "analyst_confirmed"
    rel.confidence = "confirmed"
    db.add(rel)
    await es.record_review(db, rel.id, reviewer=es.ANALYST, verdict=es.KEEP, counted=True)
    await db.flush()
    from app.services.outbox import emit_event

    await emit_event(
        db,
        "relationship.confirmed",
        subject_type=rel.source_type,
        subject_id=rel.source_id,
        audience="all",
        payload={"relationship_id": str(rel.id), "type": rel.relationship_type},
    )
    await db.refresh(rel)
    await _invalidate_rel_caches(rel)
    return EntityRelationshipResponse.model_validate(rel)


@router.post("/{relationship_id}/reject", response_model=EntityRelationshipResponse)
async def reject_entity_relationship(
    relationship_id: uuid.UUID = Path(..., description="UUID of the relationship to reject."),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Mark a relationship as analyst-rejected.

    Rejected relationships are hidden from pivot/graph/list surfaces and the
    co-occurrence engine will not resurrect or accumulate evidence on them.
    The row is kept (not deleted) precisely so re-ingestion can't recreate it.
    """
    result = await db.execute(select(EntityRelationship).where(EntityRelationship.id == relationship_id))
    rel = result.scalar_one_or_none()
    if not rel:
        raise AppError(code="not_found", message="Relationship not found", status_code=404)
    rel.source = "analyst_rejected"
    db.add(rel)
    await es.record_review(db, rel.id, reviewer=es.ANALYST, verdict=es.DEMOTE, counted=True)
    await db.flush()
    from app.services.outbox import emit_event

    await emit_event(
        db,
        "relationship.rejected",
        subject_type=rel.source_type,
        subject_id=rel.source_id,
        audience="all",
        payload={"relationship_id": str(rel.id), "type": rel.relationship_type},
    )
    await db.refresh(rel)
    await _invalidate_rel_caches(rel)
    return EntityRelationshipResponse.model_validate(rel)


class RelationshipBulkReviewRequest(BaseModel):
    """Confirm or reject every unjudged edge the Review › Relationships table shows."""

    action: Literal["confirm", "reject"]
    entity_type: str | None = None
    relationship_type: str | None = None
    q: str | None = None
    hours: int | None = Field(default=None, ge=1, le=87_600)

    model_config = ConfigDict(json_schema_extra={"example": {"action": "confirm", "entity_type": "threat_actor"}})


class RelationshipBulkReviewResponse(BaseModel):
    action: str
    matched: int
    done: int


_BULK_REVIEW_CAP = 5000


@router.post("/bulk-review", response_model=RelationshipBulkReviewResponse)
async def bulk_review_relationships(
    body: RelationshipBulkReviewRequest = Body(...),
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Confirm all / Reject all on Review › Relationships: every machine-made
    edge nobody has judged that the lens's filters show, each settled the way
    its own Confirm or Reject button settles it."""
    query = select(EntityRelationship).where(unreviewed_relationship_condition())
    if body.q and body.q.strip():
        query = query.where(_name_match_condition(body.q.strip()))
    if body.entity_type:
        query = query.where(
            or_(
                EntityRelationship.source_type == body.entity_type,
                EntityRelationship.target_type == body.entity_type,
            )
        )
    if body.relationship_type:
        query = query.where(EntityRelationship.relationship_type == body.relationship_type)
    if body.hours:
        from datetime import UTC, datetime, timedelta

        query = query.where(EntityRelationship.created_at >= datetime.now(UTC) - timedelta(hours=body.hours))
    rels = list((await db.execute(query.order_by(EntityRelationship.created_at))).scalars().all())
    matched = len(rels)
    done = 0
    for rel in rels[:_BULK_REVIEW_CAP]:
        if body.action == "confirm":
            rel.source = "analyst_confirmed"
            rel.confidence = "confirmed"
            verdict = es.KEEP
        else:
            rel.source = "analyst_rejected"
            verdict = es.DEMOTE
        db.add(rel)
        await es.record_review(db, rel.id, reviewer=es.ANALYST, verdict=verdict, counted=True)
        await _invalidate_rel_caches(rel)
        done += 1
    await db.flush()
    return RelationshipBulkReviewResponse(action=body.action, matched=matched, done=done)


@router.delete("/{relationship_id}", status_code=204)
async def delete_entity_relationship(
    relationship_id: uuid.UUID = Path(..., description="UUID of the relationship to delete."),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Hard-delete a relationship and invalidate cached graphs for both endpoints.

    Prefer the reject action for auto-extracted edges — a deleted row can be recreated
    by re-ingestion, while a rejected one cannot.
    """
    result = await db.execute(select(EntityRelationship).where(EntityRelationship.id == relationship_id))
    rel = result.scalar_one_or_none()
    if not rel:
        raise AppError(code="not_found", message="Relationship not found", status_code=404)
    await _invalidate_rel_caches(rel)
    await db.delete(rel)
    await db.flush()
