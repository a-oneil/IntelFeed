"""Registry wrappers for the REST operations flows use most.

Each wraps an existing endpoint's core so the intelfeed tool node gets a
typed schema and the registry's gates, instead of sending flows to the raw
API. Exposure-report generation stays REST-only (the api node covers it):
its builder is a page of route logic that should not exist twice.
"""

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.tools import _tool


@_tool(
    name="draft_hunt_pack",
    description=(
        "Queue a draft (or redraft) of an entity's hunt pack on the AI worker. scope is a board window "
        "(7d/14d/30d) or 'all'. Returns {status: drafting}; read the pack later with get_hunt_pack or "
        "the API. Errors: entity not found, nothing to hypothesize from, engine stopped, no provider."
    ),
    input_schema={
        "properties": {
            "entity_type": {"type": "string", "description": "threat_actor or malware"},
            "entity_key": {"type": "string", "description": "Entity UUID or name"},
            "scope": {"type": "string", "enum": ["7d", "14d", "30d", "all"], "default": "all"},
            "more": {"type": "boolean", "default": False, "description": "Keep existing hypotheses and add more"},
        },
        "required": ["entity_type", "entity_key"],
    },
    mutating=True,
)
async def _draft_hunt_pack(
    db: AsyncSession, user_id: uuid.UUID, entity_type: str, entity_key: str, scope: str = "all", more: bool = False
) -> dict:
    from app.services import hunt_pack as hp

    try:
        target_id = await hp.start_draft(db, user_id, entity_type, entity_key, scope, "en", append=more)
    except LookupError:
        return {"error": f"Entity {entity_key} not found"}
    except hp.NothingToHunt:
        return {"error": "No articles or extracted techniques to draft hunts from"}
    except hp.EngineStopped:
        return {"error": "The engine is stopped"}
    except hp.NotConfigured:
        return {"error": "The hunt_pack AI task has no provider"}
    return {"status": "drafting", "target_id": target_id}


@_tool(
    name="enrich_entity_now",
    description=(
        "Queue enrichment lookups for one entity on the enrichment queue (cache first, then each "
        "source's gateway; refused lookups retry on their own). Returns the queued job ids."
    ),
    input_schema={
        "properties": {
            "entity_type": {"type": "string"},
            "entity_id": {"type": "string", "description": "Entity UUID"},
            "source_types": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Limit to these sources (optional)",
            },
        },
        "required": ["entity_type", "entity_id"],
    },
    mutating=True,
)
async def _enrich_entity_now(
    db: AsyncSession,
    user_id: uuid.UUID,
    entity_type: str,
    entity_id: str,
    source_types: list[str] | None = None,
) -> dict:
    from app.enrichment.entity_updater import _get_model_map
    from app.enrichment.queue import enqueue

    model_cls = _get_model_map().get(entity_type)
    if model_cls is None:
        return {"error": f"Unsupported entity type: {entity_type}"}
    entity = await db.get(model_cls, uuid.UUID(entity_id))
    if entity is None:
        return {"error": f"{entity_type} {entity_id} not found"}
    value = getattr(entity, "cve_id", None) or getattr(entity, "technique_id", None) or getattr(entity, "name", None)
    if not value:
        return {"error": "This entity has no value to look up"}
    job_ids = await enqueue(
        db, entity_type, entity.id, value, lane="manual", source_types=source_types, requested_by=user_id
    )
    await db.commit()
    return {"queued": job_ids}


@_tool(
    name="set_threat_board_state",
    description=(
        "Set one threat's state on the Threats board: open, handled, muted or tracked. Tracking pins an "
        "entity the ranking has not surfaced; handled threats reopen on their own when new activity "
        "arrives."
    ),
    input_schema={
        "properties": {
            "entity_type": {"type": "string", "description": "threat_actor, malware, cve or ttp"},
            "entity_key": {"type": "string", "description": "Entity UUID, CVE id or technique id"},
            "state": {"type": "string", "enum": ["open", "handled", "muted", "tracked"]},
        },
        "required": ["entity_type", "entity_key", "state"],
    },
    mutating=True,
)
async def _set_threat_board_state(
    db: AsyncSession, user_id: uuid.UUID, entity_type: str, entity_key: str, state: str
) -> dict:
    from sqlalchemy import text as sa_text

    result = await db.execute(
        sa_text(
            "INSERT INTO threat_board_state (entity_type, entity_key, state, new_count_at_decision) "
            "VALUES (:etype, :ekey, :state, 0) "
            "ON CONFLICT (entity_type, entity_key) DO UPDATE SET state = :state"
        ),
        {"etype": entity_type, "ekey": entity_key, "state": state},
    )
    return {"state": state, "changed": bool(result.rowcount)}


@_tool(
    name="create_intel_profile",
    description=(
        "Create a named intel profile (a customer's or portfolio's scope: countries, sectors, window). "
        "409-style error when the name exists."
    ),
    input_schema={
        "properties": {
            "name": {"type": "string"},
            "description": {"type": "string"},
            "country_ids": {"type": "array", "items": {"type": "string"}, "default": []},
            "sectors": {"type": "array", "items": {"type": "string"}, "default": []},
            "window_days": {"type": "integer", "default": 30},
        },
        "required": ["name"],
    },
    mutating=True,
)
async def _create_intel_profile(
    db: AsyncSession,
    user_id: uuid.UUID,
    name: str,
    description: str | None = None,
    country_ids: list[str] | None = None,
    sectors: list[str] | None = None,
    window_days: int = 30,
) -> dict:
    from app.api.intel_profiles import _normalize_sectors
    from app.models.intel_profile import IntelProfile

    existing = (
        (await db.execute(select(IntelProfile).where(func.lower(IntelProfile.name) == name.lower()))).scalars().first()
    )
    if existing:
        return {"error": f"A profile named '{name}' already exists", "id": str(existing.id)}
    profile = IntelProfile(
        name=name,
        description=description,
        country_ids=[uuid.UUID(c) for c in country_ids or []],
        sectors=_normalize_sectors(sectors or []),
        window_days=window_days,
        created_by=user_id,
    )
    db.add(profile)
    await db.flush()
    return {"id": str(profile.id), "created": True}


@_tool(
    name="update_intel_profile",
    description="Update an intel profile's scope. Only fields passed change; the author or an admin may edit.",
    input_schema={
        "properties": {
            "profile_id": {"type": "string"},
            "name": {"type": "string"},
            "description": {"type": "string"},
            "country_ids": {"type": "array", "items": {"type": "string"}},
            "sectors": {"type": "array", "items": {"type": "string"}},
            "window_days": {"type": "integer"},
        },
        "required": ["profile_id"],
    },
    mutating=True,
)
async def _update_intel_profile(
    db: AsyncSession,
    user_id: uuid.UUID,
    profile_id: str,
    name: str | None = None,
    description: str | None = None,
    country_ids: list[str] | None = None,
    sectors: list[str] | None = None,
    window_days: int | None = None,
) -> dict:
    from app.api.intel_profiles import _normalize_sectors
    from app.models.intel_profile import IntelProfile
    from app.models.user import User

    profile = await db.get(IntelProfile, uuid.UUID(profile_id))
    if profile is None:
        return {"error": "Intel profile not found"}
    caller = await db.get(User, user_id)
    if profile.created_by not in (None, user_id) and (caller is None or caller.role != "admin"):
        return {"error": "Only the profile's author or an admin can edit it"}
    if name is not None:
        profile.name = name
    if description is not None:
        profile.description = description
    if country_ids is not None:
        profile.country_ids = [uuid.UUID(c) for c in country_ids]
    if sectors is not None:
        profile.sectors = _normalize_sectors(sectors)
    if window_days is not None:
        profile.window_days = window_days
    db.add(profile)
    await db.flush()
    return {"id": str(profile.id), "updated": True}


@_tool(
    name="pause_feed",
    description=(
        "Pause the caller's own subscription to a feed (no new articles for them; the pool keeps "
        "fetching). Admin pool-level pause stays on the Feeds UI."
    ),
    input_schema={
        "properties": {"feed_id": {"type": "string", "description": "Feed UUID"}},
        "required": ["feed_id"],
    },
    mutating=True,
)
async def _pause_feed(db: AsyncSession, user_id: uuid.UUID, feed_id: str) -> dict:
    return await _set_subscription_pause(db, user_id, feed_id, paused=True)


@_tool(
    name="resume_feed",
    description="Resume the caller's own subscription to a feed they paused.",
    input_schema={
        "properties": {"feed_id": {"type": "string", "description": "Feed UUID"}},
        "required": ["feed_id"],
    },
    mutating=True,
)
async def _resume_feed(db: AsyncSession, user_id: uuid.UUID, feed_id: str) -> dict:
    return await _set_subscription_pause(db, user_id, feed_id, paused=False)


async def _set_subscription_pause(db: AsyncSession, user_id: uuid.UUID, feed_id: str, *, paused: bool) -> dict:
    from app.models.user_feed_subscription import UserFeedSubscription

    fid = uuid.UUID(feed_id)
    sub = (
        await db.execute(
            select(UserFeedSubscription).where(
                UserFeedSubscription.user_id == user_id, UserFeedSubscription.feed_id == fid
            )
        )
    ).scalar_one_or_none()
    if sub is None:
        sub = UserFeedSubscription(user_id=user_id, feed_id=fid, is_paused=paused)
        db.add(sub)
    else:
        sub.is_paused = paused
    await db.flush()
    return {"feed_id": feed_id, "is_paused": paused}


@_tool(
    name="post_comment",
    description=(
        "Post a comment (or a reply, via parent_id) on an object: an entry, entity or report. "
        "@username mentions are recorded and reach the mentioned users."
    ),
    input_schema={
        "properties": {
            "commentable_type": {"type": "string", "description": "e.g. entry, threat_actor, report"},
            "commentable_id": {"type": "string", "description": "The object's UUID"},
            "content": {"type": "string"},
            "parent_id": {"type": "string", "description": "Reply to this comment (optional)"},
        },
        "required": ["commentable_type", "commentable_id", "content"],
    },
    mutating=True,
)
async def _post_comment(
    db: AsyncSession,
    user_id: uuid.UUID,
    commentable_type: str,
    commentable_id: str,
    content: str,
    parent_id: str | None = None,
) -> dict:
    from app.api.comments import _extract_mentions
    from app.models.comment import Comment, CommentMention
    from app.models.user import User

    parent_uuid = None
    if parent_id:
        parent = await db.get(Comment, uuid.UUID(parent_id))
        if parent is None:
            return {"error": "Parent comment not found"}
        if parent.commentable_type != commentable_type or str(parent.commentable_id) != commentable_id:
            return {"error": "Parent comment belongs to a different object"}
        parent_uuid = parent.id
    comment = Comment(
        commentable_type=commentable_type,
        commentable_id=uuid.UUID(commentable_id),
        user_id=user_id,
        content=content,
        parent_id=parent_uuid,
    )
    db.add(comment)
    await db.flush()
    mentioned = _extract_mentions(content)
    if mentioned:
        rows = await db.execute(
            select(User.id).where(User.username.in_(mentioned), User.role != "system", User.is_active.is_(True))
        )
        for row in rows.all():
            db.add(CommentMention(comment_id=comment.id, mentioned_user_id=row.id))
        await db.flush()
    return {"id": str(comment.id), "mentions": len(mentioned)}


@_tool(
    name="extract_rules_from_entry",
    description=(
        "Scan an entry's text for embedded detection rules (Sigma, YARA, Elastic EQL/ES|QL, KQL, "
        "Snort/Suricata, Splunk) and store what it finds. Returns the stored rules' ids and titles."
    ),
    input_schema={
        "properties": {"entry_id": {"type": "string", "description": "Entry UUID"}},
        "required": ["entry_id"],
    },
    mutating=True,
)
async def _extract_rules_from_entry(db: AsyncSession, user_id: uuid.UUID, entry_id: str) -> dict:
    from app.intelligence.rule_extraction import extract_rules_from_content, store_extracted_rules
    from app.models.entry import Entry

    entry = await db.get(Entry, uuid.UUID(entry_id))
    if entry is None:
        return {"error": "Entry not found"}
    text = (entry.metadata_ or {}).get("raw_content") or entry.content_text or ""
    if not (entry.metadata_ or {}).get("raw_content") and entry.title:
        text = entry.title + "\n" + text
    extracted = extract_rules_from_content(
        text, source_url=entry.url, html=entry.content_html, article_title=entry.title
    )
    if not extracted:
        return {"rules": []}
    stored = await store_extracted_rules(db, entry.id, user_id, extracted)
    return {"rules": [{"id": str(r.id), "title": r.title, "rule_type": r.rule_type} for r in stored]}


@_tool(
    name="autolink_entry",
    description="Run the entity auto-linker on one entry; returns how many links it stored.",
    input_schema={
        "properties": {"entry_id": {"type": "string", "description": "Entry UUID"}},
        "required": ["entry_id"],
    },
    mutating=True,
)
async def _autolink_entry(db: AsyncSession, user_id: uuid.UUID, entry_id: str) -> dict:
    from app.intelligence.autolinker import autolink_entry as autolink
    from app.models.entry import Entry

    entry = await db.get(Entry, uuid.UUID(entry_id))
    if entry is None:
        return {"error": "Entry not found"}
    stored = await autolink(
        db=db,
        entry_id=entry.id,
        content_text=entry.content_text or "",
        title=entry.title or "",
        summary=entry.summary or "",
    )
    return {"linked": len(stored)}
