"""Events for actions an analyst takes, shared by the REST routes and the tools.

Each function writes one event in the caller's transaction. A route and the
tool that does the same thing both call the function here, so a flow gets
the same event whichever way the action was taken.
"""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.services.outbox import emit_event


def _user_uuid(user_id) -> uuid.UUID | None:
    if user_id is None or isinstance(user_id, uuid.UUID):
        return user_id
    try:
        return uuid.UUID(str(user_id))
    except ValueError:
        return None


async def entry_tagged(db: AsyncSession, entry_id: uuid.UUID, user_id, tags: list) -> None:
    """``tags`` are the Tag rows this action put on the entry (ones it already had are not listed)."""
    owner = _user_uuid(user_id)
    if not tags or owner is None:
        return
    await emit_event(
        db,
        "entry.tagged",
        entry_id=entry_id,
        subject_type="entry",
        subject_id=entry_id,
        audience="owner",
        owner_user_id=owner,
        payload={
            "added": len(tags),
            "tags": [t.name for t in tags][:50],
            "tag_ids": [str(t.id) for t in tags][:50],
        },
    )


async def thread_tagged(db: AsyncSession, thread_id: uuid.UUID, user_id, tags: list) -> None:
    """The same for a story thread, which takes tags like an article does."""
    owner = _user_uuid(user_id)
    if not tags or owner is None:
        return
    await emit_event(
        db,
        "thread.tagged",
        subject_type="thread",
        subject_id=thread_id,
        audience="owner",
        owner_user_id=owner,
        payload={
            "added": len(tags),
            "tags": [t.name for t in tags][:50],
            "tag_ids": [str(t.id) for t in tags][:50],
        },
    )


async def entry_noted(db: AsyncSession, entry_id: uuid.UUID, user_id: uuid.UUID, note_id: uuid.UUID) -> None:
    await emit_event(
        db,
        "entry.noted",
        entry_id=entry_id,
        subject_type="entry",
        subject_id=entry_id,
        audience="owner",
        owner_user_id=user_id,
        payload={"note_id": str(note_id)},
    )


async def requirement_matched(db: AsyncSession, requirement, entry_id: uuid.UUID, match) -> None:
    """An article matched a requirement: by the matcher, or by an analyst (``match_type`` manual)."""
    await emit_event(
        db,
        "requirement.matched",
        entry_id=entry_id,
        subject_type="requirement",
        subject_id=str(requirement.id),
        audience="owner" if requirement.created_by else "all",
        owner_user_id=requirement.created_by,
        payload={
            "title": requirement.title,
            "match_type": match.match_type,
            "matched_on": match.matched_on,
            "relevance": match.relevance,
        },
    )


async def requirement_fulfilled(db: AsyncSession, requirement, report_id: uuid.UUID | None) -> None:
    await emit_event(
        db,
        "requirement.fulfilled",
        subject_type="requirement",
        subject_id=requirement.id,
        audience="all",
        payload={
            "title": (requirement.title or "")[:200],
            "report_id": str(report_id) if report_id else None,
        },
    )


async def relationship_created(db: AsyncSession, rel) -> None:
    """A relationship an analyst created by hand (``origin`` manual)."""
    await emit_event(
        db,
        "relationship.created",
        subject_type=rel.source_type,
        subject_id=rel.source_id,
        audience="all",
        payload={
            "relationship_id": str(rel.id),
            "type": rel.relationship_type,
            "target_type": rel.target_type,
            "target_id": str(rel.target_id),
            "origin": "manual",
        },
    )


async def link_false_positive(
    db: AsyncSession,
    *,
    entity_type: str,
    entity_id: uuid.UUID,
    entity_value: str,
    scope: str,
    source_entry_id: uuid.UUID | None,
) -> None:
    await emit_event(
        db,
        "entity_link.false_positive",
        entry_id=source_entry_id,
        subject_type=entity_type,
        subject_id=entity_id,
        audience="all",
        payload={"value": entity_value[:200], "scope": scope},
    )


async def threat_board_tracked(
    db: AsyncSession, entity_type: str, entity_key: str, *, label: str | None, by: str | None
) -> None:
    """A threat was pinned to the Threats board. ``by`` is the username of who pinned it."""
    await emit_event(
        db,
        "threat_board.tracked",
        subject_type=entity_type,
        subject_id=entity_key,
        audience="all",
        payload={"label": label[:200] if label else None, "by": by},
    )
