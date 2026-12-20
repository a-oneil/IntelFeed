"""Events for actions an analyst takes, shared by the REST routes and the tools.

Each function writes one event in the caller's transaction. A route and the
tool that does the same thing both call the function here, so a flow gets
the same event whichever way the action was taken.
"""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.services.outbox import emit_event


async def entry_starred(db: AsyncSession, entry_id: uuid.UUID, user_id: uuid.UUID) -> None:
    await emit_event(
        db,
        "entry.starred",
        entry_id=entry_id,
        subject_type="entry",
        subject_id=entry_id,
        audience="owner",
        owner_user_id=user_id,
    )


async def entry_tagged(db: AsyncSession, entry_id: uuid.UUID, user_id: uuid.UUID, added: int) -> None:
    """``added`` is how many tags this action put on the entry."""
    await emit_event(
        db,
        "entry.tagged",
        entry_id=entry_id,
        subject_type="entry",
        subject_id=entry_id,
        audience="owner",
        owner_user_id=user_id,
        payload={"added": added},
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


async def campaign_entry_added(db: AsyncSession, campaign_id: uuid.UUID, entry_id: uuid.UUID) -> None:
    await emit_event(
        db,
        "campaign.entry_added",
        entry_id=entry_id,
        subject_type="campaign",
        subject_id=campaign_id,
        audience="all",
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
