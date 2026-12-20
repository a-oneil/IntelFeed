"""A tool emits the same event as the REST route that does the same thing.

A flow that tags or stars an entry through a tool must produce the event
another flow listens for (app/services/analyst_events.py).
"""

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.campaign import Campaign
from app.models.entry import Entry
from app.models.intelligence_requirement import IntelligenceRequirement
from app.models.malware_family import MalwareFamily
from app.models.outbox_event import OutboxEvent
from app.models.threat_actor import EntryThreatActor, ThreatActor
from app.models.user import User
from app.tools import execute_tool

pytestmark = pytest.mark.asyncio


async def _events(db: AsyncSession, event_type: str) -> list[OutboxEvent]:
    await db.flush()
    rows = await db.execute(select(OutboxEvent).where(OutboxEvent.type == event_type).order_by(OutboxEvent.id))
    return list(rows.scalars().all())


async def _run(db: AsyncSession, user: User, name: str, args: dict) -> str:
    result = await execute_tool(name, args, db, user.id)
    assert '"error"' not in result, result
    return result


async def test_star_entry_emits_once_per_star(db_session: AsyncSession, test_user: User, test_entry: Entry):
    await _run(db_session, test_user, "star_entry", {"entry_id": str(test_entry.id)})
    # Starring a starred entry and unstarring are not new stars.
    await _run(db_session, test_user, "star_entry", {"entry_id": str(test_entry.id)})
    await _run(db_session, test_user, "star_entry", {"entry_id": str(test_entry.id), "starred": False})

    events = await _events(db_session, "entry.starred")
    assert len(events) == 1
    assert events[0].entry_id == test_entry.id and events[0].owner_user_id == test_user.id


async def test_add_tag_emits_entry_tagged(db_session: AsyncSession, test_user: User, test_entry: Entry):
    args = {"entry_id": str(test_entry.id), "tag_name": f"tag-{uuid.uuid4().hex[:6]}"}
    await _run(db_session, test_user, "add_tag", args)
    await _run(db_session, test_user, "add_tag", args)  # already tagged: no second event

    events = await _events(db_session, "entry.tagged")
    assert len(events) == 1
    payload = events[0].payload
    # The event names the tag, so a flow can react to one tag without calling back.
    assert (payload["added"], payload["tags"]) == (1, [args["tag_name"]]) and len(payload["tag_ids"]) == 1
    assert events[0].owner_user_id == test_user.id


async def test_create_note_emits_entry_noted(db_session: AsyncSession, test_user: User, test_entry: Entry):
    await _run(db_session, test_user, "create_note", {"entry_id": str(test_entry.id), "content": "seen before"})

    events = await _events(db_session, "entry.noted")
    assert len(events) == 1
    assert events[0].entry_id == test_entry.id and "note_id" in events[0].payload


async def test_add_to_campaign_emits_for_an_entry(db_session: AsyncSession, test_user: User, test_entry: Entry):
    campaign = Campaign(name=f"Op {uuid.uuid4().hex[:6]}", created_by=test_user.id)
    db_session.add(campaign)
    await db_session.flush()
    args = {"campaign_id": str(campaign.id), "entry_id": str(test_entry.id)}
    await _run(db_session, test_user, "add_to_campaign", args)
    await _run(db_session, test_user, "add_to_campaign", args)  # already linked

    events = await _events(db_session, "campaign.entry_added")
    assert len(events) == 1
    assert events[0].subject_id == str(campaign.id) and events[0].entry_id == test_entry.id


async def test_fulfill_requirement_emits(db_session: AsyncSession, test_user: User):
    requirement = IntelligenceRequirement(created_by=test_user.id, title="Track ransomware", priority="high")
    db_session.add(requirement)
    await db_session.flush()
    await _run(db_session, test_user, "fulfill_requirement", {"requirement_id": str(requirement.id)})

    events = await _events(db_session, "requirement.fulfilled")
    assert len(events) == 1
    assert events[0].payload == {"title": "Track ransomware", "report_id": None}


async def test_link_entities_emits_relationship_created(db_session: AsyncSession, test_user: User):
    actor = ThreatActor(name=f"Actor {uuid.uuid4().hex[:6]}")
    malware = MalwareFamily(name=f"Malware {uuid.uuid4().hex[:6]}")
    db_session.add_all([actor, malware])
    await db_session.flush()
    args = {
        "source_type": "threat_actor",
        "source_id": str(actor.id),
        "target_type": "malware",
        "target_id": str(malware.id),
        "relationship_type": "uses",
    }
    await _run(db_session, test_user, "link_entities", args)
    await _run(db_session, test_user, "link_entities", args)  # the second call updates, it does not create

    events = await _events(db_session, "relationship.created")
    assert len(events) == 1
    assert events[0].payload["origin"] == "manual" and events[0].payload["target_id"] == str(malware.id)


async def test_report_false_positive_emits(db_session: AsyncSession, test_user: User, test_entry: Entry):
    actor = ThreatActor(name=f"Actor {uuid.uuid4().hex[:6]}")
    db_session.add(actor)
    await db_session.flush()
    await _run(
        db_session,
        test_user,
        "report_false_positive",
        {
            "entity_type": "threat_actor",
            "entity_id": str(actor.id),
            "entity_value": actor.name,
            "scope": "entry",
            "source_entry_id": str(test_entry.id),
        },
    )

    events = await _events(db_session, "entity_link.false_positive")
    assert len(events) == 1
    assert events[0].payload == {"value": actor.name, "scope": "entry"}
    assert events[0].entry_id == test_entry.id


async def test_track_entry_on_threat_board_emits_per_new_threat(
    db_session: AsyncSession, test_user: User, test_entry: Entry
):
    actor = ThreatActor(name=f"Actor {uuid.uuid4().hex[:6]}")
    db_session.add(actor)
    await db_session.flush()
    db_session.add(EntryThreatActor(entry_id=test_entry.id, threat_actor_id=actor.id))
    await db_session.flush()

    await _run(db_session, test_user, "track_entry_on_threat_board", {"entry_id": str(test_entry.id)})
    await _run(db_session, test_user, "track_entry_on_threat_board", {"entry_id": str(test_entry.id)})

    events = await _events(db_session, "threat_board.tracked")
    assert len(events) == 1
    assert events[0].subject_id == str(actor.id)
    assert events[0].payload == {"label": actor.name, "by": test_user.username}
