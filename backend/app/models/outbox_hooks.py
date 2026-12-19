"""Emit outbox events for created rows, from one session hook.

Some Tier-1 events mean "a row of this kind now exists" and have many
creation paths (a detection rule comes from extraction, GitHub import, the
editor, AI drafting, conversion…). Rather than thread emit_event through
each, this before_flush hook watches ``session.new`` and queues the event
rows in the same flush, the way applied_by.py stamps its logs. Everything
else — events about state changes, not row creation — calls
app.services.outbox.emit_event at the site of the change.

The hook assigns the watched row's uuid itself when it is still None (the
same uuid4 default the column would apply), so the event can name its
subject before the INSERT happens.
"""

from __future__ import annotations

import uuid

from sqlalchemy import event
from sqlalchemy.orm import Session

from app.models.detection_rule import DetectionRule
from app.models.detection_rule_version import DetectionRuleVersion
from app.models.entry import Entry
from app.models.malware_family import MalwareFamily
from app.models.outbox_event import OutboxEvent
from app.models.ransomware import VictimDisclosure
from app.models.story_thread import StoryThread
from app.models.threat_actor import ThreatActor
from app.models.tool import Tool


def _entry_created(obj: Entry) -> OutboxEvent:
    return OutboxEvent(
        type="entry.created",
        entry_id=obj.id,
        feed_id=obj.feed_id,
        subject_type="entry",
        subject_id=str(obj.id),
        audience="feed",
        payload={"title": obj.title},
    )


def _rule_created(obj: DetectionRule) -> OutboxEvent:
    return OutboxEvent(
        type="rule.created",
        entry_id=obj.entry_id,
        subject_type="rule",
        subject_id=str(obj.id),
        audience="all",
        payload={"title": obj.title, "rule_type": obj.rule_type, "severity": obj.severity},
    )


def _rule_versioned(obj: DetectionRuleVersion) -> OutboxEvent:
    return OutboxEvent(
        type="rule.versioned",
        subject_type="rule",
        subject_id=str(obj.rule_id) if obj.rule_id else None,
        audience="all",
        payload={"version_number": obj.version_number},
    )


def _ransomware_disclosure(obj: VictimDisclosure) -> OutboxEvent:
    return OutboxEvent(
        type="ransomware.disclosure",
        subject_type="ransomware_victim",
        subject_id=str(obj.victim_id) if obj.victim_id else None,
        audience="all",
        payload={
            "group_id": str(obj.group_id) if obj.group_id else None,
            "group_name": obj.group_name_raw,
            "disclosure_id": str(obj.id),
        },
    )


def _thread_created(obj: StoryThread) -> OutboxEvent:
    return OutboxEvent(
        type="thread.created",
        subject_type="story_thread",
        subject_id=str(obj.id),
        audience="feed",
        payload={"title": obj.title, "slug": obj.slug},
    )


def _entity_created(entity_type: str):
    def build(obj) -> OutboxEvent:
        return OutboxEvent(
            type="entity.created",
            subject_type=entity_type,
            subject_id=str(obj.id),
            audience="all",
            payload={"name": obj.name, "entity_type": entity_type},
        )

    return build


_BUILDERS = (
    (Entry, _entry_created),
    (DetectionRule, _rule_created),
    (DetectionRuleVersion, _rule_versioned),
    (VictimDisclosure, _ransomware_disclosure),
    (StoryThread, _thread_created),
    (ThreatActor, _entity_created("threat_actor")),
    (MalwareFamily, _entity_created("malware")),
    (Tool, _entity_created("tool")),
)


@event.listens_for(Session, "before_flush")
def _emit_created_events(session: Session, _flush_context, _instances) -> None:
    pending: list[OutboxEvent] = []
    for obj in list(session.new):
        if isinstance(obj, OutboxEvent):
            continue
        for model, build in _BUILDERS:
            if isinstance(obj, model):
                if getattr(obj, "id", None) is None:
                    obj.id = uuid.uuid4()
                pending.append(build(obj))
                break
    if not pending:
        return
    for row in pending:
        session.add(row)
    # Wake the stream listeners on commit.
    session.connection().exec_driver_sql("SELECT pg_notify('outbox', '')")
