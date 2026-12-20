"""Emit outbox events for created rows, from one session hook.

Some events mean "a row of this kind now exists", and such a row has many
creation paths (a detection rule comes from extraction, GitHub import, the
editor, AI drafting, conversion). One before_flush hook watches
``session.new`` and queues the event rows in the same flush, the way
applied_by.py stamps its logs, so no creation path has to emit. Events
about a state change call app.services.outbox.emit_event where the change
is made. So does a creation path that inserts with SQL and builds no ORM
object, which this hook cannot see: the autolinker's CVE and technique
stubs and story_threads._create_thread.

Countries, sectors, weaknesses (CWE) and mitigations are reference data
loaded by the seeders, not things the platform discovers, and have no
created event.

The hook assigns the watched row's uuid itself when it is still None (the
same uuid4 default the column would apply), so the event can name its
subject before the INSERT happens.

The same hook cuts an event's ``subject_id`` to the column's length and
takes the outbox writer lock for any flush that inserts an
outbox row, whoever added it, so the stream can tell when a row with a
lower id may still be waiting to commit.
"""

from __future__ import annotations

import uuid

from sqlalchemy import event
from sqlalchemy.orm import Session

from app.models.cve import CVE
from app.models.detection_rule import DetectionRule
from app.models.detection_rule_version import DetectionRuleVersion
from app.models.entry import Entry
from app.models.malware_family import MalwareFamily
from app.models.outbox_event import SUBJECT_ID_MAX, WRITER_LOCK, OutboxEvent, past_max_depth
from app.models.product import Product
from app.models.ransomware import VictimDisclosure
from app.models.story_thread import StoryThread
from app.models.threat_actor import ThreatActor
from app.models.tool import Tool
from app.models.ttp import TTP
from app.models.vendor import Vendor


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


def _cve_created(obj: CVE) -> OutboxEvent:
    return OutboxEvent(
        type="cve.created",
        entry_id=obj.created_from_entry_id,
        subject_type="cve",
        subject_id=obj.cve_id,
        audience="all",
        # None for a row made by the KEV sync, the profile page or a rule import.
        payload={"created_via": obj.created_via},
    )


def _thread_created(obj: StoryThread) -> OutboxEvent:
    return OutboxEvent(
        type="thread.created",
        subject_type="thread",
        subject_id=str(obj.id),
        # Every signed-in user can list and open every thread.
        audience="all",
        payload={"title": obj.title, "slug": obj.slug},
    )


def _entity_created(event_type: str, entity_type: str):
    """One event type per kind of entity, so a flow can pick the kind by name."""

    def build(obj) -> OutboxEvent:
        return OutboxEvent(
            type=event_type,
            subject_type=entity_type,
            subject_id=str(obj.id),
            audience="all",
            payload={"name": obj.name, "entity_type": entity_type},
        )

    return build


def _ttp_created(obj: TTP) -> OutboxEvent:
    return OutboxEvent(
        type="ttp.created",
        subject_type="ttp",
        subject_id=str(obj.id),
        audience="all",
        payload={"name": obj.technique_name, "technique_id": obj.technique_id, "entity_type": "ttp"},
    )


_BUILDERS = (
    (Entry, _entry_created),
    (DetectionRule, _rule_created),
    (DetectionRuleVersion, _rule_versioned),
    (VictimDisclosure, _ransomware_disclosure),
    (StoryThread, _thread_created),
    (CVE, _cve_created),
    (ThreatActor, _entity_created("threat_actor.created", "threat_actor")),
    (MalwareFamily, _entity_created("malware.created", "malware")),
    (Tool, _entity_created("tool.created", "tool")),
    (Vendor, _entity_created("vendor.created", "vendor")),
    (Product, _entity_created("product.created", "product")),
    (TTP, _ttp_created),
)


@event.listens_for(Session, "before_flush")
def _emit_created_events(session: Session, _flush_context, _instances) -> None:
    pending: list[OutboxEvent] = []
    writes_events = False
    for obj in list(session.new):
        if isinstance(obj, OutboxEvent):
            writes_events = True
            # A subject id longer than its column would fail the flush and
            # roll back the change the event describes.
            if obj.subject_id and len(obj.subject_id) > SUBJECT_ID_MAX:
                obj.subject_id = obj.subject_id[:SUBJECT_ID_MAX]
            continue
        if past_max_depth():
            continue
        for model, build in _BUILDERS:
            if isinstance(obj, model):
                if getattr(obj, "id", None) is None:
                    obj.id = uuid.uuid4()
                pending.append(build(obj))
                break
    if not pending and not writes_events:
        return
    for row in pending:
        session.add(row)
    # The writer lock comes before the INSERT that takes the row's id. The
    # notification wakes the stream's listeners on commit.
    session.connection().exec_driver_sql(
        f"SELECT pg_advisory_xact_lock_shared({WRITER_LOCK[0]}, {WRITER_LOCK[1]}), pg_notify('outbox', '')"
    )
