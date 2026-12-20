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

The same hook watches rows that changed or are being deleted:

- an entity (actor, malware, tool, vendor, product, technique, CVE) whose
  descriptive columns changed gets ``<type>.updated`` naming the fields,
  whoever changed them: the profile page, a tool, enrichment, a merge;
- a changed alias list gets ``entity.aliases_changed`` and a changed CVSS
  score ``cve.cvss_changed``, so no writer has to remember to emit them;
- a deleted entity gets ``<type>.deleted`` and a deleted detection rule
  ``rule.deleted``.

A change made with an UPDATE or DELETE statement builds no ORM object and
is not seen here; the code that runs such a statement emits its own event.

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

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

from app.models.campaign import Campaign, CampaignEntry
from app.models.cve import CVE
from app.models.detection_rule import DetectionRule
from app.models.detection_rule_version import DetectionRuleVersion
from app.models.entity_maintenance import EntityMaintenanceLog
from app.models.entity_relationship import EntityRelationship
from app.models.entry import Entry
from app.models.entry_state import UserEntryState
from app.models.feed import Feed
from app.models.intel_report import IntelReport
from app.models.intelligence_requirement import IntelligenceRequirement
from app.models.malware_family import MalwareFamily
from app.models.observable import Observable
from app.models.outbox_event import SUBJECT_ID_MAX, WRITER_LOCK, OutboxEvent, past_max_depth
from app.models.product import Product
from app.models.ransomware import VictimDisclosure
from app.models.shared_entry import SharedEntry
from app.models.shared_note import SharedNote
from app.models.shared_report import SharedReport
from app.models.shared_thread import SharedThread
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
            # Set by the sync that creates the row; null from any other writer.
            "victim_name": getattr(obj, "_victim_name", None),
            "victim_domain": getattr(obj, "_victim_domain", None),
            "sector": obj.sector,
            "country_id": str(obj.country_id) if obj.country_id else None,
            "posted_at": obj.posted_at.isoformat() if obj.posted_at else None,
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


def _feed_created(obj: Feed) -> OutboxEvent:
    return OutboxEvent(
        type="feed.created",
        feed_id=obj.id,
        subject_type="feed",
        subject_id=str(obj.id),
        # Who may see a feed depends on subscriptions made after it exists.
        audience="admin",
        payload={"title": obj.title, "feed_type": obj.feed_type, "by_user_id": _acting_user()},
    )


def _acting_user() -> str | None:
    """The id of the person whose request this is, or None for background work."""
    from app.services.acting_user import current_acting_user

    user_id = current_acting_user()
    return str(user_id) if user_id else None


# One row per kind of entity: its type slug, how to read its name and its
# event subject id, and the columns whose change is an update worth telling a
# flow about. Counters, timestamps, cached pages and bookkeeping columns are
# left out on purpose: they change on every article.
_COMMON_FIELDS = ("name", "aliases", "description")


def _uuid_subject(obj) -> str:
    return str(obj.id)


_ENTITY_KINDS = (
    (
        ThreatActor,
        "threat_actor",
        lambda o: o.name,
        _uuid_subject,
        (*_COMMON_FIELDS, "actor_type", "country", "origin_country_id", "motivation", "targeted_sectors", "mitre_id"),
    ),
    (
        MalwareFamily,
        "malware",
        lambda o: o.name,
        _uuid_subject,
        (*_COMMON_FIELDS, "malware_type", "targeted_sectors", "mitre_id"),
    ),
    (
        Tool,
        "tool",
        lambda o: o.name,
        _uuid_subject,
        (*_COMMON_FIELDS, "tool_type", "platforms", "mitre_id", "github_url"),
    ),
    (Vendor, "vendor", lambda o: o.name, _uuid_subject, (*_COMMON_FIELDS, "website", "vendor_type", "country_id")),
    (
        Product,
        "product",
        lambda o: o.name,
        _uuid_subject,
        (*_COMMON_FIELDS, "vendor_id", "product_type", "website", "support_status", "next_eol"),
    ),
    (
        TTP,
        "ttp",
        lambda o: o.technique_name,
        _uuid_subject,
        ("technique_name", "tactic", "tactics", "description", "platforms", "is_deprecated", "superseded_by"),
    ),
    (
        CVE,
        "cve",
        lambda o: o.cve_id,
        lambda o: o.cve_id,
        (
            "description",
            "aliases",
            "severity",
            "cvss_score",
            "exploit_status",
            "exploit_availability",
            "is_kev",
            "kev_due_date",
            "metasploit_module",
        ),
    ),
)

# Literal type names, so the catalogue test finds each one.
_UPDATED_TYPES = {
    "threat_actor": "threat_actor.updated",
    "malware": "malware.updated",
    "tool": "tool.updated",
    "vendor": "vendor.updated",
    "product": "product.updated",
    "ttp": "ttp.updated",
    "cve": "cve.updated",
}
_DELETED_TYPES = {
    "threat_actor": "threat_actor.deleted",
    "malware": "malware.deleted",
    "tool": "tool.deleted",
    "vendor": "vendor.deleted",
    "product": "product.deleted",
    "ttp": "ttp.deleted",
    "cve": "cve.deleted",
}

#: session.info key: (entity type, id) pairs whose alias change this hook has
#: announced, so app.services.entity_backlink.note_aliases_changed does not
#: announce the same change again. ALIASES_NOTED is the same the other way.
ALIASES_EMITTED = "outbox_aliases_emitted"
ALIASES_NOTED = "outbox_aliases_noted"


# The most campaign.entry_added events one campaign gets from one flush. A
# first sync of a saved search or a source can add a thousand articles; past
# this the rest are reported as one campaign.entries_added with a count.
CAMPAIGN_ENTRY_EVENT_CAP = 50


def _campaign_entry_events(rows: list[CampaignEntry]) -> list[OutboxEvent]:
    out: list[OutboxEvent] = []
    by_campaign: dict = {}
    for row in rows:
        by_campaign.setdefault(row.campaign_id, []).append(row)
    for campaign_id, added in by_campaign.items():
        for row in added[:CAMPAIGN_ENTRY_EVENT_CAP]:
            out.append(
                OutboxEvent(
                    type="campaign.entry_added",
                    entry_id=row.entry_id,
                    subject_type="campaign",
                    subject_id=str(campaign_id),
                    audience="all",
                    payload={
                        # "auto": a saved search or a campaign source collected it.
                        "origin": "auto"
                        if (row.notes or "").startswith(("Auto-added", "Added by campaign source"))
                        else "manual",
                        "added_by": str(row.added_by) if row.added_by else None,
                    },
                )
            )
        rest = len(added) - CAMPAIGN_ENTRY_EVENT_CAP
        if rest > 0:
            out.append(
                OutboxEvent(
                    type="campaign.entries_added",
                    subject_type="campaign",
                    subject_id=str(campaign_id),
                    audience="all",
                    payload={"count": rest, "total": len(added)},
                )
            )
    return out


def _campaign_created(obj: Campaign) -> OutboxEvent:
    return OutboxEvent(
        type="campaign.created",
        subject_type="campaign",
        subject_id=str(obj.id),
        audience="all",
        payload={
            "name": obj.name,
            "status": obj.status or "active",
            "tlp_marking": obj.tlp_marking,
            "by_user_id": str(obj.created_by) if obj.created_by else _acting_user(),
        },
    )


def _requirement_created(obj: IntelligenceRequirement) -> OutboxEvent:
    return OutboxEvent(
        type="requirement.created",
        subject_type="requirement",
        subject_id=str(obj.id),
        # The same rule requirement.matched follows: a requirement someone
        # owns is theirs.
        audience="owner" if obj.created_by else "all",
        owner_user_id=obj.created_by,
        payload={"title": (obj.title or "")[:200], "priority": obj.priority, "status": obj.status or "active"},
    )


def _status_events(obj) -> list[OutboxEvent]:
    """Events for a campaign or an intel report whose status changed in this flush."""
    changed, old, new = _changed(obj, "status")
    if not changed:
        return []
    if isinstance(obj, Campaign):
        return [
            OutboxEvent(
                type="campaign.status_changed",
                subject_type="campaign",
                subject_id=str(obj.id),
                audience="all",
                payload={"name": obj.name, "from": old, "to": new, "by_user_id": _acting_user()},
            )
        ]
    event_type = {"published": "report.published", "archived": "report.archived"}.get(new)
    if event_type is None:
        return []
    return [
        OutboxEvent(
            type=event_type,
            subject_type="report",
            subject_id=str(obj.id),
            audience="owner" if obj.created_by else "all",
            owner_user_id=obj.created_by,
            payload={
                "title": (obj.title or "")[:200],
                "template": obj.template_type,
                "version": obj.version,
                "tlp_marking": obj.tlp_marking,
                "by_user_id": _acting_user(),
            },
        )
    ]


def _entry_starred(state: UserEntryState) -> OutboxEvent:
    return OutboxEvent(
        type="entry.starred",
        entry_id=state.entry_id,
        subject_type="entry",
        subject_id=str(state.entry_id),
        audience="owner",
        owner_user_id=state.user_id,
    )


_SHARE_KINDS = ((SharedEntry, "entry"), (SharedNote, "note"), (SharedReport, "report"), (SharedThread, "story"))


def _share_event(event_type: str, share, kind: str) -> OutboxEvent:
    """A public share link was made or revoked. Ids only: the token is a credential."""
    subject = (
        getattr(share, "entry_id", None)
        or getattr(share, "report_id", None)
        or getattr(share, "thread_id", None)
        or getattr(share, "note_id", None)
        or getattr(share, "entity_note_id", None)
        or getattr(share, "telemetry_note_id", None)
    )
    return OutboxEvent(
        type=event_type,
        entry_id=getattr(share, "entry_id", None),
        subject_type=kind,
        subject_id=str(subject) if subject else None,
        audience="admin",
        payload={
            "kind": kind,
            "created_by": str(share.created_by) if share.created_by else None,
            "by_user_id": _acting_user(),
        },
    )


def _observable_event(event_type: str, obs: Observable) -> OutboxEvent:
    return OutboxEvent(
        type=event_type,
        subject_type="observable",
        subject_id=str(obs.id),
        audience="all",
        payload={"kind": obs.kind, "value": (obs.value or "")[:500], "role": obs.role, "by_user_id": _acting_user()},
    )


def _feed_event(event_type: str, feed: Feed, **payload) -> OutboxEvent:
    return OutboxEvent(
        type=event_type,
        feed_id=feed.id,
        subject_type="feed",
        subject_id=str(feed.id),
        audience="admin",
        payload={"title": feed.title, "feed_type": feed.feed_type, **payload},
    )


def _safe_error(text: str | None) -> str | None:
    """A fetch error for an event: cut short, with any URL query string (it can hold a token) removed."""
    if not text:
        return None
    import re

    return re.sub(r"\?\S*", "", text)[:200]


def _feed_events(feed: Feed) -> list[OutboxEvent]:
    """A feed paused, resumed or removed by a person, or starting to fail.

    The health check's own pause has its own event (feed.auto_paused, with
    the reason), so a pause that comes with auto_paused_at is left to it.
    """
    out: list[OutboxEvent] = []
    active_changed, was_active, is_active = _changed(feed, "is_active")
    if active_changed and was_active is not None:
        archived = feed.archived_at is not None and _changed(feed, "archived_at")[0]
        auto = feed.auto_paused_at is not None and _changed(feed, "auto_paused_at")[0]
        if is_active:
            out.append(_feed_event("feed.resumed", feed, by_user_id=_acting_user()))
        elif archived:
            out.append(_feed_event("feed.removed", feed, by_user_id=_acting_user()))
        elif not auto:
            out.append(_feed_event("feed.paused", feed, by_user_id=_acting_user()))
    streak_changed, was_failing, failing_since = _changed(feed, "error_since")
    if streak_changed and was_failing is None and failing_since is not None:
        # Once per streak: the first failed fetch after a good one.
        out.append(_feed_event("feed.fetch_failed", feed, error=_safe_error(feed.last_error)))
    return out


def _changed_row_events(obj) -> list[OutboxEvent]:
    """Events for a changed row that is not one of the entity kinds."""
    if isinstance(obj, Feed):
        return _feed_events(obj)
    if isinstance(obj, Observable):
        changed, _was, denied = _changed(obj, "is_denied")
        if not changed:
            return []
        # Denied: never capture or export this value again. A flow that
        # pushed it to a blocklist pulls it back on this event.
        return [_observable_event("observable.denied" if denied else "observable.allowed", obj)]
    if isinstance(obj, DetectionRule):
        if not _changed(obj, "is_draft")[0]:
            return []
        return [
            OutboxEvent(
                type="rule.status_changed",
                entry_id=obj.entry_id,
                subject_type="rule",
                subject_id=str(obj.id),
                audience="all",
                payload={
                    "title": (obj.title or "")[:200],
                    "rule_type": obj.rule_type,
                    "is_draft": bool(obj.is_draft),
                    "by_user_id": _acting_user(),
                },
            )
        ]
    if isinstance(obj, EntityRelationship):
        changed, _old, new = _changed(obj, "source")
        event_type = {"analyst_confirmed": "relationship.confirmed", "analyst_rejected": "relationship.rejected"}.get(
            new if changed else None
        )
        if event_type is None:
            return []
        return [
            OutboxEvent(
                type=event_type,
                subject_type=obj.source_type,
                subject_id=str(obj.source_id),
                audience="all",
                payload={
                    "relationship_id": str(obj.id),
                    "type": obj.relationship_type,
                    "target_type": obj.target_type,
                    "target_id": str(obj.target_id),
                    "by_user_id": _acting_user(),
                },
            )
        ]
    if isinstance(obj, Entry):
        if obj.translated_at is None or not _changed(obj, "translated_at")[0]:
            return []
        return [
            OutboxEvent(
                type="entry.translated",
                entry_id=obj.id,
                feed_id=obj.feed_id,
                subject_type="entry",
                subject_id=str(obj.id),
                audience="feed",
                payload={"from": obj.translation_source_language or "auto", "to": obj.translation_target_language},
            )
        ]
    for model, kind in _SHARE_KINDS:
        if isinstance(obj, model):
            if obj.is_active or not _changed(obj, "is_active")[0]:
                return []
            return [_share_event("share.revoked", obj, kind)]
    return []


def _proposal_event(event_type: str, row: EntityMaintenanceLog) -> OutboxEvent:
    return OutboxEvent(
        type=event_type,
        subject_type=row.entity_type,
        subject_id=str(row.entity_id) if row.entity_id else None,
        audience="admin",
        payload={"action": row.action, "proposal_id": str(row.id), "by_user_id": _acting_user()},
    )


def proposal_applied_announced(row: EntityMaintenanceLog) -> bool:
    """True once proposal.applied has been emitted for ``row``; marks it either way.

    Two places can see an apply: this hook (the row's ``applied`` flips) and
    app.services.proposal_apply.settle_adjudication_outcome (a row filed and
    applied in one step never flips). Whichever runs first claims the row.
    """
    seen = getattr(row, "_outbox_applied_announced", False)
    row._outbox_applied_announced = True
    return seen


def mark_delete_reason(obj, reason: str) -> None:
    """Say why a row is about to be deleted (``merged``, ``reclassified``): the deleted event carries it."""
    obj._outbox_delete_reason = reason


def _changed(obj, column: str) -> tuple[bool, object, object]:
    """Whether ``column`` holds a new value in this flush, with the old and new values."""
    history = inspect(obj).attrs[column].history
    if not history.has_changes():
        return False, None, None
    old = history.deleted[0] if history.deleted else None
    new = history.added[0] if history.added else None
    return old != new, old, new


def _updated_events(session: Session, obj, kind) -> list[OutboxEvent]:
    _model, entity_type, name_of, subject_of, watched = kind
    out: list[OutboxEvent] = []
    fields: list[str] = []
    for column in watched:
        changed, old, new = _changed(obj, column)
        if not changed:
            continue
        fields.append("country" if column == "origin_country_id" else column)
        if column == "cvss_score":
            out.append(
                OutboxEvent(
                    type="cve.cvss_changed",
                    subject_type="cve",
                    subject_id=obj.cve_id,
                    audience="all",
                    # ``from`` is null for a CVE's first score.
                    payload={
                        "from": float(old) if old is not None else None,
                        "to": float(new) if new is not None else None,
                    },
                )
            )
        elif column == "exploit_availability" and obj.exploit_status_source == "manual":
            # The sync jobs announce the changes they make, with their source.
            # A status an analyst set on the CVE page has no other emitter.
            out.append(
                OutboxEvent(
                    type="cve.exploit_status_changed",
                    subject_type="cve",
                    subject_id=obj.cve_id,
                    audience="all",
                    payload={"from": old, "to": new, "source": "manual"},
                )
            )
        elif column == "aliases":
            key = (entity_type, str(obj.id))
            before = {a.lower() for a in (old or []) if a}
            after = {a.lower() for a in (new or []) if a}
            if before == after:
                fields.pop()
                continue
            if key in session.info.get(ALIASES_NOTED, ()):
                continue
            session.info.setdefault(ALIASES_EMITTED, set()).add(key)
            out.append(
                OutboxEvent(
                    type="entity.aliases_changed",
                    subject_type=entity_type,
                    subject_id=str(obj.id),
                    audience="all",
                    payload={
                        "added": sorted(a for a in (new or []) if a and a.lower() not in before)[:20],
                        "removed": sorted(a for a in (old or []) if a and a.lower() not in after)[:20],
                        "name": name_of(obj),
                    },
                )
            )
    if fields:
        out.append(
            OutboxEvent(
                type=_UPDATED_TYPES[entity_type],
                subject_type=entity_type,
                subject_id=subject_of(obj),
                audience="all",
                payload={
                    "name": name_of(obj),
                    "entity_type": entity_type,
                    "fields": sorted(set(fields)),
                    "by_user_id": _acting_user(),
                },
            )
        )
    return out


def _deleted_event(obj) -> OutboxEvent | None:
    reason = getattr(obj, "_outbox_delete_reason", None)
    if isinstance(obj, Observable):
        return _observable_event("observable.deleted", obj)
    if isinstance(obj, Campaign):
        return OutboxEvent(
            type="campaign.deleted",
            subject_type="campaign",
            subject_id=str(obj.id),
            audience="all",
            payload={"name": obj.name, "by_user_id": _acting_user()},
        )
    if isinstance(obj, DetectionRule):
        return OutboxEvent(
            type="rule.deleted",
            entry_id=obj.entry_id,
            subject_type="rule",
            subject_id=str(obj.id),
            audience="all",
            payload={"title": obj.title, "rule_type": obj.rule_type, "by_user_id": _acting_user()},
        )
    for model, entity_type, name_of, subject_of, _watched in _ENTITY_KINDS:
        if isinstance(obj, model):
            return OutboxEvent(
                type=_DELETED_TYPES[entity_type],
                subject_type=entity_type,
                subject_id=subject_of(obj),
                audience="all",
                # reason: "merged" or "reclassified" when the row went away as
                # part of one (entity.merged / entity.reclassified say into
                # what); null for a plain delete.
                payload={
                    "name": name_of(obj),
                    "entity_type": entity_type,
                    "reason": reason,
                    "by_user_id": _acting_user(),
                },
            )
    return None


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
    (Feed, _feed_created),
    (Campaign, _campaign_created),
    (IntelligenceRequirement, _requirement_created),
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
    if not past_max_depth():
        pending.extend(_campaign_entry_events([o for o in session.new if isinstance(o, CampaignEntry)]))
        # A star turned on: the reader's star button, the bulk action, a tool.
        for obj in session.new:
            if isinstance(obj, UserEntryState) and obj.is_starred:
                pending.append(_entry_starred(obj))
            for model, kind in _SHARE_KINDS:
                if isinstance(obj, model):
                    pending.append(_share_event("share.created", obj, kind))
        for obj in list(session.dirty):
            if isinstance(obj, UserEntryState):
                if obj.is_starred and _changed(obj, "is_starred")[0]:
                    pending.append(_entry_starred(obj))
                continue
            pending.extend(_changed_row_events(obj))
            if isinstance(obj, (Campaign, IntelReport)):
                pending.extend(_status_events(obj))
                continue
            for kind in _ENTITY_KINDS:
                if isinstance(obj, kind[0]):
                    pending.extend(_updated_events(session, obj, kind))
                    break
        filed: set[tuple] = set()
        for obj in list(session.new):
            # A Review proposal waiting for a person. One event per entity
            # and kind in a flush: the adjudicate stage files a reclassify
            # once per article that names the entity.
            if isinstance(obj, EntityMaintenanceLog) and not obj.applied:
                key = (obj.action, obj.entity_type, obj.entity_id)
                if key in filed:
                    continue
                filed.add(key)
                if obj.id is None:
                    obj.id = uuid.uuid4()
                pending.append(_proposal_event("proposal.created", obj))
        for obj in list(session.dirty):
            if isinstance(obj, EntityMaintenanceLog) and obj.applied:
                changed, _old, _new = _changed(obj, "applied")
                if changed and not proposal_applied_announced(obj):
                    pending.append(_proposal_event("proposal.applied", obj))
        for obj in list(session.deleted):
            row = _deleted_event(obj)
            if row is not None:
                pending.append(row)
    if not pending and not writes_events:
        return
    for row in pending:
        session.add(row)
    # The writer lock comes before the INSERT that takes the row's id. The
    # notification wakes the stream's listeners on commit.
    session.connection().exec_driver_sql(
        f"SELECT pg_advisory_xact_lock_shared({WRITER_LOCK[0]}, {WRITER_LOCK[1]}), pg_notify('outbox', '')"
    )


@event.listens_for(Session, "after_commit")
@event.listens_for(Session, "after_rollback")
def _forget_alias_marks(session: Session) -> None:
    # The marks pair one announcement with one change; a long-lived worker
    # session must not carry them into its next transaction.
    session.info.pop(ALIASES_EMITTED, None)
    session.info.pop(ALIASES_NOTED, None)
