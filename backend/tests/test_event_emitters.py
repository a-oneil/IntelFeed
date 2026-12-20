"""Outbox events emitted by workers and the intelligence code: each fires
when the thing it names happened, and only then."""

import contextlib
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.models.cve import CVE
from app.models.cve_affected import CVEAffected
from app.models.entry import Entry
from app.models.feed import Feed
from app.models.intelligence_requirement import IntelligenceRequirement
from app.models.outbox_event import SUBJECT_ID_MAX
from app.models.product import Product
from app.models.threat_actor import EntryThreatActor, ThreatActor
from app.models.ttp import TTP, EntryTTP
from app.models.user_entity_watch import UserEntityWatch
from app.services.outbox import emit_event


async def _entry(db) -> Entry:
    feed = Feed(title="Emitters", url=f"https://emit.example/{uuid.uuid4()}", feed_type="rss", reliability_rating="B")
    db.add(feed)
    await db.flush()
    entry = Entry(feed_id=feed.id, guid=str(uuid.uuid4()), title="An article", content_text="text")
    db.add(entry)
    await db.flush()
    return entry


def _use_session(monkeypatch, module, db_session) -> None:
    """Make ``module``'s worker sessions the test session."""

    @contextlib.asynccontextmanager
    async def _session():
        yield db_session

    monkeypatch.setattr(module, "_get_worker_session", _session)


# --- correlation.<type> ---


async def test_pipeline_correlation_reaches_the_outbox(db_session, outbox_events):
    """A correlation the pipeline detects is stored and emitted as correlation.<type>."""
    from app.intelligence.correlation_events import correlate_new_entities

    entry = await _entry(db_session)
    actor = ThreatActor(name="Emitter Bear", aliases=[], article_count=5)
    ttp = TTP(technique_id="T1566.901", technique_name="Phishing", tactic="initial-access", article_count=1)
    db_session.add_all([actor, ttp])
    await db_session.flush()
    db_session.add(EntryThreatActor(entry_id=entry.id, threat_actor_id=actor.id))
    db_session.add(EntryTTP(entry_id=entry.id, ttp_id=ttp.id))
    await db_session.flush()

    await correlate_new_entities(db_session, entry.id)

    (event,) = await outbox_events("correlation.new_ttp_for_known_actor")
    assert event.entry_id == entry.id
    assert event.subject_type == "ttp" and event.subject_id == str(ttp.id)
    assert event.payload["related_id"] == str(actor.id)
    # The same article's uncovered technique is a coverage gap, emitted too.
    assert len(await outbox_events("correlation.coverage_gap")) == 1


async def test_a_repeated_correlation_is_not_emitted_again(db_session, outbox_events):
    from app.intelligence.correlation_events import correlate_new_entities

    entry = await _entry(db_session)
    actor = ThreatActor(name="Repeat Bear", aliases=[], article_count=5)
    ttp = TTP(technique_id="T1566.902", technique_name="Phishing", tactic="initial-access", article_count=1)
    db_session.add_all([actor, ttp])
    await db_session.flush()
    db_session.add(EntryThreatActor(entry_id=entry.id, threat_actor_id=actor.id))
    db_session.add(EntryTTP(entry_id=entry.id, ttp_id=ttp.id))
    await db_session.flush()

    await correlate_new_entities(db_session, entry.id)
    await correlate_new_entities(db_session, entry.id)
    assert len(await outbox_events("correlation.new_ttp_for_known_actor")) == 1


# --- subject_id length ---


async def test_a_long_subject_id_is_cut_to_the_column(db_session, outbox_events):
    await emit_event(db_session, "entity.creation_refused", subject_type="tool", subject_id="n" * 100, audience="admin")
    await db_session.flush()
    (event,) = await outbox_events("entity.creation_refused")
    assert event.subject_id == "n" * SUBJECT_ID_MAX


async def test_refusing_a_long_entity_name_does_not_fail_the_flush(db_session, outbox_events, monkeypatch):
    from app.intelligence import entity_resolution
    from app.intelligence.entity_resolution import ResolutionDecision, resolve_entity_creation

    async def blocked(*args, **kwargs):
        return ResolutionDecision(action="blocked", reason="denylisted")

    monkeypatch.setattr(entity_resolution, "_resolve_entity_creation", blocked)
    name = "A very long refused tool name " * 5
    decision = await resolve_entity_creation(db_session, "tool", name)
    await db_session.flush()

    assert decision.action == "blocked"
    (event,) = await outbox_events("entity.creation_refused")
    assert event.subject_id == name[:SUBJECT_ID_MAX]
    assert event.payload["name"] == name[:200]


# --- cve.affects_stack ---


async def test_affects_stack_names_only_cves_resolved_in_this_run(db_session, test_user, outbox_events, monkeypatch):
    from app.workers import maintenance

    product = Product(name="Widget Server")
    old_cve = CVE(cve_id="CVE-2020-11111")
    new_cve = CVE(cve_id="CVE-2026-22222")
    db_session.add_all([product, old_cve, new_cve])
    await db_session.flush()
    db_session.add_all(
        [
            # Resolved to the product in an earlier run.
            CVEAffected(cve_id=old_cve.id, cpe_vendor="acme", cpe_product="widget", product_id=product.id),
            # Not resolved yet.
            CVEAffected(cve_id=new_cve.id, cpe_vendor="acme", cpe_product="widget"),
            UserEntityWatch(created_by=test_user.id, entity_type="product", entity_id=product.id, mode="stack"),
        ]
    )
    await db_session.flush()

    class _Index:
        def resolve_pair(self, cpe_vendor, cpe_product):
            return None, product.id

    async def build_index(db):
        return _Index()

    monkeypatch.setattr("app.intelligence.cpe_resolver.build_cpe_index", build_index)
    _use_session(monkeypatch, maintenance, db_session)

    stats = await maintenance._resolve_cve_affected()

    assert stats["product_rows"] == 1
    (event,) = await outbox_events("cve.affects_stack")
    assert event.subject_id == "CVE-2026-22222"
    assert event.owner_user_id == test_user.id
    assert event.payload == {"product": "Widget Server", "product_id": str(product.id)}


# --- entry.scored ---


async def test_entry_scored_is_emitted_by_the_pipeline_stage_only(db_session, outbox_events, monkeypatch):
    from app.workers import signal_tasks

    entry = await _entry(db_session)
    actor = ThreatActor(name="Scored Bear", article_count=1)
    db_session.add(actor)
    await db_session.flush()
    db_session.add(EntryThreatActor(entry_id=entry.id, threat_actor_id=actor.id))
    await db_session.flush()

    # What the rescore jobs call.
    await signal_tasks.score_entry(db_session, entry.id)
    await db_session.flush()
    assert await outbox_events("entry.scored") == []

    # What the pipeline's score stage calls.
    await signal_tasks.score_entry(db_session, entry.id, announce=True)
    await db_session.flush()
    (event,) = await outbox_events("entry.scored")
    assert event.entry_id == entry.id and "priority_score" in event.payload


# --- report.generated ---


@pytest.mark.parametrize("finished", [True, False])
async def test_report_generated_only_for_a_finished_run(monkeypatch, finished):
    from app.workers import report_tasks

    emitted: list = []

    async def generate(task, report_id, user_id):
        return finished

    async def emit(type, **kwargs):
        emitted.append((type, kwargs["subject_id"]))

    monkeypatch.setattr(report_tasks, "_generate_full_report", generate)
    monkeypatch.setattr(report_tasks, "emit_event_standalone", emit)
    report_id, user_id = str(uuid.uuid4()), str(uuid.uuid4())
    await report_tasks._run_and_announce(None, report_id, user_id)

    assert emitted == ([("report.generated", report_id)] if finished else [])


async def test_a_missing_report_is_not_a_finished_run(db_session, monkeypatch):
    from app.workers import report_tasks

    @contextlib.asynccontextmanager
    async def _session():
        yield db_session

    monkeypatch.setattr(report_tasks, "worker_session", _session)
    assert await report_tasks._generate_full_report(None, str(uuid.uuid4()), str(uuid.uuid4())) is False


# --- requirement.expired ---


async def test_requirement_expired_goes_to_its_owner_only(db_session, test_user, outbox_events):
    from app.intelligence.requirement_matching import expire_due_requirements

    past = datetime.now(UTC) - timedelta(days=1)
    db_session.add_all(
        [
            IntelligenceRequirement(
                title="Personal requirement", priority="high", created_by=test_user.id, expires_at=past
            ),
            IntelligenceRequirement(title="Shared requirement", priority="high", created_by=None, expires_at=past),
        ]
    )
    await db_session.flush()

    await expire_due_requirements(db_session)

    events = {e.payload["title"]: e for e in await outbox_events("requirement.expired")}
    personal, shared = events["Personal requirement"], events["Shared requirement"]
    assert personal.audience == "owner" and personal.owner_user_id == test_user.id
    assert shared.audience == "all" and shared.owner_user_id is None


# --- outbox retention ---


async def test_pruning_outbox_events_also_prunes_webhook_deliveries(db_session, monkeypatch):
    from app.workers import maintenance

    calls: list = []

    async def prune_deliveries(db):
        calls.append(db)
        return 3

    monkeypatch.setattr("app.services.inbound_webhooks.prune_deliveries", prune_deliveries)
    _use_session(monkeypatch, maintenance, db_session)
    await maintenance._prune_outbox_events()
    assert calls == [db_session]


# --- feed.url_auto_updated ---


def test_feed_url_events_carry_no_query_string():
    from app.workers.feed_tasks import _url_without_query

    assert _url_without_query("https://user:pw@feeds.example/rss.xml?token=abc#x") == "https://feeds.example/rss.xml"
    assert _url_without_query(None) == ""


# --- cve.created and thread.created: one event per new row, on every creation path ---


async def test_a_cve_row_added_by_any_code_emits_cve_created_once(db_session, outbox_events):
    """The KEV sync, the profile page and rule import add a CVE object and emit nothing themselves."""
    entry = await _entry(db_session)
    db_session.add(CVE(cve_id="CVE-2031-10001"))
    db_session.add(CVE(cve_id="CVE-2031-10002", created_via="ai_extraction", created_from_entry_id=entry.id))
    await db_session.flush()

    events = {e.subject_id: e for e in await outbox_events("cve.created")}
    assert set(events) == {"CVE-2031-10001", "CVE-2031-10002"}
    assert events["CVE-2031-10001"].payload == {"created_via": None}
    assert events["CVE-2031-10002"].payload == {"created_via": "ai_extraction"}
    assert events["CVE-2031-10002"].entry_id == entry.id


async def test_ai_extraction_emits_cve_created_once(db_session, outbox_events):
    from app.intelligence.cve import extract_and_store_cves

    entry = await _entry(db_session)
    await extract_and_store_cves(db_session, entry.id, "Patch CVE-2031-10003 now.", enrich=False)
    await db_session.flush()

    events = await outbox_events("cve.created")
    assert [(e.subject_id, e.payload) for e in events] == [("CVE-2031-10003", {"created_via": "ai_extraction"})]


async def test_the_autolinkers_cve_stub_emits_cve_created(db_session, outbox_events):
    """The usual way a CVE first appears: an article names it and autolink inserts the stub."""
    from app.intelligence.autolinker import store_autolink_matches

    entry = await _entry(db_session)
    match = {
        "entity_type": "cve",
        "entity_id": None,
        "canonical_name": "CVE-2031-10004",
        "surface_form": "CVE-2031-10004",
        "confidence": "high",
        "source": "auto_link",
        "lookup_key": "CVE-2031-10004",
        "paragraph_indices": [0],
    }
    await store_autolink_matches(db_session, entry.id, [match])
    await store_autolink_matches(db_session, entry.id, [match])  # the stub exists now: no second event
    await db_session.flush()

    events = await outbox_events("cve.created")
    assert [(e.subject_id, e.entry_id, e.payload) for e in events] == [
        ("CVE-2031-10004", entry.id, {"created_via": "auto_link"})
    ]


async def test_creating_a_story_thread_emits_thread_created(db_session, outbox_events):
    from app.intelligence.story_threads import _create_thread

    thread_id = await _create_thread(db_session, {"title": "Unpatched gateway zero-day exploited"})
    await db_session.flush()

    (event,) = await outbox_events("thread.created")
    assert event.subject_id == str(thread_id)
    assert event.payload["title"] and event.payload["slug"]


# --- <type>.created: one event name per kind of entity ---


async def test_each_kind_of_entity_has_its_own_created_event(db_session, outbox_events):
    from app.models.malware_family import MalwareFamily
    from app.models.tool import Tool
    from app.models.vendor import Vendor

    rows = {
        "threat_actor.created": ThreatActor(name="Created Bear", aliases=[]),
        "malware.created": MalwareFamily(name="CreatedLoader", aliases=[]),
        "tool.created": Tool(name="CreatedScan", aliases=[]),
        "vendor.created": Vendor(name="Created Networks"),
        "product.created": Product(name="Created Gateway"),
        "ttp.created": TTP(technique_id="T1999.901", technique_name="Created Technique", tactic="execution"),
    }
    db_session.add_all(rows.values())
    await db_session.flush()

    for event_type, row in rows.items():
        (event,) = await outbox_events(event_type)
        assert event.subject_id == str(row.id), event_type
        assert event.subject_type == event_type.split(".")[0], event_type
        assert event.payload["entity_type"] == event.subject_type
        assert event.payload["name"]
    assert (await outbox_events("ttp.created"))[0].payload["technique_id"] == "T1999.901"
    assert await outbox_events("entity.created") == []


async def test_the_autolinkers_technique_stub_emits_ttp_created_once(db_session, outbox_events):
    from app.intelligence.autolinker import store_autolink_matches

    entry = await _entry(db_session)
    match = {
        "entity_type": "ttp",
        "entity_id": None,
        "canonical_name": "T1998.902",
        "surface_form": "T1998.902",
        "confidence": "high",
        "source": "auto_link",
        "lookup_key": "T1998.902",
        "paragraph_indices": [0],
    }
    await store_autolink_matches(db_session, entry.id, [match])
    await store_autolink_matches(db_session, entry.id, [match])
    await db_session.flush()

    (event,) = await outbox_events("ttp.created")
    assert (event.entry_id, event.payload["technique_id"]) == (entry.id, "T1998.902")


# --- entity.field_claimed: a new claim, not a repeat of one ---


async def test_a_repeated_claim_emits_field_claimed_once(db_session, outbox_events):
    from sqlalchemy import func, select

    from app.models.entity_field_claim import EntityFieldClaim
    from app.services.claim_provenance import record_claim

    actor = ThreatActor(name="Claimed Bear", aliases=[])
    db_session.add(actor)
    await db_session.flush()

    async def claim(value: str, source: str = "mitre") -> bool:
        return await record_claim(
            db_session,
            entity_type="threat_actor",
            entity_id=actor.id,
            field="motivation",
            value=value,
            source_kind=source,
        )

    assert await claim("espionage")
    assert await claim("espionage")  # the nightly refresh says it again
    assert await claim("espionage")
    assert await claim("financial")  # a different value is a new claim
    assert await claim("espionage", source="analyst")  # so is another source
    await db_session.flush()

    assert len(await outbox_events("entity.field_claimed")) == 3
    stored = await db_session.scalar(
        select(func.count()).select_from(EntityFieldClaim).where(EntityFieldClaim.entity_id == actor.id)
    )
    assert stored == 3
