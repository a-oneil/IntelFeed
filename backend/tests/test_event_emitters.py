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


# --- link and mention events name the entity ---


async def test_link_and_mention_events_carry_the_entitys_name(db_session, outbox_events, test_user):
    """The autolinker reports the name as canonical_name; the events must not send null."""
    from app.workers.intel_feed_tasks import emit_mention_events, link_name

    entry = await _entry(db_session)
    actor = ThreatActor(name="Named Bear", aliases=[])
    db_session.add(actor)
    await db_session.flush()
    db_session.add(
        UserEntityWatch(created_by=test_user.id, entity_type="threat_actor", entity_id=actor.id, mode="watch")
    )
    await db_session.flush()
    link = {
        "entity_type": "threat_actor",
        "entity_id": str(actor.id),
        "canonical_name": "Named Bear",
        "surface_form": "NB",
    }

    assert link_name(link) == "Named Bear"
    assert link_name({"surface_form": "NB"}) == "NB"
    await emit_mention_events(db_session, entry, [link])
    await db_session.flush()
    (event,) = await outbox_events("watch.entity_mentioned")
    assert event.payload["name"] == "Named Bear"


# --- updated / deleted / alias / CVSS events from the shared hook ---


async def test_a_changed_entity_emits_updated_with_the_fields_and_counters_do_not(db_session, outbox_events):
    actor = ThreatActor(name="Updated Bear", aliases=[], article_count=1)
    db_session.add(actor)
    await db_session.flush()

    actor.article_count = 2  # every article does this: not an update
    await db_session.flush()
    assert await outbox_events("threat_actor.updated") == []

    actor.motivation = "espionage"
    actor.description = "A group."
    await db_session.flush()
    (event,) = await outbox_events("threat_actor.updated")
    assert event.subject_id == str(actor.id)
    assert event.payload["fields"] == ["description", "motivation"]
    assert event.payload["name"] == "Updated Bear"

    actor.motivation = "espionage"  # the same value again
    await db_session.flush()
    assert len(await outbox_events("threat_actor.updated")) == 1


async def test_an_alias_change_is_announced_once_whoever_makes_it(db_session, outbox_events):
    from app.models.malware_family import MalwareFamily
    from app.services.entity_backlink import note_aliases_changed

    malware = MalwareFamily(name="AliasLoader", aliases=["AL"])
    db_session.add(malware)
    await db_session.flush()

    # Enrichment or a merge sets the list and calls nothing else.
    malware.aliases = ["AL", "AliasLdr"]
    await db_session.flush()
    (event,) = await outbox_events("entity.aliases_changed")
    assert (event.payload["added"], event.payload["removed"]) == (["AliasLdr"], [])

    # The profile route sets the list and also calls note_aliases_changed: still one event.
    await db_session.commit()
    malware.aliases = ["AliasLdr"]
    await note_aliases_changed(db_session, "malware", malware.id, ["AL", "AliasLdr"], ["AliasLdr"])
    await db_session.flush()
    events = await outbox_events("entity.aliases_changed")
    assert len(events) == 2 and events[1].payload["removed"] == ["AL"]


async def test_a_cvss_score_set_by_any_writer_emits_cvss_changed(db_session, outbox_events):
    cve = CVE(cve_id="CVE-2031-20001")
    db_session.add(cve)
    await db_session.flush()
    cve.cvss_score = 9.8  # a first score
    await db_session.flush()
    cve.cvss_score = 7.5
    await db_session.flush()
    cve.cvss_score = 7.5
    await db_session.flush()

    changes = [(e.payload["from"], e.payload["to"]) for e in await outbox_events("cve.cvss_changed")]
    assert changes == [(None, 9.8), (9.8, 7.5)]
    assert {tuple(e.payload["fields"]) for e in await outbox_events("cve.updated")} == {("cvss_score",)}


async def test_deleting_an_entity_or_a_rule_emits_deleted(db_session, outbox_events):
    from app.models.detection_rule import DetectionRule
    from app.models.outbox_hooks import mark_delete_reason
    from app.models.vendor import Vendor

    vendor = Vendor(name="Deleted Networks")
    merged = Vendor(name="Merged Networks")
    rule = DetectionRule(title="Deleted rule", rule_type="sigma", rule_content="title: x")
    db_session.add_all([vendor, merged, rule])
    await db_session.flush()

    await db_session.delete(vendor)
    mark_delete_reason(merged, "merged")
    await db_session.delete(merged)
    await db_session.delete(rule)
    await db_session.flush()

    reasons = {e.payload["name"]: e.payload["reason"] for e in await outbox_events("vendor.deleted")}
    assert reasons == {"Deleted Networks": None, "Merged Networks": "merged"}
    (gone,) = await outbox_events("rule.deleted")
    assert gone.payload["title"] == "Deleted rule"


async def test_a_new_feed_emits_feed_created(db_session, outbox_events):
    feed = Feed(title="Created feed", url=f"https://created.example/{uuid.uuid4()}", feed_type="rss")
    db_session.add(feed)
    await db_session.flush()
    (event,) = await outbox_events("feed.created")
    assert (event.subject_id, event.audience, event.payload["title"]) == (str(feed.id), "admin", "Created feed")


# --- entity.merged / entity.reclassified from the functions that do the work ---


async def test_a_merge_done_by_any_caller_emits_entity_merged(db_session, outbox_events):
    """Tools, Review applies and the adjudicate stage call perform_same_type_merge directly."""
    from app.api.entity_merge import perform_same_type_merge
    from app.models.vendor import Vendor

    keeper, gone = Vendor(name="Keeper Networks", aliases=[]), Vendor(name="Gone Networks", aliases=[])
    db_session.add_all([keeper, gone])
    await db_session.flush()

    preview = await perform_same_type_merge(db_session, "vendor", keeper.id, gone.id, mode="shadow")
    assert not preview.applied and await outbox_events("entity.merged") == []

    await perform_same_type_merge(db_session, "vendor", keeper.id, gone.id, mode="apply")
    (event,) = await outbox_events("entity.merged")
    assert event.subject_id == str(keeper.id)
    assert event.payload["merged_away"] == str(gone.id)
    assert (event.payload["merged_away_name"], event.payload["name"]) == ("Gone Networks", "Keeper Networks")
    (deleted,) = await outbox_events("vendor.deleted")
    assert deleted.payload["reason"] == "merged"


async def test_a_reclassify_done_by_any_caller_emits_entity_reclassified(db_session, outbox_events):
    from app.api.entity_merge import ReclassifyRequest, perform_reclassify
    from app.models.malware_family import MalwareFamily

    wrong = MalwareFamily(name="NotMalwareScan", aliases=[])
    db_session.add(wrong)
    await db_session.flush()

    await perform_reclassify(
        db_session, ReclassifyRequest(source_type="malware", source_id=wrong.id, target_type="tool", mode="apply")
    )
    (event,) = await outbox_events("entity.reclassified")
    assert event.subject_type == "tool"
    assert (event.payload["from_type"], event.payload["from_id"]) == ("malware", str(wrong.id))
    assert (await outbox_events("malware.deleted"))[0].payload["reason"] == "reclassified"
    assert len(await outbox_events("tool.created")) == 1


# --- Review proposals: filed, applied ---


async def test_a_filed_proposal_emits_created_and_applying_it_emits_applied_once(db_session, outbox_events):
    from app.models.entity_maintenance import EntityMaintenanceLog
    from app.models.outbox_hooks import proposal_applied_announced

    entity_id = uuid.uuid4()

    def proposal(action: str, applied: bool = False) -> EntityMaintenanceLog:
        return EntityMaintenanceLog(
            entity_type="malware", entity_id=entity_id, action=action, mode="shadow", applied=applied
        )

    first, again, history = proposal("merge"), proposal("merge"), proposal("merge", applied=True)
    db_session.add_all([first, again, history])
    await db_session.flush()
    # Two copies of one proposal in a flush are one event; a row logged as already done is none.
    (created,) = await outbox_events("proposal.created")
    assert (created.subject_id, created.payload["action"]) == (str(entity_id), "merge")
    assert await outbox_events("proposal.applied") == []

    first.applied = True  # any apply route
    await db_session.flush()
    (applied,) = await outbox_events("proposal.applied")
    assert applied.payload["proposal_id"] == str(first.id)
    # The adjudication path announces too, and finds it already done.
    assert proposal_applied_announced(first) is True


# --- who may see a correlation event ---


async def test_a_requirement_match_correlation_goes_to_the_requirements_owner_only(
    db_session, outbox_events, test_user
):
    """The event names the requirement; a private requirement's title is not for every reader."""
    from app.intelligence.correlation_events import create_kev_addition_event, create_requirement_match_event

    entry = await _entry(db_session)
    mine = IntelligenceRequirement(title="Private requirement", priority="high", created_by=test_user.id)
    shared = IntelligenceRequirement(title="Shared requirement", priority="high")
    db_session.add_all([mine, shared])
    await db_session.flush()

    await create_requirement_match_event(db_session, entry.id, mine.id, mine.title, "keyword")
    await create_requirement_match_event(db_session, entry.id, shared.id, shared.title, "keyword")
    await create_kev_addition_event(db_session, "CVE-2031-30001", uuid.uuid4())
    await db_session.flush()

    by_label = {e.payload["related_label"]: e for e in await outbox_events("correlation.requirement_match")}
    assert (by_label["Private requirement"].audience, by_label["Private requirement"].owner_user_id) == (
        "owner",
        test_user.id,
    )
    # No owner: it follows the article's feed, like any event about an article.
    assert by_label["Shared requirement"].audience == "feed"
    assert by_label["Shared requirement"].feed_id == entry.feed_id
    assert (await outbox_events("correlation.kev_addition"))[0].audience == "all"


async def test_the_budget_event_is_sent_once_a_day(monkeypatch):
    from app.workers import ai_batch_tasks

    held: dict = {}

    class _Redis:
        async def set(self, key, value, nx=False, ex=None):
            if key in held:
                return None
            held[key] = value
            return True

    async def fake_redis():
        return _Redis()

    monkeypatch.setattr("app.services.redis_client.get_redis", fake_redis)
    assert await ai_batch_tasks._first_today("ai:budget_exhausted:t1") is True
    assert await ai_batch_tasks._first_today("ai:budget_exhausted:t1") is False
    assert await ai_batch_tasks._first_today("ai:budget_exhausted:t2") is True


# --- feeds: paused, resumed, removed, starting to fail ---


async def test_feed_lifecycle_events(db_session, outbox_events):
    from datetime import UTC, datetime

    feed = Feed(title="Lifecycle feed", url=f"https://life.example/{uuid.uuid4()}", feed_type="rss", is_active=True)
    db_session.add(feed)
    await db_session.flush()

    feed.is_active = False  # an admin's Pause
    await db_session.flush()
    feed.is_active = True  # Resume
    await db_session.flush()
    feed.is_active = False  # the health check's own pause has its own event
    feed.auto_paused_at = datetime.now(UTC)
    await db_session.flush()
    feed.is_active = True
    feed.auto_paused_at = None
    await db_session.flush()
    feed.is_active = False  # removed for everyone
    feed.archived_at = datetime.now(UTC)
    await db_session.flush()

    assert len(await outbox_events("feed.paused")) == 1
    assert len(await outbox_events("feed.resumed")) == 2
    assert len(await outbox_events("feed.removed")) == 1


async def test_a_feed_that_starts_failing_says_so_once_per_streak(db_session, outbox_events):
    from app.workers.feed_tasks import _note_fetch_error, _note_fetch_success

    feed = Feed(title="Failing feed", url=f"https://fail.example/{uuid.uuid4()}", feed_type="rss", error_count=0)
    db_session.add(feed)
    await db_session.flush()

    _note_fetch_error(feed, "HTTP 404 for https://fail.example/feed?token=secret")
    await db_session.flush()
    _note_fetch_error(feed, "HTTP 404")
    await db_session.flush()
    (failed,) = await outbox_events("feed.fetch_failed")
    assert failed.payload["error"] == "HTTP 404 for https://fail.example/feed" and "secret" not in str(failed.payload)

    _note_fetch_success(feed, db_session)
    await db_session.flush()
    (recovered,) = await outbox_events("feed.recovered")
    assert recovered.payload["failures"] == 2


# --- indicators: rejected, allowed again, deleted ---


async def test_rejecting_and_deleting_an_indicator_emit_events(db_session, outbox_events):
    from app.models.observable import Observable

    obs = Observable(kind="domain", value="bad.example", base_confidence=0.8, current_confidence=0.8)
    db_session.add(obs)
    await db_session.flush()
    obs.is_denied = True
    await db_session.flush()
    obs.is_denied = False
    await db_session.flush()
    await db_session.delete(obs)
    await db_session.flush()

    (denied,) = await outbox_events("observable.denied")
    assert (denied.payload["kind"], denied.payload["value"]) == ("domain", "bad.example")
    assert len(await outbox_events("observable.allowed")) == 1
    assert len(await outbox_events("observable.deleted")) == 1


# --- campaigns, requirements, reports ---


async def test_campaign_events_cover_every_way_an_article_joins(db_session, outbox_events, test_user):
    from app.models.campaign import Campaign, CampaignEntry
    from app.models.outbox_hooks import CAMPAIGN_ENTRY_EVENT_CAP

    campaign = Campaign(name="Operation Events", created_by=test_user.id)
    db_session.add(campaign)
    await db_session.flush()
    (created,) = await outbox_events("campaign.created")
    assert created.payload["name"] == "Operation Events"

    first = await _entry(db_session)
    db_session.add(CampaignEntry(campaign_id=campaign.id, entry_id=first.id, added_by=test_user.id))
    await db_session.flush()
    (added,) = await outbox_events("campaign.entry_added")
    assert (added.entry_id, added.subject_id, added.payload["origin"]) == (first.id, str(campaign.id), "manual")

    # A saved search's first sync: capped, with the rest as one summary.
    feed = Feed(title="Bulk", url=f"https://bulk.example/{uuid.uuid4()}", feed_type="rss")
    db_session.add(feed)
    await db_session.flush()
    extra = CAMPAIGN_ENTRY_EVENT_CAP + 7
    entries = [Entry(feed_id=feed.id, guid=str(uuid.uuid4()), title=f"n{i}") for i in range(extra)]
    db_session.add_all(entries)
    await db_session.flush()
    db_session.add_all(
        CampaignEntry(campaign_id=campaign.id, entry_id=e.id, notes="Auto-added from saved search: x") for e in entries
    )
    await db_session.flush()
    auto = [e for e in await outbox_events("campaign.entry_added") if e.payload["origin"] == "auto"]
    assert len(auto) == CAMPAIGN_ENTRY_EVENT_CAP
    (summary,) = await outbox_events("campaign.entries_added")
    assert summary.payload == {"count": 7, "total": extra}

    campaign.status = "closed"
    await db_session.flush()
    (status,) = await outbox_events("campaign.status_changed")
    assert (status.payload["from"], status.payload["to"]) == ("active", "closed")


async def test_requirement_created_and_report_published(db_session, outbox_events, test_user):
    from app.models.intel_report import IntelReport

    requirement = IntelligenceRequirement(title="Who targets us?", priority="high", created_by=test_user.id)
    report = IntelReport(title="Weekly", template_type="weekly", created_by=test_user.id, status="draft")
    db_session.add_all([requirement, report])
    await db_session.flush()
    (created,) = await outbox_events("requirement.created")
    assert (created.audience, created.owner_user_id, created.payload["title"]) == (
        "owner",
        test_user.id,
        "Who targets us?",
    )
    assert await outbox_events("report.published") == []

    report.status = "published"
    await db_session.flush()
    (published,) = await outbox_events("report.published")
    assert published.payload["title"] == "Weekly"


# --- shares, rule status, relationships, translation, manual exploit status ---


async def test_share_rule_relationship_translation_and_exploit_events(db_session, outbox_events, test_user):
    from datetime import UTC, datetime

    from app.models.detection_rule import DetectionRule
    from app.models.entity_relationship import EntityRelationship
    from app.models.shared_entry import SharedEntry

    entry = await _entry(db_session)
    share = SharedEntry(entry_id=entry.id, created_by=test_user.id)
    rule = DetectionRule(title="Status rule", rule_type="sigma", rule_content="title: x", is_draft=True)
    rel = EntityRelationship(
        source_type="threat_actor",
        source_id=uuid.uuid4(),
        target_type="malware",
        target_id=uuid.uuid4(),
        relationship_type="uses",
        confidence="possible",
        source="ai_extracted",
    )
    cve = CVE(cve_id="CVE-2031-40001", exploit_availability="none")
    db_session.add_all([share, rule, rel, cve])
    await db_session.flush()
    (shared,) = await outbox_events("share.created")
    assert (shared.payload["kind"], shared.entry_id) == ("entry", entry.id)

    share.is_active = False
    rule.is_draft = False
    rel.source = "analyst_confirmed"
    entry.translated_at = datetime.now(UTC)
    entry.translation_source_language = "ru"
    entry.translation_target_language = "en"
    cve.exploit_availability = "poc"  # a sync job's change: it announces its own
    await db_session.flush()
    cve.exploit_status_source = "manual"
    cve.exploit_availability = "active_exploitation"
    await db_session.flush()

    assert len(await outbox_events("share.revoked")) == 1
    (status,) = await outbox_events("rule.status_changed")
    assert (status.subject_type, status.payload["is_draft"]) == ("rule", False)
    (confirmed,) = await outbox_events("relationship.confirmed")
    assert confirmed.payload["relationship_id"] == str(rel.id)
    (translated,) = await outbox_events("entry.translated")
    assert (translated.payload["from"], translated.payload["to"]) == ("ru", "en")
    (manual,) = await outbox_events("cve.exploit_status_changed")
    assert manual.payload == {"from": "poc", "to": "active_exploitation", "source": "manual"}
