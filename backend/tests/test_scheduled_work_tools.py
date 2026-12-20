"""The tools the default system flows run (app/tools/scheduled_work.py)."""

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.models.intelligence_requirement import IntelligenceRequirement
from app.models.ransomware import RansomwareVictim, VictimDisclosure
from app.models.threat_actor import ThreatActor
from app.models.user import User
from app.models.user_entity_watch import UserEntityWatch
from app.tools import execute_tool

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


async def _call(db, user_id, name, args):
    return json.loads(await execute_tool(name, args, db, user_id))


class _FakeRedis:
    def __init__(self):
        self.keys: set[str] = set()

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.keys:
            return None
        self.keys.add(key)
        return True


@pytest.mark.asyncio
async def test_expire_requirements_flips_only_past_due(db_session, test_user):
    now = datetime.now(UTC)
    past = IntelligenceRequirement(
        created_by=test_user.id, title="Past due", priority="high", expires_at=now - timedelta(days=1)
    )
    future = IntelligenceRequirement(
        created_by=test_user.id, title="Still open", priority="high", expires_at=now + timedelta(days=1)
    )
    db_session.add_all([past, future])
    await db_session.flush()

    result = await _call(db_session, test_user.id, "expire_requirements", {})

    assert result["expired"] == 1
    (row,) = result["requirements"]
    assert row["title"] == "Past due"
    assert row["owner_user_id"] == str(test_user.id) and row["owner"] == test_user.username
    statuses = dict(
        (await db_session.execute(select(IntelligenceRequirement.title, IntelligenceRequirement.status))).all()
    )
    assert statuses["Past due"] == "expired"
    assert statuses["Still open"] == "active"


@pytest.mark.asyncio
async def test_alert_disclosure_watchers_alerts_once(db_session, test_user, monkeypatch):
    from app.services import redis_client

    fake = _FakeRedis()

    async def _get_redis():
        return fake

    monkeypatch.setattr(redis_client, "get_redis", _get_redis)
    published: list = []
    monkeypatch.setattr("app.api.events.publish_event", lambda uid, ev, data: published.append((uid, ev, data)))

    watcher = User(username="leak-watcher", password_hash="x", role="user")
    victim = RansomwareVictim(name="Acme Corp", first_seen_at=_EPOCH, last_seen_at=_EPOCH, disclosure_count=1)
    group = ThreatActor(name="Qilin", actor_type="ransomware")
    db_session.add_all([watcher, victim, group])
    await db_session.flush()
    disclosure = VictimDisclosure(
        victim_id=victim.id,
        group_id=group.id,
        group_name_raw="qilin",
        posted_at=datetime.now(UTC),
        sector="healthcare",
        source="ransomware.live",
        guid=uuid.uuid4().hex,
    )
    db_session.add_all(
        [
            disclosure,
            UserEntityWatch(created_by=watcher.id, entity_type="threat_actor", entity_id=group.id, mode="watch"),
        ]
    )
    await db_session.flush()

    first = await _call(db_session, test_user.id, "alert_disclosure_watchers", {"disclosure_id": str(disclosure.id)})
    second = await _call(db_session, test_user.id, "alert_disclosure_watchers", {"disclosure_id": str(disclosure.id)})

    assert first["sent"] == 1 and "already_alerted" not in first
    assert first["watchers"] == [{"user_id": str(watcher.id), "username": "leak-watcher", "reason": "watched group"}]
    assert first["disclosure"]["victim_name"] == "Acme Corp"
    assert second["already_alerted"] is True and second["sent"] == 0
    assert second["watchers"] == first["watchers"]
    assert len(published) == 1
    uid, event, data = published[0]
    assert (uid, event) == (str(watcher.id), "ransomware_disclosure")
    assert data["reason"] == "watched group"
    assert data["victim_name"] == "Acme Corp"
    assert data["group_name"] == "Qilin"


@pytest.mark.asyncio
async def test_alert_disclosure_watchers_failed_lookup_does_not_mark_alerted(db_session, test_user, monkeypatch):
    """A failed watcher lookup returns an error and leaves the alert to be sent by the next call."""
    from app.intelligence import ransomware_sync
    from app.services import redis_client

    fake = _FakeRedis()

    async def _get_redis():
        return fake

    monkeypatch.setattr(redis_client, "get_redis", _get_redis)
    published: list = []
    monkeypatch.setattr("app.api.events.publish_event", lambda uid, ev, data: published.append((uid, ev, data)))

    watcher = User(username="leak-watcher-2", password_hash="x", role="user")
    victim = RansomwareVictim(name="Globex", first_seen_at=_EPOCH, last_seen_at=_EPOCH, disclosure_count=1)
    db_session.add_all([watcher, victim])
    await db_session.flush()
    disclosure = VictimDisclosure(
        victim_id=victim.id,
        group_name_raw="qilin",
        posted_at=datetime.now(UTC),
        source="ransomware.live",
        guid=uuid.uuid4().hex,
    )
    db_session.add_all(
        [
            disclosure,
            UserEntityWatch(created_by=watcher.id, entity_type="ransomware_victim", entity_id=victim.id, mode="watch"),
        ]
    )
    await db_session.flush()
    args = {"disclosure_id": str(disclosure.id)}

    real_lookup = ransomware_sync.disclosure_watchers

    async def failing_lookup(db, disclosures, *, raise_on_error=False):
        assert raise_on_error is True
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(ransomware_sync, "disclosure_watchers", failing_lookup)
    failed = await _call(db_session, test_user.id, "alert_disclosure_watchers", args)
    assert "error" in failed
    assert fake.keys == set() and published == []

    monkeypatch.setattr(ransomware_sync, "disclosure_watchers", real_lookup)
    sent = await _call(db_session, test_user.id, "alert_disclosure_watchers", args)
    assert sent["sent"] == 1 and "already_alerted" not in sent
    assert len(published) == 1


@pytest.mark.asyncio
async def test_disclosure_watchers_failed_lookup_raises_only_when_asked():
    from app.intelligence import ransomware_sync

    class _BrokenDb:
        async def execute(self, *_args, **_kwargs):
            raise RuntimeError("database unavailable")

    disclosure = {"victim_id": str(uuid.uuid4()), "group_id": None, "sector": None}
    assert await ransomware_sync.disclosure_watchers(_BrokenDb(), [disclosure]) == [(disclosure, {})]
    with pytest.raises(RuntimeError):
        await ransomware_sync.disclosure_watchers(_BrokenDb(), [disclosure], raise_on_error=True)


@pytest.mark.asyncio
async def test_alert_disclosure_watchers_unknown_id(db_session, test_user):
    result = await _call(db_session, test_user.id, "alert_disclosure_watchers", {"disclosure_id": str(uuid.uuid4())})
    assert "error" in result
    bad = await _call(db_session, test_user.id, "alert_disclosure_watchers", {"disclosure_id": "nope"})
    assert "error" in bad


@pytest.mark.asyncio
async def test_summary_tools_queue_their_tasks(db_session, test_user, monkeypatch):
    from app.services import engine_switch
    from app.workers.celery_app import celery_app

    sent: list = []

    class _Result:
        id = "t-1"

    def _send_task(name, args=None, kwargs=None, **_options):
        sent.append((name, kwargs))
        return _Result()

    async def _running(**_kw):
        return False

    monkeypatch.setattr(celery_app, "send_task", _send_task)
    monkeypatch.setattr(engine_switch, "is_stopped_async", _running)

    from app.services.daily_briefing import yesterday_key

    first = await _call(db_session, test_user.id, "generate_daily_summary", {})
    assert first["status"] == "queued" and first["day"] == yesterday_key()
    dated = await _call(db_session, test_user.id, "generate_daily_summary", {"day": "2026-12-01", "force": True})
    assert dated["day"] == "2026-12-01"
    bad = await _call(db_session, test_user.id, "generate_daily_summary", {"day": "someday"})
    assert "error" in bad
    assert (await _call(db_session, test_user.id, "generate_threat_briefs", {"limit": 500}))["status"] == "queued"
    assert sent == [
        ("app.workers.daily_summary_tasks.generate_daily_summaries", {"day_key": yesterday_key(), "force": False}),
        ("app.workers.daily_summary_tasks.generate_daily_summaries", {"day_key": "2026-12-01", "force": True}),
        ("app.workers.maintenance.generate_threat_briefs", {"limit": 200}),
    ]


@pytest.mark.asyncio
async def test_summary_tools_refuse_while_engine_stopped(db_session, test_user, monkeypatch):
    from app.services import engine_switch

    async def _stopped(**_kw):
        return True

    monkeypatch.setattr(engine_switch, "is_stopped_async", _stopped)
    result = await _call(db_session, test_user.id, "generate_daily_summary", {})
    assert "error" in result


@pytest.mark.asyncio
async def test_alert_disclosure_watchers_can_skip_in_app(db_session, test_user, monkeypatch):

    published: list = []
    monkeypatch.setattr("app.api.events.publish_event", lambda *a: published.append(a))
    victim = RansomwareVictim(name="Quiet Co", first_seen_at=_EPOCH, last_seen_at=_EPOCH, disclosure_count=1)
    db_session.add(victim)
    await db_session.flush()
    watcher = User(username="quiet-watcher", password_hash="x", role="user")
    db_session.add(watcher)
    await db_session.flush()
    disclosure = VictimDisclosure(
        victim_id=victim.id, posted_at=datetime.now(UTC), source="ransomware.live", guid=uuid.uuid4().hex
    )
    db_session.add_all(
        [
            disclosure,
            UserEntityWatch(created_by=watcher.id, entity_type="ransomware_victim", entity_id=victim.id, mode="watch"),
        ]
    )
    await db_session.flush()

    result = await _call(
        db_session, test_user.id, "alert_disclosure_watchers", {"disclosure_id": str(disclosure.id), "in_app": False}
    )

    assert result["sent"] == 0
    assert [w["reason"] for w in result["watchers"]] == ["watched org"]
    assert published == []


@pytest.mark.asyncio
async def test_a_disclosure_nobody_watches_can_still_alert_a_later_watcher(db_session, test_user, monkeypatch):
    from app.services import redis_client

    fake = _FakeRedis()

    async def _get_redis():
        return fake

    monkeypatch.setattr(redis_client, "get_redis", _get_redis)
    published: list = []
    monkeypatch.setattr("app.api.events.publish_event", lambda uid, ev, data: published.append((uid, ev, data)))

    watcher = User(username="late-watcher", password_hash="x", role="user")
    victim = RansomwareVictim(name="Initech", first_seen_at=_EPOCH, last_seen_at=_EPOCH, disclosure_count=1)
    group = ThreatActor(name="Akira", actor_type="ransomware")
    db_session.add_all([watcher, victim, group])
    await db_session.flush()
    disclosure = VictimDisclosure(
        victim_id=victim.id,
        group_id=group.id,
        group_name_raw="akira",
        posted_at=datetime.now(UTC),
        source="ransomware.live",
        guid=uuid.uuid4().hex,
    )
    db_session.add(disclosure)
    await db_session.flush()
    args = {"disclosure_id": str(disclosure.id)}

    unwatched = await _call(db_session, test_user.id, "alert_disclosure_watchers", args)
    assert unwatched["sent"] == 0 and "already_alerted" not in unwatched

    db_session.add(UserEntityWatch(created_by=watcher.id, entity_type="threat_actor", entity_id=group.id, mode="watch"))
    await db_session.flush()
    watched = await _call(db_session, test_user.id, "alert_disclosure_watchers", args)
    assert watched["sent"] == 1 and "already_alerted" not in watched
    assert len(published) == 1
