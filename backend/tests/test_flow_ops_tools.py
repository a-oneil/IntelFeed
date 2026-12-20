"""pause_feed / resume_feed and the intel-profile tools (app/tools/flow_ops.py)."""

import json
import uuid

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.feed import Feed
from app.models.intel_profile import IntelProfile
from app.models.outbox_event import OutboxEvent
from app.models.user import User
from app.models.user_feed_subscription import UserFeedSubscription
from app.tools import execute_tool


async def _call(db, user_id, name, args) -> dict:
    return json.loads(await execute_tool(name, args, db, user_id))


@pytest.fixture
def per_user_on(monkeypatch):
    from app.config import settings as env_settings
    from app.services.system_settings import invalidate_cache

    monkeypatch.setattr(env_settings, "per_user_subscriptions_enabled", True)
    invalidate_cache()
    yield
    invalidate_cache()


@pytest_asyncio.fixture
async def feed(db_session: AsyncSession) -> Feed:
    f = Feed(title="Security News", url="https://example.com/flow-ops-feed", feed_type="rss")
    db_session.add(f)
    await db_session.flush()
    return f


async def _subscriptions(db: AsyncSession, user: User, feed: Feed) -> list[UserFeedSubscription]:
    rows = await db.execute(
        select(UserFeedSubscription).where(
            UserFeedSubscription.user_id == user.id, UserFeedSubscription.feed_id == feed.id
        )
    )
    return list(rows.scalars().all())


@pytest.mark.parametrize("tool", ["pause_feed", "resume_feed"])
async def test_unknown_feed_is_not_found(db_session, test_user, per_user_on, tool):
    for feed_id in (str(uuid.uuid4()), "not-a-uuid"):
        result = await _call(db_session, test_user.id, tool, {"feed_id": feed_id})
        assert result == {"error": f"Feed {feed_id} not found"}


@pytest.mark.parametrize("tool", ["pause_feed", "resume_feed"])
async def test_refused_when_per_user_subscriptions_are_off(db_session, test_user, feed, tool):
    result = await _call(db_session, test_user.id, tool, {"feed_id": str(feed.id)})
    assert "admin action in the Feeds view" in result["error"]
    assert "is_paused" not in result
    assert await _subscriptions(db_session, test_user, feed) == []
    assert feed.is_active is True


async def test_pause_then_resume_own_subscription(db_session, test_user, feed, per_user_on):
    db_session.add(UserFeedSubscription(user_id=test_user.id, feed_id=feed.id))
    await db_session.flush()

    paused = await _call(db_session, test_user.id, "pause_feed", {"feed_id": str(feed.id)})
    assert paused == {"feed_id": str(feed.id), "is_paused": True}
    (sub,) = await _subscriptions(db_session, test_user, feed)
    assert sub.is_paused is True

    resumed = await _call(db_session, test_user.id, "resume_feed", {"feed_id": str(feed.id)})
    assert resumed == {"feed_id": str(feed.id), "is_paused": False}
    await db_session.refresh(sub)
    assert sub.is_paused is False
    assert feed.is_active is True


async def test_resume_does_not_subscribe(db_session, test_user, feed, per_user_on):
    result = await _call(db_session, test_user.id, "resume_feed", {"feed_id": str(feed.id)})
    assert "not subscribed" in result["error"]
    assert await _subscriptions(db_session, test_user, feed) == []


async def test_create_intel_profile_defaults_and_bounds(db_session, test_user):
    created = await _call(db_session, test_user.id, "create_intel_profile", {"name": "FinServ"})
    assert created["created"] is True
    profile = await db_session.get(IntelProfile, uuid.UUID(created["id"]))
    assert profile.window_days == 90

    for days in (0, 731):
        result = await _call(
            db_session, test_user.id, "create_intel_profile", {"name": f"Window {days}", "window_days": days}
        )
        assert "window_days" in result["error"]
    bad_country = await _call(
        db_session, test_user.id, "create_intel_profile", {"name": "Bad country", "country_ids": ["nope"]}
    )
    assert "country_ids" in bad_country["error"]

    taken = await _call(db_session, test_user.id, "create_intel_profile", {"name": "finserv"})
    assert taken["id"] == created["id"] and "already exists" in taken["error"]


async def test_update_intel_profile_enforces_the_window_bound(db_session, test_user):
    created = await _call(db_session, test_user.id, "create_intel_profile", {"name": "Healthcare"})
    args = {"profile_id": created["id"], "window_days": 5000}
    assert "window_days" in (await _call(db_session, test_user.id, "update_intel_profile", args))["error"]

    args["window_days"] = 30
    assert (await _call(db_session, test_user.id, "update_intel_profile", args))["updated"] is True
    profile = await db_session.get(IntelProfile, uuid.UUID(created["id"]))
    assert profile.window_days == 30


async def _event_types(db: AsyncSession) -> list[str]:
    await db.flush()
    return list((await db.execute(select(OutboxEvent.type).order_by(OutboxEvent.id))).scalars().all())


async def test_post_comment_tool_validates_and_emits(db_session: AsyncSession, test_user: User, admin_user: User):
    from app.tools.flow_ops import _post_comment

    target = str(uuid.uuid4())
    bad = await _post_comment(db_session, test_user.id, "not-a-type", target, "hello")
    assert "commentable_type" in bad["error"]
    assert "content" in (await _post_comment(db_session, test_user.id, "entry", target, ""))["error"]

    made = await _post_comment(db_session, test_user.id, "entry", target, f"look @{admin_user.username}")
    assert made["mentions"] == 1
    types = await _event_types(db_session)
    assert "comment.created" in types and "user.mentioned" in types


async def test_threat_board_tool_validates_and_emits(db_session: AsyncSession, test_user: User):
    from app.models.threat_actor import ThreatActor
    from app.tools.flow_ops import _set_threat_board_state

    actor = ThreatActor(name=f"Actor {uuid.uuid4().hex[:6]}")
    db_session.add(actor)
    await db_session.flush()

    assert (
        "state must be"
        in (await _set_threat_board_state(db_session, test_user.id, "threat_actor", "x", "bogus"))["error"]
    )
    missing = await _set_threat_board_state(db_session, test_user.id, "threat_actor", str(uuid.uuid4()), "tracked")
    assert missing == {"error": "Entity not found"}
    off_board = await _set_threat_board_state(db_session, test_user.id, "threat_actor", str(actor.id), "handled")
    assert off_board == {"error": "Threat not on the board"}

    tracked = await _set_threat_board_state(db_session, test_user.id, "threat_actor", str(actor.id), "tracked")
    assert tracked["state"] == "tracked" and tracked["label"] == actor.name
    assert "threat_board.tracked" in await _event_types(db_session)
