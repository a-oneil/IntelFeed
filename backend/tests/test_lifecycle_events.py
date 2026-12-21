"""Outbox events for analyst actions and record lifecycles. The endpoint
tests call the real route and read outbox_events; the mention test calls
emit_mention_events directly."""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.entry import Entry
from app.models.feed import Feed
from app.models.user import User


async def _entry(db):
    feed = Feed(title="t", url=f"https://t.example/{uuid.uuid4()}", feed_type="rss")
    db.add(feed)
    await db.flush()
    e = Entry(feed_id=feed.id, guid=str(uuid.uuid4()), title="e", content_text="x")
    db.add(e)
    await db.flush()
    return e


async def test_star_emits_owner_event(client, auth_headers, db_session, outbox_events):
    entry = await _entry(db_session)
    await db_session.commit()
    resp = await client.put(f"/api/entries/{entry.id}/star", headers=auth_headers)
    assert resp.status_code == 200 and resp.json()["is_starred"] is True
    events = await outbox_events("entry.starred")
    assert len(events) == 1
    assert events[0].audience == "owner"
    # Un-star emits nothing.
    await client.put(f"/api/entries/{entry.id}/star", headers=auth_headers)
    assert len(await outbox_events("entry.starred")) == 1


async def test_comment_and_mention_events(client, auth_headers, admin_user, db_session, outbox_events):
    entry = await _entry(db_session)
    await db_session.commit()
    resp = await client.post(
        "/api/comments",
        json={
            "commentable_type": "entry",
            "commentable_id": str(entry.id),
            "content": f"ping @{admin_user.username}",
        },
        headers=auth_headers,
    )
    assert resp.status_code in (200, 201)
    assert len(await outbox_events("comment.created")) == 1
    mentions = await outbox_events("user.mentioned")
    assert len(mentions) == 1
    assert mentions[0].owner_user_id == admin_user.id
    # The event names what the comment is on, so a flow never prints an id.
    assert mentions[0].payload["subject_name"] == entry.title
    assert mentions[0].payload["subject_url"].endswith(f"/?entry={entry.id}")


async def test_note_emits_event(client, auth_headers, db_session, outbox_events):
    entry = await _entry(db_session)
    await db_session.commit()
    resp = await client.post(
        f"/api/notes/entry/{entry.id}",
        json={"title": "note", "content_markdown": "note body"},
        headers=auth_headers,
    )
    assert resp.status_code in (200, 201)
    assert len(await outbox_events("entry.noted")) == 1


async def test_requirement_fulfilled_event(client, admin_headers, db_session, outbox_events):
    made = await client.post(
        "/api/requirements",
        json={"title": "Watch the sector", "description": "d", "priority": "medium"},
        headers=admin_headers,
    )
    assert made.status_code in (200, 201), made.text
    rid = made.json()["id"]
    resp = await client.post(f"/api/requirements/{rid}/fulfill", json={}, headers=admin_headers)
    assert resp.status_code == 200, resp.text
    events = await outbox_events("requirement.fulfilled")
    assert len(events) == 1
    assert events[0].payload["title"] == "Watch the sector"


async def test_mention_events_mark_one_copy_per_article(
    db_session: AsyncSession, test_entry, test_user: User, admin_user: User, outbox_events
):
    """Two people with one product in their stacks get an event each; a flow can act on one."""
    from app.models.user_entity_watch import UserEntityWatch
    from app.workers.intel_feed_tasks import emit_mention_events

    product = uuid.uuid4()
    for owner in (test_user, admin_user):
        db_session.add(UserEntityWatch(created_by=owner.id, entity_type="product", entity_id=product, mode="stack"))
    await db_session.flush()

    await emit_mention_events(db_session, test_entry, [{"entity_id": str(product), "name": "FortiOS"}])
    await db_session.flush()
    rows = await outbox_events("stack.product_mentioned")
    assert {r.owner_user_id for r in rows} == {test_user.id, admin_user.id}
    assert sorted(r.payload["first_for_entry"] for r in rows) == [False, True]
    assert {r.payload["dedupe_key"] for r in rows} == {f"{test_entry.id}:product:{product}"}
