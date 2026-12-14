"""A story thread acts like one article made of many: per-user star and
bookmark, tags, notes and an entity list on the story itself, and all of it
carried onto the survivor when the sweeper folds two threads together."""

import math
import uuid
from datetime import UTC, datetime

import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.security import create_access_token, hash_password
from app.intelligence.story_threads import merge_overlapping
from app.models.cve import CVE, EntryCVE
from app.models.entry import Entry
from app.models.feed import Feed
from app.models.note import Note
from app.models.story_thread import StoryThread, StoryThreadEntry, UserThreadState
from app.models.tag import Tag, ThreadTag
from app.models.threat_actor import EntryThreatActor, ThreatActor
from app.models.user import User
from app.models.vector_types import to_literal

NOW = datetime.now(UTC)
DIM = 768


def unit(*, similarity: float, axis: int = 1) -> list[float]:
    vec = [0.0] * DIM
    vec[0] = similarity
    vec[axis] = math.sqrt(max(0.0, 1.0 - similarity * similarity))
    return vec


@pytest_asyncio.fixture
async def other_user(db_session: AsyncSession) -> User:
    user = User(username="storyreader", password_hash=hash_password("otherpassword"), role="user")
    db_session.add(user)
    await db_session.flush()
    return user


@pytest_asyncio.fixture
async def other_headers(other_user: User) -> dict:
    return {"Authorization": f"Bearer {create_access_token(other_user.id, other_user.role)}"}


async def _story(db_session: AsyncSession, feed: Feed, title: str, members: int = 2, **kw) -> StoryThread:
    thread = StoryThread(
        slug=f"story-{uuid.uuid4().hex[:8]}",
        title=title,
        status="open",
        entry_count=members,
        first_seen=NOW,
        last_seen=NOW,
        **kw,
    )
    db_session.add(thread)
    await db_session.flush()
    for i in range(members):
        entry = Entry(
            feed_id=feed.id,
            title=f"{title} article {i}",
            guid=f"guid-{uuid.uuid4()}",
            url=f"https://outlet{i}.example/{uuid.uuid4()}",
            content_text="x" * 400,
            published_at=NOW,
        )
        db_session.add(entry)
        await db_session.flush()
        db_session.add(StoryThreadEntry(thread_id=thread.id, entry_id=entry.id, role="origin" if i == 0 else "beat"))
    await db_session.flush()
    return thread


async def _member_ids(db_session: AsyncSession, thread: StoryThread) -> list[uuid.UUID]:
    """Member ids in creation order (their titles end in 0, 1, 2...)."""
    rows = await db_session.execute(
        select(StoryThreadEntry.entry_id)
        .join(Entry, Entry.id == StoryThreadEntry.entry_id)
        .where(StoryThreadEntry.thread_id == thread.id)
        .order_by(Entry.title)
    )
    return list(rows.scalars())


async def _list(client: AsyncClient, headers: dict | None, **params) -> list[dict]:
    resp = await client.get("/api/threads", params=params, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()["threads"]


# ── Star / bookmark ─────────────────────────────────────────────────


async def test_star_and_bookmark_toggle_on_the_story_only(
    client: AsyncClient, db_session: AsyncSession, test_feed: Feed, auth_headers, other_headers
):
    thread = await _story(db_session, test_feed, "Qilin hits hospital chain")

    resp = await client.put(f"/api/threads/{thread.id}/star", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json() == {"is_starred": True}
    assert (await client.put(f"/api/threads/{thread.id}/bookmark", headers=auth_headers)).json() == {
        "is_bookmarked": True
    }

    detail = (await client.get(f"/api/threads/{thread.slug}", headers=auth_headers)).json()
    assert detail["is_starred"] is True and detail["is_bookmarked"] is True
    # Another analyst's view of the same story is untouched.
    theirs = (await client.get(f"/api/threads/{thread.slug}", headers=other_headers)).json()
    assert theirs["is_starred"] is False and theirs["is_bookmarked"] is False

    # Member articles are not starred.
    starred_entries = await db_session.execute(
        text("SELECT COUNT(*) FROM user_entry_states WHERE is_starred AND entry_id = ANY(:ids)"),
        {"ids": await _member_ids(db_session, thread)},
    )
    assert starred_entries.scalar() == 0

    assert (await client.put(f"/api/threads/{thread.id}/star", headers=auth_headers)).json() == {"is_starred": False}
    detail = (await client.get(f"/api/threads/{thread.slug}", headers=auth_headers)).json()
    assert detail["is_starred"] is False and detail["is_bookmarked"] is True


async def test_star_on_a_gone_thread_is_a_404(client: AsyncClient, auth_headers):
    for flag in ("star", "bookmark"):
        resp = await client.put(f"/api/threads/{uuid.uuid4()}/{flag}", headers=auth_headers)
        assert resp.status_code == 404


async def test_star_keeps_the_opened_stamp(
    client: AsyncClient, db_session: AsyncSession, test_feed: Feed, auth_headers, test_user
):
    thread = await _story(db_session, test_feed, "Opened then starred")
    await client.post(f"/api/threads/{thread.id}/open", headers=auth_headers)
    await client.put(f"/api/threads/{thread.id}/star", headers=auth_headers)
    state = (
        await db_session.execute(
            select(UserThreadState).where(
                UserThreadState.thread_id == thread.id, UserThreadState.user_id == test_user.id
            )
        )
    ).scalar_one()
    assert state.last_opened_at is not None and state.is_starred is True


# ── List filters ────────────────────────────────────────────────────


async def test_list_filters_by_star_bookmark_and_tag(
    client: AsyncClient, db_session: AsyncSession, test_feed: Feed, auth_headers, other_headers
):
    starred = await _story(db_session, test_feed, "Starred story")
    bookmarked = await _story(db_session, test_feed, "Bookmarked story")
    tagged = await _story(db_session, test_feed, "Tagged story")
    plain = await _story(db_session, test_feed, "Plain story")
    # A dormant thread still answers a per-user filter: status defaults to any.
    await db_session.execute(text("UPDATE story_threads SET status = 'dormant' WHERE id = :t"), {"t": starred.id})

    await client.put(f"/api/threads/{starred.id}/star", headers=auth_headers)
    await client.put(f"/api/threads/{bookmarked.id}/bookmark", headers=auth_headers)
    tag = (await client.post("/api/tags", json={"name": "watch-this"}, headers=auth_headers)).json()
    await client.post(f"/api/tags/threads/{tagged.id}", json={"tag_ids": [tag["id"]]}, headers=auth_headers)

    assert [t["id"] for t in await _list(client, auth_headers, starred="true")] == [str(starred.id)]
    assert [t["id"] for t in await _list(client, auth_headers, bookmarked="true")] == [str(bookmarked.id)]
    rows = await _list(client, auth_headers, tag_id=tag["id"])
    assert [t["id"] for t in rows] == [str(tagged.id)]
    assert [t["name"] for t in rows[0]["tags"]] == ["watch-this"]
    assert rows[0]["tags"][0]["personal"] is True

    # The unfiltered list carries the flags and leaves the dormant one out.
    everything = {t["id"]: t for t in await _list(client, auth_headers)}
    assert str(starred.id) not in everything
    assert everything[str(bookmarked.id)]["is_bookmarked"] is True
    assert everything[str(plain.id)]["is_starred"] is False
    assert everything[str(plain.id)]["tags"] == []

    # Another analyst starred nothing and cannot see a personal tag.
    assert await _list(client, other_headers, starred="true") == []
    assert await _list(client, other_headers, tag_id=tag["id"]) == []


async def test_visitors_get_nothing_for_per_user_filters(
    client: AsyncClient, db_session: AsyncSession, test_feed: Feed, auth_headers, monkeypatch
):
    test_feed.visible_to_visitors = True
    thread = await _story(db_session, test_feed, "Public story")
    actor = ThreatActor(name="Visible Actor")
    db_session.add(actor)
    await db_session.flush()
    db_session.add(EntryThreatActor(entry_id=(await _member_ids(db_session, thread))[0], threat_actor_id=actor.id))
    await db_session.flush()
    await client.put(f"/api/threads/{thread.id}/star", headers=auth_headers)
    monkeypatch.setattr(settings, "public_read_only_enabled", True)
    assert await _list(client, None, starred="true") == []
    assert await _list(client, None, starred="false") == []
    rows = await _list(client, None)
    assert rows and all(not t["is_starred"] and not t["is_bookmarked"] and t["tags"] == [] for t in rows)
    resp = await client.get(f"/api/threads/{thread.id}/entities")
    assert resp.status_code == 200
    assert [e["label"] for e in resp.json()] == ["Visible Actor"]
    # Writes stay locked.
    assert (await client.put(f"/api/threads/{thread.id}/star")).status_code == 401


# ── Tags ────────────────────────────────────────────────────────────


async def test_thread_tags_personal_and_global(
    client: AsyncClient, db_session: AsyncSession, test_feed: Feed, auth_headers, other_headers
):
    thread = await _story(db_session, test_feed, "Tag me")
    mine = (await client.post("/api/tags", json={"name": "mine"}, headers=auth_headers)).json()
    shared = (await client.post("/api/tags", json={"name": "shared", "is_global": True}, headers=auth_headers)).json()

    resp = await client.post(
        f"/api/tags/threads/{thread.id}", json={"tag_ids": [mine["id"], shared["id"]]}, headers=auth_headers
    )
    assert resp.json() == {"added": 2}
    # Re-applying the global tag as someone else adds nothing: one shared row.
    resp = await client.post(f"/api/tags/threads/{thread.id}", json={"tag_ids": [shared["id"]]}, headers=other_headers)
    assert resp.json() == {"added": 0}

    seen = (await client.get(f"/api/tags/threads/{thread.id}", headers=auth_headers)).json()
    assert [t["name"] for t in seen] == ["mine", "shared"]
    theirs = (await client.get(f"/api/tags/threads/{thread.id}", headers=other_headers)).json()
    assert [t["name"] for t in theirs] == ["shared"]

    # Member articles carry none of it.
    for entry_id in await _member_ids(db_session, thread):
        assert (await client.get(f"/api/tags/entries/{entry_id}", headers=auth_headers)).json() == []

    # The other analyst cannot remove my personal tag; I can.
    assert (
        await client.delete(f"/api/tags/threads/{thread.id}/{mine['id']}", headers=other_headers)
    ).status_code == 404
    assert (await client.delete(f"/api/tags/threads/{thread.id}/{mine['id']}", headers=auth_headers)).status_code == 204
    assert (await client.delete(f"/api/tags/threads/{thread.id}/{mine['id']}", headers=auth_headers)).status_code == 404
    seen = (await client.get(f"/api/tags/threads/{thread.id}", headers=auth_headers)).json()
    assert [t["name"] for t in seen] == ["shared"]


async def test_thread_tag_routes_404_for_a_gone_thread(client: AsyncClient, auth_headers):
    gone = uuid.uuid4()
    assert (await client.get(f"/api/tags/threads/{gone}", headers=auth_headers)).status_code == 404
    assert (
        await client.post(f"/api/tags/threads/{gone}", json={"tag_ids": []}, headers=auth_headers)
    ).status_code == 404


async def _thread_tag_rows(db_session: AsyncSession, tag_id) -> list[tuple]:
    rows = await db_session.execute(
        select(ThreadTag.thread_id, ThreadTag.user_id).where(ThreadTag.tag_id == uuid.UUID(str(tag_id)))
    )
    return sorted(rows.all(), key=lambda r: (str(r[0]), str(r[1])))


async def test_scope_flip_merge_and_delete_carry_thread_tags(
    client: AsyncClient, db_session: AsyncSession, test_feed: Feed, auth_headers, other_headers, test_user, other_user
):
    thread = await _story(db_session, test_feed, "Scope flips")
    tag = (await client.post("/api/tags", json={"name": "flip"}, headers=auth_headers)).json()
    await client.post(f"/api/tags/threads/{thread.id}", json={"tag_ids": [tag["id"]]}, headers=auth_headers)
    await client.post(f"/api/tags/threads/{thread.id}", json={"tag_ids": [tag["id"]]}, headers=other_headers)
    assert len(await _thread_tag_rows(db_session, tag["id"])) == 2

    # To global: both personal rows collapse into one shared row.
    assert (
        await client.put(f"/api/tags/{tag['id']}", json={"is_global": True}, headers=auth_headers)
    ).status_code == 200
    assert await _thread_tag_rows(db_session, tag["id"]) == [(thread.id, None)]

    # Back to personal: every human account gets its own row.
    assert (
        await client.put(f"/api/tags/{tag['id']}", json={"is_global": False}, headers=auth_headers)
    ).status_code == 200
    owners = {r[1] for r in await _thread_tag_rows(db_session, tag["id"])}
    assert {test_user.id, other_user.id} <= owners and None not in owners

    # Merge into another tag: the rows move, keeping their owners.
    target = (await client.post("/api/tags", json={"name": "target"}, headers=auth_headers)).json()
    resp = await client.post(
        "/api/tags/merge", json={"source_ids": [tag["id"]], "target_id": target["id"]}, headers=auth_headers
    )
    assert resp.status_code == 200
    assert await _thread_tag_rows(db_session, tag["id"]) == []
    assert {r[1] for r in await _thread_tag_rows(db_session, target["id"])} == owners

    # Delete: the rows cascade away.
    assert (await client.delete(f"/api/tags/{target['id']}", headers=auth_headers)).status_code == 204
    assert await _thread_tag_rows(db_session, target["id"]) == []


# ── Notes ───────────────────────────────────────────────────────────


async def test_notes_on_a_story_and_its_articles(
    client: AsyncClient, db_session: AsyncSession, test_feed: Feed, auth_headers, other_headers
):
    thread = await _story(db_session, test_feed, "Noted story")
    other = await _story(db_session, test_feed, "Unrelated story")
    first, second = await _member_ids(db_session, thread)

    resp = await client.post(
        f"/api/notes/thread/{thread.id}",
        json={"title": "Story note", "content_markdown": "**bold**"},
        headers=auth_headers,
    )
    assert resp.status_code == 201
    note = resp.json()
    assert note["thread_id"] == str(thread.id) and note["entry_id"] is None
    assert "<strong>" in note["content_html"]

    await client.post(f"/api/notes/entry/{first}", json={"title": "Article note"}, headers=other_headers)
    await client.post(f"/api/notes/thread/{other.id}", json={"title": "Elsewhere"}, headers=auth_headers)

    listing = (await client.get(f"/api/notes/thread/{thread.id}", headers=auth_headers)).json()
    assert [n["title"] for n in listing["story"]] == ["Story note"]
    assert [n["title"] for n in listing["articles"]] == ["Article note"]
    assert listing["articles"][0]["entry_id"] == str(first)
    assert listing["articles"][0]["entry_title"] == "Noted story article 0"
    assert listing["articles"][0]["creator_username"] == "storyreader"

    filtered = (await client.get("/api/notes", params={"thread_id": str(thread.id)}, headers=auth_headers)).json()
    assert [n["title"] for n in filtered["items"]] == ["Story note"] and filtered["total"] == 1

    # Author-or-admin still applies.
    resp = await client.put(f"/api/notes/{note['id']}", json={"title": "Hijack"}, headers=other_headers)
    assert resp.status_code == 403
    # thread_id on create/update: a gone thread is a 404, an explicit null detaches.
    resp = await client.post("/api/notes", json={"title": "x", "thread_id": str(uuid.uuid4())}, headers=auth_headers)
    assert resp.status_code == 404
    resp = await client.put(f"/api/notes/{note['id']}", json={"thread_id": None}, headers=auth_headers)
    assert resp.status_code == 200 and resp.json()["thread_id"] is None
    resp = await client.put(f"/api/notes/{note['id']}", json={"thread_id": str(other.id)}, headers=auth_headers)
    assert resp.json()["thread_id"] == str(other.id)
    del second


async def test_thread_notes_404_for_a_gone_thread(client: AsyncClient, auth_headers):
    gone = uuid.uuid4()
    assert (await client.get(f"/api/notes/thread/{gone}", headers=auth_headers)).status_code == 404
    assert (
        await client.post(f"/api/notes/thread/{gone}", json={"title": "x"}, headers=auth_headers)
    ).status_code == 404


# ── Entities ────────────────────────────────────────────────────────


async def test_entities_across_members_with_counts(
    client: AsyncClient, db_session: AsyncSession, test_feed: Feed, auth_headers
):
    thread = await _story(db_session, test_feed, "Entity story", members=3)
    first, second, third = await _member_ids(db_session, thread)
    actor = ThreatActor(name="Story Actor")
    cve = CVE(cve_id="CVE-2026-55555")
    db_session.add_all([actor, cve])
    await db_session.flush()
    db_session.add_all(
        [
            EntryThreatActor(entry_id=first, threat_actor_id=actor.id),
            EntryThreatActor(entry_id=second, threat_actor_id=actor.id),
            EntryCVE(entry_id=third, cve_id=cve.id),
        ]
    )
    await db_session.flush()

    resp = await client.get(f"/api/threads/{thread.id}/entities", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json() == [
        {"entity_type": "threat_actor", "entity_id": str(actor.id), "label": "Story Actor", "count": 2},
        {"entity_type": "cve", "entity_id": str(cve.id), "label": "CVE-2026-55555", "count": 1},
    ]
    assert (await client.get(f"/api/threads/{uuid.uuid4()}/entities", headers=auth_headers)).status_code == 404


# ── Merge carry-over ────────────────────────────────────────────────


async def test_merge_carries_states_tags_and_notes_onto_the_survivor(
    db_session: AsyncSession, test_feed: Feed, test_user, other_user
):
    keep = await _story(db_session, test_feed, "Magento zero-day", members=3)
    drop = await _story(db_session, test_feed, "StyleSmuggler Magento zero-day", members=2)
    await db_session.execute(
        text("UPDATE story_threads SET centroid = (:v)::halfvec WHERE id = :t"),
        {"v": to_literal(unit(similarity=1.0)), "t": keep.id},
    )
    await db_session.execute(
        text("UPDATE story_threads SET centroid = (:v)::halfvec WHERE id = :t"),
        {"v": to_literal(unit(similarity=0.95, axis=5)), "t": drop.id},
    )
    early, late = datetime(2026, 12, 1, tzinfo=UTC), datetime(2026, 12, 10, tzinfo=UTC)
    tag = Tag(name="carry", is_global=True)
    personal = Tag(name="carry-mine")
    db_session.add_all([tag, personal])
    await db_session.flush()
    db_session.add_all(
        [
            # Same analyst on both sides: flags OR, earlier stamp wins.
            UserThreadState(user_id=test_user.id, thread_id=keep.id, last_opened_at=late, is_bookmarked=True),
            UserThreadState(user_id=test_user.id, thread_id=drop.id, last_opened_at=early, is_starred=True),
            # Only on the dropped side: moves as is.
            UserThreadState(user_id=other_user.id, thread_id=drop.id, last_opened_at=late, is_bookmarked=True),
            # A shared tag on both (stays one row) and a personal one on the dropped side only.
            ThreadTag(thread_id=keep.id, tag_id=tag.id, user_id=None),
            ThreadTag(thread_id=drop.id, tag_id=tag.id, user_id=None),
            ThreadTag(thread_id=drop.id, tag_id=personal.id, user_id=other_user.id),
            Note(created_by=test_user.id, thread_id=drop.id, title="Follows the story"),
        ]
    )
    await db_session.flush()

    assert await merge_overlapping(db_session, ambient=set()) == 1

    assert (await db_session.execute(select(StoryThread.id).where(StoryThread.id == drop.id))).first() is None
    states = {
        s.user_id: s
        for s in (
            await db_session.execute(
                select(UserThreadState)
                .where(UserThreadState.thread_id == keep.id)
                .execution_options(populate_existing=True)
            )
        ).scalars()
    }
    mine = states[test_user.id]
    assert mine.is_starred and mine.is_bookmarked and mine.last_opened_at == early
    theirs = states[other_user.id]
    assert theirs.is_bookmarked and not theirs.is_starred and theirs.last_opened_at == late

    tags = (
        await db_session.execute(select(ThreadTag.tag_id, ThreadTag.user_id).where(ThreadTag.thread_id == keep.id))
    ).all()
    assert sorted(tags, key=str) == sorted([(tag.id, None), (personal.id, other_user.id)], key=str)

    note_thread = (
        await db_session.execute(text("SELECT thread_id FROM notes WHERE title = 'Follows the story'"))
    ).scalar()
    assert note_thread == keep.id


async def test_pruned_thread_leaves_its_notes_behind(db_session: AsyncSession, test_feed: Feed, test_user):
    thread = await _story(db_session, test_feed, "Short-lived")
    db_session.add(Note(created_by=test_user.id, thread_id=thread.id, title="Outlives it"))
    await db_session.flush()
    await db_session.execute(text("DELETE FROM story_threads WHERE id = :t"), {"t": thread.id})
    remaining = (await db_session.execute(text("SELECT thread_id FROM notes WHERE title = 'Outlives it'"))).all()
    assert remaining == [(None,)]


async def test_top_unread_names_the_strongest_unread_article(
    client: AsyncClient, auth_headers, db_session: AsyncSession, test_feed: Feed, test_user
):
    """The row and the story page name the strongest unread article that is
    not a re-report, with its own score, and each member carries when it joined."""
    thread = await _story(db_session, test_feed, "Scored story", members=4)
    ids = await _member_ids(db_session, thread)
    for entry_id, score in zip(ids, (9.0, 6.0, 7.5, 9.9), strict=True):
        await db_session.execute(
            text("UPDATE entries SET priority_score = :s, priority_raw = :s WHERE id = :id"),
            {"s": score, "id": entry_id},
        )
    # The 9.0 is read, and the 9.9 is a re-report: neither is "the new one".
    await db_session.execute(
        text("INSERT INTO user_entry_states (id, user_id, entry_id, is_read) VALUES (:id, :u, :e, true)"),
        {"id": uuid.uuid4(), "u": test_user.id, "e": ids[0]},
    )
    await db_session.execute(
        text("UPDATE story_thread_entries SET role = 'echo', duplicate_of_entry_id = :o WHERE entry_id = :e"),
        {"o": ids[0], "e": ids[3]},
    )
    await db_session.flush()

    row = next(t for t in await _list(client, auth_headers) if t["id"] == str(thread.id))
    assert row["top_score"] == 9.0
    assert row["top_unread"]["entry_id"] == str(ids[2])
    assert row["top_unread"]["score"] == 7.5
    assert row["top_unread"]["title"] == "Scored story article 2"

    detail = (await client.get(f"/api/threads/{thread.slug}", headers=auth_headers)).json()
    assert detail["top_unread"]["entry_id"] == str(ids[2])
    assert detail["unread_beats"] == 2
    assert all(m["added_at"] for m in detail["members"])

    # Nothing unread: nothing to name.
    await db_session.execute(
        text(
            "INSERT INTO user_entry_states (id, user_id, entry_id, is_read) "
            "SELECT gen_random_uuid(), :u, e, true FROM unnest(CAST(:ids AS uuid[])) e "
            "ON CONFLICT DO NOTHING"
        ),
        {"u": test_user.id, "ids": ids[1:]},
    )
    await db_session.flush()
    row = next(t for t in await _list(client, auth_headers, status="any") if t["id"] == str(thread.id))
    assert row["top_unread"] is None


async def test_story_page_ignores_unread_in_an_unfollowed_feed(
    client: AsyncClient, auth_headers, db_session: AsyncSession, test_feed: Feed, test_user, monkeypatch
):
    """The story page counts unread the way the row does: an article in a feed
    the reader doesn't follow is not new to them."""
    from app.models.user_feed_subscription import UserFeedSubscription

    monkeypatch.setattr(settings, "per_user_subscriptions_enabled", True)
    db_session.add(UserFeedSubscription(feed_id=test_feed.id, user_id=test_user.id))
    other = Feed(title="Unfollowed", url="https://other.test/feed.xml", feed_type="rss")
    db_session.add(other)
    await db_session.flush()
    thread = await _story(db_session, test_feed, "Split story", members=2)
    ids = await _member_ids(db_session, thread)
    await db_session.execute(text("UPDATE entries SET feed_id = :f WHERE id = :id"), {"f": other.id, "id": ids[1]})
    await db_session.flush()

    detail = (await client.get(f"/api/threads/{thread.slug}", headers=auth_headers)).json()
    assert detail["unread_count"] == 1
    assert detail["top_unread"]["entry_id"] == str(ids[0])
    assert {m["entry_id"]: m["is_read"] for m in detail["members"]} == {str(ids[0]): False, str(ids[1]): True}
