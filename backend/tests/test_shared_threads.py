"""Public share links for story threads — mint, read, open member articles,
revoke, expire, follow a merge, link preview."""

import math
import uuid
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.intelligence.story_threads import merge_overlapping
from app.models.entry import Entry
from app.models.feed import Feed
from app.models.note import Note
from app.models.shared_thread import SharedThread
from app.models.story_thread import StoryThread, StoryThreadBeat, StoryThreadEntry
from app.models.user import User
from app.models.vector_types import to_literal

pytestmark = pytest.mark.asyncio

NOW = datetime.now(UTC)
DIM = 768


def unit(*, similarity: float, axis: int = 1) -> list[float]:
    vec = [0.0] * DIM
    vec[0] = similarity
    vec[axis] = math.sqrt(max(0.0, 1.0 - similarity * similarity))
    return vec


async def _story(db_session: AsyncSession, feed: Feed, title: str, members: int = 2) -> StoryThread:
    thread = StoryThread(
        slug=f"story-{uuid.uuid4().hex[:8]}",
        title=title,
        summary=f"{title}: what happened so far.",
        status="open",
        entry_count=members,
        source_count=members,
        first_seen=NOW,
        last_seen=NOW,
    )
    db_session.add(thread)
    await db_session.flush()
    for i in range(members):
        entry = Entry(
            feed_id=feed.id,
            title=f"{title} article {i}",
            guid=f"guid-{uuid.uuid4()}",
            url=f"https://outlet{i}.example/{uuid.uuid4()}",
            content_html=f"<p>{title} body {i}</p>",
            content_text=f"{title} body {i}",
            image_url=f"https://outlet{i}.example/img.png" if i == 0 else None,
            published_at=NOW - timedelta(hours=members - i),
        )
        db_session.add(entry)
        await db_session.flush()
        db_session.add(StoryThreadEntry(thread_id=thread.id, entry_id=entry.id, role="origin" if i == 0 else "beat"))
    await db_session.flush()
    return thread


async def _member_ids(db_session: AsyncSession, thread_id: uuid.UUID) -> list[uuid.UUID]:
    rows = await db_session.execute(
        select(StoryThreadEntry.entry_id)
        .join(Entry, Entry.id == StoryThreadEntry.entry_id)
        .where(StoryThreadEntry.thread_id == thread_id)
        .order_by(Entry.title)
    )
    return list(rows.scalars())


async def _mint(client: AsyncClient, thread: StoryThread, headers: dict) -> str:
    resp = await client.post(f"/api/threads/{thread.id}/share", headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["url"] == f"/shared/story/{body['token']}"
    return body["token"]


@pytest_asyncio.fixture
async def story(db_session: AsyncSession, test_feed: Feed) -> StoryThread:
    return await _story(db_session, test_feed, "Qilin hits hospital chain", members=3)


async def test_share_link_is_minted_once_per_sharer(client: AsyncClient, story: StoryThread, auth_headers: dict):
    assert (await client.get(f"/api/threads/{story.id}/share", headers=auth_headers)).json() is None

    first = await _mint(client, story, auth_headers)
    assert await _mint(client, story, auth_headers) == first

    resp = await client.get(f"/api/threads/{story.id}/share", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json()["token"] == first


async def test_minting_needs_a_login_and_a_story(client: AsyncClient, auth_headers: dict, story: StoryThread):
    assert (await client.post(f"/api/threads/{story.id}/share")).status_code == 401
    assert (await client.post(f"/api/threads/{uuid.uuid4()}/share", headers=auth_headers)).status_code == 404


async def test_public_story_read(client: AsyncClient, db_session: AsyncSession, story: StoryThread, auth_headers):
    members = await _member_ids(db_session, story.id)
    db_session.add(
        StoryThreadBeat(
            thread_id=story.id,
            position=0,
            occurred_at=NOW,
            kind="first_disclosure",
            headline="Qilin claims the attack",
            lead_entry_id=members[0],
            entry_ids=[str(members[0])],
            is_ai=True,
        )
    )
    await db_session.flush()
    token = await _mint(client, story, auth_headers)

    resp = await client.get(f"/api/shared/story/{token}")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["title"] == "Qilin hits hospital chain"
    assert body["summary"] == "Qilin hits hospital chain: what happened so far."
    assert body["status"] == "open"
    assert body["entry_count"] == 3
    assert [b["headline"] for b in body["beats"]] == ["Qilin claims the attack"]
    assert [m["entry_id"] for m in body["members"]] == [str(m) for m in members]
    assert all(m["readable"] for m in body["members"])
    assert body["members"][0]["role"] == "origin"
    # Nothing per-reader and nothing beyond the story's own members.
    for key in ("nearest", "is_starred", "unread_count", "tags", "entry_ids"):
        assert key not in body


async def test_member_article_opens_in_the_shared_article_shape(
    client: AsyncClient, db_session: AsyncSession, story: StoryThread, auth_headers, test_user: User
):
    member = (await _member_ids(db_session, story.id))[1]
    db_session.add_all(
        [
            Note(created_by=test_user.id, entry_id=member, title="Sharer's note"),
            # Written after the link was made, so the link never shows it.
            Note(
                created_by=test_user.id,
                entry_id=member,
                title="Later note",
                created_at=datetime.now(UTC) + timedelta(days=1),
            ),
        ]
    )
    await db_session.flush()
    token = await _mint(client, story, auth_headers)

    resp = await client.get(f"/api/shared/story/{token}/entries/{member}")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["id"] == str(member)
    assert body["title"] == "Qilin hits hospital chain article 1"
    assert body["content_html"] == "<p>Qilin hits hospital chain body 1</p>"
    assert [n["title"] for n in body["notes"]] == ["Sharer's note"]
    # The story link runs no AI tasks.
    assert body["ai_tasks"] == []

    # Same keys as an article's own share link.
    entry_token = (await client.post(f"/api/entries/{member}/share", headers=auth_headers)).json()["token"]
    article = (await client.get(f"/api/shared/{entry_token}")).json()
    assert set(body) == set(article)


async def test_non_member_article_is_not_reachable(
    client: AsyncClient, db_session: AsyncSession, story: StoryThread, test_feed: Feed, auth_headers
):
    other = await _story(db_session, test_feed, "Unrelated story", members=1)
    outsider = (await _member_ids(db_session, other.id))[0]
    loose = Entry(feed_id=test_feed.id, title="Not in any story", guid=f"guid-{uuid.uuid4()}", published_at=NOW)
    db_session.add(loose)
    await db_session.flush()
    token = await _mint(client, story, auth_headers)

    for entry_id in (outsider, loose.id, uuid.uuid4()):
        assert (await client.get(f"/api/shared/story/{token}/entries/{entry_id}")).status_code == 404
        resp = await client.post(f"/api/shared/story/{token}/entries/{entry_id}/tts/prepare")
        assert resp.status_code in (404, 503)


async def test_revoked_link_stops_resolving(client: AsyncClient, db_session: AsyncSession, story, auth_headers):
    token = await _mint(client, story, auth_headers)
    member = (await _member_ids(db_session, story.id))[0]

    resp = await client.delete(f"/api/threads/{story.id}/share", headers=auth_headers)
    assert resp.status_code == 200
    assert (await client.get(f"/api/shared/story/{token}")).status_code == 404
    assert (await client.get(f"/api/shared/story/{token}/entries/{member}")).status_code == 404
    assert (await client.get(f"/api/shared/story/{token}/og")).status_code == 404
    assert (await client.get(f"/api/threads/{story.id}/share", headers=auth_headers)).json() is None
    # Nothing left to revoke.
    assert (await client.delete(f"/api/threads/{story.id}/share", headers=auth_headers)).status_code == 404
    # A new link is a new token.
    assert await _mint(client, story, auth_headers) != token


async def test_revoke_only_touches_the_callers_link(
    client: AsyncClient, story: StoryThread, auth_headers: dict, admin_headers: dict
):
    mine = await _mint(client, story, auth_headers)
    await _mint(client, story, admin_headers)
    # The admin revokes every link to the story.
    assert (await client.delete(f"/api/threads/{story.id}/share", headers=admin_headers)).status_code == 200
    assert (await client.get(f"/api/shared/story/{mine}")).status_code == 404


async def test_expired_link_is_gone(client: AsyncClient, db_session: AsyncSession, story, auth_headers):
    token = await _mint(client, story, auth_headers)
    share = (await db_session.execute(select(SharedThread).where(SharedThread.token == token))).scalar_one()
    share.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.flush()
    member = (await _member_ids(db_session, story.id))[0]

    assert (await client.get(f"/api/shared/story/{token}")).status_code == 410
    assert (await client.get(f"/api/shared/story/{token}/entries/{member}")).status_code == 410
    assert (await client.get(f"/api/shared/story/{token}/og")).status_code == 404


async def test_unknown_token_is_404(client: AsyncClient):
    assert (await client.get("/api/shared/story/not-a-token")).status_code == 404


async def test_pruned_story_takes_its_link_with_it(client: AsyncClient, db_session: AsyncSession, story, auth_headers):
    token = await _mint(client, story, auth_headers)
    await db_session.execute(text("DELETE FROM story_threads WHERE id = :id"), {"id": story.id})
    assert (await client.get(f"/api/shared/story/{token}")).status_code == 404
    assert (
        await db_session.execute(text("SELECT COUNT(*) FROM shared_threads WHERE token = :t"), {"t": token})
    ).scalar_one() == 0


async def test_merge_moves_the_link_to_the_survivor(
    client: AsyncClient, db_session: AsyncSession, test_feed: Feed, auth_headers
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
    await db_session.flush()
    keep_id, drop_id = keep.id, drop.id
    dropped_members = await _member_ids(db_session, drop_id)
    old_token = await _mint(client, drop, auth_headers)
    keep_token = await _mint(client, keep, auth_headers)

    assert await merge_overlapping(db_session, ambient=set()) == 1
    assert (await db_session.execute(select(StoryThread.id).where(StoryThread.id == drop_id))).first() is None

    # The old link opens the survivor, with every member of both halves.
    resp = await client.get(f"/api/shared/story/{old_token}")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["id"] == str(keep_id)
    assert len(body["members"]) == 5
    assert (await client.get(f"/api/shared/story/{old_token}/entries/{dropped_members[0]}")).status_code == 200
    # The survivor's own link still works, and the sharer's lookup does not trip over two links.
    assert (await client.get(f"/api/shared/story/{keep_token}")).status_code == 200
    assert (await client.get(f"/api/threads/{keep_id}/share", headers=auth_headers)).status_code == 200
    assert (await client.post(f"/api/threads/{keep_id}/share", headers=auth_headers)).status_code == 200


async def test_og_preview(client: AsyncClient, story: StoryThread, auth_headers):
    token = await _mint(client, story, auth_headers)
    resp = await client.get(f"/api/shared/story/{token}/og")
    assert resp.status_code == 200
    page = resp.text
    assert '<meta property="og:title" content="Qilin hits hospital chain" />' in page
    assert "what happened so far." in page
    assert f"/shared/story/{token}" in page
    assert 'og:image" content="https://outlet0.example/img.png"' in page


def test_anonymous_write_lock_lets_only_member_read_aloud_through():
    from app.core.public_access import anonymous_write_allowed

    entry_id = uuid.uuid4()
    assert anonymous_write_allowed("POST", f"/api/shared/story/tok/entries/{entry_id}/tts/prepare")
    assert not anonymous_write_allowed("POST", f"/api/shared/story/tok/entries/{entry_id}/run-ai-task")
    assert not anonymous_write_allowed("POST", "/api/shared/story/tok/ask-agent")
    assert not anonymous_write_allowed("POST", f"/api/threads/{entry_id}/share")


async def test_merge_carries_the_threats_board_decision(db_session: AsyncSession, test_feed: Feed):
    keep = await _story(db_session, test_feed, "Magento zero-day", members=3)
    drop = await _story(db_session, test_feed, "StyleSmuggler Magento zero-day", members=2)
    for thread, sim, axis in ((keep, 1.0, 1), (drop, 0.95, 5)):
        await db_session.execute(
            text("UPDATE story_threads SET centroid = (:v)::halfvec WHERE id = :t"),
            {"v": to_literal(unit(similarity=sim, axis=axis)), "t": thread.id},
        )
    await db_session.execute(
        text(
            "INSERT INTO threat_board_state (entity_type, entity_key, state, new_count_at_decision, decided_at) "
            "VALUES ('story', :s, 'muted', 2, now())"
        ),
        {"s": drop.slug},
    )
    await db_session.flush()
    keep_slug, drop_slug = keep.slug, drop.slug

    assert await merge_overlapping(db_session, ambient=set()) == 1

    rows = (
        await db_session.execute(text("SELECT entity_key, state FROM threat_board_state WHERE entity_type = 'story'"))
    ).all()
    # The decision now sits on the survivor's slug, and nothing is left on the folded one.
    assert [(r.entity_key, r.state) for r in rows] == [(keep_slug, "muted")]
    assert drop_slug != keep_slug


async def test_shared_thread_ids_list_active_links(
    client: AsyncClient, db_session: AsyncSession, story: StoryThread, test_user: User, auth_headers: dict
):
    assert (await client.get("/api/thread-shares", headers=auth_headers)).json() == []
    share = SharedThread(thread_id=story.id, created_by=test_user.id)
    db_session.add(share)
    await db_session.flush()
    assert (await client.get("/api/thread-shares", headers=auth_headers)).json() == [str(story.id)]
    share.is_active = False
    await db_session.flush()
    assert (await client.get("/api/thread-shares", headers=auth_headers)).json() == []
