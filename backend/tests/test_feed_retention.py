"""Feed retention: the nightly delete and ingest share one cutoff, so a deleted
article is not stored again, and an article a user kept is never deleted."""

from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from sqlalchemy import select
from sqlalchemy.dialects import postgresql

from app.adapters.base import ParsedEntry
from app.models.entry import Entry
from app.models.entry_state import UserEntryState
from app.models.feed import Feed
from app.models.note import Note
from app.services.feed_retention import kept_by_a_user, published_before_cutoff, retention_cutoff
from app.workers import maintenance
from app.workers.feed_tasks import _drop_past_retention
from tests.test_feed_fetch_failures import (
    _added_entries,
    _FakeAdapter,
    _http_client,
    _item,
    _mock_feed,
    _mock_session,
    _response,
    _rss,
    _run_extended,
    _run_fetch,
)

NOW = datetime(2026, 12, 1, tzinfo=UTC)


def _feed(days) -> Feed:
    return Feed(title="t", url="https://t.example/rss", feed_type="rss", retention_days=days)


def test_no_retention_means_no_cutoff():
    assert retention_cutoff(_feed(None), NOW) is None
    assert retention_cutoff(_feed(0), NOW) is None
    assert retention_cutoff(_feed(30), NOW) == NOW - timedelta(days=30)


def test_only_dated_items_older_than_the_cutoff_are_past_it():
    cutoff = retention_cutoff(_feed(30), NOW)
    assert published_before_cutoff(NOW - timedelta(days=31), cutoff)
    assert not published_before_cutoff(NOW - timedelta(days=29), cutoff)
    assert not published_before_cutoff(None, cutoff), "an undated item is never skipped"
    assert not published_before_cutoff(NOW - timedelta(days=400), None)
    # A naive date is read as UTC, the way the column stores it.
    assert published_before_cutoff((NOW - timedelta(days=31)).replace(tzinfo=None), cutoff)


def test_drop_past_retention_keeps_recent_and_undated_items():
    now = datetime.now(UTC)
    items = [
        ParsedEntry(guid="old", url=None, title="old", published_at=now - timedelta(days=45)),
        ParsedEntry(guid="new", url=None, title="new", published_at=now - timedelta(days=2)),
        ParsedEntry(guid="undated", url=None, title="undated", published_at=None),
    ]
    assert [p.guid for p in _drop_past_retention(_feed(30), items)] == ["new", "undated"]
    assert _drop_past_retention(_feed(None), items) == items


def test_delete_condition_names_stars_bookmarks_and_notes():
    sql = str(
        select(Entry.id)
        .where(~kept_by_a_user())
        .compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True})
    )
    assert "user_entry_states.is_starred IS true" in sql
    assert "user_entry_states.is_bookmarked IS true" in sql
    assert "notes.entry_id = entries.id" in sql
    assert "user_entry_states.entry_id = entries.id" in sql


@pytest.mark.asyncio
async def test_rss_ingest_skips_items_the_retention_job_would_delete():
    feed = _mock_feed(retention_days=30)
    session, ctx = _mock_session(feed)
    now = datetime.now(UTC)
    body = _rss(_item(1, pub=now - timedelta(days=90)), _item(2, pub=now - timedelta(days=3)))

    await _run_fetch(feed, ctx, _http_client(_response(200, body)))

    assert [e.title for e in _added_entries(session)] == ["Item 2"]
    assert feed.error_count == 0


@pytest.mark.asyncio
async def test_rss_ingest_without_retention_stores_old_items():
    feed = _mock_feed(retention_days=None)
    session, ctx = _mock_session(feed)
    body = _rss(_item(1, pub=datetime.now(UTC) - timedelta(days=900)))

    await _run_fetch(feed, ctx, _http_client(_response(200, body)))

    assert [e.title for e in _added_entries(session)] == ["Item 1"]


@pytest.mark.asyncio
async def test_extended_ingest_skips_items_the_retention_job_would_delete():
    from unittest.mock import AsyncMock, MagicMock

    feed = _mock_feed(feed_type="reddit", retention_days=30)
    session, _ctx = _mock_session(feed)
    session.execute.side_effect = None
    nothing = MagicMock()
    nothing.scalar_one_or_none.return_value = None
    session.execute.return_value = nothing
    now = datetime.now(UTC)
    items = [
        ParsedEntry(guid="old", url="https://e.example/o", title="old", published_at=now - timedelta(days=60)),
        ParsedEntry(guid="new", url="https://e.example/n", title="new", published_at=now - timedelta(days=1)),
        ParsedEntry(guid="undated", url="https://e.example/u", title="undated", published_at=None),
    ]

    with patch("app.pipeline.plans.resolve_feed_plan", new_callable=AsyncMock, return_value=None):
        await _run_extended(feed, session, _FakeAdapter(items))

    assert [e.title for e in _added_entries(session)] == ["new", "undated"]


@pytest.mark.asyncio
async def test_retention_delete_keeps_starred_bookmarked_and_noted_entries(db_session, test_user):
    feed = Feed(title="kept", url="https://kept.example/rss", feed_type="rss", retention_days=30)
    untouched = Feed(title="forever", url="https://forever.example/rss", feed_type="rss")
    db_session.add_all([feed, untouched])
    await db_session.flush()

    now = datetime.now(UTC)
    old = now - timedelta(days=90)

    def entry(guid: str, published, owner=feed) -> Entry:
        return Entry(feed_id=owner.id, guid=guid, title=guid, published_at=published)

    rows = {name: entry(name, old) for name in ("plain", "starred", "bookmarked", "noted", "read_only")}
    rows["recent"] = entry("recent", now - timedelta(days=2))
    rows["undated"] = entry("undated", None)
    rows["other_feed"] = entry("other_feed", old, owner=untouched)
    db_session.add_all(rows.values())
    await db_session.flush()

    db_session.add_all(
        [
            UserEntryState(user_id=test_user.id, entry_id=rows["starred"].id, is_starred=True),
            UserEntryState(user_id=test_user.id, entry_id=rows["bookmarked"].id, is_bookmarked=True),
            UserEntryState(user_id=test_user.id, entry_id=rows["read_only"].id, is_read=True),
            Note(created_by=test_user.id, entry_id=rows["noted"].id, title="n", content_markdown="kept"),
        ]
    )
    await db_session.flush()

    class _Session:
        async def __aenter__(self):
            return db_session

        async def __aexit__(self, *_exc):
            return False

    with (
        patch.object(maintenance, "_get_worker_session", return_value=_Session()),
        patch("app.services.meilisearch_client.delete_entries_batch") as unindex,
    ):
        await maintenance._cleanup_expired_entries()

    left = set((await db_session.execute(select(Entry.guid).where(Entry.guid.in_(list(rows))))).scalars().all())
    assert left == {"starred", "bookmarked", "noted", "recent", "undated", "other_feed"}
    assert set(unindex.call_args.args[0]) == {rows["plain"].id, rows["read_only"].id}
