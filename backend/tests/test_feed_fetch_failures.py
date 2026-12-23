"""A failed fetch is recorded as one: crashes and timeouts in the fetch task,
adapters whose API answers with a failure status, YouTube's repeated 404/500,
and one bad item that must not take the rest of the feed with it."""

import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import select
from sqlalchemy.exc import DataError, IntegrityError

from app.adapters.base import AdapterHTTPError, ParsedEntry, ParsedFeedMeta
from app.models.entry import Entry
from app.models.feed import Feed
from app.workers import feed_tasks
from app.workers.feed_tasks import _HTTP_4XX, ENTRY_AUTHOR_MAX, _crash_message

# ── helpers ─────────────────────────────────────────────────────────


def _mock_feed(**overrides) -> MagicMock:
    feed = MagicMock(spec=Feed)
    feed.id = uuid.uuid4()
    feed.url = "https://example.com/feed.xml"
    feed.is_active = True
    feed.etag = None
    feed.last_modified = None
    feed.last_fetched_at = None
    feed.error_count = 0
    feed.error_since = None
    feed.last_error = None
    feed.title = "Test Feed"
    feed.description = None
    feed.site_url = None
    feed.feed_type = "rss"
    feed.adapter_config = {}
    feed.retention_days = None
    feed.exclude_title_patterns = None
    for key, value in overrides.items():
        setattr(feed, key, value)
    return feed


def _mock_session(feed, flush_side_effect=None):
    """A session whose first query returns the feed and whose later ones find nothing."""
    session = AsyncMock()
    calls = 0

    async def execute(_stmt, *_a, **_kw):
        nonlocal calls
        calls += 1
        result = MagicMock()
        result.scalar_one_or_none.return_value = feed if calls == 1 else None
        result.all.return_value = []
        result.scalars.return_value.all.return_value = []
        return result

    session.execute = AsyncMock(side_effect=execute)
    session.add = MagicMock()
    session.flush = AsyncMock(side_effect=flush_side_effect)

    class _Savepoint:
        async def __aenter__(self):
            return None

        async def __aexit__(self, *_exc):
            return False

    session.begin_nested = MagicMock(side_effect=lambda: _Savepoint())
    ctx = AsyncMock()
    ctx.__aenter__.return_value = session
    ctx.__aexit__.return_value = None
    return session, ctx


def _http_client(*responses):
    client = AsyncMock()
    client.get.side_effect = list(responses)
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=None)
    return client


def _response(status: int, text: str = "", headers: dict | None = None) -> MagicMock:
    response = MagicMock()
    response.status_code = status
    response.text = text
    response.headers = headers or {}
    response.url = "https://example.com/feed.xml"
    return response


def _added_entries(session) -> list[Entry]:
    return [c.args[0] for c in session.add.call_args_list if isinstance(c.args[0], Entry)]


def _rss(*items: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
        "<title>T</title><link>https://example.com</link><description>d</description>"
        + "".join(items)
        + "</channel></rss>"
    )


def _item(n: int, author: str = "", pub: datetime | None = None) -> str:
    pub = pub or datetime.now(UTC) - timedelta(hours=1)
    body = "word " * 200  # long enough that no full-text extraction is attempted
    return (
        f"<item><title>Item {n}</title><link>https://example.com/{n}</link>"
        f"<guid>https://example.com/{n}</guid><description>{body}{n}</description>"
        f"<author>{author}</author>"
        f"<pubDate>{pub.strftime('%a, %d %b %Y %H:%M:%S GMT')}</pubDate></item>"
    )


async def _run_fetch(feed, session_ctx, client):
    with (
        patch("app.workers.feed_tasks._get_worker_session", return_value=session_ctx),
        patch("httpx.AsyncClient", return_value=client),
        patch("app.services.rate_limiter.acquire_rate_limit", new_callable=AsyncMock, return_value=True),
        patch("app.workers.feed_tasks._extract_full_text", new_callable=AsyncMock, return_value=(None, None)),
        patch("app.workers.feed_tasks._fetch_og_image", new_callable=AsyncMock, return_value=None),
        patch("app.workers.feed_tasks._maybe_create_feed_error_event", new_callable=AsyncMock),
        patch("app.workers.feed_tasks.dispatch_entry_pipeline"),
        patch("app.api.events.broadcast_event"),
        patch("app.services.meilisearch_client.index_entry"),
        patch("asyncio.sleep", new_callable=AsyncMock),
    ):
        await feed_tasks._fetch_feed(str(feed.id))


# ── the fetch task: crashes and timeouts ────────────────────────────


def _closing(side_effect=None):
    """A run_async stand-in: closes the coroutine it is given, then raises or returns."""

    def run(coro):
        coro.close()
        if side_effect is not None:
            raise side_effect
        return None

    return run


def test_crash_message_never_reads_as_an_http_4xx():
    message = _crash_message(ValueError("HTTP 404 in the middle of a parser error"))
    assert message.startswith("Fetch failed: ValueError")
    assert not _HTTP_4XX.match(message)
    assert len(_crash_message(ValueError("x" * 5000))) == feed_tasks.FETCH_CRASH_MESSAGE_MAX


def test_crashing_fetch_is_recorded_on_the_first_attempt():
    feed_id = str(uuid.uuid4())
    with (
        patch.object(feed_tasks, "run_async", side_effect=_closing(RuntimeError("boom"))),
        patch.object(feed_tasks, "_record_fetch_crash") as record,
        patch("redis.from_url"),
        pytest.raises(RuntimeError),
    ):
        feed_tasks.fetch_feed.run(feed_id)

    record.assert_called_once()
    assert record.call_args.args[0] == feed_id
    assert record.call_args.args[1] == "Fetch failed: RuntimeError: boom"


def test_celery_retries_of_one_crash_are_not_counted_again():
    feed_tasks.fetch_feed.push_request(retries=1, called_directly=True)
    try:
        with (
            patch.object(feed_tasks, "run_async", side_effect=_closing(RuntimeError("boom"))),
            patch.object(feed_tasks, "_record_fetch_crash") as record,
            patch("redis.from_url"),
            pytest.raises(RuntimeError),
        ):
            feed_tasks.fetch_feed.run(str(uuid.uuid4()))
    finally:
        feed_tasks.fetch_feed.pop_request()

    record.assert_not_called()


def test_timed_out_fetch_is_recorded():
    feed_id = str(uuid.uuid4())
    with (
        patch.object(feed_tasks, "run_async", side_effect=_closing(SoftTimeLimitExceeded())),
        patch.object(feed_tasks, "_record_fetch_crash") as record,
        patch("redis.from_url"),
    ):
        feed_tasks.fetch_feed.run(feed_id)

    record.assert_called_once_with(feed_id, "Fetch timed out after 10 minutes", cancel_interrupted=True)


def test_record_fetch_crash_never_raises():
    with patch.object(feed_tasks, "run_async", side_effect=_closing(RuntimeError("db down"))):
        feed_tasks._record_fetch_crash(str(uuid.uuid4()), "Fetch failed: X")


@pytest.mark.asyncio
async def test_note_fetch_crash_counts_one_failure_and_commits():
    feed = _mock_feed()
    session, ctx = _mock_session(feed)
    with (
        patch("app.workers.feed_tasks._get_worker_session", return_value=ctx),
        patch("app.workers.feed_tasks._maybe_create_feed_error_event", new_callable=AsyncMock) as event,
    ):
        await feed_tasks._note_fetch_crash(str(feed.id), "Fetch failed: RuntimeError: boom")

    assert feed.error_count == 1
    assert feed.last_error == "Fetch failed: RuntimeError: boom"
    assert feed.error_since is not None and feed.last_fetched_at is not None
    session.commit.assert_awaited()
    event.assert_awaited_once()


# ── YouTube: a repeated failure is a feed error ─────────────────────


@pytest.mark.asyncio
async def test_youtube_failure_after_retries_counts_as_an_error():
    feed = _mock_feed(feed_type="youtube", url="https://www.youtube.com/feeds/videos.xml?channel_id=x")
    session, ctx = _mock_session(feed)
    client = _http_client(_response(404), _response(404), _response(404))

    await _run_fetch(feed, ctx, client)

    assert client.get.await_count == 3
    assert feed.error_count == 1
    assert feed.last_error == "HTTP 404"
    session.commit.assert_awaited()


@pytest.mark.asyncio
async def test_youtube_failure_that_clears_on_retry_is_not_an_error():
    feed = _mock_feed(feed_type="youtube", url="https://www.youtube.com/feeds/videos.xml?channel_id=x")
    _session, ctx = _mock_session(feed)
    empty = '<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>c</title></feed>'
    client = _http_client(_response(500), _response(200, empty))

    await _run_fetch(feed, ctx, client)

    assert feed.error_count == 0
    assert feed.last_error is None


# ── one bad item does not abort the feed ────────────────────────────


@pytest.mark.asyncio
async def test_long_author_is_cut_to_the_column_length():
    feed = _mock_feed()
    session, ctx = _mock_session(feed)
    client = _http_client(_response(200, _rss(_item(1, author="a" * 900))))

    await _run_fetch(feed, ctx, client)

    [entry] = _added_entries(session)
    assert len(entry.author) == ENTRY_AUTHOR_MAX == 500
    assert feed.error_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        DataError("INSERT", {}, Exception("StringDataRightTruncationError: value too long")),
        IntegrityError("INSERT", {}, Exception("UniqueViolationError: duplicate key")),
    ],
)
async def test_item_the_database_refuses_is_skipped_and_the_rest_stored(error):
    feed = _mock_feed()
    flushes = iter([None, error, None])

    def flush():
        outcome = next(flushes)
        if outcome is not None:
            raise outcome

    session, ctx = _mock_session(feed, flush_side_effect=flush)
    client = _http_client(_response(200, _rss(_item(1), _item(2), _item(3))))

    with patch("app.services.meilisearch_client.index_entry"):
        await _run_fetch(feed, ctx, client)

    assert [e.title for e in _added_entries(session)] == ["Item 1", "Item 2", "Item 3"]
    # The fetch finished: counted as a success and committed.
    assert feed.error_count == 0 and feed.last_error is None
    session.commit.assert_awaited()


@pytest.mark.asyncio
async def test_refused_insert_rolls_back_to_the_savepoint_and_keeps_the_session(db_session, test_feed):
    """Against the real database: a row that cannot be stored leaves the
    transaction usable and the rows before and after it in place."""
    good = Entry(feed_id=test_feed.id, guid="g1", title="first")
    bad = Entry(feed_id=test_feed.id, guid="g2", title="second", author="a" * 900)
    dup = Entry(feed_id=test_feed.id, guid="g1", title="same guid again")
    last = Entry(feed_id=test_feed.id, guid="g3", title="third")

    assert await feed_tasks._insert_entry(db_session, test_feed, good) is True
    assert await feed_tasks._insert_entry(db_session, test_feed, bad) is False
    assert await feed_tasks._insert_entry(db_session, test_feed, dup) is False
    assert await feed_tasks._insert_entry(db_session, test_feed, last) is True
    await db_session.commit()

    guids = (await db_session.execute(select(Entry.guid).where(Entry.feed_id == test_feed.id))).scalars().all()
    assert sorted(guids) == ["g1", "g3"]


# ── adapters: a failure status is an error, not "nothing new" ───────


def _status_get(status: int, headers: dict | None = None):
    async def get(*_a, **_kw):
        response = MagicMock()
        response.status_code = status
        response.headers = httpx.Headers(headers or {})
        return response

    return get


def _adapter_cases():
    from app.adapters.github import GitHubAdvisoriesAdapter, GitHubReleasesAdapter
    from app.adapters.mastodon import MastodonAdapter
    from app.adapters.nvd import NVDAdapter
    from app.adapters.reddit import RedditAdapter

    return [
        (RedditAdapter, {"subreddit": "netsec"}),
        (GitHubReleasesAdapter, {"owner": "o", "repo": "r"}),
        (GitHubAdvisoriesAdapter, {}),
        (MastodonAdapter, {"instance_url": "https://infosec.exchange", "account_id": "1"}),
        (MastodonAdapter, {"instance_url": "https://infosec.exchange", "hashtags": ["dfir"]}),
        (NVDAdapter, {"keywords": ["fortinet"]}),
        (NVDAdapter, {}),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(("adapter_cls", "config"), _adapter_cases())
@pytest.mark.parametrize("status", [404, 500])
async def test_adapter_raises_on_a_failure_status(adapter_cls, config, status):
    with (
        patch.object(httpx.AsyncClient, "get", side_effect=_status_get(status)),
        pytest.raises(AdapterHTTPError) as err,
    ):
        await adapter_cls().fetch_entries(config, since=None)

    assert err.value.status_code == status
    assert str(err.value).startswith(f"HTTP {status}: ")
    assert bool(_HTTP_4XX.match(str(err.value))) is (status == 404)


@pytest.mark.asyncio
@pytest.mark.parametrize(("adapter_cls", "config"), _adapter_cases())
async def test_adapter_429_is_a_rate_limit_not_a_dead_feed(adapter_cls, config):
    with (
        patch.object(httpx.AsyncClient, "get", side_effect=_status_get(429)),
        pytest.raises(AdapterHTTPError) as err,
    ):
        await adapter_cls().fetch_entries(config, since=None)

    assert err.value.rate_limited
    assert str(err.value).startswith("Rate limited (HTTP 429)")
    assert not _HTTP_4XX.match(str(err.value))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("headers", "rate_limited"),
    [
        ({"x-ratelimit-remaining": "0"}, True),
        ({"retry-after": "60"}, True),
        ({"x-ratelimit-remaining": "4000"}, False),
        ({}, False),
    ],
)
async def test_github_403_is_a_rate_limit_only_with_rate_limit_headers(headers, rate_limited):
    from app.adapters.github import GitHubReleasesAdapter

    with (
        patch.object(httpx.AsyncClient, "get", side_effect=_status_get(403, headers)),
        pytest.raises(AdapterHTTPError) as err,
    ):
        await GitHubReleasesAdapter().fetch_entries({"owner": "o", "repo": "r"}, since=None)

    assert err.value.rate_limited is rate_limited
    assert bool(_HTTP_4XX.match(str(err.value))) is (not rate_limited)


@pytest.mark.asyncio
async def test_nvd_403_is_a_rate_limit():
    from app.adapters.nvd import NVDAdapter

    with (
        patch.object(httpx.AsyncClient, "get", side_effect=_status_get(403)),
        pytest.raises(AdapterHTTPError) as err,
    ):
        await NVDAdapter().fetch_entries({}, since=None)

    assert err.value.rate_limited and not _HTTP_4XX.match(str(err.value))


class _FakeAdapter:
    def __init__(self, outcome):
        self.outcome = outcome

    async def fetch_entries(self, _config, since=None):
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return ParsedFeedMeta(title="x"), self.outcome


async def _run_extended(feed, session, adapter):
    with (
        patch("app.adapters.get_extended_adapter", return_value=adapter),
        patch("app.services.system_settings._ensure_cache", new_callable=AsyncMock),
        patch("app.workers.feed_tasks._maybe_create_feed_error_event", new_callable=AsyncMock),
        patch("app.workers.feed_tasks._create_entry_media", new_callable=AsyncMock),
        patch("app.workers.feed_tasks._apply_post_ingest_links", new_callable=AsyncMock),
        patch("app.workers.feed_tasks.dispatch_entry_pipeline"),
        patch("app.api.events.broadcast_event"),
        patch("app.services.meilisearch_client.index_entry"),
    ):
        await feed_tasks._fetch_extended_feed(session, feed)


@pytest.mark.asyncio
async def test_extended_feed_records_an_adapter_failure_instead_of_clearing_the_streak():
    feed = _mock_feed(feed_type="reddit", error_count=2, last_error="HTTP 404: earlier")
    session, _ctx = _mock_session(feed)

    await _run_extended(feed, session, _FakeAdapter(AdapterHTTPError(404, "Reddit /hot.rss for r/gone")))

    assert feed.error_count == 3
    assert feed.last_error == "HTTP 404: Reddit /hot.rss for r/gone"
    assert _HTTP_4XX.match(feed.last_error)


@pytest.mark.asyncio
async def test_extended_feed_empty_answer_is_still_a_success():
    feed = _mock_feed(feed_type="reddit", error_count=2, last_error="HTTP 500: earlier")
    session, _ctx = _mock_session(feed)

    await _run_extended(feed, session, _FakeAdapter([]))

    assert feed.error_count == 0 and feed.last_error is None


@pytest.mark.asyncio
async def test_extended_feed_skips_an_item_the_database_refuses():
    feed = _mock_feed(feed_type="reddit")
    flushes = iter([DataError("INSERT", {}, Exception("value too long")), None])

    def flush():
        outcome = next(flushes)
        if outcome is not None:
            raise outcome

    session, _ctx = _mock_session(feed, flush_side_effect=flush)
    session.execute.side_effect = None
    nothing = MagicMock()
    nothing.scalar_one_or_none.return_value = None
    session.execute.return_value = nothing
    items = [
        ParsedEntry(guid="a", url="https://e.example/a", title="A", author="x" * 900, content_html="<p>a</p>"),
        ParsedEntry(guid="b", url="https://e.example/b", title="B", content_html="<p>b</p>"),
    ]

    with patch("app.pipeline.plans.resolve_feed_plan", new_callable=AsyncMock, return_value=None):
        await _run_extended(feed, session, _FakeAdapter(items))

    added = _added_entries(session)
    assert [e.title for e in added] == ["A", "B"]
    assert len(added[0].author) == ENTRY_AUTHOR_MAX
    assert feed.error_count == 0
    session.commit.assert_awaited()
