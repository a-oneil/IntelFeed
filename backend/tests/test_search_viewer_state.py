"""`is:starred`, `is:bookmarked`, `is:noted`, `is:read` and `is:unread` are the
searching user's own state.

Stars, bookmarks and read marks are per-user rows in `user_entry_states`, notes
are per-author rows in `notes`. The search index carries one shared copy of each
flag per article, which the last user to act overwrites, so a search that
filtered on it returned somebody else's stars. These tests set two users up
with different state on the same articles and check each sees only their own.

Meilisearch is a fake that evaluates the ID clauses the planner writes and
refuses any other filter, so a plan that reached for a shared index flag fails
here rather than passing by accident.
"""

import re
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.entry import Entry
from app.models.entry_state import UserEntryState
from app.models.note import Note
from app.models.saved_search import SavedSearch
from app.search.query_parser import parse_query
from app.search.query_planner import (
    build_execution_plan,
    filter_ids_by_read_state,
    resolve_deferred_filters,
)

_ID_LIST = re.compile(r"^id (NOT IN|IN) \[(.*)\]$")


def _clause_matches(clause: str, doc_id: str) -> bool:
    """Evaluate one filter clause the planner may write for viewer state."""
    clause = clause.strip()
    if clause.startswith("(") and clause.endswith(")"):
        return any(_clause_matches(part, doc_id) for part in clause[1:-1].split(" OR "))
    if clause == 'id = "no-match"':
        return False
    if clause == 'NOT id = "no-match"':
        return True
    match = _ID_LIST.match(clause)
    if match:
        ids = {part.strip().strip("'") for part in match.group(2).split(",") if part.strip()}
        return (doc_id in ids) == (match.group(1) == "IN")
    raise AssertionError(f"unexpected index filter: {clause!r}")


class FakeIndex:
    """An index holding `docs` in rank order. Every document claims to be
    starred, read, bookmarked and noted, the way a shared flag left behind by
    another user would."""

    def __init__(self, doc_ids: list[str]):
        self.doc_ids = doc_ids
        self.filters: list[str] = []

    def search(self, query, params):
        flt = params.get("filter", "")
        self.filters.append(flt)
        clauses = flt.split(" AND ") if flt else []
        ids = [d for d in self.doc_ids if all(_clause_matches(c, d) for c in clauses)]
        offset, limit = params.get("offset", 0), params.get("limit", 20)
        hits = [
            {"id": d, "title": f"hit {d}", "is_starred": True, "is_read": True, "is_bookmarked": True}
            for d in ids[offset : offset + limit]
        ]
        return {"hits": hits, "estimatedTotalHits": len(ids), "processingTimeMs": 1}


def _use(index: FakeIndex):
    client = MagicMock(index=MagicMock(return_value=index))
    return patch("app.services.meilisearch_client._get_client", return_value=client)


@pytest_asyncio.fixture
async def state(db_session: AsyncSession, test_feed, test_user, admin_user):
    """Six articles; the two users hold different state on them.

    test_user:  starred e0, bookmarked e1, read e2, noted e3
    admin_user: starred e1, bookmarked e2, read e0 + e3, noted e4
    Nobody touches e5.
    """
    now = datetime.now(UTC)
    entries = []
    for i in range(6):
        entry = Entry(
            feed_id=test_feed.id,
            title=f"viewer state {i}",
            guid=f"viewer-state-{i}",
            url=f"https://example.com/viewer-state/{i}",
            content_text="viewer state",
            published_at=now - timedelta(hours=i),
        )
        db_session.add(entry)
        entries.append(entry)
    await db_session.flush()
    e = entries

    db_session.add_all(
        [
            UserEntryState(user_id=test_user.id, entry_id=e[0].id, is_starred=True),
            UserEntryState(user_id=test_user.id, entry_id=e[1].id, is_bookmarked=True),
            UserEntryState(user_id=test_user.id, entry_id=e[2].id, is_read=True, read_at=now),
            Note(created_by=test_user.id, entry_id=e[3].id, title="mine", content_markdown="x"),
            UserEntryState(user_id=admin_user.id, entry_id=e[1].id, is_starred=True),
            UserEntryState(user_id=admin_user.id, entry_id=e[2].id, is_bookmarked=True),
            UserEntryState(user_id=admin_user.id, entry_id=e[0].id, is_read=True, read_at=now),
            UserEntryState(user_id=admin_user.id, entry_id=e[3].id, is_read=True, read_at=now),
            Note(created_by=admin_user.id, entry_id=e[4].id, title="theirs", content_markdown="x"),
        ]
    )
    await db_session.flush()
    return [str(entry.id) for entry in entries]


async def _search(client: AsyncClient, headers: dict, ids: list[str], query: str, **body) -> tuple[list[int], int]:
    """Run `query` and return (positions of the hits in `ids`, reported total)."""
    index = FakeIndex(ids)
    with _use(index):
        resp = await client.post("/api/search/unified", json={"q": query, "limit": 50, **body}, headers=headers)
    assert resp.status_code == 200, resp.text
    entries = resp.json()["entries"]
    for flt in index.filters:
        assert not any(flag in flt for flag in ("is_starred", "is_read", "is_bookmarked", "has_notes")), flt
    return sorted(ids.index(h["id"]) for h in entries["hits"]), entries["estimatedTotalHits"]


# What each query returns for each user, as positions in the fixture's entries.
EXPECTED = [
    ("is:starred", [0], [1]),
    ("is:bookmarked", [1], [2]),
    ("is:noted", [3], [4]),
    ("is:read", [2], [0, 3]),
    ("is:unread", [0, 1, 3, 4, 5], [1, 2, 4, 5]),
    ("NOT is:read", [0, 1, 3, 4, 5], [1, 2, 4, 5]),
    ("NOT is:unread", [2], [0, 3]),
    ("NOT is:starred", [1, 2, 3, 4, 5], [0, 2, 3, 4, 5]),
    ("NOT is:noted", [0, 1, 2, 4, 5], [0, 1, 2, 3, 5]),
    ("is:starred OR is:bookmarked", [0, 1], [1, 2]),
    ("is:noted OR is:starred", [0, 3], [1, 4]),
    ("is:starred is:unread", [0], [1]),
    ("is:bookmarked is:read", [], []),
    # Read state on one side of an OR is an ID clause, not the post-filter.
    ("is:read OR is:starred", [0, 2], [0, 1, 3]),
    ("is:unread OR is:bookmarked", [0, 1, 3, 4, 5], [1, 2, 4, 5]),
    ("is:read is:unread", [], []),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("query", "mine", "theirs"), EXPECTED, ids=[q for q, _, _ in EXPECTED])
async def test_each_user_sees_only_their_own_state(
    client: AsyncClient, auth_headers: dict, admin_headers: dict, state, query, mine, theirs
):
    assert await _search(client, auth_headers, state, query) == (mine, len(mine))
    assert await _search(client, admin_headers, state, query) == (theirs, len(theirs))


@pytest.mark.asyncio
async def test_hits_carry_the_viewers_state_not_the_index_copy(client: AsyncClient, auth_headers: dict, state):
    index = FakeIndex(state)
    with _use(index):
        resp = await client.post("/api/search/unified", json={"q": "is:starred", "limit": 50}, headers=auth_headers)
    (hit,) = resp.json()["entries"]["hits"]
    assert (hit["is_starred"], hit["is_read"], hit["is_bookmarked"]) == (True, False, False)


@pytest.mark.asyncio
async def test_hide_read_over_is_read_is_empty(client: AsyncClient, auth_headers: dict, state):
    assert await _search(client, auth_headers, state, "is:read", hide_read=True) == ([], 0)


@pytest.mark.asyncio
async def test_is_unread_matches_hide_read(client: AsyncClient, auth_headers: dict, state):
    by_operator = await _search(client, auth_headers, state, "viewer is:unread")
    by_toggle = await _search(client, auth_headers, state, "viewer", hide_read=True)
    assert by_operator == by_toggle == ([0, 1, 3, 4, 5], 5)


@pytest.mark.asyncio
async def test_read_state_pages_over_the_whole_match_set(client: AsyncClient, admin_headers: dict, state):
    """The read hits are e0 and e3; a one-row page must still find the second."""
    index = FakeIndex(state)
    with _use(index):
        resp = await client.post(
            "/api/search/unified", json={"q": "is:read", "limit": 1, "offset": 1}, headers=admin_headers
        )
    entries = resp.json()["entries"]
    assert [h["id"] for h in entries["hits"]] == [state[3]]
    assert entries["estimatedTotalHits"] == 2


@pytest.mark.asyncio
async def test_read_state_on_the_postgres_path(client: AsyncClient, auth_headers: dict, db_session, state):
    """`sort:radar` never reaches the index, so read state is a SQL condition."""
    for position, eid in enumerate(state):
        entry = await db_session.get(Entry, uuid.UUID(eid))
        entry.priority_score = 10 - position
        entry.priority_raw = 90 - position
    await db_session.flush()

    read, read_total = await _search(client, auth_headers, state, "sort:radar is:read")
    unread, unread_total = await _search(client, auth_headers, state, "sort:radar is:unread")
    assert (read, read_total) == ([2], 1)
    assert (unread, unread_total) == ([0, 1, 3, 4, 5], 5)


# ── The planner's resolution, without the endpoint ───────────────


async def _resolved(db, query: str, viewer) -> list[str]:
    plan = build_execution_plan(parse_query(query), viewer_id=viewer)
    await resolve_deferred_filters(db, plan)
    return plan.branches[0].filters


@pytest.mark.asyncio
async def test_resolution_writes_only_the_viewers_ids(db_session, test_user, admin_user, state):
    assert await _resolved(db_session, "is:starred", test_user.id) == [f"id IN ['{state[0]}']"]
    assert await _resolved(db_session, "is:starred", admin_user.id) == [f"id IN ['{state[1]}']"]
    assert await _resolved(db_session, "NOT is:noted", test_user.id) == [f"id NOT IN ['{state[3]}']"]
    assert await _resolved(db_session, "NOT is:noted", admin_user.id) == [f"id NOT IN ['{state[4]}']"]


@pytest.mark.asyncio
async def test_a_user_with_no_state_matches_nothing(db_session, state):
    stranger = uuid.uuid4()
    assert await _resolved(db_session, "is:starred", stranger) == ['id = "no-match"']
    assert await _resolved(db_session, "NOT is:starred", stranger) == ['NOT id = "no-match"']


@pytest.mark.asyncio
async def test_no_viewer_has_no_state(db_session, state):
    """Callers with no user (campaign intake) resolve to "nobody has state"."""
    for value in ("starred", "bookmarked", "noted", "read"):
        assert await _resolved(db_session, f"is:{value}", None) == ['id = "no-match"']
    assert await _resolved(db_session, "is:unread", None) == []


@pytest.mark.asyncio
async def test_past_the_cap_the_newest_are_kept(db_session, test_user, state, monkeypatch, caplog):
    # Star e1..e3 on top of e0 without tripping the (user, entry) unique key.
    for eid in state[1:4]:
        current = (
            await db_session.execute(
                select(UserEntryState).where(
                    UserEntryState.user_id == test_user.id, UserEntryState.entry_id == uuid.UUID(eid)
                )
            )
        ).scalar_one_or_none()
        if current is None:
            db_session.add(UserEntryState(user_id=test_user.id, entry_id=uuid.UUID(eid), is_starred=True))
        else:
            current.is_starred = True
    await db_session.flush()

    monkeypatch.setattr("app.search.query_planner.VIEWER_STATE_ID_CAP", 2)
    with caplog.at_level("WARNING", logger="app.search.query_planner"):
        filters = await _resolved(db_session, "is:starred", test_user.id)
    # e0 and e1 are the two most recently published of the four starred.
    assert filters == [f"id IN ['{state[0]}', '{state[1]}']"]
    assert "more than 2" in caplog.text


@pytest.mark.asyncio
async def test_filter_ids_by_read_state(db_session, test_user, admin_user, state):
    assert await filter_ids_by_read_state(db_session, test_user.id, state, keep_read=True) == [state[2]]
    assert await filter_ids_by_read_state(db_session, admin_user.id, state, keep_read=True) == [state[0], state[3]]
    assert await filter_ids_by_read_state(db_session, str(admin_user.id), state, keep_read=False) == [
        state[1],
        state[2],
        state[4],
        state[5],
    ]
    # No viewer: nothing is read.
    assert await filter_ids_by_read_state(db_session, None, state, keep_read=True) == []
    assert await filter_ids_by_read_state(db_session, None, state, keep_read=False) == state


# ── Other callers of the planner ─────────────────────────────────


@pytest.mark.asyncio
async def test_saved_search_counts_are_per_user(db_session, test_user, admin_user, state):
    """One scan shared between owners must not share their read marks or stars."""
    from app.api.saved_searches import _compute_counts_inline

    hit_lists: dict[str, list[str]] = {}
    results = {}
    with _use(FakeIndex(state)):
        for user in (test_user, admin_user):
            searches = [
                SavedSearch(id=uuid.uuid4(), created_by=user.id, name=name, query=name)
                for name in ("is:read", "is:unread", "is:starred")
            ]
            counts = await _compute_counts_inline(searches, user.id, db_session, hit_lists)
            results[user.id] = [counts[str(s.id)] for s in searches]

    assert results[test_user.id] == [
        {"unread": 0, "total": 1},
        {"unread": 5, "total": 5},
        {"unread": 1, "total": 1},
    ]
    assert results[admin_user.id] == [
        {"unread": 0, "total": 2},
        {"unread": 4, "total": 4},
        {"unread": 1, "total": 1},
    ]


@pytest.mark.asyncio
async def test_tool_search_is_per_user(db_session, test_user, admin_user, state):
    from app.tools.search import _run_search_plan

    async def run(user, query):
        with _use(FakeIndex(state)):
            _plan, result, _entities = await _run_search_plan(db_session, user.id, query, limit=50)
        return sorted(state.index(h["id"]) for h in result["hits"])

    assert await run(test_user, "is:starred") == [0]
    assert await run(admin_user, "is:starred") == [1]
    assert await run(test_user, "is:read") == [2]
    assert await run(admin_user, "is:read") == [0, 3]
    assert await run(admin_user, "is:unread") == [1, 2, 4, 5]
