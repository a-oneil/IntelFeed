# ruff: noqa: F811
"""The reading list endpoint: the reader's main list, with stories among the articles.

What matters here is what a story does to the list around it: where its row
lands, which articles it withholds (on every page, not just the loaded one),
what the row counts as new, and how the priority sort splits the ranked rows
from the rest without listing anything twice.
"""

from datetime import timedelta

import pytest

from app.models.entry_state import UserEntryState
from tests.test_priority_queue import (  # noqa: F401  (surfaced and subscribed_feed are fixtures)
    NOW,
    make_entry,
    make_thread,
    mark_read,
    subscribed_feed,
    surfaced,
    titles,
)

pytestmark = pytest.mark.asyncio

URL = "/api/entries/reading-list"


def hours_ago(n: float):
    return NOW - timedelta(hours=n)


async def set_last_seen(db_session, thread, when):
    thread.last_seen = when
    await db_session.flush()


async def walk(client, auth_headers, params: dict) -> tuple[list[dict], list[dict]]:
    """Every page of the list: (rows, page bodies)."""
    rows: list[dict] = []
    pages: list[dict] = []
    cursor = None
    for _ in range(20):
        query = {**params, **({"cursor": cursor} if cursor else {})}
        res = await client.get(URL, params=query, headers=auth_headers)
        assert res.status_code == 200, res.text
        body = res.json()
        pages.append(body)
        rows.extend(body["items"])
        cursor = body["next_cursor"]
        if not body["has_more"]:
            break
    return rows, pages


def row_titles(rows: list[dict]) -> list[str]:
    return titles({"items": rows})


class TestDateSorts:
    async def test_a_story_sits_where_its_newest_article_would(self, client, auth_headers, db_session, subscribed_feed):
        await make_entry(db_session, subscribed_feed, title="Newest", score=0.2, published=hours_ago(1))
        await make_entry(db_session, subscribed_feed, title="Oldest", score=0.2, published=hours_ago(9))
        a = await make_entry(db_session, subscribed_feed, title="Member A", score=0.2, published=hours_ago(5))
        b = await make_entry(db_session, subscribed_feed, title="Member B", score=0.2, published=hours_ago(20))
        story = await make_thread(db_session, title="Story", members=[a, b], source_count=2)
        await set_last_seen(db_session, story, hours_ago(5))
        await db_session.commit()

        body = (await client.get(URL, headers=auth_headers)).json()

        assert titles(body) == ["Newest", "Story", "Oldest"]
        assert [r["section"] for r in body["items"]] == [None, None, None]
        story_row = body["items"][1]
        assert sorted(story_row["absorbed_entry_ids"]) == sorted([str(a.id), str(b.id)])

        oldest_first = (await client.get(URL, params={"sort": "oldest"}, headers=auth_headers)).json()
        assert titles(oldest_first) == ["Oldest", "Story", "Newest"]

    async def test_a_storys_articles_are_withheld_on_every_page_and_it_is_listed_once(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        for i in range(5):
            await make_entry(db_session, subscribed_feed, title=f"Article {i}", score=0.2, published=hours_ago(i + 1))
        # The story's newest article is older than every loose article, and one member is newer than all of them.
        early = await make_entry(db_session, subscribed_feed, title="Member early", score=0.2, published=hours_ago(0.5))
        late = await make_entry(db_session, subscribed_feed, title="Member late", score=0.2, published=hours_ago(30))
        story = await make_thread(db_session, title="Old story", members=[early, late], source_count=2)
        await set_last_seen(db_session, story, hours_ago(30))
        await db_session.commit()

        rows, pages = await walk(client, auth_headers, {"limit": 2})

        assert len(pages) == 3
        assert row_titles(rows) == [*(f"Article {i}" for i in range(5)), "Old story"]
        # Six rows: five articles and the story. Its two articles are not counted.
        assert pages[0]["total"] == 6
        assert pages[1]["total"] is None

    async def test_unread_only_drops_a_story_whose_only_unread_article_is_a_re_report(
        self, client, auth_headers, db_session, test_user, subscribed_feed
    ):
        echo = await make_entry(db_session, subscribed_feed, title="Re-report", score=0.2, published=hours_ago(2))
        beat = await make_entry(db_session, subscribed_feed, title="Original", score=0.2, published=hours_ago(3))
        await make_thread(db_session, title="Read story", members=[echo, beat], source_count=2, echoes=1)
        await mark_read(db_session, test_user, beat)
        await make_entry(db_session, subscribed_feed, title="Loose", score=0.2, published=hours_ago(4))
        await db_session.commit()

        unread = (await client.get(URL, params={"unread_only": "true"}, headers=auth_headers)).json()
        # No story row, and the unread re-report does not come back as an article either.
        assert titles(unread) == ["Loose"]
        assert unread["total"] == 1

        everything = (await client.get(URL, headers=auth_headers)).json()
        assert titles(everything) == ["Read story", "Loose"]
        story = everything["items"][0]["thread"]
        assert story["unread_count"] == 1
        assert story["unread_beats"] == 0

    async def test_unread_beats_counts_unread_articles_that_are_not_re_reports(
        self, client, auth_headers, db_session, test_user, subscribed_feed
    ):
        echo = await make_entry(db_session, subscribed_feed, title="Re-report", score=0.2)
        read = await make_entry(db_session, subscribed_feed, title="Read beat", score=0.2)
        fresh = await make_entry(db_session, subscribed_feed, title="Fresh beat", score=0.2)
        await make_thread(db_session, title="Story", members=[echo, read, fresh], source_count=3, echoes=1)
        await mark_read(db_session, test_user, read)
        await db_session.commit()

        body = (await client.get(URL, params={"unread_only": "true"}, headers=auth_headers)).json()

        story = body["items"][0]["thread"]
        assert (story["unread_count"], story["unread_beats"]) == (2, 1)

    async def test_a_story_shows_a_score_only_when_its_best_article_clears_the_threshold(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        quiet = await make_entry(db_session, subscribed_feed, title="Quiet", score=0.4, published=hours_ago(1))
        await make_thread(db_session, title="Quiet story", members=[quiet], source_count=1)
        loud = await make_entry(db_session, subscribed_feed, title="Loud", score=6.0, published=hours_ago(2))
        await make_thread(db_session, title="Loud story", members=[loud], source_count=1)
        await db_session.commit()

        body = (await client.get(URL, headers=auth_headers)).json()

        scores = {row["thread"]["title"]: row["score"] for row in body["items"]}
        assert scores == {"Quiet story": None, "Loud story": 6.0}

    async def test_a_cleared_story_gives_its_articles_back(self, client, auth_headers, db_session, subscribed_feed):
        member = await make_entry(db_session, subscribed_feed, title="Member", score=0.2)
        story = await make_thread(db_session, title="Story", members=[member], source_count=1)
        await db_session.commit()

        body = (await client.get(URL, params={"exclude_thread_ids": str(story.id)}, headers=auth_headers)).json()

        assert titles(body) == ["Member"]


async def set_words(db_session, entry, words: int):
    entry.word_count = words
    await db_session.flush()
    return entry


class TestTitleAndReadTimeSorts:
    async def test_a_story_sorts_by_its_own_title(self, client, auth_headers, db_session, subscribed_feed):
        for title in ("Alpha", "Delta", "Zulu"):
            await make_entry(db_session, subscribed_feed, title=title, score=0.2)
        # Its article's title would sort first; the story's own title is what counts.
        member = await make_entry(db_session, subscribed_feed, title="Aardvark", score=0.2)
        await make_thread(db_session, title="Mike", members=[member], source_count=1)
        await db_session.commit()

        ascending = (await client.get(URL, params={"sort": "title_asc"}, headers=auth_headers)).json()
        assert titles(ascending) == ["Alpha", "Delta", "Mike", "Zulu"]
        assert ascending["total"] == 4

        descending = (await client.get(URL, params={"sort": "title_desc"}, headers=auth_headers)).json()
        assert titles(descending) == ["Zulu", "Mike", "Delta", "Alpha"]

    async def test_title_pages_place_each_story_once_and_keep_its_articles_out(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        for title in ("B", "D", "F", "H", "J"):
            await make_entry(db_session, subscribed_feed, title=title, score=0.2)
        for story_title in ("A story", "E story", "Z story"):
            member = await make_entry(db_session, subscribed_feed, title=f"C member of {story_title}", score=0.2)
            await make_thread(db_session, title=story_title, members=[member], source_count=1)
        await db_session.commit()

        for sort, expected in (
            ("title_asc", ["A story", "B", "D", "E story", "F", "H", "J", "Z story"]),
            ("title_desc", ["Z story", "J", "H", "F", "E story", "D", "B", "A story"]),
        ):
            rows, pages = await walk(client, auth_headers, {"sort": sort, "limit": 2})
            assert row_titles(rows) == expected, sort
            assert pages[0]["total"] == 8
            assert len(pages) == 3

    async def test_a_story_sorts_by_the_reading_time_of_all_its_articles(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        await set_words(db_session, await make_entry(db_session, subscribed_feed, title="Short", score=0.2), 200)
        await set_words(db_session, await make_entry(db_session, subscribed_feed, title="Medium", score=0.2), 1000)
        await set_words(db_session, await make_entry(db_session, subscribed_feed, title="Long", score=0.2), 3000)
        a = await set_words(db_session, await make_entry(db_session, subscribed_feed, title="Member A", score=0.2), 900)
        b = await set_words(db_session, await make_entry(db_session, subscribed_feed, title="Member B", score=0.2), 900)
        await make_thread(db_session, title="Story", members=[a, b], source_count=2)
        await db_session.commit()

        shortest, pages = await walk(client, auth_headers, {"sort": "shortest", "limit": 2})
        assert row_titles(shortest) == ["Short", "Medium", "Story", "Long"]
        assert pages[0]["total"] == 4
        story = next(r["thread"] for r in shortest if r["kind"] == "thread")
        assert story["word_count"] == 1800

        longest, _ = await walk(client, auth_headers, {"sort": "longest", "limit": 2})
        assert row_titles(longest) == ["Long", "Story", "Medium", "Short"]

    async def test_unread_only_follows_the_re_report_rule_under_any_sort(
        self, client, auth_headers, db_session, test_user, subscribed_feed
    ):
        echo = await make_entry(db_session, subscribed_feed, title="Re-report", score=0.2)
        beat = await make_entry(db_session, subscribed_feed, title="Original", score=0.2)
        await make_thread(db_session, title="Read story", members=[echo, beat], source_count=2, echoes=1)
        await mark_read(db_session, test_user, beat)
        await make_entry(db_session, subscribed_feed, title="Loose", score=0.2)
        await db_session.commit()

        for sort in ("title_asc", "longest"):
            body = (await client.get(URL, params={"sort": sort, "unread_only": "true"}, headers=auth_headers)).json()
            assert titles(body) == ["Loose"], sort


def on_day(days_ago: int, hour: int):
    """A time on a past UTC day, so a test's rows fall on the days it means whatever the clock says."""
    midnight = NOW.replace(hour=0, minute=0, second=0, microsecond=0)
    return midnight - timedelta(days=days_ago) + timedelta(hours=hour)


def day_key(days_ago: int) -> str:
    return on_day(days_ago, 0).date().isoformat()


async def story(db_session, title: str, members, when):
    thread = await make_thread(db_session, title=title, members=members, source_count=len(members))
    await set_last_seen(db_session, thread, when)
    return thread


def shape(rows: list[dict]) -> list[tuple[str, str]]:
    return [(r["section"], (r["thread"] or r["entry"])["title"]) for r in rows]


class TestPrioritySort:
    async def test_each_day_lists_its_ranked_rows_by_score_then_its_lower_rows_by_date(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        feed = subscribed_feed
        # Yesterday: two ranked, two lower. The day before: one of each.
        await make_entry(db_session, feed, title="Y surfaced", score=3.0, published=on_day(1, 20))
        await make_entry(db_session, feed, title="Y loud", score=9.0, published=on_day(1, 6))
        await make_entry(db_session, feed, title="Y quiet early", score=0.4, published=on_day(1, 2))
        await make_entry(db_session, feed, title="Y quiet late", score=0.0, published=on_day(1, 22))
        await make_entry(db_session, feed, title="B loud", score=9.5, published=on_day(2, 12))
        await make_entry(db_session, feed, title="B quiet", score=0.1, published=on_day(2, 13))
        await db_session.commit()

        rows, pages = await walk(client, auth_headers, {"sort": "priority", "limit": 50})

        assert shape(rows) == [
            ("ranked", "Y loud"),
            ("ranked", "Y surfaced"),
            ("rest", "Y quiet late"),
            ("rest", "Y quiet early"),
            ("ranked", "B loud"),
            ("rest", "B quiet"),
        ]
        # A lower row shows no score; a ranked one does.
        assert [r["score"] is None for r in rows] == [False, False, True, True, False, True]
        assert pages[0]["days"] == [
            {"day": day_key(1), "ranked": 2, "lower": 2, "total": 4},
            {"day": day_key(2), "ranked": 1, "lower": 1, "total": 2},
        ]

    async def test_a_story_is_in_the_part_its_best_article_earns_on_the_day_of_its_newest(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        feed = subscribed_feed
        await make_entry(db_session, feed, title="Loud", score=9.0, published=on_day(1, 10))
        await make_entry(db_session, feed, title="Quiet late", score=0.1, published=on_day(1, 20))
        await make_entry(db_session, feed, title="Quiet early", score=0.1, published=on_day(1, 3))
        strong = await make_entry(db_session, feed, title="Strong member", score=6.0, published=on_day(1, 9))
        await story(db_session, "Ranked story", [strong], on_day(1, 9))
        # Its older article is from the day before; the story files under its newest.
        weak = await make_entry(db_session, feed, title="Weak member", score=0.3, published=on_day(1, 12))
        older = await make_entry(db_session, feed, title="Older member", score=0.2, published=on_day(2, 12))
        await story(db_session, "Lower story", [weak, older], on_day(1, 12))
        await make_entry(db_session, feed, title="Day before", score=0.1, published=on_day(2, 5))
        await db_session.commit()

        rows, pages = await walk(client, auth_headers, {"sort": "priority", "limit": 50})

        assert shape(rows) == [
            ("ranked", "Loud"),
            ("ranked", "Ranked story"),
            ("rest", "Quiet late"),
            ("rest", "Lower story"),
            ("rest", "Quiet early"),
            ("rest", "Day before"),
        ]
        lower = rows[3]
        assert lower["score"] is None
        assert sorted(lower["absorbed_entry_ids"]) == sorted([str(weak.id), str(older.id)])
        # Folded articles are counted on neither day.
        assert pages[0]["days"] == [
            {"day": day_key(1), "ranked": 2, "lower": 3, "total": 5},
            {"day": day_key(2), "ranked": 0, "lower": 1, "total": 1},
        ]

    async def test_hide_read_never_changes_which_part_a_story_is_in(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        weak = await make_entry(db_session, subscribed_feed, title="Weak member", score=0.3, published=on_day(1, 4))
        await story(db_session, "Lower story", [weak], on_day(1, 4))
        strong = await make_entry(db_session, subscribed_feed, title="Strong member", score=6.0, published=on_day(1, 5))
        await story(db_session, "Ranked story", [strong], on_day(1, 5))
        await db_session.commit()

        for unread_only in ("true", "false"):
            rows, _ = await walk(client, auth_headers, {"sort": "priority", "unread_only": unread_only})
            assert shape(rows) == [("ranked", "Ranked story"), ("rest", "Lower story")], unread_only

    async def test_paging_walks_days_and_parts_without_repeats_or_empty_pages(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        feed = subscribed_feed
        expected: list[tuple[str, str]] = []
        for d in (1, 2):
            for i in range(3):
                await make_entry(db_session, feed, title=f"D{d} ranked {i}", score=9.0 - i, published=on_day(d, 1 + i))
                expected.append(("ranked", f"D{d} ranked {i}"))
            for i in range(5):
                await make_entry(db_session, feed, title=f"D{d} lower {i}", score=0.1, published=on_day(d, 20 - i))
                expected.append(("rest", f"D{d} lower {i}"))
            member = await make_entry(db_session, feed, title=f"D{d} member", score=0.2, published=on_day(d, 0))
            await story(db_session, f"D{d} lower story", [member], on_day(d, 0))
            expected.append(("rest", f"D{d} lower story"))
        await db_session.commit()

        rows, pages = await walk(client, auth_headers, {"sort": "priority", "limit": 2})

        assert shape(rows) == expected
        assert all(page["items"] for page in pages)
        # Each day is described once, on the page it starts, with its whole size.
        described = [d for page in pages for d in page["days"]]
        assert described == [
            {"day": day_key(1), "ranked": 3, "lower": 6, "total": 9},
            {"day": day_key(2), "ranked": 3, "lower": 6, "total": 9},
        ]

    async def test_unread_only_applies_to_both_parts(
        self, client, auth_headers, db_session, test_user, subscribed_feed
    ):
        feed = subscribed_feed
        read_ranked = await make_entry(db_session, feed, title="Read ranked", score=8.0, published=on_day(1, 1))
        await make_entry(db_session, feed, title="Unread ranked", score=7.0, published=on_day(1, 2))
        read_rest = await make_entry(db_session, feed, title="Read rest", score=0.1, published=on_day(1, 3))
        await make_entry(db_session, feed, title="Unread rest", score=0.1, published=on_day(1, 4))
        await mark_read(db_session, test_user, read_ranked)
        await mark_read(db_session, test_user, read_rest)
        await db_session.commit()

        rows, pages = await walk(client, auth_headers, {"sort": "priority", "unread_only": "true"})

        assert shape(rows) == [("ranked", "Unread ranked"), ("rest", "Unread rest")]
        assert pages[0]["days"] == [{"day": day_key(1), "ranked": 1, "lower": 1, "total": 2}]

    async def test_days_follow_the_time_zone_asked_for(self, client, auth_headers, db_session, subscribed_feed):
        # 01:00 UTC two days ago is still the evening of three days ago in New York.
        await make_entry(db_session, subscribed_feed, title="Late evening", score=0.1, published=on_day(2, 1))
        await make_entry(db_session, subscribed_feed, title="Next noon", score=0.1, published=on_day(2, 17))
        await db_session.commit()

        utc = (await client.get(URL, params={"sort": "priority", "tz": "UTC"}, headers=auth_headers)).json()
        assert [d["total"] for d in utc["days"]] == [2]
        ny = (await client.get(URL, params={"sort": "priority", "tz": "America/New_York"}, headers=auth_headers)).json()
        assert [d["total"] for d in ny["days"]] == [1, 1]

    async def test_rows_with_no_date_come_last(self, client, auth_headers, db_session, subscribed_feed):
        await make_entry(db_session, subscribed_feed, title="Dated", score=0.1, published=on_day(1, 1))
        undated = await make_entry(db_session, subscribed_feed, title="Undated", score=9.0)
        undated.published_at = None
        await db_session.flush()
        await db_session.commit()

        rows, pages = await walk(client, auth_headers, {"sort": "priority"})

        assert shape(rows) == [("rest", "Dated"), ("ranked", "Undated")]
        assert pages[0]["days"][-1] == {"day": None, "ranked": 1, "lower": 0, "total": 1}

    async def test_every_row_is_ranked_when_the_engine_is_not_surfacing(
        self, client, auth_headers, db_session, subscribed_feed, monkeypatch
    ):
        from app.config import settings as env_settings

        monkeypatch.setattr(env_settings, "signal_engine_surface", False)
        await make_entry(db_session, subscribed_feed, title="Loud", score=9.0, published=on_day(1, 1))
        await make_entry(db_session, subscribed_feed, title="Quiet", score=0.1, published=on_day(1, 2))
        await db_session.commit()

        rows, pages = await walk(client, auth_headers, {"sort": "priority"})

        # No threshold, so no day has a lower-priority part.
        assert shape(rows) == [("ranked", "Loud"), ("ranked", "Quiet")]
        assert pages[0]["days"] == [{"day": day_key(1), "ranked": 2, "lower": 0, "total": 2}]

    async def test_the_unread_count_can_follow_the_same_rule(self, client, auth_headers, db_session, subscribed_feed):
        await make_entry(db_session, subscribed_feed, title="Loud", score=9.0)
        weak = await make_entry(db_session, subscribed_feed, title="Weak member", score=0.3)
        await make_thread(db_session, title="Lower story", members=[weak], source_count=1)
        strong = await make_entry(db_session, subscribed_feed, title="Strong member", score=6.0)
        await make_thread(db_session, title="Ranked story", members=[strong], source_count=1)
        await db_session.commit()

        url = "/api/entries/priority-unread-count"
        assert (await client.get(url, headers=auth_headers)).json() == {"unread_count": 3}
        ranked = await client.get(url, params={"ranked_only": "true"}, headers=auth_headers)
        assert ranked.json() == {"unread_count": 2}


class TestPriorityFloor:
    """The reader's own cut-off for what counts as priority. The system threshold in these tests is 1.5."""

    async def seed(self, db_session, feed):
        await make_entry(db_session, feed, title="Nine", score=9.0, published=on_day(1, 9))
        await make_entry(db_session, feed, title="Three", score=3.0, published=on_day(1, 8))
        await make_entry(db_session, feed, title="One", score=1.0, published=on_day(1, 7))
        unscored = await make_entry(db_session, feed, title="Unscored", score=0.0, published=on_day(1, 6))
        unscored.priority_score = None
        unscored.priority_raw = None
        member = await make_entry(db_session, feed, title="Member", score=2.5, published=on_day(1, 5))
        await story(db_session, "Story under three", [member], on_day(1, 5))
        await db_session.flush()
        await db_session.commit()

    def scored(self, body: dict) -> list[str]:
        return [(r["thread"] or r["entry"])["title"] for r in body["items"] if r["score"] is not None]

    async def test_it_decides_which_rows_show_a_score(self, client, auth_headers, db_session, subscribed_feed):
        await self.seed(db_session, subscribed_feed)

        automatic = (await client.get(URL, headers=auth_headers)).json()
        assert self.scored(automatic) == ["Nine", "Three", "Story under three"]

        high = (await client.get(URL, params={"priority_floor": 5}, headers=auth_headers)).json()
        assert self.scored(high) == ["Nine"]

        # At zero every row with a stored score is priority; a row with none still is not.
        zero = (await client.get(URL, params={"priority_floor": 0}, headers=auth_headers)).json()
        assert self.scored(zero) == ["Nine", "Three", "One", "Story under three"]
        # The response still reports the system's threshold.
        assert zero["radar_threshold"] == 1.5

    async def test_it_decides_the_two_parts_of_a_day_and_their_counts(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        await self.seed(db_session, subscribed_feed)

        async def parts(floor):
            params = {"sort": "priority"} | ({} if floor is None else {"priority_floor": floor})
            body = (await client.get(URL, params=params, headers=auth_headers)).json()
            return shape(body["items"]), body["days"][0]

        rows, day = await parts(None)
        assert rows == [
            ("ranked", "Nine"),
            ("ranked", "Three"),
            ("ranked", "Story under three"),
            ("rest", "One"),
            ("rest", "Unscored"),
        ]
        assert (day["ranked"], day["lower"]) == (3, 2)

        rows, day = await parts(5)
        assert rows == [
            ("ranked", "Nine"),
            ("rest", "Three"),
            ("rest", "One"),
            ("rest", "Unscored"),
            ("rest", "Story under three"),
        ]
        assert (day["ranked"], day["lower"]) == (1, 4)

        rows, day = await parts(0)
        assert rows == [
            ("ranked", "Nine"),
            ("ranked", "Three"),
            ("ranked", "Story under three"),
            ("ranked", "One"),
            ("rest", "Unscored"),
        ]
        assert (day["ranked"], day["lower"]) == (4, 1)

    async def test_a_ranked_row_always_shows_a_score_and_a_lower_row_never_does(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        await self.seed(db_session, subscribed_feed)
        for floor in (0, 2, 5, 10):
            body = (
                await client.get(URL, params={"sort": "priority", "priority_floor": floor}, headers=auth_headers)
            ).json()
            for row in body["items"]:
                assert (row["score"] is not None) == (row["section"] == "ranked"), (floor, row["section"])

    async def test_the_unread_count_follows_it(self, client, auth_headers, db_session, subscribed_feed):
        await self.seed(db_session, subscribed_feed)
        url = "/api/entries/priority-unread-count"

        async def count(**params):
            return (await client.get(url, params={"ranked_only": "true", **params}, headers=auth_headers)).json()[
                "unread_count"
            ]

        assert await count() == 3
        assert await count(priority_floor=5) == 1
        assert await count(priority_floor=0) == 4

    async def test_it_is_out_of_range_above_ten_or_below_zero(self, client, auth_headers):
        for bad in (-1, 10.5):
            res = await client.get(URL, params={"priority_floor": bad}, headers=auth_headers)
            assert res.status_code in (400, 422), bad

    async def test_nothing_else_changes(self, client, auth_headers, db_session, subscribed_feed):
        await self.seed(db_session, subscribed_feed)
        await client.get(URL, params={"priority_floor": 0}, headers=auth_headers)

        entries = (await client.get("/api/entries", headers=auth_headers)).json()
        assert [e["title"] for e in entries["items"] if e["priority_score"] is not None] == ["Nine", "Three", "Member"]
        queue = (await client.get("/api/entries/priority-queue", headers=auth_headers)).json()
        assert queue["radar_threshold"] == 1.5
        assert "One" not in [(r["thread"] or r["entry"])["title"] for r in queue["items"]]

    async def test_it_does_nothing_when_the_engine_is_not_surfacing(
        self, client, auth_headers, db_session, subscribed_feed, monkeypatch
    ):
        from app.config import settings as env_settings

        monkeypatch.setattr(env_settings, "signal_engine_surface", False)
        await self.seed(db_session, subscribed_feed)

        body = (await client.get(URL, params={"priority_floor": 0}, headers=auth_headers)).json()

        assert self.scored(body) == []
        assert body["radar_threshold"] is None


class TestCursor:
    async def test_a_cursor_from_another_sort_is_rejected(self, client, auth_headers, db_session, subscribed_feed):
        for i in range(3):
            await make_entry(db_session, subscribed_feed, title=f"Article {i}", score=0.2, published=hours_ago(i + 1))
        await db_session.commit()

        first = (await client.get(URL, params={"limit": 1}, headers=auth_headers)).json()
        res = await client.get(URL, params={"sort": "priority", "cursor": first["next_cursor"]}, headers=auth_headers)

        assert res.status_code == 400


async def test_the_dashboard_widget_still_gets_the_plain_count(db_session, test_user, subscribed_feed):
    """The overview widget calls the count function directly, with neither parameter."""
    from app.api.entries import priority_unread_count

    await make_entry(db_session, subscribed_feed, title="Loud", score=9.0)
    weak = await make_entry(db_session, subscribed_feed, title="Weak member", score=0.3)
    await make_thread(db_session, title="Lower story", members=[weak], source_count=1)
    await db_session.commit()

    # Every open story with something unread counts, as before either parameter existed.
    assert await priority_unread_count(user=test_user, db=db_session) == {"unread_count": 2}


class TestReaderFollowsThePriorityFloor:
    """GET /entries/{id} takes the same cut-off, so an article shows the score its list row showed."""

    async def article(self, db_session, feed, *, title: str, score: float):
        from app.models.entry_signal import EntrySignal

        entry = await make_entry(db_session, feed, title=title, score=score, published=on_day(1, 9))
        db_session.add(
            EntrySignal(entry_id=entry.id, signal_type="novel_entity", score=score, explanation=f"why {title}")
        )
        await db_session.flush()
        return entry

    async def detail(self, client, auth_headers, entry, floor=None) -> dict:
        params = {} if floor is None else {"priority_floor": floor}
        res = await client.get(f"/api/entries/{entry.id}", params=params, headers=auth_headers)
        assert res.status_code == 200, res.text
        return res.json()

    async def test_the_score_chips_and_reasons_follow_the_cut_off(
        self, client, auth_headers, db_session, subscribed_feed
    ):
        three = await self.article(db_session, subscribed_feed, title="Three", score=3.0)
        one = await self.article(db_session, subscribed_feed, title="One", score=1.0)
        await db_session.commit()

        # Automatic (system threshold 1.5): Three is scored, One is not.
        auto_three = await self.detail(client, auth_headers, three)
        assert auto_three["priority_score"] == 3.0
        assert [s["explanation"] for s in auto_three["top_signals"]] == ["why Three"]
        assert auto_three["priority_signals"]
        auto_one = await self.detail(client, auth_headers, one)
        assert (auto_one["priority_score"], auto_one["top_signals"], auto_one["priority_signals"]) == (None, [], [])

        # A cut-off above it takes Three's score, chips and reasons away.
        high = await self.detail(client, auth_headers, three, floor=5)
        assert (high["priority_score"], high["top_signals"], high["priority_signals"]) == (None, [], [])

        # A cut-off under it gives One what Three had.
        low = await self.detail(client, auth_headers, one, floor=0)
        assert low["priority_score"] == 1.0
        assert [s["explanation"] for s in low["top_signals"]] == ["why One"]
        assert low["priority_signals"]

    async def test_the_article_agrees_with_its_row_in_the_list(self, client, auth_headers, db_session, subscribed_feed):
        entries = [
            await self.article(db_session, subscribed_feed, title=f"Scored {score}", score=score)
            for score in (9.0, 6.0, 3.0, 1.0)
        ]
        await db_session.commit()

        for floor in (None, 0, 2, 5, 10):
            params = {} if floor is None else {"priority_floor": floor}
            rows = (await client.get(URL, params=params, headers=auth_headers)).json()["items"]
            in_list = {r["entry"]["id"]: r["entry"]["priority_score"] for r in rows}
            for entry in entries:
                opened = await self.detail(client, auth_headers, entry, floor)
                assert opened["priority_score"] == in_list[str(entry.id)], (floor, entry.title)

    async def test_out_of_range_is_refused_and_surfacing_off_ignores_it(
        self, client, auth_headers, db_session, subscribed_feed, monkeypatch
    ):
        entry = await self.article(db_session, subscribed_feed, title="Three", score=3.0)
        await db_session.commit()

        res = await client.get(f"/api/entries/{entry.id}", params={"priority_floor": 11}, headers=auth_headers)
        assert res.status_code in (400, 422)

        from app.config import settings as env_settings

        monkeypatch.setattr(env_settings, "signal_engine_surface", False)
        off = await self.detail(client, auth_headers, entry, floor=0)
        assert (off["priority_score"], off["top_signals"]) == (None, [])


async def test_a_forged_priority_cursor_is_a_400(client, auth_headers):
    import base64
    import json

    cursor = base64.b64encode(json.dumps({"sort": "priority", "day": "x", "part": "ranked"}).encode()).decode()
    res = await client.get(URL, params={"sort": "priority", "cursor": cursor}, headers=auth_headers)
    assert res.status_code == 400


@pytest.mark.parametrize(
    "state",
    [
        {"sort": "newest", "thread": "gone", "threads_done": "a"},
        {"sort": "priority", "day": "undated", "part": "ranked", "inner": {"thread": "gone", "threads_done": "a"}},
    ],
)
async def test_a_forged_story_count_in_the_cursor_is_a_400(client, auth_headers, state):
    import base64
    import json

    cursor = base64.b64encode(json.dumps(state).encode()).decode()
    res = await client.get(URL, params={"sort": state["sort"], "cursor": cursor}, headers=auth_headers)
    assert res.status_code == 400


class TestUnreadRows:
    """The unread counts agree with the unread list, row for row."""

    async def counts(self, client, auth_headers) -> dict:
        res = await client.get("/api/entries/unread-rows", params={"tz": "UTC"}, headers=auth_headers)
        assert res.status_code == 200, res.text
        body = res.json()
        listed = (await client.get(URL, params={"unread_only": "true"}, headers=auth_headers)).json()
        assert body["total"] == listed["total"] == len(listed["items"])
        return body

    async def test_a_story_is_one_row_on_the_day_of_its_newest_article(
        self, client, auth_headers, db_session, test_user, subscribed_feed
    ):
        # The story's newest article is read; the unread one is from two days before.
        newest = await make_entry(db_session, subscribed_feed, title="Newest", score=0.2, published=on_day(1, 9))
        older = await make_entry(db_session, subscribed_feed, title="Older", score=0.2, published=on_day(3, 9))
        await mark_read(db_session, test_user, newest)
        await story(db_session, "Story", [newest, older], on_day(1, 9))
        await make_entry(db_session, subscribed_feed, title="Loose", score=0.2, published=on_day(1, 8))
        await db_session.commit()

        assert await self.counts(client, auth_headers) == {"total": 2, "days": {day_key(1): 2}}

        window = {"since": on_day(1, 0).isoformat(), "before": on_day(0, 0).isoformat()}
        res = await client.post(
            "/api/entries/mark-all-read", json={**window, "include_stories": True}, headers=auth_headers
        )
        assert res.json()["marked"] == 2
        assert await self.counts(client, auth_headers) == {"total": 0, "days": {}}

    async def test_what_the_unread_list_leaves_out_is_not_counted(
        self, client, auth_headers, db_session, test_user, subscribed_feed
    ):
        await make_entry(db_session, subscribed_feed, title="Arrived old", score=0.2, published=on_day(400, 9))
        hidden = await make_entry(db_session, subscribed_feed, title="Hidden", score=0.2, published=on_day(1, 9))
        db_session.add(UserEntryState(user_id=test_user.id, entry_id=hidden.id, is_read=False, is_hidden=True))
        echo = await make_entry(db_session, subscribed_feed, title="Re-report", score=0.2, published=on_day(1, 9))
        beat = await make_entry(db_session, subscribed_feed, title="Original", score=0.2, published=on_day(1, 8))
        await mark_read(db_session, test_user, beat)
        await make_thread(db_session, title="Read story", members=[echo, beat], source_count=2, echoes=1)
        await db_session.commit()

        assert await self.counts(client, auth_headers) == {"total": 0, "days": {}}

        # The feed's own number leaves out the old and hidden ones; the re-report is an article there.
        from app.api.entries import _invalidate_unread_cache

        await _invalidate_unread_cache(test_user.id)
        feeds = (await client.get("/api/feeds", headers=auth_headers)).json()["items"]
        assert [f["unread_count"] for f in feeds if f["id"] == str(subscribed_feed.id)] == [1]

    async def test_a_future_dated_article_counts_under_today(self, client, auth_headers, db_session, subscribed_feed):
        await make_entry(db_session, subscribed_feed, title="Future", score=0.2, published=NOW + timedelta(days=3))
        await db_session.commit()

        assert (await self.counts(client, auth_headers))["total"] == 1

    async def test_an_unknown_time_zone_is_a_400(self, client, auth_headers):
        res = await client.get("/api/entries/unread-rows", params={"tz": "Mars/Base"}, headers=auth_headers)
        assert res.status_code == 400
