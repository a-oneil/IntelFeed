"""Story threads: what gets folded into one story, and what deliberately does not.

The thresholds here are the ones tuned against the live corpus (see
app/intelligence/story_threads.py) — every test that hardcodes a cosine builds
its vectors to sit a known distance apart rather than asserting on a magic
number, so a threshold change fails the test that owns it rather than all of them.
"""

import json
import math
import uuid
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import text

from app.intelligence.story_threads import (
    ENTITY_REQUIRED_ABOVE,
    SAME_SOURCE_LIMIT,
    SEED_FANOUT,
    _candidate_entries,
    ambient_entities,
    assign_entries,
    awaiting_thread_check,
    merge_overlapping,
    prune_threads,
    refresh_thread,
    similar_entries,
    slugify,
    thread_title,
)
from app.models.entry import Entry
from app.models.feed import Feed
from app.models.threat_actor import EntryThreatActor, ThreatActor
from app.models.vector_types import to_literal
from app.services import embeddings, thread_narrative
from app.services.embeddings import build_text
from app.services.thread_narrative import (
    MAX_PROMPT_ENTRIES,
    _ai_beats,
    clean_body,
    ensure_spine,
    heuristic_beats,
    prompt_members,
)

NOW = datetime.now(UTC)
DIM = 768


def unit(*, similarity: float, axis: int = 1) -> list[float]:
    """A 768-d unit vector whose cosine to e1 is exactly ``similarity``.

    Each vector leans into its own axis, so two of them made with similarities
    s1 and s2 (on different axes) sit at s1*s2 to each other. That makes every
    pairwise distance in these tests something the test states outright rather
    than an accident, which matters because the feature is a set of thresholds.
    """
    vec = [0.0] * DIM
    vec[0] = similarity
    vec[axis] = math.sqrt(max(0.0, 1.0 - similarity * similarity))
    return vec


@pytest_asyncio.fixture
async def feeds(db_session) -> list[Feed]:
    rows = [Feed(title=f"Outlet {i}", url=f"https://outlet{i}.example/feed", feed_type="rss") for i in range(4)]
    db_session.addAll = None  # guard against accidental bulk helper use
    for row in rows:
        db_session.add(row)
    await db_session.flush()
    return rows


async def make_entry(
    db_session,
    feed: Feed,
    *,
    title: str,
    similarity_to_base: float = 1.0,
    axis: int = 1,
    published: datetime | None = None,
    body: str = "x" * 800,
    host: str | None = None,
) -> Entry:
    entry = Entry(
        feed_id=feed.id,
        title=title,
        guid=f"guid-{uuid.uuid4()}",
        url=f"https://{host or f'outlet-{uuid.uuid4().hex[:6]}.example'}/{uuid.uuid4()}",
        content_text=body,
        summary=title,
        published_at=published or NOW,
    )
    db_session.add(entry)
    await db_session.flush()
    await db_session.execute(
        text(
            "INSERT INTO entry_embeddings (entry_id, embedding, model, content_hash) "
            "VALUES (:e, (:v)::halfvec, 'test', :h)"
        ),
        {
            "e": entry.id,
            "v": to_literal(unit(similarity=similarity_to_base, axis=axis)),
            "h": uuid.uuid4().hex,
        },
    )
    return entry


async def thread_rows(db_session) -> list[dict]:
    rows = await db_session.execute(
        text("SELECT id, title, entry_count, source_count, echo_count FROM story_threads ORDER BY entry_count DESC")
    )
    return [dict(r) for r in rows.mappings().all()]


class TestSeeding:
    async def test_three_articles_from_three_outlets_become_a_thread(self, db_session, feeds):
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )

        stats = await assign_entries(db_session, limit=50)

        assert stats["seeded"] == 1
        rows = await thread_rows(db_session)
        assert len(rows) == 1
        assert rows[0]["entry_count"] == 3
        assert rows[0]["source_count"] == 3

    async def test_one_outlet_publishing_three_times_is_not_a_thread(self, db_session, feeds):
        """One publisher's near-identical series clears every similarity bar but is still one outlet."""
        for i in range(4):
            await make_entry(
                db_session,
                feeds[0],
                title=f"Advisory {i}: package update",
                similarity_to_base=1.0 if i == 0 else 0.95,
                axis=i + 1,
                host="advisories.example",
            )

        stats = await assign_entries(db_session, limit=50)

        assert stats["seeded"] == 0
        assert await thread_rows(db_session) == []

    async def test_unrelated_articles_do_not_thread(self, db_session, feeds):
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Unrelated story {i}",
                similarity_to_base=1.0 if i == 0 else 0.5,  # nowhere near the bar
                axis=i + 1,
                host=f"outlet{i}.example",
            )

        stats = await assign_entries(db_session, limit=50)

        assert stats["seeded"] == 0

    async def test_bulletin_rows_are_never_threaded(self, db_session, feeds):
        """An entry whose body is below the length floor is a bulletin row, not an article, and is never considered."""
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"kubernetes: CVSS (Max): 9.{i}",
                similarity_to_base=1.0 if i == 0 else 0.99,
                axis=i + 1,
                body="CVSS (Max): 9.8",
                host=f"outlet{i}.example",
            )

        stats = await assign_entries(db_session, limit=50)

        assert stats["considered"] == 0
        assert stats["seeded"] == 0


class TestJoiningAndEchoes:
    async def test_later_article_joins_the_story_it_continues(self, db_session, feeds):
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)

        # A follow-up two days later: close to the story, not a copy of it, and
        # sharing the actor — which is what earns it the lower join bar.
        actor = ThreatActor(name="Qilin")
        db_session.add(actor)
        await db_session.flush()
        for entry_id in (await db_session.execute(text("SELECT entry_id FROM story_thread_entries"))).scalars().all():
            db_session.add(EntryThreatActor(entry_id=entry_id, threat_actor_id=actor.id))
        follow_up = await make_entry(
            db_session,
            feeds[3],
            title="Qilin hospital attack: NHS confirms data theft",
            similarity_to_base=0.87,
            axis=6,
            published=NOW + timedelta(days=2),
            host="outlet3.example",
        )
        db_session.add(EntryThreatActor(entry_id=follow_up.id, threat_actor_id=actor.id))
        await db_session.flush()
        await refresh_thread(db_session, (await db_session.execute(text("SELECT id FROM story_threads"))).scalar_one())
        stats = await assign_entries(db_session, limit=50)

        assert stats["joined"] == 1
        rows = await thread_rows(db_session)
        assert rows[0]["entry_count"] == 4

    async def test_a_story_that_pauses_six_days_continues(self, db_session, feeds):
        """GhostAction's second wave arrived 5.2 days after its first and seeded a sibling."""
        actor = ThreatActor(name="GhostAction")
        db_session.add(actor)
        await db_session.flush()
        for i in range(3):
            entry = await make_entry(
                db_session,
                feeds[i],
                title=f"GhostAction worm hits GitHub {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                published=NOW - timedelta(days=6, hours=2),
                host=f"outlet{i}.example",
            )
            db_session.add(EntryThreatActor(entry_id=entry.id, threat_actor_id=actor.id))
        await db_session.flush()
        await assign_entries(db_session, limit=50)

        follow_up = await make_entry(
            db_session,
            feeds[3],
            title="GhostAction returns with a token-stealing wave",
            similarity_to_base=0.87,
            axis=6,
            host="outlet3.example",
        )
        db_session.add(EntryThreatActor(entry_id=follow_up.id, threat_actor_id=actor.id))
        await db_session.flush()
        stats = await assign_entries(db_session, limit=50)

        assert stats["joined"] == 1
        assert stats["seeded"] == 0

    async def test_near_identical_re_report_is_folded_as_an_echo(self, db_session, feeds):
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)

        await make_entry(
            db_session,
            feeds[3],
            title="Qilin hits hospital chain (syndicated)",
            similarity_to_base=0.995,
            axis=7,
            published=NOW + timedelta(hours=6),
            host="aggregator.example",
        )
        stats = await assign_entries(db_session, limit=50)

        assert stats["echoed"] == 1
        rows = await thread_rows(db_session)
        assert rows[0]["echo_count"] == 1
        role = await db_session.execute(
            text("SELECT role, duplicate_of_entry_id FROM story_thread_entries WHERE role = 'echo'")
        )
        echo = role.mappings().one()
        assert echo["duplicate_of_entry_id"] is not None

    async def test_an_article_three_weeks_later_starts_its_own_story(self, db_session, feeds):
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                published=NOW - timedelta(days=18),
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)

        await make_entry(
            db_session,
            feeds[3],
            title="Qilin returns to healthcare",
            similarity_to_base=0.97,
            axis=7,
            published=NOW,
            host="outlet3.example",
        )
        stats = await assign_entries(db_session, limit=50)

        assert stats["joined"] == 0


class TestMerging:
    async def test_two_threads_about_one_story_merge(self, db_session, feeds):
        # Two seeds far enough apart in the fanout to cluster separately, but
        # whose centroids land within the merge bar once both exist. 0.91 is
        # the gap the join rules leave: a large thread's entity-less second
        # wave seeds beside it at about that distance.
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Magento zero-day {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)
        await db_session.execute(
            text("UPDATE story_threads SET centroid = (:v)::halfvec"),
            {"v": to_literal(unit(similarity=1.0))},
        )
        await db_session.execute(
            text(
                "INSERT INTO story_threads (id, slug, title, status, centroid, entry_count, source_count, "
                "echo_count, first_seen, last_seen) "
                "VALUES (:id, 'other', 'StyleSmuggler Magento zero-day', 'open', (:v)::halfvec, 2, 2, 0, "
                ":first, :last)"
            ),
            {
                "id": uuid.uuid4(),
                "v": to_literal(unit(similarity=0.91, axis=5)),
                "first": NOW,
                "last": NOW,
            },
        )

        merged = await merge_overlapping(db_session)

        assert merged == 1
        rows = await thread_rows(db_session)
        assert len(rows) == 1
        origins = await db_session.execute(text("SELECT COUNT(*) FROM story_thread_entries WHERE role = 'origin'"))
        assert origins.scalar() == 1

    async def _story_with_a_sibling(
        self,
        db_session,
        feeds,
        *,
        shared: list[tuple[str, str]],
        sibling_size: int = 2,
        story_size: int | None = None,
    ) -> None:
        """A three-article thread keyed on two actors, and a sibling thread at 0.87.

        0.87 is where the "France blames Iran" wave sat against the fridge-attack
        thread: under the plain merge bar, over the shared-entity one. ``shared``
        is what the sibling's key entities say it has in common, as
        (entity_type, name) pairs; an actor name resolves to the real actor so
        the two sides agree on the id.
        """
        actors = {}
        for name in ("NoName057", "Z-Pentest"):
            actor = ThreatActor(name=name)
            db_session.add(actor)
            actors[name] = actor
        await db_session.flush()
        for i in range(3):
            entry = await make_entry(
                db_session,
                feeds[i],
                title=f"Fridge attack {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
            for actor in actors.values():
                db_session.add(EntryThreatActor(entry_id=entry.id, threat_actor_id=actor.id))
        await db_session.flush()
        await assign_entries(db_session, limit=50)
        thread_id = (await db_session.execute(text("SELECT id FROM story_threads"))).scalar_one()
        await refresh_thread(db_session, thread_id)
        await db_session.execute(
            text("UPDATE story_threads SET centroid = (:v)::halfvec"),
            {"v": to_literal(unit(similarity=1.0))},
        )
        if story_size is not None:
            await db_session.execute(
                text("UPDATE story_threads SET entry_count = :n WHERE id = :t"), {"n": story_size, "t": thread_id}
            )
        # A product the story thread also keys on, so a product-only overlap
        # is a real overlap that the rule must still refuse.
        product_id = str(uuid.uuid4())
        await db_session.execute(
            text("UPDATE story_threads SET key_entities = key_entities || CAST(:p AS jsonb) WHERE id = :t"),
            {
                "p": json.dumps([{"entity_type": "product", "entity_id": product_id, "label": "Telegram", "count": 3}]),
                "t": thread_id,
            },
        )
        key_entities = [
            {
                "entity_type": etype,
                "entity_id": str(actors[name].id) if etype == "threat_actor" else product_id,
                "label": name,
                "count": 2,
            }
            for etype, name in shared
        ]
        await db_session.execute(
            text(
                "INSERT INTO story_threads (id, slug, title, status, centroid, entry_count, source_count, "
                "echo_count, first_seen, last_seen, key_entities) "
                "VALUES (:id, 'blame', 'France blames Iran for fridge attacks', 'open', (:v)::halfvec, :n, 2, 0, "
                ":first, :last, CAST(:ents AS jsonb))"
            ),
            {
                "id": uuid.uuid4(),
                "v": to_literal(unit(similarity=0.87, axis=5)),
                "n": sibling_size,
                "first": NOW,
                "last": NOW,
                "ents": json.dumps(key_entities),
            },
        )

    async def test_a_chapter_sharing_two_actors_merges_at_the_lower_bar(self, db_session, feeds):
        await self._story_with_a_sibling(
            db_session, feeds, shared=[("threat_actor", "NoName057"), ("threat_actor", "Z-Pentest")]
        )

        merged = await merge_overlapping(db_session)

        assert merged == 1
        assert len(await thread_rows(db_session)) == 1

    async def test_one_shared_actor_is_a_mention_not_a_chapter(self, db_session, feeds):
        await self._story_with_a_sibling(db_session, feeds, shared=[("threat_actor", "NoName057")])

        assert await merge_overlapping(db_session) == 0
        assert len(await thread_rows(db_session)) == 2

    async def test_shared_products_do_not_lower_the_bar(self, db_session, feeds):
        await self._story_with_a_sibling(db_session, feeds, shared=[("product", "Telegram"), ("product", "Telegram")])

        assert await merge_overlapping(db_session) == 0
        assert len(await thread_rows(db_session)) == 2

    async def test_two_threads_both_past_chapter_size_keep_the_plain_bar(self, db_session, feeds):
        # Whichever is smaller would be the one folded, and neither is a chapter.
        await self._story_with_a_sibling(
            db_session,
            feeds,
            shared=[("threat_actor", "NoName057"), ("threat_actor", "Z-Pentest")],
            sibling_size=ENTITY_REQUIRED_ABOVE,
            story_size=ENTITY_REQUIRED_ABOVE + 1,
        )

        assert await merge_overlapping(db_session) == 0
        assert len(await thread_rows(db_session)) == 2


class TestAmbientEntities:
    async def test_an_entity_on_most_of_the_window_is_not_identity(self, db_session, feeds):
        actor = ThreatActor(name="Linux")
        db_session.add(actor)
        await db_session.flush()
        for i in range(10):
            entry = await make_entry(db_session, feeds[i % 3], title=f"Story {i}", similarity_to_base=0.9, axis=i + 1)
            db_session.add(EntryThreatActor(entry_id=entry.id, threat_actor_id=actor.id))
        await db_session.flush()

        # min_window lowered for the fixture: the rule itself is "more than 2% of
        # the window", and the production floor (200 articles) exists so a young
        # install doesn't strip every entity it has.
        ambient = await ambient_entities(db_session, NOW - timedelta(days=21), min_window=5)
        assert ("threat_actor", str(actor.id)) in ambient

        assert await ambient_entities(db_session, NOW - timedelta(days=21)) == set()


class TestSpine:
    def test_beats_group_by_day_with_a_first_and_a_peak(self):
        day1 = NOW - timedelta(days=2)
        day2 = NOW - timedelta(days=1)
        members = [
            {
                "entry_id": uuid.uuid4(),
                "role": "origin",
                "title": "Broke",
                "summary": None,
                "published_at": day1,
                "priority_raw": 1.0,
            },
            {
                "entry_id": uuid.uuid4(),
                "role": "beat",
                "title": "Wave A",
                "summary": None,
                "published_at": day2,
                "priority_raw": 2.0,
            },
            {
                "entry_id": uuid.uuid4(),
                "role": "beat",
                "title": "Wave B",
                "summary": None,
                "published_at": day2,
                "priority_raw": 5.0,
            },
            {
                "entry_id": uuid.uuid4(),
                "role": "echo",
                "title": "Re-report",
                "summary": None,
                "published_at": day2,
                "priority_raw": 0.0,
            },
        ]

        beats = heuristic_beats(members)

        assert [b["kind"] for b in beats] == ["first_disclosure", "peak"]
        assert beats[1]["headline"] == "Wave B"  # highest-scoring article of the day leads, not the first listed
        assert beats[1]["collapsed_count"] == 1  # the echo is counted, not listed

    def test_markup_and_tracking_blobs_never_reach_a_beat_body(self):
        assert clean_body("<p>Volexity <b>detected</b> a campaign.</p>") == "Volexity detected a campaign."
        assert clean_body("Read more: https://news.google.com/rss/" + "A" * 300) is None
        assert clean_body("") is None

    def test_written_beats_map_back_onto_real_articles(self):
        """The model answers with article indexes; nothing else may be trusted."""
        members = [
            {
                "entry_id": uuid.uuid4(),
                "role": "beat",
                "title": f"Article {i}",
                "summary": None,
                "published_at": NOW - timedelta(days=3 - i),
                "priority_raw": 0.0,
            }
            for i in range(3)
        ]
        payload = {
            "beats": [
                {"kind": "first_disclosure", "headline": "It broke", "body": "b", "entry_indexes": [1]},
                {"kind": "not_a_kind", "headline": "Then this", "entry_indexes": [2, 3]},
                {"kind": "peak", "headline": "", "entry_indexes": [2]},  # no headline: dropped
                {"kind": "update", "headline": "Out of range", "entry_indexes": [99]},
            ]
        }

        beats = _ai_beats(payload, members)

        assert [b["headline"] for b in beats] == ["It broke", "Then this", "Out of range"]
        assert beats[0]["lead_entry_id"] == members[0]["entry_id"]
        assert beats[1]["kind"] == "update"  # unknown kinds fall back rather than reaching the UI
        assert beats[1]["entry_ids"] == [str(members[1]["entry_id"]), str(members[2]["entry_id"])]
        assert beats[2]["entry_ids"] == []  # an index the prompt never offered cites nothing
        assert all(b["is_ai"] for b in beats)

    def test_a_long_story_is_narrated_from_its_whole_run_not_its_oldest_articles(self):
        """188 articles over two months: the newest strong report must reach the model."""
        start = NOW - timedelta(days=65)
        members = [
            {
                "entry_id": uuid.uuid4(),
                "role": "origin" if i == 0 else "beat",
                "title": f"Article {i}",
                "published_at": start + timedelta(hours=8 * i),
                "priority_raw": 1.0,
            }
            for i in range(188)
        ]
        members[-1]["priority_raw"] = 5.0  # the latest article is the strongest
        members[100]["priority_raw"] = 4.0

        picked = prompt_members(members)

        assert len(picked) == MAX_PROMPT_ENTRIES
        assert picked[0] is members[0]  # the first report always opens the story
        assert members[-1] in picked and members[100] in picked
        assert [m["published_at"] for m in picked] == sorted(m["published_at"] for m in picked)
        assert picked[-1]["published_at"] > start + timedelta(days=60)  # reaches the present

    def test_a_short_story_hands_over_every_article_but_echoes(self):
        members = [
            {"entry_id": uuid.uuid4(), "role": role, "published_at": NOW, "priority_raw": 0.0}
            for role in ("origin", "beat", "echo")
        ]
        assert prompt_members(members) == members[:2]

    def test_the_strongest_cited_article_leads_a_wave(self):
        members = [
            {
                "entry_id": uuid.uuid4(),
                "role": "beat",
                "title": f"Article {i}",
                "summary": None,
                "published_at": NOW - timedelta(days=3 - i),
                "priority_raw": raw,
            }
            for i, raw in enumerate([0.5, 4.0, 1.0])
        ]
        beats = _ai_beats({"beats": [{"headline": "Wave", "entry_indexes": [1, 2, 3]}]}, members)
        assert beats[0]["lead_entry_id"] == members[1]["entry_id"]
        # Dated by the earliest article it cites, not by the lead.
        assert beats[0]["occurred_at"] == members[0]["published_at"]

    async def test_a_thread_gets_a_spine_without_any_ai(self, db_session, feeds):
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                published=NOW - timedelta(days=i),
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)
        thread_id = (await db_session.execute(text("SELECT id FROM story_threads"))).scalar_one()

        result = await ensure_spine(db_session, thread_id, allow_ai=False)

        assert result["status"] == "heuristic"
        beats = await db_session.execute(
            text("SELECT kind, is_ai FROM story_thread_beats WHERE thread_id = :t ORDER BY position"),
            {"t": thread_id},
        )
        rows = beats.mappings().all()
        assert rows
        assert rows[0]["kind"] == "first_disclosure"
        assert all(r["is_ai"] is False for r in rows)


class TestSimilarEntries:
    async def test_nearest_neighbors_come_back_in_order(self, db_session, feeds):
        anchor = await make_entry(db_session, feeds[0], title="Anchor", similarity_to_base=1.0)
        near = await make_entry(db_session, feeds[1], title="Near", similarity_to_base=0.95, axis=2)
        # Both clear SIMILAR_FLOOR; anything under it is dropped, which is what
        # TestSimilarEntriesGuards covers.
        far = await make_entry(db_session, feeds[2], title="Far", similarity_to_base=0.8, axis=3)

        rows = await similar_entries(db_session, anchor.id, limit=5)

        assert [r["entry_id"] for r in rows] == [near.id, far.id]
        assert rows[0]["similarity"] > rows[1]["similarity"]
        assert anchor.id not in [r["entry_id"] for r in rows]


class TestTitles:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (
                "BlueMoon Exploit Kit Chains Recent Chrome, Windows Zero-Days - SecurityWeek",
                "BlueMoon Exploit Kit Chains Recent Chrome, Windows Zero-Days",
            ),
            ("Qilin hits hospitals | The Record", "Qilin hits hospitals | The Record"),  # too short to trim
            ("Short - X", "Short - X"),
            ("", "Untitled story"),
        ],
    )
    def test_outlet_suffix_comes_off_the_story_name(self, raw, expected):
        assert thread_title(raw) == expected


class TestSlugs:
    @pytest.mark.parametrize(
        ("title", "expected"),
        [
            ("Shai-Hulud npm worm", "shai-hulud-npm-worm"),
            ("  CVE-2026-1234: RCE!  ", "cve-2026-1234-rce"),
            ("", "thread"),
        ],
    )
    def test_slugify(self, title, expected):
        assert slugify(title) == expected


class TestThreadsApi:
    async def test_list_and_detail(self, client, db_session, feeds, auth_headers):
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)
        thread_id = (await db_session.execute(text("SELECT id FROM story_threads"))).scalar_one()
        await ensure_spine(db_session, thread_id, allow_ai=False)
        await db_session.commit()

        listing = await client.get("/api/threads", headers=auth_headers)
        assert listing.status_code == 200
        payload = listing.json()
        assert payload["total"] == 1
        row = payload["threads"][0]
        assert row["entry_count"] == 3
        assert row["source_count"] == 3
        assert len(row["entry_ids"]) == 3

        detail = await client.get(f"/api/threads/{row['slug']}", headers=auth_headers)
        assert detail.status_code == 200
        body = detail.json()
        assert body["beats"]
        assert len(body["members"]) == 3
        assert body["thread_yield"]["echoes_folded"] == 0
        assert {m["role"] for m in body["members"]} == {"origin", "beat"}

    async def test_titles_can_be_searched_for_a_picker(self, client, db_session, feeds, auth_headers):
        """A picker needs one *named* story, not the recent ones — following one
        onto a campaign starts from its title."""
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)
        await db_session.commit()

        # No q is the unfiltered listing it has always been.
        unfiltered = await client.get("/api/threads", headers=auth_headers)
        assert unfiltered.json()["total"] == 1
        title = unfiltered.json()["threads"][0]["title"]

        word = title.split()[0]
        hit = await client.get("/api/threads", params={"q": word.lower()}, headers=auth_headers)
        assert hit.status_code == 200
        assert hit.json()["total"] == 1

        miss = await client.get("/api/threads", params={"q": "nothing like this"}, headers=auth_headers)
        assert miss.json()["threads"] == []

    async def test_unknown_slug_is_a_404(self, client, auth_headers):
        resp = await client.get("/api/threads/no-such-story", headers=auth_headers)
        assert resp.status_code == 404

    async def test_a_thread_that_no_longer_exists_is_a_404_not_a_500(self, client, auth_headers):
        """Threads are merged and pruned, so a stale tab addressing one is routine."""
        ghost = uuid.uuid4()

        assert (await client.post(f"/api/threads/{ghost}/open", headers=auth_headers)).status_code == 404

    async def test_detail_names_the_entry_that_carries_the_score(self, client, db_session, feeds, auth_headers):
        """The rank and the article reported alongside it have to be the same one."""
        entries = [
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                published=NOW - timedelta(days=2 - i),
                host=f"outlet{i}.example",
            )
            for i in range(3)
        ]
        await assign_entries(db_session, limit=50)
        # The loudest article is the last one published, so publication order
        # and score order disagree, which is the case the bug needed.
        loudest = {"e": entries[-1].id}
        await db_session.execute(
            text("UPDATE entries SET priority_score = 9.5, priority_raw = 4.0 WHERE id = :e"), loudest
        )
        await db_session.execute(
            text("UPDATE entries SET priority_score = 1.0, priority_raw = 0.1 WHERE id <> :e"), loudest
        )
        slug = (await db_session.execute(text("SELECT slug FROM story_threads"))).scalar_one()
        await db_session.commit()

        body = (await client.get(f"/api/threads/{slug}", headers=auth_headers)).json()

        assert body["top_score"] == 9.5
        assert body["top_entry_id"] == str(entries[-1].id)

    async def test_opening_a_thread_clears_what_counts_as_new(self, client, db_session, feeds, auth_headers):
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)
        thread_id = (await db_session.execute(text("SELECT id FROM story_threads"))).scalar_one()
        await db_session.commit()

        assert (await client.post(f"/api/threads/{thread_id}/open", headers=auth_headers)).status_code == 200

        listing = await client.get("/api/threads", headers=auth_headers)
        assert listing.json()["total"] == 1
        # Opening stamped the thread, so nothing counts as new any more.
        assert listing.json()["threads"][0]["new_since_opened"] == 0


class TestCandidateSelection:
    """What the sweeper looks at, and in what order."""

    async def test_never_checked_entries_are_never_crowded_out_by_re_checks(self, db_session, feeds):
        """The failure this ordering exists to prevent.

        Everything inside the gap window is re-offered on every pass, so once
        that set outgrows the batch limit a plain oldest-first ordering spends
        the whole budget re-examining the same articles and never reaches
        today's — which is the only part of the window the queue is about.
        """
        for i in range(4):
            entry = await make_entry(
                db_session,
                feeds[0],
                title=f"Older article {i}",
                published=NOW - timedelta(days=2),
                host=f"outlet{i}.example",
            )
            await db_session.execute(
                text("UPDATE entry_embeddings SET threaded_checked_at = now() WHERE entry_id = :e"),
                {"e": entry.id},
            )
        fresh = await make_entry(db_session, feeds[1], title="Published an hour ago", host="new.example")

        # A budget smaller than the re-offered set: the newcomer still has to be in it.
        candidates = await _candidate_entries(db_session, NOW - timedelta(days=21), 2, 400, 5)

        assert fresh.id in [c["id"] for c in candidates]

    async def test_advisory_rows_are_never_threaded(self, db_session, feeds):
        """Long enough to clear the body floor, still not coverage of anything."""
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"RHSA-2026:6330{i}: Important: {['libtiff', 'buildah', '389-ds'][i]} security update",
                similarity_to_base=1.0 if i == 0 else 0.97,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        await make_entry(db_session, feeds[3], title="openssl: CVSS (Max): 7.5", host="auscert.example")

        stats = await assign_entries(db_session, limit=50)

        assert stats["considered"] == 0
        assert stats["seeded"] == 0

    async def test_nvd_rows_mirroring_a_vendor_drop_are_not_two_outlets(self, db_session, feeds):
        """Four Fortinet "stories" in one pass: PSIRT advisories plus their NVD mirrors."""
        for i in range(3):
            await make_entry(
                db_session,
                feeds[0],
                title=f"Authorization bypass through user-controlled key in component {i}",
                similarity_to_base=1.0 if i == 0 else 0.97,
                axis=i + 1,
                host="fortiguard.fortinet.com",
            )
        for i in range(3):
            await make_entry(
                db_session,
                feeds[1],
                title=f"CVE-2026-12615{i}: A authorization bypass through user-controlled key vulnerability",
                similarity_to_base=0.97,
                axis=i + 4,
                host="nvd.nist.gov",
            )
        await make_entry(db_session, feeds[2], title="ZDI-26-786: NoMachine nxwebrunner Heap-based Buffer Overflow")
        await make_entry(db_session, feeds[3], title="SSA-242944 V1.0: Node2Shell Vulnerability in Siemens Products")

        stats = await assign_entries(db_session, limit=50)

        # Only the vendor's own advisories are offered, and one outlet cannot
        # seed a story by itself.
        assert stats["considered"] == 3
        assert stats["seeded"] == 0

    async def test_an_article_the_seed_left_behind_joins_in_the_same_pass(self, db_session, feeds):
        """A new thread has a centroid from the moment it exists.

        The seed probe keeps at most SEED_FANOUT neighbors. Whatever it leaves
        behind is examined later in the same pass and must find the thread —
        otherwise it seeds a sibling, and the sibling cannot be merged either,
        because both lookups skip threads without a centroid.
        """
        actor = ThreatActor(name="Fortinet")
        db_session.add(actor)
        await db_session.flush()
        origin = await make_entry(
            db_session,
            feeds[0],
            title="FortiMail zero-day exploited",
            published=NOW - timedelta(hours=1),
            host="outlet0.example",
        )
        db_session.add(EntryThreatActor(entry_id=origin.id, threat_actor_id=actor.id))
        for i in range(SEED_FANOUT + 1):
            entry = await make_entry(
                db_session,
                feeds[i % 4],
                title=f"FortiMail zero-day coverage {i}",
                similarity_to_base=0.9,
                axis=i + 2,
                host=f"outlet-{i}.example",
            )
            db_session.add(EntryThreatActor(entry_id=entry.id, threat_actor_id=actor.id))
        await db_session.flush()

        stats = await assign_entries(db_session, limit=100)

        assert stats["seeded"] == 1
        assert stats["unthreaded"] == 0
        rows = await thread_rows(db_session)
        assert len(rows) == 1
        assert rows[0]["entry_count"] == SEED_FANOUT + 2


class TestSourceDominance:
    async def test_one_outlet_cannot_keep_adding_itself_as_echoes(self, db_session, feeds):
        """One outlet's own echoes stop at SAME_SOURCE_LIMIT; uncapped, six unrelated Red Hat errata made one story."""
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"PaperCut exploited in the wild {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)

        # The origin's own outlet files three more, each a near-copy of the last.
        for i in range(3):
            await make_entry(
                db_session,
                feeds[0],
                title=f"PaperCut advisory follow-up {i}",
                similarity_to_base=0.99,
                axis=1,
                published=NOW + timedelta(hours=i + 1),
                host="outlet0.example",
            )
            await assign_entries(db_session, limit=50)

        from_origin = (
            await db_session.execute(
                text("SELECT COUNT(*) FROM story_thread_entries WHERE source_key = 'outlet0.example'")
            )
        ).scalar_one()
        assert from_origin <= SAME_SOURCE_LIMIT


class TestRoundups:
    """Recurring roundups (such as "CISA adds N flaws to KEV") share a format, not a story."""

    async def _entities(self, db_session, entry, names: list[str]) -> None:
        for name in names:
            actor = (
                await db_session.execute(text("SELECT id FROM threat_actors WHERE name = :n"), {"n": name})
            ).scalar_one_or_none()
            if actor is None:
                row = ThreatActor(name=name)
                db_session.add(row)
                await db_session.flush()
                actor = row.id
            db_session.add(EntryThreatActor(entry_id=entry.id, threat_actor_id=actor))
        await db_session.flush()

    async def test_entity_dense_but_disjoint_articles_do_not_seed(self, db_session, feeds):
        for i in range(3):
            entry = await make_entry(
                db_session,
                feeds[i],
                title=f"CISA adds five flaws to KEV ({i})",
                similarity_to_base=1.0 if i == 0 else 0.95,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
            # Each installment catalogs different things — nothing recurs.
            await self._entities(db_session, entry, [f"Group-{i}-{n}" for n in range(5)])

        stats = await assign_entries(db_session, limit=50)

        assert stats["seeded"] == 0

    async def test_entity_dense_articles_about_one_subject_still_seed(self, db_session, feeds):
        """The control: density alone must not block a real story."""
        for i in range(3):
            entry = await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hospital campaign {i}",
                similarity_to_base=1.0 if i == 0 else 0.95,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
            await self._entities(db_session, entry, ["Qilin", "Agenda", f"Side-{i}-a", f"Side-{i}-b", f"Side-{i}-c"])

        stats = await assign_entries(db_session, limit=50)

        assert stats["seeded"] == 1


class TestPruning:
    async def test_a_thread_whose_articles_aged_out_is_removed(self, db_session, feeds):
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)

        # Feed retention deletes entries; membership cascades, the thread does not.
        doomed = (await db_session.execute(text("SELECT entry_id FROM story_thread_entries LIMIT 2"))).scalars().all()
        await db_session.execute(text("DELETE FROM entries WHERE id = ANY(:ids)"), {"ids": list(doomed)})

        stats = await prune_threads(db_session, since=datetime.now(UTC))

        assert stats["pruned"] == 1
        assert await thread_rows(db_session) == []

    async def test_counts_are_reconciled_when_one_article_disappears(self, db_session, feeds):
        for i in range(4):
            await make_entry(
                db_session,
                feeds[i % len(feeds)],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)
        thread_id = (await db_session.execute(text("SELECT id FROM story_threads"))).scalar_one()
        await ensure_spine(db_session, thread_id, allow_ai=False)

        gone = (await db_session.execute(text("SELECT entry_id FROM story_thread_entries LIMIT 1"))).scalar_one()
        await db_session.execute(text("DELETE FROM entries WHERE id = :e"), {"e": gone})

        stats = await prune_threads(db_session, since=datetime.now(UTC))

        assert stats["reconciled"] == 1
        row = (
            (
                await db_session.execute(
                    text("SELECT entry_count, narrative_hash FROM story_threads WHERE id = :t"), {"t": thread_id}
                )
            )
            .mappings()
            .one()
        )
        assert row["entry_count"] == 3
        # The spine describes a member set that no longer exists as described.
        assert row["narrative_hash"] is None


class TestNarrationHandover:
    """A heuristic spine is a fallback: it does not count as narrated, and the AI pass can still replace it."""

    async def _seed(self, db_session, feeds) -> uuid.UUID:
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Qilin hits hospital chain {i}",
                similarity_to_base=1.0 if i == 0 else 0.87,
                axis=i + 1,
                published=NOW - timedelta(days=i),
                host=f"outlet{i}.example",
            )
        await assign_entries(db_session, limit=50)
        return (await db_session.execute(text("SELECT id FROM story_threads"))).scalar_one()

    async def test_a_heuristic_spine_does_not_count_as_narrated(self, db_session, feeds):
        thread_id = await self._seed(db_session, feeds)

        await ensure_spine(db_session, thread_id, allow_ai=False)

        narrated_at = (
            await db_session.execute(text("SELECT narrated_at FROM story_threads WHERE id = :t"), {"t": thread_id})
        ).scalar_one()
        assert narrated_at is None  # the reader shows "not yet written" off this

    async def test_the_ai_pass_still_upgrades_a_thread_that_never_changed(self, db_session, feeds, monkeypatch):
        """The hash the sweeper stamps must not lock the model out."""
        thread_id = await self._seed(db_session, feeds)
        await ensure_spine(db_session, thread_id, allow_ai=False)

        async def fake_task(db, tid, title, members):
            return {
                "title": "Qilin hospital campaign",
                "summary": "Qilin claims a hospital chain.",
                "beats": [{"kind": "first_disclosure", "headline": "Qilin claims the breach", "entry_indexes": [1]}],
            }

        monkeypatch.setattr(thread_narrative, "_run_spine_task", fake_task)
        result = await ensure_spine(db_session, thread_id, allow_ai=True)

        assert result["status"] == "narrated"
        row = (
            (
                await db_session.execute(
                    text("SELECT title, narrated_at FROM story_threads WHERE id = :t"), {"t": thread_id}
                )
            )
            .mappings()
            .one()
        )
        assert row["title"] == "Qilin hospital campaign"
        assert row["narrated_at"] is not None

    async def test_a_failed_model_call_leaves_the_thread_up_for_retry(self, db_session, feeds, monkeypatch):
        thread_id = await self._seed(db_session, feeds)

        async def failed_task(db, tid, title, members):
            return None

        monkeypatch.setattr(thread_narrative, "_run_spine_task", failed_task)
        first = await ensure_spine(db_session, thread_id, allow_ai=True)
        second = await ensure_spine(db_session, thread_id, allow_ai=True)

        assert first["status"] == "heuristic"
        # Tomorrow night has to try again rather than call this thread done.
        assert second["status"] != "cached"

    async def _written(self, db_session, feeds, monkeypatch) -> uuid.UUID:
        thread_id = await self._seed(db_session, feeds)

        async def fake_task(db, tid, title, members):
            return {
                "title": "Qilin hospital campaign",
                "summary": "Qilin claims a hospital chain.",
                "beats": [{"kind": "first_disclosure", "headline": "Qilin claims the breach", "entry_indexes": [1]}],
            }

        monkeypatch.setattr(thread_narrative, "_run_spine_task", fake_task)
        assert (await ensure_spine(db_session, thread_id, allow_ai=True))["status"] == "narrated"
        return thread_id

    async def _join(self, db_session, feeds, thread_id, role: str) -> None:
        entry = await make_entry(db_session, feeds[0], title="Qilin follow-up", host="late.example")
        await db_session.execute(
            text(
                "INSERT INTO story_thread_entries (id, thread_id, entry_id, role, similarity, source_key) "
                "VALUES (:id, :t, :e, :role, 0.9, 'late.example')"
            ),
            {"id": uuid.uuid4(), "t": thread_id, "e": entry.id, "role": role},
        )

    async def test_a_failed_model_call_keeps_the_written_timeline(self, db_session, feeds, monkeypatch):
        thread_id = await self._written(db_session, feeds, monkeypatch)
        await self._join(db_session, feeds, thread_id, "beat")

        async def failed_task(db, tid, title, members):
            return None

        monkeypatch.setattr(thread_narrative, "_run_spine_task", failed_task)
        result = await ensure_spine(db_session, thread_id, allow_ai=True)

        assert result["status"] == "failed"
        row = (
            (
                await db_session.execute(
                    text(
                        "SELECT t.narrated_at, (SELECT bool_and(is_ai) FROM story_thread_beats b "
                        "WHERE b.thread_id = t.id) AS written FROM story_threads t WHERE t.id = :t"
                    ),
                    {"t": thread_id},
                )
            )
            .mappings()
            .one()
        )
        assert row["narrated_at"] is not None and row["written"] is True
        # Still out of date, so the next night tries again.
        assert (await ensure_spine(db_session, thread_id, allow_ai=True))["status"] == "failed"

    async def test_a_re_report_joining_does_not_cause_a_rewrite(self, db_session, feeds, monkeypatch):
        thread_id = await self._written(db_session, feeds, monkeypatch)
        await self._join(db_session, feeds, thread_id, "echo")

        assert (await ensure_spine(db_session, thread_id, allow_ai=True))["status"] == "cached"

    async def test_the_nightly_pass_picks_only_out_of_date_threads(self, db_session, feeds, monkeypatch):
        """The pass selects on the same hash ensure_spine stores, computed in SQL."""
        from contextlib import asynccontextmanager

        from app.workers import thread_tasks

        @asynccontextmanager
        async def fake_session():
            yield db_session

        monkeypatch.setattr(thread_tasks, "worker_session", fake_session)
        thread_id = await self._seed(db_session, feeds)
        await ensure_spine(db_session, thread_id, allow_ai=False)

        async def fake_task(db, tid, title, members):
            return {
                "title": "Qilin hospital campaign",
                "summary": "Qilin claims a hospital chain.",
                "beats": [{"kind": "first_disclosure", "headline": "Qilin claims the breach", "entry_indexes": [1]}],
            }

        monkeypatch.setattr(thread_narrative, "_run_spine_task", fake_task)
        assert await thread_tasks._narrate_story_threads(5) == {"narrated": 1}
        # Written from the current articles: nothing to do, and a re-report changes nothing.
        assert await thread_tasks._narrate_story_threads(5) == {}
        await self._join(db_session, feeds, thread_id, "echo")
        assert await thread_tasks._narrate_story_threads(5) == {}
        await self._join(db_session, feeds, thread_id, "beat")
        assert await thread_tasks._narrate_story_threads(5) == {"narrated": 1}

    def test_written_entries_read_in_date_order(self):
        members = [
            {"entry_id": uuid.uuid4(), "role": "beat", "published_at": NOW - timedelta(days=d), "priority_raw": 1.0}
            for d in (5, 3, 1)
        ]
        payload = {
            "beats": [
                {"kind": "update", "headline": "Latest", "entry_indexes": [3]},
                {"kind": "first_disclosure", "headline": "First", "entry_indexes": [1, 2]},
            ]
        }
        beats = thread_narrative._ai_beats(payload, members)
        assert [(b["position"], b["headline"]) for b in beats] == [(0, "First"), (1, "Latest")]

    def test_every_article_belongs_to_the_entry_of_its_period(self):
        def member(days_ago: float, role: str = "beat") -> dict:
            return {
                "entry_id": uuid.uuid4(),
                "role": role,
                "published_at": NOW - timedelta(days=days_ago),
                "priority_raw": 1.0,
            }

        # Prompt order is oldest first: indexes 1..5 are days 10, 9, 6, 5, 1.
        members = [member(10), member(9), member(6), member(5), member(1), member(5.5, "echo")]
        payload = {
            "beats": [
                {"kind": "first_disclosure", "headline": "First", "entry_indexes": [1]},
                {"kind": "update", "headline": "Second", "entry_indexes": [3]},
            ]
        }
        first, second = thread_narrative._ai_beats(payload, members)

        ids = [str(m["entry_id"]) for m in members]
        # Day 9 falls in the first entry's period; days 5 and 1 in the second's.
        assert first["entry_ids"] == [ids[0], ids[1]]
        assert second["entry_ids"] == [ids[2], ids[3], ids[4]]
        # The re-report is counted on its entry, not listed.
        assert (first["collapsed_count"], second["collapsed_count"]) == (0, 1)


class TestEmbeddingText:
    def test_a_thin_summary_loses_to_the_article(self):
        """About 70% of entries carry only a teaser summary; embedding the teaser would lose the article."""
        text_out = build_text("Qilin hits hospital chain", "Read more", "The ransomware group Qilin " + "x" * 900)
        assert "Read more" not in text_out
        assert text_out.startswith("Qilin hits hospital chain")
        assert "The ransomware group Qilin" in text_out

    def test_a_substantive_summary_is_preferred(self):
        summary = "Qilin claimed responsibility for the intrusion. " * 8
        text_out = build_text("Qilin hits hospital chain", summary, "Navigation junk " * 200)
        assert "Navigation junk" not in text_out

    def test_an_entry_with_only_a_short_summary_still_embeds(self):
        assert build_text("A headline", "Short one.", None) == "A headline\n\nShort one."

    async def test_the_verify_pass_rotates_through_the_corpus(self, db_session, feeds):
        first = await make_entry(db_session, feeds[0], title="One", host="a.example")
        second = await make_entry(db_session, feeds[1], title="Two", host="b.example")
        await db_session.execute(text("UPDATE entry_embeddings SET model = 'test'"))

        batch = await embeddings.verify_entries(db_session, "test", 1)
        await embeddings.mark_verified(db_session, [batch[0]["id"]])
        following = await embeddings.verify_entries(db_session, "test", 1)

        assert {first.id, second.id} == {batch[0]["id"], following[0]["id"]}


class TestSimilarEntriesGuards:
    async def test_distant_neighbors_are_not_offered_as_similar(self, db_session, feeds):
        anchor = await make_entry(db_session, feeds[0], title="Qilin hits hospital chain", host="a.example")
        await make_entry(
            db_session, feeds[1], title="Unrelated conference keynote", similarity_to_base=0.4, axis=2, host="b.example"
        )

        assert await similar_entries(db_session, anchor.id, limit=5) == []

    async def test_syndicated_copies_are_excluded(self, db_session, feeds):
        anchor = await make_entry(db_session, feeds[0], title="Qilin hits hospital chain", host="a.example")
        copy = await make_entry(
            db_session, feeds[1], title="Qilin hits hospital chain", similarity_to_base=0.999, axis=2, host="b.example"
        )

        neighbors = await similar_entries(db_session, anchor.id, limit=5, exclude_ids=[copy.id])

        assert neighbors == []


class TestQuickPass:
    """The pass after each embedding sweep: new arrivals only, so they join their story within minutes."""

    async def _seed_story(self, db_session, feeds) -> None:
        for i in range(3):
            await make_entry(
                db_session,
                feeds[i],
                title=f"Exchange zero-day exploited {i}",
                similarity_to_base=1.0 if i == 0 else 0.9,
                axis=i + 1,
                host=f"outlet{i}.example",
            )
        assert (await assign_entries(db_session, limit=50))["seeded"] == 1

    async def test_new_only_skips_entries_a_pass_already_checked(self, db_session, feeds):
        checked = await make_entry(db_session, feeds[0], title="Looked at last pass", host="a.example")
        await db_session.execute(
            text("UPDATE entry_embeddings SET threaded_checked_at = now() WHERE entry_id = :e"), {"e": checked.id}
        )
        fresh = await make_entry(db_session, feeds[1], title="Just embedded", host="b.example")

        candidates = await _candidate_entries(db_session, NOW - timedelta(days=21), 50, 400, 5, new_only=True)

        assert [c["id"] for c in candidates] == [fresh.id]

    async def test_a_new_article_joins_the_running_story(self, db_session, feeds):
        await self._seed_story(db_session, feeds)
        late = await make_entry(
            db_session,
            feeds[3],
            title="Exchange zero-day: patch now",
            similarity_to_base=0.9,
            axis=9,
            host="late.example",
        )

        stats = await assign_entries(db_session, limit=50, new_only=True)

        assert stats["considered"] == 1
        assert stats["joined"] + stats["echoed"] == 1
        member = await db_session.execute(
            text("SELECT 1 FROM story_thread_entries WHERE entry_id = :e"), {"e": late.id}
        )
        assert member.scalar_one_or_none() == 1


class TestAwaitingThreadCheck:
    """Which Priority Queue entries an alert should wait on."""

    async def test_unchecked_eligible_entry_is_awaiting(self, db_session, feeds):
        entry = await make_entry(db_session, feeds[0], title="Fresh article", host="a.example")

        assert await awaiting_thread_check(db_session, [entry.id]) == {entry.id}

    async def test_not_yet_embedded_entry_is_awaiting(self, db_session, feeds):
        entry = await make_entry(db_session, feeds[0], title="Fresh article", host="a.example")
        await db_session.execute(text("DELETE FROM entry_embeddings WHERE entry_id = :e"), {"e": entry.id})

        assert await awaiting_thread_check(db_session, [entry.id]) == {entry.id}

    async def test_checked_threaded_and_ineligible_entries_are_not(self, db_session, feeds):
        checked = await make_entry(db_session, feeds[0], title="Checked, no story", host="a.example")
        await db_session.execute(
            text("UPDATE entry_embeddings SET threaded_checked_at = now() WHERE entry_id = :e"), {"e": checked.id}
        )
        short = await make_entry(db_session, feeds[1], title="Too short to thread", body="tiny", host="b.example")
        bulletin = await make_entry(db_session, feeds[2], title="openssl: CVSS (Max): 7.5", host="c.example")
        old = await make_entry(
            db_session, feeds[3], title="Outside the window", published=NOW - timedelta(days=60), host="d.example"
        )

        assert await awaiting_thread_check(db_session, [checked.id, short.id, bulletin.id, old.id]) == set()

    async def test_nothing_awaits_while_embeddings_are_off(self, db_session, feeds, monkeypatch):
        entry = await make_entry(db_session, feeds[0], title="Fresh article", host="a.example")

        async def off(key, db):
            return False if key == "embeddings_enabled" else None

        monkeypatch.setattr("app.services.system_settings.get_setting", off)

        assert await awaiting_thread_check(db_session, [entry.id]) == set()


class TestJoinEvidence:
    """The pure tests an article (or a whole thread being folded in) has to pass."""

    @staticmethod
    def ents(**by_type) -> set:
        return {(etype, name) for etype, names in by_type.items() for name in names}

    def test_a_digest_shares_too_little_of_itself(self):
        from app.intelligence.story_threads import _is_digest_join

        thread = self.ents(tool=["artex", "cairn"], threat_actor=["storm-0940"], product=["m365", "python"])
        digest = self.ents(tool=["artex"], threat_actor=["storm-0940"], product=[f"p{i}" for i in range(39)])
        report = self.ents(tool=["artex", "cairn"], threat_actor=["storm-0940"], ttp=[f"T{i}" for i in range(14)])
        short = self.ents(tool=["artex"], product=["other"])

        assert _is_digest_join(digest, thread)  # 2 of 41
        assert not _is_digest_join(report, thread)  # 3 of 17: a long report about this story
        assert not _is_digest_join(short, thread)  # too few entities to be a digest

    def test_another_cve_in_the_same_product_is_a_different_story(self):
        from app.intelligence.story_threads import _different_vulnerability

        thread = self.ents(cve=["CVE-1"], product=["chrome"])
        assert _different_vulnerability(self.ents(cve=["CVE-2"], product=["chrome"]), thread)
        assert not _different_vulnerability(self.ents(cve=["CVE-1", "CVE-2"], product=["chrome"]), thread)
        assert not _different_vulnerability(self.ents(product=["chrome"]), thread)  # names no CVE
        # The same actor exploiting a second flaw is the same story.
        actor_thread = thread | self.ents(threat_actor=["apt"])
        assert not _different_vulnerability(self.ents(cve=["CVE-2"], threat_actor=["apt"]), actor_thread)

    def test_a_re_report_is_judged_against_the_article_it_repeats(self):
        from app.intelligence.story_threads import _is_echo

        original = self.ents(cve=["CVE-1"], product=["chrome"])
        thread = self.ents(product=["chrome"])
        day = timedelta(days=1)

        # Same CVE as the original, though the thread's key entities lack it; an extra product is extractor noise.
        copy = self.ents(cve=["CVE-1"], product=["chrome", "edge"])
        assert _is_echo(0.95, 0.90, copy, original, thread, NOW, NOW - day)
        assert not _is_echo(0.85, 0.90, copy, original, thread, NOW, NOW - day)  # not close enough
        assert not _is_echo(0.95, 0.90, copy, original, thread, NOW, NOW - 10 * day)  # weeks later is not a re-report
        assert not _is_echo(0.95, 0.90, self.ents(cve=["CVE-2"]), original, thread, NOW, NOW - day)  # a new CVE


class TestSourceLimit:
    def test_the_outlet_limit_grows_with_the_story(self):
        from app.intelligence.story_threads import source_limit

        assert source_limit(6) == SAME_SOURCE_LIMIT  # a small thread: three
        assert source_limit(20) == SAME_SOURCE_LIMIT
        assert source_limit(47) == 7  # 15% of a large story


class TestMergeChecks:
    """A thread being folded into another passes the checks an article would."""

    @staticmethod
    def pair(keep_entities, drop_entities, keep_count=20, drop_count=4):
        chips = lambda ents: [{"entity_type": t, "entity_id": i} for t, i in ents]  # noqa: E731
        return {
            "keep_id": uuid.uuid4(),
            "drop_id": uuid.uuid4(),
            "keep_entities": chips(keep_entities),
            "drop_entities": chips(drop_entities),
            "keep_count": keep_count,
            "drop_count": drop_count,
        }

    def test_refused_for_different_cves_or_actors_and_allowed_for_shared_or_none(self):
        from app.intelligence.story_threads import _merge_refused

        big = [("threat_actor", "storm"), ("tool", "artex")]
        assert _merge_refused(self.pair(big, [("threat_actor", "other"), ("tool", "artex")]), set())
        assert not _merge_refused(self.pair(big, [("threat_actor", "storm")]), set())
        # A wave that names no actor, malware or CVE has nothing to disagree with.
        assert not _merge_refused(self.pair(big, [("tool", "artex")]), set())
        # Under the size bar the looser rule still applies.
        small = self.pair(big, [("threat_actor", "other"), ("tool", "artex")], keep_count=5)
        assert not _merge_refused(small, set())
        cves = self.pair([("cve", "CVE-1"), ("product", "chrome")], [("cve", "CVE-2"), ("product", "chrome")], 5)
        assert _merge_refused(cves, set())


class TestStoryAddress:
    """A story's address follows its written title, and the old one keeps working."""

    async def _thread(self, db_session, slug: str, title: str) -> uuid.UUID:
        thread_id = uuid.uuid4()
        await db_session.execute(
            text("INSERT INTO story_threads (id, slug, title, status) VALUES (:id, :slug, :title, 'open')"),
            {"id": thread_id, "slug": slug, "title": title},
        )
        return thread_id

    async def test_retitle_moves_the_address_and_keeps_the_old_one(self, db_session):
        from app.intelligence.story_threads import get_thread, retitle_slug

        thread_id = await self._thread(db_session, "microsoft-says-breach", "Microsoft says breach")
        await db_session.execute(
            text(
                "INSERT INTO threat_board_state (entity_type, entity_key, state, new_count_at_decision) "
                "VALUES ('story', :k, 'handled', 0)"
            ),
            {"k": "microsoft-says-breach"},
        )

        new = await retitle_slug(db_session, thread_id, "Storm-0940 Compromises Tenants")

        assert new == "storm-0940-compromises-tenants"
        for slug in (new, "microsoft-says-breach"):
            found = await get_thread(db_session, slug, None)
            assert found["id"] == thread_id and found["slug"] == new
        moved = (
            await db_session.execute(text("SELECT entity_key FROM threat_board_state WHERE entity_type = 'story'"))
        ).scalar_one()
        assert moved == new
        # Already named for its title: nothing to do.
        assert await retitle_slug(db_session, thread_id, "Storm-0940 Compromises Tenants") is None
        # Back to the earlier title: it takes its earlier address again.
        assert await retitle_slug(db_session, thread_id, "Microsoft says breach") == "microsoft-says-breach"

    async def test_an_old_address_is_never_given_to_another_story(self, db_session):
        from app.intelligence.story_threads import retitle_slug

        first = await self._thread(db_session, "qilin-hits-hospital", "Qilin hits hospital")
        await retitle_slug(db_session, first, "Qilin Hospital Campaign")
        second = await self._thread(db_session, "other-story", "Other story")

        assert await retitle_slug(db_session, second, "Qilin hits hospital") == "qilin-hits-hospital-2"


class TestStrongerReReport:
    async def test_a_re_report_that_outscores_its_original_takes_its_place(self, db_session, feeds):
        from app.intelligence.story_threads import promote_stronger_echoes

        thread_id = uuid.uuid4()
        await db_session.execute(
            text("INSERT INTO story_threads (id, slug, title, status) VALUES (:id, 'swap', 'Swap', 'open')"),
            {"id": thread_id},
        )
        ids = {}
        for name, role, raw in (("first", "origin", 3.0), ("weak", "beat", 2.0), ("strong", "echo", 5.0)):
            entry = await make_entry(db_session, feeds[0], title=name, host=f"{name}.example")
            await db_session.execute(
                text("UPDATE entries SET priority_raw = :r WHERE id = :id"), {"r": raw, "id": entry.id}
            )
            ids[name] = entry.id
        for name, role in (
            ("first", "origin"),
            ("weak", "beat"),
            ("strong", "echo"),
        ):
            await db_session.execute(
                text(
                    "INSERT INTO story_thread_entries (id, thread_id, entry_id, role, similarity, "
                    "duplicate_of_entry_id, source_key) VALUES (:id, :t, :e, :role, 0.95, :dup, :src)"
                ),
                {
                    "id": uuid.uuid4(),
                    "t": thread_id,
                    "e": ids[name],
                    "role": role,
                    "dup": ids["weak"] if role == "echo" else None,
                    "src": f"{name}.example",
                },
            )

        assert await promote_stronger_echoes(db_session) == [thread_id]

        rows = {
            r["entry_id"]: (r["role"], r["duplicate_of_entry_id"])
            for r in (
                await db_session.execute(
                    text("SELECT entry_id, role, duplicate_of_entry_id FROM story_thread_entries WHERE thread_id = :t"),
                    {"t": thread_id},
                )
            ).mappings()
        }
        assert rows[ids["strong"]] == ("beat", None)
        assert rows[ids["weak"]] == ("echo", ids["strong"])
        assert rows[ids["first"]] == ("origin", None)
        # Settled: a second pass changes nothing.
        assert await promote_stronger_echoes(db_session) == []
