import contextlib
import uuid
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.feed import Feed
from app.models.user import User
from app.schemas.feed import FeedDiscoverResult


@pytest.mark.asyncio
async def test_list_feeds_empty(client: AsyncClient, auth_headers: dict):
    response = await client.get("/api/feeds", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["items"] == []
    assert data["total"] == 0
    assert data["has_more"] is False


@pytest.mark.asyncio
async def test_create_feed(client: AsyncClient, auth_headers: dict):
    mock_result = SimpleNamespace(
        title="Test Blog",
        url="https://example.com/feed.xml",
        feed_type="rss",
        description="A test blog feed",
    )

    with (
        patch("app.api.feeds.discover_feed", return_value=mock_result) as mock_discover,
        patch("app.workers.feed_tasks.fetch_feed.delay") as mock_fetch,
    ):
        response = await client.post(
            "/api/feeds",
            json={"url": "https://example.com/feed.xml"},
            headers=auth_headers,
        )

    assert response.status_code == 201
    data = response.json()
    # The response is a flat FeedResponse, not a subscription wrapper with the
    # feed nested under a "feed" key.
    assert data["title"] == "Test Blog"
    assert data["url"] == "https://example.com/feed.xml"
    assert data["feed_type"] == "rss"
    assert data["description"] == "A test blog feed"
    assert data["unread_count"] == 0
    assert data["is_muted"] is False

    mock_discover.assert_called_once_with("https://example.com/feed.xml")
    mock_fetch.assert_called_once()


@pytest.mark.asyncio
async def test_create_feed_duplicate(
    client: AsyncClient, auth_headers: dict, test_user: User, db_session: AsyncSession
):
    # Create a feed directly in the DB
    feed = Feed(
        title="Existing Feed",
        url="https://existing.com/feed.xml",
        feed_type="rss",
    )
    db_session.add(feed)
    await db_session.flush()

    # Attempt to add again -- discover_feed won't be called because the
    # Feed URL already exists in the DB, but we still need to mock fetch_feed.delay
    # since the code path checks for existing feed first.
    with patch("app.workers.feed_tasks.fetch_feed.delay"):
        response = await client.post(
            "/api/feeds",
            json={"url": "https://existing.com/feed.xml"},
            headers=auth_headers,
        )

    assert response.status_code == 409
    data = response.json()
    assert data["error"]["code"] == "conflict"


@pytest.mark.asyncio
async def test_get_feed(client: AsyncClient, auth_headers: dict, test_user: User, db_session: AsyncSession):
    feed = Feed(
        title="My Feed",
        url="https://myfeed.com/rss",
        feed_type="rss",
    )
    db_session.add(feed)
    await db_session.flush()

    response = await client.get(f"/api/feeds/{feed.id}", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["title"] == "My Feed"
    assert data["url"] == "https://myfeed.com/rss"


@pytest.mark.asyncio
async def test_get_feed_not_found(client: AsyncClient, auth_headers: dict):
    import uuid as _uuid

    fake_id = _uuid.uuid4()
    response = await client.get(f"/api/feeds/{fake_id}", headers=auth_headers)
    assert response.status_code == 404
    data = response.json()
    assert data["error"]["code"] == "not_found"


@pytest.mark.asyncio
async def test_delete_feed(client: AsyncClient, admin_headers: dict, test_user: User, db_session: AsyncSession):
    feed = Feed(
        title="To Delete",
        url="https://delete.com/rss",
        feed_type="rss",
    )
    db_session.add(feed)
    await db_session.flush()

    response = await client.delete(f"/api/feeds/{feed.id}", headers=admin_headers)
    assert response.status_code == 204

    # Verify feed is no longer in the list
    response = await client.get("/api/feeds", headers=admin_headers)
    assert response.status_code == 200
    assert response.json()["total"] == 0


@pytest.mark.asyncio
async def test_delete_feed_requires_admin(
    client: AsyncClient, auth_headers: dict, test_user: User, db_session: AsyncSession
):
    """Feed deletion is admin-only; a regular user gets 403 and the feed survives."""
    feed = Feed(
        title="Protected",
        url="https://protected.com/rss",
        feed_type="rss",
    )
    db_session.add(feed)
    await db_session.flush()

    response = await client.delete(f"/api/feeds/{feed.id}", headers=auth_headers)
    assert response.status_code == 403

    response = await client.get("/api/feeds", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["total"] == 1


@pytest.mark.asyncio
async def test_failing_feeds(client: AsyncClient, auth_headers: dict, test_user: User, db_session: AsyncSession):
    healthy = Feed(title="Healthy", url="https://ok.com/rss", feed_type="rss", error_count=0)
    below_threshold = Feed(title="Flaky", url="https://flaky.com/rss", feed_type="rss", error_count=3)
    failing = Feed(
        title="Broken",
        url="https://broken.com/rss",
        feed_type="rss",
        error_count=10,
        last_error="HTTP 403",
    )
    failing_high_value = Feed(
        title="CISA KEV",
        url="https://cisa.gov/feed.xml",
        feed_type="rss",
        error_count=6,
        last_error="HTTP 403",
        reliability_rating="A",
    )
    inactive = Feed(title="Disabled", url="https://off.com/rss", feed_type="rss", error_count=99, is_active=False)
    for f in (healthy, below_threshold, failing, failing_high_value, inactive):
        db_session.add(f)
    await db_session.flush()

    response = await client.get("/api/feeds/health/failing", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["threshold"] == 5
    assert data["total"] == 2
    assert data["high_value_count"] == 1
    # High-value feeds sort first, then by error count
    assert [f["title"] for f in data["feeds"]] == ["CISA KEV", "Broken"]
    assert data["feeds"][0]["is_high_value"] is True
    assert data["feeds"][1]["last_error"] == "HTTP 403"

    # Custom threshold picks up the flaky feed too
    response = await client.get("/api/feeds/health/failing?threshold=3", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["total"] == 3


@pytest.mark.asyncio
async def test_refresh_feed(client: AsyncClient, auth_headers: dict, test_user: User, db_session: AsyncSession):
    feed = Feed(
        title="Refresh Me",
        url="https://refresh.com/rss",
        feed_type="rss",
    )
    db_session.add(feed)
    await db_session.flush()

    with patch("app.workers.feed_tasks.fetch_feed.apply_async") as mock_fetch:
        response = await client.post(f"/api/feeds/{feed.id}/refresh", headers=auth_headers)

    assert response.status_code == 200
    data = response.json()
    assert data["message"] == "Feed refresh queued"
    mock_fetch.assert_called_once_with(args=[str(feed.id)], kwargs=None, task_id=data["task_id"])


@pytest.mark.asyncio
async def test_feed_health_includes_reliability(
    client: AsyncClient, auth_headers: dict, test_user: User, db_session: AsyncSession
):
    """Feed health rows carry the reliability rating for the UI badge."""
    from datetime import UTC, datetime, timedelta

    stale_rated = Feed(
        title="Stale Rated",
        url="https://stale-rated.com/rss",
        feed_type="rss",
        reliability_rating="B",
        last_fetched_at=datetime.now(UTC) - timedelta(days=30),
    )
    unrated = Feed(title="Unrated Off", url="https://off2.com/rss", feed_type="rss", is_active=False)
    db_session.add_all([stale_rated, unrated])
    await db_session.flush()

    response = await client.get("/api/feeds/health", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()

    stale_row = next(f for f in data["stale_feeds"] if f["id"] == str(stale_rated.id))
    assert stale_row["reliability_rating"] == "B"
    disabled_row = next(f for f in data["disabled_feeds"] if f["id"] == str(unrated.id))
    assert disabled_row["reliability_rating"] is None


@pytest.mark.asyncio
async def test_update_feed_type_accepts_every_registered_adapter(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """Every type the adapter registry serves is a legal target for a type change.

    The allowlist comes from the registry because a hand-written copy drifted:
    it rejected github_repo / github_releases / github_advisories / nvd /
    mastodon, all of which the edit modal offers, and accepted `github`, which
    has no adapter.
    """
    from app.adapters import known_feed_types

    feed = Feed(title="Retype", url="https://retype.example.com/rss", feed_type="rss")
    db_session.add(feed)
    await db_session.flush()

    for feed_type in sorted(known_feed_types()):
        response = await client.put(
            f"/api/feeds/{feed.id}",
            json={"feed_type": feed_type},
            headers=admin_headers,
        )
        assert response.status_code == 200, f"{feed_type}: {response.text}"
        assert response.json()["feed_type"] == feed_type


@pytest.mark.asyncio
async def test_update_feed_type_rejects_an_adapterless_type(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """`github` has no adapter — get_adapter() would silently fall back to RSS."""
    feed = Feed(title="Bad Retype", url="https://bad-retype.example.com/rss", feed_type="rss")
    db_session.add(feed)
    await db_session.flush()

    response = await client.put(
        f"/api/feeds/{feed.id}",
        json={"feed_type": "github"},
        headers=admin_headers,
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_feed_type"


@pytest.mark.asyncio
async def test_one_feed_value_returns_a_single_ranked_row(
    client: AsyncClient, auth_headers: dict, db_session: AsyncSession
):
    """The modal's Overview pane reads one row, ranked against the active set."""
    scored = Feed(title="Scored", url="https://scored.example.com/rss", feed_type="rss")
    other = Feed(title="Other", url="https://other.example.com/rss", feed_type="rss")
    db_session.add_all([scored, other])
    await db_session.flush()

    response = await client.get(f"/api/feeds/{scored.id}/value", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["scored"] is True
    assert data["feed_id"] == str(scored.id)
    assert data["tier"] in {"S", "A", "B", "C", "D"}
    assert data["of"] >= 2
    assert 1 <= data["rank"] <= data["of"]
    for key in ("articles", "unique_entities", "entity_introductions", "correlation_events", "detection_rules"):
        assert isinstance(data[key], int)


@pytest.mark.asyncio
async def test_one_feed_value_scores_a_paused_feed(client: AsyncClient, auth_headers: dict, db_session: AsyncSession):
    """A paused feed is outside the active set but still has a history to show."""
    paused = Feed(title="Paused", url="https://paused.example.com/rss", feed_type="rss", is_active=False)
    db_session.add(paused)
    await db_session.flush()

    response = await client.get(f"/api/feeds/{paused.id}/value", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["scored"] is True


@pytest.mark.asyncio
async def test_one_feed_value_not_found(client: AsyncClient, auth_headers: dict):
    import uuid as _uuid

    response = await client.get(f"/api/feeds/{_uuid.uuid4()}/value", headers=auth_headers)
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_update_feed_can_clear_category_and_retention(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """An explicit null means "uncategorized" / "keep forever", not "unchanged"."""
    from app.models.category import Category

    category = Category(name="News")
    db_session.add(category)
    await db_session.flush()

    feed = Feed(
        title="Clearable",
        url="https://clearable.example.com/rss",
        feed_type="rss",
        category_id=category.id,
        retention_days=90,
    )
    db_session.add(feed)
    await db_session.flush()

    response = await client.put(
        f"/api/feeds/{feed.id}",
        json={"category_id": None, "retention_days": None},
        headers=admin_headers,
    )
    assert response.status_code == 200
    data = response.json()
    assert data["category_id"] is None
    assert data["retention_days"] is None


@pytest.mark.asyncio
async def test_update_feed_omitted_fields_stay_untouched(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """The flip side: a key the caller never sent must not be cleared."""
    from app.models.category import Category

    category = Category(name="Vendor research")
    db_session.add(category)
    await db_session.flush()

    feed = Feed(
        title="Untouched",
        url="https://untouched.example.com/rss",
        feed_type="rss",
        category_id=category.id,
        retention_days=90,
    )
    db_session.add(feed)
    await db_session.flush()

    response = await client.put(
        f"/api/feeds/{feed.id}",
        json={"custom_title": "Renamed"},
        headers=admin_headers,
    )
    assert response.status_code == 200
    data = response.json()
    assert data["custom_title"] == "Renamed"
    assert data["category_id"] == str(category.id)
    assert data["retention_days"] == 90


@pytest.mark.asyncio
async def test_non_admin_cannot_clear_retention_with_an_explicit_null(
    client: AsyncClient, auth_headers: dict, db_session: AsyncSession
):
    """Retention is infrastructure — an explicit null is still an admin write."""
    feed = Feed(
        title="Guarded",
        url="https://guarded.example.com/rss",
        feed_type="rss",
        retention_days=90,
    )
    db_session.add(feed)
    await db_session.flush()

    response = await client.put(
        f"/api/feeds/{feed.id}",
        json={"retention_days": None},
        headers=auth_headers,
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"


@pytest.mark.asyncio
async def test_ai_analysis_can_be_disabled_without_disabling_autolinking(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """AI analysis can be turned off on its own; otherwise the only way to quiet it is mode="none"."""
    feed = Feed(
        title="Noisy",
        url="https://noisy.example.com/rss",
        feed_type="rss",
        intel_extraction_mode="selective",
    )
    db_session.add(feed)
    await db_session.flush()
    assert feed.ai_analysis_enabled is True

    response = await client.put(
        f"/api/feeds/{feed.id}",
        json={"ai_analysis_enabled": False},
        headers=admin_headers,
    )
    assert response.status_code == 200
    data = response.json()
    assert data["ai_analysis_enabled"] is False
    # Autolinking is untouched; keeping it on is what this field is for.
    assert data["intel_extraction_mode"] == "selective"


@pytest.mark.asyncio
async def test_ai_analysis_toggle_is_admin_only(client: AsyncClient, auth_headers: dict, db_session: AsyncSession):
    feed = Feed(title="Guard", url="https://guard-ai.example.com/rss", feed_type="rss")
    db_session.add(feed)
    await db_session.flush()

    response = await client.put(
        f"/api/feeds/{feed.id}",
        json={"ai_analysis_enabled": False},
        headers=auth_headers,
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_analysis_is_not_queued_for_a_feed_with_ai_off(db_session: AsyncSession, monkeypatch):
    """The switch has to actually stop the enqueue, not just store a bool."""
    from app.config import settings as env_settings
    from app.models.entry import Entry
    from app.services.entry_analysis import enqueue_entry_analysis

    monkeypatch.setattr(env_settings, "ai_one_pass_enabled", True)

    feed = Feed(
        title="AI off",
        url="https://ai-off.example.com/rss",
        feed_type="rss",
        ai_analysis_enabled=False,
    )
    db_session.add(feed)
    await db_session.flush()

    entry = Entry(feed_id=feed.id, title="Something", url="https://ai-off.example.com/a", guid="ai-off-1")
    db_session.add(entry)
    await db_session.flush()

    assert await enqueue_entry_analysis(db_session, entry.id) is None


@pytest.mark.asyncio
async def test_feed_pipeline_reports_legacy_while_the_engine_is_off(
    client: AsyncClient, auth_headers: dict, db_session: AsyncSession
):
    """With no plan engine, the Feed booleans are authoritative — say so."""
    feed = Feed(title="Plain", url="https://plain.example.com/rss", feed_type="rss")
    db_session.add(feed)
    await db_session.flush()

    response = await client.get(f"/api/feeds/{feed.id}/pipeline", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["engine_enabled"] is False
    assert set(data["decided_by"].values()) == {"legacy"}
    assert "autolink" in data["stages"]


@pytest.mark.asyncio
async def test_feed_pipeline_names_the_scope_that_overrode_a_stage(
    client: AsyncClient, auth_headers: dict, db_session: AsyncSession, monkeypatch
):
    """Feed scope beats global, and the pane needs to be told which won."""
    from app.config import settings as env_settings
    from app.models.pipeline_plan import PipelinePlan

    monkeypatch.setattr(env_settings, "pipeline_engine_enabled", True)

    feed = Feed(title="Planned", url="https://planned.example.com/rss", feed_type="rss")
    db_session.add(feed)
    await db_session.flush()

    db_session.add_all(
        [
            PipelinePlan(name="global", scope_type="global", scope_id=None, stages={"autolink": {"enabled": False}}),
            PipelinePlan(name="feed", scope_type="feed", scope_id=feed.id, stages={"autolink": {"enabled": True}}),
        ]
    )
    await db_session.flush()

    response = await client.get(f"/api/feeds/{feed.id}/pipeline", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["engine_enabled"] is True
    assert data["decided_by"]["autolink"] == "feed"
    assert data["stages"]["autolink"]["enabled"] is True
    # A stage no plan touched still reads from the Feed booleans.
    assert data["decided_by"]["score"] == "legacy"


@contextlib.asynccontextmanager
async def _worker_session_on(db: AsyncSession):
    """Hand the task the test's own session so it sees uncommitted fixtures.

    `_extract_entry_intel` opens its own worker session, which cannot see the
    test transaction. Without this the task logs "Entry not found" and returns
    zeroes, which would make a "nothing was extracted" assertion pass for the
    wrong reason.
    """
    yield db


async def _run_extract(
    db_session: AsyncSession, monkeypatch, feed: Feed, text: str, metadata: dict | None = None
) -> dict:
    from app.models.entry import Entry
    from app.workers import intel_feed_tasks

    db_session.add(feed)
    await db_session.flush()
    entry = Entry(
        feed_id=feed.id,
        title="Advisory",
        url=f"https://{uuid.uuid4().hex}.example.com/a",
        guid=uuid.uuid4().hex,
        content_text=text,
        metadata_=metadata or {},
    )
    db_session.add(entry)
    await db_session.flush()

    monkeypatch.setattr(intel_feed_tasks, "_get_worker_session", lambda: _worker_session_on(db_session))
    # The real commit would end the test transaction.
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    return await intel_feed_tasks._extract_entry_intel(str(entry.id))


@pytest.mark.asyncio
async def test_regex_pass_is_skipped_when_only_rule_extraction_is_on(db_session: AsyncSession, monkeypatch):
    """The NVD/CVE pass has to honor its own flag.

    Both halves of `extract_entry_intel_task` share one dispatch gate
    (`auto_extract_on_ingest or extract_detection_rules`), so the regex half
    must re-check its own flag. Without that check, turning "look up CVEs in
    NVD" off did nothing as long as rule extraction was on.
    """
    feed = Feed(
        title="Rules only",
        url="https://rules-only.example.com/rss",
        feed_type="rss",
        auto_extract_on_ingest=False,
        extract_detection_rules=True,
    )
    stats = await _run_extract(db_session, monkeypatch, feed, "Patch CVE-2026-10101 now. See also T1059.")
    assert stats["ttps"] == 0
    assert stats["cves"] == 0


@pytest.mark.asyncio
async def test_regex_pass_runs_when_its_own_flag_is_on(db_session: AsyncSession, monkeypatch):
    """The companion to the test above — otherwise it could pass vacuously."""
    from app.models.ttp import TTP

    db_session.add(TTP(technique_id="T1059", technique_name="Command and Scripting Interpreter"))
    await db_session.flush()

    feed = Feed(
        title="Regex on",
        url="https://regex-on.example.com/rss",
        feed_type="rss",
        auto_extract_on_ingest=True,
        extract_detection_rules=False,
    )
    stats = await _run_extract(db_session, monkeypatch, feed, "Patch CVE-2026-10102 now. See also T1059.")
    assert stats["ttps"] >= 1


_YARA_RULE = """Detection:

rule Mode_None_Probe
{
    strings:
        $a = "mode-none-probe-string"
    condition:
        $a
}
"""


def _extract_feed(mode: str) -> Feed:
    return Feed(
        title=f"Extract {mode}",
        url=f"https://extract-{mode}-{uuid.uuid4().hex[:8]}.example.com/rss",
        feed_type="rss",
        intel_extraction_mode=mode,
        auto_extract_on_ingest=True,
        extract_detection_rules=True,
    )


async def _extracted_records(db_session: AsyncSession, cve_id: str) -> tuple[int, int]:
    from sqlalchemy import func, select

    from app.models.cve import CVE
    from app.models.detection_rule import DetectionRule

    cves = (await db_session.execute(select(func.count()).select_from(CVE).where(CVE.cve_id == cve_id))).scalar()
    rules = (
        await db_session.execute(
            select(func.count()).select_from(DetectionRule).where(DetectionRule.title == "Mode_None_Probe")
        )
    ).scalar()
    return cves, rules


@pytest.mark.asyncio
async def test_mode_none_feed_extracts_nothing_even_with_both_switches_on(
    db_session: AsyncSession, monkeypatch, test_user
):
    """ "Analyze this feed" off has to stop the CVE/NVD pass and rule saving too.

    When the extract task read only the two per-feed switches, a feed set to
    mode none kept creating CVE records and saving rules while the feed modal
    showed both rows grayed out.
    """
    stats = await _run_extract(
        db_session, monkeypatch, _extract_feed("none"), "Patch CVE-2026-10301 now.\n" + _YARA_RULE
    )
    assert stats == {"ttps": 0, "cves": 0, "mitigations": 0, "detection_rules": 0}
    assert await _extracted_records(db_session, "CVE-2026-10301") == (0, 0)


@pytest.mark.asyncio
async def test_full_mode_feed_still_extracts_cves_and_rules(db_session: AsyncSession, monkeypatch, test_user):
    """The companion: same text, same switches, mode full — records appear.

    `test_user` matters in both: rules are attributed to the system user, and
    with no user at all the rule half would skip for the wrong reason.
    """
    stats = await _run_extract(
        db_session, monkeypatch, _extract_feed("full"), "Patch CVE-2026-10302 now.\n" + _YARA_RULE
    )
    assert stats["cves"] == 1
    assert stats["detection_rules"] == 1
    assert await _extracted_records(db_session, "CVE-2026-10302") == (1, 1)


@pytest.mark.asyncio
@pytest.mark.parametrize(("mode", "expected_calls"), [("none", 0), ("full", 1)])
async def test_github_import_respects_mode_none(db_session: AsyncSession, monkeypatch, test_user, mode, expected_calls):
    """GitHub repo entries take the import branch before the regex passes, so
    the mode check has to sit ahead of it."""
    from app.services import github_rule_import

    calls = []

    async def fake_import(db, entry, user_id):
        calls.append(entry.id)
        return {"rule_count": 1}

    monkeypatch.setattr(github_rule_import, "process_github_entry", fake_import)
    stats = await _run_extract(
        db_session,
        monkeypatch,
        _extract_feed(mode),
        "title: Probe\nlogsource: {}\ndetection: {}",
        metadata={"content_type": "sigma", "raw_content": "title: Probe"},
    )
    assert len(calls) == expected_calls
    assert stats["detection_rules"] == expected_calls


@pytest.mark.parametrize(
    ("mode", "auto", "rules", "expected"),
    [
        ("none", True, True, False),
        ("none", True, False, False),
        ("full", False, False, False),
        ("full", True, False, True),
        ("manual", False, True, True),
        ("selective", True, True, True),
    ],
)
def test_ingest_dispatch_skips_extract_stage_for_mode_none(mode, auto, rules, expected):
    """Every ingest dispatch and the synthesized plan read one gate."""
    from app.pipeline.plans import feed_runs_extraction, synthesize_from_feed

    feed = Feed(
        title="Gate",
        url="https://gate.example.com/rss",
        feed_type="rss",
        intel_extraction_mode=mode,
        auto_extract_on_ingest=auto,
        extract_detection_rules=rules,
    )
    assert feed_runs_extraction(feed) is expected
    assert synthesize_from_feed(feed)["extract"]["enabled"] is expected


@pytest.mark.asyncio
async def test_extended_feed_types_track_the_adapter_registry():
    """A second hand-written feed-type set is a second thing that can drift."""
    from app.adapters import _EXTENDED_ADAPTERS
    from app.api.feeds import _EXTENDED_FEED_TYPES

    assert set(_EXTENDED_FEED_TYPES) == set(_EXTENDED_ADAPTERS)


@pytest.mark.asyncio
async def test_bulk_category_update_stamps_the_review_date(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """Rating a whole category stamps `last_reviewed_at` on every feed in it.

    The single-feed PUT stamps it on any assessment change. Without the same in
    the bulk path, every feed in the category still read "never assessed" in the
    Overview pane right after it was rated.
    """
    from app.models.category import Category

    category = Category(name="Bulk assessed")
    db_session.add(category)
    await db_session.flush()

    feeds = [
        Feed(
            title=f"Bulk {i}",
            url=f"https://bulk-{i}.example.com/rss",
            feed_type="rss",
            category_id=category.id,
        )
        for i in range(2)
    ]
    db_session.add_all(feeds)
    await db_session.flush()

    response = await client.put(
        f"/api/feeds/category/{category.id}/bulk-update",
        json={"reliability_rating": "B", "timeliness_rating": "good", "relevance_rating": "high"},
        headers=admin_headers,
    )
    assert response.status_code == 200

    for feed in feeds:
        await db_session.refresh(feed)
        assert feed.reliability_rating == "B"
        assert feed.timeliness_rating == "good"
        assert feed.relevance_rating == "high"
        assert feed.last_reviewed_at is not None


@pytest.mark.asyncio
async def test_bulk_category_update_leaves_unsent_fields_alone(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """ "Leave as they are" is the default on every control, so unsent fields must not change."""
    from app.models.category import Category

    category = Category(name="Bulk untouched")
    db_session.add(category)
    await db_session.flush()

    feed = Feed(
        title="Untouched",
        url="https://bulk-untouched.example.com/rss",
        feed_type="rss",
        category_id=category.id,
        fetch_interval_minutes=360,
        reliability_rating="A",
        extract_tools=False,
    )
    db_session.add(feed)
    await db_session.flush()

    response = await client.put(
        f"/api/feeds/category/{category.id}/bulk-update",
        json={"ai_analysis_enabled": False},
        headers=admin_headers,
    )
    assert response.status_code == 200

    await db_session.refresh(feed)
    assert feed.ai_analysis_enabled is False
    assert feed.fetch_interval_minutes == 360
    assert feed.reliability_rating == "A"
    assert feed.extract_tools is False
    # Nothing in the assessment block changed, so the review date stays unset.
    assert feed.last_reviewed_at is None


@pytest.mark.asyncio
async def test_bulk_category_update_cannot_overwrite_analyst_notes(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """The bulk endpoint must not replace the notes on every feed in a category,
    since there is no undo. Notes are edited one feed at a time."""
    from app.models.category import Category

    category = Category(name="Notes guarded")
    db_session.add(category)
    await db_session.flush()

    feed = Feed(
        title="Has notes",
        url="https://notes-guarded.example.com/rss",
        feed_type="rss",
        category_id=category.id,
        analyst_notes="Hard-won context about this source.",
    )
    db_session.add(feed)
    await db_session.flush()

    response = await client.put(
        f"/api/feeds/category/{category.id}/bulk-update",
        json={"analyst_notes": "wiped", "reliability_rating": "C"},
        headers=admin_headers,
    )
    assert response.status_code == 200

    await db_session.refresh(feed)
    assert feed.analyst_notes == "Hard-won context about this source."
    # The rest of the request still applied.
    assert feed.reliability_rating == "C"


@pytest.mark.asyncio
async def test_single_feed_update_still_writes_analyst_notes(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """The companion guard: dropping it from the bulk body must not drop it here."""
    feed = Feed(title="Notes ok", url="https://notes-ok.example.com/rss", feed_type="rss")
    db_session.add(feed)
    await db_session.flush()

    response = await client.put(
        f"/api/feeds/{feed.id}",
        json={"analyst_notes": "Fast on ransomware."},
        headers=admin_headers,
    )
    assert response.status_code == 200
    assert response.json()["analyst_notes"] == "Fast on ransomware."


@pytest.mark.asyncio
async def test_feed_health_lists_dead_feeds(
    client: AsyncClient, auth_headers: dict, test_user: User, db_session: AsyncSession
):
    """Auto-paused feeds are reported as dead, apart from feeds switched off by hand."""
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    dead = Feed(
        title="Gone",
        url="https://gone.example/rss",
        feed_type="rss",
        is_active=False,
        error_count=900,
        last_error="HTTP 404",
        error_since=now - timedelta(days=45),
        auto_paused_at=now - timedelta(days=1),
    )
    off = Feed(title="Off", url="https://off.example/rss", feed_type="rss", is_active=False)
    failing = Feed(
        title="Failing",
        url="https://fail.example/rss",
        feed_type="rss",
        error_count=5,
        last_error="HTTP 403",
        error_since=now - timedelta(days=3),
    )
    db_session.add_all([dead, off, failing])
    await db_session.flush()

    response = await client.get("/api/feeds/health", headers=auth_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["summary"]["dead"] == 1
    assert [f["title"] for f in data["dead_feeds"]] == ["Gone"]
    assert data["dead_feeds"][0]["failing_for_days"] == 45
    assert data["dead_feeds"][0]["auto_paused_at"] is not None
    assert [f["title"] for f in data["disabled_feeds"]] == ["Off"]
    erroring = next(f for f in data["erroring_feeds"] if f["title"] == "Failing")
    assert erroring["failing_for_days"] == 3 and erroring["auto_paused_at"] is None


@pytest.mark.asyncio
async def test_resume_feed_is_admin_only_and_clears_the_streak(
    client: AsyncClient, auth_headers: dict, admin_headers: dict, db_session: AsyncSession
):
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    dead = Feed(
        title="Gone",
        url="https://gone2.example/rss",
        feed_type="rss",
        is_active=False,
        error_count=900,
        last_error="HTTP 404",
        error_since=now - timedelta(days=45),
        auto_paused_at=now,
    )
    db_session.add(dead)
    await db_session.flush()

    response = await client.post(f"/api/feeds/{dead.id}/resume", headers=auth_headers)
    assert response.status_code == 403

    response = await client.post(f"/api/feeds/{dead.id}/resume", headers=admin_headers)
    assert response.status_code == 200
    assert response.json() == {"id": str(dead.id), "is_active": True}
    await db_session.refresh(dead)
    assert dead.is_active and dead.auto_paused_at is None
    assert dead.error_count == 0 and dead.last_error is None and dead.error_since is None


@pytest.mark.asyncio
async def test_pause_feed_is_admin_only_and_pauses_the_pool(
    client: AsyncClient, auth_headers: dict, admin_headers: dict, db_session: AsyncSession
):
    """The Feeds view's Pause on an erroring feed: the PUT toggle writes only
    the caller's subscription, so this endpoint is what stops the polling."""
    failing = Feed(
        title="Failing",
        url="https://failing2.example/rss",
        feed_type="rss",
        is_active=True,
        error_count=12,
        last_error="HTTP 503",
    )
    db_session.add(failing)
    await db_session.flush()

    response = await client.post(f"/api/feeds/{failing.id}/pause", headers=auth_headers)
    assert response.status_code == 403

    response = await client.post(f"/api/feeds/{failing.id}/pause", headers=admin_headers)
    assert response.status_code == 200
    assert response.json() == {"id": str(failing.id), "is_active": False}
    await db_session.refresh(failing)
    assert failing.is_active is False and failing.auto_paused_at is None
    assert failing.error_count == 12 and failing.last_error == "HTTP 503"

    health = (await client.get("/api/feeds/health", headers=admin_headers)).json()
    assert "Failing" in [f["title"] for f in health["disabled_feeds"]]
    assert "Failing" not in [f["title"] for f in health["erroring_feeds"]]


@pytest.mark.asyncio
async def test_remove_feed_for_everyone_unsubscribes_all_and_keeps_entries(
    client: AsyncClient, auth_headers: dict, admin_headers: dict, db_session: AsyncSession, test_user, admin_user
):
    """DELETE /feeds/{id} unsubscribes only the caller; the Feeds view's Remove
    is for everyone, so a dead feed leaves every reader's list."""
    from sqlalchemy import select

    from app.models.entry import Entry
    from app.models.user_feed_subscription import UserFeedSubscription

    dead = Feed(title="Dead", url="https://dead3.example/rss", feed_type="rss", is_active=True)
    db_session.add(dead)
    await db_session.flush()
    for u in (test_user, admin_user):
        db_session.add(UserFeedSubscription(user_id=u.id, feed_id=dead.id))
    entry = Entry(feed_id=dead.id, title="Kept", url="https://dead3.example/a", guid="dead3-a")
    db_session.add(entry)
    await db_session.flush()

    assert (await client.post(f"/api/feeds/{dead.id}/remove", headers=auth_headers)).status_code == 403

    response = await client.post(f"/api/feeds/{dead.id}/remove", headers=admin_headers)
    assert response.status_code == 200
    assert response.json() == {"id": str(dead.id), "is_active": False, "unsubscribed": 2}
    await db_session.refresh(dead)
    assert dead.is_active is False
    left = await db_session.execute(select(UserFeedSubscription).where(UserFeedSubscription.feed_id == dead.id))
    assert left.scalars().all() == []
    assert await db_session.get(Entry, entry.id) is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("skip_shorts", [True, False])
async def test_create_youtube_feed_honors_skip_shorts(
    client: AsyncClient, auth_headers: dict, db_session: AsyncSession, skip_shorts: bool
):
    """The Add Feed dialog's Skip Shorts box wins over the user's default."""
    found = FeedDiscoverResult(
        url="https://www.youtube.com/feeds/videos.xml?channel_id=UC1234567890abcdef",
        title="Black Hat",
        feed_type="youtube",
        description=None,
    )
    with (
        patch("app.api.feeds.discover_feed", return_value=found),
        patch("app.workers.feed_tasks.fetch_feed.delay"),
    ):
        response = await client.post(
            "/api/feeds",
            json={"url": "https://www.youtube.com/@BlackHatOfficialYT", "exclude_shorts": skip_shorts},
            headers=auth_headers,
        )
    assert response.status_code == 201
    feed = await db_session.get(Feed, uuid.UUID(response.json()["id"]))
    assert bool((feed.adapter_config or {}).get("exclude_shorts")) is skip_shorts


@pytest.mark.asyncio
async def test_preview_link_suggests_category_and_interval(client: AsyncClient, auth_headers: dict):
    from app.services.link_preview import LinkPreview

    async def fake_identify(url: str) -> LinkPreview:
        return LinkPreview(kind="github", title="owner/project", feed_type="github_repo", url=url, github={})

    with patch("app.services.link_preview._identify", fake_identify):
        response = await client.post(
            "/api/feeds/preview", json={"url": "github.com/owner/project"}, headers=auth_headers
        )
    assert response.status_code == 200
    data = response.json()
    assert data["kind"] == "github"
    assert data["url"] == "https://github.com/owner/project"
    assert data["fetch_interval_minutes"] == 1440
    assert data["suggested_category_id"] is None


@pytest.mark.asyncio
async def test_preview_link_rejects_a_non_link(client: AsyncClient, auth_headers: dict):
    response = await client.post("/api/feeds/preview", json={"url": "ransomware"}, headers=auth_headers)
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_category_suggestion_is_routed_before_feed_id(client: AsyncClient, auth_headers: dict):
    response = await client.get("/api/feeds/category-suggestion", params={"feed_type": "nvd"}, headers=auth_headers)
    assert response.status_code == 200
    assert response.json() == {"category_id": None}
