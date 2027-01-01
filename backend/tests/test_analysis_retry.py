"""Failed AI analyses can be retried: by hand from the Engine, and by the
submit sweep once a provider that was down is answering again."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.models.ai_analysis import AIAnalysisRequest
from app.models.entry import Entry
from app.models.feed import Feed
from app.services.entry_analysis import (
    ANALYSIS_OUTAGE_MAX_ATTEMPTS,
    requeue_failed_analyses,
    requeue_outage_failures,
)

GATEWAY_504 = "Server error '504 Gateway Time-out' for url 'https://ai.example/api/chat'"


async def _request(db, status="failed", *, attempts=3, error=GATEWAY_504, **extra) -> AIAnalysisRequest:
    feed = Feed(title=f"F {uuid.uuid4().hex[:6]}", url=f"https://f.example/{uuid.uuid4()}", feed_type="rss")
    db.add(feed)
    await db.flush()
    entry = Entry(feed_id=feed.id, title="Report", guid=str(uuid.uuid4()), url="https://x.example", content_text="t")
    db.add(entry)
    await db.flush()
    row = AIAnalysisRequest(entry_id=entry.id, status=status, attempts=attempts, error=error, **extra)
    db.add(row)
    await db.flush()
    return row


@pytest.mark.asyncio
async def test_manual_requeue_resets_attempts(db_session):
    failed = await _request(db_session, error="schema validation failed")
    done = await _request(db_session, status="completed", attempts=1, error=None)
    assert await requeue_failed_analyses(db_session) == 1
    await db_session.refresh(failed)
    await db_session.refresh(done)
    assert (failed.status, failed.attempts) == ("pending", 0)
    assert done.status == "completed"


@pytest.mark.asyncio
async def test_sweep_waits_for_the_provider_then_requeues_outage_failures_only(db_session):
    outage = await _request(db_session)
    bad_reply = await _request(db_session, error="could not parse model output")
    spent = await _request(db_session, attempts=ANALYSIS_OUTAGE_MAX_ATTEMPTS)

    # Nothing has completed lately: the provider may still be down.
    assert await requeue_outage_failures(db_session) == 0

    await _request(db_session, status="completed", attempts=1, error=None, completed_at=datetime.now(UTC))
    assert await requeue_outage_failures(db_session) == 1
    for row in (outage, bad_reply, spent):
        await db_session.refresh(row)
    # Attempts are kept, so a row gets one try per sweep up to the cap.
    assert (outage.status, outage.attempts) == ("pending", 3)
    assert bad_reply.status == "failed" and spent.status == "failed"


@pytest.mark.asyncio
async def test_sweep_ignores_a_stale_completion(db_session):
    await _request(db_session)
    await _request(
        db_session, status="completed", attempts=1, error=None, completed_at=datetime.now(UTC) - timedelta(hours=5)
    )
    assert await requeue_outage_failures(db_session) == 0


@pytest.mark.asyncio
async def test_retry_endpoints_requeue_failed_analyses(client, db_session, admin_headers, auth_headers):
    row = await _request(db_session)
    other = await _request(db_session)
    await db_session.commit()

    resp = await client.get(f"/api/engine/entries/{row.entry_id}/runs", headers=admin_headers)
    analyze = {r["stage"]: r for r in resp.json()["runs"]}["analyze"]
    assert analyze["status"] == "error" and analyze["retryable"] is True

    resp = await client.post(f"/api/engine/entries/{row.entry_id}/stages/analyze/retry", headers=auth_headers)
    assert resp.status_code == 403
    resp = await client.post(f"/api/engine/entries/{row.entry_id}/stages/analyze/retry", headers=admin_headers)
    assert resp.status_code == 200 and resp.json()["dispatched"] is True
    await db_session.refresh(row)
    assert (row.status, row.attempts) == ("pending", 0)

    resp = await client.post(
        "/api/engine/pipeline/retry-errors", headers=admin_headers, json={"stage": "analyze", "window": "24h"}
    )
    assert resp.status_code == 200 and resp.json()["by_stage"] == {"analyze": 1}
    await db_session.refresh(other)
    assert other.status == "pending"


@pytest.mark.asyncio
async def test_error_filter_lists_what_the_check_engine_light_counts(client, db_session, admin_headers):
    """The check-engine banner's "Show them" asks the console for status=error
    with no stage. A failed analysis has no pipeline run, and an older entry's
    analysis can fail today: both must show up, and in the errors count."""
    fresh = await _request(db_session, completed_at=datetime.now(UTC))
    old = await _request(db_session, completed_at=datetime.now(UTC))
    old_entry = await db_session.get(Entry, old.entry_id)
    old_entry.created_at = datetime.now(UTC) - timedelta(days=3)
    stale = await _request(db_session, completed_at=datetime.now(UTC) - timedelta(days=2))
    await db_session.commit()

    light = {
        s["name"]: s["runs_24h"]
        for s in (await client.get("/api/engine/pipeline", headers=admin_headers)).json()["stages"]
    }
    assert light["analyze"]["error"] >= 2

    for params in ({"status": "error"}, {"status": "error", "stage": "analyze"}):
        body = (
            await client.get(
                "/api/engine/processing", headers=admin_headers, params={**params, "window": "24h", "limit": 200}
            )
        ).json()
        ids = {e["id"] for e in body["entries"]}
        assert str(fresh.entry_id) in ids and str(old.entry_id) in ids, params
        assert str(stale.entry_id) not in ids, params
        assert body["stats"]["errored"] >= 2
        assert body["stats"]["by_stage_errors"].get("analyze", 0) >= 2
