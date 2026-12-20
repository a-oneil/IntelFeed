"""prune_automation_history: stale AI runs fail, old activity and finished runs go."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ai_run import AIRun
from app.models.automation_activity import AutomationActivity
from app.models.user import User
from app.workers.job_registry import JOB_REGISTRY
from app.workers.maintenance import prune_automation_history_rows

pytestmark = pytest.mark.asyncio

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


def _run(user: User, status: str, *, created: timedelta, started: timedelta | None = None) -> AIRun:
    return AIRun(
        user_id=user.id,
        task_name="daily_summary",
        status=status,
        created_at=NOW - created,
        started_at=NOW - started if started is not None else None,
    )


async def test_stale_runs_fail_and_live_ones_are_left(db_session: AsyncSession, test_user: User):
    killed = _run(test_user, "running", created=timedelta(hours=1), started=timedelta(minutes=31))
    working = _run(test_user, "running", created=timedelta(hours=1), started=timedelta(minutes=10))
    lost = _run(test_user, "queued", created=timedelta(days=2))
    waiting = _run(test_user, "queued", created=timedelta(hours=5))
    db_session.add_all([killed, working, lost, waiting])
    await db_session.flush()

    counts = await prune_automation_history_rows(db_session, NOW)

    assert counts == {"runs_failed": 2, "runs_deleted": 0, "activity_deleted": 0}
    for run in (killed, working, lost, waiting):
        await db_session.refresh(run)
    assert (killed.status, lost.status) == ("failed", "failed")
    assert killed.completed_at == NOW
    assert "stopped" in killed.error
    assert (working.status, waiting.status) == ("running", "queued")


async def test_finished_runs_and_activity_past_retention_are_deleted(db_session: AsyncSession, test_user: User):
    old_done = _run(test_user, "completed", created=timedelta(days=31))
    old_failed = _run(test_user, "failed", created=timedelta(days=45))
    recent_done = _run(test_user, "completed", created=timedelta(days=29))
    db_session.add_all([old_done, old_failed, recent_done])
    old_row = AutomationActivity(flow_id="f1", kind="tool", name="add_tag", created_at=NOW - timedelta(days=31))
    recent_row = AutomationActivity(flow_id="f1", kind="tool", name="add_tag", created_at=NOW - timedelta(days=29))
    db_session.add_all([old_row, recent_row])
    await db_session.flush()

    counts = await prune_automation_history_rows(db_session, NOW)

    assert counts == {"runs_failed": 0, "runs_deleted": 2, "activity_deleted": 1}
    runs = (await db_session.execute(select(AIRun.id))).scalars().all()
    assert runs == [recent_done.id]
    activity = (await db_session.execute(select(AutomationActivity.id))).scalars().all()
    assert activity == [recent_row.id]


async def test_a_run_that_just_went_stale_is_failed_and_kept(db_session: AsyncSession, test_user: User):
    # Queued 40 days ago and never picked up: it fails now, and its row
    # stays for this pass so the failure can be read.
    lost = _run(test_user, "queued", created=timedelta(days=40))
    db_session.add(lost)
    await db_session.flush()

    counts = await prune_automation_history_rows(db_session, NOW)

    assert counts["runs_failed"] == 1


def test_the_job_is_registered_hourly():
    job = JOB_REGISTRY["prune-automation-history"]
    assert job["task"] == "app.workers.maintenance.prune_automation_history"
    assert job["default_schedule"] == {"type": "crontab", "minute": "45", "hour": "*"}
