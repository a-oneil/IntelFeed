"""Requested runs: queue_task marks the run, tracking records it and emits
job.completed when it finishes. Scheduled runs emit no job.completed."""

import json

import pytest

from app.services import task_runs
from app.workers import task_tracking

pytestmark = pytest.mark.asyncio


class _FakeTask:
    name = "app.workers.entity_maintenance_tasks.review_duplicate_entities"

    def __init__(self):
        self.sent = []

    def apply_async(self, **options):
        self.sent.append(options)


class _FakeRedis:
    def __init__(self):
        self.store = {}

    async def set(self, key, value, ex=None):
        self.store[key] = value


async def test_queue_task_marks_then_queues_under_its_own_id(monkeypatch):
    fake_redis = _FakeRedis()

    async def _get_redis():
        return fake_redis

    monkeypatch.setattr("app.services.redis_client.get_redis", _get_redis)
    task = _FakeTask()
    task_id = await task_runs.queue_task(task, queue="ai", user_id="u-1")

    assert task.sent == [{"args": [], "kwargs": None, "task_id": task_id, "queue": "ai"}]
    mark = json.loads(fake_redis.store[task_runs.MARK_PREFIX + task_id])
    assert mark == {"by": "u-1"}


def _run_postrun(monkeypatch, task_name: str, mark: dict | None, retval=None, state="SUCCESS", cleared=None):
    recorded = []
    monkeypatch.setattr(task_tracking, "_request_mark", lambda task_id: mark)
    monkeypatch.setattr(task_tracking, "_clear_mark", lambda task_id: cleared is not None and cleared.append(task_id))
    monkeypatch.setattr(task_tracking, "_record_run", lambda *a, **kw: recorded.append((a, kw)))

    class _Req:
        pass

    class _Task:
        name = task_name
        request = _Req()

    task_tracking._job_run_postrun(task_id="t-1", task=_Task(), state=state, retval=retval)
    return recorded


async def test_requested_run_is_recorded(monkeypatch):
    name = "app.workers.entity_maintenance_tasks.review_duplicate_entities"
    recorded = _run_postrun(monkeypatch, name, {"by": "u-1"}, retval={"pairs": 12, "proposed": 3})
    assert len(recorded) == 1
    assert recorded[0][1]["mark"] == {"by": "u-1"}


async def test_requestable_task_nobody_requested_is_not_recorded(monkeypatch):
    # The dispatcher's feed fetches: same task, no mark, no row.
    assert _run_postrun(monkeypatch, "app.workers.feed_tasks.fetch_feed", None) == []


async def test_untracked_task_is_ignored(monkeypatch):
    assert _run_postrun(monkeypatch, "app.workers.some_module.per_entry_task", {"by": "u-1"}) == []


async def test_scheduled_job_is_recorded_without_a_mark(monkeypatch):
    name = next(iter(task_tracking.KNOWN_JOB_TASKS))
    recorded = _run_postrun(monkeypatch, name, None, retval={"done": 1})
    assert len(recorded) == 1 and recorded[0][1]["mark"] is None


async def test_system_flow_jobs_are_requestable_not_scheduled():
    for path in (
        "app.workers.entity_maintenance_tasks.review_duplicate_entities",
        "app.workers.maintenance.generate_threat_briefs",
        "app.workers.daily_summary_tasks.generate_daily_summaries",
    ):
        assert path in task_tracking.REQUESTABLE_TASKS
        assert path not in task_tracking.KNOWN_JOB_TASKS


async def _record(monkeypatch, db_session, *, status, mark, detail=None, error=None):
    import contextlib

    pending = []

    @contextlib.asynccontextmanager
    async def _session():
        yield db_session

    monkeypatch.setattr("app.workers.db.worker_session", _session)
    monkeypatch.setattr("app.workers.db.run_async", lambda coro: pending.append(coro))
    task_tracking._record_run(
        "app.workers.entity_maintenance_tasks.review_duplicate_entities",
        "t-42",
        status,
        None,
        error,
        detail=detail,
        mark=mark,
    )
    for coro in pending:
        await coro


async def test_requested_run_success_emits_job_completed_with_counts(monkeypatch, db_session, outbox_events):
    await _record(
        monkeypatch,
        db_session,
        status="success",
        mark={"by": "u-1"},
        detail={"result": {"status": "ok", "pairs": 12, "proposed": 3, "note": "x", "ok": True}},
    )
    (event,) = await outbox_events("job.completed")
    assert event.payload["task_id"] == "t-42"
    assert event.payload["job"] == "review-duplicates"
    assert event.payload["counts"] == {"pairs": 12, "proposed": 3}
    assert event.payload["result"] == "ok"


async def test_scheduled_success_emits_no_job_completed(monkeypatch, db_session, outbox_events):
    await _record(monkeypatch, db_session, status="success", mark=None, detail={"result": {"pairs": 1}})
    assert await outbox_events("job.completed") == []


async def test_failure_carries_the_task_id(monkeypatch, db_session, outbox_events):
    await _record(monkeypatch, db_session, status="error", mark={"by": "u-1"}, error="boom")
    (event,) = await outbox_events("job.failed")
    assert event.payload["task_id"] == "t-42" and event.payload["job"] == "review-duplicates"


async def test_retry_keeps_the_mark_and_success_clears_it(monkeypatch):
    name = "app.workers.feed_tasks.fetch_feed"
    cleared: list = []
    _run_postrun(monkeypatch, name, {"by": "u-1"}, state="RETRY", cleared=cleared)
    assert cleared == []
    recorded = _run_postrun(monkeypatch, name, {"by": "u-1"}, retval={"new": 2}, cleared=cleared)
    assert cleared == ["t-1"]
    assert recorded[0][0][2] == "success" and recorded[0][1]["mark"] == {"by": "u-1"}


async def test_queue_task_records_the_calling_flow(monkeypatch):
    from app.models.outbox_event import clear_flow_cause, set_flow_cause

    fake_redis = _FakeRedis()

    async def _get_redis():
        return fake_redis

    monkeypatch.setattr("app.services.redis_client.get_redis", _get_redis)
    set_flow_cause("tab-1", 2)
    try:
        task_id = await task_runs.queue_task(_FakeTask(), user_id="u-1")
    finally:
        clear_flow_cause()
    mark = json.loads(fake_redis.store[task_runs.MARK_PREFIX + task_id])
    assert mark == {"by": "u-1", "flow": "tab-1", "depth": 3}


async def test_job_completed_carries_the_requesting_flow(monkeypatch, db_session, outbox_events):
    await _record(
        monkeypatch,
        db_session,
        status="success",
        mark={"by": "u-1", "flow": "tab-1", "depth": 3},
        detail={"result": {"pairs": 1}},
    )
    (event,) = await outbox_events("job.completed")
    assert event.caused_by_flow == "tab-1" and event.depth == 3


async def test_job_completed_past_the_depth_limit_is_not_written(monkeypatch, db_session, outbox_events):
    from app.models.outbox_event import MAX_DEPTH

    await _record(
        monkeypatch,
        db_session,
        status="success",
        mark={"by": "u-1", "flow": "tab-1", "depth": MAX_DEPTH + 1},
        detail={"result": {"pairs": 1}},
    )
    assert await outbox_events("job.completed") == []


async def test_source_synced_only_for_a_finished_run_with_nested_counts(monkeypatch, db_session, outbox_events):
    source_job = next(key for key, job in task_tracking.JOB_REGISTRY.items() if job.get("source"))
    task_name = task_tracking.JOB_REGISTRY[source_job]["task"]

    async def record(status):
        import contextlib

        pending = []

        @contextlib.asynccontextmanager
        async def _session():
            yield db_session

        monkeypatch.setattr("app.workers.db.worker_session", _session)
        monkeypatch.setattr("app.workers.db.run_async", lambda coro: pending.append(coro))
        task_tracking._record_run(
            task_name, "t-9", status, None, None, detail={"result": {"source": 7, "fetched": 3}}, mark=None
        )
        for coro in pending:
            await coro

    await record("retry")
    assert await outbox_events("source.synced") == []
    await record("success")
    (event,) = await outbox_events("source.synced")
    assert event.payload == {"source": source_job, "counts": {"source": 7, "fetched": 3}}
