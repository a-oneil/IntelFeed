"""daily_summary.generated and threat_brief.generated fire only when something was written."""

import pytest

from app.workers import daily_summary_tasks, maintenance


def _record_emits(monkeypatch, module) -> list:
    """Run the task wrapper without a loop: stubs return plain values."""
    emitted: list = []

    def emit(type, **kwargs):
        emitted.append((type, kwargs.get("payload")))

    monkeypatch.setattr(module, "run_async", lambda value: value)
    monkeypatch.setattr(module, "emit_event_standalone", emit)
    return emitted


@pytest.mark.parametrize(
    "result",
    [
        {"status": "ok", "day": "2026-12-01", "generated": 0, "reason": "already_cached"},
        {"status": "ok", "day": "2026-12-01", "generated": 0, "reason": "no_entries"},
        {"status": "ok", "day": "2026-12-01", "generated": 0, "reason": "no_ai"},
        {"status": "skipped", "day": "2026-12-01", "generated": 0, "reason": "daily_summary task not configured"},
        {"status": "error", "day": "2026-12-01", "generated": 0, "error": "timeout"},
    ],
)
def test_daily_summary_emits_nothing_when_no_summary_was_written(monkeypatch, result):
    emitted = _record_emits(monkeypatch, daily_summary_tasks)
    monkeypatch.setattr(daily_summary_tasks, "_generate_daily_summaries", lambda day_key, force: result)
    assert daily_summary_tasks.generate_daily_summaries() == result
    assert emitted == []


def test_daily_summary_emits_when_a_summary_was_written(monkeypatch):
    emitted = _record_emits(monkeypatch, daily_summary_tasks)
    result = {"status": "ok", "day": "2026-12-01", "generated": 1, "entry_count": 12}
    monkeypatch.setattr(daily_summary_tasks, "_generate_daily_summaries", lambda day_key, force: result)
    daily_summary_tasks.generate_daily_summaries()
    assert emitted == [("daily_summary.generated", result)]


def test_threat_briefs_emit_only_when_a_brief_was_written(monkeypatch):
    emitted = _record_emits(monkeypatch, maintenance)
    nothing = {"rows": 4, "generated": 0, "cached": 3, "skipped": 1}
    monkeypatch.setattr(maintenance, "_generate_threat_briefs", lambda limit: nothing)
    maintenance.generate_threat_briefs()
    assert emitted == []

    wrote = {"rows": 4, "generated": 2, "cached": 2, "skipped": 0}
    monkeypatch.setattr(maintenance, "_generate_threat_briefs", lambda limit: wrote)
    maintenance.generate_threat_briefs()
    assert emitted == [("threat_brief.generated", wrote)]
