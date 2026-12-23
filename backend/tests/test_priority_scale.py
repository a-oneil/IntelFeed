"""The 0–10 priority scale: raw signal sums ranked onto a fixed scale.

Entry.priority_raw keeps the engine's unbounded sum (and the ordering);
Entry.priority_score is that sum placed by rank against the trailing 30 days.
"""

import importlib.util
import json
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from app.intelligence import signals
from app.intelligence.signals import (
    DEFAULT_SCALE_CUTOFFS,
    SCALE_ANCHORS,
    compute_scale_cutoffs,
    scale_score,
    scale_score_sql,
)
from app.models.entry import Entry
from app.models.entry_signal import EntrySignal

NOW = datetime.now(UTC)
CUTS = [float(i) for i in range(1, 11)]  # scale reads back the raw sum between 1 and 10


class FakeRedis:
    def __init__(self, data: dict | None = None):
        self.data = dict(data or {})
        self.ttl: dict = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, ex=None):
        self.data[key] = value
        if ex is not None:
            self.ttl[key] = ex

    async def delete(self, *keys):
        for key in keys:
            self.data.pop(key, None)


@pytest.fixture
def fake_redis(monkeypatch):
    redis = FakeRedis()

    async def _get():
        return redis

    monkeypatch.setattr(signals, "get_redis", _get)
    monkeypatch.setattr("app.services.redis_client.get_redis", _get)
    return redis


async def _entry(db_session, feed, raw: float | None, *, score: float | None = None, scored_at=NOW) -> Entry:
    entry = Entry(
        feed_id=feed.id,
        title="Report",
        guid=f"guid-{uuid.uuid4()}",
        url=f"https://example.com/{uuid.uuid4()}",
        content_text="content",
        published_at=NOW,
        priority_raw=raw,
        priority_score=score,
        scored_at=scored_at if raw is not None else None,
    )
    db_session.add(entry)
    await db_session.flush()
    return entry


class TestScaleScore:
    def test_nothing_fired_is_zero(self):
        assert scale_score(0.0, CUTS) == 0.0
        assert scale_score(-0.5, CUTS) == 0.0  # an echo that canceled the rest out

    def test_unscored_stays_unscored(self):
        assert scale_score(None, CUTS) is None

    def test_any_signal_is_at_least_one(self):
        assert scale_score(0.0001, CUTS) == 1.0

    def test_interpolates_between_anchors_to_one_decimal(self):
        assert scale_score(4.24, CUTS) == 4.2
        assert scale_score(4.25, CUTS) == 4.3  # half away from zero, as Postgres rounds
        assert scale_score(7.0, CUTS) == 7.0

    def test_clamps_at_ten(self):
        assert scale_score(10.0, CUTS) == 10.0
        assert scale_score(250.0, CUTS) == 10.0

    def test_monotonic_on_real_cutoffs(self):
        raws = [i / 100 for i in range(0, 700)]
        scaled = [scale_score(r, DEFAULT_SCALE_CUTOFFS) for r in raws]
        assert scaled == sorted(scaled)

    def test_tied_cutoffs_do_not_divide_by_zero(self):
        tied = [0.1, 0.2, 0.2, 0.2, 0.5, 0.8, 1.0, 1.5, 2.0, 3.0]
        assert scale_score(0.2, tied) == 4.0  # the highest of the tied anchors
        assert scale_score(0.15, tied) == 1.5

    def test_top_heavy(self):
        """A 9 starts at the 95th percentile and a 10 at the 99th."""
        anchors = dict(SCALE_ANCHORS)
        assert anchors[9.0] == 0.95
        assert anchors[10.0] == 0.99


@pytest.mark.asyncio
async def test_sql_mapping_matches_python(db_session, test_feed):
    cuts = list(DEFAULT_SCALE_CUTOFFS)
    cuts[2] = cuts[1]  # include a tied pair, as real cutoffs have
    raws = [-1.0, 0.0, 0.001, 0.002, 0.19, 0.191, 0.3, 0.9, 1.55, 2.0, 3.3, 4.89, 4.9, 12.0]
    for raw in raws:
        await _entry(db_session, test_feed, raw)
    rows = (await db_session.execute(select(Entry.priority_raw, scale_score_sql(Entry.priority_raw, cuts)))).all()
    for raw, sql_value in rows:
        assert sql_value == pytest.approx(scale_score(raw, cuts)), raw


@pytest.mark.asyncio
async def test_sql_and_python_round_exact_halves_alike(db_session, test_feed):
    """An exact half must round the same both ways, or the nightly job rewrites it every night."""
    raws = [1.05, 2.15, 2.25, 3.35, 4.25, 4.45, 5.55, 6.65, 7.75, 8.85, 9.95]
    for raw in raws:
        await _entry(db_session, test_feed, raw)
    rows = (await db_session.execute(select(Entry.priority_raw, scale_score_sql(Entry.priority_raw, CUTS)))).all()
    assert len(rows) == len(raws)
    for raw, sql_value in rows:
        assert sql_value == scale_score(raw, CUTS), raw


@pytest.mark.asyncio
async def test_cutoffs_need_a_real_sample(db_session, test_feed):
    for i in range(10):
        await _entry(db_session, test_feed, 0.1 * (i + 1))
    assert await compute_scale_cutoffs(db_session) is None


@pytest.mark.asyncio
async def test_cutoffs_come_from_positive_recent_scores(db_session, test_feed):
    for i in range(100):
        await _entry(db_session, test_feed, float(i + 1))
    for _ in range(50):
        await _entry(db_session, test_feed, 0.0)  # zeros don't drag the scale down
    await _entry(db_session, test_feed, 999.0, scored_at=NOW - timedelta(days=45))  # outside the window
    cuts = await compute_scale_cutoffs(db_session)
    assert cuts is not None and len(cuts) == len(SCALE_ANCHORS)
    assert cuts[0] == 1.0
    assert cuts[-1] == pytest.approx(99.01)
    assert cuts == sorted(cuts)


@pytest.mark.asyncio
async def test_cached_cutoffs_win(fake_redis):
    fake_redis.data[signals.SCALE_CUTOFFS_REDIS_KEY] = json.dumps(CUTS)
    assert await signals.get_scale_cutoffs() == CUTS


@pytest.mark.asyncio
async def test_cutoffs_miss_computes_and_caches(db_session, test_feed, fake_redis):
    for i in range(60):
        await _entry(db_session, test_feed, float(i + 1))
    cuts = await signals.get_scale_cutoffs(db_session)
    assert cuts != list(DEFAULT_SCALE_CUTOFFS)
    assert json.loads(fake_redis.data[signals.SCALE_CUTOFFS_REDIS_KEY]) == cuts
    # Only a stopgap until the nightly job writes the durable copy.
    assert fake_redis.ttl[signals.SCALE_CUTOFFS_REDIS_KEY] == signals.SCALE_CUTOFFS_MISS_TTL


@pytest.mark.asyncio
async def test_cutoffs_miss_without_session_uses_defaults(fake_redis):
    assert await signals.get_scale_cutoffs() == list(DEFAULT_SCALE_CUTOFFS)


@pytest.mark.asyncio
async def test_score_entry_stores_raw_and_scaled(db_session, test_feed, fake_redis, monkeypatch):
    from app.intelligence.signals import SignalHit
    from app.workers.signal_tasks import score_entry

    fake_redis.data[signals.SCALE_CUTOFFS_REDIS_KEY] = json.dumps(CUTS)

    async def two_hits(db, entry):
        return [SignalHit("kev_added", 1.0, "KEV"), SignalHit("scoop", 1.0, "first")]

    monkeypatch.setattr(signals, "compute_entry_signals", two_hits)
    entry = await _entry(db_session, test_feed, None)

    score = await score_entry(db_session, entry.id)
    await db_session.flush()

    await db_session.refresh(entry)
    assert entry.priority_raw > 0
    assert entry.priority_score == score == scale_score(entry.priority_raw, CUTS)
    assert 0 < score <= 10


@pytest.fixture
def worker_session_is_test_session(db_session, monkeypatch):
    from app.workers import signal_tasks

    @asynccontextmanager
    async def same_session():
        yield db_session

    monkeypatch.setattr(signal_tasks, "_get_worker_session", same_session)


@pytest.mark.asyncio
async def test_nightly_job_rescales_stored_scores(
    db_session, test_feed, fake_redis, monkeypatch, worker_session_is_test_session
):
    from app.workers import signal_tasks

    monkeypatch.setattr(signal_tasks, "RESCALE_BATCH_SIZE", 7)  # several batches
    fake_redis.data[signals.LEGACY_THRESHOLD_REDIS_KEY] = "2.8"
    for i in range(100):
        # Stored against stale cutoffs: every score is wrong for today's spread.
        await _entry(db_session, test_feed, float(i + 1), score=1.0)
    unscored = await _entry(db_session, test_feed, None)
    # Scored long ago: outside the re-scale window, keeps the scale it was given.
    old = await _entry(db_session, test_feed, 50.0, score=1.0, scored_at=NOW - timedelta(days=120))
    await db_session.commit()

    await signal_tasks._recompute_signal_rates()

    cuts = json.loads(fake_redis.data[signals.SCALE_CUTOFFS_REDIS_KEY])
    rows = (
        (await db_session.execute(select(Entry).where(Entry.priority_raw.isnot(None), Entry.id != old.id)))
        .scalars()
        .all()
    )
    assert len(rows) == 100
    for row in rows:
        await db_session.refresh(row)
        assert row.priority_score == pytest.approx(scale_score(row.priority_raw, cuts))
    top = max(rows, key=lambda r: r.priority_raw)
    assert top.priority_score == 10.0
    await db_session.refresh(unscored)
    assert unscored.priority_score is None
    await db_session.refresh(old)
    assert old.priority_score == 1.0
    # The auto radar threshold is read off the re-scaled column.
    assert 0 <= float(fake_redis.data[signals.THRESHOLD_REDIS_KEY]) <= 10
    assert signals.LEGACY_THRESHOLD_REDIS_KEY not in fake_redis.data


@pytest.mark.asyncio
async def test_nightly_reweight_writes_only_rows_that_move(db_session, test_feed, worker_session_is_test_session):
    from app.workers.signal_tasks import _reweight_priority_scores

    for i in range(10):
        await _entry(db_session, test_feed, float(i + 1), score=scale_score(float(i + 1), CUTS))
    stale = await _entry(db_session, test_feed, 5.0, score=1.0)
    await db_session.commit()

    assert await _reweight_priority_scores(db_session, signals.raw_score_sql(), CUTS) == 1
    await db_session.refresh(stale)
    assert stale.priority_score == 5.0


async def _signals(db_session, entry, **scores):
    for signal_type, score in scores.items():
        db_session.add(
            EntrySignal(entry_id=entry.id, signal_type=signal_type, score=score, explanation="x", payload={})
        )
    await db_session.flush()


@pytest.mark.asyncio
async def test_nightly_job_gives_identical_evidence_one_score(
    db_session, test_feed, fake_redis, worker_session_is_test_session
):
    """Two entries with the same signals, scored under different weights, end up equal."""
    from app.workers import signal_tasks

    # The first was scored on default weights, the second on an old night's.
    twins = [
        await _entry(db_session, test_feed, 1.3059, score=6.8),
        await _entry(db_session, test_feed, 0.16, score=1.9),
    ]
    for twin in twins:
        await _signals(db_session, twin, new_cve=1.0)
    stronger = await _entry(db_session, test_feed, 0.2, score=2.0)
    await _signals(db_session, stronger, new_cve=1.0, kev_added=1.0)
    for i in range(60):
        await _signals(db_session, await _entry(db_session, test_feed, 0.1 * i), new_cve=0.5 + i / 200)
    await db_session.commit()

    await signal_tasks._recompute_signal_rates()

    for row in (*twins, stronger):
        await db_session.refresh(row)
    assert twins[0].priority_raw == twins[1].priority_raw
    assert twins[0].priority_score == twins[1].priority_score
    assert stronger.priority_raw > twins[0].priority_raw
    # And it is the score the engine gives that evidence today.
    rates = json.loads(fake_redis.data[signals.RATES_REDIS_KEY])
    expected = signals.compute_priority_score([signals.SignalHit("new_cve", 1.0, "")], rates)
    assert twins[0].priority_raw == pytest.approx(expected, abs=1e-4)
    cuts = json.loads(fake_redis.data[signals.SCALE_CUTOFFS_REDIS_KEY])
    assert twins[0].priority_score == scale_score(twins[0].priority_raw, cuts)


@pytest.mark.asyncio
async def test_raw_score_sql_matches_the_engine(db_session, test_feed):
    rates = {"kev_added": 0.04, "novel_entity": 0.05, "scoop": 0.004}
    multipliers = {"novelty": 0.5, "severity": 1.7, "coverage": 1.2}
    evidence = {"kev_added": 1.0, "novel_entity": 0.7, "scoop": 0.8, "feed_echo": 0.9, "retired_signal": 0.4}
    entry = await _entry(db_session, test_feed, 99.0)
    await _signals(db_session, entry, **evidence)
    no_signals = await _entry(db_session, test_feed, 3.0)

    rows = dict((await db_session.execute(select(Entry.id, signals.raw_score_sql(rates, multipliers)))).all())

    hits = [signals.SignalHit(t, s, "") for t, s in evidence.items()]
    assert rows[entry.id] == pytest.approx(signals.compute_priority_score(hits, rates, multipliers), abs=1e-4)
    assert rows[no_signals.id] == 3.0


@pytest.mark.asyncio
async def test_rates_miss_computes_from_stored_signals(db_session, test_feed, fake_redis):
    """A flushed or moved Redis must not score new entries on the default weights."""
    for i in range(60):
        entry = await _entry(db_session, test_feed, 1.0)
        if i < 15:
            await _signals(db_session, entry, scoop=0.8)

    rates = await signals.get_signal_rates(db_session)

    assert rates["scoop"] == 0.25 != signals.DEFAULT_FIRING_RATES["scoop"]
    assert json.loads(fake_redis.data[signals.RATES_REDIS_KEY])["scoop"] == 0.25
    assert fake_redis.ttl[signals.RATES_REDIS_KEY] == signals.SCALE_CUTOFFS_MISS_TTL


@pytest.mark.asyncio
async def test_rates_miss_on_a_new_install_uses_defaults(db_session, test_feed, fake_redis):
    await _signals(db_session, await _entry(db_session, test_feed, 1.0), scoop=0.8)
    assert await signals.get_signal_rates(db_session) == signals.DEFAULT_FIRING_RATES
    assert signals.RATES_REDIS_KEY not in fake_redis.data


@pytest.mark.asyncio
async def test_nightly_job_writes_nothing_until_every_input_is_ready(
    db_session, test_feed, fake_redis, monkeypatch, worker_session_is_test_session
):
    from app.workers import signal_tasks

    for i in range(60):
        await _entry(db_session, test_feed, float(i + 1), score=1.0)
    await db_session.commit()

    async def boom(*_args, **_kwargs):
        raise RuntimeError("failed")

    with monkeypatch.context() as m:
        m.setattr("app.services.system_settings.get_setting", boom)
        with pytest.raises(RuntimeError):
            await signal_tasks._recompute_signal_rates()
    assert fake_redis.data == {}

    # Once rows are being written, new scoring already uses the same weights and scale.
    monkeypatch.setattr(signal_tasks, "_reweight_priority_scores", boom)
    with pytest.raises(RuntimeError):
        await signal_tasks._recompute_signal_rates()
    assert signals.RATES_REDIS_KEY in fake_redis.data
    assert signals.SCALE_CUTOFFS_REDIS_KEY in fake_redis.data


@pytest.mark.asyncio
async def test_legacy_raw_override_is_converted_once(fake_redis):
    fake_redis.data[signals.SCALE_CUTOFFS_REDIS_KEY] = json.dumps(CUTS)
    fake_redis.data[signals.LEGACY_THRESHOLD_OVERRIDE_REDIS_KEY] = "4.5"

    assert await signals.get_radar_threshold() == (4.5, False)
    assert signals.LEGACY_THRESHOLD_OVERRIDE_REDIS_KEY not in fake_redis.data
    assert fake_redis.data[signals.THRESHOLD_OVERRIDE_REDIS_KEY] == "4.5"


@pytest.mark.asyncio
async def test_legacy_override_waits_for_real_cutoffs(fake_redis):
    """Right after deploy nothing has cached the cutoffs; converting with the defaults would stick."""
    fake_redis.data[signals.LEGACY_THRESHOLD_OVERRIDE_REDIS_KEY] = "4.5"

    assert await signals.get_radar_threshold() == (signals.DEFAULT_RADAR_THRESHOLD, True)
    assert fake_redis.data[signals.LEGACY_THRESHOLD_OVERRIDE_REDIS_KEY] == "4.5"
    assert signals.THRESHOLD_OVERRIDE_REDIS_KEY not in fake_redis.data

    fake_redis.data[signals.SCALE_CUTOFFS_REDIS_KEY] = json.dumps(CUTS)
    assert await signals.get_radar_threshold() == (4.5, False)


@pytest.mark.asyncio
async def test_threshold_default_is_on_the_scale(fake_redis):
    value, is_auto = await signals.get_radar_threshold()
    assert is_auto and 0 < value <= 10


# ── The migration's rule conversion ────────────────────────────────

_MIGRATION = next(Path(__file__).resolve().parents[1].glob("alembic/versions/z7r9t1v3x5z7_*.py"))
_spec = importlib.util.spec_from_file_location("scale_migration", _MIGRATION)
migration = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(migration)


def test_migration_mapping_matches_live_mapping():
    for raw in [-1, 0, 0.001, 0.19, 0.5, 1.4, 2.0, 4.0, 4.9, 30]:
        assert migration.scale(raw, list(DEFAULT_SCALE_CUTOFFS)) == scale_score(raw, DEFAULT_SCALE_CUTOFFS)
    for raw in [2.25, 4.25, 8.85]:  # exact halves round alike too
        assert migration.scale(raw, CUTS) == scale_score(raw, CUTS)
    assert migration.ANCHORS == SCALE_ANCHORS
    assert migration.DEFAULT_CUTOFFS == DEFAULT_SCALE_CUTOFFS


def test_migration_converts_conditions_wherever_they_sit():
    conditions = {"operator": "AND", "conditions": [{"type": "priority_score_above", "config": {"min": 5.0}}]}
    actions = [
        {
            "type": "branch",
            "config": {
                "condition": {"type": "priority_score_above", "config": {"min": 6.0}},
                "then_actions": [{"type": "send_notification", "config": {"min": 99}}],
            },
        }
    ]
    convert = lambda raw: migration.scale(raw, CUTS)  # noqa: E731
    assert migration.convert_rule_json(conditions, convert)
    assert migration.convert_rule_json(actions, convert)
    assert conditions["conditions"][0]["config"]["min"] == 5.0
    assert actions[0]["config"]["condition"]["config"]["min"] == 6.0
    # Not a score condition — left alone.
    assert actions[0]["config"]["then_actions"][0]["config"]["min"] == 99

    big = {"type": "priority_score_above", "config": {"min": 40}}
    migration.convert_rule_json(big, convert)
    assert big["config"]["min"] == 10.0


def test_migration_leaves_rules_without_score_conditions_alone():
    rule = {"operator": "AND", "conditions": [{"type": "has_signal", "config": {"signal_types": ["kev_added"]}}]}
    assert not migration.convert_rule_json(rule, lambda raw: 0.0)


def test_tests_never_share_the_live_cutoffs_key():
    """conftest swaps the key per test, so no test reads or writes dev's real cutoffs."""
    assert signals.SCALE_CUTOFFS_REDIS_KEY != "intelfeed:signal_engine:scale_cutoffs"
    assert signals.SCALE_CUTOFFS_REDIS_KEY.startswith("intelfeed:test:")


@pytest.mark.asyncio
async def test_migration_splits_stored_signals(db_session, test_feed, monkeypatch):
    from sqlalchemy import text

    from alembic import op
    from app.models.correlation_event import CorrelationEventRecord

    (path,) = (Path(__file__).resolve().parents[1] / "alembic" / "versions").glob("b4d6f8h0j2l4_*.py")
    spec = importlib.util.spec_from_file_location("migration_b4d6f8h0j2l4", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    statements: list[str] = []
    monkeypatch.setattr(op, "execute", statements.append)

    def _novel(entry, *entities):
        payload = {"entities": [{"type": t, "name": n, "prior_articles": 0} for t, n in entities]}
        return EntrySignal(
            entry_id=entry.id, signal_type="novel_entity", score=1.0, explanation="First", payload=payload
        )

    def _event(entry, event_type):
        return CorrelationEventRecord(
            event_type=event_type,
            entry_id=entry.id,
            source_entity_type="entry",
            source_entity_id=entry.id,
            source_entity_label="entry",
            related_entity_type="requirement",
            related_entity_id=uuid.uuid4(),
            related_entity_label="r",
            context="c",
        )

    cve, actor, only_pir, both = [await _entry(db_session, test_feed, 1.0) for _ in range(4)]
    db_session.add_all(
        [_novel(cve, ("CVE", "CVE-2026-1"), ("CVE", "CVE-2026-2")), _novel(actor, ("threat actor", "X"))]
    )
    for entry in (only_pir, both):
        await _signals(db_session, entry, correlation_event=0.6, pir_match=0.3)
        db_session.add(_event(entry, "requirement_match"))
    db_session.add(_event(both, "coverage_gap"))
    await db_session.flush()

    async def _stored():
        rows = await db_session.execute(select(EntrySignal.entry_id, EntrySignal.signal_type, EntrySignal.payload))
        return {(entry_id, signal_type): payload for entry_id, signal_type, payload in rows.all()}

    migration.upgrade()
    for statement in statements:
        await db_session.execute(text(statement))
    stored = await _stored()
    assert set(stored) == {
        (cve.id, "new_cve"),
        (actor.id, "novel_entity"),
        (only_pir.id, "pir_match"),
        (both.id, "pir_match"),
        (both.id, "correlation_event"),
    }
    assert stored[(cve.id, "new_cve")] == {"cve_ids": ["CVE-2026-1", "CVE-2026-2"]}

    statements.clear()
    migration.downgrade()
    for statement in statements:
        await db_session.execute(text(statement))
    names = [e["name"] for e in (await _stored())[(cve.id, "novel_entity")]["entities"]]
    assert names == ["CVE-2026-1", "CVE-2026-2"]
