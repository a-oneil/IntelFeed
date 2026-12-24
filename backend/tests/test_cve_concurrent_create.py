"""Two workers storing the same new CVE at once (app/intelligence/cve.py::create_cve)."""

import asyncio

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.intelligence.cve import create_cve
from app.models.cve import CVE
from app.models.outbox_event import OutboxEvent


@pytest.mark.committed_db
async def test_losing_the_race_returns_the_other_workers_row(db_session: AsyncSession, _engine):
    winner = AsyncSession(bind=_engine, expire_on_commit=False)
    loser = AsyncSession(bind=_engine, expire_on_commit=False)
    try:
        won, created = await create_cve(winner, "CVE-2026-73001")
        assert created

        # Work the losing transaction did before the clash must survive it.
        await create_cve(loser, "CVE-2026-73000")
        waiting = asyncio.create_task(create_cve(loser, "CVE-2026-73001"))
        await asyncio.sleep(0.2)
        assert not waiting.done()  # blocked on the winner's uncommitted row
        await winner.commit()

        lost, created = await waiting
        assert not created and lost.id == won.id
        await loser.commit()

        ids = (await winner.execute(select(CVE.cve_id).order_by(CVE.cve_id))).scalars().all()
        assert ids == ["CVE-2026-73000", "CVE-2026-73001"]
        announced = await winner.scalar(
            select(func.count())
            .select_from(OutboxEvent)
            .where(OutboxEvent.type == "cve.created", OutboxEvent.subject_id == "CVE-2026-73001")
        )
        assert announced == 1
    finally:
        for session in (winner, loser):
            await session.rollback()
            await session.close()
