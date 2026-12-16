"""GET /api/entry-shares: which articles have a public link, for the article table's State column."""

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.entry import Entry
from app.models.shared_entry import SharedEntry
from app.models.user import User

pytestmark = pytest.mark.asyncio


async def test_lists_articles_with_an_active_link(
    client: AsyncClient, db_session: AsyncSession, test_entry: Entry, test_user: User, auth_headers: dict
):
    assert (await client.get("/api/entry-shares", headers=auth_headers)).json() == []

    share = SharedEntry(entry_id=test_entry.id, created_by=test_user.id)
    db_session.add(share)
    await db_session.flush()
    assert (await client.get("/api/entry-shares", headers=auth_headers)).json() == [str(test_entry.id)]

    share.is_active = False
    await db_session.flush()
    assert (await client.get("/api/entry-shares", headers=auth_headers)).json() == []


async def test_leaves_out_expired_links(
    client: AsyncClient, db_session: AsyncSession, test_entry: Entry, test_user: User, auth_headers: dict
):
    db_session.add(
        SharedEntry(entry_id=test_entry.id, created_by=test_user.id, expires_at=datetime.now(UTC) - timedelta(hours=1))
    )
    await db_session.flush()
    assert (await client.get("/api/entry-shares", headers=auth_headers)).json() == []


async def test_needs_sign_in(client: AsyncClient):
    assert (await client.get("/api/entry-shares")).status_code == 401
