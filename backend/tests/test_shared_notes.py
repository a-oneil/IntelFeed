"""Public share links for notes: mint, read, revoke, who may share, and each note kind."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.entity_note import EntityNote
from app.models.note import Note
from app.models.shared_note import SharedNote
from app.models.telemetry_source_note import TelemetrySourceNote
from app.models.threat_actor import ThreatActor
from app.models.user import User

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def note(db_session: AsyncSession, test_user: User) -> Note:
    row = Note(
        created_by=test_user.id,
        title="FortiBleed tracking",
        content_markdown="## Summary\n\nSession tokens leak from the **SSL-VPN** portal.",
    )
    db_session.add(row)
    await db_session.flush()
    return row


@pytest_asyncio.fixture
async def other_headers(db_session: AsyncSession) -> dict:
    other = User(username="otheranalyst", password_hash=hash_password("otherpassword"), role="user")
    db_session.add(other)
    await db_session.flush()
    return {"Authorization": f"Bearer {create_access_token(other.id, other.role)}"}


async def _mint(client: AsyncClient, kind: str, note_id: uuid.UUID, headers: dict) -> str:
    resp = await client.post(f"/api/note-shares/{kind}/{note_id}", headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["url"] == f"/shared/note/{body['token']}"
    return body["token"]


async def test_share_link_is_minted_once_per_sharer(client: AsyncClient, note: Note, auth_headers: dict):
    first = await _mint(client, "note", note.id, auth_headers)
    second = await _mint(client, "note", note.id, auth_headers)
    assert first == second

    resp = await client.get(f"/api/note-shares/note/{note.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json()["token"] == first


async def test_no_link_reads_as_null(client: AsyncClient, note: Note, auth_headers: dict):
    resp = await client.get(f"/api/note-shares/note/{note.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json() is None


async def test_only_the_author_or_an_admin_can_share(
    client: AsyncClient, note: Note, other_headers: dict, admin_headers: dict
):
    resp = await client.post(f"/api/note-shares/note/{note.id}", headers=other_headers)
    assert resp.status_code == 403
    await _mint(client, "note", note.id, admin_headers)


async def test_unknown_note_is_404(client: AsyncClient, auth_headers: dict):
    resp = await client.post(f"/api/note-shares/note/{uuid.uuid4()}", headers=auth_headers)
    assert resp.status_code == 404


async def test_public_view_has_the_note_and_no_author(client: AsyncClient, note: Note, auth_headers: dict):
    token = await _mint(client, "note", note.id, auth_headers)
    resp = await client.get(f"/api/shared/note/{token}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["title"] == "FortiBleed tracking"
    assert body["kind"] == "note"
    assert body["attached_to"] == "Standalone"
    assert body["format"] == "markdown"
    assert "SSL-VPN" in body["content"]
    assert isinstance(body["entities"], list)
    assert "testuser" not in resp.text
    assert "created_by" not in body


async def test_entity_note_names_its_entity(
    client: AsyncClient, db_session: AsyncSession, test_user: User, auth_headers: dict
):
    actor = ThreatActor(name="APT29")
    db_session.add(actor)
    await db_session.flush()
    row = EntityNote(
        entity_type="threat_actor",
        entity_id=actor.id,
        user_id=test_user.id,
        title=None,
        content="Device code phishing against **Entra ID** tenants.",
    )
    db_session.add(row)
    await db_session.flush()

    token = await _mint(client, "entity", row.id, auth_headers)
    body = (await client.get(f"/api/shared/note/{token}")).json()
    assert body["kind"] == "entity"
    assert body["entity_type"] == "threat_actor"
    assert body["linked_label"] == "Threat actor: APT29"
    # No title of its own: the first line stands in.
    assert body["title"] == "Device code phishing against Entra ID tenants."


async def test_telemetry_note_carries_its_link_and_quote(
    client: AsyncClient, db_session: AsyncSession, test_user: User, auth_headers: dict
):
    row = TelemetrySourceNote(
        source_name="AWS GuardDuty",
        user_id=test_user.id,
        url="https://docs.aws.amazon.com/guardduty/x",
        page_title="Finding types",
        quote="Needs the agent",
        content="No agent on EC2",
    )
    db_session.add(row)
    await db_session.flush()

    token = await _mint(client, "telemetry", row.id, auth_headers)
    body = (await client.get(f"/api/shared/note/{token}")).json()
    assert body["linked_label"] == "AWS GuardDuty"
    assert body["content"] == (
        "[Finding types](https://docs.aws.amazon.com/guardduty/x)\n\n> Needs the agent\n\nNo agent on EC2"
    )


async def test_revoked_link_stops_resolving(client: AsyncClient, note: Note, auth_headers: dict):
    token = await _mint(client, "note", note.id, auth_headers)
    resp = await client.delete(f"/api/note-shares/note/{note.id}", headers=auth_headers)
    assert resp.status_code == 200
    assert (await client.get(f"/api/shared/note/{token}")).status_code == 404
    assert (await client.get(f"/api/shared/note/{token}/og")).status_code == 404
    assert (await client.get(f"/api/note-shares/note/{note.id}", headers=auth_headers)).json() is None


async def test_expired_link_is_410(client: AsyncClient, db_session: AsyncSession, note: Note, auth_headers: dict):
    token = await _mint(client, "note", note.id, auth_headers)
    share = (await db_session.execute(select(SharedNote).where(SharedNote.token == token))).scalar_one()
    share.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.flush()
    assert (await client.get(f"/api/shared/note/{token}")).status_code == 410


async def test_deleting_the_note_deletes_its_links(
    client: AsyncClient, db_session: AsyncSession, note: Note, auth_headers: dict
):
    token = await _mint(client, "note", note.id, auth_headers)
    await db_session.delete(note)
    await db_session.flush()
    db_session.expire_all()
    assert (await db_session.execute(select(SharedNote).where(SharedNote.token == token))).scalar_one_or_none() is None
    assert (await client.get(f"/api/shared/note/{token}")).status_code == 404


async def test_og_preview_has_title_and_description(client: AsyncClient, note: Note, auth_headers: dict):
    token = await _mint(client, "note", note.id, auth_headers)
    resp = await client.get(f"/api/shared/note/{token}/og")
    assert resp.status_code == 200
    assert '<meta property="og:title" content="FortiBleed tracking" />' in resp.text
    assert "Session tokens leak" in resp.text


async def test_shared_ids_list_active_links_only(client: AsyncClient, note: Note, auth_headers: dict):
    assert (await client.get("/api/note-shares", headers=auth_headers)).json() == {
        "note": [],
        "entity": [],
        "telemetry": [],
    }
    await _mint(client, "note", note.id, auth_headers)
    assert (await client.get("/api/note-shares", headers=auth_headers)).json()["note"] == [str(note.id)]
    await client.delete(f"/api/note-shares/note/{note.id}", headers=auth_headers)
    assert (await client.get("/api/note-shares", headers=auth_headers)).json()["note"] == []
