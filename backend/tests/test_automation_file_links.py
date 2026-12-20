"""Public links to automation files: create, download without sign-in, revoke, list."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.automation_file import AutomationFile, AutomationFileLink

pytestmark = pytest.mark.asyncio

CSV = b"a,b\n1,2\n"


@pytest.fixture(autouse=True)
def _files_and_links(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "automation_files_dir", str(tmp_path))
    monkeypatch.setattr(settings, "automation_public_links_enabled", True)
    monkeypatch.setattr(settings, "automation_public_links_who", "admins")
    monkeypatch.setattr(settings, "automation_public_link_max_days", 30)


@pytest.fixture(autouse=True)
def _own_rate_limit_identity(monkeypatch):
    """A fresh anonymous identity, so shared dev Redis buckets never leak between runs."""
    from app.core import rate_limit

    own = f"ip:test-{uuid.uuid4()}"
    original = rate_limit._get_identity
    monkeypatch.setattr(
        rate_limit, "_get_identity", lambda request: own if (ident := original(request)).startswith("ip:") else ident
    )


async def _upload(client: AsyncClient, headers: dict, name: str = "report.csv", data: bytes = CSV, **form) -> dict:
    resp = await client.post(
        "/api/automation/files",
        files={"file": (name, data, "application/octet-stream")},
        data={k: str(v) for k, v in form.items()},
        headers={"X-IntelFeed-Flow": "tab-1", "X-IntelFeed-Node": "node-1", **headers},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _link(client: AsyncClient, headers: dict, **body) -> dict:
    resp = await client.post("/api/automation/links", json=body, headers=headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


# ── Public download ────────────────────────────────────────────────────


async def test_public_download_headers_and_count(client: AsyncClient, admin_headers: dict):
    row = await _upload(client, admin_headers, name="page.html", data=b"<script>alert(1)</script>")
    link = await _link(client, admin_headers, file_id=row["id"])
    assert link["url"].startswith("/api/public/files/")
    assert link["kind"] == "file"

    resp = await client.get(link["url"])  # no auth header
    assert resp.status_code == 200
    assert resp.content == b"<script>alert(1)</script>"
    assert resp.headers["content-disposition"].startswith("attachment")
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in resp.headers["content-security-policy"]
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert "noindex" in resp.headers["x-robots-tag"]
    assert resp.headers["etag"] == f'"{row["sha256"]}"'

    listed = (await client.get("/api/automation/links", headers=admin_headers)).json()
    assert listed[0]["download_count"] == 1
    assert listed[0]["last_downloaded_at"] is not None


async def test_etag_and_head(client: AsyncClient, admin_headers: dict):
    row = await _upload(client, admin_headers)
    link = await _link(client, admin_headers, file_id=row["id"])
    not_modified = await client.get(link["url"], headers={"If-None-Match": f'"{row["sha256"]}"'})
    assert not_modified.status_code == 304
    head = await client.head(link["url"])
    assert head.status_code == 200
    assert head.headers["content-length"] == str(len(CSV))
    listed = (await client.get("/api/automation/links", headers=admin_headers)).json()
    assert listed[0]["download_count"] == 0  # neither counts as a download


async def test_every_failure_is_the_same_404(client: AsyncClient, admin_headers: dict, db_session: AsyncSession):
    row = await _upload(client, admin_headers)
    revoked = await _link(client, admin_headers, file_id=row["id"])
    await client.delete(f"/api/automation/links/{revoked['id']}", headers=admin_headers)
    capped = await _link(client, admin_headers, file_id=row["id"], max_downloads=1)
    assert (await client.get(capped["url"])).status_code == 200
    expired = await _link(client, admin_headers, file_id=row["id"])
    link_row = await db_session.get(AutomationFileLink, uuid.UUID(expired["id"]))
    link_row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.flush()
    walled = await _link(client, admin_headers, file_id=row["id"], allowed_cidrs=["203.0.113.0/24"])

    bodies = set()
    for url in (revoked["url"], capped["url"], expired["url"], walled["url"], "/api/public/files/not-a-token"):
        resp = await client.get(url)
        assert resp.status_code == 404, url
        bodies.add(resp.text)
    assert len(bodies) == 1


async def test_allowed_cidrs(client: AsyncClient, admin_headers: dict):
    row = await _upload(client, admin_headers)
    link = await _link(client, admin_headers, file_id=row["id"], allowed_cidrs=["203.0.113.0/24"])
    assert link["allowed_cidrs"] == ["203.0.113.0/24"]
    inside = await client.get(link["url"], headers={"X-Forwarded-For": "203.0.113.7"})
    outside = await client.get(link["url"], headers={"X-Forwarded-For": "198.51.100.7"})
    assert inside.status_code == 200
    assert outside.status_code == 404


async def test_kill_switch(client: AsyncClient, admin_headers: dict, monkeypatch):
    row = await _upload(client, admin_headers)
    link = await _link(client, admin_headers, file_id=row["id"])
    monkeypatch.setattr(settings, "automation_public_links_enabled", False)
    assert (await client.get(link["url"])).status_code == 404
    refused = await client.post("/api/automation/links", json={"file_id": row["id"]}, headers=admin_headers)
    assert refused.status_code == 403
    monkeypatch.setattr(settings, "automation_public_links_enabled", True)
    assert (await client.get(link["url"])).status_code == 200


async def test_jwt_grants_nothing_on_public_route(client: AsyncClient, admin_headers: dict):
    row = await _upload(client, admin_headers)
    assert (await client.get(f"/api/public/files/{row['id']}", headers=admin_headers)).status_code == 404


# ── Slot links ─────────────────────────────────────────────────────────


# Flow and node headers count only from the Node-RED runtime's account, so
# uploads that land in a slot go through node_red_headers.


async def test_slot_link_serves_newest_file(client: AsyncClient, admin_headers: dict, node_red_headers: dict):
    await _upload(client, node_red_headers, data=b"old\n")
    slot = await _link(client, admin_headers, flow_id="tab-1", node_id="node-1")
    assert slot["kind"] == "slot"
    assert (await client.get(slot["url"])).content == b"old\n"
    await _upload(client, node_red_headers, data=b"new\n")
    assert (await client.get(slot["url"])).content == b"new\n"


async def test_upload_publishes_and_reuses_slot(client: AsyncClient, node_red_headers: dict):
    first = await _upload(client, node_red_headers, public_link="slot")
    second = await _upload(client, node_red_headers, data=b"x\n", public_link="slot")
    assert first["links"][0]["url"] == second["links"][0]["url"]
    one_off = await _upload(client, node_red_headers, public_link="file")
    assert one_off["links"][0]["kind"] == "file"
    assert one_off["links"][0]["url"] != first["links"][0]["url"]


async def test_slot_upload_from_a_user_is_refused(client: AsyncClient, admin_headers: dict):
    """A signed-in user's flow headers are ignored, so there is no slot to publish to."""
    resp = await client.post(
        "/api/automation/files",
        files={"file": ("r.csv", CSV, "text/csv")},
        data={"public_link": "slot"},
        headers={"X-IntelFeed-Flow": "tab-1", "X-IntelFeed-Node": "node-1", **admin_headers},
    )
    assert resp.status_code == 400


async def test_refused_publish_stores_nothing(
    client: AsyncClient, auth_headers: dict, db_session: AsyncSession, monkeypatch
):
    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    resp = await client.post(
        "/api/automation/files",
        files={"file": ("r.csv", CSV, "text/csv")},
        data={"public_link": "file"},
        headers=auth_headers,
    )
    assert resp.status_code == 403
    assert (await db_session.execute(select(AutomationFile))).scalars().all() == []


# ── Rules for creating links ───────────────────────────────────────────


async def test_users_need_the_setting(client: AsyncClient, auth_headers: dict, monkeypatch):
    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    row = await _upload(client, auth_headers)
    refused = await client.post("/api/automation/links", json={"file_id": row["id"]}, headers=auth_headers)
    assert refused.status_code == 403
    monkeypatch.setattr(settings, "automation_public_links_who", "all_users")
    await _link(client, auth_headers, file_id=row["id"])


async def test_users_cannot_link_others_files(
    client: AsyncClient, auth_headers: dict, admin_headers: dict, monkeypatch
):
    monkeypatch.setattr(settings, "automation_public_links_who", "all_users")
    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    admins = await _upload(client, admin_headers)
    await client.patch(f"/api/automation/files/{admins['id']}", json={"visibility": "all"}, headers=admin_headers)
    resp = await client.post("/api/automation/links", json={"file_id": admins["id"]}, headers=auth_headers)
    assert resp.status_code == 404


async def test_expiry_rules(client: AsyncClient, admin_headers: dict, monkeypatch):
    row = await _upload(client, admin_headers, retention_days=60)
    default = await _link(client, admin_headers, file_id=row["id"])
    days = (datetime.fromisoformat(default["expires_at"]) - datetime.now(UTC)).days
    assert 6 <= days <= 7

    capped = await _link(client, admin_headers, file_id=row["id"], expires_in_days=365)
    assert (datetime.fromisoformat(capped["expires_at"]) - datetime.now(UTC)).days <= 30

    never = await client.post(
        "/api/automation/links", json={"file_id": row["id"], "expires_in_days": 0}, headers=admin_headers
    )
    assert never.status_code == 400
    monkeypatch.setattr(settings, "automation_public_link_max_days", 0)
    pinned = await _upload(client, admin_headers, pinned="true")
    forever = await _link(client, admin_headers, file_id=pinned["id"], expires_in_days=0)
    assert forever["expires_at"] is None


async def test_link_never_outlives_its_file(client: AsyncClient, admin_headers: dict):
    row = await _upload(client, admin_headers, retention_days=2)
    link = await _link(client, admin_headers, file_id=row["id"], expires_in_days=30)
    assert datetime.fromisoformat(link["expires_at"]) == datetime.fromisoformat(row["expires_at"])


async def test_bad_cidr(client: AsyncClient, admin_headers: dict):
    row = await _upload(client, admin_headers)
    resp = await client.post(
        "/api/automation/links", json={"file_id": row["id"], "allowed_cidrs": ["not-an-ip"]}, headers=admin_headers
    )
    assert resp.status_code == 400


# ── Listing and revoking ───────────────────────────────────────────────


async def test_list_files_carries_links_and_public_filter(client: AsyncClient, admin_headers: dict):
    public = await _upload(client, admin_headers, name="pub.csv")
    private = await _upload(client, admin_headers, name="priv.csv")
    await _link(client, admin_headers, file_id=public["id"])

    every = (await client.get("/api/automation/files", headers=admin_headers)).json()
    by_id = {f["id"]: f for f in every}
    assert len(by_id[public["id"]]["links"]) == 1
    assert by_id[private["id"]]["links"] == []

    only_public = (await client.get("/api/automation/files?public=true", headers=admin_headers)).json()
    assert [f["id"] for f in only_public] == [public["id"]]
    only_private = (await client.get("/api/automation/files?public=false", headers=admin_headers)).json()
    assert [f["id"] for f in only_private] == [private["id"]]


async def test_slot_link_listed_on_newest_file(client: AsyncClient, admin_headers: dict, node_red_headers: dict):
    old = await _upload(client, node_red_headers)
    await _link(client, admin_headers, flow_id="tab-1", node_id="node-1")
    new = await _upload(client, node_red_headers)
    by_id = {f["id"]: f for f in (await client.get("/api/automation/files", headers=admin_headers)).json()}
    assert len(by_id[new["id"]]["links"]) == 1
    assert by_id[old["id"]]["links"] == []


async def test_users_see_only_their_links(client: AsyncClient, auth_headers: dict, admin_headers: dict, monkeypatch):
    monkeypatch.setattr(settings, "automation_public_links_who", "all_users")
    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    mine = await _upload(client, auth_headers)
    await _link(client, auth_headers, file_id=mine["id"])
    admins = await _upload(client, admin_headers)
    admin_link = await _link(client, admin_headers, file_id=admins["id"])

    assert len((await client.get("/api/automation/links", headers=auth_headers)).json()) == 1
    assert len((await client.get("/api/automation/links", headers=admin_headers)).json()) == 2
    resp = await client.delete(f"/api/automation/links/{admin_link['id']}", headers=auth_headers)
    assert resp.status_code == 404


async def test_revoke_keeps_the_row(client: AsyncClient, admin_headers: dict):
    row = await _upload(client, admin_headers)
    link = await _link(client, admin_headers, file_id=row["id"])
    revoked = (await client.delete(f"/api/automation/links/{link['id']}", headers=admin_headers)).json()
    assert revoked["live"] is False
    assert (await client.get("/api/automation/links", headers=admin_headers)).json() == []
    history = (await client.get("/api/automation/links?include_inactive=true", headers=admin_headers)).json()
    assert [h["id"] for h in history] == [link["id"]]


async def test_revoking_emits_an_event(client: AsyncClient, admin_headers: dict, db_session: AsyncSession):
    from app.models.outbox_event import OutboxEvent

    row = await _upload(client, admin_headers)
    one = await _link(client, admin_headers, file_id=row["id"])
    await _link(client, admin_headers, file_id=row["id"])
    await _link(client, admin_headers, file_id=row["id"])
    await client.delete(f"/api/automation/links/{one['id']}", headers=admin_headers)
    await client.post("/api/automation/links/revoke-all", headers=admin_headers)

    events = (
        (
            await db_session.execute(
                select(OutboxEvent).where(OutboxEvent.type == "automation.file_link_revoked").order_by(OutboxEvent.id)
            )
        )
        .scalars()
        .all()
    )
    # One event for the single revoke, one for revoke-all with how many it revoked.
    assert [e.payload for e in events] == [
        {"link_id": one["id"], "file_id": row["id"]},
        {"file_id": None, "count": 2},
    ]


async def test_revoke_all_is_admin_only(client: AsyncClient, auth_headers: dict, admin_headers: dict):
    row = await _upload(client, admin_headers)
    link = await _link(client, admin_headers, file_id=row["id"])
    assert (await client.post("/api/automation/links/revoke-all", headers=auth_headers)).status_code == 403
    done = await client.post("/api/automation/links/revoke-all", headers=admin_headers)
    assert done.json() == {"revoked": 1}
    assert (await client.get(link["url"])).status_code == 404


async def test_deleting_the_file_kills_its_links(client: AsyncClient, admin_headers: dict):
    row = await _upload(client, admin_headers)
    link = await _link(client, admin_headers, file_id=row["id"])
    assert (await client.delete(f"/api/automation/files/{row['id']}", headers=admin_headers)).status_code == 204
    assert (await client.get(link["url"])).status_code == 404


# ── Rate limit, log redaction, event payload ───────────────────────────


async def test_rate_limit_bucket():
    from app.core.rate_limit import INDICATOR_FEED_LIMIT, _get_limit

    assert _get_limit("/api/public/files/tok", "GET", anonymous=True) == (*INDICATOR_FEED_LIMIT, "indicator_feeds")


async def test_caddy_redacts_public_file_tokens():
    import re
    from pathlib import Path

    caddyfile = (Path(__file__).resolve().parents[2] / "Caddyfile").read_text()
    pattern = re.search(r'request>uri regexp "([^"]+)" "\$\{1\}\$\{2\}REDACTED"', caddyfile).group(1)

    def redact(uri: str) -> str:
        return re.sub(pattern, lambda m: (m.group(1) or "") + (m.group(2) or "") + "REDACTED", uri)

    assert redact("/api/public/files/abcDEF123_-") == "/api/public/files/REDACTED"
    assert redact("/shared/report/tok") == "/shared/report/REDACTED"


async def test_the_link_event_carries_no_url(client: AsyncClient, admin_headers: dict, db_session: AsyncSession):
    from app.models.outbox_event import OutboxEvent

    row = await _upload(client, admin_headers)
    link = await _link(client, admin_headers, file_id=row["id"])
    await db_session.flush()
    event = (
        await db_session.execute(select(OutboxEvent).where(OutboxEvent.type == "automation.file_link_created"))
    ).scalar_one()
    token = link["url"].rsplit("/", 1)[1]
    assert event.payload["link_id"] == link["id"]
    assert "url" not in event.payload and token not in str(event.payload)


async def test_the_download_cap_is_claimed_in_one_step(client: AsyncClient, admin_headers: dict, db_session):
    """Two pulls that both read the link before either counted cannot both pass a cap of one."""
    from app.services.automation_file_links import count_download

    row = await _upload(client, admin_headers)
    link = await _link(client, admin_headers, file_id=row["id"], max_downloads=1)
    stale = await db_session.get(AutomationFileLink, uuid.UUID(link["id"]))
    assert await count_download(db_session, stale, "203.0.113.1") is True
    assert await count_download(db_session, stale, "203.0.113.2") is False
    await db_session.refresh(stale)
    assert stale.download_count == 1


async def test_a_slot_link_serves_only_what_its_creator_may_read(
    client: AsyncClient, auth_headers: dict, admin_headers: dict, db_session: AsyncSession, test_user, monkeypatch
):
    """A user's slot link does not publish a file another person's run saved to the same node."""
    from app.models.automation_file import AutomationFile as File

    monkeypatch.setattr(settings, "automation_public_links_who", "all_users")
    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    mine = await _upload(client, auth_headers, name="mine.csv")
    theirs = await _upload(client, admin_headers, name="theirs.csv", data=b"x,y\n9,9\n")
    # Both files sit in one slot, the admin's being the newer.
    for file_id, when in ((mine["id"], -60), (theirs["id"], 0)):
        stored = await db_session.get(File, uuid.UUID(file_id))
        stored.flow_id, stored.node_id = "tab-s", "node-s"
        stored.created_at = datetime.now(UTC) + timedelta(seconds=when)
    await db_session.flush()

    link = await _link(client, auth_headers, flow_id="tab-s", node_id="node-s")
    assert (await client.get(link["url"])).content == CSV

    await client.patch(f"/api/automation/files/{theirs['id']}", json={"visibility": "all"}, headers=admin_headers)
    assert (await client.get(link["url"])).content == b"x,y\n9,9\n"


async def test_a_refused_expiry_stores_nothing(client: AsyncClient, admin_headers: dict, db_session: AsyncSession):
    resp = await client.post(
        "/api/automation/files",
        files={"file": ("r.csv", CSV, "text/csv")},
        data={"public_link": "file", "public_link_days": "0"},
        headers=admin_headers,
    )
    assert resp.status_code == 400
    assert (await db_session.execute(select(AutomationFile))).scalars().all() == []


async def test_managing_links_needs_editor_access(client: AsyncClient, auth_headers: dict, admin_headers: dict):
    row = await _upload(client, admin_headers)
    link = await _link(client, admin_headers, file_id=row["id"])
    assert (await client.get("/api/automation/links", headers=auth_headers)).status_code == 403
    refused = await client.post("/api/automation/links", json={"file_id": row["id"]}, headers=auth_headers)
    assert refused.status_code == 403
    assert (await client.delete(f"/api/automation/links/{link['id']}", headers=auth_headers)).status_code == 403
    # The public download itself needs no account.
    assert (await client.get(link["url"])).status_code == 200


async def test_the_file_node_does_not_reuse_another_persons_slot_link(
    client: AsyncClient, admin_headers: dict, node_red_headers: dict
):
    """A slot link serves what its creator may read, so the node publishes through its own."""
    await _upload(client, node_red_headers)
    admins = await _link(client, admin_headers, flow_id="tab-1", node_id="node-1")
    published = await _upload(client, node_red_headers, data=b"x\n", public_link="slot")
    own = published["links"][0]["url"]
    assert own != admins["url"]
    again = await _upload(client, node_red_headers, data=b"y\n", public_link="slot")
    assert again["links"][0]["url"] == own


async def test_the_files_list_shows_a_user_only_their_links(
    client: AsyncClient, auth_headers: dict, admin_headers: dict, monkeypatch
):
    """A link's address is the right to download: another person's is not listed."""
    monkeypatch.setattr(settings, "automation_public_links_who", "all_users")
    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    shared = await _upload(client, admin_headers, name="shared.csv", visibility="all")
    admin_link = await _link(client, admin_headers, file_id=shared["id"])
    mine = await _upload(client, auth_headers, name="mine.csv")
    my_link = await _link(client, auth_headers, file_id=mine["id"])

    as_user = {f["id"]: f for f in (await client.get("/api/automation/files", headers=auth_headers)).json()}
    assert as_user[shared["id"]]["links"] == []
    assert [link["id"] for link in as_user[mine["id"]]["links"]] == [my_link["id"]]

    as_admin = {f["id"]: f for f in (await client.get("/api/automation/files", headers=admin_headers)).json()}
    assert [link["id"] for link in as_admin[shared["id"]]["links"]] == [admin_link["id"]]


async def test_a_range_request_gets_the_whole_file_and_counts_once(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    row = await _upload(client, admin_headers)
    link = await _link(client, admin_headers, file_id=row["id"], max_downloads=2)
    resp = await client.get(link["url"], headers={"Range": "bytes=2-3"})
    assert resp.status_code == 200 and resp.content == CSV
    assert resp.headers["accept-ranges"] == "none"
    stored = await db_session.get(AutomationFileLink, uuid.UUID(link["id"]))
    await db_session.refresh(stored)
    assert stored.download_count == 1


async def test_the_links_off_message_says_where_to_turn_them_on(client: AsyncClient, admin_headers: dict, monkeypatch):
    row = await _upload(client, admin_headers)
    monkeypatch.setattr(settings, "automation_public_links_enabled", False)
    resp = await client.post("/api/automation/links", json={"file_id": row["id"]}, headers=admin_headers)
    assert resp.status_code == 403
    assert resp.json()["error"]["message"] == (
        "Public file links are turned off. An admin can turn them on under Settings > Users > Public File Links."
    )
