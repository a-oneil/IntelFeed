"""Files that flows produce: upload, download, visibility and editor access."""

from httpx import AsyncClient


def _upload(name: str, data: bytes = b"a,b\n1,2\n"):
    return {"file": (name, data, "application/octet-stream")}


async def test_file_roundtrip(client: AsyncClient, auth_headers: dict, tmp_path, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_files_dir", str(tmp_path))
    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    created = await client.post(
        "/api/automation/files",
        files=_upload("report.csv"),
        headers={**auth_headers, "X-IntelFeed-Flow": "tab-9", "X-IntelFeed-Node": "n1"},
    )
    assert created.status_code == 201, created.text
    row = created.json()
    assert row["filename"] == "report.csv"
    assert row["content_type"] == "text/csv"
    assert row["visibility"] == "owner"
    assert row["expires_at"] is not None

    listed = (await client.get("/api/automation/files", headers=auth_headers)).json()
    assert [f["id"] for f in listed] == [row["id"]]

    dl = await client.get(f"/api/automation/files/{row['id']}", headers=auth_headers)
    assert dl.status_code == 200
    assert dl.headers["content-disposition"].startswith("attachment")
    assert dl.headers["x-content-type-options"] == "nosniff"
    assert dl.content == b"a,b\n1,2\n"

    assert (await client.delete(f"/api/automation/files/{row['id']}", headers=auth_headers)).status_code == 204
    assert (await client.get(f"/api/automation/files/{row['id']}", headers=auth_headers)).status_code == 404


async def test_file_type_allowlist(client: AsyncClient, auth_headers: dict, tmp_path, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_files_dir", str(tmp_path))
    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    resp = await client.post("/api/automation/files", files=_upload("evil.svg", b"<svg/>"), headers=auth_headers)
    assert resp.status_code == 422


async def test_file_visibility(client: AsyncClient, auth_headers: dict, admin_headers: dict, tmp_path, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_files_dir", str(tmp_path))
    # Admin uploads an owner-visibility file; the regular user can't see it.
    created = (await client.post("/api/automation/files", files=_upload("mine.csv"), headers=admin_headers)).json()
    assert (await client.get(f"/api/automation/files/{created['id']}", headers=auth_headers)).status_code == 404
    # Shared with all: now they can.
    shared = await client.patch(
        f"/api/automation/files/{created['id']}", json={"visibility": "all"}, headers=admin_headers
    )
    assert shared.status_code == 200
    assert (await client.get(f"/api/automation/files/{created['id']}", headers=auth_headers)).status_code == 200


async def test_files_need_editor_access_except_a_download(
    client: AsyncClient, auth_headers: dict, admin_headers: dict, tmp_path, monkeypatch
):
    from app.config import settings

    monkeypatch.setattr(settings, "automation_files_dir", str(tmp_path))
    assert (await client.post("/api/automation/files", files=_upload("a.csv"), headers=auth_headers)).status_code == 403
    assert (await client.get("/api/automation/files", headers=auth_headers)).status_code == 403
    shared = (await client.post("/api/automation/files", files=_upload("a.csv"), headers=admin_headers)).json()
    url = f"/api/automation/files/{shared['id']}"
    assert (await client.patch(url, json={"visibility": "all"}, headers=auth_headers)).status_code == 403
    assert (await client.delete(url, headers=auth_headers)).status_code == 403
    await client.patch(url, json={"visibility": "all"}, headers=admin_headers)
    # A file shared with everyone still downloads for a user outside the editor.
    assert (await client.get(url, headers=auth_headers)).status_code == 200
