"""Files automation flows produced: upload, list, download, share, delete.

Downloads are always ``Content-Disposition: attachment`` with nosniff, so a
flow-built HTML file can never run on IntelFeed's origin. Who may download:
the owner, admins, and any signed-in user when visibility is ``all``.
Visitors never.

Uploading, listing, changing and deleting files need flow editor access
(the Flow Editor Access setting), like the rest of the Automation page.
Downloading one file by id does not: a flow can share a file with every
user and send them its address.
"""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, File, Form, Header, Query, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.automation_editor import require_editor_access
from app.api.automation_file_links import FileLinkRead, may_manage_file
from app.config import settings
from app.core.exceptions import AppError
from app.core.security import get_current_user
from app.database import get_db
from app.models.automation_file import AutomationFile, AutomationFileLink
from app.models.user import User
from app.services.automation_file_links import (
    create_link,
    link_expiry,
    link_payload,
    links_enabled,
    live_links_where,
    may_create_links,
    slot_link,
)
from app.services.automation_files import (
    file_path,
    max_file_bytes,
    remove_from_disk,
    sanitize_filename,
    store_file,
)

router = APIRouter()


class AutomationFileRead(BaseModel):
    id: uuid.UUID
    flow_id: str | None
    node_id: str | None = None
    filename: str
    content_type: str
    size: int
    sha256: str
    visibility: str
    pinned: bool
    owner_user_id: uuid.UUID | None
    created_at: datetime | None = None
    expires_at: datetime | None = None
    links: list[FileLinkRead] = []

    model_config = ConfigDict(from_attributes=True)


def _read(row: AutomationFile, links: list[AutomationFileLink] | None = None) -> AutomationFileRead:
    out = AutomationFileRead.model_validate(row)
    out.links = [FileLinkRead(**link_payload(link)) for link in links or []]
    return out


def _may_download(row: AutomationFile, user: User) -> bool:
    return row.visibility == "all" or may_manage_file(row, user)


@router.post("", response_model=AutomationFileRead, status_code=201)
async def upload_file(
    file: UploadFile = File(...),
    visibility: str = Form("owner"),
    retention_days: int | None = Form(None, ge=1, le=3650),
    pinned: bool = Form(False),
    public_link: str | None = Form(
        None, description="file (link to this file) or slot (one URL for this node's newest file)"
    ),
    public_link_days: int | None = Form(None, ge=0, le=3650),
    flow_id: str | None = Header(None, alias="X-IntelFeed-Flow"),
    node_id: str | None = Header(None, alias="X-IntelFeed-Node"),
    user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Store one file a flow produced. The size cap and type allowlist apply.

    ``public_link`` also publishes it: ``file`` makes a link to this file,
    ``slot`` reuses (or makes) the node's slot link, whose URL always serves
    the newest file. Publishing follows the same rules as POST /api/automation/links.
    """
    from app.services.automation_identity import flow_acting_user

    if public_link not in (None, "", "file", "slot"):
        raise AppError(code="validation_error", message="public_link must be file or slot", status_code=400)
    acting, _, flow_id = await flow_acting_user(db, flow_id, user)
    if not flow_id:
        node_id = None
    if public_link == "slot" and not (flow_id and node_id):
        raise AppError(code="validation_error", message="A slot link needs the flow and node headers", status_code=400)
    # A flow's call publishes with the node-red account's rights, whoever owns the tab.
    if public_link and not (links_enabled() and (flow_id or may_create_links(acting))):
        # Refuse before storing, so a refused publish doesn't leave a file behind.
        raise AppError(
            code="forbidden", message="Public file links are off or not allowed for this user", status_code=403
        )
    if public_link and not (public_link == "slot" and await slot_link(db, flow_id, node_id, created_by=acting.id)):
        # Check the requested expiry now: a refused one must not leave a file behind.
        link_expiry(public_link_days, None)
    # One byte past the cap is enough for store_file to refuse the upload
    # without holding the rest in memory.
    data = await file.read(max_file_bytes() + 1)
    row = await store_file(
        db,
        data=data,
        filename=file.filename or "file",
        owner_user_id=acting.id,
        flow_id=flow_id,
        node_id=node_id,
        visibility=visibility,
        retention_days=retention_days,
        pinned=pinned,
    )
    if not public_link:
        return _read(row)
    link = None
    if public_link == "slot":
        link = await slot_link(db, flow_id, node_id, created_by=acting.id)
    if link is None:
        link = await create_link(
            db,
            user=acting,
            file=row if public_link == "file" else None,
            flow_id=flow_id,
            node_id=node_id,
            expires_in_days=public_link_days,
        )
        await db.commit()
        await db.refresh(link)
    return _read(row, [link])


@router.get("", response_model=list[AutomationFileRead])
async def list_files(
    flow_id: str | None = Query(None),
    public: bool | None = Query(
        None, description="true: only files a live public link serves; false: only files none does"
    ),
    user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Every file the caller may download, newest first, each with its live public links.

    A file's links include slot links whose newest file it currently is.
    Admins see every file; everyone else sees their own and those shared with all.
    """
    q = select(AutomationFile).order_by(AutomationFile.created_at.desc()).limit(500)
    if user.role != "admin":
        q = q.where(or_(AutomationFile.visibility == "all", AutomationFile.owner_user_id == user.id))
    if flow_id:
        q = q.where(AutomationFile.flow_id == flow_id)
    rows = list((await db.execute(q)).scalars().all())
    by_file = await _live_links_by_file(db, rows, user)
    if public is not None:
        rows = [r for r in rows if bool(by_file.get(r.id)) == public]
    return [_read(r, by_file.get(r.id)) for r in rows]


async def _live_links_by_file(db: AsyncSession, rows: list[AutomationFile], user: User) -> dict:
    """Live links per file id: direct links, plus each slot link on its node's newest file.

    A link's address is the right to download, so a non-admin is shown only
    the links they made and the links on files they own (as GET
    /api/automation/links does). A file shared with all can carry another
    person's link, and their slot link may serve files this caller cannot read.
    """
    if not rows:
        return {}
    links = (await db.execute(select(AutomationFileLink).where(*live_links_where()))).scalars().all()
    if user.role != "admin":
        owned = {r.id for r in rows if r.owner_user_id == user.id}
        links = [link for link in links if link.created_by == user.id or link.file_id in owned]
    out: dict = {}
    newest_in_slot: dict[tuple[str | None, str | None], AutomationFile] = {}
    for r in rows:  # newest first
        newest_in_slot.setdefault((r.flow_id, r.node_id), r)
    for link in links:
        if link.file_id is not None:
            out.setdefault(link.file_id, []).append(link)
        else:
            target = newest_in_slot.get((link.flow_id, link.node_id))
            if target is not None:
                out.setdefault(target.id, []).append(link)
    return out


@router.get("/{file_id}")
async def download_file(
    file_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """The file's bytes, always as an attachment."""
    row = await db.get(AutomationFile, file_id)
    if row is None or not _may_download(row, user):
        raise AppError(code="not_found", message="File not found", status_code=404)
    path = file_path(row.id)
    if not path.is_file():
        raise AppError(code="not_found", message="File is missing from disk", status_code=404)
    return FileResponse(
        path,
        media_type=row.content_type,
        filename=sanitize_filename(row.filename),
        content_disposition_type="attachment",
        headers={"X-Content-Type-Options": "nosniff"},
    )


class AutomationFilePatch(BaseModel):
    visibility: str | None = None
    pinned: bool | None = None


@router.patch("/{file_id}", response_model=AutomationFileRead)
async def update_file(
    file_id: uuid.UUID,
    body: AutomationFilePatch,
    user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Share a file with every signed-in user, or pin it past retention."""
    row = await db.get(AutomationFile, file_id)
    if row is None or not may_manage_file(row, user):
        raise AppError(code="not_found", message="File not found", status_code=404)
    if body.visibility is not None:
        if body.visibility not in ("owner", "all"):
            raise AppError(code="validation_error", message="visibility must be owner or all", status_code=400)
        row.visibility = body.visibility
    if body.pinned is not None:
        row.pinned = body.pinned
        if body.pinned:
            row.expires_at = None
        elif row.expires_at is None:
            # Unpinned: the file gets the default retention from now.
            days = int(settings.get("automation_file_retention_days") or 30)
            row.expires_at = datetime.now(UTC) + timedelta(days=days)
    db.add(row)
    await db.flush()
    return _read(row)


@router.delete("/{file_id}", status_code=204)
async def delete_file(
    file_id: uuid.UUID,
    user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Delete one file and its public links. The owner or an admin may; anyone else gets a 404."""
    row = await db.get(AutomationFile, file_id)
    if row is None or not may_manage_file(row, user):
        raise AppError(code="not_found", message="File not found", status_code=404)
    await db.delete(row)
    await db.flush()
    remove_from_disk(file_id)
