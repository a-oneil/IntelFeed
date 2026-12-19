"""Files automation flows produced: upload, list, download, share, delete.

Downloads are always ``Content-Disposition: attachment`` with nosniff, so a
flow-built HTML file can never run on IntelFeed's origin. Who may download:
the owner, admins, and any signed-in user when visibility is ``all``.
Visitors never.
"""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, File, Form, Header, Query, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.core.security import get_current_user
from app.database import get_db
from app.models.automation_file import AutomationFile
from app.models.user import User
from app.services.automation_files import file_path, remove_from_disk, sanitize_filename, store_file

router = APIRouter()


class AutomationFileRead(BaseModel):
    id: uuid.UUID
    flow_id: str | None
    filename: str
    content_type: str
    size: int
    sha256: str
    visibility: str
    pinned: bool
    owner_user_id: uuid.UUID | None
    created_at: object = None
    expires_at: object = None

    model_config = ConfigDict(from_attributes=True)


def _may_manage(row: AutomationFile, user: User) -> bool:
    return user.role == "admin" or (row.owner_user_id is not None and row.owner_user_id == user.id)


def _may_download(row: AutomationFile, user: User) -> bool:
    return row.visibility == "all" or _may_manage(row, user)


@router.post("", response_model=AutomationFileRead, status_code=201)
async def upload_file(
    file: UploadFile = File(...),
    visibility: str = Form("owner"),
    retention_days: int | None = Form(None, ge=1, le=3650),
    pinned: bool = Form(False),
    flow_id: str | None = Header(None, alias="X-IntelFeed-Flow"),
    node_id: str | None = Header(None, alias="X-IntelFeed-Node"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Store one file a flow produced. The size cap and type allowlist apply."""
    from app.services.automation_identity import flow_acting_user

    acting, _ = await flow_acting_user(db, flow_id, user)
    data = await file.read()
    return await store_file(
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


@router.get("", response_model=list[AutomationFileRead])
async def list_files(
    flow_id: str | None = Query(None),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Files the caller may download, newest first."""
    q = select(AutomationFile).order_by(AutomationFile.created_at.desc()).limit(500)
    if user.role != "admin":
        q = q.where(or_(AutomationFile.visibility == "all", AutomationFile.owner_user_id == user.id))
    if flow_id:
        q = q.where(AutomationFile.flow_id == flow_id)
    return list((await db.execute(q)).scalars().all())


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
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Share a file with every signed-in user, or pin it past retention."""
    row = await db.get(AutomationFile, file_id)
    if row is None or not _may_manage(row, user):
        raise AppError(code="not_found", message="File not found", status_code=404)
    if body.visibility is not None:
        if body.visibility not in ("owner", "all"):
            raise AppError(code="validation_error", message="visibility must be owner or all", status_code=400)
        row.visibility = body.visibility
    if body.pinned is not None:
        row.pinned = body.pinned
        row.expires_at = None if body.pinned else row.expires_at or datetime.now(UTC)
    db.add(row)
    await db.flush()
    return row


@router.delete("/{file_id}", status_code=204)
async def delete_file(
    file_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    row = await db.get(AutomationFile, file_id)
    if row is None or not _may_manage(row, user):
        raise AppError(code="not_found", message="File not found", status_code=404)
    await db.delete(row)
    await db.flush()
    remove_from_disk(file_id)
