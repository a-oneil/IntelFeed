"""Signed-in management of public links to automation files: list, create, revoke.

Every route needs flow editor access (the Flow Editor Access setting).
Admins see and revoke every link; everyone else only links to files they
manage (their own) or that they created. Creating a link also needs the
``automation_public_links_enabled`` setting and, for non-admins,
``automation_public_links_who=all_users``.
"""

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.automation_editor import require_editor_access
from app.core.exceptions import AppError
from app.core.security import get_admin_user
from app.database import get_db
from app.models.automation_file import AutomationFile, AutomationFileLink
from app.models.user import User
from app.services.automation_file_links import create_link, link_payload, live_links_where, revoke, revoke_all

router = APIRouter()


class FileLinkRead(BaseModel):
    id: uuid.UUID
    file_id: uuid.UUID | None
    flow_id: str | None
    node_id: str | None
    kind: str
    url: str
    created_by: uuid.UUID | None
    created_at: datetime | None
    expires_at: datetime | None
    max_downloads: int | None
    allowed_cidrs: list[str]
    download_count: int
    last_downloaded_at: datetime | None
    live: bool


class FileLinkCreate(BaseModel):
    file_id: uuid.UUID | None = Field(None, description="Link to this one file")
    flow_id: str | None = Field(None, max_length=64, description="With node_id: a slot link to that node's newest file")
    node_id: str | None = Field(None, max_length=64)
    expires_in_days: int | None = Field(None, ge=0, le=3650, description="Default 7; 0 = never, when allowed")
    max_downloads: int | None = Field(None, ge=1)
    allowed_cidrs: list[str] | None = None


def may_manage_file(file: AutomationFile, user: User) -> bool:
    """True for admins and for the file's owner."""
    return user.role == "admin" or (file.owner_user_id is not None and file.owner_user_id == user.id)


async def _may_manage_slot(db: AsyncSession, flow_id: str, node_id: str, user: User) -> bool:
    """A slot is the caller's when they own a file that node saved (admins: always)."""
    if user.role == "admin":
        return True
    owned = (
        await db.execute(
            select(AutomationFile.id)
            .where(
                AutomationFile.flow_id == flow_id,
                AutomationFile.node_id == node_id,
                AutomationFile.owner_user_id == user.id,
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    return owned is not None


@router.get("", response_model=list[FileLinkRead])
async def list_links(
    include_inactive: bool = Query(False, description="Include revoked and expired links"),
    file_id: uuid.UUID | None = Query(None),
    user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Public links, newest first: every link for admins, your own otherwise."""
    q = select(AutomationFileLink).order_by(AutomationFileLink.created_at.desc()).limit(500)
    if not include_inactive:
        q = q.where(*live_links_where())
    if file_id is not None:
        q = q.where(AutomationFileLink.file_id == file_id)
    if user.role != "admin":
        owned_files = select(AutomationFile.id).where(AutomationFile.owner_user_id == user.id)
        q = q.where(or_(AutomationFileLink.created_by == user.id, AutomationFileLink.file_id.in_(owned_files)))
    rows = (await db.execute(q)).scalars().all()
    return [link_payload(r) for r in rows]


@router.post("", response_model=FileLinkRead, status_code=201)
async def create_file_link(
    body: FileLinkCreate,
    user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Create a public link to one file, or a slot link to a flow node's newest file."""
    file = None
    if body.file_id is not None:
        file = await db.get(AutomationFile, body.file_id)
        if file is None or not may_manage_file(file, user):
            raise AppError(code="not_found", message="File not found", status_code=404)
    elif body.flow_id and body.node_id:
        if not await _may_manage_slot(db, body.flow_id, body.node_id, user):
            raise AppError(code="not_found", message="No files from that flow node", status_code=404)
    else:
        raise AppError(code="validation_error", message="Give file_id, or flow_id and node_id", status_code=400)
    link = await create_link(
        db,
        user=user,
        file=file,
        flow_id=body.flow_id,
        node_id=body.node_id,
        expires_in_days=body.expires_in_days,
        max_downloads=body.max_downloads,
        allowed_cidrs=body.allowed_cidrs,
    )
    await db.commit()
    await db.refresh(link)
    return link_payload(link)


async def _load_managed_link(db: AsyncSession, link_id: uuid.UUID, user: User) -> AutomationFileLink:
    link = await db.get(AutomationFileLink, link_id)
    if link is None:
        raise AppError(code="not_found", message="Link not found", status_code=404)
    if user.role == "admin" or link.created_by == user.id:
        return link
    if link.file_id is not None:
        file = await db.get(AutomationFile, link.file_id)
        if file is not None and may_manage_file(file, user):
            return link
    raise AppError(code="not_found", message="Link not found", status_code=404)


@router.delete("/{link_id}", response_model=FileLinkRead)
async def revoke_file_link(
    link_id: uuid.UUID,
    user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Revoke one link. The row stays, inactive, for the audit trail."""
    link = await _load_managed_link(db, link_id, user)
    if link.is_active:
        await revoke(db, link, user)
        db.add(link)
        await db.commit()
        await db.refresh(link)
    return link_payload(link)


@router.post("/revoke-all")
async def revoke_all_links(
    admin: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Revoke every live public link at once."""
    revoked = await revoke_all(db, admin)
    await db.commit()
    return {"revoked": revoked}
