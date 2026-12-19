"""The Automation page's Activity tab: what flows did, newest first."""

import uuid

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_current_user
from app.database import get_db
from app.models.automation_activity import AutomationActivity
from app.models.user import User

router = APIRouter()


class ActivityRead(BaseModel):
    id: uuid.UUID
    flow_id: str
    node_id: str | None
    kind: str
    name: str
    status: str
    error: str | None
    duration_ms: int | None
    entry_id: uuid.UUID | None
    created_at: object = None

    model_config = ConfigDict(from_attributes=True)


@router.get("", response_model=list[ActivityRead])
async def list_activity(
    flow_id: str | None = Query(None),
    kind: str | None = Query(None),
    status: str | None = Query(None),
    limit: int = Query(200, ge=1, le=1000),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    q = select(AutomationActivity).order_by(AutomationActivity.created_at.desc()).limit(limit)
    if flow_id:
        q = q.where(AutomationActivity.flow_id == flow_id)
    if kind:
        q = q.where(AutomationActivity.kind == kind)
    if status:
        q = q.where(AutomationActivity.status == status)
    return list((await db.execute(q)).scalars().all())
