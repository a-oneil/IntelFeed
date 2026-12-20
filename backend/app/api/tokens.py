"""Personal access tokens: mint, list and revoke.

Management always needs a session JWT: a request authenticated with a token
is refused here, so a leaked token can't mint or revoke tokens. The same goes
for an admin acting as another user (refuse_while_impersonating).
"""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_current_user, refuse_while_impersonating
from app.database import get_db
from app.models.api_token import ApiToken
from app.models.user import User
from app.schemas.api_token import ApiTokenCreate, ApiTokenCreated, ApiTokenRead
from app.services.api_tokens import SCOPES, create_token, current_token_scopes

router = APIRouter(dependencies=[Depends(refuse_while_impersonating)])


def _require_session_auth() -> None:
    if current_token_scopes() is not None:
        raise HTTPException(status_code=403, detail="Token management needs a signed-in session")


@router.get("", response_model=list[ApiTokenRead])
async def list_tokens(
    all_accounts: bool = Query(
        False, alias="all", description="Admins: list every account's tokens, not just your own"
    ),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Your tokens, newest first. ``?all=true`` lists everyone's (admin only)."""
    _require_session_auth()
    q = select(ApiToken).order_by(ApiToken.created_at.desc())
    if all_accounts:
        if user.role != "admin":
            raise HTTPException(status_code=403, detail="Admin access required")
    else:
        q = q.where(ApiToken.user_id == user.id)
    rows = (await db.execute(q)).scalars().all()
    return rows


@router.get("/scopes")
async def list_scopes(_user: User = Depends(get_current_user)):
    """The scopes a token may carry."""
    return sorted(SCOPES)


@router.post("", response_model=ApiTokenCreated, status_code=201)
async def create_token_endpoint(
    body: ApiTokenCreate,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Mint a token. The secret is in this response and never shown again."""
    _require_session_auth()
    if body.expires_at is not None and body.expires_at <= datetime.now(UTC):
        raise HTTPException(status_code=422, detail="expires_at is in the past")
    row, token = await create_token(
        db, user_id=user.id, name=body.name.strip(), scopes=body.scopes, expires_at=body.expires_at
    )
    from app.services.outbox import emit_event

    await emit_event(
        db,
        "api_token.created",
        subject_type="api_token",
        subject_id=str(row.id),
        audience="admin",
        payload={"name": row.name, "scopes": row.scopes, "owner": str(user.id)},
    )
    await db.commit()
    return ApiTokenCreated(token=token, **ApiTokenRead.model_validate(row).model_dump())


@router.delete("/{token_id}", status_code=204)
async def revoke_token(
    token_id: uuid.UUID,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Revoke a token: yours, or anyone's as an admin. The row stays for audit."""
    _require_session_auth()
    row = (await db.execute(select(ApiToken).where(ApiToken.id == token_id))).scalar_one_or_none()
    if row is None or (row.user_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Token not found")
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        from app.services.outbox import emit_event

        await emit_event(
            db,
            "api_token.revoked",
            subject_type="api_token",
            subject_id=str(row.id),
            audience="admin",
            payload={"name": row.name, "owner": str(row.user_id), "revoked_by": str(user.id)},
        )
        await db.commit()
