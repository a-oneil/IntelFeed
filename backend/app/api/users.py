import logging
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Path, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError
from app.core.security import (
    IMPERSONATION_MINUTES,
    Impersonation,
    create_access_token,
    create_refresh_token,
    get_admin_user,
    hash_password,
)
from app.database import get_db
from app.models.user import User
from app.schemas.auth import AdminUserUpdateRequest, ImpersonationResponse, UserResponse
from app.services.acting_user import current_impersonator
from app.services.system_user import is_node_red_runtime

router = APIRouter()
audit_log = logging.getLogger("app.audit")


def _refuse_node_red_change(what: str) -> AppError:
    return AppError(
        code="forbidden",
        message=f"The Node-RED service account runs every automation flow and cannot be {what}",
        status_code=403,
    )


@router.get("", response_model=list[UserResponse])
async def list_users(
    _admin: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """List all user accounts, oldest first. Admin only. The `system` service
    account is internal attribution plumbing, not an account to manage.

    Each row carries `feed_count` / `muted_feed_count` — how much of the shared
    pool that analyst actually reads. With per-user subscriptions off everyone
    still sees every feed, so the numbers are what their list would become the
    moment the flag is flipped.
    """
    from app.models.user_feed_subscription import UserFeedSubscription

    result = await db.execute(select(User).where(User.role != "system").order_by(User.created_at))
    users = result.scalars().all()

    counts = (
        await db.execute(
            select(
                UserFeedSubscription.user_id,
                func.count().label("total"),
                func.count().filter(UserFeedSubscription.is_muted.is_(True)).label("muted"),
            ).group_by(UserFeedSubscription.user_id)
        )
    ).all()
    by_user = {row.user_id: (row.total, row.muted) for row in counts}

    out = []
    for u in users:
        total, muted = by_user.get(u.id, (0, 0))
        resp = UserResponse.model_validate(u)
        resp.feed_count = total
        resp.muted_feed_count = muted
        out.append(resp)
    return out


@router.get("/{user_id}", response_model=UserResponse)
async def get_user(
    user_id: uuid.UUID = Path(..., description="UUID of the user account"),
    _admin: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Fetch a single user account by id. Admin only."""
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise AppError(code="not_found", message="User not found", status_code=404)
    return user


@router.patch("/{user_id}", response_model=UserResponse)
async def update_user(
    request: AdminUserUpdateRequest,
    user_id: uuid.UUID = Path(..., description="UUID of the user account to update"),
    admin: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Partially update a user account: username, role, active flag, and/or password. Admin only.

    Admins cannot remove their own admin role or deactivate their own account.
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise AppError(code="not_found", message="User not found", status_code=404)
    if user.role == "system":
        raise AppError(code="forbidden", message="The system service account cannot be modified", status_code=403)
    # Flows stop when the runtime's account is renamed, demoted or deactivated.
    if is_node_red_runtime(user):
        if request.username is not None and request.username != user.username:
            raise _refuse_node_red_change("renamed")
        if request.role is not None and request.role != user.role:
            raise _refuse_node_red_change("given another role")
        if request.is_active is False:
            raise _refuse_node_red_change("deactivated")

    if request.username is not None and request.username != user.username:
        existing = await db.execute(select(func.count()).where(User.username == request.username, User.id != user_id))
        if existing.scalar():
            raise AppError(code="conflict", message="Username already taken", status_code=409)
        user.username = request.username

    from app.services.outbox import emit_event

    def _audit(event_type: str, **extra):
        return emit_event(
            db,
            event_type,
            subject_type="user",
            subject_id=str(user.id),
            audience="admin",
            payload={"username": user.username, "by": admin.username, **extra},
        )

    if request.role is not None:
        # Prevent removing your own admin role
        if user.id == admin.id and request.role != "admin":
            raise AppError(
                code="validation_error",
                message="Cannot remove your own admin role",
                status_code=400,
            )
        if request.role != user.role:
            await _audit("user.role_changed", role=request.role, previous=user.role)
        user.role = request.role

    if request.is_active is not None:
        # Prevent deactivating yourself
        if user.id == admin.id and not request.is_active:
            raise AppError(
                code="validation_error",
                message="Cannot deactivate your own account",
                status_code=400,
            )
        if request.is_active != user.is_active:
            await _audit("user.reactivated" if request.is_active else "user.deactivated")
        user.is_active = request.is_active

    if request.password is not None:
        user.password_hash = hash_password(request.password)
        await _audit("user.password_reset_by_admin")

    db.add(user)
    await db.flush()
    if request.password is not None:
        from app.api.automation_editor import end_editor_sessions

        await end_editor_sessions(user.id)
    return user


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(
    user_id: uuid.UUID = Path(..., description="UUID of the user account to delete"),
    admin: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Permanently delete a user account. Admin only; admins cannot delete their own account."""
    if user_id == admin.id:
        raise AppError(
            code="validation_error",
            message="Cannot delete your own account",
            status_code=400,
        )

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise AppError(code="not_found", message="User not found", status_code=404)
    if user.role == "system":
        raise AppError(code="forbidden", message="The system service account cannot be deleted", status_code=403)
    if is_node_red_runtime(user):
        raise _refuse_node_red_change("deleted")

    from app.services.outbox import emit_event

    await emit_event(
        db,
        "user.deleted",
        subject_type="user",
        subject_id=str(user.id),
        audience="admin",
        payload={"username": user.username, "by": admin.username},
    )
    await db.delete(user)
    await db.flush()


@router.post("/{user_id}/impersonate", response_model=ImpersonationResponse)
async def impersonate_user(
    user_id: uuid.UUID = Path(..., description="UUID of the user account to act as"),
    admin: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Start acting as another account, to tidy its feeds and settings. Admin only.

    Returns that account's own token pair with the admin's id in it. Every
    request made with it is the user's, and the audit log names the admin on
    each one. The session lasts an hour and cannot be renewed past that. While
    it lasts the user's password and AI credentials can't be changed. Only
    active, non-admin accounts can be impersonated.
    """
    if current_impersonator() is not None:
        raise AppError(code="forbidden", message="Already acting as another user", status_code=403)
    if user_id == admin.id:
        raise AppError(code="validation_error", message="Cannot act as your own account", status_code=400)

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise AppError(code="not_found", message="User not found", status_code=404)
    if user.role != "user":
        raise AppError(code="forbidden", message="Only regular user accounts can be impersonated", status_code=403)
    if not user.is_active:
        raise AppError(code="validation_error", message="Cannot act as an inactive account", status_code=400)

    impersonation = Impersonation(
        admin_id=admin.id,
        admin_username=admin.username,
        expires_at=datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=IMPERSONATION_MINUTES),
    )
    audit_log.info(
        "impersonation started: admin=%s (%s) user=%s (%s) until=%s",
        admin.username,
        admin.id,
        user.username,
        user.id,
        impersonation.expires_at.isoformat(),
    )
    from app.services.outbox import emit_event

    await emit_event(
        db,
        "impersonation.started",
        subject_type="user",
        subject_id=str(user.id),
        audience="admin",
        payload={
            "username": user.username,
            "admin": admin.username,
            "until": impersonation.expires_at.isoformat(),
        },
    )
    await db.commit()
    return ImpersonationResponse(
        access_token=create_access_token(user.id, user.role, user.username, impersonation),
        refresh_token=create_refresh_token(user.id, impersonation),
        expires_at=impersonation.expires_at,
        user=UserResponse.model_validate(user),
    )
