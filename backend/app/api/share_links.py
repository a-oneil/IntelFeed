"""Query helpers shared by the public share-link modules (articles, stories, notes, reports)."""

from datetime import UTC, datetime

from sqlalchemy import ColumnElement, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError


def link_is_live(model) -> ColumnElement[bool]:
    """A link that is active and not past its expiry."""
    return model.is_active.is_(True) & (model.expires_at.is_(None) | (model.expires_at > datetime.now(UTC)))


def link_for(model, user) -> tuple[ColumnElement[bool], ColumnElement[bool]]:
    """Which live link a user sees for an item, as (where, order_by).

    An admin sees any user's link, so the Shared marker and the share menu agree;
    everyone else sees only their own. The caller's own link comes first, then the oldest.
    """
    where = link_is_live(model)
    if user.role != "admin":
        where = where & (model.created_by == user.id)
    return where, (model.created_by == user.id).desc()


async def resolve_token(db: AsyncSession, model, token: str):
    """The active link for a public token: 404 when there is none, 410 when it has expired."""
    share = (
        await db.execute(select(model).where(model.token == token, model.is_active.is_(True)))
    ).scalar_one_or_none()
    if not share:
        raise AppError(code="not_found", message="Share link not found or expired", status_code=404)
    if share.expires_at and share.expires_at < datetime.now(UTC):
        raise AppError(code="expired", message="Share link has expired", status_code=410)
    return share
