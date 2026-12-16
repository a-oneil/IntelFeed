"""Query helpers shared by the public share-link modules (articles, stories, notes, reports)."""

from datetime import UTC, datetime

from sqlalchemy import ColumnElement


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
