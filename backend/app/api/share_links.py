"""Query helpers shared by the public share-link modules (articles, stories, notes, reports)."""

import html
import re
from datetime import UTC, datetime

from fastapi import Request
from fastapi.responses import HTMLResponse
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


def og_description(text: str | None, limit: int = 280) -> str:
    """Plain text for a preview's description: tags stripped, whitespace collapsed, cut at ``limit``."""
    if not text:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", text)
    cleaned = re.sub(r"\s+", " ", html.unescape(no_tags)).strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1].rstrip() + "…"


def og_not_found() -> HTMLResponse:
    """What a crawler gets for a revoked, expired or unknown link."""
    return HTMLResponse(status_code=404, content="<!doctype html><title>Not found</title>")


def og_page(
    request: Request,
    path: str,
    title: str,
    description: str,
    *,
    section: str | None = None,
    image: str | None = None,
    subtitle: str | None = None,
) -> HTMLResponse:
    """The link-preview page crawlers get for a share link (people get the SPA). Every value is escaped."""
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.hostname or ""
    url = f"{proto}://{host}{path}"
    e = html.escape
    meta = [
        f'<link rel="canonical" href="{e(url)}" />',
        f'<meta name="description" content="{e(description)}" />',
        '<meta property="og:type" content="article" />',
        '<meta property="og:site_name" content="IntelFeed" />',
        f'<meta property="og:title" content="{e(title)}" />',
        f'<meta property="og:description" content="{e(description)}" />',
        f'<meta property="og:url" content="{e(url)}" />',
    ]
    if section:
        meta.append(f'<meta property="article:section" content="{e(section)}" />')
    meta += [
        f'<meta name="twitter:card" content="{"summary_large_image" if image else "summary"}" />',
        f'<meta name="twitter:title" content="{e(title)}" />',
        f'<meta name="twitter:description" content="{e(description)}" />',
    ]
    if image:
        meta += [
            f'<meta property="og:image" content="{e(image)}" />',
            f'<meta name="twitter:image" content="{e(image)}" />',
        ]
    lines = [f"<h1>{e(title)}</h1>"]
    if subtitle:
        lines.append(f"<p>{e(subtitle)}</p>")
    lines += [f"<p>{e(description)}</p>", f'<p><a href="{e(url)}">Open in IntelFeed</a></p>']
    head = "\n".join(meta)
    body = "\n".join(lines)
    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{e(title)}</title>
{head}
</head>
<body>
{body}
</body>
</html>
"""
    return HTMLResponse(content=page, headers={"Cache-Control": "public, max-age=300"})
