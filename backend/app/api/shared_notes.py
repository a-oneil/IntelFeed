"""Public share links for notes.

The note counterpart of ``app.api.shared_reports``: the author of a note (or an
admin) mints a token, and anyone holding it reads the note at
``/shared/note/{token}`` with no login. A note is one of three kinds, each in
its own table: ``note`` (article, story and standalone notes), ``entity`` (notes
on an entity profile) and ``telemetry`` (notes and saved links about a
telemetry source).
"""

import html
import re
import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Path, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import entity_types
from app.api.entity_notes import _ENTITY_NAME_MAP
from app.api.intelligence import scan_text_matches
from app.api.share_links import link_for, link_is_live
from app.api.shared import _OG_DESCRIPTION_LIMIT, ShareLinkResponse, _truncate
from app.core.exceptions import AppError
from app.core.security import get_current_user
from app.database import get_db
from app.models.entity_note import EntityNote
from app.models.entry import Entry
from app.models.note import Note
from app.models.shared_note import SharedNote
from app.models.telemetry_source_note import TelemetrySourceNote
from app.models.user import User

router = APIRouter()

NoteKind = Literal["note", "entity", "telemetry"]

#: Which SharedNote column points at each kind of note.
_KEY_COLUMN = {
    "note": SharedNote.note_id,
    "entity": SharedNote.entity_note_id,
    "telemetry": SharedNote.telemetry_note_id,
}
_MODEL = {"note": Note, "entity": EntityNote, "telemetry": TelemetrySourceNote}


class SharedNoteResponse(BaseModel):
    """A note as the public page shows it: no author, no ids."""

    title: str
    kind: NoteKind
    #: What the note is attached to: Article, Story, Standalone, Entity or Telemetry source.
    attached_to: str
    #: The article title, entity name or telemetry source name, when there is one.
    linked_label: str | None
    #: Set on entity notes, so the page can color the label.
    entity_type: str | None
    #: The note's text. Markdown, except a legacy note saved only as HTML.
    content: str
    format: Literal["markdown", "html"]
    #: Auto-linker matches over the note, in the shape ``POST /autolink/scan``
    #: returns, so the page highlights entities without a session.
    entities: list[dict]
    created_at: datetime
    updated_at: datetime
    shared_at: datetime


def _first_line(text: str | None) -> str:
    for line in (text or "").splitlines():
        line = re.sub(r"^[#>\-*\s]+", "", line)
        line = re.sub(r"[*_`]", "", line).strip()
        if line:
            return line[:120]
    return ""


def _telemetry_markdown(n: TelemetrySourceNote) -> str:
    """The saved link, the quote, then the note: what the Notes page shows."""
    parts: list[str] = []
    if n.url and re.match(r"^https?://", n.url, re.I):
        href = re.sub(r"[()\s<>]", lambda m: f"%{ord(m.group()):02X}", n.url)
        label = re.sub(r"[\[\]]", "", n.page_title or n.url)
        parts.append(f"[{label}]({href})")
    if n.quote:
        parts.append("\n".join(f"> {line}" for line in n.quote.splitlines()))
    if n.content:
        parts.append(n.content)
    return "\n\n".join(parts)


async def _load_note(kind: NoteKind, note_id: uuid.UUID, db: AsyncSession):
    note = await db.get(_MODEL[kind], note_id)
    if not note:
        raise AppError(code="not_found", message="Note not found", status_code=404)
    return note


def _author_id(kind: NoteKind, note) -> uuid.UUID | None:
    return note.created_by if kind == "note" else note.user_id


def _share_url(share: SharedNote) -> str:
    return f"/shared/note/{share.token}"


def _link(share: SharedNote) -> ShareLinkResponse:
    return ShareLinkResponse(
        token=share.token, url=_share_url(share), created_at=share.created_at, expires_at=share.expires_at
    )


# --- Authenticated: manage a note's share link ---


class SharedNoteIds(BaseModel):
    """Notes with an active public link, by kind: what the Notes table's Shared column reads."""

    note: list[uuid.UUID]
    entity: list[uuid.UUID]
    telemetry: list[uuid.UUID]


@router.get("/note-shares", response_model=SharedNoteIds)
async def list_shared_note_ids(
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """IDs of the notes that have an active, unexpired public link, whoever made it."""
    rows = (
        await db.execute(
            select(SharedNote.note_id, SharedNote.entity_note_id, SharedNote.telemetry_note_id).where(
                link_is_live(SharedNote),
            )
        )
    ).all()
    return SharedNoteIds(
        note=sorted({r.note_id for r in rows if r.note_id}),
        entity=sorted({r.entity_note_id for r in rows if r.entity_note_id}),
        telemetry=sorted({r.telemetry_note_id for r in rows if r.telemetry_note_id}),
    )


@router.post("/note-shares/{kind}/{note_id}", response_model=ShareLinkResponse)
async def create_note_share_link(
    kind: NoteKind = Path(..., description="Which kind of note: note, entity or telemetry"),
    note_id: uuid.UUID = Path(..., description="ID of the note to share"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Create a public share link for a note, or return the caller's existing active one.
    Only the note's author, or an admin, can share it."""
    note = await _load_note(kind, note_id, db)
    if user.role != "admin" and _author_id(kind, note) != user.id:
        raise AppError(code="forbidden", message="Only the note's author can share it", status_code=403)

    column = _KEY_COLUMN[kind]
    share = (
        (
            await db.execute(
                select(SharedNote)
                .where(column == note_id, link_for(SharedNote, user)[0])
                .order_by(link_for(SharedNote, user)[1], SharedNote.created_at)
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    if not share:
        share = SharedNote(created_by=user.id, **{column.key: note_id})
        db.add(share)
        await db.flush()
        await db.refresh(share)
    return _link(share)


@router.get("/note-shares/{kind}/{note_id}", response_model=ShareLinkResponse | None)
async def get_note_share_link(
    kind: NoteKind = Path(..., description="Which kind of note: note, entity or telemetry"),
    note_id: uuid.UUID = Path(..., description="ID of the note to look up"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return the live share link for this note: the caller's own, or for an admin anyone's. Null if none."""
    share = (
        (
            await db.execute(
                select(SharedNote)
                .where(_KEY_COLUMN[kind] == note_id, link_for(SharedNote, user)[0])
                .order_by(link_for(SharedNote, user)[1], SharedNote.created_at)
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    return _link(share) if share else None


@router.delete("/note-shares/{kind}/{note_id}")
async def revoke_note_share_link(
    kind: NoteKind = Path(..., description="Which kind of note: note, entity or telemetry"),
    note_id: uuid.UUID = Path(..., description="ID of the note whose share link to revoke"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Deactivate the caller's active share link for this note so the public URL stops resolving.

    Admins deactivate every active share for the note."""
    query = select(SharedNote).where(_KEY_COLUMN[kind] == note_id, SharedNote.is_active.is_(True))
    if user.role != "admin":
        query = query.where(SharedNote.created_by == user.id)
    shares = (await db.execute(query)).scalars().all()
    if not shares:
        raise AppError(code="not_found", message="No active share link", status_code=404)
    for share in shares:
        share.is_active = False
    return {"message": "Share link revoked"}


# --- Public: read a shared note (no auth) ---


async def _resolve_share(token: str, db: AsyncSession) -> SharedNote:
    share = (
        await db.execute(select(SharedNote).where(SharedNote.token == token, SharedNote.is_active.is_(True)))
    ).scalar_one_or_none()
    if not share:
        raise AppError(code="not_found", message="Share link not found or expired", status_code=404)
    if share.expires_at and share.expires_at < datetime.now(UTC):
        raise AppError(code="expired", message="Share link has expired", status_code=410)
    return share


async def _public_note(share: SharedNote, db: AsyncSession) -> SharedNoteResponse:
    """The public view of whichever note the link points at. A deleted note takes its links with it
    (the foreign keys cascade), so a resolved share always has its note."""
    if share.note_id:
        n = await db.get(Note, share.note_id)
        entry_title = (
            (await db.execute(select(Entry.title).where(Entry.id == n.entry_id))).scalar() if n.entry_id else None
        )
        markdown = (n.content_markdown or "").strip()
        return SharedNoteResponse(
            title=n.title or "Untitled note",
            kind="note",
            attached_to="Article" if n.entry_id else "Story" if n.thread_id else "Standalone",
            linked_label=entry_title,
            entity_type=None,
            content=markdown or (n.content_html or ""),
            format="markdown" if markdown or not n.content_html else "html",
            entities=[],
            created_at=n.created_at,
            updated_at=n.updated_at,
            shared_at=share.created_at,
        )
    if share.entity_note_id:
        n = await db.get(EntityNote, share.entity_note_id)
        name = None
        if n.entity_type in _ENTITY_NAME_MAP:
            model, name_col = _ENTITY_NAME_MAP[n.entity_type]
            name = (await db.execute(select(name_col).where(model.id == n.entity_id))).scalar()
        label = entity_types.LABELS.get(n.entity_type, n.entity_type)
        label = label[:1].upper() + label[1:]
        return SharedNoteResponse(
            title=n.title or _first_line(n.content) or "Untitled note",
            kind="entity",
            attached_to="Entity",
            linked_label=f"{label}: {name}" if name else label,
            entity_type=n.entity_type,
            content=n.content,
            format="markdown",
            entities=[],
            created_at=n.created_at,
            updated_at=n.updated_at,
            shared_at=share.created_at,
        )
    n = await db.get(TelemetrySourceNote, share.telemetry_note_id)
    return SharedNoteResponse(
        title=n.page_title or _first_line(n.content) or _first_line(n.quote) or "Untitled note",
        kind="telemetry",
        attached_to="Telemetry source",
        linked_label=n.source_name,
        entity_type=None,
        content=_telemetry_markdown(n),
        format="markdown",
        entities=[],
        created_at=n.created_at,
        updated_at=n.updated_at,
        shared_at=share.created_at,
    )


@router.get("/shared/note/{token}", response_model=SharedNoteResponse)
async def get_shared_note(
    token: str = Path(..., description="Share link token"),
    db: AsyncSession = Depends(get_db),
):
    """Public, unauthenticated view of a shared note: its title, what it is attached to, and its text with
    entity matches for highlighting. Returns 410 if the link has expired."""
    share = await _resolve_share(token, db)
    out = await _public_note(share, db)
    # Scanned after the response is built: a cold worker rebuilds the auto-linker
    # vocabulary here, which expires the ORM rows read above.
    if out.format == "markdown":
        out.entities = await scan_text_matches(db, out.content)
    return out


@router.get("/shared/note/{token}/og", response_class=HTMLResponse, include_in_schema=False)
async def get_shared_note_og(
    token: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    """Link-preview page for crawlers (the SPA serves people). A revoked or expired link is a plain 404."""
    try:
        share = await _resolve_share(token, db)
    except AppError:
        return HTMLResponse(status_code=404, content="<!doctype html><title>Not found</title>")
    note = await _public_note(share, db)
    description = _truncate(note.content, _OG_DESCRIPTION_LIMIT) or note.attached_to
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.hostname or ""
    canonical_url = f"{proto}://{host}/shared/note/{token}"

    e = html.escape
    body = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{e(note.title)}</title>
<link rel="canonical" href="{e(canonical_url)}" />
<meta name="description" content="{e(description)}" />
<meta property="og:type" content="article" />
<meta property="og:site_name" content="IntelFeed" />
<meta property="og:title" content="{e(note.title)}" />
<meta property="og:description" content="{e(description)}" />
<meta property="og:url" content="{e(canonical_url)}" />
<meta name="twitter:card" content="summary" />
<meta name="twitter:title" content="{e(note.title)}" />
<meta name="twitter:description" content="{e(description)}" />
</head>
<body>
<h1>{e(note.title)}</h1>
<p>{e(description)}</p>
<p><a href="{e(canonical_url)}">Open in IntelFeed</a></p>
</body>
</html>
"""
    return HTMLResponse(content=body, headers={"Cache-Control": "public, max-age=300"})
