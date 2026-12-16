"""Public share links for story threads.

The story counterpart of ``app.api.shared``: a signed-in user mints a token
for a story, and anyone holding it reads the story at ``/shared/story/{token}``
with no login — its summary, timeline and coverage — and opens any member
article at ``/shared/story/{token}/entries/{entry_id}``, in the same shape a
shared article has. The token opens the story's own members and nothing else.

When the sweeper folds this story into another, the link moves to the
survivor with the rest of the story's reader state
(``story_threads._carry_reader_state``); when the story is pruned, the link
is deleted with it.
"""

import html
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Path, Query, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.shared import (
    _OG_DESCRIPTION_LIMIT,
    SharedEntryResponse,
    ShareLinkResponse,
    _entry_tts_text,
    _truncate,
    build_shared_entry_response,
)
from app.core.exceptions import AppError
from app.core.security import get_current_user
from app.database import get_db
from app.intelligence import story_threads
from app.models.entry import Entry
from app.models.shared_thread import SharedThread
from app.models.story_thread import StoryThread, StoryThreadEntry
from app.models.user import User
from app.schemas.thread import ThreadBeat, ThreadEntity, ThreadYield

router = APIRouter()


class SharedStoryMember(BaseModel):
    entry_id: uuid.UUID
    title: str
    url: str | None
    published_at: datetime | None
    feed_title: str
    source: str | None = Field(description="Source domain (the outlet, not the feed row)")
    role: str = Field(description="origin | beat | echo")
    duplicate_of_entry_id: uuid.UUID | None = Field(description="For echoes: the article this one re-reports")
    readable: bool = Field(
        description="The article opens inside the share at /shared/story/{token}/entries/{entry_id}. "
        "True for every current member."
    )


class SharedStoryResponse(BaseModel):
    """A story as the public page shows it — no reader state, no nearest threads."""

    id: uuid.UUID
    title: str
    summary: str | None
    status: str
    entry_count: int
    source_count: int = Field(description="Distinct outlets, not feed rows")
    echo_count: int
    first_seen: datetime | None
    last_seen: datetime | None
    peak_at: datetime | None
    narrated_at: datetime | None = Field(description="Null means the timeline is the day-by-day one")
    key_entities: list[ThreadEntity] = []
    beats: list[ThreadBeat] = []
    members: list[SharedStoryMember] = []
    thread_yield: ThreadYield
    shared_at: datetime


def _share_url(share: SharedThread) -> str:
    return f"/shared/story/{share.token}"


def _link(share: SharedThread) -> ShareLinkResponse:
    return ShareLinkResponse(
        token=share.token, url=_share_url(share), created_at=share.created_at, expires_at=share.expires_at
    )


async def _require_thread(db: AsyncSession, thread_id: uuid.UUID) -> StoryThread:
    thread = await db.get(StoryThread, thread_id)
    if thread is None:
        raise AppError(code="not_found", message="Story not found", status_code=404)
    return thread


# --- Authenticated: manage a story's share link ---


@router.get("/thread-shares", response_model=list[uuid.UUID])
async def list_shared_thread_ids(
    _user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """IDs of the stories that have an active, unexpired public link, whoever made it: what the
    article table's State column marks as shared on a story row."""
    rows = (
        await db.execute(
            select(SharedThread.thread_id)
            .where(
                SharedThread.is_active.is_(True),
                (SharedThread.expires_at.is_(None)) | (SharedThread.expires_at > datetime.now(UTC)),
            )
            .distinct()
        )
    ).scalars()
    return sorted(rows)


@router.post("/threads/{thread_id}/share", response_model=ShareLinkResponse)
async def create_thread_share_link(
    thread_id: uuid.UUID = Path(..., description="ID of the story thread to share"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Create a public share link for a story, or return the caller's existing active one.
    The link opens the story and every article in it."""
    await _require_thread(db, thread_id)
    share = (
        await db.execute(
            select(SharedThread)
            .where(
                SharedThread.thread_id == thread_id,
                SharedThread.created_by == user.id,
                SharedThread.is_active.is_(True),
            )
            # A merge can leave one sharer two active links (one from each
            # half); both keep working, and the older one is the one shown.
            .order_by(SharedThread.created_at)
            .limit(1)
        )
    ).scalar_one_or_none()
    if not share:
        share = SharedThread(thread_id=thread_id, created_by=user.id)
        db.add(share)
        await db.flush()
        await db.refresh(share)
    return _link(share)


@router.delete("/threads/{thread_id}/share")
async def revoke_thread_share_link(
    thread_id: uuid.UUID = Path(..., description="ID of the story thread whose share link to revoke"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Deactivate the caller's active share link for this story so the public URL stops resolving.

    Admins deactivate every active share for the story."""
    query = select(SharedThread).where(SharedThread.thread_id == thread_id, SharedThread.is_active.is_(True))
    if user.role != "admin":
        query = query.where(SharedThread.created_by == user.id)
    shares = (await db.execute(query)).scalars().all()
    if not shares:
        raise AppError(code="not_found", message="No active share link", status_code=404)
    for share in shares:
        share.is_active = False
    return {"message": "Share link revoked"}


@router.get("/threads/{thread_id}/share", response_model=ShareLinkResponse | None)
async def get_thread_share_link(
    thread_id: uuid.UUID = Path(..., description="ID of the story thread to look up"),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return the caller's active share link for this story, or null if they have not shared it."""
    share = (
        await db.execute(
            select(SharedThread)
            .where(
                SharedThread.thread_id == thread_id,
                SharedThread.created_by == user.id,
                SharedThread.is_active.is_(True),
            )
            # A merge can leave one sharer two active links (one from each
            # half); both keep working, and the older one is the one shown.
            .order_by(SharedThread.created_at)
            .limit(1)
        )
    ).scalar_one_or_none()
    return _link(share) if share else None


# --- Public: read a shared story (no auth) ---


async def _resolve_share(token: str, db: AsyncSession) -> SharedThread:
    share = (
        await db.execute(select(SharedThread).where(SharedThread.token == token, SharedThread.is_active.is_(True)))
    ).scalar_one_or_none()
    if not share:
        raise AppError(code="not_found", message="Share link not found or expired", status_code=404)
    if share.expires_at and share.expires_at < datetime.now(UTC):
        raise AppError(code="expired", message="Share link has expired", status_code=410)
    return share


async def _resolve_member(token: str, entry_id: uuid.UUID, db: AsyncSession) -> tuple[SharedThread, Entry]:
    """The share and one of its story's member articles. Any other article is a
    plain 404: the token must never open an article outside its story."""
    share = await _resolve_share(token, db)
    member = (
        await db.execute(
            select(StoryThreadEntry.entry_id).where(
                StoryThreadEntry.thread_id == share.thread_id, StoryThreadEntry.entry_id == entry_id
            )
        )
    ).scalar_one_or_none()
    entry = await db.get(Entry, entry_id) if member else None
    if entry is None:
        raise AppError(code="not_found", message="Article not found in this story", status_code=404)
    return share, entry


@router.get("/shared/story/{token}", response_model=SharedStoryResponse)
async def get_shared_story(
    token: str = Path(..., description="Share link token"),
    db: AsyncSession = Depends(get_db),
):
    """Public, unauthenticated view of a shared story: its summary, timeline (one
    beat per wave of coverage), every member article with its role, and what the
    story has yielded. Returns 410 if the link has expired."""
    share = await _resolve_share(token, db)
    thread_id = share.thread_id
    row = await story_threads.get_thread(db, story_threads.visitor_slug(thread_id), None)
    if row is None:
        raise AppError(code="not_found", message="Story not found", status_code=404)
    # No user: nothing here depends on who reads it (no read state, no flags).
    members = await story_threads.thread_members(db, thread_id, None)
    beats = await story_threads.thread_beats(db, thread_id)
    yields = await story_threads.thread_yield(db, thread_id)
    return SharedStoryResponse(
        id=row["id"],
        title=row["title"],
        summary=row.get("summary"),
        status=row["status"],
        entry_count=row.get("entry_count") or 0,
        source_count=row.get("source_count") or 0,
        echo_count=row.get("echo_count") or 0,
        first_seen=row.get("first_seen"),
        last_seen=row.get("last_seen"),
        peak_at=row.get("peak_at"),
        narrated_at=row.get("narrated_at"),
        key_entities=row.get("key_entities") or [],
        beats=[
            ThreadBeat(
                id=b["id"],
                position=b["position"],
                occurred_at=b["occurred_at"],
                kind=b["kind"],
                headline=b["headline"],
                body=b["body"],
                lead_entry_id=b["lead_entry_id"],
                entry_ids=[str(e) for e in (b["entry_ids"] or [])],
                collapsed_count=b["collapsed_count"] or 0,
                is_ai=bool(b["is_ai"]),
            )
            for b in beats
        ],
        members=[
            SharedStoryMember(
                entry_id=m["entry_id"],
                title=m["title"],
                url=m["url"],
                published_at=m["published_at"],
                feed_title=m["feed_title"],
                source=m["source_key"],
                role=m["role"],
                duplicate_of_entry_id=m["duplicate_of_entry_id"],
                readable=True,
            )
            for m in members
        ],
        thread_yield=ThreadYield(**{k: int(v or 0) for k, v in yields.items()}),
        shared_at=share.created_at,
    )


@router.get("/shared/story/{token}/entries/{entry_id}", response_model=SharedEntryResponse)
async def get_shared_story_entry(
    token: str = Path(..., description="Share link token"),
    entry_id: uuid.UUID = Path(..., description="ID of an article in the shared story"),
    db: AsyncSession = Depends(get_db),
):
    """One article of a shared story, in the same shape ``GET /shared/{token}``
    returns for a shared article. Only the story's own members open; any other
    article is a 404. The story link runs no AI tasks, so ``ai_tasks`` is empty."""
    share, entry = await _resolve_member(token, entry_id, db)
    return await build_shared_entry_response(
        db, entry, sharer_id=share.created_by, shared_at=share.created_at, with_ai_tasks=False
    )


@router.post("/shared/story/{token}/entries/{entry_id}/tts/prepare")
async def prepare_shared_story_entry_tts(
    token: str = Path(..., description="Share link token"),
    entry_id: uuid.UUID = Path(..., description="ID of an article in the shared story"),
    poll: bool = Query(
        False, description="True when checking on audio already asked for: a failed try is reported, not retried"
    ),
    db: AsyncSession = Depends(get_db),
):
    """Public read-aloud prepare for one article of a shared story — authorized by
    the share token and the article's membership, not a JWT."""
    from app.services import tts as _tts

    await _tts.require_config(db)
    _, entry = await _resolve_member(token, entry_id, db)
    # Same cache key as the signed-in reader and the article's own share link.
    return await _tts.get_or_enqueue(
        db, source="entry", ref_id=str(entry.id), text=_entry_tts_text(entry), retry_failed=not poll
    )


@router.get("/shared/story/{token}/entries/{entry_id}/tts/file/{cache_key}.mp3")
async def get_shared_story_entry_tts_file(
    token: str = Path(..., description="Share link token"),
    entry_id: uuid.UUID = Path(..., description="ID of an article in the shared story"),
    cache_key: str = Path(..., description="Audio cache key returned by the prepare endpoint"),
    db: AsyncSession = Depends(get_db),
):
    """Public read-aloud file for one article of a shared story."""
    from app.api.tts import _serve_audio_file
    from app.models.tts_audio import TTSAudio
    from app.services import tts as _tts

    _, entry = await _resolve_member(token, entry_id, db)
    owned = await db.scalar(
        select(TTSAudio.cache_key).where(
            TTSAudio.cache_key == cache_key, TTSAudio.source == "entry", TTSAudio.ref_id == str(entry.id)
        )
    )
    if owned is None:
        raise AppError(code="tts_not_found", message="Audio not found.", status_code=404)
    response = await _serve_audio_file(cache_key, db)
    await _tts.touch(db, cache_key)
    return response


@router.get("/shared/story/{token}/og", response_class=HTMLResponse, include_in_schema=False)
async def get_shared_story_og(
    token: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> HTMLResponse:
    """Link-preview page for crawlers (the SPA serves people). A revoked, expired
    or deleted story is a plain 404 here; a person gets the SPA's own message."""
    try:
        share = await _resolve_share(token, db)
    except AppError:
        return HTMLResponse(status_code=404, content="<!doctype html><title>Not found</title>")
    thread = await db.get(StoryThread, share.thread_id)
    if thread is None:
        return HTMLResponse(status_code=404, content="<!doctype html><title>Not found</title>")

    # The picture of the story's best article that has one.
    image = (
        await db.execute(
            select(Entry.image_url)
            .join(StoryThreadEntry, StoryThreadEntry.entry_id == Entry.id)
            .where(
                StoryThreadEntry.thread_id == thread.id,
                StoryThreadEntry.role != "echo",
                Entry.image_url.is_not(None),
                Entry.image_url != "",
            )
            .order_by(Entry.priority_score.desc().nullslast(), Entry.published_at.asc())
            .limit(1)
        )
    ).scalar_one_or_none() or ""

    title = thread.title or "Shared story"
    counts = f"{thread.entry_count} articles from {thread.source_count} sources"
    description = _truncate(thread.summary, _OG_DESCRIPTION_LIMIT) or counts
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.hostname or ""
    canonical_url = f"{proto}://{host}/shared/story/{token}"

    e = html.escape
    image_tag = (
        f'<meta property="og:image" content="{e(image)}" /><meta name="twitter:image" content="{e(image)}" />'
        if image
        else ""
    )
    body = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{e(title)}</title>
<link rel="canonical" href="{e(canonical_url)}" />
<meta name="description" content="{e(description)}" />
<meta property="og:type" content="article" />
<meta property="og:site_name" content="IntelFeed" />
<meta property="og:title" content="{e(title)}" />
<meta property="og:description" content="{e(description)}" />
<meta property="og:url" content="{e(canonical_url)}" />
<meta property="article:section" content="Story" />
<meta name="twitter:card" content="{"summary_large_image" if image else "summary"}" />
<meta name="twitter:title" content="{e(title)}" />
<meta name="twitter:description" content="{e(description)}" />
{image_tag}
</head>
<body>
<h1>{e(title)}</h1>
<p>{e(counts)}</p>
<p>{e(description)}</p>
<p><a href="{e(canonical_url)}">Open in IntelFeed</a></p>
</body>
</html>
"""
    return HTMLResponse(content=body, headers={"Cache-Control": "public, max-age=300"})
