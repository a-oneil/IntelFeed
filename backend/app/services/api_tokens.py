"""Personal access tokens: minting, verification and scope checks.

A token is ``ift_`` + 32 random bytes, base64url. Only its SHA-256 hash is
stored, so verification is one indexed lookup. Scopes cap what the token may
do beneath its owner's role:

  api:read       GET on the ordinary API
  api:write      every other method on the ordinary API
  events:read    the event stream (GET /api/events/stream); the token also
                 needs api:read
  ai:run         queue a run on the model gateway (POST /api/ai/runs); the
                 token also needs api:write. Reading a run needs api:read only
  tools:execute  the tool registry (/api/tools/execute); mutating tools
                 also need api:write

A session JWT carries no scopes and is never capped here: the request-scoped
``current_token_scopes()`` is None for one, and a frozenset for a PAT.
Token management itself (mint, revoke) always needs a session JWT, so a
leaked token can't mint more tokens.
"""

import hashlib
import secrets
import uuid
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_token import ApiToken
from app.models.user import User

PAT_PREFIX = "ift_"

SCOPE_EVENTS_READ = "events:read"
SCOPE_API_READ = "api:read"
SCOPE_API_WRITE = "api:write"
SCOPE_AI_RUN = "ai:run"
SCOPE_TOOLS_EXECUTE = "tools:execute"

SCOPES = frozenset({SCOPE_EVENTS_READ, SCOPE_API_READ, SCOPE_API_WRITE, SCOPE_AI_RUN, SCOPE_TOOLS_EXECUTE})

# Methods that count as reads for the api:read / api:write split.
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# How stale last_used_at may get before a request refreshes it: one write a
# minute per token, not one per request.
_LAST_USED_REFRESH = timedelta(minutes=1)

_token_scopes: ContextVar[frozenset[str] | None] = ContextVar("api_token_scopes", default=None)


def current_token_scopes() -> frozenset[str] | None:
    """The authenticated PAT's scopes, or None when auth is a session JWT."""
    return _token_scopes.get()


def set_token_scopes(scopes: frozenset[str] | None) -> None:
    _token_scopes.set(scopes)


def is_pat(bearer: str | None) -> bool:
    return bool(bearer) and bearer.startswith(PAT_PREFIX)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# How long a token that just authenticated keeps its own rate-limit bucket.
_VERIFIED_TTL_SECONDS = 600


def rate_limit_identity(raw_token: str) -> str:
    """The rate limiter's name for a token: ``pat:`` + the start of its hash."""
    return f"pat:{hash_token(raw_token)[:16]}"


def _verified_key(identity: str) -> str:
    return f"ratelimit:verified:{identity}"


async def _mark_verified(raw_token: str) -> None:
    """Record that this token authenticated, so the rate limiter trusts it."""
    from app.services.redis_client import get_redis

    try:
        r = await get_redis()
        await r.set(_verified_key(rate_limit_identity(raw_token)), "1", ex=_VERIFIED_TTL_SECONDS)
    except Exception:
        # Without the marker the token is rate-limited by client IP.
        pass


async def is_verified_identity(identity: str) -> bool:
    """True when a token with this rate-limit identity authenticated recently."""
    from app.services.redis_client import get_redis

    try:
        r = await get_redis()
        return bool(await r.exists(_verified_key(identity)))
    except Exception:
        return False


def mint_token() -> tuple[str, str, str]:
    """Return (token, token_hash, prefix). The token is shown once and never stored."""
    token = PAT_PREFIX + secrets.token_urlsafe(32)
    return token, hash_token(token), token[:12]


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


async def user_from_pat(raw_token: str, db: AsyncSession) -> tuple[User, ApiToken]:
    """The active user a personal access token names, or a 401.

    Checks the hash, revocation, expiry and the owner's account, stamps
    ``last_used_at`` (throttled) and records the token's scopes for
    ``current_token_scopes()``.
    """
    row = (await db.execute(select(ApiToken).where(ApiToken.token_hash == hash_token(raw_token)))).scalar_one_or_none()
    if row is None or row.revoked_at is not None:
        raise _unauthorized("Invalid or revoked token")
    now = datetime.now(UTC)
    if row.expires_at is not None and row.expires_at <= now:
        raise _unauthorized("Token has expired")

    user = (await db.execute(select(User).where(User.id == row.user_id))).scalar_one_or_none()
    if not user or not user.is_active:
        raise _unauthorized("User not found or inactive")

    if row.last_used_at is None or now - row.last_used_at > _LAST_USED_REFRESH:
        await db.execute(update(ApiToken).where(ApiToken.id == row.id).values(last_used_at=now))
        await db.commit()

    await _mark_verified(raw_token)
    set_token_scopes(frozenset(row.scopes or ()))
    return user, row


def check_request_scope(method: str) -> None:
    """Enforce the api:read / api:write split on an ordinary route.

    Called by the auth dependencies after a PAT authenticates; a session JWT
    (scopes None) passes untouched.
    """
    scopes = current_token_scopes()
    if scopes is None:
        return
    needed = SCOPE_API_READ if method.upper() in _READ_METHODS else SCOPE_API_WRITE
    if needed not in scopes:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Token is missing the {needed} scope")


def require_scope(scope: str):
    """A dependency for routes with their own scope (events:read, ai:run).

    A session JWT always passes; a PAT must carry the scope. Use it alongside
    the ordinary auth dependency, e.g.
    ``user: User = Depends(get_current_user), _=Depends(require_scope(SCOPE_AI_RUN))``.
    """

    async def _check() -> None:
        scopes = current_token_scopes()
        if scopes is not None and scope not in scopes:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Token is missing the {scope} scope")

    return _check


async def create_token(
    db: AsyncSession,
    *,
    user_id: uuid.UUID,
    name: str,
    scopes: list[str],
    expires_at: datetime | None,
) -> tuple[ApiToken, str]:
    """Mint and store a token; returns the row and the one-time secret."""
    bad = sorted(set(scopes) - SCOPES)
    if bad:
        raise HTTPException(status_code=422, detail=f"Unknown scopes: {', '.join(bad)}")
    if not scopes:
        raise HTTPException(status_code=422, detail="A token needs at least one scope")
    token, token_hash, prefix = mint_token()
    row = ApiToken(
        user_id=user_id,
        name=name,
        token_hash=token_hash,
        prefix=prefix,
        scopes=sorted(set(scopes)),
        expires_at=expires_at,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return row, token
