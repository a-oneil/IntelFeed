"""Inbound webhooks: creating them and verifying the requests they receive.

An inbound webhook is a row in ``inbound_webhooks``. The public receiver
(app/api/inbound_webhooks.py) calls ``verify`` for each request and, when it
passes, ``record`` to store the request as a delivery and write the
``webhook.received`` event flows listen for. The event names the delivery;
a flow reads the body with ``read_delivery``. Node-RED is never reached from
outside: the request ends at the API.
"""

import hashlib
import hmac
import json
import math
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qsl

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.encryption import decrypt_value, encrypt_value
from app.core.exceptions import AppError
from app.models.inbound_webhook import InboundWebhook, InboundWebhookDelivery

AUTH_SECRET = "secret"
AUTH_HMAC = "hmac"
AUTH_SLACK = "slack"
AUTH_URL = "url"
AUTH_MODES = frozenset({AUTH_SECRET, AUTH_HMAC, AUTH_SLACK, AUTH_URL})

DEFAULT_SIGNATURE_HEADER = "X-Hub-Signature-256"
# Headers a "secret" webhook reads the secret from, besides Authorization:
# Bearer. GitLab sends its webhook secret in X-Gitlab-Token.
SECRET_HEADERS = ("x-webhook-secret", "x-gitlab-token")

# Bounds of the inbound_webhook_max_body_mb setting. The upper bound matches
# client_max_body_size for /api/hooks/ in frontend/nginx.conf.
DEFAULT_MAX_BODY_MB = 5
MAX_BODY_MB_CEILING = 50
# How old a Slack request's timestamp may be before it is treated as a replay.
SLACK_MAX_AGE_SECONDS = 300
# Request headers copied into the event, so a flow can tell deliveries apart.
EVENT_HEADERS = ("user-agent", "x-github-event", "x-github-delivery", "x-gitlab-event", "x-request-id")


# A webhook with no secret ("url" mode) accepts whatever reaches its address,
# so each one is also capped across all senders, on top of the per-IP limit.
URL_MODE_LIMIT = (60, 60)  # deliveries, seconds


def max_body_bytes() -> int:
    """The largest request body the receiver accepts (inbound_webhook_max_body_mb)."""
    try:
        megabytes = int(settings.get("inbound_webhook_max_body_mb") or DEFAULT_MAX_BODY_MB)
    except (TypeError, ValueError):
        megabytes = DEFAULT_MAX_BODY_MB
    return max(1, min(megabytes, MAX_BODY_MB_CEILING)) * 1024 * 1024


def webhook_path(hook: InboundWebhook) -> str:
    return f"/api/hooks/{hook.public_id}"


def _same(sent: str, expected: str) -> bool:
    """Constant-time comparison of a header value with the expected one.

    Compared as bytes: a header may hold non-ASCII characters, which
    ``hmac.compare_digest`` refuses in str arguments.
    """
    return hmac.compare_digest(sent.encode("utf-8", "surrogateescape"), expected.encode())


def name_taken(name: str) -> AppError:
    return AppError(code="conflict", message=f"A webhook named {name!r} already exists", status_code=409)


async def ensure_name_free(db: AsyncSession, name: str, *, except_id: uuid.UUID | None = None) -> None:
    """Refuse (409) a name another webhook has, whatever its letter case.

    Flows pick their webhook by name (msg.event.payload.name), so two
    webhooks with one name would start each other's flows.
    """
    query = select(InboundWebhook.id).where(func.lower(InboundWebhook.name) == name.lower())
    if except_id is not None:
        query = query.where(InboundWebhook.id != except_id)
    if (await db.execute(query.limit(1))).first() is not None:
        raise name_taken(name)


@asynccontextmanager
async def claiming_name(db: AsyncSession, name: str):
    """Add or rename a webhook inside this block; a name taken meanwhile is a 409.

    ``ensure_name_free`` cannot see a webhook another request is creating at
    the same moment; the unique index on the lowered name can. The change is
    flushed in a savepoint, so a refusal leaves the session usable.
    """
    try:
        async with db.begin_nested():
            yield
            await db.flush()
    except IntegrityError:
        raise name_taken(name) from None


async def over_url_mode_limit(hook: InboundWebhook) -> bool:
    """True when a "url" webhook has had its fill of deliveries this minute."""
    if hook.auth_mode != AUTH_URL:
        return False
    from app.services.redis_client import get_redis

    limit, window = URL_MODE_LIMIT
    try:
        r = await get_redis()
        key = f"webhook:url:{hook.id}:{int(time.time()) // window}"
        count = await r.incr(key)
        if count == 1:
            await r.expire(key, window * 2)
        return count > limit
    except Exception:
        # Redis down: the per-IP limiter fails open too, so do the same.
        return False


async def create_webhook(
    db: AsyncSession,
    *,
    name: str,
    auth_mode: str,
    created_by: uuid.UUID | None,
    signature_header: str | None = None,
    secret: str | None = None,
) -> tuple[InboundWebhook, str | None]:
    """Create a webhook; returns the row and the secret to show once.

    IntelFeed generates the secret for the ``secret`` and ``hmac`` modes.
    For ``slack`` the caller supplies the Slack app's signing secret, and
    nothing is returned to show. ``url`` has no secret.
    """
    if auth_mode not in AUTH_MODES:
        raise AppError(
            code="validation_error",
            message=f"auth_mode must be one of: {', '.join(sorted(AUTH_MODES))}",
            status_code=422,
        )
    name = name.strip()[:120]
    if not name:
        raise AppError(code="validation_error", message="A webhook needs a name", status_code=422)
    await ensure_name_free(db, name)

    shown: str | None = None
    stored: str | None = None
    if auth_mode == AUTH_SLACK:
        if not secret or len(secret.strip()) < 16:
            raise AppError(code="validation_error", message="Paste the Slack app's signing secret", status_code=422)
        stored = secret.strip()
    elif auth_mode in (AUTH_SECRET, AUTH_HMAC):
        shown = stored = secrets.token_urlsafe(32)

    hook = InboundWebhook(
        public_id=secrets.token_urlsafe(24),
        name=name,
        auth_mode=auth_mode,
        signature_header=(signature_header or DEFAULT_SIGNATURE_HEADER).strip()[:64]
        if auth_mode == AUTH_HMAC
        else None,
        secret_encrypted=encrypt_value(stored) if stored else None,
        created_by=created_by,
    )
    async with claiming_name(db, name):
        db.add(hook)
    return hook, shown


def rotate_secret(hook: InboundWebhook) -> str:
    """Replace a generated secret; returns the new one to show once."""
    if hook.auth_mode not in (AUTH_SECRET, AUTH_HMAC):
        raise AppError(
            code="validation_error", message="This webhook has no secret IntelFeed generates", status_code=400
        )
    new = secrets.token_urlsafe(32)
    hook.secret_encrypted = encrypt_value(new)
    return new


def verify(hook: InboundWebhook, headers, body: bytes) -> bool:
    """Whether a request to ``hook`` is from a sender that knows its secret.

    ``headers`` is the request's header mapping (case-insensitive lookups).
    """
    if hook.auth_mode == AUTH_URL:
        return True
    if not hook.secret_encrypted:
        return False
    secret = decrypt_value(hook.secret_encrypted)

    if hook.auth_mode == AUTH_SECRET:
        sent = next((headers[h] for h in SECRET_HEADERS if headers.get(h)), "")
        if not sent:
            scheme, _, credential = (headers.get("authorization") or "").partition(" ")
            sent = credential.strip() if scheme.lower() == "bearer" else ""
        return bool(sent) and _same(sent, secret)

    if hook.auth_mode == AUTH_HMAC:
        sent = (headers.get(hook.signature_header or DEFAULT_SIGNATURE_HEADER) or "").strip()
        sent = sent.removeprefix("sha256=").lower()
        expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        return bool(sent) and _same(sent, expected)

    if hook.auth_mode == AUTH_SLACK:
        timestamp = headers.get("x-slack-request-timestamp") or ""
        sent = headers.get("x-slack-signature") or ""
        if (
            not (timestamp.isascii() and timestamp.isdigit())
            or abs(time.time() - int(timestamp)) > SLACK_MAX_AGE_SECONDS
        ):
            return False
        base = b"v0:" + timestamp.encode() + b":" + body
        expected = "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()
        return _same(sent, expected)

    return False


def parse_body(content_type: str, body: bytes) -> dict:
    """The request body as a dict a flow can read.

    JSON objects pass through; any other JSON value is wrapped as
    ``{"value": …}``. A form post becomes its fields (Slack slash commands
    are form posts). Anything else is ``{"text": …}``.

    The result is plain JSON any reader can take. NUL characters are removed
    and a lone surrogate (half of a ``\\uD83D\\uDE00`` pair) becomes ``?``.
    A body that is not valid JSON, is nested deeper than MAX_JSON_DEPTH, or
    holds NaN or Infinity comes back as ``{"text": …}``.
    """
    kind = (content_type or "").split(";")[0].strip().lower()
    text = body.decode("utf-8", errors="replace").replace("\x00", "")
    if kind == "application/x-www-form-urlencoded":
        return dict(parse_qsl(text, keep_blank_values=True))
    if kind.endswith("json") or text.lstrip()[:1] in ("{", "["):
        try:
            parsed = _storable(json.loads(text))
        except (ValueError, RecursionError, _NotStorable):
            return {"text": text}
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    return {"text": text}


# JSON nested deeper than this is returned as text: no real sender comes
# close, and very deep documents are costly for every reader.
MAX_JSON_DEPTH = 64


class _NotStorable(Exception):
    """The parsed JSON holds NaN or Infinity, which JSON has no form for."""


def _storable(value, depth: int = 0):
    """``value`` with every string and key made plain JSON text (see parse_body)."""
    if depth > MAX_JSON_DEPTH:
        raise RecursionError
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode()
    if isinstance(value, float) and not math.isfinite(value):
        raise _NotStorable
    if isinstance(value, list):
        return [_storable(v, depth + 1) for v in value]
    if isinstance(value, dict):
        return {_storable(k): _storable(v, depth + 1) for k, v in value.items()}
    return value


def slack_challenge(content_type: str, body: bytes) -> str | None:
    """The challenge in a Slack ``url_verification`` request, or None.

    Slack sends this request once, when the Events API is pointed at a URL,
    and expects the challenge back in the response. It is not a delivery.
    """
    if (content_type or "").split(";")[0].strip().lower() != "application/json" or len(body) > 4096:
        return None
    try:
        parsed = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if isinstance(parsed, dict) and parsed.get("type") == "url_verification":
        challenge = parsed.get("challenge")
        return challenge if isinstance(challenge, str) else None
    return None


async def record(db: AsyncSession, hook: InboundWebhook, headers, body: bytes) -> InboundWebhookDelivery:
    """Store the request as a delivery, write the webhook.received event and count it.

    The event carries the delivery's id and size, never the body: bodies can
    be megabytes and may hold secrets, and every flow reads the event stream.
    """
    from app.services.outbox import emit_event

    content_type = (headers.get("content-type") or "").split(";")[0].strip().lower()[:200]
    kept_headers = {h: headers[h].replace("\x00", "")[:500] for h in EVENT_HEADERS if h in headers}
    delivery = InboundWebhookDelivery(
        id=uuid.uuid4(),
        webhook_id=hook.id,
        content_type=content_type,
        size=len(body),
        headers=kept_headers,
        body=body,
    )
    db.add(delivery)
    hook.last_received_at = datetime.now(UTC)
    # Added in the database, not to the value read earlier: two deliveries
    # at once must both count.
    hook.received_count = InboundWebhook.received_count + 1
    await emit_event(
        db,
        "webhook.received",
        subject_type="webhook",
        subject_id=hook.id,
        audience="admin",
        payload={
            "webhook_id": str(hook.id),
            "name": hook.name,
            "delivery_id": str(delivery.id),
            "content_type": content_type,
            "size": len(body),
            "headers": kept_headers,
        },
    )
    return delivery


async def read_delivery(db: AsyncSession, delivery_id: uuid.UUID) -> dict:
    """One delivery with its body parsed (see parse_body); 404 when unknown or pruned."""
    row = (
        await db.execute(
            select(InboundWebhookDelivery, InboundWebhook.name)
            .join(InboundWebhook, InboundWebhook.id == InboundWebhookDelivery.webhook_id)
            .where(InboundWebhookDelivery.id == delivery_id)
        )
    ).first()
    if row is None:
        raise AppError(code="not_found", message="Delivery not found", status_code=404)
    delivery, name = row
    return {
        "id": delivery.id,
        "webhook_id": delivery.webhook_id,
        "name": name,
        "received_at": delivery.received_at,
        "content_type": delivery.content_type,
        "size": delivery.size,
        "headers": delivery.headers or {},
        "body": parse_body(delivery.content_type, delivery.body),
    }


async def prune_deliveries(db: AsyncSession) -> int:
    """Delete deliveries older than outbox_retention_days; returns how many."""
    days = int(settings.get("outbox_retention_days") or 14)
    cutoff = datetime.now(UTC) - timedelta(days=days)
    result = await db.execute(delete(InboundWebhookDelivery).where(InboundWebhookDelivery.received_at < cutoff))
    return result.rowcount or 0
