"""Inbound webhooks: the management routes and the public receiver.

``router`` (/api/automation/webhooks) is for people who may open the flow
editor: a webhook starts flows, and flows run with admin rights.

``receiver`` (/api/hooks/{public_id}) takes no sign-in. It reads a body up
to the ``inbound_webhook_max_body_mb`` setting, verifies the request against
the webhook's secret, stores it as a delivery, writes a ``webhook.received``
event and answers 202 (for a Slack webhook, 200 with an empty body, which
Slack treats as a silent acknowledgement). The event names the delivery; a
flow reads the body from GET /api/automation/webhooks/deliveries/{id}. The
receiver never calls Node-RED and never returns anything a flow computed.
An unknown or disabled webhook is a 404; a request that fails verification
is a 401; a body over the limit is a 413; a "url" webhook past its
per-minute cap is a 429.
"""

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.automation_editor import require_editor_access
from app.core.exceptions import AppError
from app.database import get_db
from app.models.inbound_webhook import InboundWebhook
from app.models.user import User
from app.services import inbound_webhooks as service

router = APIRouter()
receiver = APIRouter()


class WebhookRead(BaseModel):
    id: uuid.UUID
    name: str
    public_id: str
    path: str
    auth_mode: str
    signature_header: str | None
    enabled: bool
    created_by: str | None
    created_at: datetime | None
    last_received_at: datetime | None
    received_count: int


class WebhookCreated(WebhookRead):
    # Shown once: IntelFeed keeps only an encrypted copy.
    secret: str | None


class WebhookCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    auth_mode: str
    signature_header: str | None = Field(default=None, max_length=64)
    # Only for auth_mode "slack": the Slack app's signing secret.
    secret: str | None = Field(default=None, max_length=200)


class DeliveryRead(BaseModel):
    id: uuid.UUID
    webhook_id: uuid.UUID
    name: str
    received_at: datetime | None
    content_type: str
    size: int
    headers: dict
    # The request body as a dict: see services.inbound_webhooks.parse_body.
    body: dict


class WebhookPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    enabled: bool | None = None


def _read(hook: InboundWebhook, username: str | None) -> dict:
    return {
        "id": hook.id,
        "name": hook.name,
        "public_id": hook.public_id,
        "path": service.webhook_path(hook),
        "auth_mode": hook.auth_mode,
        "signature_header": hook.signature_header,
        "enabled": hook.enabled,
        "created_by": username,
        "created_at": hook.created_at,
        "last_received_at": hook.last_received_at,
        "received_count": hook.received_count or 0,
    }


async def _load(db: AsyncSession, webhook_id: uuid.UUID) -> tuple[InboundWebhook, str | None]:
    row = (
        await db.execute(
            select(InboundWebhook, User.username)
            .outerjoin(User, User.id == InboundWebhook.created_by)
            .where(InboundWebhook.id == webhook_id)
        )
    ).first()
    if row is None:
        raise AppError(code="not_found", message="Webhook not found", status_code=404)
    return row[0], row[1]


@router.get("", response_model=list[WebhookRead])
async def list_webhooks(
    _user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Every inbound webhook, newest first."""
    rows = (
        await db.execute(
            select(InboundWebhook, User.username)
            .outerjoin(User, User.id == InboundWebhook.created_by)
            .order_by(InboundWebhook.created_at.desc())
        )
    ).all()
    return [_read(hook, username) for hook, username in rows]


@router.post("", response_model=WebhookCreated, status_code=201)
async def create_webhook(
    body: WebhookCreate,
    user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Create a webhook. The generated secret is in the response and nowhere else."""
    hook, secret = await service.create_webhook(
        db,
        name=body.name,
        auth_mode=body.auth_mode,
        created_by=user.id,
        signature_header=body.signature_header,
        secret=body.secret,
    )
    await db.refresh(hook)
    return {**_read(hook, user.username), "secret": secret}


@router.get("/deliveries/{delivery_id}", response_model=DeliveryRead)
async def read_delivery(
    delivery_id: uuid.UUID,
    _user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """One received request with its body. A flow calls this with the event's delivery_id.

    Deliveries are deleted after ``outbox_retention_days``; a deleted one is a 404.
    """
    return await service.read_delivery(db, delivery_id)


@router.patch("/{webhook_id}", response_model=WebhookRead)
async def update_webhook(
    webhook_id: uuid.UUID,
    body: WebhookPatch,
    _user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Rename a webhook, or turn it off or on."""
    hook, username = await _load(db, webhook_id)
    if body.name is not None:
        name = body.name.strip()[:120]
        if not name:
            raise AppError(code="validation_error", message="A webhook needs a name", status_code=422)
        await service.ensure_name_free(db, name, except_id=hook.id)
        async with service.claiming_name(db, name):
            hook.name = name
    if body.enabled is not None:
        hook.enabled = body.enabled
    await db.flush()
    return _read(hook, username)


@router.post("/{webhook_id}/rotate", response_model=WebhookCreated)
async def rotate_webhook_secret(
    webhook_id: uuid.UUID,
    _user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Replace the generated secret. The old one stops working at once."""
    hook, username = await _load(db, webhook_id)
    secret = service.rotate_secret(hook)
    await db.flush()
    return {**_read(hook, username), "secret": secret}


@router.delete("/{webhook_id}", status_code=204)
async def delete_webhook(
    webhook_id: uuid.UUID,
    _user: User = Depends(require_editor_access),
    db: AsyncSession = Depends(get_db),
):
    """Delete a webhook and its stored deliveries. Its URL answers 404 from then on."""
    hook, _ = await _load(db, webhook_id)
    await db.delete(hook)
    await db.flush()


async def _read_capped(request: Request) -> bytes:
    """The request body, refused with a 413 as soon as it passes the size limit."""
    limit = service.max_body_bytes()
    too_large = AppError(code="too_large", message="Request body is too large", status_code=413)
    declared = request.headers.get("content-length") or ""
    if declared.isdigit() and int(declared) > limit:
        raise too_large
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise too_large
        chunks.append(chunk)
    return b"".join(chunks)


@receiver.post("/{public_id}", status_code=202)
async def receive_webhook(
    public_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Accept one request from an outside system, store it and announce it to flows."""
    hook = (await db.execute(select(InboundWebhook).where(InboundWebhook.public_id == public_id))).scalar_one_or_none()
    if hook is None or not hook.enabled:
        raise AppError(code="not_found", message="Not found", status_code=404)
    body = await _read_capped(request)
    if not service.verify(hook, request.headers, body):
        raise AppError(code="unauthorized", message="Verification failed", status_code=401)
    if await service.over_url_mode_limit(hook):
        raise AppError(code="rate_limited", message="Too many requests", status_code=429)
    if hook.auth_mode == service.AUTH_SLACK:
        # Slack sends this once, when the Events API is pointed at the URL,
        # and expects the challenge back. It is not a delivery.
        challenge = service.slack_challenge(request.headers.get("content-type") or "", body)
        if challenge is not None:
            return JSONResponse(status_code=200, content={"challenge": challenge})
    await service.record(db, hook, request.headers, body)
    await db.commit()
    if hook.auth_mode == service.AUTH_SLACK:
        # Slack shows a slash command's response body to the person who ran
        # it, so the acknowledgement is empty. The flow replies afterwards
        # through the response_url in the body.
        return Response(status_code=200)
    return {"received": True}
