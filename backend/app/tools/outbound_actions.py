"""Outbound action tools: webhooks and email, sent by IntelFeed.

Automation flows keep their webhook URLs in Node-RED, but the POST itself
goes through these tools, so three things hold whoever builds the flow: the
SSRF guard (core/outbound), an automation_activity row per send (written by
the tools endpoint), and idempotency — a node retrying after a crash sends
``idempotency_key`` and gets the first result back instead of posting
twice. Email goes through the SMTP settings in Settings > System.
"""

import json
import uuid

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.tools import _tool

logger = structlog.get_logger("app.tools.outbound")

_IDEMPOTENCY_PREFIX = "automation:idem:"
_IDEMPOTENCY_TTL = 24 * 3600
_WEBHOOK_TIMEOUT = 15.0
_MAX_BODY_BYTES = 256 * 1024


async def _idempotent_replay(key: str | None) -> dict | None:
    if not key:
        return None
    from app.services.redis_client import get_redis

    try:
        r = await get_redis()
        stored = await r.get(_IDEMPOTENCY_PREFIX + key)
        if stored:
            out = json.loads(stored)
            out["replayed"] = True
            return out
    except Exception:
        logger.debug("idempotency read failed", exc_info=True)
    return None


async def _idempotent_store(key: str | None, result: dict) -> None:
    if not key:
        return
    from app.services.redis_client import get_redis

    try:
        r = await get_redis()
        await r.set(_IDEMPOTENCY_PREFIX + key, json.dumps(result), ex=_IDEMPOTENCY_TTL)
    except Exception:
        logger.debug("idempotency store failed", exc_info=True)


@_tool(
    name="send_webhook",
    description=(
        "POST a JSON body to a URL, through IntelFeed's outbound guard (private addresses are refused "
        "unless the operator allows them). Pass idempotency_key to make retries safe: a repeat within "
        "24 hours returns the first result instead of posting again."
    ),
    input_schema={
        "properties": {
            "url": {"type": "string", "description": "The destination URL (http or https)"},
            "body": {"type": "object", "description": "The JSON body to send", "default": {}},
            "headers": {
                "type": "object",
                "description": "Extra request headers, e.g. an Authorization value",
                "default": {},
            },
            "idempotency_key": {"type": "string", "description": "Dedup key for retries (optional)"},
        },
        "required": ["url"],
    },
    mutating=True,
)
async def _send_webhook(
    db: AsyncSession,
    user_id: uuid.UUID,
    url: str,
    body: dict | None = None,
    headers: dict | None = None,
    idempotency_key: str | None = None,
) -> dict:
    replay = await _idempotent_replay(idempotency_key)
    if replay is not None:
        return replay

    from app.config import settings
    from app.core.outbound import check_outbound_url
    from app.core.safe_http import OutboundBlocked, safe_async_client

    # The operator's LAN-webhook switch opens private ranges, never loopback
    # or the cloud metadata addresses (core/outbound's is_never_reachable).
    allow_private = bool(settings.webhook_allow_private_networks)
    problem = await check_outbound_url(url, allow_private=allow_private)
    if problem:
        return {"error": f"Refused to call {url}: {problem}"}

    payload = json.dumps(body or {})
    if len(payload.encode()) > _MAX_BODY_BYTES:
        return {"error": f"Body over {_MAX_BODY_BYTES // 1024} KiB"}

    clean_headers = {str(k): str(v) for k, v in (headers or {}).items() if str(k).lower() != "host"}
    clean_headers.setdefault("Content-Type", "application/json")
    try:
        async with safe_async_client(timeout=_WEBHOOK_TIMEOUT, allow_private=allow_private) as client:
            resp = await client.post(url, content=payload, headers=clean_headers)
        result = {"status_code": resp.status_code, "ok": resp.is_success}
    except OutboundBlocked as e:
        return {"error": f"Refused to call {url}: {e}"}
    except Exception as e:
        return {"error": f"Webhook failed: {e}"}
    await _idempotent_store(idempotency_key, result)
    return result


@_tool(
    name="send_email",
    description=(
        "Send an email through the SMTP settings in Settings > System. body_format markdown renders to "
        "HTML; text sends plain text; html sends the body as-is. attachment_file_id attaches a stored "
        "automation file (within the mailer's size limit). Pass idempotency_key to make retries safe."
    ),
    input_schema={
        "properties": {
            "to": {"type": "array", "items": {"type": "string"}, "description": "Recipient addresses"},
            "subject": {"type": "string"},
            "body": {"type": "string"},
            "body_format": {"type": "string", "enum": ["text", "markdown", "html"], "default": "markdown"},
            "attachment_file_id": {"type": "string", "description": "An automation file's id (optional)"},
            "idempotency_key": {"type": "string", "description": "Dedup key for retries (optional)"},
        },
        "required": ["to", "subject", "body"],
    },
    mutating=True,
)
async def _send_email(
    db: AsyncSession,
    user_id: uuid.UUID,
    to: list[str],
    subject: str,
    body: str,
    body_format: str = "markdown",
    attachment_file_id: str | None = None,
    idempotency_key: str | None = None,
) -> dict:
    replay = await _idempotent_replay(idempotency_key)
    if replay is not None:
        return replay

    from app.services.mailer import MailError, load_smtp_config, send_mail

    cfg = await load_smtp_config(db)
    if cfg is None:
        return {"error": "No SMTP server is set (Settings > System > Email)"}

    recipients = [a.strip() for a in to if a and a.strip()]
    if not recipients:
        return {"error": "No recipients"}

    text_body, html_body = body, None
    if body_format == "markdown":
        try:
            import markdown as md_lib

            html_body = md_lib.markdown(body, extensions=["tables", "fenced_code"])
        except Exception:
            html_body = None
    elif body_format == "html":
        html_body = body
        text_body = ""

    attachment = None
    if attachment_file_id:
        attachment = await _load_attachment(db, attachment_file_id)
        if isinstance(attachment, dict):  # an error
            return attachment

    try:
        if attachment is not None:
            await send_mail(
                cfg, to=recipients, subject=subject, text_body=text_body, html_body=html_body, attachments=[attachment]
            )
        else:
            await send_mail(cfg, to=recipients, subject=subject, text_body=text_body, html_body=html_body)
    except MailError as e:
        return {"error": str(e)}
    result = {"sent": True, "recipients": len(recipients)}
    await _idempotent_store(idempotency_key, result)
    return result


async def _load_attachment(db: AsyncSession, file_id: str):
    """(filename, content_type, bytes) for a stored automation file, or {'error': …}."""
    from app.models.automation_file import AutomationFile
    from app.services.automation_files import MAX_EMAIL_ATTACHMENT_BYTES, file_path

    try:
        row = await db.get(AutomationFile, uuid.UUID(file_id))
    except ValueError:
        row = None
    if row is None:
        return {"error": f"Automation file {file_id} not found"}
    if row.size > MAX_EMAIL_ATTACHMENT_BYTES:
        return {"error": f"Attachment over {MAX_EMAIL_ATTACHMENT_BYTES // (1024 * 1024)} MB; send the link instead"}
    path = file_path(row.id)
    try:
        data = path.read_bytes()
    except OSError:
        return {"error": f"Automation file {file_id} is missing from disk"}
    return (row.filename, row.content_type, data)
