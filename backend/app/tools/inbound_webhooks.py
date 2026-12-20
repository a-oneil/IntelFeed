"""Inbound webhook tools: list them and create one, for flows that start from an outside system.

A webhook is an address (/api/hooks/<id>) an outside system POSTs to.
IntelFeed verifies each request, stores it as a delivery and writes a
``webhook.received`` event; a flow starts from that event and reads the body
from GET /api/automation/webhooks/deliveries/{delivery_id}. Both tools need
flow editor access, like the flow tools.
"""

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.tools import _tool
from app.tools.automation_flows import NO_EDITOR_ACCESS, editor_user


def _row(hook) -> dict:
    from app.services.inbound_webhooks import webhook_path

    return {
        "id": str(hook.id),
        "name": hook.name,
        "path": webhook_path(hook),
        "auth_mode": hook.auth_mode,
        "signature_header": hook.signature_header,
        "enabled": hook.enabled,
        "received_count": hook.received_count or 0,
        "last_received_at": hook.last_received_at.isoformat() if hook.last_received_at else None,
    }


@_tool(
    name="list_inbound_webhooks",
    description=(
        "The inbound webhooks on this instance: id, name, path (/api/hooks/…, appended to the instance "
        "address), how requests are verified, enabled, and how many were received. A flow handles one by "
        "listening for webhook.received and testing msg.event.subject_id (the id) or msg.event.payload.name. "
        "The event carries delivery_id, content_type, size and headers, not the body: the flow reads the body "
        "with GET /api/automation/webhooks/deliveries/{delivery_id}. Needs flow editor access."
    ),
    input_schema={"properties": {}},
)
async def _list_inbound_webhooks(db: AsyncSession, user_id: uuid.UUID) -> dict:
    from app.models.inbound_webhook import InboundWebhook

    if await editor_user(db, user_id) is None:
        return NO_EDITOR_ACCESS
    rows = (await db.execute(select(InboundWebhook).order_by(InboundWebhook.created_at.desc()))).scalars().all()
    return {"webhooks": [_row(h) for h in rows]}


@_tool(
    name="create_inbound_webhook",
    description=(
        "Create an inbound webhook: an address an outside system POSTs to, which IntelFeed verifies and "
        "turns into a webhook.received event for flows. auth_mode says how requests are verified: 'secret' "
        "(sender sends the secret in the X-Webhook-Secret or X-Gitlab-Token header, or as a Bearer token), "
        "'hmac' (sender signs the body with HMAC-SHA256 and sends the hex digest in signature_header, GitHub style), "
        "'slack' (Slack request signing; pass the Slack app's signing secret as secret), or 'url' (no "
        "secret, for senders that cannot set headers). Returns the path and, for secret and hmac, the "
        "generated secret, which is shown only this once: give it to the user. The sender is answered at "
        "once (202, or an empty 200 for Slack), so a flow cannot write the HTTP response; a Slack flow "
        "replies by POSTing to the response_url in the body. The event carries delivery_id, not the body: "
        "the flow reads the body with GET /api/automation/webhooks/deliveries/{delivery_id}. "
        "Needs flow editor access."
    ),
    input_schema={
        "properties": {
            "name": {"type": "string", "description": "A short name flows can test, e.g. slack-rfi"},
            "auth_mode": {"type": "string", "enum": ["secret", "hmac", "slack", "url"]},
            "signature_header": {
                "type": "string",
                "description": "For hmac: the header carrying the signature (default X-Hub-Signature-256)",
            },
            "secret": {"type": "string", "description": "For slack only: the Slack app's signing secret"},
        },
        "required": ["name", "auth_mode"],
    },
    mutating=True,
)
async def _create_inbound_webhook(
    db: AsyncSession,
    user_id: uuid.UUID,
    name: str,
    auth_mode: str,
    signature_header: str | None = None,
    secret: str | None = None,
) -> dict:
    from app.core.exceptions import AppError
    from app.services.inbound_webhooks import create_webhook

    if await editor_user(db, user_id) is None:
        return NO_EDITOR_ACCESS
    try:
        hook, shown = await create_webhook(
            db,
            name=name,
            auth_mode=auth_mode,
            created_by=user_id,
            signature_header=signature_header,
            secret=secret,
        )
    except AppError as e:
        return {"error": e.message}
    await db.commit()
    return {**_row(hook), "secret": shown}
