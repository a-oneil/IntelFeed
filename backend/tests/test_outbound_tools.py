"""The send_webhook and send_email tools (app/tools/outbound_actions.py)."""

import uuid

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User

_WEBHOOK_CALL = {"tool_name": "send_webhook", "args": {"url": "http://169.254.169.254/latest/meta-data"}}


_EMAIL_CALL = {"tool_name": "send_email", "args": {"to": ["a@example.com"], "subject": "x", "body": "y"}}


async def test_send_webhook_refuses_private_targets(client: AsyncClient, admin_headers: dict):
    resp = await client.post("/api/tools/execute", json=_WEBHOOK_CALL, headers=admin_headers)
    assert "Refused to call" in resp.json()["result"]


async def test_send_email_without_smtp_is_an_error(client: AsyncClient, admin_headers: dict):
    resp = await client.post("/api/tools/execute", json=_EMAIL_CALL, headers=admin_headers)
    assert "No SMTP server" in resp.json()["result"]


async def test_sending_needs_editor_access(client: AsyncClient, auth_headers: dict, monkeypatch):
    """A user who may not open the flow editor may not send webhooks or email either."""
    from app.config import settings

    for call in (_WEBHOOK_CALL, _EMAIL_CALL):
        resp = await client.post("/api/tools/execute", json=call, headers=auth_headers)
        assert "flow editor access" in resp.json()["result"]
    monkeypatch.setattr(settings, "automation_editor_access", "all_users")
    resp = await client.post("/api/tools/execute", json=_WEBHOOK_CALL, headers=auth_headers)
    assert "Refused to call" in resp.json()["result"]


async def test_a_flow_sends_whoever_owns_its_tab(
    client: AsyncClient, node_red_headers: dict, test_user: User, db_session: AsyncSession
):
    """The runtime's call for a flow passes even when the tab's owner may not open the editor."""
    from app.models.automation_flow import AutomationFlow

    db_session.add(AutomationFlow(tab_id="tab-send", label="send", owner_user_id=test_user.id))
    await db_session.flush()
    resp = await client.post(
        "/api/tools/execute", json=_WEBHOOK_CALL, headers={**node_red_headers, "X-IntelFeed-Flow": "tab-send"}
    )
    assert "Refused to call" in resp.json()["result"]


async def test_a_refused_webhook_is_an_error_and_can_be_retried(monkeypatch):
    """A receiver's 500 is an error result and is not kept under the idempotency key."""
    import app.tools.outbound_actions as outbound_actions

    calls = []

    class _Resp:
        def __init__(self, status):
            self.status_code = status
            self.is_success = 200 <= status < 300

    class _Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def post(self, url, **_):
            calls.append(url)
            return _Resp(500 if len(calls) == 1 else 200)

    async def allowed(*_a, **_k):
        return True

    async def no_problem(*_a, **_k):
        return None

    monkeypatch.setattr(outbound_actions, "_may_send", allowed)
    monkeypatch.setattr("app.core.outbound.check_outbound_url", no_problem)
    monkeypatch.setattr("app.core.safe_http.safe_async_client", lambda **_: _Client())
    user = uuid.uuid4()
    key = f"k-{uuid.uuid4()}"
    first = await outbound_actions._send_webhook(None, user, "https://hooks.example/x", idempotency_key=key)
    assert first == {"error": "The receiver answered 500", "status_code": 500, "ok": False}
    second = await outbound_actions._send_webhook(None, user, "https://hooks.example/x", idempotency_key=key)
    assert second == {"status_code": 200, "ok": True}
    replay = await outbound_actions._send_webhook(None, user, "https://hooks.example/x", idempotency_key=key)
    assert replay["replayed"] is True and len(calls) == 2
    # The same key from another caller is a different send.
    other = await outbound_actions._send_webhook(None, uuid.uuid4(), "https://hooks.example/x", idempotency_key=key)
    assert "replayed" not in other and len(calls) == 3
