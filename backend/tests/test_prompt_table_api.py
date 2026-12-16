"""The Prompts table's data: per-prompt usage, and the stored provider choice per group."""

from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ai_prompt_template import AIPromptTemplate
from app.models.ai_provider import AIProvider
from app.models.ai_result import AIResult
from app.models.ai_task import AITask


@pytest.fixture
async def task(db_session: AsyncSession) -> AITask:
    t = AITask(name="usage_probe", display_name="Usage probe", default_prompt_template="x", is_system=True)
    db_session.add(t)
    await db_session.flush()
    return t


async def test_usage_counts_runs_failures_spend_and_the_last_run(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession, task: AITask, admin_user
):
    now = datetime.now(UTC)
    db_session.add_all(
        [
            AIResult(task_id=task.id, parsed_result={"_extraction_status": "success"}, cost_estimate=Decimal("0.01"),
                     created_at=now - timedelta(days=3)),
            AIResult(task_id=task.id, parsed_result={"_error": "timeout"}, cost_estimate=Decimal("0.02"),
                     created_at=now - timedelta(hours=1)),
            AIResult(task_id=task.id, parsed_result={"_extraction_status": "success"}, cost_estimate=Decimal("5"),
                     created_at=now - timedelta(days=45)),  # outside the 30 days
            AIPromptTemplate(task_id=task.id, name="mine", template_text="y", is_active=True, version=3,
                             created_by=admin_user.id),
        ]
    )  # fmt: skip
    await db_session.flush()

    rows = (await client.get("/api/ai/tasks/usage", headers=admin_headers)).json()
    row = next(r for r in rows if r["task_id"] == str(task.id))
    assert row["runs_30d"] == 2
    assert row["failed_30d"] == 1
    assert row["cost_30d"] == pytest.approx(0.03)
    assert row["last_failed"] is True and row["last_error"] == "timeout"
    assert row["prompt_version"] == 3 and row["prompt_custom"] is True


async def test_usage_is_admin_only(client: AsyncClient, auth_headers: dict):
    assert (await client.get("/api/ai/tasks/usage", headers=auth_headers)).status_code == 403


async def test_group_routes_are_stored_returned_and_cleared(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    provider = AIProvider(name="Ollama", provider_type="ollama", models=["qwen3.5:9b"], is_active=True)
    db_session.add(provider)
    await db_session.flush()

    body = {"provider_id": str(provider.id), "model_name": "qwen3.5:9b"}
    saved = (await client.put("/api/ai/tasks/group-routes/article", json=body, headers=admin_headers)).json()
    assert saved["article"] == body
    assert (await client.get("/api/ai/tasks/group-routes", headers=admin_headers)).json() == saved

    cleared = await client.delete("/api/ai/tasks/group-routes/article", headers=admin_headers)
    assert "article" not in cleared.json()


async def test_group_routes_refuse_unknown_groups_and_providers(
    client: AsyncClient, admin_headers: dict, auth_headers: dict
):
    import uuid

    body = {"provider_id": str(uuid.uuid4()), "model_name": "m"}
    assert (await client.put("/api/ai/tasks/group-routes/nope", json=body, headers=admin_headers)).status_code == 404
    assert (await client.put("/api/ai/tasks/group-routes/article", json=body, headers=admin_headers)).status_code == 404
    assert (await client.put("/api/ai/tasks/group-routes/article", json=body, headers=auth_headers)).status_code == 403


async def test_bulk_moves_switches_and_creates_assignments_keeping_config(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession, admin_user
):
    from app.models.ai_task_assignment import AITaskAssignment

    ollama = AIProvider(name="Ollama", provider_type="ollama", models=["qwen3.5:9b"], is_active=True)
    other = AIProvider(name="Other", provider_type="ollama", models=["m2"], is_active=True)
    moved = AITask(name="bulk_moved", display_name="Moved", default_prompt_template="x", is_system=True)
    fresh = AITask(name="bulk_fresh", display_name="Fresh", default_prompt_template="x", is_system=True)
    switched = AITask(name="bulk_switched", display_name="Switched", default_prompt_template="x", is_system=True)
    db_session.add_all([ollama, other, moved, fresh, switched])
    await db_session.flush()
    db_session.add_all(
        [
            AITaskAssignment(task_id=moved.id, provider_id=other.id, model_name="m2", is_enabled=True,
                             config={"max_tokens": 2048}, created_by=admin_user.id),
            AITaskAssignment(task_id=switched.id, provider_id=other.id, model_name="m2", is_enabled=True,
                             config={}, created_by=admin_user.id),
        ]
    )  # fmt: skip
    await db_session.flush()

    body = {
        "items": [
            {"task_id": str(moved.id), "provider_id": str(ollama.id), "model_name": "qwen3.5:9b"},
            {"task_id": str(fresh.id), "provider_id": str(ollama.id), "model_name": "qwen3.5:9b", "is_enabled": False},
            {"task_id": str(switched.id), "is_enabled": False},
        ]
    }
    result = (await client.put("/api/ai/tasks/assignments/bulk", json=body, headers=admin_headers)).json()
    by_task = {r["task_id"]: r for r in result["updated"]}
    assert result["skipped"] == []
    assert by_task[str(moved.id)]["provider_id"] == str(ollama.id)
    assert by_task[str(moved.id)]["config"] == {"max_tokens": 2048}  # untouched
    assert by_task[str(moved.id)]["is_enabled"] is True
    assert by_task[str(fresh.id)]["is_enabled"] is False and by_task[str(fresh.id)]["provider_name"] == "Ollama"
    assert by_task[str(switched.id)]["is_enabled"] is False and by_task[str(switched.id)]["model_name"] == "m2"


async def test_bulk_skips_what_it_cannot_apply_and_saves_the_rest(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    import uuid

    no_tools = AIProvider(
        name="LM Studio", provider_type="openai_compatible", base_url="http://x/v1", models=["m"],
        config={"tools_enabled": False}, is_active=True,
    )  # fmt: skip
    copilot = AITask(name="copilot", display_name="Copilot", default_prompt_template="x", is_system=True)
    plain = AITask(name="bulk_plain", display_name="Plain", default_prompt_template="x", is_system=True)
    db_session.add_all([no_tools, copilot, plain])
    await db_session.flush()

    body = {
        "items": [
            {"task_id": str(copilot.id), "provider_id": str(no_tools.id), "model_name": "m"},
            {"task_id": str(plain.id), "is_enabled": True},
            {"task_id": str(uuid.uuid4()), "is_enabled": True},
        ]
    }
    result = (await client.put("/api/ai/tasks/assignments/bulk", json=body, headers=admin_headers)).json()
    reasons = {s["task_id"]: s["reason"] for s in result["skipped"]}
    assert "tools" in reasons[str(copilot.id)]
    assert reasons[str(plain.id)] == "No model assigned yet"
    assert len(reasons) == 3 and result["updated"] == []


async def test_bulk_is_admin_only(client: AsyncClient, auth_headers: dict):
    import uuid

    body = {"items": [{"task_id": str(uuid.uuid4()), "is_enabled": True}]}
    assert (await client.put("/api/ai/tasks/assignments/bulk", json=body, headers=auth_headers)).status_code == 403
