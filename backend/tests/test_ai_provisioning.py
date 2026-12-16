"""Turning a provider row into a working AI configuration.

The bug these cover: registering a provider told the admin "saved" and left the
instance doing zero AI, because work runs off `ai_task_assignments` and nothing
created those rows for a provider added after boot.
"""

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.prompts.defaults import SYSTEM_TASKS
from app.ai.provisioning import pick_model, route_tasks_to_provider, usable_models
from app.models.ai_provider import AIProvider
from app.models.ai_task import AITask
from app.models.ai_task_assignment import AITaskAssignment


@pytest.fixture
async def system_tasks(db_session: AsyncSession) -> list[AITask]:
    """The real system task catalog.

    main.py seeds these at startup, which tests don't run. Seeding the genuine
    list rather than a stand-in matters here: these tests are about which tasks
    are agentic and which model each one asks for, so a fake catalog would prove
    nothing about the behavior that broke.
    """
    tasks = [
        AITask(
            name=t["name"],
            display_name=t["display_name"],
            description=t.get("description"),
            category=t.get("category"),
            default_prompt_template=t["default_prompt_template"],
            default_system_template=t.get("default_system_template"),
            is_system=True,
        )
        for t in SYSTEM_TASKS
    ]
    db_session.add_all(tasks)
    await db_session.flush()
    return tasks


def test_pick_model_keeps_a_name_the_provider_serves():
    assert pick_model("claude-sonnet-4-6", ["claude-sonnet-4-6", "claude-haiku-4-5"]) == "claude-sonnet-4-6"


def test_pick_model_resolves_an_alias_by_substring():
    # "sonnet" is the alias the CLI provider takes; the API serves a full id.
    assert pick_model("sonnet", ["claude-opus-4-6", "claude-sonnet-4-6"]) == "claude-sonnet-4-6"


def test_pick_model_falls_back_to_a_real_model_rather_than_404ing():
    # The Claude-family defaults are meaningless on an Ollama host.
    assert pick_model("claude-haiku-4-5-20251001", ["qwen3.5:9b", "gemma4:12b"]) == "qwen3.5:9b"


def test_pick_model_never_picks_an_embedding_model():
    """Embedding models sit alongside chat models in an Ollama listing and cannot
    answer a prompt, so choosing one makes every call fail."""
    assert pick_model("claude-sonnet-4-6", ["nomic-embed-text", "qwen3.5:9b"]) == "qwen3.5:9b"
    assert usable_models(["nomic-embed-text", "mxbai-embed-large"]) == []


def test_pick_model_keeps_the_preferred_name_when_nothing_is_known():
    """An untested provider has no model list. Inventing a model would hide the
    real problem behind a wrong-model error."""
    assert pick_model("claude-sonnet-4-6", None) == "claude-sonnet-4-6"
    assert pick_model("claude-sonnet-4-6", []) == "claude-sonnet-4-6"


@pytest.mark.asyncio
async def test_routing_assigns_every_compatible_task(db_session: AsyncSession, admin_user, system_tasks):
    provider = AIProvider(
        name="Ollama", provider_type="ollama", is_active=True, models=["qwen3.5:9b", "nomic-embed-text"]
    )
    db_session.add(provider)
    await db_session.flush()

    routing = await route_tasks_to_provider(db_session, provider, created_by=admin_user.id, take_over=False)

    assert routing.total > 20, "the system task catalog should be wired wholesale, not a handful"
    assert routing.model == "qwen3.5:9b"
    rows = (await db_session.execute(select(AITaskAssignment))).scalars().all()
    assert len(rows) == routing.total
    assert all(r.provider_id == provider.id and r.is_enabled for r in rows)
    # Never an embedding model, which cannot answer a prompt at all.
    assert all("embed" not in r.model_name for r in rows)


async def _assigned_names(db_session: AsyncSession) -> set[str]:
    assigned = {r.task_id for r in (await db_session.execute(select(AITaskAssignment))).scalars().all()}
    return {t.name for t in (await db_session.execute(select(AITask))).scalars().all() if t.id in assigned}


@pytest.mark.asyncio
async def test_routing_leaves_agentic_tasks_on_a_tool_less_provider(db_session: AsyncSession, admin_user, system_tasks):
    """A chat-only provider running an agentic task returns tool-less output that
    reads like success — the research task reporting lookups it never made."""
    provider = AIProvider(
        name="LM Studio",
        provider_type="openai_compatible",
        base_url="http://localhost:1234/v1",
        is_active=True,
        models=["qwen3"],
        config={"tools_enabled": False},
    )
    db_session.add(provider)
    await db_session.flush()

    routing = await route_tasks_to_provider(db_session, provider, created_by=admin_user.id, take_over=False)

    assert "entity_enrichment_research" in routing.skipped_agentic
    assert "copilot" in routing.skipped_agentic
    assert "article_summary" in routing.assigned
    assert "entity_enrichment_research" not in await _assigned_names(db_session)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("provider_type", "gets_research"),
    [("claude", True), ("openai_compatible", False), ("ollama", False)],
)
async def test_routing_gives_web_research_only_to_a_provider_that_can_search(
    db_session: AsyncSession, admin_user, system_tasks, provider_type, gets_research
):
    """Every tool loop can run the copilot; only the Anthropic API (like the CLI)
    has web search, which the research task works by."""
    provider = AIProvider(
        name=provider_type, provider_type=provider_type, base_url="https://ai.example.com", is_active=True, models=["m"]
    )
    db_session.add(provider)
    await db_session.flush()

    routing = await route_tasks_to_provider(db_session, provider, created_by=admin_user.id, take_over=False)

    names = await _assigned_names(db_session)
    assert "copilot" in names
    assert ("entity_enrichment_research" in names) is gets_research
    assert ("entity_enrichment_research" in routing.skipped_agentic) is not gets_research


@pytest.mark.asyncio
async def test_routing_without_take_over_leaves_existing_assignments_alone(
    db_session: AsyncSession, admin_user, system_tasks
):
    """A first-run fill must not move whatever the operator set up by hand."""
    cli = AIProvider(name="CLI", provider_type="claude_code", is_active=True, models=["sonnet"])
    ollama = AIProvider(name="Ollama", provider_type="ollama", is_active=True, models=["qwen3.5:9b"])
    db_session.add_all([cli, ollama])
    await db_session.flush()
    task = (await db_session.execute(select(AITask).where(AITask.name == "article_summary"))).scalar_one()
    db_session.add(AITaskAssignment(task_id=task.id, provider_id=cli.id, model_name="sonnet", is_enabled=True))
    await db_session.flush()

    routing = await route_tasks_to_provider(db_session, ollama, created_by=admin_user.id, take_over=False)

    assert "article_summary" not in routing.assigned
    assert routing.reassigned == []
    kept = (await db_session.execute(select(AITaskAssignment).where(AITaskAssignment.task_id == task.id))).scalar_one()
    assert kept.provider_id == cli.id


@pytest.mark.asyncio
async def test_take_over_moves_tasks_the_startup_seeder_parked_on_the_cli(
    db_session: AsyncSession, admin_user, system_tasks
):
    """On a fresh install the seeder routes what it can at the auto-created CLI
    provider. Without take_over, onboarding could never move those — which is
    why adding Ollama in the wizard changed nothing."""
    cli = AIProvider(name="CLI", provider_type="claude_code", is_active=True, models=["sonnet"])
    ollama = AIProvider(name="Ollama", provider_type="ollama", is_active=True, models=["qwen3.5:9b"])
    db_session.add_all([cli, ollama])
    await db_session.flush()
    task = (await db_session.execute(select(AITask).where(AITask.name == "article_summary"))).scalar_one()
    db_session.add(AITaskAssignment(task_id=task.id, provider_id=cli.id, model_name="sonnet", is_enabled=True))
    await db_session.flush()

    routing = await route_tasks_to_provider(db_session, ollama, created_by=admin_user.id, take_over=True)

    assert "article_summary" in routing.reassigned
    moved = (await db_session.execute(select(AITaskAssignment).where(AITaskAssignment.task_id == task.id))).scalar_one()
    assert moved.provider_id == ollama.id
    assert moved.model_name == "qwen3.5:9b"


@pytest.mark.asyncio
async def test_routing_is_idempotent(db_session: AsyncSession, admin_user, system_tasks):
    provider = AIProvider(name="Ollama", provider_type="ollama", is_active=True, models=["qwen3.5:9b"])
    db_session.add(provider)
    await db_session.flush()

    first = await route_tasks_to_provider(db_session, provider, created_by=admin_user.id, take_over=True)
    second = await route_tasks_to_provider(db_session, provider, created_by=admin_user.id, take_over=True)

    assert second.assigned == [] and second.reassigned == []
    rows = (await db_session.execute(select(AITaskAssignment))).scalars().all()
    assert len(rows) == first.total


@pytest.mark.asyncio
async def test_commission_refuses_an_unreachable_provider(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """Routing 30 tasks at a host that can't be reached just moves the error
    somewhere harder to find, so the connectivity check gates everything."""
    provider = AIProvider(name="Nowhere", provider_type="ollama", base_url="http://127.0.0.1:1", is_active=True)
    db_session.add(provider)
    await db_session.flush()

    response = await client.post(f"/api/ai/providers/{provider.id}/commission", headers=admin_headers)

    assert response.status_code == 200
    assert response.json()["success"] is False
    assert (await db_session.execute(select(AITaskAssignment))).scalars().first() is None


@pytest.mark.asyncio
async def test_commission_is_admin_only(client: AsyncClient, auth_headers: dict, db_session: AsyncSession):
    provider = AIProvider(name="Ollama", provider_type="ollama", is_active=True)
    db_session.add(provider)
    await db_session.flush()

    response = await client.post(f"/api/ai/providers/{provider.id}/commission", headers=auth_headers)
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_commission_404s_on_an_unknown_provider(client: AsyncClient, admin_headers: dict):
    import uuid

    response = await client.post(f"/api/ai/providers/{uuid.uuid4()}/commission", headers=admin_headers)
    assert response.status_code == 404


# ── openai_compatible: the admin names the model, nothing is guessed ─────────

# What api.openai.com/v1/models returns, sorted: the pick_model fallback would
# land on babbage-002, which is not a chat model.
_OPENAI_CATALOG = ["babbage-002", "dall-e-3", "gpt-4o-mini", "text-embedding-3-small", "tts-1", "whisper-1"]


def _stub_openai_server(monkeypatch, models=_OPENAI_CATALOG):
    from app.ai.providers.openai_provider import OpenAICompatibleProvider

    async def healthy(self):
        return True

    async def list_models(self):
        return list(models)

    monkeypatch.setattr(OpenAICompatibleProvider, "check_health", healthy)
    monkeypatch.setattr(OpenAICompatibleProvider, "list_models", list_models)


@pytest.mark.asyncio
async def test_routing_an_openai_compatible_provider_uses_its_configured_model(
    db_session: AsyncSession, admin_user, system_tasks
):
    provider = AIProvider(
        name="OpenAI",
        provider_type="openai_compatible",
        base_url="https://api.openai.com/v1",
        is_active=True,
        models=_OPENAI_CATALOG,
        config={"default_model": "gpt-4o-mini"},
    )
    db_session.add(provider)
    await db_session.flush()

    routing = await route_tasks_to_provider(db_session, provider, created_by=admin_user.id, take_over=False)

    assert routing.model == "gpt-4o-mini"
    rows = (await db_session.execute(select(AITaskAssignment))).scalars().all()
    assert rows and {r.model_name for r in rows} == {"gpt-4o-mini"}


@pytest.mark.asyncio
async def test_commission_refuses_an_openai_compatible_provider_with_no_model(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession, system_tasks, monkeypatch
):
    """Onboarding commissions with take_over: guessing here would move every task
    off a working provider and onto babbage-002."""
    _stub_openai_server(monkeypatch)
    cli = AIProvider(name="CLI", provider_type="claude_code", is_active=True, models=["sonnet"])
    provider = AIProvider(
        name="OpenAI", provider_type="openai_compatible", base_url="https://api.openai.com/v1", is_active=True
    )
    db_session.add_all([cli, provider])
    await db_session.flush()
    task = (await db_session.execute(select(AITask).where(AITask.name == "article_summary"))).scalar_one()
    db_session.add(AITaskAssignment(task_id=task.id, provider_id=cli.id, model_name="sonnet", is_enabled=True))
    await db_session.flush()

    response = await client.post(
        f"/api/ai/providers/{provider.id}/commission", params={"take_over": True}, headers=admin_headers
    )

    body = response.json()
    assert body["success"] is False
    assert "model" in body["message"].lower()
    assert body["models"] == _OPENAI_CATALOG
    rows = (await db_session.execute(select(AITaskAssignment))).scalars().all()
    assert [(r.provider_id, r.model_name) for r in rows] == [(cli.id, "sonnet")]


@pytest.mark.asyncio
async def test_commission_refuses_a_model_the_server_does_not_list(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession, system_tasks, monkeypatch
):
    _stub_openai_server(monkeypatch)
    provider = AIProvider(
        name="OpenAI",
        provider_type="openai_compatible",
        base_url="https://api.openai.com/v1",
        is_active=True,
        config={"default_model": "gpt-4o-mnii"},
    )
    db_session.add(provider)
    await db_session.flush()

    response = await client.post(f"/api/ai/providers/{provider.id}/commission", headers=admin_headers)

    assert response.json()["success"] is False
    assert "gpt-4o-mnii" in response.json()["message"]
    assert (await db_session.execute(select(AITaskAssignment))).scalars().first() is None


@pytest.mark.asyncio
async def test_commission_routes_an_openai_compatible_provider_at_its_model(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession, system_tasks, monkeypatch
):
    _stub_openai_server(monkeypatch)
    provider = AIProvider(
        name="OpenAI",
        provider_type="openai_compatible",
        base_url="https://api.openai.com/v1",
        is_active=True,
        config={"default_model": "gpt-4o-mini"},
    )
    db_session.add(provider)
    await db_session.flush()

    response = await client.post(f"/api/ai/providers/{provider.id}/commission", headers=admin_headers)

    body = response.json()
    assert body["success"] is True
    assert body["model"] == "gpt-4o-mini"
    assert body["tasks_assigned"] > 0


# --- CLI providers: checked on the AI worker, and one CLI runs the tasks ---


class _FakePending:
    def __init__(self, outcome=None, exc=None):
        self.outcome, self.exc = outcome, exc

    def get(self, timeout=None):
        if self.exc:
            raise self.exc
        return self.outcome


@pytest.fixture
def cli_worker(monkeypatch):
    """Both CLIs on; the AI worker's check answered by a stub. Records each dispatch."""
    from app.api import ai_providers
    from app.config import settings

    monkeypatch.setattr(settings, "ai_cli_providers", "claude_code,agy")
    sent: list[dict] = []
    answer = {"pending": _FakePending({"healthy": True, "message": "Connected", "models": ["gemini-4-neon-medium"]})}

    def send_task(name, kwargs=None, queue=None):
        sent.append({"name": name, "kwargs": kwargs, "queue": queue})
        return answer["pending"]

    monkeypatch.setattr(ai_providers.celery_app, "send_task", send_task)
    return sent, answer


@pytest.mark.asyncio
async def test_a_cli_provider_is_tested_on_the_ai_worker(
    client: AsyncClient, admin_headers: dict, db_session, cli_worker, monkeypatch
):
    """The api has neither CLI's sign-in; a check there tests a CLI that can't answer."""
    from app.ai.providers.agy_provider import AgyProvider

    sent, _ = cli_worker

    async def never(self):
        raise AssertionError("the api must not run the CLI itself")

    monkeypatch.setattr(AgyProvider, "check_health", never)
    agy = AIProvider(name="Antigravity CLI", provider_type="agy", is_active=True, models=[])
    db_session.add(agy)
    await db_session.flush()
    response = await client.post(f"/api/ai/providers/{agy.id}/test", headers=admin_headers)
    assert response.status_code == 200
    assert response.json()["success"] is True and response.json()["models"] == ["gemini-4-neon-medium"]
    assert sent == [
        {
            "name": "app.workers.cli_tasks.check_cli_provider",
            "kwargs": {"provider_type": "agy", "config": {}},
            # No queue given: the task's route sends it to ai_interactive.
            "queue": None,
        }
    ]


@pytest.mark.asyncio
async def test_a_busy_ai_worker_fails_the_test_with_a_reason(
    client: AsyncClient, admin_headers: dict, db_session, cli_worker
):
    from celery.exceptions import TimeoutError as CeleryTimeoutError

    _, answer = cli_worker
    answer["pending"] = _FakePending(exc=CeleryTimeoutError())
    agy = AIProvider(name="Antigravity CLI", provider_type="agy", is_active=True, models=[])
    db_session.add(agy)
    await db_session.flush()
    response = await client.post(f"/api/ai/providers/{agy.id}/test", headers=admin_headers)
    assert response.json()["success"] is False
    assert "busy" in response.json()["message"]


@pytest.mark.asyncio
async def test_commissioning_a_cli_takes_over_and_turns_the_other_cli_off(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession, admin_user, system_tasks, cli_worker
):
    """Onboarding's "Use this CLI" on agy: the tasks seeded onto Claude Code move, and
    Claude Code is switched off. The web-research task can't move (agy has no web
    search), so it is reported, not silently kept on a CLI that's off."""
    claude_cli = AIProvider(name="Claude Code CLI", provider_type="claude_code", is_active=True, models=["sonnet"])
    agy = AIProvider(name="Antigravity CLI", provider_type="agy", is_active=True, models=[])
    db_session.add_all([claude_cli, agy])
    await db_session.flush()
    await route_tasks_to_provider(db_session, claude_cli, created_by=admin_user.id, take_over=False)

    response = await client.post(
        f"/api/ai/providers/{agy.id}/commission", params={"take_over": "true"}, headers=admin_headers
    )
    body = response.json()
    assert response.status_code == 200 and body["success"] is True, body
    assert body["providers_turned_off"] == ["Claude Code CLI"]
    assert "entity_enrichment_research" in body["tasks_skipped_agentic"]
    await db_session.refresh(claude_cli)
    assert claude_cli.is_active is False
    copilot = (await db_session.execute(select(AITask).where(AITask.name == "copilot"))).scalar_one()
    assignment = (
        await db_session.execute(select(AITaskAssignment).where(AITaskAssignment.task_id == copilot.id))
    ).scalar_one()
    assert assignment.provider_id == agy.id


@pytest.mark.asyncio
async def test_commissioning_without_take_over_leaves_the_other_cli_on(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession, system_tasks, cli_worker
):
    claude_cli = AIProvider(name="Claude Code CLI", provider_type="claude_code", is_active=True, models=["sonnet"])
    agy = AIProvider(name="Antigravity CLI", provider_type="agy", is_active=True, models=[])
    db_session.add_all([claude_cli, agy])
    await db_session.flush()
    response = await client.post(f"/api/ai/providers/{agy.id}/commission", headers=admin_headers)
    assert response.json()["providers_turned_off"] == []
    await db_session.refresh(claude_cli)
    assert claude_cli.is_active is True
