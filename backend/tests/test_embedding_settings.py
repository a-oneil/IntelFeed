"""Embedding settings: registered, grouped together, rendered on AI
Configuration rather than an Engine stage panel, and able to embed with any
provider that has an embeddings endpoint, not only Ollama.

`group` is display-only, so the keys, types and stored values are what an
existing install depends on; the group decides only which panel shows them.
"""

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.providers.ollama_provider import DEFAULT_BASE_URL, OllamaProvider
from app.ai.providers.openai_provider import OpenAICompatibleProvider
from app.models.ai_provider import AIProvider
from app.models.entry_embedding import EMBEDDING_DIM
from app.services import embeddings
from app.services.system_settings import (
    _ENGINE_SECTION_GROUPS,
    CONFIGURABLE_KEYS,
    GROUP_LABELS,
    SETTING_METADATA,
)

EMBEDDING_SETTINGS: dict[str, type] = {
    "embeddings_enabled": bool,
    "embedding_provider_id": str,
    "embedding_model": str,
    "embedding_base_url": str,
    "embedding_request_dimensions": bool,
    "embedding_batch_size": int,
    "embedding_backfill_limit": int,
}


def test_embedding_keys_keep_their_names_and_types():
    for key, kind in EMBEDDING_SETTINGS.items():
        assert CONFIGURABLE_KEYS.get(key) is kind, f"{key} missing from CONFIGURABLE_KEYS"


def test_embedding_settings_share_one_group():
    assert GROUP_LABELS["embeddings"] == "Embeddings"
    grouped = {key for key, meta in SETTING_METADATA.items() if meta.get("group") == "embeddings"}
    assert grouped == set(EMBEDDING_SETTINGS)
    for key in EMBEDDING_SETTINGS:
        meta = SETTING_METADATA[key]
        assert meta["label"] and meta["description"]


def test_embedding_settings_are_not_reassigned_to_an_engine_panel():
    # _ENGINE_SECTION_GROUPS overwrites `group` at import; an entry here would
    # pull the keys back onto the Score stage's Story threads block.
    for key in EMBEDDING_SETTINGS:
        assert key not in _ENGINE_SECTION_GROUPS


# ── Which client the sweeper embeds with ─────────────────────────────────


def _row(provider_type: str, base_url: str | None = None, config: dict | None = None) -> AIProvider:
    return AIProvider(name=provider_type, provider_type=provider_type, base_url=base_url, config=config or {})


def test_no_provider_is_an_ollama_server_at_the_base_url():
    # How embeddings were configured before a provider could be chosen.
    client = embeddings.build_client(None, "http://gpu:11434", request_dimensions=True)
    assert isinstance(client, OllamaProvider)
    assert client.base_url == "http://gpu:11434"


def test_ollama_row_without_a_url_falls_back_to_the_default_host():
    client = embeddings.build_client(_row("ollama"), "", request_dimensions=False)
    assert isinstance(client, OllamaProvider)
    assert client.base_url == DEFAULT_BASE_URL


def test_ollama_row_does_not_lend_its_chat_keep_alive():
    client = embeddings.build_client(_row("ollama", "http://o:11434", {"keep_alive": "30m"}), "", False)
    assert "keep_alive" not in client.config


def test_openai_compatible_row_embeds_through_its_own_dialect():
    row = _row("openai_compatible", "https://openrouter.ai/api/v1", {"extra_headers": {"X-Title": "IntelFeed"}})
    client = embeddings.build_client(row, "", request_dimensions=False)
    assert isinstance(client, OpenAICompatibleProvider)
    assert client.base_url == "https://openrouter.ai/api/v1"
    assert client.config["extra_headers"] == {"X-Title": "IntelFeed"}
    assert "embedding_dimensions" not in client.config


def test_request_dimensions_asks_for_the_column_size():
    row = _row("openai_compatible", "https://api.openai.com/v1")
    client = embeddings.build_client(row, "", request_dimensions=True)
    assert client.config["embedding_dimensions"] == EMBEDDING_DIM
    # The row's own config is not changed by the setting.
    assert row.config == {}


def test_base_url_replaces_the_provider_url():
    row = _row("openai_compatible", "https://api.openai.com/v1")
    client = embeddings.build_client(row, "http://litellm:4000/v1", request_dimensions=False)
    assert client.base_url == "http://litellm:4000/v1"


class _Settings:
    def __init__(self, **values):
        self.values = {"embedding_model": "nomic-embed-text", **values}

    def get(self, key):
        return self.values.get(key)


@pytest.mark.asyncio
async def test_automatic_without_ollama_or_url_names_the_fix(monkeypatch):
    monkeypatch.setattr(embeddings, "settings", _Settings())

    async def no_row(db):
        return None

    monkeypatch.setattr(embeddings, "_ollama_provider_row", no_row)
    with pytest.raises(embeddings.EmbeddingsNotConfigured, match="OpenAI-compatible"):
        await embeddings.resolve_provider(None)


@pytest.mark.asyncio
async def test_a_chosen_provider_wins_over_the_ollama_fallback(monkeypatch):
    monkeypatch.setattr(
        embeddings,
        "settings",
        _Settings(embedding_provider_id="x", embedding_model="openai/text-embedding-3-small"),
    )
    chosen = _row("openai_compatible", "https://openrouter.ai/api/v1")

    async def chosen_row(db, provider_id):
        assert provider_id == "x"
        return chosen

    async def ollama_row(db):
        raise AssertionError("the Ollama fallback must not be consulted when a provider is chosen")

    monkeypatch.setattr(embeddings, "_chosen_provider_row", chosen_row)
    monkeypatch.setattr(embeddings, "_ollama_provider_row", ollama_row)
    client, model = await embeddings.resolve_provider(None)
    assert isinstance(client, OpenAICompatibleProvider)
    assert model == "openai/text-embedding-3-small"


@pytest.mark.asyncio
async def test_chosen_provider_must_be_instance_wide_and_able_to_embed(db_session: AsyncSession, test_user):
    shared = AIProvider(name="OpenRouter", provider_type="openai_compatible", base_url="https://openrouter.ai/api/v1")
    personal = AIProvider(
        name="Mine", provider_type="openai_compatible", base_url="https://openrouter.ai/api/v1", user_id=test_user.id
    )
    claude = AIProvider(name="Claude", provider_type="claude")
    db_session.add_all([shared, personal, claude])
    await db_session.flush()

    assert (await embeddings._chosen_provider_row(db_session, str(shared.id))).id == shared.id
    with pytest.raises(embeddings.EmbeddingsNotConfigured, match="no longer exists"):
        await embeddings._chosen_provider_row(db_session, str(personal.id))
    with pytest.raises(embeddings.EmbeddingsNotConfigured, match="no embeddings endpoint"):
        await embeddings._chosen_provider_row(db_session, str(claude.id))
    with pytest.raises(embeddings.EmbeddingsNotConfigured, match="not a provider id"):
        await embeddings._chosen_provider_row(db_session, "not-a-uuid")
