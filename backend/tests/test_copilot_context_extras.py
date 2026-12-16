"""The copilot context carries more than one entity and campaign ("Add this page")."""

import uuid
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.api import copilot
from app.api.copilot import CopilotContext


class _FakeDB:
    """Only what _build_ambient_context needs: db.get for campaigns."""

    def __init__(self, campaigns: dict[uuid.UUID, str]):
        self._campaigns = campaigns

    async def get(self, _model, pk):
        name = self._campaigns.get(pk)
        return SimpleNamespace(name=name) if name else None


async def test_extra_entities_and_campaigns_reach_the_prompt(monkeypatch):
    actor, malware = uuid.uuid4(), uuid.uuid4()
    first, second = uuid.uuid4(), uuid.uuid4()

    async def fake_display(_db, entity_type, entity_id):
        return {actor: "threat actor APT29", malware: "malware SUNBURST"}[entity_id]

    monkeypatch.setattr(copilot, "_entity_display", fake_display)
    ctx = CopilotContext(
        entity_type="threat_actor",
        entity_id=actor,
        extra_entities=[{"entity_type": "malware", "entity_id": malware}],
        campaign_id=first,
        extra_campaign_ids=[second],
    )
    text = await copilot._build_ambient_context(_FakeDB({first: "Cloud Hopper", second: "SolarWinds"}), ctx)

    assert f"viewing the threat actor APT29 profile (id {actor})" in text
    assert f"also added the malware SUNBURST profile (id {malware})" in text
    assert f'viewing the campaign "Cloud Hopper" (id {first})' in text
    assert f'also added the campaign "SolarWinds" (id {second})' in text


def test_extras_are_capped():
    too_many = [{"entity_type": "malware", "entity_id": str(uuid.uuid4())} for _ in range(9)]
    with pytest.raises(ValidationError):
        CopilotContext(extra_entities=too_many)
    with pytest.raises(ValidationError):
        CopilotContext(extra_campaign_ids=[str(uuid.uuid4()) for _ in range(9)])
