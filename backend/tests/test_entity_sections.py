"""The include parameter of the get_* entity tools, and the tool/vendor/product/country lookups."""

import json
import uuid

import pytest
from httpx import AsyncClient

from app.models.country import Country
from app.models.product import Product
from app.models.threat_actor import EntryThreatActor, ThreatActor
from app.models.tool import Tool
from app.models.vendor import Vendor
from app.tools.entity_sections import SECTIONS, _wanted


async def _run(client: AsyncClient, headers: dict, tool: str, **args) -> dict:
    resp = await client.post("/api/tools/execute", json={"tool_name": tool, "args": args}, headers=headers)
    assert resp.status_code == 200, resp.text
    return json.loads(resp.json()["result"])


async def _actor(db_session, test_entry) -> ThreatActor:
    actor = ThreatActor(name=f"Actor {uuid.uuid4().hex[:8]}", aliases=[])
    db_session.add(actor)
    await db_session.flush()
    db_session.add(EntryThreatActor(entry_id=test_entry.id, threat_actor_id=actor.id))
    await db_session.flush()
    return actor


def test_include_names():
    assert _wanted(None) == ([], [], False)
    assert _wanted(["articles", "threads"]) == (["articles", "threads"], [], False)
    assert _wanted("articles, nope") == (["articles"], ["nope"], False)
    assert _wanted(["all"]) == (list(SECTIONS), [], True)
    assert _wanted("all") == (list(SECTIONS), [], True)


@pytest.mark.asyncio
async def test_without_include_the_record_is_unchanged(client: AsyncClient, auth_headers: dict, db_session, test_entry):
    actor = await _actor(db_session, test_entry)
    result = await _run(client, auth_headers, "get_threat_actor", actor_id=str(actor.id))
    assert result["name"] == actor.name
    assert not set(SECTIONS) & set(result)


@pytest.mark.asyncio
async def test_include_adds_the_named_sections(client: AsyncClient, auth_headers: dict, db_session, test_entry):
    actor = await _actor(db_session, test_entry)
    result = await _run(
        client, auth_headers, "get_threat_actor", actor_id=str(actor.id), include=["articles", "relationships"]
    )
    assert result["name"] == actor.name
    assert result["articles"]["total"] == 1
    assert result["articles"]["items"][0]["entry_id"] == str(test_entry.id)
    assert result["relationships"] == {"total": 0, "items": []}
    assert "infrastructure" not in result


@pytest.mark.asyncio
async def test_include_all_returns_every_section_the_type_has(
    client: AsyncClient, auth_headers: dict, db_session, test_entry
):
    actor = await _actor(db_session, test_entry)
    result = await _run(client, auth_headers, "get_threat_actor", actor_id=str(actor.id), include=["all"])
    for section in SECTIONS:
        assert section in result, section
        assert "error" not in result[section], (section, result[section])


@pytest.mark.asyncio
async def test_a_section_the_type_lacks(client: AsyncClient, auth_headers: dict, db_session):
    country = Country(name=f"Testland {uuid.uuid4().hex[:6]}", iso_code="ZZ")
    db_session.add(country)
    await db_session.flush()

    # Named: reported as an error under its key, and the record still comes back.
    named = await _run(client, auth_headers, "get_country", country_id=str(country.id), include=["infrastructure"])
    assert named["name"] == country.name
    assert "not available for country" in named["infrastructure"]["error"]

    # "all": left out.
    everything = await _run(client, auth_headers, "get_country", country_id="zz", include=["all"])
    assert everything["id"] == str(country.id)
    assert "infrastructure" not in everything and "techniques" not in everything
    assert everything["articles"] == {"total": 0, "items": []}


@pytest.mark.asyncio
async def test_tool_vendor_product_lookups(client: AsyncClient, auth_headers: dict, db_session):
    tool = Tool(name=f"Tool {uuid.uuid4().hex[:8]}", tool_type="remote_access")
    vendor = Vendor(name=f"Vendor {uuid.uuid4().hex[:8]}")
    db_session.add_all([tool, vendor])
    await db_session.flush()
    product = Product(name=f"Product {uuid.uuid4().hex[:8]}", vendor_id=vendor.id)
    db_session.add(product)
    await db_session.flush()

    got_tool = await _run(client, auth_headers, "get_tool", tool_id=str(tool.id))
    assert (got_tool["name"], got_tool["tool_type"]) == (tool.name, "remote_access")

    got_vendor = await _run(client, auth_headers, "get_vendor", vendor_id=str(vendor.id))
    assert got_vendor["name"] == vendor.name
    assert [p["name"] for p in got_vendor["products"]] == [product.name]

    got_product = await _run(client, auth_headers, "get_product", product_id=str(product.id))
    assert (got_product["name"], got_product["vendor_name"]) == (product.name, vendor.name)

    assert "error" in await _run(client, auth_headers, "get_tool", tool_id=str(uuid.uuid4()))
    assert "error" in await _run(client, auth_headers, "get_vendor", vendor_id="not-a-uuid")
