"""Every registry tool sits in an API section that exists.

The Node-RED tool node groups its picker by ``area`` the way the API node
groups operations by OpenAPI tag, so an area must be one of those tags.
"""

from app.main import app
from app.tools import TOOL_DEFINITIONS
from app.tools.areas import _BY_AREA, TOOL_AREAS, TOOL_ONLY_AREAS


def _api_tags() -> set[str]:
    tags: set[str] = set()
    for ops in app.openapi()["paths"].values():
        for op in ops.values():
            if isinstance(op, dict):
                tags.update(op.get("tags") or [])
    return tags


def test_every_tool_has_an_area():
    missing = sorted(t["name"] for t in TOOL_DEFINITIONS if t["name"] not in TOOL_AREAS)
    assert not missing, f"add these tools to app/tools/areas.py: {missing}"


def test_areas_list_only_registered_tools_once():
    names = [n for group in _BY_AREA.values() for n in group]
    assert len(names) == len(set(names)), "a tool is listed under two areas"
    registered = {t["name"] for t in TOOL_DEFINITIONS}
    assert not set(names) - registered, f"not registry tools: {sorted(set(names) - registered)}"


def test_every_area_is_an_api_tag():
    unknown = sorted(set(TOOL_AREAS.values()) - _api_tags() - TOOL_ONLY_AREAS)
    assert not unknown, f"not OpenAPI tags: {unknown}"


async def test_tool_list_carries_area(client, auth_headers):
    res = await client.get("/api/tools/tools", headers=auth_headers)
    assert res.status_code == 200
    by_name = {t["name"]: t for t in res.json()}
    assert by_name["get_feeds"]["area"] == "feeds"
    assert by_name["send_email"]["area"] == "outbound"
