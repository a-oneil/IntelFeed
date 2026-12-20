"""The text-analysis tools run the autolinker, IOC scanner and rule extractors
over supplied text. These return matches and store nothing."""

import json

import pytest
from sqlalchemy import func, select

from app.models.observable import Observable
from app.tools import MUTATING_TOOLS, execute_tool


def test_text_analysis_tools_are_read_only():
    assert "scan_text_for_entities" not in MUTATING_TOOLS
    assert "extract_iocs_from_text" not in MUTATING_TOOLS
    assert "extract_detection_rules_from_text" not in MUTATING_TOOLS


@pytest.mark.asyncio
async def test_extract_iocs_flags_known_values(db_session, test_user):
    known = Observable(kind="ipv4", value="45.133.1.77", role="c2")
    db_session.add(known)
    await db_session.flush()

    text = "Beacons to 45.133.1[.]77 and hxxps://evil[.]example/payload were seen; also 91.92.240[.]100."
    result = json.loads(await execute_tool("extract_iocs_from_text", {"text": text}, db_session, test_user.id))

    by_value = {c["value"]: c for c in result["candidates"]}
    assert by_value["45.133.1.77"]["known"] is True
    assert by_value["45.133.1.77"]["was_defanged"] is True
    assert by_value["91.92.240.100"]["known"] is False
    assert result["known_count"] == 1
    # Nothing was stored: the ledger still holds only the seeded row.
    count = (await db_session.execute(select(func.count()).select_from(Observable))).scalar()
    assert count == 1


@pytest.mark.asyncio
async def test_extract_iocs_plain_switches(db_session, test_user):
    text = "The dropper hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 was observed."
    with_plain = json.loads(await execute_tool("extract_iocs_from_text", {"text": text}, db_session, test_user.id))
    without = json.loads(
        await execute_tool("extract_iocs_from_text", {"text": text, "plain_hashes": False}, db_session, test_user.id)
    )
    assert with_plain["candidate_count"] == 1
    assert without["candidate_count"] == 0


@pytest.mark.asyncio
async def test_extract_detection_rules_from_text(db_session, test_user):
    text = 'Our hunting note.\n\nrule DemoLoader {\n  strings:\n    $a = "demo-loader-magic"\n  condition:\n    $a\n}\n'
    result = json.loads(
        await execute_tool(
            "extract_detection_rules_from_text", {"text": text, "title": "Hunting note"}, db_session, test_user.id
        )
    )
    assert result["rule_count"] == 1
    rule = result["rules"][0]
    assert rule["rule_type"] == "yara"
    assert "DemoLoader" in rule["rule_content"]


@pytest.mark.asyncio
async def test_scan_text_for_entities_finds_a_tracked_actor(db_session, test_user):
    from app.intelligence.autolinker import refresh_vocabulary
    from app.models.threat_actor import ThreatActor

    actor = ThreatActor(name="Scanline Bear", aliases=["SL-Bear"])
    db_session.add(actor)
    await db_session.commit()
    await refresh_vocabulary(db_session)

    result = json.loads(
        await execute_tool(
            "scan_text_for_entities",
            {"text": "Researchers attribute the campaign to Scanline Bear."},
            db_session,
            test_user.id,
        )
    )
    found = [m for m in result["matches"] if m["entity_type"] == "threat_actor"]
    assert [m["entity_id"] for m in found] == [str(actor.id)]
    assert result["match_count"] == len(result["matches"])


@pytest.mark.asyncio
async def test_scan_text_for_entities_without_a_match_returns_an_empty_list(db_session, test_user):
    from app.intelligence.autolinker import refresh_vocabulary

    await refresh_vocabulary(db_session)
    result = json.loads(
        await execute_tool(
            "scan_text_for_entities", {"text": "Nothing in this sentence is tracked."}, db_session, test_user.id
        )
    )
    assert result == {"matches": [], "match_count": 0}
