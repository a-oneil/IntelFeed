"""Extracted hunting queries renamed by the one-pass entry analysis (``rule_names``)."""

import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.engine import render_prompt
from app.ai.prompts.defaults import SYSTEM_TASKS
from app.intelligence.rule_extraction import extract_rules_from_content, store_extracted_rules
from app.intelligence.rule_naming import apply_ai_rule_names, extracted_query_hints
from app.models.detection_rule import DetectionRule
from app.models.entry import Entry
from app.models.feed import Feed
from app.services.entry_analysis import build_analysis_variables, store_entry_analysis

ARTICLE = "Akira returns with a new loader"

TWO_QUERIES = """Akira returns

The first query finds the scheduled task:

```kql
DeviceProcessEvents
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| project Timestamp, DeviceName, ProcessCommandLine
```

The second one looks for the beacon:

```kql
DeviceNetworkEvents
| where RemoteUrl endswith ".akira-cdn.example"
| project Timestamp, DeviceName, RemoteUrl
```
"""


async def _entry(db: AsyncSession, title: str = ARTICLE) -> Entry:
    feed = Feed(title=f"Feed {uuid.uuid4().hex[:6]}", url=f"https://{uuid.uuid4().hex}.example.com/rss")
    db.add(feed)
    await db.flush()
    entry = Entry(
        feed_id=feed.id,
        title=title,
        url=f"https://{uuid.uuid4().hex}.example.com/a",
        guid=uuid.uuid4().hex,
        content_text=TWO_QUERIES,
    )
    db.add(entry)
    await db.flush()
    return entry


async def _stored_queries(db: AsyncSession, user_id) -> tuple[Entry, list[DetectionRule]]:
    entry = await _entry(db)
    rules = await store_extracted_rules(
        db, entry.id, user_id, extract_rules_from_content(TWO_QUERIES, article_title=entry.title)
    )
    return entry, rules


def _key(rule: DetectionRule) -> str:
    return str(rule.id).replace("-", "")[:8]


@pytest.mark.asyncio
async def test_extracted_query_is_stored_with_its_auto_title(db_session: AsyncSession, test_user):
    _, rules = await _stored_queries(db_session, test_user.id)

    assert [r.title for r in rules] == ["Finds the scheduled task", "Looks for the beacon"]
    assert [r.metadata_ for r in rules] == [
        {"auto_title": r.title, "extracted_title": r.title, "position": i} for i, r in enumerate(rules)
    ]


@pytest.mark.asyncio
async def test_analysis_prompt_lists_the_extracted_queries(db_session: AsyncSession, test_user):
    entry, rules = await _stored_queries(db_session, test_user.id)

    variables = await build_analysis_variables(db_session, entry)
    hints = variables["extracted_queries"]
    assert [h["id"] for h in hints] == [_key(r) for r in rules]
    assert hints[0]["language"] == "KQL"
    assert hints[0]["name"] == "Finds the scheduled task"
    assert hints[0]["query"].startswith("DeviceProcessEvents")

    task = next(t for t in SYSTEM_TASKS if t["name"] == "entry_analysis")
    rendered = render_prompt(task["default_prompt_template"], variables)
    assert "EXTRACTED DETECTION QUERIES" in rendered
    assert f'[{_key(rules[0])}] KQL, now named "Finds the scheduled task"' in rendered
    assert "rule_names" in task["output_schema"]["properties"]
    assert "rule_names" in task["output_schema"]["required"]


@pytest.mark.asyncio
async def test_prompt_has_no_query_block_when_the_article_has_none(db_session: AsyncSession):
    entry = await _entry(db_session)
    variables = await build_analysis_variables(db_session, entry)
    assert variables["extracted_queries"] == []
    task = next(t for t in SYSTEM_TASKS if t["name"] == "entry_analysis")
    assert "EXTRACTED DETECTION QUERIES" not in render_prompt(task["default_prompt_template"], variables)


@pytest.mark.asyncio
async def test_analysis_renames_queries_in_place(db_session: AsyncSession, test_user):
    entry, (task_rule, beacon_rule) = await _stored_queries(db_session, test_user.id)
    name = "Akira — schtasks.exe creating a persistence task (DeviceProcessEvents)"

    counts = await store_entry_analysis(
        db_session,
        entry.id,
        {"rule_names": [{"id": f"[{_key(task_rule)}]", "name": name}]},
    )

    assert counts["rules_named"] == 1
    assert task_rule.title == name
    assert task_rule.metadata_["auto_title"] == name
    assert beacon_rule.title == "Looks for the beacon"


@pytest.mark.asyncio
async def test_a_rule_an_analyst_renamed_is_left_alone(db_session: AsyncSession, test_user):
    entry, (task_rule, _) = await _stored_queries(db_session, test_user.id)
    task_rule.title = "My scheduled task hunt"
    await db_session.flush()

    renamed = await apply_ai_rule_names(
        db_session, entry.id, [{"id": _key(task_rule), "name": "Akira — schtasks.exe persistence task"}]
    )

    assert renamed == 0
    assert task_rule.title == "My scheduled task hunt"


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["KQL query 1", "Detection rule", "Hunting query", ARTICLE, "", None, 7])
async def test_generic_ai_names_are_ignored(db_session: AsyncSession, test_user, bad):
    entry, (task_rule, _) = await _stored_queries(db_session, test_user.id)

    assert await apply_ai_rule_names(db_session, entry.id, [{"id": _key(task_rule), "name": bad}]) == 0
    assert task_rule.title == "Finds the scheduled task"


@pytest.mark.asyncio
async def test_unknown_ids_and_malformed_items_are_ignored(db_session: AsyncSession, test_user):
    entry, rules = await _stored_queries(db_session, test_user.id)

    renamed = await apply_ai_rule_names(
        db_session, entry.id, ["nonsense", {"id": "deadbeef", "name": "Akira — beacon to CDN host"}, {"name": "x"}]
    )

    assert renamed == 0
    assert [r.title for r in rules] == ["Finds the scheduled task", "Looks for the beacon"]


@pytest.mark.asyncio
async def test_two_queries_given_one_name_are_told_apart(db_session: AsyncSession, test_user):
    entry, (task_rule, beacon_rule) = await _stored_queries(db_session, test_user.id)
    name = "Akira — loader activity on endpoints"

    renamed = await apply_ai_rule_names(
        db_session,
        entry.id,
        [{"id": _key(task_rule), "name": name}, {"id": _key(beacon_rule), "name": name}],
    )

    assert renamed == 2
    assert [task_rule.title, beacon_rule.title] == [name, f"{name} (2)"]


@pytest.mark.asyncio
async def test_old_numbered_rule_without_auto_title_is_renamed(db_session: AsyncSession, test_user):
    entry = await _entry(db_session)
    rule = DetectionRule(
        entry_id=entry.id,
        created_by=test_user.id,
        rule_type="kql",
        title=f"{ARTICLE} — KQL query 1",
        rule_content="DeviceProcessEvents | where FileName =~ 'schtasks.exe'",
        tags=["auto-extracted", "kql"],
    )
    db_session.add(rule)
    await db_session.flush()

    hints = await extracted_query_hints(db_session, entry.id)
    assert [h["name"] for h in hints] == [rule.title]

    renamed = await apply_ai_rule_names(
        db_session, entry.id, [{"id": _key(rule), "name": "Akira — schtasks.exe persistence task"}]
    )
    assert renamed == 1
    assert rule.title == "Akira — schtasks.exe persistence task"


@pytest.mark.asyncio
async def test_reextracting_an_ai_renamed_query_updates_it_instead_of_adding_one(db_session: AsyncSession, test_user):
    """The upstream query changed: the renamed rule is found by the name extraction gave it."""
    from sqlalchemy import select

    entry, (task_rule, _) = await _stored_queries(db_session, test_user.id)
    name = "Akira — schtasks.exe creating a persistence task (DeviceProcessEvents)"
    assert await apply_ai_rule_names(db_session, entry.id, [{"id": _key(task_rule), "name": name}]) == 1

    edited = TWO_QUERIES.replace('has "/create"', 'has_any ("/create", "/change")')
    await store_extracted_rules(
        db_session, entry.id, test_user.id, extract_rules_from_content(edited, article_title=entry.title)
    )

    rows = (await db_session.execute(select(DetectionRule).where(DetectionRule.entry_id == entry.id))).scalars().all()
    assert len(rows) == 2
    assert task_rule.title == name
    assert '"/change"' in task_rule.rule_content
    assert task_rule.metadata_["extracted_title"] == "Finds the scheduled task"
