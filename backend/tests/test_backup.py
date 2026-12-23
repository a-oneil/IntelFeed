"""Tests for the backup/restore (export/import) API."""

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.category import Category
from app.models.dashboard import Dashboard, DashboardWidget
from app.models.detection_rule import DetectionRule
from app.models.feed import Feed
from app.models.saved_search import SavedSearch
from app.models.tag import Tag
from app.models.theme import Theme
from app.models.user import User

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def second_admin(db_session: AsyncSession) -> User:
    """A second admin — export/import are admin-only, so multi-user tests need two admins."""
    user = User(
        username="backupadmin2",
        password_hash=hash_password("password2"),
        role="admin",
    )
    db_session.add(user)
    await db_session.flush()
    return user


@pytest_asyncio.fixture
async def second_admin_headers(second_admin: User) -> dict:
    token = create_access_token(second_admin.id, second_admin.role)
    return {"Authorization": f"Bearer {token}"}


@pytest_asyncio.fixture
async def populated_admin(db_session: AsyncSession, admin_user: User) -> User:
    """Seed the admin_user with a variety of owned objects for export tests."""

    # Categories (with parent-child hierarchy)
    parent_cat = Category(created_by=admin_user.id, name="Security", position=0)
    db_session.add(parent_cat)
    await db_session.flush()

    child_cat = Category(created_by=admin_user.id, name="Threat Intel", parent_id=parent_cat.id, position=1)
    db_session.add(child_cat)
    await db_session.flush()

    # Feed (subscription fields live on Feed directly)
    feed = Feed(
        title="Krebs on Security",
        url="https://krebsonsecurity.com/feed/",
        feed_type="rss",
        category_id=parent_cat.id,
        custom_title="Krebs",
        is_muted=False,
        retention_days=90,
    )
    db_session.add(feed)
    await db_session.flush()

    # Tags
    for name, color in [("ioc", "#FF0000"), ("apt", "#0000FF"), ("cve", "#00FF00")]:
        db_session.add(Tag(created_by=admin_user.id, name=name, color=color))

    # Saved searches
    db_session.add(
        SavedSearch(
            created_by=admin_user.id,
            name="Recent APT activity",
            query="APT threat actor",
            filters={"date_range": "7d", "feed_types": ["rss"]},
        )
    )

    # Detection rules
    db_session.add(
        DetectionRule(
            created_by=admin_user.id,
            rule_type="sigma",
            title="Cobalt Strike Beacon",
            description="Detects Cobalt Strike C2 beacon activity",
            rule_content="title: Cobalt Strike\nstatus: experimental\nlogsource:\n  product: windows",
            severity="high",
            tags=["attack.execution", "attack.t1059"],
            source_ttps=[{"id": "T1059", "name": "Command and Scripting Interpreter"}],
        )
    )

    # Themes
    db_session.add(
        Theme(
            created_by=admin_user.id,
            name="Dark SOC",
            css_variables={"bg-primary": "#0a0a0a", "accent-text": "#00ff41"},
            is_system=False,
        )
    )

    # Dashboard with widgets
    dashboard = Dashboard(
        created_by=admin_user.id,
        name="SOC Overview",
        layout={"columns": 3},
        is_default=True,
    )
    db_session.add(dashboard)
    await db_session.flush()

    db_session.add(
        DashboardWidget(
            dashboard_id=dashboard.id,
            widget_type="threat_feed",
            title="Live Threats",
            config={"refresh_interval": 30},
            position_x=0,
            position_y=0,
            width=6,
            height=4,
        )
    )

    # User settings
    admin_user.settings = {"default_view": "unread", "entries_per_page": 50}
    admin_user.custom_css = ".sidebar { width: 300px; }"

    await db_session.flush()
    return admin_user


# ---------------------------------------------------------------------------
# Authentication tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_export_requires_auth(client: AsyncClient):
    resp = await client.get("/api/backup/export")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_import_requires_auth(client: AsyncClient):
    resp = await client.post("/api/backup/import", json={"tags": []})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_export_rejects_invalid_token(client: AsyncClient):
    resp = await client.get(
        "/api/backup/export",
        headers={"Authorization": "Bearer invalid-token-value"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_import_rejects_invalid_token(client: AsyncClient):
    resp = await client.post(
        "/api/backup/import",
        json={"tags": []},
        headers={"Authorization": "Bearer invalid-token-value"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_backup_export_requires_admin(client: AsyncClient, auth_headers: dict):
    resp = await client.get("/api/backup/export", headers=auth_headers)
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_backup_import_requires_admin(client: AsyncClient, auth_headers: dict):
    resp = await client.post("/api/backup/import", json={"tags": []}, headers=auth_headers)
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# Export structure tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_export_returns_valid_json(client: AsyncClient, admin_headers: dict, admin_user: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(data, dict)


@pytest.mark.asyncio
async def test_export_contains_all_top_level_keys(client: AsyncClient, admin_headers: dict, admin_user: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()

    expected_keys = {
        "version",
        "exported_at",
        "user",
        "categories",
        "feeds",
        "tags",
        "ai_providers",
        "ai_task_assignments",
        "ai_prompt_templates",
        "saved_searches",
        "dashboards",
        "detection_rules",
        "themes",
    }
    assert set(data.keys()) == expected_keys


@pytest.mark.asyncio
async def test_export_version_field(client: AsyncClient, admin_headers: dict, admin_user: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()
    assert data["version"] == "1.0"


@pytest.mark.asyncio
async def test_export_exported_at_is_iso_datetime(client: AsyncClient, admin_headers: dict, admin_user: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()
    # Should parse without error as ISO 8601
    from datetime import datetime

    datetime.fromisoformat(data["exported_at"])


@pytest.mark.asyncio
async def test_export_has_content_disposition_header(client: AsyncClient, admin_headers: dict, admin_user: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    assert resp.status_code == 200
    disposition = resp.headers.get("content-disposition", "")
    assert "attachment" in disposition
    assert "intelfeed-config-" in disposition
    assert ".json" in disposition


@pytest.mark.asyncio
async def test_export_empty_instance_has_empty_lists(client: AsyncClient, admin_headers: dict, admin_user: User):
    """An instance with no data should get empty lists for collection keys."""
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()

    for key in [
        "categories",
        "feeds",
        "tags",
        "saved_searches",
        "dashboards",
        "detection_rules",
        "themes",
    ]:
        assert isinstance(data[key], list), f"{key} should be a list"
        assert len(data[key]) == 0, f"{key} should be empty for a fresh instance"


@pytest.mark.asyncio
async def test_export_user_settings(client: AsyncClient, admin_headers: dict, populated_admin: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()

    user_data = data["user"]
    assert user_data["settings"]["default_view"] == "unread"
    assert user_data["settings"]["entries_per_page"] == 50
    assert user_data["custom_css"] == ".sidebar { width: 300px; }"


# ---------------------------------------------------------------------------
# Export data correctness tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_export_categories_with_hierarchy(client: AsyncClient, admin_headers: dict, populated_admin: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()
    cats = data["categories"]

    assert len(cats) == 2

    parent = next(c for c in cats if c["name"] == "Security")
    child = next(c for c in cats if c["name"] == "Threat Intel")

    assert parent["parent_id"] is None
    assert parent["position"] == 0
    assert "_id" in parent  # internal id for cross-referencing

    assert child["parent_id"] == parent["_id"]
    assert child["position"] == 1


@pytest.mark.asyncio
async def test_export_feeds(client: AsyncClient, admin_headers: dict, populated_admin: User):
    """Feeds export directly, not as per-user subscriptions."""
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()
    feeds = data["feeds"]

    assert len(feeds) == 1
    feed = feeds[0]
    assert feed["feed_url"] == "https://krebsonsecurity.com/feed/"
    assert feed["feed_title"] == "Krebs on Security"
    assert feed["feed_type"] == "rss"
    assert feed["is_muted"] is False
    assert feed["retention_days"] == 90
    assert feed["category_id"] is not None


@pytest.mark.asyncio
async def test_export_tags(client: AsyncClient, admin_headers: dict, populated_admin: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()
    tags = data["tags"]

    assert len(tags) == 3
    tag_names = {t["name"] for t in tags}
    assert tag_names == {"ioc", "apt", "cve"}

    ioc_tag = next(t for t in tags if t["name"] == "ioc")
    assert ioc_tag["color"] == "#FF0000"


@pytest.mark.asyncio
async def test_export_saved_searches(client: AsyncClient, admin_headers: dict, populated_admin: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()
    searches = data["saved_searches"]

    assert len(searches) == 1
    search = searches[0]
    assert search["name"] == "Recent APT activity"
    assert search["query"] == "APT threat actor"
    assert search["filters"]["date_range"] == "7d"


@pytest.mark.asyncio
async def test_export_detection_rules(client: AsyncClient, admin_headers: dict, populated_admin: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()
    rules = data["detection_rules"]

    assert len(rules) == 1
    rule = rules[0]
    assert rule["rule_type"] == "sigma"
    assert rule["title"] == "Cobalt Strike Beacon"
    assert rule["severity"] == "high"
    assert "Cobalt Strike" in rule["rule_content"]
    assert "attack.execution" in rule["tags"]
    assert rule["source_ttps"][0]["id"] == "T1059"


@pytest.mark.asyncio
async def test_export_themes(client: AsyncClient, admin_headers: dict, populated_admin: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()
    themes = data["themes"]

    assert len(themes) == 1
    theme = themes[0]
    assert theme["name"] == "Dark SOC"
    assert theme["css_variables"]["bg-primary"] == "#0a0a0a"
    assert theme["css_variables"]["accent-text"] == "#00ff41"


@pytest.mark.asyncio
async def test_export_dashboards_with_widgets(client: AsyncClient, admin_headers: dict, populated_admin: User):
    resp = await client.get("/api/backup/export", headers=admin_headers)
    data = resp.json()
    dashboards = data["dashboards"]

    assert len(dashboards) == 1
    dash = dashboards[0]
    assert dash["name"] == "SOC Overview"
    assert dash["layout"] == {"columns": 3}
    assert dash["is_default"] is True

    assert len(dash["widgets"]) == 1
    widget = dash["widgets"][0]
    assert widget["widget_type"] == "threat_feed"
    assert widget["title"] == "Live Threats"
    assert widget["config"]["refresh_interval"] == 30
    assert widget["position_x"] == 0
    assert widget["position_y"] == 0
    assert widget["width"] == 6
    assert widget["height"] == 4


@pytest.mark.asyncio
async def test_export_is_instance_wide(
    client: AsyncClient,
    admin_headers: dict,
    second_admin_headers: dict,
    populated_admin: User,
    second_admin: User,
):
    """The export is a snapshot of the whole instance, not of one user's data.

    Feeds, tags, rules and themes are all shared config, so any admin's
    export contains everything. Only the ``user`` block is caller-specific.
    """
    resp = await client.get("/api/backup/export", headers=second_admin_headers)
    data = resp.json()

    assert len(data["categories"]) == 2
    assert len(data["feeds"]) == 1
    assert len(data["tags"]) == 3
    assert len(data["saved_searches"]) == 1
    assert len(data["detection_rules"]) == 1
    assert len(data["themes"]) == 1
    assert len(data["dashboards"]) == 1

    # The user block still reflects whoever asked for the export.
    assert data["user"]["display_name"] == second_admin.username


# ---------------------------------------------------------------------------
# Import tests - valid data
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_import_tags(client: AsyncClient, admin_headers: dict, admin_user: User):
    payload = {
        "tags": [
            {"name": "malware", "color": "#FF0000"},
            {"name": "phishing", "color": "#FFAA00"},
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["imported"]["tags"] == 2


@pytest.mark.asyncio
async def test_import_automation_rules_are_ignored(client: AsyncClient, admin_headers: dict, admin_user: User):
    """An export that carries ``automation_rules`` still imports. The key is
    ignored, with or without a rule name, and is not counted in the result."""
    payload = {
        "automation_rules": [
            {"name": "Flag ransomware", "trigger_type": "on_new_entry", "actions": []},
            {"description": "No name provided", "trigger_type": "on_new_entry"},
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    assert "automation_rules" not in resp.json()["imported"]


@pytest.mark.asyncio
async def test_import_saved_searches(client: AsyncClient, admin_headers: dict, admin_user: User):
    payload = {
        "saved_searches": [
            {
                "name": "Zero-day alerts",
                "query": "zero-day OR 0-day",
                "filters": {"severity": "critical"},
            },
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["imported"]["saved_searches"] == 1


@pytest.mark.asyncio
async def test_import_themes(client: AsyncClient, admin_headers: dict, admin_user: User):
    payload = {
        "themes": [
            {
                "name": "Solarized",
                "css_variables": {"bg-primary": "#002b36", "text-primary": "#839496"},
            },
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["imported"]["themes"] == 1


@pytest.mark.asyncio
async def test_import_detection_rules(client: AsyncClient, admin_headers: dict, admin_user: User):
    payload = {
        "detection_rules": [
            {
                "rule_type": "splunk_spl",
                "title": "Lateral Movement Detection",
                "description": "Detects lateral movement via SMB",
                "rule_content": 'index=windows EventCode=5140 ShareName="\\\\*\\IPC$"',
                "severity": "medium",
                "tags": ["attack.lateral_movement"],
                "source_ttps": [{"id": "T1021.002", "name": "Remote Services: SMB"}],
            },
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["imported"]["detection_rules"] == 1


@pytest.mark.asyncio
async def test_import_multiple_types_at_once(client: AsyncClient, admin_headers: dict, admin_user: User):
    payload = {
        "tags": [{"name": "multi-tag", "color": "#111111"}],
        "automation_rules": [
            {
                "name": "Multi-rule",
                "trigger_type": "on_manual",
                "trigger_config": {},
                "conditions": {},
                "actions": [],
            },
        ],
        "saved_searches": [{"name": "Multi-search", "query": "test", "filters": {}}],
        "themes": [{"name": "Multi-theme", "css_variables": {"bg": "#000"}}],
        "detection_rules": [
            {
                "rule_type": "sigma",
                "title": "Multi-detection",
                "rule_content": "title: test",
                "tags": [],
                "source_ttps": [],
            },
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["imported"]["tags"] == 1
    assert data["imported"]["saved_searches"] == 1
    assert data["imported"]["themes"] == 1
    assert data["imported"]["detection_rules"] == 1


@pytest.mark.asyncio
async def test_import_persists_to_database(
    client: AsyncClient, admin_headers: dict, admin_user: User, db_session: AsyncSession
):
    payload = {
        "tags": [{"name": "persisted-tag", "color": "#ABCDEF"}],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200

    result = await db_session.execute(select(Tag).where(Tag.created_by == admin_user.id, Tag.name == "persisted-tag"))
    tag = result.scalar_one_or_none()
    assert tag is not None
    assert tag.color == "#ABCDEF"


# ---------------------------------------------------------------------------
# Import tests - empty / invalid data
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_import_empty_body(client: AsyncClient, admin_headers: dict):
    resp = await client.post("/api/backup/import", json={}, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    # All counts should be zero
    for key in ["tags", "saved_searches", "themes", "detection_rules"]:
        assert data["imported"][key] == 0


@pytest.mark.asyncio
async def test_import_empty_lists(client: AsyncClient, admin_headers: dict):
    payload = {
        "tags": [],
        "automation_rules": [],
        "saved_searches": [],
        "themes": [],
        "detection_rules": [],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    for key in ["tags", "saved_searches", "themes", "detection_rules"]:
        assert data["imported"][key] == 0


@pytest.mark.asyncio
async def test_import_tag_without_name_is_skipped(client: AsyncClient, admin_headers: dict, admin_user: User):
    payload = {
        "tags": [
            {"color": "#FF0000"},  # missing name
            {"name": "", "color": "#00FF00"},  # empty name
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["imported"]["tags"] == 0


@pytest.mark.asyncio
async def test_import_saved_search_without_name_is_skipped(client: AsyncClient, admin_headers: dict, admin_user: User):
    payload = {
        "saved_searches": [
            {"query": "some query", "filters": {}},
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["imported"]["saved_searches"] == 0


@pytest.mark.asyncio
async def test_import_theme_without_name_is_skipped(client: AsyncClient, admin_headers: dict, admin_user: User):
    payload = {
        "themes": [
            {"css_variables": {"bg": "#000"}},
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["imported"]["themes"] == 0


@pytest.mark.asyncio
async def test_import_detection_rule_without_title_is_skipped(
    client: AsyncClient, admin_headers: dict, admin_user: User
):
    payload = {
        "detection_rules": [
            {"rule_type": "sigma", "rule_content": "content here"},  # missing title
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["imported"]["detection_rules"] == 0


@pytest.mark.asyncio
async def test_import_detection_rule_without_content_is_skipped(
    client: AsyncClient, admin_headers: dict, admin_user: User
):
    payload = {
        "detection_rules": [
            {"rule_type": "sigma", "title": "Missing content"},  # missing rule_content
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["imported"]["detection_rules"] == 0


@pytest.mark.asyncio
async def test_import_invalid_json_body(client: AsyncClient, admin_headers: dict):
    resp = await client.post(
        "/api/backup/import",
        content=b"not valid json",
        headers={**admin_headers, "Content-Type": "application/json"},
    )
    assert resp.status_code in (400, 422)


# ---------------------------------------------------------------------------
# Import deduplication tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_import_duplicate_tags_are_skipped(
    client: AsyncClient, admin_headers: dict, admin_user: User, db_session: AsyncSession
):
    # Pre-create a tag
    db_session.add(Tag(created_by=admin_user.id, name="existing-tag", color="#000000"))
    await db_session.flush()

    payload = {
        "tags": [
            {"name": "existing-tag", "color": "#FF0000"},  # duplicate
            {"name": "new-tag", "color": "#00FF00"},  # new
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["imported"]["tags"] == 1  # only new-tag


@pytest.mark.asyncio
async def test_import_duplicate_saved_searches_are_skipped(
    client: AsyncClient, admin_headers: dict, admin_user: User, db_session: AsyncSession
):
    db_session.add(SavedSearch(created_by=admin_user.id, name="Existing Search", query="test", filters={}))
    await db_session.flush()

    payload = {
        "saved_searches": [
            {"name": "Existing Search", "query": "different query"},
            {"name": "New Search", "query": "new query"},
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["imported"]["saved_searches"] == 1


@pytest.mark.asyncio
async def test_import_duplicate_themes_are_skipped(
    client: AsyncClient, admin_headers: dict, admin_user: User, db_session: AsyncSession
):
    db_session.add(
        Theme(created_by=admin_user.id, name="Existing Theme", css_variables={"bg": "#000"}, is_system=False)
    )
    await db_session.flush()

    payload = {
        "themes": [
            {"name": "Existing Theme", "css_variables": {"bg": "#fff"}},
            {"name": "New Theme", "css_variables": {"bg": "#111"}},
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    assert resp.json()["imported"]["themes"] == 1


@pytest.mark.asyncio
async def test_import_detection_rules_dedup_on_type_and_content(
    client: AsyncClient, admin_headers: dict, admin_user: User, db_session: AsyncSession
):
    """A rule is the same rule when its type and body match, whitespace aside.
    The title plays no part: the same body under another title is still a match,
    and the same body as another rule type is a different rule."""
    db_session.add(
        DetectionRule(
            created_by=admin_user.id,
            rule_type="sigma",
            title="Same Title",
            rule_content="content",
            tags=[],
            source_ttps=[],
        )
    )
    await db_session.flush()

    payload = {
        "detection_rules": [
            {"rule_type": "sigma", "title": "Same Title", "rule_content": "content"},
            {"rule_type": "sigma", "title": "Renamed", "rule_content": "  con\ntent \n"},
            {"rule_type": "yara", "title": "Same Title", "rule_content": "content"},
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["imported"]["detection_rules"] == 1
    assert data["sections"]["detection_rules"] == {"created": 1, "updated": 0, "matched": 2, "skipped": 0}

    result = await db_session.execute(select(DetectionRule).where(DetectionRule.rule_content == "content"))
    assert sorted(r.rule_type for r in result.scalars().all()) == ["sigma", "yara"]


# ---------------------------------------------------------------------------
# Import user isolation tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_import_data_belongs_to_authenticated_user(
    client: AsyncClient,
    admin_headers: dict,
    second_admin_headers: dict,
    admin_user: User,
    second_admin: User,
    db_session: AsyncSession,
):
    """Imported rows are attributed to the importer but shared with everyone."""
    payload = {
        "tags": [{"name": "imported-by-user-a", "color": "#123456"}],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200

    # created_by records who ran the import...
    result = await db_session.execute(select(Tag).where(Tag.name == "imported-by-user-a"))
    tag = result.scalar_one()
    assert tag.created_by == admin_user.id

    # ...but the tag itself is instance-wide, so user B sees it too.
    resp = await client.get("/api/backup/export", headers=second_admin_headers)
    tag_names = {t["name"] for t in resp.json()["tags"]}
    assert "imported-by-user-a" in tag_names


# ---------------------------------------------------------------------------
# Import default values tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_import_tag_default_color(
    client: AsyncClient, admin_headers: dict, admin_user: User, db_session: AsyncSession
):
    """Tags imported without a color should get the default gray."""
    payload = {
        "tags": [{"name": "no-color-tag"}],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200

    result = await db_session.execute(select(Tag).where(Tag.created_by == admin_user.id, Tag.name == "no-color-tag"))
    tag = result.scalar_one()
    assert tag.color == "#6B7280"


@pytest.mark.asyncio
async def test_import_theme_not_system(
    client: AsyncClient, admin_headers: dict, admin_user: User, db_session: AsyncSession
):
    """Imported themes should always be non-system."""
    payload = {
        "themes": [{"name": "Imported Theme", "css_variables": {"bg": "#fff"}}],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200

    result = await db_session.execute(
        select(Theme).where(Theme.created_by == admin_user.id, Theme.name == "Imported Theme")
    )
    theme = result.scalar_one()
    assert theme.is_system is False


# ---------------------------------------------------------------------------
# Round-trip tests (export -> import)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_round_trip_tags(
    client: AsyncClient,
    admin_headers: dict,
    second_admin_headers: dict,
    populated_admin: User,
    second_admin: User,
):
    """Re-importing an instance's own tag export changes nothing.

    Export is instance-wide, so importing it back finds every tag already
    present and skips them all. The re-export has the same tag names and colors.
    """
    export_resp = await client.get("/api/backup/export", headers=admin_headers)
    assert export_resp.status_code == 200
    export_data = export_resp.json()
    assert len(export_data["tags"]) == 3

    import_payload = {"tags": export_data["tags"]}
    import_resp = await client.post("/api/backup/import", json=import_payload, headers=second_admin_headers)
    assert import_resp.status_code == 200
    assert import_resp.json()["imported"]["tags"] == 0

    re_export_resp = await client.get("/api/backup/export", headers=second_admin_headers)
    re_export_data = re_export_resp.json()

    original_tags = sorted(export_data["tags"], key=lambda t: t["name"])
    imported_tags = sorted(re_export_data["tags"], key=lambda t: t["name"])

    assert len(original_tags) == len(imported_tags)
    for orig, imp in zip(original_tags, imported_tags):
        assert orig["name"] == imp["name"]
        assert orig["color"] == imp["color"]


@pytest.mark.asyncio
async def test_round_trip_saved_searches(
    client: AsyncClient,
    admin_headers: dict,
    second_admin_headers: dict,
    populated_admin: User,
    second_admin: User,
):
    export_resp = await client.get("/api/backup/export", headers=admin_headers)
    export_data = export_resp.json()

    import_payload = {"saved_searches": export_data["saved_searches"]}
    import_resp = await client.post("/api/backup/import", json=import_payload, headers=second_admin_headers)
    assert import_resp.status_code == 200
    # Already present instance-wide, so nothing new is created.
    assert import_resp.json()["imported"]["saved_searches"] == 0

    re_export_resp = await client.get("/api/backup/export", headers=second_admin_headers)
    re_export_data = re_export_resp.json()

    for orig, imp in zip(
        sorted(export_data["saved_searches"], key=lambda s: s["name"]),
        sorted(re_export_data["saved_searches"], key=lambda s: s["name"]),
    ):
        assert orig["name"] == imp["name"]
        assert orig["query"] == imp["query"]
        assert orig["filters"] == imp["filters"]


@pytest.mark.asyncio
async def test_round_trip_detection_rules(
    client: AsyncClient,
    admin_headers: dict,
    second_admin_headers: dict,
    populated_admin: User,
    second_admin: User,
):
    export_resp = await client.get("/api/backup/export", headers=admin_headers)
    export_data = export_resp.json()

    import_payload = {"detection_rules": export_data["detection_rules"]}
    import_resp = await client.post("/api/backup/import", json=import_payload, headers=second_admin_headers)
    assert import_resp.status_code == 200
    # Already present, so nothing new is created.
    assert import_resp.json()["imported"]["detection_rules"] == 0
    assert import_resp.json()["sections"]["detection_rules"]["matched"] == len(export_data["detection_rules"])

    re_export_resp = await client.get("/api/backup/export", headers=second_admin_headers)
    re_export_data = re_export_resp.json()

    for orig, imp in zip(
        sorted(export_data["detection_rules"], key=lambda r: r["title"]),
        sorted(re_export_data["detection_rules"], key=lambda r: r["title"]),
    ):
        assert orig["rule_type"] == imp["rule_type"]
        assert orig["title"] == imp["title"]
        assert orig["description"] == imp["description"]
        assert orig["rule_content"] == imp["rule_content"]
        assert orig["severity"] == imp["severity"]
        assert orig["tags"] == imp["tags"]
        assert orig["source_ttps"] == imp["source_ttps"]


@pytest.mark.asyncio
async def test_round_trip_themes(
    client: AsyncClient,
    admin_headers: dict,
    second_admin_headers: dict,
    populated_admin: User,
    second_admin: User,
):
    export_resp = await client.get("/api/backup/export", headers=admin_headers)
    export_data = export_resp.json()

    import_payload = {"themes": export_data["themes"]}
    import_resp = await client.post("/api/backup/import", json=import_payload, headers=second_admin_headers)
    assert import_resp.status_code == 200
    # Already present instance-wide, so nothing new is created.
    assert import_resp.json()["imported"]["themes"] == 0

    re_export_resp = await client.get("/api/backup/export", headers=second_admin_headers)
    re_export_data = re_export_resp.json()

    for orig, imp in zip(
        sorted(export_data["themes"], key=lambda t: t["name"]),
        sorted(re_export_data["themes"], key=lambda t: t["name"]),
    ):
        assert orig["name"] == imp["name"]
        assert orig["css_variables"] == imp["css_variables"]


@pytest.mark.asyncio
async def test_round_trip_full_export_import(
    client: AsyncClient,
    admin_headers: dict,
    second_admin_headers: dict,
    populated_admin: User,
    second_admin: User,
):
    """Full round-trip: re-importing an instance's own export is a no-op.

    Tags, searches and themes dedup by name and detection rules by type and
    content, so a re-import adds nothing.
    """
    export_resp = await client.get("/api/backup/export", headers=admin_headers)
    export_data = export_resp.json()

    import_payload = {
        "tags": export_data["tags"],
        "saved_searches": export_data["saved_searches"],
        "themes": export_data["themes"],
        "detection_rules": export_data["detection_rules"],
    }
    import_resp = await client.post("/api/backup/import", json=import_payload, headers=second_admin_headers)
    assert import_resp.status_code == 200

    imported = import_resp.json()["imported"]
    assert imported["tags"] == 0
    assert imported["saved_searches"] == 0
    assert imported["themes"] == 0
    assert imported["detection_rules"] == 0

    re_export_resp = await client.get("/api/backup/export", headers=second_admin_headers)
    re_export_data = re_export_resp.json()

    # Every collection is unchanged.
    assert len(re_export_data["tags"]) == len(export_data["tags"])
    assert len(re_export_data["saved_searches"]) == len(export_data["saved_searches"])
    assert len(re_export_data["themes"]) == len(export_data["themes"])
    assert len(re_export_data["detection_rules"]) == len(export_data["detection_rules"])


@pytest.mark.asyncio
async def test_round_trip_idempotent_import(
    client: AsyncClient,
    admin_headers: dict,
    second_admin_headers: dict,
    populated_admin: User,
    second_admin: User,
):
    """Importing foreign data twice creates it once.

    The payload here is deliberately *not* the instance's own export, so the
    first import has real work to do and the second must find every name taken.
    """
    import_payload = {
        "tags": [{"name": "from-another-instance", "color": "#111111"}],
        "automation_rules": [{"name": "Foreign Rule"}],
        "saved_searches": [{"name": "Foreign Search", "query": "apt", "filters": {}}],
        "themes": [{"name": "Foreign Theme", "css_variables": {"bg": "#000"}}],
    }

    # First import creates everything.
    resp1 = await client.post("/api/backup/import", json=import_payload, headers=second_admin_headers)
    assert resp1.status_code == 200
    first = resp1.json()["imported"]
    assert first["tags"] == 1
    assert first["saved_searches"] == 1
    assert first["themes"] == 1

    # Second import is a no-op thanks to name-based dedup.
    resp2 = await client.post("/api/backup/import", json=import_payload, headers=second_admin_headers)
    assert resp2.status_code == 200
    second = resp2.json()["imported"]

    assert second["tags"] == 0
    assert second["saved_searches"] == 0
    assert second["themes"] == 0

    # Exactly one copy of each ended up in the instance.
    re_export = (await client.get("/api/backup/export", headers=second_admin_headers)).json()
    assert [t["name"] for t in re_export["tags"]].count("from-another-instance") == 1
    assert [s["name"] for s in re_export["saved_searches"]].count("Foreign Search") == 1
    assert [t["name"] for t in re_export["themes"]].count("Foreign Theme") == 1


# ---------------------------------------------------------------------------
# Whole-file restore: every section the export writes
# ---------------------------------------------------------------------------

ALL_SECTIONS = [
    "user",
    "categories",
    "feeds",
    "tags",
    "ai_providers",
    "ai_task_assignments",
    "ai_prompt_templates",
    "saved_searches",
    "dashboards",
    "detection_rules",
    "themes",
]


@pytest_asyncio.fixture
async def ai_config(db_session: AsyncSession, admin_user: User) -> dict:
    """An AI task with a provider, an assignment and a prompt override."""
    from app.models.ai_prompt_template import AIPromptTemplate
    from app.models.ai_provider import AIProvider
    from app.models.ai_task import AITask
    from app.models.ai_task_assignment import AITaskAssignment

    task = AITask(name="backup_test_task", display_name="Backup test", default_prompt_template="Summarize {entry}")
    provider = AIProvider(name="Local Ollama", provider_type="ollama", base_url="http://ollama:11434", models=[])
    db_session.add_all([task, provider])
    await db_session.flush()
    db_session.add(
        AITaskAssignment(created_by=admin_user.id, task_id=task.id, provider_id=provider.id, model_name="m1")
    )
    db_session.add(
        AIPromptTemplate(
            task_id=task.id, created_by=admin_user.id, name="v1", template_text="Custom {entry}", is_active=True
        )
    )
    await db_session.flush()
    return {"task": task, "provider": provider}


@pytest.mark.asyncio
async def test_import_own_export_is_a_no_op(
    client: AsyncClient, admin_headers: dict, populated_admin: User, ai_config: dict, db_session: AsyncSession
):
    """Importing an instance's own export creates and changes nothing, and says so per section."""
    export = (await client.get("/api/backup/export", headers=admin_headers)).json()

    resp = await client.post("/api/backup/import", json=export, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()

    assert set(data["sections"]) == set(ALL_SECTIONS)
    for name in ALL_SECTIONS:
        counts = data["sections"][name]
        assert (counts["created"], counts["updated"], counts["skipped"]) == (0, 0, 0), name
    assert data["sections"]["user"]["matched"] == 1
    for name in ALL_SECTIONS[1:]:
        assert data["sections"][name]["matched"] == len(export[name]), name
    assert data["not_restored"] == []

    again = (await client.get("/api/backup/export", headers=admin_headers)).json()
    for name in ALL_SECTIONS[1:]:
        assert len(again[name]) == len(export[name]), name


@pytest.mark.asyncio
async def test_import_restores_missing_sections_once(
    client: AsyncClient, admin_headers: dict, populated_admin: User, ai_config: dict, db_session: AsyncSession
):
    """With the feeds, folders, dashboards, rules, assignment and prompt gone, an
    import puts them back; a second import of the same file creates nothing."""
    from sqlalchemy import delete

    from app.models.ai_prompt_template import AIPromptTemplate
    from app.models.ai_task_assignment import AITaskAssignment

    export = (await client.get("/api/backup/export", headers=admin_headers)).json()
    # Read before expire_all(): an expired attribute cannot be loaded outside an await.
    task_id, provider_id = ai_config["task"].id, ai_config["provider"].id

    for model in (Feed, Dashboard, DetectionRule, AITaskAssignment, AIPromptTemplate):
        await db_session.execute(delete(model))
    # Children first: the parent link is ON DELETE SET NULL.
    await db_session.execute(delete(Category).where(Category.parent_id.is_not(None)))
    await db_session.execute(delete(Category))
    populated_admin.settings = {"entries_per_page": 10, "kept": True}
    await db_session.flush()
    db_session.expire_all()

    resp = await client.post("/api/backup/import", json=export, headers=admin_headers)
    assert resp.status_code == 200
    sections = resp.json()["sections"]
    assert sections["categories"]["created"] == 2
    assert sections["feeds"]["created"] == 1
    assert sections["dashboards"]["created"] == 1
    assert sections["detection_rules"]["created"] == 1
    assert sections["ai_task_assignments"]["created"] == 1
    assert sections["ai_prompt_templates"]["created"] == 1
    assert sections["ai_providers"] == {"created": 0, "updated": 0, "matched": 1, "skipped": 0}
    assert sections["user"]["updated"] == 1
    assert sections["tags"]["created"] == 0

    # Folders keep their parent link, and the feed is filed where it was.
    cats = {c.name: c for c in (await db_session.execute(select(Category))).scalars().all()}
    assert set(cats) == {"Security", "Threat Intel"}
    assert cats["Threat Intel"].parent_id == cats["Security"].id
    feed = (await db_session.execute(select(Feed))).scalar_one()
    assert (feed.url, feed.category_id, feed.custom_title, feed.retention_days) == (
        "https://krebsonsecurity.com/feed/",
        cats["Security"].id,
        "Krebs",
        90,
    )

    # The dashboard comes back with its widget, for the caller.
    dashboard = (await db_session.execute(select(Dashboard))).scalar_one()
    assert (dashboard.name, dashboard.created_by, dashboard.is_default) == ("SOC Overview", populated_admin.id, True)
    widget = (await db_session.execute(select(DashboardWidget))).scalar_one()
    assert (widget.dashboard_id, widget.widget_type, widget.width) == (dashboard.id, "threat_feed", 6)

    # The assignment points at the matched provider; the prompt is active again.
    assignment = (await db_session.execute(select(AITaskAssignment))).scalar_one()
    assert (assignment.task_id, assignment.provider_id, assignment.model_name) == (
        task_id,
        provider_id,
        "m1",
    )
    prompt = (await db_session.execute(select(AIPromptTemplate))).scalar_one()
    assert (prompt.template_text, prompt.is_active) == ("Custom {entry}", True)

    # Settings merge: the file's keys win, keys it lacks stay.
    await db_session.refresh(populated_admin)
    assert populated_admin.settings == {"default_view": "unread", "entries_per_page": 50, "kept": True}

    second = await client.post("/api/backup/import", json=export, headers=admin_headers)
    assert second.status_code == 200
    for name, counts in second.json()["sections"].items():
        assert (counts["created"], counts["updated"]) == (0, 0), name
    assert len((await db_session.execute(select(Feed))).scalars().all()) == 1
    assert len((await db_session.execute(select(Category))).scalars().all()) == 2
    assert len((await db_session.execute(select(Dashboard))).scalars().all()) == 1
    assert len((await db_session.execute(select(DetectionRule))).scalars().all()) == 1


@pytest.mark.asyncio
async def test_import_from_another_instance_maps_ids(
    client: AsyncClient, admin_headers: dict, admin_user: User, ai_config: dict, db_session: AsyncSession
):
    """Ids in a file from another instance mean nothing here: folders are linked
    through the file's own ids, tasks by name and providers by type and name."""
    from app.models.ai_task_assignment import AITaskAssignment

    await db_session.execute(AITaskAssignment.__table__.delete())
    await db_session.flush()
    payload = {
        "categories": [
            {
                "_id": "11111111-1111-4111-8111-111111111112",
                "name": "Child",
                "parent_id": "11111111-1111-4111-8111-111111111111",
            },
            {"_id": "11111111-1111-4111-8111-111111111111", "name": "Parent", "parent_id": None},
        ],
        "feeds": [
            {
                "feed_url": "https://example.com/a.xml",
                "feed_title": "A",
                "feed_type": "rss",
                "category_id": "11111111-1111-4111-8111-111111111112",
            }
        ],
        "ai_providers": [
            {"_id": "22222222-2222-4222-8222-222222222222", "name": "local ollama", "provider_type": "ollama"},
            {"_id": "22222222-2222-4222-8222-222222222223", "name": "Cloud", "provider_type": "claude"},
        ],
        "ai_task_assignments": [
            {
                "task_id": "33333333-3333-4333-8333-333333333333",
                "task_name": "backup_test_task",
                "provider_id": "22222222-2222-4222-8222-222222222222",
                "model_name": "m2",
            },
            {
                "task_id": "33333333-3333-4333-8333-333333333334",
                "task_name": "no_such_task",
                "provider_id": "22222222-2222-4222-8222-222222222223",
                "model_name": "m3",
            },
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["sections"]["categories"]["created"] == 2
    assert data["sections"]["ai_providers"] == {"created": 0, "updated": 0, "matched": 1, "skipped": 1}
    assert data["sections"]["ai_task_assignments"] == {"created": 1, "updated": 0, "matched": 0, "skipped": 1}
    assert {r["section"] for r in data["not_restored"]} == {"ai_providers", "ai_task_assignments"}

    cats = {c.name: c for c in (await db_session.execute(select(Category))).scalars().all()}
    assert cats["Child"].parent_id == cats["Parent"].id
    feed = (await db_session.execute(select(Feed).where(Feed.url == "https://example.com/a.xml"))).scalar_one()
    assert feed.category_id == cats["Child"].id
    assignment = (await db_session.execute(select(AITaskAssignment))).scalar_one()
    assert (assignment.provider_id, assignment.model_name) == (ai_config["provider"].id, "m2")
    # No provider was created for the unmatched one.
    from app.models.ai_provider import AIProvider

    assert len((await db_session.execute(select(AIProvider))).scalars().all()) == 1


@pytest.mark.asyncio
async def test_import_reports_what_it_does_not_restore(
    client: AsyncClient, admin_headers: dict, db_session: AsyncSession
):
    """Unknown sections and feeds that cannot work from the file are named, not dropped or rejected."""
    payload = {
        "version": "1.0",
        "exported_at": "2026-01-01T00:00:00",
        "widgets_v9": [{"a": 1}, {"a": 2}],
        "automation_rules": [{"name": "Old rule"}],
        "feeds": [
            {"feed_url": "tg://channel", "feed_title": "Channel", "feed_type": "telegram"},
            {"feed_url": "nvd://cves", "feed_title": "NVD", "feed_type": "nvd"},
            {"feed_url": "ftp://example.com/feed", "feed_title": "FTP", "feed_type": "rss"},
            {"feed_title": "No URL"},
        ],
    }
    resp = await client.post("/api/backup/import", json=payload, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["sections"]["feeds"] == {"created": 0, "updated": 0, "matched": 0, "skipped": 4}
    by_section = {}
    for row in data["not_restored"]:
        by_section.setdefault(row["section"], []).append(row)
    assert by_section["widgets_v9"] == [{"section": "widgets_v9", "count": 2, "reason": "Unknown section"}]
    assert by_section["automation_rules"][0]["count"] == 1
    assert sum(r["count"] for r in by_section["feeds"]) == 4
    assert "version" not in by_section and "exported_at" not in by_section
    assert (await db_session.execute(select(Feed))).scalars().all() == []


@pytest.mark.asyncio
async def test_import_gives_another_users_dashboard_to_no_one_else(
    client: AsyncClient,
    admin_headers: dict,
    second_admin_headers: dict,
    populated_admin: User,
    second_admin: User,
    db_session: AsyncSession,
):
    """A dashboard its owner still has is a match whoever imports the file;
    once the owner is unknown here it is restored for the caller."""
    export = (await client.get("/api/backup/export", headers=admin_headers)).json()
    assert export["dashboards"][0]["owner"] == populated_admin.username

    resp = await client.post(
        "/api/backup/import", json={"dashboards": export["dashboards"]}, headers=second_admin_headers
    )
    assert resp.json()["sections"]["dashboards"]["matched"] == 1

    export["dashboards"][0]["owner"] = "someone-from-another-instance"
    resp = await client.post(
        "/api/backup/import", json={"dashboards": export["dashboards"]}, headers=second_admin_headers
    )
    assert resp.json()["sections"]["dashboards"]["created"] == 1
    owners = {d.created_by for d in (await db_session.execute(select(Dashboard))).scalars().all()}
    assert owners == {populated_admin.id, second_admin.id}


@pytest.mark.asyncio
async def test_import_rejects_a_section_of_the_wrong_shape(client: AsyncClient, admin_headers: dict):
    resp = await client.post("/api/backup/import", json={"feeds": ["https://example.com/feed"]}, headers=admin_headers)
    # The app answers a request that fails validation with 400 (validation_error_handler).
    assert resp.status_code == 400
