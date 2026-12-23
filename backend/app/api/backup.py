"""Configuration backup: one JSON file out, the same file back in.

The export is a snapshot of the instance's configuration. The import merges it
back: a row the instance already has is matched and left as it is, a missing
one is created, and nothing is deleted. Importing the same file twice changes
nothing the second time.
"""

import hashlib
import re
import uuid
from collections import Counter
from datetime import datetime

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import noload, selectinload

from app.adapters import is_extended_feed_type, known_feed_types
from app.core.exceptions import AppError
from app.core.security import get_admin_user
from app.database import get_db
from app.intelligence.rule_extraction import _content_key
from app.models.ai_prompt_template import AIPromptTemplate
from app.models.ai_provider import AIProvider
from app.models.ai_task import AITask
from app.models.ai_task_assignment import AITaskAssignment
from app.models.category import Category
from app.models.dashboard import Dashboard, DashboardWidget
from app.models.detection_rule import DetectionRule
from app.models.feed import Feed
from app.models.saved_search import SavedSearch
from app.models.tag import Tag
from app.models.theme import Theme
from app.models.user import User
from app.schemas.feed import SECRET_ADAPTER_KEYS
from app.services.feed_defaults import FEED_DEFAULT_FIELDS, clean_defaults, new_feed_settings
from app.services.feed_fetch_health import strip_client_keys
from app.services.feed_visibility import ensure_subscription, subscribe_all_users, subscriptions_enabled
from app.services.title_filter import normalize_patterns

router = APIRouter()

# Upper bounds on an uploaded file. Generous for a real instance, small enough
# that a malformed or hostile body is refused before any work is done.
_MAX_ROWS = 20_000
_MAX_RULES = 200_000
_MAX_WIDGETS = 200
_MAX_CSS = 200_000

# Top-level keys of the file that describe it and hold nothing to restore.
_META_KEYS = frozenset({"version", "exported_at"})

# Feed types that only work with credentials or a sign-in held on the server,
# which a backup file never carries.
_CREDENTIAL_FEED_TYPES = frozenset({"telegram", "bluesky"})

_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


class ConfigImportRequest(BaseModel):
    user: dict | None = None
    categories: list[dict] = Field(default_factory=list, max_length=_MAX_ROWS)
    feeds: list[dict] = Field(default_factory=list, max_length=_MAX_ROWS)
    tags: list[dict] = Field(default_factory=list, max_length=_MAX_ROWS)
    ai_providers: list[dict] = Field(default_factory=list, max_length=_MAX_ROWS)
    ai_task_assignments: list[dict] = Field(default_factory=list, max_length=_MAX_ROWS)
    ai_prompt_templates: list[dict] = Field(default_factory=list, max_length=_MAX_ROWS)
    saved_searches: list[dict] = Field(default_factory=list, max_length=_MAX_ROWS)
    dashboards: list[dict] = Field(default_factory=list, max_length=_MAX_ROWS)
    detection_rules: list[dict] = Field(default_factory=list, max_length=_MAX_RULES)
    themes: list[dict] = Field(default_factory=list, max_length=_MAX_ROWS)
    # Accepted and not restored, so older exports still import. Flows are
    # backed up with the Node-RED data volume (scripts/ops/backup.sh).
    automation_rules: list = Field(default_factory=list)

    # extra="allow": a section this version does not know is reported in the
    # response, not rejected, so files from older and newer versions import.
    model_config = ConfigDict(
        extra="allow",
        json_schema_extra={
            "example": {
                "categories": [{"_id": "5a0c1f0e-0000-4000-8000-000000000001", "name": "Vendors", "parent_id": None}],
                "feeds": [
                    {
                        "feed_url": "https://example.com/feed.xml",
                        "feed_title": "Example",
                        "feed_type": "rss",
                        "category_id": "5a0c1f0e-0000-4000-8000-000000000001",
                    }
                ],
                "tags": [{"name": "ransomware", "color": "#DC2626", "display_as_chip": False, "is_global": True}],
                "saved_searches": [{"name": "APT29 activity", "query": "APT29", "filters": {"unread_only": True}}],
                "themes": [{"name": "Midnight Analyst", "css_variables": {"--bg-primary": "#0d1117"}}],
                "detection_rules": [
                    {
                        "title": "Suspicious ISO Mount Spawning LNK Execution",
                        "rule_type": "sigma",
                        "rule_content": "title: Suspicious ISO Mount...\ndetection:\n  condition: selection",
                        "severity": "high",
                        "tags": ["attack.t1566.001"],
                        "source_ttps": ["T1566.001"],
                    }
                ],
            }
        },
    )


def _portable_adapter_config(adapter_config: dict | None) -> dict:
    """A feed's adapter settings without credentials or this server's fetch history."""
    config = strip_client_keys(adapter_config) or {}
    return {k: v for k, v in config.items() if k not in SECRET_ADAPTER_KEYS}


def _uuid_serializer(obj: object) -> str:
    if isinstance(obj, uuid.UUID):
        return str(obj)
    if isinstance(obj, datetime):
        return obj.isoformat()
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")


@router.get("/export")
async def export_config(
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Export all user configuration as JSON for backup/restore. Admin only."""

    # Categories (with hierarchy info)
    cat_result = await db.execute(select(Category).order_by(Category.position))
    categories = [
        {
            "name": c.name,
            "parent_id": str(c.parent_id) if c.parent_id else None,
            "position": c.position,
            "feed_defaults": c.feed_defaults or {},
            "_id": str(c.id),
        }
        for c in cat_result.scalars().all()
    ]

    # Feeds. Archived (deleted) feeds are left out: restoring one would bring
    # it back. adapter_config goes without its credentials and without what
    # this server learned fetching the feed, as in the OPML export.
    feed_result = await db.execute(select(Feed).where(Feed.archived_at.is_(None)))
    feeds = [
        {
            "feed_url": feed.url,
            "feed_title": feed.title,
            "feed_type": feed.feed_type,
            "is_muted": feed.is_muted,
            "retention_days": feed.retention_days,
            "category_id": str(feed.category_id) if feed.category_id else None,
            "custom_title": feed.custom_title,
            "site_url": feed.site_url,
            "is_active": feed.is_active,
            "fetch_interval_minutes": feed.fetch_interval_minutes,
            "adapter_config": _portable_adapter_config(feed.adapter_config),
            "exclude_title_patterns": feed.exclude_title_patterns,
            **{field: getattr(feed, field) for field in FEED_DEFAULT_FIELDS},
        }
        for feed in feed_result.scalars().all()
    ]

    # Tags
    # Tag definitions only — assignments are per user and not part of a config backup.
    tag_result = await db.execute(select(Tag))
    tags = [
        {
            "name": t.name,
            "color": t.color,
            "display_as_chip": t.display_as_chip,
            "description": t.description,
            "is_global": t.is_global,
        }
        for t in tag_result.scalars().all()
    ]

    # AI providers, without their API keys. Only instance-wide providers
    # (no user_id): a personal provider restored without its owner would
    # become an instance-wide one.
    provider_result = await db.execute(select(AIProvider).where(AIProvider.user_id.is_(None)))
    providers = [
        {
            "name": p.name,
            "provider_type": p.provider_type,
            "base_url": p.base_url,
            "models": p.models,
            "is_active": p.is_active,
            "config": p.config,
            "_id": str(p.id),
        }
        for p in provider_result.scalars().all()
    ]

    # AI task assignments. Task ids differ between instances, so each row
    # also carries the task's name, which is what an import matches on.
    task_names = {t.id: t.name for t in (await db.execute(select(AITask))).scalars().all()}
    assignment_result = await db.execute(select(AITaskAssignment))
    task_assignments = [
        {
            "task_id": str(a.task_id),
            "task_name": task_names.get(a.task_id),
            "provider_id": str(a.provider_id),
            "model_name": a.model_name,
            "is_enabled": a.is_enabled,
            "execution_mode": a.execution_mode,
            "config": a.config,
        }
        for a in assignment_result.scalars().all()
    ]

    # AI prompt templates
    prompt_result = await db.execute(select(AIPromptTemplate))
    prompt_templates = [
        {
            "task_id": str(p.task_id),
            "task_name": task_names.get(p.task_id),
            "name": p.name,
            "template_text": p.template_text,
            "system_text": p.system_text,
            "variables": p.variables,
            "is_active": p.is_active,
            "version": p.version,
        }
        for p in prompt_result.scalars().all()
    ]

    # Saved searches and dashboards belong to one user each; `owner` is that
    # user's name, so an import can tell whose copy it is looking at.
    usernames = {uid: name for uid, name in (await db.execute(select(User.id, User.username))).all()}

    search_result = await db.execute(select(SavedSearch))
    saved_searches = [
        {
            "name": s.name,
            "display_name": s.display_name,
            "query": s.query,
            "filters": s.filters,
            "owner": usernames.get(s.created_by),
        }
        for s in search_result.scalars().all()
    ]

    # Dashboards with widgets
    dash_result = await db.execute(select(Dashboard).options(selectinload(Dashboard.widgets)))
    dashboards = [
        {
            "name": d.name,
            "layout": d.layout,
            "is_default": d.is_default,
            "sort_order": d.sort_order,
            "owner": usernames.get(d.created_by),
            "widgets": [
                {
                    "widget_type": w.widget_type,
                    "title": w.title,
                    "config": w.config,
                    "position_x": w.position_x,
                    "position_y": w.position_y,
                    "width": w.width,
                    "height": w.height,
                }
                for w in d.widgets
            ],
        }
        for d in dash_result.scalars().all()
    ]

    # Detection rules
    # noload: DetectionRule.entry is lazy="joined"; without it this unbounded
    # export drags every rule's full entry row along (multi-GB on large DBs).
    det_result = await db.execute(select(DetectionRule).options(noload(DetectionRule.entry)))
    detection_rules = [
        {
            "rule_type": r.rule_type,
            "title": r.title,
            "description": r.description,
            "rule_content": r.rule_content,
            "severity": r.severity,
            "tags": r.tags,
            "source_ttps": r.source_ttps,
        }
        for r in det_result.scalars().all()
    ]

    # Custom themes
    theme_result = await db.execute(select(Theme))
    themes = [{"name": t.name, "css_variables": t.css_variables} for t in theme_result.scalars().all()]

    # User settings
    user_settings = {
        "display_name": user.username,
        "settings": user.settings or {},
        "custom_css": user.custom_css,
    }

    export_data = {
        "version": "1.0",
        "exported_at": datetime.utcnow().isoformat(),
        "user": user_settings,
        "categories": categories,
        "feeds": feeds,
        "tags": tags,
        "ai_providers": providers,
        "ai_task_assignments": task_assignments,
        "ai_prompt_templates": prompt_templates,
        "saved_searches": saved_searches,
        "dashboards": dashboards,
        "detection_rules": detection_rules,
        "themes": themes,
    }

    filename = f"intelfeed-config-{datetime.utcnow().strftime('%Y%m%d')}.json"
    from app.services.outbox import emit_event_standalone

    await emit_event_standalone("backup.config_exported", audience="admin", payload={"by": user.username})
    return JSONResponse(
        content=export_data,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------

SECTIONS = (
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
)


class _Report:
    """Per-section counts, and why anything in the file was not restored."""

    def __init__(self) -> None:
        self.sections = {name: {"created": 0, "updated": 0, "matched": 0, "skipped": 0} for name in SECTIONS}
        self._reasons: Counter[tuple[str, str]] = Counter()

    def created(self, section: str) -> None:
        self.sections[section]["created"] += 1

    def updated(self, section: str) -> None:
        self.sections[section]["updated"] += 1

    def matched(self, section: str) -> None:
        self.sections[section]["matched"] += 1

    def skipped(self, section: str, reason: str) -> None:
        self.sections[section]["skipped"] += 1
        self._reasons[(section, reason)] += 1

    def not_restored(self, section: str, reason: str, count: int) -> None:
        """A whole section (or part of one) the import leaves alone, outside the counts."""
        self._reasons[(section, reason)] += count

    def as_response(self) -> dict:
        return {
            # Rows created per section: the figure older clients read.
            "imported": {name: counts["created"] for name, counts in self.sections.items()},
            "sections": self.sections,
            "not_restored": [
                {"section": section, "count": count, "reason": reason}
                for (section, reason), count in self._reasons.items()
            ],
        }


def _text(value: object, max_length: int) -> str | None:
    """A non-empty string no longer than the column, or None."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value if value and len(value) <= max_length else None


def _as_uuid(value: object) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value)) if value else None
    except ValueError:
        return None


def _as_int(value: object, default: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _rule_key(rule_type: str, content: str) -> tuple[str, str]:
    """Rule type + the extractor's whitespace-blind body, hashed to keep the set small."""
    return rule_type, hashlib.sha256(_content_key(content).encode()).hexdigest()


async def _import_user(body: ConfigImportRequest, user: User, db: AsyncSession, report: _Report) -> None:
    """Merge the file's settings into the calling user's. Keys the file lacks stay."""
    data = body.user
    if data is None:
        return
    settings = data.get("settings")
    custom_css = data.get("custom_css")
    if not isinstance(settings, dict) or (custom_css is not None and not isinstance(custom_css, str)):
        report.skipped("user", "Settings are not in the expected shape")
        return
    if custom_css is not None and len(custom_css) > _MAX_CSS:
        report.skipped("user", "Custom CSS is too long")
        return

    merged = {**(user.settings or {}), **settings}
    changed = merged != (user.settings or {})
    if changed:
        user.settings = merged
    if custom_css is not None and custom_css != user.custom_css:
        user.custom_css = custom_css
        changed = True
    if changed:
        db.add(user)
        report.updated("user")
    else:
        report.matched("user")


async def _import_categories(
    body: ConfigImportRequest, user: User, db: AsyncSession, report: _Report
) -> dict[str, uuid.UUID]:
    """Restore folders, parents first. Returns file id -> this instance's id."""
    existing = (await db.execute(select(Category))).scalars().all()
    by_id = {c.id: c for c in existing}
    by_place = {(c.parent_id, c.name): c.id for c in existing}
    id_map: dict[str, uuid.UUID] = {}

    pending: list[dict] = []
    for item in body.categories:
        if _text(item.get("name"), 255) is None:
            report.skipped("categories", "No name, or a name over 255 characters")
        else:
            pending.append(item)
    file_ids = {str(item.get("_id")) for item in pending if item.get("_id")}

    def restore(item: dict, parent_id: uuid.UUID | None) -> uuid.UUID:
        name = _text(item.get("name"), 255)
        own_id = _as_uuid(item.get("_id"))
        if own_id in by_id:
            report.matched("categories")
            return own_id
        if (parent_id, name) in by_place:
            report.matched("categories")
            return by_place[(parent_id, name)]
        category = Category(
            id=uuid.uuid4(),
            created_by=user.id,
            name=name,
            parent_id=parent_id,
            position=_as_int(item.get("position"), 0),
            feed_defaults=clean_defaults(
                item.get("feed_defaults") if isinstance(item.get("feed_defaults"), dict) else {}
            ),
        )
        db.add(category)
        by_place[(parent_id, name)] = category.id
        report.created("categories")
        return category.id

    while pending:
        progressed = False
        waiting: list[dict] = []
        for item in pending:
            parent_key = str(item["parent_id"]) if item.get("parent_id") else None
            if parent_key is None or parent_key not in file_ids:
                # Top level, or the parent is not in the file: keep the parent
                # only when this instance has that very folder.
                parent_id = _as_uuid(parent_key)
                parent_id = parent_id if parent_id in by_id else None
            elif parent_key in id_map:
                parent_id = id_map[parent_key]
            else:
                waiting.append(item)
                continue
            new_id = restore(item, parent_id)
            if item.get("_id"):
                id_map[str(item["_id"])] = new_id
            progressed = True
        if not progressed:
            # A parent loop in the file: break it by putting one folder at the top.
            first = waiting.pop(0)
            new_id = restore(first, None)
            if first.get("_id"):
                id_map[str(first["_id"])] = new_id
        pending = waiting

    await db.flush()
    return id_map


async def _import_feeds(
    body: ConfigImportRequest,
    user: User,
    db: AsyncSession,
    report: _Report,
    category_ids: dict[str, uuid.UUID],
) -> None:
    """Add the feeds this instance lacks, matched by URL. A feed already here is left as it is."""
    if not body.feeds:
        return
    existing_urls = {url for (url,) in (await db.execute(select(Feed.url))).all()}
    existing_categories = {cid for (cid,) in (await db.execute(select(Category.id))).all()}
    known_types = known_feed_types()
    per_user = await subscriptions_enabled(db)

    for item in body.feeds:
        url = item.get("feed_url")
        if not isinstance(url, str) or not url.strip() or len(url) > 4000:
            report.skipped("feeds", "No URL")
            continue
        url = url.strip()
        if url in existing_urls:
            report.matched("feeds")
            continue

        feed_type = item.get("feed_type") or "rss"
        if feed_type not in known_types:
            report.skipped("feeds", "Unknown feed type")
            continue
        if feed_type in _CREDENTIAL_FEED_TYPES:
            report.skipped(
                "feeds", "Telegram and Bluesky feeds need credentials set up on this server; add them by hand"
            )
            continue
        adapter_config = item.get("adapter_config")
        adapter_config = _portable_adapter_config(adapter_config) if isinstance(adapter_config, dict) else {}
        if is_extended_feed_type(feed_type):
            if not adapter_config:
                report.skipped("feeds", "The file has no adapter settings for this feed type")
                continue
        elif not url.startswith(("http://", "https://")):
            report.skipped("feeds", "Not an http(s) URL")
            continue

        category_id = category_ids.get(str(item.get("category_id"))) if item.get("category_id") else None
        if category_id is None:
            same_instance = _as_uuid(item.get("category_id"))
            category_id = same_instance if same_instance in existing_categories else None

        try:
            title_filter = normalize_patterns(item.get("exclude_title_patterns"))
        except (AppError, AttributeError):
            title_filter = None
        pipeline = await new_feed_settings(
            db, category_id, clean_defaults({field: item.get(field) for field in FEED_DEFAULT_FIELDS})
        )
        retention = item.get("retention_days")
        interval = _as_int(item.get("fetch_interval_minutes"), 30)
        feed = Feed(
            title=_text(item.get("feed_title"), 500) or url[:500],
            url=url,
            feed_type=feed_type,
            category_id=category_id,
            custom_title=_text(item.get("custom_title"), 500),
            site_url=_text(item.get("site_url"), 4000),
            is_muted=bool(item.get("is_muted", False)),
            is_active=bool(item.get("is_active", True)),
            retention_days=retention if isinstance(retention, int) and not isinstance(retention, bool) else None,
            fetch_interval_minutes=interval if interval > 0 else 30,
            adapter_config=adapter_config,
            exclude_title_patterns=title_filter,
            **pipeline,
        )
        db.add(feed)
        await db.flush()
        if per_user:
            await ensure_subscription(db, user.id, feed.id)
        else:
            await subscribe_all_users(db, feed.id)
        existing_urls.add(url)
        report.created("feeds")
    await db.flush()


async def _import_tags(body: ConfigImportRequest, user: User, db: AsyncSession, report: _Report) -> None:
    """Tag names are unique across the instance: an existing name is matched."""
    names = {name for (name,) in (await db.execute(select(Tag.name))).all()}
    for item in body.tags:
        name = _text(item.get("name"), 100)
        if name is None:
            report.skipped("tags", "No name, or a name over 100 characters")
            continue
        if name in names:
            report.matched("tags")
            continue
        color = item.get("color")
        db.add(
            Tag(
                created_by=user.id,
                name=name,
                color=color if isinstance(color, str) and _COLOR_RE.match(color) else "#6B7280",
                display_as_chip=bool(item.get("display_as_chip", False)),
                description=_text(item.get("description"), 255),
                is_global=bool(item.get("is_global", False)),
            )
        )
        names.add(name)
        report.created("tags")


async def _match_providers(body: ConfigImportRequest, db: AsyncSession, report: _Report) -> dict[str, uuid.UUID]:
    """Match the file's AI providers to this instance's by id, then by type and name.

    A provider is never created here: the file carries no API key, and a
    provider without one cannot run anything. Returns file id -> provider id.
    """
    if not body.ai_providers:
        return {}
    existing = (await db.execute(select(AIProvider).where(AIProvider.user_id.is_(None)))).scalars().all()
    by_id = {p.id: p.id for p in existing}
    by_name = {(p.provider_type, p.name.casefold()): p.id for p in existing}
    id_map: dict[str, uuid.UUID] = {}
    for item in body.ai_providers:
        name = item.get("name")
        found = by_id.get(_as_uuid(item.get("_id")))
        if found is None and isinstance(name, str):
            found = by_name.get((item.get("provider_type"), name.casefold()))
        if found is None:
            report.skipped(
                "ai_providers",
                "No provider with this name and type here, and the file holds no API keys. "
                "Add it under Settings > AI Configuration, then import again",
            )
            continue
        if item.get("_id"):
            id_map[str(item["_id"])] = found
        report.matched("ai_providers")
    return id_map


async def _task_lookup(db: AsyncSession):
    tasks = (await db.execute(select(AITask.id, AITask.name))).all()
    by_name = {name: task_id for task_id, name in tasks}
    ids = {task_id for task_id, _ in tasks}

    def resolve(item: dict) -> uuid.UUID | None:
        if item.get("task_name") in by_name:
            return by_name[item["task_name"]]
        task_id = _as_uuid(item.get("task_id"))
        return task_id if task_id in ids else None

    return resolve


async def _import_task_assignments(
    body: ConfigImportRequest,
    user: User,
    db: AsyncSession,
    report: _Report,
    provider_ids: dict[str, uuid.UUID],
) -> None:
    """One assignment per task. A task that already has one keeps it."""
    if not body.ai_task_assignments:
        return
    section = "ai_task_assignments"
    resolve_task = await _task_lookup(db)
    assigned = {task_id for (task_id,) in (await db.execute(select(AITaskAssignment.task_id))).all()}
    instance_providers = {
        pid for (pid,) in (await db.execute(select(AIProvider.id).where(AIProvider.user_id.is_(None)))).all()
    }
    for item in body.ai_task_assignments:
        task_id = resolve_task(item)
        if task_id is None:
            report.skipped(section, "The AI task does not exist on this instance")
            continue
        if task_id in assigned:
            report.matched(section)
            continue
        provider_id = provider_ids.get(str(item.get("provider_id")))
        if provider_id is None:
            # A file with no ai_providers section, imported where it was made.
            same_instance = _as_uuid(item.get("provider_id"))
            provider_id = same_instance if same_instance in instance_providers else None
        model_name = _text(item.get("model_name"), 100)
        if provider_id is None:
            report.skipped(section, "Its AI provider is not on this instance")
            continue
        if model_name is None:
            report.skipped(section, "No model name")
            continue
        db.add(
            AITaskAssignment(
                created_by=user.id,
                task_id=task_id,
                provider_id=provider_id,
                model_name=model_name,
                is_enabled=bool(item.get("is_enabled", True)),
                execution_mode="agent" if item.get("execution_mode") == "agent" else "api",
                config=item.get("config") if isinstance(item.get("config"), dict) else {},
            )
        )
        assigned.add(task_id)
        report.created(section)


async def _import_prompt_templates(body: ConfigImportRequest, user: User, db: AsyncSession, report: _Report) -> None:
    """Restore prompt overrides the instance lacks, matched on the task and the prompt text.

    A restored prompt becomes the task's active one only when the task has no
    active override; otherwise it is added to the task's history, inactive.
    """
    if not body.ai_prompt_templates:
        return
    section = "ai_prompt_templates"
    resolve_task = await _task_lookup(db)
    texts: dict[uuid.UUID, set[tuple[str, str | None]]] = {}
    max_version: dict[uuid.UUID, int] = {}
    has_active: set[uuid.UUID] = set()
    for row in (await db.execute(select(AIPromptTemplate))).scalars().all():
        texts.setdefault(row.task_id, set()).add((row.template_text, row.system_text))
        max_version[row.task_id] = max(max_version.get(row.task_id, 0), row.version or 0)
        if row.is_active:
            has_active.add(row.task_id)

    for item in sorted(body.ai_prompt_templates, key=lambda i: _as_int(i.get("version"), 0)):
        task_id = resolve_task(item)
        if task_id is None:
            report.skipped(section, "The AI task does not exist on this instance")
            continue
        template_text = item.get("template_text")
        if not isinstance(template_text, str) or not template_text.strip():
            report.skipped(section, "No prompt text")
            continue
        system_text = item.get("system_text") if isinstance(item.get("system_text"), str) else None
        known = texts.setdefault(task_id, set())
        # Older files have no system_text: match those on the prompt text alone.
        if (template_text, system_text) in known or (
            "system_text" not in item and any(text == template_text for text, _ in known)
        ):
            report.matched(section)
            continue
        version = max_version.get(task_id, 0) + 1
        activate = bool(item.get("is_active")) and task_id not in has_active
        if item.get("is_active") and not activate:
            report.not_restored(
                section,
                "Restored as an inactive version: the task already has an active prompt",
                1,
            )
        db.add(
            AIPromptTemplate(
                task_id=task_id,
                created_by=user.id,
                name=_text(item.get("name"), 255) or f"Restored v{version}",
                template_text=template_text,
                system_text=system_text,
                variables=item.get("variables") if isinstance(item.get("variables"), list) else [],
                is_active=activate,
                version=version,
            )
        )
        known.add((template_text, system_text))
        max_version[task_id] = version
        if activate:
            has_active.add(task_id)
        report.created(section)


async def _owned_names(db: AsyncSession, model) -> tuple[dict[str, set[str]], set[str], set[str]]:
    """Names of a per-user model: by owner's username, the full set, and every username."""
    usernames = {uid: name for uid, name in (await db.execute(select(User.id, User.username))).all()}
    by_owner: dict[str, set[str]] = {}
    every: set[str] = set()
    for created_by, name in (await db.execute(select(model.created_by, model.name))).all():
        every.add(name)
        if created_by in usernames:
            by_owner.setdefault(usernames[created_by], set()).add(name)
    return by_owner, every, set(usernames.values())


def _already_has(item: dict, name: str, user: User, by_owner: dict[str, set[str]], every: set[str]) -> bool:
    """Whether a saved search or dashboard from the file is already on the instance.

    With an `owner` in the file, that user's copy counts, and so does the
    calling user's (a restore lands with the caller). A file without owners
    matches on the name across the instance.
    """
    owner = item.get("owner")
    if not isinstance(owner, str):
        return name in every
    return name in by_owner.get(owner, set()) or name in by_owner.get(user.username, set())


async def _import_saved_searches(body: ConfigImportRequest, user: User, db: AsyncSession, report: _Report) -> None:
    if not body.saved_searches:
        return
    by_owner, every, _ = await _owned_names(db, SavedSearch)
    for item in body.saved_searches:
        name = _text(item.get("name"), 255)
        if name is None:
            report.skipped("saved_searches", "No name, or a name over 255 characters")
            continue
        if _already_has(item, name, user, by_owner, every):
            report.matched("saved_searches")
            continue
        query = item.get("query")
        db.add(
            SavedSearch(
                created_by=user.id,
                name=name,
                display_name=_text(item.get("display_name"), 255),
                query=query if isinstance(query, str) else None,
                filters=item.get("filters") if isinstance(item.get("filters"), dict) else {},
            )
        )
        every.add(name)
        by_owner.setdefault(user.username, set()).add(name)
        report.created("saved_searches")


async def _import_dashboards(body: ConfigImportRequest, user: User, db: AsyncSession, report: _Report) -> None:
    if not body.dashboards:
        return
    by_owner, every, _ = await _owned_names(db, Dashboard)
    mine = (await db.execute(select(Dashboard).where(Dashboard.created_by == user.id))).scalars().all()
    has_default = any(d.is_default for d in mine)
    next_order = max((d.sort_order for d in mine), default=-1) + 1

    for item in body.dashboards:
        name = _text(item.get("name"), 255)
        if name is None:
            report.skipped("dashboards", "No name, or a name over 255 characters")
            continue
        if _already_has(item, name, user, by_owner, every):
            report.matched("dashboards")
            continue
        widgets = item.get("widgets") if isinstance(item.get("widgets"), list) else []
        if len(widgets) > _MAX_WIDGETS:
            report.skipped("dashboards", f"More than {_MAX_WIDGETS} widgets")
            continue
        # One default per user: the file's default applies only when the caller has none.
        is_default = bool(item.get("is_default")) and not has_default
        dashboard = Dashboard(
            id=uuid.uuid4(),
            created_by=user.id,
            name=name,
            layout=item.get("layout") if isinstance(item.get("layout"), dict) else {},
            is_default=is_default,
            sort_order=next_order,
        )
        db.add(dashboard)
        for widget in widgets:
            widget_type = _text(widget.get("widget_type"), 50) if isinstance(widget, dict) else None
            if widget_type is None:
                continue
            db.add(
                DashboardWidget(
                    dashboard_id=dashboard.id,
                    widget_type=widget_type,
                    title=_text(widget.get("title"), 255),
                    config=widget.get("config") if isinstance(widget.get("config"), dict) else {},
                    position_x=_as_int(widget.get("position_x"), 0),
                    position_y=_as_int(widget.get("position_y"), 0),
                    width=_as_int(widget.get("width"), 4),
                    height=_as_int(widget.get("height"), 3),
                )
            )
        has_default = has_default or is_default
        next_order += 1
        every.add(name)
        by_owner.setdefault(user.username, set()).add(name)
        report.created("dashboards")


async def _import_detection_rules(body: ConfigImportRequest, user: User, db: AsyncSession, report: _Report) -> None:
    """Add the rules the instance lacks. Identity is rule type + body, ignoring
    whitespace: the same key the extractor dedups on, so a re-import adds nothing."""
    if not body.detection_rules:
        return
    section = "detection_rules"
    rule_types = {
        r.get("rule_type", "sigma") for r in body.detection_rules if isinstance(r.get("rule_type", "sigma"), str)
    }
    rows = await db.execute(
        select(DetectionRule.rule_type, DetectionRule.rule_content).where(DetectionRule.rule_type.in_(rule_types))
    )
    known = {_rule_key(rule_type, content) for rule_type, content in rows.all()}

    for item in body.detection_rules:
        title = _text(item.get("title"), 500)
        content = item.get("rule_content")
        rule_type = _text(item.get("rule_type", "sigma"), 30)
        if title is None or rule_type is None or not isinstance(content, str) or not content.strip():
            report.skipped(section, "No title, rule type or rule content")
            continue
        key = _rule_key(rule_type, content)
        if key in known:
            report.matched(section)
            continue
        tags = item.get("tags")
        description = item.get("description")
        db.add(
            DetectionRule(
                created_by=user.id,
                rule_type=rule_type,
                title=title,
                description=description if isinstance(description, str) else None,
                rule_content=content,
                severity=_text(item.get("severity"), 20),
                tags=[t for t in tags if isinstance(t, str)] if isinstance(tags, list) else [],
                source_ttps=item.get("source_ttps") if isinstance(item.get("source_ttps"), list) else [],
            )
        )
        known.add(key)
        report.created(section)


async def _import_themes(body: ConfigImportRequest, user: User, db: AsyncSession, report: _Report) -> None:
    names = {name for (name,) in (await db.execute(select(Theme.name))).all()}
    for item in body.themes:
        name = _text(item.get("name"), 100)
        if name is None:
            report.skipped("themes", "No name, or a name over 100 characters")
            continue
        if name in names:
            report.matched("themes")
            continue
        variables = item.get("css_variables")
        db.add(
            Theme(
                created_by=user.id,
                name=name,
                css_variables=variables if isinstance(variables, dict) else {},
                is_system=False,
            )
        )
        names.add(name)
        report.created("themes")


@router.post("/import")
async def import_config(
    body: ConfigImportRequest,
    user: User = Depends(get_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Import a configuration export. Admin only.

    Merges: a row the instance already has is matched and left as it is, a
    missing one is created, nothing is deleted, and importing the same file
    again changes nothing. Folders, feeds, tags, AI task assignments, prompts,
    rules and themes are instance-wide; the `user` settings, saved searches and
    dashboards are restored for the calling user. AI providers are matched to
    existing ones and never created, because the file holds no API keys.

    The response gives, per section, how many rows were created, updated,
    matched and skipped, and `not_restored` says what was left out and why.
    The whole import is one transaction: an error restores nothing.
    """
    report = _Report()

    await _import_user(body, user, db, report)
    category_ids = await _import_categories(body, user, db, report)
    await _import_feeds(body, user, db, report, category_ids)
    await _import_tags(body, user, db, report)
    provider_ids = await _match_providers(body, db, report)
    await _import_task_assignments(body, user, db, report, provider_ids)
    await _import_prompt_templates(body, user, db, report)
    await _import_saved_searches(body, user, db, report)
    await _import_dashboards(body, user, db, report)
    await _import_detection_rules(body, user, db, report)
    await _import_themes(body, user, db, report)

    if body.automation_rules:
        report.not_restored(
            "automation_rules",
            "Automation flows live in Node-RED and are backed up with its data volume (scripts/ops/backup.sh)",
            len(body.automation_rules),
        )
    for key, value in (body.model_extra or {}).items():
        if key not in _META_KEYS:
            report.not_restored(key, "Unknown section", len(value) if isinstance(value, (list, dict)) else 1)

    result = report.as_response()

    from app.services.outbox import emit_event

    await emit_event(
        db,
        "backup.config_imported",
        audience="admin",
        payload={"by": user.username, "imported": result["imported"]},
    )
    await db.flush()
    return result
