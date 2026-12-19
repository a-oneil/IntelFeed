"""The cut-over: rules become pending flow imports; the engine's tables go.

Revision ID: i2k6m8o4q6s8
Revises: h1j5l7n9p3r5
Create Date: 2026-12-19

Each automation rule is converted to a Node-RED flow (a frozen copy of
scripts/dev/convert_automation_templates.py lives below — the script
itself is deleted with the engine) and parked in pending_flow_imports;
the Node-RED plugin posts them as disabled tabs on startup. The old rule
is kept verbatim on the row, so downgrade() recreates automation_rules
and automation_logs and restores the rules — reverting the release
brings the old engine's data back.
"""

import json
import re
import uuid as uuid_mod

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "i2k6m8o4q6s8"
down_revision = "h1j5l7n9p3r5"
branch_labels = None
depends_on = None


# ── frozen converter ──────────────────────────────────────────────────

_VAR_MAP = {
    "{title}": "{{entry.title}}",
    "{url}": "{{entry.url}}",
    "{app_url}": "{{entry.app_url}}",
    "{summary}": "{{entry.summary}}",
    "{content}": "{{entry.content_text}}",
    "{author}": "{{entry.author}}",
    "{published_at}": "{{entry.published_at}}",
    "{feed_name}": "{{entry.feed.title}}",
    "{feed_title}": "{{entry.feed.title}}",
    "{id}": "{{entry.entry_id}}",
    "{entry_id}": "{{entry.entry_id}}",
    "{ai_summary}": "{{ai.summary}}",
    "{observables_count}": "{{event.payload.observables}}",
    "{entry_count}": "{{entries.length}}",
}


def _convert_vars(text):
    for old, new in _VAR_MAP.items():
        text = (text or "").replace(old, new)
    return text


class _Flow:
    def __init__(self, label, description=""):
        self.nodes = []
        self.counter = 0
        self.tab_id = f"if-{uuid_mod.uuid4().hex[:10]}"
        self.nodes.append({"id": self.tab_id, "type": "tab", "label": label, "info": description or ""})
        self.x, self.y = 120, 120

    def nid(self):
        self.counter += 1
        return f"{self.tab_id}-n{self.counter}"

    def add(self, node):
        node.setdefault("id", self.nid())
        node["z"] = self.tab_id
        node.setdefault("x", self.x)
        node.setdefault("y", self.y)
        node.setdefault("wires", [[]])
        self.x += 200
        self.nodes.append(node)
        return node

    def wire(self, src, dst, port=0):
        while len(src["wires"]) <= port:
            src["wires"].append([])
        src["wires"][port].append(dst["id"])


def _trigger_nodes(flow, trigger, config):
    if trigger in ("on_schedule", "on_manual"):
        inject = flow.add(
            {
                "type": "inject",
                "name": "run" if trigger == "on_manual" else config.get("cron", ""),
                "props": [{"p": "payload"}],
                "payload": "",
                "payloadType": "date",
                "repeat": "",
                "crontab": config.get("cron", "") if trigger == "on_schedule" else "",
                "once": False,
            }
        )
        entry_filter = config.get("entry_filter", {}) or {}
        hours = int(re.sub(r"[^0-9]", "", entry_filter.get("since", "-24h")) or 24)
        entries = flow.add(
            {
                "type": "intelfeed-entries",
                "name": "",
                "query": "",
                "sinceHours": hours,
                "limit": config.get("max_entries", 100),
                "sort": "date_desc",
            }
        )
        flow.wire(inject, entries)
        return entries

    node = {
        "type": "intelfeed-in",
        "name": "",
        "types": "entry.pipeline_completed",
        "keyword": "",
        "keywordIsRegex": True,
        "severity": "",
        "attachFacts": True,
    }
    if trigger == "on_entry_scored":
        node["types"] = "entry.scored"
    elif trigger == "on_observable_captured":
        node["types"] = "observable.captured"
    elif trigger == "on_correlation_event":
        types = config.get("event_types") or []
        node["types"] = ",".join(f"correlation.{x}" for x in types)
    elif trigger == "on_keyword_match":
        node["keyword"] = config.get("pattern", "")
        node["keywordIsRegex"] = bool(config.get("is_regex", True))
    elif trigger == "on_cve_detected":
        node["severity"] = str(config.get("min_severity", "low")).lower() or "low"
    in_node = flow.add(node)
    if trigger == "on_observable_captured" and any(k in config for k in ("roles", "kinds", "exclude_infra_tagged")):
        filt = flow.add(
            {
                "type": "intelfeed-filter",
                "name": "observable filters",
                "conditions": json.dumps({"type": "has_observable", "config": dict(config)}),
                "outputs": 2,
            }
        )
        flow.wire(in_node, filt)
        return filt
    return in_node


def _single_action(flow, action, tail, port=0):
    kind = action.get("type")
    config = action.get("config", {}) or {}

    def chain(node):
        added = flow.add(node)
        flow.wire(tail, added, port)
        return added

    if kind in ("send_notification", "run_webhook"):
        platform = config.get("platform", "custom")
        fmt = chain(
            {
                "type": "intelfeed-format",
                "name": "",
                "platform": {"custom": "json"}.get(platform, platform if platform in ("slack", "discord") else "json"),
                "title": "{{entry.title}}",
                "link": "{{entry.url}}",
                "message": _convert_vars(config.get("message_template", "") or config.get("payload_template", "")),
                "username": config.get("username", "IntelFeed"),
                "channel": config.get("channel", ""),
            }
        )
        hook = flow.add({"type": "intelfeed-webhook", "name": "webhook (set the URL)"})
        flow.wire(fmt, hook)
        return hook
    if kind == "send_email":
        to = config.get("to", "")
        return chain(
            {
                "type": "intelfeed-email",
                "name": "",
                "to": ",".join(to) if isinstance(to, list) else to,
                "subject": _convert_vars(config.get("subject", "IntelFeed")),
                "body": _convert_vars(config.get("body_template", "") or config.get("message_template", "")),
                "bodyFormat": "markdown",
            }
        )
    if kind == "run_ai_task":
        return chain(
            {
                "type": "intelfeed-ai",
                "name": "",
                "task": config.get("task_id") or config.get("task_name", ""),
                "foldThreads": bool(config.get("fold_threads", True)),
                "timeoutSeconds": 300,
            }
        )
    if kind == "use_daily_summary":
        return chain({"type": "intelfeed-tool", "name": "daily summary", "tool": "get_daily_summary", "args": "{}"})
    if kind in ("add_tags", "remove_tags"):
        action_name = "tag" if kind == "add_tags" else "untag"
        node, first = tail, True
        for tag in config.get("tags", []):
            added = flow.add({"type": "intelfeed-entry", "name": "", "action": action_name, "value": tag})
            flow.wire(node, added, port if first else 0)
            node, first = added, False
        return node
    if kind == "mark_priority":
        return chain({"type": "intelfeed-entry", "name": "", "action": "priority", "value": config.get("level", "high")})
    if kind in ("mark_read", "star_entry", "bookmark_entry", "hide_entry"):
        names = {"mark_read": "read", "star_entry": "star", "bookmark_entry": "bookmark", "hide_entry": "hide"}
        return chain({"type": "intelfeed-entry", "name": "", "action": names[kind], "value": ""})
    if kind == "create_note":
        return chain(
            {
                "type": "intelfeed-entry",
                "name": "",
                "action": "note",
                "value": _convert_vars(config.get("content_template", "") or config.get("content", "")),
            }
        )
    if kind in ("extract_ttps", "extract_cves", "extract_threat_actors", "extract_malware"):
        return chain({"type": "intelfeed-extract", "name": "", "kind": kind[len("extract_") :]})
    if kind == "generate_detection_rules":
        return chain({"type": "intelfeed-extract", "name": "", "kind": "detection_rules"})
    if kind == "add_to_campaign":
        campaign = str(config.get("campaign_id", "") or "")
        unset = not campaign or campaign.startswith("00000000")
        return chain(
            {
                "type": "intelfeed-collect",
                "name": "campaign (set the id)" if unset else "",
                "action": "campaign",
                "campaignId": "" if unset else campaign,
                "title": "",
            }
        )
    if kind == "create_intel_report":
        return chain(
            {
                "type": "intelfeed-collect",
                "name": "",
                "action": "intel_report",
                "campaignId": "",
                "title": _convert_vars(config.get("title_template", "") or "Automation report: {{entry.title}}"),
            }
        )
    if kind == "track_on_threat_board":
        return chain({"type": "intelfeed-collect", "name": "", "action": "threat_board", "campaignId": "", "title": ""})
    if kind == "chain_rule":
        return chain({"type": "comment", "name": "chain_rule: wire the next flow with link nodes", "info": ""})
    if kind == "branch":
        filt = chain(
            {
                "type": "intelfeed-filter",
                "name": "branch",
                "conditions": json.dumps(config.get("condition", {})),
                "outputs": 2,
            }
        )
        node = filt
        for a in config.get("then_actions", []):
            node = _single_action(flow, a, node, 0 if node is filt else 0)
        node = filt
        for a in config.get("else_actions", []):
            node = _single_action(flow, a, node, 1 if node is filt else 0)
        return filt
    # Anything unknown becomes a comment so nothing is silently dropped.
    return chain({"type": "comment", "name": f"unconverted action: {kind}", "info": json.dumps(config)})


def rule_to_flow(rule: dict) -> list[dict]:
    flow = _Flow(rule.get("name") or "Imported rule", rule.get("description") or "")
    tail = _trigger_nodes(flow, rule.get("trigger_type", "on_new_entry"), rule.get("trigger_config") or {})
    conditions = rule.get("conditions") or {}
    if conditions:
        filt = flow.add(
            {"type": "intelfeed-filter", "name": "", "conditions": json.dumps(conditions), "outputs": 2}
        )
        flow.wire(tail, filt)
        tail = filt
    for action in rule.get("actions") or []:
        tail = _single_action(flow, action, tail)
    return flow.nodes


# ── migration ─────────────────────────────────────────────────────────


def upgrade() -> None:
    op.create_table(
        "pending_flow_imports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("owner_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("label", sa.String(length=200), nullable=False),
        sa.Column("flow_json", postgresql.JSONB(), nullable=False),
        sa.Column("source_rule", postgresql.JSONB(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
    )

    conn = op.get_bind()
    rules = conn.execute(
        sa.text(
            "SELECT id, created_by, name, description, is_enabled, trigger_type, "
            "trigger_config, conditions, actions, labels FROM automation_rules"
        )
    ).mappings()
    for rule in rules:
        rule_dict = {
            "id": str(rule["id"]),
            "created_by": str(rule["created_by"]) if rule["created_by"] else None,
            "name": rule["name"],
            "description": rule["description"],
            "is_enabled": rule["is_enabled"],
            "trigger_type": rule["trigger_type"],
            "trigger_config": rule["trigger_config"],
            "conditions": rule["conditions"],
            "actions": rule["actions"],
            "labels": rule["labels"],
        }
        flow_json = rule_to_flow(rule_dict)
        conn.execute(
            sa.text(
                "INSERT INTO pending_flow_imports (id, owner_user_id, label, flow_json, source_rule) "
                "VALUES (:id, :owner, :label, CAST(:flow AS jsonb), CAST(:source AS jsonb))"
            ),
            {
                "id": str(uuid_mod.uuid4()),
                "owner": rule_dict["created_by"],
                "label": (rule["name"] or "Imported rule")[:200],
                "flow": json.dumps(flow_json),
                "source": json.dumps(rule_dict),
            },
        )

    op.drop_table("automation_logs")
    op.drop_table("automation_rules")


def downgrade() -> None:
    op.create_table(
        "automation_rules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text()),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("trigger_type", sa.String(length=50), nullable=False),
        sa.Column("trigger_config", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb")),
        sa.Column("conditions", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb")),
        sa.Column("actions", postgresql.JSONB(), server_default=sa.text("'[]'::jsonb")),
        sa.Column("labels", postgresql.JSONB(), server_default=sa.text("'[]'::jsonb")),
        sa.Column("last_triggered_at", sa.DateTime(timezone=True)),
        sa.Column("run_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_table(
        "automation_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "rule_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("automation_rules.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("entry_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("entries.id", ondelete="SET NULL")),
        sa.Column("trigger_type", sa.String(length=50), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("actions_executed", postgresql.JSONB(), server_default=sa.text("'[]'::jsonb")),
        sa.Column("error_message", sa.Text()),
        sa.Column("executed_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.CheckConstraint("status IN ('success', 'error', 'skipped')", name="ck_automation_logs_status"),
    )

    conn = op.get_bind()
    rows = conn.execute(sa.text("SELECT source_rule FROM pending_flow_imports WHERE source_rule IS NOT NULL")).all()
    for (source,) in rows:
        rule = source if isinstance(source, dict) else json.loads(source)
        conn.execute(
            sa.text(
                "INSERT INTO automation_rules (id, created_by, name, description, is_enabled, trigger_type, "
                "trigger_config, conditions, actions, labels) VALUES (:id, :created_by, :name, :description, "
                ":is_enabled, :trigger_type, CAST(:trigger_config AS jsonb), CAST(:conditions AS jsonb), "
                "CAST(:actions AS jsonb), CAST(:labels AS jsonb)) ON CONFLICT (id) DO NOTHING"
            ),
            {
                "id": rule["id"],
                "created_by": rule.get("created_by"),
                "name": rule.get("name") or "Imported rule",
                "description": rule.get("description"),
                "is_enabled": bool(rule.get("is_enabled")),
                "trigger_type": rule.get("trigger_type") or "on_new_entry",
                "trigger_config": json.dumps(rule.get("trigger_config") or {}),
                "conditions": json.dumps(rule.get("conditions") or {}),
                "actions": json.dumps(rule.get("actions") or []),
                "labels": json.dumps(rule.get("labels") or []),
            },
        )
    op.drop_table("pending_flow_imports")
