#!/usr/bin/env python3
"""Convert the 44 automation templates into Node-RED example flows.

Reads AUTOMATION_TEMPLATES by AST (no app import), writes one flow per
template under node-red/packages/node-red-intelfeed/examples/<category>/,
where the editor's Import > Examples lists them. Run once at the cut-over;
after that the JSON is the source of truth and this script goes away with
templates.py.

Mapping notes (docs/automation.md):
- per-entry triggers subscribe to entry.pipeline_completed (entities,
  observables and score all exist there); on_entry_scored to entry.scored;
  on_observable_captured to observable.captured, its trigger_config
  becoming a has_observable filter; on_correlation_event to the
  correlation.* types named (every type fires now, unlike the old engine).
- on_schedule becomes inject (same cron) -> intelfeed entries; scheduled
  runs do not catch up missed slots, which each flow's tab note says.
- branch becomes an intelfeed filter with then/else wired to its outputs.
- send_notification becomes intelfeed format -> intelfeed webhook; the
  webhook URL is a node credential, so imported examples show
  "set the URL" until someone fills it in.
- {title}-style variables become {{entry.title}}-style paths.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TEMPLATES = REPO / "backend/app/automation/templates.py"
OUT = REPO / "node-red/packages/node-red-intelfeed/examples"

VAR_MAP = {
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

SEVERITY_BY_TRIGGER = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def load_templates() -> list[dict]:
    tree = ast.parse(TEMPLATES.read_text())
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            target = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if getattr(target, "id", "") == "AUTOMATION_TEMPLATES":
                return ast.literal_eval(node.value)
    raise SystemExit("AUTOMATION_TEMPLATES not found")


def convert_vars(text: str) -> str:
    for old, new in VAR_MAP.items():
        text = text.replace(old, new)
    return text


class Flow:
    def __init__(self, template: dict):
        self.template = template
        self.nodes: list[dict] = []
        self.counter = 0
        self.tab_id = f"if-{template['id']}"[:16].replace("_", "-")
        info = template.get("description", "")
        if template["trigger_type"] == "on_schedule":
            info += "\n\nScheduled runs fire at the cron time only; missed slots are not caught up."
        self.nodes.append(
            {"id": self.tab_id, "type": "tab", "label": template["name"], "info": info}
        )
        self.x = 120
        self.y = 120

    def nid(self) -> str:
        self.counter += 1
        return f"{self.tab_id}-n{self.counter}"

    def add(self, node: dict) -> dict:
        node.setdefault("id", self.nid())
        node["z"] = self.tab_id
        node.setdefault("x", self.x)
        node.setdefault("y", self.y)
        node.setdefault("wires", [[]])
        self.x += 200
        self.nodes.append(node)
        return node

    def wire(self, src: dict, dst: dict, port: int = 0) -> None:
        while len(src["wires"]) <= port:
            src["wires"].append([])
        src["wires"][port].append(dst["id"])


def trigger_nodes(flow: Flow) -> tuple[dict, dict | None]:
    """Returns (first node, node whose output continues the chain)."""
    t = flow.template
    trigger = t["trigger_type"]
    config = t.get("trigger_config", {}) or {}

    if trigger in ("on_schedule", "on_manual"):
        inject = {
            "type": "inject",
            "name": "run" if trigger == "on_manual" else config.get("cron", ""),
            "props": [{"p": "payload"}],
            "payload": "",
            "payloadType": "date",
            "repeat": "",
            "crontab": config.get("cron", "") if trigger == "on_schedule" else "",
            "once": False,
        }
        inject_node = flow.add(inject)
        entry_filter = config.get("entry_filter", {}) or {}
        since = entry_filter.get("since", "-24h")
        hours = int(re.sub(r"[^0-9]", "", since) or 24)
        entries = {
            "type": "intelfeed-entries",
            "name": "",
            "query": "",
            "sinceHours": hours,
            "limit": config.get("max_entries", 100),
            "sort": "date_desc",
        }
        category_ids = [c for c in entry_filter.get("category_ids", []) if not str(c).startswith("00000000")]
        if entry_filter.get("category_ids") and not category_ids:
            entries["name"] = "entries (pick the category in the query)"
        entries_node = flow.add(entries)
        flow.wire(inject_node, entries_node)
        return inject_node, entries_node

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
        node["types"] = ",".join(f"correlation.{x}" for x in types) if types else ""
        node["name"] = node["types"] or "every correlation event"
    elif trigger == "on_keyword_match":
        node["keyword"] = config.get("pattern", "")
        node["keywordIsRegex"] = bool(config.get("is_regex", True))
    elif trigger == "on_cve_detected":
        node["severity"] = SEVERITY_BY_TRIGGER.get(str(config.get("min_severity", "")).lower(), "low")
    in_node = flow.add(node)

    # An observable trigger's filters ride a has_observable condition.
    if trigger == "on_observable_captured" and any(k in config for k in ("roles", "kinds", "exclude_infra_tagged")):
        cond = {"type": "has_observable", "config": {k: v for k, v in config.items()}}
        filt = flow.add(
            {"type": "intelfeed-filter", "name": "observable filters", "conditions": json.dumps(cond), "outputs": 2}
        )
        flow.wire(in_node, filt)
        return in_node, filt
    return in_node, in_node


def action_nodes(flow: Flow, actions: list[dict], tail: dict) -> None:
    for action in actions:
        kind = action.get("type")
        config = action.get("config", {}) or {}
        if kind == "branch":
            filt = flow.add(
                {
                    "type": "intelfeed-filter",
                    "name": "branch",
                    "conditions": json.dumps(config.get("condition", {})),
                    "outputs": 2,
                }
            )
            flow.wire(tail, filt)
            then_tail, saved_y = filt, flow.y
            flow.y = saved_y - 40
            sub = then_tail
            for a in config.get("then_actions", []):
                sub = _single_action(flow, a, sub, port=0)
            flow.y = saved_y + 40
            sub = filt
            for a in config.get("else_actions", []):
                sub = _single_action(flow, a, sub, port=1)
            flow.y = saved_y
            tail = filt
            continue
        tail = _single_action(flow, action, tail)


def _single_action(flow: Flow, action: dict, tail: dict, port: int = 0) -> dict:
    kind = action.get("type")
    config = action.get("config", {}) or {}

    def chain(node: dict) -> dict:
        added = flow.add(node)
        flow.wire(tail, added, port)
        return added

    if kind == "send_notification":
        platform = config.get("platform", "custom")
        fmt = chain(
            {
                "type": "intelfeed-format",
                "name": "",
                "platform": {"custom": "json"}.get(platform, platform),
                "title": "{{entry.title}}",
                "link": "{{entry.url}}",
                "message": convert_vars(config.get("message_template", "")),
                "username": config.get("username", "IntelFeed"),
                "channel": config.get("channel", ""),
            }
        )
        hook = flow.add({"type": "intelfeed-webhook", "name": "webhook (set the URL)"})
        flow.wire(fmt, hook)
        return hook
    if kind == "run_webhook":
        fmt = chain(
            {
                "type": "intelfeed-format",
                "name": "",
                "platform": "json",
                "title": "{{entry.title}}",
                "link": "{{entry.url}}",
                "message": convert_vars(config.get("payload_template", "") or config.get("message_template", "")),
                "username": "IntelFeed",
                "channel": "",
            }
        )
        hook = flow.add({"type": "intelfeed-webhook", "name": "webhook (set the URL)"})
        flow.wire(fmt, hook)
        return hook
    if kind == "send_email":
        return chain(
            {
                "type": "intelfeed-email",
                "name": "",
                "to": ",".join(config.get("to", [])) if isinstance(config.get("to"), list) else config.get("to", ""),
                "subject": convert_vars(config.get("subject", "IntelFeed")),
                "body": convert_vars(config.get("body_template", "") or config.get("message_template", "")),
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
        return chain(
            {"type": "intelfeed-entry", "name": "", "action": "priority", "value": config.get("level", "high")}
        )
    if kind in ("mark_read", "star_entry", "bookmark_entry", "hide_entry"):
        action_name = {"mark_read": "read", "star_entry": "star", "bookmark_entry": "bookmark", "hide_entry": "hide"}[
            kind
        ]
        return chain({"type": "intelfeed-entry", "name": "", "action": action_name, "value": ""})
    if kind == "create_note":
        return chain(
            {
                "type": "intelfeed-entry",
                "name": "",
                "action": "note",
                "value": convert_vars(config.get("content_template", "") or config.get("content", "")),
            }
        )
    if kind in ("extract_ttps", "extract_cves", "extract_threat_actors", "extract_malware"):
        return chain({"type": "intelfeed-extract", "name": "", "kind": kind.removeprefix("extract_")})
    if kind == "generate_detection_rules":
        return chain({"type": "intelfeed-extract", "name": "", "kind": "detection_rules"})
    if kind == "add_to_campaign":
        campaign = str(config.get("campaign_id", "") or "")
        return chain(
            {
                "type": "intelfeed-collect",
                "name": "" if campaign and not campaign.startswith("00000000") else "campaign (set the id)",
                "action": "campaign",
                "campaignId": "" if campaign.startswith("00000000") else campaign,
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
                "title": convert_vars(config.get("title_template", "") or "Automation report: {{entry.title}}"),
            }
        )
    if kind == "track_on_threat_board":
        return chain({"type": "intelfeed-collect", "name": "", "action": "threat_board", "campaignId": "", "title": ""})
    if kind == "chain_rule":
        return chain({"type": "comment", "name": "chain_rule: wire the next flow with link nodes", "info": ""})
    raise SystemExit(f"Unmapped action type: {kind} in {flow.template['id']}")


def main() -> None:
    templates = load_templates()
    count = 0
    for template in templates:
        flow = Flow(template)
        _first, tail = trigger_nodes(flow)
        conditions = template.get("conditions") or {}
        if conditions:
            filt = flow.add(
                {"type": "intelfeed-filter", "name": "", "conditions": json.dumps(conditions), "outputs": 2}
            )
            flow.wire(tail, filt)
            tail = filt
        action_nodes(flow, template.get("actions", []), tail)
        out = OUT / template.get("category", "general")
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{template['id']}.json").write_text(json.dumps(flow.nodes, indent=1) + "\n")
        count += 1
    print(f"wrote {count} example flows under {OUT}")


if __name__ == "__main__":
    sys.exit(main())
