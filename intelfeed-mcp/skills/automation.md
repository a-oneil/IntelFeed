---
name: automation
description: read and audit Node-RED automation flows, and design new ones (events in, IntelFeed actions out)
tools: list_automation_flows, get_automation_flow, get_automation_activity, list_automation_templates, get_automation_template, list_automation_node_types, list_inbound_webhooks
---
A flow is a Node-RED tab: an event or a schedule starts it, then it filters and acts. These tools need flow editor access.

**Writes.** `propose_automation_flow`, `update_automation_flow` and `delete_automation_flow` work through `write_action` only in a copilot session, where the user confirms each call. Otherwise design the flow for the user to apply from the copilot. A new flow is created disabled.

**Rules.** Copy field names from get_automation_template: a misspelled field is silently ignored. Pass nodes only, each with a unique `id`; `wires` names ids in the list. `http in` / `http response` are refused. Every flow runs with admin rights; its actions are attributed to the tab's owner (its last editor). A flow never receives events its own calls caused.

**Nodes**:
- `intelfeed-in`: event stream. `types` comma-list, optional `keyword`, `severity`; `attachFacts` true; `catchUpMinutes` (default 60: replay window after downtime). Sets msg.event, msg.entry.
- `intelfeed-entries`: search for digests (`query`, `sinceHours`, `limit`); msg.entry_ids. Start it with `inject` (`crontab`).
- `intelfeed-filter`: `conditions` JSON string, `outputs` 2 (match, no match). Types include feed_matches, content_contains, severity_above, tag_matches, has_signal, entity_watchlisted.
- `intelfeed-entry`: `action` tag / untag / priority / read / star / bookmark / hide / note, `value`.
- `intelfeed-extract`: `kind` ttps | cves | threat_actors | malware | detection_rules. `intelfeed-ai`: saved prompt `task`; result in msg.ai.
- `intelfeed-format`: `platform` slack | discord | json, `title`, `link`, `message`; msg.payloads.
- `intelfeed-webhook` ("webhook out" in the palette): POSTs msg.payloads. Its URL is set in the editor.
- `intelfeed-webhook-in`: starts a flow from one inbound webhook (`webhookId`, `webhookName` from list_inbound_webhooks). msg.payload is the request body.
- Also `intelfeed-facts`, `-collect`, `-email`, `-file`, `-link` (public file links: `action` create / list / revoke), `-tool` (`tool`, `args` JSON string; every `{{…}}` inside quotes), `-api` (`method`, `path`, `body` JSON string, or `params` `{path, query, body}` of `{name: {t, v}}`).

Text fields take `{{path}}` over msg.

**Event types** (common ones): `entry.pipeline_completed` (the usual trigger), `signal.fired`, `watch.entity_mentioned`, `observable.created`, `cve.kev_added`, `correlation.<type>`, `ransomware.disclosure`, `requirement.matched`, `job.completed`, `webhook.received` (no body in the event: start from `intelfeed-webhook-in`).

**Example**
```json
[{"id":"n1","type":"intelfeed-in","types":"entry.pipeline_completed","keyword":"ransomware","attachFacts":true,"catchUpMinutes":60,"wires":[["n2"]]},
 {"id":"n2","type":"intelfeed-filter","conditions":"{\"type\":\"severity_above\",\"config\":{\"min_cvss\":8}}","outputs":2,"wires":[["n3"],[]]},
 {"id":"n3","type":"intelfeed-entry","action":"tag","value":"hot","wires":[["n4"]]},
 {"id":"n4","type":"intelfeed-format","platform":"slack","title":"{{entry.title}}","link":"{{entry.url}}","wires":[["n5"]]},
 {"id":"n5","type":"intelfeed-webhook","wires":[[]]}]
```
get_automation_activity lists each call a flow made.
