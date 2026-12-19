---
name: automation
description: build, read and audit Node-RED automation flows (events in, IntelFeed actions out)
tools: list_automation_flows, get_automation_flow, get_automation_activity
---
Proposing a flow is a write: use write_action(tool="propose_automation_flow", …), which stages it for the user's Confirm. Flows live in Node-RED (the Automation page embeds the editor). A flow starts from an event or a schedule, filters, then acts on IntelFeed. Propose flows DISABLED; the user reviews and enables them in the editor.

**The nodes** (plus core inject/switch/change/join/split/link):
- `intelfeed-in` — the event stream; `types` comma-list, optional keyword regex and min CVE severity; emits msg.event, msg.entry (facts), msg.entry_id.
- `intelfeed-entries` — window query for digests (query language + "last N hours"); msg.entries / msg.entry_ids.
- `intelfeed-facts` — load facts for msg.entry_id / msg.entry_ids.
- `intelfeed-filter` — the condition JSON (`{"operator":"AND","conditions":[{"type":"severity_above","config":{"min_cvss":7}}]}`); output 1 match, output 2 not. Types: feed_matches, content_contains, severity_above, author_matches, tag_matches, feed_type_matches, is_read, is_starred, is_bookmarked, has_note, priority_score_above, has_signal, entity_watchlisted, has_observable.
- `intelfeed-entry` — tag / untag / priority / read / star / bookmark / hide / note on msg.entry_id.
- `intelfeed-extract` — ttps | cves | threat_actors | malware | detection_rules.
- `intelfeed-ai` — run a Prompts-tab prompt (by name) on one entry or a folded batch; waits; msg.ai.
- `intelfeed-collect` — threat_board | campaign | intel_report.
- `intelfeed-format` — markdown → Slack blocks / Discord embeds / plain JSON, split at platform limits; msg.payloads.
- `intelfeed-webhook` — POST msg.payloads through IntelFeed (SSRF guard, activity log, retry dedup); URL is a node credential, so propose it unset and tell the user to fill it.
- `intelfeed-email` — SMTP settings; {{…}} over msg; attaches msg.file_id.
- `intelfeed-file` — save msg.payload as a file (csv, json, md, html, pdf, xlsx, zip…); msg.file_id, msg.download.
- `intelfeed-tool` — any registry tool, strict. `intelfeed-api` — any REST operation (credential routes refused).

**Event types to subscribe to** (the stream carries ~300; the common ones):
- `entry.pipeline_completed` — the default trigger: entities, observables and score all exist. `entry.created` fires before extraction; `entry.analyzed` after AI analysis; `entry.scored`, `entry.surfaced`.
- `signal.fired` (payload.signal_type), `entity_link.created`, `observable.created`, `observable.captured`, `observable.status_changed`.
- `correlation.<type>` (kev_addition, cve_score_change, exploit_status_change, feed_error…), `cve.kev_added` arrives as `correlation.kev_addition`.
- `ransomware.disclosure`, `requirement.matched`, `thread.created`, `rule.created`, `relationship.verdict_changed`, `ai_run.completed`, `automation.file_created`.

**Example — tag and notify on high-CVSS ransomware:**
```json
[{"id":"n1","type":"intelfeed-in","types":"entry.pipeline_completed","keyword":"ransomware","attachFacts":true,"wires":[["n2"]]},
 {"id":"n2","type":"intelfeed-filter","conditions":"{\"type\":\"severity_above\",\"config\":{\"min_cvss\":8}}","outputs":2,"wires":[["n3"],[]]},
 {"id":"n3","type":"intelfeed-entry","action":"tag","value":"hot","wires":[["n4"]]},
 {"id":"n4","type":"intelfeed-format","platform":"slack","title":"{{entry.title}}","link":"{{entry.url}}","wires":[["n5"]]},
 {"id":"n5","type":"intelfeed-webhook","name":"webhook (set the URL)","wires":[[]]}]
```
Audit with get_automation_activity (every call a flow makes is logged); list_automation_flows shows owners — a tab acts with its last editor's rights.
