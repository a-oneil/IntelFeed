# Automation

For users, operators and contributors. IntelFeed's automation is Node-RED: flows built in an embedded editor react to IntelFeed's events and act on it through its API. IntelFeed supplies three things — an event stream a consumer can resume, a model gateway, and the tool/REST surface — and owns every secret, permission and attribution. Node-RED owns the wiring.

**Contents**

- [How it fits together](#how-it-fits-together)
- [Setting it up](#setting-it-up)
- [The editor and who may open it](#the-editor-and-who-may-open-it)
- [Identity: whose rights a flow uses](#identity-whose-rights-a-flow-uses)
- [The event stream](#the-event-stream)
- [The IntelFeed nodes](#the-intelfeed-nodes)
- [Filters: the condition language](#filters-the-condition-language)
- [AI from flows](#ai-from-flows)
- [Webhooks, email and files](#webhooks-email-and-files)
- [Personal access tokens](#personal-access-tokens)
- [The Automation page](#the-automation-page)
- [Activity, audit and loop protection](#activity-audit-and-loop-protection)
- [System flows](#system-flows)
- [Example flows](#example-flows)
- [Operations](#operations)

## How it fits together

```
            ┌───────────── IntelFeed API ──────────────┐
pipeline ──►│ event outbox ──► GET /api/events/stream  │──► intelfeed in node
            │ POST /api/ai/runs (ai queue)             │◄── intelfeed ai node
            │ POST /api/tools/execute (registry)       │◄── action nodes
            │ GET  /api/automation/entries/{id}/facts  │◄── intelfeed facts node
            │ /api/automation/editor/* (auth, mode)    │◄── Node-RED settings.js
            └──────────────────────────────────────────┘
browser ──► frontend nginx ──► /automation/ ──► node-red:1880
```

Every change IntelFeed makes writes a row to `outbox_events` in the same transaction (`app/services/outbox.py`), and `GET /api/events/stream` replays those rows by id, so a flow that restarts picks up where it left off. Actions flow the other way: the nodes call the tool registry and the REST API with one service token, capped by the access toggle and attributed to the flow's owner.

## Setting it up

The `node-red` service runs in every stack, dev and prod. It needs two values in `.env`:

1. `NODE_RED_CREDENTIAL_SECRET`: a long random string (it encrypts the webhook credentials flows store). `fill-env.sh` in the new-install skill generates it.
2. `NODE_RED_INTELFEED_TOKEN`: run `scripts/ops/nodered_token.sh` with the api container up. It creates the `node-red` service account (an admin, so flows can call admin API routes and receive admin events; the api also creates and promotes it at startup) and writes the token into `.env` without printing it. Then `docker compose up -d node-red` to pick it up.

The healthcheck polls `/automation/hooks/healthz`. Until the token is in place node-red reports unhealthy and its flows can't reach IntelFeed; the Automation page's Editor tab says the editor is not reachable, while Flows, Activity and Files still work.

Flow context is stored on disk (`/data/context` in the `nodered_data` volume) by default, so state a flow keeps between runs survives a restart. A flow can still pick the `memory` store for scratch values.

## The editor and who may open it

The editor is embedded on the Automation page (an iframe of `/automation/`, same origin) with a pop-out button. It has no login of its own:

1. The page calls `POST /api/automation/editor/session`, which checks the toggle and the caller's role, stores an opaque id in Redis (hashed, 12 hours) and sets the HttpOnly `if_nr` cookie scoped to `/automation/`.
2. The frontend nginx copies that cookie into the `X-IntelFeed-Automation` header on every proxied editor request (and drops any client-supplied copy).
3. Node-RED's `adminAuth.tokens()` sends the header's value to `POST /api/automation/editor/introspect` (cached 30s), which answers `{username, permissions}` or 404. Revoking an account or flipping the toggle therefore locks the editor within half a minute.

The setting is `automation_editor_access` (Settings > Users): `admins` (default) or `all_users`. The mode decides only who may open the editor; everything else is the same in both modes. The editor is **one shared workspace**: anyone allowed in can change anyone's flow, reuse any stored webhook credential and use every node, code nodes (`function`, `exec`, `file`) included, and every flow runs with the `node-red` account's admin rights. Palette installs, uploads, projects and diagnostics are off.

## Identity: whose rights a flow uses

- The container holds **one service token** (`NODE_RED_INTELFEED_TOKEN`), a personal access token of the `node-red` account. Every IntelFeed call a node makes uses it.
- The `node-red` account is an admin, in both editor modes. Every flow therefore has admin rights: admin tools, admin API routes (the `intelfeed-api` node) and admin events. The editor mode only decides who may open the editor.
- A tab's **owner is the last person who deployed a change to it**: the editor's audit hook reports each deploy to `POST /api/automation/editor/audit`, which records it in `automation_flows`. Owner attribution drives per-user facts, the activity log and AI cost attribution (`Caller.automation(owner)`).
- Known limit: a flow author who copies the token out of the environment can attribute calls to another tab.

## The event stream

`GET /api/events/stream` (SSE). Auth: a session JWT, or a PAT with `events:read`.

- Every event carries an `id:`; resume with `?after=<id>` or `Last-Event-ID`. No cursor starts from now; `?after=0` replays everything retained.
- `?types=a,b` filters server-side. Events are filtered by audience: `feed` events by the caller's feed visibility, `owner` events to their owner, `admin` events to admins (the `node-red` account included).
- Retention is `outbox_retention_days` (default 14, Settings > System). A cursor older than the kept rows gets a `stream.reset` event first.
- Payloads carry ids, labels and scores — never article bodies or secret values.

The common types: `entry.pipeline_completed` (the default trigger — entities, observables and score all exist), `entry.created`, `entry.analyzed`, `entry.scored`, `entry.surfaced`, `signal.fired`, `entity_link.created`, `watch.entity_mentioned`, `stack.product_mentioned`, `observable.created` / `.captured` / `.status_changed`, `correlation.<type>`, `cve.risk_tier_changed`, `cve.kev_added`, `cve.epss_jumped`, `cve.poc_published`, `cve.exploit_status_changed`, `cve.affects_stack`, `ransomware.disclosure`, `requirement.matched`, `thread.created` / `.peaked`, `rule.created` / `.versioned`, `relationship.verdict_changed`, `ai_run.completed`, `automation.file_created`, plus admin ops and audit events (`job.failed`, `feed.auto_paused`, `auth.login_failed`, `settings.changed`, …). A SIEM can consume the admin audit set directly from the stream. The Tier-2 set covers the rest of the platform's lifecycle: analyst actions (`comment.created`, `user.mentioned`, `entry.starred` / `.tagged` / `.noted`, `radar.feedback`, `campaign.entry_added`), entity curation (`entity.merged` / `.reclassified` / `.aliases_changed` / `.enriched` / `.field_claimed` / `.description_refreshed` / `.creation_refused`, `entity_link.false_positive`, `proposal.applied` / `.dismissed`), relationships (`relationship.created` / `.confirmed` / `.rejected`), CVE lifecycle (`cve.created` / `.cvss_changed` / `.nickname_learned`), ransomware (`ransomware.victim_created` / `.group_created`), threads (`thread.entry_added` / `.merged` / `.narrated`), detection (`rule.status_changed`, `hunt_pack.drafted`, `threat_board.tracked` / `.reopened`), requirements (`requirement.fulfilled` / `.expired`), and sources (`feed.url_auto_updated`, `telegram.channel_discovered`, `ingest.batch_completed`, `entry.translated`, `enrichment.paused` / `.resumed`, `cli_signin.expired`), plus the generic families `pipeline.stage_completed` (every stage, from one hook) and `source.synced` (every catalogue and enrichment sync, with its counters), and `automation.deleted` whenever a flow runs a delete tool.

## The IntelFeed nodes

The package `node-red-intelfeed` (built into the image) ships 15 nodes; each has help text in the editor.

| Node | Does |
| --- | --- |
| intelfeed in | The stream: types filter, optional keyword regex and minimum CVE severity, facts attached; cursor kept in the file context store; events caused by the same flow are skipped |
| intelfeed facts | Loads `msg.entry` / `msg.entries` for ids on the message |
| intelfeed entries | Window query for digests: search-language query plus "last N hours" |
| intelfeed filter | The 14 conditions over `msg.entry`; two outputs (match / no match); errors are node errors |
| intelfeed entry | Tag, untag, priority, read, star, bookmark, hide, note |
| intelfeed extract | TTPs, CVEs, actors, malware, detection rules |
| intelfeed ai | Runs a Prompts-tab prompt through the gateway and waits |
| intelfeed collect | Threat board, campaign, intel report |
| intelfeed format | Markdown to Slack blocks, Discord embeds or plain JSON, split at platform limits |
| intelfeed webhook | POSTs `msg.payloads` through IntelFeed (outbound guard, activity log, retry dedup); URL and secret header are node credentials |
| intelfeed email | The SMTP settings in Settings > System; `{{…}}` templates; attaches a stored file |
| intelfeed file | Saves `msg.payload` as a file in IntelFeed |
| intelfeed tool | Any registry tool (about 210), strict errors |
| intelfeed api | Any REST operation; the auth, token and editor-session routes are refused |

The edit forms read this instance's configuration instead of asking anyone to remember names or type JSON: the ai node's Prompt field is a dropdown of the prompts under AI Configuration > Prompts (with each one's description), the tool node renders one typed field per parameter from the tool's schema — each takes a message property, a literal or JSON, and parameters like `entry_id` default to `msg.entry_id` so a flow fed by the event stream needs no typing — the filter node is a condition builder (the 14 conditions as rows with their own fields, every/any logic), the api node has an operation picker grouped by API tag, the collect node lists campaigns, and the in node's type picker carries the event list above. The lists come from `/automation/intelfeed-options/…`, served by the runtime plugin with the service token, so a prompt added in Settings shows up in the editor on the next form open.

Flows are not limited to what IntelFeed tracks. A flow can pull outside material in with Node-RED's own nodes (http request, inject, a webhook) and run IntelFeed's judgment over it with nothing stored: the ai node runs any prompt over arbitrary message content (the gateway needs no entry), and the stateless analysis tools — `scan_text_for_entities` (the autolinker's dictionary), `extract_iocs_from_text` (the IOC pattern scanner, with known values marked) and `extract_detection_rules_from_text` (the rule extractors, validated) — answer from supplied text alone. Anything that should persist still goes through ingest, where the full pipeline owns it.

Import > Examples lists the 61 starter flows, grouped by category.

## Filters: the condition language

The filter node evaluates the old engine's conditions as JSON over the facts object (`GET /api/automation/entries/{id}/facts`): `feed_matches`, `content_contains`, `severity_above`, `author_matches`, `tag_matches`, `feed_type_matches`, `is_read`, `is_starred`, `is_bookmarked`, `has_note`, `priority_score_above`, `has_signal`, `entity_watchlisted`, `has_observable`; groups nest as `{"operator": "AND"|"OR", "conditions": […]}`. Two deliberate differences from the old evaluator: a broken condition is an error on the node, never a silent "no match", and the node's status names the condition that decided.

## AI from flows

`POST /api/ai/runs` queues any built-in or custom prompt from AI Configuration > Prompts on the `ai` queue (the single-concurrency worker that paces every model call), and `GET /api/ai/runs/{id}` returns the result. There are no ad-hoc prompts: every prompt a flow runs is visible, versioned and assigned to a model in one place. Batch runs (`entry_ids`) fold to one article per story unless told otherwise. Caller-supplied text variables are fenced as untrusted. A run with the `X-IntelFeed-Flow` header is billed as automation against the tab owner, not anyone's personal key, and the shared `/api/ai/*` rate limit (20/min) applies.

## Webhooks, email and files

- **Webhooks** keep their URL (and one secret header) as Node-RED credentials, but the POST goes through IntelFeed's `send_webhook` tool: the outbound guard applies (`OUTBOUND`/`webhook_allow_private_networks` semantics — private ranges only with the operator's switch, loopback and cloud metadata never), every post writes an activity row, and an `idempotency_key` makes retries safe for 24 hours. In `all_users` mode any editor can reuse a webhook node and so post to its URL — that is the accepted trade, stated on the toggle.
- **Email** goes through the SMTP settings in Settings > System (`send_email`), with markdown rendering and stored-file attachments.
- **Files** a flow produces go to `POST /api/automation/files`: allowlisted types (csv, tsv, json, ndjson, md, txt, html, pdf, xlsx, zip, stix), a size cap (`automation_file_max_mb`, default 25), stored by id under the automation files volume, downloads always `Content-Disposition: attachment` with nosniff. Retention is `automation_file_retention_days` (default 30); pinning keeps a file. The Automation page's Files tab lists, shares, downloads and deletes them, and `automation.file_created` carries the download link for a Slack or email step.

## Personal access tokens

Settings > Account > API tokens mints `ift_…` tokens (shown once, stored hashed). Scopes: `events:read`, `api:read`, `api:write`, `ai:run`, `tools:execute`; a token never exceeds its owner's role, and token management itself always needs a signed-in session. The Node-RED service token is one of these; so is anything a SIEM uses to read the stream.

## The Automation page

Five sections on a collapsible sidebar, like Settings:

- **Editor** — the embedded editor (session minted automatically, refreshed while the page is open), with pop out. Users the toggle shuts out see an empty state; phones get the tables only. The editor has one theme, driven by the app: the page injects the active theme's tokens into the frame (`--if-*` variables the theme CSS reads), so it follows whichever theme the user runs; the pop-out tab falls back to the IntelFeed default look.
- **Templates** — the 61 starter flows that ship in the node package plus the built-in system flows (the same files as the editor's Import > Examples menu), listed alphabetically with category and description. Add puts one in as a disabled tab owned by the clicking user; enable it in the editor after filling in anything its nodes need. Needs editor access, since adding a template deploys a flow.
- **Flows** — every tab with its owner, state and last change; click one to open it in the editor. The list is IntelFeed's record of Node-RED's tabs: a full deploy and each Node-RED start send the whole tab list and rows for tabs that are gone are dropped, and adding, changing or removing a single tab (Templates, system flows) reports just that tab. Only the `node-red` service account or an admin may report to `POST /api/automation/editor/audit`.
- **Activity** — every IntelFeed call flows made: kind, name, status, duration, entry.
- **Files** — stored flow output: download, share with all, delete.

## Activity, audit and loop protection

- Every endpoint that acts for a flow (`X-IntelFeed-Flow` / `X-IntelFeed-Node` headers) writes an `automation_activity` row; the triage weight counts those rows per entry.
- The deploy audit (`automation.flow_deployed`), the editor session events and the whole admin audit family ride the outbox stream.
- Events caused by a flow's own calls carry `caused_by_flow` and a `depth`; emits stop past depth 5, like the old engine's chain guard, and the in node skips its own flow's events by default.

## System flows

Some of IntelFeed's own scheduled work runs as Node-RED flows rather than beat jobs, so it can be retimed or extended in the editor. They ship in `node-red/packages/node-red-intelfeed/system/` and the runtime plugin (`plugin.js`) deploys each one **enabled, once**: after the runtime starts, it adds every system flow not yet recorded in `/data/intelfeed-system-flows.json`, retrying every minute until the service token works. This covers a new install and an update of an existing one alike.

| Flow | Trigger | What it runs |
|---|---|---|
| Ransomware watchlist alerts | each `ransomware.disclosure` event | `alert_disclosure_watchers`: the in-app alert to every analyst watching the victim, the group or the victim's sector. Each disclosure alerts once (Redis key, 14 days). It returns the disclosure and the watchers (`user_id`, `username`, `reason`), so nodes after it can route the same alert elsewhere; `in_app: false` skips the in-app alert |
| Requirement expiry | daily 00:30 | `expire_requirements`: active requirements past `expires_at` become `expired`, each emitting `requirement.expired` with its owner. It returns the expired requirements with their owners, for a node that tells them |
| Daily AI summaries | daily 04:40 and 06:00 | `generate_threat_briefs` (limit 30, after the Threats ranking at 04:20), then `generate_daily_summary` (`day`: yesterday, `force`: false). A second row, disabled as shipped, listens for `daily_summary.generated`, reads the text with `get_daily_summary` and posts it to a webhook |
| Duplicate review | daily 06:30 | The `intelfeed-api` node calls `POST /api/admin/hygiene/scan-duplicates`, the same as the Review tab's Review duplicates button: the likeliest duplicate actors, malware and tools go to the model on the AI worker, and each pair it calls the same becomes a Merge proposal on the Review tab. It answers `already_running` when a run is in progress, and a 400 when `merge_review_batch_size` is 0. The settings are on the Adjudicate stage. |

Times are container time: UTC unless `TZ` is set. The two summary tools only queue work on the AI worker and refuse while the engine is stopped. The summaries feed shared parts of the app (day dividers, Morning Briefing, read-aloud, Threats rows), so their inputs are fixed; for a digest shaped your own way, build one from the entries and ai nodes (the Daily Intel Digest template). A flow edited before an update keeps its own copy: a change to a system flow's file reaches only installs that have not added it yet. Turning a prompt off under Settings > AI Configuration still stops its summaries.

Once recorded, a system flow belongs to whoever edits it: changing a time, adding nodes after a tool node, disabling the tab or deleting it all survive restarts and updates. Node ids are fixed (`if-sys-<name>-n<i>`), so a flow already present is recognised rather than added twice. A deleted one can be added back from the Templates section (category `system`). While Node-RED is down, or before its token exists, this work does not run.

## Example flows

Gather → evaluate → act, the shapes most flows take:

- **Alert on severity**: `intelfeed in` (entry.pipeline_completed, keyword `ransomware`) → `intelfeed filter` (`severity_above` ≥ 8) → `intelfeed entry` (tag) → `intelfeed format` (slack) → `intelfeed webhook`.
- **Morning digest**: `inject` (cron 0 7 * * *) → `intelfeed entries` (last 24h) → `intelfeed ai` (a briefing prompt, folded by story) → `intelfeed format` → `intelfeed webhook`.
- **Set-level work**: schedule → `intelfeed api` (list CVEs changed in a window) → `switch`/JSONata filters → `split` → act per item. Only entries get a dedicated window-query node; other objects gather through the tool and api nodes.

## Operations

- The service joins only the `automation` network (with the frontend nginx); it never reaches Postgres, Redis or Ollama. `/automation/hooks/` is blocked at nginx, so flow-built HTTP endpoints are never public.
- `update.sh` rebuilds on `node-red/**` changes. Backups include the Node-RED data volume (flows, credentials, context); the automation files volume is opt-in via `BACKUP_AUTOMATION_FILES=true` (`scripts/ops/backup.sh`).
- The old rule engine's tables are dropped at the cut-over; nothing in the repo converts old rules. An operator who wants their rules as flows converts them by hand before upgrading and imports the JSON in the editor. Rolling the release back recreates the tables empty; row data comes from a backup.
- Dependabot bumps the pinned image (`nodered/node-red`) and the node package weekly; CI tests the package and validates every example flow.
