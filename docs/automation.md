# Automation

For users, operators and contributors. IntelFeed's automation is Node-RED. Flows built in an embedded editor react to IntelFeed's events and act on it through its API. A flow is one tab in the editor. IntelFeed supplies three things: a stream of events that a flow can resume after a restart, an endpoint that runs saved AI prompts, and its tools and REST API. Node-RED supplies the wiring and the schedule.

**Contents**

- [How it fits together](#how-it-fits-together)
- [Setting it up](#setting-it-up)
- [The editor and who may open it](#the-editor-and-who-may-open-it)
- [Identity: whose rights a flow uses](#identity-whose-rights-a-flow-uses)
- [The event stream](#the-event-stream)
- [Event types](#event-types)
- [The IntelFeed nodes](#the-intelfeed-nodes)
- [Filters: the condition language](#filters-the-condition-language)
- [AI from flows](#ai-from-flows)
- [Webhooks, email and files](#webhooks-email-and-files)
- [Inbound webhooks](#inbound-webhooks)
- [Personal access tokens](#personal-access-tokens)
- [The Automation page](#the-automation-page)
- [Building flows with Claude](#building-flows-with-claude)
- [Activity, audit and loop protection](#activity-audit-and-loop-protection)
- [System flows](#system-flows)
- [Example flows](#example-flows)
- [Operations](#operations)
- [Upgrading from automation rules](#upgrading-from-automation-rules)
- [Adding an event or a node](#adding-an-event-or-a-node)

## How it fits together

Diagram: [diagrams/automation-how-it-fits.md](diagrams/automation-how-it-fits.md)

Each event is a row in `outbox_events`, written in the same transaction as the change it reports (`backend/app/services/outbox.py`). `GET /api/events/stream` replays those rows by id, so a flow that restarts picks up where it left off. Actions go the other way: the nodes call the tool registry and the REST API with one service token.

## Setting it up

The `node-red` service is part of every stack, dev and prod. It reads two values from `.env`:

| Variable | What it is | Dev stack | Prod stack |
| --- | --- | --- | --- |
| `NODE_RED_CREDENTIAL_SECRET` | The key Node-RED encrypts stored credentials with (webhook URLs and header secrets) | The compose file has a default, so nothing to set | Required. Without it the container prints one line saying so and exits (`node-red/start.sh`) |
| `NODE_RED_INTELFEED_TOKEN` | The service token Node-RED calls IntelFeed with | Run the script below | Run the script below |

`scripts/ops/nodered_token.sh` sets both. Run it on the host, with the api container up:

1. It creates the `node-red` account as an admin if it is missing. If an account of that name exists and is not an admin, the script stops and writes nothing: rename that account under Settings → Users and run it again. The api also creates the account at startup when no account has the name, and never changes an existing one.
2. It mints a new service token, revokes the account's earlier tokens, and writes `NODE_RED_INTELFEED_TOKEN` to `.env` without printing it. Running the script again therefore rotates the token.
3. On the prod stack, when `.env` has no `NODE_RED_CREDENTIAL_SECRET`, it writes one. It leaves the dev stack's default alone.
4. It prints the command that applies the change: `docker compose -f <compose file> up -d node-red`. Use `up -d`, not `restart`: a restart does not read `.env` again.

The script uses the compose file that started the running api container. Set `COMPOSE_FILE` to choose.

The script has two options:

| Option | What it does |
| --- | --- |
| `--if-missing` | Nothing when `.env` already has a token. Otherwise the same as a plain run |
| `--secret-only` | Writes `NODE_RED_CREDENTIAL_SECRET` when `.env` has none, and stops. Needs no running container. It writes only for the prod stack: with `COMPOSE_FILE=docker-compose.prod.yml` set, or with the prod stack's api running |

`update.sh` uses these options on every update, so a prod install gets its credential secret and token on the first update that needs them, and later updates never rotate the token. Rotating is always a deliberate run of the script with no option.

Never change `NODE_RED_CREDENTIAL_SECRET` once it is set. Node-RED cannot read its stored credentials with a different value, and a backup of the Node-RED volume needs the same value to restore.

**Checking it worked.** A new install's editor has no flows of its own until the installer runs. The four system flows appear under Automation → Flows within about a minute, and `docker compose logs node-red` shows `IntelFeed: installed system flow "…"` once per flow.

**Without the token** the container still reports healthy, because the healthcheck only asks Node-RED itself (`http://127.0.0.1:1880/automation/hooks/healthz`). But flows cannot call IntelFeed, the system flows are not installed (the installer retries every minute and logs `IntelFeed: system flow install or list sync failed, retrying`), and the Editor tab says the editor is not reachable.

**When it does not work.** [The Editor tab is blank or says it is not reachable](guide/troubleshooting.md#the-editor-tab-is-blank-or-says-it-is-not-reachable) and [An automation flow stopped firing](guide/troubleshooting.md#an-automation-flow-stopped-firing) list the checks. For a webhook that does not arrive, see [Webhook not firing](integrations.md#webhook-not-firing).

Flow context is stored on disk (`/data/context` in the `nodered_data` volume) by default, so state a flow keeps between runs survives a restart. A flow can pick the `memory` store for scratch values.

## The editor and who may open it

The editor is embedded on the Automation page as an iframe of `/automation/`, with a pop-out link. It has no login of its own:

1. The page calls `POST /api/automation/editor/session`. If the caller may open the editor, the API stores an opaque id in Redis (hashed, 12 hours) and sets the HttpOnly `if_nr` cookie, scoped to `/automation/`. The cookie is `Secure` when the site is served over TLS.
2. The frontend nginx copies that cookie into the `X-IntelFeed-Automation` header on every proxied editor request, replacing anything the client sent under that name.
3. Node-RED sends the header's value to `POST /api/automation/editor/introspect`, which answers `{username, permissions}` or 404. Only the `node-red` account may call introspect. Node-RED caches each answer for 30 seconds.
4. A request that sends a body is checked before the body is read: nginx answers 401 when it has no `if_nr` cookie, and Node-RED answers 401 when IntelFeed does not accept its credential. So Node-RED never reads a request body from someone who is not signed in to the editor.

Signing out or changing the password ends that user's editor sessions. A deactivated account or a changed access setting locks the editor within 30 seconds. While the api is not answering, a user it accepted in the last 5 minutes stays signed in; only a 401, 403 or 404 from introspect ends the session.

**Flow Editor Access** (Settings → Users, setting `automation_editor_access`) has two values: `admins` (the default) and `all_users`. It decides who may:

- open the editor and add templates,
- read the Flows list and the Activity log,
- manage inbound webhooks,
- store, list, change and delete automation files, and manage their public links (downloading a file by id needs only a sign-in, and the file must be the caller's own or shared with all),
- see the Automation Activity dashboard widget,
- use the flow tools and the inbound webhook tools (see [Building flows with Claude](#building-flows-with-claude)),
- call the `send_email` and `send_webhook` tools.

Without it, the routes answer 403 and the tools return an error. The Events section of the Automation page is open to every signed-in user.

The editor is one shared workspace. Everyone allowed in can change any flow, reuse any stored webhook credential, and use every node, including the code nodes (`function`, `exec`, `file`, `intelfeed python`). With `all_users`, every active account can therefore run admin tools through a flow. Choose `all_users` only when every account is trusted with admin rights.

Anyone who can open the editor can read the service token, because a function, exec or python node can read the container's environment. This is accepted: editor access is admin access. **Rotate the service token when someone who had editor access leaves** (see [Operations](#operations)).

**Installing nodes.** Everyone allowed into the editor can add node packages under ☰ → Manage palette → Install, upload a package `.tgz`, and remove packages. A package runs inside the Node-RED container with the same access as a function node, so installing one is as trusted as writing code in a flow. Packages go into the `nodered_data` volume (`/data/node_modules`), so they survive a restart and an image rebuild, and the nightly backup archives them with the flows. npm in the image skips any release less than 7 days old (`min-release-age=7` in `node-red/npmrc`): a package whose newest release is younger installs the release before it, or fails if there is none. A flow imported with a node type that is not installed shows it as unknown until someone installs the package; nothing is installed automatically. A function node cannot load npm modules of its own. Projects and diagnostics are off (`node-red/settings.js`).

## Identity: whose rights a flow uses

- **One service token.** The container holds `INTELFEED_TOKEN` (set from `NODE_RED_INTELFEED_TOKEN` in `.env`), a personal access token of the `node-red` account. Every IntelFeed call a node makes uses it.
- **Every flow runs with admin rights.** The `node-red` account is an admin in both access modes, and nothing narrows the token. A flow can call admin tools and admin API routes and receives admin events.
- **The owner's role is never checked.** A flow's call passes every flow-editor-access and role check, whoever owns the tab and whatever Flow Editor Access is set to: the flow tools, the inbound webhook tools, `send_email`, `send_webhook`, email attachments, intel profiles and public file links.
- **A tab's owner is the last person who changed it.** Node-RED reports each deploy to `POST /api/automation/editor/audit`, which records the owner in `automation_flows`. The Flows list shows the owner in the **Acts for** column.
- **The owner decides whose per-user data a flow's calls use**, not what the flow may do. Tool calls, AI runs, facts and stored files act as the owner: their tags, read state and watches, their name on AI runs, and their name in the activity log. If the owner is deactivated or the tab has no owner, the call acts as the `node-red` account.
- **Other REST routes act as the `node-red` account.** Only four kinds of call are attributed to the owner: `/api/tools/execute`, `/api/ai/runs`, the facts routes (`/api/automation/facts`) and `/api/automation/files`. A call the `intelfeed api` node makes to any other route, and the `intelfeed link` node's calls to `/api/automation/links`, act as the `node-red` account and write no activity row.
- **The flow headers are trusted only from the `node-red` account.** Nodes name their tab and node in `X-IntelFeed-Flow` and `X-IntelFeed-Node`. From any other caller the headers are ignored and the caller acts as themselves (`backend/app/services/automation_identity.py`).

## The event stream

`GET /api/events/stream` is a server-sent event stream. It accepts a session JWT, or a personal access token with both the `events:read` and `api:read` scopes.

- An event carries an `id:`. Resume with `?after=<id>` or the `Last-Event-ID` header. With no cursor the stream starts from now. `?after=0` replays everything kept.
- Delivery is at least once, and almost always in id order. The exception is a transaction that stays open more than 5 seconds after writing an event, such as a feed fetch that inserts its articles and then downloads their full text. The stream does not wait for it: later events are sent meanwhile, and that transaction's events are sent when it commits, out of id order. Until then events are sent with no `id:`, so the consumer's cursor stays below them and a reconnect replays them all. Each event's own id is in its data; the `intelfeed in` node uses it to drop an event it has already handled.
- `?types=a,b` filters by type on the server.
- Each event has an audience, and the stream sends a caller only what they may see:

  | Audience | Who receives it |
  | --- | --- |
  | `feed` | Readers who can see the article's feed |
  | `owner` | The user the event is about, and admins |
  | `admin` | Admins, which includes the `node-red` account |
  | `all` | Every signed-in user |

- Events are kept for **Event Stream Retention** days (Settings → Engine → Maintenance → Retention, setting `outbox_retention_days`, default 14). A cursor that cannot be resumed from gets a `stream.reset` frame first: it is older than the oldest kept row, or above the newest id because the database was restored from an older copy. In the second case the stream goes on from the newest id.
- While the stream has nothing to send, it sends a `stream.position` frame with the id of the newest event it has checked. That id counts events the caller did not receive because of their type or audience. The frame is sent at most every 15 seconds, and only when the id has changed. A consumer saves it as its cursor, so one that listens for a rare event type still resumes from a recent id.
- Every 60 seconds the stream checks its caller again. It closes when the account is deactivated or the token is revoked or expired, and a changed role changes which events are sent.
- Each event's data is `{id, type, occurred_at, entry_id, feed_id, subject_type, subject_id, audience, caused_by_flow, depth, payload}`. Payloads carry ids, labels and scores. They never carry article bodies or secret values.

Because flows run as an admin, a flow receives every event, including `owner` events for every user.

**How the in node resumes.** The `intelfeed in` node stores its position in the stream (the last event it handled, or the last `stream.position` it was sent) and asks for the events after it when it reconnects: after a Node-RED restart, a redeploy, or a flow that was disabled and is enabled again. **Catch up after downtime (minutes)** limits how much of that gap is replayed. Events that occurred longer ago than that when the node reconnected are skipped, and the node logs how many. The default is 60, also when a flow built outside the editor leaves the field out. `0` skips everything missed, and an empty field replays all of it. After a `stream.reset` the node stays connected and handles what IntelFeed still has, within the same limit. A node that has never run starts with the next event.

**Waiting for queued work.** Routes and tools that start background work answer at once with a `task_id`. When a run that someone started finishes, IntelFeed emits `job.completed` with the same `task_id`, the job name (`job`), the task's result (`result`: the `status` the task returned, such as `ok` or `disabled`, or null when it returned none) and its counts (`counts`). A failure emits `job.failed` instead. A flow that needs the result listens for those and matches on `event.payload.task_id` or `event.payload.job` (see [engine.md](engine.md#job_runs--job-history)). Runs started by the beat schedule emit `job.failed` on failure but never `job.completed`.

## Event types

The `intelfeed in` node's **Add event type** list offers these types in the same groups. The Payload column lists the payload's keys; an empty cell means the event carries only its ids, or a payload that varies.

An analyst action fires its event whether it came from the app, the REST API or a registry tool: `entry.starred`, `entry.tagged`, `entry.noted`, `campaign.entry_added`, `requirement.fulfilled`, `relationship.created`, `entity_link.false_positive` and `threat_board.tracked` (`backend/app/services/analyst_events.py`).

### Entries

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `entry.created` | feed | A new article is stored | `title` |
| `entry.pipeline_completed` | feed | The article's pipeline stages have finished: its dictionary links, indicators and score exist. The usual trigger for a flow. What the AI analysis finds (more entities and indicators, the summary) arrives later, with `entry.analyzed`; `analysis` says whether one is queued | `priority_score`, `scored`, `analysis` (the queue status, or null when no analysis will run) |
| `entry.scored` | feed | The pipeline's score stage saved the article's score. The rescore jobs do not emit it | `priority_score`, `signals` |
| `entry.surfaced` | feed | A new score crossed the Radar threshold | `priority_score`, `threshold` |
| `entry.analyzed` | feed | The one-pass AI analysis was saved | `stored` |
| `entry.analysis_failed` | admin | The AI analysis failed | `error` |
| `entry.content_changed` | feed | A refetch found changed content | `title` |
| `entry.source_edited` | feed | A Telegram message behind the article was edited | `title` |
| `entry.source_deleted` | feed | A Telegram message behind the article was deleted | `title` |
| `entry.translated` | feed | The article was translated, by the pipeline or on demand from the reader or a tool | `from`, `to` |
| `entry.starred` | owner | A user starred the article: the star button, the bulk action or a tool | |
| `entry.tagged` | owner | A user added tags: on one article, in bulk, from the browser extension or with a tool. One event per article | `added`, `tags` (the names), `tag_ids` |
| `entry.noted` | owner | A user wrote a note | `note_id` |

### Entities

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `threat_actor.created` | all | A threat actor is created, by any path (extraction, a feed sync, the profile page, a merge or reclassify that makes a new row) | `name`, `entity_type` |
| `malware.created` | all | A malware family is created | `name`, `entity_type` |
| `tool.created` | all | A tool is created | `name`, `entity_type` |
| `vendor.created` | all | A vendor is created | `name`, `entity_type` |
| `product.created` | all | A product is created | `name`, `entity_type` |
| `ttp.created` | all | A technique is created: the ATT&CK catalogue sync, or an article naming a technique id IntelFeed did not have | `name`, `technique_id`, `entity_type` |
| `threat_actor.updated`, `malware.updated`, `tool.updated`, `vendor.updated`, `product.updated`, `ttp.updated` | all | A descriptive field of the entity changed (name, aliases, description, type, country, motivation and the like), whoever changed it: the profile page, a tool, enrichment, a merge. Counters and timestamps that change with every article do not count | `name`, `entity_type`, `fields` (the names of what changed), `by_user_id` (null for background work) |
| `threat_actor.deleted`, `malware.deleted`, `tool.deleted`, `vendor.deleted`, `product.deleted`, `ttp.deleted` | all | The entity was deleted. `reason` is `merged` or `reclassified` when it went away as part of one (`entity.merged` / `entity.reclassified` say into what), null for a plain delete | `name`, `entity_type`, `reason`, `by_user_id` |
| `entity.creation_refused` | admin | The creation guards blocked a new entity | `name`, `reason`, `source` |
| `entity.merged` | all | Two entities were merged, whoever did it: a merge screen, a tool, a Review apply, the duplicate review or the adjudicate stage. The subject is the entity that was kept | `merged_away`, `merged_away_name`, `name`, `entity_type` |
| `entity.reclassified` | all | An entity moved to another type, by any of the same paths. The subject is the entity it became | `from_type`, `from_id`, `name` |
| `entity.aliases_changed` | all | An entity's alias list changed, whoever changed it: a profile edit, a tool, enrichment, a merge, an applied proposal | `added`, `removed`, `name` |
| `entity.enriched` | all | Enrichment filled fields | `fields` |
| `entity.field_claimed` | all | A source claimed a value for a field for the first time. The same source repeating the same value (a nightly enrichment refresh) emits nothing | `field`, `source_kind` |
| `entity.description_refreshed` | all | The AI description was rewritten | `name` |
| `entity_link.created` | feed | The autolinker linked an entity to an article | `name`, `tier`, `confidence` |
| `entity_link.false_positive` | all | A link was marked a false positive | `value`, `scope` |
| `proposal.created` | admin | A proposal was filed in the Review queue and waits for a person. One event per entity and kind in a run | `action`, `proposal_id`, `by_user_id` |
| `proposal.applied` | admin | A Review proposal was applied: by a person from any Apply button, or by the adjudicate stage on its own (`by_user_id` is then null) | `action`, `proposal_id`, `by_user_id` |
| `proposal.dismissed` | admin | A Review proposal was dismissed, of any kind | `kind`, `by_user_id` |
| `relationship.created` | all | A relationship was added by hand | `relationship_id`, `type`, `target_type`, `target_id`, `origin` |
| `relationship.confirmed` | all | A user confirmed a relationship, singly or with Confirm all | `relationship_id`, `type`, `target_type`, `target_id`, `by_user_id` |
| `relationship.rejected` | all | A user rejected a relationship, singly or with Reject all | `relationship_id`, `type`, `target_type`, `target_id`, `by_user_id` |
| `relationship.deleted` | all | A user deleted a relationship | `relationship_id`, `type`, `target_type`, `target_id`, `by_user_id` |
| `relationship.verdict_changed` | all | Settlement changed a relationship's verdict | `verdict`, `previous`, `confidence`, `source_type`, `source_id`, `target_type`, `target_id`, `relationship_type` |
| `watch.entity_mentioned` | owner | An article mentions an entity the user watches. One event per watching user | `name`, `title`, `dedupe_key` (the same for every watcher of one mention), `first_for_entry` (true on one of them) |
| `stack.product_mentioned` | owner | An article mentions a product in the user's stack. One event per user with the product | `name`, `title`, `dedupe_key`, `first_for_entry` |

### Observables

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `observable.created` | feed | A new observable row is written | `kind`, `value`, `door`, `confidence`, `role` |
| `observable.captured` | feed | An article gained observables (AI analysis, an indicator file the publisher links from the article, a curated indicator list, adjudication or an analyst promote). One event per article, never one per value | Counts, under keys that depend on the source. AI analysis: `observables`, `scripts`, `host_observables`. A publisher file or a curated list: `door` (`publisher` or `ioc_list`), `publisher_iocs`, `feed_iocs`. Adjudication and promote: `observables` |
| `observable.status_changed` | all | Nightly confidence decay moved an observable to another status | `kind`, `value`, `from`, `to` |
| `observable.sighted` | feed | An article mentions indicators that were already in the ledger. One event per article | `sighted` (how many) |
| `observable.denied` | all | An admin ruled the value must never be captured or exported again. A flow that pushed it to a blocklist pulls it back here | `kind`, `value`, `role`, `by_user_id` |
| `observable.allowed` | all | That ruling was lifted | `kind`, `value`, `role`, `by_user_id` |
| `observable.deleted` | all | The ledger row was deleted | `kind`, `value`, `role`, `by_user_id` |

### CVEs

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `cve.created` | all | A CVE row is created | `created_via`: `ai_extraction`, `auto_link`, or null (KEV sync, a CVE added on its profile page, a rule import) |
| `cve.updated`, `cve.deleted` | all | As for the other entity kinds above. For a CVE the watched fields are description, aliases, severity, CVSS score, exploit status, KEV flag and due date, and the Metasploit module | `name` (the CVE id), `entity_type`, `fields` / `reason`, `by_user_id` |
| `cve.cvss_changed` | all | The CVSS score changed, whoever wrote it (NVD, another source, an analyst). `from` is null for a CVE's first score | `from`, `to` |
| `cve.epss_jumped` | all | EPSS crossed the configured floor from below, by a step of any size, including a first score above it | `from` (null for a first score), `to`, `threshold` |
| `cve.exploit_status_changed` | all | The exploit status changed | `from`, `to`, `source` (`kev`, `github_poc`, `metasploit` or `manual` for an analyst's edit) |
| `cve.poc_published` | all | Public proof-of-concept code was found | `count`, `urls` |
| `cve.kev_added` | all | The CVE was added to CISA KEV | `cvss`, `vendor`, `product`, `name`, `date_added`, `due_date`, `ransomware_use` |
| `cve.risk_tier_changed` | all | The risk tier changed | `from`, `to`; when an EPSS score crossing the floor caused it, also `reason` (`epss`) and `epss` |
| `cve.nickname_learned` | all | A nickname was learned from several feeds | `nickname`, `feeds` |
| `cve.affects_stack` | owner | A CVE affects a product in the user's stack: when the CVE's affected products are first read, or when an older row is matched to the product later | `product`, `product_id` |

### Correlations

An event about an article has audience `feed` (it follows who may see the article's feed), and one with no article has audience `all`. `correlation.requirement_match` goes to the requirement's owner only when it has one, since it names the requirement. All carry the payload `source_label`, `related_type`, `related_id`, `related_label`, `context`, `severity`. They are the events on the Correlations page (`backend/app/intelligence/correlation_events.py`).

| Event | When it fires |
| --- | --- |
| `correlation.new_ttp_for_known_actor` | An article links a known actor to a technique it was not linked to |
| `correlation.new_ttp_for_known_malware` | The same, for malware |
| `correlation.new_malware_for_known_actor` | An article links a known actor to malware it was not linked to |
| `correlation.actor_malware_cooccurrence` | An actor and malware appear together |
| `correlation.coverage_gap` | A technique in an article has no detection rule |
| `correlation.new_intel_for_rule` | New reporting on a technique that a rule covers |
| `correlation.requirement_match` | An article matches an intelligence requirement |
| `correlation.exploit_status_change` | A CVE's exploit status changed |
| `correlation.cve_score_change` | A CVE's CVSS or EPSS score changed |
| `correlation.new_exploit_discovered` | An exploit was found for a CVE |
| `correlation.kev_addition` | A CVE was added to CISA KEV |
| `correlation.feed_stale` | A feed has produced nothing for too long |
| `correlation.feed_error` | A feed keeps failing |

### Detection

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `rule.created` | all | A detection rule is stored | `title`, `rule_type`, `severity` |
| `rule.versioned` | all | A rule gets a new version | `version_number` |
| `rule.status_changed` | all | A rule moved between draft and published: the status toggle, the rule editor, a bulk update or a tool | `title`, `rule_type`, `is_draft`, `by_user_id` |
| `rule.deleted` | all | A detection rule was deleted. Deleting every rule at once emits none | `title`, `rule_type`, `by_user_id` |
| `hunt_pack.drafted` | all | A hunt pack draft finished | `entity_key`, `scope`, `append` |
| `threat_board.tracked` | all | A user started tracking a row on the Threats board | `label`, `by` |
| `threat_board.reopened` | all | New activity reopened a closed Threats row | `entity_type`, `entity_key` |

### Signals and requirements

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `signal.fired` | feed | A signal fired on an article for the first time: when the article is first scored, or on a later rescore (a CVE it names is added to KEV days afterwards). One event per signal | `signal_type`, `score`, `explanation` |
| `radar.feedback` | owner | A user voted on a Radar item | `verdict` |
| `requirement.created` | owner, or all when it has no owner | An intelligence requirement was created | `title`, `priority`, `status` |
| `requirement.matched` | owner, or all when the requirement has no owner | An article matched a requirement, by the matcher or by an analyst (`match_type` `manual`) | `title`, `match_type`, `matched_on`, `relevance` |
| `requirement.fulfilled` | all | A requirement was marked fulfilled | `title`, `report_id` |
| `requirement.expired` | owner, or all when the requirement has no owner | A requirement passed its expiry date | `title`, `owner_user_id` |

### Story threads

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `thread.created` | all | A story thread is created | `title`, `slug` |
| `thread.entry_added` | feed | An article joined a thread | `role` |
| `thread.peaked` | all | A thread reached a new peak of activity | `title`, `peak_at`, `previous_peak_at` |
| `thread.merged` | all | Two threads were merged | |
| `thread.narrated` | all | A thread's narrative was written | |
| `thread.went_dormant` | all | A story went quiet: no new article for the dormancy window. It keeps its page and stops taking new articles | `title`, `slug`, `entry_count`, `source_count`, `last_seen` |
| `thread.tagged` | owner | A user added tags to a story | `added`, `tags`, `tag_ids` |

### Ransomware

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `ransomware.disclosure` | all | A leak-site disclosure is recorded | `group_id`, `group_name`, `disclosure_id`, `victim_name`, `victim_domain`, `sector`, `country_id`, `posted_at` |
| `ransomware.victim_created` | all | A new victim is recorded | `name`, `sector`, `domain` |
| `ransomware.group_created` | all | A new group is recorded | `name`, `source` |

### Analyst activity

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `comment.created` | all | A comment is posted. The event carries the article when the comment is on one | `comment_id`, `by`, `reply` |
| `user.mentioned` | owner | A comment mentions the user. The event carries the article when the comment is on one | `comment_id`, `by`, `mentioned` |
| `campaign.entry_added` | all | An article joined a campaign, by any path: added by hand, in bulk, with a tool, or collected by a saved search or a campaign source. At most 50 per campaign in one run; the rest are one `campaign.entries_added` | `origin` (`manual` or `auto`), `added_by` |
| `campaign.entries_added` | all | A run added more than 50 articles to one campaign (a first sync): the count past the 50 announced one by one | `count`, `total` |
| `campaign.created` | all | A campaign was created | `name`, `status`, `tlp_marking`, `by_user_id` |
| `campaign.status_changed` | all | A campaign's status changed, for example to closed | `name`, `from`, `to`, `by_user_id` |
| `campaign.deleted` | all | A campaign was deleted | `name`, `by_user_id` |
| `share.created` | admin | A public share link was created, for an article, a note, a report, a story or a copilot conversation. The event carries ids, never the link's token | `kind` (`entry`, `note`, `report`, `story`, `conversation`), `created_by`, `by_user_id` |
| `share.revoked` | admin | A share link was revoked | `kind`, `created_by`, `by_user_id` |

### AI and reports

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `ai_run.completed` | owner | A prompt run finished or failed | `task_name`, `status`, `flow_id` |
| `daily_summary.generated` | all | The daily summary task wrote a summary | `status`, `day` (the day summarised, `YYYY-MM-DD`), `generated`, and `themes_backfilled` when the run also filled in themes for earlier days |
| `threat_brief.generated` | all | The Threats brief task wrote at least one brief | `rows`, `generated`, `cached`, `skipped` |
| `report.generated` | owner | An intel report finished generating | |
| `report.published`, `report.archived` | owner, or all when the report has no owner | An intel report was published or archived, from the app or a tool | `title`, `template`, `version`, `tlp_marking`, `by_user_id` |
| `automation.file_created` | owner, or all when the file is shared with all | A flow stored a file | `filename`, `size`, `content_type`, `flow_id`, `download` |
| `automation.file_link_created` | owner | A public link to a stored file was created | `link_id`, `file_id`, `flow_id`, `node_id`, `expires_at` |
| `automation.file_link_revoked` | owner | A public link was revoked. Revoking every link at once emits one event, to the admin who did it | `link_id`, `file_id`. For revoke-all: `file_id` (null) and `count` |

### Inbound webhooks (admin)

| Event | Audience | When it fires | Payload |
| --- | --- | --- | --- |
| `webhook.received` | admin | An outside system posted to an [inbound webhook](#inbound-webhooks) and the request passed verification. The subject is the webhook (`subject_type` `webhook`, `subject_id` its id) | `webhook_id`, `name`, `delivery_id`, `content_type`, `size`, `headers` |

### Operations (admin)

All have audience `admin`.

| Event | When it fires | Payload |
| --- | --- | --- |
| `job.completed` | A job that someone started finished | `task_id`, `job`, `task_name`, `by`, `duration_ms`, `result`, `counts` |
| `job.failed` | Any job failed | `task_id`, `job`, `task_name`, `by`, `error` |
| `source.synced` | An enrichment source's job finished successfully | `source`, `counts` |
| `pipeline.stage_failed` | A pipeline stage failed for an article | `stage`, `error` |
| `ingest.batch_completed` | Every file of a bulk ingest batch is done. When the last two items finish at the same moment the event can arrive twice | |
| `engine.stopped`, `engine.started` | The Stop engine switch changed | |
| `enrichment.paused`, `enrichment.resumed` | Pause all sources changed | |
| `enrichment.breaker_opened` | A source's circuit breaker opened | `mode`, `seconds` |
| `enrichment.credential_rejected` | A source turned its key down | `status`, `message` |
| `feed.auto_paused` | A feed was paused after repeated failures | `title`, `last_error`, `failures` |
| `feed.recovered` | A feed that had failed fetched again. `failures` is how many fetches in a row failed; 1 is a single timeout | `title`, `failures` |
| `feed.fetch_failed` | A feed's fetch failed after a good one. Once per failure streak, not once per failed fetch | `title`, `feed_type`, `error` (cut to 200 characters, no URL query string) |
| `feed.created` | A feed was added, by any path: the form, OPML import, a starter pack, a tool, a discovered channel | `title`, `feed_type`, `by_user_id` |
| `feed.paused`, `feed.resumed` | An admin paused a feed for everyone, or a feed was brought back to fetching (including after an automatic pause) | `title`, `feed_type`, `by_user_id` |
| `feed.removed` | A feed was archived: removed for everyone, or its last reader left | `title`, `feed_type`, `by_user_id` |
| `feed.url_auto_updated` | A feed's URL was replaced automatically | `title`, `from`, `to` (scheme, host and path; no query string) |
| `telegram.channel_discovered` | A link to a new Telegram channel was found (audience `all`) | `handle`, `url` |
| `ai.budget_exhausted` | The daily AI budget is spent. Once a day per task | `spent_today`, `budget` |
| `ai_provider.paused` | A provider was paused after failures | `name`, `paused_until` |
| `adjudication.breaker_tripped` | The adjudicator's breaker stopped it | `mean_ratio`, `runs` |
| `cli_signin.expired` | A CLI provider's sign-in stopped being valid | |
| `ratelimit.hit` | A caller was rate limited. Client IPs are hashed | `bucket`, `identity`, `path` |
| `ratelimit.fail_open` | The rate limiter could not reach Redis and let a request through | `bucket`, `path` |

### Audit (admin)

All have audience `admin`. A SIEM can read this set straight from the stream with an admin's personal access token that has the `events:read` and `api:read` scopes.

| Event | When it fires |
| --- | --- |
| `auth.login_succeeded`, `auth.login_failed`, `auth.login_refused_disabled`, `auth.logout` | Sign-in and sign-out |
| `auth.registered`, `auth.registration_refused` | Account registration |
| `auth.password_changed`, `auth.password_change_failed` | A user changed, or failed to change, their password |
| `auth.refresh_reuse_detected` | A refresh token was used twice |
| `authz.admin_denied` | A non-admin called an admin route |
| `user.role_changed`, `user.deactivated`, `user.reactivated`, `user.deleted`, `user.password_reset_by_admin` | An admin changed an account |
| `impersonation.started`, `impersonation.refused_action` | An admin started viewing as a user, or tried a refused action while doing so |
| `api_token.created`, `api_token.revoked` | Personal access tokens |
| `settings.changed`, `settings.reset`, `public_rss.token_rotated` | System settings. A changed secret is reported as changed, never by value |
| `backup.config_exported`, `backup.config_imported`, `export.bulk`, `logs.truncated` | Configuration backup, bulk export, log truncation |
| `tool.executed`, `tool.refused` | A registry tool that changes data ran, or a tool call was refused |
| `automation.flow_deployed` | A user deployed flows (`username`, `tabs`) |
| `automation.deleted` | A flow ran a delete tool (`flow_id`, `node_id`, `tool`) |
| `outbound.blocked` | The outbound guard refused a URL (`host`, `reason`) |
| `public.write_refused`, `public.payload_refused` | Public read-only mode refused a request |

## The IntelFeed nodes

The package `node-red-intelfeed` is built into the image and ships 17 nodes. Each has help text in the editor. No node has a server or credentials field: the address and the token come from the container.

| Node | Does |
| --- | --- |
| intelfeed in | Receives events. Fields: Event types, Keyword (text or regex over title and text), Min CVE severity (low, medium, high or critical), Attach facts (loads the article's facts into `msg.entry`; see [Filters](#filters-the-condition-language)), Catch up after downtime (minutes). Keeps its stream cursor in the file context store |
| intelfeed webhook in | Starts a flow from one [inbound webhook](#inbound-webhooks), picked from a list. `msg.payload` is the request body |
| intelfeed facts | Loads `msg.entry` or `msg.entries` for the ids on the message |
| intelfeed entries | Returns the articles that match a search query in the last N hours, for digests |
| intelfeed filter | Tests the conditions over `msg.entry`. Two outputs: match and no match |
| intelfeed entry | Tag, untag, priority tag, mark read, star, bookmark, hide, note |
| intelfeed extract | Runs one extraction per node: TTPs, CVEs, threat actors, malware or detection rules. Detection rules finds rules already written in the article |
| intelfeed ai | Runs a prompt from AI Configuration → Prompts through `POST /api/ai/runs` and waits for the result |
| intelfeed collect | Tracks on the Threats board, adds to a campaign, or creates an intel report |
| intelfeed format | Turns markdown into Slack blocks, Discord embeds or plain JSON, split at the platform's limits |
| intelfeed webhook out | POSTs `msg.payloads` through IntelFeed. The URL and one secret header are node credentials |
| intelfeed email | Sends through the SMTP settings in Settings → System. `{{…}}` templates. Can attach a stored file |
| intelfeed file | Saves `msg.payload` as a file in IntelFeed |
| intelfeed link | Creates, lists or revokes public file links. Create takes `msg.file_id` or a file node's newest file, and sets `msg.publicUrl` and `msg.link_id` |
| intelfeed tool | Runs any registry tool. The arguments are parsed as JSON before `{{…}}` is filled in, so every placeholder sits inside a quoted string and a value from the message cannot add or change an argument. A string that is only one placeholder keeps the value's type. A tool failure is a node error |
| intelfeed api | Calls any REST operation. The form has one field per path parameter, query parameter and body field of the chosen operation. A body typed as JSON follows the tool node's `{{…}}` rules. The sign-in, token, editor-session and user-administration (`/api/admin/users`) routes are refused |
| intelfeed python | Runs Python code on the message, like a function node: the code changes the dict `msg` and returns it, or returns `None` to send nothing. Each message runs in its own `python3` process (`node-red/packages/node-red-intelfeed/lib/python.js`) with a time limit (30 seconds by default). The standard library only. The code's environment holds `PATH`, `HOME`, `TZ`, `LANG`, `INTELFEED_API_URL` and `INTELFEED_TOKEN`, and nothing else from the container. `print()` output shows in the Debug sidebar |

The edit forms read this instance's configuration:

- The ai node's Prompt field lists the prompts under AI Configuration → Prompts, with each one's description.
- The tool node's picker groups tools by API section, under the same headings as the api node's operation picker (the area of each tool is set in `backend/app/tools/areas.py`).
- The tool node shows one typed field per parameter of the chosen tool. Each field takes a message property, a literal or JSON, and a parameter with a fixed set of values is a dropdown of them. Parameters such as `entry_id` default to `msg.entry_id`, so a tool node wired after an in node needs no typing. A parameter left empty is not sent, and the tool uses its own default. An optional true/false parameter has a third choice, "not set", which also sends nothing.
- The filter node is a condition builder: one row per condition, joined by "every condition" or "any condition".
- The api node has an operation picker grouped by API tag, read from this instance's OpenAPI document (`node-red/packages/node-red-intelfeed/lib/openapi.js`). Picking an operation fills Method and Path and shows the same typed fields as the tool node, in three groups: path parameters, query parameters and body fields, each with its description and default. A path parameter shows in the path as `{name}` and takes its value from the field of that name. The Body field, which takes JSON as text, shows only when the operation's body has no named fields or the path is typed by hand.
- The collect node lists campaigns.
- The in node's Add event type list holds the [event types](#event-types).
- The webhook in node lists the inbound webhooks by name.

The lists come from `/automation/intelfeed-options/…`, which the runtime plugin serves by reading IntelFeed with the service token. A prompt added in Settings shows up the next time a form opens.

The in node skips events its own flow caused, other than the result of a job it queued (see [loop protection](#activity-audit-and-loop-protection)).

**Working on outside material.** A flow can fetch material with Node-RED's own nodes (`http request`, `inject`) and run IntelFeed's analysis over it without storing anything. The ai node runs any prompt over message content. Three tools answer from supplied text alone: `scan_text_for_entities` (the autolinker's dictionary), `extract_iocs_from_text` (the IOC pattern scanner, with known values marked) and `extract_detection_rules_from_text` (the rule extractors, validated). Anything that should be kept goes through ingest, where the full pipeline handles it.

**Inbound HTTP goes through IntelFeed, not Node-RED.** An outside system posts to an [inbound webhook](#inbound-webhooks), and the flow starts from the `intelfeed webhook in` node. Nothing under `/automation/hooks` is served from outside the container. nginx, the Vite dev proxy and Node-RED's own settings each refuse it, matching the path without regard to case. `http in` and websocket nodes therefore cannot be reached from a browser or another host.

Import → Examples in the editor lists the 60 starter flows by category.

## Filters: the condition language

The filter node tests its conditions against an article's facts: the JSON object that `GET /api/automation/entries/{id}/facts` returns, with the article's title, summary, links, feed, entities, CVEs, observables, signals and priority score, and the tab owner's read, star, bookmark, tag and watched-entity state. The same object is `msg.entry` in a flow. It includes `url` (the source article) and `app_url` (the article's page in IntelFeed, absolute when `PUBLIC_BASE_URL` is set), which a template uses as `{{entry.app_url}}`. The 14 conditions, by their label in the builder and their `type` in the saved JSON:

| Label | Type | Fields |
| --- | --- | --- |
| From feeds | `feed_matches` | Feeds, Categories |
| Content contains | `content_contains` | Pattern, Regex |
| CVE severity at least | `severity_above` | Min CVSS (a number) |
| Author matches | `author_matches` | Authors |
| Has tag | `tag_matches` | Tags |
| Feed type | `feed_type_matches` | Types |
| Read state | `is_read` | Is read |
| Star state | `is_starred` | Is starred |
| Bookmark state | `is_bookmarked` | Is bookmarked |
| Has a note | `has_note` | |
| Priority score at least | `priority_score_above` | Min score |
| Has a signal | `has_signal` | Signal types |
| Mentions a watched entity | `entity_watchlisted` | |
| Has an observable | `has_observable` | Kinds, Roles, Sources, Min confidence, Skip infrastructure |

Groups nest in the JSON as `{"operator": "AND"|"OR", "conditions": […]}`. The builder edits one flat group; nested groups are edited as JSON in the node.

A condition that cannot be evaluated is an error on the node. It is never treated as "no match". The node's status names the condition that decided.

The per-user conditions (read, star, bookmark, tags, watched entities) test the tab owner's data. `has_note` is true when any user has a note on the article.

## AI from flows

`POST /api/ai/runs` is the AI run gateway. It queues a built-in or custom prompt from AI Configuration → Prompts on the `ai` queue, the single worker that paces every model call. `GET /api/ai/runs/{id}` returns the result. The ai node does both and waits.

- A flow can run only prompts that exist under Prompts. Every prompt a flow runs is therefore visible, versioned and assigned to a model in one place.
- A run over several articles (`entry_ids`) uses one article per story unless `fold_threads` is false.
- Text variables the caller supplies are fenced as untrusted input.
- A run from a flow is recorded as automation work of the tab owner (`Caller.automation`, `backend/app/ai/caller.py`). It is not treated as that person running a prompt themselves.
- `POST /api/ai/runs` counts against the AI rate limit: 20 requests a minute per caller, and every flow shares one caller, the `node-red` account. `GET /api/ai/runs/{id}` does not count. The ai node waits and asks again when it gets a 429, until its own time limit.
- Runs are refused with a 409 while the engine is stopped.

## Webhooks, email and files

**Webhooks.** The webhook out node keeps its URL and one secret header as Node-RED credentials. The POST itself goes through IntelFeed's `send_webhook` tool, so:

- the outbound guard applies: private ranges are allowed unless `WEBHOOK_ALLOW_PRIVATE_NETWORKS=false` is set in `.env`, and loopback and link-local addresses (which include the cloud metadata service) are always refused (see [Network safety](integrations.md#outbound-integrations-intelfeed--external-systems));
- every post writes an activity row;
- an `idempotency_key` makes a retry safe for 24 hours.

Anyone who can open the editor can wire a new flow into an existing webhook node and so post to its URL, without seeing the URL.

**Email.** The email node goes through the `send_email` tool and the SMTP settings in Settings → System. It renders markdown and can attach a stored file. A person who calls `send_email` must own the file or be an admin, or the file must be shared with all. A flow's call can attach any stored file.

**Files.** A flow stores a file with the file node (`POST /api/automation/files`).

- Allowed types: csv, tsv, json, ndjson, md, txt, html, pdf, xlsx, zip, stix.
- Size cap: **Automation File Size Limit** (`automation_file_max_mb`, default 25).
- Retention: **Automation File Retention** (`automation_file_retention_days`, default 30). Pinning a file keeps it. Unpinning gives it the default retention from that moment.
- Both settings are under Settings → Engine → Maintenance → Retention.
- Downloads are always sent as attachments with `nosniff`.
- The dev stack keeps the files in `backend/automation_files`. The prod stack bind-mounts `./automation_files` at `/app/automation_files` in the api, celery-worker and celery-worker-ai containers.
- `automation.file_created` carries the download link, for a Slack or email step.

The Files section lists a user's own files and files shared with all.

**Public links.** Someone without an account can download a stored file through a public link: `GET /api/public/files/{token}`, where the token is 256 random bits.

- A link serves one file, or a **slot** (a flow's file node). A slot link serves that node's newest file, so a firewall or partner pulling it keeps one URL across runs.
- Links are off until an admin turns on **Public File Links** (Settings → Users, setting `automation_public_links_enabled`). Turning it off stops every link at once. Turning it back on restores the links that have not expired.
- `automation_public_links_who` is `admins` (the default) or `all_users`. A non-admin may publish only their own files. A flow's calls are not limited by this setting.
- A link expires after 7 days unless another period is chosen. It never outlasts `automation_public_link_max_days` (default 30; `0` allows links that never expire) or its file, unless the file is pinned.
- A link can be limited to a number of downloads and to IP ranges, checked against the client address resolved through `trusted_client_ip_header`.
- An unknown, revoked, expired, used-up or out-of-range token gets the same 404.
- A download always sends the whole file. `Range` requests are not supported, so one request is one download.
- Responses are attachments with `Cache-Control: no-store`, a sandboxing CSP and `X-Robots-Tag: noindex`. They carry the file's SHA-256 as an `ETag`, so a puller polling a slot gets `304` when nothing changed.
- Public downloads count against the indicator-feed rate limit and show in the Activity log. The Caddy and nginx access logs mask the token, and the id in an inbound webhook's address.
- The **intelfeed file** node's Public link option publishes as it saves and sets `msg.publicUrl`. The **intelfeed link** node creates, lists and revokes links from a flow. `automation.file_link_created` fires for each new link and `automation.file_link_revoked` for each revoke.

## Inbound webhooks

An inbound webhook is an address an outside system (Slack, GitHub, GitLab, a SIEM) posts to in order to start a flow. IntelFeed receives the request, verifies it, stores it as a delivery and writes a `webhook.received` event. A flow starts from it with the `intelfeed webhook in` node. The request ends at the API, so Node-RED stays unreachable from outside.

**Creating one.** Open Automation → Webhooks and choose **New webhook**. Give it a name and pick how requests are verified. The dialog then shows the URL (`https://<host>/api/hooks/<public_id>`) and, for the two modes where IntelFeed generates it, the secret. The secret is shown once; IntelFeed keeps only an encrypted copy. **Rotate secret** replaces it, and the old one stops working at once. A disabled or deleted webhook answers 404. Webhook names are unique, whatever their letter case. Managing webhooks needs flow editor access. The `create_inbound_webhook` and `list_inbound_webhooks` tools create and list webhooks from Claude; rotating a secret, disabling and deleting are done on the page or over REST.

**Using one in a flow.** Add an `intelfeed webhook in` node and pick the webhook in its **Webhook** field. Each verified request starts the flow with:

| Property | Value |
| --- | --- |
| `msg.payload` | The request body. A JSON object as sent. Any other JSON value as `{"value": …}`. A form post (`application/x-www-form-urlencoded`, which Slack slash commands send) as its fields. Anything else as `{"text": "…"}` |
| `msg.webhook` | `id`, `name` and `headers`: the request's `user-agent`, `x-github-event`, `x-github-delivery`, `x-gitlab-event` and `x-request-id` headers, when present |
| `msg.content_type` | The request's content type, without parameters |
| `msg.delivery_id` | The id of the stored delivery |
| `msg.event` | The `webhook.received` event |

The node resumes after downtime like the in node, with the same **Catch up after downtime (minutes)** field. A template names its webhook instead of holding an id: the node then matches by name, whatever the letter case, and opening its form picks the webhook of that name.

**Verification.** Each webhook uses one mode:

| Mode | The sender must | Secret |
| --- | --- | --- |
| Secret header (`secret`) | Send the secret in the `X-Webhook-Secret` header, in the `X-Gitlab-Token` header (which GitLab sends), or as `Authorization: Bearer <secret>` | Generated by IntelFeed |
| HMAC signature (`hmac`) | Sign the raw request body with HMAC-SHA256 using the secret and send the hex digest in the signature header, with or without a `sha256=` prefix. The header is `X-Hub-Signature-256` unless another is set, which is what GitHub sends | Generated by IntelFeed |
| Slack signing (`slack`) | Nothing beyond what Slack does: IntelFeed checks `X-Slack-Signature` against `X-Slack-Request-Timestamp` and the body, and refuses a timestamp more than 5 minutes off | The Slack app's Signing Secret, pasted when the webhook is created. It cannot be rotated here; create a new webhook when Slack's secret changes |
| URL only (`url`) | Nothing. Anyone who has the URL can post to it. For senders that cannot set headers. Limited to 60 deliveries a minute per webhook | None |

**The delivery and the event.** Each verified request is one row in `inbound_webhook_deliveries`, with its raw body. `webhook.received` has audience `admin`, `subject_type` `webhook` and the webhook's id as `subject_id`. Its payload does not hold the body:

| Field | Value |
| --- | --- |
| `webhook_id`, `name` | The webhook that received the request |
| `delivery_id` | The stored delivery |
| `content_type` | The request's content type, without parameters |
| `size` | The body's size in bytes |
| `headers` | The kept request headers (see `msg.webhook` above) |

`GET /api/automation/webhooks/deliveries/{delivery_id}` returns `{id, webhook_id, name, received_at, content_type, size, headers, body}`, with the body parsed as in the `msg.payload` row above. It needs flow editor access and answers 404 for a delivery that is unknown or already deleted. The webhook in node calls it for each event; a 404 is a warning on the node and that request is skipped. Deliveries are deleted after **Event Stream Retention** days (`outbox_retention_days`), by the job that deletes old events.

**The response is an acknowledgement, never a result.** The sender gets `202 {"received": true}` as soon as the delivery is stored, before any flow runs, so a flow cannot compute the HTTP response. A webhook with Slack signing gets `200` with an empty body instead, because Slack shows a slash command's response body to the person who ran it. A sender that expects an answer gets it in a second request. A Slack slash command sends a `response_url` in its body, and the flow posts its reply there with an `http request` node. The Slack RFI bot template does this.

**Slack Events API.** When a Slack app's event subscription is pointed at a webhook with Slack signing, Slack first sends a `url_verification` request. IntelFeed verifies its signature and answers `200 {"challenge": …}`. That request is not stored and writes no event.

**Limits.**

- The body may be at most **Inbound Webhook Size Limit** MB (Settings → Engine → Maintenance → Retention, setting `inbound_webhook_max_body_mb`, default 5, from 1 to 50); a larger one gets 413. nginx accepts up to 50 MB on `/api/hooks/`.
- The receiver allows 120 requests a minute per client IP; beyond that it answers 429.
- A `url` webhook accepts 60 deliveries a minute; beyond that it answers 429.
- A failed verification gets 401, and an unknown or disabled webhook 404.
- A JSON body nested deeper than 64 levels, or holding `NaN` or `Infinity`, is accepted and read back as `{"text": "…"}`. NUL characters are removed from parsed text and half of a surrogate pair becomes `?`.
- Stored bodies can be read by everyone with flow editor access until they are deleted, so a sender should not post secrets it does not need to.

## Personal access tokens

Settings → Account → API tokens creates `ift_…` tokens. A token is shown once and stored hashed.

- **Expires**: Never, 30 days, 90 days or 1 year.
- **Scopes**:

  | Scope | Allows |
  | --- | --- |
  | `api:read` | GET requests on every route the account can read |
  | `api:write` | Requests that create, change or delete data |
  | `events:read` | The event stream. `/api/events/stream` also needs `api:read`, because it is a GET |
  | `ai:run` | Queueing prompt runs. `POST /api/ai/runs` also needs `api:write` |
  | `tools:execute` | `/api/tools/execute`. A tool that changes data also needs `api:write` |

- A token never exceeds its owner's role.
- Creating and revoking tokens needs a signed-in session, not a token.
- A token opens the flow editor's admin API only with the `api:write` scope, and only when Flow Editor Access lets its owner in.
- For rate limiting, a token gets a bucket of its own only after it has authenticated. An unknown `ift_…` string is counted by client IP, and the sign-in routes are always counted by client IP.

The Node-RED service token is one of these. So is whatever a SIEM uses to read the stream.

## The Automation page

The app sidebar and the command list link to the page only for an account that may open the flow editor (see [The editor and who may open it](#the-editor-and-who-may-open-it)).

Seven sections on a collapsible sidebar:

- **Editor**: the embedded editor. The page opens the editor session and renews it halfway through its 12 hours, so a tab left open keeps working. The editor follows the app's active theme, light or dark, and so does the pop-out tab. Phones do not get this section.
- **Templates**: the 60 starter flows in 12 categories plus the 4 system flows, with category, description and node count. **Add** creates a disabled tab owned by the user who clicked. A system flow that is installed shows **Installed** in place of Add. Fill in what its nodes need, then enable it in the editor.
- **Flows**: every tab with its state, its owner (**Acts for**) and its last change. Click a row to open that tab in the editor.
- **Activity**: every tool call, AI run, webhook, email and file a flow made: action, kind, flow, status, error, duration.
- **Events**: the newest events, refreshed every five seconds, with type, subject, audience and payload. Filter by type and audience. It shows what the signed-in user may see, so an admin sees admin events too.
- **Webhooks**: the [inbound webhooks](#inbound-webhooks), each with its URL, verification mode, state, received count and last delivery. Create one, copy its URL, disable or enable it, rotate its secret and delete it.
- **Files**: stored flow output. Download, share with all, delete, and **Public link**, which lists a file's public links with their expiry and download count, creates one (this file, or the newest file from its flow node), copies it and revokes it. The Public column counts each file's live links. A pinned file shows Kept in the Expires column; pinning is done through `PATCH /api/automation/files/{id}`.

Every section except Events needs flow editor access. Events is open to every signed-in user.

The Flows list is IntelFeed's record of Node-RED's tabs. A full deploy and each Node-RED start send the whole tab list, and rows for tabs that are gone are removed. Adding, changing or removing one tab through Templates or the flow tools reports just that tab.

## Building flows with Claude

The flow tools let the copilot, the `intelfeed` skill's CLI and the MCP server read and change flows. Each tool calls Node-RED as the person who ran it, so it needs flow editor access and makes that person the tab's owner. Called from a flow, a tool is always allowed: it acts as the tab's owner when the owner may open the editor, and as the `node-red` account otherwise.

| Tool | Does |
| --- | --- |
| `list_automation_flows`, `get_automation_flow` | List the tabs; read one tab's nodes and wires |
| `list_automation_node_types` | Every node type installed in this Node-RED |
| `list_automation_templates`, `get_automation_template` | The starter flows, as working examples |
| `propose_automation_flow` | Creates a new tab, disabled. Any installed node type except `http in` and `http response`. Node ids are replaced with new ones. `env` sets the tab's environment variables |
| `update_automation_flow` | Renames a tab, replaces its note, its whole node list or its whole environment variable list, or enables or disables it. A node whose id is not already on the tab is added with a new id. Deployed at once |
| `delete_automation_flow` | Deletes a tab. The first call returns a confirmation token; the second call, with the token, deletes |
| `get_automation_activity` | The activity log, optionally for one flow or one status |
| `list_inbound_webhooks`, `create_inbound_webhook` | List the [inbound webhooks](#inbound-webhooks); create one and return its path and, for the `secret` and `hmac` modes, its secret |

A tab environment variable is `{name, type, value}` with type `str`, `num`, `bool`, `json`, `cred` or `env`. Nodes read it as `${NAME}`, and a function node as `env.get('NAME')`. A `cred` value is stored encrypted, so API keys and webhook URLs go there.

In the copilot, the three tools that change flows wait for the user's Confirm. The node reference Claude works from is `claude/skills/intelfeed/references/automation-flows.md`.

## Activity, audit and loop protection

**Activity.** Tool calls, AI runs and stored files made with the flow headers write an `automation_activity` row. A webhook or email is a tool call and is logged with its own kind. Rows are kept for **Engine Run Retention** days (`engine_run_retention_days`, default 30). The triage queue counts an article's successful rows as one of its ranking inputs ([engine.md](engine.md#signal-mode-triage-queue)).

**Audit.** Each deploy emits `automation.flow_deployed`. A delete tool run by a flow emits `automation.deleted` on top of its activity row. Both are admin events on the stream, with the rest of the audit set.

**Loop protection.** A flow that changes IntelFeed can cause events that trigger flows again. Two rules stop that from running forever:

1. An event written while IntelFeed serves a flow's call carries `caused_by_flow` (the tab id) and `depth`. The in node skips every event its own flow caused, except `job.completed` and `job.failed`: those are the result of a job the flow queued, and the flow may be waiting for it.
2. `depth` is 0 for an event no flow caused. An event written during a flow's call gets the depth of the event that flow was reacting to, plus one. A node tells IntelFeed the depth of the event it is reacting to in the `X-IntelFeed-Event-Depth` header. No event is written past depth 5 (`MAX_DEPTH`, `backend/app/models/outbox_event.py`), so two flows that trigger each other stop after five rounds.

The protection covers what a call changes directly, and the job a call queues: its `job.completed` or `job.failed` event carries the flow's id and depth, so a flow that queues a job each time one finishes stops at the depth limit. Other events that queued work writes have depth 0 and no flow.

**Stopping the engine** does not stop Node-RED. Flows keep receiving events and their direct calls (tags, tool reads, webhooks, email) still work. What stops is the work behind them: AI runs and the two summary tools are refused, and other work a flow queues waits on its Celery queue until the engine starts. See [engine.md](engine.md#stopping-the-engine).

## System flows

Four pieces of IntelFeed's own scheduled work run as Node-RED flows, so an admin can retime or extend them in the editor. They ship in `node-red/packages/node-red-intelfeed/system/`. The runtime plugin (`plugin.js`) installs each one enabled, once: after Node-RED starts, it adds every system flow not yet recorded in `/data/intelfeed-system-flows.json`, and retries every minute until the service token works. The record holds a hash of each shipped flow.

| Flow | Trigger | What it runs |
| --- | --- | --- |
| Ransomware watchlist alerts | Each `ransomware.disclosure` event | `alert_disclosure_watchers`: the in-app alert to every analyst watching the victim, the group or the victim's sector. Each disclosure alerts once. The tool returns the disclosure and the watchers (`user_id`, `username`, `reason`), so nodes after it can send the alert elsewhere; `in_app: false` skips the in-app alert |
| Requirement expiry | Daily 00:30 | `expire_requirements`: active requirements past `expires_at` become `expired`, and each emits `requirement.expired`. The tool returns the expired requirements with their owners |
| Daily AI summaries | Daily 04:40 and 06:00 | `generate_threat_briefs` (limit 30) at 04:40, after the Threats ranking at 04:20. `generate_daily_summary` (`day`: yesterday) at 06:00. A second row, disabled as shipped, listens for `daily_summary.generated`, reads the text with `get_daily_summary` and posts it to a webhook |
| Duplicate review | Daily 06:30 | `POST /api/admin/hygiene/scan-duplicates`, the same call as the Review tab's Review duplicates button. The likeliest duplicate actors, malware and tools go to the model on the AI worker, and each pair it calls the same becomes a Merge proposal on the Review tab. A pair it calls the same again on a later run is merged without waiting for a person. The call answers `already_running` when a run is in progress and 400 when `merge_review_batch_size` is 0. A second row listens for `job.completed` with job `review-duplicates` and shows the counts in the debug sidebar |

- Times are container time: UTC unless `TZ` is set.
- The four tools are admin tools (`ADMIN_TOOLS`).
- The two summary tools only queue work on the AI worker, and they refuse while the engine is stopped.
- The summaries feed shared parts of the app (day dividers, Morning Briefing, read-aloud, Threats rows), so their inputs are fixed. For a digest shaped another way, build one from the entries and ai nodes; the Daily intel digest template is a start.
- Turning a prompt off under Settings → AI Configuration stops its summaries.

Once installed, a system flow belongs to the instance. Changing a time, adding nodes, disabling the tab or deleting it all survive restarts and updates. When a release ships a different version of a system flow, an installed copy that nobody has edited is replaced in place, keeping its tab, its node ids and whether it is enabled. An edited copy is left as it is, and the Node-RED log names the flow once per shipped version. A deleted system flow stays deleted and can be added back from Templates (category System). Node ids are fixed (`if-sys-<name>-n<i>`), so a flow that is already present is recognised and not added twice.

While Node-RED is down, or before its token is set, this work does not run.

## Example flows

- **Alert on severity**: `intelfeed in` (`entry.pipeline_completed`, keyword `ransomware`) → `intelfeed filter` (CVE severity at least 8) → `intelfeed entry` (add tag) → `intelfeed format` (Slack) → `intelfeed webhook out`.
- **Morning digest**: `inject` (cron `0 7 * * *`) → `intelfeed entries` (last 24 hours) → `intelfeed ai` (a briefing prompt, one article per story) → `intelfeed format` → `intelfeed webhook out`.
- **Work over a set**: `inject` → `intelfeed api` (list CVEs changed in a window) → `switch` → `split` → act on each item. Only articles have a window-query node (`intelfeed entries`); other objects are gathered with the tool and api nodes.

More recipes: [integrations.md](integrations.md).

## Operations

**Network.** In the prod stack `node-red` is on the `automation` network only. The frontend nginx, the api and `celery-worker-ai` are also on it: nginx proxies the editor and carries Node-RED's API calls, and the other two reach Node-RED's admin API for the flow tools. Node-RED has no route to Postgres, Redis or Meilisearch. The dev stack has one network, so there is no such separation. The proxy accepts request bodies up to 16 MB on `/automation/` (a deploy sends every flow in one request) 26 MB on `/api/` (the stored-file limit is 25 MB) and 50 MB on `/api/hooks/` (the ceiling of the inbound webhook size limit).

**Request limits.** nginx allows 100 requests a second per client IP on `/automation/`, with a burst of 600, and answers 429 past that. Requests to `/automation/` that send a body (a deploy, a saved setting) have a second limit of 10 a second per client IP with a burst of 40, and one client IP may hold at most 100 open connections to `/automation/`. Node-RED makes at most 20 editor-credential lookups a second against the API and caches each answer for 30 seconds, so a flood of made-up cookie values cannot load the API.

**Updates.** `update.sh` rebuilds when anything under `node-red/` changes, creates `./automation_files` owned by uid 1000, and sets the two `.env` values when they are missing (see [Setting it up](#setting-it-up)). A failure is logged to `logs/update.log` and the next run tries again.

**Rotating the service token.** Run `scripts/ops/nodered_token.sh`, then the `up -d node-red` command it prints. The earlier token stops working at once. Do this when someone who had editor access leaves.

**Turning flows off.**

- One flow: disable its tab in the editor and deploy, or call the `update_automation_flow` tool with `enabled` set to false. The flow's nodes stop, and the Flows list shows it as disabled.
- Every flow: `docker compose -f docker-compose.prod.yml stop node-red` (`docker-compose.dev.yml` on a dev stack). The four [system flows](#system-flows) stop with it, so requirement expiry, the daily AI summaries, ransomware watchlist alerts and the daily duplicate review do not run until it starts again.
- When a flow or Node-RED starts again, each in node replays the events it missed, up to its **Catch up after downtime (minutes)** setting (default 60). Set the field to `0` on a flow that must not act on events from the time it was off. See [How the in node resumes](#the-event-stream).

**Backup and restore.** `scripts/ops/backup.sh` archives the Node-RED volume (flows, stored credentials, context) as `nodered_<timestamp>.tar.gz` and the stored files as `automation_files_<timestamp>.tar.gz`. `scripts/ops/restore.sh` restores them with `--nodered` and `--automation-files`. A database restore replaces the stored tokens, so the token in `.env` may stop working; `restore.sh` ends by printing the `nodered_token.sh` command that mints a new one. See [operations.md](operations.md#backups--recovery).

**Versions.** The Node-RED version is the `FROM` tag in `node-red/Dockerfile`. Dependabot bumps it and the node package weekly. CI runs the package's tests, which validate every shipped flow. See [node-red/README.md](../node-red/README.md).

## Upgrading from automation rules

This section is for an install that has automation rules. The migration `i2k6m8o4q6s8` deletes its tables `automation_rules`, `automation_logs` and `webhook_presets` with their rows. Nothing converts a rule into a flow, so rebuild each one by hand.

**Before the update lands**

1. For each rule, note its trigger and trigger settings, its conditions, and its actions with their settings. For each webhook preset, note the URL and headers. `GET /api/automation/rules/export` on the running release returns every rule as JSON.
2. Take a backup (`scripts/ops/backup.sh`). The row data can only come back from a backup.
3. Check that no person's account is named `node-red` (Settings → Users). The api does not promote an existing non-admin account of that name: it logs an error at startup, Node-RED's calls are refused and no flow runs. Rename the account first, and the service account is created at the next start.

**After the update**

1. `update.sh` sets `NODE_RED_CREDENTIAL_SECRET` and `NODE_RED_INTELFEED_TOKEN`. On a stack that is updated another way, run `scripts/ops/nodered_token.sh`, then the `up -d node-red` command it prints.
2. Check that the four system flows are listed under Automation → Flows. Until they are, daily summaries, Threats briefs, requirement expiry, ransomware watch alerts and the daily duplicate review do not run. If they are missing, `docker compose logs node-red` says why.
3. Copy `NODE_RED_CREDENTIAL_SECRET` from `.env` to wherever the instance's other secrets are kept. A restore of the Node-RED volume needs the same value.
4. Rebuild each rule as a flow, using the table below. Start from the nearest template under Automation → Templates.

| Rule part | Flow equivalent |
| --- | --- |
| Trigger: new entry | `intelfeed in` with `entry.pipeline_completed` (or `entry.created` to act before scoring) |
| Trigger: keyword match | `intelfeed in` with `entry.pipeline_completed` and the Keyword field |
| Trigger: CVE detected | `intelfeed in` with `entry.pipeline_completed` and Min CVE severity |
| Trigger: entry scored | `intelfeed in` with `entry.scored` |
| Trigger: observable captured | `intelfeed in` with `observable.captured` |
| Trigger: correlation event | `intelfeed in` with the `correlation.<type>` events |
| Trigger: schedule | `inject` with a cron schedule, then `intelfeed entries` for the window |
| Trigger: manual | `inject`, clicked in the editor |
| Conditions | `intelfeed filter`. The condition types keep their names (see [Filters](#filters-the-condition-language)) |
| Add or remove tags, mark priority, mark read, star, bookmark, hide, create note | `intelfeed entry` |
| Extract TTPs, CVEs, threat actors or malware; find detection rules | `intelfeed extract`, one node per kind |
| Run AI task | `intelfeed ai` |
| Send notification (Slack, Discord) | `intelfeed format`, then `intelfeed webhook out` |
| Run webhook | `intelfeed webhook out`, with the preset's URL and secret header as the node's credentials. Build a custom body in a `function` node |
| Send email | `intelfeed email` |
| Add to campaign, create intel report, track on the Threats board | `intelfeed collect` |
| Use the daily summary | `intelfeed tool` with `get_daily_summary`, triggered by `daily_summary.generated` |
| Chain to another rule | A wire, or `link out` and `link in` nodes |

Templates use `{{…}}` paths into the message (for example `{{entry.title}}`), not the rule engine's `{title}` variables.

**Reverting.** `alembic downgrade` past `i2k6m8o4q6s8` recreates the three tables empty, with the columns the earlier release expects, so that release runs again. It does not bring back any rule, log row or webhook preset: those come only from the backup taken before the update. Flows built in Node-RED stay in the `nodered_data` volume and are not converted to rules.

## Adding an event or a node

**An event type**

1. Emit it in the backend with `emit_event` (`backend/app/services/outbox.py`), in the same transaction as the change. Choose the audience, and keep the payload to ids, labels and scores.
2. Add the type to `EVENT_GROUPS` in `node-red/packages/node-red-intelfeed/nodes/intelfeed.html`, so the in node's Add event type list offers it.
3. Add it to the tables under [Event types](#event-types).
4. Add it to the event list in `claude/skills/intelfeed/references/automation-flows.md`, which Claude reads when it builds a flow.
5. When a shipped flow reads the event's payload with `{{event.payload.…}}`, list the payload's keys under the type in `PAYLOAD_KEYS` in `node-red/packages/node-red-intelfeed/test/flows.test.js`.

`backend/tests/test_event_catalogue.py` fails when the types the backend emits, `EVENT_GROUPS` and the tables on this page are not the same set. `test/flows.test.js` fails when a shipped flow listens for a type that is not in `EVENT_GROUPS`, or reads a payload key that `PAYLOAD_KEYS` does not list.

**A node**

1. Register the runtime half in `nodes/intelfeed.js` and the edit form and help text in `nodes/intelfeed.html`.
2. Call IntelFeed only through `lib/client.js`, so the call carries the token and the flow headers.
3. Add a test under `test/` and run `npm test` in `node-red/packages/node-red-intelfeed`.
4. Rebuild the image: `docker compose -f docker-compose.dev.yml up -d --build node-red`.

A third-party node is installed from Manage palette (see [The editor and who may open it](#the-editor-and-who-may-open-it)), or baked into the image in `node-red/Dockerfile` when a shipped starter flow needs it. See [node-red/README.md](../node-red/README.md).
