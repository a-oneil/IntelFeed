# Automation flow reference

The node types, event types, filter conditions and JSON shapes needed to write a Node-RED flow for `propose_automation_flow` and `update_automation_flow`. Read the workflow in `SKILL.md` first; this file is the detail.

**Contents**

- [Node JSON basics](#node-json-basics)
- [The message](#the-message)
- [Template syntax](#template-syntax)
- [IntelFeed nodes](#intelfeed-nodes)
- [Event types](#event-types)
- [Start a flow from an inbound webhook](#start-a-flow-from-an-inbound-webhook)
- [Entry facts](#entry-facts)
- [Filter conditions](#filter-conditions)
- [Core Node-RED nodes](#core-node-red-nodes)
- [Secrets and webhook URLs](#secrets-and-webhook-urls)
- [Worked examples](#worked-examples)
- [Checking and fixing a flow](#checking-and-fixing-a-flow)

## Node JSON basics

A flow is a list of node objects. `propose_automation_flow` takes that list as `nodes`, with the tab's name as `label` and a note as `info`.

Every node has:

| Field | Meaning |
| --- | --- |
| `id` | Letters, digits, `.`, `-` or `_`, at most 64 characters, unique in the list. `propose_automation_flow` replaces every id with a new one, so short ids like `n1` are fine. |
| `type` | A type from `list_automation_node_types`. |
| `name` | The label shown on the node. Optional; an empty string shows the type's default label. |
| `x`, `y` | Canvas position. Not needed to run, but the user reviews the flow in the editor, so lay nodes out: `x` 120, 320, 520 and so on along a row, `y` 120 for the first row, 200 for the next. |
| `wires` | One list per output port, each holding the ids of the nodes that port feeds. A node with one output and nothing after it has `[[]]`. |

Rules the tools enforce:

- Do not include a node of type `tab`, and do not set `z` on nodes. The tab is created from `label` and `info`.
- `http in` and `http response` are refused. Flow-built HTTP endpoints are not reachable from outside the container. To start a flow from an outside system, see [Start a flow from an inbound webhook](#start-a-flow-from-an-inbound-webhook).
- Every id in `wires` must be the id of a node in the same list.
- Every `type` must be installed. An unknown type returns an error naming it.
- A **subflow instance** is the exception to "installed": a reusable block someone built in the editor is used as one node of type `subflow:<the subflow's id>`, which no module provides. It is accepted as long as the runtime still holds that subflow, so a flow built by hand can be read with `get_automation_flow` and written back unchanged. `list_automation_node_types` lists them under `subflows` with their names. Send the node back with its existing `id`: that is what keeps the instance's own configuration.

Other facts:

- `"d": true` on a node disables that one node while the rest of the tab runs.
- Avoid nodes that need a separate configuration node (for example a TLS or MQTT broker config). A configuration node has to be in the same `nodes` list as the node that names it, and the tools cannot set its stored credentials (see [Secrets and webhook URLs](#secrets-and-webhook-urls)).
- When ids are replaced, every string in the list that equals a replaced id is rewritten with it: `wires`, link targets, catch and status `scope`, and a configuration node named in a property. Do not use an id that could also be an ordinary value (a node with id `high` would change a `"high"` severity field).
- Fields a node's code does not read are ignored without an error, so a misspelled field name fails silently. Copy field names from this file or from `get_automation_template`.

## The message

Nodes pass one object, `msg`, along the wires. The IntelFeed nodes use these properties:

| Property | Set by | Holds |
| --- | --- | --- |
| `msg.event` | `intelfeed-in`, `intelfeed-webhook-in` | The event: `id`, `type`, `occurred_at`, `entry_id`, `feed_id`, `subject_type`, `subject_id`, `audience`, `caused_by_flow`, `depth`, and `payload` (the type's own fields: ids, labels and scores, never article bodies). |
| `msg.topic` | `intelfeed-in` | The event type string. |
| `msg.entry_id` | `intelfeed-in`, `intelfeed-facts` | The entry the message is about, or `null`. |
| `msg.entry` | `intelfeed-in`, `intelfeed-facts`, `intelfeed-filter` | The entry's facts (see [Entry facts](#entry-facts)). |
| `msg.entries`, `msg.entry_ids` | `intelfeed-entries`, `intelfeed-facts` (batch) | A list of entries and their ids. |
| `msg.ai` | `intelfeed-ai` | The prompt's result. |
| `msg.payloads` | `intelfeed-format` | Webhook bodies, in order. |
| `msg.webhook`, `msg.content_type`, `msg.delivery_id` | `intelfeed-webhook-in` | The inbound webhook (`id`, `name`, `headers`) and the stored request. |
| `msg.file_id`, `msg.download` | `intelfeed-file` | The stored file's id and download path. |
| `msg.publicUrl`, `msg.link_id` | `intelfeed-file` (`publicUrl`, when it makes a link), `intelfeed-link` | A public link's path and id. |
| `msg.payload` | every node | The node's main result. Each action node overwrites it. |

Because each action node overwrites `msg.payload`, read earlier results from their own property (`msg.entry`, `msg.ai`, `msg.event`) further down the flow, or copy `msg.payload` to another property with a `change` node before the next action.

## Template syntax

Fields marked "template" below take `{{path}}`, a dotted path into `msg`: `{{entry.title}}`, `{{event.payload.name}}`, `{{ai.summary}}`, `{{entries.0.title}}`.

- That is the whole syntax. There are no loops, conditions, filters or defaults.
- A missing path renders as an empty string.
- An object or array renders as `[object Object]` or a comma-joined list. To use a structured value, pass it with the tool node's `params` (type `msg`), or build the text in a `function` node.

## IntelFeed nodes

Seventeen node types. All but `intelfeed-in` have one input. All but `intelfeed-filter` have one output. Every node takes `name`. When a node fails it raises a Node-RED error, shows the message in its status, and sends nothing on, so a failed step stops that message's path.

Each IntelFeed node calls IntelFeed with the Node-RED container's own service token and address. A flow never needs IntelFeed's URL or a token: do not add either to a node.

### intelfeed-in

Starts a flow from IntelFeed's event stream. No input, one output, one message per event.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `types` | Comma-separated event types | `"entry.pipeline_completed"` | Empty string means every event. Use the exact strings under [Event types](#event-types). |
| `keyword` | Text or regex | `""` | Keeps only events whose entry matches in title, text or summary. Case-insensitive. |
| `keywordIsRegex` | `true`, `false` | `true` | `false` makes `keyword` a plain substring. An invalid regex stops the node from starting. |
| `severity` | `""`, `"low"`, `"medium"`, `"high"`, `"critical"` | `""` | Keeps only events whose entry has a CVE with CVSS at least 0.1, 4, 7 or 9. |
| `attachFacts` | `true`, `false` | `true` | Fetches the entry's facts into `msg.entry`. |
| `catchUpMinutes` | A number or `""` | `60` | "Catch up after downtime": after the node was stopped or disconnected, it replays only missed events from the last this many minutes and skips older ones. `0` skips everything missed. `""` replays everything missed. |

Sets `msg.event`, `msg.topic`, `msg.entry_id`, `msg.entry` (when facts were fetched) and `msg.payload` (`msg.entry` when present, otherwise the event).

- `keyword` and `severity` are for events about an entry. With `severity` set, an event without an entry is dropped. With only `keyword` set, an event without an entry passes unfiltered. An event whose facts fetch fails is dropped when either is set.
- An event caused by a call from the same tab is skipped, so a flow does not trigger itself. A chain of flows triggering each other stops at depth 5.
- A node that has never run starts from the present: a new flow does not see events from before it was first enabled.
- The node keeps its stream position on disk and resumes from it after a restart, a redeploy, or a flow that was disabled and is enabled again. `catchUpMinutes` limits how much of the gap it replays; the node logs how many events it skipped. With `catchUpMinutes` empty it works through every matching event it missed (events are kept 14 days by default), so keep a limit on any flow whose actions notify people.
- The stored position follows the stream even when no matching event arrives, so a node that listens for a rare event still receives what happened while it was down.

### intelfeed-webhook-in

Starts a flow from one inbound webhook. No input, one output, one message per verified request. See [Start a flow from an inbound webhook](#start-a-flow-from-an-inbound-webhook).

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `webhookId` | A webhook's `id` | `""` | The webhook to listen to. From `list_inbound_webhooks` or `create_inbound_webhook`. |
| `webhookName` | The webhook's name | `""` | Shown on the node. When `webhookId` is empty the node matches by this name, whatever the letter case. |
| `catchUpMinutes` | A number or `""` | `60` | As on `intelfeed-in`. |

Sets `msg.payload` (the request body), `msg.webhook` (`id`, `name`, `headers`), `msg.content_type`, `msg.delivery_id`, `msg.event` and `msg.topic` (`webhook.received`). A request whose stored body is already deleted is skipped with a warning.

### intelfeed-event-sample

Sends an event that already happened, shaped exactly as `intelfeed-in` shapes a live one. Use it while building a flow: wire it where the in node will go, put an `inject` node in front, and the rest of the flow can be run on demand instead of waiting for the trigger to fire. It is also how to see what a type's `payload` really holds before writing `{{event.payload.…}}`.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `types` | Comma-separated event types | `""` | Empty samples the latest event of any type. Same strings as `intelfeed-in`. |
| `count` | 1 to 50 | `1` | How many of the latest to send, oldest first, one message each. |
| `attachFacts` | `true`, `false` | `true` | Fetches the entry's facts into `msg.entry`. |

Sets `msg.event`, `msg.topic`, `msg.entry_id`, `msg.entry` (when facts were fetched), `msg.payload` (`msg.entry` when present, otherwise the event) and `msg.sample` (always `true`).

- It takes an input and has no stream cursor, so it is **not** a trigger: it never starts a flow on its own and replays nothing by itself. Swap it for `intelfeed-in` once the flow works.
- Nothing stops it running in a deployed flow. Remove it, or disable it with `"d": true`, or its messages reach the flow's real actions.
- `msg.sample` is the flag to branch on while testing: a `switch` on `msg.sample` can route a sampled message to a `debug` node instead of the webhook or email node.
- IntelFeed keeps events for a limited time (14 days by default), so a type that has not fired recently has nothing to send: the node warns and sends no message.

```json
{"id": "n1", "type": "intelfeed-event-sample", "name": "", "types": "cve.poc_published", "count": 1, "attachFacts": true, "x": 320, "y": 120, "wires": [["n2"]]}
```

### intelfeed-facts

Loads facts for an entry id that arrived without them (an event read with `attachFacts` off, ids from a tool or API call).

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `includeContent` | `true`, `false` | `false` | Adds `content_text` (the article text, capped at 20,000 characters). |

Reads `msg.entry_ids` (or `msg.payload.entry_ids`), up to 200, and sets `msg.entries` and `msg.payload`. Otherwise reads `msg.entry_id` (or `msg.payload.entry_id`, `msg.payload.id`) and sets `msg.entry`, `msg.entry_id` and `msg.payload`. Fails when neither is present.

### intelfeed-entries

Searches entries. Any incoming message triggers it, so put an `inject` node in front for a schedule.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `query` | Search query language, template | `""` | The same language as `search_entries`, for example `threat_actor:"APT29"` or `category:"Vendor Blogs"`. |
| `sinceHours` | Number | `24` | Adds `date:>Nh`. `0` adds no date filter. |
| `limit` | Number | `50` | Maximum entries returned. |
| `sort` | `"newest"`, `"oldest"`, `"relevance"` | `"newest"` | |

Sets `msg.entries`, `msg.entry_ids` and `msg.payload` (the entries). With `query` empty and `sinceHours` 0 the query is the last 24 hours. An empty result still sends a message, with empty lists.

### intelfeed-filter

Tests the entry's facts against conditions. Two outputs: the first is match, the second is no match. The message is unchanged on either.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `conditions` | A JSON string | `"{}"` | The condition tree, see [Filter conditions](#filter-conditions). `"{}"` matches everything. |
| `outputs` | `2` | | Include `"outputs": 2`, as every shipped template does. |

Reads `msg.entry`. When it is missing the node fetches facts for `msg.entry_id` or `msg.event.entry_id` and sets `msg.entry`. It fails when there is no entry at all, so it is of no use on events that are not about an entry (use a `switch` node on `msg.event.payload` for those).

`wires` has two lists: `[["on-match"], ["on-no-match"]]`. Use `[["on-match"], []]` when nothing follows the second output.

### intelfeed-entry

One action on the entry in `msg.entry_id` (or `msg.entry.entry_id`).

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `action` | `"tag"`, `"untag"`, `"priority"`, `"read"`, `"star"`, `"bookmark"`, `"hide"`, `"note"` | `"tag"` | |
| `value` | String | `""` | `tag` and `untag`: the tag name, used as written (not a template). `priority`: `low`, `medium`, `high` or `critical`, saved as the tag `priority-<value>`; empty means `high`. `note`: the note text, a template. Unused by the other actions. |

Sets `msg.payload` to the action's result. Tags, stars, read state and notes land in the reader of the tab's owner (the last person who changed the flow).

### intelfeed-extract

Runs one extractor on the entry in `msg.entry_id` and stores what it finds on the entry.

| Field | Values | Default |
| --- | --- | --- |
| `kind` | `"ttps"`, `"cves"`, `"threat_actors"`, `"malware"`, `"detection_rules"` | `"ttps"` |

Sets `msg.payload` to the extraction result.

### intelfeed-ai

Runs a saved prompt on IntelFeed's AI queue and waits for the result. Only prompts saved under Settings > AI Configuration > Prompts can run; there is no free-text prompt field.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `task` | A prompt name | `""` | For example `article_summary` or `intelligence_briefing`. When empty the node uses `msg.task`. |
| `foldThreads` | `true`, `false` | `true` | In a batch, sends one article per story thread. |
| `timeoutSeconds` | Number | `300` | The node fails when the run takes longer. |

Reads `msg.entry_ids` (a batch, takes precedence), else `msg.entry_id`, else runs the prompt with no entry. `msg.variables` (an object) supplies extra prompt variables. Sets `msg.ai` and `msg.payload` to the result: the prompt's JSON object, or `{"text": "..."}` when the prompt returns plain text. Check which fields a prompt returns before writing `{{ai.<field>}}` (`run_ai_task` on one entry shows the shape).

Every run costs model time and waits its turn on a queue that handles one call at a time. A flow that runs a prompt on every `entry.pipeline_completed` event adds a model call per article. Filter first.

### intelfeed-collect

Collects the entry in `msg.entry_id` somewhere.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `action` | `"threat_board"`, `"campaign"`, `"intel_report"` | `"threat_board"` | |
| `campaignId` | A campaign id | `""` | For `campaign`. When empty the node uses `msg.campaign_id`. Get the id from `get_campaigns`. |
| `title` | Template | `""` | For `intel_report`. Empty means "Automation report". |
| `template` | `"manual"`, `"flash_alert"`, `"detection_report"`, `"actor_profile"`, `"campaign_tracker"`, `"landscape_report"`, `"exposure_report"` | `"manual"` | For `intel_report`. |

Sets `msg.payload` to the result.

### intelfeed-format

Builds webhook bodies from markdown. It sends nothing; wire `intelfeed-webhook` after it.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `platform` | `"slack"`, `"discord"`, `"json"` | `"slack"` | |
| `title` | Template | `""` | Falls back to `msg.title`. |
| `link` | Template | `""` | Falls back to `msg.link`. |
| `message` | Markdown, template | `""` | When empty, `msg.payload` is used if it is a string. |
| `username` | String | `"IntelFeed"` | Slack and Discord sender name. |
| `channel` | String | `""` | Slack channel override. Also added to the plain JSON body when set. |

Also reads `msg.entries`: each entry is added as a linked title line (Slack, Discord) or as `entries: [{id, title, url}]` (plain JSON). Sets `msg.payloads` (a long message is split at the platform's limits) and `msg.payload` (the first body). The plain JSON body is `{"message", "title", "url"}`.

After an `intelfeed-ai` node, `msg.payload` is an object, so an empty `message` produces an empty body. Write the message explicitly, for example `{{ai.summary}}`.

### intelfeed-webhook

The editor's palette calls this node "intelfeed webhook out". POSTs each body in `msg.payloads` (or the single `msg.payload`) to a URL through IntelFeed, so the outbound address guard applies and each post is logged in the activity log. A message that started from a stream event carries an idempotency key, so a replayed event does not post twice.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `oncePer` | `event`, `article` | `event` | What counts as the same message. `event`: one message for each event. `article`: one message for each article in 24 hours, however many events arrive about it; the later ones are skipped, not merged. A message with no article is sent once per event. |

Set `oncePer` to `article` when one article can reach the node more than once: a `signal.fired` trigger that lets several signal types through (an article often fires two), or a `watch.entity_mentioned` trigger posting to a shared channel (that event is sent once for each person watching the entity).

The URL and an optional secret header are node credentials (`url`, `headerName`, `headerValue`), which are entered in the editor and are not part of the flow JSON. When no URL credential is set the node uses `msg.url`. See [Secrets and webhook URLs](#secrets-and-webhook-urls) for the two ways to supply the URL.

Sets `msg.payload` to the send result, or a list of results.

### intelfeed-email

Sends mail through the SMTP settings in Settings > System.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `to` | Comma-separated addresses, template | `""` | |
| `subject` | Template | `""` | Empty means "IntelFeed". |
| `body` | Template | `""` | When empty, `msg.payload` is used as text. |
| `bodyFormat` | `"markdown"`, `"text"`, `"html"` | `"markdown"` | |

Attaches the stored file in `msg.file_id` when present. Sets `msg.payload` to the send result.

### intelfeed-file

Saves `msg.payload` as a file in IntelFeed (a string or buffer as is, an object as pretty-printed JSON). Allowed extensions: csv, tsv, json, ndjson, md, txt, html, pdf, xlsx, zip, stix.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `filename` | Template | `"flow-output.txt"` | The extension decides whether the file is accepted. |
| `visibility` | `"owner"`, `"all"` | `"owner"` | Who can see it on the Automation page's Files tab. |
| `pinned` | `true`, `false` | `false` | Keeps the file past retention cleanup. |
| `publicLink` | `""`, `"file"`, `"slot"` | `""` | Also makes a public link: `file` for this one file, `slot` for one URL that always serves this node's newest file. Public links must be on (see `intelfeed-link`). |
| `publicLinkDays` | A whole number or `""` | `""` | Days until that link expires. Empty uses the server's default of 7. |

Sets `msg.file_id`, `msg.download` and `msg.payload` (the stored file's record), and `msg.publicUrl` when a link was made.

### intelfeed-link

Creates, lists or revokes public file links: URLs that let someone without an IntelFeed account download one stored file. Public links are off until an admin turns them on, and by default only admins may create them; when they are off, creating one fails the node.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `action` | `"create"`, `"list"`, `"revoke"`, `"revoke-all"` | `"create"` | `revoke-all` revokes every link on the instance. |
| `target` | `"file"`, `"slot"` | `"file"` | For create. `file` links one stored file. `slot` gives one URL that always serves the newest file a chosen `intelfeed-file` node saved. |
| `fileId` | A file id | `""` | For `target` `file`, and for list with `listScope` `file`. `msg.file_id` wins when set; `intelfeed-file` sets it. |
| `slotNode` | The id of an `intelfeed-file` node | `""` | For `target` `slot`. The node must be in the same `nodes` list. |
| `days` | A whole number or `""` | `""` | Days until the link expires. Empty uses the server's default of 7. `msg.expires_in_days` wins when set. The server caps it. |
| `maxDownloads` | A whole number or `""` | `""` | The link stops working after this many downloads. Empty means no limit. |
| `allowedCidrs` | Addresses or CIDR ranges, separated by commas or spaces | `""` | Only these addresses may download. `msg.allowed_cidrs` (a list or a string) wins when set. |
| `listScope` | `"all"`, `"file"` | `"all"` | For list. |
| `includeInactive` | `true`, `false` | `false` | For list: include expired and revoked links. |
| `linkId` | A link id | `""` | For revoke. `msg.link_id` wins when set. |

Sets `msg.payload` to the link created or revoked, the list of links, or `{"revoked": n}` for `revoke-all`. After create it also sets `msg.link_id` and `msg.publicUrl`. `publicUrl` is a path: join it to the instance's address before sharing it.

### intelfeed-tool

Runs any registry tool: the same tools this skill's CLI lists, with the same argument names. A tool error fails the node.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `tool` | A tool name | `""` | When empty the node uses `msg.tool`. |
| `args` | A JSON string, template | `""` | The arguments object as text, for example `"{\"limit\": 30}"`. |
| `params` | An object or `null` | `null` | Per-argument settings: `{"<argument>": {"t": "<type>", "v": "<value>"}}`. |

Arguments merge from three sources, later ones winning: `args`, then `params`, then `msg.args` (an object).

`params` types: `"msg"` (`v` is a dotted path into the message, without `msg.`), `"str"`, `"enum"` (one of the argument's listed values, sent as a string), `"num"`, `"bool"`, `"json"` (`v` is JSON text). An empty value is left out of the call.

`args` is parsed as JSON first, and `{{…}}` is filled in afterwards, inside its string values only. So:

- Every `{{…}}` must sit inside a quoted string: `"{\"query\": \"{{entry.title}}\"}"`. An unquoted placeholder (`{"limit": {{n}}}`) is not valid JSON and fails the node.
- A string that is only one placeholder takes the value's own type: `"{{entry_ids}}"` becomes the list, `"{{event.payload.count}}"` the number. A missing path becomes an empty string.
- A placeholder with other text around it renders as text.
- A value from the message can never add or change an argument, whatever characters it holds.

`params` with type `msg` does the same job as a whole-string placeholder; use whichever reads better.

```json
{"id": "n2", "type": "intelfeed-tool", "name": "", "tool": "add_to_campaign", "args": "{\"campaign_id\": \"<campaign id>\"}", "params": {"entry_id": {"t": "msg", "v": "entry_id"}}, "x": 320, "y": 120, "wires": [[]]}
```

Sets `msg.payload` to the tool's parsed result. Tools that work on supplied text and store nothing are useful for outside material: `scan_text_for_entities`, `extract_iocs_from_text`, `extract_detection_rules_from_text`.

### intelfeed-api

Calls any IntelFeed REST route. Prefer `intelfeed-tool` where a tool exists.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `method` | `"GET"`, `"POST"`, `"PUT"`, `"PATCH"`, `"DELETE"` | `"GET"` | |
| `path` | Template | `""` | Must start with `/api/`. When empty the node uses `msg.path`. A `{name}` segment, as the OpenAPI document writes a path parameter, is filled from `params.path`. |
| `body` | A JSON string, template | `""` | For POST, PUT and PATCH. When empty, `msg.payload` is sent. Follows the same rules as the tool node's `args`: every `{{…}}` inside a quoted string, and a string that is only one placeholder keeps the value's type. |
| `params` | An object or `null` | `null` | Per-parameter settings in three groups: `{"path": {…}, "query": {…}, "body": {…}}`. Each group is `{"<name>": {"t": "<type>", "v": "<value>"}}`, with the tool node's types. |

`params.path` values fill the `{name}` segments of `path`, URL-encoded; a `{name}` with no value fails the node. `params.query` values are appended as the query string, a list as a repeated parameter. `params.body` values are set over the `body` JSON, and the result is the request body. An empty value is left out.

```json
{"id": "n2", "type": "intelfeed-api", "name": "", "method": "POST", "path": "/api/campaigns/{campaign_id}/entries/bulk", "body": "", "params": {"path": {"campaign_id": {"t": "str", "v": "<campaign id>"}}, "body": {"entry_ids": {"t": "msg", "v": "entry_ids"}}}, "x": 320, "y": 120, "wires": [[]]}
```

Routes under `/api/auth/`, `/api/tokens`, `/api/automation/editor/` and `/api/admin/users` are refused. An HTTP error status fails the node. Sets `msg.payload` to the parsed response.

### intelfeed-python

Runs Python code on the message. Use it for parsing or reshaping that the other nodes cannot do; prefer `intelfeed-tool` or a core node where one does the job.

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `code` | Python source | `"return msg"` | The body of `def handler(msg):`. `msg` is a dict. Return the dict to send, or `None` to send nothing. |
| `timeoutSeconds` | 1 to 600 | `30` | The process is killed after this. |

The message goes in as JSON, so the code sees only JSON values; anything else (binary data, `_msgid`) stays on the message untouched. A key the code deletes is removed. Only the standard library is installed. The code's environment holds `PATH`, `HOME`, `TZ`, `LANG`, `INTELFEED_API_URL` and `INTELFEED_TOKEN` only. `print()` output goes to the Debug sidebar. An exception or a return value that is not a dict or `None` fails the node with the error and the code's line number.

```json
{"id": "n3", "type": "intelfeed-python", "name": "CVE ids", "code": "import re\nmsg[\"payload\"] = sorted(set(re.findall(r\"CVE-\\d{4}-\\d+\", msg[\"payload\"])))\nreturn msg", "timeoutSeconds": 30, "x": 320, "y": 120, "wires": [[]]}
```

## Event types

The event types the stream carries, grouped as the editor's picker groups them. Use the exact strings in `intelfeed-in`'s `types`, comma-separated.

`entry.pipeline_completed` is the usual trigger for per-article work: by then the entry's entities, observables and score exist. `entry.created` fires before extraction, so facts are mostly empty.

`cve.kev_added` and `correlation.kev_addition` are separate events, both emitted when a CVE enters the KEV catalogue. Subscribe to one of them, not both, or the flow runs twice.

**Entries**: `entry.analysis_failed`, `entry.analyzed`, `entry.content_changed`, `entry.created`, `entry.noted`, `entry.pipeline_completed`, `entry.scored`, `entry.source_deleted`, `entry.source_edited`, `entry.starred`, `entry.surfaced`, `entry.tagged`, `entry.translated`

**Entities**: `entity.aliases_changed`, `entity.creation_refused`, `entity.description_refreshed`, `entity.enriched`, `entity.field_claimed`, `entity.merged`, `entity.reclassified`, `entity_link.created`, `entity_link.false_positive`, `malware.created`, `malware.deleted`, `malware.updated`, `product.created`, `product.deleted`, `product.updated`, `proposal.applied`, `proposal.created`, `proposal.dismissed`, `relationship.confirmed`, `relationship.created`, `relationship.deleted`, `relationship.rejected`, `relationship.verdict_changed`, `stack.product_mentioned`, `threat_actor.created`, `threat_actor.deleted`, `threat_actor.updated`, `tool.created`, `tool.deleted`, `tool.updated`, `ttp.created`, `ttp.deleted`, `ttp.updated`, `vendor.created`, `vendor.deleted`, `vendor.updated`, `watch.entity_mentioned`

**Observables**: `observable.allowed`, `observable.captured`, `observable.created`, `observable.deleted`, `observable.denied`, `observable.sighted`, `observable.status_changed`

**CVEs**: `cve.affects_stack`, `cve.created`, `cve.cvss_changed`, `cve.deleted`, `cve.epss_jumped`, `cve.exploit_status_changed`, `cve.kev_added`, `cve.nickname_learned`, `cve.poc_published`, `cve.risk_tier_changed`, `cve.updated`

**Correlations**: `correlation.actor_malware_cooccurrence`, `correlation.coverage_gap`, `correlation.cve_score_change`, `correlation.exploit_status_change`, `correlation.feed_error`, `correlation.feed_stale`, `correlation.kev_addition`, `correlation.new_exploit_discovered`, `correlation.new_intel_for_rule`, `correlation.new_malware_for_known_actor`, `correlation.new_ttp_for_known_actor`, `correlation.new_ttp_for_known_malware`, `correlation.requirement_match`

**Detection**: `hunt_pack.drafted`, `rule.created`, `rule.deleted`, `rule.status_changed`, `rule.versioned`, `threat_board.reopened`, `threat_board.tracked`

**Signals and requirements**: `radar.feedback`, `requirement.created`, `requirement.expired`, `requirement.fulfilled`, `requirement.matched`, `signal.fired`

**Story threads**: `thread.created`, `thread.entry_added`, `thread.merged`, `thread.narrated`, `thread.peaked`, `thread.tagged`, `thread.went_dormant`

**Ransomware**: `ransomware.disclosure`, `ransomware.group_created`, `ransomware.victim_created`

**Analyst activity**: `campaign.created`, `campaign.deleted`, `campaign.entries_added`, `campaign.entry_added`, `campaign.status_changed`, `comment.created`, `share.created`, `share.revoked`, `user.mentioned`

**AI and reports**: `ai_run.completed`, `automation.file_created`, `automation.file_link_created`, `automation.file_link_revoked`, `daily_summary.generated`, `report.archived`, `report.generated`, `report.published`, `threat_brief.generated`

**Inbound webhooks (admin)**: `webhook.received`

**Operations (admin)**: `adjudication.breaker_tripped`, `ai.budget_exhausted`, `ai_provider.paused`, `cli_signin.expired`, `engine.started`, `engine.stopped`, `enrichment.breaker_opened`, `enrichment.credential_rejected`, `enrichment.paused`, `enrichment.resumed`, `feed.auto_paused`, `feed.created`, `feed.fetch_failed`, `feed.paused`, `feed.recovered`, `feed.removed`, `feed.resumed`, `feed.url_auto_updated`, `ingest.batch_completed`, `job.completed`, `job.failed`, `pipeline.stage_failed`, `ratelimit.fail_open`, `ratelimit.hit`, `source.synced`, `telegram.channel_discovered`

**Audit (admin)**: `api_token.created`, `api_token.revoked`, `auth.login_failed`, `auth.login_refused_disabled`, `auth.login_succeeded`, `auth.logout`, `auth.password_change_failed`, `auth.password_changed`, `auth.refresh_reuse_detected`, `auth.registered`, `auth.registration_refused`, `authz.admin_denied`, `automation.deleted`, `automation.flow_deployed`, `backup.config_exported`, `backup.config_imported`, `export.bulk`, `impersonation.refused_action`, `impersonation.started`, `logs.truncated`, `outbound.blocked`, `public.payload_refused`, `public.write_refused`, `public_rss.token_rotated`, `settings.changed`, `settings.reset`, `tool.executed`, `tool.refused`, `user.deactivated`, `user.deleted`, `user.password_reset_by_admin`, `user.reactivated`, `user.role_changed`

Each type's `payload` fields differ. To see a real one before writing `{{event.payload.<field>}}`, build the flow with a `debug` node after the `intelfeed-in` node, or ask the user to open the Automation page's Events section, which lists recent events with their payloads.

Work that IntelFeed queues (a rescan, a summary, a feed refresh) answers at once with a `task_id`. When it finishes, `job.completed` carries the same `task_id`, the job name in `payload.job`, and its counts; a failure emits `job.failed`.

## Start a flow from an inbound webhook

An outside system (Slack, GitHub, GitLab, a SIEM) starts a flow by posting to an inbound webhook. IntelFeed verifies the request and stores it; the flow starts from it with an `intelfeed-webhook-in` node.

1. `list_inbound_webhooks` to see what exists. To add one: `create_inbound_webhook '{"name": "github-push", "auth_mode": "hmac"}'`. `auth_mode` is `secret` (the sender sends the secret in `X-Webhook-Secret`, in GitLab's `X-Gitlab-Token`, or as a Bearer token), `hmac` (the sender signs the body with HMAC-SHA256; GitHub does this), `slack` (pass the Slack app's Signing Secret as `secret`) or `url` (no secret, for senders that cannot set headers).
2. Give the user the URL (the instance address plus the returned `path`) and the returned `secret`. The secret is returned only by this call.
3. Build the flow: one `intelfeed-webhook-in` node with the webhook's `id` in `webhookId` and its name in `webhookName`.

```json
[
  {"id": "n1", "type": "intelfeed-webhook-in", "name": "", "webhookId": "<id from create_inbound_webhook>", "webhookName": "github-push", "catchUpMinutes": 60, "x": 120, "y": 120, "wires": [[]]}
]
```

Wire `n1`'s output to the nodes that do the work.

What the flow gets: `msg.payload` is the request body: the JSON object the sender posted, the fields of a form post (Slack slash commands), or `{"text": "…"}` for anything else. `msg.webhook` is `{id, name, headers}`, where `headers` holds `user-agent`, `x-github-event`, `x-github-delivery`, `x-gitlab-event` and `x-request-id` when the sender set them. `msg.content_type` and `msg.delivery_id` describe the stored request, and `msg.event` is the `webhook.received` event. The event's own payload is `{webhook_id, name, delivery_id, content_type, size, headers}`; it does not hold the body.

The sender gets `202` (an empty `200` for a Slack webhook) as soon as the request is stored, before the flow runs, so a flow cannot write the HTTP response. To answer, send a new request: a Slack slash command carries `response_url` in its body, and the flow posts its reply there with an `http request` node (`get_automation_template` on the Slack RFI bot template shows the whole flow). A body may be up to the instance's size limit (5 MB by default). Stored bodies are kept as long as events are, so the sender should not post secrets it does not need to.

## Entry facts

`msg.entry` is this object. Filter conditions and `{{entry.…}}` templates read it.

| Field | Holds |
| --- | --- |
| `entry_id`, `title`, `summary`, `url`, `author`, `published_at` | The article. `url` is the source article's address. |
| `app_url` | The article's address in IntelFeed. Use it for a link back to the reader. |
| `content_text` | The article text, only when requested (`includeContent`, a keyword on the in node, or a `content_contains` condition). |
| `feed` | `{id, category_id, type, title}` |
| `priority_score` | The signal engine's score, or `null`. |
| `signals` | `[{type, score}]`. Types: `new_cve`, `new_pairing`, `scoop`, `source_convergence`, `under_reported`, `feed_echo`, `kev_added`, `epss_jump`, `epss_high`, `weaponized_poc`, `critical_cvss`, `pir_match`, `correlation_event`, `detection_content`, `research_depth`. |
| `cves` | `[{id, cvss, kev, epss}]` |
| `observables` | `[{kind, value, role, source, created_via, confidence, status, infra_tag, denied, added_at}]`. `source` is how this article came to carry the observable, `added_at` when. An `observable.captured` event is about the rows whose `added_at` is later than its payload's `since`. |
| `entities` | An object keyed by entity type (`threat_actor`, `malware`, `tool`, `cve`, `product`, `ttp`), each a list of `{id, name}`. A type with nothing on the entry is absent. |
| `tags`, `is_read`, `is_starred`, `is_bookmarked`, `watched_entities` | The tab owner's own tags, reader state and watched entities on this entry. |
| `has_note` | Whether anyone has a note on the entry. |

## Filter conditions

`intelfeed-filter`'s `conditions` field is a JSON string holding either one condition or a group:

```json
{"type": "severity_above", "config": {"min_cvss": 9}}
```

```json
{"operator": "AND", "conditions": [{"type": "has_signal", "config": {"types": ["kev_added"]}}, {"type": "severity_above", "config": {"min_cvss": 9}}]}
```

`operator` is `"AND"` or `"OR"`. Groups nest: a member of `conditions` can itself be a group. The editor's form shows one flat group; a nested tree still runs and the editor leaves it as written. An unknown `type` or a bad value is an error on the node, not a silent "no match".

Because the field is a string inside JSON, its quotes are escaped in the node object: `"conditions": "{\"type\": \"entity_watchlisted\", \"config\": {}}"`. Build the condition as an object and serialize it; do not hand-escape. A `conditions` string that is not valid JSON, an unknown condition type or a setting that cannot be read is a node error, never a match.

List values accept a JSON array or one comma-separated string, except `feed_ids` and `category_ids` on `feed_matches`, which must be arrays.

| Type | `config` | Matches when |
| --- | --- | --- |
| `feed_matches` | `feed_ids` (list), `category_ids` (list) | The entry's feed is one of the feeds, or in one of the categories. Both empty matches everything. |
| `content_contains` | `pattern` (string), `is_regex` (bool, default `false`) | Title, text or summary contains the pattern, case-insensitive. |
| `severity_above` | `min_cvss` (number, default 0) | Any CVE on the entry has CVSS at or above the number. |
| `author_matches` | `authors` (list) | The author contains one of the names, case-insensitive. |
| `tag_matches` | `tags` (list) | The entry has one of the tags (the tab owner's tags). |
| `feed_type_matches` | `types` (list), for example `rss`, `youtube`, `reddit`, `github_repo` | The feed's adapter type is in the list. |
| `is_read` | `value` (bool, default `true`) | The owner's read state equals `value`. |
| `is_starred` | `value` (bool, default `true`) | The owner's star state equals `value`. |
| `is_bookmarked` | `value` (bool, default `true`) | The owner's bookmark state equals `value`. |
| `has_note` | none | The entry has a note. |
| `priority_score_above` | `min` (number, default 1.0) | The priority score is at or above the number. |
| `has_signal` | `types` (list of signal types; empty means any) | The entry has one of the signals. |
| `entity_watchlisted` | none | The entry mentions an entity the tab owner watches. |
| `has_observable` | `kinds` (list), `roles` (list), `sources` (list of `ai`, `ttp`, `manual`, `publisher`, `sighting`, `adjudicator`, `feed`; empty means all but `feed`), `min_confidence` (number), `exclude_infra_tagged` (bool, default `true`) | The entry has an observable that passes every set field. Denied observables never count. |

## Core Node-RED nodes

`list_automation_node_types` shows what is installed. These are the ones flows here use most. The first six shapes are copied from shipped templates.

**inject**: starts a flow on a schedule. `crontab` is a five-field cron expression in the container's time zone (UTC unless the operator set `TZ`). Leave `once` false unless the flow should also run each time it is deployed. A missed slot (Node-RED down at that minute) is not caught up.

```json
{"id": "n1", "type": "inject", "name": "daily 07:00", "props": [{"p": "payload"}], "payload": "", "payloadType": "date", "repeat": "", "crontab": "0 7 * * *", "once": false, "x": 120, "y": 120, "wires": [["n2"]]}
```

For a fixed interval instead of a cron time, set `"crontab": ""` and `"repeat"` to the number of seconds as a string, for example `"repeat": "900"`.

**switch**: routes on a message property. Use it to filter events that have no entry, where `intelfeed-filter` cannot be used. One output per rule.

```json
{"id": "n2", "type": "switch", "name": "duplicate review only", "property": "event.payload.job", "propertyType": "msg", "rules": [{"t": "eq", "v": "review-duplicates", "vt": "str"}], "checkall": "true", "repair": false, "outputs": 1, "x": 320, "y": 120, "wires": [["n3"]]}
```

Other rule operators include `neq`, `lt`, `lte`, `gt`, `gte`, `cont` (contains), `regex`, `true`, `false`, `null`, `nnull`, `empty`, `nempty` and `else`. The ones without a value take only `{"t": "nempty"}`.

**change**: sets, moves or deletes message properties. `tot` is the type of the value: `str`, `num`, `bool`, `json`, `msg`, `jsonata` or `env`.

```json
{"id": "n3", "type": "change", "name": "outcome and counts", "rules": [{"t": "set", "p": "payload", "pt": "msg", "to": "{\"result\": event.payload.result, \"counts\": event.payload.counts}", "tot": "jsonata"}], "x": 520, "y": 120, "wires": [["n4"]]}
```

**function**: JavaScript over `msg`. Return `msg` to continue, `null` to stop. Read a tab environment variable with `env.get('NAME')`. Never write a secret into `func`: the code is stored in the flow, shown to everyone with editor access, and exported with it.

```json
{"id": "n2", "type": "function", "name": "build the request", "func": "const key = env.get('VT_API_KEY');\nif (!key) {\n    node.error('Set VT_API_KEY in this flow\\'s environment variables', msg);\n    return null;\n}\nmsg.url = 'https://www.virustotal.com/api/v3/domains/' + msg.event.payload.value;\nmsg.headers = { 'x-apikey': key };\nreturn msg;", "outputs": 1, "noerr": 0, "initialize": "", "finalize": "", "libs": [], "x": 320, "y": 120, "wires": [["n3"]]}
```

To fan a list out into one message per item, return an array of messages inside an array: `return [msg.entries.map(e => ({ entry_id: e.id, entry: null }))];`. External npm modules are not available in function nodes.

**http request**: calls an outside service. With `url` empty the node reads `msg.url`; with `method` `"use"` it reads `msg.method`. `msg.headers` and `msg.payload` are sent. `"ret": "obj"` parses a JSON response into `msg.payload`; the status is in `msg.statusCode`.

```json
{"id": "n3", "type": "http request", "name": "VirusTotal", "method": "GET", "ret": "obj", "paytoqs": "ignore", "url": "", "persist": false, "authType": "", "senderr": false, "x": 520, "y": 120, "wires": [["n4"]]}
```

This node calls out from the Node-RED container directly. It does not pass IntelFeed's outbound address guard and does not appear in `get_automation_activity`. To post JSON to a webhook, use `intelfeed-webhook` instead. Use `http request` to fetch data, or when the call needs a method or headers the webhook node cannot send.

**debug**: shows a message property in the editor's debug sidebar and on the node's status. It has no outputs, so `wires` is `[]`.

```json
{"id": "n4", "type": "debug", "name": "result", "active": true, "tosidebar": true, "console": false, "tostatus": true, "complete": "payload", "targetType": "msg", "statusVal": "", "statusType": "auto", "x": 720, "y": 120, "wires": []}
```

The debug sidebar is only visible in the editor. From the CLI, the evidence that a flow ran is `get_automation_activity`.

**delay**: paces messages, for example to stay under an outside API's rate limit. No shipped template uses it; these are Node-RED's standard fields, so read the node back with `get_automation_flow` after creating it. One message per 15 seconds, queueing the rest:

```json
{"id": "n2", "type": "delay", "name": "4 per minute", "pauseType": "rate", "timeout": "5", "timeoutUnits": "seconds", "rate": "1", "nbRateUnits": "15", "rateUnits": "second", "randomFirst": "1", "randomLast": "5", "randomUnits": "seconds", "drop": false, "allowrate": false, "outputs": 1, "x": 320, "y": 120, "wires": [["n3"]]}
```

**split** and **join**: `split` turns an array in `msg.payload` into one message per item, and `join` collects messages back into one. No shipped template uses them and `join` has many interacting settings, so prefer a `function` node for fan-out (above), and build a `join` in the editor when one is needed.

**catch**: receives errors raised by other nodes on the tab. Without one, a failed node's error goes to the Node-RED log and the node's status only.

## Secrets and webhook URLs

A flow's JSON is visible to everyone with editor access and is exported with the flow. Keep secrets out of it: no API keys in `func`, in `args`, in a `change` rule or in a node's `url`.

Secrets belong in the tab's environment variables, stored with the credential type so they are encrypted and not exported. `propose_automation_flow` and `update_automation_flow` take them as `env`, a list of `{"name", "type", "value"}` with type `str`, `num`, `bool`, `json`, `cred` or `env`. A template's `env` (from `get_automation_template`) is passed the same way. On update, `env` replaces the whole list, so read the flow first and send back the variables to keep.

1. Create the flow so that it reads the variable (`env.get('NAME')` in a `function` node, or a `change` rule with `"tot": "env"`) and fails with a clear error when it is missing, as the function example above does. Declare the variable in `env`, for example `{"name": "VT_API_KEY", "type": "cred", "value": ""}`.
2. Set `value` only when the user gave you the secret in this conversation. Otherwise leave it empty, say in `info` which variables to fill, and ask the user to open the flow in the editor (Automation page > Flows), double-click the tab, open Environment variables, enter each value and deploy. Then enable the flow.

A webhook URL usually contains its own secret (Slack, Discord and Teams URLs do). There are two ways to supply it:

- **In the editor, on the node.** Create the `intelfeed-webhook` node with a name such as `"webhook (set the URL)"`. The user double-clicks it, pastes the URL, and deploys. This is what the shipped templates do.
- **From a tab environment variable.** Put a `function` node before the webhook node that sets `msg.url = env.get('WEBHOOK_URL')`, and have the user add `WEBHOOK_URL` to the tab. The second worked example does this. It suits a flow that posts to several URLs or shares one URL between nodes.

The node's own URL is a node credential, which the flow tools cannot set, so the first way always needs a step in the editor. The second way needs none when the user gave you the URL: pass it as the variable's `value`. Tell the user exactly what is left to do when reporting what was created, and do not enable the flow until every URL and key is in place: an enabled flow with no URL fails on every message.

Node credentials are stored against the node's id. `update_automation_flow` keeps a node's saved URL only when the node is sent back with the same id.

## Worked examples

Each block is a complete argument for `propose_automation_flow`. Save it to a file and pass it as `"$(cat flow.json)"` to avoid shell quoting problems.

### Tag and star critical KEV articles

Based on the template `signals/kev-in-the-wild-fastlane`. Needs no editor step. `entry.scored` fires when the signal engine scores an article; the filter keeps those with the `kev_added` signal and a CVE at CVSS 9 or higher.

```json
{
  "label": "Tag and star critical KEV articles",
  "info": "When an article is scored with the KEV-added signal and has a CVE at CVSS 9 or higher, tag it kev-critical and star it for the flow's owner.",
  "nodes": [
    {
      "id": "n1",
      "type": "intelfeed-in",
      "name": "",
      "types": "entry.scored",
      "keyword": "",
      "keywordIsRegex": true,
      "severity": "",
      "attachFacts": true,
      "catchUpMinutes": 60,
      "x": 120,
      "y": 120,
      "wires": [["n2"]]
    },
    {
      "id": "n2",
      "type": "intelfeed-filter",
      "name": "KEV and CVSS 9+",
      "conditions": "{\"operator\": \"AND\", \"conditions\": [{\"type\": \"has_signal\", \"config\": {\"types\": [\"kev_added\"]}}, {\"type\": \"severity_above\", \"config\": {\"min_cvss\": 9}}]}",
      "outputs": 2,
      "x": 320,
      "y": 120,
      "wires": [["n3"], []]
    },
    {
      "id": "n3",
      "type": "intelfeed-entry",
      "name": "",
      "action": "tag",
      "value": "kev-critical",
      "x": 520,
      "y": 120,
      "wires": [["n4"]]
    },
    {
      "id": "n4",
      "type": "intelfeed-entry",
      "name": "",
      "action": "star",
      "value": "",
      "x": 720,
      "y": 120,
      "wires": [[]]
    }
  ]
}
```

### Daily digest of one actor to a webhook

Based on the template `reporting/daily-intel-digest`, with the URL read from a tab environment variable. At 07:00 container time it searches the last 24 hours for the actor, stops when there is nothing, runs the `intelligence_briefing` prompt over the articles, and posts the result. The format node also lists the articles (from `msg.entries`) under the summary. The user adds `DIGEST_WEBHOOK_URL` to the tab before the flow is enabled.

Replace the actor name in `query` with the entity's exact name from `search_entities`. Confirm that the prompt exists on the instance and returns a `summary` field before relying on `{{ai.summary}}`.

```json
{
  "label": "Daily APT29 digest",
  "info": "Every day at 07:00 (container time), summarizes the last 24 hours of articles that mention APT29 and posts the digest to a webhook. Before enabling: double-click this tab, open Environment variables, and enter the webhook URL as DIGEST_WEBHOOK_URL.",
  "env": [{"name": "DIGEST_WEBHOOK_URL", "type": "cred", "value": ""}],
  "nodes": [
    {
      "id": "n1",
      "type": "inject",
      "name": "daily 07:00",
      "props": [{"p": "payload"}],
      "payload": "",
      "payloadType": "date",
      "repeat": "",
      "crontab": "0 7 * * *",
      "once": false,
      "x": 120,
      "y": 120,
      "wires": [["n2"]]
    },
    {
      "id": "n2",
      "type": "intelfeed-entries",
      "name": "APT29, last 24h",
      "query": "threat_actor:\"APT29\"",
      "sinceHours": 24,
      "limit": 40,
      "sort": "newest",
      "x": 320,
      "y": 120,
      "wires": [["n3"]]
    },
    {
      "id": "n3",
      "type": "switch",
      "name": "any articles?",
      "property": "entry_ids",
      "propertyType": "msg",
      "rules": [{"t": "nempty"}],
      "checkall": "true",
      "repair": false,
      "outputs": 1,
      "x": 520,
      "y": 120,
      "wires": [["n4"]]
    },
    {
      "id": "n4",
      "type": "intelfeed-ai",
      "name": "",
      "task": "intelligence_briefing",
      "foldThreads": true,
      "timeoutSeconds": 300,
      "x": 720,
      "y": 120,
      "wires": [["n5"]]
    },
    {
      "id": "n5",
      "type": "intelfeed-format",
      "name": "",
      "platform": "slack",
      "title": "APT29: last 24 hours",
      "link": "",
      "message": "{{ai.summary}}",
      "username": "IntelFeed",
      "channel": "",
      "x": 920,
      "y": 120,
      "wires": [["n6"]]
    },
    {
      "id": "n6",
      "type": "function",
      "name": "webhook URL from the tab",
      "func": "const url = env.get('DIGEST_WEBHOOK_URL');\nif (!url) {\n    node.error('Set DIGEST_WEBHOOK_URL in this flow\\'s environment variables', msg);\n    return null;\n}\nmsg.url = url;\nreturn msg;",
      "outputs": 1,
      "noerr": 0,
      "initialize": "",
      "finalize": "",
      "libs": [],
      "x": 1120,
      "y": 120,
      "wires": [["n7"]]
    },
    {
      "id": "n7",
      "type": "intelfeed-webhook",
      "name": "post the digest",
      "x": 1320,
      "y": 120,
      "wires": [[]]
    }
  ]
}
```

### Alert when a watched entity is mentioned

Based on the template `signals/watched-entity-alert`. Each article that finishes the pipeline is tested against the watchlist of the flow's owner; a match is tagged, given a priority tag and posted. The user sets the URL on the webhook node in the editor before the flow is enabled. The watchlist is read on every article, so adding a watch needs no change to the flow.

```json
{
  "label": "Alert on watched entities",
  "info": "When an article mentions an entity on the flow owner's watchlist, tag it watched-entity, mark it high priority and post it to a webhook. Before enabling: double-click the webhook node and set its URL.",
  "nodes": [
    {
      "id": "n1",
      "type": "intelfeed-in",
      "name": "",
      "types": "entry.pipeline_completed",
      "keyword": "",
      "keywordIsRegex": true,
      "severity": "",
      "attachFacts": true,
      "catchUpMinutes": 60,
      "x": 120,
      "y": 120,
      "wires": [["n2"]]
    },
    {
      "id": "n2",
      "type": "intelfeed-filter",
      "name": "mentions a watched entity",
      "conditions": "{\"type\": \"entity_watchlisted\", \"config\": {}}",
      "outputs": 2,
      "x": 320,
      "y": 120,
      "wires": [["n3"], []]
    },
    {
      "id": "n3",
      "type": "intelfeed-entry",
      "name": "",
      "action": "tag",
      "value": "watched-entity",
      "x": 520,
      "y": 120,
      "wires": [["n4"]]
    },
    {
      "id": "n4",
      "type": "intelfeed-entry",
      "name": "",
      "action": "priority",
      "value": "high",
      "x": 720,
      "y": 120,
      "wires": [["n5"]]
    },
    {
      "id": "n5",
      "type": "intelfeed-format",
      "name": "",
      "platform": "slack",
      "title": "{{entry.title}}",
      "link": "{{entry.url}}",
      "message": "Watched entity mentioned in an article from {{entry.feed.title}}.",
      "username": "IntelFeed",
      "channel": "",
      "x": 920,
      "y": 120,
      "wires": [["n6"]]
    },
    {
      "id": "n6",
      "type": "intelfeed-webhook",
      "name": "webhook (set the URL)",
      "x": 1120,
      "y": 120,
      "wires": [[]]
    }
  ]
}
```

## Checking and fixing a flow

- `get_automation_activity '{"flow_id": "<tab_id>"}'` lists each IntelFeed call the flow made: `kind`, `name`, `status`, `error`, `duration_ms`, `entry_id`, `node_id`. Add `"status": "error"` for failures only. `node_id` is the id of the node that made the call, as `get_automation_flow` shows it.
- No rows can mean the trigger has not fired yet (no matching event, or the cron time has not come), the filter matched nothing, or the flow is still disabled. `list_automation_flows` shows `disabled`.
- Steps that do not call IntelFeed (`function`, `switch`, `change`, `http request`, and `intelfeed-format`) leave no activity row. An error in one of them shows only in the editor.
- To test an event-driven flow without waiting, cause the event: for example tag or star an entry for `entry.tagged` or `entry.starred`, or ingest a short text with `ingest_text` for `entry.pipeline_completed`. A scheduled flow can be tested by setting its `inject` node to a cron time a few minutes ahead, then setting it back.
- To change a flow: `get_automation_flow`, edit the returned `nodes`, and send the whole list back with `update_automation_flow`. Keep each existing node's `id`: a node sent with an id the tab already has keeps it. A node with any other id is new and gets a fresh id, with the references to it rewritten, so short ids like `n9` are fine for added nodes. The change deploys at once, to a flow that may be enabled, so disable it first when the edit is large.
