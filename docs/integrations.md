# Integration Cookbook

Recipes for chat alerts, SIEM and firewall feeds, API pulls, AI providers and enrichment.

**Contents**

- [Prerequisites for All Recipes](#prerequisites-for-all-recipes)
  - [Obtain an API Token](#obtain-an-api-token)
- [Outbound Integrations: IntelFeed → External Systems](#outbound-integrations-intelfeed--external-systems)
  - [1. Slack Notifications](#1-slack-notifications)
  - [2. Discord Notifications](#2-discord-notifications)
  - [3. Custom HTTP Webhook (Generic JSON)](#3-custom-http-webhook-generic-json)
  - [4. Microsoft Teams](#4-microsoft-teams)
  - [5. Email Digest](#5-email-digest)
  - [6. SIEM Ingestion](#6-siem-ingestion)
  - [7. MISP and Other Threat Intel Platforms](#7-misp-and-other-threat-intel-platforms)
  - [8. Detection Rule Export to GitHub / GitLab](#8-detection-rule-export-to-github--gitlab)
  - [9. Exports (Markdown, CSV, ATT&CK Layer)](#9-exports-markdown-csv-attck-layer)
- [Inbound Integrations: External Systems → IntelFeed](#inbound-integrations-external-systems--intelfeed)
  - [10. OPML Import (Bulk Feed Onboarding)](#10-opml-import-bulk-feed-onboarding)
  - [11. Manual URL/PDF Ingestion via REST API](#11-manual-urlpdf-ingestion-via-rest-api)
  - [12. Polling IntelFeed via REST API](#12-polling-intelfeed-via-rest-api)
  - [13. IntelFeed CLI Integration](#13-intelfeed-cli-integration)
- [Configuration Recipes](#configuration-recipes)
  - [14. Configure Claude as AI Provider](#14-configure-claude-as-ai-provider)
  - [15. Configure OpenAI as AI Provider](#15-configure-openai-as-ai-provider)
  - [16. Configure Local Ollama](#16-configure-local-ollama)
  - [17. Configure an OpenAI-Compatible Endpoint](#17-configure-an-openai-compatible-endpoint-lm-studio-vllm-llamacpp-openrouter-litellm-groq)
  - [18. Configure Enrichment Sources](#18-configure-enrichment-sources)
  - [19. Image Proxy Configuration](#19-image-proxy-configuration)
- [Authoring Complex Automation Patterns](#authoring-complex-automation-patterns)
  - [20. Multi-step flow: extract, find rules, notify Slack](#20-multi-step-flow-extract-find-rules-notify-slack)
  - [21. Morning Briefing: Scheduled Digest](#21-morning-briefing-scheduled-digest)
  - [22. Watched-Entity Alerts](#22-watched-entity-alerts)
  - [23. Start a Flow from an Outside System (Inbound Webhook)](#23-start-a-flow-from-an-outside-system-inbound-webhook)
  - [24. Read the Event Stream with a Token](#24-read-the-event-stream-with-a-token)
- [Summary Table: Integration Methods](#summary-table-integration-methods)
- [Troubleshooting](#troubleshooting)
  - [Webhook not firing](#webhook-not-firing)
  - [API authentication fails](#api-authentication-fails)
  - [Enrichment sources not running](#enrichment-sources-not-running)
  - [Image proxy issues](#image-proxy-issues)
- [Related Documentation](#related-documentation)

## Prerequisites for All Recipes

An account, your instance URL (such as `https://intelfeed.example.com` or `http://localhost:8000`), and network access between IntelFeed and the other system.

### Obtain an API Token

There are two kinds of token. Both are sent as `Authorization: Bearer <token>`.

**A personal access token, for scripts and SIEMs.** Create one under **Settings → Account → API tokens**. It starts with `ift_`, is shown once, and expires when chosen: never, or after 30 days, 90 days or 1 year. Its scopes limit what it may do: `api:read` for GET requests, `api:write` for requests that change data, `events:read` for the event stream, `ai:run` for prompt runs and `tools:execute` for the tool registry. A token never has more rights than the account that created it. The recipes below that read data need `api:read`. See [Personal access tokens](automation.md#personal-access-tokens) for what each scope allows.

**A session token, from the login route.** It suits interactive use and the examples that sign in with a username and password:

```bash
curl -X POST https://intelfeed.example.com/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "your_username", "password": "your_password"}'
```

Response:

```json
{
  "access_token": "eyJ0eXAiOiJKV1QiLCJhbGc...",
  "refresh_token": "eyJ0eXAiOiJKV1QiLCJhbGc...",
  "token_type": "bearer"
}
```

- Access tokens last 2 hours (`access_token_expire_minutes`, default 120); refresh tokens 7 days (`refresh_token_expire_days`).
- `POST /api/auth/refresh` with `{"refresh_token": "..."}` returns a new pair; each refresh token works once.

---

## Outbound Integrations: IntelFeed → External Systems

**Automation flows** send data out. They are built in the Node-RED editor under **Automation → Editor** ([automation.md](automation.md)). Three nodes do the sending:

- **intelfeed format** then **intelfeed webhook out** posts a message to a URL. The format node's **Platform** is Slack, Discord or plain JSON.
- **intelfeed email** sends through the instance mail server (recipe 5).
- **intelfeed file** stores output (CSV, JSON, PDF and other allowed types) in IntelFeed, for download or as an email attachment.

**The webhook out node.** Its **URL**, **Secret header** and **Header value** are stored as Node-RED credentials, not in the flow. The POST itself is made by IntelFeed's `send_webhook` tool, so the network rules below apply, each send is listed under **Automation → Activity**, and a retried event is not posted twice within 24 hours. The node posts every body in `msg.payloads` (what the format node produces), or `msg.payload` when there is none. A body is JSON, at most 256 KiB, and the receiver has 15 seconds to answer. The node's output is `{"status_code": …, "ok": …}`.

**Templates.** The format node's Title, Link and Message, the email node's To, Subject and Body, and the Path and Body fields of the api node take `{{…}}` placeholders. A placeholder is a path on the message, and a missing path renders as empty text. With **Attach facts** ticked on the in node, `msg.entry` holds the article: `{{entry.title}}`, `{{entry.url}}` (the source article), `{{entry.app_url}}` (the article's page in IntelFeed, absolute when `PUBLIC_BASE_URL` is set), `{{entry.summary}}`, `{{entry.author}}`, `{{entry.published_at}}`, `{{entry.feed.title}}`, `{{entry.priority_score}}`, `{{entry.entry_id}}`. The event is `msg.event`: `{{event.type}}`, `{{event.subject_id}}`, `{{event.payload.…}}`. After an **intelfeed ai** node, `msg.ai` holds the prompt's result.

**Network safety.** Webhook URLs are checked and the connection pinned to the checked address, so DNS changes can't redirect it; redirects aren't followed.

- Webhooks may reach private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) unless `WEBHOOK_ALLOW_PRIVATE_NETWORKS=false` in `.env`.
- Loopback (127.0.0.0/8, `::1`, `localhost`) and link-local (169.254.0.0/16, used for cloud metadata, plus `fe80::/10` and `fd00:ec2::254`) are always refused.
- Feeds, linked articles, transcripts, manual ingest, feed discovery and the image proxy share the guard (`backend/app/core/safe_http.py`) but refuse private ranges unless `OUTBOUND_ALLOW_PRIVATE_NETWORKS=true`.

### 1. Slack Notifications

1. At api.slack.com/apps, open an app, turn on **Incoming Webhooks**, **Add New Webhook to Workspace**, pick the channel, copy the URL.
2. In **Automation → Editor**, wire three nodes:
   - **intelfeed in**: Event types `entry.pipeline_completed`. Optionally a **Keyword**, or **Min CVE severity** (`low`, `medium`, `high` or `critical`: a CVE in the article with CVSS of at least 0.1, 4, 7 or 9).
   - **intelfeed format**: Platform **Slack**, Title `{{entry.title}}`, Link `{{entry.url}}`, Message in markdown, such as `{{entry.summary}}`. Username and Channel are optional (app webhooks post to the channel picked in step 1).
   - **intelfeed webhook out**: paste the URL from step 1.
3. Deploy.

The template **Slack / Discord priority alerts** (Automation → Templates) is this flow with a priority-score filter and two channels.

**Body** the format node builds:

```json
{
  "text": "Entry Title",
  "username": "IntelFeed",
  "icon_emoji": ":shield:",
  "unfurl_links": false,
  "unfurl_media": false,
  "channel": "#threat-intel",
  "blocks": [
    {"type": "section", "text": {"type": "mrkdwn", "text": "*<https://example.com/article|Entry Title>*"}},
    {"type": "section", "text": {"type": "mrkdwn", "text": "Summary text..."}}
  ]
}
```

- `channel` is sent only if set.
- The message's markdown becomes Slack mrkdwn: links, bold, strikethrough and bullets are converted, a heading becomes a header block and `---` a divider.
- When the message carries `msg.entries` (from an **intelfeed entries** node), each article is added as a linked bullet.
- A long message is split: 2,900 characters per section, 48 blocks per post, with later posts marked "(continued)".

---

### 2. Discord Notifications

In Discord, **Server Settings → Integrations → Webhooks → New Webhook**, pick the channel, copy the URL. Build the flow from recipe 1 with the format node's Platform set to **Discord** and that URL on the webhook out node. Username is optional (default `IntelFeed`); Channel is not used.

**Body** the format node builds:

```json
{
  "username": "IntelFeed",
  "embeds": [
    {
      "description": "**[Zero-Day RCE in Product X](https://example.com/article)**\n\nSummary text...",
      "color": 16220518
    }
  ]
}
```

The title, the message and any `msg.entries` go into the embed description. The color is always `0xF78166`. A long message is split into embeds of 4,000 characters, at most 10 embeds and about 5,500 characters per post.

---

### 3. Custom HTTP Webhook (Generic JSON)

For n8n, Zapier or your own service there are two ways to build the body.

**Plain JSON from the format node.** Set Platform to **plain JSON**. The body is:

```json
{
  "message": "Rendered Message field",
  "title": "Critical CVE in OpenSSL",
  "url": "https://example.com/cve",
  "channel": "optional",
  "entries": [{"id": "550e8400-e29b-41d4-a716-446655440000", "title": "…", "url": "…"}]
}
```

`title` and `url` are `null` when the Title and Link fields are empty. `channel` and `entries` appear only when set.

**Your own shape.** Put a **function** node (Node-RED's own) between the in node and the webhook out node, with no format node, and set `msg.payload` to the object to send:

```javascript
const e = msg.entry || {};
msg.payload = {
    event_type: msg.event.type,
    entry_id: e.entry_id,
    title: e.title,
    url: e.url,
    summary: e.summary,
    author: e.author,
    published_at: e.published_at,
    cves: (e.cves || []).map((c) => c.id),
};
return msg;
```

`msg.entry` also carries `feed`, `priority_score`, `signals`, `observables`, `entities` and `tags`. Tick **Include text** on an **intelfeed facts** node to add `content_text` (the first 20,000 characters).

On the webhook out node, set **URL** to `https://your-service.example.com/webhook`. If the service needs a token, set **Secret header** to `Authorization` and **Header value** to `Bearer YOUR_TOKEN`. The node sends one secret header.

---

### 4. Microsoft Teams

Use the function-node shape from recipe 3 with the URL of a Teams channel incoming webhook. The classic **Incoming Webhook** connector takes a MessageCard (Teams **Workflows** webhooks expect an Adaptive Card instead):

```javascript
const e = msg.entry || {};
msg.payload = {
    "@type": "MessageCard",
    "@context": "https://schema.org/extensions",
    summary: e.title,
    themeColor: "E74C3C",
    sections: [{
        activityTitle: e.title,
        activitySubtitle: "Source: " + ((e.feed && e.feed.title) || ""),
        facts: [
            { name: "Author", value: e.author || "" },
            { name: "Published", value: e.published_at || "" },
        ],
        text: e.summary || "",
    }],
    potentialAction: [
        { "@type": "OpenUri", name: "View Full Article", targets: [{ os: "default", uri: e.url }] },
    ],
};
return msg;
```

---

### 5. Email Digest

Set the mail server under **Settings → System** (`smtp_host`, `smtp_port`, `smtp_security`, `smtp_username`, `smtp_password`, `smtp_from_address`; **Send Test Email** checks them). Then end a flow with an **intelfeed email** node:

- **To**: comma-separated addresses.
- **Subject**: such as `[IntelFeed] {{entry.title}}`.
- **Body**: markdown with `{{…}}` placeholders. Left empty, the body is `msg.payload`.
- **Format**: `markdown` (rendered to HTML), `text` or `html`.

When the message carries `msg.file_id` (an **intelfeed file** node earlier in the flow), that file is attached. For one digest email instead of one per article, use the scheduled flow in [recipe 21](#21-morning-briefing-scheduled-digest). At most `smtp_max_per_hour` emails go out per hour across the instance. See [engine-settings.md](engine-settings.md) for the `smtp_*` settings.

To send through a service instead (Zapier, n8n, AWS SES, SendGrid), post to its hook URL with the function-node shape from recipe 3:

```javascript
const e = msg.entry || {};
msg.payload = {
    to: "security-team@example.com",
    subject: "IntelFeed Alert: " + e.title,
    html: "<h2>" + e.title + "</h2><p>" + (e.summary || "") + "</p><p><a href='" + e.url + "'>View article</a></p>",
};
return msg;
```

---

### 6. SIEM Ingestion

Push articles with a webhook flow (6a–6c) or pull indicator files (6d). To push detection rules instead of articles, start from the template **Push new rules to your SIEM**.

#### 6a. Splunk HTTP Event Collector (HEC)

In Splunk, create a token under **Settings → Data Inputs → HTTP Event Collector**. Build **intelfeed in** → **function** → **intelfeed webhook out**.

- Webhook node **URL**: the HEC URL, such as `https://splunk.example.com:8088/services/collector`
- **Secret header**: `Authorization`, **Header value**: `Splunk YOUR_HEC_TOKEN`
- Function node:

```javascript
const e = msg.entry || {};
msg.payload = {
    event: { entry_id: e.entry_id, title: e.title, url: e.url, content: e.summary, source: "intelfeed" },
    sourcetype: "_json",
    source: "intelfeed",
};
return msg;
```

Test HEC by hand:

```bash
curl -X POST https://splunk.example.com:8088/services/collector \
  -H "Authorization: Splunk YOUR_HEC_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"event": {"title": "Critical CVE", "url": "https://example.com", "source": "intelfeed"}}'
```

#### 6b. Elastic / Logstash

Logstash HTTP input:

```text
input {
  http {
    port => 8080
    codec => json
  }
}
```

Webhook node **URL**: `http://logstash.example.com:8080`. Function node:

```javascript
const e = msg.entry || {};
msg.payload = { timestamp: e.published_at, type: "intelfeed", title: e.title, url: e.url, summary: e.summary };
return msg;
```

#### 6c. Microsoft Sentinel (Azure Log Analytics)

The HTTP Data Collector API needs each request signed with the workspace's shared key, which the webhook out node does not do. Post the recipe 3 body to a relay (Logic App, Azure Function, n8n) that signs and forwards it:

```bash
curl -X POST "https://YOUR_WORKSPACE.ods.opinsights.azure.com/api/logs?api-version=2016-04-01" \
  -H "Authorization: SharedKey WORKSPACE_ID:SIGNATURE" \
  -H "Content-Type: application/json" \
  -H "Log-Type: IntelFeedAlert" \
  -d '[{"Title": "Critical CVE", "URL": "https://example.com", "Author": "Security Researcher"}]'
```

#### 6d. Indicator Feeds (EDL, Lookup CSV, TAXII 2.1)

Firewalls, SIEMs and TIPs can pull the observables list: active, recently seen indicators above a confidence floor, minus shared infrastructure (CDNs, VPN exits). Off by default; enable in **Settings → Engine → Publishing**:

| Setting | Default | Meaning |
|---------|---------|---------|
| `observables_publish_enabled` | `false` | Publishing on |
| `observables_publish_token` | empty | Comma-separated `name:secret` pairs, one per consumer |
| `observables_publish_min_confidence` | `0.6` | Minimum confidence |
| `observables_publish_max_age_days` | `90` | Drop if unseen this many days |
| `observables_publish_never_suffixes` | empty | Never-publish domains (such as yours) |

Requests need a publish token, not a login token: `Authorization: Bearer <secret>`, or `?token=<secret>` where headers can't be set.

| URL | Format | Contents |
|-----|--------|----------|
| `/api/publish/edl/ipv4.txt` | One per line | IPv4 and IPv6 |
| `/api/publish/edl/domains.txt` | One per line | Domains |
| `/api/publish/edl/urls.txt` | One per line | URLs |
| `/api/publish/lookup/hashes.csv` | CSV: kind, value, label, role, confidence, last_seen | MD5, SHA-1, SHA-256 |
| `/api/publish/lookup/host_artifacts.csv` | Same CSV | Host artifacts: command lines, registry keys, paths, mutexes, pipes, services, tasks, user agents, HTTP headers |
| `/api/taxii2/` | TAXII 2.1, read-only | Collection `observables` of STIX 2.1 indicators |

```bash
curl -H "Authorization: Bearer <publish-secret>" \
  https://intelfeed.example.com/api/publish/edl/domains.txt
```

TAXII objects are at `/api/taxii2/api/collections/observables/objects/`, with `added_after`, `next` and `limit` (default 500, max 5,000). `valid_until` follows confidence decay. Scoring: [observables.md](observables.md).

---

### 7. MISP and Other Threat Intel Platforms

- **TAXII 2.1 readers** (OpenCTI and others) pull the collection in [6d](#6d-indicator-feeds-edl-lookup-csv-taxii-21).
- **MISP**: the template **Share IOCs to MISP** posts each new observable to a MISP event as an attribute. To push articles as events instead, script it from anywhere that reaches both:

```python
import requests

INTELFEED_URL = "https://intelfeed.example.com"
MISP_URL = "https://misp.example.com"
MISP_KEY = "YOUR_MISP_API_KEY"

headers = {"Authorization": "Bearer YOUR_INTELFEED_TOKEN"}

# The 10 newest articles that mention ransomware
resp = requests.get(
    f"{INTELFEED_URL}/api/search",
    headers=headers,
    params={"q": "ransomware", "limit": 10, "sort": "newest"},
)
entries = resp.json()["hits"]

for entry in entries:
    event = {
        "Event": {
            "info": entry["title"],
            "distribution": 2,
            "threat_level_id": 2,
            "analysis": 1,
            "Attribute": [{"type": "link", "value": entry["url"], "distribution": 2}],
        }
    }
    misp_resp = requests.post(
        f"{MISP_URL}/events",
        headers={"Authorization": MISP_KEY, "Accept": "application/json", "Content-Type": "application/json"},
        json=event,
    )
    print("Created MISP event:", misp_resp.json()["Event"]["id"])
```

---

### 8. Detection Rule Export to GitHub / GitLab

To keep generated rules in Git, pull the export on a schedule:

```text
GET /api/detection-rules/export?format=zip                     # one file per rule
GET /api/detection-rules/export?format=yaml                    # all rules in one file, joined with ---
GET /api/detection-rules/export?format=zip&rule_ids=ID1,ID2    # only these rules
```

ZIP files are named by rule title, extension by type (`.yml` Sigma, `.spl` Splunk, `.kql` KQL, `.eql` Elastic, `.cql` CrowdStrike, `.rules` Snort/Suricata, `.yar` YARA).

**To collect rules automatically**, add an **intelfeed extract** node set to **detection rules** to a flow. It scans the article for rules the author published (Sigma, YARA, Elastic EQL and ES|QL, KQL, Snort/Suricata, Splunk) and stores what it finds; it does not write new rules. The template **Commit new rules to a Git repo** pushes each stored rule to a repository as it is created (event `rule.created`).

**GitHub Actions** (`.github/workflows/sync-intelfeed-rules.yml` in your rules repo), with `INTELFEED_URL`, `INTELFEED_USERNAME` and `INTELFEED_PASSWORD` as repository secrets:

```yaml
on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch:

jobs:
  sync:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
      - name: Download rules from IntelFeed
        env:
          URL: ${{ secrets.INTELFEED_URL }}
          USER: ${{ secrets.INTELFEED_USERNAME }}
          PASS: ${{ secrets.INTELFEED_PASSWORD }}
        run: |
          TOKEN=$(curl -sf -X POST "$URL/api/auth/login" -H "Content-Type: application/json" \
            -d "{\"username\": \"$USER\", \"password\": \"$PASS\"}" | jq -r .access_token)
          curl -sf -H "Authorization: Bearer $TOKEN" \
            "$URL/api/detection-rules/export?format=zip" -o rules.zip
          rm -rf rules && mkdir rules && unzip -o rules.zip -d rules
      - name: Commit changes
        run: |
          git config user.name "IntelFeed Bot"
          git config user.email "bot@example.com"
          git add rules/
          git diff --cached --quiet || git commit -m "Sync rules from IntelFeed"
          git push
```

---

### 9. Exports (Markdown, CSV, ATT&CK Layer)

| Endpoint | Returns |
|----------|---------|
| `GET /api/export/entries/{entry_id}` | Article as Markdown |
| `GET /api/export/notes/{note_id}` | Note as Markdown |
| `POST /api/export/bulk` | ZIP of article and note Markdown files |
| `GET /api/export/entities/{entity_type}/{entity_id}` | Entity profile as Markdown |
| `POST /api/export/entities/bulk` | ZIP of entity profiles of one type |
| `POST /api/export/research-bundle` | ZIP: article Markdown, `entities.md`, `iocs.csv`, ATT&CK Navigator layer |
| `GET /api/export/campaigns/{campaign_id}/bundle` | That bundle for a campaign's articles |

Research bundle:

```bash
curl -X POST https://intelfeed.example.com/api/export/research-bundle \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"entry_ids": ["550e8400-e29b-41d4-a716-446655440000"], "name": "Q3 ransomware"}' \
  -o bundle.zip
```

**CSV of search results** via the [IntelFeed CLI](#13-intelfeed-cli-integration) (from the repo root):

```bash
export INTELFEED_API_URL=https://intelfeed.example.com
export INTELFEED_TOKEN=ift_your_token

python3 claude/skills/intelfeed/scripts/intelfeed_cli.py search_entries '{"query": "cve.cvss:>=9.0", "limit": 100}' | \
  python3 -c "
import sys, json, csv
data = json.load(sys.stdin)['result']
writer = csv.DictWriter(sys.stdout, fieldnames=['title', 'url', 'feed_title', 'published_at'])
writer.writeheader()
for e in data.get('entries', []):
    writer.writerow({k: e.get(k) for k in writer.fieldnames})
" > entries.csv
```

---

## Inbound Integrations: External Systems → IntelFeed

To let an outside system start a flow, see [recipe 23](#23-start-a-flow-from-an-outside-system-inbound-webhook). To read IntelFeed's events from a script or SIEM, see [recipe 24](#24-read-the-event-stream-with-a-token).

### 10. OPML Import (Bulk Feed Onboarding)

Export OPML from another reader (Feedly, Inoreader, …) and import it via **Add Feed** or onboarding, or the API:

```bash
curl -X POST https://intelfeed.example.com/api/opml/import \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -F "file=@subscriptions.opml"
```

Folders become categories; existing feed URLs are skipped; new feeds get a first fetch. The response counts `feeds_added`, `feeds_skipped`, `categories_created`, `errors`. Max 10 MB. With per-user subscriptions off, only admins can import.

Example:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<opml version="1.0">
  <head><title>My Subscriptions</title></head>
  <body>
    <outline text="Security" title="Security">
      <outline text="Krebs on Security" type="rss" xmlUrl="https://krebsonsecurity.com/feed/" />
    </outline>
  </body>
</opml>
```

---

### 11. Manual URL/PDF Ingestion via REST API

**A URL:**

```bash
curl -X POST https://intelfeed.example.com/api/entries/ingest/url \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/article"}'
```

Response:

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "title": "Article Title",
  "url": "https://example.com/article",
  "word_count": 1200,
  "feed_id": "550e8400-e29b-41d4-a716-446655440001",
  "content_hash": "abc123...",
  "message": "Entry created"
}
```

**A PDF:**

```bash
curl -X POST https://intelfeed.example.com/api/entries/ingest/pdf \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -F "file=@report.pdf" \
  -F "title=Security Report 2026"
```

Errors: 409 duplicate, 413 too large, 422 textless scan, 400 bad file.

**Many files or URLs:** create a batch (`POST /api/entries/ingest/batches`), add `.../batches/{batch_id}/files` (one per request: PDF, DOCX, TXT, MD, HTML, CSV, EML, ZIP and more), `.../urls` (up to 500) or `.../text`. Processing is in the background; status at `GET /api/entries/ingest/batches/{batch_id}`.

---

### 12. Polling IntelFeed via REST API

**Plain-text search** (`GET /api/search`; `q` is not the query language):

```bash
curl "https://intelfeed.example.com/api/search?q=ransomware&limit=20&sort=newest" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

Parameters: `date_from` / `date_to` (ISO timestamps), `feed_type`, `tags`, `limit` (up to 500), `offset`, `sort` (`relevance`, `newest`, `oldest`, `title_asc`, `title_desc`).

Response:

```json
{
  "hits": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "title": "Critical Vulnerability Disclosure",
      "url": "https://example.com",
      "author": "Security Team",
      "summary": "...",
      "published_at": 1746358800,
      "feed_id": "550e8400-e29b-41d4-a716-446655440001",
      "feed_title": "Security Feed",
      "tags": ["critical", "cve"]
    }
  ],
  "query": "ransomware",
  "estimatedTotalHits": 125,
  "processingTimeMs": 42
}
```

**Query-language search** (`POST /api/search/unified`) for filters like `cve.cvss:>=9.0` ([query-language.md](query-language.md)):

```bash
curl -X POST https://intelfeed.example.com/api/search/unified \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"q": "cve.kev:true date:>=2026-10-01 sort:newest", "limit": 50}'
```

Articles return in `entries.hits`, intelligence records in `entities.items`.

**Entity search** (`GET /api/search/entities`): `q` and `entity_type` (`cve`, `ttp`, `threat_actor`, `malware`):

```bash
curl "https://intelfeed.example.com/api/search/entities?q=APT29&entity_type=threat_actor&limit=10" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

**Incremental polling** (Python):

```python
import json
from datetime import datetime, timezone

import requests

API_URL = "https://intelfeed.example.com"
headers = {"Authorization": "Bearer YOUR_TOKEN"}
STATE_FILE = "last_sync.json"

try:
    with open(STATE_FILE) as f:
        last_sync = json.load(f)["last_sync"]
except FileNotFoundError:
    last_sync = None

now = datetime.now(timezone.utc).isoformat()
params = {"q": "", "limit": 100, "sort": "newest"}
if last_sync:
    params["date_from"] = last_sync

for entry in requests.get(f"{API_URL}/api/search", headers=headers, params=params).json()["hits"]:
    print("New entry:", entry["title"])  # send to your system here

with open(STATE_FILE, "w") as f:
    json.dump({"last_sync": now}, f)
```

`date_from` filters on publication date, so late articles with older dates can be missed; overlap windows if that matters.

**Saved searches:** `GET /api/saved-searches` returns their `query` strings for `POST /api/search/unified`.

---

### 13. IntelFeed CLI Integration

`claude/skills/intelfeed/scripts/intelfeed_cli.py` is a dependency-free Python 3 script that calls the tool registry over the API.

```bash
export INTELFEED_API_URL=https://intelfeed.example.com
export INTELFEED_TOKEN=ift_your_token

python3 claude/skills/intelfeed/scripts/intelfeed_cli.py search_entries '{"query": "ransomware", "limit": 5}'
python3 claude/skills/intelfeed/scripts/intelfeed_cli.py --list-tools          # every tool
python3 claude/skills/intelfeed/scripts/intelfeed_cli.py --help-tool get_cve   # one tool's parameters
```

- `INTELFEED_TOKEN` is a personal access token from Settings > Account > API tokens with the `tools:execute` scope, plus `api:write` for tools that change data. Without a token the CLI signs in with `INTELFEED_USERNAME` and `INTELFEED_PASSWORD`.
- `INTELFEED_API_URL` must be `https://` or `http://` localhost; `INTELFEED_ALLOW_INSECURE_HTTP=1` allows plain HTTP on trusted networks.
- `INTELFEED_READ_ONLY=1` refuses every write tool.
- Output: JSON `{"tool": ..., "result": ...}` per call on stdout, a list for several.

Common tools: `search_entries` (full query language), `search_entities`, `get_entry`, `get_threat_actor`, `get_malware`, `get_cve`, `get_ttp`, `get_dashboard_stats`, `get_feeds`, `list_saved_searches`.

Several calls at once:

```bash
python3 claude/skills/intelfeed/scripts/intelfeed_cli.py \
  search_entries '{"query": "Log4j", "limit": 5}' \
  get_feeds '{"limit": 10}'
```

**CI example** (GitHub Actions step, CLI checked out):

```yaml
- name: Check for new critical CVEs
  run: |
    python3 claude/skills/intelfeed/scripts/intelfeed_cli.py search_entries '{"query": "cve.cvss:>=9.0 date:>=2026-10-01", "limit": 20}' \
      | python3 -c "import sys, json; r = json.load(sys.stdin)['result']; print(f\"Found {r['total']} articles\")"
```

Full tool list: [cli-reference.md](cli-reference.md).

---

## Configuration Recipes

AI providers live in **Settings → AI Configuration → Providers** (**+ Add**). A provider does nothing until tasks are assigned to it, with a model, in the **Prompts** tab. The article analysis model is the `entry_analysis` task (**One-Pass Entry Analysis**), set in the same **Prompts** tab; its budget, batching and evidence settings are on that prompt's **Settings** tab.

| Provider type | Use for | Tool calling (copilot) |
|---------------|---------|------------------------|
| Claude (Anthropic API) | Hosted Claude with an API key | Yes |
| Claude Code CLI | Claude via subscription sign-in | Yes |
| Ollama (self-hosted) | Local models | Yes |
| OpenAI-compatible | OpenAI, LM Studio, vLLM, llama.cpp, OpenRouter, LiteLLM, Groq | Yes, unless **Tool calling** is off in **Configure** |

Copilot needs tool calling ([copilot.md](copilot.md)).

### 14. Configure Claude as AI Provider

With an Anthropic API key (console.anthropic.com): **+ Add** a provider of type **Claude (Anthropic API)** with a name and the key, **Save**, **Test**, then assign tasks and models in **Prompts**.

Models: `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5` (the defaults), plus the previous `claude-opus-4-6`, `claude-sonnet-4-6`, `claude-haiku-4-5-20251001` (Haiku cheapest and fastest, Opus strongest). Spend: **Settings → AI Configuration → Cost Dashboard**.

**Claude Code CLI** is created by IntelFeed at startup, signs in with a Claude account (admins redo expired sign-ins in **Settings → AI Configuration**), and runs only on `celery-worker-ai`. See [copilot.md](copilot.md).

---

### 15. Configure OpenAI as AI Provider

With an OpenAI API key that has credit:

1. **+ Add** a provider of type **OpenAI-compatible**, base URL `https://api.openai.com/v1`, your key, **Save**.
2. **Configure** → **Default model**: a chat model id (such as `gpt-4o-mini`).
3. For reasoning models (o1, o3, gpt-5) also set **Max tokens param** `max_completion_tokens`, **Send temperature** off, **System role** `developer`.
4. **Test**, then assign tasks in **Prompts**.

**Cost tracking:** set **Input $/1M tok** and **Output $/1M tok** in **Configure**, or usage counts as free.

---

### 16. Configure Local Ollama

**Pick a model.** A ~9B tool-calling model is a good start, such as `qwen3.5:9b` on an 8 GB GPU. Model plus context must fit in GPU memory, or Ollama moves part of the model to the CPU and runs much slower.

```bash
# On the Ollama host
ollama pull qwen3.5:9b
ollama ps            # while a request runs: PROCESSOR should say 100% GPU
```

**Keep the context small.** Context is sized per prompt, up to 32,768 tokens by default, which is too much for a 9B model on 8 GB. Either:

- set **Context cap** `16384` in **Configure**, or
- start Ollama with `OLLAMA_FLASH_ATTENTION=1` and `OLLAMA_KV_CACHE_TYPE=q8_0`, roughly halving context memory.

**Reaching Ollama.** In Docker, `localhost` is the container.

- Same machine: set `OLLAMA_HOST=0.0.0.0`; with the dev compose file use `http://host.docker.internal:11434` (mapped to the host for `api`, `celery-worker` and `celery-worker-ai`). The prod compose file has no such mapping; use the host's LAN address.
- Another machine: its address (such as `http://gpu-box:11434`) or an HTTPS reverse proxy.

**Add the provider:** **+ Add**, type **Ollama (self-hosted)**, base URL from above with no `/v1` (IntelFeed uses Ollama's own `/api/chat`), API key empty unless a proxy wants a bearer token. **Save**, **Test** (also loads pulled models), assign tasks in **Prompts**.

**Defaults** (editable in **Configure**, per provider or model):

- **Thinking** off, else reasoning models spend the output budget thinking and return nothing.
- Temperature never below 0.2; at 0, local models can loop forever on structured output.
- Request timeout 900 seconds.
- **Keep alive**: how long the model stays loaded (such as `30m`; Ollama default 5 minutes).

---

### 17. Configure an OpenAI-Compatible Endpoint (LM Studio, vLLM, llama.cpp, OpenRouter, LiteLLM, Groq)

**OpenAI-compatible** covers any server speaking `/v1/chat/completions`. Start your server, **+ Add** that provider type with a base URL from the table (API key for hosted services like OpenRouter and Groq; usually empty locally), **Save**, then set **Configure** → **Default model** to an id the server lists (**Test** shows them).

| Server | Base URL |
|---|---|
| LM Studio | `http://localhost:1234/v1` |
| llama.cpp server | `http://localhost:8080/v1` |
| vLLM | `http://vllm-server:8000/v1` |
| OpenRouter | `https://openrouter.ai/api/v1` |
| Groq | `https://api.groq.com/openai/v1` |
| LiteLLM proxy | your proxy's `/v1` URL |

As with Ollama, `localhost` is the IntelFeed container; use `host.docker.internal` (dev) or the host's address.

**LM Studio:** load a model, start the local server; no key. 

**llama.cpp** (model host):

```bash
llama-server -m ./your-model.gguf --jinja -c 8192
```

`--jinja` enables the chat templates most GGUF models need.

**vLLM** (model host):

```bash
python -m vllm.entrypoints.openai.api_server --model Qwen/Qwen2.5-7B-Instruct
```

Model: `Qwen/Qwen2.5-7B-Instruct`.

**Configure settings:**

- **Min temperature**: `0.2` locally if a task hangs or returns cut-off JSON.
- **Structured output**: `json_schema` by default, `json_object` without schema support; a rejected format is retried once simpler.
- **Input / Output $/1M tok**: for paid services (OpenRouter, Groq), or **Use provider-reported cost** for OpenRouter and LiteLLM. Local defaults to $0.
- **Extra body**: JSON merged into every request, such as `{"chat_template_kwargs": {"enable_thinking": false}}`.

**Rate limits:** a `429` pauses the provider until `Retry-After` (or 60 seconds); queued work then resumes. OpenAI's `insufficient_quota` pauses it for an hour.

**Tool calling** is on by default. If the server or model rejects the `tools` parameter, turn **Tool calling** off in **Configure**; that provider then answers without tools, and the copilot can't be assigned to it.

OpenRouter's health check doesn't validate the key, so a bad key passes **Test**.

---

### 18. Configure Enrichment Sources

Enrichment adds outside data to CVEs, techniques, malware and indicators. Each source declares itself in its class (`backend/app/enrichment/adapters/`, `backend/app/enrichment/catalogs.py`, `wikidata.py`, `endoflife.py`, `capec.py`, `ctid.py`, `d3fend.py`, `etda.py`, `github_repo.py`), listed in `backend/app/enrichment/registry.py`:

| Source | Key | Default trigger | Default rate limit | Scheduled jobs | Adds |
|--------|---------|-----------------|--------------------|----------------|------|
| FIRST EPSS | No | Manual | 100/min | Daily score sync | CVE exploit probability |
| NVD API 2.0 | No | Auto | 5 per 30 s; 50 with a key | Backfill, refresh, re-enrich | CVE details, CVSS |
| CISA KEV | No | Manual | 100/min | Catalog sync every 6 h | Known exploited CVEs |
| MITRE ATT&CK | No | Manual | 10/hour | Weekly bundle sync | Technique data |
| VulnCheck KEV | Yes | Manual | 1,000/min | | KEV, EPSS, exploit data |
| OSV | No | Auto | 100/min | | Open-source vulnerabilities |
| Malpedia | No | Manual | 30/min | Weekly family sync | Malware families |
| GitHub PoC | No (optional token) | Manual | 10/min, 30/min with a token | Daily PoC scan | Public PoC repos |
| CVEDetails | Yes | Auto | 60/min | | CVE context |
| CVE List (cvelistV5) | No | Manual | 30/min | Hourly backfill, hourly delta sync | CNA CVSS and descriptions, CISA SSVC |
| Wikipedia | No | Auto | 20/min | Weekly sync | Background articles |
| VirusTotal v3 | Yes | Manual | 4/min | | Indicator reputation |
| GreyNoise Community | No (optional) | Manual | 10/hour | | IP noise, reputation |
| Shodan InternetDB | No | Auto | 30/min | | IP open ports and tags |
| Team Cymru | No | Auto | 60/min (DNS) | | IP origin AS, AS name, country, prefix |
| RDAP | No | Auto | 1/s | | Domain registration date, registrar, expiry, nameservers |
| abuse.ch ThreatFox | Yes (abuse.ch, shared) | Manual | 10/min | Daily export match | Malware families behind IPs, domains, URLs and hashes; role, confidence, tags |
| abuse.ch URLhaus | Yes (abuse.ch, shared) | Manual | 10/min | Export match every 6 h | Malware URL status, tags and families for URLs and their hosts |
| abuse.ch MalwareBazaar | Yes (abuse.ch, shared) | Manual | 10/min | | Sample signature, file type, delivery method, vendor labels |
| MISP Galaxy | No | — | 10/hour | Weekly | Reference actor aliases |
| Metasploit modules | No | — | 10/hour | Weekly | CVEs with Metasploit modules |
| MITRE CWE | No | — | 10/hour | Weekly | The CWE catalog |
| ransomware.live | No | — | 2/min | Every 30 min; group profiles every 4 h | Leak-site victims; group techniques, tools and leak-site status |
| Cybergeist | No | — | 10/hour | Daily | Threat actors and malware |
| Wikidata | No | — | 30/min | Weekly | Vendor websites and facts, product vendors, country regions |
| endoflife.date | No | — | 1/s | Daily | Product support status and release lifecycles |
| Tranco | No | — | 1/s | Daily | Domain popularity rank |
| MITRE CAPEC | No | — | 10/hour | Weekly | The attack-pattern catalog: names for CWEs' CAPEC ids, patterns on techniques |
| CTID control mappings | No | — | 10/hour | Weekly | NIST 800-53 and CIS controls on techniques |
| MITRE D3FEND | No | — | 10/hour | Weekly | Countermeasures for techniques |
| ETDA Threat Group Cards | No | — | 10/hour | Weekly | Actor aliases, origin, MITRE id, targeted sectors and countries, tools, operations |
| GitHub repository | No (optional token) | — | 60/hour, 5,000/hour with a token | Weekly | Tools' GitHub repositories: stars, last push, archived state, license, topics |

Auto = looked up when a new entity appears; Manual = on request from an entity or indicator. The last thirteen are catalog sources: they only run their jobs. Team Cymru, RDAP and the abuse.ch sources look up active observables only. The three abuse.ch sources share one free Auth-Key (https://auth.abuse.ch/): save it on any of them. Their export jobs send nothing about your indicators; a lookup sends the indicator to abuse.ch, so it runs only on request. abuse.ch's terms allow not-for-profit use (https://abuse.ch/terms-of-use/). Turning a source off also stops its jobs. A rate above what a source documents it allows is refused.

**To configure:** **Settings → Engine → Enrichment**: turn on sources, paste keys, optionally change rate limit and confidence threshold, save.

**Personal keys:** **Your own key** in the Enrichment **Keys** view stores a key used for the lookups you start.

---

### 19. Image Proxy Configuration

Article images are rewritten to `/api/proxy/image?url=...` so outside sites don't see users' IPs; they're cached on disk.

In **Settings → Engine → Feeds** (fetch settings):

| Setting | Default |
|---------|---------|
| `image_proxy_enabled` | `true` |
| `image_proxy_cache_ttl_days` | `30` |
| `image_proxy_max_size_bytes` | 10 MB |

Markdown exports and the public RSS feed restore the original image URLs.

---

## Authoring Complex Automation Patterns

The filter node has 14 fixed conditions, such as **Content contains**, **CVE severity at least**, **Has a signal** and **Mentions a watched entity**, matched as **every condition** or **any condition**. It does not take the search query language; the **intelfeed entries** node does. The list is in [automation.md](automation.md#filters-the-condition-language). **Automation → Templates** has ready-made flows to start from; the editor's **Import → Examples** menu lists the same files.

### 20. Multi-step flow: extract, find rules, notify Slack

**Goal:** when an article mentions a serious CVE, extract its techniques, store any detection rules the article contains, and tell a Slack review channel.

- **intelfeed in**: Event types `entry.pipeline_completed`, Min CVE severity `high` (CVSS 7 or more). For an exact threshold, leave it off and add an **intelfeed filter** with **CVE severity at least**, Min CVSS `8`.
- **intelfeed extract**: **TTPs**.
- **intelfeed extract**: **detection rules**. Each extract node runs one kind, so the two are wired in a row.
- **intelfeed format** (Slack), Message `Rules checked for {{entry.title}}: {{entry.url}}` → **intelfeed webhook out**.

The template **Detection rules from CVE entries** is the first three steps. [Recipe 8](#8-detection-rule-export-to-github--gitlab) moves the rules to Git.

---

### 21. Morning Briefing: Scheduled Digest

**Goal:** an AI briefing of the last 24 hours, posted to Slack at 08:00 each weekday.

- **inject** (Node-RED's own): cron `0 8 * * 1-5`. The time is the node-red container's, which is UTC unless `TZ` is set.
- **intelfeed entries**: Last N hours `24`, optionally a Query to narrow it.
- **intelfeed ai**: Prompt `intelligence_briefing`. It runs once over the gathered articles; **One per story** keeps one article per story thread.
- **intelfeed format** (Slack), Message `{{ai.summary}}`, Channel `#daily-briefing` → **intelfeed webhook out**.

The template **Daily intel digest** is this flow. For email, swap the last two nodes for **intelfeed email**. To keep a copy, add **intelfeed file** (the template **Monthly patch roundup** does both).

---

### 22. Watched-Entity Alerts

**Goal:** a message as soon as an article mentions an entity you watch.

1. Watch the entities from their profiles.
2. **intelfeed in**: Event types `entry.pipeline_completed`.
3. **intelfeed filter**: **Mentions a watched entity**. It tests the watches of the flow's owner, who is the last person to change the flow.
4. **intelfeed format** (Slack or Discord) → **intelfeed webhook out**. Optionally an **intelfeed entry** node with Action **add tag** and Value `watchlist-hit`, so hits are searchable with `tag:watchlist-hit`.

The template **Alert on watched entities** is this flow. To alert on every analyst's watches instead, trigger on the event `watch.entity_mentioned` and drop the filter: a flow receives that event for all users, with the entity's name in `{{event.payload.name}}`.

### 23. Start a Flow from an Outside System (Inbound Webhook)

**Goal:** Slack, GitHub, a SIEM or a script posts to IntelFeed and a flow runs.

1. Open **Automation → Webhooks** and choose **New webhook**. Name it and pick how requests are verified: **Secret header** (the sender sends the secret in `X-Webhook-Secret`, in GitLab's `X-Gitlab-Token`, or as a bearer token), **HMAC signature** (GitHub's `X-Hub-Signature-256`), **Slack signing**, or **URL only** for a sender that cannot set headers.
2. Copy the URL (`https://<host>/api/hooks/<public_id>`) and the secret into the sending system. The secret is shown once.
3. **intelfeed webhook in**: pick the webhook in the **Webhook** field.
4. Act on the request body, which is `msg.payload`. The webhook's name and the kept request headers are in `msg.webhook`.

Test a **Secret header** webhook from a shell:

```bash
curl -X POST https://intelfeed.example.com/api/hooks/PUBLIC_ID \
  -H "X-Webhook-Secret: YOUR_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"text": "hello"}'
```

The answer is `202 {"received": true}` as soon as the request is stored, and a `webhook.received` event appears under **Automation → Events**. The event holds the delivery's id and size, not the body. The sender never gets a flow's result in the response. Verification modes, the event's payload and the limits are in [automation.md](automation.md#inbound-webhooks).

### 24. Read the Event Stream with a Token

**Goal:** a SIEM shipper or script receives IntelFeed's events as they happen, without Node-RED.

1. Create a personal access token with the `events:read` and `api:read` scopes ([Obtain an API Token](#obtain-an-api-token)). An admin's token also receives the admin and audit events.
2. Open the stream. `types` is optional and filters on the server:

```bash
curl -N "https://intelfeed.example.com/api/events/stream?types=cve.kev_added,auth.login_failed" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

Each event arrives as a server-sent event with an `id:` line, the type on the `event:` line and JSON on the `data:` line. Save the last id and reconnect with `?after=<id>` to receive what was missed. With no cursor the stream starts from the next event. Event types, audiences, retention and the `stream.position` and `stream.reset` frames are in [automation.md](automation.md#the-event-stream).

---

## Summary Table: Integration Methods

| Target | Method | Format | When |
|---|---|---|---|
| Slack | Flow: format (Slack) → webhook | Block Kit JSON | Live or scheduled |
| Discord | Flow: format (Discord) → webhook | Embed JSON | Live or scheduled |
| Teams | Flow: function → webhook | MessageCard or Adaptive Card | Live |
| Splunk | Flow: webhook to HEC, or pull lookup CSVs | JSON / CSV | Push or scheduled pull |
| Elastic | Flow: webhook to Logstash | JSON | Live |
| Firewalls | Pull EDL files | Plain text | Scheduled pull |
| TIPs (TAXII 2.1) | Pull TAXII collection | STIX 2.1 | Scheduled pull |
| MISP | Script against the REST API | MISP JSON | Scheduled |
| Git | Pull rule export | ZIP / YAML | Scheduled |
| Email | Flow: email node (SMTP), or webhook to an email service | Email / JSON | Live or scheduled |
| Any tool | REST API | JSON | Polling |
| Other RSS readers | OPML import / export | XML | One-off |

---

## Troubleshooting

### Webhook not firing

- Is the flow's tab enabled and deployed? On **Automation → Flows** the flow must not show as disabled, and the in node in the editor should read `connected`.
- Does the event reach the flow? **Automation → Events** lists the events IntelFeed announced. In the editor, wire a **debug** node after the in node and after the filter, and read the debug sidebar. The filter node's status names the condition that decided.
- **Automation → Activity** lists every send with its status and error. A refused URL says why (`Refused to call …`). A connection failure reads `Webhook failed: …`.
- A receiver that answers with an error status (400, 403 and so on) is an error in Activity: `The receiver answered 400`. The send is not remembered under its idempotency key, so a retry posts again.
- Test the URL with `curl` from the IntelFeed host.

### API authentication fails

- Header format: `Authorization: Bearer <token>`.
- A session token from `/api/auth/login` expires after 2 hours: log in again or call `/api/auth/refresh` (each refresh token works once). A script that runs unattended should use a personal access token instead ([Obtain an API Token](#obtain-an-api-token)).
- A personal access token answers 401 when it is revoked or expired, or when its owner is deactivated, and 403 when it lacks the scope the request needs. A GET needs `api:read`, any other method `api:write`. The event stream also needs `events:read`, `POST /api/ai/runs` also needs `ai:run`, and `/api/tools/execute` needs `tools:execute`.

### Enrichment sources not running

- Is it on (**Settings → Engine → Enrichment**), with a working key? A status of **failing** or **needs key** says which; expand the row for the last job error. A disabled source's jobs report `skipped: source disabled`.
- Errors are in **Settings → Logs** (Jobs).
- Lower the rate limit if throttled.

### Image proxy issues

- Is `image_proxy_enabled` on (**Settings → Engine → Feeds**)?
- Images over the size limit (default 10 MB) aren't proxied.
- Private-network hosts are refused unless `OUTBOUND_ALLOW_PRIVATE_NETWORKS=true`.

---

## Related Documentation

- [automation-ai-enrichment.md](automation-ai-enrichment.md): AI tasks, prompts and enrichment in depth.
- [api-reference.md](api-reference.md): all endpoints.
- [query-language.md](query-language.md): search syntax for `search_entries` and `/api/search/unified`.
- [observables.md](observables.md): the observables list behind published feeds.
- [guide/automation-and-ai.md](guide/automation-and-ai.md): building automation flows.
- [automation.md](automation.md): the automation platform in depth.
- [guide/searching.md](guide/searching.md): searching.
