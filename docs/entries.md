# Entry Lifecycle

An entry is one article, post, video or uploaded file. Its path: poll → fetch → dedup → clean → save → pipeline (autolink, extraction, correlation, scoring) → enrichment and automation. Below is the code for each step and the scheduled jobs that add data later.

See diagram: [Entry lifecycle](diagrams/entries-lifecycle.md)

## Stage map

| Stage | Code | What happens |
|---|---|---|
| Polling | `backend/app/workers/feed_tasks.py` (`poll_due_feeds`) | Every 60s, takes up to 50 due feeds, oldest first; erroring feeds wait longer. A Redis lock (`feed_fetch:{id}`, 10 min) blocks double fetches. |
| Fetch | `feed_tasks.py` (`fetch_feed`, `max_retries=3`) | `rss`, `atom`, `youtube` and `podcast` use HTTP with ETag / Last-Modified and a 30s timeout. Other types (`reddit`, `github_*`, `nvd`, `mastodon`, `web_scraper`, `bluesky`, `telegram`) use adapters in `backend/app/adapters/`. |
| Dedup | `feed_tasks.py`, `backend/app/services/dedup.py` | Skips titles matching `exclude_title_patterns`, known GUIDs, a `content_hash` stored from another feed (SHA-256 of normalized title + first 500 characters), and YouTube Shorts if the feed asks. |
| Content | `feed_tasks.py`, `backend/app/services/sanitizer.py` | Text under 500 characters or ending in "Continue reading" triggers a full-article fetch. `sanitize_html()` (nh3 allowlist) cleans HTML. Also picks a lead image, stores media and YouTube transcripts, OCRs Telegram images if enabled. |
| Save | `feed_tasks.py`, `backend/app/services/meilisearch_client.py` | Saves, indexes in Meilisearch, sends one `feed_fetched` SSE per fetch (`feed_id`, `new_entries`, `entry_ids`). |
| Dispatch | `dispatch_entry_pipeline` and `entry_post_processing` (`backend/app/workers/feed_tasks.py`); stages in `backend/app/pipeline/registry.py` | A Celery chord: (1) optional `translate_entry_task`; (2) in parallel: autolink, observables, Telegram link scan, extraction (if on for the feed); (3) `entry_post_processing` — co-occurrence, correlation events and requirement matching in parallel; (4) `score_entry_task`. An `entry.pipeline_completed` outbox event closes the chord; automation flows consume it from the event stream. |
| Autolink | `backend/app/intelligence/autolinker.py` | Finds known entity names ([Autolinking](#autolinking)). |
| Observables | `backend/app/workers/intel_feed_tasks.py` (`observables_entry_task`) | Stages indicator-like strings as candidates and records sightings of values already in the observables list. Never creates an observable row. See [observables.md](observables.md). |
| Extraction | `backend/app/workers/intel_feed_tasks.py` (`extract_entry_intel_task`), `backend/app/intelligence/rule_extraction.py` | GitHub entries with a `content_type` (such as a Sigma file) import as rules. Otherwise regex finds ATT&CK technique, CVE and mitigation ids; new CVEs are looked up in NVD API 2.0. `extract_detection_rules` pulls Sigma, Elastic TOML (`elastic_ql` / `kql`), YARA, Snort/Suricata, and SPL / KQL / EQL / ES\|QL queries from code blocks. |
| One-pass AI analysis | `backend/app/services/entry_analysis.py` | Queued by scoring on the `ai` queue. One AI call returns entities, indicators, sectors and relationships, and confirms or rejects held autolinks; the adjudicate stage reviews its links. |
| Enrichment | `backend/app/workers/enrichment_tasks.py`, `backend/app/workers/job_registry.py` | New entities are enriched automatically; scheduled syncs add more (see [Scheduled enrichment](#beat-scheduled-enrichment)). |
| Correlation | `create_cooccurrence_relationships_task` (`intel_feed_tasks.py`), `backend/app/intelligence/correlation_events.py` | Co-occurrence adds or strengthens `entity_relationships` for entities named together. Thirteen stored event types (such as `kev_addition`, `new_ttp_for_known_actor`, `feed_stale`) are also emitted as `correlation.<type>` events that automation flows can trigger on. |
| Requirements | `match_requirements_task` (`intel_feed_tasks.py`), `backend/app/intelligence/requirement_matching.py` | Matches against intelligence requirements (PIRs), writes `requirement_matches`, raises a `requirement_match` event. |
| Scoring and triage | `score_entry_task` (`backend/app/workers/signal_tasks.py`), `backend/app/intelligence/signals.py`, `backend/app/services/triage.py` | Writes signals and `priority_score`, then queues AI analysis. Triage and the Priority sort rank unread entries by score; story threads by their best article, read or not. |
| Automation | `backend/app/services/outbox.py`, `node-red/` | Flows trigger on outbox events (`entry.pipeline_completed`, `entry.scored`, `observable.captured`, …) and act through the API. See [automation.md](automation.md). |
| Daily summaries | `backend/app/services/daily_briefing.py` | `ensure_daily_summary` writes one shared daily summary with entity links, shown in reader day dividers, the Morning Briefing widget and read-aloud audio. The Daily AI summaries system flow (06:00) runs it through the `generate_daily_summary` tool. The row is cached, so each day is generated once. |

### Autolinking

Scans title, summary and each paragraph with an Aho-Corasick dictionary (fast search for thousands of names at once).

- **When it runs** depends on `intel_extraction_mode`: `full` always, `selective` only for relevant articles, `manual` and `none` never.
- **What it knows:** actors, malware and countries with aliases, plus vendors, products and tools; vocabulary versioned in Redis for all workers.
- **What it filters out:** names under a minimum length, known false-positive names, junk aliases (`is_junk_alias()`), and Windows binary names (LOLBins such as `.exe` and `.dll`).
- **Confidence:** exact canonical names score above aliases; both drop for feeds with weak reliability.
- **Dictionary words** like "Royal" or "Hive" wait in `pending_autolink_matches` until the one-pass AI links or rejects them; the adjudicator then checks that decision.

### Admiralty grade

Each article from a rated feed shows a two-part grade such as **B2** next to its date in the reader. Articles from a feed with no reliability rating show no grade.

- **The letter (A–F)** rates the source over time. It is the feed's reliability, set under Edit Feed → Assessment. A is rare outside government sources; most good commercial sources are B.
- **The number (1–6)** rates this one article. It never comes from the feed's letter, so a B feed can publish a 4.

| Number | Meaning | Who decides |
|---|---|---|
| 1 Confirmed | Another independent outlet reports the same story | The platform: a 2 or 3 becomes 1 when its story thread holds a different outlet's article. Copies (echoes) and the same outlet don't count, nor do articles rated 4–6. |
| 2 Probably true | Logical, specific, backed by evidence it shows | The one-pass AI, from the article alone |
| 3 Possibly true | Reasonably logical but weakly supported or secondhand | The one-pass AI |
| 4 Doubtfully true | Possible but unsupported: anonymous claims, an actor's boasts, speculation | The one-pass AI |
| 5 Improbable | Illogical or self-contradicting | The one-pass AI |
| 6 Cannot be judged | Nothing to judge: marketing, opinion, a bare link | The one-pass AI |

The AI also records whether the author saw events firsthand or is relaying someone else, and one sentence of reasoning. Click the grade to see it. Any signed-in user can set the number by hand there; that rating is shared, stamped with the user's name, and kept through re-analysis until someone resets it. Confirmation is re-checked after every story-thread sweep (`backend/app/workers/thread_tasks.py`), so an article can become confirmed days later. Code: `backend/app/services/info_rating.py`.

An article with no number yet shows a dash in its place (B–) until it is re-analyzed or rated by hand. The grade is display and search only (`info:`, `grade:`); it does not change scoring or tag confidence.

## Beat-scheduled enrichment

UTC defaults from `backend/app/workers/job_registry.py` and the jobs each enrichment source declares in `backend/app/enrichment/`; admins can override.

| Job | Schedule (UTC) | What it does |
|---|---|---|
| `sync-kev-feed` | every 6h | CISA Known Exploited Vulnerabilities list |
| `cve-nvd-refresh` / `cve-nvd-backfill` | hourly / daily 01:30 | NVD CVE details |
| `resolve-cve-affected` | daily 03:35 | matches `cve_affected` CPE pairs to vendor and product entities |
| `epss-bulk-sync` | daily 06:30 | EPSS exploit-probability scores |
| `github-poc-scan` | daily 05:00 | public exploit code on GitHub |
| `sync-cybergeist-feeds` | daily 02:30 | CyberGeist entity attributes |
| `mitre-attack-sync` | weekly Sun 03:00 | ATT&CK techniques, groups, mitigations, aliases |
| `misp-galaxy-sync` | weekly Sun 03:30 | MISP Galaxy actor aliases |
| `malpedia-sync` | weekly Sat 01:00 | Malpedia descriptions and aliases |
| `metasploit-sync` | weekly Sun 03:45 | links CVEs to Metasploit modules, raises them to `weaponized` |
| `refresh-cwe-catalog` | weekly Mon 03:45 | MITRE CWE catalog |
| `rollup-targeted-sectors` | daily 04:20 | turns `entry_sectors` into `threat_actor_target_sectors` / `malware_target_sectors` claims with evidence, then rebuilds `targeted_sectors` |
| `backfill-rule-data-sources` | weekly Sun 04:50 | fills rule `data_sources` from log sources, for telemetry coverage |
| `backfill-rule-attack-mappings` | weekly Sun 05:30 | re-fetches GitHub rules for ATT&CK ids; derives tactics from techniques |
| `wikipedia-bulk-sync` | weekly Wed 04:00 | Wikipedia summaries |
| `wikidata-sync` | weekly Thu 04:30 | vendor websites, product vendors, country regions from Wikidata |
| `endoflife-sync` | daily 05:15 | product support status from endoflife.date |
| `ctid-mappings-sync` | weekly Sun 04:15 | NIST 800-53 and CIS controls on techniques (CTID) |
| `d3fend-sync` | weekly Sun 04:30 | D3FEND countermeasures on techniques |
| `capec-sync` | weekly Mon 04:00 | CAPEC attack patterns for weaknesses and techniques |
| `build-telegram-forward-relationships` | every 4h | Telegram `forwarded_from` → `communicates_with` links |
