<p align="center">
  <img src="docs/assets/intelfeed-logo.svg" alt="IntelFeed" width="300">
</p>

<p align="center">
A self-hosted, security-focused RSS aggregator and threat intelligence platform. Built for security
analysts and detection engineers to consume threat feeds, extract TTPs/CVEs, correlate entities, and
generate detection rules or reports.
</p>

<p align="center">
  <a href="https://github.com/a-oneil/IntelFeed/actions/workflows/ci.yml"><img src="https://github.com/a-oneil/IntelFeed/actions/workflows/ci.yml/badge.svg?branch=main&event=push" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="License: AGPL-3.0"></a>
</p>

<p align="center">
  <img src="docs/assets/screenshots/reader.png" alt="The IntelFeed reader: today's articles and story cards in magazine view, with the day's most-mentioned entities above them" width="900">
</p>

---

## What it is

In a normal feed reader, an article about a new loader mentions three malware families, a CVE and
five ATT&CK techniques, and none of that is kept once the tab closes.

IntelFeed is a reader that keeps the intelligence. It ingests the sources you already follow (RSS,
YouTube, Reddit, GitHub, NVD, Mastodon, Bluesky, Telegram and web pages) and, as each article
arrives, links it to the threat actors, malware, tools, CVEs, ATT&CK techniques, vendors, products
and countries it mentions. Those links build into entity profiles you can pivot through, a
relationship graph you can query, and a collection you can turn into detection content.

It runs entirely on your own hardware. There is no SaaS backend, no telemetry, and no vendor holds
your data.

## What it does

**Collection**
- Adapters for RSS/Atom, YouTube, podcasts, Reddit, GitHub releases and repos, the NVD CVE feed,
  Mastodon, Bluesky, Telegram channels, and a generic web scraper
- Conditional GET, content dedup, full-article fetch for truncated feeds, OPML import/export
- Optional article translation (LibreTranslate) and server-side read-aloud (Google Gemini TTS with your API key, or Kokoro on your own server)

**Intelligence extraction**
- Aho–Corasick autolinking of entries against a live vocabulary of actors, malware, tools, CVEs,
  ATT&CK techniques, vendors, products, and countries
- Entity resolution guardrails: junk-alias filtering, cross-type resurrection tombstones, and an
  AI-confirmation tier for ambiguous dictionary-word matches
- Typed entity relationships checked against an allowlist of verbs, with each edge ranked by its
  source (MITRE, reported in articles, AI-reviewed), so every edge has evidence

**Analysis**
- Correlation and pivots across entity types via shared entries, with paragraph-proximity scoring
- Entity dossiers, campaigns, timelines, and an interactive relationship graph
- A signal engine that scores every entry (IDF-weighted novelty, CVE exploitation events, source
  convergence) and can sort the reading list by priority instead of newest first
- Ransomware leak-site victim tracking, CVE enrichment (NVD, EPSS, affected CPE products), and
  exposure views

**Detection engineering**
- Rule extraction in six formats (Sigma, Splunk SPL, Elastic QL, KQL, YARA, Snort/Suricata) with
  per-format syntax validation and a link back to the source article
- A rule library and workbench, detection-gap analysis, telemetry-source mapping, ATT&CK coverage
  and Navigator layer export
- Research bundles: per-entry markdown, IOC CSV, and an ATT&CK layer in one ZIP

**Automation & AI**
- Automation flows (Node-RED, embedded) for tagging, filtering, notifications, AI tasks,
  and alerts on Priority Intelligence Requirement matches
- 60 starter flows, watchlists, scheduled briefings, and Slack / Discord / Teams / webhook and email delivery
- A model-agnostic AI provider layer (Ollama, the Claude API, the Claude Code CLI, the Antigravity CLI, or any
  OpenAI-compatible endpoint: OpenAI, LM Studio, vLLM, llama.cpp, LiteLLM, OpenRouter, Groq)
  with editable prompts, per-task model routing, and cost tracking
- An in-app copilot with streaming tool traces that can query and act on your own instance

**Working with it**
- Meilisearch-backed full-text search with a purpose-built query language, saved searches, and
  VS Code-style `>` commands in the same search box
- Configurable dashboards and widgets, a three-panel reader, runtime-switchable themes
- Export to CSV and Markdown; outbound observable feeds (EDL blocklists, SIEM lookups, TAXII 2.1); token-gated public RSS re-publishing; shareable public links to articles and copilot conversations
- REST API covering every feature, plus a zero-dependency CLI (221 tools) for scripting and agents

## What it looks like

**Read, and keep what you read.** Open an article and the entities it mentions (actors, malware,
CVEs, techniques) are already linked, with an extracted summary above the text.

![An open article in the reader: an AI summary with CVE and KEV chips, autolinked entities underlined in the body, and the reader's panels down the right edge](docs/assets/screenshots/reader-article.png)

**A ranking of stories, not outlets.** The Priority sort groups duplicate coverage of the
same event into one story card, scored by how likely it is to matter to you.

![The list sorted by Priority, mixing story and article cards, each with a 0–10 score; story cards show how many new articles they have](docs/assets/screenshots/priority-queue.png)

**Entity profiles that build up.** Every article that mentions an actor adds to its profile: claims
ranked by evidence, a coverage sparkline, detection gaps, and the most important articles.

![The Lazarus Group threat actor profile, showing aliases, tags, an activity chart, an AI assessment, key facts and next steps with detection coverage](docs/assets/screenshots/entity-profile.png)

**A board of current threats.** Threats ranks recent activity by how many stories report it and by
new techniques, with one click from a threat to a drafted detection rule.

![The Threats board listing ranked threats with AI summaries or lead headlines, story and outlet counts, and next-step actions](docs/assets/screenshots/threats-board.png)

**One search box over everything.** Articles and entities in one result set, with a facet rail to
narrow by type, malware family, actor, or detection rule.

![Search results for "ransomware" showing direct entity matches, grouped threat actors and malware, and a faceted filter rail](docs/assets/screenshots/search.png)

**A detection rule library.** Rules across nine formats (the six above, plus CrowdStrike QL, Nuclei
and Panther), filterable by the telemetry you collect, with coverage gaps listed.

![The Rules Library listing Elastic EQL detection rules with severity, source, ATT&CK and telemetry columns](docs/assets/screenshots/detection-rules.png)

**A dashboard you arrange.** Widgets for triage flow, the morning briefing, under-the-radar items, and
entity counts, on a grid you lay out yourself.

![The IntelFeed dashboard with overview stat tiles, a morning briefing panel, a triage flow chart, and an under-the-radar list](docs/assets/screenshots/dashboard.png)

## Who it's for

- **Threat intel analysts** who want their reading to build into a searchable collection they can
  pivot through, rather than a list of bookmarks.
- **Detection engineers** who want to get from "this blog post describes a technique" to a validated
  Sigma or SPL rule in one place, with the source article still attached.
- **Small teams and solo practitioners** who need threat intelligence platform workflows without a
  commercial product, and who want to keep their sources and analysis on their own hardware.

It is a *self-hosted, single-tenant* tool: multi-user, but one instance serves one organization.
It serves a minimal read-only TAXII 2.1 collection of its observables, but it is not a replacement
for MISP. It can feed one.

## Quick start

Requirements: Docker and Docker Compose.

```bash
git clone https://github.com/a-oneil/IntelFeed.git intelfeed
cd intelfeed
cp .env.example .env
```

Generate the secrets `.env` needs, then fill them in:

```bash
openssl rand -hex 32                     # SECRET_KEY
openssl rand -base64 32 | tr '+/' '-_'   # ENCRYPTION_KEY (a Fernet key)
openssl rand -hex 24                     # POSTGRES_PASSWORD, MEILI_MASTER_KEY
```

Then bring the stack up:

```bash
docker compose -f docker-compose.dev.yml up
```

Once the api container is up, give the automation service (Node-RED) its token, from a second
terminal. Without this step the Automation editor reports that it is not reachable and the four
system flows are not installed:

```bash
scripts/ops/nodered_token.sh                              # writes the token into .env, prints nothing
docker compose -f docker-compose.dev.yml up -d node-red   # recreate the container so it reads .env
```

Open <http://localhost:3001> and register the first account. It becomes the admin. Migrations run
automatically on API startup, and the first boot seeds AI tasks, enrichment sources, and defaults.
The API is on <http://localhost:8000> (`/docs` for Swagger).

Then seed the reference data the intelligence engine matches against: the CWE catalog, vendors
and products, CPE curation, threat-actor attribution, and a fuller ATT&CK set. Migrations only load
countries and a baseline of ATT&CK techniques, so without this step most entity types never link:

```bash
docker compose -f docker-compose.dev.yml exec api python scripts/seed/seed_all.py
```

Then add feeds. The onboarding wizard's first step offers **starter feed packs** that ship with
the build: a 37-feed **Core** set (security news, government and CERT advisories, NVD and vendor
bulletins, major vendor research and detection-engineering sources), plus optional add-ons per
category. Nothing is created until you pick. For a scripted install:

```bash
docker compose -f docker-compose.dev.yml exec api python scripts/seed/seed_feeds.py --list
docker compose -f docker-compose.dev.yml exec api python scripts/seed/seed_feeds.py            # core only
docker compose -f docker-compose.dev.yml exec api python scripts/seed/seed_feeds.py --all       # everything
```

From there, add feeds under **Settings → Feeds & Export** or import an OPML file, and configure an
AI provider under **Settings → AI Configuration** if you want summarization and extraction. Most
other settings (thresholds, enrichment API keys, rate limits, the image proxy) are editable at
runtime under **Settings → Engine**; backups and monitoring are under **Settings → System**. The
database-backed settings table takes precedence over `.env`, so env vars act as defaults.

For a production deployment (any Linux host, Caddy auto-TLS, DNS, seeding, data migration), see [setup.md](setup.md).

## Documentation

Full documentation lives in [`docs/`](docs/). [`docs/README.md`](docs/README.md) is the index.
It also renders inside the app at **/documentation**.

Start here depending on what you are doing:

| I want to… | Read |
| --- | --- |
| Use IntelFeed day to day | [User guide](docs/guide/README.md), [Query language](docs/query-language.md) |
| Run it in production | [Operations](docs/operations.md), [setup.md](setup.md) |
| Wire it into other tools | [Integrations](docs/integrations.md), [API reference](docs/api-reference.md), [CLI reference](docs/cli-reference.md) |
| Work on the code | [Architecture](docs/architecture.md), [Contributing](contributing.md) |

## Support

IntelFeed is maintained in spare time. Issues and pull requests are welcome and get a best-effort
reply, with no guaranteed response time. Report security problems privately: see
[security.md](security.md).

## Contributors

Thanks to everyone who has put work into IntelFeed:

<table>
  <tr>
    <td align="center" valign="top" width="160">
      <a href="https://github.com/a-oneil"><img src="https://github.com/a-oneil.png?size=100" width="80" alt=""><br><b>a-oneil</b></a><br>
      Creator and maintainer
    </td>
    <td align="center" valign="top" width="160">
      <a href="https://github.com/kwolfe22"><img src="https://github.com/kwolfe22.png?size=100" width="80" alt=""><br><b>Kurt Wolfe</b></a><br>
      Android app, MCP server, per-user tags, Priority Queue, docs
    </td>
    <td align="center" valign="top" width="160">
      <a href="https://github.com/samir-elhelw76"><img src="https://github.com/samir-elhelw76.png?size=100" width="80" alt=""><br><b>samir-elhelw76</b></a><br>
      OpenAI-compatible AI provider
    </td>
  </tr>
</table>

This list is kept by hand. If you contribute, add yourself to it in your pull request.

## Built with Claude

IntelFeed was built end to end with [Claude](https://claude.ai). Every line of it (backend,
frontend, migrations, tests and this documentation) was written by Claude over months of daily
direction, testing and correction by its human maintainer, who ran the platform against live threat
feeds throughout and fed the results back into the next iteration.

Keep this in mind when evaluating the codebase, contributing to it, or judging how much to trust it
in your own environment.

## Tech stack

Python 3.14 · FastAPI · SQLAlchemy (async) · Alembic · Celery + Redis · PostgreSQL 16 · Meilisearch · Node-RED ·
React 19 · TypeScript · Vite · TanStack Query + Zustand · Docker Compose · Caddy

## Acknowledgments

IntelFeed depends on open-source software and public threat data. Thank you to the projects and
teams below. Articles shown in IntelFeed belong to the sites that published them.

**Open-source projects**

- [Meilisearch](https://github.com/meilisearch/meilisearch) provides search
- [pgvector](https://github.com/pgvector/pgvector) groups related articles into story threads
- [LibreTranslate](https://github.com/LibreTranslate/LibreTranslate) translates foreign-language articles
- [Node-RED](https://github.com/node-red/node-red) runs the automation flows
- [Ollama](https://github.com/ollama/ollama) runs AI models locally
- [PostgreSQL](https://www.postgresql.org), [Redis](https://redis.io) and [Caddy](https://caddyserver.com) are the database, task queue and web server

**Data sources**

Entity profiles, CVE details and indicator lookups are filled in from the sources below. Each one
has its own license or terms of use. The ones marked *non-commercial* are free only for
non-commercial use. Sources that need an API key stay off until you add one in
Settings › Engine › Enrichment.

| Source | What IntelFeed uses it for | Terms |
| --- | --- | --- |
| [MITRE ATT&CK®](https://attack.mitre.org) | Techniques, groups, software and their relationships | [ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) |
| [CVE Program](https://www.cve.org) (cvelistV5) | CVE records | [CVE terms of use](https://www.cve.org/Legal/TermsOfUse) |
| [NVD](https://nvd.nist.gov) | CVSS scores, weaknesses and affected products | [NVD terms of use](https://nvd.nist.gov/developers/terms-of-use) |
| [MITRE CWE™](https://cwe.mitre.org) | Weakness catalog | [CWE terms of use](https://cwe.mitre.org/about/termsofuse.html) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploited vulnerabilities | Public domain |
| [VulnCheck KEV](https://vulncheck.com/kev) | Known exploited vulnerabilities | VulnCheck community terms |
| [FIRST EPSS](https://www.first.org/epss/) | Exploit prediction scores | FIRST EPSS terms |
| [OSV.dev](https://osv.dev) | Affected packages and fixed versions | CC BY 4.0 |
| [Malpedia](https://malpedia.caad.fkie.fraunhofer.de) (Fraunhofer FKIE) | Malware and actor profiles | CC BY-NC-SA 3.0, *non-commercial* |
| [MISP Galaxy](https://github.com/MISP/misp-galaxy) | Threat-actor countries, motives and targeted sectors | CC0 1.0 or BSD 2-Clause |
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework) | Which CVEs have a Metasploit module | BSD 3-Clause |
| [ransomware.live](https://www.ransomware.live) | Leak-site victims, group profiles | ransomware.live API terms, *non-commercial* |
| Cybergeist | Actor and malware profiles | No published license, *non-commercial* |
| [abuse.ch](https://abuse.ch) | Malware, URL and IOC lookups | abuse.ch terms, *non-commercial* |
| [GreyNoise](https://www.greynoise.io) | IP context | GreyNoise Community terms, *non-commercial* |
| [Shodan InternetDB](https://internetdb.shodan.io) | IP ports and tags | Free for non-commercial use |
| [VirusTotal](https://www.virustotal.com) | File, URL and domain lookups | VirusTotal public API terms, *non-commercial* |
| [CVEdetails](https://www.cvedetails.com) | A second view of CVE exploit and scoring data | CVEdetails API subscription, *non-commercial* |
| [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) | IP-to-ASN mapping | Free service |
| [RDAP](https://rdap.org) | Domain registration data | Each registry's terms |
| [Tranco](https://tranco-list.eu) | Popular-domain list, to skip benign domains | Inputs under CC BY 3.0, CC BY-SA 4.0 and CC BY 4.0 |
| [Wikipedia](https://www.wikipedia.org) and [Wikidata](https://www.wikidata.org) | Vendor and entity descriptions | CC BY-SA 4.0 / CC0 |
| [GitHub](https://github.com) | Proof-of-concept repositories | GitHub terms of service |

Required notices:

- ATT&CK® content © The MITRE Corporation, reproduced and distributed with the permission of The
  MITRE Corporation.
- CVE® records © The MITRE Corporation. CWE™ is a trademark of The MITRE Corporation.
- This product uses the NVD API but is not endorsed or certified by the NVD.
- Tranco: V. Le Pochat et al., "Tranco: A Research-Oriented Top Sites Ranking Hardened Against
  Manipulation," NDSS 2019.

## License

Copyright (C) 2026 a-oneil

IntelFeed is free software: you can redistribute it and/or modify it under the
terms of the [GNU Affero General Public License](LICENSE) as published by the
Free Software Foundation, either version 3 of the License, or (at your option)
any later version. It is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE. See the GNU AGPL for more details.

In short: you are free to run, study, modify, and share it. If you run a modified
version as a network service, the AGPL requires you to offer those modifications
to its users under the same license.
