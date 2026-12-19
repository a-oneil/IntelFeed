---
name: intelfeed-docs
description: "Answer questions about IntelFeed (what a feature does, how to use it, what a setting means, how to configure, run or extend it) from the repo's docs/ folder, citing the page and section each answer came from. Use it whenever someone asks how IntelFeed works or how to do something in it: 'how do I add a feed', 'what does the Priority sort do', 'what is a story thread', 'how do I set up Ollama', 'what does this setting do', 'why are entity pages empty', 'how do backups work', 'where is X configured', 'can IntelFeed do Y', 'how does the autolinker decide', 'how do I write a migration'. Covers users, admins/operators and developers. Not for querying or changing an instance's data (articles, entities, feeds): that is the intelfeed CLI skill. Not for installing a new instance: that is new-install."
---

# Answering questions from the IntelFeed docs

The repo's `docs/` folder is the source of truth for how IntelFeed works. CI checks
its code references and links against the code, so it stays current. Answer from it,
not from memory or general knowledge of similar tools, and show where each answer
came from.

## Where the docs are

- In a checkout of the repo: `docs/` at the root, plus `setup.md`, `readme.md`,
  `.env.example`, `CLAUDE.md` and `intelfeed-mcp/README.md`.
- No checkout? Use the public repo's copies: `https://github.com/a-oneil/IntelFeed/tree/main/docs`
  (raw files under `https://raw.githubusercontent.com/a-oneil/IntelFeed/main/docs/…`).
  Say the answer is from `main`, which may be newer than the version they run.
- A running instance serves the same pages in the app: the **Documentation** button at
  the top of the sidebar. Point users there; it also has a copilot that reads the docs.

## How to answer

1. **Work out who's asking and what kind of question it is.** That picks the shelf:
   - **Using the app** (reading, search, entities, rules, reports, settings) → `docs/guide/`.
   - **Running an instance** (install, config, security, backups, updates, AI
     providers, integrations) → `setup.md`, `docs/operations.md`, `docs/integrations.md`,
     `docs/engine-settings.md`.
   - **How it's built, or changing the code** → `docs/architecture.md`, then the
     subsystem page, then `docs/contributing.md`.
2. **Find the page.** Start from the map below. If nothing fits, read `docs/README.md`
   (the index, with a "How to navigate" list) and `docs/guide/README.md`.
3. **Search when you have a specific term**, such as a setting key, a button or page
   name, an error message or a feature name:
   ```bash
   grep -rniE "<term>|<synonym>" docs/ setup.md readme.md .env.example | head -30
   grep -rliE "<term>" docs/ | head          # which pages mention it at all
   ```
   Try the UI wording and the code wording (e.g. "Priority sort" and `signal engine`;
   "observables" and "IOC"; "story thread" and "embeddings"). Setting keys are
   snake_case (`embeddings_enabled`); `docs/engine-settings.md` lists every one.
4. **Read the whole section** the hit is in, not just the matching line. Follow its
   links to the next page when the answer continues there.
5. **Answer, then cite.** Lead with the direct answer in plain language. Give the steps
   or the setting if there are any. End with where it came from:
   `Source: docs/guide/feeds.md, "Importing in bulk"`. Several sources are fine.
   Quote only short fragments; summarize the rest.
6. **When the docs don't answer it**, say that first. Then, if you have the code,
   look at what the doc would have described (`docs/architecture.md` and `CLAUDE.md`
   say where things live) and answer from the code with `file:line` references,
   labelled as coming from the code rather than the docs. If neither settles it, say
   what's unknown; don't guess at what a setting or feature does.
7. **When a doc and the code disagree**, trust the code for what happens today, say
   which doc is out of date, and suggest fixing the doc.

## Map of the docs

### Using the app (`docs/guide/`)

| Question is about                                                                                   | Page                                                     |
| --------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| First login, the setup tour, what to set on day one                                                 | `guide/getting-started.md`                               |
| Adding feeds, source types, categories, OPML, dead feeds, Telegram                                  | `guide/feeds.md`                                         |
| The reader, the three panes, triage, keyboard shortcuts                                             | `guide/reading-and-triage.md`                            |
| The search box, filters, saved searches                                                             | `guide/searching.md`, `query-language.md` (exact syntax) |
| What gets linked in an article, entity profile pages                                                | `guide/entities.md`                                      |
| The Priority sort, watching, steering the ranking                                                   | `guide/priority-queue.md`                                |
| Story threads (one row per story)                                                                   | `guide/story-threads.md`                                 |
| The Workbench, dashboard, entity lists                                                              | `guide/workbench.md`                                     |
| The Threats board                                                                                   | `guide/threats-board.md`                                 |
| Detection rules, the editor, the rule library                                                       | `guide/detection-rules.md`                               |
| Campaigns and reports                                                                               | `guide/campaigns-and-reports.md`                         |
| Automation flows, the copilot                                                                        | `guide/automation-and-ai.md`                             |
| Notes, comments, share links, exports                                                               | `guide/notes-and-sharing.md`                             |
| Themes, reading preferences, tags, where a setting lives                                            | `guide/settings.md`                                      |
| Registration, invites, roles, accounts, public read-only mode                                       | `guide/users-and-access.md`                              |
| Something not working (feeds, wrong links, duplicates, search, empty profiles, images, rate limits) | `guide/troubleshooting.md`                               |
| The Android app                                                                                     | `android-app.md`                                         |
| The browser extension                                                                               | `browser-extension.md`                                   |

### Running an instance

| Question is about                                                            | Page                                                                     |
| ---------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Installing on a server, step by step                                         | `setup.md` (repo root)                                                   |
| Dev vs prod stacks, services, ports, Caddy and TLS                           | `operations.md` (Deployment Architecture, Service Inventory)             |
| Environment variables, secrets, which settings are env-only                  | `.env.example`, `operations.md` (Configuration & Secrets)                |
| What any runtime setting does, its default, where it's edited                | `engine-settings.md`                                                     |
| Auth, HTTPS, CORS, rate limits, origin lockdown, encryption                  | `operations.md` (Security)                                               |
| Logs, metrics, health endpoints                                              | `operations.md` (Observability)                                          |
| Backups, restore, volumes                                                    | `operations.md` (Backups & Recovery)                                     |
| Performance and scaling                                                      | `operations.md` (Performance & Scaling)                                  |
| Letting anyone browse without an account                                     | `public-read-only-mode.md`                                               |
| AI providers (Claude, OpenAI, Ollama, OpenAI-compatible), enrichment sources | `integrations.md` (Configuration Recipes), `automation-ai-enrichment.md` |
| Slack, Discord, Teams, email, SIEM, MISP, webhooks, exports                  | `integrations.md`                                                        |
| The copilot, its tools, CLI sign-in, cost                                    | `copilot.md`                                                             |
| The command-line tool and the MCP server                                     | `cli-reference.md`, `intelfeed-mcp/README.md`                            |
| The REST API                                                                 | `api-reference.md`                                                       |

### How it works and changing it

| Question is about                                                    | Page                                                             |
| -------------------------------------------------------------------- | ---------------------------------------------------------------- |
| The big picture, where code lives                                    | `architecture.md`, then `CLAUDE.md`                              |
| Local setup, tests, CI, migrations, code style                       | `contributing.md`                                                |
| What happens to one article from poll to linked intelligence         | `entries.md`                                                     |
| Feed adapters, polling, dedup, adding a source type                  | `adapters.md`                                                    |
| The autolinker, correlation, relationships, ATT&CK/CVE pipelines     | `intelligence-engine.md`                                         |
| Pipeline stages and plans, priority scoring, the Engine console      | `engine.md`                                                      |
| Detection rule extraction and validation                             | `detection-engineering.md`                                       |
| Automation platform (Node-RED, events, nodes, tokens) | `automation.md`                                                                  |
| AI task assignments, prompts, enrichment pipeline     | `automation-ai-enrichment.md`                                    |
| Observables / IOCs                                                   | `observables.md`                                                 |
| Embeddings and story-thread clustering                               | `story-threads.md`                                               |
| Entity profile pages and their data                                  | `entity-profiles.md`                                             |
| Celery workers and schedule, search indexing, dashboard widgets      | `workers-search-dashboards.md`                                   |
| The React app                                                        | `frontend.md`                                                    |
| Database tables, enums, migration conventions                        | `data-model.md`                                                  |
| Diagrams                                                             | `diagrams/` (one Mermaid file each; linked from the pages above) |

Paths in these tables are relative to `docs/` except `setup.md`, `.env.example`,
`CLAUDE.md` and `intelfeed-mcp/README.md`, which are at the repo root.

## Answer style

- Plain, technical, accurate. Use the names the UI shows (and the setting key when it
  helps someone search for it).
- Steps as a short numbered list; settings as `Settings → Section → Name`.
- Match the asker: a user wants where to click; an operator wants the command or the
  setting; a developer wants the module and `file:line`.
- Don't pad the answer with a summary of the whole page. If more is worth reading, name
  the page and section instead.
- Don't describe features the docs don't mention as if they exist. "IntelFeed doesn't
  document that" is a fine answer.
