---
name: new-install
description: "Set up a brand-new IntelFeed: either a local development stack (to try it or work on the code) or a production instance on a server. Asks which one first, then walks through it step by step, checking each step: prerequisites, cloning, generating .env secrets without printing them, building, creating the admin account, seeding reference data, adding starter feeds, verifying, and for production also TLS or a reverse proxy, updates and backups. Optional extras: AI provider, Telegram, GitHub token, translation, moving data from an existing install. Use it when someone says 'install IntelFeed', 'set up IntelFeed', 'set up the dev environment', 'stand up a new instance', 'deploy IntelFeed to a server', or 'start over from scratch'. Looks up answers in the repo's docs/ folder when a step fails or a setting needs explaining. Not for operating or troubleshooting an install that is already running."
---

# New IntelFeed install

Takes someone from an empty machine to a working IntelFeed. The reference docs are
`setup.md` (production) and `docs/contributing.md` (development) at the repo root;
read the relevant one before starting, because it is kept current with the code and
this skill is not. This skill is how to drive the install: what to ask, what order to
go in, what to check after each step, and what usually goes wrong.

`fill-env.sh` next to this file writes `.env` with generated secrets. Use it rather
than generating values in the conversation.

## Getting help from the docs

The repo's `docs/` folder is the reference for everything this skill touches. Use it
**before** improvising a fix, and whenever the user asks "what does this do?" or
"should I turn this on?":

1. **Find the page.** `docs/README.md` is the index of every doc, with a "How to
   navigate" list. The table below maps setup topics to pages.
2. **Search when you have an error or a keyword.** From the checkout:
   ```bash
   grep -rniE "<error text or setting name>" docs/ setup.md readme.md .env.example | head -20
   ```
   Search with a distinctive fragment of the message (a setting key, an HTTP status
   plus a word, an exception name), not the whole line.
3. **Read the section, then act.** Read the matching section with the file reader
   rather than relying on the snippet, and tell the user which doc and section the
   answer came from so they can find it again.
4. **The docs win.** If a doc and this skill disagree, follow the doc: it's checked
   against the code in CI and updated with it. Mention the mismatch to the user.
5. **Not covered?** Say so plainly, then look at the code the doc would have
   described (`CLAUDE.md` and `docs/architecture.md` say where things live). Don't
   guess at a setting's effect.

Where the docs live: in the checkout you're installing from. For a remote host,
read them from a local clone, or with `ssh <user@host> 'cat ~/intelfeed/docs/…'`; the
server's copy matches the version it runs. Once the app is up, the same pages are
also in the app (the docs button in the header), which is the easiest place to point
the user.

| Topic                                                                                        | Read                                                                                      |
| -------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Production install, start to finish                                                          | `setup.md`                                                                                |
| Local development setup, ports, hybrid mode, tests                                           | `docs/contributing.md` (Quickstart, Local Development Setups)                             |
| Dev vs prod compose, services and ports, Caddy and TLS                                       | `docs/operations.md` (Deployment Architecture, Service Inventory)                         |
| `.env` variables, which settings are env-only                                                | `.env.example`, `docs/operations.md` (Configuration & Secrets), `docs/engine-settings.md` |
| What a setting in the UI does, and its default                                               | `docs/engine-settings.md`                                                                 |
| HTTPS, CORS, rate limits, Cloudflare origin lockdown, encrypted columns                      | `docs/operations.md` (Security)                                                           |
| Health endpoints, logs, metrics                                                              | `docs/operations.md` (Observability)                                                      |
| Backups, restore, volume layout                                                              | `docs/operations.md` (Backups & Recovery)                                                 |
| Memory, scaling, slow pages                                                                  | `docs/operations.md` (Performance & Scaling)                                              |
| First login, onboarding tour, day-one settings                                               | `docs/guide/getting-started.md`                                                           |
| Registration, invite codes, roles, read-only public access                                   | `docs/guide/users-and-access.md`, `docs/public-read-only-mode.md`                         |
| Adding feeds, bulk import, Telegram setup                                                    | `docs/guide/feeds.md`, `docs/adapters.md`                                                 |
| AI providers (Claude, OpenAI, Ollama, OpenAI-compatible), enrichment sources                 | `docs/integrations.md` (Configuration Recipes), `docs/automation-ai-enrichment.md`        |
| The copilot and CLI sign-in                                                                  | `docs/copilot.md`                                                                         |
| Slack, Discord, Teams, SIEM, MISP and other connections                                      | `docs/integrations.md`                                                                    |
| CLI and MCP access                                                                           | `docs/cli-reference.md`, `intelfeed-mcp/README.md`                                        |
| Something not working once it's running (feeds, search, empty profiles, images, rate limits) | `docs/guide/troubleshooting.md`, then `docs/operations.md`                                |
| Settings pages, admin sections                                                               | `docs/guide/settings.md`                                                                  |

## Step 0: ask what they're setting up

Ask with one `AskUserQuestion` call, before running anything:

1. **What kind of install?**
   - **Local development stack**: on their own machine with `docker-compose.dev.yml`.
     For trying IntelFeed out or working on the code. Hot reload, published database
     ports, no TLS, nothing reachable from outside.
   - **Production**: on a server with `docker-compose.prod.yml`, for real use by one
     or more people. Gunicorn, memory limits, Caddy in front, automatic updates and
     backups.
2. **Where does it run?** This machine, or a remote host reached over SSH (get the
   `user@host`).

For **production**, also ask:

3. **How do people reach it?**
   - **Public IP**: the host has a public address; Caddy gets a Let's Encrypt
     certificate itself. Needs ports 80 and 443 open and a DNS record.
   - **Behind a proxy or tunnel**: TLS ends somewhere else (Cloudflare Tunnel, a
     load balancer, an existing reverse proxy). Caddy serves plain HTTP on port 80
     to that proxy, and no ports need to be open to the internet for a tunnel.
   - **Private network only**: reached on a LAN or VPN, by name or IP, with no
     public certificate.
4. **The hostname** people will type (for example `intelfeed.example.com`), unless
   it's private-network only by IP.
5. **Extras now or later**: AI provider, Telegram, GitHub token, translation, data
   from an existing install. Later is a fine default.

Use the answers to pick **Path A** or **Path B** below. Use their hostname everywhere
the examples say `intelfeed.example.com`.

## Ground rules

- **Never print or paste secrets.** `fill-env.sh` generates them on the target machine
  and reports only key names. Don't `cat .env`; to show configuration, print key names
  or masked values.
- **Never type the user's passwords or tokens.** They register the admin account in
  their own browser, and paste API keys, tunnel tokens and Telegram codes themselves.
- **Ask before changing their machine or accounts**: installing packages, adding swap,
  changing a firewall, DNS or proxy settings, adding crontab entries. Say what each
  change does. Reading state (`docker ps`, `free`, `df`) needs no ask.
- **One step at a time, and check it** before moving on. Each step says what "done"
  looks like.
  When a check fails, look the symptom up in the docs (see above) before changing
  anything.
- **`ENCRYPTION_KEY` must be kept.** Stored API keys and feed credentials can't be
  decrypted without it, even from a good database backup. Tell them to save `.env`
  somewhere safe off the machine.
- Run builds, seeding and other long commands in the background rather than waiting
  in the foreground.

## Path A: local development stack

Read `docs/contributing.md` first; it has the current ports and versions.

### A1. Prerequisites

```bash
docker --version && docker compose version && git --version && openssl version
```

Docker Desktop (macOS, Windows) or Docker Engine with Compose v2 (Linux). Give Docker
at least **8 GB of memory**; the dev stack runs about a dozen containers. If anything is
missing, point them to the official installer for their OS; don't install Docker
Desktop for them.

### A2. Clone and fill `.env`

```bash
git clone https://github.com/a-oneil/IntelFeed.git intelfeed && cd intelfeed
bash <path-to-this-skill>/fill-env.sh . dev
```

Done when the script prints `set` for `SECRET_KEY`, `ENCRYPTION_KEY`,
`POSTGRES_PASSWORD` and `MEILI_MASTER_KEY`. The dev stack's Redis has no password, so
`REDIS_URL` stays as it is. If any of the default host ports (3001, 8000, 5433, 6380,
7700, 5050) is taken, set `FRONTEND_PORT`, `DB_PORT`, `REDIS_PORT` or
`LIBRETRANSLATE_PORT` in `.env` (the API's 8000 is fixed in the compose file).

### A3. Start

```bash
docker compose -f docker-compose.dev.yml up -d      # first build takes several minutes
docker compose -f docker-compose.dev.yml ps --format 'table {{.Service}}\t{{.Status}}'
curl -fsS http://localhost:8000/api/health
```

Done when `db`, `redis`, `meilisearch` and `api` are healthy and the health call
answers. The api runs every migration on its first start; give it a minute.

### A4. Automation token, admin account, seed, feeds

Same as production steps **B7–B10** below, with `docker-compose.dev.yml` in place of
`docker-compose.prod.yml`. The app is at http://localhost:3001.

For development work, seeding the reference data is still worth doing; the starter
feeds are optional (a few feeds are enough to see the pipeline work, and fewer feeds
keep the laptop quieter).

### A5. Hand-off for developers

- `docker compose -f docker-compose.dev.yml pause` / `unpause` frees the CPU between
  sessions; `stop` / `start` stops the containers; `down -v` deletes all data.
- Code in `backend/` and `frontend/` reloads on save; a rebuild is only needed after
  dependency or Dockerfile changes.
- Running tests, the hybrid setup (data services in Docker, code on the host for a
  debugger), migrations and code style are in `docs/contributing.md`. `CLAUDE.md`
  lists the everyday commands.

## Path B: production

Commands run **on the server** unless marked. For a remote host, use
`ssh <user@host> '…'` for one-liners and copy a script over with `scp` for anything
with nested quotes.

### B1. Check the host

```bash
. /etc/os-release; echo "$PRETTY_NAME"; nproc; free -h; df -h /; swapon --show
```

| Need   | Minimum                                                                                                                                                                                            |
| ------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| OS     | A current Linux that runs Docker Engine with Compose v2 (Ubuntu LTS, Debian, Amazon Linux 2023, …)                                                                                                 |
| Memory | **8 GB plus 4 GB of swap**; 16 GB to also run local translation. The compose file's per-container memory caps add up to about 12 GB, so a small host relies on swap during busy periods and builds |
| Disk   | 30 GB free to start. The database and search index grow with the number of articles kept; check `setup.md` for current guidance and leave room to grow                                             |
| CPU    | 2 cores works; 4 or more makes the first build much faster                                                                                                                                         |

If memory is 8 GB or less and there's no swap, add it before building (ask first):

```bash
sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

Check the clock is synced (`timedatectl`); certificates and Telegram both need it.

### B2. Network and DNS

Depends on the answer to "how do people reach it":

- **Public IP:** create an `A` (and/or `AAAA`) record for the hostname pointing at the
  host **before** the first start, because Caddy requests the certificate when it
  boots. Open `80/tcp` and `443/tcp` to the internet; keep SSH limited to their own
  address. Check from their machine: `dig +short intelfeed.example.com` returns the
  host's address.
- **Behind a proxy or tunnel:** the proxy needs to reach the host on port 80. A
  tunnel (e.g. Cloudflare Tunnel) needs only outbound access from the host and creates
  its own DNS record later (B6). Don't open 80/443 to the internet.
- **Private network only:** a local DNS name or the IP is enough. No ports open to
  the internet.

### B3. Docker

```bash
docker --version && docker compose version      # skip the install if both answer
curl -fsSL https://get.docker.com | sh && sudo usermod -aG docker "$USER"
```

Log out and back in (or `newgrp docker`). Done when `docker ps` works without sudo.

### B4. Clone, folders and `.env`

```bash
git clone https://github.com/a-oneil/IntelFeed.git ~/intelfeed && cd ~/intelfeed
mkdir -p logs tts_media ingest_files automation_files telegram_data telegram_media
sudo chown 1000:1000 tts_media ingest_files automation_files telegram_data telegram_media   # the containers write here as uid 1000
```

Run `fill-env.sh` on the server, passing what Caddy should serve as the third argument:

| Access                   | Third argument                                | What Caddy does                                       |
| ------------------------ | --------------------------------------------- | ----------------------------------------------------- |
| Public IP                | `intelfeed.example.com`                       | Gets a Let's Encrypt certificate, serves HTTPS on 443 |
| Behind a proxy or tunnel | `http://intelfeed.example.com`                | Serves plain HTTP on 80; the proxy handles TLS        |
| Private network only     | `http://intelfeed.lan` (the name people type) | Plain HTTP on 80                                      |

For a remote host, from their machine:

```bash
scp <path-to-this-skill>/fill-env.sh <user@host>:/tmp/fill-env.sh
ssh <user@host> 'bash /tmp/fill-env.sh ~/intelfeed prod intelfeed.example.com && rm /tmp/fill-env.sh'
```

Done when it prints `set` for every secret plus `SITE_DOMAIN`, `CORS_ORIGINS` and
`PUBLIC_BASE_URL`. The script assumes visitors use `https://<host>`. For
private-network HTTP, set `CORS_ORIGINS` and `PUBLIC_BASE_URL` to the `http://` URL
they actually type; a mismatch shows up as logins that don't stick.

**Behind a proxy or tunnel only**, and only if the origin can't be reached except
through that proxy: set `TRUSTED_CLIENT_IP_HEADER` to the header the proxy puts the
visitor's address in (`CF-Connecting-IP` for Cloudflare, `X-Real-IP` or similar for
others), so rate limiting sees visitors instead of the proxy. Leave it unset if
anything else can reach port 80, because then anyone could forge the header. See
`.env.example`.

Other optional `.env` keys are listed in `setup.md` (Telegram, private-network feeds,
CLI credentials). Everything else is set in the web UI after install.

### B5. Build and start

```bash
cd ~/intelfeed && docker compose -f docker-compose.prod.yml up -d --build   # 5-15 minutes the first time
docker compose -f docker-compose.prod.yml ps --format 'table {{.Service}}\t{{.Status}}'
docker compose -f docker-compose.prod.yml exec -T api curl -fsS http://localhost:8000/api/health
```

Done when every service is up (`libretranslate` doesn't start by default; it's
behind the `translate` profile), the services with health checks show `healthy`, and
the health call answers. Migrations run on the api's first start.

If the build is killed or the host stops responding, it ran out of memory: add swap
(B1) and run it again.

### B6. Make it reachable

- **Public IP:** check from their machine with `curl -sI https://intelfeed.example.com | head -1`.
  If there's no certificate, read
  `docker compose -f docker-compose.prod.yml logs caddy | grep -iE "acme|certificate|error"`;
  it's nearly always DNS not pointing at the host yet, or 80/443 blocked.
  If the hostname is proxied by Cloudflare, `scripts/ops/cf-origin-lockdown.sh`
  restricts 80/443 to Cloudflare's address ranges (needs `ufw`; ask first).
- **Cloudflare Tunnel:** the user creates the tunnel in the Cloudflare Zero Trust
  dashboard (Networks → Tunnels), installs `cloudflared` on the host from
  Cloudflare's package repository, and runs the `cloudflared service install <token>`
  command the dashboard shows. They paste the token; you don't handle it. Then they
  add a public hostname: `intelfeed.example.com` → `HTTP` → `localhost:80`. Check with
  `systemctl is-active cloudflared` and
  `curl -s -o /dev/null -w '%{http_code}\n' https://intelfeed.example.com/api/health`
  (200). A 502 means the tunnel can't reach port 80 on the host.
- **Another reverse proxy:** point it at `http://<host>:80` and pass the original
  `Host` header. Turn off response buffering for `/api/`: live updates and AI answers
  stream as server-sent events, and a buffering proxy holds them until the end.
- **Private network:** open `http://<name-or-ip>` from another machine on the network.

### B7. Automation token

Node-RED (the `node-red` service) runs in every stack and needs a service token
before its flows can reach IntelFeed. With the api container up, from the repo root:

```bash
scripts/ops/nodered_token.sh                       # writes NODE_RED_INTELFEED_TOKEN into .env, prints nothing
docker compose -f docker-compose.prod.yml up -d node-red
```

Use `up -d`, not `restart`: a restart does not read `.env` again. On the dev
stack, use `docker-compose.dev.yml` in the same command.

`NODE_RED_CREDENTIAL_SECRET` must already be in `.env` on production (`fill-env.sh`
writes it; the script writes one if it is missing). Without it the node-red
container exits with a one-line message. Never change it once set.

The container shows "healthy" with or without the token, so that is not the check.
Done when `docker compose -f docker-compose.prod.yml logs node-red` shows
`IntelFeed: installed system flow` four times, and, once the admin exists (B8),
**Automation → Flows** lists the four system flows. `docs/automation.md` is the
full page.

### B8. Create the admin

The user opens the site and **registers**. The first account becomes the admin; after
that, registering needs an invite code, which the admin finds under Settings → Users
(the same page can turn registration off). The onboarding wizard opens next.

### B9. Seed reference data

Don't skip this. Without it, vendors and products never get linked and CVEs can't
resolve their weaknesses. Four of the seeders download from MITRE and Wikipedia and
take several minutes each.

```bash
cd ~/intelfeed
docker compose -f docker-compose.prod.yml exec -T api python scripts/seed/seed_all.py --dry-run   # shows the plan, writes nothing
docker compose -f docker-compose.prod.yml exec -T api python scripts/seed/seed_all.py
```

The seeders are idempotent. If one fails, the output prints an `--only …` command for
the failed and skipped steps; fix the cause and run that. `--offline` skips the
downloads for a host with no internet access. `--list` names the steps.

### B10. Feeds

The onboarding wizard's **Start With Recommended Feeds** step offers curated packs
(Core is pre-selected). From the command line instead:

```bash
docker compose -f docker-compose.prod.yml exec -T api python scripts/seed/seed_feeds.py --list
docker compose -f docker-compose.prod.yml exec -T api python scripts/seed/seed_feeds.py --packs core
```

The detection-rule repository pack needs a GitHub token (Settings → Engine →
Enrichment → Keys); without one it uses up GitHub's 60 requests/hour anonymous limit.
Telegram channels aren't in any pack and need the Telegram extra.

### B11. Verify

```bash
cd ~/intelfeed
docker compose -f docker-compose.prod.yml ps --format '{{.Service}} {{.Status}}' | grep -viE 'healthy|Up [0-9]' || echo "all up"
docker compose -f docker-compose.prod.yml logs --since 15m celery-worker | grep -c "succeeded in"
docker compose -f docker-compose.prod.yml exec -T db sh -c 'psql -U "$POSTGRES_USER" "$POSTGRES_DB" -tAc "select count(*) from feeds; select count(*) from entries;"'
```

Within about half an hour of adding feeds, the article count should be climbing and
articles should show highlighted actors, malware and CVEs. Have the user open a few.

| They see                                                       | Likely cause                                             |
| -------------------------------------------------------------- | -------------------------------------------------------- |
| Articles arrive but nothing is highlighted, entity pages empty | Seeding (B9) didn't run or failed                        |
| No certificate                                                 | DNS doesn't point at the host yet, or 80/443 are blocked |
| A feed fails with HTTP 403 but opens in a browser              | The source blocks datacenter IPs. Nothing to fix         |
| Logged out on every refresh, or API calls blocked              | `CORS_ORIGINS` doesn't match the URL in the browser      |
| Pages slow, a container near its memory cap in `docker stats`  | Host too small, or no swap (B1)                          |

### B12. Updates and backups

Both are crontab entries for the user who owns the checkout (ask first, adjust paths):

```bash
0 4 * * * $HOME/intelfeed/update.sh
0 2 * * * cd $HOME/intelfeed && ./scripts/ops/backup.sh backups >> logs/backup.log 2>&1
```

- `update.sh` pulls `main` and rebuilds only when the pull changed something an image
  is built from; migrations run when the api restarts. It logs to `logs/update.log`.
  Running it often means every change merged upstream reaches them within minutes;
  daily or weekly gives them more control. Let them choose.
- `backup.sh <dir>` dumps the database, snapshots the search index, and archives the
  Node-RED flows and the files they stored, keeping 7 days (`RETENTION_DAYS`).
  `scripts/ops/restore.sh <dump> [--nodered <archive>] [--automation-files <archive>]`
  restores; the flows' stored credentials need the same `NODE_RED_CREDENTIAL_SECRET`. Backups on the same
  disk die with it: copy them, and `.env`, somewhere else.

Run one backup by hand now and check the dump and the `nodered_*.tar.gz` archive appear.

## Extras

All optional; each can be added once the instance is running. Details are in
`setup.md` and `docs/integrations.md`.

- **AI provider.** Settings → AI Configuration: add a provider (Ollama, Claude API,
  Claude Code CLI, Antigravity CLI, or any OpenAI-compatible server), then **assign
  tasks to it**. A CLI provider needs `AI_CLI_PROVIDERS` in `.env` first. A
  provider with no tasks assigned does nothing. IntelFeed works without AI; it adds
  summaries, link checking and the copilot. For a local model, it must fit entirely
  in GPU memory (`ollama ps` shows `100% GPU`), or it runs many times slower.
- **Telegram.** Needs a dedicated Telegram _user_ account (bots can't read channels,
  and heavy use can get the account banned). The user creates an app at
  my.telegram.org, puts `TELEGRAM_API_ID` and `TELEGRAM_API_HASH` in `.env`, and
  recreates `api celery-worker telegram-listener`. The login is interactive, so the
  **user** runs it in their own terminal:
  `docker compose -f docker-compose.prod.yml exec -it api python scripts/telegram/telegram_login.py`.
  The resulting `telegram_data/telegram.session` is a credential: back it up and
  `chmod 600` it.
- **GitHub token.** Settings → Engine → Enrichment → Keys. Needed for the rule
  repository pack and GitHub repository tracking.
- **Translation.** `docker compose -f docker-compose.prod.yml --profile translate up -d libretranslate`.
  Uses about 2 GB of memory.
- **Read-aloud.** Settings → System, with a Google Gemini API key.
- **Data from an existing install.** Put the old install's `ENCRYPTION_KEY` in the new
  `.env` _before_ restoring. Then dump the old database
  (`pg_dump --clean --if-exists --no-owner`), stop the services that write to the new
  one, restore with
  `gunzip -c dump.gz | docker compose -f docker-compose.prod.yml exec -T db psql -U intelfeed intelfeed --single-transaction -v ON_ERROR_STOP=1`,
  and start everything again. Search then needs
  `scripts/maintenance/rebuild_search_indexes.py` (slow on a big database) or a
  Meilisearch snapshot from the old install. `setup.md` has the full sequence.
- **Command-line and MCP access.** On their machine, set `INTELFEED_API_URL`,
  `INTELFEED_USERNAME` and `INTELFEED_PASSWORD`, then try
  `python3 claude/skills/intelfeed/scripts/intelfeed_cli.py --list-tools`.

## Hand-off

Finish with a short summary:

- The URL, and that the first account is the admin.
- Where things live: the checkout, `.env`, `logs/`, the backup folder.
- **Save `.env` (with `ENCRYPTION_KEY`) somewhere off the machine.**
- What's scheduled (production: update and backup crons) and which extras are still
  open.
- Where to read more: the in-app documentation (docs button in the header), which has
  the same pages as `docs/`; start with `docs/guide/getting-started.md` for using it
  and `docs/operations.md` for running it. `docs/guide/troubleshooting.md` is the first
  stop when something breaks later.
