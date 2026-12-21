# Production Service Topology

The services in `docker-compose.prod.yml` and how they connect. Only Caddy is reachable from the internet; the `frontend` and `backend` Docker networks keep the proxy path apart from the data services, and Node-RED sits alone on the `automation` network.

```mermaid
graph TD
    subgraph internet [Internet]
        U[Browser]
    end

    subgraph fe [frontend network]
        Caddy["Caddy<br/>:80 / :443 (TLS)"]
        FE["Frontend (nginx)<br/>:80 — SPA + /api proxy"]
    end

    subgraph be [backend network]
        API["API (gunicorn ×3)<br/>:8000"]
        DB[("PostgreSQL 16 + pgvector")]
        R[("Redis 7<br/>1 GB, volatile-lru")]
        MS["Meilisearch v1.6<br/>:7700"]
        LT["LibreTranslate v1.9.6<br/>:5000 (profile: translate)"]
        W["celery-worker<br/>queue: celery ×2"]
        WC["celery-worker-ai<br/>queues: ai_interactive, ai ×1"]
        WE["celery-worker-enrichment<br/>queue: enrichment ×1"]
        WT["celery-worker-tts<br/>queue: tts ×1"]
        K["Kokoro TTS<br/>:8880 (profile: kokoro)"]
        B["celery-beat"]
        TG["telegram-listener"]
    end

    subgraph au [automation network]
        NR["node-red<br/>:1880, automation flows"]
    end

    U --> Caddy --> FE
    FE -- "/automation/* (editor)" --> NR
    NR -- "API calls, through nginx" --> FE
    API -- "flow tools: Node-RED admin API" --> NR
    WC -- "flow tools: Node-RED admin API" --> NR
    FE -- "/api/*" --> API
    API --> DB
    API --> R
    API --> MS
    W --> DB
    W --> R
    W --> MS
    W --> LT
    WC --> DB
    WC --> R
    WE --> DB
    WE --> R
    WT --> DB
    WT --> R
    WT --> K
    WC -- "IntelFeed MCP (HTTP, read-only token)" --> API
    B --> R
    TG --> DB
    TG --> R
```

Notes:

- The API never runs a CLI provider itself. AI tasks go on the `ai` queue and CLI calls from other processes on `ai_interactive`; only `celery-worker-ai` serves both, one task at a time. It is the only service that mounts the CLI volumes (`claude_cli`, `agy_cli`).
- LibreTranslate is behind the `translate` compose profile, so a plain `up -d` does not start it. Celery translation tasks call it; the `retry-untranslated-entries` job catches up on missed entries once it is back.
- Read-aloud audio is made by `celery-worker-tts`, one article at a time, with the engine selected in `tts_engine`: the Google Gemini API over the internet, or the Kokoro service on the backend network (behind the `kokoro` compose profile, with no internet access needed). The API queues the synthesis and serves the cached MP3.
- `node-red` is only on the `automation` network, so it has no route to PostgreSQL, Redis or Meilisearch. The frontend nginx, the API and `celery-worker-ai` are also attached to that network.
- Start order: db and redis must be healthy before the API and workers start; the API must be healthy before the frontend and telegram-listener; the frontend must be healthy before Caddy and node-red.
