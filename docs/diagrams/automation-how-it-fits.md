# Automation: how Node-RED and IntelFeed connect

The calls between the Node-RED container and the IntelFeed API. Node-RED reaches the API through the frontend nginx in production and directly in the dev stack. The browser reaches the editor through the same nginx (the Vite dev server in dev).

```mermaid
graph LR
    P[Pipeline, API routes<br/>and jobs] -- "write events" --> O[("outbox_events")]

    subgraph api [IntelFeed API]
        O --> S["GET /api/events/stream"]
        T["POST /api/tools/execute"]
        A["POST /api/ai/runs"]
        F["/api/automation/entries/{id}/facts<br/>/api/automation/files"]
        E["/api/automation/editor/*<br/>introspect, audit"]
        H["POST /api/hooks/{public_id}<br/>verify the request"]
        PF["GET /api/public/files/{token}"]
    end

    X[Outside system<br/>Slack, GitHub, a SIEM] -- "inbound webhook" --> H
    H -- "webhook.received" --> O
    D[Anyone with a public link] --> PF

    subgraph nr [node-red container]
        IN["intelfeed in node"]
        ACT["action nodes<br/>(tool, entry, extract, collect,<br/>webhook, email)"]
        AI["intelfeed ai node"]
        FN["facts, entries and file nodes"]
        ST["settings.js<br/>(editor sign-in, deploy report)"]
    end

    S -- "SSE, resumed by event id" --> IN
    ACT --> T
    AI --> A
    FN --> F
    ST --> E

    B[Browser] -- "/automation/ with the if_nr cookie" --> NG["frontend nginx"]
    NG -- "X-IntelFeed-Automation header" --> ST
```

Notes:

- Every call from Node-RED carries the one service token (`INTELFEED_TOKEN` in the container, set from `NODE_RED_INTELFEED_TOKEN` in `.env`) and, from a node, the `X-IntelFeed-Flow` and `X-IntelFeed-Node` headers.
- nginx refuses `/automation/hooks`, so nothing a flow builds with `http in` is reachable from the browser side.
- An outside system starts a flow through `/api/hooks/<public_id>`: the API verifies the request and writes a `webhook.received` event, which the in node receives like any other. The request never reaches Node-RED.
- A public file link is served by the API (`/api/public/files/<token>`), not by Node-RED.
