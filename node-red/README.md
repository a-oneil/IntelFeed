# node-red

IntelFeed's automation: the Node-RED image the `node-red` compose service runs, and the package of IntelFeed nodes built into it. How automation works, for users and operators, is in [docs/automation.md](../docs/automation.md).

## What is here

| Path | What it is |
| --- | --- |
| `Dockerfile` | The image. The Node-RED version is the tag on its `FROM` line; Dependabot bumps it. It removes the base image's default flow file, so a new install starts with no flows |
| `settings.js` | Node-RED's settings, copied into the image outside `/data` so nothing a flow writes can change them: editor sign-in through IntelFeed, the deploy report, the lockdown |
| `npmrc` | npm's global config in the image: palette installs skip releases under 7 days old |
| `start.sh` | The entrypoint. Exits with a one-line message when `NODE_RED_CREDENTIAL_SECRET` is empty, otherwise runs Node-RED as the container's main process |
| `packages/node-red-intelfeed/nodes/` | The IntelFeed nodes: `intelfeed.js` (runtime) and `intelfeed.html` (edit forms and help) |
| `packages/node-red-intelfeed/lib/` | Shared code: the API client, the stream consumer, filter conditions, templates, formatting, and `defaults.js` (what a node field is when a flow leaves it out) |
| `packages/node-red-intelfeed/plugin.js` | The runtime plugin: the healthcheck route, the option lists the forms read, the Templates list, and the system flows' installer, which also replaces an unedited system flow when a release ships a different version |
| `packages/node-red-intelfeed/examples/` | The starter flows, one folder per category. The editor's Import → Examples menu and the Automation page's Templates section list them |
| `packages/node-red-intelfeed/system/` | The system flows, installed once and enabled (see [System flows](../docs/automation.md#system-flows)) |
| `packages/node-red-intelfeed/theme/`, `theme.js` | The editor theme |
| `packages/node-red-intelfeed/test/` | The package's tests |

## Running the tests

```bash
cd node-red/packages/node-red-intelfeed
npm test          # node --test "test/*.test.js"; needs Node 22.9 or later, no install step
```

CI runs the same command in the `node-red` job. `test/flows.test.js` loads every file under `examples/` and `system/` and checks three things:

- **The flow loads:** valid JSON, node types the runtime has, wires that lead to a node, and `intelfeed in` nodes that listen for event types in the picker and set a catch-up limit.
- **The flow reads only what is there:** a `{{…}}` or a node that needs an entry must be fed by an earlier node that provides it. This catches `{{entry.title}}` on a scheduled digest, `{{event.payload.x}}` for a field the event does not have, an object printed as `{{payload}}`, and a filter wired to a list of entries. A flow that reads `{{event.payload.…}}` needs its event type's payload fields listed in `PAYLOAD_KEYS` in that file.
- **A function node reads only fields the API returns:** a function node wired after an `intelfeed api` GET is checked against the response schema in `backend/app/schemas/intelligence.py`. A flow that reads a new route needs its path and schema class listed in `API_SHAPES` in that file.

## Changing the image

Rebuild after any change under `node-red/`:

```bash
docker compose -f docker-compose.dev.yml up -d --build node-red
```

- **Node-RED version:** change the `FROM` tag in `Dockerfile`.
- **A third-party node:** anyone with editor access installs one from ☰ → Manage palette; it lands in the `/data` volume, not the image. A package a shipped starter or system flow needs must be in the image instead: add an `npm install <package>@<version>` line to `Dockerfile`, rebuild, and add its node types to `CORE_TYPES` in `test/flows.test.js`.
- **npm settings:** `npmrc` is copied to `/usr/local/etc/npmrc`, npm's global config, so it applies to palette installs. It sets `min-release-age=7`, the repo's 7-day rule.
- **A new IntelFeed node or event type:** see [Adding an event or a node](../docs/automation.md#adding-an-event-or-a-node).
- **A new node field with a default:** set the same value in the node's `defaults` in `intelfeed.html` and in `lib/defaults.js`. A test fails when they differ, so a flow built over the API behaves like one built in the editor.
- **A new starter flow:** export the tab from the editor as JSON and save it as `examples/<category>/<name>.json`. It needs exactly one tab node with a label and a description, and must not hold a secret. Run it once in the editor before saving it: the tests check what a flow reads, not what the receiving service does with it.

## Environment

The container reads `INTELFEED_API_URL`, `INTELFEED_TOKEN` (from `NODE_RED_INTELFEED_TOKEN` in `.env`) and `NODE_RED_CREDENTIAL_SECRET`. `scripts/ops/nodered_token.sh` writes both secrets to `.env`; on prod `update.sh` runs it when either is missing and never replaces one that is set. Setting them up is covered in [docs/automation.md](../docs/automation.md#setting-it-up).
