/**
 * The IntelFeed runtime plugin. It adds:
 *
 * - /automation/hooks/healthz, for the compose healthcheck
 * - /intelfeed-options/:kind, the live lists the node forms pick from
 * - /intelfeed-examples, the templates the Automation page lists and adds
 * - the system flows installer (system/*.json: installed once, enabled, and
 *   replaced by a newer shipped version while nobody has edited them)
 * - a sync of the Automation page's flow list on every start
 */

"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { operationsFromSpec } = require("./lib/openapi");
const { tabReports } = require("./lib/tabs");

// JSON with object keys in a fixed order, so equal content hashes equally.
function canonical(value) {
    if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
    if (value && typeof value === "object") {
        return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
    }
    return JSON.stringify(value === undefined ? null : value);
}

// A hash of what a flow does: its label, description, environment
// variables and nodes. Whether it is enabled is left out, so disabling
// a flow does not count as an edit.
function flowHash({ label, info, env, nodes }) {
    const sorted = nodes.map(({ z, ...rest }) => rest).sort((a, b) => String(a.id).localeCompare(String(b.id)));
    return crypto
        .createHash("sha256")
        .update(canonical({ label: label || "", info: info || "", env: env || [], nodes: sorted }))
        .digest("hex");
}

module.exports = function (RED) {
    const API = process.env.INTELFEED_API_URL || "http://frontend";
    const TOKEN = process.env.INTELFEED_TOKEN || "";
    // This runtime's own admin API, for the installer and the list sync.
    const ADMIN_BASE = `http://127.0.0.1:${RED.settings.uiPort || 1880}${RED.settings.httpAdminRoot || "/"}`;

    RED.plugins.registerPlugin("intelfeed-runtime", { type: "intelfeed" });

    RED.httpNode.get("/healthz", function (_req, res) {
        res.json({ ok: true });
    });

    // The lists the node edit forms pick from: AI prompts, registry tools,
    // feeds, campaigns, inbound webhooks and REST operations. Read from this IntelFeed with
    // the service token, and served on the admin API, so the editor's own
    // auth applies.
    const OPTION_SOURCES = {
        "ai-tasks": {
            path: "/api/ai/tasks",
            map: (body) =>
                body
                    .filter((t) => !t.is_deprecated)
                    .map((t) => ({
                        value: t.name,
                        label: t.display_name || t.name,
                        description: t.description || "",
                        category: t.category || "",
                    })),
        },
        tools: {
            path: "/api/tools/tools",
            map: (body) =>
                body.map((t) => ({
                    value: t.name,
                    label: t.name,
                    description: t.description || "",
                    schema: t.input_schema || null,
                    mutating: Boolean(t.mutating),
                    // The API section, so the picker groups tools under the
                    // same headings as the API node's operations.
                    category: t.area || "other",
                })),
        },
        feeds: {
            path: "/api/feeds?limit=1000",
            map: (body) =>
                (body.items || []).map((f) => ({
                    value: String(f.id),
                    label: f.title || String(f.id),
                    category: f.feed_type || "",
                })),
        },
        categories: {
            path: "/api/categories",
            map: (body) => {
                // The tree arrives as a list of roots with nested children; the
                // picker shows every category flat, with the parent's name as
                // the group so a long list stays scannable.
                const out = [];
                const walk = (nodes, parentName) => {
                    for (const c of nodes || []) {
                        out.push({
                            value: String(c.id),
                            label: c.name,
                            category: parentName || "Top level",
                        });
                        if (c.children && c.children.length) walk(c.children, c.name);
                    }
                };
                walk(body, "");
                return out;
            },
        },
        tags: {
            path: "/api/tags",
            // The condition matches on tag name (case-insensitive), so the
            // picker writes the name as the value.
            map: (body) => body.map((t) => ({ value: t.name, label: t.name })),
        },
        campaigns: {
            path: "/api/campaigns?limit=500",
            map: (body) =>
                (body.items || []).map((c) => ({
                    value: String(c.id),
                    label: c.name || String(c.id),
                    category: c.status || "",
                })),
        },
        webhooks: {
            path: "/api/automation/webhooks",
            map: (body) =>
                body.map((w) => ({
                    value: String(w.id),
                    label: w.enabled ? w.name : `${w.name} (disabled)`,
                    name: w.name,
                })),
        },
        "api-ops": {
            path: "/openapi.json",
            map: operationsFromSpec,
        },
    };

    // The templates and the system flows (system/), served to the
    // Automation page's Templates section. The templates are in examples/
    // because that is the folder Node-RED reads for its Import > Examples
    // menu, which shows the same files. The page adds one by posting it to
    // /automation/flow in the user's own session.
    const EXAMPLES_DIR = path.join(__dirname, "examples");
    const EXAMPLE_ID = /^[a-z0-9-]+\/[a-z0-9-]+$/;

    function readExample(id) {
        if (!EXAMPLE_ID.test(id)) return null;
        try {
            // system/ is listed too, so a deleted system flow can be added back.
            const dir = id.startsWith("system/") ? __dirname : EXAMPLES_DIR;
            const raw = fs.readFileSync(path.join(dir, id + ".json"), "utf8");
            const nodes = JSON.parse(raw);
            const tab = nodes.find((n) => n.type === "tab") || {};
            return {
                id,
                name: tab.label || id.split("/")[1],
                category: id.split("/")[0],
                info: tab.info || "",
                env: tab.env || [],
                nodes: nodes.filter((n) => n.type !== "tab").map(({ z, ...rest }) => rest),
            };
        } catch (err) {
            return null;
        }
    }

    // Node-RED refuses a flow whose node ids already exist, so a template
    // gets new ids each time it is served: adding the same one twice makes
    // two independent tabs. Every string equal to an old id (wires, link
    // targets, catch scopes) is rewritten to the new one.
    function withFreshIds(nodes) {
        const ids = new Map(nodes.map((n) => [n.id, crypto.randomBytes(8).toString("hex")]));
        const remap = (value) => {
            if (typeof value === "string") return ids.get(value) || value;
            if (Array.isArray(value)) return value.map(remap);
            if (value && typeof value === "object") {
                return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, remap(v)]));
            }
            return value;
        };
        return nodes.map(remap);
    }

    RED.httpAdmin.get("/intelfeed-examples", RED.auth.needsPermission("flows.read"), function (_req, res) {
        const out = [];
        let categories = [];
        try {
            categories = fs.readdirSync(EXAMPLES_DIR);
        } catch (err) {
            res.json([]);
            return;
        }
        for (const cat of categories) {
            let files = [];
            try {
                files = fs.readdirSync(path.join(EXAMPLES_DIR, cat));
            } catch (err) {
                continue;
            }
            for (const file of files) {
                if (!file.endsWith(".json")) continue;
                const ex = readExample(`${cat}/${file.slice(0, -5)}`);
                if (ex) out.push({ id: ex.id, name: ex.name, category: ex.category, info: ex.info, node_count: ex.nodes.length });
            }
        }
        // The ids of every node the runtime holds, on enabled and disabled tabs alike.
        const present = new Set();
        RED.nodes.eachNode((n) => present.add(n.id));
        try {
            for (const file of fs.readdirSync(path.join(__dirname, "system"))) {
                if (!file.endsWith(".json")) continue;
                const ex = readExample(`system/${file.slice(0, -5)}`);
                if (!ex) continue;
                // Only one copy of a system flow can exist, so the page
                // offers to add it only while it is not in the runtime.
                const installed = ex.nodes.some((n) => present.has(n.id));
                out.push({ id: ex.id, name: ex.name, category: ex.category, info: ex.info, node_count: ex.nodes.length, installed });
            }
        } catch (err) {
            // no system flows shipped
        }
        out.sort((a, b) => a.name.localeCompare(b.name));
        res.json(out);
    });

    RED.httpAdmin.get("/intelfeed-examples/flow", RED.auth.needsPermission("flows.read"), function (req, res) {
        const ex = readExample(String(req.query.id || ""));
        if (!ex) {
            res.status(404).json({ error: "Unknown template" });
            return;
        }
        // A system flow keeps its fixed ids: only one copy can exist, and
        // the installer below recognises it by them.
        if (ex.category !== "system") ex.nodes = withFreshIds(ex.nodes);
        res.json(ex);
    });

    // ── System flows ────────────────────────────────────────────────────
    // system/*.json are the flows IntelFeed itself depends on: scheduled
    // work the app expects to run. Each is deployed enabled the first time
    // this runtime sees it, on a new install and on an update alike, then
    // recorded in /data so a disable or a delete sticks: a later start
    // never puts one back. Node ids are fixed, so a flow that is already
    // there (state file lost, restored backup) is recognised and left alone.
    //
    // The record also holds a hash of the shipped flow. When a release
    // ships a different version, a copy nobody has edited is replaced in
    // place, keeping its tab and whether it is enabled. An edited copy is
    // left as it is, with one warning in the log.
    const SYSTEM_DIR = path.join(__dirname, "system");
    const STATE_FILE = path.join(RED.settings.userDir || "/data", "intelfeed-system-flows.json");
    const INSTALL_RETRY_MS = 60 * 1000;

    function readState() {
        try {
            return JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
        } catch (err) {
            return { installed: {} };
        }
    }

    function writeState(state) {
        fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 1) + "\n");
    }

    function systemFlows() {
        let files = [];
        try {
            files = fs.readdirSync(SYSTEM_DIR).filter((f) => f.endsWith(".json")).sort();
        } catch (err) {
            return [];
        }
        return files.map((file) => {
            const nodes = JSON.parse(fs.readFileSync(path.join(SYSTEM_DIR, file), "utf8"));
            const tab = nodes.find((n) => n.type === "tab") || {};
            const flow = {
                label: tab.label,
                info: tab.info || "",
                env: tab.env || [],
                disabled: false,
                nodes: nodes.filter((n) => n.type !== "tab").map(({ z, ...rest }) => rest),
            };
            return { key: file.slice(0, -5), flow, hash: flowHash(flow) };
        });
    }

    // The tab in the runtime that holds a system flow's nodes, as
    // {id, disabled, hash}, or null when the flow is not there.
    function installedCopy(shipped, runtimeNodes) {
        const ids = new Set(shipped.flow.nodes.map((n) => n.id));
        const member = runtimeNodes.find((n) => ids.has(n.id) && n.z);
        if (!member) return null;
        const tab = runtimeNodes.find((n) => n.type === "tab" && n.id === member.z) || {};
        const nodes = runtimeNodes.filter((n) => n.z === member.z);
        return { id: member.z, disabled: Boolean(tab.disabled), hash: flowHash({ ...tab, nodes }) };
    }

    async function installSystemFlows() {
        const headers = { "x-intelfeed-automation": TOKEN, "Content-Type": "application/json" };
        const resp = await fetch(`${ADMIN_BASE}flows`, { headers, signal: AbortSignal.timeout(10000) });
        if (!resp.ok) throw new Error(`reading flows: HTTP ${resp.status}`);
        const body = await resp.json();
        const runtimeNodes = Array.isArray(body) ? body : body.flows || [];
        for (const s of systemFlows()) {
            const state = readState();
            const record = state.installed[s.key];
            const copy = installedCopy(s, runtimeNodes);

            if (!record) {
                if (copy) {
                    state.installed[s.key] = { at: new Date().toISOString(), found: true, hash: s.hash };
                    writeState(state);
                    continue;
                }
                const add = await fetch(`${ADMIN_BASE}flow`, {
                    method: "POST",
                    headers,
                    body: JSON.stringify(s.flow),
                    signal: AbortSignal.timeout(10000),
                });
                if (!add.ok) throw new Error(`adding ${s.key}: HTTP ${add.status} ${await add.text()}`);
                const { id } = await add.json();
                state.installed[s.key] = { at: new Date().toISOString(), tab_id: id, hash: s.hash };
                writeState(state);
                RED.log.info(`IntelFeed: installed system flow "${s.flow.label}"`);
                continue;
            }

            // A record written before hashes were kept: note the shipped
            // version and leave the installed copy alone.
            if (!record.hash) {
                record.hash = s.hash;
                writeState(state);
                continue;
            }
            // Nothing new shipped, or the flow was deleted and stays deleted.
            if (record.hash === s.hash || !copy) continue;

            if (copy.hash !== record.hash) {
                // Edited here. Say so once for each new shipped version.
                if (record.skipped_hash !== s.hash) {
                    record.skipped_hash = s.hash;
                    writeState(state);
                    RED.log.warn(
                        `IntelFeed: this release has a new version of the system flow "${s.flow.label}". ` +
                            "The copy here has been edited, so it was left as it is. To take the new version, " +
                            "delete the flow and add it again from Automation > Templates."
                    );
                }
                continue;
            }
            const put = await fetch(`${ADMIN_BASE}flow/${copy.id}`, {
                method: "PUT",
                headers,
                body: JSON.stringify({ ...s.flow, id: copy.id, disabled: copy.disabled }),
                signal: AbortSignal.timeout(10000),
            });
            if (!put.ok) throw new Error(`updating ${s.key}: HTTP ${put.status} ${await put.text()}`);
            record.hash = s.hash;
            record.updated_at = new Date().toISOString();
            delete record.skipped_hash;
            writeState(state);
            RED.log.info(`IntelFeed: updated system flow "${s.flow.label}" to this release's version`);
        }
        return true;
    }

    // The Flows list on the Automation page is IntelFeed's record of the
    // tabs. On every start, send the tabs this runtime has, so rows for
    // tabs that are gone get dropped.
    async function syncFlowList() {
        const resp = await fetch(`${ADMIN_BASE}flows`, {
            headers: { "x-intelfeed-automation": TOKEN },
            signal: AbortSignal.timeout(10000),
        });
        if (!resp.ok) throw new Error(`reading flows: HTTP ${resp.status}`);
        const body = await resp.json();
        // With each tab's content hash, so the first deploy after this
        // start changes the owner of the tabs it changed and no others.
        const tabs = tabReports(body);
        const sync = await fetch(`${API}/api/automation/editor/audit`, {
            method: "POST",
            headers: { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" },
            body: JSON.stringify({ username: null, tabs, prune: true }),
            signal: AbortSignal.timeout(10000),
        });
        if (!sync.ok) throw new Error(`flow list sync: HTTP ${sync.status}`);
    }

    // Runs once the runtime's own flows have started, and retries every
    // minute until the token works (a new install before
    // scripts/ops/nodered_token.sh has run).
    let installTimer = null;
    function scheduleInstall(delay) {
        clearTimeout(installTimer);
        installTimer = setTimeout(() => {
            installSystemFlows()
                .then(syncFlowList)
                .catch((err) => {
                    RED.log.warn("IntelFeed: system flow install or list sync failed, retrying: " + (err.message || err));
                    scheduleInstall(INSTALL_RETRY_MS);
                });
        }, delay);
        installTimer.unref();
    }
    RED.events.once("flows:started", () => scheduleInstall(2000));

    RED.httpAdmin.get(
        "/intelfeed-options/:kind",
        RED.auth.needsPermission("flows.read"),
        function (req, res) {
            const kind = req.params.kind;
            const source = Object.hasOwn(OPTION_SOURCES, kind) ? OPTION_SOURCES[kind] : null;
            if (!source) {
                res.status(404).json([]);
                return;
            }
            fetch(`${API}${source.path}`, {
                headers: { Authorization: `Bearer ${TOKEN}` },
                signal: AbortSignal.timeout(10000),
            })
                .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
                .then((body) => {
                    res.json(source.map(body));
                })
                .catch((err) => {
                    res.status(502).json({ error: String(err.message || err) });
                });
        }
    );
};

// For test/plugin.test.js.
module.exports.flowHash = flowHash;
