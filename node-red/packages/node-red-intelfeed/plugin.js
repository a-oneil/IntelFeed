/**
 * The IntelFeed runtime plugin:
 *
 * - /automation/hooks/healthz for the compose healthcheck;
 * - the system flows installer (system/*.json, on by default, once each);
 */

"use strict";

module.exports = function (RED) {
    const API = process.env.INTELFEED_API_URL || "http://frontend";
    const TOKEN = process.env.INTELFEED_TOKEN || "";

    RED.plugins.registerPlugin("intelfeed-runtime", { type: "intelfeed" });

    RED.httpNode.get("/healthz", function (_req, res) {
        res.json({ ok: true });
    });

    // Live instance configuration for the node edit forms: AI prompts,
    // registry tools, feeds, campaigns and the REST operations, read with
    // the service token so the forms always match what this IntelFeed
    // actually has. Served on the admin API, so the editor's own auth
    // applies.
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
        campaigns: {
            path: "/api/campaigns?limit=500",
            map: (body) =>
                (body.items || []).map((c) => ({
                    value: String(c.id),
                    label: c.name || String(c.id),
                    category: c.status || "",
                })),
        },
        "api-ops": {
            path: "/openapi.json",
            map: (body) => {
                const out = [];
                for (const [path, ops] of Object.entries(body.paths || {})) {
                    for (const [method, op] of Object.entries(ops)) {
                        if (!["get", "post", "put", "patch", "delete"].includes(method)) continue;
                        out.push({
                            value: `${method.toUpperCase()} ${path}`,
                            label: `${method.toUpperCase()} ${path}`,
                            description: op.summary || "",
                            category: (op.tags && op.tags[0]) || "other",
                        });
                    }
                }
                return out;
            },
        },
    };

    // The 44 starter templates (examples/), served to the Automation
    // page's Templates section so one click adds a flow — the same files
    // the editor's Import > Examples menu shows. The import itself is the
    // user's own POST /automation/flow, so the new tab is owned by them.
    const path = require("path");
    const fs = require("fs");
    const EXAMPLES_DIR = path.join(__dirname, "examples");
    const EXAMPLE_ID = /^[a-z0-9-]+\/[a-z0-9-]+$/;

    function readExample(id) {
        if (!EXAMPLE_ID.test(id)) return null;
        try {
            // system/ holds the built-in flows; listing them here lets someone
            // who deleted one add it back.
            const dir = id.startsWith("system/") ? __dirname : EXAMPLES_DIR;
            const raw = fs.readFileSync(path.join(dir, id + ".json"), "utf8");
            const nodes = JSON.parse(raw);
            const tab = nodes.find((n) => n.type === "tab") || {};
            return {
                id,
                name: tab.label || id.split("/")[1],
                category: id.split("/")[0],
                info: tab.info || "",
                nodes: nodes.filter((n) => n.type !== "tab").map(({ z, ...rest }) => rest),
            };
        } catch (err) {
            return null;
        }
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
        try {
            for (const file of fs.readdirSync(path.join(__dirname, "system"))) {
                if (!file.endsWith(".json")) continue;
                const ex = readExample(`system/${file.slice(0, -5)}`);
                if (ex) out.push({ id: ex.id, name: ex.name, category: ex.category, info: ex.info, node_count: ex.nodes.length });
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
        res.json(ex);
    });

    // ── System flows: installed once, on by default ─────────────────────
    // system/*.json are the flows IntelFeed itself depends on (they replace
    // what used to be beat jobs). Each is deployed enabled the first time
    // this runtime sees it, on a new install and on an update alike, then
    // recorded in /data so an edit, a disable or a delete sticks: a later
    // start never puts one back. Node ids are fixed, so a flow that is
    // already there (state file lost, restored backup) is recognised and
    // left alone.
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
            return {
                key: file.slice(0, -5),
                flow: {
                    label: tab.label,
                    info: tab.info || "",
                    env: tab.env || [],
                    disabled: false,
                    nodes: nodes.filter((n) => n.type !== "tab").map(({ z, ...rest }) => rest),
                },
            };
        });
    }

    async function installSystemFlows() {
        const pending = systemFlows().filter((s) => !(s.key in readState().installed));
        if (pending.length === 0) return true;
        const base = `http://127.0.0.1:${RED.settings.uiPort || 1880}${RED.settings.httpAdminRoot || "/"}`;
        const headers = { "x-intelfeed-automation": TOKEN, "Content-Type": "application/json" };
        const resp = await fetch(`${base}flows`, { headers, signal: AbortSignal.timeout(10000) });
        if (!resp.ok) throw new Error(`reading flows: HTTP ${resp.status}`);
        const body = await resp.json();
        const existing = new Set((Array.isArray(body) ? body : body.flows || []).map((n) => n.id));
        for (const s of pending) {
            const state = readState();
            if (s.flow.nodes.some((n) => existing.has(n.id))) {
                state.installed[s.key] = { at: new Date().toISOString(), found: true };
                writeState(state);
                continue;
            }
            const add = await fetch(`${base}flow`, {
                method: "POST",
                headers,
                body: JSON.stringify(s.flow),
                signal: AbortSignal.timeout(10000),
            });
            if (!add.ok) throw new Error(`adding ${s.key}: HTTP ${add.status} ${await add.text()}`);
            const { id } = await add.json();
            state.installed[s.key] = { at: new Date().toISOString(), tab_id: id };
            writeState(state);
            RED.log.info(`IntelFeed: installed system flow "${s.flow.label}"`);
        }
        return true;
    }

    // The Flows list on the Automation page is IntelFeed's record of the
    // tabs. On every start, send the tabs this runtime really has, with no
    // user (owners stay), so rows for tabs that are gone get dropped.
    async function syncFlowList() {
        const base = `http://127.0.0.1:${RED.settings.uiPort || 1880}${RED.settings.httpAdminRoot || "/"}`;
        const resp = await fetch(`${base}flows`, {
            headers: { "x-intelfeed-automation": TOKEN },
            signal: AbortSignal.timeout(10000),
        });
        if (!resp.ok) throw new Error(`reading flows: HTTP ${resp.status}`);
        const body = await resp.json();
        const tabs = (Array.isArray(body) ? body : body.flows || [])
            .filter((n) => n.type === "tab")
            .map((n) => ({ tab_id: n.id, label: n.label || "", disabled: !!n.disabled }));
        const sync = await fetch(`${API}/api/automation/editor/audit`, {
            method: "POST",
            headers: { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" },
            body: JSON.stringify({ username: null, tabs, prune: true }),
            signal: AbortSignal.timeout(10000),
        });
        if (!sync.ok) throw new Error(`flow list sync: HTTP ${sync.status}`);
    }

    // After the runtime's own flows have started; retried until the token
    // works (a fresh install before nodered_token.sh has run).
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
            const source = OPTION_SOURCES[req.params.kind];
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
