/**
 * The IntelFeed runtime plugin:
 *
 * - /automation/hooks/healthz for the compose healthcheck;
 * - the mode watcher: the access toggle (admins | all_users) decides
 *   nodesExcludes, which Node-RED reads only at startup, so when the mode
 *   changes this exits the process and compose restarts it into the new
 *   mode;
 * - pending flow imports: converted rules from the old engine are posted
 *   as disabled tabs on startup (the endpoint appears with the cut-over;
 *   a 404 means nothing is waiting).
 */

"use strict";

module.exports = function (RED) {
    const API = process.env.INTELFEED_API_URL || "http://frontend";
    const TOKEN = process.env.INTELFEED_TOKEN || "";
    const startedLockedDown = (process.env.INTELFEED_NODES_EXCLUDES || "") !== "";

    RED.plugins.registerPlugin("intelfeed-runtime", { type: "intelfeed" });

    RED.httpNode.get("/healthz", function (_req, res) {
        res.json({ ok: true, locked_down: startedLockedDown });
    });

    async function currentMode() {
        const resp = await fetch(`${API}/api/automation/editor/runtime-config`, {
            headers: { Authorization: `Bearer ${TOKEN}` },
            signal: AbortSignal.timeout(5000),
        });
        if (!resp.ok) return null;
        return (await resp.json()).mode || null;
    }

    const interval = setInterval(async () => {
        try {
            const mode = await currentMode();
            if (mode === null) return;
            const shouldLockDown = mode === "all_users";
            if (shouldLockDown !== startedLockedDown) {
                RED.log.warn(`IntelFeed editor mode changed to ${mode}; restarting to apply it`);
                clearInterval(interval);
                setTimeout(() => process.exit(0), 500);
            }
        } catch (err) {
            RED.log.debug("mode watch failed: " + err);
        }
    }, 60 * 1000);
    interval.unref();

    async function importPendingFlows() {
        try {
            const resp = await fetch(`${API}/api/automation/editor/pending-imports`, {
                headers: { Authorization: `Bearer ${TOKEN}` },
                signal: AbortSignal.timeout(10000),
            });
            if (!resp.ok) return; // 404 until the cut-over ships the endpoint
            const pending = await resp.json();
            for (const item of pending) {
                const tab = (item.flow || []).find((n) => n.type === "tab") || { label: item.label, info: "" };
                const nodes = (item.flow || [])
                    .filter((n) => n.type !== "tab")
                    .map(({ z, ...rest }) => rest);
                const posted = await fetch(`http://127.0.0.1:1880/automation/flow`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "x-intelfeed-automation": TOKEN,
                    },
                    body: JSON.stringify({ label: tab.label, info: tab.info || "", disabled: true, nodes }),
                });
                if (posted.ok) {
                    await fetch(`${API}/api/automation/editor/pending-imports/${item.id}/ack`, {
                        method: "POST",
                        headers: { Authorization: `Bearer ${TOKEN}` },
                    });
                    RED.log.info(`Imported pending flow "${item.label}" (disabled)`);
                }
            }
        } catch (err) {
            RED.log.debug("pending flow import skipped: " + err);
        }
    }

    RED.events.on("flows:started", function onStarted() {
        RED.events.removeListener("flows:started", onStarted);
        setTimeout(importPendingFlows, 2000);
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
            const raw = fs.readFileSync(path.join(EXAMPLES_DIR, id + ".json"), "utf8");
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
        out.sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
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
