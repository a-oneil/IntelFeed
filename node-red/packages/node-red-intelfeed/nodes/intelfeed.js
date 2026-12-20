/**
 * The IntelFeed nodes. One registration file; the editor forms live in
 * intelfeed.html. Every node talks to IntelFeed through lib/client.js —
 * the container's one service token, with the flow and node ids on each
 * call so automation_activity can attribute it.
 */

"use strict";

const { IntelFeedClient } = require("../lib/client");
const { StreamConsumer } = require("../lib/stream");
const { evaluate } = require("../lib/conditions");
const { buildPayloads } = require("../lib/format");
const { render } = require("../lib/template");

const SEVERITY_FLOOR = { low: 0.1, medium: 4, high: 7, critical: 9 };

module.exports = function (RED) {
    function clientFor(node, configNode) {
        return new IntelFeedClient({
            baseUrl: configNode && configNode.baseUrl,
            flowId: node.z,
            nodeId: node.id,
        });
    }

    function fail(node, msg, err, done) {
        node.status({ fill: "red", shape: "dot", text: String(err.message || err).slice(0, 60) });
        done(err instanceof Error ? err : new Error(String(err)));
    }

    // ── config ────────────────────────────────────────────────────────
    function IntelFeedConfigNode(config) {
        RED.nodes.createNode(this, config);
        this.baseUrl = config.baseUrl || "";
    }
    RED.nodes.registerType("intelfeed-config", IntelFeedConfigNode);

    // ── intelfeed in: the stream ──────────────────────────────────────
    function IntelFeedInNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        const types = (config.types || "").split(",").map((s) => s.trim()).filter(Boolean);
        const keyword = config.keyword || "";
        const keywordIsRegex = config.keywordIsRegex !== false;
        const minCvss = config.severity ? SEVERITY_FLOOR[config.severity] : null;
        const attachFacts = Boolean(config.attachFacts);
        const needFacts = attachFacts || Boolean(keyword) || minCvss !== null;
        const context = node.context();
        const cursorKey = "stream_cursor";

        const consumer = new StreamConsumer({
            client,
            types,
            loadCursor: () =>
                new Promise((resolve, reject) =>
                    context.get(cursorKey, "file", (err, value) => (err ? reject(err) : resolve(value)))
                ),
            saveCursor: (value) =>
                new Promise((resolve, reject) =>
                    context.set(cursorKey, value, "file", (err) => (err ? reject(err) : resolve()))
                ),
            onStatus: (text) =>
                node.status({
                    fill: text === "connected" ? "green" : "yellow",
                    shape: text === "connected" ? "dot" : "ring",
                    text,
                }),
            onReset: () => node.warn("stream reset: retention passed the stored cursor; continuing from now"),
            onEvent: async (event) => {
                const data = event.data || {};
                // The in node never emits its own flow's doings back into it.
                if (data.payload && data.payload.flow_id === node.z) return;
                const msg = { event: data, topic: event.event, entry_id: data.entry_id || null };
                if (needFacts && data.entry_id) {
                    try {
                        msg.entry = await client.facts(data.entry_id, { includeContent: Boolean(keyword) });
                    } catch (err) {
                        node.warn(`facts fetch failed for ${data.entry_id}: ${err.message}`);
                        if (keyword || minCvss !== null) return; // can't filter without facts
                    }
                }
                if (keyword && msg.entry) {
                    const text = `${msg.entry.title || ""} ${msg.entry.content_text || ""} ${msg.entry.summary || ""}`;
                    const hit = keywordIsRegex
                        ? new RegExp(keyword, "i").test(text)
                        : text.toLowerCase().includes(keyword.toLowerCase());
                    if (!hit) return;
                }
                if (minCvss !== null) {
                    const cves = (msg.entry && msg.entry.cves) || [];
                    if (!cves.some((c) => c.cvss !== null && Number(c.cvss) >= minCvss)) return;
                }
                msg.payload = msg.entry || data;
                node.send(msg);
            },
        });
        consumer.run();
        node.on("close", (done) => {
            consumer.stop();
            done();
        });
    }
    RED.nodes.registerType("intelfeed-in", IntelFeedInNode);

    // ── facts ─────────────────────────────────────────────────────────
    function IntelFeedFactsNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const ids = msg.entry_ids || (msg.payload && msg.payload.entry_ids);
                if (Array.isArray(ids) && ids.length) {
                    const batch = await client.factsBatch(ids, { includeContent: Boolean(config.includeContent) });
                    msg.entries = ids.map((id) => batch[String(id)]).filter(Boolean);
                    msg.payload = msg.entries;
                } else {
                    const id = msg.entry_id || (msg.payload && (msg.payload.entry_id || msg.payload.id));
                    if (!id) throw new Error("No entry_id on the message");
                    msg.entry = await client.facts(id, { includeContent: Boolean(config.includeContent) });
                    msg.entry_id = id;
                    msg.payload = msg.entry;
                }
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-facts", IntelFeedFactsNode);

    // ── entries: window query for digests ─────────────────────────────
    // Older flows saved sorts search_entries never accepted; map them.
    const ENTRY_SORTS = { newest: "newest", oldest: "oldest", relevance: "relevance", date_desc: "newest", priority: "newest" };
    function IntelFeedEntriesNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const parts = [];
                const query = render(config.query || "", msg).trim();
                if (query) parts.push(query);
                const hours = Number(config.sinceHours || 0);
                if (hours > 0) parts.push(`date:>${hours}h`);
                const result = await client.tool("search_entries", {
                    query: parts.join(" AND ") || "date:>24h",
                    limit: Number(config.limit || 50),
                    sort: ENTRY_SORTS[config.sort] || "newest",
                });
                const entries = (result && (result.results || result.entries)) || [];
                msg.entries = entries;
                msg.entry_ids = entries.map((e) => e.id).filter(Boolean);
                msg.payload = entries;
                node.status({ text: `${entries.length} entries` });
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-entries", IntelFeedEntriesNode);

    // ── filter: the 14 conditions ─────────────────────────────────────
    function IntelFeedFilterNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        let conditions = {};
        try {
            conditions = config.conditions ? JSON.parse(config.conditions) : {};
        } catch (err) {
            node.error("conditions is not valid JSON: " + err.message);
        }
        const needsContent = JSON.stringify(conditions).includes("content_contains");
        node.on("input", async (msg, send, done) => {
            try {
                let facts = msg.entry;
                if (!facts && (msg.entry_id || (msg.event && msg.event.entry_id))) {
                    facts = await client.facts(msg.entry_id || msg.event.entry_id, { includeContent: needsContent });
                    msg.entry = facts;
                }
                if (!facts) throw new Error("No entry facts on the message (wire an intelfeed facts node first)");
                const { matched, decided } = evaluate(conditions, facts);
                node.status({
                    fill: matched ? "green" : "grey",
                    shape: "dot",
                    text: `${matched ? "match" : "no match"}: ${decided}`,
                });
                send(matched ? [msg, null] : [null, msg]);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-filter", IntelFeedFilterNode);

    // ── entry: per-entry actions ──────────────────────────────────────
    const ENTRY_ACTIONS = {
        tag: (c, m, cfg) => c.tool("add_tag", { entry_id: m, tag_name: cfg.value }),
        untag: (c, m, cfg) => c.tool("remove_tag", { entry_id: m, tag_name: cfg.value }),
        priority: (c, m, cfg) => c.tool("add_tag", { entry_id: m, tag_name: `priority-${cfg.value || "high"}` }),
        read: (c, m) => c.tool("mark_entry_read", { entry_id: m }),
        star: (c, m) => c.tool("star_entry", { entry_id: m }),
        bookmark: (c, m) => c.tool("bookmark_entry", { entry_id: m }),
        hide: (c, m) => c.tool("bulk_entry_action", { entry_ids: [m], action: "hide" }),
        note: (c, m, cfg, msg) => c.tool("create_note", { entry_id: m, content: render(cfg.value, msg) }),
    };

    function IntelFeedEntryNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const entryId = msg.entry_id || (msg.entry && msg.entry.entry_id);
                if (!entryId) throw new Error("No entry_id on the message");
                const action = ENTRY_ACTIONS[config.action];
                if (!action) throw new Error(`Unknown entry action: ${config.action}`);
                msg.payload = await action(client, entryId, config, msg);
                node.status({ fill: "green", shape: "dot", text: config.action });
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-entry", IntelFeedEntryNode);

    // ── extract ───────────────────────────────────────────────────────
    const EXTRACT_TOOLS = {
        ttps: "extract_ttps",
        cves: "extract_cves",
        threat_actors: "extract_threat_actors",
        malware: "extract_malware",
        detection_rules: "extract_rules_from_entry",
    };

    function IntelFeedExtractNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const entryId = msg.entry_id || (msg.entry && msg.entry.entry_id);
                if (!entryId) throw new Error("No entry_id on the message");
                const tool = EXTRACT_TOOLS[config.kind];
                if (!tool) throw new Error(`Unknown extract kind: ${config.kind}`);
                msg.payload = await client.tool(tool, { entry_id: entryId });
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-extract", IntelFeedExtractNode);

    // ── ai: the model gateway ─────────────────────────────────────────
    function IntelFeedAiNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const body = {
                    task: config.task || msg.task,
                    variables: msg.variables || {},
                    fold_threads: config.foldThreads !== false,
                };
                if (!body.task) throw new Error("No prompt name (set the node's task, or msg.task)");
                if (Array.isArray(msg.entry_ids) && msg.entry_ids.length) body.entry_ids = msg.entry_ids;
                else if (msg.entry_id) body.entry_id = msg.entry_id;
                const run = await client.request("POST", "/api/ai/runs", { json: body });
                node.status({ fill: "blue", shape: "ring", text: `running ${body.task}` });
                const timeoutMs = Number(config.timeoutSeconds || 300) * 1000;
                const deadline = Date.now() + timeoutMs;
                let current = run;
                while (["queued", "running"].includes(current.status)) {
                    if (Date.now() > deadline) throw new Error(`AI run timed out after ${timeoutMs / 1000}s`);
                    await new Promise((r) => setTimeout(r, 2000));
                    current = await client.request("GET", `/api/ai/runs/${run.id}`);
                }
                if (current.status !== "completed") {
                    throw new Error(current.error || `AI run ${current.status}`);
                }
                msg.ai = current.result;
                msg.payload = current.result;
                node.status({ fill: "green", shape: "dot", text: "done" });
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-ai", IntelFeedAiNode);

    // ── collect: campaign / report / threat board ─────────────────────
    function IntelFeedCollectNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const entryId = msg.entry_id || (msg.entry && msg.entry.entry_id);
                if (!entryId) throw new Error("No entry_id on the message");
                if (config.action === "campaign") {
                    msg.payload = await client.tool("add_to_campaign", {
                        campaign_id: config.campaignId || msg.campaign_id,
                        entry_id: entryId,
                    });
                } else if (config.action === "intel_report") {
                    msg.payload = await client.tool("create_intel_report", {
                        title: render(config.title || "Automation report", msg),
                        template_type: config.template || "manual",
                        entry_ids: [entryId],
                    });
                } else if (config.action === "threat_board") {
                    msg.payload = await client.tool("track_entry_on_threat_board", { entry_id: entryId });
                } else {
                    throw new Error(`Unknown collect action: ${config.action}`);
                }
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-collect", IntelFeedCollectNode);

    // ── format: webhook bodies ────────────────────────────────────────
    function IntelFeedFormatNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        node.on("input", (msg, send, done) => {
            try {
                msg.payloads = buildPayloads({
                    platform: config.platform || "json",
                    title: render(config.title, msg) || msg.title || "",
                    link: render(config.link, msg) || msg.link || "",
                    message: config.message ? render(config.message, msg) : typeof msg.payload === "string" ? msg.payload : "",
                    username: config.username || "IntelFeed",
                    channel: config.channel || "",
                    entries: msg.entries || [],
                });
                msg.payload = msg.payloads[0] || null;
                node.status({ text: `${msg.payloads.length} message(s)` });
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-format", IntelFeedFormatNode);

    // ── webhook: POST through IntelFeed ───────────────────────────────
    function IntelFeedWebhookNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const url = (node.credentials && node.credentials.url) || msg.url;
                if (!url) throw new Error("No webhook URL (set it on the node)");
                const headers = {};
                if (node.credentials && node.credentials.headerName && node.credentials.headerValue) {
                    headers[node.credentials.headerName] = node.credentials.headerValue;
                }
                const bodies = Array.isArray(msg.payloads) && msg.payloads.length ? msg.payloads : [msg.payload];
                const results = [];
                for (let i = 0; i < bodies.length; i++) {
                    const key = msg.event && msg.event.id ? `${msg.event.id}:${node.id}:${i}` : undefined;
                    results.push(
                        await client.tool("send_webhook", {
                            url,
                            body: bodies[i] || {},
                            headers,
                            idempotency_key: key,
                        })
                    );
                }
                msg.payload = results.length === 1 ? results[0] : results;
                node.status({ fill: "green", shape: "dot", text: `sent ${results.length}` });
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-webhook", IntelFeedWebhookNode, {
        credentials: {
            url: { type: "text" },
            headerName: { type: "text" },
            headerValue: { type: "password" },
        },
    });

    // ── email ─────────────────────────────────────────────────────────
    function IntelFeedEmailNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const to = render(config.to, msg)
                    .split(",")
                    .map((s) => s.trim())
                    .filter(Boolean);
                const body = config.body ? render(config.body, msg) : String(msg.payload ?? "");
                const key = msg.event && msg.event.id ? `${msg.event.id}:${node.id}` : undefined;
                msg.payload = await client.tool("send_email", {
                    to,
                    subject: render(config.subject || "IntelFeed", msg),
                    body,
                    body_format: config.bodyFormat || "markdown",
                    attachment_file_id: msg.file_id || undefined,
                    idempotency_key: key,
                });
                node.status({ fill: "green", shape: "dot", text: `sent to ${to.length}` });
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-email", IntelFeedEmailNode);

    // ── file: store output in IntelFeed ───────────────────────────────
    function IntelFeedFileNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const filename = render(config.filename || "flow-output.txt", msg);
                const data =
                    Buffer.isBuffer(msg.payload) ? msg.payload : Buffer.from(
                        typeof msg.payload === "string" ? msg.payload : JSON.stringify(msg.payload ?? "", null, 2)
                    );
                const form = new FormData();
                form.append("file", new Blob([data]), filename);
                form.append("visibility", config.visibility || "owner");
                if (config.pinned) form.append("pinned", "true");
                const resp = await fetch(client.baseUrl + "/api/automation/files", {
                    method: "POST",
                    headers: {
                        Authorization: `Bearer ${client.token}`,
                        "X-IntelFeed-Flow": node.z,
                        "X-IntelFeed-Node": node.id,
                    },
                    body: form,
                    signal: AbortSignal.timeout(60000),
                });
                if (!resp.ok) throw new Error(`file upload failed: HTTP ${resp.status} ${await resp.text()}`);
                const stored = await resp.json();
                msg.file_id = stored.id;
                msg.download = `/api/automation/files/${stored.id}`;
                msg.payload = stored;
                node.status({ fill: "green", shape: "dot", text: stored.filename });
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-file", IntelFeedFileNode);

    // ── tool: any registry tool ───────────────────────────────────────
    function IntelFeedToolNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const name = config.tool || msg.tool;
                if (!name) throw new Error("No tool name");
                let args = {};
                if (config.args) args = JSON.parse(render(config.args, msg));
                // The per-parameter form (saved as {name: {t, v}}): msg
                // paths, literals and JSON, resolved per message.
                if (config.params) args = { ...args, ...resolveParams(config.params, msg) };
                if (msg.args && typeof msg.args === "object") args = { ...args, ...msg.args };
                msg.payload = await client.tool(name, args);
                node.status({ fill: "green", shape: "dot", text: name });
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-tool", IntelFeedToolNode);

    // ── api: any REST operation (credential routes refused) ──────────
    function IntelFeedApiNode(config) {
        RED.nodes.createNode(this, config);
        const node = this;
        const client = clientFor(node, RED.nodes.getNode(config.server));
        node.on("input", async (msg, send, done) => {
            try {
                const path = render(config.path || msg.path || "", msg);
                if (!path.startsWith("/api/")) throw new Error("Path must start with /api/");
                const method = (config.method || "GET").toUpperCase();
                let json;
                if (["POST", "PUT", "PATCH"].includes(method)) {
                    json = config.body ? JSON.parse(render(config.body, msg)) : msg.payload;
                }
                msg.payload = await client.request(method, path, { json });
                node.status({ fill: "green", shape: "dot", text: `${method} ${path.slice(0, 40)}` });
                send(msg);
                done();
            } catch (err) {
                fail(node, msg, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-api", IntelFeedApiNode);
};
