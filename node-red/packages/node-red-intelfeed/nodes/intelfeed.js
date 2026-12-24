/**
 * The IntelFeed nodes. The editor forms are in intelfeed.html. Every node
 * calls IntelFeed through lib/client.js with the container's one service
 * token, and sends the flow and node ids on each call so
 * automation_activity can attribute it.
 */

"use strict";

const { IntelFeedClient, whileHandling } = require("../lib/client");
const { StreamConsumer, isTransient } = require("../lib/stream");
const { evaluate } = require("../lib/conditions");
const { buildPayloads } = require("../lib/format");
const { resolveParams, buildApiRequest } = require("../lib/params");
const { render, renderJson } = require("../lib/template");
const { withDefaults } = require("../lib/defaults");
const { buildLinkRequest } = require("../lib/links");
const { runPython } = require("../lib/python");

const SEVERITY_FLOOR = { low: 0.1, medium: 4, high: 7, critical: 9 };
// How often the ai node asks whether its run has finished.
const AI_POLL_MS = 2000;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

module.exports = function (RED) {
    // Wraps the node's input handler in whileHandling and returns the
    // node's API client, so every call the handler makes carries the depth
    // of the event that started the message (loop protection, lib/client.js).
    // Call it before node.on("input", …).
    function clientWithEventDepth(node) {
        const on = node.on.bind(node);
        node.on = (name, handler) =>
            name === "input"
                ? on(name, (msg, send, done) => whileHandling(msg, () => handler(msg, send, done)))
                : on(name, handler);
        return new IntelFeedClient({ flowId: node.z, nodeId: node.id });
    }

    function fail(node, err, done) {
        node.status({ fill: "red", shape: "dot", text: String(err.message || err).slice(0, 60) });
        done(err instanceof Error ? err : new Error(String(err)));
    }

    // Starts the event stream for a node that begins a flow (the in and
    // webhook in nodes) and stops it when the node closes. The position in
    // the stream is kept in the node's file context, so it survives a
    // restart. An event caused by this flow's own call is not passed on, so
    // a flow cannot trigger itself. The result of a job the flow queued
    // (REPLY_EVENTS) is passed on: it is the answer the flow is waiting
    // for, and the event depth still stops a flow that queues a job on
    // every result. Returns false, with an error on the node, when the
    // catch-up minutes are not a number.
    const REPLY_EVENTS = new Set(["job.completed", "job.failed"]);
    function listen(node, client, { types, catchUpMinutes: rawCatchUp, onEvent }) {
        // Blank means no cap: replay everything since the stored position.
        const catchUpText = String(rawCatchUp).trim();
        const catchUpMinutes = catchUpText === "" ? null : Number(catchUpText);
        if (catchUpMinutes !== null && !(catchUpMinutes >= 0)) {
            node.error(`Catch up after downtime: "${catchUpText}" is not a number of minutes`);
            node.status({ fill: "red", shape: "dot", text: "invalid catch-up minutes" });
            return false;
        }
        const context = node.context();
        const cursorKey = "stream_cursor";
        const consumer = new StreamConsumer({
            client,
            types,
            catchUpMinutes,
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
            onReset: () =>
                node.warn("The stored position does not match the events IntelFeed holds. Continuing with what it has."),
            onSkipped: (count) =>
                node.warn(`Skipped ${count} event(s) from more than ${catchUpMinutes} minute(s) before the stream reconnected.`),
            onError: (err, event) => node.error(`event ${event.id || "(no id)"} skipped: ${err.message || err}`),
            onEvent: async (event) => {
                const data = event.data || {};
                if (data.caused_by_flow === node.z && !REPLY_EVENTS.has(event.event)) return;
                if (data.payload && data.payload.flow_id === node.z) return;
                await onEvent(event);
            },
        });
        consumer.run();
        // Wait for the event being handled to finish, so a redeploy does
        // not leave the old node sending or saving its position after the
        // new one has started. Not for longer than a few seconds.
        node.on("close", (done) => {
            let waited = false;
            const finish = () => {
                if (waited) return;
                waited = true;
                done();
            };
            const timer = setTimeout(finish, 5000);
            consumer.stop().then(
                () => { clearTimeout(timer); finish(); },
                () => { clearTimeout(timer); finish(); }
            );
        });
        return true;
    }

    // ── intelfeed in: one message per event ───────────────────────────
    function IntelFeedInNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-in", config);
        const node = this;
        const client = clientWithEventDepth(node);
        const types = String(config.types).split(",").map((s) => s.trim()).filter(Boolean);
        const keyword = config.keyword || "";
        const keywordIsRegex = Boolean(config.keywordIsRegex);
        // Compiled once: a pattern that does not compile is a config error
        // on the node, and the stream is not started.
        let keywordRegex = null;
        if (keyword && keywordIsRegex) {
            try {
                keywordRegex = new RegExp(keyword, "i");
            } catch (err) {
                node.error(`Keyword is not a valid regular expression: ${err.message}`);
                node.status({ fill: "red", shape: "dot", text: "invalid keyword regex" });
                return;
            }
        }
        const minCvss = config.severity ? SEVERITY_FLOOR[config.severity] : null;
        const attachFacts = Boolean(config.attachFacts);
        const needFacts = attachFacts || Boolean(keyword) || minCvss !== null;
        listen(node, client, {
            types,
            catchUpMinutes: config.catchUpMinutes,
            onEvent: async (event) => {
                const data = event.data || {};
                const msg = { event: data, topic: event.event, entry_id: data.entry_id || null };
                if (needFacts && data.entry_id) {
                    try {
                        msg.entry = await client.facts(data.entry_id, { includeContent: Boolean(keyword) });
                    } catch (err) {
                        // The API being away is retried by the stream; the
                        // event is not dropped for it.
                        if (isTransient(err)) throw err;
                        node.warn(`facts fetch failed for ${data.entry_id}: ${err.message}`);
                        if (keyword || minCvss !== null) return; // can't filter without facts
                    }
                }
                if (keyword && msg.entry) {
                    const text = `${msg.entry.title || ""} ${msg.entry.content_text || ""} ${msg.entry.summary || ""}`;
                    const hit = keywordRegex
                        ? keywordRegex.test(text)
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
    }
    RED.nodes.registerType("intelfeed-in", IntelFeedInNode);

    // ── intelfeed webhook in: one message per request to one inbound webhook ──
    function IntelFeedWebhookInNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-webhook-in", config);
        const node = this;
        const client = clientWithEventDepth(node);
        const webhookId = String(config.webhookId || "").trim();
        const webhookName = String(config.webhookName || "").trim().toLowerCase();
        if (!webhookId && !webhookName) {
            node.status({ fill: "yellow", shape: "ring", text: "no webhook picked" });
            return;
        }
        listen(node, client, {
            types: ["webhook.received"],
            catchUpMinutes: config.catchUpMinutes,
            onEvent: async (event) => {
                const data = event.data || {};
                const payload = data.payload || {};
                // The id decides when the form picked a webhook. A flow
                // built without one (a template) names the webhook instead.
                const mine = webhookId
                    ? String(payload.webhook_id || data.subject_id || "") === webhookId
                    : String(payload.name || "").toLowerCase() === webhookName;
                if (!mine) return;
                if (!payload.delivery_id) {
                    node.warn(`Event ${event.id || "(no id)"} names no delivery, so its request body cannot be read.`);
                    return;
                }
                let delivery;
                try {
                    delivery = await client.request("GET", `/api/automation/webhooks/deliveries/${encodeURIComponent(payload.delivery_id)}`);
                } catch (err) {
                    if (err.statusCode !== 404) throw err;
                    node.warn(`The request body of delivery ${payload.delivery_id} is no longer stored, so the request was skipped.`);
                    return;
                }
                node.send({
                    payload: delivery.body,
                    // Headers go under msg.webhook: an http request node sends msg.headers as its own.
                    webhook: {
                        id: payload.webhook_id || data.subject_id || null,
                        name: payload.name || delivery.name || "",
                        headers: delivery.headers || payload.headers || {},
                    },
                    content_type: delivery.content_type || payload.content_type || "",
                    delivery_id: payload.delivery_id,
                    event: data,
                    topic: event.event,
                });
            },
        });
    }
    RED.nodes.registerType("intelfeed-webhook-in", IntelFeedWebhookInNode);

    // ── event sample: the latest event of a type, for building a flow ──
    // The in node only sends what happens next, so a half-built flow cannot
    // be tried against a real payload until its trigger fires. This node
    // reads events that already happened and sends them in the same shape,
    // so the rest of the flow can be run on demand.
    const SAMPLE_MAX = 50;
    function IntelFeedEventSampleNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-event-sample", config);
        const node = this;
        const client = clientWithEventDepth(node);
        const types = String(config.types || "").split(",").map((s) => s.trim()).filter(Boolean);
        const attachFacts = Boolean(config.attachFacts);
        node.on("input", async (msg, send, done) => {
            try {
                const count = Math.min(SAMPLE_MAX, Math.max(1, Number(config.count) || 1));
                const query = new URLSearchParams({ limit: String(count) });
                if (types.length) query.set("types", types.join(","));
                const recent = await client.request("GET", `/api/events/recent?${query.toString()}`);
                const events = (Array.isArray(recent) ? recent : []).slice(0, count);
                if (!events.length) {
                    const of = types.length ? ` of ${types.join(", ")}`.slice(0, 40) : "";
                    node.status({ fill: "yellow", shape: "ring", text: `no events${of} yet` });
                    node.warn(
                        `IntelFeed holds no event${of} to sample. Events are kept for a limited time, ` +
                            "so a type that has not fired recently has nothing to send."
                    );
                    done();
                    return;
                }
                // Oldest first, so a sample arrives in the order the stream
                // would have sent it.
                for (const data of events.reverse()) {
                    const out = { ...msg, event: data, topic: data.type || "", entry_id: data.entry_id || null };
                    // Marks the message as a replay of an old event, so a
                    // flow can hold back a side effect while it is tried.
                    out.sample = true;
                    if (attachFacts && data.entry_id) {
                        try {
                            out.entry = await client.facts(data.entry_id);
                        } catch (err) {
                            node.warn(`facts fetch failed for ${data.entry_id}: ${err.message || err}`);
                        }
                    }
                    out.payload = out.entry || data;
                    send(out);
                }
                node.status({ fill: "green", shape: "dot", text: `${events.length} event(s) sent` });
                done();
            } catch (err) {
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-event-sample", IntelFeedEventSampleNode);

    // ── facts ─────────────────────────────────────────────────────────
    function IntelFeedFactsNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-facts", config);
        const node = this;
        const client = clientWithEventDepth(node);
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
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-facts", IntelFeedFactsNode);

    // ── entries: a search over the last N hours ───────────────────────
    const ENTRY_SORTS = ["newest", "oldest", "relevance"];
    function IntelFeedEntriesNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-entries", config);
        const node = this;
        const client = clientWithEventDepth(node);
        node.on("input", async (msg, send, done) => {
            try {
                const parts = [];
                const query = render(config.query || "", msg).trim();
                // In parentheses, so an OR in the query cannot escape the
                // time window: AND binds tighter than OR.
                if (query) parts.push(`(${query})`);
                const hours = Number(config.sinceHours || 0);
                if (hours > 0) parts.push(`date:>${hours}h`);
                const result = await client.tool("search_entries", {
                    query: parts.join(" AND ") || "date:>24h",
                    limit: Number(config.limit || 50),
                    sort: ENTRY_SORTS.includes(config.sort) ? config.sort : "newest",
                });
                const entries = (result && (result.results || result.entries)) || [];
                msg.entries = entries;
                msg.entry_ids = entries.map((e) => e.id).filter(Boolean);
                msg.payload = entries;
                node.status({ text: `${entries.length} entries` });
                send(msg);
                done();
            } catch (err) {
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-entries", IntelFeedEntriesNode);

    // ── filter ────────────────────────────────────────────────────────
    function IntelFeedFilterNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-filter", config);
        const node = this;
        const client = clientWithEventDepth(node);
        // Conditions that cannot be read are an error on every message.
        // Treating them as "no conditions" would match everything.
        let conditions = {};
        let conditionsError = null;
        try {
            conditions = config.conditions ? JSON.parse(config.conditions) : {};
            if (conditions === null || typeof conditions !== "object" || Array.isArray(conditions)) {
                throw new Error("expected an object");
            }
        } catch (err) {
            conditionsError = `Conditions are not valid JSON: ${err.message}`;
            node.error(conditionsError);
            node.status({ fill: "red", shape: "dot", text: "invalid conditions" });
        }
        const needsContent = JSON.stringify(conditions).includes("content_contains");
        node.on("input", async (msg, send, done) => {
            try {
                if (conditionsError) throw new Error(conditionsError);
                let facts = msg.entry;
                if (!facts && (msg.entry_id || (msg.event && msg.event.entry_id))) {
                    facts = await client.facts(msg.entry_id || msg.event.entry_id, { includeContent: needsContent });
                    msg.entry = facts;
                }
                // Facts attached without the article text (an in node with
                // no keyword, a facts node with "Include text" off) cannot
                // answer a content condition: fetch them again with it.
                if (facts && needsContent && facts.content_text === undefined) {
                    const entryId = facts.entry_id || msg.entry_id || (msg.event && msg.event.entry_id);
                    if (entryId) {
                        facts = await client.facts(entryId, { includeContent: true });
                        msg.entry = facts;
                    }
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
                fail(node, err, done);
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
        config = withDefaults("intelfeed-entry", config);
        const node = this;
        const client = clientWithEventDepth(node);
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
                fail(node, err, done);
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
        config = withDefaults("intelfeed-extract", config);
        const node = this;
        const client = clientWithEventDepth(node);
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
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-extract", IntelFeedExtractNode);

    // ── intelfeed ai: run a saved prompt ──────────────────────────────
    function IntelFeedAiNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-ai", config);
        const node = this;
        const client = clientWithEventDepth(node);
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
                const timeoutMs = Number(config.timeoutSeconds || 300) * 1000;
                const deadline = Date.now() + timeoutMs;
                const timedOut = () => new Error(`AI run timed out after ${timeoutMs / 1000}s`);
                // IntelFeed answers 429 when the AI rate limit is reached.
                // The node waits as long as the answer says (Retry-After),
                // or 2s doubling to 30s, and asks again until the timeout.
                const patiently = async (call) => {
                    let backoffMs = AI_POLL_MS;
                    for (;;) {
                        try {
                            return await call();
                        } catch (err) {
                            if (err.statusCode !== 429) throw err;
                            const waitMs = err.retryAfterMs ?? backoffMs;
                            if (Date.now() + waitMs > deadline) throw timedOut();
                            node.status({ fill: "yellow", shape: "ring", text: "rate limited, waiting" });
                            await sleep(waitMs);
                            backoffMs = Math.min(backoffMs * 2, 30000);
                        }
                    }
                };
                const run = await patiently(() => client.request("POST", "/api/ai/runs", { json: body }));
                node.status({ fill: "blue", shape: "ring", text: `running ${body.task}` });
                let current = run;
                while (["queued", "running"].includes(current.status)) {
                    if (Date.now() > deadline) throw timedOut();
                    await sleep(AI_POLL_MS);
                    current = await patiently(() => client.request("GET", `/api/ai/runs/${run.id}`));
                    node.status({ fill: "blue", shape: "ring", text: `running ${body.task}` });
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
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-ai", IntelFeedAiNode);

    // ── intelfeed collect: Threats board, campaign or intel report ────
    function IntelFeedCollectNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-collect", config);
        const node = this;
        const client = clientWithEventDepth(node);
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
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-collect", IntelFeedCollectNode);

    // ── intelfeed format: message bodies for the webhook out node ─────
    function IntelFeedFormatNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-format", config);
        const node = this;
        node.on("input", (msg, send, done) => {
            try {
                msg.payloads = buildPayloads({
                    platform: config.platform,
                    title: render(config.title, msg) || msg.title || "",
                    link: render(config.link, msg) || msg.link || "",
                    message: config.message ? render(config.message, msg) : typeof msg.payload === "string" ? msg.payload : "",
                    username: config.username,
                    channel: config.channel || "",
                    entries: msg.entries || [],
                });
                msg.payload = msg.payloads[0] || null;
                node.status({ text: `${msg.payloads.length} message(s)` });
                send(msg);
                done();
            } catch (err) {
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-format", IntelFeedFormatNode);

    // ── intelfeed webhook out: POST through IntelFeed ─────────────────
    function IntelFeedWebhookNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-webhook", config);
        const node = this;
        const client = clientWithEventDepth(node);
        // The key IntelFeed uses to refuse a second send. Once per event: a
        // replayed event is not sent again. Once per article: several
        // events about one article (two signals, two people watching the
        // same entity) send one message, for the 24 hours a key is kept.
        const sendKey = (msg, i) => {
            const event = msg.event || {};
            const entryId = msg.entry_id || event.entry_id;
            if (config.oncePer === "article" && entryId) return `entry:${entryId}:${node.id}:${i}`;
            return event.id ? `${event.id}:${node.id}:${i}` : undefined;
        };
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
                    const key = sendKey(msg, i);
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
                fail(node, err, done);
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
        config = withDefaults("intelfeed-email", config);
        const node = this;
        const client = clientWithEventDepth(node);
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
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-email", IntelFeedEmailNode);

    // ── file: store output in IntelFeed ───────────────────────────────
    function IntelFeedFileNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-file", config);
        const node = this;
        const client = clientWithEventDepth(node);
        node.on("input", async (msg, send, done) => {
            try {
                const filename = render(config.filename, msg);
                const data =
                    Buffer.isBuffer(msg.payload) ? msg.payload : Buffer.from(
                        typeof msg.payload === "string" ? msg.payload : JSON.stringify(msg.payload ?? "", null, 2)
                    );
                const form = new FormData();
                form.append("file", new Blob([data]), filename);
                form.append("visibility", config.visibility);
                if (config.pinned) form.append("pinned", "true");
                if (config.publicLink) {
                    form.append("public_link", config.publicLink);
                    if (String(config.publicLinkDays || "").trim() !== "") {
                        form.append("public_link_days", String(config.publicLinkDays).trim());
                    }
                }
                const resp = await fetch(client.baseUrl + "/api/automation/files", {
                    method: "POST",
                    // No Content-Type: fetch writes the multipart boundary.
                    headers: client.headers({}, { json: false }),
                    body: form,
                    signal: AbortSignal.timeout(60000),
                });
                if (!resp.ok) throw new Error(`file upload failed: HTTP ${resp.status} ${await resp.text()}`);
                const stored = await resp.json();
                msg.file_id = stored.id;
                msg.download = `/api/automation/files/${stored.id}`;
                const link = (stored.links || [])[0];
                if (link) msg.publicUrl = link.url;
                msg.payload = stored;
                node.status({ fill: "green", shape: "dot", text: stored.filename });
                send(msg);
                done();
            } catch (err) {
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-file", IntelFeedFileNode);

    // ── link: public file links ───────────────────────────────────────
    function IntelFeedLinkNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-link", config);
        const node = this;
        const client = clientWithEventDepth(node);
        node.on("input", async (msg, send, done) => {
            try {
                // A slot link serves the newest file of the file node picked
                // in the form; its flow is wherever that node lives now.
                let slot;
                if (config.target === "slot" && config.slotNode) {
                    const fileNode = RED.nodes.getNode(config.slotNode);
                    slot = { flowId: fileNode ? fileNode.z : null, nodeId: config.slotNode };
                }
                const req = buildLinkRequest(config, msg, slot);
                const out = await client.request(req.method, req.path, { json: req.json });
                const action = config.action || "create";
                if (action === "create") {
                    msg.link_id = out.id;
                    msg.publicUrl = out.url;
                    node.status({ fill: "green", shape: "dot", text: "link created" });
                } else if (action === "list") {
                    node.status({ fill: "green", shape: "dot", text: `${(out || []).length} links` });
                } else if (action === "revoke") {
                    node.status({ fill: "grey", shape: "dot", text: "revoked" });
                } else {
                    node.status({ fill: "grey", shape: "dot", text: `revoked ${out && out.revoked}` });
                }
                msg.payload = out;
                send(msg);
                done();
            } catch (err) {
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-link", IntelFeedLinkNode);

    // ── tool: any registry tool ───────────────────────────────────────
    function IntelFeedToolNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-tool", config);
        const node = this;
        const client = clientWithEventDepth(node);
        node.on("input", async (msg, send, done) => {
            try {
                const name = config.tool || msg.tool;
                if (!name) throw new Error("No tool name");
                let args = {};
                // Three sources, later ones winning: the node's args JSON
                // ({{…}} filled from the message), the form's parameters
                // (saved as {name: {t, v}}), then msg.args.
                if (config.args) args = renderJson(config.args, msg);
                if (args === null || typeof args !== "object" || Array.isArray(args)) {
                    throw new Error("Args must be a JSON object");
                }
                if (config.params) args = { ...args, ...resolveParams(config.params, msg) };
                if (msg.args && typeof msg.args === "object") args = { ...args, ...msg.args };
                msg.payload = await client.tool(name, args);
                node.status({ fill: "green", shape: "dot", text: name });
                send(msg);
                done();
            } catch (err) {
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-tool", IntelFeedToolNode);

    // ── api: any REST operation (lib/client.js refuses credential routes) ──
    function IntelFeedApiNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-api", config);
        const node = this;
        const client = clientWithEventDepth(node);
        node.on("input", async (msg, send, done) => {
            try {
                // Values put into the node's path are URL-encoded, so they
                // fill one segment or one query value and nothing more.
                const template = config.path ? render(config.path, msg, encodeURIComponent) : String(msg.path || "");
                if (!template.startsWith("/api/")) throw new Error("Path must start with /api/");
                const method = String(config.method).toUpperCase();
                const baseBody = config.body ? renderJson(config.body, msg) : undefined;
                const { path, body } = buildApiRequest(template, config.params, msg, baseBody);
                const json = ["POST", "PUT", "PATCH"].includes(method) ? body : undefined;
                msg.payload = await client.request(method, path, { json });
                node.status({ fill: "green", shape: "dot", text: `${method} ${path.slice(0, 40)}` });
                send(msg);
                done();
            } catch (err) {
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-api", IntelFeedApiNode);

    // ── python: run Python code on the message (lib/python.js) ───────
    function IntelFeedPythonNode(config) {
        RED.nodes.createNode(this, config);
        config = withDefaults("intelfeed-python", config);
        const node = this;
        const timeoutSeconds = Number(config.timeoutSeconds) > 0 ? Number(config.timeoutSeconds) : 30;
        node.on("input", async (msg, send, done) => {
            const started = Date.now();
            node.status({ fill: "blue", shape: "ring", text: "running" });
            try {
                const result = await runPython({ code: config.code, msg, timeoutMs: timeoutSeconds * 1000 });
                // print() output shows in the Debug sidebar, like node.warn
                // in a function node.
                if (result.logs.trim()) node.warn(result.logs.trimEnd());
                const ms = Date.now() - started;
                if (result.msg) {
                    node.status({ fill: "green", shape: "dot", text: `done in ${ms} ms` });
                    send(result.msg);
                } else {
                    node.status({ fill: "grey", shape: "ring", text: `returned None (${ms} ms)` });
                }
                done();
            } catch (err) {
                if (err.logs && err.logs.trim()) node.warn(err.logs.trimEnd());
                if (err.traceback) node.log(err.traceback);
                fail(node, err, done);
            }
        });
    }
    RED.nodes.registerType("intelfeed-python", IntelFeedPythonNode);
};
