"use strict";

// Loads nodes/intelfeed.js against a stub of the Node-RED runtime API, so a
// missing import or a constructor that throws fails here and not on deploy.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const NODE_TYPES = [
    "intelfeed-ai",
    "intelfeed-api",
    "intelfeed-collect",
    "intelfeed-email",
    "intelfeed-entries",
    "intelfeed-entry",
    "intelfeed-event-sample",
    "intelfeed-extract",
    "intelfeed-facts",
    "intelfeed-file",
    "intelfeed-filter",
    "intelfeed-format",
    "intelfeed-in",
    "intelfeed-link",
    "intelfeed-python",
    "intelfeed-tool",
    "intelfeed-webhook",
    "intelfeed-webhook-in",
];

function stubRED() {
    const types = {};
    return {
        types,
        nodes: {
            createNode(node, config) {
                node.id = config.id || "node1";
                node.z = config.z || "tab1";
                node.handlers = {};
                node.statuses = [];
                node.errors = [];
                node.on = (event, fn) => {
                    node.handlers[event] = fn;
                };
                node.status = (s) => node.statuses.push(s);
                node.error = (e) => node.errors.push(String(e));
                node.warnings = [];
                node.warn = (w) => node.warnings.push(String(w));
                node.send = () => {};
                node.context = () => ({
                    get: (_key, _store, cb) => cb(null, undefined),
                    set: (_key, _value, _store, cb) => cb(null),
                });
            },
            registerType(name, ctor) {
                types[name] = ctor;
            },
        },
    };
}

function load() {
    const RED = stubRED();
    require("../nodes/intelfeed.js")(RED);
    return RED.types;
}

// Replaces fetch for one test; returns the calls it saw.
function stubFetch(t, respond) {
    const calls = [];
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
        calls.push({ url: String(url), init });
        return respond(url, init);
    };
    t.after(() => {
        globalThis.fetch = realFetch;
    });
    return calls;
}

function run(node, msg) {
    return new Promise((resolve, reject) => {
        let sent = null;
        node.handlers.input(
            msg,
            (m) => {
                sent = m;
            },
            (err) => (err ? reject(err) : resolve(sent))
        );
    });
}

test("registers every node type", () => {
    assert.deepEqual(Object.keys(load()).sort(), NODE_TYPES);
});

test("the editor forms register the same node types", () => {
    const html = fs.readFileSync(path.join(__dirname, "..", "nodes", "intelfeed.html"), "utf8");
    const forms = [...html.matchAll(/\breg\("([^"]+)"/g)].map((m) => m[1]).sort();
    assert.deepEqual(forms, NODE_TYPES);
    for (const type of NODE_TYPES) {
        assert.ok(html.includes(`data-template-name="${type}"`), `${type} has a form`);
        assert.ok(html.includes(`data-help-name="${type}"`), `${type} has help`);
    }
});

test("every node constructs with an empty config", (t) => {
    stubFetch(t, () => Promise.reject(new Error("offline")));
    const types = load();
    for (const type of NODE_TYPES) {
        const node = new types[type]({});
        if (node.handlers.close) node.handlers.close(() => {});
        assert.deepEqual(node.errors, [], type);
    }
});

test("tool node merges args JSON, form parameters and msg.args", async (t) => {
    const calls = stubFetch(t, async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ result: JSON.stringify({ done: true }) }),
    }));
    const node = new (load()["intelfeed-tool"])({
        id: "n1",
        z: "t1",
        tool: "add_tag",
        args: '{"tag_name": "{{topic}}", "limit": 1}',
        params: { entry_id: { t: "msg", v: "entry_id" }, limit: { t: "num", v: "5" } },
    });
    const out = await run(node, { topic: "kev", entry_id: "e1", args: { extra: true } });

    assert.equal(calls.length, 1);
    assert.match(calls[0].url, /\/api\/tools\/execute\?strict=1$/);
    assert.equal(calls[0].init.headers["X-IntelFeed-Flow"], "t1");
    assert.deepEqual(JSON.parse(calls[0].init.body), {
        tool_name: "add_tag",
        args: { tag_name: "kev", limit: 5, entry_id: "e1", extra: true },
    });
    assert.deepEqual(out.payload, { done: true });
});

test("tool node reports a failed call as a node error", async (t) => {
    stubFetch(t, async () => ({ ok: false, status: 400, text: async () => '{"detail": "bad tool"}' }));
    const node = new (load()["intelfeed-tool"])({ tool: "nope" });
    await assert.rejects(() => run(node, {}), /bad tool/);
    assert.equal(node.statuses.at(-1).fill, "red");
});

test("in node with an invalid keyword regex reports it and does not connect", (t) => {
    const calls = stubFetch(t, () => Promise.reject(new Error("offline")));
    const node = new (load()["intelfeed-in"])({ keyword: "(unclosed", keywordIsRegex: true });
    assert.equal(node.errors.length, 1);
    assert.match(node.errors[0], /not a valid regular expression/);
    assert.equal(node.statuses.at(-1).fill, "red");
    assert.equal(calls.length, 0);
});

test("api node refuses credential routes", async (t) => {
    const calls = stubFetch(t, async () => ({ ok: true, status: 200, text: async () => "{}" }));
    const node = new (load()["intelfeed-api"])({ method: "POST", path: "/api/./auth/login", body: "{}" });
    await assert.rejects(() => run(node, {}), /Refused/);
    assert.equal(calls.length, 0);
});

test("link node reports a failed call as a node error", async (t) => {
    stubFetch(t, async () => ({ ok: false, status: 403, text: async () => '{"detail": "links are off"}' }));
    const node = new (load()["intelfeed-link"])({ action: "revoke-all" });
    await assert.rejects(() => run(node, {}), /links are off/);
    assert.equal(node.statuses.at(-1).fill, "red");
});

test("link node reports a bad config as a node error", async (t) => {
    const calls = stubFetch(t, async () => ({ ok: true, status: 200, text: async () => "{}" }));
    const node = new (load()["intelfeed-link"])({ action: "create", target: "file" });
    await assert.rejects(() => run(node, {}), /File id/);
    assert.equal(calls.length, 0);
});

test("a failing call is a node error on every node type that takes input", async (t) => {
    stubFetch(t, async () => ({ ok: false, status: 500, text: async () => '{"detail": "down"}' }));
    const types = load();
    // The in and webhook in nodes take no input; format and python call nothing.
    const callers = NODE_TYPES.filter(
        (n) => !["intelfeed-in", "intelfeed-webhook-in", "intelfeed-format", "intelfeed-python"].includes(n)
    );
    for (const type of callers) {
        const node = new types[type]({ tool: "x", task: "x", path: "/api/x", to: "a@example.com" });
        node.credentials = { url: "https://example.com/hook" };
        await assert.rejects(
            () => run(node, { entry_id: "e1", file_id: "00000000-0000-0000-0000-000000000000", payload: "p" }),
            Error,
            type
        );
        assert.equal(node.statuses.at(-1).fill, "red", type);
    }
});

test("tool node: a hostile value cannot add or change arguments", async (t) => {
    const calls = stubFetch(t, async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ result: "{}" }) }));
    const node = new (load()["intelfeed-tool"])({ tool: "create_note", args: '{"content": "{{entry.title}}", "pinned": false}' });
    const title = 'x", "pinned": true, "entry_id": "other';
    await run(node, { entry: { title } });
    assert.deepEqual(JSON.parse(calls[0].init.body).args, { content: title, pinned: false });
});

test("api node: a hostile value cannot change the body or the path", async (t) => {
    const calls = stubFetch(t, async () => ({ ok: true, status: 200, text: async () => "{}" }));
    const node = new (load()["intelfeed-api"])({
        method: "POST",
        path: "/api/entries/{{entry_id}}/notes",
        body: '{"content": "{{entry.title}}"}',
    });
    const title = 'x", "is_admin": true, "y": "';
    await run(node, { entry_id: "../admin/users?x=", entry: { title } });
    assert.match(calls[0].url, /\/api\/entries\/\.\.%2Fadmin%2Fusers%3Fx%3D\/notes$/);
    assert.deepEqual(JSON.parse(calls[0].init.body), { content: title });
});

test("api node builds the path, query string and body from the form's parameters", async (t) => {
    const calls = stubFetch(t, async () => ({ ok: true, status: 200, text: async () => "{}" }));
    const node = new (load()["intelfeed-api"])({
        method: "POST",
        path: "/api/entries/{entry_id}/notes",
        params: {
            path: { entry_id: { t: "msg", v: "entry_id" } },
            query: { notify: { t: "bool", v: "true" } },
            body: { content: { t: "msg", v: "entry.title" }, pinned: { t: "bool", v: "false" } },
        },
    });
    const title = 'x", "is_admin": true, "y": "';
    await run(node, { entry_id: "e 1", entry: { title }, payload: "not sent" });
    assert.match(calls[0].url, /\/api\/entries\/e%201\/notes\?notify=true$/);
    assert.deepEqual(JSON.parse(calls[0].init.body), { content: title, pinned: false });
});

test("api node sends no body on a GET", async (t) => {
    const calls = stubFetch(t, async () => ({ ok: true, status: 200, text: async () => "{}" }));
    const node = new (load()["intelfeed-api"])({ path: "/api/entries", params: { query: { limit: { t: "num", v: "5" } } } });
    await run(node, { payload: { ignored: true } });
    assert.match(calls[0].url, /\/api\/entries\?limit=5$/);
    assert.equal(calls[0].init.body, undefined);
});

test("file node sends the flow, the node and the event depth", async (t) => {
    const calls = stubFetch(t, async () => ({ ok: true, status: 200, json: async () => ({ id: "f1", filename: "flow-output.txt" }) }));
    const node = new (load()["intelfeed-file"])({ id: "n9", z: "t9" });
    const out = await run(node, { payload: "text", event: { depth: 2 } });
    const headers = calls[0].init.headers;
    assert.equal(headers["X-IntelFeed-Flow"], "t9");
    assert.equal(headers["X-IntelFeed-Node"], "n9");
    assert.equal(headers["X-IntelFeed-Event-Depth"], "2");
    assert.equal(headers["Content-Type"], undefined);
    assert.equal(out.file_id, "f1");
});

test("api and link nodes send the event depth", async (t) => {
    const calls = stubFetch(t, async () => ({ ok: true, status: 200, text: async () => "[]" }));
    const types = load();
    await run(new types["intelfeed-api"]({ path: "/api/feeds" }), { event: { depth: 4 } });
    await run(new types["intelfeed-link"]({ action: "list" }), { event: { depth: 4 } });
    for (const call of calls) {
        assert.equal(call.init.headers["X-IntelFeed-Event-Depth"], "4");
        assert.equal(call.init.headers["X-IntelFeed-Flow"], "tab1");
    }
});

test("filter node with unreadable conditions fails every message instead of matching", async (t) => {
    stubFetch(t, () => Promise.reject(new Error("offline")));
    for (const conditions of ["{not json", "[]", '"text"']) {
        const node = new (load()["intelfeed-filter"])({ conditions });
        assert.equal(node.errors.length, 1, conditions);
        assert.equal(node.statuses.at(-1).fill, "red");
        await assert.rejects(() => run(node, { entry: { title: "t" } }), /Conditions are not valid JSON/);
    }
});

test("in node refuses catch-up minutes that are not a number", (t) => {
    const calls = stubFetch(t, () => Promise.reject(new Error("offline")));
    const node = new (load()["intelfeed-in"])({ catchUpMinutes: "soon" });
    assert.match(node.errors[0], /Catch up after downtime/);
    assert.equal(calls.length, 0);
});

// The values the editor gives a new node, read from each reg("type", {defaults}) block.
function editorDefaults(type) {
    const html = fs.readFileSync(path.join(__dirname, "..", "nodes", "intelfeed.html"), "utf8");
    const start = html.indexOf(`reg("${type}"`);
    const next = html.indexOf('reg("', start + 1);
    const block = html.slice(start, next === -1 ? html.indexOf("</script>", start) : next);
    const out = {};
    for (const [, key, value] of block.matchAll(/[{,]\s*(\w+): \{ value: ("[^"]*"|-?\d+|true|false|null)/g)) out[key] = JSON.parse(value);
    return out;
}

test("a field the flow leaves out is what the editor would have set", () => {
    const { DEFAULTS } = require("../lib/defaults");
    for (const [type, fields] of Object.entries(DEFAULTS)) {
        const editor = editorDefaults(type);
        for (const [key, value] of Object.entries(fields)) {
            assert.deepEqual(editor[key], value, `${type}.${key}: the editor form and lib/defaults.js differ`);
        }
    }
});

// The event sample node sends one message per event, so collect them all.
function runCollecting(node, msg) {
    return new Promise((resolve, reject) => {
        const sent = [];
        node.handlers.input(
            msg,
            (m) => sent.push(m),
            (err) => (err ? reject(err) : resolve(sent))
        );
    });
}

test("event sample node sends past events in the in node's shape", async (t) => {
    // Newest first, as /api/events/recent returns them.
    const events = [
        { id: 9, type: "cve.poc_published", entry_id: null, subject_id: "CVE-2026-1", payload: { count: 2 } },
        { id: 8, type: "cve.poc_published", entry_id: null, subject_id: "CVE-2026-0", payload: { count: 1 } },
    ];
    const calls = stubFetch(t, async () => ({ ok: true, status: 200, text: async () => JSON.stringify(events) }));
    const node = new (load()["intelfeed-event-sample"])({ types: "cve.poc_published", count: 2, attachFacts: false });
    const sent = await runCollecting(node, {});

    assert.match(calls[0].url, /\/api\/events\/recent\?limit=2&types=cve\.poc_published$/);
    // Oldest first out of the node, the order the stream would have used.
    assert.deepEqual(
        sent.map((m) => m.event.id),
        [8, 9]
    );
    assert.equal(sent[0].topic, "cve.poc_published");
    assert.equal(sent[0].entry_id, null);
    assert.equal(sent[0].payload, sent[0].event);
    // Marks a replay, so a flow can hold back a side effect while tried.
    assert.equal(sent[0].sample, true);
});

test("event sample node warns and sends nothing when the type has not fired", async (t) => {
    stubFetch(t, async () => ({ ok: true, status: 200, text: async () => "[]" }));
    const node = new (load()["intelfeed-event-sample"])({ types: "thread.peaked" });
    assert.deepEqual(await runCollecting(node, {}), []);
    assert.match(node.warnings[0], /no event of thread\.peaked/);
    assert.equal(node.statuses.at(-1).fill, "yellow");
});

test("an in node built without its optional fields listens for the editor's default event type", async (t) => {
    const calls = stubFetch(t, () => Promise.reject(new Error("offline")));
    const node = new (load()["intelfeed-in"])({});
    await new Promise((r) => setImmediate(r));
    node.handlers.close(() => {});
    assert.match(calls[0].url, /types=entry\.pipeline_completed/);
});

test("format node built without a platform formats for Slack, like the editor's default", async () => {
    const node = new (load()["intelfeed-format"])({ message: "hello" });
    const out = await run(node, {});
    assert.ok(out.payload.blocks || out.payload.text, "a Slack body");
});

test("filter node fetches the article text when a content condition has facts without it", async (t) => {
    const calls = stubFetch(t, async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ entry_id: "e1", title: "Quarterly update", content_text: "a press release about a product" }),
    }));
    const conditions = JSON.stringify({ type: "content_contains", config: { pattern: "press release" } });
    const node = new (load()["intelfeed-filter"])({ conditions, outputs: 2 });
    // The facts as the API returns them: entry_id, no id.
    const out = await run(node, { entry: { entry_id: "e1", title: "Quarterly update", summary: "" } });
    assert.equal(calls.length, 1);
    assert.match(calls[0].url, /\/entries\/e1\/facts\?include_content=true$/);
    assert.equal(out[0].entry.content_text, "a press release about a product", "matched on the fetched text");

    // Facts with no entry_id of their own: the id comes from the message, then the event.
    calls.length = 0;
    await run(node, { entry_id: "e2", entry: { title: "Quarterly update" } });
    await run(node, { event: { entry_id: "e3" }, entry: { title: "Quarterly update" } });
    assert.match(calls[0].url, /\/entries\/e2\/facts\?/);
    assert.match(calls[1].url, /\/entries\/e3\/facts\?/);

    // Facts that already carry the text, and conditions that do not read it, fetch nothing.
    calls.length = 0;
    await run(node, { entry: { entry_id: "e1", title: "press release", content_text: "" } });
    const other = new (load()["intelfeed-filter"])({ conditions: '{"type":"is_starred"}', outputs: 2 });
    await run(other, { entry: { entry_id: "e1", is_starred: true } });
    assert.equal(calls.length, 0);
});

test("entries node keeps an OR query inside the time window", async (t) => {
    const calls = stubFetch(t, async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ result: JSON.stringify({ results: [] }) }),
    }));
    await run(new (load()["intelfeed-entries"])({ query: "patch OR advisory", sinceHours: 720 }), {});
    assert.equal(JSON.parse(calls[0].init.body).args.query, "(patch OR advisory) AND date:>720h");
});

// ── webhook in ────────────────────────────────────────────────────────

const sseFrame = (id, payload, extra = {}) =>
    `id: ${id}\r\nevent: webhook.received\r\ndata: ${JSON.stringify({
        id,
        type: "webhook.received",
        subject_type: "webhook",
        subject_id: payload.webhook_id,
        occurred_at: new Date().toISOString(),
        payload,
        ...extra,
    })}\r\n\r\n`;

// Runs a webhook in node against a stream that yields the given frames
// once, and a deliveries route answered by `delivery`. Returns what the
// node sent, its warnings and the calls it made.
async function runWebhookIn(t, config, frames, delivery) {
    let streamed = false;
    const calls = stubFetch(t, async (url) => {
        if (String(url).includes("/api/events/stream")) {
            if (streamed) return new Promise(() => {}); // the reconnect stays open and idle
            streamed = true;
            return {
                ok: true,
                status: 200,
                body: (async function* () {
                    for (const f of frames) yield Buffer.from(f);
                })(),
            };
        }
        return delivery(String(url));
    });
    const node = new (load()["intelfeed-webhook-in"])({ id: "n1", z: "t1", ...config });
    const sent = [];
    node.send = (m) => sent.push(m);
    // The frames are handled, the stream ends, and the node waits to reconnect.
    for (let i = 0; i < 200 && !node.statuses.some((s) => String(s.text).startsWith("disconnected")); i++) {
        await new Promise((r) => setImmediate(r));
    }
    node.handlers.close(() => {});
    return { node, sent, calls };
}

const jsonResponse = (status, body) => ({ ok: status < 400, status, text: async () => JSON.stringify(body) });

test("webhook in node sends the stored request body of its own webhook only", async (t) => {
    const delivery = {
        id: "d1",
        webhook_id: "w1",
        name: "slack-rfi",
        content_type: "application/json",
        size: 17,
        headers: { "user-agent": "curl" },
        body: { text: "akira" },
    };
    const { sent, calls } = await runWebhookIn(
        t,
        { webhookId: "w1", webhookName: "slack-rfi" },
        [
            sseFrame(5, { webhook_id: "other", name: "github", delivery_id: "d0", content_type: "application/json", size: 2, headers: {} }),
            sseFrame(6, { webhook_id: "w1", name: "slack-rfi", delivery_id: "d1", content_type: "application/json", size: 17, headers: {} }),
        ],
        () => jsonResponse(200, delivery)
    );
    assert.match(calls[0].url, /\/api\/events\/stream\?types=webhook\.received$/);
    const fetched = calls.filter((c) => c.url.includes("/deliveries/"));
    assert.equal(fetched.length, 1, "only the picked webhook's delivery is fetched");
    assert.match(fetched[0].url, /\/api\/automation\/webhooks\/deliveries\/d1$/);
    assert.equal(fetched[0].init.headers["X-IntelFeed-Flow"], "t1");
    assert.equal(sent.length, 1);
    assert.deepEqual(sent[0].payload, { text: "akira" });
    assert.deepEqual(sent[0].webhook, { id: "w1", name: "slack-rfi", headers: { "user-agent": "curl" } });
    assert.equal(sent[0].headers, undefined, "msg.headers stays unset for a following http request node");
    assert.equal(sent[0].content_type, "application/json");
    assert.equal(sent[0].delivery_id, "d1");
    assert.equal(sent[0].topic, "webhook.received");
    assert.equal(sent[0].event.id, 6);
});

test("webhook in node with a name and no id listens for the webhook of that name", async (t) => {
    const { sent } = await runWebhookIn(
        t,
        { webhookName: "Slack-RFI" },
        [
            sseFrame(1, { webhook_id: "w9", name: "slack-rfi", delivery_id: "d9", headers: {} }),
            sseFrame(2, { webhook_id: "w8", name: "github", delivery_id: "d8", headers: {} }),
        ],
        () => jsonResponse(200, { id: "d9", name: "slack-rfi", headers: {}, content_type: "text/plain", body: { text: "hi" } })
    );
    assert.equal(sent.length, 1);
    assert.deepEqual(sent[0].webhook, { id: "w9", name: "slack-rfi", headers: {} });
});

test("webhook in node skips a delivery that is no longer stored, with a warning", async (t) => {
    const { node, sent } = await runWebhookIn(
        t,
        { webhookId: "w1" },
        [sseFrame(1, { webhook_id: "w1", name: "a", delivery_id: "gone", headers: {} })],
        () => jsonResponse(404, { error: { message: "Not found" } })
    );
    assert.equal(sent.length, 0);
    assert.equal(node.errors.length, 0);
    assert.match(node.warnings.join("\n"), /delivery gone is no longer stored/);
});

test("webhook in node with no webhook picked does not connect", (t) => {
    const calls = stubFetch(t, () => Promise.reject(new Error("offline")));
    const node = new (load()["intelfeed-webhook-in"])({});
    assert.equal(calls.length, 0);
    assert.equal(node.errors.length, 0);
    assert.equal(node.statuses.at(-1).text, "no webhook picked");
});

test("the webhook out node keeps its type id and both webhook nodes say which way they go", () => {
    const html = fs.readFileSync(path.join(__dirname, "..", "nodes", "intelfeed.html"), "utf8");
    assert.match(html, /reg\("intelfeed-webhook", \{[^]*?paletteLabel: "intelfeed webhook out"/);
    assert.match(html, /reg\("intelfeed-webhook-in", \{[^]*?paletteLabel: "intelfeed webhook in"/);
});

// ── ai: rate limit ────────────────────────────────────────────────────

test("ai node waits out a 429 on the run request and on the status check", async (t) => {
    const limited = () => ({
        ok: false,
        status: 429,
        headers: { get: (name) => (name === "retry-after" ? "0" : null) },
        text: async () => '{"error": {"message": "Rate limit exceeded"}}',
    });
    const answers = [
        limited(),
        jsonResponse(200, { id: "r1", status: "queued" }),
        limited(),
        jsonResponse(200, { id: "r1", status: "completed", result: { summary: "done" } }),
    ];
    const calls = stubFetch(t, async () => answers.shift());
    const node = new (load()["intelfeed-ai"])({ task: "summarize", timeoutSeconds: 30 });
    const out = await run(node, { entry_id: "e1" });
    assert.deepEqual(calls.map((c) => c.init.method), ["POST", "POST", "GET", "GET"]);
    assert.deepEqual(out.payload, { summary: "done" });
    assert.equal(node.statuses.at(-1).text, "done");
});

test("ai node gives up on a 429 that would outlast its time limit", async (t) => {
    stubFetch(t, async () => ({
        ok: false,
        status: 429,
        headers: { get: () => "120" },
        text: async () => '{"error": {"message": "Rate limit exceeded"}}',
    }));
    const node = new (load()["intelfeed-ai"])({ task: "summarize", timeoutSeconds: 5 });
    await assert.rejects(() => run(node, {}), /timed out after 5s/);
});

// The edit forms are jQuery inside the editor page and are not run here.
// These read the form source for the two guards that keep Done from
// overwriting settings the form had not loaded yet.
test("the filter form draws its conditions before the picker lists are asked for", () => {
    const html = fs.readFileSync(path.join(__dirname, "..", "nodes", "intelfeed.html"), "utf8");
    const start = html.indexOf('reg("intelfeed-filter"');
    const form = html.slice(start, html.indexOf("reg(", start + 10));
    const drawn = form.indexOf("renderAll();");
    const asked = form.search(/fetchOptions\(/);
    assert.ok(drawn > 0 && asked > drawn, "renderAll() runs before fetchOptions");
    assert.ok(!/\.fail\(renderAll\)/.test(form), "the rows do not wait for the fetch to fail");
    assert.match(form, /flat\.conditions = collectFilterRows\(rows\)/);
    // Every list the filter's conditions picker reads must be fetched.
    assert.match(form, /\["feeds", "categories", "tags"\]/);
});

test("the tool form saves parameters only once a known tool's rows are drawn", () => {
    const html = fs.readFileSync(path.join(__dirname, "..", "nodes", "intelfeed.html"), "utf8");
    const start = html.indexOf('reg("intelfeed-tool"');
    const form = html.slice(start, html.indexOf("reg(", start + 10));
    const save = form.slice(form.indexOf("oneditsave"));
    assert.match(save, /if \(!this\._paramRowsShown\) return;[\s\S]*collectParamRows/);
    assert.match(form, /node\._paramRowsShown = Boolean\(chosen\);/);
});

test("an in node skips what its own flow caused, but receives the result of a job it queued", async (t) => {
    const frame = (id, type, causedBy) =>
        `id: ${id}\nevent: ${type}\ndata: ${JSON.stringify({ id, type, caused_by_flow: causedBy, payload: {} })}\n\n`;
    stubFetch(t, async () => ({
        ok: true,
        status: 200,
        body: (async function* () {
            yield Buffer.from(
                frame(1, "entry.tagged", "tab1") +
                    frame(2, "job.completed", "tab1") +
                    frame(3, "job.failed", "tab1") +
                    frame(4, "entry.tagged", "other-tab")
            );
        })(),
    }));
    const node = new (load()["intelfeed-in"])({ types: "entry.tagged,job.completed,job.failed", catchUpMinutes: "" });
    const sent = [];
    node.send = (msg) => sent.push([msg.event.id, msg.topic]);
    for (let i = 0; i < 20 && sent.length < 3; i += 1) await new Promise((r) => setImmediate(r));
    await new Promise((resolve) => node.handlers.close(resolve));
    assert.deepEqual(sent, [
        [2, "job.completed"],
        [3, "job.failed"],
        [4, "entry.tagged"],
    ]);
});

test("webhook node sends once per event, or once per article when set", async (t) => {
    const calls = stubFetch(t, async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ result: JSON.stringify({ status: "sent" }) }),
    }));
    const keyOf = (call) => JSON.parse(call.init.body).args.idempotency_key;
    const types = load();
    // Two signals about one article: two events, one entry.
    const first = { event: { id: 11, entry_id: "e1" }, entry_id: "e1", payload: { text: "a" } };
    const second = { event: { id: 12, entry_id: "e1" }, entry_id: "e1", payload: { text: "a" } };

    const perEvent = new types["intelfeed-webhook"]({ id: "w1" });
    perEvent.credentials = { url: "https://example.com/hook" };
    await run(perEvent, { ...first });
    await run(perEvent, { ...second });
    assert.deepEqual(calls.map(keyOf), ["11:w1:0", "12:w1:0"]);

    calls.length = 0;
    const perArticle = new types["intelfeed-webhook"]({ id: "w2", oncePer: "article" });
    perArticle.credentials = { url: "https://example.com/hook" };
    await run(perArticle, { ...first });
    await run(perArticle, { ...second });
    assert.deepEqual(calls.map(keyOf), ["entry:e1:w2:0", "entry:e1:w2:0"], "the same key, so the second is not sent");

    // No article to key on: once per event.
    calls.length = 0;
    await run(perArticle, { event: { id: 13 }, payload: { text: "a" } });
    assert.deepEqual(calls.map(keyOf), ["13:w2:0"]);
});
