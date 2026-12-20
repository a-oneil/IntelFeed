"use strict";

// Loads plugin.js against a stub of the Node-RED runtime API and calls the
// template routes the Automation page uses.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { flowHash } = require("../plugin.js");

const ROOT = path.join(__dirname, "..");

// `runtimeNodes` is what the runtime holds (RED.nodes.eachNode). The
// returned `started` is the plugin's flows:started handler; nothing calls
// it unless a test does, so the installer stays idle.
function loadPlugin({ runtimeNodes = [], userDir = fs.mkdtempSync(path.join(os.tmpdir(), "intelfeed-plugin-")) } = {}) {
    const routes = {};
    const logs = { info: [], warn: [] };
    let started = null;
    const RED = {
        plugins: { registerPlugin() {} },
        nodes: { eachNode: (cb) => runtimeNodes.forEach(cb) },
        httpNode: { get: (route, handler) => (routes["node " + route] = handler) },
        httpAdmin: { get: (route, _auth, handler) => (routes["admin " + route] = handler) },
        auth: { needsPermission: () => (_req, _res, next) => next() },
        settings: { userDir, uiPort: 1880, httpAdminRoot: "/automation/" },
        events: { once: (_name, handler) => (started = handler) },
        log: { info: (m) => logs.info.push(m), warn: (m) => logs.warn.push(m) },
    };
    require("../plugin.js")(RED);
    return Object.assign(routes, { logs, userDir, start: () => started() });
}

function call(handler, query = {}) {
    const out = { status: 200, body: undefined };
    const res = {
        status(code) {
            out.status = code;
            return res;
        },
        json(body) {
            out.body = body;
        },
    };
    handler({ query, params: {} }, res);
    return out;
}

function countJson(dir) {
    let n = 0;
    for (const f of fs.readdirSync(dir, { withFileTypes: true })) {
        if (f.isDirectory()) n += countJson(path.join(dir, f.name));
        else if (f.name.endsWith(".json")) n += 1;
    }
    return n;
}

const routes = loadPlugin();
const list = call(routes["admin /intelfeed-examples"]).body;
const template = list.find((t) => t.category !== "system");
const systemFlow = list.find((t) => t.category === "system");

test("the health route answers", () => {
    assert.deepEqual(call(routes["node /healthz"]).body, { ok: true });
});

test("the list has every example and system flow, sorted by name", () => {
    assert.equal(list.length, countJson(path.join(ROOT, "examples")) + countJson(path.join(ROOT, "system")));
    assert.deepEqual(list.map((t) => t.name), list.map((t) => t.name).sort((a, b) => a.localeCompare(b)));
    for (const t of list) assert.ok(t.id && t.name && t.info && t.node_count > 0, t.id);
});

test("a template is served with new node ids each time, wires intact", () => {
    const first = call(routes["admin /intelfeed-examples/flow"], { id: template.id }).body;
    const second = call(routes["admin /intelfeed-examples/flow"], { id: template.id }).body;
    const ids = (flow) => flow.nodes.map((n) => n.id);
    assert.equal(first.nodes.length, second.nodes.length);
    assert.equal(new Set([...ids(first), ...ids(second)]).size, first.nodes.length * 2);

    const onDisk = JSON.parse(fs.readFileSync(path.join(ROOT, "examples", template.id + ".json"), "utf8")).filter((n) => n.type !== "tab");
    for (const flow of [first, second]) {
        const own = new Set(ids(flow));
        flow.nodes.forEach((node, i) => {
            assert.equal(node.z, undefined);
            assert.equal(node.type, onDisk[i].type);
            // Each wire leads to the node that took the place of the original target.
            const targets = (node.wires || []).flat();
            const original = (onDisk[i].wires || []).flat();
            assert.equal(targets.length, original.length);
            targets.forEach((target, j) => {
                assert.ok(own.has(target), `${node.id} is wired to a node outside the flow`);
                assert.equal(flow.nodes.indexOf(flow.nodes.find((n) => n.id === target)), onDisk.findIndex((n) => n.id === original[j]));
            });
        });
    }
});

test("a template's environment variables are served with it", () => {
    const vt = call(routes["admin /intelfeed-examples/flow"], { id: "enrichment/virustotal-ioc-lookup" }).body;
    assert.deepEqual(vt.env, [{ name: "VT_API_KEY", value: "", type: "cred" }]);
});

test("a system flow keeps its fixed node ids", () => {
    const first = call(routes["admin /intelfeed-examples/flow"], { id: systemFlow.id }).body;
    const second = call(routes["admin /intelfeed-examples/flow"], { id: systemFlow.id }).body;
    assert.deepEqual(first.nodes.map((n) => n.id), second.nodes.map((n) => n.id));
    assert.ok(first.nodes.every((n) => n.id.startsWith("if-sys-")));
});

test("an unknown or malformed template id is a 404", () => {
    for (const id of ["nope/nope", "../package", "enrichment/../../package", ""]) {
        assert.equal(call(routes["admin /intelfeed-examples/flow"], { id }).status, 404, id);
    }
});

test("a system flow is marked installed only while the runtime holds it", () => {
    assert.equal(systemFlow.installed, false);
    assert.equal(template.installed, undefined);
    const first = call(routes["admin /intelfeed-examples/flow"], { id: systemFlow.id }).body;
    const withFlow = loadPlugin({ runtimeNodes: [{ id: first.nodes[0].id, z: "tab9" }] });
    const marked = call(withFlow["admin /intelfeed-examples"]).body.filter((t) => t.installed);
    assert.deepEqual(marked.map((t) => t.id), [systemFlow.id]);
});

// ── The system flow installer ─────────────────────────────────────────
// Runs the installer against a stub of this runtime's admin API: `flows`
// is what GET /flows returns, and POST and PUT calls are collected.

const SYSTEM_KEY = "requirement-expiry";
const shippedFlow = () => JSON.parse(fs.readFileSync(path.join(ROOT, "system", SYSTEM_KEY + ".json"), "utf8"));
const asInstalled = (nodes, tabId, { disabled = false } = {}) =>
    nodes.map((n) => (n.type === "tab" ? { ...n, id: tabId, disabled } : { ...n, z: tabId }));

async function runInstaller(t, { flows, state }) {
    const userDir = fs.mkdtempSync(path.join(os.tmpdir(), "intelfeed-plugin-"));
    const stateFile = path.join(userDir, "intelfeed-system-flows.json");
    if (state) fs.writeFileSync(stateFile, JSON.stringify(state));
    const writes = [];
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (url, init = {}) => {
        const method = init.method || "GET";
        if (method === "GET") return { ok: true, status: 200, json: async () => flows };
        writes.push({ method, url: String(url), body: init.body ? JSON.parse(init.body) : null });
        return { ok: true, status: 200, json: async () => ({ id: "new-tab" }), text: async () => "" };
    };
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const plugin = loadPlugin({ userDir });
    try {
        plugin.start();
        t.mock.timers.tick(2000);
        // The installer and the list sync that follows it finish on their own promises.
        for (let i = 0; i < 50; i++) await new Promise((r) => setImmediate(r));
    } finally {
        globalThis.fetch = realFetch;
        t.mock.timers.reset();
    }
    const saved = JSON.parse(fs.readFileSync(stateFile, "utf8")).installed;
    const flowWrites = writes.filter((w) => /\/flow(\/|$)/.test(w.url));
    return { saved, flowWrites, logs: plugin.logs };
}

// The record the installer keeps for the shipped version of SYSTEM_KEY.
async function shippedRecord(t) {
    const { saved } = await runInstaller(t, { flows: [] });
    return saved[SYSTEM_KEY];
}

test("a new install adds every system flow and records its version", async (t) => {
    const { saved, flowWrites } = await runInstaller(t, { flows: [] });
    const count = countJson(path.join(ROOT, "system"));
    assert.equal(flowWrites.filter((w) => w.method === "POST").length, count);
    assert.equal(Object.keys(saved).length, count);
    for (const record of Object.values(saved)) assert.match(record.hash, /^[0-9a-f]{64}$/);
});

test("a new shipped version replaces an unedited system flow in place", async (t) => {
    const { hash } = await shippedRecord(t);
    // The copy in the runtime is an earlier version: one node is named differently.
    const earlier = shippedFlow().map((n, i) => (i === 1 ? { ...n, name: "earlier name" } : n));
    const tab = earlier.find((n) => n.type === "tab");
    const earlierHash = flowHash({ ...tab, nodes: earlier.filter((n) => n.type !== "tab") });
    assert.notEqual(earlierHash, hash);

    const { saved, flowWrites, logs } = await runInstaller(t, {
        flows: asInstalled(earlier, "tab7", { disabled: true }),
        state: { installed: { [SYSTEM_KEY]: { at: "2026-01-01T00:00:00Z", tab_id: "tab7", hash: earlierHash } } },
    });
    const puts = flowWrites.filter((w) => w.method === "PUT");
    assert.equal(puts.length, 1);
    assert.match(puts[0].url, /\/flow\/tab7$/);
    assert.equal(puts[0].body.id, "tab7");
    assert.equal(puts[0].body.disabled, true, "a disabled flow stays disabled");
    assert.deepEqual(puts[0].body.nodes.map((n) => n.id), shippedFlow().filter((n) => n.type !== "tab").map((n) => n.id));
    assert.equal(saved[SYSTEM_KEY].hash, hash);
    assert.equal(logs.warn.length, 0);
});

test("an edited system flow is left alone, with one warning for each new version", async (t) => {
    const { hash } = await shippedRecord(t);
    const edited = shippedFlow().map((n, i) => (i === 1 ? { ...n, name: "edited by the operator" } : n));
    const state = { installed: { [SYSTEM_KEY]: { at: "2026-01-01T00:00:00Z", tab_id: "tab7", hash: "0".repeat(64) } } };
    const first = await runInstaller(t, { flows: asInstalled(edited, "tab7"), state });
    assert.equal(first.flowWrites.filter((w) => w.method === "PUT").length, 0);
    assert.equal(first.logs.warn.length, 1);
    assert.match(first.logs.warn[0], /has been edited, so it was left as it is/);
    assert.equal(first.saved[SYSTEM_KEY].hash, "0".repeat(64));
    assert.equal(first.saved[SYSTEM_KEY].skipped_hash, hash);

    // The next start says nothing more about the same version.
    const second = await runInstaller(t, { flows: asInstalled(edited, "tab7"), state: { installed: first.saved } });
    assert.equal(second.flowWrites.filter((w) => w.method === "PUT").length, 0);
    assert.equal(second.logs.warn.length, 0);
});

test("a record written before versions were kept gets one, and the flow is not touched", async (t) => {
    const { hash } = await shippedRecord(t);
    const earlier = shippedFlow().map((n, i) => (i === 1 ? { ...n, name: "earlier name" } : n));
    const { saved, flowWrites, logs } = await runInstaller(t, {
        flows: asInstalled(earlier, "tab7"),
        state: { installed: { [SYSTEM_KEY]: { at: "2026-01-01T00:00:00Z", tab_id: "tab7" } } },
    });
    assert.equal(flowWrites.filter((w) => w.url.endsWith("/tab7")).length, 0);
    assert.equal(saved[SYSTEM_KEY].hash, hash);
    assert.equal(logs.warn.length, 0);
});

test("a deleted system flow stays deleted when a new version ships", async (t) => {
    const { flowWrites } = await runInstaller(t, {
        flows: [],
        state: { installed: { [SYSTEM_KEY]: { at: "2026-01-01T00:00:00Z", tab_id: "tab7", hash: "0".repeat(64) } } },
    });
    assert.equal(flowWrites.filter((w) => w.body && w.body.label === shippedFlow()[0].label).length, 0);
});
