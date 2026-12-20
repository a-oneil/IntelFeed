"use strict";

// The Node-RED settings file (node-red/settings.js): who the editor lets
// in, and which requests reach flow-built endpoints.

const test = require("node:test");
const assert = require("node:assert/strict");

const SETTINGS = require.resolve("../../../settings.js");

// Shaped like a real session id: URL-safe text, 20 characters or more.
const tok = (name) => `${name}-${"x".repeat(24)}`;

// A fresh copy per test, so one test's cache and counters do not reach the next.
function loadSettings() {
    delete require.cache[SETTINGS];
    return require(SETTINGS);
}

// Answers every introspect call with `answer(token)`; returns the tokens asked about.
function stubIntrospect(t, answer) {
    const asked = [];
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (_url, init) => {
        const { token } = JSON.parse(init.body);
        asked.push(token);
        const body = answer(token);
        return { ok: body !== null, status: body === null ? 404 : 200, json: async () => body };
    };
    t.after(() => {
        globalThis.fetch = realFetch;
    });
    return asked;
}

test("a known token resolves to its user and is cached", async (t) => {
    const asked = stubIntrospect(t, () => ({ username: "ana", permissions: "*" }));
    const { tokens } = loadSettings().adminAuth;
    assert.deepEqual(await tokens(tok("a")), { username: "ana", permissions: "*" });
    assert.deepEqual(await tokens(tok("a")), { username: "ana", permissions: "*" });
    assert.deepEqual(asked, [tok("a")]);
});

test("an unknown token and an answer without permissions get no access, and the refusal is cached", async (t) => {
    const asked = stubIntrospect(t, (token) => (token === tok("partial") ? { username: "ana" } : null));
    const { tokens } = loadSettings().adminAuth;
    assert.equal(await tokens(tok("nope")), null);
    assert.equal(await tokens(tok("nope")), null);
    assert.equal(await tokens(tok("partial")), null);
    assert.deepEqual(asked, [tok("nope"), tok("partial")]);
});

test("a token that is not shaped like one is refused without a lookup", async (t) => {
    const asked = stubIntrospect(t, () => ({ username: "ana", permissions: "*" }));
    const { tokens } = loadSettings().adminAuth;
    for (const bad of ["", "short", "has space " + "x".repeat(30), "semi;colon" + "x".repeat(30), "x".repeat(5000), undefined, 42]) {
        assert.equal(await tokens(bad), null);
    }
    assert.deepEqual(asked, []);
});

test("requests arriving together with one token share one lookup", async (t) => {
    const asked = stubIntrospect(t, () => ({ username: "ana", permissions: "read" }));
    const { tokens } = loadSettings().adminAuth;
    const users = await Promise.all([tokens(tok("a")), tokens(tok("a")), tokens(tok("a"))]);
    assert.equal(users.filter((u) => u && u.username === "ana").length, 3);
    assert.deepEqual(asked, [tok("a")]);
});

test("a flood of different tokens stops reaching IntelFeed", async (t) => {
    t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
    const asked = stubIntrospect(t, () => null);
    const { tokens } = loadSettings().adminAuth;
    const results = await Promise.all(Array.from({ length: 100 }, (_, i) => tokens(tok(`made-up-${i}`))));
    assert.ok(results.every((u) => u === null));
    assert.equal(asked.length, 20);
    // The next second allows lookups again, including for a token refused above.
    t.mock.timers.tick(1000);
    await tokens(tok("made-up-99"));
    assert.equal(asked.length, 21);
});

test("a flood of made-up tokens does not sign out a user who is already in", async (t) => {
    t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
    const asked = stubIntrospect(t, (token) => (token === tok("ana") ? { username: "ana", permissions: "*" } : null));
    const { tokens } = loadSettings().adminAuth;
    assert.ok(await tokens(tok("ana")));

    // Ana's answer goes stale while made-up tokens use up every lookup.
    for (let second = 0; second < 40; second++) {
        t.mock.timers.tick(1000);
        await Promise.all(Array.from({ length: 300 }, (_, i) => tokens(tok(`flood-${second}-${i}`))));
    }
    asked.length = 0;
    await Promise.all(Array.from({ length: 300 }, (_, i) => tokens(tok(`flood-last-${i}`))));
    assert.deepEqual(await tokens(tok("ana")), { username: "ana", permissions: "*" });
    assert.ok(asked.includes(tok("ana")), "her token was looked up again, outside the limit");
});

test("a user whose access was withdrawn is refused on the next check", async (t) => {
    t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
    let allowed = true;
    stubIntrospect(t, () => (allowed ? { username: "ana", permissions: "*" } : null));
    const { tokens } = loadSettings().adminAuth;
    assert.ok(await tokens(tok("ana")));
    allowed = false;
    t.mock.timers.tick(31_000);
    assert.equal(await tokens(tok("ana")), null);
});

test("when IntelFeed does not answer, the request is refused and nothing is remembered", async (t) => {
    let down = true;
    const realFetch = globalThis.fetch;
    const realError = console.error;
    console.error = () => {};
    globalThis.fetch = async () => {
        if (down) throw new Error("connection refused");
        return { ok: true, status: 200, json: async () => ({ username: "ana", permissions: "*" }) };
    };
    t.after(() => {
        globalThis.fetch = realFetch;
        console.error = realError;
    });
    const { tokens } = loadSettings().adminAuth;
    assert.equal(await tokens(tok("ana")), null);
    down = false;
    assert.ok(await tokens(tok("ana")));
});

test("a full cache drops its oldest answer, not all of them", async (t) => {
    t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
    const asked = stubIntrospect(t, (token) => ({ username: token, permissions: "*" }));
    const { tokens } = loadSettings().adminAuth;
    for (let i = 0; i <= 512; i++) {
        if (i % 20 === 0) t.mock.timers.tick(1000);
        await tokens(tok(`t${i}`));
    }
    asked.length = 0;
    t.mock.timers.tick(1000);
    await tokens(tok("t512")); // newest: still cached
    await tokens(tok("t1")); // second oldest: still cached
    assert.deepEqual(asked, []);
    await tokens(tok("t0")); // oldest: dropped
    assert.deepEqual(asked, [tok("t0")]);
});

function respond(settings, hook, headers) {
    let status = 200;
    let passed = false;
    const res = {
        status(code) {
            status = code;
            return res;
        },
        end() {},
    };
    settings[hook]({ headers }, res, () => {
        passed = true;
    });
    return { status, passed };
}

test("flow-built endpoints answer only requests that did not come through the proxy", () => {
    const settings = loadSettings();
    for (const hook of ["httpNodeAuth", "httpNodeMiddleware"]) {
        assert.deepEqual(respond(settings, hook, {}), { status: 200, passed: true });
        assert.deepEqual(respond(settings, hook, { "x-real-ip": "203.0.113.9" }), { status: 404, passed: false });
        assert.deepEqual(respond(settings, hook, { "x-forwarded-host": "feed.example" }), { status: 404, passed: false });
    }
    assert.equal(settings.webSocketNodeVerifyClient({ req: { headers: {} } }), true);
    assert.equal(settings.webSocketNodeVerifyClient({ req: { headers: { "x-real-ip": "203.0.113.9" } } }), false);
});

test("credentials are encrypted with the configured secret and the palette can install packages", () => {
    process.env.NODE_RED_CREDENTIAL_SECRET = "test-secret";
    const settings = loadSettings();
    assert.equal(settings.credentialSecret, "test-secret");
    assert.equal(settings.externalModules.palette.allowInstall, true);
    assert.equal(settings.externalModules.palette.allowUpload, true);
    assert.equal(settings.externalModules.autoInstall, false);
    assert.equal(settings.functionExternalModules, false);
    assert.equal(settings.httpNodeRoot, "/automation/hooks/");
});

test("an error from IntelFeed that is not a refusal keeps a signed-in user and remembers nothing", async (t) => {
    t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
    let status = 200;
    const realFetch = globalThis.fetch;
    const realError = console.error;
    console.error = () => {};
    globalThis.fetch = async () => ({
        ok: status === 200,
        status,
        json: async () => ({ username: "ana", permissions: "*" }),
    });
    t.after(() => {
        globalThis.fetch = realFetch;
        console.error = realError;
    });
    const { tokens } = loadSettings().adminAuth;
    assert.ok(await tokens(tok("ana")));

    // The api restarts or rate-limits: she stays in, a stranger does not get in.
    for (const failing of [429, 502, 503]) {
        status = failing;
        t.mock.timers.tick(31_000);
        assert.deepEqual(await tokens(tok("ana")), { username: "ana", permissions: "*" });
        assert.equal(await tokens(tok("stranger")), null);
    }
    // The stranger's failed lookups were not remembered as refusals.
    status = 200;
    assert.ok(await tokens(tok("stranger")));

    // Past the grace period with still no answer, she is refused.
    status = 503;
    t.mock.timers.tick(6 * 60 * 1000);
    assert.equal(await tokens(tok("ana")), null);
});

// Runs the pre-body check and resolves with what it did.
function beforeBody(settings, { method = "POST", path = "/flows", headers = {} } = {}) {
    return new Promise((resolve) => {
        const out = { status: null, passed: false, closed: false };
        const res = {
            set: (name, value) => {
                if (name === "Connection" && value === "close") out.closed = true;
                return res;
            },
            status: (code) => {
                out.status = code;
                return res;
            },
            end: () => resolve(out),
        };
        settings.httpAdminMiddleware({ method, path, headers }, res, () => {
            out.passed = true;
            resolve(out);
        });
    });
}

test("a request with a body is refused before the body is read unless IntelFeed accepts its token", async (t) => {
    const asked = stubIntrospect(t, (token) => (token === tok("ana") ? { username: "ana", permissions: "*" } : null));
    const settings = loadSettings();
    for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
        assert.deepEqual(await beforeBody(settings, { method }), { status: 401, passed: false, closed: true });
    }
    assert.deepEqual(await beforeBody(settings, { headers: { "x-intelfeed-automation": tok("made-up") } }), {
        status: 401,
        passed: false,
        closed: true,
    });
    assert.equal((await beforeBody(settings, { headers: { "x-intelfeed-automation": tok("ana") } })).passed, true);
    // Reads carry no body and go on to Node-RED's own login check.
    assert.equal((await beforeBody(settings, { method: "GET" })).passed, true);
    assert.deepEqual(asked, [tok("made-up"), tok("ana")]);
});

test("the pre-body check leaves flow-built endpoints to the inside-the-container rule", async (t) => {
    stubIntrospect(t, () => null);
    const settings = loadSettings();
    assert.equal((await beforeBody(settings, { path: "/hooks/x" })).passed, true);
    assert.equal((await beforeBody(settings, { path: "/HOOKS/x", headers: { "x-real-ip": "203.0.113.9" } })).status, 404);
});

test("a deploy reports every tab with a content hash, so IntelFeed can tell which ones changed", async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const settings = loadSettings();
    const sent = [];
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
        if (String(url).endsWith("/flows")) {
            return {
                ok: true,
                json: async () => [
                    { id: "t1", type: "tab", label: "Alerts" },
                    { id: "n1", type: "inject", z: "t1" },
                    { id: "t2", type: "tab", label: "Digest", disabled: true },
                ],
            };
        }
        sent.push({ url: String(url), body: JSON.parse(init.body) });
        return { ok: true, json: async () => ({}) };
    };
    t.after(() => {
        globalThis.fetch = realFetch;
    });
    const audit = settings.logging.intelfeedAudit.handler();
    audit({ event: "flows.set", user: { username: "ana" } });
    t.mock.timers.tick(1000);
    await new Promise((resolve) => setImmediate(resolve));
    await new Promise((resolve) => setImmediate(resolve));

    assert.equal(sent.length, 1);
    assert.match(sent[0].url, /\/api\/automation\/editor\/audit$/);
    assert.equal(sent[0].body.username, "ana");
    assert.equal(sent[0].body.prune, true);
    assert.deepEqual(
        sent[0].body.tabs.map((tab) => [tab.tab_id, tab.label, tab.disabled, /^[0-9a-f]{64}$/.test(tab.content_hash)]),
        [
            ["t1", "Alerts", false, true],
            ["t2", "Digest", true, true],
        ]
    );
});
