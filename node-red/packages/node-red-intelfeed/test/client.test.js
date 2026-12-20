"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { IntelFeedClient, refusedPath } = require("../lib/client");

test("api client refuses credential routes", () => {
    assert.ok(refusedPath("/api/auth/login"));
    assert.ok(refusedPath("/api/tokens"));
    assert.ok(refusedPath("/api/tokens/123"));
    assert.ok(refusedPath("/api/tokens?limit=1"));
    assert.ok(refusedPath("/api/automation/editor/session"));
    assert.ok(refusedPath("/api/admin/users"));
    assert.ok(refusedPath("/api/admin/users/123/impersonate"));
    assert.ok(refusedPath("/api/Admin/Users/123"));
    assert.ok(refusedPath("/api/auth"));
    assert.ok(!refusedPath("/api/admin/usersettings"));
    assert.ok(!refusedPath("/api/entries"));
    assert.ok(!refusedPath("/api/automation/files"));
    assert.ok(!refusedPath("/api/tokenstats"));
});

test("api client refuses credential routes written another way", () => {
    assert.ok(refusedPath("/api/./auth/login"));
    assert.ok(refusedPath("/api/entries/../auth/login"));
    assert.ok(refusedPath("/api//auth/login"));
    assert.ok(refusedPath("/api/%61uth/login"));
    assert.ok(refusedPath("/api/%2e/auth/login"));
    assert.ok(refusedPath("/api/auth%2Flogin"));
    assert.ok(refusedPath("/api\\auth\\login"));
    assert.ok(refusedPath("/api/%zz/auth")); // cannot be decoded
});

test("request throws on a refused path without calling fetch", async () => {
    const realFetch = globalThis.fetch;
    let called = false;
    globalThis.fetch = async () => {
        called = true;
        return { ok: true, text: async () => "{}" };
    };
    try {
        const client = new IntelFeedClient({ flowId: "f", nodeId: "n" });
        await assert.rejects(() => client.request("POST", "/api/./auth/login", { json: {} }), /Refused/);
        assert.equal(called, false);
    } finally {
        globalThis.fetch = realFetch;
    }
});

test("requests carry the flow and node ids", () => {
    const headers = new IntelFeedClient({ flowId: "tab1", nodeId: "node1" }).headers();
    assert.equal(headers["X-IntelFeed-Flow"], "tab1");
    assert.equal(headers["X-IntelFeed-Node"], "node1");
});

test("a call made while handling a message carries that event's depth", async () => {
    const { whileHandling } = require("../lib/client");
    const client = new IntelFeedClient({ flowId: "tab-1", nodeId: "n1" });
    assert.equal(client.headers()["X-IntelFeed-Event-Depth"], undefined);

    const fromEvent = await whileHandling({ event: { depth: 3 } }, async () => {
        await new Promise((resolve) => setImmediate(resolve)); // still the same handling after an await
        return client.headers();
    });
    assert.equal(fromEvent["X-IntelFeed-Event-Depth"], "3");
    assert.equal(fromEvent["X-IntelFeed-Flow"], "tab-1");

    // A message that did not come from an event (an inject node) starts at 0.
    assert.equal(whileHandling({ payload: 1 }, () => client.headers())["X-IntelFeed-Event-Depth"], "0");
});

test("headers carry the caller and the event depth; a multipart call leaves Content-Type to fetch", () => {
    const { whileHandling } = require("../lib/client");
    const client = new IntelFeedClient({ flowId: "f", nodeId: "n" });
    const h = whileHandling({ event: { depth: 3 } }, () => client.headers({}, { json: false }));
    assert.equal(h["X-IntelFeed-Flow"], "f");
    assert.equal(h["X-IntelFeed-Node"], "n");
    assert.equal(h["X-IntelFeed-Event-Depth"], "3");
    assert.equal(h["Content-Type"], undefined);
    assert.equal(client.headers()["Content-Type"], "application/json");
});

/** Run ``fn`` with fetch answering every call with ``status`` and ``body``. */
async function withResponse(status, body, fn) {
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => ({ ok: status < 400, status, text: async () => JSON.stringify(body) });
    try {
        return await fn();
    } finally {
        globalThis.fetch = realFetch;
    }
}

test("a validation refusal names the field that failed", async () => {
    const body = {
        error: {
            code: "validation_error",
            message: "Request validation failed",
            details: [{ field: "cli", message: "Field required", code: "missing" }],
        },
    };
    await withResponse(400, body, async () => {
        await assert.rejects(
            () => new IntelFeedClient().request("GET", "/api/ai/cli-sign-in/status"),
            (err) => {
                assert.equal(
                    err.message,
                    "IntelFeed GET /api/ai/cli-sign-in/status failed: Request validation failed: cli: Field required"
                );
                assert.equal(err.statusCode, 400);
                return true;
            }
        );
    });
});

test("a refusal without details gives the API's message", async () => {
    await withResponse(403, { error: { code: "forbidden", message: "Admin access required", details: [] } }, async () => {
        await assert.rejects(
            () => new IntelFeedClient().request("GET", "/api/entries"),
            /failed: Admin access required$/
        );
    });
});

test("a failure with no error envelope gives the status", async () => {
    await withResponse(502, null, async () => {
        await assert.rejects(() => new IntelFeedClient().request("GET", "/api/entries"), /failed: 502$/);
    });
});

test("a 429 carries how long to wait", async () => {
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => ({
        ok: false,
        status: 429,
        headers: { get: (name) => (name === "retry-after" ? "7" : null) },
        text: async () => '{"error": {"message": "Rate limit exceeded"}}',
    });
    try {
        await assert.rejects(
            () => new IntelFeedClient().request("GET", "/api/ai/runs/r1"),
            (err) => err.statusCode === 429 && err.retryAfterMs === 7000
        );
    } finally {
        globalThis.fetch = realFetch;
    }
});
