"use strict";

const test = require("node:test");
const assert = require("node:assert");
const { StreamConsumer } = require("../lib/stream");

// Drives one _connectOnce against a stubbed fetch whose body yields the
// given chunks, and collects what the consumer does with them.
async function consume(chunks, { cursor = null } = {}) {
    const events = [];
    const statuses = [];
    let savedCursor = cursor;
    let resets = 0;
    const consumer = new StreamConsumer({
        client: { baseUrl: "http://api", headers: (extra) => ({ ...extra }) },
        types: ["entry.created"],
        loadCursor: () => Promise.resolve(savedCursor),
        saveCursor: (v) => {
            savedCursor = v;
            return Promise.resolve();
        },
        onEvent: (e) => events.push(e),
        onStatus: (t) => statuses.push(t),
        onReset: () => {
            resets += 1;
        },
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => ({
        ok: true,
        status: 200,
        body: (async function* () {
            for (const c of chunks) yield Buffer.from(c);
        })(),
    });
    try {
        await assert.rejects(() => consumer._connectOnce(), /stream ended/);
    } finally {
        globalThis.fetch = realFetch;
    }
    return { events, statuses, savedCursor, resets };
}

test("parses LF-delimited frames", async () => {
    const { events, savedCursor } = await consume(['id: 7\nevent: entry.created\ndata: {"id": 7}\n\n']);
    assert.equal(events.length, 1);
    assert.equal(events[0].event, "entry.created");
    assert.deepEqual(events[0].data, { id: 7 });
    assert.equal(savedCursor, "7");
});

test("parses CRLF-delimited frames (sse-starlette's line endings)", async () => {
    const { events, savedCursor } = await consume(['id: 8\r\nevent: entry.created\r\ndata: {"id": 8}\r\n\r\n']);
    assert.equal(events.length, 1);
    assert.deepEqual(events[0].data, { id: 8 });
    assert.equal(savedCursor, "8");
});

test("reassembles a frame split across chunks", async () => {
    const { events } = await consume(["id: 9\r\nevent: entry.crea", 'ted\r\ndata: {"id": 9}\r\n', "\r\n"]);
    assert.equal(events.length, 1);
    assert.equal(events[0].event, "entry.created");
});

test("comment keepalives and ping events reach no flow", async () => {
    const { events } = await consume([
        ": ping - 2026-12-19 16:00:00+00:00\r\n\r\n",
        "event: ping\r\ndata: \r\n\r\n",
        'id: 10\r\nevent: entry.created\r\ndata: {"id": 10}\r\n\r\n',
    ]);
    assert.equal(events.length, 1);
    assert.deepEqual(events[0].data, { id: 10 });
});

test("stream.reset clears the cursor", async () => {
    const { events, savedCursor, resets } = await consume(
        ['event: stream.reset\r\ndata: {"oldest": 50}\r\n\r\n'],
        { cursor: "3" }
    );
    assert.equal(events.length, 0);
    assert.equal(resets, 1);
    assert.equal(savedCursor, null);
});
