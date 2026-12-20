"use strict";

const test = require("node:test");
const assert = require("node:assert");
const { StreamConsumer } = require("../lib/stream");

// Drives one _connectOnce against a stubbed fetch whose body yields the
// given chunks, and collects what the consumer does with them.
async function consume(chunks, { cursor = null, onEvent = null, catchUpMinutes = null, ends = /stream ended/ } = {}) {
    const events = [];
    const statuses = [];
    const errors = [];
    let savedCursor = cursor;
    let resets = 0;
    const skips = [];
    const consumer = new StreamConsumer({
        client: { baseUrl: "http://api", headers: (extra) => ({ ...extra }) },
        types: ["entry.created"],
        catchUpMinutes,
        onSkipped: (count) => skips.push(count),
        loadCursor: () => Promise.resolve(savedCursor),
        saveCursor: (v) => {
            savedCursor = v;
            return Promise.resolve();
        },
        onEvent: (e) => {
            events.push(e);
            if (onEvent) return onEvent(e);
        },
        onStatus: (t) => statuses.push(t),
        onError: (err, e) => errors.push({ message: err.message, id: e.id }),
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
        await assert.rejects(() => consumer._connectOnce(), ends);
    } finally {
        globalThis.fetch = realFetch;
    }
    return { events, statuses, errors, savedCursor, resets, skips };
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

test("stream.reset keeps the connection, and the catch-up limit decides what is handled", async () => {
    const { events, resets, savedCursor, skips } = await consume(
        [
            'event: stream.reset\r\ndata: {"oldest": 50}\r\n\r\n',
            frame(50, minutesAgo(600)),
            frame(51, minutesAgo(5)),
        ],
        { cursor: "3", catchUpMinutes: 60 }
    );
    assert.equal(resets, 1);
    assert.deepEqual(events.map((e) => e.id), ["51"]);
    assert.deepEqual(skips, [1]);
    assert.equal(savedCursor, "51");
});

test("stream.position moves the cursor without an event reaching the flow", async () => {
    const { events, savedCursor } = await consume(['event: stream.position\ndata: {"id": 812}\n\n'], { cursor: null });
    assert.equal(events.length, 0);
    assert.equal(savedCursor, "812");
});

test("a stream.position that is not an event id is ignored", async () => {
    for (const data of ['{"id": "x"}', '{"id": -4}', "{}", "nonsense"]) {
        const { savedCursor } = await consume([`event: stream.position\ndata: ${data}\n\n`], { cursor: "7" });
        assert.equal(savedCursor, "7");
    }
});

test("a node that only hears rare events resumes from the stream's position", async () => {
    // First connection: nothing matched, the server reported where it was.
    const first = await consume(['event: stream.position\ndata: {"id": 900}\n\n'], { cursor: null });
    // Second connection asks for what came after that position.
    const urls = [];
    const consumer = new StreamConsumer({
        client: { baseUrl: "http://api", headers: (extra) => ({ ...extra }) },
        loadCursor: () => Promise.resolve(first.savedCursor),
        saveCursor: () => Promise.resolve(),
        onEvent: () => {},
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
        urls.push(String(url));
        consumer.stop();
        return { ok: true, status: 200, body: (async function* () {})() };
    };
    try {
        await consumer.run();
    } finally {
        globalThis.fetch = realFetch;
    }
    assert.match(urls[0], /after=900/);
});

const frame = (id, occurredAt) =>
    `id: ${id}\nevent: entry.created\ndata: ${JSON.stringify({ id, occurred_at: occurredAt })}\n\n`;
const minutesAgo = (n) => new Date(Date.now() - n * 60000).toISOString();

test("catch-up skips events older than the window and still moves the cursor", async () => {
    const { events, savedCursor, skips } = await consume(
        [frame(1, minutesAgo(600)), frame(2, minutesAgo(90)), frame(3, minutesAgo(5)), frame(4, minutesAgo(0))],
        { cursor: "0", catchUpMinutes: 60 }
    );
    assert.deepEqual(events.map((e) => e.id), ["3", "4"]);
    assert.deepEqual(skips, [2]);
    assert.equal(savedCursor, "4");
});

test("catch-up of 0 skips everything that occurred before the connection", async () => {
    const { events, skips } = await consume([frame(1, minutesAgo(1))], { cursor: "0", catchUpMinutes: 0 });
    assert.equal(events.length, 0);
    assert.deepEqual(skips, [1]);
});

test("with no catch-up limit every retained event is replayed", async () => {
    const { events, skips } = await consume([frame(1, minutesAgo(60 * 24 * 10))], { cursor: "0" });
    assert.equal(events.length, 1);
    assert.deepEqual(skips, []);
});

test("an occurred_at with no offset is read as UTC", async () => {
    const naive = minutesAgo(5).replace("Z", "");
    const { events } = await consume([frame(1, naive)], { cursor: "0", catchUpMinutes: 60 });
    assert.equal(events.length, 1);
});

test("an event whose handler throws is reported and skipped; the cursor still advances", async () => {
    const { events, errors, savedCursor } = await consume(
        [
            'id: 11\nevent: entry.created\ndata: {"id": 11}\n\n',
            'id: 12\nevent: entry.created\ndata: {"id": 12}\n\n',
        ],
        {
            onEvent: (e) => {
                if (e.id === "11") throw new Error("bad event");
            },
        }
    );
    assert.equal(events.length, 2);
    assert.deepEqual(errors, [{ message: "bad event", id: "11" }]);
    assert.equal(savedCursor, "12");
});

// One _connectOnce against a fetch that answers with the given status.
async function connect(consumer, { ok }) {
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => ({
        ok,
        status: ok ? 200 : 503,
        body: (async function* () {})(),
    });
    try {
        await assert.rejects(() => consumer._connectOnce());
    } finally {
        globalThis.fetch = realFetch;
    }
}

function bareConsumer() {
    return new StreamConsumer({
        client: { baseUrl: "http://api", headers: (extra) => ({ ...extra }) },
        loadCursor: () => Promise.resolve(null),
        saveCursor: () => Promise.resolve(),
        onEvent: () => {},
    });
}

test("a successful connection resets the reconnect backoff", async () => {
    const consumer = bareConsumer();
    consumer.backoffMs = 32000;
    await connect(consumer, { ok: true });
    assert.equal(consumer.backoffMs, 1000);
});

test("a refused connection leaves the backoff alone", async () => {
    const consumer = bareConsumer();
    consumer.backoffMs = 32000;
    await connect(consumer, { ok: false });
    assert.equal(consumer.backoffMs, 32000);
});

test("a flow re-enabled after three days replays only its catch-up window", async () => {
    // The stored position is three days old, and the server replays everything after it.
    const { events, skips, savedCursor } = await consume(
        [
            frame(100, minutesAgo(3 * 24 * 60)),
            frame(101, minutesAgo(2 * 24 * 60)),
            frame(102, minutesAgo(61)),
            frame(103, minutesAgo(59)),
            frame(104, minutesAgo(1)),
        ],
        { cursor: "99", catchUpMinutes: 60 }
    );
    assert.deepEqual(events.map((e) => e.id), ["103", "104"]);
    for (const e of events) assert.ok(Date.parse(e.data.occurred_at) >= Date.now() - 60 * 60000 - 1000);
    assert.deepEqual(skips, [3]);
    assert.equal(savedCursor, "104");
});

test("stop ends the wait before a reconnect", async () => {
    const consumer = bareConsumer();
    consumer.backoffMs = 60000;
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => ({ ok: false, status: 503 });
    const started = Date.now();
    try {
        const running = consumer.run();
        // Let the refused connection reach the backoff wait.
        while (!consumer.wakeBackoff) await new Promise((r) => setImmediate(r));
        consumer.stop();
        await running;
    } finally {
        globalThis.fetch = realFetch;
    }
    assert.ok(Date.now() - started < 5000);
});

test("a data line keeps its text after the one leading space", async () => {
    const { events } = await consume(["id: 1\nevent: note\ndata:   two spaces kept\n\n"]);
    assert.equal(events[0].data, "  two spaces kept");
});

test("an event sent with no cursor id is handled, and the cursor stays where it was", async () => {
    const { events, savedCursor } = await consume(
        ['event: entry.created\ndata: {"id": 12}\n\n'],
        { cursor: "5" }
    );
    assert.equal(events.length, 1);
    assert.equal(events[0].id, "12");
    assert.equal(savedCursor, "5");
});

test("an event already handled without a cursor id is dropped when a reconnect replays it", async () => {
    const events = [];
    let saved = "5";
    const consumer = new StreamConsumer({
        client: { baseUrl: "http://api", headers: (extra) => ({ ...extra }) },
        loadCursor: () => Promise.resolve(saved),
        saveCursor: (v) => {
            saved = v;
            return Promise.resolve();
        },
        onEvent: (e) => events.push(e.id),
    });
    const connect = async (chunks) => {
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
    };
    // Held: 9 arrives with no id, then the late 7, also with none.
    await connect(['event: a\ndata: {"id": 9}\n\n', 'event: a\ndata: {"id": 7}\n\n']);
    assert.deepEqual(events, ["9", "7"]);
    assert.equal(saved, "5");
    // The reconnect replays from 5: 7 and 9 again, now with ids, then 10.
    await connect([
        'id: 7\nevent: a\ndata: {"id": 7}\n\n',
        'id: 9\nevent: a\ndata: {"id": 9}\n\n',
        'id: 10\nevent: a\ndata: {"id": 10}\n\n',
    ]);
    assert.deepEqual(events, ["9", "7", "10"]);
    assert.equal(saved, "10");
    assert.equal(consumer.handled.size, 0);
});

test("the cursor never moves backwards", async () => {
    const { savedCursor } = await consume(
        ['id: 20\nevent: a\ndata: {"id": 20}\n\n', 'event: stream.position\ndata: {"id": 15}\n\n'],
        { cursor: "18" }
    );
    assert.equal(savedCursor, "20");
});

test("a handler that fails because the API is away drops the connection and keeps the cursor", async () => {
    const away = Object.assign(new Error("bad gateway"), { statusCode: 502 });
    const { events, errors, savedCursor } = await consume(
        ['id: 6\nevent: a\ndata: {"id": 6}\n\n', 'id: 7\nevent: a\ndata: {"id": 7}\n\n'],
        {
            cursor: "5",
            onEvent: (e) => {
                if (e.id === "7") throw away;
            },
            ends: /event 7/,
        }
    );
    assert.deepEqual(events.map((e) => e.id), ["6", "7"]);
    assert.deepEqual(errors, []);
    assert.equal(savedCursor, "6");
});

test("an event that keeps failing that way is skipped after its retries", async () => {
    const away = Object.assign(new Error("bad gateway"), { statusCode: 502 });
    const errors = [];
    let saved = "6";
    const consumer = new StreamConsumer({
        client: { baseUrl: "http://api", headers: (extra) => ({ ...extra }) },
        loadCursor: () => Promise.resolve(saved),
        saveCursor: (v) => {
            saved = v;
            return Promise.resolve();
        },
        onEvent: () => {
            throw away;
        },
        onError: (err, e) => errors.push(e.id),
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => ({
        ok: true,
        status: 200,
        body: (async function* () {
            yield Buffer.from('id: 7\nevent: a\ndata: {"id": 7}\n\n');
        })(),
    });
    try {
        for (let i = 0; i < 5; i += 1) await assert.rejects(() => consumer._connectOnce(), /event 7/);
        assert.equal(saved, "6");
        await assert.rejects(() => consumer._connectOnce(), /stream ended/);
    } finally {
        globalThis.fetch = realFetch;
    }
    assert.deepEqual(errors, ["7"]);
    assert.equal(saved, "7");
});

test("a failure that is the event's own (a 404) is reported and skipped at once", async () => {
    const gone = Object.assign(new Error("not found"), { statusCode: 404 });
    const { errors, savedCursor } = await consume(['id: 7\nevent: a\ndata: {"id": 7}\n\n'], {
        cursor: "6",
        onEvent: () => {
            throw gone;
        },
    });
    assert.deepEqual(errors, [{ message: "not found", id: "7" }]);
    assert.equal(savedCursor, "7");
});

test("a consumer stopped mid-chunk handles no further frame and saves no cursor for the one in flight", async () => {
    const handled = [];
    let saved = "5";
    let consumer;
    consumer = new StreamConsumer({
        client: { baseUrl: "http://api", headers: (extra) => ({ ...extra }) },
        loadCursor: () => Promise.resolve(saved),
        saveCursor: (v) => {
            saved = v;
            return Promise.resolve();
        },
        onEvent: (e) => {
            handled.push(e.id);
            if (e.id === "7") consumer.stop();
        },
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => ({
        ok: true,
        status: 200,
        body: (async function* () {
            yield Buffer.from(
                'id: 6\nevent: a\ndata: {"id": 6}\n\nid: 7\nevent: a\ndata: {"id": 7}\n\nid: 8\nevent: a\ndata: {"id": 8}\n\n'
            );
        })(),
    });
    try {
        await consumer._connectOnce();
    } finally {
        globalThis.fetch = realFetch;
    }
    assert.deepEqual(handled, ["6", "7"]);
    assert.equal(saved, "6");
});

test("the catch-up window is measured from the start of the outage, not from each reconnect", async () => {
    const consumer = new StreamConsumer({
        client: { baseUrl: "http://api", headers: (extra) => ({ ...extra }) },
        catchUpMinutes: 60,
        loadCursor: () => Promise.resolve("1"),
        saveCursor: () => Promise.resolve(),
        onEvent: () => {},
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => ({ ok: true, status: 200, body: (async function* () {})() });
    try {
        await assert.rejects(() => consumer._connectOnce(), /stream ended/);
        const first = consumer.cutoffMs;
        await new Promise((r) => setTimeout(r, 15));
        await assert.rejects(() => consumer._connectOnce(), /stream ended/);
        assert.equal(consumer.cutoffMs, first);
        // An idle stream ends the outage: the next one starts a new window.
        await consumer._handleFrame('event: stream.position\ndata: {"id": 3}');
        await new Promise((r) => setTimeout(r, 15));
        await assert.rejects(() => consumer._connectOnce(), /stream ended/);
        assert.ok(consumer.cutoffMs > first);
    } finally {
        globalThis.fetch = realFetch;
    }
});
